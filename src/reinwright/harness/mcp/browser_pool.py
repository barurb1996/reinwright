"""Thread-safe warm headless Chromium browser pool for Reinwright MCP tools.

Playwright's synchronous API binds greenlets to the OS thread on which
``sync_playwright().start()`` is invoked. :class:`MCPBrowserPool` pins **all**
Playwright lifecycle and probe operations (start, launch, context/page creation,
probe execution, teardown, and shutdown) onto a single dedicated
``ThreadPoolExecutor(max_workers=1)`` thread while keeping the browser warm
across requests and isolating each call in a fresh ``BrowserContext``.
"""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from typing import Any, TypeVar

from reinwright.harness.mcp._stdio import _redirect_thread_stdout_to_stderr
from reinwright.harness.mcp.ssrf import _redact_text, _stderr_log

T = TypeVar("T")

_DEFAULT_CONTEXT_OPTIONS: dict[str, Any] = {"viewport": {"width": 1280, "height": 720}}
_SHUTDOWN_TIMEOUT_S = 15.0
_MIN_CALL_TIMEOUT_S = 10.0
_CALL_TIMEOUT_BUFFER_S = 15.0
_HUNG_TEARDOWN_JOIN_S = 1.0
_BROWSER_CLOSED_TOKENS: tuple[str, ...] = (
    "target closed",
    "browser has been closed",
    "browser closed",
    "target page, context or browser has been closed",
    "connection closed",
    "pipe closed",
    "crashed",
    "disconnected",
    "broken pipe",
    "eof",
)


def _is_browser_closed_error(exc: BaseException) -> bool:
    """Return True when *exc* indicates a crashed, closed, or disconnected browser."""
    if "targetclosed" in exc.__class__.__name__.lower():
        return True
    msg = str(exc).lower()
    return any(token in msg for token in _BROWSER_CLOSED_TOKENS)


def _is_browser_connected(browser: Any) -> bool:
    """Return True if *browser* appears alive and connected."""
    if browser is None:
        return False
    is_connected = getattr(browser, "is_connected", None)
    if callable(is_connected):
        try:
            return bool(is_connected())
        except Exception:
            return False
    return True


def _default_playwright_factory() -> Any:
    """Lazily import and return Playwright's ``sync_playwright()`` context manager."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise ImportError(
            "Playwright is required for live browser verification. "
            'Install it with: pip install "reinwright[web]"'
        ) from exc
    return sync_playwright()


class MCPBrowserPool:
    """Warm, lazily started headless Chromium pool pinned to one dedicated OS thread.

    - Never launches Chromium until the first :meth:`run_with_driver` call.
    - Reuses one Chromium process across calls while isolating every call in a
      fresh ``BrowserContext`` + ``Page`` (always closed in ``finally``).
    - Recovers from disconnected or crashed browsers by tearing down the dead
      browser/Playwright session on the pool thread, relaunching Chromium, and
      retrying context creation once.
    - Closes browser, Playwright, and executor cleanly via :meth:`close`.
    """

    def __init__(
        self,
        *,
        headless: bool = True,
        playwright_factory: Callable[[], Any] | None = None,
        context_options: Mapping[str, Any] | None = None,
    ) -> None:
        self._headless = bool(headless)
        self._playwright_factory = playwright_factory
        self._context_options: dict[str, Any] = (
            dict(context_options) if context_options is not None else dict(_DEFAULT_CONTEXT_OPTIONS)
        )
        self._lock = threading.Lock()
        self._executor: ThreadPoolExecutor | None = None
        self._closed = False

        # Owned exclusively by the pool thread:
        self._playwright: Any = None
        self._browser: Any = None
        self._thread_id: int | None = None
        self._generation = 0
        self._launch_count = 0
        self._context_count = 0

    @property
    def launch_count(self) -> int:
        """Number of times Chromium has been launched by this pool."""
        return self._launch_count

    @property
    def context_count(self) -> int:
        """Number of isolated ``BrowserContext`` instances created by this pool."""
        return self._context_count

    @property
    def thread_id(self) -> int | None:
        """OS thread ID of the dedicated Playwright pool thread, if started."""
        return self._thread_id

    @property
    def is_running(self) -> bool:
        """Return True if a browser process is currently held open by the pool."""
        return self._browser is not None and not self._closed

    @staticmethod
    def _terminate_transport_proc(obj: Any) -> None:
        impl = getattr(obj, "_impl_obj", obj)
        proc = getattr(
            getattr(getattr(impl, "_connection", None), "_transport", None), "_proc", None
        )
        terminate = getattr(proc, "terminate", None)
        if callable(terminate):
            with contextlib.suppress(Exception):
                terminate()

    @classmethod
    def _close_resources(cls, browser: Any, pw: Any) -> None:
        for obj, method in ((browser, "close"), (pw, "stop")):
            if obj is None:
                continue
            try:
                getattr(obj, method)()
            except Exception:
                cls._terminate_transport_proc(obj)

    @staticmethod
    def _close_page_and_context(page: Any, context: Any) -> None:
        for obj in (page, context):
            if obj is not None:
                with contextlib.suppress(Exception):
                    obj.close()

    def _is_stale_locked(self, generation: int | None) -> bool:
        return self._closed or (generation is not None and self._generation != generation)

    def _teardown_browser_on_thread(self, generation: int | None = None) -> None:
        """Close the current browser and stop Playwright (must run on the pool thread).

        When *generation* is given (worker-thread recovery paths), bail out if the pool
        has been closed or reset so a stale thread never clobbers a newer generation's browser.
        """
        with self._lock:
            if generation is not None and self._is_stale_locked(generation):
                return
            browser, pw = self._browser, self._playwright
            self._browser = self._playwright = None
        self._close_resources(browser, pw)

    def _reset_hung_executor(self, executor: ThreadPoolExecutor) -> None:
        """Detach a timed-out executor and run best-effort cleanup of its stale browser.

        Playwright's synchronous API is thread-affine, so off-thread ``browser.close()`` /
        ``pw.stop()`` is strictly best-effort: a genuinely deadlocked Chromium process may
        linger until process exit, while detaching the hung executor guarantees subsequent
        MCP calls run cleanly on a fresh worker thread without blocking.
        """
        with self._lock:
            if self._executor is not executor:
                return
            self._executor = None
            self._thread_id = None
            self._generation += 1
            stale_browser = self._browser
            stale_pw = self._playwright
            self._browser = None
            self._playwright = None
        executor.shutdown(wait=False, cancel_futures=True)
        if stale_browser is not None or stale_pw is not None:
            teardown_thread = threading.Thread(
                target=self._close_resources,
                args=(stale_browser, stale_pw),
                daemon=True,
                name="reinwright-mcp-browser-teardown",
            )
            teardown_thread.start()
            teardown_thread.join(timeout=_HUNG_TEARDOWN_JOIN_S)
            if teardown_thread.is_alive():
                for obj in (stale_browser, stale_pw):
                    if obj is not None:
                        self._terminate_transport_proc(obj)

    def _ensure_browser_on_thread(self, generation: int | None = None) -> Any:
        """Return a live connected Chromium browser, launching lazily or recovering if dead."""
        with self._lock:
            if self._is_stale_locked(generation):
                raise RuntimeError("MCPBrowserPool executor was reset.")
            current_browser, current_pw = self._browser, self._playwright
        if current_browser is not None and _is_browser_connected(current_browser):
            return current_browser

        if current_browser is not None or current_pw is not None:
            self._teardown_browser_on_thread(generation=generation)

        factory = (
            self._playwright_factory
            if self._playwright_factory is not None
            else _default_playwright_factory
        )
        raw_pw = factory()
        start_fn = getattr(raw_pw, "start", None)
        pw = start_fn() if not hasattr(raw_pw, "chromium") and callable(start_fn) else raw_pw

        try:
            browser = pw.chromium.launch(headless=self._headless)
        except Exception:
            with contextlib.suppress(Exception):
                pw.stop()
            raise

        with self._lock:
            stale = self._is_stale_locked(generation)
            if not stale:
                self._playwright, self._browser = pw, browser
                self._launch_count += 1
        if stale:
            self._close_resources(browser, pw)
            raise RuntimeError("MCPBrowserPool executor was reset.")
        return browser

    def _create_context_with_recovery_on_thread(
        self, timeout_ms: int, generation: int | None = None
    ) -> tuple[Any, Any]:
        """Create a fresh ``(context, page)``, recovering once if the browser died."""
        last_exc: Exception | None = None
        for attempt in range(2):
            browser = self._ensure_browser_on_thread(generation=generation)
            context: Any = None
            page: Any = None
            try:
                context = browser.new_context(**dict(self._context_options))
                page = context.new_page()
                set_timeout = getattr(page, "set_default_timeout", None)
                if callable(set_timeout):
                    set_timeout(timeout_ms)
                with self._lock:
                    stale = self._is_stale_locked(generation)
                    if not stale:
                        self._context_count += 1
                if stale:
                    self._close_page_and_context(page, context)
                    raise RuntimeError("MCPBrowserPool executor was reset.")
                return context, page
            except Exception as exc:
                last_exc = exc
                self._close_page_and_context(page, context)
                if attempt == 0 and _is_browser_closed_error(exc):
                    with self._lock:
                        if self._is_stale_locked(generation):
                            raise RuntimeError("MCPBrowserPool executor was reset.") from exc
                    _stderr_log(
                        f"browser pool detected closed/crashed browser during new_context; "
                        f"relaunching ({_redact_text(str(exc))})"
                    )
                    self._teardown_browser_on_thread(generation=generation)
                    continue
                raise
        if last_exc is not None:  # pragma: no cover
            raise last_exc
        raise RuntimeError("Failed to create browser context after retry.")  # pragma: no cover

    def _get_executor(self) -> tuple[ThreadPoolExecutor, int]:
        with self._lock:
            if self._closed:
                raise RuntimeError("MCPBrowserPool is closed.")
            if self._executor is None:
                self._executor = ThreadPoolExecutor(
                    max_workers=1, thread_name_prefix="reinwright-mcp-browser"
                )
            return self._executor, self._generation

    def run_with_driver(self, *, timeout_ms: int, fn: Callable[[Any], T]) -> T:
        """Execute ``fn(driver)`` on the dedicated pool thread using a fresh isolated context."""
        executor, generation = self._get_executor()
        timeout_s = max(_MIN_CALL_TIMEOUT_S, timeout_ms / 1000.0 + _CALL_TIMEOUT_BUFFER_S)

        def _task() -> T:
            with _redirect_thread_stdout_to_stderr():
                from reinwright.core.driver import PlaywrightDriver

                with self._lock:
                    if self._generation == generation and not self._closed:
                        self._thread_id = threading.get_ident()
                context, page = self._create_context_with_recovery_on_thread(
                    timeout_ms, generation=generation
                )
                try:
                    driver = PlaywrightDriver(
                        page,
                        include_screenshots=False,
                        action_timeout_ms=timeout_ms,
                        _owned_context=context,
                        _owned_browser=None,
                        _owned_playwright=None,
                    )
                except Exception:
                    self._close_page_and_context(page, context)
                    raise

                try:
                    with self._lock:
                        if self._is_stale_locked(generation):
                            raise RuntimeError("MCPBrowserPool executor was reset.")
                    return fn(driver)
                finally:
                    with contextlib.suppress(Exception):
                        driver.close()

        future = executor.submit(_task)
        try:
            return future.result(timeout=timeout_s)
        except TimeoutError as exc:
            future.cancel()
            _stderr_log(f"browser pool task timed out after {timeout_s:.1f}s; resetting executor")
            self._reset_hung_executor(executor)
            raise TimeoutError(
                f"MCPBrowserPool task timed out after {timeout_s:.1f}s (timeout_ms={timeout_ms})."
            ) from exc

    def close(self) -> None:
        """Tear down the warm browser/Playwright session and shut down the worker thread."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            executor = self._executor
            self._executor = None
            pool_tid = self._thread_id

        if executor is not None:
            timed_out = False
            if pool_tid is not None and threading.get_ident() == pool_tid:
                self._teardown_browser_on_thread()
                executor.shutdown(wait=False, cancel_futures=True)
                return
            try:
                future = executor.submit(self._teardown_browser_on_thread)
                future.result(timeout=_SHUTDOWN_TIMEOUT_S)
            except Exception as exc:
                timed_out = True
                _stderr_log(f"browser pool shutdown warning: {_redact_text(str(exc))}")
                with self._lock:
                    stale_b, stale_p = self._browser, self._playwright
                for obj in (stale_b, stale_p):
                    if obj is not None:
                        self._terminate_transport_proc(obj)
            finally:
                executor.shutdown(wait=not timed_out, cancel_futures=True)

    def __enter__(self) -> MCPBrowserPool:
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()
