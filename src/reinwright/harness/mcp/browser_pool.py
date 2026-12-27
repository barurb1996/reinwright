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

from reinwright.harness.mcp.ssrf import _redact_text, _stderr_log

T = TypeVar("T")

_DEFAULT_CONTEXT_OPTIONS: dict[str, Any] = {"viewport": {"width": 1280, "height": 720}}
_SHUTDOWN_TIMEOUT_S = 15.0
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

    def _teardown_browser_on_thread(self) -> None:
        """Close the current browser and stop Playwright (must run on the pool thread)."""
        browser = self._browser
        pw = self._playwright
        self._browser = None
        self._playwright = None
        if browser is not None:
            with contextlib.suppress(Exception):
                browser.close()
        if pw is not None:
            with contextlib.suppress(Exception):
                pw.stop()

    def _ensure_browser_on_thread(self) -> Any:
        """Return a live connected Chromium browser, launching lazily or recovering if dead."""
        if self._browser is not None and _is_browser_connected(self._browser):
            return self._browser

        if self._browser is not None or self._playwright is not None:
            self._teardown_browser_on_thread()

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

        self._playwright = pw
        self._browser = browser
        self._launch_count += 1
        return browser

    def _create_context_with_recovery_on_thread(self, timeout_ms: int) -> tuple[Any, Any]:
        """Create a fresh ``(context, page)``, recovering once if the browser died."""
        last_exc: Exception | None = None
        for attempt in range(2):
            browser = self._ensure_browser_on_thread()
            context: Any = None
            page: Any = None
            try:
                context = browser.new_context(**dict(self._context_options))
                page = context.new_page()
                set_timeout = getattr(page, "set_default_timeout", None)
                if callable(set_timeout):
                    set_timeout(timeout_ms)
                self._context_count += 1
                return context, page
            except Exception as exc:
                last_exc = exc
                if page is not None:
                    with contextlib.suppress(Exception):
                        page.close()
                if context is not None:
                    with contextlib.suppress(Exception):
                        context.close()
                if attempt == 0 and _is_browser_closed_error(exc):
                    _stderr_log(
                        f"browser pool detected closed/crashed browser during new_context; "
                        f"relaunching ({_redact_text(str(exc))})"
                    )
                    self._teardown_browser_on_thread()
                    continue
                raise
        if last_exc is not None:  # pragma: no cover
            raise last_exc
        raise RuntimeError("Failed to create browser context after retry.")  # pragma: no cover

    def _get_executor(self) -> ThreadPoolExecutor:
        with self._lock:
            if self._closed:
                raise RuntimeError("MCPBrowserPool is closed.")
            if self._executor is None:
                self._executor = ThreadPoolExecutor(
                    max_workers=1, thread_name_prefix="reinwright-mcp-browser"
                )
            return self._executor

    def run_with_driver(self, *, timeout_ms: int, fn: Callable[[Any], T]) -> T:
        """Execute ``fn(driver)`` on the dedicated pool thread using a fresh isolated context."""
        executor = self._get_executor()

        def _task() -> T:
            from reinwright.core.driver import PlaywrightDriver

            self._thread_id = threading.get_ident()
            context, page = self._create_context_with_recovery_on_thread(timeout_ms)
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
                with contextlib.suppress(Exception):
                    page.close()
                with contextlib.suppress(Exception):
                    context.close()
                raise

            try:
                return fn(driver)
            finally:
                with contextlib.suppress(Exception):
                    driver.close()

        future = executor.submit(_task)
        return future.result()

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
            finally:
                executor.shutdown(wait=not timed_out, cancel_futures=True)

    def __enter__(self) -> MCPBrowserPool:
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()
