"""Native asynchronous Playwright implementation of `AsyncBrowserDriver`."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import time
import warnings
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Literal, Self

from reinwright.core._agent_helpers import _maybe_await, _run_async
from reinwright.core._driver_actions import (
    _gen_clear_routes,
    _gen_execute_action,
    _gen_start_tracing,
    _gen_stop_tracing,
)
from reinwright.core._driver_common import (
    _build_mock_route_fulfillment,
    _compile_route_pattern,
    _extract_request_body,
    _is_open_sse_response,
    _safe_raw_headers,
    _should_capture_body,
    annotate_action_screenshot_bytes,
    build_failed_network_record,
    build_response_network_record,
)
from reinwright.core._driver_locators import (
    _acall_locator_with_timeout,
    _gen_arm_spa_activity_tracker,
    _gen_disambiguate_locator_by_bbox,
    _gen_match_child_frame_in_tree,
    _gen_resolve_frame_scope,
    _gen_resolve_locator,
    _gen_resolve_mark_locator,
    _gen_resolve_raw_locator,
    _gen_resolve_upload_locator,
    _gen_select_option_on_locator,
    _gen_settle_after_navigation,
)
from reinwright.core._driver_observers import (
    _AsyncBodyTaskQueue,
    _PlaywrightObserverMixin,
    _resolve_observer_secret_scan_and_lock,
)
from reinwright.core._driver_security import (
    _LOCAL_STORAGE_JS,
    _NO_BODY_HTTP_STATUSES,
    _PAGE_TEXT_JS,
    MAX_RESPONSE_BODY_BYTES,
    MAX_ROUTE_DELAY_MS,
    build_device_context_options,
    resolve_device_profile,
)
from reinwright.core.grounding import extract_page_snapshot_async
from reinwright.types import (
    ActionOutcome,
    AgentAction,
    DeviceProfile,
    ElementMark,
    MockRouteConfig,
    NetworkRecord,
    PageSnapshot,
)

_LOGGER = logging.getLogger(__name__)


class AsyncPlaywrightDriver(_PlaywrightObserverMixin):
    """Native asynchronous Playwright browser driver implementing `AsyncBrowserDriver`."""

    _redact_observed_records: bool = True

    def __init__(
        self,
        page: Any | None = None,
        *,
        annotate_som: bool = True,
        max_elements: int = 120,
        include_screenshots: bool = True,
        capture_action_screenshots: bool = True,
        action_timeout_ms: int = 10_000,
        pierce_shadow_dom: bool = True,
        pierce_iframes: bool = True,
        allowed_upload_dirs: Sequence[str | Path] | None = None,
        allowed_navigate_origins: Sequence[str] | None = None,
        allowed_navigate_domains: Sequence[str] | None = None,
        device_profile: DeviceProfile | None = None,
        max_response_body_bytes: int = MAX_RESPONSE_BODY_BYTES,
        _owned_context: Any | None = None,
        _owned_browser: Any | None = None,
        _owned_playwright: Any | None = None,
        _launch_config: dict[str, Any] | None = None,
    ) -> None:
        if page is None and _launch_config is None:
            raise ValueError(
                "AsyncPlaywrightDriver requires a Playwright async Page or use "
                "AsyncPlaywrightDriver.launch() / AsyncPlaywrightDriver.lazy()."
            )
        self._init_driver_common(
            page,
            annotate_som=annotate_som,
            max_elements=max_elements,
            include_screenshots=include_screenshots,
            capture_action_screenshots=capture_action_screenshots,
            action_timeout_ms=action_timeout_ms,
            pierce_shadow_dom=pierce_shadow_dom,
            pierce_iframes=pierce_iframes,
            allowed_upload_dirs=allowed_upload_dirs,
            allowed_navigate_origins=allowed_navigate_origins,
            allowed_navigate_domains=allowed_navigate_domains,
            device_profile=device_profile,
            max_response_body_bytes=max_response_body_bytes,
            _owned_context=_owned_context,
            _owned_browser=_owned_browser,
            _owned_playwright=_owned_playwright,
        )
        self._launch_config: dict[str, Any] | None = _launch_config
        self._started: bool = page is not None
        self._start_lock: asyncio.Lock | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._body_queue = _AsyncBodyTaskQueue(self._max_response_body_bytes)
        self._pending_tasks = self._body_queue.pending_tasks

    @classmethod
    def lazy(
        cls,
        *,
        browser_type: str = "chromium",
        headless: bool = True,
        viewport: dict[str, int] | None = None,
        device: str | DeviceProfile | None = None,
        timeout_ms: int = 10_000,
        annotate_som: bool = True,
        max_elements: int = 120,
        include_screenshots: bool = True,
        capture_action_screenshots: bool = True,
        pierce_shadow_dom: bool = True,
        pierce_iframes: bool = True,
        allowed_upload_dirs: Sequence[str | Path] | None = None,
        allowed_navigate_origins: Sequence[str] | None = None,
        allowed_navigate_domains: Sequence[str] | None = None,
    ) -> AsyncPlaywrightDriver:
        """Create a lazy async driver that launches Playwright on first `await` or `async with`."""
        profile = resolve_device_profile(device) if device is not None else None
        return cls(
            page=None,
            annotate_som=annotate_som,
            max_elements=max_elements,
            include_screenshots=include_screenshots,
            capture_action_screenshots=capture_action_screenshots,
            action_timeout_ms=timeout_ms,
            pierce_shadow_dom=pierce_shadow_dom,
            pierce_iframes=pierce_iframes,
            allowed_upload_dirs=allowed_upload_dirs,
            allowed_navigate_origins=allowed_navigate_origins,
            allowed_navigate_domains=allowed_navigate_domains,
            device_profile=profile,
            _launch_config={
                "browser_type": browser_type,
                "headless": headless,
                "viewport": dict(viewport) if viewport is not None else None,
                "timeout_ms": timeout_ms,
            },
        )

    @classmethod
    async def launch(
        cls,
        *,
        browser_type: str = "chromium",
        headless: bool = True,
        viewport: dict[str, int] | None = None,
        device: str | DeviceProfile | None = None,
        timeout_ms: int = 10_000,
        annotate_som: bool = True,
        max_elements: int = 120,
        include_screenshots: bool = True,
        capture_action_screenshots: bool = True,
        pierce_shadow_dom: bool = True,
        pierce_iframes: bool = True,
        allowed_upload_dirs: Sequence[str | Path] | None = None,
        allowed_navigate_origins: Sequence[str] | None = None,
        allowed_navigate_domains: Sequence[str] | None = None,
    ) -> AsyncPlaywrightDriver:
        """Launch and start a managed asynchronous Playwright browser session."""
        driver = cls.lazy(
            browser_type=browser_type,
            headless=headless,
            viewport=viewport,
            device=device,
            timeout_ms=timeout_ms,
            annotate_som=annotate_som,
            max_elements=max_elements,
            include_screenshots=include_screenshots,
            capture_action_screenshots=capture_action_screenshots,
            pierce_shadow_dom=pierce_shadow_dom,
            pierce_iframes=pierce_iframes,
            allowed_upload_dirs=allowed_upload_dirs,
            allowed_navigate_origins=allowed_navigate_origins,
            allowed_navigate_domains=allowed_navigate_domains,
        )
        await driver.start()
        return driver

    @property
    def started(self) -> bool:
        return self._started and self._page is not None

    @property
    def closed(self) -> bool:
        return self._closed

    async def start(self) -> AsyncPlaywrightDriver:
        """Idempotently start the managed Playwright browser session on the active event loop."""
        with contextlib.suppress(RuntimeError):
            self._loop = asyncio.get_running_loop()
        if self._started and self._page is not None:
            if self._listeners_requested and not self._listeners_attached:
                self._listeners_attached = True
                self._attach_page_listeners(self._page)
            return self
        if self._closed:
            raise RuntimeError("Cannot start an AsyncPlaywrightDriver that has already been closed")
        if self._start_lock is None:
            self._start_lock = asyncio.Lock()

        async with self._start_lock:
            if self._started and self._page is not None:
                return self
            cfg = self._launch_config or {}
            browser_type = str(cfg.get("browser_type") or "chromium")
            headless = bool(cfg.get("headless", True))
            viewport = cfg.get("viewport")
            timeout_ms = int(cfg.get("timeout_ms") or self._action_timeout_ms)
            try:
                from playwright.async_api import async_playwright
            except ImportError as exc:
                raise ImportError(
                    "Playwright is required to launch a managed async browser via "
                    "AsyncPlaywrightDriver.launch(). "
                    'Install it with: pip install "reinwright[web]"'
                ) from exc

            pw = await async_playwright().start()
            browser: Any = None
            context: Any = None
            try:
                browser = await getattr(pw, browser_type).launch(headless=headless)
                context_kwargs = (
                    build_device_context_options(self._device_profile, viewport=viewport)
                    if self._device_profile is not None
                    else {"viewport": viewport or {"width": 1280, "height": 720}}
                )
                context = await browser.new_context(**context_kwargs)
                page = await context.new_page()
                if callable(set_timeout := getattr(page, "set_default_timeout", None)):
                    set_timeout(timeout_ms)
            except Exception:
                for res in (context, browser):
                    if res is not None:
                        with contextlib.suppress(Exception):
                            await _maybe_await(res.close())
                with contextlib.suppress(Exception):
                    await _maybe_await(pw.stop())
                raise

            self._page, self._owned_context, self._owned_browser, self._owned_playwright = (
                page,
                context,
                browser,
                pw,
            )
            self._started = True
            self._session_start = time.perf_counter()
            if self._listeners_requested and not self._listeners_attached:
                self._listeners_attached = True
                self._attach_page_listeners(page)
            return self

    async def _ensure_started(self) -> Any:
        with contextlib.suppress(RuntimeError):
            self._loop = asyncio.get_running_loop()
        if not self._started or self._page is None:
            await self.start()
        return self._page

    async def __aenter__(self) -> Self:
        await self._ensure_started()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> Literal[False]:
        await self.aclose()
        return False

    def _arm_dialog_listener(self, dialog_action: str, prompt_text: str | None) -> None:
        self._clear_pending_dialog_listener()
        dialog_page = self._page
        cancelled = [False]

        def _on_dialog(dialog: Any) -> None:
            if cancelled[0]:
                return
            cancelled[0] = True
            if (
                self._pending_dialog_listener is not None
                and self._pending_dialog_listener[1] is _on_dialog
            ):
                self._pending_dialog_listener = None
            if dialog_action == "accept":
                res = dialog.accept(prompt_text) if prompt_text is not None else dialog.accept()
            else:
                res = dialog.dismiss()
            if inspect.isawaitable(res):
                self._body_queue.spawn_awaitable(res)

        self._pending_dialog_listener = (dialog_page, _on_dialog, cancelled)
        dialog_page.once("dialog", _on_dialog)

    async def _adispatch(self, effect: tuple[Any, ...]) -> Any:
        kind = effect[0]
        if kind == "call":
            return await _maybe_await(effect[1](*effect[2], **effect[3]))
        if kind == "locator_call":
            return await _acall_locator_with_timeout(
                effect[1], *effect[2], timeout_ms=effect[4], **effect[3]
            )
        if kind == "sleep_ms":
            await asyncio.sleep(effect[1] / 1000.0)
            return None
        if kind == "goto":
            await self.goto(effect[1])
            return None
        if kind == "current_url":
            return await self.current_url()
        if kind == "capture_screenshot":
            return await self._capture_action_screenshot(effect[1], effect[2], effect[3])
        if kind == "arm_dialog":
            self._arm_dialog_listener(effect[1], effect[2])
            return None
        raise AssertionError(f"Unknown async driver effect: {kind!r}")  # pragma: no cover

    async def goto(
        self,
        url: str,
        *,
        wait_until: Literal["load", "domcontentloaded", "networkidle", "commit"] = "load",
        timeout_ms: int | None = None,
    ) -> None:
        page = await self._ensure_started()
        effective_timeout = (
            self._action_timeout_ms if timeout_ms is None else max(1, int(timeout_ms))
        )
        await _maybe_await(page.goto(url, wait_until=wait_until, timeout=effective_timeout))

    async def snapshot(
        self,
        *,
        include_screenshot: bool | None = None,
        annotate_som: bool | None = None,
        max_elements: int | None = None,
        pierce_shadow_dom: bool | None = None,
        pierce_iframes: bool | None = None,
        screenshot_mode: Literal["all", "on-failure", "none", "external", "off"] | None = None,
    ) -> PageSnapshot:
        page = await self._ensure_started()
        kwargs = self._resolve_snapshot_kwargs(
            include_screenshot=include_screenshot,
            annotate_som=annotate_som,
            max_elements=max_elements,
            pierce_shadow_dom=pierce_shadow_dom,
            pierce_iframes=pierce_iframes,
            screenshot_mode=screenshot_mode,
        )
        return await extract_page_snapshot_async(page, **kwargs)

    async def current_url(self) -> str:
        if self._page is None and not self._started:
            return ""
        page = await self._ensure_started()
        with contextlib.suppress(Exception):
            return str(page.url or "")
        return ""

    async def title(self) -> str:
        page = await self._ensure_started()
        with contextlib.suppress(Exception):
            return str((await _maybe_await(page.title())) or "")
        return ""

    async def page_text(self) -> str:
        page = await self._ensure_started()
        with contextlib.suppress(Exception):
            return str((await _maybe_await(page.evaluate(_PAGE_TEXT_JS))) or "")
        return ""

    async def cookies(self) -> list[dict[str, Any]]:
        page = await self._ensure_started()
        with contextlib.suppress(Exception):
            if (context := getattr(page, "context", None)) is not None:
                return [dict(c) for c in await _maybe_await(context.cookies())]
        return []

    async def local_storage(self) -> dict[str, str]:
        page = await self._ensure_started()
        try:
            result = await _maybe_await(page.evaluate(_LOCAL_STORAGE_JS))
            if isinstance(result, dict):
                return {str(k): str(v) for k, v in result.items()}
        except Exception as exc:
            _LOGGER.debug("Failed to read async browser localStorage: %s", exc)
        return {}

    async def _capture_action_screenshot(
        self, action: AgentAction, target_x: float | None, target_y: float | None
    ) -> str | None:
        if (
            not self._include_screenshots
            or not self._capture_action_screenshots
            or self._page is None
        ):
            return None
        try:
            raw_png = await _maybe_await(self._page.screenshot(type="png"))
            if not isinstance(raw_png, (bytes, bytearray)):
                return None
            png_bytes = bytes(raw_png)
        except Exception:
            return None
        viewport = getattr(self._page, "viewport_size", None)
        return annotate_action_screenshot_bytes(
            png_bytes,
            action,
            target_x,
            target_y,
            viewport if isinstance(viewport, Mapping) else None,
        )

    async def execute_action(
        self,
        action: AgentAction,
        marks: Sequence[ElementMark],
        *,
        capture_screenshot: bool | None = None,
        timeout_s: float | None = None,
    ) -> ActionOutcome:
        """Asynchronously execute a single proposed `AgentAction` on the Playwright page."""
        await self._ensure_started()
        return await _run_async(
            _gen_execute_action(
                self,
                action,
                marks,
                capture_screenshot=capture_screenshot,
                timeout_s=timeout_s,
                redact_errors=True,
            ),
            self._adispatch,
        )

    async def _match_child_frame_in_tree(self, parent_frame: Any, segment: str) -> Any | None:
        return await _run_async(
            _gen_match_child_frame_in_tree(self, parent_frame, segment), self._adispatch
        )

    async def _resolve_frame_scope(self, frame_path: Sequence[str] | None) -> Any:
        return await _run_async(_gen_resolve_frame_scope(self, frame_path), self._adispatch)

    async def _resolve_raw_locator(
        self, selector: str, frame_path: Sequence[str] | None = None
    ) -> Any:
        return await _run_async(
            _gen_resolve_raw_locator(self, selector, frame_path), self._adispatch
        )

    async def _resolve_locator(self, selector: str, frame_path: Sequence[str] | None = None) -> Any:
        return await _run_async(_gen_resolve_locator(self, selector, frame_path), self._adispatch)

    async def _disambiguate_locator_by_bbox(
        self, raw_locator: Any, mark: ElementMark
    ) -> Any | None:
        return await _run_async(
            _gen_disambiguate_locator_by_bbox(raw_locator, mark), self._adispatch
        )

    async def _resolve_mark_locator(
        self, mark: ElementMark | None, *, required_methods: tuple[str, ...]
    ) -> Any | None:
        return await _run_async(
            _gen_resolve_mark_locator(self, mark, required_methods=required_methods),
            self._adispatch,
        )

    async def _resolve_upload_locator(self, mark: ElementMark | None) -> Any:
        return await _run_async(_gen_resolve_upload_locator(self, mark), self._adispatch)

    async def _select_option_on_locator(self, loc: Any, option: str) -> None:
        await _run_async(_gen_select_option_on_locator(self, loc, option), self._adispatch)

    async def _arm_spa_activity_tracker(self) -> None:
        await _run_async(_gen_arm_spa_activity_tracker(self), self._adispatch)

    async def _settle_after_navigation(self) -> None:
        await _run_async(_gen_settle_after_navigation(self), self._adispatch)

    async def mock_route(self, config: MockRouteConfig) -> None:
        """Register a deterministic async Playwright route mock or abort rule."""
        page = await self._ensure_started()
        pattern = _compile_route_pattern(config.url_pattern)
        desired_method = config.method.upper() if config.method else None

        async def _handle_route(route: Any, request: Any = None) -> None:
            req = request if request is not None else getattr(route, "request", None)
            req_method = str(getattr(req, "method", "") or "").upper()
            if desired_method and req_method and req_method != desired_method:
                fallback = getattr(route, "fallback", None)
                await _maybe_await(fallback() if callable(fallback) else route.continue_())
                return
            if config.delay_ms > 0:
                await asyncio.sleep(min(int(config.delay_ms), MAX_ROUTE_DELAY_MS) / 1000.0)
            raw_url = str(getattr(req, "url", "") or config.url_pattern)
            raw_req_headers = _safe_raw_headers(req)
            req_body = _extract_request_body(
                req, raw_req_headers, max_bytes=self._max_response_body_bytes
            )
            resource_type = str(getattr(req, "resource_type", "") or "xhr")
            started_offset_ms = max(0.0, (time.perf_counter() - self._session_start) * 1000.0)
            self._mark_request_mocked(req)

            if config.abort:
                await _maybe_await(route.abort())
                record = build_failed_network_record(
                    request=req,
                    raw_url=raw_url,
                    raw_req_headers=raw_req_headers,
                    req_body=req_body,
                    raw_failure_text="Aborted by mock_route",
                    duration_ms=float(config.delay_ms),
                    started_offset_ms=started_offset_ms,
                    source="mock",
                    method_override=req_method or desired_method or "GET",
                    resource_type_override=resource_type,
                    redact=True,
                )
            else:
                resp_headers, body_str, resp_body, redacted_resp_headers = (
                    _build_mock_route_fulfillment(config)
                )
                await _maybe_await(
                    route.fulfill(status=config.status, headers=resp_headers, body=body_str)
                )
                if (
                    body_str
                    and "text/event-stream" in redacted_resp_headers.get("content-type", "").lower()
                ):
                    self._emit_sse_frames(raw_url, body_str)
                raw_resp_headers = {str(k).lower(): str(v) for k, v in resp_headers.items()}
                record = build_response_network_record(
                    request=req,
                    raw_url=raw_url,
                    status=config.status,
                    raw_req_headers=raw_req_headers,
                    raw_resp_headers=raw_resp_headers,
                    req_body=req_body,
                    response_body=resp_body,
                    duration_ms=float(config.delay_ms),
                    started_offset_ms=started_offset_ms,
                    source="mock",
                    redact=True,
                ).model_copy(
                    update={
                        "method": req_method or desired_method or "GET",
                        "resource_type": resource_type,
                    }
                )
            for cb in list(self._network_callbacks):
                cb(record)

        await _maybe_await(page.route(pattern, _handle_route))
        self._registered_routes.append((pattern, _handle_route))
        self._registered_route_targets.append((page, pattern, _handle_route))

    async def clear_routes(self) -> None:
        await _run_async(_gen_clear_routes(self), self._adispatch)

    def _on_detach_extra(self) -> None:
        self._body_queue.cancel_all()

    async def adrain(self, *, timeout_s: float = 0.5) -> None:
        """Await in-flight background response/SSE/dialog tasks with a bounded timeout."""
        await self._body_queue.adrain(timeout_s=timeout_s)

    def _handle_request_finished(self, request: Any) -> None:
        response = self._pop_pending_sse_response(request)
        if response is None or not self._ws_callbacks:
            return
        with contextlib.suppress(Exception):
            response._reinwright_finished = True
        try:
            raw_resp_headers = _safe_raw_headers(response)
            resp_url = str(getattr(response, "url", "") or getattr(request, "url", "") or "")
            self._body_queue.schedule_body_capture(
                response,
                None,
                raw_resp_headers.get("content-type", "").lower(),
                raw_resp_headers,
                is_sse=True,
                sse_url=resp_url,
                on_sse_text=self._emit_sse_frames,
            )
        except Exception as exc:
            _LOGGER.debug("Ignoring error finalizing deferred async SSE response: %s", exc)

    def _handle_response(self, response: Any) -> None:
        if not self._network_callbacks and not self._ws_callbacks:
            return
        try:
            request = getattr(response, "request", None)
            if request is not None and self._consume_mocked_request(request):
                self._pop_request_start(request)
                return
            raw_resp_headers = _safe_raw_headers(response)
            content_type = raw_resp_headers.get("content-type", "").lower()
            is_sse = "text/event-stream" in content_type
            raw_url = str(getattr(response, "url", "") or getattr(request, "url", "") or "")
            status = int(getattr(response, "status", 200))

            should_capture_sse_now = False
            if is_sse and status not in _NO_BODY_HTTP_STATUSES:
                if _is_open_sse_response(response, raw_resp_headers):
                    self._track_pending_sse_response(request, response)
                else:
                    should_capture_sse_now = True

            record: NetworkRecord | None = None
            if self._network_callbacks:
                now = time.perf_counter()
                start = self._pop_request_start(request)
                duration_ms = (now - start) * 1000.0 if start is not None else 0.0
                started_offset_ms = max(
                    0.0, ((start if start is not None else now) - self._session_start) * 1000.0
                )
                raw_req_headers = _safe_raw_headers(request) if request is not None else {}
                req_body = (
                    _extract_request_body(
                        request, raw_req_headers, max_bytes=self._max_response_body_bytes
                    )
                    if request is not None
                    else None
                )
                record = build_response_network_record(
                    request=request,
                    raw_url=raw_url,
                    status=status,
                    raw_req_headers=raw_req_headers,
                    raw_resp_headers=raw_resp_headers,
                    req_body=req_body,
                    response_body=None,
                    duration_ms=duration_ms,
                    started_offset_ms=started_offset_ms,
                    redact=True,
                )

            scan_secrets, record_lock = _resolve_observer_secret_scan_and_lock(
                self._network_callbacks
            )

            if should_capture_sse_now:
                self._body_queue.schedule_body_capture(
                    response,
                    record,
                    content_type,
                    raw_resp_headers,
                    is_sse=True,
                    sse_url=raw_url,
                    on_sse_text=self._emit_sse_frames,
                    lock=record_lock,
                )
            elif record is not None and _should_capture_body(
                status, content_type, scan_secrets=scan_secrets
            ):
                self._body_queue.schedule_body_capture(
                    response, record, content_type, raw_resp_headers, lock=record_lock
                )
        except Exception as exc:
            _LOGGER.debug("Ignoring error while recording async Playwright response: %s", exc)
            return

        if record is not None:
            for cb in list(self._network_callbacks):
                cb(record)

    async def start_tracing(
        self, *, screenshots: bool = True, snapshots: bool = True, sources: bool = False
    ) -> bool:
        await self._ensure_started()
        return await _run_async(
            _gen_start_tracing(self, screenshots=screenshots, snapshots=snapshots, sources=sources),
            self._adispatch,
        )

    async def stop_tracing(self, output_path: str | Path | None = None) -> Path | None:
        return await _run_async(_gen_stop_tracing(self, output_path), self._adispatch)

    async def aclose(self) -> None:
        """Drain tasks, detach listeners, and release managed browser resources cleanly."""
        if self._closed:
            return
        self._closed = True
        with contextlib.suppress(Exception):
            await self.adrain()
        self.detach_listeners()
        if self._tracing_active:
            with contextlib.suppress(Exception):
                await self.stop_tracing(None)
        if self._owned_context is not None or self._owned_browser is not None:
            for resource in (self._page, self._owned_context, self._owned_browser):
                if resource is not None:
                    with contextlib.suppress(Exception):
                        await _maybe_await(resource.close())
            if self._owned_playwright is not None:
                with contextlib.suppress(Exception):
                    await _maybe_await(self._owned_playwright.stop())
        self._owned_context = self._owned_browser = self._owned_playwright = None
        self._started = False

    def _close_sync_fallback(self) -> None:
        """Synchronous teardown fallback used when no usable event loop remains."""
        if self._closed:
            return
        self._closed = True
        self.detach_listeners()
        for resource in (self._page, self._owned_context, self._owned_browser):
            close_fn = getattr(resource, "close", None) if resource is not None else None
            if callable(close_fn) and not inspect.iscoroutinefunction(close_fn):
                with contextlib.suppress(Exception):
                    if inspect.iscoroutine(res := close_fn()):
                        res.close()
        if self._owned_playwright is not None:
            stop_fn = getattr(self._owned_playwright, "stop", None)
            if callable(stop_fn) and not inspect.iscoroutinefunction(stop_fn):
                with contextlib.suppress(Exception):
                    if inspect.iscoroutine(res := stop_fn()):
                        res.close()
            else:
                warnings.warn(
                    "AsyncPlaywrightDriver was dropped after its event loop closed; "
                    "use `async with AsyncPlaywrightDriver.launch(...)` or `await driver.aclose()`.",
                    ResourceWarning,
                    stacklevel=2,
                )
        self._owned_context = self._owned_browser = self._owned_playwright = None
        self._started = False


__all__ = ["AsyncPlaywrightDriver"]
