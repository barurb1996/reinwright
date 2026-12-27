"""Shared Playwright observer base class and async body-capture task queue."""

from __future__ import annotations

import asyncio
import contextlib
import copy
import inspect
import logging
import time
import weakref
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from reinwright.core._driver_common import (
    _extract_request_body,
    _mark_observed_obj,
    _parse_response_body_text,
    _parse_sse_payload,
    _pop_weak_entry,
    _record_weak_entry,
    _remove_event_listener,
    _safe_raw_headers,
    _WeakPageIdProxy,
    build_failed_network_record,
    build_ws_message_record,
    decode_body_text,
    extract_console_error_text,
    parse_sse_frames,
)
from reinwright.core._driver_security import MAX_RESPONSE_BODY_BYTES
from reinwright.redaction import redact_body, redact_inline_secrets, redact_url
from reinwright.types import DeviceProfile, NetworkRecord, WebSocketMessageRecord

_LOGGER = logging.getLogger("reinwright.core.driver")


class _AsyncBodyTaskQueue:
    """Shared bounded async task queue for response-body & dialog background work."""

    def __init__(self, max_response_body_bytes: int = MAX_RESPONSE_BODY_BYTES) -> None:
        self.max_response_body_bytes = max(1, int(max_response_body_bytes))
        self.pending_tasks: set[asyncio.Task[Any]] = set()

    def spawn_task(self, coro: Any) -> asyncio.Task[Any] | None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            if callable(close_fn := getattr(coro, "close", None)):
                close_fn()
            return None
        task = loop.create_task(coro)
        self.pending_tasks.add(task)
        task.add_done_callback(self.pending_tasks.discard)
        return task

    def spawn_awaitable(self, awaitable: Any) -> asyncio.Task[Any] | None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            if callable(close_fn := getattr(awaitable, "close", None)):
                close_fn()
            return None

        async def _runner() -> None:
            with contextlib.suppress(Exception):
                await awaitable

        task = loop.create_task(_runner())
        self.pending_tasks.add(task)
        task.add_done_callback(self.pending_tasks.discard)
        return task

    async def adrain(self, *, timeout_s: float = 0.5) -> None:
        if not self.pending_tasks:
            return
        tasks = [task for task in list(self.pending_tasks) if not task.done()]
        if not tasks:
            self.pending_tasks.clear()
            return
        done, pending = await asyncio.wait(tasks, timeout=max(0.01, float(timeout_s)))
        for task in done:
            with contextlib.suppress(BaseException):
                task.exception()
            self.pending_tasks.discard(task)
        for task in pending:
            task.cancel()
            with contextlib.suppress(BaseException):
                await task
            self.pending_tasks.discard(task)

    def cancel_all(self) -> None:
        for task in list(self.pending_tasks):
            if not task.done():
                task.cancel()
        self.pending_tasks.clear()

    def apply_body_to_record(
        self,
        raw_val: Any,
        record: NetworkRecord,
        content_type: str,
        *,
        is_sse: bool = False,
        sse_url: str = "",
        on_sse_text: Callable[[str, str], None] | None = None,
        lock: Any | None = None,
    ) -> None:
        raw_text = decode_body_text(raw_val, self.max_response_body_bytes)
        if raw_text is None:
            return
        if is_sse:
            if raw_text and on_sse_text is not None:
                on_sse_text(sse_url, raw_text)
            parsed: Any = raw_text[:4000] if raw_text else None
        else:
            parsed = _parse_response_body_text(raw_text, content_type)
        ctx = lock if lock is not None else contextlib.nullcontext()
        with ctx:
            record.response_body = redact_body(parsed)
            if record._raw_snapshot is not None:
                record._raw_snapshot["response_body"] = (
                    copy.deepcopy(parsed) if parsed is not None else None
                )

    def schedule_body_capture(
        self,
        response: Any,
        record: NetworkRecord | None,
        content_type: str,
        resp_headers: Mapping[str, str],
        *,
        is_sse: bool = False,
        sse_url: str = "",
        on_sse_text: Callable[[str, str], None] | None = None,
        lock: Any | None = None,
    ) -> None:
        raw_cl = resp_headers.get("content-length", "").strip()
        if raw_cl.isdigit() and int(raw_cl) > self.max_response_body_bytes:
            return
        text_fn = getattr(response, "text", None)
        if not callable(text_fn):
            return

        def _handle_raw(raw_val: Any) -> None:
            if record is not None:
                self.apply_body_to_record(
                    raw_val,
                    record,
                    content_type,
                    is_sse=is_sse,
                    sse_url=sse_url,
                    on_sse_text=on_sse_text,
                    lock=lock,
                )
            elif (
                is_sse
                and on_sse_text is not None
                and (raw_text := decode_body_text(raw_val, self.max_response_body_bytes))
            ):
                on_sse_text(sse_url, raw_text)

        if not inspect.iscoroutinefunction(text_fn):
            try:
                raw_val = text_fn()
            except Exception:
                return
            if inspect.isawaitable(raw_val):
                try:
                    loop = asyncio.get_running_loop()
                except RuntimeError:
                    if callable(close_fn := getattr(raw_val, "close", None)):
                        close_fn()
                    return

                async def _consume() -> None:
                    try:
                        resolved = await raw_val
                    except Exception:
                        return
                    _handle_raw(resolved)

                task = loop.create_task(_consume())
                self.pending_tasks.add(task)
                task.add_done_callback(self.pending_tasks.discard)
                return
            _handle_raw(raw_val)
            return

        async def _read_body() -> None:
            try:
                resolved = await text_fn()
            except Exception:
                return
            _handle_raw(resolved)

        self.spawn_task(_read_body())


def _resolve_observer_secret_scan_and_lock(
    callbacks: Sequence[Callable[..., Any]],
) -> tuple[bool, Any]:
    """Inspect attached harness callbacks for `no_secret_leaks` and an optional record lock."""
    scan_secrets = False
    record_lock: Any = None
    for cb in list(callbacks):
        owner = getattr(cb, "__self__", None)
        if owner is None:
            continue
        inv = getattr(owner, "invariant_config", None)
        if inv is not None and getattr(inv, "no_secret_leaks", False):
            scan_secrets = True
        if record_lock is None:
            sync_inner = getattr(owner, "_sync", owner)
            record_lock = getattr(sync_inner, "_lock", None)
    return scan_secrets, record_lock


class _PlaywrightObserverMixin:
    """Shared config, observer registry, listener lifecycle, and event handlers for Playwright drivers."""

    _redact_observed_records: bool = True

    def _init_driver_common(
        self,
        page: Any,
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
    ) -> None:
        self._page: Any = page
        self._annotate_som = annotate_som
        self._max_elements = max_elements
        self._include_screenshots = include_screenshots
        self._capture_action_screenshots = capture_action_screenshots
        self._action_timeout_ms = action_timeout_ms
        self._pierce_shadow_dom = pierce_shadow_dom
        self._pierce_iframes = pierce_iframes
        self._device_profile = device_profile
        self._max_response_body_bytes = max(1, int(max_response_body_bytes))
        self._allowed_upload_dirs: tuple[Path, ...] | None = (
            tuple(Path(d) for d in allowed_upload_dirs) if allowed_upload_dirs is not None else None
        )
        self._allowed_navigate_origins: tuple[str, ...] | None = (
            tuple(allowed_navigate_origins) if allowed_navigate_origins is not None else None
        )
        self._allowed_navigate_domains: tuple[str, ...] | None = (
            tuple(allowed_navigate_domains) if allowed_navigate_domains is not None else None
        )
        self._owned_context = _owned_context
        self._owned_browser = _owned_browser
        self._owned_playwright = _owned_playwright
        self._closed = False
        self._tracing_active = False
        self._session_start = time.perf_counter()

        self._network_callbacks: list[Callable[[NetworkRecord], None]] = []
        self._console_callbacks: list[Callable[[str], None]] = []
        self._page_error_callbacks: list[Callable[[str], None]] = []
        self._ws_callbacks: list[Callable[[WebSocketMessageRecord], None]] = []
        self._listeners_attached = False
        self._listeners_requested = False

        self._observed_pages: weakref.WeakSet[Any] = weakref.WeakSet()
        self._observed_pages_fallback: dict[int, Any] = {}
        self._observed_page_ids = _WeakPageIdProxy(
            self._observed_pages, self._observed_pages_fallback
        )
        self._observed_websockets: weakref.WeakSet[Any] = weakref.WeakSet()
        self._observed_websockets_fallback: dict[int, Any] = {}
        self._ws_listeners: list[tuple[Any, bool, str, Callable[[Any], None]]] = []
        self._request_start_times: weakref.WeakKeyDictionary[Any, float] = (
            weakref.WeakKeyDictionary()
        )
        self._request_start_times_fallback: dict[int, tuple[Any, float]] = {}
        self._mocked_requests: weakref.WeakSet[Any] = weakref.WeakSet()
        self._mocked_requests_fallback: dict[int, Any] = {}
        self._pending_sse_responses: weakref.WeakKeyDictionary[Any, Any] = (
            weakref.WeakKeyDictionary()
        )
        self._pending_sse_responses_fallback: dict[int, tuple[Any, Any]] = {}
        self._sse_finish_listener_pages: weakref.WeakSet[Any] = weakref.WeakSet()
        self._sse_finish_listener_pages_fallback: dict[int, Any] = {}
        self._spa_init_script_pages: weakref.WeakSet[Any] = weakref.WeakSet()
        self._spa_init_script_pages_fallback: dict[int, Any] = {}
        self._pending_dialog_listener: tuple[Any, Callable[[Any], None], list[bool]] | None = None
        self._registered_routes: list[tuple[Any, Any]] = []
        self._registered_route_targets: list[tuple[Any, Any, Any]] = []

    @property
    def page(self) -> Any:
        return self._page

    @property
    def device_profile(self) -> DeviceProfile | None:
        return self._device_profile

    def _resolve_snapshot_kwargs(
        self,
        *,
        include_screenshot: bool | None,
        annotate_som: bool | None,
        max_elements: int | None,
        pierce_shadow_dom: bool | None,
        pierce_iframes: bool | None,
        screenshot_mode: str | None,
    ) -> dict[str, Any]:
        resolved_screenshot = (
            self._include_screenshots if include_screenshot is None else include_screenshot
        )
        if screenshot_mode in ("none", "off") and include_screenshot is None:
            resolved_screenshot = False
        resolved_som = self._annotate_som if annotate_som is None else annotate_som
        if not resolved_screenshot and annotate_som is None:
            resolved_som = False
        return {
            "annotate_som": resolved_som,
            "max_elements": self._max_elements
            if max_elements is None
            else max(1, int(max_elements)),
            "include_screenshot": resolved_screenshot,
            "pierce_shadow_dom": self._pierce_shadow_dom
            if pierce_shadow_dom is None
            else bool(pierce_shadow_dom),
            "pierce_iframes": self._pierce_iframes
            if pierce_iframes is None
            else bool(pierce_iframes),
        }

    def attach_observer(
        self,
        *,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
        on_ws_message: Callable[[WebSocketMessageRecord], None] | None = None,
    ) -> None:
        """Register deterministic runtime observers on the Playwright page."""
        if on_network is not None:
            self._network_callbacks.append(on_network)
        if on_console_error is not None:
            self._console_callbacks.append(on_console_error)
        if on_page_error is not None:
            self._page_error_callbacks.append(on_page_error)
        if on_ws_message is not None:
            self._ws_callbacks.append(on_ws_message)
        self._listeners_requested = True
        if self._listeners_attached or self._page is None:
            return
        self._listeners_attached = True
        self._attach_page_listeners(self._page)

    def detach_observer(
        self,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
        on_ws_message: Callable[[WebSocketMessageRecord], None] | None = None,
        *,
        remove_listeners: bool = False,
    ) -> None:
        """Unregister previously attached observer callbacks and optionally detach all page listeners."""
        if on_network is not None:
            self._network_callbacks[:] = [cb for cb in self._network_callbacks if cb != on_network]
        if on_console_error is not None:
            self._console_callbacks[:] = [
                cb for cb in self._console_callbacks if cb != on_console_error
            ]
        if on_page_error is not None:
            self._page_error_callbacks[:] = [
                cb for cb in self._page_error_callbacks if cb != on_page_error
            ]
        if on_ws_message is not None:
            self._ws_callbacks[:] = [cb for cb in self._ws_callbacks if cb != on_ws_message]
        if remove_listeners:
            self.detach_listeners()

    def _on_detach_extra(self) -> None:
        """Optional subclass hook invoked during `detach_listeners()`."""

    def _handle_response(self, response: Any) -> None:
        raise NotImplementedError

    def _handle_request_finished(self, request: Any) -> None:
        raise NotImplementedError

    def detach_listeners(self) -> None:
        """Idempotently detach all page, WebSocket, SSE, and dialog listeners cleanly."""
        pages: list[Any] = []
        seen_ids: set[int] = set()
        for cand in (
            self._page,
            *list(self._observed_pages),
            *list(self._observed_pages_fallback.values()),
        ):
            if cand is not None and id(cand) not in seen_ids:
                seen_ids.add(id(cand))
                pages.append(cand)

        pairs: tuple[tuple[str, Callable[[Any], None]], ...] = (
            ("request", self._handle_request),
            ("response", self._handle_response),
            ("requestfailed", self._handle_request_failed),
            ("console", self._handle_console),
            ("pageerror", self._handle_page_error),
            ("websocket", self._handle_websocket),
        )
        for page in pages:
            for ev, handler in pairs:
                _remove_event_listener(page, ev, handler)

        ws_listeners = list(self._ws_listeners)
        self._ws_listeners.clear()
        for ws_ref, is_weak, ev, handler in ws_listeners:
            ws_obj = ws_ref() if is_weak else ws_ref
            if ws_obj is not None:
                _remove_event_listener(ws_obj, ev, handler)

        self._detach_sse_finish_listeners()
        self._pending_sse_responses.clear()
        self._pending_sse_responses_fallback.clear()
        self._clear_pending_dialog_listener()
        self._on_detach_extra()

        self._listeners_attached = False
        self._observed_pages.clear()
        self._observed_pages_fallback.clear()
        self._observed_websockets.clear()
        self._observed_websockets_fallback.clear()
        self._request_start_times.clear()
        self._request_start_times_fallback.clear()
        self._mocked_requests.clear()
        self._mocked_requests_fallback.clear()

    def _mark_observed(
        self, obj: Any, weak_set: weakref.WeakSet[Any], fallback: dict[int, Any]
    ) -> bool:
        return _mark_observed_obj(obj, weak_set, fallback)

    def _record_request_start(self, request: Any, ts: float) -> None:
        _record_weak_entry(
            request, ts, self._request_start_times, self._request_start_times_fallback
        )

    def _pop_request_start(self, request: Any) -> float | None:
        return _pop_weak_entry(
            request, self._request_start_times, self._request_start_times_fallback
        )

    def _mark_request_mocked(self, request: Any) -> None:
        if request is not None:
            _mark_observed_obj(request, self._mocked_requests, self._mocked_requests_fallback)

    def _consume_mocked_request(self, request: Any) -> bool:
        if request is None:
            return False
        try:
            if request in self._mocked_requests:
                self._mocked_requests.discard(request)
                return True
            return False
        except TypeError:
            if self._mocked_requests_fallback.get(id(request)) is request:
                self._mocked_requests_fallback.pop(id(request), None)
                return True
            return False

    def _clear_pending_dialog_listener(self) -> None:
        pending = self._pending_dialog_listener
        self._pending_dialog_listener = None
        if pending is None:
            return
        dialog_page, handler, cancelled = pending
        cancelled[0] = True
        _remove_event_listener(dialog_page, "dialog", handler)

    def _ensure_sse_finish_listener(self, page: Any) -> None:
        if page is None or not callable(getattr(page, "on", None)):
            return
        if _mark_observed_obj(
            page, self._sse_finish_listener_pages, self._sse_finish_listener_pages_fallback
        ):
            page.on("requestfinished", self._handle_request_finished)

    def _detach_sse_finish_listeners(self) -> None:
        pages = list(self._sse_finish_listener_pages) + list(
            self._sse_finish_listener_pages_fallback.values()
        )
        self._sse_finish_listener_pages.clear()
        self._sse_finish_listener_pages_fallback.clear()
        for page in pages:
            _remove_event_listener(page, "requestfinished", self._handle_request_finished)

    def _resolve_response_page(self, response: Any, request: Any) -> Any:
        for obj in (response, request):
            if obj is None:
                continue
            with contextlib.suppress(Exception):
                frame = getattr(obj, "frame", None)
                if callable(frame) and not inspect.iscoroutinefunction(frame):
                    frame = frame()
                page = getattr(frame, "page", None) if frame is not None else None
                if callable(page) and not inspect.iscoroutinefunction(page):
                    page = page()
                if page is not None:
                    return page
        return self._page

    def _track_pending_sse_response(self, request: Any, response: Any) -> None:
        if request is None or not self._ws_callbacks:
            return
        _record_weak_entry(
            request, response, self._pending_sse_responses, self._pending_sse_responses_fallback
        )
        self._ensure_sse_finish_listener(self._resolve_response_page(response, request))

    def _pop_pending_sse_response(self, request: Any) -> Any | None:
        res = _pop_weak_entry(
            request, self._pending_sse_responses, self._pending_sse_responses_fallback
        )
        if not self._pending_sse_responses and not self._pending_sse_responses_fallback:
            self._detach_sse_finish_listeners()
        return res

    def _attach_page_listeners(self, page: Any) -> None:
        if not _mark_observed_obj(page, self._observed_pages, self._observed_pages_fallback):
            return
        on_fn = getattr(page, "on", None)
        if not callable(on_fn):
            return
        on_fn("request", self._handle_request)
        on_fn("response", self._handle_response)
        on_fn("requestfailed", self._handle_request_failed)
        on_fn("console", self._handle_console)
        on_fn("pageerror", self._handle_page_error)
        on_fn("websocket", self._handle_websocket)

    def _handle_request(self, request: Any) -> None:
        self._record_request_start(request, time.perf_counter())

    def _emit_sse_frames(self, url: str, raw_text: str) -> None:
        if not self._ws_callbacks or not raw_text:
            return
        redact = self._redact_observed_records
        safe_url = redact_url(url) if redact else url
        for frame in parse_sse_frames(raw_text):
            parsed = _parse_sse_payload(frame.data)
            record = WebSocketMessageRecord(
                url=safe_url,
                direction="received",
                payload=redact_body(parsed) if redact else parsed,
                raw_text=redact_inline_secrets(frame.data) if redact else frame.data,
                event_type=frame.event or "sse",
            )
            for cb in list(self._ws_callbacks):
                cb(record)

    def _handle_request_failed(self, request: Any) -> None:
        self._pop_pending_sse_response(request)
        if not self._network_callbacks:
            return
        try:
            if self._consume_mocked_request(request):
                self._pop_request_start(request)
                return
            now = time.perf_counter()
            start = self._pop_request_start(request)
            duration_ms = (now - start) * 1000.0 if start is not None else 0.0
            started_offset_ms = max(
                0.0, ((start if start is not None else now) - self._session_start) * 1000.0
            )
            failure = getattr(request, "failure", None)
            raw_failure_text = str(failure) if failure else "request failed"
            raw_url = str(getattr(request, "url", "") or "")
            raw_req_headers = _safe_raw_headers(request)
            req_body = _extract_request_body(
                request, raw_req_headers, max_bytes=self._max_response_body_bytes
            )
            record = build_failed_network_record(
                request=request,
                raw_url=raw_url,
                raw_req_headers=raw_req_headers,
                req_body=req_body,
                raw_failure_text=raw_failure_text,
                duration_ms=duration_ms,
                started_offset_ms=started_offset_ms,
                redact=self._redact_observed_records,
            )
        except Exception as exc:
            _LOGGER.debug("Ignoring error while recording failed Playwright request: %s", exc)
            return
        for cb in list(self._network_callbacks):
            cb(record)

    def _handle_console(self, message: Any) -> None:
        if not self._console_callbacks:
            return
        rendered = extract_console_error_text(message, redact=self._redact_observed_records)
        if rendered is None:
            return
        for cb in list(self._console_callbacks):
            cb(rendered)

    def _handle_page_error(self, error: Any) -> None:
        if not self._page_error_callbacks:
            return
        rendered = (
            redact_inline_secrets(str(error)) if self._redact_observed_records else str(error)
        )
        for cb in list(self._page_error_callbacks):
            cb(rendered)

    def _track_ws_listener(self, ws: Any, event_name: str, handler: Callable[[Any], None]) -> None:
        if len(self._ws_listeners) >= 2000:
            self._ws_listeners = [e for e in self._ws_listeners if not (e[1] and e[0]() is None)]
        try:
            self._ws_listeners.append((weakref.ref(ws), True, event_name, handler))
        except TypeError:
            self._ws_listeners.append((ws, False, event_name, handler))

    def _handle_websocket(self, ws: Any) -> None:
        if not _mark_observed_obj(
            ws, self._observed_websockets, self._observed_websockets_fallback
        ):
            return
        ws_url = str(getattr(ws, "url", "") or "")

        def _emit(direction: str, raw_frame: Any) -> None:
            if not self._ws_callbacks:
                return
            record = build_ws_message_record(
                ws_url, direction, raw_frame, redact=self._redact_observed_records
            )
            for cb in list(self._ws_callbacks):
                cb(record)

        def _on_framesent(frame: Any) -> None:
            _emit("sent", frame)

        def _on_framereceived(frame: Any) -> None:
            _emit("received", frame)

        ws_on = getattr(ws, "on", None)
        if callable(ws_on):
            ws_on("framesent", _on_framesent)
            ws_on("framereceived", _on_framereceived)
            self._track_ws_listener(ws, "framesent", _on_framesent)
            self._track_ws_listener(ws, "framereceived", _on_framereceived)
