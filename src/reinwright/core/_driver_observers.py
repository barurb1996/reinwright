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
    _pop_weak_entry,
    _read_response_text_safely,
    _record_weak_entry,
    _remove_event_listener,
    _safe_raw_headers,
    _should_capture_body,
    _WeakPageIdProxy,
    build_failed_network_record,
    build_response_network_record,
    decode_body_text,
    extract_console_error_text,
)
from reinwright.core._driver_security import _NO_BODY_HTTP_STATUSES, MAX_RESPONSE_BODY_BYTES
from reinwright.redaction import redact_body, redact_inline_secrets
from reinwright.types import DeviceProfile, NetworkRecord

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
        lock: Any | None = None,
    ) -> None:
        raw_text = decode_body_text(raw_val, self.max_response_body_bytes)
        if raw_text is None:
            return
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
        record: NetworkRecord | Sequence[NetworkRecord] | None,
        content_type: str,
        resp_headers: Mapping[str, str],
        *,
        lock: Any | None = None,
    ) -> None:
        raw_cl = resp_headers.get("content-length", "").strip()
        if raw_cl.isdigit() and int(raw_cl) > self.max_response_body_bytes:
            return
        text_fn = getattr(response, "text", None)
        if not callable(text_fn):
            return
        targets = (
            ()
            if record is None
            else (record,)
            if isinstance(record, NetworkRecord)
            else tuple(record)
        )

        def _handle_raw(raw_val: Any) -> None:
            for target in targets:
                self.apply_body_to_record(raw_val, target, content_type, lock=lock)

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


def _build_observed_response_record(
    response: Any,
    *,
    request: Any,
    start: float | None,
    session_start: float,
    max_bytes: int,
    read_sync_body: bool = False,
    scan_secrets: bool = False,
    redact: bool = True,
) -> tuple[NetworkRecord, int, str, dict[str, str]]:
    """Build a redacted `NetworkRecord` and metadata tuple from a Playwright response event."""
    raw_resp_headers = _safe_raw_headers(response)
    content_type = raw_resp_headers.get("content-type", "").lower()
    raw_url = str(getattr(response, "url", "") or getattr(request, "url", "") or "")
    status = int(getattr(response, "status", 200))
    now = time.perf_counter()
    duration_ms = (now - start) * 1000.0 if start is not None else 0.0
    started_offset_ms = max(0.0, ((start if start is not None else now) - session_start) * 1000.0)
    raw_req_headers = _safe_raw_headers(request) if request is not None else {}
    response_body: Any = None
    if (
        read_sync_body
        and status not in _NO_BODY_HTTP_STATUSES
        and _should_capture_body(status, content_type, scan_secrets=scan_secrets)
    ):
        raw_text = _read_response_text_safely(
            response, resp_headers=raw_resp_headers, max_bytes=max_bytes
        )
        if raw_text is not None:
            response_body = _parse_response_body_text(raw_text, content_type)
    req_body = (
        _extract_request_body(request, raw_req_headers, max_bytes=max_bytes)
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
        response_body=response_body,
        duration_ms=duration_ms,
        started_offset_ms=started_offset_ms,
        redact=redact,
    )
    return record, status, content_type, raw_resp_headers


def _build_observed_failed_record(
    request: Any, *, start: float | None, session_start: float, max_bytes: int, redact: bool = True
) -> NetworkRecord:
    """Build a failed/aborted `NetworkRecord` from a Playwright `requestfailed` event."""
    now = time.perf_counter()
    failure = getattr(request, "failure", None)
    raw_req_headers = _safe_raw_headers(request)
    return build_failed_network_record(
        request=request,
        raw_url=str(getattr(request, "url", "") or ""),
        raw_req_headers=raw_req_headers,
        req_body=_extract_request_body(request, raw_req_headers, max_bytes=max_bytes),
        raw_failure_text=str(failure) if failure else "request failed",
        duration_ms=(now - start) * 1000.0 if start is not None else 0.0,
        started_offset_ms=max(
            0.0, ((start if start is not None else now) - session_start) * 1000.0
        ),
        redact=redact,
    )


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
        self._listeners_attached = False
        self._listeners_requested = False

        self._observed_pages: weakref.WeakSet[Any] = weakref.WeakSet()
        self._observed_pages_fallback: dict[int, Any] = {}
        self._observed_page_ids = _WeakPageIdProxy(
            self._observed_pages, self._observed_pages_fallback
        )
        self._request_start_times: weakref.WeakKeyDictionary[Any, float] = (
            weakref.WeakKeyDictionary()
        )
        self._request_start_times_fallback: dict[int, tuple[Any, float]] = {}
        self._mocked_requests: weakref.WeakSet[Any] = weakref.WeakSet()
        self._mocked_requests_fallback: dict[int, Any] = {}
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
    ) -> None:
        """Register deterministic runtime observers on the Playwright page."""
        if on_network is not None:
            self._network_callbacks.append(on_network)
        if on_console_error is not None:
            self._console_callbacks.append(on_console_error)
        if on_page_error is not None:
            self._page_error_callbacks.append(on_page_error)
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
        if remove_listeners:
            self.detach_listeners()

    def _on_detach_extra(self) -> None:
        """Optional subclass hook invoked during `detach_listeners()`."""

    def _handle_response(self, response: Any) -> None:
        raise NotImplementedError

    def detach_listeners(self) -> None:
        """Idempotently detach all page and dialog listeners cleanly."""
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
        )
        for page in pages:
            for ev, handler in pairs:
                _remove_event_listener(page, ev, handler)

        self._clear_pending_dialog_listener()
        self._on_detach_extra()

        self._listeners_attached = False
        self._observed_pages.clear()
        self._observed_pages_fallback.clear()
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

    def _handle_request(self, request: Any) -> None:
        self._record_request_start(request, time.perf_counter())

    def _handle_request_failed(self, request: Any) -> None:
        if not self._network_callbacks:
            return
        try:
            if self._consume_mocked_request(request):
                self._pop_request_start(request)
                return
            record = _build_observed_failed_record(
                request,
                start=self._pop_request_start(request),
                session_start=self._session_start,
                max_bytes=self._max_response_body_bytes,
                redact=self._redact_observed_records,
            )
        except Exception as exc:
            _LOGGER.debug("Ignoring error while recording failed Playwright request: %s", exc)
            return
        for cb in list(self._network_callbacks):
            cb(record)

    def _emit_telemetry(self, callbacks: Sequence[Callable[[str], None]], raw: str) -> None:
        safe = redact_inline_secrets(raw) if self._redact_observed_records else raw
        for cb in list(callbacks):
            owner = getattr(cb, "__self__", None)
            cb(raw if getattr(owner, "_accepts_raw_telemetry", False) is True else safe)

    def _handle_console(self, message: Any) -> None:
        if (
            self._console_callbacks
            and (raw := extract_console_error_text(message, redact=False)) is not None
        ):
            self._emit_telemetry(self._console_callbacks, raw)

    def _handle_page_error(self, error: Any) -> None:
        if self._page_error_callbacks:
            self._emit_telemetry(self._page_error_callbacks, str(error))
