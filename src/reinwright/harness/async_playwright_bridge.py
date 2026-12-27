"""Lightweight Zero-Trust drop-in bridge for ``playwright.async_api.Page`` objects.

Attaches Reinwright's deterministic runtime observers (HTTP responses, failed
requests, ``console.error``, uncaught ``pageerror``, and WebSocket frames) onto
any existing async Playwright ``Page`` — with zero LLM calls, ``$0.00`` token
cost, zero eager ``playwright`` imports, and zero browser ownership (never
launches or closes the caller's page, context, or browser).
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import inspect
import json
import re
import time
import weakref
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any, Literal

from reinwright.redaction import (
    redact_body,
    redact_headers,
    redact_inline_secrets,
    redact_text,
    redact_url,
)
from reinwright.types import NetworkRecord, WebSocketMessageRecord

if TYPE_CHECKING:
    from reinwright.harness.assertions import AssertionHarness
    from reinwright.harness.async_harness import AsyncAssertionHarness

MAX_RESPONSE_BODY_BYTES: int = 1024 * 1024  # 1 MiB cap for async body capture
_GQL_OP_RE = re.compile(r"\b(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)")
_NO_BODY_STATUSES = frozenset({204, 301, 302, 303, 304, 307, 308})
_EXTENDED_TEXT_CONTENT_TYPES = ("text/html", "xml", "javascript", "ecmascript")


def _should_capture_body(status: int, content_type: str, *, scan_secrets: bool) -> bool:
    if status in _NO_BODY_STATUSES or "text/event-stream" in content_type:
        return False
    if "json" in content_type or "text/plain" in content_type:
        return True
    return (status >= 400 or scan_secrets) and any(tok in content_type for tok in _EXTENDED_TEXT_CONTENT_TYPES)


def _harness_scans_secrets(harness: Any) -> bool:
    inv = getattr(harness, "invariant_config", None) or getattr(getattr(harness, "_sync", None), "invariant_config", None)
    return bool(getattr(inv, "no_secret_leaks", False))


def _safe_raw_headers(obj: Any) -> dict[str, str]:
    """Return raw lowercased header dict from a Playwright request/response without raising."""
    if obj is None:
        return {}
    try:
        raw = obj.headers
        if callable(raw) and not inspect.iscoroutinefunction(raw):
            raw = raw()
        if isinstance(raw, Mapping):
            return {str(k).lower(): str(v) for k, v in raw.items()}
    except Exception:
        return {}
    return {}


def _safe_parse_json(raw: str | None) -> Any:
    if raw is None or raw == "":
        return None
    try:
        return json.loads(raw)
    except Exception:
        return raw[:4000]


def _extract_request_body(
    request: Any,
    raw_headers: Mapping[str, str],
    *,
    max_bytes: int = MAX_RESPONSE_BODY_BYTES,
) -> Any:
    if request is None:
        return None
    try:
        post_data = request.post_data
    except Exception:
        return None
    if post_data is None:
        return None
    if isinstance(post_data, (bytes, bytearray)):
        if len(post_data) > max_bytes:
            return None
        post_data = bytes(post_data).decode("utf-8", errors="replace")
    elif isinstance(post_data, str) and (
        len(post_data) > max_bytes
        or (len(post_data) * 4 > max_bytes and len(post_data.encode("utf-8")) > max_bytes)
    ):
        return None
    content_type = raw_headers.get("content-type", "").lower()
    if "json" in content_type or post_data.lstrip().startswith(("{", "[")):
        return _safe_parse_json(post_data)
    return post_data[:4000]


def _extract_graphql_operation(request_body: Any, url: str) -> str | None:
    if not isinstance(request_body, dict) or "query" not in request_body:
        return None
    op_name = request_body.get("operationName")
    if isinstance(op_name, str) and op_name.strip():
        return op_name.strip()
    query = request_body.get("query")
    if isinstance(query, str):
        match = _GQL_OP_RE.search(query)
        if match:
            return match.group(1)
    if "graphql" in url.lower():
        return "anonymous"
    return None


def _decode_ws_frame(raw_frame: Any) -> tuple[str, Any]:
    data = getattr(raw_frame, "payload", raw_frame)
    if isinstance(data, dict) and "payload" in data and len(data) == 1:
        data = data["payload"]
    if isinstance(data, (bytes, bytearray)):
        raw_text = bytes(data).decode("utf-8", errors="replace")
    elif data is None:
        raw_text = ""
    else:
        raw_text = str(data)
    parsed: Any = raw_text
    stripped = raw_text.lstrip()
    if stripped.startswith(("{", "[")):
        with contextlib.suppress(Exception):
            parsed = json.loads(raw_text)
    return raw_text, parsed


def _exceeds_byte_limit(raw: str | bytes | bytearray, max_bytes: int) -> bool:
    if max_bytes <= 0:
        return True
    if isinstance(raw, (bytes, bytearray)):
        return len(raw) > max_bytes
    if len(raw) > max_bytes:
        return True
    if len(raw) * 4 <= max_bytes:
        return False
    return len(raw.encode("utf-8")) > max_bytes


def _parse_response_text(raw_text: str, content_type: str) -> Any:
    if "json" in content_type or raw_text.lstrip().startswith(("{", "[")):
        return _safe_parse_json(raw_text)
    return raw_text[:4000]


def _remove_event_listener(target: Any, event_name: str, handler: Callable[[Any], None]) -> None:
    remove_fn = getattr(target, "remove_listener", None)
    if not callable(remove_fn):
        remove_fn = getattr(target, "off", None)
    if callable(remove_fn):
        with contextlib.suppress(Exception):
            remove_fn(event_name, handler)


class AsyncPlaywrightZeroTrustBridge:
    """Zero-Trust runtime observer bridge for ``playwright.async_api.Page``.

    Attaches listeners directly to ``page.on(...)`` for ``request``,
    ``response``, ``requestfailed``, ``console``, ``pageerror``, and
    ``websocket`` events and forwards redacted telemetry synchronously into
    *harness* (either :class:`AssertionHarness` or :class:`AsyncAssertionHarness`).

    Never launches or closes the caller's page, context, or browser.
    """

    def __init__(
        self,
        page: Any,
        harness: AssertionHarness | AsyncAssertionHarness | Any,
        *,
        auto_attach: bool = True,
        max_response_body_bytes: int = MAX_RESPONSE_BODY_BYTES,
    ) -> None:
        if page is None:
            raise ValueError(
                "AsyncPlaywrightZeroTrustBridge requires a non-None Playwright async page."
            )
        if harness is None:
            raise ValueError(
                "AsyncPlaywrightZeroTrustBridge requires a non-None AssertionHarness."
            )

        self._page = page
        self._harness: Any = harness
        self._max_response_body_bytes = max(1, int(max_response_body_bytes))
        self._session_start = time.perf_counter()

        self._attached = False
        self._detached = False

        self._request_start_times: weakref.WeakKeyDictionary[Any, float] = weakref.WeakKeyDictionary()
        self._request_start_times_fallback: dict[int, tuple[Any, float]] = {}
        self._observed_websockets: weakref.WeakSet[Any] = weakref.WeakSet()
        self._observed_websockets_fallback: dict[int, Any] = {}
        self._ws_listeners: list[tuple[Any, bool, str, Callable[[Any], None]]] = []
        self._pending_tasks: set[asyncio.Task[Any]] = set()
        if auto_attach:
            self.attach()

    @property
    def page(self) -> Any:
        """The wrapped async Playwright ``Page`` (or page-like object)."""
        return self._page

    @property
    def harness(self) -> Any:
        """The assertion harness receiving observed runtime telemetry."""
        return self._harness

    @property
    def attached(self) -> bool:
        """Return ``True`` while Reinwright observers are actively attached."""
        return self._attached and not self._detached

    def _get_bridge_slot(self) -> Any:
        getter = getattr(self._harness, "get_playwright_bridge", None)
        if callable(getter):
            return getter()
        return getattr(self._harness, "_playwright_bridge", None)

    def _set_bridge_slot(self, bridge: Any | None) -> None:
        setter = getattr(self._harness, "set_playwright_bridge", None)
        if callable(setter):
            setter(bridge)

    def attach(self) -> AsyncPlaywrightZeroTrustBridge:
        """Attach runtime listeners to :attr:`page` idempotently."""
        if self._attached and not self._detached:
            self._set_bridge_slot(self)
            return self

        self._detached = False
        on_fn = getattr(self._page, "on", None)
        if not callable(on_fn):
            raise TypeError(
                "AsyncPlaywrightZeroTrustBridge requires a page object exposing `.on(event, handler)`."
            )

        on_fn("request", self._handle_request)
        on_fn("response", self._handle_response)
        on_fn("requestfailed", self._handle_request_failed)
        on_fn("console", self._handle_console)
        on_fn("pageerror", self._handle_page_error)
        on_fn("websocket", self._handle_websocket)

        self._attached = True
        self._set_bridge_slot(self)
        return self

    def detach(self) -> None:
        """Idempotently remove all Reinwright listeners without ever closing the user's page."""
        if self._detached or not self._attached:
            self._detached = True
            if self._get_bridge_slot() is self:
                self._set_bridge_slot(None)
            return

        try:
            page_listener_pairs: tuple[tuple[str, Callable[[Any], None]], ...] = (
                ("request", self._handle_request),
                ("response", self._handle_response),
                ("requestfailed", self._handle_request_failed),
                ("console", self._handle_console),
                ("pageerror", self._handle_page_error),
                ("websocket", self._handle_websocket),
            )
            for event_name, handler in page_listener_pairs:
                _remove_event_listener(self._page, event_name, handler)

            ws_listeners = list(self._ws_listeners)
            self._ws_listeners.clear()
            for ws_ref, is_weak, event_name, handler in ws_listeners:
                ws_obj = ws_ref() if is_weak else ws_ref
                if ws_obj is not None:
                    _remove_event_listener(ws_obj, event_name, handler)

            for task in list(self._pending_tasks):
                if not task.done():
                    task.cancel()
            self._pending_tasks.clear()

            self._observed_websockets.clear()
            self._observed_websockets_fallback.clear()
            self._request_start_times.clear()
            self._request_start_times_fallback.clear()
        finally:
            if self._get_bridge_slot() is self:
                self._set_bridge_slot(None)
            self._attached = False
            self._detached = True

    async def adrain(self, *, timeout_s: float = 0.5) -> None:
        """Await any in-flight async response-body capture tasks with a bounded timeout."""
        if not self._pending_tasks:
            return
        tasks = [task for task in list(self._pending_tasks) if not task.done()]
        if not tasks:
            self._pending_tasks.clear()
            return
        done, pending = await asyncio.wait(tasks, timeout=max(0.01, float(timeout_s)))
        for task in done:
            with contextlib.suppress(BaseException):
                task.exception()
            self._pending_tasks.discard(task)
        for task in pending:
            task.cancel()
            with contextlib.suppress(BaseException):
                await task
            self._pending_tasks.discard(task)

    async def aclose(self) -> None:
        """Drain pending body-read tasks and detach all listeners without closing :attr:`page`."""
        with contextlib.suppress(Exception):
            await self.adrain()
        self.detach()

    async def __aenter__(self) -> AsyncPlaywrightZeroTrustBridge:
        if not self._attached or self._detached:
            self.attach()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> Literal[False]:
        await self.aclose()
        return False

    # ------------------------------------------------------------------
    # Request timing & WebSocket tracking helpers
    # ------------------------------------------------------------------

    def _record_request_start(self, request: Any, ts: float) -> None:
        if request is None:
            return
        try:
            self._request_start_times[request] = ts
        except TypeError:
            if len(self._request_start_times_fallback) >= 2000:
                oldest_key = next(iter(self._request_start_times_fallback))
                self._request_start_times_fallback.pop(oldest_key, None)
            self._request_start_times_fallback[id(request)] = (request, ts)

    def _pop_request_start(self, request: Any) -> float | None:
        if request is None:
            return None
        try:
            return self._request_start_times.pop(request, None)
        except TypeError:
            entry = self._request_start_times_fallback.get(id(request))
            if entry is not None and entry[0] is request:
                self._request_start_times_fallback.pop(id(request), None)
                return entry[1]
            return None

    def _mark_ws_observed(self, ws: Any) -> bool:
        try:
            if ws in self._observed_websockets:
                return False
            self._observed_websockets.add(ws)
            return True
        except TypeError:
            obj_id = id(ws)
            if self._observed_websockets_fallback.get(obj_id) is ws:
                return False
            if len(self._observed_websockets_fallback) >= 2000:
                oldest_key = next(iter(self._observed_websockets_fallback))
                self._observed_websockets_fallback.pop(oldest_key, None)
            self._observed_websockets_fallback[obj_id] = ws
            return True

    def _track_ws_listener(
        self,
        ws: Any,
        event_name: str,
        handler: Callable[[Any], None],
    ) -> None:
        if len(self._ws_listeners) >= 2000:
            self._ws_listeners = [
                entry for entry in self._ws_listeners if not (entry[1] and entry[0]() is None)
            ]
        try:
            self._ws_listeners.append((weakref.ref(ws), True, event_name, handler))
        except TypeError:
            self._ws_listeners.append((ws, False, event_name, handler))

    def _schedule_body_capture(
        self,
        response: Any,
        record: NetworkRecord,
        content_type: str,
        resp_headers: Mapping[str, str],
    ) -> None:
        raw_cl = resp_headers.get("content-length", "").strip()
        if raw_cl.isdigit() and int(raw_cl) > self._max_response_body_bytes:
            return
        text_fn = getattr(response, "text", None)
        if not callable(text_fn):
            return

        if not inspect.iscoroutinefunction(text_fn):
            try:
                raw_val = text_fn()
            except Exception:
                return
            if inspect.isawaitable(raw_val):
                self._spawn_body_task(raw_val, record, content_type)
                return
            self._apply_body_to_record(raw_val, record, content_type)
            return

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return

        async def _read_body() -> None:
            try:
                raw_val = await text_fn()
            except Exception:
                return
            self._apply_body_to_record(raw_val, record, content_type)

        task = loop.create_task(_read_body())
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)

    def _spawn_body_task(
        self,
        awaitable: Any,
        record: NetworkRecord,
        content_type: str,
    ) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            close_fn = getattr(awaitable, "close", None)
            if callable(close_fn):
                close_fn()
            return

        async def _consume() -> None:
            try:
                raw_val = await awaitable
            except Exception:
                return
            self._apply_body_to_record(raw_val, record, content_type)

        task = loop.create_task(_consume())
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)

    def _apply_body_to_record(
        self,
        raw_val: Any,
        record: NetworkRecord,
        content_type: str,
    ) -> None:
        if isinstance(raw_val, (bytes, bytearray)):
            if _exceeds_byte_limit(raw_val, self._max_response_body_bytes):
                return
            raw_text = bytes(raw_val).decode("utf-8", errors="replace")
        elif isinstance(raw_val, str):
            if _exceeds_byte_limit(raw_val, self._max_response_body_bytes):
                return
            raw_text = raw_val
        else:
            return

        parsed = _parse_response_text(raw_text, content_type)
        lock = getattr(self._harness, "_lock", None)
        if lock is None:
            sync_h = getattr(self._harness, "sync_harness", None)
            lock = getattr(sync_h, "_lock", None)
        ctx = lock if lock is not None else contextlib.nullcontext()
        with ctx:
            record.response_body = redact_body(parsed)
            if record._raw_snapshot is not None:
                record._raw_snapshot["response_body"] = (
                    copy.deepcopy(parsed) if parsed is not None else None
                )

    # ------------------------------------------------------------------
    # Playwright page event handlers
    # ------------------------------------------------------------------

    def _handle_request(self, request: Any) -> None:
        self._record_request_start(request, time.perf_counter())

    def _handle_response(self, response: Any) -> None:
        try:
            request = getattr(response, "request", None)
            now = time.perf_counter()
            start = self._pop_request_start(request)
            duration_ms = (now - start) * 1000.0 if start is not None else 0.0
            started_offset_ms = max(
                0.0, ((start if start is not None else now) - self._session_start) * 1000.0
            )

            raw_url = str(getattr(response, "url", "") or getattr(request, "url", "") or "")
            status = int(getattr(response, "status", 200))
            raw_req_headers = _safe_raw_headers(request)
            raw_resp_headers = _safe_raw_headers(response)
            content_type = raw_resp_headers.get("content-type", "").lower()

            req_body = _extract_request_body(
                request,
                raw_req_headers,
                max_bytes=self._max_response_body_bytes,
            )

            record = NetworkRecord(
                method=str(getattr(request, "method", "GET") or "GET").upper(),
                url=redact_url(raw_url),
                status=status,
                resource_type=str(getattr(request, "resource_type", "") or ""),
                request_headers=redact_headers(raw_req_headers, lowercase_keys=True),
                response_headers=redact_headers(raw_resp_headers, lowercase_keys=True),
                request_body=redact_body(req_body),
                response_body=None,
                failed=False,
                failure_text=None,
                duration_ms=duration_ms,
                started_offset_ms=started_offset_ms,
                graphql_operation=_extract_graphql_operation(req_body, raw_url),
                source="browser",
            ).with_raw_snapshot(
                url=raw_url,
                request_headers=raw_req_headers,
                response_headers=raw_resp_headers,
                request_body=copy.deepcopy(req_body) if req_body is not None else None,
                response_body=None,
                has_request_body=True,
                has_response_body=True,
            )
        except Exception:
            return

        if _should_capture_body(status, content_type, scan_secrets=_harness_scans_secrets(self._harness)):
            self._schedule_body_capture(response, record, content_type, raw_resp_headers)

        self._harness.record_network(record)

    def _handle_request_failed(self, request: Any) -> None:
        try:
            now = time.perf_counter()
            start = self._pop_request_start(request)
            duration_ms = (now - start) * 1000.0 if start is not None else 0.0
            started_offset_ms = max(0.0, ((start if start is not None else now) - self._session_start) * 1000.0)
            failure = getattr(request, "failure", None)
            raw_failure_text = str(failure) if failure else "request failed"
            raw_url = str(getattr(request, "url", "") or "")
            raw_req_headers = _safe_raw_headers(request)
            req_body = _extract_request_body(request, raw_req_headers, max_bytes=self._max_response_body_bytes)
            record = NetworkRecord(
                method=str(getattr(request, "method", "GET") or "GET").upper(),
                url=redact_url(raw_url),
                status=None,
                resource_type=str(getattr(request, "resource_type", "") or ""),
                request_headers=redact_headers(raw_req_headers, lowercase_keys=True),
                response_headers={},
                request_body=redact_body(req_body),
                response_body=None,
                failed=True,
                failure_text=redact_text(raw_failure_text),
                duration_ms=duration_ms,
                started_offset_ms=started_offset_ms,
                graphql_operation=_extract_graphql_operation(req_body, raw_url),
                source="browser",
            ).with_raw_snapshot(
                url=raw_url,
                request_headers=raw_req_headers,
                response_headers={},
                request_body=copy.deepcopy(req_body) if req_body is not None else None,
                response_body=None,
                failure_text=raw_failure_text,
                has_request_body=True,
                has_response_body=True,
                has_failure_text=True,
            )
        except Exception:
            return
        self._harness.record_network(record)

    def _handle_console(self, message: Any) -> None:
        try:
            msg_type = message.type
            if callable(msg_type):
                msg_type = msg_type()
            if str(msg_type).lower() != "error":
                return
            text = message.text
            if callable(text):
                text = text()
            rendered = redact_inline_secrets(str(text))
        except Exception:
            return

        self._harness.record_console_error(rendered)

    def _handle_page_error(self, error: Any) -> None:
        rendered = redact_inline_secrets(str(error))
        self._harness.record_page_error(rendered)

    def _handle_websocket(self, ws: Any) -> None:
        if not self._mark_ws_observed(ws):
            return
        ws_url = redact_url(str(getattr(ws, "url", "") or ""))

        def _emit(direction: str, raw_frame: Any) -> None:
            raw_text, parsed = _decode_ws_frame(raw_frame)
            record = WebSocketMessageRecord(
                url=ws_url,
                direction=direction,
                payload=redact_body(parsed),
                raw_text=redact_inline_secrets(raw_text),
                event_type="websocket",
            )
            record_ws = getattr(self._harness, "record_ws_message", None)
            if callable(record_ws):
                record_ws(record)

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


def attach_async_playwright_page(
    page: Any,
    harness: AssertionHarness | AsyncAssertionHarness | Any,
    *,
    invariants: Mapping[str, Any] | None = None,
    default_invariants: bool = True,
) -> AsyncPlaywrightZeroTrustBridge:
    """Attach an existing async Playwright ``Page`` to *harness* with Zero-Trust observers.

    Args:
        page: Existing ``playwright.async_api.Page`` (or compatible async page mock).
        harness: :class:`AssertionHarness` or :class:`AsyncAssertionHarness` receiving
            redacted runtime events and enforcing deterministic invariants.
        invariants: Optional mapping of keyword arguments forwarded to
            ``harness.invariants(**invariants)``.
        default_invariants: When ``True`` and *invariants* is not provided, ensures
            standard Zero-Trust invariants (``no_5xx``, ``no_page_errors``,
            ``no_console_errors``) remain enabled without overriding any invariants
            already customized by the caller.

    Returns:
        The active :class:`AsyncPlaywrightZeroTrustBridge` (never owns or closes *page*).
    """
    getter = getattr(harness, "get_playwright_bridge", None)
    existing = getter() if callable(getter) else None
    if isinstance(existing, AsyncPlaywrightZeroTrustBridge) and existing.page is page:
        bridge = existing
        if not bridge.attached:
            bridge.attach()
    else:
        if existing is not None:
            detach_fn = getattr(existing, "detach", None)
            if callable(detach_fn):
                detach_fn()
        bridge = AsyncPlaywrightZeroTrustBridge(page, harness, auto_attach=True)

    if invariants:
        harness.invariants(**dict(invariants))
    elif default_invariants:
        ensure_fn = getattr(harness, "ensure_default_invariants", None)
        if callable(ensure_fn):
            ensure_fn(
                no_5xx=True,
                no_page_errors=True,
                no_console_errors=True,
            )

    return bridge


__all__ = [
    "AsyncPlaywrightZeroTrustBridge",
    "attach_async_playwright_page",
]
