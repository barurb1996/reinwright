"""Shared pure parsers, record builders, target geometry, and weakref helpers for Playwright drivers & bridges."""

from __future__ import annotations

import contextlib
import copy
import inspect
import json
import logging
import re
import weakref
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from reinwright.core._driver_security import (
    _EXTENDED_TEXT_CONTENT_TYPES,
    _NO_BODY_HTTP_STATUSES,
    MAX_RESPONSE_BODY_BYTES,
)
from reinwright.core.grounding import draw_action_marker
from reinwright.redaction import (
    redact_body,
    redact_headers,
    redact_inline_secrets,
    redact_text,
    redact_url,
)
from reinwright.types import (
    AgentAction,
    ElementMark,
    MockRouteConfig,
    NetworkRecord,
    PageSnapshot,
    WebSocketMessageRecord,
)

_LOGGER = logging.getLogger("reinwright.core.driver")
_GQL_OP_RE = re.compile(r"\b(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)")


def _safe_parse_json(raw: str | None) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except Exception:
        return raw[:4000]


def _redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return redact_headers(headers, lowercase_keys=True)


def _safe_raw_headers(obj: Any) -> dict[str, str]:
    """Return lowercased unredacted HTTP headers dict without ever raising or awaiting."""
    if obj is None:
        return {}
    try:
        raw = obj.headers
        if callable(raw) and not inspect.iscoroutinefunction(raw):
            raw = raw()
        if isinstance(raw, Mapping):
            return {str(k).lower(): str(v) for k, v in raw.items()}
    except Exception as exc:
        _LOGGER.debug("Failed to extract raw headers from %s: %s", type(obj).__name__, exc)
    return {}


def _safe_headers(obj: Any) -> dict[str, str]:
    raw = _safe_raw_headers(obj)
    return _redact_headers(raw) if raw else {}


def _exceeds_byte_limit(raw: str | bytes | bytearray, max_bytes: int) -> bool:
    if max_bytes <= 0:
        return True
    if isinstance(raw, (bytes, bytearray)):
        return len(raw) > max_bytes
    return len(raw) > max_bytes or (
        len(raw) * 4 > max_bytes and len(raw.encode("utf-8")) > max_bytes
    )


def decode_body_text(raw_val: Any, max_bytes: int) -> str | None:
    """Decode bytes/str payload up to `max_bytes`, returning `None` if unsupported or oversized."""
    if isinstance(raw_val, (bytes, bytearray)):
        if _exceeds_byte_limit(raw_val, max_bytes):
            return None
        return bytes(raw_val).decode("utf-8", errors="replace")
    if isinstance(raw_val, str):
        if _exceeds_byte_limit(raw_val, max_bytes):
            return None
        return raw_val
    return None


def _extract_request_body(
    request: Any,
    raw_headers: Mapping[str, str] | None = None,
    *,
    max_bytes: int = MAX_RESPONSE_BODY_BYTES,
) -> Any:
    """Safely read and parse an outgoing Playwright request's post body."""
    if request is None:
        return None
    try:
        post_data = request.post_data
    except Exception:
        return None
    if post_data is None:
        return None
    decoded = decode_body_text(post_data, max_bytes)
    if decoded is None:
        return None
    headers = raw_headers if raw_headers is not None else _safe_raw_headers(request)
    content_type = headers.get("content-type", "").lower()
    if "json" in content_type or decoded.lstrip().startswith(("{", "[")):
        return _safe_parse_json(decoded)
    return decoded[:4000]


def _extract_graphql_operation(request_body: Any, url: str) -> str | None:
    if not isinstance(request_body, dict) or "query" not in request_body:
        return None
    op_name = request_body.get("operationName")
    if isinstance(op_name, str) and op_name.strip():
        return op_name.strip()
    query = request_body.get("query")
    if isinstance(query, str) and (match := _GQL_OP_RE.search(query)):
        return match.group(1)
    return "anonymous" if "graphql" in url.lower() else None


def _compile_route_pattern(url_pattern: str) -> str | re.Pattern[str]:
    if url_pattern.startswith("regex:"):
        return re.compile(url_pattern[6:])
    if any(ch in url_pattern for ch in ("*", "?", "://")):
        return url_pattern
    if url_pattern.startswith("/"):
        return f"**{url_pattern}*"
    return f"**/*{url_pattern}*"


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
    if raw_text.lstrip().startswith(("{", "[")):
        with contextlib.suppress(Exception):
            parsed = json.loads(raw_text)
    return raw_text, parsed


@dataclass(frozen=True)
class SSEFrame:
    """Single parsed RFC 8895 / WHATWG Server-Sent Events frame."""

    data: str
    event: str | None = None
    event_id: str | None = None
    retry_ms: int | None = None


def _parse_sse_payload(data: str) -> Any:
    if not data.strip():
        return data
    try:
        return json.loads(data)
    except (json.JSONDecodeError, ValueError):
        return data


def parse_sse_frames(raw_text: str) -> list[SSEFrame]:
    """Parse an RFC 8895 / WHATWG `text/event-stream` payload into structured SSE frames."""
    if not raw_text:
        return []
    normalized = raw_text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    frames: list[SSEFrame] = []
    event_name: str | None = None
    data_lines: list[str] = []
    event_id: str | None = None
    retry_ms: int | None = None

    def _flush() -> None:
        nonlocal event_name, data_lines, retry_ms
        if data_lines:
            frames.append(
                SSEFrame(
                    data="\n".join(data_lines),
                    event=event_name or None,
                    event_id=event_id,
                    retry_ms=retry_ms,
                )
            )
        event_name = None
        data_lines = []
        retry_ms = None

    for line in normalized.split("\n"):
        if line == "":
            _flush()
            continue
        if line.startswith(":"):
            continue
        if ":" in line:
            field, value = line.split(":", 1)
            if value.startswith(" "):
                value = value[1:]
        else:
            field, value = line, ""
        if field == "event":
            event_name = value
        elif field == "data":
            data_lines.append(value)
        elif field == "id":
            if "\x00" not in value:
                event_id = value
        elif field == "retry" and value.isdigit():
            retry_ms = int(value)
    if data_lines:
        _flush()
    return frames


def _is_open_sse_response(response: Any, resp_headers: Mapping[str, str]) -> bool:
    content_type = resp_headers.get("content-type", "").lower()
    if content_type and "text/event-stream" not in content_type:
        return False
    if getattr(response, "is_open", False) or getattr(response, "streaming", False):
        return True
    if callable(getattr(response, "finished", None)) and not getattr(
        response, "_reinwright_finished", False
    ):
        return True
    transfer_encoding = resp_headers.get("transfer-encoding", "").lower()
    return "chunked" in transfer_encoding and "content-length" not in resp_headers


def _should_capture_body(status: int, content_type: str, *, scan_secrets: bool = False) -> bool:
    if status in _NO_BODY_HTTP_STATUSES or "text/event-stream" in content_type:
        return False
    if "json" in content_type or "text/plain" in content_type:
        return True
    return (status >= 400 or scan_secrets) and any(
        tok in content_type for tok in _EXTENDED_TEXT_CONTENT_TYPES
    )


def _parse_response_body_text(raw_text: str, content_type: str) -> Any:
    if "json" in content_type or raw_text.lstrip().startswith(("{", "[")):
        return _safe_parse_json(raw_text)
    return raw_text[:4000]


def _read_response_text_safely(
    response: Any,
    *,
    resp_headers: Mapping[str, str] | None = None,
    max_bytes: int = MAX_RESPONSE_BODY_BYTES,
) -> str | None:
    if resp_headers is not None:
        raw_cl = resp_headers.get("content-length", "").strip()
        if raw_cl.isdigit() and int(raw_cl) > max_bytes:
            return None
    try:
        for attr in ("text", "body"):
            fn = getattr(response, attr, None)
            if callable(fn):
                return decode_body_text(fn(), max_bytes)
    except Exception:
        return None
    return None


def _build_mock_route_fulfillment(
    config: MockRouteConfig,
) -> tuple[dict[str, str], str, Any, dict[str, str]]:
    resp_headers = {str(k): str(v) for k, v in config.headers.items()}
    if config.json_body is not None:
        body_str = json.dumps(config.json_body)
        if not any(k.lower() == "content-type" for k in resp_headers):
            resp_headers["content-type"] = "application/json"
        resp_body: Any = config.json_body
    else:
        body_str = config.body if config.body is not None else ""
        resp_body = _safe_parse_json(body_str) if body_str else None
    return resp_headers, body_str, resp_body, _redact_headers(resp_headers)


# ---------------------------------------------------------------------------
# Shared Playwright NetworkRecord / WebSocket / Console builders
# ---------------------------------------------------------------------------


def build_response_network_record(
    *,
    request: Any,
    raw_url: str,
    status: int,
    raw_req_headers: Mapping[str, str],
    raw_resp_headers: Mapping[str, str],
    req_body: Any,
    response_body: Any = None,
    duration_ms: float = 0.0,
    started_offset_ms: float = 0.0,
    source: str = "browser",
    redact: bool = True,
) -> NetworkRecord:
    """Build a Playwright `NetworkRecord` (optionally redacted with `_raw_snapshot`)."""
    method = str(getattr(request, "method", "GET") or "GET").upper()
    resource_type = str(getattr(request, "resource_type", "") or "")
    gql_op = _extract_graphql_operation(req_body, raw_url)
    red_req_h = _redact_headers(raw_req_headers)
    red_resp_h = _redact_headers(raw_resp_headers)
    if not redact:
        return NetworkRecord(
            method=method,
            url=raw_url,
            status=status,
            resource_type=resource_type,
            request_headers=red_req_h,
            response_headers=red_resp_h,
            request_body=req_body,
            response_body=response_body,
            failed=False,
            failure_text=None,
            duration_ms=duration_ms,
            started_offset_ms=started_offset_ms,
            graphql_operation=gql_op,
            source=source,
        )
    return NetworkRecord(
        method=method,
        url=redact_url(raw_url),
        status=status,
        resource_type=resource_type,
        request_headers=red_req_h,
        response_headers=red_resp_h,
        request_body=redact_body(req_body),
        response_body=redact_body(response_body),
        failed=False,
        failure_text=None,
        duration_ms=duration_ms,
        started_offset_ms=started_offset_ms,
        graphql_operation=gql_op,
        source=source,
    ).with_raw_snapshot(
        url=raw_url,
        request_headers=dict(raw_req_headers),
        response_headers=dict(raw_resp_headers),
        request_body=copy.deepcopy(req_body) if req_body is not None else None,
        response_body=copy.deepcopy(response_body) if response_body is not None else None,
        has_request_body=True,
        has_response_body=True,
    )


def build_failed_network_record(
    *,
    request: Any,
    raw_url: str,
    raw_req_headers: Mapping[str, str],
    req_body: Any,
    raw_failure_text: str,
    duration_ms: float = 0.0,
    started_offset_ms: float = 0.0,
    source: str = "browser",
    method_override: str | None = None,
    resource_type_override: str | None = None,
    redact: bool = True,
) -> NetworkRecord:
    """Build a failed/aborted Playwright `NetworkRecord`."""
    method = method_override or str(getattr(request, "method", "GET") or "GET").upper()
    resource_type = (
        resource_type_override
        if resource_type_override is not None
        else str(getattr(request, "resource_type", "") or "")
    )
    gql_op = _extract_graphql_operation(req_body, raw_url)
    red_req_h = _redact_headers(raw_req_headers)
    if not redact:
        return NetworkRecord(
            method=method,
            url=raw_url,
            status=None,
            resource_type=resource_type,
            request_headers=red_req_h,
            response_headers={},
            request_body=req_body,
            response_body=None,
            failed=True,
            failure_text=raw_failure_text,
            duration_ms=duration_ms,
            started_offset_ms=started_offset_ms,
            graphql_operation=gql_op,
            source=source,
        )
    return NetworkRecord(
        method=method,
        url=redact_url(raw_url),
        status=None,
        resource_type=resource_type,
        request_headers=red_req_h,
        response_headers={},
        request_body=redact_body(req_body),
        response_body=None,
        failed=True,
        failure_text=redact_text(raw_failure_text),
        duration_ms=duration_ms,
        started_offset_ms=started_offset_ms,
        graphql_operation=gql_op,
        source=source,
    ).with_raw_snapshot(
        url=raw_url,
        request_headers=dict(raw_req_headers),
        response_headers={},
        request_body=copy.deepcopy(req_body) if req_body is not None else None,
        response_body=None,
        failure_text=raw_failure_text,
        has_request_body=True,
        has_response_body=True,
        has_failure_text=True,
    )


def build_ws_message_record(
    ws_url: str, direction: str, raw_frame: Any, *, redact: bool = True
) -> WebSocketMessageRecord:
    raw_text, parsed = _decode_ws_frame(raw_frame)
    return WebSocketMessageRecord(
        url=redact_url(ws_url) if redact else ws_url,
        direction=direction,
        payload=redact_body(parsed) if redact else parsed,
        raw_text=redact_inline_secrets(raw_text) if redact else raw_text,
        event_type="websocket",
    )


def extract_console_error_text(message: Any, *, redact: bool = True) -> str | None:
    try:
        msg_type = message.type() if callable(message.type) else message.type
        if str(msg_type).lower() != "error":
            return None
        text = message.text() if callable(message.text) else message.text
        rendered = str(text)
        return redact_inline_secrets(rendered) if redact else rendered
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Action target math & weakref tracking helpers
# ---------------------------------------------------------------------------


def resolve_action_target(
    action: AgentAction, marks: Sequence[ElementMark]
) -> tuple[ElementMark | None, float | None, float | None, str, str | None]:
    if action.mark_id is not None:
        for mark in marks:
            if mark.mark_id == action.mark_id:
                label = mark.name or mark.text or mark.placeholder or mark.tag
                return (
                    mark,
                    mark.bbox.center_x,
                    mark.bbox.center_y,
                    f"[{mark.mark_id}] <{mark.tag}> {label}".strip(),
                    None,
                )
        if action.x is not None and action.y is not None:
            return None, action.x, action.y, f"({action.x:.0f}, {action.y:.0f})", None
        return (
            None,
            None,
            None,
            f"[{action.mark_id}]",
            f"Element mark_id={action.mark_id} not found in current snapshot",
        )
    if action.x is not None and action.y is not None:
        return None, action.x, action.y, f"({action.x:.0f}, {action.y:.0f})", None
    return None, None, None, "", None


def resolve_drag_destination(
    action: AgentAction, marks: Sequence[ElementMark]
) -> tuple[float, float]:
    if action.target_mark_id is not None:
        for mark in marks:
            if mark.mark_id == action.target_mark_id:
                return mark.bbox.center_x, mark.bbox.center_y
        if action.target_x is not None and action.target_y is not None:
            return action.target_x, action.target_y
        raise ValueError(
            f"Destination target_mark_id={action.target_mark_id} not found in current snapshot"
        )
    if action.target_x is not None and action.target_y is not None:
        return action.target_x, action.target_y
    raise ValueError(
        "DRAG_AND_DROP action requires `target_mark_id` or `(target_x, target_y)` destination"
    )


def compute_scroll_delta(action: AgentAction) -> tuple[int, int]:
    direction = (action.direction or "down").lower()
    amount = int(action.amount if action.amount is not None else 400)
    return {
        "down": (0, amount),
        "up": (0, -amount),
        "right": (amount, 0),
        "left": (-amount, 0),
    }.get(direction, (0, amount))


def compute_swipe_endpoints(
    action: AgentAction,
    marks: Sequence[ElementMark],
    target_x: float | None,
    target_y: float | None,
    viewport: Mapping[str, Any] | None,
) -> tuple[float, float, float, float, str]:
    vw = int(viewport.get("width") or 390) if isinstance(viewport, Mapping) else 390
    vh = int(viewport.get("height") or 844) if isinstance(viewport, Mapping) else 844
    has_explicit_dest = action.target_mark_id is not None or (
        action.target_x is not None and action.target_y is not None
    )
    direction = (action.direction or action.text or "up").strip().lower()
    if target_x is not None and target_y is not None and has_explicit_dest:
        ex, ey = resolve_drag_destination(action, marks)
        return target_x, target_y, ex, ey, direction
    sx = target_x if target_x is not None else vw / 2.0
    sy = target_y if target_y is not None else vh / 2.0
    distance = int(action.amount) if action.amount is not None else max(40, int(min(vw, vh) * 0.45))
    endpoints = {
        "up": (sx, max(10.0, sy - distance)),
        "down": (sx, min(float(vh - 10), sy + distance)),
        "left": (max(10.0, sx - distance), sy),
        "right": (min(float(vw - 10), sx + distance), sy),
    }
    ex, ey = endpoints.get(direction, (sx, max(10.0, sy - distance)))
    return sx, sy, ex, ey, direction


def annotate_action_screenshot_bytes(
    png_bytes: bytes,
    action: AgentAction,
    target_x: float | None,
    target_y: float | None,
    viewport: Mapping[str, Any] | None,
) -> str:
    if target_x is not None and target_y is not None:
        label = action.action.value.upper()
        if action.mark_id is not None:
            label = f"{label} #{action.mark_id}"
        with contextlib.suppress(Exception):
            png_bytes = draw_action_marker(
                png_bytes,
                target_x,
                target_y,
                label=label,
                viewport_width=viewport.get("width") if isinstance(viewport, Mapping) else None,
                viewport_height=viewport.get("height") if isinstance(viewport, Mapping) else None,
            )
    encoded = PageSnapshot.encode_png(png_bytes)
    return encoded if encoded is not None else ""


def _remove_event_listener(target: Any, event_name: str, handler: Callable[[Any], None]) -> None:
    remove_fn = getattr(target, "remove_listener", None) or getattr(target, "off", None)
    if callable(remove_fn):
        with contextlib.suppress(Exception):
            remove_fn(event_name, handler)


def _mark_observed_obj(obj: Any, weak_set: weakref.WeakSet[Any], fallback: dict[int, Any]) -> bool:
    try:
        if obj in weak_set:
            return False
        weak_set.add(obj)
        return True
    except TypeError:
        obj_id = id(obj)
        if fallback.get(obj_id) is obj:
            return False
        if len(fallback) >= 2000:
            fallback.pop(next(iter(fallback)), None)
        fallback[obj_id] = obj
        return True


def _record_weak_entry(
    key: Any,
    value: Any,
    weak_map: weakref.WeakKeyDictionary[Any, Any],
    fallback: dict[int, tuple[Any, Any]],
) -> None:
    if key is None:
        return
    try:
        weak_map[key] = value
    except TypeError:
        if len(fallback) >= 2000:
            fallback.pop(next(iter(fallback)), None)
        fallback[id(key)] = (key, value)


def _pop_weak_entry(
    key: Any, weak_map: weakref.WeakKeyDictionary[Any, Any], fallback: dict[int, tuple[Any, Any]]
) -> Any | None:
    if key is None:
        return None
    try:
        return weak_map.pop(key, None)
    except TypeError:
        entry = fallback.get(id(key))
        if entry is not None and entry[0] is key:
            fallback.pop(id(key), None)
            return entry[1]
        return None


class _WeakPageIdProxy:
    """Backward-compatible set-like view over `PlaywrightDriver._observed_pages` by `id(page)`."""

    def __init__(self, weak_pages: weakref.WeakSet[Any], fallback_pages: dict[int, Any]) -> None:
        self._weak_pages = weak_pages
        self._fallback_pages = fallback_pages

    def discard(self, page_id: int) -> None:
        self._fallback_pages.pop(page_id, None)
        for page in list(self._weak_pages):
            if id(page) == page_id:
                self._weak_pages.discard(page)

    def clear(self) -> None:
        self._weak_pages.clear()
        self._fallback_pages.clear()

    def __contains__(self, page_id: object) -> bool:
        if isinstance(page_id, int):
            return page_id in self._fallback_pages or any(
                id(p) == page_id for p in list(self._weak_pages)
            )
        return False

    def __len__(self) -> int:
        return len(self._weak_pages) + len(self._fallback_pages)


@dataclass(frozen=True)
class _ActionContext:
    action: AgentAction
    marks: Sequence[ElementMark]
    mark: ElementMark | None
    target_x: float | None
    target_y: float | None
    target_desc: str
