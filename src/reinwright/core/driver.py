"""Synchronous Playwright implementation of the `BrowserDriver` protocol.

Executes grounded browser actions via coordinates and Playwright primitives
(never requiring user-written CSS/XPath selectors) and forwards live runtime
events (network responses, failed requests, console errors, uncaught page
errors) to deterministic `AssertionHarness` observers.
"""

from __future__ import annotations

import contextlib
import functools
import importlib.resources
import inspect
import json
import logging
import os
import re
import tempfile
import time
import weakref
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar, Literal
from urllib.parse import urlparse

from reinwright.core.grounding import draw_action_marker, extract_page_snapshot
from reinwright.redaction import (
    redact_headers as _shared_redact_headers,
)
from reinwright.redaction import (
    redact_url as _shared_redact_url,
)
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    DeviceProfile,
    ElementMark,
    MockRouteConfig,
    NetworkRecord,
    PageSnapshot,
    WebSocketMessageRecord,
)

DEVICE_PROFILES: dict[str, DeviceProfile] = {
    "iPhone 15": DeviceProfile(
        name="iPhone 15",
        platform="web",
        viewport_width=393,
        viewport_height=852,
        device_scale_factor=3.0,
        is_mobile=True,
        has_touch=True,
        user_agent=(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 "
            "Mobile/15E148 Safari/604.1"
        ),
        locale="en-US",
    ),
    "iPhone 15 Pro": DeviceProfile(
        name="iPhone 15 Pro",
        platform="web",
        viewport_width=393,
        viewport_height=852,
        device_scale_factor=3.0,
        is_mobile=True,
        has_touch=True,
        user_agent=(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 "
            "Mobile/15E148 Safari/604.1"
        ),
        locale="en-US",
    ),
    "Pixel 7": DeviceProfile(
        name="Pixel 7",
        platform="web",
        viewport_width=412,
        viewport_height=915,
        device_scale_factor=2.625,
        is_mobile=True,
        has_touch=True,
        user_agent=(
            "Mozilla/5.0 (Linux; Android 14; Pixel 7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 "
            "Mobile Safari/537.36"
        ),
        locale="en-US",
    ),
    "Pixel 8": DeviceProfile(
        name="Pixel 8",
        platform="web",
        viewport_width=412,
        viewport_height=915,
        device_scale_factor=2.625,
        is_mobile=True,
        has_touch=True,
        user_agent=(
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 "
            "Mobile Safari/537.36"
        ),
        locale="en-US",
    ),
    "Galaxy S24": DeviceProfile(
        name="Galaxy S24",
        platform="web",
        viewport_width=360,
        viewport_height=780,
        device_scale_factor=3.0,
        is_mobile=True,
        has_touch=True,
        user_agent=(
            "Mozilla/5.0 (Linux; Android 14; SM-S921B) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 "
            "Mobile Safari/537.36"
        ),
        locale="en-US",
    ),
    "iPad Air": DeviceProfile(
        name="iPad Air",
        platform="web",
        viewport_width=820,
        viewport_height=1180,
        device_scale_factor=2.0,
        is_mobile=True,
        has_touch=True,
        user_agent=(
            "Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 "
            "Mobile/15E148 Safari/604.1"
        ),
        locale="en-US",
    ),
}

_DEVICE_PROFILE_LOOKUP: dict[str, DeviceProfile] = {
    re.sub(r"[\s_-]+", " ", key.strip().lower()): profile
    for key, profile in DEVICE_PROFILES.items()
}


def resolve_device_profile(device: str | DeviceProfile) -> DeviceProfile:
    """Resolve a preset device name (case-insensitive) or return a `DeviceProfile` directly."""
    if isinstance(device, DeviceProfile):
        return device
    if not isinstance(device, str) or not device.strip():
        raise ValueError("Device profile name must be a non-empty string or DeviceProfile")

    direct = DEVICE_PROFILES.get(device)
    if direct is not None:
        return direct

    normalized = re.sub(r"[\s_-]+", " ", device.strip().lower())
    matched = _DEVICE_PROFILE_LOOKUP.get(normalized)
    if matched is not None:
        return matched

    available = ", ".join(sorted(DEVICE_PROFILES.keys()))
    raise ValueError(f"Unknown device profile {device!r}. Available profiles: {available}")


def build_device_context_options(
    device: str | DeviceProfile,
    *,
    viewport: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Build Playwright `browser.new_context(...)` kwargs from a `DeviceProfile`."""
    profile = resolve_device_profile(device)
    options: dict[str, Any] = {
        "viewport": viewport
        or {"width": profile.viewport_width, "height": profile.viewport_height},
        "device_scale_factor": profile.device_scale_factor,
        "is_mobile": profile.is_mobile,
        "has_touch": profile.has_touch,
    }
    if profile.user_agent:
        options["user_agent"] = profile.user_agent
    if profile.locale:
        options["locale"] = profile.locale
    if profile.timezone_id:
        options["timezone_id"] = profile.timezone_id
    return options

_SELECT_BY_POINT_JS = """([x, y, desired]) => {
  const deepestElementFromPoint = (px, py) => {
    let root = document;
    let current = null;
    let depth = 0;
    while (root && depth < 16) {
      let hit = null;
      if (typeof root.elementsFromPoint === 'function') {
        const stack = root.elementsFromPoint(px, py);
        if (Array.isArray(stack) && stack.length > 0) {
          hit = stack[0];
        }
      }
      if (!hit && typeof root.elementFromPoint === 'function') {
        hit = root.elementFromPoint(px, py);
      }
      if (!hit || hit === current) break;
      current = hit;
      if (hit.shadowRoot) {
        root = hit.shadowRoot;
        depth += 1;
      } else {
        break;
      }
    }
    return current;
  };

  const findSelect = (el) => {
    let cur = el;
    let depth = 0;
    while (cur && depth < 32) {
      if (cur.tagName && cur.tagName.toLowerCase() === 'select') return cur;
      if (typeof cur.closest === 'function') {
        const found = cur.closest('select');
        if (found) return found;
      }
      const root = typeof cur.getRootNode === 'function' ? cur.getRootNode() : null;
      cur = (root && root.host) ? root.host : null;
      depth += 1;
    }
    return null;
  };

  const target = deepestElementFromPoint(x, y);
  if (!target) return { ok: false, error: 'No element at target coordinates' };
  const selectEl = findSelect(target);
  if (!selectEl) return { ok: false, error: 'Target element is not a <select>' };
  if (selectEl.disabled || selectEl.getAttribute('aria-disabled') === 'true') {
    return { ok: false, error: 'Target <select> element is disabled' };
  }
  const needle = String(desired || '').trim();
  const needleLower = needle.toLowerCase();
  let matched = null;
  for (const opt of selectEl.options) {
    if (opt.value === needle || opt.text.trim() === needle) {
      matched = opt;
      break;
    }
  }
  if (!matched) {
    for (const opt of selectEl.options) {
      if (opt.value.toLowerCase() === needleLower || opt.text.trim().toLowerCase() === needleLower) {
        matched = opt;
        break;
      }
    }
  }
  if (!matched) {
    return { ok: false, error: `Option "${needle}" not found in <select>` };
  }
  selectEl.value = matched.value;
  matched.selected = true;
  selectEl.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
  selectEl.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
  return { ok: true };
}"""

@functools.lru_cache(maxsize=1)
def _load_spa_settle_assets() -> tuple[str, str]:
    """Load the SPA activity tracker and DOM settle JS scripts from package assets."""
    raw = (
        importlib.resources.files("reinwright.core")
        .joinpath("assets/spa_settle.js")
        .read_text(encoding="utf-8")
    )
    tracker_js, settle_js = raw.split("/* __SPA_SETTLE_SPLIT__ */", 1)
    return tracker_js.strip(), settle_js.strip()


_SPA_ACTIVITY_TRACKER_JS, _SPA_SETTLE_JS = _load_spa_settle_assets()

MAX_ROUTE_DELAY_MS: int = 30_000
_SPA_SETTLE_QUIET_MS: int = 40
_SPA_SETTLE_MAX_WAIT_MS: int = 1_200

_FRAME_INDEX_RE = re.compile(r"^frame_(\d+)$")
_IFRAME_NTH_RE = re.compile(r"^iframe\s*>>\s*nth=(\d+)$", re.IGNORECASE)
_IFRAME_NTH_OF_TYPE_RE = re.compile(r"^iframe:nth-of-type\((\d+)\)$", re.IGNORECASE)
_IFRAME_ID_RE = re.compile(r"^iframe#(.+)$", re.IGNORECASE)
_IFRAME_ATTR_RE = re.compile(
    r"""^iframe\[([A-Za-z0-9_-]+)=["']([^"']+)["']\]$""",
    re.IGNORECASE,
)

_DISABLED_GUARDED_ACTIONS: frozenset[ActionType] = frozenset(
    {
        ActionType.CLICK,
        ActionType.FILL,
        ActionType.TYPE,
        ActionType.DOUBLE_CLICK,
        ActionType.RIGHT_CLICK,
        ActionType.SELECT,
        ActionType.DRAG_AND_DROP,
        ActionType.TAP,
        ActionType.LONG_PRESS,
        ActionType.PRESS,
        ActionType.UPLOAD_FILE,
    }
)

_LOCAL_STORAGE_JS = """() => {
  const out = {};
  try {
    for (let i = 0; i < window.localStorage.length; i++) {
      const key = window.localStorage.key(i);
      if (key !== null) {
        out[key] = window.localStorage.getItem(key) ?? '';
      }
    }
  } catch (e) {}
  return out;
}"""

_PAGE_TEXT_JS = "() => (document.body && document.body.innerText) ? document.body.innerText : ''"


MAX_RESPONSE_BODY_BYTES: int = 1024 * 1024  # 1 MiB hard cap for NetworkRecord body capture

_SENSITIVE_UPLOAD_PARTS: frozenset[str] = frozenset({".ssh", ".aws", ".gnupg", ".kube"})
_SENSITIVE_UPLOAD_FILENAMES: frozenset[str] = frozenset({"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"})
_DEFAULT_BLOCKED_UPLOAD_EXTENSIONS: frozenset[str] = frozenset(
    {".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks"}
)


def _safe_parse_json(raw: str | None) -> Any:
    """Attempt to decode JSON text, falling back to the raw string."""
    if raw is None or raw == "":
        return None
    try:
        return json.loads(raw)
    except Exception:
        return raw[:4000]


def _extract_request_body(
    request: Any,
    *,
    max_bytes: int = MAX_RESPONSE_BODY_BYTES,
) -> Any:
    """Safely read and parse an outgoing Playwright request's post body."""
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
    headers = _safe_headers(request)
    content_type = headers.get("content-type", "").lower()
    if "json" in content_type or post_data.lstrip().startswith(("{", "[")):
        return _safe_parse_json(post_data)
    return post_data[:4000]


_GQL_OP_RE = re.compile(r"\b(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)")


def _extract_graphql_operation(request_body: Any, url: str) -> str | None:
    """Detect GraphQL operation name from a JSON request body when present."""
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


def _compile_route_pattern(url_pattern: str) -> str | re.Pattern[str]:
    """Convert substring/regex/glob URL pattern into a Playwright `page.route` matcher."""
    if url_pattern.startswith("regex:"):
        return re.compile(url_pattern[6:])
    if any(ch in url_pattern for ch in ("*", "?", "://")):
        return url_pattern
    if url_pattern.startswith("/"):
        return f"**{url_pattern}*"
    return f"**/*{url_pattern}*"


def _decode_ws_frame(raw_frame: Any) -> tuple[str, Any]:
    """Normalize a Playwright WebSocket frame payload to `(raw_text, parsed_payload)`."""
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


@dataclass(frozen=True)
class SSEFrame:
    """Single parsed RFC 8895 / WHATWG Server-Sent Events frame."""

    data: str
    event: str | None = None
    event_id: str | None = None
    retry_ms: int | None = None


def _parse_sse_payload(data: str) -> Any:
    """Decode SSE frame data as JSON when valid, otherwise return the raw string."""
    if not data.strip():
        return data
    try:
        return json.loads(data)
    except (json.JSONDecodeError, ValueError):
        return data


def parse_sse_frames(raw_text: str) -> list[SSEFrame]:
    """Parse an RFC 8895 / WHATWG `text/event-stream` payload into structured SSE frames.

    Supports `event:`, multi-line `data:` (joined with `\\n`), `id:`, `retry:`,
    comments starting with `:`, optional UTF-8 BOM, and `\\n`, `\\r\\n`, or `\\r`
    line breaks / blank-line frame delimiters.
    """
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
    """Return True if a `text/event-stream` response appears to be an open/unfinished stream.

    Calling `response.text()` on an open Playwright SSE response blocks indefinitely
    waiting for EOF. We detect open streams strictly via public attributes and HTTP
    headers (never Playwright private internals): `Content-Type: text/event-stream`,
    explicit `is_open`/`streaming` flags, Playwright's public `.finished()` lifecycle
    prior to `requestfinished`, or chunked transfer-encoding without `Content-Length`.
    """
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


def _is_raw_frame_selector(segment: str) -> bool:
    """Return True if a `frame_path` segment is already a CSS/Playwright iframe selector."""
    low = segment.lower()
    if ">>" in segment:
        return True
    if low == "iframe" or low.startswith(("iframe[", "iframe#", "iframe.", "iframe:", "iframe ")):
        return True
    if low.startswith(("frame[", "frame#", "frame.", "frame:", "frame ")):
        return True
    return segment.startswith(("#", "[", "."))


def _segment_to_frame_locator_selector(segment: str) -> str:
    """Translate a normalized `frame_path` segment into a Playwright `frame_locator` selector."""
    idx_match = _FRAME_INDEX_RE.match(segment)
    if idx_match:
        idx = int(idx_match.group(1))
        if idx < 1:
            raise ValueError(f"Invalid 1-based frame index segment: {segment!r}")
        return f"iframe >> nth={idx - 1}"
    if _is_raw_frame_selector(segment):
        return segment
    low = segment.lower()
    if low == "about:srcdoc":
        return "iframe[srcdoc]"
    if low == "about:blank":
        return 'iframe[src="about:blank"], iframe:not([src])'
    if "://" in segment or segment.startswith("/"):
        return f"iframe[src={json.dumps(segment)}]"
    escaped = json.dumps(segment)
    return f"iframe[name={escaped}], frame[name={escaped}]"


def _call_locator_with_timeout(
    fn: Callable[..., Any],
    *args: Any,
    timeout_ms: int,
    **kwargs: Any,
) -> Any:
    """Invoke a Playwright Locator action passing `timeout=timeout_ms` when supported."""
    try:
        return fn(*args, timeout=timeout_ms, **kwargs)
    except TypeError as exc:
        if "timeout" in str(exc):
            return fn(*args, **kwargs)
        raise


def _exceeds_byte_limit(raw: str | bytes | bytearray, max_bytes: int) -> bool:
    """Return True if *raw* exceeds *max_bytes* when encoded as UTF-8."""
    if max_bytes <= 0:
        return True
    if isinstance(raw, (bytes, bytearray)):
        return len(raw) > max_bytes
    if len(raw) > max_bytes:
        return True
    if len(raw) * 4 <= max_bytes:
        return False
    return len(raw.encode("utf-8")) > max_bytes


def _read_response_text_safely(
    response: Any,
    *,
    resp_headers: Mapping[str, str] | None = None,
    max_bytes: int = MAX_RESPONSE_BODY_BYTES,
) -> str | None:
    """Safely read text from a Playwright response up to `max_bytes` without ever raising."""
    if resp_headers is not None:
        raw_cl = resp_headers.get("content-length", "").strip()
        if raw_cl.isdigit() and int(raw_cl) > max_bytes:
            _LOGGER.debug(
                "Skipping response body capture for %s: Content-Length %s exceeds %d-byte limit",
                getattr(response, "url", ""),
                raw_cl,
                max_bytes,
            )
            return None
    try:
        text_fn = getattr(response, "text", None)
        if callable(text_fn):
            raw = text_fn()
            if isinstance(raw, (bytes, bytearray)):
                if _exceeds_byte_limit(raw, max_bytes):
                    return None
                return bytes(raw).decode("utf-8", errors="replace")
            if isinstance(raw, str):
                if _exceeds_byte_limit(raw, max_bytes):
                    return None
                return raw
            return None
        body_fn = getattr(response, "body", None)
        if callable(body_fn):
            raw_bytes = body_fn()
            if isinstance(raw_bytes, (bytes, bytearray)):
                if _exceeds_byte_limit(raw_bytes, max_bytes):
                    return None
                return bytes(raw_bytes).decode("utf-8", errors="replace")
            if isinstance(raw_bytes, str):
                if _exceeds_byte_limit(raw_bytes, max_bytes):
                    return None
                return raw_bytes
    except Exception:
        return None
    return None


def _redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return lowercased headers with sensitive auth/cookie/token values redacted."""
    return _shared_redact_headers(headers, lowercase_keys=True)


def _default_upload_roots() -> tuple[Path, ...]:
    """Return default safe upload roots (`cwd`, system tempdir, and POSIX `/tmp`) when no explicit allowlist is set."""
    home_resolved: Path | None = None
    with contextlib.suppress(Exception):
        home_resolved = Path.home().resolve()

    candidates: list[Path] = [Path.cwd(), Path(tempfile.gettempdir())]
    if os.name == "posix":
        posix_tmp = Path("/tmp")
        with contextlib.suppress(Exception):
            if posix_tmp.is_dir():
                candidates.append(posix_tmp)

    roots: list[Path] = []
    for candidate in candidates:
        with contextlib.suppress(Exception):
            resolved = candidate.resolve()
            # Never allow filesystem root (/) or user home directory as a default upload root.
            if resolved == resolved.parent:
                continue
            if home_resolved is not None and resolved == home_resolved:
                continue
            if resolved not in roots:
                roots.append(resolved)
    return tuple(roots)


def _is_sensitive_default_upload_path(resolved: Path) -> bool:
    """Return True if *resolved* points to a sensitive credential/secret file or directory."""
    parts_lower = {part.lower() for part in resolved.parts}
    if parts_lower & _SENSITIVE_UPLOAD_PARTS:
        return True
    name_lower = resolved.name.lower()
    if name_lower in _SENSITIVE_UPLOAD_FILENAMES:
        return True
    return name_lower == ".env" or name_lower.startswith(".env.")


def _normalize_extension(ext: str) -> str:
    cleaned = ext.strip().lower()
    if not cleaned:
        return ""
    return cleaned if cleaned.startswith(".") else f".{cleaned}"


def validate_upload_paths(
    file_paths: Sequence[str],
    allowed_upload_dirs: Sequence[str | Path] | None,
    *,
    allowed_extensions: Sequence[str] | None = None,
    blocked_extensions: Sequence[str] | None = None,
) -> list[str]:
    """Unified, fail-closed file upload validator shared by `AIDriver` and `PlaywrightDriver`.

    Enforces:
    - Explicit non-empty `allowed_upload_dirs` (fail-closed by default when `None` or empty).
    - Non-empty string paths without NUL bytes or `..` traversal segments.
    - Canonical symlink resolution (`Path.resolve()`) strictly inside `allowed_upload_dirs`.
    - Rejection of sensitive credential files/directories (`.env`, `.ssh`, `.aws`, private keys).
    - Regular-file existence check (`resolved.is_file()` — blocks missing files, dirs, broken symlinks).
    - Extension checks (optional allowlist + default blocked private-key extensions).
    """
    if not allowed_upload_dirs:
        raise ValueError(
            "UPLOAD_FILE blocked by Zero-Trust guardrail: configure "
            "allowed_upload_dirs to permit file uploads (disabled by default)"
        )
    if not file_paths:
        raise ValueError("UPLOAD_FILE blocked: file_paths must be non-empty")

    resolved_roots: list[Path] = []
    for root in allowed_upload_dirs:
        if root is None or (isinstance(root, str) and not root.strip()):
            continue
        resolved_roots.append(Path(root).expanduser().resolve())
    if not resolved_roots:
        raise ValueError(
            "UPLOAD_FILE blocked by Zero-Trust guardrail: configure "
            "allowed_upload_dirs to permit file uploads (disabled by default)"
        )

    normalized_allowed_exts: set[str] | None = None
    if allowed_extensions is not None:
        normalized_allowed_exts = {
            e for e in (_normalize_extension(x) for x in allowed_extensions) if e
        }
    normalized_blocked_exts: set[str] = (
        {e for e in (_normalize_extension(x) for x in blocked_extensions) if e}
        if blocked_extensions is not None
        else set(_DEFAULT_BLOCKED_UPLOAD_EXTENSIONS)
    )

    validated: list[str] = []
    for raw in file_paths:
        if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
            raise ValueError(f"UPLOAD_FILE blocked: invalid path {raw!r}")
        if ".." in raw.replace("\\", "/").split("/"):
            raise ValueError(f"UPLOAD_FILE blocked: path traversal ('..') is forbidden in {raw!r}")
        p = Path(raw).expanduser()
        if ".." in p.parts:
            raise ValueError(f"UPLOAD_FILE blocked: path traversal ('..') is forbidden in {raw!r}")
        resolved = p.resolve()
        if not any(resolved.is_relative_to(root) for root in resolved_roots):
            raise ValueError(
                f"UPLOAD_FILE blocked: {raw!r} is outside configured allowed_upload_dirs"
            )
        if _is_sensitive_default_upload_path(resolved):
            raise ValueError(
                f"UPLOAD_FILE blocked: {raw!r} points to a sensitive credential file or directory"
            )
        if not resolved.exists() or not resolved.is_file():
            raise ValueError(
                f"UPLOAD_FILE blocked: {raw!r} does not exist or is not a regular file"
            )
        suffix = resolved.suffix.lower()
        if normalized_allowed_exts is not None:
            if suffix not in normalized_allowed_exts:
                raise ValueError(
                    f"UPLOAD_FILE blocked: extension {suffix or '(none)'!r} is not in "
                    f"allowed extensions for {raw!r}"
                )
        elif suffix in normalized_blocked_exts:
            raise ValueError(
                f"UPLOAD_FILE blocked: extension {suffix!r} is forbidden for {raw!r}"
            )
        validated.append(str(resolved))
    return validated


def _validate_upload_paths(
    file_paths: Sequence[str],
    allowed_upload_dirs: Sequence[str | Path] | None,
) -> list[str]:
    """Backward-compatible alias delegating to unified :func:`validate_upload_paths`."""
    return validate_upload_paths(file_paths, allowed_upload_dirs)


def _normalize_origin_tuple(raw: str) -> tuple[str, str, int] | None:
    """Normalize an origin string (e.g. ``https://app.example.com:8443``) to ``(scheme, host, port)``."""
    cleaned = raw.strip()
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    return (scheme, parsed.hostname.lower().rstrip("."), effective_port)


def _domain_matches(host: str, raw_pattern: str) -> bool:
    """Return True if *host* matches a domain allowlist entry (exact, subdomain, or ``*.domain``)."""
    pat = raw_pattern.strip().lower()
    if not pat:
        return False
    if "://" in pat:
        parsed = urlparse(pat)
        pat = (parsed.hostname or "").lower()
    elif "/" in pat:
        pat = pat.split("/", 1)[0]
    if ":" in pat and not pat.startswith("["):
        pat = pat.split(":", 1)[0]
    pat = pat.rstrip(".")
    if not pat:
        return False
    if pat.startswith("*."):
        base = pat[2:].lstrip(".")
        return bool(base) and host.endswith(f".{base}")
    base = pat.lstrip(".")
    return bool(base) and (host == base or host.endswith(f".{base}"))


def validate_navigate_url(
    url: str | None,
    *,
    allowed_origins: Sequence[str] | None = None,
    allowed_domains: Sequence[str] | None = None,
) -> str:
    """Validate a `NAVIGATE` URL against http/https scheme and optional origin/domain allowlists."""
    raw = (url or "").strip()
    if not raw or any(ch in raw for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"invalid URL {url!r}")
    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"scheme {scheme!r} is not allowed (only http/https)")
    if not parsed.hostname:
        raise ValueError(f"URL {raw!r} is missing a valid hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"URL {raw!r} has an invalid port") from exc

    host = parsed.hostname.lower().rstrip(".")
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    target_origin = (scheme, host, effective_port)

    if allowed_origins is not None:
        normalized_origins = {
            norm for item in allowed_origins if (norm := _normalize_origin_tuple(item)) is not None
        }
        if target_origin not in normalized_origins:
            raise ValueError(
                f"origin '{scheme}://{host}:{effective_port}' is not in allowed_navigate_origins"
            )

    if allowed_domains is not None and not any(
        _domain_matches(host, dom) for dom in allowed_domains
    ):
        raise ValueError(f"domain {host!r} is not in allowed_navigate_domains")

    return raw


_LOGGER = logging.getLogger(__name__)

_NO_BODY_HTTP_STATUSES: frozenset[int] = frozenset({204, 301, 302, 303, 304, 307, 308})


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
    """Return lowercased, secret-redacted HTTP headers dict without ever raising."""
    raw = _safe_raw_headers(obj)
    return _redact_headers(raw) if raw else {}


def _parse_response_body_text(raw_text: str, content_type: str) -> Any:
    """Parse captured HTTP response text as JSON when applicable, else truncate."""
    if "json" in content_type or raw_text.lstrip().startswith(("{", "[")):
        return _safe_parse_json(raw_text)
    return raw_text[:4000]


def _build_mock_route_fulfillment(
    config: MockRouteConfig,
) -> tuple[dict[str, str], str, Any, dict[str, str]]:
    """Build `(raw_headers, body_str, parsed_body, redacted_headers)` for a `MockRouteConfig`."""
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


def resolve_action_target(
    action: AgentAction,
    marks: Sequence[ElementMark],
) -> tuple[ElementMark | None, float | None, float | None, str, str | None]:
    """Resolve an action's target mark or fallback coordinates into `(mark, x, y, desc, err)`."""
    if action.mark_id is not None:
        for mark in marks:
            if mark.mark_id == action.mark_id:
                label = mark.name or mark.text or mark.placeholder or mark.tag
                desc = f"[{mark.mark_id}] <{mark.tag}> {label}".strip()
                return mark, mark.bbox.center_x, mark.bbox.center_y, desc, None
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
    action: AgentAction,
    marks: Sequence[ElementMark],
) -> tuple[float, float]:
    """Resolve destination `(x, y)` coordinates for `DRAG_AND_DROP` / explicit `SWIPE`."""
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
    """Compute `(dx, dy)` wheel scroll offsets for a `SCROLL` action."""
    direction = (action.direction or "down").lower()
    amount = int(action.amount if action.amount is not None else 400)
    if direction == "down":
        return 0, amount
    if direction == "up":
        return 0, -amount
    if direction == "right":
        return amount, 0
    if direction == "left":
        return -amount, 0
    return 0, amount


def compute_swipe_endpoints(
    action: AgentAction,
    marks: Sequence[ElementMark],
    target_x: float | None,
    target_y: float | None,
    viewport: Mapping[str, Any] | None,
) -> tuple[float, float, float, float, str]:
    """Compute `(start_x, start_y, end_x, end_y, direction)` for a `SWIPE` action."""
    vw = int(viewport.get("width") or 390) if isinstance(viewport, Mapping) else 390
    vh = int(viewport.get("height") or 844) if isinstance(viewport, Mapping) else 844
    has_explicit_dest = action.target_mark_id is not None or (
        action.target_x is not None and action.target_y is not None
    )
    direction = (action.direction or action.text or "up").strip().lower()
    if target_x is not None and target_y is not None and has_explicit_dest:
        sx, sy = target_x, target_y
        ex, ey = resolve_drag_destination(action, marks)
        return sx, sy, ex, ey, direction

    sx = target_x if target_x is not None else vw / 2.0
    sy = target_y if target_y is not None else vh / 2.0
    distance = (
        int(action.amount)
        if action.amount is not None
        else max(40, int(min(vw, vh) * 0.45))
    )
    if direction == "up":
        ex, ey = sx, max(10.0, sy - distance)
    elif direction == "down":
        ex, ey = sx, min(float(vh - 10), sy + distance)
    elif direction == "left":
        ex, ey = max(10.0, sx - distance), sy
    elif direction == "right":
        ex, ey = min(float(vw - 10), sx + distance), sy
    else:
        ex, ey = sx, max(10.0, sy - distance)
    return sx, sy, ex, ey, direction


def annotate_action_screenshot_bytes(
    png_bytes: bytes,
    action: AgentAction,
    target_x: float | None,
    target_y: float | None,
    viewport: Mapping[str, Any] | None,
) -> str:
    """Optionally draw an action target marker onto PNG bytes and return base64 string."""
    if target_x is not None and target_y is not None:
        label = action.action.value.upper()
        if action.mark_id is not None:
            label = f"{label} #{action.mark_id}"
        try:
            png_bytes = draw_action_marker(
                png_bytes,
                target_x,
                target_y,
                label=label,
                viewport_width=viewport.get("width") if isinstance(viewport, Mapping) else None,
                viewport_height=viewport.get("height") if isinstance(viewport, Mapping) else None,
            )
        except Exception as exc:
            _LOGGER.debug("Failed to annotate action marker on screenshot: %s", exc)
    encoded = PageSnapshot.encode_png(png_bytes)
    return encoded if encoded is not None else ""


def _is_single_match_bbox_divergent(box: Mapping[str, Any], mark: ElementMark) -> bool:
    """Return True when a single-match locator's bbox diverged severely in 2D from *mark*."""
    bw = float(box.get("width", 0.0))
    bh = float(box.get("height", 0.0))
    if bw <= 0.0 or bh <= 0.0:
        return False
    cx = float(box.get("x", 0.0)) + bw / 2.0
    cy = float(box.get("y", 0.0)) + bh / 2.0
    dx = abs(cx - mark.bbox.center_x)
    dy = abs(cy - mark.bbox.center_y)
    tol_x = max(150.0, mark.bbox.width * 2.0)
    tol_y = max(150.0, mark.bbox.height * 2.0)
    return dx > tol_x and dy > tol_y


def _select_closest_bbox_index(
    indexed_boxes: Sequence[tuple[int, Mapping[str, Any]]],
    mark: ElementMark,
) -> int | None:
    """Pick the unique match index closest to `mark.bbox`, or `None` if ambiguous/distant."""
    target_cx = mark.bbox.center_x
    target_cy = mark.bbox.center_y
    max_dist = max(24.0, max(mark.bbox.width, mark.bbox.height))
    candidates: list[tuple[float, int]] = []
    for idx, box in indexed_boxes:
        bx = float(box.get("x", 0.0))
        by = float(box.get("y", 0.0))
        bw = float(box.get("width", 0.0))
        bh = float(box.get("height", 0.0))
        if bw <= 0.0 or bh <= 0.0:
            continue
        cx = bx + bw / 2.0
        cy = by + bh / 2.0
        dist = ((cx - target_cx) ** 2 + (cy - target_cy) ** 2) ** 0.5
        if dist <= max_dist:
            candidates.append((dist, idx))

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    if len(candidates) > 1 and (candidates[1][0] - candidates[0][0]) < 2.0:
        return None
    return candidates[0][1]


def _direct_child_frames_of(page: Any, parent_frame: Any) -> list[Any]:
    """Return ordered direct child `Frame` objects of *parent_frame*."""
    direct = getattr(parent_frame, "child_frames", None)
    if isinstance(direct, Sequence) and not isinstance(direct, (str, bytes)):
        return [f for f in direct if f is not parent_frame]
    all_frames = getattr(page, "frames", None) or []
    children: list[Any] = []
    for frame in all_frames:
        if frame is parent_frame:
            continue
        if getattr(frame, "parent_frame", None) is parent_frame:
            children.append(frame)
    return children


def _remove_event_listener(target: Any, event_name: str, handler: Callable[[Any], None]) -> None:
    """Safely remove an event listener from a Playwright Page/WebSocket without raising."""
    remove_fn = getattr(target, "remove_listener", None)
    if not callable(remove_fn):
        remove_fn = getattr(target, "off", None)
    if callable(remove_fn):
        with contextlib.suppress(Exception):
            remove_fn(event_name, handler)


def _mark_observed_obj(
    obj: Any,
    weak_set: weakref.WeakSet[Any],
    fallback: dict[int, Any],
) -> bool:
    """Return True if *obj* is newly registered as observed, False if already observed."""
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
            oldest_key = next(iter(fallback))
            fallback.pop(oldest_key, None)
        fallback[obj_id] = obj
        return True


def _record_weak_entry(
    key: Any,
    value: Any,
    weak_map: weakref.WeakKeyDictionary[Any, Any],
    fallback: dict[int, tuple[Any, Any]],
) -> None:
    """Store `(key -> value)` in *weak_map*, falling back to a bounded id-keyed dict."""
    if key is None:
        return
    try:
        weak_map[key] = value
    except TypeError:
        if len(fallback) >= 2000:
            oldest_key = next(iter(fallback))
            fallback.pop(oldest_key, None)
        fallback[id(key)] = (key, value)


def _pop_weak_entry(
    key: Any,
    weak_map: weakref.WeakKeyDictionary[Any, Any],
    fallback: dict[int, tuple[Any, Any]],
) -> Any | None:
    """Retrieve and remove *key* from *weak_map* or *fallback*."""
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

    def __init__(
        self,
        weak_pages: weakref.WeakSet[Any],
        fallback_pages: dict[int, Any],
    ) -> None:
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
            if page_id in self._fallback_pages:
                return True
            return any(id(p) == page_id for p in list(self._weak_pages))
        return False

    def __len__(self) -> int:
        return len(self._weak_pages) + len(self._fallback_pages)


@dataclass(frozen=True)
class _ActionContext:
    """Resolved execution context passed to `PlaywrightDriver` action dispatch handlers."""

    action: AgentAction
    marks: Sequence[ElementMark]
    mark: ElementMark | None
    target_x: float | None
    target_y: float | None
    target_desc: str


class PlaywrightDriver:
    """Synchronous Playwright browser driver implementing `BrowserDriver`."""

    def __init__(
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
        self._page = page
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

    @classmethod
    def launch(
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
    ) -> PlaywrightDriver:
        """Launch a managed synchronous Playwright browser session."""
        profile = resolve_device_profile(device) if device is not None else None

        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise ImportError(
                "Playwright is required to launch a managed browser via PlaywrightDriver.launch(). "
                'Install it with: pip install "reinwright[web]"'
            ) from exc

        pw = sync_playwright().start()
        try:
            launcher = getattr(pw, browser_type)
            browser = launcher.launch(headless=headless)
            if profile is not None:
                context_kwargs = build_device_context_options(profile, viewport=viewport)
                context = browser.new_context(**context_kwargs)
            else:
                context = browser.new_context(viewport=viewport or {"width": 1280, "height": 720})
            page = context.new_page()
            page.set_default_timeout(timeout_ms)
        except Exception:
            pw.stop()
            raise

        return cls(
            page,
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
            _owned_context=context,
            _owned_browser=browser,
            _owned_playwright=pw,
        )

    @property
    def page(self) -> Any:
        """Underlying Playwright Page object."""
        return self._page

    @property
    def device_profile(self) -> DeviceProfile | None:
        """Active mobile/tablet emulation `DeviceProfile`, if launched with `device=`."""
        return self._device_profile

    def goto(
        self,
        url: str,
        *,
        wait_until: Literal["load", "domcontentloaded", "networkidle", "commit"] = "load",
        timeout_ms: int | None = None,
    ) -> None:
        """Navigate the active page to `url`."""
        effective_timeout = self._action_timeout_ms if timeout_ms is None else max(1, int(timeout_ms))
        self._page.goto(url, wait_until=wait_until, timeout=effective_timeout)

    def snapshot(
        self,
        *,
        include_screenshot: bool | None = None,
        annotate_som: bool | None = None,
        max_elements: int | None = None,
        pierce_shadow_dom: bool | None = None,
        pierce_iframes: bool | None = None,
        screenshot_mode: Literal["all", "on-failure", "none", "external", "off"] | None = None,
    ) -> PageSnapshot:
        """Capture current URL, title, Set-of-Mark elements, text, and screenshots."""
        resolved_screenshot = (
            self._include_screenshots if include_screenshot is None else include_screenshot
        )
        if screenshot_mode in ("none", "off") and include_screenshot is None:
            resolved_screenshot = False
        resolved_som = self._annotate_som if annotate_som is None else annotate_som
        if not resolved_screenshot and annotate_som is None:
            resolved_som = False
        resolved_max_elements = self._max_elements if max_elements is None else max(1, int(max_elements))
        resolved_shadow = (
            self._pierce_shadow_dom if pierce_shadow_dom is None else bool(pierce_shadow_dom)
        )
        resolved_iframes = (
            self._pierce_iframes if pierce_iframes is None else bool(pierce_iframes)
        )
        return extract_page_snapshot(
            self._page,
            annotate_som=resolved_som,
            max_elements=resolved_max_elements,
            include_screenshot=resolved_screenshot,
            pierce_shadow_dom=resolved_shadow,
            pierce_iframes=resolved_iframes,
        )

    def _resolve_target(
        self,
        action: AgentAction,
        marks: Sequence[ElementMark],
    ) -> tuple[ElementMark | None, float | None, float | None, str, str | None]:
        """Resolve an action's target mark or coordinates."""
        return resolve_action_target(action, marks)

    def _capture_action_screenshot(
        self,
        action: AgentAction,
        target_x: float | None,
        target_y: float | None,
    ) -> str | None:
        """Capture post-action screenshot and annotate with action marker if coordinates exist."""
        if not self._include_screenshots or not self._capture_action_screenshots:
            return None
        try:
            raw_png = self._page.screenshot(type="png")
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

    def _action_click(self, ctx: _ActionContext) -> str | None:
        loc = self._resolve_mark_locator(ctx.mark, required_methods=("click",))
        if loc is not None:
            self._arm_spa_activity_tracker()
            _call_locator_with_timeout(loc.click, timeout_ms=self._action_timeout_ms)
            self._settle_after_navigation()
            return None
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError("CLICK action requires a valid mark_id or (x, y) coordinates")
        _LOGGER.debug(
            "CLICK using controlled coordinate fallback at (%.1f, %.1f) for %s",
            ctx.target_x,
            ctx.target_y,
            ctx.target_desc or "(coordinates)",
        )
        self._arm_spa_activity_tracker()
        self._page.mouse.click(ctx.target_x, ctx.target_y)
        self._settle_after_navigation()
        return None

    def _action_fill(self, ctx: _ActionContext) -> str | None:
        text = "" if ctx.action.text is None else ctx.action.text
        loc = self._resolve_mark_locator(ctx.mark, required_methods=("fill",))
        if loc is not None:
            _call_locator_with_timeout(loc.fill, text, timeout_ms=self._action_timeout_ms)
            return None
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError("FILL action requires a valid mark_id or (x, y) coordinates")
        _LOGGER.debug(
            "FILL using controlled coordinate/keyboard fallback at (%.1f, %.1f) for %s",
            ctx.target_x,
            ctx.target_y,
            ctx.target_desc or "(coordinates)",
        )
        self._page.mouse.click(ctx.target_x, ctx.target_y)
        self._page.keyboard.press("ControlOrMeta+a")
        self._page.keyboard.press("Backspace")
        if text:
            self._page.keyboard.type(text, delay=0)
        return None

    def _action_type(self, ctx: _ActionContext) -> str | None:
        text = "" if ctx.action.text is None else ctx.action.text
        loc = self._resolve_mark_locator(
            ctx.mark, required_methods=("press_sequentially", "type", "click")
        )
        if loc is not None:
            if text:
                press_seq = getattr(loc, "press_sequentially", None)
                if callable(press_seq):
                    _call_locator_with_timeout(
                        press_seq, text, delay=0, timeout_ms=self._action_timeout_ms
                    )
                    return None
                type_fn = getattr(loc, "type", None)
                if callable(type_fn):
                    _call_locator_with_timeout(
                        type_fn, text, delay=0, timeout_ms=self._action_timeout_ms
                    )
                    return None
            else:
                click_fn = getattr(loc, "click", None)
                if callable(click_fn):
                    _call_locator_with_timeout(click_fn, timeout_ms=self._action_timeout_ms)
                    return None
        _LOGGER.debug(
            "TYPE using controlled coordinate/keyboard fallback for %s",
            ctx.target_desc or "(focused element)",
        )
        if ctx.target_x is not None and ctx.target_y is not None:
            self._page.mouse.click(ctx.target_x, ctx.target_y)
        if text:
            self._page.keyboard.type(text, delay=0)
        return None

    def _action_select(self, ctx: _ActionContext) -> str | None:
        option = "" if ctx.action.text is None else ctx.action.text
        if not option:
            raise ValueError("SELECT action requires `text` specifying the option to select")
        loc = self._resolve_mark_locator(ctx.mark, required_methods=("select_option",))
        if loc is not None:
            self._select_option_on_locator(loc, option)
            return None
        if ctx.target_x is not None and ctx.target_y is not None:
            _LOGGER.debug(
                "SELECT using controlled coordinate JS fallback at (%.1f, %.1f) for %s",
                ctx.target_x,
                ctx.target_y,
                ctx.target_desc or "(coordinates)",
            )
            res = self._page.evaluate(_SELECT_BY_POINT_JS, [ctx.target_x, ctx.target_y, option])
            if not isinstance(res, dict) or not res.get("ok"):
                err_msg = (
                    res.get("error")
                    if isinstance(res, dict)
                    else "Failed to select option at coordinates"
                )
                raise ValueError(str(err_msg))
            return None
        raise ValueError("SELECT action requires a valid mark_id or (x, y) coordinates")

    def _action_press(self, ctx: _ActionContext) -> str | None:
        key = ctx.action.key or "Enter"
        self._arm_spa_activity_tracker()
        if ctx.mark is not None and ctx.mark.selector:
            loc = self._resolve_mark_locator(ctx.mark, required_methods=("press", "click"))
            if loc is not None:
                press_fn = getattr(loc, "press", None)
                if callable(press_fn):
                    _call_locator_with_timeout(press_fn, key, timeout_ms=self._action_timeout_ms)
                    self._settle_after_navigation()
                    return None
        if ctx.target_x is not None and ctx.target_y is not None:
            self._page.mouse.click(ctx.target_x, ctx.target_y)
        self._page.keyboard.press(key)
        self._settle_after_navigation()
        return None

    def _action_scroll(self, ctx: _ActionContext) -> str | None:
        dx, dy = compute_scroll_delta(ctx.action)
        self._page.mouse.wheel(dx, dy)
        return None

    def _action_navigate(self, ctx: _ActionContext) -> str | None:
        if not ctx.action.url:
            raise ValueError("NAVIGATE action requires `url`")
        safe_url = validate_navigate_url(
            ctx.action.url,
            allowed_origins=self._allowed_navigate_origins,
            allowed_domains=self._allowed_navigate_domains,
        )
        self.goto(safe_url)
        return None

    def _action_wait(self, ctx: _ActionContext) -> str | None:
        ms = max(0, int(ctx.action.duration_ms if ctx.action.duration_ms is not None else 500))
        ms = min(ms, self._action_timeout_ms)
        self._page.wait_for_timeout(ms)
        return None

    def _action_hover(self, ctx: _ActionContext) -> str | None:
        loc = self._resolve_mark_locator(ctx.mark, required_methods=("hover",))
        if loc is not None:
            _call_locator_with_timeout(loc.hover, timeout_ms=self._action_timeout_ms)
            return None
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError("HOVER action requires a valid mark_id or (x, y) coordinates")
        _LOGGER.debug(
            "HOVER using controlled coordinate fallback at (%.1f, %.1f) for %s",
            ctx.target_x,
            ctx.target_y,
            ctx.target_desc or "(coordinates)",
        )
        self._page.mouse.move(ctx.target_x, ctx.target_y)
        return None

    def _action_double_click(self, ctx: _ActionContext) -> str | None:
        loc = self._resolve_mark_locator(ctx.mark, required_methods=("dblclick",))
        if loc is not None:
            self._arm_spa_activity_tracker()
            _call_locator_with_timeout(loc.dblclick, timeout_ms=self._action_timeout_ms)
            self._settle_after_navigation()
            return None
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError("DOUBLE_CLICK action requires a valid mark_id or (x, y) coordinates")
        _LOGGER.debug(
            "DOUBLE_CLICK using controlled coordinate fallback at (%.1f, %.1f) for %s",
            ctx.target_x,
            ctx.target_y,
            ctx.target_desc or "(coordinates)",
        )
        self._arm_spa_activity_tracker()
        self._page.mouse.dblclick(ctx.target_x, ctx.target_y)
        self._settle_after_navigation()
        return None

    def _action_right_click(self, ctx: _ActionContext) -> str | None:
        loc = self._resolve_mark_locator(ctx.mark, required_methods=("click",))
        if loc is not None:
            _call_locator_with_timeout(
                loc.click, button="right", timeout_ms=self._action_timeout_ms
            )
            return None
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError("RIGHT_CLICK action requires a valid mark_id or (x, y) coordinates")
        _LOGGER.debug(
            "RIGHT_CLICK using controlled coordinate fallback at (%.1f, %.1f) for %s",
            ctx.target_x,
            ctx.target_y,
            ctx.target_desc or "(coordinates)",
        )
        self._page.mouse.click(ctx.target_x, ctx.target_y, button="right")
        return None

    def _action_drag_and_drop(self, ctx: _ActionContext) -> str | None:
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError(
                "DRAG_AND_DROP action requires a valid source mark_id or (x, y) coordinates"
            )
        dest_x, dest_y = self._resolve_drag_destination(ctx.action, ctx.marks)
        self._page.mouse.move(ctx.target_x, ctx.target_y)
        self._page.mouse.down()
        try:
            self._page.mouse.move(dest_x, dest_y, steps=10)
        except TypeError:
            self._page.mouse.move(dest_x, dest_y)
        self._page.mouse.up()
        return None

    def _action_upload_file(self, ctx: _ActionContext) -> str | None:
        if not ctx.action.file_paths:
            raise ValueError("UPLOAD_FILE action requires non-empty `file_paths`")
        safe_paths = validate_upload_paths(ctx.action.file_paths, self._allowed_upload_dirs)
        locator = self._resolve_upload_locator(ctx.mark)
        locator.set_input_files(safe_paths)
        return None

    def _action_handle_dialog(self, ctx: _ActionContext) -> str | None:
        dialog_action = (ctx.action.dialog_action or "accept").strip().lower()
        if dialog_action not in ("accept", "dismiss"):
            raise ValueError(
                f"Unsupported dialog_action={ctx.action.dialog_action!r}; "
                "expected 'accept' or 'dismiss'"
            )
        prompt_text = ctx.action.dialog_prompt_text
        # Clean up any previously armed but unfired dialog listener to prevent leaks/collisions.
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
                if prompt_text is not None:
                    dialog.accept(prompt_text)
                else:
                    dialog.accept()
            else:
                dialog.dismiss()

        self._pending_dialog_listener = (dialog_page, _on_dialog, cancelled)
        dialog_page.once("dialog", _on_dialog)
        return ctx.target_desc or f"handle_dialog:{dialog_action}"

    def _action_switch_tab(self, ctx: _ActionContext) -> str | None:
        if ctx.action.tab_index is None:
            raise ValueError("SWITCH_TAB action requires `tab_index`")
        context = getattr(self._page, "context", None)
        pages = list(getattr(context, "pages", []) or [])
        if ctx.action.tab_index < 0 or ctx.action.tab_index >= len(pages):
            raise ValueError(
                f"tab_index={ctx.action.tab_index} out of range (open tabs: {len(pages)})"
            )
        target_page = pages[ctx.action.tab_index]
        self._page = target_page
        if self._listeners_attached:
            self._attach_page_listeners(target_page)
        bring_to_front = getattr(target_page, "bring_to_front", None)
        if callable(bring_to_front):
            bring_to_front()
        return ctx.target_desc or f"switch_tab[{ctx.action.tab_index}]"

    def _action_tap(self, ctx: _ActionContext) -> str | None:
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError("TAP action requires a valid mark_id or (x, y) coordinates")
        touchscreen = getattr(self._page, "touchscreen", None)
        tap_fn = getattr(touchscreen, "tap", None)
        tapped = False
        if callable(tap_fn):
            try:
                tap_fn(ctx.target_x, ctx.target_y)
                tapped = True
            except Exception:
                tapped = False
        if not tapped:
            self._page.mouse.click(ctx.target_x, ctx.target_y)
        self._settle_after_navigation()
        return None

    def _action_long_press(self, ctx: _ActionContext) -> str | None:
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError("LONG_PRESS action requires a valid mark_id or (x, y) coordinates")
        hold_ms = max(
            50, int(ctx.action.duration_ms if ctx.action.duration_ms is not None else 800)
        )
        self._page.mouse.move(ctx.target_x, ctx.target_y)
        self._page.mouse.down()
        wait_fn = getattr(self._page, "wait_for_timeout", None)
        if callable(wait_fn):
            wait_fn(hold_ms)
        else:
            time.sleep(hold_ms / 1000.0)
        self._page.mouse.up()
        return None

    def _action_swipe(self, ctx: _ActionContext) -> str | None:
        viewport = getattr(self._page, "viewport_size", None)
        sx, sy, ex, ey, direction = compute_swipe_endpoints(
            ctx.action,
            ctx.marks,
            ctx.target_x,
            ctx.target_y,
            viewport if isinstance(viewport, Mapping) else None,
        )
        self._page.mouse.move(sx, sy)
        self._page.mouse.down()
        try:
            self._page.mouse.move(ex, ey, steps=10)
        except TypeError:
            self._page.mouse.move(ex, ey)
        self._page.mouse.up()
        return ctx.target_desc or f"swipe:{direction}"

    def _action_press_back(self, ctx: _ActionContext) -> str | None:
        go_back = getattr(self._page, "go_back", None)
        if not callable(go_back):
            raise ValueError("PRESS_BACK is not supported on this page")
        try:
            go_back(timeout=self._action_timeout_ms)
        except TypeError:
            go_back()
        self._settle_after_navigation()
        return ctx.target_desc or "press_back"

    def _action_deep_link(self, ctx: _ActionContext) -> str | None:
        url = (ctx.action.url or ctx.action.text or "").strip()
        if not url:
            raise ValueError("DEEP_LINK action requires `url`")
        parsed_dl = urlparse(url)
        if parsed_dl.scheme.lower() not in ("http", "https"):
            raise ValueError(
                "DEEP_LINK action only permits http/https URLs on web driver, "
                f"got scheme {parsed_dl.scheme!r}"
            )
        validate_navigate_url(
            url,
            allowed_origins=self._allowed_navigate_origins,
            allowed_domains=self._allowed_navigate_domains,
        )
        self.goto(url)
        return ctx.target_desc or f"deep_link:{_shared_redact_url(url)}"

    def _action_hide_keyboard(self, ctx: _ActionContext) -> str | None:
        eval_fn = getattr(self._page, "evaluate", None)
        if callable(eval_fn):
            with contextlib.suppress(Exception):
                eval_fn(
                    "() => { if (document.activeElement && "
                    "typeof document.activeElement.blur === 'function') "
                    "document.activeElement.blur(); }"
                )
        return ctx.target_desc or "hide_keyboard"

    def _action_pinch(self, ctx: _ActionContext) -> str | None:
        direction = (ctx.action.direction or ctx.action.text or "out").strip().lower()
        delta_y = -120 if direction in ("in", "zoom_in", "expand") else 120
        with contextlib.suppress(Exception):
            self._page.mouse.wheel(0, delta_y)
        return ctx.target_desc or f"pinch:{direction}"

    def _action_background_app(self, ctx: _ActionContext) -> str | None:
        ms = max(
            0,
            min(
                int(ctx.action.duration_ms if ctx.action.duration_ms is not None else 200),
                5000,
            ),
        )
        wait_fn = getattr(self._page, "wait_for_timeout", None)
        if callable(wait_fn):
            wait_fn(ms)
        elif ms > 0:
            time.sleep(ms / 1000.0)
        return ctx.target_desc or f"background_app:{ms}ms"

    _ACTION_HANDLERS: ClassVar[
        dict[ActionType, Callable[[PlaywrightDriver, _ActionContext], str | None]]
    ] = {
        ActionType.CLICK: _action_click,
        ActionType.FILL: _action_fill,
        ActionType.TYPE: _action_type,
        ActionType.SELECT: _action_select,
        ActionType.PRESS: _action_press,
        ActionType.SCROLL: _action_scroll,
        ActionType.NAVIGATE: _action_navigate,
        ActionType.WAIT: _action_wait,
        ActionType.HOVER: _action_hover,
        ActionType.DOUBLE_CLICK: _action_double_click,
        ActionType.RIGHT_CLICK: _action_right_click,
        ActionType.DRAG_AND_DROP: _action_drag_and_drop,
        ActionType.UPLOAD_FILE: _action_upload_file,
        ActionType.HANDLE_DIALOG: _action_handle_dialog,
        ActionType.SWITCH_TAB: _action_switch_tab,
        ActionType.TAP: _action_tap,
        ActionType.LONG_PRESS: _action_long_press,
        ActionType.SWIPE: _action_swipe,
        ActionType.PRESS_BACK: _action_press_back,
        ActionType.DEEP_LINK: _action_deep_link,
        ActionType.HIDE_KEYBOARD: _action_hide_keyboard,
        ActionType.PINCH: _action_pinch,
        ActionType.BACKGROUND_APP: _action_background_app,
    }

    def execute_action(
        self,
        action: AgentAction,
        marks: Sequence[ElementMark],
        *,
        capture_screenshot: bool | None = None,
        timeout_s: float | None = None,
    ) -> ActionOutcome:
        """Execute a single proposed `AgentAction` on the Playwright page."""
        start = time.perf_counter()
        mark, target_x, target_y, target_desc, resolve_error = self._resolve_target(action, marks)

        if action.action == ActionType.DONE:
            return ActionOutcome(
                success=True,
                target_description="done",
                url_after=self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        if action.action == ActionType.FAIL:
            return ActionOutcome(
                success=False,
                error=action.reason or "AI reported failure",
                target_description="fail",
                url_after=self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        if resolve_error is not None:
            return ActionOutcome(
                success=False,
                error=resolve_error,
                target_description=target_desc,
                url_after=self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        if (
            mark is not None
            and mark.disabled
            and action.action in _DISABLED_GUARDED_ACTIONS
        ):
            return ActionOutcome(
                success=False,
                error=(
                    f"Cannot execute {action.action.value.upper()} on disabled element "
                    f"{target_desc or f'mark_id={mark.mark_id}'}"
                ),
                target_x=target_x,
                target_y=target_y,
                target_description=target_desc,
                url_after=self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        if timeout_s is not None and timeout_s <= 0.0:
            return ActionOutcome(
                success=False,
                error="Action timed out: remaining goal timeout budget exhausted",
                target_x=target_x,
                target_y=target_y,
                target_description=target_desc,
                url_after=self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        prev_timeout_ms = self._action_timeout_ms
        timeout_overridden = False
        set_default_timeout_fn = getattr(self._page, "set_default_timeout", None)
        if timeout_s is not None:
            budget_ms = max(1, int(timeout_s * 1000.0))
            if budget_ms < self._action_timeout_ms:
                self._action_timeout_ms = budget_ms
                timeout_overridden = True
                if callable(set_default_timeout_fn):
                    with contextlib.suppress(Exception):
                        set_default_timeout_fn(budget_ms)

        prior_dialog_listener = self._pending_dialog_listener
        try:
            handler = self._ACTION_HANDLERS.get(action.action)
            if handler is None:
                raise ValueError(f"Unsupported action type: {action.action}")
            ctx = _ActionContext(
                action=action,
                marks=marks,
                mark=mark,
                target_x=target_x,
                target_y=target_y,
                target_desc=target_desc,
            )
            updated_desc = handler(self, ctx)
            if updated_desc is not None:
                target_desc = updated_desc
        except Exception as exc:
            shot = (
                None
                if capture_screenshot is False
                else self._capture_action_screenshot(action, target_x, target_y)
            )
            return ActionOutcome(
                success=False,
                error=str(exc),
                target_x=target_x,
                target_y=target_y,
                target_description=target_desc,
                url_after=self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
                screenshot_b64=shot,
            )
        finally:
            if timeout_overridden:
                self._action_timeout_ms = prev_timeout_ms
                if callable(set_default_timeout_fn):
                    with contextlib.suppress(Exception):
                        set_default_timeout_fn(prev_timeout_ms)
            if (
                action.action != ActionType.HANDLE_DIALOG
                and prior_dialog_listener is not None
                and self._pending_dialog_listener is prior_dialog_listener
            ):
                self._clear_pending_dialog_listener()

        shot = (
            None
            if capture_screenshot is False
            else self._capture_action_screenshot(action, target_x, target_y)
        )
        return ActionOutcome(
            success=True,
            target_x=target_x,
            target_y=target_y,
            target_description=target_desc,
            url_after=self.current_url(),
            duration_ms=(time.perf_counter() - start) * 1000.0,
            screenshot_b64=shot,
        )

    def _resolve_drag_destination(
        self,
        action: AgentAction,
        marks: Sequence[ElementMark],
    ) -> tuple[float, float]:
        """Resolve destination `(x, y)` coordinates for `DRAG_AND_DROP`."""
        return resolve_drag_destination(action, marks)

    def _direct_child_frames(self, parent_frame: Any) -> list[Any]:
        """Return ordered direct child `Frame` objects of `parent_frame`."""
        return _direct_child_frames_of(self._page, parent_frame)

    def _match_child_frame_in_tree(self, parent_frame: Any, segment: str) -> Any | None:
        """Resolve a single `frame_path` segment among `parent_frame`'s direct children."""
        children = self._direct_child_frames(parent_frame)
        if not children:
            return None

        idx_match = _FRAME_INDEX_RE.match(segment)
        if idx_match:
            idx = int(idx_match.group(1)) - 1
            if 0 <= idx < len(children):
                return children[idx]
            return None

        nth_match = _IFRAME_NTH_RE.match(segment)
        if nth_match:
            idx = int(nth_match.group(1))
            if 0 <= idx < len(children):
                return children[idx]
            return None

        nth_type_match = _IFRAME_NTH_OF_TYPE_RE.match(segment)
        if nth_type_match:
            idx = int(nth_type_match.group(1)) - 1
            if 0 <= idx < len(children):
                return children[idx]
            return None

        id_match = _IFRAME_ID_RE.match(segment)
        if id_match:
            target_id = id_match.group(1).strip()
            for child in children:
                if str(getattr(child, "id", "") or getattr(child, "frame_id", "") or "").strip() == target_id:
                    return child
                frame_el_fn = getattr(child, "frame_element", None)
                if callable(frame_el_fn):
                    with contextlib.suppress(Exception):
                        el = frame_el_fn()
                        get_attr = getattr(el, "get_attribute", None)
                        if callable(get_attr) and str(get_attr("id") or "").strip() == target_id:
                            return child
            return None

        attr_match = _IFRAME_ATTR_RE.match(segment)
        if attr_match:
            attr_name, attr_val = attr_match.group(1), attr_match.group(2)
            for child in children:
                if attr_name == "name" and str(getattr(child, "name", "") or "").strip() == attr_val:
                    return child
                if attr_name == "src" and str(getattr(child, "url", "") or "").strip() == attr_val:
                    return child
                py_attr = attr_name.replace("-", "_")
                if str(getattr(child, py_attr, "") or "").strip() == attr_val:
                    return child
                frame_el_fn = getattr(child, "frame_element", None)
                if callable(frame_el_fn):
                    with contextlib.suppress(Exception):
                        el = frame_el_fn()
                        get_attr = getattr(el, "get_attribute", None)
                        if callable(get_attr) and str(get_attr(attr_name) or "").strip() == attr_val:
                            return child
            return None

        # Match exact frame name first, then exact frame URL (including about:blank / about:srcdoc).
        # Always fail closed when multiple sibling frames share the same name or URL.
        name_matches = [
            child for child in children if str(getattr(child, "name", "") or "").strip() == segment
        ]
        if len(name_matches) == 1:
            return name_matches[0]
        if len(name_matches) > 1:
            raise ValueError(
                f"Ambiguous frame_path segment {segment!r}: matched {len(name_matches)} "
                "sibling frames with the same name"
            )

        url_matches = [
            child for child in children if str(getattr(child, "url", "") or "").strip() == segment
        ]
        if len(url_matches) == 1:
            return url_matches[0]
        if len(url_matches) > 1:
            raise ValueError(
                f"Ambiguous frame_path segment {segment!r}: matched {len(url_matches)} "
                "sibling frames with the same URL"
            )

        return None

    def _resolve_frame_scope(self, frame_path: Sequence[str] | None) -> Any:
        """Walk `frame_path` segment-by-segment from `self._page` to a `Frame` or `FrameLocator`.

        Never silently falls back to top-level `self._page` when `frame_path` is non-empty.
        """
        if not frame_path:
            return self._page

        segments = [str(seg or "").strip() for seg in frame_path]
        if any(not seg for seg in segments):
            raise ValueError(f"Invalid empty segment in frame_path={list(frame_path)!r}")

        current: Any = self._page
        current_frame: Any | None = getattr(self._page, "main_frame", None) or self._page

        for seg in segments:
            if current_frame is not None:
                # Raw CSS/Playwright iframe selectors and 1-based frame_<N> prefer native
                # frame_locator chaining when available so nested/unnamed/srcdoc iframes work
                # directly inside Playwright without DOM race conditions.
                if _is_raw_frame_selector(seg) or _FRAME_INDEX_RE.match(seg):
                    fl_fn = getattr(current, "frame_locator", None)
                    if callable(fl_fn):
                        current = fl_fn(_segment_to_frame_locator_selector(seg))
                        current_frame = None
                        continue
                    matched = self._match_child_frame_in_tree(current_frame, seg)
                    if matched is None:
                        raise ValueError(
                            f"Could not resolve iframe segment {seg!r} in frame_path={list(frame_path)!r}"
                        )
                    current = matched
                    current_frame = matched
                    continue

                matched = self._match_child_frame_in_tree(current_frame, seg)
                if matched is not None:
                    current = matched
                    current_frame = matched
                    continue

                fl_fn = getattr(current, "frame_locator", None)
                if callable(fl_fn):
                    current = fl_fn(_segment_to_frame_locator_selector(seg))
                    current_frame = None
                    continue

                raise ValueError(
                    f"Could not resolve iframe segment {seg!r} in frame_path={list(frame_path)!r}"
                )

            fl_fn = getattr(current, "frame_locator", None)
            if not callable(fl_fn):
                raise ValueError(
                    f"Cannot chain nested iframe segment {seg!r} on {type(current).__name__} "
                    f"for frame_path={list(frame_path)!r}"
                )
            current = fl_fn(_segment_to_frame_locator_selector(seg))

        return current

    def _resolve_raw_locator(
        self,
        selector: str,
        frame_path: Sequence[str] | None = None,
    ) -> Any:
        """Resolve a Playwright Locator (without `.first`) for `selector`, piercing iframes."""
        scope = self._resolve_frame_scope(frame_path)
        locator_fn = getattr(scope, "locator", None)
        if not callable(locator_fn):
            raise ValueError(f"Resolved scope {type(scope).__name__} does not expose .locator()")
        return locator_fn(selector)

    def _resolve_locator(
        self,
        selector: str,
        frame_path: Sequence[str] | None = None,
    ) -> Any:
        """Resolve a Playwright Locator for `selector`, piercing iframes when `frame_path` is set."""
        return self._resolve_raw_locator(selector, frame_path).first

    def _disambiguate_locator_by_bbox(self, raw_locator: Any, mark: ElementMark) -> Any | None:
        """Sanity-check single-match bbox and pick the unique match closest to `mark.bbox` when >1."""
        count_fn = getattr(raw_locator, "count", None)
        if not callable(count_fn):
            return raw_locator.first
        try:
            total = count_fn()
        except Exception as exc:
            _LOGGER.debug("Locator count() failed for %r: %s", mark.selector, exc)
            return raw_locator.first
        if type(total) is not int:
            return raw_locator.first
        if total == 0:
            # Keep raw_locator.first so Playwright runs auto-wait and fails closed on
            # detached/missing elements instead of faking coordinate clicks.
            return raw_locator.first

        if total == 1:
            cand = raw_locator.first
            # Cheap bbox sanity check for single matches when mark has a real non-origin bbox.
            # Rejects only severe 2D jumps (both X and Y far away), preserving vertical/horizontal
            # scrolls and synthetic (0, 0) unit-test bboxes.
            if (
                mark.bbox.width > 0.0
                and mark.bbox.height > 0.0
                and not (mark.bbox.x == 0.0 and mark.bbox.y == 0.0)
            ):
                bbox_fn = getattr(cand, "bounding_box", None)
                if callable(bbox_fn):
                    box: Any = None
                    with contextlib.suppress(Exception):
                        box = bbox_fn()
                    if isinstance(box, dict) and _is_single_match_bbox_divergent(box, mark):
                        _LOGGER.debug(
                            "Single-match locator %r bbox diverged in 2D from mark_id=%d; rejecting match",
                            mark.selector,
                            mark.mark_id,
                        )
                        return None
            return cand

        nth_fn = getattr(raw_locator, "nth", None)
        if not callable(nth_fn):
            return None

        indexed_boxes: list[tuple[int, Mapping[str, Any]]] = []
        for idx in range(min(total, 25)):
            cand = nth_fn(idx)
            bbox_fn = getattr(cand, "bounding_box", None)
            if not callable(bbox_fn):
                continue
            try:
                box = bbox_fn()
            except Exception:
                continue
            if isinstance(box, dict):
                indexed_boxes.append((idx, box))

        chosen_idx = _select_closest_bbox_index(indexed_boxes, mark)
        if chosen_idx is None:
            return None
        return nth_fn(chosen_idx)

    def _resolve_mark_locator(
        self,
        mark: ElementMark | None,
        *,
        required_methods: tuple[str, ...],
    ) -> Any | None:
        """Resolve an actionable Playwright Locator for `mark`, or `None` for controlled fallback.

        Raises `ValueError` immediately if `mark.frame_path` is non-empty and cannot be
        resolved (never silently falling back to top-level page locators).
        """
        if mark is None or not (mark.selector or "").strip():
            return None
        if not callable(getattr(self._page, "locator", None)):
            return None

        raw_locator = self._resolve_raw_locator(mark.selector, mark.frame_path)
        has_required = any(callable(getattr(raw_locator, m, None)) for m in required_methods)
        if not has_required:
            _LOGGER.debug(
                "Locator for %r does not expose %s; allowing controlled coordinate fallback",
                mark.selector,
                "/".join(required_methods),
            )
            return None

        resolved = self._disambiguate_locator_by_bbox(raw_locator, mark)
        if resolved is None:
            _LOGGER.debug(
                "Ambiguous locator %r could not be uniquely matched to mark_id=%d bbox; "
                "allowing controlled coordinate fallback",
                mark.selector,
                mark.mark_id,
            )
            return None
        return resolved

    def _resolve_upload_locator(self, mark: ElementMark | None) -> Any:
        """Resolve a Playwright Locator for file upload, piercing iframes if needed."""
        if mark is not None and mark.selector:
            return self._resolve_locator(mark.selector, mark.frame_path)
        return self._page.locator('input[type="file"]').first

    def _select_option_on_locator(self, loc: Any, option: str) -> None:
        """Select an option on a resolved `<select>` Locator by label (short probe) or value."""
        label_timeout_ms = min(self._action_timeout_ms, 2_000)
        try:
            loc.select_option(label=option, timeout=label_timeout_ms)
        except Exception:
            loc.select_option(value=option, timeout=self._action_timeout_ms)

    def _select_via_locator(
        self,
        selector: str,
        option: str,
        *,
        frame_path: Sequence[str] | None = None,
    ) -> None:
        """Select an option on a `<select>` element by label (short probe timeout) or value."""
        loc = self._resolve_locator(selector, frame_path)
        self._select_option_on_locator(loc, option)

    def _arm_spa_activity_tracker(self) -> None:
        """Idempotently install lightweight in-flight fetch/XHR tracking on the active page.

        Skipped when a dialog listener is armed so an impending/open JS dialog can never
        block execution, and bounded via `wait_for_function(..., timeout=...)` when supported.
        """
        if self._pending_dialog_listener is not None:
            return
        add_init = getattr(self._page, "add_init_script", None)
        if callable(add_init) and self._mark_observed(
            self._page,
            self._spa_init_script_pages,
            self._spa_init_script_pages_fallback,
        ):
            with contextlib.suppress(Exception):
                add_init(_SPA_ACTIVITY_TRACKER_JS)

        tracker_timeout_ms = max(50, min(250, int(self._action_timeout_ms)))
        wait_fn = getattr(self._page, "wait_for_function", None)
        if callable(wait_fn):
            try:
                wait_fn(_SPA_ACTIVITY_TRACKER_JS, timeout=tracker_timeout_ms)
                return
            except Exception as exc:
                _LOGGER.debug("Ignoring bounded SPA tracker install error: %s", exc)
                return

        eval_fn = getattr(self._page, "evaluate", None)
        if callable(eval_fn):
            with contextlib.suppress(Exception):
                eval_fn(_SPA_ACTIVITY_TRACKER_JS)

    def _delay_route_ms(self, delay_ms: int, *, target_page: Any | None = None) -> None:
        """Delay a mocked route without blocking Playwright's sync greenlet dispatcher.

        Uses `page.wait_for_timeout(...)` so concurrent routes and browser events continue
        to run while this route waits, bounded by `MAX_ROUTE_DELAY_MS`. Falls back to
        capped `time.sleep` only on test stubs that do not expose `wait_for_timeout`.
        """
        if delay_ms <= 0:
            return
        capped_ms = min(int(delay_ms), MAX_ROUTE_DELAY_MS)
        page = target_page if target_page is not None else self._page
        is_closed_fn = getattr(page, "is_closed", None)
        if callable(is_closed_fn):
            with contextlib.suppress(Exception):
                if is_closed_fn():
                    return
        wait_fn = getattr(page, "wait_for_timeout", None)
        if callable(wait_fn):
            try:
                wait_fn(capped_ms)
                return
            except Exception as exc:
                _LOGGER.debug("Route wait_for_timeout(%dms) interrupted: %s", capped_ms, exc)
                return
        time.sleep(capped_ms / 1000.0)

    def _settle_after_navigation(self) -> None:
        """Stabilize DOM/SPA updates after click/navigation with a bounded fast-exiting window.

        Waits for `domcontentloaded` (if a document load is in progress) followed by a
        lightweight in-page `requestAnimationFrame` + `MutationObserver` quiescence +
        in-flight `fetch`/`XHR` check. Fast-exits in ~40-80ms on idle/static pages,
        uses Playwright's `wait_for_function(..., timeout=...)` so a stalled page or
        unexpected dialog can never hang the step, skips JS evaluation while a dialog
        listener is pending, and fails safe on fake/mock pages in unit tests.
        """
        if self._pending_dialog_listener is not None:
            _LOGGER.debug("Skipping SPA settle JS evaluation while a dialog listener is pending")
            return

        budget_ms = max(50, min(_SPA_SETTLE_MAX_WAIT_MS, int(self._action_timeout_ms)))
        deadline = time.perf_counter() + (budget_ms / 1000.0)

        wait_load = getattr(self._page, "wait_for_load_state", None)
        if callable(wait_load):
            with contextlib.suppress(Exception):
                wait_load("domcontentloaded", timeout=min(budget_ms, 1_000))

        wait_fn = getattr(self._page, "wait_for_function", None)
        eval_fn = getattr(self._page, "evaluate", None)
        if not callable(wait_fn) and not callable(eval_fn):
            return

        for attempt in range(2):
            remaining_ms = int((deadline - time.perf_counter()) * 1000.0)
            if remaining_ms < 20:
                return
            settle_opts = {
                "quietMs": min(_SPA_SETTLE_QUIET_MS, remaining_ms),
                "maxWaitMs": remaining_ms,
            }
            try:
                if callable(wait_fn):
                    wait_fn(
                        _SPA_SETTLE_JS,
                        arg=settle_opts,
                        timeout=max(50, remaining_ms + 150),
                    )
                elif callable(eval_fn):
                    eval_fn(_SPA_SETTLE_JS, settle_opts)
                return
            except Exception as exc:
                msg = str(exc).lower()
                if attempt == 0 and ("execution context" in msg or "navigat" in msg):
                    if callable(wait_load):
                        with contextlib.suppress(Exception):
                            wait_load("domcontentloaded", timeout=max(50, min(remaining_ms, 500)))
                    continue
                _LOGGER.debug("Ignoring SPA settle evaluation error: %s", exc)
                return

    def current_url(self) -> str:
        """Return the current page URL."""
        try:
            return str(self._page.url or "")
        except Exception:
            return ""

    def title(self) -> str:
        """Return the current page title."""
        try:
            return str(self._page.title() or "")
        except Exception:
            return ""

    def page_text(self) -> str:
        """Return visible body text of the current page."""
        try:
            result = self._page.evaluate(_PAGE_TEXT_JS)
            return str(result or "")
        except Exception:
            return ""

    def cookies(self) -> list[dict[str, Any]]:
        """Return current browser context cookies."""
        try:
            raw = self._page.context.cookies()
            return [dict(c) for c in raw]
        except Exception:
            return []

    def local_storage(self) -> dict[str, str]:
        """Return key/value pairs from `window.localStorage`."""
        try:
            result = self._page.evaluate(_LOCAL_STORAGE_JS)
            if isinstance(result, dict):
                return {str(k): str(v) for k, v in result.items()}
        except Exception as exc:
            _LOGGER.debug("Failed to read browser localStorage: %s", exc)
        return {}

    def mock_route(self, config: MockRouteConfig) -> None:
        """Register a deterministic Playwright route mock or abort rule."""
        pattern = _compile_route_pattern(config.url_pattern)
        desired_method = config.method.upper() if config.method else None
        route_page = self._page

        def _handle_route(route: Any, request: Any = None) -> None:
            req = request if request is not None else getattr(route, "request", None)
            req_method = str(getattr(req, "method", "") or "").upper()
            if desired_method and req_method and req_method != desired_method:
                fallback = getattr(route, "fallback", None)
                if callable(fallback):
                    fallback()
                else:
                    route.continue_()
                return

            if config.delay_ms > 0:
                self._delay_route_ms(config.delay_ms, target_page=route_page)

            req_url = str(getattr(req, "url", "") or config.url_pattern)
            req_headers = _safe_headers(req)
            req_body = _extract_request_body(req)
            resource_type = str(getattr(req, "resource_type", "") or "xhr")
            gql_op = _extract_graphql_operation(req_body, req_url)
            started_offset_ms = max(0.0, (time.perf_counter() - self._session_start) * 1000.0)
            self._mark_request_mocked(req)

            if config.abort:
                route.abort()
                record = NetworkRecord(
                    method=req_method or desired_method or "GET",
                    url=req_url,
                    status=None,
                    resource_type=resource_type,
                    request_headers=req_headers,
                    response_headers={},
                    request_body=req_body,
                    response_body=None,
                    failed=True,
                    failure_text="Aborted by mock_route",
                    duration_ms=float(config.delay_ms),
                    started_offset_ms=started_offset_ms,
                    graphql_operation=gql_op,
                    source="mock",
                )
            else:
                resp_headers, body_str, resp_body, redacted_resp_headers = (
                    _build_mock_route_fulfillment(config)
                )
                route.fulfill(
                    status=config.status,
                    headers=resp_headers,
                    body=body_str,
                )
                if (
                    body_str
                    and "text/event-stream" in redacted_resp_headers.get("content-type", "").lower()
                ):
                    self._emit_sse_frames(req_url, body_str)
                record = NetworkRecord(
                    method=req_method or desired_method or "GET",
                    url=req_url,
                    status=config.status,
                    resource_type=resource_type,
                    request_headers=req_headers,
                    response_headers=redacted_resp_headers,
                    request_body=req_body,
                    response_body=resp_body,
                    failed=False,
                    failure_text=None,
                    duration_ms=float(config.delay_ms),
                    started_offset_ms=started_offset_ms,
                    graphql_operation=gql_op,
                    source="mock",
                )

            for cb in list(self._network_callbacks):
                cb(record)

        self._page.route(pattern, _handle_route)
        self._registered_routes.append((pattern, _handle_route))
        self._registered_route_targets.append((self._page, pattern, _handle_route))

    def clear_routes(self) -> None:
        """Remove registered mock routes without disturbing external (e.g. chaos) routes."""
        fallback_pages: list[Any] = []
        seen_fallback_ids: set[int] = set()
        for target_page, pattern, handler in list(self._registered_route_targets):
            unroute = getattr(target_page, "unroute", None)
            if callable(unroute):
                try:
                    unroute(pattern, handler)
                except TypeError:
                    with contextlib.suppress(Exception):
                        unroute(pattern)
                except Exception as exc:
                    _LOGGER.debug("Failed to unroute pattern %r: %s", pattern, exc)
            elif id(target_page) not in seen_fallback_ids:
                seen_fallback_ids.add(id(target_page))
                fallback_pages.append(target_page)

        for target_page in fallback_pages:
            unroute_all = getattr(target_page, "unroute_all", None)
            if callable(unroute_all):
                try:
                    unroute_all(behavior="ignoreErrors")
                except TypeError:
                    unroute_all()

        self._registered_routes.clear()
        self._registered_route_targets.clear()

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

        if self._listeners_attached:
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

    def detach_listeners(self) -> None:
        """Idempotently detach all page, WebSocket, SSE, and dialog listeners without closing the page."""
        pages: list[Any] = []
        seen_page_ids: set[int] = set()
        for candidate in (
            self._page,
            *list(self._observed_pages),
            *list(self._observed_pages_fallback.values()),
        ):
            if candidate is None:
                continue
            page_id = id(candidate)
            if page_id not in seen_page_ids:
                seen_page_ids.add(page_id)
                pages.append(candidate)

        page_listener_pairs: tuple[tuple[str, Callable[[Any], None]], ...] = (
            ("request", self._handle_request),
            ("response", self._handle_response),
            ("requestfailed", self._handle_request_failed),
            ("console", self._handle_console),
            ("pageerror", self._handle_page_error),
            ("websocket", self._handle_websocket),
        )
        for page in pages:
            remove_fn = getattr(page, "remove_listener", None)
            if not callable(remove_fn):
                remove_fn = getattr(page, "off", None)
            if callable(remove_fn):
                for event_name, handler in page_listener_pairs:
                    with contextlib.suppress(Exception):
                        remove_fn(event_name, handler)

        ws_listeners = list(self._ws_listeners)
        self._ws_listeners.clear()
        for ws_ref, is_weak, event_name, handler in ws_listeners:
            ws_obj = ws_ref() if is_weak else ws_ref
            if ws_obj is None:
                continue
            remove_fn = getattr(ws_obj, "remove_listener", None)
            if not callable(remove_fn):
                remove_fn = getattr(ws_obj, "off", None)
            if callable(remove_fn):
                with contextlib.suppress(Exception):
                    remove_fn(event_name, handler)

        self._detach_sse_finish_listeners()
        self._pending_sse_responses.clear()
        self._pending_sse_responses_fallback.clear()
        self._clear_pending_dialog_listener()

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
        self,
        obj: Any,
        weak_set: weakref.WeakSet[Any],
        fallback: dict[int, Any],
    ) -> bool:
        """Return True if *obj* is newly registered as observed, False if already observed."""
        return _mark_observed_obj(obj, weak_set, fallback)

    def _record_request_start(self, request: Any, ts: float) -> None:
        """Track request start timestamp via weak reference (avoiding `id()` GC reuse bugs)."""
        _record_weak_entry(
            request, ts, self._request_start_times, self._request_start_times_fallback
        )

    def _pop_request_start(self, request: Any) -> float | None:
        """Retrieve and remove a tracked request start timestamp."""
        return _pop_weak_entry(
            request, self._request_start_times, self._request_start_times_fallback
        )

    def _mark_request_mocked(self, request: Any) -> None:
        """Mark a request as fulfilled/aborted by `mock_route` to deduplicate browser events."""
        if request is None:
            return
        try:
            self._mocked_requests.add(request)
        except TypeError:
            if len(self._mocked_requests_fallback) >= 2000:
                oldest_key = next(iter(self._mocked_requests_fallback))
                self._mocked_requests_fallback.pop(oldest_key, None)
            self._mocked_requests_fallback[id(request)] = request

    def _consume_mocked_request(self, request: Any) -> bool:
        """Return True and clear flag if *request* was handled by `mock_route`."""
        if request is None:
            return False
        try:
            if request in self._mocked_requests:
                self._mocked_requests.discard(request)
                return True
            return False
        except TypeError:
            entry = self._mocked_requests_fallback.get(id(request))
            if entry is request:
                self._mocked_requests_fallback.pop(id(request), None)
                return True
            return False

    def _clear_pending_dialog_listener(self) -> None:
        """Detach and cancel any armed `HANDLE_DIALOG` listener so it cannot leak across actions."""
        pending = self._pending_dialog_listener
        self._pending_dialog_listener = None
        if pending is None:
            return
        dialog_page, handler, cancelled = pending
        cancelled[0] = True
        remove_fn = getattr(dialog_page, "remove_listener", None) or getattr(
            dialog_page, "off", None
        )
        if callable(remove_fn):
            with contextlib.suppress(Exception):
                remove_fn("dialog", handler)

    def _ensure_sse_finish_listener(self, page: Any) -> None:
        """Lazily attach a `requestfinished` listener only when an open SSE stream is tracked."""
        if page is None or not callable(getattr(page, "on", None)):
            return
        if self._mark_observed(
            page,
            self._sse_finish_listener_pages,
            self._sse_finish_listener_pages_fallback,
        ):
            page.on("requestfinished", self._handle_request_finished)

    def _detach_sse_finish_listeners(self) -> None:
        """Detach lazy `requestfinished` listeners when no open SSE streams remain."""
        pages = list(self._sse_finish_listener_pages) + list(
            self._sse_finish_listener_pages_fallback.values()
        )
        self._sse_finish_listener_pages.clear()
        self._sse_finish_listener_pages_fallback.clear()
        for page in pages:
            remove_fn = getattr(page, "remove_listener", None) or getattr(page, "off", None)
            if callable(remove_fn):
                with contextlib.suppress(Exception):
                    remove_fn("requestfinished", self._handle_request_finished)

    def _resolve_response_page(self, response: Any, request: Any) -> Any:
        """Resolve the Playwright Page owning *response* (falling back to `self._page`)."""
        for obj in (response, request):
            if obj is None:
                continue
            try:
                frame = getattr(obj, "frame", None)
                if callable(frame):
                    frame = frame()
                page = getattr(frame, "page", None) if frame is not None else None
                if callable(page):
                    page = page()
                if page is not None:
                    return page
            except Exception:
                continue
        return self._page

    def _track_pending_sse_response(self, request: Any, response: Any) -> None:
        """Remember an open SSE response until `requestfinished` fires on its owning page."""
        if request is None or not self._ws_callbacks:
            return
        try:
            self._pending_sse_responses[request] = response
        except TypeError:
            if len(self._pending_sse_responses_fallback) >= 2000:
                oldest_key = next(iter(self._pending_sse_responses_fallback))
                self._pending_sse_responses_fallback.pop(oldest_key, None)
            self._pending_sse_responses_fallback[id(request)] = (request, response)
        target_page = self._resolve_response_page(response, request)
        self._ensure_sse_finish_listener(target_page)

    def _pop_pending_sse_response(self, request: Any) -> Any | None:
        """Retrieve and remove a tracked open SSE response."""
        if request is None:
            return None
        try:
            res = self._pending_sse_responses.pop(request, None)
        except TypeError:
            entry = self._pending_sse_responses_fallback.get(id(request))
            if entry is not None and entry[0] is request:
                self._pending_sse_responses_fallback.pop(id(request), None)
                res = entry[1]
            else:
                res = None
        if not self._pending_sse_responses and not self._pending_sse_responses_fallback:
            self._detach_sse_finish_listeners()
        return res

    def _attach_page_listeners(self, page: Any) -> None:
        """Attach Playwright page event handlers once per page object."""
        if not self._mark_observed(page, self._observed_pages, self._observed_pages_fallback):
            return
        page.on("request", self._handle_request)
        page.on("response", self._handle_response)
        page.on("requestfailed", self._handle_request_failed)
        page.on("console", self._handle_console)
        page.on("pageerror", self._handle_page_error)
        page.on("websocket", self._handle_websocket)

    def _handle_request(self, request: Any) -> None:
        self._record_request_start(request, time.perf_counter())

    def _handle_request_finished(self, request: Any) -> None:
        """Parse deferred SSE frames once a streaming `text/event-stream` response closes."""
        response = self._pop_pending_sse_response(request)
        if response is None or not self._ws_callbacks:
            return
        with contextlib.suppress(Exception):
            response._reinwright_finished = True
        try:
            resp_headers = _safe_headers(response)
            resp_url = str(getattr(response, "url", "") or getattr(request, "url", "") or "")
            sse_raw_text = _read_response_text_safely(
                response,
                resp_headers=resp_headers,
                max_bytes=self._max_response_body_bytes,
            )
            if sse_raw_text:
                self._emit_sse_frames(resp_url, sse_raw_text)
        except Exception as exc:
            _LOGGER.debug("Ignoring error while finalizing deferred SSE response: %s", exc)
            return

    def _emit_sse_frames(self, url: str, raw_text: str) -> None:
        """Parse an SSE stream body and forward each frame to realtime observers."""
        if not self._ws_callbacks or not raw_text:
            return
        for frame in parse_sse_frames(raw_text):
            record = WebSocketMessageRecord(
                url=url,
                direction="received",
                payload=_parse_sse_payload(frame.data),
                raw_text=frame.data,
                event_type=frame.event or "sse",
            )
            for cb in list(self._ws_callbacks):
                cb(record)

    def _handle_response(self, response: Any) -> None:
        if not self._network_callbacks and not self._ws_callbacks:
            return
        try:
            request = getattr(response, "request", None)
            if request is not None and self._consume_mocked_request(request):
                self._pop_request_start(request)
                return

            resp_headers = _safe_headers(response)
            content_type = resp_headers.get("content-type", "").lower()
            is_sse = "text/event-stream" in content_type
            resp_url = str(getattr(response, "url", "") or "")
            status = int(getattr(response, "status", 200))

            sse_raw_text: str | None = None
            if is_sse and status not in (204, 301, 302, 303, 304, 307, 308):
                if _is_open_sse_response(response, resp_headers):
                    # Never call response.text() on an open SSE stream (blocks until EOF).
                    # Defer frame extraction to requestfinished if/when the stream closes.
                    self._track_pending_sse_response(request, response)
                else:
                    sse_raw_text = _read_response_text_safely(
                        response,
                        resp_headers=resp_headers,
                        max_bytes=self._max_response_body_bytes,
                    )
                    if sse_raw_text and self._ws_callbacks:
                        self._emit_sse_frames(resp_url, sse_raw_text)

            if not self._network_callbacks:
                return

            now = time.perf_counter()
            start = self._pop_request_start(request)
            duration_ms = (now - start) * 1000.0 if start is not None else 0.0
            started_offset_ms = max(
                0.0, ((start if start is not None else now) - self._session_start) * 1000.0
            )

            req_headers = _safe_headers(request) if request is not None else {}

            response_body: Any = None
            if is_sse:
                response_body = sse_raw_text[:4000] if sse_raw_text else None
            elif status not in (204, 301, 302, 303, 304, 307, 308) and (
                "json" in content_type or "text/plain" in content_type
            ):
                raw_text = _read_response_text_safely(
                    response,
                    resp_headers=resp_headers,
                    max_bytes=self._max_response_body_bytes,
                )
                if raw_text is not None:
                    if "json" in content_type or raw_text.lstrip().startswith(("{", "[")):
                        response_body = _safe_parse_json(raw_text)
                    else:
                        response_body = raw_text[:4000]

            req_body = (
                _extract_request_body(request, max_bytes=self._max_response_body_bytes)
                if request is not None
                else None
            )
            record = NetworkRecord(
                method=str(getattr(request, "method", "GET") or "GET").upper(),
                url=resp_url,
                status=status,
                resource_type=str(getattr(request, "resource_type", "") or ""),
                request_headers=req_headers,
                response_headers=resp_headers,
                request_body=req_body,
                response_body=response_body,
                failed=False,
                failure_text=None,
                duration_ms=duration_ms,
                started_offset_ms=started_offset_ms,
                graphql_operation=_extract_graphql_operation(req_body, resp_url),
                source="browser",
            )
        except Exception as exc:
            _LOGGER.debug("Ignoring error while recording Playwright response: %s", exc)
            return

        for cb in list(self._network_callbacks):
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
            failure_text = str(failure) if failure else "request failed"
            req_url = str(getattr(request, "url", "") or "")
            req_body = _extract_request_body(request)
            record = NetworkRecord(
                method=str(getattr(request, "method", "GET") or "GET").upper(),
                url=req_url,
                status=None,
                resource_type=str(getattr(request, "resource_type", "") or ""),
                request_headers=_safe_headers(request),
                response_headers={},
                request_body=req_body,
                response_body=None,
                failed=True,
                failure_text=failure_text,
                duration_ms=duration_ms,
                started_offset_ms=started_offset_ms,
                graphql_operation=_extract_graphql_operation(req_body, req_url),
                source="browser",
            )
        except Exception as exc:
            _LOGGER.debug("Ignoring error while recording failed Playwright request: %s", exc)
            return

        for cb in list(self._network_callbacks):
            cb(record)

    def _handle_console(self, message: Any) -> None:
        if not self._console_callbacks:
            return
        try:
            msg_type = message.type
            if callable(msg_type):
                msg_type = msg_type()
            if str(msg_type).lower() != "error":
                return
            text = message.text
            if callable(text):
                text = text()
            rendered = str(text)
        except Exception as exc:
            _LOGGER.debug("Ignoring error while recording Playwright console message: %s", exc)
            return

        for cb in list(self._console_callbacks):
            cb(rendered)

    def _handle_page_error(self, error: Any) -> None:
        if not self._page_error_callbacks:
            return
        rendered = str(error)
        for cb in list(self._page_error_callbacks):
            cb(rendered)

    def _track_ws_listener(
        self,
        ws: Any,
        event_name: str,
        handler: Callable[[Any], None],
    ) -> None:
        """Track a WebSocket event handler so `detach_listeners()` can remove it cleanly."""
        if len(self._ws_listeners) >= 2000:
            self._ws_listeners = [
                entry for entry in self._ws_listeners if not (entry[1] and entry[0]() is None)
            ]
        try:
            self._ws_listeners.append((weakref.ref(ws), True, event_name, handler))
        except TypeError:
            self._ws_listeners.append((ws, False, event_name, handler))

    def _handle_websocket(self, ws: Any) -> None:
        if not self._mark_observed(ws, self._observed_websockets, self._observed_websockets_fallback):
            return
        ws_url = str(getattr(ws, "url", "") or "")

        def _emit(direction: str, raw_frame: Any) -> None:
            if not self._ws_callbacks:
                return
            raw_text, parsed = _decode_ws_frame(raw_frame)
            record = WebSocketMessageRecord(
                url=ws_url,
                direction=direction,
                payload=parsed,
                raw_text=raw_text,
                event_type="websocket",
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

    def start_tracing(
        self,
        *,
        screenshots: bool = True,
        snapshots: bool = True,
        sources: bool = False,
    ) -> bool:
        """Start Playwright tracing on the active browser context (safe, idempotent)."""
        if self._tracing_active:
            return False
        context = self._owned_context or getattr(self._page, "context", None)
        tracing = getattr(context, "tracing", None)
        start_fn = getattr(tracing, "start", None)
        if not callable(start_fn):
            return False
        try:
            start_fn(screenshots=screenshots, snapshots=snapshots, sources=sources)
        except Exception:
            return False
        self._tracing_active = True
        return True

    def stop_tracing(self, output_path: str | Path | None = None) -> Path | None:
        """Stop Playwright tracing, saving to *output_path* or discarding when ``None``."""
        if not self._tracing_active:
            return None
        self._tracing_active = False
        context = self._owned_context or getattr(self._page, "context", None)
        tracing = getattr(context, "tracing", None)
        stop_fn = getattr(tracing, "stop", None)
        if not callable(stop_fn):
            return None
        if output_path is not None:
            out = Path(output_path)
            try:
                out.parent.mkdir(parents=True, exist_ok=True)
                stop_fn(path=str(out))
                return out
            except Exception:
                return None
        with contextlib.suppress(Exception):
            stop_fn()
        return None

    def close(self) -> None:
        """Release browser resources cleanly (idempotent)."""
        if self._closed:
            return
        self._closed = True
        self._clear_pending_dialog_listener()
        self._detach_sse_finish_listeners()
        if self._tracing_active:
            self.stop_tracing(None)

        if self._owned_context is not None or self._owned_browser is not None:
            for resource in (self._page, self._owned_context, self._owned_browser):
                if resource is None:
                    continue
                with contextlib.suppress(Exception):
                    resource.close()
            if self._owned_playwright is not None:
                with contextlib.suppress(Exception):
                    self._owned_playwright.stop()
