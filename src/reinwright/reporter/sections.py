"""HTML5 section renderers and safe formatting helpers for Reinwright reports."""

from __future__ import annotations

import base64
import fnmatch
import html
import io
import json
import re
import struct
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Literal
from urllib.parse import unquote_plus, urlsplit, urlunsplit

from reinwright.reporter.svg_charts import (
    render_network_waterfall_svg,
    render_percentile_bar_svg,
    render_web_vitals_cards_html,
)
from reinwright.types import (
    A11yReport,
    ActionType,
    AppLogRecord,
    AuthMatrixReport,
    ContractViolation,
    FuzzReport,
    IdempotencyReport,
    InvariantConfig,
    InvariantViolation,
    LoadTestResult,
    MobileA11yReport,
    NetworkExpectation,
    NetworkRecord,
    SecurityReport,
    StepRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
    VisualDiffResult,
)

_BASE64_CLEAN_RE = re.compile(r"[^A-Za-z0-9+/=]")
_SENSITIVE_FIELD_RE = re.compile(
    r"\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|cvv|cvc|ssn|pin|passcode)\b",
    re.IGNORECASE,
)
_SENSITIVE_HEADER_KEYWORDS: tuple[str, ...] = (
    "auth",
    "token",
    "secret",
    "api-key",
    "apikey",
    "cookie",
    "password",
    "passwd",
    "credential",
    "signature",
    "session",
    "private-key",
)
_SENSITIVE_QUERY_EXACT: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "key",
        "auth",
        "sig",
        "signature",
        "private_key",
        "authorization",
        "credential",
        "session",
        "session_id",
    }
)
_SENSITIVE_QUERY_SUBSTRINGS: tuple[str, ...] = (
    "api_key",
    "apikey",
    "token",
    "secret",
    "password",
    "passwd",
    "private_key",
    "privatekey",
    "signature",
    "credential",
)
_NON_SENSITIVE_TOKEN_KEYS: frozenset[str] = frozenset(
    {
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "cache_read_tokens",
        "cache_creation_tokens",
        "max_llm_tokens",
        "token_count",
        "tokens",
        "input_tokens",
        "output_tokens",
    }
)
_SENSITIVE_BODY_KEY_SUBSTRINGS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "private_key",
    "privatekey",
    "token",
    "authorization",
)
_URL_USERINFO_PAIR_RE = re.compile(r"((?:https?|wss?|ftp)://)([^/@\s:]+):([^/@\s]+)@")
_URL_USERINFO_USER_RE = re.compile(r"((?:https?|wss?|ftp)://)([^/@\s:]+)@")
_TEXT_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&#])("
    r"[A-Za-z0-9_.-]*(?:api[_-]?key|apikey|token|secret|password|passwd|private[_-]?key|signature|credential)[A-Za-z0-9_.-]*"
    r"|key|auth|sig|pwd"
    r")(=)(?!\[REDACTED\](?:[&#\s'\"<>)\]]|$))([^&#\s'\"<>)\]]+)"
)
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
)
_BEARER_TOKEN_RE = re.compile(r"(?i)\b(Bearer)\s+([A-Za-z0-9._~+/=-]{6,})")
_BASIC_TOKEN_RE = re.compile(
    r"(?i)\b(Basic)\s+"
    r"(?!(?:auth(?:entication|orization)?|usage|info|check|mode|test|plan|tier|user|access|config|setup|error|settings?|details?)\b)"
    r"([A-Za-z0-9._~+/=-]{4,})"
)
_JSON_SECRET_KV_RE = re.compile(
    r"(?i)(([\"'])[A-Za-z0-9_.-]*"
    r"(?:password|passwd|client[_-]?secret|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|private[_-]?key|privatekey|token|authorization)"
    r"[A-Za-z0-9_.-]*\2\s*:\s*)([\"'])(?:\\.|[^\\\"'])*\3"
)
_INLINE_KEY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![A-Za-z0-9])(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}(?![A-Za-z0-9])"),
    re.compile(
        r"(?<![A-Za-z0-9])sk-(?:proj-|ant-|live-|test-|svcacct-|admin-)?[A-Za-z0-9_\-]{16,}(?![A-Za-z0-9_\-])"
    ),
    re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])"),
    re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_\-]{35}(?![A-Za-z0-9_\-])"),
    re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9\-]{10,}(?![A-Za-z0-9\-])"),
    re.compile(
        r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}(?![A-Za-z0-9_\-])"
    ),
)
_INLINE_KV_SECRET_RE = re.compile(
    r"(?i)\b([A-Za-z0-9_-]*(?:password|passwd|client[_-]?secret|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|private[_-]?key|privatekey|token|authorization))\s*([=:])\s*([^\s,;\"'&{}\[\]()<>]{4,})"
)
_FORM_URLENCODED_PAIR_RE = re.compile(r"^[A-Za-z0-9_.%\-+]+=[^\s&]*(?:&[A-Za-z0-9_.%\-+]+=[^\s&]*)*$")
_MOBILE_CRASH_MARKERS_LOWER: tuple[str, ...] = (
    "fatal exception",
    "sigsegv",
    "sigabrt",
    "abort message:",
    "has died",
    "native crash",
    "exc_bad_access",
    "exc_crash",
    "terminating app due to uncaught exception",
    "fatal error:",
)
_MOBILE_ANR_MARKERS_LOWER: tuple[str, ...] = (
    "anr in",
    "application not responding",
    "input dispatching timed out",
)
_REGEX_ONLY_TOKENS = (".*", ".+", "\\", "^", "$", "(", ")", "{", "}", "|", "+")
_ABORTED_FAILURE_MARKERS: tuple[str, ...] = (
    "err_aborted",
    "ns_binding_aborted",
    "cancelled",
)
_DEFAULT_MIN_COMPRESS_BYTES = 16_384
_DEFAULT_JPEG_QUALITY = 72
_DEFAULT_MAX_WIDTH = 960

ScreenshotMode = Literal["all", "on-failure", "none", "off", "external"]
CompressMode = bool | Literal["auto"]


def esc(value: Any) -> str:
    """Escape any value safely for HTML text and attribute contexts."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


_esc = esc


def _is_sensitive_key(name: str) -> bool:
    """Return True if *name* is a sensitive secret/credential key (excluding LLM token counts)."""
    norm = name.strip().lower().replace("-", "_")
    if not norm or norm in _NON_SENSITIVE_TOKEN_KEYS or norm.endswith("_tokens"):
        return False
    return any(sub in norm for sub in _SENSITIVE_BODY_KEY_SUBSTRINGS)


def _is_sensitive_query_param(name: str) -> bool:
    norm = name.strip().lower().replace("-", "_")
    if not norm or norm in _NON_SENSITIVE_TOKEN_KEYS or norm.endswith("_tokens"):
        return False
    if norm in _SENSITIVE_QUERY_EXACT:
        return True
    return any(sub in norm for sub in _SENSITIVE_QUERY_SUBSTRINGS)


def _redact_query_pairs(query: str, *, use_body_keys: bool = False) -> str:
    if not query:
        return query
    parts: list[str] = []
    changed = False
    for pair in query.split("&"):
        if "=" in pair:
            raw_key, raw_val = pair.split("=", 1)
            decoded_key = unquote_plus(raw_key)
            is_sensitive = _is_sensitive_query_param(decoded_key) or (
                use_body_keys and _is_sensitive_key(decoded_key)
            )
            if is_sensitive:
                parts.append(f"{raw_key}=[REDACTED]")
                changed = True
                continue
            red_val = _redact_inline_secrets(raw_val)
            if red_val != raw_val:
                parts.append(f"{raw_key}={red_val}")
                changed = True
                continue
        parts.append(pair)
    return "&".join(parts) if changed else query


def _redact_inline_secrets(text: str) -> str:
    """Redact URL credentials, query secrets, Bearer/Basic tokens, JWTs, API keys, and k=v secrets."""
    if not text:
        return text
    redacted = _PEM_PRIVATE_KEY_RE.sub("[REDACTED]", text)
    redacted = _URL_USERINFO_PAIR_RE.sub(r"\1[REDACTED]:[REDACTED]@", redacted)
    redacted = _URL_USERINFO_USER_RE.sub(r"\1[REDACTED]@", redacted)
    redacted = _TEXT_QUERY_SECRET_RE.sub(r"\1\2\3[REDACTED]", redacted)
    redacted = _BEARER_TOKEN_RE.sub(r"\1 [REDACTED]", redacted)
    redacted = _BASIC_TOKEN_RE.sub(r"\1 [REDACTED]", redacted)
    for pattern in _INLINE_KEY_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    redacted = _JSON_SECRET_KV_RE.sub(r"\1\3[REDACTED]\3", redacted)
    redacted = _INLINE_KV_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", redacted)
    return redacted


def _redact_url(url: str) -> str:
    """Redact URL userinfo, sensitive query/fragment parameters, and inline secrets."""
    if not url:
        return url
    try:
        parsed = urlsplit(url)
    except ValueError:
        return _redact_inline_secrets(url)
    netloc = parsed.netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        redacted_userinfo = "[REDACTED]:[REDACTED]" if ":" in userinfo else "[REDACTED]"
        netloc = f"{redacted_userinfo}@{hostport}"

    query = _redact_query_pairs(parsed.query)
    fragment = (
        _redact_query_pairs(parsed.fragment)
        if "=" in parsed.fragment
        else _redact_inline_secrets(parsed.fragment)
    )
    path = _redact_inline_secrets(parsed.path)
    rebuilt = urlunsplit((parsed.scheme, netloc, path, query, fragment))
    return _redact_inline_secrets(rebuilt)


def _redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of *headers* with sensitive header values and inline secrets redacted."""
    redacted: dict[str, str] = {}
    for k, v in headers.items():
        lk = str(k).lower()
        norm = lk.replace("_", "-")
        if any(kw in lk or kw in norm for kw in _SENSITIVE_HEADER_KEYWORDS):
            redacted[str(k)] = "[REDACTED]"
        else:
            redacted[str(k)] = _redact_inline_secrets(str(v))
    return redacted


def _redact_body(value: Any) -> Any:
    """Return a recursively secret-redacted copy of a body/payload without mutating *value*."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, Mapping):
        out_map: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and _is_sensitive_key(k):
                out_map[k] = "[REDACTED]"
            else:
                out_map[k] = _redact_body(v)
        return out_map
    if isinstance(value, list):
        return [_redact_body(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_body(item) for item in value)
    if isinstance(value, str):
        stripped = value.strip()
        if stripped and stripped[0] in "{[":
            try:
                parsed = json.loads(value)
            except Exception:
                parsed = None
            if isinstance(parsed, (dict, list)):
                redacted_obj = _redact_body(parsed)
                if redacted_obj != parsed:
                    return json.dumps(redacted_obj, ensure_ascii=False)
                return _redact_inline_secrets(value)
        if "=" in stripped and _FORM_URLENCODED_PAIR_RE.match(stripped):
            form_redacted = _redact_query_pairs(stripped, use_body_keys=True)
            return _redact_inline_secrets(form_redacted)
        return _redact_inline_secrets(value)
    return value


def _classify_mobile_log(log: AppLogRecord) -> str | None:
    haystack = f"{log.tag} {log.message}".lower()
    if any(marker in haystack for marker in _MOBILE_CRASH_MARKERS_LOWER):
        return "CRASH"
    if any(marker in haystack for marker in _MOBILE_ANR_MARKERS_LOWER):
        return "ANR"
    return None


def _sanitize_b64(data: str | None) -> str | None:
    """Return a strictly safe base64 string for embedding in data URIs."""
    if not data:
        return None
    cleaned = _BASE64_CLEAN_RE.sub("", data)
    return cleaned or None


def _detect_image_mime(b64_data: str | None) -> str:
    """Detect image MIME type from a base64-encoded image prefix."""
    if not b64_data:
        return "image/png"
    stripped = b64_data.lstrip()
    if stripped.startswith("/9j/"):
        return "image/jpeg"
    if stripped.startswith("UklGR"):
        return "image/webp"
    if stripped.startswith("iVBOR"):
        return "image/png"
    return "image/png"


def _mime_extension(mime: str) -> str:
    if mime == "image/jpeg":
        return "jpg"
    if mime == "image/webp":
        return "webp"
    return "png"


def _png_dimensions(
    b64_data: str | None,
    default: tuple[int, int] = (1280, 720),
) -> tuple[int, int]:
    """Extract (width, height) from a base64-encoded PNG IHDR chunk without Pillow."""
    if not b64_data:
        return default
    try:
        # First 32 base64 chars decode to 24 bytes — enough for PNG signature (8)
        # + IHDR length (4) + "IHDR" (4) + width (4) + height (4).
        prefix = b64_data[:40]
        pad = (-len(prefix)) % 4
        raw = base64.b64decode(prefix + ("=" * pad), validate=False)
        if len(raw) >= 24 and raw[:8] == b"\x89PNG\r\n\x1a\n" and raw[12:16] == b"IHDR":
            width, height = struct.unpack(">II", raw[16:24])
            if width > 0 and height > 0:
                return int(width), int(height)
    except Exception:
        pass
    return default


def _jpeg_dimensions(raw: bytes) -> tuple[int, int] | None:
    if len(raw) < 4 or raw[:2] != b"\xff\xd8":
        return None
    pos = 2
    n = len(raw)
    sof_markers = {
        0xC0,
        0xC1,
        0xC2,
        0xC3,
        0xC5,
        0xC6,
        0xC7,
        0xC9,
        0xCA,
        0xCB,
        0xCD,
        0xCE,
        0xCF,
    }
    while pos + 1 < n:
        if raw[pos] != 0xFF:
            pos += 1
            continue
        while pos < n and raw[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = raw[pos]
        pos += 1
        if marker in (0x00, 0x01) or (0xD0 <= marker <= 0xD9):
            if marker == 0xD9:
                break
            continue
        if pos + 2 > n:
            break
        seg_len = struct.unpack(">H", raw[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            break
        if marker in sof_markers and seg_len >= 7:
            height, width = struct.unpack(">HH", raw[pos + 3 : pos + 7])
            if width > 0 and height > 0:
                return int(width), int(height)
            return None
        pos += seg_len
    return None


def _webp_dimensions(raw: bytes) -> tuple[int, int] | None:
    if len(raw) < 30 or raw[:4] != b"RIFF" or raw[8:12] != b"WEBP":
        return None
    chunk = raw[12:16]
    if chunk == b"VP8 " and raw[23:26] == b"\x9d\x01\x2a":
        w = struct.unpack("<H", raw[26:28])[0] & 0x3FFF
        h = struct.unpack("<H", raw[28:30])[0] & 0x3FFF
        if w > 0 and h > 0:
            return int(w), int(h)
    elif chunk == b"VP8L" and raw[20] == 0x2F:
        bits = struct.unpack("<I", raw[21:25])[0]
        w = (bits & 0x3FFF) + 1
        h = ((bits >> 14) & 0x3FFF) + 1
        if w > 0 and h > 0:
            return int(w), int(h)
    elif chunk == b"VP8X":
        w = int.from_bytes(raw[24:27], "little") + 1
        h = int.from_bytes(raw[27:30], "little") + 1
        if w > 0 and h > 0:
            return int(w), int(h)
    return None


def _image_dimensions(
    b64_data: str | None,
    default: tuple[int, int] = (1280, 720),
) -> tuple[int, int]:
    """Extract (width, height) from base64-encoded PNG, JPEG, or WebP image."""
    if not b64_data:
        return default
    mime = _detect_image_mime(b64_data)
    if mime == "image/png":
        dims = _png_dimensions(b64_data, default=(0, 0))
        if dims != (0, 0):
            return dims
    try:
        raw = base64.b64decode(b64_data, validate=False)
        if mime == "image/jpeg":
            jpeg_dims = _jpeg_dimensions(raw)
            if jpeg_dims is not None:
                return jpeg_dims
        elif mime == "image/webp":
            webp_dims = _webp_dimensions(raw)
            if webp_dims is not None:
                return webp_dims
        from PIL import Image

        with Image.open(io.BytesIO(raw)) as img:
            w, h = img.size
            if w > 0 and h > 0:
                return int(w), int(h)
    except Exception:
        pass
    return default


def _compress_image_b64_to_jpeg(
    b64_data: str,
    *,
    quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
    min_bytes: int = 0,
) -> str:
    """Compress a base64-encoded PNG image to JPEG, falling back to original PNG.

    - Returns ``b64_data`` unchanged if already JPEG (``/9j/``) or WebP (``UklGR``).
    - If ``min_bytes > 0`` and decoded size is ``< min_bytes`` with width ``<= max_width``,
      returns ``b64_data`` unchanged so tiny synthetic PNG fixtures stay untouched.
    - Imports Pillow lazily so missing Pillow gracefully falls back to the original PNG.
    """
    if not b64_data:
        return b64_data
    stripped = b64_data.lstrip()
    if stripped.startswith(("/9j/", "UklGR")):
        return b64_data

    try:
        raw = base64.b64decode(stripped, validate=False)
    except Exception:
        return b64_data
    if not raw:
        return b64_data

    if min_bytes > 0 and len(raw) < min_bytes:
        w, _ = _png_dimensions(stripped, default=(0, 0))
        if w > 0 and (max_width <= 0 or w <= max_width):
            return b64_data

    try:
        from PIL import Image

        with Image.open(io.BytesIO(raw)) as img:
            if (
                min_bytes > 0
                and len(raw) < min_bytes
                and (max_width <= 0 or img.width <= max_width)
            ):
                return b64_data

            work = img
            if max_width > 0 and work.width > max_width:
                scale = max_width / float(work.width)
                new_h = max(1, round(work.height * scale))
                resampling = getattr(Image, "Resampling", Image).LANCZOS
                work = work.resize((max_width, new_h), resampling)

            if work.mode in ("RGBA", "LA") or (work.mode == "P" and "transparency" in work.info):
                rgba = work.convert("RGBA")
                bg = Image.new("RGB", rgba.size, (255, 255, 255))
                bg.paste(rgba, mask=rgba.split()[3])
                rgb_img = bg
            elif work.mode != "RGB":
                rgb_img = work.convert("RGB")
            else:
                rgb_img = work

            buf = io.BytesIO()
            clamped_quality = max(1, min(100, int(quality)))
            rgb_img.save(buf, format="JPEG", quality=clamped_quality, optimize=True)
            return base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception:
        return b64_data


def _maybe_compress_b64(
    b64_data: str | None,
    *,
    compress_screenshots: CompressMode = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
    min_bytes: int = _DEFAULT_MIN_COMPRESS_BYTES,
) -> str | None:
    if not b64_data or compress_screenshots is False:
        return b64_data
    effective_min = 0 if compress_screenshots is True else min_bytes
    return _compress_image_b64_to_jpeg(
        b64_data,
        quality=jpeg_quality,
        max_width=max_width,
        min_bytes=effective_min,
    )


def _strip_step_screenshots(ev: TestEvidence) -> TestEvidence:
    if not ev.steps:
        return ev
    has_any = any(
        s.screenshot_b64 is not None
        or s.annotated_screenshot_b64 is not None
        or s.outcome.screenshot_b64 is not None
        for s in ev.steps
    )
    if not has_any:
        return ev
    stripped_steps = [
        step.model_copy(
            update={
                "screenshot_b64": None,
                "annotated_screenshot_b64": None,
                "outcome": step.outcome.model_copy(update={"screenshot_b64": None}),
            }
        )
        for step in ev.steps
    ]
    return ev.model_copy(update={"steps": stripped_steps})


def _apply_screenshot_mode(
    ev: TestEvidence,
    screenshot_mode: ScreenshotMode,
) -> TestEvidence:
    if screenshot_mode in ("none", "off"):
        return _strip_step_screenshots(ev)
    if (
        screenshot_mode == "on-failure"
        and ev.status == TestStatus.PASSED
        and not _is_zero_trust_violation(ev)
    ):
        return _strip_step_screenshots(ev)
    return ev


def _resolve_image_src(
    b64_data: str,
    filename_stem: str,
    assets_dir: Path | None,
    *,
    compress_screenshots: CompressMode = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
) -> str:
    """Return either a relative `assets/<file>` path or an inline `data:` URI."""
    processed = (
        _maybe_compress_b64(
            b64_data,
            compress_screenshots=compress_screenshots,
            jpeg_quality=jpeg_quality,
            max_width=max_width,
        )
        or b64_data
    )
    mime = _detect_image_mime(processed)
    if assets_dir is not None:
        ext = _mime_extension(mime)
        filename = f"{filename_stem}.{ext}"
        try:
            raw = base64.b64decode(processed, validate=False)
            assets_dir.mkdir(parents=True, exist_ok=True)
            (assets_dir / filename).write_bytes(raw)
            return f"{assets_dir.name}/{filename}"
        except Exception:
            pass
    return f"data:{mime};base64,{processed}"


def _matches_pattern(text: str, pattern: str) -> bool:
    if not pattern:
        return True
    if pattern in text:
        return True

    has_glob = "*" in pattern or "?" in pattern
    has_regex_only = any(tok in pattern for tok in _REGEX_ONLY_TOKENS)
    if has_glob and not has_regex_only:
        candidates = [pattern, f"*{pattern}*"]
        if pattern.startswith("**/"):
            stripped = pattern[3:]
            if stripped:
                candidates.append(stripped)
                candidates.append(f"*/{stripped}")
        return any(fnmatch.fnmatchcase(text, cand) for cand in candidates)

    try:
        if re.search(pattern, text) is not None:
            return True
    except re.error:
        return fnmatch.fnmatchcase(text, pattern)

    return False


def _is_ignored_text(text: str, patterns: Sequence[str]) -> bool:
    return bool(patterns) and any(_matches_pattern(text, pat) for pat in patterns)


def _is_ignored_failed_request(rec: NetworkRecord, cfg: InvariantConfig) -> bool:
    failure_text = rec.failure_text or ""
    failure_lower = failure_text.lower()
    if (
        cfg.ignore_aborted_requests
        and rec.source != "mock"
        and any(marker in failure_lower for marker in _ABORTED_FAILURE_MARKERS)
    ):
        return True
    return bool(
        cfg.ignore_failure_patterns and _is_ignored_text(failure_text, cfg.ignore_failure_patterns)
    )


def _is_ignored_network_error(rec: NetworkRecord, cfg: InvariantConfig) -> bool:
    if _is_ignored_text(rec.url, cfg.ignore_http_urls):
        return True
    has_http_error = rec.status is not None and rec.status >= 400
    return bool(rec.failed and not has_http_error and _is_ignored_failed_request(rec, cfg))


def _format_duration(duration_ms: float) -> str:
    if duration_ms < 1000.0:
        return f"{duration_ms:.0f} ms"
    seconds = duration_ms / 1000.0
    if seconds < 60.0:
        return f"{seconds:.2f} s"
    minutes, rem = divmod(seconds, 60.0)
    return f"{int(minutes)}m {rem:.1f}s"


def _format_json_pretty(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return json.dumps(parsed, indent=2, ensure_ascii=False, sort_keys=True)
        except Exception:
            return value
    try:
        return json.dumps(value, indent=2, ensure_ascii=False, default=str)
    except Exception:
        return str(value)


def _format_compact_value(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, (dict, list)):
        try:
            text = json.dumps(value, ensure_ascii=False, default=str)
        except Exception:
            text = str(value)
    else:
        text = str(value)
    if len(text) > 160:
        return text[:157] + "..."
    return text


def _is_zero_trust_violation(ev: TestEvidence) -> bool:
    if ev.verification is None:
        return False
    return not ev.verification.passed


def _is_sensitive_input(step: StepRecord, metadata: dict[str, Any]) -> bool:
    if metadata.get("mask_sensitive") is False:
        return False
    haystack = " ".join(
        part
        for part in (
            step.outcome.target_description,
            step.action.reason,
            step.goal,
        )
        if part
    )
    return bool(_SENSITIVE_FIELD_RE.search(haystack))


def _content_type_from_headers(headers: dict[str, str]) -> str:
    for key, value in headers.items():
        if key.lower() == "content-type":
            return value.split(";", 1)[0].strip()
    return "—"


def _match_network_contracts(
    record: NetworkRecord,
    expectations: Sequence[NetworkExpectation],
) -> list[str]:
    matched: list[str] = []
    for idx, exp in enumerate(expectations, start=1):
        if exp.method and exp.method.upper() != record.method.upper():
            continue
        if _matches_pattern(record.url, exp.url_pattern):
            label = exp.description or f"{exp.method or 'ANY'} {exp.url_pattern}"
            matched.append(f"#{idx} {label}")
    return matched


def _extract_provider_info(evidences: Sequence[TestEvidence]) -> str:
    found: list[str] = []
    for ev in evidences:
        provider = ev.metadata.get("provider")
        model = ev.metadata.get("model")
        if provider and model:
            entry = f"{provider} / {model}"
        elif provider:
            entry = str(provider)
        elif model:
            entry = str(model)
        else:
            continue
        if entry not in found:
            found.append(entry)
    return ", ".join(found) if found else "—"


def _normalize_evidences(
    evidences: Sequence[TestEvidence] | TestEvidence,
) -> list[TestEvidence]:
    if isinstance(evidences, TestEvidence):
        return [evidences]
    return list(evidences)


def _dedup_models(primary: Sequence[Any], secondary: Sequence[Any]) -> list[Any]:
    seen: set[str] = set()
    merged: list[Any] = []
    for item in (*primary, *secondary):
        key = item.model_dump_json() if hasattr(item, "model_dump_json") else repr(item)
        if key not in seen:
            seen.add(key)
            merged.append(item)
    return merged


def _collect_contracts(ev: TestEvidence) -> list[ContractViolation]:
    extra = ev.verification.contract_violations if ev.verification is not None else ()
    return _dedup_models(ev.contract_violations, extra)


def _collect_visual_diffs(ev: TestEvidence) -> list[VisualDiffResult]:
    extra = ev.verification.visual_diffs if ev.verification is not None else ()
    return _dedup_models(ev.visual_diffs, extra)


def _collect_load_results(ev: TestEvidence) -> list[LoadTestResult]:
    extra = ev.verification.sla_results if ev.verification is not None else ()
    return _dedup_models(ev.load_results, extra)


def _collect_a11y_reports(ev: TestEvidence) -> list[A11yReport]:
    extra = ev.verification.a11y_reports if ev.verification is not None else ()
    return _dedup_models(ev.a11y_reports, extra)


def _collect_mobile_a11y_reports(ev: TestEvidence) -> list[MobileA11yReport]:
    extra = ev.verification.mobile_a11y_reports if ev.verification is not None else ()
    return _dedup_models(ev.mobile_a11y_reports, extra)


def _collect_security_reports(ev: TestEvidence) -> list[SecurityReport]:
    extra = ev.verification.security_reports if ev.verification is not None else ()
    return _dedup_models(ev.security_reports, extra)


def _collect_auth_matrix_reports(ev: TestEvidence) -> list[AuthMatrixReport]:
    extra = ev.verification.auth_matrix_reports if ev.verification is not None else ()
    return _dedup_models(ev.auth_matrix_reports, extra)


def _collect_fuzz_reports(ev: TestEvidence) -> list[FuzzReport]:
    extra = ev.verification.fuzz_reports if ev.verification is not None else ()
    return _dedup_models(ev.fuzz_reports, extra)


def _collect_idempotency_reports(ev: TestEvidence) -> list[IdempotencyReport]:
    extra = ev.verification.idempotency_reports if ev.verification is not None else ()
    return _dedup_models(ev.idempotency_reports, extra)


def _aggregate_token_usage(ev: TestEvidence) -> TokenUsage:
    if ev.token_usage is not None:
        return ev.token_usage
    prompt = 0
    completion = 0
    total = 0
    cost = 0.0
    cache_creation = 0
    cache_read = 0
    model = str(ev.metadata.get("model") or "")
    provider = str(ev.metadata.get("provider") or "")
    for item in (*ev.steps, *ev.extractions):
        tu = item.token_usage
        if tu is None:
            continue
        prompt += tu.prompt_tokens
        completion += tu.completion_tokens
        total += tu.total_tokens or (tu.prompt_tokens + tu.completion_tokens)
        cost += tu.cost_usd
        cache_creation += tu.cache_creation_tokens
        cache_read += tu.cache_read_tokens
        if tu.model and not model:
            model = tu.model
        if tu.provider and not provider:
            provider = tu.provider
    return TokenUsage(
        prompt_tokens=prompt,
        completion_tokens=completion,
        total_tokens=total,
        cost_usd=cost,
        model=model,
        provider=provider,
        cache_creation_tokens=cache_creation,
        cache_read_tokens=cache_read,
    )


def _build_invariant_rows(ev: TestEvidence) -> list[dict[str, str]]:
    """Build deterministic PASS/FAIL table rows for every active invariant & violation."""
    cfg: InvariantConfig = ev.invariants
    violations: list[InvariantViolation] = (
        list(ev.verification.invariant_violations) if ev.verification is not None else []
    )
    by_rule: dict[str, list[InvariantViolation]] = {}
    for v in violations:
        by_rule.setdefault(v.rule, []).append(v)

    rows: list[dict[str, str]] = []
    covered_rules: set[str] = set()

    def _add_rule(rule: str, enabled: bool, expected: str, actual_ok: str) -> None:
        if not enabled and rule not in by_rule:
            return
        covered_rules.add(rule)
        rule_violations = by_rule.get(rule, [])
        if rule_violations:
            msg = "; ".join(_redact_inline_secrets(v.message) for v in rule_violations)
            rows.append(
                {
                    "status": "FAIL",
                    "category": "invariant",
                    "name": rule,
                    "expected": expected,
                    "actual": f"{len(rule_violations)} violation(s)",
                    "message": msg,
                }
            )
        else:
            rows.append(
                {
                    "status": "PASS",
                    "category": "invariant",
                    "name": rule,
                    "expected": expected,
                    "actual": actual_ok,
                    "message": "Invariant held throughout test execution.",
                }
            )

    active_console_errors = [
        err for err in ev.console_errors if not _is_ignored_text(err, cfg.ignore_console_patterns)
    ]
    ignored_console_count = len(ev.console_errors) - len(active_console_errors)
    console_actual = (
        f"{len(active_console_errors)} active ({ignored_console_count} ignored)"
        if ignored_console_count > 0
        else f"{len(active_console_errors)} console error(s)"
    )
    _add_rule(
        "no_console_errors",
        cfg.no_console_errors,
        "0 console errors",
        console_actual,
    )
    _add_rule(
        "no_page_errors",
        cfg.no_page_errors,
        "0 uncaught page errors",
        f"{len(ev.page_errors)} page error(s)",
    )
    checked_network = [n for n in ev.network if not _is_ignored_text(n.url, cfg.ignore_http_urls)]
    ignored_url_network = [n for n in ev.network if _is_ignored_text(n.url, cfg.ignore_http_urls)]

    status_5xx = sum(
        1 for n in checked_network if n.status is not None and 500 <= n.status <= 599
    )
    ignored_5xx = sum(
        1 for n in ignored_url_network if n.status is not None and 500 <= n.status <= 599
    )
    actual_5xx = (
        f"{status_5xx} HTTP 5xx ({ignored_5xx} ignored)"
        if ignored_5xx > 0
        else f"{status_5xx} HTTP 5xx"
    )
    _add_rule(
        "no_5xx",
        cfg.no_5xx,
        "0 HTTP 5xx responses",
        actual_5xx,
    )
    status_4xx = sum(
        1 for n in checked_network if n.status is not None and 400 <= n.status <= 499
    )
    ignored_4xx = sum(
        1 for n in ignored_url_network if n.status is not None and 400 <= n.status <= 499
    )
    actual_4xx = (
        f"{status_4xx} HTTP 4xx ({ignored_4xx} ignored)"
        if ignored_4xx > 0
        else f"{status_4xx} HTTP 4xx"
    )
    _add_rule(
        "no_4xx",
        cfg.no_4xx,
        "0 HTTP 4xx responses",
        actual_4xx,
    )
    total_failed_reqs = sum(1 for n in ev.network if n.failed)
    failed_reqs = sum(
        1 for n in checked_network if n.failed and not _is_ignored_failed_request(n, cfg)
    )
    ignored_failed_reqs = total_failed_reqs - failed_reqs
    actual_failed = (
        f"{failed_reqs} failed request(s) ({ignored_failed_reqs} ignored)"
        if ignored_failed_reqs > 0
        else f"{failed_reqs} failed request(s)"
    )
    _add_rule(
        "max_failed_requests",
        cfg.max_failed_requests is not None,
        f"<= {cfg.max_failed_requests} failed requests",
        actual_failed,
    )
    _add_rule(
        "allowed_domains",
        cfg.allowed_domains is not None,
        f"domains in {cfg.allowed_domains}",
        "all visited domains allowed",
    )
    _add_rule(
        "forbidden_url_patterns",
        bool(cfg.forbidden_url_patterns),
        f"no URL matching {cfg.forbidden_url_patterns}",
        "0 forbidden URLs matched",
    )
    max_observed_step = max((s.duration_ms for s in ev.steps), default=0.0)
    _add_rule(
        "max_step_duration_ms",
        cfg.max_step_duration_ms is not None,
        f"<= {cfg.max_step_duration_ms:.0f} ms per step"
        if cfg.max_step_duration_ms is not None
        else "",
        f"max {max_observed_step:.0f} ms",
    )
    agg_tokens = _aggregate_token_usage(ev)
    _add_rule(
        "max_llm_cost_usd",
        cfg.max_llm_cost_usd is not None,
        f"<= ${cfg.max_llm_cost_usd:.4f}" if cfg.max_llm_cost_usd is not None else "",
        f"${agg_tokens.cost_usd:.4f}",
    )
    _add_rule(
        "max_llm_tokens",
        cfg.max_llm_tokens is not None,
        f"<= {cfg.max_llm_tokens} tokens" if cfg.max_llm_tokens is not None else "",
        f"{agg_tokens.total_tokens} tokens",
    )
    _add_rule(
        "no_graphql_errors",
        cfg.no_graphql_errors,
        "0 GraphQL errors",
        "0 GraphQL errors",
    )
    _add_rule(
        "max_lcp_ms",
        cfg.max_lcp_ms is not None,
        f"<= {cfg.max_lcp_ms:.0f} ms" if cfg.max_lcp_ms is not None else "",
        "within LCP budget",
    )
    _add_rule(
        "max_cls",
        cfg.max_cls is not None,
        f"<= {cfg.max_cls:.3f}" if cfg.max_cls is not None else "",
        "within CLS budget",
    )
    _add_rule(
        "max_ttfb_ms",
        cfg.max_ttfb_ms is not None,
        f"<= {cfg.max_ttfb_ms:.0f} ms" if cfg.max_ttfb_ms is not None else "",
        "within TTFB budget",
    )
    _add_rule(
        "max_transfer_kb",
        cfg.max_transfer_kb is not None,
        f"<= {cfg.max_transfer_kb:.1f} KB" if cfg.max_transfer_kb is not None else "",
        "within transfer budget",
    )
    _add_rule(
        "no_a11y_violations",
        cfg.no_a11y_violations,
        f"0 violations (>= {cfg.a11y_min_impact.value})",
        "0 violations",
    )
    _add_rule(
        "require_security_headers",
        cfg.require_security_headers,
        "required security headers present",
        "all checked headers present",
    )
    _add_rule(
        "no_secret_leaks",
        cfg.no_secret_leaks,
        "0 leaked secrets/stack traces",
        "0 secret leaks",
    )
    _add_rule(
        "https_only",
        cfg.https_only,
        "HTTPS only (no mixed content)",
        "HTTPS enforced",
    )
    _add_rule(
        "secure_cookies",
        cfg.secure_cookies,
        "secure/httponly cookie flags",
        "cookies compliant",
    )
    if ev.app_logs or "no_app_crashes" in by_rule:
        _add_rule(
            "no_app_crashes",
            cfg.no_app_crashes,
            "0 native app crashes",
            f"0 crashes across {len(ev.app_logs)} log(s)",
        )
    if ev.app_logs or "no_anr" in by_rule:
        _add_rule(
            "no_anr",
            cfg.no_anr,
            "0 Android ANR events",
            f"0 ANRs across {len(ev.app_logs)} log(s)",
        )

    # Include any additional invariant violations (e.g., max_steps, timeout, custom rules)
    for rule, rule_violations in by_rule.items():
        if rule in covered_rules:
            continue
        for v in rule_violations:
            red_details = _redact_body(v.details) if v.details else None
            rows.append(
                {
                    "status": "FAIL",
                    "category": "invariant",
                    "name": v.rule,
                    "expected": "invariant satisfied",
                    "actual": _format_compact_value(red_details) if red_details else "violated",
                    "message": _redact_inline_secrets(v.message),
                }
            )

    return rows


def _render_oracle_section(ev: TestEvidence) -> str:
    rows: list[dict[str, str]] = _build_invariant_rows(ev)

    if ev.verification is not None:
        for net_res in ev.verification.network_results:
            rows.append(
                {
                    "status": "PASS" if net_res.passed else "FAIL",
                    "category": net_res.category or "network",
                    "name": _redact_inline_secrets(net_res.name),
                    "expected": _format_compact_value(_redact_body(net_res.expected)),
                    "actual": _format_compact_value(_redact_body(net_res.actual)),
                    "message": _redact_inline_secrets(net_res.message),
                }
            )
        for assert_res in ev.verification.assertion_results:
            rows.append(
                {
                    "status": "PASS" if assert_res.passed else "FAIL",
                    "category": assert_res.category or "assertion",
                    "name": _redact_inline_secrets(assert_res.name),
                    "expected": _format_compact_value(_redact_body(assert_res.expected)),
                    "actual": _format_compact_value(_redact_body(assert_res.actual)),
                    "message": _redact_inline_secrets(assert_res.message),
                }
            )
    elif ev.network_expectations:
        for exp in ev.network_expectations:
            status_desc = (
                str(exp.status)
                if exp.status is not None
                else (
                    f"{exp.status_range[0]}..{exp.status_range[1]}"
                    if exp.status_range is not None
                    else "any"
                )
            )
            rows.append(
                {
                    "status": "PENDING",
                    "category": "network",
                    "name": exp.description or f"{exp.method or 'ANY'} {exp.url_pattern}",
                    "expected": f"calls >= {exp.min_calls}, status={status_desc}",
                    "actual": "not evaluated",
                    "message": "Verification report was not attached.",
                }
            )

    passed_count = sum(1 for r in rows if r["status"] == "PASS")
    failed_count = sum(1 for r in rows if r["status"] == "FAIL")

    if not rows:
        body = '<p class="empty-state">No invariants or human assertions recorded.</p>'
    else:
        tr_html: list[str] = []
        for row in rows:
            status = row["status"]
            if status == "PASS":
                badge_cls = "badge-pass"
                row_cls = "row-pass"
            elif status == "FAIL":
                badge_cls = "badge-fail"
                row_cls = "row-fail"
            else:
                badge_cls = "badge-warn"
                row_cls = ""
            tr_html.append(
                f'<tr class="{row_cls}">'
                f'<td><span class="badge {badge_cls}">{esc(status)}</span></td>'
                f'<td><span class="cat-pill">{esc(row["category"])}</span></td>'
                f'<td class="mono">{esc(row["name"])}</td>'
                f'<td class="mono cell-wrap">{esc(row["expected"])}</td>'
                f'<td class="mono cell-wrap">{esc(row["actual"])}</td>'
                f'<td class="cell-wrap">{esc(row["message"])}</td>'
                f"</tr>"
            )
        body = (
            '<div class="table-wrap">'
            '<table class="data-table oracle-table">'
            "<thead><tr>"
            "<th>Verdict</th><th>Category</th><th>Rule / Assertion</th>"
            "<th>Expected</th><th>Actual</th><th>Details</th>"
            "</tr></thead>"
            f"<tbody>{''.join(tr_html)}</tbody>"
            "</table></div>"
        )

    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Human Assertions &amp; Invariants (Zero-Trust Oracle)</h3>"
        f'<span class="section-meta">{passed_count} passed · {failed_count} failed</span>'
        "</div>"
        f"{body}"
        "</section>"
    )


def _render_runtime_errors_section(ev: TestEvidence) -> str:
    if not ev.console_errors and not ev.page_errors:
        return ""
    cfg = ev.invariants
    active_console: list[str] = []
    ignored_console: list[str] = []
    for err in ev.console_errors:
        if _is_ignored_text(err, cfg.ignore_console_patterns):
            ignored_console.append(err)
        else:
            active_console.append(err)

    blocks: list[str] = []
    if ev.console_errors:
        item_parts: list[str] = [
            f"<li class='mono'>{esc(_redact_inline_secrets(err))}</li>" for err in active_console
        ]
        item_parts.extend(
            f"<li class='mono muted'><span class='badge badge-neutral'>IGNORED</span> "
            f"{esc(_redact_inline_secrets(err))}</li>"
            for err in ignored_console
        )
        console_heading = (
            f"Console Errors ({len(active_console)} active, {len(ignored_console)} ignored)"
            if ignored_console
            else f"Console Errors ({len(active_console)})"
        )
        blocks.append(
            f'<div class="error-box">'
            f"<strong>{esc(console_heading)}</strong>"
            f"<ul>{''.join(item_parts)}</ul></div>"
        )
    if ev.page_errors:
        items = "".join(
            f"<li class='mono'>{esc(_redact_inline_secrets(err))}</li>" for err in ev.page_errors
        )
        blocks.append(
            f'<div class="error-box">'
            f"<strong>Uncaught Page Errors ({len(ev.page_errors)})</strong>"
            f"<ul>{items}</ul></div>"
        )

    active_total = len(active_console) + len(ev.page_errors)
    badge_cls = "badge-fail" if active_total > 0 else "badge-neutral"
    meta_text = (
        f"{active_total} active error(s) · {len(ignored_console)} ignored"
        if ignored_console
        else f"{active_total} error(s)"
    )
    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Runtime Console &amp; Page Errors</h3>"
        f'<span class="section-meta badge {badge_cls}">{esc(meta_text)}</span>'
        "</div>"
        f"{''.join(blocks)}"
        "</section>"
    )


def _render_oracle_guard_section(ev: TestEvidence) -> str:
    if not ev.oracle_violations:
        return ""
    rows: list[str] = []
    strict_count = 0
    for event in ev.oracle_violations:
        is_strict = event.mode == "strict"
        if is_strict:
            strict_count += 1
        badge_cls = "badge-fail" if is_strict else "badge-warn"
        row_cls = "row-fail" if is_strict else "row-warn"
        redacted_excerpt = _redact_inline_secrets(event.prompt_excerpt)
        rows.append(
            f'<tr class="{row_cls}">'
            f'<td><span class="badge {badge_cls}">{esc(event.mode.upper())}</span></td>'
            f'<td class="mono">{esc(event.entrypoint)}</td>'
            f'<td class="mono">{esc(event.matched_rule)}</td>'
            f'<td class="mono cell-wrap"><code>{esc(redacted_excerpt or "—")}</code></td>'
            f'<td class="cell-wrap">{esc(event.suggestion or "—")}</td>'
            "</tr>"
        )
    meta_cls = "badge-fail" if strict_count else "badge-warn"
    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Zero-Trust AI Oracle Guard (<code>zero-trust/prohibited-ai-oracle</code>)</h3>"
        f'<span class="section-meta badge {meta_cls}">'
        f"{len(ev.oracle_violations)} event(s)</span>"
        "</div>"
        '<div class="table-wrap"><table class="data-table">'
        "<thead><tr>"
        "<th>Mode</th><th>Entrypoint</th><th>Matched Rule</th>"
        "<th>Prompt Excerpt</th><th>Remediation</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
        "</section>"
    )


def _render_mobile_logs_section(ev: TestEvidence) -> str:
    if not ev.app_logs:
        return ""
    rows: list[str] = []
    incident_count = 0
    for log in ev.app_logs:
        kind = _classify_mobile_log(log)
        if kind is not None:
            incident_count += 1
            row_cls = "row-fail"
            status_badge = f'<span class="badge badge-fail">{esc(kind)}</span>'
        else:
            row_cls = ""
            status_badge = '<span class="badge badge-neutral">OK</span>'
        safe_tag = _redact_inline_secrets(log.tag)
        safe_msg = _redact_inline_secrets(log.message)
        rows.append(
            f'<tr class="{row_cls}">'
            f"<td>{status_badge}</td>"
            f'<td><span class="cat-pill">{esc(log.platform.value)}</span></td>'
            f'<td class="mono">{esc(log.level)}</td>'
            f'<td class="mono small">{esc(safe_tag or "—")}</td>'
            f'<td class="mono cell-wrap">{esc(safe_msg)}</td>'
            f'<td class="mono small">{esc(log.timestamp or "—")}</td>'
            "</tr>"
        )
    meta_html = (
        f'<span class="section-meta badge badge-fail">{incident_count} crash/ANR · '
        f"{len(ev.app_logs)} log(s)</span>"
        if incident_count
        else f'<span class="section-meta">{len(ev.app_logs)} log(s)</span>'
    )
    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Mobile Device &amp; App Logs (Crash / ANR Oracle)</h3>"
        f"{meta_html}"
        "</div>"
        '<div class="table-wrap"><table class="data-table">'
        "<thead><tr>"
        "<th>Status</th><th>Platform</th><th>Level</th>"
        "<th>Tag</th><th>Message</th><th>Timestamp</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
        "</section>"
    )


def _render_svg_overlay(
    x: float | None,
    y: float | None,
    width: int,
    height: int,
    label: str,
) -> str:
    if x is None or y is None:
        return ""
    r_outer = max(14.0, min(width, height) * 0.025)
    r_inner = max(5.0, r_outer * 0.35)
    cross = r_outer * 1.45
    # Position coordinate pill safely inside viewport bounds
    pill_x = min(max(x + r_outer + 8.0, 8.0), max(8.0, width - 170.0))
    pill_y = min(max(y - 12.0, 20.0), max(20.0, height - 12.0))
    return (
        f'<svg class="action-overlay" viewBox="0 0 {width} {height}" '
        f'preserveAspectRatio="xMidYMid meet" aria-hidden="true">'
        f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r_outer:.1f}" '
        f'fill="rgba(239,68,68,0.18)" stroke="#ef4444" stroke-width="3" />'
        f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r_inner:.1f}" '
        f'fill="#ef4444" stroke="#ffffff" stroke-width="2" />'
        f'<line x1="{x - cross:.1f}" y1="{y:.1f}" x2="{x - r_inner - 2:.1f}" y2="{y:.1f}" '
        f'stroke="#ef4444" stroke-width="2" />'
        f'<line x1="{x + r_inner + 2:.1f}" y1="{y:.1f}" x2="{x + cross:.1f}" y2="{y:.1f}" '
        f'stroke="#ef4444" stroke-width="2" />'
        f'<line x1="{x:.1f}" y1="{y - cross:.1f}" x2="{x:.1f}" y2="{y - r_inner - 2:.1f}" '
        f'stroke="#ef4444" stroke-width="2" />'
        f'<line x1="{x:.1f}" y1="{y + r_inner + 2:.1f}" x2="{x:.1f}" y2="{y + cross:.1f}" '
        f'stroke="#ef4444" stroke-width="2" />'
        f'<rect x="{pill_x - 6:.1f}" y="{pill_y - 14:.1f}" rx="5" ry="5" '
        f'width="156" height="22" fill="rgba(15,23,42,0.88)" stroke="#ef4444" stroke-width="1.2" />'
        f'<text x="{pill_x:.1f}" y="{pill_y + 1:.1f}" fill="#f8fafc" '
        f'font-family="monospace" font-size="12" font-weight="700">{esc(label)}</text>'
        f"</svg>"
    )


def _render_step_card(
    step: StepRecord,
    metadata: dict[str, Any],
    test_idx: int,
    *,
    step_seq: int | None = None,
    assets_dir: Path | None = None,
    compress_screenshots: CompressMode = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
) -> str:
    effective_seq = step_seq if step_seq is not None else step.step_index
    action_type = (
        step.action.action.value
        if isinstance(step.action.action, ActionType)
        else str(step.action.action)
    )
    action_upper = action_type.upper()

    target_x = step.outcome.target_x if step.outcome.target_x is not None else step.action.x
    target_y = step.outcome.target_y if step.outcome.target_y is not None else step.action.y

    # Build concise detail chips
    meta_chips: list[str] = []
    if step.from_cache:
        meta_chips.append('<span class="badge cache-badge">CACHE HIT</span>')
    if step.healed:
        meta_chips.append('<span class="badge healed-badge">HEALED</span>')
    if step.action.mark_id is not None:
        meta_chips.append(f'<span class="chip">Mark #{step.action.mark_id}</span>')
    if target_x is not None and target_y is not None:
        meta_chips.append(f'<span class="chip mono">({target_x:.0f}, {target_y:.0f})</span>')
    if step.outcome.target_description:
        meta_chips.append(
            f'<span class="chip" title="Target element">{esc(_redact_inline_secrets(step.outcome.target_description))}</span>'
        )
    if step.token_usage is not None and (
        step.token_usage.total_tokens > 0 or step.token_usage.cost_usd > 0
    ):
        meta_chips.append(
            f'<span class="chip mono">{step.token_usage.total_tokens} tok · '
            f"${step.token_usage.cost_usd:.4f}</span>"
        )

    # Input value / parameters
    param_parts: list[str] = []
    if step.action.text is not None:
        if _is_sensitive_input(step, metadata):
            param_parts.append(
                '<span class="param-label">Input:</span> '
                '<code class="masked-val">••••••••</code> <span class="muted">(masked)</span>'
            )
        else:
            param_parts.append(
                f'<span class="param-label">Input:</span> <code>{esc(_redact_inline_secrets(step.action.text))}</code>'
            )
    if step.action.key is not None:
        param_parts.append(
            f'<span class="param-label">Key:</span> <code>{esc(step.action.key)}</code>'
        )
    if step.action.url is not None:
        param_parts.append(
            f'<span class="param-label">Navigate:</span> <code>{esc(_redact_url(step.action.url))}</code>'
        )
    if step.action.direction is not None:
        amt = f" ({step.action.amount}px)" if step.action.amount is not None else ""
        param_parts.append(
            f'<span class="param-label">Scroll:</span> <code>{esc(step.action.direction)}{esc(amt)}</code>'
        )
    if step.action.duration_ms is not None:
        param_parts.append(
            f'<span class="param-label">Wait:</span> <code>{step.action.duration_ms} ms</code>'
        )
    if step.action.target_mark_id is not None:
        param_parts.append(
            f'<span class="param-label">Drop Mark:</span> <code>#{step.action.target_mark_id}</code>'
        )
    if step.action.file_paths:
        files_str = ", ".join(step.action.file_paths)
        param_parts.append(f'<span class="param-label">Files:</span> <code>{esc(files_str)}</code>')
    if step.action.dialog_action is not None:
        param_parts.append(
            f'<span class="param-label">Dialog:</span> <code>{esc(step.action.dialog_action)}</code>'
        )
    if step.action.tab_index is not None:
        param_parts.append(
            f'<span class="param-label">Tab:</span> <code>#{step.action.tab_index}</code>'
        )

    params_html = (
        f'<div class="step-params">{" &nbsp;·&nbsp; ".join(param_parts)}</div>'
        if param_parts
        else ""
    )

    # URL transition
    url_before_safe = _redact_url(step.url_before)
    url_after_raw = step.url_after or step.outcome.url_after or step.url_before
    url_after_safe = _redact_url(url_after_raw)
    if url_after_safe and url_after_safe != url_before_safe:
        url_html = (
            f'<div class="step-url mono">'
            f"<span>{esc(url_before_safe)}</span>"
            f' <span class="arrow">→</span> '
            f"<span>{esc(url_after_safe)}</span>"
            f"</div>"
        )
    else:
        url_html = f'<div class="step-url mono">{esc(url_before_safe)}</div>'

    rationale_html = (
        f'<div class="step-reason"><span class="param-label">Rationale:</span> {esc(_redact_inline_secrets(step.action.reason))}</div>'
        if step.action.reason
        else ""
    )

    error_html = (
        f'<div class="step-error"><strong>Action Error:</strong> {esc(_redact_inline_secrets(step.outcome.error))}</div>'
        if step.outcome.error
        else ""
    )

    # Collect screenshots (annotated, post-action, raw)
    views: list[tuple[str, str]] = []
    annotated_b64 = _sanitize_b64(step.annotated_screenshot_b64)
    outcome_b64 = _sanitize_b64(step.outcome.screenshot_b64)
    raw_b64 = _sanitize_b64(step.screenshot_b64)

    if annotated_b64:
        views.append(("Annotated", annotated_b64))
    if outcome_b64 and outcome_b64 != annotated_b64:
        views.append(("After", outcome_b64))
    if raw_b64 and raw_b64 != annotated_b64 and raw_b64 != outcome_b64:
        views.append(("Raw", raw_b64))

    screenshot_html = ""
    if views:
        default_vw = int(metadata.get("viewport_width", 1280) or 1280)
        default_vh = int(metadata.get("viewport_height", 720) or 720)
        primary_label, primary_b64 = views[0]
        img_w, img_h = _image_dimensions(primary_b64, default=(default_vw, default_vh))
        raw_vw = metadata.get("viewport_width")
        raw_vh = metadata.get("viewport_height")
        if raw_vw is not None and raw_vh is not None:
            vw_int = int(raw_vw)
            vh_int = int(raw_vh)
            svg_w, svg_h = (vw_int, vh_int) if (vw_int > 0 and vh_int > 0) else (img_w, img_h)
        else:
            svg_w, svg_h = img_w, img_h

        overlay_label = (
            f"{action_upper} ({target_x:.0f},{target_y:.0f})"
            if target_x is not None and target_y is not None
            else action_upper
        )
        svg_overlay = _render_svg_overlay(target_x, target_y, svg_w, svg_h, overlay_label)

        view_srcs: list[tuple[str, str]] = []
        seen_srcs: set[str] = set()
        for v_idx, (v_label, v_b64) in enumerate(views):
            stem = f"test_{test_idx}_step_{effective_seq}_{v_idx}_{v_label.lower()}"
            resolved_src = _resolve_image_src(
                v_b64,
                stem,
                assets_dir,
                compress_screenshots=compress_screenshots,
                jpeg_quality=jpeg_quality,
                max_width=max_width,
            )
            if resolved_src in seen_srcs:
                continue
            seen_srcs.add(resolved_src)
            view_srcs.append((v_label, resolved_src))
        primary_src = view_srcs[0][1]

        switcher_html = ""
        if len(view_srcs) > 1:
            buttons: list[str] = []
            for idx, (v_label, v_src) in enumerate(view_srcs):
                if idx == 0:
                    buttons.append(
                        f'<button type="button" class="shot-tab active" '
                        f'data-primary="true">{esc(v_label)}</button>'
                    )
                else:
                    buttons.append(
                        f'<button type="button" class="shot-tab" '
                        f'data-src="{esc(v_src)}">{esc(v_label)}</button>'
                    )
            switcher_html = f'<div class="shot-tabs">{"".join(buttons)}</div>'

        caption = (
            f"Step #{effective_seq} — {action_upper}: "
            f"{step.outcome.target_description or step.goal}"
        )
        step_dom_id = f"shot-{test_idx}-{effective_seq}"
        screenshot_html = (
            f'<div class="step-shot-wrap" id="{step_dom_id}">'
            f"{switcher_html}"
            f'<div class="shot-stage" data-zoom-caption="{esc(caption)}" title="Click to zoom">'
            f'<img class="step-shot" src="{esc(primary_src)}" '
            f'alt="Screenshot for step {effective_seq} ({esc(primary_label)})" loading="lazy" />'
            f"{svg_overlay}"
            f'<span class="zoom-hint">Click to zoom</span>'
            f"</div>"
            f"</div>"
        )

    outcome_badge = (
        '<span class="badge badge-pass">OK</span>'
        if step.outcome.success
        else '<span class="badge badge-fail">FAILED</span>'
    )
    action_cls = f"action-{action_type.lower()}"

    return (
        '<div class="step-card">'
        '<div class="step-header">'
        '<div class="step-header-left">'
        f'<span class="step-num">#{step.step_index}</span>'
        f'<span class="action-badge {action_cls}">{esc(action_upper)}</span>'
        f"{outcome_badge}"
        f"{''.join(meta_chips)}"
        "</div>"
        f'<span class="step-duration mono">{_format_duration(step.duration_ms)}</span>'
        "</div>"
        '<div class="step-body">'
        '<div class="step-info">'
        f"{url_html}"
        f"{params_html}"
        f"{rationale_html}"
        f"{error_html}"
        "</div>"
        f"{screenshot_html}"
        "</div>"
        "</div>"
    )


def _render_timeline_section(
    ev: TestEvidence,
    test_idx: int,
    *,
    assets_dir: Path | None = None,
    compress_screenshots: CompressMode = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
) -> str:
    if not ev.steps:
        body = '<p class="empty-state">No AI driving steps recorded.</p>'
    else:
        cards = [
            _render_step_card(
                step,
                ev.metadata,
                test_idx,
                step_seq=seq_idx,
                assets_dir=assets_dir,
                compress_screenshots=compress_screenshots,
                jpeg_quality=jpeg_quality,
                max_width=max_width,
            )
            for seq_idx, step in enumerate(ev.steps, start=1)
        ]
        body = f'<div class="timeline">{"".join(cards)}</div>'

    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>AI Action Timeline</h3>"
        f'<span class="section-meta">{len(ev.steps)} step(s)</span>'
        "</div>"
        f"{body}"
        "</section>"
    )


def _render_extractions_section(ev: TestEvidence) -> str:
    if not ev.extractions:
        return ""

    rows: list[str] = []
    for ext in ev.extractions:
        status_badge = (
            '<span class="badge badge-pass">VALID</span>'
            if ext.succeeded
            else '<span class="badge badge-fail">SCHEMA ERROR</span>'
        )
        payload = _redact_body(ext.validated_output if ext.succeeded else ext.raw_output)
        payload_pretty = _format_json_pretty(payload)
        err_html = (
            f'<div class="inline-error">{esc(_redact_inline_secrets(ext.error))}</div>'
            if ext.error
            else ""
        )
        rows.append(
            "<tr>"
            f"<td>{status_badge}</td>"
            f'<td><span class="cat-pill mono">{esc(ext.schema_name)}</span></td>'
            f'<td class="cell-wrap">{esc(_redact_inline_secrets(ext.prompt))}'
            f'<div class="muted mono small">{esc(_redact_url(ext.url))}</div></td>'
            f'<td class="mono">{_format_duration(ext.duration_ms)}</td>'
            f'<td><pre class="json-pre">{esc(payload_pretty)}</pre>{err_html}</td>'
            "</tr>"
        )

    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Typed Sensor Extractions (<code>ai.read</code>)</h3>"
        f'<span class="section-meta">{len(ev.extractions)} extraction(s)</span>'
        "</div>"
        '<div class="table-wrap">'
        '<table class="data-table">'
        "<thead><tr>"
        "<th>Status</th><th>Schema</th><th>Prompt &amp; URL</th>"
        "<th>Duration</th><th>Validated Payload</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
        "</section>"
    )


def _render_network_section(ev: TestEvidence) -> str:
    safe_waterfall_records = [
        rec.model_copy(update={"url": _redact_url(rec.url)}) for rec in ev.network
    ]
    waterfall_html = (
        render_network_waterfall_svg(safe_waterfall_records) if safe_waterfall_records else ""
    )
    if not ev.network:
        body = '<p class="empty-state">No network traffic captured.</p>'
    else:
        rows: list[str] = []
        for rec in ev.network:
            status_val = rec.status
            is_err_rec = rec.failed or (status_val is not None and status_val >= 400)
            is_ignored_err = is_err_rec and _is_ignored_network_error(rec, ev.invariants)
            if is_ignored_err:
                status_cls = "badge-neutral"
                row_cls = ""
            elif rec.failed or (status_val is not None and status_val >= 500):
                status_cls = "badge-fail"
                row_cls = "row-fail"
            elif status_val is not None and status_val >= 400:
                status_cls = "badge-warn"
                row_cls = "row-warn"
            elif status_val is not None and 200 <= status_val < 300:
                status_cls = "badge-pass"
                row_cls = ""
            else:
                status_cls = "badge-neutral"
                row_cls = ""

            safe_failure_text = _redact_inline_secrets(rec.failure_text) if rec.failure_text else ""
            status_text = (
                f"FAILED ({safe_failure_text})"
                if rec.failed and safe_failure_text
                else (
                    "FAILED" if rec.failed else (str(status_val) if status_val is not None else "—")
                )
            )
            content_type = _content_type_from_headers(rec.response_headers)
            matched = _match_network_contracts(rec, ev.network_expectations)
            contract_pills = [
                f'<span class="contract-pill">{esc(_redact_inline_secrets(m))}</span>'
                for m in matched
            ]
            if is_ignored_err:
                contract_pills.append('<span class="badge badge-neutral">IGNORED</span>')
            if rec.graphql_operation:
                contract_pills.append(
                    f'<span class="cat-pill mono">gql:{esc(rec.graphql_operation)}</span>'
                )
            if rec.source and rec.source != "browser":
                contract_pills.append(f'<span class="cat-pill">{esc(rec.source)}</span>')
            contract_html = (
                "".join(contract_pills) if contract_pills else '<span class="muted">—</span>'
            )

            has_detail = bool(
                rec.request_headers
                or rec.response_headers
                or rec.request_body is not None
                or rec.response_body is not None
            )
            if has_detail:
                detail_parts: list[str] = []
                if rec.request_body is not None:
                    safe_req_body = _redact_body(rec.request_body)
                    detail_parts.append(
                        f'<div class="payload-block"><strong>Request Body</strong>'
                        f'<pre class="json-pre">{esc(_format_json_pretty(safe_req_body))}</pre></div>'
                    )
                if rec.response_body is not None:
                    safe_resp_body = _redact_body(rec.response_body)
                    detail_parts.append(
                        f'<div class="payload-block"><strong>Response Body</strong>'
                        f'<pre class="json-pre">{esc(_format_json_pretty(safe_resp_body))}</pre></div>'
                    )
                if rec.request_headers:
                    safe_req_headers = _redact_headers(rec.request_headers)
                    detail_parts.append(
                        f'<div class="payload-block"><strong>Request Headers</strong>'
                        f'<pre class="json-pre">{esc(_format_json_pretty(safe_req_headers))}</pre></div>'
                    )
                if rec.response_headers:
                    safe_resp_headers = _redact_headers(rec.response_headers)
                    detail_parts.append(
                        f'<div class="payload-block"><strong>Response Headers</strong>'
                        f'<pre class="json-pre">{esc(_format_json_pretty(safe_resp_headers))}</pre></div>'
                    )
                payload_cell = (
                    '<details class="payload-details">'
                    "<summary>Inspect</summary>"
                    f'<div class="payload-grid">{"".join(detail_parts)}</div>'
                    "</details>"
                )
            else:
                payload_cell = '<span class="muted">—</span>'

            rows.append(
                f'<tr class="{row_cls}">'
                f'<td><span class="method-pill">{esc(rec.method.upper())}</span></td>'
                f'<td><span class="badge {status_cls}">{esc(status_text)}</span></td>'
                f'<td class="mono cell-wrap">{esc(_redact_url(rec.url))}</td>'
                f'<td class="mono small">{esc(content_type)}</td>'
                f'<td class="mono">{_format_duration(rec.duration_ms)}</td>'
                f"<td>{contract_html}</td>"
                f"<td>{payload_cell}</td>"
                "</tr>"
            )
        body = (
            f"{waterfall_html}"
            '<div class="table-wrap">'
            '<table class="data-table network-table">'
            "<thead><tr>"
            "<th>Method</th><th>Status</th><th>URL</th>"
            "<th>Content-Type</th><th>Duration</th><th>Contract</th><th>Payload</th>"
            "</tr></thead>"
            f"<tbody>{''.join(rows)}</tbody>"
            "</table></div>"
        )

    ws_html = ""
    if ev.ws_messages:
        ws_rows = "".join(
            "<tr>"
            f'<td><span class="cat-pill">{esc(msg.event_type)}</span></td>'
            f'<td><span class="method-pill">{esc(msg.direction)}</span></td>'
            f'<td class="mono cell-wrap">{esc(_redact_url(msg.url))}</td>'
            f'<td><pre class="json-pre">{esc(_format_json_pretty(_redact_body(msg.payload if msg.payload is not None else msg.raw_text)))}</pre></td>'
            "</tr>"
            for msg in ev.ws_messages
        )
        ws_html = (
            '<div class="section-header" style="margin-top:16px;">'
            "<h3>WebSocket / SSE Messages</h3>"
            f'<span class="section-meta">{len(ev.ws_messages)} frame(s)</span>'
            "</div>"
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr><th>Type</th><th>Direction</th><th>URL</th><th>Payload</th></tr></thead>"
            f"<tbody>{ws_rows}</tbody></table></div>"
        )

    err_records = [
        n for n in ev.network if n.failed or (n.status is not None and n.status >= 400)
    ]
    ignored_err_count = sum(1 for n in err_records if _is_ignored_network_error(n, ev.invariants))
    active_err_count = len(err_records) - ignored_err_count
    if active_err_count and ignored_err_count:
        meta_suffix = f" · {active_err_count} error(s) · {ignored_err_count} ignored"
    elif active_err_count:
        meta_suffix = f" · {active_err_count} error(s)"
    elif ignored_err_count:
        meta_suffix = f" · 0 active error(s) · {ignored_err_count} ignored"
    else:
        meta_suffix = ""

    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Captured Network Traffic &amp; Waterfall</h3>"
        f'<span class="section-meta">{len(ev.network)} request(s){meta_suffix}</span>'
        "</div>"
        f"{body}"
        f"{ws_html}"
        "</section>"
    )


def _render_contracts_section(ev: TestEvidence) -> str:
    violations = _collect_contracts(ev)
    cdc_contracts = ev.cdc_contracts
    if not violations and not cdc_contracts:
        return (
            '<section class="evidence-section">'
            '<div class="section-header"><h3>API &amp; Realtime Contracts</h3></div>'
            '<p class="empty-state">No contract violations or CDC contracts recorded.</p>'
            "</section>"
        )

    parts: list[str] = []
    if violations:
        rows: list[str] = []
        for cv in violations:
            sev = (cv.severity or "error").lower()
            sev_cls = "badge-fail" if sev == "error" else "badge-warn"
            rows.append(
                '<tr class="row-fail">'
                f'<td><span class="badge {sev_cls}">{esc(sev.upper())}</span></td>'
                f'<td><span class="cat-pill mono">{esc(cv.kind)}</span></td>'
                f'<td class="mono">{esc(cv.method.upper() if cv.method else "—")} {esc(_redact_url(cv.endpoint) if cv.endpoint else "—")}</td>'
                f'<td class="mono small">{esc(_redact_inline_secrets(cv.path) if cv.path else "—")}</td>'
                f'<td class="mono cell-wrap">{esc(_format_compact_value(_redact_body(cv.expected)))}</td>'
                f'<td class="mono cell-wrap">{esc(_format_compact_value(_redact_body(cv.actual)))}</td>'
                f'<td class="cell-wrap">{esc(_redact_inline_secrets(cv.message))}</td>'
                "</tr>"
            )
        parts.append(
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr><th>Severity</th><th>Kind</th><th>Endpoint</th>"
            "<th>Path</th><th>Expected</th><th>Actual</th><th>Message</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></div>"
        )
    else:
        parts.append('<p class="empty-state">0 contract violations detected.</p>')

    if cdc_contracts:
        cdc_rows = "".join(
            "<tr>"
            f'<td class="mono">{esc(_redact_inline_secrets(c.consumer))}</td>'
            f'<td class="mono">{esc(_redact_inline_secrets(c.provider))}</td>'
            f'<td class="mono">{esc(_redact_inline_secrets(c.version))}</td>'
            f'<td class="mono">{len(c.interactions)}</td>'
            "</tr>"
            for c in cdc_contracts
        )
        parts.append(
            '<div class="section-header" style="margin-top:16px;">'
            "<h3>Consumer-Driven Contracts (CDC)</h3>"
            f'<span class="section-meta">{len(cdc_contracts)} contract(s)</span>'
            "</div>"
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr><th>Consumer</th><th>Provider</th><th>Version</th><th>Interactions</th></tr></thead>"
            f"<tbody>{cdc_rows}</tbody></table></div>"
        )

    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>API &amp; Realtime Contracts</h3>"
        f'<span class="section-meta">{len(violations)} violation(s) · {len(cdc_contracts)} CDC</span>'
        "</div>"
        f"{''.join(parts)}"
        "</section>"
    )


def _render_performance_section(ev: TestEvidence) -> str:
    load_results = _collect_load_results(ev)
    if not ev.web_vitals and not load_results:
        return (
            '<section class="evidence-section">'
            '<div class="section-header"><h3>Performance, Web Vitals &amp; SLA</h3></div>'
            '<p class="empty-state">No Web Vitals or load test SLA results recorded.</p>'
            "</section>"
        )

    parts: list[str] = []
    if ev.web_vitals:
        safe_vitals = [v.model_copy(update={"url": _redact_url(v.url)}) for v in ev.web_vitals]
        parts.append(
            '<div class="section-header">'
            "<h3>Core Web Vitals</h3>"
            f'<span class="section-meta">{len(safe_vitals)} capture(s)</span>'
            "</div>"
            f"{render_web_vitals_cards_html(safe_vitals)}"
        )

    if load_results:
        load_blocks: list[str] = []
        for res in load_results:
            sla_badge = (
                '<span class="badge badge-pass">SLA PASS</span>'
                if res.sla_passed
                else '<span class="badge badge-fail">SLA FAIL</span>'
            )
            viol_html = ""
            if res.sla_violations:
                v_items = "".join(
                    f"<li>{esc(_redact_inline_secrets(v))}</li>" for v in res.sla_violations
                )
                viol_html = f'<div class="error-box"><strong>SLA Violations</strong><ul>{v_items}</ul></div>'
            load_blocks.append(
                '<div class="audit-card">'
                '<div class="audit-header">'
                f'<div><strong>{esc(res.name)}</strong> <span class="cat-pill">{esc(res.profile.value)}</span></div>'
                f'<div>{sla_badge} <span class="chip mono">{res.total_requests} reqs · '
                f"{res.rps:.1f} RPS · err {res.error_rate:.2%}</span></div>"
                "</div>"
                f"{viol_html}"
                f"{render_percentile_bar_svg(res)}"
                "</div>"
            )
        parts.append(
            '<div class="section-header" style="margin-top:16px;">'
            "<h3>HTTP Load &amp; SLA Results</h3>"
            f'<span class="section-meta">{len(load_results)} run(s)</span>'
            "</div>"
            f"{''.join(load_blocks)}"
        )

    return f'<section class="evidence-section">{"".join(parts)}</section>'


def _render_a11y_security_section(ev: TestEvidence) -> str:
    a11y_reports = _collect_a11y_reports(ev)
    mobile_a11y_reports = _collect_mobile_a11y_reports(ev)
    sec_reports = _collect_security_reports(ev)
    auth_matrix_reports = _collect_auth_matrix_reports(ev)
    fuzz_reports = _collect_fuzz_reports(ev)
    idempotency_reports = _collect_idempotency_reports(ev)
    if (
        not a11y_reports
        and not mobile_a11y_reports
        and not sec_reports
        and not auth_matrix_reports
        and not fuzz_reports
        and not idempotency_reports
    ):
        return (
            '<section class="evidence-section">'
            '<div class="section-header"><h3>Accessibility &amp; Security Audits</h3></div>'
            '<p class="empty-state">No Accessibility or Security audits recorded.</p>'
            "</section>"
        )

    parts: list[str] = []
    if a11y_reports:
        a11y_cards: list[str] = []
        for rep in a11y_reports:
            badge = (
                '<span class="badge badge-pass">A11Y PASS</span>'
                if rep.passed
                else '<span class="badge badge-fail">A11Y FAIL</span>'
            )
            if rep.violations:
                rows = "".join(
                    '<tr class="row-fail">'
                    f'<td><span class="badge badge-fail">{esc(v.impact.value.upper())}</span></td>'
                    f'<td class="mono">{esc(v.rule_id)}</td>'
                    f'<td class="mono">{esc(v.wcag)}</td>'
                    f'<td class="mono small cell-wrap">{esc(_redact_inline_secrets(v.selector) if v.selector else "—")}</td>'
                    f'<td class="cell-wrap">{esc(_redact_inline_secrets(v.message))}'
                    + (
                        f'<pre class="json-pre" style="margin-top:4px;">{esc(_redact_inline_secrets(v.html_snippet))}</pre>'
                        if v.html_snippet
                        else ""
                    )
                    + "</td>"
                    "</tr>"
                    for v in rep.violations
                )
                body = (
                    '<div class="table-wrap"><table class="data-table">'
                    "<thead><tr><th>Impact</th><th>Rule</th><th>WCAG</th><th>Selector</th><th>Details</th></tr></thead>"
                    f"<tbody>{rows}</tbody></table></div>"
                )
            else:
                body = '<p class="empty-state">0 accessibility violations detected.</p>'
            a11y_cards.append(
                '<div class="audit-card">'
                '<div class="audit-header">'
                f'<span class="mono small">{esc(_redact_url(rep.url) if rep.url else "Current Page")}</span>'
                f'<div>{badge} <span class="chip">min: {esc(rep.min_impact.value)}</span></div>'
                "</div>"
                f"{body}"
                "</div>"
            )
        parts.append(
            '<div class="section-header">'
            "<h3>WCAG 2.1 Accessibility Audits</h3>"
            f'<span class="section-meta">{len(a11y_reports)} audit(s)</span>'
            "</div>"
            f"{''.join(a11y_cards)}"
        )

    if mobile_a11y_reports:
        mobile_cards: list[str] = []
        for rep in mobile_a11y_reports:
            badge = (
                '<span class="badge badge-pass">MOBILE A11Y PASS</span>'
                if rep.passed
                else '<span class="badge badge-fail">MOBILE A11Y FAIL</span>'
            )
            if rep.violations:
                rows = "".join(
                    '<tr class="row-fail">'
                    f'<td><span class="badge badge-fail">{esc(v.impact.value.upper())}</span></td>'
                    f'<td class="mono">{esc(v.rule_id)}</td>'
                    f'<td class="mono small cell-wrap">{esc(v.element_id or v.element_class or "—")}</td>'
                    f'<td class="mono small">{esc(str(v.bounds) if v.bounds is not None else "—")}</td>'
                    f'<td class="cell-wrap">{esc(v.message)}'
                    + (
                        f'<div class="muted small" style="margin-top:4px;">{esc(v.suggestion)}</div>'
                        if v.suggestion
                        else ""
                    )
                    + "</td>"
                    "</tr>"
                    for v in rep.violations
                )
                body = (
                    '<div class="table-wrap"><table class="data-table">'
                    "<thead><tr><th>Impact</th><th>Rule</th><th>Element</th><th>Bounds</th><th>Details</th></tr></thead>"
                    f"<tbody>{rows}</tbody></table></div>"
                )
            else:
                body = '<p class="empty-state">0 mobile accessibility violations detected.</p>'
            mobile_cards.append(
                '<div class="audit-card">'
                '<div class="audit-header">'
                f'<div><span class="cat-pill">{esc(rep.platform.value)}</span> '
                f'<span class="mono small">{esc(rep.screen or "Mobile Screen")}</span></div>'
                f'<div>{badge} <span class="chip">checked: {rep.checked_elements}/{rep.total_elements}</span> '
                f'<span class="chip">min: {esc(rep.min_impact.value)}</span></div>'
                "</div>"
                f"{body}"
                "</div>"
            )
        margin_style = ' style="margin-top:16px;"' if a11y_reports else ""
        parts.append(
            f'<div class="section-header"{margin_style}>'
            "<h3>Mobile Accessibility Audits</h3>"
            f'<span class="section-meta">{len(mobile_a11y_reports)} audit(s)</span>'
            "</div>"
            f"{''.join(mobile_cards)}"
        )

    if sec_reports:
        sec_cards: list[str] = []
        for rep in sec_reports:
            badge = (
                '<span class="badge badge-pass">SECURITY PASS</span>'
                if rep.passed
                else '<span class="badge badge-fail">SECURITY FAIL</span>'
            )
            header_pills = ""
            if rep.headers_checked:
                pills = "".join(
                    f'<span class="badge {"badge-pass" if ok else "badge-fail"}">'
                    f"{esc(hdr)}: {'OK' if ok else 'MISSING'}</span>"
                    for hdr, ok in rep.headers_checked.items()
                )
                header_pills = f'<div class="pill-row">{pills}</div>'
            if rep.findings:
                rows = "".join(
                    '<tr class="row-fail">'
                    f'<td><span class="badge badge-fail">{esc(f.severity.value.upper())}</span></td>'
                    f'<td class="mono">{esc(f.rule_id)}</td>'
                    f'<td><span class="cat-pill">{esc(f.category)}</span></td>'
                    f'<td class="mono small cell-wrap">{esc(_redact_inline_secrets(f.location) if f.location else "—")}</td>'
                    f'<td class="cell-wrap">{esc(_redact_inline_secrets(f.message))}</td>'
                    f'<td class="mono small cell-wrap"><code>{esc(_redact_inline_secrets(f.redacted_evidence) if f.redacted_evidence else "—")}</code></td>'
                    "</tr>"
                    for f in rep.findings
                )
                body = (
                    '<div class="table-wrap"><table class="data-table">'
                    "<thead><tr><th>Severity</th><th>Rule</th><th>Category</th>"
                    "<th>Location</th><th>Message</th><th>Redacted Evidence</th></tr></thead>"
                    f"<tbody>{rows}</tbody></table></div>"
                )
            else:
                body = '<p class="empty-state">0 security findings detected.</p>'
            sec_cards.append(
                '<div class="audit-card">'
                '<div class="audit-header">'
                f'<span class="mono small">{esc(_redact_url(rep.url) if rep.url else "Audited Target")}</span>'
                f'<div>{badge} <span class="chip">cookies: {rep.cookies_checked}</span> '
                f'<span class="chip">scans: {rep.secrets_scanned}</span></div>'
                "</div>"
                f"{header_pills}"
                f"{body}"
                "</div>"
            )
        parts.append(
            '<div class="section-header" style="margin-top:16px;">'
            "<h3>Security &amp; Secret Leak Audits</h3>"
            f'<span class="section-meta">{len(sec_reports)} audit(s)</span>'
            "</div>"
            f"{''.join(sec_cards)}"
        )

    if auth_matrix_reports:
        am_cards: list[str] = []
        for rep in auth_matrix_reports:
            badge = (
                '<span class="badge badge-pass">AUTH MATRIX PASS</span>'
                if rep.passed
                else '<span class="badge badge-fail">AUTH MATRIX FAIL</span>'
            )
            findings = _dedup_models(rep.results, rep.violations)
            if findings:
                rows = "".join(
                    f'<tr class="{"" if item.passed else "row-fail"}">'
                    f'<td><span class="badge {"badge-pass" if item.passed else "badge-fail"}">'
                    f'{"PASS" if item.passed else "FAIL"}</span></td>'
                    f'<td class="mono">{esc(_redact_inline_secrets(item.role))}</td>'
                    f'<td class="mono small">{esc(_redact_inline_secrets(item.case_name) if item.case_name else "—")}</td>'
                    f'<td class="mono cell-wrap"><span class="method-pill">{esc(item.method.upper())}</span> '
                    f"{esc(_redact_url(item.path))}</td>"
                    f'<td class="mono">{esc(", ".join(str(s) for s in item.expected_statuses) or "—")}</td>'
                    f'<td class="mono">{esc(str(item.actual_status) if item.actual_status is not None else "—")}</td>'
                    f'<td class="cell-wrap">{esc(_redact_inline_secrets(item.message) if item.message else "—")}</td>'
                    "</tr>"
                    for item in findings
                )
                body = (
                    '<div class="table-wrap"><table class="data-table">'
                    "<thead><tr><th>Status</th><th>Role</th><th>Case</th><th>Endpoint</th>"
                    "<th>Expected</th><th>Actual</th><th>Details</th></tr></thead>"
                    f"<tbody>{rows}</tbody></table></div>"
                )
            else:
                body = '<p class="empty-state">0 authorization matrix findings recorded.</p>'
            am_cards.append(
                '<div class="audit-card">'
                '<div class="audit-header">'
                f'<div><strong>OWASP API #1 BOLA / IDOR Matrix</strong></div>'
                f'<div>{badge} <span class="chip mono">{rep.passed_checks}/{rep.total_checks} passed</span> '
                f'<span class="chip mono">{rep.failed_checks} failed</span> '
                f'<span class="chip mono">{_format_duration(rep.duration_ms)}</span></div>'
                "</div>"
                f"{body}"
                "</div>"
            )
        margin_style = ' style="margin-top:16px;"' if parts else ""
        parts.append(
            f'<div class="section-header"{margin_style}>'
            "<h3>Authorization Matrix Audits (BOLA / IDOR)</h3>"
            f'<span class="section-meta">{len(auth_matrix_reports)} report(s)</span>'
            "</div>"
            f"{''.join(am_cards)}"
        )

    if fuzz_reports:
        fuzz_cards: list[str] = []
        for rep in fuzz_reports:
            badge = (
                '<span class="badge badge-pass">FUZZ PASS</span>'
                if rep.passed
                else '<span class="badge badge-fail">FUZZ FAIL</span>'
            )
            endpoints_html = ""
            if rep.endpoints_tested:
                ep_pills = "".join(
                    f'<span class="chip mono">{esc(_redact_url(ep))}</span>'
                    for ep in rep.endpoints_tested
                )
                endpoints_html = f'<div class="pill-row">{ep_pills}</div>'
            if rep.findings:
                rows_list: list[str] = []
                for f in rep.findings:
                    detail_parts: list[str] = []
                    if f.message:
                        detail_parts.append(esc(_redact_inline_secrets(f.message)))
                    if f.redacted_payload is not None:
                        safe_payload = _format_json_pretty(_redact_body(f.redacted_payload))
                        detail_parts.append(
                            f'<pre class="json-pre" style="margin-top:4px;">{esc(safe_payload)}</pre>'
                        )
                    if f.response_excerpt:
                        safe_excerpt = _redact_inline_secrets(f.response_excerpt)
                        detail_parts.append(
                            f'<pre class="json-pre" style="margin-top:4px;">{esc(safe_excerpt)}</pre>'
                        )
                    detail_html = "".join(detail_parts) or "—"
                    rows_list.append(
                        '<tr class="row-fail">'
                        f'<td><span class="badge badge-fail">{esc(f.severity.value.upper())}</span></td>'
                        f'<td><span class="cat-pill mono">{esc(f.kind)}</span></td>'
                        f'<td class="mono small">{esc(_redact_inline_secrets(f.case_id) if f.case_id else "—")}'
                        + (
                            f'<div class="muted">{esc(_redact_inline_secrets(f.mutation))}</div>'
                            if f.mutation
                            else ""
                        )
                        + "</td>"
                        f'<td class="mono cell-wrap"><span class="method-pill">{esc(f.method.upper())}</span> '
                        f"{esc(_redact_url(f.path))}</td>"
                        f'<td class="mono">{esc(str(f.status) if f.status is not None else "—")}</td>'
                        f'<td class="mono small">{esc(_redact_inline_secrets(f.field_path) if f.field_path else "—")}</td>'
                        f'<td class="cell-wrap">{detail_html}</td>'
                        "</tr>"
                    )
                body = (
                    '<div class="table-wrap"><table class="data-table">'
                    "<thead><tr><th>Severity</th><th>Kind</th><th>Case / Mutation</th>"
                    "<th>Endpoint</th><th>Status</th><th>Field</th><th>Details</th></tr></thead>"
                    f"<tbody>{''.join(rows_list)}</tbody></table></div>"
                )
            else:
                body = '<p class="empty-state">0 OpenAPI fuzz findings detected.</p>'
            fuzz_cards.append(
                '<div class="audit-card">'
                '<div class="audit-header">'
                f'<div><strong>OpenAPI Fuzzer</strong> <span class="chip mono">seed={rep.seed}</span></div>'
                f'<div>{badge} <span class="chip mono">{rep.total_cases} case(s)</span> '
                f'<span class="chip mono">5xx: {rep.server_errors}</span> '
                f'<span class="chip mono">traces: {rep.stack_trace_leaks}</span> '
                f'<span class="chip mono">leaks: {rep.secret_leaks}</span> '
                f'<span class="chip mono">{_format_duration(rep.duration_ms)}</span></div>'
                "</div>"
                f"{endpoints_html}"
                f"{body}"
                "</div>"
            )
        margin_style = ' style="margin-top:16px;"' if parts else ""
        parts.append(
            f'<div class="section-header"{margin_style}>'
            "<h3>OpenAPI Fuzzing Audits</h3>"
            f'<span class="section-meta">{len(fuzz_reports)} report(s)</span>'
            "</div>"
            f"{''.join(fuzz_cards)}"
        )

    if idempotency_reports:
        idem_rows: list[str] = []
        for rep in idempotency_reports:
            badge = (
                '<span class="badge badge-pass">PASS</span>'
                if rep.passed
                else '<span class="badge badge-fail">FAIL</span>'
            )
            row_cls = "" if rep.passed else "row-fail"
            statuses_str = ", ".join(
                str(s) if s is not None else "ERR" for s in rep.statuses
            ) or "—"
            unique_ids_str = ", ".join(
                _redact_inline_secrets(uid) for uid in rep.unique_ids
            ) or "—"
            state_str = (
                "—"
                if rep.state_check_passed is None
                else ("PASS" if rep.state_check_passed else "FAIL")
            )
            key_html = (
                f'<div class="muted small">key: {esc(_redact_inline_secrets(rep.idempotency_key))}</div>'
                if rep.idempotency_key
                else ""
            )
            idem_rows.append(
                f'<tr class="{row_cls}">'
                f"<td>{badge}</td>"
                f'<td class="mono cell-wrap"><span class="method-pill">{esc(rep.method.upper())}</span> '
                f"{esc(_redact_url(rep.path))}{key_html}</td>"
                f'<td class="mono">{rep.concurrency}</td>'
                f'<td class="mono small">{esc(statuses_str)}</td>'
                f'<td class="mono">{rep.success_count} ok / {rep.conflict_or_error_count} err</td>'
                f'<td class="mono small cell-wrap">{esc(unique_ids_str)}'
                + (' <span class="badge badge-fail">DUPLICATE</span>' if rep.duplicate_ids_detected else "")
                + "</td>"
                f'<td class="mono">{esc(state_str)}</td>'
                f'<td class="cell-wrap">{esc(_redact_inline_secrets(rep.message) if rep.message else "—")}</td>'
                "</tr>"
            )
        margin_style = ' style="margin-top:16px;"' if parts else ""
        parts.append(
            f'<div class="section-header"{margin_style}>'
            "<h3>Concurrency &amp; Idempotency Audits</h3>"
            f'<span class="section-meta">{len(idempotency_reports)} probe(s)</span>'
            "</div>"
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr><th>Status</th><th>Endpoint</th><th>Concurrency</th>"
            "<th>Statuses</th><th>Counts</th><th>Unique IDs</th><th>State</th><th>Details</th></tr></thead>"
            f"<tbody>{''.join(idem_rows)}</tbody></table></div>"
        )

    return '<section class="evidence-section">' + "".join(parts) + "</section>"


def _render_visual_diff_section(
    ev: TestEvidence,
    *,
    test_idx: int = 1,
    assets_dir: Path | None = None,
    compress_screenshots: CompressMode = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
) -> str:
    diffs = _collect_visual_diffs(ev)
    if not diffs:
        return (
            '<section class="evidence-section">'
            '<div class="section-header"><h3>Visual Regression Diffs</h3></div>'
            '<p class="empty-state">No visual regression checks recorded.</p>'
            "</section>"
        )

    cards: list[str] = []
    for diff_idx, diff in enumerate(diffs, start=1):
        if diff.baseline_updated:
            badge = '<span class="badge cache-badge">BASELINE UPDATED</span>'
        elif diff.passed:
            badge = '<span class="badge badge-pass">MATCH</span>'
        else:
            badge = '<span class="badge badge-fail">DIFF DETECTED</span>'

        img_b64 = _sanitize_b64(diff.diff_image_b64)
        img_html = ""
        if img_b64:
            img_src = _resolve_image_src(
                img_b64,
                f"test_{test_idx}_diff_{diff_idx}",
                assets_dir,
                compress_screenshots=compress_screenshots,
                jpeg_quality=jpeg_quality,
                max_width=max_width,
            )
            img_html = (
                f'<div class="shot-stage" data-zoom-caption="{esc(diff.name)}" title="Click to zoom">'
                f'<img class="step-shot" src="{esc(img_src)}" '
                f'alt="Visual diff for {esc(diff.name)}" loading="lazy" />'
                '<span class="zoom-hint">Click to zoom</span>'
                "</div>"
            )

        msg_html = (
            f'<p class="small muted">{esc(_redact_inline_secrets(diff.message))}</p>'
            if diff.message
            else ""
        )
        base_html = (
            f'<div class="mono small muted">Baseline: {esc(diff.baseline_path)}</div>'
            if diff.baseline_path
            else ""
        )
        cards.append(
            '<div class="visual-diff-card">'
            '<div class="visual-diff-header">'
            f'<strong class="mono">{esc(diff.name)}</strong>'
            f"{badge}"
            "</div>"
            f'<div class="pill-row"><span class="chip mono">mismatch: {diff.mismatch_ratio:.2%} '
            f"(limit {diff.threshold:.2%})</span>"
            f'<span class="chip mono">{diff.diff_pixels}/{diff.total_pixels} px</span></div>'
            f"{base_html}{msg_html}{img_html}"
            "</div>"
        )

    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Visual Regression Diffs</h3>"
        f'<span class="section-meta">{len(diffs)} comparison(s)</span>'
        "</div>"
        f'<div class="visual-diff-grid">{"".join(cards)}</div>'
        "</section>"
    )


def _render_llm_cost_section(ev: TestEvidence) -> str:
    agg = _aggregate_token_usage(ev)
    cache_hits = sum(1 for s in ev.steps if s.from_cache)
    healed_steps = sum(1 for s in ev.steps if s.healed)

    kpis = (
        '<div class="cost-kpi-row">'
        f'<div class="vital-tile"><div class="vital-label">Total Cost</div><div class="vital-val mono">${agg.cost_usd:.4f}</div></div>'
        f'<div class="vital-tile"><div class="vital-label">Total Tokens</div><div class="vital-val mono">{agg.total_tokens}</div></div>'
        f'<div class="vital-tile"><div class="vital-label">Prompt / Completion</div><div class="vital-val mono">{agg.prompt_tokens} / {agg.completion_tokens}</div></div>'
        f'<div class="vital-tile"><div class="vital-label">Cache Hits / Healed</div><div class="vital-val mono">{cache_hits} / {healed_steps}</div></div>'
        f'<div class="vital-tile"><div class="vital-label">Provider / Model</div><div class="vital-val mono small">{esc(agg.provider or "—")} / {esc(agg.model or "—")}</div></div>'
        "</div>"
    )

    rows: list[str] = []
    for step in ev.steps:
        if step.token_usage is None and not step.from_cache and not step.healed:
            continue
        tu = step.token_usage
        mode = "CACHE HIT" if step.from_cache else ("HEALED" if step.healed else "LLM")
        rows.append(
            "<tr>"
            f'<td class="mono">Step #{step.step_index}</td>'
            f'<td><span class="cat-pill">{mode}</span></td>'
            f'<td class="mono">{esc(tu.model if tu else "—")}</td>'
            f'<td class="mono">{tu.prompt_tokens if tu else 0}</td>'
            f'<td class="mono">{tu.completion_tokens if tu else 0}</td>'
            f'<td class="mono">{tu.total_tokens if tu else 0}</td>'
            f'<td class="mono">${tu.cost_usd if tu else 0.0:.4f}</td>'
            "</tr>"
        )
    for idx, ext in enumerate(ev.extractions, start=1):
        if ext.token_usage is None:
            continue
        tu = ext.token_usage
        rows.append(
            "<tr>"
            f'<td class="mono">ai.read #{idx} ({esc(ext.schema_name)})</td>'
            '<td><span class="cat-pill">SENSOR</span></td>'
            f'<td class="mono">{esc(tu.model or "—")}</td>'
            f'<td class="mono">{tu.prompt_tokens}</td>'
            f'<td class="mono">{tu.completion_tokens}</td>'
            f'<td class="mono">{tu.total_tokens}</td>'
            f'<td class="mono">${tu.cost_usd:.4f}</td>'
            "</tr>"
        )

    table_html = (
        '<div class="table-wrap"><table class="data-table">'
        "<thead><tr><th>Operation</th><th>Mode</th><th>Model</th><th>Prompt</th><th>Completion</th><th>Total</th><th>Cost (USD)</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
        if rows
        else '<p class="empty-state">No per-step LLM token telemetry recorded.</p>'
    )

    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>LLM Token &amp; Cost Telemetry</h3>"
        f'<span class="section-meta">${agg.cost_usd:.4f} · {agg.total_tokens} tokens</span>'
        "</div>"
        f"{kpis}"
        f"{table_html}"
        "</section>"
    )


def _safe_trace_href(trace_path: str) -> str | None:
    """Return *trace_path* when it is a safe relative href, or ``None`` for unsafe schemes."""
    cleaned = trace_path.strip()
    if not cleaned:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return None
    lowered_compact = re.sub(r"\s+", "", cleaned).lower()
    if (
        ":" in cleaned
        or lowered_compact.startswith(("javascript:", "data:", "vbscript:", "//"))
        or "\\" in cleaned
    ):
        return None
    return cleaned


def _render_trace_bar(trace_path: str) -> str:
    """Render an XSS-safe Playwright trace download bar with CLI inspection hint."""
    safe_href = _safe_trace_href(trace_path)
    if safe_href is not None:
        link_html = (
            f'<a class="trace-link" href="{esc(safe_href)}" download '
            'style="color:var(--accent);font-weight:600;text-decoration:none">'
            "Playwright Trace (.zip)</a>"
        )
    else:
        link_html = (
            '<span class="trace-link" style="font-weight:600">Playwright Trace (.zip)</span>'
        )
    return (
        '<div class="trace-bar" style="display:flex;flex-wrap:wrap;align-items:center;'
        "justify-content:space-between;gap:10px;padding:10px 14px;margin-bottom:14px;"
        'border:1px solid var(--border);border-radius:8px;background:var(--surface-alt)">'
        f"{link_html}"
        f'<span class="small muted">Inspect: <code>playwright show-trace {esc(trace_path)}</code></span>'
        "</div>"
    )


def _render_test_card(
    ev: TestEvidence,
    test_idx: int,
    total_tests: int,
    *,
    assets_dir: Path | None = None,
    compress_screenshots: CompressMode = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
) -> str:
    zt_violation = _is_zero_trust_violation(ev)
    if ev.status == TestStatus.PASSED and not zt_violation:
        badge_text = "PASSED"
        badge_cls = "badge-pass"
        filter_status = "passed"
    elif zt_violation:
        badge_text = "ZERO-TRUST VIOLATION"
        badge_cls = "badge-zt"
        filter_status = "failed"
    elif ev.status == TestStatus.SKIPPED:
        badge_text = "SKIPPED"
        badge_cls = "badge-warn"
        filter_status = "skipped"
    elif ev.status == TestStatus.ERROR:
        badge_text = "ERROR"
        badge_cls = "badge-fail"
        filter_status = "failed"
    else:
        badge_text = "FAILED"
        badge_cls = "badge-fail"
        filter_status = "failed"

    open_attr = " open" if (filter_status == "failed" or total_tests <= 5) else ""

    raw_trace_path = ev.metadata.get("trace_path")
    trace_path = raw_trace_path.strip() if isinstance(raw_trace_path, str) else ""
    trace_pill_html = '<span class="chip mono">Trace</span>' if trace_path else ""
    trace_bar_html = _render_trace_bar(trace_path) if trace_path else ""

    # Error / Failure banner
    banner_lines: list[str] = []
    if ev.error_message:
        banner_lines.append(_redact_inline_secrets(ev.error_message))
    if ev.verification is not None:
        for failure in ev.verification.all_failures:
            safe_failure = _redact_inline_secrets(failure)
            if safe_failure not in banner_lines:
                banner_lines.append(safe_failure)

    error_banner = ""
    if banner_lines:
        items = "".join(f"<li>{esc(line)}</li>" for line in banner_lines)
        banner_title = "Zero-Trust Oracle Rejected Test" if zt_violation else "Test Failure Details"
        error_banner = (
            '<div class="error-banner">'
            f'<div class="error-banner-title">{esc(banner_title)}</div>'
            f"<ul>{items}</ul>"
            "</div>"
        )
    elif ev.status == TestStatus.SKIPPED and ev.metadata.get("skip_reason"):
        error_banner = (
            '<div class="skip-banner">'
            f"<strong>Skipped:</strong> {esc(_redact_inline_secrets(str(ev.metadata['skip_reason'])))}"
            "</div>"
        )

    # Goals block
    goals_html = ""
    if ev.goals:
        goal_items = "".join(
            f'<li><span class="goal-idx">{idx}</span><span>{esc(_redact_inline_secrets(g))}</span></li>'
            for idx, g in enumerate(ev.goals, start=1)
        )
        goals_html = (
            '<section class="evidence-section">'
            '<div class="section-header">'
            "<h3>AI Driving Goals (<code>ai.achieve</code>)</h3>"
            f'<span class="section-meta">{len(ev.goals)} goal(s)</span>'
            "</div>"
            f'<ol class="goals-list">{goal_items}</ol>'
            "</section>"
        )

    oracle_html = _render_oracle_section(ev)
    oracle_guard_html = _render_oracle_guard_section(ev)
    runtime_err_html = _render_runtime_errors_section(ev)
    mobile_logs_html = _render_mobile_logs_section(ev)
    timeline_html = _render_timeline_section(
        ev,
        test_idx,
        assets_dir=assets_dir,
        compress_screenshots=compress_screenshots,
        jpeg_quality=jpeg_quality,
        max_width=max_width,
    )
    extractions_html = _render_extractions_section(ev)
    network_html = _render_network_section(ev)
    contracts_html = _render_contracts_section(ev)
    perf_html = _render_performance_section(ev)
    a11y_sec_html = _render_a11y_security_section(ev)
    visual_html = _render_visual_diff_section(
        ev,
        test_idx=test_idx,
        assets_dir=assets_dir,
        compress_screenshots=compress_screenshots,
        jpeg_quality=jpeg_quality,
        max_width=max_width,
    )
    llm_cost_html = _render_llm_cost_section(ev)

    contracts_count = len(_collect_contracts(ev)) + len(ev.cdc_contracts)
    perf_count = len(ev.web_vitals) + len(_collect_load_results(ev))
    a11y_sec_count = (
        sum(len(r.violations) for r in _collect_a11y_reports(ev))
        + sum(len(r.violations) for r in _collect_mobile_a11y_reports(ev))
        + sum(len(r.findings) for r in _collect_security_reports(ev))
        + sum(r.failed_checks or len(r.violations) for r in _collect_auth_matrix_reports(ev))
        + sum(len(r.findings) for r in _collect_fuzz_reports(ev))
        + sum(0 if r.passed else 1 for r in _collect_idempotency_reports(ev))
    )
    visual_count = len(_collect_visual_diffs(ev))
    agg_tokens = _aggregate_token_usage(ev)
    raw_platform = ev.metadata.get("platform")
    platform_pill_html = (
        f'<span class="chip mono">{esc(raw_platform)}</span>'
        if isinstance(raw_platform, str) and raw_platform in ("android", "ios")
        else ""
    )

    tabs: list[tuple[str, str, str, str]] = [
        (
            "timeline",
            "UI Timeline",
            str(len(ev.steps) + len(ev.extractions)),
            timeline_html + extractions_html,
        ),
        ("network", "API & Waterfall", str(len(ev.network) + len(ev.ws_messages)), network_html),
        ("contracts", "Contracts", str(contracts_count), contracts_html),
        ("performance", "Performance", str(perf_count), perf_html),
        ("a11y-security", "A11y & Security", str(a11y_sec_count), a11y_sec_html),
        ("visual", "Visual Diff", str(visual_count), visual_html),
        ("llm-cost", "LLM Cost", f"${agg_tokens.cost_usd:.4f}", llm_cost_html),
    ]

    tab_buttons: list[str] = []
    tab_panels: list[str] = []
    for idx, (tab_id, tab_label, count_label, panel_content) in enumerate(tabs):
        is_active = idx == 0
        active_cls = " active" if is_active else ""
        aria_sel = "true" if is_active else "false"
        hidden_attr = "" if is_active else ' hidden="hidden"'
        tab_buttons.append(
            f'<button type="button" role="tab" aria-selected="{aria_sel}" '
            f'class="card-tab-btn{active_cls}" data-tab-target="{tab_id}">'
            f'{esc(tab_label)}<span class="tab-count">{esc(count_label)}</span></button>'
        )
        tab_panels.append(
            f'<div role="tabpanel" class="card-tab-panel{active_cls}" '
            f'data-tab-panel="{tab_id}"{hidden_attr}>{panel_content}</div>'
        )

    tabs_html = (
        f'<div class="card-tabs" role="tablist">{"".join(tab_buttons)}</div>'
        f'<div class="card-tab-panels">{"".join(tab_panels)}</div>'
    )

    safe_test_name = _redact_inline_secrets(ev.test_name)
    return (
        f'<details class="test-card status-{filter_status}" '
        f'data-status="{filter_status}" '
        f'data-zt="{"true" if zt_violation else "false"}" '
        f'data-name="{esc(safe_test_name.lower())}"{open_attr}>'
        '<summary class="test-card-summary">'
        '<div class="test-title-group">'
        f'<span class="badge {badge_cls}">{esc(badge_text)}</span>'
        f'<span class="test-name mono">{esc(safe_test_name)}</span>'
        "</div>"
        '<div class="test-kpis">'
        f"{platform_pill_html}"
        f"{trace_pill_html}"
        f"<span>{len(ev.goals)} goals</span>"
        f"<span>{len(ev.steps)} steps</span>"
        f"<span>{len(ev.network)} reqs</span>"
        f'<span class="mono">{_format_duration(ev.duration_ms)}</span>'
        "</div>"
        "</summary>"
        '<div class="test-card-body">'
        f"{trace_bar_html}"
        f"{error_banner}"
        f"{goals_html}"
        f"{oracle_html}"
        f"{oracle_guard_html}"
        f"{runtime_err_html}"
        f"{mobile_logs_html}"
        f"{tabs_html}"
        "</div>"
        "</details>"
    )
