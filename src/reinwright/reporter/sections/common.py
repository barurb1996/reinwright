"""Shared formatting, escaping, redaction, pattern matching, and image helpers."""

from __future__ import annotations

import base64
import contextlib
import fnmatch
import functools
import html
import io
import json
import logging
import re
import struct
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from reinwright.redaction import (
    redact_body as _redact_body,
)
from reinwright.redaction import (
    redact_headers as _shared_redact_headers,
)
from reinwright.redaction import (
    redact_inline_secrets as _redact_inline_secrets,
)
from reinwright.redaction import (
    redact_url as _redact_url,
)
from reinwright.types import (
    InvariantConfig,
    NetworkRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
)

_BASE64_CLEAN_RE = re.compile(r"[^A-Za-z0-9+/=]")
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


def _redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of *headers* with sensitive header values and inline secrets redacted."""
    return _shared_redact_headers(headers, redact_values=True)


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


@functools.lru_cache(maxsize=1)
def _webp_supported() -> bool:
    """Return True if Pillow is importable and compiled with WebP support."""
    try:
        from PIL import features

        return bool(features.check("webp"))
    except Exception:
        return False


_ALLOWED_ASSET_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".gif"})


def _sanitize_asset_rel_path(path: str | None) -> str | None:
    """Validate a safe relative asset path (e.g. ``assets/foo.webp``) for HTML ``src``.

    Rejects URL schemes, absolute paths, backslashes, control characters, percent-encoding,
    query/fragment/quote characters, ``..`` traversal, and non-image extensions.
    """
    if not path:
        return None
    cleaned = path.strip()
    if not cleaned:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return None
    if any(ch in cleaned for ch in ("\\", ":", "%", "?", "#", '"', "'")):
        return None
    lowered = re.sub(r"\s+", "", cleaned).lower()
    if lowered.startswith(("javascript:", "data:", "vbscript:", "//", "/")):
        return None
    posix = PurePosixPath(cleaned)
    if posix.is_absolute():
        return None
    if any(part == ".." for part in posix.parts):
        return None
    if posix.suffix.lower() not in _ALLOWED_ASSET_EXTENSIONS:
        return None
    normalized = posix.as_posix()
    if not normalized or normalized == ".":
        return None
    return normalized


def _png_dimensions(
    b64_data: str | None,
    default: tuple[int, int] = (1280, 720),
) -> tuple[int, int]:
    """Extract (width, height) from a base64-encoded PNG IHDR chunk without Pillow."""
    if not b64_data:
        return default
    with contextlib.suppress(Exception):
        # First 32 base64 chars decode to 24 bytes — enough for PNG signature (8)
        # + IHDR length (4) + "IHDR" (4) + width (4) + height (4).
        prefix = b64_data[:40]
        pad = (-len(prefix)) % 4
        raw = base64.b64decode(prefix + ("=" * pad), validate=False)
        if len(raw) >= 24 and raw[:8] == b"\x89PNG\r\n\x1a\n" and raw[12:16] == b"IHDR":
            width, height = struct.unpack(">II", raw[16:24])
            if width > 0 and height > 0:
                return int(width), int(height)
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
    with contextlib.suppress(Exception):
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

            work: Image.Image = img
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


def _compress_image_b64_to_webp(
    b64_data: str,
    *,
    quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
    min_bytes: int = 0,
) -> str:
    """Compress a base64-encoded PNG/JPEG image to WebP, falling back to original data."""
    if not b64_data:
        return b64_data
    stripped = b64_data.lstrip()
    if stripped.startswith("UklGR"):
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
        from PIL import Image, features

        if not features.check("webp"):
            return b64_data

        with Image.open(io.BytesIO(raw)) as img:
            if (
                min_bytes > 0
                and len(raw) < min_bytes
                and (max_width <= 0 or img.width <= max_width)
            ):
                return b64_data

            work: Image.Image = img
            if max_width > 0 and work.width > max_width:
                scale = max_width / float(work.width)
                new_h = max(1, round(work.height * scale))
                resampling = getattr(Image, "Resampling", Image).LANCZOS
                work = work.resize((max_width, new_h), resampling)

            if work.mode not in ("RGB", "RGBA"):
                work = work.convert("RGBA" if "transparency" in work.info else "RGB")

            buf = io.BytesIO()
            clamped_quality = max(1, min(100, int(quality)))
            work.save(buf, format="WEBP", quality=clamped_quality, method=4)
            return base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception:
        return b64_data


def _compress_image_b64_for_external(
    b64_data: str,
    *,
    compress_screenshots: CompressMode = "auto",
    quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
    min_bytes: int = _DEFAULT_MIN_COMPRESS_BYTES,
) -> str:
    """Compress image bytes for external ``assets/`` files (WebP preferred, JPEG fallback)."""
    if not b64_data or compress_screenshots is False:
        return b64_data
    effective_min = 0 if compress_screenshots is True else min_bytes
    if _webp_supported():
        webp_b64 = _compress_image_b64_to_webp(
            b64_data,
            quality=quality,
            max_width=max_width,
            min_bytes=effective_min,
        )
        if webp_b64 != b64_data or webp_b64.lstrip().startswith("UklGR"):
            return webp_b64
    return _compress_image_b64_to_jpeg(
        b64_data,
        quality=quality,
        max_width=max_width,
        min_bytes=effective_min,
    )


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


def _total_evidence_screenshot_bytes(evidences: Sequence[TestEvidence]) -> int:
    """Estimate total decoded screenshot bytes across *evidences*."""
    total_b64_len = 0
    for ev in evidences:
        for step in ev.steps:
            if step.screenshot_b64:
                total_b64_len += len(step.screenshot_b64)
            if step.annotated_screenshot_b64:
                total_b64_len += len(step.annotated_screenshot_b64)
            if step.outcome.screenshot_b64:
                total_b64_len += len(step.outcome.screenshot_b64)
        for diff in ev.visual_diffs:
            if diff.diff_image_b64:
                total_b64_len += len(diff.diff_image_b64)
    return (total_b64_len * 3) // 4


def _is_zero_trust_violation(ev: TestEvidence) -> bool:
    if ev.verification is None:
        return False
    return not ev.verification.passed


def _drop_step_b64_screenshots(ev: TestEvidence) -> TestEvidence:
    """Drop in-memory step base64 screenshots while preserving ``screenshot_path``."""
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


def _strip_step_screenshots(ev: TestEvidence) -> TestEvidence:
    if not ev.steps:
        return ev
    has_any = any(
        s.screenshot_b64 is not None
        or s.annotated_screenshot_b64 is not None
        or s.screenshot_path is not None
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
                "screenshot_path": None,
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


def _write_external_asset(
    b64_data: str,
    filename_stem: str,
    assets_dir: Path,
    *,
    compress_screenshots: CompressMode = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
) -> str | None:
    """Write a compressed (WebP preferred, else JPEG/PNG) asset file and return relative path."""
    cleaned = _sanitize_b64(b64_data)
    if not cleaned:
        return None
    processed = _compress_image_b64_for_external(
        cleaned,
        compress_screenshots=compress_screenshots,
        quality=jpeg_quality,
        max_width=max_width,
    )
    mime = _detect_image_mime(processed)
    ext = _mime_extension(mime)
    filename = f"{filename_stem}.{ext}"
    try:
        raw = base64.b64decode(processed, validate=False)
        assets_dir.mkdir(parents=True, exist_ok=True)
        (assets_dir / filename).write_bytes(raw)
        return f"{assets_dir.name}/{filename}"
    except Exception as exc:
        logging.getLogger(__name__).debug(
            "Failed to write external asset %s: %s", filename, exc
        )
        return None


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
    if assets_dir is not None:
        rel_path = _write_external_asset(
            b64_data,
            filename_stem,
            assets_dir,
            compress_screenshots=compress_screenshots,
            jpeg_quality=jpeg_quality,
            max_width=max_width,
        )
        if rel_path is not None:
            return rel_path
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
    usages: list[TokenUsage] = [s.token_usage for s in ev.steps if s.token_usage is not None]
    usages.extend(e.token_usage for e in ev.extractions if e.token_usage is not None)
    for tu in usages:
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


__all__ = [
    "_ABORTED_FAILURE_MARKERS",
    "_BASE64_CLEAN_RE",
    "_DEFAULT_JPEG_QUALITY",
    "_DEFAULT_MAX_WIDTH",
    "_DEFAULT_MIN_COMPRESS_BYTES",
    "_REGEX_ONLY_TOKENS",
    "CompressMode",
    "ScreenshotMode",
    "_aggregate_token_usage",
    "_apply_screenshot_mode",
    "_compress_image_b64_for_external",
    "_compress_image_b64_to_jpeg",
    "_compress_image_b64_to_webp",
    "_dedup_models",
    "_detect_image_mime",
    "_drop_step_b64_screenshots",
    "_esc",
    "_extract_provider_info",
    "_format_compact_value",
    "_format_duration",
    "_format_json_pretty",
    "_image_dimensions",
    "_is_ignored_failed_request",
    "_is_ignored_network_error",
    "_is_ignored_text",
    "_is_zero_trust_violation",
    "_jpeg_dimensions",
    "_matches_pattern",
    "_maybe_compress_b64",
    "_mime_extension",
    "_normalize_evidences",
    "_png_dimensions",
    "_redact_body",
    "_redact_headers",
    "_redact_inline_secrets",
    "_redact_url",
    "_resolve_image_src",
    "_sanitize_asset_rel_path",
    "_sanitize_b64",
    "_shared_redact_headers",
    "_strip_step_screenshots",
    "_total_evidence_screenshot_bytes",
    "_webp_dimensions",
    "_webp_supported",
    "_write_external_asset",
    "esc",
]
