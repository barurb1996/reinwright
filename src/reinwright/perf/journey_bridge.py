"""Convert recorded browser/API journey traffic into LoadRunner targets."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from reinwright.types import LoadTarget, NetworkRecord

_STATIC_RESOURCE_TYPES = frozenset(
    {
        "image",
        "stylesheet",
        "font",
        "media",
        "script",
        "manifest",
        "texttrack",
    }
)

_STATIC_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".webp",
        ".ico",
        ".bmp",
        ".avif",
        ".css",
        ".js",
        ".mjs",
        ".cjs",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".map",
        ".mp4",
        ".webm",
        ".mp3",
        ".wav",
        ".ogg",
        ".pdf",
    }
)

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "transfer-encoding",
        "accept-encoding",
    }
)


def _matches_url_filter(url: str, url_filter: str) -> bool:
    """Match URL against a regex pattern, falling back to substring match."""
    try:
        return re.search(url_filter, url) is not None
    except re.error:
        return url_filter in url


def _extract_origin(url: str) -> tuple[str, str] | None:
    """Return normalized ``(scheme, host[:port])`` origin for a URL, or ``None``."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if not scheme or not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    try:
        port = parsed.port
    except ValueError:
        return (scheme, parsed.netloc.lower())
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return (scheme, host)
    return (scheme, f"{host}:{port}")


def _infer_primary_origin(
    records: Sequence[NetworkRecord],
    *,
    skip_failed: bool,
    skip_error_statuses: bool,
    url_filter: str | None,
) -> tuple[str, str] | None:
    """Infer the primary origin from recorded traffic (preferring document records)."""
    # 1. Prefer the first non-failed document record with a valid origin.
    for rec in records:
        if rec.resource_type.lower() != "document":
            continue
        if skip_failed and rec.failed:
            continue
        if skip_error_statuses and rec.status is not None and rec.status >= 400:
            continue
        if url_filter is not None and not _matches_url_filter(rec.url, url_filter):
            continue
        origin = _extract_origin(rec.url)
        if origin is not None:
            return origin

    # 2. Fall back to the first qualifying record (respecting url_filter/failure flags).
    for rec in records:
        if skip_failed and rec.failed:
            continue
        if skip_error_statuses and rec.status is not None and rec.status >= 400:
            continue
        if url_filter is not None and not _matches_url_filter(rec.url, url_filter):
            continue
        origin = _extract_origin(rec.url)
        if origin is not None:
            return origin

    # 3. Final fallback: first record with any valid origin.
    for rec in records:
        origin = _extract_origin(rec.url)
        if origin is not None:
            return origin
    return None


def _merge_auth_headers(
    base_headers: dict[str, str],
    injected: Mapping[str, str] | None,
) -> dict[str, str]:
    """Merge injected auth headers case-insensitively over captured request headers."""
    if not injected:
        return base_headers
    merged = dict(base_headers)
    lower_to_key = {k.lower(): k for k in merged}
    for k, v in injected.items():
        if k.lower() in _HOP_BY_HOP_HEADERS:
            continue
        existing_key = lower_to_key.get(k.lower())
        if existing_key is not None and existing_key != k:
            del merged[existing_key]
        merged[k] = str(v)
        lower_to_key[k.lower()] = k
    return merged


def records_to_load_targets(
    records: Sequence[NetworkRecord],
    *,
    include_methods: Sequence[str] = ("GET", "POST", "PUT", "PATCH", "DELETE"),
    exclude_static: bool = True,
    url_filter: str | None = None,
    skip_failed: bool = True,
    skip_error_statuses: bool = True,
    same_origin_only: bool = True,
    origin: str | None = None,
    auth_headers: Mapping[str, str] | Callable[[NetworkRecord], Mapping[str, str]] | None = None,
) -> list[LoadTarget]:
    """Convert observed `NetworkRecord` entries into deduplicated `LoadTarget` templates.

    By default skips transport-failed requests (``record.failed``), HTTP 4xx/5xx
    error responses (``status >= 400``), static assets, and third-party cross-origin
    requests (``same_origin_only=True``). Optionally injects fresh authentication
    headers via a static mapping or ``callable(record) -> Mapping[str, str]`` hook.
    """
    allowed_methods = {m.upper() for m in include_methods}
    seen_keys: set[tuple[str, str, str]] = set()
    targets: list[LoadTarget] = []

    target_origin: tuple[str, str] | None = None
    if same_origin_only:
        if origin is not None:
            target_origin = _extract_origin(origin)
        else:
            target_origin = _infer_primary_origin(
                records,
                skip_failed=skip_failed,
                skip_error_statuses=skip_error_statuses,
                url_filter=url_filter,
            )

    for record in records:
        if skip_failed and record.failed:
            continue
        if skip_error_statuses and record.status is not None and record.status >= 400:
            continue

        method = record.method.upper()
        if method not in allowed_methods:
            continue

        parsed = urlsplit(record.url)
        if same_origin_only and target_origin is not None:
            rec_origin = _extract_origin(record.url)
            if rec_origin != target_origin:
                continue

        if exclude_static:
            if record.resource_type.lower() in _STATIC_RESOURCE_TYPES:
                continue
            ext = PurePosixPath(parsed.path.lower()).suffix
            if ext in _STATIC_EXTENSIONS:
                continue

        if url_filter is not None and not _matches_url_filter(record.url, url_filter):
            continue

        if isinstance(record.request_body, (dict, list)):
            json_body = record.request_body
            body = None
            body_key = json.dumps(json_body, sort_keys=True, default=str)
        elif record.request_body is not None:
            json_body = None
            body = str(record.request_body)
            body_key = body
        else:
            json_body = None
            body = None
            body_key = ""

        dedup_key = (method, record.url, body_key)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        headers = {
            k: v
            for k, v in record.request_headers.items()
            if k.lower() not in _HOP_BY_HOP_HEADERS and "[REDACTED" not in v
        }
        if auth_headers is not None:
            extra = auth_headers(record) if callable(auth_headers) else auth_headers
            headers = _merge_auth_headers(headers, extra)

        target_name = f"{method} {parsed.path or '/'}"
        targets.append(
            LoadTarget(
                method=method,
                url=record.url,
                headers=headers,
                json_body=json_body,
                body=body,
                name=target_name,
            )
        )

    return targets
