"""Convert recorded browser/API journey traffic into LoadRunner targets."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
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


def records_to_load_targets(
    records: Sequence[NetworkRecord],
    *,
    include_methods: Sequence[str] = ("GET", "POST", "PUT", "PATCH", "DELETE"),
    exclude_static: bool = True,
    url_filter: str | None = None,
) -> list[LoadTarget]:
    """Convert observed `NetworkRecord` entries into deduplicated `LoadTarget` templates."""
    allowed_methods = {m.upper() for m in include_methods}
    seen_keys: set[tuple[str, str, str]] = set()
    targets: list[LoadTarget] = []

    for record in records:
        method = record.method.upper()
        if method not in allowed_methods:
            continue

        parsed = urlsplit(record.url)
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
