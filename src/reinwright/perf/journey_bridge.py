"""Convert recorded browser/API journey traffic into LoadRunner targets."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from reinwright.redaction import (
    is_sensitive_header_name,
    redact_body,
    redact_inline_secrets,
    redact_url,
)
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
    deduplicate: bool = True,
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

        if deduplicate:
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


_JS_IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
_TOKEN_ENV_HEADERS = frozenset(
    {
        "x-api-key",
        "api-key",
        "apikey",
        "x-auth-token",
        "x-access-token",
    }
)
_DEFAULT_K6_THRESHOLDS: dict[str, list[str]] = {
    "http_req_failed": ["rate<0.01"],
    "http_req_duration": ["p(95)<500"],
}


def _js_env_expr(env_var: str) -> str:
    """Format a safe k6 ``__ENV`` property access expression for *env_var*."""
    if _JS_IDENT_RE.fullmatch(env_var):
        return f"__ENV.{env_var}"
    return f"__ENV[{json.dumps(env_var)}]"


def _format_k6_header_value(
    header_name: str,
    raw_value: str,
    *,
    redact_auth_headers: bool,
    auth_env_var: str | None,
    basic_auth_env_var: str | None = None,
    unredacted_value: str | None = None,
) -> str | None:
    """Return a JS expression for a k6 request header value, or ``None`` to omit it."""
    lower = header_name.lower()
    is_sensitive = is_sensitive_header_name(header_name)
    is_redacted_placeholder = "[REDACTED" in raw_value

    if is_sensitive or is_redacted_placeholder:
        if not redact_auth_headers and not is_redacted_placeholder:
            return json.dumps(raw_value)
        if lower == "authorization":
            scheme_probe = (
                unredacted_value
                if is_redacted_placeholder and unredacted_value is not None
                else raw_value
            )
            probe_lower = scheme_probe.strip().lower()
            is_basic = probe_lower.startswith("basic ") or probe_lower == "basic"
            if is_basic:
                resolved_env: str | None
                if basic_auth_env_var is not None:
                    resolved_env = basic_auth_env_var
                elif auth_env_var == "API_TOKEN":
                    resolved_env = "API_BASIC_AUTH"
                else:
                    resolved_env = auth_env_var
                if not resolved_env:
                    return None
                return f"`Basic ${{{_js_env_expr(resolved_env)} || ''}}`"
            if not auth_env_var:
                return None
            return f"`Bearer ${{{_js_env_expr(auth_env_var)} || ''}}`"
        if not auth_env_var:
            return None
        env_expr = _js_env_expr(auth_env_var)
        if lower in _TOKEN_ENV_HEADERS:
            return f"{env_expr} || ''"
        return None

    safe_val = redact_inline_secrets(raw_value) if redact_auth_headers else raw_value
    return json.dumps(safe_val)


def _format_k6_http_call(
    method: str,
    url_literal: str,
    payload_expr: str | None,
    params_expr: str,
) -> str:
    """Render an idiomatic ``k6/http`` request invocation."""
    upper = method.upper()
    if upper == "GET" and payload_expr is None:
        return f"http.get({url_literal}, {params_expr})"
    body_arg = payload_expr if payload_expr is not None else "null"
    if upper == "POST":
        return f"http.post({url_literal}, {body_arg}, {params_expr})"
    if upper == "PUT":
        return f"http.put({url_literal}, {body_arg}, {params_expr})"
    if upper == "PATCH":
        return f"http.patch({url_literal}, {body_arg}, {params_expr})"
    if upper == "DELETE":
        return f"http.del({url_literal}, {body_arg}, {params_expr})"
    return f"http.request({json.dumps(upper)}, {url_literal}, {body_arg}, {params_expr})"


def records_to_k6_script(
    records: Sequence[NetworkRecord],
    *,
    vus: int = 10,
    duration: str = "30s",
    thresholds: Mapping[str, Sequence[str]] | None = None,
    sleep_s: float = 1.0,
    include_methods: Sequence[str] = ("GET", "POST", "PUT", "PATCH", "DELETE"),
    exclude_static: bool = True,
    url_filter: str | None = None,
    skip_failed: bool = True,
    skip_error_statuses: bool = True,
    same_origin_only: bool = True,
    origin: str | None = None,
    auth_headers: Mapping[str, str] | Callable[[NetworkRecord], Mapping[str, str]] | None = None,
    auth_env_var: str | None = "API_TOKEN",
    basic_auth_env_var: str | None = None,
    redact_auth_headers: bool = True,
    deduplicate: bool = True,
) -> str:
    """Export captured `NetworkRecord` journey traffic into a runnable k6 JavaScript script.

    Filters and optionally deduplicates records (controlled by ``deduplicate=True``)
    using the same rules as :func:`records_to_load_targets`, substitutes sensitive auth
    headers with ``__ENV.<auth_env_var>`` (or ``__ENV.API_BASIC_AUTH`` for ``Basic``
    auth by default) when ``redact_auth_headers=True``, and emits per-request
    ``check(...)`` status assertions.
    """
    if vus < 1:
        raise ValueError("vus must be >= 1")
    if sleep_s < 0:
        raise ValueError("sleep_s must be >= 0")

    allowed_methods = {m.upper() for m in include_methods}
    seen_keys: set[tuple[str, str, str]] = set()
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

    steps: list[
        tuple[str, str, dict[str, str], dict[str, str], Any, str | None, str, int | None]
    ] = []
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
            json_body: Any = redact_body(record.request_body)
            raw_body: str | None = None
            body_key = json.dumps(json_body, sort_keys=True, default=str)
        elif record.request_body is not None:
            json_body = None
            redacted_raw = redact_body(str(record.request_body))
            raw_body = (
                redacted_raw
                if isinstance(redacted_raw, str)
                else redact_inline_secrets(str(redacted_raw))
            )
            body_key = raw_body
        else:
            json_body = None
            raw_body = None
            body_key = ""

        if deduplicate:
            dedup_key = (method, record.url, body_key)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

        raw_headers = {
            k: v
            for k, v in record.request_headers.items()
            if k.lower() not in _HOP_BY_HOP_HEADERS
        }
        if auth_headers is not None:
            extra = auth_headers(record) if callable(auth_headers) else auth_headers
            raw_headers = _merge_auth_headers(raw_headers, extra)

        unredacted_headers = {
            k.lower(): v
            for k, v in record.unredacted_record().request_headers.items()
            if k.lower() not in _HOP_BY_HOP_HEADERS
        }

        if json_body is not None and not any(k.lower() == "content-type" for k in raw_headers):
            raw_headers["Content-Type"] = "application/json"

        safe_url = redact_url(record.url) if redact_auth_headers else record.url
        step_name = f"{method} {parsed.path or '/'}"
        steps.append(
            (
                method,
                safe_url,
                raw_headers,
                unredacted_headers,
                json_body,
                raw_body,
                step_name,
                record.status,
            )
        )

    resolved_thresholds: dict[str, list[str]]
    if thresholds is None:
        resolved_thresholds = {k: list(v) for k, v in _DEFAULT_K6_THRESHOLDS.items()}
    else:
        resolved_thresholds = {str(k): [str(expr) for expr in v] for k, v in thresholds.items()}

    options_obj: dict[str, Any] = {
        "vus": vus,
        "duration": duration,
    }
    if resolved_thresholds:
        options_obj["thresholds"] = resolved_thresholds

    lines: list[str] = [
        "import http from 'k6/http';",
        "import { check, sleep } from 'k6';",
        "",
        f"export const options = {json.dumps(options_obj, indent=2)};",
        "",
        "export default function () {",
    ]

    if not steps:
        lines.append("  // No matching HTTP requests captured.")
    else:
        for idx, (
            method,
            safe_url,
            raw_headers,
            unredacted_headers,
            json_body,
            raw_body,
            step_name,
            status,
        ) in enumerate(steps, start=1):
            js_header_entries: list[str] = []
            for h_key, h_val in raw_headers.items():
                formatted = _format_k6_header_value(
                    h_key,
                    h_val,
                    redact_auth_headers=redact_auth_headers,
                    auth_env_var=auth_env_var,
                    basic_auth_env_var=basic_auth_env_var,
                    unredacted_value=unredacted_headers.get(h_key.lower()),
                )
                if formatted is not None:
                    js_header_entries.append(f"      {json.dumps(h_key)}: {formatted},")

            param_parts: list[str] = []
            if js_header_entries:
                headers_block = "    headers: {\n" + "\n".join(js_header_entries) + "\n    },"
                param_parts.append(headers_block)
            param_parts.append(f"    tags: {{ name: {json.dumps(step_name)} }},")
            params_expr = "{\n" + "\n".join(param_parts) + "\n  }"

            payload_expr: str | None = None
            if json_body is not None:
                payload_expr = f"JSON.stringify({json.dumps(json_body, ensure_ascii=False)})"
            elif raw_body is not None:
                payload_expr = json.dumps(raw_body, ensure_ascii=False)

            call_expr = _format_k6_http_call(
                method,
                json.dumps(safe_url),
                payload_expr,
                params_expr,
            )
            res_var = f"res{idx}"
            lines.append(f"  const {res_var} = {call_expr};")

            if status is not None and 100 <= status < 600:
                check_label = f"{step_name} status is {status}"
                check_expr = f"(r) => r.status === {status}"
            else:
                check_label = f"{step_name} status is 2xx"
                check_expr = "(r) => r.status >= 200 && r.status < 300"

            lines.append(f"  check({res_var}, {{")
            lines.append(f"    {json.dumps(check_label)}: {check_expr},")
            lines.append("  });")
            if idx < len(steps):
                lines.append("")

        if sleep_s > 0:
            sleep_literal = int(sleep_s) if float(sleep_s).is_integer() else sleep_s
            lines.append("")
            lines.append(f"  sleep({sleep_literal});")

    lines.append("}")
    lines.append("")
    return "\n".join(lines)


__all__ = [
    "records_to_k6_script",
    "records_to_load_targets",
]
