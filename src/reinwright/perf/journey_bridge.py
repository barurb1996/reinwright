"""Convert recorded browser/API journey traffic into LoadRunner targets, k6 scripts, and Locust files."""

from __future__ import annotations

import json
import keyword
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qsl, urlsplit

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

_LOCUST_CLIENT_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})


@dataclass(frozen=True, slots=True)
class _JourneyStep:
    method: str
    safe_url: str
    raw_headers: dict[str, str]
    unredacted_headers: dict[str, str]
    json_body: Any
    raw_body: str | None
    step_name: str
    status: int | None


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


def _extract_journey_steps(
    records: Sequence[NetworkRecord],
    *,
    include_methods: Sequence[str],
    exclude_static: bool,
    url_filter: str | None,
    skip_failed: bool,
    skip_error_statuses: bool,
    same_origin_only: bool,
    origin: str | None,
    auth_headers: Mapping[str, str] | Callable[[NetworkRecord], Mapping[str, str]] | None,
    redact_auth_headers: bool,
    deduplicate: bool,
    inject_json_content_type: bool,
) -> tuple[list[_JourneyStep], tuple[str, str] | None]:
    """Filter, deduplicate, and redact captured HTTP records into exportable journey steps."""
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

    steps: list[_JourneyStep] = []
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

        if (
            inject_json_content_type
            and json_body is not None
            and not any(k.lower() == "content-type" for k in raw_headers)
        ):
            raw_headers["Content-Type"] = "application/json"

        safe_url = (
            redact_inline_secrets(redact_url(record.url))
            if redact_auth_headers
            else record.url
        )
        safe_parsed = urlsplit(safe_url)
        step_name = f"{method} {safe_parsed.path or '/'}"
        steps.append(
            _JourneyStep(
                method=method,
                safe_url=safe_url,
                raw_headers=raw_headers,
                unredacted_headers=unredacted_headers,
                json_body=json_body,
                raw_body=raw_body,
                step_name=step_name,
                status=record.status,
            )
        )

    return steps, target_origin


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


def _resolve_basic_auth_env_var(
    *,
    auth_env_var: str | None,
    basic_auth_env_var: str | None,
    default_auth_env_var: str,
    default_basic_env_var: str,
) -> str | None:
    if basic_auth_env_var is not None:
        return basic_auth_env_var
    if auth_env_var == default_auth_env_var:
        return default_basic_env_var
    return auth_env_var


def _is_basic_auth_scheme(
    raw_value: str,
    *,
    is_redacted_placeholder: bool,
    unredacted_value: str | None,
) -> bool:
    scheme_probe = (
        unredacted_value
        if is_redacted_placeholder and unredacted_value is not None
        else raw_value
    )
    probe_lower = scheme_probe.strip().lower()
    return probe_lower.startswith("basic ") or probe_lower == "basic"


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
            if _is_basic_auth_scheme(
                raw_value,
                is_redacted_placeholder=is_redacted_placeholder,
                unredacted_value=unredacted_value,
            ):
                resolved_env = _resolve_basic_auth_env_var(
                    auth_env_var=auth_env_var,
                    basic_auth_env_var=basic_auth_env_var,
                    default_auth_env_var="API_TOKEN",
                    default_basic_env_var="API_BASIC_AUTH",
                )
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


def _write_optional_output(script: str, output_path: str | Path | None) -> str:
    if output_path is not None:
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(script, encoding="utf-8")
    return script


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
    output_path: str | Path | None = None,
) -> str:
    """Export captured `NetworkRecord` journey traffic into a runnable k6 JavaScript script.

    Filters and optionally deduplicates records (controlled by ``deduplicate=True``)
    using the same rules as :func:`records_to_load_targets`, substitutes sensitive auth
    headers with ``__ENV.<auth_env_var>`` (or ``__ENV.API_BASIC_AUTH`` for ``Basic``
    auth by default) when ``redact_auth_headers=True``, and emits per-request
    ``check(...)`` status assertions. When ``output_path`` is provided, writes the
    generated script to disk as UTF-8.
    """
    if vus < 1:
        raise ValueError("vus must be >= 1")
    if sleep_s < 0:
        raise ValueError("sleep_s must be >= 0")

    steps, _ = _extract_journey_steps(
        records,
        include_methods=include_methods,
        exclude_static=exclude_static,
        url_filter=url_filter,
        skip_failed=skip_failed,
        skip_error_statuses=skip_error_statuses,
        same_origin_only=same_origin_only,
        origin=origin,
        auth_headers=auth_headers,
        redact_auth_headers=redact_auth_headers,
        deduplicate=deduplicate,
        inject_json_content_type=True,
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
        for idx, step in enumerate(steps, start=1):
            js_header_entries: list[str] = []
            for h_key, h_val in step.raw_headers.items():
                formatted = _format_k6_header_value(
                    h_key,
                    h_val,
                    redact_auth_headers=redact_auth_headers,
                    auth_env_var=auth_env_var,
                    basic_auth_env_var=basic_auth_env_var,
                    unredacted_value=step.unredacted_headers.get(h_key.lower()),
                )
                if formatted is not None:
                    js_header_entries.append(f"      {json.dumps(h_key)}: {formatted},")

            param_parts: list[str] = []
            if js_header_entries:
                headers_block = "    headers: {\n" + "\n".join(js_header_entries) + "\n    },"
                param_parts.append(headers_block)
            param_parts.append(f"    tags: {{ name: {json.dumps(step.step_name)} }},")
            params_expr = "{\n" + "\n".join(param_parts) + "\n  }"

            payload_expr: str | None = None
            if step.json_body is not None:
                payload_expr = f"JSON.stringify({json.dumps(step.json_body, ensure_ascii=False)})"
            elif step.raw_body is not None:
                payload_expr = json.dumps(step.raw_body, ensure_ascii=False)

            call_expr = _format_k6_http_call(
                step.method,
                json.dumps(step.safe_url),
                payload_expr,
                params_expr,
            )
            res_var = f"res{idx}"
            lines.append(f"  const {res_var} = {call_expr};")

            if step.status is not None and 100 <= step.status < 600:
                check_label = f"{step.step_name} status is {step.status}"
                check_expr = f"(r) => r.status === {step.status}"
            else:
                check_label = f"{step.step_name} status is 2xx"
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
    return _write_optional_output("\n".join(lines), output_path)


def _format_locust_header_value(
    header_name: str,
    raw_value: str,
    *,
    redact_auth_headers: bool,
    auth_env_var: str | None,
    basic_auth_env_var: str | None = None,
    unredacted_value: str | None = None,
) -> tuple[str | None, bool]:
    """Return ``(python_expr, uses_os)`` for a Locust request header value, or ``(None, False)``."""
    lower = header_name.lower()
    is_sensitive = is_sensitive_header_name(header_name)
    is_redacted_placeholder = "[REDACTED" in raw_value

    if is_sensitive or is_redacted_placeholder:
        if not redact_auth_headers and not is_redacted_placeholder:
            return repr(raw_value), False
        if lower == "authorization":
            if _is_basic_auth_scheme(
                raw_value,
                is_redacted_placeholder=is_redacted_placeholder,
                unredacted_value=unredacted_value,
            ):
                resolved_env = _resolve_basic_auth_env_var(
                    auth_env_var=auth_env_var,
                    basic_auth_env_var=basic_auth_env_var,
                    default_auth_env_var="LOCUST_AUTH_TOKEN",
                    default_basic_env_var="LOCUST_BASIC_AUTH",
                )
                if not resolved_env:
                    return None, False
                return f'"Basic " + os.environ.get({json.dumps(resolved_env)}, "")', True
            if not auth_env_var:
                return None, False
            return f'"Bearer " + os.environ.get({json.dumps(auth_env_var)}, "")', True
        if not auth_env_var:
            return None, False
        if lower in _TOKEN_ENV_HEADERS:
            return f'os.environ.get({json.dumps(auth_env_var)}, "")', True
        return None, False

    safe_val = redact_inline_secrets(raw_value) if redact_auth_headers else raw_value
    return repr(safe_val), False


def _format_number_literal(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else str(value)


def _is_form_urlencoded_content_type(headers: Mapping[str, str]) -> bool:
    for k, v in headers.items():
        if k.lower() == "content-type" and "application/x-www-form-urlencoded" in v.lower():
            return True
    return False


def _format_locust_data_arg(raw_body: str, headers: Mapping[str, str]) -> str:
    """Format a redacted raw or form-urlencoded payload as a valid Python literal."""
    if _is_form_urlencoded_content_type(headers) and "=" in raw_body and "\n" not in raw_body:
        pairs = parse_qsl(raw_body, keep_blank_values=True)
        if pairs:
            redacted_pairs = redact_body(pairs)
            keys = [k for k, _ in redacted_pairs]
            if len(keys) == len(set(keys)):
                return repr(dict(redacted_pairs))
            return repr(redacted_pairs)
    return repr(raw_body)


def _normalize_json_literal(value: Any) -> Any:
    """Coerce redacted JSON-like data into pure AST-safe Python literals."""
    return json.loads(json.dumps(value, ensure_ascii=False, default=str))


def records_to_locust_file(
    records: Sequence[NetworkRecord],
    *,
    class_name: str = "ReinwrightJourneyUser",
    host: str | None = None,
    wait_min_s: float = 1.0,
    wait_max_s: float = 3.0,
    include_methods: Sequence[str] = ("GET", "POST", "PUT", "PATCH", "DELETE"),
    exclude_static: bool = True,
    url_filter: str | None = None,
    skip_failed: bool = True,
    skip_error_statuses: bool = True,
    same_origin_only: bool = True,
    origin: str | None = None,
    auth_headers: Mapping[str, str] | Callable[[NetworkRecord], Mapping[str, str]] | None = None,
    auth_env_var: str | None = "LOCUST_AUTH_TOKEN",
    basic_auth_env_var: str | None = None,
    redact_auth_headers: bool = True,
    deduplicate: bool = True,
    output_path: str | Path | None = None,
) -> str:
    """Export captured `NetworkRecord` journey traffic into a runnable Locust Python file.

    Applies the exact same filtering, deduplication, same-origin inference, and strict
    secret redaction rules as :func:`records_to_k6_script`. Sensitive headers are never
    emitted in plaintext: ``Authorization`` and API-key headers are replaced with
    ``os.environ.get(...)`` placeholders (``LOCUST_AUTH_TOKEN`` / ``LOCUST_BASIC_AUTH``
    by default), cookies/signatures are omitted, and query-string/body secrets are
    scrubbed via ``reinwright.redaction``. Each request uses ``catch_response=True`` to
    assert expected HTTP status codes. When ``output_path`` is provided, writes the
    generated file to disk as UTF-8.
    """
    if not class_name or not class_name.isidentifier() or keyword.iskeyword(class_name):
        raise ValueError(f"class_name must be a valid Python identifier, got {class_name!r}")
    if wait_min_s < 0 or wait_max_s < 0:
        raise ValueError("wait_min_s and wait_max_s must be >= 0")
    if wait_max_s < wait_min_s:
        raise ValueError("wait_max_s must be >= wait_min_s")

    steps, target_origin = _extract_journey_steps(
        records,
        include_methods=include_methods,
        exclude_static=exclude_static,
        url_filter=url_filter,
        skip_failed=skip_failed,
        skip_error_statuses=skip_error_statuses,
        same_origin_only=same_origin_only,
        origin=origin,
        auth_headers=auth_headers,
        redact_auth_headers=redact_auth_headers,
        deduplicate=deduplicate,
        inject_json_content_type=False,
    )

    resolved_host: str | None = None
    if host is not None:
        if any(ch in host for ch in ("\r", "\n", "\x00")):
            raise ValueError("host must not contain newlines or NUL control characters.")
        if host.strip():
            cleaned_host = (
                redact_inline_secrets(redact_url(host.strip()))
                if redact_auth_headers
                else host.strip()
            )
            host_origin = _extract_origin(cleaned_host)
            resolved_host = (
                f"{host_origin[0]}://{host_origin[1]}"
                if host_origin is not None
                else cleaned_host.rstrip("/")
            )
    elif target_origin is not None:
        resolved_host = f"{target_origin[0]}://{target_origin[1]}"
    elif steps:
        first_origin = _extract_origin(steps[0].safe_url)
        if first_origin is not None:
            resolved_host = f"{first_origin[0]}://{first_origin[1]}"

    resolved_host_origin = _extract_origin(resolved_host) if resolved_host is not None else None
    uses_os = False
    rendered_step_blocks: list[list[str]] = []

    for step in steps:
        py_header_entries: list[str] = []
        for h_key, h_val in step.raw_headers.items():
            formatted_expr, header_uses_os = _format_locust_header_value(
                h_key,
                h_val,
                redact_auth_headers=redact_auth_headers,
                auth_env_var=auth_env_var,
                basic_auth_env_var=basic_auth_env_var,
                unredacted_value=step.unredacted_headers.get(h_key.lower()),
            )
            if formatted_expr is not None:
                uses_os = uses_os or header_uses_os
                py_header_entries.append(f"                {h_key!r}: {formatted_expr},")

        parsed = urlsplit(step.safe_url)
        if (
            resolved_host_origin is not None
            and _extract_origin(step.safe_url) == resolved_host_origin
        ):
            req_url = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        else:
            req_url = step.safe_url

        method_lower = step.method.lower()
        call_args: list[str] = []
        if method_lower in _LOCUST_CLIENT_METHODS:
            call_target = f"self.client.{method_lower}"
            call_args.append(f"            {req_url!r},")
        else:
            call_target = "self.client.request"
            call_args.append(f"            {step.method!r},")
            call_args.append(f"            {req_url!r},")

        if py_header_entries:
            call_args.append("            headers={")
            call_args.extend(py_header_entries)
            call_args.append("            },")

        if step.json_body is not None:
            safe_json = _normalize_json_literal(step.json_body)
            call_args.append(f"            json={safe_json!r},")
        elif step.raw_body is not None:
            data_expr = _format_locust_data_arg(step.raw_body, step.raw_headers)
            call_args.append(f"            data={data_expr},")

        call_args.append(f"            name={step.step_name!r},")
        call_args.append("            catch_response=True,")

        block: list[str] = [
            f"        with {call_target}(",
            *call_args,
            "        ) as response:",
        ]
        if step.status is not None and 100 <= step.status < 600:
            block.append(f"            if response.status_code != {step.status}:")
            block.append(
                f'                response.failure(f"Expected status {step.status}, got {{response.status_code}}")'
            )
        else:
            block.append("            if not (200 <= response.status_code < 300):")
            block.append(
                '                response.failure(f"Expected 2xx status, got {response.status_code}")'
            )
        rendered_step_blocks.append(block)

    has_wait_time = not (wait_min_s == 0 and wait_max_s == 0)
    locust_imports = "HttpUser, between, task" if has_wait_time else "HttpUser, task"

    lines: list[str] = [
        '"""Locust load test generated by Reinwright from recorded journey traffic.',
        "",
        "Run with:",
        "    locust -f locustfile.py --headless -u 50 -r 5 -t 2m",
        '"""',
        "",
        "from __future__ import annotations",
        "",
    ]
    if uses_os:
        lines.append("import os")
        lines.append("")
    lines.append(f"from locust import {locust_imports}")
    lines.append("")
    if resolved_host is not None:
        safe_host_comment = resolved_host.replace("\r", "").replace("\n", "")
        lines.append(f"# Target host: {safe_host_comment}")
        lines.append("")
    lines.append("")
    lines.append(f"class {class_name}(HttpUser):")
    lines.append('    """Simulated user replaying the recorded Reinwright journey."""')
    lines.append("")
    if resolved_host is not None:
        lines.append(f"    host = {resolved_host!r}")
    if has_wait_time:
        min_lit = _format_number_literal(wait_min_s)
        max_lit = _format_number_literal(wait_max_s)
        lines.append(f"    wait_time = between({min_lit}, {max_lit})")
    if resolved_host is not None or has_wait_time:
        lines.append("")
    lines.append("    @task")
    lines.append("    def journey(self) -> None:")
    if not rendered_step_blocks:
        lines.append("        # No matching HTTP requests captured.")
        lines.append("        return None")
    else:
        for idx, block in enumerate(rendered_step_blocks):
            lines.extend(block)
            if idx + 1 < len(rendered_step_blocks):
                lines.append("")

    lines.append("")
    return _write_optional_output("\n".join(lines), output_path)


__all__ = [
    "records_to_k6_script",
    "records_to_load_targets",
    "records_to_locust_file",
]
