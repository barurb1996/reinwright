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
    {"image", "stylesheet", "font", "media", "script", "manifest", "texttrack"}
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
    {"host", "content-length", "connection", "transfer-encoding", "accept-encoding"}
)
_LOCUST_CLIENT_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_REDACTED_PLACEHOLDER_RE = re.compile(r"\[REDACTED(?::[^\]]+)?\]")
_JS_IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
_TOKEN_ENV_HEADERS = frozenset({"x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token"})
_DEFAULT_K6_THRESHOLDS: dict[str, list[str]] = {
    "http_req_failed": ["rate<0.01"],
    "http_req_duration": ["p(95)<500"],
}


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
    try:
        return re.search(url_filter, url) is not None
    except re.error:
        return url_filter in url


def _extract_origin(url: str) -> tuple[str, str] | None:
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
    def _qualifies(rec: NetworkRecord) -> bool:
        if skip_failed and rec.failed:
            return False
        if skip_error_statuses and rec.status is not None and rec.status >= 400:
            return False
        return url_filter is None or _matches_url_filter(rec.url, url_filter)

    for require_doc in (True, False):
        for rec in records:
            if require_doc and rec.resource_type.lower() != "document":
                continue
            if _qualifies(rec) and (origin := _extract_origin(rec.url)) is not None:
                return origin
    for rec in records:
        if (origin := _extract_origin(rec.url)) is not None:
            return origin
    return None


def _merge_auth_headers(
    base_headers: dict[str, str], injected: Mapping[str, str] | None
) -> dict[str, str]:
    if not injected:
        return base_headers
    merged = dict(base_headers)
    lower_to_key = {k.lower(): k for k in merged}
    for k, v in injected.items():
        if k.lower() in _HOP_BY_HOP_HEADERS:
            continue
        existing = lower_to_key.get(k.lower())
        if existing is not None and existing != k:
            del merged[existing]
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
    redact_bodies: bool = True,
    strip_redacted_headers: bool = False,
) -> tuple[list[_JourneyStep], tuple[str, str] | None]:
    allowed_methods = {m.upper() for m in include_methods}
    seen_keys: set[tuple[str, str, str]] = set()
    target_origin: tuple[str, str] | None = None
    if same_origin_only:
        target_origin = (
            _extract_origin(origin)
            if origin is not None
            else _infer_primary_origin(
                records,
                skip_failed=skip_failed,
                skip_error_statuses=skip_error_statuses,
                url_filter=url_filter,
            )
        )

    steps: list[_JourneyStep] = []
    for record in records:
        if (skip_failed and record.failed) or (
            skip_error_statuses and record.status is not None and record.status >= 400
        ):
            continue
        method = record.method.upper()
        if method not in allowed_methods:
            continue
        parsed = urlsplit(record.url)
        if (
            same_origin_only
            and target_origin is not None
            and _extract_origin(record.url) != target_origin
        ):
            continue
        if exclude_static and (
            record.resource_type.lower() in _STATIC_RESOURCE_TYPES
            or PurePosixPath(parsed.path.lower()).suffix in _STATIC_EXTENSIONS
        ):
            continue
        if url_filter is not None and not _matches_url_filter(record.url, url_filter):
            continue

        if isinstance(record.request_body, (dict, list)):
            json_body: Any = (
                redact_body(record.request_body) if redact_bodies else record.request_body
            )
            raw_body: str | None = None
            body_key = json.dumps(json_body, sort_keys=True, default=str)
        elif record.request_body is not None:
            json_body = None
            if redact_bodies:
                redacted_raw = redact_body(str(record.request_body))
                raw_body = (
                    redacted_raw
                    if isinstance(redacted_raw, str)
                    else redact_inline_secrets(str(redacted_raw))
                )
            else:
                raw_body = str(record.request_body)
            body_key = raw_body
        else:
            json_body = raw_body = None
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
            and not (strip_redacted_headers and "[REDACTED" in v)
        }
        if auth_headers is not None:
            extra = auth_headers(record) if callable(auth_headers) else auth_headers
            raw_headers = _merge_auth_headers(raw_headers, extra)

        unredacted_headers = (
            {}
            if strip_redacted_headers
            else {
                k.lower(): v
                for k, v in record.unredacted_record().request_headers.items()
                if k.lower() not in _HOP_BY_HOP_HEADERS
            }
        )
        if (
            inject_json_content_type
            and json_body is not None
            and not any(k.lower() == "content-type" for k in raw_headers)
        ):
            raw_headers["Content-Type"] = "application/json"

        safe_url = (
            redact_inline_secrets(redact_url(record.url)) if redact_auth_headers else record.url
        )
        safe_parsed = urlsplit(safe_url)
        steps.append(
            _JourneyStep(
                method=method,
                safe_url=safe_url,
                raw_headers=raw_headers,
                unredacted_headers=unredacted_headers,
                json_body=json_body,
                raw_body=raw_body,
                step_name=f"{method} {safe_parsed.path or '/'}",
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
    """Convert observed `NetworkRecord` entries into deduplicated `LoadTarget` templates."""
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
        redact_auth_headers=False,
        deduplicate=deduplicate,
        inject_json_content_type=False,
        redact_bodies=False,
        strip_redacted_headers=True,
    )
    return [
        LoadTarget(
            method=step.method,
            url=step.safe_url,
            headers=step.raw_headers,
            json_body=step.json_body,
            body=step.raw_body,
            name=step.step_name,
        )
        for step in steps
    ]


def _js_env_expr(env_var: str) -> str:
    return (
        f"__ENV.{env_var}" if _JS_IDENT_RE.fullmatch(env_var) else f"__ENV[{json.dumps(env_var)}]"
    )


def _resolve_basic_auth_env_var(
    *,
    auth_env_var: str | None,
    basic_auth_env_var: str | None,
    default_auth_env_var: str,
    default_basic_env_var: str,
) -> str | None:
    if basic_auth_env_var is not None:
        return basic_auth_env_var
    return default_basic_env_var if auth_env_var == default_auth_env_var else auth_env_var


def _is_basic_auth_scheme(
    raw_value: str, *, is_redacted_placeholder: bool, unredacted_value: str | None
) -> bool:
    probe = (
        (
            unredacted_value
            if is_redacted_placeholder and unredacted_value is not None
            else raw_value
        )
        .strip()
        .lower()
    )
    return probe.startswith("basic ") or probe == "basic"


def _escape_js_template_literal(text: str) -> str:
    return text.replace("\\", "\\\\").replace("`", "\\`").replace("${", "\\${")


def _format_k6_string_expr(text: str, auth_env_var: str | None) -> str:
    """Format a JS string or template literal replacing `[REDACTED]` with `__ENV` placeholders."""
    if not _REDACTED_PLACEHOLDER_RE.search(text):
        return json.dumps(text, ensure_ascii=False)
    if not auth_env_var:
        return json.dumps(_REDACTED_PLACEHOLDER_RE.sub("", text), ensure_ascii=False)
    env_expr = f"{_js_env_expr(auth_env_var)} || ''"
    if _REDACTED_PLACEHOLDER_RE.fullmatch(text):
        return env_expr
    parts = _REDACTED_PLACEHOLDER_RE.split(text)
    interpolated = f"${{{env_expr}}}".join(_escape_js_template_literal(p) for p in parts)
    return f"`{interpolated}`"


def _format_k6_json_expr(value: Any, auth_env_var: str | None) -> str:
    """Render a JS literal for JSON payloads, substituting `[REDACTED]` fields with `__ENV`."""
    if isinstance(value, str):
        return _format_k6_string_expr(value, auth_env_var)
    if isinstance(value, list):
        return "[" + ", ".join(_format_k6_json_expr(item, auth_env_var) for item in value) + "]"
    if isinstance(value, dict):
        items = [
            f"{json.dumps(str(k), ensure_ascii=False)}: {_format_k6_json_expr(v, auth_env_var)}"
            for k, v in value.items()
        ]
        return "{" + ", ".join(items) + "}"
    return json.dumps(value, ensure_ascii=False, default=str)


def _format_k6_header_value(
    header_name: str,
    raw_value: str,
    *,
    redact_auth_headers: bool,
    auth_env_var: str | None,
    basic_auth_env_var: str | None = None,
    unredacted_value: str | None = None,
) -> str | None:
    lower = header_name.lower()
    is_sensitive = is_sensitive_header_name(header_name)
    is_redacted = "[REDACTED" in raw_value
    if is_sensitive or is_redacted:
        if not redact_auth_headers and not is_redacted:
            return json.dumps(raw_value)
        if lower == "authorization":
            if _is_basic_auth_scheme(
                raw_value, is_redacted_placeholder=is_redacted, unredacted_value=unredacted_value
            ):
                resolved_env = _resolve_basic_auth_env_var(
                    auth_env_var=auth_env_var,
                    basic_auth_env_var=basic_auth_env_var,
                    default_auth_env_var="API_TOKEN",
                    default_basic_env_var="API_BASIC_AUTH",
                )
                return f"`Basic ${{{_js_env_expr(resolved_env)} || ''}}`" if resolved_env else None
            return f"`Bearer ${{{_js_env_expr(auth_env_var)} || ''}}`" if auth_env_var else None
        if not auth_env_var:
            return None
        return f"{_js_env_expr(auth_env_var)} || ''" if lower in _TOKEN_ENV_HEADERS else None
    return json.dumps(redact_inline_secrets(raw_value) if redact_auth_headers else raw_value)


def _format_k6_http_call(
    method: str, url_expr: str, payload_expr: str | None, params_expr: str
) -> str:
    upper = method.upper()
    if upper == "GET" and payload_expr is None:
        return f"http.get({url_expr}, {params_expr})"
    body_arg = payload_expr if payload_expr is not None else "null"
    direct = {"POST": "http.post", "PUT": "http.put", "PATCH": "http.patch", "DELETE": "http.del"}
    if upper in direct:
        return f"{direct[upper]}({url_expr}, {body_arg}, {params_expr})"
    return f"http.request({json.dumps(upper)}, {url_expr}, {body_arg}, {params_expr})"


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
    """Export captured `NetworkRecord` journey traffic into a runnable k6 JavaScript script."""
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
    resolved_thresholds = (
        {k: list(v) for k, v in _DEFAULT_K6_THRESHOLDS.items()}
        if thresholds is None
        else {str(k): [str(expr) for expr in v] for k, v in thresholds.items()}
    )
    options_obj: dict[str, Any] = {"vus": vus, "duration": duration}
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
                param_parts.append("    headers: {\n" + "\n".join(js_header_entries) + "\n    },")
            param_parts.append(f"    tags: {{ name: {json.dumps(step.step_name)} }},")
            params_expr = "{\n" + "\n".join(param_parts) + "\n  }"

            payload_expr: str | None = None
            if step.json_body is not None:
                payload_expr = (
                    f"JSON.stringify({_format_k6_json_expr(step.json_body, auth_env_var)})"
                )
            elif step.raw_body is not None:
                payload_expr = _format_k6_string_expr(step.raw_body, auth_env_var)

            url_expr = _format_k6_string_expr(step.safe_url, auth_env_var)
            call_expr = _format_k6_http_call(step.method, url_expr, payload_expr, params_expr)
            if step.method in _MUTATING_METHODS:
                lines.append("  // TODO: correlate dynamic IDs/CSRF tokens for mutating request")
            res_var = f"res{idx}"
            lines.append(f"  const {res_var} = {call_expr};")
            if step.status is not None and 100 <= step.status < 600:
                check_label, check_expr = (
                    f"{step.step_name} status is {step.status}",
                    f"(r) => r.status === {step.status}",
                )
            else:
                check_label, check_expr = (
                    f"{step.step_name} status is 2xx",
                    "(r) => r.status >= 200 && r.status < 300",
                )
            lines.extend(
                (f"  check({res_var}, {{", f"    {json.dumps(check_label)}: {check_expr},", "  });")
            )
            if idx < len(steps):
                lines.append("")
        if sleep_s > 0:
            lines.extend(("", f"  sleep({_format_number_literal(sleep_s)});"))

    lines.extend(("}", ""))
    return _write_optional_output("\n".join(lines), output_path)


def _format_py_string_expr(text: str, auth_env_var: str | None) -> tuple[str, bool]:
    """Format a Python expression replacing `[REDACTED]` with `os.environ.get(...)`."""
    if not _REDACTED_PLACEHOLDER_RE.search(text):
        return repr(text), False
    if not auth_env_var:
        return repr(_REDACTED_PLACEHOLDER_RE.sub("", text)), False
    env_expr = f'os.environ.get({json.dumps(auth_env_var)}, "")'
    if _REDACTED_PLACEHOLDER_RE.fullmatch(text):
        return env_expr, True
    parts = _REDACTED_PLACEHOLDER_RE.split(text)
    expr_parts: list[str] = []
    for i, part in enumerate(parts):
        if part:
            expr_parts.append(repr(part))
        if i + 1 < len(parts):
            expr_parts.append(env_expr)
    return " + ".join(expr_parts), True


def _format_py_literal_expr(value: Any, auth_env_var: str | None) -> tuple[str, bool]:
    """Render an AST-safe Python literal substituting `[REDACTED]` strings with env lookups."""
    if isinstance(value, str):
        return _format_py_string_expr(value, auth_env_var)
    if isinstance(value, list):
        uses_os = False
        rendered_items: list[str] = []
        for item in value:
            expr, item_os = _format_py_literal_expr(item, auth_env_var)
            uses_os = uses_os or item_os
            rendered_items.append(expr)
        return "[" + ", ".join(rendered_items) + "]", uses_os
    if isinstance(value, tuple):
        uses_os = False
        rendered_items = []
        for item in value:
            expr, item_os = _format_py_literal_expr(item, auth_env_var)
            uses_os = uses_os or item_os
            rendered_items.append(expr)
        suffix = "," if len(rendered_items) == 1 else ""
        return "(" + ", ".join(rendered_items) + suffix + ")", uses_os
    if isinstance(value, dict):
        uses_os = False
        pairs: list[str] = []
        for k, v in value.items():
            v_expr, v_os = _format_py_literal_expr(v, auth_env_var)
            uses_os = uses_os or v_os
            pairs.append(f"{k!r}: {v_expr}")
        return "{" + ", ".join(pairs) + "}", uses_os
    return repr(value), False


def _format_locust_header_value(
    header_name: str,
    raw_value: str,
    *,
    redact_auth_headers: bool,
    auth_env_var: str | None,
    basic_auth_env_var: str | None = None,
    unredacted_value: str | None = None,
) -> tuple[str | None, bool]:
    lower = header_name.lower()
    is_sensitive = is_sensitive_header_name(header_name)
    is_redacted = "[REDACTED" in raw_value
    if is_sensitive or is_redacted:
        if not redact_auth_headers and not is_redacted:
            return repr(raw_value), False
        if lower == "authorization":
            if _is_basic_auth_scheme(
                raw_value, is_redacted_placeholder=is_redacted, unredacted_value=unredacted_value
            ):
                resolved_env = _resolve_basic_auth_env_var(
                    auth_env_var=auth_env_var,
                    basic_auth_env_var=basic_auth_env_var,
                    default_auth_env_var="LOCUST_AUTH_TOKEN",
                    default_basic_env_var="LOCUST_BASIC_AUTH",
                )
                return (
                    (f'"Basic " + os.environ.get({json.dumps(resolved_env)}, "")', True)
                    if resolved_env
                    else (None, False)
                )
            return (
                (f'"Bearer " + os.environ.get({json.dumps(auth_env_var)}, "")', True)
                if auth_env_var
                else (None, False)
            )
        if not auth_env_var:
            return None, False
        return (
            (f'os.environ.get({json.dumps(auth_env_var)}, "")', True)
            if lower in _TOKEN_ENV_HEADERS
            else (None, False)
        )
    return repr(redact_inline_secrets(raw_value) if redact_auth_headers else raw_value), False


def _format_number_literal(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else str(value)


def _is_form_urlencoded_content_type(headers: Mapping[str, str]) -> bool:
    return any(
        k.lower() == "content-type" and "application/x-www-form-urlencoded" in v.lower()
        for k, v in headers.items()
    )


def _format_locust_data_arg(
    raw_body: str, headers: Mapping[str, str], auth_env_var: str | None
) -> tuple[str, bool]:
    if (
        _is_form_urlencoded_content_type(headers)
        and "=" in raw_body
        and "\n" not in raw_body
        and (pairs := parse_qsl(raw_body, keep_blank_values=True))
    ):
        redacted_pairs = redact_body(pairs)
        keys = [k for k, _ in redacted_pairs]
        payload = dict(redacted_pairs) if len(keys) == len(set(keys)) else redacted_pairs
        return _format_py_literal_expr(payload, auth_env_var)
    return _format_py_string_expr(raw_body, auth_env_var)


def _normalize_json_literal(value: Any) -> Any:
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
    """Export captured `NetworkRecord` journey traffic into a runnable Locust Python file."""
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
            cleaned = (
                redact_inline_secrets(redact_url(host.strip()))
                if redact_auth_headers
                else host.strip()
            )
            host_origin = _extract_origin(cleaned)
            resolved_host = (
                f"{host_origin[0]}://{host_origin[1]}"
                if host_origin is not None
                else cleaned.rstrip("/")
            )
    elif target_origin is not None:
        resolved_host = f"{target_origin[0]}://{target_origin[1]}"
    elif steps and (first_origin := _extract_origin(steps[0].safe_url)) is not None:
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
        req_url = (
            (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
            if (
                resolved_host_origin is not None
                and _extract_origin(step.safe_url) == resolved_host_origin
            )
            else step.safe_url
        )
        req_url_expr, url_uses_os = _format_py_string_expr(req_url, auth_env_var)
        uses_os = uses_os or url_uses_os

        method_lower = step.method.lower()
        call_args: list[str] = []
        if method_lower in _LOCUST_CLIENT_METHODS:
            call_target = f"self.client.{method_lower}"
            call_args.append(f"            {req_url_expr},")
        else:
            call_target = "self.client.request"
            call_args.extend((f"            {step.method!r},", f"            {req_url_expr},"))

        if py_header_entries:
            call_args.extend(("            headers={", *py_header_entries, "            },"))
        if step.json_body is not None:
            json_expr, json_uses_os = _format_py_literal_expr(
                _normalize_json_literal(step.json_body), auth_env_var
            )
            uses_os = uses_os or json_uses_os
            call_args.append(f"            json={json_expr},")
        elif step.raw_body is not None:
            data_expr, data_uses_os = _format_locust_data_arg(
                step.raw_body, step.raw_headers, auth_env_var
            )
            uses_os = uses_os or data_uses_os
            call_args.append(f"            data={data_expr},")

        call_args.extend(
            (f"            name={step.step_name!r},", "            catch_response=True,")
        )
        block: list[str] = []
        if step.method in _MUTATING_METHODS:
            block.append("        # TODO: correlate dynamic IDs/CSRF tokens for mutating request")
        block.extend((f"        with {call_target}(", *call_args, "        ) as response:"))
        if step.status is not None and 100 <= step.status < 600:
            block.extend(
                (
                    f"            if response.status_code != {step.status}:",
                    f'                response.failure(f"Expected status {step.status}, got {{response.status_code}}")',
                )
            )
        else:
            block.extend(
                (
                    "            if not (200 <= response.status_code < 300):",
                    '                response.failure(f"Expected 2xx status, got {response.status_code}")',
                )
            )
        rendered_step_blocks.append(block)

    has_wait_time = not (wait_min_s == 0 and wait_max_s == 0)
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
        lines.extend(("import os", ""))
    lines.extend(
        (
            f"from locust import {'HttpUser, between, task' if has_wait_time else 'HttpUser, task'}",
            "",
        )
    )
    if resolved_host is not None:
        lines.extend(
            (f"# Target host: {resolved_host.replace(chr(13), '').replace(chr(10), '')}", "")
        )
    lines.extend(
        (
            "",
            f"class {class_name}(HttpUser):",
            '    """Simulated user replaying the recorded Reinwright journey."""',
            "",
        )
    )
    if resolved_host is not None:
        lines.append(f"    host = {resolved_host!r}")
    if has_wait_time:
        lines.append(
            f"    wait_time = between({_format_number_literal(wait_min_s)}, {_format_number_literal(wait_max_s)})"
        )
    if resolved_host is not None or has_wait_time:
        lines.append("")
    lines.extend(("    @task", "    def journey(self) -> None:"))
    if not rendered_step_blocks:
        lines.extend(("        # No matching HTTP requests captured.", "        return None"))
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
