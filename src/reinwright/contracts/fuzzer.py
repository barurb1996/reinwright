"""Deterministic OpenAPI 3.0/3.1 boundary and negative fuzzer ($0.00, 0 LLM).

Generates reproducible negative and boundary HTTP request cases from an OpenAPI
specification using a seeded RNG and evaluates responses for HTTP 5xx errors,
OpenAPI response schema violations, unhandled stack traces, and leaked secrets.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import re
import time
from collections.abc import Callable, Generator, Sequence
from pathlib import Path
from typing import Any

from reinwright.contracts._fuzzer_cases import (
    _LONG_STRING_LEN,
    _MUTATION_PRIORITY,
    _PATH_PARAM_RE,
    _SQLI_CANARY,
    _SUPPORTED_HTTP_METHODS,
    _XSS_CANARY,
    FuzzCase,
    _attach_query_params,
    _build_sample_value,
    _is_num,
    _join_server_prefix,
    _normalize_schema,
    _primary_type,
    _sample_numeric_value,
    _sample_scalar_param_value,
    _select_endpoint_candidates,
    _substitute_path,
    _wrong_type_value,
    generate_fuzz_cases,
)
from reinwright.contracts.openapi import OpenAPIValidator
from reinwright.contracts.openapi_loader import load_openapi_spec, resolve_spec_base_dir
from reinwright.redaction import (
    ANTHROPIC_KEY_RE,
    AWS_KEY_RE,
    GITHUB_TOKEN_RE,
    JWT_RE,
    OPENAI_KEY_RE,
    PEM_BLOCK_RE,
    PEM_HEADER_RE,
    is_sensitive_header_name,
    is_sensitive_key,
    redact_inline_secrets,
)
from reinwright.types import (
    FuzzFinding,
    FuzzReport,
    NetworkRecord,
    SecurityFinding,
    SecuritySeverity,
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", PEM_BLOCK_RE),
    ("private_key", PEM_HEADER_RE),
    ("aws_access_key", AWS_KEY_RE),
    ("anthropic_api_key", ANTHROPIC_KEY_RE),
    ("openai_api_key", OPENAI_KEY_RE),
    ("github_token", GITHUB_TOKEN_RE),
    ("jwt_token", JWT_RE),
)

_STACK_TRACE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("python_traceback", re.compile(r"Traceback \(most recent call last\):?")),
    (
        "jvm_exception",
        re.compile(
            r"(?:\bNullPointerException\b|\bException in thread\b|\bat\s+java\.[A-Za-z0-9_.$]+\([^)\r\n]*\))"
        ),
    ),
    ("js_error", re.compile(r"\b(?:ReferenceError|TypeError|SyntaxError):\s*[^\r\n]{1,200}")),
    (
        "sql_error",
        re.compile(
            r"(?:sqlite3\.OperationalError|psycopg2\.[A-Za-z0-9_]+|SQL syntax|ORA-\d{4,5}|PG::SyntaxError)",
            re.IGNORECASE,
        ),
    ),
)

_MAX_SCAN_CHARS = 2_000_000
_MAX_EXCERPT_CHARS = 400
_MAX_PAYLOAD_STRING_CHARS = 200


def _response_body_to_text(body: Any) -> str:
    if body is None:
        return ""
    if isinstance(body, str):
        return body[:_MAX_SCAN_CHARS]
    if isinstance(body, bytes):
        return body.decode("utf-8", errors="replace")[:_MAX_SCAN_CHARS]
    if isinstance(body, (dict, list)):
        try:
            return json.dumps(body, default=str)[:_MAX_SCAN_CHARS]
        except Exception:
            return str(body)[:_MAX_SCAN_CHARS]
    return str(body)[:_MAX_SCAN_CHARS]


def _redact_secrets_in_text(text: str) -> str:
    out = redact_inline_secrets(text)
    for _, pattern in _SECRET_PATTERNS:
        out = pattern.sub("[REDACTED]", out)
    return out


def _detect_secrets(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for label, pattern in _SECRET_PATTERNS:
        if label not in seen and pattern.search(text) is not None:
            seen.add(label)
            found.append(label)
    return found


def _detect_stack_trace(text: str) -> tuple[str, str] | None:
    for label, pattern in _STACK_TRACE_PATTERNS:
        if (match := pattern.search(text)) is not None:
            snippet = _redact_secrets_in_text(
                text[max(0, match.start() - 40) : min(len(text), match.end() + 260)].strip()
            )
            return label, f"{snippet[:_MAX_EXCERPT_CHARS]}..." if len(
                snippet
            ) > _MAX_EXCERPT_CHARS else snippet
    return None


def _is_sensitive_key(key: str) -> bool:
    lower = key.lower()
    return (
        is_sensitive_key(key)
        or is_sensitive_header_name(key)
        or "access_key" in lower
        or "pwd" in lower
    )


def _redact_and_truncate_payload(value: Any, *, depth: int = 0) -> Any:
    if depth > 8:
        return "[TRUNCATED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        redacted = _redact_secrets_in_text(value)
        return (
            f"{redacted[:160]}... (len={len(value)})"
            if len(redacted) > _MAX_PAYLOAD_STRING_CHARS
            else redacted
        )
    if isinstance(value, list):
        items = [_redact_and_truncate_payload(item, depth=depth + 1) for item in value[:20]]
        if len(value) > 20:
            items.append(f"... ({len(value)} items)")
        return items
    if isinstance(value, dict):
        return {
            str(k): (
                "[REDACTED]"
                if _is_sensitive_key(str(k))
                else _redact_and_truncate_payload(v, depth=depth + 1)
            )
            for k, v in value.items()
        }
    return _redact_and_truncate_payload(str(value), depth=depth + 1)


def _make_safe_excerpt(text: str) -> str:
    redacted = _redact_secrets_in_text(text.strip())
    return f"{redacted[:_MAX_EXCERPT_CHARS]}..." if len(redacted) > _MAX_EXCERPT_CHARS else redacted


def _evaluate_fuzz_case_record(
    *,
    case: FuzzCase,
    endpoint_key: str,
    safe_payload: Any,
    record: NetworkRecord,
    validator: OpenAPIValidator | None,
    findings: list[FuzzFinding],
    security_findings: list[SecurityFinding],
) -> tuple[int, int, int, int, int]:
    """Evaluate a single fuzz *record* and append findings; returns ``(5xx, req_err, stack, secret, schema)``."""
    server_errors = request_errors = stack_trace_leaks = secret_leaks = schema_violations = 0
    scan_record = record.unredacted_record(keep_redacted_headers=True)
    response_text = _response_body_to_text(scan_record.response_body)
    safe_excerpt = _make_safe_excerpt(response_text)

    if record.failed or record.status is None:
        request_errors += 1
        err_detail = _make_safe_excerpt(record.failure_text or "transport request failed")
        msg = (
            f"Request error on {case.method} {case.path} "
            f"(mutation={case.mutation}, field={case.field_path or '$'}): {err_detail}"
        )
        findings.append(
            FuzzFinding(
                case_id=case.case_id,
                method=case.method,
                path=case.path,
                mutation=case.mutation,
                field_path=case.field_path,
                status=record.status,
                kind="request_error",
                severity=SecuritySeverity.HIGH,
                message=msg,
                redacted_payload=safe_payload,
                response_excerpt=err_detail,
            )
        )
        return server_errors, request_errors, stack_trace_leaks, secret_leaks, schema_violations

    if record.status is not None and record.status >= 500:
        server_errors += 1
        msg = (
            f"HTTP {record.status} server error on {case.method} {case.path} "
            f"(mutation={case.mutation}, field={case.field_path or '$'})."
        )
        findings.append(
            FuzzFinding(
                case_id=case.case_id,
                method=case.method,
                path=case.path,
                mutation=case.mutation,
                field_path=case.field_path,
                status=record.status,
                kind="server_error",
                severity=SecuritySeverity.HIGH,
                message=msg,
                redacted_payload=safe_payload,
                response_excerpt=safe_excerpt,
            )
        )
        security_findings.append(
            SecurityFinding(
                rule_id="openapi-fuzz-5xx",
                category="resilience",
                severity=SecuritySeverity.HIGH,
                location=endpoint_key,
                message=msg,
                redacted_evidence=safe_excerpt,
            )
        )

    if validator is not None and record.status is not None and record.status < 500:
        raw_record = record.unredacted_record()
        for violation in validator.validate_response(
            method=case.method,
            url_or_path=raw_record.url or case.path,
            status=record.status,
            response_body=raw_record.response_body,
            response_headers=raw_record.response_headers,
            allow_undocumented_status=not (200 <= record.status < 300),
            allow_default_fallback=True,
        ):
            schema_violations += 1
            msg = (
                f"OpenAPI response schema violation on {case.method} {case.path} "
                f"(status={record.status}, mutation={case.mutation}): {_redact_secrets_in_text(violation.message)}"
            )
            findings.append(
                FuzzFinding(
                    case_id=case.case_id,
                    method=case.method,
                    path=case.path,
                    mutation=case.mutation,
                    field_path=violation.path or case.field_path,
                    status=record.status,
                    kind="schema_violation",
                    severity=SecuritySeverity.HIGH,
                    message=msg,
                    redacted_payload=safe_payload,
                    response_excerpt=safe_excerpt,
                )
            )

    if (trace_hit := _detect_stack_trace(response_text)) is not None:
        trace_kind, trace_excerpt = trace_hit
        stack_trace_leaks += 1
        msg = (
            f"Unhandled stack trace ({trace_kind}) leaked on {case.method} {case.path} "
            f"(mutation={case.mutation}, field={case.field_path or '$'})."
        )
        findings.append(
            FuzzFinding(
                case_id=case.case_id,
                method=case.method,
                path=case.path,
                mutation=case.mutation,
                field_path=case.field_path,
                status=record.status,
                kind="stack_trace",
                severity=SecuritySeverity.HIGH,
                message=msg,
                redacted_payload=safe_payload,
                response_excerpt=trace_excerpt,
            )
        )
        security_findings.append(
            SecurityFinding(
                rule_id="openapi-fuzz-stack-trace",
                category="information-disclosure",
                severity=SecuritySeverity.HIGH,
                location=endpoint_key,
                message=msg,
                redacted_evidence=trace_excerpt,
            )
        )

    if response_text:
        for secret_label in _detect_secrets(response_text):
            secret_leaks += 1
            msg = f"Potential {secret_label} secret leaked in response for {case.method} {case.path} (mutation={case.mutation})."
            findings.append(
                FuzzFinding(
                    case_id=case.case_id,
                    method=case.method,
                    path=case.path,
                    mutation=case.mutation,
                    field_path=case.field_path,
                    status=record.status,
                    kind="secret_leak",
                    severity=SecuritySeverity.CRITICAL,
                    message=msg,
                    redacted_payload=safe_payload,
                    response_excerpt=safe_excerpt,
                )
            )
            security_findings.append(
                SecurityFinding(
                    rule_id="openapi-fuzz-secret-leak",
                    category="secret-leak",
                    severity=SecuritySeverity.CRITICAL,
                    location=endpoint_key,
                    message=msg,
                    redacted_evidence=f"{secret_label}: [REDACTED]",
                )
            )

    return server_errors, request_errors, stack_trace_leaks, secret_leaks, schema_violations


def _gen_run_openapi_fuzz(
    spec: dict[str, Any] | str | Path,
    *,
    seed: int,
    max_cases_per_endpoint: int,
    include_methods: Sequence[str],
    fail_on_5xx: bool,
    fail_on_secret_leak: bool,
    validate_responses: bool,
    fail_on_schema_violation: bool,
    spec_base_dir: str | Path | None,
) -> Generator[FuzzCase, NetworkRecord, FuzzReport]:
    started = time.perf_counter()
    loaded_spec = load_openapi_spec(spec)
    resolved_base_dir = resolve_spec_base_dir(spec, spec_base_dir)
    validator = (
        OpenAPIValidator(loaded_spec, spec_base_dir=resolved_base_dir)
        if validate_responses
        else None
    )
    cases = generate_fuzz_cases(
        loaded_spec,
        seed=seed,
        max_cases_per_endpoint=max_cases_per_endpoint,
        include_methods=include_methods,
        spec_base_dir=resolved_base_dir,
    )

    endpoints_tested: list[str] = []
    seen_endpoints: set[str] = set()
    findings: list[FuzzFinding] = []
    security_findings: list[SecurityFinding] = []
    server_errors = request_errors = stack_trace_leaks = secret_leaks = schema_violations = 0

    for case in cases:
        endpoint_key = f"{case.method.upper()} {case.path}"
        if endpoint_key not in seen_endpoints:
            seen_endpoints.add(endpoint_key)
            endpoints_tested.append(endpoint_key)

        safe_payload = _redact_and_truncate_payload(case.json_body)
        try:
            record = yield case
        except Exception as exc:
            request_errors += 1
            safe_err = _make_safe_excerpt(f"{type(exc).__name__}: {exc}")
            findings.append(
                FuzzFinding(
                    case_id=case.case_id,
                    method=case.method,
                    path=case.path,
                    mutation=case.mutation,
                    field_path=case.field_path,
                    status=None,
                    kind="request_error",
                    severity=SecuritySeverity.HIGH,
                    message=(
                        f"Request error ({type(exc).__name__}) on {case.method} {case.path} "
                        f"(mutation={case.mutation}, field={case.field_path or '$'}): {safe_err}"
                    ),
                    redacted_payload=safe_payload,
                    response_excerpt=safe_err,
                )
            )
            continue

        s_err, r_err, st_leak, sec_leak, sch_viol = _evaluate_fuzz_case_record(
            case=case,
            endpoint_key=endpoint_key,
            safe_payload=safe_payload,
            record=record,
            validator=validator,
            findings=findings,
            security_findings=security_findings,
        )
        server_errors += s_err
        request_errors += r_err
        stack_trace_leaks += st_leak
        secret_leaks += sec_leak
        schema_violations += sch_viol

    failed = (
        request_errors > 0
        or (fail_on_5xx and server_errors > 0)
        or stack_trace_leaks > 0
        or (fail_on_secret_leak and secret_leaks > 0)
        or (fail_on_schema_violation and schema_violations > 0)
    )
    return FuzzReport(
        seed=seed,
        total_cases=len(cases),
        endpoints_tested=endpoints_tested,
        server_errors=server_errors,
        stack_trace_leaks=stack_trace_leaks,
        secret_leaks=secret_leaks,
        schema_violations=schema_violations,
        passed=not failed,
        findings=findings,
        security_findings=security_findings,
        duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
    )


def run_openapi_fuzz(
    request_fn: Callable[[str, str, dict[str, str], Any], NetworkRecord],
    spec: dict[str, Any] | str | Path,
    *,
    seed: int = 42,
    max_cases_per_endpoint: int = 12,
    include_methods: Sequence[str] = ("GET", "POST", "PUT", "PATCH", "DELETE"),
    fail_on_5xx: bool = True,
    fail_on_secret_leak: bool = True,
    validate_responses: bool = True,
    fail_on_schema_violation: bool = True,
    spec_base_dir: str | Path | None = None,
) -> FuzzReport:
    """Execute deterministic OpenAPI fuzz cases via an injected `request_fn` callback."""
    gen = _gen_run_openapi_fuzz(
        spec,
        seed=seed,
        max_cases_per_endpoint=max_cases_per_endpoint,
        include_methods=include_methods,
        fail_on_5xx=fail_on_5xx,
        fail_on_secret_leak=fail_on_secret_leak,
        validate_responses=validate_responses,
        fail_on_schema_violation=fail_on_schema_violation,
        spec_base_dir=spec_base_dir,
    )
    try:
        case = next(gen)
    except StopIteration as stop:
        return stop.value
    while True:
        try:
            record = request_fn(case.method, case.path, dict(case.headers), case.json_body)
        except Exception as exc:
            try:
                case = gen.throw(exc)
            except StopIteration as stop:
                return stop.value
        else:
            try:
                case = gen.send(record)
            except StopIteration as stop:
                return stop.value


async def arun_openapi_fuzz(
    request_fn_or_client: Callable[[str, str, dict[str, str], Any], Any] | Any,
    spec: dict[str, Any] | str | Path,
    *,
    seed: int = 42,
    max_cases_per_endpoint: int = 12,
    include_methods: Sequence[str] = ("GET", "POST", "PUT", "PATCH", "DELETE"),
    fail_on_5xx: bool = True,
    fail_on_secret_leak: bool = True,
    validate_responses: bool = True,
    fail_on_schema_violation: bool = True,
    spec_base_dir: str | Path | None = None,
) -> FuzzReport:
    """Asynchronously execute deterministic OpenAPI fuzz cases (100% deterministic, zero-LLM)."""
    is_callable_fn = callable(request_fn_or_client)
    client_req_fn = None if is_callable_fn else getattr(request_fn_or_client, "request", None)
    if not is_callable_fn and not callable(client_req_fn):
        raise TypeError(
            "request_fn_or_client must be a callable (method, path, headers, json_body) "
            "or a client exposing .request(...)."
        )

    target_any: Any = request_fn_or_client
    has_probe_depth = hasattr(target_any, "_negative_probe_depth")
    if has_probe_depth:
        target_any._negative_probe_depth += 1

    gen = _gen_run_openapi_fuzz(
        spec,
        seed=seed,
        max_cases_per_endpoint=max_cases_per_endpoint,
        include_methods=include_methods,
        fail_on_5xx=fail_on_5xx,
        fail_on_secret_leak=fail_on_secret_leak,
        validate_responses=validate_responses,
        fail_on_schema_violation=fail_on_schema_violation,
        spec_base_dir=spec_base_dir,
    )
    try:
        try:
            case = next(gen)
        except StopIteration as stop:
            return stop.value
        while True:
            try:
                if is_callable_fn:
                    if inspect.iscoroutinefunction(request_fn_or_client):
                        raw_res = await request_fn_or_client(
                            case.method, case.path, dict(case.headers), case.json_body
                        )
                    else:
                        raw_res = await asyncio.to_thread(
                            request_fn_or_client,
                            case.method,
                            case.path,
                            dict(case.headers),
                            case.json_body,
                        )
                elif callable(client_req_fn):
                    if inspect.iscoroutinefunction(client_req_fn):
                        raw_res = await client_req_fn(
                            case.method,
                            case.path,
                            headers=dict(case.headers) or None,
                            json=case.json_body,
                        )
                    else:
                        raw_res = await asyncio.to_thread(
                            client_req_fn,
                            case.method,
                            case.path,
                            headers=dict(case.headers) or None,
                            json=case.json_body,
                        )
                else:  # pragma: no cover - validated above
                    raise TypeError("request_fn_or_client must be callable or expose .request()")
                if inspect.isawaitable(raw_res):
                    raw_res = await raw_res
                if isinstance(raw_res, NetworkRecord):
                    record = raw_res
                elif isinstance(inner_rec := getattr(raw_res, "record", None), NetworkRecord):
                    record = inner_rec
                else:
                    raise TypeError(
                        "arun_openapi_fuzz request target must return a NetworkRecord "
                        f"or response exposing .record; got {type(raw_res).__name__}"
                    )
                record.is_negative_probe = True
            except Exception as exc:
                try:
                    case = gen.throw(exc)
                except StopIteration as stop:
                    return stop.value
            else:
                try:
                    case = gen.send(record)
                except StopIteration as stop:
                    return stop.value
    finally:
        if has_probe_depth:
            target_any._negative_probe_depth = max(0, target_any._negative_probe_depth - 1)


__all__ = [
    "FuzzCase",
    "_LONG_STRING_LEN",
    "_MUTATION_PRIORITY",
    "_PATH_PARAM_RE",
    "_SQLI_CANARY",
    "_SUPPORTED_HTTP_METHODS",
    "_XSS_CANARY",
    "_attach_query_params",
    "_build_sample_value",
    "_is_num",
    "_join_server_prefix",
    "_normalize_schema",
    "_primary_type",
    "_sample_numeric_value",
    "_sample_scalar_param_value",
    "_select_endpoint_candidates",
    "_substitute_path",
    "_wrong_type_value",
    "arun_openapi_fuzz",
    "generate_fuzz_cases",
    "run_openapi_fuzz",
]
