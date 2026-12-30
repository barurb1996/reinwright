"""Shared internal pure helpers for sync and async assertion harnesses."""

from __future__ import annotations

import contextlib
import fnmatch
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urljoin

from reinwright._sans_io import maybe_await
from reinwright.exceptions import (
    AccessibilityViolationError,
    InvariantViolationError,
    NetworkContractError,
    SecurityViolationError,
    VisualRegressionError,
    ZeroTrustViolationError,
)
from reinwright.harness.evaluator import _format_exc_chain
from reinwright.redaction import (
    redact_body,
    redact_headers,
    redact_inline_secrets,
    redact_url,
    safe_urlsplit,
)
from reinwright.types import (
    InvariantConfig,
    InvariantViolation,
    NetworkRecord,
    VerificationReport,
)


def _redact_network_record(record: NetworkRecord) -> NetworkRecord:
    """Redact a NetworkRecord at ingestion while preserving its in-memory raw snapshot."""
    updates = {
        "url": redact_url(record.url),
        "request_headers": redact_headers(record.request_headers),
        "response_headers": redact_headers(record.response_headers),
        "request_body": redact_body(record.request_body),
        "response_body": redact_body(record.response_body),
        "failure_text": None
        if record.failure_text is None
        else redact_inline_secrets(record.failure_text),
        "graphql_operation": None
        if record.graphql_operation is None
        else redact_inline_secrets(record.graphql_operation),
        "trace_id": None if record.trace_id is None else redact_inline_secrets(record.trace_id),
    }
    if not any(getattr(record, k) != v for k, v in updates.items()):
        return record
    fresh_raw: dict[str, Any] = {
        "url": record.url,
        "request_headers": dict(record.request_headers),
        "response_headers": dict(record.response_headers),
        "request_body": record.request_body,
        "response_body": record.response_body,
        "failure_text": record.failure_text,
    }
    raw_existing = getattr(record, "_raw_snapshot", None)
    redacted = record.model_copy(update=updates)
    redacted._raw_snapshot = {**fresh_raw, **raw_existing} if raw_existing else fresh_raw
    return redacted


_SELECTOR_VISIBLE_JS = (
    "(selector) => { const el = document.querySelector(selector); if (!el) return false; "
    "const s = window.getComputedStyle(el); if (!s || s.display === 'none' || s.visibility === 'hidden') return false; "
    "const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0; }"
)


def _auth_matrix_probe_patterns(client: Any, cases: Sequence[Any]) -> tuple[str, ...]:
    """Return concrete URL/path probe patterns for ``expect_auth_matrix`` (never wildcard ``None``)."""
    base_url = str(getattr(client, "base_url", "") or "").strip()
    patterns: list[str] = []
    for case in cases:
        raw_path = str(getattr(case, "path", "") or "").strip()
        if not raw_path or raw_path in ("*", "**", "**/*"):
            continue
        pat = urljoin(base_url, raw_path) if base_url else raw_path
        if pat not in patterns:
            patterns.append(pat)
    return tuple(patterns)


def _record_probe_failure(
    exc: Exception,
    *,
    source: str,
    label: str,
    active_rules: Sequence[str],
    violations: list[InvariantViolation],
) -> None:
    err_text = _format_exc_chain(exc)
    for rule in active_rules:
        violations.append(
            InvariantViolation(
                rule=rule,
                message=f"Failed to inspect {label} while {rule} is active: {type(exc).__name__}: {err_text}",
                details={"source": source, "error_type": type(exc).__name__, "error": err_text},
            )
        )


def _active_url_rules(inv: InvariantConfig) -> tuple[str, ...]:
    return tuple(
        r
        for r, on in (
            ("https_only", inv.https_only),
            ("allowed_domains", inv.allowed_domains is not None),
            ("forbidden_url_patterns", bool(inv.forbidden_url_patterns)),
        )
        if on
    )


def _has_active_page_invariants(inv: InvariantConfig, *, has_a11y_reports: bool) -> bool:
    return any(
        (
            inv.https_only,
            inv.secure_cookies,
            inv.no_secret_leaks,
            inv.no_graphql_errors,
            inv.allowed_domains is not None,
            inv.forbidden_url_patterns,
            inv.no_a11y_violations and not has_a11y_reports,
        )
    )


def _format_failure_report(test_name: str, report: VerificationReport) -> str:
    safe_name = redact_inline_secrets(test_name)
    lines = [
        f"Zero-Trust verification failed for {safe_name!r} ({len(report.all_failures)} failure(s)):"
    ]
    lines.extend(f"  - {redact_inline_secrets(item)}" for item in report.all_failures)
    return "\n".join(lines)


def _matches_probe_url(record: NetworkRecord, pattern: str | None) -> bool:
    """Return True when *record* matches a URL-scoped negative probe *pattern*."""
    if pattern is None or pattern in ("", "*", "**", "**/*"):
        return True
    raw_url = record.unredacted_record().url
    has_glob = "*" in pattern or "?" in pattern or ("[" in pattern and "]" in pattern)
    norm_pat = pattern.split("?", 1)[0]
    for candidate in (record.url, raw_url):
        if not candidate:
            continue
        url_no_query = candidate.split("?", 1)[0]
        path = safe_urlsplit(candidate).path
        if has_glob:
            if (
                fnmatch.fnmatchcase(candidate, pattern)
                or fnmatch.fnmatchcase(url_no_query, pattern)
                or fnmatch.fnmatchcase(path, pattern)
            ):
                return True
        elif (
            candidate == pattern
            or url_no_query == norm_pat
            or path == norm_pat
            or path.rstrip("/") == norm_pat.rstrip("/")
        ):
            return True
    return False


def _strip_unfired_network_results(report: VerificationReport) -> VerificationReport:
    """Exclude unfired deferred expect_network (call_count == 0, min_calls > 0) on mid-test fail-fast."""
    kept = [
        r
        for r in report.network_results
        if r.passed
        or not (
            isinstance(r.actual, Mapping)
            and r.actual.get("call_count") == 0
            and isinstance(r.expected, Mapping)
            and int(r.expected.get("min_calls", 0) or 0) > 0
        )
    ]
    return (
        report
        if len(kept) == len(report.network_results)
        else report.model_copy(update={"network_results": kept})
    )


async def _aexpect_webhook_target(
    calls_or_server: Any,
    path_pattern: str,
    record_assertion: Any,
    *,
    method: str | None = "POST",
    schema: Any | None = None,
    predicate: Any = None,
    min_calls: int = 1,
    max_calls: int | None = None,
    name: str | None = None,
    timeout_s: float = 0.0,
    poll_interval_ms: int = 50,
) -> Any:
    import asyncio

    aexp = getattr(calls_or_server, "aexpect_webhook", None)
    if callable(aexp):
        result = await aexp(
            path_pattern,
            method=method,
            schema=schema,
            predicate=predicate,
            min_calls=min_calls,
            max_calls=max_calls,
            name=name,
            timeout_s=timeout_s,
            poll_interval_ms=poll_interval_ms,
        )
    else:
        from reinwright.harness.oracles import expect_webhook as _expect_webhook

        result = await asyncio.to_thread(
            _expect_webhook,
            calls_or_server,
            path_pattern,
            method=method,
            schema=schema,
            predicate=predicate,
            min_calls=min_calls,
            max_calls=max_calls,
            name=name,
        )
    if getattr(calls_or_server, "_on_assertion", None) != record_assertion:
        record_assertion(result)
    return result


async def _poll_async(
    check_fn: Any, *, timeout_s: float = 0.0, interval_s: float = 0.05
) -> tuple[bool, Any]:
    import asyncio
    import time

    deadline = time.monotonic() + max(0.0, float(timeout_s))
    sleep_step = max(0.005, float(interval_s))
    while True:
        ok, actual = await maybe_await(check_fn())
        if ok or (remaining := deadline - time.monotonic()) <= 0.0:
            return bool(ok), actual
        await asyncio.sleep(min(sleep_step, remaining))


async def _aexpect_kv_check(
    *,
    kind: str,
    key: str,
    reader: Any,
    value: str | None,
    exists: bool,
    timeout_s: float,
) -> tuple[bool, str, Any, Any]:
    from reinwright.harness.subsystems.oracles import _eval_kv_verdict

    async def _check() -> tuple[bool, tuple[bool, Any]]:
        found, actual_val = await reader()
        ok = (not found) if not exists else (found and (value is None or actual_val == value))
        return ok, (found, actual_val)

    _, (found, actual_val) = await _poll_async(_check, timeout_s=timeout_s)
    return _eval_kv_verdict(
        kind=kind,
        key=key,
        present=found,
        raw_actual=str(actual_val) if actual_val is not None else None,
        value=value,
        exists=exists,
    )


async def _wait_until_async(
    predicate: Any, *, timeout_s: float, interval_s: float, description: str
) -> Any:
    import asyncio
    import time

    deadline = time.monotonic() + max(0.0, float(timeout_s))
    sleep_step = max(0.005, float(interval_s))
    last_exc: Exception | None = None
    while True:
        try:
            if result := await maybe_await(predicate()):
                return result
            last_exc = None
        except Exception as exc:
            last_exc = exc
        if (remaining := deadline - time.monotonic()) <= 0.0:
            detail = (
                f" (last error: {type(last_exc).__name__}: {_format_exc_chain(last_exc)})"
                if last_exc is not None
                else ""
            )
            raise TimeoutError(
                f"Timed out after {timeout_s:.2f}s waiting for {description}{detail}."
            )
        await asyncio.sleep(min(sleep_step, remaining))


def _raise_for_failed_report(test_name: str, report: VerificationReport) -> VerificationReport:
    """Raise the appropriate typed Zero-Trust exception when *report* failed."""
    if report.passed:
        return report
    message = _format_failure_report(test_name, report)
    inv_viols = report.invariant_violations
    f_net = [r for r in report.network_results if not r.passed]
    f_asrt = [r for r in report.assertion_results if not r.passed]
    f_vis = [v for v in report.visual_diffs if not v.passed]
    f_a11y = [r for r in report.a11y_reports if not r.passed]
    f_sec = [r for r in report.security_reports if not r.passed]
    f_auth = [r for r in report.auth_matrix_reports if not r.passed]
    f_idem = [r for r in report.idempotency_reports if not r.passed]
    active = [
        name
        for name, on in (
            ("invariants", bool(inv_viols)),
            ("network", bool(f_net)),
            ("assertions", bool(f_asrt)),
            ("visual", bool(f_vis)),
            ("a11y", bool(f_a11y)),
            ("security", bool(f_sec or f_auth)),
            ("idempotency", bool(f_idem)),
        )
        if on
    ]
    if active == ["invariants"]:
        raise InvariantViolationError(message, violations=list(inv_viols), report=report)
    if active == ["network"]:
        raise NetworkContractError(message, failed_results=f_net, report=report)
    if active == ["visual"]:
        raise VisualRegressionError(message, diffs=f_vis, report=report)
    if active == ["a11y"] or (
        set(active) == {"invariants", "a11y"}
        and all(v.rule == "no_a11y_violations" for v in inv_viols)
    ):
        raise AccessibilityViolationError(
            message, violations=[v for r in f_a11y for v in r.violations], report=report
        )
    sec_rules = {"no_secret_leaks", "require_security_headers", "https_only", "secure_cookies"}
    all_sec_asrt = bool(f_asrt) and all(a.category == "security" for a in f_asrt)
    if (
        set(active) <= {"security", "invariants", "assertions"}
        and (f_sec or f_auth or all_sec_asrt)
        and (not inv_viols or all(v.rule in sec_rules for v in inv_viols))
        and (not f_asrt or all_sec_asrt)
    ):
        sec_findings: list[Any] = []
        seen: set[tuple[str, str, str, str]] = set()
        for finding in (
            *(f for r in f_sec for f in r.findings),
            *(f for r in f_auth for f in r.security_findings),
        ):
            key = (finding.rule_id, finding.location, finding.message, finding.redacted_evidence)
            if key not in seen:
                seen.add(key)
                sec_findings.append(finding)
        raise SecurityViolationError(message, findings=sec_findings, report=report)
    raise ZeroTrustViolationError(message, report=report)


async def _read_page_url(page: Any) -> str:
    from reinwright.core._driver_common import _ensure_page_open

    _ensure_page_open(page)
    if callable(fn := getattr(page, "current_url", None)):
        return str(await maybe_await(fn()) or "")
    raw = getattr(page, "url", "")
    return str((await maybe_await(raw()) if callable(raw) else raw) or "")


async def _read_page_title(page: Any) -> str:
    from reinwright.core._driver_common import _ensure_page_open

    _ensure_page_open(page)
    raw = getattr(page, "title", "")
    return str((await maybe_await(raw()) if callable(raw) else raw) or "")


async def _read_page_text(page: Any) -> str:
    from reinwright.core._driver_common import _ensure_page_open
    from reinwright.core._driver_security import _PAGE_TEXT_JS

    _ensure_page_open(page)
    last_exc: Exception | None = None
    for attr, args in (
        ("evaluate", (_PAGE_TEXT_JS,)),
        ("page_text", ()),
        ("inner_text", ("body",)),
        ("content", ()),
    ):
        if callable(fn := getattr(page, attr, None)):
            try:
                res = await maybe_await(fn(*args))
                if isinstance(res, str):
                    return res
            except Exception as exc:
                _ensure_page_open(page)
                if type(exc).__name__ == "TargetClosedError" or "closed" in str(exc).lower():
                    raise
                last_exc = exc
    if last_exc is not None:
        raise last_exc
    return ""


async def _check_selector_visible(page: Any, selector: str) -> bool:
    if callable(locator_fn := getattr(page, "locator", None)):
        with contextlib.suppress(Exception):
            loc = locator_fn(selector)
            if callable(vis_fn := getattr(getattr(loc, "first", loc), "is_visible", None)):
                return bool(await maybe_await(vis_fn()))
    if callable(vis_fn := getattr(page, "is_visible", None)):
        with contextlib.suppress(Exception):
            return bool(await maybe_await(vis_fn(selector)))
    if callable(eval_fn := getattr(page, "evaluate", None)):
        with contextlib.suppress(Exception):
            return bool(await maybe_await(eval_fn(_SELECTOR_VISIBLE_JS, selector)))
    return False


async def _read_cookies(page: Any) -> list[dict[str, Any]]:
    from reinwright.core._driver_common import _ensure_page_open

    _ensure_page_open(page)
    ctx = getattr(page, "context", None)
    fn = (getattr(ctx, "cookies", None) if ctx is not None else None) or getattr(
        page, "cookies", None
    )
    return [dict(c) for c in ((await maybe_await(fn())) or ())] if callable(fn) else []


async def _read_storage(page: Any, js: str, attr: str) -> dict[str, str]:
    from reinwright.core._driver_common import _ensure_page_open, _normalize_storage_dict

    _ensure_page_open(page)
    if callable(eval_fn := getattr(page, "evaluate", None)) and isinstance(
        raw := await maybe_await(eval_fn(js)), Mapping
    ):
        return _normalize_storage_dict(raw)
    obj = getattr(page, attr, None)
    raw = await maybe_await(obj()) if callable(obj) else obj
    return _normalize_storage_dict(raw)


async def _read_local_storage(page: Any) -> dict[str, str]:
    from reinwright.core._driver_security import _LOCAL_STORAGE_JS

    return await _read_storage(page, _LOCAL_STORAGE_JS, "local_storage")


async def _read_session_storage(page: Any) -> dict[str, str]:
    from reinwright.core._driver_security import _SESSION_STORAGE_JS

    return await _read_storage(page, _SESSION_STORAGE_JS, "session_storage")


async def _read_kv_storage(page: Any, js: str, attr: str, key: str) -> tuple[bool, str | None]:
    storage = await _read_storage(page, js, attr)
    return (key in storage), storage.get(key)
