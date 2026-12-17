"""Deterministic Zero-Trust evaluator for Reinwright.

Evaluates runtime browser invariants, declarative network contracts (including
Pydantic v2 request/response schema validation and latency budgets), LLM token/cost
budgets, Web Vitals, accessibility, security hygiene, contracts, visual diffs,
load SLAs, and explicit human assertions without ever trusting AI self-reported
completion.
"""

from __future__ import annotations

import fnmatch
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from pydantic import TypeAdapter, ValidationError

from reinwright.audits.security import (
    _redact_inline_secrets,
    audit_cookies,
    run_security_audit,
)
from reinwright.types import (
    A11yImpact,
    A11yReport,
    AppLogRecord,
    AssertionResult,
    ContractViolation,
    InvariantConfig,
    InvariantViolation,
    LoadTestResult,
    MobileA11yReport,
    MobilePlatform,
    NetworkExpectation,
    NetworkRecord,
    SecurityFinding,
    SecurityReport,
    StepRecord,
    TokenUsage,
    VerificationReport,
    VisualDiffResult,
    WebVitalsReport,
)

_REGEX_ONLY_TOKENS = (".*", ".+", "\\", "^", "$", "(", ")", "{", "}", "|", "+")

_ANDROID_CRASH_MARKERS: tuple[str, ...] = (
    "FATAL EXCEPTION",
    "SIGSEGV",
    "SIGABRT",
    "Abort message:",
    "has died",
    "Native crash",
)
_ANDROID_ANR_MARKERS: tuple[str, ...] = (
    "ANR in",
    "Application Not Responding",
    "Input dispatching timed out",
)
_IOS_CRASH_MARKERS: tuple[str, ...] = (
    "EXC_BAD_ACCESS",
    "EXC_CRASH",
    "Terminating app due to uncaught exception",
    "Fatal error:",
    "SIGABRT",
    "SIGSEGV",
)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\s*([=:])\s*([^\s,;\"']{4,})"
)
_BEARER_SECRET_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{12,}\b", re.IGNORECASE)
_SK_SECRET_RE = re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}\b")


def _redact_mobile_log_text(text: str) -> str:
    """Redact inline tokens, API keys, Bearer headers, and key=value secrets in app logs."""
    if not text:
        return text
    redacted = _redact_inline_secrets(text)
    redacted = _BEARER_SECRET_RE.sub("[REDACTED]", redacted)
    redacted = _SK_SECRET_RE.sub("[REDACTED]", redacted)
    redacted = _KV_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", redacted)
    return redacted


_A11Y_IMPACT_ORDER: dict[A11yImpact, int] = {
    A11yImpact.MINOR: 0,
    A11yImpact.MODERATE: 1,
    A11yImpact.SERIOUS: 2,
    A11yImpact.CRITICAL: 3,
}


@dataclass(slots=True)
class RegisteredNetworkRule:
    """Internal pairing of a serializable NetworkExpectation and runtime validators."""

    expectation: NetworkExpectation
    request_schema: Any | None = None
    response_schema: Any | None = None
    request_validator: Callable[[Any], bool] | None = None
    response_validator: Callable[[Any], bool] | None = None
    predicate: Callable[[NetworkRecord], bool] | None = None
    allowed_statuses: tuple[int, ...] | None = None


def matches_pattern(text: str, pattern: str) -> bool:
    """Match *text* against a substring, glob, or regular expression *pattern*."""
    if not pattern:
        return True
    if pattern in text:
        return True

    has_glob = "*" in pattern or "?" in pattern
    has_regex_only = any(tok in pattern for tok in _REGEX_ONLY_TOKENS)
    if (
        has_glob
        and not has_regex_only
        and (fnmatch.fnmatchcase(text, pattern) or fnmatch.fnmatchcase(text, f"*{pattern}*"))
    ):
        return True

    try:
        if re.search(pattern, text) is not None:
            return True
    except re.error:
        return fnmatch.fnmatchcase(text, pattern)

    return False


def _normalize_domain(domain: str) -> str:
    cleaned = domain.strip().lower()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        cleaned = (parsed.hostname or "").lower()
    else:
        cleaned = cleaned.split("/", 1)[0].split(":", 1)[0]
    return cleaned.lstrip(".")


def _is_domain_allowed(url: str, allowed_domains: Sequence[str]) -> bool:
    parsed = urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        return True
    host = hostname.lower()
    normalized = [d for d in (_normalize_domain(item) for item in allowed_domains) if d]
    return any(host == dom or host.endswith(f".{dom}") for dom in normalized)


def _validate_schema(schema: Any, payload: Any) -> str | None:
    """Validate *payload* against a Pydantic model or TypeAdapter-compatible schema.

    Returns ``None`` on success or a concise human-readable error message on failure.
    """
    data = payload
    if isinstance(payload, str) and schema is not str:
        try:
            data = json.loads(payload)
        except json.JSONDecodeError as exc:
            return f"invalid JSON payload: {exc.msg}"

    try:
        TypeAdapter(schema).validate_python(data)
    except ValidationError as exc:
        parts: list[str] = []
        for err in exc.errors():
            loc = ".".join(str(segment) for segment in err.get("loc", ())) or "<root>"
            parts.append(f"{loc}: {err.get('msg', 'validation failed')}")
        return "; ".join(parts)
    return None


def _is_ignored(text: str, ignore_patterns: Sequence[str]) -> bool:
    return any(matches_pattern(text, pat) for pat in ignore_patterns)


def _merge_patterns(*groups: Sequence[str]) -> list[str]:
    """Merge string pattern sequences deduplicating while preserving order."""
    merged: list[str] = []
    seen: set[str] = set()
    for group in groups:
        for pat in group:
            if pat not in seen:
                seen.add(pat)
                merged.append(pat)
    return merged


def _is_expected_error_status(
    rec: NetworkRecord,
    network_rules: Sequence[RegisteredNetworkRule],
) -> bool:
    """Return True if *rec* has a 4xx/5xx status explicitly expected by an ``expect_network`` rule."""
    if rec.status is None or not (400 <= rec.status <= 599):
        return False
    for rule in network_rules:
        exp = rule.expectation
        if exp.method is not None and rec.method.upper() != exp.method.upper():
            continue
        if not matches_pattern(rec.url, exp.url_pattern):
            continue
        if exp.status is not None and rec.status == exp.status:
            return True
        if exp.status_range is not None:
            low, high = exp.status_range
            if low <= rec.status <= high:
                return True
        if rule.allowed_statuses is not None and rec.status in rule.allowed_statuses:
            return True
    return False


_ABORTED_FAILURE_MARKERS = (
    "err_aborted",
    "ns_binding_aborted",
    "cancelled",
)


def _is_ignored_failed_request(rec: NetworkRecord, invariants: InvariantConfig) -> bool:
    failure_text = rec.failure_text or ""
    failure_lower = failure_text.lower()
    if (
        invariants.ignore_aborted_requests
        and rec.source != "mock"
        and any(marker in failure_lower for marker in _ABORTED_FAILURE_MARKERS)
    ):
        return True
    return bool(
        invariants.ignore_failure_patterns
        and _is_ignored(failure_text, invariants.ignore_failure_patterns)
    )


def _is_graphql_record(rec: NetworkRecord) -> bool:
    if rec.graphql_operation is not None:
        return True
    if "graphql" in rec.url.lower():
        return True
    return isinstance(rec.request_body, dict) and "query" in rec.request_body


def _resolve_token_totals(
    token_usage: TokenUsage | None,
    steps: Sequence[StepRecord],
) -> tuple[float, int]:
    if token_usage is not None:
        return float(token_usage.cost_usd), int(token_usage.total_tokens)
    step_usages = [step.token_usage for step in steps if step.token_usage is not None]
    return (
        sum(float(u.cost_usd) for u in step_usages),
        sum(int(u.total_tokens) for u in step_usages),
    )


def _maybe_redact(text: str, *, redact: bool) -> str:
    return _redact_inline_secrets(text) if redact else text


def _maybe_redact_value(value: Any, *, redact: bool) -> Any:
    if not redact:
        return value
    if isinstance(value, str):
        return _redact_inline_secrets(value)
    if isinstance(value, list):
        return [_maybe_redact_value(item, redact=True) for item in value]
    if isinstance(value, tuple):
        return [_maybe_redact_value(item, redact=True) for item in value]
    if isinstance(value, Mapping):
        return {k: _maybe_redact_value(v, redact=True) for k, v in value.items()}
    return value


def _dedupe_findings(findings: Sequence[SecurityFinding]) -> list[SecurityFinding]:
    seen: set[tuple[str, str, str]] = set()
    unique: list[SecurityFinding] = []
    for item in findings:
        key = (item.rule_id, item.location, item.redacted_evidence)
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def _match_app_log_marker(record: AppLogRecord, markers: Sequence[str]) -> str | None:
    haystack = f"{record.tag} {record.message}".lower()
    for marker in markers:
        if marker.lower() in haystack:
            return marker
    return None


def _format_app_log_excerpt(record: AppLogRecord, *, redact: bool, max_len: int = 180) -> str:
    msg = (_redact_mobile_log_text(record.message) if redact else record.message).strip()
    if len(msg) > max_len:
        msg = msg[: max_len - 3] + "..."
    tag = (_redact_mobile_log_text(record.tag) if redact else record.tag).strip()
    prefix = f"[{record.platform.value}" + (f"/{tag}" if tag else "") + "]"
    return f"{prefix} {msg}" if msg else prefix


class ZeroTrustEvaluator:
    """Pure, deterministic evaluator producing a :class:`VerificationReport`."""

    def evaluate(
        self,
        *,
        invariants: InvariantConfig,
        network_records: Sequence[NetworkRecord],
        network_rules: Sequence[RegisteredNetworkRule],
        console_errors: Sequence[str],
        page_errors: Sequence[str],
        steps: Sequence[StepRecord],
        assertions: Sequence[AssertionResult],
        ignore_http_urls: Sequence[str] = (),
        ignore_console_patterns: Sequence[str] = (),
        token_usage: TokenUsage | None = None,
        web_vitals: Sequence[WebVitalsReport] = (),
        a11y_reports: Sequence[A11yReport] = (),
        mobile_a11y_reports: Sequence[MobileA11yReport] = (),
        security_reports: Sequence[SecurityReport] = (),
        contract_violations: Sequence[ContractViolation] = (),
        visual_diffs: Sequence[VisualDiffResult] = (),
        sla_results: Sequence[LoadTestResult] = (),
        cookies: Sequence[Mapping[str, Any]] = (),
        current_url: str = "",
        local_storage: Mapping[str, str] | None = None,
        app_logs: Sequence[AppLogRecord] = (),
    ) -> VerificationReport:
        """Evaluate all invariants, network contracts, pillars, and human assertions."""
        invariant_violations = self._evaluate_invariants(
            invariants=invariants,
            network_records=network_records,
            network_rules=network_rules,
            console_errors=console_errors,
            page_errors=page_errors,
            steps=steps,
            ignore_http_urls=ignore_http_urls,
            ignore_console_patterns=ignore_console_patterns,
            token_usage=token_usage,
            web_vitals=web_vitals,
            a11y_reports=a11y_reports,
            mobile_a11y_reports=mobile_a11y_reports,
            security_reports=security_reports,
            cookies=cookies,
            current_url=current_url,
            local_storage=local_storage,
            app_logs=app_logs,
        )
        network_results = [
            self._evaluate_network_rule(rule, network_records) for rule in network_rules
        ]
        assertion_results = list(assertions)
        contracts_list = list(contract_violations)
        visuals_list = list(visual_diffs)
        sla_list = list(sla_results)
        a11y_list = list(a11y_reports)
        mobile_a11y_list = list(mobile_a11y_reports)
        security_list = list(security_reports)

        passed = (
            len(invariant_violations) == 0
            and all(result.passed for result in network_results)
            and all(result.passed for result in assertion_results)
            and len(contracts_list) == 0
            and all(diff.passed for diff in visuals_list)
            and all(res.sla_passed for res in sla_list)
            and all(rep.passed for rep in a11y_list)
            and all(rep.passed for rep in mobile_a11y_list)
            and all(rep.passed for rep in security_list)
        )
        return VerificationReport(
            passed=passed,
            invariant_violations=invariant_violations,
            network_results=network_results,
            assertion_results=assertion_results,
            contract_violations=contracts_list,
            visual_diffs=visuals_list,
            sla_results=sla_list,
            a11y_reports=a11y_list,
            mobile_a11y_reports=mobile_a11y_list,
            security_reports=security_list,
        )

    def _evaluate_invariants(
        self,
        *,
        invariants: InvariantConfig,
        network_records: Sequence[NetworkRecord],
        network_rules: Sequence[RegisteredNetworkRule] = (),
        console_errors: Sequence[str],
        page_errors: Sequence[str],
        steps: Sequence[StepRecord],
        ignore_http_urls: Sequence[str],
        ignore_console_patterns: Sequence[str],
        token_usage: TokenUsage | None = None,
        web_vitals: Sequence[WebVitalsReport] = (),
        a11y_reports: Sequence[A11yReport] = (),
        mobile_a11y_reports: Sequence[MobileA11yReport] = (),
        security_reports: Sequence[SecurityReport] = (),
        cookies: Sequence[Mapping[str, Any]] = (),
        current_url: str = "",
        local_storage: Mapping[str, str] | None = None,
        app_logs: Sequence[AppLogRecord] = (),
    ) -> list[InvariantViolation]:
        violations: list[InvariantViolation] = []
        redact_secrets = bool(invariants.no_secret_leaks)
        effective_ignore_console = _merge_patterns(
            invariants.ignore_console_patterns,
            ignore_console_patterns,
        )
        effective_ignore_http = _merge_patterns(
            invariants.ignore_http_urls,
            ignore_http_urls,
        )

        # 1. Console errors
        active_console_errors = [
            msg for msg in console_errors if not _is_ignored(msg, effective_ignore_console)
        ]
        if invariants.no_console_errors and active_console_errors:
            display_console_errors = [
                _maybe_redact(msg, redact=redact_secrets) for msg in active_console_errors
            ]
            preview = "; ".join(display_console_errors[:3])
            suffix = (
                f" (+{len(display_console_errors) - 3} more)"
                if len(display_console_errors) > 3
                else ""
            )
            violations.append(
                InvariantViolation(
                    rule="no_console_errors",
                    message=(
                        f"Detected {len(display_console_errors)} browser console error(s): "
                        f"{preview}{suffix}"
                    ),
                    details={
                        "count": len(display_console_errors),
                        "errors": display_console_errors,
                    },
                )
            )

        # 2. Uncaught JS page errors
        if invariants.no_page_errors and page_errors:
            display_page_errors = [_maybe_redact(msg, redact=redact_secrets) for msg in page_errors]
            preview = "; ".join(display_page_errors[:3])
            suffix = (
                f" (+{len(display_page_errors) - 3} more)" if len(display_page_errors) > 3 else ""
            )
            violations.append(
                InvariantViolation(
                    rule="no_page_errors",
                    message=(
                        f"Detected {len(display_page_errors)} uncaught page error(s): "
                        f"{preview}{suffix}"
                    ),
                    details={"count": len(display_page_errors), "errors": display_page_errors},
                )
            )

        # Filter HTTP records against ignore_http_urls for status/failure invariants
        checked_network = [
            rec for rec in network_records if not _is_ignored(rec.url, effective_ignore_http)
        ]

        # 3. HTTP 5xx responses
        if invariants.no_5xx:
            server_errors = [
                rec
                for rec in checked_network
                if rec.status is not None
                and 500 <= rec.status <= 599
                and not rec.is_negative_probe
                and not _is_expected_error_status(rec, network_rules)
            ]
            if server_errors:
                summary = ", ".join(
                    f"{rec.method} {_maybe_redact(rec.url, redact=redact_secrets)} -> {rec.status}"
                    for rec in server_errors[:3]
                )
                violations.append(
                    InvariantViolation(
                        rule="no_5xx",
                        message=f"Detected {len(server_errors)} HTTP 5xx response(s): {summary}",
                        details={
                            "count": len(server_errors),
                            "requests": [
                                {
                                    "method": r.method,
                                    "url": _maybe_redact(r.url, redact=redact_secrets),
                                    "status": r.status,
                                }
                                for r in server_errors
                            ],
                        },
                    )
                )

        # 4. HTTP 4xx responses
        if invariants.no_4xx:
            client_errors = [
                rec
                for rec in checked_network
                if rec.status is not None
                and 400 <= rec.status <= 499
                and not rec.is_negative_probe
                and not _is_expected_error_status(rec, network_rules)
            ]
            if client_errors:
                summary = ", ".join(
                    f"{rec.method} {_maybe_redact(rec.url, redact=redact_secrets)} -> {rec.status}"
                    for rec in client_errors[:3]
                )
                violations.append(
                    InvariantViolation(
                        rule="no_4xx",
                        message=f"Detected {len(client_errors)} HTTP 4xx response(s): {summary}",
                        details={
                            "count": len(client_errors),
                            "requests": [
                                {
                                    "method": r.method,
                                    "url": _maybe_redact(r.url, redact=redact_secrets),
                                    "status": r.status,
                                }
                                for r in client_errors
                            ],
                        },
                    )
                )

        # 5. Failed network requests (transport/DNS/aborted)
        if invariants.max_failed_requests is not None:
            failed_requests = [
                rec
                for rec in checked_network
                if rec.failed
                and not rec.is_negative_probe
                and not _is_ignored_failed_request(rec, invariants)
            ]
            if len(failed_requests) > invariants.max_failed_requests:
                summary = ", ".join(
                    f"{rec.method} {_maybe_redact(rec.url, redact=redact_secrets)} "
                    f"({_maybe_redact(rec.failure_text, redact=redact_secrets) if rec.failure_text else 'failed'})"
                    for rec in failed_requests[:3]
                )
                violations.append(
                    InvariantViolation(
                        rule="max_failed_requests",
                        message=(
                            f"Detected {len(failed_requests)} failed network request(s) "
                            f"(max allowed: {invariants.max_failed_requests}): {summary}"
                        ),
                        details={
                            "count": len(failed_requests),
                            "max_allowed": invariants.max_failed_requests,
                            "requests": [
                                {
                                    "method": r.method,
                                    "url": _maybe_redact(r.url, redact=redact_secrets),
                                    "failure_text": (
                                        _maybe_redact(r.failure_text, redact=redact_secrets)
                                        if r.failure_text is not None
                                        else None
                                    ),
                                }
                                for r in failed_requests
                            ],
                        },
                    )
                )

        # 6. Allowed domains across current URL, visited step URLs, and network records
        if invariants.allowed_domains is not None:
            domain_candidates: list[str] = []
            if current_url:
                domain_candidates.append(current_url)
            for step in steps:
                for url in (step.url_before, step.url_after):
                    if url:
                        domain_candidates.append(url)
            for rec in checked_network:
                if rec.url:
                    domain_candidates.append(rec.url)

            disallowed_urls: list[str] = []
            for url in domain_candidates:
                if (
                    not _is_domain_allowed(url, invariants.allowed_domains)
                    and url not in disallowed_urls
                ):
                    disallowed_urls.append(url)
            if disallowed_urls:
                display_disallowed = [
                    _maybe_redact(u, redact=redact_secrets) for u in disallowed_urls
                ]
                violations.append(
                    InvariantViolation(
                        rule="allowed_domains",
                        message=(
                            f"Visited URL(s) outside allowed domains "
                            f"{list(invariants.allowed_domains)}: "
                            f"{', '.join(display_disallowed[:3])}"
                        ),
                        details={
                            "allowed_domains": list(invariants.allowed_domains),
                            "disallowed_urls": display_disallowed,
                        },
                    )
                )

        # 7. Forbidden URL patterns across visited URLs and network requests
        if invariants.forbidden_url_patterns:
            candidate_urls: list[str] = []
            for step in steps:
                for url in (step.url_before, step.url_after):
                    if url:
                        candidate_urls.append(url)
            for rec in network_records:
                if rec.url:
                    candidate_urls.append(rec.url)

            forbidden_hits: list[dict[str, str]] = []
            seen_hits: set[tuple[str, str]] = set()
            for url in candidate_urls:
                for pattern in invariants.forbidden_url_patterns:
                    if matches_pattern(url, pattern) and (url, pattern) not in seen_hits:
                        seen_hits.add((url, pattern))
                        forbidden_hits.append(
                            {
                                "url": _maybe_redact(url, redact=redact_secrets),
                                "pattern": pattern,
                            }
                        )

            if forbidden_hits:
                summary = ", ".join(
                    f"{hit['url']} (matched {hit['pattern']!r})" for hit in forbidden_hits[:3]
                )
                violations.append(
                    InvariantViolation(
                        rule="forbidden_url_patterns",
                        message=f"Detected {len(forbidden_hits)} forbidden URL match(es): {summary}",
                        details={"matches": forbidden_hits},
                    )
                )

        # 8. Maximum per-step duration
        if invariants.max_step_duration_ms is not None:
            slow_steps: list[tuple[StepRecord, float]] = []
            for step in steps:
                effective_duration = max(step.duration_ms, step.outcome.duration_ms)
                if effective_duration > invariants.max_step_duration_ms:
                    slow_steps.append((step, effective_duration))
            if slow_steps:
                summary = ", ".join(
                    f"step #{s.step_index} ({dur:.1f}ms)" for s, dur in slow_steps[:3]
                )
                violations.append(
                    InvariantViolation(
                        rule="max_step_duration_ms",
                        message=(
                            f"{len(slow_steps)} step(s) exceeded max_step_duration_ms="
                            f"{invariants.max_step_duration_ms:.1f}ms: {summary}"
                        ),
                        details={
                            "max_step_duration_ms": invariants.max_step_duration_ms,
                            "slow_steps": [
                                {"step_index": s.step_index, "duration_ms": dur}
                                for s, dur in slow_steps
                            ],
                        },
                    )
                )

        # 9. LLM cost & token budgets
        if invariants.max_llm_cost_usd is not None or invariants.max_llm_tokens is not None:
            total_cost_usd, total_tokens = _resolve_token_totals(token_usage, steps)
            if (
                invariants.max_llm_cost_usd is not None
                and total_cost_usd > invariants.max_llm_cost_usd
            ):
                violations.append(
                    InvariantViolation(
                        rule="max_llm_cost_usd",
                        message=(
                            f"LLM cost ${total_cost_usd:.6f} exceeded "
                            f"max_llm_cost_usd=${invariants.max_llm_cost_usd:.6f}"
                        ),
                        details={
                            "cost_usd": total_cost_usd,
                            "max_llm_cost_usd": invariants.max_llm_cost_usd,
                        },
                    )
                )
            if invariants.max_llm_tokens is not None and total_tokens > invariants.max_llm_tokens:
                violations.append(
                    InvariantViolation(
                        rule="max_llm_tokens",
                        message=(
                            f"LLM token usage {total_tokens} exceeded "
                            f"max_llm_tokens={invariants.max_llm_tokens}"
                        ),
                        details={
                            "total_tokens": total_tokens,
                            "max_llm_tokens": invariants.max_llm_tokens,
                        },
                    )
                )

        # 10. GraphQL errors
        if invariants.no_graphql_errors:
            gql_errors: list[dict[str, Any]] = []
            for rec in checked_network:
                if not _is_graphql_record(rec):
                    continue
                if isinstance(rec.response_body, dict) and rec.response_body.get("errors"):
                    gql_errors.append(
                        {
                            "url": _maybe_redact(rec.url, redact=redact_secrets),
                            "operation": (
                                _maybe_redact(rec.graphql_operation, redact=redact_secrets)
                                if rec.graphql_operation is not None
                                else None
                            ),
                            "errors": _maybe_redact_value(
                                rec.response_body.get("errors"),
                                redact=redact_secrets,
                            ),
                        }
                    )
            if gql_errors:
                summary = ", ".join(
                    f"{item.get('operation') or 'graphql'} ({item['url']})"
                    for item in gql_errors[:3]
                )
                violations.append(
                    InvariantViolation(
                        rule="no_graphql_errors",
                        message=f"Detected {len(gql_errors)} GraphQL response error(s): {summary}",
                        details={"count": len(gql_errors), "graphql_errors": gql_errors},
                    )
                )

        # 11. Web Vitals budgets
        if web_vitals:
            self._check_web_vitals_invariants(invariants, web_vitals, violations)

        # 12. Accessibility invariant (web & mobile)
        if invariants.no_a11y_violations and (a11y_reports or mobile_a11y_reports):
            min_rank = _A11Y_IMPACT_ORDER[invariants.a11y_min_impact]
            matched_web = [
                v
                for rep in a11y_reports
                for v in rep.violations
                if _A11Y_IMPACT_ORDER[v.impact] >= min_rank
            ]
            matched_mobile = [
                v
                for rep in mobile_a11y_reports
                for v in rep.violations
                if _A11Y_IMPACT_ORDER[v.impact] >= min_rank
            ]
            matched_a11y: list[Any] = [*matched_web, *matched_mobile]
            failed_empty = [
                rep for rep in a11y_reports if not rep.passed and not rep.violations
            ] + [
                rep for rep in mobile_a11y_reports if not rep.passed and not rep.violations
            ]
            if matched_a11y or failed_empty:
                preview = ", ".join(f"{v.rule_id} ({v.impact.value})" for v in matched_a11y[:3])
                violations.append(
                    InvariantViolation(
                        rule="no_a11y_violations",
                        message=(
                            f"Detected {len(matched_a11y)} accessibility violation(s) "
                            f"(min_impact={invariants.a11y_min_impact.value})"
                            + (f": {preview}" if preview else "")
                        ),
                        details={
                            "count": len(matched_a11y),
                            "min_impact": invariants.a11y_min_impact.value,
                            "rules": [v.rule_id for v in matched_a11y],
                        },
                    )
                )

        # 13. Security invariants
        if any(
            (
                invariants.require_security_headers,
                invariants.no_secret_leaks,
                invariants.https_only,
                invariants.secure_cookies,
            )
        ):
            self._check_security_invariants(
                invariants=invariants,
                checked_network=checked_network,
                console_errors=active_console_errors,
                page_errors=page_errors,
                steps=steps,
                security_reports=security_reports,
                cookies=cookies,
                current_url=current_url,
                local_storage=local_storage,
                violations=violations,
            )

        # 14. Mobile native app crashes (Android logcat / iOS syslog)
        if invariants.no_app_crashes and app_logs:
            crash_hits: list[dict[str, str]] = []
            crash_excerpts: list[str] = []
            for log in app_logs:
                if log.platform == MobilePlatform.IOS:
                    markers: Sequence[str] = _IOS_CRASH_MARKERS
                elif log.platform == MobilePlatform.ANDROID:
                    markers = _ANDROID_CRASH_MARKERS
                else:
                    markers = (*_ANDROID_CRASH_MARKERS, *_IOS_CRASH_MARKERS)
                matched_marker = _match_app_log_marker(log, markers)
                if matched_marker is not None:
                    excerpt = _format_app_log_excerpt(log, redact=True)
                    crash_excerpts.append(excerpt)
                    crash_hits.append(
                        {
                            "platform": log.platform.value,
                            "level": log.level,
                            "tag": _redact_mobile_log_text(log.tag),
                            "marker": matched_marker,
                            "message": _redact_mobile_log_text(log.message),
                            "timestamp": log.timestamp,
                        }
                    )
            if crash_hits:
                preview = "; ".join(crash_excerpts[:3])
                suffix = f" (+{len(crash_excerpts) - 3} more)" if len(crash_excerpts) > 3 else ""
                violations.append(
                    InvariantViolation(
                        rule="no_app_crashes",
                        message=(
                            f"Detected {len(crash_hits)} mobile app crash(es): {preview}{suffix}"
                        ),
                        details={
                            "count": len(crash_hits),
                            "logs": crash_hits,
                        },
                    )
                )

        # 15. Mobile Android ANR (Application Not Responding)
        if invariants.no_anr and app_logs:
            anr_hits: list[dict[str, str]] = []
            anr_excerpts: list[str] = []
            for log in app_logs:
                if log.platform == MobilePlatform.IOS:
                    continue
                matched_marker = _match_app_log_marker(log, _ANDROID_ANR_MARKERS)
                if matched_marker is not None:
                    excerpt = _format_app_log_excerpt(log, redact=True)
                    anr_excerpts.append(excerpt)
                    anr_hits.append(
                        {
                            "platform": log.platform.value,
                            "level": log.level,
                            "tag": _redact_mobile_log_text(log.tag),
                            "marker": matched_marker,
                            "message": _redact_mobile_log_text(log.message),
                            "timestamp": log.timestamp,
                        }
                    )
            if anr_hits:
                preview = "; ".join(anr_excerpts[:3])
                suffix = f" (+{len(anr_excerpts) - 3} more)" if len(anr_excerpts) > 3 else ""
                violations.append(
                    InvariantViolation(
                        rule="no_anr",
                        message=(
                            f"Detected {len(anr_hits)} mobile ANR event(s): {preview}{suffix}"
                        ),
                        details={
                            "count": len(anr_hits),
                            "logs": anr_hits,
                        },
                    )
                )

        return violations

    def _check_web_vitals_invariants(
        self,
        invariants: InvariantConfig,
        web_vitals: Sequence[WebVitalsReport],
        violations: list[InvariantViolation],
    ) -> None:
        checks = (
            ("max_lcp_ms", "lcp_ms", invariants.max_lcp_ms, "ms"),
            ("max_cls", "cls", invariants.max_cls, ""),
            ("max_ttfb_ms", "ttfb_ms", invariants.max_ttfb_ms, "ms"),
            ("max_transfer_kb", "transfer_kb", invariants.max_transfer_kb, "KB"),
        )
        for rule_name, field_name, threshold, unit in checks:
            if threshold is None:
                continue
            breaches: list[dict[str, Any]] = []
            for report in web_vitals:
                val = getattr(report, field_name, None)
                if val is not None and val > threshold:
                    breaches.append(
                        {
                            "url": _maybe_redact(
                                report.url,
                                redact=bool(invariants.no_secret_leaks),
                            ),
                            field_name: val,
                        }
                    )
            if breaches:
                first_val = breaches[0][field_name]
                violations.append(
                    InvariantViolation(
                        rule=rule_name,
                        message=(
                            f"Web Vitals {field_name}={first_val:.3f}{unit} exceeded "
                            f"{rule_name}={threshold}{unit}"
                        ),
                        details={"threshold": threshold, "breaches": breaches},
                    )
                )

    def _check_security_invariants(
        self,
        *,
        invariants: InvariantConfig,
        checked_network: Sequence[NetworkRecord],
        console_errors: Sequence[str],
        page_errors: Sequence[str],
        steps: Sequence[StepRecord],
        security_reports: Sequence[SecurityReport],
        cookies: Sequence[Mapping[str, Any]],
        current_url: str,
        local_storage: Mapping[str, str] | None = None,
        violations: list[InvariantViolation],
    ) -> None:
        existing_findings = [f for rep in security_reports for f in rep.findings]
        redact_secrets = bool(invariants.no_secret_leaks)

        if invariants.require_security_headers:
            header_findings = [
                f
                for f in existing_findings
                if f.category == "headers" or f.rule_id.startswith("missing-header-")
            ]
            has_checked_headers = any(bool(rep.headers_checked) for rep in security_reports)
            if not has_checked_headers and checked_network:
                auto_rep = run_security_audit(
                    url=current_url,
                    network_records=checked_network,
                    check_headers=True,
                    check_cookies=False,
                    check_secrets=False,
                    check_https=False,
                )
                header_findings.extend(auto_rep.findings)
            header_findings = _dedupe_findings(header_findings)
            if header_findings:
                summary = ", ".join(f.rule_id for f in header_findings[:5])
                violations.append(
                    InvariantViolation(
                        rule="require_security_headers",
                        message=(
                            f"Missing {len(header_findings)} required security header(s): {summary}"
                        ),
                        details={
                            "count": len(header_findings),
                            "missing": [f.rule_id for f in header_findings],
                        },
                    )
                )

        if invariants.no_secret_leaks:
            secret_findings = [
                f
                for f in existing_findings
                if f.category in ("secret", "information-disclosure")
                or f.rule_id.startswith("secret-")
            ]
            auto_rep = run_security_audit(
                url=current_url,
                network_records=checked_network,
                local_storage=local_storage or {},
                console_errors=console_errors,
                page_errors=page_errors,
                check_headers=False,
                check_cookies=False,
                check_secrets=True,
                check_https=False,
            )
            secret_findings.extend(auto_rep.findings)
            secret_findings = _dedupe_findings(secret_findings)
            if secret_findings:
                summary = ", ".join(
                    f"{f.rule_id} ({_redact_inline_secrets(f.location) or 'unknown'})"
                    for f in secret_findings[:3]
                )
                violations.append(
                    InvariantViolation(
                        rule="no_secret_leaks",
                        message=(
                            f"Detected {len(secret_findings)} potential secret/stack leak(s): "
                            f"{summary}"
                        ),
                        details={
                            "count": len(secret_findings),
                            "findings": [
                                {
                                    "rule_id": f.rule_id,
                                    "location": _redact_inline_secrets(f.location),
                                    "redacted_evidence": _redact_inline_secrets(
                                        f.redacted_evidence
                                    ),
                                }
                                for f in secret_findings
                            ],
                        },
                    )
                )

        if invariants.https_only:
            insecure_urls: list[str] = []
            for f in existing_findings:
                if f.category == "transport" or f.rule_id in (
                    "insecure-http-page",
                    "mixed-content",
                ):
                    loc = f.location or f.redacted_evidence or "http://"
                    if loc not in insecure_urls:
                        insecure_urls.append(loc)

            candidate_urls: list[str] = []
            if current_url:
                candidate_urls.append(current_url)
            for step in steps:
                for u in (step.url_before, step.url_after):
                    if u:
                        candidate_urls.append(u)
            for rec in checked_network:
                if rec.url:
                    candidate_urls.append(rec.url)

            for url in candidate_urls:
                if urlparse(url).scheme.lower() in ("http", "ws") and url not in insecure_urls:
                    insecure_urls.append(url)

            if insecure_urls:
                display_insecure = [_maybe_redact(u, redact=redact_secrets) for u in insecure_urls]
                violations.append(
                    InvariantViolation(
                        rule="https_only",
                        message=(
                            f"Detected {len(display_insecure)} insecure HTTP URL(s): "
                            f"{', '.join(display_insecure[:3])}"
                        ),
                        details={"count": len(display_insecure), "urls": display_insecure},
                    )
                )

        if invariants.secure_cookies:
            cookie_findings = [
                f
                for f in existing_findings
                if f.category == "cookies" or f.rule_id.startswith("cookie-missing-")
            ]
            has_checked_cookies = any(rep.cookies_checked > 0 for rep in security_reports)
            if not has_checked_cookies and cookies:
                cookie_findings.extend(audit_cookies(cookies, is_https=True))
            cookie_findings = _dedupe_findings(cookie_findings)
            if cookie_findings:
                summary = ", ".join(
                    f"{f.rule_id} ({_maybe_redact(f.location, redact=redact_secrets)})"
                    for f in cookie_findings[:3]
                )
                violations.append(
                    InvariantViolation(
                        rule="secure_cookies",
                        message=(
                            f"Detected {len(cookie_findings)} insecure cookie attribute(s): "
                            f"{summary}"
                        ),
                        details={
                            "count": len(cookie_findings),
                            "findings": [
                                {
                                    "rule_id": f.rule_id,
                                    "location": _maybe_redact(
                                        f.location,
                                        redact=redact_secrets,
                                    ),
                                    "redacted_evidence": _maybe_redact(
                                        f.redacted_evidence,
                                        redact=redact_secrets,
                                    ),
                                }
                                for f in cookie_findings
                            ],
                        },
                    )
                )

    def _evaluate_network_rule(
        self,
        rule: RegisteredNetworkRule,
        network_records: Sequence[NetworkRecord],
    ) -> AssertionResult:
        exp = rule.expectation
        method_prefix = f"{exp.method.upper()} " if exp.method else ""
        label = exp.description or f"{method_prefix}{exp.url_pattern}"

        matched = [
            rec
            for rec in network_records
            if matches_pattern(rec.url, exp.url_pattern)
            and (exp.method is None or rec.method.upper() == exp.method.upper())
        ]

        errors: list[str] = []

        if len(matched) < exp.min_calls:
            errors.append(
                f"expected at least {exp.min_calls} call(s) matching "
                f"{method_prefix}{exp.url_pattern!r}, captured {len(matched)}"
            )
        if exp.max_calls is not None and len(matched) > exp.max_calls:
            errors.append(
                f"expected at most {exp.max_calls} call(s) matching "
                f"{method_prefix}{exp.url_pattern!r}, captured {len(matched)}"
            )

        for idx, rec in enumerate(matched, start=1):
            prefix = f"call #{idx} ({rec.method} {rec.url})"

            if exp.status is not None and rec.status != exp.status:
                errors.append(f"{prefix}: status {rec.status} != expected {exp.status}")

            if exp.status_range is not None:
                low, high = exp.status_range
                if rec.status is None or not (low <= rec.status <= high):
                    errors.append(f"{prefix}: status {rec.status} outside range [{low}, {high}]")

            if rule.allowed_statuses is not None and rec.status not in rule.allowed_statuses:
                errors.append(
                    f"{prefix}: status {rec.status} not in allowed statuses "
                    f"{list(rule.allowed_statuses)}"
                )

            if exp.max_duration_ms is not None and rec.duration_ms > exp.max_duration_ms:
                errors.append(
                    f"{prefix}: duration {rec.duration_ms:.2f}ms exceeded "
                    f"max_duration_ms={exp.max_duration_ms:.2f}ms"
                )

            if rule.request_schema is not None:
                schema_err = _validate_schema(rule.request_schema, rec.request_body)
                if schema_err is not None:
                    schema_name = exp.request_schema_name or str(rule.request_schema)
                    errors.append(f"{prefix}: request_schema({schema_name}) failed: {schema_err}")

            if rule.response_schema is not None:
                schema_err = _validate_schema(rule.response_schema, rec.response_body)
                if schema_err is not None:
                    schema_name = exp.response_schema_name or str(rule.response_schema)
                    errors.append(f"{prefix}: response_schema({schema_name}) failed: {schema_err}")

            if rule.request_validator is not None:
                try:
                    ok = bool(rule.request_validator(rec.request_body))
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{prefix}: request_validator raised {type(exc).__name__}: {exc}")
                else:
                    if not ok:
                        errors.append(f"{prefix}: request_validator returned False")

            if rule.response_validator is not None:
                try:
                    ok = bool(rule.response_validator(rec.response_body))
                except Exception as exc:  # noqa: BLE001
                    errors.append(
                        f"{prefix}: response_validator raised {type(exc).__name__}: {exc}"
                    )
                else:
                    if not ok:
                        errors.append(f"{prefix}: response_validator returned False")

            if rule.predicate is not None:
                try:
                    ok = bool(rule.predicate(rec))
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{prefix}: predicate raised {type(exc).__name__}: {exc}")
                else:
                    if not ok:
                        errors.append(f"{prefix}: predicate returned False")

        expected_summary: dict[str, Any] = {
            "url_pattern": exp.url_pattern,
            "min_calls": exp.min_calls,
        }
        if exp.method is not None:
            expected_summary["method"] = exp.method.upper()
        if exp.status is not None:
            expected_summary["status"] = exp.status
        if exp.status_range is not None:
            expected_summary["status_range"] = list(exp.status_range)
        if rule.allowed_statuses is not None:
            expected_summary["allowed_statuses"] = list(rule.allowed_statuses)
        if exp.max_calls is not None:
            expected_summary["max_calls"] = exp.max_calls
        if exp.max_duration_ms is not None:
            expected_summary["max_duration_ms"] = exp.max_duration_ms
        if exp.request_schema_name is not None:
            expected_summary["request_schema"] = exp.request_schema_name
        if exp.response_schema_name is not None:
            expected_summary["response_schema"] = exp.response_schema_name

        actual_summary: dict[str, Any] = {
            "call_count": len(matched),
            "statuses": [rec.status for rec in matched],
        }

        passed = len(errors) == 0
        message = (
            f"Matched {len(matched)} call(s) satisfying contract." if passed else "; ".join(errors)
        )
        return AssertionResult(
            name=label,
            category="network",
            passed=passed,
            message=message,
            expected=expected_summary,
            actual=actual_summary,
        )
