"""Deterministic Zero-Trust evaluator for Reinwright.

Evaluates runtime browser invariants, declarative network contracts (including
Pydantic v2 request/response schema validation), and explicit human assertions
without ever trusting AI self-reported completion.
"""

from __future__ import annotations

import fnmatch
import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from pydantic import TypeAdapter, ValidationError

from reinwright.types import (
    AssertionResult,
    InvariantConfig,
    InvariantViolation,
    NetworkExpectation,
    NetworkRecord,
    StepRecord,
    VerificationReport,
)

_REGEX_ONLY_TOKENS = (".*", ".+", "\\", "^", "$", "(", ")", "{", "}", "|", "+")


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
    if has_glob and not has_regex_only and (
        fnmatch.fnmatchcase(text, pattern) or fnmatch.fnmatchcase(text, f"*{pattern}*")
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
    ) -> VerificationReport:
        """Evaluate all invariants, network contracts, and human assertions."""
        invariant_violations = self._evaluate_invariants(
            invariants=invariants,
            network_records=network_records,
            console_errors=console_errors,
            page_errors=page_errors,
            steps=steps,
            ignore_http_urls=ignore_http_urls,
            ignore_console_patterns=ignore_console_patterns,
        )
        network_results = [
            self._evaluate_network_rule(rule, network_records) for rule in network_rules
        ]
        assertion_results = list(assertions)

        passed = (
            len(invariant_violations) == 0
            and all(result.passed for result in network_results)
            and all(result.passed for result in assertion_results)
        )
        return VerificationReport(
            passed=passed,
            invariant_violations=invariant_violations,
            network_results=network_results,
            assertion_results=assertion_results,
        )

    def _evaluate_invariants(
        self,
        *,
        invariants: InvariantConfig,
        network_records: Sequence[NetworkRecord],
        console_errors: Sequence[str],
        page_errors: Sequence[str],
        steps: Sequence[StepRecord],
        ignore_http_urls: Sequence[str],
        ignore_console_patterns: Sequence[str],
    ) -> list[InvariantViolation]:
        violations: list[InvariantViolation] = []

        # 1. Console errors
        if invariants.no_console_errors:
            active_console_errors = [
                msg for msg in console_errors if not _is_ignored(msg, ignore_console_patterns)
            ]
            if active_console_errors:
                preview = "; ".join(active_console_errors[:3])
                suffix = (
                    f" (+{len(active_console_errors) - 3} more)"
                    if len(active_console_errors) > 3
                    else ""
                )
                violations.append(
                    InvariantViolation(
                        rule="no_console_errors",
                        message=(
                            f"Detected {len(active_console_errors)} browser console error(s): "
                            f"{preview}{suffix}"
                        ),
                        details={
                            "count": len(active_console_errors),
                            "errors": active_console_errors,
                        },
                    )
                )

        # 2. Uncaught JS page errors
        if invariants.no_page_errors and page_errors:
            preview = "; ".join(page_errors[:3])
            suffix = f" (+{len(page_errors) - 3} more)" if len(page_errors) > 3 else ""
            violations.append(
                InvariantViolation(
                    rule="no_page_errors",
                    message=(
                        f"Detected {len(page_errors)} uncaught page error(s): {preview}{suffix}"
                    ),
                    details={"count": len(page_errors), "errors": list(page_errors)},
                )
            )

        # Filter HTTP records against ignore_http_urls for status/failure invariants
        checked_network = [
            rec for rec in network_records if not _is_ignored(rec.url, ignore_http_urls)
        ]

        # 3. HTTP 5xx responses
        if invariants.no_5xx:
            server_errors = [
                rec
                for rec in checked_network
                if rec.status is not None and 500 <= rec.status <= 599
            ]
            if server_errors:
                summary = ", ".join(
                    f"{rec.method} {rec.url} -> {rec.status}" for rec in server_errors[:3]
                )
                violations.append(
                    InvariantViolation(
                        rule="no_5xx",
                        message=f"Detected {len(server_errors)} HTTP 5xx response(s): {summary}",
                        details={
                            "count": len(server_errors),
                            "requests": [
                                {"method": r.method, "url": r.url, "status": r.status}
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
                if rec.status is not None and 400 <= rec.status <= 499
            ]
            if client_errors:
                summary = ", ".join(
                    f"{rec.method} {rec.url} -> {rec.status}" for rec in client_errors[:3]
                )
                violations.append(
                    InvariantViolation(
                        rule="no_4xx",
                        message=f"Detected {len(client_errors)} HTTP 4xx response(s): {summary}",
                        details={
                            "count": len(client_errors),
                            "requests": [
                                {"method": r.method, "url": r.url, "status": r.status}
                                for r in client_errors
                            ],
                        },
                    )
                )

        # 5. Failed network requests (transport/DNS/aborted)
        if invariants.max_failed_requests is not None:
            failed_requests = [rec for rec in checked_network if rec.failed]
            if len(failed_requests) > invariants.max_failed_requests:
                summary = ", ".join(
                    f"{rec.method} {rec.url} ({rec.failure_text or 'failed'})"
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
                                    "url": r.url,
                                    "failure_text": r.failure_text,
                                }
                                for r in failed_requests
                            ],
                        },
                    )
                )

        # 6. Allowed domains across visited step URLs
        if invariants.allowed_domains is not None:
            disallowed_urls: list[str] = []
            for step in steps:
                for url in (step.url_before, step.url_after):
                    if (
                        url
                        and not _is_domain_allowed(url, invariants.allowed_domains)
                        and url not in disallowed_urls
                    ):
                        disallowed_urls.append(url)
            if disallowed_urls:
                violations.append(
                    InvariantViolation(
                        rule="allowed_domains",
                        message=(
                            f"Visited URL(s) outside allowed domains "
                            f"{list(invariants.allowed_domains)}: {', '.join(disallowed_urls[:3])}"
                        ),
                        details={
                            "allowed_domains": list(invariants.allowed_domains),
                            "disallowed_urls": disallowed_urls,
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
                        forbidden_hits.append({"url": url, "pattern": pattern})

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

        return violations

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
            f"Matched {len(matched)} call(s) satisfying contract."
            if passed
            else "; ".join(errors)
        )
        return AssertionResult(
            name=label,
            category="network",
            passed=passed,
            message=message,
            expected=expected_summary,
            actual=actual_summary,
        )
