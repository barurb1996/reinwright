"""Deterministic Zero-Trust evaluator for Reinwright.

Evaluates runtime browser invariants, declarative network contracts (including
Pydantic v2 request/response schema validation and latency budgets), LLM token/cost
budgets, Web Vitals, accessibility, security hygiene, contracts, visual diffs,
load SLAs, auth matrices, fuzzing, idempotency, and explicit human assertions
without ever trusting AI self-reported completion.
"""

from __future__ import annotations

import importlib
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from reinwright.harness.invariants._common import matches_pattern as matches_pattern

from pydantic import TypeAdapter, ValidationError

from reinwright.redaction import (
    mask_inline_secrets as _redact_inline_secrets,
)
from reinwright.redaction import (
    redact_inline_secrets,
)
from reinwright.types import (
    A11yReport,
    AppLogRecord,
    AssertionResult,
    AuthMatrixReport,
    ContractViolation,
    FuzzReport,
    IdempotencyReport,
    InvariantConfig,
    InvariantViolation,
    LoadTestResult,
    MobileA11yReport,
    NetworkExpectation,
    NetworkRecord,
    SecurityReport,
    StepRecord,
    TokenUsage,
    VerificationReport,
    VisualDiffResult,
    WebVitalsReport,
)

# Backward-compatible lazy re-exports resolved via PEP 562 __getattr__ so
# importing `reinwright.harness.evaluator` never eagerly loads `reinwright.audits.*`
# or `reinwright.harness.invariants.*` (which transitively imports `audits.a11y`).
_LAZY_REEXPORTS: dict[str, tuple[str, str]] = {
    "audit_cookies": ("reinwright.audits.security", "audit_cookies"),
    "run_security_audit": ("reinwright.audits.security", "run_security_audit"),
    "_REGEX_ONLY_TOKENS": ("reinwright.harness.invariants._common", "_REGEX_ONLY_TOKENS"),
    "_is_ignored": ("reinwright.harness.invariants._common", "_is_ignored"),
    "_maybe_redact": ("reinwright.harness.invariants._common", "_maybe_redact"),
    "_maybe_redact_value": ("reinwright.harness.invariants._common", "_maybe_redact_value"),
    "_merge_patterns": ("reinwright.harness.invariants._common", "_merge_patterns"),
    "matches_pattern": ("reinwright.harness.invariants._common", "matches_pattern"),
    "_resolve_token_totals": ("reinwright.harness.invariants.llm_budget", "_resolve_token_totals"),
    "_ANDROID_ANR_MARKERS": ("reinwright.harness.invariants.mobile", "_ANDROID_ANR_MARKERS"),
    "_ANDROID_CRASH_MARKERS": ("reinwright.harness.invariants.mobile", "_ANDROID_CRASH_MARKERS"),
    "_IOS_CRASH_MARKERS": ("reinwright.harness.invariants.mobile", "_IOS_CRASH_MARKERS"),
    "_format_app_log_excerpt": ("reinwright.harness.invariants.mobile", "_format_app_log_excerpt"),
    "_match_app_log_marker": ("reinwright.harness.invariants.mobile", "_match_app_log_marker"),
    "_redact_mobile_log_text": ("reinwright.harness.invariants.mobile", "_redact_mobile_log_text"),
    "_ABORTED_FAILURE_MARKERS": (
        "reinwright.harness.invariants.network",
        "_ABORTED_FAILURE_MARKERS",
    ),
    "_is_domain_allowed": ("reinwright.harness.invariants.network", "_is_domain_allowed"),
    "_is_expected_error_status": (
        "reinwright.harness.invariants.network",
        "_is_expected_error_status",
    ),
    "_is_graphql_record": ("reinwright.harness.invariants.network", "_is_graphql_record"),
    "_is_ignored_failed_request": (
        "reinwright.harness.invariants.network",
        "_is_ignored_failed_request",
    ),
    "_normalize_domain": ("reinwright.harness.invariants.network", "_normalize_domain"),
    "_A11Y_IMPACT_ORDER": ("reinwright.harness.invariants.security_a11y", "_A11Y_IMPACT_ORDER"),
    "_dedupe_findings": ("reinwright.harness.invariants.security_a11y", "_dedupe_findings"),
}


def __getattr__(name: str) -> Any:
    spec = _LAZY_REEXPORTS.get(name)
    if spec is not None:
        mod_name, attr_name = spec
        mod = importlib.import_module(mod_name)
        val = getattr(mod, attr_name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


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
        auth_matrix_reports: Sequence[AuthMatrixReport] | None = None,
        fuzz_reports: Sequence[FuzzReport] | None = None,
        idempotency_reports: Sequence[IdempotencyReport] | None = None,
        contract_violations: Sequence[ContractViolation] = (),
        visual_diffs: Sequence[VisualDiffResult] = (),
        sla_results: Sequence[LoadTestResult] = (),
        cookies: Sequence[Mapping[str, Any]] = (),
        current_url: str = "",
        local_storage: Mapping[str, str] | None = None,
        session_storage: Mapping[str, str] | None = None,
        app_logs: Sequence[AppLogRecord] = (),
        extra_invariant_violations: Sequence[InvariantViolation] = (),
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
            session_storage=session_storage,
            app_logs=app_logs,
        )
        if extra_invariant_violations:
            invariant_violations.extend(extra_invariant_violations)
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
        auth_matrix_list = list(auth_matrix_reports) if auth_matrix_reports is not None else []
        fuzz_list = list(fuzz_reports) if fuzz_reports is not None else []
        idempotency_list = list(idempotency_reports) if idempotency_reports is not None else []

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
            and all(rep.passed for rep in auth_matrix_list)
            and all(rep.passed for rep in fuzz_list)
            and all(rep.passed for rep in idempotency_list)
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
            auth_matrix_reports=auth_matrix_list,
            fuzz_reports=fuzz_list,
            idempotency_reports=idempotency_list,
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
        session_storage: Mapping[str, str] | None = None,
        app_logs: Sequence[AppLogRecord] = (),
    ) -> list[InvariantViolation]:
        from reinwright.harness.invariants import (
            check_a11y_invariants,
            check_console_and_page_errors,
            check_graphql_invariants,
            check_llm_and_step_budget_invariants,
            check_mobile_invariants,
            check_network_invariants,
        )
        from reinwright.harness.invariants._common import _is_ignored, _merge_patterns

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

        active_console_errors = [
            msg for msg in console_errors if not _is_ignored(msg, effective_ignore_console)
        ]
        checked_network = [
            rec for rec in network_records if not _is_ignored(rec.url, effective_ignore_http)
        ]

        # 1-2. Browser console errors & uncaught JS page errors
        check_console_and_page_errors(
            invariants=invariants,
            active_console_errors=active_console_errors,
            page_errors=page_errors,
            redact_secrets=redact_secrets,
            violations=violations,
        )

        # 3-7. HTTP 5xx/4xx, failed requests, allowed domains, forbidden URL patterns
        check_network_invariants(
            invariants=invariants,
            network_records=network_records,
            checked_network=checked_network,
            network_rules=network_rules,
            steps=steps,
            current_url=current_url,
            redact_secrets=redact_secrets,
            violations=violations,
        )

        # 8-9. Step duration & LLM cost/token budgets
        check_llm_and_step_budget_invariants(
            invariants=invariants,
            steps=steps,
            token_usage=token_usage,
            violations=violations,
        )

        # 10. GraphQL errors
        check_graphql_invariants(
            invariants=invariants,
            checked_network=checked_network,
            redact_secrets=redact_secrets,
            violations=violations,
        )

        # 11. Web Vitals budgets
        if web_vitals:
            self._check_web_vitals_invariants(invariants, web_vitals, violations)

        # 12. Accessibility invariant (web & mobile)
        check_a11y_invariants(
            invariants=invariants,
            a11y_reports=a11y_reports,
            mobile_a11y_reports=mobile_a11y_reports,
            violations=violations,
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
                session_storage=session_storage,
                violations=violations,
            )

        # 14-15. Mobile native app crashes & Android ANR
        check_mobile_invariants(
            invariants=invariants,
            app_logs=app_logs,
            violations=violations,
        )

        return violations

    def _check_web_vitals_invariants(
        self,
        invariants: InvariantConfig,
        web_vitals: Sequence[WebVitalsReport],
        violations: list[InvariantViolation],
    ) -> None:
        from reinwright.harness.invariants import check_web_vitals_invariants

        check_web_vitals_invariants(invariants, web_vitals, violations)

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
        session_storage: Mapping[str, str] | None = None,
        violations: list[InvariantViolation],
    ) -> None:
        from reinwright.harness.invariants import check_security_invariants

        check_security_invariants(
            invariants=invariants,
            checked_network=checked_network,
            console_errors=console_errors,
            page_errors=page_errors,
            steps=steps,
            security_reports=security_reports,
            cookies=cookies,
            current_url=current_url,
            local_storage=local_storage,
            violations=violations,
        )

        if invariants.no_secret_leaks and session_storage:
            from reinwright.audits.security import run_security_audit as _run_sec_audit

            ss_rep = _run_sec_audit(
                session_storage=session_storage,
                check_headers=False,
                check_cookies=False,
                check_secrets=True,
                check_https=False,
            )
            if ss_rep.findings:
                new_items = [
                    {
                        "rule_id": f.rule_id,
                        "location": _redact_inline_secrets(f.location),
                        "redacted_evidence": _redact_inline_secrets(f.redacted_evidence),
                    }
                    for f in ss_rep.findings
                ]
                existing_idx = next(
                    (idx for idx, v in enumerate(violations) if v.rule == "no_secret_leaks"),
                    None,
                )
                if existing_idx is not None:
                    existing_v = violations[existing_idx]
                    merged_items = list(existing_v.details.get("findings", ()))
                    seen = {
                        (item.get("rule_id"), item.get("location"), item.get("redacted_evidence"))
                        for item in merged_items
                        if isinstance(item, Mapping)
                    }
                    for item in new_items:
                        key = (item["rule_id"], item["location"], item["redacted_evidence"])
                        if key not in seen:
                            seen.add(key)
                            merged_items.append(item)
                    summary = ", ".join(
                        f"{item.get('rule_id', '')} ({item.get('location') or 'unknown'})"
                        for item in merged_items[:3]
                    )
                    violations[existing_idx] = InvariantViolation(
                        rule="no_secret_leaks",
                        message=(
                            f"Detected {len(merged_items)} potential secret/stack leak(s): "
                            f"{summary}"
                        ),
                        details={"count": len(merged_items), "findings": merged_items},
                    )
                else:
                    summary = ", ".join(
                        f"{item['rule_id']} ({item['location'] or 'unknown'})"
                        for item in new_items[:3]
                    )
                    violations.append(
                        InvariantViolation(
                            rule="no_secret_leaks",
                            message=(
                                f"Detected {len(new_items)} potential secret/stack leak(s): "
                                f"{summary}"
                            ),
                            details={"count": len(new_items), "findings": new_items},
                        )
                    )

    def _evaluate_network_rule(
        self,
        rule: RegisteredNetworkRule,
        network_records: Sequence[NetworkRecord],
    ) -> AssertionResult:
        from reinwright.harness.invariants._common import matches_pattern

        exp = rule.expectation
        method_prefix = f"{exp.method.upper()} " if exp.method else ""
        label = exp.description or f"{method_prefix}{exp.url_pattern}"

        matched = [
            rec
            for rec in network_records
            if (
                matches_pattern(rec.url, exp.url_pattern)
                or matches_pattern(rec.unredacted_record().url, exp.url_pattern)
            )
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
            raw_rec = rec.unredacted_record()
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
                schema_err = _validate_schema(rule.request_schema, raw_rec.request_body)
                if schema_err is not None:
                    schema_name = exp.request_schema_name or str(rule.request_schema)
                    errors.append(
                        f"{prefix}: request_schema({schema_name}) failed: "
                        f"{redact_inline_secrets(schema_err)}"
                    )

            if rule.response_schema is not None:
                schema_err = _validate_schema(rule.response_schema, raw_rec.response_body)
                if schema_err is not None:
                    schema_name = exp.response_schema_name or str(rule.response_schema)
                    errors.append(
                        f"{prefix}: response_schema({schema_name}) failed: "
                        f"{redact_inline_secrets(schema_err)}"
                    )

            if rule.request_validator is not None:
                try:
                    ok = bool(rule.request_validator(raw_rec.request_body))
                except Exception as exc:
                    errors.append(
                        f"{prefix}: request_validator raised {type(exc).__name__}: "
                        f"{redact_inline_secrets(str(exc))}"
                    )
                else:
                    if not ok:
                        errors.append(f"{prefix}: request_validator returned False")

            if rule.response_validator is not None:
                try:
                    ok = bool(rule.response_validator(raw_rec.response_body))
                except Exception as exc:
                    errors.append(
                        f"{prefix}: response_validator raised {type(exc).__name__}: "
                        f"{redact_inline_secrets(str(exc))}"
                    )
                else:
                    if not ok:
                        errors.append(f"{prefix}: response_validator returned False")

            if rule.predicate is not None:
                try:
                    ok = bool(rule.predicate(raw_rec))
                except Exception as exc:
                    errors.append(
                        f"{prefix}: predicate raised {type(exc).__name__}: "
                        f"{redact_inline_secrets(str(exc))}"
                    )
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


__all__ = [
    "RegisteredNetworkRule",
    "ZeroTrustEvaluator",
    "_redact_inline_secrets",
    "matches_pattern",
    "redact_inline_secrets",
]
