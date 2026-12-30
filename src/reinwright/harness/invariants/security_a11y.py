"""Accessibility and security hygiene invariant checks."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from reinwright.audits.security import (
    audit_cookies,
    meets_min_severity,
    run_security_audit,
)
from reinwright.harness.invariants._common import _maybe_redact
from reinwright.redaction import mask_inline_secrets as _redact_inline_secrets
from reinwright.redaction import safe_urlsplit
from reinwright.types import (
    A11yImpact,
    A11yReport,
    InvariantConfig,
    InvariantViolation,
    NetworkRecord,
    SecurityFinding,
    SecurityReport,
    SecuritySeverity,
    StepRecord,
)

_A11Y_IMPACT_ORDER: dict[A11yImpact, int] = {
    A11yImpact.MINOR: 0,
    A11yImpact.MODERATE: 1,
    A11yImpact.SERIOUS: 2,
    A11yImpact.CRITICAL: 3,
}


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


def check_a11y_invariants(
    *,
    invariants: InvariantConfig,
    a11y_reports: Sequence[A11yReport],
    violations: list[InvariantViolation],
) -> None:
    """Evaluate WCAG accessibility violation invariants across web reports."""
    if not invariants.no_a11y_violations:
        return
    if not a11y_reports:
        violations.append(
            InvariantViolation(
                rule="missing_telemetry:a11y",
                message=(
                    "Invariant no_a11y_violations=True requires at least one A11yReport, "
                    "but zero accessibility reports were collected (fail-closed)."
                ),
                details={"min_impact": invariants.a11y_min_impact.value},
            )
        )
        return
    min_rank = _A11Y_IMPACT_ORDER[invariants.a11y_min_impact]
    matched_a11y: list[Any] = [
        v
        for rep in a11y_reports
        for v in rep.violations
        if _A11Y_IMPACT_ORDER[v.impact] >= min_rank
    ]
    failed_empty = [rep for rep in a11y_reports if not rep.passed and not rep.violations]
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


def _check_security_headers(
    *,
    existing_findings: Sequence[SecurityFinding],
    security_reports: Sequence[SecurityReport],
    checked_network: Sequence[NetworkRecord],
    current_url: str,
    violations: list[InvariantViolation],
    min_severity: SecuritySeverity | str = SecuritySeverity.MEDIUM,
) -> None:
    header_findings = [
        f
        for f in existing_findings
        if f.category == "headers" or f.rule_id.startswith("missing-header-")
    ]
    has_checked_headers = any(bool(rep.headers_checked) for rep in security_reports)
    if not has_checked_headers and not any(rec.status is not None for rec in checked_network):
        violations.append(
            InvariantViolation(
                rule="missing_telemetry:security_headers",
                message=(
                    "Invariant require_security_headers=True requires header telemetry, "
                    "but zero security header reports or HTTP responses were collected (fail-closed)."
                ),
                details={},
            )
        )
        return
    if not has_checked_headers and checked_network:
        auto_rep = run_security_audit(
            url=current_url,
            network_records=checked_network,
            check_headers=True,
            check_cookies=False,
            check_secrets=False,
            check_https=False,
            min_severity=min_severity,
        )
        header_findings.extend(auto_rep.findings)
    header_findings = [
        f for f in _dedupe_findings(header_findings) if meets_min_severity(f.severity, min_severity)
    ]
    if header_findings:
        summary = ", ".join(f.rule_id for f in header_findings[:5])
        violations.append(
            InvariantViolation(
                rule="require_security_headers",
                message=(f"Missing {len(header_findings)} required security header(s): {summary}"),
                details={
                    "count": len(header_findings),
                    "missing": [f.rule_id for f in header_findings],
                },
            )
        )


def _check_secret_leaks(
    *,
    existing_findings: Sequence[SecurityFinding],
    checked_network: Sequence[NetworkRecord],
    console_errors: Sequence[str],
    page_errors: Sequence[str],
    current_url: str,
    local_storage: Mapping[str, str] | None,
    session_storage: Mapping[str, str] | None = None,
    violations: list[InvariantViolation],
) -> None:
    secret_findings = [
        f
        for f in existing_findings
        if f.category in ("secret", "information-disclosure") or f.rule_id.startswith("secret-")
    ]
    auto_rep = run_security_audit(
        url=current_url,
        network_records=checked_network,
        local_storage=local_storage or {},
        session_storage=session_storage or {},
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
                    f"Detected {len(secret_findings)} potential secret/stack leak(s): {summary}"
                ),
                details={
                    "count": len(secret_findings),
                    "findings": [
                        {
                            "rule_id": f.rule_id,
                            "location": _redact_inline_secrets(f.location),
                            "redacted_evidence": _redact_inline_secrets(f.redacted_evidence),
                        }
                        for f in secret_findings
                    ],
                },
            )
        )


def _check_https_only(
    *,
    existing_findings: Sequence[SecurityFinding],
    checked_network: Sequence[NetworkRecord],
    steps: Sequence[StepRecord],
    current_url: str,
    redact_secrets: bool,
    violations: list[InvariantViolation],
) -> None:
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
        if safe_urlsplit(url).scheme.lower() in ("http", "ws") and url not in insecure_urls:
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


def _check_secure_cookies(
    *,
    existing_findings: Sequence[SecurityFinding],
    security_reports: Sequence[SecurityReport],
    cookies: Sequence[Mapping[str, Any]],
    redact_secrets: bool,
    violations: list[InvariantViolation],
    min_severity: SecuritySeverity | str = SecuritySeverity.MEDIUM,
) -> None:
    cookie_findings = [
        f
        for f in existing_findings
        if f.category == "cookies" or f.rule_id.startswith("cookie-missing-")
    ]
    has_checked_cookies = any(rep.cookies_checked > 0 for rep in security_reports)
    if not has_checked_cookies and cookies:
        cookie_findings.extend(audit_cookies(cookies, is_https=True))
    cookie_findings = [
        f for f in _dedupe_findings(cookie_findings) if meets_min_severity(f.severity, min_severity)
    ]
    if cookie_findings:
        summary = ", ".join(
            f"{f.rule_id} ({_maybe_redact(f.location, redact=redact_secrets)})"
            for f in cookie_findings[:3]
        )
        violations.append(
            InvariantViolation(
                rule="secure_cookies",
                message=(
                    f"Detected {len(cookie_findings)} insecure cookie attribute(s): {summary}"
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


def check_security_invariants(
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
    min_severity: SecuritySeverity | str = SecuritySeverity.MEDIUM,
) -> None:
    """Evaluate security header, secret leak, HTTPS-only, and cookie invariants."""
    existing_findings = [f for rep in security_reports for f in rep.findings]
    redact_secrets = True

    if invariants.require_security_headers:
        _check_security_headers(
            existing_findings=existing_findings,
            security_reports=security_reports,
            checked_network=checked_network,
            current_url=current_url,
            violations=violations,
            min_severity=min_severity,
        )

    if invariants.no_secret_leaks:
        _check_secret_leaks(
            existing_findings=existing_findings,
            checked_network=checked_network,
            console_errors=console_errors,
            page_errors=page_errors,
            current_url=current_url,
            local_storage=local_storage,
            session_storage=session_storage,
            violations=violations,
        )

    if invariants.https_only:
        _check_https_only(
            existing_findings=existing_findings,
            checked_network=checked_network,
            steps=steps,
            current_url=current_url,
            redact_secrets=redact_secrets,
            violations=violations,
        )

    if invariants.secure_cookies:
        _check_secure_cookies(
            existing_findings=existing_findings,
            security_reports=security_reports,
            cookies=cookies,
            redact_secrets=redact_secrets,
            violations=violations,
            min_severity=min_severity,
        )
