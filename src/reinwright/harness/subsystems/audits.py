"""Accessibility, security, auth-matrix, visual diff, and Web Vitals audits subsystem."""

from __future__ import annotations

import contextlib
import re
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from reinwright.exceptions import ReinwrightError, SecurityViolationError, VisualRegressionError
from reinwright.harness._harness_helpers import _strip_unfired_network_results
from reinwright.redaction import redact_inline_secrets, redact_url
from reinwright.types import (
    A11yImpact,
    A11yReport,
    AuthMatrixCase,
    AuthMatrixReport,
    MaskRegion,
    SecurityReport,
    SecuritySeverity,
    VisualDiffResult,
    WebVitalsReport,
)

if TYPE_CHECKING:
    from reinwright.harness.assertions import AssertionHarness


class AuditsSubsystem:
    """Lazily-instantiated deterministic audits, visual diff, and Web Vitals subsystem."""

    def __init__(self, harness: AssertionHarness) -> None:
        self._harness = harness

    @property
    def a11y_reports(self) -> list[A11yReport]:
        return self._harness.a11y_reports

    @property
    def security_reports(self) -> list[SecurityReport]:
        return self._harness.security_reports

    @property
    def auth_matrix_reports(self) -> list[AuthMatrixReport]:
        return self._harness.auth_matrix_reports

    @property
    def visual_diffs(self) -> list[VisualDiffResult]:
        return self._harness.visual_diffs

    @property
    def web_vitals(self) -> list[WebVitalsReport]:
        return self._harness.web_vitals

    def collect_web_vitals(self) -> WebVitalsReport:
        """Capture Core Web Vitals and resource telemetry from the active browser."""
        from reinwright.audits.web_vitals import collect_web_vitals as _collect_web_vitals

        report = _collect_web_vitals(self._harness._require_driver())
        with self._harness._lock:
            self._harness._web_vitals.append(report)
        return report

    def _resolve_visual_params(
        self, name: str, baseline_dir: str | Path, update_baseline: bool | None
    ) -> tuple[Path, bool]:
        resolved_update = (
            self._harness._update_visual_baselines if update_baseline is None else update_baseline
        )
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "visual"
        filename = safe_name if safe_name.lower().endswith(".png") else f"{safe_name}.png"
        return Path(baseline_dir) / filename, resolved_update

    def expect_visual_match(
        self,
        name: str,
        *,
        baseline_dir: str | Path = ".reinwright-baselines",
        threshold: float = 0.01,
        mask_regions: Sequence[MaskRegion] = (),
        update_baseline: bool | None = None,
        fail_fast: bool = False,
    ) -> VisualDiffResult:
        """Capture current page screenshot and compare against deterministic baseline."""
        from reinwright.core.visual import compare_screenshots

        driver = self._harness._require_driver()
        png_bytes = driver.snapshot().decode_screenshot(annotated=False)
        if png_bytes is None:
            page = getattr(driver, "page", None) or getattr(driver, "_page", None)
            if callable(screenshot_fn := getattr(page, "screenshot", None)):
                raw = screenshot_fn(type="png")
                if isinstance(raw, (bytes, bytearray)):
                    png_bytes = bytes(raw)
        if png_bytes is None:
            raise ReinwrightError(
                "BrowserDriver did not produce screenshot bytes for expect_visual_match()."
            )

        baseline_path, resolved_update = self._resolve_visual_params(
            name, baseline_dir, update_baseline
        )
        result = compare_screenshots(
            png_bytes,
            baseline_path,
            name=name,
            threshold=threshold,
            mask_regions=list(mask_regions),
            update_baseline=resolved_update,
        )
        with self._harness._lock:
            self._harness._visual_diffs.append(result)
        if fail_fast and not result.passed:
            ver_report = _strip_unfired_network_results(self._harness.evaluate())
            raise VisualRegressionError(
                self._harness._format_failure_report(ver_report), diffs=[result], report=ver_report
            )
        return result

    def audit_a11y(
        self,
        *,
        min_impact: A11yImpact | None = None,
        engine: Literal["axe"] = "axe",
        tags: Sequence[str] | None = None,
        rules: Sequence[str] | Mapping[str, Any] | None = None,
        context: str | list[Any] | dict[str, Any] | None = None,
        options: Mapping[str, Any] | None = None,
        include_frames: bool = True,
    ) -> A11yReport:
        """Run a deterministic WCAG 2.1 Level A/AA audit on the active browser."""
        from reinwright.audits.a11y import run_a11y_audit

        resolved_impact = (
            min_impact if min_impact is not None else self._harness._invariants.a11y_min_impact
        )
        report = run_a11y_audit(
            self._harness._require_driver(),
            min_impact=resolved_impact,
            engine=engine,
            tags=tags,
            rules=rules,
            context=context,
            options=options,
            include_frames=include_frames,
        )
        with self._harness._lock:
            self._harness._a11y_reports.append(report)
        return report

    def _run_and_record_security(
        self,
        *,
        url: str,
        cookies: Sequence[Mapping[str, Any]],
        local_storage: Mapping[str, str],
        session_storage: Mapping[str, str],
        resolved_fail_on: SecuritySeverity | None,
        **audit_kw: Any,
    ) -> tuple[SecurityReport, list[Any]]:
        from reinwright.audits.security import meets_min_severity, run_security_audit

        with self._harness._lock:
            net, con, pge = (
                list(self._harness._network_records),
                list(self._harness._raw_console_errors),
                list(self._harness._raw_page_errors),
            )
        report = run_security_audit(
            url=url,
            network_records=net,
            cookies=cookies,
            local_storage=local_storage,
            session_storage=session_storage,
            console_errors=con,
            page_errors=pge,
            **audit_kw,
        )
        with self._harness._lock:
            self._harness._security_reports.append(report)
        return report, (
            [f for f in report.findings if meets_min_severity(f.severity, resolved_fail_on)]
            if resolved_fail_on is not None
            else []
        )

    def audit_security(
        self,
        *,
        fail_on: SecuritySeverity | str | None = None,
        check_headers: bool = True,
        check_cookies: bool = True,
        check_secrets: bool = True,
        check_storage: bool = True,
        check_https: bool = False,
        trusted_origins: Sequence[str] | None = None,
        httponly_exempt_cookies: Collection[str] | None = None,
        auth_token_response_paths: Collection[str] | None = None,
        min_severity: SecuritySeverity | str = SecuritySeverity.MEDIUM,
        require_httponly_all: bool = False,
    ) -> SecurityReport:
        """Run a deterministic security hygiene audit across browser & network artifacts."""
        from reinwright.audits.security import normalize_security_severity

        resolved_fail_on = normalize_security_severity(fail_on) if fail_on is not None else None
        url, cookies, ls, ss = "", [], {}, {}
        if self._harness._driver is not None:
            url = self._harness._driver.current_url()
            cookies = self._harness._driver.cookies() if check_cookies else []
            if check_storage:
                ls = self._harness._driver.local_storage()
                if callable(ss_fn := getattr(self._harness._driver, "session_storage", None)):
                    raw_ss = ss_fn()
                    if isinstance(raw_ss, Mapping):
                        ss = dict(raw_ss)
        report, triggered = self._run_and_record_security(
            url=url,
            cookies=cookies,
            local_storage=ls,
            session_storage=ss,
            resolved_fail_on=resolved_fail_on,
            check_headers=check_headers,
            check_cookies=check_cookies,
            check_secrets=check_secrets,
            check_https=check_https,
            trusted_origins=trusted_origins,
            httponly_exempt_cookies=httponly_exempt_cookies,
            auth_token_response_paths=auth_token_response_paths,
            min_severity=min_severity,
            require_httponly_all=require_httponly_all,
        )
        if triggered:
            ver_report = _strip_unfired_network_results(self._harness.evaluate())
            raise SecurityViolationError(
                self._harness._format_failure_report(ver_report),
                findings=triggered,
                report=ver_report,
            )
        return report

    def _record_auth_matrix_report(
        self,
        report: AuthMatrixReport,
        *,
        client: Any,
        cases: Sequence[AuthMatrixCase],
        roles: Mapping[str, Mapping[str, str]],
        name: str | None = None,
    ) -> AuthMatrixReport:
        with self._harness._lock:
            self._harness._auth_matrix_reports.append(report)
        raw_label = name or f"auth_matrix ({len(cases)} case(s), {len(roles)} role(s))"
        label = redact_inline_secrets(redact_url(raw_label))
        if report.passed:
            msg = f"Auth matrix passed ({report.passed_checks}/{report.total_checks} checks)."
        elif report.total_checks == 0:
            msg = "Auth matrix executed 0 checks (no matching roles/cases); failing closed."
        else:
            msg = (
                f"Auth matrix detected {report.failed_checks}/{report.total_checks} "
                f"BOLA/IDOR violation(s): {'; '.join(v.message for v in report.violations[:3])}"
            )
        self._harness.record_assertion(
            label,
            passed=report.passed,
            message=msg,
            expected={"failed_checks": 0},
            actual={"total_checks": report.total_checks, "failed_checks": report.failed_checks},
            category="security",
        )
        if report.security_findings:
            safe_url = redact_inline_secrets(
                redact_url(str(getattr(client, "base_url", "") or "api"))
            )
            with self._harness._lock:
                self._harness._security_reports.append(
                    SecurityReport(
                        url=safe_url,
                        findings=list(report.security_findings),
                        passed=False,
                    )
                )
        return report

    def expect_auth_matrix(
        self,
        client: Any,
        cases: Sequence[AuthMatrixCase] | None = None,
        *,
        roles: Mapping[str, Mapping[str, str]],
        body_predicate: Any = None,
        name: str | None = None,
        fail_fast: bool = False,
    ) -> AuthMatrixReport:
        """Run an OWASP API #1 BOLA/IDOR authorization matrix probe and record SARIF findings."""
        if cases is None:
            raise TypeError("expect_auth_matrix() requires 'cases'.")
        from reinwright.api.security_probes import run_auth_matrix
        from reinwright.harness._harness_helpers import _auth_matrix_probe_patterns

        with contextlib.ExitStack() as stack:
            for pat in _auth_matrix_probe_patterns(client, cases):
                stack.enter_context(self._harness._negative_probe_scope(url_pattern=pat))
            report = run_auth_matrix(
                client, roles=roles, cases=cases, body_predicate=body_predicate
            )
        self._record_auth_matrix_report(report, client=client, cases=cases, roles=roles, name=name)
        if fail_fast and not report.passed:
            ver_report = _strip_unfired_network_results(self._harness.evaluate())
            raise SecurityViolationError(
                self._harness._format_failure_report(ver_report),
                findings=list(report.security_findings),
                report=ver_report,
            )
        return report


__all__ = ["AuditsSubsystem"]
