"""Accessibility, security, auth-matrix, visual diff, and Web Vitals audits subsystem."""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from reinwright.exceptions import ReinwrightError
from reinwright.types import (
    A11yImpact,
    A11yReport,
    AuthMatrixCase,
    AuthMatrixReport,
    MaskRegion,
    SecurityReport,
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
        """Return all recorded accessibility audit reports."""
        return self._harness.a11y_reports

    @property
    def security_reports(self) -> list[SecurityReport]:
        """Return all recorded security audit reports."""
        return self._harness.security_reports

    @property
    def auth_matrix_reports(self) -> list[AuthMatrixReport]:
        """Return all recorded OWASP API #1 BOLA/IDOR auth matrix reports."""
        return self._harness.auth_matrix_reports

    @property
    def visual_diffs(self) -> list[VisualDiffResult]:
        """Return all recorded visual regression comparison results."""
        return self._harness.visual_diffs

    @property
    def web_vitals(self) -> list[WebVitalsReport]:
        """Return all captured Web Vitals snapshots."""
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
        return result

    def audit_a11y(
        self,
        *,
        min_impact: A11yImpact | None = None,
        engine: Literal["axe"] = "axe",
        tags: Sequence[str] | None = None,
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
            context=context,
            options=options,
            include_frames=include_frames,
        )
        with self._harness._lock:
            self._harness._a11y_reports.append(report)
        return report

    def audit_security(
        self,
        *,
        check_headers: bool = True,
        check_cookies: bool = True,
        check_secrets: bool = True,
        check_https: bool = False,
        trusted_origins: Sequence[str] | None = None,
        httponly_exempt_cookies: Collection[str] | None = None,
        auth_token_response_paths: Collection[str] | None = None,
    ) -> SecurityReport:
        """Run a deterministic security hygiene audit across browser & network artifacts."""
        from reinwright.audits.security import run_security_audit

        url = ""
        cookies: list[dict[str, Any]] = []
        local_storage: dict[str, str] = {}
        session_storage: dict[str, str] = {}
        if self._harness._driver is not None:
            url = self._harness._driver.current_url()
            cookies = self._harness._driver.cookies()
            local_storage = self._harness._driver.local_storage()
            session_storage_fn = getattr(self._harness._driver, "session_storage", None)
            if callable(session_storage_fn):
                raw_ss = session_storage_fn()
                if isinstance(raw_ss, Mapping):
                    session_storage = dict(raw_ss)

        with self._harness._lock:
            network_snapshot = list(self._harness._network_records)
            console_snapshot = list(self._harness._console_errors)
            page_snapshot = list(self._harness._page_errors)

        report = run_security_audit(
            url=url,
            network_records=network_snapshot,
            cookies=cookies,
            local_storage=local_storage,
            session_storage=session_storage,
            console_errors=console_snapshot,
            page_errors=page_snapshot,
            check_headers=check_headers,
            check_cookies=check_cookies,
            check_secrets=check_secrets,
            check_https=check_https,
            trusted_origins=trusted_origins,
            httponly_exempt_cookies=httponly_exempt_cookies,
            auth_token_response_paths=auth_token_response_paths,
        )
        with self._harness._lock:
            self._harness._security_reports.append(report)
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
        label = name or f"auth_matrix ({len(cases)} case(s), {len(roles)} role(s))"
        msg = (
            f"Auth matrix passed ({report.passed_checks}/{report.total_checks} checks)."
            if report.passed
            else f"Auth matrix detected {report.failed_checks}/{report.total_checks} "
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
            with self._harness._lock:
                self._harness._security_reports.append(
                    SecurityReport(
                        url=getattr(client, "base_url", "") or "api",
                        findings=list(report.security_findings),
                        passed=False,
                    )
                )
        return report

    def expect_auth_matrix(
        self,
        client: Any,
        *,
        roles: Mapping[str, Mapping[str, str]],
        cases: Sequence[AuthMatrixCase],
        name: str | None = None,
    ) -> AuthMatrixReport:
        """Run an OWASP API #1 BOLA/IDOR authorization matrix probe and record SARIF findings."""
        from reinwright.api.security_probes import run_auth_matrix

        with self._harness._negative_probe_scope():
            report = run_auth_matrix(client, roles=roles, cases=cases)
        return self._record_auth_matrix_report(
            report, client=client, cases=cases, roles=roles, name=name
        )


__all__ = ["AuditsSubsystem"]
