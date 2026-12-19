"""Accessibility, security, auth-matrix, visual diff, and Web Vitals audits subsystem."""

from __future__ import annotations

import contextlib
import io
import re
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from reinwright.exceptions import AccessibilityViolationError, ReinwrightError
from reinwright.types import (
    A11yImpact,
    A11yReport,
    AuthMatrixCase,
    AuthMatrixReport,
    MaskRegion,
    MobileA11yReport,
    MobilePlatform,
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
    def mobile_a11y_reports(self) -> list[MobileA11yReport]:
        """Return all recorded mobile accessibility audit reports."""
        return self._harness.mobile_a11y_reports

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
        from reinwright.perf.web_vitals import collect_web_vitals as _collect_web_vitals

        report = _collect_web_vitals(self._harness._require_driver())
        with self._harness._lock:
            self._harness._web_vitals.append(report)
        return report

    def expect_visual_match(
        self,
        name: str,
        *,
        baseline_dir: str | Path = ".reinwright-baselines",
        threshold: float = 0.01,
        mask_regions: Sequence[MaskRegion] = (),
        mask_mobile_bars: bool = False,
        update_baseline: bool | None = None,
    ) -> VisualDiffResult:
        """Capture current page screenshot and compare against deterministic baseline."""
        from reinwright.core.visual import compare_screenshots, default_mobile_mask_regions

        driver = self._harness._require_driver()
        snapshot = driver.snapshot()
        png_bytes = snapshot.decode_screenshot(annotated=False)
        if png_bytes is None:
            page = getattr(driver, "page", None) or getattr(driver, "_page", None)
            screenshot_fn = getattr(page, "screenshot", None)
            if callable(screenshot_fn):
                raw = screenshot_fn(type="png")
                if isinstance(raw, (bytes, bytearray)):
                    png_bytes = bytes(raw)
        if png_bytes is None:
            raise ReinwrightError(
                "BrowserDriver did not produce screenshot bytes for expect_visual_match()."
            )

        resolved_masks: list[MaskRegion] = list(mask_regions)
        if mask_mobile_bars:
            img_w = snapshot.viewport_width
            img_h = snapshot.viewport_height
            with contextlib.suppress(Exception):
                from PIL import Image

                with Image.open(io.BytesIO(png_bytes)) as img:
                    img_w, img_h = img.size
            raw_platform = getattr(driver, "platform", None)
            if not isinstance(raw_platform, MobilePlatform):
                profile = getattr(driver, "device_profile", None)
                raw_platform = getattr(profile, "platform", None)
            mobile_platform = (
                raw_platform
                if isinstance(raw_platform, MobilePlatform)
                and raw_platform in (MobilePlatform.ANDROID, MobilePlatform.IOS)
                else MobilePlatform.ANDROID
            )
            resolved_masks.extend(default_mobile_mask_regions(img_w, img_h, mobile_platform))

        resolved_update = (
            self._harness._update_visual_baselines
            if update_baseline is None
            else update_baseline
        )
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "visual"
        filename = safe_name if safe_name.lower().endswith(".png") else f"{safe_name}.png"
        baseline_path = Path(baseline_dir) / filename

        result = compare_screenshots(
            png_bytes,
            baseline_path,
            name=name,
            threshold=threshold,
            mask_regions=resolved_masks,
            update_baseline=resolved_update,
        )
        with self._harness._lock:
            self._harness._visual_diffs.append(result)
        return result

    def audit_a11y(
        self,
        *,
        min_impact: A11yImpact | None = None,
        engine: Literal["axe", "minimal"] = "axe",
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

    def audit_mobile_a11y(
        self,
        driver_or_xml: Any = None,
        *,
        platform: MobilePlatform | str | None = None,
        screen: str = "",
        min_impact: A11yImpact | str = A11yImpact.MODERATE,
        density: float | None = None,
        scale: float | None = None,
        rules: Collection[str] | None = None,
        fail_on_violation: bool = True,
    ) -> MobileA11yReport:
        """Run a deterministic mobile view-hierarchy accessibility audit (Android / iOS)."""
        from reinwright.audits.mobile_a11y import MobileA11yAuditor

        auditor = MobileA11yAuditor(
            min_impact=min_impact,
            density=density,
            scale=scale,
            rules=rules,
        )
        if isinstance(driver_or_xml, str):
            report = auditor.audit_xml(
                driver_or_xml,
                platform=platform,
                screen=screen,
                min_impact=min_impact,
                density=density,
                scale=scale,
                rules=rules,
            )
        else:
            target: Any = (
                driver_or_xml if driver_or_xml is not None else self._harness._require_driver()
            )
            if platform is not None:
                xml_source = target.page_source()
                resolved_screen = screen
                if not resolved_screen and callable(getattr(target, "current_url", None)):
                    with contextlib.suppress(Exception):
                        resolved_screen = str(target.current_url() or "")
                resolved_density = density
                if resolved_density is None:
                    raw_driver_density = getattr(target, "display_density", None)
                    if isinstance(raw_driver_density, (int, float)) and raw_driver_density > 0:
                        resolved_density = float(raw_driver_density)
                report = auditor.audit_xml(
                    xml_source,
                    platform=platform,
                    screen=resolved_screen,
                    min_impact=min_impact,
                    density=resolved_density,
                    scale=scale,
                    rules=rules,
                )
            else:
                report = auditor.audit_driver(
                    target,
                    screen=screen,
                    min_impact=min_impact,
                    density=density,
                    scale=scale,
                    rules=rules,
                )
        with self._harness._lock:
            self._harness._mobile_a11y_reports.append(report)
        if fail_on_violation and not report.passed:
            ver = self._harness.evaluate()
            raise AccessibilityViolationError(
                self._harness._format_failure_report(ver),
                violations=list(report.violations),
                report=ver,
            )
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
        with self._harness._lock:
            self._harness._auth_matrix_reports.append(report)

        label = name or f"auth_matrix ({len(cases)} case(s), {len(roles)} role(s))"
        if report.passed:
            msg = f"Auth matrix passed ({report.passed_checks}/{report.total_checks} checks)."
        else:
            preview = "; ".join(v.message for v in report.violations[:3])
            msg = (
                f"Auth matrix detected {report.failed_checks}/{report.total_checks} "
                f"BOLA/IDOR violation(s): {preview}"
            )
        self._harness.record_assertion(
            label,
            passed=report.passed,
            message=msg,
            expected={"failed_checks": 0},
            actual={
                "total_checks": report.total_checks,
                "failed_checks": report.failed_checks,
            },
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


__all__ = ["AuditsSubsystem"]
