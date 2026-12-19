"""Real headless Chromium E2E tests for A11Y_AUDIT_JS and WEB_VITALS_JS."""

from __future__ import annotations

import pytest
from playwright.sync_api import Page

from reinwright.audits.a11y import A11Y_AUDIT_JS, run_a11y_audit
from reinwright.perf.web_vitals import WEB_VITALS_JS, collect_web_vitals
from reinwright.types import A11yImpact

pytestmark = pytest.mark.browser


@pytest.mark.browser
def test_real_a11y_audit_js_and_wrapper_detect_all_defects(
    browser_page: Page,
    local_test_server: str,
) -> None:
    """Verify A11Y_AUDIT_JS and run_a11y_audit detect light DOM, Shadow DOM, and iframe defects."""
    url = f"{local_test_server}/a11y-defects"
    browser_page.goto(url, wait_until="load")
    # Ensure child iframe has finished loading its DOM before auditing.
    browser_page.wait_for_function(
        """() => {
            const frame = document.getElementById('child-a11y-frame');
            return Boolean(
                frame &&
                frame.contentDocument &&
                frame.contentDocument.readyState === 'complete' &&
                frame.contentDocument.getElementById('iframe-missing-alt')
            );
        }"""
    )

    # 1. Execute A11Y_AUDIT_JS directly in real Chromium
    raw_eval = browser_page.evaluate(A11Y_AUDIT_JS)
    assert isinstance(raw_eval, dict)
    assert raw_eval["url"] == url
    raw_findings = raw_eval["findings"]
    assert isinstance(raw_findings, list) and len(raw_findings) > 0

    raw_by_rule: dict[str, list[dict[str, str]]] = {}
    for finding in raw_findings:
        raw_by_rule.setdefault(finding["rule_id"], []).append(finding)

    # Light DOM: missing img-alt
    assert "img-alt" in raw_by_rule
    assert any(
        "#missing-alt-img" in f["selector"] and "shadow-root" not in f["selector"]
        for f in raw_by_rule["img-alt"]
    )

    # Light DOM: low color-contrast
    assert "color-contrast" in raw_by_rule
    assert any(
        "#low-contrast-text" in f["selector"] and "shadow-root" not in f["selector"]
        for f in raw_by_rule["color-contrast"]
    )

    # Light DOM: aria-hidden="true" containing focusable element
    assert "aria-hidden-focus" in raw_by_rule
    assert any("#hidden-focus-btn" in f["selector"] for f in raw_by_rule["aria-hidden-focus"])

    # Open Shadow DOM violations
    shadow_findings = [f for f in raw_findings if ">> shadow-root" in f["selector"]]
    shadow_rules = {f["rule_id"] for f in shadow_findings}
    assert {"img-alt", "button-name", "color-contrast"}.issubset(shadow_rules)

    # Same-origin iframe violations traversed directly by A11Y_AUDIT_JS
    iframe_findings = [f for f in raw_findings if ">>>" in f["selector"]]
    iframe_rules = {f["rule_id"] for f in iframe_findings}
    assert {"img-alt", "button-name", "color-contrast"}.issubset(iframe_rules)

    # 2. Execute Python wrapper run_a11y_audit(page) with default axe-core engine
    report = run_a11y_audit(browser_page, min_impact=A11yImpact.SERIOUS)
    assert report.passed is False
    assert report.url == url

    report_rules = {v.rule_id for v in report.violations}
    assert {"image-alt", "color-contrast", "aria-hidden-focus", "button-name"}.issubset(
        report_rules
    )
    assert any(">>>" in v.selector for v in report.violations)

    # 3. Also verify opt-in minimal engine wrapper parity
    minimal_report = run_a11y_audit(
        browser_page, min_impact=A11yImpact.SERIOUS, engine="minimal"
    )
    assert minimal_report.passed is False
    minimal_rules = {v.rule_id for v in minimal_report.violations}
    assert {"img-alt", "color-contrast", "aria-hidden-focus", "button-name"}.issubset(
        minimal_rules
    )
    assert any(">> shadow-root" in v.selector for v in minimal_report.violations)
    assert any(">>>" in v.selector for v in minimal_report.violations)


@pytest.mark.browser
def test_real_a11y_audit_passes_on_accessible_page(
    browser_page: Page,
    local_test_server: str,
) -> None:
    """Verify run_a11y_audit reports zero serious/critical violations on an accessible page."""
    url = f"{local_test_server}/a11y-clean"
    browser_page.goto(url, wait_until="load")

    report = run_a11y_audit(browser_page, min_impact=A11yImpact.SERIOUS)
    assert report.url == url
    assert report.passed is True
    assert report.violations == []


@pytest.mark.browser
def test_real_web_vitals_js_and_collect_web_vitals(
    browser_page: Page,
    local_test_server: str,
) -> None:
    """Verify WEB_VITALS_JS and collect_web_vitals measure real CLS, LCP, and TTFB in Chromium."""
    url = f"{local_test_server}/vitals"
    browser_page.goto(url, wait_until="load")

    # Wait until the deterministic post-paint banner injection has completed its layout shift.
    browser_page.wait_for_function("() => window.__clsShiftDone === true", timeout=5_000)

    # 1. Direct JS execution of WEB_VITALS_JS
    raw_vitals = browser_page.evaluate(WEB_VITALS_JS)
    assert isinstance(raw_vitals, dict)
    assert raw_vitals["url"] == url
    assert raw_vitals["cls"] is not None and raw_vitals["cls"] > 0.0
    assert raw_vitals["lcp_ms"] is not None and raw_vitals["lcp_ms"] > 0.0
    assert raw_vitals["ttfb_ms"] is not None and raw_vitals["ttfb_ms"] > 0.0
    assert raw_vitals["dom_nodes"] is not None and raw_vitals["dom_nodes"] >= 5

    # 2. Python wrapper API collect_web_vitals(page)
    report = collect_web_vitals(browser_page)
    assert report.url == url
    assert report.cls is not None and report.cls > 0.0
    assert report.lcp_ms is not None and report.lcp_ms > 0.0
    assert report.ttfb_ms is not None and report.ttfb_ms >= 10.0
    assert report.fcp_ms is not None and report.fcp_ms > 0.0
    assert report.dom_nodes is not None and report.dom_nodes >= 5
    assert report.transfer_kb is not None and report.transfer_kb > 0.0
