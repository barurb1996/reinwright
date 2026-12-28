"""Drop-In Zero-Trust for Existing Playwright Suites ($0.00 / 0 LLM Calls).

Shows how to add Reinwright's deterministic Zero-Trust invariants (HTTP 5xx,
uncaught `pageerror`, `console.error`), Core Web Vitals, WCAG 2.1 A11y audits,
security hygiene audits, and HTML5/JUnit/SARIF evidence reporting to existing
Playwright tests in 1-3 lines — with ZERO LLM API keys and `$0.00` token cost.

Two drop-in patterns:
- Pattern A (`harness.attach(page)`): Keep your existing `page` (from
  `pytest-playwright`, a custom fixture, or `sync_playwright()`) and attach
  Reinwright in one line. Reinwright never closes your page/context/browser.
- Pattern B (`zero_trust_page` fixture): Replace `page` with `zero_trust_page`
  (reuses an existing `page` fixture automatically if defined, or launches a
  standalone Playwright browser cleanly).

Run with zero LLM API keys:
    pytest examples/dropin_playwright_zero_trust.py \\
        --reinwright-report-dir=.reinwright-report \\
        --reinwright-junit=.reinwright-report/junit.xml \\
        --reinwright-sarif=.reinwright-report/results.sarif
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from playwright.sync_api import sync_playwright

from reinwright import AssertionHarness
from reinwright.types import A11yImpact

if TYPE_CHECKING:
    from playwright.sync_api import Page


def test_pattern_a_attach_existing_playwright_page(harness: AssertionHarness) -> None:
    """Pattern A: Add `harness.attach(page)` to any existing Playwright test.

    If you already use `pytest-playwright`, inject `(page: Page, harness: AssertionHarness)`
    directly and call `harness.attach(page)` as your first line.
    """
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        page = browser.new_page()
        try:
            # 1-line drop-in Zero-Trust attachment ($0.00 / 0 LLM calls)
            harness.attach(page).invariants(
                no_5xx=True,
                no_page_errors=True,
                no_console_errors=True,
                max_lcp_ms=2500.0,
            )

            page.goto("https://demo.playwright.dev/todomvc/")
            page.get_by_placeholder("What needs to be done?").fill("Ship Zero-Trust QA")
            page.get_by_placeholder("What needs to be done?").press("Enter")

            # Deterministic checks + Shift-Left audits (all at $0.00 LLM cost)
            assert harness.expect_url("todomvc").passed
            assert harness.expect_text("Ship Zero-Trust QA").passed
            vitals = harness.collect_web_vitals()
            a11y = harness.audit_a11y(min_impact=A11yImpact.SERIOUS)
            security = harness.audit_security(check_headers=False)

            assert vitals.dom_nodes is not None and vitals.dom_nodes > 0
            assert a11y.checked_rules
            assert security.secrets_scanned >= 0
            assert harness.token_usage is None  # $0.00 / 0 LLM calls guaranteed

            # Detaching removes Reinwright listeners without closing `page`
            assert harness.playwright_bridge is not None
            harness.playwright_bridge.detach()
        finally:
            browser.close()


def test_pattern_b_zero_trust_page_fixture(
    zero_trust_page: Page,
    harness: AssertionHarness,
) -> None:
    """Pattern B: Use `zero_trust_page` + `harness` for instant Zero-Trust + reports.

    Zero-Trust verification runs automatically at test completion, and session
    reports (HTML, JUnit XML, SARIF 2.1.0) are emitted with `$0.00` LLM cost.
    """
    harness.invariants(
        no_5xx=True,
        no_page_errors=True,
        no_console_errors=True,
    )

    zero_trust_page.goto("https://demo.playwright.dev/todomvc/")
    zero_trust_page.get_by_placeholder("What needs to be done?").fill("Verify zero LLM cost")
    zero_trust_page.get_by_placeholder("What needs to be done?").press("Enter")

    assert harness.expect_url("todomvc").passed
    assert harness.expect_text("Verify zero LLM cost").passed
    harness.collect_web_vitals()
    harness.audit_a11y(min_impact=A11yImpact.SERIOUS)
    harness.audit_security(check_headers=False)
    assert harness.token_usage is None  # $0.00 / 0 LLM calls guaranteed
