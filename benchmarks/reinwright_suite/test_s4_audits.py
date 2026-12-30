"""Scenario S4 — Shift-Left Audits (Performance + Accessibility + Security).

Uses Reinwright v1.0.0's built-in deterministic shift-left audit APIs:
- `harness.collect_web_vitals()` + `standard_user` vs `performance_glitch_user` delta
- `harness.audit_a11y(min_impact=A11yImpact.MINOR)` (`axe-core` WCAG 2.0/2.1/2.2 rules)
- `harness.audit_security(check_headers=True, check_cookies=True, check_secrets=True, check_https=True)`

Zero LLM calls. Note: `harness.verify()` intentionally raises `SecurityViolationError` /
`ZeroTrustViolationError` when real SauceDemo security/a11y issues are detected, which
populates `report.html` and `results.sarif` automatically.
"""

from __future__ import annotations

import time
from typing import Any

from reinwright import AssertionHarness
from reinwright.types import A11yImpact


def _login_and_measure_ms(page: Any, username: str) -> float:
    """Log into SauceDemo and return login-click to inventory-rendered latency in ms."""
    page.context.clear_cookies()
    page.goto("https://www.saucedemo.com/", wait_until="networkidle")
    page.locator("#user-name").fill(username)
    page.locator("#password").fill("secret_sauce")
    start = time.perf_counter()
    page.locator("#login-button").click()
    page.wait_for_url("**/inventory.html", timeout=15_000)
    page.get_by_text("Products").wait_for(state="visible", timeout=15_000)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    page.wait_for_load_state("networkidle", timeout=15_000)
    page.wait_for_function(
        "() => Array.from(document.images).every((img) => img.complete)",
        timeout=10_000,
    )
    return elapsed_ms


def test_s4_saucedemo_shift_left_audits(
    reinwright_driver: Any,
    harness: AssertionHarness,
) -> None:
    """S4: Collect Web Vitals, perf glitch delta, WCAG A/AA audit, and security hygiene audit."""
    harness.invariants(
        no_5xx=True,
        no_4xx=True,
        no_page_errors=True,
        no_console_errors=True,
        ignore_http_urls=["events.backtrace.io"],
        ignore_console_patterns=["Permissions policy violation", "401 (Unauthorized)"],
    )

    page = reinwright_driver.page

    # 1. Performance: standard_user vs performance_glitch_user latency + Core Web Vitals
    standard_ms = _login_and_measure_ms(page, "standard_user")
    vitals_standard = harness.collect_web_vitals()

    glitch_ms = _login_and_measure_ms(page, "performance_glitch_user")
    vitals_glitch = harness.collect_web_vitals()

    delta_ms = glitch_ms - standard_ms
    harness.assert_that(
        "performance_glitch_user_latency_delta",
        glitch_ms > standard_ms + 2000.0,
        detail=(
            f"standard_user={standard_ms:.1f}ms, "
            f"performance_glitch_user={glitch_ms:.1f}ms, delta={delta_ms:.1f}ms"
        ),
        expected="glitch_ms > standard_ms + 2000",
        actual={"standard_ms": round(standard_ms, 2), "glitch_ms": round(glitch_ms, 2)},
    )
    harness.check(
        "web_vitals_collected",
        vitals_standard.dom_nodes is not None and vitals_glitch.dom_nodes is not None,
        detail=(
            f"standard(lcp={vitals_standard.lcp_ms}, ttfb={vitals_standard.ttfb_ms}, "
            f"cls={vitals_standard.cls}, dom_nodes={vitals_standard.dom_nodes}); "
            f"glitch(lcp={vitals_glitch.lcp_ms}, ttfb={vitals_glitch.ttfb_ms}, "
            f"dom_nodes={vitals_glitch.dom_nodes})"
        ),
    )

    # 2. Accessibility: deterministic axe-core WCAG 2.0/2.1/2.2 audit (>= 8 rules)
    a11y_report = harness.audit_a11y(min_impact=A11yImpact.MINOR)
    harness.check(
        "a11y_rules_executed",
        len(a11y_report.checked_rules) >= 8,
        detail=f"checked={len(a11y_report.checked_rules)} violations={len(a11y_report.violations)}",
        expected=">=8",
        actual=len(a11y_report.checked_rules),
    )

    # 3. Security Hygiene: headers, cookies, HTTPS/mixed-content, and secret scan
    sec_report = harness.audit_security(
        check_headers=True,
        check_cookies=True,
        check_secrets=True,
        check_https=True,
    )
    missing_headers = [k for k, ok in sec_report.headers_checked.items() if not ok]
    cookie_findings = [f for f in sec_report.findings if f.category == "cookies"]
    secret_findings = [f for f in sec_report.findings if f.category == "secret"]

    harness.check(
        "security_missing_headers_detected",
        len(missing_headers) == 5,
        detail=f"missing_headers={missing_headers}",
        expected=5,
        actual=len(missing_headers),
    )
    harness.check(
        "security_insecure_cookie_detected",
        len(cookie_findings) >= 2,
        detail=f"cookie_findings={[f.rule_id for f in cookie_findings]}",
        expected=">=2 (missing Secure & HttpOnly on session-username)",
        actual=len(cookie_findings),
    )
    harness.check(
        "security_zero_secret_leaks",
        len(secret_findings) == 0,
        detail=f"secrets_scanned={sec_report.secrets_scanned}, leaks={len(secret_findings)}",
        expected=0,
        actual=len(secret_findings),
    )
