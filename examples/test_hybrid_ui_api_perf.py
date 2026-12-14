"""Example: Hybrid UI + API + Replay Cache + Performance SLA + A11y & Security Audits.

Demonstrates Reinwright v1.0.0's full 6-pillar workflow in a single test:
1. API seed via `ReinwrightAPIClient` (with `bearer_auth` redaction).
2. Selector-free UI driving via `AIDriver` (supports `--reinwright-cache=record|replay|heal`).
3. Visual regression check via `harness.expect_visual_match(...)`.
4. Core Web Vitals (`collect_web_vitals`) + AI-to-Load Bridge (`run_load_test` + `SLABudget`).
5. Shift-left guardrails: WCAG 2.1 Level A/AA (`audit_a11y`) & security hygiene (`audit_security`).
6. Unified HTML5 v2, JUnit XML, and SARIF 2.1.0 reporting.

Run with:
    pytest examples/test_hybrid_ui_api_perf.py \\
        --reinwright-api-base-url=https://shop.example.com \\
        --reinwright-provider=openai \\
        --reinwright-cache=record \\
        --reinwright-update-baselines \\
        --reinwright-junit=.reinwright-report/junit.xml \\
        --reinwright-sarif=.reinwright-report/results.sarif
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from reinwright import (
    A11yImpact,
    AIDriver,
    AssertionHarness,
    LoadProfile,
    LoadTestConfig,
    MaskRegion,
    ReinwrightAPIClient,
    SLABudget,
)
from reinwright.api import bearer_auth


class CartOverview(BaseModel):
    """Typed UI readout validated by Pydantic v2."""

    item_count: int = Field(ge=1)
    total: float = Field(gt=0)


def test_hybrid_checkout_ui_api_perf_and_audits(
    api: ReinwrightAPIClient,
    ai: AIDriver,
    harness: AssertionHarness,
) -> None:
    """Seed state via API, drive UI, enforce Web Vitals/Load SLA, and run A11y/Security audits."""
    # 1. Configure deterministic Zero-Trust invariants across all pillars
    harness.invariants(
        no_console_errors=True,
        no_page_errors=True,
        no_5xx=True,
        max_llm_cost_usd=0.05,
        max_lcp_ms=2500.0,
        max_cls=0.10,
        max_ttfb_ms=600.0,
        no_a11y_violations=True,
        a11y_min_impact=A11yImpact.SERIOUS,
        require_security_headers=True,
        no_secret_leaks=True,
        https_only=True,
        secure_cookies=True,
    )

    # 2. Seed test data deterministically via API (zero UI setup flakiness)
    seed_resp = api.post(
        "/api/test-sessions",
        headers=bearer_auth("e2e-seed-token"),
        json={"preset": "cart_with_keyboard"},
    )
    seed_resp.expect_status(201).expect_json_path("session_id", exists=True)
    session_id = seed_resp.json()["session_id"]

    # 3. AI drives the checkout UI without CSS/XPath selectors (cached in RECORD/REPLAY/HEAL)
    result = ai.achieve(
        f"Open https://shop.example.com/cart?session={session_id} and proceed to checkout."
    )
    assert result.completed

    overview = ai.read("Extract the item count and order total from checkout.", CartOverview)
    assert overview.item_count >= 1

    # 4. Deterministic visual regression diff with dynamic timestamp region masked
    visual = harness.expect_visual_match(
        "checkout_overview",
        threshold=0.01,
        mask_regions=[MaskRegion(x=0, y=0, width=220, height=40)],
    )
    assert visual.passed

    # 5. Collect Core Web Vitals & run bridged Load Test against SLA budget
    vitals = harness.collect_web_vitals()
    assert vitals.lcp_ms is None or vitals.lcp_ms <= 2500.0

    load_result = harness.run_load_test(
        config=LoadTestConfig(
            profile=LoadProfile.CONSTANT_VUS,
            vus=4,
            duration_s=2.0,
        ),
        sla=SLABudget(max_p95_ms=500.0, max_error_rate=0.01, min_rps=5.0),
        name="checkout_api_sla",
        url_filter=r"/api/",
    )
    assert load_result.sla_passed

    # 6. Shift-left Accessibility (WCAG 2.1 A/AA) & Security Hygiene audits
    a11y_report = harness.audit_a11y(min_impact=A11yImpact.SERIOUS)
    assert a11y_report.passed

    sec_report = harness.audit_security(check_https=True)
    assert sec_report.passed

    # 7. Final deterministic Zero-Trust verification (also runs on teardown)
    harness.expect_url("/checkout")
    harness.verify()
