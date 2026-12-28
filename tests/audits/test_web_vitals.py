"""100% offline tests for `reinwright.audits.web_vitals` (Core Web Vitals & budgets)."""

from __future__ import annotations

import pytest

from reinwright.audits.web_vitals import (
    WEB_VITALS_JS,
    WebVitalsSLAResult,
    collect_web_vitals,
    compute_cls_session_window,
    compute_inp_p98,
    compute_ttfb_ms,
    evaluate_web_vitals,
    parse_web_vitals,
)
from reinwright.exceptions import ReinwrightError
from reinwright.harness.evaluator import ZeroTrustEvaluator
from reinwright.types import InvariantConfig, WebVitalsReport
from tests.fakes import FakeDriverWrapper, FakePage, PrivatePageDriverWrapper


def test_parse_and_collect_web_vitals() -> None:
    assert "largest-contentful-paint" in WEB_VITALS_JS
    assert "layout-shift" in WEB_VITALS_JS
    assert "first-contentful-paint" in WEB_VITALS_JS

    parsed = parse_web_vitals(
        {
            "url": "https://app.test/home",
            "lcp_ms": 1420.5,
            "cls": 0.04,
            "inp_ms": 88,
            "fcp_ms": 710.2,
            "ttfb_ms": 120.0,
            "dom_nodes": 340,
            "js_heap_mb": 14.25,
            "transfer_kb": 512.8,
        }
    )
    assert parsed.url == "https://app.test/home"
    assert parsed.lcp_ms == 1420.5
    assert parsed.cls == 0.04
    assert parsed.inp_ms == 88.0
    assert parsed.fcp_ms == 710.2
    assert parsed.ttfb_ms == 120.0
    assert parsed.dom_nodes == 340
    assert parsed.js_heap_mb == 14.25
    assert parsed.transfer_kb == 512.8

    # Invalid / NaN / bool values safely become None; alias keys work
    sanitized = parse_web_vitals(
        {
            "lcp": "950.5",
            "cls": float("nan"),
            "dom_nodes": True,
            "ttfb": float("inf"),
        },
        url="https://override.test/",
    )
    assert sanitized.url == "https://override.test/"
    assert sanitized.lcp_ms == 950.5
    assert sanitized.cls is None
    assert sanitized.dom_nodes is None
    assert sanitized.ttfb_ms is None

    # collect_web_vitals with Page, Driver(.page), and Driver(._page)
    page = FakePage(
        eval_result={"lcp_ms": 800.0, "cls": 0.01, "dom_nodes": 55},
        url="https://app.test/dashboard",
    )
    r1 = collect_web_vitals(page)
    assert r1.url == "https://app.test/dashboard"
    assert r1.lcp_ms == 800.0
    assert page.evaluated_scripts == [WEB_VITALS_JS]

    driver = FakeDriverWrapper(
        FakePage(eval_result={"ttfb_ms": 45.0}, url=""), url="https://app.test/driver"
    )
    r2 = collect_web_vitals(driver)
    assert r2.url == "https://app.test/driver"
    assert r2.ttfb_ms == 45.0

    priv_driver = PrivatePageDriverWrapper(
        FakePage(
            eval_result={"fcp_ms": 300.0, "url": "https://priv.test"},
            url="https://app.test/dashboard",
        )
    )
    r3 = collect_web_vitals(priv_driver)
    assert r3.url == "https://priv.test"
    assert r3.fcp_ms == 300.0

    with pytest.raises(ReinwrightError):
        collect_web_vitals(object())


class TestWebVitalsHardening:
    def test_cls_session_window_returns_zero_when_observed_with_no_shifts(self) -> None:
        assert compute_cls_session_window([], observed=True) == 0.0
        assert compute_cls_session_window([], observed=False) is None

        recent_only = [
            {"startTime": 100.0, "value": 0.25, "hadRecentInput": True},
            {"startTime": 200.0, "value": 0.15, "hadRecentInput": True},
        ]
        assert compute_cls_session_window(recent_only, observed=True) == 0.0

        report = parse_web_vitals({"cls": 0, "ttfb_ms": 0}, url="https://app.test/")
        assert report.cls == 0.0
        assert report.ttfb_ms == 0.0

    def test_cls_session_window_respects_1s_gap_and_5s_max_window(self) -> None:
        entries_gap_split = [
            {"startTime": 2800.0, "value": 0.06, "hadRecentInput": False},
            {"startTime": 100.0, "value": 0.04, "hadRecentInput": False},
            {"startTime": 2000.0, "value": 0.12, "hadRecentInput": False},
            {"startTime": 600.0, "value": 0.05, "hadRecentInput": False},
        ]
        assert compute_cls_session_window(entries_gap_split) == pytest.approx(0.18)

        entries_5s_split = [
            {"startTime": i * 900.0, "value": 0.05, "hadRecentInput": False} for i in range(7)
        ]
        assert compute_cls_session_window(entries_5s_split) == pytest.approx(0.30)

    def test_inp_interaction_id_grouping_and_p98_calculation(self) -> None:
        grouped = [
            {"interactionId": 1, "duration": 40},
            {"interactionId": 1, "duration": 120},
            {"interactionId": 1, "duration": 30},
            {"interactionId": 2, "duration": 80},
            {"interactionId": 0, "duration": 999},
        ]
        assert compute_inp_p98(grouped) == 120.0

        fifty = [{"interactionId": i + 1, "duration": float((i + 1) * 10)} for i in range(50)]
        assert compute_inp_p98(fifty) == 490.0

        hundred = [{"interactionId": i + 1, "duration": float(i + 1)} for i in range(100)]
        assert compute_inp_p98(hundred) == 98.0

        fallback = compute_inp_p98([], first_input_entries=[{"startTime": 100, "processingStart": 135}])
        assert fallback == 35.0
        assert compute_inp_p98([], first_input_entries=[{"duration": 64}]) == 64.0

    def test_ttfb_uses_response_start_minus_activation_start_clamped(self) -> None:
        assert compute_ttfb_ms({"responseStart": 145.5, "activationStart": 0}) == pytest.approx(145.5)
        assert compute_ttfb_ms({"responseStart": 450.0, "activationStart": 300.0}) == pytest.approx(
            150.0
        )
        assert compute_ttfb_ms({"responseStart": 100.0, "activationStart": 250.0}) == 0.0
        assert compute_ttfb_ms({}) is None
        assert compute_ttfb_ms(None) is None

    def test_web_vitals_js_contains_w3c_cls_inp_and_ttfb_mechanics(self) -> None:
        assert "durationThreshold: 16" in WEB_VITALS_JS
        assert "interactionsById" in WEB_VITALS_JS
        assert "Math.floor(durationsDesc.length / 50)" in WEB_VITALS_JS
        assert "activationStart" in WEB_VITALS_JS
        assert "Math.max(0, nav.responseStart - activationStart)" in WEB_VITALS_JS
        assert "ts - lastEntryTime <= 1000" in WEB_VITALS_JS
        assert "ts - firstEntryTime <= 5000" in WEB_VITALS_JS

    def test_evaluate_web_vitals_sla_helper(self) -> None:
        good = WebVitalsReport(
            url="https://app.test/",
            lcp_ms=1400.0,
            cls=0.04,
            inp_ms=90.0,
            ttfb_ms=220.0,
        )
        ok_res = evaluate_web_vitals(good)
        assert isinstance(ok_res, WebVitalsSLAResult)
        assert ok_res.passed is True
        assert ok_res.violations == []

        bad = WebVitalsReport(
            url="https://app.test/slow",
            lcp_ms=3200.0,
            cls=0.28,
            inp_ms=350.0,
            ttfb_ms=1100.0,
        )
        bad_res = evaluate_web_vitals(bad)
        assert bad_res.passed is False
        assert len(bad_res.violations) == 4
        joined = " | ".join(bad_res.violations)
        assert "lcp_ms" in joined
        assert "cls" in joined
        assert "inp_ms" in joined
        assert "ttfb_ms" in joined

        partial = WebVitalsReport(url="https://app.test/partial", lcp_ms=1000.0, cls=0.0)
        assert evaluate_web_vitals(partial).passed is True
        strict_partial = evaluate_web_vitals(partial, require_metrics=True)
        assert strict_partial.passed is False
        assert len(strict_partial.violations) == 2

        relaxed = evaluate_web_vitals(
            bad, max_lcp_ms=None, max_cls=None, max_inp_ms=None, max_ttfb_ms=1500.0
        )
        assert relaxed.passed is True

    def test_zero_trust_evaluator_missing_telemetry_web_vitals_review_focus_3(self) -> None:
        evaluator = ZeroTrustEvaluator()
        inv = InvariantConfig(max_lcp_ms=2500.0)

        # 0 reports with an active Web Vitals budget -> fail closed
        missing = evaluator.evaluate(
            invariants=inv,
            network_records=[],
            network_rules=[],
            console_errors=[],
            page_errors=[],
            steps=[],
            assertions=[],
            web_vitals=[],
        )
        assert missing.passed is False
        assert any(
            v.rule == "missing_telemetry:web_vitals" for v in missing.invariant_violations
        )

        # Collected report with lcp_ms=1200 and inp_ms=None -> passes cleanly
        collected = evaluator.evaluate(
            invariants=inv,
            network_records=[],
            network_rules=[],
            console_errors=[],
            page_errors=[],
            steps=[],
            assertions=[],
            web_vitals=[WebVitalsReport(url="https://app.test/", lcp_ms=1200.0, inp_ms=None)],
        )
        assert collected.passed is True
        assert collected.invariant_violations == []

        # Collected report with None metrics never triggers missing_telemetry:web_vitals
        partial = evaluator.evaluate(
            invariants=inv,
            network_records=[],
            network_rules=[],
            console_errors=[],
            page_errors=[],
            steps=[],
            assertions=[],
            web_vitals=[WebVitalsReport(url="https://app.test/", lcp_ms=None, inp_ms=None)],
        )
        assert partial.passed is True
        assert not any(
            v.rule == "missing_telemetry:web_vitals" for v in partial.invariant_violations
        )
