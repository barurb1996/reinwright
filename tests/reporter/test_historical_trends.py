"""Tests for Reinwright Historical Trends (flakiness, deltas, CI gates, offline HTML/SVG)."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from reinwright.reporter.summary import save_evidence
from reinwright.reporter.trends import (
    TrendReport,
    compute_trends,
    discover_evidence_files,
    evaluate_trend_gates,
    format_trends_json,
    format_trends_markdown,
    render_trends_html,
)
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AssertionResult,
    ExtractionRecord,
    LoadTestResult,
    StepRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
    VerificationReport,
    WebVitalsReport,
)


def _make_step_with_cost(cost_usd: float) -> StepRecord:
    return StepRecord(
        step_index=1,
        goal="drive flow",
        url_before="http://localhost/app",
        url_after="http://localhost/app/done",
        action=AgentAction(action=ActionType.DONE, reason="finished"),
        outcome=ActionOutcome(success=True),
        token_usage=TokenUsage(prompt_tokens=100, completion_tokens=50, total_tokens=150, cost_usd=cost_usd),
    )


def _make_extraction_with_cost(cost_usd: float) -> ExtractionRecord:
    return ExtractionRecord(
        prompt="extract total",
        schema_name="OrderSummary",
        url="http://localhost/app/done",
        token_usage=TokenUsage(prompt_tokens=40, completion_tokens=10, total_tokens=50, cost_usd=cost_usd),
    )


def _write_four_synthetic_runs(tmp_path: Path) -> list[Path]:
    """Create 4 chronological evidence.json files covering all reliability and metric cases."""
    run_specs = [
        # (filename, stable_dur, stable_cost, p95, lcp, cls, flaky_st, partial_st, zt_passed)
        ("run_01.json", 1000.0, 0.0100, 120.0, 1500.0, 0.050, TestStatus.PASSED, TestStatus.PASSED, True),
        ("run_02.json", 1100.0, 0.0120, 140.0, 1700.0, 0.070, TestStatus.FAILED, TestStatus.PASSED, False),
        ("run_03.json", 1300.0, 0.0150, 165.0, 1950.0, 0.090, TestStatus.PASSED, TestStatus.FAILED, True),
        ("run_04.json", 1500.0, 0.0200, 180.0, 2100.0, 0.125, TestStatus.FAILED, TestStatus.PASSED, False),
    ]

    paths: list[Path] = []
    for idx, (fname, dur, cost, p95, lcp, cls_val, flaky_st, partial_st, zt_passed) in enumerate(run_specs):
        evidences = [
            # 1. Stable passing test with direct token_usage, load_results, and web_vitals
            TestEvidence(
                test_name="test_stable_checkout",
                status=TestStatus.PASSED,
                duration_ms=dur,
                token_usage=TokenUsage(
                    prompt_tokens=500,
                    completion_tokens=200,
                    total_tokens=700,
                    cost_usd=cost,
                ),
                load_results=[LoadTestResult(name="checkout_api", p95_ms=p95, sla_passed=True)],
                web_vitals=[WebVitalsReport(url="http://localhost/checkout", lcp_ms=lcp, cls=cls_val)],
            ),
            # 2. Stable failing test with cost summed from steps + extractions (ev.token_usage=None)
            TestEvidence(
                test_name="test_always_broken",
                status=TestStatus.FAILED,
                duration_ms=500.0,
                steps=[_make_step_with_cost(0.0040)],
                extractions=[_make_extraction_with_cost(0.0010)],
                verification=VerificationReport(
                    passed=False,
                    sla_results=[LoadTestResult(name="broken_sla", p95_ms=300.0 + idx * 25.0, sla_passed=False)],
                ),
            ),
            # 3. Maximally flaky test: PASS -> FAIL -> PASS -> FAIL (flakiness = 1.0)
            TestEvidence(
                test_name="test_flaky_alternating",
                status=flaky_st,
                duration_ms=800.0,
                token_usage=TokenUsage(cost_usd=0.0050),
            ),
            # 4. Partially flaky test: PASS -> PASS -> FAIL -> PASS (flakiness = 2/3)
            TestEvidence(
                test_name="test_partially_flaky",
                status=partial_st,
                duration_ms=900.0,
                token_usage=TokenUsage(cost_usd=0.0050),
            ),
            # 5. Zero-Trust verification override: status=PASSED every run, but verification fails on runs 2 & 4
            TestEvidence(
                test_name="test_zero_trust_override",
                status=TestStatus.PASSED,
                duration_ms=700.0,
                token_usage=TokenUsage(cost_usd=0.0050),
                verification=VerificationReport(
                    passed=zt_passed,
                    assertion_results=[
                        AssertionResult(
                            name="db_state_matches",
                            passed=zt_passed,
                            message="" if zt_passed else "Order row missing despite AI claiming done",
                        )
                    ],
                ),
            ),
            # 6. Test with skipped runs in between passes: PASS -> SKIPPED -> SKIPPED -> PASS (not flaky)
            TestEvidence(
                test_name="test_skipped_middle",
                status=TestStatus.PASSED if idx in (0, 3) else TestStatus.SKIPPED,
                duration_ms=200.0 if idx in (0, 3) else 0.0,
                token_usage=TokenUsage(cost_usd=0.0),
            ),
        ]
        out = save_evidence(evidences, tmp_path / fname)
        paths.append(out)

    return paths


def test_compute_trends_flakiness_deltas_and_zero_trust(tmp_path: Path) -> None:
    paths = _write_four_synthetic_runs(tmp_path)
    report = compute_trends(paths, title="Checkout Historical Trends")

    assert report.title == "Checkout Historical Trends"
    assert report.run_count == 4
    assert len(report.runs) == 4
    assert len(report.tests) == 6

    by_name = {t.test_name: t for t in report.tests}

    # Stable passing test + metric deltas
    stable = by_name["test_stable_checkout"]
    assert stable.runs == 4
    assert stable.passed == 4
    assert stable.failed == 0
    assert stable.skipped == 0
    assert stable.pass_rate == pytest.approx(1.0)
    assert stable.flakiness_score == pytest.approx(0.0)
    assert stable.is_flaky is False
    assert stable.statuses == ["passed", "passed", "passed", "passed"]
    assert stable.first_duration_ms == pytest.approx(1000.0)
    assert stable.latest_duration_ms == pytest.approx(1500.0)
    assert stable.duration_delta_ms == pytest.approx(500.0)
    assert stable.duration_delta_pct == pytest.approx(50.0)
    assert stable.first_cost_usd == pytest.approx(0.0100)
    assert stable.latest_cost_usd == pytest.approx(0.0200)
    assert stable.cost_delta_usd == pytest.approx(0.0100)
    assert stable.cost_delta_pct == pytest.approx(100.0)
    assert stable.first_p95_ms == pytest.approx(120.0)
    assert stable.latest_p95_ms == pytest.approx(180.0)
    assert stable.p95_delta_ms == pytest.approx(60.0)
    assert stable.first_lcp_ms == pytest.approx(1500.0)
    assert stable.latest_lcp_ms == pytest.approx(2100.0)
    assert stable.lcp_delta_ms == pytest.approx(600.0)
    assert stable.first_cls == pytest.approx(0.050)
    assert stable.latest_cls == pytest.approx(0.125)
    assert stable.cls_delta == pytest.approx(0.075)

    # Stable failing test + summed step/extraction cost + verification.sla_results p95
    broken = by_name["test_always_broken"]
    assert broken.pass_rate == pytest.approx(0.0)
    assert broken.flakiness_score == pytest.approx(0.0)
    assert broken.is_flaky is False
    assert broken.first_cost_usd == pytest.approx(0.0050)
    assert broken.latest_cost_usd == pytest.approx(0.0050)
    assert broken.cost_delta_usd == pytest.approx(0.0)
    assert broken.first_p95_ms == pytest.approx(300.0)
    assert broken.latest_p95_ms == pytest.approx(375.0)
    assert broken.p95_delta_ms == pytest.approx(75.0)

    # Maximally flaky: PASS -> FAIL -> PASS -> FAIL
    flaky = by_name["test_flaky_alternating"]
    assert flaky.statuses == ["passed", "failed", "passed", "failed"]
    assert flaky.pass_rate == pytest.approx(0.5)
    assert flaky.flakiness_score == pytest.approx(1.0)
    assert flaky.is_flaky is True

    # Partially flaky: PASS -> PASS -> FAIL -> PASS
    partial = by_name["test_partially_flaky"]
    assert partial.statuses == ["passed", "passed", "failed", "passed"]
    assert partial.pass_rate == pytest.approx(0.75)
    assert partial.flakiness_score == pytest.approx(2.0 / 3.0)
    assert partial.is_flaky is True

    # Zero-Trust verification failure must override status=PASSED
    zt = by_name["test_zero_trust_override"]
    assert zt.statuses == ["passed", "failed", "passed", "failed"]
    assert zt.passed == 2
    assert zt.failed == 2
    assert zt.pass_rate == pytest.approx(0.5)
    assert zt.flakiness_score == pytest.approx(1.0)
    assert zt.is_flaky is True

    # Skipped runs ignored for flakiness & pass rate
    skipped = by_name["test_skipped_middle"]
    assert skipped.statuses == ["passed", "skipped", "skipped", "passed"]
    assert skipped.passed == 2
    assert skipped.skipped == 2
    assert skipped.pass_rate == pytest.approx(1.0)
    assert skipped.flakiness_score == pytest.approx(0.0)
    assert skipped.is_flaky is False

    # Flaky tests list sorted by descending flakiness score
    assert set(report.flaky_tests) == {
        "test_flaky_alternating",
        "test_zero_trust_override",
        "test_partially_flaky",
    }
    assert report.flaky_tests[-1] == "test_partially_flaky"

    # Run-level cost increase: run 1 = 0.010 + 0.005*4 = 0.030; run 4 = 0.020 + 0.005*4 = 0.040 -> +33.333%
    assert report.first_total_cost_usd == pytest.approx(0.030)
    assert report.latest_total_cost_usd == pytest.approx(0.040)
    assert report.cost_delta_usd == pytest.approx(0.010)
    assert report.cost_increase_pct == pytest.approx((0.010 / 0.030) * 100.0)


def test_discover_evidence_files_directory_and_explicit_order(tmp_path: Path) -> None:
    nested = tmp_path / "history"
    (nested / "b_dir").mkdir(parents=True)
    (nested / "a_dir").mkdir(parents=True)
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)

    f_b = save_evidence(
        [TestEvidence(test_name="t1", started_at=t0)],
        nested / "b_dir" / "02.json",
    )
    f_a = save_evidence(
        [TestEvidence(test_name="t1", started_at=t0 + timedelta(minutes=1))],
        nested / "a_dir" / "01.json",
    )
    f_root = save_evidence(
        [TestEvidence(test_name="t1", started_at=t0 + timedelta(minutes=2))],
        nested / "00_root.json",
    )
    (nested / "ignore.txt").write_text("not json", encoding="utf-8")

    # Directory expansion is sorted chronologically by started_at (not lexicographical path)
    from_dir = discover_evidence_files([nested])
    assert [p.resolve() for p in from_dir] == [f_b, f_a, f_root]

    # Explicit file order is preserved verbatim (even reverse chronological)
    explicit = discover_evidence_files([f_root, f_b, f_a])
    assert [p.resolve() for p in explicit] == [f_root, f_b, f_a]

    # Missing path raises FileNotFoundError
    with pytest.raises(FileNotFoundError):
        discover_evidence_files([tmp_path / "does_not_exist.json"])


def test_evaluate_trend_gates_pass_and_fail(tmp_path: Path) -> None:
    # 1. Stable + low cost increase -> gates pass
    r1 = save_evidence(
        [TestEvidence(test_name="test_clean", status=TestStatus.PASSED, token_usage=TokenUsage(cost_usd=0.010))],
        tmp_path / "clean_1.json",
    )
    r2 = save_evidence(
        [TestEvidence(test_name="test_clean", status=TestStatus.PASSED, token_usage=TokenUsage(cost_usd=0.011))],
        tmp_path / "clean_2.json",
    )
    clean_report = compute_trends([r1, r2])
    assert evaluate_trend_gates(clean_report, fail_on_flaky=True, max_cost_increase_pct=15.0) == []

    # Cost gate fails when threshold is tighter (10% increase > 5% max)
    cost_only_failures = evaluate_trend_gates(clean_report, fail_on_flaky=True, max_cost_increase_pct=5.0)
    assert len(cost_only_failures) == 1
    assert "cost" in cost_only_failures[0].lower()

    # 2. Flaky + large cost jump -> both gates fail
    noisy_paths = _write_four_synthetic_runs(tmp_path / "noisy")
    noisy_report = compute_trends(noisy_paths)

    flaky_failures = evaluate_trend_gates(noisy_report, fail_on_flaky=True)
    assert len(flaky_failures) == 1
    assert "test_flaky_alternating" in flaky_failures[0]
    assert "test_partially_flaky" in flaky_failures[0]

    both_failures = evaluate_trend_gates(noisy_report, fail_on_flaky=True, max_cost_increase_pct=20.0)
    assert len(both_failures) == 2

    # Gates disabled -> always passes
    assert evaluate_trend_gates(noisy_report) == []


def test_cost_increase_pct_zero_edge_cases(tmp_path: Path) -> None:
    z1 = save_evidence([TestEvidence(test_name="t_zero", token_usage=TokenUsage(cost_usd=0.0))], tmp_path / "z1.json")
    z2 = save_evidence([TestEvidence(test_name="t_zero", token_usage=TokenUsage(cost_usd=0.0))], tmp_path / "z2.json")
    nonzero = save_evidence(
        [TestEvidence(test_name="t_zero", token_usage=TokenUsage(cost_usd=0.025))],
        tmp_path / "z3.json",
    )

    both_zero = compute_trends([z1, z2])
    assert both_zero.cost_increase_pct == pytest.approx(0.0)

    zero_to_pos = compute_trends([z1, nonzero])
    assert zero_to_pos.cost_increase_pct == pytest.approx(100.0)

    empty = compute_trends([])
    assert empty.run_count == 0
    assert empty.cost_increase_pct is None


def test_format_markdown_json_and_offline_html_with_xss_escaping(tmp_path: Path) -> None:
    xss_name = '<script>alert("xss")</script> & "test"'
    xss_title = 'Trends <img src=x onerror="alert(1)">'
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)

    p1 = save_evidence(
        [
            TestEvidence(
                test_name=xss_name,
                status=TestStatus.PASSED,
                started_at=t0,
                duration_ms=400.0,
                token_usage=TokenUsage(cost_usd=0.010),
                load_results=[LoadTestResult(name="api", p95_ms=100.0)],
                web_vitals=[WebVitalsReport(lcp_ms=1200.0, cls=0.04)],
            )
        ],
        tmp_path / "run_1.json",
    )
    p2 = save_evidence(
        [
            TestEvidence(
                test_name=xss_name,
                status=TestStatus.FAILED,
                started_at=t0 + timedelta(hours=1),
                duration_ms=500.0,
                token_usage=TokenUsage(cost_usd=0.015),
                load_results=[LoadTestResult(name="api", p95_ms=125.0)],
                web_vitals=[WebVitalsReport(lcp_ms=1500.0, cls=0.08)],
            )
        ],
        tmp_path / "run_2.json",
    )
    p3 = save_evidence(
        [
            TestEvidence(
                test_name=xss_name,
                status=TestStatus.PASSED,
                started_at=t0 + timedelta(hours=2),
                duration_ms=600.0,
                token_usage=TokenUsage(cost_usd=0.020),
                load_results=[LoadTestResult(name="api", p95_ms=150.0)],
                web_vitals=[WebVitalsReport(lcp_ms=1800.0, cls=0.11)],
            )
        ],
        tmp_path / "run_3.json",
    )

    report = compute_trends([p1, p2, p3], title=xss_title)

    # Markdown formatting
    md = format_trends_markdown(report)
    assert f"# {xss_title}" in md
    assert "| Test | Runs | Pass Rate | Flakiness | Duration Δ | Cost Δ | p95 Δ | LCP / CLS Δ |" in md
    assert "## Flaky Tests" in md
    assert "+200ms (+50.0%)" in md
    assert "+50ms" in md
    assert "LCP +600ms / CLS +0.070" in md

    # JSON round-trip
    raw_json = format_trends_json(report)
    parsed = json.loads(raw_json)
    assert parsed["run_count"] == 3
    round_tripped = TrendReport.model_validate_json(raw_json)
    assert round_tripped == report

    # Offline HTML5 + Inline SVG + XSS protection
    html_out = render_trends_html(report)
    assert "<!DOCTYPE html>" in html_out
    assert "<svg " in html_out
    assert html_out.count("<svg ") >= 2

    # Zero external CDN / remote script or link tags
    assert not re.search(r"<(script|link|img)[^>]+https?://", html_out, flags=re.IGNORECASE)
    assert "http://" not in html_out
    assert "https://" not in html_out

    # Raw XSS payloads must never appear unescaped in HTML or SVG
    assert "<script>alert" not in html_out
    assert "<img src=x" not in html_out
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_out
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in html_out
