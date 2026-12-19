"""100% offline hardening tests for `reinwright.perf` (Web Vitals, LoadRunner, SLA, Journey)."""

from __future__ import annotations

import threading
import time

import httpx
import pytest

from reinwright.perf import (
    DEFAULT_EXPECTED_STATUSES,
    WEB_VITALS_JS,
    LoadRunner,
    SLAGate,
    WebVitalsSLAResult,
    compare_perf_baselines,
    compute_cls_session_window,
    compute_inp_p98,
    compute_ttfb_ms,
    evaluate_web_vitals,
    parse_web_vitals,
    records_to_load_targets,
)
from reinwright.types import (
    LoadProfile,
    LoadTarget,
    LoadTestConfig,
    LoadTestResult,
    NetworkRecord,
    SLABudget,
    WebVitalsReport,
)

# ===========================================================================
# 1. Performance: Web Vitals (CLS session window, INP p98, TTFB)
# ===========================================================================


class TestWebVitalsHardening:
    def test_cls_session_window_returns_zero_when_observed_with_no_shifts(self) -> None:
        assert compute_cls_session_window([], observed=True) == 0.0
        assert compute_cls_session_window([], observed=False) is None

        # Shifts with hadRecentInput=True are excluded and yield 0.0
        recent_only = [
            {"startTime": 100.0, "value": 0.25, "hadRecentInput": True},
            {"startTime": 200.0, "value": 0.15, "hadRecentInput": True},
        ]
        assert compute_cls_session_window(recent_only, observed=True) == 0.0

        # parse_web_vitals preserves 0.0 (not None)
        report = parse_web_vitals({"cls": 0, "ttfb_ms": 0}, url="https://app.test/")
        assert report.cls == 0.0
        assert report.ttfb_ms == 0.0

    def test_cls_session_window_respects_1s_gap_and_5s_max_window(self) -> None:
        # Session 1: t=100 (0.04) + t=600 (0.05) = 0.09 (gap 500ms <= 1000ms)
        # Gap > 1000ms -> Session 2: t=2000 (0.12) + t=2800 (0.06) = 0.18
        # Total would be 0.27, but W3C CLS is max session = 0.18
        entries_gap_split = [
            {"startTime": 2800.0, "value": 0.06, "hadRecentInput": False},  # out of order
            {"startTime": 100.0, "value": 0.04, "hadRecentInput": False},
            {"startTime": 2000.0, "value": 0.12, "hadRecentInput": False},
            {"startTime": 600.0, "value": 0.05, "hadRecentInput": False},
        ]
        assert compute_cls_session_window(entries_gap_split) == pytest.approx(0.18)

        # Max 5s window: continuous shifts every 900ms for 7 entries (t=0..5400)
        # Window 1: t=0, 900, 1800, 2700, 3600, 4500 -> 6 * 0.05 = 0.30 (span 4500 <= 5000)
        # t=5400 exceeds 5000ms from first entry (t=0), starting Window 2: 0.05
        entries_5s_split = [
            {"startTime": i * 900.0, "value": 0.05, "hadRecentInput": False} for i in range(7)
        ]
        assert compute_cls_session_window(entries_5s_split) == pytest.approx(0.30)

    def test_inp_interaction_id_grouping_and_p98_calculation(self) -> None:
        # Multiple events with same interactionId collapse to the max duration per interaction
        grouped = [
            {"interactionId": 1, "duration": 40},
            {"interactionId": 1, "duration": 120},
            {"interactionId": 1, "duration": 30},
            {"interactionId": 2, "duration": 80},
            {"interactionId": 0, "duration": 999},  # non-interaction event ignored
        ]
        assert compute_inp_p98(grouped) == 120.0

        # 50 distinct interactions: W3C INP ignores 1 outlier (floor(50/50) = 1 -> 2nd worst)
        fifty = [{"interactionId": i + 1, "duration": float((i + 1) * 10)} for i in range(50)]
        # Max is 500, 2nd worst (p98) is 490
        assert compute_inp_p98(fifty) == 490.0

        # 100 distinct interactions: ignores 2 outliers (floor(100/50) = 2 -> 3rd worst)
        hundred = [{"interactionId": i + 1, "duration": float(i + 1)} for i in range(100)]
        assert compute_inp_p98(hundred) == 98.0

        # Fallback to first-input when event entries have no interactionId
        fallback = compute_inp_p98([], first_input_entries=[{"startTime": 100, "processingStart": 135}])
        assert fallback == 35.0
        assert compute_inp_p98([], first_input_entries=[{"duration": 64}]) == 64.0

    def test_ttfb_uses_response_start_minus_activation_start_clamped(self) -> None:
        assert compute_ttfb_ms({"responseStart": 145.5, "activationStart": 0}) == pytest.approx(145.5)
        assert compute_ttfb_ms({"responseStart": 450.0, "activationStart": 300.0}) == pytest.approx(
            150.0
        )
        # Clamped >= 0 when prerender activationStart > responseStart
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


# ===========================================================================
# 2. Performance: LoadRunner (expected_statuses, error_buckets, thread safety)
# ===========================================================================


class TestLoadRunnerHardening:
    def test_default_expected_statuses_is_2xx_and_flags_302_redirect_as_error(self) -> None:
        assert frozenset(range(200, 300)) == DEFAULT_EXPECTED_STATUSES

        def redirect_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"Location": "https://app.test/login"})

        runner = LoadRunner(transport=httpx.MockTransport(redirect_handler))
        result = runner.run(
            LoadTarget(method="GET", url="https://app.test/dashboard"),
            LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=2, iterations=4),
        )
        assert result.total_requests == 4
        assert result.success_count == 0
        assert result.error_count == 4
        assert result.error_rate == 1.0
        assert result.status_counts == {"302": 4}
        assert result.error_buckets == {"status_3xx": 4}

        # Explicitly permitting 302 counts redirects as success with empty error_buckets
        allowed = runner.run(
            LoadTarget(method="GET", url="https://app.test/dashboard"),
            LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=2, iterations=4),
            expected_statuses={200, 302},
        )
        assert allowed.success_count == 4
        assert allowed.error_count == 0
        assert allowed.error_buckets == {}

        # Empty expected_statuses raises ValueError
        with pytest.raises(ValueError, match="expected_statuses"):
            LoadRunner(expected_statuses=set())

    def test_error_buckets_separate_timeout_connect_3xx_4xx_5xx_and_other(self) -> None:
        idx = 0

        def mixed_handler(request: httpx.Request) -> httpx.Response:
            nonlocal idx
            current = idx
            idx += 1
            mod = current % 7
            if mod == 0:
                return httpx.Response(200)
            if mod == 1:
                return httpx.Response(302, headers={"Location": "/login"})
            if mod == 2:
                return httpx.Response(404)
            if mod == 3:
                return httpx.Response(503)
            if mod == 4:
                raise httpx.ReadTimeout("timed out", request=request)
            if mod == 5:
                raise httpx.ConnectError("refused", request=request)
            raise httpx.RemoteProtocolError("bad chunk", request=request)

        runner = LoadRunner(transport=httpx.MockTransport(mixed_handler))
        result = runner.run(
            LoadTarget(method="GET", url="https://api.test/mixed"),
            LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=3, iterations=14),
        )

        assert result.total_requests == 14
        assert result.success_count == 2
        assert result.error_count == 12
        assert result.status_counts == {"200": 2, "302": 2, "404": 2, "503": 2, "error": 6}
        assert result.error_buckets == {
            "status_3xx": 2,
            "status_4xx": 2,
            "status_5xx": 2,
            "timeout": 2,
            "connect_error": 2,
            "other_error": 2,
        }
        assert sum(result.error_buckets.values()) == result.error_count

    def test_shared_transport_is_synchronized_across_concurrent_workers(self) -> None:
        class _RaceDetectingTransport(httpx.BaseTransport):
            def __init__(self) -> None:
                self.in_flight = 0
                self.max_in_flight = 0
                self.calls = 0
                self.overlap_detected = False

            def handle_request(self, request: httpx.Request) -> httpx.Response:
                self.in_flight += 1
                if self.in_flight > self.max_in_flight:
                    self.max_in_flight = self.in_flight
                if self.in_flight > 1:
                    self.overlap_detected = True
                # Brief yield to expose unsynchronized concurrent entry if unlocked
                time.sleep(0.001)
                self.calls += 1
                self.in_flight -= 1
                return httpx.Response(200, json={"ok": True})

        transport = _RaceDetectingTransport()
        runner = LoadRunner(transport=transport)
        result = runner.run(
            LoadTarget(method="GET", url="https://api.test/concurrent"),
            LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=8, iterations=40),
        )
        assert result.total_requests == 40
        assert result.success_count == 40
        assert transport.calls == 40
        assert transport.overlap_detected is False
        assert transport.max_in_flight == 1

        # Concurrent calls to runner.run() on the same LoadRunner also stay synchronized
        errors: list[Exception] = []

        def _invoke() -> None:
            try:
                r = runner.run(
                    LoadTarget(method="GET", url="https://api.test/concurrent"),
                    LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=4, iterations=12),
                )
                assert r.success_count == 12
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_invoke) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert errors == []
        assert transport.overlap_detected is False


# ===========================================================================
# 3. Performance: SLAGate, compare_perf_baselines floor, evaluate_web_vitals
# ===========================================================================


class TestSLAHardening:
    def test_sla_gate_rejects_empty_run_by_default_and_allows_when_opted_in(self) -> None:
        empty = LoadTestResult(total_requests=0, p95_ms=0.0, error_rate=0.0, rps=0.0)
        budget = SLABudget(max_p95_ms=500.0, max_error_rate=0.05)

        denied = SLAGate().evaluate(empty, budget)
        assert denied.sla_passed is False
        assert any("total_requests == 0" in v for v in denied.sla_violations)

        # Opt-in via evaluate(..., allow_empty=True)
        allowed_call = SLAGate().evaluate(empty, budget, allow_empty=True)
        assert allowed_call.sla_passed is True
        assert allowed_call.sla_violations == []

        # Opt-in via SLAGate(allow_empty=True)
        allowed_ctor = SLAGate(allow_empty=True).evaluate(empty, budget)
        assert allowed_ctor.sla_passed is True
        assert allowed_ctor.sla_violations == []

    def test_compare_perf_baselines_absolute_floor_ms_prevents_jitter_false_regressions(
        self,
    ) -> None:
        # Microsecond jitter: 0.1ms -> 0.5ms is +400% but only +0.4ms (<= default 1.0ms floor)
        fast_base = LoadTestResult(p95_ms=0.1, rps=1000.0, error_rate=0.0)
        fast_curr = LoadTestResult(p95_ms=0.5, rps=980.0, error_rate=0.0)

        default_diff = compare_perf_baselines(fast_base, fast_curr)
        assert default_diff.p95_delta_pct == pytest.approx(400.0)
        assert default_diff.regressed is False
        assert default_diff.reasons == []

        # Disabling floor flags the same +400% jump
        no_floor_diff = compare_perf_baselines(fast_base, fast_curr, absolute_floor_ms=0.0)
        assert no_floor_diff.regressed is True
        assert any("p95" in r for r in no_floor_diff.reasons)

        # Custom 5ms floor suppresses 2ms -> 6ms (+4ms) but catches 2ms -> 8ms (+6ms)
        b2 = LoadTestResult(p95_ms=2.0, rps=500.0, error_rate=0.0)
        c6 = LoadTestResult(p95_ms=6.0, rps=500.0, error_rate=0.0)
        c8 = LoadTestResult(p95_ms=8.0, rps=500.0, error_rate=0.0)
        assert compare_perf_baselines(b2, c6, absolute_floor_ms=5.0).regressed is False
        assert compare_perf_baselines(b2, c8, absolute_floor_ms=5.0).regressed is True

        with pytest.raises(ValueError, match="absolute_floor_ms"):
            compare_perf_baselines(fast_base, fast_curr, absolute_floor_ms=-1.0)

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
        bad_res = SLAGate().evaluate_web_vitals(bad)
        assert bad_res.passed is False
        assert len(bad_res.violations) == 4
        joined = " | ".join(bad_res.violations)
        assert "lcp_ms" in joined
        assert "cls" in joined
        assert "inp_ms" in joined
        assert "ttfb_ms" in joined

        # Missing metrics do not fail unless require_metrics=True
        partial = WebVitalsReport(url="https://app.test/partial", lcp_ms=1000.0, cls=0.0)
        assert evaluate_web_vitals(partial).passed is True
        strict_partial = evaluate_web_vitals(partial, require_metrics=True)
        assert strict_partial.passed is False
        assert len(strict_partial.violations) == 2  # inp_ms and ttfb_ms missing

        # Disabling individual checks with None
        relaxed = evaluate_web_vitals(bad, max_lcp_ms=None, max_cls=None, max_inp_ms=None, max_ttfb_ms=1500.0)
        assert relaxed.passed is True


# ===========================================================================
# 4. Performance: Journey Bridge (skip failed/4xx+, same_origin_only, auth_headers)
# ===========================================================================


class TestJourneyBridgeHardening:
    def test_skips_failed_and_error_statuses_and_third_party_origins_by_default(self) -> None:
        records = [
            NetworkRecord(
                method="GET",
                url="https://app.test/dashboard",
                status=200,
                resource_type="document",
            ),
            NetworkRecord(
                method="GET",
                url="https://app.test:443/api/orders",
                status=200,
                resource_type="fetch",
            ),
            NetworkRecord(
                method="GET",
                url="https://app.test/api/aborted",
                status=None,
                failed=True,
                failure_text="net::ERR_ABORTED",
                resource_type="fetch",
            ),
            NetworkRecord(
                method="POST",
                url="https://app.test/api/bad-request",
                status=400,
                resource_type="fetch",
            ),
            NetworkRecord(
                method="GET",
                url="https://app.test/api/server-err",
                status=502,
                resource_type="fetch",
            ),
            NetworkRecord(
                method="POST",
                url="https://analytics.thirdparty.example/track",
                status=200,
                resource_type="fetch",
            ),
        ]

        default_targets = records_to_load_targets(records)
        urls = [t.url for t in default_targets]
        assert urls == [
            "https://app.test/dashboard",
            "https://app.test:443/api/orders",
        ]

        # Configurable opt-outs
        all_targets = records_to_load_targets(
            records,
            skip_failed=False,
            skip_error_statuses=False,
            same_origin_only=False,
        )
        assert len(all_targets) == 6

        # Explicit origin override
        third_party_only = records_to_load_targets(
            records,
            same_origin_only=True,
            origin="https://analytics.thirdparty.example",
        )
        assert [t.url for t in third_party_only] == ["https://analytics.thirdparty.example/track"]

    def test_auth_headers_static_and_callable_hook_injection(self) -> None:
        records = [
            NetworkRecord(
                method="GET",
                url="https://app.test/api/me",
                status=200,
                resource_type="fetch",
                request_headers={
                    "authorization": "[REDACTED]",
                    "accept": "application/json",
                },
            ),
            NetworkRecord(
                method="POST",
                url="https://app.test/api/orders",
                status=201,
                resource_type="fetch",
                request_headers={"authorization": "Bearer stale-token", "accept": "application/json"},
            ),
        ]

        static_targets = records_to_load_targets(
            records,
            auth_headers={"Authorization": "Bearer fresh-token", "X-Tenant": "acme"},
        )
        assert len(static_targets) == 2
        for t in static_targets:
            assert t.headers["Authorization"] == "Bearer fresh-token"
            assert "authorization" not in t.headers  # replaced case-insensitively
            assert t.headers["X-Tenant"] == "acme"
            assert t.headers["accept"] == "application/json"

        hook_targets = records_to_load_targets(
            records,
            auth_headers=lambda rec: {"Authorization": f"Bearer tok-{rec.method.lower()}"},
        )
        assert hook_targets[0].headers["Authorization"] == "Bearer tok-get"
        assert hook_targets[1].headers["Authorization"] == "Bearer tok-post"


