"""100% offline P1 hardening tests for `reinwright.perf` and `reinwright.audits`."""

from __future__ import annotations

import threading
import time
from typing import Any

import httpx
import pytest

from reinwright.audits import (
    A11Y_AUDIT_JS,
    RULE_DUPLICATE_ID,
    RULE_MISSING_LABEL,
    RULE_TOUCH_TARGET_SIZE,
    audit_cors_headers,
    audit_mobile_xml,
    audit_security_headers,
    run_security_audit,
)
from reinwright.audits.a11y import evaluate_a11y_snapshot
from reinwright.audits.security import _select_header_record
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
    A11yImpact,
    LoadProfile,
    LoadTarget,
    LoadTestConfig,
    LoadTestResult,
    MobilePlatform,
    NetworkRecord,
    SecuritySeverity,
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


# ===========================================================================
# 5. Audits: Security (CORS, CSP, strict HSTS, nosniff, _select_header_record)
# ===========================================================================


class TestSecurityAuditsHardening:
    @staticmethod
    def _valid_base_headers() -> dict[str, str]:
        return {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'; script-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        }

    def test_strict_hsts_and_x_content_type_options_nosniff(self) -> None:
        # Valid exact boundary max-age=31536000 and nosniff passes
        checked, findings = audit_security_headers(
            self._valid_base_headers(), url="https://app.example.com"
        )
        assert all(checked.values())
        assert findings == []

        # Weak HSTS max-age < 31536000 (e.g. 1 hour) and missing max-age fail
        for bad_hsts in ("max-age=3600", "max-age=31535999", "includeSubDomains"):
            headers = {**self._valid_base_headers(), "Strict-Transport-Security": bad_hsts}
            c, f = audit_security_headers(headers, url="https://app.example.com")
            assert c["strict-transport-security"] is False
            assert any(item.rule_id == "weak-header-strict-transport-security" for item in f)

        # Invalid X-Content-Type-Options fails; case-insensitive NOSNIFF passes
        bad_cto = {**self._valid_base_headers(), "X-Content-Type-Options": "sniff"}
        c_cto, f_cto = audit_security_headers(bad_cto, url="https://app.example.com")
        assert c_cto["x-content-type-options"] is False
        assert any(item.rule_id == "weak-header-x-content-type-options" for item in f_cto)

        upper_cto = {**self._valid_base_headers(), "X-Content-Type-Options": "NOSNIFF"}
        c_up, f_up = audit_security_headers(upper_cto, url="https://app.example.com")
        assert c_up["x-content-type-options"] is True
        assert f_up == []

    @pytest.mark.parametrize(
        ("weak_csp", "expected_fragment"),
        [
            ("default-src *", "wildcard"),
            ("default-src 'self'; script-src 'self' 'unsafe-eval'", "unsafe-eval"),
            ("default-src 'self'; script-src 'self' 'unsafe-inline'", "unsafe-inline"),
            ("default-src 'self' 'unsafe-inline'", "unsafe-inline"),
            ("default-src 'self' 'unsafe-eval'", "unsafe-eval"),
            ("img-src 'self'; style-src 'self'", "missing script-src"),
            ("default-src 'self'; script-src *", "wildcard"),
        ],
    )
    def test_csp_directive_checks_flag_weak_policies(
        self, weak_csp: str, expected_fragment: str
    ) -> None:
        headers = {**self._valid_base_headers(), "Content-Security-Policy": weak_csp}
        checked, findings = audit_security_headers(headers, url="https://app.example.com")
        assert checked["content-security-policy"] is False
        csp_findings = [f for f in findings if f.rule_id == "weak-header-content-security-policy"]
        assert len(csp_findings) == 1
        assert expected_fragment in csp_findings[0].message.lower()

    def test_csp_allows_safe_script_src_overriding_default_src_unsafe_inline(self) -> None:
        headers = {
            **self._valid_base_headers(),
            "Content-Security-Policy": "default-src 'self' 'unsafe-inline'; script-src 'self'",
        }
        checked, findings = audit_security_headers(headers, url="https://app.example.com")
        assert checked["content-security-policy"] is True
        assert findings == []

    def test_cors_misconfiguration_checks(self) -> None:
        # 1. Wildcard + credentials -> CRITICAL
        f_wild = audit_cors_headers(
            {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            },
            url="https://api.example.com/me",
        )
        assert [f.rule_id for f in f_wild] == ["cors-wildcard-credentials"]
        assert f_wild[0].severity == SecuritySeverity.CRITICAL

        # 2. Null origin + credentials -> HIGH
        f_null = audit_cors_headers(
            {
                "Access-Control-Allow-Origin": "null",
                "Access-Control-Allow-Credentials": "true",
            },
            url="https://api.example.com/me",
        )
        assert [f.rule_id for f in f_null] == ["cors-null-origin-credentials"]
        assert f_null[0].severity == SecuritySeverity.HIGH

        # 3. Reflected arbitrary/untrusted Origin with credentials -> HIGH
        f_reflected = audit_cors_headers(
            {
                "Access-Control-Allow-Origin": "https://evil.attacker.test",
                "Access-Control-Allow-Credentials": "true",
            },
            url="https://api.example.com/me",
            request_headers={"Origin": "https://evil.attacker.test"},
        )
        assert [f.rule_id for f in f_reflected] == ["cors-reflected-origin-credentials"]

        # 4. Untrusted origin with credentials (no request Origin header recorded)
        f_untrusted = audit_cors_headers(
            {
                "Access-Control-Allow-Origin": "https://evil.attacker.test",
                "Access-Control-Allow-Credentials": "true",
            },
            url="https://api.example.com/me",
        )
        assert [f.rule_id for f in f_untrusted] == ["cors-untrusted-origin-credentials"]

        # 5. Safe cases: wildcard without credentials, same-origin, or explicit trusted_origins
        assert audit_cors_headers({"Access-Control-Allow-Origin": "*"}, url="https://api.example.com") == []
        assert (
            audit_cors_headers(
                {
                    "Access-Control-Allow-Origin": "https://api.example.com",
                    "Access-Control-Allow-Credentials": "true",
                },
                url="https://api.example.com/me",
                request_headers={"Origin": "https://api.example.com"},
            )
            == []
        )
        assert (
            audit_cors_headers(
                {
                    "Access-Control-Allow-Origin": "https://admin.example.com",
                    "Access-Control-Allow-Credentials": "true",
                },
                url="https://api.example.com/me",
                request_headers={"Origin": "https://admin.example.com"},
                trusted_origins=["https://admin.example.com"],
            )
            == []
        )

    def test_select_header_record_prefers_final_non_redirect_document_matching_url(self) -> None:
        redirect_301 = NetworkRecord(
            method="GET",
            url="http://app.example.com/",
            status=301,
            resource_type="document",
            response_headers={"Location": "https://app.example.com/"},
        )
        redirect_302 = NetworkRecord(
            method="GET",
            url="https://app.example.com/",
            status=302,
            resource_type="document",
            response_headers={"Location": "https://app.example.com/dashboard"},
        )
        old_doc_200 = NetworkRecord(
            method="GET",
            url="https://app.example.com/login",
            status=200,
            resource_type="document",
            response_headers={"X-Frame-Options": "DENY"},
        )
        final_doc_200 = NetworkRecord(
            method="GET",
            url="https://app.example.com/dashboard",
            status=200,
            resource_type="document",
            response_headers=self._valid_base_headers(),
        )
        api_cors_bad = NetworkRecord(
            method="GET",
            url="https://api.example.com/profile",
            status=200,
            resource_type="fetch",
            request_headers={"Origin": "https://evil.test"},
            response_headers={
                "Access-Control-Allow-Origin": "https://evil.test",
                "Access-Control-Allow-Credentials": "true",
            },
        )

        selected = _select_header_record(
            "https://app.example.com/dashboard#section",
            [redirect_301, redirect_302, old_doc_200, final_doc_200],
        )
        assert selected is final_doc_200

        # Without the bad API record, full redirect chain passes cleanly
        clean_report = run_security_audit(
            url="https://app.example.com/dashboard",
            network_records=[redirect_301, redirect_302, old_doc_200, final_doc_200],
            check_https=True,
        )
        # Note: redirect_301 is http:// on https:// page -> check without http redirect for clean pass
        clean_https_only = run_security_audit(
            url="https://app.example.com/dashboard",
            network_records=[redirect_302, old_doc_200, final_doc_200],
            check_https=True,
        )
        assert clean_https_only.passed is True
        assert clean_https_only.findings == []
        assert all(clean_report.headers_checked.values())

        # With bad CORS on XHR/fetch record, run_security_audit catches it too
        cors_report = run_security_audit(
            url="https://app.example.com/dashboard",
            network_records=[redirect_302, final_doc_200, api_cors_bad],
            check_https=True,
        )
        assert cors_report.passed is False
        assert any(f.rule_id == "cors-reflected-origin-credentials" for f in cors_report.findings)


# ===========================================================================
# 6. Audits: Web A11y (getAccessibleName, hidden img-alt, label>select, opacity/gradients)
# ===========================================================================


class TestWebA11yHardening:
    def test_hidden_image_does_not_false_positive_on_img_alt(self) -> None:
        snapshot: dict[str, Any] = {
            "url": "https://app.example.com",
            "title": "Gallery",
            "elements": [
                {"tag": "img", "selector": "img.hidden", "visible": False, "attrs": {"src": "/a.png"}},
                {"tag": "img", "selector": "img.visible-bad", "visible": True, "attrs": {"src": "/b.png"}},
            ],
        }
        report = evaluate_a11y_snapshot(snapshot, min_impact=A11yImpact.SERIOUS)
        assert report.passed is False
        assert [(v.rule_id, v.selector) for v in report.violations] == [("img-alt", "img.visible-bad")]

        # JS collector checks `visible` before emitting img-alt
        assert "if (visible && tag === 'img'" in A11Y_AUDIT_JS
        assert "else if (visible && tag === 'input'" in A11Y_AUDIT_JS

    def test_accessible_name_precedence_and_aria_hidden_exclusion_in_js_and_snapshot(self) -> None:
        # In A11Y_AUDIT_JS: getAccessibleText precedes title fallback and skips aria-hidden="true"
        acc_start = A11Y_AUDIT_JS.index("const getAccessibleName =")
        acc_block = A11Y_AUDIT_JS[acc_start : acc_start + 700]
        assert acc_block.index("getAccessibleText") < acc_block.index("getAttribute('title')")
        assert "aria-hidden" in A11Y_AUDIT_JS
        assert "collectAccessibleText" in A11Y_AUDIT_JS

        # Snapshot button/link with visible text passes; empty text without title fails
        snap = {
            "url": "https://app.example.com",
            "title": "Controls",
            "elements": [
                {
                    "tag": "button",
                    "selector": "#btn-text",
                    "text": "Save",
                    "attrs": {"title": "Tooltip"},
                },
                {
                    "tag": "button",
                    "selector": "#btn-empty",
                    "text": "",
                    "attrs": {},
                },
            ],
        }
        report = evaluate_a11y_snapshot(snap, min_impact=A11yImpact.SERIOUS)
        assert [(v.rule_id, v.selector) for v in report.violations] == [("button-name", "#btn-empty")]

    def test_label_wrapping_select_option_and_opacity_gradient_contrast_in_js(self) -> None:
        # <label><select><option> fix: getLabelOwnText skips form control tags
        assert "const formControlTags = new Set(['select', 'option', 'optgroup', 'textarea', 'input'])" in A11Y_AUDIT_JS
        assert "const getLabelOwnText =" in A11Y_AUDIT_JS
        assert "getLabelOwnText(parentLabel, el, win)" in A11Y_AUDIT_JS
        assert "getLabelOwnText(lbl, el, win)" in A11Y_AUDIT_JS

        # Opacity & non-solid gradient/image background handling
        assert "const parseOpacity =" in A11Y_AUDIT_JS
        assert "const hasNonSolidBackgroundImage =" in A11Y_AUDIT_JS
        assert "const resolveEffectiveColors =" in A11Y_AUDIT_JS
        assert "bgImg !== 'none'" in A11Y_AUDIT_JS
        assert "layer.opacity" in A11Y_AUDIT_JS


# ===========================================================================
# 7. Audits: Mobile A11y (Android checkable/focusable + recycler duplicate-id scoping)
# ===========================================================================


class TestMobileA11yHardening:
    def test_android_checkable_and_focusable_controls_are_audited(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.ScrollView clickable="false" focusable="true" enabled="true" bounds="[0,0][1080,1920]">
            <android.widget.LinearLayout clickable="false" focusable="true" enabled="true" bounds="[0,0][1080,600]">
              <android.widget.CheckBox
                  resource-id="com.app:id/terms_cb"
                  text=""
                  content-desc=""
                  clickable="false"
                  checkable="true"
                  enabled="true"
                  bounds="[20,20][56,56]" />
              <android.widget.EditText
                  resource-id="com.app:id/email_input"
                  text=""
                  content-desc=""
                  clickable="false"
                  focusable="true"
                  enabled="true"
                  bounds="[20,100][400,136]" />
              <android.widget.Switch
                  resource-id="com.app:id/notif_switch"
                  text="Notifications"
                  clickable="false"
                  checkable="true"
                  enabled="true"
                  bounds="[20,200][120,260]" />
            </android.widget.LinearLayout>
          </android.widget.ScrollView>
        </hierarchy>
        """
        report = audit_mobile_xml(xml, platform=MobilePlatform.ANDROID, density=1.0)
        assert report.passed is False
        # ScrollView & LinearLayout with children are NOT counted as interactive targets;
        # CheckBox, EditText, and Switch ARE audited (3 checked elements)
        assert report.checked_elements == 3
        by_pair = {(v.rule_id, v.element_id) for v in report.violations}
        assert (RULE_MISSING_LABEL, "com.app:id/terms_cb") in by_pair
        assert (RULE_TOUCH_TARGET_SIZE, "com.app:id/terms_cb") in by_pair
        assert (RULE_MISSING_LABEL, "com.app:id/email_input") in by_pair
        assert (RULE_TOUCH_TARGET_SIZE, "com.app:id/email_input") in by_pair
        # Switch has text and 100x60 >= 48x48 -> no violations
        assert not any(v.element_id == "com.app:id/notif_switch" for v in report.violations)

    def test_duplicate_id_scoped_for_android_recycler_and_template_rows(self) -> None:
        # 1. Android RecyclerView repeating row IDs and child button IDs -> NO false positive
        recycler_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <androidx.recyclerview.widget.RecyclerView resource-id="com.app:id/orders_rv" bounds="[0,0][1080,1920]">
            <android.widget.LinearLayout resource-id="com.app:id/order_row" clickable="true" enabled="true" bounds="[0,0][1080,160]">
              <android.widget.TextView text="Order #1" clickable="false" bounds="[20,20][300,80]" />
              <android.widget.Button resource-id="com.app:id/btn_reorder" text="Reorder" clickable="true" enabled="true" bounds="[800,40][1040,120]" />
            </android.widget.LinearLayout>
            <android.widget.LinearLayout resource-id="com.app:id/order_row" clickable="true" enabled="true" bounds="[0,160][1080,320]">
              <android.widget.TextView text="Order #2" clickable="false" bounds="[20,180][300,240]" />
              <android.widget.Button resource-id="com.app:id/btn_reorder" text="Reorder" clickable="true" enabled="true" bounds="[800,200][1040,280]" />
            </android.widget.LinearLayout>
          </androidx.recyclerview.widget.RecyclerView>
        </hierarchy>
        """
        recycler_report = audit_mobile_xml(recycler_xml, platform=MobilePlatform.ANDROID)
        assert recycler_report.passed is True
        assert recycler_report.violations == []

        # 2. Repeated sibling template rows inside a plain LinearLayout sharing row resource-id -> NO false positive
        template_rows_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.LinearLayout bounds="[0,0][1080,600]">
            <android.widget.LinearLayout resource-id="com.app:id/item_card" bounds="[0,0][1080,200]">
              <android.widget.Button resource-id="com.app:id/add_cart" text="Add" clickable="true" enabled="true" bounds="[800,40][1000,120]" />
            </android.widget.LinearLayout>
            <android.widget.LinearLayout resource-id="com.app:id/item_card" bounds="[0,200][1080,400]">
              <android.widget.Button resource-id="com.app:id/add_cart" text="Add" clickable="true" enabled="true" bounds="[800,240][1000,320]" />
            </android.widget.LinearLayout>
          </android.widget.LinearLayout>
        </hierarchy>
        """
        template_report = audit_mobile_xml(template_rows_xml, platform=MobilePlatform.ANDROID)
        assert template_report.passed is True
        assert template_report.violations == []

        # 3. True duplicate WITHIN the same recycler row MUST still be flagged!
        same_row_dup_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <androidx.recyclerview.widget.RecyclerView resource-id="com.app:id/orders_rv" bounds="[0,0][1080,1920]">
            <android.widget.LinearLayout resource-id="com.app:id/order_row" bounds="[0,0][1080,160]">
              <android.widget.Button resource-id="com.app:id/action_btn" text="Edit" clickable="true" enabled="true" bounds="[500,40][700,120]" />
              <android.widget.Button resource-id="com.app:id/action_btn" text="Delete" clickable="true" enabled="true" bounds="[800,40][1000,120]" />
            </android.widget.LinearLayout>
          </androidx.recyclerview.widget.RecyclerView>
        </hierarchy>
        """
        same_row_report = audit_mobile_xml(same_row_dup_xml, platform=MobilePlatform.ANDROID)
        assert same_row_report.passed is False
        assert [v.rule_id for v in same_row_report.violations] == [RULE_DUPLICATE_ID]
        assert same_row_report.violations[0].element_id == "com.app:id/action_btn"

        # 4. Duplicate across distinct generic layout sections (header + footer, no template row ID) MUST still be flagged!
        non_list_dup_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.FrameLayout bounds="[0,0][1080,1920]">
            <android.widget.LinearLayout bounds="[0,0][1080,200]">
              <android.widget.Button resource-id="com.app:id/submit" text="Save Top" clickable="true" enabled="true" bounds="[20,20][220,100]" />
            </android.widget.LinearLayout>
            <android.widget.LinearLayout bounds="[0,1700][1080,1920]">
              <android.widget.Button resource-id="com.app:id/submit" text="Save Bottom" clickable="true" enabled="true" bounds="[20,1720][220,1800]" />
            </android.widget.LinearLayout>
          </android.widget.FrameLayout>
        </hierarchy>
        """
        non_list_report = audit_mobile_xml(non_list_dup_xml, platform=MobilePlatform.ANDROID)
        assert non_list_report.passed is False
        assert [v.rule_id for v in non_list_report.violations] == [RULE_DUPLICATE_ID]

    def test_duplicate_id_scoped_for_ios_table_cells_and_flags_intra_cell_duplicates(self) -> None:
        ios_table_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <AppiumAUT>
          <XCUIElementTypeApplication name="Shop" label="Shop" enabled="true" visible="true" x="0" y="0" width="390" height="844">
            <XCUIElementTypeTable enabled="true" visible="true" x="0" y="80" width="390" height="700">
              <XCUIElementTypeCell enabled="true" visible="true" x="0" y="80" width="390" height="80">
                <XCUIElementTypeButton name="buy_btn" label="Buy Item 1" enabled="true" visible="true" x="260" y="96" width="110" height="48" />
              </XCUIElementTypeCell>
              <XCUIElementTypeCell enabled="true" visible="true" x="0" y="160" width="390" height="80">
                <XCUIElementTypeButton name="buy_btn" label="Buy Item 2" enabled="true" visible="true" x="260" y="176" width="110" height="48" />
              </XCUIElementTypeCell>
            </XCUIElementTypeTable>
          </XCUIElementTypeApplication>
        </AppiumAUT>
        """
        clean_ios = audit_mobile_xml(ios_table_xml, platform=MobilePlatform.IOS)
        assert clean_ios.passed is True
        assert clean_ios.violations == []

        ios_intra_cell_dup_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <AppiumAUT>
          <XCUIElementTypeTable enabled="true" visible="true" x="0" y="80" width="390" height="700">
            <XCUIElementTypeCell enabled="true" visible="true" x="0" y="80" width="390" height="80">
              <XCUIElementTypeButton name="row_cta" label="Edit" enabled="true" visible="true" x="140" y="96" width="100" height="48" />
              <XCUIElementTypeButton name="row_cta" label="Remove" enabled="true" visible="true" x="260" y="96" width="100" height="48" />
            </XCUIElementTypeCell>
          </XCUIElementTypeTable>
        </AppiumAUT>
        """
        dup_ios = audit_mobile_xml(ios_intra_cell_dup_xml, platform=MobilePlatform.IOS)
        assert dup_ios.passed is False
        assert [v.rule_id for v in dup_ios.violations] == [RULE_DUPLICATE_ID]
