"""100% offline P1 hardening tests for Reinwright Reporter v2, SARIF 2.1.0, Trends, JUnit, and Summary."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import reinwright
from reinwright.reporter.html_report import generate_html_report, render_html_report
from reinwright.reporter.junit import render_junit_xml
from reinwright.reporter.sarif import (
    SARIF_SCHEMA_URI,
    render_sarif_report,
)
from reinwright.reporter.scripts import REPORT_JS
from reinwright.reporter.sections import (
    _build_invariant_rows,
    _is_ignored_failed_request,
    _match_network_contracts,
)
from reinwright.reporter.summary import format_terminal_summary, save_evidence
from reinwright.reporter.trends import (
    compute_trends,
    discover_evidence_files,
    evaluate_trend_gates,
    format_trends_markdown,
    render_trends_html,
)
from reinwright.types import (
    A11yImpact,
    A11yReport,
    A11yViolation,
    ActionOutcome,
    ActionType,
    AgentAction,
    AuthMatrixFinding,
    AuthMatrixReport,
    ContractViolation,
    FuzzFinding,
    FuzzReport,
    IdempotencyReport,
    InvariantConfig,
    InvariantViolation,
    MobileA11yReport,
    MobileA11yViolation,
    MobilePlatform,
    NetworkExpectation,
    NetworkRecord,
    OracleGuardEvent,
    PageSnapshot,
    SecurityFinding,
    SecurityReport,
    SecuritySeverity,
    StepRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
    VerificationReport,
)
from tests.conftest import make_png_bytes

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _make_step(
    *,
    step_index: int,
    goal: str,
    annotated_b64: str | None = None,
    raw_b64: str | None = None,
    outcome_b64: str | None = None,
) -> StepRecord:
    return StepRecord(
        step_index=step_index,
        goal=goal,
        url_before="https://app.example.com/start",
        url_after="https://app.example.com/next",
        action=AgentAction(action=ActionType.CLICK, mark_id=step_index, reason=f"Step {goal}"),
        outcome=ActionOutcome(
            success=True,
            target_x=40.0 + step_index,
            target_y=30.0 + step_index,
            target_description=f"[{step_index}] <button> {goal}",
            url_after="https://app.example.com/next",
            screenshot_b64=outcome_b64,
        ),
        duration_ms=25.0,
        screenshot_b64=raw_b64,
        annotated_screenshot_b64=annotated_b64,
    )


# ---------------------------------------------------------------------------
# 1. HTML5 v2 Hardening
# ---------------------------------------------------------------------------


class TestHTML5V2Hardening:
    def test_monotonic_step_indices_prevent_screenshot_overwrite_and_duplicate_dom_ids(
        self, tmp_path: Path
    ) -> None:
        # Two ai.achieve() calls in one test: step_index resets [1, 2, 1, 2]
        pngs = [
            make_png_bytes(width=80, height=50, color=(20 + i * 50, 100, 200))
            for i in range(4)
        ]
        b64s = [PageSnapshot.encode_png(p) for p in pngs]
        assert all(b64s)

        ev = TestEvidence(
            test_name="test_multi_achieve_monotonic_steps",
            status=TestStatus.PASSED,
            goals=["Goal A: log in", "Goal B: checkout"],
            steps=[
                _make_step(step_index=1, goal="Goal A step 1", annotated_b64=b64s[0]),
                _make_step(step_index=2, goal="Goal A step 2", annotated_b64=b64s[1]),
                _make_step(step_index=1, goal="Goal B step 1", annotated_b64=b64s[2]),
                _make_step(step_index=2, goal="Goal B step 2", annotated_b64=b64s[3]),
            ],
        )

        out_html = generate_html_report(
            ev,
            tmp_path / "report.html",
            screenshot_mode="external",
            compress_screenshots=False,
        )
        html_doc = out_html.read_text(encoding="utf-8")

        # Unique monotonic DOM IDs: shot-1-1 .. shot-1-4
        dom_ids = re.findall(r'id="(shot-[^"]+)"', html_doc)
        assert dom_ids == ["shot-1-1", "shot-1-2", "shot-1-3", "shot-1-4"]
        assert len(set(dom_ids)) == 4

        # Four distinct asset files written on disk, none overwritten
        assets_dir = tmp_path / "assets"
        asset_files = sorted(assets_dir.glob("*.png"))
        assert len(asset_files) == 4
        assert [f.name for f in asset_files] == [
            "test_1_step_1_0_annotated.png",
            "test_1_step_2_0_annotated.png",
            "test_1_step_3_0_annotated.png",
            "test_1_step_4_0_annotated.png",
        ]
        # Verify each file retained its distinct original PNG bytes
        disk_contents = [f.read_bytes() for f in asset_files]
        assert disk_contents == pngs

    def test_no_2x_base64_duplication_between_img_and_shot_tab_button(self) -> None:
        ann_b64 = PageSnapshot.encode_png(make_png_bytes(width=90, height=60, color=(10, 20, 30)))
        raw_b64 = PageSnapshot.encode_png(make_png_bytes(width=90, height=60, color=(200, 150, 100)))
        assert ann_b64 and raw_b64 and ann_b64 != raw_b64

        ev = TestEvidence(
            test_name="test_no_duplicate_base64",
            status=TestStatus.PASSED,
            steps=[
                _make_step(
                    step_index=1,
                    goal="Click buy",
                    annotated_b64=ann_b64,
                    raw_b64=raw_b64,
                )
            ],
        )

        html_doc = render_html_report(ev, compress_screenshots=False)

        # Primary screenshot appears ONCE (only in <img src>, NOT duplicated in <button data-src>)
        assert html_doc.count(ann_b64) == 1
        # Secondary screenshot appears ONCE (only in secondary <button data-src>)
        assert html_doc.count(raw_b64) == 1
        # Primary tab uses data-primary="true" and JS caches primary src from img.src
        assert 'class="shot-tab active" data-primary="true"' in html_doc
        assert "__rwPrimarySrc" in REPORT_JS

    def test_v15_sections_rendered_with_secret_redaction_and_xss_escaping(self) -> None:
        raw_bearer = "BearerSuperSecretToken99887766"
        raw_openai = "sk-proj-FuzzSecretLeakKey1234567890abcdef"
        raw_jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJhZG1pbiJ9."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        raw_pass = "SuperSecretPayloadPassword99!"

        auth_rep = AuthMatrixReport(
            total_checks=2,
            passed_checks=1,
            failed_checks=1,
            passed=False,
            results=[
                AuthMatrixFinding(
                    case_name="orders_owner",
                    method="GET",
                    path="https://api.example.com/orders/42?token=secret_query_val",
                    role="owner",
                    expected_statuses=[200],
                    actual_status=200,
                    passed=True,
                    message="Allowed for owner",
                ),
                AuthMatrixFinding(
                    case_name="orders_bola_<script>alert(1)</script>",
                    method="GET",
                    path="https://api.example.com/orders/42?api_key=" + raw_openai,
                    role="attacker",
                    expected_statuses=[403],
                    actual_status=200,
                    passed=False,
                    message=f"BOLA bypass with Bearer {raw_bearer}",
                    redacted_request_headers={"Authorization": f"Bearer {raw_bearer}"},
                ),
            ],
            duration_ms=42.0,
        )
        fuzz_rep = FuzzReport(
            seed=1337,
            total_cases=12,
            endpoints_tested=[f"https://api.example.com/v1/orders?token={raw_jwt}"],
            server_errors=1,
            stack_trace_leaks=1,
            secret_leaks=1,
            passed=False,
            findings=[
                FuzzFinding(
                    case_id="fuzz-case-7",
                    method="POST",
                    path=f"https://api.example.com/v1/orders?api_key={raw_openai}",
                    mutation="negative_int_<img src=x onerror=alert(2)>",
                    field_path="$.amount",
                    status=500,
                    kind="server_error",
                    severity=SecuritySeverity.HIGH,
                    message=f"500 error leaking {raw_openai}",
                    redacted_payload={"password": raw_pass, "amount": -1},
                    response_excerpt=f"Traceback: Bearer {raw_bearer}",
                )
            ],
            duration_ms=115.0,
        )
        idem_rep = IdempotencyReport(
            method="POST",
            path=f"https://api.example.com/v1/payments?token={raw_jwt}",
            concurrency=5,
            idempotency_key="idem-race-key-01",
            statuses=[201, 201, 201, 201, 201],
            success_count=5,
            conflict_or_error_count=0,
            unique_ids=["pay-101", "pay-102"],
            duplicate_ids_detected=True,
            state_check_passed=False,
            passed=False,
            message=f"Duplicate charges detected <script>alert(3)</script> jwt={raw_jwt}",
            duration_ms=88.0,
        )

        ev = TestEvidence(
            test_name="test_v15_html_sections",
            status=TestStatus.FAILED,
            auth_matrix_reports=[auth_rep],
            fuzz_reports=[fuzz_rep],
            idempotency_reports=[idem_rep],
            verification=VerificationReport(
                passed=False,
                auth_matrix_reports=[auth_rep],
                fuzz_reports=[fuzz_rep],
                idempotency_reports=[idem_rep],
            ),
        )

        html_doc = render_html_report(ev)

        # All 3 v1.5 sections are rendered (and deduplicated across ev + verification)
        assert "Authorization Matrix Audits (BOLA / IDOR)" in html_doc
        assert "AUTH MATRIX FAIL" in html_doc
        assert "attacker" in html_doc
        assert html_doc.count("OWASP API #1 BOLA / IDOR Matrix") == 1

        assert "OpenAPI Fuzzing Audits" in html_doc
        assert "FUZZ FAIL" in html_doc
        assert "seed=1337" in html_doc
        assert "fuzz-case-7" in html_doc
        assert html_doc.count("OpenAPI Fuzzer") == 1

        assert "Concurrency &amp; Idempotency Audits" in html_doc
        assert "idem-race-key-01" in html_doc
        assert "pay-101, pay-102" in html_doc
        assert "DUPLICATE" in html_doc
        assert html_doc.count("idem-race-key-01") == 1

        # Zero raw secrets leaked anywhere in the HTML
        for secret in (raw_bearer, raw_openai, raw_jwt, raw_pass, "secret_query_val"):
            assert secret not in html_doc
        assert "[REDACTED]" in html_doc

        # XSS payloads strictly escaped
        assert "<script>alert(1)</script>" not in html_doc
        assert "<img src=x onerror=alert(2)>" not in html_doc
        assert "<script>alert(3)</script>" not in html_doc

    def test_match_network_contracts_glob_and_regex_matching(self) -> None:
        rec_orders = NetworkRecord(
            method="GET",
            url="https://app.example.com/v2/api/orders/123?expand=items",
            status=200,
        )
        rec_order_singular = NetworkRecord(
            method="GET",
            url="https://app.example.com/v2/api/order",
            status=200,
        )
        rec_items = NetworkRecord(
            method="POST",
            url="https://app.example.com/api/orders/42/items",
            status=201,
        )

        expectations = [
            NetworkExpectation(
                description="Orders glob",
                url_pattern="**/api/orders*",
                method="GET",
            ),
            NetworkExpectation(
                description="Items wildcard",
                url_pattern="/api/orders/*/items",
                method="POST",
            ),
            NetworkExpectation(
                description="Orders regex",
                url_pattern=r"/api/orders/\d+",
                method="GET",
            ),
        ]

        matched_orders = _match_network_contracts(rec_orders, expectations)
        assert matched_orders == ["#1 Orders glob", "#3 Orders regex"]

        # Must NOT misinterpret glob `**/api/orders*` as regex `s*` matching `/api/order`
        assert _match_network_contracts(rec_order_singular, expectations) == []

        matched_items = _match_network_contracts(rec_items, expectations)
        assert matched_items == ["#2 Items wildcard"]

    def test_aborted_request_filters_and_ignored_vs_active_counts(self) -> None:
        cfg = InvariantConfig(
            no_console_errors=True,
            no_5xx=True,
            no_4xx=True,
            max_failed_requests=0,
            ignore_aborted_requests=True,
            ignore_http_urls=["**/analytics/*", "https://cdn.example.com/*"],
            ignore_console_patterns=["ResizeObserver*", "ThirdPartyWidget"],
        )

        # Aborted-request filter consistency across Chromium, Firefox, WebKit
        for failure_text in (
            "net::ERR_ABORTED",
            "NS_BINDING_ABORTED",
            "Request cancelled by navigation",
        ):
            rec = NetworkRecord(
                method="GET",
                url="https://app.example.com/api/poll",
                failed=True,
                failure_text=failure_text,
            )
            assert _is_ignored_failed_request(rec, cfg) is True
            # Mocked aborts must NEVER be silently ignored
            mock_rec = rec.model_copy(update={"source": "mock"})
            assert _is_ignored_failed_request(mock_rec, cfg) is False
            # Respect ignore_aborted_requests=False
            strict_cfg = cfg.model_copy(update={"ignore_aborted_requests": False})
            assert _is_ignored_failed_request(rec, strict_cfg) is False

        ev = TestEvidence(
            test_name="test_ignored_vs_active_counts",
            status=TestStatus.PASSED,
            invariants=cfg,
            console_errors=[
                "ResizeObserver loop completed with undelivered notifications.",
                "ThirdPartyWidget failed to initialize",
            ],
            network=[
                NetworkRecord(
                    method="POST",
                    url="https://app.example.com/analytics/ping",
                    status=503,
                ),
                NetworkRecord(
                    method="GET",
                    url="https://cdn.example.com/optional.png",
                    status=404,
                ),
                NetworkRecord(
                    method="GET",
                    url="https://app.example.com/api/stream",
                    failed=True,
                    failure_text="NS_BINDING_ABORTED",
                ),
                NetworkRecord(
                    method="GET",
                    url="https://app.example.com/api/prefetch",
                    failed=True,
                    failure_text="cancelled",
                ),
                NetworkRecord(
                    method="GET",
                    url="https://app.example.com/api/health",
                    status=200,
                ),
            ],
            verification=VerificationReport(passed=True),
        )

        rows = {row["name"]: row for row in _build_invariant_rows(ev)}
        assert rows["no_console_errors"]["actual"] == "0 active (2 ignored)"
        assert rows["no_5xx"]["actual"] == "0 HTTP 5xx (1 ignored)"
        assert rows["no_4xx"]["actual"] == "0 HTTP 4xx (1 ignored)"
        assert rows["max_failed_requests"]["actual"] == "0 failed request(s) (2 ignored)"

        html_doc = render_html_report(ev)
        assert "0 active error(s) · 2 ignored" in html_doc
        assert "Console Errors (0 active, 2 ignored)" in html_doc
        assert "0 active error(s) · 4 ignored" in html_doc
        assert "IGNORED" in html_doc


# ---------------------------------------------------------------------------
# 2. SARIF 2.1.0 Hardening
# ---------------------------------------------------------------------------


class TestSARIFHardening:
    def test_sarif_schema_uri_and_dynamic_tool_version(self) -> None:
        assert SARIF_SCHEMA_URI == "https://json.schemastore.org/sarif-2.1.0.json"
        ev = TestEvidence(test_name="tests/test_smoke.py::test_ok")
        sarif = render_sarif_report(ev)
        assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
        assert sarif["version"] == "2.1.0"
        assert sarif["runs"][0]["tool"]["driver"]["semanticVersion"] == reinwright.__version__

        custom = render_sarif_report(ev, tool_version="1.7.0-rc1")
        assert custom["runs"][0]["tool"]["driver"]["semanticVersion"] == "1.7.0-rc1"

    def test_sarif_exports_security_invariant_violations_without_explicit_audit(
        self, tmp_path: Path
    ) -> None:
        raw_secret = "sk-proj-InvariantSecretLeak1234567890abcd"
        ev = TestEvidence(
            test_name="tests/security/test_invariants.py::test_auto_security",
            status=TestStatus.FAILED,
            # Notice: security_reports is EMPTY (harness.audit_security() was NOT called)
            security_reports=[],
            verification=VerificationReport(
                passed=False,
                invariant_violations=[
                    InvariantViolation(
                        rule="no_secret_leaks",
                        message=f"Detected 1 potential secret leak: {raw_secret}",
                        details={"count": 1, "raw": raw_secret},
                    ),
                    InvariantViolation(
                        rule="require_security_headers",
                        message="Missing 2 required security header(s): missing-header-csp",
                        details={"count": 2, "missing": ["missing-header-csp"]},
                    ),
                    InvariantViolation(
                        rule="https_only",
                        message="Detected 1 insecure HTTP URL(s): http://insecure.example.com/a.js",
                        details={"count": 1, "urls": ["http://insecure.example.com/a.js"]},
                    ),
                    InvariantViolation(
                        rule="secure_cookies",
                        message="Detected 1 insecure cookie attribute(s): cookie-missing-httponly",
                        details={"count": 1},
                    ),
                ],
            ),
        )

        sarif = render_sarif_report(ev, repo_root=tmp_path)
        run = sarif["runs"][0]
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        result_rule_ids = [r["ruleId"] for r in run["results"]]

        expected_ids = {
            "security/no_secret_leaks",
            "security/require_security_headers",
            "security/https_only",
            "security/secure_cookies",
        }
        assert expected_ids.issubset(rule_ids)
        assert set(result_rule_ids) == expected_ids

        # Secret must NEVER leak into SARIF JSON
        serialized = json.dumps(sarif)
        assert raw_secret not in serialized
        assert "[REDACTED]" in serialized

        # Every result has deterministic SHA-256 partialFingerprints and repo-relative URI
        for res in run["results"]:
            fp = res["partialFingerprints"]["primaryLocationLineHash"]
            assert _SHA256_RE.match(fp)
            uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            assert uri == "tests/security/test_invariants.py"

        # When security_reports ALREADY covers a category, avoid duplicate invariant emission
        ev_with_audit = ev.model_copy(
            update={
                "security_reports": [
                    SecurityReport(
                        url="https://app.example.com",
                        passed=False,
                        findings=[
                            SecurityFinding(
                                rule_id="missing-header-csp",
                                category="headers",
                                severity=SecuritySeverity.HIGH,
                                location="https://app.example.com",
                                message="Missing CSP header",
                            )
                        ],
                    )
                ]
            }
        )
        sarif_dedup = render_sarif_report(ev_with_audit, repo_root=tmp_path)
        dedup_ids = [r["ruleId"] for r in sarif_dedup["runs"][0]["results"]]
        assert "security/missing-header-csp" in dedup_ids
        assert "security/require_security_headers" not in dedup_ids
        assert "security/no_secret_leaks" in dedup_ids
        assert "security/https_only" in dedup_ids
        assert "security/secure_cookies" in dedup_ids

    def test_sarif_partial_fingerprints_determinism_and_repo_relative_uri_normalization(
        self, tmp_path: Path
    ) -> None:
        repo_root = tmp_path / "repo"
        repo_root.mkdir()
        abs_test_file = repo_root / "tests" / "e2e" / "test_checkout.py"

        ev = TestEvidence(
            test_name=f"{abs_test_file}::TestCheckout::test_flow[chromium]",
            status=TestStatus.FAILED,
            a11y_reports=[
                A11yReport(
                    url="https://shop.example.com/checkout",
                    passed=False,
                    violations=[
                        A11yViolation(
                            rule_id="img-alt",
                            wcag="2.1-A",
                            impact=A11yImpact.SERIOUS,
                            selector="img.logo",
                            message="Missing alt",
                        )
                    ],
                )
            ],
            contract_violations=[
                ContractViolation(
                    kind="openapi_response_schema",
                    endpoint="/api/orders/1",
                    method="GET",
                    path="$.total",
                    message="Type mismatch",
                )
            ],
            oracle_violations=[
                OracleGuardEvent(
                    entrypoint="AIDriver.achieve",
                    matched_rule="assert_verb",
                    prompt_excerpt="verify checkout succeeded",
                    mode="strict",
                )
            ],
            mobile_a11y_reports=[
                MobileA11yReport(
                    platform=MobilePlatform.ANDROID,
                    screen="CheckoutActivity",
                    passed=False,
                    violations=[
                        MobileA11yViolation(
                            rule_id="touch-target",
                            impact=A11yImpact.SERIOUS,
                            element_id="btn_pay",
                            message="Target too small",
                        )
                    ],
                )
            ],
            verification=VerificationReport(
                passed=False,
                invariant_violations=[
                    InvariantViolation(rule="no_app_crashes", message="FATAL EXCEPTION"),
                    InvariantViolation(rule="no_anr", message="ANR in com.example.app"),
                ],
            ),
        )

        sarif1 = render_sarif_report(ev, repo_root=repo_root)
        sarif2 = render_sarif_report(ev, repo_root=repo_root)
        results1 = sarif1["runs"][0]["results"]
        results2 = sarif2["runs"][0]["results"]

        assert len(results1) == 6
        fps1 = [r["partialFingerprints"]["primaryLocationLineHash"] for r in results1]
        fps2 = [r["partialFingerprints"]["primaryLocationLineHash"] for r in results2]

        # Deterministic across runs and unique per distinct finding
        assert fps1 == fps2
        assert len(set(fps1)) == len(fps1)
        for fp in fps1:
            assert _SHA256_RE.match(fp)

        # All artifact URIs normalized to clean repo-relative POSIX path without ::nodeid
        for res in results1:
            uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            assert uri == "tests/e2e/test_checkout.py"
            assert "\\" not in uri
            assert "::" not in uri
            assert not uri.startswith("/")

        # Windows-style and file:// paths normalize cleanly too
        ev_win = TestEvidence(
            test_name=r"C:\work\tests\test_win.py::TestSuite::test_case",
            status=TestStatus.FAILED,
            verification=VerificationReport(
                passed=False,
                invariant_violations=[
                    InvariantViolation(rule="https_only", message="HTTP used"),
                ],
            ),
        )
        sarif_win = render_sarif_report(ev_win, repo_root=Path("/different/root"))
        win_uri = sarif_win["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
            "artifactLocation"
        ]["uri"]
        assert win_uri == "work/tests/test_win.py"
        assert "\\" not in win_uri
        assert ":" not in win_uri


# ---------------------------------------------------------------------------
# 3. Trends Hardening
# ---------------------------------------------------------------------------


class TestTrendsHardening:
    def test_flakiness_requires_true_oscillation_and_respects_min_transitions(
        self, tmp_path: Path
    ) -> None:
        t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
        # 4 runs capturing bugfix, regression, sustained regression, and true oscillation
        runs_data = [
            (
                "r1.json",
                t0,
                {
                    "test_bugfix": TestStatus.FAILED,
                    "test_regression": TestStatus.PASSED,
                    "test_multi_regression": TestStatus.PASSED,
                    "test_true_flaky": TestStatus.PASSED,
                    "test_flaky_with_skip": TestStatus.PASSED,
                },
            ),
            (
                "r2.json",
                t0 + timedelta(hours=1),
                {
                    "test_bugfix": TestStatus.PASSED,
                    "test_regression": TestStatus.FAILED,
                    "test_multi_regression": TestStatus.PASSED,
                    "test_true_flaky": TestStatus.FAILED,
                    "test_flaky_with_skip": TestStatus.SKIPPED,
                },
            ),
            (
                "r3.json",
                t0 + timedelta(hours=2),
                {
                    "test_bugfix": TestStatus.PASSED,
                    "test_regression": TestStatus.FAILED,
                    "test_multi_regression": TestStatus.FAILED,
                    "test_true_flaky": TestStatus.PASSED,
                    "test_flaky_with_skip": TestStatus.FAILED,
                },
            ),
            (
                "r4.json",
                t0 + timedelta(hours=3),
                {
                    "test_bugfix": TestStatus.PASSED,
                    "test_regression": TestStatus.FAILED,
                    "test_multi_regression": TestStatus.FAILED,
                    "test_true_flaky": TestStatus.PASSED,
                    "test_flaky_with_skip": TestStatus.PASSED,
                },
            ),
        ]

        paths: list[Path] = []
        for fname, ts, statuses in runs_data:
            evs = [
                TestEvidence(test_name=name, status=st, started_at=ts)
                for name, st in statuses.items()
            ]
            paths.append(save_evidence(evs, tmp_path / fname))

        report = compute_trends(paths)
        by_name = {t.test_name: t for t in report.tests}

        # Single bugfix (FAIL -> PASS -> PASS -> PASS): 1 transition -> NOT flaky
        assert by_name["test_bugfix"].transitions == 1
        assert by_name["test_bugfix"].is_flaky is False
        assert by_name["test_bugfix"].flakiness_score == pytest.approx(0.0)

        # Clean regression (PASS -> FAIL -> FAIL -> FAIL): 1 transition -> NOT flaky
        assert by_name["test_regression"].transitions == 1
        assert by_name["test_regression"].is_flaky is False
        assert by_name["test_regression"].flakiness_score == pytest.approx(0.0)

        # Sustained regression (PASS -> PASS -> FAIL -> FAIL): 1 transition -> NOT flaky
        assert by_name["test_multi_regression"].transitions == 1
        assert by_name["test_multi_regression"].is_flaky is False
        assert by_name["test_multi_regression"].flakiness_score == pytest.approx(0.0)

        # True oscillation (PASS -> FAIL -> PASS -> PASS): 2 transitions -> FLAKY
        assert by_name["test_true_flaky"].transitions == 2
        assert by_name["test_true_flaky"].is_flaky is True
        assert by_name["test_true_flaky"].flakiness_score == pytest.approx(2.0 / 3.0)

        # True oscillation across skip (PASS -> SKIP -> FAIL -> PASS): 2 transitions -> FLAKY
        assert by_name["test_flaky_with_skip"].transitions == 2
        assert by_name["test_flaky_with_skip"].is_flaky is True
        assert by_name["test_flaky_with_skip"].flakiness_score == pytest.approx(1.0)

        assert set(report.flaky_tests) == {"test_true_flaky", "test_flaky_with_skip"}

        # Configurable min_transitions=1 flags single transitions too
        strict_report = compute_trends(paths, min_transitions=1)
        assert "test_bugfix" in strict_report.flaky_tests
        assert "test_regression" in strict_report.flaky_tests

        # Configurable min_transitions=3 requires >= 3 transitions
        lenient_report = compute_trends(paths, min_transitions=3)
        assert lenient_report.flaky_tests == []
        assert evaluate_trend_gates(lenient_report, fail_on_flaky=True) == []

        with pytest.raises(ValueError, match="min_transitions"):
            compute_trends(paths, min_transitions=0)

        # Markdown & HTML render non-flaky single transitions as stable
        md = format_trends_markdown(report)
        assert "test_bugfix" in md
        html_doc = render_trends_html(report)
        assert "0% (stable)" in html_doc

    def test_discover_sorts_by_started_at_and_excludes_worker_shards(
        self, tmp_path: Path
    ) -> None:
        hist_dir = tmp_path / "history"
        hist_dir.mkdir()

        t1 = datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC)
        t2 = datetime(2026, 12, 2, 8, 0, 0, tzinfo=UTC)
        t3 = datetime(2026, 12, 3, 8, 0, 0, tzinfo=UTC)
        t4 = datetime(2026, 12, 4, 8, 0, 0, tzinfo=UTC)

        # Deliberately anti-chronological filenames (lexicographical order would be wrong!)
        p_oldest = save_evidence(
            [TestEvidence(test_name="test_login", status=TestStatus.FAILED, started_at=t1)],
            hist_dir / "zebra_run_10.json",
        )
        p_second = save_evidence(
            [TestEvidence(test_name="test_login", status=TestStatus.PASSED, started_at=t2)],
            hist_dir / "middle_run_2.json",
        )
        p_third = save_evidence(
            [TestEvidence(test_name="test_login", status=TestStatus.PASSED, started_at=t3)],
            hist_dir / "evidence.json",
        )
        p_newest = save_evidence(
            [TestEvidence(test_name="test_login", status=TestStatus.PASSED, started_at=t4)],
            hist_dir / "alpha_run_01.json",
        )

        # Worker shard files MUST be excluded during directory discovery
        save_evidence(
            [TestEvidence(test_name="test_shard_only", status=TestStatus.FAILED, started_at=t2)],
            hist_dir / "evidence.gw0.json",
        )
        save_evidence(
            [TestEvidence(test_name="test_shard_only", status=TestStatus.PASSED, started_at=t3)],
            hist_dir / "evidence.gw1.json",
        )
        save_evidence(
            [TestEvidence(test_name="test_shard_only", status=TestStatus.FAILED, started_at=t4)],
            hist_dir / "nested" / "evidence.worker_2.json",
        )

        discovered = discover_evidence_files([hist_dir])
        assert [p.resolve() for p in discovered] == [p_oldest, p_second, p_third, p_newest]

        # compute_trends sees true chronological order (FAIL -> PASS -> PASS -> PASS = bugfix, NOT flaky)
        report = compute_trends([hist_dir])
        assert report.run_count == 4
        assert [t.test_name for t in report.tests] == ["test_login"]
        assert report.tests[0].statuses == ["failed", "passed", "passed", "passed"]
        assert report.tests[0].is_flaky is False

    def test_zero_baseline_cost_floor_avoids_false_100_percent_spike(
        self, tmp_path: Path
    ) -> None:
        t0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
        p_zero = save_evidence(
            [
                TestEvidence(
                    test_name="test_cached_flow",
                    started_at=t0,
                    token_usage=TokenUsage(cost_usd=0.0),
                )
            ],
            tmp_path / "run_1.json",
        )
        p_tiny = save_evidence(
            [
                TestEvidence(
                    test_name="test_cached_flow",
                    started_at=t0 + timedelta(hours=1),
                    token_usage=TokenUsage(cost_usd=0.0004),
                )
            ],
            tmp_path / "run_2.json",
        )
        p_real = save_evidence(
            [
                TestEvidence(
                    test_name="test_cached_flow",
                    started_at=t0 + timedelta(hours=2),
                    token_usage=TokenUsage(cost_usd=0.0050),
                )
            ],
            tmp_path / "run_3.json",
        )

        # Default floor ($0.001): $0.00 -> $0.0004 is NOT a 100% spike
        tiny_report = compute_trends([p_zero, p_tiny])
        assert tiny_report.cost_delta_usd == pytest.approx(0.0004)
        assert tiny_report.cost_increase_pct == pytest.approx(0.0)
        assert tiny_report.tests[0].cost_delta_pct == pytest.approx(0.0)
        assert evaluate_trend_gates(tiny_report, max_cost_increase_pct=10.0) == []

        # Above default floor ($0.001): $0.00 -> $0.0050 IS reported as 100% spike
        real_report = compute_trends([p_zero, p_real])
        assert real_report.cost_increase_pct == pytest.approx(100.0)
        assert real_report.tests[0].cost_delta_pct == pytest.approx(100.0)
        gate_failures = evaluate_trend_gates(real_report, max_cost_increase_pct=25.0)
        assert len(gate_failures) == 1

        # Configurable min_cost_delta_usd floor
        strict_floor = compute_trends([p_zero, p_tiny], min_cost_delta_usd=0.0001)
        assert strict_floor.cost_increase_pct == pytest.approx(100.0)

        high_floor = compute_trends([p_zero, p_real], min_cost_delta_usd=0.01)
        assert high_floor.cost_increase_pct == pytest.approx(0.0)
        assert (
            evaluate_trend_gates(
                real_report, max_cost_increase_pct=25.0, min_cost_delta_usd=0.01
            )
            == []
        )


# ---------------------------------------------------------------------------
# 4. JUnit & Terminal Summary Hardening
# ---------------------------------------------------------------------------


class TestJUnitAndSummaryHardening:
    def test_junit_derives_classname_from_nodeid_and_emits_testsuites_aggregates(self) -> None:
        evidences = [
            TestEvidence(
                test_name="tests/e2e/test_checkout.py::TestCheckout::test_pay[stripe]",
                status=TestStatus.PASSED,
                duration_ms=1250.0,
            ),
            TestEvidence(
                test_name="tests/test_api.py::test_health",
                status=TestStatus.FAILED,
                duration_ms=500.0,
                error_message="Assertion failed",
            ),
            TestEvidence(
                test_name=r"tests\mobile\test_app.py::TestLogin::test_tap",
                status=TestStatus.ERROR,
                duration_ms=250.0,
                error_message="Driver crash",
            ),
            TestEvidence(
                test_name="tests/test_override.py::test_custom",
                status=TestStatus.SKIPPED,
                duration_ms=0.0,
                metadata={"classname": "custom.pkg.Suite", "skip_reason": "WIP"},
            ),
            TestEvidence(
                test_name="plain_test_without_nodeid",
                status=TestStatus.PASSED,
                duration_ms=1000.0,
            ),
        ]

        xml_str = render_junit_xml(evidences, suite_name="reinwright-ci")
        root = ET.fromstring(xml_str)

        # Aggregate counters on <testsuites>
        assert root.tag == "testsuites"
        assert root.attrib["tests"] == "5"
        assert root.attrib["failures"] == "1"
        assert root.attrib["errors"] == "1"
        assert root.attrib["skipped"] == "1"
        assert root.attrib["time"] == "3.000"

        suite = root.find("testsuite")
        assert suite is not None
        by_name = {tc.attrib["name"]: tc for tc in suite.findall("testcase")}

        assert (
            by_name["tests/e2e/test_checkout.py::TestCheckout::test_pay[stripe]"].attrib[
                "classname"
            ]
            == "tests.e2e.test_checkout.TestCheckout"
        )
        assert by_name["tests/test_api.py::test_health"].attrib["classname"] == "tests.test_api"
        assert (
            by_name[r"tests\mobile\test_app.py::TestLogin::test_tap"].attrib["classname"]
            == "tests.mobile.test_app.TestLogin"
        )
        assert (
            by_name["tests/test_override.py::test_custom"].attrib["classname"]
            == "custom.pkg.Suite"
        )
        assert by_name["plain_test_without_nodeid"].attrib["classname"] == "reinwright-ci"

    def test_terminal_summary_excludes_zero_trust_violated_records_from_passed(self) -> None:
        ev_clean_pass = TestEvidence(
            test_name="test_clean_pass",
            status=TestStatus.PASSED,
            verification=VerificationReport(passed=True),
        )
        ev_zt_violation = TestEvidence(
            test_name="test_ai_claimed_pass_but_zt_failed",
            status=TestStatus.PASSED,
            verification=VerificationReport(
                passed=False,
                invariant_violations=[
                    InvariantViolation(rule="no_5xx", message="Observed HTTP 500")
                ],
            ),
        )
        ev_regular_fail = TestEvidence(
            test_name="test_regular_fail",
            status=TestStatus.FAILED,
            error_message="boom",
        )
        ev_error = TestEvidence(
            test_name="test_error",
            status=TestStatus.ERROR,
            error_message="crash",
        )
        ev_skip = TestEvidence(
            test_name="test_skipped",
            status=TestStatus.SKIPPED,
        )

        # Single Zero-Trust-violated record must show 0 passed, 1 failed
        single_summary = format_terminal_summary([ev_zt_violation])
        assert "1 total | 0 passed | 1 failed | 0 error | Zero-Trust violations: 1" in single_summary
        assert "[ZERO-TRUST FAIL] test_ai_claimed_pass_but_zt_failed" in single_summary

        # Mixed suite: passed excludes ZT violation, failed includes it, counts sum to total
        suite_summary = format_terminal_summary(
            [ev_clean_pass, ev_zt_violation, ev_regular_fail, ev_error, ev_skip]
        )
        assert (
            "5 total | 1 passed | 2 failed | 1 error | 1 skipped | Zero-Trust violations: 1"
            in suite_summary
        )
        assert "[PASS] test_clean_pass" in suite_summary
        assert "[ZERO-TRUST FAIL] test_ai_claimed_pass_but_zt_failed" in suite_summary
