"""Offline tests for Reporting v2 (SVG charts, HTML5 v2 tabs, JUnit XML, SARIF 2.1.0, xdist merge)."""

from __future__ import annotations

import ast
import json
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta
from pathlib import Path

import reinwright
from reinwright.protocols import EvidenceSink
from reinwright.reporter import (
    HTMLReportSink,
    JUnitXMLSink,
    SARIFSink,
    format_terminal_summary,
    generate_html_report,
    generate_junit_report,
    generate_sarif_report,
    merge_evidences,
    render_html_report,
    render_junit_xml,
    render_network_waterfall_svg,
    render_percentile_bar_svg,
    render_sarif_report,
    render_web_vitals_cards_html,
    save_evidence,
    save_worker_evidence,
)
from reinwright.types import (
    A11yImpact,
    A11yReport,
    A11yViolation,
    ActionOutcome,
    ActionType,
    AgentAction,
    CDCContract,
    CDCInteraction,
    ContractViolation,
    LoadProfile,
    LoadTestResult,
    NetworkRecord,
    PageSnapshot,
    SecurityFinding,
    SecurityReport,
    SecuritySeverity,
    StepRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
    VerificationReport,
    VisualDiffResult,
    WebSocketMessageRecord,
    WebVitalsReport,
)
from tests.conftest import make_png_bytes

_RAW_SECRET = "sk-live-SUPERSECRET999999999999"
_REDACTED_SECRET = "sk-l***9999"


def _build_rich_v2_evidences() -> list[TestEvidence]:
    raw_png = make_png_bytes(width=160, height=100, color=(240, 244, 248))
    diff_png = make_png_bytes(width=160, height=100, color=(255, 220, 220))
    raw_b64 = PageSnapshot.encode_png(raw_png)
    diff_b64 = PageSnapshot.encode_png(diff_png)
    t0 = datetime(2026, 12, 14, 12, 0, 0, tzinfo=UTC)

    a11y_rep = A11yReport(
        url="https://app.example.com/checkout",
        passed=False,
        min_impact=A11yImpact.SERIOUS,
        checked_rules=["img-alt", "color-contrast"],
        violations=[
            A11yViolation(
                rule_id="img-alt",
                wcag="2.1-A",
                impact=A11yImpact.CRITICAL,
                selector='img.hero[data-x="<script>alert(1)</script>"]',
                html_snippet='<img src="x" onerror="alert(9)">',
                message="<img> missing alt attribute <svg onload=alert(1)>",
                help_url="https://dequeuniversity.com/rules/axe/4.9/image-alt",
            )
        ],
    )

    sec_rep = SecurityReport(
        url="https://app.example.com/checkout",
        passed=False,
        headers_checked={"strict-transport-security": False, "x-frame-options": True},
        cookies_checked=2,
        secrets_scanned=10,
        findings=[
            SecurityFinding(
                rule_id="secret-openai-key",
                category="secret",
                severity=SecuritySeverity.CRITICAL,
                location="network:response:GET https://app.example.com/api/me?<script>xss</script>",
                message="Potential OpenAI API key exposed.",
                redacted_evidence=_REDACTED_SECRET,
            ),
            SecurityFinding(
                rule_id="missing-header-strict-transport-security",
                category="headers",
                severity=SecuritySeverity.HIGH,
                location="https://app.example.com/checkout",
                message="Missing required security header: strict-transport-security",
                redacted_evidence="missing:strict-transport-security",
            ),
        ],
    )

    contract_viol = ContractViolation(
        kind="openapi_response_schema",
        endpoint="/api/orders/{id}",
        method="GET",
        path="$.total",
        expected="number",
        actual="string",
        message='Schema mismatch <script>alert("contract")</script>',
        severity="error",
    )

    load_res = LoadTestResult(
        name="checkout_load_<script>alert(2)</script>",
        profile=LoadProfile.CONSTANT_VUS,
        total_requests=100,
        success_count=96,
        error_count=4,
        error_rate=0.04,
        rps=48.5,
        duration_ms=2060.0,
        min_ms=12.0,
        max_ms=340.0,
        mean_ms=54.2,
        p50_ms=42.0,
        p90_ms=115.0,
        p95_ms=210.0,
        p99_ms=310.0,
        status_counts={"200": 96, "500": 4},
        sla_passed=False,
        sla_violations=["p95_ms 210.0 > max_p95_ms 150.0"],
    )

    visual_diff = VisualDiffResult(
        name="checkout_card_<img src=x onerror=alert(3)>",
        passed=False,
        mismatch_ratio=0.085,
        threshold=0.01,
        diff_pixels=1360,
        total_pixels=16000,
        baseline_path=".reinwright-baselines/checkout.png",
        diff_image_b64=diff_b64,
        message="Pixel mismatch exceeded threshold",
    )

    ev_v2 = TestEvidence(
        test_name="test_full_v2_pillars",
        status=TestStatus.FAILED,
        started_at=t0,
        duration_ms=1520.0,
        goals=["Complete checkout and verify all pillars"],
        steps=[
            StepRecord(
                step_index=1,
                goal="Click checkout",
                url_before="https://app.example.com/cart",
                url_after="https://app.example.com/checkout",
                action=AgentAction(action=ActionType.CLICK, mark_id=1, reason="Cached click"),
                outcome=ActionOutcome(
                    success=True,
                    target_x=50.0,
                    target_y=40.0,
                    target_description="[1] <button> Checkout",
                    url_after="https://app.example.com/checkout",
                    duration_ms=14.0,
                    screenshot_b64=raw_b64,
                ),
                duration_ms=14.0,
                screenshot_b64=raw_b64,
                from_cache=True,
                token_usage=TokenUsage(
                    prompt_tokens=0,
                    completion_tokens=0,
                    total_tokens=0,
                    cost_usd=0.0,
                    model="gpt-4o-mini",
                    provider="openai",
                    cached=True,
                ),
            ),
            StepRecord(
                step_index=2,
                goal="Confirm order",
                url_before="https://app.example.com/checkout",
                url_after="https://app.example.com/confirm",
                action=AgentAction(action=ActionType.CLICK, mark_id=2, reason="Healed click"),
                outcome=ActionOutcome(
                    success=True,
                    target_x=80.0,
                    target_y=60.0,
                    target_description="[2] <button> Confirm",
                    url_after="https://app.example.com/confirm",
                    duration_ms=35.0,
                    screenshot_b64=raw_b64,
                ),
                duration_ms=35.0,
                screenshot_b64=raw_b64,
                healed=True,
                token_usage=TokenUsage(
                    prompt_tokens=600,
                    completion_tokens=120,
                    total_tokens=720,
                    cost_usd=0.0042,
                    model="gpt-4o-mini<script>m</script>",
                    provider="openai",
                ),
            ),
        ],
        network=[
            NetworkRecord(
                method="POST",
                url="https://app.example.com/graphql",
                status=200,
                duration_ms=88.0,
                started_offset_ms=15.0,
                source="api",
                graphql_operation="CreateOrder",
            ),
            NetworkRecord(
                method="GET",
                url="https://app.example.com/api/orders/1",
                status=500,
                duration_ms=120.0,
                started_offset_ms=110.0,
                source="browser",
            ),
        ],
        ws_messages=[
            WebSocketMessageRecord(
                url="wss://app.example.com/ws",
                direction="received",
                payload={"event": "order_updated"},
                raw_text='{"event":"<script>ws</script>"}',
            )
        ],
        web_vitals=[
            WebVitalsReport(
                url="https://app.example.com/checkout?q=<script>wv</script>",
                lcp_ms=1850.0,
                cls=0.045,
                inp_ms=120.0,
                fcp_ms=900.0,
                ttfb_ms=240.0,
                dom_nodes=420,
                js_heap_mb=18.5,
                transfer_kb=312.4,
            )
        ],
        load_results=[load_res],
        visual_diffs=[visual_diff],
        contract_violations=[contract_viol],
        a11y_reports=[a11y_rep],
        security_reports=[sec_rep],
        cdc_contracts=[
            CDCContract(
                consumer="web-ui",
                provider="orders-api",
                interactions=[
                    CDCInteraction(method="GET", path="/api/orders/1", response_status=200)
                ],
            )
        ],
        token_usage=TokenUsage(
            prompt_tokens=600,
            completion_tokens=120,
            total_tokens=720,
            cost_usd=0.0042,
            model="gpt-4o-mini",
            provider="openai",
        ),
        verification=VerificationReport(
            passed=False,
            contract_violations=[contract_viol],
            visual_diffs=[visual_diff],
            sla_results=[load_res],
            a11y_reports=[a11y_rep],
            security_reports=[sec_rep],
        ),
        error_message="Combined v2 failure",
        metadata={"provider": "openai", "model": "gpt-4o-mini"},
    )

    ev_pass = TestEvidence(
        test_name="test_passing_api_check",
        status=TestStatus.PASSED,
        started_at=t0 + timedelta(seconds=5),
        duration_ms=145.0,
        network=[
            NetworkRecord(
                method="GET",
                url="https://app.example.com/health",
                status=200,
                duration_ms=22.0,
                source="api",
            )
        ],
        verification=VerificationReport(passed=True),
    )

    ev_err = TestEvidence(
        test_name="test_error_case",
        status=TestStatus.ERROR,
        started_at=t0 + timedelta(seconds=10),
        duration_ms=50.0,
        error_message="Browser crashed unexpectedly",
    )

    return [ev_v2, ev_pass, ev_err]


class TestSVGCharts:
    def test_network_waterfall_and_percentile_svg_and_web_vitals_html(self) -> None:
        assert "No network records" in render_network_waterfall_svg([])
        assert "No Web Vitals" in render_web_vitals_cards_html([])

        ev = _build_rich_v2_evidences()[0]
        waterfall_svg = render_network_waterfall_svg(
            [
                *ev.network,
                NetworkRecord(
                    method="GET",
                    url="https://app.example.com/<script>alert(1)</script>",
                    status=404,
                    duration_ms=40.0,
                    started_offset_ms=50.0,
                ),
            ]
        )
        assert "<svg" in waterfall_svg
        assert "CreateOrder" in ev.network[0].graphql_operation or "graphql" in waterfall_svg
        assert "<script>alert(1)</script>" not in waterfall_svg
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in waterfall_svg

        pct_svg = render_percentile_bar_svg(ev.load_results[0])
        assert "<svg" in pct_svg
        assert "SLA FAIL" in pct_svg
        assert "p95" in pct_svg
        assert "<script>alert(2)</script>" not in pct_svg

        vitals_html = render_web_vitals_cards_html(ev.web_vitals)
        assert "1850 ms" in vitals_html
        assert "0.045" in vitals_html
        assert "<script>wv</script>" not in vitals_html


class TestHTML5V2Report:
    def test_dynamic_tabs_badges_xss_zero_cdn_and_no_raw_secrets(self, tmp_path: Path) -> None:
        evidences = _build_rich_v2_evidences()
        html_doc = render_html_report(evidences, title="Reinwright v2 Report")

        # Zero external CDN links/scripts
        assert not re.search(r'<script[^>]+src=["\']https?://', html_doc, re.IGNORECASE)
        assert not re.search(r'<link[^>]+href=["\']https?://', html_doc, re.IGNORECASE)

        # All 7 v2 dynamic tabs present
        for tab_label in (
            "UI Timeline",
            "API &amp; Waterfall",
            "Contracts",
            "Performance",
            "A11y &amp; Security",
            "Visual Diff",
            "LLM Cost",
        ):
            assert tab_label in html_doc

        # Replay Cache badges & inline SVG charts
        assert "CACHE HIT" in html_doc
        assert "HEALED" in html_doc
        assert "rw-waterfall-svg" in html_doc
        assert "rw-percentile-svg" in html_doc
        assert "data:image/png;base64," in html_doc
        assert "$0.0042" in html_doc
        assert "CreateOrder" in html_doc
        assert "web-ui" in html_doc

        # Privacy critical: raw secret NEVER emitted; redacted evidence IS emitted
        assert _RAW_SECRET not in html_doc
        assert _REDACTED_SECRET in html_doc

        # XSS payloads escaped
        for raw_xss in (
            "<script>alert(1)</script>",
            "<svg onload=alert(1)>",
            '<img src="x" onerror="alert(9)">',
            "<script>xss</script>",
            '<script>alert("contract")</script>',
            "<script>alert(2)</script>",
            "<img src=x onerror=alert(3)>",
            "<script>wv</script>",
            "<script>m</script>",
        ):
            assert raw_xss not in html_doc

        out = generate_html_report(evidences, tmp_path / "v2.html")
        assert out.exists()
        sink = HTMLReportSink(title="Sink v2")
        assert isinstance(sink, EvidenceSink)
        sink_out = sink.write(evidences, tmp_path / "sink_v2.html")
        assert "Sink v2" in sink_out.read_text(encoding="utf-8")


class TestJUnitXMLReport:
    def test_junit_xml_parsing_and_sink(self, tmp_path: Path) -> None:
        evidences = _build_rich_v2_evidences()
        # Add a test whose status is PASSED but verification failed (Zero-Trust violation)
        zt_pass_override = TestEvidence(
            test_name="test_zt_override_\x00clean",
            status=TestStatus.PASSED,
            duration_ms=100.0,
            verification=VerificationReport(passed=False),
        )
        all_items = [*evidences, zt_pass_override]

        xml_str = render_junit_xml(all_items)
        root = ET.fromstring(xml_str)
        assert root.tag == "testsuites"
        suite = root.find("testsuite")
        assert suite is not None
        assert suite.attrib["tests"] == "4"
        assert suite.attrib["failures"] == "2"
        assert suite.attrib["errors"] == "1"

        cases = {tc.attrib["name"]: tc for tc in suite.findall("testcase")}
        assert cases["test_full_v2_pillars"].find("failure") is not None
        assert cases["test_passing_api_check"].find("failure") is None
        assert cases["test_passing_api_check"].find("error") is None
        assert cases["test_error_case"].find("error") is not None
        assert cases["test_zt_override_clean"].find("failure") is not None

        sink = JUnitXMLSink()
        assert isinstance(sink, EvidenceSink)
        written = sink.write(all_items, tmp_path / "junit.xml")
        assert written.exists()
        assert _RAW_SECRET not in written.read_text(encoding="utf-8")

        written2 = generate_junit_report(all_items, tmp_path / "junit2.xml")
        assert ET.fromstring(written2.read_text(encoding="utf-8")).tag == "testsuites"


class TestSARIFReport:
    def test_sarif_2_1_0_schema_dedup_and_redacted_secrets(self, tmp_path: Path) -> None:
        evidences = _build_rich_v2_evidences()
        sarif = render_sarif_report(evidences)

        assert sarif["version"] == "2.1.0"
        assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
        assert len(sarif["runs"]) == 1
        run = sarif["runs"][0]
        assert run["tool"]["driver"]["name"] == "Reinwright"
        rules = run["tool"]["driver"]["rules"]
        results = run["results"]

        rule_ids = {r["id"] for r in rules}
        assert "a11y/img-alt" in rule_ids
        assert "security/secret-openai-key" in rule_ids
        assert "security/missing-header-strict-transport-security" in rule_ids
        assert "contract/openapi_response_schema" in rule_ids

        # Deduplicated across TestEvidence and VerificationReport: 1 a11y + 2 sec + 1 contract = 4
        assert len(results) == 4

        serialized = json.dumps(sarif)
        assert _RAW_SECRET not in serialized
        assert _REDACTED_SECRET in serialized

        sink = SARIFSink()
        assert isinstance(sink, EvidenceSink)
        sarif_path = sink.write(evidences, tmp_path / "results.sarif")
        assert sarif_path.exists()
        sarif_path2 = generate_sarif_report(evidences, tmp_path / "results2.sarif")
        loaded = json.loads(sarif_path2.read_text(encoding="utf-8"))
        assert loaded["version"] == "2.1.0"
        assert _RAW_SECRET not in sarif_path2.read_text(encoding="utf-8")


class TestXdistMergeAndSummary:
    def test_save_worker_and_merge_evidences(self, tmp_path: Path) -> None:
        evidences = _build_rich_v2_evidences()
        report_dir = tmp_path / "report"

        p0 = save_worker_evidence([evidences[2]], report_dir, "gw0")
        p1 = save_worker_evidence([evidences[0], evidences[1]], report_dir, "gw1")
        # Duplicate entry in another worker file should be deduplicated
        p2 = save_worker_evidence([evidences[0]], report_dir, "gw2")

        assert p0 == (report_dir / "workers" / "gw0.json").resolve()
        assert p1.exists()
        assert p2.exists()

        # Also place a stale evidence.json in report_dir; merge_evidences(report_dir)
        # must prefer report_dir / "workers"/*.json when workers/ exists.
        save_evidence([evidences[0]], report_dir / "evidence.json")

        merged_from_report_dir = merge_evidences(report_dir)
        assert [ev.test_name for ev in merged_from_report_dir] == [
            "test_full_v2_pillars",
            "test_passing_api_check",
            "test_error_case",
        ]

        merged_from_workers_dir = merge_evidences(report_dir / "workers")
        assert len(merged_from_workers_dir) == 3

        merged_from_paths = merge_evidences([p0, p1, p2])
        assert len(merged_from_paths) == 3

    def test_terminal_summary_surfaces_v2_telemetry_and_exports(self) -> None:
        evidences = _build_rich_v2_evidences()
        summary = format_terminal_summary(evidences)
        assert "LLM Cost:" in summary
        assert "$0.0042" in summary
        assert "Cache hits: 1" in summary
        assert "Healed: 1" in summary
        assert "Audits: A11y 1 audit(s) (1 violation(s))" in summary
        assert "Security 1 audit(s) (2 finding(s))" in summary
        assert "SLA / Load: 0/1 passed" in summary
        assert "Peak p95: 210.0ms" in summary
        assert _RAW_SECRET not in summary

        # Lazy exports on top-level package
        assert reinwright.JUnitXMLSink is JUnitXMLSink
        assert reinwright.SARIFSink is SARIFSink
        assert reinwright.merge_evidences is merge_evidences


class TestReporterAcyclicity:
    def test_reporter_has_no_forbidden_pillar_or_harness_imports(self) -> None:
        reporter_dir = Path(__file__).resolve().parent.parent / "src" / "reinwright" / "reporter"
        forbidden_prefixes = (
            "reinwright.core",
            "reinwright.api",
            "reinwright.contracts",
            "reinwright.perf",
            "reinwright.audits",
            "reinwright.harness",
        )
        py_files = sorted(reporter_dir.rglob("*.py"))
        assert len(py_files) >= 9

        for py_file in py_files:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        assert not alias.name.startswith(forbidden_prefixes), (
                            f"{py_file.name} imports forbidden module {alias.name}"
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    assert not node.module.startswith(forbidden_prefixes), (
                        f"{py_file.name} imports forbidden module {node.module}"
                    )
