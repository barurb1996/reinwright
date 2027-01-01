"""Offline tests for standalone HTML Evidence Report and JSON evidence summary."""

from __future__ import annotations

import re
from pathlib import Path

from reinwright.core.grounding import draw_action_marker
from reinwright.protocols import EvidenceSink
from reinwright.reporter.html_report import (
    HTMLReportSink,
    generate_html_report,
    render_html_report,
)
from reinwright.reporter.summary import (
    format_terminal_summary,
    load_evidence,
    save_evidence,
)
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AssertionResult,
    ExtractionRecord,
    InvariantViolation,
    NetworkExpectation,
    NetworkRecord,
    PageSnapshot,
    StepRecord,
    TestEvidence,
    TestStatus,
    VerificationReport,
)
from tests.conftest import make_png_bytes


def _build_sample_evidences() -> list[TestEvidence]:
    import importlib.util

    raw_png = make_png_bytes(width=180, height=110, color=(235, 240, 248))
    annotated_png = (
        draw_action_marker(raw_png, x=90.0, y=55.0, label="CLICK #3")
        if importlib.util.find_spec("PIL") is not None
        else raw_png
    )
    raw_b64 = PageSnapshot.encode_png(raw_png)
    ann_b64 = PageSnapshot.encode_png(annotated_png)

    passing_test = TestEvidence(
        test_name="test_saucedemo_checkout",
        status=TestStatus.PASSED,
        duration_ms=842.5,
        goals=["Log in and purchase Sauce Labs Backpack"],
        steps=[
            StepRecord(
                step_index=1,
                goal="Log in and purchase Sauce Labs Backpack",
                url_before="https://www.saucedemo.com/",
                url_after="https://www.saucedemo.com/inventory.html",
                action=AgentAction(
                    action=ActionType.CLICK,
                    mark_id=3,
                    reason="Click Login button",
                ),
                outcome=ActionOutcome(
                    success=True,
                    target_x=90.0,
                    target_y=55.0,
                    target_description="[3] <button> Login",
                    url_after="https://www.saucedemo.com/inventory.html",
                    duration_ms=42.0,
                    screenshot_b64=ann_b64,
                ),
                duration_ms=42.0,
                screenshot_b64=raw_b64,
                annotated_screenshot_b64=ann_b64,
            )
        ],
        extractions=[
            ExtractionRecord(
                prompt="Extract checkout totals",
                schema_name="CheckoutSummary",
                url="https://www.saucedemo.com/checkout-step-two.html",
                raw_output={"subtotal": 29.99, "tax": 2.40, "total": 32.39},
                validated_output={"subtotal": 29.99, "tax": 2.40, "total": 32.39},
                succeeded=True,
                duration_ms=15.0,
            )
        ],
        network=[
            NetworkRecord(
                method="POST",
                url="https://www.saucedemo.com/api/orders",
                status=201,
                resource_type="fetch",
                request_body={"item": "Sauce Labs Backpack"},
                response_body={"order_id": "ORD-1001", "total": 32.39},
                duration_ms=65.2,
            )
        ],
        network_expectations=[
            NetworkExpectation(
                description="Order creation API",
                url_pattern="/api/orders",
                method="POST",
                status=201,
                response_schema_name="OrderResponse",
            )
        ],
        verification=VerificationReport(
            passed=True,
            network_results=[
                AssertionResult(
                    name="Order creation API",
                    category="network",
                    passed=True,
                    message="Matched 1 call with HTTP 201",
                )
            ],
            assertion_results=[
                AssertionResult(
                    name="expect_url",
                    category="state",
                    passed=True,
                    expected="/checkout-complete.html",
                    actual="https://www.saucedemo.com/checkout-complete.html",
                )
            ],
        ),
    )

    failing_xss_test = TestEvidence(
        test_name='test_zero_trust_xss_<script>alert("xss")</script>',
        status=TestStatus.FAILED,
        duration_ms=412.0,
        goals=["Click checkout <img src=x onerror=alert(1)>"],
        steps=[
            StepRecord(
                step_index=1,
                goal="Click checkout",
                url_before="https://app.example.com/cart",
                url_after="https://app.example.com/cart",
                action=AgentAction(
                    action=ActionType.CLICK,
                    mark_id=1,
                    reason="Clicked <b>Checkout</b> <script>evil()</script>",
                ),
                outcome=ActionOutcome(
                    success=True,
                    target_x=45.0,
                    target_y=30.0,
                    target_description="[1] <button> Checkout",
                    url_after="https://app.example.com/cart",
                    duration_ms=18.0,
                    screenshot_b64=ann_b64,
                ),
                duration_ms=18.0,
                screenshot_b64=raw_b64,
                annotated_screenshot_b64=ann_b64,
            )
        ],
        network=[
            NetworkRecord(
                method="POST",
                url="https://app.example.com/api/pay?q=<script>alert(1)</script>",
                status=500,
                response_body={"error": "<script>alert('boom')</script>"},
                duration_ms=95.0,
            )
        ],
        console_errors=['Uncaught Error: <script>alert("console")</script>'],
        page_errors=["ReferenceError: checkout is not defined"],
        verification=VerificationReport(
            passed=False,
            invariant_violations=[
                InvariantViolation(
                    rule="no_console_errors",
                    message="Observed 1 console error",
                ),
                InvariantViolation(
                    rule="no_5xx",
                    message="Observed HTTP 500 on POST /api/pay",
                ),
            ],
            network_results=[
                AssertionResult(
                    name="POST /api/pay",
                    category="network",
                    passed=False,
                    message="Expected status 200, got 500",
                    expected=200,
                    actual=500,
                )
            ],
        ),
        error_message="Zero-Trust violation: 2 invariant violation(s), 1 network contract failure",
    )
    return [passing_test, failing_xss_test]


class TestEvidencePersistenceAndSummary:
    def test_save_and_load_evidence_roundtrip_and_directory_loading(self, tmp_path: Path) -> None:
        evidences = _build_sample_evidences()
        list_path = tmp_path / "evidence.json"
        save_evidence(evidences, list_path)

        loaded = load_evidence(list_path)
        assert len(loaded) == 2
        assert loaded[0].test_name == "test_saucedemo_checkout"
        assert loaded[1].status == TestStatus.FAILED

        # Sharded directory loading (evidence.*.json shards)
        dir_path = tmp_path / "bundle"
        save_evidence(evidences[0], dir_path / "evidence.gw0.json")
        save_evidence(evidences[1], dir_path / "evidence.gw1.json")
        loaded_dir = load_evidence(dir_path)
        assert len(loaded_dir) == 2

    def test_format_terminal_summary_shows_pass_and_fail(self) -> None:
        evidences = _build_sample_evidences()
        summary = format_terminal_summary(evidences)
        assert "test_saucedemo_checkout" in summary
        assert "no_console_errors" in summary or "FAILED" in summary.upper()


class TestHTMLReportGenerator:
    def test_render_html_report_self_contained_complete_and_xss_safe(self) -> None:
        evidences = _build_sample_evidences()
        html_doc = render_html_report(evidences, title="Reinwright Audit Report")

        # Valid HTML5 document
        assert html_doc.lstrip().lower().startswith("<!doctype html>")
        assert "</html>" in html_doc.lower()
        assert "Reinwright Audit Report" in html_doc

        # Self-contained: no external CDN script or stylesheet tags
        assert not re.search(r'<script[^>]+src=["\']https?://', html_doc, re.IGNORECASE)
        assert not re.search(r'<link[^>]+href=["\']https?://', html_doc, re.IGNORECASE)

        # Embedded screenshots, network, extractions, invariants/assertions
        assert "data:image/png;base64," in html_doc
        assert "test_saucedemo_checkout" in html_doc
        assert "CheckoutSummary" in html_doc
        assert "/api/orders" in html_doc
        assert "no_console_errors" in html_doc
        assert "no_5xx" in html_doc
        assert "ReferenceError: checkout is not defined" in html_doc

        # XSS safety: raw attacker payloads must NEVER appear unescaped
        assert '<script>alert("xss")</script>' not in html_doc
        assert "<img src=x onerror=alert(1)>" not in html_doc
        assert "<script>evil()</script>" not in html_doc
        assert "&lt;script&gt;" in html_doc

    def test_generate_html_report_and_sink_protocol(self, tmp_path: Path) -> None:
        evidences = _build_sample_evidences()
        out_path = tmp_path / "nested" / "report.html"

        written = generate_html_report(evidences, out_path, title="Nested Report")
        assert written.exists()
        assert "Nested Report" in written.read_text(encoding="utf-8")

        sink = HTMLReportSink()
        assert isinstance(sink, EvidenceSink)
        sink_out = tmp_path / "sink_report.html"
        sink_written = sink.write(evidences, sink_out)
        assert sink_written.exists()
        assert "data:image/png;base64," in sink_written.read_text(encoding="utf-8")

    def test_c1_direct_render_html_report_redacts_all_fields(self, tmp_path: Path) -> None:
        """C1 P0-4: direct render_html_report / generate_html_report never emit raw secrets."""
        key_a = "sk-proj-1234567890abcdef1234567890"
        key_b = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
        key_c = "sk-ant-api03-1234567890abcdef1234567890"
        jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJ1c2VyMSJ9."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        ev = TestEvidence(
            test_name="test_direct_html_redaction",
            status=TestStatus.PASSED,
            metadata={"platform": f"ios-{jwt}"},
            network=[
                NetworkRecord(
                    method="POST",
                    url="https://api.example.com/graphql",
                    status=200,
                    graphql_operation=f"GetOrder_{key_a}",
                )
            ],
            network_expectations=[
                NetworkExpectation(
                    method="GET",
                    url_pattern=f"https://api.example.com/items?api_key={key_c}",
                    description=f"fetch items {key_b}",
                )
            ],
        )
        html_doc = render_html_report(ev, title=f"Report {key_a}")
        for raw in (key_a, key_b, key_c, jwt):
            assert raw not in html_doc
        out = tmp_path / "direct.html"
        generate_html_report(ev, out, title=f"Report {key_a}")
        disk_html = out.read_text(encoding="utf-8")
        for raw in (key_a, key_b, key_c, jwt):
            assert raw not in disk_html

    def test_security_pass_card_does_not_render_low_findings_as_red_failures(self) -> None:
        from reinwright.types import SecurityFinding, SecurityReport, SecuritySeverity

        ev_pass = TestEvidence(
            test_name="test_sec_pass_with_low",
            status=TestStatus.PASSED,
            security_reports=[
                SecurityReport(
                    url="https://app.example.com",
                    passed=True,
                    min_severity=SecuritySeverity.MEDIUM,
                    findings=[
                        SecurityFinding(
                            rule_id="missing-header-referrer-policy",
                            category="headers",
                            severity=SecuritySeverity.LOW,
                            location="https://app.example.com",
                            message="Referrer-Policy missing",
                        )
                    ],
                )
            ],
        )
        html_pass = render_html_report(ev_pass)
        assert "SECURITY PASS" in html_pass
        assert "missing-header-referrer-policy" in html_pass
        assert 'class="row-fail"' not in html_pass
        assert "badge badge-fail\">LOW" not in html_pass

        ev_mixed = TestEvidence(
            test_name="test_sec_fail_with_low_and_high",
            status=TestStatus.FAILED,
            security_reports=[
                SecurityReport(
                    url="https://app.example.com",
                    passed=False,
                    min_severity=SecuritySeverity.MEDIUM,
                    findings=[
                        SecurityFinding(
                            rule_id="low-note",
                            category="headers",
                            severity=SecuritySeverity.LOW,
                            message="Informational low",
                        ),
                        SecurityFinding(
                            rule_id="high-bug",
                            category="headers",
                            severity=SecuritySeverity.HIGH,
                            message="Critical header missing",
                        ),
                    ],
                )
            ],
        )
        html_mixed = render_html_report(ev_mixed)
        assert "SECURITY FAIL" in html_mixed
        assert "badge badge-neutral\">LOW" in html_mixed
        assert "badge badge-fail\">HIGH" in html_mixed

    def test_direct_render_html_report_redacts_invariants_ct_and_llm_metadata(self) -> None:
        from reinwright.types import InvariantConfig, TokenUsage

        c_dom = "DOMPASS9876543210"
        c_forb = "sk-live-CANARYFORB1234567890"
        c_ct = "sk-live-CANARYCT1234567890ab"
        c_prov = "sk-live-CANARYPROV1234567890"
        c_model = "sk-live-CANARYMODEL123456789"
        c_step = "sk-live-CANARYSTEP1234567890"
        c_ext = "sk-live-CANARYEXT1234567890a"

        ev = TestEvidence(
            test_name="test_direct_html_redaction",
            status=TestStatus.PASSED,
            invariants=InvariantConfig(
                allowed_domains=[f"https://admin:{c_dom}@app.example.com"],
                forbidden_url_patterns=[rf"/admin\?token={c_forb}"],
            ),
            metadata={"provider": f"openai-{c_prov}", "model": f"gpt-{c_model}"},
            network=[
                NetworkRecord(
                    method="GET",
                    url="https://app.example.com/api",
                    status=200,
                    response_headers={"Content-Type": f"application/{c_ct}; charset=utf-8"},
                )
            ],
            steps=[
                StepRecord(
                    step_index=1,
                    goal="open",
                    url_before="https://app.example.com/",
                    url_after="https://app.example.com/",
                    action=AgentAction(action=ActionType.WAIT),
                    outcome=ActionOutcome(success=True),
                    token_usage=TokenUsage(
                        model=f"step-{c_step}",
                        prompt_tokens=1,
                        completion_tokens=1,
                        total_tokens=2,
                        cost_usd=0.01,
                    ),
                )
            ],
            extractions=[
                ExtractionRecord(
                    prompt="read",
                    schema_name="S",
                    url="https://app.example.com/",
                    succeeded=True,
                    token_usage=TokenUsage(
                        model=f"ext-{c_ext}",
                        prompt_tokens=1,
                        completion_tokens=1,
                        total_tokens=2,
                        cost_usd=0.01,
                    ),
                )
            ],
        )
        rendered = render_html_report(ev)
        for canary in (c_dom, c_forb, c_ct, c_prov, c_model, c_step, c_ext):
            assert canary not in rendered, f"Unredacted canary leaked in direct HTML: {canary}"
