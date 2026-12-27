"""Offline & optional live tests for Reinwright's Zero-Dependency MCP server."""

from __future__ import annotations

import http.server
import io
import json
import socket
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from reinwright import __version__
from reinwright.harness import mcp_server
from reinwright.harness.cli import _cmd_mcp, build_parser
from reinwright.harness.cli import main as cli_main
from reinwright.harness.mcp_server import (
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR,
    MCP_PROTOCOL_VERSION,
    ReinwrightMCPServer,
    inspect_evidence,
    probe_url_zero_trust,
    run_stdio_server,
    run_zero_trust_tests,
    summarize_evidence,
)
from reinwright.reporter.summary import save_evidence
from reinwright.types import (
    A11yImpact,
    A11yReport,
    A11yViolation,
    ActionOutcome,
    ActionType,
    AgentAction,
    InvariantViolation,
    NetworkRecord,
    SecurityFinding,
    SecurityReport,
    SecuritySeverity,
    StepRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
    VerificationReport,
)
from tests.conftest import FakeBrowserDriver, skip_or_fail_if_browser_required

_RAW_OPENAI_SECRET = "sk-proj-supersecretkey1234567890abcdef"
_RAW_AUTH_HEADER = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue12345"


def _build_sample_evidences() -> list[TestEvidence]:
    passed_ev = TestEvidence(
        test_name="tests/test_checkout.py::test_happy_path",
        status=TestStatus.PASSED,
        duration_ms=120.5,
        steps=[
            StepRecord(
                step_index=1,
                goal="Open checkout",
                url_before="https://app.example.com/",
                url_after="https://app.example.com/checkout",
                action=AgentAction(action=ActionType.CLICK, mark_id=1, reason="Open cart"),
                outcome=ActionOutcome(success=True, url_after="https://app.example.com/checkout"),
                from_cache=True,
                healed=False,
            )
        ],
        verification=VerificationReport(passed=True),
        token_usage=TokenUsage(prompt_tokens=0, completion_tokens=0, total_tokens=0, cost_usd=0.0),
    )

    a11y_rep = A11yReport(
        url="https://app.example.com/checkout",
        passed=False,
        min_impact=A11yImpact.SERIOUS,
        violations=[
            A11yViolation(
                rule_id="img-alt",
                wcag="2.1-A",
                impact=A11yImpact.SERIOUS,
                selector="img.hero",
                message="Image missing alt attribute",
                help_url="https://dequeuniversity.com/rules/axe/4.9/image-alt",
            )
        ],
        checked_rules=["img-alt"],
    )
    sec_rep = SecurityReport(
        url="https://app.example.com/checkout",
        passed=False,
        findings=[
            SecurityFinding(
                rule_id="secret-leak-openai",
                category="secrets",
                severity=SecuritySeverity.CRITICAL,
                location="network:response:GET https://app.example.com/api/config",
                message="Potential OpenAI API key leaked in response body.",
                redacted_evidence="sk-p***cdef",
            )
        ],
        headers_checked={"content-security-policy": False},
        cookies_checked=1,
        secrets_scanned=5,
    )

    failed_ev = TestEvidence(
        test_name="tests/test_checkout.py::test_zero_trust_failure",
        status=TestStatus.FAILED,
        duration_ms=482.25,
        steps=[
            StepRecord(
                step_index=1,
                goal="Submit order",
                url_before="https://app.example.com/checkout",
                url_after="https://app.example.com/checkout",
                action=AgentAction(
                    action=ActionType.CLICK,
                    mark_id=7,
                    reason="Healed Submit button after layout redesign",
                ),
                outcome=ActionOutcome(success=True, url_after="https://app.example.com/checkout"),
                from_cache=False,
                healed=True,
                token_usage=TokenUsage(
                    prompt_tokens=600,
                    completion_tokens=150,
                    total_tokens=750,
                    cost_usd=0.00225,
                    model="gpt-4o-mini",
                    provider="openai",
                ),
            )
        ],
        network=[
            NetworkRecord(
                method="POST",
                url=f"https://app.example.com/api/orders?api_key={_RAW_OPENAI_SECRET}",
                status=500,
                resource_type="fetch",
                request_headers={
                    "authorization": _RAW_AUTH_HEADER,
                    "content-type": "application/json",
                },
                response_headers={
                    "set-cookie": "session=supersecretcookievalue",
                    "content-type": "application/json",
                },
                duration_ms=95.4,
            ),
            NetworkRecord(
                method="GET",
                url="https://app.example.com/api/ok",
                status=200,
                resource_type="fetch",
                duration_ms=12.0,
            ),
        ],
        console_errors=[f"Failed call with key {_RAW_OPENAI_SECRET}"],
        page_errors=["TypeError: Cannot read properties of null"],
        a11y_reports=[a11y_rep],
        security_reports=[sec_rep],
        verification=VerificationReport(
            passed=False,
            invariant_violations=[
                InvariantViolation(
                    rule="no_5xx",
                    message="Observed 1 HTTP 5xx response(s): POST /api/orders -> 500",
                )
            ],
            a11y_reports=[a11y_rep],
            security_reports=[sec_rep],
        ),
        error_message="Zero-Trust invariant violation: no_5xx",
        metadata={"trace_path": ".reinwright-report/traces/test_zero_trust_failure.zip"},
        token_usage=TokenUsage(
            prompt_tokens=600,
            completion_tokens=150,
            total_tokens=750,
            cost_usd=0.00225,
            model="gpt-4o-mini",
            provider="openai",
        ),
    )

    return [passed_ev, failed_ev]


class TestMCPJsonRpcProtocol:
    def test_initialize_notifications_ping_and_tools_list_over_stdio(self) -> None:
        requests = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        ]
        stdin = io.StringIO("\n".join(requests) + "\n")
        stdout = io.StringIO()

        run_stdio_server(stdin=stdin, stdout=stdout)

        lines = [line for line in stdout.getvalue().splitlines() if line.strip()]
        # notifications/initialized MUST NOT emit any response -> exactly 3 responses
        assert len(lines) == 3

        init_resp = json.loads(lines[0])
        assert init_resp["jsonrpc"] == "2.0"
        assert init_resp["id"] == 1
        assert init_resp["result"] == {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "reinwright", "version": __version__},
        }

        ping_resp = json.loads(lines[1])
        assert ping_resp == {"jsonrpc": "2.0", "id": 2, "result": {}}

        list_resp = json.loads(lines[2])
        assert list_resp["id"] == 3
        tools = list_resp["result"]["tools"]
        tool_names = [t["name"] for t in tools]
        assert tool_names == [
            "verify_url",
            "verify_flow",
            "diff_api_contract",
            "inspect_failure",
        ]
        for tool in tools:
            assert tool["description"]
            schema = tool["inputSchema"]
            assert schema["type"] == "object"
            assert "properties" in schema

    def test_content_length_framed_messages_with_utf8(self) -> None:
        msg1 = json.dumps({"jsonrpc": "2.0", "id": "utf8-✅", "method": "ping"}, ensure_ascii=False)
        msg2 = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"})
        frame1 = f"Content-Length: {len(msg1.encode('utf-8'))}\r\n\r\n{msg1}"
        frame2 = f"Content-Length: {len(msg2.encode('utf-8'))}\r\n\r\n{msg2}"

        stdin = io.StringIO(frame1 + frame2)
        stdout = io.StringIO()
        run_stdio_server(stdin=stdin, stdout=stdout)

        # Responses mirror Content-Length framing with exact UTF-8 byte lengths
        raw_out = stdout.getvalue()
        assert raw_out.startswith("Content-Length:")
        reader = io.StringIO(raw_out)
        parsed: list[dict[str, Any]] = []
        while True:
            payload = mcp_server._read_next_message(reader)
            if payload is None:
                break
            parsed.append(json.loads(payload))
        assert parsed == [
            {"jsonrpc": "2.0", "id": "utf8-✅", "result": {}},
            {"jsonrpc": "2.0", "id": 99, "result": {}},
        ]

    def test_jsonrpc_error_codes(self) -> None:
        server = ReinwrightMCPServer()

        # -32700 Parse error
        parse_err = server.handle_message("{not valid json")
        assert parse_err is not None
        assert parse_err["error"]["code"] == JSONRPC_PARSE_ERROR
        assert parse_err["id"] is None

        # -32600 Invalid request (non-object)
        non_obj = server.handle_message("[1, 2, 3]")
        assert non_obj is not None
        assert non_obj["error"]["code"] == JSONRPC_INVALID_REQUEST

        # -32600 Invalid request (bad jsonrpc version)
        bad_ver = server.handle_message({"jsonrpc": "1.0", "id": 10, "method": "ping"})
        assert bad_ver is not None
        assert bad_ver["id"] == 10
        assert bad_ver["error"]["code"] == JSONRPC_INVALID_REQUEST

        # -32601 Method not found
        unknown = server.handle_message({"jsonrpc": "2.0", "id": 11, "method": "unknown/method"})
        assert unknown is not None
        assert unknown["id"] == 11
        assert unknown["error"]["code"] == JSONRPC_METHOD_NOT_FOUND

        # Unknown notification (no id) -> no response
        assert server.handle_message({"jsonrpc": "2.0", "method": "notifications/custom"}) is None

        # Initialize server before testing tools/call parameter validation
        init_resp = server.handle_message(
            {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}}
        )
        assert init_resp is not None
        assert "result" in init_resp

        # -32602 Invalid params: missing params on tools/call
        missing_params = server.handle_message({"jsonrpc": "2.0", "id": 12, "method": "tools/call"})
        assert missing_params is not None
        assert missing_params["error"]["code"] == JSONRPC_INVALID_PARAMS

        # -32602 Invalid params: unknown tool
        unknown_tool = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {"name": "no_such_tool", "arguments": {}},
            }
        )
        assert unknown_tool is not None
        assert unknown_tool["error"]["code"] == JSONRPC_INVALID_PARAMS

        # -32602 Invalid params: missing required argument `url`
        missing_required = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {"name": "probe_url_zero_trust", "arguments": {}},
            }
        )
        assert missing_required is not None
        assert missing_required["error"]["code"] == JSONRPC_INVALID_PARAMS

        # -32602 Invalid params: wrong type for boolean argument
        wrong_type = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 15,
                "method": "tools/call",
                "params": {
                    "name": "inspect_evidence",
                    "arguments": {"only_failed": "yes"},
                },
            }
        )
        assert wrong_type is not None
        assert wrong_type["error"]["code"] == JSONRPC_INVALID_PARAMS

        # -32602 Invalid params: enum violation
        bad_enum = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 16,
                "method": "tools/call",
                "params": {
                    "name": "summarize_evidence",
                    "arguments": {"format": "xml"},
                },
            }
        )
        assert bad_enum is not None
        assert bad_enum["error"]["code"] == JSONRPC_INVALID_PARAMS

        # -32602 Invalid params: minimum violation
        below_min = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 17,
                "method": "tools/call",
                "params": {
                    "name": "probe_url_zero_trust",
                    "arguments": {"url": "https://example.com", "timeout_ms": 0},
                },
            }
        )
        assert below_min is not None
        assert below_min["error"]["code"] == JSONRPC_INVALID_PARAMS

        # -32602 Invalid params: NaN / Inf floats rejected in numeric fields
        for bad_num in (float("nan"), float("inf"), float("-inf")):
            non_finite = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 18,
                    "method": "tools/call",
                    "params": {
                        "name": "verify_url",
                        "arguments": {"url": "https://example.com", "timeout_s": bad_num},
                    },
                }
            )
            assert non_finite is not None
            assert non_finite["error"]["code"] == JSONRPC_INVALID_PARAMS

        # -32700 Parse error: raw JSON NaN/Infinity tokens rejected
        raw_nan = server.handle_message(
            '{"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"verify_url","arguments":{"url":"https://example.com","timeout_s":NaN}}}'
        )
        assert raw_nan is not None
        assert raw_nan["error"]["code"] == JSONRPC_PARSE_ERROR

    def test_header_line_limit_and_utf8_byte_overshoot_protection(self) -> None:
        # 1. Header-flood DoS rejected cleanly
        flood_headers = "Content-Length: 2\r\n" + "".join(
            f"X-Pad-{i}: val\r\n" for i in range(mcp_server.MAX_HEADER_LINES + 5)
        ) + "\r\n{}"
        with pytest.raises(ValueError, match="Header line count exceeds"):
            mcp_server._read_next_message(io.BytesIO(flood_headers.encode("ascii")))
        with pytest.raises(ValueError, match="Header line count exceeds"):
            mcp_server._read_next_message(io.StringIO(flood_headers))

        # 2. UTF-8 byte overshoot bug fix: Content-Length splitting a multi-byte char fails closed
        #    and rewinds seekable stream without consuming the overshooting character
        txt = io.StringIO("a✅b")  # 'a' (1B) + '✅' (3B) + 'b' (1B) = 5B
        with pytest.raises(ValueError, match="UTF-8|overshoots"):
            mcp_server._read_exact_utf8_bytes(txt, 2)
        assert txt.read() == "✅b"

        # Valid exact multi-byte UTF-8 boundary still succeeds cleanly
        txt_ok = io.StringIO("a✅b")
        assert mcp_server._read_exact_utf8_bytes(txt_ok, 4) == "a✅"
        assert txt_ok.read() == "b"


class TestEvidenceMCPTools:
    def test_inspect_evidence_full_and_only_failed_redacts_all_secrets(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        evidence_file = tmp_path / "evidence.json"
        save_evidence(_build_sample_evidences(), evidence_file)

        full = inspect_evidence(str(evidence_file), only_failed=False)
        assert full["status"] == "failed"
        assert full["total_tests"] == 2
        assert full["returned_tests"] == 2
        assert full["only_failed"] is False

        failed_only = inspect_evidence(str(evidence_file), only_failed=True)
        assert failed_only["total_tests"] == 2
        assert failed_only["returned_tests"] == 1
        assert failed_only["only_failed"] is True

        test_entry = failed_only["tests"][0]
        assert test_entry["test_name"] == "tests/test_checkout.py::test_zero_trust_failure"
        assert test_entry["status"] == "zero_trust_failed"
        assert test_entry["zero_trust_violation"] is True
        assert test_entry["trace_path"] == ".reinwright-report/traces/test_zero_trust_failure.zip"

        # Violations, failed requests, A11y, Security, LLM cost, healed steps
        violation_rules = {(v["category"], v["rule"]) for v in test_entry["violations"]}
        assert ("invariant", "no_5xx") in violation_rules
        assert ("a11y", "img-alt") in violation_rules
        assert ("security", "secret-leak-openai") in violation_rules

        assert len(test_entry["failed_requests"]) == 1
        failed_req = test_entry["failed_requests"][0]
        assert failed_req["status"] == 500
        assert failed_req["request_headers"]["authorization"] == "[REDACTED]"
        assert failed_req["response_headers"]["set-cookie"] == "[REDACTED]"

        assert len(test_entry["a11y_violations"]) == 1
        assert test_entry["a11y_violations"][0]["rule_id"] == "img-alt"

        assert len(test_entry["security_findings"]) == 1
        assert test_entry["security_findings"][0]["redacted_evidence"] == "sk-p***cdef"

        assert test_entry["token_usage"]["total_tokens"] == 750
        assert test_entry["token_usage"]["cost_usd"] == pytest.approx(0.00225)

        assert len(test_entry["healed_steps"]) == 1
        assert test_entry["healed_steps"][0]["step_index"] == 1
        assert "click (mark #7)" in test_entry["healed_steps"][0]["action"]

        # Zero raw secrets anywhere in serialized output
        serialized = json.dumps(failed_only)
        assert _RAW_OPENAI_SECRET not in serialized
        assert _RAW_AUTH_HEADER not in serialized
        assert "supersecretcookievalue" not in serialized

    def test_summarize_evidence_markdown_json_and_text_via_mcp(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        evidence_file = tmp_path / "evidence.json"
        save_evidence(_build_sample_evidences(), evidence_file)

        md = summarize_evidence(str(evidence_file), format="markdown")
        assert isinstance(md, str)
        assert "Reinwright Zero-Trust Test Summary" in md
        assert "test_zero_trust_failure" in md
        assert "Self-Healed Steps" in md

        as_json = summarize_evidence(str(evidence_file), format="json")
        assert isinstance(as_json, dict)
        assert as_json["status"] == "failed"
        assert as_json["summary"]["total"] == 2
        assert as_json["summary"]["healed_steps"] == 1

        as_text = summarize_evidence(str(evidence_file), format="text")
        assert isinstance(as_text, str)
        assert "Reinwright Zero-Trust Evidence Summary" in as_text

        with pytest.raises(ValueError, match="format must be one of"):
            summarize_evidence(str(evidence_file), format="xml")

        # Dispatch through MCP tools/call (legacy tool enabled explicitly)
        server = ReinwrightMCPServer(include_legacy_tools=True)
        server.handle_message({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {
                    "name": "summarize_evidence",
                    "arguments": {"path": str(evidence_file), "format": "markdown"},
                },
            }
        )
        assert resp is not None
        assert resp["result"]["isError"] is False
        assert "Reinwright Zero-Trust Test Summary" in resp["result"]["content"][0]["text"]


class TestRunZeroTrustTestsTool:
    def test_run_zero_trust_tests_builds_exact_command_and_reads_summary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        report_dir = tmp_path / "mcp-report"
        captured: dict[str, Any] = {}

        def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            save_evidence(_build_sample_evidences(), report_dir / "evidence.json")
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=1,
                stdout=f"line1\nleaked={_RAW_OPENAI_SECRET}\n1 failed, 1 passed\n",
                stderr="warning line\n",
            )

        monkeypatch.setattr(mcp_server.subprocess, "run", _fake_run)

        result = run_zero_trust_tests(
            target="tests/test_checkout.py::test_zero_trust_failure",
            cache_mode="replay",
            report_dir=str(report_dir),
            extra_args=[
                "-q",
                "-k",
                "zero_trust",
                "--maxfail=2",
                "--tb=short",
                "--reinwright-trace=on-failure",
                "--reinwright-screenshots=on-failure",
                "--reinwright-browser=chromium",
                "--reinwright-max-steps=10",
                "--reinwright-timeout=45",
            ],
        )

        assert captured["kwargs"]["shell"] is False
        assert captured["kwargs"]["capture_output"] is True
        assert captured["kwargs"]["text"] is True
        assert captured["kwargs"]["timeout"] == 300
        assert captured["cmd"] == [
            sys.executable,
            "-m",
            "pytest",
            "tests/test_checkout.py::test_zero_trust_failure",
            "--reinwright-cache=replay",
            f"--reinwright-report-dir={report_dir}",
            "-q",
            "-k",
            "zero_trust",
            "--maxfail=2",
            "--tb=short",
            "--reinwright-trace=on-failure",
            "--reinwright-screenshots=on-failure",
            "--reinwright-browser=chromium",
            "--reinwright-max-steps=10",
            "--reinwright-timeout=45",
        ]

        assert result["exit_code"] == 1
        assert result["passed"] is False
        assert result["summary"] is not None
        assert result["summary"]["summary"]["total"] == 2
        assert _RAW_OPENAI_SECRET not in result["stdout_tail"]

    @pytest.mark.parametrize(
        "bad_target",
        [
            "",
            "   ",
            "../escape/test_x.py",
            "tests/../../etc/passwd",
            "-k",
            "--version",
            "tests/test_a.py; echo pwn",
            "tests/test_a.py\x00evil",
        ],
    )
    def test_rejects_unsafe_targets(self, bad_target: str) -> None:
        with pytest.raises(ValueError):
            run_zero_trust_tests(target=bad_target)

    @pytest.mark.parametrize(
        "bad_extra",
        [
            ["-c", "evil.ini"],
            ["-c=evil.ini"],
            ["-o", "addopts=--help"],
            ["--confcutdir=."],
            ["--rootdir=/tmp"],
            ["--unknown-flag"],
            ["-k", "foo; rm -rf /"],
            ["--maxfail=0"],
            ["--tb=evil"],
            ["--reinwright-browser=safari"],
            ["--reinwright-screenshots=invalid"],
            ["--reinwright-trace=../../etc"],
            ["--reinwright-max-steps=-5"],
            ["--reinwright-timeout=0"],
            ["-k"],
        ],
    )
    def test_rejects_unsafe_extra_args(self, bad_extra: list[str]) -> None:
        with pytest.raises(ValueError):
            run_zero_trust_tests(target="tests/test_ok.py", extra_args=bad_extra)

    def test_rejects_invalid_cache_mode_and_report_dir(self) -> None:
        with pytest.raises(ValueError, match="cache_mode"):
            run_zero_trust_tests(target="tests/test_ok.py", cache_mode="bogus")
        with pytest.raises(ValueError, match="Path traversal"):
            run_zero_trust_tests(target="tests/test_ok.py", report_dir="../outside")
        with pytest.raises(ValueError, match="must not start with"):
            run_zero_trust_tests(target="tests/test_ok.py", report_dir="-evil")


class TestProbeUrlZeroTrustTool:
    @pytest.mark.parametrize(
        "bad_url",
        [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<h1>hi</h1>",
            "ftp://example.com/file",
            "http://",
            "",
        ],
    )
    def test_rejects_non_http_urls_directly_and_via_mcp(self, bad_url: str) -> None:
        with pytest.raises(ValueError):
            probe_url_zero_trust(bad_url)

        server = ReinwrightMCPServer(include_legacy_tools=True)
        server.handle_message({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "probe_url_zero_trust", "arguments": {"url": bad_url}},
            }
        )
        assert resp is not None
        assert resp["result"]["isError"] is True

    def test_probe_url_zero_trust_mocked_driver_full_telemetry(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _ProbeFakeDriver(FakeBrowserDriver):
            def __init__(self) -> None:
                super().__init__(
                    url="https://app.example.com/dashboard",
                    title="Dashboard",
                    cookies=[
                        {
                            "name": "session_id",
                            "value": "abc",
                            "secure": False,
                            "httpOnly": False,
                            "sameSite": "None",
                        }
                    ],
                    local_storage={"leaked_key": _RAW_OPENAI_SECRET},
                )

            def goto(self, url: str) -> None:
                super().goto(url)
                self.emit_network(
                    NetworkRecord(
                        method="GET",
                        url=url,
                        status=200,
                        resource_type="document",
                        response_headers={"content-type": "text/html"},
                        duration_ms=35.0,
                    )
                )
                self.emit_network(
                    NetworkRecord(
                        method="GET",
                        url="https://app.example.com/api/broken",
                        status=503,
                        resource_type="fetch",
                        duration_ms=80.0,
                    )
                )
                self.emit_network(
                    NetworkRecord(
                        method="GET",
                        url="https://app.example.com/api/missing",
                        status=404,
                        resource_type="fetch",
                        duration_ms=20.0,
                    )
                )
                self.emit_network(
                    NetworkRecord(
                        method="GET",
                        url="https://app.example.com/api/timeout",
                        failed=True,
                        failure_text="net::ERR_TIMED_OUT",
                        resource_type="fetch",
                    )
                )
                self.emit_console_error(f"API error using {_RAW_OPENAI_SECRET}")
                self.emit_page_error("ReferenceError: boom is not defined")

            def evaluate(self, script: str) -> Any:
                if "largest-contentful-paint" in script:
                    return {
                        "url": self._url,
                        "lcp_ms": 310.0,
                        "cls": 0.02,
                        "fcp_ms": 140.0,
                        "ttfb_ms": 42.0,
                        "dom_nodes": 88,
                        "transfer_kb": 44.5,
                    }
                return {
                    "checked_rules": ["img-alt", "html-has-lang"],
                    "violations": [
                        {
                            "rule_id": "img-alt",
                            "wcag": "2.1-A",
                            "impact": "serious",
                            "selector": "img#logo",
                            "html_snippet": "<img id='logo'>",
                            "message": "Image missing alt attribute",
                        }
                    ],
                }

        fake_driver = _ProbeFakeDriver()
        launch_calls: list[dict[str, Any]] = []

        def _fake_launch(**kwargs: Any) -> _ProbeFakeDriver:
            launch_calls.append(kwargs)
            return fake_driver

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))],
        )
        monkeypatch.setattr(mcp_server.PlaywrightDriver, "launch", staticmethod(_fake_launch))

        result = probe_url_zero_trust(
            "https://app.example.com/dashboard",
            check_a11y=True,
            check_security=True,
            check_web_vitals=True,
            timeout_ms=12000,
        )

        assert launch_calls == [{"headless": True, "timeout_ms": 12000, "include_screenshots": False}]
        assert fake_driver.closed is True
        assert result["cost_usd"] == 0.0
        assert result["llm_calls"] == 0
        assert result["passed"] is False
        assert len(result["http_5xx"]) == 1
        assert result["http_5xx"][0]["status"] == 503
        assert len(result["http_4xx"]) == 1
        assert result["http_4xx"][0]["status"] == 404
        assert len(result["failed_requests"]) == 1
        assert len(result["console_errors"]) == 1
        assert result["page_errors"] == ["ReferenceError: boom is not defined"]
        assert result["web_vitals"]["lcp_ms"] == 310.0
        assert result["web_vitals"]["dom_nodes"] == 88
        assert result["a11y"]["passed"] is False
        assert result["a11y"]["violation_count"] == 1
        assert result["security"]["passed"] is False
        assert result["security"]["finding_count"] >= 1
        assert any(v["rule"] == "no_5xx" for v in result["invariant_violations"])
        assert any(v["rule"] == "no_console_errors" for v in result["invariant_violations"])
        assert any(v["rule"] == "no_page_errors" for v in result["invariant_violations"])

        # Raw secret must NEVER appear anywhere in probe output
        assert _RAW_OPENAI_SECRET not in json.dumps(result)

    def test_probe_url_playwright_unavailable_returns_is_error_true(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _broken_launch(**kwargs: Any) -> Any:
            raise OSError("Executable doesn't exist at chromium")

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))],
        )
        monkeypatch.setattr(mcp_server.PlaywrightDriver, "launch", staticmethod(_broken_launch))

        with pytest.raises(RuntimeError, match="Unable to launch Playwright Chromium"):
            probe_url_zero_trust("https://example.com")

        class _BrokenChromiumPW:
            def start(self) -> Any:
                return self

            class chromium:
                @staticmethod
                def launch(**kwargs: Any) -> Any:
                    raise OSError("Executable doesn't exist at chromium")

            def stop(self) -> None:
                pass

        pool = mcp_server.MCPBrowserPool(playwright_factory=_BrokenChromiumPW)
        server = ReinwrightMCPServer(include_legacy_tools=True, browser_pool=pool)
        server.handle_message({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "probe_url_zero_trust",
                    "arguments": {"url": "https://example.com"},
                },
            }
        )
        assert resp is not None
        assert resp["result"]["isError"] is True
        assert "chromium" in resp["result"]["content"][0]["text"].lower()
        server.close()

    @pytest.mark.browser
    def test_live_chromium_probe_local_http_server(self) -> None:
        html_body = (
            b"<!doctype html><html lang='en'><head><title>Reinwright MCP Probe</title></head>"
            b"<body><main><h1>Hello Zero-Trust</h1></main></body></html>"
        )

        class _QuietHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Strict-Transport-Security", "max-age=31536000")
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.end_headers()
                self.wfile.write(html_body)

            def log_message(self, format: str, *args: Any) -> None:
                pass

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _QuietHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            try:
                result = probe_url_zero_trust(
                    f"http://127.0.0.1:{port}/",
                    check_a11y=True,
                    check_security=True,
                    check_web_vitals=True,
                    timeout_ms=10000,
                    allow_private_network=True,
                )
            except RuntimeError as exc:
                skip_or_fail_if_browser_required(
                    f"Playwright Chromium unavailable in test environment: {exc}"
                )

            assert result["cost_usd"] == 0.0
            assert result["llm_calls"] == 0
            assert result["passed"] is True
            assert result["title"] == "Reinwright MCP Probe"
            assert result["http_5xx"] == []
            assert result["console_errors"] == []
            assert result["page_errors"] == []
            assert result["a11y"]["passed"] is True
            assert result["security"]["passed"] is True
            assert result["web_vitals"] is not None
        finally:
            httpd.shutdown()
            httpd.server_close()


class TestCLIMcpSubcommand:
    def test_cli_parser_dispatches_mcp_subcommand(self, monkeypatch: pytest.MonkeyPatch) -> None:
        parser = build_parser()
        args = parser.parse_args(["mcp"])
        assert args.command == "mcp"
        assert args.handler is _cmd_mcp

        called: dict[str, Any] = {
            "count": 0,
            "allow_private_network": None,
            "transport": None,
            "include_legacy_tools": None,
        }

        def _fake_stdio_server(
            *,
            allow_private_network: bool = False,
            transport: str = "auto",
            include_legacy_tools: bool = False,
        ) -> None:
            called["count"] += 1
            called["allow_private_network"] = allow_private_network
            called["transport"] = transport
            called["include_legacy_tools"] = include_legacy_tools

        monkeypatch.setattr(mcp_server, "run_stdio_server", _fake_stdio_server)
        rc = cli_main(["mcp"])
        assert rc == 0
        assert called["count"] == 1
        assert called["allow_private_network"] is False
        assert called["transport"] == "auto"
        assert called["include_legacy_tools"] is False

        rc_legacy = cli_main(["mcp", "--legacy-tools"])
        assert rc_legacy == 0
        assert called["count"] == 2
        assert called["include_legacy_tools"] is True
