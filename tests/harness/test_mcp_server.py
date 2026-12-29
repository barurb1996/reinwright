"""Offline & optional live tests for Reinwright's clean v3 4-tool MCP server."""

from __future__ import annotations

import builtins
import http.server
import json
import socket
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from reinwright.core.driver import PlaywrightDriver
from reinwright.harness.cli import _cmd_mcp, build_parser
from reinwright.harness.cli import main as cli_main
from reinwright.harness.mcp import (
    CORE_TOOL_DEFINITIONS,
    TOOL_DEFINITIONS,
    MCPBrowserPool,
    ReinwrightMCPServer,
    _InvalidParamsError,
    _validate_tool_arguments,
    build_mcp_parser,
    build_mcp_sdk_server,
    inspect_failure,
    is_mcp_sdk_available,
    run_mcp_sdk_stdio,
    run_stdio_server,
    serve_stdio,
    verify_flow,
    verify_url,
)
from reinwright.harness.mcp import server as mcp_server_mod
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


class TestMCPv3ServerValidationAndDispatch:
    def test_lists_only_the_3_core_verification_gate_tools(self) -> None:
        server = ReinwrightMCPServer()
        try:
            tools = server.list_tools()
            assert TOOL_DEFINITIONS == CORE_TOOL_DEFINITIONS
            assert [t["name"] for t in tools] == [
                "verify_url",
                "verify_flow",
                "inspect_failure",
            ]
            for tool in tools:
                assert tool["description"]
                schema = tool["inputSchema"]
                assert schema["type"] == "object"
                assert schema["additionalProperties"] is False
                assert "properties" in schema
        finally:
            server.close()

    def test_call_tool_and_argument_validation(self) -> None:
        server = ReinwrightMCPServer()
        try:
            # Unknown tool
            unknown_res = server.call_tool("no_such_tool", {})
            assert unknown_res["isError"] is True
            assert "Unknown tool" in unknown_res["content"][0]["text"]

            # Removed legacy v1 tools return helpful v3 migration errors
            expected_migrations = {
                "probe_url_zero_trust": "verify_url",
                "run_zero_trust_tests": "verify_flow",
                "inspect_evidence": "inspect_failure",
                "summarize_evidence": "inspect_failure",
            }
            for legacy_name, replacement in expected_migrations.items():
                res = server.call_tool(legacy_name, {})
                assert res["isError"] is True
                msg = json.loads(res["content"][0]["text"])["error"]
                assert legacy_name in msg
                assert "removed in v3.0.0" in msg
                assert replacement in msg

                with pytest.raises(_InvalidParamsError, match=replacement):
                    _validate_tool_arguments(legacy_name, {})

            # Invalid tool name / non-dict arguments
            assert server.call_tool("", {})["isError"] is True
            assert server.call_tool("verify_url", "not-a-dict")["isError"] is True  # type: ignore[arg-type]

            # Missing required argument `url`
            missing_req = server.call_tool("verify_url", {})
            assert missing_req["isError"] is True
            assert "Missing required argument" in missing_req["content"][0]["text"]

            # Wrong type for boolean argument
            wrong_type = server.call_tool("verify_url", {"url": "https://example.com", "check_a11y": "yes"})
            assert wrong_type["isError"] is True
            assert "must be of type" in wrong_type["content"][0]["text"]

            # Enum violation
            bad_enum = server.call_tool(
                "verify_url", {"url": "https://example.com", "wait_until": "forever"}
            )
            assert bad_enum["isError"] is True
            assert "must be one of" in bad_enum["content"][0]["text"]

            # Minimum violation
            below_min = server.call_tool(
                "verify_url", {"url": "https://example.com", "timeout_s": 0}
            )
            assert below_min["isError"] is True
            assert "must be >=" in below_min["content"][0]["text"]

            # Unexpected extra argument
            extra_arg = server.call_tool("inspect_failure", {"bogus_key": True})
            assert extra_arg["isError"] is True
            assert "Unexpected argument" in extra_arg["content"][0]["text"]

            # NaN / Inf floats rejected in numeric fields
            for bad_num in (float("nan"), float("inf"), float("-inf")):
                non_finite = server.call_tool(
                    "verify_url", {"url": "https://example.com", "timeout_s": bad_num}
                )
                assert non_finite["isError"] is True
                assert "NaN or Infinity" in non_finite["content"][0]["text"]
        finally:
            server.close()

    def test_core_only_install_without_mcp_raises_clear_install_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        ev_file = tmp_path / "evidence.json"
        save_evidence(_build_sample_evidences(), ev_file)

        real_import = builtins.__import__

        def _block_mcp(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "mcp" or name.startswith("mcp."):
                raise ImportError("No module named 'mcp'")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", _block_mcp)

        assert is_mcp_sdk_available() is False

        # In-process ReinwrightMCPServer still works cleanly without `mcp` installed
        server = ReinwrightMCPServer()
        try:
            assert len(server.list_tools()) == 3
            res = server.call_tool("inspect_failure", {"evidence_path": str(ev_file)})
            assert res["isError"] is False
            payload = json.loads(res["content"][0]["text"])
            assert payload["failed_tests_count"] == 1
        finally:
            server.close()

        expected_msg = r'Official MCP SDK is required for .reinwright mcp.\. Install it with: pip install "reinwright\[mcp\]"'
        with pytest.raises(ImportError, match=expected_msg):
            build_mcp_sdk_server()
        with pytest.raises(ImportError, match=expected_msg):
            run_mcp_sdk_stdio()
        with pytest.raises(ImportError, match=expected_msg):
            run_stdio_server()
        with pytest.raises(ImportError, match=expected_msg):
            serve_stdio()


class TestInspectFailureMCPTool:
    def test_inspect_failure_redacts_all_secrets_and_dispatches_via_server(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        evidence_file = tmp_path / "evidence.json"
        save_evidence(_build_sample_evidences(), evidence_file)

        diag = inspect_failure(str(evidence_file))
        assert diag["status"] == "failed"
        assert diag["total_tests"] == 2
        assert diag["failed_tests_count"] == 1
        assert len(diag["tests"]) == 1

        test_entry = diag["tests"][0]
        assert test_entry["test_name"] == "tests/test_checkout.py::test_zero_trust_failure"
        assert test_entry["status"] == "zero_trust_failed"
        assert test_entry["primary_category"] == "backend_5xx"
        assert test_entry["artifacts"]["trace_path"] == ".reinwright-report/traces/test_zero_trust_failure.zip"

        # Zero raw secrets anywhere in serialized output
        serialized = json.dumps(diag)
        assert _RAW_OPENAI_SECRET not in serialized
        assert _RAW_AUTH_HEADER not in serialized
        assert "supersecretcookievalue" not in serialized

        # Dispatch through ReinwrightMCPServer.call_tool
        server = ReinwrightMCPServer()
        try:
            resp = server.call_tool("inspect_failure", {"evidence_path": str(evidence_file)})
            assert resp["isError"] is False
            parsed = json.loads(resp["content"][0]["text"])
            assert parsed["failed_tests_count"] == 1
        finally:
            server.close()


class TestVerifyFlowToolValidation:
    def test_verify_flow_builds_exact_command_and_redacts_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        report_dir = tmp_path / "mcp-report"
        captured: dict[str, Any] = {}

        from tests.fakes import FakePopen

        def _fake_popen(cmd: list[str], **kwargs: Any) -> FakePopen:
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            save_evidence(_build_sample_evidences(), report_dir / "evidence.json")
            return FakePopen(
                cmd,
                returncode=1,
                stdout=f"line1\nleaked={_RAW_OPENAI_SECRET}\n1 failed, 1 passed\n",
                stderr="warning line\n",
            )

        monkeypatch.setattr(subprocess, "Popen", _fake_popen)

        result = verify_flow(
            target="tests/test_checkout.py::test_zero_trust_failure",
            cache_mode="replay",
            evidence_dir=str(report_dir),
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
        assert captured["kwargs"]["stdout"] is subprocess.PIPE
        assert captured["kwargs"]["stderr"] is subprocess.PIPE
        assert captured["kwargs"]["text"] is True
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
            verify_flow(target=bad_target)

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
            verify_flow(target="tests/test_ok.py", extra_args=bad_extra)

    def test_rejects_invalid_cache_mode_and_evidence_dir(self) -> None:
        with pytest.raises(ValueError, match="cache_mode"):
            verify_flow(target="tests/test_ok.py", cache_mode="bogus")
        with pytest.raises(ValueError, match="Path traversal"):
            verify_flow(target="tests/test_ok.py", evidence_dir="../outside")
        with pytest.raises(ValueError, match="must not start with"):
            verify_flow(target="tests/test_ok.py", evidence_dir="-evil")


class TestVerifyUrlToolBasics:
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
            verify_url(bad_url)

        server = ReinwrightMCPServer()
        try:
            resp = server.call_tool("verify_url", {"url": bad_url})
            assert resp["isError"] is True
        finally:
            server.close()

    def test_verify_url_mocked_driver_full_telemetry_and_redaction(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pytest.importorskip("axe_playwright_python", reason="optional a11y extra not installed")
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

            def goto(self, url: str, *, wait_until: str = "load") -> None:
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
            lambda host, port, *a, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))
            ],
        )
        monkeypatch.setattr(PlaywrightDriver, "launch", staticmethod(_fake_launch))

        result = verify_url(
            "https://app.example.com/dashboard",
            check_a11y=True,
            check_security=True,
            check_vitals=True,
            timeout_s=12.0,
        )

        assert launch_calls == [{"headless": True, "timeout_ms": 12000, "include_screenshots": False}]
        assert fake_driver.closed is True
        assert result["llm_cost_usd"] == 0.0
        assert result["passed"] is False
        assert result["gate_status"] == "FAIL"
        assert any(e["kind"] == "http_5xx" and e["status"] == 503 for e in result["http_errors"])
        assert any(e["kind"] == "http_4xx" and e["status"] == 404 for e in result["http_errors"])
        assert any(e["kind"] == "failed_request" for e in result["http_errors"])
        assert len(result["console_errors"]) == 1
        assert result["page_errors"] == ["ReferenceError: boom is not defined"]
        assert result["web_vitals"]["lcp_ms"] == 310.0
        assert result["web_vitals"]["dom_nodes"] == 88
        assert result["a11y"]["passed"] is False
        assert result["a11y"]["violation_count"] == 1
        assert result["security_headers"]["passed"] is False
        assert result["security_headers"]["finding_count"] >= 1
        assert _RAW_OPENAI_SECRET not in json.dumps(result)

    def test_verify_url_playwright_unavailable_returns_is_error_true(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _broken_launch(**kwargs: Any) -> Any:
            raise OSError("Executable doesn't exist at chromium")

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))
            ],
        )
        monkeypatch.setattr(PlaywrightDriver, "launch", staticmethod(_broken_launch))

        with pytest.raises(RuntimeError, match="Unable to launch Playwright Chromium"):
            verify_url("https://example.com")

        class _BrokenChromiumPW:
            def start(self) -> Any:
                return self

            class chromium:
                @staticmethod
                def launch(**kwargs: Any) -> Any:
                    raise OSError("Executable doesn't exist at chromium")

            def stop(self) -> None:
                pass

        pool = MCPBrowserPool(playwright_factory=_BrokenChromiumPW)
        server = ReinwrightMCPServer(browser_pool=pool)
        try:
            resp = server.call_tool("verify_url", {"url": "https://example.com"})
            assert resp["isError"] is True
            assert "chromium" in resp["content"][0]["text"].lower()
        finally:
            server.close()

    @pytest.mark.browser
    def test_live_chromium_verify_url_local_http_server(self) -> None:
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
                result = verify_url(
                    f"http://127.0.0.1:{port}/",
                    check_a11y=True,
                    check_security=True,
                    check_vitals=True,
                    timeout_s=10.0,
                    allow_private_network=True,
                )
            except RuntimeError as exc:
                skip_or_fail_if_browser_required(
                    f"Playwright Chromium unavailable in test environment: {exc}"
                )

            assert result["llm_cost_usd"] == 0.0
            assert result["passed"] is True
            assert result["gate_status"] == "PASS"
            assert result["title"] == "Reinwright MCP Probe"
            assert result["http_errors"] == []
            assert result["console_errors"] == []
            assert result["page_errors"] == []
            assert result["a11y"]["passed"] is True
            assert result["security_headers"]["passed"] is True
            assert result["web_vitals"] is not None
        finally:
            httpd.shutdown()
            httpd.server_close()


class TestCLIMcpSubcommand:
    def test_cli_parser_dispatches_mcp_subcommand_and_rejects_removed_flags(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        parser = build_parser()
        args = parser.parse_args(["mcp"])
        assert args.command == "mcp"
        assert args.handler is _cmd_mcp
        assert args.transport == "sdk"

        called: dict[str, Any] = {
            "count": 0,
            "allow_private_network": None,
            "transport": None,
        }

        def _fake_stdio_server(
            *,
            allow_private_network: bool = False,
            transport: str = "sdk",
        ) -> None:
            called["count"] += 1
            called["allow_private_network"] = allow_private_network
            called["transport"] = transport

        monkeypatch.setattr(mcp_server_mod, "run_stdio_server", _fake_stdio_server)
        rc = cli_main(["mcp"])
        assert rc == 0
        assert called["count"] == 1
        assert called["allow_private_network"] is False
        assert called["transport"] == "sdk"

        rc_priv = cli_main(["mcp", "--allow-private-network", "--transport", "sdk"])
        assert rc_priv == 0
        assert called["count"] == 2
        assert called["allow_private_network"] is True
        assert called["transport"] == "sdk"

        # --legacy-tools removed in v3.0.0
        with pytest.raises(SystemExit) as exc_legacy:
            parser.parse_args(["mcp", "--legacy-tools"])
        assert exc_legacy.value.code == 2

        # --transport stdlib rejected with helpful migration guidance
        with pytest.raises(SystemExit) as exc_stdlib:
            parser.parse_args(["mcp", "--transport", "stdlib"])
        assert exc_stdlib.value.code == 2
        err_text = capsys.readouterr().err
        assert "stdlib" in err_text
        assert "reinwright[mcp]" in err_text

        # Standalone mcp parser also rejects --legacy-tools and --transport stdlib
        standalone = build_mcp_parser()
        assert standalone.parse_args([]).transport == "sdk"
        with pytest.raises(SystemExit):
            standalone.parse_args(["--legacy-tools"])
        with pytest.raises(SystemExit):
            standalone.parse_args(["--transport", "stdlib"])
