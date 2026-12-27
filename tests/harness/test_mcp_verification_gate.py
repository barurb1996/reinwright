"""Comprehensive unit & integration tests for Reinwright v2.0 MCP Verification Gate.

Covers:
- Official `mcp` SDK server (`build_mcp_sdk_server`, `run_mcp_sdk_stdio`) round-trips
  over in-memory `ClientSession` streams.
- Graceful fallback to built-in stdlib JSON-RPC 2.0 transport when `mcp` is unavailable.
- MCP protocol version negotiation (`2024-11-05`, `2025-03-26`, `2025-06-18`, fallback).
- 4 Coding-Agent Verification Gate tools:
  1. `verify_url` (PASS/FAIL, 4xx/5xx, console/page errors, axe-core A11y,
     security headers, Web Vitals budgets, SSRF protection, strict redaction).
  2. `verify_flow` (mocked & real pytest targets, `.reinwright-cache/*.json` replay
     verification, Playwright Trace `.zip` discovery, argument injection blocking).
  3. `diff_api_contract` (traffic vs OpenAPI, spec vs spec, snapshot vs traffic,
     breaking vs non-breaking categorization, strict redaction).
  4. `inspect_failure` (multi-category root causes, prioritized `actionable_fixes`,
     trace & screenshot artifacts, strict secret + PII/email redaction).
- Real Chromium end-to-end tests (`@pytest.mark.browser`) against a local HTTP server.
"""

from __future__ import annotations

import asyncio
import builtins
import http.server
import io
import json
import socket
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from reinwright.contracts.snapshot import save_traffic_schema_snapshot
from reinwright.harness import mcp_server
from reinwright.harness.mcp_server import (
    MCP_PROTOCOL_VERSION,
    SUPPORTED_MCP_PROTOCOL_VERSIONS,
    ReinwrightMCPServer,
    build_mcp_parser,
    build_mcp_sdk_server,
    diff_api_contract,
    inspect_failure,
    is_mcp_sdk_available,
    negotiate_protocol_version,
    run_mcp_sdk_stdio,
    run_stdio_server,
    serve_stdio,
    verify_flow,
    verify_url,
)
from reinwright.reporter.summary import save_evidence
from reinwright.types import (
    A11yImpact,
    A11yReport,
    A11yViolation,
    AssertionResult,
    AuthMatrixFinding,
    AuthMatrixReport,
    ContractViolation,
    FuzzFinding,
    FuzzReport,
    IdempotencyReport,
    InvariantConfig,
    InvariantViolation,
    LoadTestResult,
    MobileA11yReport,
    MobileA11yViolation,
    MobilePlatform,
    NetworkRecord,
    SecurityFinding,
    SecurityReport,
    SecuritySeverity,
    TestEvidence,
    TestStatus,
    VerificationReport,
    VisualDiffResult,
)
from tests.conftest import FakeBrowserDriver

_SECRET_API_KEY = "sk-proj-VerifyGateSecretKey9876543210abcd"
_SECRET_BEARER = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzQifQ.sig9876543210"
_SECRET_EMAIL = "alice.developer@corp.example.com"
_SECRET_COOKIE = "session_id=topsecretcookievalue999"
_SECRET_PASSWORD = "password=UltraSecretPass42!"


# ---------------------------------------------------------------------------
# Helpers & Mock Drivers
# ---------------------------------------------------------------------------


class _CleanVerifyDriver(FakeBrowserDriver):
    def __init__(self, url: str = "https://app.example.com/home") -> None:
        super().__init__(url=url, title="Clean App")

    def goto(self, url: str, *, wait_until: str = "load") -> None:
        super().goto(url)
        self.emit_network(
            NetworkRecord(
                method="GET",
                url=url,
                status=200,
                resource_type="document",
                response_headers={
                    "content-type": "text/html; charset=utf-8",
                    "strict-transport-security": "max-age=31536000; includeSubDomains",
                    "content-security-policy": "default-src 'self'",
                    "x-content-type-options": "nosniff",
                    "x-frame-options": "DENY",
                    "referrer-policy": "no-referrer",
                },
                duration_ms=25.0,
            )
        )

    def evaluate(self, script: str) -> Any:
        if "largest-contentful-paint" in script:
            return {
                "url": self._url,
                "lcp_ms": 220.0,
                "cls": 0.01,
                "fcp_ms": 110.0,
                "ttfb_ms": 30.0,
                "dom_nodes": 42,
                "transfer_kb": 18.2,
            }
        return {"checked_rules": ["img-alt", "html-has-lang"], "violations": []}


class _BuggyVerifyDriver(FakeBrowserDriver):
    def __init__(self) -> None:
        super().__init__(
            url="https://app.example.com/checkout",
            title="Broken Checkout",
            local_storage={"leaked": _SECRET_API_KEY},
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
                duration_ms=40.0,
            )
        )
        self.emit_network(
            NetworkRecord(
                method="POST",
                url=f"https://app.example.com/api/pay?api_key={_SECRET_API_KEY}",
                status=500,
                resource_type="fetch",
                duration_ms=112.0,
            )
        )
        self.emit_network(
            NetworkRecord(
                method="GET",
                url="https://app.example.com/api/coupon",
                status=404,
                resource_type="fetch",
                duration_ms=15.0,
            )
        )
        self.emit_network(
            NetworkRecord(
                method="GET",
                url="https://app.example.com/api/stream",
                failed=True,
                failure_text="net::ERR_CONNECTION_REFUSED",
                resource_type="fetch",
            )
        )
        self.emit_console_error(f"Checkout failed for {_SECRET_EMAIL} using {_SECRET_API_KEY}")
        self.emit_page_error(f"TypeError: Cannot read properties of undefined ({_SECRET_BEARER})")

    def evaluate(self, script: str) -> Any:
        if "largest-contentful-paint" in script:
            return {
                "url": self._url,
                "lcp_ms": 4800.0,
                "cls": 0.35,
                "fcp_ms": 950.0,
                "ttfb_ms": 180.0,
                "dom_nodes": 520,
                "transfer_kb": 420.0,
            }
        return {
            "checked_rules": ["img-alt", "color-contrast"],
            "violations": [
                {
                    "rule_id": "img-alt",
                    "wcag": "2.1-A",
                    "impact": "serious",
                    "selector": "img.product-thumb",
                    "message": "Image element is missing an alt attribute",
                }
            ],
        }


def _sample_openapi_spec() -> dict[str, Any]:
    return {
        "openapi": "3.0.3",
        "info": {"title": "Orders API", "version": "1.0.0"},
        "paths": {
            "/api/orders": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "headers": {
                                "X-Request-Id": {
                                    "required": True,
                                    "schema": {"type": "string"},
                                }
                            },
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["id", "status", "total_cents"],
                                        "properties": {
                                            "id": {"type": "string"},
                                            "status": {
                                                "type": "string",
                                                "enum": ["pending", "paid", "shipped"],
                                            },
                                            "total_cents": {"type": "integer"},
                                        },
                                    }
                                }
                            },
                        }
                    }
                }
            },
            "/api/health": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "Healthy",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["ok"],
                                        "properties": {"ok": {"type": "boolean"}},
                                    }
                                }
                            },
                        }
                    }
                }
            },
        },
    }


def _build_rich_failure_evidence(tmp_path: Path) -> Path:
    traces_dir = tmp_path / "traces"
    traces_dir.mkdir(parents=True, exist_ok=True)
    trace_zip = traces_dir / "test_checkout_broken.zip"
    trace_zip.write_bytes(b"PK\x05\x06" + b"\x00" * 18)

    shots_dir = tmp_path / "screenshots"
    shots_dir.mkdir(parents=True, exist_ok=True)
    shot_png = shots_dir / "test_checkout_broken_step1.png"
    shot_png.write_bytes(b"\x89PNG\r\n\x1a\n")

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
                message=f"Missing alt on hero image for {_SECRET_EMAIL}",
            )
        ],
    )
    sec_rep = SecurityReport(
        url="https://app.example.com/checkout",
        passed=False,
        findings=[
            SecurityFinding(
                rule_id="missing-header-content-security-policy",
                category="headers",
                severity=SecuritySeverity.HIGH,
                location="https://app.example.com/checkout",
                message="Missing Content-Security-Policy response header.",
                redacted_evidence="content-security-policy: missing",
            )
        ],
        headers_checked={"content-security-policy": False},
    )
    cv = ContractViolation(
        kind="openapi_schema_type_mismatch",
        endpoint="/api/orders",
        method="POST",
        path="responseBody.total_cents",
        expected="integer",
        actual="not-a-number",
        message=f"Expected integer for total_cents; token={_SECRET_API_KEY}",
    )

    failing_ev = TestEvidence(
        test_name="tests/test_checkout.py::test_checkout_broken",
        status=TestStatus.FAILED,
        invariants=InvariantConfig(no_4xx=True),
        network=[
            NetworkRecord(
                method="POST",
                url=f"https://app.example.com/api/orders?api_key={_SECRET_API_KEY}",
                status=500,
                resource_type="fetch",
                request_headers={"authorization": _SECRET_BEARER, "cookie": _SECRET_COOKIE},
                duration_ms=145.0,
            ),
            NetworkRecord(
                method="GET",
                url="https://app.example.com/api/missing",
                status=404,
                resource_type="fetch",
                duration_ms=12.0,
            ),
        ],
        console_errors=[
            f"Console err for {_SECRET_EMAIL} {_SECRET_PASSWORD} {_SECRET_COOKIE}"
        ],
        page_errors=[f"TypeError: null deref with {_SECRET_BEARER}"],
        a11y_reports=[a11y_rep],
        security_reports=[sec_rep],
        contract_violations=[cv],
        load_results=[
            LoadTestResult(
                name="checkout_load",
                sla_passed=False,
                sla_violations=["p95 latency 980ms > 500ms budget"],
            )
        ],
        verification=VerificationReport(
            passed=False,
            invariant_violations=[
                InvariantViolation(rule="no_5xx", message="Observed 1 HTTP 5xx response(s)")
            ],
            assertion_results=[
                AssertionResult(
                    name="order_total_matches",
                    passed=False,
                    expected=4900,
                    actual=0,
                    message=f"Expected order total 4900 for {_SECRET_EMAIL}, got 0",
                )
            ],
            a11y_reports=[a11y_rep],
            security_reports=[sec_rep],
            contract_violations=[cv],
        ),
        error_message=f"Order failed with {_SECRET_API_KEY}",
        metadata={
            "trace_path": str(trace_zip),
            "screenshot_paths": [str(shot_png)],
        },
    )

    passing_ev = TestEvidence(
        test_name="tests/test_checkout.py::test_checkout_ok",
        status=TestStatus.PASSED,
        verification=VerificationReport(passed=True),
    )

    ev_path = tmp_path / "evidence.json"
    save_evidence([passing_ev, failing_ev], ev_path)
    return ev_path


# ---------------------------------------------------------------------------
# 1. Official `mcp` SDK Integration + Stdlib Fallback + Protocol Negotiation
# ---------------------------------------------------------------------------


class TestOfficialMcpSdkAndFallback:
    def test_official_mcp_sdk_lists_all_tools_and_invokes_all_four_gate_tools(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert is_mcp_sdk_available() is True
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))],
        )

        # Provide a mock browser pool returning _CleanVerifyDriver
        class _FakePool:
            def run_with_driver(self, *, timeout_ms: int, fn: Callable[[Any], Any]) -> Any:
                return fn(_CleanVerifyDriver())

            def close(self) -> None:
                pass

        # Prepare fixture files for verify_flow (cache), diff_api_contract, inspect_failure
        cache_dir = tmp_path / ".reinwright-cache"
        cache_dir.mkdir()
        cache_file = cache_dir / "checkout.json"
        cache_file.write_text(
            json.dumps(
                {
                    "version": 1,
                    "test_name": "test_checkout",
                    "entries": {
                        "k1": {"action": "click", "mark_id": 1, "reason": "Click Pay"},
                    },
                }
            ),
            encoding="utf-8",
        )
        ev_path = _build_rich_failure_evidence(tmp_path)

        import anyio
        from mcp import ClientSession
        from mcp.shared.memory import create_client_server_memory_streams

        rw_server = ReinwrightMCPServer(browser_pool=_FakePool())  # type: ignore[arg-type]
        sdk_server = build_mcp_sdk_server(rw_server)

        async def _exercise() -> dict[str, Any]:
            async with (
                create_client_server_memory_streams() as (client_streams, server_streams),
                anyio.create_task_group() as tg,
            ):
                tg.start_soon(
                    sdk_server.run,
                    server_streams[0],
                    server_streams[1],
                    sdk_server.create_initialization_options(),
                )
                async with ClientSession(client_streams[0], client_streams[1]) as session:
                    init = await session.initialize()
                    tools_resp = await session.list_tools()
                    tool_names = [tool.name for tool in tools_resp.tools]

                    verify_url_res = await session.call_tool(
                        "verify_url", {"url": "https://app.example.com/home"}
                    )
                    verify_flow_res = await session.call_tool(
                        "verify_flow", {"target": ".reinwright-cache/checkout.json"}
                    )
                    diff_res = await session.call_tool(
                        "diff_api_contract",
                        {
                            "baseline_spec": _sample_openapi_spec(),
                            "records": [
                                {
                                    "method": "GET",
                                    "url": "https://api.example.com/api/orders",
                                    "status": 200,
                                    "response_headers": {
                                        "content-type": "application/json",
                                        "x-request-id": "req-1",
                                    },
                                    "response_body": {
                                        "id": "ord-1",
                                        "status": "paid",
                                        "total_cents": 1200,
                                    },
                                }
                            ],
                        },
                    )
                    inspect_res = await session.call_tool(
                        "inspect_failure", {"evidence_path": str(ev_path)}
                    )
                    unknown_res = await session.call_tool("nonexistent_tool", {})
                tg.cancel_scope.cancel()
                return {
                    "server_name": init.server_info.name,
                    "tool_names": tool_names,
                    "verify_url": verify_url_res,
                    "verify_flow": verify_flow_res,
                    "diff_api_contract": diff_res,
                    "inspect_failure": inspect_res,
                    "unknown": unknown_res,
                }

        out = asyncio.run(_exercise())
        assert out["server_name"] == "reinwright"
        assert set(out["tool_names"]) == {
            "verify_url",
            "verify_flow",
            "diff_api_contract",
            "inspect_failure",
        }

        url_payload = json.loads(out["verify_url"].content[0].text)
        assert out["verify_url"].is_error is False
        assert url_payload["gate_status"] == "PASS"
        assert url_payload["llm_cost_usd"] == 0.0

        flow_payload = json.loads(out["verify_flow"].content[0].text)
        assert out["verify_flow"].is_error is False
        assert flow_payload["gate_status"] == "SCHEMA_VALID_ONLY"
        assert flow_payload["mode"] == "schema_validation_only"
        assert flow_payload["browser_replayed"] is False
        assert flow_payload["schema_valid"] is True
        assert flow_payload["passed"] is False

        diff_payload = json.loads(out["diff_api_contract"].content[0].text)
        assert out["diff_api_contract"].is_error is False
        assert diff_payload["gate_status"] == "PASS"
        assert diff_payload["checked_requests"] == 1

        inspect_payload = json.loads(out["inspect_failure"].content[0].text)
        assert out["inspect_failure"].is_error is False
        assert inspect_payload["failed_tests_count"] == 1
        assert inspect_payload["tests"][0]["primary_category"] == "backend_5xx"

        assert out["unknown"].is_error is True

    def test_clean_fallback_to_stdlib_when_mcp_sdk_unavailable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_import = builtins.__import__

        def _blocked_mcp_import(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "mcp" or name.startswith("mcp."):
                raise ImportError("simulated missing mcp extra")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", _blocked_mcp_import)

        assert is_mcp_sdk_available() is False

        with pytest.raises(ImportError, match="reinwright\\[mcp\\]"):
            build_mcp_sdk_server()

        with pytest.raises(ImportError, match="reinwright\\[mcp\\]"):
            run_mcp_sdk_stdio()

        with pytest.raises(ImportError, match="reinwright\\[mcp\\]"):
            run_stdio_server(transport="sdk")

        # `transport="auto"` falls back cleanly to stdlib JSON-RPC 2.0 on real stdio
        req_stream = io.StringIO(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18"},
                }
            )
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            + "\n"
        )
        resp_stream = io.StringIO()
        monkeypatch.setattr(sys, "stdin", req_stream)
        monkeypatch.setattr(sys, "stdout", resp_stream)

        serve_stdio(transport="auto")

        lines = [ln for ln in resp_stream.getvalue().splitlines() if ln.strip()]
        assert len(lines) == 2
        assert json.loads(lines[0])["result"]["protocolVersion"] == "2025-06-18"
        assert json.loads(lines[1]) == {"jsonrpc": "2.0", "id": 2, "result": {}}

    def test_transport_selection_and_cli_parser(self, monkeypatch: pytest.MonkeyPatch) -> None:
        parser = build_mcp_parser()
        assert parser.parse_args([]).transport == "auto"
        assert parser.parse_args(["--transport", "sdk"]).transport == "sdk"
        assert parser.parse_args(["--transport", "stdlib"]).transport == "stdlib"

        with pytest.raises(ValueError, match="transport must be one of"):
            run_stdio_server(transport="bogus")  # type: ignore[arg-type]

        called: list[str] = []

        def _fake_sdk_stdio(server: Any = None, **kwargs: Any) -> int:
            called.append("sdk")
            return 0

        monkeypatch.setattr(mcp_server, "run_mcp_sdk_stdio", _fake_sdk_stdio)
        monkeypatch.setattr(mcp_server, "is_mcp_sdk_available", lambda: True)

        # Real stdio + transport=auto dispatches to official SDK when available
        run_stdio_server(transport="auto")
        assert called == ["sdk"]

        # Custom streams + transport=auto uses stdlib loop cleanly
        stdin = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"}) + "\n")
        stdout = io.StringIO()
        run_stdio_server(stdin=stdin, stdout=stdout, transport="auto")
        assert json.loads(stdout.getvalue().strip()) == {"jsonrpc": "2.0", "id": 7, "result": {}}
        assert called == ["sdk"]  # SDK not called for programmatic StringIO streams


class TestProtocolVersionNegotiation:
    @pytest.mark.parametrize("version", SUPPORTED_MCP_PROTOCOL_VERSIONS)
    def test_negotiates_exact_supported_protocol_version(self, version: str) -> None:
        assert negotiate_protocol_version(version) == version
        server = ReinwrightMCPServer()
        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": version},
            }
        )
        assert resp is not None
        assert resp["result"]["protocolVersion"] == version
        assert server.protocol_version == version

    def test_omitted_and_unsupported_protocol_versions_fallback_cleanly(self) -> None:
        # Omitted -> backward-compatible default MCP_PROTOCOL_VERSION (2024-11-05)
        server_default = ReinwrightMCPServer()
        resp_default = server_default.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        )
        assert resp_default is not None
        assert resp_default["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION

        # Unsupported -> server's latest supported version
        server_fallback = ReinwrightMCPServer()
        resp_fallback = server_fallback.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": {"protocolVersion": "1999-01-01"},
            }
        )
        assert resp_fallback is not None
        assert resp_fallback["result"]["protocolVersion"] == SUPPORTED_MCP_PROTOCOL_VERSIONS[0]
        assert resp_fallback["result"]["protocolVersion"] in SUPPORTED_MCP_PROTOCOL_VERSIONS


# ---------------------------------------------------------------------------
# 2. `verify_url` Tool Tests
# ---------------------------------------------------------------------------


class TestVerifyUrlTool:
    def test_verify_url_clean_page_passes_at_zero_cost(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        driver = _CleanVerifyDriver()
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))],
        )
        monkeypatch.setattr(
            mcp_server.PlaywrightDriver, "launch", staticmethod(lambda **_: driver)
        )

        res = verify_url(
            "https://app.example.com/home",
            timeout_s=10.0,
            wait_until="networkidle",
            max_lcp_ms=2500.0,
            max_cls=0.1,
        )

        assert driver.closed is True
        assert res["gate_status"] == "PASS"
        assert res["passed"] is True
        assert res["llm_cost_usd"] == 0.0
        assert res["http_errors"] == []
        assert res["console_errors"] == []
        assert res["page_errors"] == []
        assert res["a11y"]["passed"] is True
        assert res["a11y"]["violation_count"] == 0
        assert res["security_headers"]["passed"] is True
        assert res["web_vitals"]["lcp_ms"] == 220.0
        assert res["actionable_issues"] == []

    def test_verify_url_buggy_page_fails_with_actionable_issues_and_redaction(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        driver = _BuggyVerifyDriver()
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))],
        )
        monkeypatch.setattr(
            mcp_server.PlaywrightDriver, "launch", staticmethod(lambda **_: driver)
        )

        res = verify_url(
            "https://app.example.com/checkout",
            check_4xx=True,
            max_lcp_ms=2500.0,
            max_cls=0.1,
        )

        assert driver.closed is True
        assert res["gate_status"] == "FAIL"
        assert res["passed"] is False
        assert res["llm_cost_usd"] == 0.0
        assert len(res["http_errors"]) == 3  # 500, 404, failed request
        assert any(e["kind"] == "http_5xx" and e["status"] == 500 for e in res["http_errors"])
        assert any(e["kind"] == "http_4xx" and e["status"] == 404 for e in res["http_errors"])
        assert any(e["kind"] == "failed_request" for e in res["http_errors"])
        assert len(res["console_errors"]) == 1
        assert len(res["page_errors"]) == 1
        assert res["a11y"]["passed"] is False
        assert res["a11y"]["violation_count"] == 1
        assert res["security_headers"]["passed"] is False
        assert len(res["web_vitals"]["budget_violations"]) == 2
        categories = {item["category"] for item in res["actionable_issues"]}
        assert {
            "backend_5xx",
            "http_4xx",
            "network_failure",
            "frontend_page_error",
            "console_error",
            "a11y_violation",
            "security_header",
            "perf_budget",
        } <= categories

        # Strict secret & PII redaction
        serialized = json.dumps(res)
        for secret in (_SECRET_API_KEY, _SECRET_BEARER, _SECRET_EMAIL):
            assert secret not in serialized

    def test_verify_url_check_4xx_false_ignores_404_when_otherwise_clean(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _Only404Driver(_CleanVerifyDriver):
            def goto(self, url: str, *, wait_until: str = "load") -> None:
                super().goto(url, wait_until=wait_until)
                self.emit_network(
                    NetworkRecord(
                        method="GET",
                        url="https://app.example.com/favicon.ico",
                        status=404,
                        resource_type="image",
                    )
                )

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))],
        )
        monkeypatch.setattr(
            mcp_server.PlaywrightDriver, "launch", staticmethod(lambda **_: _Only404Driver())
        )

        strict_res = verify_url("https://app.example.com/home", check_4xx=True)
        assert strict_res["gate_status"] == "FAIL"
        assert len(strict_res["http_errors"]) == 1

        relaxed_res = verify_url("https://app.example.com/home", check_4xx=False)
        assert relaxed_res["gate_status"] == "PASS"
        assert relaxed_res["http_errors"] == []

    def test_verify_url_fails_closed_when_axe_missing_and_validates_inputs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_import = builtins.__import__

        def _block_axe(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "axe_playwright_python" or name.startswith("axe_playwright_python."):
                raise ImportError("axe_playwright_python not installed")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", _block_axe)
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))],
        )
        monkeypatch.setattr(
            mcp_server.PlaywrightDriver, "launch", staticmethod(lambda **_: _CleanVerifyDriver())
        )

        res = verify_url("https://app.example.com/home")
        assert res["gate_status"] == "FAIL"
        assert res["passed"] is False
        assert res["a11y"]["engine"] == "axe"
        assert res["a11y"]["passed"] is False
        assert 'reinwright[a11y]' in res["a11y"]["error"]
        assert "minimal" not in res["a11y"]["error"].lower()
        assert any(
            issue["category"] == "audit_error" and "reinwright[a11y]" in issue["suggested_fix"]
            for issue in res["actionable_issues"]
        )

        # Skipping a11y succeeds cleanly when axe-playwright-python is absent
        no_a11y_res = verify_url("https://app.example.com/home", check_a11y=False)
        assert no_a11y_res["gate_status"] == "PASS"
        assert no_a11y_res["a11y"] is None

        with pytest.raises(ValueError, match="timeout_s"):
            verify_url("https://app.example.com/home", timeout_s=0)
        with pytest.raises(ValueError, match="wait_until"):
            verify_url("https://app.example.com/home", wait_until="invalid")
        with pytest.raises(ValueError, match="max_lcp_ms"):
            verify_url("https://app.example.com/home", max_lcp_ms=-1)
        with pytest.raises(ValueError, match="max_cls"):
            verify_url("https://app.example.com/home", max_cls=-0.1)

    def test_verify_url_ssrf_protection_enforced_strictly(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Cloud metadata always blocked even with allow_private_hosts=True
        for blocked in (
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://[fd00:ec2::254]/",
        ):
            with pytest.raises(ValueError, match="SSRF|Blocked"):
                verify_url(blocked)
            with pytest.raises(ValueError, match="SSRF|Blocked"):
                verify_url(blocked, allow_private_hosts=True)

        # Private RFC 1918 blocked by default
        with pytest.raises(ValueError, match="SSRF|Blocked"):
            verify_url("http://10.0.0.5/internal")

        # Over MCP server without --allow-private-network, client CANNOT escalate allow_private_hosts
        server = ReinwrightMCPServer(allow_private_network=False)
        server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "verify_url",
                    "arguments": {
                        "url": "http://192.168.1.50/admin",
                        "allow_private_hosts": True,
                    },
                },
            }
        )
        assert resp is not None
        assert resp["result"]["isError"] is True
        assert "--allow-private-network" in resp["result"]["content"][0]["text"]

        # When server IS started with allow_private_network=True, private host works
        class _FakePrivatePool:
            def run_with_driver(self, *, timeout_ms: int, fn: Callable[[Any], Any]) -> Any:
                return fn(_CleanVerifyDriver("http://192.168.1.50/health"))

            def close(self) -> None:
                pass

        server_optin = ReinwrightMCPServer(
            allow_private_network=True,
            browser_pool=_FakePrivatePool(),  # type: ignore[arg-type]
        )
        server_optin.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        )
        resp_ok = server_optin.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "verify_url",
                    "arguments": {"url": "http://192.168.1.50/health"},
                },
            }
        )
        assert resp_ok is not None
        assert resp_ok["result"]["isError"] is False
        assert json.loads(resp_ok["result"]["content"][0]["text"])["gate_status"] == "PASS"


# ---------------------------------------------------------------------------
# 3. `verify_flow` Tool Tests
# ---------------------------------------------------------------------------


class TestVerifyFlowTool:
    def test_verify_flow_pytest_mocked_discovers_trace_zip_and_failures(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        ev_dir = tmp_path / ".rw-flow-report"
        ev_path = ev_dir / "evidence.json"
        captured: dict[str, Any] = {}

        def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            _build_rich_failure_evidence(ev_dir)
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=1,
                stdout=f"FAILED tests/test_checkout.py::test_checkout_broken ({_SECRET_API_KEY})\n",
                stderr="",
            )

        monkeypatch.setattr(mcp_server.subprocess, "run", _fake_run)

        result = verify_flow(
            target="tests/test_checkout.py::test_checkout_broken",
            cache_mode="replay",
            trace="on-failure",
            evidence_dir=".rw-flow-report",
            extra_args=["-q", "--maxfail=1"],
            timeout_s=60.0,
        )

        assert captured["kwargs"]["shell"] is False
        assert captured["kwargs"]["timeout"] == 60.0
        assert "--reinwright-cache=replay" in captured["cmd"]
        assert "--reinwright-trace=on-failure" in captured["cmd"]
        assert "--reinwright-report-dir=.rw-flow-report" in captured["cmd"]
        assert "-q" in captured["cmd"]

        assert result["gate_status"] == "FAIL"
        assert result["passed"] is False
        assert result["mode"] == "pytest"
        assert result["exit_code"] == 1
        assert result["evidence_path"] == str(ev_path)
        assert len(result["trace_paths"]) == 1
        assert result["primary_trace_path"].endswith("test_checkout_broken.zip")
        assert len(result["failures"]) >= 1
        assert _SECRET_API_KEY not in json.dumps(result)

    def test_verify_flow_real_pytest_pass_and_fail_in_workspace(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        tests_dir = tmp_path / "tests"
        tests_dir.mkdir()
        sample_test = tests_dir / "test_gate_sample.py"
        sample_test.write_text(
            "def test_ok():\n"
            "    assert 1 + 1 == 2\n\n"
            "def test_fail():\n"
            "    assert 2 + 2 == 5, 'math broken'\n",
            encoding="utf-8",
        )

        pass_res = verify_flow(
            target="tests/test_gate_sample.py::test_ok",
            evidence_dir=".rw-pass",
            extra_args=["-q"],
        )
        assert pass_res["gate_status"] == "PASS"
        assert pass_res["passed"] is True
        assert pass_res["exit_code"] == 0
        assert pass_res["failures"] == []

        fail_res = verify_flow(
            target="tests/test_gate_sample.py::test_fail",
            evidence_dir=".rw-fail",
            extra_args=["-q"],
        )
        assert fail_res["gate_status"] == "FAIL"
        assert fail_res["passed"] is False
        assert fail_res["exit_code"] != 0
        assert len(fail_res["failures"]) >= 1

    def test_verify_flow_replay_cache_validation_and_custom_runner(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        cache_dir = tmp_path / ".reinwright-cache"
        cache_dir.mkdir()

        # 1. Valid cache file
        valid_cache = cache_dir / "login_flow.json"
        valid_cache.write_text(
            json.dumps(
                {
                    "version": 1,
                    "test_name": "tests/test_login.py::test_login",
                    "entries": {
                        "step_1": {"action": "click", "mark_id": 2, "reason": "Sign in"},
                        "step_2": {"action": "done", "reason": "Logged in"},
                    },
                }
            ),
            encoding="utf-8",
        )
        # 1. Valid cache file without replay_runner -> honest schema_validation_only (never fakes PASS!)
        ok_res = verify_flow(target=".reinwright-cache/login_flow.json")
        assert ok_res["gate_status"] == "SCHEMA_VALID_ONLY"
        assert ok_res["passed"] is False
        assert ok_res["schema_valid"] is True
        assert ok_res["browser_replayed"] is False
        assert ok_res["mode"] == "schema_validation_only"
        assert "no browser replay" in ok_res["summary"].lower()
        assert ok_res["cache_stats"]["entries_count"] == 2

        # 1b. Passing replay_runner executes real replay_cache PASS
        pass_runner_res = verify_flow(
            target=".reinwright-cache/login_flow.json",
            replay_runner=lambda _p, _d: {"passed": True, "exit_code": 0, "summary": "Replay passed"},
        )
        assert pass_runner_res["gate_status"] == "PASS"
        assert pass_runner_res["passed"] is True
        assert pass_runner_res["browser_replayed"] is True
        assert pass_runner_res["mode"] == "replay_cache"

        # 2. Custom replay_runner injection returning failure + trace path
        trace_path = str(tmp_path / ".reinwright-report" / "traces" / "login_replay.zip")

        def _failing_runner(path: Path, doc: dict[str, Any]) -> dict[str, Any]:
            assert path == valid_cache.resolve()
            assert "entries" in doc
            return {
                "passed": False,
                "exit_code": 1,
                "summary": f"Replay drifted on step 2 for {_SECRET_EMAIL}",
                "failures": [
                    {"category": "replay_drift", "message": f"Missing button ({_SECRET_API_KEY})"}
                ],
                "trace_paths": [trace_path],
            }

        runner_res = verify_flow(
            target=".reinwright-cache/login_flow.json",
            replay_runner=_failing_runner,
        )
        assert runner_res["gate_status"] == "FAIL"
        assert runner_res["passed"] is False
        assert runner_res["primary_trace_path"] == trace_path
        assert _SECRET_API_KEY not in json.dumps(runner_res)
        assert _SECRET_EMAIL not in json.dumps(runner_res)

        # 3. Empty cache -> FAIL
        empty_cache = cache_dir / "empty.json"
        empty_cache.write_text(json.dumps({"version": 1, "entries": {}}), encoding="utf-8")
        empty_res = verify_flow(target=".reinwright-cache/empty.json")
        assert empty_res["gate_status"] == "FAIL"
        assert empty_res["failures"][0]["category"] == "replay_cache_empty"

        # 4. Invalid action payload -> FAIL
        bad_cache = cache_dir / "bad.json"
        bad_cache.write_text(
            json.dumps({"version": 1, "entries": {"s1": {"action": "not_a_real_action"}}}),
            encoding="utf-8",
        )
        bad_res = verify_flow(target=".reinwright-cache/bad.json")
        assert bad_res["gate_status"] == "FAIL"
        assert bad_res["failures"][0]["category"] == "replay_cache_entry_invalid"

    @pytest.mark.parametrize(
        "bad_target,bad_extra,bad_trace",
        [
            ("../escape.py", None, "on-failure"),
            ("tests/test_a.py; rm -rf /", None, "on-failure"),
            ("-k", None, "on-failure"),
            ("tests/test_a.py", ["-c", "evil.ini"], "on-failure"),
            ("tests/test_a.py", ["-o", "addopts=--help"], "on-failure"),
            ("tests/test_a.py", None, "always"),
        ],
    )
    def test_verify_flow_rejects_injection_and_invalid_args(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        bad_target: str,
        bad_extra: list[str] | None,
        bad_trace: str,
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        with pytest.raises(ValueError):
            verify_flow(target=bad_target, extra_args=bad_extra, trace=bad_trace)


# ---------------------------------------------------------------------------
# 4. `diff_api_contract` Tool Tests
# ---------------------------------------------------------------------------


class TestDiffApiContractTool:
    def test_traffic_vs_openapi_clean_pass_and_non_breaking_additions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        spec_file = tmp_path / "openapi.json"
        spec_file.write_text(json.dumps(_sample_openapi_spec()), encoding="utf-8")

        result = diff_api_contract(
            baseline_spec_path="openapi.json",
            records=[
                {
                    "method": "GET",
                    "url": "https://api.example.com/api/orders",
                    "status": 200,
                    "response_headers": {
                        "content-type": "application/json",
                        "x-request-id": "req-42",
                        "x-rate-limit-remaining": "99",
                        "set-cookie": _SECRET_COOKIE,
                    },
                    "response_body": {
                        "id": "ord-1",
                        "status": "paid",
                        "total_cents": 2500,
                        "currency": "USD",  # extra optional field (non-breaking)
                    },
                },
                {
                    "method": "GET",
                    "url": "https://api.example.com/api/v2/recommendations",
                    "status": 200,
                    "response_body": {"items": []},
                },
            ],
        )

        assert result["gate_status"] == "PASS"
        assert result["passed"] is True
        assert result["breaking_count"] == 0
        assert result["checked_requests"] == 2
        nb_kinds = {item["kind"] for item in result["non_breaking_changes"]}
        assert "added_optional_field" in nb_kinds
        assert "extra_response_header" in nb_kinds
        assert "new_endpoint" in nb_kinds
        assert _SECRET_COOKIE not in json.dumps(result)

    def test_traffic_vs_openapi_detects_breaking_schema_status_header_and_removed_endpoints(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))

        result = diff_api_contract(
            baseline_spec=_sample_openapi_spec(),
            check_removed_endpoints=True,
            records=[
                {
                    "method": "GET",
                    "url": f"https://api.example.com/api/orders?api_key={_SECRET_API_KEY}",
                    "status": 200,
                    "request_headers": {"authorization": _SECRET_BEARER},
                    "response_headers": {"content-type": "application/json"},
                    # Missing required header X-Request-Id, wrong type for total_cents,
                    # invalid enum for status, missing required `id`
                    "response_body": {
                        "status": "cancelled_invalid",
                        "total_cents": "not-an-int",
                    },
                },
                {
                    "method": "GET",
                    "url": "https://api.example.com/api/orders",
                    "status": 503,
                    "response_headers": {"content-type": "application/json"},
                    "response_body": {"error": f"db down {_SECRET_PASSWORD}"},
                },
            ],
        )

        assert result["gate_status"] == "FAIL"
        assert result["passed"] is False
        assert result["breaking_count"] >= 4
        kinds = {item["kind"] for item in result["breaking_changes"]}
        assert "schema_violation" in kinds
        assert "missing_required_header" in kinds
        assert "undocumented_5xx" in kinds
        assert "removed_endpoint" in kinds  # /api/health was not observed

        serialized = json.dumps(result)
        assert _SECRET_API_KEY not in serialized
        assert _SECRET_BEARER not in serialized
        assert _SECRET_PASSWORD not in serialized

    def test_spec_vs_spec_diff_detects_breaking_and_non_breaking_changes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        base_spec = _sample_openapi_spec()
        curr_spec = _sample_openapi_spec()
        # Breaking: remove /api/health, remove required header X-Request-Id, change total_cents type
        del curr_spec["paths"]["/api/health"]
        curr_resp = curr_spec["paths"]["/api/orders"]["get"]["responses"]["200"]
        curr_resp["headers"] = {}
        curr_resp["content"]["application/json"]["schema"]["properties"]["total_cents"] = {
            "type": "string"
        }
        # Non-breaking: add optional field & new endpoint
        curr_resp["content"]["application/json"]["schema"]["properties"]["notes"] = {
            "type": "string"
        }
        curr_spec["paths"]["/api/metrics"] = {
            "get": {"responses": {"200": {"description": "OK"}}}
        }

        base_path = tmp_path / "base.json"
        curr_path = tmp_path / "curr.json"
        base_path.write_text(json.dumps(base_spec), encoding="utf-8")
        curr_path.write_text(json.dumps(curr_spec), encoding="utf-8")

        result = diff_api_contract(
            baseline_spec_path="base.json",
            current_spec_path="curr.json",
        )
        assert result["gate_status"] == "FAIL"
        assert result["passed"] is False
        breaking_kinds = {item["kind"] for item in result["breaking_changes"]}
        non_breaking_kinds = {item["kind"] for item in result["non_breaking_changes"]}
        assert "removed_endpoint" in breaking_kinds
        assert "missing_required_header" in breaking_kinds
        assert "schema_type_changed" in breaking_kinds
        assert "added_endpoint" in non_breaking_kinds
        assert "schema_field_added" in non_breaking_kinds

    def test_baseline_traffic_snapshot_vs_evidence_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        baseline_records = [
            NetworkRecord(
                method="GET",
                url="https://api.example.com/api/items/1",
                status=200,
                response_body={"id": 1, "price": 19.99},
            )
        ]
        snap_path = tmp_path / "baseline_snapshot.json"
        save_traffic_schema_snapshot(baseline_records, snap_path)

        drifted_ev = TestEvidence(
            test_name="test_items",
            network=[
                NetworkRecord(
                    method="GET",
                    url="https://api.example.com/api/items/2",
                    status=200,
                    response_body={"id": "two"},  # type changed + price removed
                )
            ],
        )
        ev_path = tmp_path / "evidence.json"
        save_evidence([drifted_ev], ev_path)

        res = diff_api_contract(
            baseline_snapshot_path="baseline_snapshot.json",
            evidence_path="evidence.json",
        )
        assert res["gate_status"] == "FAIL"
        assert res["passed"] is False
        assert res["breaking_count"] >= 2
        assert res["checked_requests"] == 1

    def test_diff_api_contract_validates_required_inputs_and_reads_evidence_against_openapi(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))

        with pytest.raises(ValueError, match="baseline_spec"):
            diff_api_contract(records=[])
        with pytest.raises(ValueError, match="current API input"):
            diff_api_contract(baseline_spec=_sample_openapi_spec())

        spec_path = tmp_path / "spec.json"
        spec_path.write_text(json.dumps(_sample_openapi_spec()), encoding="utf-8")
        ev_path = tmp_path / "evidence.json"
        save_evidence(
            [
                TestEvidence(
                    test_name="test_orders",
                    network=[
                        NetworkRecord(
                            method="GET",
                            url="https://api.example.com/api/health",
                            status=200,
                            response_headers={"content-type": "application/json"},
                            response_body={"ok": True},
                        )
                    ],
                )
            ],
            ev_path,
        )

        res = diff_api_contract(baseline_spec_path="spec.json", evidence_path="evidence.json")
        assert res["gate_status"] == "PASS"
        assert res["passed"] is True
        assert res["checked_requests"] == 1


# ---------------------------------------------------------------------------
# 5. `inspect_failure` Tool Tests
# ---------------------------------------------------------------------------


class TestInspectFailureTool:
    def test_inspect_failure_categorizes_prioritizes_surfaces_artifacts_and_redacts_all_secrets(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        ev_path = _build_rich_failure_evidence(tmp_path)

        report = inspect_failure(evidence_path=str(ev_path))
        assert report["status"] == "failed"
        assert report["failed_tests_count"] == 1
        assert report["total_tests"] == 2
        assert len(report["tests"]) == 1

        diag = report["tests"][0]
        assert diag["test_name"] == "tests/test_checkout.py::test_checkout_broken"
        assert diag["primary_category"] == "backend_5xx"
        assert len(diag["root_causes"]) >= 5

        fixes = diag["actionable_fixes"]
        assert len(fixes) >= 6
        # Highest priority items come first (critical before high before medium)
        prio_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        ranks = [prio_order[f["priority"]] for f in fixes]
        assert ranks == sorted(ranks)

        fix_categories = {f["category"] for f in fixes}
        assert {
            "backend_5xx",
            "http_4xx",
            "frontend_page_error",
            "console_error",
            "a11y_violation",
            "security_header",
            "contract_violation",
            "perf_budget",
            "assertion_failure",
        } <= fix_categories

        for fix in fixes:
            assert set(fix.keys()) == {
                "priority",
                "category",
                "target",
                "problem",
                "suggested_fix",
                "evidence_excerpt",
            }
            assert fix["suggested_fix"]

        artifacts = diag["artifacts"]
        assert artifacts["trace_path"].endswith("test_checkout_broken.zip")
        assert len(artifacts["screenshot_paths"]) == 1
        assert artifacts["screenshot_paths"][0].endswith("test_checkout_broken_step1.png")
        assert artifacts["evidence_path"] == str(ev_path)

        # Strict redaction: NO Bearer tokens, API keys, cookies, passwords, or emails
        serialized = json.dumps(report)
        for sensitive in (
            _SECRET_API_KEY,
            _SECRET_BEARER,
            _SECRET_EMAIL,
            _SECRET_COOKIE,
            "topsecretcookievalue999",
            "UltraSecretPass42!",
        ):
            assert sensitive not in serialized

    def test_inspect_failure_filters_by_test_name_and_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        _build_rich_failure_evidence(tmp_path)

        # Directory path + substring filter
        filtered = inspect_failure(evidence_path=str(tmp_path), test_name="test_checkout_ok")
        assert filtered["failed_tests_count"] == 1
        assert len(filtered["tests"]) == 1
        assert filtered["tests"][0]["status"] == "passed"
        assert filtered["tests"][0]["primary_category"] == "unknown"


# ---------------------------------------------------------------------------
# 6. Live Chromium Integration Tests (`@pytest.mark.browser`)
# ---------------------------------------------------------------------------


@pytest.mark.browser
class TestVerifyUrlLiveChromium:
    def test_verify_url_live_clean_and_buggy_pages_end_to_end(self) -> None:
        clean_html = (
            b"<!doctype html><html lang='en'><head><title>Clean Gate Page</title></head>"
            b"<body><main><h1>Clean Verification Gate</h1>"
            b"<img src='data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==' alt='Spacer'/>"
            b"</main></body></html>"
        )
        buggy_html = (
            b"<!doctype html><html><head><title>Buggy Gate Page</title></head>"
            b"<body><main><h1>Buggy Page</h1>"
            b"<img src='data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw=='/>"
            b"<script>"
            b"console.error('Leaked key sk-proj-LiveChromiumSecret1234567890abcdef');"
            b"fetch('/api/boom');"
            b"setTimeout(() => { throw new Error('Uncaught boom in UI'); }, 10);"
            b"</script></main></body></html>"
        )

        class _GateHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/clean":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Strict-Transport-Security", "max-age=31536000")
                    self.send_header("Content-Security-Policy", "default-src 'self' data:")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("X-Frame-Options", "DENY")
                    self.send_header("Referrer-Policy", "no-referrer")
                    self.end_headers()
                    self.wfile.write(clean_html)
                elif self.path == "/buggy":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(buggy_html)
                elif self.path == "/api/boom":
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error":"internal server error"}')
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                pass

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _GateHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            try:
                clean_res = verify_url(
                    f"http://127.0.0.1:{port}/clean",
                    timeout_s=10.0,
                    wait_until="networkidle",
                    allow_private_network=True,
                )
            except RuntimeError as exc:
                pytest.skip(f"Playwright Chromium unavailable: {exc}")

            assert clean_res["gate_status"] == "PASS"
            assert clean_res["passed"] is True
            assert clean_res["llm_cost_usd"] == 0.0
            assert clean_res["http_errors"] == []
            assert clean_res["a11y"]["passed"] is True
            assert clean_res["security_headers"]["passed"] is True

            buggy_res = verify_url(
                f"http://127.0.0.1:{port}/buggy",
                timeout_s=10.0,
                wait_until="networkidle",
                allow_private_network=True,
            )
            assert buggy_res["gate_status"] == "FAIL"
            assert buggy_res["passed"] is False
            assert buggy_res["llm_cost_usd"] == 0.0
            assert any(e["status"] == 500 for e in buggy_res["http_errors"])
            assert len(buggy_res["console_errors"]) >= 1
            assert buggy_res["a11y"]["passed"] is False
            assert buggy_res["security_headers"]["passed"] is False
            assert "sk-proj-LiveChromiumSecret1234567890abcdef" not in json.dumps(buggy_res)
        finally:
            httpd.shutdown()
            httpd.server_close()


def test_mcp_allows_zero_trust_and_report_flags_and_stage5_exports() -> None:
    """Verify Stage 5 cross-cutting MCP flag allowlist and public lazy exports."""
    import reinwright
    from reinwright import api, core, harness
    from reinwright.harness.mcp_server import _validate_extra_args

    validated = _validate_extra_args(
        ["--reinwright-zero-trust", "--reinwright-report=.reinwright-report/out.html"]
    )
    assert validated == [
        "--reinwright-zero-trust",
        "--reinwright-report=.reinwright-report/out.html",
    ]

    with pytest.raises(ValueError, match="workspace"):
        _validate_extra_args(["--reinwright-report=/etc/passwd"])

    for sym in (
        "AsyncReinwrightAPIClient",
        "AsyncStreamingResponse",
        "SSEEvent",
        "AsyncAssertionHarness",
        "AsyncPlaywrightZeroTrustBridge",
        "attach_async_playwright_page",
        "compile_cache_to_playwright",
        "compile_steps_to_playwright",
        "EjectOptions",
        "EjectResult",
        "verify_url",
        "verify_flow",
        "diff_api_contract",
        "inspect_failure",
    ):
        assert getattr(reinwright, sym) is not None

    for sym in ("AsyncReinwrightAPIClient", "AsyncStreamingResponse", "SSEEvent"):
        assert getattr(api, sym) is not None
    for sym in (
        "EjectOptions",
        "CompiledTestSpec",
        "EjectResult",
        "compile_cache_to_playwright",
        "compile_steps_to_playwright",
        "resolve_playwright_locator",
    ):
        assert getattr(core, sym) is not None
    for sym in (
        "AsyncAssertionHarness",
        "AsyncPlaywrightZeroTrustBridge",
        "attach_async_playwright_page",
    ):
        assert getattr(harness, sym) is not None


# ---------------------------------------------------------------------------
# 7. P0/P1 Regression Suite (SDK Async Offload, Fail-Closed Gates, Diff, Diagnose)
# ---------------------------------------------------------------------------


class TestP0SdkAsyncAndToolFixes:
    def test_sdk_verify_url_runs_off_asyncio_loop_preventing_playwright_sync_crash(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Proves invoking verify_url via official mcp SDK inside asyncio.run() runs in a worker thread."""
        import anyio
        from mcp import ClientSession
        from mcp.shared.memory import create_client_server_memory_streams

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))],
        )

        loop_thread_id: list[int] = []
        worker_thread_ids: list[int] = []

        def _playwright_sync_loop_guard_run(*, timeout_ms: int, fn: Callable[[Any], Any]) -> Any:
            worker_thread_ids.append(threading.get_ident())
            # Exact invariant Playwright Sync API enforces:
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                pass
            else:
                raise RuntimeError(
                    "It looks like you are using Playwright Sync API inside the asyncio loop."
                )
            return fn(_CleanVerifyDriver())

        class _LoopGuardPool:
            run_with_driver = staticmethod(_playwright_sync_loop_guard_run)

            def close(self) -> None:
                pass

        sdk_server = build_mcp_sdk_server(
            ReinwrightMCPServer(browser_pool=_LoopGuardPool())  # type: ignore[arg-type]
        )

        async def _run_in_event_loop() -> Any:
            loop_thread_id.append(threading.get_ident())
            async with (
                create_client_server_memory_streams() as (client_streams, server_streams),
                anyio.create_task_group() as tg,
            ):
                tg.start_soon(
                    sdk_server.run,
                    server_streams[0],
                    server_streams[1],
                    sdk_server.create_initialization_options(),
                )
                async with ClientSession(client_streams[0], client_streams[1]) as session:
                    await session.initialize()
                    res = await session.call_tool(
                        "verify_url", {"url": "https://app.example.com/home"}
                    )
                tg.cancel_scope.cancel()
                return res

        result = asyncio.run(_run_in_event_loop())
        assert result.is_error is False
        payload = json.loads(result.content[0].text)
        assert payload["gate_status"] == "PASS"
        assert len(worker_thread_ids) == 1
        assert worker_thread_ids[0] != loop_thread_id[0]

    def test_thread_safe_stdout_redirection_does_not_corrupt_main_thread_stdout(self) -> None:
        from reinwright.harness.mcp.server import _redirect_thread_stdout_to_stderr

        main_out = io.StringIO()
        err_out = io.StringIO()
        orig_out, orig_err = sys.stdout, sys.stderr
        entered = threading.Event()
        release = threading.Event()

        def _worker() -> None:
            with _redirect_thread_stdout_to_stderr():
                entered.set()
                print("WORKER_NOISE_TO_STDERR")
                release.wait(timeout=5.0)

        sys.stdout = main_out
        sys.stderr = err_out
        try:
            t = threading.Thread(target=_worker)
            t.start()
            assert entered.wait(timeout=5.0)
            # Main thread stdout MUST remain untouched while worker redirects its own stdout!
            sys.stdout.write("MAIN_JSONRPC_FRAME\n")
            release.set()
            t.join(timeout=5.0)
        finally:
            sys.stdout = orig_out
            sys.stderr = orig_err

        assert "MAIN_JSONRPC_FRAME" in main_out.getvalue()
        assert "WORKER_NOISE_TO_STDERR" not in main_out.getvalue()
        assert "WORKER_NOISE_TO_STDERR" in err_out.getvalue()

    @pytest.mark.parametrize("failing_audit", ["a11y", "security", "vitals"])
    def test_verify_url_and_probe_fail_closed_when_audit_raises(
        self, monkeypatch: pytest.MonkeyPatch, failing_audit: str
    ) -> None:
        from reinwright.harness.assertions import AssertionHarness

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))],
        )
        monkeypatch.setattr(
            mcp_server.PlaywrightDriver, "launch", staticmethod(lambda **_: _CleanVerifyDriver())
        )

        if failing_audit == "a11y":
            import reinwright.audits.a11y as a11y_mod

            monkeypatch.setattr(a11y_mod, "run_a11y_audit", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("a11y boom")))
            monkeypatch.setattr(AssertionHarness, "audit_a11y", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("a11y boom")))
        elif failing_audit == "security":
            monkeypatch.setattr(AssertionHarness, "audit_security", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("sec boom")))
        else:
            monkeypatch.setattr(AssertionHarness, "collect_web_vitals", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("vitals boom")))

        vres = verify_url("https://app.example.com/home")
        assert vres["gate_status"] == "FAIL"
        assert vres["passed"] is False
        assert any(i["category"] == "audit_error" for i in vres["actionable_issues"])
        if failing_audit == "a11y":
            assert vres["a11y"]["passed"] is False
            assert "a11y boom" in vres["a11y"]["error"]
        elif failing_audit == "security":
            assert vres["security_headers"]["passed"] is False
            assert "sec boom" in vres["security_headers"]["error"]
        else:
            assert vres["web_vitals"]["passed"] is False
            assert "vitals boom" in vres["web_vitals"]["error"]

        pres = mcp_server.probe_url_zero_trust("https://app.example.com/home")
        assert pres["passed"] is False
        assert any(v["rule"] == "audit_error" for v in pres["invariant_violations"])

    def test_verify_url_network_failure_not_classified_as_http_4xx(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _NetFailOnlyDriver(_CleanVerifyDriver):
            def goto(self, url: str, *, wait_until: str = "load") -> None:
                super().goto(url, wait_until=wait_until)
                self.emit_network(
                    NetworkRecord(
                        method="GET",
                        url="https://app.example.com/api/down",
                        status=0,
                        failed=True,
                        failure_text="net::ERR_CONNECTION_REFUSED",
                        resource_type="fetch",
                    )
                )

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))],
        )
        monkeypatch.setattr(
            mcp_server.PlaywrightDriver, "launch", staticmethod(lambda **_: _NetFailOnlyDriver())
        )

        res = verify_url("https://app.example.com/home")
        assert res["gate_status"] == "FAIL"
        cats = {i["category"] for i in res["actionable_issues"]}
        assert "network_failure" in cats
        assert "http_4xx" not in cats

    def test_verify_flow_purges_stale_artifacts_and_reports_per_test_error_messages(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        ev_dir = tmp_path / ".rw-stale"
        stale_ev_path = _build_rich_failure_evidence(ev_dir)
        assert stale_ev_path.is_file()
        assert list(ev_dir.rglob("*.zip"))

        # 1. Simulate pytest collection error (returncode=2, writes nothing) -> stale files MUST be gone!
        def _collection_error_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                args=cmd, returncode=2, stdout="ERROR collecting tests/broken.py\n", stderr=""
            )

        monkeypatch.setattr(mcp_server.subprocess, "run", _collection_error_run)
        res = verify_flow(target="tests/broken.py", evidence_dir=".rw-stale")
        assert res["gate_status"] == "FAIL"
        assert res["evidence_path"] is None
        assert res["trace_paths"] == []
        assert not stale_ev_path.exists()

        # 2. Multi-test evidence: Test 1 has structured violation, Test 2 only has error_message -> BOTH reported!
        def _two_failures_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            ev1 = TestEvidence(
                test_name="tests/test_multi.py::test_one",
                status=TestStatus.FAILED,
                verification=VerificationReport(
                    passed=False,
                    invariant_violations=[InvariantViolation(rule="no_5xx", message="HTTP 500")],
                ),
            )
            ev2 = TestEvidence(
                test_name="tests/test_multi.py::test_two",
                status=TestStatus.FAILED,
                error_message="AssertionError: expected 2 == 3",
            )
            save_evidence([ev1, ev2], ev_dir / "evidence.json")
            return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="2 failed\n", stderr="")

        monkeypatch.setattr(mcp_server.subprocess, "run", _two_failures_run)
        res2 = verify_flow(target="tests/test_multi.py", evidence_dir=".rw-stale")
        reported_tests = {f.get("test_name") for f in res2["failures"]}
        assert "tests/test_multi.py::test_one" in reported_tests
        assert "tests/test_multi.py::test_two" in reported_tests
        assert any("expected 2 == 3" in f["message"] for f in res2["failures"])

    def test_diff_api_contract_request_body_parameters_removed_schema_additional_props_and_snapshot_vs_spec(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))

        # 1. Spec vs Spec: requestBody, parameters, and removed response schema
        base_spec: dict[str, Any] = {
            "openapi": "3.0.3",
            "info": {"title": "API", "version": "1.0.0"},
            "paths": {
                "/api/orders": {
                    "post": {
                        "parameters": [
                            {"name": "region", "in": "query", "required": False, "schema": {"type": "string", "enum": ["us", "eu"]}},
                        ],
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["item_id"],
                                        "properties": {
                                            "item_id": {"type": "string"},
                                            "qty": {"type": "integer"},
                                        },
                                    }
                                }
                            },
                        },
                        "responses": {
                            "201": {
                                "description": "Created",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {"id": {"type": "string"}},
                                        }
                                    }
                                },
                            }
                        },
                    }
                }
            },
        }
        curr_spec: dict[str, Any] = {
            "openapi": "3.0.3",
            "info": {"title": "API", "version": "2.0.0"},
            "paths": {
                "/api/orders": {
                    "post": {
                        "parameters": [
                            {"name": "region", "in": "query", "required": True, "schema": {"type": "string", "enum": ["us"]}},
                            {"name": "X-Tenant-Id", "in": "header", "required": True, "schema": {"type": "string"}},
                            {"name": "dry_run", "in": "query", "required": False, "schema": {"type": "boolean"}},
                        ],
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["item_id", "currency"],
                                        "properties": {
                                            "item_id": {"type": "integer"},
                                            "qty": {"type": "integer"},
                                            "currency": {"type": "string"},
                                            "note": {"type": "string"},
                                        },
                                    }
                                }
                            },
                        },
                        "responses": {
                            "201": {"description": "Created (response schema removed!)"}
                        },
                    }
                }
            },
        }

        diff_res = diff_api_contract(baseline_spec=base_spec, current_spec=curr_spec)
        assert diff_res["gate_status"] == "FAIL"
        b_kinds = {c["kind"] for c in diff_res["breaking_changes"]}
        nb_kinds = {c["kind"] for c in diff_res["non_breaking_changes"]}
        assert "parameter_became_required" in b_kinds
        assert "parameter_enum_narrowed" in b_kinds
        assert "added_required_parameter" in b_kinds
        assert "request_schema_required_field_added" in b_kinds
        assert "request_schema_type_changed" in b_kinds
        assert "removed_response_schema" in b_kinds
        assert "added_optional_parameter" in nb_kinds
        assert "request_schema_field_added" in nb_kinds

        # 2. additionalProperties: false MUST NOT also emit added_optional_field
        strict_spec: dict[str, Any] = {
            "openapi": "3.0.3",
            "info": {"title": "Strict", "version": "1.0"},
            "paths": {
                "/api/strict": {
                    "get": {
                        "responses": {
                            "200": {
                                "description": "OK",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "additionalProperties": False,
                                            "properties": {"ok": {"type": "boolean"}},
                                        }
                                    }
                                },
                            }
                        }
                    }
                }
            },
        }
        strict_res = diff_api_contract(
            baseline_spec=strict_spec,
            records=[
                {
                    "method": "GET",
                    "url": "https://api.example.com/api/strict",
                    "status": 200,
                    "response_headers": {"content-type": "application/json"},
                    "response_body": {"ok": True, "unexpected": "boom"},
                }
            ],
        )
        assert strict_res["gate_status"] == "FAIL"
        assert any(c["kind"] == "schema_violation" for c in strict_res["breaking_changes"])
        assert not any(c["kind"] == "added_optional_field" for c in strict_res["non_breaking_changes"])

        # 3. baseline_snapshot_path + current_spec_path combination
        snap_path = tmp_path / "snap.json"
        save_traffic_schema_snapshot(
            [
                NetworkRecord(
                    method="GET",
                    url="https://api.example.com/api/items/42",
                    status=200,
                    response_body={"id": 42, "price": 9.99},
                )
            ],
            snap_path,
        )
        matching_spec = tmp_path / "matching_spec.json"
        matching_spec.write_text(
            json.dumps(
                {
                    "openapi": "3.0.3",
                    "info": {"title": "Items", "version": "1.0"},
                    "paths": {
                        "/api/items/{item_id}": {
                            "get": {
                                "responses": {
                                    "200": {
                                        "description": "OK",
                                        "content": {
                                            "application/json": {
                                                "schema": {
                                                    "type": "object",
                                                    "required": ["id", "price"],
                                                    "properties": {
                                                        "id": {"type": "integer"},
                                                        "price": {"type": "number"},
                                                    },
                                                }
                                            }
                                        },
                                    }
                                }
                            }
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        ok_combo = diff_api_contract(
            baseline_snapshot_path="snap.json", current_spec_path="matching_spec.json"
        )
        assert ok_combo["gate_status"] == "PASS"

        broken_spec = tmp_path / "broken_spec.json"
        broken_spec.write_text(
            json.dumps(
                {
                    "openapi": "3.0.3",
                    "info": {"title": "Items", "version": "2.0"},
                    "paths": {
                        "/api/items/{item_id}": {
                            "get": {
                                "responses": {
                                    "200": {
                                        "description": "OK",
                                        "content": {
                                            "application/json": {
                                                "schema": {
                                                    "type": "object",
                                                    "required": ["id"],
                                                    "properties": {"id": {"type": "string"}},
                                                }
                                            }
                                        },
                                    }
                                }
                            }
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        fail_combo = diff_api_contract(
            baseline_snapshot_path="snap.json", current_spec_path="broken_spec.json"
        )
        assert fail_combo["gate_status"] == "FAIL"
        combo_kinds = {c["kind"] for c in fail_combo["breaking_changes"]}
        assert "type_changed" in combo_kinds
        assert "field_removed" in combo_kinds

    def test_inspect_failure_dedups_sla_supports_six_pillars_and_ignores_intentional_4xx(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))

        sla = LoadTestResult(
            name="api_load",
            sla_passed=False,
            sla_violations=["p95 latency 950ms > 500ms"],
        )
        vis = VisualDiffResult(
            name="checkout_hero",
            passed=False,
            mismatch_ratio=0.12,
            threshold=0.01,
            diff_pixels=120,
            total_pixels=1000,
            baseline_path="baselines/checkout.png",
        )
        mob_a11y = MobileA11yReport(
            platform=MobilePlatform.ANDROID,
            screen="CheckoutActivity",
            passed=False,
            violations=[
                MobileA11yViolation(
                    rule_id="touch-target-size",
                    impact=A11yImpact.SERIOUS,
                    element_id="btn_pay",
                    message="Touch target 24x24dp below 48x48dp minimum",
                    suggestion="Increase btn_pay touch target to >= 48x48dp.",
                )
            ],
        )
        auth_rep = AuthMatrixReport(
            total_checks=2,
            passed_checks=1,
            failed_checks=1,
            passed=False,
            violations=[
                AuthMatrixFinding(
                    case_name="order_detail",
                    method="GET",
                    path="/api/orders/99",
                    role="other_user",
                    expected_statuses=[403],
                    actual_status=200,
                    passed=False,
                    message="BOLA leak: other_user read order 99",
                )
            ],
        )
        fuzz_rep = FuzzReport(
            seed=7,
            total_cases=10,
            server_errors=1,
            passed=False,
            findings=[
                FuzzFinding(
                    case_id="f1",
                    method="POST",
                    path="/api/orders",
                    mutation="oversized_int",
                    field_path="$.qty",
                    status=500,
                    kind="server_error",
                    message="Unhandled 500 on oversized qty",
                )
            ],
        )
        idem_rep = IdempotencyReport(
            method="POST",
            path="/api/payments",
            concurrency=4,
            statuses=[201, 201, 201, 201],
            unique_ids=["p1", "p2"],
            duplicate_ids_detected=True,
            passed=False,
            message="Duplicate payment IDs created",
        )
        net_assert = AssertionResult(
            name="expect_post_orders",
            category="network",
            passed=False,
            expected=201,
            actual=200,
            message="Expected POST /api/orders to return 201",
        )

        # Put SLA in BOTH ev.load_results AND ev.verification.sla_results -> must appear ONCE!
        # Also test intentional 4xx exclusions:
        # - negative probe 401 (ignored even when no_4xx=True)
        # - ignored URL 404 (ignored by ignore_http_urls)
        ev_pillars = TestEvidence(
            test_name="tests/test_pillars.py::test_all_six",
            status=TestStatus.FAILED,
            invariants=InvariantConfig(no_4xx=True, ignore_http_urls=["*/favicon.ico"]),
            network=[
                NetworkRecord(
                    method="GET",
                    url="https://app.example.com/api/admin",
                    status=401,
                    is_negative_probe=True,
                ),
                NetworkRecord(
                    method="GET",
                    url="https://app.example.com/favicon.ico",
                    status=404,
                ),
            ],
            load_results=[sla],
            visual_diffs=[vis],
            mobile_a11y_reports=[mob_a11y],
            auth_matrix_reports=[auth_rep],
            fuzz_reports=[fuzz_rep],
            idempotency_reports=[idem_rep],
            verification=VerificationReport(
                passed=False,
                network_results=[net_assert],
                sla_results=[sla],
                visual_diffs=[vis],
                mobile_a11y_reports=[mob_a11y],
                auth_matrix_reports=[auth_rep],
                fuzz_reports=[fuzz_rep],
                idempotency_reports=[idem_rep],
            ),
        )

        # Second test with no_4xx=False and a 404 -> must NOT flag http_4xx!
        ev_no4xx_off = TestEvidence(
            test_name="tests/test_pillars.py::test_no4xx_disabled",
            status=TestStatus.FAILED,
            invariants=InvariantConfig(no_4xx=False),
            network=[
                NetworkRecord(method="GET", url="https://app.example.com/api/missing", status=404),
            ],
            error_message="Unrelated assertion failed",
        )

        ev_file = tmp_path / "pillars_evidence.json"
        save_evidence([ev_pillars, ev_no4xx_off], ev_file)

        diag_report = inspect_failure(evidence_path=str(ev_file))
        by_name = {t["test_name"]: t for t in diag_report["tests"]}

        t1 = by_name["tests/test_pillars.py::test_all_six"]
        t1_cats = {f["category"] for f in t1["actionable_fixes"]}
        assert {
            "network_assertion",
            "visual_regression",
            "auth_matrix_violation",
            "fuzz_finding",
            "idempotency_violation",
            "perf_budget",
        } <= t1_cats
        # Intentional 4xx (negative probe & ignored URL) NOT flagged
        assert "http_4xx" not in t1_cats
        # SLA violation reported ONCE (not duplicated!)
        sla_fixes = [f for f in t1["actionable_fixes"] if f["category"] == "perf_budget"]
        assert len(sla_fixes) == 1

        t2 = by_name["tests/test_pillars.py::test_no4xx_disabled"]
        t2_cats = {f["category"] for f in t2["actionable_fixes"]}
        assert "http_4xx" not in t2_cats
        assert "assertion_failure" in t2_cats
