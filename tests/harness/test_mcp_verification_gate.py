"""Comprehensive unit & integration tests for Reinwright v3 MCP Verification Gate.

Covers:
- Official `mcp` SDK server (`build_mcp_sdk_server`, `run_mcp_sdk_stdio`) round-trips
  over in-memory `ClientSession` streams.
- Core-only-install compatibility: clear `ImportError` when `mcp` is unavailable while
  in-process `ReinwrightMCPServer` remains usable without `mcp`.
- 3 Coding-Agent Verification Gate tools:
  1. `verify_url` (PASS/FAIL, 4xx/5xx, console/page errors, axe-core A11y,
     security headers, Web Vitals budgets, SSRF protection, strict redaction).
  2. `verify_flow` (mocked & real pytest targets, `.reinwright-cache/*.json` replay
     verification, Playwright Trace `.zip` discovery, argument injection blocking).
  3. `inspect_failure` (multi-category root causes, prioritized `actionable_fixes`,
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

from reinwright.core.driver import PlaywrightDriver
from reinwright.harness.mcp import (
    ReinwrightMCPServer,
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
    AssertionResult,
    AuthMatrixFinding,
    AuthMatrixReport,
    IdempotencyReport,
    InvariantConfig,
    InvariantViolation,
    NetworkRecord,
    SecurityFinding,
    SecurityReport,
    SecuritySeverity,
    StepRecord,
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
        return {
            "url": self._url,
            "passes": [{"id": "image-alt"}, {"id": "html-has-lang"}],
            "violations": [],
        }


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
            "url": self._url,
            "passes": [{"id": "color-contrast"}],
            "violations": [
                {
                    "id": "image-alt",
                    "impact": "serious",
                    "tags": ["wcag2a", "wcag21a", "wcag111"],
                    "help": "Images must have alternate text",
                    "description": "Ensure <img> elements have alternate text",
                    "helpUrl": "https://dequeuniversity.com/rules/axe/4.9/image-alt",
                    "nodes": [
                        {
                            "impact": "serious",
                            "target": ["img.product-thumb"],
                            "html": '<img class="product-thumb">',
                            "failureSummary": "Fix any of the following:\n  Element does not have an alt attribute",
                        }
                    ],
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
        pytest.importorskip("mcp", reason="optional mcp extra not installed")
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

        # Prepare fixture files for verify_flow (cache), inspect_failure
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
                    "inspect_failure": inspect_res,
                    "unknown": unknown_res,
                }

        out = asyncio.run(_exercise())
        assert out["server_name"] == "reinwright"
        assert set(out["tool_names"]) == {
            "verify_url",
            "verify_flow",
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

        inspect_payload = json.loads(out["inspect_failure"].content[0].text)
        assert out["inspect_failure"].is_error is False
        assert inspect_payload["failed_tests_count"] == 1
        assert inspect_payload["tests"][0]["primary_category"] == "backend_5xx"

        assert out["unknown"].is_error is True

    def test_missing_mcp_sdk_raises_clear_install_error_while_core_stays_usable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_import = builtins.__import__

        def _blocked_mcp_import(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "mcp" or name.startswith("mcp."):
                raise ImportError("simulated missing mcp extra")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", _blocked_mcp_import)

        assert is_mcp_sdk_available() is False

        # In-process server works cleanly without `mcp` installed
        rw = ReinwrightMCPServer()
        try:
            assert len(rw.list_tools()) == 3
        finally:
            rw.close()

        expected = r'pip install "reinwright\[mcp\]"'
        with pytest.raises(ImportError, match=expected):
            build_mcp_sdk_server()

        with pytest.raises(ImportError, match=expected):
            run_mcp_sdk_stdio()

        with pytest.raises(ImportError, match=expected):
            run_stdio_server()

        with pytest.raises(ImportError, match=expected):
            serve_stdio()

    def test_transport_selection_and_cli_parser(self, monkeypatch: pytest.MonkeyPatch) -> None:
        parser = build_mcp_parser()
        assert parser.parse_args([]).transport == "sdk"
        assert parser.parse_args(["--transport", "sdk"]).transport == "sdk"

        with pytest.raises(SystemExit):
            parser.parse_args(["--transport", "stdlib"])

        with pytest.raises(ValueError, match="removed in v3.0.0"):
            run_stdio_server(transport="stdlib")  # type: ignore[arg-type]

        with pytest.raises(ValueError, match="transport must be one of"):
            run_stdio_server(transport="bogus")  # type: ignore[arg-type]

        called: list[str] = []

        def _fake_sdk_stdio(server: Any = None, **kwargs: Any) -> int:
            called.append("sdk")
            return 0

        monkeypatch.setattr(mcp_server_mod, "run_mcp_sdk_stdio", _fake_sdk_stdio)

        run_stdio_server()
        assert called == ["sdk"]

        serve_stdio(transport="sdk")
        assert called == ["sdk", "sdk"]


# ---------------------------------------------------------------------------
# 2. `verify_url` Tool Tests
# ---------------------------------------------------------------------------


class TestVerifyUrlTool:
    def test_verify_url_clean_page_passes_at_zero_cost(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pytest.importorskip("axe_playwright_python", reason="optional a11y extra not installed")
        driver = _CleanVerifyDriver()
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))],
        )
        monkeypatch.setattr(
            PlaywrightDriver, "launch", staticmethod(lambda **_: driver)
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
        pytest.importorskip("axe_playwright_python", reason="optional a11y extra not installed")
        driver = _BuggyVerifyDriver()
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))],
        )
        monkeypatch.setattr(
            PlaywrightDriver, "launch", staticmethod(lambda **_: driver)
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
        assert res["a11y"]["items"][0]["rule_id"] == "image-alt"
        assert res["a11y"]["items"][0]["selector"] == "img.product-thumb"
        assert "alternate text" in res["a11y"]["items"][0]["message"].lower()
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
        pytest.importorskip("axe_playwright_python", reason="optional a11y extra not installed")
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
            PlaywrightDriver, "launch", staticmethod(lambda **_: _Only404Driver())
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
            PlaywrightDriver, "launch", staticmethod(lambda **_: _CleanVerifyDriver())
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
        try:
            resp = server.call_tool(
                "verify_url",
                {
                    "url": "http://192.168.1.50/admin",
                    "allow_private_hosts": True,
                },
            )
            assert resp["isError"] is True
            assert "--allow-private-network" in resp["content"][0]["text"]
        finally:
            server.close()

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
        try:
            pytest.importorskip("axe_playwright_python", reason="optional a11y extra not installed")
            resp_ok = server_optin.call_tool(
                "verify_url",
                {"url": "http://192.168.1.50/health"},
            )
            assert resp_ok["isError"] is False
            assert json.loads(resp_ok["content"][0]["text"])["gate_status"] == "PASS"
        finally:
            server_optin.close()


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

        def _fake_popen(cmd: list[str], **kwargs: Any) -> Any:
            from tests.fakes import FakePopen

            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            _build_rich_failure_evidence(ev_dir)
            return FakePopen(
                cmd,
                returncode=1,
                stdout=f"FAILED tests/test_checkout.py::test_checkout_broken ({_SECRET_API_KEY})\n",
            )

        monkeypatch.setattr(subprocess, "Popen", _fake_popen)

        result = verify_flow(
            target="tests/test_checkout.py::test_checkout_broken",
            cache_mode="replay",
            trace="on-failure",
            evidence_dir=".rw-flow-report",
            extra_args=["-q", "--maxfail=1"],
            timeout_s=60.0,
        )

        assert captured["kwargs"]["shell"] is False
        assert captured["kwargs"]["stdout"] is subprocess.PIPE
        assert captured["kwargs"]["stderr"] is subprocess.PIPE
        import os

        if os.name != "nt":
            assert captured["kwargs"]["start_new_session"] is True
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

    def test_verify_flow_rejects_root_and_purge_stale_preserves_unrelated_zips(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from reinwright.harness.mcp.ssrf import _validate_report_dir
        from reinwright.harness.mcp.tools_verify import _purge_stale_flow_artifacts

        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        for bad_dir in (".", "./", str(tmp_path)):
            with pytest.raises(ValueError, match="workspace root|dedicated subdirectory"):
                _validate_report_dir(bad_dir)
            with pytest.raises(ValueError, match="workspace root|dedicated subdirectory"):
                verify_flow(target="tests/test_a.py", evidence_dir=bad_dir)

        ev_dir = tmp_path / ".rw-report"
        traces_dir = ev_dir / "traces"
        nested_dir = ev_dir / "sub"
        nested_traces = traces_dir / "nested"
        nested_dir.mkdir(parents=True)
        nested_traces.mkdir(parents=True)

        stale_ev = ev_dir / "evidence.json"
        stale_trace = traces_dir / "stale_test.zip"
        top_trace = ev_dir / "run.trace.zip"
        backup_zip = ev_dir / "backup.zip"
        nested_backup = nested_dir / "backup.zip"
        nested_trace_keep = nested_traces / "keep.zip"
        for f in (stale_ev, stale_trace, top_trace, backup_zip, nested_backup, nested_trace_keep):
            f.write_bytes(b"PK\x05\x06" + b"\x00" * 18)

        _purge_stale_flow_artifacts(ev_dir.resolve(), tmp_path.resolve())

        assert not stale_ev.exists()
        assert not stale_trace.exists()
        assert not top_trace.exists()
        assert backup_zip.exists()
        assert nested_backup.exists()
        assert nested_trace_keep.exists()

    def test_backslash_and_control_char_ssrf_differential_rejected(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from reinwright.core._driver_security import validate_navigate_url
        from reinwright.harness.invariants.network import _is_domain_allowed
        from reinwright.harness.mcp.ssrf import (
            _install_ssrf_route_guard,
            _validate_http_url,
            _validate_ws_url,
        )
        from tests.fakes import FakeDriverWrapper, FakePage, FakeRoute

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda _host, port, *a, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))
            ],
        )

        bad_urls = (
            "http://169.254.169.254\\@public.example/latest/meta-data/",
            "ws://127.0.0.1\\@public.example/admin",
            "http://127.0.0.1\t@public.example/",
            "\thttp://127.0.0.1/admin",
            "http://public.example/\x7fpath",
        )
        for bad in bad_urls:
            with pytest.raises(ValueError, match="backslash|control"):
                _validate_http_url(bad, allow_private_network=True)
            with pytest.raises(ValueError, match="backslash|control"):
                _validate_ws_url(bad, allow_private_network=True)
            with pytest.raises(ValueError):
                validate_navigate_url(bad)
            assert _is_domain_allowed(bad, ["public.example"]) is False, bad

        assert _is_domain_allowed("http:///missing-host", ["public.example"]) is False
        assert _is_domain_allowed("https://", ["public.example"]) is False

        page = FakePage()
        blocked = _install_ssrf_route_guard(FakeDriverWrapper(page), allow_private_network=False)
        guard = page.routes[0][1]
        for bad in (
            "http://169.254.169.254\\@public.example/latest/meta-data/",
            "\thttp://127.0.0.1/admin",
        ):
            route = FakeRoute(bad)
            guard(route)
            assert route.aborted is True, bad
        assert len(blocked) == 2


# ---------------------------------------------------------------------------
# 4. `inspect_failure` Tool Tests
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

    def test_live_redirect_preserves_sop_relative_script_and_blocks_metadata(self) -> None:
        from reinwright.harness.mcp.ssrf import _install_ssrf_route_guard

        dash_html = (
            b"<!doctype html><html lang='en'><head><title>Initial</title></head>"
            b"<body><main><h1>Dashboard</h1><script src='./app.js'></script></main></body></html>"
        )
        app_js = b"window.__appJsLoaded = true; document.title = 'Dashboard Loaded';"
        seen_paths: list[str] = []

        class _RedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                seen_paths.append(self.path)
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", "/app/dashboard")
                    self.end_headers()
                elif self.path == "/app/dashboard":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Security-Policy", "default-src 'self'")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("X-Frame-Options", "DENY")
                    self.send_header("Referrer-Policy", "no-referrer")
                    self.end_headers()
                    self.wfile.write(dash_html)
                elif self.path == "/app/app.js":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.end_headers()
                    self.wfile.write(app_js)
                elif self.path == "/evil-redirect":
                    self.send_response(302)
                    self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                pass

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            try:
                driver = PlaywrightDriver.launch(
                    headless=True, timeout_ms=10_000, include_screenshots=False
                )
            except Exception as exc:
                pytest.skip(f"Playwright Chromium unavailable: {exc}")
            try:
                blocked = _install_ssrf_route_guard(driver, allow_private_network=True)
                driver.goto(f"http://127.0.0.1:{port}/start", wait_until="networkidle")
                assert driver.current_url().endswith("/app/dashboard")
                assert driver.page.evaluate("() => window.location.pathname") == "/app/dashboard"
                assert driver.page.evaluate("() => window.__appJsLoaded") is True
                assert driver.title() == "Dashboard Loaded"
                assert "/app/app.js" in seen_paths
                assert "/app.js" not in seen_paths

                with pytest.raises(Exception, match="ERR_BLOCKED_BY_CLIENT|ERR_FAILED|blocked"):
                    driver.goto(f"http://127.0.0.1:{port}/evil-redirect", wait_until="load")
                assert any("169.254.169.254" in u for u in blocked)
            finally:
                driver.close()
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_live_redirect_chain_exceeding_max_hops_aborts_on_chromium(self) -> None:
        from reinwright.harness.mcp.ssrf import _install_ssrf_route_guard

        seen_paths: list[str] = []

        class _ChainHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                seen_paths.append(self.path)
                if self.path.startswith("/chain/"):
                    idx = int(self.path.rsplit("/", 1)[1])
                    self.send_response(302)
                    self.send_header("Location", f"/chain/{idx + 1}")
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                pass

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ChainHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            try:
                driver = PlaywrightDriver.launch(
                    headless=True, timeout_ms=10_000, include_screenshots=False
                )
            except Exception as exc:
                pytest.skip(f"Playwright Chromium unavailable: {exc}")
            try:
                blocked = _install_ssrf_route_guard(driver, allow_private_network=True)
                with pytest.raises(Exception, match="ERR_BLOCKED_BY_CLIENT|ERR_FAILED|blocked"):
                    driver.goto(f"http://127.0.0.1:{port}/chain/0", wait_until="load")
                assert any("/chain/11" in u for u in blocked), blocked
                assert "/chain/11" not in seen_paths
            finally:
                driver.close()
        finally:
            httpd.shutdown()
            httpd.server_close()


def test_mcp_allows_zero_trust_and_report_flags_and_stage5_exports() -> None:
    """Verify Stage 5 cross-cutting MCP flag allowlist and public lazy exports."""
    import reinwright
    from reinwright import api, core, harness
    from reinwright.harness.mcp.ssrf import _validate_extra_args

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
        "AsyncAssertionHarness",
        "compile_cache_to_playwright",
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
        pytest.importorskip("mcp", reason="optional mcp extra not installed")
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
            PlaywrightDriver, "launch", staticmethod(lambda **_: _CleanVerifyDriver())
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
            PlaywrightDriver, "launch", staticmethod(lambda **_: _NetFailOnlyDriver())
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
        from tests.fakes import FakePopen

        def _collection_error_popen(cmd: list[str], **kwargs: Any) -> FakePopen:
            return FakePopen(cmd, returncode=2, stdout="ERROR collecting tests/broken.py\n")

        monkeypatch.setattr(subprocess, "Popen", _collection_error_popen)
        res = verify_flow(target="tests/broken.py", evidence_dir=".rw-stale")
        assert res["gate_status"] == "FAIL"
        assert res["evidence_path"] is None
        assert res["trace_paths"] == []
        assert not stale_ev_path.exists()

        # 2. Multi-test evidence: Test 1 has structured violation, Test 2 only has error_message -> BOTH reported!
        def _two_failures_popen(cmd: list[str], **kwargs: Any) -> FakePopen:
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
            return FakePopen(cmd, returncode=1, stdout="2 failed\n")

        monkeypatch.setattr(subprocess, "Popen", _two_failures_popen)
        res2 = verify_flow(target="tests/test_multi.py", evidence_dir=".rw-stale")
        reported_tests = {f.get("test_name") for f in res2["failures"]}
        assert "tests/test_multi.py::test_one" in reported_tests
        assert "tests/test_multi.py::test_two" in reported_tests
        assert any("expected 2 == 3" in f["message"] for f in res2["failures"])

    def test_inspect_failure_dedups_sla_supports_remaining_pillars_and_ignores_intentional_4xx(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))

        vis = VisualDiffResult(
            name="checkout_hero",
            passed=False,
            mismatch_ratio=0.12,
            threshold=0.01,
            diff_pixels=120,
            total_pixels=1000,
            baseline_path="baselines/checkout.png",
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
            visual_diffs=[vis],
            auth_matrix_reports=[auth_rep],
            idempotency_reports=[idem_rep],
            verification=VerificationReport(
                passed=False,
                network_results=[net_assert],
                visual_diffs=[vis],
                auth_matrix_reports=[auth_rep],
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
            "idempotency_violation",
        } <= t1_cats
        # Intentional 4xx (negative probe & ignored URL) NOT flagged
        assert "http_4xx" not in t1_cats

        t2 = by_name["tests/test_pillars.py::test_no4xx_disabled"]
        t2_cats = {f["category"] for f in t2["actionable_fixes"]}
        assert "http_4xx" not in t2_cats
        assert "assertion_failure" in t2_cats

    def test_verify_flow_returns_jsonl_evidence_path_when_jsonl_exists(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        ev_dir = tmp_path / ".rw-jsonl-report"
        ev_jsonl = ev_dir / "evidence.jsonl"

        from tests.fakes import FakePopen

        def _jsonl_popen(cmd: list[str], **kwargs: Any) -> FakePopen:
            ev_dir.mkdir(parents=True, exist_ok=True)
            ev = TestEvidence(
                test_name="tests/test_stream.py::test_jsonl",
                status=TestStatus.FAILED,
                error_message="boom jsonl",
            )
            ev_jsonl.write_text(ev.model_dump_json() + "\n", encoding="utf-8")
            return FakePopen(cmd, returncode=1, stdout="FAILED test_jsonl\n")

        monkeypatch.setattr(subprocess, "Popen", _jsonl_popen)
        result = verify_flow(target="tests/test_stream.py::test_jsonl", evidence_dir=".rw-jsonl-report")
        assert result["gate_status"] == "FAIL"
        assert result["evidence_path"] == str(ev_jsonl)
        assert any("boom jsonl" in f["message"] for f in result["failures"])

    def test_inspect_failure_discovers_step_record_screenshot_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        shot = tmp_path / "assets" / "step_001.png"
        shot.parent.mkdir(parents=True, exist_ok=True)
        shot.write_bytes(b"\x89PNG\r\n\x1a\n")

        ev = TestEvidence(
            test_name="tests/test_shots.py::test_step_shot",
            status=TestStatus.FAILED,
            error_message="step failed",
            steps=[
                StepRecord(
                    step_index=1,
                    goal="Click pay",
                    url_before="https://app.example.com/cart",
                    url_after="https://app.example.com/pay",
                    action=AgentAction(action=ActionType.CLICK, mark_id=1, reason="pay"),
                    outcome=ActionOutcome(success=False, error="timeout"),
                    screenshot_path=str(shot),
                )
            ],
        )
        ev_file = tmp_path / "step_shot_evidence.json"
        save_evidence([ev], ev_file)

        diag = inspect_failure(evidence_path=str(ev_file))
        assert diag["tests"][0]["artifacts"]["screenshot_paths"] == [str(shot.resolve())]

    def test_cdp_redirect_guard_isolates_request_ids_across_pages(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from reinwright.harness.mcp import _ssrf_route

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))
            ],
        )

        class _FakeCDP:
            def __init__(self) -> None:
                self.handlers: dict[str, Any] = {}
                self.sent: list[tuple[str, dict[str, Any]]] = []

            def on(self, event: str, handler: Any) -> None:
                self.handlers[event] = handler

            def send(self, method: str, params: dict[str, Any] | None = None) -> None:
                self.sent.append((method, params or {}))

        class _FakePage:
            pass

        class _FakeContext:
            def __init__(self, p1: _FakePage, p2: _FakePage) -> None:
                self.pages = [p1, p2]
                self.sessions: dict[int, _FakeCDP] = {}
                self.on_handlers: dict[str, Any] = {}

            def new_cdp_session(self, pg: _FakePage) -> _FakeCDP:
                sess = _FakeCDP()
                self.sessions[id(pg)] = sess
                return sess

            def on(self, event: str, handler: Any) -> None:
                self.on_handlers[event] = handler

        p1, p2 = _FakePage(), _FakePage()
        ctx = _FakeContext(p1, p2)
        blocked: list[str] = []
        _ssrf_route._attach_cdp_redirect_guard(ctx, p1, blocked, allow_private=False)
        s1, s2 = ctx.sessions[id(p1)], ctx.sessions[id(p2)]

        # Both pages emit identical CDP requestId "interception-job-1.0" with different origins.
        s1.handlers["Fetch.requestPaused"](
            {
                "requestId": "interception-job-1.0",
                "request": {"url": "https://a.example/start", "headers": {}},
            }
        )
        s2.handlers["Fetch.requestPaused"](
            {
                "requestId": "interception-job-1.0",
                "request": {"url": "https://b.example/start", "headers": {}},
            }
        )
        # Page 1 chains MAX_REDIRECT_HOPS + 1 redirects reusing IDs "hop-1".. -> exceeds limit on p1 only.
        prev = "interception-job-1.0"
        for hop in range(1, _ssrf_route._MAX_REDIRECT_HOPS + 2):
            rid = f"hop-{hop}"
            s1.handlers["Fetch.requestPaused"](
                {
                    "requestId": rid,
                    "redirectedRequestId": prev,
                    "request": {
                        "url": f"https://a.example/step/{hop}",
                        "headers": {"Authorization": "Bearer secret-a"},
                    },
                }
            )
            prev = rid
        # Page 1 redirecting "interception-job-1.0" to b.example is cross-origin -> Authorization stripped.
        s1.handlers["Fetch.requestPaused"](
            {
                "requestId": "xorigin-1",
                "redirectedRequestId": "interception-job-1.0",
                "request": {
                    "url": "https://b.example/other",
                    "headers": {"Authorization": "Bearer secret-a"},
                },
            }
        )
        p1_xorigin = [p for m, p in s1.sent if m == "Fetch.continueRequest"][-1]
        assert "headers" in p1_xorigin
        assert all(h["name"].lower() != "authorization" for h in p1_xorigin["headers"])
        assert len(blocked) == 1  # only Page 1's excess hop

        # Page 2 redirects once from its own "interception-job-1.0" -> "hop-1" to same origin b.example.
        # Must NOT be blocked by Page 1's hop chain and must NOT lose Authorization header!
        s2.handlers["Fetch.requestPaused"](
            {
                "requestId": "hop-1",
                "redirectedRequestId": "interception-job-1.0",
                "request": {
                    "url": "https://b.example/next",
                    "headers": {"Authorization": "Bearer secret-b"},
                },
            }
        )
        assert len(blocked) == 1
        p2_continue = [p for m, p in s2.sent if m == "Fetch.continueRequest"][-1]
        assert "headers" not in p2_continue

    @pytest.mark.parametrize(
        "bad_url",
        [
            "http://285203916%36/",
            "http://213070643%33/",
            "http://1.1.1.1%2e169.254.169.254.nip.io/",
            "http://1.1.1.1%2elocalhost/",
            "http://285203916\uff0536/",
            "http://[::ffff:1.1.1.1%2elocalhost]/",
            "http://169\u3002254\u3002169\u3002254/",
            "http://169\uff0e254\uff0e169\uff0e254/",
            "http://metadata\u3002google\u3002internal/",
            "http://localhost\u3002/",
            "http://localhost\uff61/",
            "http://\uff11\uff16\uff19.\uff12\uff15\uff14.\uff11\uff16\uff19.\uff12\uff15\uff14/",
            "http://\u24db\u24de\u24d2\u24d0\u24db\u24d7\u24de\u24e2\u24e3/",
            "http://127.0.0.1\u200b/",
        ],
    )
    def test_ssrf_blocks_percent_and_unicode_idna_bypasses_pre_dns(
        self, monkeypatch: pytest.MonkeyPatch, bad_url: str
    ) -> None:
        from reinwright.harness.mcp.ssrf import (
            _parse_ip_address,
            _validate_extra_args,
            _validate_http_url,
            _validate_ws_url,
        )

        dns_calls: list[str] = []

        def _fake_dns(host: str, port: int, *a: Any, **kw: Any) -> list[Any]:
            dns_calls.append(host)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))]

        monkeypatch.setattr(socket, "getaddrinfo", _fake_dns)

        with pytest.raises(ValueError):
            _validate_http_url(bad_url)
        assert dns_calls == [], f"DNS must not be queried for pre-DNS SSRF target {bad_url!r}"

        ws_url = bad_url.replace("http://", "ws://", 1) + "ws"
        with pytest.raises(ValueError):
            _validate_ws_url(ws_url)
        with pytest.raises(ValueError):
            _validate_extra_args([f"--reinwright-api-base-url={bad_url}"])

        assert _parse_ip_address("285203916%36") is None
        assert _parse_ip_address("1.1.1.1%2elocalhost") is None

    @pytest.mark.parametrize(
        "meta_url",
        [
            "http://169\u3002254\u3002169\u3002254/",
            "http://metadata\u3002google\u3002internal/",
            "http://\uff11\uff16\uff19.\uff12\uff15\uff14.\uff11\uff16\uff19.\uff12\uff15\uff14/",
            "http://[::1%25lo0]/",
            "http://[fe80::1%25en0]/",
        ],
    )
    def test_ssrf_unicode_metadata_and_ipv6_zone_blocked(
        self, monkeypatch: pytest.MonkeyPatch, meta_url: str
    ) -> None:
        from reinwright.harness.mcp.ssrf import _validate_http_url

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda _host, port, *a, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))
            ],
        )
        with pytest.raises(ValueError):
            _validate_http_url(meta_url, allow_private_network=False)
        if "::1" not in meta_url:
            with pytest.raises(ValueError):
                _validate_http_url(meta_url, allow_private_network=True)

    @pytest.mark.parametrize(
        "bad_args",
        [
            ["-k", "--version"],
            ["-k", "-V"],
            ["-m", "--version"],
            ["-m", "-V"],
            ["-k=--version"],
            ["-m=-V"],
            ["-k", " --version"],
        ],
    )
    def test_verify_flow_rejects_leading_dash_flag_injection_in_k_m(
        self, bad_args: list[str]
    ) -> None:
        from reinwright.harness.mcp.ssrf import _validate_extra_args

        with pytest.raises(ValueError):
            _validate_extra_args(bad_args)
        assert _validate_extra_args(["-k", "test_checkout and not test_slow"]) == [
            "-k",
            "test_checkout and not test_slow",
        ]
        assert _validate_extra_args(["-m", "smoke-test"]) == ["-m", "smoke-test"]

    @pytest.mark.parametrize(
        "invisible_url",
        [
            "http://127.0.0.1\u034f/",
            "http://127.0.0.1\u115f/",
            "http://127.0.0.1\u1160/",
            "http://127.0.0.1\u17b4/",
            "http://127.0.0.1\u17b5/",
            "http://127.0.0.1\u180f/",
            "http://127.0.0.1\u3164/",
            "http://127.0.0.1\uffa0/",
            "http://127.0.0.1\ufe00/",
            "http://127.0.0.1\U000e0100/",
            "http://127.0.0.1\U000e01ef/",
        ],
    )
    def test_ssrf_blocks_uts46_ignored_non_cf_chars_pre_dns(
        self, monkeypatch: pytest.MonkeyPatch, invisible_url: str
    ) -> None:
        from reinwright.harness.mcp.ssrf import _validate_http_url

        dns_calls: list[str] = []
        monkeypatch.setattr(socket, "getaddrinfo", lambda h, p, *a, **kw: dns_calls.append(h))
        with pytest.raises(ValueError, match="invisible/control"):
            _validate_http_url(invisible_url)
        assert dns_calls == []

    def test_ssrf_idna2008_uts46_alignment_and_canonical_host_rewrite(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from urllib.parse import urlsplit

        import httpx

        from reinwright.harness.mcp.ssrf import _validate_extra_args, _validate_http_url

        dns_calls: list[str] = []

        def _split_brain_dns(host: str, port: int, *a: Any, **kw: Any) -> list[Any]:
            dns_calls.append(host)
            ip = "169.254.169.254" if host == "xn--zca.evil.com" else "93.184.216.34"
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, int(port)))]

        monkeypatch.setattr(socket, "getaddrinfo", _split_brain_dns)
        # Must resolve UTS#46/IDNA 2008 host (xn--zca.evil.com), NOT IDNA 2003 (ss.evil.com)
        with pytest.raises(ValueError, match="169.254.169.254"):
            _validate_http_url("http://ß.evil.com/")
        assert dns_calls == ["xn--zca.evil.com"]

        # Safe target returns exact canonical ASCII host matching httpx.URL
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda h, p, *a, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(p)))
            ],
        )
        ret = _validate_http_url("https://user:pass@ß.safe.test:8443/v1?a=1#frag")
        assert ret == "https://user:pass@xn--zca.safe.test:8443/v1?a=1#frag"
        assert urlsplit(ret).hostname == "xn--zca.safe.test" == httpx.URL(ret).raw_host.decode()
        assert _validate_http_url("https://münchen.de/") == "https://xn--mnchen-3ya.de/"
        assert _validate_http_url("http://ς.safe.test/") == "http://xn--3xa.safe.test/"
        assert _validate_extra_args(["--reinwright-api-base-url=http://ß.safe.test/api"]) == [
            "--reinwright-api-base-url=http://xn--zca.safe.test/api"
        ]

        # Defensive fallback when `idna` is unavailable rejects divergent chars pre-DNS
        import sys

        monkeypatch.setitem(sys.modules, "idna", None)
        for bad in ("http://ß.safe.test/", "http://ẞ.safe.test/", "http://ς.safe.test/"):
            with pytest.raises(ValueError, match="IDNA-divergent"):
                _validate_http_url(bad)

    def test_c1_domain_allowlist_and_ssrf_guard_route_malformed_urls(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """C1 P0-1 & P0-3: reject encoded/invisible/dot-lookalike hosts and malformed URLs."""
        from reinwright.core._driver_security import validate_navigate_url
        from reinwright.harness.invariants.network import _is_domain_allowed
        from reinwright.harness.mcp._ssrf_route import _install_ssrf_route_guard

        for bad_url in (
            "https://evil.com%2f.trusted.com/pwn",
            "https://evil.com%23.trusted.com/pwn",
            "https://evil.com\u3164.trusted.com/pwn",
            "https://evil.com\u200b.trusted.com/",
            "https://evil.com\u3002trusted.com/",
            "https://evil.com\uff0etrusted.com/",
            "https://evil.com\uff61trusted.com/",
            "https://evil.com\u2024trusted.com/",
            "https://evil.com\ufe52trusted.com/",
            "https://evil.com\u2488trusted.com/",
            "https://[::1%25eth0.trusted.com]/",
        ):
            with pytest.raises(ValueError):
                validate_navigate_url(bad_url, allowed_domains=["trusted.com"])
            assert _is_domain_allowed(bad_url, ["trusted.com"]) is False, bad_url

        assert (
            validate_navigate_url("https://app.trusted.com/ok", allowed_domains=["trusted.com"])
            == "https://app.trusted.com/ok"
        )
        assert _is_domain_allowed("https://app.trusted.com/ok", ["trusted.com"]) is True
        from reinwright.redaction import is_safe_hostname

        for raw_host in (" trusted.com", "trusted.com\t", "trusted.com\n", "evil.com\u2488trusted.com"):
            assert is_safe_hostname(raw_host) is None, repr(raw_host)
        assert is_safe_hostname("::1%25eth0.trusted.com", "[::1%25eth0.trusted.com]") is None
        assert is_safe_hostname("::1", "[::1]") == "::1"

        # P0-3: malformed IPv6 URLs in _guard_route fail closed without raising ValueError
        handlers: dict[str, Any] = {}

        class _FakeContext:
            def route(self, pattern: str, fn: Any) -> None:
                handlers["http"] = fn

        class _FakeDriver:
            context = _FakeContext()

        class _FakeResp:
            status = 302
            headers = {"location": "http://[::1"}

        class _FakeRoute:
            def __init__(self, url: str, *, fetch_resp: Any = None) -> None:
                self.request = type(
                    "_Req", (), {"url": url, "method": "GET", "redirected_from": None}
                )()
                self.aborted: list[str] = []
                self._fetch_resp = fetch_resp

            def abort(self, reason: str = "blockedbyclient") -> None:
                self.aborted.append(reason)

            def fetch(self, **kw: Any) -> Any:
                return self._fetch_resp

            def fulfill(self, **kw: Any) -> None:
                raise AssertionError("malformed redirect must never fulfill")

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda h, p, *a, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(p)))
            ],
        )
        blocked = _install_ssrf_route_guard(_FakeDriver())

        r1 = _FakeRoute("http://[invalid")
        handlers["http"](r1)
        assert r1.aborted == ["blockedbyclient"]
        assert blocked

        r2 = _FakeRoute("https://example.com/start", fetch_resp=_FakeResp())
        handlers["http"](r2)
        assert r2.aborted == ["blockedbyclient"]
        assert len(blocked) == 2


def test_run_pytest_subprocess_replaces_invalid_utf8_bytes(tmp_path: Path) -> None:
    from reinwright.harness.mcp.tools_verify import _run_pytest_subprocess

    completed = _run_pytest_subprocess(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.buffer.write(b'before\\xffafter\\n'); sys.stdout.flush()",
        ],
        cwd=tmp_path,
        timeout_s=5.0,
        label="pytest",
        target="test_non_utf8.py",
    )
    assert completed.returncode == 0
    assert "before" in completed.stdout
    assert "after" in completed.stdout
    assert "\ufffd" in completed.stdout


@pytest.mark.parametrize("exc_cls", [RuntimeError, KeyboardInterrupt])
def test_run_pytest_subprocess_terminates_group_if_thread_start_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc_cls: type[BaseException]
) -> None:
    import threading

    from reinwright.harness.mcp import tools_verify

    killed: list[int] = []
    orig_kill = tools_verify._terminate_process_group

    def _spy_kill(proc: Any) -> None:
        killed.append(proc.pid)
        orig_kill(proc)

    monkeypatch.setattr(tools_verify, "_terminate_process_group", _spy_kill)
    monkeypatch.setattr(
        threading.Thread,
        "start",
        lambda _self: (_ for _ in ()).throw(exc_cls("thread start boom")),
    )

    with pytest.raises(exc_cls, match="thread start boom"):
        tools_verify._run_pytest_subprocess(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            cwd=tmp_path,
            timeout_s=5.0,
            label="pytest",
            target="test_thread_start.py",
        )
    assert len(killed) == 1
