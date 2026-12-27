"""Regression tests for MCP run_zero_trust_tests stale-evidence purge and axe-only a11y (v2.1.0)."""

from __future__ import annotations

import builtins
import json
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest

from reinwright.harness import mcp_server
from reinwright.harness.mcp.framing import ALL_TOOL_DEFINITIONS, TOOL_DEFINITIONS
from reinwright.harness.mcp_server import (
    probe_url_zero_trust,
    run_zero_trust_tests,
    verify_flow,
    verify_url,
)
from reinwright.reporter.summary import save_evidence
from reinwright.types import NetworkRecord, TestEvidence, TestStatus
from tests.conftest import FakeBrowserDriver


class _CleanDriver(FakeBrowserDriver):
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
                duration_ms=20.0,
            )
        )

    def evaluate(self, script: str) -> Any:
        if "largest-contentful-paint" in script:
            return {
                "url": self._url,
                "lcp_ms": 200.0,
                "cls": 0.01,
                "fcp_ms": 100.0,
                "ttfb_ms": 25.0,
                "dom_nodes": 30,
                "transfer_kb": 12.0,
            }
        return {"violations": [], "passes": [{"id": "image-alt"}]}


class TestRunZeroTrustTestsStaleEvidencePurge:
    def test_collection_error_never_returns_stale_evidence_or_shards(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        report_dir = tmp_path / ".reinwright-report"
        report_dir.mkdir(parents=True)

        stale_ev = TestEvidence(test_name="test_stale_previous_run", status=TestStatus.PASSED)
        save_evidence([stale_ev], report_dir / "evidence.json")
        save_evidence([stale_ev], report_dir / "evidence.gw0.json")
        save_evidence([stale_ev], report_dir / "workers" / "gw1.json")
        unrelated = report_dir / "trends.json"
        unrelated.write_text('{"runs": []}', encoding="utf-8")

        def _collection_error_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            # By the time pytest runs, stale evidence & shards must already be removed
            assert not (report_dir / "evidence.json").exists()
            assert not (report_dir / "evidence.gw0.json").exists()
            assert not (report_dir / "workers" / "gw1.json").exists()
            assert unrelated.exists()
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=2,
                stdout="",
                stderr="ERROR collecting tests/test_broken.py\nSyntaxError: invalid syntax\n",
            )

        monkeypatch.setattr(mcp_server.subprocess, "run", _collection_error_run)

        result = run_zero_trust_tests(
            target="tests/test_broken.py",
            report_dir=str(report_dir),
        )

        assert result["exit_code"] == 2
        assert result["passed"] is False
        assert result["summary"] is None
        assert not (report_dir / "evidence.json").exists()
        assert unrelated.exists()

    def test_fresh_evidence_written_by_pytest_is_summarized(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        report_dir = tmp_path / ".reinwright-report"

        save_evidence(
            [TestEvidence(test_name="test_old_stale", status=TestStatus.FAILED)],
            report_dir / "evidence.json",
        )

        def _fresh_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            assert not (report_dir / "evidence.json").exists()
            save_evidence(
                [TestEvidence(test_name="test_fresh_pass", status=TestStatus.PASSED)],
                report_dir / "evidence.json",
            )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="1 passed\n", stderr="")

        monkeypatch.setattr(mcp_server.subprocess, "run", _fresh_run)

        result = run_zero_trust_tests(target="tests/test_fresh.py", report_dir=str(report_dir))
        assert result["passed"] is True
        assert result["summary"] is not None
        assert result["summary"]["summary"]["total"] == 1
        assert result["summary"]["summary"]["passed"] == 1
        assert "test_old_stale" not in json.dumps(result["summary"])

    def test_verify_flow_also_purges_stale_shards(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        ev_dir = tmp_path / ".reinwright-report"
        stale_ev = TestEvidence(test_name="test_stale_flow", status=TestStatus.PASSED)
        save_evidence([stale_ev], ev_dir / "evidence.json")
        save_evidence([stale_ev], ev_dir / "evidence.gw0.json")
        save_evidence([stale_ev], ev_dir / "workers" / "gw0.json")

        def _failing_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            assert not (ev_dir / "evidence.json").exists()
            assert not (ev_dir / "evidence.gw0.json").exists()
            assert not (ev_dir / "workers" / "gw0.json").exists()
            return subprocess.CompletedProcess(
                args=cmd, returncode=2, stdout="ERROR collecting tests/test_flow.py\n", stderr=""
            )

        monkeypatch.setattr(mcp_server.subprocess, "run", _failing_run)

        res = verify_flow("tests/test_flow.py", evidence_dir=str(ev_dir))
        assert res["passed"] is False
        assert res["evidence_path"] is None


class TestMCPAxeOnlyA11y:
    def _block_axe(self, monkeypatch: pytest.MonkeyPatch) -> None:
        real_import = builtins.__import__

        def _fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "axe_playwright_python" or name.startswith("axe_playwright_python."):
                raise ImportError("No module named 'axe_playwright_python'")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", _fake_import)
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))
            ],
        )
        monkeypatch.setattr(
            mcp_server.PlaywrightDriver, "launch", staticmethod(lambda **_: _CleanDriver())
        )

    def test_verify_url_returns_actionable_error_without_minimal_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._block_axe(monkeypatch)
        res = verify_url("https://app.example.com/home")

        assert res["gate_status"] == "FAIL"
        assert res["passed"] is False
        assert res["a11y"]["engine"] == "axe"
        assert res["a11y"]["passed"] is False
        assert 'pip install "reinwright[a11y]"' in res["a11y"]["error"]
        assert "minimal" not in res["a11y"]["error"].lower()
        assert any(
            issue["category"] == "audit_error" and "reinwright[a11y]" in issue["suggested_fix"]
            for issue in res["actionable_issues"]
        )

    def test_probe_url_zero_trust_returns_actionable_error_without_minimal_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._block_axe(monkeypatch)
        res = probe_url_zero_trust("https://app.example.com/home")

        assert res["passed"] is False
        assert res["a11y"]["passed"] is False
        assert 'pip install "reinwright[a11y]"' in res["a11y"]["error"]
        assert "minimal" not in res["a11y"]["error"].lower()
        assert any(
            v["rule"] == "audit_error" and "reinwright[a11y]" in v["message"]
            for v in res["invariant_violations"]
        )

        # check_a11y=False succeeds cleanly
        clean = probe_url_zero_trust("https://app.example.com/home", check_a11y=False)
        assert clean["passed"] is True
        assert clean["a11y"] is None

    def test_mcp_tool_definitions_have_no_minimal_engine_references(self) -> None:
        assert len(TOOL_DEFINITIONS) == 4
        serialized = json.dumps(ALL_TOOL_DEFINITIONS).lower()
        assert "minimal" not in serialized
        tools_by_name = {t["name"]: t for t in ALL_TOOL_DEFINITIONS}
        for name in ("verify_url", "probe_url_zero_trust"):
            desc = tools_by_name[name]["inputSchema"]["properties"]["check_a11y"]["description"]
            assert "axe-core" in desc
            assert "reinwright[a11y]" in desc
