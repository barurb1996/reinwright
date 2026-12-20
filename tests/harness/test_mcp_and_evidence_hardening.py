"""100% offline tests for MCP Server security and AssertionHarness v1.5 evidence persistence."""

from __future__ import annotations

import json
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest

from reinwright.harness import mcp_server
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.mcp_server import (
    _ALLOWED_TRACE_MODES,
    _VALUE_PYTEST_FLAGS,
    _validate_evidence_path,
    _validate_extra_args,
    _validate_http_url,
    _validate_report_dir,
    _validate_target,
    inspect_evidence,
    probe_url_zero_trust,
    run_zero_trust_tests,
    summarize_evidence,
)
from reinwright.reporter.summary import load_evidence, save_evidence
from reinwright.types import (
    AuthMatrixFinding,
    AuthMatrixReport,
    FuzzFinding,
    FuzzReport,
    IdempotencyReport,
    TestEvidence,
    TestStatus,
)

# ---------------------------------------------------------------------------
# 1. MCP Server SSRF Protection
# ---------------------------------------------------------------------------


class TestMCPSsrfProtection:
    @pytest.mark.parametrize(
        "blocked_url",
        [
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/api/token",
            "http://169.254.170.2/v2/credentials",
            "http://169.254.1.1/metadata",
            "http://100.100.100.200/latest/meta-data/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[fe80::1]/",
            "http://[fe80::1%25eth0]/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[::ffff:a9fe:a9fe]/",
            "http://[::ffff:169.254.170.2]/",
            "http://[::169.254.169.254]/latest/meta-data/",
            "http://[::169.254.170.2]/v2/credentials",
            "http://[::100.100.100.200]/latest/meta-data/",
            "http://[64:ff9b::169.254.169.254]/latest/meta-data/",
            "http://[64:ff9b::a9fe:a9fe]/",
            "http://2852039166/latest/meta-data/",  # decimal 169.254.169.254
            "http://0xa9fea9fe/latest/meta-data/",  # hex 169.254.169.254
            "http://0xa9.0xfe.0xa9.0xfe/",  # dotted hex
            "http://0251.0376.0251.0376/",  # dotted octal
            "http://169.254.43518/",  # 3-part shortened IPv4
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://METADATA.GOOGLE.INTERNAL./computeMetadata/v1/",
            "http://metadata.goog/computeMetadata/v1/",
            "http://metadata.goog./",
            "http://sub.metadata.google.internal/",
            "http://metadata.azure.internal/",
            "http://metadata/",
        ],
    )
    def test_validate_http_url_blocks_cloud_metadata_ssrf(self, blocked_url: str) -> None:
        with pytest.raises(ValueError, match="SSRF|Blocked"):
            _validate_http_url(blocked_url)
        with pytest.raises(ValueError, match="SSRF|Blocked"):
            probe_url_zero_trust(blocked_url)

    @pytest.mark.parametrize(
        "loopback_url",
        [
            "http://127.0.0.1:8000",
            "http://127.0.0.1:8000/api/health",
            "http://localhost:3000/checkout",
            "https://localhost:8443/",
            "http://[::1]:8000/status",
        ],
    )
    def test_validate_http_url_blocks_loopback_by_default_and_allows_with_opt_in(
        self, loopback_url: str
    ) -> None:
        with pytest.raises(ValueError, match="SSRF|Blocked"):
            _validate_http_url(loopback_url)
        assert _validate_http_url(loopback_url, allow_private_network=True) == loopback_url

    def test_validate_http_url_allows_public_urls(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fake_getaddrinfo(
            host: str, port: Any, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))]

        monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
        allowed_url = "https://app.example.com/dashboard"
        assert _validate_http_url(allowed_url) == allowed_url


# ---------------------------------------------------------------------------
# 2. MCP Server Workspace Root Confinement (`REINWRIGHT_MCP_ROOT`)
# ---------------------------------------------------------------------------


class TestMCPWorkspaceConfinement:
    def test_validate_target_confines_to_workspace_root_and_preserves_nodeid(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "workspace"
        root.mkdir()
        tests_dir = root / "tests"
        tests_dir.mkdir()
        test_file = tests_dir / "test_demo.py"
        test_file.write_text("def test_ok(): pass\n", encoding="utf-8")

        outside_dir = tmp_path / "outside"
        outside_dir.mkdir()
        outside_file = outside_dir / "evil_test.py"
        outside_file.write_text("def test_evil(): pass\n", encoding="utf-8")

        escaping_symlink = tests_dir / "escape_link.py"
        escaping_symlink.symlink_to(outside_file)

        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(root))

        # Allowed in-root relative, nodeid, and absolute paths
        assert _validate_target("tests/test_demo.py") == "tests/test_demo.py"
        assert (
            _validate_target("tests/test_demo.py::TestCls::test_ok")
            == "tests/test_demo.py::TestCls::test_ok"
        )
        assert _validate_target(f"{test_file}::test_ok") == f"{test_file}::test_ok"

        # Blocked escapes: traversal, outside absolute, Windows absolute, escaping symlink
        for bad in (
            "../outside/evil_test.py",
            "tests/../../etc/passwd",
            "/etc/passwd",
            "/tmp/evil_test.py",
            str(outside_file),
            f"{outside_file}::test_evil",
            "tests/escape_link.py",
            "tests/escape_link.py::test_evil",
            r"C:\Windows\System32\cmd.exe",
            "::test_only_nodeid",
        ):
            with pytest.raises(ValueError):
                _validate_target(bad)

    def test_validate_report_dir_confines_to_workspace_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "workspace"
        root.mkdir()
        outside = tmp_path / "outside-reports"
        outside.mkdir()
        link_dir = root / "escape-reports"
        link_dir.symlink_to(outside)

        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(root))

        # Allowed in-root relative & absolute report dirs
        assert _validate_report_dir(".reinwright-report") == ".reinwright-report"
        assert _validate_report_dir(str(root / "artifacts" / "rep")) == str(
            root / "artifacts" / "rep"
        )

        # Blocked outside absolute, traversal, Windows path, escaping symlink
        for bad in (
            "../outside-reports",
            str(outside),
            "/tmp/evil-report",
            "/etc/reinwright",
            "escape-reports",
            "escape-reports/sub",
            r"C:\Windows\Temp\rep",
        ):
            with pytest.raises(ValueError):
                _validate_report_dir(bad)

    def test_validate_evidence_path_confines_to_workspace_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "workspace"
        root.mkdir()
        in_root_ev = root / ".reinwright-report" / "evidence.json"
        save_evidence(TestEvidence(test_name="test_ok"), in_root_ev)

        outside_ev = tmp_path / "secret_evidence.json"
        save_evidence(TestEvidence(test_name="test_secret"), outside_ev)

        escaping_symlink = root / "escape_evidence.json"
        escaping_symlink.symlink_to(outside_ev)

        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(root))

        # Allowed in-root relative and absolute paths
        assert _validate_evidence_path(".reinwright-report/evidence.json") == in_root_ev.resolve()
        assert _validate_evidence_path(str(in_root_ev)) == in_root_ev.resolve()

        # Blocked escapes via direct validator and MCP tools
        for bad in (
            "../secret_evidence.json",
            str(outside_ev),
            "/etc/passwd",
            "escape_evidence.json",
            r"C:\Windows\win.ini",
        ):
            with pytest.raises(ValueError):
                _validate_evidence_path(bad)
            with pytest.raises(ValueError):
                inspect_evidence(bad)
            with pytest.raises(ValueError):
                summarize_evidence(bad)

    def test_default_workspace_root_uses_cwd(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("REINWRIGHT_MCP_ROOT", raising=False)
        monkeypatch.chdir(tmp_path)
        local_ev = tmp_path / "ev.json"
        save_evidence(TestEvidence(test_name="cwd_ok"), local_ev)

        assert _validate_evidence_path("ev.json") == local_ev.resolve()
        with pytest.raises(ValueError):
            _validate_evidence_path("/etc/passwd")
        with pytest.raises(ValueError):
            run_zero_trust_tests(target="/tmp/evil_test.py")

    def test_run_zero_trust_tests_executes_and_reads_report_under_mcp_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        other_cwd = tmp_path / "other_cwd"
        other_cwd.mkdir()
        sandbox = tmp_path / "sandbox"
        (sandbox / "tests").mkdir(parents=True)
        (sandbox / "tests" / "test_a.py").write_text("def test_ok(): pass\n", encoding="utf-8")

        monkeypatch.chdir(other_cwd)
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(sandbox))

        captured: dict[str, Any] = {}

        def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            save_evidence(
                TestEvidence(test_name="sandbox_only_test", status=TestStatus.PASSED),
                sandbox / ".rw-out" / "evidence.json",
            )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="1 passed\n", stderr="")

        monkeypatch.setattr(mcp_server.subprocess, "run", _fake_run)

        result = run_zero_trust_tests("tests/test_a.py", report_dir=".rw-out")
        assert captured["kwargs"]["cwd"] == str(sandbox.resolve())
        assert Path(result["evidence_path"]) == sandbox.resolve() / ".rw-out" / "evidence.json"
        assert result["summary"] is not None
        assert result["summary"]["summary"]["total"] == 1
        assert result["summary"]["summary"]["passed"] == 1


# ---------------------------------------------------------------------------
# 3. MCP Trace Mode Parity & v1.5/v1.6 CLI Flag Allowlist
# ---------------------------------------------------------------------------


class TestMCPTraceAndFlags:
    def test_allowed_trace_modes_match_plugin(self) -> None:
        assert set(_ALLOWED_TRACE_MODES) == {"off", "on-failure", "all"}
        for ok_mode in ("off", "on-failure", "all"):
            assert _validate_extra_args([f"--reinwright-trace={ok_mode}"]) == [
                f"--reinwright-trace={ok_mode}"
            ]
        for bad_mode in ("on", "retain-on-failure", "always"):
            with pytest.raises(ValueError, match="--reinwright-trace"):
                _validate_extra_args([f"--reinwright-trace={bad_mode}"])

    def test_all_v15_v16_flags_allowed_and_validated(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))

        expected_new_flags = {
            "--reinwright-oracle-guard",
            "--reinwright-platform",
            "--reinwright-device",
            "--reinwright-api-base-url",
            "--reinwright-cache-dir",
            "--reinwright-junit",
            "--reinwright-sarif",
            "--reinwright-provider",
            "--reinwright-model",
            "-n",
        }
        assert expected_new_flags.issubset(_VALUE_PYTEST_FLAGS)

        # Loopback API base URL is blocked by default (P0 SSRF) and allowed with explicit opt-in
        with pytest.raises(ValueError, match="SSRF|Blocked"):
            _validate_extra_args(["--reinwright-api-base-url=http://127.0.0.1:8000"])

        validated = _validate_extra_args(
            [
                "--reinwright-oracle-guard=strict",
                "--reinwright-platform=android",
                "--reinwright-device",
                "Pixel 8",
                "--reinwright-api-base-url=http://127.0.0.1:8000",
                "--reinwright-cache-dir=.reinwright-cache",
                "--reinwright-junit=.reinwright-report/junit.xml",
                "--reinwright-sarif=.reinwright-report/results.sarif",
                "--reinwright-provider=anthropic",
                "--reinwright-model=claude-sonnet-4-6",
                "-n",
                "auto",
            ],
            allow_private_network=True,
        )
        assert validated == [
            "--reinwright-oracle-guard=strict",
            "--reinwright-platform=android",
            "--reinwright-device=Pixel 8",
            "--reinwright-api-base-url=http://127.0.0.1:8000",
            "--reinwright-cache-dir=.reinwright-cache",
            "--reinwright-junit=.reinwright-report/junit.xml",
            "--reinwright-sarif=.reinwright-report/results.sarif",
            "--reinwright-provider=anthropic",
            "--reinwright-model=claude-sonnet-4-6",
            "-n",
            "auto",
        ]
        assert _validate_extra_args(["-n=4"]) == ["-n", "4"]
        assert _validate_extra_args(["--reinwright-oracle-guard", "warn"]) == [
            "--reinwright-oracle-guard=warn"
        ]

        # Invalid values for new flags must be rejected
        for bad_args in (
            ["--reinwright-oracle-guard=disabled"],
            ["--reinwright-platform=windows"],
            ["--reinwright-provider=unknown_llm"],
            ["--reinwright-api-base-url=http://169.254.169.254/latest/meta-data/"],
            ["--reinwright-api-base-url=file:///etc/passwd"],
            ["--reinwright-cache-dir=/tmp/outside-cache"],
            ["--reinwright-junit=../escape.xml"],
            ["--reinwright-sarif=/etc/results.sarif"],
            ["--reinwright-device=-evil"],
            ["--reinwright-model=-bad"],
            ["-n", "0"],
            ["-n", "bogus"],
        ):
            with pytest.raises(ValueError):
                _validate_extra_args(bad_args)


# ---------------------------------------------------------------------------
# 4. AssertionHarness.build_evidence() Persists v1.5 Reports
# ---------------------------------------------------------------------------


class TestBuildEvidenceV15Persistence:
    def test_build_evidence_persists_auth_matrix_fuzz_and_idempotency_reports(
        self, tmp_path: Path
    ) -> None:
        harness = AssertionHarness(test_name="test_v15_evidence_persistence")

        auth_report = AuthMatrixReport(
            total_checks=2,
            passed_checks=1,
            failed_checks=1,
            passed=False,
            results=[
                AuthMatrixFinding(
                    case_name="orders_get",
                    method="GET",
                    path="/api/orders/42",
                    role="user_b",
                    expected_statuses=[403],
                    actual_status=200,
                    passed=False,
                    message="BOLA violation: user_b accessed user_a order",
                )
            ],
            violations=[
                AuthMatrixFinding(
                    case_name="orders_get",
                    method="GET",
                    path="/api/orders/42",
                    role="user_b",
                    expected_statuses=[403],
                    actual_status=200,
                    passed=False,
                    message="BOLA violation: user_b accessed user_a order",
                )
            ],
        )
        fuzz_report = FuzzReport(
            seed=99,
            total_cases=5,
            endpoints_tested=["POST /api/orders"],
            server_errors=1,
            passed=False,
            findings=[
                FuzzFinding(
                    case_id="fuzz-1",
                    method="POST",
                    path="/api/orders",
                    mutation="negative_number",
                    field_path="$.amount",
                    status=500,
                    kind="server_error",
                    message="Unhandled 500 on negative amount",
                )
            ],
        )
        idem_report = IdempotencyReport(
            method="POST",
            path="/api/payments",
            concurrency=4,
            idempotency_key="idem-001",
            statuses=[201, 201, 201, 201],
            success_count=4,
            unique_ids=["pay-1", "pay-2"],
            duplicate_ids_detected=True,
            passed=False,
            message="Duplicate payment IDs created under concurrency",
        )

        harness._auth_matrix_reports.append(auth_report)
        harness._fuzz_reports.append(fuzz_report)
        harness._idempotency_reports.append(idem_report)

        ev = harness.build_evidence()
        assert len(ev.auth_matrix_reports) == 1
        assert ev.auth_matrix_reports[0].failed_checks == 1
        assert len(ev.fuzz_reports) == 1
        assert ev.fuzz_reports[0].seed == 99
        assert len(ev.idempotency_reports) == 1
        assert ev.idempotency_reports[0].duplicate_ids_detected is True

        # Round-trip through evidence.json on disk
        out_path = tmp_path / "evidence.json"
        save_evidence(ev, out_path)
        raw_json = json.loads(out_path.read_text(encoding="utf-8"))
        assert len(raw_json[0]["auth_matrix_reports"]) == 1
        assert len(raw_json[0]["fuzz_reports"]) == 1
        assert len(raw_json[0]["idempotency_reports"]) == 1

        reloaded = load_evidence(out_path)
        assert len(reloaded) == 1
        assert reloaded[0].auth_matrix_reports[0].violations[0].role == "user_b"
        assert reloaded[0].fuzz_reports[0].findings[0].case_id == "fuzz-1"
        assert reloaded[0].idempotency_reports[0].unique_ids == ["pay-1", "pay-2"]

