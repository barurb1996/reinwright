"""100% offline P0 regression tests for MCP Server security, AssertionHarness v1.5
evidence persistence, Reporter secret redaction, SARIF dynamic version, and v1.6.1 bump.
"""

from __future__ import annotations

import json
import os
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

import reinwright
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
from reinwright.reporter.html_report import render_html_report
from reinwright.reporter.junit import JUnitXMLSink, render_junit_xml
from reinwright.reporter.sarif import SARIFSink, generate_sarif_report, render_sarif_report
from reinwright.reporter.summary import (
    _sanitize_evidence_for_disk,
    format_terminal_summary,
    load_evidence,
    save_evidence,
)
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
    CDCContract,
    CDCInteraction,
    ContractViolation,
    ExtractionRecord,
    FuzzFinding,
    FuzzReport,
    IdempotencyReport,
    InvariantViolation,
    NetworkRecord,
    OracleGuardEvent,
    SecurityFinding,
    SecurityReport,
    SecuritySeverity,
    StepRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
    VerificationReport,
    WebSocketMessageRecord,
    WebVitalsReport,
)

# Synthetic secrets used across redaction tests (never real credentials)
_URL_USER = "svcadmin"
_URL_PASS = "UrlPassSecret9988"
_QUERY_API_KEY = "sk-proj-QuerySecretKey1234567890abcdef"
_QUERY_TOKEN = "tok_query_secret_value_777"
_QUERY_SECRET = "client_query_secret_666"
_QUERY_PASS = "QuerySecretPass555"
_QUERY_SIG = "hmac_signature_secret_444"
_BODY_PASSWORD = "BodySuperSecretPassword123!"
_BODY_ACCESS_TOKEN = "at_live_body_access_token_987654"
_BODY_REFRESH_TOKEN = "rt_live_body_refresh_token_123456"
_BODY_CLIENT_SECRET = "cs_body_client_secret_xyz987"
_BODY_PRIVATE_KEY = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----"
_BEARER_TOKEN = "BearerSuperSecretToken9876543210"
_BASIC_TOKEN = "YWRtaW46U3VwZXJTZWNyZXRQYXNzMTIz"
_JWT_SECRET = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiJ1c2VyXzQyIiwicm9sZSI6ImFkbWluIn0."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
_OPENAI_KEY = "sk-proj-OpenAISecretKey9876543210abcdef"
_GH_TOKEN = "ghp_GitHubSecretToken1234567890abcdef12"
_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
_HEADER_COOKIE = "sid=supersecretcookie99999"
_HEADER_API_KEY = "x-secret-api-key-val-88888"

_ALL_RAW_SECRETS = (
    _URL_PASS,
    _QUERY_API_KEY,
    _QUERY_TOKEN,
    _QUERY_SECRET,
    _QUERY_PASS,
    _QUERY_SIG,
    _BODY_PASSWORD,
    _BODY_ACCESS_TOKEN,
    _BODY_REFRESH_TOKEN,
    _BODY_CLIENT_SECRET,
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",
    _BEARER_TOKEN,
    _BASIC_TOKEN,
    _JWT_SECRET,
    _OPENAI_KEY,
    _GH_TOKEN,
    _AWS_KEY,
    _HEADER_COOKIE,
    _HEADER_API_KEY,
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
        "allowed_url",
        [
            "http://127.0.0.1:8000",
            "http://127.0.0.1:8000/api/health",
            "http://localhost:3000/checkout",
            "https://localhost:8443/",
            "http://[::1]:8000/status",
            "https://app.example.com/dashboard",
        ],
    )
    def test_validate_http_url_allows_localhost_and_public_urls(self, allowed_url: str) -> None:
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
        save_evidence(
            TestEvidence(test_name="sandbox_only_test", status=TestStatus.PASSED),
            sandbox / ".rw-out" / "evidence.json",
        )

        monkeypatch.chdir(other_cwd)
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(sandbox))

        captured: dict[str, Any] = {}

        def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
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
            ]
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


# ---------------------------------------------------------------------------
# 5. End-to-End Reporter Secret Redaction & SARIF Dynamic Version
# ---------------------------------------------------------------------------


def _build_secret_laden_evidence() -> TestEvidence:
    secret_url = (
        f"https://{_URL_USER}:{_URL_PASS}@api.example.test/v1/checkout"
        f"?api_key={_QUERY_API_KEY}&token={_QUERY_TOKEN}&secret={_QUERY_SECRET}"
        f"&password={_QUERY_PASS}&sig={_QUERY_SIG}&page=2"
    )
    a11y_rep = A11yReport(
        url=secret_url,
        passed=False,
        violations=[
            A11yViolation(
                rule_id="img-alt",
                wcag="2.1-A",
                impact=A11yImpact.SERIOUS,
                selector=f"img[data-token='{_JWT_SECRET}']",
                html_snippet=f"<img data-key='{_OPENAI_KEY}' />",
                message=f"Missing alt near Bearer {_BEARER_TOKEN}",
            )
        ],
    )
    sec_rep = SecurityReport(
        url=secret_url,
        passed=False,
        findings=[
            SecurityFinding(
                rule_id="secret-leak",
                category="secrets",
                severity=SecuritySeverity.CRITICAL,
                location=secret_url,
                message=f"Leaked {_GH_TOKEN} and {_AWS_KEY}",
                redacted_evidence=f"token={_BODY_ACCESS_TOKEN}",
            )
        ],
    )
    contract_viol = ContractViolation(
        kind="openapi_response_schema",
        endpoint=secret_url,
        method="POST",
        path="$.auth",
        expected={"access_token": "string"},
        actual={"password": _BODY_PASSWORD, "access_token": _BODY_ACCESS_TOKEN},
        message=f"Contract failed with Basic {_BASIC_TOKEN} and {_JWT_SECRET}",
        severity="error",
    )
    auth_rep = AuthMatrixReport(
        total_checks=1,
        passed_checks=0,
        failed_checks=1,
        passed=False,
        violations=[
            AuthMatrixFinding(
                case_name="bola",
                method="GET",
                path=secret_url,
                role="attacker",
                expected_statuses=[403],
                actual_status=200,
                passed=False,
                message=f"Allowed with Bearer {_BEARER_TOKEN}",
                redacted_request_headers={"Authorization": f"Bearer {_BEARER_TOKEN}"},
            )
        ],
    )
    fuzz_rep = FuzzReport(
        seed=42,
        total_cases=1,
        endpoints_tested=[secret_url],
        server_errors=1,
        passed=False,
        findings=[
            FuzzFinding(
                case_id="f1",
                method="POST",
                path=secret_url,
                status=500,
                message=f"Crash leaking {_OPENAI_KEY}",
                redacted_payload={"password": _BODY_PASSWORD, "nested": {"secret": _BODY_CLIENT_SECRET}},
                response_excerpt=f"Traceback: {_BODY_PRIVATE_KEY}",
            )
        ],
    )
    idem_rep = IdempotencyReport(
        method="POST",
        path=secret_url,
        concurrency=2,
        passed=False,
        message=f"Duplicate with {_JWT_SECRET}",
    )

    return TestEvidence(
        test_name=f"test_secret_redaction_all_reporters[token={_JWT_SECRET}]",
        status=TestStatus.FAILED,
        duration_ms=250.0,
        goals=[f"Submit form using {_OPENAI_KEY}"],
        steps=[
            StepRecord(
                step_index=1,
                goal=f"Navigate with {_GH_TOKEN}",
                url_before=secret_url,
                url_after=secret_url,
                action=AgentAction(
                    action=ActionType.NAVIGATE,
                    url=secret_url,
                    text=f"Bearer {_BEARER_TOKEN}",
                    reason=f"Auth via Basic {_BASIC_TOKEN}",
                ),
                outcome=ActionOutcome(
                    success=False,
                    url_after=secret_url,
                    error=f"Failed with {_JWT_SECRET}",
                ),
            )
        ],
        extractions=[
            ExtractionRecord(
                prompt=f"Read user with {_OPENAI_KEY}",
                schema_name="UserInfo",
                url=secret_url,
                raw_output={"password": _BODY_PASSWORD, "order_id": "ORD-99"},
                validated_output={"access_token": _BODY_ACCESS_TOKEN, "order_id": "ORD-99"},
                succeeded=True,
            )
        ],
        network=[
            NetworkRecord(
                method="POST",
                url=secret_url,
                status=500,
                failed=True,
                failure_text=f"Upstream rejected Bearer {_BEARER_TOKEN} for {secret_url}",
                request_headers={
                    "Authorization": f"Bearer {_BEARER_TOKEN}",
                    "X-API-Key": _HEADER_API_KEY,
                    "Cookie": _HEADER_COOKIE,
                    "X-Trace": f"jwt={_JWT_SECRET}",
                    "Content-Type": "application/json",
                },
                response_headers={
                    "Set-Cookie": _HEADER_COOKIE,
                    "X-Debug": f"Basic {_BASIC_TOKEN}",
                },
                request_body={
                    "username": "alice",
                    "password": _BODY_PASSWORD,
                    "nested": {
                        "client_secret": _BODY_CLIENT_SECRET,
                        "private_key": _BODY_PRIVATE_KEY,
                    },
                },
                response_body=json.dumps(
                    {
                        "order_id": "ORD-99",
                        "access_token": _BODY_ACCESS_TOKEN,
                        "refresh_token": _BODY_REFRESH_TOKEN,
                        "note": f"aws={_AWS_KEY}",
                    }
                ),
            ),
            NetworkRecord(
                method="POST",
                url="https://api.example.test/oauth/token",
                status=200,
                request_body=f"grant_type=password&username=alice&password={_BODY_PASSWORD}&client_secret={_BODY_CLIENT_SECRET}",
                response_body="ok",
            ),
        ],
        console_errors=[
            f"Auth failed: Bearer {_BEARER_TOKEN} jwt={_JWT_SECRET}",
            f"Key error: {_OPENAI_KEY} {_GH_TOKEN} {_AWS_KEY}",
        ],
        page_errors=[
            f"Uncaught Error: failed at {secret_url} with Basic {_BASIC_TOKEN}",
        ],
        ws_messages=[
            WebSocketMessageRecord(
                url=f"wss://{_URL_USER}:{_URL_PASS}@ws.example.test/stream?token={_QUERY_TOKEN}",
                direction="received",
                event_type="sse",
                payload={
                    "event": "auth",
                    "access_token": _BODY_ACCESS_TOKEN,
                    "password": _BODY_PASSWORD,
                    "jwt": _JWT_SECRET,
                },
                raw_text=json.dumps({"refresh_token": _BODY_REFRESH_TOKEN, "key": _OPENAI_KEY}),
            )
        ],
        web_vitals=[WebVitalsReport(url=secret_url, lcp_ms=1200.0)],
        contract_violations=[contract_viol],
        a11y_reports=[a11y_rep],
        security_reports=[sec_rep],
        auth_matrix_reports=[auth_rep],
        fuzz_reports=[fuzz_rep],
        idempotency_reports=[idem_rep],
        cdc_contracts=[
            CDCContract(
                consumer=f"web-{_OPENAI_KEY}",
                provider=f"api-{_GH_TOKEN}",
                interactions=[
                    CDCInteraction(
                        description=f"Checkout with Bearer {_BEARER_TOKEN}",
                        method="POST",
                        path=secret_url,
                        query={"api_key": _QUERY_API_KEY, "page": "2"},
                        request_headers={
                            "Authorization": f"Bearer {_BEARER_TOKEN}",
                            "X-API-Key": _HEADER_API_KEY,
                        },
                        request_body={
                            "username": "alice",
                            "password": _BODY_PASSWORD,
                            "client_secret": _BODY_CLIENT_SECRET,
                        },
                        response_status=200,
                        response_headers={"Set-Cookie": _HEADER_COOKIE},
                        response_body={
                            "order_id": "ORD-99",
                            "access_token": _BODY_ACCESS_TOKEN,
                        },
                    )
                ],
            )
        ],
        metadata={
            "mask_sensitive": True,
            "api_key": _OPENAI_KEY,
            "password": _BODY_PASSWORD,
            "skip_reason": f"Bearer {_BEARER_TOKEN}",
            "target_url": secret_url,
        },
        oracle_violations=[
            OracleGuardEvent(
                entrypoint="AIDriver.read",
                matched_rule="verdict_prompt",
                prompt_excerpt=f"Verify login for {secret_url} with {_JWT_SECRET}",
                mode="warn",
            )
        ],
        token_usage=TokenUsage(
            prompt_tokens=100,
            completion_tokens=50,
            total_tokens=150,
            cost_usd=0.001,
            model="claude-sonnet-4-6",
            provider="anthropic",
        ),
        verification=VerificationReport(
            passed=False,
            invariant_violations=[
                InvariantViolation(
                    rule="no_5xx",
                    message=f"HTTP 500 at {secret_url} (Bearer {_BEARER_TOKEN})",
                    details={"password": _BODY_PASSWORD, "url": secret_url},
                ),
                InvariantViolation(
                    rule="no_app_crashes",
                    message=f"FATAL EXCEPTION leaking {_JWT_SECRET} and {_OPENAI_KEY}",
                ),
            ],
            assertion_results=[
                AssertionResult(
                    name=f"check {secret_url}",
                    passed=False,
                    message=f"Expected ok, got {_AWS_KEY}",
                    expected={"status": "ok"},
                    actual={"password": _BODY_PASSWORD},
                )
            ],
            contract_violations=[contract_viol],
            a11y_reports=[a11y_rep],
            security_reports=[sec_rep],
            auth_matrix_reports=[auth_rep],
            fuzz_reports=[fuzz_rep],
            idempotency_reports=[idem_rep],
        ),
        error_message=f"Test failed at {secret_url} with Bearer {_BEARER_TOKEN} and {_JWT_SECRET}",
    )


class TestReporterSecretRedactionAndVersion:
    def test_summary_save_evidence_redacts_all_secrets_without_mutating_caller(
        self, tmp_path: Path
    ) -> None:
        ev = _build_secret_laden_evidence()
        original_url = ev.network[0].url
        original_body = dict(ev.network[0].request_body)
        original_console = list(ev.console_errors)
        original_metadata = dict(ev.metadata)
        original_cdc_password = ev.cdc_contracts[0].interactions[0].request_body["password"]

        sanitized = _sanitize_evidence_for_disk(ev)
        assert sanitized is not ev

        # Caller's live TestEvidence MUST NOT be mutated
        assert ev.network[0].url == original_url
        assert ev.network[0].request_body == original_body
        assert ev.console_errors == original_console
        assert ev.metadata == original_metadata
        assert ev.cdc_contracts[0].interactions[0].request_body["password"] == original_cdc_password

        # Persist to disk and assert zero raw secrets anywhere in evidence.json
        out_path = tmp_path / "evidence.json"
        save_evidence(ev, out_path)
        disk_text = out_path.read_text(encoding="utf-8")
        for secret in _ALL_RAW_SECRETS:
            assert secret not in disk_text, f"Raw secret leaked to evidence.json: {secret!r}"

        # Benign values & LLM token counts are preserved intact
        parsed = json.loads(disk_text)[0]
        assert "page=2" in parsed["network"][0]["url"]
        assert parsed["network"][0]["request_body"]["username"] == "alice"
        assert parsed["network"][0]["request_body"]["password"] == "[REDACTED]"
        assert parsed["network"][0]["request_body"]["nested"]["client_secret"] == "[REDACTED]"
        assert parsed["token_usage"]["total_tokens"] == 150
        assert parsed["token_usage"]["prompt_tokens"] == 100
        assert parsed["extractions"][0]["validated_output"]["order_id"] == "ORD-99"
        assert parsed["metadata"]["mask_sensitive"] is True
        assert parsed["metadata"]["api_key"] == "[REDACTED]"
        assert parsed["metadata"]["password"] == "[REDACTED]"
        assert parsed["cdc_contracts"][0]["interactions"][0]["request_body"]["password"] == "[REDACTED]"
        assert parsed["cdc_contracts"][0]["interactions"][0]["response_body"]["order_id"] == "ORD-99"

        # Re-sanitizing already-redacted evidence (e.g. reload -> re-save / HTML render) is idempotent
        reloaded = load_evidence(out_path)
        resanitized = _sanitize_evidence_for_disk(reloaded[0])
        assert resanitized.network[0].url == reloaded[0].network[0].url
        assert "[REDACTED]" in render_html_report(reloaded)

        # Terminal summary also redacts failure lines and test_name
        term = format_terminal_summary(ev)
        for secret in _ALL_RAW_SECRETS:
            assert secret not in term, f"Raw secret leaked to terminal summary: {secret!r}"

    def test_html_report_redacts_all_secrets(self) -> None:
        ev = _build_secret_laden_evidence()
        html_doc = render_html_report(ev)

        for secret in _ALL_RAW_SECRETS:
            assert secret not in html_doc, f"Raw secret leaked to HTML report: {secret!r}"

        # Benign metadata and structure still rendered
        assert "[REDACTED]" in html_doc
        assert "ORD-99" in html_doc
        assert "page=2" in html_doc

    def test_sarif_report_redacts_all_secrets_and_uses_package_version(
        self, tmp_path: Path
    ) -> None:
        ev = _build_secret_laden_evidence()
        sarif = render_sarif_report(ev)

        driver = sarif["runs"][0]["tool"]["driver"]
        assert driver["semanticVersion"] == "1.7.0"
        assert driver["semanticVersion"] == reinwright.__version__

        # Explicit override still works
        custom = render_sarif_report(ev, tool_version="9.9.9")
        assert custom["runs"][0]["tool"]["driver"]["semanticVersion"] == "9.9.9"

        # Disk output via generate_sarif_report & SARIFSink
        out1 = generate_sarif_report(ev, tmp_path / "r1.sarif")
        out2 = SARIFSink().write(ev, tmp_path / "r2.sarif")
        for path in (out1, out2):
            text = path.read_text(encoding="utf-8")
            parsed = json.loads(text)
            assert parsed["runs"][0]["tool"]["driver"]["semanticVersion"] == "1.7.0"
            for secret in _ALL_RAW_SECRETS:
                assert secret not in text, f"Raw secret leaked to SARIF {path.name}: {secret!r}"

    def test_junit_xml_redacts_all_secrets(self, tmp_path: Path) -> None:
        ev = _build_secret_laden_evidence()
        ev_error = TestEvidence(
            test_name=f"test_err_{_OPENAI_KEY}",
            status=TestStatus.ERROR,
            error_message=f"Crash with Bearer {_BEARER_TOKEN} and {_JWT_SECRET}",
        )
        ev_skip = TestEvidence(
            test_name="test_skip_secret",
            status=TestStatus.SKIPPED,
            metadata={"skip_reason": f"Missing {_GH_TOKEN} for https://{_URL_USER}:{_URL_PASS}@host/"},
        )

        xml_text = render_junit_xml([ev, ev_error, ev_skip])
        ET.fromstring(xml_text)  # valid XML

        out_path = JUnitXMLSink().write([ev, ev_error, ev_skip], tmp_path / "junit.xml")
        disk_xml = out_path.read_text(encoding="utf-8")
        for secret in _ALL_RAW_SECRETS:
            assert secret not in disk_xml, f"Raw secret leaked to JUnit XML: {secret!r}"
        assert "[REDACTED]" in disk_xml

    def test_package_version_is_1_7_0(self) -> None:
        assert reinwright.__version__ == "1.7.0"
        assert os.environ.get("REINWRIGHT_MCP_ROOT") is None or isinstance(
            os.environ["REINWRIGHT_MCP_ROOT"], str
        )
