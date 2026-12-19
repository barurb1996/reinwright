"""Stage 1 (P0 Hardening) regression tests for unified redaction, reporter redaction,
MCP server hardening, Expat-based xml_safe parsing, and CI workflow command injection fix.
"""

from __future__ import annotations

import io
import json
import socket
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from reinwright.harness import mcp_server
from reinwright.harness.mcp_server import (
    JSONRPC_INVALID_REQUEST,
    JSONRPC_SERVER_NOT_INITIALIZED,
    MAX_CONTENT_LENGTH_BYTES,
    ReinwrightMCPServer,
    _install_ssrf_route_guard,
    _read_next_message,
    _validate_http_url,
    build_mcp_parser,
    probe_url_zero_trust,
    run_stdio_server,
)
from reinwright.redaction import (
    is_sensitive_field,
    is_sensitive_key,
    is_sensitive_query_param,
    mask_inline_secrets,
    redact_body,
    redact_inline_secrets,
    redact_url,
)
from reinwright.reporter.html_report import render_html_report
from reinwright.reporter.sections.contracts import _render_visual_diff_section
from reinwright.reporter.sections.mobile import _render_mobile_a11y_block
from reinwright.reporter.sections.timeline import _is_sensitive_input, _render_step_card
from reinwright.reporter.summary import _sanitize_evidence_for_disk, save_evidence
from reinwright.reporter.trends import (
    RunSnapshot,
    TestTrendSummary,
    TrendReport,
    compute_trends,
    evaluate_trend_gates,
    format_trends_json,
    format_trends_markdown,
    render_trends_html,
)
from reinwright.types import (
    A11yImpact,
    ActionOutcome,
    ActionType,
    AgentAction,
    AuthMatrixFinding,
    AuthMatrixReport,
    ContractViolation,
    FuzzFinding,
    FuzzReport,
    IdempotencyReport,
    LoadTestResult,
    MobileA11yReport,
    MobileA11yViolation,
    MobilePlatform,
    NetworkExpectation,
    NetworkRecord,
    OracleGuardEvent,
    PageSnapshot,
    StepRecord,
    TestEvidence,
    TestStatus,
    VisualDiffResult,
)
from reinwright.xml_safe import safe_parse_xml
from tests.conftest import make_png_bytes

# ---------------------------------------------------------------------------
# 1. Unified Redaction (`src/reinwright/redaction.py`)
# ---------------------------------------------------------------------------


class TestUnifiedRedaction:
    @pytest.mark.parametrize(
        "sensitive_key",
        [
            "pwd",
            "db_pwd",
            "userPwd",
            "admin-pwd",
            "pin",
            "user_pin",
            "userPin",
            "atm-pin",
            "PIN",
            "passcode",
            "user_passcode",
            "devicePasscode",
            "cvc",
            "card_cvc",
            "cardCvc",
            "cvv",
            "card_cvv",
            "apikey",
            "apiKey",
            "api_key",
            "myApiKey",
            "x-api-key",
            "credit_card",
            "card_number",
        ],
    )
    def test_new_sensitive_keys_and_query_params_redacted(self, sensitive_key: str) -> None:
        assert is_sensitive_key(sensitive_key) is True
        assert is_sensitive_query_param(sensitive_key) is True

        redacted_dict = redact_body({sensitive_key: "super-secret-42", "ok": "keep"})
        assert redacted_dict[sensitive_key] == "[REDACTED]"
        assert redacted_dict["ok"] == "keep"

        redacted_u = redact_url(f"https://example.test/api?{sensitive_key}=val12345&page=1")
        assert "val12345" not in redacted_u
        assert f"{sensitive_key}=[REDACTED]" in redacted_u
        assert "page=1" in redacted_u

    @pytest.mark.parametrize(
        "benign_word",
        [
            "discard",
            "cardboard",
            "spin",
            "opinion",
            "mapping",
            "shipping",
            "spinner",
            "card_title",
            "card_id",
            "tokenizer",
        ],
    )
    def test_word_boundaries_prevent_false_positives(self, benign_word: str) -> None:
        assert is_sensitive_key(benign_word) is False
        assert is_sensitive_query_param(benign_word) is False
        assert is_sensitive_field(f"Click {benign_word} button") is False
        assert is_sensitive_field(f"Enter {benign_word.upper()} value") is False

        payload = {benign_word: "plain-benign-value"}
        assert redact_body(payload) == payload
        url = f"https://example.test/search?{benign_word}=plain-benign-value"
        assert redact_url(url) == url

    @pytest.mark.parametrize(
        "field_desc",
        [
            "Enter 4-digit PIN",
            "Type into input[name='user_pin']",
            "Type into #userPin",
            "Enter card_cvc",
            "Enter cardCvc",
            "Fill db_pwd field",
            "Fill dbPwd field",
            "Enter device passcode",
            "Paste apikey here",
            "Paste apiKey here",
            "Enter credit card number",
        ],
    )
    def test_is_sensitive_field_matches_token_boundaries(self, field_desc: str) -> None:
        assert is_sensitive_field(field_desc) is True

    @pytest.mark.parametrize(
        "metadata_key",
        [
            "next_page_token",
            "nextPageToken",
            "NEXT_PAGE_TOKEN",
            "next-page-token",
            "pagination_token",
            "paginationToken",
            "token_type",
            "tokenType",
            "password_policy",
            "passwordPolicy",
            "has_password",
            "hasPassword",
            "total_tokens",
            "prompt_tokens",
        ],
    )
    def test_non_sensitive_metadata_keys_excluded(self, metadata_key: str) -> None:
        assert is_sensitive_key(metadata_key) is False
        assert is_sensitive_query_param(metadata_key) is False

        body = {metadata_key: "cursor_abc_123", "access_token": "real-secret-tok"}
        redacted = redact_body(body)
        assert redacted[metadata_key] == "cursor_abc_123"
        assert redacted["access_token"] == "[REDACTED]"

        url = f"https://api.example.test/items?{metadata_key}=cursor_abc_123&token=real-secret-tok"
        red_url = redact_url(url)
        assert f"{metadata_key}=cursor_abc_123" in red_url
        assert "real-secret-tok" not in red_url

        inline = f'{{"{metadata_key}": "cursor_abc_123", "access_token": "real-secret-tok"}}'
        red_inline = redact_inline_secrets(inline)
        assert "cursor_abc_123" in red_inline
        assert "real-secret-tok" not in red_inline

    @pytest.mark.parametrize(
        "scheme",
        [
            "postgres",
            "postgresql",
            "mysql",
            "mongodb",
            "mongodb+srv",
            "redis",
            "rediss",
            "amqp",
            "amqps",
        ],
    )
    def test_database_connection_uri_redaction_user_pass_and_pass_only(self, scheme: str) -> None:
        uri_user_pass = f"{scheme}://dbadmin:Sup3rS3cretPw!@db.internal.example:5432/prod_db?sslmode=require"
        red_url = redact_url(uri_user_pass)
        assert "dbadmin" not in red_url
        assert "Sup3rS3cretPw!" not in red_url
        assert red_url == f"{scheme}://[REDACTED]:[REDACTED]@db.internal.example:5432/prod_db?sslmode=require"

        red_inline = redact_inline_secrets(f"Connecting to {uri_user_pass} failed")
        assert "dbadmin" not in red_inline
        assert "Sup3rS3cretPw!" not in red_inline
        assert f"{scheme}://[REDACTED]:[REDACTED]@db.internal.example:5432/prod_db" in red_inline

        masked = mask_inline_secrets(f"DSN={uri_user_pass}")
        assert "Sup3rS3cretPw!" not in masked
        assert f"{scheme}://[REDACTED]:[REDACTED]@db.internal.example:5432/prod_db" in masked

        # Password-only URI (:pass@host) — common for Redis
        uri_pass_only = f"{scheme}://:OnlyPassSecret99!@cache.internal.example:6379/0"
        red_pass_only_url = redact_url(uri_pass_only)
        assert "OnlyPassSecret99!" not in red_pass_only_url
        assert red_pass_only_url == f"{scheme}://:[REDACTED]@cache.internal.example:6379/0"

        red_pass_only_inline = redact_inline_secrets(f"Cache URL: {uri_pass_only}")
        assert "OnlyPassSecret99!" not in red_pass_only_inline
        assert f"{scheme}://:[REDACTED]@cache.internal.example:6379/0" in red_pass_only_inline

        # Credential-free DB URI stays intact
        clean_uri = f"{scheme}://db.internal.example:5432/prod_db"
        assert redact_url(clean_uri) == clean_uri
        assert redact_inline_secrets(clean_uri) == clean_uri

    def test_large_pem_and_multiblock_pem_fully_redacted_beyond_8kb(self) -> None:
        # 12 KB PEM body (well above the old 8192-byte cap)
        chunk_line = "MIIJKAIBAAKCAgEA" * 4  # 64 chars per line
        large_body = "\n".join(chunk_line for _ in range(200))  # ~13 KB
        sentinel_tail = "TAIL_SECRET_LINE_PAST_8KB_9876543210"
        large_pem = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            f"{large_body}\n"
            f"{sentinel_tail}\n"
            "-----END RSA PRIVATE KEY-----"
        )
        assert len(large_pem) > 12_000

        redacted = redact_inline_secrets(f"prefix\n{large_pem}\nsuffix")
        assert sentinel_tail not in redacted
        assert "MIIJKAIBAAKCAgEA" not in redacted
        assert redacted == "prefix\n[REDACTED]\nsuffix"

        # Multi-block PEM: both blocks redacted, middle non-secret text preserved
        pem2 = (
            "-----BEGIN EC PRIVATE KEY-----\n"
            "SECOND_BLOCK_SECRET_DATA_ABCDEF123456\n"
            "-----END EC PRIVATE KEY-----"
        )
        multi = f"{large_pem}\nkeep-separator-text\n{pem2}"
        red_multi = redact_inline_secrets(multi)
        assert sentinel_tail not in red_multi
        assert "SECOND_BLOCK_SECRET_DATA_ABCDEF123456" not in red_multi
        assert red_multi == "[REDACTED]\nkeep-separator-text\n[REDACTED]"

    def test_redact_body_preserves_bytes_and_bytearray_without_str_conversion(self) -> None:
        # Valid UTF-8 JSON bytes -> remains bytes and redacts secrets
        json_bytes = b'{"user": "ada", "password": "secret-bytes-pw", "next_page_token": "cur1"}'
        red_json_bytes = redact_body(json_bytes)
        assert isinstance(red_json_bytes, bytes)
        assert b"secret-bytes-pw" not in red_json_bytes
        assert json.loads(red_json_bytes.decode("utf-8")) == {
            "user": "ada",
            "password": "[REDACTED]",
            "next_page_token": "cur1",
        }

        # Valid UTF-8 bytearray -> remains bytearray and redacts secrets
        form_ba = bytearray(b"username=ada&pin=9876&opinion=great")
        red_ba = redact_body(form_ba)
        assert isinstance(red_ba, bytearray)
        assert b"9876" not in red_ba
        assert b"opinion=great" in red_ba

        # Non-UTF-8 binary payload (e.g. PNG bytes) -> preserved verbatim as bytes (no U+FFFD corruption)
        binary_blob = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe\xfd\x80"
        red_bin = redact_body(binary_blob)
        assert isinstance(red_bin, bytes)
        assert red_bin == binary_blob


# ---------------------------------------------------------------------------
# 2. Reporter Secret Redaction & Trends Markdown Escaping
# ---------------------------------------------------------------------------


class TestReporterRedaction:
    def test_summary_sanitizes_all_extended_evidence_fields_and_word_boundaries(
        self, tmp_path: Path
    ) -> None:
        sk_secret = "sk-proj-SummaryLeakSecret1234567890abcd"
        db_uri = "postgres://admin:DbPass99!@db.internal:5432/app"
        aws_key = "AKIAIOSFODNN7EXAMPLE"

        ev = TestEvidence(
            test_name=f"test_summary_hardening[{sk_secret}]",
            status=TestStatus.FAILED,
            steps=[
                StepRecord(
                    step_index=1,
                    goal="Enter user_pin for 2FA",
                    url_before="https://app.example.test/2fa",
                    action=AgentAction(
                        action=ActionType.TYPE,
                        text="482910",
                        file_paths=[f"/tmp/upload_{sk_secret}.txt"],
                        dialog_prompt_text="482910",
                    ),
                    outcome=ActionOutcome(success=True, target_description="PIN input"),
                ),
                StepRecord(
                    step_index=2,
                    goal="Click discard cardboard box opinion mapping spin",
                    url_before="https://app.example.test/shop",
                    action=AgentAction(action=ActionType.TYPE, text="keep-benign-text"),
                    outcome=ActionOutcome(success=True, target_description="cardboard search"),
                ),
            ],
            network=[
                NetworkRecord(
                    method="POST",
                    url="https://api.example.test/graphql",
                    status=200,
                    graphql_operation=f"LoginOp_{aws_key}",
                    trace_id=f"trace-{sk_secret}",
                )
            ],
            network_expectations=[
                NetworkExpectation(
                    description=f"Check {db_uri}",
                    url_pattern=f"https://api.example.test/v1?api_key={sk_secret}",
                )
            ],
            mobile_a11y_reports=[
                MobileA11yReport(
                    platform=MobilePlatform.ANDROID,
                    screen=f"LoginScreen {db_uri}",
                    passed=False,
                    violations=[
                        MobileA11yViolation(
                            rule_id="touch-target",
                            impact=A11yImpact.SERIOUS,
                            element_id=f"com.app:id/btn_{sk_secret}",
                            element_class=f"Widget_{aws_key}",
                            message=f"Too small near {db_uri}",
                            suggestion=f"Resize {sk_secret}",
                        )
                    ],
                )
            ],
            visual_diffs=[
                VisualDiffResult(
                    name=f"diff_{sk_secret}",
                    passed=False,
                    baseline_path=f"baselines/home_{aws_key}.png",
                    message=f"Mismatch on {db_uri}",
                )
            ],
            load_results=[
                LoadTestResult(
                    name=f"load_{sk_secret}",
                    sla_passed=False,
                    error_buckets={f"ConnectError {db_uri}": 3},
                    sla_violations=[f"Timeout on {aws_key}"],
                )
            ],
            auth_matrix_reports=[
                AuthMatrixReport(
                    passed=False,
                    violations=[
                        AuthMatrixFinding(
                            case_name=f"case_{sk_secret}",
                            method="GET",
                            path="/api/orders",
                            role="guest",
                            passed=False,
                            message="BOLA",
                        )
                    ],
                )
            ],
            fuzz_reports=[
                FuzzReport(
                    passed=False,
                    findings=[
                        FuzzFinding(
                            method="POST",
                            path="/api/orders",
                            mutation=f"inject_{sk_secret}",
                            field_path=f"$.{aws_key}",
                            message="500",
                        )
                    ],
                )
            ],
            idempotency_reports=[
                IdempotencyReport(
                    method="POST",
                    path="/api/pay",
                    idempotency_key=f"idem-{sk_secret}",
                    unique_ids=[f"ord-{aws_key}"],
                    passed=False,
                    message="dup",
                )
            ],
            oracle_violations=[
                OracleGuardEvent(
                    entrypoint="ai.achieve",
                    matched_rule="prompt_verdict",
                    prompt_excerpt=f"Verify {sk_secret}",
                    suggestion=f"Remove {db_uri}",
                )
            ],
        )

        sanitized = _sanitize_evidence_for_disk(ev)
        # Step 1 (user_pin) masked; Step 2 (discard/cardboard/opinion/mapping/spin) NOT falsely masked
        assert sanitized.steps[0].action.text == "[REDACTED]"
        assert sanitized.steps[0].action.dialog_prompt_text == "[REDACTED]"
        assert sanitized.steps[1].action.text == "keep-benign-text"

        out_path = save_evidence(ev, tmp_path / "evidence.json")
        raw_disk = out_path.read_text(encoding="utf-8")
        for secret in (sk_secret, "DbPass99!", aws_key, "482910"):
            assert secret not in raw_disk
        assert "keep-benign-text" in raw_disk

    def test_timeline_redacts_file_paths_and_zoom_caption(self) -> None:
        sk_secret = "sk-proj-TimelineSecretKey1234567890abcd"
        aws_key = "AKIAIOSFODNN7EXAMPLE"
        png_b64 = PageSnapshot.encode_png(make_png_bytes(width=80, height=50, color=(10, 20, 30)))

        step = StepRecord(
            step_index=1,
            goal=f"Upload file for {aws_key}",
            url_before="https://app.example.test/upload",
            action=AgentAction(
                action=ActionType.UPLOAD_FILE,
                file_paths=[f"/uploads/invoice_{sk_secret}.pdf"],
                reason="Attach invoice",
            ),
            outcome=ActionOutcome(
                success=True,
                target_description=f"Dropzone token={sk_secret}",
                screenshot_b64=png_b64,
            ),
            annotated_screenshot_b64=png_b64,
        )

        html = _render_step_card(step, {"mask_sensitive": True}, test_idx=1)
        assert sk_secret not in html
        assert aws_key not in html
        assert "data-zoom-caption=" in html
        assert "[REDACTED]" in html

        # Word boundary check in timeline _is_sensitive_input
        benign_step = StepRecord(
            step_index=2,
            goal="Search cardboard box and discard spin opinion mapping",
            url_before="https://app.example.test/",
            action=AgentAction(action=ActionType.TYPE, text="visible-search"),
            outcome=ActionOutcome(success=True, target_description="search input"),
        )
        assert _is_sensitive_input(benign_step, {}) is False
        benign_html = _render_step_card(benign_step, {}, test_idx=1)
        assert "visible-search" in benign_html

        pin_step = StepRecord(
            step_index=3,
            goal="Enter cardCvc",
            url_before="https://app.example.test/pay",
            action=AgentAction(action=ActionType.TYPE, text="999"),
            outcome=ActionOutcome(success=True, target_description="cvc"),
        )
        assert _is_sensitive_input(pin_step, {}) is True

    def test_mobile_a11y_block_redacts_secrets(self) -> None:
        sk_secret = "sk-proj-MobileA11ySecret1234567890abcde"
        db_uri = "postgresql://svc:MobPass42!@db.internal:5432/mobile"
        rep = MobileA11yReport(
            platform=MobilePlatform.IOS,
            screen=f"CheckoutVC ({db_uri})",
            passed=False,
            violations=[
                MobileA11yViolation(
                    rule_id="missing-label",
                    impact=A11yImpact.CRITICAL,
                    element_id=f"btn_token_{sk_secret}",
                    message=f"Missing accessibilityLabel for Bearer {sk_secret}",
                    suggestion=f"Fix screen {db_uri}",
                )
            ],
        )

        html = _render_mobile_a11y_block([rep], has_preceding=False)
        assert sk_secret not in html
        assert "MobPass42!" not in html
        assert "[REDACTED]" in html

    def test_contracts_baseline_path_relative_or_basename_and_redacted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        workspace = tmp_path / "repo"
        workspace.mkdir()
        monkeypatch.chdir(workspace)

        sk_secret = "sk-proj-BaselinePathSecret1234567890ab"
        in_cwd_abs = workspace / "baselines" / "checkout.png"
        outside_abs = Path("/Users/private-dev-alice/secret-client/baselines/home.png")
        secret_rel = f"baselines/token_{sk_secret}.png"
        win_abs = r"C:\Users\alice\private\baselines\win_snap.png"

        ev = TestEvidence(
            test_name="test_visual_paths",
            visual_diffs=[
                VisualDiffResult(name="in_cwd", passed=True, baseline_path=str(in_cwd_abs)),
                VisualDiffResult(name="outside_cwd", passed=False, baseline_path=str(outside_abs)),
                VisualDiffResult(name=f"secret_{sk_secret}", passed=False, baseline_path=secret_rel),
                VisualDiffResult(name="win_path", passed=True, baseline_path=win_abs),
            ],
            contract_violations=[
                ContractViolation(
                    kind=f"schema_{sk_secret}",
                    endpoint=f"https://api.example.test/v1?api_key={sk_secret}",
                    method="POST",
                    path="$.password",
                    expected={"pin": "1234"},
                    actual={"pin": "847291", "db": "redis://:RedisPw99@host:6379/0"},
                    message=f"Bad field {sk_secret}",
                )
            ],
        )

        diff_html = _render_visual_diff_section(ev)
        # Under cwd -> rendered relative
        assert "Baseline: baselines/checkout.png" in diff_html
        assert str(workspace) not in diff_html
        # Outside cwd -> local absolute directories NOT leaked
        assert "private-dev-alice" not in diff_html
        assert "secret-client" not in diff_html
        assert "Baseline: home.png" in diff_html
        # Windows absolute path -> local path NOT leaked
        assert r"C:\Users\alice" not in diff_html
        assert "Baseline: win_snap.png" in diff_html
        # Secrets in baseline_path & diff.name redacted
        assert sk_secret not in diff_html

        full_html = render_html_report(ev)
        assert sk_secret not in full_html
        assert "RedisPw99" not in full_html
        assert "847291" not in full_html

    def test_trends_redacts_secrets_and_escapes_markdown_backticks_and_newlines(
        self, tmp_path: Path
    ) -> None:
        sk_secret = "sk-proj-TrendsSecretKey1234567890abcdef"
        db_uri = "mongodb+srv://admin:MongoPw77!@cluster.internal/db"
        injected_name = f"test_flaky`evil`\n| injected | cell |\r{sk_secret}"
        injected_title = f"Trends `{db_uri}`\n## Injected Heading\rLine"
        t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)

        paths = []
        for idx, st in enumerate((TestStatus.PASSED, TestStatus.FAILED, TestStatus.PASSED)):
            p = save_evidence(
                [TestEvidence(test_name=injected_name, status=st, started_at=t0 + timedelta(hours=idx))],
                tmp_path / f"run_{idx}.json",
            )
            paths.append(p)

        report = compute_trends(paths, title=injected_title)
        # compute_trends redacts secrets in model fields
        assert sk_secret not in report.model_dump_json()
        assert "MongoPw77!" not in report.model_dump_json()

        md = format_trends_markdown(report)
        assert sk_secret not in md
        assert "MongoPw77!" not in md
        # Newlines in title and test names MUST NOT inject extra headings or break table rows
        assert "\n## Injected Heading" not in md
        assert "\r" not in md
        # Backticks MUST be escaped
        assert r"\`evil\`" in md
        assert r"\`mongodb+srv://" in md

        # Direct TrendReport construction (bypassing compute_trends) still redacts everywhere
        raw_report = TrendReport(
            title=f"Raw {sk_secret}\nBreak",
            run_count=1,
            runs=[
                RunSnapshot(
                    label=f"run_{sk_secret}",
                    source_path=f"/tmp/{db_uri}.json",
                    total_tests=1,
                    passed=0,
                    failed=1,
                    skipped=0,
                    pass_rate=0.0,
                    total_duration_ms=10.0,
                    total_cost_usd=0.0,
                )
            ],
            tests=[
                TestTrendSummary(
                    test_name=f"test_`{sk_secret}`\nbreak",
                    runs=3,
                    passed=1,
                    failed=2,
                    skipped=0,
                    pass_rate=1 / 3,
                    flakiness_score=1.0,
                    is_flaky=True,
                    transitions=2,
                    statuses=["passed", "failed", "passed"],
                    first_duration_ms=10.0,
                    latest_duration_ms=10.0,
                    duration_delta_ms=0.0,
                    first_cost_usd=0.0,
                    latest_cost_usd=0.0,
                    cost_delta_usd=0.0,
                )
            ],
            flaky_tests=[f"test_`{sk_secret}`\nbreak"],
        )
        assert sk_secret not in format_trends_markdown(raw_report)
        assert sk_secret not in format_trends_json(raw_report)
        assert "MongoPw77!" not in format_trends_json(raw_report)
        assert sk_secret not in render_trends_html(raw_report)
        gate_failures = evaluate_trend_gates(raw_report, fail_on_flaky=True)
        assert gate_failures and sk_secret not in gate_failures[0]


# ---------------------------------------------------------------------------
# 3. MCP Server Hardening (`src/reinwright/harness/mcp_server.py`)
# ---------------------------------------------------------------------------


class TestMCPServerHardening:
    @pytest.mark.parametrize(
        "private_url",
        [
            "http://10.0.0.1/admin",
            "https://10.255.255.254:8443/internal",
            "http://172.16.0.1/metrics",
            "http://172.31.255.254/status",
            "http://192.168.0.1/router",
            "http://192.168.1.100:3000/api",
            "http://0.0.0.0:8000/",
            "http://0.1.2.3/test",
            "http://[fc00::1]/",
            "http://[fd12:3456:789a::1]:8080/internal",
            "http://[::ffff:10.0.0.5]/",
            "http://[::ffff:192.168.1.1]/",
            "http://10.0.0.1.nip.io/",
            "http://192-168-1-1.sslip.io/",
        ],
    )
    def test_private_networks_blocked_by_default_and_allowed_with_opt_in(
        self, private_url: str
    ) -> None:
        with pytest.raises(ValueError, match="SSRF|Blocked"):
            _validate_http_url(private_url)
        with pytest.raises(ValueError, match="SSRF|Blocked"):
            probe_url_zero_trust(private_url)

        # Opt-in allow_private_network=True permits RFC 1918 / 0.0.0.0/8 / fc00::/7
        assert _validate_http_url(private_url, allow_private_network=True) == private_url

    @pytest.mark.parametrize(
        "metadata_url",
        [
            "http://169.254.169.254/latest/meta-data/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[fe80::1]/",
            "http://metadata.google.internal/",
            "http://100.100.100.200/latest/meta-data/",
        ],
    )
    def test_cloud_metadata_remains_blocked_even_with_allow_private_network(
        self, metadata_url: str
    ) -> None:
        with pytest.raises(ValueError, match="SSRF|Blocked"):
            _validate_http_url(metadata_url, allow_private_network=True)

    def test_dns_resolving_to_private_network_blocked_by_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fake_getaddrinfo(
            host: str, port: Any, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            if host == "intranet.corp.test":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", int(port)))]
            if host == "ula.corp.test":
                return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd00:1234::1", int(port), 0, 0))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))]

        monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

        with pytest.raises(ValueError, match="Blocked DNS resolution"):
            _validate_http_url("https://intranet.corp.test/dashboard")
        with pytest.raises(ValueError, match="Blocked DNS resolution"):
            _validate_http_url("https://ula.corp.test/dashboard")

        assert (
            _validate_http_url("https://intranet.corp.test/dashboard", allow_private_network=True)
            == "https://intranet.corp.test/dashboard"
        )
        assert (
            _validate_http_url("https://ula.corp.test/dashboard", allow_private_network=True)
            == "https://ula.corp.test/dashboard"
        )

    def test_cli_flag_allow_private_network_and_server_config(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        parser = build_mcp_parser()
        default_args = parser.parse_args([])
        assert default_args.allow_private_network is False
        optin_args = parser.parse_args(["--allow-private-network"])
        assert optin_args.allow_private_network is True

        captured: dict[str, Any] = {}

        def _fake_stdio(**kwargs: Any) -> None:
            captured.update(kwargs)

        monkeypatch.setattr(mcp_server, "run_stdio_server", _fake_stdio)
        rc = mcp_server.main(["--allow-private-network"])
        assert rc == 0
        assert captured["allow_private_network"] is True

        srv_default = ReinwrightMCPServer()
        assert srv_default.allow_private_network is False
        srv_optin = ReinwrightMCPServer(allow_private_network=True)
        assert srv_optin.allow_private_network is True

    def test_ssrf_route_guard_attaches_to_context_route_protecting_popups(self) -> None:
        context_routes: list[tuple[str, Any]] = []
        page_routes: list[tuple[str, Any]] = []

        class _FakeContext:
            def route(self, pattern: str, handler: Any) -> None:
                context_routes.append((pattern, handler))

        class _FakePage:
            def __init__(self, ctx: _FakeContext) -> None:
                self.context = ctx

            def route(self, pattern: str, handler: Any) -> None:
                page_routes.append((pattern, handler))

        class _FakeDriver:
            def __init__(self) -> None:
                self._owned_context = _FakeContext()
                self.page = _FakePage(self._owned_context)

        class _FakeRoute:
            def __init__(self, url: str) -> None:
                self.request = type("_Req", (), {"url": url})()
                self.aborted: str | None = None
                self.continued = False

            def abort(self, error_code: str = "failed") -> None:
                self.aborted = error_code

            def continue_(self) -> None:
                self.continued = True

        driver = _FakeDriver()
        blocked = _install_ssrf_route_guard(driver)

        # Must attach via context.route(...) and NOT page.route(...)
        assert len(context_routes) == 1
        assert context_routes[0][0] == "**/*"
        assert page_routes == []

        guard = context_routes[0][1]
        # Popup navigation to RFC 1918 IP is blocked by context-level guard
        r_priv = _FakeRoute("http://192.168.1.10/secret")
        guard(r_priv)
        assert r_priv.aborted == "blockedbyclient"
        assert not r_priv.continued
        assert len(blocked) == 1

        # With allow_private_network=True, private subrequest is permitted while metadata is still blocked
        context_routes.clear()
        _install_ssrf_route_guard(driver, allow_private_network=True)
        optin_guard = context_routes[0][1]
        r_priv2 = _FakeRoute("http://192.168.1.10/secret")
        optin_guard(r_priv2)
        assert r_priv2.continued is True
        assert r_priv2.aborted is None

        r_meta = _FakeRoute("http://169.254.169.254/latest/meta-data/")
        optin_guard(r_meta)
        assert r_meta.aborted == "blockedbyclient"

    def test_content_length_hard_limit_10mib_rejects_oversized_frames(self) -> None:
        assert MAX_CONTENT_LENGTH_BYTES == 10 * 1024 * 1024
        oversized = MAX_CONTENT_LENGTH_BYTES + 1

        # Binary stream
        bin_in = io.BytesIO(f"Content-Length: {oversized}\r\n\r\n{{}}".encode("ascii"))
        with pytest.raises(ValueError, match="Content-Length.*exceeds"):
            _read_next_message(bin_in)

        # Text stream
        txt_in = io.StringIO(f"Content-Length: {oversized}\r\n\r\n{{}}")
        with pytest.raises(ValueError, match="Content-Length.*exceeds"):
            _read_next_message(txt_in)

        # run_stdio_server emits JSON-RPC error response cleanly and stops without OOM
        stdio_in = io.BytesIO(f"Content-Length: {oversized}\r\n\r\n".encode("ascii"))
        stdio_out = io.BytesIO()
        run_stdio_server(stdin=stdio_in, stdout=stdio_out)

        raw_resp = stdio_out.getvalue()
        assert raw_resp.startswith(b"Content-Length:")
        body = _read_next_message(io.BytesIO(raw_resp))
        assert body is not None
        parsed = json.loads(body)
        assert parsed["error"]["code"] == JSONRPC_INVALID_REQUEST
        assert "exceeds" in parsed["error"]["message"]

    def test_tools_call_rejected_before_initialize_and_allowed_after(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        ev_file = tmp_path / "evidence.json"
        save_evidence(TestEvidence(test_name="test_init_gate"), ev_file)

        server = ReinwrightMCPServer()
        # Before initialize -> JSON-RPC error
        uninit_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "inspect_evidence", "arguments": {"path": str(ev_file)}},
            }
        )
        assert uninit_resp is not None
        assert "error" in uninit_resp
        assert uninit_resp["error"]["code"] == JSONRPC_SERVER_NOT_INITIALIZED
        assert "not initialized" in uninit_resp["error"]["message"].lower()

        # Initialize handshake
        init_resp = server.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}}
        )
        assert init_resp is not None
        assert "result" in init_resp

        # After initialize -> tools/call succeeds
        ok_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "inspect_evidence", "arguments": {"path": str(ev_file)}},
            }
        )
        assert ok_resp is not None
        assert ok_resp["result"]["isError"] is False

    def test_stdout_redirected_to_stderr_during_tool_execution(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        server = ReinwrightMCPServer()
        server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})

        def _noisy_tool(**_kwargs: Any) -> dict[str, Any]:
            print("STRAY_TOOL_STDOUT_NOISE")
            return {"ok": True}

        server._tool_handlers["inspect_evidence"] = _noisy_tool

        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "inspect_evidence", "arguments": {}},
            }
        )
        captured = capsys.readouterr()
        assert resp is not None
        assert resp["result"]["isError"] is False
        assert "STRAY_TOOL_STDOUT_NOISE" not in captured.out
        assert "STRAY_TOOL_STDOUT_NOISE" in captured.err


# ---------------------------------------------------------------------------
# 4. Expat-based Safe XML Parser (`src/reinwright/xml_safe.py`)
# ---------------------------------------------------------------------------


class TestXmlSafeExpat:
    def test_allows_escaped_doctype_and_entity_in_text_attrs_cdata_and_comments(self) -> None:
        # Escaped in attribute (e.g. Android WebView / browser UI node text)
        xml_attr = (
            '<hierarchy><node class="android.widget.TextView" '
            'text="&lt;!DOCTYPE html&gt; &lt;!ENTITY foo &quot;bar&quot;&gt;" '
            'bounds="[0,0][100,50]"/></hierarchy>'
        )
        root_attr = safe_parse_xml(xml_attr)
        node = root_attr.find("node")
        assert node is not None
        assert node.attrib["text"] == '<!DOCTYPE html> <!ENTITY foo "bar">'

        # Escaped in text content
        xml_text = "<hierarchy><node>&lt;!DOCTYPE html&gt; and &lt;!ENTITY x&gt;</node></hierarchy>"
        root_text = safe_parse_xml(xml_text)
        node_text = root_text.find("node")
        assert node_text is not None
        assert node_text.text == "<!DOCTYPE html> and <!ENTITY x>"

        # Inside CDATA section
        xml_cdata = '<hierarchy><node><![CDATA[<!DOCTYPE html><!ENTITY x "y">]]></node></hierarchy>'
        root_cdata = safe_parse_xml(xml_cdata)
        node_cdata = root_cdata.find("node")
        assert node_cdata is not None
        assert node_cdata.text == '<!DOCTYPE html><!ENTITY x "y">'

        # Inside XML comment
        xml_comment = "<!-- <!DOCTYPE html> <!ENTITY x> --><hierarchy><node text='ok'/></hierarchy>"
        root_comment = safe_parse_xml(xml_comment)
        assert root_comment.tag == "hierarchy"

    @pytest.mark.parametrize(
        "malicious_xml",
        [
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><hierarchy/>',
            '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY a "lol"><!ENTITY b "&a;&a;">]><hierarchy/>',
            '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://example.com/dtd"><html/>',
            '<!ENTITY orphan "secret"><hierarchy/>',
            '<!doctype html><html/>',
        ],
    )
    def test_blocks_real_dtd_xxe_and_entity_declarations(self, malicious_xml: str) -> None:
        with pytest.raises(ValueError, match="DOCTYPE|ENTITY|forbidden"):
            safe_parse_xml(malicious_xml)

    def test_malformed_xml_raises_parse_error(self) -> None:
        with pytest.raises(ET.ParseError):
            safe_parse_xml("<hierarchy><unclosed></hierarchy>")


# ---------------------------------------------------------------------------
# 5. GitHub Actions CI Workflow Command Injection Fix
# ---------------------------------------------------------------------------


class TestGitHubActionsWorkflowSecurity:
    def test_self_heal_step_uses_env_var_instead_of_direct_input_interpolation(self) -> None:
        workflow_path = (
            Path(__file__).resolve().parent.parent
            / "examples"
            / "ci"
            / "github-actions-reinwright.yml"
        )
        raw = workflow_path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw)

        self_heal_job = data["jobs"]["self-heal"]
        heal_steps = [s for s in self_heal_job["steps"] if s.get("id") == "pytest_heal"]
        assert len(heal_steps) == 1
        step = heal_steps[0]

        env = step.get("env", {})
        assert env.get("TEST_PATH") == "${{ inputs.test_path }}"

        run_script = step["run"]
        # Direct interpolation of inputs.test_path inside run: MUST NOT exist
        assert "inputs.test_path" not in run_script
        assert '"$TEST_PATH"' in run_script


class TestCliMcpAllowPrivateNetworkFlag:
    def test_cli_mcp_forwards_allow_private_network_flag(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from reinwright.harness.cli import main as cli_main

        recorded: list[bool] = []

        def _fake_run_stdio_server(*, allow_private_network: bool = False, **kwargs: Any) -> None:
            recorded.append(allow_private_network)

        monkeypatch.setattr(mcp_server, "run_stdio_server", _fake_run_stdio_server)

        assert cli_main(["mcp", "--no-dotenv"]) == 0
        assert cli_main(["mcp", "--no-dotenv", "--allow-private-network"]) == 0
        assert recorded == [False, True]
