"""v3.1 P0/P1 regression tests for redaction, >512KB secret scanning, SSRF, SQLOracle, oracle_guard, and Action."""

from __future__ import annotations

import asyncio
import threading
from pathlib import Path
from typing import Literal
from unittest.mock import patch

import pytest
from pydantic import BaseModel

from reinwright.audits.security import scan_secrets
from reinwright.exceptions import AIOracleForbiddenError
from reinwright.harness.mcp.ssrf import _install_ssrf_route_guard
from reinwright.harness.oracles import SQLOracle
from reinwright.oracle_guard import validate_no_ai_oracle
from reinwright.redaction import REDACTED, mask_secret_match, redact_body

REPO_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# 1. Redaction P0 fixes (binary multipart, mask_secret_match, form-urlencoded)
# ---------------------------------------------------------------------------


def test_redact_body_binary_multipart_redacts_password_and_api_key() -> None:
    """Binary multipart/form-data containing non-UTF-8 bytes must still redact secrets."""
    raw = (
        b"--rwbound\r\n"
        b'Content-Disposition: form-data; name="avatar"; filename="a.png"\r\n'
        b"Content-Type: image/png\r\n\r\n"
        b"\x89PNG\r\n\x1a\n\xff\xfe\x00\x81binarydata\r\n"
        b"--rwbound\r\n"
        b'Content-Disposition: form-data; name="password"\r\n\r\n'
        b"SuperSecretPass123!\r\n"
        b"--rwbound\r\n"
        b'Content-Disposition: form-data; name="note"\r\n\r\n'
        b"Bearer sk-live-secret-token-9988776655\r\n"
        b"--rwbound--\r\n"
    )
    redacted = redact_body(raw)
    assert isinstance(redacted, bytes)
    assert b"SuperSecretPass123!" not in redacted
    assert b"sk-live-secret-token-9988776655" not in redacted
    assert b"[REDACTED]" in redacted


def test_mask_secret_match_never_exposes_more_than_4_chars() -> None:
    """Short secrets (<=16 chars) fully redact; longer secrets expose at most 2+2 chars."""
    assert mask_secret_match("myPassword1") == REDACTED
    assert mask_secret_match("short16charspass") == REDACTED
    masked_long = mask_secret_match("sk-proj-1234567890abcdefXYZ")
    assert masked_long == "sk***YZ"
    assert "1234567890" not in masked_long


def test_redact_body_form_urlencoded_with_encoded_keys_trailing_amp_and_short_pin() -> None:
    """Form-urlencoded bodies with %5F keys, short pin/pwd, or trailing '&' must redact."""
    payload = "api%5Fkey=SecretKey123&pin=123&pwd=abc&flag&"
    redacted = redact_body(payload)
    assert "SecretKey123" not in redacted
    assert "pin=123" not in redacted
    assert "pwd=abc" not in redacted
    assert f"api%5Fkey={REDACTED}" in redacted
    assert f"pin={REDACTED}" in redacted
    assert f"pwd={REDACTED}" in redacted


# ---------------------------------------------------------------------------
# 2. >512KB secret scanning fail-closed fix
# ---------------------------------------------------------------------------


def test_scan_secrets_detects_aws_key_beyond_512kb_and_reports_truncation_above_cap() -> None:
    """scan_secrets must not silently miss secrets past 512KB and must fail-closed if truncated."""
    payload_600kb = ("a" * 600_000) + " AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
    findings = scan_secrets(payload_600kb, location="https://example.test/bundle.js")
    assert any(f.rule_id == "secret-aws-key" for f in findings)

    # Exceeding explicit max_scan_chars must emit an explicit truncation finding (never fail-open)
    huge_payload = "x" * 10_000
    trunc_findings = scan_secrets(
        huge_payload,
        location="https://example.test/huge.js",
        max_scan_chars=4_096,
    )
    assert any(f.rule_id == "secret-scan-truncated" for f in trunc_findings)


# ---------------------------------------------------------------------------
# 3. MCP SSRF cross-origin sensitive header stripping + post-connect IP guard
# ---------------------------------------------------------------------------


def test_ssrf_cross_origin_redirect_strips_all_sensitive_headers_and_checks_server_addr() -> None:
    """Cross-origin redirects strip x-api-key/x-auth-token/x-csrf-token, and server_addr blocks rebinding."""
    handlers: list[object] = []

    class _FakePage:
        def route(self, pattern: str, handler: object) -> None:
            handlers.append(handler)

    class _FakeDriver:
        page = _FakePage()

    class _FakeResp:
        def __init__(self, status: int, headers: dict[str, str], ip: str = "93.184.216.34") -> None:
            self.status = status
            self.headers = headers
            self._ip = ip

        def server_addr(self) -> dict[str, object]:
            return {"ipAddress": self._ip, "port": 443}

    seen_hop_kwargs: list[dict[str, object]] = []
    aborted: list[str] = []
    fulfilled: list[object] = []

    class _FakeRequest:
        def __init__(self, url: str, redirected_from: object = None) -> None:
            self.url = url
            self.method = "GET"
            self.headers = {
                "Authorization": "Bearer secret-tok",
                "X-API-Key": "secret-api-key",
                "X-Auth-Token": "secret-auth-tok",
                "X-CSRF-Token": "secret-csrf",
                "Accept": "text/html",
            }
            self.redirected_from = redirected_from

    class _FakeRoute:
        def __init__(self, req: _FakeRequest, responses: list[_FakeResp]) -> None:
            self.request = req
            self._responses = list(responses)

        def fetch(self, **kwargs: object) -> _FakeResp:
            seen_hop_kwargs.append(dict(kwargs))
            return self._responses.pop(0)

        def fulfill(self, **kwargs: object) -> None:
            fulfilled.append(kwargs)

        def abort(self, reason: str = "blockedbyclient") -> None:
            aborted.append(reason)

    with patch("reinwright.harness.mcp.ssrf._validate_resolved_dns", return_value=None):
        _install_ssrf_route_guard(_FakeDriver(), allow_private_network=False)
        guard = handlers[0]
        assert callable(guard)

        # Case A: cross-origin redirect fulfills 3xx then strips ALL sensitive headers on hop 2
        req_a1 = _FakeRequest("https://origin-a.example.com/start")
        guard(_FakeRoute(req_a1, [_FakeResp(302, {"Location": "https://origin-b.example.org/final"})]))
        req_a2 = _FakeRequest("https://origin-b.example.org/final", redirected_from=req_a1)
        guard(_FakeRoute(req_a2, [_FakeResp(200, {"Content-Type": "text/html"})]))
        assert len(seen_hop_kwargs) == 2
        hop_headers = {str(k).lower() for k in seen_hop_kwargs[1].get("headers", {})}  # type: ignore[union-attr]
        assert "authorization" not in hop_headers
        assert "x-api-key" not in hop_headers
        assert "x-auth-token" not in hop_headers
        assert "x-csrf-token" not in hop_headers
        assert "accept" in hop_headers
        assert len(fulfilled) == 2

        # Case B: DNS rebinding where server_addr() resolved to AWS IMDS 169.254.169.254 -> abort!
        route_b = _FakeRoute(
            _FakeRequest("https://origin-a.example.com/data"),
            [_FakeResp(200, {"Content-Type": "text/plain"}, ip="169.254.169.254")],
        )
        guard(route_b)
        assert len(aborted) == 1
        assert len(fulfilled) == 2


# ---------------------------------------------------------------------------
# 4. SQLOracle default rollback_on_retry=False & cursor thread-affinity
# ---------------------------------------------------------------------------


def test_sql_oracle_polling_preserves_caller_transaction_by_default_and_rolls_back_when_opted_in() -> None:
    """Default polling must NOT rollback caller session; explicit rollback_on_retry=True must."""

    class _FakeSession:
        def __init__(self) -> None:
            self.rollbacks = 0
            self.calls = 0

        def execute(self, stmt: object, params: object = None) -> object:
            self.calls += 1

            class _Res:
                def mappings(self_inner) -> object:
                    class _M:
                        def all(self_m) -> list[dict[str, object]]:
                            if self.calls >= 2:
                                return [{"status": "paid"}]
                            return []

                    return _M()

            return _Res()

        def rollback(self) -> None:
            self.rollbacks += 1

    # Default: zero rollbacks!
    s_default = _FakeSession()
    res_default = SQLOracle.expect_row(
        s_default,
        "SELECT status FROM orders",
        expected={"status": "paid"},
        timeout_s=0.3,
        poll_interval_ms=10,
    )
    assert res_default.passed is True
    assert s_default.rollbacks == 0

    # Explicit opt-in: rolls back between retries
    s_optin = _FakeSession()
    res_optin = SQLOracle.expect_row(
        s_optin,
        "SELECT status FROM orders",
        expected={"status": "paid"},
        timeout_s=0.3,
        poll_interval_ms=10,
        rollback_on_retry=True,
    )
    assert res_optin.passed is True
    assert s_optin.rollbacks >= 1


def test_sql_oracle_aquery_rows_creates_sync_cursor_on_worker_thread() -> None:
    """For sync DB-API connections, cursor() and execute() must run on the same thread."""
    cursor_threads: list[int] = []
    exec_threads: list[int] = []
    loop_thread = threading.get_ident()

    class _SyncCursor:
        description = (("id",),)

        def execute(self, query: str, params: object = None) -> None:
            exec_threads.append(threading.get_ident())

        def fetchall(self) -> list[tuple[int]]:
            return [(42,)]

        def close(self) -> None:
            pass

    class _SyncConn:
        def cursor(self) -> _SyncCursor:
            cursor_threads.append(threading.get_ident())
            return _SyncCursor()

    rows = asyncio.run(SQLOracle.aquery_rows(_SyncConn(), "SELECT id FROM t"))
    assert rows == [{"id": 42}]
    assert len(cursor_threads) == 1
    assert cursor_threads == exec_threads
    assert cursor_threads[0] != loop_thread


# ---------------------------------------------------------------------------
# 5. Oracle Guard schema bypasses closed & navigation FPs eliminated
# ---------------------------------------------------------------------------


def test_oracle_guard_blocks_multifield_verdicts_and_allows_2fa_and_modal_navigation() -> None:
    """oracle_guard must block passed+reason & Literal PASS/FAIL while allowing 2FA/modal steps."""

    class MultiFieldPassed(BaseModel):
        passed: bool
        reason: str

    class LiteralPassFail(BaseModel):
        verdict: Literal["PASS", "FAIL"]

    class SingleOk(BaseModel):
        ok: bool

    class SingleSuccess(BaseModel):
        success: bool

    for schema_cls in (MultiFieldPassed, LiteralPassFail, SingleOk, SingleSuccess):
        with pytest.raises(AIOracleForbiddenError):
            validate_no_ai_oracle("Extract checkout outcome", entrypoint="ai.read", schema=schema_cls)

    for legit_prompt in (
        "Enter the SMS code and verify the 2FA code 123456",
        "Check if a newsletter popup appears and close it, then open Settings",
        "Close the cookie banner and confirm that the modal is gone before clicking Pay",
    ):
        assert validate_no_ai_oracle(legit_prompt, entrypoint="ai.achieve") is None


# ---------------------------------------------------------------------------
# 6. Composite GitHub Action hardening checks
# ---------------------------------------------------------------------------


def test_action_yml_core_only_auto_playwright_install_command_and_paginated_comments() -> None:
    """action/action.yml must default install-playwright=auto, support install-command, check CLI errors, and paginate PR comments."""
    action_text = (REPO_ROOT / "action" / "action.yml").read_text(encoding="utf-8")
    assert 'default: "auto"' in action_text
    assert "install-command:" in action_text
    assert "reinwright-version:" in action_text
    assert "github.paginate(" in action_text
    # Report & summary CLI calls must check exit status instead of blindly ignoring crashes
    assert "report_proc.returncode" in action_text or "check=True" in action_text
