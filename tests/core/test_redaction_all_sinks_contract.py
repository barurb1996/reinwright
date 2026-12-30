"""Parameterized contract test enforcing unconditional secret redaction across all 7 sink groups."""

from __future__ import annotations

import asyncio
import io
import json
import warnings
from typing import Any

import httpx
import pytest

from reinwright.api.async_client import AsyncReinwrightAPIClient
from reinwright.api.client import ReinwrightAPIClient
from reinwright.core.compiler import EjectOptions, compile_steps_to_playwright
from reinwright.core.providers.base import parse_agent_action, parse_json_payload
from reinwright.core.replay_cache import sanitize_action_for_cache
from reinwright.exceptions import AIOracleForbiddenError, ProviderError, ZeroTrustViolationError
from reinwright.harness.assertions import AssertionHarness, _format_failure_report
from reinwright.harness.async_harness import AsyncAssertionHarness
from reinwright.harness.evaluator import ZeroTrustEvaluator
from reinwright.harness.invariants.web_vitals import check_web_vitals_invariants
from reinwright.harness.mcp import ssrf as mcp_ssrf
from reinwright.harness.mcp import tools_verify as mcp_tools_verify
from reinwright.harness.mcp.server import ReinwrightMCPServer
from reinwright.harness.upstream_mock import UpstreamMockServer, UpstreamRequest
from reinwright.oracle_guard import validate_no_ai_oracle
from reinwright.redaction import redact_headers, redact_inline_secrets
from reinwright.reporter.sections.card import _render_trace_bar, _safe_trace_href
from reinwright.reporter.summary import build_summary_payload, format_markdown_summary
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AssertionResult,
    BoundingBox,
    ElementMark,
    IdempotencyReport,
    InvariantConfig,
    InvariantViolation,
    NetworkRecord,
    StepRecord,
    TestEvidence,
    TestStatus,
    VerificationReport,
    WebVitalsReport,
)
from tests.conftest import FakeBrowserDriver

CANARY_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiJjYW5hcnkiLCJyb2xlIjoiYWRtaW4ifQ."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
CANARY_JWT_MID = "eyJzdWIiOiJjYW5hcnkiLCJyb2xlIjoiYWRtaW4ifQ"
CANARY_OPENAI = "sk-1234567890abcdef1234567890"
CANARY_OPENAI_MID = "1234567890abcdef"
CANARY_DB_PASS = "SuperSecretPass"
CANARY_DB_URI = f"postgresql+asyncpg://admin:{CANARY_DB_PASS}@db.internal:5432/prod"
CANARY_API_KEY = "KEY_CANARY_111"
CANARY_SESSION_ID = "SESS_CANARY_222"

CANARY_HEADERS = {
    "Referer": f"https://app.example.test/reset?api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}",
    "Location": f"https://app.example.test/cb?jwt={CANARY_JWT}&key={CANARY_OPENAI}",
    "X-Debug-DB": CANARY_DB_URI,
}

CANARY_NEEDLES: tuple[str, ...] = (
    CANARY_JWT,
    CANARY_JWT_MID,
    CANARY_OPENAI,
    CANARY_OPENAI_MID,
    CANARY_DB_PASS,
    CANARY_DB_URI,
    CANARY_API_KEY,
    CANARY_SESSION_ID,
)

CANARY_BLOB = (
    f"jwt={CANARY_JWT} openai={CANARY_OPENAI} db={CANARY_DB_URI} "
    f"https://app.example.test/path?api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}"
)


def _assert_no_canaries(output: str, *, label: str) -> None:
    leaked = [needle for needle in CANARY_NEEDLES if needle in output]
    assert not leaked, f"Canary secret(s) leaked in {label}: {leaked}\nOutput:\n{output}"


def _make_chained_secret_exc() -> RuntimeError:
    cause = ValueError(f"DB connection failed: {CANARY_BLOB}")
    outer = RuntimeError("outer verification probe failure")
    outer.__cause__ = cause
    return outer


class _FakeAsyncPage:
    def __init__(
        self, *, url: str = "https://app.example.test/", title: str = "", text: str = ""
    ) -> None:
        self.url = url
        self._title = title
        self._text = text

    async def title(self) -> str:
        return self._title

    async def evaluate(self, js: str, *_args: Any) -> Any:
        if "innerText" in js:
            return self._text
        return {}


# ---------------------------------------------------------------------------
# Group 1: redaction.py + ReinwrightAPIClient / AsyncReinwrightAPIClient
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("secret_label", "sample", "forbidden"),
    [
        ("jwt", CANARY_JWT, CANARY_JWT_MID),
        ("openai", CANARY_OPENAI, CANARY_OPENAI_MID),
        ("sqlalchemy_db_uri", CANARY_DB_URI, CANARY_DB_PASS),
        ("api_key_query", f"https://app.test/?api_key={CANARY_API_KEY}", CANARY_API_KEY),
        ("session_id_query", f"https://app.test/?session_id={CANARY_SESSION_ID}", CANARY_SESSION_ID),
    ],
)
def test_group1_redaction_inline_and_headers_default(
    secret_label: str, sample: str, forbidden: str
) -> None:
    assert forbidden not in redact_inline_secrets(sample), f"inline failed for {secret_label}"
    red_hdrs = redact_headers({"Referer": sample, "Location": sample})
    assert forbidden not in red_hdrs["Referer"], f"Referer failed for {secret_label}"
    assert forbidden not in red_hdrs["Location"], f"Location failed for {secret_label}"


def test_group1_api_clients_redact_referer_and_location_headers() -> None:
    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"Location": CANARY_HEADERS["Location"], "X-Debug-DB": CANARY_DB_URI},
            json={"ok": True},
        )

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(_handler),
    ) as client:
        client.get("/start", headers={"Referer": CANARY_HEADERS["Referer"]})
        _assert_no_canaries(client.records[0].model_dump_json(), label="sync ReinwrightAPIClient")

    async def _run_async() -> str:
        async with AsyncReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(_handler),
        ) as aclient:
            await aclient.get("/start", headers={"Referer": CANARY_HEADERS["Referer"]})
            return aclient.records[0].model_dump_json()

    _assert_no_canaries(asyncio.run(_run_async()), label="async AsyncReinwrightAPIClient")


# ---------------------------------------------------------------------------
# Group 2: Evaluator, AssertionHarness, OraclesSubsystem, AsyncHarness, Chaos + __cause__
# ---------------------------------------------------------------------------


def test_group2_default_harness_verify_and_format_report_redact_with_no_secret_leaks_false() -> None:
    driver = FakeBrowserDriver(
        url=f"https://app.example.test/checkout?api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}",
        title=f"Checkout {CANARY_BLOB}",
        page_text=f"Body {CANARY_BLOB}",
    )
    harness = AssertionHarness(driver, test_name=f"test_{CANARY_BLOB}")
    harness.invariants(
        no_secret_leaks=False,
        no_5xx=True,
        no_console_errors=True,
        no_page_errors=True,
        https_only=True,
        secure_cookies=True,
    )
    harness.record_network(
        NetworkRecord(
            method="GET",
            url=f"http://app.example.test/api?api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}&db={CANARY_DB_URI}",
            status=500,
        )
    )
    harness.record_console_error(f"Console leak: {CANARY_BLOB}")
    harness.record_page_error(f"Page leak: {CANARY_BLOB}")
    harness.oracles.expect_text(f"missing {CANARY_BLOB}")
    harness.oracles.expect_title(f"wrong {CANARY_BLOB}")
    harness.chaos._record_idempotency_report(
        IdempotencyReport(
            passed=False,
            method="POST",
            path=f"/pay?api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}",
            concurrency=2,
            statuses=[200, 200],
            unique_ids=[CANARY_OPENAI],
            duplicate_ids_detected=True,
            idempotency_key=CANARY_JWT,
            message=f"duplicate {CANARY_BLOB}",
        ),
        method="POST",
        path=f"/pay?api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}",
        concurrency=2,
    )

    with pytest.raises(ZeroTrustViolationError) as exc_info:
        harness.verify()

    _assert_no_canaries(str(exc_info.value), label="ZeroTrustViolationError")
    assert exc_info.value.report is not None
    _assert_no_canaries(exc_info.value.report.model_dump_json(), label="VerificationReport JSON")
    _assert_no_canaries(
        _format_failure_report(harness.test_name, exc_info.value.report),
        label="_format_failure_report",
    )


def test_group2_evaluator_and_chained_cause_exceptions_are_redacted() -> None:
    def _boom_validator(_body: Any) -> bool:
        raise _make_chained_secret_exc()

    evaluator = ZeroTrustEvaluator()
    from reinwright.harness.evaluator import RegisteredNetworkRule
    from reinwright.types import NetworkExpectation

    rec = NetworkRecord(
        method="POST",
        url=f"https://api.example.test/pay?api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}",
        status=200,
        request_body={"ok": True},
    )
    report = evaluator.evaluate(
        invariants=InvariantConfig(no_secret_leaks=False, no_5xx=True, no_console_errors=True),
        network_records=[rec],
        network_rules=[
            RegisteredNetworkRule(
                expectation=NetworkExpectation(
                    url_pattern=f"https://api.example.test/pay?api_key={CANARY_API_KEY}",
                    method="POST",
                    description=f"pay {CANARY_BLOB}",
                ),
                request_validator=_boom_validator,
            )
        ],
        console_errors=[f"console {CANARY_BLOB}"],
        page_errors=[],
        steps=[],
        assertions=[],
    )
    _assert_no_canaries(report.model_dump_json(), label="evaluator chained __cause__")

    class _BoomDriver(FakeBrowserDriver):
        def local_storage(self) -> dict[str, str]:
            raise _make_chained_secret_exc()

    h = AssertionHarness(_BoomDriver(url="https://app.example.test/"))
    h.invariants(no_secret_leaks=True)
    with pytest.raises(ZeroTrustViolationError) as sync_exc_info:
        h.verify()
    sync_err_text = str(sync_exc_info.value)
    assert "DB connection failed" in sync_err_text
    _assert_no_canaries(sync_err_text, label="sync verify chained __cause__")
    assert sync_exc_info.value.report is not None
    _assert_no_canaries(
        sync_exc_info.value.report.model_dump_json(), label="sync probe chained __cause__"
    )

    async def _run_async_title_and_probe() -> None:
        ah = AsyncAssertionHarness(test_name="async_redaction")
        # Secret straddling the 200-char boundary must not leak a truncated prefix.
        pad = ("x" * 189) + " "
        ah._page = _FakeAsyncPage(
            title=f"Secret {CANARY_BLOB}",
            text=f"{pad}{CANARY_OPENAI} trailing",
        )
        with pytest.raises(ZeroTrustViolationError) as exc_info:
            await ah.expect_title(f"Expected {CANARY_BLOB}", fail_fast=True)
        _assert_no_canaries(str(exc_info.value), label="AsyncAssertionHarness.expect_title")
        assert exc_info.value.report is not None
        _assert_no_canaries(
            exc_info.value.report.model_dump_json(),
            label="AsyncAssertionHarness.expect_title report",
        )

        boundary_res = await ah.expect_text("trailing")
        assert boundary_res.passed is True
        assert "sk-1234567" not in str(boundary_res.actual)
        _assert_no_canaries(boundary_res.model_dump_json(), label="expect_text 200-char boundary")

        async def _boom_coro() -> Any:
            raise _make_chained_secret_exc()

        violations: list[InvariantViolation] = []
        await ah._probe_async_state(
            _boom_coro(),
            default={},
            source="page.localStorage",
            label="localStorage",
            active_rules=("no_secret_leaks",),
            violations=violations,
        )
        assert len(violations) == 1
        assert "DB connection failed" in violations[0].message
        _assert_no_canaries(violations[0].model_dump_json(), label="_probe_async_state __cause__")

        with pytest.raises(TimeoutError) as timeout_info:
            await ah.wait_until(_boom_coro, timeout_s=0.01, interval_s=0.005, description="probe")
        assert "DB connection failed" in str(timeout_info.value)
        _assert_no_canaries(str(timeout_info.value), label="wait_until chained __cause__")

    asyncio.run(_run_async_title_and_probe())


# ---------------------------------------------------------------------------
# Group 3: replay_cache.sanitize_action_for_cache
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "action",
    [
        AgentAction(
            action=ActionType.NAVIGATE,
            url=f"https://app.example.test/auth?api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}&db={CANARY_DB_URI}",
            reason=f"nav {CANARY_BLOB}",
        ),
        AgentAction(
            action=ActionType.HANDLE_DIALOG,
            dialog_action="accept",
            dialog_prompt_text=f"prompt {CANARY_BLOB}",
            reason=f"dialog {CANARY_BLOB}",
        ),
        AgentAction(
            action=ActionType.FILL,
            mark_id=1,
            text=f"fill {CANARY_BLOB}",
            reason=f"fill reason {CANARY_BLOB}",
        ),
        AgentAction(
            action=ActionType.TYPE,
            mark_id=1,
            text=f"type {CANARY_BLOB}",
            reason=f"type reason {CANARY_BLOB}",
        ),
        AgentAction(
            action=ActionType.SELECT,
            mark_id=1,
            text=f"opt {CANARY_BLOB}",
            reason=f"select reason {CANARY_BLOB}",
        ),
    ],
)
def test_group3_sanitize_action_for_cache_redacts_all_fields(action: AgentAction) -> None:
    sanitized, _meta = sanitize_action_for_cache(action)
    _assert_no_canaries(sanitized.model_dump_json(), label=f"sanitize_action_for_cache({action.action})")


def test_group3_sanitize_dialog_prompt_scrubs_non_pattern_password_from_reason() -> None:
    non_pattern_pw = "CorrectHorseBatteryStaple!"
    action = AgentAction(
        action=ActionType.HANDLE_DIALOG,
        dialog_action="accept",
        dialog_prompt_text=non_pattern_pw,
        reason=f"Enter password {non_pattern_pw} into dialog",
    )
    sanitized, _meta = sanitize_action_for_cache(action)
    assert non_pattern_pw not in sanitized.model_dump_json()
    assert sanitized.dialog_prompt_text == "[REDACTED]"


# ---------------------------------------------------------------------------
# Group 4: compiler.compile_steps_to_playwright (sync & async)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("async_mode", [False, True])
def test_group4_compile_steps_to_playwright_redacts_all_emitted_surfaces(async_mode: bool) -> None:
    steps = [
        StepRecord(
            step_index=1,
            goal=f"Open page {CANARY_BLOB}",
            url_before=f"https://app.example.test/start?api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}",
            url_after=f"https://app.example.test/next?api_key={CANARY_API_KEY}",
            action=AgentAction(
                action=ActionType.NAVIGATE,
                url=f"https://app.example.test/go?api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}&jwt={CANARY_JWT}",
                reason=f"nav reason {CANARY_BLOB}",
            ),
            outcome=ActionOutcome(success=True),
        ),
        StepRecord(
            step_index=2,
            goal=f"Accept dialog {CANARY_BLOB}",
            url_before=f"https://app.example.test/next?api_key={CANARY_API_KEY}",
            action=AgentAction(
                action=ActionType.HANDLE_DIALOG,
                dialog_action="accept",
                dialog_prompt_text=f"reply {CANARY_BLOB}",
                reason=f"dlg reason {CANARY_BLOB}",
            ),
            outcome=ActionOutcome(success=True),
        ),
        StepRecord(
            step_index=3,
            goal=f"Select option {CANARY_BLOB}",
            url_before="https://app.example.test/next",
            action=AgentAction(
                action=ActionType.SELECT,
                mark_id=1,
                text=f"opt {CANARY_BLOB}",
                reason=f"select reason {CANARY_BLOB}",
            ),
            outcome=ActionOutcome(success=True),
        ),
        StepRecord(
            step_index=4,
            goal="Upload secret file",
            url_before="https://app.example.test/next",
            action=AgentAction(
                action=ActionType.UPLOAD_FILE,
                mark_id=2,
                file_paths=[f"/tmp/export_{CANARY_OPENAI}.txt", f"https://app.test/f?api_key={CANARY_API_KEY}"],
                reason="upload artifact",
            ),
            outcome=ActionOutcome(success=True),
        ),
        StepRecord(
            step_index=5,
            goal=f"Finish {CANARY_BLOB}",
            url_before=f"https://app.example.test/next?api_key={CANARY_API_KEY}",
            action=AgentAction(action=ActionType.DONE, reason=f"done {CANARY_BLOB}"),
            outcome=ActionOutcome(success=True),
        ),
    ]
    marks = {
        1: ElementMark(
            mark_id=1,
            tag="select",
            role="combobox",
            name="Plan",
            selector="#plan",
            bbox=BoundingBox(x=10, y=10, width=120, height=30),
        ),
        2: ElementMark(
            mark_id=2,
            tag="input",
            input_type="file",
            name="Attachment",
            selector="#upload",
            bbox=BoundingBox(x=10, y=50, width=120, height=30),
        ),
    }
    res = compile_steps_to_playwright(
        steps,
        test_name=(
            f"test_flow {CANARY_JWT} {CANARY_OPENAI} {CANARY_DB_URI} "
            f"https://app.example.test/?api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}"
        ),
        marks=marks,
        options=EjectOptions(redact_sensitive_fills=True, async_mode=async_mode),
    )
    assert res.ast_valid is True
    assert ".select_option(" in res.code
    assert ".set_input_files(" in res.code
    _assert_no_canaries(res.code, label=f"compiler async_mode={async_mode}")
    _assert_no_canaries(" ".join(res.warnings), label=f"compiler warnings async_mode={async_mode}")


# ---------------------------------------------------------------------------
# Group 5: reporter/summary.py
# ---------------------------------------------------------------------------


def test_group5_summary_payload_and_markdown_redact_all_fields() -> None:
    ev = TestEvidence(
        test_name=f"tests/test_sec.py::{CANARY_BLOB}",
        status=TestStatus.FAILED,
        error_message=f"Boom {CANARY_BLOB}",
        duration_ms=25.0,
        steps=[
            StepRecord(
                step_index=1,
                goal="Heal step",
                url_before=f"https://app.example.test/?api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}",
                url_after=f"https://app.example.test/done?jwt={CANARY_JWT}",
                action=AgentAction(action=ActionType.CLICK, mark_id=1, reason=f"heal {CANARY_BLOB}"),
                outcome=ActionOutcome(success=True),
                healed=True,
            )
        ],
        verification=VerificationReport(
            passed=False,
            invariant_violations=[InvariantViolation(rule="no_5xx", message=f"500 at {CANARY_BLOB}")],
            assertion_results=[
                AssertionResult(
                    name=f"assert {CANARY_BLOB}",
                    passed=False,
                    message=f"failed {CANARY_BLOB}",
                )
            ],
        ),
    )
    payload = build_summary_payload([ev], title=f"Summary {CANARY_BLOB}")
    _assert_no_canaries(json.dumps(payload), label="build_summary_payload")
    md = format_markdown_summary([ev], title=f"Summary {CANARY_BLOB}")
    _assert_no_canaries(md, label="format_markdown_summary")


# ---------------------------------------------------------------------------
# Group 6: reporter/sections/card.py::_safe_trace_href & _render_trace_bar
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_path",
    [
        "../../etc/passwd",
        "traces/../../secret.zip",
        "traces/%2e%2e/secret.zip",
        "/abs/trace.zip?token=SECRET",
        "/abs/trace.zip",
        "//evil.example/trace.zip",
    ],
)
def test_group6_safe_trace_href_rejects_traversal_and_absolute_paths(bad_path: str) -> None:
    assert _safe_trace_href(bad_path) is None


def test_group6_safe_trace_href_and_trace_bar_redact_queries() -> None:
    safe = _safe_trace_href(
        f"traces/run.zip?token=SECRET&api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}"
    )
    assert safe is not None
    assert "SECRET" not in safe
    _assert_no_canaries(safe, label="_safe_trace_href query")

    bar_html = _render_trace_bar(f"/abs/trace.zip?token=SECRET&api_key={CANARY_API_KEY}")
    assert "SECRET" not in bar_html
    assert CANARY_API_KEY not in bar_html
    assert '<a class="trace-link"' not in bar_html


# ---------------------------------------------------------------------------
# Group 7: UpstreamRequest, providers/base.py, and MCP _stderr_log / tools_verify
# ---------------------------------------------------------------------------


def test_group7_upstream_request_and_mock_capture_redact_secrets() -> None:
    direct = UpstreamRequest(
        method="POST",
        path=f"/hook/{CANARY_OPENAI}",
        query=f"api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}",
        headers=dict(CANARY_HEADERS),
        body={"password": CANARY_DB_PASS, "note": CANARY_BLOB},
        raw_body=json.dumps({"password": CANARY_DB_PASS, "note": CANARY_BLOB}),
    )
    _assert_no_canaries(direct.model_dump_json(), label="UpstreamRequest direct")

    server = UpstreamMockServer(profile="ok")
    server._plan_and_record(
        method="POST",
        path=f"/hook/{CANARY_OPENAI}",
        query=f"api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}",
        headers=dict(CANARY_HEADERS),
        body={"password": CANARY_DB_PASS, "note": CANARY_BLOB},
        raw_body=f"raw {CANARY_BLOB}",
    )
    _assert_no_canaries(server.requests[0].model_dump_json(), label="UpstreamMockServer._plan_and_record")


def test_group7_provider_parse_errors_redact_inline_secrets() -> None:
    with pytest.raises(ProviderError) as exc_json:
        parse_json_payload(f"not json at all {CANARY_BLOB}", provider="openai", secret="other-key")
    _assert_no_canaries(str(exc_json.value), label="parse_json_payload")

    with pytest.raises(ProviderError) as exc_action:
        parse_agent_action({"action": "bogus", "reason": CANARY_BLOB}, provider="openai")
    _assert_no_canaries(str(exc_action.value), label="parse_agent_action")


def test_group7_mcp_stderr_log_and_tools_verify_redact_chained_cause(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    buf = io.StringIO()
    monkeypatch.setattr(mcp_ssrf.sys, "stderr", buf)

    mcp_ssrf._stderr_log(f"direct stderr {CANARY_BLOB}")
    _assert_no_canaries(buf.getvalue(), label="mcp _stderr_log direct")

    buf.truncate(0)
    buf.seek(0)

    class _ExplodingDriver(FakeBrowserDriver):
        def evaluate(self, *_args: Any, **_kwargs: Any) -> Any:
            raise _make_chained_secret_exc()

        def route(self, *_args: Any, **_kwargs: Any) -> None:
            return None

    outcome = mcp_tools_verify._run_probe_with_driver(
        driver=_ExplodingDriver(url="http://127.0.0.1:8000/"),
        tool_label="verify_url",
        normalized_url="http://127.0.0.1:8000/",
        wait_until="load",
        check_a11y=False,
        check_security=False,
        check_vitals=True,
        no_4xx=False,
        max_lcp_ms=None,
        max_cls=None,
        allow_private_network=True,
    )
    stderr_out = buf.getvalue()
    assert "DB connection failed" in stderr_out
    _assert_no_canaries(stderr_out, label="tools_verify _stderr_log chained __cause__")
    _assert_no_canaries(json.dumps(outcome.web_vitals), label="tools_verify web_vitals error")
    _assert_no_canaries(json.dumps(outcome.audit_errors), label="tools_verify audit_errors")

    buf.truncate(0)
    buf.seek(0)
    server = ReinwrightMCPServer(allow_private_network=True)
    try:

        def _boom_tool(**_kwargs: Any) -> dict[str, Any]:
            raise _make_chained_secret_exc()

        server._tool_handlers["inspect_failure"] = _boom_tool
        tool_res = server.call_tool("inspect_failure", {"evidence_path": "evidence.json"})
    finally:
        server.close()
    assert tool_res["isError"] is True
    payload_text = tool_res["content"][0]["text"]
    assert "DB connection failed" in payload_text
    assert "DB connection failed" in buf.getvalue()
    _assert_no_canaries(payload_text, label="ReinwrightMCPServer.call_tool error payload")
    _assert_no_canaries(buf.getvalue(), label="ReinwrightMCPServer.call_tool stderr")


def test_web_vitals_breach_redacts_url_even_when_no_secret_leaks_false() -> None:
    violations: list[InvariantViolation] = []
    report = WebVitalsReport(
        url=(
            f"https://user:{CANARY_DB_PASS}@app.example.test/checkout"
            f"?api_key={CANARY_API_KEY}&token={CANARY_OPENAI}"
        ),
        lcp_ms=4200.0,
    )
    check_web_vitals_invariants(
        InvariantConfig(no_secret_leaks=False, max_lcp_ms=2500.0),
        [report],
        violations,
    )
    assert len(violations) == 1
    _assert_no_canaries(violations[0].model_dump_json(), label="web_vitals breach url")


def test_oracle_guard_redacts_prompt_excerpt_across_event_error_and_warning() -> None:
    secret_prompt = f"Verify that checkout works at https://app.test/?api_key={CANARY_API_KEY} {CANARY_BLOB}"
    events: list[Any] = []
    with pytest.raises(AIOracleForbiddenError) as exc_info:
        validate_no_ai_oracle(
            secret_prompt, entrypoint="ai.achieve", mode="strict", on_violation=events.append
        )
    assert len(events) == 1
    _assert_no_canaries(events[0].model_dump_json(), label="OracleGuardEvent strict")
    _assert_no_canaries(str(exc_info.value), label="AIOracleForbiddenError")

    warn_events: list[Any] = []
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        validate_no_ai_oracle(
            secret_prompt, entrypoint="ai.read", mode="warn", on_violation=warn_events.append
        )
    assert len(warn_events) == 1
    assert caught
    _assert_no_canaries(warn_events[0].model_dump_json(), label="OracleGuardEvent warn")
    _assert_no_canaries(str(caught[0].message), label="OracleGuard warning")


# ---------------------------------------------------------------------------
# Slice A4: 6 residual all-sinks redaction leaks
# ---------------------------------------------------------------------------


def test_a4_sync_playwright_driver_redacts_execute_action_errors() -> None:
    from reinwright.core.driver import PlaywrightDriver

    class _BoomPage:
        url = "https://app.example.test/"
        viewport_size = {"width": 800, "height": 600}

        def is_closed(self) -> bool:
            return False

        def goto(self, *_args: Any, **_kwargs: Any) -> None:
            raise RuntimeError(f"Navigation failed for {CANARY_BLOB}")

        def screenshot(self, **_kwargs: Any) -> bytes:
            return b""

    driver = PlaywrightDriver(_BoomPage(), include_screenshots=False)
    outcome = driver.execute_action(
        AgentAction(action=ActionType.NAVIGATE, url="https://app.example.test/next"),
        [],
    )
    assert outcome.success is False
    assert outcome.error is not None
    _assert_no_canaries(outcome.error, label="sync PlaywrightDriver.execute_action error")


def test_a4_unlabeled_password_input_masks_and_mask_sensitive_false_cannot_disable() -> None:
    import tempfile
    from pathlib import Path

    from reinwright.core._driver_common import resolve_action_target
    from reinwright.reporter._sanitize import _sanitize_evidence_for_disk
    from reinwright.reporter.html_report import render_html_report
    from reinwright.reporter.summary import save_evidence_jsonl

    pw_secret = "Hunter2NotInLabel!"
    mark = ElementMark(
        mark_id=7,
        tag="input",
        input_type="password",
        name="f2",
        selector="input[name='f2']",
        bbox=BoundingBox(x=10, y=10, width=100, height=30),
    )
    _, _, _, target_desc, err = resolve_action_target(
        AgentAction(action=ActionType.FILL, mark_id=7, text=pw_secret),
        [mark],
    )
    assert err is None
    assert 'type="password"' in target_desc

    ev = TestEvidence(
        test_name=f"test_pw_api_key={CANARY_API_KEY}",
        status=TestStatus.FAILED,
        metadata={"mask_sensitive": False, "api_token": CANARY_OPENAI},
        console_errors=[f"console {CANARY_BLOB}"],
        steps=[
            StepRecord(
                step_index=1,
                goal="Complete step 2",
                url_before=f"https://app.example.test/?api_key={CANARY_API_KEY}",
                action=AgentAction(action=ActionType.FILL, mark_id=7, text=pw_secret, reason="fill"),
                outcome=ActionOutcome(success=True, target_description=target_desc),
            )
        ],
    )
    sanitized = _sanitize_evidence_for_disk(ev)
    assert sanitized.steps[0].action.text == "[REDACTED]"
    assert pw_secret not in sanitized.model_dump_json()
    _assert_no_canaries(sanitized.model_dump_json(), label="_sanitize_evidence_for_disk")

    html_out = render_html_report([ev])
    assert pw_secret not in html_out
    _assert_no_canaries(html_out, label="HTML report with mask_sensitive=False")

    with tempfile.TemporaryDirectory() as tmp:
        jsonl_path = Path(tmp) / "ev.jsonl"
        save_evidence_jsonl([ev], jsonl_path)
        jsonl_text = jsonl_path.read_text(encoding="utf-8")
    assert pw_secret not in jsonl_text
    _assert_no_canaries(jsonl_text, label="JSONL report with mask_sensitive=False")


def test_a4_multipart_text_json_env_and_cookie_digest_inline_redaction() -> None:
    from reinwright.redaction import redact_body

    env_payload = (
        "--b99\r\n"
        'Content-Disposition: form-data; name="envfile"; filename=".env"\r\n'
        "Content-Type: text/plain\r\n\r\n"
        f"API_KEY={CANARY_API_KEY}\nPIN=9876\nCVV=321\r\n"
        "--b99\r\n"
        'Content-Disposition: form-data; name="cfg"; filename="config.json"\r\n'
        "Content-Type: application/json\r\n\r\n"
        f'{{"password": "{CANARY_DB_PASS}", "pin": 9876, "cvv": 321}}\r\n'
        "--b99--\r\n"
    )
    red_mp = redact_body(env_payload)
    assert CANARY_API_KEY not in red_mp
    assert CANARY_DB_PASS not in red_mp
    assert "9876" not in red_mp
    assert "321" not in red_mp

    inline_hdrs = (
        f"Cookie: sid={CANARY_SESSION_ID}; theme=dark\n"
        f"Set-Cookie: auth={CANARY_JWT}; HttpOnly; Path=/\n"
        f'Authorization: Digest username="admin", nonce="{CANARY_API_KEY}", response="deadbeef1234"'
    )
    red_inline = redact_inline_secrets(inline_hdrs)
    for needle in (CANARY_SESSION_ID, CANARY_JWT, CANARY_API_KEY, "deadbeef1234"):
        assert needle not in red_inline, f"{needle!r} leaked in: {red_inline!r}"


def test_a4_residual_sinks_fingerprint_cache_frame_parser_graphql_percent_csp_webhook_notes() -> None:
    from reinwright.audits.security import audit_security_headers
    from reinwright.core.compiler import _format_frame_selector, _parse_action_dict
    from reinwright.core.replay_cache import element_fingerprint, sanitize_test_name
    from reinwright.harness._webhook_oracle import expect_webhook
    from reinwright.harness.evaluator import _format_exc_chain
    from reinwright.harness.invariants._common import _maybe_redact_value
    from reinwright.harness.invariants.network import check_network_invariants

    fp = element_fingerprint(
        ElementMark(
            mark_id=1,
            tag="input",
            name=f"field {CANARY_OPENAI}",
            text=f"token={CANARY_API_KEY}",
            placeholder=f"db={CANARY_DB_URI}",
            aria_label=f"jwt={CANARY_JWT}",
            selector=f'input[data-url="https://x.test/?api_key={CANARY_API_KEY}"]',
            context=f"ctx https://x.test/?session_id={CANARY_SESSION_ID}",
            bbox=BoundingBox(x=0, y=0, width=10, height=10),
        )
    )
    _assert_no_canaries(json.dumps(fp), label="element_fingerprint")

    cache_stem = sanitize_test_name(
        f"test_login_{CANARY_OPENAI}_{CANARY_API_KEY}", include_hash=True
    )
    _assert_no_canaries(cache_stem, label="sanitize_test_name")

    frame_sel = _format_frame_selector(f"https://admin:{CANARY_DB_PASS}@embed.example.com/")
    assert frame_sel is not None
    assert CANARY_DB_PASS not in frame_sel
    assert "admin" not in frame_sel
    assert "embed.example.com" in frame_sel

    with pytest.raises(ValueError) as parse_exc:
        _parse_action_dict({"action": "bogus", "reason": CANARY_BLOB})
    _assert_no_canaries(str(parse_exc.value), label="_parse_action_dict error")

    red_gql = _maybe_redact_value(
        {"extensions": {"password": CANARY_DB_PASS, "pin": 9876}}, redact=True
    )
    assert CANARY_DB_PASS not in json.dumps(red_gql)
    assert "9876" not in json.dumps(red_gql)

    violations: list[InvariantViolation] = []
    check_network_invariants(
        invariants=InvariantConfig(no_5xx=True, no_secret_leaks=False),
        network_records=[],
        checked_network=[
            NetworkRecord(
                method="GET",
                url=f"https://x.test/?%61pi_key={CANARY_API_KEY}",
                status=500,
            )
        ],
        network_rules=[],
        steps=[],
        current_url="",
        redact_secrets=True,
        violations=violations,
    )
    assert violations
    _assert_no_canaries(violations[0].model_dump_json(), label="invariants/network percent-encoded")

    _, hdr_findings = audit_security_headers(
        {
            "content-security-policy": (
                f"default-src 'self' 'unsafe-inline'; report-uri https://x.test/?api_key={CANARY_API_KEY}"
            )
        },
        url="https://x.test/",
    )
    csp_findings = [f for f in hdr_findings if "content-security-policy" in f.rule_id]
    assert csp_findings
    _assert_no_canaries(csp_findings[0].model_dump_json(), label="audit_security_headers CSP")

    wh_res = expect_webhook([], f"/hook?api_key={CANARY_API_KEY}")
    assert wh_res.passed is False
    _assert_no_canaries(wh_res.model_dump_json(), label="expect_webhook path_pattern")

    note_exc = RuntimeError("outer failure")
    note_exc.add_note(f"secret note: {CANARY_BLOB}")
    _assert_no_canaries(_format_exc_chain(note_exc), label="_format_exc_chain __notes__")


def test_a4_assertion_harness_record_methods_redact_at_ingestion() -> None:
    harness = AssertionHarness(test_name="ingestion_redaction")
    harness.record_network(
        NetworkRecord(
            method="POST",
            url=f"https://api.example.test/pay?api_key={CANARY_API_KEY}&%74oken={CANARY_OPENAI}",
            status=200,
            request_headers={"Referer": CANARY_HEADERS["Referer"]},
            response_headers={"Set-Cookie": f"sid={CANARY_SESSION_ID}; HttpOnly"},
            request_body={"password": CANARY_DB_PASS, "pin": 9876},
            response_body={"jwt": CANARY_JWT},
            failure_text=f"failed {CANARY_BLOB}",
            graphql_operation=f"op?api_key={CANARY_API_KEY}",
            trace_id=f"tr?session_id={CANARY_SESSION_ID}",
        )
    )
    harness.record_console_error(f"console {CANARY_BLOB}")
    harness.record_page_error(f"page {CANARY_BLOB}")
    harness.record_assertion(
        f"assert api_key={CANARY_API_KEY}",
        False,
        message=f"msg {CANARY_BLOB}",
        expected={"password": CANARY_DB_PASS},
        actual={"token": CANARY_OPENAI},
    )

    rec = harness.network_records[0]
    _assert_no_canaries(rec.model_dump_json(), label="record_network ingested")
    assert "9876" not in rec.model_dump_json()
    # In-memory raw snapshot remains intact for deterministic contract verification
    assert CANARY_API_KEY in rec.unredacted_record().url
    _assert_no_canaries(json.dumps(harness._console_errors), label="record_console_error ingested")
    _assert_no_canaries(json.dumps(harness._page_errors), label="record_page_error ingested")
    _assert_no_canaries(harness._assertions[0].model_dump_json(), label="record_assertion ingested")


def test_a4_r1_ingestion_redaction_preserves_secret_leak_detection() -> None:
    # (a) Console and page errors are redacted publicly yet still fail no_secret_leaks & audit_security
    harness = AssertionHarness(test_name="secret_leak_detection_preserved")
    harness.invariants(no_secret_leaks=True, no_console_errors=False, no_page_errors=False)
    ant_key = "sk-" + "ant-api03-ABCDEF1234567890abcdef"
    db_err = "postgres://admin:SuperSecretPass!@db.example.com/app"
    harness.record_console_error(f"Oops leaked key {ant_key}")
    harness.record_page_error(f"Crash with {db_err}")

    assert ant_key not in json.dumps(harness.console_errors)
    assert "SuperSecretPass!" not in json.dumps(harness.page_errors)
    ev = harness.build_evidence()
    assert ant_key not in ev.model_dump_json()
    assert "SuperSecretPass!" not in ev.model_dump_json()

    sec_rep = harness.audit_security(check_headers=False, check_cookies=False, check_secrets=True)
    assert sec_rep.passed is False
    assert any(f.rule_id == "secret-anthropic-key" for f in sec_rep.findings)
    assert any(f.rule_id == "secret-url-userinfo" for f in sec_rep.findings)
    assert ant_key not in sec_rep.model_dump_json()
    assert "SuperSecretPass!" not in sec_rep.model_dump_json()

    ver_rep = harness.evaluate()
    assert ver_rep.passed is False
    assert any(v.rule == "no_secret_leaks" for v in ver_rep.invariant_violations)
    assert ant_key not in ver_rep.model_dump_json()
    assert "SuperSecretPass!" not in ver_rep.model_dump_json()

    # (b) Partial _raw_snapshot (only url) must not discard unredacted response_body
    partial_rec = NetworkRecord(
        method="GET",
        url=f"https://api.example.test/profile?api_key={CANARY_API_KEY}",
        status=200,
        response_body={"leaked_key": CANARY_OPENAI},
    ).with_raw_snapshot(url=f"https://api.example.test/profile?api_key={CANARY_API_KEY}")
    h_partial = AssertionHarness(test_name="partial_raw_snapshot")
    h_partial.record_network(partial_rec)
    assert CANARY_OPENAI not in h_partial.network_records[0].model_dump_json()
    partial_sec = h_partial.audit_security(
        check_headers=False, check_cookies=False, check_secrets=True
    )
    assert partial_sec.passed is False
    assert any(f.rule_id == "secret-openai-key" for f in partial_sec.findings)

    # (c) Non-standard header secret is redacted on record yet caught by audit_security(check_secrets=True)
    h_hdr = AssertionHarness(test_name="nonstandard_header_secret")
    h_hdr.record_network(
        NetworkRecord(
            method="GET",
            url="https://api.example.test/info",
            status=200,
            response_headers={"X-Debug-Info": f"Bearer {CANARY_JWT}"},
        )
    )
    assert CANARY_JWT not in h_hdr.network_records[0].response_headers["X-Debug-Info"]
    hdr_sec = h_hdr.audit_security(check_headers=False, check_cookies=False, check_secrets=True)
    assert hdr_sec.passed is False
    assert any("jwt" in f.rule_id or "bearer" in f.rule_id for f in hdr_sec.findings)
    assert CANARY_JWT not in hdr_sec.model_dump_json()


def test_a4_r1_cookie_and_digest_json_dict_and_x_set_cookie_redaction() -> None:
    json_cookie = '{"note": "Set-Cookie: sid=SECRET123"}'
    red_jc = redact_inline_secrets(json_cookie)
    assert "SECRET123" not in red_jc
    assert json.loads(red_jc) == {"note": "Set-Cookie: [REDACTED]"}

    dict_cookie = "headers={'Cookie': 'sid=secret123'}"
    red_dc = redact_inline_secrets(dict_cookie)
    assert "secret123" not in red_dc
    assert red_dc == "headers={'Cookie': '[REDACTED]'}"

    x_sc = "X-Set-Cookie: sid=abc123"
    red_xsc = redact_inline_secrets(x_sc)
    assert "abc123" not in red_xsc
    assert red_xsc == "X-Set-Cookie: [REDACTED]"

    json_digest = '{"Authorization": "Digest username=\\"a\\", response=\\"secret123\\"", "Accept": "*/*"}'
    red_jd = redact_inline_secrets(json_digest)
    assert "secret123" not in red_jd
    parsed_jd = json.loads(red_jd)
    assert parsed_jd["Accept"] == "*/*"
    assert parsed_jd["Authorization"] == "[REDACTED]"


# ---------------------------------------------------------------------------
# Final review regression tests (Phase A fix wave)
# ---------------------------------------------------------------------------


def test_final_review_replay_cache_redacts_test_name_on_disk(tmp_path: Any) -> None:
    from reinwright.core.replay_cache import ReplayCacheStore

    store = ReplayCacheStore(tmp_path / ".reinwright-cache")
    secret_test_name = (
        f"tests/test_auth.py::test_login[{CANARY_OPENAI}-"
        f"https://app.example.test/?api_key={CANARY_API_KEY}&session_id={CANARY_SESSION_ID}-"
        f"{CANARY_DB_URI}-{CANARY_JWT}]"
    )
    action_path = store.put_action(
        secret_test_name,
        "step_1",
        AgentAction(action=ActionType.CLICK, mark_id=1, reason="safe click"),
    )
    _assert_no_canaries(action_path.name, label="put_action filename")
    action_disk = action_path.read_text(encoding="utf-8")
    _assert_no_canaries(action_disk, label="put_action disk JSON")
    assert json.loads(action_disk)["test_name"] != secret_test_name

    extraction_path = store.put_extraction(
        secret_test_name,
        "total_price",
        {"selector": "#total", "kind": "text"},
    )
    extraction_disk = extraction_path.read_text(encoding="utf-8")
    _assert_no_canaries(extraction_disk, label="put_extraction disk JSON")
    assert json.loads(extraction_disk)["test_name"] != secret_test_name


def test_final_review_zero_trust_dropin_redacts_and_fails_closed() -> None:
    from reinwright.harness.plugin.dropin import _attach_zero_trust_page_bridge

    class _SyncEventPage:
        def __init__(self) -> None:
            self.url = "https://app.example.test/"
            self._handlers: dict[str, list[Any]] = {}

        def on(self, event: str, handler: Any) -> None:
            self._handlers.setdefault(event, []).append(handler)

        def off(self, event: str, handler: Any) -> None:
            if event in self._handlers and handler in self._handlers[event]:
                self._handlers[event].remove(handler)

        def evaluate(self, _js: str) -> dict[str, str]:
            return {}

        def emit(self, event: str, payload: Any) -> None:
            for handler in list(self._handlers.get(event, ())):
                handler(payload)

    class _FakeConsoleMsg:
        def __init__(self, text: str) -> None:
            self.type = "error"
            self._text = text

        def text(self) -> str:
            return self._text

    # (a) Console OpenAI key + page error secret recorded on a drop-in zero-trust harness
    h_console = AssertionHarness(test_name="zt_dropin_console")
    page_c = _SyncEventPage()
    _attach_zero_trust_page_bridge(page_c, h_console)
    assert not getattr(h_console, "_reinwright_zt_redaction_wrapped", False)
    h_console.invariants(no_secret_leaks=True, no_console_errors=False, no_page_errors=False)
    h_console.record_console_error(f"Leaked {CANARY_OPENAI}")
    h_console.record_page_error(f"Crash {CANARY_DB_URI}")
    page_c.emit("console", _FakeConsoleMsg(f"Bridge {CANARY_JWT}"))
    page_c.emit("pageerror", RuntimeError(f"BridgeErr {CANARY_OPENAI}"))

    assert CANARY_OPENAI not in json.dumps(h_console.console_errors)
    assert CANARY_JWT not in json.dumps(h_console.console_errors)
    assert CANARY_DB_PASS not in json.dumps(h_console.page_errors)
    assert CANARY_OPENAI not in json.dumps(h_console.page_errors)
    rep_c = h_console.evaluate()
    assert rep_c.passed is False
    assert any(v.rule == "no_secret_leaks" for v in rep_c.invariant_violations)
    _assert_no_canaries(rep_c.model_dump_json(), label="zt dropin console evaluate")
    sec_c = h_console.audit_security(check_headers=False, check_cookies=False, check_secrets=True)
    assert sec_c.passed is False
    _assert_no_canaries(sec_c.model_dump_json(), label="zt dropin console audit_security")

    # (b) Query-param api_key NetworkRecord
    h_net = AssertionHarness(test_name="zt_dropin_network")
    page_n = _SyncEventPage()
    _attach_zero_trust_page_bridge(page_n, h_net)
    h_net.invariants(no_secret_leaks=True)
    h_net.record_network(
        NetworkRecord(
            method="GET",
            url=f"https://app.example.test/api/profile?api_key={CANARY_API_KEY}",
            status=200,
        )
    )
    assert CANARY_API_KEY not in h_net.network_records[0].url
    rep_n = h_net.evaluate()
    assert rep_n.passed is False
    assert any(v.rule == "no_secret_leaks" for v in rep_n.invariant_violations)
    _assert_no_canaries(rep_n.model_dump_json(), label="zt dropin network evaluate")
    sec_n = h_net.audit_security(check_headers=False, check_cookies=False, check_secrets=True)
    assert sec_n.passed is False
    _assert_no_canaries(sec_n.model_dump_json(), label="zt dropin network audit_security")


def test_final_review_multipart_octet_stream_redacts_creds_preserves_binary() -> None:
    from reinwright.redaction import redact_body

    raw_key_body = (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "SUPER_SECRET_KEY_MATERIAL\n"
        "-----END OPENSSH PRIVATE KEY-----"
    )
    octet_creds = (
        "--b42\r\n"
        'Content-Disposition: form-data; name="keyfile"; filename="id_rsa"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
        f"{raw_key_body}\r\n"
        "--b42\r\n"
        'Content-Disposition: form-data; name="rcfile"; filename=".envrc"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
        f"export API_KEY={CANARY_API_KEY}\r\n"
        "--b42\r\n"
        'Content-Disposition: form-data; name="mystery"; filename="blob.bin"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
        f"SECRET_TOKEN={CANARY_OPENAI}\r\n"
        "--b42--\r\n"
    )
    red_creds = redact_body(octet_creds)
    assert "SUPER_SECRET_KEY_MATERIAL" not in red_creds
    assert CANARY_API_KEY not in red_creds
    assert CANARY_OPENAI not in red_creds

    png_bytes = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe"
    opaque_bin = "\x00\xff\xfe\x80\x81BINARYPAYLOAD"
    binary_mp = (
        "--b42\r\n"
        'Content-Disposition: form-data; name="img"; filename="photo.png"\r\n'
        "Content-Type: image/png\r\n\r\n"
        f"{png_bytes}\r\n"
        "--b42\r\n"
        'Content-Disposition: form-data; name="raw"; filename="data.bin"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
        f"{opaque_bin}\r\n"
        "--b42--\r\n"
    )
    red_bin = redact_body(binary_mp)
    assert png_bytes in red_bin
    assert opaque_bin in red_bin


def test_final_review_async_body_capture_not_orphaned_on_redaction_clone() -> None:
    from reinwright.core.async_driver import AsyncPlaywrightDriver
    from reinwright.harness.async_playwright_bridge import attach_async_playwright_page

    gql_secret_op = f"Op_sk-proj-{CANARY_OPENAI_MID}abcd1234"
    gql_req_body = json.dumps(
        {
            "operationName": gql_secret_op,
            "query": f"query {gql_secret_op} {{ viewer {{ id }} }}",
        }
    )
    gql_resp_body = json.dumps(
        {"errors": [{"message": f"boom api_key={CANARY_API_KEY} {CANARY_OPENAI}"}]}
    )

    class _FakeAsyncReq:
        url = "https://app.example.test/graphql"
        method = "POST"
        resource_type = "fetch"
        headers = {"content-type": "application/json"}
        post_data = gql_req_body

    class _FakeAsyncResp:
        def __init__(self) -> None:
            self.url = "https://app.example.test/graphql"
            self.status = 200
            self.headers = {"content-type": "application/json"}
            self.request = _FakeAsyncReq()
            self.text_calls = 0

        async def text(self) -> str:
            self.text_calls += 1
            await asyncio.sleep(0)
            return gql_resp_body

    class _FakeAsyncEventPage:
        url = "https://app.example.test/"

        def __init__(self) -> None:
            self._handlers: dict[str, list[Any]] = {}

        def on(self, event: str, handler: Any) -> None:
            self._handlers.setdefault(event, []).append(handler)

        def off(self, event: str, handler: Any) -> None:
            if event in self._handlers and handler in self._handlers[event]:
                self._handlers[event].remove(handler)

        def evaluate(self, _js: str) -> dict[str, str]:
            return {}

        def emit(self, event: str, payload: Any) -> None:
            for handler in list(self._handlers.get(event, ())):
                handler(payload)

    class _CloningHarness(AssertionHarness):
        def record_network(self, record: NetworkRecord) -> NetworkRecord:
            # Force a clone even when all fields are already redacted.
            cloned = record.model_copy(deep=True)
            cloned._raw_snapshot = getattr(record, "_raw_snapshot", None)
            return super().record_network(cloned)

    async def _run() -> None:
        # 1. AsyncPlaywrightZeroTrustBridge path
        page1 = _FakeAsyncEventPage()
        h1 = _CloningHarness(test_name="async_bridge_clone")
        h1.invariants(no_graphql_errors=True, no_secret_leaks=True)
        bridge = attach_async_playwright_page(page1, h1, default_invariants=False)
        resp1 = _FakeAsyncResp()
        page1.emit("response", resp1)
        await bridge.adrain(timeout_s=1.0)
        bridge.detach()

        assert resp1.text_calls == 1
        rec1 = h1.network_records[0]
        assert rec1.response_body is not None
        assert gql_secret_op not in str(rec1.graphql_operation)
        assert CANARY_API_KEY not in json.dumps(rec1.response_body)
        assert CANARY_OPENAI not in json.dumps(rec1.response_body)
        rep1 = h1.evaluate()
        assert rep1.passed is False
        rules1 = {v.rule for v in rep1.invariant_violations}
        assert "no_graphql_errors" in rules1
        assert "no_secret_leaks" in rules1
        _assert_no_canaries(rep1.model_dump_json(), label="async bridge clone evaluate")

        # 2. AsyncPlaywrightDriver path
        page2 = _FakeAsyncEventPage()
        h2 = _CloningHarness(test_name="async_driver_clone")
        h2.invariants(no_graphql_errors=True, no_secret_leaks=True)
        drv = AsyncPlaywrightDriver(page2)
        drv.attach_observer(on_network=h2.record_network)
        resp2 = _FakeAsyncResp()
        drv._handle_response(resp2)
        await drv.adrain(timeout_s=1.0)
        drv.detach_listeners()

        assert resp2.text_calls == 1
        rec2 = h2.network_records[0]
        assert rec2.response_body is not None
        assert gql_secret_op not in str(rec2.graphql_operation)
        assert CANARY_API_KEY not in json.dumps(rec2.response_body)
        assert CANARY_OPENAI not in json.dumps(rec2.response_body)
        rep2 = h2.evaluate()
        assert rep2.passed is False
        rules2 = {v.rule for v in rep2.invariant_violations}
        assert "no_graphql_errors" in rules2
        assert "no_secret_leaks" in rules2
        _assert_no_canaries(rep2.model_dump_json(), label="async driver clone evaluate")

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Phase A2 Task 2: ReDoS, Python 3.12 safe_urlsplit, multipart, cache, exceptions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        ("json_kv", '"' + "password" * 6000 + "x"),
        ("inline_kv", "password" * 6000 + " "),
        ("pem_unclosed", "-----BEGIN PRIVATE KEY----- " * 2000),
        ("pem_unclosed_then_end", "-----BEGIN PRIVATE KEY----- " * 2000 + "-----END PRIVATE KEY-----"),
    ],
)
def test_task2_redact_inline_secrets_linear_time_no_redos(label: str, payload: str) -> None:
    import time

    t0 = time.perf_counter()
    redact_inline_secrets(payload)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 100.0, f"ReDoS regression on {label}: {elapsed_ms:.1f} ms"


def test_task2_safe_urlsplit_and_all_url_consumers() -> None:
    from reinwright.core.compiler import _rewrite_url
    from reinwright.core.loop_guard import _normalize_url_for_loop
    from reinwright.harness.invariants.network import _is_domain_allowed
    from reinwright.redaction import safe_urlsplit

    cases = [
        ("https://[REDACTED]:[REDACTED]@example.com/api", "https", "example.com", None, "/api"),
        ("https://:[REDACTED]@cache.example:6379/0", "https", "cache.example", 6379, "/0"),
        ("https://[REDACTED]:[REDACTED]@[::1]:8443/v1", "https", "::1", 8443, "/v1"),
        ("//[REDACTED]:[REDACTED]@host/x", "", "host", None, "/x"),
    ]
    for raw, exp_scheme, exp_host, exp_port, exp_path in cases:
        parsed = safe_urlsplit(raw)
        assert parsed.scheme == exp_scheme
        assert parsed.hostname == exp_host
        assert parsed.port == exp_port
        assert parsed.path == exp_path

    preserved = safe_urlsplit("https://example.com/[REDACTED]?k=[REDACTED]#[REDACTED]")
    assert preserved.path == "/[REDACTED]"
    assert preserved.query == "k=[REDACTED]"
    assert preserved.fragment == "[REDACTED]"

    # redact_url wire output remains unchanged
    from reinwright.redaction import redact_url

    assert redact_url("https://user:pass@example.com/api") == (
        "https://[REDACTED]:[REDACTED]@example.com/api"
    )
    assert redact_url("https://[REDACTED]:[REDACTED]@example.com/api") == (
        "https://[REDACTED]:[REDACTED]@example.com/api"
    )

    # AssertionHarness evaluate() + audit_security() with userinfo URL
    h = AssertionHarness(test_name="py312_urlsplit")
    h.invariants(https_only=True, allowed_domains=["example.com"])
    h.record_network(NetworkRecord(method="GET", url="https://user:pass@example.com/api", status=200))
    assert h.evaluate().passed is True

    # file:// scheme with allowed hostname MUST be rejected
    assert _is_domain_allowed("file://example.com/etc/passwd", ["example.com"]) is False
    assert _is_domain_allowed("https://[REDACTED]:[REDACTED]@example.com/api", ["example.com"]) is True

    # UpstreamRequest, compiler._rewrite_url, loop_guard._normalize_url_for_loop
    req = UpstreamRequest(method="GET", path="http://user:pass@host/x?api_key=abc")
    assert req.path == "/x"
    assert req.query == "api_key=[REDACTED]"
    assert (
        _rewrite_url("https://[REDACTED]:[REDACTED]@old.test/items?a=1", "https://new.test")
        == "https://new.test/items?a=1"
    )
    assert "app.test/items" in _normalize_url_for_loop(
        "https://[REDACTED]:[REDACTED]@app.test/items?utm_source=x"
    )


def test_task2_multipart_blobs_nested_and_rfc5987_name_star() -> None:
    from reinwright.redaction import redact_body

    tokens = [
        "ghp_" + "A1b2C3d4E5f6G7h8I9j0",
        "github_pat_" + "1234567890abcdefghijKL",
        "xoxb-" + "123456789012-abcdef123456",
        "AIza" + "SyD1234567890abcdefghijklmnopqrstuv",
        "sk_" + "live_51AbCdEfGhIjKlMnOp",
        "rk_" + "test_51AbCdEfGhIjKlMnOp",
        "pk_" + "live_51AbCdEfGhIjKlMnOp",
        "postgres://admin:BlobPw99!@db.internal:5432/app",
    ]
    for tok in tokens:
        raw = (
            b"--bnd\r\n"
            b'Content-Disposition: form-data; name="file"; filename="data.bin"\r\n'
            b"Content-Type: application/octet-stream\r\n\r\n"
            b"\xff\xfe" + tok.encode("ascii") + b"\x80\r\n--bnd--\r\n"
        )
        scrubbed = redact_body(raw)
        assert isinstance(scrubbed, bytes)
        assert tok.encode("ascii") not in scrubbed
        assert b"BlobPw99!" not in scrubbed
        assert b"[REDACTED]" in scrubbed

    # Nested multipart/mixed + RFC 5987 name*=
    nested = (
        b"--outer\r\n"
        b'Content-Disposition: form-data; name="bundle"\r\n'
        b"Content-Type: multipart/mixed; boundary=inner\r\n\r\n"
        b"--inner\r\n"
        b"Content-Disposition: form-data; name*=utf-8''%70assword\r\n\r\n"
        b"NestedSecretVal777\r\n"
        b"--inner--\r\n"
        b"--outer--\r\n"
    )
    red_nested = redact_body(nested)
    assert b"NestedSecretVal777" not in red_nested
    assert b"[REDACTED]" in red_nested

    # Excessive nesting depth (>4) fails closed with [REDACTED] (even for sensitive fields)
    deep = (
        b"--b6\r\n"
        b'Content-Disposition: form-data; name="password"\r\n\r\n'
        b"DeepFieldPw999\r\n"
        b"--b6--\r\n"
    )
    for idx in range(5, 0, -1):
        bname = f"b{idx}".encode()
        deep = (
            b"--" + bname + b"\r\n"
            b'Content-Disposition: form-data; name="wrap"\r\n'
            b"Content-Type: multipart/mixed; boundary=b" + str(idx + 1).encode() + b"\r\n\r\n"
            + deep
            + b"\r\n--" + bname + b"--\r\n"
        )
    red_deep = redact_body(deep)
    assert b"DeepFieldPw999" not in red_deep
    assert b"[REDACTED]" in red_deep


def test_task2_replay_cache_file_paths_and_put_extraction_redacted(tmp_path: Any) -> None:
    from reinwright.core.replay_cache import ReplayCacheStore

    action = AgentAction(
        action=ActionType.UPLOAD_FILE,
        mark_id=1,
        file_paths=[f"/tmp/upload_{CANARY_OPENAI}.txt", f"https://u:{CANARY_DB_PASS}@h/f.csv"],
        reason="upload",
    )
    sanitized, _meta = sanitize_action_for_cache(action)
    assert sanitized.file_paths is not None
    _assert_no_canaries(" ".join(sanitized.file_paths), label="sanitize_action_for_cache.file_paths")

    store = ReplayCacheStore(tmp_path / "cache")
    gh_tok = "ghp_" + "1234567890abcdefghijklmnop"
    cache_path = store.put_extraction(
        "test_extract_secret",
        "k1",
        {
            "version": 2,
            "password": "Hunter2!",
            "fields": {
                "csrf_token": {
                    "kind": "str",
                    "dom": {"selector": '[data-token="promo"]'},
                },
                "x": {
                    "kind": "str",
                    "dom": {"selector": f'[data-tok="Bearer {gh_tok}"]'},
                },
            },
            "nested": [{"url": f"https://u:{CANARY_DB_PASS}@h/x?api_key={CANARY_API_KEY}"}],
        },
    )
    raw_disk = cache_path.read_text(encoding="utf-8")
    assert "Hunter2!" not in raw_disk
    assert gh_tok not in raw_disk
    _assert_no_canaries(raw_disk, label="put_extraction on disk")
    loaded = store.get_extraction("test_extract_secret", "k1")
    assert loaded is not None
    assert loaded["password"] == "[REDACTED]"
    assert loaded["fields"]["csrf_token"] == {
        "kind": "str",
        "dom": {"selector": '[data-token="promo"]'},
    }
    assert gh_tok not in loaded["fields"]["x"]["dom"]["selector"]

    # End-to-end: synthesize -> put_extraction -> get_extraction -> execute_extraction_recipe
    from reinwright.core.extraction_recipes import (
        execute_extraction_recipe,
        synthesize_extraction_recipe,
    )
    from reinwright.types import PageSnapshot

    snap = PageSnapshot(
        url="https://shop.example.test/cart",
        title="Cart",
        text_excerpt="Total: $42.50\nItems: 3",
    )
    synthesized = synthesize_extraction_recipe(
        validated_serializable={"total": 42.5, "items": 3},
        wrapped=False,
        page=None,
        snapshot=snap,
    )
    assert synthesized is not None
    synthesized["fields"]["items"]["dom"] = {
        "selector": '[data-token="count"]',
        "anchor": {
            "container_selector": '[data-token="box"]',
            "relative_selector": '[data-token="row"]',
        },
    }
    synthesized["fields"]["ref_url"] = {
        "kind": "str",
        "text": {"prefix": "Total: https://user:pass@example.com/?api_key=secret123"},
    }
    store.put_extraction("test_recipe_roundtrip", "cart", synthesized)
    reloaded = store.get_extraction("test_recipe_roundtrip", "cart")
    assert reloaded is not None
    assert reloaded["fields"]["items"]["dom"]["anchor"]["container_selector"] == '[data-token="box"]'
    assert reloaded["fields"]["items"]["dom"]["anchor"]["relative_selector"] == '[data-token="row"]'
    ref_prefix = reloaded["fields"]["ref_url"]["text"]["prefix"]
    assert ref_prefix.startswith("Total: ")
    assert "pass" not in ref_prefix
    assert "secret123" not in ref_prefix
    reloaded["fields"].pop("ref_url")
    replayed = execute_extraction_recipe(reloaded, page=None, snapshot=snap)
    assert replayed == {"total": 42.5, "items": 3}


def test_task2_underscore_tokens_custom_auth_exceptions_denylist_and_trace_href(
    tmp_path: Any,
) -> None:
    from reinwright.core._agent_core import _BaseAIDriver
    from reinwright.core._driver_security import _is_sensitive_default_upload_path
    from reinwright.exceptions import (
        ActionExecutionError,
        GoalTimeoutError,
        MaxStepsExceededError,
    )

    gh = "ghp_" + "1234567890abcdefghijklmnop"
    aws = "AKIA" + "IOSFODNN7EXAMPLE"
    ant = "sk-ant-" + "api03-1234567890abcdef"
    for prefixed in (f"opt_{gh}", f"key_{aws}", f"my_{ant}"):
        red = redact_inline_secrets(prefixed)
        for raw in (gh, aws, ant):
            assert raw not in red

    for header_line in (
        "Authorization: CustomScheme MySecretVal999",
        "Authorization: AWS4-HMAC-SHA256 Credential=AKIA123/us-east-1/s3/aws4_request, Signature=deadbeef",
        "Authorization: Negotiate YIIVeryLongSecretToken",
        "Authorization: NTLM TlRMTVNTUAABAAAAB4IIog",
        'Authorization: OAuth oauth_token="OAuthSecret888"',
    ):
        red_auth = redact_inline_secrets(header_line)
        for leak in ("MySecretVal999", "deadbeef", "YIIVeryLongSecretToken", "TlRMTVNTUAABAAAAB4IIog", "OAuthSecret888"):
            assert leak not in red_auth

    mixed_bearer = "Authorization: Bearer tokSecret12345 status=ok"
    red_mixed = redact_inline_secrets(mixed_bearer)
    assert "Bearer [REDACTED]" in red_mixed
    assert "status=ok" in red_mixed
    assert "tokSecret12345" not in red_mixed

    # AUTH_DIGEST_RE: no cross-line bleed, no trailing-quote leak in mask_inline_secrets, no prose FP
    from reinwright.redaction import INLINE_KV_SECRET_RE, JSON_SECRET_KV_RE, mask_inline_secrets

    assert (
        redact_inline_secrets("Authorization: Negotiate\nX-Public: hello")
        == "Authorization: Negotiate\nX-Public: hello"
    )
    masked_digest = mask_inline_secrets(
        'Authorization: Digest username="u", response="secret123"\nNext: safe'
    )
    assert "secret123" not in masked_digest
    assert 'us***3"' not in masked_digest
    assert masked_digest == "Authorization: Digest [REDACTED]\nNext: safe"
    assert (
        redact_inline_secrets("Note: authorization: please check docs")
        == "Note: authorization: please check docs"
    )
    assert (
        redact_inline_secrets("Authorization: CustomScheme MySecretVal999")
        == "Authorization: CustomScheme [REDACTED]"
    )

    # Publicly exported JSON_SECRET_KV_RE and INLINE_KV_SECRET_RE still filter to sensitive keys and stay linear
    import time

    assert JSON_SECRET_KV_RE.search('{"name": "alice"}') is None
    assert JSON_SECRET_KV_RE.search('{"password": "secret"}') is not None
    assert INLINE_KV_SECRET_RE.search("status=open") is None
    assert INLINE_KV_SECRET_RE.search("password=secret") is not None
    for pat, adv in (
        (JSON_SECRET_KV_RE, '"' + "password" * 6000 + "x"),
        (INLINE_KV_SECRET_RE, "password" * 6000 + " "),
    ):
        t0 = time.perf_counter()
        pat.search(adv)
        assert (time.perf_counter() - t0) * 1000.0 < 100.0

    # Agent exceptions redact goal / reason unconditionally
    e1 = MaxStepsExceededError(f"Login {CANARY_BLOB}", 5)
    e2 = GoalTimeoutError(f"Checkout {CANARY_BLOB}", 10.0)
    e3 = ActionExecutionError(f"Failed {CANARY_BLOB}")
    for exc in (e1, e2, e3):
        _assert_no_canaries(str(exc), label=type(exc).__name__)
    _assert_no_canaries(e1.goal, label="MaxStepsExceededError.goal")
    _assert_no_canaries(e2.goal, label="GoalTimeoutError.goal")

    # ReplayCacheError in _agent_flows redacts test_name and url_before
    from reinwright.core.agent import AIDriver
    from reinwright.core.providers.mock import MockProvider
    from reinwright.exceptions import ReplayCacheError
    from reinwright.types import AgentConfig, CacheMode

    ai = AIDriver(
        FakeBrowserDriver(url=f"https://u:{CANARY_DB_PASS}@app.test/login?api_key={CANARY_API_KEY}"),
        MockProvider(),
        config=AgentConfig(cache_mode=CacheMode.REPLAY, cache_dir=str(tmp_path / "rc")),
        test_name=f"test_miss_{CANARY_OPENAI}",
    )
    assert isinstance(ai, _BaseAIDriver)
    with pytest.raises(ReplayCacheError) as rc_exc:
        ai.achieve("go", max_steps=1)
    _assert_no_canaries(str(rc_exc.value), label="ReplayCacheError miss")

    # Upload denylist covers .envrc, .netrc, .npmrc, .pgpass
    for name in (".envrc", ".netrc", ".npmrc", ".pgpass"):
        assert _is_sensitive_default_upload_path(tmp_path / name) is True

    # Multi-pass unquote in _safe_trace_href
    assert _safe_trace_href("traces/%252e%252e/secret.zip") is None
    assert _safe_trace_href("traces/%2525252525252e%2525252525252e/secret.zip") is None
    assert _safe_trace_href("traces/run%201/trace.zip") == "traces/run%201/trace.zip"


def test_live_playwright_observers_detect_console_and_pageerror_secrets_and_keep_sinks_redacted() -> None:
    """All 4 live Playwright observer paths preserve raw secret scanning inside harness while redacting public sinks."""
    from reinwright.core.async_driver import AsyncPlaywrightDriver
    from reinwright.core.driver import PlaywrightDriver
    from reinwright.harness.async_playwright_bridge import AsyncPlaywrightZeroTrustBridge
    from reinwright.harness.playwright_bridge import PlaywrightZeroTrustBridge

    aws_key = "AKIAIOSFODNN7EXAMPLE"
    sk_key = "sk-proj-1234567890abcdef1234567890"
    console_raw = f"Auth key {aws_key}"
    page_err_raw = f"Uncaught Error: token {sk_key}"

    class _ConsoleMsg:
        def type(self) -> str:
            return "error"

        def text(self) -> str:
            return console_raw

    class _EmitterContext:
        def cookies(self) -> list[dict[str, Any]]:
            return []

    class _EmitterPage:
        def __init__(self) -> None:
            self.url = "https://app.example.test/"
            self.context = _EmitterContext()
            self._handlers: dict[str, list[Any]] = {}

        def on(self, event: str, cb: Any) -> None:
            self._handlers.setdefault(event, []).append(cb)

        def remove_listener(self, event: str, cb: Any) -> None:
            if event in self._handlers and cb in self._handlers[event]:
                self._handlers[event].remove(cb)

        def emit(self, event: str, payload: Any) -> None:
            for cb in list(self._handlers.get(event, ())):
                cb(payload)

        def is_closed(self) -> bool:
            return False

        def title(self) -> str:
            return "OK"

        def evaluate(self, _js: str, *_args: Any) -> Any:
            return {}

    class _AsyncEmitterContext:
        async def cookies(self) -> list[dict[str, Any]]:
            return []

    class _AsyncEmitterPage(_EmitterPage):
        def __init__(self) -> None:
            super().__init__()
            self.context = _AsyncEmitterContext()  # type: ignore[assignment]

        async def title(self) -> str:  # type: ignore[override]
            return "OK"

        async def evaluate(self, _js: str, *_args: Any) -> Any:
            return {}

    def _assert_harness_caught_both(
        public_console: list[str],
        public_page_errors: list[str],
        eval_report: VerificationReport,
        sec_report: Any,
        *,
        label: str,
    ) -> None:
        assert public_console and all(aws_key not in msg for msg in public_console), label
        assert public_page_errors and all(sk_key not in msg for msg in public_page_errors), label
        assert eval_report.passed is False, label
        assert any(v.rule == "no_secret_leaks" for v in eval_report.invariant_violations), label
        assert sec_report.passed is False, label
        assert sec_report.findings, label
        assert aws_key not in sec_report.model_dump_json(), label
        assert sk_key not in sec_report.model_dump_json(), label

    # 1. Sync PlaywrightDriver + AssertionHarness + standalone redacted observer callback
    sync_page = _EmitterPage()
    sync_drv = PlaywrightDriver(sync_page, include_screenshots=False)
    sync_h = AssertionHarness(sync_drv, test_name="live_sync_driver")
    sync_h.invariants(no_console_errors=False, no_page_errors=False, no_secret_leaks=True)
    standalone_console: list[str] = []
    standalone_page_err: list[str] = []
    sync_drv.attach_observer(
        on_console_error=standalone_console.append,
        on_page_error=standalone_page_err.append,
    )
    sync_page.emit("console", _ConsoleMsg())
    sync_page.emit("pageerror", RuntimeError(page_err_raw))
    _assert_harness_caught_both(
        sync_h.console_errors,
        sync_h.page_errors,
        sync_h.evaluate(),
        sync_h.audit_security(check_headers=False, check_cookies=False, check_secrets=True),
        label="PlaywrightDriver",
    )
    assert standalone_console and aws_key not in standalone_console[0]
    assert standalone_page_err and sk_key not in standalone_page_err[0]

    # 2. Sync PlaywrightZeroTrustBridge + AssertionHarness
    bridge_page = _EmitterPage()
    bridge_h = AssertionHarness(test_name="live_sync_bridge")
    bridge_h.invariants(no_console_errors=False, no_page_errors=False, no_secret_leaks=True)
    bridge = PlaywrightZeroTrustBridge(bridge_page, bridge_h)
    try:
        bridge_page.emit("console", _ConsoleMsg())
        bridge_page.emit("pageerror", RuntimeError(page_err_raw))
        _assert_harness_caught_both(
            bridge_h.console_errors,
            bridge_h.page_errors,
            bridge_h.evaluate(),
            bridge_h.audit_security(check_headers=False, check_cookies=False, check_secrets=True),
            label="PlaywrightZeroTrustBridge",
        )
    finally:
        bridge.detach()

    # 3 & 4. Async AsyncPlaywrightDriver & AsyncPlaywrightZeroTrustBridge (+ standalone redacted callback)
    async def _run_async_paths() -> None:
        async_drv_page = _AsyncEmitterPage()
        async_drv = AsyncPlaywrightDriver(async_drv_page, include_screenshots=False)
        async_h = AsyncAssertionHarness(test_name="live_async_driver")
        async_h.attach_async_driver(async_drv)
        async_h.invariants(no_console_errors=False, no_page_errors=False, no_secret_leaks=True)
        a_standalone_console: list[str] = []
        a_standalone_page_err: list[str] = []
        async_drv.attach_observer(
            on_console_error=a_standalone_console.append,
            on_page_error=a_standalone_page_err.append,
        )
        async_drv_page.emit("console", _ConsoleMsg())
        async_drv_page.emit("pageerror", RuntimeError(page_err_raw))
        _assert_harness_caught_both(
            async_h.console_errors,
            async_h.page_errors,
            await async_h.aevaluate(),
            await async_h.audit_security(
                check_headers=False, check_cookies=False, check_secrets=True
            ),
            label="AsyncPlaywrightDriver",
        )
        assert a_standalone_console and aws_key not in a_standalone_console[0]
        assert a_standalone_page_err and sk_key not in a_standalone_page_err[0]

        async_bridge_page = _AsyncEmitterPage()
        async_bridge_h = AsyncAssertionHarness(test_name="live_async_bridge")
        async_bridge_h.invariants(
            no_console_errors=False, no_page_errors=False, no_secret_leaks=True
        )
        abridge = AsyncPlaywrightZeroTrustBridge(async_bridge_page, async_bridge_h)
        try:
            async_bridge_page.emit("console", _ConsoleMsg())
            async_bridge_page.emit("pageerror", RuntimeError(page_err_raw))
            _assert_harness_caught_both(
                async_bridge_h.console_errors,
                async_bridge_h.page_errors,
                await async_bridge_h.aevaluate(),
                await async_bridge_h.audit_security(
                    check_headers=False, check_cookies=False, check_secrets=True
                ),
                label="AsyncPlaywrightZeroTrustBridge",
            )
        finally:
            abridge.detach()

        # Non-harness minimal fake passed to AsyncPlaywrightZeroTrustBridge still receives redacted telemetry
        class _MinimalFakeHarness:
            def __init__(self) -> None:
                self.console: list[str] = []
                self.page_errors: list[str] = []

            def record_console_error(self, msg: str) -> None:
                self.console.append(msg)

            def record_page_error(self, msg: str) -> None:
                self.page_errors.append(msg)

        min_page = _AsyncEmitterPage()
        min_h = _MinimalFakeHarness()
        min_bridge = AsyncPlaywrightZeroTrustBridge(min_page, min_h)
        try:
            min_page.emit("console", _ConsoleMsg())
            min_page.emit("pageerror", RuntimeError(page_err_raw))
            assert min_h.console and aws_key not in min_h.console[0]
            assert min_h.page_errors and sk_key not in min_h.page_errors[0]
        finally:
            min_bridge.detach()

    asyncio.run(_run_async_paths())


def test_final_wave_redos_multipart_auth_userinfo_underscore_and_cache_urlsplit() -> None:
    import time

    from reinwright.audits.security import scan_secrets
    from reinwright.core.replay_cache import _normalize_url_path, _sanitize_url_for_meta
    from reinwright.redaction import mask_inline_secrets, redact_body, redact_inline_secrets

    # P0-2: Linear time on repeated Content-Disposition lines (with and without trailing blank line)
    for payload in (
        'Content-Disposition: form-data; name="x"\n' * 2000,
        'Content-Disposition: form-data; name="x"\n' * 2000 + "\n\n",
    ):
        t0 = time.perf_counter()
        redact_body(payload)
        assert (time.perf_counter() - t0) * 1000.0 < 100.0

    # P1-4: Underscore-prefixed OpenAI key and JWT detected by scan_secrets()
    oai = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUv1234"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6y"
    rules = {f.rule_id for f in scan_secrets(f"my_{oai} tok_{jwt}")}
    assert {"secret-openai-key", "secret-jwt"} <= rules

    # P1-7(a): Both name=/name*= and filename=/filename*= inspected
    dual_name = (
        b"--b\r\n"
        b"Content-Disposition: form-data; name=\"note\"; name*=UTF-8''password\r\n\r\n"
        b"DualNameSecret99\r\n--b--\r\n"
    )
    assert b"DualNameSecret99" not in redact_body(dual_name)
    dual_fn = (
        b"--b\r\n"
        b"Content-Disposition: form-data; name=\"upload\"; filename=\"pic.png\"; filename*=UTF-8''id_rsa\r\n"
        b"Content-Type: application/octet-stream\r\n\r\n"
        b"\xffmysecretdata999\r\n--b--\r\n"
    )
    assert b"password=hunter" not in redact_body(
        dual_fn.replace(b"mysecretdata999", b"password=hunter")
    )

    # P1-7(b): Nested Content-Disposition: file; without name=
    nested_file = (
        b"--outer\r\n"
        b'Content-Disposition: form-data; name="bundle"\r\n'
        b"Content-Type: multipart/mixed; boundary=inner\r\n\r\n"
        b"--inner\r\n"
        b'Content-Disposition: file; filename="id_rsa"\r\n'
        b"Content-Type: application/octet-stream\r\n\r\n"
        b"password=NestedFilePw123\r\n--inner--\r\n--outer--\r\n"
    )
    assert b"NestedFilePw123" not in redact_body(nested_file)

    # P1-7(c): Non-UTF8 octet-stream blobs containing authorization/cookie/ssn/cvv hints
    for hint in (b"authorization: s3cr3t!", b"cookie: sid=xyz999", b"ssn=123-45-6789", b"cvv=987"):
        blob = (
            b"--b\r\n"
            b'Content-Disposition: form-data; name="blob"; filename="data.bin"\r\n'
            b"Content-Type: application/octet-stream\r\n\r\n"
            b"\xff\xfe" + hint + b"\x80\r\n--b--\r\n"
        )
        scrubbed = redact_body(blob)
        assert b"[REDACTED]" in scrubbed
        assert hint not in scrubbed

    # P1-7(d): CamelCase/uppercase custom Authorization scheme with all-lowercase secret
    assert redact_inline_secrets("Authorization: CustomScheme alllowercasepassword") == (
        "Authorization: CustomScheme [REDACTED]"
    )
    assert redact_inline_secrets("Note: authorization: please check docs") == (
        "Note: authorization: please check docs"
    )

    # P1-8: replay_cache uses safe_urlsplit on [REDACTED]:[REDACTED]@ URLs
    red_url = "https://[REDACTED]:[REDACTED]@app.example.com/orders/42?page=2#tab"
    assert _normalize_url_path(red_url) == "/orders/{id}?page=2#tab"
    assert _sanitize_url_for_meta(red_url) == "https://app.example.com/orders/42?page=2#tab"

    # P1-9: Email-as-username userinfo URLs redacted/masked/scanned with linear 64 KB perf
    email_userinfo = "https://alice@corp.com:SuperSecret99!@api.example.com/v1"
    for val in ("SuperSecret99!", "alice@corp.com"):
        assert val not in redact_inline_secrets(email_userinfo)
        assert val not in mask_inline_secrets(email_userinfo)
    assert any(f.rule_id == "secret-url-userinfo" for f in scan_secrets(email_userinfo))
    for adv in ("https://" + "a" * 64000, "https://" + "a:b" * 10000):
        t0 = time.perf_counter()
        assert redact_inline_secrets(adv) == adv
        assert (time.perf_counter() - t0) * 1000.0 < 100.0


def test_c1_residual_authorization_header_leaks_and_linear_perf() -> None:
    """C1 P0-5: close residual Authorization boundary, lowercase, and trailing-token leaks."""
    import time

    from reinwright.redaction import AUTH_DIGEST_RE, redact_body

    # 1. Underscore prefix (Proxy_Authorization) + AWS4 signature
    proxy_auth = (
        "Proxy_Authorization: AWS4-HMAC-SHA256 "
        "SignedHeaders=host, Signature=deadbeef0123456789abcdef"
    )
    red_proxy = redact_inline_secrets(proxy_auth)
    assert "deadbeef0123456789abcdef" not in red_proxy
    assert "[REDACTED]" in red_proxy

    # 2. Non-UTF8 byte prefix before Authorization: CustomScheme alllowercasepw
    raw_bytes = b"\xff\xfeAuthorization: CustomScheme alllowercasepw\x80"
    red_bytes = redact_body(raw_bytes)
    assert b"alllowercasepw" not in red_bytes
    assert b"[REDACTED]" in red_bytes

    # 3. Lowercase custom scheme + lowercase secret
    red_lower = redact_inline_secrets("Authorization: custom mysecretpassword")
    assert "mysecretpassword" not in red_lower
    assert "[REDACTED]" in red_lower

    # 4. Trailing words and closing paren after secret
    red_extra = redact_inline_secrets("Authorization: CustomScheme supersecret extra")
    assert "supersecret" not in red_extra
    assert "[REDACTED]" in red_extra
    red_paren = redact_inline_secrets("(Authorization: Custom mysecretpassword) trailing prose")
    assert "mysecretpassword" not in red_paren
    assert "[REDACTED]" in red_paren

    # Preserve prose non-secret note
    assert (
        redact_inline_secrets("Note: authorization: please check docs")
        == "Note: authorization: please check docs"
    )
    assert (
        redact_inline_secrets("Authorization: Negotiate\nX-Public: hello")
        == "Authorization: Negotiate\nX-Public: hello"
    )

    # Strictly linear O(N) on 64 KB adversarial inputs
    for adv in (
        "Authorization: " + "a" * 64000,
        "Authorization: " + "a " * 32000,
        "Proxy_Authorization: " + "Custom " * 10000,
        "Authorization: custom " + "x" * 64000,
    ):
        t0 = time.perf_counter()
        AUTH_DIGEST_RE.search(adv)
        assert (time.perf_counter() - t0) * 1000.0 < 50.0
