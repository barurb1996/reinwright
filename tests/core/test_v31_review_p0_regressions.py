"""TDD regression tests for P0/Critical findings from the independent v3.1.0 code review."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Sequence
from typing import Any, Literal

import httpx
import pytest
from pydantic import BaseModel, Field, RootModel

from reinwright.api.client import ReinwrightAPIClient
from reinwright.core.agent import AIDriver
from reinwright.exceptions import AIOracleForbiddenError, ZeroTrustViolationError
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.async_harness import AsyncAssertionHarness
from reinwright.oracle_guard import validate_no_ai_oracle
from reinwright.perf.journey_bridge import records_to_k6_script
from reinwright.redaction import redact_body
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    ElementMark,
    NetworkRecord,
    PageSnapshot,
    StepRecord,
)

# Build synthetic secret canaries dynamically so static scanners do not flag test fixtures.
_FAKE_STRIPE_PREFIX = "sk_" + "live_51"
_FAKE_PEM_BEGIN = "-----BEGIN " + "RSA PRIVATE KEY-----"
_FAKE_PEM_END = "-----END " + "RSA PRIVATE KEY-----"

# ---------------------------------------------------------------------------
# P0-1: Multipart redaction PEM / multiline / non-form-data Content-Disposition
# ---------------------------------------------------------------------------


def test_redact_body_multipart_pem_and_multiline_and_header_secrets() -> None:
    """Multipart redaction must never truncate PEM keys or multiline passwords on '--'."""
    hdr_tok = f"{_FAKE_STRIPE_PREFIX}HeaderLeakSecret999999999"
    epi_tok = f"{_FAKE_STRIPE_PREFIX}EpilogueSecret111111111"
    pem_key = (
        f"{_FAKE_PEM_BEGIN}\r\n"
        "MIIEowIBAAKCAQEAsuperSecretPemBodyLine1234567890\r\n"
        f"{_FAKE_PEM_END}"
    )
    multipart = (
        "--rwbound99\r\n"
        'Content-Disposition: form-data; name="notes"\r\n'
        f"X-Api-Key: {hdr_tok}\r\n\r\n"
        f"{pem_key}\r\n"
        "--rwbound99\r\n"
        'Content-Disposition: form-data; name="password"\r\n\r\n'
        "first_line_secret\r\n--fake_boundary_line\r\nLEAKED_PASSWORD_TAIL\r\n"
        "--rwbound99--\r\n"
        f"epilogue Bearer {epi_tok}"
    )
    redacted = redact_body(multipart)
    assert isinstance(redacted, str)
    assert "MIIEowIBAAKCAQEAsuperSecretPemBodyLine1234567890" not in redacted
    assert hdr_tok not in redacted
    assert "first_line_secret" not in redacted
    assert "LEAKED_PASSWORD_TAIL" not in redacted
    assert epi_tok not in redacted


def test_redact_body_non_form_data_content_disposition_still_scrubs_secrets() -> None:
    """Strings mentioning 'Content-Disposition:' outside form-data must still redact inline secrets."""
    tok = f"{_FAKE_STRIPE_PREFIX}AbCdEfGhIjKlMnOpQrStUv"
    raw = (
        "Content-Disposition: attachment; filename=export.csv\r\n"
        f"Authorization: Bearer {tok}\r\n"
        "password=TopSecret999"
    )
    out = redact_body(raw)
    assert isinstance(out, str)
    assert tok not in out
    assert "TopSecret999" not in out

    k6 = records_to_k6_script(
        [NetworkRecord(method="POST", url="https://a.test/u", status=200, request_body=raw)]
    )
    assert tok not in k6
    assert "TopSecret999" not in k6


# ---------------------------------------------------------------------------
# P0-2: Oracle Guard prompt & schema bypasses
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "prompt",
    [
        "Verify the account balance is $100",
        "Verify the email is visible",
        "Verify your account has $100 balance",
        "Verify the security settings are enabled",
        "Verify the security header is present",
        "Verify the phone number matches +15551234567",
        "Confirm that the alert banner is visible before clicking checkout",
        "Click verify checkout passed",
    ],
)
def test_oracle_guard_blocks_assertion_prompts_after_sanitizer_tightening(prompt: str) -> None:
    with pytest.raises(AIOracleForbiddenError):
        validate_no_ai_oracle(prompt, entrypoint="ai.achieve", mode="strict")


def test_oracle_guard_blocks_rootmodel_literal_verdict_and_pydantic_alias() -> None:
    class VerdictRoot(RootModel[Literal["pass", "fail"]]):
        pass

    class ResultWithRoot(BaseModel):
        verdict: VerdictRoot

    class AliasedContextualVerdict(BaseModel):
        reason: str
        flag: bool = Field(alias="passed")

    class AliasedExplicitVerdict(BaseModel):
        item_name: str
        flag: bool = Field(alias="test_passed")

    with pytest.raises(AIOracleForbiddenError):
        validate_no_ai_oracle("Extract result", entrypoint="ai.read", schema=ResultWithRoot, mode="strict")
    with pytest.raises(AIOracleForbiddenError):
        validate_no_ai_oracle(
            "Extract result", entrypoint="ai.read", schema=AliasedContextualVerdict, mode="strict"
        )
    with pytest.raises(AIOracleForbiddenError):
        validate_no_ai_oracle(
            "Extract result", entrypoint="ai.read", schema=AliasedExplicitVerdict, mode="strict"
        )


# ---------------------------------------------------------------------------
# P0-3: Sync AIDriver on hybrid sync/async provider
# ---------------------------------------------------------------------------


def test_sync_aidriver_ignores_async_methods_on_hybrid_provider() -> None:
    """Sync AIDriver must inspect only sync decide_action/decide_actions on hybrid providers."""

    class _HybridProvider:
        @property
        def name(self) -> str:
            return "hybrid"

        def decide_action(
            self,
            *,
            goal: str,
            snapshot: PageSnapshot,
            history: Sequence[StepRecord],
            context: str | None = None,
        ) -> AgentAction:
            del goal, snapshot, history, context
            return AgentAction(action=ActionType.DONE, reason="done")

        async def adecide_action(
            self,
            *,
            goal: str,
            snapshot: PageSnapshot,
            history: Sequence[StepRecord],
            context: str | None = None,
            timeout_s: float | None = None,
        ) -> AgentAction:
            del goal, snapshot, history, context, timeout_s
            return AgentAction(action=ActionType.DONE, reason="done")

        async def adecide_actions(
            self,
            *,
            goal: str,
            snapshot: PageSnapshot,
            history: Sequence[StepRecord],
            context: str | None = None,
            max_actions: int = 4,
            timeout_s: float | None = None,
        ) -> list[AgentAction]:
            del goal, snapshot, history, context, max_actions, timeout_s
            return [AgentAction(action=ActionType.DONE, reason="done")]

        def extract(
            self,
            *,
            prompt: str,
            json_schema: dict[str, Any],
            snapshot: PageSnapshot,
            include_screenshot: bool = True,
        ) -> Any:
            del prompt, json_schema, snapshot, include_screenshot
            return {}

    class _FakeDriver:
        def goto(self, url: str) -> None:
            del url

        def snapshot(self) -> PageSnapshot:
            return PageSnapshot(url="https://example.test", title="Home", marks=[])

        def execute_action(self, action: AgentAction, marks: Sequence[ElementMark]) -> ActionOutcome:
            del action, marks
            return ActionOutcome(success=True, url_after="https://example.test")

        def current_url(self) -> str:
            return "https://example.test"

        def title(self) -> str:
            return "Home"

        def page_text(self) -> str:
            return "Home"

        def cookies(self) -> list[dict[str, Any]]:
            return []

        def local_storage(self) -> dict[str, str]:
            return {}

        def close(self) -> None:
            return None

    ai = AIDriver(_FakeDriver(), _HybridProvider())  # type: ignore[arg-type]
    res = ai.achieve("Open the homepage")
    assert res.completed is True


# ---------------------------------------------------------------------------
# P0-4: fuzz_openapi fail-closed on transport errors (sync & async)
# ---------------------------------------------------------------------------

_MINIMAL_POST_SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Test", "version": "1.0.0"},
    "paths": {
        "/orders": {
            "post": {
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"amount": {"type": "integer"}},
                                "required": ["amount"],
                            }
                        }
                    },
                },
                "responses": {"200": {"description": "ok"}},
            }
        }
    },
}


def test_sync_fuzz_openapi_fails_closed_on_transport_errors() -> None:
    def fail_transport(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=req)

    h = AssertionHarness(test_name="fuzz_transport_fail")
    h.invariants(max_failed_requests=0)
    c = ReinwrightAPIClient(
        base_url="http://dead.local",
        transport=httpx.MockTransport(fail_transport),
        on_record=h.record_network,
    )
    try:
        rep = h.fuzz_openapi(c, _MINIMAL_POST_SPEC, max_cases_per_endpoint=3)
    finally:
        c.close()
    assert rep.total_cases > 0
    assert rep.passed is False
    assert len(rep.findings) >= rep.total_cases
    with pytest.raises(ZeroTrustViolationError):
        h.verify()


@pytest.mark.asyncio
async def test_async_fuzz_openapi_fails_closed_on_transport_errors() -> None:
    from reinwright.api.async_client import AsyncReinwrightAPIClient

    async def fail_transport(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=req)

    h = AsyncAssertionHarness(test_name="async_fuzz_transport_fail")
    h.invariants(max_failed_requests=0)
    async with AsyncReinwrightAPIClient(
        base_url="http://dead.local",
        transport=httpx.MockTransport(fail_transport),
        on_record=h.record_network,
    ) as c:
        rep = await h.fuzz_openapi(c, _MINIMAL_POST_SPEC, max_cases_per_endpoint=3)
    assert rep.total_cases > 0
    assert rep.passed is False
    assert len(rep.findings) >= rep.total_cases
    with pytest.raises(ZeroTrustViolationError):
        await h.afinalize()


# ---------------------------------------------------------------------------
# P0-5: AsyncAssertionHarness stale evidence + GraphQL/pending body tasks
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_harness_evidence_recomputes_when_stale_and_tracks_graphql_and_pending_bodies() -> None:
    class _FakePage:
        url = "https://example.test/app"

        def on(self, event: str, handler: Any) -> None:
            del event, handler

        def remove_listener(self, event: str, handler: Any) -> None:
            del event, handler

        async def title(self) -> str:
            return "App"

        async def evaluate(self, js: str, *args: Any) -> Any:
            del js, args
            return {}

        async def cookies(self) -> list[dict[str, Any]]:
            return []

    h = AsyncAssertionHarness(test_name="stale_evidence_check")
    h.attach_async_page(_FakePage())
    h.invariants(no_graphql_errors=True)
    assert h.has_active_async_page_invariants() is True

    rep = await h.aevaluate()
    assert rep.passed is True
    assert h.has_fresh_async_report() is True

    # Mutate state after aevaluate(): evidence and build_evidence() must NOT reuse stale PASSED report
    h.check("late_failure", False, "boom")
    assert h.has_fresh_async_report() is False
    ev = h.evidence
    assert ev.verification is not None and ev.verification.passed is False
    built = h.build_evidence()
    assert built.verification is not None and built.verification.passed is False

    # Pending async body task must also flag has_active_async_page_invariants()
    h2 = AsyncAssertionHarness(test_name="pending_body_check")
    bridge = h2.attach_async_page(_FakePage(), default_invariants=False)
    gate = asyncio.Event()

    async def _slow_body() -> None:
        await gate.wait()

    bridge._body_queue.spawn_awaitable(_slow_body())
    try:
        assert h2.has_active_async_page_invariants() is True
    finally:
        gate.set()
        await bridge.adrain()


# ---------------------------------------------------------------------------
# Round 2 P0 Regressions (from adversarial P0 re-audit)
# ---------------------------------------------------------------------------


def test_redact_body_multipart_lwsp_boundary_header_order_and_rfc2046_preamble() -> None:
    """Multipart redaction must handle trailing LWSP boundaries, Content-Type-first parts, and RFC 2046 preambles."""
    # 1) Trailing LWSP on opening boundary before filename= part + password part
    lwsp_tok = f"{_FAKE_STRIPE_PREFIX}LwspSecretToken12345678"
    lwsp_payload = (
        "--rwbound99 \r\n"
        'Content-Disposition: form-data; name="avatar"; filename="a.png"\r\n'
        "Content-Type: image/png\r\n"
        "\r\n"
        "PNGDATA\r\n"
        "--rwbound99\r\n"
        'Content-Disposition: form-data; name="password"\r\n'
        f"Authorization: Bearer {lwsp_tok}\r\n"
        "\r\n"
        "SuperSecretPass123\r\n"
        "--rwbound99--\r\n"
    )
    red_lwsp = redact_body(lwsp_payload)
    assert "SuperSecretPass123" not in red_lwsp
    assert lwsp_tok not in red_lwsp

    # 2) Content-Type header BEFORE Content-Disposition (both str and bytes)
    reordered_payload = (
        "--rwbound99\r\n"
        "Content-Type: text/plain\r\n"
        'Content-Disposition: form-data; name="password"\r\n'
        "\r\n"
        "PlainPasswordSecret99\r\n"
        "--rwbound99--\r\n"
    )
    assert "PlainPasswordSecret99" not in redact_body(reordered_payload)
    red_bytes = redact_body(reordered_payload.encode("utf-8"))
    assert isinstance(red_bytes, bytes)
    assert b"PlainPasswordSecret99" not in red_bytes

    # 3) RFC 2046 preamble before opening boundary + multiline secret with --fake
    preamble_payload = (
        "This is a multi-part message in MIME format.\r\n"
        "--rwbound99\r\n"
        'Content-Disposition: form-data; name="password"\r\n'
        "\r\n"
        "line1\r\n--fake\r\nLEAKED_TAIL\r\n"
        "--rwbound99--\r\n"
    )
    red_preamble = redact_body(preamble_payload)
    assert "line1" not in red_preamble
    assert "LEAKED_TAIL" not in red_preamble


def test_oracle_guard_recursive_root_model_does_not_crash() -> None:
    """Self-referential RootModel must not trigger RecursionError in _is_verdict_value_type."""

    class RecRoot(RootModel["RecRoot | None"]):
        pass

    RecRoot.model_rebuild()

    class Holder(BaseModel):
        test_passed: RecRoot

    assert (
        validate_no_ai_oracle(
            "Extract the recursive node", entrypoint="ai.read", schema=Holder, mode="strict"
        )
        is None
    )


@pytest.mark.asyncio
async def test_async_harness_snapshot_key_invalidates_on_late_rules_tokens_and_extensions() -> None:
    """Late realtime rules, OpenAPI validators, token usage, and extensions must invalidate stale async report."""
    from reinwright.types import TokenUsage

    class _FakePage:
        url = "https://example.test/app"

        def on(self, event: str, handler: Any) -> None:
            del event, handler

        def remove_listener(self, event: str, handler: Any) -> None:
            del event, handler

        async def title(self) -> str:
            return "App"

        async def evaluate(self, js: str, *args: Any) -> Any:
            del js, args
            return {}

        async def cookies(self) -> list[dict[str, Any]]:
            return []

    h = AsyncAssertionHarness(test_name="late_token_invalidation")
    h.attach_async_page(_FakePage())
    h.invariants(max_llm_tokens=10)
    assert (await h.aevaluate()).passed is True
    assert h.has_fresh_async_report() is True

    h.on_token_usage(TokenUsage(prompt_tokens=500, completion_tokens=500, total_tokens=1000))
    assert h.has_fresh_async_report() is False
    assert h.evidence.verification is not None and h.evidence.verification.passed is False

    h2 = AsyncAssertionHarness(test_name="late_ws_rule_invalidation")
    h2.attach_async_page(_FakePage())
    assert (await h2.aevaluate()).passed is True
    h2.expect_ws_message("/ws", min_messages=1)
    assert h2.has_fresh_async_report() is False
    assert h2.evidence.verification is not None and h2.evidence.verification.passed is False

    h3 = AsyncAssertionHarness(test_name="late_extension_invalidation")
    h3.attach_async_page(_FakePage())
    assert (await h3.aevaluate()).passed is True
    h3.set_extension("custom_plugin", {"failed": True})
    assert h3.has_fresh_async_report() is False


@pytest.mark.asyncio
async def test_lifecycle_dropin_async_page_without_async_harness_fails_closed_on_pending_body_tasks() -> None:
    """--reinwright-zero-trust on async page without async_harness must not pass silently while body tasks are pending."""
    from reinwright.harness.plugin.lifecycle import (
        _STASH_HARNESS,
        _STASH_ZERO_TRUST_AUTO_BRIDGE,
        _attach_zero_trust_page_bridge,
        pytest_runtest_call,
    )

    class _FakeAsyncPage:
        url = "https://example.test/app"

        def on(self, event: str, handler: Any) -> None:
            del event, handler

        def remove_listener(self, event: str, handler: Any) -> None:
            del event, handler

        async def goto(self, url: str) -> None:
            del url

    class _FakeConfig:
        def getoption(self, name: str) -> Any:
            if name == "--reinwright-no-auto-verify":
                return False
            return None

    class _FakeOutcome:
        excinfo = None
        forced: Any = None

        def force_exception(self, exc: BaseException) -> None:
            self.forced = exc

    class _FakeItem:
        def __init__(self) -> None:
            self.config = _FakeConfig()
            self.funcargs: dict[str, Any] = {}
            self.stash: dict[Any, Any] = {}

    harness = AssertionHarness(test_name="dropin_async_page_pending")
    harness.invariants(no_graphql_errors=True)
    bridge = _attach_zero_trust_page_bridge(_FakeAsyncPage(), harness)
    gate = asyncio.Event()

    async def _slow_body() -> None:
        await gate.wait()

    bridge._body_queue.spawn_awaitable(_slow_body())
    item = _FakeItem()
    item.stash[_STASH_HARNESS] = harness
    item.stash[_STASH_ZERO_TRUST_AUTO_BRIDGE] = bridge
    outcome = _FakeOutcome()

    try:
        gen = pytest_runtest_call(item)  # type: ignore[arg-type]
        next(gen)
        with contextlib.suppress(StopIteration):
            gen.send(outcome)
        assert isinstance(outcome.forced, ZeroTrustViolationError)
        assert "async_teardown_unverified" in str(outcome.forced)
    finally:
        gate.set()
        await bridge.adrain()


def test_sync_playwright_driver_scans_html_secrets_and_redacts_error_messages() -> None:
    """Sync PlaywrightDriver must capture HTML/JS bodies under no_secret_leaks and redact URL/pageerror secrets."""
    from reinwright.core.driver import PlaywrightDriver

    class _FakePage:
        url = "https://example.test/app"

        def on(self, event: str, handler: Any) -> None:
            del event, handler

        def remove_listener(self, event: str, handler: Any) -> None:
            del event, handler

    class _FakeReq:
        def __init__(self, url: str) -> None:
            self.method = "GET"
            self.url = url
            self.resource_type = "document"
            self.headers: dict[str, str] = {}
            self.post_data = None

    class _FakeResp:
        def __init__(self, url: str, status: int, ct: str, body: str) -> None:
            self.url = url
            self.status = status
            self.headers = {"content-type": ct}
            self.request = _FakeReq(url)
            self._body = body

        def text(self) -> str:
            return self._body

    drv = PlaywrightDriver(_FakePage())
    h = AssertionHarness(test_name="sync_driver_parity")
    h.attach_driver(drv)
    h.invariants(no_secret_leaks=True, no_5xx=True, no_page_errors=True)

    # 1) 200 text/html body with AWS key must be captured and fail no_secret_leaks
    drv._handle_response(
        _FakeResp(
            "https://example.test/page",
            200,
            "text/html",
            "<html><body>AKIAIOSFODNN7EXAMPLE</body></html>",
        )
    )
    rep_secret = h.evaluate()
    assert rep_secret.passed is False

    # 2) Raw URL query secret + pageerror Bearer secret must NEVER leak into ZeroTrustViolationError
    raw_api_key = f"{_FAKE_STRIPE_PREFIX}SyncUrlSecret1234567890"
    raw_err_tok = f"{_FAKE_STRIPE_PREFIX}SyncErrSecret1234567890"
    drv._handle_response(
        _FakeResp(
            f"https://example.test/api?api_key={raw_api_key}",
            500,
            "application/json",
            '{"error":"boom"}',
        )
    )
    drv._handle_page_error(f"Error: Authorization Bearer {raw_err_tok}")

    with pytest.raises(ZeroTrustViolationError) as exc_info:
        h.verify()
    msg = str(exc_info.value)
    assert raw_api_key not in msg
    assert raw_err_tok not in msg
    assert raw_api_key not in h.network_records[-1].url
    assert raw_err_tok not in h.page_errors[-1]


# ---------------------------------------------------------------------------
# Round 3 Regressions (ReDoS, multipart boundary edge cases, mixed-key ext)
# ---------------------------------------------------------------------------


def test_redact_body_non_form_data_content_disposition_is_linear_no_redos() -> None:
    """redact_body() must stay linear-time on large payloads containing non-form-data Content-Disposition."""
    import time

    blob = (
        ("regular text line with some content here\r\n" * 2000)
        + "Content-Disposition: attachment; filename=export.csv\r\n"
        + "password=SecretRedos999"
    )
    t0 = time.perf_counter()
    redacted = redact_body(blob)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.25, f"ReDoS regression: redact_body took {elapsed:.3f}s"
    assert "SecretRedos999" not in redacted

    # Also verify no ReDoS when form-data; appears without a following blank line
    nb_tok = f"{_FAKE_STRIPE_PREFIX}NoBlankSecret1234567890"
    blob_no_blank = (
        'Content-Disposition: form-data; name="x"\r\n'
        + ("Header-Line: value\r\n" * 2000)
        + f"Authorization: Bearer {nb_tok}"
    )
    t1 = time.perf_counter()
    redacted_nb = redact_body(blob_no_blank)
    assert (time.perf_counter() - t1) < 0.25
    assert nb_tok not in redacted_nb


def test_redact_body_multipart_preamble_dashes_and_boundary_ending_with_double_dash() -> None:
    """Multipart redaction must pick the last boundary before Content-Disposition and allow boundaries ending in '--'."""
    preamble_dash_payload = (
        "---\r\n"
        "--rwbound99\r\n"
        'Content-Disposition: form-data; name="a"; filename="a.png"\r\n'
        "\r\n"
        "PNG\r\n"
        "--rwbound99\r\n"
        'Content-Disposition: form-data; name="password"\r\n'
        "\r\n"
        "PreambleDashSecret99\r\n"
        "--rwbound99--"
    )
    assert "PreambleDashSecret99" not in redact_body(preamble_dash_payload)

    dash_boundary_payload = (
        "--abc--\r\n"
        'Content-Disposition: form-data; name="password"\r\n'
        "\r\n"
        "BoundaryEndsDashSecret\r\n"
        "--abc----"
    )
    assert "BoundaryEndsDashSecret" not in redact_body(dash_boundary_payload)


@pytest.mark.asyncio
async def test_async_harness_aevaluate_handles_mixed_type_keys_in_extensions() -> None:
    """AsyncAssertionHarness snapshot key must not crash with TypeError on mixed int/str keys in extensions."""
    h = AsyncAssertionHarness(test_name="mixed_ext_keys")
    h.set_extension("custom", {1: "a", "b": 2})
    rep = await h.aevaluate()
    assert rep.passed is True
    assert h.has_fresh_async_report() is True
