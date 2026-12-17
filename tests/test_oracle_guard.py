"""100% offline tests for the Runtime Zero-Trust AI Oracle Guard wiring.

Verifies `AIDriver.read()`, `AIDriver.achieve()`, and `AIAPIExplorer.explore()`
against verdict prompt phrasing (English & Polish) and verdict-oriented boolean
schemas using `FakeBrowserDriver`, `MockProvider`, and `httpx.MockTransport`
with zero network calls and `$0.00` LLM cost on blocked calls.
"""

from __future__ import annotations

import warnings
from collections.abc import Sequence
from typing import Annotated, Any, Optional

import httpx
import pytest
from pydantic import BaseModel

from reinwright.api.client import ReinwrightAPIClient
from reinwright.api.explorer import AIAPIExplorer
from reinwright.core.agent import AIDriver
from reinwright.core.mobile import FakeMobileDriver
from reinwright.core.providers import MockProvider
from reinwright.exceptions import AIOracleForbiddenError, ZeroTrustViolationError
from reinwright.types import (
    ActionType,
    AgentAction,
    AgentConfig,
    ExtractionRecord,
    GoalResult,
    OracleGuardEvent,
    PageSnapshot,
    StepRecord,
)
from tests.conftest import FakeBrowserDriver


class CountingFakeDriver(FakeBrowserDriver):
    """FakeBrowserDriver that counts `snapshot()` calls to prove zero-cost short-circuiting."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.snapshot_calls = 0

    def snapshot(self) -> PageSnapshot:
        self.snapshot_calls += 1
        return super().snapshot()


class RecordingOracleHook:
    """Minimal HarnessHook that also observes `on_oracle_violation` events."""

    def __init__(self) -> None:
        self.goals_started: list[str] = []
        self.oracle_events: list[OracleGuardEvent] = []

    def on_goal_start(self, goal: str) -> None:
        self.goals_started.append(goal)

    def on_step_complete(self, step: StepRecord) -> None:
        return None

    def on_goal_end(self, result: GoalResult) -> None:
        return None

    def on_extraction(self, record: ExtractionRecord) -> None:
        return None

    def on_oracle_violation(self, event: OracleGuardEvent) -> None:
        self.oracle_events.append(event)


class StockInfo(BaseModel):
    """Factual product availability schema (must NOT trigger false positives)."""

    in_stock: bool
    is_out_of_stock: bool
    has_discount: bool


class InnerVerdictModel(BaseModel):
    passed: bool


class OuterNestedModel(BaseModel):
    order_id: str
    check: InnerVerdictModel


def _make_verdict_model(field_name: str) -> type[BaseModel]:
    return type(
        f"Verdict_{field_name}",
        (BaseModel,),
        {"__annotations__": {field_name: bool}},
    )


def _make_api_client(dispatched: list[str]) -> ReinwrightAPIClient:
    def handler(request: httpx.Request) -> httpx.Response:
        dispatched.append(f"{request.method} {request.url.path}")
        return httpx.Response(200, json={"orders": [{"id": 1, "status": "shipped"}]})

    return ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    )


# ---------------------------------------------------------------------------
# Positive blocks (default strict mode) & $0.00 LLM cost verification
# ---------------------------------------------------------------------------


def test_read_blocks_verdict_prompt_with_zero_llm_cost() -> None:
    driver = CountingFakeDriver()
    provider = MockProvider(extractions=[{"value": "ok"}])
    ai = AIDriver(driver, provider)

    with pytest.raises(AIOracleForbiddenError) as exc_info:
        ai.read("Verify that checkout succeeded", str)

    err = exc_info.value
    assert isinstance(err, ZeroTrustViolationError)
    assert err.entrypoint == "ai.read"
    assert err.matched_rule == "prompt_verdict_keyword:verify"
    assert "Verify that checkout succeeded" in err.prompt_excerpt
    assert err.suggestion.strip()
    assert len(provider.extract_calls) == 0
    assert len(provider.action_calls) == 0
    assert driver.snapshot_calls == 0


@pytest.mark.parametrize(
    "bool_schema",
    [
        bool,
        bool | None,
        Optional[bool],  # noqa: UP045
        Annotated[bool, "verdict"],
        list[bool],
        Optional[list[bool]],  # noqa: UP045
        list[bool] | None,
        tuple[bool, ...],
        set[bool],
        Sequence[bool],
    ],
)
def test_read_blocks_bare_and_wrapped_bool_schemas(bool_schema: Any) -> None:
    driver = CountingFakeDriver()
    provider = MockProvider(extractions=[{"value": True}])
    ai = AIDriver(driver, provider)

    with pytest.raises(AIOracleForbiddenError) as exc_info:
        ai.read("Read order status", bool_schema)

    err = exc_info.value
    assert err.entrypoint == "ai.read"
    assert err.matched_rule == "schema_bare_bool"
    assert err.prompt_excerpt == "Read order status"
    assert err.suggestion.strip()
    assert len(provider.extract_calls) == 0
    assert driver.snapshot_calls == 0


@pytest.mark.parametrize(
    "field_name",
    [
        "passed",
        "test_passed",
        "verified",
        "is_verified",
        "is_valid",
        "valid",
        "verdict",
        "assertion_passed",
        "succeeded",
        "ok",
    ],
)
def test_read_blocks_verdict_model_bool_fields(field_name: str) -> None:
    model_cls = _make_verdict_model(field_name)
    driver = CountingFakeDriver()
    provider = MockProvider(extractions=[{field_name: True}])
    ai = AIDriver(driver, provider)

    with pytest.raises(AIOracleForbiddenError) as exc_info:
        ai.read("Read status", model_cls)

    err = exc_info.value
    assert err.entrypoint == "ai.read"
    assert err.matched_rule == f"schema_verdict_field:{field_name}"
    assert err.prompt_excerpt == "Read status"
    assert err.suggestion.strip()
    assert len(provider.extract_calls) == 0
    assert driver.snapshot_calls == 0


def test_read_blocks_nested_and_list_verdict_models() -> None:
    driver = CountingFakeDriver()
    provider = MockProvider(extractions=[])
    ai = AIDriver(driver, provider)

    with pytest.raises(AIOracleForbiddenError) as nested_exc:
        ai.read("Read nested status", OuterNestedModel)
    assert nested_exc.value.entrypoint == "ai.read"
    assert nested_exc.value.matched_rule == "schema_verdict_field:passed"
    assert nested_exc.value.suggestion.strip()

    with pytest.raises(AIOracleForbiddenError) as list_exc:
        ai.read("Read list of statuses", list[InnerVerdictModel])
    assert list_exc.value.entrypoint == "ai.read"
    assert list_exc.value.matched_rule == "schema_verdict_field:passed"
    assert list_exc.value.suggestion.strip()

    assert len(provider.extract_calls) == 0
    assert driver.snapshot_calls == 0


def test_achieve_blocks_verdict_goal_and_context_with_zero_llm_cost() -> None:
    driver = CountingFakeDriver()
    provider = MockProvider(actions=[AgentAction(action=ActionType.DONE, reason="done")])
    hook = RecordingOracleHook()
    ai = AIDriver(driver, provider, hooks=[hook])

    with pytest.raises(AIOracleForbiddenError) as goal_exc:
        ai.achieve("Complete checkout and verify order succeeded")

    assert goal_exc.value.entrypoint == "ai.achieve"
    assert goal_exc.value.matched_rule == "prompt_verdict_keyword:verify"
    assert "Complete checkout" in goal_exc.value.prompt_excerpt
    assert goal_exc.value.suggestion.strip()

    with pytest.raises(AIOracleForbiddenError) as ctx_exc:
        ai.achieve("Click checkout", context="Assert that the total is $50")

    assert ctx_exc.value.entrypoint == "ai.achieve"
    assert ctx_exc.value.matched_rule == "prompt_verdict_keyword:assert"
    assert "Assert that the total is $50" in ctx_exc.value.prompt_excerpt
    assert ctx_exc.value.suggestion.strip()

    with pytest.raises(AIOracleForbiddenError) as contraction_exc:
        ai.achieve("Don't verify")

    assert contraction_exc.value.entrypoint == "ai.achieve"
    assert contraction_exc.value.matched_rule == "prompt_verdict_keyword:verify"
    assert contraction_exc.value.suggestion.strip()

    assert len(provider.action_calls) == 0
    assert len(provider.extract_calls) == 0
    assert driver.snapshot_calls == 0
    assert hook.goals_started == []
    assert len(hook.oracle_events) == 3
    assert all(ev.mode == "strict" for ev in hook.oracle_events)


def test_api_explorer_blocks_verdict_goal_and_seed_context_with_zero_cost() -> None:
    dispatched: list[str] = []
    provider = MockProvider(
        extractions=[{"method": "GET", "path": "/orders", "done": False}]
    )
    events: list[OracleGuardEvent] = []

    with _make_api_client(dispatched) as client:
        explorer = AIAPIExplorer(client, provider, on_oracle_event=events.append)
        assert explorer.oracle_guard_mode == "strict"

        with pytest.raises(AIOracleForbiddenError) as exc_info:
            explorer.explore(
                "Verify /orders returns valid statuses",
                allowed_methods=("GET",),
                allowed_paths=("/orders",),
            )

        with pytest.raises(AIOracleForbiddenError) as seed_exc:
            explorer.explore(
                "Probe /orders endpoint",
                allowed_methods=("GET",),
                allowed_paths=("/orders",),
                seed_context="Assert that every order has a non-empty status",
            )

    err = exc_info.value
    assert err.entrypoint == "ai_api.explore"
    assert err.matched_rule == "prompt_verdict_keyword:verify"
    assert "Verify /orders" in err.prompt_excerpt
    assert err.suggestion.strip()

    assert seed_exc.value.entrypoint == "ai_api.explore"
    assert seed_exc.value.matched_rule == "prompt_verdict_keyword:assert"
    assert dispatched == []
    assert len(provider.extract_calls) == 0
    assert len(provider.action_calls) == 0
    assert len(events) == 2
    assert all(ev.entrypoint == "ai_api.explore" and ev.mode == "strict" for ev in events)


@pytest.mark.parametrize(
    ("polish_prompt", "expected_rule"),
    [
        ("Zweryfikuj czy cena się zgadza", "prompt_verdict_keyword:zweryfikuj"),
        ("Sprawdź czy użytkownik jest zalogowany", "prompt_verdict_phrase:sprawdz_czy"),
        ("Potwierdź że zamówienie przeszło", "prompt_verdict_phrase:potwierdz_ze"),
        ("Oceń czy wynik jest poprawny", "prompt_verdict_phrase:ocen_czy"),
        ("Czy test przeszedł?", "prompt_verdict_phrase:czy_test_przeszedl"),
        ("asercja ceny", "prompt_verdict_keyword:asercja"),
    ],
)
def test_polish_verdict_prompts_blocked_across_entrypoints(
    polish_prompt: str,
    expected_rule: str,
) -> None:
    driver = CountingFakeDriver()
    provider = MockProvider()
    ai = AIDriver(driver, provider)

    with pytest.raises(AIOracleForbiddenError) as read_exc:
        ai.read(polish_prompt, str)
    assert read_exc.value.entrypoint == "ai.read"
    assert read_exc.value.matched_rule == expected_rule
    assert read_exc.value.prompt_excerpt
    assert read_exc.value.suggestion.strip()

    with pytest.raises(AIOracleForbiddenError) as achieve_exc:
        ai.achieve(polish_prompt)
    assert achieve_exc.value.entrypoint == "ai.achieve"
    assert achieve_exc.value.matched_rule == expected_rule

    dispatched: list[str] = []
    with _make_api_client(dispatched) as client:
        explorer = AIAPIExplorer(client, provider)
        with pytest.raises(AIOracleForbiddenError) as api_exc:
            explorer.explore(polish_prompt)
    assert api_exc.value.entrypoint == "ai_api.explore"
    assert api_exc.value.matched_rule == expected_rule

    assert len(provider.extract_calls) == 0
    assert len(provider.action_calls) == 0
    assert driver.snapshot_calls == 0
    assert dispatched == []


# ---------------------------------------------------------------------------
# Zero false positives (must NOT raise in default strict mode)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "safe_goal",
    [
        "Click the 'Verify' button",
        "Click 'Don't verify' button",
        "Don't click 'Verify' button",
        'Click "Verify email" link',
        "Open https://example.com/verify",
        "Navigate to /api/verify/email",
    ],
)
def test_achieve_zero_false_positives_on_quoted_labels_and_urls(safe_goal: str) -> None:
    driver = FakeBrowserDriver()
    provider = MockProvider(actions=[AgentAction(action=ActionType.DONE, reason="Clicked")])
    ai = AIDriver(driver, provider)

    result = ai.achieve(safe_goal)
    assert result.completed is True
    assert len(provider.action_calls) == 1


def test_read_zero_false_positives_for_factual_schemas() -> None:
    driver = FakeBrowserDriver()
    provider = MockProvider(
        extractions=[
            {"value": [19.99, 42.5]},
            {"value": 62.49},
            {"in_stock": True, "is_out_of_stock": False, "has_discount": True},
        ]
    )
    ai = AIDriver(driver, provider)

    prices = ai.read("Read product prices", list[float])
    assert prices == [19.99, 42.5]

    total = ai.read("Read total price", float)
    assert total == 62.49

    stock = ai.read("Read product availability", StockInfo)
    assert stock == StockInfo(in_stock=True, is_out_of_stock=False, has_discount=True)
    assert len(provider.extract_calls) == 3


def test_api_explorer_zero_false_positives_for_verify_url_path() -> None:
    dispatched: list[str] = []
    provider = MockProvider(
        extractions=[
            {"method": "GET", "path": "/api/verify/email", "done": False},
            {"done": True, "reason": "probed"},
        ]
    )
    with _make_api_client(dispatched) as client:
        explorer = AIAPIExplorer(client, provider)
        report = explorer.explore(
            "Probe /api/verify/email endpoint",
            allowed_methods=("GET",),
            allowed_paths=("/api/verify/email",),
        )

    assert report.requests_sent == 1
    assert dispatched == ["GET /api/verify/email"]


# ---------------------------------------------------------------------------
# Enforcement modes: "warn" and "off"
# ---------------------------------------------------------------------------


def test_warn_mode_emits_user_warning_and_proceeds_on_all_entrypoints() -> None:
    driver = FakeBrowserDriver()
    provider = MockProvider(
        actions=[AgentAction(action=ActionType.DONE, reason="done")],
        extractions=[
            {"value": True},
            {"done": True, "reason": "done"},
        ],
    )
    events: list[OracleGuardEvent] = []
    ai = AIDriver(
        driver,
        provider,
        config=AgentConfig(oracle_guard_mode="warn"),
        on_oracle_event=events.append,
    )

    with pytest.warns(UserWarning, match="Zero-Trust Oracle Guard warning"):
        goal_res = ai.achieve("Verify checkout succeeded")
    assert goal_res.completed is True

    with pytest.warns(UserWarning, match="schema_bare_bool"):
        flag = ai.read("Read status", bool)
    assert flag is True

    dispatched: list[str] = []
    with _make_api_client(dispatched) as client:
        explorer = AIAPIExplorer(
            client,
            provider,
            oracle_guard_mode="warn",
            on_oracle_event=events.append,
        )
        with pytest.warns(UserWarning, match="ai_api.explore"):
            report = explorer.explore("Verify /orders returns valid statuses")
    assert report.stopped_reason == "done"

    assert len(events) == 3
    assert [ev.entrypoint for ev in events] == ["ai.achieve", "ai.read", "ai_api.explore"]
    assert all(ev.mode == "warn" for ev in events)


def test_off_mode_neither_warns_nor_raises_on_all_entrypoints() -> None:
    driver = FakeBrowserDriver()
    provider = MockProvider(
        actions=[AgentAction(action=ActionType.DONE, reason="done")],
        extractions=[
            {"value": True},
            {"done": True, "reason": "done"},
        ],
    )
    events: list[OracleGuardEvent] = []
    ai = AIDriver(
        driver,
        provider,
        config=AgentConfig(oracle_guard_mode="off"),
        on_oracle_event=events.append,
    )

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert ai.achieve("Verify checkout succeeded").completed is True
        assert ai.read("Verify order status", bool) is True

        dispatched: list[str] = []
        with _make_api_client(dispatched) as client:
            explorer = AIAPIExplorer(
                client,
                provider,
                oracle_guard_mode="off",
                on_oracle_event=events.append,
            )
            report = explorer.explore("Verify /orders returns valid statuses")
        assert report.stopped_reason == "done"

    assert caught == []
    assert events == []


# ---------------------------------------------------------------------------
# Pre-execution DEEP_LINK URL scheme guardrails in AIDriver
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "JAVASCRIPT:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "/relative/path",
        "",
    ],
)
def test_aidriver_blocks_dangerous_deep_link_schemes_on_web_and_mobile(bad_url: str) -> None:
    web_driver = FakeBrowserDriver()
    web_provider = MockProvider(
        actions=[
            AgentAction(action=ActionType.DEEP_LINK, url=bad_url),
            AgentAction(action=ActionType.DONE, reason="done"),
        ]
    )
    web_ai = AIDriver(web_driver, web_provider)
    web_res = web_ai.achieve("Open deep link")
    assert web_res.steps[0].outcome.success is False
    assert "DEEP_LINK blocked by Zero-Trust guardrail" in (web_res.steps[0].outcome.error or "")
    assert web_driver.executed_actions == []

    mobile_driver = FakeMobileDriver()
    mobile_provider = MockProvider(
        actions=[
            AgentAction(action=ActionType.DEEP_LINK, url=bad_url),
            AgentAction(action=ActionType.DONE, reason="done"),
        ]
    )
    mobile_ai = AIDriver(mobile_driver, mobile_provider)
    mobile_res = mobile_ai.achieve("Open deep link")
    assert mobile_res.steps[0].outcome.success is False
    assert "DEEP_LINK blocked by Zero-Trust guardrail" in (mobile_res.steps[0].outcome.error or "")
    assert mobile_driver.executed_actions == []


def test_aidriver_deep_link_custom_scheme_allowed_on_mobile_blocked_on_web() -> None:
    web_driver = FakeBrowserDriver()
    web_provider = MockProvider(
        actions=[
            AgentAction(action=ActionType.DEEP_LINK, url="myapp://checkout/42"),
            AgentAction(action=ActionType.DONE, reason="done"),
        ]
    )
    web_res = AIDriver(web_driver, web_provider).achieve("Open checkout deep link")
    assert web_res.steps[0].outcome.success is False
    assert "only http/https" in (web_res.steps[0].outcome.error or "")
    assert web_driver.executed_actions == []

    mobile_driver = FakeMobileDriver()
    mobile_provider = MockProvider(
        actions=[
            AgentAction(action=ActionType.DEEP_LINK, url="myapp://checkout/42"),
            AgentAction(action=ActionType.DONE, reason="done"),
        ]
    )
    mobile_res = AIDriver(mobile_driver, mobile_provider).achieve("Open checkout deep link")
    assert mobile_res.steps[0].outcome.success is True
    assert len(mobile_driver.executed_actions) == 1
    assert mobile_driver.deep_links == ["myapp://checkout/42"]


def test_aidriver_deep_link_https_allowed_on_web_driver() -> None:
    web_driver = FakeBrowserDriver()
    web_provider = MockProvider(
        actions=[
            AgentAction(action=ActionType.DEEP_LINK, url="https://app.example.com/orders/42"),
            AgentAction(action=ActionType.DONE, reason="done"),
        ]
    )
    res = AIDriver(web_driver, web_provider).achieve("Open order link")
    assert res.steps[0].outcome.success is True
    assert len(web_driver.executed_actions) == 1
