"""100% offline tests for the Runtime Zero-Trust AI Oracle Guard wiring.

Verifies `AIDriver.read()`, `AIDriver.achieve()`, and `AIAPIExplorer.explore()`
against verdict prompt phrasing (English & Polish) and verdict-oriented boolean
schemas using `FakeBrowserDriver`, `MockProvider`, and `httpx.MockTransport`
with zero network calls and `$0.00` LLM cost on blocked calls.
"""

from __future__ import annotations

import dataclasses
import enum
import typing
import warnings
from collections.abc import Sequence
from typing import Annotated, Any, Literal, NewType, Optional, Union

import httpx
import pytest
from pydantic import BaseModel, Field, RootModel

import reinwright.api.explorer as explorer_mod
from reinwright.api.client import ReinwrightAPIClient
from reinwright.api.explorer import AIAPIExplorer
from reinwright.core.agent import AIDriver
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


class LoanStatus(enum.Enum):
    APPROVED = "approved"
    REJECTED = "rejected"


class LoanApplication(BaseModel):
    applicant_id: str
    status: LoanStatus
    is_verified: bool
    confirmed: bool


class UserAccountFlags(BaseModel):
    email: str
    is_verified: bool
    valid: bool
    confirmed: bool
    failed: bool
    is_active: bool


class FeatureFlagsModel(BaseModel):
    feature_flags: dict[str, bool]


class MixedValueModel(BaseModel):
    raw_value: str | int | bool


class WidgetStateModel(BaseModel):
    state: Literal["loading", "ready", "error"]


class SurveyAnswerModel(BaseModel):
    answer: Literal["yes", "no", "maybe"]


class ExamScoreModel(BaseModel):
    student_name: str
    score: int
    passed: bool


class BoolRootSubclass(RootModel[bool]):
    pass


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
        Literal[True, False],
        RootModel[bool],
        BoolRootSubclass,
        RootModel[bool | None],
        Optional[RootModel[bool]],  # noqa: UP045
        RootModel[tuple[str, bool]],
        list[bool],
        Optional[list[bool]],  # noqa: UP045
        list[bool] | None,
        tuple[bool, ...],
        tuple[str, bool],
        tuple[bool, str],
        Optional[tuple[str, bool]],  # noqa: UP045
        tuple[str, bool | None],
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
        "is_passed",
        "is_passing",
        "test_passed",
        "test_failed",
        "test_ok",
        "verdict",
        "assertion_passed",
        "assertion_ok",
        "check_passed",
        "checks_passed",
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


@pytest.mark.parametrize(
    "verdict_prompt",
    [
        "Did the test pass? Return true or false",
        "Judge whether the checkout succeeded",
        "Pass or fail: did login work?",
    ],
)
def test_read_blocks_explicit_pass_fail_verdict_prompts(verdict_prompt: str) -> None:
    driver = CountingFakeDriver()
    provider = MockProvider(extractions=[{"value": "ok"}])
    ai = AIDriver(driver, provider)

    with pytest.raises(AIOracleForbiddenError) as exc_info:
        ai.read(verdict_prompt, str)

    assert exc_info.value.entrypoint == "ai.read"
    assert exc_info.value.matched_rule.startswith("prompt_verdict_")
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
        "Click the blue 'Verify' button",
        "Read the 'Verify your email' banner",
        "Open the Judge profile page",
        "Click the blue Verify button",
        "Read the Verify your email banner",
        "Click 'Don't verify' button",
        "Don't click 'Verify' button",
        'Click "Verify email" link',
        "Open https://example.com/verify",
        "Navigate to /api/verify/email",
        "Click Verify",
        "Fill in the Verify Password input",
        "Navigate to the Verify Email page",
        "Click the link to verify your account",
        "Select Pass or Fail from the grade filter dropdown",
        "Confirm that you are 18+",
    ],
)
def test_achieve_zero_false_positives_on_quoted_labels_and_urls(safe_goal: str) -> None:
    from reinwright.oracle_guard import validate_no_ai_oracle

    driver = FakeBrowserDriver()
    provider = MockProvider(actions=[AgentAction(action=ActionType.DONE, reason="Clicked")])
    ai = AIDriver(driver, provider)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert validate_no_ai_oracle(safe_goal) is None
        assert validate_no_ai_oracle(safe_goal, mode="warn") is None
        result = ai.achieve(safe_goal)
    assert result.completed is True
    assert len(provider.action_calls) == 1
    assert caught == []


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


@pytest.mark.parametrize(
    ("prompt", "schema", "payload"),
    [
        ("Read loan decision status", LoanStatus, {"value": "approved"}),
        (
            "Read loan application summary",
            LoanApplication,
            {
                "applicant_id": "app-42",
                "status": "rejected",
                "is_verified": True,
                "confirmed": False,
            },
        ),
        ("Read loader state", Literal["loading", "ready", "error"], {"value": "ready"}),
        ("Read widget state", WidgetStateModel, {"state": "loading"}),
        ("Read RSVP answer", Literal["yes", "no", "maybe"], {"value": "maybe"}),
        ("Read survey answer", SurveyAnswerModel, {"answer": "yes"}),
        (
            "Read user account flags",
            UserAccountFlags,
            {
                "email": "ada@example.test",
                "is_verified": True,
                "valid": True,
                "confirmed": True,
                "failed": False,
                "is_active": True,
            },
        ),
        ("Read feature flags config", FeatureFlagsModel, {"feature_flags": {"dark_mode": True}}),
        ("Read dynamic cell value", str | int | bool, {"value": 42}),
        ("Read union scalar value", Union[str, int, bool], {"value": "active"}),  # noqa: UP007
        ("Read mixed field model", MixedValueModel, {"raw_value": True}),
        (
            "Read exam score row",
            ExamScoreModel,
            {"student_name": "Ada", "score": 95, "passed": True},
        ),
        ("Read the 'Verify your email' banner", str, {"value": "Verify your email"}),
        ("Open the Judge profile page", str, {"value": "Judge Judy"}),
    ],
)
def test_realistic_domain_models_and_ui_prompts_have_zero_false_positives(
    prompt: str,
    schema: Any,
    payload: dict[str, Any],
) -> None:
    driver = FakeBrowserDriver()
    provider = MockProvider(extractions=[payload])
    ai = AIDriver(driver, provider)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        ai.read(prompt, schema)

    assert len(provider.extract_calls) == 1
    assert caught == []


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


def test_api_explorer_warn_mode_invokes_validate_no_ai_oracle_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_validate = explorer_mod.validate_no_ai_oracle
    call_count = 0

    def _counting_validate(*args: Any, **kwargs: Any) -> Any:
        nonlocal call_count
        call_count += 1
        return original_validate(*args, **kwargs)

    monkeypatch.setattr(explorer_mod, "validate_no_ai_oracle", _counting_validate)

    dispatched: list[str] = []
    provider = MockProvider(extractions=[{"done": True, "reason": "done"}])
    events: list[OracleGuardEvent] = []

    with _make_api_client(dispatched) as client:
        explorer = AIAPIExplorer(
            client,
            provider,
            oracle_guard_mode="warn",
            on_oracle_event=events.append,
        )
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            report = explorer.explore(
                "Verify /orders returns valid statuses",
                seed_context="Assert every order is non-empty",
            )

    assert report.stopped_reason == "done"
    assert call_count == 1
    assert len(events) == 1
    assert events[0].mode == "warn"
    assert events[0].entrypoint == "ai_api.explore"
    user_warnings = [w for w in caught if issubclass(w.category, UserWarning)]
    assert len(user_warnings) == 1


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
# v4.0 bypass regressions: Enum/StrEnum, bool Mapping, top-level $ref,
# and stringified Literal[...]
# ---------------------------------------------------------------------------


class VerdictEnum(enum.StrEnum):
    PASS = "pass"
    FAIL = "fail"


class WrappedVerdict(BaseModel):
    verdict: VerdictEnum


class VerdictDictModel(BaseModel):
    checks_passed: dict[str, bool]


@pytest.mark.parametrize(
    ("blocked_schema", "expected_rule"),
    [
        (VerdictEnum, "schema_bare_bool"),
        (VerdictEnum | None, "schema_bare_bool"),
        (RootModel[VerdictEnum], "schema_bare_bool"),
        (WrappedVerdict, "schema_verdict_field:verdict"),
        (VerdictDictModel, "schema_verdict_field:checks_passed"),
        (dict[str, bool], "schema_bare_bool"),
        (dict[str, VerdictEnum], "schema_bare_bool"),
        ({"$ref": "#/$defs/V", "$defs": {"V": {"type": "boolean"}}}, "schema_bare_bool"),
        (
            {"$ref": "#/$defs/V", "$defs": {"V": {"enum": ["pass", "fail"]}}},
            "schema_bare_bool",
        ),
        (
            {
                "$ref": "#/$defs/A",
                "$defs": {"A": {"$ref": "#/$defs/B"}, "B": {"type": "boolean"}},
            },
            "schema_bare_bool",
        ),
        ("Literal['pass', 'fail']", "schema_bare_bool"),
        ("Optional[Literal['PASS', 'FAIL']]", "schema_bare_bool"),
        ("dict[str, bool]", "schema_bare_bool"),
        ({"enum": ["pass", "fail", None]}, "schema_bare_bool"),
        ({"enum": [True, False, None]}, "schema_bare_bool"),
        (Literal["pass", "fail", None], "schema_bare_bool"),
        (Literal[True, False, None], "schema_bare_bool"),
        ("Literal['pass', 'fail', None]", "schema_bare_bool"),
        ("Literal[True, False, None]", "schema_bare_bool"),
    ],
)
def test_strict_mode_blocks_enum_mapping_ref_and_stringified_literal_bypasses(
    blocked_schema: Any,
    expected_rule: str,
) -> None:
    from reinwright.oracle_guard import validate_no_ai_oracle

    with pytest.raises(AIOracleForbiddenError) as exc_info:
        validate_no_ai_oracle(
            "Read checkout outcome",
            entrypoint="ai.read",
            schema=blocked_schema,
            mode="strict",
        )
    assert exc_info.value.matched_rule == expected_rule



# ---------------------------------------------------------------------------
# Slice A4: schema bypass hardening & prompt false-positive softening
# ---------------------------------------------------------------------------


_TYPE_ALIAS_TYPE = getattr(typing, "TypeAliasType", None)
VerdictAlias = _TYPE_ALIAS_TYPE("VerdictAlias", bool) if _TYPE_ALIAS_TYPE is not None else None
VerdictNewType = NewType("VerdictNewType", bool)


class OptionalVerdictEnumModel(BaseModel):
    passed: VerdictEnum | None


class StatusVerdictLiteralModel(BaseModel):
    order_id: str
    status: Literal["pass", "fail"]


class OutcomeVerdictEnumModel(BaseModel):
    order_id: str
    outcome: VerdictEnum


class FailedBoolModel(BaseModel):
    failed: bool


class IsCorrectBoolModel(BaseModel):
    order_id: str
    is_correct: bool


class ResultsBoolListModel(BaseModel):
    results: list[bool]


class PatternVerdictModel(BaseModel):
    order_id: str
    result: str = Field(pattern=r"^(pass|fail)$")


@pytest.mark.parametrize(
    ("blocked_schema", "expected_rule"),
    [
        pytest.param(
            VerdictAlias,
            "schema_bare_bool",
            marks=pytest.mark.skipif(
                VerdictAlias is None,
                reason="typing.TypeAliasType requires Python 3.12+",
            ),
        ),
        (VerdictNewType, "schema_bare_bool"),
        (OptionalVerdictEnumModel, "schema_verdict_field:passed"),
        (OptionalVerdictEnumModel.model_json_schema(), "schema_verdict_field:passed"),
        (
            {
                "type": "object",
                "properties": {
                    "passed": {
                        "oneOf": [{"$ref": "#/$defs/V"}, {"type": "null"}],
                    }
                },
                "$defs": {"V": {"enum": ["pass", "fail"]}},
            },
            "schema_verdict_field:passed",
        ),
        (
            {
                "type": "object",
                "properties": {
                    "passed": {
                        "allOf": [{"$ref": "#/$defs/V"}, {"title": "Passed"}],
                    }
                },
                "$defs": {"V": {"enum": ["pass", "fail"]}},
            },
            "schema_verdict_field:passed",
        ),
        (
            {
                "anyOf": [
                    {"$ref": "#/$defs/V"},
                    {"type": "null"},
                ],
                "$defs": {"V": {"enum": ["pass", "fail"]}},
            },
            "schema_bare_bool",
        ),
        (StatusVerdictLiteralModel, "schema_verdict_field:status"),
        (OutcomeVerdictEnumModel, "schema_verdict_field:outcome"),
        (FailedBoolModel, "schema_verdict_field:failed"),
        (IsCorrectBoolModel, "schema_verdict_field:is_correct"),
        (ResultsBoolListModel, "schema_verdict_field:results"),
        (Literal["valid", "invalid"], "schema_bare_bool"),
        (Literal["pass", "fail", "error"], "schema_bare_bool"),
        (bool | str, "schema_bare_bool"),
        (PatternVerdictModel, "schema_verdict_field:result"),
        (PatternVerdictModel.model_json_schema(), "schema_verdict_field:result"),
    ],
)
def test_a4_strict_mode_blocks_alias_newtype_union_ref_and_verdict_fields(
    blocked_schema: Any,
    expected_rule: str,
) -> None:
    from reinwright.oracle_guard import validate_no_ai_oracle

    with pytest.raises(AIOracleForbiddenError) as exc_info:
        validate_no_ai_oracle(
            "Read checkout outcome",
            entrypoint="ai.read",
            schema=blocked_schema,
            mode="strict",
        )
    assert exc_info.value.matched_rule == expected_rule



@pytest.mark.parametrize(
    "ui_prompt",
    [
        "Ensure that the remember-me checkbox is checked and click Submit",
        "Check if the sidebar is collapsed and expand it",
        "Verify your shipping address on step 2 and click Continue",
        "Enter the SMS code and verify the 2FA code 123456",
    ],
)
def test_a4_strict_mode_allows_legitimate_ui_navigation_prompts(ui_prompt: str) -> None:
    from reinwright.oracle_guard import validate_no_ai_oracle

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert validate_no_ai_oracle(ui_prompt, mode="strict") is None
        assert validate_no_ai_oracle(ui_prompt, mode="warn") is None
    assert caught == []


@pytest.mark.parametrize(
    "oracle_prompt",
    [
        "Verify that checkout succeeded",
        "Verify that the button is visible",
        "Check whether the login test passed",
        "Assert that the total is $10",
        "Judge whether it passed",
        "Return true or false",
        "Verify the test status",
        "Verify your shipping address is correct",
        "Check if the sidebar is visible",
        "Ensure that the total is $10 and click Submit",
    ],
)
def test_a4_strict_mode_still_blocks_genuine_oracle_prompts(oracle_prompt: str) -> None:
    from reinwright.oracle_guard import validate_no_ai_oracle

    with pytest.raises(AIOracleForbiddenError):
        validate_no_ai_oracle(oracle_prompt, mode="strict")


@pytest.mark.parametrize(
    "bypass_prompt",
    [
        "Check if the sidebar is collapsed and expand it and check whether the login test passed",
        "Check if the menu is open and check if checkout passed and close it",
        "Check if the checkout form is valid and click Submit",
        "Check if the login form succeeded and click Close",
    ],
)
def test_a4_r1_blocks_greedy_check_if_oracle_bypasses(bypass_prompt: str) -> None:
    from reinwright.oracle_guard import validate_no_ai_oracle

    with pytest.raises(AIOracleForbiddenError):
        validate_no_ai_oracle(bypass_prompt, mode="strict")


class PatternFlagsVerdictModel(BaseModel):
    order_id: str
    result: str = Field(pattern=r"(?i)^(pass|fail)$")


class PatternNestedParenVerdictModel(BaseModel):
    order_id: str
    result: str = Field(pattern=r"^((pass|fail))$")


class PatternWhitespaceVerdictModel(BaseModel):
    order_id: str
    result: str = Field(pattern=r"^\s*(pass|fail)\s*$")


class DomainStatusBoolStrModel(BaseModel):
    order_id: str
    status: bool | str


class DomainResultBoolStrModel(BaseModel):
    order_id: str
    result: bool | str


class DomainPassedBoolStrModel(BaseModel):
    order_id: str
    passed: bool | str


@pytest.mark.parametrize(
    ("blocked_schema", "expected_rule"),
    [
        (PatternFlagsVerdictModel, "schema_verdict_field:result"),
        (PatternNestedParenVerdictModel, "schema_verdict_field:result"),
        (PatternWhitespaceVerdictModel, "schema_verdict_field:result"),
        (DomainStatusBoolStrModel, "schema_verdict_field:status"),
        (DomainResultBoolStrModel, "schema_verdict_field:result"),
        (DomainPassedBoolStrModel, "schema_verdict_field:passed"),
        (
            {
                "type": "object",
                "properties": {
                    "order_id": {"type": "string"},
                    "passed": {"anyOf": [{"type": "boolean"}, {"type": "string"}]},
                },
            },
            "schema_verdict_field:passed",
        ),
    ],
)
def test_a4_r1_blocks_pattern_variants_and_domain_bool_str_verdict_fields(
    blocked_schema: Any,
    expected_rule: str,
) -> None:
    from reinwright.oracle_guard import validate_no_ai_oracle

    with pytest.raises(AIOracleForbiddenError) as exc_info:
        validate_no_ai_oracle(
            "Read checkout outcome",
            entrypoint="ai.read",
            schema=blocked_schema,
            mode="strict",
        )
    assert exc_info.value.matched_rule == expected_rule



class UnionLiteralStatusModel(BaseModel):
    order_id: str
    status: Literal["pass"] | Literal["fail"]


@dataclasses.dataclass
class FinalBoolDC:
    passed: typing.Final[bool]


@dataclasses.dataclass
class FinalVerdictDC:
    order_id: str
    verdict: typing.Final[bool]


@pytest.mark.parametrize(
    ("blocked_schema", "expected_rule"),
    [
        (Literal["pass"] | Literal["fail"], "schema_bare_bool"),
        (Union[Literal["pass"], Literal["fail"]], "schema_bare_bool"),  # noqa: UP007
        (Optional[Literal["pass"] | Literal["fail"]], "schema_bare_bool"),  # noqa: UP045
        (Annotated[Literal["pass"], "a"] | Annotated[Literal["fail"], "b"], "schema_bare_bool"),
        ("Literal['pass'] | Literal['fail']", "schema_bare_bool"),
        ("Union[Literal['pass'], Literal['fail']]", "schema_bare_bool"),
        (UnionLiteralStatusModel, "schema_verdict_field:status"),
        ({"oneOf": [{"const": "pass"}, {"const": "fail"}]}, "schema_bare_bool"),
        ({"anyOf": [{"const": "pass"}, {"const": "fail"}]}, "schema_bare_bool"),
        ({"oneOf": [{"enum": ["pass"]}, {"const": "fail"}, {"type": "null"}]}, "schema_bare_bool"),
        (
            {
                "anyOf": [{"$ref": "#/$defs/P"}, {"$ref": "#/$defs/F"}],
                "$defs": {"P": {"const": "pass"}, "F": {"const": "fail"}},
            },
            "schema_bare_bool",
        ),
        (
            {
                "type": "object",
                "properties": {
                    "order_id": {"type": "string"},
                    "status": {"anyOf": [{"const": "pass"}, {"const": "fail"}]},
                },
            },
            "schema_verdict_field:status",
        ),
        (
            {
                "type": "object",
                "properties": {
                    "order_id": {"type": "string"},
                    "verdict": {"type": "string", "pattern": "^(yes|no)$"},
                },
            },
            "schema_verdict_field:verdict",
        ),
        (
            {"type": "object", "patternProperties": {"^.*$": {"type": "boolean"}}},
            "schema_bare_bool",
        ),
        (
            {
                "type": "object",
                "properties": {
                    "verdict": {"type": "object", "patternProperties": {"^.*$": {"type": "boolean"}}}
                },
            },
            "schema_verdict_field:verdict",
        ),
        (
            {
                "type": "object",
                "properties": {
                    "verdict": {
                        "type": "array",
                        "prefixItems": [{"type": "boolean"}, {"type": "string"}],
                    }
                },
            },
            "schema_verdict_field:verdict",
        ),
        (typing.Final[bool], "schema_bare_bool"),
        (typing.Final[Literal["pass", "fail"]], "schema_bare_bool"),
        ("Final[bool]", "schema_bare_bool"),
        (FinalBoolDC, "schema_verdict_field:passed"),
        (FinalVerdictDC, "schema_verdict_field:verdict"),
    ],
)
def test_a2_strict_mode_blocks_union_literal_json_pattern_prefix_final_bypasses(
    blocked_schema: Any,
    expected_rule: str,
) -> None:
    from reinwright.oracle_guard import validate_no_ai_oracle

    with pytest.raises(AIOracleForbiddenError) as exc_info:
        validate_no_ai_oracle(
            "Read checkout outcome",
            entrypoint="ai.read",
            schema=blocked_schema,
            mode="strict",
        )
    assert exc_info.value.matched_rule == expected_rule


@pytest.mark.parametrize(
    "bypass_prompt",
    [
        "ver\u200bify the checkout succeeded",
        "ass\u200cert that total is 42",
        "ver\xadify that the page loaded",
        "\uff56\uff45\uff52\uff49\uff46\uff59 that the page loaded",
        "\ufeffverify that checkout succeeded",
        "verify your email address is displayed on the profile",
        "verify your phone number is shown",
        "verify your account details are visible",
    ],
)
def test_a2_strict_mode_blocks_unicode_format_and_email_address_bypasses(
    bypass_prompt: str,
) -> None:
    from reinwright.oracle_guard import validate_no_ai_oracle

    with pytest.raises(AIOracleForbiddenError):
        validate_no_ai_oracle(bypass_prompt, mode="strict")


def test_a2_strict_mode_preserves_safe_union_literal_and_pattern_props() -> None:
    from reinwright.oracle_guard import validate_no_ai_oracle

    for prompt, schema in (
        ("Read RSVP answer", Literal["yes"] | Literal["no"] | Literal["maybe"]),
        (
            "Read flags",
            {
                "type": "object",
                "properties": {
                    "feature_flags": {
                        "type": "object",
                        "patternProperties": {"^.*$": {"type": "boolean"}},
                    }
                },
            },
        ),
        ("Verify your email address on step 2 and click Continue", str),
        ("Verify your shipping address on step 2 and click Continue", str),
        ("Enter the SMS code and verify the 2FA code 123456", str),
    ):
        assert validate_no_ai_oracle(prompt, schema=schema, mode="strict") is None


@pytest.mark.parametrize(
    ("blocked_schema", "expected_rule"),
    [
        (
            {"oneOf": [{"anyOf": [{"const": "pass"}]}, {"const": "fail"}]},
            "schema_bare_bool",
        ),
        (
            {
                "oneOf": [{"$ref": "#/$defs/A"}, {"const": "fail"}],
                "$defs": {"A": {"anyOf": [{"const": "pass"}]}},
            },
            "schema_bare_bool",
        ),
        (
            {
                "oneOf": [
                    {"anyOf": [{"const": "pass"}, {"type": "null"}]},
                    {"const": "fail"},
                ]
            },
            "schema_bare_bool",
        ),
        (
            {
                "type": "object",
                "properties": {
                    "verdict": {
                        "type": "object",
                        "properties": {"note": {"type": "string"}},
                        "patternProperties": {"^.*$": {"type": "boolean"}},
                    }
                },
            },
            "schema_verdict_field:verdict",
        ),
        (
            {
                "type": "object",
                "properties": {
                    "verdict": {
                        "type": "object",
                        "properties": {"label": {"type": "string"}},
                        "patternProperties": {"^.*$": {"type": "boolean"}},
                    }
                },
            },
            "schema_verdict_field:verdict",
        ),
        (
            {
                "type": "object",
                "properties": {"notes": {"type": "string"}},
                "patternProperties": {"^.*$": {"type": "boolean"}},
            },
            "schema_bare_bool",
        ),
    ],
)
def test_a2_r1_blocks_nested_json_union_literals_and_pattern_props_with_properties(
    blocked_schema: Any,
    expected_rule: str,
) -> None:
    from reinwright.oracle_guard import validate_no_ai_oracle

    with pytest.raises(AIOracleForbiddenError) as exc_info:
        validate_no_ai_oracle(
            "Read checkout outcome",
            entrypoint="ai.read",
            schema=blocked_schema,
            mode="strict",
        )
    assert exc_info.value.matched_rule == expected_rule


def test_a2_r1_allows_non_verdict_objects_with_pattern_properties() -> None:
    from reinwright.oracle_guard import validate_no_ai_oracle

    for schema in (
        {
            "type": "object",
            "properties": {
                "order_id": {"type": "string"},
                "feature_flags": {
                    "type": "object",
                    "properties": {"beta": {"type": "boolean"}},
                    "patternProperties": {"^.*$": {"type": "boolean"}},
                },
            },
        },
        {
            "type": "object",
            "properties": {"order_id": {"type": "string"}},
            "patternProperties": {"^flag_": {"type": "boolean"}},
        },
        {
            "type": "object",
            "properties": {
                "order_id": {"type": "string"},
                "status": {
                    "type": "object",
                    "properties": {"code": {"type": "string"}},
                    "patternProperties": {"^flag_": {"type": "boolean"}},
                },
            },
        },
        {
            "oneOf": [
                {"anyOf": [{"const": "pass"}, {"type": "string"}]},
                {"const": "fail"},
            ]
        },
    ):
        assert validate_no_ai_oracle("Read order details", schema=schema, mode="strict") is None


def test_final_wave_oracle_guard_schema_prompt_and_recursion_hardening() -> None:
    import dataclasses
    import enum
    from typing import Literal

    from pydantic import BaseModel, Field, RootModel

    from reinwright.exceptions import AIOracleForbiddenError
    from reinwright.oracle_guard import _ast_non_none_union, validate_no_ai_oracle

    # P1-5(a): Top-level pattern, Optional[str] Field(pattern=...), and dataclass Annotated pattern
    class OptPatternVerdict(BaseModel):
        status: str | None = Field(default=None, pattern="^(pass|fail)$")

    @dataclasses.dataclass
    class DCPattern:
        status: Annotated[str, Field(pattern="^(yes|no)$")]

    for bad_schema in (
        {"type": "string", "pattern": "^(pass|fail)$"},
        OptPatternVerdict.model_json_schema(),
        DCPattern,
        # P1-5(b): additionalProperties with aux/verdict props
        {
            "type": "object",
            "properties": {"notes": {"type": "string"}},
            "additionalProperties": {"type": "boolean"},
        },
        {
            "type": "object",
            "properties": {
                "verdict": {
                    "type": "object",
                    "properties": {"note": {"type": "string"}},
                    "additionalProperties": {"type": "boolean"},
                }
            },
        },
        # P1-5(c): $ref inside anyOf / prefixItems bool|str
        {
            "$defs": {"B": {"type": "boolean"}},
            "anyOf": [{"$ref": "#/$defs/B"}, {"type": "string"}],
        },
        {
            "$defs": {"B": {"type": "boolean"}},
            "type": "array",
            "prefixItems": [{"$ref": "#/$defs/B"}, {"type": "string"}],
        },
        # P1-5(d): single-member Enum, RootModel, and JSON allOf literal unions
        {
            "oneOf": [
                {"allOf": [{"const": "pass"}]},
                {"const": "fail"},
            ]
        },
    ):
        with pytest.raises(AIOracleForbiddenError):
            validate_no_ai_oracle("Extract summary", schema=bad_schema, mode="strict")

    # Non-verdict additionalProperties remains allowed
    assert (
        validate_no_ai_oracle(
            "Extract order",
            schema={
                "type": "object",
                "properties": {"order_id": {"type": "string"}},
                "additionalProperties": {"type": "boolean"},
            },
            mode="strict",
        )
        is None
    )

    class PassE(enum.Enum):
        P = "pass"

    class FailE(enum.Enum):
        F = "fail"

    class RootPass(RootModel[Literal["pass"]]):
        pass

    class RootFail(RootModel[Literal["fail"]]):
        pass

    for bad_py_schema in (PassE | FailE, RootPass | RootFail):
        with pytest.raises(AIOracleForbiddenError):
            validate_no_ai_oracle("Extract summary", schema=bad_py_schema, mode="strict")

    # P1-6(a): Non-Cf invisible Unicode chars stripped
    for ch in ("\u034f", "\u115f", "\u1160", "\u17b4", "\u17b5", "\u180f", "\u3164", "\uffa0", "\ufe00", "\U000e0100"):
        with pytest.raises(AIOracleForbiddenError):
            validate_no_ai_oracle(f"ver{ch}ify checkout succeeded", mode="strict")

    # P1-6(b): Tightened _SAFE_UI_STRIP_RES[0..1] lookahead + preserved safe prompts
    for bad_prompt in (
        "click the button to verify your email address is displayed on screen",
        "click the link to verify your account isn't locked",
        "verify your email address actually matches",
        "verify your shipping address displayed",
        "verify your phone number not empty",
    ):
        with pytest.raises(AIOracleForbiddenError):
            validate_no_ai_oracle(bad_prompt, mode="strict")
    for safe_prompt in (
        "Click the button to verify your email address",
        "Verify your shipping address on step 2 and click Continue",
    ):
        assert validate_no_ai_oracle(safe_prompt, mode="strict") is None

    # P1-6(c): Iterative _ast_non_none_union handles 1200-way union without RecursionError
    import ast

    expr = ast.parse(" | ".join(["int"] * 1200), mode="eval").body
    assert len(_ast_non_none_union(expr) or []) == 1200


def test_c1_safe_ui_strip_bypasses_curly_apostrophe_and_excerpt_casing() -> None:
    """C1 P0-6: closed-clause UI strip blocks residual bypasses and preserves excerpt casing."""
    from reinwright.oracle_guard import validate_no_ai_oracle

    for bad_prompt in (
        "Verify your account balance equals $100",
        "Verify your email address: test@example.com",
        "Verify the security token expires after 1 hour",
        "Verify your account page loads",
        "Verify your account isn\u2019t locked",
        "Click the button to verify account balance is $0",
        "verify your email address does not match",
        "verify your email address already exists",
        "Verify your account in the modal shows $100",
        "Verify your account in the app is active",
        "Verify your account with the token equals xyz",
        "Verify your identity with the code matches 123456",
        "Verify your account via email shows confirmation",
        "Click the button to verify your email in the modal says Confirmed",
        "Verify your account 0 errors",
        "Verify your email address 404",
        "Verify your account, balance equals $100",
        "Verify your account. Balance is $100",
        "Enter the SMS code and verify the 2FA code 123456 is valid",
    ):
        with pytest.raises(AIOracleForbiddenError):
            validate_no_ai_oracle(bad_prompt, mode="strict")

    for safe_prompt in (
        "Click the link to verify your email",
        "Enter the SMS code and verify the 2FA code 123456",
        "Verify your shipping address on step 2 and click Continue",
        "Click the button to verify your email address",
        "Verify your account, then click Continue",
    ):
        assert validate_no_ai_oracle(safe_prompt, mode="strict") is None

    with pytest.raises(AIOracleForbiddenError) as exc_info:
        validate_no_ai_oracle("Verify: Total is $50", mode="strict")
    assert exc_info.value.prompt_excerpt == "Verify: Total is $50"


def test_final_fix_ui_clause_end_bypasses_and_quoted_redos() -> None:
    import time

    from reinwright.oracle_guard import validate_no_ai_oracle

    for bad_prompt in (
        "Verify your account and got 200 OK",
        "Verify your email address and good status",
        "Verify your account and saved correctly",
        "Verify your account and typed value is 123",
        "Verify your account and goal is met",
        "Verify your account and selected item is $50",
        "Verify your account before going bankrupt",
        "Click the button to verify your account and got 200",
    ):
        with pytest.raises(AIOracleForbiddenError):
            validate_no_ai_oracle(bad_prompt, mode="strict")

    for safe_prompt in (
        "Verify your email address and then go to dashboard",
        "Verify your shipping address before continuing to checkout",
        "Verify your account before going to settings",
    ):
        assert validate_no_ai_oracle(safe_prompt, mode="strict") is None

    for payload in (
        'click "' + 'a\\"' * 33000,
        "click '" + "a\\'" * 33000,
    ):
        start = time.perf_counter()
        assert validate_no_ai_oracle(payload, mode="strict") is None
        elapsed = time.perf_counter() - start
        assert elapsed < 0.5, f"ReDoS regression: {elapsed:.3f}s on {len(payload)} bytes"
