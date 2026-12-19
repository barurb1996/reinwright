"""100% offline P0 Foundation tests for oracle_guard.py and VerificationReport.all_failures."""

from __future__ import annotations

import collections
import dataclasses
import enum
import warnings
from collections.abc import Mapping, MutableMapping
from typing import (
    Annotated,
    Any,
    Literal,
    NamedTuple,
    NotRequired,
    Optional,
    Required,
    TypedDict,
    Union,
)

import pytest
from pydantic import BaseModel, ConfigDict, Field, RootModel
from typing_extensions import TypedDict as ExtTypedDict

from reinwright.core.agent import AIDriver
from reinwright.core.providers import MockProvider
from reinwright.exceptions import AIOracleForbiddenError
from reinwright.oracle_guard import validate_no_ai_oracle
from reinwright.types import (
    ActionType,
    AgentAction,
    AuthMatrixFinding,
    AuthMatrixReport,
    FuzzFinding,
    FuzzReport,
    IdempotencyReport,
    OracleGuardEvent,
    SecuritySeverity,
    VerificationReport,
)
from tests.conftest import FakeBrowserDriver

# ---------------------------------------------------------------------------
# Module-level schema fixtures for oracle_guard tests
# ---------------------------------------------------------------------------


class VerdictTD(TypedDict):
    order_id: str
    test_passed: bool


class OptionalVerdictTD(TypedDict):
    order_id: str
    verdict: NotRequired[bool]


class RequiredVerdictTD(TypedDict):
    test_ok: Required[bool]


class SinglePassedTD(TypedDict):
    passed: bool


class SafeProductTD(TypedDict):
    sku: str
    price: float
    in_stock: bool
    is_verified: bool
    valid: bool
    confirmed: bool
    failed: bool


class ExtVerdictTD(ExtTypedDict):
    order_id: str
    test_passed: bool


class ExtOptionalVerdictTD(ExtTypedDict):
    order_id: str
    verdict: NotRequired[bool]


class ExtRequiredVerdictTD(ExtTypedDict):
    test_ok: Required[bool]


class ExtSafeProductTD(ExtTypedDict):
    sku: str
    price: float
    in_stock: bool
    is_verified: bool


@dataclasses.dataclass
class VerdictDC:
    order_id: str
    test_passed: bool


@dataclasses.dataclass
class SinglePassedDC:
    passed: bool


@dataclasses.dataclass
class MetaVerdictDC:
    note: str = dataclasses.field(
        default="",
        metadata={"description": "Verify that checkout succeeded"},
    )


@dataclasses.dataclass
class SafeOrderDC:
    order_id: str
    total: float
    in_stock: bool = True
    confirmed: bool = False
    failed: bool = False


class VerdictNT(NamedTuple):
    order_id: str
    assertion_passed: bool


UntypedVerdictNT = collections.namedtuple("UntypedVerdictNT", ["order_id", "test_passed"])


class SafeItemNT(NamedTuple):
    sku: str
    price: float
    in_stock: bool
    valid: bool


class LoanStatus(enum.Enum):
    APPROVED = "approved"
    REJECTED = "rejected"


class ServiceHealth(enum.StrEnum):
    OK = "ok"
    ERROR = "error"


class SafeOrderStatus(enum.StrEnum):
    PENDING = "pending"
    SHIPPED = "shipped"
    DELIVERED = "delivered"


class BoolRootModel(RootModel[bool]):
    pass


class OptionalBoolRootModel(RootModel[bool | None]):
    pass


class TupleBoolRootModel(RootModel[tuple[str, bool]]):
    pass


class LoanStatusRootModel(RootModel[LoanStatus]):
    pass


class FeatureFlagsRootModel(RootModel[dict[str, bool]]):
    pass


class NestedTypedDictWrapper(BaseModel):
    label: str
    payload: ExtVerdictTD


class NestedDataclassWrapper(BaseModel):
    items: list[VerdictDC]


class NestedNamedTupleWrapper(BaseModel):
    record: VerdictNT


class FeatureFlagsModel(BaseModel):
    feature_flags: dict[str, bool]


class MappingFlagsModel(BaseModel):
    feature_flags: Mapping[str, bool]


class MixedUnionModel(BaseModel):
    value: str | int | bool


class DomainBoolAttributesModel(BaseModel):
    email: str
    is_verified: bool
    valid: bool
    confirmed: bool
    failed: bool
    is_active: bool


class SingleDomainBoolModel(BaseModel):
    is_verified: bool


class WidgetStateModel(BaseModel):
    state: Literal["loading", "ready", "error"]


class SurveyChoiceModel(BaseModel):
    choice: Literal["yes", "no", "maybe"]


class LoanDecisionModel(BaseModel):
    loan_id: str
    status: LoanStatus


class FieldDescVerdictModel(BaseModel):
    notes: str = Field(description="Verify that checkout succeeded")


class FieldTitleVerdictModel(BaseModel):
    notes: str = Field(title="Check if login succeeded")


class FieldAliasVerdictModel(BaseModel):
    flag: bool = Field(alias="passed")


class ConfigTitleVerdictModel(BaseModel):
    model_config = ConfigDict(title="Confirm that order succeeded")
    notes: str


class ConfigExtraVerdictModel(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={"description": "Determine whether payment succeeded"}
    )
    notes: str


class DocstringVerdictModel(BaseModel):
    """Verify that the shopping cart total is accurate."""

    notes: str


class NestedDescOuterModel(BaseModel):
    items: list[FieldDescVerdictModel]


class AnnotatedMetaVerdictModel(BaseModel):
    notes: Annotated[str, "Assert that total matches invoice"]


class MultiViolationModel(BaseModel):
    test_passed: bool
    verdict: bool
    notes: str = Field(description="Verify everything passed")


class SafeOrderSummary(BaseModel):
    model_config = ConfigDict(title="Order Summary")

    order_id: str = Field(description="Unique order identifier")
    total: float = Field(description="Order grand total in USD")
    status: SafeOrderStatus
    stage: Literal["pending", "shipped", "delivered"]
    in_stock: bool
    is_gift: bool | None = None
    result: str = ""
    tags: dict[str, str] = Field(default_factory=dict)
    quantities: Mapping[str, int] = Field(default_factory=dict)
    item: SafeItemNT | None = None
    meta: SafeOrderDC | None = None
    product: ExtSafeProductTD | None = None
    button_note: str = Field(description='Text shown on button "Verify email"')


class RecursiveSafeNode(BaseModel):
    name: str
    in_stock: bool = True
    child: RecursiveSafeNode | None = None


# ---------------------------------------------------------------------------
# 1. Prompt bypass vectors: quoted verdict prompts & UI label allowlist
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "quoted_bypass",
    [
        '"Verify checkout passed"',
        "'Check if login succeeded'",
        '"Assert that the order total is $50"',
        "'Confirm that payment succeeded'",
        'Please "Verify checkout passed"',
        'Goal: "Determine whether login worked"',
        '"Sprawdź, czy zamówienie przeszło"',
        "'Potwierdź, że użytkownik jest zalogowany'",
        'Click "Verify that every single item in the cart matches the final invoice total"',
        "Press 'Check if the checkout flow succeeded and all discounts were applied properly'",
    ],
)
def test_quoted_verdict_prompts_are_blocked(quoted_bypass: str) -> None:
    with pytest.raises(AIOracleForbiddenError) as exc_info:
        validate_no_ai_oracle(quoted_bypass, entrypoint="ai.achieve")
    assert exc_info.value.matched_rule.startswith("prompt_verdict_")


def test_aidriver_achieve_blocks_quoted_verdict_prompt_zero_cost() -> None:
    driver = FakeBrowserDriver()
    provider = MockProvider(actions=[AgentAction(action=ActionType.DONE, reason="done")])
    ai = AIDriver(driver, provider)

    with pytest.raises(AIOracleForbiddenError) as exc_info:
        ai.achieve('"Verify checkout passed"')
    assert exc_info.value.entrypoint == "ai.achieve"
    assert exc_info.value.matched_rule == "prompt_verdict_keyword:verify"
    assert len(provider.action_calls) == 0

    with pytest.raises(AIOracleForbiddenError) as exc_info2:
        ai.achieve("'Check if login succeeded'")
    assert exc_info2.value.matched_rule == "prompt_verdict_phrase:check_if"
    assert len(provider.action_calls) == 0


@pytest.mark.parametrize(
    "safe_ui_prompt",
    [
        "Click the 'Verify' button",
        "Click the blue 'Verify' button",
        "Read the 'Verify your email' banner",
        "Open the Judge profile page",
        "Click the blue Verify button",
        "Read the Verify your email banner",
        "Open the Verify Identity page",
        "Click 'Don't verify' button",
        "Don't click 'Verify' button",
        'Click "Verify email" link',
        'Press "Verify" button',
        'Tap the "Verify identity" icon',
        'Select "Verify account" option',
        'Open button "Verify"',
        'Follow link "Verify email"',
        'Switch to tab "Verify"',
        'Read label "Verify phone"',
        'Choose option "Verify now"',
        'Open menu "Verify"',
        'Focus field "Verify code"',
        'Check checkbox "Verify age"',
        'Select radio "Verify via SMS"',
        'Enable toggle "Verify login"',
        'Locate icon "Verify"',
        'Select item "Verify"',
        'Read heading "Verify your account"',
        'Read text "Verify email address"',
        'Label: "Verify identity"',
        'Kliknij przycisk "Zweryfikuj"',
    ],
)
def test_short_ui_label_quotes_after_ui_words_still_allowed(safe_ui_prompt: str) -> None:
    assert validate_no_ai_oracle(safe_ui_prompt, entrypoint="ai.achieve") is None


def test_verdict_verb_outside_ui_label_quote_still_blocked() -> None:
    with pytest.raises(AIOracleForbiddenError):
        validate_no_ai_oracle('Verify that button "Submit" is visible', entrypoint="ai.achieve")
    with pytest.raises(AIOracleForbiddenError):
        validate_no_ai_oracle('Check if button "Verify" is enabled', entrypoint="ai.read")


# ---------------------------------------------------------------------------
# 2. Polish punctuation & English inflections
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("polish_prompt", "expected_rule"),
    [
        ("Sprawdź, czy użytkownik jest zalogowany", "prompt_verdict_phrase:sprawdz_czy"),
        ("Sprawdź czy użytkownik jest zalogowany", "prompt_verdict_phrase:sprawdz_czy"),
        ("Sprawdz, czy koszyk jest pusty", "prompt_verdict_phrase:sprawdz_czy"),
        ("Sprawdz czy koszyk jest pusty", "prompt_verdict_phrase:sprawdz_czy"),
        ("Potwierdź, że zamówienie przeszło", "prompt_verdict_phrase:potwierdz_ze"),
        ("Potwierdź że zamówienie przeszło", "prompt_verdict_phrase:potwierdz_ze"),
        ("Potwierdz, ze platnosc przeszla", "prompt_verdict_phrase:potwierdz_ze"),
        ("Potwierdź, czy zamówienie przeszło", "prompt_verdict_phrase:potwierdz_ze"),
        ("Oceń, czy wynik jest poprawny", "prompt_verdict_phrase:ocen_czy"),
        ("Oceń czy wynik jest poprawny", "prompt_verdict_phrase:ocen_czy"),
        ("Ocen, czy cena jest dobra", "prompt_verdict_phrase:ocen_czy"),
        ("Sprawdź, że cena wynosi 50 zł", "prompt_verdict_phrase:sprawdz_ze"),
    ],
)
def test_polish_verdict_prompts_with_and_without_comma(
    polish_prompt: str,
    expected_rule: str,
) -> None:
    with pytest.raises(AIOracleForbiddenError) as exc_info:
        validate_no_ai_oracle(polish_prompt, entrypoint="ai.achieve")
    assert exc_info.value.matched_rule == expected_rule


@pytest.mark.parametrize(
    ("english_prompt", "expected_rule"),
    [
        ("Verifying checkout completed", "prompt_verdict_keyword:verify"),
        ("This step verifies the discount", "prompt_verdict_keyword:verify"),
        ("Asserting order total is $50", "prompt_verdict_keyword:assert"),
        ("Step asserts that user is logged in", "prompt_verdict_keyword:assert"),
        ("Judge whether checkout succeeded", "prompt_verdict_phrase:judge_whether"),
        ("Judging if payment worked", "prompt_verdict_phrase:judge_whether"),
        ("Judge the test result", "prompt_verdict_phrase:judge_verdict"),
        ("Did the test pass? Return true or false", "prompt_verdict_phrase:did_pass"),
        ("Return true or false for checkout", "prompt_verdict_phrase:return_bool"),
        ("Respond with a boolean", "prompt_verdict_phrase:return_bool"),
        ("Confirm if payment went through", "prompt_verdict_phrase:confirm_if"),
        ("Confirming if cart updated", "prompt_verdict_phrase:confirm_if"),
        ("Confirm whether order exists", "prompt_verdict_phrase:confirm_if"),
        ("Validate if email was accepted", "prompt_verdict_phrase:validate_if"),
        ("Validating whether form passed", "prompt_verdict_phrase:validate_if"),
        ("Determine whether login succeeded", "prompt_verdict_phrase:determine_whether"),
        ("Determining if checkout completed", "prompt_verdict_phrase:determine_whether"),
        ("Check whether order was created", "prompt_verdict_phrase:check_whether"),
        ("Checking whether banner is gone", "prompt_verdict_phrase:check_whether"),
        ("Check if user is logged in", "prompt_verdict_phrase:check_if"),
        ("Checking if total matches", "prompt_verdict_phrase:check_if"),
    ],
)
def test_english_verdict_inflections_blocked(
    english_prompt: str,
    expected_rule: str,
) -> None:
    with pytest.raises(AIOracleForbiddenError) as exc_info:
        validate_no_ai_oracle(english_prompt, entrypoint="ai.read")
    assert exc_info.value.matched_rule == expected_rule


# ---------------------------------------------------------------------------
# 3. Warn mode single-evaluation / single-warning guarantee
# ---------------------------------------------------------------------------


def test_warn_mode_emits_single_warning_when_prompt_and_schema_both_violate() -> None:
    events: list[OracleGuardEvent] = []
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        event = validate_no_ai_oracle(
            "Verify that checkout passed",
            entrypoint="ai.read",
            schema=MultiViolationModel,
            mode="warn",
            on_violation=events.append,
        )

    assert len(caught) == 1
    assert issubclass(caught[0].category, UserWarning)
    assert "prompt_verdict_keyword:verify" in str(caught[0].message)
    assert event is not None
    assert event.mode == "warn"
    assert event.matched_rule == "prompt_verdict_keyword:verify"
    assert events == [event]


def test_warn_mode_emits_single_warning_on_multi_violation_schema() -> None:
    events: list[OracleGuardEvent] = []
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        event = validate_no_ai_oracle(
            "Read checkout state",
            entrypoint="ai.read",
            schema=MultiViolationModel,
            mode="warn",
            on_violation=events.append,
        )

    assert len(caught) == 1
    assert event is not None
    assert event.mode == "warn"
    assert events == [event]


# ---------------------------------------------------------------------------
# 4. Schema bypass vectors (TypedDict, dataclass, NamedTuple, dict/Mapping,
#    Literal, Enum, Union, Annotated, Field/JSON Schema, new verdict fields)
# ---------------------------------------------------------------------------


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
        "isPassing",
        "testOk",
        "testPassed",
    ],
)
def test_unambiguous_verdict_bool_field_names_blocked(field_name: str) -> None:
    model_cls = type(
        f"UnambiguousVerdict_{field_name}",
        (BaseModel,),
        {"__annotations__": {field_name: bool}},
    )
    with pytest.raises(AIOracleForbiddenError) as exc_info:
        validate_no_ai_oracle("Read state", entrypoint="ai.read", schema=model_cls)
    assert exc_info.value.matched_rule == f"schema_verdict_field:{field_name}"


@pytest.mark.parametrize(
    ("schema", "expected_rule_prefix"),
    [
        # Top-level bare bool, RootModel[bool], and tuple[str, bool] verdict schemas
        (bool, "schema_bare_bool"),
        (Optional[bool], "schema_bare_bool"),  # noqa: UP045
        (bool | None, "schema_bare_bool"),
        (Literal[True, False], "schema_bare_bool"),
        (Literal[True], "schema_bare_bool"),
        (Literal[False], "schema_bare_bool"),
        (RootModel[bool], "schema_bare_bool"),
        (BoolRootModel, "schema_bare_bool"),
        (OptionalBoolRootModel, "schema_bare_bool"),
        (Optional[RootModel[bool]], "schema_bare_bool"),  # noqa: UP045
        (TupleBoolRootModel, "schema_bare_bool"),
        (tuple[bool, ...], "schema_bare_bool"),
        (tuple[str, bool], "schema_bare_bool"),
        (tuple[bool, str], "schema_bare_bool"),
        (Optional[tuple[str, bool]], "schema_bare_bool"),  # noqa: UP045
        (tuple[str | None, bool], "schema_bare_bool"),
        (tuple[str, bool | None], "schema_bare_bool"),
        # TypedDict (typing.TypedDict & typing_extensions.TypedDict)
        (VerdictTD, "schema_verdict_field:test_passed"),
        (OptionalVerdictTD, "schema_verdict_field:verdict"),
        (RequiredVerdictTD, "schema_verdict_field:test_ok"),
        (SinglePassedTD, "schema_verdict_field:passed"),
        (list[VerdictTD], "schema_verdict_field:test_passed"),
        (ExtVerdictTD, "schema_verdict_field:test_passed"),
        (ExtOptionalVerdictTD, "schema_verdict_field:verdict"),
        (ExtRequiredVerdictTD, "schema_verdict_field:test_ok"),
        (NestedTypedDictWrapper, "schema_verdict_field:test_passed"),
        (list[ExtVerdictTD], "schema_verdict_field:test_passed"),
        # @dataclass
        (VerdictDC, "schema_verdict_field:test_passed"),
        (SinglePassedDC, "schema_verdict_field:passed"),
        (MetaVerdictDC, "schema_verdict_description:"),
        (NestedDataclassWrapper, "schema_verdict_field:test_passed"),
        # NamedTuple
        (VerdictNT, "schema_verdict_field:assertion_passed"),
        (UntypedVerdictNT, "schema_verdict_field:test_passed"),
        (NestedNamedTupleWrapper, "schema_verdict_field:assertion_passed"),
        # Annotated[...] metadata smuggling
        (
            Annotated[str, Field(description="Verify checkout passed")],
            "schema_verdict_description:",
        ),
        (Annotated[str, "Check if order succeeded"], "schema_verdict_description:"),
        (AnnotatedMetaVerdictModel, "schema_verdict_description:"),
        # Pydantic Field(description / title / alias) & model_config & docstring & nested
        (FieldDescVerdictModel, "schema_verdict_description:"),
        (FieldTitleVerdictModel, "schema_verdict_title:"),
        (FieldAliasVerdictModel, "schema_verdict_field:passed"),
        (ConfigTitleVerdictModel, "schema_verdict_title:"),
        (ConfigExtraVerdictModel, "schema_verdict_description:"),
        (DocstringVerdictModel, "schema_verdict_description:"),
        (NestedDescOuterModel, "schema_verdict_description:"),
        # Raw JSON Schema dicts
        ({"type": "boolean"}, "schema_bare_bool"),
        ({"type": ["boolean", "null"]}, "schema_bare_bool"),
        ({"anyOf": [{"type": "boolean"}, {"type": "null"}]}, "schema_bare_bool"),
        (
            {"type": "array", "prefixItems": [{"type": "string"}, {"type": "boolean"}]},
            "schema_bare_bool",
        ),
        (
            {"type": "array", "items": [{"type": "boolean"}, {"type": "string"}]},
            "schema_bare_bool",
        ),
        (
            {"type": "string", "description": "Verify that user is logged in"},
            "schema_verdict_description:",
        ),
        (
            {"type": "object", "title": "Check if checkout passed", "properties": {}},
            "schema_verdict_title:",
        ),
        (
            {
                "type": "object",
                "properties": {"passed": {"type": "boolean"}},
            },
            "schema_verdict_field:passed",
        ),
        (
            {
                "type": "object",
                "properties": {
                    "order_id": {"type": "string"},
                    "test_passed": {"anyOf": [{"type": "boolean"}, {"type": "null"}]},
                },
            },
            "schema_verdict_field:test_passed",
        ),
        (
            {
                "type": "object",
                "$defs": {
                    "Inner": {
                        "type": "object",
                        "properties": {
                            "note": {"type": "string", "description": "Assert total is 50"}
                        },
                    }
                },
            },
            "schema_verdict_description:",
        ),
    ],
)
def test_schema_bypass_vectors_are_blocked(
    schema: Any,
    expected_rule_prefix: str,
) -> None:
    with pytest.raises(AIOracleForbiddenError) as exc_info:
        validate_no_ai_oracle("Extract page data", entrypoint="ai.read", schema=schema)
    assert exc_info.value.matched_rule.startswith(expected_rule_prefix)


def test_local_pep563_typeddict_and_dataclass_with_unresolved_sibling_caught() -> None:
    class _UnresolvedLocal:
        x: int

    class _LocalTD(TypedDict):
        test_passed: bool
        extra: _UnresolvedLocal

    class _LocalExtTD(ExtTypedDict):
        test_passed: bool
        extra: _UnresolvedLocal

    @dataclasses.dataclass
    class _LocalDC:
        test_ok: bool
        extra: _UnresolvedLocal

    with pytest.raises(AIOracleForbiddenError) as td_exc:
        validate_no_ai_oracle("Read state", entrypoint="ai.read", schema=_LocalTD)
    assert td_exc.value.matched_rule == "schema_verdict_field:test_passed"

    with pytest.raises(AIOracleForbiddenError) as ext_td_exc:
        validate_no_ai_oracle("Read state", entrypoint="ai.read", schema=_LocalExtTD)
    assert ext_td_exc.value.matched_rule == "schema_verdict_field:test_passed"

    with pytest.raises(AIOracleForbiddenError) as dc_exc:
        validate_no_ai_oracle("Read state", entrypoint="ai.read", schema=_LocalDC)
    assert dc_exc.value.matched_rule == "schema_verdict_field:test_ok"


@pytest.mark.parametrize(
    "safe_schema",
    [
        str,
        int,
        float,
        str | int,
        str | int | bool,
        Union[str, int, bool],  # noqa: UP007
        bool | str,
        Optional[str],  # noqa: UP045
        list[float],
        list[tuple[str, bool]],
        tuple[str, int, bool],
        dict[str, str],
        dict[str, bool],
        Mapping[str, float],
        Mapping[str, bool],
        MutableMapping[str, bool],
        Literal["pending", "shipped", "delivered"],
        Literal["loading", "ready", "error"],
        Literal["yes", "no", "maybe"],
        LoanStatus,
        ServiceHealth,
        SafeOrderStatus,
        LoanStatusRootModel,
        FeatureFlagsRootModel,
        FeatureFlagsModel,
        MappingFlagsModel,
        MixedUnionModel,
        DomainBoolAttributesModel,
        SingleDomainBoolModel,
        WidgetStateModel,
        SurveyChoiceModel,
        LoanDecisionModel,
        SafeProductTD,
        ExtSafeProductTD,
        SafeOrderDC,
        SafeItemNT,
        SafeOrderSummary,
        RecursiveSafeNode,
        Annotated[str, Field(description="Customer shipping city")],
        {"type": ["string", "integer", "boolean"]},
        {"type": "object", "additionalProperties": {"type": "boolean"}},
        {
            "type": "object",
            "title": "Order Summary",
            "properties": {
                "order_id": {"type": "string", "description": "Unique order id"},
                "in_stock": {"type": "boolean"},
                "is_verified": {"type": "boolean"},
                "valid": {"type": "boolean"},
                "confirmed": {"type": "boolean"},
                "failed": {"type": "boolean"},
            },
        },
    ],
)
def test_legitimate_non_verdict_schemas_still_allowed(safe_schema: Any) -> None:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert (
            validate_no_ai_oracle(
                "Extract order details",
                entrypoint="ai.read",
                schema=safe_schema,
            )
            is None
        )
    assert caught == []


# ---------------------------------------------------------------------------
# 5. VerificationReport.all_failures for auth_matrix, fuzz, and idempotency
# ---------------------------------------------------------------------------


def test_verification_report_all_failures_includes_auth_matrix_fuzz_and_idempotency() -> None:
    auth_fail = AuthMatrixReport(
        total_checks=2,
        passed_checks=1,
        failed_checks=1,
        passed=False,
        violations=[
            AuthMatrixFinding(
                case_name="get-secret-order",
                method="GET",
                path="/api/orders/99",
                role="viewer",
                expected_statuses=[403],
                actual_status=200,
                passed=False,
                message="BOLA violation: viewer received 200 instead of [403]",
            )
        ],
    )
    fuzz_fail = FuzzReport(
        seed=7,
        total_cases=10,
        endpoints_tested=["POST /api/orders"],
        server_errors=1,
        passed=False,
        findings=[
            FuzzFinding(
                case_id="case-1",
                method="POST",
                path="/api/orders",
                mutation="null_byte",
                status=500,
                kind="server_error",
                severity=SecuritySeverity.HIGH,
                message="Unhandled 500 Internal Server Error on null_byte",
            )
        ],
    )
    idem_fail = IdempotencyReport(
        method="POST",
        path="/api/payments",
        concurrency=5,
        statuses=[201, 201, 201, 201, 201],
        success_count=5,
        unique_ids=["pay-1", "pay-2"],
        duplicate_ids_detected=True,
        passed=False,
        message="Duplicate resources created under concurrent replay (2 unique IDs)",
    )

    report = VerificationReport(
        passed=False,
        auth_matrix_reports=[auth_fail],
        fuzz_reports=[fuzz_fail],
        idempotency_reports=[idem_fail],
    )

    failures = report.all_failures
    assert len(failures) == 3
    assert (
        "[auth_matrix:viewer:GET /api/orders/99] BOLA violation: viewer received 200 instead of [403]"
        in failures
    )
    assert (
        "[fuzz:server_error:POST /api/orders] Unhandled 500 Internal Server Error on null_byte"
        in failures
    )
    assert (
        "[idempotency:POST /api/payments] Duplicate resources created under concurrent replay (2 unique IDs)"
        in failures
    )


def test_verification_report_all_failures_excludes_passing_reports_and_handles_fallbacks() -> None:
    passing_report = VerificationReport(
        passed=True,
        auth_matrix_reports=[AuthMatrixReport(total_checks=2, passed_checks=2, passed=True)],
        fuzz_reports=[FuzzReport(seed=1, total_cases=5, passed=True)],
        idempotency_reports=[
            IdempotencyReport(method="POST", path="/api/charge", passed=True, message="OK")
        ],
    )
    assert passing_report.all_failures == []

    # Failed reports without detailed violations/findings/message still produce clear entries
    fallback_report = VerificationReport(
        passed=False,
        auth_matrix_reports=[
            AuthMatrixReport(
                total_checks=2,
                passed_checks=1,
                failed_checks=1,
                passed=False,
                results=[
                    AuthMatrixFinding(
                        method="DELETE",
                        path="/api/users/1",
                        role="guest",
                        expected_statuses=[401, 403],
                        actual_status=204,
                        passed=False,
                    )
                ],
            ),
            AuthMatrixReport(total_checks=3, passed_checks=2, failed_checks=1, passed=False),
        ],
        fuzz_reports=[
            FuzzReport(seed=99, server_errors=2, stack_trace_leaks=1, secret_leaks=0, passed=False)
        ],
        idempotency_reports=[
            IdempotencyReport(
                method="POST",
                path="/api/checkout",
                statuses=[200, 200],
                duplicate_ids_detected=True,
                passed=False,
            )
        ],
    )

    failures = fallback_report.all_failures
    assert len(failures) == 4
    assert "[auth_matrix:guest:DELETE /api/users/1] expected [401, 403], got 204" in failures
    assert "[auth_matrix] 1/3 authorization check(s) failed" in failures
    assert "[fuzz:seed=99] 5xx=2, stack_traces=1, secret_leaks=0" in failures
    assert any(
        f.startswith("[idempotency:POST /api/checkout]") and "duplicate_ids=True" in f
        for f in failures
    )
