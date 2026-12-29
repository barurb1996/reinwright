"""Offline unit tests for grounding, screenshot annotation, and AIDriver.

Verifies Set-of-Mark element mapping, Pillow click-marker annotation, multi-step
`ai.achieve()` execution across all primitive actions, `max_steps` & timeout
guardrails, and strict Pydantic / primitive validation in `ai.read()`.
"""

from __future__ import annotations

import io
import time
from collections.abc import Sequence
from typing import Any

import pytest
from pydantic import BaseModel

from reinwright.core.agent import AIDriver
from reinwright.core.grounding import draw_action_marker
from reinwright.core.providers import MockProvider
from reinwright.exceptions import (
    ActionExecutionError,
    GoalTimeoutError,
    MaxStepsExceededError,
    SensorValidationError,
)
from reinwright.protocols import BrowserDriver, HarnessHook
from reinwright.types import (
    ActionType,
    AgentAction,
    AgentConfig,
    ExtractionRecord,
    GoalResult,
    PageSnapshot,
    StepRecord,
)
from tests.conftest import FakeBrowserDriver, make_png_bytes


class CheckoutSummary(BaseModel):
    subtotal: float
    tax: float
    total: float
    items: list[str]


class RecordingHook:
    """Minimal HarnessHook implementation to audit AIDriver lifecycle events."""

    def __init__(self) -> None:
        self.goals_started: list[str] = []
        self.steps: list[StepRecord] = []
        self.goals_ended: list[GoalResult] = []
        self.extractions: list[ExtractionRecord] = []

    def on_goal_start(self, goal: str) -> None:
        self.goals_started.append(goal)

    def on_step_complete(self, step: StepRecord) -> None:
        self.steps.append(step)

    def on_goal_end(self, result: GoalResult) -> None:
        self.goals_ended.append(result)

    def on_extraction(self, record: ExtractionRecord) -> None:
        self.extractions.append(record)


class SlowProvider:
    """Deterministic provider that sleeps to test wall-clock timeout enforcement."""

    name = "slow"

    def __init__(self, delay_s: float = 0.08) -> None:
        self._delay_s = delay_s

    def decide_action(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
    ) -> AgentAction:
        time.sleep(self._delay_s)
        return AgentAction(action=ActionType.WAIT, duration_ms=10, reason="Still waiting")

    def extract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool = True,
    ) -> Any:
        return {}


class TestGroundingAndAnnotation:
    def test_fake_driver_satisfies_browser_driver_protocol(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        assert isinstance(fake_driver, BrowserDriver)

    def test_draw_action_marker_annotates_png_without_changing_dimensions(self) -> None:
        pil_img = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
        raw_png = make_png_bytes(width=200, height=120, color=(255, 255, 255))
        annotated_png = draw_action_marker(raw_png, x=80.0, y=60.0, label="CLICK #3")

        assert isinstance(annotated_png, bytes)
        assert annotated_png != raw_png

        orig_img = pil_img.open(io.BytesIO(raw_png))
        ann_img = pil_img.open(io.BytesIO(annotated_png))
        assert ann_img.size == orig_img.size

        # Pixels around (80, 60) should be visibly modified by the concentric ring/marker
        region_changed = any(
            ann_img.getpixel((px, py)) != orig_img.getpixel((px, py))
            for px in range(60, 101)
            for py in range(40, 81)
        )
        assert region_changed

    def test_snapshot_encode_and_decode_roundtrip(self, sample_png: bytes) -> None:
        encoded = PageSnapshot.encode_png(sample_png)
        snap = PageSnapshot(
            url="https://app.example.com",
            screenshot_b64=encoded,
            annotated_screenshot_b64=encoded,
        )
        assert snap.decode_screenshot(annotated=False) == sample_png
        assert snap.decode_screenshot(annotated=True) == sample_png


class TestAIDriverAchieve:
    def test_separation_of_powers_no_ai_assert_api(self, fake_driver: FakeBrowserDriver) -> None:
        ai = AIDriver(fake_driver, MockProvider())
        assert not hasattr(ai, "assert_that")
        assert not hasattr(ai, "verify")
        assert not hasattr(ai, "ai_assert")

    def test_multi_step_all_primitive_actions_and_hooks(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        def on_action(driver: FakeBrowserDriver, action: AgentAction, step_num: int) -> None:
            if action.action == ActionType.CLICK and action.mark_id == 3:
                driver.set_state(
                    url="https://app.example.com/dashboard",
                    title="Dashboard",
                    page_text="Welcome back!",
                )

        driver = FakeBrowserDriver(on_action=on_action)
        provider = MockProvider(
            actions=[
                AgentAction(
                    action=ActionType.NAVIGATE,
                    url="https://app.example.com/login",
                    reason="Open login page",
                ),
                AgentAction(
                    action=ActionType.FILL,
                    mark_id=1,
                    text="alice",
                    reason="Fill username",
                ),
                AgentAction(
                    action=ActionType.TYPE,
                    mark_id=2,
                    text="s3cr3t",
                    reason="Type password",
                ),
                AgentAction(
                    action=ActionType.SELECT,
                    mark_id=4,
                    text="Price (low to high)",
                    reason="Choose sort order",
                ),
                AgentAction(
                    action=ActionType.PRESS,
                    key="Tab",
                    reason="Move focus",
                ),
                AgentAction(
                    action=ActionType.SCROLL,
                    direction="down",
                    amount=250,
                    reason="Reveal submit button",
                ),
                AgentAction(
                    action=ActionType.WAIT,
                    duration_ms=10,
                    reason="Wait briefly",
                ),
                AgentAction(
                    action=ActionType.CLICK,
                    mark_id=3,
                    reason="Click Login",
                ),
                AgentAction(
                    action=ActionType.DONE,
                    reason="Landed on dashboard",
                ),
            ]
        )
        hook = RecordingHook()
        assert isinstance(hook, HarnessHook)

        ai = AIDriver(
            driver,
            provider,
            config=AgentConfig(max_steps=15, step_delay_ms=0),
            hooks=[hook],
        )

        result = ai.achieve("Log into the application")

        assert isinstance(result, GoalResult)
        assert result.completed is True
        assert result.final_url == "https://app.example.com/dashboard"
        assert result.steps_taken >= 8
        assert hook.goals_started == ["Log into the application"]
        assert len(hook.goals_ended) == 1
        assert len(hook.steps) == result.steps_taken

        executed_types = [a.action for a in driver.executed_actions]
        for expected_type in (
            ActionType.NAVIGATE,
            ActionType.FILL,
            ActionType.TYPE,
            ActionType.SELECT,
            ActionType.PRESS,
            ActionType.SCROLL,
            ActionType.WAIT,
            ActionType.CLICK,
        ):
            assert expected_type in executed_types

        # Click step resolved Set-of-Mark #3 coordinates and recorded an annotated screenshot
        click_steps = [s for s in result.steps if s.action.action == ActionType.CLICK]
        assert len(click_steps) == 1
        assert click_steps[0].outcome.target_x == pytest.approx(60.0)
        assert click_steps[0].outcome.target_y == pytest.approx(88.0)
        assert click_steps[0].annotated_screenshot_b64 is not None

    def test_max_steps_exceeded_raises(self, fake_driver: FakeBrowserDriver) -> None:
        provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.CLICK, mark_id=3, reason="Try 1"),
                AgentAction(action=ActionType.CLICK, mark_id=3, reason="Try 2"),
                AgentAction(action=ActionType.CLICK, mark_id=3, reason="Try 3"),
            ]
        )
        ai = AIDriver(
            fake_driver,
            provider,
            config=AgentConfig(max_steps=2, step_delay_ms=0),
        )

        with pytest.raises(MaxStepsExceededError) as exc_info:
            ai.achieve("Never completes", max_steps=2)

        assert exc_info.value.max_steps == 2
        assert "Never completes" in exc_info.value.goal

    def test_timeout_exceeded_raises(self, fake_driver: FakeBrowserDriver) -> None:
        ai = AIDriver(
            fake_driver,
            SlowProvider(delay_s=0.06),
            config=AgentConfig(max_steps=10, timeout_s=0.1, step_delay_ms=0),
        )

        with pytest.raises(GoalTimeoutError) as exc_info:
            ai.achieve("Too slow goal", timeout_s=0.05)

        assert exc_info.value.goal == "Too slow goal"

    def test_fail_action_raises_action_execution_error(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        provider = MockProvider(
            actions=[AgentAction(action=ActionType.FAIL, reason="Button is disabled")]
        )
        hook = RecordingHook()
        ai = AIDriver(
            fake_driver,
            provider,
            config=AgentConfig(step_delay_ms=0),
            hooks=[hook],
        )

        with pytest.raises(ActionExecutionError, match="Button is disabled"):
            ai.achieve("Submit disabled form")

        assert len(hook.goals_started) == 1


class TestAIDriverTypedRead:
    def test_read_pydantic_model_validates_and_records_extraction(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        provider = MockProvider(
            extractions=[
                {
                    "subtotal": 29.99,
                    "tax": 2.40,
                    "total": 32.39,
                    "items": ["Sauce Labs Backpack"],
                }
            ]
        )
        hook = RecordingHook()
        ai = AIDriver(fake_driver, provider, hooks=[hook])

        summary = ai.read("Extract checkout summary", CheckoutSummary)

        assert isinstance(summary, CheckoutSummary)
        assert summary.subtotal == pytest.approx(29.99)
        assert summary.tax == pytest.approx(2.40)
        assert summary.total == pytest.approx(32.39)
        assert summary.items == ["Sauce Labs Backpack"]
        assert len(hook.extractions) == 1
        assert hook.extractions[0].succeeded is True
        assert hook.extractions[0].schema_name == "CheckoutSummary"

    @pytest.mark.parametrize(
        ("schema", "raw_payload", "expected"),
        [
            (float, {"value": 49.95}, 49.95),
            (int, {"value": 7}, 7),
            (str, {"value": "Order #1024"}, "Order #1024"),
            (bool, {"value": True}, True),
            (list[str], {"value": ["Buy milk", "Walk dog"]}, ["Buy milk", "Walk dog"]),
        ],
    )
    def test_read_primitives_and_generics(
        self,
        fake_driver: FakeBrowserDriver,
        schema: Any,
        raw_payload: Any,
        expected: Any,
    ) -> None:
        provider = MockProvider(extractions=[raw_payload])
        # Bare `bool` coercion is only allowed when the Zero-Trust Oracle Guard is
        # explicitly disabled (strict mode intentionally blocks bare `bool`).
        config = AgentConfig(oracle_guard_mode="off") if schema is bool else None
        ai = AIDriver(fake_driver, provider, config=config)

        value = ai.read("Extract typed value", schema)
        assert value == expected

    def test_read_invalid_pydantic_payload_raises_sensor_validation_error(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        provider = MockProvider(
            extractions=[{"subtotal": "not-a-float", "tax": None, "items": "wrong"}]
        )
        hook = RecordingHook()
        ai = AIDriver(fake_driver, provider, hooks=[hook])

        with pytest.raises(SensorValidationError) as exc_info:
            ai.read("Extract checkout summary", CheckoutSummary)

        assert exc_info.value.raw_output is not None
        assert len(hook.extractions) == 1
        assert hook.extractions[0].succeeded is False
        assert hook.extractions[0].error is not None

    def test_read_invalid_primitive_raises_sensor_validation_error(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        provider = MockProvider(extractions=[{"value": "definitely-not-an-int"}])
        ai = AIDriver(fake_driver, provider)

        with pytest.raises(SensorValidationError):
            ai.read("Read item count", int)
