"""Bounded AI browser actuator (`ai.achieve`) and typed page sensor (`ai.read`).

Zero-Trust Separation of Powers:
`AIDriver` can ONLY drive the browser UI and extract typed data from the page.
It deliberately exposes NO `assert_that()` or `verify()` oracle API; final
pass/fail judgment belongs exclusively to the deterministic Human Assertion Harness.
"""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Sequence
from typing import Any, TypeVar

from pydantic import TypeAdapter, ValidationError

from reinwright.core.grounding import draw_action_marker
from reinwright.exceptions import (
    ActionExecutionError,
    GoalTimeoutError,
    MaxStepsExceededError,
    SensorValidationError,
)
from reinwright.protocols import BrowserDriver, HarnessHook, LLMProvider
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AgentConfig,
    ExtractionRecord,
    GoalResult,
    PageSnapshot,
    StepRecord,
)

T = TypeVar("T")


def _schema_display_name(schema: Any) -> str:
    """Return a concise human-readable name for a Pydantic model or Python type."""
    name = getattr(schema, "__name__", None)
    if isinstance(name, str) and name:
        return name
    return str(schema)


def _merge_context(context: str | None, data: dict[str, Any] | None) -> str | None:
    """Combine optional free-form context and structured input data for the LLM."""
    parts: list[str] = []
    if context:
        parts.append(context.strip())
    if data is not None:
        serialized = json.dumps(data, indent=2, default=str)
        parts.append(f"Input data:\n{serialized}")
    return "\n\n".join(parts) if parts else None


def _annotate_step_screenshot(
    snapshot: PageSnapshot,
    action: AgentAction,
    outcome: ActionOutcome,
) -> str | None:
    """Return a base64 PNG annotated with Set-of-Mark boxes and an action target marker."""
    base_b64 = (
        snapshot.annotated_screenshot_b64
        or snapshot.screenshot_b64
        or outcome.screenshot_b64
    )
    if outcome.target_x is None or outcome.target_y is None:
        return snapshot.annotated_screenshot_b64 or outcome.screenshot_b64

    if not base_b64:
        return None

    try:
        raw_png = base64.b64decode(base_b64)
        label = action.action.value.upper()
        if action.mark_id is not None:
            label = f"{label} #{action.mark_id}"
        marked_png = draw_action_marker(
            raw_png,
            outcome.target_x,
            outcome.target_y,
            label=label,
            viewport_width=snapshot.viewport_width,
            viewport_height=snapshot.viewport_height,
        )
        return PageSnapshot.encode_png(marked_png)
    except Exception:
        return base_b64


class AIDriver:
    """Bounded browser actuator (`achieve`) and typed data sensor (`read`)."""

    def __init__(
        self,
        driver: BrowserDriver,
        provider: LLMProvider,
        *,
        config: AgentConfig | None = None,
        hooks: Sequence[HarnessHook] | None = None,
    ) -> None:
        self.driver = driver
        self.provider = provider
        self.config = config or AgentConfig()
        self._hooks: list[HarnessHook] = list(hooks or ())

    def add_hook(self, hook: HarnessHook) -> None:
        """Register an additional lifecycle hook."""
        self._hooks.append(hook)

    def goto(self, url: str) -> None:
        """Navigate the browser to `url`."""
        self.driver.goto(url)

    def achieve(
        self,
        goal: str,
        *,
        max_steps: int | None = None,
        timeout_s: float | None = None,
        context: str | None = None,
        data: dict[str, Any] | None = None,
    ) -> GoalResult:
        """Drive the browser UI toward `goal` within strict step and timeout bounds.

        NOTE: `GoalResult(completed=True)` only indicates the AI actuator stopped
        driving. Under Zero-Trust, it NEVER implies a test passed.
        """
        effective_max_steps = max_steps if max_steps is not None else self.config.max_steps
        effective_timeout_s = timeout_s if timeout_s is not None else self.config.timeout_s
        effective_context = _merge_context(context, data)

        for hook in self._hooks:
            hook.on_goal_start(goal)

        goal_start = time.perf_counter()
        steps: list[StepRecord] = []

        for step_index in range(1, effective_max_steps + 1):
            elapsed_s = time.perf_counter() - goal_start
            if elapsed_s >= effective_timeout_s:
                self._notify_goal_end(
                    goal=goal,
                    completed=False,
                    steps=steps,
                    goal_start=goal_start,
                    final_reason=f"Timed out after {effective_timeout_s:.1f}s",
                )
                raise GoalTimeoutError(goal, effective_timeout_s)

            step_start = time.perf_counter()
            snapshot = self.driver.snapshot()
            url_before = snapshot.url

            action = self.provider.decide_action(
                goal=goal,
                snapshot=snapshot,
                history=tuple(steps),
                context=effective_context,
            )

            if action.action == ActionType.DONE:
                step_duration_ms = (time.perf_counter() - step_start) * 1000.0
                url_after = self.driver.current_url() or url_before
                outcome = ActionOutcome(
                    success=True,
                    target_description="done",
                    url_after=url_after,
                    duration_ms=step_duration_ms,
                )
                step = StepRecord(
                    step_index=step_index,
                    goal=goal,
                    url_before=url_before,
                    url_after=url_after,
                    action=action,
                    outcome=outcome,
                    duration_ms=step_duration_ms,
                    screenshot_b64=snapshot.screenshot_b64,
                    annotated_screenshot_b64=snapshot.annotated_screenshot_b64,
                )
                steps.append(step)
                for hook in self._hooks:
                    hook.on_step_complete(step)

                result = self._notify_goal_end(
                    goal=goal,
                    completed=True,
                    steps=steps,
                    goal_start=goal_start,
                    final_reason=action.reason,
                )
                return result

            if action.action == ActionType.FAIL:
                step_duration_ms = (time.perf_counter() - step_start) * 1000.0
                reason = action.reason or "AI reported failure"
                url_after = self.driver.current_url() or url_before
                outcome = ActionOutcome(
                    success=False,
                    error=reason,
                    target_description="fail",
                    url_after=url_after,
                    duration_ms=step_duration_ms,
                )
                step = StepRecord(
                    step_index=step_index,
                    goal=goal,
                    url_before=url_before,
                    url_after=url_after,
                    action=action,
                    outcome=outcome,
                    duration_ms=step_duration_ms,
                    screenshot_b64=snapshot.screenshot_b64,
                    annotated_screenshot_b64=snapshot.annotated_screenshot_b64,
                )
                steps.append(step)
                for hook in self._hooks:
                    hook.on_step_complete(step)

                self._notify_goal_end(
                    goal=goal,
                    completed=False,
                    steps=steps,
                    goal_start=goal_start,
                    final_reason=reason,
                )
                raise ActionExecutionError(reason)

            # Enforce wall-clock timeout if LLM inference itself exceeded the budget.
            if (time.perf_counter() - goal_start) >= effective_timeout_s:
                self._notify_goal_end(
                    goal=goal,
                    completed=False,
                    steps=steps,
                    goal_start=goal_start,
                    final_reason=f"Timed out after {effective_timeout_s:.1f}s",
                )
                raise GoalTimeoutError(goal, effective_timeout_s)

            outcome = self.driver.execute_action(action, snapshot.marks)
            step_duration_ms = (time.perf_counter() - step_start) * 1000.0
            url_after = outcome.url_after or self.driver.current_url() or url_before
            annotated_b64 = _annotate_step_screenshot(snapshot, action, outcome)
            raw_b64 = snapshot.screenshot_b64 or outcome.screenshot_b64

            step = StepRecord(
                step_index=step_index,
                goal=goal,
                url_before=url_before,
                url_after=url_after,
                action=action,
                outcome=outcome,
                duration_ms=step_duration_ms,
                screenshot_b64=raw_b64,
                annotated_screenshot_b64=annotated_b64,
            )
            steps.append(step)
            for hook in self._hooks:
                hook.on_step_complete(step)

            if self.config.step_delay_ms > 0 and step_index < effective_max_steps:
                remaining_s = effective_timeout_s - (time.perf_counter() - goal_start)
                if remaining_s > 0:
                    time.sleep(min(self.config.step_delay_ms / 1000.0, remaining_s))

        self._notify_goal_end(
            goal=goal,
            completed=False,
            steps=steps,
            goal_start=goal_start,
            final_reason=f"Exceeded max_steps={effective_max_steps}",
        )
        raise MaxStepsExceededError(goal, effective_max_steps)

    def _notify_goal_end(
        self,
        *,
        goal: str,
        completed: bool,
        steps: list[StepRecord],
        goal_start: float,
        final_reason: str,
    ) -> GoalResult:
        final_url = self.driver.current_url() or (steps[-1].url_after if steps else "")
        result = GoalResult(
            goal=goal,
            completed=completed,
            steps_taken=len(steps),
            final_url=final_url,
            duration_ms=(time.perf_counter() - goal_start) * 1000.0,
            final_reason=final_reason,
            steps=list(steps),
        )
        for hook in self._hooks:
            hook.on_goal_end(result)
        return result

    def read(
        self,
        prompt: str,
        schema: type[T],
        *,
        include_screenshot: bool = True,
    ) -> T:
        """Extract typed data from the current page and validate strictly via Pydantic v2."""
        start = time.perf_counter()
        snapshot = self.driver.snapshot()
        adapter: TypeAdapter[T] = TypeAdapter(schema)
        schema_name = _schema_display_name(schema)

        inner_schema = adapter.json_schema()
        wrapped = inner_schema.get("type") != "object"
        if wrapped:
            wire_schema: dict[str, Any] = {
                "type": "object",
                "properties": {"value": inner_schema},
                "required": ["value"],
                "additionalProperties": False,
            }
            if "$defs" in inner_schema:
                wire_schema["$defs"] = inner_schema.pop("$defs")
        else:
            wire_schema = inner_schema

        raw_output = self.provider.extract(
            prompt=prompt,
            json_schema=wire_schema,
            snapshot=snapshot,
            include_screenshot=include_screenshot,
        )

        candidate = (
            raw_output["value"]
            if wrapped and isinstance(raw_output, dict) and "value" in raw_output
            else raw_output
        )

        try:
            # Guard against Python's `bool` being a subclass of `int` when extracting numbers.
            if schema in (int, float) and isinstance(candidate, bool):
                raise TypeError(f"Expected {schema_name}, got boolean {candidate!r}")
            validated = adapter.validate_python(candidate)
        except (ValidationError, TypeError, ValueError) as exc:
            duration_ms = (time.perf_counter() - start) * 1000.0
            record = ExtractionRecord(
                prompt=prompt,
                schema_name=schema_name,
                url=snapshot.url,
                raw_output=raw_output,
                validated_output=None,
                succeeded=False,
                error=str(exc),
                duration_ms=duration_ms,
            )
            for hook in self._hooks:
                hook.on_extraction(record)
            raise SensorValidationError(
                f"ai.read() output failed validation against schema {schema_name}: {exc}",
                raw_output=raw_output,
            ) from exc

        duration_ms = (time.perf_counter() - start) * 1000.0
        validated_serializable = adapter.dump_python(validated, mode="json")
        record = ExtractionRecord(
            prompt=prompt,
            schema_name=schema_name,
            url=snapshot.url,
            raw_output=raw_output,
            validated_output=validated_serializable,
            succeeded=True,
            error=None,
            duration_ms=duration_ms,
        )
        for hook in self._hooks:
            hook.on_extraction(record)
        return validated
