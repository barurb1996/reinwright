"""Consecutive-repeat loop / stall detection for `AIDriver.achieve()`."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from reinwright.types import ActionType, StepRecord

_NON_TEXT_ACTIONS: frozenset[ActionType] = frozenset(
    {
        ActionType.CLICK,
        ActionType.TAP,
        ActionType.LONG_PRESS,
        ActionType.HOVER,
        ActionType.DOUBLE_CLICK,
        ActionType.RIGHT_CLICK,
    }
)


def step_repeat_signature(step: StepRecord) -> tuple[Any, ...]:
    """Return a canonical signature used by the consecutive-repeat loop detector."""
    sig_text = None if step.action.action in _NON_TEXT_ACTIONS else step.action.text
    return (
        step.url_before,
        step.action.action,
        step.action.mark_id,
        sig_text,
        step.action.x,
        step.action.y,
    )


def count_consecutive_repeats(steps: Sequence[StepRecord], url_before: str) -> int:
    """Count trailing consecutive identical actions on `url_before` with no URL change."""
    if len(steps) < 2:
        return 0
    last_sig = step_repeat_signature(steps[-1])
    repeat_count = 0
    for prev_step in reversed(steps):
        if (
            prev_step.url_before == url_before
            and (not prev_step.url_after or prev_step.url_after == prev_step.url_before)
            and step_repeat_signature(prev_step) == last_sig
        ):
            repeat_count += 1
        else:
            break
    return repeat_count


def build_loop_warning(
    last_step: StepRecord,
    url_before: str,
    repeat_count: int,
) -> str | None:
    """Build a corrective prompt warning when repeated no-progress steps are detected."""
    if repeat_count >= 3:
        return (
            f"CRITICAL LOOP WARNING ({repeat_count} repeats): The last "
            f"{repeat_count} consecutive steps repeated the identical action "
            f"({last_step.action.action.value}, mark_id={last_step.action.mark_id}, "
            f"text={last_step.action.text!r}) on {url_before!r} without changing "
            "the URL. CORRECTIVE STRATEGY REQUIRED: DO NOT repeat this action or "
            f"target mark_id={last_step.action.mark_id} again. Choose a different "
            "element/mark_id, scroll to reveal hidden controls, use "
            "action='select' for <select> dropdowns, or return action='done' if "
            "the goal is already satisfied."
        )
    if repeat_count == 2:
        return (
            f"LOOP WARNING: The last 2 consecutive steps repeated the identical action "
            f"({last_step.action.action.value}, mark_id={last_step.action.mark_id}, "
            f"text={last_step.action.text!r}) on {url_before!r} without changing the URL. "
            "Switch strategy immediately (e.g., use action='select' with mark_id and "
            "an option label/value on <select> elements instead of 'click', or return "
            "action='done' if the goal is already complete)."
        )
    return None


def annotate_loop_step(last_step: StepRecord, repeat_count: int) -> StepRecord:
    """Return a copy of `last_step` annotated with an inline loop-breaker hint."""
    last_reason = last_step.action.reason or ""
    hint_suffix = (
        f" [LOOP DETECTED x{repeat_count}: DO NOT repeat "
        f"{last_step.action.action.value} on "
        f"mark_id={last_step.action.mark_id}; try a different control/"
        "strategy or return done]"
    )
    annotated_action = last_step.action.model_copy(
        update={"reason": f"{last_reason}{hint_suffix}".strip()}
    )
    return last_step.model_copy(update={"action": annotated_action})


def apply_loop_guard(
    steps: Sequence[StepRecord],
    *,
    url_before: str,
    context: str | None,
) -> tuple[str | None, list[StepRecord]]:
    """Inspect `steps` for consecutive stalls and enrich `(context, history)` accordingly."""
    step_context = context
    step_history: list[StepRecord] = list(steps)
    repeat_count = count_consecutive_repeats(steps, url_before)
    if repeat_count < 2:
        return step_context, step_history

    last_step = steps[-1]
    loop_warning = build_loop_warning(last_step, url_before, repeat_count)
    if loop_warning:
        step_context = f"{step_context}\n\n{loop_warning}" if step_context else loop_warning
    if repeat_count >= 3:
        step_history[-1] = annotate_loop_step(last_step, repeat_count)
    return step_context, step_history


# Private backward-compatibility alias
_step_repeat_signature = step_repeat_signature

__all__ = [
    "_step_repeat_signature",
    "annotate_loop_step",
    "apply_loop_guard",
    "build_loop_warning",
    "count_consecutive_repeats",
    "step_repeat_signature",
]
