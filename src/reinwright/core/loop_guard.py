"""Consecutive-repeat loop / stall detection for `AIDriver.achieve()`."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from urllib.parse import urlparse, urlunparse

from reinwright.core.replay_cache import (
    _normalize_fragment,
    _normalize_query_string,
    normalize_selector_for_fingerprint,
    normalize_text_for_fingerprint,
)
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


_SCROLL_ACTIONS: frozenset[ActionType] = frozenset(
    {
        ActionType.SCROLL,
        ActionType.SWIPE,
    }
)
_SCROLL_WARN_THRESHOLD = 6
_SCROLL_CRITICAL_THRESHOLD = 8


def _normalize_url_for_loop(url: str) -> str:
    """Normalize *url* by stripping volatile cache-bust/tracking query params for loop detection."""
    cleaned = str(url or "").strip()
    if not cleaned:
        return ""
    parsed = urlparse(cleaned)
    norm_query = _normalize_query_string(parsed.query)
    norm_frag = _normalize_fragment(parsed.fragment)
    if parsed.scheme and parsed.netloc:
        return urlunparse(
            (
                parsed.scheme.lower(),
                parsed.netloc.lower(),
                parsed.path or "/",
                "",
                norm_query,
                norm_frag,
            )
        )
    base = parsed.path or "/"
    if norm_query:
        base = f"{base}?{norm_query}"
    if norm_frag:
        base = f"{base}#{norm_frag}"
    return base


def normalize_target_description(desc: str) -> str:
    """Normalize dynamic counters/timestamps/ephemeral IDs in an ``ActionOutcome.target_description``."""
    cleaned = str(desc or "").strip()
    if not cleaned:
        return ""
    return normalize_text_for_fingerprint(normalize_selector_for_fingerprint(cleaned))


def step_repeat_signature(step: StepRecord) -> tuple[Any, ...]:
    """Return a canonical signature used by the consecutive-repeat loop detector."""
    sig_text = None if step.action.action in _NON_TEXT_ACTIONS else step.action.text
    file_paths_sig = (
        tuple(step.action.file_paths) if step.action.file_paths is not None else None
    )
    action_url_sig = _normalize_url_for_loop(step.action.url) if step.action.url else step.action.url
    return (
        _normalize_url_for_loop(step.url_before),
        step.action.action,
        step.action.mark_id,
        sig_text,
        step.action.x,
        step.action.y,
        step.action.key,
        step.action.direction,
        step.action.amount,
        action_url_sig,
        step.action.target_mark_id,
        step.action.target_x,
        step.action.target_y,
        file_paths_sig,
        step.action.dialog_action,
        step.action.dialog_prompt_text,
        step.action.tab_index,
    )


def count_consecutive_repeats(steps: Sequence[StepRecord], url_before: str) -> int:
    """Count trailing consecutive identical actions on `url_before` with no URL change."""
    if len(steps) < 2:
        return 0
    norm_url_before = _normalize_url_for_loop(url_before)
    last_sig = step_repeat_signature(steps[-1])
    repeat_count = 0
    for prev_step in reversed(steps):
        prev_before = _normalize_url_for_loop(prev_step.url_before)
        prev_after = _normalize_url_for_loop(prev_step.url_after) if prev_step.url_after else ""
        if (
            prev_before == norm_url_before
            and (not prev_after or prev_after == prev_before)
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
    is_scroll = last_step.action.action in _SCROLL_ACTIONS
    warn_threshold = _SCROLL_WARN_THRESHOLD if is_scroll else 2
    critical_threshold = _SCROLL_CRITICAL_THRESHOLD if is_scroll else 3
    if repeat_count < warn_threshold:
        return None
    if repeat_count >= critical_threshold:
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
    return (
        f"LOOP WARNING: The last {repeat_count} consecutive steps repeated the identical action "
        f"({last_step.action.action.value}, mark_id={last_step.action.mark_id}, "
        f"text={last_step.action.text!r}) on {url_before!r} without changing the URL. "
        "Switch strategy immediately (e.g., use action='select' with mark_id and "
        "an option label/value on <select> elements instead of 'click', or return "
        "action='done' if the goal is already complete)."
    )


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


def count_oscillation_cycles(steps: Sequence[StepRecord], url_before: str) -> int:
    """Count trailing 2-step oscillation cycles (``A -> B -> A -> B``) on ``url_before``.

    Returns the number of complete alternating ``(A, B)`` cycles (>= 2) where ``A != B``
    and no step changed the URL, or ``0`` if no oscillation is present.
    """
    if len(steps) < 4:
        return 0

    norm_url_before = _normalize_url_for_loop(url_before)

    def _stays_on_url(step: StepRecord) -> bool:
        step_before = _normalize_url_for_loop(step.url_before)
        step_after = _normalize_url_for_loop(step.url_after) if step.url_after else ""
        return step_before == norm_url_before and (not step_after or step_after == step_before)

    last = steps[-1]
    prev = steps[-2]
    if not (_stays_on_url(last) and _stays_on_url(prev)):
        return 0

    sig_b = step_repeat_signature(last)
    sig_a = step_repeat_signature(prev)
    if sig_a == sig_b:
        return 0

    cycles = 1
    idx = len(steps) - 4
    while idx >= 0:
        step_a = steps[idx]
        step_b = steps[idx + 1]
        if (
            _stays_on_url(step_a)
            and _stays_on_url(step_b)
            and step_repeat_signature(step_a) == sig_a
            and step_repeat_signature(step_b) == sig_b
        ):
            cycles += 1
            idx -= 2
        else:
            break

    return cycles if cycles >= 2 else 0


def build_oscillation_warning(
    step_a: StepRecord,
    step_b: StepRecord,
    url_before: str,
    cycle_count: int,
) -> str | None:
    """Build a corrective prompt warning when a 2-step ``A -> B -> A -> B`` loop is detected."""
    if cycle_count < 2:
        return None
    desc_a = f"({step_a.action.action.value}, mark_id={step_a.action.mark_id})"
    desc_b = f"({step_b.action.action.value}, mark_id={step_b.action.mark_id})"
    total_steps = cycle_count * 2
    if cycle_count >= 3:
        return (
            f"CRITICAL LOOP WARNING (oscillation x{cycle_count}): The last "
            f"{total_steps} steps alternated between {desc_a} and {desc_b} on "
            f"{url_before!r} without changing the URL. CORRECTIVE STRATEGY REQUIRED: "
            "DO NOT repeat either oscillating action. Choose a completely different "
            "element/strategy, scroll to reveal hidden controls, or return action='done' "
            "if the goal is already satisfied."
        )
    return (
        f"LOOP WARNING (2-step oscillation): The last {total_steps} steps alternated "
        f"between {desc_a} and {desc_b} on {url_before!r} without changing the URL. "
        "Break the oscillation immediately: do NOT repeat either action; try a different "
        "element/strategy or return action='done' if the goal is already complete."
    )


def annotate_oscillation_step(last_step: StepRecord, cycle_count: int) -> StepRecord:
    """Return a copy of `last_step` annotated with an inline oscillation-breaker hint."""
    last_reason = last_step.action.reason or ""
    hint_suffix = (
        f" [OSCILLATION LOOP DETECTED x{cycle_count}: DO NOT alternate back to the "
        "previous action; try a different control/strategy or return done]"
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
    """Inspect `steps` for consecutive stalls or 2-step oscillations and enrich prompt state."""
    step_context = context
    step_history: list[StepRecord] = list(steps)
    repeat_count = count_consecutive_repeats(steps, url_before)
    if repeat_count >= 2:
        last_step = steps[-1]
        is_scroll = last_step.action.action in _SCROLL_ACTIONS
        warn_threshold = _SCROLL_WARN_THRESHOLD if is_scroll else 2
        critical_threshold = _SCROLL_CRITICAL_THRESHOLD if is_scroll else 3
        if repeat_count >= warn_threshold:
            loop_warning = build_loop_warning(last_step, url_before, repeat_count)
            if loop_warning:
                step_context = f"{step_context}\n\n{loop_warning}" if step_context else loop_warning
            if repeat_count >= critical_threshold:
                step_history[-1] = annotate_loop_step(last_step, repeat_count)
            return step_context, step_history
        return step_context, step_history

    osc_cycles = count_oscillation_cycles(steps, url_before)
    if osc_cycles >= 2:
        step_a = steps[-2]
        step_b = steps[-1]
        osc_warning = build_oscillation_warning(step_a, step_b, url_before, osc_cycles)
        if osc_warning:
            step_context = f"{step_context}\n\n{osc_warning}" if step_context else osc_warning
        step_history[-1] = annotate_oscillation_step(step_b, osc_cycles)
    return step_context, step_history


# Private backward-compatibility alias
_step_repeat_signature = step_repeat_signature

__all__ = [
    "_step_repeat_signature",
    "annotate_loop_step",
    "annotate_oscillation_step",
    "apply_loop_guard",
    "build_loop_warning",
    "build_oscillation_warning",
    "count_consecutive_repeats",
    "count_oscillation_cycles",
    "normalize_target_description",
    "step_repeat_signature",
]
