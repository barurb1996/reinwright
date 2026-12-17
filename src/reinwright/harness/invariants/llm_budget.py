"""Step duration and LLM cost/token budget invariant checks."""

from __future__ import annotations

from collections.abc import Sequence

from reinwright.types import (
    InvariantConfig,
    InvariantViolation,
    StepRecord,
    TokenUsage,
)


def _resolve_token_totals(
    token_usage: TokenUsage | None,
    steps: Sequence[StepRecord],
) -> tuple[float, int]:
    if token_usage is not None:
        return float(token_usage.cost_usd), int(token_usage.total_tokens)
    step_usages = [step.token_usage for step in steps if step.token_usage is not None]
    return (
        sum(float(u.cost_usd) for u in step_usages),
        sum(int(u.total_tokens) for u in step_usages),
    )


def check_llm_and_step_budget_invariants(
    *,
    invariants: InvariantConfig,
    steps: Sequence[StepRecord],
    token_usage: TokenUsage | None,
    violations: list[InvariantViolation],
) -> None:
    """Check max per-step duration and LLM cost/token budget invariants."""
    # 8. Maximum per-step duration
    if invariants.max_step_duration_ms is not None:
        slow_steps: list[tuple[StepRecord, float]] = []
        for step in steps:
            effective_duration = max(step.duration_ms, step.outcome.duration_ms)
            if effective_duration > invariants.max_step_duration_ms:
                slow_steps.append((step, effective_duration))
        if slow_steps:
            summary = ", ".join(
                f"step #{s.step_index} ({dur:.1f}ms)" for s, dur in slow_steps[:3]
            )
            violations.append(
                InvariantViolation(
                    rule="max_step_duration_ms",
                    message=(
                        f"{len(slow_steps)} step(s) exceeded max_step_duration_ms="
                        f"{invariants.max_step_duration_ms:.1f}ms: {summary}"
                    ),
                    details={
                        "max_step_duration_ms": invariants.max_step_duration_ms,
                        "slow_steps": [
                            {"step_index": s.step_index, "duration_ms": dur}
                            for s, dur in slow_steps
                        ],
                    },
                )
            )

    # 9. LLM cost & token budgets
    if invariants.max_llm_cost_usd is not None or invariants.max_llm_tokens is not None:
        total_cost_usd, total_tokens = _resolve_token_totals(token_usage, steps)
        if (
            invariants.max_llm_cost_usd is not None
            and total_cost_usd > invariants.max_llm_cost_usd
        ):
            violations.append(
                InvariantViolation(
                    rule="max_llm_cost_usd",
                    message=(
                        f"LLM cost ${total_cost_usd:.6f} exceeded "
                        f"max_llm_cost_usd=${invariants.max_llm_cost_usd:.6f}"
                    ),
                    details={
                        "cost_usd": total_cost_usd,
                        "max_llm_cost_usd": invariants.max_llm_cost_usd,
                    },
                )
            )
        if invariants.max_llm_tokens is not None and total_tokens > invariants.max_llm_tokens:
            violations.append(
                InvariantViolation(
                    rule="max_llm_tokens",
                    message=(
                        f"LLM token usage {total_tokens} exceeded "
                        f"max_llm_tokens={invariants.max_llm_tokens}"
                    ),
                    details={
                        "total_tokens": total_tokens,
                        "max_llm_tokens": invariants.max_llm_tokens,
                    },
                )
            )
