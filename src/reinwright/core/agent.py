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
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import urlparse

from pydantic import TypeAdapter, ValidationError

from reinwright.core.grounding import draw_action_marker
from reinwright.core.replay_cache import ReplayCacheStore
from reinwright.exceptions import (
    ActionExecutionError,
    GoalTimeoutError,
    MaxStepsExceededError,
    ReplayCacheError,
    SensorValidationError,
)
from reinwright.protocols import BrowserDriver, HarnessHook, LLMProvider
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AgentConfig,
    CacheMode,
    ExtractionRecord,
    GoalResult,
    PageSnapshot,
    StepRecord,
    TokenUsage,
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
        snapshot.annotated_screenshot_b64 or snapshot.screenshot_b64 or outcome.screenshot_b64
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


def _aggregate_token_usage(steps: Sequence[StepRecord]) -> TokenUsage | None:
    """Aggregate per-step `TokenUsage` into a single `GoalResult.token_usage` summary."""
    usages = [s.token_usage for s in steps if s.token_usage is not None]
    if not usages:
        return None
    prompt_tokens = sum(u.prompt_tokens for u in usages)
    completion_tokens = sum(u.completion_tokens for u in usages)
    total_tokens = sum(u.total_tokens for u in usages)
    cost_usd = sum(u.cost_usd for u in usages)
    model = next((u.model for u in reversed(usages) if u.model), "")
    provider = next((u.provider for u in reversed(usages) if u.provider), "")
    all_cached = all(u.cached for u in usages)
    return TokenUsage(
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
        cost_usd=cost_usd,
        model=model,
        provider=provider,
        cached=all_cached,
    )


class AIDriver:
    """Bounded browser actuator (`achieve`) and typed data sensor (`read`)."""

    def __init__(
        self,
        driver: BrowserDriver,
        provider: LLMProvider,
        *,
        config: AgentConfig | None = None,
        hooks: Sequence[HarnessHook] | None = None,
        cache_store: ReplayCacheStore | None = None,
        test_name: str = "default",
    ) -> None:
        self.driver = driver
        self.provider = provider
        self.config = config or AgentConfig()
        self._hooks: list[HarnessHook] = list(hooks or ())
        self._test_name = test_name
        if cache_store is None and self.config.cache_mode != CacheMode.OFF:
            self._cache_store: ReplayCacheStore | None = ReplayCacheStore(self.config.cache_dir)
        else:
            self._cache_store = cache_store

    def add_hook(self, hook: HarnessHook) -> None:
        """Register an additional lifecycle hook."""
        self._hooks.append(hook)

    def _execute_with_guardrails(
        self,
        action: AgentAction,
        snapshot: PageSnapshot,
        url_before: str,
    ) -> ActionOutcome:
        """Apply deterministic pre-execution security guardrails before driving the browser."""
        if action.action == ActionType.UPLOAD_FILE:
            allowed_dirs = [Path(d).resolve() for d in self.config.allowed_upload_dirs]
            if not allowed_dirs:
                return ActionOutcome(
                    success=False,
                    error=(
                        "UPLOAD_FILE blocked by Zero-Trust guardrail: configure "
                        "AgentConfig(allowed_upload_dirs=[...]) to allow file uploads"
                    ),
                    url_after=self.driver.current_url() or url_before,
                    duration_ms=0.0,
                )
            for raw_path in action.file_paths:
                if not raw_path or "\x00" in raw_path or ".." in Path(raw_path).parts:
                    return ActionOutcome(
                        success=False,
                        error=f"UPLOAD_FILE blocked: invalid path {raw_path!r}",
                        url_after=self.driver.current_url() or url_before,
                        duration_ms=0.0,
                    )
                resolved = Path(raw_path).resolve()
                if not any(resolved.is_relative_to(root) for root in allowed_dirs):
                    return ActionOutcome(
                        success=False,
                        error=f"UPLOAD_FILE blocked: {raw_path!r} is outside allowed_upload_dirs",
                        url_after=self.driver.current_url() or url_before,
                        duration_ms=0.0,
                    )
        elif action.action == ActionType.NAVIGATE and action.url:
            scheme = urlparse(action.url.strip()).scheme.lower()
            if scheme not in ("http", "https"):
                return ActionOutcome(
                    success=False,
                    error=(
                        f"NAVIGATE blocked by Zero-Trust guardrail: scheme {scheme!r} "
                        "is not allowed (only http/https)"
                    ),
                    url_after=self.driver.current_url() or url_before,
                    duration_ms=0.0,
                )
        return self.driver.execute_action(action, snapshot.marks)

    def _read_provider_token_usage(self) -> TokenUsage | None:
        usage = getattr(self.provider, "last_token_usage", None)
        return usage if isinstance(usage, TokenUsage) else None

    def _emit_token_usage(self, usage: TokenUsage | None) -> None:
        if usage is None:
            return
        for hook in self._hooks:
            cb = getattr(hook, "on_token_usage", None)
            if callable(cb):
                cb(usage)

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
        cache_mode = self.config.cache_mode
        cache_store = self._cache_store

        for hook in self._hooks:
            hook.on_goal_start(goal)

        goal_start = time.perf_counter()
        steps: list[StepRecord] = []
        cache_hits = 0
        healed_steps = 0

        for step_index in range(1, effective_max_steps + 1):
            elapsed_s = time.perf_counter() - goal_start
            if elapsed_s >= effective_timeout_s:
                self._notify_goal_end(
                    goal=goal,
                    completed=False,
                    steps=steps,
                    goal_start=goal_start,
                    final_reason=f"Timed out after {effective_timeout_s:.1f}s",
                    cache_hits=cache_hits,
                    healed_steps=healed_steps,
                )
                raise GoalTimeoutError(goal, effective_timeout_s)

            step_start = time.perf_counter()
            snapshot = self.driver.snapshot()
            url_before = snapshot.url

            cache_key = (
                cache_store.compute_key(
                    goal=goal,
                    url=url_before,
                    step_index=step_index,
                    marks=snapshot.marks,
                )
                if cache_store is not None and cache_mode != CacheMode.OFF
                else None
            )

            from_cache = False
            healed = False
            should_cache = False
            pre_outcome: ActionOutcome | None = None
            step_token_usage: TokenUsage | None = None

            if cache_mode == CacheMode.REPLAY:
                if cache_store is None or cache_key is None:
                    raise ReplayCacheError("Replay cache store is not configured")
                cached_action = cache_store.get_action(self._test_name, cache_key)
                if cached_action is None:
                    self._notify_goal_end(
                        goal=goal,
                        completed=False,
                        steps=steps,
                        goal_start=goal_start,
                        final_reason=f"Replay cache miss at step {step_index}",
                        cache_hits=cache_hits,
                        healed_steps=healed_steps,
                    )
                    raise ReplayCacheError(
                        f"Replay cache miss for test={self._test_name!r}, "
                        f"step={step_index}, url={url_before!r}"
                    )
                action = cached_action
                from_cache = True
                cache_hits += 1
                step_token_usage = TokenUsage(cached=True)

            elif cache_mode == CacheMode.HEAL and cache_store is not None and cache_key is not None:
                cached_action = cache_store.get_action(self._test_name, cache_key)
                if cached_action is not None and cached_action.action == ActionType.DONE:
                    action = cached_action
                    from_cache = True
                    cache_hits += 1
                    step_token_usage = TokenUsage(cached=True)
                elif cached_action is not None and cached_action.action != ActionType.FAIL:
                    candidate_outcome = self._execute_with_guardrails(
                        cached_action, snapshot, url_before
                    )
                    if candidate_outcome.success:
                        action = cached_action
                        pre_outcome = candidate_outcome
                        from_cache = True
                        cache_hits += 1
                        step_token_usage = TokenUsage(cached=True)
                    else:
                        action = self.provider.decide_action(
                            goal=goal,
                            snapshot=snapshot,
                            history=tuple(steps),
                            context=effective_context,
                        )
                        step_token_usage = self._read_provider_token_usage()
                        healed = True
                        healed_steps += 1
                        should_cache = action.action != ActionType.FAIL
                else:
                    action = self.provider.decide_action(
                        goal=goal,
                        snapshot=snapshot,
                        history=tuple(steps),
                        context=effective_context,
                    )
                    step_token_usage = self._read_provider_token_usage()
                    healed = True
                    healed_steps += 1
                    should_cache = action.action != ActionType.FAIL

            else:
                action = self.provider.decide_action(
                    goal=goal,
                    snapshot=snapshot,
                    history=tuple(steps),
                    context=effective_context,
                )
                step_token_usage = self._read_provider_token_usage()
                should_cache = (
                    cache_mode == CacheMode.RECORD
                    and cache_store is not None
                    and cache_key is not None
                    and action.action != ActionType.FAIL
                )

            self._emit_token_usage(step_token_usage)

            if action.action == ActionType.DONE:
                if should_cache and cache_store is not None and cache_key is not None:
                    cache_store.put_action(self._test_name, cache_key, action)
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
                    token_usage=step_token_usage,
                    from_cache=from_cache,
                    healed=healed,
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
                    cache_hits=cache_hits,
                    healed_steps=healed_steps,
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
                    token_usage=step_token_usage,
                    from_cache=from_cache,
                    healed=healed,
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
                    cache_hits=cache_hits,
                    healed_steps=healed_steps,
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
                    cache_hits=cache_hits,
                    healed_steps=healed_steps,
                )
                raise GoalTimeoutError(goal, effective_timeout_s)

            outcome = (
                pre_outcome
                if pre_outcome is not None
                else self._execute_with_guardrails(action, snapshot, url_before)
            )
            if (
                outcome.success
                and should_cache
                and cache_store is not None
                and cache_key is not None
            ):
                cache_store.put_action(self._test_name, cache_key, action)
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
                token_usage=step_token_usage,
                from_cache=from_cache,
                healed=healed,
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
            cache_hits=cache_hits,
            healed_steps=healed_steps,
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
        cache_hits: int = 0,
        healed_steps: int = 0,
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
            token_usage=_aggregate_token_usage(steps),
            cache_hits=cache_hits,
            healed_steps=healed_steps,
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
        extract_token_usage = self._read_provider_token_usage()
        self._emit_token_usage(extract_token_usage)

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
                token_usage=extract_token_usage,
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
            token_usage=extract_token_usage,
        )
        for hook in self._hooks:
            hook.on_extraction(record)
        return validated
