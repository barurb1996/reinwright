"""Shared Sans-I/O multi-step generator flows (`achieve`, `read`, replay/heal, batching)."""

from __future__ import annotations

import inspect
import logging
import time
from collections import deque
from collections.abc import Generator, Mapping
from typing import Any, TypeVar

from pydantic import TypeAdapter, ValidationError

from reinwright.core._agent_core import _BaseAIDriver
from reinwright.core._agent_helpers import (
    _BATCHABLE_ACTIONS,
    _AchieveState,
    _ReplayStepResult,
    _schema_display_name,
    _StepPlan,
)
from reinwright.core.extraction_recipes import (
    _execute_extraction_recipe,
    synthesize_extraction_recipe_with_diagnostics,
)
from reinwright.core.loop_guard import apply_loop_guard
from reinwright.core.providers.base import is_native_snapshot
from reinwright.core.replay_cache import find_matching_mark, resolve_cached_action_secrets
from reinwright.exceptions import (
    MaxStepsExceededError,
    ProviderError,
    ReplayCacheError,
    SensorValidationError,
)
from reinwright.types import (
    ActionType,
    AgentAction,
    CacheMode,
    ExtractionRecord,
    GoalResult,
    PageSnapshot,
    StepRecord,
    TokenUsage,
)

T = TypeVar("T")


def _gen_execute_batch(
    agent: _BaseAIDriver,
    state: _AchieveState,
    *,
    step_index: int,
    explicit_cache_key: str | None = None,
) -> Generator[Any, Any, tuple[_StepPlan | None, PageSnapshot | None]]:
    if not state.pending_batch:
        return None, None
    snapshot = yield from agent._gen_take_snapshot()
    url_before = snapshot.url
    if url_before != state.batch_url_before:
        state.pending_batch.clear()
        return None, snapshot
    candidate = state.pending_batch[0]
    if (
        candidate.action == ActionType.DONE
        and state.steps
        and state.steps[-1].action.action
        in (ActionType.CLICK, ActionType.TAP, ActionType.DOUBLE_CLICK, ActionType.RIGHT_CLICK)
    ):
        state.pending_batch.clear()
        return None, snapshot
    if candidate.mark_id is not None and state.batch_snapshot is not None:
        orig_mark = next(
            (m for m in state.batch_snapshot.marks if m.mark_id == candidate.mark_id), None
        )
        cur_mark = next((m for m in snapshot.marks if m.mark_id == candidate.mark_id), None)

        def _sig_attrs(m: Any) -> tuple[Any, ...]:
            return (
                m.tag,
                m.selector,
                m.accessibility_id,
                m.resource_id,
                m.name,
                m.text,
                m.disabled,
            )

        if (
            orig_mark is None
            or cur_mark is None
            or cur_mark.disabled
            or _sig_attrs(cur_mark) != _sig_attrs(orig_mark)
        ):
            state.pending_batch.clear()
            return None, snapshot

    action = state.pending_batch.popleft()
    cache_key = agent._compute_step_cache_key(
        state,
        url=url_before,
        step_index=step_index,
        marks=snapshot.marks,
        explicit_cache_key=explicit_cache_key,
    )
    healed = state.batch_healed
    if healed:
        state.healed_steps += 1
    should_cache = (
        state.cache_mode in (CacheMode.RECORD, CacheMode.HEAL)
        and state.cache_store is not None
        and cache_key is not None
        and action.action != ActionType.FAIL
    )
    return (
        _StepPlan(
            action=action,
            snapshot=snapshot,
            url_before=url_before,
            cache_key=cache_key,
            from_cache=False,
            healed=healed,
            should_cache=should_cache,
            token_usage=None,
        ),
        snapshot,
    )


def _gen_try_replay_step(
    agent: _BaseAIDriver,
    state: _AchieveState,
    *,
    step_index: int,
    snapshot: PageSnapshot,
    url_before: str,
    cache_key: str | None,
    explicit_cache_key: str | None = None,
) -> Generator[Any, Any, _ReplayStepResult]:
    if state.cache_mode == CacheMode.REPLAY:
        if state.cache_store is None or cache_key is None:
            raise ReplayCacheError("Replay cache store is not configured")
        cached_action, cached_meta, _ = yield from agent._gen_lookup_cached_action(
            state, cache_key=cache_key, url=url_before, step_index=step_index, marks=snapshot.marks
        )
        if cached_action is None and state.turbo_replay_active and step_index > 1:
            cache_exists: bool = yield (
                "cache_call",
                state.cache_store.path_for(agent._test_name).exists,
                (),
                {},
            )
            if cache_exists:
                for delay_s in (0.05, 0.10, 0.15, 0.25, 0.35):
                    if (remaining_s := agent._remaining_timeout_s(state)) <= 0:
                        break
                    yield ("sleep", min(delay_s, remaining_s))
                    retry_snap = yield from agent._gen_take_snapshot(
                        include_screenshot=False, annotate_som=False
                    )
                    retry_url = retry_snap.url
                    early = yield from agent._gen_check_stop_conditions(
                        state, check_timeout=False, candidate_url=retry_url
                    )
                    if early is not None:
                        return _ReplayStepResult(early_result=early)
                    retry_key = agent._compute_step_cache_key(
                        state,
                        url=retry_url,
                        step_index=step_index,
                        marks=retry_snap.marks,
                        explicit_cache_key=explicit_cache_key,
                    )
                    if retry_key is None:
                        continue
                    cached_action, cached_meta, _ = yield from agent._gen_lookup_cached_action(
                        state,
                        cache_key=retry_key,
                        url=retry_url,
                        step_index=step_index,
                        marks=retry_snap.marks,
                    )
                    if cached_action is not None:
                        snapshot, url_before, cache_key = retry_snap, retry_url, retry_key
                        break

        if cached_action is None:
            yield from agent._gen_notify_goal_end(
                goal=state.goal,
                completed=False,
                steps=state.steps,
                goal_start=state.goal_start,
                final_reason=f"Replay cache miss at step {step_index}",
                cache_hits=state.cache_hits,
                healed_steps=state.healed_steps,
            )
            raise ReplayCacheError(
                f"Replay cache miss for test={agent._test_name!r}, step={step_index}, url={url_before!r}"
            )

        resolved_action, secret_err = resolve_cached_action_secrets(
            cached_action, cached_meta, data=state.data
        )
        if resolved_action is None:
            err_msg = secret_err or f"Cached secret at step {step_index} cannot be resolved"
            yield from agent._gen_notify_goal_end(
                goal=state.goal,
                completed=False,
                steps=state.steps,
                goal_start=state.goal_start,
                final_reason=err_msg,
                cache_hits=state.cache_hits,
                healed_steps=state.healed_steps,
            )
            raise ReplayCacheError(err_msg)

        state.cache_hits += 1
        step_usage = TokenUsage(cached=True)
        yield ("hook", "on_token_usage", step_usage)
        return _ReplayStepResult(
            plan=_StepPlan(
                action=resolved_action,
                snapshot=snapshot,
                url_before=url_before,
                cache_key=cache_key,
                from_cache=True,
                token_usage=step_usage,
            )
        )

    if (
        state.cache_mode == CacheMode.HEAL
        and state.cache_store is not None
        and cache_key is not None
    ):
        cached_action, cached_meta, was_fuzzy = yield from agent._gen_lookup_cached_action(
            state, cache_key=cache_key, url=url_before, step_index=step_index, marks=snapshot.marks
        )
        if cached_action is not None and cached_action.action == ActionType.DONE:
            state.cache_hits += 1
            step_usage = TokenUsage(cached=True)
            yield ("hook", "on_token_usage", step_usage)
            return _ReplayStepResult(
                plan=_StepPlan(
                    action=cached_action,
                    snapshot=snapshot,
                    url_before=url_before,
                    cache_key=cache_key,
                    from_cache=True,
                    should_cache=was_fuzzy,
                    token_usage=step_usage,
                )
            )
        if cached_action is not None and cached_action.action != ActionType.FAIL:
            resolved_action, _ = resolve_cached_action_secrets(
                cached_action, cached_meta, data=state.data
            )
            if resolved_action is None:
                return _ReplayStepResult(is_heal_llm=True)
            cached_action = resolved_action

        failed_attempts: list[StepRecord] = []
        if cached_action is not None and cached_action.action != ActionType.FAIL:
            was_remapped = was_fuzzy
            cand_outcome = yield from agent._gen_execute_with_guardrails(
                cached_action, snapshot, url_before, timeout_s=agent._remaining_timeout_s(state)
            )
            if not cand_outcome.success:
                failed_url = cand_outcome.url_after or (yield ("current_url",)) or url_before
                failed_step = yield from agent._gen_record_step(
                    state,
                    step_index=step_index,
                    plan=_StepPlan(
                        action=cached_action,
                        snapshot=snapshot,
                        url_before=url_before,
                        cache_key=cache_key,
                        from_cache=True,
                    ),
                    outcome=cand_outcome,
                    url_after=failed_url,
                    duration_ms=cand_outcome.duration_ms,
                    annotate_action=True,
                    strip_turbo_screenshots=False,
                )
                failed_attempts.append(failed_step)
                if cached_action.mark_id is not None:
                    entry_meta: Mapping[str, Any] | None = cached_meta
                    if entry_meta is None and callable(
                        meta_fn := getattr(state.cache_store, "get_entry_meta", None)
                    ):
                        entry_meta = yield (
                            "cache_call",
                            meta_fn,
                            (agent._test_name, cache_key),
                            {},
                        )
                    target_fp = (
                        entry_meta.get("target_fingerprint")
                        if isinstance(entry_meta, Mapping)
                        else None
                    )
                    if isinstance(target_fp, Mapping) and target_fp:
                        matched_mark = find_matching_mark(target_fp, snapshot.marks)
                        if (
                            matched_mark is not None
                            and matched_mark.mark_id != cached_action.mark_id
                        ):
                            remapped = cached_action.model_copy(
                                update={"mark_id": matched_mark.mark_id}
                            )
                            rem_outcome = yield from agent._gen_execute_with_guardrails(
                                remapped,
                                snapshot,
                                url_before,
                                timeout_s=agent._remaining_timeout_s(state),
                            )
                            if rem_outcome.success:
                                cached_action, cand_outcome, was_remapped = (
                                    remapped,
                                    rem_outcome,
                                    True,
                                )
                            else:
                                rem_url = (
                                    rem_outcome.url_after or (yield ("current_url",)) or url_before
                                )
                                rem_step = yield from agent._gen_record_step(
                                    state,
                                    step_index=step_index,
                                    plan=_StepPlan(
                                        action=remapped,
                                        snapshot=snapshot,
                                        url_before=url_before,
                                        cache_key=cache_key,
                                        from_cache=True,
                                    ),
                                    outcome=rem_outcome,
                                    url_after=rem_url,
                                    duration_ms=rem_outcome.duration_ms,
                                    annotate_action=True,
                                    strip_turbo_screenshots=False,
                                )
                                failed_attempts.append(rem_step)
            if cand_outcome.success:
                state.cache_hits += 1
                step_usage = TokenUsage(cached=True)
                yield ("hook", "on_token_usage", step_usage)
                return _ReplayStepResult(
                    plan=_StepPlan(
                        action=cached_action,
                        snapshot=snapshot,
                        url_before=url_before,
                        cache_key=cache_key,
                        from_cache=True,
                        should_cache=was_remapped,
                        pre_outcome=cand_outcome,
                        token_usage=step_usage,
                    )
                )
        fresh_snap = (yield from agent._gen_take_snapshot()) if failed_attempts else None
        return _ReplayStepResult(
            is_heal_llm=True, failed_attempts=failed_attempts, refreshed_snapshot=fresh_snap
        )

    return _ReplayStepResult(is_heal_llm=False)


def _gen_plan_llm_step(
    agent: _BaseAIDriver,
    state: _AchieveState,
    *,
    snapshot: PageSnapshot,
    url_before: str,
    cache_key: str | None,
    is_heal_llm: bool,
) -> Generator[Any, Any, _StepPlan]:
    step_context, step_history = apply_loop_guard(
        state.steps, url_before=url_before, context=state.effective_context
    )
    agent._ensure_provider_capabilities()
    can_batch = (
        agent.config.batching_enabled
        and state.cache_mode != CacheMode.REPLAY
        and agent._provider_supports_decide_actions
    )
    yield from agent._gen_check_stop_conditions(state, check_timeout=True)
    chosen_action: AgentAction | None = None
    step_token_usage: TokenUsage | None = None
    try:
        if can_batch:
            batched, batch_usage = yield from agent._gen_decide_actions(
                goal=state.goal,
                snapshot=snapshot,
                history=tuple(step_history),
                context=step_context,
                max_actions=agent.config.max_batch_size,
                timeout_s=agent._remaining_timeout_s(state),
            )
            if batched:
                chosen_action, step_token_usage = batched[0], batch_usage
                native_screen = is_native_snapshot(snapshot)
                if (
                    len(batched) > 1
                    and chosen_action.action in _BATCHABLE_ACTIONS
                    and chosen_action.action
                    not in (ActionType.DONE, ActionType.FAIL, ActionType.SELECT)
                    and not (
                        native_screen and chosen_action.action in (ActionType.CLICK, ActionType.TAP)
                    )
                ):
                    safe_tail: list[AgentAction] = []
                    for next_act in batched[1:]:
                        if next_act.action not in _BATCHABLE_ACTIONS:
                            break
                        safe_tail.append(next_act)
                        if next_act.action == ActionType.DONE or (
                            native_screen and next_act.action in (ActionType.CLICK, ActionType.TAP)
                        ):
                            break
                    if safe_tail:
                        state.pending_batch = deque(safe_tail)
                        state.batch_snapshot = snapshot
                        state.batch_url_before = url_before
                        state.batch_healed = is_heal_llm
        if chosen_action is None:
            yield from agent._gen_check_stop_conditions(state, check_timeout=True)
            chosen_action, step_token_usage = yield from agent._gen_decide_action(
                goal=state.goal,
                snapshot=snapshot,
                history=tuple(step_history),
                context=step_context,
                timeout_s=agent._remaining_timeout_s(state),
            )
    except ProviderError:
        yield from agent._gen_check_stop_conditions(state, check_timeout=True)
        raise

    if is_heal_llm:
        healed = True
        state.healed_steps += 1
        should_cache = chosen_action.action != ActionType.FAIL
    else:
        healed = False
        should_cache = (
            state.cache_mode == CacheMode.RECORD
            and state.cache_store is not None
            and cache_key is not None
            and chosen_action.action != ActionType.FAIL
        )
    return _StepPlan(
        action=chosen_action,
        snapshot=snapshot,
        url_before=url_before,
        cache_key=cache_key,
        from_cache=False,
        healed=healed,
        should_cache=should_cache,
        token_usage=step_token_usage,
    )


def _gen_achieve(
    agent: _BaseAIDriver,
    goal: str,
    *,
    max_steps: int | None = None,
    timeout_s: float | None = None,
    context: str | None = None,
    data: dict[str, Any] | None = None,
    until_url: str | None = None,
    cache_key: str | None = None,
) -> Generator[Any, Any, GoalResult]:
    agent._enforce_achieve_oracle_guard(goal=goal, context=context, data=data)
    yield ("hook", "on_goal_start", goal)
    state = agent._init_achieve_state(
        goal=goal,
        max_steps=max_steps,
        timeout_s=timeout_s,
        context=context,
        data=data,
        until_url=until_url,
    )
    for step_index in range(1, state.effective_max_steps + 1):
        stopped = yield from agent._gen_check_stop_conditions(
            state, check_timeout=True, check_driver_url=True
        )
        if stopped is not None:
            return stopped
        step_start = time.perf_counter()
        plan, refreshed = yield from _gen_execute_batch(
            agent, state, step_index=step_index, explicit_cache_key=cache_key
        )
        if plan is None:
            if refreshed is not None:
                snapshot = refreshed
            elif state.turbo_replay_active:
                snapshot = yield from agent._gen_take_snapshot(
                    include_screenshot=False, annotate_som=False
                )
            else:
                snapshot = yield from agent._gen_take_snapshot()
            url_before = snapshot.url
            stopped = yield from agent._gen_check_stop_conditions(
                state, check_timeout=False, candidate_url=url_before
            )
            if stopped is not None:
                return stopped
            step_key = agent._compute_step_cache_key(
                state,
                url=url_before,
                step_index=step_index,
                marks=snapshot.marks,
                explicit_cache_key=cache_key,
            )
            replay = yield from _gen_try_replay_step(
                agent,
                state,
                step_index=step_index,
                snapshot=snapshot,
                url_before=url_before,
                cache_key=step_key,
                explicit_cache_key=cache_key,
            )
            if replay.early_result is not None:
                return replay.early_result
            if replay.plan is not None:
                plan = replay.plan
            else:
                llm_snap = replay.refreshed_snapshot or snapshot
                llm_url = llm_snap.url or url_before
                llm_key = (
                    agent._compute_step_cache_key(
                        state,
                        url=llm_url,
                        step_index=step_index,
                        marks=llm_snap.marks,
                        explicit_cache_key=cache_key,
                    )
                    if replay.refreshed_snapshot is not None
                    else step_key
                )
                plan = yield from _gen_plan_llm_step(
                    agent,
                    state,
                    snapshot=llm_snap,
                    url_before=llm_url,
                    cache_key=llm_key,
                    is_heal_llm=replay.is_heal_llm,
                )

        if plan.action.action in (ActionType.DONE, ActionType.FAIL):
            return (
                yield from agent._gen_handle_terminal_action(
                    state, step_index=step_index, step_start=step_start, plan=plan
                )
            )

        yield from agent._gen_check_stop_conditions(state, check_timeout=True)
        capture_shot = False if (state.turbo_replay_active and plan.from_cache) else None
        outcome = (
            plan.pre_outcome
            if plan.pre_outcome is not None
            else (
                yield from agent._gen_execute_with_guardrails(
                    plan.action,
                    plan.snapshot,
                    plan.url_before,
                    capture_screenshot=capture_shot,
                    timeout_s=agent._remaining_timeout_s(state),
                )
            )
        )
        step_duration_ms = (time.perf_counter() - step_start) * 1000.0
        url_after = outcome.url_after or (yield ("current_url",)) or plan.url_before
        if outcome.success:
            yield from agent._gen_cache_action(
                state, plan, step_index=step_index, url_after=url_after
            )
        if (
            not outcome.success
            or url_after != plan.url_before
            or plan.action.action == ActionType.SELECT
            or (
                is_native_snapshot(plan.snapshot)
                and plan.action.action in (ActionType.CLICK, ActionType.TAP)
            )
        ):
            state.pending_batch.clear()

        yield from agent._gen_record_step(
            state,
            step_index=step_index,
            plan=plan,
            outcome=outcome,
            url_after=url_after,
            duration_ms=step_duration_ms,
            annotate_action=True,
            strip_turbo_screenshots=True,
        )
        if outcome.success:
            stopped = yield from agent._gen_check_stop_conditions(
                state, check_timeout=False, candidate_url=url_after, wait_for_paint=True
            )
            if stopped is not None:
                return stopped
        if (
            state.turbo_replay_active
            and plan.from_cache
            and outcome.success
            and url_after != plan.url_before
        ):
            yield ("wait_for_paint",)
        yield from agent._gen_sleep_between_steps(
            state, step_index=step_index, plan=plan, outcome=outcome
        )

    yield from agent._gen_notify_goal_end(
        goal=state.goal,
        completed=False,
        steps=state.steps,
        goal_start=state.goal_start,
        final_reason=f"Exceeded max_steps={state.effective_max_steps}",
        cache_hits=state.cache_hits,
        healed_steps=state.healed_steps,
    )
    raise MaxStepsExceededError(state.goal, state.effective_max_steps)


def _gen_read(
    agent: _BaseAIDriver,
    prompt: str,
    schema: type[T],
    *,
    include_screenshot: bool = True,
    cache_key: str | None = None,
) -> Generator[Any, Any, T]:
    agent._enforce_oracle_guard(prompt, entrypoint="ai.read", schema=schema)
    start = time.perf_counter()
    cache_mode, cache_store = agent.config.cache_mode, agent._cache_store
    cache_enabled = (
        cache_store is not None and agent.config.cache_extractions and cache_mode != CacheMode.OFF
    )
    turbo_read = (
        cache_enabled
        and agent.config.turbo_replay
        and cache_mode in (CacheMode.REPLAY, CacheMode.HEAL)
    )
    snapshot = (
        (yield from agent._gen_take_snapshot(include_screenshot=False, annotate_som=False))
        if turbo_read
        else (yield from agent._gen_take_snapshot())
    )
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

    ext_key = (
        (
            cache_key
            if cache_key
            else cache_store.compute_extraction_key(
                prompt=prompt, url=snapshot.url, schema_json=wire_schema
            )
        )
        if (cache_enabled and cache_store is not None)
        else None
    )
    raw_page = getattr(agent.driver, "page", None)
    recipe_page = (
        raw_page
        if (
            raw_page is not None
            and not inspect.iscoroutinefunction(getattr(raw_page, "evaluate", None))
        )
        else None
    )

    def _validate(val: Any) -> T:
        if schema in (int, float) and isinstance(val, bool):
            raise TypeError(f"Expected {schema_name}, got boolean {val!r}")
        return adapter.validate_python(val)

    def _gen_replay_recipe() -> Generator[Any, Any, tuple[bool, Any, T | None, str | None]]:
        if cache_store is None or ext_key is None:
            return False, None, None, "Replay extraction cache store is not configured"
        recipe = yield ("cache_call", cache_store.get_extraction, (agent._test_name, ext_key), {})
        if recipe is None:
            return False, None, None, None
        cand: Any = None
        try:
            cand = _execute_extraction_recipe(recipe, page=recipe_page, snapshot=snapshot)
            return True, cand, _validate(cand), None
        except Exception as exc:
            return True, cand, None, str(exc)

    def _gen_emit_extraction(
        raw: Any, validated_out: Any, ok: bool, err: str | None, usage: TokenUsage | None
    ) -> Generator[Any, Any, None]:
        record = ExtractionRecord(
            prompt=prompt,
            schema_name=schema_name,
            url=snapshot.url,
            raw_output=raw,
            validated_output=validated_out,
            succeeded=ok,
            error=err,
            duration_ms=(time.perf_counter() - start) * 1000.0,
            token_usage=usage,
        )
        yield ("hook", "on_extraction", record)

    if cache_enabled and cache_mode in (CacheMode.REPLAY, CacheMode.HEAL):
        found, raw_cached, val_cached, replay_err = yield from _gen_replay_recipe()
        if cache_mode == CacheMode.REPLAY:
            if not found:
                raise ReplayCacheError(
                    f"Replay extraction cache miss for test={agent._test_name!r}, url={snapshot.url!r}"
                )
            cached_usage = TokenUsage(
                cached=True, provider="cache", model="replay-dom-recipe", cost_usd=0.0
            )
            yield ("hook", "on_token_usage", cached_usage)
            if replay_err is not None or val_cached is None:
                err_msg = replay_err or "Cached extraction recipe failed live DOM validation"
                yield from _gen_emit_extraction(raw_cached, None, False, err_msg, cached_usage)
                raise SensorValidationError(
                    f"ai.read() cached recipe failed live validation against schema {schema_name}: {err_msg}",
                    raw_output=raw_cached,
                )
            yield from _gen_emit_extraction(
                {"value": raw_cached} if wrapped else raw_cached,
                adapter.dump_python(val_cached, mode="json"),
                True,
                None,
                cached_usage,
            )
            return val_cached
        if found and replay_err is None and val_cached is not None:
            cached_usage = TokenUsage(
                cached=True, provider="cache", model="replay-dom-recipe", cost_usd=0.0
            )
            yield ("hook", "on_token_usage", cached_usage)
            yield from _gen_emit_extraction(
                {"value": raw_cached} if wrapped else raw_cached,
                adapter.dump_python(val_cached, mode="json"),
                True,
                None,
                cached_usage,
            )
            return val_cached

    if (
        turbo_read
        and include_screenshot
        and agent.config.include_screenshots
        and snapshot.screenshot_b64 is None
    ):
        snapshot = yield from agent._gen_take_snapshot(include_screenshot=True)

    raw_output, extract_usage = yield from agent._gen_extract(
        prompt=prompt,
        json_schema=wire_schema,
        snapshot=snapshot,
        include_screenshot=include_screenshot,
    )
    candidate = (
        raw_output["value"]
        if (wrapped and isinstance(raw_output, dict) and "value" in raw_output)
        else raw_output
    )
    try:
        validated = _validate(candidate)
    except (ValidationError, TypeError, ValueError) as exc:
        yield from _gen_emit_extraction(raw_output, None, False, str(exc), extract_usage)
        raise SensorValidationError(
            f"ai.read() output failed validation against schema {schema_name}: {exc}",
            raw_output=raw_output,
        ) from exc

    validated_serializable = adapter.dump_python(validated, mode="json")
    if (
        cache_enabled
        and cache_store is not None
        and ext_key is not None
        and cache_mode in (CacheMode.RECORD, CacheMode.HEAL)
    ):
        try:
            synthesis = synthesize_extraction_recipe_with_diagnostics(
                validated_serializable=validated_serializable,
                wrapped=wrapped,
                page=recipe_page,
                snapshot=snapshot,
                json_schema=wire_schema,
            )
            if synthesis.recipe is None:
                if synthesis.rejected_reason:
                    logging.getLogger(__name__).debug(
                        "Extraction recipe rejected for %s: %s",
                        schema_name,
                        synthesis.rejected_reason,
                    )
            else:
                re_cand = _execute_extraction_recipe(
                    synthesis.recipe, page=recipe_page, snapshot=snapshot
                )
                if adapter.dump_python(_validate(re_cand), mode="json") == validated_serializable:
                    yield (
                        "cache_call",
                        cache_store.put_extraction,
                        (agent._test_name, ext_key, synthesis.recipe),
                        {},
                    )
        except Exception:
            pass

    yield from _gen_emit_extraction(raw_output, validated_serializable, True, None, extract_usage)
    return validated
