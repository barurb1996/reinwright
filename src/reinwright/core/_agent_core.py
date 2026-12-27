"""Shared Sans-I/O base class (`_BaseAIDriver`) for sync `AIDriver` and `AsyncAIDriver`."""

from __future__ import annotations

import time
from collections.abc import Callable, Generator, Sequence
from typing import Any, Literal

from reinwright.core._agent_helpers import (
    _AchieveState,
    _aggregate_token_usage,
    _inspect_accepted_kwargs,
    _iter_data_text_fragments,
    _merge_context,
    _prepare_step_screenshots,
    _StepPlan,
    _sum_token_usages,
    _url_matches,
    _validate_action_guardrails,
)
from reinwright.core.replay_cache import ReplayCacheStore
from reinwright.exceptions import ActionExecutionError, GoalTimeoutError, ProviderError
from reinwright.oracle_guard import validate_no_ai_oracle
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AgentConfig,
    CacheMode,
    GoalResult,
    OracleGuardEvent,
    PageSnapshot,
    StepRecord,
    TokenUsage,
)


class _BaseAIDriver:
    """Shared Sans-I/O state, capability inspection, Oracle Guard, and generator primitives."""

    _is_async: bool = False

    def __init__(
        self,
        driver: Any,
        provider: Any,
        *,
        config: AgentConfig | None = None,
        hooks: Sequence[Any] | None = None,
        cache_store: ReplayCacheStore | None = None,
        test_name: str = "default",
        on_oracle_event: Callable[[OracleGuardEvent], Any] | None = None,
        allowed_navigate_origins: Sequence[str] | None = None,
        allowed_navigate_domains: Sequence[str] | None = None,
    ) -> None:
        self.driver: Any = driver
        self.provider: Any = provider
        self.config: AgentConfig = config or AgentConfig()
        self._hooks: list[Any] = list(hooks or ())
        self._test_name: str = test_name
        self._on_oracle_event: Callable[[OracleGuardEvent], Any] | None = on_oracle_event
        cfg_origins = getattr(self.config, "allowed_navigate_origins", None)
        cfg_domains = getattr(self.config, "allowed_navigate_domains", None)
        self._allowed_navigate_origins: tuple[str, ...] | None = (
            tuple(allowed_navigate_origins)
            if allowed_navigate_origins is not None
            else (tuple(cfg_origins) if cfg_origins is not None else None)
        )
        self._allowed_navigate_domains: tuple[str, ...] | None = (
            tuple(allowed_navigate_domains)
            if allowed_navigate_domains is not None
            else (tuple(cfg_domains) if cfg_domains is not None else None)
        )
        self._cache_store: ReplayCacheStore | None = (
            ReplayCacheStore(self.config.cache_dir)
            if (cache_store is None and self.config.cache_mode != CacheMode.OFF)
            else cache_store
        )

        self._cached_driver_ref: Any = None
        self._driver_supports_snapshot_include_screenshot = False
        self._driver_supports_snapshot_annotate_som = False
        self._driver_supports_snapshot_max_elements = False
        self._driver_supports_snapshot_max_dom_elements = False
        self._driver_supports_snapshot_pierce_shadow_dom = False
        self._driver_supports_snapshot_pierce_iframes = False
        self._driver_supports_snapshot_screenshot_mode = False
        self._driver_supports_capture_screenshot = False
        self._driver_supports_execute_timeout_s = False
        self._driver_supports_goto_wait_until = False
        self._driver_supports_open_deep_link = False
        self._refresh_driver_capabilities()

        self._cached_provider_ref: Any = None
        self._provider_has_async_decide_action = False
        self._provider_has_async_decide_actions = False
        self._provider_has_async_extract = False
        self._provider_supports_decide_actions = False
        self._provider_supports_decide_action_timeout_s = False
        self._provider_supports_decide_actions_timeout_s = False
        self._refresh_provider_capabilities()

    def _refresh_driver_capabilities(self) -> None:
        driver = self.driver
        (
            self._driver_supports_snapshot_include_screenshot,
            self._driver_supports_snapshot_annotate_som,
            self._driver_supports_snapshot_max_elements,
            self._driver_supports_snapshot_max_dom_elements,
            self._driver_supports_snapshot_pierce_shadow_dom,
            self._driver_supports_snapshot_pierce_iframes,
            self._driver_supports_snapshot_screenshot_mode,
        ) = _inspect_accepted_kwargs(
            getattr(driver, "snapshot", None),
            (
                "include_screenshot",
                "annotate_som",
                "max_elements",
                "max_dom_elements",
                "pierce_shadow_dom",
                "pierce_iframes",
                "screenshot_mode",
            ),
        )
        self._driver_supports_capture_screenshot, self._driver_supports_execute_timeout_s = (
            _inspect_accepted_kwargs(
                getattr(driver, "execute_action", None), ("capture_screenshot", "timeout_s")
            )
        )
        (self._driver_supports_goto_wait_until,) = _inspect_accepted_kwargs(
            getattr(driver, "goto", None), ("wait_until",)
        )
        self._driver_supports_open_deep_link = callable(getattr(driver, "open_deep_link", None))
        self._cached_driver_ref = driver

    def _ensure_driver_capabilities(self) -> None:
        if self.driver is not self._cached_driver_ref:
            self._refresh_driver_capabilities()

    def _refresh_provider_capabilities(self) -> None:
        provider = self.provider
        decide_action = getattr(provider, "decide_action", None)
        decide_actions = getattr(provider, "decide_actions", None)
        if self._is_async:
            adecide_action = getattr(provider, "adecide_action", None)
            adecide_actions = getattr(provider, "adecide_actions", None)
            aextract = getattr(provider, "aextract", None)
            self._provider_has_async_decide_action = callable(adecide_action)
            self._provider_has_async_decide_actions = callable(adecide_actions)
            self._provider_has_async_extract = callable(aextract)
            self._provider_supports_decide_actions = callable(adecide_actions) or callable(
                decide_actions
            )
            target_action = adecide_action if callable(adecide_action) else decide_action
            target_batch = adecide_actions if callable(adecide_actions) else decide_actions
        else:
            self._provider_has_async_decide_action = False
            self._provider_has_async_decide_actions = False
            self._provider_has_async_extract = False
            self._provider_supports_decide_actions = callable(decide_actions)
            target_action = decide_action
            target_batch = decide_actions
        (self._provider_supports_decide_action_timeout_s,) = _inspect_accepted_kwargs(
            target_action, ("timeout_s",)
        )
        (self._provider_supports_decide_actions_timeout_s,) = _inspect_accepted_kwargs(
            target_batch, ("timeout_s",)
        )
        self._cached_provider_ref = provider

    def _ensure_provider_capabilities(self) -> None:
        if self.provider is not self._cached_provider_ref:
            self._refresh_provider_capabilities()

    def add_hook(self, hook: Any) -> None:
        """Register an additional lifecycle hook."""
        self._hooks.append(hook)

    def _has_oracle_listeners(self) -> bool:
        if self._on_oracle_event is not None:
            return True
        return any(
            callable(getattr(h, "on_oracle_violation", None))
            or callable(getattr(h, "record_oracle_violation", None))
            for h in self._hooks
        )

    def _emit_oracle_event(self, event: OracleGuardEvent) -> None:
        if self._on_oracle_event is not None:
            self._on_oracle_event(event)
        for hook in self._hooks:
            if callable(cb := getattr(hook, "on_oracle_violation", None)):
                cb(event)
            elif callable(rec := getattr(hook, "record_oracle_violation", None)):
                rec(event)

    def _enforce_oracle_guard(
        self, prompt: str, *, entrypoint: str, schema: Any = None
    ) -> OracleGuardEvent | None:
        mode = self.config.oracle_guard_mode
        if mode == "off":
            return None
        on_violation = self._emit_oracle_event if self._has_oracle_listeners() else None
        return validate_no_ai_oracle(
            prompt, entrypoint=entrypoint, schema=schema, mode=mode, on_violation=on_violation
        )

    def _enforce_achieve_oracle_guard(
        self, *, goal: str, context: str | None, data: dict[str, Any] | None
    ) -> None:
        if self.config.oracle_guard_mode == "off":
            return
        if self._enforce_oracle_guard(goal, entrypoint="ai.achieve") is not None:
            return
        if (
            context
            and context.strip()
            and self._enforce_oracle_guard(context, entrypoint="ai.achieve") is not None
        ):
            return
        if data is not None:
            for fragment in _iter_data_text_fragments(data):
                if self._enforce_oracle_guard(fragment, entrypoint="ai.achieve") is not None:
                    return

    def _read_provider_token_usage(self) -> TokenUsage | None:
        usage = getattr(self.provider, "last_token_usage", None)
        return usage if isinstance(usage, TokenUsage) else None

    def _init_achieve_state(
        self,
        *,
        goal: str,
        max_steps: int | None,
        timeout_s: float | None,
        context: str | None,
        data: dict[str, Any] | None,
        until_url: str | None,
    ) -> _AchieveState:
        effective_max_steps = max_steps if max_steps is not None else self.config.max_steps
        effective_timeout_s = timeout_s if timeout_s is not None else self.config.timeout_s
        effective_context = _merge_context(context, data)
        cache_context = context
        if until_url is not None:
            until_tag = f"until_url={until_url}"
            cache_context = f"{cache_context}\n{until_tag}" if cache_context else until_tag
            stop_hint = (
                f"STOP CONDITION: As soon as the current page URL matches {until_url!r}, "
                "IMMEDIATELY return action='done' and do NOT perform any further clicks."
            )
            effective_context = (
                f"{effective_context}\n\n{stop_hint}" if effective_context else stop_hint
            )
        cache_mode = self.config.cache_mode
        return _AchieveState(
            goal=goal,
            context=cache_context,
            data=data,
            effective_context=effective_context,
            until_url=until_url,
            effective_max_steps=effective_max_steps,
            effective_timeout_s=effective_timeout_s,
            cache_mode=cache_mode,
            cache_store=self._cache_store,
            turbo_replay_active=cache_mode == CacheMode.REPLAY and self.config.turbo_replay,
            goal_start=time.perf_counter(),
        )

    def _compute_step_cache_key(
        self,
        state: _AchieveState,
        *,
        url: str,
        step_index: int,
        marks: Sequence[Any],
        explicit_cache_key: str | None = None,
    ) -> str | None:
        if state.cache_store is None or state.cache_mode == CacheMode.OFF:
            return None
        if explicit_cache_key:
            return f"{explicit_cache_key}:step:{step_index}"
        return state.cache_store.compute_key(
            goal=state.goal,
            url=url,
            step_index=step_index,
            marks=marks,
            context=state.context,
            data=state.data,
        )

    def _lookup_cached_action_sync(
        self,
        state: _AchieveState,
        *,
        cache_key: str,
        url: str,
        step_index: int,
        marks: Sequence[Any],
    ) -> tuple[AgentAction | None, dict[str, Any] | None, bool]:
        if state.cache_store is None:
            return None, None, False
        if callable(get_with_meta := getattr(state.cache_store, "get_action_with_meta", None)):
            if (found := get_with_meta(self._test_name, cache_key)) is not None:
                return found[0], found[1], False
        elif (
            cached_action := state.cache_store.get_action(self._test_name, cache_key)
        ) is not None:
            meta_fn = getattr(state.cache_store, "get_entry_meta", None)
            return (
                cached_action,
                (meta_fn(self._test_name, cache_key) if callable(meta_fn) else None),
                False,
            )
        if callable(
            fuzzy_with_meta := getattr(state.cache_store, "find_fuzzy_action_with_meta", None)
        ):
            fuzzy_found = fuzzy_with_meta(
                self._test_name,
                goal=state.goal,
                url=url,
                step_index=step_index,
                marks=marks,
                context=state.context,
                data=state.data,
            )
            if fuzzy_found is not None:
                return fuzzy_found[0], fuzzy_found[1], True
        elif callable(fuzzy_fn := getattr(state.cache_store, "find_fuzzy_action", None)):
            fuzzy_action = fuzzy_fn(
                self._test_name,
                goal=state.goal,
                url=url,
                step_index=step_index,
                marks=marks,
                context=state.context,
                data=state.data,
            )
            if fuzzy_action is not None:
                return fuzzy_action, None, True
        return None, None, False

    def _remaining_timeout_s(self, state: _AchieveState) -> float:
        return max(0.0, state.effective_timeout_s - (time.perf_counter() - state.goal_start))

    # ------------------------------------------------------------------
    # Sans-I/O generator primitives yielding effect tuples
    # ------------------------------------------------------------------

    def _gen_take_snapshot(
        self, *, include_screenshot: bool | None = None, annotate_som: bool | None = None
    ) -> Generator[Any, Any, PageSnapshot]:
        self._ensure_driver_capabilities()
        fields_set = self.config.model_fields_set
        disabled = self.config.screenshot_mode in ("none", "off")
        eff_include = include_screenshot
        if eff_include is None:
            if disabled:
                eff_include = False
            elif "include_screenshots" in fields_set or not self.config.include_screenshots:
                eff_include = self.config.include_screenshots
        eff_som = annotate_som
        if eff_som is None:
            if disabled:
                eff_som = False
            elif "annotate_som" in fields_set or not self.config.annotate_som:
                eff_som = self.config.annotate_som
        kwargs: dict[str, Any] = {}
        if eff_include is not None and self._driver_supports_snapshot_include_screenshot:
            kwargs["include_screenshot"] = eff_include
        if eff_som is not None and self._driver_supports_snapshot_annotate_som:
            kwargs["annotate_som"] = eff_som
        if self._driver_supports_snapshot_max_elements:
            kwargs["max_elements"] = self.config.max_dom_elements
        elif self._driver_supports_snapshot_max_dom_elements:
            kwargs["max_dom_elements"] = self.config.max_dom_elements
        if self._driver_supports_snapshot_pierce_shadow_dom:
            kwargs["pierce_shadow_dom"] = self.config.pierce_shadow_dom
        if self._driver_supports_snapshot_pierce_iframes:
            kwargs["pierce_iframes"] = self.config.pierce_iframes
        if self._driver_supports_snapshot_screenshot_mode:
            kwargs["screenshot_mode"] = self.config.screenshot_mode
        snap: PageSnapshot = yield ("snapshot", kwargs)
        return snap

    def _gen_goto(
        self,
        url: str,
        *,
        wait_until: Literal["load", "domcontentloaded", "networkidle", "commit"] | None = None,
    ) -> Generator[Any, Any, None]:
        kwargs: dict[str, Any] = {}
        if wait_until is not None:
            self._ensure_driver_capabilities()
            if self._driver_supports_goto_wait_until:
                kwargs["wait_until"] = wait_until
        yield ("goto", url, kwargs)

    def _gen_execute_with_guardrails(
        self,
        action: AgentAction,
        snapshot: PageSnapshot,
        url_before: str,
        *,
        capture_screenshot: bool | None = None,
        timeout_s: float | None = None,
    ) -> Generator[Any, Any, ActionOutcome]:
        self._ensure_driver_capabilities()
        action, guardrail_err = _validate_action_guardrails(
            action,
            allowed_upload_dirs=self.config.allowed_upload_dirs,
            allowed_navigate_origins=self._allowed_navigate_origins,
            allowed_navigate_domains=self._allowed_navigate_domains,
            driver_supports_open_deep_link=self._driver_supports_open_deep_link,
        )
        if guardrail_err is not None:
            cur = (yield ("current_url",)) or url_before
            return ActionOutcome(success=False, error=guardrail_err, url_after=cur, duration_ms=0.0)

        eff_capture = capture_screenshot
        if eff_capture is None and (
            not self.config.include_screenshots or self.config.screenshot_mode in ("none", "off")
        ):
            eff_capture = False
        exec_kwargs: dict[str, Any] = {}
        if eff_capture is not None and self._driver_supports_capture_screenshot:
            exec_kwargs["capture_screenshot"] = eff_capture
        if timeout_s is not None and self._driver_supports_execute_timeout_s:
            exec_kwargs["timeout_s"] = timeout_s
        outcome: ActionOutcome = yield ("execute_action", action, snapshot.marks, exec_kwargs)
        return outcome

    def _gen_call_provider_with_retry(
        self,
        build_effect: Callable[[str | None], Any],
        *,
        initial_text: str | None,
        retry_instruction: str,
    ) -> Generator[Any, Any, tuple[Any, TokenUsage | None]]:
        max_retries = max(0, int(self.config.max_parse_retries))
        attempt_text = initial_text
        usages: list[TokenUsage] = []
        for attempt in range(max_retries + 1):
            prev_usage = self._read_provider_token_usage()
            prev_total = getattr(self.provider, "total_token_usage", None)
            try:
                result = yield build_effect(attempt_text)
            except ProviderError as exc:
                if (
                    attempt < max_retries
                    and getattr(exc, "retryable", False)
                    and exc.status_code is None
                ):
                    note = f"FORMAT ERROR ON PREVIOUS ATTEMPT ({exc}): {retry_instruction}"
                    attempt_text = f"{attempt_text}\n\n{note}" if attempt_text else note
                    continue
                raise
            finally:
                cur_usage = self._read_provider_token_usage()
                cur_total = getattr(self.provider, "total_token_usage", None)
                is_new = cur_usage is not None and (
                    (cur_usage is not prev_usage)
                    or (cur_total is not None and cur_total != prev_total)
                )
                if is_new and cur_usage is not None:
                    yield ("hook", "on_token_usage", cur_usage)
                    usages.append(cur_usage)
            return result, _sum_token_usages(usages)
        raise AssertionError("unreachable")  # pragma: no cover

    def _gen_decide_action(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None,
        timeout_s: float | None = None,
    ) -> Generator[Any, Any, tuple[AgentAction, TokenUsage | None]]:
        self._ensure_provider_capabilities()

        def _build(attempt_ctx: str | None) -> Any:
            kw: dict[str, Any] = {
                "goal": goal,
                "snapshot": snapshot,
                "history": history,
                "context": attempt_ctx,
            }
            if timeout_s is not None and self._provider_supports_decide_action_timeout_s:
                kw["timeout_s"] = timeout_s
            return ("provider_decide_action", kw, timeout_s)

        return (
            yield from self._gen_call_provider_with_retry(
                _build,
                initial_text=context,
                retry_instruction="Return ONLY a single valid JSON object matching the required action schema.",
            )
        )

    def _gen_decide_actions(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None,
        max_actions: int,
        timeout_s: float | None = None,
    ) -> Generator[Any, Any, tuple[list[AgentAction], TokenUsage | None]]:
        self._ensure_provider_capabilities()

        def _build(attempt_ctx: str | None) -> Any:
            kw: dict[str, Any] = {
                "goal": goal,
                "snapshot": snapshot,
                "history": history,
                "context": attempt_ctx,
                "max_actions": max_actions,
            }
            if timeout_s is not None and self._provider_supports_decide_actions_timeout_s:
                kw["timeout_s"] = timeout_s
            return ("provider_decide_actions", kw, timeout_s)

        return (
            yield from self._gen_call_provider_with_retry(
                _build,
                initial_text=context,
                retry_instruction='Return ONLY a valid JSON object {"actions": [...]} matching the schema.',
            )
        )

    def _gen_extract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool,
    ) -> Generator[Any, Any, tuple[Any, TokenUsage | None]]:
        self._ensure_provider_capabilities()
        return (
            yield from self._gen_call_provider_with_retry(
                lambda attempt_prompt: (
                    "provider_extract",
                    {
                        "prompt": attempt_prompt if attempt_prompt is not None else "",
                        "json_schema": json_schema,
                        "snapshot": snapshot,
                        "include_screenshot": include_screenshot,
                    },
                ),
                initial_text=prompt,
                retry_instruction="Return ONLY valid JSON strictly matching the target JSON Schema.",
            )
        )

    def _gen_cache_action(
        self,
        state: _AchieveState,
        plan: _StepPlan,
        *,
        step_index: int,
        url_after: str | None = None,
    ) -> Generator[Any, Any, None]:
        if plan.should_cache and state.cache_store is not None and plan.cache_key is not None:
            yield (
                "cache_call",
                state.cache_store.put_action,
                (self._test_name, plan.cache_key, plan.action),
                {
                    "marks": plan.snapshot.marks,
                    "goal": state.goal,
                    "url": plan.url_before,
                    "url_after": url_after or None,
                    "step_index": step_index,
                    "context": state.context,
                    "data": state.data,
                    "replace_stale": state.cache_mode == CacheMode.HEAL,
                },
            )

    def _gen_lookup_cached_action(
        self,
        state: _AchieveState,
        *,
        cache_key: str,
        url: str,
        step_index: int,
        marks: Sequence[Any],
    ) -> Generator[Any, Any, tuple[AgentAction | None, dict[str, Any] | None, bool]]:
        found: tuple[AgentAction | None, dict[str, Any] | None, bool] = yield (
            "cache_call",
            self._lookup_cached_action_sync,
            (state,),
            {"cache_key": cache_key, "url": url, "step_index": step_index, "marks": marks},
        )
        return found

    def _gen_notify_goal_end(
        self,
        *,
        goal: str,
        completed: bool,
        steps: list[StepRecord],
        goal_start: float,
        final_reason: str,
        cache_hits: int = 0,
        healed_steps: int = 0,
    ) -> Generator[Any, Any, GoalResult]:
        final_url = (yield ("current_url",)) or (steps[-1].url_after if steps else "")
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
        yield ("hook", "on_goal_end", result)
        return result

    def _gen_check_stop_conditions(
        self,
        state: _AchieveState,
        *,
        check_timeout: bool = True,
        candidate_url: str | None = None,
        check_driver_url: bool = False,
        wait_for_paint: bool = False,
    ) -> Generator[Any, Any, GoalResult | None]:
        if check_timeout and (time.perf_counter() - state.goal_start) >= state.effective_timeout_s:
            yield from self._gen_notify_goal_end(
                goal=state.goal,
                completed=False,
                steps=state.steps,
                goal_start=state.goal_start,
                final_reason=f"Timed out after {state.effective_timeout_s:.1f}s",
                cache_hits=state.cache_hits,
                healed_steps=state.healed_steps,
            )
            raise GoalTimeoutError(state.goal, state.effective_timeout_s)
        if state.until_url is not None:
            target_url = (yield ("current_url",)) if check_driver_url else candidate_url
            if target_url and _url_matches(target_url, state.until_url):
                state.pending_batch.clear()
                if wait_for_paint:
                    yield ("wait_for_paint",)
                return (
                    yield from self._gen_notify_goal_end(
                        goal=state.goal,
                        completed=True,
                        steps=state.steps,
                        goal_start=state.goal_start,
                        final_reason=f"Reached target URL matching {state.until_url!r}",
                        cache_hits=state.cache_hits,
                        healed_steps=state.healed_steps,
                    )
                )
        return None

    def _gen_record_step(
        self,
        state: _AchieveState,
        *,
        step_index: int,
        plan: _StepPlan,
        outcome: ActionOutcome,
        url_after: str,
        duration_ms: float,
        annotate_action: bool,
        strip_turbo_screenshots: bool,
    ) -> Generator[Any, Any, StepRecord]:
        action_for_overlay = plan.action if annotate_action else None
        if self.config.screenshot_mode in ("none", "off"):
            raw_b64, annotated_b64 = None, None
            clean_outcome = (
                outcome.model_copy(update={"screenshot_b64": None})
                if outcome.screenshot_b64 is not None
                else outcome
            )
        elif strip_turbo_screenshots and state.turbo_replay_active and plan.from_cache:
            if outcome.success:
                raw_b64, annotated_b64 = None, None
                clean_outcome = (
                    outcome.model_copy(update={"screenshot_b64": None})
                    if outcome.screenshot_b64 is not None
                    else outcome
                )
            else:
                fail_snap = (
                    (
                        yield from self._gen_take_snapshot(
                            include_screenshot=True, annotate_som=False
                        )
                    )
                    if self.config.include_screenshots
                    else plan.snapshot
                )
                raw_b64, annotated_b64, clean_outcome = _prepare_step_screenshots(
                    fail_snap, action_for_overlay, outcome, self.config
                )
        else:
            raw_b64, annotated_b64, clean_outcome = _prepare_step_screenshots(
                plan.snapshot, action_for_overlay, outcome, self.config
            )

        step = StepRecord(
            step_index=step_index,
            goal=state.goal,
            url_before=plan.url_before,
            url_after=url_after,
            action=plan.action,
            outcome=clean_outcome,
            duration_ms=duration_ms,
            screenshot_b64=raw_b64,
            annotated_screenshot_b64=annotated_b64,
            token_usage=plan.token_usage,
            from_cache=plan.from_cache,
            healed=plan.healed,
        )
        state.steps.append(step)
        yield ("hook", "on_step_complete", step)
        return step

    def _gen_handle_terminal_action(
        self, state: _AchieveState, *, step_index: int, step_start: float, plan: _StepPlan
    ) -> Generator[Any, Any, GoalResult]:
        state.pending_batch.clear()
        url_after = (yield ("current_url",)) or plan.url_before
        if plan.action.action == ActionType.DONE:
            yield from self._gen_cache_action(
                state, plan, step_index=step_index, url_after=url_after
            )
            step_duration_ms = (time.perf_counter() - step_start) * 1000.0
            outcome = ActionOutcome(
                success=True,
                target_description="done",
                url_after=url_after,
                duration_ms=step_duration_ms,
            )
            yield from self._gen_record_step(
                state,
                step_index=step_index,
                plan=plan,
                outcome=outcome,
                url_after=url_after,
                duration_ms=step_duration_ms,
                annotate_action=False,
                strip_turbo_screenshots=True,
            )
            return (
                yield from self._gen_notify_goal_end(
                    goal=state.goal,
                    completed=True,
                    steps=state.steps,
                    goal_start=state.goal_start,
                    final_reason=plan.action.reason,
                    cache_hits=state.cache_hits,
                    healed_steps=state.healed_steps,
                )
            )
        step_duration_ms = (time.perf_counter() - step_start) * 1000.0
        reason = plan.action.reason or "AI reported failure"
        outcome = ActionOutcome(
            success=False,
            error=reason,
            target_description="fail",
            url_after=url_after,
            duration_ms=step_duration_ms,
        )
        yield from self._gen_record_step(
            state,
            step_index=step_index,
            plan=plan,
            outcome=outcome,
            url_after=url_after,
            duration_ms=step_duration_ms,
            annotate_action=False,
            strip_turbo_screenshots=False,
        )
        yield from self._gen_notify_goal_end(
            goal=state.goal,
            completed=False,
            steps=state.steps,
            goal_start=state.goal_start,
            final_reason=reason,
            cache_hits=state.cache_hits,
            healed_steps=state.healed_steps,
        )
        raise ActionExecutionError(reason)

    def _gen_sleep_between_steps(
        self, state: _AchieveState, *, step_index: int, plan: _StepPlan, outcome: ActionOutcome
    ) -> Generator[Any, Any, None]:
        if (
            self.config.step_delay_ms > 0
            and step_index < state.effective_max_steps
            and not (state.turbo_replay_active and plan.from_cache and outcome.success)
        ):
            remaining_s = state.effective_timeout_s - (time.perf_counter() - state.goal_start)
            if remaining_s > 0:
                yield ("sleep", min(self.config.step_delay_ms / 1000.0, remaining_s))
