"""Native asynchronous bounded AI actuator (`await ai.achieve`) and typed sensor (`await ai.read`).

Zero-Trust Separation of Powers:
``AsyncAIDriver`` can ONLY drive the browser UI and extract typed data from the page.
It deliberately exposes NO ``assert_that()``, ``verify()``, ``ai_assert()``, ``judge()``,
``check_that()``, ``assert_page()``, or ``llm_judge()`` oracle API; final pass/fail
judgment belongs exclusively to the deterministic Human Assertion Harness.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import time
from collections import deque
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any, Literal, TypeVar
from urllib.parse import urlparse

from pydantic import TypeAdapter, ValidationError

from reinwright.core.agent import (
    _BATCHABLE_ACTIONS,
    _FORBIDDEN_DEEP_LINK_SCHEMES,
    _AchieveState,
    _aggregate_token_usage,
    _inspect_accepted_kwargs,
    _iter_data_text_fragments,
    _merge_context,
    _prepare_step_screenshots,
    _ReplayStepResult,
    _schema_display_name,
    _StepPlan,
    _sum_token_usages,
    _url_matches,
)
from reinwright.core.driver import validate_navigate_url, validate_upload_paths
from reinwright.core.extraction_recipes import (
    _execute_extraction_recipe,
    synthesize_extraction_recipe_with_diagnostics,
)
from reinwright.core.loop_guard import apply_loop_guard
from reinwright.core.providers.base import is_native_snapshot, provider_timeout_budget
from reinwright.core.replay_cache import (
    ReplayCacheStore,
    find_matching_mark,
    resolve_cached_action_secrets,
)
from reinwright.exceptions import (
    ActionExecutionError,
    GoalTimeoutError,
    MaxStepsExceededError,
    ProviderError,
    ReplayCacheError,
    SensorValidationError,
)
from reinwright.oracle_guard import validate_no_ai_oracle
from reinwright.protocols import AsyncBrowserDriver, AsyncLLMProvider, HarnessHook, LLMProvider
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AgentConfig,
    CacheMode,
    ExtractionRecord,
    GoalResult,
    OracleGuardEvent,
    PageSnapshot,
    StepRecord,
    TokenUsage,
)

T = TypeVar("T")


async def _maybe_await(value: Any) -> Any:
    """Await *value* if awaitable, otherwise return it directly."""
    if inspect.isawaitable(value):
        return await value
    return value


class AsyncAIDriver:
    """Native asynchronous bounded browser actuator (`achieve`) and typed data sensor (`read`)."""

    def __init__(
        self,
        driver: AsyncBrowserDriver,
        provider: AsyncLLMProvider | LLMProvider,
        *,
        config: AgentConfig | None = None,
        hooks: Sequence[HarnessHook | Any] | None = None,
        cache_store: ReplayCacheStore | None = None,
        test_name: str = "default",
        on_oracle_event: Callable[[OracleGuardEvent], None] | None = None,
        allowed_navigate_origins: Sequence[str] | None = None,
        allowed_navigate_domains: Sequence[str] | None = None,
    ) -> None:
        self.driver = driver
        self.provider = provider
        self.config = config or AgentConfig()
        self._hooks: list[Any] = list(hooks or ())
        self._test_name = test_name
        self._on_oracle_event = on_oracle_event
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
        if cache_store is None and self.config.cache_mode != CacheMode.OFF:
            self._cache_store: ReplayCacheStore | None = ReplayCacheStore(self.config.cache_dir)
        else:
            self._cache_store = cache_store

        self._cached_driver_ref: Any = None
        self._driver_supports_snapshot_include_screenshot: bool = False
        self._driver_supports_snapshot_annotate_som: bool = False
        self._driver_supports_snapshot_max_elements: bool = False
        self._driver_supports_snapshot_max_dom_elements: bool = False
        self._driver_supports_snapshot_pierce_shadow_dom: bool = False
        self._driver_supports_snapshot_pierce_iframes: bool = False
        self._driver_supports_snapshot_screenshot_mode: bool = False
        self._driver_supports_capture_screenshot: bool = False
        self._driver_supports_execute_timeout_s: bool = False
        self._driver_supports_goto_wait_until: bool = False
        self._driver_supports_open_deep_link: bool = False
        self._refresh_driver_capabilities()

        self._cached_provider_ref: Any = None
        self._provider_has_async_decide_action: bool = False
        self._provider_has_async_decide_actions: bool = False
        self._provider_has_async_extract: bool = False
        self._provider_supports_decide_actions: bool = False
        self._provider_supports_decide_action_timeout_s: bool = False
        self._provider_supports_decide_actions_timeout_s: bool = False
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
        (
            self._driver_supports_capture_screenshot,
            self._driver_supports_execute_timeout_s,
        ) = _inspect_accepted_kwargs(
            getattr(driver, "execute_action", None),
            ("capture_screenshot", "timeout_s"),
        )
        (self._driver_supports_goto_wait_until,) = _inspect_accepted_kwargs(
            getattr(driver, "goto", None),
            ("wait_until",),
        )
        self._driver_supports_open_deep_link = callable(getattr(driver, "open_deep_link", None))
        self._cached_driver_ref = driver

    def _ensure_driver_capabilities(self) -> None:
        if self.driver is not self._cached_driver_ref:
            self._refresh_driver_capabilities()

    def _refresh_provider_capabilities(self) -> None:
        provider = self.provider
        adecide_action = getattr(provider, "adecide_action", None)
        adecide_actions = getattr(provider, "adecide_actions", None)
        aextract = getattr(provider, "aextract", None)
        decide_actions = getattr(provider, "decide_actions", None)

        self._provider_has_async_decide_action = callable(adecide_action)
        self._provider_has_async_decide_actions = callable(adecide_actions)
        self._provider_has_async_extract = callable(aextract)
        self._provider_supports_decide_actions = callable(adecide_actions) or callable(
            decide_actions
        )

        target_action_fn = (
            adecide_action if callable(adecide_action) else getattr(provider, "decide_action", None)
        )
        target_batch_fn = adecide_actions if callable(adecide_actions) else decide_actions
        (self._provider_supports_decide_action_timeout_s,) = _inspect_accepted_kwargs(
            target_action_fn,
            ("timeout_s",),
        )
        (self._provider_supports_decide_actions_timeout_s,) = _inspect_accepted_kwargs(
            target_batch_fn,
            ("timeout_s",),
        )
        self._cached_provider_ref = provider

    def _ensure_provider_capabilities(self) -> None:
        if self.provider is not self._cached_provider_ref:
            self._refresh_provider_capabilities()

    def add_hook(self, hook: HarnessHook | Any) -> None:
        """Register an additional lifecycle hook."""
        self._hooks.append(hook)

    def _has_oracle_listeners(self) -> bool:
        if self._on_oracle_event is not None:
            return True
        return any(
            callable(getattr(hook, "on_oracle_violation", None))
            or callable(getattr(hook, "record_oracle_violation", None))
            for hook in self._hooks
        )

    def _emit_oracle_event(self, event: OracleGuardEvent) -> None:
        if self._on_oracle_event is not None:
            self._on_oracle_event(event)
        for hook in self._hooks:
            cb = getattr(hook, "on_oracle_violation", None)
            if callable(cb):
                cb(event)
                continue
            record_cb = getattr(hook, "record_oracle_violation", None)
            if callable(record_cb):
                record_cb(event)

    def _enforce_oracle_guard(
        self,
        prompt: str,
        *,
        entrypoint: str,
        schema: Any = None,
    ) -> OracleGuardEvent | None:
        mode = self.config.oracle_guard_mode
        if mode == "off":
            return None
        on_violation = self._emit_oracle_event if self._has_oracle_listeners() else None
        return validate_no_ai_oracle(
            prompt,
            entrypoint=entrypoint,
            schema=schema,
            mode=mode,
            on_violation=on_violation,
        )

    def _enforce_achieve_oracle_guard(
        self,
        *,
        goal: str,
        context: str | None,
        data: dict[str, Any] | None,
    ) -> None:
        """Validate `goal`, `context`, and recursive `data` strings before any snapshot/LLM call."""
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

    async def _call_hooks(self, method_name: str, *args: Any) -> None:
        for hook in self._hooks:
            cb = getattr(hook, method_name, None)
            if callable(cb):
                await _maybe_await(cb(*args))

    async def _take_snapshot(
        self,
        *,
        include_screenshot: bool | None = None,
        annotate_som: bool | None = None,
    ) -> PageSnapshot:
        """Capture a PageSnapshot asynchronously, forwarding AgentConfig settings when supported."""
        self._ensure_driver_capabilities()
        fields_set = self.config.model_fields_set
        screenshot_disabled_by_mode = self.config.screenshot_mode in ("none", "off")

        eff_include: bool | None = include_screenshot
        if eff_include is None:
            if screenshot_disabled_by_mode:
                eff_include = False
            elif "include_screenshots" in fields_set or not self.config.include_screenshots:
                eff_include = self.config.include_screenshots

        eff_som: bool | None = annotate_som
        if eff_som is None:
            if screenshot_disabled_by_mode:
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

        if kwargs:
            return await _maybe_await(self.driver.snapshot(**kwargs))
        return await _maybe_await(self.driver.snapshot())

    async def _wait_for_browser_paint(self) -> None:
        page = getattr(self.driver, "page", None)
        eval_fn = getattr(page, "evaluate", None)
        if not callable(eval_fn):
            return
        with contextlib.suppress(Exception):
            await _maybe_await(
                eval_fn(
                    "() => new Promise(resolve => requestAnimationFrame("
                    "() => requestAnimationFrame(() => resolve(true))))"
                )
            )

    async def _execute_with_guardrails(
        self,
        action: AgentAction,
        snapshot: PageSnapshot,
        url_before: str,
        *,
        capture_screenshot: bool | None = None,
        timeout_s: float | None = None,
    ) -> ActionOutcome:
        """Apply deterministic pre-execution security guardrails before driving the browser."""
        if action.action == ActionType.UPLOAD_FILE:
            try:
                safe_paths = validate_upload_paths(
                    action.file_paths or (),
                    self.config.allowed_upload_dirs,
                )
            except ValueError as exc:
                return ActionOutcome(
                    success=False,
                    error=str(exc),
                    url_after=(await _maybe_await(self.driver.current_url())) or url_before,
                    duration_ms=0.0,
                )
            action = action.model_copy(update={"file_paths": safe_paths})
        elif action.action == ActionType.NAVIGATE:
            try:
                validate_navigate_url(
                    action.url,
                    allowed_origins=self._allowed_navigate_origins,
                    allowed_domains=self._allowed_navigate_domains,
                )
            except ValueError as exc:
                from reinwright.redaction import redact_inline_secrets

                return ActionOutcome(
                    success=False,
                    error=f"NAVIGATE blocked by Zero-Trust guardrail: {redact_inline_secrets(str(exc))}",
                    url_after=(await _maybe_await(self.driver.current_url())) or url_before,
                    duration_ms=0.0,
                )
        elif action.action == ActionType.DEEP_LINK:
            raw_url = (action.url or action.text or "").strip()
            scheme = urlparse(raw_url).scheme.lower() if raw_url else ""
            if (
                not raw_url
                or "\x00" in raw_url
                or not scheme
                or scheme in _FORBIDDEN_DEEP_LINK_SCHEMES
            ):
                return ActionOutcome(
                    success=False,
                    error=(
                        f"DEEP_LINK blocked by Zero-Trust guardrail: scheme {scheme!r} "
                        "is not allowed"
                    ),
                    url_after=(await _maybe_await(self.driver.current_url())) or url_before,
                    duration_ms=0.0,
                )
            self._ensure_driver_capabilities()
            if not self._driver_supports_open_deep_link and scheme not in ("http", "https"):
                return ActionOutcome(
                    success=False,
                    error=(
                        f"DEEP_LINK blocked by Zero-Trust guardrail: scheme {scheme!r} "
                        "is not allowed on web drivers (only http/https)"
                    ),
                    url_after=(await _maybe_await(self.driver.current_url())) or url_before,
                    duration_ms=0.0,
                )
            if scheme in ("http", "https"):
                try:
                    validate_navigate_url(
                        raw_url,
                        allowed_origins=self._allowed_navigate_origins,
                        allowed_domains=self._allowed_navigate_domains,
                    )
                except ValueError as exc:
                    from reinwright.redaction import redact_inline_secrets

                    return ActionOutcome(
                        success=False,
                        error=f"DEEP_LINK blocked by Zero-Trust guardrail: {redact_inline_secrets(str(exc))}",
                        url_after=(await _maybe_await(self.driver.current_url())) or url_before,
                        duration_ms=0.0,
                    )

        eff_capture = capture_screenshot
        if eff_capture is None and (
            not self.config.include_screenshots
            or self.config.screenshot_mode in ("none", "off")
        ):
            eff_capture = False

        self._ensure_driver_capabilities()
        exec_kwargs: dict[str, Any] = {}
        if eff_capture is not None and self._driver_supports_capture_screenshot:
            exec_kwargs["capture_screenshot"] = eff_capture
        if timeout_s is not None and self._driver_supports_execute_timeout_s:
            exec_kwargs["timeout_s"] = timeout_s
        if exec_kwargs:
            return await _maybe_await(
                self.driver.execute_action(
                    action,
                    snapshot.marks,
                    **exec_kwargs,
                )
            )
        return await _maybe_await(self.driver.execute_action(action, snapshot.marks))

    def _read_provider_token_usage(self) -> TokenUsage | None:
        usage = getattr(self.provider, "last_token_usage", None)
        return usage if isinstance(usage, TokenUsage) else None

    async def _emit_token_usage(self, usage: TokenUsage | None) -> None:
        if usage is None:
            return
        await self._call_hooks("on_token_usage", usage)

    async def _call_provider_with_retry(
        self,
        invoke: Callable[[str | None], Awaitable[T]],
        *,
        initial_text: str | None,
        retry_instruction: str,
    ) -> tuple[T, TokenUsage | None]:
        """Invoke an async provider operation with `finally` token emission and parse retries."""
        max_retries = max(0, int(self.config.max_parse_retries))
        attempt_text = initial_text
        usages: list[TokenUsage] = []

        for attempt in range(max_retries + 1):
            prev_usage = self._read_provider_token_usage()
            prev_total = getattr(self.provider, "total_token_usage", None)
            try:
                result = await invoke(attempt_text)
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
                    await self._emit_token_usage(cur_usage)
                    usages.append(cur_usage)
            return result, _sum_token_usages(usages)

        raise AssertionError("unreachable")  # pragma: no cover

    async def _decide_action_with_retry(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None,
        timeout_s: float | None = None,
    ) -> tuple[AgentAction, TokenUsage | None]:
        self._ensure_provider_capabilities()

        async def _invoke(attempt_context: str | None) -> AgentAction:
            extra: dict[str, Any] = {}
            if timeout_s is not None and self._provider_supports_decide_action_timeout_s:
                extra["timeout_s"] = timeout_s
            with provider_timeout_budget(timeout_s):
                if self._provider_has_async_decide_action:
                    return await self.provider.adecide_action(  # type: ignore[union-attr]
                        goal=goal,
                        snapshot=snapshot,
                        history=history,
                        context=attempt_context,
                        **extra,
                    )
                return await asyncio.to_thread(
                    self.provider.decide_action,  # type: ignore[union-attr]
                    goal=goal,
                    snapshot=snapshot,
                    history=history,
                    context=attempt_context,
                    **extra,
                )

        return await self._call_provider_with_retry(
            _invoke,
            initial_text=context,
            retry_instruction=(
                "Return ONLY a single valid JSON object matching the required action schema."
            ),
        )

    async def _decide_actions_with_retry(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None,
        max_actions: int,
        timeout_s: float | None = None,
    ) -> tuple[list[AgentAction], TokenUsage | None]:
        self._ensure_provider_capabilities()

        async def _invoke(attempt_context: str | None) -> list[AgentAction]:
            extra: dict[str, Any] = {}
            if timeout_s is not None and self._provider_supports_decide_actions_timeout_s:
                extra["timeout_s"] = timeout_s
            with provider_timeout_budget(timeout_s):
                if self._provider_has_async_decide_actions:
                    fn = self.provider.adecide_actions  # type: ignore[union-attr]
                    return list(
                        await fn(
                            goal=goal,
                            snapshot=snapshot,
                            history=history,
                            context=attempt_context,
                            max_actions=max_actions,
                            **extra,
                        )
                    )
                sync_fn = self.provider.decide_actions  # type: ignore[union-attr]
                return list(
                    await asyncio.to_thread(
                        sync_fn,
                        goal=goal,
                        snapshot=snapshot,
                        history=history,
                        context=attempt_context,
                        max_actions=max_actions,
                        **extra,
                    )
                )

        return await self._call_provider_with_retry(
            _invoke,
            initial_text=context,
            retry_instruction=(
                'Return ONLY a valid JSON object {"actions": [...]} matching the schema.'
            ),
        )

    async def _extract_with_retry(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool,
    ) -> tuple[Any, TokenUsage | None]:
        self._ensure_provider_capabilities()

        async def _invoke(attempt_prompt: str | None) -> Any:
            resolved_prompt = attempt_prompt if attempt_prompt is not None else ""
            if self._provider_has_async_extract:
                return await self.provider.aextract(  # type: ignore[union-attr]
                    prompt=resolved_prompt,
                    json_schema=json_schema,
                    snapshot=snapshot,
                    include_screenshot=include_screenshot,
                )
            return await asyncio.to_thread(
                self.provider.extract,  # type: ignore[union-attr]
                prompt=resolved_prompt,
                json_schema=json_schema,
                snapshot=snapshot,
                include_screenshot=include_screenshot,
            )

        return await self._call_provider_with_retry(
            _invoke,
            initial_text=prompt,
            retry_instruction=(
                "Return ONLY valid JSON strictly matching the target JSON Schema."
            ),
        )

    async def goto(
        self,
        url: str,
        *,
        wait_until: Literal["load", "domcontentloaded", "networkidle", "commit"] | None = None,
    ) -> None:
        """Asynchronously navigate the browser to `url`."""
        if wait_until is None:
            await _maybe_await(self.driver.goto(url))
            return

        self._ensure_driver_capabilities()
        if self._driver_supports_goto_wait_until:
            await _maybe_await(self.driver.goto(url, wait_until=wait_until))  # type: ignore[call-arg]
        else:
            await _maybe_await(self.driver.goto(url))

    def _init_achieve_state(
        self,
        *,
        goal: str,
        max_steps: int | None,
        timeout_s: float | None,
        context: str | None,
        data: dict[str, Any] | None,
        until_url: str | None,
        cache_key: str | None,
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
        if cache_key:
            key_tag = f"cache_key={cache_key}"
            cache_context = f"{cache_context}\n{key_tag}" if cache_context else key_tag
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

    async def _capture_step_snapshot(
        self,
        state: _AchieveState,
        refreshed_snapshot: PageSnapshot | None,
    ) -> PageSnapshot:
        if refreshed_snapshot is not None:
            return refreshed_snapshot
        if state.turbo_replay_active:
            return await self._take_snapshot(include_screenshot=False, annotate_som=False)
        return await self._take_snapshot()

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

    def _cache_action_if_needed(
        self,
        state: _AchieveState,
        plan: _StepPlan,
        *,
        step_index: int,
        url_after: str | None = None,
    ) -> None:
        if plan.should_cache and state.cache_store is not None and plan.cache_key is not None:
            state.cache_store.put_action(
                self._test_name,
                plan.cache_key,
                plan.action,
                marks=plan.snapshot.marks,
                goal=state.goal,
                url=plan.url_before,
                url_after=url_after or None,
                step_index=step_index,
                context=state.context,
                data=state.data,
                replace_stale=(state.cache_mode == CacheMode.HEAL),
            )

    def _lookup_cached_action_with_meta(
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
        get_with_meta = getattr(state.cache_store, "get_action_with_meta", None)
        if callable(get_with_meta):
            found = get_with_meta(self._test_name, cache_key)
            if found is not None:
                return found[0], found[1], False
        else:
            cached_action = state.cache_store.get_action(self._test_name, cache_key)
            if cached_action is not None:
                meta_fn = getattr(state.cache_store, "get_entry_meta", None)
                meta = meta_fn(self._test_name, cache_key) if callable(meta_fn) else None
                return cached_action, meta, False

        fuzzy_with_meta = getattr(state.cache_store, "find_fuzzy_action_with_meta", None)
        if callable(fuzzy_with_meta):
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
        else:
            fuzzy_fn = getattr(state.cache_store, "find_fuzzy_action", None)
            if callable(fuzzy_fn):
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

    async def _check_stop_conditions(
        self,
        state: _AchieveState,
        *,
        check_timeout: bool = True,
        candidate_url: str | None = None,
        check_driver_url: bool = False,
        wait_for_paint: bool = False,
    ) -> GoalResult | None:
        if check_timeout and (time.perf_counter() - state.goal_start) >= state.effective_timeout_s:
            await self._notify_goal_end(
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
            target_url = (
                await _maybe_await(self.driver.current_url())
                if check_driver_url
                else candidate_url
            )
            if target_url and _url_matches(target_url, state.until_url):
                state.pending_batch.clear()
                if wait_for_paint:
                    await self._wait_for_browser_paint()
                return await self._notify_goal_end(
                    goal=state.goal,
                    completed=True,
                    steps=state.steps,
                    goal_start=state.goal_start,
                    final_reason=f"Reached target URL matching {state.until_url!r}",
                    cache_hits=state.cache_hits,
                    healed_steps=state.healed_steps,
                )
        return None

    async def _execute_batch(
        self,
        state: _AchieveState,
        *,
        step_index: int,
        explicit_cache_key: str | None = None,
    ) -> tuple[_StepPlan | None, PageSnapshot | None]:
        if not state.pending_batch:
            return None, None

        snapshot = await self._take_snapshot()
        refreshed_snapshot: PageSnapshot | None = snapshot
        url_before = snapshot.url

        if url_before != state.batch_url_before:
            state.pending_batch.clear()
            return None, refreshed_snapshot

        candidate = state.pending_batch[0]
        if (
            candidate.action == ActionType.DONE
            and state.steps
            and state.steps[-1].action.action
            in (
                ActionType.CLICK,
                ActionType.TAP,
                ActionType.DOUBLE_CLICK,
                ActionType.RIGHT_CLICK,
            )
        ):
            state.pending_batch.clear()
            return None, refreshed_snapshot

        if candidate.mark_id is not None and state.batch_snapshot is not None:
            orig_mark = next(
                (m for m in state.batch_snapshot.marks if m.mark_id == candidate.mark_id),
                None,
            )
            cur_mark = next(
                (m for m in snapshot.marks if m.mark_id == candidate.mark_id),
                None,
            )
            if (
                orig_mark is None
                or cur_mark is None
                or cur_mark.disabled
                or (
                    cur_mark.tag,
                    cur_mark.selector,
                    cur_mark.accessibility_id,
                    cur_mark.resource_id,
                    cur_mark.name,
                    cur_mark.text,
                    cur_mark.disabled,
                )
                != (
                    orig_mark.tag,
                    orig_mark.selector,
                    orig_mark.accessibility_id,
                    orig_mark.resource_id,
                    orig_mark.name,
                    orig_mark.text,
                    orig_mark.disabled,
                )
            ):
                state.pending_batch.clear()
                return None, refreshed_snapshot

        action = state.pending_batch.popleft()
        cache_key = self._compute_step_cache_key(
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
            refreshed_snapshot,
        )

    async def _try_replay_step(
        self,
        state: _AchieveState,
        *,
        step_index: int,
        snapshot: PageSnapshot,
        url_before: str,
        cache_key: str | None,
        explicit_cache_key: str | None = None,
    ) -> _ReplayStepResult:
        if state.cache_mode == CacheMode.REPLAY:
            if state.cache_store is None or cache_key is None:
                raise ReplayCacheError("Replay cache store is not configured")
            cached_action, cached_meta, _ = self._lookup_cached_action_with_meta(
                state,
                cache_key=cache_key,
                url=url_before,
                step_index=step_index,
                marks=snapshot.marks,
            )
            if (
                cached_action is None
                and state.turbo_replay_active
                and step_index > 1
                and state.cache_store.path_for(self._test_name).exists()
            ):
                for delay_s in (0.05, 0.10, 0.15, 0.25, 0.35):
                    remaining_s = self._remaining_timeout_s(state)
                    if remaining_s <= 0:
                        break
                    await asyncio.sleep(min(delay_s, remaining_s))
                    retry_snapshot = await self._take_snapshot(
                        include_screenshot=False,
                        annotate_som=False,
                    )
                    retry_url = retry_snapshot.url
                    early = await self._check_stop_conditions(
                        state,
                        check_timeout=False,
                        candidate_url=retry_url,
                    )
                    if early is not None:
                        return _ReplayStepResult(early_result=early)
                    retry_key = self._compute_step_cache_key(
                        state,
                        url=retry_url,
                        step_index=step_index,
                        marks=retry_snapshot.marks,
                        explicit_cache_key=explicit_cache_key,
                    )
                    if retry_key is None:
                        break
                    cached_action, cached_meta, _ = self._lookup_cached_action_with_meta(
                        state,
                        cache_key=retry_key,
                        url=retry_url,
                        step_index=step_index,
                        marks=retry_snapshot.marks,
                    )
                    if cached_action is not None:
                        snapshot = retry_snapshot
                        url_before = retry_url
                        cache_key = retry_key
                        break

            if cached_action is None:
                await self._notify_goal_end(
                    goal=state.goal,
                    completed=False,
                    steps=state.steps,
                    goal_start=state.goal_start,
                    final_reason=f"Replay cache miss at step {step_index}",
                    cache_hits=state.cache_hits,
                    healed_steps=state.healed_steps,
                )
                raise ReplayCacheError(
                    f"Replay cache miss for test={self._test_name!r}, "
                    f"step={step_index}, url={url_before!r}"
                )

            resolved_action, secret_err = resolve_cached_action_secrets(
                cached_action,
                cached_meta,
                data=state.data,
            )
            if resolved_action is None:
                err_msg = secret_err or f"Cached secret at step {step_index} cannot be resolved"
                await self._notify_goal_end(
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
            step_token_usage = TokenUsage(cached=True)
            await self._emit_token_usage(step_token_usage)
            return _ReplayStepResult(
                plan=_StepPlan(
                    action=resolved_action,
                    snapshot=snapshot,
                    url_before=url_before,
                    cache_key=cache_key,
                    from_cache=True,
                    token_usage=step_token_usage,
                )
            )

        if (
            state.cache_mode == CacheMode.HEAL
            and state.cache_store is not None
            and cache_key is not None
        ):
            cached_action, cached_meta, was_fuzzy = self._lookup_cached_action_with_meta(
                state,
                cache_key=cache_key,
                url=url_before,
                step_index=step_index,
                marks=snapshot.marks,
            )
            if cached_action is not None and cached_action.action == ActionType.DONE:
                state.cache_hits += 1
                step_token_usage = TokenUsage(cached=True)
                await self._emit_token_usage(step_token_usage)
                return _ReplayStepResult(
                    plan=_StepPlan(
                        action=cached_action,
                        snapshot=snapshot,
                        url_before=url_before,
                        cache_key=cache_key,
                        from_cache=True,
                        should_cache=was_fuzzy,
                        token_usage=step_token_usage,
                    )
                )

            if cached_action is not None and cached_action.action != ActionType.FAIL:
                resolved_action, _secret_err = resolve_cached_action_secrets(
                    cached_action,
                    cached_meta,
                    data=state.data,
                )
                if resolved_action is None:
                    return _ReplayStepResult(is_heal_llm=True)
                cached_action = resolved_action

            failed_attempts: list[StepRecord] = []
            if cached_action is not None and cached_action.action != ActionType.FAIL:
                was_remapped = was_fuzzy
                candidate_outcome = await self._execute_with_guardrails(
                    cached_action,
                    snapshot,
                    url_before,
                    timeout_s=self._remaining_timeout_s(state),
                )
                if not candidate_outcome.success:
                    failed_url_after = (
                        candidate_outcome.url_after
                        or (await _maybe_await(self.driver.current_url()))
                        or url_before
                    )
                    failed_plan = _StepPlan(
                        action=cached_action,
                        snapshot=snapshot,
                        url_before=url_before,
                        cache_key=cache_key,
                        from_cache=True,
                        healed=False,
                    )
                    failed_step = await self._record_step(
                        state,
                        step_index=step_index,
                        plan=failed_plan,
                        outcome=candidate_outcome,
                        url_after=failed_url_after,
                        duration_ms=candidate_outcome.duration_ms,
                        annotate_action=True,
                        strip_turbo_screenshots=False,
                    )
                    failed_attempts.append(failed_step)
                    if cached_action.mark_id is not None:
                        entry_meta: Mapping[str, Any] | None = cached_meta
                        if entry_meta is None:
                            meta_fn = getattr(state.cache_store, "get_entry_meta", None)
                            entry_meta = (
                                meta_fn(self._test_name, cache_key) if callable(meta_fn) else None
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
                                remapped_outcome = await self._execute_with_guardrails(
                                    remapped,
                                    snapshot,
                                    url_before,
                                    timeout_s=self._remaining_timeout_s(state),
                                )
                                if remapped_outcome.success:
                                    cached_action = remapped
                                    candidate_outcome = remapped_outcome
                                    was_remapped = True
                                else:
                                    remapped_url_after = (
                                        remapped_outcome.url_after
                                        or (await _maybe_await(self.driver.current_url()))
                                        or url_before
                                    )
                                    remapped_plan = _StepPlan(
                                        action=remapped,
                                        snapshot=snapshot,
                                        url_before=url_before,
                                        cache_key=cache_key,
                                        from_cache=True,
                                        healed=False,
                                    )
                                    remapped_step = await self._record_step(
                                        state,
                                        step_index=step_index,
                                        plan=remapped_plan,
                                        outcome=remapped_outcome,
                                        url_after=remapped_url_after,
                                        duration_ms=remapped_outcome.duration_ms,
                                        annotate_action=True,
                                        strip_turbo_screenshots=False,
                                    )
                                    failed_attempts.append(remapped_step)
                if candidate_outcome.success:
                    state.cache_hits += 1
                    step_token_usage = TokenUsage(cached=True)
                    await self._emit_token_usage(step_token_usage)
                    return _ReplayStepResult(
                        plan=_StepPlan(
                            action=cached_action,
                            snapshot=snapshot,
                            url_before=url_before,
                            cache_key=cache_key,
                            from_cache=True,
                            should_cache=was_remapped,
                            pre_outcome=candidate_outcome,
                            token_usage=step_token_usage,
                        )
                    )
            fresh_snapshot = (await self._take_snapshot()) if failed_attempts else None
            return _ReplayStepResult(
                is_heal_llm=True,
                failed_attempts=failed_attempts,
                refreshed_snapshot=fresh_snapshot,
            )

        return _ReplayStepResult(is_heal_llm=False)

    async def _plan_llm_step(
        self,
        state: _AchieveState,
        *,
        snapshot: PageSnapshot,
        url_before: str,
        cache_key: str | None,
        is_heal_llm: bool,
        extra_history: Sequence[StepRecord] = (),
    ) -> _StepPlan:
        combined_history: Sequence[StepRecord] = (
            [*state.steps, *extra_history] if extra_history else state.steps
        )
        step_context, step_history = apply_loop_guard(
            combined_history,
            url_before=url_before,
            context=state.effective_context,
        )
        self._ensure_provider_capabilities()
        can_batch = (
            self.config.batching_enabled
            and state.cache_mode != CacheMode.REPLAY
            and self._provider_supports_decide_actions
        )

        await self._check_stop_conditions(state, check_timeout=True)
        remaining_s = self._remaining_timeout_s(state)

        chosen_action: AgentAction | None = None
        step_token_usage: TokenUsage | None = None
        try:
            if can_batch:
                batched, batch_usage = await self._decide_actions_with_retry(
                    goal=state.goal,
                    snapshot=snapshot,
                    history=tuple(step_history),
                    context=step_context,
                    max_actions=self.config.max_batch_size,
                    timeout_s=remaining_s,
                )
                if batched:
                    chosen_action = batched[0]
                    step_token_usage = batch_usage
                    native_screen = is_native_snapshot(snapshot)
                    if (
                        len(batched) > 1
                        and chosen_action.action in _BATCHABLE_ACTIONS
                        and chosen_action.action
                        not in (ActionType.DONE, ActionType.FAIL, ActionType.SELECT)
                        and not (
                            native_screen
                            and chosen_action.action in (ActionType.CLICK, ActionType.TAP)
                        )
                    ):
                        safe_tail: list[AgentAction] = []
                        for next_act in batched[1:]:
                            if next_act.action not in _BATCHABLE_ACTIONS:
                                break
                            safe_tail.append(next_act)
                            if next_act.action == ActionType.DONE:
                                break
                            if native_screen and next_act.action in (
                                ActionType.CLICK,
                                ActionType.TAP,
                            ):
                                break
                        if safe_tail:
                            state.pending_batch = deque(safe_tail)
                            state.batch_snapshot = snapshot
                            state.batch_url_before = url_before
                            state.batch_healed = is_heal_llm

            if chosen_action is None:
                await self._check_stop_conditions(state, check_timeout=True)
                chosen_action, single_usage = await self._decide_action_with_retry(
                    goal=state.goal,
                    snapshot=snapshot,
                    history=tuple(step_history),
                    context=step_context,
                    timeout_s=self._remaining_timeout_s(state),
                )
                step_token_usage = single_usage
        except ProviderError:
            await self._check_stop_conditions(state, check_timeout=True)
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

    async def _record_step(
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
    ) -> StepRecord:
        action_for_overlay = plan.action if annotate_action else None
        strip_by_mode = self.config.screenshot_mode in ("none", "off")
        if strip_by_mode:
            raw_b64: str | None = None
            annotated_b64: str | None = None
            clean_outcome = (
                outcome.model_copy(update={"screenshot_b64": None})
                if outcome.screenshot_b64 is not None
                else outcome
            )
        elif strip_turbo_screenshots and state.turbo_replay_active and plan.from_cache:
            if outcome.success:
                raw_b64 = None
                annotated_b64 = None
                clean_outcome = (
                    outcome.model_copy(update={"screenshot_b64": None})
                    if outcome.screenshot_b64 is not None
                    else outcome
                )
            else:
                failure_snapshot = plan.snapshot
                if self.config.include_screenshots:
                    failure_snapshot = await self._take_snapshot(
                        include_screenshot=True,
                        annotate_som=False,
                    )
                raw_b64, annotated_b64, clean_outcome = _prepare_step_screenshots(
                    failure_snapshot, action_for_overlay, outcome, self.config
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
        await self._call_hooks("on_step_complete", step)
        return step

    async def _handle_terminal_action(
        self,
        state: _AchieveState,
        *,
        step_index: int,
        step_start: float,
        plan: _StepPlan,
    ) -> GoalResult:
        state.pending_batch.clear()
        if plan.action.action == ActionType.DONE:
            url_after = (await _maybe_await(self.driver.current_url())) or plan.url_before
            self._cache_action_if_needed(
                state, plan, step_index=step_index, url_after=url_after
            )
            step_duration_ms = (time.perf_counter() - step_start) * 1000.0
            outcome = ActionOutcome(
                success=True,
                target_description="done",
                url_after=url_after,
                duration_ms=step_duration_ms,
            )
            await self._record_step(
                state,
                step_index=step_index,
                plan=plan,
                outcome=outcome,
                url_after=url_after,
                duration_ms=step_duration_ms,
                annotate_action=False,
                strip_turbo_screenshots=True,
            )
            return await self._notify_goal_end(
                goal=state.goal,
                completed=True,
                steps=state.steps,
                goal_start=state.goal_start,
                final_reason=plan.action.reason,
                cache_hits=state.cache_hits,
                healed_steps=state.healed_steps,
            )

        step_duration_ms = (time.perf_counter() - step_start) * 1000.0
        reason = plan.action.reason or "AI reported failure"
        url_after = (await _maybe_await(self.driver.current_url())) or plan.url_before
        outcome = ActionOutcome(
            success=False,
            error=reason,
            target_description="fail",
            url_after=url_after,
            duration_ms=step_duration_ms,
        )
        await self._record_step(
            state,
            step_index=step_index,
            plan=plan,
            outcome=outcome,
            url_after=url_after,
            duration_ms=step_duration_ms,
            annotate_action=False,
            strip_turbo_screenshots=False,
        )
        await self._notify_goal_end(
            goal=state.goal,
            completed=False,
            steps=state.steps,
            goal_start=state.goal_start,
            final_reason=reason,
            cache_hits=state.cache_hits,
            healed_steps=state.healed_steps,
        )
        raise ActionExecutionError(reason)

    async def _sleep_between_steps(
        self,
        state: _AchieveState,
        *,
        step_index: int,
        plan: _StepPlan,
        outcome: ActionOutcome,
    ) -> None:
        if (
            self.config.step_delay_ms > 0
            and step_index < state.effective_max_steps
            and not (state.turbo_replay_active and plan.from_cache and outcome.success)
        ):
            remaining_s = state.effective_timeout_s - (time.perf_counter() - state.goal_start)
            if remaining_s > 0:
                await asyncio.sleep(min(self.config.step_delay_ms / 1000.0, remaining_s))

    async def achieve(
        self,
        goal: str,
        *,
        max_steps: int | None = None,
        timeout_s: float | None = None,
        context: str | None = None,
        data: dict[str, Any] | None = None,
        until_url: str | None = None,
        cache_key: str | None = None,
    ) -> GoalResult:
        """Asynchronously drive the browser UI toward `goal` within step and timeout bounds.

        NOTE: `GoalResult(completed=True)` only indicates the AI actuator stopped
        driving. Under Zero-Trust, it NEVER implies a test passed.
        """
        self._enforce_achieve_oracle_guard(goal=goal, context=context, data=data)

        await self._call_hooks("on_goal_start", goal)

        state = self._init_achieve_state(
            goal=goal,
            max_steps=max_steps,
            timeout_s=timeout_s,
            context=context,
            data=data,
            until_url=until_url,
            cache_key=cache_key,
        )

        for step_index in range(1, state.effective_max_steps + 1):
            stopped = await self._check_stop_conditions(
                state,
                check_timeout=True,
                check_driver_url=True,
            )
            if stopped is not None:
                return stopped

            step_start = time.perf_counter()
            plan, refreshed_snapshot = await self._execute_batch(
                state,
                step_index=step_index,
                explicit_cache_key=cache_key,
            )

            if plan is None:
                snapshot = await self._capture_step_snapshot(state, refreshed_snapshot)
                url_before = snapshot.url
                stopped = await self._check_stop_conditions(
                    state,
                    check_timeout=False,
                    candidate_url=url_before,
                )
                if stopped is not None:
                    return stopped

                step_cache_key = self._compute_step_cache_key(
                    state,
                    url=url_before,
                    step_index=step_index,
                    marks=snapshot.marks,
                    explicit_cache_key=cache_key,
                )
                replay = await self._try_replay_step(
                    state,
                    step_index=step_index,
                    snapshot=snapshot,
                    url_before=url_before,
                    cache_key=step_cache_key,
                    explicit_cache_key=cache_key,
                )
                if replay.early_result is not None:
                    return replay.early_result
                if replay.plan is not None:
                    plan = replay.plan
                else:
                    llm_snapshot = replay.refreshed_snapshot or snapshot
                    llm_url_before = llm_snapshot.url or url_before
                    llm_cache_key = (
                        self._compute_step_cache_key(
                            state,
                            url=llm_url_before,
                            step_index=step_index,
                            marks=llm_snapshot.marks,
                            explicit_cache_key=cache_key,
                        )
                        if replay.refreshed_snapshot is not None
                        else step_cache_key
                    )
                    plan = await self._plan_llm_step(
                        state,
                        snapshot=llm_snapshot,
                        url_before=llm_url_before,
                        cache_key=llm_cache_key,
                        is_heal_llm=replay.is_heal_llm,
                    )

            if plan.action.action in (ActionType.DONE, ActionType.FAIL):
                return await self._handle_terminal_action(
                    state,
                    step_index=step_index,
                    step_start=step_start,
                    plan=plan,
                )

            await self._check_stop_conditions(state, check_timeout=True)

            capture_action_shot = (
                False if (state.turbo_replay_active and plan.from_cache) else None
            )
            outcome = (
                plan.pre_outcome
                if plan.pre_outcome is not None
                else await self._execute_with_guardrails(
                    plan.action,
                    plan.snapshot,
                    plan.url_before,
                    capture_screenshot=capture_action_shot,
                    timeout_s=self._remaining_timeout_s(state),
                )
            )
            step_duration_ms = (time.perf_counter() - step_start) * 1000.0
            url_after = (
                outcome.url_after
                or (await _maybe_await(self.driver.current_url()))
                or plan.url_before
            )
            if outcome.success:
                self._cache_action_if_needed(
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

            await self._record_step(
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
                stopped = await self._check_stop_conditions(
                    state,
                    check_timeout=False,
                    candidate_url=url_after,
                    wait_for_paint=True,
                )
                if stopped is not None:
                    return stopped

            if (
                state.turbo_replay_active
                and plan.from_cache
                and outcome.success
                and url_after != plan.url_before
            ):
                await self._wait_for_browser_paint()

            await self._sleep_between_steps(
                state, step_index=step_index, plan=plan, outcome=outcome
            )

        await self._notify_goal_end(
            goal=state.goal,
            completed=False,
            steps=state.steps,
            goal_start=state.goal_start,
            final_reason=f"Exceeded max_steps={state.effective_max_steps}",
            cache_hits=state.cache_hits,
            healed_steps=state.healed_steps,
        )
        raise MaxStepsExceededError(state.goal, state.effective_max_steps)

    async def _notify_goal_end(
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
        final_url = (await _maybe_await(self.driver.current_url())) or (
            steps[-1].url_after if steps else ""
        )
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
        await self._call_hooks("on_goal_end", result)
        return result

    async def read(
        self,
        prompt: str,
        schema: type[T],
        *,
        include_screenshot: bool = True,
        cache_key: str | None = None,
    ) -> T:
        """Asynchronously extract typed data from the page and validate via Pydantic v2."""
        self._enforce_oracle_guard(prompt, entrypoint="ai.read", schema=schema)

        start = time.perf_counter()
        cache_mode = self.config.cache_mode
        cache_store = self._cache_store
        cache_enabled = (
            cache_store is not None
            and self.config.cache_extractions
            and cache_mode != CacheMode.OFF
        )
        turbo_read = (
            cache_enabled
            and self.config.turbo_replay
            and cache_mode in (CacheMode.REPLAY, CacheMode.HEAL)
        )
        if turbo_read:
            snapshot = await self._take_snapshot(include_screenshot=False, annotate_som=False)
        else:
            snapshot = await self._take_snapshot()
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

        if cache_enabled and cache_store is not None:
            ext_key: str | None = (
                cache_key
                if cache_key
                else cache_store.compute_extraction_key(
                    prompt=prompt,
                    url=snapshot.url,
                    schema_json=wire_schema,
                )
            )
        else:
            ext_key = None

        raw_page = getattr(self.driver, "page", None)
        # Never call async Playwright page.evaluate() synchronously inside sync recipe helpers.
        eval_fn = getattr(raw_page, "evaluate", None)
        sync_recipe_page = (
            raw_page
            if (raw_page is not None and callable(eval_fn) and not inspect.iscoroutinefunction(eval_fn))
            else None
        )

        def _validate_candidate(candidate_val: Any) -> T:
            if schema in (int, float) and isinstance(candidate_val, bool):
                raise TypeError(f"Expected {schema_name}, got boolean {candidate_val!r}")
            return adapter.validate_python(candidate_val)

        def _try_save_recipe(validated_serializable: Any) -> None:
            if not cache_enabled or cache_store is None or ext_key is None:
                return
            try:
                synthesis = synthesize_extraction_recipe_with_diagnostics(
                    validated_serializable=validated_serializable,
                    wrapped=wrapped,
                    page=sync_recipe_page,
                    snapshot=snapshot,
                    json_schema=wire_schema,
                )
                recipe = synthesis.recipe
                if recipe is None:
                    if synthesis.rejected_reason:
                        logging.getLogger(__name__).debug(
                            "Extraction recipe rejected for %s: %s",
                            schema_name,
                            synthesis.rejected_reason,
                        )
                    return
                re_candidate = _execute_extraction_recipe(
                    recipe,
                    page=sync_recipe_page,
                    snapshot=snapshot,
                )
                re_validated = _validate_candidate(re_candidate)
                re_serializable = adapter.dump_python(re_validated, mode="json")
                if re_serializable == validated_serializable:
                    cache_store.put_extraction(self._test_name, ext_key, recipe)
            except Exception:
                return

        def _try_replay_recipe() -> tuple[bool, Any, T | None, str | None]:
            if cache_store is None or ext_key is None:
                return False, None, None, "Replay extraction cache store is not configured"
            recipe = cache_store.get_extraction(self._test_name, ext_key)
            if recipe is None:
                return False, None, None, None
            candidate_val: Any = None
            try:
                candidate_val = _execute_extraction_recipe(
                    recipe,
                    page=sync_recipe_page,
                    snapshot=snapshot,
                )
                validated_val = _validate_candidate(candidate_val)
                return True, candidate_val, validated_val, None
            except Exception as exc:
                return True, candidate_val, None, str(exc)

        if cache_enabled and cache_mode == CacheMode.REPLAY:
            found, raw_cached, validated_cached, replay_err = _try_replay_recipe()
            if not found:
                raise ReplayCacheError(
                    f"Replay extraction cache miss for test={self._test_name!r}, "
                    f"url={snapshot.url!r}"
                )
            cached_usage = TokenUsage(
                cached=True,
                provider="cache",
                model="replay-dom-recipe",
                cost_usd=0.0,
            )
            await self._emit_token_usage(cached_usage)
            duration_ms = (time.perf_counter() - start) * 1000.0
            if replay_err is not None or validated_cached is None:
                err_msg = replay_err or "Cached extraction recipe failed live DOM validation"
                record = ExtractionRecord(
                    prompt=prompt,
                    schema_name=schema_name,
                    url=snapshot.url,
                    raw_output=raw_cached,
                    validated_output=None,
                    succeeded=False,
                    error=err_msg,
                    duration_ms=duration_ms,
                    token_usage=cached_usage,
                )
                await self._call_hooks("on_extraction", record)
                raise SensorValidationError(
                    f"ai.read() cached recipe failed live validation against schema "
                    f"{schema_name}: {err_msg}",
                    raw_output=raw_cached,
                )

            validated_serializable = adapter.dump_python(validated_cached, mode="json")
            record = ExtractionRecord(
                prompt=prompt,
                schema_name=schema_name,
                url=snapshot.url,
                raw_output={"value": raw_cached} if wrapped else raw_cached,
                validated_output=validated_serializable,
                succeeded=True,
                error=None,
                duration_ms=duration_ms,
                token_usage=cached_usage,
            )
            await self._call_hooks("on_extraction", record)
            return validated_cached

        if cache_enabled and cache_mode == CacheMode.HEAL:
            found, raw_cached, validated_cached, replay_err = _try_replay_recipe()
            if found and replay_err is None and validated_cached is not None:
                cached_usage = TokenUsage(
                    cached=True,
                    provider="cache",
                    model="replay-dom-recipe",
                    cost_usd=0.0,
                )
                await self._emit_token_usage(cached_usage)
                duration_ms = (time.perf_counter() - start) * 1000.0
                validated_serializable = adapter.dump_python(validated_cached, mode="json")
                record = ExtractionRecord(
                    prompt=prompt,
                    schema_name=schema_name,
                    url=snapshot.url,
                    raw_output={"value": raw_cached} if wrapped else raw_cached,
                    validated_output=validated_serializable,
                    succeeded=True,
                    error=None,
                    duration_ms=duration_ms,
                    token_usage=cached_usage,
                )
                await self._call_hooks("on_extraction", record)
                return validated_cached

        if (
            turbo_read
            and include_screenshot
            and self.config.include_screenshots
            and snapshot.screenshot_b64 is None
        ):
            snapshot = await self._take_snapshot(include_screenshot=True)

        raw_output, extract_token_usage = await self._extract_with_retry(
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
            validated = _validate_candidate(candidate)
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
            await self._call_hooks("on_extraction", record)
            raise SensorValidationError(
                f"ai.read() output failed validation against schema {schema_name}: {exc}",
                raw_output=raw_output,
            ) from exc

        duration_ms = (time.perf_counter() - start) * 1000.0
        validated_serializable = adapter.dump_python(validated, mode="json")
        if cache_enabled and cache_mode in (CacheMode.RECORD, CacheMode.HEAL):
            _try_save_recipe(validated_serializable)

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
        await self._call_hooks("on_extraction", record)
        return validated


__all__ = ["AsyncAIDriver"]
