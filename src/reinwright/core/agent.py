"""Bounded AI browser actuator (`ai.achieve`) and typed page sensor (`ai.read`).

Zero-Trust Separation of Powers:
`AIDriver` can ONLY drive the browser UI and extract typed data from the page.
It deliberately exposes NO `assert_that()` or `verify()` oracle API; final
pass/fail judgment belongs exclusively to the deterministic Human Assertion Harness.
"""

from __future__ import annotations

import base64
import contextlib
import inspect
import json
import logging
import re
import time
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, TypeVar
from urllib.parse import urlparse

from pydantic import TypeAdapter, ValidationError

from reinwright.core.driver import validate_navigate_url, validate_upload_paths
from reinwright.core.extraction_recipes import (
    _CURRENCY_SYMBOLS as _CURRENCY_SYMBOLS,
)
from reinwright.core.extraction_recipes import (
    _EU_THOUSANDS_INT_RE as _EU_THOUSANDS_INT_RE,
)
from reinwright.core.extraction_recipes import (
    _FLOAT_VALUE_PATTERN as _FLOAT_VALUE_PATTERN,
)
from reinwright.core.extraction_recipes import (
    _SPACE_GROUPED_FLOAT_RE as _SPACE_GROUPED_FLOAT_RE,
)
from reinwright.core.extraction_recipes import (
    _US_THOUSANDS_INT_RE as _US_THOUSANDS_INT_RE,
)
from reinwright.core.extraction_recipes import (
    _anchor_in_text as _anchor_in_text,
)
from reinwright.core.extraction_recipes import (
    _coerce_extracted_scalar as _coerce_extracted_scalar,
)
from reinwright.core.extraction_recipes import (
    _coerce_float_string as _coerce_float_string,
)
from reinwright.core.extraction_recipes import (
    _execute_extraction_recipe,
    synthesize_extraction_recipe_with_diagnostics,
)
from reinwright.core.extraction_recipes import (
    _find_dom_locator_via_page as _find_dom_locator_via_page,
)
from reinwright.core.extraction_recipes import (
    _match_anchored_text as _match_anchored_text,
)
from reinwright.core.extraction_recipes import (
    _normalize_lines as _normalize_lines,
)
from reinwright.core.extraction_recipes import (
    _query_dom_selector_via_page as _query_dom_selector_via_page,
)
from reinwright.core.extraction_recipes import (
    _scalar_kind_and_needles as _scalar_kind_and_needles,
)
from reinwright.core.extraction_recipes import (
    _synthesize_extraction_recipe as _synthesize_extraction_recipe,
)
from reinwright.core.extraction_recipes import (
    _value_regex_for_kind as _value_regex_for_kind,
)
from reinwright.core.grounding import draw_action_marker, encode_compressed_screenshot
from reinwright.core.loop_guard import (
    _step_repeat_signature as _step_repeat_signature,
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
from reinwright.protocols import BrowserDriver, HarnessHook, LLMProvider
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

_BATCHABLE_ACTIONS: frozenset[ActionType] = frozenset(
    {
        ActionType.FILL,
        ActionType.TYPE,
        ActionType.SELECT,
        ActionType.CLICK,
        ActionType.PRESS,
        ActionType.HOVER,
        ActionType.DONE,
    }
)

_FORBIDDEN_DEEP_LINK_SCHEMES: frozenset[str] = frozenset(
    {"javascript", "data", "vbscript", "file"}
)


_IMPLICIT_REGEX_META_RE = re.compile(r"[\^$*+{}\[\]|()\\]")


def _url_matches(url: str, pattern: str) -> bool:
    """Return True if *url* matches *pattern* by substring or regex.

    Plain substrings containing ``.`` (e.g. ``"example.com"``) or ``?`` are
    matched literally rather than treated as regex wildcards; use the explicit
    ``"regex:"`` prefix (or standard regex operators like ``^``, ``$``, ``(a|b)``)
    for regular-expression matching.
    """
    if not pattern:
        return False
    if pattern.startswith("regex:"):
        try:
            return bool(re.search(pattern[6:], url))
        except re.error:
            return False
    if pattern in url:
        return True
    if not _IMPLICIT_REGEX_META_RE.search(pattern):
        return False
    try:
        return bool(re.search(pattern, url))
    except re.error:
        return False


def _schema_display_name(schema: Any) -> str:
    """Return a concise human-readable name for a Pydantic model or Python type."""
    name = getattr(schema, "__name__", None)
    if isinstance(name, str) and name:
        return name
    return str(schema)


def _iter_data_text_fragments(
    value: Any,
    *,
    _seen: set[int] | None = None,
) -> Iterator[str]:
    """Yield text fragments from `data` keys and values recursively for Oracle Guard checks."""
    if value is None or isinstance(value, (bool, int, float)):
        return
    if isinstance(value, str):
        if value.strip():
            yield value
        return
    if isinstance(value, (bytes, bytearray)):
        decoded = bytes(value).decode("utf-8", errors="replace")
        if decoded.strip():
            yield decoded
        return

    seen = _seen if _seen is not None else set()
    obj_id = id(value)
    if obj_id in seen:
        return

    if isinstance(value, Mapping):
        seen.add(obj_id)
        for k, v in value.items():
            yield from _iter_data_text_fragments(k, _seen=seen)
            yield from _iter_data_text_fragments(v, _seen=seen)
            if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip():
                yield f"{k} {v}"
        return

    if isinstance(value, (list, tuple, set, frozenset)):
        seen.add(obj_id)
        for item in value:
            yield from _iter_data_text_fragments(item, _seen=seen)
        return

    rendered = str(value)
    if rendered.strip():
        yield rendered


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
    *,
    config: AgentConfig | None = None,
) -> str | None:
    """Return a base64 screenshot annotated with Set-of-Mark boxes and an action target marker.

    When *config* is provided and requests JPEG/WebP compression or resizing, draws the
    action marker and encodes directly into the target format in a single Pillow pass.
    """
    annotated_b64, _already_compressed = _annotate_step_screenshot_with_state(
        snapshot,
        action,
        outcome,
        config=config,
    )
    return annotated_b64


def _annotate_step_screenshot_with_state(
    snapshot: PageSnapshot,
    action: AgentAction,
    outcome: ActionOutcome,
    *,
    config: AgentConfig | None = None,
) -> tuple[str | None, bool]:
    """Annotate step screenshot in a single pass, returning `(b64_data, already_compressed)`."""
    snapshot_b64 = snapshot.annotated_screenshot_b64 or snapshot.screenshot_b64
    if not snapshot_b64:
        # Driver post-action screenshots (`outcome.screenshot_b64`) already include the
        # driver's target marker; return as-is to avoid drawing a duplicate marker.
        return outcome.screenshot_b64, False

    if outcome.target_x is None or outcome.target_y is None:
        return snapshot.annotated_screenshot_b64 or outcome.screenshot_b64, False

    try:
        raw_png = base64.b64decode(snapshot_b64)
        label = action.action.value.upper()
        if action.mark_id is not None:
            label = f"{label} #{action.mark_id}"
        single_pass_compress = config is not None and (
            config.screenshot_format != "png" or config.screenshot_max_width is not None
        )
        if single_pass_compress and config is not None:
            try:
                marked_bytes = draw_action_marker(
                    raw_png,
                    outcome.target_x,
                    outcome.target_y,
                    label=label,
                    viewport_width=snapshot.viewport_width,
                    viewport_height=snapshot.viewport_height,
                    output_format=config.screenshot_format,
                    quality=config.screenshot_quality,
                    max_width=config.screenshot_max_width,
                )
                return base64.b64encode(marked_bytes).decode("ascii"), True
            except TypeError:
                # Backward-compatible fallback if draw_action_marker is monkeypatched in tests.
                pass
        marked_png = draw_action_marker(
            raw_png,
            outcome.target_x,
            outcome.target_y,
            label=label,
            viewport_width=snapshot.viewport_width,
            viewport_height=snapshot.viewport_height,
        )
        return PageSnapshot.encode_png(marked_png), False
    except Exception:
        return snapshot_b64, False


def _inspect_accepted_kwargs(
    fn: Any,
    names: Sequence[str],
) -> tuple[bool, ...]:
    """Return a boolean tuple indicating whether *fn* accepts each keyword argument in *names*."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return tuple(False for _ in names)
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
        return tuple(True for _ in names)
    return tuple(name in sig.parameters for name in names)


def _sum_token_usages(usages: Sequence[TokenUsage]) -> TokenUsage | None:
    """Sum token usages across retry attempts for a single step or extraction."""
    if not usages:
        return None
    if len(usages) == 1:
        return usages[0]
    prompt_tokens = sum(u.prompt_tokens for u in usages)
    completion_tokens = sum(u.completion_tokens for u in usages)
    total_tokens = sum(u.total_tokens for u in usages)
    cost_usd = sum(u.cost_usd for u in usages)
    cache_creation_tokens = sum(u.cache_creation_tokens for u in usages)
    cache_read_tokens = sum(u.cache_read_tokens for u in usages)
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
        cache_creation_tokens=cache_creation_tokens,
        cache_read_tokens=cache_read_tokens,
    )


def _compress_b64_screenshot(b64_data: str | None, config: AgentConfig) -> str | None:
    """Compress a base64 PNG/image according to `AgentConfig` screenshot settings."""
    if not b64_data:
        return None
    if config.screenshot_format == "png" and config.screenshot_max_width is None:
        return b64_data
    try:
        raw_bytes = base64.b64decode(b64_data)
        return encode_compressed_screenshot(
            raw_bytes,
            fmt=config.screenshot_format,
            quality=config.screenshot_quality,
            max_width=config.screenshot_max_width,
        )
    except Exception:
        return b64_data


def _prepare_step_screenshots(
    snapshot: PageSnapshot,
    action: AgentAction | None,
    outcome: ActionOutcome,
    config: AgentConfig,
) -> tuple[str | None, str | None, ActionOutcome]:
    """Compress stored step screenshots and strip duplicate raw images when configured."""
    if action is None:
        ann_b64 = _compress_b64_screenshot(snapshot.annotated_screenshot_b64, config)
        if ann_b64 is not None and not config.store_raw_step_screenshot:
            raw_b64 = None
            clean_outcome = (
                outcome.model_copy(update={"screenshot_b64": None})
                if outcome.screenshot_b64 is not None
                else outcome
            )
        else:
            raw_b64 = _compress_b64_screenshot(snapshot.screenshot_b64, config)
            clean_outcome = (
                outcome.model_copy(
                    update={"screenshot_b64": _compress_b64_screenshot(outcome.screenshot_b64, config)}
                )
                if outcome.screenshot_b64 is not None
                else outcome
            )
        return raw_b64, ann_b64, clean_outcome

    ann_raw, already_compressed = _annotate_step_screenshot_with_state(
        snapshot, action, outcome, config=config
    )
    ann_b64 = ann_raw if already_compressed else _compress_b64_screenshot(ann_raw, config)
    if ann_b64 is not None and not config.store_raw_step_screenshot:
        raw_b64 = None
        clean_outcome = (
            outcome.model_copy(update={"screenshot_b64": None})
            if outcome.screenshot_b64 is not None
            else outcome
        )
    else:
        raw_b64 = _compress_b64_screenshot(snapshot.screenshot_b64 or outcome.screenshot_b64, config)
        clean_outcome = (
            outcome.model_copy(
                update={"screenshot_b64": _compress_b64_screenshot(outcome.screenshot_b64, config)}
            )
            if outcome.screenshot_b64 is not None
            else outcome
        )
    return raw_b64, ann_b64, clean_outcome


def _aggregate_token_usage(steps: Sequence[StepRecord]) -> TokenUsage | None:
    """Aggregate per-step `TokenUsage` into a single `GoalResult.token_usage` summary."""
    return _sum_token_usages([s.token_usage for s in steps if s.token_usage is not None])


@dataclass
class _AchieveState:
    """Mutable per-invocation state carried across steps of `AIDriver.achieve()`."""

    goal: str
    context: str | None
    data: dict[str, Any] | None
    effective_context: str | None
    until_url: str | None
    effective_max_steps: int
    effective_timeout_s: float
    cache_mode: CacheMode
    cache_store: ReplayCacheStore | None
    turbo_replay_active: bool
    goal_start: float
    steps: list[StepRecord] = field(default_factory=list)
    cache_hits: int = 0
    healed_steps: int = 0
    pending_batch: deque[AgentAction] = field(default_factory=deque)
    batch_snapshot: PageSnapshot | None = None
    batch_url_before: str = ""
    batch_healed: bool = False


@dataclass
class _StepPlan:
    """Resolved action and metadata for a single step in `AIDriver.achieve()`."""

    action: AgentAction
    snapshot: PageSnapshot
    url_before: str
    cache_key: str | None
    from_cache: bool = False
    healed: bool = False
    should_cache: bool = False
    pre_outcome: ActionOutcome | None = None
    token_usage: TokenUsage | None = None


@dataclass
class _ReplayStepResult:
    """Result of attempting to resolve a step from the replay or heal cache."""

    plan: _StepPlan | None = None
    early_result: GoalResult | None = None
    is_heal_llm: bool = False
    failed_attempts: list[StepRecord] = field(default_factory=list)
    refreshed_snapshot: PageSnapshot | None = None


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
        on_oracle_event: Callable[[OracleGuardEvent], None] | None = None,
        allowed_navigate_origins: Sequence[str] | None = None,
        allowed_navigate_domains: Sequence[str] | None = None,
    ) -> None:
        self.driver = driver
        self.provider = provider
        self.config = config or AgentConfig()
        self._hooks: list[HarnessHook] = list(hooks or ())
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
        self._provider_supports_decide_actions: bool = False
        self._provider_supports_decide_action_timeout_s: bool = False
        self._provider_supports_decide_actions_timeout_s: bool = False
        self._refresh_provider_capabilities()

    def _refresh_driver_capabilities(self) -> None:
        """Compute driver optional parameter/method support once per driver object."""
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
        """Refresh cached driver capability flags only if `self.driver` was swapped."""
        if self.driver is not self._cached_driver_ref:
            self._refresh_driver_capabilities()

    def _refresh_provider_capabilities(self) -> None:
        """Compute provider optional capability support once per provider object."""
        provider = self.provider
        decide_actions_fn = getattr(provider, "decide_actions", None)
        self._provider_supports_decide_actions = callable(decide_actions_fn)
        (self._provider_supports_decide_action_timeout_s,) = _inspect_accepted_kwargs(
            getattr(provider, "decide_action", None),
            ("timeout_s",),
        )
        (self._provider_supports_decide_actions_timeout_s,) = _inspect_accepted_kwargs(
            decide_actions_fn,
            ("timeout_s",),
        )
        self._cached_provider_ref = provider

    def _ensure_provider_capabilities(self) -> None:
        """Refresh cached provider capability flags only if `self.provider` was swapped."""
        if self.provider is not self._cached_provider_ref:
            self._refresh_provider_capabilities()

    def add_hook(self, hook: HarnessHook) -> None:
        """Register an additional lifecycle hook."""
        self._hooks.append(hook)

    def _has_oracle_listeners(self) -> bool:
        if self._on_oracle_event is not None:
            return True
        return any(callable(getattr(hook, "on_oracle_violation", None)) for hook in self._hooks)

    def _emit_oracle_event(self, event: OracleGuardEvent) -> None:
        if self._on_oracle_event is not None:
            self._on_oracle_event(event)
        for hook in self._hooks:
            cb = getattr(hook, "on_oracle_violation", None)
            if callable(cb):
                cb(event)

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

    def _take_snapshot(
        self,
        *,
        include_screenshot: bool | None = None,
        annotate_som: bool | None = None,
    ) -> PageSnapshot:
        """Capture a PageSnapshot, forwarding AgentConfig snapshot settings when supported."""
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
            return self.driver.snapshot(**kwargs)
        return self.driver.snapshot()

    def _wait_for_browser_paint(self) -> None:
        """Flush two animation frames on live browser pages so SPA DOM transitions settle."""
        page = getattr(self.driver, "page", None)
        eval_fn = getattr(page, "evaluate", None)
        if not callable(eval_fn):
            return
        with contextlib.suppress(Exception):
            eval_fn(
                "() => new Promise(resolve => requestAnimationFrame("
                "() => requestAnimationFrame(() => resolve(true))))"
            )

    def _execute_with_guardrails(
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
                    url_after=self.driver.current_url() or url_before,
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
                    url_after=self.driver.current_url() or url_before,
                    duration_ms=0.0,
                )
        elif action.action == ActionType.DEEP_LINK:
            raw_url = (action.url or action.text or "").strip()
            scheme = urlparse(raw_url).scheme.lower() if raw_url else ""
            if not raw_url or "\x00" in raw_url or not scheme or scheme in _FORBIDDEN_DEEP_LINK_SCHEMES:
                return ActionOutcome(
                    success=False,
                    error=(
                        f"DEEP_LINK blocked by Zero-Trust guardrail: scheme {scheme!r} "
                        "is not allowed"
                    ),
                    url_after=self.driver.current_url() or url_before,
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
                    url_after=self.driver.current_url() or url_before,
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
                        url_after=self.driver.current_url() or url_before,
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
            return self.driver.execute_action(
                action,
                snapshot.marks,
                **exec_kwargs,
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

    def _call_provider_with_retry(
        self,
        invoke: Callable[[str | None], T],
        *,
        initial_text: str | None,
        retry_instruction: str,
    ) -> tuple[T, TokenUsage | None]:
        """Call a provider operation with `finally` token emission and parse-error retries."""
        max_retries = max(0, int(self.config.max_parse_retries))
        attempt_text = initial_text
        usages: list[TokenUsage] = []

        for attempt in range(max_retries + 1):
            prev_usage = self._read_provider_token_usage()
            prev_total = getattr(self.provider, "total_token_usage", None)
            try:
                result = invoke(attempt_text)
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
                    self._emit_token_usage(cur_usage)
                    usages.append(cur_usage)
            return result, _sum_token_usages(usages)

        raise AssertionError("unreachable")  # pragma: no cover

    def _decide_action_with_retry(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None,
        timeout_s: float | None = None,
    ) -> tuple[AgentAction, TokenUsage | None]:
        """Call `provider.decide_action` with `finally` token emission and parse-error retries."""
        self._ensure_provider_capabilities()

        def _invoke(attempt_context: str | None) -> AgentAction:
            extra: dict[str, Any] = {}
            if timeout_s is not None and self._provider_supports_decide_action_timeout_s:
                extra["timeout_s"] = timeout_s
            with provider_timeout_budget(timeout_s):
                return self.provider.decide_action(
                    goal=goal,
                    snapshot=snapshot,
                    history=history,
                    context=attempt_context,
                    **extra,
                )

        return self._call_provider_with_retry(
            _invoke,
            initial_text=context,
            retry_instruction=(
                "Return ONLY a single valid JSON object matching the required action schema."
            ),
        )

    def _decide_actions_with_retry(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None,
        max_actions: int,
        timeout_s: float | None = None,
    ) -> tuple[list[AgentAction], TokenUsage | None]:
        """Call `provider.decide_actions` with `finally` token emission and parse-error retries."""
        self._ensure_provider_capabilities()
        decide_actions_fn = self.provider.decide_actions  # type: ignore[attr-defined]

        def _invoke(attempt_context: str | None) -> list[AgentAction]:
            extra: dict[str, Any] = {}
            if timeout_s is not None and self._provider_supports_decide_actions_timeout_s:
                extra["timeout_s"] = timeout_s
            with provider_timeout_budget(timeout_s):
                return list(
                    decide_actions_fn(
                        goal=goal,
                        snapshot=snapshot,
                        history=history,
                        context=attempt_context,
                        max_actions=max_actions,
                        **extra,
                    )
                )

        actions, usage = self._call_provider_with_retry(
            _invoke,
            initial_text=context,
            retry_instruction=(
                'Return ONLY a valid JSON object {"actions": [...]} matching the schema.'
            ),
        )
        return actions, usage

    def _extract_with_retry(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool,
    ) -> tuple[Any, TokenUsage | None]:
        """Call `provider.extract` with `finally` token emission and parse-error retries."""
        return self._call_provider_with_retry(
            lambda attempt_prompt: self.provider.extract(
                prompt=attempt_prompt if attempt_prompt is not None else "",
                json_schema=json_schema,
                snapshot=snapshot,
                include_screenshot=include_screenshot,
            ),
            initial_text=prompt,
            retry_instruction=(
                "Return ONLY valid JSON strictly matching the target JSON Schema."
            ),
        )

    def goto(
        self,
        url: str,
        *,
        wait_until: Literal["load", "domcontentloaded", "networkidle", "commit"] | None = None,
    ) -> None:
        """Navigate the browser to `url`."""
        if wait_until is None:
            self.driver.goto(url)
            return

        self._ensure_driver_capabilities()
        if self._driver_supports_goto_wait_until:
            self.driver.goto(url, wait_until=wait_until)  # type: ignore[call-arg]
        else:
            self.driver.goto(url)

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
        """Initialize mutable run state for a single `achieve()` invocation."""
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

    def _capture_step_snapshot(
        self,
        state: _AchieveState,
        refreshed_snapshot: PageSnapshot | None,
    ) -> PageSnapshot:
        """Return an already-refreshed snapshot or capture a fresh snapshot for this step."""
        if refreshed_snapshot is not None:
            return refreshed_snapshot
        if state.turbo_replay_active:
            return self._take_snapshot(include_screenshot=False, annotate_som=False)
        return self._take_snapshot()

    def _compute_step_cache_key(
        self,
        state: _AchieveState,
        *,
        url: str,
        step_index: int,
        marks: Sequence[Any],
    ) -> str | None:
        """Compute the deterministic replay cache key for a step, if caching is enabled."""
        if state.cache_store is None or state.cache_mode == CacheMode.OFF:
            return None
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
        """Persist a resolved action into the replay cache when recording or healing.

        `url_after` is stored in cache entry metadata so `reinwright eject` can emit
        complete `expect(page).to_have_url(...)` navigation assertions.
        """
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
        """Look up a cached action + metadata by exact key or fuzzy mark match."""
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

    def _lookup_cached_action_with_source(
        self,
        state: _AchieveState,
        *,
        cache_key: str,
        url: str,
        step_index: int,
        marks: Sequence[Any],
    ) -> tuple[AgentAction | None, bool]:
        """Look up an action by exact key or fuzzy mark match, returning ``(action, was_fuzzy)``."""
        cached_action, _, was_fuzzy = self._lookup_cached_action_with_meta(
            state,
            cache_key=cache_key,
            url=url,
            step_index=step_index,
            marks=marks,
        )
        return cached_action, was_fuzzy

    def _lookup_cached_action(
        self,
        state: _AchieveState,
        *,
        cache_key: str,
        url: str,
        step_index: int,
        marks: Sequence[Any],
    ) -> AgentAction | None:
        """Look up an action by exact cache key, falling back to fuzzy mark matching."""
        cached_action, _ = self._lookup_cached_action_with_source(
            state,
            cache_key=cache_key,
            url=url,
            step_index=step_index,
            marks=marks,
        )
        return cached_action

    def _remaining_timeout_s(self, state: _AchieveState) -> float:
        """Return remaining wall-clock timeout budget in seconds for this `achieve()` run."""
        return max(0.0, state.effective_timeout_s - (time.perf_counter() - state.goal_start))

    def _check_stop_conditions(
        self,
        state: _AchieveState,
        *,
        check_timeout: bool = True,
        candidate_url: str | None = None,
        check_driver_url: bool = False,
        wait_for_paint: bool = False,
    ) -> GoalResult | None:
        """Enforce wall-clock timeout and `until_url` early-stop conditions."""
        if check_timeout and (time.perf_counter() - state.goal_start) >= state.effective_timeout_s:
            self._notify_goal_end(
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
            target_url = self.driver.current_url() if check_driver_url else candidate_url
            if target_url and _url_matches(target_url, state.until_url):
                state.pending_batch.clear()
                if wait_for_paint:
                    self._wait_for_browser_paint()
                return self._notify_goal_end(
                    goal=state.goal,
                    completed=True,
                    steps=state.steps,
                    goal_start=state.goal_start,
                    final_reason=f"Reached target URL matching {state.until_url!r}",
                    cache_hits=state.cache_hits,
                    healed_steps=state.healed_steps,
                )
        return None

    def _execute_batch(
        self,
        state: _AchieveState,
        *,
        step_index: int,
    ) -> tuple[_StepPlan | None, PageSnapshot | None]:
        """Validate and dequeue the next action from `state.pending_batch`, if available."""
        if not state.pending_batch:
            return None, None

        snapshot = self._take_snapshot()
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

    def _try_replay_step(
        self,
        state: _AchieveState,
        *,
        step_index: int,
        snapshot: PageSnapshot,
        url_before: str,
        cache_key: str | None,
    ) -> _ReplayStepResult:
        """Resolve a step via `CacheMode.REPLAY` or `CacheMode.HEAL` before invoking the LLM."""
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
                # Turbo replay skips post-action screenshots and step_delay_ms, so
                # fast SPA transitions may briefly expose stale DOM marks on a new URL.
                # Poll briefly for DOM stabilization before treating it as a cache miss.
                for delay_s in (0.05, 0.10, 0.15, 0.25, 0.35):
                    remaining_s = self._remaining_timeout_s(state)
                    if remaining_s <= 0:
                        break
                    time.sleep(min(delay_s, remaining_s))
                    retry_snapshot = self._take_snapshot(
                        include_screenshot=False,
                        annotate_som=False,
                    )
                    retry_url = retry_snapshot.url
                    early = self._check_stop_conditions(
                        state,
                        check_timeout=False,
                        candidate_url=retry_url,
                    )
                    if early is not None:
                        return _ReplayStepResult(early_result=early)
                    retry_key = state.cache_store.compute_key(
                        goal=state.goal,
                        url=retry_url,
                        step_index=step_index,
                        marks=retry_snapshot.marks,
                        context=state.context,
                        data=state.data,
                    )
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
                self._notify_goal_end(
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
                self._notify_goal_end(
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
            self._emit_token_usage(step_token_usage)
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
                self._emit_token_usage(step_token_usage)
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
                    # Redacted secret cannot be resolved -> trigger LLM re-plan without typing placeholder.
                    return _ReplayStepResult(is_heal_llm=True)
                cached_action = resolved_action

            failed_attempts: list[StepRecord] = []
            if cached_action is not None and cached_action.action != ActionType.FAIL:
                was_remapped = was_fuzzy
                candidate_outcome = self._execute_with_guardrails(
                    cached_action,
                    snapshot,
                    url_before,
                    timeout_s=self._remaining_timeout_s(state),
                )
                if not candidate_outcome.success:
                    failed_url_after = (
                        candidate_outcome.url_after
                        or self.driver.current_url()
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
                    failed_step = self._record_step(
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
                                remapped_outcome = self._execute_with_guardrails(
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
                                        or self.driver.current_url()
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
                                    remapped_step = self._record_step(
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
                    self._emit_token_usage(step_token_usage)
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
            fresh_snapshot = self._take_snapshot() if failed_attempts else None
            return _ReplayStepResult(
                is_heal_llm=True,
                failed_attempts=failed_attempts,
                refreshed_snapshot=fresh_snapshot,
            )

        return _ReplayStepResult(is_heal_llm=False)

    def _plan_llm_step(
        self,
        state: _AchieveState,
        *,
        snapshot: PageSnapshot,
        url_before: str,
        cache_key: str | None,
        is_heal_llm: bool,
        extra_history: Sequence[StepRecord] = (),
    ) -> _StepPlan:
        """Query the LLM provider (with loop guard and optional multi-action batching)."""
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

        self._check_stop_conditions(state, check_timeout=True)
        remaining_s = self._remaining_timeout_s(state)

        chosen_action: AgentAction | None = None
        step_token_usage: TokenUsage | None = None
        try:
            if can_batch:
                batched, batch_usage = self._decide_actions_with_retry(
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
                self._check_stop_conditions(state, check_timeout=True)
                chosen_action, single_usage = self._decide_action_with_retry(
                    goal=state.goal,
                    snapshot=snapshot,
                    history=tuple(step_history),
                    context=step_context,
                    timeout_s=self._remaining_timeout_s(state),
                )
                step_token_usage = single_usage
        except ProviderError:
            self._check_stop_conditions(state, check_timeout=True)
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

    def _record_step(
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
        """Prepare screenshots, append `StepRecord`, and notify `on_step_complete` hooks."""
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
                    failure_snapshot = self._take_snapshot(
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
        for hook in self._hooks:
            hook.on_step_complete(step)
        return step

    def _handle_terminal_action(
        self,
        state: _AchieveState,
        *,
        step_index: int,
        step_start: float,
        plan: _StepPlan,
    ) -> GoalResult:
        """Finalize `ActionType.DONE` or raise `ActionExecutionError` for `ActionType.FAIL`."""
        state.pending_batch.clear()
        if plan.action.action == ActionType.DONE:
            url_after = self.driver.current_url() or plan.url_before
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
            self._record_step(
                state,
                step_index=step_index,
                plan=plan,
                outcome=outcome,
                url_after=url_after,
                duration_ms=step_duration_ms,
                annotate_action=False,
                strip_turbo_screenshots=True,
            )
            return self._notify_goal_end(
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
        url_after = self.driver.current_url() or plan.url_before
        outcome = ActionOutcome(
            success=False,
            error=reason,
            target_description="fail",
            url_after=url_after,
            duration_ms=step_duration_ms,
        )
        self._record_step(
            state,
            step_index=step_index,
            plan=plan,
            outcome=outcome,
            url_after=url_after,
            duration_ms=step_duration_ms,
            annotate_action=False,
            strip_turbo_screenshots=False,
        )
        self._notify_goal_end(
            goal=state.goal,
            completed=False,
            steps=state.steps,
            goal_start=state.goal_start,
            final_reason=reason,
            cache_hits=state.cache_hits,
            healed_steps=state.healed_steps,
        )
        raise ActionExecutionError(reason)

    def _sleep_between_steps(
        self,
        state: _AchieveState,
        *,
        step_index: int,
        plan: _StepPlan,
        outcome: ActionOutcome,
    ) -> None:
        """Apply optional inter-step pacing delay within the remaining timeout budget."""
        if (
            self.config.step_delay_ms > 0
            and step_index < state.effective_max_steps
            and not (state.turbo_replay_active and plan.from_cache and outcome.success)
        ):
            remaining_s = state.effective_timeout_s - (time.perf_counter() - state.goal_start)
            if remaining_s > 0:
                time.sleep(min(self.config.step_delay_ms / 1000.0, remaining_s))

    def achieve(
        self,
        goal: str,
        *,
        max_steps: int | None = None,
        timeout_s: float | None = None,
        context: str | None = None,
        data: dict[str, Any] | None = None,
        until_url: str | None = None,
    ) -> GoalResult:
        """Drive the browser UI toward `goal` within strict step and timeout bounds.

        NOTE: `GoalResult(completed=True)` only indicates the AI actuator stopped
        driving. Under Zero-Trust, it NEVER implies a test passed.
        """
        self._enforce_achieve_oracle_guard(goal=goal, context=context, data=data)

        for hook in self._hooks:
            hook.on_goal_start(goal)

        state = self._init_achieve_state(
            goal=goal,
            max_steps=max_steps,
            timeout_s=timeout_s,
            context=context,
            data=data,
            until_url=until_url,
        )

        for step_index in range(1, state.effective_max_steps + 1):
            stopped = self._check_stop_conditions(
                state,
                check_timeout=True,
                check_driver_url=True,
            )
            if stopped is not None:
                return stopped

            step_start = time.perf_counter()
            plan, refreshed_snapshot = self._execute_batch(state, step_index=step_index)

            if plan is None:
                snapshot = self._capture_step_snapshot(state, refreshed_snapshot)
                url_before = snapshot.url
                stopped = self._check_stop_conditions(
                    state,
                    check_timeout=False,
                    candidate_url=url_before,
                )
                if stopped is not None:
                    return stopped

                cache_key = self._compute_step_cache_key(
                    state,
                    url=url_before,
                    step_index=step_index,
                    marks=snapshot.marks,
                )
                replay = self._try_replay_step(
                    state,
                    step_index=step_index,
                    snapshot=snapshot,
                    url_before=url_before,
                    cache_key=cache_key,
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
                        )
                        if replay.refreshed_snapshot is not None
                        else cache_key
                    )
                    plan = self._plan_llm_step(
                        state,
                        snapshot=llm_snapshot,
                        url_before=llm_url_before,
                        cache_key=llm_cache_key,
                        is_heal_llm=replay.is_heal_llm,
                    )

            if plan.action.action in (ActionType.DONE, ActionType.FAIL):
                return self._handle_terminal_action(
                    state,
                    step_index=step_index,
                    step_start=step_start,
                    plan=plan,
                )

            # Enforce wall-clock timeout if LLM inference itself exceeded the budget.
            self._check_stop_conditions(state, check_timeout=True)

            capture_action_shot = (
                False if (state.turbo_replay_active and plan.from_cache) else None
            )
            outcome = (
                plan.pre_outcome
                if plan.pre_outcome is not None
                else self._execute_with_guardrails(
                    plan.action,
                    plan.snapshot,
                    plan.url_before,
                    capture_screenshot=capture_action_shot,
                    timeout_s=self._remaining_timeout_s(state),
                )
            )
            step_duration_ms = (time.perf_counter() - step_start) * 1000.0
            url_after = outcome.url_after or self.driver.current_url() or plan.url_before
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

            self._record_step(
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
                stopped = self._check_stop_conditions(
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
                self._wait_for_browser_paint()

            self._sleep_between_steps(state, step_index=step_index, plan=plan, outcome=outcome)

        self._notify_goal_end(
            goal=state.goal,
            completed=False,
            steps=state.steps,
            goal_start=state.goal_start,
            final_reason=f"Exceeded max_steps={state.effective_max_steps}",
            cache_hits=state.cache_hits,
            healed_steps=state.healed_steps,
        )
        raise MaxStepsExceededError(state.goal, state.effective_max_steps)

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
            snapshot = self._take_snapshot(include_screenshot=False, annotate_som=False)
        else:
            snapshot = self._take_snapshot()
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
            cache_store.compute_extraction_key(
                prompt=prompt,
                url=snapshot.url,
                schema_json=wire_schema,
            )
            if cache_enabled and cache_store is not None
            else None
        )
        driver_page = getattr(self.driver, "page", None)

        def _validate_candidate(candidate_val: Any) -> T:
            # Guard against Python's `bool` being a subclass of `int` when extracting numbers.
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
                    page=driver_page,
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
                    page=driver_page,
                    snapshot=snapshot,
                )
                re_validated = _validate_candidate(re_candidate)
                re_serializable = adapter.dump_python(re_validated, mode="json")
                if re_serializable == validated_serializable:
                    cache_store.put_extraction(self._test_name, ext_key, recipe)
            except Exception:
                # Non-fatal if synthesis or round-trip check cannot match (e.g. dummy test text).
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
                    page=driver_page,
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
            self._emit_token_usage(cached_usage)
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
                for hook in self._hooks:
                    hook.on_extraction(record)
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
            for hook in self._hooks:
                hook.on_extraction(record)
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
                self._emit_token_usage(cached_usage)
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
                for hook in self._hooks:
                    hook.on_extraction(record)
                return validated_cached

        if (
            turbo_read
            and include_screenshot
            and self.config.include_screenshots
            and snapshot.screenshot_b64 is None
        ):
            snapshot = self._take_snapshot(include_screenshot=True)

        raw_output, extract_token_usage = self._extract_with_retry(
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
            for hook in self._hooks:
                hook.on_extraction(record)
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
        for hook in self._hooks:
            hook.on_extraction(record)
        return validated
