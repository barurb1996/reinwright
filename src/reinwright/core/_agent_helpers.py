"""Shared pure helpers, dataclasses, and Sans-I/O generator runners for AIDriver / AsyncAIDriver."""

from __future__ import annotations

import base64
import inspect
import json
import re
import sys
from collections import deque
from collections.abc import Awaitable, Callable, Generator, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, TypeVar
from urllib.parse import urlparse

from reinwright.core._driver_security import validate_navigate_url, validate_upload_paths
from reinwright.core.grounding import draw_action_marker, encode_compressed_screenshot
from reinwright.core.replay_cache import ReplayCacheStore
from reinwright.redaction import redact_inline_secrets
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AgentConfig,
    CacheMode,
    GoalResult,
    PageSnapshot,
    StepRecord,
    TokenUsage,
)

R = TypeVar("R")

_BATCHABLE_ACTIONS: frozenset[ActionType] = frozenset({
    ActionType.FILL,
    ActionType.TYPE,
    ActionType.SELECT,
    ActionType.CLICK,
    ActionType.PRESS,
    ActionType.HOVER,
    ActionType.DONE,
})
_FORBIDDEN_DEEP_LINK_SCHEMES: frozenset[str] = frozenset({"javascript", "data", "vbscript", "file"})
_IMPLICIT_REGEX_META_RE = re.compile(r"[\^$*+{}\[\]|()\\]")
_RAF_SETTLE_JS = (
    "() => new Promise(resolve => requestAnimationFrame("
    "() => requestAnimationFrame(() => resolve(true))))"
)


def _run_sync(gen: Generator[Any, Any, R], dispatch: Callable[[Any], Any]) -> R:
    """Drive a Sans-I/O effect generator synchronously via *dispatch*."""
    try:
        op = next(gen)
        while True:
            try:
                res = dispatch(op)
            except BaseException as exc:
                op = gen.throw(exc)
            else:
                op = gen.send(res)
    except StopIteration as stop:
        return stop.value


async def _run_async(gen: Generator[Any, Any, R], adispatch: Callable[[Any], Awaitable[Any]]) -> R:
    """Drive a Sans-I/O effect generator asynchronously via *adispatch*."""
    try:
        op = next(gen)
        while True:
            try:
                res = await adispatch(op)
            except BaseException as exc:
                op = gen.throw(exc)
            else:
                op = gen.send(res)
    except StopIteration as stop:
        return stop.value


async def _maybe_await(value: Any) -> Any:
    return (await value) if inspect.isawaitable(value) else value


def _url_matches(url: str, pattern: str) -> bool:
    """Return True if *url* matches *pattern* by substring or regex."""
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
    name = getattr(schema, "__name__", None)
    return name if isinstance(name, str) and name else str(schema)


def _iter_data_text_fragments(value: Any, *, _seen: set[int] | None = None) -> Iterator[str]:
    """Yield text fragments from `data` keys and values recursively for Oracle Guard checks."""
    if value is None or isinstance(value, (bool, int, float)):
        return
    if isinstance(value, str):
        if value.strip():
            yield value
        return
    if isinstance(value, (bytes, bytearray)):
        if (decoded := bytes(value).decode("utf-8", errors="replace")).strip():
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
    if (rendered := str(value)).strip():
        yield rendered


def _merge_context(context: str | None, data: dict[str, Any] | None) -> str | None:
    parts: list[str] = []
    if context:
        parts.append(context.strip())
    if data is not None:
        parts.append(f"Input data:\n{json.dumps(data, indent=2, default=str)}")
    return "\n\n".join(parts) if parts else None


def _resolve_agent_hook_fn(name: str, default: Any) -> Any:
    mod = sys.modules.get("reinwright.core.agent")
    return getattr(mod, name, default) if mod is not None else default


def _annotate_step_screenshot(
    snapshot: PageSnapshot,
    action: AgentAction,
    outcome: ActionOutcome,
    *,
    config: AgentConfig | None = None,
) -> str | None:
    annotated_b64, _ = _annotate_step_screenshot_with_state(snapshot, action, outcome, config=config)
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
        return outcome.screenshot_b64, False
    if outcome.target_x is None or outcome.target_y is None:
        return snapshot.annotated_screenshot_b64 or outcome.screenshot_b64, False
    try:
        draw_fn = _resolve_agent_hook_fn("draw_action_marker", draw_action_marker)
        raw_png = base64.b64decode(snapshot_b64)
        label = f"{action.action.value.upper()} #{action.mark_id}" if action.mark_id is not None else action.action.value.upper()
        single_pass = config is not None and (config.screenshot_format != "png" or config.screenshot_max_width is not None)
        if single_pass and config is not None:
            try:
                marked = draw_fn(
                    raw_png, outcome.target_x, outcome.target_y, label=label,
                    viewport_width=snapshot.viewport_width, viewport_height=snapshot.viewport_height,
                    output_format=config.screenshot_format, quality=config.screenshot_quality,
                    max_width=config.screenshot_max_width,
                )
                return base64.b64encode(marked).decode("ascii"), True
            except TypeError:
                pass
        marked_png = draw_fn(
            raw_png, outcome.target_x, outcome.target_y, label=label,
            viewport_width=snapshot.viewport_width, viewport_height=snapshot.viewport_height,
        )
        return PageSnapshot.encode_png(marked_png), False
    except Exception:
        return snapshot_b64, False


def _inspect_accepted_kwargs(fn: Any, names: Sequence[str]) -> tuple[bool, ...]:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return tuple(False for _ in names)
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
        return tuple(True for _ in names)
    return tuple(name in sig.parameters for name in names)


def _sum_token_usages(usages: Sequence[TokenUsage]) -> TokenUsage | None:
    if not usages:
        return None
    if len(usages) == 1:
        return usages[0]
    return TokenUsage(
        prompt_tokens=sum(u.prompt_tokens for u in usages),
        completion_tokens=sum(u.completion_tokens for u in usages),
        total_tokens=sum(u.total_tokens for u in usages),
        cost_usd=sum(u.cost_usd for u in usages),
        model=next((u.model for u in reversed(usages) if u.model), ""),
        provider=next((u.provider for u in reversed(usages) if u.provider), ""),
        cached=all(u.cached for u in usages),
        cache_creation_tokens=sum(u.cache_creation_tokens for u in usages),
        cache_read_tokens=sum(u.cache_read_tokens for u in usages),
    )


def _compress_b64_screenshot(b64_data: str | None, config: AgentConfig) -> str | None:
    if not b64_data:
        return None
    if config.screenshot_format == "png" and config.screenshot_max_width is None:
        return b64_data
    try:
        enc_fn = _resolve_agent_hook_fn("encode_compressed_screenshot", encode_compressed_screenshot)
        return str(
            enc_fn(
                base64.b64decode(b64_data),
                fmt=config.screenshot_format,
                quality=config.screenshot_quality,
                max_width=config.screenshot_max_width,
            )
        )
    except Exception:
        return b64_data


def _prepare_step_screenshots(
    snapshot: PageSnapshot,
    action: AgentAction | None,
    outcome: ActionOutcome,
    config: AgentConfig,
) -> tuple[str | None, str | None, ActionOutcome]:
    if action is None:
        ann_b64 = _compress_b64_screenshot(snapshot.annotated_screenshot_b64, config)
        raw_src = snapshot.screenshot_b64
    else:
        ann_raw, already_compressed = _annotate_step_screenshot_with_state(snapshot, action, outcome, config=config)
        ann_b64 = ann_raw if already_compressed else _compress_b64_screenshot(ann_raw, config)
        raw_src = snapshot.screenshot_b64 or outcome.screenshot_b64

    if ann_b64 is not None and not config.store_raw_step_screenshot:
        clean_outcome = outcome.model_copy(update={"screenshot_b64": None}) if outcome.screenshot_b64 is not None else outcome
        return None, ann_b64, clean_outcome
    raw_b64 = _compress_b64_screenshot(raw_src, config)
    clean_outcome = (
        outcome.model_copy(update={"screenshot_b64": _compress_b64_screenshot(outcome.screenshot_b64, config)})
        if outcome.screenshot_b64 is not None
        else outcome
    )
    return raw_b64, ann_b64, clean_outcome


def _aggregate_token_usage(steps: Sequence[StepRecord]) -> TokenUsage | None:
    return _sum_token_usages([s.token_usage for s in steps if s.token_usage is not None])


def _validate_action_guardrails(
    action: AgentAction,
    *,
    allowed_upload_dirs: Sequence[str] | None,
    allowed_navigate_origins: tuple[str, ...] | None,
    allowed_navigate_domains: tuple[str, ...] | None,
    driver_supports_open_deep_link: bool,
) -> tuple[AgentAction, str | None]:
    """Validate Zero-Trust guardrails for upload, navigate, and deep-link actions.

    Returns ``(sanitized_action, error_message)`` where ``error_message`` is
    non-None if the action must be rejected before hitting the driver.
    """
    if action.action == ActionType.UPLOAD_FILE:
        try:
            safe_paths = validate_upload_paths(action.file_paths or (), allowed_upload_dirs)
        except ValueError as exc:
            return action, str(exc)
        return action.model_copy(update={"file_paths": safe_paths}), None

    if action.action == ActionType.NAVIGATE:
        try:
            validate_navigate_url(
                action.url,
                allowed_origins=allowed_navigate_origins,
                allowed_domains=allowed_navigate_domains,
            )
        except ValueError as exc:
            return action, f"NAVIGATE blocked by Zero-Trust guardrail: {redact_inline_secrets(str(exc))}"
        return action, None

    if action.action == ActionType.DEEP_LINK:
        raw_url = (action.url or action.text or "").strip()
        scheme = urlparse(raw_url).scheme.lower() if raw_url else ""
        if not raw_url or "\x00" in raw_url or not scheme or scheme in _FORBIDDEN_DEEP_LINK_SCHEMES:
            return action, f"DEEP_LINK blocked by Zero-Trust guardrail: scheme {scheme!r} is not allowed"
        if not driver_supports_open_deep_link and scheme not in ("http", "https"):
            return (
                action,
                f"DEEP_LINK blocked by Zero-Trust guardrail: scheme {scheme!r} is not allowed on web drivers (only http/https)",
            )
        if scheme in ("http", "https"):
            try:
                validate_navigate_url(
                    raw_url,
                    allowed_origins=allowed_navigate_origins,
                    allowed_domains=allowed_navigate_domains,
                )
            except ValueError as exc:
                return action, f"DEEP_LINK blocked by Zero-Trust guardrail: {redact_inline_secrets(str(exc))}"
    return action, None


@dataclass
class _AchieveState:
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
    plan: _StepPlan | None = None
    early_result: GoalResult | None = None
    is_heal_llm: bool = False
    failed_attempts: list[StepRecord] = field(default_factory=list)
    refreshed_snapshot: PageSnapshot | None = None
