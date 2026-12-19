"""Shared prompt builders, JSON parsing, secret redaction, and HTTP transport helpers."""

from __future__ import annotations

import json
import logging
import math
import re
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
from pydantic import ValidationError

from reinwright.core.grounding import compress_vision_screenshot_b64, format_marks_for_prompt
from reinwright.exceptions import ProviderError
from reinwright.redaction import redact_secret
from reinwright.types import AgentAction, PageSnapshot, ProviderConfig, StepRecord, TokenUsage

MODEL_PRICING_PER_1M: dict[str, tuple[float, float]] = {
    # OpenAI (input USD / 1M, output USD / 1M)
    "gpt-5": (1.25, 10.00),
    "gpt-5-mini": (0.25, 2.00),
    "gpt-5-nano": (0.05, 0.40),
    "o1": (15.00, 60.00),
    "o1-mini": (1.10, 4.40),
    "o3": (2.00, 8.00),
    "o3-mini": (1.10, 4.40),
    "o4-mini": (1.10, 4.40),
    "gpt-4o": (2.50, 10.00),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4.1": (2.00, 8.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4.1-nano": (0.10, 0.40),
    # Anthropic
    "claude-3-5-sonnet-latest": (3.00, 15.00),
    "claude-3-5-sonnet": (3.00, 15.00),
    "claude-3-7-sonnet-latest": (3.00, 15.00),
    "claude-3-7-sonnet": (3.00, 15.00),
    "claude-sonnet-4": (3.00, 15.00),
    "claude-3-5-haiku-latest": (0.80, 4.00),
    "claude-3-5-haiku": (0.80, 4.00),
    "claude-opus-4": (15.00, 75.00),
    "claude-haiku-4-5": (1.00, 5.00),
    "claude-haiku-4-5-20251001": (1.00, 5.00),
    "claude-sonnet-4-5": (3.00, 15.00),
    "claude-opus-4-5": (5.00, 25.00),
    "claude-opus-4-1": (15.00, 75.00),
    "claude-sonnet-4-6": (3.00, 15.00),
    "claude-opus-4-6": (5.00, 25.00),
    # Google Gemini
    "gemini-2.5-flash": (0.15, 0.60),
    "gemini-2.5-flash-lite": (0.10, 0.40),
    "gemini-2.5-pro": (1.25, 10.00),
    "gemini-2.0-flash": (0.10, 0.40),
    "gemini-1.5-flash": (0.075, 0.30),
    "gemini-1.5-pro": (1.25, 5.00),
}

RETRYABLE_HTTP_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})
DEFAULT_HTTP_MAX_RETRIES: int = 2
DEFAULT_HTTP_BACKOFF_BASE_S: float = 0.5
DEFAULT_HTTP_BACKOFF_MAX_S: float = 10.0
_TRANSIENT_HTTPX_ERRORS = (
    httpx.TimeoutException,
    httpx.ConnectError,
    httpx.RemoteProtocolError,
)


def _parse_retry_after_seconds(
    headers: httpx.Headers,
    *,
    max_delay_s: float,
) -> float | None:
    """Parse an HTTP `Retry-After` header into bounded non-negative seconds."""
    raw = headers.get("retry-after")
    if not raw or not raw.strip():
        return None
    cleaned = raw.strip()
    try:
        seconds = float(cleaned)
    except ValueError:
        try:
            dt = parsedate_to_datetime(cleaned)
        except (TypeError, ValueError, IndexError):
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        seconds = (dt - datetime.now(UTC)).total_seconds()
    if not math.isfinite(seconds) or seconds < 0:
        return None
    return min(seconds, max_delay_s)

_PROVIDER_LOGGER = logging.getLogger("reinwright.core.providers")
_WARNED_MODELS_LOCK = threading.Lock()
_WARNED_UNKNOWN_MODELS: set[str] = set()
_PROVIDER_PREFIXES = ("anthropic/", "openai/", "google/", "gemini/")


def _default_cache_read_multiplier(normalized_model: str) -> float:
    """Return cache-read input rate multiplier for *normalized_model*.

    OpenAI GPT-4o / GPT-4.1 / o-series bill cached prompt tokens at 50% of input
    cost, whereas Anthropic Claude and OpenAI GPT-5 bill cache reads at 10%.
    """
    if normalized_model.startswith(("gpt-4", "o1", "o3", "o4")):
        return 0.50
    return 0.10


def estimate_cost_usd(
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    *,
    cache_creation_tokens: int = 0,
    cache_read_tokens: int = 0,
    cache_read_rate_multiplier: float | None = None,
) -> float:
    """Estimate USD cost for a single LLM call using `MODEL_PRICING_PER_1M`.

    Applies provider-aware prompt caching multipliers: cache writes at
    ``1.25 * in_rate`` and cache reads at ``0.10 * in_rate`` (Anthropic / GPT-5)
    or ``0.50 * in_rate`` (OpenAI GPT-4o / GPT-4.1 / o-series) unless overridden
    via *cache_read_rate_multiplier*.
    """
    normalized = model.strip().lower()
    if not normalized or normalized == "mock" or normalized.startswith("ollama/"):
        return 0.0
    for prefix in _PROVIDER_PREFIXES:
        if normalized.startswith(prefix):
            normalized = normalized[len(prefix) :]
            break
    if not normalized or normalized == "mock" or normalized.startswith("ollama/"):
        return 0.0

    rates = MODEL_PRICING_PER_1M.get(normalized)
    if rates is None:
        # Longest prefix match for dated/versioned model IDs (e.g. gpt-4o-mini-2024-07-18)
        best_key = ""
        for key in MODEL_PRICING_PER_1M:
            if normalized.startswith(key) and len(key) > len(best_key):
                best_key = key
        if best_key:
            rates = MODEL_PRICING_PER_1M[best_key]
    if rates is None:
        with _WARNED_MODELS_LOCK:
            should_warn = normalized not in _WARNED_UNKNOWN_MODELS
            if should_warn:
                _WARNED_UNKNOWN_MODELS.add(normalized)
        if should_warn:
            _PROVIDER_LOGGER.warning(
                "Unknown LLM model %r has no entry in MODEL_PRICING_PER_1M; "
                "cost_usd will be estimated as $0.00 unless ProviderConfig.pricing_per_1m is set.",
                model,
            )
        return 0.0
    in_rate, out_rate = rates
    read_mult = (
        float(cache_read_rate_multiplier)
        if cache_read_rate_multiplier is not None
        else _default_cache_read_multiplier(normalized)
    )
    return (
        max(0, prompt_tokens) * in_rate
        + max(0, cache_creation_tokens) * in_rate * 1.25
        + max(0, cache_read_tokens) * in_rate * read_mult
        + max(0, completion_tokens) * out_rate
    ) / 1_000_000.0


ACTION_SYSTEM_PROMPT = """You are Reinwright's UI actuator ("AI Drives, Human Judges").
Your job is ONLY to drive the browser or mobile app UI step-by-step toward the user's goal.
You NEVER judge whether a test passed or failed; deterministic human code performs verification.

You receive:
- The current screen/page URL, title, visible text excerpt, and numbered Set-of-Mark interactive elements `[1]..[N]`.
- Optionally an annotated screenshot showing matching numeric badges on interactive elements.
- Recent action history.

Return ONLY a single valid JSON object matching this exact schema (no markdown prose):
{
  "action": "click" | "fill" | "type" | "select" | "press" | "scroll" | "navigate" | "wait" | "hover" | "double_click" | "right_click" | "drag_and_drop" | "upload_file" | "handle_dialog" | "switch_tab" | "tap" | "long_press" | "swipe" | "pinch" | "press_back" | "hide_keyboard" | "deep_link" | "background_app" | "done" | "fail",
  "mark_id": <int or null, required for element actions such as click/tap/long_press/fill/select/hover/double_click/right_click/upload_file>,
  "x": <float or null, fallback viewport coordinate if mark_id unavailable>,
  "y": <float or null, fallback viewport coordinate if mark_id unavailable>,
  "text": <string or null, required for fill/type/select>,
  "key": <string or null, e.g. "Enter", "Tab", "Escape" for press>,
  "url": <string or null, required for navigate/deep_link>,
  "direction": <"down" | "up" | "left" | "right" | "in" | "out" or null, for scroll/swipe/pinch>,
  "amount": <int pixels (typically 400 to 600, e.g. 500) or null, for scroll/swipe/pinch>,
  "duration_ms": <int ms or null, for wait/long_press/background_app>,
  "target_mark_id": <int or null, destination element mark for drag_and_drop>,
  "target_x": <float or null, destination coordinate for drag_and_drop>,
  "target_y": <float or null, destination coordinate for drag_and_drop>,
  "file_paths": <list of file path strings or null, for upload_file>,
  "dialog_action": <"accept" | "dismiss" or null, for handle_dialog>,
  "dialog_prompt_text": <string or null, optional prompt reply for handle_dialog>,
  "tab_index": <int or null, zero-based tab index for switch_tab>,
  "reason": "<brief 1-sentence explanation of why you chose this action>"
}

Rules:
- First check CURRENT PAGE URL and visible text; if the requested UI driving goal is already achieved, immediately return `action: "done"`.
- Prefer `mark_id` from the grounded element list over raw `(x, y)` coordinates.
- For `<select>` dropdowns, NEVER use `"click"` to open them; always use `action: "select"` with `mark_id` and `text` set to one of the listed option labels or values.
- Prefer primary `<button>` or `<input type="submit">` [CTA] controls over navigational `<a>` [LINK] elements when triggering an action or submitting a form, using `(in: "...")` container context to pick the right instance.
- If the exact target control is NOT listed in the current viewport elements, ALWAYS use `action: "scroll"` (direction `"down"` or `"up"`, `amount` 500) or `action: "swipe"` on mobile to bring it into view rather than clicking a different element.
- If the desired control is listed under OFF-SCREEN BELOW VIEWPORT, IMMEDIATELY scroll down to reveal it (or scroll up if listed under OFF-SCREEN ABOVE VIEWPORT).
- Verify from the visible text and recent history that all requested steps are complete before returning `action: "done"`.
- Use `fill` to replace text in an input field; use `type` to append keystrokes.
- Return `action: "done"` as soon as the requested UI driving goal has been completed.
- Return `action: "fail"` only if the goal is genuinely impossible on the current screen.
- Never include keys outside the schema above.
"""

BATCH_ACTION_SYSTEM_PROMPT = """You are Reinwright's UI actuator ("AI Drives, Human Judges").
Your job is ONLY to drive the browser or mobile app UI toward the user's goal.
You NEVER judge whether a test passed or failed; deterministic human code performs verification.

You may return a short sequence of 1 to max_actions (typically 2-4) deterministic same-page actions that can execute consecutively on the CURRENT page (such as `fill` + `fill` + `click` submit on a form).
NEVER batch actions past a navigation, modal/page change, or after a `<select>` that reorders/filters a list; stop the batch at the action that triggers navigation, page transition, or list reorder.

Return ONLY a valid JSON object matching this exact schema (no markdown prose):
{
  "actions": [
    {
      "action": "click" | "fill" | "type" | "select" | "press" | "scroll" | "navigate" | "wait" | "hover" | "double_click" | "right_click" | "drag_and_drop" | "upload_file" | "handle_dialog" | "switch_tab" | "tap" | "long_press" | "swipe" | "pinch" | "press_back" | "hide_keyboard" | "deep_link" | "background_app" | "done" | "fail",
      "mark_id": <int or null>,
      "x": <float or null>,
      "y": <float or null>,
      "text": <string or null>,
      "key": <string or null>,
      "url": <string or null>,
      "direction": <"down" | "up" | "left" | "right" | "in" | "out" or null>,
      "amount": <int pixels (typically 400 to 600, e.g. 500) or null, for scroll/swipe/pinch>,
      "duration_ms": <int or null>,
      "target_mark_id": <int or null>,
      "target_x": <float or null>,
      "target_y": <float or null>,
      "file_paths": <list of strings or null>,
      "dialog_action": <"accept" | "dismiss" or null>,
      "dialog_prompt_text": <string or null>,
      "tab_index": <int or null>,
      "reason": "<brief 1-sentence explanation>"
    }
  ]
}

Rules:
- First check CURRENT PAGE URL and visible text; if the requested UI driving goal is already achieved, return a single `action: "done"`.
- Prefer `mark_id` from the grounded element list over raw `(x, y)` coordinates.
- For `<select>` dropdowns, NEVER use `"click"` to open them; always use `action: "select"` with `mark_id` and `text` set to one of the listed option labels or values.
- Prefer primary `<button>` or `<input type="submit">` [CTA] controls over navigational `<a>` [LINK] elements when triggering an action or submitting a form, using `(in: "...")` container context to pick the right instance.
- If the exact target control is NOT listed in the current viewport elements, ALWAYS use `action: "scroll"` (direction `"down"` or `"up"`, `amount` 500) or `action: "swipe"` on mobile to bring it into view rather than clicking a different element.
- If the desired control is listed under OFF-SCREEN BELOW VIEWPORT, IMMEDIATELY scroll down to reveal it (or scroll up if listed under OFF-SCREEN ABOVE VIEWPORT).
- Verify from the visible text and recent history that all requested steps are complete before returning `action: "done"`.
- Use `fill` to replace text in an input field; use `type` to append keystrokes.
- Only include actions whose target `mark_id` already exists on the current page.
"""

MOBILE_ACTION_PROMPT_ADDENDUM = """Mobile App Actions:
- You are driving a native mobile screen (Android/iOS).
- Use `tap` (with `mark_id` or fallback `x`/`y`) for standard touch interactions and `long_press` (with optional `duration_ms`) for context menus or press-and-hold gestures.
- Use `swipe` (prefer `swipe` over `scroll` on mobile) with `direction`: `"up"` | `"down"` | `"left"` | `"right"` and optional `amount`. `direction` is the **finger gesture direction**: `"up"` drags the finger upward to scroll content DOWN (revealing items below the screen), `"down"` drags the finger downward to scroll content UP (revealing items above the screen). Use `pinch` (`direction`: `"in"` | `"out"`) for zoom gestures.
- Use `hide_keyboard` if the on-screen keyboard obscures controls after `fill`/`type`.
- For `<input>` text fields on native mobile forms (including fields like Country, State, or Expiration Date), always use `fill` (not `select`).
- Use `press_back` for native back navigation, `deep_link` (with `url`) to open an app deep link, and `background_app` (with optional `duration_ms`) to background and resume the app.
"""

_WEB_SCHEMES: frozenset[str] = frozenset({"", "http", "https", "about", "data", "file", "blob"})


def is_mobile_snapshot(snapshot: PageSnapshot) -> bool:
    """Return True when `snapshot` represents a native mobile app screen."""
    if snapshot.url:
        scheme = urlparse(snapshot.url.strip()).scheme.lower()
        if scheme not in _WEB_SCHEMES:
            return True
    return any(
        mark.accessibility_id is not None
        or mark.resource_id is not None
        or mark.element_class is not None
        or mark.platform_xpath is not None
        for mark in snapshot.marks
    )


def build_action_system_prompt(snapshot: PageSnapshot, *, batch: bool = False) -> str:
    """Return the action system prompt, appending mobile guidance for native mobile snapshots."""
    base = BATCH_ACTION_SYSTEM_PROMPT if batch else ACTION_SYSTEM_PROMPT
    if is_mobile_snapshot(snapshot):
        return f"{base}\n{MOBILE_ACTION_PROMPT_ADDENDUM}"
    return base

EXTRACT_SYSTEM_PROMPT = """You are Reinwright's typed page data sensor.
Read the current browser page (screenshot, URL, title, interactive elements, and visible text)
and extract ONLY the requested structured data.

Rules:
- Return ONLY a single valid JSON value strictly conforming to the provided JSON Schema.
- Do not wrap the JSON in explanations or prose.
- Use exact types required by the JSON Schema (numbers as numbers, booleans as booleans, arrays as arrays).
- Never invent or hallucinate values that are not supported by the page content.
"""

_CODE_FENCE_SEARCH_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)


def detect_image_media_type(b64_data: str) -> str:
    """Detect image MIME media type from base64 magic prefix (defaulting to PNG)."""
    prefix = b64_data.lstrip()[:12]
    if prefix.startswith("/9j/"):
        return "image/jpeg"
    if prefix.startswith("UklGR"):
        return "image/webp"
    if prefix.startswith("iVBOR"):
        return "image/png"
    return "image/png"


def _find_balanced_json_end(text: str, start: int) -> int | None:
    """Return the inclusive end index of the balanced `{...}` or `[...]` starting at *start*."""
    ch = text[start]
    if ch not in "{[":
        return None
    stack: list[str] = ["}" if ch == "{" else "]"]
    in_string = False
    escaped = False
    n = len(text)
    for pos in range(start + 1, n):
        cur = text[pos]
        if in_string:
            if escaped:
                escaped = False
            elif cur == "\\":
                escaped = True
            elif cur == '"':
                in_string = False
            continue
        if cur == '"':
            in_string = True
        elif cur == "{":
            stack.append("}")
        elif cur == "[":
            stack.append("]")
        elif cur in "}]":
            if not stack or cur != stack[-1]:
                return None
            stack.pop()
            if not stack:
                return pos
    return None


def _iter_balanced_json_candidates(text: str) -> Iterator[str]:
    """Yield balanced `{...}` or `[...]` substrings while respecting JSON strings."""
    n = len(text)
    idx = 0
    while idx < n:
        if text[idx] in "{[":
            matched_end = _find_balanced_json_end(text, idx)
            if matched_end is not None:
                yield text[idx : matched_end + 1]
        idx += 1


def _extract_top_level_json_candidates(text: str) -> list[Any]:
    """Extract non-overlapping valid top-level JSON objects/arrays from mixed prose."""
    results: list[Any] = []
    n = len(text)
    idx = 0
    while idx < n:
        if text[idx] in "{[":
            matched_end = _find_balanced_json_end(text, idx)
            if matched_end is not None:
                try:
                    parsed = json.loads(text[idx : matched_end + 1])
                except json.JSONDecodeError:
                    idx += 1
                    continue
                results.append(parsed)
                idx = matched_end + 1
                continue
        idx += 1
    return results


def _is_inline_bracket_marker(value: Any) -> bool:
    """Return True for trivial single-integer bracket markers such as `[1]` from SoM prose."""
    return (
        isinstance(value, list)
        and len(value) == 1
        and isinstance(value[0], int)
        and not isinstance(value[0], bool)
    )


def _select_best_json_candidate(candidates: Sequence[Any]) -> Any:
    """Prefer structured JSON objects/arrays over inline prose markers like `[1]`."""
    for cand in candidates:
        if isinstance(cand, dict) and cand:
            return cand
    for cand in candidates:
        if isinstance(cand, dict):
            return cand
    for cand in candidates:
        if isinstance(cand, list) and any(isinstance(item, dict) for item in cand):
            return cand
    for cand in candidates:
        if not _is_inline_bracket_marker(cand):
            return cand
    return candidates[0]


def parse_json_payload(raw_text: str, *, provider: str, secret: str | None = None) -> Any:
    """Parse JSON from an LLM text response, stripping optional markdown code fences."""
    cleaned = raw_text.strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass

    fenced_candidates: list[Any] = []
    for match in _CODE_FENCE_SEARCH_RE.finditer(cleaned):
        fenced = match.group(1).strip()
        if not fenced:
            continue
        try:
            fenced_candidates.append(json.loads(fenced))
        except json.JSONDecodeError:
            continue
    if fenced_candidates:
        return _select_best_json_candidate(fenced_candidates)

    candidates = _extract_top_level_json_candidates(cleaned)
    if candidates:
        return _select_best_json_candidate(candidates)

    snippet = redact_secret(cleaned[:300], secret)
    raise ProviderError(
        f"Provider {provider!r} returned non-JSON output: {snippet!r}",
        provider=provider,
        retryable=True,
    )


def parse_agent_action(
    raw_payload: Any, *, provider: str, secret: str | None = None
) -> AgentAction:
    """Validate a parsed JSON payload or raw JSON string into an `AgentAction`."""
    data = (
        parse_json_payload(raw_payload, provider=provider, secret=secret)
        if isinstance(raw_payload, str)
        else raw_payload
    )
    if isinstance(data, list) and len(data) == 1 and isinstance(data[0], dict):
        inner = data[0]
        if "action" not in inner and isinstance(inner.get("arguments"), dict):
            data = inner["arguments"]
    elif isinstance(data, dict) and "action" not in data and isinstance(data.get("arguments"), dict):
        data = data["arguments"]

    if not isinstance(data, dict):
        raise ProviderError(
            f"Provider {provider!r} returned action payload that is not a JSON object",
            provider=provider,
            retryable=True,
        )
    # Strip unknown null-only noise only? No — AgentAction has extra="forbid", validate strictly.
    try:
        return AgentAction.model_validate(data)
    except ValidationError as exc:
        msg = redact_secret(str(exc), secret)
        raise ProviderError(
            f"Provider {provider!r} returned invalid AgentAction JSON: {msg}",
            provider=provider,
            retryable=True,
        ) from exc


def parse_agent_actions(
    raw_payload: Any,
    *,
    provider: str,
    secret: str | None = None,
    max_actions: int = 4,
) -> list[AgentAction]:
    """Validate a batched action response (`{\"actions\": [...]}` or `[...]`) into `AgentAction`s."""
    data = (
        parse_json_payload(raw_payload, provider=provider, secret=secret)
        if isinstance(raw_payload, str)
        else raw_payload
    )
    items: Any
    if isinstance(data, dict):
        if "actions" in data:
            items = data["actions"]
        elif "action" in data or isinstance(data.get("arguments"), dict):
            items = [data]
        else:
            raise ProviderError(
                f"Provider {provider!r} returned batch payload without 'actions' list",
                provider=provider,
                retryable=True,
            )
    elif isinstance(data, list):
        items = data
    else:
        raise ProviderError(
            f"Provider {provider!r} returned invalid batch actions payload",
            provider=provider,
            retryable=True,
        )

    if not isinstance(items, list) or not items:
        raise ProviderError(
            f"Provider {provider!r} returned empty actions list",
            provider=provider,
            retryable=True,
        )

    limit = max(1, int(max_actions))
    return [parse_agent_action(item, provider=provider, secret=secret) for item in items[:limit]]


def build_batch_action_user_prompt(
    *,
    goal: str,
    snapshot: PageSnapshot,
    history: Sequence[StepRecord],
    context: str | None = None,
    max_actions: int = 4,
) -> str:
    """Construct the user message for `decide_actions` batching."""
    base_prompt = build_action_user_prompt(
        goal=goal,
        snapshot=snapshot,
        history=history,
        context=context,
    )
    return (
        f"{base_prompt}\n\n"
        f"BATCHING LIMIT:\nReturn between 1 and {max(1, int(max_actions))} consecutive actions "
        f'for the current page inside {{"actions": [...]}}.'
    )


def build_action_user_prompt(
    *,
    goal: str,
    snapshot: PageSnapshot,
    history: Sequence[StepRecord],
    context: str | None = None,
) -> str:
    """Construct the user message sent to an LLM provider for `decide_action`."""
    sections: list[str] = [f"GOAL:\n{goal}"]

    if context:
        sections.append(f"ADDITIONAL CONTEXT:\n{context}")

    sections.append(
        f"CURRENT PAGE:\n"
        f"URL: {snapshot.url}\n"
        f"Title: {snapshot.title}\n"
        f"Viewport: {snapshot.viewport_width}x{snapshot.viewport_height}"
    )

    if history:
        hist_lines: list[str] = []
        for step in history[-10:]:
            status = "OK" if step.outcome.success else f"ERROR({step.outcome.error})"
            desc = step.outcome.target_description
            if step.action.mark_id is not None:
                if desc and desc.startswith(f"[{step.action.mark_id}]"):
                    target = desc
                elif desc:
                    target = f"mark={step.action.mark_id} ({desc})"
                else:
                    target = f"mark={step.action.mark_id}"
            else:
                target = desc
            nav_note = (
                f" (navigated to {step.url_after})"
                if step.url_after and step.url_after != step.url_before
                else ""
            )
            hist_lines.append(
                f"  Step {step.step_index}: {step.action.action.value} {target} "
                f"-> {status}{nav_note} | reason: {step.action.reason}"
            )
        sections.append("RECENT HISTORY:\n" + "\n".join(hist_lines))

    sections.append(
        "INTERACTIVE ELEMENTS (Set-of-Mark):\n" + format_marks_for_prompt(snapshot.marks)
    )

    if snapshot.offscreen_summary:
        sections.append(
            "OFF-SCREEN INTERACTIVE ELEMENTS:\n" + "\n".join(snapshot.offscreen_summary)
        )

    if snapshot.text_excerpt:
        sections.append("VISIBLE PAGE TEXT EXCERPT:\n" + snapshot.text_excerpt[:2500])

    return "\n\n".join(sections)


def build_extract_user_prompt(
    *,
    prompt: str,
    json_schema: dict[str, Any],
    snapshot: PageSnapshot,
) -> str:
    """Construct the user message sent to an LLM provider for `extract`."""
    schema_str = json.dumps(json_schema, indent=2, sort_keys=True)
    sections: list[str] = [
        f"EXTRACTION TASK:\n{prompt}",
        f"TARGET JSON SCHEMA:\n{schema_str}",
        f"CURRENT PAGE:\nURL: {snapshot.url}\nTitle: {snapshot.title}",
    ]
    if snapshot.marks:
        sections.append("INTERACTIVE ELEMENTS:\n" + format_marks_for_prompt(snapshot.marks[:60]))
    if snapshot.text_excerpt:
        sections.append("VISIBLE PAGE TEXT:\n" + snapshot.text_excerpt[:3500])
    return "\n\n".join(sections)


def select_action_screenshot_b64(
    snapshot: PageSnapshot,
    *,
    compress_jpeg: bool | Literal["auto"] = False,
    max_width: int = 960,
    quality: int = 75,
) -> str | None:
    """Prefer Set-of-Mark annotated screenshot for action decisions, falling back to raw."""
    selected = snapshot.annotated_screenshot_b64 or snapshot.screenshot_b64
    if not selected:
        return selected
    if compress_jpeg == "auto":
        return compress_vision_screenshot_b64(
            selected,
            max_width=max_width,
            quality=quality,
            min_bytes=16_384,
        )
    if compress_jpeg is True:
        return compress_vision_screenshot_b64(
            selected,
            max_width=max_width,
            quality=quality,
        )
    return selected


def select_extract_screenshot_b64(
    snapshot: PageSnapshot,
    *,
    include_screenshot: bool,
    compress_jpeg: bool | Literal["auto"] = False,
    max_width: int = 960,
    quality: int = 75,
) -> str | None:
    """Prefer clean raw screenshot for data extraction when screenshots are enabled."""
    if not include_screenshot:
        return None
    selected = snapshot.screenshot_b64 or snapshot.annotated_screenshot_b64
    if not selected:
        return selected
    if compress_jpeg == "auto":
        return compress_vision_screenshot_b64(
            selected,
            max_width=max_width,
            quality=quality,
            min_bytes=16_384,
        )
    if compress_jpeg is True:
        return compress_vision_screenshot_b64(
            selected,
            max_width=max_width,
            quality=quality,
        )
    return selected


class BaseHTTPProvider:
    """Base helper managing `httpx.Client` lifecycle, error handling, and key redaction."""

    provider_name: str = "base"

    def __init__(
        self,
        config: ProviderConfig,
        *,
        api_key: str,
        model: str,
        base_url: str,
        transport: httpx.BaseTransport | None = None,
        max_retries: int | None = None,
        backoff_base_s: float = DEFAULT_HTTP_BACKOFF_BASE_S,
        backoff_max_s: float = DEFAULT_HTTP_BACKOFF_MAX_S,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        self.config = config
        self._api_key = api_key
        self._model = model
        self._base_url = base_url.rstrip("/")
        self._client = httpx.Client(
            timeout=config.timeout_s,
            transport=transport,
        )
        self._max_retries = (
            DEFAULT_HTTP_MAX_RETRIES if max_retries is None else max(0, int(max_retries))
        )
        self._backoff_base_s = max(0.0, float(backoff_base_s))
        self._backoff_max_s = max(0.0, float(backoff_max_s))
        self._sleep: Callable[[float], None] = sleep_fn if sleep_fn is not None else time.sleep
        self._usage_lock = threading.Lock()
        self._last_token_usage: TokenUsage | None = None
        self._total_token_usage = TokenUsage(model=model, provider=self.provider_name)

    @property
    def name(self) -> str:
        return self.provider_name

    @property
    def model(self) -> str:
        return self._model

    @property
    def last_token_usage(self) -> TokenUsage | None:
        with self._usage_lock:
            return self._last_token_usage

    @property
    def total_token_usage(self) -> TokenUsage:
        with self._usage_lock:
            return self._total_token_usage

    def _clear_last_usage(self) -> None:
        with self._usage_lock:
            self._last_token_usage = None

    def _record_usage(
        self,
        *,
        prompt_tokens: int,
        completion_tokens: int,
        total_tokens: int | None = None,
        cost_usd: float | None = None,
        cache_creation_tokens: int = 0,
        cache_read_tokens: int = 0,
    ) -> TokenUsage:
        pt = max(0, int(prompt_tokens))
        ct = max(0, int(completion_tokens))
        cw = max(0, int(cache_creation_tokens))
        cr = max(0, int(cache_read_tokens))
        tt = max(0, int(total_tokens)) if total_tokens is not None else (pt + cw + cr + ct)
        if cost_usd is not None:
            cost = float(cost_usd)
        elif self.config.pricing_per_1m is not None:
            in_rate, out_rate = self.config.pricing_per_1m
            in_rate_f = float(in_rate)
            out_rate_f = float(out_rate)
            norm_model = self._model.strip().lower()
            for prefix in _PROVIDER_PREFIXES:
                if norm_model.startswith(prefix):
                    norm_model = norm_model[len(prefix) :]
                    break
            read_mult = _default_cache_read_multiplier(norm_model)
            cost = (
                pt * in_rate_f
                + cw * in_rate_f * 1.25
                + cr * in_rate_f * read_mult
                + ct * out_rate_f
            ) / 1_000_000.0
        else:
            cost = estimate_cost_usd(
                self._model,
                pt,
                ct,
                cache_creation_tokens=cw,
                cache_read_tokens=cr,
            )
        usage = TokenUsage(
            prompt_tokens=pt,
            completion_tokens=ct,
            total_tokens=tt,
            cost_usd=cost,
            model=self._model,
            provider=self.provider_name,
            cached=False,
            cache_creation_tokens=cw,
            cache_read_tokens=cr,
        )
        with self._usage_lock:
            self._last_token_usage = usage
            prev = self._total_token_usage
            self._total_token_usage = TokenUsage(
                prompt_tokens=prev.prompt_tokens + pt,
                completion_tokens=prev.completion_tokens + ct,
                total_tokens=prev.total_tokens + tt,
                cost_usd=prev.cost_usd + cost,
                model=self._model,
                provider=self.provider_name,
                cached=False,
                cache_creation_tokens=prev.cache_creation_tokens + cw,
                cache_read_tokens=prev.cache_read_tokens + cr,
            )
        return usage

    def _post_json(
        self,
        url: str,
        *,
        headers: dict[str, str],
        payload: dict[str, Any],
        max_retries: int | None = None,
        backoff_base_s: float | None = None,
        backoff_max_s: float | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> dict[str, Any]:
        """POST JSON to an LLM REST endpoint with bounded retry on transient failures."""
        self._clear_last_usage()
        retries = (
            self._max_retries if max_retries is None else max(0, int(max_retries))
        )
        base_delay = (
            self._backoff_base_s if backoff_base_s is None else max(0.0, float(backoff_base_s))
        )
        max_delay = (
            self._backoff_max_s if backoff_max_s is None else max(0.0, float(backoff_max_s))
        )
        sleeper = sleep_fn if sleep_fn is not None else self._sleep

        response: httpx.Response | None = None
        for attempt in range(retries + 1):
            try:
                response = self._client.post(url, headers=headers, json=payload)
            except httpx.HTTPError as exc:
                is_retryable = isinstance(exc, _TRANSIENT_HTTPX_ERRORS)
                if is_retryable and attempt < retries:
                    delay = min(base_delay * (2**attempt), max_delay)
                    sleeper(delay)
                    continue
                safe_msg = redact_secret(str(exc), self._api_key)
                raise ProviderError(
                    f"{self.provider_name} request failed: {safe_msg}",
                    provider=self.provider_name,
                    retryable=is_retryable,
                ) from None

            if response.status_code >= 400:
                is_retryable = response.status_code in RETRYABLE_HTTP_STATUS_CODES
                if is_retryable and attempt < retries:
                    retry_after = _parse_retry_after_seconds(
                        response.headers,
                        max_delay_s=max_delay,
                    )
                    delay = (
                        retry_after
                        if retry_after is not None
                        else min(base_delay * (2**attempt), max_delay)
                    )
                    sleeper(delay)
                    continue
                body_preview = redact_secret(response.text[:500], self._api_key)
                raise ProviderError(
                    f"{self.provider_name} API returned HTTP {response.status_code}: {body_preview}",
                    provider=self.provider_name,
                    status_code=response.status_code,
                    retryable=is_retryable,
                )
            break

        if response is None:  # pragma: no cover
            raise ProviderError(
                f"{self.provider_name} request did not produce an HTTP response.",
                provider=self.provider_name,
            )

        try:
            decoded = response.json()
        except ValueError as exc:
            body_preview = redact_secret(response.text[:300], self._api_key)
            raise ProviderError(
                f"{self.provider_name} returned invalid JSON body: {body_preview}",
                provider=self.provider_name,
                status_code=response.status_code,
            ) from exc

        if not isinstance(decoded, dict):
            raise ProviderError(
                f"{self.provider_name} returned unexpected non-object response payload",
                provider=self.provider_name,
                status_code=response.status_code,
            )
        return decoded

    def close(self) -> None:
        """Close the underlying `httpx.Client`."""
        self._client.close()

    def __enter__(self) -> BaseHTTPProvider:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
