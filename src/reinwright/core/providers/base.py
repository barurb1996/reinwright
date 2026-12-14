"""Shared prompt builders, JSON parsing, secret redaction, and HTTP transport helpers."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any

import httpx
from pydantic import ValidationError

from reinwright.core.grounding import format_marks_for_prompt
from reinwright.exceptions import ProviderError
from reinwright.types import AgentAction, PageSnapshot, ProviderConfig, StepRecord, TokenUsage

MODEL_PRICING_PER_1M: dict[str, tuple[float, float]] = {
    # OpenAI (input USD / 1M, output USD / 1M)
    "gpt-4o": (2.50, 10.00),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4.1": (2.00, 8.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4.1-nano": (0.10, 0.40),
    "o3-mini": (1.10, 4.40),
    # Anthropic
    "claude-3-5-sonnet-latest": (3.00, 15.00),
    "claude-3-5-sonnet": (3.00, 15.00),
    "claude-3-7-sonnet-latest": (3.00, 15.00),
    "claude-3-7-sonnet": (3.00, 15.00),
    "claude-sonnet-4": (3.00, 15.00),
    "claude-3-5-haiku-latest": (0.80, 4.00),
    "claude-3-5-haiku": (0.80, 4.00),
    "claude-opus-4": (15.00, 75.00),
    # Google Gemini
    "gemini-2.5-flash": (0.15, 0.60),
    "gemini-2.5-pro": (1.25, 10.00),
    "gemini-2.0-flash": (0.10, 0.40),
    "gemini-1.5-flash": (0.075, 0.30),
    "gemini-1.5-pro": (1.25, 5.00),
}


def estimate_cost_usd(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    """Estimate USD cost for a single LLM call using `MODEL_PRICING_PER_1M`."""
    normalized = model.strip().lower()
    if not normalized or normalized == "mock":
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
        return 0.0
    in_rate, out_rate = rates
    return (max(0, prompt_tokens) * in_rate + max(0, completion_tokens) * out_rate) / 1_000_000.0


ACTION_SYSTEM_PROMPT = """You are Reinwright's browser actuator ("AI Drives, Human Judges").
Your job is ONLY to drive the browser UI step-by-step toward the user's goal.
You NEVER judge whether a test passed or failed; deterministic human code performs verification.

You receive:
- The current page URL, title, visible text excerpt, and numbered Set-of-Mark interactive elements `[1]..[N]`.
- Optionally an annotated screenshot showing matching numeric badges on interactive elements.
- Recent action history.

Return ONLY a single valid JSON object matching this exact schema (no markdown prose):
{
  "action": "click" | "fill" | "type" | "select" | "press" | "scroll" | "navigate" | "wait" | "hover" | "double_click" | "right_click" | "drag_and_drop" | "upload_file" | "handle_dialog" | "switch_tab" | "done" | "fail",
  "mark_id": <int or null, required for click/fill/select/hover/double_click/right_click/upload_file targeting an element>,
  "x": <float or null, fallback viewport coordinate if mark_id unavailable>,
  "y": <float or null, fallback viewport coordinate if mark_id unavailable>,
  "text": <string or null, required for fill/type/select>,
  "key": <string or null, e.g. "Enter", "Tab", "Escape" for press>,
  "url": <string or null, required for navigate>,
  "direction": <"down" | "up" | "left" | "right" or null, for scroll>,
  "amount": <int pixels or null, for scroll>,
  "duration_ms": <int ms or null, for wait>,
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
- Prefer `mark_id` from the grounded element list over raw `(x, y)` coordinates.
- Use `fill` to replace text in an input field; use `type` to append keystrokes.
- Return `action: "done"` as soon as the requested UI driving goal has been completed.
- Return `action: "fail"` only if the goal is genuinely impossible on the current page.
- Never include keys outside the schema above.
"""

EXTRACT_SYSTEM_PROMPT = """You are Reinwright's typed page data sensor.
Read the current browser page (screenshot, URL, title, interactive elements, and visible text)
and extract ONLY the requested structured data.

Rules:
- Return ONLY a single valid JSON value strictly conforming to the provided JSON Schema.
- Do not wrap the JSON in explanations or prose.
- Use exact types required by the JSON Schema (numbers as numbers, booleans as booleans, arrays as arrays).
- Never invent or hallucinate values that are not supported by the page content.
"""

_CODE_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.DOTALL | re.IGNORECASE)


def redact_secret(text: str, secret: str | None) -> str:
    """Scrub an API key from error strings so secrets are never leaked."""
    if not secret:
        return text
    return text.replace(secret, "[REDACTED]")


def parse_json_payload(raw_text: str, *, provider: str, secret: str | None = None) -> Any:
    """Parse JSON from an LLM text response, stripping optional markdown code fences."""
    cleaned = raw_text.strip()
    match = _CODE_FENCE_RE.match(cleaned)
    if match:
        cleaned = match.group(1).strip()

    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        # Fallback: attempt to extract the outermost JSON object or array.
        for open_ch, close_ch in (("{", "}"), ("[", "]")):
            start = cleaned.find(open_ch)
            end = cleaned.rfind(close_ch)
            if start != -1 and end > start:
                try:
                    return json.loads(cleaned[start : end + 1])
                except json.JSONDecodeError:
                    continue

        snippet = redact_secret(cleaned[:300], secret)
        raise ProviderError(
            f"Provider {provider!r} returned non-JSON output: {snippet!r}",
            provider=provider,
        ) from None


def parse_agent_action(
    raw_payload: Any, *, provider: str, secret: str | None = None
) -> AgentAction:
    """Validate a parsed JSON payload or raw JSON string into an `AgentAction`."""
    data = (
        parse_json_payload(raw_payload, provider=provider, secret=secret)
        if isinstance(raw_payload, str)
        else raw_payload
    )
    if not isinstance(data, dict):
        raise ProviderError(
            f"Provider {provider!r} returned action payload that is not a JSON object",
            provider=provider,
        )
    # Strip unknown null-only noise only? No — AgentAction has extra="forbid", validate strictly.
    try:
        return AgentAction.model_validate(data)
    except ValidationError as exc:
        msg = redact_secret(str(exc), secret)
        raise ProviderError(
            f"Provider {provider!r} returned invalid AgentAction JSON: {msg}",
            provider=provider,
        ) from exc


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
            target = (
                f"mark={step.action.mark_id}"
                if step.action.mark_id is not None
                else step.outcome.target_description
            )
            hist_lines.append(
                f"  Step {step.step_index}: {step.action.action.value} {target} "
                f"-> {status} | reason: {step.action.reason}"
            )
        sections.append("RECENT HISTORY:\n" + "\n".join(hist_lines))

    sections.append(
        "INTERACTIVE ELEMENTS (Set-of-Mark):\n" + format_marks_for_prompt(snapshot.marks)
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


def select_action_screenshot_b64(snapshot: PageSnapshot) -> str | None:
    """Prefer Set-of-Mark annotated screenshot for action decisions, falling back to raw."""
    return snapshot.annotated_screenshot_b64 or snapshot.screenshot_b64


def select_extract_screenshot_b64(
    snapshot: PageSnapshot, *, include_screenshot: bool
) -> str | None:
    """Prefer clean raw screenshot for data extraction when screenshots are enabled."""
    if not include_screenshot:
        return None
    return snapshot.screenshot_b64 or snapshot.annotated_screenshot_b64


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
    ) -> None:
        self.config = config
        self._api_key = api_key
        self._model = model
        self._base_url = base_url.rstrip("/")
        self._client = httpx.Client(
            timeout=config.timeout_s,
            transport=transport,
        )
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
        return self._last_token_usage

    @property
    def total_token_usage(self) -> TokenUsage:
        return self._total_token_usage

    def _clear_last_usage(self) -> None:
        self._last_token_usage = None

    def _record_usage(
        self,
        *,
        prompt_tokens: int,
        completion_tokens: int,
        total_tokens: int | None = None,
        cost_usd: float | None = None,
    ) -> TokenUsage:
        pt = max(0, int(prompt_tokens))
        ct = max(0, int(completion_tokens))
        tt = max(0, int(total_tokens)) if total_tokens is not None else (pt + ct)
        cost = float(cost_usd) if cost_usd is not None else estimate_cost_usd(self._model, pt, ct)
        usage = TokenUsage(
            prompt_tokens=pt,
            completion_tokens=ct,
            total_tokens=tt,
            cost_usd=cost,
            model=self._model,
            provider=self.provider_name,
            cached=False,
        )
        self._last_token_usage = usage
        self._total_token_usage = TokenUsage(
            prompt_tokens=self._total_token_usage.prompt_tokens + pt,
            completion_tokens=self._total_token_usage.completion_tokens + ct,
            total_tokens=self._total_token_usage.total_tokens + tt,
            cost_usd=self._total_token_usage.cost_usd + cost,
            model=self._model,
            provider=self.provider_name,
            cached=False,
        )
        return usage

    def _post_json(
        self,
        url: str,
        *,
        headers: dict[str, str],
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """POST JSON to an LLM REST endpoint and return the decoded response object."""
        try:
            response = self._client.post(url, headers=headers, json=payload)
        except httpx.HTTPError as exc:
            safe_msg = redact_secret(str(exc), self._api_key)
            raise ProviderError(
                f"{self.provider_name} request failed: {safe_msg}",
                provider=self.provider_name,
            ) from None

        if response.status_code >= 400:
            body_preview = redact_secret(response.text[:500], self._api_key)
            raise ProviderError(
                f"{self.provider_name} API returned HTTP {response.status_code}: {body_preview}",
                provider=self.provider_name,
                status_code=response.status_code,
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
