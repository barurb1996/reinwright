"""Native Google Gemini `generateContent` REST vision + JSON provider using `httpx`."""

from __future__ import annotations

import copy
import os
from collections.abc import Sequence
from typing import Any

import httpx

from reinwright.core.providers.async_base import AsyncBaseHTTPProvider
from reinwright.core.providers.base import (
    EXTRACT_SYSTEM_PROMPT,
    BaseHTTPProvider,
    build_action_system_prompt,
    build_action_user_prompt,
    build_batch_action_user_prompt,
    build_extract_user_prompt,
    detect_image_media_type,
    parse_agent_action,
    parse_agent_actions,
    parse_json_payload,
    select_action_screenshot_b64,
    select_extract_screenshot_b64,
)
from reinwright.exceptions import ProviderError
from reinwright.types import ActionType, AgentAction, PageSnapshot, ProviderConfig, StepRecord

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
THINKING_MIN_MAX_OUTPUT_TOKENS = 4096
_UNSET: Any = object()
_GEMINI_UNSUPPORTED_SCHEMA_KEYS: frozenset[str] = frozenset(
    {
        "$defs",
        "definitions",
        "$schema",
        "$id",
        "additionalProperties",
        "title",
        "default",
        "examples",
    }
)


def _normalize_gemini_model_name(model: str) -> str:
    normalized = model.strip().lower()
    if "/" in normalized:
        normalized = normalized.rsplit("/", 1)[-1]
    return normalized


def _is_gemini_25_model(model: str) -> bool:
    """Return True for Gemini 2.5 series models supporting `thinkingConfig`."""
    return _normalize_gemini_model_name(model).startswith("gemini-2.5-")


def _default_thinking_budget(model: str) -> int | None:
    """Return a fast default `thinkingBudget` for `gemini-2.5-*` models, or `None` otherwise."""
    norm = _normalize_gemini_model_name(model)
    if not norm.startswith("gemini-2.5-"):
        return None
    if norm.startswith("gemini-2.5-pro"):
        # Gemini 2.5 Pro enforces a minimum non-zero thinking budget (128).
        return 128
    # Gemini 2.5 Flash / Flash-Lite support thinkingBudget=0 for fast JSON grounding.
    return 0


def _resolve_thinking_budget_from_env() -> Any:
    raw = os.environ.get("REINWRIGHT_GEMINI_THINKING_BUDGET")
    if raw is None or not raw.strip():
        return _UNSET
    cleaned = raw.strip().lower()
    if cleaned in ("none", "off", "unset"):
        return None
    try:
        return int(cleaned)
    except ValueError:
        return _UNSET


def _resolve_schema_ref(
    ref: str,
    defs: dict[str, Any],
) -> dict[str, Any] | None:
    if ref.startswith("#/$defs/"):
        name = ref[len("#/$defs/") :]
        target = defs.get(name)
        return copy.deepcopy(target) if isinstance(target, dict) else None
    if ref.startswith("#/definitions/"):
        name = ref[len("#/definitions/") :]
        target = defs.get(name)
        return copy.deepcopy(target) if isinstance(target, dict) else None
    return None


def _convert_gemini_schema_node(
    node: Any,
    defs: dict[str, Any],
    *,
    seen_refs: frozenset[str] = frozenset(),
) -> dict[str, Any] | None:
    if not isinstance(node, dict):
        return None

    if "$ref" in node:
        ref = str(node["$ref"])
        if ref in seen_refs:
            return None
        resolved = _resolve_schema_ref(ref, defs)
        if resolved is None:
            return None
        merged = {**resolved, **{k: v for k, v in node.items() if k != "$ref"}}
        return _convert_gemini_schema_node(merged, defs, seen_refs=seen_refs | {ref})

    if "anyOf" in node or "oneOf" in node:
        branches = node.get("anyOf") or node.get("oneOf")
        if not isinstance(branches, list) or not branches:
            return None
        non_null = [
            b for b in branches if not (isinstance(b, dict) and b.get("type") == "null")
        ]
        has_null = len(non_null) < len(branches)
        if len(non_null) != 1:
            return None
        converted = _convert_gemini_schema_node(non_null[0], defs, seen_refs=seen_refs)
        if converted is None:
            return None
        if has_null:
            converted["nullable"] = True
        if isinstance(node.get("description"), str) and "description" not in converted:
            converted["description"] = node["description"]
        return converted

    if "allOf" in node:
        parts = node["allOf"]
        if not isinstance(parts, list) or len(parts) != 1:
            return None
        return _convert_gemini_schema_node(parts[0], defs, seen_refs=seen_refs)

    out: dict[str, Any] = {}
    nullable = bool(node.get("nullable", False))
    raw_type = node.get("type")
    if isinstance(raw_type, list):
        non_null_types = [t for t in raw_type if t != "null"]
        if "null" in raw_type:
            nullable = True
        if len(non_null_types) != 1:
            return None
        raw_type = non_null_types[0]

    if "const" in node and "enum" not in node:
        out["enum"] = [node["const"]]
        if raw_type is None:
            const_val = node["const"]
            if isinstance(const_val, bool):
                raw_type = "boolean"
            elif isinstance(const_val, int):
                raw_type = "integer"
            elif isinstance(const_val, float):
                raw_type = "number"
            elif isinstance(const_val, str):
                raw_type = "string"

    if raw_type is None:
        if "properties" in node:
            raw_type = "object"
        elif "items" in node:
            raw_type = "array"
        elif "enum" in node:
            raw_type = "string"
        else:
            return None

    if raw_type == "null":
        return None

    out["type"] = str(raw_type)
    if nullable:
        out["nullable"] = True

    if isinstance(node.get("description"), str):
        out["description"] = node["description"]

    if "enum" in node and isinstance(node["enum"], list):
        enum_vals = [v for v in node["enum"] if v is not None]
        if len(enum_vals) < len(node["enum"]):
            out["nullable"] = True
        if enum_vals:
            out["enum"] = enum_vals

    if out["type"] == "object":
        raw_props = node.get("properties")
        if not isinstance(raw_props, dict) or not raw_props:
            # Gemini rejects `type: object` schemas with empty/missing `properties`.
            return None
        props: dict[str, Any] = {}
        for prop_name, prop_schema in raw_props.items():
            conv_prop = _convert_gemini_schema_node(prop_schema, defs, seen_refs=seen_refs)
            if conv_prop is None:
                return None
            props[prop_name] = conv_prop
        out["properties"] = props
        if isinstance(node.get("required"), list):
            req = [r for r in node["required"] if r in props]
            if req:
                out["required"] = req
    elif out["type"] == "array":
        raw_items = node.get("items")
        if raw_items is None:
            return None
        conv_items = _convert_gemini_schema_node(raw_items, defs, seen_refs=seen_refs)
        if conv_items is None:
            return None
        out["items"] = conv_items
        for bound_key in ("minItems", "maxItems"):
            if isinstance(node.get(bound_key), int):
                out[bound_key] = node[bound_key]
    elif out["type"] in ("integer", "number"):
        for num_key in ("minimum", "maximum"):
            if isinstance(node.get(num_key), (int, float)):
                out[num_key] = node[num_key]
    elif (
        out["type"] == "string"
        and isinstance(node.get("format"), str)
        and node["format"] in ("date-time", "enum")
    ):
        out["format"] = node["format"]

    for unsupported in _GEMINI_UNSUPPORTED_SCHEMA_KEYS:
        out.pop(unsupported, None)
    return out


def to_gemini_response_schema(json_schema: dict[str, Any]) -> dict[str, Any] | None:
    """Convert a JSON Schema into a Gemini-compatible OpenAPI `responseSchema`, or `None`."""
    if not isinstance(json_schema, dict) or not json_schema:
        return None
    defs: dict[str, Any] = {}
    if isinstance(json_schema.get("$defs"), dict):
        defs.update(json_schema["$defs"])
    if isinstance(json_schema.get("definitions"), dict):
        defs.update(json_schema["definitions"])
    return _convert_gemini_schema_node(json_schema, defs)


def _build_gemini_action_schema() -> dict[str, Any]:
    raw = copy.deepcopy(AgentAction.model_json_schema())
    converted = to_gemini_response_schema(raw)
    if converted is None:  # pragma: no cover
        raise RuntimeError("Failed to convert AgentAction schema for Gemini responseSchema.")
    converted["properties"]["action"] = {
        "type": "string",
        "enum": [a.value for a in ActionType],
    }
    return converted


_GEMINI_ACTION_SCHEMA: dict[str, Any] = _build_gemini_action_schema()
_GEMINI_BATCH_ACTION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "actions": {
            "type": "array",
            "items": _GEMINI_ACTION_SCHEMA,
            "minItems": 1,
        }
    },
    "required": ["actions"],
}


_GEMINI_SCHEMA_ERROR_MARKERS: tuple[str, ...] = (
    "responseschema",
    "response_schema",
    "response schema",
    "generationconfig.responseschema",
    "generation_config.response_schema",
    "invalid schema",
    "schema is invalid",
    "unsupported schema",
    "schema depth",
    "schema nesting",
    "too many states for serving",
    "json_schema",
    "json schema",
)


def _is_response_schema_error(exc: ProviderError) -> bool:
    """Return True only when *exc* indicates a rejected Gemini `responseSchema`."""
    msg = str(exc).lower()
    return any(marker in msg for marker in _GEMINI_SCHEMA_ERROR_MARKERS)


class GeminiProvider(BaseHTTPProvider, AsyncBaseHTTPProvider):
    """Native Google Gemini REST adapter implementing `LLMProvider` and `AsyncLLMProvider`."""

    provider_name = "gemini"

    def __init__(
        self,
        config: ProviderConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        async_transport: httpx.AsyncBaseTransport | None = None,
        max_retries: int | None = None,
        sleep_fn: Any = None,
        async_sleep_fn: Any = None,
        thinking_budget: int | None = _UNSET,
        use_response_schema: bool = True,
    ) -> None:
        api_key = config.api_key or os.environ.get("GEMINI_API_KEY")
        if not api_key:
            raise ProviderError(
                "Gemini API key is missing. Set GEMINI_API_KEY or pass ProviderConfig(api_key=...).",
                provider=self.provider_name,
            )
        model = config.model or DEFAULT_GEMINI_MODEL
        base_url = config.base_url or DEFAULT_GEMINI_BASE_URL
        super().__init__(
            config,
            api_key=api_key,
            model=model,
            base_url=base_url,
            transport=transport,
            async_transport=async_transport,
            max_retries=max_retries,
            sleep_fn=sleep_fn,
            async_sleep_fn=async_sleep_fn,
        )
        if thinking_budget is not _UNSET:
            self._thinking_budget: int | None = (
                int(thinking_budget) if thinking_budget is not None else None
            )
        else:
            env_budget = _resolve_thinking_budget_from_env()
            if env_budget is not _UNSET:
                self._thinking_budget = env_budget
            else:
                self._thinking_budget = _default_thinking_budget(model)
        self._use_response_schema = bool(use_response_schema)

    @property
    def thinking_budget(self) -> int | None:
        """Return the configured Gemini `thinkingBudget`, or `None` when omitted."""
        return self._thinking_budget

    def _build_generate_request(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        response_schema: dict[str, Any] | None = None,
    ) -> tuple[str, dict[str, str], dict[str, Any], dict[str, Any]]:
        parts: list[dict[str, Any]] = [{"text": user_prompt}]
        if screenshot_b64:
            parts.append(
                {
                    "inlineData": {
                        "mimeType": detect_image_media_type(screenshot_b64),
                        "data": screenshot_b64,
                    }
                }
            )

        effective_max_tokens = self.config.max_tokens
        if self._thinking_budget is not None and self._thinking_budget > 0:
            effective_max_tokens = max(
                effective_max_tokens,
                THINKING_MIN_MAX_OUTPUT_TOKENS,
                self._thinking_budget + 1024,
            )

        generation_config: dict[str, Any] = {
            "temperature": self.config.temperature,
            "maxOutputTokens": effective_max_tokens,
            "responseMimeType": "application/json",
        }
        if self._thinking_budget is not None:
            generation_config["thinkingConfig"] = {"thinkingBudget": self._thinking_budget}
        if self._use_response_schema and response_schema is not None:
            generation_config["responseSchema"] = response_schema

        payload: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": parts}],
            "generationConfig": generation_config,
        }
        headers = {
            "x-goog-api-key": self._api_key,
            "Content-Type": "application/json",
        }
        url = f"{self._base_url}/models/{self._model}:generateContent"
        return url, headers, payload, generation_config

    def _parse_generate_response(self, data: dict[str, Any]) -> str:
        usage = data.get("usageMetadata")
        if isinstance(usage, dict):
            raw_prompt_tokens = max(0, int(usage.get("promptTokenCount") or 0))
            cached_tokens = max(0, int(usage.get("cachedContentTokenCount") or 0))
            cached_tokens = min(cached_tokens, raw_prompt_tokens)
            uncached_prompt_tokens = max(0, raw_prompt_tokens - cached_tokens)
            candidates_tokens = max(0, int(usage.get("candidatesTokenCount") or 0))
            thoughts_tokens = max(0, int(usage.get("thoughtsTokenCount") or 0))
            completion_tokens = candidates_tokens + thoughts_tokens
            total_tokens = (
                int(usage["totalTokenCount"])
                if usage.get("totalTokenCount") is not None
                else (raw_prompt_tokens + completion_tokens)
            )
            self._record_usage(
                prompt_tokens=uncached_prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
                cache_read_tokens=cached_tokens,
            )
        else:
            self._clear_last_usage()

        candidates = data.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            raise ProviderError(
                "Gemini API response contained no candidates.",
                provider=self.provider_name,
            )
        content = candidates[0].get("content") if isinstance(candidates[0], dict) else None
        resp_parts = content.get("parts") if isinstance(content, dict) else None
        if not isinstance(resp_parts, list) or not resp_parts:
            raise ProviderError(
                "Gemini API response candidate contained no parts.",
                provider=self.provider_name,
            )

        text_chunks = [
            str(part.get("text", ""))
            for part in resp_parts
            if isinstance(part, dict) and "text" in part and not part.get("thought")
        ]
        if not text_chunks:
            text_chunks = [
                str(part.get("text", ""))
                for part in resp_parts
                if isinstance(part, dict) and "text" in part
            ]
        combined = "".join(text_chunks).strip()
        if not combined:
            raise ProviderError(
                "Gemini API response candidate contained empty text.",
                provider=self.provider_name,
            )
        return combined

    def _generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        response_schema: dict[str, Any] | None = None,
    ) -> str:
        url, headers, payload, generation_config = self._build_generate_request(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            screenshot_b64=screenshot_b64,
            response_schema=response_schema,
        )
        try:
            data = self._post_json(url, headers=headers, payload=payload)
        except ProviderError as exc:
            if (
                exc.status_code in (400, 422)
                and "responseSchema" in generation_config
                and _is_response_schema_error(exc)
            ):
                fallback_gen = dict(generation_config)
                fallback_gen.pop("responseSchema", None)
                fallback_payload = dict(payload)
                fallback_payload["generationConfig"] = fallback_gen
                data = self._post_json(url, headers=headers, payload=fallback_payload)
            else:
                raise
        return self._parse_generate_response(data)

    async def _agenerate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        response_schema: dict[str, Any] | None = None,
    ) -> str:
        url, headers, payload, generation_config = self._build_generate_request(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            screenshot_b64=screenshot_b64,
            response_schema=response_schema,
        )
        try:
            data = await self._apost_json(url, headers=headers, payload=payload)
        except ProviderError as exc:
            if (
                exc.status_code in (400, 422)
                and "responseSchema" in generation_config
                and _is_response_schema_error(exc)
            ):
                fallback_gen = dict(generation_config)
                fallback_gen.pop("responseSchema", None)
                fallback_payload = dict(payload)
                fallback_payload["generationConfig"] = fallback_gen
                data = await self._apost_json(url, headers=headers, payload=fallback_payload)
            else:
                raise
        return self._parse_generate_response(data)

    def decide_action(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
    ) -> AgentAction:
        user_prompt = build_action_user_prompt(
            goal=goal,
            snapshot=snapshot,
            history=history,
            context=context,
        )
        raw_text = self._generate_json(
            system_prompt=build_action_system_prompt(snapshot, batch=False),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            response_schema=_GEMINI_ACTION_SCHEMA,
        )
        return parse_agent_action(raw_text, provider=self.provider_name, secret=self._api_key)

    async def adecide_action(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
    ) -> AgentAction:
        user_prompt = build_action_user_prompt(
            goal=goal,
            snapshot=snapshot,
            history=history,
            context=context,
        )
        raw_text = await self._agenerate_json(
            system_prompt=build_action_system_prompt(snapshot, batch=False),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            response_schema=_GEMINI_ACTION_SCHEMA,
        )
        return parse_agent_action(raw_text, provider=self.provider_name, secret=self._api_key)

    def decide_actions(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
        max_actions: int = 4,
    ) -> list[AgentAction]:
        user_prompt = build_batch_action_user_prompt(
            goal=goal,
            snapshot=snapshot,
            history=history,
            context=context,
            max_actions=max_actions,
        )
        raw_text = self._generate_json(
            system_prompt=build_action_system_prompt(snapshot, batch=True),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            response_schema=_GEMINI_BATCH_ACTION_SCHEMA,
        )
        return parse_agent_actions(
            raw_text,
            provider=self.provider_name,
            secret=self._api_key,
            max_actions=max_actions,
        )

    async def adecide_actions(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
        max_actions: int = 4,
    ) -> list[AgentAction]:
        user_prompt = build_batch_action_user_prompt(
            goal=goal,
            snapshot=snapshot,
            history=history,
            context=context,
            max_actions=max_actions,
        )
        raw_text = await self._agenerate_json(
            system_prompt=build_action_system_prompt(snapshot, batch=True),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            response_schema=_GEMINI_BATCH_ACTION_SCHEMA,
        )
        return parse_agent_actions(
            raw_text,
            provider=self.provider_name,
            secret=self._api_key,
            max_actions=max_actions,
        )

    def extract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool = True,
    ) -> Any:
        user_prompt = build_extract_user_prompt(
            prompt=prompt,
            json_schema=json_schema,
            snapshot=snapshot,
        )
        raw_text = self._generate_json(
            system_prompt=EXTRACT_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            screenshot_b64=select_extract_screenshot_b64(
                snapshot,
                include_screenshot=include_screenshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            response_schema=to_gemini_response_schema(json_schema),
        )
        return parse_json_payload(raw_text, provider=self.provider_name, secret=self._api_key)

    async def aextract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool = True,
    ) -> Any:
        user_prompt = build_extract_user_prompt(
            prompt=prompt,
            json_schema=json_schema,
            snapshot=snapshot,
        )
        raw_text = await self._agenerate_json(
            system_prompt=EXTRACT_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            screenshot_b64=select_extract_screenshot_b64(
                snapshot,
                include_screenshot=include_screenshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            response_schema=to_gemini_response_schema(json_schema),
        )
        return parse_json_payload(raw_text, provider=self.provider_name, secret=self._api_key)
