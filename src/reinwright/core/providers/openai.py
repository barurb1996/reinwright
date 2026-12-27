"""Native OpenAI Chat Completions vision + Structured Outputs provider using `httpx`."""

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

DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
REASONING_MIN_MAX_COMPLETION_TOKENS = 4096

_OPENAI_STRICT_UNSUPPORTED_KEYS = (
    "$schema",
    "$defs",
    "definitions",
    "default",
    "examples",
    "minLength",
    "maxLength",
    "pattern",
    "format",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minProperties",
    "maxProperties",
    "propertyNames",
    "patternProperties",
)


def _is_reasoning_or_gpt5_model(model: str) -> bool:
    """Return True for OpenAI reasoning (`o1*`, `o3*`, `o4*`) and `gpt-5*` models."""
    normalized = model.strip().lower()
    if "/" in normalized:
        normalized = normalized.rsplit("/", 1)[-1]
    return normalized.startswith(("o1", "o3", "o4", "gpt-5"))


def _make_nullable_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Ensure *schema* accepts ``null`` for OpenAI strict mode optional properties."""
    node = dict(schema)
    node_type = node.get("type")
    if isinstance(node_type, str):
        if node_type != "null":
            node["type"] = [node_type, "null"]
        return node
    if isinstance(node_type, list):
        if "null" not in node_type:
            node["type"] = [*node_type, "null"]
        return node
    any_of = node.get("anyOf")
    if isinstance(any_of, list):
        if not any(isinstance(b, dict) and b.get("type") == "null" for b in any_of):
            node["anyOf"] = [*any_of, {"type": "null"}]
        return node
    return {"anyOf": [node, {"type": "null"}]}


def _convert_openai_strict_node(
    node: Any,
    defs: dict[str, Any],
    *,
    seen_refs: frozenset[str] = frozenset(),
) -> dict[str, Any] | None:
    """Recursively convert a JSON Schema node into an OpenAI strict-mode subset."""
    if not isinstance(node, dict):
        return None

    ref = node.get("$ref")
    if isinstance(ref, str):
        if ref in seen_refs:
            return None
        target_name = ref.rsplit("/", 1)[-1]
        target = defs.get(target_name)
        if not isinstance(target, dict):
            return None
        merged = {k: v for k, v in node.items() if k != "$ref"}
        resolved = {**target, **merged}
        return _convert_openai_strict_node(resolved, defs, seen_refs=seen_refs | {ref})

    for union_key in ("anyOf", "oneOf"):
        branches = node.get(union_key)
        if isinstance(branches, list) and branches:
            non_null: list[dict[str, Any]] = []
            has_null = False
            for branch in branches:
                if isinstance(branch, dict) and branch.get("type") == "null":
                    has_null = True
                    continue
                converted_branch = _convert_openai_strict_node(branch, defs, seen_refs=seen_refs)
                if converted_branch is None:
                    return None
                non_null.append(converted_branch)
            if not non_null:
                return {"type": "null"}
            if len(non_null) == 1:
                result = dict(non_null[0])
                if isinstance(node.get("description"), str) and "description" not in result:
                    result["description"] = node["description"]
                return _make_nullable_schema(result) if has_null else result
            out_union: dict[str, Any] = {"anyOf": non_null}
            if has_null:
                out_union["anyOf"].append({"type": "null"})
            if isinstance(node.get("description"), str):
                out_union["description"] = node["description"]
            return out_union

    raw_type = node.get("type")
    nullable = False
    if isinstance(raw_type, list):
        non_null_types = [t for t in raw_type if t != "null"]
        nullable = "null" in raw_type
        if len(non_null_types) != 1:
            return None
        primary_type = non_null_types[0]
    elif isinstance(raw_type, str):
        primary_type = raw_type
    elif "properties" in node:
        primary_type = "object"
    elif "items" in node:
        primary_type = "array"
    elif "enum" in node:
        primary_type = "string"
    else:
        return None

    out: dict[str, Any] = {"type": primary_type}
    if isinstance(node.get("description"), str):
        out["description"] = node["description"]

    if "enum" in node and isinstance(node["enum"], list):
        enum_vals = [v for v in node["enum"] if v is not None]
        if len(enum_vals) < len(node["enum"]):
            nullable = True
        if enum_vals:
            out["enum"] = enum_vals

    if primary_type == "object":
        raw_props = node.get("properties")
        if not isinstance(raw_props, dict) or not raw_props:
            return None
        orig_required = (
            set(node["required"]) if isinstance(node.get("required"), list) else set()
        )
        props: dict[str, Any] = {}
        for prop_name, prop_schema in raw_props.items():
            conv_prop = _convert_openai_strict_node(prop_schema, defs, seen_refs=seen_refs)
            if conv_prop is None:
                return None
            if prop_name not in orig_required:
                conv_prop = _make_nullable_schema(conv_prop)
            props[prop_name] = conv_prop
        out["properties"] = props
        out["required"] = list(props.keys())
        out["additionalProperties"] = False
    elif primary_type == "array":
        raw_items = node.get("items")
        if raw_items is None:
            return None
        conv_items = _convert_openai_strict_node(raw_items, defs, seen_refs=seen_refs)
        if conv_items is None:
            return None
        out["items"] = conv_items

    for unsupported in _OPENAI_STRICT_UNSUPPORTED_KEYS:
        out.pop(unsupported, None)

    return _make_nullable_schema(out) if nullable else out


def to_openai_json_schema(json_schema: dict[str, Any]) -> dict[str, Any] | None:
    """Convert a JSON Schema to OpenAI Structured Outputs strict schema, or ``None``."""
    if not isinstance(json_schema, dict) or not json_schema:
        return None
    defs: dict[str, Any] = {}
    if isinstance(json_schema.get("$defs"), dict):
        defs.update(json_schema["$defs"])
    if isinstance(json_schema.get("definitions"), dict):
        defs.update(json_schema["definitions"])
    converted = _convert_openai_strict_node(json_schema, defs)
    if converted is None or converted.get("type") != "object":
        return None
    return converted


def _build_openai_action_schema() -> dict[str, Any]:
    raw = copy.deepcopy(AgentAction.model_json_schema())
    converted = to_openai_json_schema(raw)
    if converted is None:  # pragma: no cover
        raise RuntimeError("Failed to convert AgentAction schema for OpenAI json_schema.")
    converted["properties"]["action"] = {
        "type": "string",
        "enum": [a.value for a in ActionType],
    }
    return converted


_OPENAI_ACTION_SCHEMA: dict[str, Any] = _build_openai_action_schema()
_OPENAI_BATCH_ACTION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "actions": {
            "type": "array",
            "items": _OPENAI_ACTION_SCHEMA,
        }
    },
    "required": ["actions"],
    "additionalProperties": False,
}


_OPENAI_SCHEMA_ERROR_MARKERS: tuple[str, ...] = (
    "response_format",
    "json_schema",
    "json schema",
    "structured output",
    "structured_output",
    "invalid schema",
    "schema is invalid",
    "unsupported schema",
    "schema validation",
    "strict mode",
    "additionalproperties",
)


def _is_schema_format_error(exc: ProviderError) -> bool:
    """Return True only when *exc* indicates a rejected `response_format` / `json_schema`."""
    msg = str(exc).lower()
    return any(marker in msg for marker in _OPENAI_SCHEMA_ERROR_MARKERS)


class OpenAIProvider(BaseHTTPProvider, AsyncBaseHTTPProvider):
    """Native OpenAI REST adapter implementing `LLMProvider` and `AsyncLLMProvider`."""

    provider_name = "openai"

    def __init__(
        self,
        config: ProviderConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        async_transport: httpx.AsyncBaseTransport | None = None,
        max_retries: int | None = None,
        sleep_fn: Any = None,
        async_sleep_fn: Any = None,
        use_json_schema: bool = True,
    ) -> None:
        api_key = config.api_key or os.environ.get("OPENAI_API_KEY")
        if not api_key:
            raise ProviderError(
                "OpenAI API key is missing. Set OPENAI_API_KEY or pass ProviderConfig(api_key=...).",
                provider=self.provider_name,
            )
        model = config.model or DEFAULT_OPENAI_MODEL
        base_url = config.base_url or DEFAULT_OPENAI_BASE_URL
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
        self._use_json_schema = bool(use_json_schema)

    def _build_chat_request(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        response_schema: dict[str, Any] | None = None,
        schema_name: str = "reinwright_response",
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        user_content: list[dict[str, Any]] = [{"type": "text", "text": user_prompt}]
        if screenshot_b64:
            media_type = detect_image_media_type(screenshot_b64)
            user_content.append(
                {
                    "type": "image_url",
                    "image_url": {"url": f"data:{media_type};base64,{screenshot_b64}"},
                }
            )

        if self._use_json_schema and response_schema is not None:
            response_format: dict[str, Any] = {
                "type": "json_schema",
                "json_schema": {
                    "name": schema_name,
                    "strict": True,
                    "schema": response_schema,
                },
            }
        else:
            response_format = {"type": "json_object"}

        payload: dict[str, Any] = {
            "model": self._model,
            "response_format": response_format,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ],
        }
        if _is_reasoning_or_gpt5_model(self._model):
            payload["max_completion_tokens"] = max(
                self.config.max_tokens,
                REASONING_MIN_MAX_COMPLETION_TOKENS,
            )
        else:
            payload["temperature"] = self.config.temperature
            payload["max_tokens"] = self.config.max_tokens
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        url = f"{self._base_url}/chat/completions"
        return url, headers, payload

    def _parse_chat_response(self, data: dict[str, Any]) -> str:
        usage = data.get("usage")
        if isinstance(usage, dict):
            raw_prompt_tokens = int(usage.get("prompt_tokens") or 0)
            completion_tokens = int(usage.get("completion_tokens") or 0)
            prompt_details = usage.get("prompt_tokens_details")
            cached_tokens = (
                int(prompt_details.get("cached_tokens") or 0)
                if isinstance(prompt_details, dict)
                else 0
            )
            cached_tokens = max(0, min(cached_tokens, raw_prompt_tokens))
            uncached_prompt_tokens = max(0, raw_prompt_tokens - cached_tokens)
            total_tokens = (
                int(usage["total_tokens"])
                if usage.get("total_tokens") is not None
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

        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ProviderError(
                "OpenAI API response contained no choices.",
                provider=self.provider_name,
            )
        message = choices[0].get("message") if isinstance(choices[0], dict) else None
        content = message.get("content") if isinstance(message, dict) else None

        if isinstance(content, str):
            return content
        if isinstance(content, list):
            parts = [
                str(block.get("text", ""))
                for block in content
                if isinstance(block, dict) and block.get("type") == "text"
            ]
            combined = "".join(parts).strip()
            if combined:
                return combined

        raise ProviderError(
            "OpenAI API response message had empty content.",
            provider=self.provider_name,
        )

    def _chat_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        response_schema: dict[str, Any] | None = None,
        schema_name: str = "reinwright_response",
    ) -> str:
        url, headers, payload = self._build_chat_request(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            screenshot_b64=screenshot_b64,
            response_schema=response_schema,
            schema_name=schema_name,
        )
        try:
            data = self._post_json(url, headers=headers, payload=payload)
        except ProviderError as exc:
            if (
                exc.status_code in (400, 422)
                and payload["response_format"].get("type") == "json_schema"
                and _is_schema_format_error(exc)
            ):
                fallback_payload = dict(payload)
                fallback_payload["response_format"] = {"type": "json_object"}
                data = self._post_json(url, headers=headers, payload=fallback_payload)
            else:
                raise
        return self._parse_chat_response(data)

    async def _achat_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        response_schema: dict[str, Any] | None = None,
        schema_name: str = "reinwright_response",
    ) -> str:
        url, headers, payload = self._build_chat_request(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            screenshot_b64=screenshot_b64,
            response_schema=response_schema,
            schema_name=schema_name,
        )
        try:
            data = await self._apost_json(url, headers=headers, payload=payload)
        except ProviderError as exc:
            if (
                exc.status_code in (400, 422)
                and payload["response_format"].get("type") == "json_schema"
                and _is_schema_format_error(exc)
            ):
                fallback_payload = dict(payload)
                fallback_payload["response_format"] = {"type": "json_object"}
                data = await self._apost_json(url, headers=headers, payload=fallback_payload)
            else:
                raise
        return self._parse_chat_response(data)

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
        raw_text = self._chat_json(
            system_prompt=build_action_system_prompt(snapshot, batch=False),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            response_schema=_OPENAI_ACTION_SCHEMA,
            schema_name="agent_action",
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
        raw_text = await self._achat_json(
            system_prompt=build_action_system_prompt(snapshot, batch=False),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            response_schema=_OPENAI_ACTION_SCHEMA,
            schema_name="agent_action",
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
        raw_text = self._chat_json(
            system_prompt=build_action_system_prompt(snapshot, batch=True),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            response_schema=_OPENAI_BATCH_ACTION_SCHEMA,
            schema_name="agent_action_batch",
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
        raw_text = await self._achat_json(
            system_prompt=build_action_system_prompt(snapshot, batch=True),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            response_schema=_OPENAI_BATCH_ACTION_SCHEMA,
            schema_name="agent_action_batch",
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
        raw_text = self._chat_json(
            system_prompt=EXTRACT_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            screenshot_b64=select_extract_screenshot_b64(
                snapshot,
                include_screenshot=include_screenshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            response_schema=to_openai_json_schema(json_schema),
            schema_name="extracted_data",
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
        raw_text = await self._achat_json(
            system_prompt=EXTRACT_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            screenshot_b64=select_extract_screenshot_b64(
                snapshot,
                include_screenshot=include_screenshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            response_schema=to_openai_json_schema(json_schema),
            schema_name="extracted_data",
        )
        return parse_json_payload(raw_text, provider=self.provider_name, secret=self._api_key)
