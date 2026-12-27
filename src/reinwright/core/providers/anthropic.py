"""Native Anthropic Claude Messages API vision + JSON provider using `httpx`."""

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

DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-4-6"
DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com/v1"
ANTHROPIC_API_VERSION = "2023-06-01"


def _build_action_tool_schema() -> dict[str, Any]:
    """Build an Anthropic-compatible tool input schema for `AgentAction` without `$defs`."""
    schema = copy.deepcopy(AgentAction.model_json_schema())
    schema.pop("$defs", None)
    properties = dict(schema.get("properties", {}))
    properties["action"] = {
        "type": "string",
        "enum": [action.value for action in ActionType],
        "description": "Primitive browser action to execute.",
    }
    field_descriptions = {
        "mark_id": "Set-of-Mark integer ID from the grounded element list.",
        "text": "Text to fill/type, or option label/value for select.",
        "direction": "Scroll direction: 'down', 'up', 'left', or 'right'.",
        "amount": "Scroll distance in CSS pixels (typically 400 to 600, e.g. 500; NOT line/wheel-tick count).",
        "reason": "Brief 1-sentence explanation of why this action was chosen.",
    }
    for field_name, desc in field_descriptions.items():
        if isinstance(properties.get(field_name), dict):
            prop = dict(properties[field_name])
            prop["description"] = desc
            properties[field_name] = prop
    schema["properties"] = properties
    schema["type"] = "object"
    schema["additionalProperties"] = False
    return schema


_ACTION_TOOL_SCHEMA = _build_action_tool_schema()
_BATCH_ACTION_TOOL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "actions": {
            "type": "array",
            "items": _ACTION_TOOL_SCHEMA,
            "minItems": 1,
        }
    },
    "required": ["actions"],
    "additionalProperties": False,
}


def _normalize_tool_schema(json_schema: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Ensure `input_schema` has root `type: 'object'`, wrapping non-object schemas."""
    if json_schema.get("type") == "object":
        return copy.deepcopy(json_schema), False

    inner = copy.deepcopy(json_schema)
    defs = inner.pop("$defs", None)
    legacy_defs = inner.pop("definitions", None)
    wrapper: dict[str, Any] = {
        "type": "object",
        "properties": {"value": inner},
        "required": ["value"],
        "additionalProperties": False,
    }
    if defs is not None:
        wrapper["$defs"] = defs
    if legacy_defs is not None:
        wrapper["definitions"] = legacy_defs
    return wrapper, True


class AnthropicProvider(BaseHTTPProvider, AsyncBaseHTTPProvider):
    """Native Anthropic Messages REST adapter implementing `LLMProvider` and `AsyncLLMProvider`."""

    provider_name = "anthropic"

    def __init__(
        self,
        config: ProviderConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        async_transport: httpx.AsyncBaseTransport | None = None,
        max_retries: int | None = None,
        sleep_fn: Any = None,
        async_sleep_fn: Any = None,
    ) -> None:
        api_key = config.api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            raise ProviderError(
                "Anthropic API key is missing. Set ANTHROPIC_API_KEY or pass ProviderConfig(api_key=...).",
                provider=self.provider_name,
            )
        model = config.model or DEFAULT_ANTHROPIC_MODEL
        base_url = config.base_url or DEFAULT_ANTHROPIC_BASE_URL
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

    def _build_messages_request(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: dict[str, Any] | None = None,
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        content_blocks: list[dict[str, Any]] = []
        if screenshot_b64:
            content_blocks.append(
                {
                    "type": "image",
                    "source": {
                        "type": "base64",
                        "media_type": detect_image_media_type(screenshot_b64),
                        "data": screenshot_b64,
                    },
                }
            )
        content_blocks.append({"type": "text", "text": user_prompt})

        system_value: str | list[dict[str, Any]]
        if self.config.prompt_caching:
            system_value = [
                {
                    "type": "text",
                    "text": system_prompt,
                    "cache_control": {"type": "ephemeral"},
                }
            ]
        else:
            system_value = system_prompt

        payload: dict[str, Any] = {
            "model": self._model,
            "max_tokens": self.config.max_tokens,
            "temperature": self.config.temperature,
            "system": system_value,
            "messages": [{"role": "user", "content": content_blocks}],
        }
        if tools is not None:
            if self.config.prompt_caching and tools:
                cached_tools = [dict(tool) for tool in tools]
                cached_tools[-1]["cache_control"] = {"type": "ephemeral"}
                payload["tools"] = cached_tools
            else:
                payload["tools"] = tools
        if tool_choice is not None:
            payload["tool_choice"] = tool_choice
        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": ANTHROPIC_API_VERSION,
            "Content-Type": "application/json",
        }
        url = f"{self._base_url}/messages"
        return url, headers, payload

    def _parse_messages_response(self, data: dict[str, Any]) -> Any:
        usage = data.get("usage")
        if isinstance(usage, dict):
            self._record_usage(
                prompt_tokens=int(usage.get("input_tokens") or 0),
                completion_tokens=int(usage.get("output_tokens") or 0),
                cache_creation_tokens=int(usage.get("cache_creation_input_tokens") or 0),
                cache_read_tokens=int(usage.get("cache_read_input_tokens") or 0),
            )
        else:
            self._clear_last_usage()

        blocks = data.get("content")
        if not isinstance(blocks, list) or not blocks:
            raise ProviderError(
                "Anthropic API response contained no content blocks.",
                provider=self.provider_name,
            )

        # Support structured tool_use blocks if returned, otherwise join text blocks.
        for block in blocks:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                return block.get("input")

        text_parts = [
            str(block.get("text", ""))
            for block in blocks
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        combined = "".join(text_parts).strip()
        if not combined:
            raise ProviderError(
                "Anthropic API response contained no text output.",
                provider=self.provider_name,
            )
        return combined

    def _messages_request(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: dict[str, Any] | None = None,
    ) -> Any:
        url, headers, payload = self._build_messages_request(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            screenshot_b64=screenshot_b64,
            tools=tools,
            tool_choice=tool_choice,
        )
        data = self._post_json(url, headers=headers, payload=payload)
        return self._parse_messages_response(data)

    async def _amessages_request(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: dict[str, Any] | None = None,
    ) -> Any:
        url, headers, payload = self._build_messages_request(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            screenshot_b64=screenshot_b64,
            tools=tools,
            tool_choice=tool_choice,
        )
        data = await self._apost_json(url, headers=headers, payload=payload)
        return self._parse_messages_response(data)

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
        raw = self._messages_request(
            system_prompt=build_action_system_prompt(snapshot, batch=False),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            tools=[
                {
                    "name": "reinwright_action",
                    "description": "Propose the next single browser UI action toward the goal.",
                    "input_schema": _ACTION_TOOL_SCHEMA,
                }
            ],
            tool_choice={"type": "tool", "name": "reinwright_action"},
        )
        return parse_agent_action(raw, provider=self.provider_name, secret=self._api_key)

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
        raw = await self._amessages_request(
            system_prompt=build_action_system_prompt(snapshot, batch=False),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            tools=[
                {
                    "name": "reinwright_action",
                    "description": "Propose the next single browser UI action toward the goal.",
                    "input_schema": _ACTION_TOOL_SCHEMA,
                }
            ],
            tool_choice={"type": "tool", "name": "reinwright_action"},
        )
        return parse_agent_action(raw, provider=self.provider_name, secret=self._api_key)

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
        raw = self._messages_request(
            system_prompt=build_action_system_prompt(snapshot, batch=True),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            tools=[
                {
                    "name": "reinwright_actions",
                    "description": "Propose a sequence of same-page browser UI actions.",
                    "input_schema": _BATCH_ACTION_TOOL_SCHEMA,
                }
            ],
            tool_choice={"type": "tool", "name": "reinwright_actions"},
        )
        return parse_agent_actions(
            raw,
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
        raw = await self._amessages_request(
            system_prompt=build_action_system_prompt(snapshot, batch=True),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            tools=[
                {
                    "name": "reinwright_actions",
                    "description": "Propose a sequence of same-page browser UI actions.",
                    "input_schema": _BATCH_ACTION_TOOL_SCHEMA,
                }
            ],
            tool_choice={"type": "tool", "name": "reinwright_actions"},
        )
        return parse_agent_actions(
            raw,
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
        tool_schema, wrapped = _normalize_tool_schema(json_schema)
        raw = self._messages_request(
            system_prompt=EXTRACT_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            screenshot_b64=select_extract_screenshot_b64(
                snapshot,
                include_screenshot=include_screenshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            tools=[
                {
                    "name": "reinwright_extract",
                    "description": "Return structured data extracted from the current page.",
                    "input_schema": tool_schema,
                }
            ],
            tool_choice={"type": "tool", "name": "reinwright_extract"},
        )
        parsed = (
            parse_json_payload(raw, provider=self.provider_name, secret=self._api_key)
            if isinstance(raw, str)
            else raw
        )
        if wrapped and isinstance(parsed, dict) and "value" in parsed:
            return parsed["value"]
        return parsed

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
        tool_schema, wrapped = _normalize_tool_schema(json_schema)
        raw = await self._amessages_request(
            system_prompt=EXTRACT_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            screenshot_b64=select_extract_screenshot_b64(
                snapshot,
                include_screenshot=include_screenshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            tools=[
                {
                    "name": "reinwright_extract",
                    "description": "Return structured data extracted from the current page.",
                    "input_schema": tool_schema,
                }
            ],
            tool_choice={"type": "tool", "name": "reinwright_extract"},
        )
        parsed = (
            parse_json_payload(raw, provider=self.provider_name, secret=self._api_key)
            if isinstance(raw, str)
            else raw
        )
        if wrapped and isinstance(parsed, dict) and "value" in parsed:
            return parsed["value"]
        return parsed
