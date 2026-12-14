"""Native Anthropic Claude Messages API vision + JSON provider using `httpx`."""

from __future__ import annotations

import os
from collections.abc import Sequence
from typing import Any

import httpx

from reinwright.core.providers.base import (
    ACTION_SYSTEM_PROMPT,
    EXTRACT_SYSTEM_PROMPT,
    BaseHTTPProvider,
    build_action_user_prompt,
    build_extract_user_prompt,
    parse_agent_action,
    parse_json_payload,
    select_action_screenshot_b64,
    select_extract_screenshot_b64,
)
from reinwright.exceptions import ProviderError
from reinwright.types import AgentAction, PageSnapshot, ProviderConfig, StepRecord

DEFAULT_ANTHROPIC_MODEL = "claude-3-5-sonnet-latest"
DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com/v1"
ANTHROPIC_API_VERSION = "2023-06-01"


class AnthropicProvider(BaseHTTPProvider):
    """Native Anthropic Messages REST adapter implementing `LLMProvider`."""

    provider_name = "anthropic"

    def __init__(
        self,
        config: ProviderConfig,
        *,
        transport: httpx.BaseTransport | None = None,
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
        )

    def _messages_request(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
    ) -> Any:
        content_blocks: list[dict[str, Any]] = []
        if screenshot_b64:
            content_blocks.append(
                {
                    "type": "image",
                    "source": {
                        "type": "base64",
                        "media_type": "image/png",
                        "data": screenshot_b64,
                    },
                }
            )
        content_blocks.append({"type": "text", "text": user_prompt})

        payload: dict[str, Any] = {
            "model": self._model,
            "max_tokens": self.config.max_tokens,
            "temperature": self.config.temperature,
            "system": system_prompt,
            "messages": [{"role": "user", "content": content_blocks}],
        }
        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": ANTHROPIC_API_VERSION,
            "Content-Type": "application/json",
        }
        data = self._post_json(
            f"{self._base_url}/messages",
            headers=headers,
            payload=payload,
        )

        usage = data.get("usage")
        if isinstance(usage, dict):
            self._record_usage(
                prompt_tokens=int(usage.get("input_tokens") or 0),
                completion_tokens=int(usage.get("output_tokens") or 0),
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
            system_prompt=ACTION_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(snapshot),
        )
        return parse_agent_action(raw, provider=self.provider_name, secret=self._api_key)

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
        raw = self._messages_request(
            system_prompt=EXTRACT_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            screenshot_b64=select_extract_screenshot_b64(
                snapshot,
                include_screenshot=include_screenshot,
            ),
        )
        if isinstance(raw, str):
            return parse_json_payload(raw, provider=self.provider_name, secret=self._api_key)
        return raw
