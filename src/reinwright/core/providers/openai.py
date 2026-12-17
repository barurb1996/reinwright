"""Native OpenAI Chat Completions vision + JSON provider using `httpx`."""

from __future__ import annotations

import os
from collections.abc import Sequence
from typing import Any

import httpx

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
from reinwright.types import AgentAction, PageSnapshot, ProviderConfig, StepRecord

DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"


def _is_reasoning_or_gpt5_model(model: str) -> bool:
    """Return True for OpenAI reasoning (`o1*`, `o3*`, `o4*`) and `gpt-5*` models."""
    normalized = model.strip().lower()
    if "/" in normalized:
        normalized = normalized.rsplit("/", 1)[-1]
    return normalized.startswith(("o1", "o3", "o4", "gpt-5"))


class OpenAIProvider(BaseHTTPProvider):
    """Native OpenAI REST adapter implementing `LLMProvider`."""

    provider_name = "openai"

    def __init__(
        self,
        config: ProviderConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        max_retries: int | None = None,
        sleep_fn: Any = None,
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
            max_retries=max_retries,
            sleep_fn=sleep_fn,
        )

    def _chat_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
    ) -> str:
        user_content: list[dict[str, Any]] = [{"type": "text", "text": user_prompt}]
        if screenshot_b64:
            media_type = detect_image_media_type(screenshot_b64)
            user_content.append(
                {
                    "type": "image_url",
                    "image_url": {"url": f"data:{media_type};base64,{screenshot_b64}"},
                }
            )

        payload: dict[str, Any] = {
            "model": self._model,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ],
        }
        if _is_reasoning_or_gpt5_model(self._model):
            payload["max_completion_tokens"] = self.config.max_tokens
        else:
            payload["temperature"] = self.config.temperature
            payload["max_tokens"] = self.config.max_tokens
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        data = self._post_json(
            f"{self._base_url}/chat/completions",
            headers=headers,
            payload=payload,
        )

        usage = data.get("usage")
        if isinstance(usage, dict):
            self._record_usage(
                prompt_tokens=int(usage.get("prompt_tokens") or 0),
                completion_tokens=int(usage.get("completion_tokens") or 0),
                total_tokens=(
                    int(usage["total_tokens"]) if usage.get("total_tokens") is not None else None
                ),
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
        )
        return parse_json_payload(raw_text, provider=self.provider_name, secret=self._api_key)
