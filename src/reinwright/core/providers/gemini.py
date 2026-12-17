"""Native Google Gemini `generateContent` REST vision + JSON provider using `httpx`."""

from __future__ import annotations

import os
from collections.abc import Sequence
from typing import Any

import httpx

from reinwright.core.providers.base import (
    ACTION_SYSTEM_PROMPT,
    BATCH_ACTION_SYSTEM_PROMPT,
    EXTRACT_SYSTEM_PROMPT,
    BaseHTTPProvider,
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

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"


class GeminiProvider(BaseHTTPProvider):
    """Native Google Gemini REST adapter implementing `LLMProvider`."""

    provider_name = "gemini"

    def __init__(
        self,
        config: ProviderConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        max_retries: int | None = None,
        sleep_fn: Any = None,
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
            max_retries=max_retries,
            sleep_fn=sleep_fn,
        )

    def _generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
    ) -> str:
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

        payload: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": parts}],
            "generationConfig": {
                "temperature": self.config.temperature,
                "maxOutputTokens": self.config.max_tokens,
                "responseMimeType": "application/json",
            },
        }
        headers = {
            "x-goog-api-key": self._api_key,
            "Content-Type": "application/json",
        }
        url = f"{self._base_url}/models/{self._model}:generateContent"
        data = self._post_json(url, headers=headers, payload=payload)

        usage = data.get("usageMetadata")
        if isinstance(usage, dict):
            self._record_usage(
                prompt_tokens=int(usage.get("promptTokenCount") or 0),
                completion_tokens=int(usage.get("candidatesTokenCount") or 0),
                total_tokens=(
                    int(usage["totalTokenCount"])
                    if usage.get("totalTokenCount") is not None
                    else None
                ),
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
            if isinstance(part, dict) and "text" in part
        ]
        combined = "".join(text_chunks).strip()
        if not combined:
            raise ProviderError(
                "Gemini API response candidate contained empty text.",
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
        raw_text = self._generate_json(
            system_prompt=ACTION_SYSTEM_PROMPT,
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
        raw_text = self._generate_json(
            system_prompt=BATCH_ACTION_SYSTEM_PROMPT,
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
        )
        return parse_json_payload(raw_text, provider=self.provider_name, secret=self._api_key)
