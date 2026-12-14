"""Native local Ollama `/api/chat` vision + JSON provider using `httpx`."""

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

DEFAULT_OLLAMA_MODEL = "llama3.2-vision"
DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434"


class OllamaProvider(BaseHTTPProvider):
    """Local Ollama REST adapter implementing `LLMProvider` (zero API key required)."""

    provider_name = "ollama"

    def __init__(
        self,
        config: ProviderConfig,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        model = config.model or DEFAULT_OLLAMA_MODEL
        raw_base = (
            config.base_url or os.environ.get("OLLAMA_HOST") or DEFAULT_OLLAMA_BASE_URL
        ).strip()
        if raw_base and "://" not in raw_base:
            raw_base = f"http://{raw_base}"
        base_url = raw_base or DEFAULT_OLLAMA_BASE_URL
        super().__init__(
            config,
            api_key="",
            model=model,
            base_url=base_url,
            transport=transport,
        )

    def _chat_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
    ) -> Any:
        user_message: dict[str, Any] = {
            "role": "user",
            "content": user_prompt,
        }
        if screenshot_b64:
            user_message["images"] = [screenshot_b64]

        payload: dict[str, Any] = {
            "model": self._model,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": self.config.temperature,
                "num_predict": self.config.max_tokens,
            },
            "messages": [
                {"role": "system", "content": system_prompt},
                user_message,
            ],
        }
        headers = {"Content-Type": "application/json"}
        data = self._post_json(
            f"{self._base_url}/api/chat",
            headers=headers,
            payload=payload,
        )

        prompt_tokens = data.get("prompt_eval_count")
        completion_tokens = data.get("eval_count")
        if prompt_tokens is not None or completion_tokens is not None:
            self._record_usage(
                prompt_tokens=int(prompt_tokens or 0),
                completion_tokens=int(completion_tokens or 0),
                cost_usd=0.0,
            )
        else:
            self._clear_last_usage()

        message = data.get("message")
        if not isinstance(message, dict):
            raise ProviderError(
                "Ollama API response contained no message object.",
                provider=self.provider_name,
            )
        content = message.get("content")
        if isinstance(content, dict):
            return content
        if isinstance(content, str) and content.strip():
            return content

        raise ProviderError(
            "Ollama API response message had empty content.",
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
        raw = self._chat_json(
            system_prompt=ACTION_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(snapshot),
        )
        return parse_agent_action(raw, provider=self.provider_name)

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
        raw = self._chat_json(
            system_prompt=EXTRACT_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            screenshot_b64=select_extract_screenshot_b64(
                snapshot,
                include_screenshot=include_screenshot,
            ),
        )
        if isinstance(raw, str):
            return parse_json_payload(raw, provider=self.provider_name)
        return raw
