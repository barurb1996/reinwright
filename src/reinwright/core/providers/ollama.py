"""Native local Ollama `/api/chat` vision + structured JSON provider using `httpx`."""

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
    parse_agent_action,
    parse_agent_actions,
    parse_json_payload,
    select_action_screenshot_b64,
    select_extract_screenshot_b64,
)
from reinwright.exceptions import ProviderError
from reinwright.types import AgentAction, PageSnapshot, ProviderConfig, StepRecord

DEFAULT_OLLAMA_MODEL = "llama3.2-vision"
DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434"


def _build_batch_action_schema(max_actions: int) -> dict[str, Any]:
    """Build a valid JSON Schema for batched `AgentAction` responses with top-level `$defs`."""
    item_schema = copy.deepcopy(AgentAction.model_json_schema())
    defs = item_schema.pop("$defs", None)
    schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "actions": {
                "type": "array",
                "items": item_schema,
                "minItems": 1,
                "maxItems": max(1, int(max_actions)),
            }
        },
        "required": ["actions"],
        "additionalProperties": False,
    }
    if defs is not None:
        schema["$defs"] = defs
    return schema


class OllamaProvider(BaseHTTPProvider, AsyncBaseHTTPProvider):
    """Local Ollama REST adapter implementing `LLMProvider` and `AsyncLLMProvider`."""

    provider_name = "ollama"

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
            async_transport=async_transport,
            max_retries=max_retries,
            sleep_fn=sleep_fn,
            async_sleep_fn=async_sleep_fn,
        )

    def _build_chat_request(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        format_schema: dict[str, Any] | str = "json",
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        user_message: dict[str, Any] = {
            "role": "user",
            "content": user_prompt,
        }
        if screenshot_b64:
            user_message["images"] = [screenshot_b64]

        options: dict[str, Any] = {
            "temperature": self.config.temperature,
            "num_predict": self.config.max_tokens,
        }
        if self.config.ollama_num_ctx is not None:
            options["num_ctx"] = self.config.ollama_num_ctx

        payload: dict[str, Any] = {
            "model": self._model,
            "stream": False,
            "format": format_schema,
            "options": options,
            "messages": [
                {"role": "system", "content": system_prompt},
                user_message,
            ],
        }
        if self.config.ollama_keep_alive is not None:
            payload["keep_alive"] = self.config.ollama_keep_alive

        headers = {"Content-Type": "application/json"}
        url = f"{self._base_url}/api/chat"
        return url, headers, payload

    def _parse_chat_response(self, data: dict[str, Any]) -> Any:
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
        if isinstance(content, (dict, list)):
            return content
        if isinstance(content, str) and content.strip():
            return content

        raise ProviderError(
            "Ollama API response message had empty content.",
            provider=self.provider_name,
        )

    def _chat_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        format_schema: dict[str, Any] | str = "json",
    ) -> Any:
        url, headers, payload = self._build_chat_request(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            screenshot_b64=screenshot_b64,
            format_schema=format_schema,
        )
        try:
            data = self._post_json(
                url,
                headers=headers,
                payload=payload,
            )
        except ProviderError as exc:
            if exc.status_code == 400 and isinstance(format_schema, dict):
                fallback_payload = dict(payload)
                fallback_payload["format"] = "json"
                data = self._post_json(
                    url,
                    headers=headers,
                    payload=fallback_payload,
                )
            else:
                raise
        return self._parse_chat_response(data)

    async def _achat_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        format_schema: dict[str, Any] | str = "json",
    ) -> Any:
        url, headers, payload = self._build_chat_request(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            screenshot_b64=screenshot_b64,
            format_schema=format_schema,
        )
        try:
            data = await self._apost_json(
                url,
                headers=headers,
                payload=payload,
            )
        except ProviderError as exc:
            if exc.status_code == 400 and isinstance(format_schema, dict):
                fallback_payload = dict(payload)
                fallback_payload["format"] = "json"
                data = await self._apost_json(
                    url,
                    headers=headers,
                    payload=fallback_payload,
                )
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
        raw = self._chat_json(
            system_prompt=build_action_system_prompt(snapshot, batch=False),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            format_schema=AgentAction.model_json_schema(),
        )
        return parse_agent_action(raw, provider=self.provider_name)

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
        raw = await self._achat_json(
            system_prompt=build_action_system_prompt(snapshot, batch=False),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            format_schema=AgentAction.model_json_schema(),
        )
        return parse_agent_action(raw, provider=self.provider_name)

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
        raw = self._chat_json(
            system_prompt=build_action_system_prompt(snapshot, batch=True),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            format_schema=_build_batch_action_schema(max_actions),
        )
        return parse_agent_actions(
            raw,
            provider=self.provider_name,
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
        raw = await self._achat_json(
            system_prompt=build_action_system_prompt(snapshot, batch=True),
            user_prompt=user_prompt,
            screenshot_b64=select_action_screenshot_b64(
                snapshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            format_schema=_build_batch_action_schema(max_actions),
        )
        return parse_agent_actions(
            raw,
            provider=self.provider_name,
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
        raw = self._chat_json(
            system_prompt=EXTRACT_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            screenshot_b64=select_extract_screenshot_b64(
                snapshot,
                include_screenshot=include_screenshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            format_schema=json_schema,
        )
        if isinstance(raw, str):
            return parse_json_payload(raw, provider=self.provider_name)
        return raw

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
        raw = await self._achat_json(
            system_prompt=EXTRACT_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            screenshot_b64=select_extract_screenshot_b64(
                snapshot,
                include_screenshot=include_screenshot,
                compress_jpeg=self.config.compress_vision_jpeg,
                max_width=self.config.vision_max_width,
                quality=self.config.vision_jpeg_quality,
            ),
            format_schema=json_schema,
        )
        if isinstance(raw, str):
            return parse_json_payload(raw, provider=self.provider_name)
        return raw
