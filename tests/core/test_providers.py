"""Offline unit tests for Reinwright LLM providers and factory.

Uses `httpx.MockTransport` to verify OpenAI, Anthropic Claude, and Google Gemini
REST payloads, auth headers, vision image blocks, JSON parsing, error handling,
and API key redaction with zero network calls.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from reinwright.core.providers import (
    AnthropicProvider,
    GeminiProvider,
    MockProvider,
    OpenAIProvider,
    create_provider,
)
from reinwright.exceptions import ProviderError
from reinwright.protocols import LLMProvider
from reinwright.types import (
    ActionType,
    AgentAction,
    PageSnapshot,
    ProviderConfig,
    ProviderName,
)


class TestOpenAIProvider:
    def test_decide_action_payload_headers_and_vision(self, sample_snapshot: PageSnapshot) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["headers"] = dict(request.headers)
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": json.dumps(
                                    {
                                        "action": "click",
                                        "mark_id": 3,
                                        "reason": "Click the Login button",
                                    }
                                ),
                            }
                        }
                    ]
                },
            )

        config = ProviderConfig(
            provider=ProviderName.OPENAI,
            model="gpt-4o-mini",
            api_key="sk-test-openai-secret-12345",
        )
        provider = OpenAIProvider(config, transport=httpx.MockTransport(handler))
        assert isinstance(provider, LLMProvider)
        assert provider.name == "openai"

        action = provider.decide_action(
            goal="Sign into the app",
            snapshot=sample_snapshot,
            history=[],
        )

        assert action.action == ActionType.CLICK
        assert action.mark_id == 3
        assert "Login" in action.reason
        assert captured["url"].endswith("/chat/completions")
        assert captured["headers"]["authorization"] == "Bearer sk-test-openai-secret-12345"
        assert captured["body"]["model"] == "gpt-4o-mini"
        assert "response_format" in captured["body"]
        serialized_body = json.dumps(captured["body"])
        assert "data:image/png;base64," in serialized_body

    def test_extract_structured_json(self, sample_snapshot: PageSnapshot) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": json.dumps({"subtotal": 29.99, "tax": 2.4}),
                            }
                        }
                    ]
                },
            )

        config = ProviderConfig(
            provider=ProviderName.OPENAI,
            api_key="sk-test-openai-secret-12345",
        )
        provider = OpenAIProvider(config, transport=httpx.MockTransport(handler))
        result = provider.extract(
            prompt="Extract subtotal and tax",
            json_schema={
                "type": "object",
                "properties": {"subtotal": {"type": "number"}, "tax": {"type": "number"}},
                "required": ["subtotal", "tax"],
            },
            snapshot=sample_snapshot,
        )
        assert result == {"subtotal": 29.99, "tax": 2.4}

    def test_http_error_never_leaks_api_key(self, sample_snapshot: PageSnapshot) -> None:
        secret = "sk-super-secret-do-not-leak-9999"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                401,
                json={"error": {"message": f"Invalid key: {secret}"}},
            )

        config = ProviderConfig(provider=ProviderName.OPENAI, api_key=secret)
        provider = OpenAIProvider(config, transport=httpx.MockTransport(handler))

        with pytest.raises(ProviderError) as exc_info:
            provider.decide_action(goal="Login", snapshot=sample_snapshot, history=[])

        assert exc_info.value.status_code == 401
        assert secret not in str(exc_info.value)

    def test_malformed_json_raises_provider_error(self, sample_snapshot: PageSnapshot) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"role": "assistant", "content": "not valid json {{"}}]
                },
            )

        config = ProviderConfig(provider=ProviderName.OPENAI, api_key="sk-test-key")
        provider = OpenAIProvider(config, transport=httpx.MockTransport(handler))

        with pytest.raises(ProviderError):
            provider.decide_action(goal="Login", snapshot=sample_snapshot, history=[])

    def test_content_filter_finish_reason_raises_provider_error(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "finish_reason": "content_filter",
                            "message": {"role": "assistant", "content": None},
                        }
                    ]
                },
            )

        config = ProviderConfig(provider=ProviderName.OPENAI, api_key="sk-test-key")
        provider = OpenAIProvider(config, transport=httpx.MockTransport(handler))

        with pytest.raises(ProviderError, match="content_filter"):
            provider.decide_action(goal="Login", snapshot=sample_snapshot, history=[])


class TestAnthropicProvider:
    def test_decide_action_headers_vision_and_parsing(self, sample_snapshot: PageSnapshot) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["headers"] = dict(request.headers)
            body = json.loads(request.content.decode("utf-8"))
            captured["body"] = body
            action_payload = {
                "action": "fill",
                "mark_id": 1,
                "text": "standard_user",
                "reason": "Enter username",
            }
            if body.get("tools"):
                tool_name = body["tools"][0]["name"]
                content = [
                    {
                        "type": "tool_use",
                        "id": "toolu_01",
                        "name": tool_name,
                        "input": action_payload,
                    }
                ]
            else:
                content = [{"type": "text", "text": json.dumps(action_payload)}]
            return httpx.Response(200, json={"id": "msg_1", "content": content})

        config = ProviderConfig(
            provider=ProviderName.ANTHROPIC,
            model="claude-3-5-sonnet-latest",
            api_key="sk-ant-test-secret-12345",
        )
        provider = AnthropicProvider(config, transport=httpx.MockTransport(handler))
        assert isinstance(provider, LLMProvider)
        assert provider.name == "anthropic"

        action = provider.decide_action(
            goal="Enter username",
            snapshot=sample_snapshot,
            history=[],
        )

        assert action.action == ActionType.FILL
        assert action.mark_id == 1
        assert action.text == "standard_user"
        assert captured["url"].endswith("/messages")
        assert captured["headers"]["x-api-key"] == "sk-ant-test-secret-12345"
        assert captured["headers"]["anthropic-version"] == "2023-06-01"
        serialized_body = json.dumps(captured["body"])
        assert '"type": "image"' in serialized_body
        assert '"media_type": "image/png"' in serialized_body

    def test_extract_structured_json(self, sample_snapshot: PageSnapshot) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            extracted = {"count": 4}
            if body.get("tools"):
                tool_name = body["tools"][0]["name"]
                content = [
                    {"type": "tool_use", "id": "toolu_02", "name": tool_name, "input": extracted}
                ]
            else:
                content = [{"type": "text", "text": json.dumps(extracted)}]
            return httpx.Response(200, json={"id": "msg_2", "content": content})

        config = ProviderConfig(
            provider=ProviderName.ANTHROPIC,
            api_key="sk-ant-test-secret-12345",
        )
        provider = AnthropicProvider(config, transport=httpx.MockTransport(handler))
        result = provider.extract(
            prompt="Count items",
            json_schema={"type": "object", "properties": {"count": {"type": "integer"}}},
            snapshot=sample_snapshot,
        )
        assert result == {"count": 4}

    def test_http_error_never_leaks_api_key(self, sample_snapshot: PageSnapshot) -> None:
        secret = "sk-ant-super-secret-88888"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                403,
                json={"error": {"message": f"Forbidden for {secret}"}},
            )

        config = ProviderConfig(provider=ProviderName.ANTHROPIC, api_key=secret)
        provider = AnthropicProvider(config, transport=httpx.MockTransport(handler))

        with pytest.raises(ProviderError) as exc_info:
            provider.decide_action(goal="Login", snapshot=sample_snapshot, history=[])

        assert exc_info.value.status_code == 403
        assert secret not in str(exc_info.value)


class TestGeminiProvider:
    def test_decide_action_headers_vision_and_parsing(self, sample_snapshot: PageSnapshot) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["headers"] = dict(request.headers)
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {
                                        "text": json.dumps(
                                            {
                                                "action": "done",
                                                "reason": "Checkout finished",
                                            }
                                        )
                                    }
                                ]
                            }
                        }
                    ]
                },
            )

        config = ProviderConfig(
            provider=ProviderName.GEMINI,
            model="gemini-2.5-flash",
            api_key="AIza-test-gemini-secret-12345",
        )
        provider = GeminiProvider(config, transport=httpx.MockTransport(handler))
        assert isinstance(provider, LLMProvider)
        assert provider.name == "gemini"

        action = provider.decide_action(
            goal="Complete checkout",
            snapshot=sample_snapshot,
            history=[],
        )

        assert action.action == ActionType.DONE
        assert "models/gemini-2.5-flash:generateContent" in captured["url"]
        assert captured["headers"]["x-goog-api-key"] == "AIza-test-gemini-secret-12345"
        serialized_body = json.dumps(captured["body"])
        assert "application/json" in serialized_body
        assert "image/png" in serialized_body

    def test_extract_structured_json(self, sample_snapshot: PageSnapshot) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"text": json.dumps({"value": 42.5})}]}}]
                },
            )

        config = ProviderConfig(
            provider=ProviderName.GEMINI,
            api_key="AIza-test-gemini-secret-12345",
        )
        provider = GeminiProvider(config, transport=httpx.MockTransport(handler))
        result = provider.extract(
            prompt="Read total",
            json_schema={"type": "object", "properties": {"value": {"type": "number"}}},
            snapshot=sample_snapshot,
        )
        assert result == {"value": 42.5}

    def test_http_error_never_leaks_api_key(self, sample_snapshot: PageSnapshot) -> None:
        secret = "AIza-super-secret-gemini-7777"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                500,
                json={"error": {"message": f"Backend error for {secret}"}},
            )

        config = ProviderConfig(provider=ProviderName.GEMINI, api_key=secret)
        provider = GeminiProvider(config, transport=httpx.MockTransport(handler))

        with pytest.raises(ProviderError) as exc_info:
            provider.decide_action(goal="Submit", snapshot=sample_snapshot, history=[])

        assert exc_info.value.status_code == 500
        assert secret not in str(exc_info.value)


class TestMockProviderAndFactory:
    def test_mock_provider_replays_actions_and_extractions(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        provider = MockProvider(
            actions=[
                {"action": "click", "mark_id": 3, "reason": "Click login"},
                AgentAction(action=ActionType.DONE, reason="Logged in"),
            ],
            extractions=[{"total": 19.99}],
        )
        assert isinstance(provider, LLMProvider)
        assert provider.name == "mock"

        first = provider.decide_action(goal="Login", snapshot=sample_snapshot, history=[])
        second = provider.decide_action(goal="Login", snapshot=sample_snapshot, history=[])
        extracted = provider.extract(
            prompt="Get total",
            json_schema={"type": "object"},
            snapshot=sample_snapshot,
        )

        assert first.action == ActionType.CLICK
        assert first.mark_id == 3
        assert second.action == ActionType.DONE
        assert extracted == {"total": 19.99}
        assert len(provider.action_calls) == 2
        assert len(provider.extract_calls) == 1

    def test_factory_creates_each_provider_from_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "sk-env-openai")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-env-anthropic")
        monkeypatch.setenv("GEMINI_API_KEY", "AIza-env-gemini")

        assert isinstance(
            create_provider(ProviderConfig(provider=ProviderName.OPENAI)), OpenAIProvider
        )
        assert isinstance(
            create_provider(ProviderConfig(provider=ProviderName.ANTHROPIC)),
            AnthropicProvider,
        )
        assert isinstance(
            create_provider(ProviderConfig(provider=ProviderName.GEMINI)), GeminiProvider
        )
        assert isinstance(create_provider(ProviderConfig(provider=ProviderName.MOCK)), MockProvider)

    @pytest.mark.parametrize(
        ("provider_name", "env_var"),
        [
            (ProviderName.OPENAI, "OPENAI_API_KEY"),
            (ProviderName.ANTHROPIC, "ANTHROPIC_API_KEY"),
            (ProviderName.GEMINI, "GEMINI_API_KEY"),
        ],
    )
    def test_factory_raises_when_api_key_missing(
        self,
        monkeypatch: pytest.MonkeyPatch,
        provider_name: ProviderName,
        env_var: str,
    ) -> None:
        monkeypatch.delenv(env_var, raising=False)
        with pytest.raises(ProviderError):
            create_provider(ProviderConfig(provider=provider_name, api_key=None))


class TestProviderEdgeCasesAndTaskIsolation:
    def test_openai_refusal_and_truncation_raise_provider_error(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        secret = "sk-openai-secret-redaction-1111"

        def refusal_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "refusal": f"Cannot comply for key {secret}",
                            },
                        }
                    ]
                },
            )

        p_ref = OpenAIProvider(
            ProviderConfig(provider=ProviderName.OPENAI, api_key=secret),
            transport=httpx.MockTransport(refusal_handler),
        )
        with pytest.raises(ProviderError, match="refus") as exc_ref:
            p_ref.decide_action(goal="Submit", snapshot=sample_snapshot, history=[])
        assert secret not in str(exc_ref.value)

        def length_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "finish_reason": "length",
                            "message": {"role": "assistant", "content": '{"action":"cli'},
                        }
                    ]
                },
            )

        p_len = OpenAIProvider(
            ProviderConfig(provider=ProviderName.OPENAI, api_key=secret),
            transport=httpx.MockTransport(length_handler),
        )
        with pytest.raises(ProviderError, match="length"):
            p_len.decide_action(goal="Submit", snapshot=sample_snapshot, history=[])

    def test_anthropic_max_tokens_raises_provider_error(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "stop_reason": "max_tokens",
                    "content": [{"type": "text", "text": '{"action":"cli'}],
                },
            )

        provider = AnthropicProvider(
            ProviderConfig(provider=ProviderName.ANTHROPIC, api_key="sk-ant-test-key"),
            transport=httpx.MockTransport(handler),
        )
        with pytest.raises(ProviderError, match="max_tokens"):
            provider.decide_action(goal="Submit", snapshot=sample_snapshot, history=[])

    def test_gemini_safety_and_prompt_block_raise_provider_error(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        def safety_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "finishReason": "SAFETY",
                            "content": {"parts": [{"text": "{}"}]},
                        }
                    ]
                },
            )

        p_safety = GeminiProvider(
            ProviderConfig(provider=ProviderName.GEMINI, api_key="AIza-test-key"),
            transport=httpx.MockTransport(safety_handler),
        )
        with pytest.raises(ProviderError, match="SAFETY"):
            p_safety.decide_action(goal="Submit", snapshot=sample_snapshot, history=[])

        def block_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={"promptFeedback": {"blockReason": "PROHIBITED_CONTENT"}},
            )

        p_block = GeminiProvider(
            ProviderConfig(provider=ProviderName.GEMINI, api_key="AIza-test-key"),
            transport=httpx.MockTransport(block_handler),
        )
        with pytest.raises(ProviderError, match="PROHIBITED_CONTENT"):
            p_block.decide_action(goal="Submit", snapshot=sample_snapshot, history=[])

    @pytest.mark.asyncio
    async def test_concurrent_async_tasks_isolate_last_token_usage(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        import asyncio

        gate = asyncio.Event()
        entered = 0

        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal entered
            body = json.loads(request.content.decode("utf-8"))
            is_alpha = "GOAL_ALPHA" in json.dumps(body)
            entered += 1
            if entered == 2:
                gate.set()
            await gate.wait()
            if is_alpha:
                await asyncio.sleep(0.01)
                prompt_t, comp_t = 111, 11
            else:
                prompt_t, comp_t = 222, 22
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": json.dumps({"action": "done", "reason": "ok"}),
                            },
                        }
                    ],
                    "usage": {
                        "prompt_tokens": prompt_t,
                        "completion_tokens": comp_t,
                        "total_tokens": prompt_t + comp_t,
                    },
                },
            )

        provider = OpenAIProvider(
            ProviderConfig(provider=ProviderName.OPENAI, api_key="sk-task-iso"),
            async_transport=httpx.MockTransport(handler),
        )

        async def _run(tag: str) -> tuple[int, int]:
            await provider.adecide_action(goal=tag, snapshot=sample_snapshot, history=[])
            await asyncio.sleep(0.02)
            usage = provider.last_token_usage
            assert usage is not None
            return usage.prompt_tokens, usage.completion_tokens

        res_a, res_b = await asyncio.gather(_run("GOAL_ALPHA"), _run("GOAL_BETA"))
        await provider.aclose()
        assert res_a == (111, 11)
        assert res_b == (222, 22)

    def test_clear_last_usage_clears_cross_thread_fallback(self) -> None:
        import threading

        from reinwright.core.providers.base import BaseHTTPProvider

        provider = BaseHTTPProvider(
            ProviderConfig(provider=ProviderName.OPENAI, api_key="sk-test-clear"),
            api_key="sk-test-clear",
            model="gpt-4o-mini",
            base_url="https://example.test/v1",
        )
        try:
            t_rec = threading.Thread(
                target=lambda: provider._record_usage(prompt_tokens=15, completion_tokens=5)
            )
            t_rec.start()
            t_rec.join()
            assert provider.last_token_usage is not None
            assert provider.last_token_usage.prompt_tokens == 15

            t_clr = threading.Thread(target=provider._clear_last_usage)
            t_clr.start()
            t_clr.join()
            assert provider.last_token_usage is None
        finally:
            provider.close()

    def test_openai_strict_schema_preserves_const_and_single_allof(self) -> None:
        from typing import Literal

        from pydantic import BaseModel, Field

        from reinwright.core.providers.openai import to_openai_json_schema

        class Sub(BaseModel):
            code: str

        class Tagged(BaseModel):
            kind: Literal["invoice"]
            sub: Sub = Field(description="Invoice details")

        raw = Tagged.model_json_schema()
        raw["properties"]["sub"] = {
            "allOf": [{"$ref": "#/$defs/Sub"}],
            "description": "Wrapped invoice details",
        }
        converted = to_openai_json_schema(raw)
        assert converted is not None
        assert converted["properties"]["kind"]["enum"] == ["invoice"]
        assert converted["properties"]["sub"]["type"] == "object"
        assert converted["properties"]["sub"]["description"] == "Wrapped invoice details"
        assert converted["properties"]["sub"]["properties"]["code"] == {"type": "string"}
        # Multi-element allOf and non-scalar const stay rejected
        assert (
            to_openai_json_schema(
                {"type": "object", "properties": {"x": {"allOf": [{"type": "string"}, {"minLength": 1}]}}}
            )
            is None
        )
        assert to_openai_json_schema({"type": "object", "properties": {"x": {"const": {"a": 1}}}}) is None
        assert to_openai_json_schema({"type": "object", "properties": {"x": {"const": [1, 2]}}}) is None

    def test_openai_strict_schema_rejects_allof_siblings_and_preserves_null_const_desc(self) -> None:
        from reinwright.core.providers.openai import to_openai_json_schema

        base_inner = {"type": "object", "properties": {"a": {"type": "string"}}}
        siblings = {
            "properties": {"b": {"type": "integer"}},
            "required": ["b"],
            "items": {"type": "string"},
            "enum": ["x"],
            "const": "x",
            "type": "object",
            "anyOf": [{"type": "string"}],
            "oneOf": [{"type": "string"}],
            "additionalProperties": False,
            "$ref": "#/$defs/Other",
        }
        for key, val in siblings.items():
            schema = {
                "$defs": {"Other": base_inner},
                "type": "object",
                "properties": {"x": {"allOf": [base_inner], key: val}},
            }
            assert to_openai_json_schema(schema) is None, f"allOf with sibling {key!r} must fail"

        null_const = to_openai_json_schema(
            {
                "type": "object",
                "properties": {"n": {"const": None, "description": "Always null"}},
            }
        )
        assert null_const is not None
        assert null_const["properties"]["n"] == {"type": "null", "description": "Always null"}

    def test_gemini_google_api_key_fallback_and_env_detection(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for var in (
            "REINWRIGHT_PROVIDER",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GEMINI_API_KEY",
            "OLLAMA_HOST",
        ):
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setenv("GOOGLE_API_KEY", "AIza-google-fallback")

        detected = create_provider(None)
        assert isinstance(detected, GeminiProvider)
        explicit = create_provider(ProviderConfig(provider=ProviderName.GEMINI, api_key=None))
        assert isinstance(explicit, GeminiProvider)

    def test_sync_provider_timeout_budget_monotonic_across_fallback(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        import time

        from reinwright.core.providers.base import provider_timeout_budget

        timeouts_seen: list[float] = []

        def handler(request: httpx.Request) -> httpx.Response:
            ext_timeout = request.extensions.get("timeout", {})
            read_t = ext_timeout.get("read") if isinstance(ext_timeout, dict) else ext_timeout
            assert isinstance(read_t, (int, float))
            timeouts_seen.append(float(read_t))
            if len(timeouts_seen) == 1:
                time.sleep(0.15)
                return httpx.Response(
                    400, json={"error": {"message": "Invalid json_schema strict mode"}}
                )
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {"finish_reason": "stop", "message": {"content": '{"action": "done", "reason": "ok"}'}}
                    ]
                },
            )

        provider = OpenAIProvider(
            ProviderConfig(provider=ProviderName.OPENAI, api_key="sk-budget-sync", timeout_s=5.0),
            transport=httpx.MockTransport(handler),
            max_retries=0,
        )
        with provider_timeout_budget(0.50):
            action = provider.decide_action(goal="Done", snapshot=sample_snapshot, history=[])
        assert action.action == ActionType.DONE
        assert len(timeouts_seen) == 2
        assert timeouts_seen[0] <= 0.50
        assert timeouts_seen[1] <= timeouts_seen[0] - 0.10

        # Nested provider_timeout_budget and per-call timeout_s / NaN never extend outer deadline
        nested_seen: list[float] = []

        def nested_handler(request: httpx.Request) -> httpx.Response:
            ext_timeout = request.extensions.get("timeout", {})
            read_t = ext_timeout.get("read") if isinstance(ext_timeout, dict) else ext_timeout
            assert isinstance(read_t, (int, float))
            nested_seen.append(float(read_t))
            return httpx.Response(200, json={"ok": True})

        provider_clamp = OpenAIProvider(
            ProviderConfig(provider=ProviderName.OPENAI, api_key="sk-budget-sync", timeout_s=5.0),
            transport=httpx.MockTransport(nested_handler),
            max_retries=0,
        )
        with provider_timeout_budget(0.25), provider_timeout_budget(10.0):
            provider_clamp._post_json(
                "https://api.openai.com/v1/test", headers={}, payload={}, timeout_s=5.0
            )
        assert len(nested_seen) == 1 and nested_seen[0] <= 0.25
        with pytest.raises(ProviderError, match="timeout budget"):
            provider_clamp._post_json(
                "https://api.openai.com/v1/test", headers={}, payload={}, timeout_s=float("nan")
            )

        # Exhausted deadline prevents fallback call altogether
        calls = 0

        def slow_handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            time.sleep(0.26)
            return httpx.Response(
                400, json={"error": {"message": "Invalid json_schema strict mode"}}
            )

        provider_slow = OpenAIProvider(
            ProviderConfig(provider=ProviderName.OPENAI, api_key="sk-budget-sync", timeout_s=5.0),
            transport=httpx.MockTransport(slow_handler),
            max_retries=0,
        )
        with provider_timeout_budget(0.20), pytest.raises(ProviderError, match="timeout budget"):
            provider_slow.decide_action(goal="Done", snapshot=sample_snapshot, history=[])
        assert calls == 1
