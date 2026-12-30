"""Offline unit tests for AsyncBaseHTTPProvider and async parity across all LLM providers.

Uses ``httpx.MockTransport`` with async handlers so zero network calls are made
and tests remain 100% ``core-only-install`` safe.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest

from reinwright.core.providers import (
    AnthropicProvider,
    AsyncBaseHTTPProvider,
    GeminiProvider,
    MockProvider,
    OllamaProvider,
    OpenAIProvider,
    create_async_provider,
    create_provider,
)
from reinwright.core.providers.base import provider_timeout_budget
from reinwright.exceptions import ProviderError
from reinwright.protocols import AsyncLLMProvider, LLMProvider, TokenAwareProvider
from reinwright.types import (
    ActionType,
    AgentAction,
    BoundingBox,
    ElementMark,
    PageSnapshot,
    ProviderConfig,
    ProviderName,
    TokenUsage,
)


def _make_snapshot() -> PageSnapshot:
    return PageSnapshot(
        url="https://shop.example.test/login",
        title="Sign In",
        viewport_width=1280,
        viewport_height=720,
        marks=[
            ElementMark(
                mark_id=1,
                tag="input",
                input_type="email",
                placeholder="Email",
                selector="#email",
                bbox=BoundingBox(x=100, y=100, width=220, height=36),
            ),
            ElementMark(
                mark_id=2,
                tag="button",
                text="Sign In",
                selector="#submit",
                bbox=BoundingBox(x=100, y=160, width=120, height=40),
            ),
        ],
        text_excerpt="Sign In to your account",
    )


class TestAsyncBaseHTTPProvider:
    def test_retry_with_equal_jitter_and_retry_after(self) -> None:
        attempts = 0
        sleeps: list[float] = []

        async def _fake_sleep(delay: float) -> None:
            sleeps.append(delay)

        async def _handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                return httpx.Response(429, headers={"Retry-After": "1.5"}, json={"error": "rate"})
            if attempts == 2:
                raise httpx.ConnectError("transient network glitch", request=request)
            return httpx.Response(200, json={"ok": True, "attempt": attempts})

        async def _run() -> dict[str, Any]:
            cfg = ProviderConfig(provider=ProviderName.OPENAI, api_key="sk-async-secret-xyz")
            async with AsyncBaseHTTPProvider(
                cfg,
                api_key="sk-async-secret-xyz",
                model="gpt-4o-mini",
                base_url="https://api.example.test/v1",
                transport=httpx.MockTransport(_handler),
                max_retries=3,
                backoff_base_s=0.4,
                backoff_max_s=5.0,
                sleep_fn=_fake_sleep,
            ) as base:
                res = await base._apost_json(
                    "https://api.example.test/v1/chat/completions",
                    headers={"Authorization": "Bearer sk-async-secret-xyz"},
                    payload={"ping": True},
                )
                assert base._async_client is not None
                assert not base._async_client.is_closed
                return res

        result = asyncio.run(_run())
        assert result == {"ok": True, "attempt": 3}
        assert attempts == 3
        assert len(sleeps) == 2
        assert sleeps[0] == pytest.approx(1.5)
        # Attempt index 1 -> capped=min(0.4*2, 5.0)=0.8 -> equal jitter in [0.4, 0.8]
        assert 0.4 <= sleeps[1] <= 0.8

    def test_timeout_budget_aborts_immediately_and_before_oversized_sleep(self) -> None:
        sleeps: list[float] = []

        async def _fake_sleep(delay: float) -> None:
            sleeps.append(delay)

        async def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(503, headers={"Retry-After": "9.0"}, json={"error": "busy"})

        async def _run() -> None:
            cfg = ProviderConfig(provider=ProviderName.OPENAI, api_key="sk-secret-budget")
            async with AsyncBaseHTTPProvider(
                cfg,
                api_key="sk-secret-budget",
                model="gpt-4o-mini",
                base_url="https://api.example.test/v1",
                transport=httpx.MockTransport(_handler),
                max_retries=2,
                backoff_max_s=10.0,
                sleep_fn=_fake_sleep,
            ) as base:
                with provider_timeout_budget(0.0), pytest.raises(ProviderError) as exc_zero:
                    await base._apost_json(
                        "https://api.example.test/v1/test", headers={}, payload={}
                    )
                assert "timeout budget exhausted" in str(exc_zero.value)

                with provider_timeout_budget(0.5), pytest.raises(ProviderError) as exc_short:
                    await base._apost_json(
                        "https://api.example.test/v1/test", headers={}, payload={}
                    )
                assert exc_short.value.status_code == 503
                assert sleeps == []

        asyncio.run(_run())

    def test_secret_redaction_in_http_and_transport_errors(self) -> None:
        secret = "sk-live-supersecret-async-9876543210"

        async def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                401,
                text=f"Unauthorized for key {secret} and Bearer tok-abcdef123456789",
            )

        async def _run() -> None:
            cfg = ProviderConfig(provider=ProviderName.OPENAI, api_key=secret)
            async with AsyncBaseHTTPProvider(
                cfg,
                api_key=secret,
                model="gpt-4o-mini",
                base_url="https://api.example.test/v1",
                transport=httpx.MockTransport(_handler),
                max_retries=0,
            ) as base:
                with pytest.raises(ProviderError) as exc_info:
                    await base._apost_json(
                        "https://api.example.test/v1/test", headers={}, payload={}
                    )
                err_msg = str(exc_info.value)
                assert secret not in err_msg
                assert "tok-abcdef123456789" not in err_msg
                assert "[REDACTED]" in err_msg

        asyncio.run(_run())

    def test_aexit_closes_async_client(self) -> None:
        async def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"ok": True})

        async def _run() -> AsyncBaseHTTPProvider:
            cfg = ProviderConfig(provider=ProviderName.OPENAI, api_key="sk-close-test")
            base = AsyncBaseHTTPProvider(
                cfg,
                api_key="sk-close-test",
                model="gpt-4o-mini",
                base_url="https://api.example.test/v1",
                transport=httpx.MockTransport(_handler),
            )
            async with base:
                await base._apost_json("https://api.example.test/v1/ping", headers={}, payload={})
            return base

        closed_base = asyncio.run(_run())
        assert closed_base._async_client is not None
        assert closed_base._async_client.is_closed is True


class TestAsyncProvidersParity:
    def test_openai_async_decide_batch_extract_fallback_and_tokens(self) -> None:
        snapshot = _make_snapshot()
        calls: list[dict[str, Any]] = []

        async def _handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            calls.append(body)
            fmt_type = body.get("response_format", {}).get("type")
            # Force json_schema -> json_object fallback on first call
            if len(calls) == 1 and fmt_type == "json_schema":
                return httpx.Response(
                    400,
                    json={"error": {"message": "response_format json_schema unsupported"}},
                )
            if len(calls) == 2:
                return httpx.Response(
                    200,
                    json={
                        "choices": [
                            {
                                "message": {
                                    "content": json.dumps(
                                        {"action": "click", "mark_id": 2, "reason": "Submit"}
                                    )
                                }
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 200,
                            "completion_tokens": 40,
                            "total_tokens": 240,
                            "prompt_tokens_details": {"cached_tokens": 50},
                        },
                    },
                )
            if len(calls) == 3:
                return httpx.Response(
                    200,
                    json={
                        "choices": [
                            {
                                "message": {
                                    "content": json.dumps(
                                        {
                                            "actions": [
                                                {
                                                    "action": "fill",
                                                    "mark_id": 1,
                                                    "text": "ada@example.test",
                                                    "reason": "Type email",
                                                },
                                                {
                                                    "action": "click",
                                                    "mark_id": 2,
                                                    "reason": "Submit",
                                                },
                                            ]
                                        }
                                    )
                                }
                            }
                        ],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                    },
                )
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {"message": {"content": json.dumps({"title": "Sign In", "count": 2})}}
                    ],
                    "usage": {"prompt_tokens": 80, "completion_tokens": 15},
                },
            )

        async def _run() -> None:
            cfg = ProviderConfig(
                provider=ProviderName.OPENAI,
                model="gpt-4o-mini",
                api_key="sk-openai-async-test",
            )
            async with OpenAIProvider(
                cfg, async_transport=httpx.MockTransport(_handler)
            ) as provider:
                assert isinstance(provider, LLMProvider)
                assert isinstance(provider, AsyncLLMProvider)
                assert isinstance(provider, TokenAwareProvider)
                assert isinstance(provider, AsyncBaseHTTPProvider)

                action = await provider.adecide_action(
                    goal="Click Sign In", snapshot=snapshot, history=[]
                )
                assert action.action == ActionType.CLICK
                assert action.mark_id == 2
                assert calls[0]["response_format"]["type"] == "json_schema"
                assert calls[1]["response_format"]["type"] == "json_object"
                assert provider.last_token_usage is not None
                assert provider.last_token_usage.prompt_tokens == 150
                assert provider.last_token_usage.cache_read_tokens == 50

                batch = await provider.adecide_actions(
                    goal="Fill and submit", snapshot=snapshot, history=[]
                )
                assert len(batch) == 2
                assert batch[0].action == ActionType.FILL
                assert batch[1].action == ActionType.CLICK

                extracted = await provider.aextract(
                    prompt="Extract page summary",
                    json_schema={
                        "type": "object",
                        "properties": {
                            "title": {"type": "string"},
                            "count": {"type": "integer"},
                        },
                        "required": ["title", "count"],
                    },
                    snapshot=snapshot,
                )
                assert extracted == {"title": "Sign In", "count": 2}
                assert provider.total_token_usage.completion_tokens == 75
                assert provider.total_token_usage.cost_usd > 0.0

        asyncio.run(_run())

    def test_anthropic_async_decide_batch_extract_and_tokens(self) -> None:
        snapshot = _make_snapshot()
        call_idx = 0

        async def _handler(request: httpx.Request) -> httpx.Response:
            nonlocal call_idx
            call_idx += 1
            body = json.loads(request.content.decode("utf-8"))
            assert request.headers["x-api-key"] == "sk-ant-async-key"
            tool_name = body["tools"][0]["name"]
            if call_idx == 1:
                tool_input: Any = {"action": "fill", "mark_id": 1, "text": "user@test.com"}
            elif call_idx == 2:
                tool_input = {
                    "actions": [{"action": "click", "mark_id": 2, "reason": "Submit"}]
                }
            else:
                tool_input = {"value": 42}
            return httpx.Response(
                200,
                json={
                    "content": [{"type": "tool_use", "name": tool_name, "input": tool_input}],
                    "usage": {
                        "input_tokens": 120,
                        "output_tokens": 30,
                        "cache_creation_input_tokens": 20,
                        "cache_read_input_tokens": 60,
                    },
                },
            )

        async def _run() -> None:
            cfg = ProviderConfig(
                provider=ProviderName.ANTHROPIC,
                api_key="sk-ant-async-key",
            )
            async with AnthropicProvider(
                cfg, async_transport=httpx.MockTransport(_handler)
            ) as provider:
                assert isinstance(provider, AsyncLLMProvider)
                assert isinstance(provider, TokenAwareProvider)

                act = await provider.adecide_action(goal="Fill email", snapshot=snapshot, history=[])
                assert act.action == ActionType.FILL
                assert act.text == "user@test.com"

                acts = await provider.adecide_actions(goal="Submit", snapshot=snapshot, history=[])
                assert len(acts) == 1 and acts[0].action == ActionType.CLICK

                scalar = await provider.aextract(
                    prompt="Count",
                    json_schema={"type": "integer"},
                    snapshot=snapshot,
                )
                assert scalar == 42
                assert provider.total_token_usage.prompt_tokens == 360
                assert provider.total_token_usage.cache_read_tokens == 180
                assert provider.total_token_usage.cache_creation_tokens == 60

        asyncio.run(_run())

    def test_async_provider_timeout_budget_monotonic_across_fallback(self) -> None:
        snapshot = _make_snapshot()
        timeouts_seen: list[float] = []

        async def _handler(request: httpx.Request) -> httpx.Response:
            ext_timeout = request.extensions.get("timeout", {})
            read_t = ext_timeout.get("read") if isinstance(ext_timeout, dict) else ext_timeout
            assert isinstance(read_t, (int, float))
            timeouts_seen.append(float(read_t))
            if len(timeouts_seen) == 1:
                await asyncio.sleep(0.15)
                return httpx.Response(
                    400, json={"error": {"message": "Invalid responseSchema nesting"}}
                )
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {"content": {"parts": [{"text": '{"action": "done", "reason": "ok"}'}]}}
                    ]
                },
            )

        async def _run() -> None:
            cfg = ProviderConfig(
                provider=ProviderName.GEMINI, api_key="gem-budget-key", timeout_s=5.0
            )
            async with GeminiProvider(
                cfg, async_transport=httpx.MockTransport(_handler), max_retries=0
            ) as provider:
                with provider_timeout_budget(0.50):
                    action = await provider.adecide_action(
                        goal="Done", snapshot=snapshot, history=[]
                    )
                assert action.action == ActionType.DONE

        asyncio.run(_run())
        assert len(timeouts_seen) == 2
        assert timeouts_seen[0] <= 0.50
        assert timeouts_seen[1] <= timeouts_seen[0] - 0.10

    def test_gemini_async_decide_batch_extract_and_schema_fallback(self) -> None:
        snapshot = _make_snapshot()
        calls = 0

        async def _handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            body = json.loads(request.content.decode("utf-8"))
            assert request.headers["x-goog-api-key"] == "gem-async-key"
            gen = body.get("generationConfig", {})
            if calls == 1 and "responseSchema" in gen:
                return httpx.Response(
                    400, json={"error": {"message": "Invalid responseSchema nesting"}}
                )
            if calls == 2:
                text = json.dumps({"action": "click", "mark_id": 2, "reason": "Go"})
            elif calls == 3:
                text = json.dumps({"actions": [{"action": "done", "reason": "Finished"}]})
            else:
                text = json.dumps({"status": "ready"})
            return httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"text": text}]}}],
                    "usageMetadata": {
                        "promptTokenCount": 100,
                        "candidatesTokenCount": 25,
                        "thoughtsTokenCount": 5,
                        "cachedContentTokenCount": 10,
                        "totalTokenCount": 130,
                    },
                },
            )

        async def _run() -> None:
            cfg = ProviderConfig(provider=ProviderName.GEMINI, api_key="gem-async-key")
            async with GeminiProvider(
                cfg, async_transport=httpx.MockTransport(_handler)
            ) as provider:
                assert isinstance(provider, AsyncLLMProvider)
                action = await provider.adecide_action(
                    goal="Click Sign In", snapshot=snapshot, history=[]
                )
                assert action.action == ActionType.CLICK
                assert calls == 2
                assert provider.last_token_usage is not None
                assert provider.last_token_usage.prompt_tokens == 90
                assert provider.last_token_usage.completion_tokens == 30
                assert provider.last_token_usage.cache_read_tokens == 10

                batch = await provider.adecide_actions(goal="Done", snapshot=snapshot, history=[])
                assert len(batch) == 1 and batch[0].action == ActionType.DONE

                extracted = await provider.aextract(
                    prompt="Status",
                    json_schema={"type": "object", "properties": {"status": {"type": "string"}}},
                    snapshot=snapshot,
                )
                assert extracted == {"status": "ready"}

        asyncio.run(_run())

    def test_ollama_async_decide_batch_extract_and_format_fallback(self) -> None:
        snapshot = _make_snapshot()
        calls = 0

        async def _handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            body = json.loads(request.content.decode("utf-8"))
            if calls == 1 and isinstance(body.get("format"), dict):
                return httpx.Response(400, json={"error": "schema format not supported"})
            if calls == 2:
                content: Any = json.dumps({"action": "click", "mark_id": 2, "reason": "Submit"})
            elif calls == 3:
                content = {"actions": [{"action": "done", "reason": "Complete"}]}
            else:
                content = json.dumps({"items": 3})
            return httpx.Response(
                200,
                json={
                    "message": {"role": "assistant", "content": content},
                    "prompt_eval_count": 55,
                    "eval_count": 12,
                },
            )

        async def _run() -> None:
            cfg = ProviderConfig(provider=ProviderName.OLLAMA, model="llama3.2-vision")
            async with OllamaProvider(
                cfg, async_transport=httpx.MockTransport(_handler)
            ) as provider:
                assert isinstance(provider, AsyncLLMProvider)
                act = await provider.adecide_action(goal="Submit", snapshot=snapshot, history=[])
                assert act.action == ActionType.CLICK
                assert calls == 2
                assert provider.last_token_usage is not None
                assert provider.last_token_usage.prompt_tokens == 55
                assert provider.last_token_usage.cost_usd == 0.0

                batch = await provider.adecide_actions(goal="Finish", snapshot=snapshot, history=[])
                assert batch[0].action == ActionType.DONE

                res = await provider.aextract(
                    prompt="Items",
                    json_schema={"type": "object", "properties": {"items": {"type": "integer"}}},
                    snapshot=snapshot,
                )
                assert res == {"items": 3}

        asyncio.run(_run())

    def test_mock_provider_and_factories_async_parity(self) -> None:
        snapshot = _make_snapshot()

        async def _openai_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {"message": {"content": json.dumps({"action": "done", "reason": "ok"})}}
                    ]
                },
            )

        async def _run() -> None:
            async with MockProvider(
                actions=[AgentAction(action=ActionType.CLICK, mark_id=2, reason="Click")],
                extractions=[{"total": 99}],
                token_usages=[TokenUsage(prompt_tokens=10, completion_tokens=5, cost_usd=0.001)],
            ) as mock_p:
                assert isinstance(mock_p, AsyncLLMProvider)
                assert isinstance(mock_p, TokenAwareProvider)
                act = await mock_p.adecide_action(goal="Click", snapshot=snapshot, history=[])
                assert act.action == ActionType.CLICK
                assert mock_p.last_token_usage is not None
                assert mock_p.last_token_usage.total_tokens == 15

                ext = await mock_p.aextract(
                    prompt="Get total", json_schema={"type": "object"}, snapshot=snapshot
                )
                assert ext == {"total": 99}

            # create_async_provider & create_provider(async_transport=...)
            p_async = create_async_provider(
                ProviderConfig(provider=ProviderName.OPENAI, api_key="sk-factory-async"),
                transport=httpx.MockTransport(_openai_handler),
            )
            assert isinstance(p_async, AsyncLLMProvider)
            act2 = await p_async.adecide_action(goal="Finish", snapshot=snapshot, history=[])
            assert act2.action == ActionType.DONE
            await p_async.aclose()  # type: ignore[attr-defined]

            p_dual = create_provider(
                ProviderConfig(provider=ProviderName.OPENAI, api_key="sk-factory-dual"),
                async_transport=httpx.MockTransport(_openai_handler),
            )
            assert isinstance(p_dual, AsyncLLMProvider)
            act3 = await p_dual.adecide_action(goal="Finish", snapshot=snapshot, history=[])
            assert act3.action == ActionType.DONE
            await p_dual.aclose()  # type: ignore[attr-defined]

            p_mock = create_async_provider(ProviderConfig(provider=ProviderName.MOCK))
            assert isinstance(p_mock, MockProvider)
            assert isinstance(p_mock, AsyncLLMProvider)

        asyncio.run(_run())
