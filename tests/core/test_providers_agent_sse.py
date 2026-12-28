"""100% offline unit tests for Stage 2 P0 fixes: Providers, Agent Oracle Guard `data=`, and SSE capture.

Zero network calls, zero live API keys, zero real sleeps.
"""

from __future__ import annotations

import json
import warnings
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from pydantic import BaseModel

from reinwright.core.agent import AIDriver
from reinwright.core.providers import (
    DEFAULT_MODELS,
    MODEL_PRICING_PER_1M,
    AnthropicProvider,
    MockProvider,
    OpenAIProvider,
    estimate_cost_usd,
)
from reinwright.core.providers.anthropic import DEFAULT_ANTHROPIC_MODEL
from reinwright.core.providers.base import BaseHTTPProvider
from reinwright.exceptions import AIOracleForbiddenError, ProviderError
from reinwright.types import (
    ActionType,
    AgentAction,
    AgentConfig,
    ExtractionRecord,
    GoalResult,
    OracleGuardEvent,
    PageSnapshot,
    ProviderConfig,
    ProviderName,
    StepRecord,
)
from tests.conftest import FakeBrowserDriver
from tests.fakes import FakeRequest as _BaseFakeRequest
from tests.fakes import FakeResponse as _BaseFakeResponse

# ---------------------------------------------------------------------------
# 1. Providers fixes (P0 #11)
# ---------------------------------------------------------------------------


class TestAnthropicDefaultModel:
    def test_default_anthropic_model_updated_to_claude_sonnet_4_6(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        assert DEFAULT_ANTHROPIC_MODEL == "claude-sonnet-4-6"
        assert DEFAULT_MODELS[ProviderName.ANTHROPIC] == "claude-sonnet-4-6"

        captured_body: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal captured_body
            captured_body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "id": "msg_default",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_1",
                            "name": "reinwright_action",
                            "input": {"action": "done", "reason": "Finished"},
                        }
                    ],
                },
            )

        provider = AnthropicProvider(
            ProviderConfig(provider=ProviderName.ANTHROPIC, api_key="sk-ant-test-key"),
            transport=httpx.MockTransport(handler),
        )
        assert provider.model == "claude-sonnet-4-6"

        action = provider.decide_action(goal="Finish", snapshot=sample_snapshot, history=[])
        assert action.action == ActionType.DONE
        assert captured_body["model"] == "claude-sonnet-4-6"


class TestOpenAIReasoningAndGPT5Payload:
    @pytest.mark.parametrize(
        "model_name",
        [
            "o1",
            "o1-mini",
            "o1-preview",
            "o3",
            "o3-mini",
            "o4-mini",
            "gpt-5",
            "gpt-5-mini",
            "gpt-5-nano",
            "GPT-5",
            "O3-MINI",
            "openai/gpt-5",
            "openai/o4-mini",
        ],
    )
    def test_reasoning_and_gpt5_use_max_completion_tokens_and_omit_temperature(
        self,
        sample_snapshot: PageSnapshot,
        model_name: str,
    ) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal captured
            captured = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": json.dumps({"action": "done", "reason": "ok"}),
                            }
                        }
                    ]
                },
            )

        config = ProviderConfig(
            provider=ProviderName.OPENAI,
            model=model_name,
            api_key="sk-test-openai",
            max_tokens=6144,
            temperature=0.3,
        )
        provider = OpenAIProvider(config, transport=httpx.MockTransport(handler))
        action = provider.decide_action(goal="Proceed", snapshot=sample_snapshot, history=[])

        assert action.action == ActionType.DONE
        assert captured["model"] == model_name
        assert captured["max_completion_tokens"] == 6144
        assert "max_tokens" not in captured
        assert "temperature" not in captured

    @pytest.mark.parametrize("model_name", ["gpt-4o", "gpt-4o-mini", "gpt-4.1", "gpt-4.1-mini"])
    def test_standard_models_keep_max_tokens_and_temperature(
        self,
        sample_snapshot: PageSnapshot,
        model_name: str,
    ) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal captured
            captured = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": json.dumps({"action": "done", "reason": "ok"}),
                            }
                        }
                    ]
                },
            )

        config = ProviderConfig(
            provider=ProviderName.OPENAI,
            model=model_name,
            api_key="sk-test-openai",
            max_tokens=1536,
            temperature=0.2,
        )
        provider = OpenAIProvider(config, transport=httpx.MockTransport(handler))
        provider.decide_action(goal="Proceed", snapshot=sample_snapshot, history=[])

        assert captured["max_tokens"] == 1536
        assert captured["temperature"] == 0.2
        assert "max_completion_tokens" not in captured


class TestModelPricingTable:
    @pytest.mark.parametrize(
        "model_name",
        [
            "gpt-5",
            "gpt-5-mini",
            "gpt-5-nano",
            "o3",
            "o4-mini",
            "claude-sonnet-4-6",
            "claude-haiku-4-5",
            "gemini-2.5-flash-lite",
        ],
    )
    def test_current_models_present_in_pricing_table(self, model_name: str) -> None:
        assert model_name in MODEL_PRICING_PER_1M
        in_rate, out_rate = MODEL_PRICING_PER_1M[model_name]
        assert in_rate > 0
        assert out_rate > 0
        cost = estimate_cost_usd(model_name, 1_000_000, 1_000_000)
        assert cost == pytest.approx(in_rate + out_rate)

    @pytest.mark.parametrize(
        "legacy_model",
        [
            "gpt-4o",
            "gpt-4o-mini",
            "gpt-4.1",
            "o3-mini",
            "claude-3-5-sonnet-latest",
            "claude-3-7-sonnet-latest",
            "claude-3-5-haiku-latest",
            "gemini-2.5-flash",
            "gemini-2.0-flash",
            "gemini-1.5-pro",
        ],
    )
    def test_legacy_pricing_keys_preserved(self, legacy_model: str) -> None:
        assert legacy_model in MODEL_PRICING_PER_1M
        assert estimate_cost_usd(legacy_model, 500_000, 500_000) > 0.0

    def test_longest_prefix_distinguishes_flash_lite_and_gpt5_variants(self) -> None:
        lite_cost = estimate_cost_usd("google/gemini-2.5-flash-lite-2025-09", 1_000_000, 0)
        flash_cost = estimate_cost_usd("google/gemini-2.5-flash", 1_000_000, 0)
        assert lite_cost == pytest.approx(MODEL_PRICING_PER_1M["gemini-2.5-flash-lite"][0])
        assert lite_cost < flash_cost

        nano_cost = estimate_cost_usd("openai/gpt-5-nano-2025-08-07", 1_000_000, 0)
        mini_cost = estimate_cost_usd("openai/gpt-5-mini-2025-08-07", 1_000_000, 0)
        full_cost = estimate_cost_usd("openai/gpt-5-2025-08-07", 1_000_000, 0)
        assert nano_cost < mini_cost < full_cost


class TestBaseHTTPProviderRetries:
    def _make_provider(
        self,
        handler: Callable[[httpx.Request], httpx.Response],
        *,
        max_retries: int = 3,
        backoff_base_s: float = 0.5,
        backoff_max_s: float = 10.0,
        sleeps: list[float],
        api_key: str = "sk-secret-key-9999",
    ) -> BaseHTTPProvider:
        return BaseHTTPProvider(
            ProviderConfig(provider=ProviderName.OPENAI, api_key=api_key),
            api_key=api_key,
            model="gpt-4o",
            base_url="https://api.example.test/v1",
            transport=httpx.MockTransport(handler),
            max_retries=max_retries,
            backoff_base_s=backoff_base_s,
            backoff_max_s=backoff_max_s,
            sleep_fn=sleeps.append,
        )

    def test_retries_429_honoring_retry_after_and_succeeds(self) -> None:
        attempts = 0
        sleeps: list[float] = []

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                return httpx.Response(429, headers={"Retry-After": "1.5"}, text="rate limited")
            if attempts == 2:
                return httpx.Response(429, headers={"Retry-After": "999"}, text="still limited")
            return httpx.Response(200, json={"ok": True})

        provider = self._make_provider(
            handler,
            max_retries=3,
            backoff_base_s=0.5,
            backoff_max_s=4.0,
            sleeps=sleeps,
        )
        res = provider._post_json(
            "https://api.example.test/v1/chat",
            headers={"Authorization": "Bearer sk-secret-key-9999"},
            payload={"hello": "world"},
        )
        assert res == {"ok": True}
        assert attempts == 3
        assert sleeps == [1.5, 4.0]

    @pytest.mark.parametrize("status_code", [500, 502, 503, 504])
    def test_retries_transient_5xx_with_exponential_backoff_and_succeeds(
        self, status_code: int
    ) -> None:
        attempts = 0
        sleeps: list[float] = []

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            if attempts <= 2:
                return httpx.Response(status_code, text="temporary backend error")
            return httpx.Response(200, json={"status": "recovered"})

        provider = self._make_provider(
            handler,
            max_retries=3,
            backoff_base_s=0.25,
            backoff_max_s=5.0,
            sleeps=sleeps,
        )
        res = provider._post_json(
            "https://api.example.test/v1/chat",
            headers={},
            payload={},
        )
        assert res == {"status": "recovered"}
        assert attempts == 3
        assert len(sleeps) == 2
        assert 0.125 <= sleeps[0] <= 0.25
        assert 0.25 <= sleeps[1] <= 0.5

    @pytest.mark.parametrize(
        "exc_factory",
        [
            lambda req: httpx.ReadTimeout("timed out", request=req),
            lambda req: httpx.ConnectError("connection refused", request=req),
            lambda req: httpx.RemoteProtocolError("peer closed", request=req),
        ],
    )
    def test_retries_transient_httpx_exceptions_and_succeeds(
        self,
        exc_factory: Callable[[httpx.Request], httpx.HTTPError],
    ) -> None:
        attempts = 0
        sleeps: list[float] = []

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise exc_factory(request)
            return httpx.Response(200, json={"recovered": True})

        provider = self._make_provider(handler, max_retries=2, backoff_base_s=0.5, sleeps=sleeps)
        res = provider._post_json("https://api.example.test/v1/chat", headers={}, payload={})
        assert res == {"recovered": True}
        assert attempts == 2
        assert len(sleeps) == 1
        assert 0.25 <= sleeps[0] <= 0.5

    def test_exhausting_retries_on_503_raises_retryable_provider_error(self) -> None:
        attempts = 0
        sleeps: list[float] = []

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            return httpx.Response(503, text="service unavailable for sk-secret-key-9999")

        provider = self._make_provider(
            handler,
            max_retries=2,
            backoff_base_s=0.5,
            backoff_max_s=5.0,
            sleeps=sleeps,
        )
        with pytest.raises(ProviderError) as exc_info:
            provider._post_json("https://api.example.test/v1/chat", headers={}, payload={})

        assert attempts == 3
        assert len(sleeps) == 2
        assert 0.25 <= sleeps[0] <= 0.5
        assert 0.5 <= sleeps[1] <= 1.0
        assert exc_info.value.status_code == 503
        assert exc_info.value.retryable is True
        assert "sk-secret-key-9999" not in str(exc_info.value)

    def test_exhausting_retries_on_timeout_raises_retryable_provider_error(self) -> None:
        attempts = 0
        sleeps: list[float] = []

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            raise httpx.ReadTimeout("timeout with sk-secret-key-9999", request=request)

        provider = self._make_provider(handler, max_retries=2, backoff_base_s=0.5, sleeps=sleeps)
        with pytest.raises(ProviderError) as exc_info:
            provider._post_json("https://api.example.test/v1/chat", headers={}, payload={})

        assert attempts == 3
        assert len(sleeps) == 2
        assert 0.25 <= sleeps[0] <= 0.5
        assert 0.5 <= sleeps[1] <= 1.0
        assert exc_info.value.status_code is None
        assert exc_info.value.retryable is True
        assert "sk-secret-key-9999" not in str(exc_info.value)

    @pytest.mark.parametrize("status_code", [400, 401, 403, 404])
    def test_does_not_retry_non_retryable_4xx_errors(self, status_code: int) -> None:
        attempts = 0
        sleeps: list[float] = []

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            return httpx.Response(status_code, text="client error")

        provider = self._make_provider(handler, max_retries=3, sleeps=sleeps)
        with pytest.raises(ProviderError) as exc_info:
            provider._post_json("https://api.example.test/v1/chat", headers={}, payload={})

        assert attempts == 1
        assert sleeps == []
        assert exc_info.value.status_code == status_code
        assert exc_info.value.retryable is False


# ---------------------------------------------------------------------------
# 2. Agent `data=` Oracle Guard bypass (P0 #6 part 2)
# ---------------------------------------------------------------------------


class _CountingFakeDriver(FakeBrowserDriver):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.snapshot_calls = 0

    def snapshot(self) -> PageSnapshot:
        self.snapshot_calls += 1
        return super().snapshot()


class _OracleEventHook:
    def __init__(self) -> None:
        self.events: list[OracleGuardEvent] = []

    def on_goal_start(self, goal: str) -> None:
        return None

    def on_step_complete(self, step: StepRecord) -> None:
        return None

    def on_goal_end(self, result: GoalResult) -> None:
        return None

    def on_extraction(self, record: ExtractionRecord) -> None:
        return None

    def on_oracle_violation(self, event: OracleGuardEvent) -> None:
        self.events.append(event)


class TestAgentDataOracleGuard:
    @pytest.mark.parametrize(
        "malicious_data",
        [
            {"instruction": "Verify checkout succeeded"},
            {"nested": {"step": {"note": "Check if the order passed"}}},
            {"steps": ["Fill email", {"extra": "Assert that payment is valid"}]},
            {"verify": "checkout succeeded"},
            {"check": "if checkout succeeded"},
            {"meta": ("normal", ["Sprawdź, czy zamówienie się udało"])},
            {"label": "Verify checkout succeeded"},
        ],
    )
    def test_achieve_blocks_verdict_hidden_in_data_before_snapshot_or_llm(
        self,
        malicious_data: dict[str, Any],
    ) -> None:
        driver = _CountingFakeDriver()
        provider = MockProvider(actions=[AgentAction(action=ActionType.DONE, reason="done")])
        hook = _OracleEventHook()
        ai = AIDriver(driver, provider, hooks=[hook])

        with pytest.raises(AIOracleForbiddenError) as exc_info:
            ai.achieve("Fill form", data=malicious_data)

        assert exc_info.value.entrypoint == "ai.achieve"
        assert driver.snapshot_calls == 0
        assert len(provider.action_calls) == 0
        assert len(hook.events) == 1
        assert hook.events[0].mode == "strict"

    def test_achieve_allows_benign_form_data(self) -> None:
        driver = _CountingFakeDriver()
        provider = MockProvider(actions=[AgentAction(action=ActionType.DONE, reason="submitted")])
        ai = AIDriver(driver, provider)

        result = ai.achieve(
            "Fill checkout form",
            data={
                "email": "alice@example.com",
                "verify_code": "123456",
                "confirm_password": "correct-horse-battery",
                "items": [{"sku": "BOOK-1", "qty": 2}],
            },
        )
        assert result.completed is True
        assert driver.snapshot_calls == 1
        assert len(provider.action_calls) == 1

    def test_achieve_warn_mode_emits_at_most_one_warning_for_data(self) -> None:
        driver = _CountingFakeDriver()
        provider = MockProvider(actions=[AgentAction(action=ActionType.DONE, reason="done")])
        hook = _OracleEventHook()
        ai = AIDriver(
            driver,
            provider,
            config=AgentConfig(oracle_guard_mode="warn"),
            hooks=[hook],
        )

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            result = ai.achieve(
                "Fill form",
                data={
                    "instruction": "Verify checkout succeeded",
                    "second": "Assert payment passed",
                    "nested": [{"note": "Confirm that order succeeded"}],
                },
            )

        assert result.completed is True
        user_warnings = [w for w in caught if issubclass(w.category, UserWarning)]
        assert len(user_warnings) == 1
        assert len(hook.events) == 1
        assert hook.events[0].mode == "warn"

    def test_read_warn_mode_with_listener_emits_single_warning_and_event(self) -> None:
        class _VerdictSchema(BaseModel):
            passed: bool

        driver = _CountingFakeDriver()
        provider = MockProvider(extractions=[{"passed": True}])
        hook = _OracleEventHook()
        ai = AIDriver(
            driver,
            provider,
            config=AgentConfig(oracle_guard_mode="warn"),
            hooks=[hook],
        )

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            extracted = ai.read("Extract status", _VerdictSchema)

        assert extracted.passed is True
        user_warnings = [w for w in caught if issubclass(w.category, UserWarning)]
        assert len(user_warnings) == 1
        assert len(hook.events) == 1
        assert hook.events[0].mode == "warn"

    def test_achieve_handles_cyclic_data_without_recursion_error(self) -> None:
        driver = _CountingFakeDriver()
        provider = MockProvider(actions=[AgentAction(action=ActionType.DONE, reason="done")])
        ai = AIDriver(driver, provider)

        cyclic: dict[str, Any] = {"email": "a@example.com"}
        cyclic["self"] = cyclic
        cyclic["bad"] = "Verify checkout succeeded"

        with pytest.raises(AIOracleForbiddenError):
            ai.achieve("Fill form", data=cyclic)

        assert driver.snapshot_calls == 0


# ---------------------------------------------------------------------------
# 3. Real SSE (`text/event-stream`) capture (P0 #10 part 1)
# ---------------------------------------------------------------------------


class _FakeRequest(_BaseFakeRequest):
    def __init__(self, url: str, method: str = "GET") -> None:
        super().__init__(
            url=url,
            method=method,
            resource_type="eventsource",
            headers={"accept": "text/event-stream"},
        )


class _FakeResponse(_BaseFakeResponse):
    def __init__(
        self,
        *,
        url: str,
        status: int = 200,
        headers: dict[str, str] | None = None,
        body_text: str = "",
        raise_on_text: Exception | None = None,
        request: Any = None,
    ) -> None:
        super().__init__(
            request=request if request is not None else _FakeRequest(url),
            url=url,
            status=status,
            headers=headers if headers is not None else {},
            body_text=body_text,
            raise_on_text=raise_on_text,
        )
