"""Deterministic scripted `MockProvider` for 100% offline unit & integration tests."""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from typing import Any

from reinwright.exceptions import ProviderError
from reinwright.types import ActionType, AgentAction, PageSnapshot, StepRecord, TokenUsage


class MockProvider:
    """Offline scripted implementation of `LLMProvider`, `AsyncLLMProvider`, and `TokenAwareProvider`."""

    def __init__(
        self,
        actions: Sequence[AgentAction | dict[str, Any]] = (),
        extractions: Sequence[Any] = (),
        *,
        exhausted_action: AgentAction | None = None,
        token_usages: Sequence[TokenUsage | dict[str, Any]] = (),
    ) -> None:
        self._actions: deque[AgentAction] = deque(
            a if isinstance(a, AgentAction) else AgentAction.model_validate(a) for a in actions
        )
        self._extractions: deque[Any] = deque(extractions)
        self._exhausted_action = exhausted_action
        self._token_usages: deque[TokenUsage] = deque(
            u if isinstance(u, TokenUsage) else TokenUsage.model_validate(u) for u in token_usages
        )
        self._last_token_usage: TokenUsage | None = None
        self._total_token_usage = TokenUsage(model="mock", provider="mock")
        self.action_calls: list[dict[str, Any]] = []
        self.extract_calls: list[dict[str, Any]] = []

    @property
    def name(self) -> str:
        return "mock"

    @property
    def last_token_usage(self) -> TokenUsage | None:
        return self._last_token_usage

    @property
    def total_token_usage(self) -> TokenUsage:
        return self._total_token_usage

    def _consume_token_usage(self) -> None:
        if not self._token_usages:
            self._last_token_usage = None
            return
        usage = self._token_usages.popleft()
        if usage.total_tokens == 0 and (usage.prompt_tokens or usage.completion_tokens):
            usage = usage.model_copy(
                update={"total_tokens": usage.prompt_tokens + usage.completion_tokens}
            )
        if not usage.provider:
            usage = usage.model_copy(update={"provider": "mock"})
        if not usage.model:
            usage = usage.model_copy(update={"model": "mock"})
        self._last_token_usage = usage
        self._total_token_usage = TokenUsage(
            prompt_tokens=self._total_token_usage.prompt_tokens + usage.prompt_tokens,
            completion_tokens=self._total_token_usage.completion_tokens + usage.completion_tokens,
            total_tokens=self._total_token_usage.total_tokens + usage.total_tokens,
            cost_usd=self._total_token_usage.cost_usd + usage.cost_usd,
            model=usage.model,
            provider="mock",
            cached=False,
        )

    def decide_action(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
    ) -> AgentAction:
        self.action_calls.append(
            {
                "goal": goal,
                "snapshot": snapshot,
                "history": list(history),
                "context": context,
            }
        )
        self._consume_token_usage()
        if self._actions:
            return self._actions.popleft()
        if self._exhausted_action is not None:
            return self._exhausted_action
        return AgentAction(
            action=ActionType.DONE,
            reason="MockProvider: scripted actions exhausted",
        )

    def extract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool = True,
    ) -> Any:
        self.extract_calls.append(
            {
                "prompt": prompt,
                "json_schema": json_schema,
                "snapshot": snapshot,
                "include_screenshot": include_screenshot,
            }
        )
        self._consume_token_usage()
        if not self._extractions:
            raise ProviderError(
                "MockProvider has no scripted extraction remaining.",
                provider=self.name,
            )
        return self._extractions.popleft()

    async def adecide_action(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
    ) -> AgentAction:
        return self.decide_action(
            goal=goal,
            snapshot=snapshot,
            history=history,
            context=context,
        )

    async def aextract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool = True,
    ) -> Any:
        return self.extract(
            prompt=prompt,
            json_schema=json_schema,
            snapshot=snapshot,
            include_screenshot=include_screenshot,
        )

    def close(self) -> None:
        return None

    async def aclose(self) -> None:
        return None

    def __enter__(self) -> MockProvider:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    async def __aenter__(self) -> MockProvider:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()
