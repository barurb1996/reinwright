"""Deterministic scripted `MockProvider` for 100% offline unit & integration tests."""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from typing import Any

from reinwright.exceptions import ProviderError
from reinwright.types import ActionType, AgentAction, PageSnapshot, StepRecord


class MockProvider:
    """Offline scripted implementation of `LLMProvider`."""

    def __init__(
        self,
        actions: Sequence[AgentAction | dict[str, Any]] = (),
        extractions: Sequence[Any] = (),
        *,
        exhausted_action: AgentAction | None = None,
    ) -> None:
        self._actions: deque[AgentAction] = deque(
            a if isinstance(a, AgentAction) else AgentAction.model_validate(a)
            for a in actions
        )
        self._extractions: deque[Any] = deque(extractions)
        self._exhausted_action = exhausted_action
        self.action_calls: list[dict[str, Any]] = []
        self.extract_calls: list[dict[str, Any]] = []

    @property
    def name(self) -> str:
        return "mock"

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
        if not self._extractions:
            raise ProviderError(
                "MockProvider has no scripted extraction remaining.",
                provider=self.name,
            )
        return self._extractions.popleft()
