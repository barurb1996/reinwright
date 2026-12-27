"""Structural Protocols (ABCs) decoupling `core`, `harness`, and `reporter`.

Each Phase 2 subsystem implements or consumes these protocols so that components
remain independently testable and free of circular imports.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from reinwright.types import (
    ActionOutcome,
    AgentAction,
    ElementMark,
    ExtractionRecord,
    GoalResult,
    MockRouteConfig,
    NetworkRecord,
    PageSnapshot,
    StepRecord,
    TestEvidence,
    TokenUsage,
)


@runtime_checkable
class LLMProvider(Protocol):
    """Contract implemented by all native LLM provider adapters and MockProvider."""

    @property
    def name(self) -> str:
        """Short provider identifier (e.g. 'openai', 'anthropic', 'gemini', 'mock')."""
        ...

    def decide_action(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
    ) -> AgentAction:
        """Choose the next browser action given the goal, grounded snapshot, and history."""
        ...

    def extract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool = True,
    ) -> Any:
        """Extract raw structured data matching `json_schema` from the current page."""
        ...


@runtime_checkable
class AsyncLLMProvider(Protocol):
    """Native asynchronous contract implemented by async-capable LLM providers."""

    @property
    def name(self) -> str:
        """Short provider identifier (e.g. 'openai', 'anthropic', 'gemini', 'mock')."""
        ...

    async def adecide_action(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
    ) -> AgentAction:
        """Asynchronously choose the next browser action for the goal and snapshot."""
        ...

    async def aextract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool = True,
    ) -> Any:
        """Asynchronously extract raw structured data matching `json_schema`."""
        ...


@runtime_checkable
class BrowserDriver(Protocol):
    """Contract implemented by PlaywrightDriver and offline FakeBrowserDriver."""

    def goto(self, url: str) -> None:
        """Navigate the active page to `url`."""
        ...

    def snapshot(self) -> PageSnapshot:
        """Capture current URL, title, Set-of-Mark elements, text, and screenshots."""
        ...

    def execute_action(
        self,
        action: AgentAction,
        marks: Sequence[ElementMark],
    ) -> ActionOutcome:
        """Execute a single proposed action against the browser page."""
        ...

    def current_url(self) -> str:
        """Return the current page URL."""
        ...

    def title(self) -> str:
        """Return the current page title."""
        ...

    def page_text(self) -> str:
        """Return visible body text of the current page."""
        ...

    def cookies(self) -> list[dict[str, Any]]:
        """Return current browser context cookies."""
        ...

    def local_storage(self) -> dict[str, str]:
        """Return key/value pairs from `window.localStorage`."""
        ...

    def attach_observer(
        self,
        *,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
    ) -> None:
        """Register deterministic runtime observers on the browser session."""
        ...

    def close(self) -> None:
        """Release browser resources cleanly."""
        ...


@runtime_checkable
class AsyncBrowserDriver(Protocol):
    """Native async contract implemented by AsyncPlaywrightDriver and async test doubles."""

    async def goto(self, url: str) -> None:
        """Navigate the active page to `url`."""
        ...

    async def snapshot(self) -> PageSnapshot:
        """Capture current URL, title, Set-of-Mark elements, text, and screenshots."""
        ...

    async def execute_action(
        self,
        action: AgentAction,
        marks: Sequence[ElementMark],
    ) -> ActionOutcome:
        """Execute a single proposed action against the browser page."""
        ...

    async def current_url(self) -> str:
        """Return the current page URL."""
        ...

    async def title(self) -> str:
        """Return the current page title."""
        ...

    async def page_text(self) -> str:
        """Return visible body text of the current page."""
        ...

    async def cookies(self) -> list[dict[str, Any]]:
        """Return current browser context cookies."""
        ...

    async def local_storage(self) -> dict[str, str]:
        """Return key/value pairs from `window.localStorage`."""
        ...

    def attach_observer(
        self,
        *,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
    ) -> None:
        """Register deterministic runtime observers on the browser session."""
        ...

    async def aclose(self) -> None:
        """Asynchronously release browser resources cleanly."""
        ...


@runtime_checkable
class HarnessHook(Protocol):
    """Lifecycle hook allowing AssertionHarness to audit every AI step & extraction."""

    def on_goal_start(self, goal: str) -> None:
        """Called before the AI actuator begins driving toward `goal`."""
        ...

    def on_step_complete(self, step: StepRecord) -> None:
        """Called immediately after each AI driving step executes."""
        ...

    def on_goal_end(self, result: GoalResult) -> None:
        """Called when `ai.achieve()` finishes (completed or stopped)."""
        ...

    def on_extraction(self, record: ExtractionRecord) -> None:
        """Called after each `ai.read()` attempt (whether valid or failed)."""
        ...


@runtime_checkable
class EvidenceSink(Protocol):
    """Contract implemented by reporters that render or persist TestEvidence."""

    def write(
        self,
        evidences: Sequence[TestEvidence],
        output_path: str | Path,
    ) -> Path:
        """Persist or render evidence records to `output_path` and return the written path."""
        ...


@runtime_checkable
class TokenAwareProvider(Protocol):
    """Optional protocol for LLM providers that expose token and cost telemetry."""

    @property
    def last_token_usage(self) -> TokenUsage | None:
        """Token usage recorded by the most recent LLM call, if available."""
        ...

    @property
    def total_token_usage(self) -> TokenUsage:
        """Cumulative token usage across all calls on this provider instance."""
        ...


@runtime_checkable
class RouteMockableDriver(Protocol):
    """Optional protocol for browser drivers supporting network route interception."""

    def mock_route(self, config: MockRouteConfig) -> None:
        """Register a deterministic route mock or abort rule."""
        ...

    def clear_routes(self) -> None:
        """Remove all registered route mocks."""
        ...


@runtime_checkable
class AsyncRouteMockableDriver(Protocol):
    """Optional async protocol for browser drivers supporting network route interception."""

    async def mock_route(self, config: MockRouteConfig) -> None:
        """Register a deterministic route mock or abort rule."""
        ...

    async def clear_routes(self) -> None:
        """Remove all registered route mocks."""
        ...


@runtime_checkable
class APIClientProtocol(Protocol):
    """Contract implemented by deterministic HTTP/API test clients."""

    def get(self, path: str, **kwargs: Any) -> Any:
        """Dispatch an HTTP GET request to `path`."""
        ...

    def post(self, path: str, **kwargs: Any) -> Any:
        """Dispatch an HTTP POST request to `path`."""
        ...

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        """Dispatch an HTTP request with the given `method` and `path`."""
        ...
