"""Reinwright — Zero-Trust AI E2E testing framework ("AI Drives, Human Judges").

Public API surface:
- AI Actuator & Sensor: `AIDriver`, `PlaywrightDriver`, `create_provider`,
  `OpenAIProvider`, `AnthropicProvider`, `GeminiProvider`, `MockProvider`
- Human Assertion Harness: `AssertionHarness`, `ZeroTrustEvaluator`
- Evidence Reporter: `HTMLReportSink`, `generate_html_report`, `render_html_report`,
  `save_evidence`, `load_evidence`, `format_terminal_summary`
- Shared Contracts: Pydantic types, Protocols, and Exceptions
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from reinwright.exceptions import (
    ActionExecutionError,
    GoalTimeoutError,
    InvariantViolationError,
    MaxStepsExceededError,
    NetworkContractError,
    ProviderError,
    ReinwrightError,
    SensorValidationError,
    ZeroTrustViolationError,
)
from reinwright.protocols import (
    BrowserDriver,
    EvidenceSink,
    HarnessHook,
    LLMProvider,
)
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AgentConfig,
    AssertionResult,
    BoundingBox,
    ElementMark,
    ExtractionRecord,
    GoalResult,
    InvariantConfig,
    InvariantViolation,
    NetworkExpectation,
    NetworkRecord,
    PageSnapshot,
    ProviderConfig,
    ProviderName,
    StepRecord,
    TestEvidence,
    TestStatus,
    VerificationReport,
)

if TYPE_CHECKING:
    from reinwright.core.agent import AIDriver
    from reinwright.core.driver import PlaywrightDriver
    from reinwright.core.providers import (
        AnthropicProvider,
        GeminiProvider,
        MockProvider,
        OpenAIProvider,
        create_provider,
    )
    from reinwright.harness.assertions import AssertionHarness
    from reinwright.harness.evaluator import ZeroTrustEvaluator
    from reinwright.reporter.html_report import (
        HTMLReportSink,
        generate_html_report,
        render_html_report,
    )
    from reinwright.reporter.summary import (
        format_terminal_summary,
        load_evidence,
        save_evidence,
    )

__version__ = "0.1.0"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AIDriver": ("reinwright.core.agent", "AIDriver"),
    "PlaywrightDriver": ("reinwright.core.driver", "PlaywrightDriver"),
    "create_provider": ("reinwright.core.providers", "create_provider"),
    "OpenAIProvider": ("reinwright.core.providers", "OpenAIProvider"),
    "AnthropicProvider": ("reinwright.core.providers", "AnthropicProvider"),
    "GeminiProvider": ("reinwright.core.providers", "GeminiProvider"),
    "MockProvider": ("reinwright.core.providers", "MockProvider"),
    "AssertionHarness": ("reinwright.harness.assertions", "AssertionHarness"),
    "ZeroTrustEvaluator": ("reinwright.harness.evaluator", "ZeroTrustEvaluator"),
    "HTMLReportSink": ("reinwright.reporter.html_report", "HTMLReportSink"),
    "generate_html_report": ("reinwright.reporter.html_report", "generate_html_report"),
    "render_html_report": ("reinwright.reporter.html_report", "render_html_report"),
    "save_evidence": ("reinwright.reporter.summary", "save_evidence"),
    "load_evidence": ("reinwright.reporter.summary", "load_evidence"),
    "format_terminal_summary": ("reinwright.reporter.summary", "format_terminal_summary"),
}

__all__ = [
    "__version__",
    # Exceptions
    "ReinwrightError",
    "ZeroTrustViolationError",
    "InvariantViolationError",
    "NetworkContractError",
    "MaxStepsExceededError",
    "GoalTimeoutError",
    "ActionExecutionError",
    "SensorValidationError",
    "ProviderError",
    # Protocols
    "BrowserDriver",
    "EvidenceSink",
    "HarnessHook",
    "LLMProvider",
    # Types
    "ActionOutcome",
    "ActionType",
    "AgentAction",
    "AgentConfig",
    "AssertionResult",
    "BoundingBox",
    "ElementMark",
    "ExtractionRecord",
    "GoalResult",
    "InvariantConfig",
    "InvariantViolation",
    "NetworkExpectation",
    "NetworkRecord",
    "PageSnapshot",
    "ProviderConfig",
    "ProviderName",
    "StepRecord",
    "TestEvidence",
    "TestStatus",
    "VerificationReport",
    # Lazy subsystem exports
    "AIDriver",
    "PlaywrightDriver",
    "create_provider",
    "OpenAIProvider",
    "AnthropicProvider",
    "GeminiProvider",
    "MockProvider",
    "AssertionHarness",
    "ZeroTrustEvaluator",
    "HTMLReportSink",
    "generate_html_report",
    "render_html_report",
    "save_evidence",
    "load_evidence",
    "format_terminal_summary",
]


def __getattr__(name: str) -> Any:
    if name in _LAZY_EXPORTS:
        module_name, attr_name = _LAZY_EXPORTS[name]
        module = importlib.import_module(module_name)
        return getattr(module, attr_name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
