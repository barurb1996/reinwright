"""Reinwright — Zero-Trust AI Testing Platform ("AI Drives & Probes, Human Judges").

Public API surface:
- AI Actuator & Sensor: `AIDriver`, `PlaywrightDriver`, `create_provider`,
  `OpenAIProvider`, `AnthropicProvider`, `GeminiProvider`, `OllamaProvider`,
  `MockProvider`, `ReplayCacheStore`, `compare_screenshots`
- API & Contract Testing: `ReinwrightAPIClient`, `APIResponse`, `AIAPIExplorer`,
  `OpenAPIValidator`, `ContractVerifier`, `detect_schema_drift`
- Performance & SLA: `LoadRunner`, `SLAGate`, `compare_perf_baselines`
- Human Assertion Harness: `AssertionHarness`, `ZeroTrustEvaluator`
- Evidence Reporters: `HTMLReportSink`, `JUnitXMLSink`, `SARIFSink`,
  `generate_html_report`, `render_html_report`, `save_evidence`,
  `load_evidence`, `merge_evidences`, `format_terminal_summary`
- Shared Contracts: Pydantic types, Protocols, and Exceptions
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from reinwright.exceptions import (
    AccessibilityViolationError,
    ActionExecutionError,
    ContractSchemaError,
    ContractViolationError,
    GoalTimeoutError,
    InvariantViolationError,
    MaxStepsExceededError,
    NetworkContractError,
    ProviderError,
    ReinwrightError,
    ReplayCacheError,
    SecurityViolationError,
    SensorValidationError,
    SLABudgetError,
    VisualRegressionError,
    ZeroTrustViolationError,
)
from reinwright.protocols import (
    APIClientProtocol,
    BrowserDriver,
    EvidenceSink,
    HarnessHook,
    LLMProvider,
    RouteMockableDriver,
    TokenAwareProvider,
)
from reinwright.types import (
    A11yImpact,
    A11yReport,
    A11yViolation,
    ActionOutcome,
    ActionType,
    AgentAction,
    AgentConfig,
    APIExploreConfig,
    APIExploreReport,
    AssertionResult,
    BoundingBox,
    CacheMode,
    CDCContract,
    CDCInteraction,
    ContractViolation,
    ElementMark,
    ExtractionRecord,
    GoalResult,
    InvariantConfig,
    InvariantViolation,
    LoadProfile,
    LoadTarget,
    LoadTestConfig,
    LoadTestResult,
    MaskRegion,
    MockRouteConfig,
    NetworkExpectation,
    NetworkRecord,
    PageSnapshot,
    PerfRegressionDiff,
    ProviderConfig,
    ProviderName,
    SchemaDriftItem,
    SecurityFinding,
    SecurityReport,
    SecuritySeverity,
    SLABudget,
    StepRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
    VerificationReport,
    VisualDiffResult,
    WebSocketMessageRecord,
    WebVitalsReport,
)

if TYPE_CHECKING:
    from reinwright.api.assertions import APIResponse
    from reinwright.api.client import ReinwrightAPIClient
    from reinwright.api.explorer import AIAPIExplorer
    from reinwright.contracts.cdc import ContractVerifier
    from reinwright.contracts.drift import detect_schema_drift
    from reinwright.contracts.openapi import OpenAPIValidator
    from reinwright.core.agent import AIDriver
    from reinwright.core.driver import PlaywrightDriver
    from reinwright.core.providers import (
        AnthropicProvider,
        GeminiProvider,
        MockProvider,
        OllamaProvider,
        OpenAIProvider,
        create_provider,
    )
    from reinwright.core.replay_cache import ReplayCacheStore
    from reinwright.core.visual import compare_screenshots
    from reinwright.harness.assertions import AssertionHarness
    from reinwright.harness.evaluator import ZeroTrustEvaluator
    from reinwright.harness.playwright_bridge import (
        PlaywrightZeroTrustBridge,
        attach_playwright_page,
    )
    from reinwright.perf.load_runner import LoadRunner
    from reinwright.perf.sla import SLAGate, compare_perf_baselines
    from reinwright.reporter.html_report import (
        HTMLReportSink,
        generate_html_report,
        render_html_report,
    )
    from reinwright.reporter.junit import JUnitXMLSink
    from reinwright.reporter.merge import merge_evidences
    from reinwright.reporter.sarif import SARIFSink
    from reinwright.reporter.summary import (
        format_terminal_summary,
        load_evidence,
        save_evidence,
    )

__version__ = "1.2.0"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AIDriver": ("reinwright.core.agent", "AIDriver"),
    "PlaywrightDriver": ("reinwright.core.driver", "PlaywrightDriver"),
    "create_provider": ("reinwright.core.providers", "create_provider"),
    "OpenAIProvider": ("reinwright.core.providers", "OpenAIProvider"),
    "AnthropicProvider": ("reinwright.core.providers", "AnthropicProvider"),
    "GeminiProvider": ("reinwright.core.providers", "GeminiProvider"),
    "OllamaProvider": ("reinwright.core.providers", "OllamaProvider"),
    "MockProvider": ("reinwright.core.providers", "MockProvider"),
    "ReplayCacheStore": ("reinwright.core.replay_cache", "ReplayCacheStore"),
    "compare_screenshots": ("reinwright.core.visual", "compare_screenshots"),
    "ReinwrightAPIClient": ("reinwright.api.client", "ReinwrightAPIClient"),
    "APIResponse": ("reinwright.api.assertions", "APIResponse"),
    "AIAPIExplorer": ("reinwright.api.explorer", "AIAPIExplorer"),
    "OpenAPIValidator": ("reinwright.contracts.openapi", "OpenAPIValidator"),
    "ContractVerifier": ("reinwright.contracts.cdc", "ContractVerifier"),
    "detect_schema_drift": ("reinwright.contracts.drift", "detect_schema_drift"),
    "LoadRunner": ("reinwright.perf.load_runner", "LoadRunner"),
    "SLAGate": ("reinwright.perf.sla", "SLAGate"),
    "compare_perf_baselines": ("reinwright.perf.sla", "compare_perf_baselines"),
    "AssertionHarness": ("reinwright.harness.assertions", "AssertionHarness"),
    "ZeroTrustEvaluator": ("reinwright.harness.evaluator", "ZeroTrustEvaluator"),
    "PlaywrightZeroTrustBridge": (
        "reinwright.harness.playwright_bridge",
        "PlaywrightZeroTrustBridge",
    ),
    "attach_playwright_page": (
        "reinwright.harness.playwright_bridge",
        "attach_playwright_page",
    ),
    "HTMLReportSink": ("reinwright.reporter.html_report", "HTMLReportSink"),
    "generate_html_report": ("reinwright.reporter.html_report", "generate_html_report"),
    "render_html_report": ("reinwright.reporter.html_report", "render_html_report"),
    "JUnitXMLSink": ("reinwright.reporter.junit", "JUnitXMLSink"),
    "SARIFSink": ("reinwright.reporter.sarif", "SARIFSink"),
    "save_evidence": ("reinwright.reporter.summary", "save_evidence"),
    "load_evidence": ("reinwright.reporter.summary", "load_evidence"),
    "merge_evidences": ("reinwright.reporter.merge", "merge_evidences"),
    "format_terminal_summary": ("reinwright.reporter.summary", "format_terminal_summary"),
}

__all__ = [
    "__version__",
    # Exceptions
    "ReinwrightError",
    "ZeroTrustViolationError",
    "InvariantViolationError",
    "NetworkContractError",
    "ContractViolationError",
    "SLABudgetError",
    "AccessibilityViolationError",
    "SecurityViolationError",
    "VisualRegressionError",
    "ReplayCacheError",
    "ContractSchemaError",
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
    "TokenAwareProvider",
    "RouteMockableDriver",
    "APIClientProtocol",
    # Types & Enums
    "A11yImpact",
    "A11yReport",
    "A11yViolation",
    "ActionOutcome",
    "ActionType",
    "AgentAction",
    "AgentConfig",
    "APIExploreConfig",
    "APIExploreReport",
    "AssertionResult",
    "BoundingBox",
    "CacheMode",
    "CDCContract",
    "CDCInteraction",
    "ContractViolation",
    "ElementMark",
    "ExtractionRecord",
    "GoalResult",
    "InvariantConfig",
    "InvariantViolation",
    "LoadProfile",
    "LoadTarget",
    "LoadTestConfig",
    "LoadTestResult",
    "MaskRegion",
    "MockRouteConfig",
    "NetworkExpectation",
    "NetworkRecord",
    "PageSnapshot",
    "PerfRegressionDiff",
    "ProviderConfig",
    "ProviderName",
    "SchemaDriftItem",
    "SecurityFinding",
    "SecurityReport",
    "SecuritySeverity",
    "SLABudget",
    "StepRecord",
    "TestEvidence",
    "TestStatus",
    "TokenUsage",
    "VerificationReport",
    "VisualDiffResult",
    "WebSocketMessageRecord",
    "WebVitalsReport",
    # Lazy subsystem exports
    "AIDriver",
    "PlaywrightDriver",
    "create_provider",
    "OpenAIProvider",
    "AnthropicProvider",
    "GeminiProvider",
    "OllamaProvider",
    "MockProvider",
    "ReplayCacheStore",
    "compare_screenshots",
    "ReinwrightAPIClient",
    "APIResponse",
    "AIAPIExplorer",
    "OpenAPIValidator",
    "ContractVerifier",
    "detect_schema_drift",
    "LoadRunner",
    "SLAGate",
    "compare_perf_baselines",
    "AssertionHarness",
    "ZeroTrustEvaluator",
    "PlaywrightZeroTrustBridge",
    "attach_playwright_page",
    "HTMLReportSink",
    "generate_html_report",
    "render_html_report",
    "JUnitXMLSink",
    "SARIFSink",
    "save_evidence",
    "load_evidence",
    "merge_evidences",
    "format_terminal_summary",
]


def __getattr__(name: str) -> Any:
    if name in _LAZY_EXPORTS:
        module_name, attr_name = _LAZY_EXPORTS[name]
        module = importlib.import_module(module_name)
        return getattr(module, attr_name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
