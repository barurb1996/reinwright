"""Reinwright — Zero-Trust AI Testing Platform ("AI Drives & Probes, Human Judges").

Public API surface:
- AI Actuator & Sensor: `AIDriver`, `PlaywrightDriver`, `create_provider`,
  `OpenAIProvider`, `AnthropicProvider`, `GeminiProvider`, `OllamaProvider`,
  `MockProvider`, `ReplayCacheStore`, `compare_screenshots`
- Network Chaos: `ChaosConfig`, `ChaosProfile`, `NetworkChaosController`,
  `simulate_network`
- API & Contract Testing: `ReinwrightAPIClient`, `APIResponse`, `AIAPIExplorer`,
  `OpenAPIValidator`, `ContractVerifier`, `detect_schema_drift`
- Performance & SLA: `LoadRunner`, `SLAGate`, `compare_perf_baselines`
- Human Assertion Harness & State Oracles: `AssertionHarness`, `ZeroTrustEvaluator`,
  `SQLOracle`, `WebhookCall`, `WebhookCaptureServer`, `expect_sql_row`,
  `expect_webhook`
- MCP Server: `ReinwrightMCPServer`, `run_stdio_server`
- Evidence Reporters & Historical Trends: `HTMLReportSink`, `JUnitXMLSink`,
  `SARIFSink`, `generate_html_report`, `render_html_report`, `save_evidence`,
  `load_evidence`, `merge_evidences`, `format_terminal_summary`,
  `RunSnapshot`, `TestTrendSummary`, `TrendReport`, `compute_trends`,
  `discover_evidence_files`, `evaluate_trend_gates`, `format_trends_json`,
  `format_trends_markdown`, `render_trends_html`
- Shared Contracts: Pydantic types, Protocols, and Exceptions
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from reinwright.exceptions import (
    AccessibilityViolationError,
    ActionExecutionError,
    AIOracleForbiddenError,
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
from reinwright.oracle_guard import (
    OracleGuardMode,
    validate_no_ai_oracle,
)
from reinwright.protocols import (
    APIClientProtocol,
    BrowserDriver,
    EvidenceSink,
    HarnessHook,
    LLMProvider,
    MobileDriver,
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
    AppLogRecord,
    AssertionResult,
    AuthMatrixCase,
    AuthMatrixFinding,
    AuthMatrixReport,
    BoundingBox,
    CacheMode,
    CDCContract,
    CDCInteraction,
    ContractViolation,
    DeviceProfile,
    ElementMark,
    ExtractionRecord,
    FuzzFinding,
    FuzzReport,
    GoalResult,
    IdempotencyReport,
    InvariantConfig,
    InvariantViolation,
    LoadProfile,
    LoadTarget,
    LoadTestConfig,
    LoadTestResult,
    MaskRegion,
    MobileA11yReport,
    MobileA11yViolation,
    MobileDeviceConfig,
    MobilePlatform,
    MockRouteConfig,
    NetworkExpectation,
    NetworkRecord,
    OracleGuardEvent,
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
    from reinwright.api.security_probes import (
        extract_id_by_path,
        run_auth_matrix,
        run_idempotency_probe,
    )
    from reinwright.api.transports import SyncASGITransport, build_wsgi_transport
    from reinwright.contracts.cdc import ContractVerifier
    from reinwright.contracts.drift import detect_schema_drift
    from reinwright.contracts.fuzzer import FuzzCase, generate_fuzz_cases, run_openapi_fuzz
    from reinwright.contracts.openapi import OpenAPIValidator
    from reinwright.contracts.snapshot import (
        build_traffic_snapshot,
        compare_traffic_against_snapshot,
        diff_traffic_snapshots,
        load_traffic_schema_snapshot,
        save_traffic_schema_snapshot,
    )
    from reinwright.core.agent import AIDriver
    from reinwright.core.chaos import (
        ChaosConfig,
        ChaosProfile,
        NetworkChaosController,
        simulate_network,
    )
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
    from reinwright.harness.mcp_server import ReinwrightMCPServer, run_stdio_server
    from reinwright.harness.oracles import (
        SQLOracle,
        WebhookCall,
        WebhookCaptureServer,
        expect_sql_row,
        expect_webhook,
    )
    from reinwright.harness.playwright_bridge import (
        PlaywrightZeroTrustBridge,
        attach_playwright_page,
    )
    from reinwright.harness.upstream_mock import (
        UpstreamChaosProfile,
        UpstreamMockServer,
        UpstreamRequest,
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
    from reinwright.reporter.trends import (
        RunSnapshot,
        TestTrendSummary,
        TrendReport,
        compute_trends,
        discover_evidence_files,
        evaluate_trend_gates,
        format_trends_json,
        format_trends_markdown,
        render_trends_html,
    )

__version__ = "1.6.0"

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
    "ChaosConfig": ("reinwright.core.chaos", "ChaosConfig"),
    "ChaosProfile": ("reinwright.core.chaos", "ChaosProfile"),
    "NetworkChaosController": ("reinwright.core.chaos", "NetworkChaosController"),
    "simulate_network": ("reinwright.core.chaos", "simulate_network"),
    "ReinwrightAPIClient": ("reinwright.api.client", "ReinwrightAPIClient"),
    "APIResponse": ("reinwright.api.assertions", "APIResponse"),
    "AIAPIExplorer": ("reinwright.api.explorer", "AIAPIExplorer"),
    "SyncASGITransport": ("reinwright.api.transports", "SyncASGITransport"),
    "build_wsgi_transport": ("reinwright.api.transports", "build_wsgi_transport"),
    "extract_id_by_path": ("reinwright.api.security_probes", "extract_id_by_path"),
    "run_auth_matrix": ("reinwright.api.security_probes", "run_auth_matrix"),
    "run_idempotency_probe": ("reinwright.api.security_probes", "run_idempotency_probe"),
    "OpenAPIValidator": ("reinwright.contracts.openapi", "OpenAPIValidator"),
    "ContractVerifier": ("reinwright.contracts.cdc", "ContractVerifier"),
    "detect_schema_drift": ("reinwright.contracts.drift", "detect_schema_drift"),
    "FuzzCase": ("reinwright.contracts.fuzzer", "FuzzCase"),
    "generate_fuzz_cases": ("reinwright.contracts.fuzzer", "generate_fuzz_cases"),
    "run_openapi_fuzz": ("reinwright.contracts.fuzzer", "run_openapi_fuzz"),
    "build_traffic_snapshot": ("reinwright.contracts.snapshot", "build_traffic_snapshot"),
    "save_traffic_schema_snapshot": (
        "reinwright.contracts.snapshot",
        "save_traffic_schema_snapshot",
    ),
    "load_traffic_schema_snapshot": (
        "reinwright.contracts.snapshot",
        "load_traffic_schema_snapshot",
    ),
    "diff_traffic_snapshots": ("reinwright.contracts.snapshot", "diff_traffic_snapshots"),
    "compare_traffic_against_snapshot": (
        "reinwright.contracts.snapshot",
        "compare_traffic_against_snapshot",
    ),
    "LoadRunner": ("reinwright.perf.load_runner", "LoadRunner"),
    "SLAGate": ("reinwright.perf.sla", "SLAGate"),
    "compare_perf_baselines": ("reinwright.perf.sla", "compare_perf_baselines"),
    "AssertionHarness": ("reinwright.harness.assertions", "AssertionHarness"),
    "ZeroTrustEvaluator": ("reinwright.harness.evaluator", "ZeroTrustEvaluator"),
    "ReinwrightMCPServer": ("reinwright.harness.mcp_server", "ReinwrightMCPServer"),
    "run_stdio_server": ("reinwright.harness.mcp_server", "run_stdio_server"),
    "SQLOracle": ("reinwright.harness.oracles", "SQLOracle"),
    "WebhookCall": ("reinwright.harness.oracles", "WebhookCall"),
    "WebhookCaptureServer": ("reinwright.harness.oracles", "WebhookCaptureServer"),
    "expect_sql_row": ("reinwright.harness.oracles", "expect_sql_row"),
    "expect_webhook": ("reinwright.harness.oracles", "expect_webhook"),
    "PlaywrightZeroTrustBridge": (
        "reinwright.harness.playwright_bridge",
        "PlaywrightZeroTrustBridge",
    ),
    "attach_playwright_page": (
        "reinwright.harness.playwright_bridge",
        "attach_playwright_page",
    ),
    "UpstreamChaosProfile": ("reinwright.harness.upstream_mock", "UpstreamChaosProfile"),
    "UpstreamMockServer": ("reinwright.harness.upstream_mock", "UpstreamMockServer"),
    "UpstreamRequest": ("reinwright.harness.upstream_mock", "UpstreamRequest"),
    "HTMLReportSink": ("reinwright.reporter.html_report", "HTMLReportSink"),
    "generate_html_report": ("reinwright.reporter.html_report", "generate_html_report"),
    "render_html_report": ("reinwright.reporter.html_report", "render_html_report"),
    "JUnitXMLSink": ("reinwright.reporter.junit", "JUnitXMLSink"),
    "SARIFSink": ("reinwright.reporter.sarif", "SARIFSink"),
    "save_evidence": ("reinwright.reporter.summary", "save_evidence"),
    "load_evidence": ("reinwright.reporter.summary", "load_evidence"),
    "merge_evidences": ("reinwright.reporter.merge", "merge_evidences"),
    "format_terminal_summary": ("reinwright.reporter.summary", "format_terminal_summary"),
    "RunSnapshot": ("reinwright.reporter.trends", "RunSnapshot"),
    "TestTrendSummary": ("reinwright.reporter.trends", "TestTrendSummary"),
    "TrendReport": ("reinwright.reporter.trends", "TrendReport"),
    "compute_trends": ("reinwright.reporter.trends", "compute_trends"),
    "discover_evidence_files": ("reinwright.reporter.trends", "discover_evidence_files"),
    "evaluate_trend_gates": ("reinwright.reporter.trends", "evaluate_trend_gates"),
    "format_trends_json": ("reinwright.reporter.trends", "format_trends_json"),
    "format_trends_markdown": ("reinwright.reporter.trends", "format_trends_markdown"),
    "render_trends_html": ("reinwright.reporter.trends", "render_trends_html"),
}

__all__ = [
    "__version__",
    # Exceptions
    "ReinwrightError",
    "ZeroTrustViolationError",
    "AIOracleForbiddenError",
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
    # Oracle Guard
    "OracleGuardMode",
    "validate_no_ai_oracle",
    # Protocols
    "BrowserDriver",
    "MobileDriver",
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
    "AppLogRecord",
    "AssertionResult",
    "AuthMatrixCase",
    "AuthMatrixFinding",
    "AuthMatrixReport",
    "BoundingBox",
    "CacheMode",
    "CDCContract",
    "CDCInteraction",
    "ContractViolation",
    "DeviceProfile",
    "ElementMark",
    "ExtractionRecord",
    "FuzzFinding",
    "FuzzReport",
    "GoalResult",
    "IdempotencyReport",
    "InvariantConfig",
    "InvariantViolation",
    "LoadProfile",
    "LoadTarget",
    "LoadTestConfig",
    "LoadTestResult",
    "MaskRegion",
    "MobileA11yReport",
    "MobileA11yViolation",
    "MobileDeviceConfig",
    "MobilePlatform",
    "MockRouteConfig",
    "NetworkExpectation",
    "NetworkRecord",
    "OracleGuardEvent",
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
    "ChaosConfig",
    "ChaosProfile",
    "NetworkChaosController",
    "simulate_network",
    "ReinwrightAPIClient",
    "APIResponse",
    "AIAPIExplorer",
    "SyncASGITransport",
    "build_wsgi_transport",
    "extract_id_by_path",
    "run_auth_matrix",
    "run_idempotency_probe",
    "OpenAPIValidator",
    "ContractVerifier",
    "detect_schema_drift",
    "FuzzCase",
    "generate_fuzz_cases",
    "run_openapi_fuzz",
    "build_traffic_snapshot",
    "save_traffic_schema_snapshot",
    "load_traffic_schema_snapshot",
    "diff_traffic_snapshots",
    "compare_traffic_against_snapshot",
    "LoadRunner",
    "SLAGate",
    "compare_perf_baselines",
    "AssertionHarness",
    "ZeroTrustEvaluator",
    "ReinwrightMCPServer",
    "run_stdio_server",
    "SQLOracle",
    "WebhookCall",
    "WebhookCaptureServer",
    "expect_sql_row",
    "expect_webhook",
    "PlaywrightZeroTrustBridge",
    "attach_playwright_page",
    "UpstreamChaosProfile",
    "UpstreamMockServer",
    "UpstreamRequest",
    "HTMLReportSink",
    "generate_html_report",
    "render_html_report",
    "JUnitXMLSink",
    "SARIFSink",
    "save_evidence",
    "load_evidence",
    "merge_evidences",
    "format_terminal_summary",
    "RunSnapshot",
    "TestTrendSummary",
    "TrendReport",
    "compute_trends",
    "discover_evidence_files",
    "evaluate_trend_gates",
    "format_trends_json",
    "format_trends_markdown",
    "render_trends_html",
]


def __getattr__(name: str) -> Any:
    if name in _LAZY_EXPORTS:
        module_name, attr_name = _LAZY_EXPORTS[name]
        module = importlib.import_module(module_name)
        return getattr(module, attr_name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
