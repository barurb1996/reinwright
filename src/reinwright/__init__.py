"""Reinwright — Zero-Trust AI Testing Platform ("AI Drives & Probes, Human Judges").

Installation (Core + Optional Extras):
- Lightweight Core (`pydantic`, `httpx`): `pip install reinwright`
- Browser, Visual Diff & A11y (`playwright`, `pillow`, `axe-playwright-python`): `pip install "reinwright[web]"`
- Accessibility Audits (`axe-playwright-python`): `pip install "reinwright[a11y]"`
- OpenAPI / Contracts (`jsonschema`, `pyyaml`): `pip install "reinwright[openapi]"`
  (alias: `pip install "reinwright[contracts]"`)
- MCP Server (`mcp`): `pip install "reinwright[mcp]"`
- All Optional Runtime Extras: `pip install "reinwright[all]"`

Curated Public API (`__all__`):
- Package Metadata: `__version__`
- Exceptions: `ReinwrightError`, `ZeroTrustViolationError`, `AIOracleForbiddenError`
- Core Types & Config: `AgentConfig`, `ProviderConfig`, `ProviderName`,
  `TestEvidence`, `VerificationReport`, `NetworkRecord`, `SLABudget`,
  `A11yReport`, `SecurityReport`
- AI Actuator, Sensor & Eject: `AIDriver`, `AsyncAIDriver`, `PlaywrightDriver`,
  `AsyncPlaywrightDriver`, `create_provider`, `compile_cache_to_playwright`
- API & Contracts: `ReinwrightAPIClient`, `AsyncReinwrightAPIClient`, `APIResponse`,
  `OpenAPIValidator`
- Performance & SLA: `LoadRunner`, `SLAGate`
- Zero-Trust Assertion Harness: `AssertionHarness`, `AsyncAssertionHarness`,
  `ZeroTrustEvaluator`
- Evidence Sinks: `HTMLReportSink`, `JUnitXMLSink`, `SARIFSink`

All additional foundation types, protocols, exceptions, and subsystem helpers
remain importable from their canonical submodules (e.g. `reinwright.types`,
`reinwright.exceptions`, `reinwright.protocols`, `reinwright.core`,
`reinwright.api`, `reinwright.contracts`, `reinwright.perf`, `reinwright.harness`,
`reinwright.reporter`) and are preserved via lazy top-level re-exports for
backward compatibility.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from reinwright.exceptions import (
    AIOracleForbiddenError,
    ReinwrightError,
    ZeroTrustViolationError,
)
from reinwright.types import (
    A11yReport,
    AgentConfig,
    NetworkRecord,
    ProviderConfig,
    ProviderName,
    SecurityReport,
    SLABudget,
    TestEvidence,
    VerificationReport,
)

if TYPE_CHECKING:
    from reinwright.api.assertions import APIResponse as APIResponse
    from reinwright.api.async_client import (
        AsyncReinwrightAPIClient as AsyncReinwrightAPIClient,
    )
    from reinwright.api.async_client import (
        AsyncStreamingResponse as AsyncStreamingResponse,
    )
    from reinwright.api.async_client import SSEEvent as SSEEvent
    from reinwright.api.client import ReinwrightAPIClient as ReinwrightAPIClient
    from reinwright.api.explorer import (
        AIAPIExplorer as AIAPIExplorer,
    )
    from reinwright.api.explorer import (
        AsyncAIAPIExplorer as AsyncAIAPIExplorer,
    )
    from reinwright.api.security_probes import (
        arun_auth_matrix as arun_auth_matrix,
    )
    from reinwright.api.security_probes import (
        arun_idempotency_probe as arun_idempotency_probe,
    )
    from reinwright.api.security_probes import (
        extract_id_by_path as extract_id_by_path,
    )
    from reinwright.api.security_probes import (
        run_auth_matrix as run_auth_matrix,
    )
    from reinwright.api.security_probes import (
        run_idempotency_probe as run_idempotency_probe,
    )
    from reinwright.api.transports import (
        SyncASGITransport as SyncASGITransport,
    )
    from reinwright.api.transports import (
        build_wsgi_transport as build_wsgi_transport,
    )
    from reinwright.contracts.drift import detect_schema_drift as detect_schema_drift
    from reinwright.contracts.fuzzer import (
        FuzzCase as FuzzCase,
    )
    from reinwright.contracts.fuzzer import (
        arun_openapi_fuzz as arun_openapi_fuzz,
    )
    from reinwright.contracts.fuzzer import (
        generate_fuzz_cases as generate_fuzz_cases,
    )
    from reinwright.contracts.fuzzer import (
        run_openapi_fuzz as run_openapi_fuzz,
    )
    from reinwright.contracts.openapi import OpenAPIValidator as OpenAPIValidator
    from reinwright.contracts.snapshot import (
        build_traffic_snapshot as build_traffic_snapshot,
    )
    from reinwright.contracts.snapshot import (
        compare_traffic_against_snapshot as compare_traffic_against_snapshot,
    )
    from reinwright.contracts.snapshot import (
        diff_traffic_snapshots as diff_traffic_snapshots,
    )
    from reinwright.contracts.snapshot import (
        load_traffic_schema_snapshot as load_traffic_schema_snapshot,
    )
    from reinwright.contracts.snapshot import (
        save_traffic_schema_snapshot as save_traffic_schema_snapshot,
    )
    from reinwright.core.agent import AIDriver as AIDriver
    from reinwright.core.async_agent import AsyncAIDriver as AsyncAIDriver
    from reinwright.core.async_driver import (
        AsyncPlaywrightDriver as AsyncPlaywrightDriver,
    )
    from reinwright.core.chaos import (
        ChaosConfig as ChaosConfig,
    )
    from reinwright.core.chaos import (
        ChaosProfile as ChaosProfile,
    )
    from reinwright.core.chaos import (
        NetworkChaosController as NetworkChaosController,
    )
    from reinwright.core.chaos import (
        simulate_network as simulate_network,
    )
    from reinwright.core.compiler import EjectOptions as EjectOptions
    from reinwright.core.compiler import EjectResult as EjectResult
    from reinwright.core.compiler import (
        compile_cache_to_playwright as compile_cache_to_playwright,
    )
    from reinwright.core.compiler import (
        compile_steps_to_playwright as compile_steps_to_playwright,
    )
    from reinwright.core.driver import PlaywrightDriver as PlaywrightDriver
    from reinwright.core.grounding import (
        extract_page_snapshot_async as extract_page_snapshot_async,
    )
    from reinwright.core.providers import (
        AnthropicProvider as AnthropicProvider,
    )
    from reinwright.core.providers import (
        GeminiProvider as GeminiProvider,
    )
    from reinwright.core.providers import (
        MockProvider as MockProvider,
    )
    from reinwright.core.providers import (
        OllamaProvider as OllamaProvider,
    )
    from reinwright.core.providers import (
        OpenAIProvider as OpenAIProvider,
    )
    from reinwright.core.providers import (
        create_async_provider as create_async_provider,
    )
    from reinwright.core.providers import (
        create_provider as create_provider,
    )
    from reinwright.core.providers.async_base import (
        AsyncBaseHTTPProvider as AsyncBaseHTTPProvider,
    )
    from reinwright.core.replay_cache import ReplayCacheStore as ReplayCacheStore
    from reinwright.core.visual import compare_screenshots as compare_screenshots
    from reinwright.exceptions import (
        AccessibilityViolationError as AccessibilityViolationError,
    )
    from reinwright.exceptions import (
        ActionExecutionError as ActionExecutionError,
    )
    from reinwright.exceptions import (
        ContractSchemaError as ContractSchemaError,
    )
    from reinwright.exceptions import (
        ContractViolationError as ContractViolationError,
    )
    from reinwright.exceptions import (
        GoalTimeoutError as GoalTimeoutError,
    )
    from reinwright.exceptions import (
        InvariantViolationError as InvariantViolationError,
    )
    from reinwright.exceptions import (
        MaxStepsExceededError as MaxStepsExceededError,
    )
    from reinwright.exceptions import (
        NetworkContractError as NetworkContractError,
    )
    from reinwright.exceptions import (
        ProviderError as ProviderError,
    )
    from reinwright.exceptions import (
        ReplayCacheError as ReplayCacheError,
    )
    from reinwright.exceptions import (
        SecurityViolationError as SecurityViolationError,
    )
    from reinwright.exceptions import (
        SensorValidationError as SensorValidationError,
    )
    from reinwright.exceptions import (
        SLABudgetError as SLABudgetError,
    )
    from reinwright.exceptions import (
        VisualRegressionError as VisualRegressionError,
    )
    from reinwright.harness.assertions import AssertionHarness as AssertionHarness
    from reinwright.harness.async_harness import (
        AsyncAssertionHarness as AsyncAssertionHarness,
    )
    from reinwright.harness.async_harness import (
        AsyncNetworkChaosController as AsyncNetworkChaosController,
    )
    from reinwright.harness.async_playwright_bridge import (
        AsyncPlaywrightZeroTrustBridge as AsyncPlaywrightZeroTrustBridge,
    )
    from reinwright.harness.async_playwright_bridge import (
        attach_async_playwright_page as attach_async_playwright_page,
    )
    from reinwright.harness.evaluator import ZeroTrustEvaluator as ZeroTrustEvaluator
    from reinwright.harness.mcp_server import (
        ReinwrightMCPServer as ReinwrightMCPServer,
    )
    from reinwright.harness.mcp_server import (
        diff_api_contract as diff_api_contract,
    )
    from reinwright.harness.mcp_server import (
        inspect_failure as inspect_failure,
    )
    from reinwright.harness.mcp_server import (
        run_stdio_server as run_stdio_server,
    )
    from reinwright.harness.mcp_server import (
        verify_flow as verify_flow,
    )
    from reinwright.harness.mcp_server import (
        verify_url as verify_url,
    )
    from reinwright.harness.oracles import (
        SQLOracle as SQLOracle,
    )
    from reinwright.harness.oracles import (
        WebhookCall as WebhookCall,
    )
    from reinwright.harness.oracles import (
        WebhookCaptureServer as WebhookCaptureServer,
    )
    from reinwright.harness.oracles import (
        aexpect_sql_row as aexpect_sql_row,
    )
    from reinwright.harness.oracles import (
        expect_sql_row as expect_sql_row,
    )
    from reinwright.harness.oracles import (
        expect_webhook as expect_webhook,
    )
    from reinwright.harness.playwright_bridge import (
        PlaywrightZeroTrustBridge as PlaywrightZeroTrustBridge,
    )
    from reinwright.harness.playwright_bridge import (
        attach_playwright_page as attach_playwright_page,
    )
    from reinwright.harness.upstream_mock import (
        UpstreamChaosProfile as UpstreamChaosProfile,
    )
    from reinwright.harness.upstream_mock import (
        UpstreamMockServer as UpstreamMockServer,
    )
    from reinwright.harness.upstream_mock import (
        UpstreamRequest as UpstreamRequest,
    )
    from reinwright.oracle_guard import (
        OracleGuardMode as OracleGuardMode,
    )
    from reinwright.oracle_guard import (
        validate_no_ai_oracle as validate_no_ai_oracle,
    )
    from reinwright.perf.journey_bridge import (
        records_to_k6_script as records_to_k6_script,
    )
    from reinwright.perf.journey_bridge import (
        records_to_locust_file as records_to_locust_file,
    )
    from reinwright.perf.load_runner import LoadRunner as LoadRunner
    from reinwright.perf.sla import SLAGate as SLAGate
    from reinwright.perf.sla import compare_perf_baselines as compare_perf_baselines
    from reinwright.plugins import (
        PluginHTMLSection as PluginHTMLSection,
    )
    from reinwright.plugins import (
        PluginSARIFEntry as PluginSARIFEntry,
    )
    from reinwright.plugins import (
        ReinwrightPlugin as ReinwrightPlugin,
    )
    from reinwright.plugins import (
        discover_plugins as discover_plugins,
    )
    from reinwright.plugins import (
        get_plugins as get_plugins,
    )
    from reinwright.plugins import (
        register_plugin as register_plugin,
    )
    from reinwright.protocols import (
        APIClientProtocol as APIClientProtocol,
    )
    from reinwright.protocols import (
        AsyncBrowserDriver as AsyncBrowserDriver,
    )
    from reinwright.protocols import (
        AsyncLLMProvider as AsyncLLMProvider,
    )
    from reinwright.protocols import (
        AsyncRouteMockableDriver as AsyncRouteMockableDriver,
    )
    from reinwright.protocols import (
        BrowserDriver as BrowserDriver,
    )
    from reinwright.protocols import (
        EvidenceSink as EvidenceSink,
    )
    from reinwright.protocols import (
        HarnessHook as HarnessHook,
    )
    from reinwright.protocols import (
        LLMProvider as LLMProvider,
    )
    from reinwright.protocols import (
        RouteMockableDriver as RouteMockableDriver,
    )
    from reinwright.protocols import (
        TokenAwareProvider as TokenAwareProvider,
    )
    from reinwright.reporter.html_report import (
        HTMLReportSink as HTMLReportSink,
    )
    from reinwright.reporter.html_report import (
        generate_html_report as generate_html_report,
    )
    from reinwright.reporter.html_report import (
        render_html_report as render_html_report,
    )
    from reinwright.reporter.junit import JUnitXMLSink as JUnitXMLSink
    from reinwright.reporter.merge import merge_evidences as merge_evidences
    from reinwright.reporter.sarif import SARIFSink as SARIFSink
    from reinwright.reporter.summary import (
        format_terminal_summary as format_terminal_summary,
    )
    from reinwright.reporter.summary import (
        load_evidence as load_evidence,
    )
    from reinwright.reporter.summary import (
        save_evidence as save_evidence,
    )
    from reinwright.reporter.trends import (
        RunSnapshot as RunSnapshot,
    )
    from reinwright.reporter.trends import (
        TestTrendSummary as TestTrendSummary,
    )
    from reinwright.reporter.trends import (
        TrendReport as TrendReport,
    )
    from reinwright.reporter.trends import (
        compute_trends as compute_trends,
    )
    from reinwright.reporter.trends import (
        discover_evidence_files as discover_evidence_files,
    )
    from reinwright.reporter.trends import (
        evaluate_trend_gates as evaluate_trend_gates,
    )
    from reinwright.reporter.trends import (
        format_trends_json as format_trends_json,
    )
    from reinwright.reporter.trends import (
        format_trends_markdown as format_trends_markdown,
    )
    from reinwright.reporter.trends import (
        render_trends_html as render_trends_html,
    )
    from reinwright.types import (
        A11yImpact as A11yImpact,
    )
    from reinwright.types import (
        A11yViolation as A11yViolation,
    )
    from reinwright.types import (
        ActionOutcome as ActionOutcome,
    )
    from reinwright.types import (
        ActionType as ActionType,
    )
    from reinwright.types import (
        AgentAction as AgentAction,
    )
    from reinwright.types import (
        APIExploreConfig as APIExploreConfig,
    )
    from reinwright.types import (
        APIExploreReport as APIExploreReport,
    )
    from reinwright.types import (
        AssertionResult as AssertionResult,
    )
    from reinwright.types import (
        AuthMatrixCase as AuthMatrixCase,
    )
    from reinwright.types import (
        AuthMatrixFinding as AuthMatrixFinding,
    )
    from reinwright.types import (
        AuthMatrixReport as AuthMatrixReport,
    )
    from reinwright.types import (
        BoundingBox as BoundingBox,
    )
    from reinwright.types import (
        CacheMode as CacheMode,
    )
    from reinwright.types import (
        ContractViolation as ContractViolation,
    )
    from reinwright.types import (
        DeviceProfile as DeviceProfile,
    )
    from reinwright.types import (
        ElementMark as ElementMark,
    )
    from reinwright.types import (
        ExtractionRecord as ExtractionRecord,
    )
    from reinwright.types import (
        FuzzFinding as FuzzFinding,
    )
    from reinwright.types import (
        FuzzReport as FuzzReport,
    )
    from reinwright.types import (
        GoalResult as GoalResult,
    )
    from reinwright.types import (
        IdempotencyReport as IdempotencyReport,
    )
    from reinwright.types import (
        InvariantConfig as InvariantConfig,
    )
    from reinwright.types import (
        InvariantViolation as InvariantViolation,
    )
    from reinwright.types import (
        LoadProfile as LoadProfile,
    )
    from reinwright.types import (
        LoadTarget as LoadTarget,
    )
    from reinwright.types import (
        LoadTestConfig as LoadTestConfig,
    )
    from reinwright.types import (
        LoadTestResult as LoadTestResult,
    )
    from reinwright.types import (
        MaskRegion as MaskRegion,
    )
    from reinwright.types import (
        MockRouteConfig as MockRouteConfig,
    )
    from reinwright.types import (
        NetworkExpectation as NetworkExpectation,
    )
    from reinwright.types import (
        OracleGuardEvent as OracleGuardEvent,
    )
    from reinwright.types import (
        PageSnapshot as PageSnapshot,
    )
    from reinwright.types import (
        PerfRegressionDiff as PerfRegressionDiff,
    )
    from reinwright.types import (
        SchemaDriftItem as SchemaDriftItem,
    )
    from reinwright.types import (
        SecurityFinding as SecurityFinding,
    )
    from reinwright.types import (
        SecuritySeverity as SecuritySeverity,
    )
    from reinwright.types import (
        StepRecord as StepRecord,
    )
    from reinwright.types import (
        TestStatus as TestStatus,
    )
    from reinwright.types import (
        TokenUsage as TokenUsage,
    )
    from reinwright.types import (
        VisualDiffResult as VisualDiffResult,
    )
    from reinwright.types import (
        WebSocketMessageRecord as WebSocketMessageRecord,
    )
    from reinwright.types import (
        WebVitalsReport as WebVitalsReport,
    )

__version__ = "3.0.0"

# Curated lazy subsystem entrypoints exposed in `__all__`.
_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AIDriver": ("reinwright.core.agent", "AIDriver"),
    "AsyncAIDriver": ("reinwright.core.async_agent", "AsyncAIDriver"),
    "PlaywrightDriver": ("reinwright.core.driver", "PlaywrightDriver"),
    "AsyncPlaywrightDriver": ("reinwright.core.async_driver", "AsyncPlaywrightDriver"),
    "create_provider": ("reinwright.core.providers", "create_provider"),
    "compile_cache_to_playwright": (
        "reinwright.core.compiler",
        "compile_cache_to_playwright",
    ),
    "ReinwrightAPIClient": ("reinwright.api.client", "ReinwrightAPIClient"),
    "AsyncReinwrightAPIClient": ("reinwright.api.async_client", "AsyncReinwrightAPIClient"),
    "APIResponse": ("reinwright.api.assertions", "APIResponse"),
    "OpenAPIValidator": ("reinwright.contracts.openapi", "OpenAPIValidator"),
    "LoadRunner": ("reinwright.perf.load_runner", "LoadRunner"),
    "SLAGate": ("reinwright.perf.sla", "SLAGate"),
    "AssertionHarness": ("reinwright.harness.assertions", "AssertionHarness"),
    "AsyncAssertionHarness": ("reinwright.harness.async_harness", "AsyncAssertionHarness"),
    "ZeroTrustEvaluator": ("reinwright.harness.evaluator", "ZeroTrustEvaluator"),
    "HTMLReportSink": ("reinwright.reporter.html_report", "HTMLReportSink"),
    "JUnitXMLSink": ("reinwright.reporter.junit", "JUnitXMLSink"),
    "SARIFSink": ("reinwright.reporter.sarif", "SARIFSink"),
}

# Backward-compatible lazy re-exports for symbols moved out of the curated `__all__`.
_COMPAT_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    # Exceptions
    "InvariantViolationError": ("reinwright.exceptions", "InvariantViolationError"),
    "NetworkContractError": ("reinwright.exceptions", "NetworkContractError"),
    "ContractViolationError": ("reinwright.exceptions", "ContractViolationError"),
    "SLABudgetError": ("reinwright.exceptions", "SLABudgetError"),
    "AccessibilityViolationError": ("reinwright.exceptions", "AccessibilityViolationError"),
    "SecurityViolationError": ("reinwright.exceptions", "SecurityViolationError"),
    "VisualRegressionError": ("reinwright.exceptions", "VisualRegressionError"),
    "ReplayCacheError": ("reinwright.exceptions", "ReplayCacheError"),
    "ContractSchemaError": ("reinwright.exceptions", "ContractSchemaError"),
    "MaxStepsExceededError": ("reinwright.exceptions", "MaxStepsExceededError"),
    "GoalTimeoutError": ("reinwright.exceptions", "GoalTimeoutError"),
    "ActionExecutionError": ("reinwright.exceptions", "ActionExecutionError"),
    "SensorValidationError": ("reinwright.exceptions", "SensorValidationError"),
    "ProviderError": ("reinwright.exceptions", "ProviderError"),
    # Oracle Guard
    "OracleGuardMode": ("reinwright.oracle_guard", "OracleGuardMode"),
    "validate_no_ai_oracle": ("reinwright.oracle_guard", "validate_no_ai_oracle"),
    # Plugins
    "ReinwrightPlugin": ("reinwright.plugins", "ReinwrightPlugin"),
    "PluginHTMLSection": ("reinwright.plugins", "PluginHTMLSection"),
    "PluginSARIFEntry": ("reinwright.plugins", "PluginSARIFEntry"),
    "discover_plugins": ("reinwright.plugins", "discover_plugins"),
    "register_plugin": ("reinwright.plugins", "register_plugin"),
    "get_plugins": ("reinwright.plugins", "get_plugins"),
    # Protocols
    "BrowserDriver": ("reinwright.protocols", "BrowserDriver"),
    "AsyncBrowserDriver": ("reinwright.protocols", "AsyncBrowserDriver"),
    "EvidenceSink": ("reinwright.protocols", "EvidenceSink"),
    "HarnessHook": ("reinwright.protocols", "HarnessHook"),
    "LLMProvider": ("reinwright.protocols", "LLMProvider"),
    "AsyncLLMProvider": ("reinwright.protocols", "AsyncLLMProvider"),
    "TokenAwareProvider": ("reinwright.protocols", "TokenAwareProvider"),
    "RouteMockableDriver": ("reinwright.protocols", "RouteMockableDriver"),
    "AsyncRouteMockableDriver": ("reinwright.protocols", "AsyncRouteMockableDriver"),
    "APIClientProtocol": ("reinwright.protocols", "APIClientProtocol"),
    # Types & Enums
    "A11yImpact": ("reinwright.types", "A11yImpact"),
    "A11yViolation": ("reinwright.types", "A11yViolation"),
    "ActionOutcome": ("reinwright.types", "ActionOutcome"),
    "ActionType": ("reinwright.types", "ActionType"),
    "AgentAction": ("reinwright.types", "AgentAction"),
    "APIExploreConfig": ("reinwright.types", "APIExploreConfig"),
    "APIExploreReport": ("reinwright.types", "APIExploreReport"),
    "AssertionResult": ("reinwright.types", "AssertionResult"),
    "AuthMatrixCase": ("reinwright.types", "AuthMatrixCase"),
    "AuthMatrixFinding": ("reinwright.types", "AuthMatrixFinding"),
    "AuthMatrixReport": ("reinwright.types", "AuthMatrixReport"),
    "BoundingBox": ("reinwright.types", "BoundingBox"),
    "CacheMode": ("reinwright.types", "CacheMode"),
    "ContractViolation": ("reinwright.types", "ContractViolation"),
    "DeviceProfile": ("reinwright.types", "DeviceProfile"),
    "ElementMark": ("reinwright.types", "ElementMark"),
    "ExtractionRecord": ("reinwright.types", "ExtractionRecord"),
    "FuzzFinding": ("reinwright.types", "FuzzFinding"),
    "FuzzReport": ("reinwright.types", "FuzzReport"),
    "GoalResult": ("reinwright.types", "GoalResult"),
    "IdempotencyReport": ("reinwright.types", "IdempotencyReport"),
    "InvariantConfig": ("reinwright.types", "InvariantConfig"),
    "InvariantViolation": ("reinwright.types", "InvariantViolation"),
    "LoadProfile": ("reinwright.types", "LoadProfile"),
    "LoadTarget": ("reinwright.types", "LoadTarget"),
    "LoadTestConfig": ("reinwright.types", "LoadTestConfig"),
    "LoadTestResult": ("reinwright.types", "LoadTestResult"),
    "MaskRegion": ("reinwright.types", "MaskRegion"),
    "MockRouteConfig": ("reinwright.types", "MockRouteConfig"),
    "NetworkExpectation": ("reinwright.types", "NetworkExpectation"),
    "OracleGuardEvent": ("reinwright.types", "OracleGuardEvent"),
    "PageSnapshot": ("reinwright.types", "PageSnapshot"),
    "PerfRegressionDiff": ("reinwright.types", "PerfRegressionDiff"),
    "SchemaDriftItem": ("reinwright.types", "SchemaDriftItem"),
    "SecurityFinding": ("reinwright.types", "SecurityFinding"),
    "SecuritySeverity": ("reinwright.types", "SecuritySeverity"),
    "StepRecord": ("reinwright.types", "StepRecord"),
    "TestStatus": ("reinwright.types", "TestStatus"),
    "TokenUsage": ("reinwright.types", "TokenUsage"),
    "VisualDiffResult": ("reinwright.types", "VisualDiffResult"),
    "WebSocketMessageRecord": ("reinwright.types", "WebSocketMessageRecord"),
    "WebVitalsReport": ("reinwright.types", "WebVitalsReport"),
    # Subsystem helpers & secondary classes
    "OpenAIProvider": ("reinwright.core.providers", "OpenAIProvider"),
    "AnthropicProvider": ("reinwright.core.providers", "AnthropicProvider"),
    "GeminiProvider": ("reinwright.core.providers", "GeminiProvider"),
    "OllamaProvider": ("reinwright.core.providers", "OllamaProvider"),
    "MockProvider": ("reinwright.core.providers", "MockProvider"),
    "AsyncBaseHTTPProvider": ("reinwright.core.providers.async_base", "AsyncBaseHTTPProvider"),
    "create_async_provider": ("reinwright.core.providers", "create_async_provider"),
    "extract_page_snapshot_async": ("reinwright.core.grounding", "extract_page_snapshot_async"),
    "ReplayCacheStore": ("reinwright.core.replay_cache", "ReplayCacheStore"),
    "compare_screenshots": ("reinwright.core.visual", "compare_screenshots"),
    "ChaosConfig": ("reinwright.core.chaos", "ChaosConfig"),
    "ChaosProfile": ("reinwright.core.chaos", "ChaosProfile"),
    "NetworkChaosController": ("reinwright.core.chaos", "NetworkChaosController"),
    "simulate_network": ("reinwright.core.chaos", "simulate_network"),
    "compile_steps_to_playwright": (
        "reinwright.core.compiler",
        "compile_steps_to_playwright",
    ),
    "EjectOptions": ("reinwright.core.compiler", "EjectOptions"),
    "EjectResult": ("reinwright.core.compiler", "EjectResult"),
    "AsyncStreamingResponse": ("reinwright.api.async_client", "AsyncStreamingResponse"),
    "SSEEvent": ("reinwright.api.async_client", "SSEEvent"),
    "AIAPIExplorer": ("reinwright.api.explorer", "AIAPIExplorer"),
    "AsyncAIAPIExplorer": ("reinwright.api.explorer", "AsyncAIAPIExplorer"),
    "SyncASGITransport": ("reinwright.api.transports", "SyncASGITransport"),
    "build_wsgi_transport": ("reinwright.api.transports", "build_wsgi_transport"),
    "extract_id_by_path": ("reinwright.api.security_probes", "extract_id_by_path"),
    "run_auth_matrix": ("reinwright.api.security_probes", "run_auth_matrix"),
    "arun_auth_matrix": ("reinwright.api.security_probes", "arun_auth_matrix"),
    "run_idempotency_probe": ("reinwright.api.security_probes", "run_idempotency_probe"),
    "arun_idempotency_probe": ("reinwright.api.security_probes", "arun_idempotency_probe"),
    "detect_schema_drift": ("reinwright.contracts.drift", "detect_schema_drift"),
    "FuzzCase": ("reinwright.contracts.fuzzer", "FuzzCase"),
    "generate_fuzz_cases": ("reinwright.contracts.fuzzer", "generate_fuzz_cases"),
    "run_openapi_fuzz": ("reinwright.contracts.fuzzer", "run_openapi_fuzz"),
    "arun_openapi_fuzz": ("reinwright.contracts.fuzzer", "arun_openapi_fuzz"),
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
    "compare_perf_baselines": ("reinwright.perf.sla", "compare_perf_baselines"),
    "records_to_k6_script": ("reinwright.perf.journey_bridge", "records_to_k6_script"),
    "records_to_locust_file": ("reinwright.perf.journey_bridge", "records_to_locust_file"),
    "AsyncNetworkChaosController": (
        "reinwright.harness.async_harness",
        "AsyncNetworkChaosController",
    ),
    "ReinwrightMCPServer": ("reinwright.harness.mcp_server", "ReinwrightMCPServer"),
    "run_stdio_server": ("reinwright.harness.mcp_server", "run_stdio_server"),
    "verify_url": ("reinwright.harness.mcp_server", "verify_url"),
    "verify_flow": ("reinwright.harness.mcp_server", "verify_flow"),
    "diff_api_contract": ("reinwright.harness.mcp_server", "diff_api_contract"),
    "inspect_failure": ("reinwright.harness.mcp_server", "inspect_failure"),
    "AsyncPlaywrightZeroTrustBridge": (
        "reinwright.harness.async_playwright_bridge",
        "AsyncPlaywrightZeroTrustBridge",
    ),
    "attach_async_playwright_page": (
        "reinwright.harness.async_playwright_bridge",
        "attach_async_playwright_page",
    ),
    "SQLOracle": ("reinwright.harness.oracles", "SQLOracle"),
    "WebhookCall": ("reinwright.harness.oracles", "WebhookCall"),
    "WebhookCaptureServer": ("reinwright.harness.oracles", "WebhookCaptureServer"),
    "expect_sql_row": ("reinwright.harness.oracles", "expect_sql_row"),
    "aexpect_sql_row": ("reinwright.harness.oracles", "aexpect_sql_row"),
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
    "generate_html_report": ("reinwright.reporter.html_report", "generate_html_report"),
    "render_html_report": ("reinwright.reporter.html_report", "render_html_report"),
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
    # Core Exceptions
    "ReinwrightError",
    "ZeroTrustViolationError",
    "AIOracleForbiddenError",
    # Core Config & Evidence Types
    "AgentConfig",
    "ProviderConfig",
    "ProviderName",
    "TestEvidence",
    "VerificationReport",
    "NetworkRecord",
    "SLABudget",
    "A11yReport",
    "SecurityReport",
    # Curated Subsystem Entrypoints
    "AIDriver",
    "AsyncAIDriver",
    "PlaywrightDriver",
    "AsyncPlaywrightDriver",
    "create_provider",
    "compile_cache_to_playwright",
    "ReinwrightAPIClient",
    "AsyncReinwrightAPIClient",
    "APIResponse",
    "OpenAPIValidator",
    "LoadRunner",
    "SLAGate",
    "AssertionHarness",
    "AsyncAssertionHarness",
    "ZeroTrustEvaluator",
    "HTMLReportSink",
    "JUnitXMLSink",
    "SARIFSink",
]


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name) or _COMPAT_LAZY_EXPORTS.get(name)
    if target is not None:
        module_name, attr_name = target
        module = importlib.import_module(module_name)
        value = getattr(module, attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(__all__)
