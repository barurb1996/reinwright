"""Reinwright — Zero-Trust AI Testing Platform ("AI Drives & Probes, Human Judges").

Installation (Core + Optional Extras):
- Lightweight Core (`pydantic`, `httpx`): `pip install reinwright`
- Browser, Visual Diff & A11y (`playwright`, `pillow`, `axe-playwright-python`): `pip install "reinwright[web]"`
- Accessibility Audits (`axe-playwright-python`): `pip install "reinwright[a11y]"`
- MCP Server (`mcp`): `pip install "reinwright[mcp]"`
- All Optional Runtime Extras: `pip install "reinwright[all]"`

Curated Public API (`__all__`):
- Package Metadata: `__version__`
- Exceptions: `ReinwrightError`, `ZeroTrustViolationError`, `AIOracleForbiddenError`
- Core Types & Config: `AgentConfig`, `ProviderConfig`, `ProviderName`,
  `TestEvidence`, `VerificationReport`, `NetworkRecord`, `A11yReport`,
  `SecurityReport`
- AI Actuator, Sensor & Eject: `AIDriver`, `AsyncAIDriver`, `PlaywrightDriver`,
  `AsyncPlaywrightDriver`, `create_provider`, `compile_cache_to_playwright`
- API Client: `ReinwrightAPIClient`, `AsyncReinwrightAPIClient`, `APIResponse`
- Zero-Trust Assertion Harness: `AssertionHarness`, `AsyncAssertionHarness`,
  `ZeroTrustEvaluator`
- Evidence Sinks: `HTMLReportSink`, `JUnitXMLSink`, `SARIFSink`

Additional foundation types, protocols, exceptions, and subsystem helpers live
in their canonical submodules (`reinwright.types`, `reinwright.exceptions`,
`reinwright.protocols`, `reinwright.core`, `reinwright.api`,
`reinwright.audits`, `reinwright.harness`, `reinwright.reporter`).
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
    TestEvidence,
    VerificationReport,
)

if TYPE_CHECKING:
    from reinwright.api.assertions import APIResponse as APIResponse
    from reinwright.api.async_client import (
        AsyncReinwrightAPIClient as AsyncReinwrightAPIClient,
    )
    from reinwright.api.client import ReinwrightAPIClient as ReinwrightAPIClient
    from reinwright.core.agent import AIDriver as AIDriver
    from reinwright.core.async_agent import AsyncAIDriver as AsyncAIDriver
    from reinwright.core.async_driver import (
        AsyncPlaywrightDriver as AsyncPlaywrightDriver,
    )
    from reinwright.core.compiler import (
        compile_cache_to_playwright as compile_cache_to_playwright,
    )
    from reinwright.core.driver import PlaywrightDriver as PlaywrightDriver
    from reinwright.core.providers import create_provider as create_provider
    from reinwright.harness.assertions import AssertionHarness as AssertionHarness
    from reinwright.harness.async_harness import (
        AsyncAssertionHarness as AsyncAssertionHarness,
    )
    from reinwright.harness.evaluator import ZeroTrustEvaluator as ZeroTrustEvaluator
    from reinwright.reporter.html_report import HTMLReportSink as HTMLReportSink
    from reinwright.reporter.junit import JUnitXMLSink as JUnitXMLSink
    from reinwright.reporter.sarif import SARIFSink as SARIFSink

__version__ = "3.1.0"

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
    "AssertionHarness": ("reinwright.harness.assertions", "AssertionHarness"),
    "AsyncAssertionHarness": ("reinwright.harness.async_harness", "AsyncAssertionHarness"),
    "ZeroTrustEvaluator": ("reinwright.harness.evaluator", "ZeroTrustEvaluator"),
    "HTMLReportSink": ("reinwright.reporter.html_report", "HTMLReportSink"),
    "JUnitXMLSink": ("reinwright.reporter.junit", "JUnitXMLSink"),
    "SARIFSink": ("reinwright.reporter.sarif", "SARIFSink"),
}

__all__ = [
    "__version__",
    "ReinwrightError",
    "ZeroTrustViolationError",
    "AIOracleForbiddenError",
    "AgentConfig",
    "ProviderConfig",
    "ProviderName",
    "TestEvidence",
    "VerificationReport",
    "NetworkRecord",
    "A11yReport",
    "SecurityReport",
    "AIDriver",
    "AsyncAIDriver",
    "PlaywrightDriver",
    "AsyncPlaywrightDriver",
    "create_provider",
    "compile_cache_to_playwright",
    "ReinwrightAPIClient",
    "AsyncReinwrightAPIClient",
    "APIResponse",
    "AssertionHarness",
    "AsyncAssertionHarness",
    "ZeroTrustEvaluator",
    "HTMLReportSink",
    "JUnitXMLSink",
    "SARIFSink",
]


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is not None:
        module_name, attr_name = target
        module = importlib.import_module(module_name)
        value = getattr(module, attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(__all__)
