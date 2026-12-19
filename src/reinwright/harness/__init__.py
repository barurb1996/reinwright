"""Human Assertion Harness, Zero-Trust Evaluator, pytest plugin, and CLI."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from reinwright.harness.assertions import AssertionHarness, Harness
    from reinwright.harness.async_harness import AsyncAssertionHarness
    from reinwright.harness.async_playwright_bridge import (
        AsyncPlaywrightZeroTrustBridge,
        attach_async_playwright_page,
    )
    from reinwright.harness.evaluator import RegisteredNetworkRule, ZeroTrustEvaluator

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AssertionHarness": ("reinwright.harness.assertions", "AssertionHarness"),
    "Harness": ("reinwright.harness.assertions", "Harness"),
    "AsyncAssertionHarness": ("reinwright.harness.async_harness", "AsyncAssertionHarness"),
    "AsyncPlaywrightZeroTrustBridge": (
        "reinwright.harness.async_playwright_bridge",
        "AsyncPlaywrightZeroTrustBridge",
    ),
    "attach_async_playwright_page": (
        "reinwright.harness.async_playwright_bridge",
        "attach_async_playwright_page",
    ),
    "RegisteredNetworkRule": ("reinwright.harness.evaluator", "RegisteredNetworkRule"),
    "ZeroTrustEvaluator": ("reinwright.harness.evaluator", "ZeroTrustEvaluator"),
}

__all__ = [
    "AssertionHarness",
    "AsyncAssertionHarness",
    "AsyncPlaywrightZeroTrustBridge",
    "Harness",
    "RegisteredNetworkRule",
    "ZeroTrustEvaluator",
    "attach_async_playwright_page",
]


def __getattr__(name: str) -> Any:
    spec = _LAZY_EXPORTS.get(name)
    if spec is not None:
        mod_name, attr_name = spec
        val = getattr(importlib.import_module(mod_name), attr_name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
