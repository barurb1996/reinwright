"""Scenario S3: UI Refactor Resilience (DOM Mutation) — Unmodified S1 Flow.

Injects `benchmarks/common/dom_mutation.js` via `mutated_page` fixture before navigation
and runs the EXACT unmodified `run_saucedemo_checkout` function from S1.
"""

from __future__ import annotations

from playwright.sync_api import Page

from benchmarks.playwright_suite.test_s1_checkout import run_saucedemo_checkout


def test_s3_dom_mutation_resilience(mutated_page: Page) -> None:
    """S3: Run unmodified S1 checkout selectors against mutated SauceDemo DOM."""
    result = run_saucedemo_checkout(mutated_page, username="standard_user")
    assert result["subtotal"] == 17.98
    assert result["tax"] == 1.44
    assert result["total"] == 19.42
    assert result["confirmation"] == "Thank you for your order!"
