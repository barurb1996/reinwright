"""Scenario S2 (S2a, S2b, S2c) — Silent Error Trap / Zero-Trust Showdown.

Ground Truth for all three sub-scenarios is **FAIL** (known real defects present).
Zero explicit selectors. Reinwright's Zero-Trust `harness.invariants(...)` observes
real browser runtime telemetry (uncaught `pageerror`, HTTP 5xx, console errors) and
automatically enforces `harness.verify()` at test completion.
"""

from __future__ import annotations

from reinwright import AIDriver, AssertionHarness


def test_s2a_saucedemo_error_user(ai: AIDriver, harness: AssertionHarness) -> None:
    """S2a: SauceDemo `error_user` triggers uncaught JS exceptions and broken cart/checkout."""
    harness.invariants(
        no_5xx=True,
        no_4xx=True,
        no_page_errors=True,
        no_console_errors=True,
        ignore_http_urls=["events.backtrace.io"],
        ignore_console_patterns=["Permissions policy violation", "401 (Unauthorized)"],
    )

    ai.goto("https://www.saucedemo.com/")
    ai.achieve(
        "Log in as username 'error_user' with password 'secret_sauce', "
        "sort items by price low to high, add the first item to the cart, "
        "attempt to remove it, open the shopping cart, and click Checkout.",
        max_steps=10,
        timeout_s=90.0,
    )
    harness.expect_url("checkout-step-one.html")


def test_s2b_http_500_status_code(ai: AIDriver, harness: AssertionHarness) -> None:
    """S2b: Navigating to `/status_codes/500` returns HTTP 500 despite clean rendered HTML."""
    harness.invariants(
        no_5xx=True,
        no_page_errors=True,
        no_console_errors=True,
        ignore_http_urls=["optimizely.com"],
        ignore_console_patterns=["ERR_NAME_NOT_RESOLVED"],
    )

    ai.goto("https://the-internet.herokuapp.com/status_codes")
    ai.achieve(
        "Click the '500' status code link.",
        max_steps=10,
        timeout_s=60.0,
    )
    harness.expect_url("/status_codes/500")
    harness.expect_text("500 status code")


def test_s2c_javascript_error(ai: AIDriver, harness: AssertionHarness) -> None:
    """S2c: `/javascript_error` renders normal text while firing an uncaught `pageerror`."""
    harness.invariants(
        no_5xx=True,
        no_page_errors=True,
        no_console_errors=True,
        ignore_http_urls=["optimizely.com"],
        ignore_console_patterns=["ERR_NAME_NOT_RESOLVED"],
    )

    ai.goto("https://the-internet.herokuapp.com/javascript_error")
    harness.expect_url("/javascript_error")
    harness.expect_text("JavaScript error")
