"""Scenario S1 (Happy Path E2E Checkout) & Scenario S3 (Unmodified Self-Healing).

Zero CSS/XPath/ARIA selectors. Uses Reinwright v1.2.0's public API:
- `ai.achieve(..., until_url=...)` for intent-driven UI navigation
- `ai.read(..., schema=CheckoutSummary)` for Pydantic-validated typed extraction
- `harness.invariants(...)`, `harness.require_url(...)`, `harness.expect_url(...)`,
  `harness.assert_that(...)`, and `harness.expect_text(...)` for deterministic Zero-Trust verification.

For Scenario S3, this EXACT test runs unmodified with `benchmarks/common/dom_mutation.js`
injected via `--bench-mutate-dom` and `--reinwright-cache=heal`.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from reinwright import AIDriver, AssertionHarness


class CheckoutSummary(BaseModel):
    """Typed financial summary extracted from SauceDemo Checkout Overview."""

    subtotal: float = Field(description="Numeric item total before tax (e.g. 17.98)")
    tax: float = Field(description="Numeric tax amount (e.g. 1.44)")
    total: float = Field(description="Numeric grand total including tax (e.g. 19.42)")


def test_s1_saucedemo_checkout(ai: AIDriver, harness: AssertionHarness) -> None:
    """S1: Complete SauceDemo checkout for 2 cheapest items and verify math deterministically."""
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
        "Log in with username 'standard_user' and password 'secret_sauce'. "
        "Then sort the products from lowest price to highest price, "
        "add the 2 cheapest items to the cart, open the shopping cart, "
        "start checkout, fill first name 'Jane', last name 'Doe', and postal code '94105', "
        "and continue to the checkout overview page.",
        until_url="checkout-step-two.html",
        max_steps=20,
        timeout_s=90.0,
    )

    harness.require_url("checkout-step-two.html")

    summary = ai.read(
        "Read the checkout overview pricing summary and return the numeric item subtotal "
        "(Item total), tax amount (Tax), and final total (Total) as floats without currency symbols.",
        schema=CheckoutSummary,
    )

    harness.assert_that(
        "checkout_math_subtotal_plus_tax_equals_total",
        abs((summary.subtotal + summary.tax) - summary.total) < 0.01,
        detail=(
            f"subtotal={summary.subtotal:.2f} + tax={summary.tax:.2f} "
            f"== total={summary.total:.2f}"
        ),
        expected=round(summary.subtotal + summary.tax, 2),
        actual=summary.total,
    )
    harness.assert_that(
        "checkout_expected_amounts",
        abs(summary.subtotal - 17.98) < 0.01
        and abs(summary.tax - 1.44) < 0.01
        and abs(summary.total - 19.42) < 0.01,
        detail=f"Extracted ({summary.subtotal}, {summary.tax}, {summary.total})",
        expected={"subtotal": 17.98, "tax": 1.44, "total": 19.42},
        actual=summary.model_dump(),
    )

    ai.achieve(
        "Click the button to finish and complete the order on the checkout overview page.",
        until_url="checkout-complete.html",
        max_steps=5,
        timeout_s=30.0,
    )

    harness.expect_url("checkout-complete.html")
    harness.expect_text("Thank you for your order!")
