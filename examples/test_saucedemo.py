"""Live E2E Example: SauceDemo Checkout Flow ("AI Drives, Human Judges").

Target: https://www.saucedemo.com/

Notice:
- ZERO CSS or XPath selectors anywhere in this test.
- `ai.achieve(...)` drives the UI using Set-of-Mark vision grounding.
- `ai.read(..., CheckoutSummary)` extracts typed numbers validated by Pydantic v2.
- Deterministic Python math + `AssertionHarness` invariants render the verdict.

Run with:
    pytest examples/test_saucedemo.py --reinwright-provider=openai --reinwright-headed
"""

from __future__ import annotations

import pytest
from pydantic import BaseModel, Field

from reinwright import AIDriver, AssertionHarness


class CheckoutSummary(BaseModel):
    """Typed schema for values extracted from the SauceDemo checkout overview."""

    items: list[str] = Field(min_length=1)
    subtotal: float = Field(gt=0)
    tax: float = Field(ge=0)
    total: float = Field(gt=0)


def test_saucedemo_backpack_checkout(ai: AIDriver, harness: AssertionHarness) -> None:
    """Purchase Sauce Labs Backpack and verify checkout math deterministically."""
    harness.invariants(
        no_console_errors=True,
        no_page_errors=True,
        no_5xx=True,
        allowed_domains=["saucedemo.com"],
    )

    # 1. AI drives login (no brittle selectors)
    login_result = ai.achieve(
        "Navigate to https://www.saucedemo.com/ and sign in using username "
        "'standard_user' and password 'secret_sauce'."
    )
    assert login_result.completed
    assert harness.expect_url("/inventory.html").passed

    # 2. AI drives cart + checkout form
    checkout_result = ai.achieve(
        "Add 'Sauce Labs Backpack' to the shopping cart, open the cart, click Checkout, "
        "fill First Name 'Jane', Last Name 'Doe', Zip/Postal Code '94105', and click Continue."
    )
    assert checkout_result.completed
    assert harness.expect_url("/checkout-step-two.html").passed

    # 3. AI acts strictly as a typed sensor (Pydantic-validated extraction)
    summary = ai.read(
        "Read the list of item names, item subtotal (Item total), tax amount, and final "
        "total from the checkout overview page.",
        CheckoutSummary,
    )

    # 4. Human writes deterministic Python math assertions — NEVER ai.assert_that()
    expected_total = round(summary.subtotal + summary.tax, 2)
    math_ok = abs(summary.total - expected_total) <= 0.02
    harness.record_assertion(
        name="checkout_total_math",
        passed=math_ok,
        message=f"Expected subtotal ({summary.subtotal}) + tax ({summary.tax}) == total ({summary.total})",
        expected=expected_total,
        actual=summary.total,
    )
    assert any("Backpack" in item for item in summary.items)
    assert summary.subtotal == pytest.approx(29.99, abs=0.01)
    assert math_ok

    # 5. Complete purchase and verify final browser state + Zero-Trust invariants
    finish_result = ai.achieve("Click the Finish button to complete the order.")
    assert finish_result.completed
    assert harness.expect_url("/checkout-complete.html").passed
    assert harness.expect_text("Thank you for your order!").passed

    harness.verify()
