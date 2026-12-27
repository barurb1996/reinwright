"""M1 — Native Android Grounding & E2E Checkout (Cold record -> Warm replay $0.00 -> Heal).

Uses only Reinwright's public API (`ai`, `harness`, `--reinwright-platform=android`,
`--reinwright-appium-url`, `--reinwright-app`, `--reinwright-udid`, `--reinwright-cache`).
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from reinwright import AIDriver, AssertionHarness


class MobileCheckoutSummary(BaseModel):
    """Typed financial summary extracted from My Demo App RN Checkout Review screen."""

    product_name: str = Field(description="Product title shown on the checkout review screen")
    unit_price: float = Field(description="Numeric unit price of the item (e.g. 29.99)")
    item_count: int = Field(description="Integer total item count (e.g. 1)")
    total_price: float = Field(description="Numeric grand total price (e.g. 35.98)")


class MobileDeliveryFee(BaseModel):
    """Typed delivery fee extracted after scrolling the Checkout Review screen."""

    carrier: str = Field(description="Delivery carrier name shown under delivery details")
    delivery_fee: float = Field(description="Exact numeric delivery fee without currency symbol")


def test_m1_android_native_e2e_checkout(ai: AIDriver, harness: AssertionHarness) -> None:
    """M1: Full native Android checkout flow on Sauce Labs My Demo App RN."""
    harness.invariants(
        no_secret_leaks=True,
        plugin_options={"no_app_crashes": True, "no_anr": True},
    )

    ai.achieve(
        "From the Products catalog, tap 'Sauce Labs Backpack' to open its product detail screen, "
        "tap 'Add To Cart', tap the cart badge icon in the top-right header, tap 'Proceed To Checkout', "
        "then on the Login screen fill Username with 'bob@example.com' and Password with '10203040' "
        "and tap 'Login'. Return action='done' as soon as the 'Enter a shipping address' form appears.",
        max_steps=14,
        timeout_s=150.0,
    )

    ai.achieve(
        "On 'Enter a shipping address', fill all 5 required fields: "
        "Full Name*='Rebecca Winter', Address Line 1*='Mandorley 112', "
        "City*='Truro', Zip Code*='89750', and Country*='United Kingdom'. "
        "After ALL 5 fields (including Country*) are filled, tap 'To Payment'. "
        "Return action='done' ONLY once 'Enter a payment method' (or 'Card Number*') is visible on screen.",
        max_steps=14,
        timeout_s=150.0,
    )

    ai.achieve(
        "On 'Enter a payment method', fill all 4 required fields: "
        "Full Name*='Rebecca Winter', Card Number*='3258 1265 7568 789', "
        "Expiration Date*='03/25', and Security Code*='123'. "
        "After ALL 4 fields are filled, tap 'Review Order'. "
        "Return action='done' ONLY once 'Review your order' (or 'Place Order') is visible on screen.",
        max_steps=14,
        timeout_s=150.0,
    )

    # 1) Read visible product + footer totals before scrolling
    summary = ai.read(
        "Read the Review Your Order screen text and return the exact product name (e.g. 'Sauce Labs Backpack'), "
        "exact numeric unit price, integer total item count, and exact numeric grand total price without currency symbols.",
        schema=MobileCheckoutSummary,
        include_screenshot=False,
    )

    # 2) Scroll down to bring the delivery details section into view on the mobile viewport
    ai.achieve(
        "On 'Review your order', check VISIBLE PAGE TEXT: if 'DHL Standard Delivery' is not visible yet, "
        "swipe up (direction='up', amount=500) to reveal the delivery section; "
        "as soon as 'DHL Standard Delivery' is visible, immediately return action='done'.",
        max_steps=4,
        timeout_s=45.0,
    )

    # 3) Read delivery carrier & exact delivery fee now visible on screen
    delivery = ai.read(
        "Read the delivery details section from the Review Your Order screen text and return the "
        "carrier name (e.g. 'DHL Standard Delivery') and exact unrounded numeric delivery fee without currency symbols.",
        schema=MobileDeliveryFee,
        include_screenshot=False,
    )

    # Deterministic human Zero-Trust assertions (never delegated to LLM)
    harness.assert_that(
        "m1_product_is_backpack",
        "backpack" in summary.product_name.lower(),
        detail=f"Extracted product_name={summary.product_name!r}",
        expected="Sauce Labs Backpack",
        actual=summary.product_name,
    )
    harness.assert_that(
        "m1_item_count_is_one",
        summary.item_count == 1,
        detail=f"Extracted item_count={summary.item_count}",
        expected=1,
        actual=summary.item_count,
    )
    harness.assert_that(
        "m1_price_math_matches_total",
        abs((summary.unit_price * summary.item_count + delivery.delivery_fee) - summary.total_price)
        < 0.005,
        detail=(
            f"{summary.unit_price:.2f} * {summary.item_count} + {delivery.delivery_fee:.2f} "
            f"== {summary.total_price:.2f} ({delivery.carrier})"
        ),
        expected=round(summary.unit_price * summary.item_count + delivery.delivery_fee, 2),
        actual=summary.total_price,
    )
    harness.assert_that(
        "m1_expected_backpack_total",
        abs(summary.unit_price - 29.99) < 0.005
        and abs(delivery.delivery_fee - 5.99) < 0.005
        and abs(summary.total_price - 35.98) < 0.005,
        detail=f"Extracted summary={summary.model_dump()}, delivery={delivery.model_dump()}",
        expected={"unit_price": 29.99, "delivery_fee": 5.99, "total_price": 35.98},
        actual={**summary.model_dump(), **delivery.model_dump()},
    )

    ai.achieve(
        "Tap 'Place Order' once to submit the order. Return action='done' IMMEDIATELY once the "
        "'Checkout Complete' confirmation screen appears; do NOT tap 'Continue Shopping'.",
        max_steps=6,
        timeout_s=60.0,
    )

    harness.expect_text("Checkout Complete")
