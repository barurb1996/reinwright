"""Scenario S1: Happy Path E2E Checkout on SauceDemo (Playwright Python)."""

from __future__ import annotations

import re

from playwright.sync_api import Page, expect

SAUCEDEMO_URL = "https://www.saucedemo.com/"


def _parse_dollar_amount(text: str) -> float:
    match = re.search(r"\$([0-9]+(?:\.[0-9]{1,2})?)", text)
    if not match:
        raise AssertionError(f"Could not parse dollar amount from: {text!r}")
    return float(match.group(1))


def run_saucedemo_checkout(
    page: Page,
    *,
    username: str = "standard_user",
    password: str = "secret_sauce",
) -> dict[str, float | str]:
    """Execute the full SauceDemo low-to-high 2-item checkout flow."""
    page.goto(SAUCEDEMO_URL, wait_until="domcontentloaded")

    page.locator("#user-name").fill(username)
    page.locator("#password").fill(password)
    page.locator("#login-button").click()

    expect(page).to_have_url(re.compile(r"/inventory\.html$"))

    page.locator('[data-test="product-sort-container"]').select_option("lohi")

    inventory_items = page.locator('[data-test="inventory-item"]')
    expect(inventory_items.first).to_be_visible()

    for idx in range(2):
        inventory_items.nth(idx).get_by_role("button", name="Add to cart").click()

    expect(page.locator('[data-test="shopping-cart-badge"]')).to_have_text("2")
    page.locator('[data-test="shopping-cart-link"]').click()

    expect(page).to_have_url(re.compile(r"/cart\.html$"))
    page.locator('[data-test="checkout"]').click()

    expect(page).to_have_url(re.compile(r"/checkout-step-one\.html$"))
    page.locator('[data-test="firstName"]').fill("Jane")
    page.locator('[data-test="lastName"]').fill("Doe")
    page.locator('[data-test="postalCode"]').fill("94105")
    page.locator('[data-test="continue"]').click()

    expect(page).to_have_url(re.compile(r"/checkout-step-two\.html$"))
    subtotal_text = page.locator('[data-test="subtotal-label"]').inner_text()
    tax_text = page.locator('[data-test="tax-label"]').inner_text()
    total_text = page.locator('[data-test="total-label"]').inner_text()

    subtotal = _parse_dollar_amount(subtotal_text)
    tax = _parse_dollar_amount(tax_text)
    total = _parse_dollar_amount(total_text)
    assert abs((subtotal + tax) - total) < 0.01, (
        f"Checkout math mismatch: subtotal={subtotal}, tax={tax}, total={total}"
    )

    page.locator('[data-test="finish"]').click()
    expect(page).to_have_url(re.compile(r"/checkout-complete\.html$"))

    confirmation = page.locator('[data-test="complete-header"]')
    expect(confirmation).to_have_text("Thank you for your order!")

    return {
        "subtotal": subtotal,
        "tax": tax,
        "total": total,
        "confirmation": confirmation.inner_text(),
    }


def test_s1_happy_path_checkout(page: Page) -> None:
    """S1: standard_user sorts lohi, buys 2 cheapest items, verifies math & confirmation."""
    result = run_saucedemo_checkout(page, username="standard_user")
    assert result["subtotal"] == 17.98
    assert result["tax"] == 1.44
    assert result["total"] == 19.42
    assert result["confirmation"] == "Thank you for your order!"
