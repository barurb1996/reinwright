"""Scenario S2a: Broken State & Uncaught JS Exceptions on SauceDemo (error_user).

Standard idiomatic Playwright UI test WITHOUT manually bolted-on `page.on("pageerror")`
or `page.on("response")` Zero-Trust listeners.
"""

from __future__ import annotations

import re

from playwright.sync_api import Page, expect

SAUCEDEMO_URL = "https://www.saucedemo.com/"


def test_s2a_error_user_checkout(page: Page) -> None:
    """S2a: Log in as error_user, interact with cart, and attempt checkout completion."""
    page.goto(SAUCEDEMO_URL, wait_until="domcontentloaded")

    page.locator("#user-name").fill("error_user")
    page.locator("#password").fill("secret_sauce")
    page.locator("#login-button").click()

    expect(page).to_have_url(re.compile(r"/inventory\.html$"))

    page.locator('[data-test="product-sort-container"]').select_option("lohi")

    inventory_items = page.locator('[data-test="inventory-item"]')
    expect(inventory_items.first).to_be_visible()

    # Add 1st item, attempt to remove it, then add 3rd item
    inventory_items.nth(0).get_by_role("button", name="Add to cart").click()
    inventory_items.nth(0).get_by_role("button", name="Remove").click()
    inventory_items.nth(2).get_by_role("button", name="Add to cart").click()

    page.locator('[data-test="shopping-cart-link"]').click()
    expect(page).to_have_url(re.compile(r"/cart\.html$"))
    page.locator('[data-test="checkout"]').click()

    expect(page).to_have_url(re.compile(r"/checkout-step-one\.html$"))
    page.locator('[data-test="firstName"]').fill("Jane")
    page.locator('[data-test="lastName"]').fill("Doe")
    page.locator('[data-test="postalCode"]').fill("94105")
    page.locator('[data-test="continue"]').click()

    expect(page).to_have_url(re.compile(r"/checkout-step-two\.html$"))
    page.locator('[data-test="finish"]').click()

    expect(page).to_have_url(re.compile(r"/checkout-complete\.html$"))
    expect(page.locator('[data-test="complete-header"]')).to_have_text(
        "Thank you for your order!"
    )
