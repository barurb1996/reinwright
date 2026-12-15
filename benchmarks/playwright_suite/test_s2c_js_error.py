"""Scenario S2c: Uncaught pageerror on Clean Page (the-internet.herokuapp.com).

Standard idiomatic Playwright UI test WITHOUT manually bolted-on `page.on("pageerror")`
listener. Demonstrates how normal UI assertions pass silently despite uncaught JS errors.
"""

from __future__ import annotations

import re

from playwright.sync_api import Page, expect

JS_ERROR_URL = "https://the-internet.herokuapp.com/javascript_error"


def test_s2c_javascript_error(page: Page) -> None:
    """S2c: Open /javascript_error page and verify rendered content."""
    page.goto(JS_ERROR_URL, wait_until="load")

    expect(page).to_have_url(re.compile(r"/javascript_error$"))
    expect(page.locator("body")).to_contain_text(
        "This page has a JavaScript error in the onload event."
    )
