"""Scenario S2b: HTTP 500 with Normal-Looking Page on the-internet.herokuapp.com.

Standard idiomatic Playwright UI test WITHOUT manually bolted-on `page.on("response")`
5xx monitoring. Demonstrates how normal UI assertions pass silently despite HTTP 500.
"""

from __future__ import annotations

import re

from playwright.sync_api import Page, expect

STATUS_CODES_URL = "https://the-internet.herokuapp.com/status_codes"


def test_s2b_http_500_status_code(page: Page) -> None:
    """S2b: Navigate to Status Codes, click 500 link, verify destination page renders."""
    page.goto(STATUS_CODES_URL, wait_until="domcontentloaded")
    page.get_by_role("link", name="500").click()

    expect(page).to_have_url(re.compile(r"/status_codes/500$"))
    expect(page.get_by_role("heading", name="Status Codes")).to_be_visible()
    expect(page.locator(".example p")).to_contain_text("500 status code")
