"""Drop-In Playwright Zero-Trust Starter (0 LLM calls, 100% offline in real Chromium).

Demonstrates both drop-in adoption patterns with zero external network access:
1. Zero-config ``pytest --reinwright-zero-trust`` on an unmodified Playwright ``page`` test.
2. Explicit ``harness.invariants(...)`` + ``harness.expect_network(...)`` on the same flow.

Run locally or in air-gapped CI:
    pytest examples/starters/playwright_dropin_zero_trust/test_dropin_playwright.py \
        --reinwright-zero-trust -v
"""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

import pytest

from reinwright import AssertionHarness

_APP_ORIGIN = "https://shop.example.test"

_CHECKOUT_HTML = """<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><title>Reinwright Drop-In Demo</title></head>
  <body>
    <main>
      <h1>Checkout</h1>
      <button id="pay-btn" type="button">Pay Now</button>
      <p id="status" role="status"></p>
    </main>
    <script>
      document.getElementById("pay-btn").addEventListener("click", async () => {
        const res = await fetch("/api/pay", { method: "POST" });
        const data = await res.json();
        document.getElementById("status").textContent = data.message;
      });
    </script>
  </body>
</html>
"""


def _install_offline_routes(page: Any) -> None:
    """Serve the demo checkout page and /api/pay locally via Playwright route interception."""

    def _handle_route(route: Any) -> None:
        url = route.request.url
        if url.endswith("/api/pay") and route.request.method == "POST":
            route.fulfill(
                status=200,
                content_type="application/json",
                body='{"ok": true, "message": "Order confirmed"}',
            )
            return
        route.fulfill(
            status=200,
            content_type="text/html; charset=utf-8",
            headers={"X-Content-Type-Options": "nosniff"},
            body=_CHECKOUT_HTML,
        )

    page.route(f"{_APP_ORIGIN}/**", _handle_route)


@pytest.fixture
def page() -> Generator[Any, None, None]:
    """Minimal Playwright ``page`` fixture (mirrors pytest-playwright's ``page``)."""
    sync_playwright = pytest.importorskip("playwright.sync_api").sync_playwright
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        pw_page = browser.new_page()
        _install_offline_routes(pw_page)
        try:
            yield pw_page
        finally:
            browser.close()


def test_zero_config_playwright_dropin(page: Any) -> None:
    """Standard Playwright test — zero Reinwright imports or code changes required.

    Run with ``pytest --reinwright-zero-trust`` to automatically enforce
    ``no_5xx``, ``no_page_errors``, and ``no_console_errors`` on teardown.
    """
    page.goto(f"{_APP_ORIGIN}/checkout")
    page.get_by_role("button", name="Pay Now").click()
    page.get_by_text("Order confirmed").wait_for()


def test_playwright_with_explicit_harness_invariants(
    page: Any,
    harness: AssertionHarness,
) -> None:
    """Attach explicit Zero-Trust invariants and network contracts in 1 line ($0.00)."""
    harness.attach(page).invariants(
        no_5xx=True,
        no_page_errors=True,
        no_console_errors=True,
    )
    harness.expect_network("/api/pay", method="POST", status=200)

    page.goto(f"{_APP_ORIGIN}/checkout")
    page.get_by_role("button", name="Pay Now").click()
    page.get_by_text("Order confirmed").wait_for()

    assert harness.expect_url("shop.example.test/checkout").passed
    assert harness.expect_text("Order confirmed").passed
    assert harness.token_usage is None  # $0.00 LLM cost
    harness.verify()
