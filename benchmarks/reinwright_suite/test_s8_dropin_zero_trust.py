"""Scenario S8 — Drop-In Playwright Zero-Trust Latency Overhead & Silent Bug Detection.

Benchmarks Reinwright's 1-line `harness.attach(page)` Drop-In Zero-Trust bridge
at $0.00 LLM cost against raw Playwright on live public targets:
1. Paired AB/BA latency comparison on live `https://www.saucedemo.com/`
   (login + add 1 item + open cart) measuring exact ms & % overhead of
   `harness.attach(page)` + runtime observers + `harness.verify()`.
2. Live silent-bug detection via `harness.attach(page)`:
   - Live uncaught JS `pageerror` on `https://the-internet.herokuapp.com/javascript_error`
   - Mocked silent HTTP `500` API response behind a visually clean checkout page
"""

from __future__ import annotations

import time
from typing import Any

from playwright.sync_api import sync_playwright

from reinwright import AssertionHarness
from reinwright.exceptions import InvariantViolationError

SAUCEDEMO_URL = "https://www.saucedemo.com/"
JS_ERROR_URL = "https://the-internet.herokuapp.com/javascript_error"


def _run_saucedemo_cart_flow(page: Any) -> None:
    """Log into SauceDemo, add Backpack to cart, and verify cart contents."""
    page.goto(SAUCEDEMO_URL, wait_until="domcontentloaded")
    page.locator("#user-name").fill("standard_user")
    page.locator("#password").fill("secret_sauce")
    page.locator("#login-button").click()
    page.wait_for_url("**/inventory.html", timeout=15_000)
    page.locator("[data-test='add-to-cart-sauce-labs-backpack']").click()
    page.locator(".shopping_cart_link").click()
    page.wait_for_url("**/cart.html", timeout=15_000)
    cart_item = page.locator(".cart_item .inventory_item_name")
    cart_item.wait_for(state="visible", timeout=10_000)
    assert cart_item.inner_text() == "Sauce Labs Backpack"


def _measure_raw_ms(browser: Any) -> float:
    context = browser.new_context(viewport={"width": 1280, "height": 720})
    page = context.new_page()
    try:
        start = time.perf_counter()
        _run_saucedemo_cart_flow(page)
        return (time.perf_counter() - start) * 1000.0
    finally:
        context.close()


def _measure_dropin_ms(browser: Any) -> float:
    context = browser.new_context(viewport={"width": 1280, "height": 720})
    page = context.new_page()
    dropin_harness = AssertionHarness(test_name="s8_dropin_saucedemo_flow")
    try:
        start = time.perf_counter()
        dropin_harness.attach(page).invariants(
            no_5xx=True,
            no_page_errors=True,
            no_console_errors=True,
            ignore_http_urls=["events.backtrace.io"],
            ignore_console_patterns=["Permissions policy violation", "401 (Unauthorized)"],
        )
        _run_saucedemo_cart_flow(page)
        dropin_harness.expect_url("cart.html")
        dropin_harness.verify()
        return (time.perf_counter() - start) * 1000.0
    finally:
        if dropin_harness.playwright_bridge is not None:
            dropin_harness.playwright_bridge.detach()
        context.close()


def test_s8_dropin_zero_trust_overhead_and_detection(harness: AssertionHarness) -> None:
    """S8: Measure Drop-In Zero-Trust overhead vs Raw Playwright and verify silent-bug catches."""
    raw_samples_ms: list[float] = []
    dropin_samples_ms: list[float] = []

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            # 1. Warmup DNS/TLS/Chromium pipeline to avoid cold-connection bias
            warmup_ctx = browser.new_context(viewport={"width": 1280, "height": 720})
            warmup_page = warmup_ctx.new_page()
            warmup_page.goto(SAUCEDEMO_URL, wait_until="domcontentloaded")
            warmup_ctx.close()

            # 2. Balanced paired timing (3 paired samples: AB, BA, AB)
            raw_samples_ms.append(_measure_raw_ms(browser))
            dropin_samples_ms.append(_measure_dropin_ms(browser))

            dropin_samples_ms.append(_measure_dropin_ms(browser))
            raw_samples_ms.append(_measure_raw_ms(browser))

            raw_samples_ms.append(_measure_raw_ms(browser))
            dropin_samples_ms.append(_measure_dropin_ms(browser))

            # 3. Live Silent-Bug Check A: Uncaught JS pageerror on the-internet
            js_ctx = browser.new_context(viewport={"width": 1280, "height": 720})
            js_page = js_ctx.new_page()
            js_harness = AssertionHarness(test_name="s8_dropin_js_error_check")
            js_caught = False
            js_rules: list[str] = []
            try:
                js_harness.attach(js_page).invariants(
                    no_page_errors=True,
                    no_5xx=True,
                    no_console_errors=False,
                )
                js_page.goto(JS_ERROR_URL, wait_until="load")
                js_report = js_harness.evaluate()
                js_rules = [v.rule for v in js_report.invariant_violations]
                try:
                    js_harness.verify()
                except InvariantViolationError:
                    js_caught = True
            finally:
                if js_harness.playwright_bridge is not None:
                    js_harness.playwright_bridge.detach()
                js_ctx.close()

            # 4. Live Silent-Bug Check B: Mocked silent HTTP 500 behind clean HTML UI
            http_ctx = browser.new_context(viewport={"width": 1280, "height": 720})
            http_page = http_ctx.new_page()
            http_harness = AssertionHarness(test_name="s8_dropin_silent_500_check")
            http_500_caught = False
            http_rules: list[str] = []
            try:
                http_harness.attach(http_page).invariants(
                    no_5xx=True,
                    no_page_errors=True,
                    no_console_errors=False,
                )
                http_page.route(
                    "https://silent-bench.local/checkout",
                    lambda route: route.fulfill(
                        status=200,
                        content_type="text/html; charset=utf-8",
                        body=(
                            "<!DOCTYPE html><html><body>"
                            "<h1>Checkout Successful</h1>"
                            "<script>fetch('/api/silent-500');</script>"
                            "</body></html>"
                        ),
                    ),
                )
                http_page.route(
                    "https://silent-bench.local/api/silent-500",
                    lambda route: route.fulfill(
                        status=500,
                        content_type="application/json",
                        body='{"error":"internal_server_error"}',
                    ),
                )
                http_page.goto("https://silent-bench.local/checkout", wait_until="networkidle")
                assert "Checkout Successful" in http_page.locator("h1").inner_text()
                http_report = http_harness.evaluate()
                http_rules = [v.rule for v in http_report.invariant_violations]
                try:
                    http_harness.verify()
                except InvariantViolationError:
                    http_500_caught = True
            finally:
                if http_harness.playwright_bridge is not None:
                    http_harness.playwright_bridge.detach()
                http_ctx.close()
        finally:
            browser.close()

    assert js_caught is True and "no_page_errors" in js_rules
    assert http_500_caught is True and "no_5xx" in http_rules

    raw_mean_ms = sum(raw_samples_ms) / len(raw_samples_ms)
    dropin_mean_ms = sum(dropin_samples_ms) / len(dropin_samples_ms)
    overhead_ms = dropin_mean_ms - raw_mean_ms
    overhead_pct = (overhead_ms / raw_mean_ms) * 100.0 if raw_mean_ms > 0 else 0.0

    harness.check(
        "s8_dropin_zero_trust_metrics",
        True,
        detail=(
            f"raw_mean={raw_mean_ms:.1f}ms, dropin_mean={dropin_mean_ms:.1f}ms, "
            f"overhead={overhead_ms:+.1f}ms ({overhead_pct:+.2f}%), "
            f"js_error_caught={js_caught}, silent_500_caught={http_500_caught}"
        ),
        actual={
            "raw_samples_ms": [round(x, 2) for x in raw_samples_ms],
            "dropin_samples_ms": [round(x, 2) for x in dropin_samples_ms],
            "raw_mean_ms": round(raw_mean_ms, 2),
            "dropin_mean_ms": round(dropin_mean_ms, 2),
            "overhead_ms": round(overhead_ms, 2),
            "overhead_pct": round(overhead_pct, 2),
            "js_error_caught": js_caught,
            "js_error_rules": js_rules,
            "silent_500_caught": http_500_caught,
            "silent_500_rules": http_rules,
            "llm_calls": 0,
            "cost_usd": 0.0,
        },
    )
