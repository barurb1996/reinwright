"""Scenario S8 (Raw Playwright) — Baseline Latency & Default Silent-Bug Behavior.

Fair Standard Playwright counterpart to Reinwright v1.4.0 S8 (zero Reinwright
imports, $0.00 LLM cost):
1. Measures baseline latency of the exact same live `https://www.saucedemo.com/`
   cart flow (login + add Backpack + open cart) WITHOUT manual `page.on("response")`
   or `page.on("pageerror")` hooks (1 warmup + 3 timed samples).
2. Tests Standard Playwright's default behavior (without hand-rolled global listeners)
   on the exact same two silent-bug scenarios:
   - Live uncaught JS `pageerror` on `https://the-internet.herokuapp.com/javascript_error`
     -> PASSES silently (Silent False Positive #1)
   - Mocked silent HTTP `500` API response behind `"Checkout Successful"` HTML
     -> PASSES silently (Silent False Positive #2)
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

from playwright.sync_api import Browser, Page, expect

SAUCEDEMO_URL = "https://www.saucedemo.com/"
JS_ERROR_URL = "https://the-internet.herokuapp.com/javascript_error"
VIEWPORT = {"width": 1280, "height": 720}


def _run_saucedemo_cart_flow(page: Page) -> None:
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


def _measure_baseline_ms(browser: Browser) -> float:
    context = browser.new_context(viewport=VIEWPORT)
    page = context.new_page()
    try:
        start = time.perf_counter()
        _run_saucedemo_cart_flow(page)
        return (time.perf_counter() - start) * 1000.0
    finally:
        context.close()


def _write_sidecar(payload: dict[str, Any]) -> None:
    sidecar = os.environ.get("PW_METRICS_SIDECAR")
    if sidecar:
        out = Path(sidecar)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")


def test_s8_raw_playwright_baseline_and_silent_fps(browser: Browser) -> None:
    """S8 (Raw Playwright): Baseline SauceDemo latency + default Silent FP verification."""
    t0 = time.perf_counter()
    baseline_samples_ms: list[float] = []

    # 1. Warmup DNS/TLS/Chromium pipeline to match Reinwright S8 methodology
    warmup_ctx = browser.new_context(viewport=VIEWPORT)
    warmup_page = warmup_ctx.new_page()
    try:
        warmup_page.goto(SAUCEDEMO_URL, wait_until="domcontentloaded")
    finally:
        warmup_ctx.close()

    # 2. Measure 3 Standard Playwright baseline runs (no manual Zero-Trust listeners)
    for _ in range(3):
        baseline_samples_ms.append(_measure_baseline_ms(browser))

    # 3. Default Silent-Bug Check A: Uncaught JS pageerror on live the-internet
    #    Standard Playwright does NOT fail on uncaught `pageerror` by default -> Silent FP.
    js_ctx = browser.new_context(viewport=VIEWPORT)
    js_page = js_ctx.new_page()
    js_error_caught_by_default = False
    try:
        js_page.goto(JS_ERROR_URL, wait_until="load")
        expect(js_page).to_have_url(re.compile(r"/javascript_error$"))
        expect(js_page.locator("body")).to_contain_text(
            "This page has a JavaScript error in the onload event."
        )
    except Exception:
        js_error_caught_by_default = True
    finally:
        js_ctx.close()

    # 4. Default Silent-Bug Check B: Mocked silent HTTP 500 behind clean HTML UI
    #    Standard Playwright does NOT fail on HTTP 500 responses by default -> Silent FP.
    http_ctx = browser.new_context(viewport=VIEWPORT)
    http_page = http_ctx.new_page()
    silent_500_caught_by_default = False
    try:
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
    except Exception:
        silent_500_caught_by_default = True
    finally:
        http_ctx.close()

    # Both checks passed without raising in Standard Playwright => 2/2 Silent False Positives
    assert js_error_caught_by_default is False
    assert silent_500_caught_by_default is False

    baseline_mean_ms = sum(baseline_samples_ms) / len(baseline_samples_ms)
    silent_fps_missed = int(not js_error_caught_by_default) + int(not silent_500_caught_by_default)
    in_test_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    metrics = {
        "in_test_duration_ms": in_test_ms,
        "baseline_samples_ms": [round(x, 2) for x in baseline_samples_ms],
        "baseline_mean_ms": round(baseline_mean_ms, 2),
        "js_error_caught_by_default": js_error_caught_by_default,
        "silent_500_caught_by_default": silent_500_caught_by_default,
        "silent_fps_missed": silent_fps_missed,
        "silent_fps_total": 2,
        "silent_fps_missed_ratio": f"{silent_fps_missed}/2",
        "native_zero_trust_invariants": False,
        "llm_calls": 0,
        "cost_usd": 0.0,
    }
    _write_sidecar(metrics)
    print(f"S8_PW_METRICS={json.dumps(metrics)}")
