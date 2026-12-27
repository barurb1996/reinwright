"""M6 — Hybrid `WEBVIEW_*` Context on Native Android & Mobile Web Emulation (Pixel 7 / iPhone 15)."""

from __future__ import annotations

import time

from pydantic import BaseModel, Field
from reinwright_mobile.protocols import MobileDriver

from reinwright import AIDriver, AssertionHarness
from reinwright.types import ActionType, AgentAction


class WebInventorySummary(BaseModel):
    """Typed inventory summary extracted from SauceDemo inside WebView or Mobile Web."""

    first_product_name: str = Field(description="Title of the first visible SauceDemo product")
    first_product_price: float = Field(description="Numeric price of the first visible product")
    product_names: list[str] = Field(
        description="List of all SauceDemo product titles shown on the inventory page"
    )


def test_m6a_hybrid_webview_saucedemo(
    ai: AIDriver,
    mobile_driver: MobileDriver,
    harness: AssertionHarness,
) -> None:
    """M6a: Open SauceDemo inside My Demo App RN's WebView, switch to WEBVIEW_*, ground & drive DOM."""
    harness.invariants(
        no_secret_leaks=True,
        plugin_options={"no_app_crashes": True, "no_anr": True},
    )

    # Open the app's built-in WebView screen via deep link
    mobile_driver.open_deep_link("mydemoapprn://webview")
    time.sleep(1.5)
    snap_wv = mobile_driver.snapshot()

    url_input = next((m for m in snap_wv.marks if m.tag == "input"), None)
    go_btn = next(
        (m for m in snap_wv.marks if "go to site" in (m.name or m.text or "").lower()),
        None,
    )
    assert url_input is not None and go_btn is not None, "Expected URL input and Go To Site button"

    fill_res = mobile_driver.execute_action(
        AgentAction(action=ActionType.FILL, mark_id=url_input.mark_id, text="https://www.saucedemo.com"),
        snap_wv.marks,
    )
    assert fill_res.success, f"Failed to fill WebView URL: {fill_res.error}"
    tap_res = mobile_driver.execute_action(
        AgentAction(action=ActionType.TAP, mark_id=go_btn.mark_id),
        snap_wv.marks,
    )
    assert tap_res.success, f"Failed to tap Go To Site: {tap_res.error}"

    # Wait for WEBVIEW_* context to appear
    webview_ctx: str | None = None
    for _ in range(20):
        ctxs = mobile_driver.contexts()
        webview_ctx = next((c for c in ctxs if c.upper().startswith("WEBVIEW")), None)
        if webview_ctx is not None:
            break
        time.sleep(0.5)

    harness.assert_that(
        "m6a_webview_context_discovered",
        webview_ctx is not None,
        detail=f"Available contexts: {mobile_driver.contexts()}",
    )
    assert webview_ctx is not None

    mobile_driver.switch_context(webview_ctx)
    try:
        # Verify DOM grounding & local_storage inside WEBVIEW_*
        wv_snap = mobile_driver.snapshot()
        harness.assert_that(
            "m6a_webview_dom_grounded",
            len(wv_snap.marks) >= 3 and "saucedemo.com" in wv_snap.url.lower(),
            detail=f"WebView url={wv_snap.url!r}, marks={len(wv_snap.marks)}, viewport={wv_snap.viewport_width}x{wv_snap.viewport_height}",
        )

        # Read local_storage inside WebView
        ls_data = mobile_driver.local_storage()
        harness.assert_that(
            "m6a_webview_local_storage_readable",
            isinstance(ls_data, dict),
            detail=f"WebView localStorage keys: {sorted(ls_data.keys())}",
        )

        # Drive SauceDemo login inside Android WebView using Reinwright AI actuator
        ai.achieve(
            "Log in with username 'standard_user' and password 'secret_sauce' to open the inventory page.",
            until_url="inventory.html",
            max_steps=8,
            timeout_s=90.0,
        )

        summary = ai.read(
            "Read the SauceDemo inventory page and return the first product's name, its numeric "
            "price without currency symbol, and the list of all product titles listed on the page.",
            schema=WebInventorySummary,
        )
        harness.assert_that(
            "m6a_webview_saucedemo_inventory_valid",
            "backpack" in summary.first_product_name.lower()
            and abs(summary.first_product_price - 29.99) < 0.02
            and len(summary.product_names) == 6,
            detail=f"Extracted in WebView: {summary.model_dump()}",
            expected={"first_product_name": "Sauce Labs Backpack", "first_product_price": 29.99, "product_count": 6},
            actual={**summary.model_dump(), "product_count": len(summary.product_names)},
        )
    finally:
        mobile_driver.switch_context("NATIVE_APP")

    # Confirm context & native URL restored after switching back to NATIVE_APP
    harness.assert_that(
        "m6a_native_context_restored",
        mobile_driver.current_context == "NATIVE_APP"
        and mobile_driver.current_url().startswith("android://"),
        detail=f"context={mobile_driver.current_context!r}, url={mobile_driver.current_url()!r}",
    )


def test_m6b_mobile_web_emulation_saucedemo(ai: AIDriver, harness: AssertionHarness) -> None:
    """M6b: Comparative SauceDemo flow under Playwright Mobile Web Emulation (Pixel 7 / iPhone 15)."""
    harness.invariants(
        no_5xx=True,
        no_4xx=True,
        no_page_errors=True,
        no_console_errors=True,
        no_secret_leaks=True,
        ignore_http_urls=["events.backtrace.io"],
        ignore_console_patterns=["Permissions policy violation", "401 (Unauthorized)"],
    )

    ai.goto("https://www.saucedemo.com/")
    ai.achieve(
        "Log in with username 'standard_user' and password 'secret_sauce' to open the inventory page.",
        until_url="inventory.html",
        max_steps=8,
        timeout_s=60.0,
    )

    harness.require_url("inventory.html")
    summary = ai.read(
        "Read the SauceDemo inventory page and return the first product's name, its numeric "
        "price without currency symbol, and the list of all product titles listed on the page.",
        schema=WebInventorySummary,
    )
    harness.assert_that(
        "m6b_mobile_web_inventory_valid",
        "backpack" in summary.first_product_name.lower()
        and abs(summary.first_product_price - 29.99) < 0.02
        and len(summary.product_names) == 6,
        detail=f"Extracted in Mobile Web: {summary.model_dump()}",
        expected={"first_product_name": "Sauce Labs Backpack", "first_product_price": 29.99, "product_count": 6},
        actual={**summary.model_dump(), "product_count": len(summary.product_names)},
    )
