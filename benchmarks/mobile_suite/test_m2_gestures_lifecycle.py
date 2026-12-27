"""M2 — Native Android gestures, navigation & app lifecycle verification."""

from __future__ import annotations

import time

from reinwright_mobile.protocols import MobileDriver

from reinwright import AssertionHarness
from reinwright.types import ActionType, AgentAction


def test_m2_native_gestures_and_lifecycle(
    mobile_driver: MobileDriver,
    harness: AssertionHarness,
) -> None:
    """M2: Live verification of TAP, SWIPE, FILL+HIDE_KEYBOARD, PRESS_BACK, DEEP_LINK, BACKGROUND_APP."""
    harness.invariants(
        no_secret_leaks=True,
        plugin_options={"no_app_crashes": True, "no_anr": True},
    )

    time.sleep(1.5)
    snap_home = mobile_driver.snapshot()
    harness.assert_that(
        "m2_catalog_marks_present",
        len(snap_home.marks) >= 10,
        detail=f"Found {len(snap_home.marks)} grounded marks on catalog",
    )

    # 1. SWIPE up (scroll catalog)
    swipe_out = mobile_driver.execute_action(
        AgentAction(action=ActionType.SWIPE, direction="up", amount=900),
        snap_home.marks,
    )
    harness.assert_that("m2_swipe_succeeded", swipe_out.success, detail=str(swipe_out.error or "ok"))
    time.sleep(0.6)
    snap_scrolled = mobile_driver.snapshot()
    harness.assert_that(
        "m2_swipe_changed_viewport_content",
        snap_scrolled.text_excerpt != snap_home.text_excerpt,
        detail="Catalog text changed after vertical swipe",
    )

    # 2. TAP a product from catalog
    product_mark = next(
        (m for m in snap_scrolled.marks if "sauce labs" in (m.name or m.text or "").lower()),
        None,
    )
    assert product_mark is not None, "Expected a Sauce Labs product mark after swipe"
    tap_out = mobile_driver.execute_action(
        AgentAction(action=ActionType.TAP, mark_id=product_mark.mark_id),
        snap_scrolled.marks,
    )
    harness.assert_that("m2_tap_product_succeeded", tap_out.success, detail=str(tap_out.error or "ok"))
    time.sleep(1.0)
    detail_text = mobile_driver.page_text()
    harness.assert_that(
        "m2_product_detail_opened",
        "add to cart" in detail_text.lower(),
        detail=f"Product detail text preview: {detail_text[:140]!r}",
    )

    # 3. PRESS_BACK returns to catalog
    back_out = mobile_driver.execute_action(AgentAction(action=ActionType.PRESS_BACK), [])
    harness.assert_that("m2_press_back_succeeded", back_out.success, detail=str(back_out.error or "ok"))
    time.sleep(1.0)
    back_text = mobile_driver.page_text()
    harness.assert_that(
        "m2_returned_to_catalog",
        "products" in back_text.lower(),
        detail=f"Catalog text preview after back: {back_text[:120]!r}",
    )

    # 4. DEEP_LINK to login screen
    dl_out = mobile_driver.execute_action(
        AgentAction(action=ActionType.DEEP_LINK, url="mydemoapprn://login"),
        [],
    )
    harness.assert_that("m2_deep_link_succeeded", dl_out.success, detail=str(dl_out.error or "ok"))
    time.sleep(1.2)
    snap_login = mobile_driver.snapshot()
    username_mark = next(
        (m for m in snap_login.marks if m.tag == "input" and "username" in (m.name or "").lower()),
        None,
    )
    assert username_mark is not None, "Expected Username input mark on login screen"

    # 5. FILL + HIDE_KEYBOARD
    fill_out = mobile_driver.execute_action(
        AgentAction(action=ActionType.FILL, mark_id=username_mark.mark_id, text="bob@example.com"),
        snap_login.marks,
    )
    harness.assert_that("m2_fill_succeeded", fill_out.success, detail=str(fill_out.error or "ok"))
    time.sleep(0.4)
    hk_out = mobile_driver.execute_action(AgentAction(action=ActionType.HIDE_KEYBOARD), snap_login.marks)
    harness.assert_that("m2_hide_keyboard_succeeded", hk_out.success, detail=str(hk_out.error or "ok"))

    # 6. BACKGROUND_APP & verify state preserved on resume
    bg_out = mobile_driver.execute_action(
        AgentAction(action=ActionType.BACKGROUND_APP, duration_ms=2000),
        snap_login.marks,
    )
    harness.assert_that("m2_background_app_succeeded", bg_out.success, detail=str(bg_out.error or "ok"))
    time.sleep(1.0)
    resumed_text = mobile_driver.page_text()
    harness.assert_that(
        "m2_state_preserved_after_background",
        "login" in resumed_text.lower() and "bob@example.com" in resumed_text.lower(),
        detail=f"Resumed screen text preview: {resumed_text[:160]!r}",
    )
