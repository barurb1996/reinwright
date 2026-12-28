"""Real Chromium E2E tests for PlaywrightDriver actions against the SPA Torture Test app.

Covers locator-first interactions (click, fill, type, hover, double_click, right_click,
select, drag_and_drop), disabled fail-closed checks, date/number inputs, open & nested
Shadow DOM controls, unnamed & nested iframes, delayed SPA settling, and multi-tab switching.
"""

from __future__ import annotations

from collections.abc import Sequence

import pytest
from playwright.sync_api import Page

from reinwright.core.driver import PlaywrightDriver
from reinwright.types import ActionType, AgentAction, ElementMark

pytestmark = pytest.mark.browser


def _find_mark(
    marks: Sequence[ElementMark],
    *,
    selector_contains: str | None = None,
    text_contains: str | None = None,
    name_contains: str | None = None,
    tag: str | None = None,
    in_shadow_dom: bool | None = None,
    require_frame_path: bool | None = None,
) -> ElementMark:
    """Locate a unique mark matching the given semantic criteria."""
    for mark in marks:
        if selector_contains is not None and selector_contains not in (mark.selector or ""):
            continue
        if text_contains is not None and text_contains not in (mark.text or ""):
            continue
        if name_contains is not None and name_contains not in (mark.name or ""):
            continue
        if tag is not None and mark.tag != tag:
            continue
        if in_shadow_dom is not None and mark.in_shadow_dom is not in_shadow_dom:
            continue
        if require_frame_path is True and not mark.frame_path:
            continue
        if require_frame_path is False and mark.frame_path:
            continue
        return mark
    available = [
        f"id={m.mark_id} tag={m.tag} sel={m.selector!r} text={m.text!r} name={m.name!r} "
        f"shadow={m.in_shadow_dom} frame={m.frame_path}"
        for m in marks
    ]
    raise AssertionError(
        f"Mark not found for criteria "
        f"(selector_contains={selector_contains!r}, text_contains={text_contains!r}, "
        f"name_contains={name_contains!r}, tag={tag!r}, in_shadow_dom={in_shadow_dom!r}).\n"
        f"Available marks:\n" + "\n".join(available)
    )


@pytest.mark.browser
def test_driver_click_fill_and_type_locator_first(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Verify CLICK, FILL, and TYPE update light DOM controls cleanly via PlaywrightDriver."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    driver.goto(f"{spa_torture_server}/forms-and-actions")

    snap = driver.snapshot()
    name_mark = _find_mark(snap.marks, name_contains="Customer Name", tag="input")
    save_mark = _find_mark(snap.marks, text_contains="Save Order", tag="button")

    fill_res = driver.execute_action(
        AgentAction(action=ActionType.FILL, mark_id=name_mark.mark_id, text="Ada"),
        snap.marks,
    )
    assert fill_res.success is True
    assert browser_page.locator('input[name="customer_name"]').input_value() == "Ada"

    # TYPE appends characters onto the focused field.
    type_res = driver.execute_action(
        AgentAction(action=ActionType.TYPE, mark_id=name_mark.mark_id, text=" Lovelace"),
        snap.marks,
    )
    assert type_res.success is True
    # Confirm TYPE appended cleanly onto the filled value.
    current_val = browser_page.locator('input[name="customer_name"]').input_value()
    assert current_val == "Ada Lovelace"

    # Refill cleanly and click Save Order.
    refill = driver.execute_action(
        AgentAction(action=ActionType.FILL, mark_id=name_mark.mark_id, text="Grace Hopper"),
        snap.marks,
    )
    assert refill.success is True

    click_res = driver.execute_action(
        AgentAction(action=ActionType.CLICK, mark_id=save_mark.mark_id),
        snap.marks,
    )
    assert click_res.success is True
    browser_page.wait_for_url("**/forms-and-actions/submitted", timeout=2_000)
    assert "/forms-and-actions/submitted" in driver.current_url()
    assert "order:Grace Hopper|" in browser_page.locator("#form-result").inner_text()


@pytest.mark.browser
def test_driver_hover_double_click_right_click(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Verify HOVER, DOUBLE_CLICK, and RIGHT_CLICK trigger real DOM events."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    driver.goto(f"{spa_torture_server}/forms-and-actions")

    snap = driver.snapshot()
    hover_mark = _find_mark(snap.marks, selector_contains="hover-target")
    dbl_mark = _find_mark(snap.marks, selector_contains="dblclick-target")
    right_mark = _find_mark(snap.marks, selector_contains="rightclick-target")

    assert (
        driver.execute_action(
            AgentAction(action=ActionType.HOVER, mark_id=hover_mark.mark_id),
            snap.marks,
        ).success
        is True
    )
    assert browser_page.locator("#hover-state").inner_text() == "hover:active"

    assert (
        driver.execute_action(
            AgentAction(action=ActionType.DOUBLE_CLICK, mark_id=dbl_mark.mark_id),
            snap.marks,
        ).success
        is True
    )
    assert browser_page.locator("#dblclick-state").inner_text() == "dblclick:active"

    assert (
        driver.execute_action(
            AgentAction(action=ActionType.RIGHT_CLICK, mark_id=right_mark.mark_id),
            snap.marks,
        ).success
        is True
    )
    assert browser_page.locator("#rightclick-state").inner_text() == "rightclick:active"


@pytest.mark.browser
def test_driver_date_and_number_inputs(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Verify FILL works deterministically on `<input type="date">` and `<input type="number">`."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    driver.goto(f"{spa_torture_server}/forms-and-actions")

    snap = driver.snapshot()
    date_mark = _find_mark(snap.marks, name_contains="Start Date", tag="input")
    num_mark = _find_mark(snap.marks, name_contains="Quantity", tag="input")

    date_res = driver.execute_action(
        AgentAction(action=ActionType.FILL, mark_id=date_mark.mark_id, text="2026-06-15"),
        snap.marks,
    )
    assert date_res.success is True
    assert browser_page.locator('input[name="start_date"]').input_value() == "2026-06-15"

    num_res = driver.execute_action(
        AgentAction(action=ActionType.FILL, mark_id=num_mark.mark_id, text="42"),
        snap.marks,
    )
    assert num_res.success is True
    assert browser_page.locator('input[name="quantity"]').input_value() == "42"


@pytest.mark.browser
def test_driver_disabled_button_fails_closed(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Verify clicking a disabled button fails closed (`success=False`) instead of faking success."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    driver.goto(f"{spa_torture_server}/forms-and-actions")

    snap = driver.snapshot()
    disabled_mark = _find_mark(snap.marks, selector_contains="disabled-submit-btn")
    assert disabled_mark.disabled is True

    outcome = driver.execute_action(
        AgentAction(action=ActionType.CLICK, mark_id=disabled_mark.mark_id),
        snap.marks,
    )
    assert outcome.success is False
    assert outcome.error is not None and "disabled" in outcome.error.lower()
    assert browser_page.evaluate("() => window.__disabledClicked") is False


@pytest.mark.browser
def test_driver_disabled_input_and_select_fail_closed(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Verify FILL on disabled `<input>` and SELECT on disabled `<select>` fail closed."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    driver.goto(f"{spa_torture_server}/forms-and-actions")

    snap = driver.snapshot()
    disabled_input = _find_mark(snap.marks, selector_contains="disabled-input")
    disabled_select = _find_mark(snap.marks, selector_contains="disabled-select")
    assert disabled_input.disabled is True
    assert disabled_select.disabled is True

    fill_outcome = driver.execute_action(
        AgentAction(action=ActionType.FILL, mark_id=disabled_input.mark_id, text="tampered"),
        snap.marks,
    )
    assert fill_outcome.success is False
    assert fill_outcome.error is not None and "disabled" in fill_outcome.error.lower()
    assert browser_page.locator("#disabled-input").input_value() == "readonly-seed"

    select_outcome = driver.execute_action(
        AgentAction(action=ActionType.SELECT, mark_id=disabled_select.mark_id, text="Option B"),
        snap.marks,
    )
    assert select_outcome.success is False
    assert select_outcome.error is not None and "disabled" in select_outcome.error.lower()
    assert browser_page.locator("#disabled-select").input_value() == "a"


@pytest.mark.browser
def test_driver_drag_and_drop_html5_with_intermediate_steps(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Verify DRAG_AND_DROP moves with smooth intermediate steps and triggers drop listeners."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    driver.goto(f"{spa_torture_server}/forms-and-actions")

    snap = driver.snapshot()
    src_mark = _find_mark(snap.marks, selector_contains="drag-source")
    dst_mark = _find_mark(snap.marks, selector_contains="drop-target")

    outcome = driver.execute_action(
        AgentAction(
            action=ActionType.DRAG_AND_DROP,
            mark_id=src_mark.mark_id,
            target_mark_id=dst_mark.mark_id,
        ),
        snap.marks,
    )
    assert outcome.success is True
    assert browser_page.locator("#dnd-state").inner_text() == "dnd:dropped"
    assert browser_page.evaluate("() => window.__dndDropped") is True
    # Smooth intermediate steps (`steps=10`) must fire multiple mousemove/dragover events.
    assert browser_page.evaluate("() => window.__dndMoveCount") >= 3


@pytest.mark.browser
def test_driver_select_light_dom_and_open_nested_shadow_dom(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Verify SELECT works on light DOM, Open Shadow DOM, and nested Shadow DOM `<select>`s."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)

    # 1. Light DOM select
    driver.goto(f"{spa_torture_server}/forms-and-actions")
    forms_snap = driver.snapshot()
    prio_mark = _find_mark(forms_snap.marks, name_contains="Priority", tag="select")
    light_sel = driver.execute_action(
        AgentAction(action=ActionType.SELECT, mark_id=prio_mark.mark_id, text="High"),
        forms_snap.marks,
    )
    assert light_sel.success is True
    assert browser_page.locator('select[name="priority"]').input_value() == "high"

    # 2. Open Shadow DOM & Nested Shadow DOM selects
    driver.goto(f"{spa_torture_server}/shadow-dom")
    shadow_snap = driver.snapshot()
    shadow_select = _find_mark(
        shadow_snap.marks,
        selector_contains="shadow-select",
        tag="select",
        in_shadow_dom=True,
    )
    shadow_res = driver.execute_action(
        AgentAction(action=ActionType.SELECT, mark_id=shadow_select.mark_id, text="Gamma Plan"),
        shadow_snap.marks,
    )
    assert shadow_res.success is True
    shadow_val = browser_page.evaluate(
        "() => document.getElementById('shadow-controls-host').shadowRoot"
        ".getElementById('shadow-select').value"
    )
    assert shadow_val == "gamma"

    nested_select = _find_mark(
        shadow_snap.marks,
        selector_contains="nested-shadow-select",
        tag="select",
        in_shadow_dom=True,
    )
    nested_res = driver.execute_action(
        AgentAction(action=ActionType.SELECT, mark_id=nested_select.mark_id, text="Tier 2"),
        shadow_snap.marks,
    )
    assert nested_res.success is True
    nested_val = browser_page.evaluate(
        "() => document.getElementById('outer-shadow-host').shadowRoot"
        ".getElementById('inner-shadow-host').shadowRoot"
        ".getElementById('nested-shadow-select').value"
    )
    assert nested_val == "tier2"


@pytest.mark.browser
def test_driver_click_and_fill_inside_open_and_nested_shadow_dom(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Verify FILL and CLICK work inside Open Shadow DOM and nested Shadow DOM hosts."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    driver.goto(f"{spa_torture_server}/shadow-dom")

    snap = driver.snapshot()
    shadow_input = _find_mark(
        snap.marks,
        selector_contains="shadow-input",
        tag="input",
        in_shadow_dom=True,
    )
    shadow_btn = _find_mark(
        snap.marks,
        selector_contains="shadow-btn",
        tag="button",
        in_shadow_dom=True,
    )
    nested_btn = _find_mark(
        snap.marks,
        selector_contains="nested-shadow-btn",
        tag="button",
        in_shadow_dom=True,
    )

    assert (
        driver.execute_action(
            AgentAction(action=ActionType.FILL, mark_id=shadow_input.mark_id, text="shadow-user"),
            snap.marks,
        ).success
        is True
    )
    assert (
        driver.execute_action(
            AgentAction(action=ActionType.CLICK, mark_id=shadow_btn.mark_id),
            snap.marks,
        ).success
        is True
    )
    status = browser_page.evaluate(
        "() => document.getElementById('shadow-controls-host').shadowRoot"
        ".getElementById('shadow-status').textContent"
    )
    assert status == "submitted:shadow-user:alpha"

    assert (
        driver.execute_action(
            AgentAction(action=ActionType.CLICK, mark_id=nested_btn.mark_id),
            snap.marks,
        ).success
        is True
    )
    nested_status = browser_page.evaluate(
        "() => document.getElementById('outer-shadow-host').shadowRoot"
        ".getElementById('inner-shadow-host').shadowRoot"
        ".getElementById('nested-shadow-status').textContent"
    )
    assert nested_status == "nested:clicked:tier1"


@pytest.mark.browser
def test_driver_unnamed_and_nested_iframe_actions(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Verify CLICK, SELECT, and FILL execute accurately inside unnamed and nested iframes."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    driver.goto(f"{spa_torture_server}/iframes")
    browser_page.wait_for_function(
        """() => {
            const iframes = document.querySelectorAll('iframe');
            if (iframes.length < 4) return false;
            const outer = iframes[2];
            if (!outer.contentDocument) return false;
            const inner = outer.contentDocument.querySelector('iframe');
            return Boolean(
                inner &&
                inner.contentDocument &&
                inner.contentDocument.querySelector('[data-testid="deep-nested-btn"]')
            );
        }"""
    )

    snap = driver.snapshot()
    srcdoc_a_btn = _find_mark(
        snap.marks,
        text_contains="Srcdoc Alpha Action",
        require_frame_path=True,
    )
    srcdoc_b_sel = _find_mark(
        snap.marks,
        selector_contains="srcdoc-b-select",
        tag="select",
        require_frame_path=True,
    )
    deep_btn = _find_mark(
        snap.marks,
        text_contains="Deep Nested Trigger",
        require_frame_path=True,
    )
    deep_input = _find_mark(
        snap.marks,
        selector_contains="deep-nested-input",
        tag="input",
        require_frame_path=True,
    )

    assert (
        driver.execute_action(
            AgentAction(action=ActionType.CLICK, mark_id=srcdoc_a_btn.mark_id),
            snap.marks,
        ).success
        is True
    )
    assert (
        driver.execute_action(
            AgentAction(action=ActionType.SELECT, mark_id=srcdoc_b_sel.mark_id, text="Slot Two"),
            snap.marks,
        ).success
        is True
    )
    assert (
        driver.execute_action(
            AgentAction(action=ActionType.FILL, mark_id=deep_input.mark_id, text="nested-val"),
            snap.marks,
        ).success
        is True
    )
    assert (
        driver.execute_action(
            AgentAction(action=ActionType.CLICK, mark_id=deep_btn.mark_id),
            snap.marks,
        ).success
        is True
    )

    events = browser_page.evaluate("() => window.__iframeEvents")
    assert "srcdoc-a" in events
    assert "select:s2" in events
    assert "deep-btn" in events
    assert any(ev.startswith("deep-input:") and "nested-val" in ev for ev in events)


@pytest.mark.browser
def test_driver_spa_delayed_navigation_settling(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Verify CLICK settles across a ~300ms async fetch SPA History API transition."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    driver.goto(f"{spa_torture_server}/spa")

    snap = driver.snapshot()
    start_btn = _find_mark(snap.marks, text_contains="Open Async Tasks")

    outcome = driver.execute_action(
        AgentAction(action=ActionType.CLICK, mark_id=start_btn.mark_id),
        snap.marks,
    )
    assert outcome.success is True
    assert driver.current_url().endswith("/spa/tasks")

    # Immediately after execute_action returns, real SPA settling must have waited for the
    # 300ms async fetch and rendered the final DOM (not the transient "Loading tasks..." spinner).
    after_snap = driver.snapshot()
    assert "Async Tasks Loaded" in after_snap.text_excerpt
    assert any("Proceed to Review" in (m.text or "") for m in after_snap.marks)


@pytest.mark.browser
def test_driver_multi_tab_popup_and_switch_tab(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Verify opening a target=_blank tab and switching active page via SWITCH_TAB."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    driver.goto(f"{spa_torture_server}/realtime-and-errors")

    snap = driver.snapshot()
    popup_link = _find_mark(snap.marks, text_contains="Open Detail Tab")

    with browser_page.context.expect_page() as popup_info:
        res = driver.execute_action(
            AgentAction(action=ActionType.CLICK, mark_id=popup_link.mark_id),
            snap.marks,
        )
        assert res.success is True
    popup_page = popup_info.value
    popup_page.wait_for_load_state("load")

    # Switch to tab index 1 (the newly opened popup tab).
    sw1 = driver.execute_action(
        AgentAction(action=ActionType.SWITCH_TAB, tab_index=1),
        snap.marks,
    )
    assert sw1.success is True
    assert driver.current_url().endswith("/popup-target")

    popup_snap = driver.snapshot()
    confirm_btn = _find_mark(popup_snap.marks, text_contains="Confirm In Tab")
    click_tab = driver.execute_action(
        AgentAction(action=ActionType.CLICK, mark_id=confirm_btn.mark_id),
        popup_snap.marks,
    )
    assert click_tab.success is True
    assert popup_page.locator("#popup-status").inner_text() == "tab:confirmed"

    # Switch back to tab index 0.
    sw0 = driver.execute_action(
        AgentAction(action=ActionType.SWITCH_TAB, tab_index=0),
        popup_snap.marks,
    )
    assert sw0.success is True
    assert driver.current_url().endswith("/realtime-and-errors")

    # Cleanly close SSE EventSource on tab 0 before teardown.
    browser_page.evaluate("() => window.__sseSource && window.__sseSource.close()")


@pytest.mark.browser
def test_driver_scroll_inner_overflow_auto_container_under_hidden_body(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """ActionType.SCROLL must scroll an inner overflow:auto container when body has overflow:hidden."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    driver.goto(f"{spa_torture_server}/scroll-inner")

    before_scroll = browser_page.evaluate(
        "() => document.getElementById('inner-scroll').scrollTop"
    )
    assert before_scroll == 0

    outcome = driver.execute_action(
        AgentAction(action=ActionType.SCROLL, direction="down", amount=450, x=200.0, y=130.0),
        [],
    )
    assert outcome.success is True
    after_scroll = browser_page.evaluate(
        "() => document.getElementById('inner-scroll').scrollTop"
    )
    assert after_scroll > 0, f"Expected inner overflow:auto container to scroll, got {after_scroll}"
