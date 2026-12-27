"""Shared Sans-I/O generator flows for Playwright action execution, route clearing, and tracing."""

from __future__ import annotations

import contextlib
import logging
import time
from collections.abc import Callable, Generator, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from reinwright.core._driver_common import (
    _ActionContext,
    compute_scroll_delta,
    compute_swipe_endpoints,
    resolve_action_target,
    resolve_drag_destination,
)
from reinwright.core._driver_locators import (
    _gen_arm_spa_activity_tracker,
    _gen_resolve_mark_locator,
    _gen_resolve_upload_locator,
    _gen_select_option_on_locator,
    _gen_settle_after_navigation,
)
from reinwright.core._driver_security import (
    _DISABLED_GUARDED_ACTIONS,
    _SELECT_BY_POINT_JS,
    validate_navigate_url,
    validate_upload_paths,
)
from reinwright.redaction import redact_inline_secrets, redact_url
from reinwright.types import ActionOutcome, ActionType, AgentAction, ElementMark

_LOGGER = logging.getLogger("reinwright.core.driver")

_BLUR_ACTIVE_ELEMENT_JS = (
    "() => { if (document.activeElement && "
    "typeof document.activeElement.blur === 'function') "
    "document.activeElement.blur(); }"
)


def _gen_action_click(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    loc = yield from _gen_resolve_mark_locator(driver, ctx.mark, required_methods=("click",))
    if loc is not None:
        yield from _gen_arm_spa_activity_tracker(driver)
        yield ("locator_call", loc.click, (), {}, driver._action_timeout_ms)
        yield from _gen_settle_after_navigation(driver)
        return None
    if ctx.target_x is None or ctx.target_y is None:
        raise ValueError("CLICK action requires a valid mark_id or (x, y) coordinates")
    _LOGGER.debug(
        "CLICK using controlled coordinate fallback at (%.1f, %.1f) for %s",
        ctx.target_x,
        ctx.target_y,
        ctx.target_desc or "(coordinates)",
    )
    yield from _gen_arm_spa_activity_tracker(driver)
    yield ("call", driver._page.mouse.click, (ctx.target_x, ctx.target_y), {})
    yield from _gen_settle_after_navigation(driver)
    return None


def _gen_action_fill(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    text = "" if ctx.action.text is None else ctx.action.text
    loc = yield from _gen_resolve_mark_locator(driver, ctx.mark, required_methods=("fill",))
    if loc is not None:
        yield ("locator_call", loc.fill, (text,), {}, driver._action_timeout_ms)
        return None
    if ctx.target_x is None or ctx.target_y is None:
        raise ValueError("FILL action requires a valid mark_id or (x, y) coordinates")
    _LOGGER.debug(
        "FILL using controlled coordinate/keyboard fallback at (%.1f, %.1f) for %s",
        ctx.target_x,
        ctx.target_y,
        ctx.target_desc or "(coordinates)",
    )
    yield ("call", driver._page.mouse.click, (ctx.target_x, ctx.target_y), {})
    yield ("call", driver._page.keyboard.press, ("ControlOrMeta+a",), {})
    yield ("call", driver._page.keyboard.press, ("Backspace",), {})
    if text:
        yield ("call", driver._page.keyboard.type, (text,), {"delay": 0})
    return None


def _gen_action_type(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    text = "" if ctx.action.text is None else ctx.action.text
    loc = yield from _gen_resolve_mark_locator(
        driver, ctx.mark, required_methods=("press_sequentially", "type", "click")
    )
    if loc is not None:
        if text:
            if callable(press_seq := getattr(loc, "press_sequentially", None)):
                yield ("locator_call", press_seq, (text,), {"delay": 0}, driver._action_timeout_ms)
                return None
            if callable(type_fn := getattr(loc, "type", None)):
                yield ("locator_call", type_fn, (text,), {"delay": 0}, driver._action_timeout_ms)
                return None
        elif callable(click_fn := getattr(loc, "click", None)):
            yield ("locator_call", click_fn, (), {}, driver._action_timeout_ms)
            return None
    _LOGGER.debug(
        "TYPE using controlled coordinate/keyboard fallback for %s",
        ctx.target_desc or "(focused element)",
    )
    if ctx.target_x is not None and ctx.target_y is not None:
        yield ("call", driver._page.mouse.click, (ctx.target_x, ctx.target_y), {})
    if text:
        yield ("call", driver._page.keyboard.type, (text,), {"delay": 0})
    return None


def _gen_action_select(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    option = "" if ctx.action.text is None else ctx.action.text
    if not option:
        raise ValueError("SELECT action requires `text` specifying the option to select")
    loc = yield from _gen_resolve_mark_locator(
        driver, ctx.mark, required_methods=("select_option",)
    )
    if loc is not None:
        yield from _gen_select_option_on_locator(driver, loc, option)
        return None
    if ctx.target_x is not None and ctx.target_y is not None:
        _LOGGER.debug(
            "SELECT using controlled coordinate JS fallback at (%.1f, %.1f) for %s",
            ctx.target_x,
            ctx.target_y,
            ctx.target_desc or "(coordinates)",
        )
        res = yield (
            "call",
            driver._page.evaluate,
            (_SELECT_BY_POINT_JS, [ctx.target_x, ctx.target_y, option]),
            {},
        )
        if not isinstance(res, dict) or not res.get("ok"):
            err_msg = (
                res.get("error")
                if isinstance(res, dict)
                else "Failed to select option at coordinates"
            )
            raise ValueError(str(err_msg))
        return None
    raise ValueError("SELECT action requires a valid mark_id or (x, y) coordinates")


def _gen_action_press(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    key = ctx.action.key or "Enter"
    yield from _gen_arm_spa_activity_tracker(driver)
    if ctx.mark is not None and ctx.mark.selector:
        loc = yield from _gen_resolve_mark_locator(
            driver, ctx.mark, required_methods=("press", "click")
        )
        if loc is not None and callable(press_fn := getattr(loc, "press", None)):
            yield ("locator_call", press_fn, (key,), {}, driver._action_timeout_ms)
            yield from _gen_settle_after_navigation(driver)
            return None
    if ctx.target_x is not None and ctx.target_y is not None:
        yield ("call", driver._page.mouse.click, (ctx.target_x, ctx.target_y), {})
    yield ("call", driver._page.keyboard.press, (key,), {})
    yield from _gen_settle_after_navigation(driver)
    return None


def _gen_action_scroll(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    dx, dy = compute_scroll_delta(ctx.action)
    yield ("call", driver._page.mouse.wheel, (dx, dy), {})
    return None


def _gen_action_navigate(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    if not ctx.action.url:
        raise ValueError("NAVIGATE action requires `url`")
    safe_url = validate_navigate_url(
        ctx.action.url,
        allowed_origins=driver._allowed_navigate_origins,
        allowed_domains=driver._allowed_navigate_domains,
    )
    yield ("goto", safe_url)
    return None


def _gen_action_wait(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    ms = min(
        max(0, int(ctx.action.duration_ms if ctx.action.duration_ms is not None else 500)),
        driver._action_timeout_ms,
    )
    wait_fn = getattr(driver._page, "wait_for_timeout", None)
    if callable(wait_fn):
        yield ("call", wait_fn, (ms,), {})
    else:
        yield ("sleep_ms", ms)
    return None


def _gen_action_hover(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    loc = yield from _gen_resolve_mark_locator(driver, ctx.mark, required_methods=("hover",))
    if loc is not None:
        yield ("locator_call", loc.hover, (), {}, driver._action_timeout_ms)
        return None
    if ctx.target_x is None or ctx.target_y is None:
        raise ValueError("HOVER action requires a valid mark_id or (x, y) coordinates")
    _LOGGER.debug(
        "HOVER using controlled coordinate fallback at (%.1f, %.1f) for %s",
        ctx.target_x,
        ctx.target_y,
        ctx.target_desc or "(coordinates)",
    )
    yield ("call", driver._page.mouse.move, (ctx.target_x, ctx.target_y), {})
    return None


def _gen_action_double_click(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    loc = yield from _gen_resolve_mark_locator(driver, ctx.mark, required_methods=("dblclick",))
    if loc is not None:
        yield from _gen_arm_spa_activity_tracker(driver)
        yield ("locator_call", loc.dblclick, (), {}, driver._action_timeout_ms)
        yield from _gen_settle_after_navigation(driver)
        return None
    if ctx.target_x is None or ctx.target_y is None:
        raise ValueError("DOUBLE_CLICK action requires a valid mark_id or (x, y) coordinates")
    _LOGGER.debug(
        "DOUBLE_CLICK using controlled coordinate fallback at (%.1f, %.1f) for %s",
        ctx.target_x,
        ctx.target_y,
        ctx.target_desc or "(coordinates)",
    )
    yield from _gen_arm_spa_activity_tracker(driver)
    yield ("call", driver._page.mouse.dblclick, (ctx.target_x, ctx.target_y), {})
    yield from _gen_settle_after_navigation(driver)
    return None


def _gen_action_right_click(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    loc = yield from _gen_resolve_mark_locator(driver, ctx.mark, required_methods=("click",))
    if loc is not None:
        yield ("locator_call", loc.click, (), {"button": "right"}, driver._action_timeout_ms)
        return None
    if ctx.target_x is None or ctx.target_y is None:
        raise ValueError("RIGHT_CLICK action requires a valid mark_id or (x, y) coordinates")
    _LOGGER.debug(
        "RIGHT_CLICK using controlled coordinate fallback at (%.1f, %.1f) for %s",
        ctx.target_x,
        ctx.target_y,
        ctx.target_desc or "(coordinates)",
    )
    yield ("call", driver._page.mouse.click, (ctx.target_x, ctx.target_y), {"button": "right"})
    return None


def _gen_action_drag_and_drop(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    if ctx.target_x is None or ctx.target_y is None:
        raise ValueError(
            "DRAG_AND_DROP action requires a valid source mark_id or (x, y) coordinates"
        )
    dest_x, dest_y = resolve_drag_destination(ctx.action, ctx.marks)
    yield ("call", driver._page.mouse.move, (ctx.target_x, ctx.target_y), {})
    yield ("call", driver._page.mouse.down, (), {})
    try:
        yield ("call", driver._page.mouse.move, (dest_x, dest_y), {"steps": 10})
    except TypeError:
        yield ("call", driver._page.mouse.move, (dest_x, dest_y), {})
    yield ("call", driver._page.mouse.up, (), {})
    return None


def _gen_action_upload_file(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    if not ctx.action.file_paths:
        raise ValueError("UPLOAD_FILE action requires non-empty `file_paths`")
    safe_paths = validate_upload_paths(ctx.action.file_paths, driver._allowed_upload_dirs)
    locator = yield from _gen_resolve_upload_locator(driver, ctx.mark)
    yield ("call", locator.set_input_files, (safe_paths,), {})
    return None


def _gen_action_handle_dialog(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    dialog_action = (ctx.action.dialog_action or "accept").strip().lower()
    if dialog_action not in ("accept", "dismiss"):
        raise ValueError(
            f"Unsupported dialog_action={ctx.action.dialog_action!r}; expected 'accept' or 'dismiss'"
        )
    yield ("arm_dialog", dialog_action, ctx.action.dialog_prompt_text)
    return ctx.target_desc or f"handle_dialog:{dialog_action}"


def _gen_action_switch_tab(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    if ctx.action.tab_index is None:
        raise ValueError("SWITCH_TAB action requires `tab_index`")
    context = getattr(driver._page, "context", None)
    pages = list(getattr(context, "pages", []) or [])
    if ctx.action.tab_index < 0 or ctx.action.tab_index >= len(pages):
        raise ValueError(f"tab_index={ctx.action.tab_index} out of range (open tabs: {len(pages)})")
    target_page = pages[ctx.action.tab_index]
    driver._page = target_page
    if driver._listeners_attached or driver._listeners_requested:
        driver._listeners_attached = True
        driver._attach_page_listeners(target_page)
    if callable(bring_to_front := getattr(target_page, "bring_to_front", None)):
        yield ("call", bring_to_front, (), {})
    return ctx.target_desc or f"switch_tab[{ctx.action.tab_index}]"


def _gen_action_tap(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    if ctx.target_x is None or ctx.target_y is None:
        raise ValueError("TAP action requires a valid mark_id or (x, y) coordinates")
    touchscreen = getattr(driver._page, "touchscreen", None)
    tap_fn = getattr(touchscreen, "tap", None)
    tapped = False
    if callable(tap_fn):
        try:
            yield ("call", tap_fn, (ctx.target_x, ctx.target_y), {})
            tapped = True
        except Exception:
            tapped = False
    if not tapped:
        yield ("call", driver._page.mouse.click, (ctx.target_x, ctx.target_y), {})
    yield from _gen_settle_after_navigation(driver)
    return None


def _gen_action_long_press(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    if ctx.target_x is None or ctx.target_y is None:
        raise ValueError("LONG_PRESS action requires a valid mark_id or (x, y) coordinates")
    hold_ms = max(50, int(ctx.action.duration_ms if ctx.action.duration_ms is not None else 800))
    yield ("call", driver._page.mouse.move, (ctx.target_x, ctx.target_y), {})
    yield ("call", driver._page.mouse.down, (), {})
    wait_fn = getattr(driver._page, "wait_for_timeout", None)
    if callable(wait_fn):
        yield ("call", wait_fn, (hold_ms,), {})
    else:
        yield ("sleep_ms", hold_ms)
    yield ("call", driver._page.mouse.up, (), {})
    return None


def _gen_action_swipe(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    viewport = getattr(driver._page, "viewport_size", None)
    sx, sy, ex, ey, direction = compute_swipe_endpoints(
        ctx.action,
        ctx.marks,
        ctx.target_x,
        ctx.target_y,
        viewport if isinstance(viewport, Mapping) else None,
    )
    yield ("call", driver._page.mouse.move, (sx, sy), {})
    yield ("call", driver._page.mouse.down, (), {})
    try:
        yield ("call", driver._page.mouse.move, (ex, ey), {"steps": 10})
    except TypeError:
        yield ("call", driver._page.mouse.move, (ex, ey), {})
    yield ("call", driver._page.mouse.up, (), {})
    return ctx.target_desc or f"swipe:{direction}"


def _gen_action_press_back(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    go_back = getattr(driver._page, "go_back", None)
    if not callable(go_back):
        raise ValueError("PRESS_BACK is not supported on this page")
    try:
        yield ("call", go_back, (), {"timeout": driver._action_timeout_ms})
    except TypeError:
        yield ("call", go_back, (), {})
    yield from _gen_settle_after_navigation(driver)
    return ctx.target_desc or "press_back"


def _gen_action_deep_link(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    url = (ctx.action.url or ctx.action.text or "").strip()
    if not url:
        raise ValueError("DEEP_LINK action requires `url`")
    parsed_dl = urlparse(url)
    if parsed_dl.scheme.lower() not in ("http", "https"):
        raise ValueError(
            f"DEEP_LINK action only permits http/https URLs on web driver, got scheme {parsed_dl.scheme!r}"
        )
    validate_navigate_url(
        url,
        allowed_origins=driver._allowed_navigate_origins,
        allowed_domains=driver._allowed_navigate_domains,
    )
    yield ("goto", url)
    return ctx.target_desc or f"deep_link:{redact_url(url)}"


def _gen_action_hide_keyboard(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    if callable(eval_fn := getattr(driver._page, "evaluate", None)):
        with contextlib.suppress(Exception):
            yield ("call", eval_fn, (_BLUR_ACTIVE_ELEMENT_JS,), {})
    return ctx.target_desc or "hide_keyboard"


def _gen_action_pinch(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    direction = (ctx.action.direction or ctx.action.text or "out").strip().lower()
    delta_y = -120 if direction in ("in", "zoom_in", "expand") else 120
    with contextlib.suppress(Exception):
        yield ("call", driver._page.mouse.wheel, (0, delta_y), {})
    return ctx.target_desc or f"pinch:{direction}"


def _gen_action_background_app(driver: Any, ctx: _ActionContext) -> Generator[Any, Any, str | None]:
    ms = max(
        0, min(int(ctx.action.duration_ms if ctx.action.duration_ms is not None else 200), 5000)
    )
    wait_fn = getattr(driver._page, "wait_for_timeout", None)
    if callable(wait_fn):
        yield ("call", wait_fn, (ms,), {})
    elif ms > 0:
        yield ("sleep_ms", ms)
    return ctx.target_desc or f"background_app:{ms}ms"


_ACTION_GEN_HANDLERS: dict[
    ActionType, Callable[[Any, _ActionContext], Generator[Any, Any, str | None]]
] = {
    ActionType.CLICK: _gen_action_click,
    ActionType.FILL: _gen_action_fill,
    ActionType.TYPE: _gen_action_type,
    ActionType.SELECT: _gen_action_select,
    ActionType.PRESS: _gen_action_press,
    ActionType.SCROLL: _gen_action_scroll,
    ActionType.NAVIGATE: _gen_action_navigate,
    ActionType.WAIT: _gen_action_wait,
    ActionType.HOVER: _gen_action_hover,
    ActionType.DOUBLE_CLICK: _gen_action_double_click,
    ActionType.RIGHT_CLICK: _gen_action_right_click,
    ActionType.DRAG_AND_DROP: _gen_action_drag_and_drop,
    ActionType.UPLOAD_FILE: _gen_action_upload_file,
    ActionType.HANDLE_DIALOG: _gen_action_handle_dialog,
    ActionType.SWITCH_TAB: _gen_action_switch_tab,
    ActionType.TAP: _gen_action_tap,
    ActionType.LONG_PRESS: _gen_action_long_press,
    ActionType.SWIPE: _gen_action_swipe,
    ActionType.PRESS_BACK: _gen_action_press_back,
    ActionType.DEEP_LINK: _gen_action_deep_link,
    ActionType.HIDE_KEYBOARD: _gen_action_hide_keyboard,
    ActionType.PINCH: _gen_action_pinch,
    ActionType.BACKGROUND_APP: _gen_action_background_app,
}


def _gen_execute_action(
    driver: Any,
    action: AgentAction,
    marks: Sequence[ElementMark],
    *,
    capture_screenshot: bool | None = None,
    timeout_s: float | None = None,
    redact_errors: bool = False,
) -> Generator[Any, Any, ActionOutcome]:
    """Execute a single proposed `AgentAction` via Sans-I/O effect dispatch."""
    start = time.perf_counter()
    mark, target_x, target_y, target_desc, resolve_error = resolve_action_target(action, marks)

    if action.action == ActionType.DONE:
        return ActionOutcome(
            success=True,
            target_description="done",
            url_after=(yield ("current_url",)),
            duration_ms=(time.perf_counter() - start) * 1000.0,
        )
    if action.action == ActionType.FAIL:
        return ActionOutcome(
            success=False,
            error=action.reason or "AI reported failure",
            target_description="fail",
            url_after=(yield ("current_url",)),
            duration_ms=(time.perf_counter() - start) * 1000.0,
        )
    if resolve_error is not None:
        return ActionOutcome(
            success=False,
            error=resolve_error,
            target_description=target_desc,
            url_after=(yield ("current_url",)),
            duration_ms=(time.perf_counter() - start) * 1000.0,
        )
    if mark is not None and mark.disabled and action.action in _DISABLED_GUARDED_ACTIONS:
        return ActionOutcome(
            success=False,
            error=f"Cannot execute {action.action.value.upper()} on disabled element {target_desc or f'mark_id={mark.mark_id}'}",
            target_x=target_x,
            target_y=target_y,
            target_description=target_desc,
            url_after=(yield ("current_url",)),
            duration_ms=(time.perf_counter() - start) * 1000.0,
        )
    if timeout_s is not None and timeout_s <= 0.0:
        return ActionOutcome(
            success=False,
            error="Action timed out: remaining goal timeout budget exhausted",
            target_x=target_x,
            target_y=target_y,
            target_description=target_desc,
            url_after=(yield ("current_url",)),
            duration_ms=(time.perf_counter() - start) * 1000.0,
        )

    prev_timeout_ms = driver._action_timeout_ms
    timeout_overridden = False
    set_default_timeout_fn = getattr(driver._page, "set_default_timeout", None)
    if timeout_s is not None:
        budget_ms = max(1, int(timeout_s * 1000.0))
        if budget_ms < driver._action_timeout_ms:
            driver._action_timeout_ms = budget_ms
            timeout_overridden = True
            if callable(set_default_timeout_fn):
                with contextlib.suppress(Exception):
                    set_default_timeout_fn(budget_ms)

    prior_dialog_listener = driver._pending_dialog_listener
    try:
        handler = _ACTION_GEN_HANDLERS.get(action.action)
        if handler is None:
            raise ValueError(f"Unsupported action type: {action.action}")
        ctx = _ActionContext(
            action=action,
            marks=marks,
            mark=mark,
            target_x=target_x,
            target_y=target_y,
            target_desc=target_desc,
        )
        updated_desc = yield from handler(driver, ctx)
        if updated_desc is not None:
            target_desc = updated_desc
    except Exception as exc:
        shot = (
            None
            if capture_screenshot is False
            else (yield ("capture_screenshot", action, target_x, target_y))
        )
        err_str = redact_inline_secrets(str(exc)) if redact_errors else str(exc)
        return ActionOutcome(
            success=False,
            error=err_str,
            target_x=target_x,
            target_y=target_y,
            target_description=target_desc,
            url_after=(yield ("current_url",)),
            duration_ms=(time.perf_counter() - start) * 1000.0,
            screenshot_b64=shot,
        )
    finally:
        if timeout_overridden:
            driver._action_timeout_ms = prev_timeout_ms
            if callable(set_default_timeout_fn):
                with contextlib.suppress(Exception):
                    set_default_timeout_fn(prev_timeout_ms)
        if (
            action.action != ActionType.HANDLE_DIALOG
            and prior_dialog_listener is not None
            and driver._pending_dialog_listener is prior_dialog_listener
        ):
            driver._clear_pending_dialog_listener()

    shot = (
        None
        if capture_screenshot is False
        else (yield ("capture_screenshot", action, target_x, target_y))
    )
    return ActionOutcome(
        success=True,
        target_x=target_x,
        target_y=target_y,
        target_description=target_desc,
        url_after=(yield ("current_url",)),
        duration_ms=(time.perf_counter() - start) * 1000.0,
        screenshot_b64=shot,
    )


def _gen_clear_routes(driver: Any) -> Generator[Any, Any, None]:
    fallback_pages: list[Any] = []
    seen_fallback_ids: set[int] = set()
    for target_page, pattern, handler in list(driver._registered_route_targets):
        unroute = getattr(target_page, "unroute", None)
        if callable(unroute):
            try:
                yield ("call", unroute, (pattern, handler), {})
            except TypeError:
                with contextlib.suppress(Exception):
                    yield ("call", unroute, (pattern,), {})
            except Exception as exc:
                _LOGGER.debug("Failed to unroute pattern %r: %s", pattern, exc)
        elif id(target_page) not in seen_fallback_ids:
            seen_fallback_ids.add(id(target_page))
            fallback_pages.append(target_page)

    for target_page in fallback_pages:
        unroute_all = getattr(target_page, "unroute_all", None)
        if callable(unroute_all):
            try:
                yield ("call", unroute_all, (), {"behavior": "ignoreErrors"})
            except TypeError:
                yield ("call", unroute_all, (), {})

    driver._registered_routes.clear()
    driver._registered_route_targets.clear()


def _gen_start_tracing(
    driver: Any, *, screenshots: bool = True, snapshots: bool = True, sources: bool = False
) -> Generator[Any, Any, bool]:
    if driver._tracing_active:
        return False
    context = driver._owned_context or getattr(driver._page, "context", None)
    tracing = getattr(context, "tracing", None)
    start_fn = getattr(tracing, "start", None)
    if not callable(start_fn):
        return False
    try:
        yield (
            "call",
            start_fn,
            (),
            {"screenshots": screenshots, "snapshots": snapshots, "sources": sources},
        )
    except Exception:
        return False
    driver._tracing_active = True
    return True


def _gen_stop_tracing(
    driver: Any, output_path: str | Path | None = None
) -> Generator[Any, Any, Path | None]:
    if not driver._tracing_active:
        return None
    driver._tracing_active = False
    context = driver._owned_context or getattr(driver._page, "context", None)
    tracing = getattr(context, "tracing", None)
    stop_fn = getattr(tracing, "stop", None)
    if not callable(stop_fn):
        return None
    if output_path is not None:
        out = Path(output_path)
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            yield ("call", stop_fn, (), {"path": str(out)})
            return out
        except Exception:
            return None
    with contextlib.suppress(Exception):
        yield ("call", stop_fn, (), {})
    return None
