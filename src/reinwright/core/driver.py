"""Synchronous Playwright implementation of the `BrowserDriver` protocol.

Executes grounded browser actions via coordinates and Playwright primitives
(never requiring user-written CSS/XPath selectors) and forwards live runtime
events (network responses, failed requests, console errors, uncaught page
errors) to deterministic `AssertionHarness` observers.
"""

from __future__ import annotations

import contextlib
import json
import time
from collections.abc import Callable, Sequence
from typing import Any

from reinwright.core.grounding import draw_action_marker, extract_page_snapshot
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    ElementMark,
    NetworkRecord,
    PageSnapshot,
)

_SELECT_BY_POINT_JS = """([x, y, desired]) => {
  const target = document.elementFromPoint(x, y);
  if (!target) return { ok: false, error: 'No element at target coordinates' };
  const selectEl = target.tagName.toLowerCase() === 'select' ? target : target.closest('select');
  if (!selectEl) return { ok: false, error: 'Target element is not a <select>' };
  const needle = String(desired || '').trim();
  const needleLower = needle.toLowerCase();
  let matched = null;
  for (const opt of selectEl.options) {
    if (opt.value === needle || opt.text.trim() === needle) {
      matched = opt;
      break;
    }
  }
  if (!matched) {
    for (const opt of selectEl.options) {
      if (opt.value.toLowerCase() === needleLower || opt.text.trim().toLowerCase() === needleLower) {
        matched = opt;
        break;
      }
    }
  }
  if (!matched) {
    return { ok: false, error: `Option "${needle}" not found in <select>` };
  }
  selectEl.value = matched.value;
  matched.selected = true;
  selectEl.dispatchEvent(new Event('input', { bubbles: true }));
  selectEl.dispatchEvent(new Event('change', { bubbles: true }));
  return { ok: true };
}"""

_LOCAL_STORAGE_JS = """() => {
  const out = {};
  try {
    for (let i = 0; i < window.localStorage.length; i++) {
      const key = window.localStorage.key(i);
      if (key !== null) {
        out[key] = window.localStorage.getItem(key) ?? '';
      }
    }
  } catch (e) {}
  return out;
}"""

_PAGE_TEXT_JS = "() => (document.body && document.body.innerText) ? document.body.innerText : ''"


def _safe_parse_json(raw: str | None) -> Any:
    """Attempt to decode JSON text, falling back to the raw string."""
    if raw is None or raw == "":
        return None
    try:
        return json.loads(raw)
    except Exception:
        return raw[:4000]


def _extract_request_body(request: Any) -> Any:
    """Safely read and parse an outgoing Playwright request's post body."""
    try:
        post_data = request.post_data
    except Exception:
        return None
    if post_data is None:
        return None
    headers = _safe_headers(request)
    content_type = headers.get("content-type", "").lower()
    if "json" in content_type or post_data.lstrip().startswith(("{", "[")):
        return _safe_parse_json(post_data)
    return post_data[:4000]


def _safe_headers(obj: Any) -> dict[str, str]:
    """Return lowercased HTTP headers dict without ever raising."""
    try:
        raw = obj.headers
        if callable(raw):
            raw = raw()
        if isinstance(raw, dict):
            return {str(k).lower(): str(v) for k, v in raw.items()}
    except Exception:
        pass
    return {}


class PlaywrightDriver:
    """Synchronous Playwright browser driver implementing `BrowserDriver`."""

    def __init__(
        self,
        page: Any,
        *,
        annotate_som: bool = True,
        max_elements: int = 120,
        include_screenshots: bool = True,
        action_timeout_ms: int = 10_000,
        _owned_context: Any | None = None,
        _owned_browser: Any | None = None,
        _owned_playwright: Any | None = None,
    ) -> None:
        self._page = page
        self._annotate_som = annotate_som
        self._max_elements = max_elements
        self._include_screenshots = include_screenshots
        self._action_timeout_ms = action_timeout_ms
        self._owned_context = _owned_context
        self._owned_browser = _owned_browser
        self._owned_playwright = _owned_playwright
        self._closed = False

        self._network_callbacks: list[Callable[[NetworkRecord], None]] = []
        self._console_callbacks: list[Callable[[str], None]] = []
        self._page_error_callbacks: list[Callable[[str], None]] = []
        self._listeners_attached = False
        self._request_start_times: dict[int, float] = {}

    @classmethod
    def launch(
        cls,
        *,
        browser_type: str = "chromium",
        headless: bool = True,
        viewport: dict[str, int] | None = None,
        timeout_ms: int = 10_000,
        annotate_som: bool = True,
        max_elements: int = 120,
        include_screenshots: bool = True,
    ) -> PlaywrightDriver:
        """Launch a managed synchronous Playwright browser session."""
        from playwright.sync_api import sync_playwright

        pw = sync_playwright().start()
        try:
            launcher = getattr(pw, browser_type)
            browser = launcher.launch(headless=headless)
            context = browser.new_context(viewport=viewport or {"width": 1280, "height": 720})
            page = context.new_page()
            page.set_default_timeout(timeout_ms)
        except Exception:
            pw.stop()
            raise

        return cls(
            page,
            annotate_som=annotate_som,
            max_elements=max_elements,
            include_screenshots=include_screenshots,
            action_timeout_ms=timeout_ms,
            _owned_context=context,
            _owned_browser=browser,
            _owned_playwright=pw,
        )

    @property
    def page(self) -> Any:
        """Underlying Playwright Page object."""
        return self._page

    def goto(self, url: str) -> None:
        """Navigate the active page to `url`."""
        self._page.goto(url, wait_until="domcontentloaded", timeout=self._action_timeout_ms)

    def snapshot(self) -> PageSnapshot:
        """Capture current URL, title, Set-of-Mark elements, text, and screenshots."""
        return extract_page_snapshot(
            self._page,
            annotate_som=self._annotate_som,
            max_elements=self._max_elements,
            include_screenshot=self._include_screenshots,
        )

    def _resolve_target(
        self,
        action: AgentAction,
        marks: Sequence[ElementMark],
    ) -> tuple[ElementMark | None, float | None, float | None, str, str | None]:
        """Resolve an action's target mark or coordinates."""
        if action.mark_id is not None:
            for mark in marks:
                if mark.mark_id == action.mark_id:
                    label = mark.name or mark.text or mark.placeholder or mark.tag
                    desc = f"[{mark.mark_id}] <{mark.tag}> {label}".strip()
                    return mark, mark.bbox.center_x, mark.bbox.center_y, desc, None
            if action.x is not None and action.y is not None:
                return None, action.x, action.y, f"({action.x:.0f}, {action.y:.0f})", None
            return (
                None,
                None,
                None,
                f"[{action.mark_id}]",
                f"Element mark_id={action.mark_id} not found in current snapshot",
            )

        if action.x is not None and action.y is not None:
            return None, action.x, action.y, f"({action.x:.0f}, {action.y:.0f})", None

        return None, None, None, "", None

    def _capture_action_screenshot(
        self,
        action: AgentAction,
        target_x: float | None,
        target_y: float | None,
    ) -> str | None:
        """Capture post-action screenshot and annotate with action marker if coordinates exist."""
        if not self._include_screenshots:
            return None
        try:
            raw_png = self._page.screenshot(type="png")
            if not isinstance(raw_png, (bytes, bytearray)):
                return None
            png_bytes = bytes(raw_png)
        except Exception:
            return None

        if target_x is not None and target_y is not None:
            label = action.action.value.upper()
            if action.mark_id is not None:
                label = f"{label} #{action.mark_id}"
            try:
                viewport = getattr(self._page, "viewport_size", None) or {}
                png_bytes = draw_action_marker(
                    png_bytes,
                    target_x,
                    target_y,
                    label=label,
                    viewport_width=viewport.get("width") if isinstance(viewport, dict) else None,
                    viewport_height=viewport.get("height") if isinstance(viewport, dict) else None,
                )
            except Exception:
                pass
        return PageSnapshot.encode_png(png_bytes)

    def execute_action(
        self,
        action: AgentAction,
        marks: Sequence[ElementMark],
    ) -> ActionOutcome:
        """Execute a single proposed `AgentAction` on the Playwright page."""
        start = time.perf_counter()
        mark, target_x, target_y, target_desc, resolve_error = self._resolve_target(action, marks)

        if action.action == ActionType.DONE:
            return ActionOutcome(
                success=True,
                target_description="done",
                url_after=self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        if action.action == ActionType.FAIL:
            return ActionOutcome(
                success=False,
                error=action.reason or "AI reported failure",
                target_description="fail",
                url_after=self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        if resolve_error is not None:
            return ActionOutcome(
                success=False,
                error=resolve_error,
                target_description=target_desc,
                url_after=self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        try:
            if action.action == ActionType.CLICK:
                if target_x is None or target_y is None:
                    raise ValueError("CLICK action requires a valid mark_id or (x, y) coordinates")
                self._page.mouse.click(target_x, target_y)
                self._settle_after_navigation()

            elif action.action == ActionType.FILL:
                if target_x is None or target_y is None:
                    raise ValueError("FILL action requires a valid mark_id or (x, y) coordinates")
                text = "" if action.text is None else action.text
                self._page.mouse.click(target_x, target_y)
                self._page.keyboard.press("ControlOrMeta+a")
                self._page.keyboard.press("Backspace")
                if text:
                    self._page.keyboard.type(text, delay=10)

            elif action.action == ActionType.TYPE:
                text = "" if action.text is None else action.text
                if target_x is not None and target_y is not None:
                    self._page.mouse.click(target_x, target_y)
                if text:
                    self._page.keyboard.type(text, delay=10)

            elif action.action == ActionType.SELECT:
                option = "" if action.text is None else action.text
                if not option:
                    raise ValueError("SELECT action requires `text` specifying the option to select")
                if target_x is not None and target_y is not None:
                    res = self._page.evaluate(_SELECT_BY_POINT_JS, [target_x, target_y, option])
                    if not isinstance(res, dict) or not res.get("ok"):
                        if mark is not None and mark.selector:
                            self._select_via_locator(mark.selector, option)
                        else:
                            err_msg = (
                                res.get("error")
                                if isinstance(res, dict)
                                else "Failed to select option at coordinates"
                            )
                            raise ValueError(str(err_msg))
                elif mark is not None and mark.selector:
                    self._select_via_locator(mark.selector, option)
                else:
                    raise ValueError("SELECT action requires a valid mark_id or (x, y) coordinates")

            elif action.action == ActionType.PRESS:
                key = action.key or "Enter"
                if target_x is not None and target_y is not None:
                    self._page.mouse.click(target_x, target_y)
                self._page.keyboard.press(key)
                self._settle_after_navigation()

            elif action.action == ActionType.SCROLL:
                direction = (action.direction or "down").lower()
                amount = int(action.amount if action.amount is not None else 400)
                dx, dy = 0, 0
                if direction == "down":
                    dy = amount
                elif direction == "up":
                    dy = -amount
                elif direction == "right":
                    dx = amount
                elif direction == "left":
                    dx = -amount
                else:
                    dy = amount
                self._page.mouse.wheel(dx, dy)

            elif action.action == ActionType.NAVIGATE:
                if not action.url:
                    raise ValueError("NAVIGATE action requires `url`")
                self.goto(action.url)

            elif action.action == ActionType.WAIT:
                ms = max(0, int(action.duration_ms if action.duration_ms is not None else 500))
                self._page.wait_for_timeout(ms)

            else:
                raise ValueError(f"Unsupported action type: {action.action}")

        except Exception as exc:
            return ActionOutcome(
                success=False,
                error=str(exc),
                target_x=target_x,
                target_y=target_y,
                target_description=target_desc,
                url_after=self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
                screenshot_b64=self._capture_action_screenshot(action, target_x, target_y),
            )

        return ActionOutcome(
            success=True,
            target_x=target_x,
            target_y=target_y,
            target_description=target_desc,
            url_after=self.current_url(),
            duration_ms=(time.perf_counter() - start) * 1000.0,
            screenshot_b64=self._capture_action_screenshot(action, target_x, target_y),
        )

    def _select_via_locator(self, selector: str, option: str) -> None:
        """Select an option on a `<select>` element by label or value."""
        loc = self._page.locator(selector).first
        try:
            loc.select_option(label=option, timeout=self._action_timeout_ms)
        except Exception:
            loc.select_option(value=option, timeout=self._action_timeout_ms)

    def _settle_after_navigation(self) -> None:
        """Briefly allow pending DOM updates or navigations to settle."""
        with contextlib.suppress(Exception):
            self._page.wait_for_load_state("domcontentloaded", timeout=2_000)

    def current_url(self) -> str:
        """Return the current page URL."""
        try:
            return str(self._page.url or "")
        except Exception:
            return ""

    def title(self) -> str:
        """Return the current page title."""
        try:
            return str(self._page.title() or "")
        except Exception:
            return ""

    def page_text(self) -> str:
        """Return visible body text of the current page."""
        try:
            result = self._page.evaluate(_PAGE_TEXT_JS)
            return str(result or "")
        except Exception:
            return ""

    def cookies(self) -> list[dict[str, Any]]:
        """Return current browser context cookies."""
        try:
            raw = self._page.context.cookies()
            return [dict(c) for c in raw]
        except Exception:
            return []

    def local_storage(self) -> dict[str, str]:
        """Return key/value pairs from `window.localStorage`."""
        try:
            result = self._page.evaluate(_LOCAL_STORAGE_JS)
            if isinstance(result, dict):
                return {str(k): str(v) for k, v in result.items()}
        except Exception:
            pass
        return {}

    def attach_observer(
        self,
        *,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
    ) -> None:
        """Register deterministic runtime observers on the Playwright page."""
        if on_network is not None:
            self._network_callbacks.append(on_network)
        if on_console_error is not None:
            self._console_callbacks.append(on_console_error)
        if on_page_error is not None:
            self._page_error_callbacks.append(on_page_error)

        if self._listeners_attached:
            return
        self._listeners_attached = True

        self._page.on("request", self._handle_request)
        self._page.on("response", self._handle_response)
        self._page.on("requestfailed", self._handle_request_failed)
        self._page.on("console", self._handle_console)
        self._page.on("pageerror", self._handle_page_error)

    def _handle_request(self, request: Any) -> None:
        if len(self._request_start_times) > 2000:
            self._request_start_times.clear()
        self._request_start_times[id(request)] = time.perf_counter()

    def _handle_response(self, response: Any) -> None:
        if not self._network_callbacks:
            return
        try:
            request = response.request
            start = self._request_start_times.pop(id(request), None)
            duration_ms = (time.perf_counter() - start) * 1000.0 if start is not None else 0.0

            req_headers = _safe_headers(request)
            resp_headers = _safe_headers(response)
            content_type = resp_headers.get("content-type", "").lower()

            response_body: Any = None
            status = int(response.status)
            if status not in (204, 301, 302, 303, 304, 307, 308) and (
                "json" in content_type or "text/plain" in content_type
            ):
                try:
                    raw_text = response.text()
                    if "json" in content_type or raw_text.lstrip().startswith(("{", "[")):
                        response_body = _safe_parse_json(raw_text)
                    else:
                        response_body = raw_text[:4000]
                except Exception:
                    response_body = None

            record = NetworkRecord(
                method=str(getattr(request, "method", "GET") or "GET").upper(),
                url=str(getattr(response, "url", "") or ""),
                status=status,
                resource_type=str(getattr(request, "resource_type", "") or ""),
                request_headers=req_headers,
                response_headers=resp_headers,
                request_body=_extract_request_body(request),
                response_body=response_body,
                failed=False,
                failure_text=None,
                duration_ms=duration_ms,
            )
        except Exception:
            return

        for cb in list(self._network_callbacks):
            cb(record)

    def _handle_request_failed(self, request: Any) -> None:
        if not self._network_callbacks:
            return
        try:
            start = self._request_start_times.pop(id(request), None)
            duration_ms = (time.perf_counter() - start) * 1000.0 if start is not None else 0.0
            failure = getattr(request, "failure", None)
            failure_text = str(failure) if failure else "request failed"
            record = NetworkRecord(
                method=str(getattr(request, "method", "GET") or "GET").upper(),
                url=str(getattr(request, "url", "") or ""),
                status=None,
                resource_type=str(getattr(request, "resource_type", "") or ""),
                request_headers=_safe_headers(request),
                response_headers={},
                request_body=_extract_request_body(request),
                response_body=None,
                failed=True,
                failure_text=failure_text,
                duration_ms=duration_ms,
            )
        except Exception:
            return

        for cb in list(self._network_callbacks):
            cb(record)

    def _handle_console(self, message: Any) -> None:
        if not self._console_callbacks:
            return
        try:
            msg_type = message.type
            if callable(msg_type):
                msg_type = msg_type()
            if str(msg_type).lower() != "error":
                return
            text = message.text
            if callable(text):
                text = text()
            rendered = str(text)
        except Exception:
            return

        for cb in list(self._console_callbacks):
            cb(rendered)

    def _handle_page_error(self, error: Any) -> None:
        if not self._page_error_callbacks:
            return
        rendered = str(error)
        for cb in list(self._page_error_callbacks):
            cb(rendered)

    def close(self) -> None:
        """Release browser resources cleanly (idempotent)."""
        if self._closed:
            return
        self._closed = True

        if self._owned_context is not None or self._owned_browser is not None:
            for resource in (self._page, self._owned_context, self._owned_browser):
                if resource is None:
                    continue
                with contextlib.suppress(Exception):
                    resource.close()
            if self._owned_playwright is not None:
                with contextlib.suppress(Exception):
                    self._owned_playwright.stop()
        else:
            with contextlib.suppress(Exception):
                is_closed = getattr(self._page, "is_closed", None)
                if not (callable(is_closed) and is_closed()):
                    self._page.close()
