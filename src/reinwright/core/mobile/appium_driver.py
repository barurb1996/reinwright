"""Zero-bloat synchronous Appium W3C WebDriver protocol client & offline `FakeMobileDriver`.

Speaks the standard W3C WebDriver + Appium HTTP protocol directly over `httpx.Client`
with zero third-party Appium or Selenium SDK dependencies, and satisfies the
`reinwright.protocols.MobileDriver` (and `BrowserDriver`) protocols.
"""

from __future__ import annotations

import base64
import contextlib
import io
import logging
import re
import time
import warnings
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import urlparse

import httpx
from PIL import Image

from reinwright.core.grounding import (
    _DOM_EXTRACT_JS,
    _append_dom_elements,
    draw_action_marker,
    draw_som_overlay,
)
from reinwright.core.mobile.grounding import MobileGrounding, extract_page_text_from_xml
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AppLogRecord,
    BoundingBox,
    ElementMark,
    MobileDeviceConfig,
    MobilePlatform,
    NetworkRecord,
    PageSnapshot,
)

_W3C_ELEMENT_KEY = "element-6066-11e4-a52e-4f735466cecf"
_W3C_KEY_CONTROL = "\uE009"
_W3C_KEY_META = "\uE03D"

_WEBVIEW_DOM_EXTRACT_SCRIPT = f"return ({_DOM_EXTRACT_JS})(arguments[0]);"
_WEBVIEW_PAGE_TEXT_SCRIPT = (
    "return (document.body && document.body.innerText) ? document.body.innerText : '';"
)
_WEBVIEW_LOCAL_STORAGE_SCRIPT = (
    "const out = {};"
    "try {"
    "  for (let i = 0; i < window.localStorage.length; i++) {"
    "    const key = window.localStorage.key(i);"
    "    if (key !== null) out[key] = String(window.localStorage.getItem(key) ?? '');"
    "  }"
    "} catch (e) {}"
    "return out;"
)

_FORBIDDEN_DEEP_LINK_SCHEMES: frozenset[str] = frozenset(
    {"javascript", "data", "vbscript", "file"}
)


def _validate_mobile_deep_link_url(url: str) -> str:
    """Validate a mobile deep-link/navigation URL against empty or dangerous schemes."""
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError("Deep link URL must be a non-empty string")
    scheme = urlparse(cleaned).scheme.lower()
    if not scheme:
        raise ValueError(f"Deep link URL requires an explicit scheme, got {url!r}")
    if scheme in _FORBIDDEN_DEEP_LINK_SCHEMES:
        raise ValueError(
            f"Deep link blocked by Zero-Trust guardrail: scheme {scheme!r} is forbidden"
        )
    return cleaned

_W3C_KEY_CODES: dict[str, str] = {
    "enter": "\uE007",
    "return": "\uE006",
    "backspace": "\uE003",
    "tab": "\uE004",
    "escape": "\uE00C",
    "space": "\uE00D",
    "arrowleft": "\uE012",
    "arrowup": "\uE013",
    "arrowright": "\uE014",
    "arrowdown": "\uE015",
    "delete": "\uE017",
}

_LOGCAT_LINE_RE = re.compile(
    r"^(?:\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+\s+\d+\s+\d+\s+)?([VDIWEFA])[/\s]+([^:(]+?)(?:\(\s*\d+\))?:\s*(.*)$"
)
_LOGCAT_LEVEL_MAP: dict[str, str] = {
    "V": "VERBOSE",
    "D": "DEBUG",
    "I": "INFO",
    "W": "WARN",
    "E": "ERROR",
    "F": "FATAL",
    "A": "FATAL",
}


def _make_blank_png(width: int = 390, height: int = 844) -> bytes:
    image = Image.new("RGB", (width, height), color=(244, 246, 250))
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    return buf.getvalue()


def _parse_log_entry(raw: Any, platform: MobilePlatform) -> AppLogRecord:
    """Convert a raw Appium `/se/log` entry into an `AppLogRecord`."""
    if isinstance(raw, AppLogRecord):
        return raw
    if isinstance(raw, dict):
        ts_val = raw.get("timestamp", "")
        timestamp = str(ts_val) if ts_val is not None else ""
        level = str(raw.get("level") or "INFO").upper()
        tag = str(raw.get("tag") or "")
        message = str(raw.get("message") or "")
        if not tag and platform == MobilePlatform.ANDROID and message:
            m = _LOGCAT_LINE_RE.match(message.strip())
            if m:
                level = _LOGCAT_LEVEL_MAP.get(m.group(1), level)
                tag = m.group(2).strip()
                message = m.group(3).strip()
        return AppLogRecord(
            timestamp=timestamp,
            level=level,
            tag=tag,
            message=message,
            platform=platform,
        )
    return AppLogRecord(
        timestamp="",
        level="INFO",
        tag="",
        message=str(raw),
        platform=platform,
    )


def _resolve_target_mark(
    action: AgentAction,
    marks: Sequence[ElementMark],
) -> tuple[ElementMark | None, float | None, float | None, str, str | None]:
    """Resolve target `ElementMark` and center `(x, y)` coordinates."""
    if action.mark_id is not None:
        for mark in marks:
            if mark.mark_id == action.mark_id:
                label = mark.name or mark.text or mark.accessibility_id or mark.tag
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


class AppiumW3CDriver:
    """Zero-bloat synchronous Appium W3C WebDriver client implementing `MobileDriver`."""

    def __init__(
        self,
        config: MobileDeviceConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 60.0,
        auto_start: bool = True,
        annotate_som: bool = True,
        include_screenshots: bool = True,
        capture_action_screenshots: bool = False,
        max_elements: int = 120,
    ) -> None:
        self._config = config
        self._client = httpx.Client(
            base_url=config.appium_url.rstrip("/"),
            transport=transport,
            timeout=timeout,
        )
        self._annotate_som = annotate_som
        self._include_screenshots = include_screenshots
        self._capture_action_screenshots = capture_action_screenshots
        self._grounding = MobileGrounding(platform=config.platform, max_elements=max_elements)

        self._session_id: str | None = None
        self._closed = False
        self._current_context = "NATIVE_APP"
        self._resolved_app_package: str | None = config.app_package
        self._resolved_app_activity: str | None = config.app_activity
        self._resolved_bundle_id: str | None = config.bundle_id
        self._display_density: float | None = None
        self._display_density_probed: bool = False
        self._last_url = self._default_app_url()
        self._last_source = ""
        self._last_viewport: tuple[int, int] = (
            (390, 844) if config.platform == MobilePlatform.IOS else (1080, 1920)
        )

        self._network_callbacks: list[Callable[[NetworkRecord], None]] = []
        self._console_callbacks: list[Callable[[str], None]] = []
        self._page_error_callbacks: list[Callable[[str], None]] = []
        self._log_buffer: list[AppLogRecord] = []
        self._seen_log_counts: dict[tuple[str, str, str, str], int] = {}

        if auto_start:
            self.start_session()

    def _default_app_url(self) -> str:
        if self._config.platform == MobilePlatform.IOS:
            app_ref = self._resolved_bundle_id or self._config.bundle_id or self._config.device_name or "app"
            return f"ios://{app_ref}"
        pkg = self._resolved_app_package or self._config.app_package or self._config.device_name or "app"
        act_raw = self._resolved_app_activity or self._config.app_activity
        act = f"/{act_raw.lstrip('/')}" if act_raw else ""
        return f"android://{pkg}{act}"

    @property
    def viewport_size(self) -> dict[str, int]:
        """Logical viewport dimensions `{"width": w, "height": h}` matching Playwright's shape."""
        return {"width": int(self._last_viewport[0]), "height": int(self._last_viewport[1])}

    @property
    def display_density(self) -> float | None:
        """Display density multiplier (`px / density = dp`), auto-probed once on Android."""
        if self._display_density_probed:
            return self._display_density
        self._display_density_probed = True
        if self._config.platform != MobilePlatform.ANDROID or self._session_id is None:
            return None
        raw_dpi: float | None = None
        with contextlib.suppress(Exception):
            resp = self._client.get(f"/session/{self._session_id}/appium/device/display_density")
            if resp.status_code == 200 and resp.content:
                body = resp.json()
                val = body.get("value") if isinstance(body, dict) else body
                if isinstance(val, (int, float)) and val > 0:
                    raw_dpi = float(val)
        if raw_dpi is None:
            with contextlib.suppress(Exception):
                info = self._request_json(
                    "POST",
                    f"/session/{self._session_id}/execute/sync",
                    json_body={"script": "mobile: deviceInfo", "args": []},
                )
                if isinstance(info, dict):
                    val = info.get("displayDensity")
                    if isinstance(val, (int, float)) and val > 0:
                        raw_dpi = float(val)
        if raw_dpi is not None:
            # Android reports DPI (e.g. 420 -> 2.625x); treat values <= 10 as already a density factor.
            self._display_density = raw_dpi / 160.0 if raw_dpi > 10.0 else raw_dpi
        return self._display_density

    @property
    def platform(self) -> MobilePlatform:
        """Target mobile platform (`ANDROID`, `IOS`, or `WEB`)."""
        return self._config.platform

    @property
    def config(self) -> MobileDeviceConfig:
        """Configuration used to initialize this Appium session."""
        return self._config

    @property
    def session_id(self) -> str | None:
        """Active W3C Appium session identifier, or `None` if not started/closed."""
        return self._session_id

    @property
    def current_context(self) -> str:
        """Currently active Appium context name (e.g. `NATIVE_APP` or `WEBVIEW_*`)."""
        return self._current_context

    def _build_capabilities(self) -> dict[str, Any]:
        platform_name = "iOS" if self._config.platform == MobilePlatform.IOS else "Android"
        automation = self._config.automation_name or (
            "XCUITest" if self._config.platform == MobilePlatform.IOS else "UiAutomator2"
        )
        always_match: dict[str, Any] = {
            "platformName": platform_name,
            "appium:automationName": automation,
            "appium:noReset": self._config.no_reset,
            "appium:orientation": self._config.orientation,
        }
        if self._config.device_name:
            always_match["appium:deviceName"] = self._config.device_name
        if self._config.udid:
            always_match["appium:udid"] = self._config.udid
        if self._config.app_path:
            always_match["appium:app"] = self._config.app_path
        if self._config.app_package:
            always_match["appium:appPackage"] = self._config.app_package
        if self._config.app_activity:
            always_match["appium:appActivity"] = self._config.app_activity
        if self._config.bundle_id:
            always_match["appium:bundleId"] = self._config.bundle_id
        if self._config.capabilities_extra:
            always_match.update(self._config.capabilities_extra)
        return {"capabilities": {"alwaysMatch": always_match}}

    @staticmethod
    def _raise_for_w3c_status(resp: httpx.Response) -> None:
        if resp.is_success:
            return
        detail = ""
        with contextlib.suppress(Exception):
            body = resp.json()
            val = body.get("value") if isinstance(body, dict) else None
            if isinstance(val, dict):
                err = str(val.get("error") or "").strip()
                msg = str(val.get("message") or "").strip()
                if err and msg:
                    detail = f" [W3C {err}: {msg}]"
                elif msg or err:
                    detail = f" [W3C {msg or err}]"
        if detail:
            raise httpx.HTTPStatusError(
                f"Appium HTTP {resp.status_code} for {resp.request.method} {resp.request.url}{detail}",
                request=resp.request,
                response=resp,
            )
        resp.raise_for_status()

    def start_session(self) -> str:
        """Create a new W3C Appium session via `POST /session` and return its session ID."""
        if self._session_id is not None:
            return self._session_id
        payload = self._build_capabilities()
        resp = self._client.post("/session", json=payload)
        self._raise_for_w3c_status(resp)
        body = resp.json()
        value = body.get("value") if isinstance(body, dict) else None
        sid = (
            (value.get("sessionId") if isinstance(value, dict) else None)
            or (body.get("sessionId") if isinstance(body, dict) else None)
        )
        if not sid or not isinstance(sid, str):
            raise RuntimeError(f"Appium POST /session response missing sessionId: {body!r}")
        self._session_id = sid
        self._closed = False
        caps = value.get("capabilities") if isinstance(value, dict) else None
        if isinstance(caps, dict):
            cap_pkg = caps.get("appPackage") or caps.get("appium:appPackage")
            cap_act = caps.get("appActivity") or caps.get("appium:appActivity")
            cap_bundle = caps.get("bundleId") or caps.get("appium:bundleId")
            if not self._resolved_app_package and isinstance(cap_pkg, str) and cap_pkg.strip():
                self._resolved_app_package = cap_pkg.strip()
            if not self._resolved_app_activity and isinstance(cap_act, str) and cap_act.strip():
                self._resolved_app_activity = cap_act.strip()
            if not self._resolved_bundle_id and isinstance(cap_bundle, str) and cap_bundle.strip():
                self._resolved_bundle_id = cap_bundle.strip()
            cap_density = caps.get("pixelRatio") or caps.get("deviceDensity")
            if isinstance(cap_density, (int, float)) and cap_density > 0:
                self._display_density = (
                    float(cap_density) / 160.0 if float(cap_density) > 10.0 else float(cap_density)
                )
                self._display_density_probed = True
            cap_screen_size = caps.get("deviceScreenSize")
            if isinstance(cap_screen_size, str) and "x" in cap_screen_size.lower():
                parts = cap_screen_size.lower().split("x", 1)
                with contextlib.suppress(ValueError):
                    sw, sh = int(parts[0].strip()), int(parts[1].strip())
                    if sw > 0 and sh > 0:
                        self._last_viewport = (sw, sh)
            self._last_url = self._default_app_url()
        return sid

    def _ensure_session(self) -> str:
        if self._closed:
            raise RuntimeError("AppiumW3CDriver session has already been closed")
        if self._session_id is None:
            return self.start_session()
        return self._session_id

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        resp = self._client.request(method, path, json=json_body)
        self._raise_for_w3c_status(resp)
        if not resp.content:
            return None
        try:
            body = resp.json()
        except ValueError:
            return None
        if isinstance(body, dict) and "value" in body:
            return body["value"]
        return body

    # -- BrowserDriver / MobileDriver core methods ---------------------------

    def page_source(self) -> str:
        """Fetch raw XML view hierarchy (or WebView HTML) via `GET /session/{id}/source`."""
        sid = self._ensure_session()
        value = self._request_json("GET", f"/session/{sid}/source")
        source = str(value or "")
        self._last_source = source
        return source

    def _capture_raw_screenshot(self) -> bytes | None:
        sid = self._ensure_session()
        value = self._request_json("GET", f"/session/{sid}/screenshot")
        if not value or not isinstance(value, str):
            return None
        return base64.b64decode(value)

    def _refresh_current_context(self) -> str:
        """Query W3C `GET /session/{id}/context` when supported, keeping tracked state as fallback."""
        if self._session_id is not None:
            with contextlib.suppress(Exception):
                resp = self._client.get(f"/session/{self._session_id}/context")
                if resp.status_code == 200 and resp.content:
                    body = resp.json()
                    val = body.get("value") if isinstance(body, dict) else body
                    if isinstance(val, str) and val.strip():
                        self._current_context = val.strip()
        return self._current_context

    def _is_webview_context(self, *, refresh: bool = False) -> bool:
        """Return True when the active Appium context is a `WEBVIEW_*` context."""
        ctx = self._refresh_current_context() if refresh else self._current_context
        return ctx.upper().startswith("WEBVIEW")

    def _snapshot_webview(
        self,
        sid: str,
        *,
        include_screenshot: bool,
        annotate_som: bool,
    ) -> PageSnapshot:
        """Extract a DOM-grounded `PageSnapshot` inside a `WEBVIEW_*` context via `/execute/sync`."""
        dom_data: dict[str, Any] = {}
        try:
            evaluated = self._request_json(
                "POST",
                f"/session/{sid}/execute/sync",
                json_body={
                    "script": _WEBVIEW_DOM_EXTRACT_SCRIPT,
                    "args": [
                        {
                            "maxElements": self._grounding.max_elements,
                            "pierceShadowDom": True,
                        }
                    ],
                },
            )
            if isinstance(evaluated, dict):
                dom_data = evaluated
        except Exception:
            dom_data = {}

        marks: list[ElementMark] = []
        _append_dom_elements(
            marks,
            dom_data.get("elements") or [],
            max_elements=self._grounding.max_elements,
        )

        text_excerpt = str(dom_data.get("textExcerpt") or "")
        raw_offscreen = dom_data.get("offscreenSummary") or []
        offscreen_summary: list[str] = (
            [str(item) for item in raw_offscreen if isinstance(item, str) and item.strip()]
            if isinstance(raw_offscreen, Sequence) and not isinstance(raw_offscreen, (str, bytes))
            else []
        )

        screenshot_png = self._capture_raw_screenshot() if include_screenshot else None

        raw_vw = int(dom_data.get("viewportWidth") or 0)
        raw_vh = int(dom_data.get("viewportHeight") or 0)
        vw = raw_vw if raw_vw > 0 else 0
        vh = raw_vh if raw_vh > 0 else 0
        if (vw <= 0 or vh <= 0) and screenshot_png:
            with contextlib.suppress(Exception), Image.open(io.BytesIO(screenshot_png)) as img:
                vw = vw or img.width
                vh = vh or img.height
        if vw <= 0:
            vw = self._last_viewport[0]
        if vh <= 0:
            vh = self._last_viewport[1]

        screenshot_b64 = PageSnapshot.encode_png(screenshot_png)
        annotated_b64: str | None = None
        if screenshot_png is not None:
            if annotate_som and marks:
                try:
                    annotated_png = draw_som_overlay(
                        screenshot_png,
                        marks,
                        viewport_width=vw,
                        viewport_height=vh,
                    )
                    annotated_b64 = PageSnapshot.encode_png(annotated_png)
                except Exception:
                    annotated_b64 = screenshot_b64
            else:
                annotated_b64 = screenshot_b64

        url = self.current_url() or str(dom_data.get("url") or "")
        title = self.title() or str(dom_data.get("title") or "")
        self._last_viewport = (vw, vh)
        return PageSnapshot(
            url=url,
            title=title,
            viewport_width=vw,
            viewport_height=vh,
            marks=marks,
            offscreen_summary=offscreen_summary,
            text_excerpt=text_excerpt,
            screenshot_b64=screenshot_b64,
            annotated_screenshot_b64=annotated_b64,
        )

    def snapshot(
        self,
        *,
        include_screenshot: bool | None = None,
        annotate_som: bool | None = None,
    ) -> PageSnapshot:
        """Capture native XML or WebView JS DOM + screenshot and build a grounded `PageSnapshot`."""
        resolved_screenshot = (
            self._include_screenshots if include_screenshot is None else include_screenshot
        )
        resolved_som = self._annotate_som if annotate_som is None else annotate_som

        sid = self._ensure_session()
        if self._is_webview_context(refresh=True):
            return self._snapshot_webview(
                sid,
                include_screenshot=resolved_screenshot,
                annotate_som=resolved_som,
            )

        xml_source = self.page_source()
        screenshot_png = self._capture_raw_screenshot() if resolved_screenshot else None

        snap = self._grounding.build_snapshot(
            xml_source=xml_source,
            screenshot_png=screenshot_png,
            url=self.current_url(),
            title=self.title(),
            platform=self._config.platform,
            annotate_som=resolved_som,
        )
        self._last_viewport = (snap.viewport_width, snap.viewport_height)
        return snap

    def _perform_w3c_actions(self, actions: list[dict[str, Any]]) -> None:
        sid = self._ensure_session()
        self._request_json("POST", f"/session/{sid}/actions", json_body={"actions": actions})

    def _w3c_tap(self, x: float, y: float) -> None:
        ix, iy = int(round(x)), int(round(y))
        self._perform_w3c_actions(
            [
                {
                    "type": "pointer",
                    "id": "finger1",
                    "parameters": {"pointerType": "touch"},
                    "actions": [
                        {"type": "pointerMove", "duration": 0, "x": ix, "y": iy},
                        {"type": "pointerDown", "button": 0},
                        {"type": "pause", "duration": 50},
                        {"type": "pointerUp", "button": 0},
                    ],
                }
            ]
        )

    def _w3c_long_press(self, x: float, y: float, *, duration_ms: int = 800) -> None:
        ix, iy = int(round(x)), int(round(y))
        self._perform_w3c_actions(
            [
                {
                    "type": "pointer",
                    "id": "finger1",
                    "parameters": {"pointerType": "touch"},
                    "actions": [
                        {"type": "pointerMove", "duration": 0, "x": ix, "y": iy},
                        {"type": "pointerDown", "button": 0},
                        {"type": "pause", "duration": max(50, int(duration_ms))},
                        {"type": "pointerUp", "button": 0},
                    ],
                }
            ]
        )

    def _w3c_swipe(
        self,
        start_x: float,
        start_y: float,
        end_x: float,
        end_y: float,
        *,
        duration_ms: int = 400,
    ) -> None:
        self._perform_w3c_actions(
            [
                {
                    "type": "pointer",
                    "id": "finger1",
                    "parameters": {"pointerType": "touch"},
                    "actions": [
                        {
                            "type": "pointerMove",
                            "duration": 0,
                            "x": int(round(start_x)),
                            "y": int(round(start_y)),
                        },
                        {"type": "pointerDown", "button": 0},
                        {
                            "type": "pointerMove",
                            "duration": max(50, int(duration_ms)),
                            "x": int(round(end_x)),
                            "y": int(round(end_y)),
                        },
                        {"type": "pointerUp", "button": 0},
                    ],
                }
            ]
        )

    def _w3c_pinch(
        self,
        center_x: float,
        center_y: float,
        *,
        zoom_in: bool = False,
        distance: int = 120,
        duration_ms: int = 400,
    ) -> None:
        vw, vh = self._last_viewport
        max_x = max(0, int(vw) - 1)
        max_y = max(0, int(vh) - 1)

        def _clamp_x(val: int) -> int:
            return max(0, min(max_x, val))

        def _clamp_y(val: int) -> int:
            return max(0, min(max_y, val))

        cx = _clamp_x(int(round(center_x)))
        cy = _clamp_y(int(round(center_y)))
        near = 20
        far = max(near + 20, int(distance))
        dur = max(50, int(duration_ms))
        if zoom_in:
            f1_start, f1_end = _clamp_x(cx - near), _clamp_x(cx - far)
            f2_start, f2_end = _clamp_x(cx + near), _clamp_x(cx + far)
        else:
            f1_start, f1_end = _clamp_x(cx - far), _clamp_x(cx - near)
            f2_start, f2_end = _clamp_x(cx + far), _clamp_x(cx + near)

        self._perform_w3c_actions(
            [
                {
                    "type": "pointer",
                    "id": "finger1",
                    "parameters": {"pointerType": "touch"},
                    "actions": [
                        {"type": "pointerMove", "duration": 0, "x": f1_start, "y": cy},
                        {"type": "pointerDown", "button": 0},
                        {"type": "pointerMove", "duration": dur, "x": f1_end, "y": cy},
                        {"type": "pointerUp", "button": 0},
                    ],
                },
                {
                    "type": "pointer",
                    "id": "finger2",
                    "parameters": {"pointerType": "touch"},
                    "actions": [
                        {"type": "pointerMove", "duration": 0, "x": f2_start, "y": cy},
                        {"type": "pointerDown", "button": 0},
                        {"type": "pointerMove", "duration": dur, "x": f2_end, "y": cy},
                        {"type": "pointerUp", "button": 0},
                    ],
                },
            ]
        )

    def _clear_active_element(self) -> bool:
        """Attempt native W3C active-element clear (`GET /element/active` -> `POST /element/{id}/clear`)."""
        sid = self._ensure_session()
        try:
            resp = self._client.get(f"/session/{sid}/element/active")
        except httpx.HTTPError:
            return False
        if resp.status_code != 200 or not resp.content:
            return False
        try:
            body = resp.json()
        except ValueError:
            return False
        val = body.get("value") if isinstance(body, dict) else None
        eid: str | None = None
        if isinstance(val, dict):
            raw_eid = val.get(_W3C_ELEMENT_KEY) or val.get("ELEMENT")
            if isinstance(raw_eid, str) and raw_eid:
                eid = raw_eid
        if eid is None:
            return False
        try:
            clear_resp = self._client.post(f"/session/{sid}/element/{eid}/clear", json={})
        except httpx.HTTPError:
            return False
        return clear_resp.status_code == 200

    def _w3c_clear_focused_input(self) -> None:
        """Clear existing text in the focused input using native element `/clear` with key fallback."""
        if self._clear_active_element():
            return
        modifier = _W3C_KEY_META if self._config.platform == MobilePlatform.IOS else _W3C_KEY_CONTROL
        backspace = _W3C_KEY_CODES["backspace"]
        self._perform_w3c_actions(
            [
                {
                    "type": "key",
                    "id": "keyboard",
                    "actions": [
                        {"type": "keyDown", "value": modifier},
                        {"type": "keyDown", "value": "a"},
                        {"type": "keyUp", "value": "a"},
                        {"type": "keyUp", "value": modifier},
                        {"type": "keyDown", "value": backspace},
                        {"type": "keyUp", "value": backspace},
                    ],
                }
            ]
        )

    def _w3c_send_keys(self, text: str) -> None:
        if not text:
            return
        key_actions: list[dict[str, Any]] = []
        for ch in text:
            key_actions.append({"type": "keyDown", "value": ch})
            key_actions.append({"type": "keyUp", "value": ch})
        self._perform_w3c_actions(
            [{"type": "key", "id": "keyboard", "actions": key_actions}]
        )

    def _find_element(self, mark: ElementMark) -> str | None:
        """Attempt W3C element lookup by CSS selector (WebView), accessibility id, resource id, or xpath."""
        sid = self._ensure_session()
        strategies: list[tuple[str, str]] = []
        if self._is_webview_context() and mark.selector:
            strategies.append(("css selector", mark.selector))
        if mark.accessibility_id:
            strategies.append(("accessibility id", mark.accessibility_id))
        if mark.resource_id:
            strategies.append(("id", mark.resource_id))
        if mark.platform_xpath:
            strategies.append(("xpath", mark.platform_xpath))

        for using, value in strategies:
            try:
                resp = self._client.post(
                    f"/session/{sid}/element",
                    json={"using": using, "value": value},
                )
            except httpx.HTTPError:
                continue
            if resp.status_code != 200:
                continue
            try:
                body = resp.json()
            except ValueError:
                continue
            val = body.get("value") if isinstance(body, dict) else None
            if isinstance(val, dict):
                eid = val.get(_W3C_ELEMENT_KEY) or val.get("ELEMENT")
                if isinstance(eid, str) and eid:
                    return eid
        return None

    def _capture_action_screenshot(
        self,
        action: AgentAction,
        target_x: float | None,
        target_y: float | None,
    ) -> str | None:
        if not self._include_screenshots or not self._capture_action_screenshots:
            return None
        try:
            raw_png = self._capture_raw_screenshot()
        except Exception:
            return None
        if raw_png is None:
            return None
        if target_x is not None and target_y is not None:
            label = action.action.value.upper()
            if action.mark_id is not None:
                label = f"{label} #{action.mark_id}"
            with contextlib.suppress(Exception):
                raw_png = draw_action_marker(
                    raw_png,
                    target_x,
                    target_y,
                    label=label,
                    viewport_width=self._last_viewport[0],
                    viewport_height=self._last_viewport[1],
                )
        return PageSnapshot.encode_png(raw_png)

    def execute_action(
        self,
        action: AgentAction,
        marks: Sequence[ElementMark],
        *,
        capture_screenshot: bool | None = None,
    ) -> ActionOutcome:
        """Execute a single proposed `AgentAction` via Appium W3C WebDriver endpoints."""
        start = time.perf_counter()
        mark, target_x, target_y, target_desc, resolve_error = _resolve_target_mark(action, marks)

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
            sid = self._ensure_session()
            vw, vh = self._last_viewport

            if action.action in (ActionType.TAP, ActionType.CLICK):
                clicked = False
                if mark is not None and (
                    mark.accessibility_id
                    or mark.resource_id
                    or (self._is_webview_context() and mark.selector)
                ):
                    eid = self._find_element(mark)
                    if eid is not None:
                        resp = self._client.post(f"/session/{sid}/element/{eid}/click", json={})
                        if resp.status_code == 200:
                            clicked = True
                if not clicked:
                    if target_x is None or target_y is None:
                        raise ValueError(
                            f"{action.action.value.upper()} requires a valid mark_id or (x, y) coordinates"
                        )
                    self._w3c_tap(target_x, target_y)

            elif action.action == ActionType.LONG_PRESS:
                if target_x is None or target_y is None:
                    raise ValueError(
                        "LONG_PRESS action requires a valid mark_id or (x, y) coordinates"
                    )
                hold_ms = max(50, int(action.duration_ms if action.duration_ms is not None else 800))
                self._w3c_long_press(target_x, target_y, duration_ms=hold_ms)

            elif action.action in (ActionType.SWIPE, ActionType.SCROLL):
                direction = (action.direction or action.text or "up").strip().lower()
                has_explicit_dest = action.target_mark_id is not None or (
                    action.target_x is not None and action.target_y is not None
                )
                if target_x is not None and target_y is not None and has_explicit_dest:
                    sx, sy = target_x, target_y
                    if action.target_mark_id is not None:
                        dest = next((m for m in marks if m.mark_id == action.target_mark_id), None)
                        if dest is None:
                            raise ValueError(
                                f"Destination target_mark_id={action.target_mark_id} not found"
                            )
                        ex, ey = dest.bbox.center_x, dest.bbox.center_y
                    else:
                        ex = float(action.target_x or sx)
                        ey = float(action.target_y or sy)
                else:
                    sx = target_x if target_x is not None else vw / 2.0
                    sy = target_y if target_y is not None else vh / 2.0
                    dist = (
                        int(action.amount)
                        if action.amount is not None
                        else max(60, int(min(vw, vh) * 0.45))
                    )
                    if direction == "up":
                        ex, ey = sx, max(10.0, sy - dist)
                    elif direction == "down":
                        ex, ey = sx, min(float(vh - 10), sy + dist)
                    elif direction == "left":
                        ex, ey = max(10.0, sx - dist), sy
                    elif direction == "right":
                        ex, ey = min(float(vw - 10), sx + dist), sy
                    else:
                        ex, ey = sx, max(10.0, sy - dist)
                dur = int(action.duration_ms if action.duration_ms is not None else 400)
                self._w3c_swipe(sx, sy, ex, ey, duration_ms=dur)
                target_desc = target_desc or f"{action.action.value}:{direction}"

            elif action.action == ActionType.PINCH:
                cx = target_x if target_x is not None else vw / 2.0
                cy = target_y if target_y is not None else vh / 2.0
                direction = (action.direction or action.text or "out").strip().lower()
                zoom_in = direction in ("in", "zoom_in", "expand", "open")
                dist = int(action.amount if action.amount is not None else 120)
                dur = int(action.duration_ms if action.duration_ms is not None else 400)
                self._w3c_pinch(cx, cy, zoom_in=zoom_in, distance=dist, duration_ms=dur)
                target_desc = target_desc or f"pinch:{'in' if zoom_in else 'out'}"

            elif action.action in (ActionType.FILL, ActionType.TYPE):
                text = "" if action.text is None else action.text
                eid = self._find_element(mark) if mark is not None else None
                if eid is not None:
                    if action.action == ActionType.FILL:
                        with contextlib.suppress(httpx.HTTPError):
                            self._client.post(f"/session/{sid}/element/{eid}/clear", json={})
                    self._request_json(
                        "POST",
                        f"/session/{sid}/element/{eid}/value",
                        json_body={"text": text, "value": list(text)},
                    )
                else:
                    if target_x is not None and target_y is not None:
                        self._w3c_tap(target_x, target_y)
                    if action.action == ActionType.FILL:
                        self._w3c_clear_focused_input()
                    self._w3c_send_keys(text)

            elif action.action == ActionType.SELECT:
                option_text = "" if action.text is None else action.text
                if (
                    self._is_webview_context()
                    and mark is not None
                    and mark.tag.lower() == "select"
                    and mark.selector
                ):
                    self._request_json(
                        "POST",
                        f"/session/{sid}/execute/sync",
                        json_body={
                            "script": (
                                "const el = document.querySelector(arguments[0]);"
                                "const wanted = String(arguments[1] || '').trim();"
                                "if (!el) return false;"
                                "const opts = Array.from(el.options || []);"
                                "const match = opts.find(o => o.text.trim() === wanted || o.value === wanted)"
                                "  || opts.find(o => o.text.trim().toLowerCase() === wanted.toLowerCase());"
                                "if (match) { el.value = match.value; }"
                                "else { el.value = wanted; }"
                                "el.dispatchEvent(new Event('input', {bubbles: true}));"
                                "el.dispatchEvent(new Event('change', {bubbles: true}));"
                                "return true;"
                            ),
                            "args": [mark.selector, option_text],
                        },
                    )
                else:
                    # On native mobile (Android EditText / iOS TextField), forms frequently
                    # use plain text inputs for fields like Country/State where LLMs may
                    # emit `select`. Handle text-input marks identically to FILL; for native
                    # pickers/spinners, tap to open.
                    eid = self._find_element(mark) if mark is not None else None
                    is_text_input = mark is None or (
                        mark.tag.lower() in ("input", "textarea")
                        or (mark.element_class or "")
                        .lower()
                        .endswith(("edittext", "textfield", "securetextfield", "searchfield"))
                    )
                    if is_text_input and option_text:
                        if eid is not None:
                            with contextlib.suppress(httpx.HTTPError):
                                self._client.post(f"/session/{sid}/element/{eid}/clear", json={})
                            self._request_json(
                                "POST",
                                f"/session/{sid}/element/{eid}/value",
                                json_body={"text": option_text, "value": list(option_text)},
                            )
                        else:
                            if target_x is not None and target_y is not None:
                                self._w3c_tap(target_x, target_y)
                            self._w3c_clear_focused_input()
                            self._w3c_send_keys(option_text)
                    else:
                        if eid is not None:
                            self._request_json(
                                "POST",
                                f"/session/{sid}/element/{eid}/click",
                                json_body={},
                            )
                        elif target_x is not None and target_y is not None:
                            self._w3c_tap(target_x, target_y)
                        else:
                            raise ValueError(
                                "SELECT action requires a valid mark_id or (x, y) coordinates"
                            )

            elif action.action == ActionType.PRESS:
                raw_key = (action.key or "Enter").strip()
                mapped = _W3C_KEY_CODES.get(raw_key.lower(), raw_key)
                self._w3c_send_keys(mapped)
                target_desc = target_desc or f"press:{raw_key}"

            elif action.action == ActionType.PRESS_BACK:
                self._request_json("POST", f"/session/{sid}/back", json_body={})
                target_desc = target_desc or "press_back"

            elif action.action == ActionType.HIDE_KEYBOARD:
                self._request_json(
                    "POST",
                    f"/session/{sid}/appium/device/hide_keyboard",
                    json_body={},
                )
                target_desc = target_desc or "hide_keyboard"

            elif action.action in (ActionType.DEEP_LINK, ActionType.NAVIGATE):
                url = (action.url or action.text or "").strip()
                if not url:
                    raise ValueError(f"{action.action.value.upper()} action requires `url`")
                self.open_deep_link(url)
                target_desc = target_desc or f"deep_link:{url}"

            elif action.action == ActionType.BACKGROUND_APP:
                seconds = max(
                    1,
                    int(round((action.duration_ms if action.duration_ms is not None else 1000) / 1000.0)),
                )
                self._request_json(
                    "POST",
                    f"/session/{sid}/appium/app/background",
                    json_body={"seconds": seconds},
                )
                target_desc = target_desc or f"background_app:{seconds}s"

            elif action.action == ActionType.WAIT:
                ms = max(0, min(int(action.duration_ms if action.duration_ms is not None else 500), 10_000))
                if ms > 0:
                    time.sleep(ms / 1000.0)
                target_desc = target_desc or f"wait:{ms}ms"

            else:
                raise ValueError(f"Unsupported mobile action type: {action.action}")

        except Exception as exc:
            shot = (
                None
                if capture_screenshot is False
                else self._capture_action_screenshot(action, target_x, target_y)
            )
            return ActionOutcome(
                success=False,
                error=str(exc),
                target_x=target_x,
                target_y=target_y,
                target_description=target_desc,
                url_after=self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
                screenshot_b64=shot,
            )

        shot = (
            None
            if capture_screenshot is False
            else self._capture_action_screenshot(action, target_x, target_y)
        )
        return ActionOutcome(
            success=True,
            target_x=target_x,
            target_y=target_y,
            target_description=target_desc,
            url_after=self.current_url(),
            duration_ms=(time.perf_counter() - start) * 1000.0,
            screenshot_b64=shot,
        )

    # -- Navigation, Context Switching, App Lifecycle & Logs -----------------

    def open_deep_link(self, url: str) -> None:
        """Open a mobile deep link, universal link, or WebView URL."""
        validated_url = _validate_mobile_deep_link_url(url)
        sid = self._ensure_session()
        if self._current_context.upper().startswith("WEBVIEW"):
            self._request_json("POST", f"/session/{sid}/url", json_body={"url": validated_url})
            self._last_url = validated_url
            return

        resolved_pkg = self._resolved_app_package or self._config.app_package
        if self._config.platform == MobilePlatform.ANDROID and resolved_pkg:
            resp = self._client.post(
                f"/session/{sid}/execute/sync",
                json={
                    "script": "mobile: deepLink",
                    "args": [{"url": validated_url, "package": resolved_pkg}],
                },
            )
            if resp.status_code not in (404, 405, 501):
                self._raise_for_w3c_status(resp)
                self._last_url = validated_url
                return

        self._request_json("POST", f"/session/{sid}/url", json_body={"url": validated_url})
        self._last_url = validated_url

    def goto(self, url: str) -> None:
        """Navigate to `url` (delegates to `open_deep_link`)."""
        self.open_deep_link(url)

    def contexts(self) -> list[str]:
        """Return available Appium contexts via `GET /session/{id}/contexts`."""
        sid = self._ensure_session()
        value = self._request_json("GET", f"/session/{sid}/contexts")
        if isinstance(value, list):
            return [str(c) for c in value]
        return [self._current_context]

    def switch_context(self, context_name: str) -> None:
        """Switch active Appium context via `POST /session/{id}/context`."""
        sid = self._ensure_session()
        self._request_json("POST", f"/session/{sid}/context", json_body={"name": context_name})
        self._current_context = context_name
        if not context_name.upper().startswith("WEBVIEW"):
            self._last_url = self._default_app_url()

    def launch_app(self, app_id: str | None = None) -> None:
        """Activate / foreground the application via `mobile: activateApp`."""
        sid = self._ensure_session()
        target = (
            app_id
            or self._resolved_app_package
            or self._config.app_package
            or self._resolved_bundle_id
            or self._config.bundle_id
        )
        if not target:
            raise ValueError(
                "launch_app requires `app_id`, `config.app_package`, or `config.bundle_id`"
            )
        arg_key = "bundleId" if self._config.platform == MobilePlatform.IOS else "appId"
        self._request_json(
            "POST",
            f"/session/{sid}/execute/sync",
            json_body={"script": "mobile: activateApp", "args": [{arg_key: target}]},
        )

    def terminate_app(self, app_id: str | None = None) -> None:
        """Terminate the application via `mobile: terminateApp`."""
        sid = self._ensure_session()
        target = (
            app_id
            or self._resolved_app_package
            or self._config.app_package
            or self._resolved_bundle_id
            or self._config.bundle_id
        )
        if not target:
            raise ValueError(
                "terminate_app requires `app_id`, `config.app_package`, or `config.bundle_id`"
            )
        arg_key = "bundleId" if self._config.platform == MobilePlatform.IOS else "appId"
        self._request_json(
            "POST",
            f"/session/{sid}/execute/sync",
            json_body={"script": "mobile: terminateApp", "args": [{arg_key: target}]},
        )

    def device_logs(self, *, clear: bool = False) -> list[AppLogRecord]:
        """Fetch Android `logcat` or iOS `syslog` entries via `POST /session/{id}/se/log`.

        Maintains an internal buffer so `clear=False` preserves accumulated logs across
        calls and `clear=True` returns and flushes the buffer cleanly (filtering out
        already-cleared entries even when the backend does not auto-drain `/se/log`).
        """
        sid = self._ensure_session()
        log_type = "syslog" if self._config.platform == MobilePlatform.IOS else "logcat"
        fetched: list[AppLogRecord] = []
        fetch_ok = False
        try:
            resp = self._client.post(f"/session/{sid}/se/log", json={"type": log_type})
            if resp.status_code not in (404, 405, 501) and resp.status_code < 400:
                body = resp.json()
                entries = body.get("value") if isinstance(body, dict) else body
                if isinstance(entries, list):
                    fetched = [_parse_log_entry(entry, self._config.platform) for entry in entries]
                    fetch_ok = True
        except (httpx.HTTPError, ValueError):
            fetched = []

        if fetch_ok:
            batch_seen: dict[tuple[str, str, str, str], int] = {}
            for rec in fetched:
                key = (rec.timestamp, rec.level, rec.tag, rec.message)
                count_in_batch = batch_seen.get(key, 0) + 1
                batch_seen[key] = count_in_batch
                prev_seen = self._seen_log_counts.get(key, 0)
                if count_in_batch > prev_seen:
                    self._log_buffer.append(rec)
            # Replace _seen_log_counts with the current poll's counts so when Appium drains
            # /se/log (returning [] or only newly emitted lines), previously drained entries
            # are forgotten and repeated identical log lines on later polls are never dropped.
            while len(batch_seen) > 10_000:
                oldest = next(iter(batch_seen))
                batch_seen.pop(oldest, None)
            self._seen_log_counts = batch_seen

        out = list(self._log_buffer)
        if clear:
            self._log_buffer.clear()
        return out

    def current_url(self) -> str:
        """Return the active WebView URL or synthetic native screen URI."""
        if self._current_context.upper().startswith("WEBVIEW") and self._session_id:
            with contextlib.suppress(Exception):
                val = self._request_json("GET", f"/session/{self._session_id}/url")
                if val:
                    self._last_url = str(val)
        return self._last_url

    def title(self) -> str:
        """Return the active WebView title or configured native app/activity identifier."""
        if self._current_context.upper().startswith("WEBVIEW") and self._session_id:
            with contextlib.suppress(Exception):
                val = self._request_json("GET", f"/session/{self._session_id}/title")
                if val:
                    return str(val)
        return (
            self._resolved_app_activity
            or self._config.app_activity
            or self._resolved_bundle_id
            or self._config.bundle_id
            or self._config.device_name
            or ""
        )

    def page_text(self) -> str:
        """Return visible screen text from WebView DOM or native XML hierarchy."""
        if self._is_webview_context(refresh=True) and self._session_id:
            with contextlib.suppress(Exception):
                val = self._request_json(
                    "POST",
                    f"/session/{self._session_id}/execute/sync",
                    json_body={"script": _WEBVIEW_PAGE_TEXT_SCRIPT, "args": []},
                )
                if isinstance(val, str):
                    return val
            return ""
        source = self.page_source()
        return extract_page_text_from_xml(source, platform=self._config.platform)

    def cookies(self) -> list[dict[str, Any]]:
        """Return WebView cookies when in a WebView context, otherwise an empty list."""
        if self._current_context.upper().startswith("WEBVIEW") and self._session_id:
            with contextlib.suppress(Exception):
                val = self._request_json("GET", f"/session/{self._session_id}/cookie")
                if isinstance(val, list):
                    return [dict(c) for c in val if isinstance(c, dict)]
        return []

    def local_storage(self) -> dict[str, str]:
        """Return WebView `window.localStorage` key/value pairs, or `{}` in native contexts."""
        if not self._is_webview_context(refresh=True) or not self._session_id:
            return {}
        try:
            result = self._request_json(
                "POST",
                f"/session/{self._session_id}/execute/sync",
                json_body={"script": _WEBVIEW_LOCAL_STORAGE_SCRIPT, "args": []},
            )
            if isinstance(result, dict):
                return {str(k): str(v) for k, v in result.items()}
        except Exception as exc:
            logging.getLogger(__name__).debug("Failed to read WebView localStorage: %s", exc)
        return {}

    def attach_observer(
        self,
        *,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
    ) -> None:
        """Register runtime observers and emit a warning because native Appium transport does not stream browser events."""
        attached: list[str] = []
        if on_network is not None:
            self._network_callbacks.append(on_network)
            attached.append("on_network")
        if on_console_error is not None:
            self._console_callbacks.append(on_console_error)
            attached.append("on_console_error")
        if on_page_error is not None:
            self._page_error_callbacks.append(on_page_error)
            attached.append("on_page_error")

        hooks = ", ".join(attached) if attached else "runtime observers"
        msg = (
            f"AppiumW3CDriver.attach_observer() does not capture live native {hooks}; "
            "callbacks will not fire over pure W3C Appium transport (use device_logs() "
            "or a network proxy for native mobile telemetry)."
        )
        logging.getLogger(__name__).warning("%s", msg)
        warnings.warn(msg, UserWarning, stacklevel=2)

    def close(self) -> None:
        """Delete the active Appium session (`DELETE /session/{id}`) and close HTTP client."""
        if self._closed:
            return
        self._closed = True
        sid = self._session_id
        self._session_id = None
        if sid is not None:
            with contextlib.suppress(Exception):
                self._client.delete(f"/session/{sid}")
        with contextlib.suppress(Exception):
            self._client.close()

    def __enter__(self) -> AppiumW3CDriver:
        self._ensure_session()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


def default_mobile_marks(platform: MobilePlatform = MobilePlatform.ANDROID) -> list[ElementMark]:
    """Return a realistic default set of native mobile `ElementMark`s for offline tests."""
    if platform == MobilePlatform.IOS:
        return [
            ElementMark(
                mark_id=1,
                tag="input",
                role="textbox",
                name="Email",
                placeholder="Email",
                aria_label="Email",
                input_type="text",
                selector="~email_input",
                bbox=BoundingBox(x=24.0, y=160.0, width=342.0, height=44.0),
                accessibility_id="email_input",
                element_class="XCUIElementTypeTextField",
                platform_xpath="/AppiumAUT/XCUIElementTypeApplication[1]/XCUIElementTypeWindow[1]/XCUIElementTypeTextField[1]",
            ),
            ElementMark(
                mark_id=2,
                tag="input",
                role="textbox",
                name="Password",
                placeholder="Password",
                aria_label="Password",
                input_type="password",
                selector="~password_input",
                bbox=BoundingBox(x=24.0, y=220.0, width=342.0, height=44.0),
                accessibility_id="password_input",
                element_class="XCUIElementTypeSecureTextField",
                platform_xpath="/AppiumAUT/XCUIElementTypeApplication[1]/XCUIElementTypeWindow[1]/XCUIElementTypeSecureTextField[1]",
            ),
            ElementMark(
                mark_id=3,
                tag="button",
                role="button",
                name="Sign In",
                text="Sign In",
                aria_label="Sign In",
                selector="~sign_in_btn",
                bbox=BoundingBox(x=24.0, y=290.0, width=342.0, height=48.0),
                accessibility_id="sign_in_btn",
                element_class="XCUIElementTypeButton",
                platform_xpath="/AppiumAUT/XCUIElementTypeApplication[1]/XCUIElementTypeWindow[1]/XCUIElementTypeButton[1]",
            ),
        ]

    return [
        ElementMark(
            mark_id=1,
            tag="input",
            role="textbox",
            name="Email",
            placeholder="Email",
            aria_label="Email",
            input_type="text",
            selector="~email_input",
            bbox=BoundingBox(x=60.0, y=420.0, width=960.0, height=120.0),
            accessibility_id="email_input",
            resource_id="com.example.app:id/email_input",
            element_class="android.widget.EditText",
            platform_xpath="/hierarchy/android.widget.FrameLayout[1]/android.widget.EditText[1]",
        ),
        ElementMark(
            mark_id=2,
            tag="input",
            role="textbox",
            name="Password",
            placeholder="Password",
            aria_label="Password",
            input_type="password",
            selector="~password_input",
            bbox=BoundingBox(x=60.0, y=580.0, width=960.0, height=120.0),
            accessibility_id="password_input",
            resource_id="com.example.app:id/password_input",
            element_class="android.widget.EditText",
            platform_xpath="/hierarchy/android.widget.FrameLayout[1]/android.widget.EditText[2]",
        ),
        ElementMark(
            mark_id=3,
            tag="button",
            role="button",
            name="Sign In",
            text="Sign In",
            aria_label="Sign In",
            selector="~sign_in_btn",
            bbox=BoundingBox(x=60.0, y=760.0, width=960.0, height=132.0),
            accessibility_id="sign_in_btn",
            resource_id="com.example.app:id/sign_in_btn",
            element_class="android.widget.Button",
            platform_xpath="/hierarchy/android.widget.FrameLayout[1]/android.widget.Button[1]",
        ),
    ]


class FakeMobileDriver:
    """Deterministic 100% offline in-memory implementation of `MobileDriver`."""

    def __init__(
        self,
        *,
        platform: MobilePlatform = MobilePlatform.ANDROID,
        url: str | None = None,
        title: str = "Mobile Demo App",
        page_text: str | None = None,
        xml_source: str | None = None,
        marks: list[ElementMark] | None = None,
        screenshot_png: bytes | None = None,
        viewport_width: int | None = None,
        viewport_height: int | None = None,
        contexts: Sequence[str] | None = None,
        logs: Sequence[AppLogRecord] | None = None,
        cookies: list[dict[str, Any]] | None = None,
        local_storage: dict[str, str] | None = None,
        step_duration_ms: float = 10.0,
        on_action: Callable[[FakeMobileDriver, AgentAction, int], None] | None = None,
    ) -> None:
        self._platform = platform
        self._url = url or (
            "ios://com.example.app" if platform == MobilePlatform.IOS else "android://com.example.app/MainActivity"
        )
        self._title = title
        self._xml_source = xml_source
        self._grounding = MobileGrounding(platform=platform)
        if marks is not None:
            self._marks: list[ElementMark] | None = list(marks)
        elif xml_source is not None:
            self._marks = None
        else:
            self._marks = default_mobile_marks(platform)
        self._page_text = page_text
        default_w, default_h = (390, 844) if platform == MobilePlatform.IOS else (1080, 1920)
        self._viewport_width = viewport_width or default_w
        self._viewport_height = viewport_height or default_h
        self._screenshot_png = (
            screenshot_png if screenshot_png is not None else _make_blank_png(390, 844)
        )
        self._contexts: list[str] = list(contexts) if contexts is not None else ["NATIVE_APP"]
        self._current_context = self._contexts[0] if self._contexts else "NATIVE_APP"
        self._logs: list[AppLogRecord] = list(logs) if logs is not None else []
        self._cookies: list[dict[str, Any]] = list(cookies) if cookies is not None else []
        self._local_storage: dict[str, str] = (
            dict(local_storage) if local_storage is not None else {}
        )
        self._step_duration_ms = step_duration_ms
        self._on_action = on_action

        self._network_callbacks: list[Callable[[NetworkRecord], None]] = []
        self._console_callbacks: list[Callable[[str], None]] = []
        self._page_error_callbacks: list[Callable[[str], None]] = []
        self._log_buffer: list[AppLogRecord] = []
        self._seen_log_counts: dict[tuple[str, str, str, str], int] = {}

        self.executed_actions: list[AgentAction] = []
        self.visited_urls: list[str] = [self._url]
        self.deep_links: list[str] = []
        self.launched_apps: list[str] = []
        self.terminated_apps: list[str] = []
        self.context_history: list[str] = [self._current_context]
        self.closed = False

    @property
    def platform(self) -> MobilePlatform:
        return self._platform

    @property
    def current_context(self) -> str:
        return self._current_context

    @property
    def viewport_size(self) -> dict[str, int]:
        return {"width": int(self._viewport_width), "height": int(self._viewport_height)}

    def goto(self, url: str) -> None:
        self._url = url
        self.visited_urls.append(url)

    def open_deep_link(self, url: str) -> None:
        validated_url = _validate_mobile_deep_link_url(url)
        self.deep_links.append(validated_url)
        self.goto(validated_url)

    def launch_app(self, app_id: str | None = None) -> None:
        self.launched_apps.append(app_id or "default")

    def terminate_app(self, app_id: str | None = None) -> None:
        self.terminated_apps.append(app_id or "default")

    def device_logs(self, *, clear: bool = False) -> list[AppLogRecord]:
        out = list(self._logs)
        if clear:
            self._logs.clear()
        return out

    def contexts(self) -> list[str]:
        return list(self._contexts)

    def switch_context(self, context_name: str) -> None:
        if context_name not in self._contexts:
            raise ValueError(
                f"Unknown context {context_name!r}; available contexts: {self._contexts}"
            )
        self._current_context = context_name
        self.context_history.append(context_name)

    def page_source(self) -> str:
        if self._xml_source is not None:
            return self._xml_source
        if self._platform == MobilePlatform.IOS:
            return '<AppiumAUT><XCUIElementTypeApplication name="Demo"/></AppiumAUT>'
        return "<hierarchy rotation=\"0\"></hierarchy>"

    def snapshot(
        self,
        *,
        include_screenshot: bool | None = None,
        annotate_som: bool | None = None,
    ) -> PageSnapshot:
        show_shot = True if include_screenshot is None else include_screenshot
        do_som = True if annotate_som is None else annotate_som
        if self._marks is None and self._xml_source is not None:
            return self._grounding.build_snapshot(
                xml_source=self._xml_source,
                screenshot_png=self._screenshot_png if show_shot else None,
                url=self._url,
                title=self._title,
                platform=self._platform,
                annotate_som=do_som,
                viewport_width=self._viewport_width,
                viewport_height=self._viewport_height,
            )
        encoded = PageSnapshot.encode_png(self._screenshot_png) if show_shot else None
        return PageSnapshot(
            url=self._url,
            title=self._title,
            viewport_width=self._viewport_width,
            viewport_height=self._viewport_height,
            marks=list(self._marks or []),
            text_excerpt=self.page_text(),
            screenshot_b64=encoded,
            annotated_screenshot_b64=encoded,
        )

    def execute_action(
        self,
        action: AgentAction,
        marks: Sequence[ElementMark],
        *,
        capture_screenshot: bool | None = None,
    ) -> ActionOutcome:
        self.executed_actions.append(action)
        step_num = len(self.executed_actions)
        mark, target_x, target_y, target_desc, resolve_error = _resolve_target_mark(action, marks)

        if resolve_error is not None:
            return ActionOutcome(
                success=False,
                error=resolve_error,
                target_description=target_desc,
                url_after=self._url,
                duration_ms=self._step_duration_ms,
            )

        if mark is not None and action.action in (ActionType.FILL, ActionType.TYPE, ActionType.SELECT):
            mark.value = action.text or ""

        if action.action in (ActionType.DEEP_LINK, ActionType.NAVIGATE):
            url = (action.url or action.text or "").strip()
            if not url:
                return ActionOutcome(
                    success=False,
                    error=f"{action.action.value.upper()} requires url",
                    url_after=self._url,
                    duration_ms=self._step_duration_ms,
                )
            try:
                self.open_deep_link(url)
            except ValueError as exc:
                return ActionOutcome(
                    success=False,
                    error=str(exc),
                    url_after=self._url,
                    duration_ms=self._step_duration_ms,
                )
            target_desc = target_desc or f"deep_link:{url}"
        elif action.action == ActionType.SWIPE:
            target_desc = target_desc or f"swipe:{action.direction or action.text or 'up'}"
        elif action.action == ActionType.LONG_PRESS:
            target_desc = target_desc or "long_press"
        elif action.action == ActionType.PRESS_BACK:
            target_desc = target_desc or "press_back"
        elif action.action == ActionType.HIDE_KEYBOARD:
            target_desc = target_desc or "hide_keyboard"
        elif action.action == ActionType.BACKGROUND_APP:
            target_desc = target_desc or "background_app"
        elif action.action == ActionType.PINCH:
            target_desc = target_desc or f"pinch:{action.direction or 'out'}"

        if self._on_action is not None:
            self._on_action(self, action, step_num)

        shot = None if capture_screenshot is False else PageSnapshot.encode_png(self._screenshot_png)
        return ActionOutcome(
            success=True,
            target_x=target_x,
            target_y=target_y,
            target_description=target_desc,
            url_after=self._url,
            duration_ms=self._step_duration_ms,
            screenshot_b64=shot,
        )

    def current_url(self) -> str:
        return self._url

    def title(self) -> str:
        return self._title

    def page_text(self) -> str:
        if self._page_text is not None:
            return self._page_text
        if self._xml_source is not None:
            return extract_page_text_from_xml(self._xml_source, platform=self._platform)
        return "Sign In to Mobile Demo App"

    def cookies(self) -> list[dict[str, Any]]:
        return list(self._cookies)

    def local_storage(self) -> dict[str, str]:
        return dict(self._local_storage)

    def attach_observer(
        self,
        *,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
    ) -> None:
        if on_network is not None:
            self._network_callbacks.append(on_network)
        if on_console_error is not None:
            self._console_callbacks.append(on_console_error)
        if on_page_error is not None:
            self._page_error_callbacks.append(on_page_error)

    def close(self) -> None:
        self.closed = True

    # -- Deterministic test helpers ------------------------------------------

    def add_log(self, record: AppLogRecord) -> None:
        self._logs.append(record)

    def set_state(
        self,
        *,
        url: str | None = None,
        title: str | None = None,
        page_text: str | None = None,
        xml_source: str | None = None,
        marks: list[ElementMark] | None = None,
        logs: Sequence[AppLogRecord] | None = None,
    ) -> None:
        if url is not None:
            self.goto(url)
        if title is not None:
            self._title = title
        if page_text is not None:
            self._page_text = page_text
        if xml_source is not None:
            self._xml_source = xml_source
            if marks is None:
                self._marks = None
        if marks is not None:
            self._marks = list(marks)
        if logs is not None:
            self._logs = list(logs)


__all__ = [
    "AppiumW3CDriver",
    "FakeMobileDriver",
    "default_mobile_marks",
]
