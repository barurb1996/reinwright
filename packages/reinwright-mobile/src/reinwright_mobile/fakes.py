"""Deterministic 100% offline in-memory mobile driver & fixtures for testing."""

from __future__ import annotations

import io
import struct
import zlib
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import urlparse

from reinwright.redaction import redact_inline_secrets, redact_url
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    BoundingBox,
    ElementMark,
    NetworkRecord,
    PageSnapshot,
)
from reinwright_mobile.grounding import MobileGrounding, extract_page_text_from_xml
from reinwright_mobile.types import (
    AppLogRecord,
    MobilePlatform,
)

_FORBIDDEN_DEEP_LINK_SCHEMES: frozenset[str] = frozenset(
    {"javascript", "data", "vbscript", "file"}
)


def _make_blank_png(width: int = 390, height: int = 844) -> bytes:
    """Create a minimal solid-color PNG buffer for offline fake mobile snapshots."""
    try:
        from PIL import Image

        image = Image.new("RGB", (width, height), color=(244, 246, 250))
        buf = io.BytesIO()
        image.save(buf, format="PNG")
        return buf.getvalue()
    except ImportError:
        def _chunk(chunk_type: bytes, data: bytes) -> bytes:
            crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
            return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

        row = b"\x00" + bytes((244, 246, 250)) * width
        ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
        return (
            b"\x89PNG\r\n\x1a\n"
            + _chunk(b"IHDR", ihdr)
            + _chunk(b"IDAT", zlib.compress(row * height))
            + _chunk(b"IEND", b"")
        )


def _validate_deep_link_url(url: str) -> str:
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
            "ios://com.example.app"
            if platform == MobilePlatform.IOS
            else "android://com.example.app/MainActivity"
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
        validated_url = _validate_deep_link_url(url)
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
        return '<hierarchy rotation="0"></hierarchy>'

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

        if mark is not None and action.action in (
            ActionType.FILL,
            ActionType.TYPE,
            ActionType.SELECT,
        ):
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
            target_desc = target_desc or f"deep_link:{redact_inline_secrets(redact_url(url))}"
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
    "FakeMobileDriver",
    "default_mobile_marks",
]
