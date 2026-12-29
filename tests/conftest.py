"""Shared offline test fixtures and fakes for Reinwright.

All unit and integration tests in `tests/` run 100% offline with zero network
calls and zero real LLM API keys by using `FakeBrowserDriver`, `MockProvider`,
and `httpx.MockTransport`.
"""

from __future__ import annotations

import importlib.util
import io
import os
import struct
import zlib
from collections.abc import Callable, Sequence
from typing import Any, NoReturn

import pytest

if importlib.util.find_spec("playwright") is None:
    collect_ignore = ["browser_e2e"]

from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    BoundingBox,
    ElementMark,
    NetworkRecord,
    PageSnapshot,
)


def make_png_bytes(
    width: int = 160,
    height: int = 100,
    color: tuple[int, int, int] = (238, 242, 248),
) -> bytes:
    """Create valid PNG bytes in memory using Pillow when installed or stdlib fallback."""
    try:
        from PIL import Image

        image = Image.new("RGB", (width, height), color=color)
        buf = io.BytesIO()
        image.save(buf, format="PNG")
        return buf.getvalue()
    except ImportError:
        def _chunk(chunk_type: bytes, data: bytes) -> bytes:
            crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
            return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

        r, g, b = color
        row = b"\x00" + bytes((r, g, b)) * width
        raw = row * height
        ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
        return (
            b"\x89PNG\r\n\x1a\n"
            + _chunk(b"IHDR", ihdr)
            + _chunk(b"IDAT", zlib.compress(raw))
            + _chunk(b"IEND", b"")
        )


def default_element_marks() -> list[ElementMark]:
    """Return a realistic default set of Set-of-Mark interactive elements."""
    return [
        ElementMark(
            mark_id=1,
            tag="input",
            role="textbox",
            name="username",
            placeholder="Username",
            aria_label="Username",
            input_type="text",
            selector="#username",
            bbox=BoundingBox(x=20.0, y=20.0, width=100.0, height=24.0),
        ),
        ElementMark(
            mark_id=2,
            tag="input",
            role="textbox",
            name="password",
            placeholder="Password",
            aria_label="Password",
            input_type="password",
            selector="#password",
            bbox=BoundingBox(x=20.0, y=50.0, width=100.0, height=24.0),
        ),
        ElementMark(
            mark_id=3,
            tag="button",
            role="button",
            name="Login",
            text="Login",
            selector="#login-btn",
            bbox=BoundingBox(x=20.0, y=80.0, width=80.0, height=16.0),
        ),
        ElementMark(
            mark_id=4,
            tag="select",
            role="combobox",
            name="sort",
            text="Price (low to high)",
            selector="#sort-select",
            bbox=BoundingBox(x=110.0, y=80.0, width=40.0, height=16.0),
        ),
    ]


class FakeBrowserDriver:
    """Deterministic in-memory implementation of `reinwright.protocols.BrowserDriver`."""

    def __init__(
        self,
        *,
        url: str = "https://app.example.com/login",
        title: str = "Example App",
        page_text: str = "Welcome to Example App. Please sign in.",
        marks: list[ElementMark] | None = None,
        cookies: list[dict[str, Any]] | None = None,
        local_storage: dict[str, str] | None = None,
        screenshot_png: bytes | None = None,
        step_duration_ms: float = 12.5,
        on_action: Callable[[FakeBrowserDriver, AgentAction, int], None] | None = None,
    ) -> None:
        self._url = url
        self._title = title
        self._page_text = page_text
        self._marks = list(marks) if marks is not None else default_element_marks()
        self._cookies: list[dict[str, Any]] = list(cookies) if cookies is not None else []
        self._local_storage: dict[str, str] = (
            dict(local_storage) if local_storage is not None else {}
        )
        self._screenshot_png = screenshot_png if screenshot_png is not None else make_png_bytes()
        self._step_duration_ms = step_duration_ms
        self._on_action = on_action

        self._network_callbacks: list[Callable[[NetworkRecord], None]] = []
        self._console_callbacks: list[Callable[[str], None]] = []
        self._page_error_callbacks: list[Callable[[str], None]] = []

        self.executed_actions: list[AgentAction] = []
        self.visited_urls: list[str] = [url]
        self.closed = False

    def goto(self, url: str) -> None:
        self._url = url
        self.visited_urls.append(url)

    def snapshot(self) -> PageSnapshot:
        encoded = PageSnapshot.encode_png(self._screenshot_png)
        return PageSnapshot(
            url=self._url,
            title=self._title,
            viewport_width=160,
            viewport_height=100,
            marks=list(self._marks),
            text_excerpt=self._page_text,
            screenshot_b64=encoded,
            annotated_screenshot_b64=encoded,
        )

    def execute_action(
        self,
        action: AgentAction,
        marks: Sequence[ElementMark],
    ) -> ActionOutcome:
        self.executed_actions.append(action)
        step_num = len(self.executed_actions)
        target_x = action.x
        target_y = action.y
        target_desc = ""

        if action.mark_id is not None:
            matched = next((m for m in marks if m.mark_id == action.mark_id), None)
            if matched is None:
                return ActionOutcome(
                    success=False,
                    error=f"Unknown mark_id={action.mark_id}",
                    url_after=self._url,
                    duration_ms=self._step_duration_ms,
                )
            target_x = matched.bbox.center_x
            target_y = matched.bbox.center_y
            target_desc = f"[{matched.mark_id}] <{matched.tag}> {matched.text or matched.name}"
            if action.action in (ActionType.FILL, ActionType.TYPE, ActionType.SELECT):
                matched.value = action.text or ""

        if action.action == ActionType.NAVIGATE and action.url:
            self.goto(action.url)
            target_desc = f"navigate -> {action.url}"
        elif action.action == ActionType.PRESS and action.key:
            target_desc = target_desc or f"press {action.key}"
        elif action.action == ActionType.SCROLL:
            target_desc = f"scroll {action.direction or 'down'} {action.amount or 300}"
        elif action.action == ActionType.WAIT:
            target_desc = f"wait {action.duration_ms or 100}ms"

        if self._on_action is not None:
            self._on_action(self, action, step_num)

        return ActionOutcome(
            success=True,
            target_x=target_x,
            target_y=target_y,
            target_description=target_desc,
            url_after=self._url,
            duration_ms=self._step_duration_ms,
            screenshot_b64=PageSnapshot.encode_png(self._screenshot_png),
        )

    def current_url(self) -> str:
        return self._url

    def title(self) -> str:
        return self._title

    def page_text(self) -> str:
        return self._page_text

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

    # -- Helper triggers for deterministic offline testing -------------------

    def set_state(
        self,
        *,
        url: str | None = None,
        title: str | None = None,
        page_text: str | None = None,
        cookies: list[dict[str, Any]] | None = None,
        local_storage: dict[str, str] | None = None,
    ) -> None:
        if url is not None:
            self.goto(url)
        if title is not None:
            self._title = title
        if page_text is not None:
            self._page_text = page_text
        if cookies is not None:
            self._cookies = list(cookies)
        if local_storage is not None:
            self._local_storage = dict(local_storage)

    def emit_network(self, record: NetworkRecord) -> None:
        for cb in self._network_callbacks:
            cb(record)

    def emit_console_error(self, message: str) -> None:
        for cb in self._console_callbacks:
            cb(message)

    def emit_page_error(self, message: str) -> None:
        for cb in self._page_error_callbacks:
            cb(message)


@pytest.fixture
def sample_png() -> bytes:
    """Provide valid sample PNG bytes for grounding & reporter tests."""
    return make_png_bytes()


@pytest.fixture
def sample_snapshot(sample_png: bytes) -> PageSnapshot:
    """Provide a realistic grounded PageSnapshot with Set-of-Mark elements."""
    encoded = PageSnapshot.encode_png(sample_png)
    return PageSnapshot(
        url="https://app.example.com/login",
        title="Example Login",
        viewport_width=160,
        viewport_height=100,
        marks=default_element_marks(),
        text_excerpt="Sign in to your account",
        screenshot_b64=encoded,
        annotated_screenshot_b64=encoded,
    )


@pytest.fixture
def fake_driver() -> FakeBrowserDriver:
    """Provide a fresh FakeBrowserDriver for offline tests."""
    return FakeBrowserDriver()


def is_browser_required() -> bool:
    """Return True when CI enforces that ``@pytest.mark.browser`` tests must not skip."""
    return os.environ.get("REINWRIGHT_REQUIRE_BROWSER", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )


def skip_or_fail_if_browser_required(reason: str) -> NoReturn:
    """Fail instead of skipping when ``REINWRIGHT_REQUIRE_BROWSER=1`` is active."""
    if is_browser_required():
        pytest.fail(f"REINWRIGHT_REQUIRE_BROWSER=1: {reason}")
    pytest.skip(reason)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[Any]) -> Any:
    """Fail-fast in CI if any ``@pytest.mark.browser`` test silently skips."""
    outcome = yield
    rep = outcome.get_result()
    if (
        is_browser_required()
        and rep.skipped
        and item.get_closest_marker("browser") is not None
        and rep.when in ("setup", "call")
    ):
        if isinstance(rep.longrepr, tuple) and len(rep.longrepr) >= 3:
            reason = str(rep.longrepr[2])
        else:
            reason = str(rep.longrepr or "skipped")
        rep.outcome = "failed"
        rep.longrepr = (
            f"REINWRIGHT_REQUIRE_BROWSER=1 forbids skipping @pytest.mark.browser test "
            f"{item.nodeid!r} during {rep.when}: {reason}"
        )
