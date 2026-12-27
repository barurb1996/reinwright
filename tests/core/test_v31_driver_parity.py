"""v3.1 PlaywrightDriver <-> AsyncPlaywrightDriver & AsyncPlaywrightZeroTrustBridge parity tests."""

from __future__ import annotations

import asyncio
import inspect
from typing import Any

import pytest

from reinwright.core.async_driver import AsyncPlaywrightDriver
from reinwright.core.driver import PlaywrightDriver
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.async_playwright_bridge import AsyncPlaywrightZeroTrustBridge
from reinwright.types import (
    ActionType,
    AgentAction,
    BoundingBox,
    ElementMark,
    NetworkRecord,
)


class _DummyMouse:
    def __init__(self) -> None:
        self.events: list[tuple[Any, ...]] = []

    def click(self, x: float, y: float, **kw: Any) -> None:
        self.events.append(("click", x, y, kw))

    def move(self, x: float, y: float, **kw: Any) -> None:
        self.events.append(("move", x, y, kw))

    def down(self) -> None:
        self.events.append(("down",))

    def up(self) -> None:
        self.events.append(("up",))

    def wheel(self, dx: int, dy: int) -> None:
        self.events.append(("wheel", dx, dy))


class _DummyKeyboard:
    def __init__(self) -> None:
        self.events: list[tuple[Any, ...]] = []

    def press(self, key: str) -> None:
        self.events.append(("press", key))

    def type(self, text: str, **kw: Any) -> None:
        self.events.append(("type", text))


class _DummyPage:
    def __init__(self) -> None:
        self.url = "https://app.example.test/home"
        self.viewport_size = {"width": 1280, "height": 720}
        self.mouse = _DummyMouse()
        self.keyboard = _DummyKeyboard()
        self.listeners: dict[str, list[Any]] = {}

    def on(self, event: str, handler: Any) -> None:
        self.listeners.setdefault(event, []).append(handler)

    def once(self, event: str, handler: Any) -> None:
        self.listeners.setdefault(f"once:{event}", []).append(handler)

    def remove_listener(self, event: str, handler: Any) -> None:
        if event in self.listeners and handler in self.listeners[event]:
            self.listeners[event].remove(handler)

    def emit(self, event: str, payload: Any) -> None:
        for fn in list(self.listeners.get(event, [])):
            fn(payload)

    def goto(self, url: str, **kw: Any) -> None:
        self.url = url

    def wait_for_timeout(self, ms: int) -> None:
        pass


class _FakeResponse:
    def __init__(self, url: str, status: int, content_type: str, body: str) -> None:
        self.url = url
        self.status = status
        self.headers = {"content-type": content_type}
        self._body = body
        self.request = type(
            "_Req",
            (),
            {"url": url, "method": "GET", "headers": {}, "post_data": None, "resource_type": "fetch"},
        )()

    async def text(self) -> str:
        await asyncio.sleep(0)
        return self._body


def test_sync_and_async_playwright_drivers_share_base_and_method_signatures() -> None:
    """PlaywrightDriver and AsyncPlaywrightDriver must share a common observer/driver base and signatures."""
    shared_bases = (set(PlaywrightDriver.__mro__) & set(AsyncPlaywrightDriver.__mro__)) - {object}
    assert shared_bases, "PlaywrightDriver and AsyncPlaywrightDriver must share a common base class"

    for method_name in (
        "goto",
        "snapshot",
        "current_url",
        "title",
        "page_text",
        "cookies",
        "local_storage",
        "execute_action",
        "mock_route",
        "clear_routes",
        "attach_observer",
        "detach_observer",
        "detach_listeners",
        "start_tracing",
        "stop_tracing",
    ):
        s_params = list(inspect.signature(getattr(PlaywrightDriver, method_name)).parameters)
        a_params = list(inspect.signature(getattr(AsyncPlaywrightDriver, method_name)).parameters)
        assert s_params == a_params, f"{method_name} drifted: sync={s_params} vs async={a_params}"


@pytest.mark.asyncio
async def test_sync_and_async_driver_action_parity_and_bridge_shared_body_capture() -> None:
    """Sync and async drivers execute identical action semantics; async driver and bridge share body capture."""
    mark = ElementMark(
        mark_id=1,
        tag="button",
        text="Go",
        bbox=BoundingBox(x=10, y=20, width=80, height=30),
    )
    sync_page = _DummyPage()
    async_page = _DummyPage()
    s_drv = PlaywrightDriver(sync_page, include_screenshots=False)
    a_drv = AsyncPlaywrightDriver(async_page, include_screenshots=False)

    click_action = AgentAction(action=ActionType.CLICK, mark_id=1, reason="click go")
    s_out = s_drv.execute_action(click_action, [mark])
    a_out = await a_drv.execute_action(click_action, [mark])
    assert s_out.success is True and a_out.success is True
    assert sync_page.mouse.events == async_page.mouse.events

    # Upload guardrail blocks identically without allowed_upload_dirs
    upload_action = AgentAction(action=ActionType.UPLOAD_FILE, file_paths=["/etc/passwd"], reason="upload")
    s_up = s_drv.execute_action(upload_action, [mark])
    a_up = await a_drv.execute_action(upload_action, [mark])
    assert s_up.success is False and a_up.success is False
    assert "allowed_upload_dirs" in (s_up.error or "")
    assert "allowed_upload_dirs" in (a_up.error or "")

    # AsyncPlaywrightDriver and AsyncPlaywrightZeroTrustBridge both capture 500 text/html body via shared queue
    drv_records: list[NetworkRecord] = []
    a_drv.attach_observer(on_network=drv_records.append)
    resp = _FakeResponse("https://app.example.test/boom", 500, "text/html", "<h1>Error sk-proj-1234567890abcdef123456</h1>")
    async_page.emit("response", resp)
    await a_drv.adrain()
    assert len(drv_records) == 1
    assert drv_records[0].response_body is not None
    assert "sk-proj-1234567890abcdef123456" not in str(drv_records[0].response_body)

    bridge_page = _DummyPage()
    harness = AssertionHarness()
    bridge = AsyncPlaywrightZeroTrustBridge(bridge_page, harness)
    bridge_page.emit("response", resp)
    await bridge.adrain()
    assert len(harness._network_records) == 1
    assert harness._network_records[0].response_body is not None
    assert "sk-proj-1234567890abcdef123456" not in str(harness._network_records[0].response_body)
    await bridge.aclose()
