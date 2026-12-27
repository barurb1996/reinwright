"""Offline unit tests + optional real Chromium test for AsyncPlaywrightDriver & AsyncAIDriver."""

from __future__ import annotations

import asyncio
import json
import warnings
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from reinwright.core import AsyncAIDriver, AsyncPlaywrightDriver, extract_page_snapshot_async
from reinwright.core.providers import MockProvider
from reinwright.core.replay_cache import ReplayCacheStore
from reinwright.exceptions import (
    ActionExecutionError,
    AIOracleForbiddenError,
    GoalTimeoutError,
    MaxStepsExceededError,
    ReplayCacheError,
    SensorValidationError,
)
from reinwright.protocols import (
    AsyncBrowserDriver,
    AsyncRouteMockableDriver,
    LLMProvider,
)
from reinwright.types import (
    ActionType,
    AgentAction,
    AgentConfig,
    BoundingBox,
    CacheMode,
    ElementMark,
    ExtractionRecord,
    GoalResult,
    MockRouteConfig,
    NetworkRecord,
    OracleGuardEvent,
    PageSnapshot,
    StepRecord,
    TokenUsage,
    WebSocketMessageRecord,
)
from tests.conftest import make_png_bytes, skip_or_fail_if_browser_required

# ---------------------------------------------------------------------------
# Offline Async Playwright Page test doubles
# ---------------------------------------------------------------------------


class _FakeAsyncMouse:
    def __init__(self) -> None:
        self.events: list[tuple[Any, ...]] = []

    async def move(self, x: float, y: float, **kwargs: Any) -> None:
        self.events.append(("move", x, y, kwargs) if kwargs else ("move", x, y))

    async def click(self, x: float, y: float, *, button: str = "left") -> None:
        self.events.append(("click", x, y, button))

    async def dblclick(self, x: float, y: float) -> None:
        self.events.append(("dblclick", x, y))

    async def down(self) -> None:
        self.events.append(("down",))

    async def up(self) -> None:
        self.events.append(("up",))

    async def wheel(self, dx: float, dy: float) -> None:
        self.events.append(("wheel", dx, dy))


class _FakeAsyncKeyboard:
    def __init__(self) -> None:
        self.events: list[tuple[Any, ...]] = []

    async def press(self, key: str) -> None:
        self.events.append(("press", key))

    async def type(self, text: str, *, delay: int = 0) -> None:
        self.events.append(("type", text, delay))


class _FakeAsyncTouchscreen:
    def __init__(self) -> None:
        self.taps: list[tuple[float, float]] = []

    async def tap(self, x: float, y: float) -> None:
        self.taps.append((x, y))


class _FakeAsyncLocator:
    def __init__(
        self,
        selector: str,
        page: _FakeAsyncPage,
        *,
        boxes: list[dict[str, float]] | None = None,
        index: int = 0,
    ) -> None:
        self.selector = selector
        self._page = page
        self._boxes = boxes
        self._index = index

    @property
    def first(self) -> _FakeAsyncLocator:
        return _FakeAsyncLocator(self.selector, self._page, boxes=self._boxes, index=0)

    def nth(self, idx: int) -> _FakeAsyncLocator:
        return _FakeAsyncLocator(self.selector, self._page, boxes=self._boxes, index=idx)

    async def count(self) -> int:
        if self._boxes is not None:
            return len(self._boxes)
        return 1

    async def bounding_box(self) -> dict[str, float] | None:
        if self._boxes is not None and 0 <= self._index < len(self._boxes):
            return dict(self._boxes[self._index])
        return None

    async def click(self, *, button: str = "left", timeout: int | None = None) -> None:
        self._page.locator_events.append(("click", self.selector, self._index, button))

    async def dblclick(self, *, timeout: int | None = None) -> None:
        self._page.locator_events.append(("dblclick", self.selector, self._index))

    async def fill(self, text: str, *, timeout: int | None = None) -> None:
        self._page.locator_events.append(("fill", self.selector, text))

    async def press_sequentially(
        self, text: str, *, delay: int = 0, timeout: int | None = None
    ) -> None:
        self._page.locator_events.append(("press_sequentially", self.selector, text))

    async def press(self, key: str, *, timeout: int | None = None) -> None:
        self._page.locator_events.append(("press", self.selector, key))

    async def hover(self, *, timeout: int | None = None) -> None:
        self._page.locator_events.append(("hover", self.selector))

    async def select_option(
        self,
        *,
        label: str | None = None,
        value: str | None = None,
        timeout: int | None = None,
    ) -> None:
        if label is not None and label in self._page.fail_select_labels:
            raise TimeoutError(f"No label {label!r}")
        self._page.locator_events.append(("select_option", self.selector, label, value))

    async def set_input_files(self, files: list[str]) -> None:
        self._page.locator_events.append(("upload", self.selector, list(files)))


class _FakeAsyncTracing:
    def __init__(self) -> None:
        self.started = 0
        self.stopped: list[str | None] = []

    async def start(
        self, *, screenshots: bool = True, snapshots: bool = True, sources: bool = False
    ) -> None:
        self.started += 1

    async def stop(self, *, path: str | None = None) -> None:
        self.stopped.append(path)
        if path is not None:
            Path(path).write_bytes(b"fake-zip-trace")


class _FakeAsyncContext:
    def __init__(self, pages: list[Any] | None = None) -> None:
        self.pages: list[Any] = list(pages or [])
        self.tracing = _FakeAsyncTracing()
        self._cookies: list[dict[str, Any]] = [{"name": "sid", "value": "abc", "secure": True}]
        self.closed = False

    async def cookies(self) -> list[dict[str, Any]]:
        return list(self._cookies)

    async def close(self) -> None:
        self.closed = True


class _FakeAsyncFrameElement:
    def __init__(self, x: float, y: float, el_id: str = "embed-frame") -> None:
        self._x = x
        self._y = y
        self._id = el_id

    async def bounding_box(self) -> dict[str, float]:
        return {"x": self._x, "y": self._y, "width": 300.0, "height": 200.0}

    async def get_attribute(self, attr: str) -> str | None:
        if attr == "id":
            return self._id
        return None


class _FakeAsyncChildFrame:
    def __init__(self, parent: Any, *, name: str = "widget", offset: tuple[float, float] = (50.0, 80.0)) -> None:
        self.name = name
        self.url = "https://app.example.test/widget"
        self.parent_frame = parent
        self._offset = offset

    async def frame_element(self) -> _FakeAsyncFrameElement:
        return _FakeAsyncFrameElement(self._offset[0], self._offset[1])

    async def evaluate(self, script: str, arg: Any = None) -> dict[str, Any]:
        return {
            "viewportWidth": 300,
            "viewportHeight": 200,
            "textExcerpt": "Widget Frame Content",
            "elements": [
                {
                    "tag": "button",
                    "text": "Inside Frame",
                    "selector": "#inside-btn",
                    "bbox": {"x": 10.0, "y": 20.0, "width": 80.0, "height": 30.0},
                }
            ],
        }


class _FakeAsyncDialog:
    def __init__(self) -> None:
        self.accepted_with: list[str | None] = []
        self.dismissed = 0

    async def accept(self, prompt_text: str | None = None) -> None:
        self.accepted_with.append(prompt_text)

    async def dismiss(self) -> None:
        self.dismissed += 1


class _FakeAsyncRequest:
    def __init__(
        self,
        url: str,
        method: str = "GET",
        *,
        headers: dict[str, str] | None = None,
        post_data: str | None = None,
        failure: str | None = None,
    ) -> None:
        self.url = url
        self.method = method
        self.resource_type = "fetch"
        self.headers = dict(headers or {})
        self.post_data = post_data
        self.failure = failure


class _FakeAsyncResponse:
    def __init__(
        self,
        request: _FakeAsyncRequest,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
        body: str = '{"ok": true}',
        is_open: bool = False,
    ) -> None:
        self.request = request
        self.url = request.url
        self.status = status
        self.headers = dict(headers or {"content-type": "application/json"})
        self._body = body
        self.is_open = is_open
        self.text_calls = 0

    async def text(self) -> str:
        self.text_calls += 1
        await asyncio.sleep(0)
        return self._body


class _FakeAsyncRoute:
    def __init__(self, request: _FakeAsyncRequest) -> None:
        self.request = request
        self.aborted = False
        self.fell_back = False
        self.fulfilled: dict[str, Any] | None = None

    async def abort(self) -> None:
        self.aborted = True

    async def fallback(self) -> None:
        self.fell_back = True

    async def fulfill(self, **kwargs: Any) -> None:
        self.fulfilled = dict(kwargs)


class _FakeAsyncWebSocket:
    def __init__(self, url: str) -> None:
        self.url = url
        self._handlers: dict[str, list[Callable[[Any], None]]] = {}

    def on(self, event: str, handler: Callable[[Any], None]) -> None:
        self._handlers.setdefault(event, []).append(handler)

    def remove_listener(self, event: str, handler: Callable[[Any], None]) -> None:
        if event in self._handlers:
            self._handlers[event] = [h for h in self._handlers[event] if h != handler]

    def emit(self, event: str, payload: Any) -> None:
        for h in list(self._handlers.get(event, [])):
            h(payload)


class _FakeAsyncPage:
    def __init__(
        self,
        *,
        url: str = "https://app.example.test/dashboard",
        title: str = "Dashboard",
        body_text: str = "Total: $42.50\nWelcome Ada",
        elements: list[dict[str, Any]] | None = None,
        with_child_frame: bool = False,
    ) -> None:
        self.url = url
        self._title = title
        self._body_text = body_text
        self.viewport_size = {"width": 1280, "height": 720}
        self._elements = elements or [
            {
                "tag": "button",
                "text": "Continue",
                "selector": "#continue",
                "bbox": {"x": 100.0, "y": 200.0, "width": 120.0, "height": 40.0},
            }
        ]
        self.context = _FakeAsyncContext(pages=[self])
        self.main_frame: Any = self
        self.frames: list[Any] = [self]
        if with_child_frame:
            self.frames.append(_FakeAsyncChildFrame(self))
        self.mouse = _FakeAsyncMouse()
        self.keyboard = _FakeAsyncKeyboard()
        self.touchscreen = _FakeAsyncTouchscreen()
        self.locator_events: list[tuple[Any, ...]] = []
        self.locator_boxes: dict[str, list[dict[str, float]]] = {}
        self.fail_select_labels: set[str] = set()
        self.listeners: dict[str, list[Callable[..., Any]]] = {}
        self.once_listeners: dict[str, list[Callable[..., Any]]] = {}
        self.routes: list[tuple[Any, Any]] = []
        self.navigated: list[str] = []
        self.waits: list[int] = []
        self.went_back = 0
        self.brought_to_front = 0
        self.closed = False
        self._local_storage = {"theme": "dark"}

    async def goto(self, url: str, **_kwargs: Any) -> None:
        self.url = url
        self.navigated.append(url)

    async def title(self) -> str:
        return self._title

    async def screenshot(self, *, type: str = "png") -> bytes:
        return make_png_bytes(width=320, height=240)

    async def evaluate(self, script: str, arg: Any = None) -> Any:
        if isinstance(arg, dict) and "maxElements" in arg:
            return {
                "viewportWidth": 1280,
                "viewportHeight": 720,
                "textExcerpt": self._body_text,
                "elements": list(self._elements),
            }
        if "window.localStorage" in script:
            return dict(self._local_storage)
        if "document.body.innerText" in script:
            return self._body_text
        if "deepestElementFromPoint" in script:
            return {"ok": True}
        return True

    async def wait_for_timeout(self, ms: int) -> None:
        self.waits.append(ms)

    async def wait_for_load_state(self, state: str = "domcontentloaded", *, timeout: int = 1000) -> None:
        return None

    async def go_back(self, **_kwargs: Any) -> None:
        self.went_back += 1

    async def bring_to_front(self) -> None:
        self.brought_to_front += 1

    async def close(self) -> None:
        self.closed = True

    def locator(self, selector: str) -> _FakeAsyncLocator:
        return _FakeAsyncLocator(selector, self, boxes=self.locator_boxes.get(selector))

    def on(self, event: str, handler: Callable[..., Any]) -> None:
        self.listeners.setdefault(event, []).append(handler)

    def once(self, event: str, handler: Callable[..., Any]) -> None:
        self.once_listeners.setdefault(event, []).append(handler)

    def remove_listener(self, event: str, handler: Callable[..., Any]) -> None:
        if event in self.listeners:
            self.listeners[event] = [h for h in self.listeners[event] if h != handler]
        if event in self.once_listeners:
            self.once_listeners[event] = [h for h in self.once_listeners[event] if h != handler]

    def emit(self, event: str, *args: Any) -> None:
        for h in list(self.listeners.get(event, [])):
            h(*args)
        for h in self.once_listeners.pop(event, []):
            h(*args)

    async def route(self, pattern: Any, handler: Any) -> None:
        self.routes.append((pattern, handler))

    async def unroute(self, pattern: Any, handler: Any = None) -> None:
        self.routes = [
            (p, h)
            for (p, h) in self.routes
            if not (p == pattern and (handler is None or h is handler))
        ]


# ---------------------------------------------------------------------------
# Tests: Zero-Trust Separation & Protocols
# ---------------------------------------------------------------------------


class TestAsyncZeroTrustAndProtocols:
    def test_zero_trust_no_forbidden_oracle_methods(self) -> None:
        forbidden = (
            "assert_that",
            "verify",
            "ai_assert",
            "judge",
            "check_that",
            "assert_page",
            "llm_judge",
        )
        for cls in (AsyncAIDriver, AsyncPlaywrightDriver):
            for name in forbidden:
                assert not hasattr(cls, name), f"{cls.__name__} must not expose {name!r}"

    def test_runtime_protocols_and_lazy_driver_lifecycle(self) -> None:
        lazy_driver = AsyncPlaywrightDriver.lazy(device="iPhone 15", headless=True)
        assert isinstance(lazy_driver, AsyncBrowserDriver)
        assert isinstance(lazy_driver, AsyncRouteMockableDriver)
        assert lazy_driver.started is False
        assert lazy_driver.page is None
        assert lazy_driver.device_profile is not None
        assert lazy_driver.device_profile.name == "iPhone 15"

        # Registering observer BEFORE start queues listener attachment safely
        seen_console: list[str] = []
        lazy_driver.attach_observer(on_console_error=seen_console.append)
        assert lazy_driver._listeners_requested is True

        # Closing an unstarted lazy driver is a fast no-op without launching Playwright
        asyncio.run(lazy_driver.aclose())
        assert lazy_driver.closed is True


# ---------------------------------------------------------------------------
# Tests: Async Grounding & AsyncPlaywrightDriver
# ---------------------------------------------------------------------------


class TestAsyncPlaywrightDriverOffline:
    def test_extract_page_snapshot_async_with_iframe_offsets_and_som(self) -> None:
        page = _FakeAsyncPage(with_child_frame=True)
        snap = asyncio.run(
            extract_page_snapshot_async(page, annotate_som=True, include_screenshot=True)
        )
        assert snap.url == "https://app.example.test/dashboard"
        assert snap.title == "Dashboard"
        assert len(snap.marks) == 2
        assert snap.marks[0].selector == "#continue"
        # Child frame element bbox shifted by (50, 80)
        assert snap.marks[1].frame_path == ["widget"]
        assert snap.marks[1].bbox.x == pytest.approx(60.0)
        assert snap.marks[1].bbox.y == pytest.approx(100.0)
        assert "[iframe: widget]" in snap.text_excerpt
        assert snap.screenshot_b64 is not None
        assert snap.annotated_screenshot_b64 is not None

    def test_all_async_actions_locator_first_and_guardrails(self, tmp_path: Path) -> None:
        page = _FakeAsyncPage()
        page2 = _FakeAsyncPage(url="https://app.example.test/tab2")
        page.context.pages.append(page2)
        upload_file = tmp_path / "doc.txt"
        upload_file.write_text("hello", encoding="utf-8")

        marks = [
            ElementMark(
                mark_id=1,
                tag="button",
                text="Continue",
                selector="#continue",
                bbox=BoundingBox(x=100, y=200, width=120, height=40),
            ),
            ElementMark(
                mark_id=2,
                tag="input",
                selector="#email",
                bbox=BoundingBox(x=100, y=100, width=200, height=32),
            ),
            ElementMark(
                mark_id=3,
                tag="select",
                selector="#country",
                bbox=BoundingBox(x=100, y=150, width=200, height=32),
            ),
            ElementMark(
                mark_id=4,
                tag="button",
                text="Disabled",
                selector="#disabled",
                disabled=True,
                bbox=BoundingBox(x=10, y=10, width=80, height=30),
            ),
            ElementMark(
                mark_id=5,
                tag="button",
                text="Second",
                selector=".multi-btn",
                bbox=BoundingBox(x=400, y=200, width=100, height=40),
            ),
        ]
        # Disambiguate multi-match locator by bbox (index 1 is at x=400, y=200)
        page.locator_boxes[".multi-btn"] = [
            {"x": 10.0, "y": 10.0, "width": 100.0, "height": 40.0},
            {"x": 400.0, "y": 200.0, "width": 100.0, "height": 40.0},
        ]
        page.fail_select_labels.add("US")

        driver = AsyncPlaywrightDriver(
            page,
            include_screenshots=False,
            allowed_upload_dirs=[tmp_path],
            allowed_navigate_domains=["example.test"],
        )

        async def _run() -> None:
            assert await driver.title() == "Dashboard"
            assert "Welcome Ada" in await driver.page_text()
            assert (await driver.cookies())[0]["name"] == "sid"
            assert await driver.local_storage() == {"theme": "dark"}

            # Locator-first click + bbox disambiguation
            r1 = await driver.execute_action(AgentAction(action=ActionType.CLICK, mark_id=5), marks)
            assert r1.success is True
            assert ("click", ".multi-btn", 1, "left") in page.locator_events

            # Disabled element blocked
            r_dis = await driver.execute_action(
                AgentAction(action=ActionType.CLICK, mark_id=4), marks
            )
            assert r_dis.success is False
            assert "disabled" in (r_dis.error or "").lower()

            # Fill, type, select (label fallback -> value), hover, dblclick, right-click, press
            assert (
                await driver.execute_action(
                    AgentAction(action=ActionType.FILL, mark_id=2, text="a@b.c"), marks
                )
            ).success
            assert (
                await driver.execute_action(
                    AgentAction(action=ActionType.TYPE, mark_id=2, text="hi"), marks
                )
            ).success
            assert (
                await driver.execute_action(
                    AgentAction(action=ActionType.SELECT, mark_id=3, text="US"), marks
                )
            ).success
            assert ("select_option", "#country", None, "US") in page.locator_events
            assert (
                await driver.execute_action(AgentAction(action=ActionType.HOVER, mark_id=1), marks)
            ).success
            assert (
                await driver.execute_action(
                    AgentAction(action=ActionType.DOUBLE_CLICK, mark_id=1), marks
                )
            ).success
            assert (
                await driver.execute_action(
                    AgentAction(action=ActionType.RIGHT_CLICK, mark_id=1), marks
                )
            ).success
            assert (
                await driver.execute_action(
                    AgentAction(action=ActionType.PRESS, mark_id=2, key="Enter"), marks
                )
            ).success

            # Scroll, wait, drag, swipe, tap, long_press, pinch, hide_keyboard, press_back, background_app
            assert (
                await driver.execute_action(
                    AgentAction(action=ActionType.SCROLL, direction="down", amount=300), marks
                )
            ).success
            assert (
                await driver.execute_action(
                    AgentAction(action=ActionType.WAIT, duration_ms=10), marks
                )
            ).success
            assert (
                await driver.execute_action(
                    AgentAction(action=ActionType.DRAG_AND_DROP, mark_id=1, target_mark_id=2), marks
                )
            ).success
            assert (
                await driver.execute_action(
                    AgentAction(action=ActionType.SWIPE, direction="up", amount=150), marks
                )
            ).success
            assert (
                await driver.execute_action(AgentAction(action=ActionType.TAP, mark_id=1), marks)
            ).success
            assert (
                await driver.execute_action(
                    AgentAction(action=ActionType.LONG_PRESS, mark_id=1, duration_ms=50), marks
                )
            ).success
            assert (
                await driver.execute_action(
                    AgentAction(action=ActionType.PINCH, direction="in"), marks
                )
            ).success
            assert (
                await driver.execute_action(AgentAction(action=ActionType.HIDE_KEYBOARD), marks)
            ).success
            assert (
                await driver.execute_action(AgentAction(action=ActionType.PRESS_BACK), marks)
            ).success
            assert (
                await driver.execute_action(
                    AgentAction(action=ActionType.BACKGROUND_APP, duration_ms=5), marks
                )
            ).success

            # Navigate allowed vs blocked
            ok_nav = await driver.execute_action(
                AgentAction(action=ActionType.NAVIGATE, url="https://app.example.test/next"), marks
            )
            assert ok_nav.success is True
            bad_nav = await driver.execute_action(
                AgentAction(action=ActionType.NAVIGATE, url="https://evil.invalid/steal"), marks
            )
            assert bad_nav.success is False

            # Upload allowed vs path traversal blocked
            ok_up = await driver.execute_action(
                AgentAction(
                    action=ActionType.UPLOAD_FILE, mark_id=2, file_paths=[str(upload_file)]
                ),
                marks,
            )
            assert ok_up.success is True
            bad_up = await driver.execute_action(
                AgentAction(
                    action=ActionType.UPLOAD_FILE, mark_id=2, file_paths=["/etc/passwd"]
                ),
                marks,
            )
            assert bad_up.success is False

            # Dialog handler awaits async dialog.accept without unawaited coroutine warning
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                r_dlg = await driver.execute_action(
                    AgentAction(
                        action=ActionType.HANDLE_DIALOG,
                        dialog_action="accept",
                        dialog_prompt_text="confirmed",
                    ),
                    marks,
                )
                assert r_dlg.success is True
                dlg = _FakeAsyncDialog()
                page.emit("dialog", dlg)
                await driver.adrain()
                assert dlg.accepted_with == ["confirmed"]
                assert not [
                    w for w in caught if issubclass(w.category, RuntimeWarning)
                ]

            # Switch tab
            r_tab = await driver.execute_action(
                AgentAction(action=ActionType.SWITCH_TAB, tab_index=1), marks
            )
            assert r_tab.success is True
            assert driver.page is page2
            assert page2.brought_to_front == 1

            # Tracing
            assert await driver.start_tracing() is True
            trace_out = tmp_path / "trace.zip"
            saved = await driver.stop_tracing(trace_out)
            assert saved == trace_out and trace_out.exists()

            await driver.aclose()

        asyncio.run(_run())

    def test_async_observers_redaction_sse_ws_mock_route_and_clean_drain(self) -> None:
        page = _FakeAsyncPage()
        driver = AsyncPlaywrightDriver(page, include_screenshots=False)

        net_records: list[NetworkRecord] = []
        console_errors: list[str] = []
        page_errors: list[str] = []
        ws_messages: list[WebSocketMessageRecord] = []

        driver.attach_observer(
            on_network=net_records.append,
            on_console_error=console_errors.append,
            on_page_error=page_errors.append,
            on_ws_message=ws_messages.append,
        )

        async def _run() -> None:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")

                # 1. GraphQL + secret redaction + async response.text() body task
                gql_req = _FakeAsyncRequest(
                    "https://api.example.test/graphql?api_key=sk-secret-url-999999",
                    method="POST",
                    headers={
                        "authorization": "Bearer top-secret-token-12345",
                        "content-type": "application/json",
                    },
                    post_data=json.dumps(
                        {
                            "query": "query GetOrder { order { id } }",
                            "variables": {"password": "my-secret-password"},
                        }
                    ),
                )
                gql_resp = _FakeAsyncResponse(
                    gql_req,
                    status=200,
                    headers={"content-type": "application/json", "set-cookie": "session=secret"},
                    body=json.dumps({"data": {"order": {"id": 7}}, "api_key": "sk-live-secret99999999"}),
                )
                page.emit("request", gql_req)
                page.emit("response", gql_resp)
                await driver.adrain()

                assert len(net_records) == 1
                rec = net_records[0]
                assert rec.graphql_operation == "GetOrder"
                assert "sk-secret-url-999999" not in rec.url
                assert rec.request_headers["authorization"] == "[REDACTED]"
                assert rec.response_headers["set-cookie"] == "[REDACTED]"
                assert rec.request_body["variables"]["password"] == "[REDACTED]"
                assert rec.response_body["api_key"] == "[REDACTED]"
                # Unredacted raw snapshot preserved strictly in-memory
                assert rec.unredacted_record().response_body["api_key"] == "sk-live-secret99999999"

                # 2. Open SSE deferred to requestfinished
                sse_req = _FakeAsyncRequest("https://api.example.test/stream")
                sse_resp = _FakeAsyncResponse(
                    sse_req,
                    status=200,
                    headers={"content-type": "text/event-stream"},
                    body='event: update\ndata: {"step": 1, "token": "secret-tok-123"}\n\n',
                    is_open=True,
                )
                page.emit("response", sse_resp)
                assert sse_resp.text_calls == 0
                sse_resp.is_open = False
                page.emit("requestfinished", sse_req)
                await driver.adrain()
                assert sse_resp.text_calls == 1
                assert any(m.event_type == "update" and m.payload["step"] == 1 for m in ws_messages)
                assert ws_messages[-1].payload["token"] == "[REDACTED]"

                # 3. WebSocket + Console + PageError + Failed Request
                ws = _FakeAsyncWebSocket("wss://api.example.test/ws?token=ws-secret-123")
                page.emit("websocket", ws)
                ws.emit("framereceived", '{"msg":"hello","secret":"s123"}')
                assert any(m.event_type == "websocket" for m in ws_messages)
                ws_rec = [m for m in ws_messages if m.event_type == "websocket"][0]
                assert "ws-secret-123" not in ws_rec.url
                assert ws_rec.payload["secret"] == "[REDACTED]"

                page.emit(
                    "console",
                    type("Msg", (), {"type": "error", "text": "Boom Bearer tok-secret-9999"})(),
                )
                page.emit("pageerror", RuntimeError("Unhandled sk-live-1234567890abcdef"))
                assert len(console_errors) == 1 and "tok-secret-9999" not in console_errors[0]
                assert len(page_errors) == 1 and "sk-live-1234567890abcdef" not in page_errors[0]

                fail_req = _FakeAsyncRequest(
                    "https://api.example.test/fail?token=abc123",
                    failure="net::ERR_FAILED",
                )
                page.emit("requestfailed", fail_req)
                assert net_records[-1].failed is True
                assert "abc123" not in net_records[-1].url

                # 4. Async mock_route + clear_routes
                await driver.mock_route(
                    MockRouteConfig(
                        url_pattern="/api/mocked",
                        method="POST",
                        status=201,
                        json_body={"created": True, "api_key": "sk-mock-secret-999"},
                    )
                )
                assert len(page.routes) == 1
                _pat, route_handler = page.routes[0]
                fake_route = _FakeAsyncRoute(
                    _FakeAsyncRequest("https://app.example.test/api/mocked", method="POST")
                )
                await route_handler(fake_route)
                assert fake_route.fulfilled is not None
                assert fake_route.fulfilled["status"] == 201
                assert net_records[-1].source == "mock"
                assert net_records[-1].response_body["api_key"] == "[REDACTED]"

                await driver.clear_routes()
                assert page.routes == []

                await driver.aclose()
                assert not any(page.listeners.values())
                assert not [
                    w for w in caught if issubclass(w.category, RuntimeWarning)
                ]

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# Tests: AsyncAIDriver (Oracle Guard, Replay/Heal Cache, Sync Fallback, Hooks)
# ---------------------------------------------------------------------------


class _SyncOnlyProvider:
    """Custom provider implementing only sync LLMProvider (no async methods)."""

    def __init__(self, actions: Sequence[AgentAction], extractions: Sequence[Any] = ()) -> None:
        self._actions = list(actions)
        self._extractions = list(extractions)
        self.decide_calls = 0
        self.extract_calls = 0

    @property
    def name(self) -> str:
        return "sync-only"

    def decide_action(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
    ) -> AgentAction:
        self.decide_calls += 1
        return self._actions.pop(0)

    def extract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool = True,
    ) -> Any:
        self.extract_calls += 1
        return self._extractions.pop(0)


class _RecordingHook:
    def __init__(self) -> None:
        self.goals_started: list[str] = []
        self.steps: list[StepRecord] = []
        self.goals_ended: list[GoalResult] = []
        self.extractions: list[ExtractionRecord] = []
        self.token_usages: list[TokenUsage] = []
        self.oracle_events: list[OracleGuardEvent] = []

    def on_goal_start(self, goal: str) -> None:
        self.goals_started.append(goal)

    def on_step_complete(self, step: StepRecord) -> None:
        self.steps.append(step)

    def on_goal_end(self, result: GoalResult) -> None:
        self.goals_ended.append(result)

    def on_extraction(self, record: ExtractionRecord) -> None:
        self.extractions.append(record)

    def on_token_usage(self, usage: TokenUsage) -> None:
        self.token_usages.append(usage)

    def record_oracle_violation(self, event: OracleGuardEvent) -> None:
        self.oracle_events.append(event)


class _PriceSummary(BaseModel):
    total: float


class TestAsyncAIDriver:
    def test_achieve_and_read_with_async_provider_and_hooks(self) -> None:
        page = _FakeAsyncPage()
        driver = AsyncPlaywrightDriver(page, include_screenshots=False)
        provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.CLICK, mark_id=1, reason="Click Continue"),
                AgentAction(action=ActionType.DONE, reason="Goal complete"),
            ],
            extractions=[{"total": 42.50}, {"value": 42}],
            token_usages=[
                TokenUsage(prompt_tokens=100, completion_tokens=20, cost_usd=0.002),
                TokenUsage(prompt_tokens=80, completion_tokens=10, cost_usd=0.001),
                TokenUsage(prompt_tokens=50, completion_tokens=10, cost_usd=0.0005),
            ],
        )
        hook = _RecordingHook()
        ai = AsyncAIDriver(
            driver,
            provider,
            config=AgentConfig(include_screenshots=False, step_delay_ms=0),
            hooks=[hook],
        )

        async def _run() -> None:
            await ai.goto("https://app.example.test/checkout")
            assert page.url == "https://app.example.test/checkout"

            result = await ai.achieve("Click Continue button")
            assert result.completed is True
            assert result.steps_taken == 2
            assert result.token_usage is not None
            assert result.token_usage.prompt_tokens == 180
            assert hook.goals_started == ["Click Continue button"]
            assert len(hook.steps) == 2
            assert len(hook.goals_ended) == 1

            summary = await ai.read("Extract the total price", _PriceSummary)
            assert summary.total == pytest.approx(42.50)
            count = await ai.read("Extract integer count", int)
            assert count == 42
            assert len(hook.extractions) == 2
            assert len(hook.token_usages) == 3

        asyncio.run(_run())

    def test_sync_only_provider_fallback_via_to_thread(self) -> None:
        page = _FakeAsyncPage()
        driver = AsyncPlaywrightDriver(page, include_screenshots=False)
        sync_provider = _SyncOnlyProvider(
            actions=[AgentAction(action=ActionType.DONE, reason="All set")],
            extractions=[{"total": 19.99}],
        )
        assert isinstance(sync_provider, LLMProvider)
        ai = AsyncAIDriver(
            driver,
            sync_provider,
            config=AgentConfig(include_screenshots=False, step_delay_ms=0),
        )

        async def _run() -> None:
            res = await ai.achieve("Complete checkout")
            assert res.completed is True
            assert sync_provider.decide_calls == 1
            data = await ai.read("Extract price", _PriceSummary)
            assert data.total == pytest.approx(19.99)
            assert sync_provider.extract_calls == 1

        asyncio.run(_run())

    def test_oracle_guard_enforced_before_llm_calls(self) -> None:
        page = _FakeAsyncPage()
        driver = AsyncPlaywrightDriver(page, include_screenshots=False)
        provider = MockProvider(
            actions=[AgentAction(action=ActionType.DONE, reason="done")],
            extractions=[{"value": True}],
        )
        hook = _RecordingHook()

        # Strict mode blocks BEFORE calling provider
        ai_strict = AsyncAIDriver(
            driver,
            provider,
            config=AgentConfig(oracle_guard_mode="strict", include_screenshots=False),
            hooks=[hook],
        )
        with pytest.raises(AIOracleForbiddenError):
            asyncio.run(ai_strict.achieve("Verify that the checkout succeeded"))
        assert len(provider.action_calls) == 0
        assert len(hook.oracle_events) == 1

        with pytest.raises(AIOracleForbiddenError):
            asyncio.run(ai_strict.read("Check if the order looks valid", bool))
        assert len(provider.extract_calls) == 0
        assert len(hook.oracle_events) == 2

        # Warn mode logs event and proceeds
        ai_warn = AsyncAIDriver(
            driver,
            provider,
            config=AgentConfig(oracle_guard_mode="warn", include_screenshots=False),
            hooks=[hook],
        )
        res = asyncio.run(ai_warn.achieve("Verify that the button is visible"))
        assert res.completed is True
        assert len(provider.action_calls) == 1
        assert len(hook.oracle_events) == 3

    def test_replay_and_heal_cache_modes_with_cache_key(self, tmp_path: Path) -> None:
        page = _FakeAsyncPage(body_text="Order Total: $42.50")
        driver = AsyncPlaywrightDriver(page, include_screenshots=False)
        store = ReplayCacheStore(tmp_path)

        # 1. RECORD
        rec_provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.CLICK, mark_id=1, reason="Click"),
                AgentAction(action=ActionType.DONE, reason="Done"),
            ],
            extractions=[{"total": 42.50}],
        )
        ai_record = AsyncAIDriver(
            driver,
            rec_provider,
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(tmp_path),
                include_screenshots=False,
                step_delay_ms=0,
            ),
            cache_store=store,
            test_name="test_async_cache",
        )

        async def _run() -> None:
            r1 = await ai_record.achieve("Click continue", cache_key="checkout-flow")
            assert r1.completed is True
            assert len(rec_provider.action_calls) == 2
            ext1 = await ai_record.read(
                "Extract order total", _PriceSummary, cache_key="order-total-read"
            )
            assert ext1.total == pytest.approx(42.50)
            assert len(rec_provider.extract_calls) == 1

            # 2. REPLAY (0 LLM calls!)
            replay_provider = MockProvider()
            ai_replay = AsyncAIDriver(
                driver,
                replay_provider,
                config=AgentConfig(
                    cache_mode=CacheMode.REPLAY,
                    cache_dir=str(tmp_path),
                    include_screenshots=False,
                    step_delay_ms=0,
                ),
                cache_store=store,
                test_name="test_async_cache",
            )
            r2 = await ai_replay.achieve("Click continue", cache_key="checkout-flow")
            assert r2.completed is True
            assert r2.cache_hits == 2
            assert len(replay_provider.action_calls) == 0

            # Live DOM/text changed to $99.75 -> cached recipe extracts LIVE value!
            page._body_text = "Order Total: $99.75"
            ext2 = await ai_replay.read(
                "Extract order total", _PriceSummary, cache_key="order-total-read"
            )
            assert ext2.total == pytest.approx(99.75)
            assert len(replay_provider.extract_calls) == 0

            # Replay miss raises ReplayCacheError
            with pytest.raises(ReplayCacheError):
                await ai_replay.achieve("Uncached goal", cache_key="missing-key")

            # 3. HEAL mode falls back to LLM on miss and caches result
            heal_provider = MockProvider(
                actions=[AgentAction(action=ActionType.DONE, reason="Healed")]
            )
            ai_heal = AsyncAIDriver(
                driver,
                heal_provider,
                config=AgentConfig(
                    cache_mode=CacheMode.HEAL,
                    cache_dir=str(tmp_path),
                    include_screenshots=False,
                    step_delay_ms=0,
                ),
                cache_store=store,
                test_name="test_async_cache",
            )
            r3 = await ai_heal.achieve("Healed goal", cache_key="heal-key")
            assert r3.completed is True
            assert r3.healed_steps == 1

        asyncio.run(_run())

    def test_bounds_fail_timeout_and_sensor_validation(self) -> None:
        page = _FakeAsyncPage()
        driver = AsyncPlaywrightDriver(page, include_screenshots=False)

        # MaxStepsExceededError
        ai_max = AsyncAIDriver(
            driver,
            MockProvider(
                actions=[
                    AgentAction(action=ActionType.CLICK, mark_id=1, reason="step1"),
                    AgentAction(action=ActionType.CLICK, mark_id=1, reason="step2"),
                ]
            ),
            config=AgentConfig(max_steps=1, include_screenshots=False, step_delay_ms=0),
        )
        with pytest.raises(MaxStepsExceededError):
            asyncio.run(ai_max.achieve("Keep clicking"))

        # ActionExecutionError on ActionType.FAIL
        ai_fail = AsyncAIDriver(
            driver,
            MockProvider(actions=[AgentAction(action=ActionType.FAIL, reason="Blocked")]),
            config=AgentConfig(include_screenshots=False, step_delay_ms=0),
        )
        with pytest.raises(ActionExecutionError, match="Blocked"):
            asyncio.run(ai_fail.achieve("Impossible goal"))

        # GoalTimeoutError
        ai_timeout = AsyncAIDriver(
            driver,
            MockProvider(actions=[AgentAction(action=ActionType.DONE, reason="done")]),
            config=AgentConfig(include_screenshots=False),
        )
        with pytest.raises(GoalTimeoutError):
            asyncio.run(ai_timeout.achieve("Slow goal", timeout_s=0.0))

        # SensorValidationError on bool passed for int
        ai_bad_read = AsyncAIDriver(
            driver,
            MockProvider(extractions=[{"value": True}]),
            config=AgentConfig(include_screenshots=False),
        )
        with pytest.raises(SensorValidationError):
            asyncio.run(ai_bad_read.read("Read count", int))


# ---------------------------------------------------------------------------
# Optional Real Chromium Browser Integration Test (@pytest.mark.browser)
# ---------------------------------------------------------------------------


@pytest.mark.browser
def test_async_playwright_driver_real_chromium_end_to_end() -> None:
    try:
        import playwright.async_api  # noqa: F401
    except Exception as exc:  # pragma: no cover
        skip_or_fail_if_browser_required(f"Playwright unavailable: {exc}")

    html = (
        "<!doctype html><html><head><title>Async Demo</title></head><body>"
        "<input id='name' placeholder='Name' />"
        "<button id='go' onclick=\"document.getElementById('out').textContent="
        "'Hi ' + document.getElementById('name').value; "
        "fetch('https://demo.reinwright.test/api/ping');\">Greet</button>"
        "<div id='out'></div>"
        "</body></html>"
    )

    async def _run() -> None:
        net_records: list[NetworkRecord] = []
        try:
            driver = await AsyncPlaywrightDriver.launch(headless=True)
        except Exception as exc:
            skip_or_fail_if_browser_required(f"Chromium unavailable: {exc}")
            return

        async with driver:
            driver.attach_observer(on_network=net_records.append)
            await driver.mock_route(
                MockRouteConfig(
                    url_pattern="https://demo.reinwright.test/",
                    status=200,
                    headers={"content-type": "text/html"},
                    body=html,
                )
            )
            await driver.mock_route(
                MockRouteConfig(
                    url_pattern="https://demo.reinwright.test/api/ping",
                    status=200,
                    json_body={"pong": True, "api_key": "sk-live-chromium-secret-99999"},
                )
            )
            await driver.goto("https://demo.reinwright.test/")
            snap = await driver.snapshot()
            assert snap.title == "Async Demo"
            assert snap.annotated_screenshot_b64 is not None

            input_mark = next(m for m in snap.marks if m.tag == "input")
            btn_mark = next(m for m in snap.marks if m.tag == "button")

            r1 = await driver.execute_action(
                AgentAction(action=ActionType.FILL, mark_id=input_mark.mark_id, text="Ada"),
                snap.marks,
            )
            assert r1.success is True
            r2 = await driver.execute_action(
                AgentAction(action=ActionType.CLICK, mark_id=btn_mark.mark_id),
                snap.marks,
            )
            assert r2.success is True
            await driver.adrain()
            assert "Hi Ada" in await driver.page_text()

            api_recs = [r for r in net_records if "/api/ping" in r.url]
            assert len(api_recs) >= 1
            assert api_recs[0].response_body is not None
            assert api_recs[0].response_body["api_key"] == "[REDACTED]"
            assert (
                api_recs[0].unredacted_record().response_body["api_key"]
                == "sk-live-chromium-secret-99999"
            )
            await driver.clear_routes()

    asyncio.run(_run())
