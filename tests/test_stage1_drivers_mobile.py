"""Comprehensive 100% offline Stage 1 (P0 Hardening) regression tests for:
- `reinwright.core.mobile.grounding`
- `reinwright.core.mobile.appium_driver`
- `reinwright.core.driver`
- `reinwright.core.chaos`
- `reinwright.core.visual`
"""

from __future__ import annotations

import base64
import io
import json
import logging
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from PIL import Image, ImageDraw

from reinwright.core.chaos import simulate_network
from reinwright.core.driver import (
    MAX_RESPONSE_BODY_BYTES,
    PlaywrightDriver,
    _default_upload_roots,
)
from reinwright.core.mobile.appium_driver import AppiumW3CDriver
from reinwright.core.mobile.grounding import (
    MobileGrounding,
    _infer_viewport_from_xml,
    annotate_mobile_screenshot,
    parse_mobile_xml,
)
from reinwright.core.visual import compare_screenshots
from reinwright.types import (
    ActionType,
    AgentAction,
    BoundingBox,
    ElementMark,
    MaskRegion,
    MobileDeviceConfig,
    MobilePlatform,
    MockRouteConfig,
    NetworkRecord,
    WebSocketMessageRecord,
)
from tests.conftest import make_png_bytes

# ---------------------------------------------------------------------------
# 1. Mobile Grounding (`reinwright.core.mobile.grounding`)
# ---------------------------------------------------------------------------


class TestMobileGroundingP0Hardening:
    def test_infer_viewport_from_xml_scans_entire_android_tree(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.Toolbar bounds="[0,0][1080,120]" enabled="true" displayed="true"/>
          <android.widget.LinearLayout bounds="[0,120][1080,2200]" enabled="true" displayed="true">
            <android.widget.Button text="Bottom" bounds="[60,2250][1440,2400]" clickable="true" displayed="true"/>
          </android.widget.LinearLayout>
        </hierarchy>"""
        assert _infer_viewport_from_xml(xml, MobilePlatform.ANDROID) == (1440, 2400)

    def test_infer_viewport_from_xml_scans_entire_ios_tree(self) -> None:
        # First window is a small banner (390x60 >= 50px); main window is 390x844
        xml_multi_win = """<?xml version="1.0" encoding="UTF-8"?>
        <AppiumAUT>
          <XCUIElementTypeWindow type="XCUIElementTypeWindow" x="0" y="0" width="390" height="60"/>
          <XCUIElementTypeWindow type="XCUIElementTypeWindow" x="0" y="0" width="390" height="844"/>
        </AppiumAUT>"""
        assert _infer_viewport_from_xml(xml_multi_win, MobilePlatform.IOS) == (390, 844)

        # Fragment without Application/Window falls back to max(x+w, y+h) over all nodes
        xml_no_window = """<?xml version="1.0" encoding="UTF-8"?>
        <AppiumAUT>
          <XCUIElementTypeButton type="XCUIElementTypeButton" x="10" y="20" width="100" height="60"/>
          <XCUIElementTypeButton type="XCUIElementTypeButton" x="20" y="700" width="350" height="80"/>
        </AppiumAUT>"""
        assert _infer_viewport_from_xml(xml_no_window, MobilePlatform.IOS) == (370, 780)

    def test_ios_logical_points_vs_retina_pixel_scaling(self) -> None:
        # Partial iOS XML (no full-screen Window wrapper) paired with a 3x Retina screenshot (1170x2532).
        partial_ios_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <AppiumAUT>
          <XCUIElementTypeButton
              type="XCUIElementTypeButton"
              name="buy_btn"
              label="Buy Now"
              x="20" y="100" width="350" height="44"
              visible="true" enabled="true" accessible="true"/>
        </AppiumAUT>"""
        retina_3x = make_png_bytes(width=1170, height=2532, color=(255, 255, 255))
        grounding = MobileGrounding(platform=MobilePlatform.IOS)

        snap = grounding.build_snapshot(
            xml_source=partial_ios_xml,
            screenshot_png=retina_3x,
            url="ios://com.example.shop",
        )
        # Logical viewport must be 390x844 (3x down from 1170x2532), NOT raw 1170x2532 or distorted 370x144
        assert snap.viewport_width == 390
        assert snap.viewport_height == 844
        assert len(snap.marks) == 1
        assert snap.annotated_screenshot_b64 is not None

        # Verify SoM box was drawn at 3x scaled pixel coordinates (x=60..1110, y=300..432), not unscaled (20, 100)
        annotated_bytes = base64.b64decode(snap.annotated_screenshot_b64)
        with Image.open(io.BytesIO(annotated_bytes)) as img:
            assert img.size == (1170, 2532)
            # Inside scaled box (e.g. x=600, y=366): tinted by SoM overlay (no longer pure white)
            assert img.getpixel((600, 366))[:3] != (255, 255, 255)
            # At unscaled point (25, 105): untouched pure white background
            assert img.getpixel((25, 105))[:3] == (255, 255, 255)

        # Empty iOS XML with 2x Retina screenshot (750x1334) infers 375x667 logical points
        retina_2x = make_png_bytes(width=750, height=1334, color=(255, 255, 255))
        snap_2x = grounding.build_snapshot(
            xml_source="<AppiumAUT/>",
            screenshot_png=retina_2x,
            url="ios://com.example.shop",
        )
        assert snap_2x.viewport_width == 375
        assert snap_2x.viewport_height == 667

        # Explicit scale_factor=3.0 on annotate_mobile_screenshot scales logical marks cleanly
        annotated_explicit = annotate_mobile_screenshot(
            retina_3x,
            snap.marks,
            scale_factor=3.0,
        )
        with Image.open(io.BytesIO(annotated_explicit)) as img2:
            assert img2.getpixel((600, 366))[:3] != (255, 255, 255)
            assert img2.getpixel((25, 105))[:3] == (255, 255, 255)

    def test_offscreen_elements_are_filtered_on_android_and_ios(self) -> None:
        android_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.FrameLayout bounds="[0,0][1080,1920]" displayed="true">
            <android.widget.Button text="Above" bounds="[60,-200][500,-10]" clickable="true" displayed="true"/>
            <android.widget.Button text="Left" bounds="[-300,300][-5,400]" clickable="true" displayed="true"/>
            <android.widget.Button text="Visible 1" bounds="[60,200][500,320]" clickable="true" displayed="true"/>
            <android.widget.Button text="Partially Visible" bounds="[60,1880][500,1980]" clickable="true" displayed="true"/>
            <android.widget.Button text="Below" bounds="[60,1920][500,2040]" clickable="true" displayed="true"/>
            <android.widget.Button text="Right" bounds="[1080,400][1400,520]" clickable="true" displayed="true"/>
          </android.widget.FrameLayout>
        </hierarchy>"""

        marks = parse_mobile_xml(android_xml, platform=MobilePlatform.ANDROID)
        assert [m.text for m in marks] == ["Visible 1", "Partially Visible"]
        assert [m.mark_id for m in marks] == [1, 2]

        # Explicit smaller viewport filters even more tightly
        tight_marks = parse_mobile_xml(
            android_xml,
            platform=MobilePlatform.ANDROID,
            viewport_width=1080,
            viewport_height=1000,
        )
        assert [m.text for m in tight_marks] == ["Visible 1"]

        ios_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <AppiumAUT>
          <XCUIElementTypeApplication type="XCUIElementTypeApplication" x="0" y="0" width="390" height="844">
            <XCUIElementTypeWindow type="XCUIElementTypeWindow" x="0" y="0" width="390" height="844">
              <XCUIElementTypeButton type="XCUIElementTypeButton" label="TopOff" x="20" y="-80" width="100" height="40" visible="true"/>
              <XCUIElementTypeButton type="XCUIElementTypeButton" label="OnScreen" x="20" y="120" width="200" height="44" visible="true"/>
              <XCUIElementTypeButton type="XCUIElementTypeButton" label="BelowOff" x="20" y="900" width="200" height="44" visible="true"/>
              <XCUIElementTypeButton type="XCUIElementTypeButton" label="RightOff" x="400" y="200" width="100" height="44" visible="true"/>
            </XCUIElementTypeWindow>
          </XCUIElementTypeApplication>
        </AppiumAUT>"""

        ios_marks = parse_mobile_xml(ios_xml, platform=MobilePlatform.IOS)
        assert [m.text for m in ios_marks] == ["OnScreen"]
        assert [m.mark_id for m in ios_marks] == [1]

        snap = MobileGrounding(platform=MobilePlatform.IOS).build_snapshot(
            xml_source=ios_xml,
            screenshot_png=make_png_bytes(width=1170, height=2532),
        )
        assert [m.text for m in snap.marks] == ["OnScreen"]


# ---------------------------------------------------------------------------
# 2. AppiumW3CDriver (`reinwright.core.mobile.appium_driver`)
# ---------------------------------------------------------------------------


def _make_appium_transport(
    *,
    logs_provider: Callable[[], tuple[int, Any]] | None = None,
    active_element_id: str | None = "el-active-1",
    element_lookup_found: bool = False,
) -> tuple[httpx.MockTransport, list[tuple[str, str, Any]]]:
    recorded: list[tuple[str, str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        recorded.append((request.method, request.url.path, body))
        path = request.url.path

        if request.method == "POST" and path == "/session":
            return httpx.Response(
                200,
                json={
                    "value": {
                        "sessionId": "sid-stage1",
                        "capabilities": {"deviceScreenSize": "390x844"},
                    }
                },
            )
        if request.method == "DELETE" and path == "/session/sid-stage1":
            return httpx.Response(200, json={"value": None})
        if request.method == "POST" and path == "/session/sid-stage1/element":
            if element_lookup_found:
                return httpx.Response(
                    200,
                    json={"value": {"element-6066-11e4-a52e-4f735466cecf": "el-found-1"}},
                )
            return httpx.Response(404, json={"value": {"error": "no such element"}})
        if request.method == "GET" and path == "/session/sid-stage1/element/active":
            if active_element_id is not None:
                return httpx.Response(
                    200,
                    json={"value": {"element-6066-11e4-a52e-4f735466cecf": active_element_id}},
                )
            return httpx.Response(404, json={"value": {"error": "no such element"}})
        if request.method == "POST" and path.endswith(("/clear", "/value", "/click", "/actions")):
            return httpx.Response(200, json={"value": None})
        if request.method == "POST" and path == "/session/sid-stage1/se/log":
            if logs_provider is not None:
                status, payload = logs_provider()
                return httpx.Response(status, json={"value": payload})
            return httpx.Response(200, json={"value": []})
        return httpx.Response(404, json={"value": {"error": f"unhandled {request.method} {path}"}})

    return httpx.MockTransport(handler), recorded


class TestAppiumW3CDriverP0Hardening:
    def test_seen_log_counts_does_not_drop_repeated_logs_after_buffer_drain(self) -> None:
        identical_entry = {
            "timestamp": "",
            "level": "WARN",
            "tag": "Net",
            "message": "Retrying request",
        }
        other_entry = {
            "timestamp": "",
            "level": "INFO",
            "tag": "App",
            "message": "Heartbeat",
        }
        # Draining Appium server: Poll 1 -> [A], Poll 2 -> [] (drained), Poll 3 -> [A],
        # Poll 4 -> [B] (A drained), Poll 5 -> [A]
        responses: list[tuple[int, Any]] = [
            (200, [identical_entry]),
            (200, []),
            (200, [identical_entry]),
            (200, [other_entry]),
            (200, [identical_entry]),
        ]

        def _poll() -> tuple[int, Any]:
            return responses.pop(0) if responses else (200, [])

        transport, _ = _make_appium_transport(logs_provider=_poll)
        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, device_name="Pixel 8")
        with AppiumW3CDriver(cfg, transport=transport, include_screenshots=False) as driver:
            p1 = driver.device_logs(clear=True)
            assert [r.message for r in p1] == ["Retrying request"]

            # Empty poll indicates Appium drained its /se/log buffer
            p2 = driver.device_logs(clear=True)
            assert p2 == []

            # Identical log line emitted again after drain MUST NOT be dropped
            p3 = driver.device_logs(clear=True)
            assert [r.message for r in p3] == ["Retrying request"]

            # Poll returning a different log also proves previous key was drained
            p4 = driver.device_logs(clear=True)
            assert [r.message for r in p4] == ["Heartbeat"]

            p5 = driver.device_logs(clear=True)
            assert [r.message for r in p5] == ["Retrying request"]

    def test_seen_log_counts_preserves_dedup_on_transient_http_error(self) -> None:
        entry = {"timestamp": "1001", "level": "ERROR", "tag": "App", "message": "Boom"}
        responses: list[tuple[int, Any]] = [
            (200, [entry]),
            (500, {"error": "temporary error"}),
            (200, [entry]),
        ]

        transport, _ = _make_appium_transport(logs_provider=lambda: responses.pop(0))
        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, device_name="Pixel 8")
        with AppiumW3CDriver(cfg, transport=transport, include_screenshots=False) as driver:
            assert len(driver.device_logs(clear=True)) == 1
            assert driver.device_logs(clear=True) == []
            # Non-draining server returning same entry after 500 error should still deduplicate
            assert driver.device_logs(clear=True) == []

    def test_w3c_pinch_clamps_coordinates_inside_viewport_bounds(self) -> None:
        transport, recorded = _make_appium_transport()
        cfg = MobileDeviceConfig(platform=MobilePlatform.IOS, device_name="iPhone 15")
        with AppiumW3CDriver(cfg, transport=transport, include_screenshots=False) as driver:
            # Viewport is 390x844 from mock session capabilities -> valid x in [0, 389], y in [0, 843]
            for cx, cy, zoom_in, dist in (
                (10.0, 10.0, True, 200),
                (385.0, 840.0, False, 200),
                (-50.0, 1500.0, True, 500),
            ):
                recorded.clear()
                driver._w3c_pinch(cx, cy, zoom_in=zoom_in, distance=dist)
                payloads = [b for _, p, b in recorded if p == "/session/sid-stage1/actions"]
                assert len(payloads) == 1
                for pointer in payloads[0]["actions"]:
                    for step in pointer["actions"]:
                        if "x" in step:
                            assert 0 <= step["x"] <= 389, f"Out-of-bounds x={step['x']}"
                        if "y" in step:
                            assert 0 <= step["y"] <= 843, f"Out-of-bounds y={step['y']}"

    def test_fill_uses_native_active_element_clear_instead_of_ctrl_a(self) -> None:
        transport, recorded = _make_appium_transport(
            active_element_id="el-active-99",
            element_lookup_found=False,
        )
        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, device_name="Pixel 8")
        mark = ElementMark(
            mark_id=1,
            tag="input",
            name="Email",
            accessibility_id="email_input",
            bbox=BoundingBox(x=20.0, y=100.0, width=300.0, height=50.0),
        )
        with AppiumW3CDriver(cfg, transport=transport, include_screenshots=False) as driver:
            outcome = driver.execute_action(
                AgentAction(action=ActionType.FILL, mark_id=1, text="alice@example.com"),
                [mark],
            )
            assert outcome.success is True
            # Must have queried /element/active and called native /element/el-active-99/clear
            assert any(
                m == "GET" and p == "/session/sid-stage1/element/active" for m, p, _ in recorded
            )
            assert any(
                m == "POST" and p == "/session/sid-stage1/element/el-active-99/clear"
                for m, p, _ in recorded
            )
            # Must NOT have sent desktop Ctrl+A (\uE009) or Cmd+A (\uE03D) key sequence
            action_payloads = [b for _, p, b in recorded if p == "/session/sid-stage1/actions"]
            for payload in action_payloads:
                for device in payload["actions"]:
                    for step in device["actions"]:
                        assert step.get("value") not in ("\uE009", "\uE03D")

    def test_attach_observer_emits_explicit_warning_and_log(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        transport, _ = _make_appium_transport()
        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, device_name="Pixel 8")
        with AppiumW3CDriver(cfg, transport=transport, include_screenshots=False) as driver:
            with (
                caplog.at_level(logging.WARNING, logger="reinwright.core.mobile.appium_driver"),
                pytest.warns(UserWarning, match=r"attach_observer\(\) does not capture live native"),
            ):
                driver.attach_observer(on_network=lambda _rec: None)

            assert any("attach_observer()" in rec.message for rec in caplog.records)


# ---------------------------------------------------------------------------
# 3. PlaywrightDriver & NetworkChaosController (`driver.py` & `chaos.py`)
# ---------------------------------------------------------------------------


class _FakeMouse:
    def __init__(self, *, fail_click: bool = False) -> None:
        self.fail_click = fail_click
        self.events: list[tuple[Any, ...]] = []

    def click(self, x: float, y: float, **kwargs: Any) -> None:
        if self.fail_click:
            raise TimeoutError("click timed out")
        self.events.append(("click", x, y, kwargs))


class _FakeLocator:
    def __init__(self, selector: str, owner: _FakePage) -> None:
        self.selector = selector
        self.owner = owner

    @property
    def first(self) -> _FakeLocator:
        return self

    def set_input_files(self, files: list[str]) -> None:
        self.owner.uploaded_files.append((self.selector, list(files)))

    def select_option(
        self,
        *,
        label: str | None = None,
        value: str | None = None,
        timeout: int | None = None,
    ) -> None:
        self.owner.select_calls.append(
            (self.selector, {"label": label, "value": value, "timeout": timeout})
        )
        if label is not None and label in self.owner.fail_select_labels:
            raise TimeoutError(f"label {label!r} not found")


class _FakeDialog:
    def __init__(self) -> None:
        self.accepted = 0
        self.dismissed = 0
        self.prompt_text: str | None = None

    def accept(self, prompt_text: str | None = None) -> None:
        self.accepted += 1
        self.prompt_text = prompt_text

    def dismiss(self) -> None:
        self.dismissed += 1


class _FakePage:
    def __init__(self, *, fail_click: bool = False) -> None:
        self.url = "https://app.example.test/"
        self.mouse = _FakeMouse(fail_click=fail_click)
        self.listeners: dict[str, list[Callable[..., None]]] = {}
        self.once_listeners: dict[str, list[Callable[..., None]]] = {}
        self.removed_listeners: list[tuple[str, Callable[..., None]]] = []
        self.routes: list[tuple[Any, Callable[..., None]]] = []
        self.uploaded_files: list[tuple[str, list[str]]] = []
        self.select_calls: list[tuple[str, dict[str, Any]]] = []
        self.fail_select_labels: set[str] = set()

    def title(self) -> str:
        return "App"

    def wait_for_load_state(self, state: str, *, timeout: int = 2000) -> None:
        return None

    def locator(self, selector: str) -> _FakeLocator:
        return _FakeLocator(selector, self)

    def on(self, event: str, handler: Callable[..., None]) -> None:
        self.listeners.setdefault(event, []).append(handler)

    def once(self, event: str, handler: Callable[..., None]) -> None:
        self.once_listeners.setdefault(event, []).append(handler)

    def remove_listener(self, event: str, handler: Callable[..., None]) -> None:
        self.removed_listeners.append((event, handler))
        if event in self.listeners:
            self.listeners[event] = [h for h in self.listeners[event] if h != handler]
        if event in self.once_listeners:
            self.once_listeners[event] = [h for h in self.once_listeners[event] if h != handler]

    def emit(self, event: str, *args: Any) -> None:
        for handler in list(self.listeners.get(event, [])):
            handler(*args)
        once_list = self.once_listeners.pop(event, [])
        for handler in once_list:
            handler(*args)

    def route(self, pattern: Any, handler: Callable[..., None]) -> None:
        self.routes.append((pattern, handler))

    def unroute(self, pattern: Any, handler: Any = None) -> None:
        self.routes = [
            (p, h)
            for (p, h) in self.routes
            if not (p == pattern and (handler is None or h is handler))
        ]

    def close(self) -> None:
        return None


class _FakeRouteObj:
    def __init__(self, url: str, method: str = "GET") -> None:
        self.request = type(
            "FakeReq",
            (),
            {
                "url": url,
                "method": method,
                "headers": {},
                "post_data": None,
                "resource_type": "fetch",
            },
        )()
        self.aborted = False
        self.continued = False
        self.fell_back = False
        self.fulfilled: dict[str, Any] | None = None

    def abort(self, _reason: str = "failed") -> None:
        self.aborted = True

    def continue_(self) -> None:
        self.continued = True

    def fallback(self) -> None:
        self.fell_back = True

    def fulfill(self, **kwargs: Any) -> None:
        self.fulfilled = kwargs


class TestDriverAndChaosP0Hardening:
    def test_open_sse_response_does_not_call_text_and_defers_to_requestfinished(self) -> None:
        class _FakePromise:
            def __init__(self, is_done: bool = False) -> None:
                self._done = is_done

            def done(self) -> bool:
                return self._done

        class _FakeImpl:
            def __init__(self) -> None:
                self._finished_promise = _FakePromise(is_done=False)

        class _FakeReq:
            url = "https://api.example.test/events"
            method = "GET"
            resource_type = "eventsource"
            headers = {"accept": "text/event-stream"}
            post_data = None

        class _OpenPlaywrightSSEResponse:
            def __init__(self, req: Any) -> None:
                self.request = req
                self.url = req.url
                self.status = 200
                self.headers = {"content-type": "text/event-stream; charset=utf-8"}
                self._impl_obj = _FakeImpl()
                self.text_calls = 0

            def finished(self) -> None:
                raise AssertionError("response.finished() must not be awaited synchronously")

            def text(self) -> str:
                self.text_calls += 1
                if not self._impl_obj._finished_promise.done():
                    raise AssertionError("response.text() MUST NOT be called on open SSE response!")
                return 'event: tick\ndata: {"seq": 1}\n\n'

        page = _FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        net_records: list[NetworkRecord] = []
        ws_records: list[WebSocketMessageRecord] = []
        driver.attach_observer(on_network=net_records.append, on_ws_message=ws_records.append)

        req = _FakeReq()
        resp = _OpenPlaywrightSSEResponse(req)
        page.emit("response", resp)

        # Open SSE stream must NOT have called response.text(), and NetworkRecord is recorded immediately
        assert resp.text_calls == 0
        assert len(net_records) == 1
        assert net_records[0].status == 200
        assert net_records[0].response_body is None
        assert ws_records == []

        # When the stream later closes and Playwright emits requestfinished, frames are parsed & listener cleaned up
        resp._impl_obj._finished_promise._done = True
        page.emit("requestfinished", req)
        assert resp.text_calls == 1
        assert len(ws_records) == 1
        assert ws_records[0].event_type == "tick"
        assert ws_records[0].payload == {"seq": 1}
        assert page.listeners.get("requestfinished", []) == []

    def test_chunked_sse_response_does_not_call_text(self) -> None:
        class _ChunkedSSEResp:
            url = "https://api.example.test/live"
            status = 200
            headers = {
                "content-type": "text/event-stream",
                "transfer-encoding": "chunked",
            }
            request = type(
                "R",
                (),
                {
                    "url": "https://api.example.test/live",
                    "method": "GET",
                    "resource_type": "eventsource",
                    "headers": {},
                    "post_data": None,
                },
            )()

            def text(self) -> str:
                raise AssertionError("response.text() must not be called on chunked open SSE")

        page = _FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        net_records: list[NetworkRecord] = []
        driver.attach_observer(on_network=net_records.append)
        page.emit("response", _ChunkedSSEResp())
        assert len(net_records) == 1
        assert net_records[0].response_body is None

    def test_network_record_hard_body_size_limit_prevents_oom(self) -> None:
        assert MAX_RESPONSE_BODY_BYTES == 1024 * 1024

        page = _FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        records: list[NetworkRecord] = []
        driver.attach_observer(on_network=records.append)

        def _make_req(url: str) -> Any:
            return type(
                "Req",
                (),
                {
                    "url": url,
                    "method": "GET",
                    "resource_type": "fetch",
                    "headers": {},
                    "post_data": None,
                },
            )()

        # 1. Oversized Content-Length skips calling response.text() altogether
        class _HugeContentLengthResp:
            request = _make_req("https://api.example.test/huge-cl")
            url = "https://api.example.test/huge-cl"
            status = 200
            headers = {
                "content-type": "application/json",
                "content-length": str(MAX_RESPONSE_BODY_BYTES + 1),
            }

            def text(self) -> str:
                raise AssertionError("text() must not be called when Content-Length > 1 MiB")

        page.emit("response", _HugeContentLengthResp())
        assert len(records) == 1
        assert records[-1].response_body is None

        # 2. Oversized body without Content-Length is discarded instead of JSON-parsed
        oversized_json = json.dumps({"blob": "x" * (MAX_RESPONSE_BODY_BYTES + 64)})

        class _HugeNoCLResp:
            request = _make_req("https://api.example.test/huge-nocl")
            url = "https://api.example.test/huge-nocl"
            status = 200
            headers = {"content-type": "application/json"}

            def text(self) -> str:
                return oversized_json

        page.emit("response", _HugeNoCLResp())
        assert len(records) == 2
        assert records[-1].response_body is None

        # 3. Normal JSON response under 1 MiB is still captured and parsed cleanly
        class _SmallResp:
            request = _make_req("https://api.example.test/small")
            url = "https://api.example.test/small"
            status = 200
            headers = {"content-type": "application/json", "content-length": "15"}

            def text(self) -> str:
                return '{"status":"ok"}'

        page.emit("response", _SmallResp())
        assert len(records) == 3
        assert records[-1].response_body == {"status": "ok"}

    def test_chaos_deactivate_preserves_unrelated_mock_routes_on_same_pattern(self) -> None:
        # Case 1: Standard page with 2-arg unroute(pattern, handler)
        page = _FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        driver.mock_route(
            MockRouteConfig(
                url_pattern="**/api/**",
                status=200,
                json_body={"from": "mock_route"},
            )
        )
        assert len(page.routes) == 1
        mock_entry = page.routes[0]

        with simulate_network(driver, profile="offline", url_pattern="**/api/**") as ctrl:
            assert ctrl.active is True
            assert len(page.routes) == 2

        # Only chaos's handler was removed; mock_route on the exact same pattern survives!
        assert page.routes == [mock_entry]
        probe = _FakeRouteObj("https://app.example.test/api/items")
        page.routes[0][1](probe)
        assert probe.fulfilled is not None
        assert json.loads(probe.fulfilled["body"]) == {"from": "mock_route"}

        # Case 2: Page whose unroute raises TypeError on 2 args must NOT wipe all handlers via 1-arg unroute
        class _OneArgUnroutePage(_FakePage):
            def __init__(self) -> None:
                super().__init__()
                self.one_arg_unroute_calls = 0

            def unroute(self, pattern: Any) -> None:  # type: ignore[override]
                self.one_arg_unroute_calls += 1
                self.routes = [(p, h) for (p, h) in self.routes if p != pattern]

        page2 = _OneArgUnroutePage()
        driver2 = PlaywrightDriver(page2, include_screenshots=False)
        driver2.mock_route(
            MockRouteConfig(url_pattern="**/api/**", status=200, json_body={"alive": True})
        )
        with simulate_network(driver2, profile="offline", url_pattern="**/api/**") as ctrl2:
            assert len(page2.routes) == 2
            chaos_handler = page2.routes[1][1]

        assert page2.one_arg_unroute_calls == 0
        # mock_route handler is still registered; even if chaos handler is triggered, it falls back cleanly
        assert any(h is not chaos_handler for _, h in page2.routes)
        fallback_probe = _FakeRouteObj("https://app.example.test/api/items")
        chaos_handler(fallback_probe)
        assert fallback_probe.aborted is False
        assert fallback_probe.fell_back is True
        assert ctrl2.aborted_count == 0

    def test_select_via_locator_uses_reduced_timeout_for_first_label_probe(self) -> None:
        page = _FakePage()
        page.fail_select_labels.add("us")
        driver = PlaywrightDriver(page, include_screenshots=False, action_timeout_ms=10_000)

        # Selecting by value fails label probe quickly at 2_000ms, then uses full 10_000ms for value
        driver._select_via_locator("#country", "us")
        assert page.select_calls == [
            ("#country", {"label": "us", "value": None, "timeout": 2_000}),
            ("#country", {"label": None, "value": "us", "timeout": 10_000}),
        ]

        # When action_timeout_ms < 2_000, respects the smaller action_timeout_ms
        page.select_calls.clear()
        fast_driver = PlaywrightDriver(page, include_screenshots=False, action_timeout_ms=750)
        fast_driver._select_via_locator("#country", "us")
        assert page.select_calls == [
            ("#country", {"label": "us", "value": None, "timeout": 750}),
            ("#country", {"label": None, "value": "us", "timeout": 750}),
        ]

    def test_handle_dialog_cleans_up_dangling_listener_across_actions_errors_and_close(
        self,
    ) -> None:
        # 1. Subsequent action with no dialog removes the dangling listener
        page = _FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        marks = [
            ElementMark(
                mark_id=1,
                tag="button",
                name="Save",
                selector="#save",
                bbox=BoundingBox(x=10.0, y=10.0, width=80.0, height=30.0),
            )
        ]

        res_arm = driver.execute_action(
            AgentAction(action=ActionType.HANDLE_DIALOG, dialog_action="accept"),
            marks,
        )
        assert res_arm.success is True
        assert len(page.once_listeners.get("dialog", [])) == 1

        res_click = driver.execute_action(AgentAction(action=ActionType.CLICK, mark_id=1), marks)
        assert res_click.success is True
        assert page.once_listeners.get("dialog", []) == []
        assert len(page.removed_listeners) == 1

        # A later unexpected dialog must NOT be handled by the expired listener
        late_dialog = _FakeDialog()
        page.emit("dialog", late_dialog)
        assert late_dialog.accepted == 0
        assert late_dialog.dismissed == 0

        # 2. Failed/timed-out action STILL cleans up the armed dialog listener
        page_err = _FakePage(fail_click=True)
        driver_err = PlaywrightDriver(page_err, include_screenshots=False)
        driver_err.execute_action(
            AgentAction(action=ActionType.HANDLE_DIALOG, dialog_action="dismiss"),
            marks,
        )
        failed_click = driver_err.execute_action(
            AgentAction(action=ActionType.CLICK, mark_id=1), marks
        )
        assert failed_click.success is False
        assert page_err.once_listeners.get("dialog", []) == []

        # 3. Re-arming HANDLE_DIALOG replaces the previous listener instead of stacking
        page_rearm = _FakePage()
        driver_rearm = PlaywrightDriver(page_rearm, include_screenshots=False)
        driver_rearm.execute_action(
            AgentAction(action=ActionType.HANDLE_DIALOG, dialog_action="accept"),
            marks,
        )
        driver_rearm.execute_action(
            AgentAction(action=ActionType.HANDLE_DIALOG, dialog_action="dismiss"),
            marks,
        )
        assert len(page_rearm.once_listeners.get("dialog", [])) == 1
        dlg = _FakeDialog()
        page_rearm.emit("dialog", dlg)
        assert dlg.accepted == 0
        assert dlg.dismissed == 1

        # 4. close() cleans up any still-pending dialog listener
        page_close = _FakePage()
        driver_close = PlaywrightDriver(page_close, include_screenshots=False)
        driver_close.execute_action(
            AgentAction(action=ActionType.HANDLE_DIALOG, dialog_action="accept"),
            marks,
        )
        assert len(page_close.once_listeners.get("dialog", [])) == 1
        driver_close.close()
        assert page_close.once_listeners.get("dialog", []) == []

    def test_upload_hardening_allows_posix_tmp_and_blocks_sensitive_or_traversal_paths(
        self,
        tmp_path: Path,
    ) -> None:
        page = _FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        marks = [
            ElementMark(
                mark_id=1,
                tag="input",
                input_type="file",
                name="File",
                selector="#file",
                bbox=BoundingBox(x=0.0, y=0.0, width=100.0, height=30.0),
            )
        ]

        # Default roots never include filesystem root or user home directory
        roots = _default_upload_roots()
        assert all(r != r.parent for r in roots)
        assert Path.home().resolve() not in roots

        # On POSIX (including macOS where tempfile.gettempdir() is /var/folders/...), /tmp is allowed
        if os.name == "posix" and Path("/tmp").is_dir():
            assert Path("/tmp").resolve() in roots
            out_tmp = driver.execute_action(
                AgentAction(
                    action=ActionType.UPLOAD_FILE,
                    mark_id=1,
                    file_paths=["/tmp/nonexistent_stage1_avatar.png"],
                ),
                marks,
            )
            assert out_tmp.success is True

        # Sensitive files, tilde home expansion, traversal, and escaping symlinks are all blocked
        env_file = tmp_path / ".env"
        env_file.write_text("SECRET=1", encoding="utf-8")
        ssh_dir = tmp_path / ".ssh"
        ssh_dir.mkdir()
        ssh_key = ssh_dir / "id_rsa"
        ssh_key.write_text("PRIVATE KEY", encoding="utf-8")

        for forbidden in (
            "/etc/passwd",
            "~/.ssh/id_rsa",
            "/tmp/../etc/passwd",
            "..\\etc\\passwd",
            str(env_file),
            str(ssh_key),
        ):
            out = driver.execute_action(
                AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[forbidden]),
                marks,
            )
            assert out.success is False, f"Expected {forbidden!r} to be blocked"

        # Explicit allowed_upload_dirs=[] disables uploads completely
        disabled = PlaywrightDriver(page, include_screenshots=False, allowed_upload_dirs=[])
        safe_file = tmp_path / "ok.png"
        safe_file.write_bytes(b"PNG")
        out_dis = disabled.execute_action(
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(safe_file)]),
            marks,
        )
        assert out_dis.success is False
        assert "disabled" in (out_dis.error or "").lower()


# ---------------------------------------------------------------------------
# 4. Visual Regression Diffing (`reinwright.core.visual`)
# ---------------------------------------------------------------------------


def _solid_png(
    width: int,
    height: int,
    color: tuple[int, int, int],
    *,
    box: tuple[int, int, int, int] | None = None,
    box_color: tuple[int, int, int] = (200, 40, 40),
) -> bytes:
    img = Image.new("RGB", (width, height), color=color)
    if box is not None:
        draw = ImageDraw.Draw(img)
        draw.rectangle(list(box), fill=box_color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class TestVisualDiffP0Hardening:
    def test_masked_pixels_excluded_from_total_pixels_denominator(self, tmp_path: Path) -> None:
        base_png = _solid_png(100, 100, (240, 240, 240))
        # 500 differing pixels in unmasked region: x=0..49, y=0..9 -> 50 * 10 = 500 px
        actual_png = _solid_png(100, 100, (240, 240, 240), box=(0, 0, 49, 9), box_color=(10, 10, 10))
        baseline = tmp_path / "masked_ratio.png"
        baseline.write_bytes(base_png)

        # Mask bottom half (5000 px) with two overlapping masks covering the exact same 5000 px
        masks = [
            MaskRegion(x=0, y=50, width=100, height=50),
            MaskRegion(x=0, y=60, width=100, height=40),  # overlaps first mask -> must not double count
        ]
        result = compare_screenshots(
            actual_png,
            baseline,
            name="masked_ratio",
            threshold=0.08,
            mask_regions=masks,
        )
        assert result.diff_pixels == 500
        assert result.total_pixels == 5_000
        # 500 / 5000 = 10% (> 8% threshold) -> fails, whereas buggy 500 / 10000 = 5% would have passed!
        assert result.mismatch_ratio == pytest.approx(0.10)
        assert result.passed is False

        # Fully masked image produces 0 total_pixels and 0.0 ratio without ZeroDivisionError
        full_mask_res = compare_screenshots(
            actual_png,
            baseline,
            name="all_masked",
            threshold=0.0,
            mask_regions=[MaskRegion(x=0, y=0, width=100, height=100)],
        )
        assert full_mask_res.total_pixels == 0
        assert full_mask_res.diff_pixels == 0
        assert full_mask_res.mismatch_ratio == 0.0
        assert full_mask_res.passed is True

    def test_channel_tolerance_ignores_minor_channel_delta_and_preserves_default_zero(
        self,
        tmp_path: Path,
    ) -> None:
        base_png = _solid_png(40, 40, (100, 100, 100))
        actual_delta3 = _solid_png(40, 40, (103, 98, 101))
        actual_delta4 = _solid_png(40, 40, (104, 100, 100))
        baseline = tmp_path / "tol.png"
        baseline.write_bytes(base_png)

        # Default channel_tolerance=0 treats 3-unit difference as 100% mismatch
        strict = compare_screenshots(actual_delta3, baseline, threshold=0.0)
        assert strict.passed is False
        assert strict.diff_pixels == 1600

        # channel_tolerance=3 passes on 3-unit difference
        tolerant_ok = compare_screenshots(
            actual_delta3, baseline, threshold=0.0, channel_tolerance=3
        )
        assert tolerant_ok.passed is True
        assert tolerant_ok.diff_pixels == 0
        assert tolerant_ok.diff_image_b64 is None

        # channel_tolerance=3 fails on 4-unit difference
        tolerant_fail = compare_screenshots(
            actual_delta4, baseline, threshold=0.0, channel_tolerance=3
        )
        assert tolerant_fail.passed is False
        assert tolerant_fail.diff_pixels == 1600

        # Out-of-range channel_tolerance raises ValueError
        with pytest.raises(ValueError, match="channel_tolerance"):
            compare_screenshots(actual_delta3, baseline, channel_tolerance=-1)
        with pytest.raises(ValueError, match="channel_tolerance"):
            compare_screenshots(actual_delta3, baseline, channel_tolerance=256)

    def test_passed_comparison_skips_diff_png_base64_encoding(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        base_png = _solid_png(100, 100, (240, 240, 240))
        # 5x5 changed box = 25 / 10000 = 0.25% <= 1% threshold -> passes with non-zero diff_pixels
        actual_png = _solid_png(100, 100, (240, 240, 240), box=(10, 10, 14, 14))
        baseline = tmp_path / "minor_pass.png"
        baseline.write_bytes(base_png)

        render_calls = 0

        def _fail_if_called(*args: Any, **kwargs: Any) -> str:
            nonlocal render_calls
            render_calls += 1
            raise AssertionError("_render_diff_png_b64 must not run when passed=True")

        monkeypatch.setattr("reinwright.core.visual._render_diff_png_b64", _fail_if_called)

        result = compare_screenshots(actual_png, baseline, threshold=0.01)
        assert result.passed is True
        assert result.diff_pixels == 25
        assert result.diff_image_b64 is None
        assert render_calls == 0

    def test_update_baseline_writes_atomically_via_same_dir_temp_and_os_replace(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        initial_png = _solid_png(20, 20, (10, 20, 30))
        updated_png = _solid_png(20, 20, (40, 50, 60))
        baseline = tmp_path / "baselines" / "home.png"

        replace_calls: list[tuple[Path, Path]] = []
        real_replace = os.replace

        def _spy_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
            src_p, dst_p = Path(src), Path(dst)
            replace_calls.append((src_p, dst_p))
            assert src_p.parent == dst_p.parent
            assert src_p.exists()
            real_replace(src, dst)

        monkeypatch.setattr("reinwright.core.visual.os.replace", _spy_replace)

        res = compare_screenshots(initial_png, baseline, update_baseline=True)
        assert res.passed is True
        assert res.baseline_updated is True
        assert baseline.read_bytes() == initial_png
        assert len(replace_calls) == 1
        assert replace_calls[0][1] == baseline
        # No leftover temp files in baseline directory
        assert [p.name for p in baseline.parent.iterdir()] == ["home.png"]

        # If os.replace fails mid-write, existing baseline stays intact and temp file is removed
        def _failing_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
            raise OSError("simulated disk error")

        monkeypatch.setattr("reinwright.core.visual.os.replace", _failing_replace)
        with pytest.raises(OSError, match="simulated disk error"):
            compare_screenshots(updated_png, baseline, update_baseline=True)

        assert baseline.read_bytes() == initial_png
        assert [p.name for p in baseline.parent.iterdir()] == ["home.png"]
