"""Stage 1 hardening tests for mobile grounding and AppiumW3CDriver."""

from __future__ import annotations

import base64
import io
import json
import logging
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from PIL import Image
from reinwright_mobile.appium_driver import AppiumW3CDriver
from reinwright_mobile.grounding import (
    MobileGrounding,
    _infer_viewport_from_xml,
    annotate_mobile_screenshot,
    parse_mobile_xml,
)
from reinwright_mobile.types import MobileDeviceConfig, MobilePlatform

from conftest import make_png_bytes
from reinwright.types import ActionType, AgentAction, BoundingBox, ElementMark

# ---------------------------------------------------------------------------
# 1. Mobile Grounding (`reinwright_mobile.grounding`)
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
# 2. AppiumW3CDriver (`reinwright_mobile.appium_driver`)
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
        if request.method == "POST" and path == "/session/sid-stage1/execute/sync":
            script = str((body or {}).get("script") or "")
            if script == "mobile: getLogs":
                if logs_provider is not None:
                    status, payload = logs_provider()
                    return httpx.Response(status, json={"value": payload})
                return httpx.Response(200, json={"value": []})
            return httpx.Response(200, json={"value": None})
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

            # Empty poll indicates Appium drained its mobile: getLogs buffer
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
            # Live HTTP 500 fails closed (raises so MobilePlugin flags device_logs_error)
            with pytest.raises(httpx.HTTPStatusError):
                driver.device_logs(clear=True)
            # Non-draining server returning same entry after 500 error still deduplicates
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
                caplog.at_level(logging.WARNING, logger="reinwright_mobile.appium_driver"),
                pytest.warns(UserWarning, match=r"attach_observer\(\) does not capture live native"),
            ):
                driver.attach_observer(on_network=lambda _rec: None)

            assert any("attach_observer()" in rec.message for rec in caplog.records)


# ---------------------------------------------------------------------------
