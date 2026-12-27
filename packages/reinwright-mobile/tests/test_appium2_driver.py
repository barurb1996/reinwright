"""Comprehensive 100% offline tests for Appium 2 W3C modern driver and gestures."""

from __future__ import annotations

import ast
import base64
import io
import json
from collections import deque
from pathlib import Path
from typing import Any

import httpx
import pytest
from PIL import Image
from reinwright_mobile.appium_driver import AppiumW3CDriver
from reinwright_mobile.gestures import (
    W3C_KEY_BACKSPACE,
    build_backspace_actions,
    build_long_press_actions,
    build_pinch_actions,
    build_send_keys_actions,
    build_swipe_actions,
    build_tap_actions,
)
from reinwright_mobile.grounding import draw_mobile_action_marker
from reinwright_mobile.types import AppLogRecord, MobileDeviceConfig, MobilePlatform

from conftest import make_png_bytes
from reinwright.types import ActionType, AgentAction, BoundingBox, ElementMark

_W3C_KEY = "element-6066-11e4-a52e-4f735466cecf"
_SRC_DIR = Path(__file__).resolve().parents[1] / "src" / "reinwright_mobile"


def _assert_all_pointer_moves_have_viewport_origin(actions_payload: list[dict[str, Any]]) -> None:
    pointer_moves = 0
    for device in actions_payload:
        if device.get("type") == "pointer":
            for step in device.get("actions", []):
                if step.get("type") == "pointerMove":
                    pointer_moves += 1
                    assert step.get("origin") == "viewport", f"Missing viewport origin: {step}"
    assert pointer_moves > 0


# ---------------------------------------------------------------------------
# 1. Pure W3C Gestures Builders (`reinwright_mobile.gestures`)
# ---------------------------------------------------------------------------


class TestW3CGestureBuilders:
    def test_all_pointer_gestures_emit_explicit_viewport_origin(self) -> None:
        tap = build_tap_actions(120.4, 340.6)
        _assert_all_pointer_moves_have_viewport_origin(tap)
        assert tap[0]["actions"][0]["x"] == 120
        assert tap[0]["actions"][0]["y"] == 341

        lp = build_long_press_actions(50.0, 90.0, duration_ms=950)
        _assert_all_pointer_moves_have_viewport_origin(lp)
        assert lp[0]["actions"][2] == {"type": "pause", "duration": 950}

        swipe = build_swipe_actions(200.0, 800.0, 200.0, 200.0, duration_ms=350)
        _assert_all_pointer_moves_have_viewport_origin(swipe)
        assert swipe[0]["actions"][0]["y"] == 800
        assert swipe[0]["actions"][2]["y"] == 200
        assert swipe[0]["actions"][2]["duration"] == 350

        pinch_in = build_pinch_actions(
            195.0, 422.0, viewport_width=390, viewport_height=844, zoom_in=True, distance=100
        )
        _assert_all_pointer_moves_have_viewport_origin(pinch_in)
        assert len(pinch_in) == 2
        # Zoom-in spreads fingers apart horizontally
        assert pinch_in[0]["actions"][2]["x"] < pinch_in[0]["actions"][0]["x"]
        assert pinch_in[1]["actions"][2]["x"] > pinch_in[1]["actions"][0]["x"]

        pinch_out = build_pinch_actions(
            195.0, 422.0, viewport_width=390, viewport_height=844, zoom_in=False, distance=100
        )
        _assert_all_pointer_moves_have_viewport_origin(pinch_out)
        # Zoom-out pulls fingers closer together
        assert pinch_out[0]["actions"][2]["x"] > pinch_out[0]["actions"][0]["x"]
        assert pinch_out[1]["actions"][2]["x"] < pinch_out[1]["actions"][0]["x"]

    def test_pinch_clamps_coordinates_within_viewport_bounds(self) -> None:
        for cx, cy, zoom_in, dist in (
            (-40.0, -20.0, True, 300),
            (389.0, 843.0, False, 500),
            (500.0, 2000.0, True, 400),
        ):
            actions = build_pinch_actions(
                cx, cy, viewport_width=390, viewport_height=844, zoom_in=zoom_in, distance=dist
            )
            _assert_all_pointer_moves_have_viewport_origin(actions)
            for finger in actions:
                for step in finger["actions"]:
                    if "x" in step:
                        assert 0 <= step["x"] <= 389
                    if "y" in step:
                        assert 0 <= step["y"] <= 843

    def test_send_keys_and_bounded_backspace_builders(self) -> None:
        assert build_send_keys_actions("") == []
        keys = build_send_keys_actions("hi")
        assert keys == [
            {
                "type": "key",
                "id": "keyboard",
                "actions": [
                    {"type": "keyDown", "value": "h"},
                    {"type": "keyUp", "value": "h"},
                    {"type": "keyDown", "value": "i"},
                    {"type": "keyUp", "value": "i"},
                ],
            }
        ]

        assert build_backspace_actions(0) == []
        bs = build_backspace_actions(5)
        assert len(bs[0]["actions"]) == 10
        assert all(step["value"] == W3C_KEY_BACKSPACE for step in bs[0]["actions"])

        capped = build_backspace_actions(999, max_count=32)
        assert len(capped[0]["actions"]) == 64  # 32 keyDown + 32 keyUp


# ---------------------------------------------------------------------------
# 2. Appium 2 `mobile:*` Extensions & Zero Legacy Endpoints
# ---------------------------------------------------------------------------


class TestAppium2MobileExtensions:
    def test_hide_keyboard_uses_mobile_extension_and_handles_not_present(self) -> None:
        recorded: list[tuple[str, str, Any]] = []
        mode = {"behavior": "ok"}

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            recorded.append((request.method, request.url.path, body))
            if request.url.path == "/session" and request.method == "POST":
                return httpx.Response(200, json={"value": {"sessionId": "s-kb"}})
            if request.url.path == "/session/s-kb/execute/sync":
                script = (body or {}).get("script")
                if script == "mobile: hideKeyboard":
                    if mode["behavior"] == "not_present":
                        return httpx.Response(
                            500,
                            json={
                                "value": {
                                    "error": "unknown error",
                                    "message": "Soft keyboard not present, cannot be hidden",
                                }
                            },
                        )
                    if mode["behavior"] == "hard_error":
                        return httpx.Response(
                            500,
                            json={
                                "value": {
                                    "error": "unknown error",
                                    "message": "Instrumentation process crashed",
                                }
                            },
                        )
                    return httpx.Response(200, json={"value": True})
                return httpx.Response(200, json={"value": None})
            return httpx.Response(200, json={"value": None})

        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, app_package="com.app.demo")
        with AppiumW3CDriver(cfg, transport=httpx.MockTransport(handler)) as driver:
            # 1. Normal hideKeyboard
            out_ok = driver.execute_action(AgentAction(action=ActionType.HIDE_KEYBOARD), [])
            assert out_ok.success is True
            assert any(
                p == "/session/s-kb/execute/sync"
                and b == {"script": "mobile: hideKeyboard", "args": []}
                for _, p, b in recorded
            )
            assert not any("/appium/device/" in p for _, p, _ in recorded)

            # 2. "Soft keyboard not present" is swallowed gracefully
            mode["behavior"] = "not_present"
            out_absent = driver.execute_action(AgentAction(action=ActionType.HIDE_KEYBOARD), [])
            assert out_absent.success is True

            # 3. Unrelated 500 server crash still fails action cleanly
            mode["behavior"] = "hard_error"
            out_fail = driver.execute_action(AgentAction(action=ActionType.HIDE_KEYBOARD), [])
            assert out_fail.success is False
            assert out_fail.error is not None
            assert "Instrumentation process crashed" in out_fail.error

    def test_background_app_uses_mobile_background_app(self) -> None:
        recorded: list[tuple[str, str, Any]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            recorded.append((request.method, request.url.path, body))
            if request.url.path == "/session" and request.method == "POST":
                return httpx.Response(200, json={"value": {"sessionId": "s-bg"}})
            return httpx.Response(200, json={"value": None})

        cfg = MobileDeviceConfig(platform=MobilePlatform.IOS, bundle_id="com.app.demo")
        with AppiumW3CDriver(cfg, transport=httpx.MockTransport(handler)) as driver:
            out = driver.execute_action(
                AgentAction(action=ActionType.BACKGROUND_APP, duration_ms=3400), []
            )
            assert out.success is True
            assert any(
                p == "/session/s-bg/execute/sync"
                and b == {"script": "mobile: backgroundApp", "args": [{"seconds": 3}]}
                for _, p, b in recorded
            )
            assert not any("/appium/app/" in p for _, p, _ in recorded)

    def test_display_density_and_real_display_size_probed_via_mobile_device_info(self) -> None:
        recorded: list[tuple[str, str, Any]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            recorded.append((request.method, request.url.path, body))
            if request.url.path == "/session" and request.method == "POST":
                return httpx.Response(
                    200, json={"value": {"sessionId": "s-info", "capabilities": {}}}
                )
            if (
                request.url.path == "/session/s-info/execute/sync"
                and (body or {}).get("script") == "mobile: deviceInfo"
            ):
                return httpx.Response(
                    200,
                    json={
                        "value": {
                            "displayDensity": 480,
                            "realDisplaySize": "1440x3120",
                        }
                    },
                )
            return httpx.Response(200, json={"value": None})

        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, device_name="Pixel 8 Pro")
        with AppiumW3CDriver(cfg, transport=httpx.MockTransport(handler)) as driver:
            # First access probes mobile: deviceInfo once
            assert driver.display_density == pytest.approx(3.0)
            # Also populates device screen size & viewport_size from realDisplaySize
            assert driver.viewport_size == {"width": 1440, "height": 3120}
            # Second access is cached (no extra HTTP call)
            assert driver.display_density == pytest.approx(3.0)

            info_calls = [
                b
                for _, p, b in recorded
                if p == "/session/s-info/execute/sync"
                and isinstance(b, dict)
                and b.get("script") == "mobile: deviceInfo"
            ]
            assert len(info_calls) == 1
            assert not any("/appium/device/" in p for _, p, _ in recorded)


# ---------------------------------------------------------------------------
# 3. Appium 2 Logs: `mobile: getLogs`, Broadcast & Bounded Deque Ring Buffer
# ---------------------------------------------------------------------------


class TestAppium2DeviceLogsAndRingBuffer:
    def test_get_logs_parses_dicts_and_raw_logcat_syslog_lines_plus_broadcast(self) -> None:
        recorded: list[tuple[str, str, Any]] = []
        raw_android_lines = [
            "04-15 10:00:01.123  1234  1234 E AndroidRuntime: FATAL EXCEPTION: main",
            {"timestamp": "1713170402000", "level": "WARN", "tag": "Net", "message": "Slow API"},
        ]

        def android_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            recorded.append((request.method, request.url.path, body))
            if request.url.path == "/session" and request.method == "POST":
                return httpx.Response(200, json={"value": {"sessionId": "s-log-a"}})
            if request.url.path == "/session/s-log-a/execute/sync":
                script = (body or {}).get("script")
                if script == "mobile: getLogs":
                    assert body["args"] == [{"type": "logcat"}]
                    return httpx.Response(200, json={"value": raw_android_lines})
                if script in ("mobile: startLogsBroadcast", "mobile: stopLogsBroadcast"):
                    return httpx.Response(200, json={"value": None})
            return httpx.Response(200, json={"value": None})

        cfg_a = MobileDeviceConfig(platform=MobilePlatform.ANDROID, app_package="com.app.demo")
        with AppiumW3CDriver(cfg_a, transport=httpx.MockTransport(android_handler)) as drv:
            drv.start_logs_broadcast()
            ingested = drv.ingest_log_lines(
                [
                    "04-15 10:00:00.100  100  100 I StreamTag: Broadcast connected",
                    AppLogRecord(
                        timestamp="1000",
                        level="DEBUG",
                        tag="Manual",
                        message="Pre-parsed",
                        platform=MobilePlatform.ANDROID,
                    ),
                ]
            )
            assert len(ingested) == 2
            assert ingested[0].tag == "StreamTag"
            assert ingested[0].level == "INFO"
            assert ingested[0].timestamp == "04-15 10:00:00.100"

            logs = drv.device_logs(clear=True)
            assert len(logs) == 4
            assert logs[2].level == "ERROR"
            assert logs[2].tag == "AndroidRuntime"
            assert "FATAL EXCEPTION" in logs[2].message
            assert logs[3].tag == "Net"

            drv.stop_logs_broadcast()
            scripts = [
                b["script"]
                for _, p, b in recorded
                if p == "/session/s-log-a/execute/sync" and isinstance(b, dict)
            ]
            assert "mobile: startLogsBroadcast" in scripts
            assert "mobile: stopLogsBroadcast" in scripts
            assert "mobile: getLogs" in scripts
            assert not any("/se/log" in p for _, p, _ in recorded)

        # iOS syslog parsing via mobile: getLogs with type="syslog" (also covers multiline string)
        ios_raw = (
            "Apr 15 10:00:01 iPhone-15 ShopApp[1234] <Error>: *** Terminating app due to uncaught exception\n"
            "2026-04-15 10:00:02.500+0000 ShopApp[1234:5678] <Notice>: Boot complete\n"
        )

        def ios_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            if request.url.path == "/session" and request.method == "POST":
                return httpx.Response(200, json={"value": {"sessionId": "s-log-i"}})
            if (
                request.url.path == "/session/s-log-i/execute/sync"
                and (body or {}).get("script") == "mobile: getLogs"
            ):
                assert body["args"] == [{"type": "syslog"}]
                return httpx.Response(200, json={"value": ios_raw})
            return httpx.Response(200, json={"value": None})

        cfg_i = MobileDeviceConfig(platform=MobilePlatform.IOS, bundle_id="com.app.shop")
        with AppiumW3CDriver(cfg_i, transport=httpx.MockTransport(ios_handler)) as ios_drv:
            ios_logs = ios_drv.device_logs(clear=True)
            assert len(ios_logs) == 2
            assert ios_logs[0].platform == MobilePlatform.IOS
            assert ios_logs[0].level == "ERROR"
            assert ios_logs[0].tag == "ShopApp"
            assert "Terminating app" in ios_logs[0].message
            assert ios_logs[1].level == "INFO"
            assert ios_logs[1].tag == "ShopApp"

    def test_get_logs_unsupported_404_405_501_returns_buffered_logs_gracefully(self) -> None:
        for status_code in (404, 405, 501):

            def handler(request: httpx.Request, code: int = status_code) -> httpx.Response:
                body = json.loads(request.content.decode("utf-8")) if request.content else None
                if request.url.path == "/session" and request.method == "POST":
                    return httpx.Response(200, json={"value": {"sessionId": "s-unsup"}})
                if (
                    request.url.path == "/session/s-unsup/execute/sync"
                    and (body or {}).get("script") == "mobile: getLogs"
                ):
                    return httpx.Response(code, json={"value": {"error": "unknown command"}})
                return httpx.Response(200, json={"value": None})

            cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID)
            with AppiumW3CDriver(cfg, transport=httpx.MockTransport(handler)) as drv:
                drv.ingest_log_lines("04-15 10:00:05.000 1 1 W App: buffered line")
                got = drv.device_logs(clear=False)
                assert len(got) == 1
                assert got[0].message == "buffered line"

    def test_bounded_deque_log_buffer_evicts_oldest_entries(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/session" and request.method == "POST":
                return httpx.Response(200, json={"value": {"sessionId": "s-buf"}})
            if request.url.path == "/session/s-buf/execute/sync":
                body = json.loads(request.content.decode("utf-8")) if request.content else None
                if (body or {}).get("script") == "mobile: getLogs":
                    return httpx.Response(200, json={"value": []})
            return httpx.Response(200, json={"value": None})

        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID)
        with AppiumW3CDriver(
            cfg, transport=httpx.MockTransport(handler), max_log_buffer=5
        ) as drv:
            assert isinstance(drv._log_buffer, deque)
            assert drv._log_buffer.maxlen == 5

            drv.ingest_log_lines([f"04-15 10:00:0{i}.000 1 1 I Tag: msg-{i}" for i in range(10)])
            buffered = drv.device_logs(clear=False)
            assert len(buffered) == 5
            assert [r.message for r in buffered] == [f"msg-{i}" for i in range(5, 10)]


# ---------------------------------------------------------------------------
# 4. Soft-Keyboard Input Clearing, `replaceElementValue` & Focus Polling
# ---------------------------------------------------------------------------


class TestAppium2InputClearingAndFocusPolling:
    def test_fill_uses_replace_element_value_and_falls_back_on_unsupported(self) -> None:
        recorded: list[tuple[str, str, Any]] = []
        replace_status = {"code": 200}

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            recorded.append((request.method, request.url.path, body))
            path = request.url.path
            if path == "/session" and request.method == "POST":
                return httpx.Response(200, json={"value": {"sessionId": "s-fill"}})
            if path == "/session/s-fill/element" and request.method == "POST":
                return httpx.Response(200, json={"value": {_W3C_KEY: "el-input-1"}})
            if (
                path == "/session/s-fill/execute/sync"
                and (body or {}).get("script") == "mobile: replaceElementValue"
            ):
                if replace_status["code"] != 200:
                    return httpx.Response(
                        replace_status["code"],
                        json={"value": {"error": "unknown command", "message": "unsupported"}},
                    )
                return httpx.Response(200, json={"value": None})
            return httpx.Response(200, json={"value": None})

        mark = ElementMark(
            mark_id=1,
            tag="input",
            name="Email",
            accessibility_id="email_input",
            bbox=BoundingBox(x=20.0, y=100.0, width=300.0, height=48.0),
        )
        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, app_package="com.app.demo")
        with AppiumW3CDriver(cfg, transport=httpx.MockTransport(handler)) as drv:
            # 1. Primary path: mobile: replaceElementValue succeeds directly
            out1 = drv.execute_action(
                AgentAction(action=ActionType.FILL, mark_id=1, text="new@example.com"), [mark]
            )
            assert out1.success is True
            assert any(
                p == "/session/s-fill/execute/sync"
                and b
                == {
                    "script": "mobile: replaceElementValue",
                    "args": [{"elementId": "el-input-1", "text": "new@example.com"}],
                }
                for _, p, b in recorded
            )
            assert not any(p.endswith("/element/el-input-1/clear") for _, p, _ in recorded)

            # 2. Fallback path: mobile: replaceElementValue returns 404/405/501 -> W3C /clear + /value
            for code in (404, 405, 501):
                recorded.clear()
                replace_status["code"] = code
                out_fb = drv.execute_action(
                    AgentAction(action=ActionType.FILL, mark_id=1, text=f"fb-{code}"), [mark]
                )
                assert out_fb.success is True
                assert any(p == "/session/s-fill/element/el-input-1/clear" for _, p, _ in recorded)
                value_calls = [
                    b for _, p, b in recorded if p == "/session/s-fill/element/el-input-1/value"
                ]
                assert value_calls[-1]["text"] == f"fb-{code}"

    def test_coordinate_fill_polls_active_element_with_replace_fallback_and_never_sends_ctrl_a(
        self,
    ) -> None:
        recorded: list[tuple[str, str, Any]] = []
        active_polls = {"count": 0}
        clear_fails = {"flag": False}

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            recorded.append((request.method, request.url.path, body))
            path = request.url.path
            if path == "/session" and request.method == "POST":
                return httpx.Response(200, json={"value": {"sessionId": "s-focus"}})
            if path == "/session/s-focus/element" and request.method == "POST":
                return httpx.Response(404, json={"value": {"error": "no such element"}})
            if path == "/session/s-focus/element/active" and request.method == "GET":
                active_polls["count"] += 1
                # First poll: not focused yet; second poll: focus acquired!
                if active_polls["count"] == 1:
                    return httpx.Response(404, json={"value": {"error": "no such element"}})
                return httpx.Response(200, json={"value": {_W3C_KEY: "el-focused-7"}})
            if path == "/session/s-focus/element/el-focused-7/clear":
                if clear_fails["flag"]:
                    return httpx.Response(500, json={"value": {"error": "invalid element state"}})
                return httpx.Response(200, json={"value": None})
            return httpx.Response(200, json={"value": None})

        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, app_package="com.app.demo")
        with AppiumW3CDriver(
            cfg,
            transport=httpx.MockTransport(handler),
            focus_timeout_s=0.3,
            focus_poll_interval_s=0.01,
        ) as drv:
            # Polls twice until focus acquired, clears via /clear, then sends keys
            out = drv.execute_action(
                AgentAction(action=ActionType.FILL, x=150.0, y=300.0, text="hello"), []
            )
            assert out.success is True
            assert active_polls["count"] == 2
            assert any(p == "/session/s-focus/element/el-focused-7/clear" for _, p, _ in recorded)

            # When /clear fails, falls back to mobile: replaceElementValue with empty string
            recorded.clear()
            active_polls["count"] = 2
            clear_fails["flag"] = True
            out2 = drv.execute_action(
                AgentAction(action=ActionType.FILL, x=150.0, y=300.0, text="world"), []
            )
            assert out2.success is True
            assert any(
                p == "/session/s-focus/execute/sync"
                and b
                == {
                    "script": "mobile: replaceElementValue",
                    "args": [{"elementId": "el-focused-7", "text": ""}],
                }
                for _, p, b in recorded
            )

            # Verify ZERO Ctrl+A (\uE009) or Cmd+A (\uE03D) anywhere
            for _, p, b in recorded:
                if p == "/session/s-focus/actions" and isinstance(b, dict):
                    for dev in b["actions"]:
                        for step in dev["actions"]:
                            assert step.get("value") not in ("\uE009", "\uE03D")

    def test_focus_poll_returns_immediately_when_active_endpoint_unsupported(self) -> None:
        for code in (404, 405, 501):
            polls = {"count": 0}

            def handler(
                request: httpx.Request, status: int = code, counter: dict[str, int] = polls
            ) -> httpx.Response:
                if request.url.path == "/session" and request.method == "POST":
                    return httpx.Response(200, json={"value": {"sessionId": "s-fast"}})
                if request.url.path == "/session/s-fast/element/active":
                    counter["count"] += 1
                    return httpx.Response(status, json={"value": {"error": "unknown command"}})
                return httpx.Response(200, json={"value": None})

            cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID)
            with AppiumW3CDriver(
                cfg,
                transport=httpx.MockTransport(handler),
                focus_timeout_s=5.0,
                focus_poll_interval_s=1.0,
            ) as drv:
                assert drv._poll_active_element() is None
                assert polls["count"] == 1


# ---------------------------------------------------------------------------
# 5. Dynamic Android & iOS `current_url()` + `_last_native_source`
# ---------------------------------------------------------------------------


class TestDynamicCurrentUrlAndWebViewNativeSource:
    def test_android_current_url_tracks_live_activity_and_resolves_package(self) -> None:
        state = {"activity": ".LoginActivity", "package": "com.shop.app"}

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            if request.url.path == "/session" and request.method == "POST":
                return httpx.Response(200, json={"value": {"sessionId": "s-and-url"}})
            if request.url.path == "/session/s-and-url/execute/sync":
                script = (body or {}).get("script")
                if script == "mobile: getCurrentActivity":
                    return httpx.Response(200, json={"value": state["activity"]})
                if script == "mobile: getCurrentPackage":
                    return httpx.Response(200, json={"value": state["package"]})
            return httpx.Response(200, json={"value": None})

        # No app_package configured -> dynamically resolved via mobile: getCurrentPackage
        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, device_name="Pixel 8")
        with AppiumW3CDriver(cfg, transport=httpx.MockTransport(handler)) as drv:
            assert drv.current_url() == "android://com.shop.app/.LoginActivity"

            # Screen transitions to fully-qualified activity with leading slash -> no double slash
            state["activity"] = "/com.shop.app.CheckoutActivity"
            assert drv.current_url() == "android://com.shop.app/com.shop.app.CheckoutActivity"
            assert drv.title() == "/com.shop.app.CheckoutActivity"

            # Activity returns empty/None -> preserves last resolved URL cleanly
            state["activity"] = ""
            assert drv.current_url() == "android://com.shop.app/com.shop.app.CheckoutActivity"

    def test_ios_current_url_resolves_active_bundle_and_distinguishes_screens_deterministically(
        self,
    ) -> None:
        cart_xml = (
            '<AppiumAUT><XCUIElementTypeApplication name="Shop">'
            '<XCUIElementTypeNavigationBar name="Shopping Cart" visible="true"/>'
            '<XCUIElementTypeButton name="checkout_btn" label="Checkout" '
            'x="20" y="200" width="350" height="44" visible="true" enabled="true"/>'
            "</XCUIElementTypeApplication></AppiumAUT>"
        )
        payment_xml = (
            '<AppiumAUT><XCUIElementTypeApplication name="Shop">'
            '<XCUIElementTypeNavigationBar name="Payment Details" visible="true"/>'
            '<XCUIElementTypeButton name="pay_btn" label="Pay $42" '
            'x="20" y="260" width="350" height="44" visible="true" enabled="true"/>'
            "</XCUIElementTypeApplication></AppiumAUT>"
        )
        state = {"xml": cart_xml, "bundle": "com.example.shop.ios"}

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            path = request.url.path
            if path == "/session" and request.method == "POST":
                return httpx.Response(200, json={"value": {"sessionId": "s-ios-url"}})
            if path == "/session/s-ios-url/source":
                return httpx.Response(200, json={"value": state["xml"]})
            if (
                path == "/session/s-ios-url/execute/sync"
                and (body or {}).get("script") == "mobile: activeAppInfo"
            ):
                return httpx.Response(200, json={"value": {"bundleId": state["bundle"]}})
            return httpx.Response(200, json={"value": None})

        cfg = MobileDeviceConfig(platform=MobilePlatform.IOS, device_name="iPhone 15")
        with AppiumW3CDriver(
            cfg, transport=httpx.MockTransport(handler), include_screenshots=False
        ) as drv:
            # Before any snapshot -> ios://<bundle_id>
            assert drv.current_url() == "ios://com.example.shop.ios"

            # After Cart snapshot -> deterministic slug + 8-char hash
            snap_cart = drv.snapshot()
            assert snap_cart.url.startswith("ios://com.example.shop.ios/shopping-cart-")
            suffix_cart = snap_cart.url.rsplit("/", 1)[-1]
            assert len(suffix_cart.rsplit("-", 1)[-1]) == 8
            # Calling again on same screen is deterministic
            assert drv.current_url() == snap_cart.url

            # After Payment screen -> distinct screen URI!
            state["xml"] = payment_xml
            snap_pay = drv.snapshot()
            assert snap_pay.url.startswith("ios://com.example.shop.ios/payment-details-")
            assert snap_pay.url != snap_cart.url

    def test_switch_context_to_webview_preserves_last_native_source(self) -> None:
        native_xml = (
            '<hierarchy rotation="0">'
            '<android.webkit.WebView bounds="[0,220][1080,2280]" displayed="true"/>'
            "</hierarchy>"
        )

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/session" and request.method == "POST":
                return httpx.Response(200, json={"value": {"sessionId": "s-wv-src"}})
            if path == "/session/s-wv-src/source":
                return httpx.Response(200, json={"value": native_xml})
            return httpx.Response(200, json={"value": None})

        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, app_package="com.app.hybrid")
        with AppiumW3CDriver(
            cfg, transport=httpx.MockTransport(handler), include_screenshots=False
        ) as drv:
            drv.snapshot()
            drv.switch_context("WEBVIEW_com.app.hybrid")
            assert drv._last_native_source == native_xml


# ---------------------------------------------------------------------------
# 6. Transport Reliability: Transient Retries & Stale-Element Recovery
# ---------------------------------------------------------------------------


class TestTransportRetriesAndStaleRecovery:
    def test_transient_transport_and_5xx_retries_but_never_retries_4xx(self) -> None:
        counts = {"source": 0, "back": 0, "contexts": 0, "url": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/session" and request.method == "POST":
                return httpx.Response(200, json={"value": {"sessionId": "s-retry"}})
            if path == "/session/s-retry/source":
                counts["source"] += 1
                if counts["source"] == 1:
                    raise httpx.ConnectError("transient socket reset")
                if counts["source"] == 2:
                    return httpx.Response(503, json={"value": {"error": "service unavailable"}})
                return httpx.Response(200, json={"value": "<hierarchy/>"})
            if path == "/session/s-retry/back":
                counts["back"] += 1
                if counts["back"] == 1:
                    raise httpx.ReadTimeout("temporary read timeout")
                if counts["back"] == 2:
                    return httpx.Response(502, json={"value": {"error": "bad gateway"}})
                return httpx.Response(200, json={"value": None})
            if path == "/session/s-retry/contexts":
                counts["contexts"] += 1
                if counts["contexts"] == 1:
                    raise httpx.RemoteProtocolError("server closed connection")
                if counts["contexts"] == 2:
                    return httpx.Response(504, json={"value": {"error": "gateway timeout"}})
                return httpx.Response(200, json={"value": ["NATIVE_APP"]})
            if path == "/session/s-retry/url" and request.method == "POST":
                counts["url"] += 1
                return httpx.Response(
                    400, json={"value": {"error": "invalid argument", "message": "bad url"}}
                )
            return httpx.Response(200, json={"value": None})

        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID)
        with AppiumW3CDriver(
            cfg,
            transport=httpx.MockTransport(handler),
            max_retries=2,
            retry_backoff_s=0.0,
        ) as drv:
            # ConnectError -> 503 -> 200 succeeds on 3rd attempt
            assert drv.page_source() == "<hierarchy/>"
            assert counts["source"] == 3

            # ReadTimeout -> 502 -> 200 succeeds on 3rd attempt
            out = drv.execute_action(AgentAction(action=ActionType.PRESS_BACK), [])
            assert out.success is True
            assert counts["back"] == 3

            # RemoteProtocolError -> 504 -> 200 succeeds on 3rd attempt
            assert drv.contexts() == ["NATIVE_APP"]
            assert counts["contexts"] == 3

            # 400 Bad Request MUST NOT be retried
            with pytest.raises(httpx.HTTPStatusError):
                drv.open_deep_link("https://example.com/bad")
            assert counts["url"] == 1

    def test_stale_element_recovery_for_click_replace_clear_and_coordinate_fallback(self) -> None:
        recorded: list[tuple[str, str, Any]] = []
        state: dict[str, Any] = {
            "find_seq": 0,
            "stale_ids": {"el-1"},
            "replace_supported": True,
        }

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            recorded.append((request.method, request.url.path, body))
            path = request.url.path
            if path == "/session" and request.method == "POST":
                return httpx.Response(200, json={"value": {"sessionId": "s-stale"}})
            if path == "/session/s-stale/element" and request.method == "POST":
                state["find_seq"] += 1
                return httpx.Response(
                    200, json={"value": {_W3C_KEY: f"el-{state['find_seq']}"}}
                )
            if path.endswith("/click"):
                eid = path.split("/")[-2]
                if eid in state["stale_ids"]:
                    return httpx.Response(
                        404,
                        json={
                            "value": {
                                "error": "stale element reference",
                                "message": "Cached element is no longer attached",
                            }
                        },
                    )
                return httpx.Response(200, json={"value": None})
            if path == "/session/s-stale/execute/sync":
                script = (body or {}).get("script")
                if script == "mobile: replaceElementValue":
                    if not state["replace_supported"]:
                        return httpx.Response(
                            404, json={"value": {"error": "unknown command"}}
                        )
                    eid = body["args"][0]["elementId"]
                    if eid in state["stale_ids"]:
                        return httpx.Response(
                            404,
                            json={
                                "value": {
                                    "error": "stale element reference",
                                    "message": "The element is stale",
                                }
                            },
                        )
                    return httpx.Response(200, json={"value": None})
            if path.endswith(("/clear", "/value")):
                eid = path.split("/")[-2]
                if eid in state["stale_ids"]:
                    return httpx.Response(
                        404,
                        json={
                            "value": {
                                "error": "stale element reference",
                                "message": "stale element",
                            }
                        },
                    )
                return httpx.Response(200, json={"value": None})
            if path == "/session/s-stale/element/active":
                return httpx.Response(404, json={"value": {"error": "unknown command"}})
            return httpx.Response(200, json={"value": None})

        btn = ElementMark(
            mark_id=1,
            tag="button",
            name="Submit",
            accessibility_id="submit_btn",
            bbox=BoundingBox(x=40.0, y=500.0, width=200.0, height=60.0),
        )
        inp = ElementMark(
            mark_id=2,
            tag="input",
            name="Email",
            accessibility_id="email_box",
            bbox=BoundingBox(x=40.0, y=200.0, width=300.0, height=50.0),
        )
        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, app_package="com.app.demo")
        with AppiumW3CDriver(cfg, transport=httpx.MockTransport(handler)) as drv:
            # 1. Click stale on el-1 -> re-finds el-2 -> succeeds!
            out_click = drv.execute_action(AgentAction(action=ActionType.TAP, mark_id=1), [btn])
            assert out_click.success is True
            assert any(p == "/session/s-stale/element/el-1/click" for _, p, _ in recorded)
            assert any(p == "/session/s-stale/element/el-2/click" for _, p, _ in recorded)

            # 2. Click stale on BOTH el-3 and el-4 -> falls back to W3C coordinate tap!
            recorded.clear()
            state["stale_ids"] = {"el-3", "el-4"}
            out_click_fb = drv.execute_action(AgentAction(action=ActionType.TAP, mark_id=1), [btn])
            assert out_click_fb.success is True
            action_calls = [b for _, p, b in recorded if p == "/session/s-stale/actions"]
            assert len(action_calls) == 1
            _assert_all_pointer_moves_have_viewport_origin(action_calls[0]["actions"])

            # 3. mobile: replaceElementValue stale on el-5 -> re-finds el-6 -> succeeds!
            recorded.clear()
            state["stale_ids"] = {"el-5"}
            out_fill = drv.execute_action(
                AgentAction(action=ActionType.FILL, mark_id=2, text="a@b.com"), [inp]
            )
            assert out_fill.success is True
            replace_eids = [
                b["args"][0]["elementId"]
                for _, p, b in recorded
                if p == "/session/s-stale/execute/sync"
                and isinstance(b, dict)
                and b.get("script") == "mobile: replaceElementValue"
            ]
            assert replace_eids == ["el-5", "el-6"]

            # 4. W3C /clear stale when replaceElementValue unsupported -> re-finds el-8 -> succeeds!
            recorded.clear()
            state["replace_supported"] = False
            state["stale_ids"] = {"el-7"}
            out_w3c_fill = drv.execute_action(
                AgentAction(action=ActionType.FILL, mark_id=2, text="c@d.com"), [inp]
            )
            assert out_w3c_fill.success is True
            assert any(p == "/session/s-stale/element/el-7/clear" for _, p, _ in recorded)
            assert any(p == "/session/s-stale/element/el-8/clear" for _, p, _ in recorded)
            assert any(p == "/session/s-stale/element/el-8/value" for _, p, _ in recorded)

            # 5. Still stale on both el-9 and el-10 -> coordinate tap + bounded backspaces + keys!
            recorded.clear()
            state["stale_ids"] = {"el-9", "el-10"}
            out_fill_fb = drv.execute_action(
                AgentAction(action=ActionType.FILL, mark_id=2, text="ok"), [inp]
            )
            assert out_fill_fb.success is True
            action_calls = [b for _, p, b in recorded if p == "/session/s-stale/actions"]
            assert len(action_calls) == 3  # tap + backspaces + send_keys


# ---------------------------------------------------------------------------
# 7. Action Marker Drawer & Zero Private `reinwright` Imports / Legacy Paths
# ---------------------------------------------------------------------------


class TestPublicAPIBoundaryAndActionMarker:
    def test_lazy_pillow_action_marker_draws_marker_preserving_dimensions(self) -> None:
        raw_png = make_png_bytes(width=390, height=844, color=(255, 255, 255))
        marked = draw_mobile_action_marker(
            raw_png,
            195.0,
            422.0,
            label="TAP #1",
            viewport_width=390,
            viewport_height=844,
        )
        assert marked != raw_png
        with Image.open(io.BytesIO(marked)) as img:
            assert img.size == (390, 844)
            # Center pixel at (195, 422) is painted crimson
            assert img.getpixel((195, 422))[:3] != (255, 255, 255)

        # Also verify AppiumW3CDriver capture_action_screenshots=True uses it cleanly
        png_b64 = base64.b64encode(raw_png).decode("ascii")

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/session" and request.method == "POST":
                return httpx.Response(
                    200,
                    json={
                        "value": {
                            "sessionId": "s-shot",
                            "capabilities": {"deviceScreenSize": "390x844"},
                        }
                    },
                )
            if request.url.path == "/session/s-shot/screenshot":
                return httpx.Response(200, json={"value": png_b64})
            return httpx.Response(200, json={"value": None})

        cfg = MobileDeviceConfig(platform=MobilePlatform.IOS, bundle_id="com.app.demo")
        with AppiumW3CDriver(
            cfg,
            transport=httpx.MockTransport(handler),
            include_screenshots=True,
            capture_action_screenshots=True,
        ) as drv:
            out = drv.execute_action(AgentAction(action=ActionType.TAP, x=195.0, y=422.0), [])
            assert out.success is True
            assert out.screenshot_b64 is not None
            assert out.screenshot_b64 != png_b64

    def test_zero_private_reinwright_imports_and_zero_appium1_endpoints(self) -> None:
        allowed_public_roots = {
            "reinwright",
            "reinwright.plugins",
            "reinwright.protocols",
            "reinwright.types",
            "reinwright.exceptions",
            "reinwright.redaction",
        }
        for filename in ("appium_driver.py", "gestures.py"):
            path = _SRC_DIR / filename
            source = path.read_text(encoding="utf-8")

            # Verify ZERO deprecated Appium 1.x endpoints anywhere in source
            for forbidden_endpoint in ("/appium/device/", "/appium/app/", "/se/log"):
                assert forbidden_endpoint not in source, (
                    f"Deprecated Appium 1.x endpoint {forbidden_endpoint!r} found in {filename}"
                )

            # Verify ZERO private reinwright imports via AST
            tree = ast.parse(source, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module:
                    if node.module == "reinwright" or node.module.startswith("reinwright."):
                        assert not node.module.startswith("reinwright.core"), (
                            f"Private core import in {filename}: {node.module}"
                        )
                        assert not node.module.startswith("reinwright.harness"), (
                            f"Private harness import in {filename}: {node.module}"
                        )
                        assert node.module in allowed_public_roots, (
                            f"Non-public reinwright module in {filename}: {node.module}"
                        )
                        for alias in node.names:
                            assert not alias.name.startswith("_"), (
                                f"Private symbol import in {filename}: {node.module}.{alias.name}"
                            )
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        assert not alias.name.startswith("reinwright.core")
                        assert not alias.name.startswith("reinwright.harness")
