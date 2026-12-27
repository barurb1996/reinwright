"""100% offline hardening tests for AppiumW3CDriver (moved from core tests)."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from reinwright_mobile.appium_driver import AppiumW3CDriver
from reinwright_mobile.types import MobileDeviceConfig, MobilePlatform

from conftest import make_png_bytes
from reinwright.types import ActionType, AgentAction, BoundingBox, ElementMark

# 5-9. AppiumW3CDriver WebView, local_storage, device_logs, open_deep_link, FILL
# ---------------------------------------------------------------------------


def _build_appium_server(
    *,
    initial_context: str = "NATIVE_APP",
    expose_get_context: bool = True,
    webview_dom: dict[str, Any] | None = None,
    webview_storage: dict[str, Any] | None = None,
    webview_url: str = "https://shop.example.test/checkout",
    webview_title: str = "Mobile Checkout",
    html_source: str = "<!DOCTYPE html><html><body><br><input id='x'></body></html>",
    fail_deep_link: bool = False,
    fail_post_url: bool = False,
    enable_element_lookup: bool = True,
    logs_provider: Callable[[], list[dict[str, Any]]] | None = None,
) -> tuple[httpx.MockTransport, list[tuple[str, str, Any]], dict[str, Any]]:
    png_b64 = base64.b64encode(make_png_bytes(width=390, height=844)).decode("ascii")
    recorded: list[tuple[str, str, Any]] = []
    state: dict[str, Any] = {
        "context": initial_context,
        "url": webview_url,
        "title": webview_title,
        "source_calls": 0,
    }

    default_dom = {
        "viewportWidth": 390,
        "viewportHeight": 844,
        "textExcerpt": "Checkout Total: $89.50\nFree shipping unlocked",
        "offscreenSummary": ['OFF-SCREEN BELOW VIEWPORT: <button> [CTA] "Place Order"'],
        "elements": [
            {
                "tag": "input",
                "role": "textbox",
                "name": "Promo Code",
                "text": "",
                "placeholder": "Enter code",
                "aria_label": "Promo Code",
                "input_type": "text",
                "selector": "#promo-code",
                "bbox": {"x": 20.0, "y": 140.0, "width": 350.0, "height": 44.0},
                "disabled": False,
                "visible": True,
            },
            {
                "tag": "button",
                "role": "button",
                "name": "Pay Now",
                "text": "Pay Now",
                "selector": "#pay-btn",
                "bbox": {"x": 20.0, "y": 220.0, "width": 350.0, "height": 48.0},
                "disabled": False,
                "visible": True,
            },
        ],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        recorded.append((request.method, request.url.path, body))
        path = request.url.path

        if request.method == "POST" and path == "/session":
            return httpx.Response(200, json={"value": {"sessionId": "s-p1", "capabilities": {}}})
        if request.method == "DELETE" and path == "/session/s-p1":
            return httpx.Response(200, json={"value": None})
        if request.method == "GET" and path == "/session/s-p1/context":
            if not expose_get_context:
                return httpx.Response(404, json={"value": {"error": "unknown command"}})
            return httpx.Response(200, json={"value": state["context"]})
        if request.method == "POST" and path == "/session/s-p1/context":
            state["context"] = body["name"]
            return httpx.Response(200, json={"value": None})
        if request.method == "GET" and path == "/session/s-p1/contexts":
            return httpx.Response(200, json={"value": ["NATIVE_APP", "WEBVIEW_com.example.shop"]})
        if request.method == "GET" and path == "/session/s-p1/source":
            state["source_calls"] += 1
            if state["context"].upper().startswith("WEBVIEW"):
                return httpx.Response(200, json={"value": html_source})
            return httpx.Response(200, json={"value": '<hierarchy rotation="0"></hierarchy>'})
        if request.method == "GET" and path == "/session/s-p1/screenshot":
            return httpx.Response(200, json={"value": png_b64})
        if request.method == "GET" and path == "/session/s-p1/url":
            return httpx.Response(200, json={"value": state["url"]})
        if request.method == "GET" and path == "/session/s-p1/title":
            return httpx.Response(200, json={"value": state["title"]})
        if request.method == "POST" and path == "/session/s-p1/url":
            if fail_post_url:
                return httpx.Response(500, json={"value": {"error": "navigation failed"}})
            if isinstance(body, dict) and body.get("url"):
                state["url"] = str(body["url"])
            return httpx.Response(200, json={"value": None})
        if request.method == "POST" and path == "/session/s-p1/execute/sync":
            script = str((body or {}).get("script") or "")
            if script == "mobile: deepLink":
                if fail_deep_link:
                    return httpx.Response(500, json={"value": {"error": "activity not found"}})
                return httpx.Response(200, json={"value": None})
            if script == "mobile: getLogs":
                entries = logs_provider() if logs_provider is not None else []
                return httpx.Response(200, json={"value": entries})
            if "localStorage" in script:
                return httpx.Response(
                    200,
                    json={
                        "value": (
                            webview_storage
                            if webview_storage is not None
                            else {"theme": "dark", "cart_count": 3}
                        )
                    },
                )
            if "document.body.innerText" in script and "INTERACTIVE_SELECTOR" not in script:
                return httpx.Response(
                    200, json={"value": "Checkout Total: $89.50\nFree shipping unlocked"}
                )
            if "INTERACTIVE_SELECTOR" in script:
                return httpx.Response(
                    200, json={"value": webview_dom if webview_dom is not None else default_dom}
                )
            return httpx.Response(200, json={"value": None})
        if request.method == "POST" and path == "/session/s-p1/element":
            if not enable_element_lookup:
                return httpx.Response(404, json={"value": {"error": "no such element"}})
            return httpx.Response(
                200,
                json={"value": {"element-6066-11e4-a52e-4f735466cecf": "el-web-1"}},
            )
        if request.method == "POST" and path in (
            "/session/s-p1/element/el-web-1/click",
            "/session/s-p1/element/el-web-1/clear",
            "/session/s-p1/element/el-web-1/value",
            "/session/s-p1/actions",
        ):
            return httpx.Response(200, json={"value": None})
        return httpx.Response(404, json={"value": {"error": f"unhandled {request.method} {path}"}})

    return httpx.MockTransport(handler), recorded, state


class TestAppiumW3CDriverWebViewAndHardening:
    def test_webview_snapshot_uses_js_dom_extraction_without_xml_crash(self) -> None:
        transport, recorded, state = _build_appium_server(initial_context="NATIVE_APP")
        cfg = MobileDeviceConfig(
            platform=MobilePlatform.ANDROID,
            device_name="Pixel 8",
            app_package="com.example.shop",
            app_activity=".MainActivity",
        )
        with AppiumW3CDriver(cfg, transport=transport) as driver:
            driver.switch_context("WEBVIEW_com.example.shop")
            snap = driver.snapshot()

            # Must NOT have called GET /source or crashed trying ET.fromstring on unclosed HTML
            assert state["source_calls"] == 0
            assert snap.url == "https://shop.example.test/checkout"
            assert snap.title == "Mobile Checkout"
            assert snap.viewport_width == 390
            assert snap.viewport_height == 844
            assert "Checkout Total: $89.50" in snap.text_excerpt
            assert len(snap.marks) == 2
            assert snap.marks[0].tag == "input"
            assert snap.marks[0].selector == "#promo-code"
            assert snap.marks[1].tag == "button"
            assert snap.marks[1].name == "Pay Now"
            assert snap.offscreen_summary == [
                'OFF-SCREEN BELOW VIEWPORT: <button> [CTA] "Place Order"'
            ]
            assert snap.screenshot_b64 is not None
            assert snap.annotated_screenshot_b64 is not None
            assert snap.annotated_screenshot_b64 != snap.screenshot_b64

            # page_text() in WebView also uses execute/sync rather than XML parsing
            assert "Free shipping unlocked" in driver.page_text()
            assert state["source_calls"] == 0

            # WebView TAP locates element by CSS selector
            tap_out = driver.execute_action(
                AgentAction(action=ActionType.TAP, mark_id=2),
                snap.marks,
            )
            assert tap_out.success is True
            el_lookups = [b for _, p, b in recorded if p == "/session/s-p1/element"]
            assert el_lookups[-1] == {"using": "css selector", "value": "#pay-btn"}

    def test_webview_context_autodetected_via_get_context_endpoint(self) -> None:
        # Simulate Appium starting directly in WEBVIEW (e.g., autoWebview=True) without switch_context()
        transport, _recorded, state = _build_appium_server(
            initial_context="WEBVIEW_com.example.shop",
            expose_get_context=True,
        )
        cfg = MobileDeviceConfig(
            platform=MobilePlatform.ANDROID,
            device_name="Pixel 8",
            app_package="com.example.shop",
        )
        with AppiumW3CDriver(cfg, transport=transport) as driver:
            assert driver.current_context == "NATIVE_APP"  # before first refresh
            snap = driver.snapshot()
            assert driver.current_context == "WEBVIEW_com.example.shop"
            assert state["source_calls"] == 0
            assert len(snap.marks) == 2
            assert snap.title == "Mobile Checkout"
            assert snap.url == "https://shop.example.test/checkout"

    def test_local_storage_native_vs_webview(self) -> None:
        transport, recorded, _state = _build_appium_server(
            initial_context="NATIVE_APP",
            webview_storage={"auth_mode": "oauth", "items": 5},
        )
        cfg = MobileDeviceConfig(
            platform=MobilePlatform.IOS,
            device_name="iPhone 15",
            bundle_id="com.example.shop",
        )
        with AppiumW3CDriver(cfg, transport=transport) as driver:
            # Native context returns {} without executing JS
            assert driver.local_storage() == {}
            exec_before = [p for _, p, _ in recorded if p == "/session/s-p1/execute/sync"]
            assert exec_before == []

            # WebView context executes JS via /execute/sync and stringifies values
            driver.switch_context("WEBVIEW_12345")
            storage = driver.local_storage()
            assert storage == {"auth_mode": "oauth", "items": "5"}
            exec_after = [b for _, p, b in recorded if p == "/session/s-p1/execute/sync"]
            assert len(exec_after) == 1
            assert "localStorage" in exec_after[0]["script"]

    def test_device_logs_clear_true_flushes_buffer_for_non_draining_and_draining_servers(
        self,
    ) -> None:
        # Case A: Non-draining server that keeps returning historical log entries
        server_logs: list[dict[str, Any]] = [
            {
                "timestamp": "1001",
                "level": "ERROR",
                "tag": "Shop",
                "message": "Network timeout",
            }
        ]
        transport, _recorded, _state = _build_appium_server(
            logs_provider=lambda: list(server_logs),
        )
        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, device_name="Pixel 8")
        with AppiumW3CDriver(cfg, transport=transport) as driver:
            first = driver.device_logs(clear=False)
            assert len(first) == 1
            assert first[0].message == "Network timeout"

            # Repeated clear=False preserves buffer without duplicating
            second = driver.device_logs(clear=False)
            assert len(second) == 1

            # clear=True returns buffered entries and flushes internal buffer
            cleared = driver.device_logs(clear=True)
            assert len(cleared) == 1
            assert cleared[0].message == "Network timeout"

            # Next call returns [] even though the server still returns the old entry
            assert driver.device_logs() == []

            # When a genuinely new log arrives, only the new entry is returned
            server_logs.append(
                {
                    "timestamp": "1002",
                    "level": "WARN",
                    "tag": "Shop",
                    "message": "Retrying request",
                }
            )
            after_new = driver.device_logs()
            assert len(after_new) == 1
            assert after_new[0].message == "Retrying request"

        # Case B: Draining server (returns entries once, then [])
        queue: list[list[dict[str, Any]]] = [
            [{"timestamp": "2001", "level": "INFO", "tag": "App", "message": "Booted"}],
            [],
            [{"timestamp": "2002", "level": "ERROR", "tag": "App", "message": "Crash"}],
            [],
        ]

        def _drain() -> list[dict[str, Any]]:
            return queue.pop(0) if queue else []

        transport_b, _, _ = _build_appium_server(logs_provider=_drain)
        with AppiumW3CDriver(cfg, transport=transport_b) as driver_b:
            assert [r.message for r in driver_b.device_logs(clear=False)] == ["Booted"]
            # Second clear=False retains buffered log even though server returned []
            assert [r.message for r in driver_b.device_logs(clear=False)] == ["Booted"]
            # clear=True merges newly arrived "Crash", returns both, and clears buffer
            assert [r.message for r in driver_b.device_logs(clear=True)] == ["Booted", "Crash"]
            # Subsequent read is empty
            assert driver_b.device_logs() == []

    def test_open_deep_link_only_updates_last_url_after_http_success(self) -> None:
        # Android mobile: deepLink failure -> _last_url MUST NOT change
        transport_fail, _, _ = _build_appium_server(fail_deep_link=True)
        cfg_android = MobileDeviceConfig(
            platform=MobilePlatform.ANDROID,
            device_name="Pixel 8",
            app_package="com.example.shop",
            app_activity=".MainActivity",
        )
        with AppiumW3CDriver(cfg_android, transport=transport_fail) as driver:
            initial_url = driver.current_url()
            assert initial_url == "android://com.example.shop/.MainActivity"
            with pytest.raises(httpx.HTTPStatusError):
                driver.open_deep_link("shop://broken/route")
            assert driver.current_url() == initial_url

        # POST /url failure (iOS & WebView) -> _last_url MUST NOT change
        transport_url_fail, _, _ = _build_appium_server(fail_post_url=True)
        cfg_ios = MobileDeviceConfig(
            platform=MobilePlatform.IOS,
            device_name="iPhone 15",
            bundle_id="com.example.shop",
        )
        with AppiumW3CDriver(cfg_ios, transport=transport_url_fail) as ios_driver:
            initial_ios_url = ios_driver.current_url()
            assert initial_ios_url == "ios://com.example.shop"
            with pytest.raises(httpx.HTTPStatusError):
                ios_driver.open_deep_link("shop://checkout/fail")
            assert ios_driver.current_url() == initial_ios_url

        # HTTP success updates _last_url
        transport_ok, _, _ = _build_appium_server(fail_deep_link=False, fail_post_url=False)
        with AppiumW3CDriver(cfg_android, transport=transport_ok) as ok_driver:
            ok_driver.open_deep_link("shop://product/99")
            assert ok_driver.current_url() == "shop://product/99"

    def test_fill_fallback_clears_existing_text_before_typing_android_and_ios(self) -> None:
        # Android fallback (element lookup & active element 404): tap -> bounded Backspaces (NEVER Ctrl+A) -> send keys
        transport_android, recorded_android, _ = _build_appium_server(enable_element_lookup=False)
        cfg_android = MobileDeviceConfig(
            platform=MobilePlatform.ANDROID,
            device_name="Pixel 8",
            app_package="com.example.shop",
        )
        mark = ElementMark(
            mark_id=1,
            tag="input",
            name="Search",
            accessibility_id="search_box",
            bbox=BoundingBox(x=40.0, y=100.0, width=300.0, height=50.0),
        )
        with AppiumW3CDriver(cfg_android, transport=transport_android) as driver:
            out_fill = driver.execute_action(
                AgentAction(action=ActionType.FILL, mark_id=1, text="shoes"),
                [mark],
            )
            assert out_fill.success is True
            action_payloads = [b for _, p, b in recorded_android if p == "/session/s-p1/actions"]
            # 1: pointer tap (with origin=viewport), 2: bounded Backspaces, 3: type "shoes"
            assert len(action_payloads) == 3
            assert action_payloads[0]["actions"][0]["type"] == "pointer"
            assert action_payloads[0]["actions"][0]["actions"][0]["origin"] == "viewport"

            clear_keys = action_payloads[1]["actions"][0]["actions"]
            clear_values = [(step["type"], step["value"]) for step in clear_keys]
            assert ("keyDown", "\uE003") in clear_values  # Backspace
            assert all(val not in ("\uE009", "\uE03D") for _, val in clear_values)

            typed_keys = action_payloads[2]["actions"][0]["actions"]
            typed_chars = "".join(step["value"] for step in typed_keys if step["type"] == "keyDown")
            assert typed_chars == "shoes"

            # TYPE fallback does NOT send clearing backspaces
            recorded_android.clear()
            out_type = driver.execute_action(
                AgentAction(action=ActionType.TYPE, mark_id=1, text="more"),
                [mark],
            )
            assert out_type.success is True
            type_payloads = [b for _, p, b in recorded_android if p == "/session/s-p1/actions"]
            assert len(type_payloads) == 2  # pointer tap + send keys only

        # iOS fallback also uses bounded Backspaces and NEVER sends desktop Cmd+A (\uE03D)
        transport_ios, recorded_ios, _ = _build_appium_server(enable_element_lookup=False)
        cfg_ios = MobileDeviceConfig(
            platform=MobilePlatform.IOS,
            device_name="iPhone 15",
            bundle_id="com.example.shop",
        )
        with AppiumW3CDriver(cfg_ios, transport=transport_ios) as ios_driver:
            out_ios = ios_driver.execute_action(
                AgentAction(action=ActionType.FILL, x=150.0, y=200.0, text="boots"),
                [],
            )
            assert out_ios.success is True
            ios_payloads = [b for _, p, b in recorded_ios if p == "/session/s-p1/actions"]
            assert len(ios_payloads) == 3
            ios_clear_values = [
                (step["type"], step["value"]) for step in ios_payloads[1]["actions"][0]["actions"]
            ]
            assert ("keyDown", "\uE003") in ios_clear_values  # Backspace
            assert all(val not in ("\uE009", "\uE03D") for _, val in ios_clear_values)
