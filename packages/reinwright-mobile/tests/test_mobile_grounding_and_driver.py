"""100% offline tests for mobile XML grounding, AppiumW3CDriver, FakeMobileDriver,
mobile web emulation profiles/gestures, and mobile visual diff masks.
"""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from PIL import Image, ImageDraw
from reinwright_mobile import (
    AppiumW3CDriver,
    FakeMobileDriver,
    MobileGrounding,
    annotate_mobile_screenshot,
    detect_mobile_platform,
    extract_page_text_from_xml,
    parse_android_bounds,
    parse_mobile_xml,
)
from reinwright_mobile.protocols import MobileDriver
from reinwright_mobile.types import (
    AppLogRecord,
    MobileDeviceConfig,
    MobilePlatform,
)
from reinwright_mobile.visual import default_mobile_mask_regions

from conftest import make_png_bytes
from reinwright.core.driver import (
    DEVICE_PROFILES,
    PlaywrightDriver,
    build_device_context_options,
    resolve_device_profile,
)
from reinwright.core.visual import compare_screenshots
from reinwright.protocols import BrowserDriver
from reinwright.types import (
    ActionType,
    AgentAction,
    DeviceProfile,
)

ANDROID_SAMPLE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <android.widget.FrameLayout bounds="[0,0][1080,1920]" clickable="false" enabled="true" displayed="true">
    <android.widget.LinearLayout bounds="[0,0][1080,1920]" clickable="false" enabled="true" displayed="true">
      <android.widget.TextView text="Welcome Back" bounds="[40,120][600,200]" clickable="false" enabled="true" displayed="true"/>
      <android.widget.EditText
          class="android.widget.EditText"
          resource-id="com.example.shop:id/email_field"
          content-desc="Email input"
          text=""
          bounds="[60,260][1020,380]"
          clickable="true"
          focusable="true"
          enabled="true"
          displayed="true"/>
      <android.widget.EditText
          class="android.widget.EditText"
          resource-id="com.example.shop:id/password_field"
          content-desc="Password input"
          text="secret123"
          password="true"
          bounds="[60,420][1020,540]"
          clickable="true"
          focusable="true"
          enabled="true"
          displayed="true"/>
      <android.widget.Button
          class="android.widget.Button"
          resource-id="com.example.shop:id/login_btn"
          content-desc="Sign In Button"
          text="Sign In"
          bounds="[60,600][1020,740]"
          clickable="true"
          enabled="true"
          displayed="true"/>
      <android.widget.Button
          class="android.widget.Button"
          resource-id="com.example.shop:id/hidden_btn"
          text="Hidden"
          bounds="[60,800][500,900]"
          clickable="true"
          enabled="true"
          displayed="false"/>
      <android.widget.Button
          class="android.widget.Button"
          resource-id="com.example.shop:id/zero_btn"
          text="Zero"
          bounds="[60,920][60,920]"
          clickable="true"
          enabled="true"
          displayed="true"/>
    </android.widget.LinearLayout>
  </android.widget.FrameLayout>
</hierarchy>
"""

IOS_SAMPLE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<AppiumAUT>
  <XCUIElementTypeApplication type="XCUIElementTypeApplication" name="ShopApp" x="0" y="0" width="390" height="844" visible="true" enabled="true">
    <XCUIElementTypeWindow type="XCUIElementTypeWindow" x="0" y="0" width="390" height="844" visible="true" enabled="true">
      <XCUIElementTypeOther type="XCUIElementTypeOther" x="0" y="0" width="390" height="844" visible="true" enabled="true" accessible="false">
        <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Checkout" name="Checkout" value="Checkout" x="20" y="60" width="200" height="32" visible="true" enabled="true" accessible="true"/>
        <XCUIElementTypeTextField type="XCUIElementTypeTextField" name="promo_code" label="Promo Code" value="" x="20" y="120" width="350" height="44" visible="true" enabled="true" accessible="true"/>
        <XCUIElementTypeSecureTextField type="XCUIElementTypeSecureTextField" name="cvv_field" label="CVV" value="999" x="20" y="180" width="160" height="44" visible="true" enabled="true" accessible="true"/>
        <XCUIElementTypeButton type="XCUIElementTypeButton" name="pay_now_btn" label="Pay Now" x="20" y="260" width="350" height="50" visible="true" enabled="true" accessible="true"/>
        <XCUIElementTypeCell type="XCUIElementTypeCell" name="item_row_1" label="Running Shoes" x="20" y="340" width="350" height="64" visible="true" enabled="true" accessible="true"/>
        <XCUIElementTypeButton type="XCUIElementTypeButton" name="invisible_btn" label="Invisible" x="20" y="420" width="100" height="40" visible="false" enabled="true" accessible="true"/>
        <XCUIElementTypeButton type="XCUIElementTypeButton" name="zero_area_btn" label="Zero" x="20" y="470" width="0" height="40" visible="true" enabled="true" accessible="true"/>
      </XCUIElementTypeOther>
    </XCUIElementTypeWindow>
  </XCUIElementTypeApplication>
</AppiumAUT>
"""


class TestMobileXMLGrounding:
    def test_android_xml_parsing_bounds_filtering_and_som_annotation(self) -> None:
        assert detect_mobile_platform(ANDROID_SAMPLE_XML) == MobilePlatform.ANDROID
        assert parse_android_bounds("[60,600][1020,740]") is not None
        assert parse_android_bounds("[60,920][60,920]") is None

        marks = parse_mobile_xml(ANDROID_SAMPLE_XML, platform=MobilePlatform.ANDROID)
        assert [m.mark_id for m in marks] == [1, 2, 3]

        email, password, sign_in = marks
        assert email.tag == "input"
        assert email.input_type == "text"
        assert email.accessibility_id == "Email input"
        assert email.resource_id == "com.example.shop:id/email_field"
        assert email.element_class == "android.widget.EditText"
        assert email.bbox.x == 60.0 and email.bbox.y == 260.0
        assert email.bbox.width == 960.0 and email.bbox.height == 120.0
        assert email.platform_xpath == (
            "/hierarchy/android.widget.FrameLayout[1]/android.widget.LinearLayout[1]"
            "/android.widget.EditText[1]"
        )

        # Password value is redacted on Android password=true fields
        assert password.input_type == "password"
        assert password.value == ""

        assert sign_in.tag == "button"
        assert sign_in.text == "Sign In"
        assert sign_in.accessibility_id == "Sign In Button"
        assert sign_in.resource_id == "com.example.shop:id/login_btn"
        assert sign_in.platform_xpath == (
            "/hierarchy/android.widget.FrameLayout[1]/android.widget.LinearLayout[1]"
            "/android.widget.Button[1]"
        )

        # Deterministic page text extraction (skips hidden and password fields)
        page_text = extract_page_text_from_xml(ANDROID_SAMPLE_XML, MobilePlatform.ANDROID)
        assert "Welcome Back" in page_text
        assert "Sign In" in page_text
        assert "Hidden" not in page_text
        assert "secret123" not in page_text

        # Pillow Set-of-Mark annotation modifies pixels while preserving dimensions
        raw_png = make_png_bytes(width=540, height=960)
        annotated = annotate_mobile_screenshot(
            raw_png,
            marks,
            viewport_width=1080,
            viewport_height=1920,
        )
        assert annotated != raw_png
        with Image.open(io.BytesIO(annotated)) as img:
            assert img.size == (540, 960)

    def test_ios_xml_parsing_filtering_and_snapshot_builder(self) -> None:
        assert detect_mobile_platform(IOS_SAMPLE_XML) == MobilePlatform.IOS
        grounding = MobileGrounding(platform=MobilePlatform.IOS)
        marks = grounding.parse_marks(IOS_SAMPLE_XML)

        assert [m.mark_id for m in marks] == [1, 2, 3, 4]
        promo, cvv, pay_btn, cell = marks

        assert promo.tag == "input"
        assert promo.accessibility_id == "promo_code"
        assert promo.element_class == "XCUIElementTypeTextField"
        assert promo.bbox.x == 20.0 and promo.bbox.y == 120.0
        assert promo.bbox.width == 350.0 and promo.bbox.height == 44.0
        assert promo.platform_xpath is not None
        assert promo.platform_xpath.endswith("/XCUIElementTypeTextField[1]")

        assert cvv.input_type == "password"
        assert cvv.value == ""  # SecureTextField value redacted

        assert pay_btn.tag == "button"
        assert pay_btn.accessibility_id == "pay_now_btn"
        assert pay_btn.text == "Pay Now"

        assert cell.tag == "cell"
        assert cell.accessibility_id == "item_row_1"

        page_text = extract_page_text_from_xml(IOS_SAMPLE_XML, MobilePlatform.IOS)
        assert "Checkout" in page_text
        assert "Pay Now" in page_text
        assert "Invisible" not in page_text
        assert "999" not in page_text

        # Retina 3x screenshot with logical 390x844 XML viewport
        retina_png = make_png_bytes(width=1170, height=2532)
        snap = grounding.build_snapshot(
            xml_source=IOS_SAMPLE_XML,
            screenshot_png=retina_png,
            url="ios://com.example.shop",
            title="Checkout",
        )
        assert snap.viewport_width == 390
        assert snap.viewport_height == 844
        assert len(snap.marks) == 4
        assert snap.screenshot_b64 is not None
        assert snap.annotated_screenshot_b64 is not None
        assert snap.annotated_screenshot_b64 != snap.screenshot_b64


class TestAppiumW3CDriverOffline:
    def _build_mock_appium_server(
        self,
        *,
        xml_source: str = ANDROID_SAMPLE_XML,
        screenshot_png: bytes | None = None,
        enable_element_lookup: bool = True,
        logs_status: int = 200,
        logs_payload: list[dict[str, Any]] | None = None,
    ) -> tuple[httpx.MockTransport, list[tuple[str, str, Any]]]:
        png = screenshot_png or make_png_bytes(width=540, height=960)
        png_b64 = base64.b64encode(png).decode("ascii")
        recorded: list[tuple[str, str, Any]] = []
        current_ctx = {"name": "NATIVE_APP"}
        current_url = {"url": "https://m.example.com/cart"}

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            recorded.append((request.method, request.url.path, body))
            path = request.url.path

            if request.method == "POST" and path == "/session":
                return httpx.Response(
                    200,
                    json={"value": {"sessionId": "sess-123", "capabilities": {}}},
                )
            if request.method == "DELETE" and path == "/session/sess-123":
                return httpx.Response(200, json={"value": None})
            if request.method == "GET" and path == "/session/sess-123/source":
                return httpx.Response(200, json={"value": xml_source})
            if request.method == "GET" and path == "/session/sess-123/screenshot":
                return httpx.Response(200, json={"value": png_b64})
            if request.method == "POST" and path == "/session/sess-123/element":
                if not enable_element_lookup:
                    return httpx.Response(404, json={"value": {"error": "no such element"}})
                return httpx.Response(
                    200,
                    json={"value": {"element-6066-11e4-a52e-4f735466cecf": "el-42"}},
                )
            if request.method == "POST" and path in (
                "/session/sess-123/element/el-42/click",
                "/session/sess-123/element/el-42/clear",
                "/session/sess-123/element/el-42/value",
                "/session/sess-123/actions",
                "/session/sess-123/back",
            ):
                return httpx.Response(200, json={"value": None})
            if request.method == "POST" and path == "/session/sess-123/execute/sync":
                script = str((body or {}).get("script") or "")
                if script == "mobile: getLogs":
                    if logs_status != 200:
                        return httpx.Response(logs_status, json={"value": {"error": "unsupported"}})
                    default_logs = [
                        {
                            "timestamp": "1713170401000",
                            "level": "INFO",
                            "message": "04-15 10:00:01.123  1234  1234 E AndroidRuntime: FATAL EXCEPTION: main",
                        }
                    ]
                    return httpx.Response(
                        200,
                        json={"value": logs_payload if logs_payload is not None else default_logs},
                    )
                return httpx.Response(200, json={"value": None})
            if request.method == "POST" and path == "/session/sess-123/url":
                if isinstance(body, dict) and body.get("url"):
                    current_url["url"] = str(body["url"])
                return httpx.Response(200, json={"value": None})
            if request.method == "GET" and path == "/session/sess-123/url":
                return httpx.Response(200, json={"value": current_url["url"]})
            if request.method == "GET" and path == "/session/sess-123/title":
                return httpx.Response(200, json={"value": "WebView Cart"})
            if request.method == "GET" and path == "/session/sess-123/contexts":
                return httpx.Response(
                    200, json={"value": ["NATIVE_APP", "WEBVIEW_com.example.shop"]}
                )
            if request.method == "POST" and path == "/session/sess-123/context":
                current_ctx["name"] = body["name"]
                return httpx.Response(200, json={"value": None})
            return httpx.Response(404, json={"value": {"error": f"unhandled {request.method} {path}"}})

        return httpx.MockTransport(handler), recorded

    def test_android_driver_full_w3c_lifecycle_and_actions(self) -> None:
        transport, recorded = self._build_mock_appium_server(enable_element_lookup=True)
        cfg = MobileDeviceConfig(
            platform=MobilePlatform.ANDROID,
            appium_url="http://127.0.0.1:4723",
            device_name="Pixel 8",
            udid="emulator-5554",
            app_package="com.example.shop",
            app_activity=".MainActivity",
            capabilities_extra={"appium:autoGrantPermissions": True},
        )
        driver = AppiumW3CDriver(cfg, transport=transport)
        assert isinstance(driver, MobileDriver)
        assert isinstance(driver, BrowserDriver)
        assert driver.platform == MobilePlatform.ANDROID
        assert driver.session_id == "sess-123"

        # Verify session start capabilities
        method, path, payload = recorded[0]
        assert (method, path) == ("POST", "/session")
        caps = payload["capabilities"]["alwaysMatch"]
        assert caps["platformName"] == "Android"
        assert caps["appium:automationName"] == "UiAutomator2"
        assert caps["appium:deviceName"] == "Pixel 8"
        assert caps["appium:udid"] == "emulator-5554"
        assert caps["appium:appPackage"] == "com.example.shop"
        assert caps["appium:appActivity"] == ".MainActivity"
        assert caps["appium:autoGrantPermissions"] is True

        # Snapshot + grounding
        snap = driver.snapshot()
        assert len(snap.marks) == 3
        assert snap.annotated_screenshot_b64 is not None
        assert "Welcome Back" in driver.page_text()

        # TAP via element lookup + click
        out_tap = driver.execute_action(
            AgentAction(action=ActionType.TAP, mark_id=3), snap.marks
        )
        assert out_tap.success is True
        assert any(p == "/session/sess-123/element/el-42/click" for _, p, _ in recorded)

        # FILL via Appium 2 mobile: replaceElementValue
        out_fill = driver.execute_action(
            AgentAction(action=ActionType.FILL, mark_id=1, text="alice@example.com"),
            snap.marks,
        )
        assert out_fill.success is True
        replace_calls = [
            b
            for _, p, b in recorded
            if p == "/session/sess-123/execute/sync"
            and isinstance(b, dict)
            and b.get("script") == "mobile: replaceElementValue"
        ]
        assert replace_calls[-1]["args"] == [{"elementId": "el-42", "text": "alice@example.com"}]

        # LONG_PRESS via W3C touch pointer actions (explicit viewport origin)
        out_lp = driver.execute_action(
            AgentAction(action=ActionType.LONG_PRESS, mark_id=3, duration_ms=900),
            snap.marks,
        )
        assert out_lp.success is True
        actions_calls = [b for _, p, b in recorded if p == "/session/sess-123/actions"]
        lp_steps = actions_calls[-1]["actions"][0]["actions"]
        assert lp_steps[0]["origin"] == "viewport"
        assert any(s["type"] == "pause" and s["duration"] == 900 for s in lp_steps)

        # SWIPE via W3C touch pointer actions
        out_swipe = driver.execute_action(
            AgentAction(action=ActionType.SWIPE, direction="up", amount=400, duration_ms=300),
            snap.marks,
        )
        assert out_swipe.success is True
        actions_calls = [b for _, p, b in recorded if p == "/session/sess-123/actions"]
        swipe_steps = actions_calls[-1]["actions"][0]["actions"]
        assert swipe_steps[0]["origin"] == "viewport"
        assert swipe_steps[2]["origin"] == "viewport"
        assert swipe_steps[0]["y"] > swipe_steps[2]["y"]

        # PINCH (two-finger touch actions)
        out_pinch = driver.execute_action(
            AgentAction(action=ActionType.PINCH, direction="in", amount=150),
            snap.marks,
        )
        assert out_pinch.success is True
        actions_calls = [b for _, p, b in recorded if p == "/session/sess-123/actions"]
        assert len(actions_calls[-1]["actions"]) == 2

        # PRESS_BACK, HIDE_KEYBOARD, DEEP_LINK, BACKGROUND_APP (all Appium 2 W3C / mobile:*)
        assert driver.execute_action(AgentAction(action=ActionType.PRESS_BACK), snap.marks).success
        assert any(p == "/session/sess-123/back" for _, p, _ in recorded)

        assert driver.execute_action(AgentAction(action=ActionType.HIDE_KEYBOARD), snap.marks).success
        exec_calls = [b for _, p, b in recorded if p == "/session/sess-123/execute/sync"]
        assert any(c["script"] == "mobile: hideKeyboard" for c in exec_calls)

        assert driver.execute_action(
            AgentAction(action=ActionType.DEEP_LINK, url="shop://product/42"), snap.marks
        ).success
        exec_calls = [b for _, p, b in recorded if p == "/session/sess-123/execute/sync"]
        deep_link_calls = [c for c in exec_calls if c["script"] == "mobile: deepLink"]
        assert deep_link_calls[-1]["args"][0]["url"] == "shop://product/42"

        assert driver.execute_action(
            AgentAction(action=ActionType.BACKGROUND_APP, duration_ms=2000), snap.marks
        ).success
        exec_calls = [b for _, p, b in recorded if p == "/session/sess-123/execute/sync"]
        bg_calls = [c for c in exec_calls if c["script"] == "mobile: backgroundApp"]
        assert bg_calls[-1]["args"] == [{"seconds": 2}]

        # Context switching Native <-> WebView
        ctxs = driver.contexts()
        assert ctxs == ["NATIVE_APP", "WEBVIEW_com.example.shop"]
        driver.switch_context("WEBVIEW_com.example.shop")
        assert driver.current_context == "WEBVIEW_com.example.shop"
        assert driver.current_url() == "https://m.example.com/cart"
        assert driver.title() == "WebView Cart"

        # App lifecycle
        driver.launch_app()
        driver.terminate_app()
        scripts = [b["script"] for _, p, b in recorded if p == "/session/sess-123/execute/sync"]
        assert "mobile: activateApp" in scripts
        assert "mobile: terminateApp" in scripts

        # Logs
        logs = driver.device_logs()
        assert len(logs) == 1
        assert logs[0].platform == MobilePlatform.ANDROID
        assert logs[0].level == "ERROR"
        assert logs[0].tag == "AndroidRuntime"
        assert "FATAL EXCEPTION" in logs[0].message

        # Close is idempotent
        driver.close()
        driver.close()
        deletes = [p for m, p, _ in recorded if m == "DELETE"]
        assert deletes == ["/session/sess-123"]

    def test_tap_falls_back_to_w3c_pointer_actions_and_logs_404_graceful(self) -> None:
        transport, recorded = self._build_mock_appium_server(
            xml_source=IOS_SAMPLE_XML,
            enable_element_lookup=False,
            logs_status=404,
        )
        cfg = MobileDeviceConfig(
            platform=MobilePlatform.IOS,
            device_name="iPhone 15",
            bundle_id="com.example.shop",
        )
        with AppiumW3CDriver(cfg, transport=transport) as driver:
            assert driver.platform == MobilePlatform.IOS
            caps = recorded[0][2]["capabilities"]["alwaysMatch"]
            assert caps["platformName"] == "iOS"
            assert caps["appium:automationName"] == "XCUITest"
            assert caps["appium:bundleId"] == "com.example.shop"

            snap = driver.snapshot()
            out = driver.execute_action(
                AgentAction(action=ActionType.TAP, mark_id=3), snap.marks
            )
            assert out.success is True
            assert any(p == "/session/sess-123/actions" for _, p, _ in recorded)

            # Unsupported mobile: getLogs gracefully returns []
            assert driver.device_logs() == []

    def test_appium_open_deep_link_blocks_dangerous_and_empty_schemes(self) -> None:
        transport, recorded = self._build_mock_appium_server()
        cfg = MobileDeviceConfig(
            platform=MobilePlatform.ANDROID,
            device_name="Pixel 8",
            app_package="com.example.shop",
        )
        with AppiumW3CDriver(cfg, transport=transport) as driver:
            before_count = len(recorded)
            for bad_url in (
                "javascript:alert(1)",
                "file:///etc/passwd",
                "data:text/html,<script>alert(1)</script>",
                "vbscript:msgbox(1)",
                "/relative/no-scheme",
                "",
            ):
                with pytest.raises(ValueError):
                    driver.open_deep_link(bad_url)
                outcome = driver.execute_action(
                    AgentAction(action=ActionType.DEEP_LINK, url=bad_url), []
                )
                assert outcome.success is False
                assert outcome.error is not None
            # Zero HTTP calls dispatched for blocked schemes
            assert len(recorded) == before_count

            # Custom native schemes and https remain permitted
            driver.open_deep_link("myapp://checkout/step1")
            driver.open_deep_link("https://m.example.com/offer")
            exec_calls = [b for _, p, b in recorded if p == "/session/sess-123/execute/sync"]
            assert [c["args"][0]["url"] for c in exec_calls[-2:]] == [
                "myapp://checkout/step1",
                "https://m.example.com/offer",
            ]

    def test_fake_mobile_driver_satisfies_protocol(self) -> None:
        fake = FakeMobileDriver(
            platform=MobilePlatform.ANDROID,
            xml_source=ANDROID_SAMPLE_XML,
            contexts=["NATIVE_APP", "WEBVIEW_1"],
            logs=[
                AppLogRecord(
                    level="INFO",
                    tag="Shop",
                    message="App launched",
                    platform=MobilePlatform.ANDROID,
                )
            ],
        )
        assert isinstance(fake, MobileDriver)
        assert isinstance(fake, BrowserDriver)
        assert fake.platform == MobilePlatform.ANDROID

        snap = fake.snapshot()
        assert len(snap.marks) == 3
        assert "Welcome Back" in fake.page_text()

        fake.open_deep_link("shop://promo")
        assert fake.current_url() == "shop://promo"
        assert fake.deep_links == ["shop://promo"]

        fake.launch_app("com.example.shop")
        fake.terminate_app("com.example.shop")
        assert fake.launched_apps == ["com.example.shop"]
        assert fake.terminated_apps == ["com.example.shop"]

        fake.switch_context("WEBVIEW_1")
        assert fake.current_context == "WEBVIEW_1"

        assert len(fake.device_logs(clear=False)) == 1
        assert len(fake.device_logs(clear=True)) == 1
        assert fake.device_logs() == []

        fake.close()
        assert fake.closed is True


class _TouchscreenStub:
    def __init__(self, *, fail: bool = False) -> None:
        self._fail = fail
        self.taps: list[tuple[float, float]] = []

    def tap(self, x: float, y: float) -> None:
        if self._fail:
            raise RuntimeError("touchscreen tap unavailable")
        self.taps.append((x, y))


class _MouseStub:
    def __init__(self) -> None:
        self.events: list[tuple[Any, ...]] = []
        self.clicks: list[tuple[float, float]] = []
        self.moves: list[tuple[float, float]] = []
        self.downs: int = 0
        self.ups: int = 0
        self.wheels: list[tuple[float, float]] = []

    def click(self, x: float, y: float, **_kwargs: Any) -> None:
        self.clicks.append((x, y))
        self.events.append(("click", x, y))

    def move(self, x: float, y: float, **_kwargs: Any) -> None:
        self.moves.append((x, y))
        self.events.append(("move", x, y))

    def down(self, **_kwargs: Any) -> None:
        self.downs += 1
        self.events.append(("down",))

    def up(self, **_kwargs: Any) -> None:
        self.ups += 1
        self.events.append(("up",))

    def wheel(self, dx: float, dy: float) -> None:
        self.wheels.append((dx, dy))
        self.events.append(("wheel", dx, dy))


class _KeyboardStub:
    def __init__(self) -> None:
        self.typed: list[str] = []
        self.pressed: list[str] = []

    def type(self, text: str) -> None:
        self.typed.append(text)

    def press(self, key: str) -> None:
        self.pressed.append(key)


class _MobileFakePage:
    """Minimal self-contained Playwright Page stub for offline mobile-web gesture tests."""

    def __init__(self, *, url: str, viewport_size: dict[str, int], fail_touch: bool = False) -> None:
        self.url = url
        self.viewport_size = dict(viewport_size)
        self.touchscreen = _TouchscreenStub(fail=fail_touch)
        self.mouse = _MouseStub()
        self.keyboard = _KeyboardStub()
        self.went_back = 0
        self.navigated_urls: list[str] = []
        self.evaluated_scripts: list[str] = []
        self.waits: list[int] = []

    def title(self) -> str:
        return "Mobile Web"

    def content(self) -> str:
        return "<html><body>Mobile</body></html>"

    def is_closed(self) -> bool:
        return False

    def go_back(self, **_kwargs: Any) -> None:
        self.went_back += 1

    def goto(self, url: str, **_kwargs: Any) -> None:
        self.url = url
        self.navigated_urls.append(url)

    def wait_for_load_state(self, state: str = "load", *, timeout: int = 2000) -> None:
        return None

    def wait_for_timeout(self, ms: int) -> None:
        self.waits.append(ms)

    def evaluate(self, script: str, _arg: Any = None) -> Any:
        self.evaluated_scripts.append(script)
        return None

    def on(self, _event: str, _handler: Any) -> None:
        return None

    def off(self, _event: str, _handler: Any) -> None:
        return None


def _make_mobile_fake_page(*, fail_touch: bool = False) -> _MobileFakePage:
    return _MobileFakePage(
        url="https://m.example.com/",
        viewport_size={"width": 393, "height": 852},
        fail_touch=fail_touch,
    )


class TestDeviceProfilesPlaywrightGesturesAndMobileVisualMasks:
    def test_device_profiles_lookup_and_context_options(self) -> None:
        for expected in ("iPhone 15", "iPhone 15 Pro", "Pixel 8", "Galaxy S24", "iPad Air"):
            assert expected in DEVICE_PROFILES

        assert resolve_device_profile("iphone 15").name == "iPhone 15"
        assert resolve_device_profile("PIXEL_8").name == "Pixel 8"
        assert resolve_device_profile("galaxy-s24").name == "Galaxy S24"

        custom = DeviceProfile(
            name="Custom Phone",
            viewport_width=380,
            viewport_height=800,
            device_scale_factor=2.5,
            locale="pl-PL",
            timezone_id="Europe/Warsaw",
        )
        assert resolve_device_profile(custom) is custom
        opts = build_device_context_options(custom)
        assert opts["viewport"] == {"width": 380, "height": 800}
        assert opts["device_scale_factor"] == 2.5
        assert opts["is_mobile"] is True
        assert opts["has_touch"] is True
        assert opts["locale"] == "pl-PL"
        assert opts["timezone_id"] == "Europe/Warsaw"

        with pytest.raises(ValueError, match="Unknown device profile"):
            resolve_device_profile("Nokia 3310")

    def test_playwright_driver_mobile_touch_gestures_offline(self) -> None:
        page = _make_mobile_fake_page(fail_touch=False)
        drv = PlaywrightDriver(page, include_screenshots=False)

        assert drv.execute_action(
            AgentAction(action=ActionType.TAP, x=120.0, y=300.0), []
        ).success
        assert page.touchscreen.taps == [(120.0, 300.0)]

        assert drv.execute_action(
            AgentAction(action=ActionType.LONG_PRESS, x=100.0, y=200.0, duration_ms=650), []
        ).success
        assert page.waits[-1] == 650
        assert ("down",) in page.mouse.events and ("up",) in page.mouse.events

        assert drv.execute_action(
            AgentAction(action=ActionType.SWIPE, direction="left", amount=150), []
        ).success
        assert drv.execute_action(AgentAction(action=ActionType.PRESS_BACK), []).success
        assert page.went_back == 1

        assert drv.execute_action(
            AgentAction(action=ActionType.DEEP_LINK, url="https://m.example.com/offer/7"), []
        ).success
        assert page.navigated_urls[-1] == "https://m.example.com/offer/7"

        assert drv.execute_action(AgentAction(action=ActionType.HIDE_KEYBOARD), []).success
        assert any("blur" in js for js in page.evaluated_scripts)

        # Tap falls back cleanly to mouse.click when touchscreen is unavailable
        fallback_page = _make_mobile_fake_page(fail_touch=True)
        fallback_drv = PlaywrightDriver(fallback_page, include_screenshots=False)
        assert fallback_drv.execute_action(
            AgentAction(action=ActionType.TAP, x=50.0, y=80.0), []
        ).success
        assert fallback_page.mouse.events[0][:3] == ("click", 50.0, 80.0)

    def test_playwright_driver_deep_link_blocks_non_http_schemes(self) -> None:
        page = _make_mobile_fake_page()
        drv = PlaywrightDriver(page, include_screenshots=False)

        for bad_url in (
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,hi",
            "myapp://checkout",
            "/no-scheme",
        ):
            outcome = drv.execute_action(
                AgentAction(action=ActionType.DEEP_LINK, url=bad_url), []
            )
            assert outcome.success is False
            assert outcome.error is not None
            assert "http/https" in outcome.error
        assert page.navigated_urls == []

        ok = drv.execute_action(
            AgentAction(action=ActionType.DEEP_LINK, url="https://m.example.com/safe"), []
        )
        assert ok.success is True
        assert page.navigated_urls == ["https://m.example.com/safe"]

    def test_default_mobile_mask_regions_and_visual_diff_integration(self, tmp_path: Path) -> None:
        ios_masks = default_mobile_mask_regions(390, 844, MobilePlatform.IOS)
        android_masks = default_mobile_mask_regions(1080, 1920, MobilePlatform.ANDROID)
        assert len(ios_masks) == 2
        assert len(android_masks) == 2
        assert ios_masks[0].y == 0 and ios_masks[0].width == 390
        assert ios_masks[1].y + ios_masks[1].height == 844

        custom_masks = default_mobile_mask_regions(
            400, 800, status_bar_height=30, home_indicator_height=0
        )
        assert len(custom_masks) == 1
        assert custom_masks[0].height == 30

        # Build two screenshots differing ONLY in the status bar clock & bottom home bar
        def _make_screen(clock_color: tuple[int, int, int], bar_color: tuple[int, int, int]) -> bytes:
            img = Image.new("RGB", (390, 844), color=(245, 245, 245))
            draw = ImageDraw.Draw(img)
            draw.rectangle([10, 5, 100, 30], fill=clock_color)
            draw.rectangle([120, 820, 270, 838], fill=bar_color)
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            return buf.getvalue()

        baseline = tmp_path / "mobile_home.png"
        baseline.write_bytes(_make_screen((20, 20, 20), (30, 30, 30)))
        actual = _make_screen((240, 40, 40), (40, 220, 40))

        unmasked = compare_screenshots(actual, baseline, name="mobile", threshold=0.001)
        assert unmasked.passed is False

        masked = compare_screenshots(
            actual,
            baseline,
            name="mobile",
            threshold=0.001,
            mask_regions=default_mobile_mask_regions(390, 844, MobilePlatform.IOS),
        )
        assert masked.passed is True
        assert masked.diff_pixels == 0
