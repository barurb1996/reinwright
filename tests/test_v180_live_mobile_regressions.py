"""Regression tests for real-world Android/Appium/dotenv bugs discovered during S11 live verification."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from reinwright.audits.mobile_a11y import RULE_TOUCH_TARGET_SIZE, MobileA11yAuditor
from reinwright.core.driver import DEVICE_PROFILES, resolve_device_profile
from reinwright.core.mobile import AppiumW3CDriver, FakeMobileDriver, parse_mobile_xml
from reinwright.core.providers.base import build_action_system_prompt
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.cli import _check_dotenv_status
from reinwright.harness.dotenv import load_dotenv, parse_dotenv
from reinwright.reporter.html_report import generate_html_report
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AppLogRecord,
    MobileDeviceConfig,
    MobilePlatform,
    PageSnapshot,
    StepRecord,
    TestEvidence,
    TestStatus,
)
from tests.conftest import make_png_bytes


class TestDotenvUtf8BomRegression:
    """Bug #1: UTF-8 BOM at the start of `.env` silently dropped the first key."""

    def test_parse_dotenv_strips_utf8_bom_on_first_key(self) -> None:
        raw = "\ufeffANTHROPIC_API_KEY=sk-ant-test-123\nREINWRIGHT_PROVIDER=anthropic\n"
        parsed = parse_dotenv(raw)
        assert parsed["ANTHROPIC_API_KEY"] == "sk-ant-test-123"
        assert parsed["REINWRIGHT_PROVIDER"] == "anthropic"

    def test_load_dotenv_and_doctor_handle_utf8_bom_file(self, tmp_path: Path) -> None:
        env_file = tmp_path / ".env"
        env_file.write_bytes(b"\xef\xbb\xbfANTHROPIC_API_KEY=sk-ant-bom-val\n")

        target_env: dict[str, str] = {}
        loaded = load_dotenv(env_file, environ=target_env)
        assert loaded == env_file.resolve()
        assert target_env["ANTHROPIC_API_KEY"] == "sk-ant-bom-val"

        status = _check_dotenv_status(loaded_path=env_file)
        assert "1 key(s)" in status


class TestAndroidEditTextHintGroundingRegression:
    """Bug #11: Android EditText placeholder hint text must populate `placeholder`, not `value`."""

    def test_edittext_string_hint_matching_text_sets_placeholder_and_empty_value(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.FrameLayout bounds="[0,0][1080,2400]" enabled="true" displayed="true">
            <android.widget.EditText
                class="android.widget.EditText"
                content-desc="Full Name* input field"
                text="Rebecca Winter"
                hint="Rebecca Winter"
                password="false"
                clickable="true"
                focusable="true"
                enabled="true"
                displayed="true"
                bounds="[53,645][1028,765]" />
            <android.widget.EditText
                class="android.widget.EditText"
                content-desc="City* input field"
                text="London"
                hint="Truro"
                password="false"
                clickable="true"
                focusable="true"
                enabled="true"
                displayed="true"
                bounds="[53,900][1028,1020]" />
            <android.widget.EditText
                class="android.widget.EditText"
                content-desc="Zip input field"
                text="89750"
                hint="true"
                password="false"
                clickable="true"
                focusable="true"
                enabled="true"
                displayed="true"
                bounds="[53,1100][1028,1220]" />
          </android.widget.FrameLayout>
        </hierarchy>"""

        marks = parse_mobile_xml(xml, platform=MobilePlatform.ANDROID)
        assert len(marks) == 3

        full_name, city, zip_field = marks
        # Empty field displaying hint text == text
        assert full_name.placeholder == "Rebecca Winter"
        assert full_name.value == ""
        assert full_name.text == ""
        assert full_name.name == "Full Name* input field"

        # Filled field whose typed value differs from its hint
        assert city.placeholder == "Truro"
        assert city.value == "London"
        assert city.text == "London"

        # Empty field with boolean hint="true"
        assert zip_field.placeholder == "89750"
        assert zip_field.value == ""
        assert zip_field.text == ""

    def test_edittext_showing_hint_false_preserves_value_matching_hint(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.FrameLayout bounds="[0,0][1080,2400]" enabled="true" displayed="true">
            <android.widget.EditText
                class="android.widget.EditText"
                content-desc="Full Name* input field"
                text="Rebecca Winter"
                hint="Rebecca Winter"
                showing-hint="false"
                clickable="true"
                focusable="true"
                enabled="true"
                displayed="true"
                bounds="[53,645][1028,765]" />
            <android.widget.EditText
                class="android.widget.EditText"
                content-desc="Zip Code* input field"
                text="89750"
                hint="89750"
                showing-hint="true"
                clickable="true"
                focusable="true"
                enabled="true"
                displayed="true"
                bounds="[53,1671][519,1791]" />
          </android.widget.FrameLayout>
        </hierarchy>"""

        marks = parse_mobile_xml(xml, platform=MobilePlatform.ANDROID)
        assert len(marks) == 2
        full_name, zip_code = marks
        assert full_name.value == "Rebecca Winter"
        assert full_name.placeholder == "Rebecca Winter"
        assert zip_code.value == ""
        assert zip_code.placeholder == "89750"


class TestAppiumW3CDriverLiveRegressions:
    """Bugs #2, #3, #5, #6, #7, #8: session caps, W3C errors, density, viewport_size, context URL."""

    def test_session_capabilities_viewport_density_and_context_restore(self) -> None:
        png_b64 = base64.b64encode(make_png_bytes(1080, 2400)).decode("ascii")
        xml_body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<hierarchy rotation="0">'
            '<android.widget.FrameLayout bounds="[0,0][1080,2400]" displayed="true">'
            '<android.view.ViewGroup content-desc="open menu" clickable="true" enabled="true" '
            'displayed="true" bounds="[53,149][158,254]" />'
            "</android.widget.FrameLayout>"
            "</hierarchy>"
        )
        calls: list[tuple[str, str, Any]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            calls.append((request.method, request.url.path, body))
            path = request.url.path
            if path == "/session" and request.method == "POST":
                return httpx.Response(
                    200,
                    json={
                        "value": {
                            "sessionId": "sid-live-1",
                            "capabilities": {
                                "appPackage": "com.saucelabs.mydemoapp.rn",
                                "appActivity": "com.saucelabs.mydemoapp.rn.MainActivity",
                                "deviceScreenSize": "1080x2400",
                            },
                        }
                    },
                )
            if path.endswith("/appium/device/display_density"):
                return httpx.Response(200, json={"value": 420})
            if path.endswith("/context") and request.method == "GET":
                return httpx.Response(200, json={"value": "NATIVE_APP"})
            if path.endswith("/context") and request.method == "POST":
                return httpx.Response(200, json={"value": None})
            if path.endswith("/source"):
                return httpx.Response(200, json={"value": xml_body})
            if path.endswith("/screenshot"):
                return httpx.Response(200, json={"value": png_b64})
            if path.endswith("/url") and request.method == "GET":
                return httpx.Response(200, json={"value": "https://www.saucedemo.com/"})
            if path.endswith("/execute/sync"):
                return httpx.Response(200, json={"value": None})
            if request.method == "DELETE":
                return httpx.Response(200, json={"value": None})
            return httpx.Response(200, json={"value": None})

        cfg = MobileDeviceConfig(
            platform=MobilePlatform.ANDROID,
            appium_url="http://127.0.0.1:4723",
            app_path="/tmp/app.apk",
        )
        with AppiumW3CDriver(cfg, transport=httpx.MockTransport(handler)) as drv:
            # Bug #6 & #2: session caps resolve appPackage, appActivity, and deviceScreenSize immediately
            assert drv.viewport_size == {"width": 1080, "height": 2400}
            assert drv.current_url() == "android://com.saucelabs.mydemoapp.rn/com.saucelabs.mydemoapp.rn.MainActivity"
            drv.terminate_app()
            drv.launch_app()
            assert any(
                isinstance(b, dict)
                and b.get("script") == "mobile: terminateApp"
                and b.get("args") == [{"appId": "com.saucelabs.mydemoapp.rn"}]
                for _, _, b in calls
            )

            # Bug #2: viewport_size reflects actual vertical mobile screen dimensions
            snap = drv.snapshot()
            assert snap.viewport_width == 1080 and snap.viewport_height == 2400
            assert drv.viewport_size == {"width": 1080, "height": 2400}

            # Bug #3: display_density auto-probed (420dpi -> 2.625) and used by audit_mobile_a11y
            assert drv.display_density == pytest.approx(2.625)
            harness = AssertionHarness(driver=drv, test_name="test_density")
            report = harness.audit_mobile_a11y(fail_on_violation=False)
            # 105px / 2.625 = 40.0dp < 48dp -> must flag touch-target-size!
            assert any(v.rule_id == RULE_TOUCH_TARGET_SIZE for v in report.violations)
            # Explicit density=1.0 still overrides auto-detected density
            report_unscaled = MobileA11yAuditor().audit_driver(drv, density=1.0)
            assert not any(v.rule_id == RULE_TOUCH_TARGET_SIZE for v in report_unscaled.violations)

            # Bug #7: switching to WEBVIEW and back to NATIVE_APP restores native android:// URL
            drv.switch_context("WEBVIEW_com.saucelabs.mydemoapp.rn")
            assert drv.current_url() == "https://www.saucedemo.com/"
            drv.switch_context("NATIVE_APP")
            assert drv.current_url().startswith("android://com.saucelabs.mydemoapp.rn/")

    def test_w3c_error_body_included_in_http_status_error(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                500,
                json={
                    "value": {
                        "error": "unknown error",
                        "message": "Could not find aapt2 in Android SDK",
                    }
                },
            )

        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, appium_url="http://127.0.0.1:4723")
        with pytest.raises(httpx.HTTPStatusError, match=r"Could not find aapt2 in Android SDK"):
            AppiumW3CDriver(cfg, transport=httpx.MockTransport(handler))


class TestPixel7ProfileAndMobilePromptAndReportingRegressions:
    """Bugs #2, #4, #9, #10: Pixel 7 profile, swipe direction prompt, mobile HTML log capping."""

    def test_pixel_7_device_profile_registered(self) -> None:
        assert "Pixel 7" in DEVICE_PROFILES
        prof = resolve_device_profile("pixel 7")
        assert prof.name == "Pixel 7"
        assert prof.platform == MobilePlatform.ANDROID
        assert prof.viewport_width == 412
        assert prof.viewport_height == 915
        assert prof.device_scale_factor == pytest.approx(2.625)

    def test_mobile_prompt_clarifies_swipe_finger_direction(self) -> None:
        snap = PageSnapshot(url="android://com.example.app/MainActivity", title="Main")
        prompt = build_action_system_prompt(snap)
        assert "finger gesture direction" in prompt.lower()
        assert "scroll content down" in prompt.lower()

    def test_fake_mobile_driver_exposes_viewport_size_for_vertical_svg_report(
        self, tmp_path: Path
    ) -> None:
        drv = FakeMobileDriver(
            platform=MobilePlatform.ANDROID,
            viewport_width=1080,
            viewport_height=2400,
            screenshot_png=make_png_bytes(1080, 2400),
        )
        assert drv.viewport_size == {"width": 1080, "height": 2400}

        harness = AssertionHarness(driver=drv, test_name="test_vertical_svg")
        shot_b64 = base64.b64encode(make_png_bytes(1080, 2400)).decode("ascii")
        harness.on_step_complete(
            StepRecord(
                step_index=1,
                goal="Tap item",
                url_before="android://app",
                url_after="android://app",
                action=AgentAction(action=ActionType.TAP, mark_id=1),
                outcome=ActionOutcome(success=True, target_x=540.0, target_y=1800.0),
                annotated_screenshot_b64=shot_b64,
            )
        )
        ev = harness.build_evidence(status=TestStatus.PASSED)
        assert ev.metadata["viewport_width"] == 1080
        assert ev.metadata["viewport_height"] == 2400

        html_path = tmp_path / "report.html"
        generate_html_report([ev], html_path)
        html = html_path.read_text(encoding="utf-8")
        assert 'viewBox="0 0 1080 2400"' in html

    def test_mobile_html_report_caps_huge_logcat_while_preserving_crashes(
        self, tmp_path: Path
    ) -> None:
        logs = [
            AppLogRecord(
                timestamp=str(i),
                level="INFO",
                tag="System",
                message=f"Routine message #{i}",
                platform=MobilePlatform.ANDROID,
            )
            for i in range(1200)
        ]
        logs.insert(
            0,
            AppLogRecord(
                timestamp="0",
                level="FATAL",
                tag="AndroidRuntime",
                message="FATAL EXCEPTION: main NullPointerException",
                platform=MobilePlatform.ANDROID,
            ),
        )
        ev = TestEvidence(
            test_name="test_logcat_cap",
            status=TestStatus.FAILED,
            app_logs=logs,
        )
        html_path = tmp_path / "report.html"
        generate_html_report([ev], html_path)
        html = html_path.read_text(encoding="utf-8")
        assert "FATAL EXCEPTION: main NullPointerException" in html
        assert "older routine log(s) omitted" in html
        assert "Routine message #1199" in html
        assert "Routine message #0" not in html

    def test_portrait_mobile_vision_screenshot_capped_on_longest_edge(self) -> None:
        import io

        from PIL import Image

        from reinwright.core.grounding import compress_vision_screenshot_b64

        tall_png = make_png_bytes(1080, 2400)
        tall_b64 = base64.b64encode(tall_png).decode("ascii")
        compressed = compress_vision_screenshot_b64(tall_b64, max_width=960, quality=75)
        assert compressed is not None
        with Image.open(io.BytesIO(base64.b64decode(compressed))) as img:
            assert img.width == 432
            assert img.height == 960

    def test_loop_guard_ignores_spurious_text_on_click_and_tap(self) -> None:
        from reinwright.core.loop_guard import count_consecutive_repeats

        steps = [
            StepRecord(
                step_index=1,
                goal="Proceed",
                url_before="android://app",
                url_after="android://app",
                action=AgentAction(action=ActionType.CLICK, mark_id=9, text=None),
                outcome=ActionOutcome(success=True),
            ),
            StepRecord(
                step_index=2,
                goal="Proceed",
                url_before="android://app",
                url_after="android://app",
                action=AgentAction(action=ActionType.CLICK, mark_id=9, text="To Payment"),
                outcome=ActionOutcome(success=True),
            ),
            StepRecord(
                step_index=3,
                goal="Proceed",
                url_before="android://app",
                url_after="android://app",
                action=AgentAction(action=ActionType.CLICK, mark_id=9, text=None),
                outcome=ActionOutcome(success=True),
            ),
        ]
        assert count_consecutive_repeats(steps, "android://app") == 3

    def test_mobile_batching_stops_at_click_or_tap_to_prevent_stale_screen_actions(self) -> None:
        from reinwright.core.agent import AIDriver
        from reinwright.types import AgentConfig, PageSnapshot

        class _BatchProvider:
            def __init__(self) -> None:
                self.calls = 0

            def decide_action(self, **kwargs: Any) -> AgentAction:
                return AgentAction(action=ActionType.DONE, reason="done")

            def decide_actions(self, **kwargs: Any) -> list[AgentAction]:
                self.calls += 1
                if self.calls == 1:
                    # On native mobile, a click can navigate to a new screen with the same android:// URL.
                    # Trailing actions after click MUST NOT be executed blindly from the stale batch.
                    return [
                        AgentAction(action=ActionType.CLICK, mark_id=3, reason="Open cart"),
                        AgentAction(action=ActionType.CLICK, mark_id=3, reason="Stale repeat"),
                    ]
                return [AgentAction(action=ActionType.DONE, reason="reached cart")]

            def extract(self, **kwargs: Any) -> Any:
                return {}

        drv = FakeMobileDriver(platform=MobilePlatform.ANDROID)
        provider = _BatchProvider()
        ai = AIDriver(drv, provider, config=AgentConfig(enable_action_batching=True))
        result = ai.achieve("Open cart", max_steps=5)
        assert result.completed is True
        # Second LLM call happened instead of executing stale batched click #2
        assert provider.calls == 2
        assert len(drv.executed_actions) == 1
        assert isinstance(drv.snapshot(), PageSnapshot)

    def test_appium_select_action_fills_android_edittext_and_supports_webview_select(self) -> None:
        from reinwright.types import BoundingBox, ElementMark

        calls: list[tuple[str, str, dict[str, Any] | None]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            calls.append((request.method, request.url.path, body))
            path = request.url.path
            if request.method == "POST" and path == "/session":
                return httpx.Response(
                    200,
                    json={
                        "value": {
                            "sessionId": "sid-select",
                            "capabilities": {
                                "appPackage": "com.example.shop",
                                "deviceScreenSize": "1080x2400",
                            },
                        }
                    },
                )
            if request.method == "POST" and path == "/session/sid-select/element":
                return httpx.Response(
                    200,
                    json={"value": {"element-6066-11e4-a52e-4f735466cecf": "el-country"}},
                )
            if request.method == "POST" and path in (
                "/session/sid-select/element/el-country/clear",
                "/session/sid-select/element/el-country/value",
                "/session/sid-select/execute/sync",
                "/session/sid-select/context",
            ):
                return httpx.Response(200, json={"value": True})
            if request.method == "GET" and path == "/session/sid-select/contexts":
                return httpx.Response(
                    200, json={"value": ["NATIVE_APP", "WEBVIEW_com.example.shop"]}
                )
            if request.method == "GET" and path == "/session/sid-select/url":
                return httpx.Response(200, json={"value": "https://shop.example.com"})
            return httpx.Response(200, json={"value": None})

        drv = AppiumW3CDriver(
            MobileDeviceConfig(platform=MobilePlatform.ANDROID, app_package="com.example.shop"),
            transport=httpx.MockTransport(handler),
        )

        # 1. Native Android EditText (e.g. Country* text input) handles ActionType.SELECT via clear+value
        country_mark = ElementMark(
            mark_id=10,
            tag="input",
            text="",
            placeholder="United Kingdom",
            accessibility_id="Country* input field",
            element_class="android.widget.EditText",
            bbox=BoundingBox(x=40.0, y=1200.0, width=400.0, height=110.0),
        )
        outcome = drv.execute_action(
            AgentAction(action=ActionType.SELECT, mark_id=10, text="United Kingdom"),
            [country_mark],
            capture_screenshot=False,
        )
        assert outcome.success is True, f"SELECT failed on Android EditText: {outcome.error}"
        value_calls = [
            b for m, p, b in calls if m == "POST" and p == "/session/sid-select/element/el-country/value"
        ]
        assert value_calls and value_calls[0] is not None
        assert value_calls[0]["text"] == "United Kingdom"

        # 2. WebView <select> handles ActionType.SELECT via W3C execute/sync JS
        drv.switch_context("WEBVIEW_com.example.shop")
        select_mark = ElementMark(
            mark_id=4,
            tag="select",
            text="Name (A to Z)",
            selector="select.product_sort_container",
            bbox=BoundingBox(x=10.0, y=10.0, width=200.0, height=40.0),
        )
        wv_outcome = drv.execute_action(
            AgentAction(action=ActionType.SELECT, mark_id=4, text="Price (low to high)"),
            [select_mark],
            capture_screenshot=False,
        )
        assert wv_outcome.success is True, f"SELECT failed in WebView: {wv_outcome.error}"
        exec_calls = [
            b for m, p, b in calls if m == "POST" and p == "/session/sid-select/execute/sync"
        ]
        assert exec_calls and exec_calls[-1] is not None
        assert exec_calls[-1]["args"] == ["select.product_sort_container", "Price (low to high)"]

    def test_multiline_mobile_extraction_recipe_anchors_distinct_stacked_prices(self) -> None:
        """Bug #16: Native Android/iOS TextViews place label and value on separate lines."""
        from reinwright.core.extraction_recipes import (
            execute_extraction_recipe,
            synthesize_extraction_recipe,
        )

        mobile_text = (
            "cart badge\n1\nCheckout\nReview your order\n"
            "Sauce Labs Backpack\n$29.99\n"
            "DHL Standard Delivery\n$5.99\n"
            "Total:\n1 item\n$35.98\nPlace Order"
        )
        snap = PageSnapshot(url="android://com.saucelabs.mydemoapp.rn/.MainActivity", title="app", text_excerpt=mobile_text)
        expected = {
            "product_name": "Sauce Labs Backpack",
            "unit_price": 29.99,
            "delivery_fee": 5.99,
            "item_count": 1,
            "total_price": 35.98,
        }
        recipe = synthesize_extraction_recipe(
            validated_serializable=expected,
            wrapped=False,
            page=None,
            snapshot=snap,
        )
        assert recipe is not None
        assert execute_extraction_recipe(recipe, page=None, snapshot=snap) == expected

        # Zero-Trust proof: when live screen prices change, the recipe extracts the NEW live values!
        updated_text = mobile_text.replace("$29.99", "$49.99").replace("$5.99", "$7.50").replace("$35.98", "$57.49")
        updated_snap = PageSnapshot(
            url="android://com.saucelabs.mydemoapp.rn/.MainActivity",
            title="app",
            text_excerpt=updated_text,
        )
        live_replayed = execute_extraction_recipe(recipe, page=None, snapshot=updated_snap)
        assert live_replayed["unit_price"] == 49.99
        assert live_replayed["delivery_fee"] == 7.50
        assert live_replayed["total_price"] == 57.49

    def test_android_lmkd_cached_process_eviction_is_not_flagged_as_app_crash(self) -> None:
        """Bug #17: ActivityManager `has died: cch+5 CEM` is routine OS memory reclaim, not a crash."""
        from reinwright.harness.invariants.mobile import check_mobile_invariants
        from reinwright.reporter.sections.mobile import _classify_mobile_log
        from reinwright.types import InvariantConfig, InvariantViolation

        benign_logs = [
            AppLogRecord(
                timestamp="1",
                level="INFO",
                tag="ActivityManager",
                message="Process com.google.android.gms (pid 5479) has died: cch+5 CEM",
                platform=MobilePlatform.ANDROID,
            ),
            AppLogRecord(
                timestamp="2",
                level="INFO",
                tag="ActivityManager",
                message="Process com.google.process.gservices (pid 1818) has died: cch+45 CEM",
                platform=MobilePlatform.ANDROID,
            ),
            AppLogRecord(
                timestamp="3",
                level="INFO",
                tag="ActivityManager",
                message="Process com.android.vending (pid 3102) has died: prev LAST",
                platform=MobilePlatform.ANDROID,
            ),
        ]
        violations: list[InvariantViolation] = []
        check_mobile_invariants(
            invariants=InvariantConfig(no_app_crashes=True, no_anr=True),
            app_logs=benign_logs,
            violations=violations,
        )
        assert violations == []
        assert all(_classify_mobile_log(rec) is None for rec in benign_logs)

        # Real foreground process death & FATAL EXCEPTION MUST still trigger no_app_crashes
        real_crash = AppLogRecord(
            timestamp="4",
            level="INFO",
            tag="ActivityManager",
            message="Process com.saucelabs.mydemoapp.rn (pid 9912) has died: fg TOP",
            platform=MobilePlatform.ANDROID,
        )
        real_violations: list[InvariantViolation] = []
        check_mobile_invariants(
            invariants=InvariantConfig(no_app_crashes=True),
            app_logs=[real_crash],
            violations=real_violations,
        )
        assert len(real_violations) == 1
        assert real_violations[0].rule == "no_app_crashes"
        assert _classify_mobile_log(real_crash) == "CRASH"

    def test_replay_mode_allows_missing_llm_api_key_in_ci(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Bug #18: `--reinwright-cache=replay` must work on PR CI runners with zero LLM API keys."""
        from reinwright.exceptions import ProviderError, ReplayCacheError
        from reinwright.harness.plugin import _ReplayOnlyProvider
        from reinwright.types import AgentConfig, CacheMode, ProviderConfig, ProviderName

        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

        # Calling the fixture generator body directly for REPLAY vs RECORD
        from reinwright.harness.plugin import reinwright_provider

        fn = getattr(reinwright_provider, "__wrapped__", None)
        if fn is None:
            fn = getattr(reinwright_provider, "_fixture_function", reinwright_provider)

        replay_gen = fn(
            ProviderConfig(provider=ProviderName.OPENAI),
            AgentConfig(cache_mode=CacheMode.REPLAY),
        )
        replay_provider = next(replay_gen)
        assert isinstance(replay_provider, _ReplayOnlyProvider)
        with pytest.raises(ReplayCacheError):
            replay_provider.decide_action()
        with pytest.raises(ReplayCacheError):
            replay_provider.extract()
        replay_gen.close()

        # Non-replay modes MUST still fail fast when API key is missing
        record_gen = fn(
            ProviderConfig(provider=ProviderName.OPENAI),
            AgentConfig(cache_mode=CacheMode.RECORD),
        )
        with pytest.raises(ProviderError):
            next(record_gen)

    def test_cdc_verifier_avoids_double_base_path_on_versioned_api(self) -> None:
        """Bug #19: ContractVerifier must not join `/api/v3` twice when base_url includes `/api/v3`."""
        from reinwright.contracts.cdc import ContractRecorder, ContractVerifier
        from reinwright.types import NetworkRecord

        seen_paths: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_paths.append(request.url.path)
            if request.url.path == "/api/v3/store/inventory":
                return httpx.Response(200, json={"available": 10})
            return httpx.Response(404, json={"code": 404, "message": "HTTP 404 Not Found"})

        rec = NetworkRecord(
            method="GET",
            url="https://petstore3.swagger.io/api/v3/store/inventory",
            status=200,
            response_body={"available": 10},
        )
        contract = ContractRecorder().record_from_network(
            [rec], consumer="web-portal", provider="petstore-v3"
        )
        violations = ContractVerifier(transport=httpx.MockTransport(handler)).verify(
            contract,
            base_url="https://petstore3.swagger.io/api/v3",
        )
        assert violations == []
        assert seen_paths == ["/api/v3/store/inventory"]

    def test_extract_page_snapshot_refreshes_url_after_inflight_navigation(self) -> None:
        """Bug #20: Snapshot must reflect post-navigation URL when redirect finishes during evaluate()."""
        from reinwright.core.grounding import extract_page_snapshot

        class _RedirectingPage:
            def __init__(self) -> None:
                self.url = "https://the-internet.herokuapp.com/login"
                self._title = "Login"

            def title(self) -> str:
                return self._title

            def evaluate(self, script: str, arg: Any = None) -> dict[str, Any]:
                # Simulate HTTP 302 form redirect completing during DOM extraction
                self.url = "https://the-internet.herokuapp.com/secure"
                self._title = "Secure Area"
                return {
                    "viewportWidth": 1280,
                    "viewportHeight": 720,
                    "textExcerpt": "Secure Area\nYou logged into a secure area!",
                    "elements": [],
                    "offscreenSummary": [],
                }

        snap = extract_page_snapshot(
            _RedirectingPage(),
            include_screenshot=False,
            annotate_som=False,
            pierce_iframes=False,
        )
        assert snap.url == "https://the-internet.herokuapp.com/secure"
        assert snap.title == "Secure Area"
