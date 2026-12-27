"""100% offline integration tests for mobile harness, Oracle Guard reporting, pytest plugin, and CLI."""

from __future__ import annotations

import ast
import io
import json
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
from PIL import Image
from reinwright_mobile import FakeMobileDriver
from reinwright_mobile.cli_doctor import (
    _check_adb_status,
    _check_appium_status,
    _check_simctl_status,
    _parse_adb_devices_output,
)
from reinwright_mobile.plugin import (
    audit_mobile_a11y,
    collect_device_logs,
    get_app_logs,
    get_mobile_a11y_reports,
    record_app_log,
)
from reinwright_mobile.types import (
    AppLogRecord,
    MobilePlatform,
)
from reinwright_mobile.visual import default_mobile_mask_regions

from reinwright.core.agent import AIDriver
from reinwright.core.providers import MockProvider
from reinwright.exceptions import (
    AccessibilityViolationError,
    AIOracleForbiddenError,
    InvariantViolationError,
    ZeroTrustViolationError,
)
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.cli import main as cli_main
from reinwright.harness.evaluator import ZeroTrustEvaluator
from reinwright.reporter.html_report import render_html_report
from reinwright.reporter.sarif import render_sarif_report
from reinwright.reporter.summary import load_evidence, save_evidence
from reinwright.types import (
    AgentConfig,
    InvariantConfig,
    InvariantViolation,
    OracleGuardEvent,
    TestEvidence,
    TestStatus,
    VerificationReport,
)

pytest_plugins = ["pytester"]


_CLEAN_ANDROID_XML = """<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="Sign In" resource-id="com.demo:id/btn_login"
        class="android.widget.Button" content-desc="Sign In"
        clickable="true" enabled="true" bounds="[20,100][220,170]" />
  <node index="1" text="Forgot Password" resource-id="com.demo:id/btn_forgot"
        class="android.widget.Button" content-desc="Forgot Password"
        clickable="true" enabled="true" bounds="[20,200][260,270]" />
</hierarchy>
"""

_BAD_ANDROID_XML = """<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="com.demo:id/dup_btn"
        class="android.widget.ImageButton" content-desc=""
        clickable="true" enabled="true" bounds="[10,10][30,30]" />
  <node index="1" text="OK" resource-id="com.demo:id/dup_btn"
        class="android.widget.Button" content-desc="OK"
        clickable="true" enabled="true" bounds="[50,100][200,170]" />
</hierarchy>
"""

_CLEAN_IOS_XML = """<?xml version="1.0" encoding="UTF-8"?>
<AppiumAUT>
  <XCUIElementTypeApplication name="Demo">
    <XCUIElementTypeButton name="checkout_btn" label="Checkout" enabled="true" visible="true"
                           x="20" y="120" width="200" height="50" />
  </XCUIElementTypeApplication>
</AppiumAUT>
"""


def _make_png(width: int, height: int, color: tuple[int, int, int] = (240, 244, 248)) -> bytes:
    img = Image.new("RGB", (width, height), color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 1. Pytest plugin CLI flags, env vars, polymorphic driver & device propagation
# ---------------------------------------------------------------------------


class TestPytestMobileAndOracleGuardPlugin:
    def test_cli_flags_and_env_vars_precedence(
        self,
        pytester: pytest.Pytester,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        pytester.makeconftest(
            """
            import pytest
            from reinwright.plugins import register_plugin
            from reinwright_mobile.plugin import MobilePlugin
            pytest_plugins = ["reinwright_mobile.pytest_plugin"]

            @pytest.fixture(autouse=True)
            def _reg_mobile():
                register_plugin(MobilePlugin())
            """
        )
        pytester.makepyfile(
            test_flags="""
            import os
            from reinwright.harness.plugin import (
                _resolve_device,
                _resolve_oracle_guard_mode,
                _resolve_platform,
            )
            from reinwright_mobile.pytest_plugin import (
                _build_mobile_device_config,
                _resolve_app,
                _resolve_appium_url,
                _resolve_udid,
            )

            def test_resolved_options(request, reinwright_agent_config):
                cfg = request.config
                assert _resolve_oracle_guard_mode(cfg) == os.environ["EXP_GUARD"]
                assert reinwright_agent_config.oracle_guard_mode == os.environ["EXP_GUARD"]
                assert _resolve_platform(cfg) == os.environ["EXP_PLATFORM"]
                assert _resolve_device(cfg) == (os.environ.get("EXP_DEVICE") or None)
                assert _resolve_appium_url(cfg) == os.environ["EXP_APPIUM_URL"]
                assert _resolve_app(cfg) == (os.environ.get("EXP_APP") or None)
                assert _resolve_udid(cfg) == (os.environ.get("EXP_UDID") or None)
                mcfg = _build_mobile_device_config(cfg)
                assert mcfg.appium_url == os.environ["EXP_APPIUM_URL"]
                assert mcfg.udid == (os.environ.get("EXP_UDID") or None)
                assert mcfg.app_path == (os.environ.get("EXP_APP") or None)
            """
        )

        # 1. Defaults
        for var in (
            "REINWRIGHT_ORACLE_GUARD",
            "REINWRIGHT_PLATFORM",
            "REINWRIGHT_DEVICE",
            "REINWRIGHT_APPIUM_URL",
            "REINWRIGHT_APP",
            "REINWRIGHT_UDID",
        ):
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setenv("EXP_GUARD", "strict")
        monkeypatch.setenv("EXP_PLATFORM", "web")
        monkeypatch.setenv("EXP_DEVICE", "")
        monkeypatch.setenv("EXP_APPIUM_URL", "http://127.0.0.1:4723")
        monkeypatch.setenv("EXP_APP", "")
        monkeypatch.setenv("EXP_UDID", "")
        pytester.runpytest("--reinwright-provider=mock").assert_outcomes(passed=1)

        # 2. Environment variables
        monkeypatch.setenv("REINWRIGHT_ORACLE_GUARD", "warn")
        monkeypatch.setenv("REINWRIGHT_PLATFORM", "ios")
        monkeypatch.setenv("REINWRIGHT_DEVICE", "iPhone 15")
        monkeypatch.setenv("REINWRIGHT_APPIUM_URL", "http://127.0.0.1:4799")
        monkeypatch.setenv("REINWRIGHT_APP", "/tmp/demo.app")
        monkeypatch.setenv("REINWRIGHT_UDID", "SIM-IOS-1")
        monkeypatch.setenv("EXP_GUARD", "warn")
        monkeypatch.setenv("EXP_PLATFORM", "ios")
        monkeypatch.setenv("EXP_DEVICE", "iPhone 15")
        monkeypatch.setenv("EXP_APPIUM_URL", "http://127.0.0.1:4799")
        monkeypatch.setenv("EXP_APP", "/tmp/demo.app")
        monkeypatch.setenv("EXP_UDID", "SIM-IOS-1")
        pytester.runpytest("--reinwright-provider=mock").assert_outcomes(passed=1)

        # 3. CLI flags override env vars
        monkeypatch.setenv("EXP_GUARD", "off")
        monkeypatch.setenv("EXP_PLATFORM", "android")
        monkeypatch.setenv("EXP_DEVICE", "Pixel 8")
        monkeypatch.setenv("EXP_APPIUM_URL", "http://127.0.0.1:4800")
        monkeypatch.setenv("EXP_APP", "/tmp/app-debug.apk")
        monkeypatch.setenv("EXP_UDID", "emulator-5554")
        pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-oracle-guard=off",
            "--reinwright-platform=android",
            "--reinwright-device=Pixel 8",
            "--reinwright-appium-url=http://127.0.0.1:4800",
            "--reinwright-app=/tmp/app-debug.apk",
            "--reinwright-udid=emulator-5554",
        ).assert_outcomes(passed=1)

    def test_web_platform_propagates_device_to_playwright_driver_launch(
        self,
        pytester: pytest.Pytester,
    ) -> None:
        pytester.makeconftest(
            """
            import pytest
            from reinwright.core.driver import PlaywrightDriver
            from reinwright_mobile import FakeMobileDriver

            LAUNCH_CALLS = []

            @pytest.fixture(autouse=True)
            def patch_playwright_launch(monkeypatch):
                def _fake_launch(cls, **kwargs):
                    LAUNCH_CALLS.append(kwargs)
                    return FakeMobileDriver(url="https://m.example.com")
                monkeypatch.setattr(PlaywrightDriver, "launch", classmethod(_fake_launch))
                yield
            """
        )
        pytester.makepyfile(
            test_web_device="""
            from conftest import LAUNCH_CALLS

            def test_device_forwarded(reinwright_driver, harness):
                assert len(LAUNCH_CALLS) == 1
                assert LAUNCH_CALLS[0]["device"] == "iPhone 15"
                harness.expect_url("m.example.com")
            """
        )
        result = pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-platform=web",
            "--reinwright-device=iPhone 15",
            f"--reinwright-report-dir={pytester.path / 'rep'}",
        )
        result.assert_outcomes(passed=1)

    def test_polymorphic_android_driver_drains_device_logs_and_detects_crash(
        self,
        pytester: pytest.Pytester,
    ) -> None:
        pytester.makeconftest(
            """
            import base64
            import io
            import json
            import httpx
            import pytest
            from PIL import Image
            from reinwright.core.providers import MockProvider
            from reinwright.types import ActionType, AgentAction

            def _png_b64():
                buf = io.BytesIO()
                Image.new("RGB", (360, 640), (255, 255, 255)).save(buf, format="PNG")
                return base64.b64encode(buf.getvalue()).decode("ascii")

            from reinwright.plugins import register_plugin
            from reinwright_mobile.plugin import MobilePlugin
            pytest_plugins = ["reinwright_mobile.pytest_plugin"]

            @pytest.fixture(autouse=True)
            def _reg_mobile():
                register_plugin(MobilePlugin())

            @pytest.fixture
            def reinwright_mobile_transport():
                state = {"logs_served": False, "emit_crash": False}

                def _handler(request: httpx.Request) -> httpx.Response:
                    path = request.url.path
                    if request.method == "POST" and path == "/session":
                        return httpx.Response(200, json={"value": {"sessionId": "mob-1"}})
                    if request.method == "GET" and path == "/session/mob-1/source":
                        xml = (
                            '<hierarchy rotation="0">'
                            '<node text="Home" resource-id="com.demo:id/home" '
                            'class="android.widget.Button" content-desc="Home" '
                            'clickable="true" enabled="true" bounds="[10,10][200,80]" />'
                            '</hierarchy>'
                        )
                        return httpx.Response(200, json={"value": xml})
                    if request.method == "GET" and path == "/session/mob-1/screenshot":
                        return httpx.Response(200, json={"value": _png_b64()})
                    if request.method == "GET" and path == "/session/mob-1/window/rect":
                        return httpx.Response(
                            200, json={"value": {"x": 0, "y": 0, "width": 360, "height": 640}}
                        )
                    if request.method == "POST" and path == "/session/mob-1/se/log":
                        if state["emit_crash"]:
                            entries = [
                                {
                                    "timestamp": 1700000000000,
                                    "level": "SEVERE",
                                    "message": "E/AndroidRuntime: FATAL EXCEPTION: main NullPointerException",
                                }
                            ]
                        else:
                            entries = [
                                {
                                    "timestamp": 1700000000000,
                                    "level": "INFO",
                                    "message": "I/DemoApp: MainActivity resumed",
                                }
                            ]
                        return httpx.Response(200, json={"value": entries})
                    if request.method == "DELETE" and path == "/session/mob-1":
                        return httpx.Response(200, json={"value": None})
                    return httpx.Response(200, json={"value": None})

                transport = httpx.MockTransport(_handler)
                transport.state = state  # type: ignore[attr-defined]
                return transport

            @pytest.fixture
            def reinwright_provider():
                return MockProvider(
                    actions=[AgentAction(action=ActionType.DONE, reason="Reached home screen")]
                )
            """
        )

        pytester.makepyfile(
            test_polymorphic_mobile="""
            from reinwright_mobile import AppiumW3CDriver
            from reinwright_mobile.types import MobilePlatform

            def test_polymorphic_clean_mobile_flow(ai, harness):
                assert isinstance(ai.driver, AppiumW3CDriver)
                assert ai.driver.platform == MobilePlatform.ANDROID
                res = ai.achieve("Open the home catalog")
                assert res.completed is True

            def test_polymorphic_crash_fails_auto_verify(ai, harness, reinwright_mobile_transport):
                reinwright_mobile_transport.state["emit_crash"] = True
                res = ai.achieve("Trigger background crash")
                assert res.completed is True
            """
        )

        report_dir = pytester.path / "mob-report"
        sarif_path = pytester.path / "mob.sarif"
        result = pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-platform=android",
            "--reinwright-device=Pixel 8",
            "--reinwright-udid=emulator-5554",
            f"--reinwright-report-dir={report_dir}",
            f"--reinwright-sarif={sarif_path}",
        )
        result.assert_outcomes(passed=1, failed=1)
        result.stdout.fnmatch_lines(["*no_app_crashes*"])

        evidences = load_evidence(report_dir / "evidence.json")
        assert len(evidences) == 2
        clean_ev = next(e for e in evidences if "clean_mobile_flow" in e.test_name)
        crash_ev = next(e for e in evidences if "crash_fails_auto_verify" in e.test_name)
        assert clean_ev.metadata.get("platform") == "android"
        assert len(get_app_logs(clean_ev)) == 1
        assert len(get_app_logs(crash_ev)) == 1
        assert "FATAL EXCEPTION" in get_app_logs(crash_ev)[0].message

        sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        assert "zero-trust/app-crash" in rule_ids

    def test_ai_api_oracle_guard_propagated_and_recorded_in_evidence(
        self,
        pytester: pytest.Pytester,
    ) -> None:
        pytester.makeconftest(
            """
            import httpx
            import pytest
            from reinwright.core.providers import MockProvider

            @pytest.fixture
            def reinwright_api_transport():
                return httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True}))

            @pytest.fixture
            def reinwright_provider():
                return MockProvider()
            """
        )
        pytester.makepyfile(
            test_ai_api_guard="""
            import pytest
            from reinwright.exceptions import AIOracleForbiddenError

            def test_ai_api_strict_blocks_and_records_event(ai_api, harness):
                assert ai_api.oracle_guard_mode == "strict"
                with pytest.raises(AIOracleForbiddenError):
                    ai_api.explore("Verify that the user endpoint works properly")
                assert len(harness.oracle_violations) == 1
                assert harness.oracle_violations[0].entrypoint == "ai_api.explore"
            """
        )
        report_dir = pytester.path / "api-guard-report"
        sarif_path = pytester.path / "api-guard.sarif"
        result = pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-oracle-guard=strict",
            "--reinwright-api-base-url=https://api.example.com",
            f"--reinwright-report-dir={report_dir}",
            f"--reinwright-sarif={sarif_path}",
        )
        result.assert_outcomes(passed=1)
        evidences = load_evidence(report_dir / "evidence.json")
        assert len(evidences[0].oracle_violations) == 1
        sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        assert any(
            r["ruleId"] == "zero-trust/prohibited-ai-oracle" for r in sarif["runs"][0]["results"]
        )

    def test_mobile_driver_fixture_direct_ios_usage(
        self,
        pytester: pytest.Pytester,
    ) -> None:
        pytester.makeconftest(
            """
            import httpx
            import pytest

            from reinwright.plugins import register_plugin
            from reinwright_mobile.plugin import MobilePlugin
            pytest_plugins = ["reinwright_mobile.pytest_plugin"]

            @pytest.fixture(autouse=True)
            def _reg_mobile():
                register_plugin(MobilePlugin())

            @pytest.fixture
            def reinwright_mobile_transport():
                def _handler(request: httpx.Request) -> httpx.Response:
                    path = request.url.path
                    if request.method == "POST" and path == "/session":
                        return httpx.Response(200, json={"value": {"sessionId": "ios-1"}})
                    if request.method == "GET" and path == "/session/ios-1/source":
                        xml = (
                            '<AppiumAUT><XCUIElementTypeApplication name="Demo">'
                            '<XCUIElementTypeButton name="ok_btn" label="OK" enabled="true" '
                            'visible="true" x="20" y="100" width="120" height="48" />'
                            '</XCUIElementTypeApplication></AppiumAUT>'
                        )
                        return httpx.Response(200, json={"value": xml})
                    if request.method == "POST" and path == "/session/ios-1/se/log":
                        return httpx.Response(200, json={"value": []})
                    return httpx.Response(200, json={"value": None})

                return httpx.MockTransport(_handler)
            """
        )
        pytester.makepyfile(
            test_ios_direct="""
            from reinwright_mobile.protocols import MobileDriver
            from reinwright_mobile.plugin import audit_mobile_a11y
            from reinwright_mobile.types import MobilePlatform

            def test_direct_mobile_driver_and_a11y(mobile_driver, harness):
                assert isinstance(mobile_driver, MobileDriver)
                assert mobile_driver.platform == MobilePlatform.IOS
                rep = audit_mobile_a11y(harness, mobile_driver)
                assert rep.passed is True
                assert rep.platform == MobilePlatform.IOS
            """
        )
        result = pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-platform=ios",
            "--reinwright-device=iPhone 15",
            f"--reinwright-report-dir={pytester.path / 'ios-rep'}",
        )
        result.assert_outcomes(passed=1)


# ---------------------------------------------------------------------------
# 2. Mobile Crash & ANR Deterministic Invariants
# ---------------------------------------------------------------------------


class TestMobileCrashAndANRInvariants:
    @pytest.mark.parametrize(
        ("platform", "tag", "message", "expected_rule"),
        [
            (
                MobilePlatform.ANDROID,
                "AndroidRuntime",
                "FATAL EXCEPTION: main\njava.lang.NullPointerException",
                "no_app_crashes",
            ),
            (
                MobilePlatform.ANDROID,
                "DEBUG",
                "Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR)",
                "no_app_crashes",
            ),
            (
                MobilePlatform.ANDROID,
                "libc",
                "Abort message: 'Check failed: ptr != nullptr'",
                "no_app_crashes",
            ),
            (
                MobilePlatform.ANDROID,
                "ActivityManager",
                "Process com.demo.app (pid 4321) has died: fg TOP",
                "no_app_crashes",
            ),
            (
                MobilePlatform.ANDROID,
                "ActivityManager",
                "ANR in com.demo.app (com.demo.app/.MainActivity)",
                "no_anr",
            ),
            (
                MobilePlatform.ANDROID,
                "InputDispatcher",
                "Input dispatching timed out (Waiting to send non-key event)",
                "no_anr",
            ),
            (
                MobilePlatform.IOS,
                "ReportCrash",
                "Exception Type: EXC_BAD_ACCESS (SIGSEGV)",
                "no_app_crashes",
            ),
            (
                MobilePlatform.IOS,
                "DemoApp",
                "*** Terminating app due to uncaught exception 'NSRangeException'",
                "no_app_crashes",
            ),
            (
                MobilePlatform.IOS,
                "DemoApp",
                "Fatal error: Unexpectedly found nil while unwrapping an Optional value",
                "no_app_crashes",
            ),
        ],
    )
    def test_crash_and_anr_markers_fail_deterministically(
        self,
        platform: MobilePlatform,
        tag: str,
        message: str,
        expected_rule: str,
    ) -> None:
        harness = AssertionHarness(test_name="test_mobile_crash_marker")
        record_app_log(
            harness,
            AppLogRecord(
                timestamp="2026-12-16T12:00:00Z",
                level="ERROR",
                tag=tag,
                message=message,
                platform=platform,
            )
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            harness.verify()
        rules = [v.rule for v in exc_info.value.violations]
        assert expected_rule in rules
        assert tag in exc_info.value.violations[0].message

    def test_clean_logs_pass_and_disabling_flags_suppresses_failures(self) -> None:
        clean_driver = FakeMobileDriver(
            platform=MobilePlatform.ANDROID,
            logs=[
                AppLogRecord(
                    level="INFO",
                    tag="DemoApp",
                    message="Activity created successfully",
                    platform=MobilePlatform.ANDROID,
                )
            ],
        )
        clean_harness = AssertionHarness(driver=clean_driver, test_name="test_clean_logs")
        report = clean_harness.verify()
        assert report.passed is True
        assert len(get_app_logs(clean_harness)) == 1
        # Calling evaluate() again does not duplicate logs
        clean_harness.evaluate()
        assert len(get_app_logs(clean_harness)) == 1

        # Crash + ANR logs suppressed when no_app_crashes=False and no_anr=False
        suppressed = AssertionHarness(test_name="test_suppressed_mobile_invariants")
        suppressed.invariants(plugin_options={"mobile": {"no_app_crashes": False, "no_anr": False}})
        record_app_log(
            suppressed,
            AppLogRecord(
                level="ERROR",
                tag="AndroidRuntime",
                message="FATAL EXCEPTION: main",
                platform=MobilePlatform.ANDROID,
            )
        )
        record_app_log(
            suppressed,
            AppLogRecord(
                level="ERROR",
                tag="ActivityManager",
                message="ANR in com.demo.app",
                platform=MobilePlatform.ANDROID,
            )
        )
        assert suppressed.verify().passed is True

    def test_collect_device_logs_explicit_clear(self) -> None:
        driver = FakeMobileDriver(
            platform=MobilePlatform.ANDROID,
            logs=[
                AppLogRecord(level="INFO", tag="App", message="Booted"),
            ],
        )
        harness = AssertionHarness(test_name="test_collect_logs")
        collected = collect_device_logs(harness, driver, clear=True)
        assert len(collected) == 1
        assert len(get_app_logs(harness)) == 1
        assert driver.device_logs() == []


# ---------------------------------------------------------------------------
# 3. Mobile A11y & Visual Masking via AssertionHarness
# ---------------------------------------------------------------------------


class TestMobileA11yAndVisualHarness:
    def test_audit_mobile_a11y_clean_and_failing_with_fake_mobile_driver(self) -> None:
        clean_driver = FakeMobileDriver(
            platform=MobilePlatform.ANDROID,
            xml_source=_CLEAN_ANDROID_XML,
        )
        harness_ok = AssertionHarness(driver=clean_driver, test_name="test_mobile_a11y_clean")
        rep_ok = audit_mobile_a11y(harness_ok)
        assert rep_ok.passed is True
        assert len(get_mobile_a11y_reports(harness_ok)) == 1
        assert harness_ok.verify().passed is True

        # Clean iOS XML via direct XML string
        ios_rep = audit_mobile_a11y(harness_ok, _CLEAN_IOS_XML, platform=MobilePlatform.IOS)
        assert ios_rep.passed is True

        # Bad Android XML fails immediately when fail_on_violation=True
        bad_driver = FakeMobileDriver(
            platform=MobilePlatform.ANDROID,
            xml_source=_BAD_ANDROID_XML,
        )
        harness_bad = AssertionHarness(driver=bad_driver, test_name="test_mobile_a11y_bad")
        with pytest.raises(AccessibilityViolationError) as exc_info:
            audit_mobile_a11y(harness_bad, bad_driver, fail_on_violation=True)
        assert isinstance(exc_info.value, ZeroTrustViolationError)
        assert len(get_mobile_a11y_reports(harness_bad)) == 1
        rule_ids = {v.rule_id for v in get_mobile_a11y_reports(harness_bad)[0].violations}
        assert "mobile-a11y/missing-label" in rule_ids
        assert "mobile-a11y/touch-target-size" in rule_ids
        assert "mobile-a11y/duplicate-id" in rule_ids

        # Non-throwing capture still fails during harness.verify()
        harness_deferred = AssertionHarness(
            driver=bad_driver, test_name="test_mobile_a11y_deferred"
        )
        rep_deferred = audit_mobile_a11y(harness_deferred, fail_on_violation=False)
        assert rep_deferred.passed is False
        with pytest.raises(InvariantViolationError):
            harness_deferred.verify()

    def test_expect_visual_match_mask_mobile_bars(self, tmp_path: Path) -> None:
        # Two screenshots identical except in the top status bar (y < 24)
        base_img = Image.new("RGB", (390, 844), (240, 240, 240))
        changed_img = Image.new("RGB", (390, 844), (240, 240, 240))
        for x in range(390):
            for y in range(20):
                changed_img.putpixel((x, y), (0, 0, 0))

        buf1, buf2 = io.BytesIO(), io.BytesIO()
        base_img.save(buf1, format="PNG")
        changed_img.save(buf2, format="PNG")

        driver1 = FakeMobileDriver(
            platform=MobilePlatform.IOS,
            screenshot_png=buf1.getvalue(),
            viewport_width=390,
            viewport_height=844,
        )
        h1 = AssertionHarness(driver=driver1, test_name="test_vis_base")
        res1 = h1.expect_visual_match(
            "ios_home",
            baseline_dir=tmp_path,
            mask_regions=default_mobile_mask_regions(390, 844, MobilePlatform.IOS),
            update_baseline=True,
        )
        assert res1.passed is True

        driver2 = FakeMobileDriver(
            platform=MobilePlatform.IOS,
            screenshot_png=buf2.getvalue(),
            viewport_width=390,
            viewport_height=844,
        )
        h2 = AssertionHarness(driver=driver2, test_name="test_vis_compare")
        res2 = h2.expect_visual_match(
            "ios_home",
            baseline_dir=tmp_path,
            mask_regions=default_mobile_mask_regions(390, 844, MobilePlatform.IOS),
        )
        assert res2.passed is True
        assert res2.diff_pixels == 0


# ---------------------------------------------------------------------------
# 4. Oracle Guard + Mobile Findings in SARIF 2.1.0 & Escaped HTML5 Reports
# ---------------------------------------------------------------------------


class TestOracleGuardAndMobileReporting:
    def test_oracle_guard_hook_to_evidence_sarif_and_escaped_html(self, tmp_path: Path) -> None:
        driver = FakeMobileDriver(platform=MobilePlatform.ANDROID, xml_source=_BAD_ANDROID_XML)
        provider = MockProvider()
        harness = AssertionHarness(driver=driver, test_name="test_oracle_and_mobile_reporting")
        ai = AIDriver(
            driver,
            provider,
            config=AgentConfig(oracle_guard_mode="strict"),
            hooks=[harness],
        )

        xss_and_secret_prompt = (
            "Verify login works <script>alert('xss')</script> with Bearer sk-live-secret1234567890"
        )
        with pytest.raises(AIOracleForbiddenError):
            ai.read(xss_and_secret_prompt, bool)

        # Hook must fire exactly once and provider must never be called ($0.00)
        assert len(harness.oracle_violations) == 1
        assert len(provider.extract_calls) == 0

        # Also add a warn-mode OracleGuardEvent, mobile a11y report, and crash + ANR logs
        harness.record_oracle_violation(
            OracleGuardEvent(
                entrypoint="ai.achieve",
                matched_rule="en_verdict_keyword:verify",
                prompt_excerpt="Verify checkout <img src=x onerror=alert(1)>",
                suggestion="Use deterministic harness assertions.",
                mode="warn",
            )
        )
        audit_mobile_a11y(harness, driver, fail_on_violation=False)
        driver.add_log(
            AppLogRecord(
                timestamp="2026-12-16T12:01:00Z",
                level="ERROR",
                tag="AndroidRuntime",
                message="FATAL EXCEPTION: main <script>boom()</script> Bearer topsecretToken999999",
                platform=MobilePlatform.ANDROID,
            )
        )
        driver.add_log(
            AppLogRecord(
                timestamp="2026-12-16T12:01:05Z",
                level="ERROR",
                tag="ActivityManager",
                message="ANR in com.demo.app",
                platform=MobilePlatform.ANDROID,
            )
        )

        ev = harness.build_evidence(metadata={"platform": "android"})
        assert len(ev.oracle_violations) == 2
        assert len(get_mobile_a11y_reports(ev)) == 1
        assert len(get_app_logs(ev)) == 2
        assert ev.verification is not None
        assert ev.verification.passed is False

        # Verify disk persistence redacts inline secrets
        ev_file = save_evidence([ev], tmp_path / "evidence.json")
        raw_json = ev_file.read_text(encoding="utf-8")
        assert "sk-live-secret1234567890" not in raw_json
        assert "topsecretToken999999" not in raw_json

        # SARIF 2.1.0 assertions
        sarif = render_sarif_report([ev])
        assert sarif["version"] == "2.1.0"
        results = sarif["runs"][0]["results"]
        rule_ids = [r["ruleId"] for r in results]
        assert "zero-trust/prohibited-ai-oracle" in rule_ids
        assert "mobile-a11y/missing-label" in rule_ids
        assert "mobile-a11y/touch-target-size" in rule_ids
        assert "mobile-a11y/duplicate-id" in rule_ids
        assert "zero-trust/app-crash" in rule_ids
        assert "zero-trust/app-anr" in rule_ids

        oracle_sarif_results = [
            r for r in results if r["ruleId"] == "zero-trust/prohibited-ai-oracle"
        ]
        assert len(oracle_sarif_results) == 2
        assert {r["level"] for r in oracle_sarif_results} == {"error", "warning"}
        sarif_dump = json.dumps(sarif)
        assert "sk-live-secret1234567890" not in sarif_dump
        assert "topsecretToken999999" not in sarif_dump

        # HTML5 report assertions: XSS escaping + secret redaction + all sections present
        html_doc = render_html_report([ev], title="Mobile & Oracle Audit")
        assert "zero-trust/prohibited-ai-oracle" in html_doc
        assert "Mobile Accessibility Audits" in html_doc
        assert "Mobile Device &amp; App Logs" in html_doc
        assert "no_app_crashes" in html_doc
        assert "no_anr" in html_doc
        assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_doc
        assert "<script>alert('xss')</script>" not in html_doc
        assert "<script>boom()</script>" not in html_doc
        assert "<img src=x onerror=alert(1)>" not in html_doc
        assert "sk-live-secret1234567890" not in html_doc
        assert "topsecretToken999999" not in html_doc

    def test_save_evidence_and_evaluator_redact_all_secret_types(self, tmp_path: Path) -> None:
        bearer_tok = "Bearer eyJhbGciOiJIUzI1NiJ9_secret_token_98765"
        openai_key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        api_key_val = "supersecret999"
        access_tok = "acc_secret_val_4242"

        # 1. ZeroTrustEvaluator redacts Bearer, sk-proj-*, api_key=*, access_token=* in crash/ANR
        evaluator = ZeroTrustEvaluator()
        ver = evaluator.evaluate(
            invariants=InvariantConfig(no_secret_leaks=False),
            network_records=[],
            network_rules=[],
            console_errors=[],
            page_errors=[],
            steps=[],
            assertions=[],
            extensions={
                "mobile": {
                    "app_logs": [
                        AppLogRecord(
                            level="ERROR",
                            tag="AndroidRuntime",
                            message=(
                                f"FATAL EXCEPTION: main api_key={api_key_val} {bearer_tok} {openai_key}"
                            ),
                            platform=MobilePlatform.ANDROID,
                        ).model_dump(mode="json"),
                        AppLogRecord(
                            level="ERROR",
                            tag="ActivityManager",
                            message=f"ANR in com.demo.app access_token={access_tok}",
                            platform=MobilePlatform.ANDROID,
                        ).model_dump(mode="json"),
                    ]
                }
            },
        )
        assert ver.passed is False
        ver_json = ver.model_dump_json()
        for raw_secret in (
            "eyJhbGciOiJIUzI1NiJ9_secret_token_98765",
            openai_key,
            api_key_val,
            access_tok,
        ):
            assert raw_secret not in ver_json
        assert "[REDACTED]" in ver_json

        # 2. save_evidence() redacts error_message, verification.invariant_violations (msg+details),
        #    app_logs, and oracle_violations even when constructed directly with raw secrets.
        ev = TestEvidence(
            test_name="test_secret_redaction_on_disk",
            status=TestStatus.FAILED,
            error_message=(
                f"Zero-Trust Oracle Guard blocked ai.read. Prompt excerpt: "
                f"'Verify {openai_key} api_key={api_key_val} {bearer_tok}'"
            ),
            extensions={
                "mobile": {
                    "app_logs": [
                        AppLogRecord(
                            level="ERROR",
                            tag="DemoApp",
                            message=f"FATAL EXCEPTION api_key={api_key_val} {bearer_tok}",
                            platform=MobilePlatform.ANDROID,
                        ).model_dump(mode="json")
                    ]
                }
            },
            oracle_violations=[
                OracleGuardEvent(
                    entrypoint="ai.read",
                    matched_rule="schema_bare_bool",
                    prompt_excerpt=f"Verify {openai_key} api_key={api_key_val}",
                    mode="strict",
                )
            ],
            verification=VerificationReport(
                passed=False,
                invariant_violations=[
                    InvariantViolation(
                        rule="no_app_crashes",
                        message=f"Crash with {openai_key} and api_key={api_key_val}",
                        details={
                            "logs": [
                                {
                                    "message": f"Boom {bearer_tok} access_token={access_tok}",
                                }
                            ]
                        },
                    )
                ],
            ),
        )
        out_path = save_evidence([ev], tmp_path / "redacted_evidence.json")
        persisted = out_path.read_text(encoding="utf-8")
        for raw_secret in (
            "eyJhbGciOiJIUzI1NiJ9_secret_token_98765",
            openai_key,
            api_key_val,
            access_tok,
        ):
            assert raw_secret not in persisted
        assert "[REDACTED]" in persisted


# ---------------------------------------------------------------------------
# 5. CLI: `reinwright doctor` (mobile checks) & `reinwright init --template mobile`
# ---------------------------------------------------------------------------


class TestCLIMobileDoctorAndInit:
    def test_parse_adb_devices_output(self) -> None:
        sample = (
            "List of devices attached\n"
            "emulator-5554\tdevice\n"
            "R5CT99999\tdevice\n"
            "offline-dev\toffline\n"
            "\n"
        )
        assert _parse_adb_devices_output(sample) == ["emulator-5554", "R5CT99999"]

    def test_doctor_mobile_checks_available_and_reachable_offline(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # Unit-level checks with mocked subprocess / platform / httpx.MockTransport
        def _fake_which(cmd: str) -> str | None:
            return f"/usr/bin/{cmd}" if cmd in ("adb", "xcrun") else None

        def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if "adb" in cmd[0]:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout="List of devices attached\nemulator-5554\tdevice\n", stderr=""
                )
            return subprocess.CompletedProcess(
                cmd, 0, stdout="    iPhone 15 (1234) (Booted)\n", stderr=""
            )

        adb_ok, adb_msg = _check_adb_status(which_fn=_fake_which, run_fn=_fake_run)
        assert adb_ok is True
        assert "emulator-5554" in adb_msg

        sim_ok, sim_msg = _check_simctl_status(
            platform_name="darwin", which_fn=_fake_which, run_fn=_fake_run
        )
        assert sim_ok is True
        assert "1 booted simulator" in sim_msg

        ok_transport = httpx.MockTransport(
            lambda req: httpx.Response(200, json={"value": {"ready": True}})
        )
        appium_ok, appium_msg = _check_appium_status(
            "http://127.0.0.1:4723", transport=ok_transport
        )
        assert appium_ok is True
        assert "reachable" in appium_msg

        # Full CLI invocation with monkeypatched helpers -> exit 0
        monkeypatch.setattr("reinwright.harness.cli._check_adb_status", lambda: (True, adb_msg))
        monkeypatch.setattr("reinwright.harness.cli._check_simctl_status", lambda: (True, sim_msg))
        monkeypatch.setattr(
            "reinwright.harness.cli._check_appium_status",
            lambda url, **kw: (True, appium_msg),
        )
        rc = cli_main(["doctor"])
        assert rc == 0
        out = capsys.readouterr().out
        assert "Mobile Environment (optional):" in out
        assert "emulator-5554" in out
        assert "reachable" in out

    def test_doctor_mobile_missing_and_unreachable_still_exits_zero(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        adb_ok, adb_msg = _check_adb_status(which_fn=lambda _: None)
        assert adb_ok is False
        assert "optional" in adb_msg

        sim_ok, sim_msg = _check_simctl_status(platform_name="linux")
        assert sim_ok is False
        assert "N/A" in sim_msg

        def _refuse(_req: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("Connection refused")

        appium_ok, appium_msg = _check_appium_status(
            "http://127.0.0.1:4723", transport=httpx.MockTransport(_refuse)
        )
        assert appium_ok is False
        assert "not reachable" in appium_msg

        monkeypatch.setattr("reinwright.harness.cli._check_adb_status", lambda: (False, adb_msg))
        monkeypatch.setattr("reinwright.harness.cli._check_simctl_status", lambda: (False, sim_msg))
        monkeypatch.setattr(
            "reinwright.harness.cli._check_appium_status",
            lambda url, **kw: (False, appium_msg),
        )
        rc = cli_main(["doctor"])
        assert rc == 0
        out = capsys.readouterr().out
        assert "Mobile Environment (optional):" in out
        assert "not installed (optional)" in out
        assert "N/A (macOS only)" in out
        assert "not reachable" in out

    def test_init_template_mobile_scaffolds_files(self, tmp_path: Path) -> None:
        rc = cli_main(["init", str(tmp_path), "--template", "mobile"])
        assert rc == 0

        mobile_test = tmp_path / "tests" / "test_reinwright_mobile_example.py"
        pytest_ini = tmp_path / "pytest.ini"
        env_example = tmp_path / ".env.example"

        assert mobile_test.exists()
        assert pytest_ini.exists()
        assert env_example.exists()
        assert not (tmp_path / "tests" / "test_reinwright_example.py").exists()

        test_src = mobile_test.read_text(encoding="utf-8")
        ast.parse(test_src)  # Valid Python syntax
        assert "no_app_crashes=True" in test_src
        assert "no_anr=True" in test_src
        assert "audit_mobile_a11y" in test_src

        ini_src = pytest_ini.read_text(encoding="utf-8")
        assert "reinwright_platform = android" in ini_src
        assert "reinwright_oracle_guard = strict" in ini_src

        env_src = env_example.read_text(encoding="utf-8")
        assert "REINWRIGHT_PLATFORM" in env_src
        assert "REINWRIGHT_ORACLE_GUARD" in env_src
