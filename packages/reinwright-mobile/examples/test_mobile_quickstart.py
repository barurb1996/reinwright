"""Maestro-Simple Mobile Quickstart ("AI Drives, Human Judges").

Runs 100% offline out of the box using ``FakeMobileDriver`` + ``MockProvider``::

    pytest packages/reinwright-mobile/examples/test_mobile_quickstart.py -v

Switch to a real Android Emulator / iOS Simulator via Appium 2 with zero code changes::

    REINWRIGHT_APPIUM_URL=http://127.0.0.1:4723 \\
    REINWRIGHT_APP=./app-debug.apk \\
    REINWRIGHT_PROVIDER=openai \\
    pytest packages/reinwright-mobile/examples/test_mobile_quickstart.py -v
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Generator

import pytest
from reinwright_mobile.appium_driver import AppiumW3CDriver
from reinwright_mobile.fakes import FakeMobileDriver
from reinwright_mobile.plugin import MobilePlugin, audit_mobile_a11y
from reinwright_mobile.types import AppLogRecord, MobileDeviceConfig, MobilePlatform

from reinwright import (
    ActionType,
    AgentAction,
    AgentConfig,
    AIDriver,
    AssertionHarness,
    MockProvider,
    ProviderConfig,
    ProviderName,
    create_provider,
)
from reinwright.plugins import register_plugin

_LOGIN_SCREEN_XML = """<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <android.widget.LinearLayout bounds="[0,0][1080,1920]">
    <android.widget.EditText resource-id="com.example.shop:id/email"
      content-desc="Email" text="" clickable="true" enabled="true"
      bounds="[60,320][1020,440]" />
    <android.widget.EditText resource-id="com.example.shop:id/password"
      content-desc="Password" text="" password="true" clickable="true" enabled="true"
      bounds="[60,480][1020,600]" />
    <android.widget.Button resource-id="com.example.shop:id/sign_in"
      content-desc="Sign In" text="Sign In" clickable="true" enabled="true"
      bounds="[60,660][1020,792]" />
  </android.widget.LinearLayout>
</hierarchy>
"""

_HOME_SCREEN_XML = """<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <android.widget.LinearLayout bounds="[0,0][1080,1920]">
    <android.widget.TextView resource-id="com.example.shop:id/welcome"
      text="Welcome back, Jane" bounds="[60,180][1020,260]" />
    <android.widget.Button resource-id="com.example.shop:id/start_shopping"
      content-desc="Start Shopping" text="Start Shopping" clickable="true" enabled="true"
      bounds="[60,320][1020,452]" />
  </android.widget.LinearLayout>
</hierarchy>
"""


@pytest.fixture
def quickstart_session() -> Generator[tuple[AIDriver, AssertionHarness], None, None]:
    """Build an offline fake session by default, or connect to live Appium 2 when configured."""
    register_plugin(MobilePlugin())

    appium_url = os.environ.get("REINWRIGHT_APPIUM_URL")
    if appium_url:
        raw_platform = os.environ.get("REINWRIGHT_PLATFORM", "android").strip().lower()
        platform = MobilePlatform.IOS if raw_platform == "ios" else MobilePlatform.ANDROID
        driver: AppiumW3CDriver | FakeMobileDriver = AppiumW3CDriver(
            MobileDeviceConfig(
                platform=platform,
                appium_url=appium_url,
                app_path=os.environ.get("REINWRIGHT_APP"),
                udid=os.environ.get("REINWRIGHT_UDID"),
                device_name=os.environ.get("REINWRIGHT_DEVICE", ""),
            )
        )
        provider_name = ProviderName(os.environ.get("REINWRIGHT_PROVIDER", "openai").lower())
        provider = create_provider(
            ProviderConfig(
                provider=provider_name,
                model=os.environ.get("REINWRIGHT_MODEL"),
            )
        )
    else:
        def _on_action(drv: FakeMobileDriver, action: AgentAction, _step: int) -> None:
            if action.action == ActionType.TAP and action.mark_id == 3:
                drv.set_state(
                    url="android://com.example.shop/.HomeActivity",
                    xml_source=_HOME_SCREEN_XML,
                    logs=[
                        AppLogRecord(
                            platform=MobilePlatform.ANDROID,
                            level="INFO",
                            tag="ShopApp",
                            message="User session established cleanly",
                        )
                    ],
                )

        driver = FakeMobileDriver(
            platform=MobilePlatform.ANDROID,
            url="android://com.example.shop/.LoginActivity",
            xml_source=_LOGIN_SCREEN_XML,
            on_action=_on_action,
        )
        provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.FILL, mark_id=1, text="jane@example.com", reason="Enter email"),
                AgentAction(action=ActionType.HIDE_KEYBOARD, reason="Dismiss soft keyboard"),
                AgentAction(action=ActionType.TAP, mark_id=3, reason="Tap Sign In"),
                AgentAction(action=ActionType.DONE, reason="Signed in"),
            ]
        )

    harness = AssertionHarness(driver, test_name="test_mobile_login_quickstart")
    ai = AIDriver(driver, provider, config=AgentConfig(step_delay_ms=0), hooks=[harness])
    try:
        yield ai, harness
    finally:
        with contextlib.suppress(Exception):
            driver.close()


def test_mobile_login_quickstart(quickstart_session: tuple[AIDriver, AssertionHarness]) -> None:
    """Drive native mobile login without brittle XPaths and verify Zero-Trust invariants."""
    ai, harness = quickstart_session

    # 1. AI drives the native screen using Set-of-Mark grounding (zero XPaths)
    result = ai.achieve("Enter jane@example.com, dismiss the keyboard, and tap Sign In.")

    # 2. Deterministic Human Oracles render the PASS/FAIL verdict
    harness.record_assertion(
        "goal_completed",
        passed=result.completed,
        message="AI driver completed login flow",
    )
    harness.expect_url(".HomeActivity")
    harness.expect_text("Welcome back, Jane")

    # 3. Deterministic mobile accessibility + native crash/ANR log oracles
    audit_mobile_a11y(harness)
    harness.verify()
