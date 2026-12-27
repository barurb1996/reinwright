"""Pytest11 plugin for ``reinwright-mobile`` (Appium CLI flags & fixtures)."""

from __future__ import annotations

import contextlib
import os
from collections.abc import Generator
from typing import TYPE_CHECKING, Any

import pytest

from reinwright.plugins import register_plugin
from reinwright.types import AgentConfig
from reinwright_mobile.plugin import MobilePlugin
from reinwright_mobile.types import MobileDeviceConfig, MobilePlatform

if TYPE_CHECKING:
    import httpx

    from reinwright_mobile.protocols import MobileDriver


def _get_ini_str(config: pytest.Config, name: str) -> str:
    try:
        value = config.getini(name)
    except ValueError:
        return ""
    return str(value).strip() if value else ""


def _resolve_mobile_option(
    config: pytest.Config,
    cli_name: str,
    env_name: str,
    ini_name: str,
) -> str | None:
    for candidate in (
        config.getoption(cli_name),
        os.environ.get(env_name),
        _get_ini_str(config, ini_name),
    ):
        if candidate is not None:
            cleaned = str(candidate).strip()
            if cleaned:
                return cleaned
    return None


def _resolve_appium_url(config: pytest.Config) -> str:
    return (
        _resolve_mobile_option(
            config,
            "--reinwright-appium-url",
            "REINWRIGHT_APPIUM_URL",
            "reinwright_appium_url",
        )
        or "http://127.0.0.1:4723"
    )


def _resolve_app(config: pytest.Config) -> str | None:
    return _resolve_mobile_option(
        config,
        "--reinwright-app",
        "REINWRIGHT_APP",
        "reinwright_app",
    )


def _resolve_udid(config: pytest.Config) -> str | None:
    return _resolve_mobile_option(
        config,
        "--reinwright-udid",
        "REINWRIGHT_UDID",
        "reinwright_udid",
    )


def _build_mobile_device_config(
    config: pytest.Config,
    *,
    platform: MobilePlatform | None = None,
) -> MobileDeviceConfig:
    if platform is None:
        raw_plat = _resolve_mobile_option(
            config,
            "--reinwright-platform",
            "REINWRIGHT_PLATFORM",
            "reinwright_platform",
        )
        if raw_plat and raw_plat.lower() in ("android", "ios"):
            platform = MobilePlatform(raw_plat.lower())
        else:
            platform = MobilePlatform.ANDROID
    elif platform == MobilePlatform.WEB:
        platform = MobilePlatform.ANDROID

    device_name = (
        _resolve_mobile_option(
            config,
            "--reinwright-device",
            "REINWRIGHT_DEVICE",
            "reinwright_device",
        )
        or ""
    )
    return MobileDeviceConfig(
        platform=platform,
        appium_url=_resolve_appium_url(config),
        device_name=device_name,
        udid=_resolve_udid(config),
        app_path=_resolve_app(config),
    )


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register Appium / native mobile CLI flags and ini options."""
    group = parser.getgroup("reinwright-mobile", "Reinwright Mobile (Appium Android/iOS)")
    group.addoption(
        "--reinwright-appium-url",
        action="store",
        default=None,
        help=(
            "Appium W3C server base URL for Android/iOS runs "
            "(env: REINWRIGHT_APPIUM_URL, default: http://127.0.0.1:4723)."
        ),
    )
    group.addoption(
        "--reinwright-app",
        action="store",
        default=None,
        help="Path or URI to the mobile app (.apk/.ipa/.app) (env: REINWRIGHT_APP).",
    )
    group.addoption(
        "--reinwright-udid",
        action="store",
        default=None,
        help="Target mobile device/emulator UDID or serial (env: REINWRIGHT_UDID).",
    )
    parser.addini(
        "reinwright_appium_url",
        "Default Appium W3C server URL for mobile testing.",
        default="",
    )
    parser.addini(
        "reinwright_app",
        "Default mobile application path (.apk/.ipa/.app).",
        default="",
    )
    parser.addini(
        "reinwright_udid",
        "Default mobile device/emulator UDID.",
        default="",
    )


def pytest_configure(config: pytest.Config) -> None:
    """Ensure :class:`MobilePlugin` is registered with core even without wheel metadata."""
    register_plugin(MobilePlugin())


@pytest.fixture
def reinwright_mobile_transport() -> httpx.BaseTransport | None:
    """Optional `httpx.BaseTransport` override for offline `mobile_driver` / Appium tests."""
    return None


@pytest.fixture
def mobile_driver(
    request: pytest.FixtureRequest,
    reinwright_agent_config: AgentConfig,
    reinwright_mobile_transport: httpx.BaseTransport | None,
) -> Generator[MobileDriver, None, None]:
    """Lazily instantiate a zero-bloat :class:`AppiumW3CDriver` for Android/iOS tests."""
    from reinwright_mobile.appium_driver import AppiumW3CDriver

    mobile_cfg = _build_mobile_device_config(request.config)
    driver = AppiumW3CDriver(
        mobile_cfg,
        transport=reinwright_mobile_transport,
        annotate_som=reinwright_agent_config.annotate_som,
        include_screenshots=reinwright_agent_config.include_screenshots,
        max_elements=reinwright_agent_config.max_dom_elements,
    )
    try:
        yield driver
    finally:
        with contextlib.suppress(Exception):
            driver.close()


def _attach_mobile_driver_if_requested(request: pytest.FixtureRequest, harness: Any) -> None:
    if "mobile_driver" in request.fixturenames:
        driver = request.getfixturevalue("mobile_driver")
        harness.attach_driver(driver)


__all__ = [
    "_attach_mobile_driver_if_requested",
    "_build_mobile_device_config",
    "_resolve_app",
    "_resolve_appium_url",
    "_resolve_udid",
    "mobile_driver",
    "pytest_addoption",
    "pytest_configure",
    "reinwright_mobile_transport",
]
