"""Pytest configuration for live Android Emulator + Appium 2 E2E smoke tests."""

from __future__ import annotations

import contextlib
import importlib.util
import os
import sys
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
from reinwright_mobile.appium_driver import AppiumW3CDriver
from reinwright_mobile.plugin import MobilePlugin
from reinwright_mobile.types import MobileDeviceConfig, MobilePlatform

from reinwright.plugins import register_plugin

EMULATOR_ENV_VAR = "REINWRIGHT_RUN_EMULATOR_E2E"
APIDEMOS_PACKAGE = "io.appium.android.apis"
APIDEMOS_ACTIVITY = ".ApiDemos"


def __getattr__(name: str) -> Any:
    """Delegate shared helper lookups (e.g. ``make_png_bytes``) to ``tests/conftest.py``.

    Pytest loads nested ``conftest.py`` modules under the top-level module name
    ``"conftest"`` when test directories omit ``__init__.py``. Forwarding non-hook
    attribute lookups prevents sibling tests importing ``from conftest import ...``
    from breaking during combined test collection.
    """
    if name.startswith(("_", "pytest_")):
        raise AttributeError(name)
    parent_path = Path(__file__).resolve().parent.parent / "conftest.py"
    if not parent_path.is_file():
        raise AttributeError(name)
    mod_key = "_reinwright_mobile_parent_conftest"
    parent_mod = sys.modules.get(mod_key)
    if parent_mod is None:
        spec = importlib.util.spec_from_file_location(mod_key, parent_path)
        if spec is None or spec.loader is None:
            raise AttributeError(name)
        parent_mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_key] = parent_mod
        spec.loader.exec_module(parent_mod)
    return getattr(parent_mod, name)


def pytest_configure(config: pytest.Config) -> None:
    """Register the ``emulator`` marker so offline runs emit zero marker warnings."""
    config.addinivalue_line(
        "markers",
        "emulator: real Android Emulator + Appium 2 E2E smoke tests "
        f"(enabled when {EMULATOR_ENV_VAR}=1)",
    )
    register_plugin(MobilePlugin())


def pytest_collection_modifyitems(
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    """Auto-skip ``@pytest.mark.emulator`` tests unless ``REINWRIGHT_RUN_EMULATOR_E2E=1``."""
    if os.environ.get(EMULATOR_ENV_VAR) == "1":
        return

    skip_emulator = pytest.mark.skip(
        reason=(
            f"Android Emulator E2E test skipped offline; set {EMULATOR_ENV_VAR}=1 "
            "with a booted Android emulator and running Appium 2 server to execute."
        )
    )
    for item in items:
        if "emulator" in item.keywords:
            item.add_marker(skip_emulator)


@pytest.fixture(scope="module")
def emulator_report_dir(request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Return the configured Reinwright report directory (or an isolated temp directory)."""
    configured = request.config.getoption("--reinwright-report-dir", default=None)
    if configured:
        report_dir = Path(str(configured))
    else:
        report_dir = tmp_path_factory.mktemp("reinwright-mobile-emulator-report")
    report_dir.mkdir(parents=True, exist_ok=True)
    return report_dir


@pytest.fixture(scope="module")
def android_emulator_config(request: pytest.FixtureRequest) -> MobileDeviceConfig:
    """Build a ``MobileDeviceConfig`` targeting the sample ApiDemos APK on Appium 2."""
    appium_url = (
        request.config.getoption("--reinwright-appium-url", default=None)
        or os.environ.get("REINWRIGHT_APPIUM_URL")
        or "http://127.0.0.1:4723"
    )
    app_path = (
        request.config.getoption("--reinwright-app", default=None)
        or os.environ.get("REINWRIGHT_APP")
        or None
    )
    udid = (
        request.config.getoption("--reinwright-udid", default=None)
        or os.environ.get("REINWRIGHT_UDID")
        or None
    )
    device_name = (
        request.config.getoption("--reinwright-device", default=None)
        or os.environ.get("REINWRIGHT_DEVICE")
        or "Android Emulator"
    )
    return MobileDeviceConfig(
        platform=MobilePlatform.ANDROID,
        appium_url=appium_url,
        device_name=device_name,
        udid=udid,
        app_path=app_path,
        app_package=APIDEMOS_PACKAGE,
        app_activity=APIDEMOS_ACTIVITY,
        automation_name="UiAutomator2",
        no_reset=False,
        capabilities_extra={
            "appium:autoGrantPermissions": True,
            "appium:newCommandTimeout": 120,
            "appium:uiautomator2ServerInstallTimeout": 120000,
            "appium:adbExecTimeout": 60000,
        },
    )


@pytest.fixture(scope="module")
def emulator_driver(
    android_emulator_config: MobileDeviceConfig,
) -> Generator[AppiumW3CDriver, None, None]:
    """Start a shared Appium 2 UIAutomator2 session against the Android emulator."""
    driver = AppiumW3CDriver(
        android_emulator_config,
        auto_start=True,
        annotate_som=True,
        include_screenshots=True,
    )
    try:
        yield driver
    finally:
        with contextlib.suppress(Exception):
            driver.close()
