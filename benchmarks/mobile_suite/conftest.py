"""Shared pytest fixtures for S11 Live Mobile Benchmark Suite."""

from __future__ import annotations

import shutil
import subprocess

import pytest


@pytest.fixture(autouse=True)
def _clean_android_app_state(request: pytest.FixtureRequest) -> None:
    """Reset My Demo App RN state before each native Android test for deterministic cold/replay runs."""
    platform = (request.config.getoption("--reinwright-platform") or "web").strip().lower()
    if platform != "android":
        return
    adb = shutil.which("adb")
    if not adb:
        return
    udid = request.config.getoption("--reinwright-udid")
    cmd = [adb]
    if udid:
        cmd.extend(["-s", str(udid)])
    cmd.extend(["shell", "pm", "clear", "com.saucelabs.mydemoapp.rn"])
    subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
