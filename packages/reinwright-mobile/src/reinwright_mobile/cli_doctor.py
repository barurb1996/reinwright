"""Mobile environment diagnostics (`adb`, `xcrun simctl`, Appium server status)."""

from __future__ import annotations

import shutil
import subprocess
import sys
from collections.abc import Callable
from typing import Any

import httpx

from reinwright.redaction import redact_url


def _parse_adb_devices_output(stdout: str) -> list[str]:
    """Extract online device/emulator serials from `adb devices` stdout."""
    devices: list[str] = []
    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if not line or line.lower().startswith("list of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1].lower() == "device":
            devices.append(parts[0])
    return devices


def _check_adb_status(
    *,
    which_fn: Callable[[str], str | None] = shutil.which,
    run_fn: Callable[..., Any] = subprocess.run,
) -> tuple[bool, str]:
    """Check Android `adb` availability and connected devices/emulators (non-blocking)."""
    adb_path = which_fn("adb")
    if not adb_path:
        return False, "not installed (optional)"
    try:
        proc = run_fn(
            [adb_path, "devices"],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return True, f"installed ({adb_path}; adb devices failed: {type(exc).__name__})"
    devices = _parse_adb_devices_output(getattr(proc, "stdout", "") or "")
    if devices:
        preview = ", ".join(devices[:3])
        extra = f" (+{len(devices) - 3} more)" if len(devices) > 3 else ""
        return True, f"available ({len(devices)} device(s): {preview}{extra})"
    return True, "available (0 connected devices/emulators)"


def _check_simctl_status(
    *,
    platform_name: str | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
    run_fn: Callable[..., Any] = subprocess.run,
) -> tuple[bool, str]:
    """Check iOS `xcrun simctl` availability on macOS (reports N/A on Linux/Windows)."""
    plat = platform_name if platform_name is not None else sys.platform
    if plat != "darwin":
        return False, "N/A (macOS only)"
    xcrun_path = which_fn("xcrun")
    if not xcrun_path:
        return False, "not installed (optional)"
    try:
        proc = run_fn(
            [xcrun_path, "simctl", "list", "devices", "booted"],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return True, f"installed (simctl check failed: {type(exc).__name__})"
    if getattr(proc, "returncode", 1) != 0:
        return False, "unavailable (xcrun simctl returned non-zero)"
    booted = [
        line.strip()
        for line in (getattr(proc, "stdout", "") or "").splitlines()
        if "(Booted)" in line
    ]
    return True, f"available ({len(booted)} booted simulator(s))"


def _check_appium_status(
    appium_url: str,
    *,
    transport: httpx.BaseTransport | None = None,
    timeout: float = 1.5,
) -> tuple[bool, str]:
    """Probe `<appium_url>/status` with a short timeout (100% mockable via `transport`)."""
    base = (appium_url or "http://127.0.0.1:4723").rstrip("/")
    safe_base = redact_url(base)
    status_url = f"{base}/status"
    try:
        with httpx.Client(transport=transport, timeout=timeout) as client:
            resp = client.get(status_url)
    except (httpx.HTTPError, OSError):
        return False, f"not reachable ({safe_base}, optional)"
    if 200 <= resp.status_code < 300:
        ready_note = ""
        try:
            body = resp.json()
            value = body.get("value") if isinstance(body, dict) else None
            if isinstance(value, dict) and value.get("ready") is False:
                ready_note = " [not ready]"
        except ValueError:
            pass
        return True, f"reachable ({safe_base}{ready_note})"
    return False, f"unreachable (HTTP {resp.status_code} from {safe_base}, optional)"


def run_mobile_doctor(
    *,
    appium_url: str = "http://127.0.0.1:4723",
    appium_transport: httpx.BaseTransport | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
    run_fn: Callable[..., Any] = subprocess.run,
    platform_name: str | None = None,
) -> dict[str, tuple[bool, str]]:
    """Run all native mobile toolchain checks and return a status mapping."""
    return {
        "adb": _check_adb_status(which_fn=which_fn, run_fn=run_fn),
        "simctl": _check_simctl_status(
            platform_name=platform_name,
            which_fn=which_fn,
            run_fn=run_fn,
        ),
        "appium": _check_appium_status(appium_url, transport=appium_transport),
    }


__all__ = [
    "_check_adb_status",
    "_check_appium_status",
    "_check_simctl_status",
    "_parse_adb_devices_output",
    "run_mobile_doctor",
]
