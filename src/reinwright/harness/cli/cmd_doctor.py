"""``reinwright doctor`` command handler (core runtime & browser checks)."""

from __future__ import annotations

import argparse
import importlib.util
import os
import sys
from pathlib import Path

from reinwright import __version__

_DOCTOR_ENV_VARS: tuple[str, ...] = (
    "REINWRIGHT_PROVIDER",
    "REINWRIGHT_MODEL",
    "REINWRIGHT_ORACLE_GUARD",
    "REINWRIGHT_API_BASE_URL",
    "REINWRIGHT_DEVICE",
    "REINWRIGHT_CACHE",
    "REINWRIGHT_CACHE_DIR",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OLLAMA_HOST",
)

_DOCTOR_PACKAGES: tuple[tuple[str, str, bool], ...] = (
    ("pydantic", "pydantic", True),
    ("httpx", "httpx", True),
    ("playwright", "playwright", False),
    ("pillow", "PIL", False),
    ("axe-playwright-python", "axe_playwright_python", False),
    ("mcp", "mcp", False),
    ("pytest", "pytest", False),
)

_CHROMIUM_BINARY_NAMES = frozenset(
    {
        "chrome",
        "chrome.exe",
        "chrome-headless-shell",
        "chrome-headless-shell.exe",
        "headless_shell",
        "headless_shell.exe",
        "Chromium",
        "Google Chrome for Testing",
    }
)


def _default_playwright_browsers_dir() -> Path:
    env_path = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    if env_path and env_path != "0":
        return Path(env_path).expanduser()
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "ms-playwright"
    if os.name == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            return Path(local_app_data) / "ms-playwright"
        return Path.home() / "AppData" / "Local" / "ms-playwright"
    return Path.home() / ".cache" / "ms-playwright"


def _check_chromium_status(
    *,
    browsers_dir: Path | None = None,
    playwright_installed: bool | None = None,
) -> tuple[bool, str]:
    """Check whether a Playwright Chromium binary is installed (fast & 100% offline)."""
    has_pw = (
        playwright_installed
        if playwright_installed is not None
        else (importlib.util.find_spec("playwright") is not None)
    )
    if not has_pw:
        return False, "unavailable (playwright package not installed)"

    root = browsers_dir if browsers_dir is not None else _default_playwright_browsers_dir()
    if root.is_dir():
        for pattern in ("chromium-*", "chromium_headless_shell-*"):
            for entry in sorted(root.glob(pattern), reverse=True):
                if not entry.is_dir():
                    continue
                for candidate in entry.rglob("*"):
                    if candidate.is_file() and candidate.name in _CHROMIUM_BINARY_NAMES:
                        return True, f"installed ({candidate})"
    return False, "not installed (run `playwright install chromium`)"


def _check_dotenv_status(
    *,
    cwd: Path | None = None,
    disabled: bool = False,
    loaded_path: Path | None = None,
) -> str:
    """Return a concise status string for local `.env` auto-loading (never prints values)."""
    from reinwright.harness.dotenv import is_dotenv_disabled, parse_dotenv

    if disabled or is_dotenv_disabled():
        return "disabled (--no-dotenv / REINWRIGHT_NO_DOTENV)"
    candidate = loaded_path if loaded_path is not None else (cwd or Path.cwd()) / ".env"
    if candidate.is_file():
        try:
            key_count = len(parse_dotenv(candidate.read_text(encoding="utf-8-sig")))
        except (OSError, UnicodeDecodeError):
            return f"unreadable ({candidate.resolve()})"
        return f"loaded ({candidate.resolve()}, {key_count} key(s))"
    return "not found (optional)"


def _cmd_doctor(args: argparse.Namespace) -> int:
    print(f"Reinwright Doctor (v{__version__})")
    print(f"  Python     : {sys.version.split()[0]}")
    print("Packages:")
    missing_required: list[str] = []
    playwright_available = False
    for display_name, module_name, required in _DOCTOR_PACKAGES:
        available = importlib.util.find_spec(module_name) is not None
        if display_name == "playwright":
            playwright_available = available
        if required and not available:
            missing_required.append(display_name)
        status = (
            "installed"
            if available
            else ("MISSING (required)" if required else "not installed (optional)")
        )
        print(f"  {display_name:<12}: {status}")

    _, chromium_msg = _check_chromium_status(playwright_installed=playwright_available)
    dotenv_msg = _check_dotenv_status(
        disabled=bool(getattr(args, "no_dotenv", False)),
        loaded_path=getattr(args, "_loaded_dotenv", None),
    )
    print("Runtime:")
    print(f"  {'Chromium':<12}: {chromium_msg}")
    print(f"  {'.env':<12}: {dotenv_msg}")

    print("Environment Variables (presence only):")
    for var_name in _DOCTOR_ENV_VARS:
        is_set = bool(os.environ.get(var_name))
        print(f"  {var_name:<25}: {'set' if is_set else 'unset'}")

    return 1 if missing_required else 0
