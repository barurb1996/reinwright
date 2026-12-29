"""CLI options, ini options, stash keys, and config resolvers for the Reinwright pytest plugin."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal, TypeVar, cast

import pytest

from reinwright.oracle_guard import OracleGuardMode
from reinwright.types import CacheMode, ProviderName, TestEvidence, VerificationReport

_T = TypeVar("_T")
_D = TypeVar("_D")
_ReportPaths = tuple[Any, Any, Any, Any]
_ScreenshotMode = Literal["all", "on-failure", "none", "external", "off"]
_TraceMode = Literal["off", "on-failure", "all"]

_VALID_SCREENSHOT_MODES = ("all", "on-failure", "none", "external", "off")
_VALID_TRACE_MODES = ("off", "on-failure", "all")
_VALID_ORACLE_GUARD_MODES: tuple[str, ...] = ("strict", "warn", "off")

# Legacy attribute names retained only as fallback for lightweight test doubles
# that do not implement ``pytest.Config.stash`` / ``pytest.Item.stash``.
_EVIDENCES_KEY = "_reinwright_evidences"
_REPORT_PATHS_KEY = "_reinwright_report_paths"

_STASH_EVIDENCES: pytest.StashKey[list[TestEvidence]] = pytest.StashKey()
_STASH_REPORT_PATHS: pytest.StashKey[_ReportPaths | None] = pytest.StashKey()
_STASH_SESSION_INITIALIZED: pytest.StashKey[bool] = pytest.StashKey()
_STASH_HARNESS: pytest.StashKey[Any] = pytest.StashKey()
_STASH_VERIFIED_IN_CALL: pytest.StashKey[bool] = pytest.StashKey()
_STASH_CALL_ERROR: pytest.StashKey[Exception | None] = pytest.StashKey()
_STASH_TRACE_STOPPER: pytest.StashKey[Any] = pytest.StashKey()
_STASH_TRACE_REL_PATH: pytest.StashKey[str | None] = pytest.StashKey()
_STASH_POST_EVIDENCE_CLEANUPS: pytest.StashKey[list[Any]] = pytest.StashKey()
_STASH_DROPIN_MODE: pytest.StashKey[bool] = pytest.StashKey()
_STASH_ZERO_TRUST_AUTO_BRIDGE: pytest.StashKey[Any | None] = pytest.StashKey()
_STASH_ZERO_TRUST_OWNED_HARNESS: pytest.StashKey[bool] = pytest.StashKey()
_STASH_REP_SETUP: pytest.StashKey[pytest.TestReport | None] = pytest.StashKey()
_STASH_REP_CALL: pytest.StashKey[pytest.TestReport | None] = pytest.StashKey()
_STASH_REP_TEARDOWN: pytest.StashKey[pytest.TestReport | None] = pytest.StashKey()
_STASH_TEARDOWN_REPORT: pytest.StashKey[VerificationReport | None] = pytest.StashKey()
_STASH_TEARDOWN_ERROR: pytest.StashKey[Any] = pytest.StashKey()
_STASH_PAGE_VIEWPORT: pytest.StashKey[tuple[int, int] | None] = pytest.StashKey()
_STASH_REP_BY_WHEN: dict[str, pytest.StashKey[pytest.TestReport | None]] = {
    "setup": _STASH_REP_SETUP,
    "call": _STASH_REP_CALL,
    "teardown": _STASH_REP_TEARDOWN,
}

_REINWRIGHT_CLI_OPTIONS: tuple[str, ...] = (
    "--reinwright-provider",
    "--reinwright-model",
    "--reinwright-api-key",
    "--reinwright-base-url",
    "--reinwright-api-base-url",
    "--reinwright-browser",
    "--reinwright-headed",
    "--reinwright-max-steps",
    "--reinwright-timeout",
    "--reinwright-cache",
    "--reinwright-cache-dir",
    "--reinwright-update-baselines",
    "--reinwright-screenshots",
    "--reinwright-no-screenshots",
    "--reinwright-trace",
    "--reinwright-report-dir",
    "--reinwright-report",
    "--reinwright-zero-trust",
    "--reinwright-junit",
    "--reinwright-sarif",
    "--reinwright-no-auto-verify",
    "--reinwright-oracle-guard",
    "--reinwright-device",
)

_REINWRIGHT_INI_OPTIONS: tuple[str, ...] = (
    "reinwright_provider",
    "reinwright_model",
    "reinwright_api_base_url",
    "reinwright_browser",
    "reinwright_max_steps",
    "reinwright_timeout",
    "reinwright_cache",
    "reinwright_cache_dir",
    "reinwright_screenshots",
    "reinwright_trace",
    "reinwright_report_dir",
    "reinwright_junit",
    "reinwright_sarif",
    "reinwright_oracle_guard",
    "reinwright_device",
    "reinwright_zero_trust",
)

_REINWRIGHT_FIXTURE_NAMES: frozenset[str] = frozenset(
    {
        "harness",
        "ai",
        "api",
        "ai_api",
        "zero_trust_page",
        "async_harness",
        "async_api_client",
        "async_driver",
        "async_ai",
        "reinwright_driver",
        "reinwright_provider",
        "reinwright_provider_config",
        "reinwright_agent_config",
    }
)


def _stash_get(
    obj: Any,
    key: pytest.StashKey[_T],
    default: _D,
    *,
    legacy_attr: str | None = None,
) -> _T | _D:
    """Read typed plugin state from pytest's ``Stash``, falling back only for fake test doubles."""
    stash = getattr(obj, "stash", None)
    if stash is not None:
        if key in stash:
            return cast(_T, stash[key])
        if legacy_attr is not None and hasattr(obj, legacy_attr):
            return cast(_T, getattr(obj, legacy_attr))
        return default
    if legacy_attr is not None:
        return cast(_T | _D, getattr(obj, legacy_attr, default))
    return default


def _stash_set(
    obj: Any,
    key: pytest.StashKey[_T],
    value: _T,
    *,
    legacy_attr: str | None = None,
) -> None:
    """Write typed plugin state to pytest's ``Stash``, falling back only for fake test doubles."""
    stash = getattr(obj, "stash", None)
    if stash is not None:
        stash[key] = value
        return
    if legacy_attr is not None:
        setattr(obj, legacy_attr, value)


def _get_ini_str(config: pytest.Config, name: str) -> str:
    try:
        value = config.getini(name)
    except ValueError:
        return ""
    return str(value).strip() if value else ""


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register Reinwright CLI flags and pytest ini options."""
    group = parser.getgroup("reinwright", "Reinwright Zero-Trust AI E2E testing")
    add = group.addoption
    add(
        "--reinwright-provider",
        action="store",
        default=None,
        help="LLM provider: openai, anthropic, gemini, ollama, mock (env: REINWRIGHT_PROVIDER, default: openai).",
    )
    add(
        "--reinwright-model",
        action="store",
        default=None,
        help="LLM model override (env: REINWRIGHT_MODEL).",
    )
    add(
        "--reinwright-api-key",
        action="store",
        default=None,
        help="Explicit API key override for the selected LLM provider.",
    )
    add(
        "--reinwright-base-url",
        action="store",
        default=None,
        help="Custom REST base URL for the selected LLM provider.",
    )
    add(
        "--reinwright-api-base-url",
        action="store",
        default=None,
        help="Base URL for the `api` (ReinwrightAPIClient) fixture (env: REINWRIGHT_API_BASE_URL).",
    )
    add(
        "--reinwright-browser",
        action="store",
        default=None,
        choices=["chromium", "firefox", "webkit"],
        help="Playwright browser engine (default: chromium).",
    )
    add(
        "--reinwright-headed",
        action="store_true",
        default=False,
        help="Run Playwright browser in headed (visible) mode.",
    )
    add(
        "--reinwright-max-steps",
        action="store",
        type=int,
        default=None,
        help="Maximum AI driving steps per ai.achieve() goal (default: 15).",
    )
    add(
        "--reinwright-timeout",
        action="store",
        type=float,
        default=None,
        help="Wall-clock timeout in seconds per ai.achieve() goal (default: 90.0).",
    )
    add(
        "--reinwright-cache",
        action="store",
        default=None,
        choices=["off", "record", "replay", "heal"],
        help="Replay cache mode for ai.achieve(): off, record, replay, heal (env: REINWRIGHT_CACHE).",
    )
    add(
        "--reinwright-cache-dir",
        action="store",
        default=None,
        help="Directory for AI replay cache files (env: REINWRIGHT_CACHE_DIR, default: .reinwright-cache).",
    )
    add(
        "--reinwright-update-baselines",
        action="store_true",
        default=False,
        help="Update visual regression baseline screenshots instead of failing on diff/missing.",
    )
    add(
        "--reinwright-screenshots",
        action="store",
        default=None,
        choices=["all", "on-failure", "none", "external", "off"],
        help="Screenshot retention mode: all, on-failure, none, external, off (env: REINWRIGHT_SCREENSHOTS, default: all).",
    )
    add(
        "--reinwright-no-screenshots",
        action="store_true",
        default=False,
        help="Disable screenshot capture in AgentConfig (DOM-only grounding mode).",
    )
    add(
        "--reinwright-trace",
        action="store",
        default=None,
        choices=["off", "on-failure", "all"],
        help="Playwright trace recording mode: off, on-failure, all (env: REINWRIGHT_TRACE, default: off).",
    )
    add(
        "--reinwright-report-dir",
        action="store",
        default=None,
        help="Directory for evidence.json and standalone HTML report (default: .reinwright-report).",
    )
    add(
        "--reinwright-report",
        action="store",
        default=None,
        help="Optional output path for standalone HTML report (e.g. report.html); complements --reinwright-report-dir.",
    )
    add(
        "--reinwright-zero-trust",
        action="store_true",
        default=False,
        help="Automatically attach Zero-Trust runtime invariants (no 5xx, no console.error, no pageerror) to any test using the standard `page` fixture without modifying test code (env: REINWRIGHT_ZERO_TRUST=1).",
    )
    add(
        "--reinwright-junit",
        action="store",
        default=None,
        help="Optional output path for JUnit XML test report.",
    )
    add(
        "--reinwright-sarif",
        action="store",
        default=None,
        help="Optional output path for SARIF 2.1.0 report.",
    )
    add(
        "--reinwright-no-auto-verify",
        action="store_true",
        default=False,
        help="Disable automatic Zero-Trust verification at test completion.",
    )
    add(
        "--reinwright-oracle-guard",
        action="store",
        default=None,
        choices=("strict", "warn", "off"),
        help="Zero-Trust AI Oracle Guard mode: strict, warn, off (env: REINWRIGHT_ORACLE_GUARD, default: strict).",
    )
    add(
        "--reinwright-device",
        action="store",
        default=None,
        help="Device preset for Playwright mobile web emulation (e.g. 'iPhone 15', 'Pixel 8'; env: REINWRIGHT_DEVICE).",
    )
    add(
        "--reinwright-no-dotenv",
        action="store_true",
        default=False,
        help="Disable automatic loading of local .env file (env: REINWRIGHT_NO_DOTENV=1).",
    )

    for ini_name, ini_help in (
        (
            "reinwright_provider",
            "Default Reinwright LLM provider (openai, anthropic, gemini, ollama, mock).",
        ),
        ("reinwright_model", "Default Reinwright LLM model."),
        ("reinwright_api_base_url", "Default base URL for ReinwrightAPIClient fixture."),
        ("reinwright_browser", "Default Playwright browser engine (chromium, firefox, webkit)."),
        ("reinwright_max_steps", "Default max steps per ai.achieve() call."),
        ("reinwright_timeout", "Default timeout in seconds per ai.achieve() call."),
        ("reinwright_cache", "Default replay cache mode (off, record, replay, heal)."),
        ("reinwright_cache_dir", "Default directory for AI replay cache files."),
        (
            "reinwright_screenshots",
            "Default screenshot retention mode (all, on-failure, none, external, off).",
        ),
        ("reinwright_trace", "Default Playwright trace recording mode (off, on-failure, all)."),
        ("reinwright_report_dir", "Default output directory for Reinwright evidence reports."),
        ("reinwright_junit", "Default output path for JUnit XML report."),
        ("reinwright_sarif", "Default output path for SARIF 2.1.0 report."),
        ("reinwright_oracle_guard", "Default Zero-Trust AI Oracle Guard mode (strict, warn, off)."),
        ("reinwright_device", "Default mobile web emulation preset name."),
        (
            "reinwright_zero_trust",
            "Enable automatic Zero-Trust drop-in monitoring for all `page` fixture tests.",
        ),
    ):
        parser.addini(ini_name, ini_help, default="")


def _resolve_str_opt(config: pytest.Config, name: str, *, use_env: bool = True) -> str | None:
    """Resolve CLI > env > ini string option (skipping blank/whitespace values)."""
    dashed = name.replace("_", "-")
    sources = (
        config.getoption(f"--reinwright-{dashed}"),
        os.environ.get(f"REINWRIGHT_{name.upper()}") if use_env else None,
        _get_ini_str(config, f"reinwright_{name}"),
    )
    for candidate in sources:
        if candidate is not None and (cleaned := str(candidate).strip()):
            return cleaned
    return None


def _resolve_enum_opt(
    config: pytest.Config, name: str, valid: tuple[str, ...], default: str, label: str
) -> tuple[str, bool]:
    raw = _resolve_str_opt(config, name)
    if raw is None:
        return default, False
    normalized = raw.lower()
    if normalized not in valid:
        raise ValueError(
            f"Invalid Reinwright {label} {raw!r}; expected one of: {', '.join(valid)}."
        )
    return normalized, True


def _resolve_provider_name(config: pytest.Config) -> ProviderName:
    return ProviderName((_resolve_str_opt(config, "provider") or ProviderName.OPENAI.value).lower())


def _resolve_model(config: pytest.Config) -> str | None:
    return _resolve_str_opt(config, "model")


def _resolve_api_base_url(config: pytest.Config) -> str:
    return _resolve_str_opt(config, "api_base_url") or ""


def _resolve_browser(config: pytest.Config) -> str:
    return (_resolve_str_opt(config, "browser", use_env=False) or "chromium").lower()


def _resolve_max_steps(config: pytest.Config) -> int:
    cli_val = config.getoption("--reinwright-max-steps")
    return (
        int(cli_val)
        if cli_val is not None
        else int(_get_ini_str(config, "reinwright_max_steps") or 15)
    )


def _resolve_timeout(config: pytest.Config) -> float:
    cli_val = config.getoption("--reinwright-timeout")
    return (
        float(cli_val)
        if cli_val is not None
        else float(_get_ini_str(config, "reinwright_timeout") or 90.0)
    )


def _resolve_cache_mode(config: pytest.Config) -> CacheMode:
    return CacheMode((_resolve_str_opt(config, "cache") or CacheMode.OFF.value).lower())


def _resolve_cache_dir(config: pytest.Config) -> str:
    return _resolve_str_opt(config, "cache_dir") or ".reinwright-cache"


def _resolve_screenshot_setting(config: pytest.Config) -> tuple[_ScreenshotMode, bool]:
    """Resolve screenshot mode and whether it was explicitly configured."""
    if config.getoption("--reinwright-no-screenshots"):
        return "off", True
    return _resolve_enum_opt(
        config, "screenshots", _VALID_SCREENSHOT_MODES, "all", "screenshot mode"
    )  # type: ignore[return-value]


def _resolve_screenshot_mode(config: pytest.Config) -> _ScreenshotMode:
    return _resolve_screenshot_setting(config)[0]


def _resolve_trace_mode(config: pytest.Config) -> _TraceMode:
    """Resolve Playwright trace mode: CLI > env > ini > 'off'."""
    return _resolve_enum_opt(config, "trace", _VALID_TRACE_MODES, "off", "trace mode")[0]  # type: ignore[return-value]


def _resolve_path_opt(config: pytest.Config, flag: str, ini: str | None = None) -> Path | None:
    try:
        raw = config.getoption(flag)
    except (ValueError, KeyError, AttributeError):
        raw = None
    if not raw and ini:
        raw = _get_ini_str(config, ini)
    if isinstance(raw, (str, Path)) and (cleaned := str(raw).strip()):
        return Path(cleaned)
    return None


def _resolve_report_html_path(config: pytest.Config) -> Any:
    return _resolve_path_opt(config, "--reinwright-report")


def _resolve_report_dir(config: pytest.Config) -> Any:
    if (
        path := _resolve_path_opt(config, "--reinwright-report-dir", "reinwright_report_dir")
    ) is not None:
        return path
    if (report_opt := _resolve_report_html_path(config)) is not None:
        return report_opt.parent if report_opt.suffix.lower() in {".html", ".htm"} else report_opt
    return Path(".reinwright-report")


def _resolve_zero_trust_enabled(config: pytest.Config) -> bool:
    """Return True when ``--reinwright-zero-trust`` (or ``REINWRIGHT_ZERO_TRUST=1``) is active."""
    try:
        if bool(config.getoption("--reinwright-zero-trust")):
            return True
    except (ValueError, KeyError, AttributeError):
        pass
    truthy = {"1", "true", "yes", "on"}
    if os.environ.get("REINWRIGHT_ZERO_TRUST", "").strip().lower() in truthy:
        return True
    return _get_ini_str(config, "reinwright_zero_trust").lower() in truthy


def _resolve_junit_path(config: pytest.Config) -> Any:
    return _resolve_path_opt(config, "--reinwright-junit", "reinwright_junit")


def _resolve_sarif_path(config: pytest.Config) -> Any:
    return _resolve_path_opt(config, "--reinwright-sarif", "reinwright_sarif")


def _resolve_oracle_guard_mode(config: pytest.Config) -> OracleGuardMode:
    """Resolve Zero-Trust Oracle Guard mode: CLI > env > ini > 'strict'."""
    return _resolve_enum_opt(
        config, "oracle_guard", _VALID_ORACLE_GUARD_MODES, "strict", "oracle guard mode"
    )[0]  # type: ignore[return-value]


def _resolve_device(config: pytest.Config) -> str | None:
    """Resolve device profile/name: CLI > env > ini > None."""
    return _resolve_str_opt(config, "device")
