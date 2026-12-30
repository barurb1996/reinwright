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
_TRUTHY: frozenset[str] = frozenset({"1", "true", "yes", "on"})
_FALSY: frozenset[str] = frozenset({"0", "false", "no", "off"})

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

_FLAG_OPTIONS: tuple[tuple[str, str], ...] = (
    ("--reinwright-headed", "Run Playwright browser in headed mode."),
    ("--reinwright-update-baselines", "Update visual regression baseline screenshots."),
    ("--reinwright-no-screenshots", "Disable screenshot capture in AgentConfig."),
    (
        "--reinwright-zero-trust",
        "Auto-attach Zero-Trust invariants (env: REINWRIGHT_ZERO_TRUST=1).",
    ),
    ("--reinwright-no-zero-trust", "Disable Zero-Trust drop-in mode (overrides env/ini)."),
    ("--reinwright-no-auto-verify", "Disable automatic Zero-Trust verification."),
    ("--reinwright-no-dotenv", "Disable .env auto-loading (env: REINWRIGHT_NO_DOTENV=1)."),
)
_STR_OPTIONS: tuple[tuple[str, str], ...] = (
    ("--reinwright-provider", "LLM provider (env: REINWRIGHT_PROVIDER; auto-detected)."),
    ("--reinwright-model", "LLM model override (env: REINWRIGHT_MODEL)."),
    ("--reinwright-api-key", "Explicit API key override for the selected provider."),
    ("--reinwright-base-url", "Custom REST base URL for the selected provider."),
    ("--reinwright-api-base-url", "Base URL for `api` fixture (env: REINWRIGHT_API_BASE_URL)."),
    ("--reinwright-cache-dir", "AI replay cache dir (env: REINWRIGHT_CACHE_DIR)."),
    ("--reinwright-report-dir", "Output directory for evidence & HTML report."),
    ("--reinwright-report", "Optional standalone HTML report output path."),
    ("--reinwright-junit", "Optional output path for JUnit XML test report."),
    ("--reinwright-sarif", "Optional output path for SARIF 2.1.0 report."),
    ("--reinwright-device", "Mobile emulation device preset (env: REINWRIGHT_DEVICE)."),
)
_CHOICE_OPTIONS: tuple[tuple[str, tuple[str, ...], str], ...] = (
    (
        "--reinwright-browser",
        ("chromium", "firefox", "webkit"),
        "Browser engine (env: REINWRIGHT_BROWSER).",
    ),
    (
        "--reinwright-cache",
        ("off", "record", "replay", "heal"),
        "Replay cache mode (env: REINWRIGHT_CACHE).",
    ),
    (
        "--reinwright-screenshots",
        _VALID_SCREENSHOT_MODES,
        "Screenshot mode (env: REINWRIGHT_SCREENSHOTS; explicit 'all' disables turbo_replay).",
    ),
    ("--reinwright-trace", _VALID_TRACE_MODES, "Playwright trace mode (env: REINWRIGHT_TRACE)."),
    (
        "--reinwright-oracle-guard",
        _VALID_ORACLE_GUARD_MODES,
        "Oracle guard mode (env: REINWRIGHT_ORACLE_GUARD).",
    ),
)
_INI_OPTION_SPECS: tuple[tuple[str, str], ...] = (
    ("reinwright_provider", "Default Reinwright LLM provider."),
    ("reinwright_model", "Default Reinwright LLM model."),
    ("reinwright_api_base_url", "Default base URL for ReinwrightAPIClient fixture."),
    ("reinwright_browser", "Default Playwright browser engine."),
    ("reinwright_max_steps", "Default max steps per ai.achieve() call."),
    ("reinwright_timeout", "Default timeout in seconds per ai.achieve() call."),
    ("reinwright_cache", "Default replay cache mode."),
    ("reinwright_cache_dir", "Default directory for AI replay cache files."),
    ("reinwright_screenshots", "Default screenshot retention mode."),
    ("reinwright_trace", "Default Playwright trace recording mode."),
    ("reinwright_report_dir", "Default output directory for Reinwright evidence reports."),
    ("reinwright_junit", "Default output path for JUnit XML report."),
    ("reinwright_sarif", "Default output path for SARIF 2.1.0 report."),
    ("reinwright_oracle_guard", "Default Zero-Trust AI Oracle Guard mode."),
    ("reinwright_device", "Default mobile web emulation preset name."),
    ("reinwright_zero_trust", "Enable automatic Zero-Trust drop-in monitoring."),
)
_REINWRIGHT_CLI_OPTIONS: tuple[str, ...] = (
    *(f for f, _ in _STR_OPTIONS),
    *(f for f, _, _ in _CHOICE_OPTIONS),
    *(f for f, _ in _FLAG_OPTIONS),
    "--reinwright-max-steps",
    "--reinwright-timeout",
)
_REINWRIGHT_INI_OPTIONS: tuple[str, ...] = tuple(n for n, _ in _INI_OPTION_SPECS)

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


def _stash_get(obj: Any, key: pytest.StashKey[_T], default: _D) -> _T | _D:
    """Read typed plugin state from pytest's ``Stash``."""
    stash = getattr(obj, "stash", None)
    if stash is not None and key in stash:
        return cast(_T, stash[key])
    return default


def _stash_set(obj: Any, key: pytest.StashKey[_T], value: _T) -> None:
    """Write typed plugin state to pytest's ``Stash``."""
    stash = getattr(obj, "stash", None)
    if stash is not None:
        stash[key] = value


def _get_ini_str(config: pytest.Config, name: str) -> str:
    try:
        value = config.getini(name)
    except ValueError:
        return ""
    return str(value).strip() if value else ""


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register Reinwright CLI flags and pytest ini options."""
    group = parser.getgroup("reinwright", "Reinwright Zero-Trust AI E2E testing")
    for flag, help_text in _STR_OPTIONS:
        group.addoption(flag, action="store", default=None, help=help_text)
    for flag, choices, help_text in _CHOICE_OPTIONS:
        group.addoption(flag, action="store", default=None, choices=choices, help=help_text)
    for flag, help_text in _FLAG_OPTIONS:
        group.addoption(flag, action="store_true", default=False, help=help_text)
    group.addoption(
        "--reinwright-max-steps",
        action="store",
        type=int,
        default=None,
        help="Max AI steps per goal (default: 15).",
    )
    group.addoption(
        "--reinwright-timeout",
        action="store",
        type=float,
        default=None,
        help="Timeout seconds per goal (default: 90.0).",
    )
    for ini_name, ini_help in _INI_OPTION_SPECS:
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


def _get_bool_opt(config: pytest.Config, flag: str) -> bool:
    try:
        return bool(config.getoption(flag))
    except (ValueError, KeyError, AttributeError):
        return False


def _resolve_num_opt(config: pytest.Config, name: str, parser: Any, default: Any) -> Any:
    cli_val = config.getoption(f"--reinwright-{name.replace('_', '-')}")
    return (
        parser(cli_val)
        if cli_val is not None
        else parser(_get_ini_str(config, f"reinwright_{name}") or default)
    )


def _resolve_provider_name(config: pytest.Config) -> ProviderName:
    raw = _resolve_str_opt(config, "provider")
    if raw is not None:
        return ProviderName(raw.lower())
    from reinwright.core.providers import _detect_provider_from_env

    return _detect_provider_from_env()


def _resolve_model(config: pytest.Config) -> str | None:
    return _resolve_str_opt(config, "model")


def _resolve_api_base_url(config: pytest.Config) -> str:
    return _resolve_str_opt(config, "api_base_url") or ""


def _resolve_browser(config: pytest.Config) -> str:
    return _resolve_enum_opt(
        config, "browser", ("chromium", "firefox", "webkit"), "chromium", "browser"
    )[0]


def _resolve_max_steps(config: pytest.Config) -> int:
    return int(_resolve_num_opt(config, "max_steps", int, 15))


def _resolve_timeout(config: pytest.Config) -> float:
    return float(_resolve_num_opt(config, "timeout", float, 90.0))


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
    """Return True when Zero-Trust drop-in mode is active (CLI > env > ini)."""
    if _get_bool_opt(config, "--reinwright-no-zero-trust"):
        return False
    if _get_bool_opt(config, "--reinwright-zero-trust"):
        return True
    env_val = os.environ.get("REINWRIGHT_ZERO_TRUST", "").strip().lower()
    return (
        env_val in _TRUTHY
        if env_val in (_TRUTHY | _FALSY)
        else _get_ini_str(config, "reinwright_zero_trust").lower() in _TRUTHY
    )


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
