"""CLI options, ini options, stash keys, and config resolvers for the Reinwright pytest plugin."""

from __future__ import annotations

import os
from typing import Any, Literal, TypeVar, cast

import pytest

from reinwright.oracle_guard import OracleGuardMode
from reinwright.plugins import list_registered_platforms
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
    "--reinwright-update-contracts",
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
    "--reinwright-platform",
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
    "reinwright_platform",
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


def _allowed_platforms() -> tuple[str, ...]:
    """Return ``'web'`` plus any platforms registered by installed Reinwright plugins."""
    extra = list_registered_platforms()
    return ("web", *(p for p in extra if p != "web"))


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register Reinwright CLI flags and pytest ini options."""
    group = parser.getgroup("reinwright", "Reinwright Zero-Trust AI E2E testing")
    available_platforms = _allowed_platforms()

    flag_specs: tuple[tuple[str, dict[str, Any]], ...] = (
        (
            "--reinwright-provider",
            {
                "action": "store",
                "default": None,
                "help": "LLM provider: openai, anthropic, gemini, ollama, mock (env: REINWRIGHT_PROVIDER, default: openai).",
            },
        ),
        (
            "--reinwright-model",
            {
                "action": "store",
                "default": None,
                "help": "LLM model override (env: REINWRIGHT_MODEL).",
            },
        ),
        (
            "--reinwright-api-key",
            {
                "action": "store",
                "default": None,
                "help": "Explicit API key override for the selected LLM provider.",
            },
        ),
        (
            "--reinwright-base-url",
            {
                "action": "store",
                "default": None,
                "help": "Custom REST base URL for the selected LLM provider.",
            },
        ),
        (
            "--reinwright-api-base-url",
            {
                "action": "store",
                "default": None,
                "help": "Base URL for the `api` (ReinwrightAPIClient) fixture (env: REINWRIGHT_API_BASE_URL).",
            },
        ),
        (
            "--reinwright-browser",
            {
                "action": "store",
                "default": None,
                "choices": ["chromium", "firefox", "webkit"],
                "help": "Playwright browser engine (default: chromium).",
            },
        ),
        (
            "--reinwright-headed",
            {
                "action": "store_true",
                "default": False,
                "help": "Run Playwright browser in headed (visible) mode.",
            },
        ),
        (
            "--reinwright-max-steps",
            {
                "action": "store",
                "type": int,
                "default": None,
                "help": "Maximum AI driving steps per ai.achieve() goal (default: 15).",
            },
        ),
        (
            "--reinwright-timeout",
            {
                "action": "store",
                "type": float,
                "default": None,
                "help": "Wall-clock timeout in seconds per ai.achieve() goal (default: 90.0).",
            },
        ),
        (
            "--reinwright-cache",
            {
                "action": "store",
                "default": None,
                "choices": ["off", "record", "replay", "heal"],
                "help": "Replay cache mode for ai.achieve(): off, record, replay, heal (env: REINWRIGHT_CACHE).",
            },
        ),
        (
            "--reinwright-cache-dir",
            {
                "action": "store",
                "default": None,
                "help": "Directory for AI replay cache files (env: REINWRIGHT_CACHE_DIR, default: .reinwright-cache).",
            },
        ),
        (
            "--reinwright-update-baselines",
            {
                "action": "store_true",
                "default": False,
                "help": "Update visual regression baseline screenshots instead of failing on diff/missing.",
            },
        ),
        (
            "--reinwright-update-contracts",
            {
                "action": "store_true",
                "default": False,
                "help": "Update API traffic schema snapshot baselines instead of failing on breaking drift.",
            },
        ),
        (
            "--reinwright-screenshots",
            {
                "action": "store",
                "default": None,
                "choices": ["all", "on-failure", "none", "external", "off"],
                "help": "Screenshot retention mode: all, on-failure, none, external, off (env: REINWRIGHT_SCREENSHOTS, default: all).",
            },
        ),
        (
            "--reinwright-no-screenshots",
            {
                "action": "store_true",
                "default": False,
                "help": "Disable screenshot capture in AgentConfig (DOM-only grounding mode).",
            },
        ),
        (
            "--reinwright-trace",
            {
                "action": "store",
                "default": None,
                "choices": ["off", "on-failure", "all"],
                "help": "Playwright trace recording mode: off, on-failure, all (env: REINWRIGHT_TRACE, default: off).",
            },
        ),
        (
            "--reinwright-report-dir",
            {
                "action": "store",
                "default": None,
                "help": "Directory for evidence.json and standalone HTML report (default: .reinwright-report).",
            },
        ),
        (
            "--reinwright-report",
            {
                "action": "store",
                "default": None,
                "help": "Optional output path for standalone HTML report (e.g. report.html); complements --reinwright-report-dir.",
            },
        ),
        (
            "--reinwright-zero-trust",
            {
                "action": "store_true",
                "default": False,
                "help": "Automatically attach Zero-Trust runtime invariants (no 5xx, no console.error, no pageerror) to any test using the standard `page` fixture without modifying test code (env: REINWRIGHT_ZERO_TRUST=1).",
            },
        ),
        (
            "--reinwright-junit",
            {
                "action": "store",
                "default": None,
                "help": "Optional output path for JUnit XML test report.",
            },
        ),
        (
            "--reinwright-sarif",
            {
                "action": "store",
                "default": None,
                "help": "Optional output path for SARIF 2.1.0 report.",
            },
        ),
        (
            "--reinwright-no-auto-verify",
            {
                "action": "store_true",
                "default": False,
                "help": "Disable automatic Zero-Trust verification at test completion.",
            },
        ),
        (
            "--reinwright-oracle-guard",
            {
                "action": "store",
                "default": None,
                "choices": ("strict", "warn", "off"),
                "help": "Zero-Trust AI Oracle Guard mode: strict, warn, off (env: REINWRIGHT_ORACLE_GUARD, default: strict).",
            },
        ),
        (
            "--reinwright-platform",
            {
                "action": "store",
                "default": None,
                "help": f"Target execution platform: {', '.join(available_platforms)} (plus any platform registered via reinwright.plugins; env: REINWRIGHT_PLATFORM, default: web).",
            },
        ),
        (
            "--reinwright-device",
            {
                "action": "store",
                "default": None,
                "help": "Device preset for Playwright mobile web emulation (e.g. 'iPhone 15', 'Pixel 8'; env: REINWRIGHT_DEVICE).",
            },
        ),
        (
            "--reinwright-no-dotenv",
            {
                "action": "store_true",
                "default": False,
                "help": "Disable automatic loading of local .env file (env: REINWRIGHT_NO_DOTENV=1).",
            },
        ),
    )
    for flag, kwargs in flag_specs:
        group.addoption(flag, **kwargs)

    ini_specs: tuple[tuple[str, str], ...] = (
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
        (
            "reinwright_platform",
            "Default execution platform ('web' or any platform registered via reinwright.plugins).",
        ),
        ("reinwright_device", "Default mobile web emulation preset name."),
        (
            "reinwright_zero_trust",
            "Enable automatic Zero-Trust drop-in monitoring for all `page` fixture tests.",
        ),
    )
    for ini_name, ini_help in ini_specs:
        parser.addini(ini_name, ini_help, default="")


def _resolve_provider_name(config: pytest.Config) -> ProviderName:
    raw = (
        config.getoption("--reinwright-provider")
        or os.environ.get("REINWRIGHT_PROVIDER")
        or _get_ini_str(config, "reinwright_provider")
        or ProviderName.OPENAI.value
    )
    return ProviderName(str(raw).strip().lower())


def _resolve_model(config: pytest.Config) -> str | None:
    raw = (
        config.getoption("--reinwright-model")
        or os.environ.get("REINWRIGHT_MODEL")
        or _get_ini_str(config, "reinwright_model")
    )
    return str(raw).strip() if raw else None


def _resolve_api_base_url(config: pytest.Config) -> str:
    raw = (
        config.getoption("--reinwright-api-base-url")
        or os.environ.get("REINWRIGHT_API_BASE_URL")
        or _get_ini_str(config, "reinwright_api_base_url")
    )
    return str(raw).strip() if raw else ""


def _resolve_browser(config: pytest.Config) -> str:
    raw = (
        config.getoption("--reinwright-browser")
        or _get_ini_str(config, "reinwright_browser")
        or "chromium"
    )
    return str(raw).strip().lower()


def _resolve_max_steps(config: pytest.Config) -> int:
    cli_val = config.getoption("--reinwright-max-steps")
    if cli_val is not None:
        return int(cli_val)
    ini_val = _get_ini_str(config, "reinwright_max_steps")
    return int(ini_val) if ini_val else 15


def _resolve_timeout(config: pytest.Config) -> float:
    cli_val = config.getoption("--reinwright-timeout")
    if cli_val is not None:
        return float(cli_val)
    ini_val = _get_ini_str(config, "reinwright_timeout")
    return float(ini_val) if ini_val else 90.0


def _resolve_cache_mode(config: pytest.Config) -> CacheMode:
    raw = (
        config.getoption("--reinwright-cache")
        or os.environ.get("REINWRIGHT_CACHE")
        or _get_ini_str(config, "reinwright_cache")
        or CacheMode.OFF.value
    )
    return CacheMode(str(raw).strip().lower())


def _resolve_cache_dir(config: pytest.Config) -> str:
    for candidate in (
        config.getoption("--reinwright-cache-dir"),
        os.environ.get("REINWRIGHT_CACHE_DIR"),
        _get_ini_str(config, "reinwright_cache_dir"),
    ):
        if candidate is not None:
            cleaned = str(candidate).strip()
            if cleaned:
                return cleaned
    return ".reinwright-cache"


def _resolve_screenshot_setting(config: pytest.Config) -> tuple[_ScreenshotMode, bool]:
    """Resolve screenshot mode and whether it was explicitly configured."""
    if config.getoption("--reinwright-no-screenshots"):
        return "off", True
    raw: str | None = None
    for candidate in (
        config.getoption("--reinwright-screenshots"),
        os.environ.get("REINWRIGHT_SCREENSHOTS"),
        _get_ini_str(config, "reinwright_screenshots"),
    ):
        if candidate is not None:
            cleaned = str(candidate).strip()
            if cleaned:
                raw = cleaned
                break
    if raw is None:
        return "all", False
    normalized = raw.lower()
    if normalized not in _VALID_SCREENSHOT_MODES:
        raise ValueError(
            f"Invalid Reinwright screenshot mode {raw!r}; "
            "expected one of: all, on-failure, none, external, off."
        )
    return normalized, True  # type: ignore[return-value]


def _resolve_screenshot_mode(config: pytest.Config) -> _ScreenshotMode:
    mode, _ = _resolve_screenshot_setting(config)
    return mode


def _resolve_trace_mode(config: pytest.Config) -> _TraceMode:
    """Resolve Playwright trace mode: CLI > env > ini > 'off'."""
    raw: str | None = None
    for candidate in (
        config.getoption("--reinwright-trace"),
        os.environ.get("REINWRIGHT_TRACE"),
        _get_ini_str(config, "reinwright_trace"),
    ):
        if candidate is not None:
            cleaned = str(candidate).strip()
            if cleaned:
                raw = cleaned
                break
    if raw is None:
        return "off"
    normalized = raw.lower()
    if normalized not in _VALID_TRACE_MODES:
        raise ValueError(
            f"Invalid Reinwright trace mode {raw!r}; expected one of: off, on-failure, all."
        )
    return normalized  # type: ignore[return-value]


def _resolve_report_html_path(config: pytest.Config) -> Any:
    from pathlib import Path

    try:
        raw = config.getoption("--reinwright-report")
    except (ValueError, KeyError, AttributeError):
        return None
    if isinstance(raw, (str, Path)):
        cleaned = str(raw).strip()
        if cleaned:
            return Path(cleaned)
    return None


def _resolve_report_dir(config: pytest.Config) -> Any:
    from pathlib import Path

    raw = config.getoption("--reinwright-report-dir") or _get_ini_str(
        config, "reinwright_report_dir"
    )
    if isinstance(raw, (str, Path)) and str(raw).strip():
        return Path(str(raw))
    report_opt = _resolve_report_html_path(config)
    if report_opt is not None:
        if report_opt.suffix.lower() in {".html", ".htm"}:
            return report_opt.parent
        return report_opt
    return Path(".reinwright-report")


def _resolve_zero_trust_enabled(config: pytest.Config) -> bool:
    """Return True when ``--reinwright-zero-trust`` (or ``REINWRIGHT_ZERO_TRUST=1``) is active."""
    try:
        if bool(config.getoption("--reinwright-zero-trust")):
            return True
    except (ValueError, KeyError, AttributeError):
        pass
    env_raw = os.environ.get("REINWRIGHT_ZERO_TRUST", "").strip().lower()
    if env_raw in {"1", "true", "yes", "on"}:
        return True
    ini_raw = _get_ini_str(config, "reinwright_zero_trust").lower()
    return ini_raw in {"1", "true", "yes", "on"}


def _resolve_junit_path(config: pytest.Config) -> Any:
    from pathlib import Path

    raw = config.getoption("--reinwright-junit") or _get_ini_str(config, "reinwright_junit")
    return Path(str(raw)) if raw else None


def _resolve_sarif_path(config: pytest.Config) -> Any:
    from pathlib import Path

    raw = config.getoption("--reinwright-sarif") or _get_ini_str(config, "reinwright_sarif")
    return Path(str(raw)) if raw else None


def _resolve_oracle_guard_mode(config: pytest.Config) -> OracleGuardMode:
    """Resolve Zero-Trust Oracle Guard mode: CLI > env > ini > 'strict'."""
    raw: str | None = None
    for candidate in (
        config.getoption("--reinwright-oracle-guard"),
        os.environ.get("REINWRIGHT_ORACLE_GUARD"),
        _get_ini_str(config, "reinwright_oracle_guard"),
    ):
        if candidate is not None:
            cleaned = str(candidate).strip()
            if cleaned:
                raw = cleaned
                break
    if raw is None:
        return "strict"
    normalized = raw.lower()
    if normalized not in _VALID_ORACLE_GUARD_MODES:
        raise ValueError(
            f"Invalid Reinwright oracle guard mode {raw!r}; expected one of: strict, warn, off."
        )
    return normalized  # type: ignore[return-value]


def _resolve_platform(config: pytest.Config) -> str:
    """Resolve execution platform: CLI > env > ini > 'web'."""
    raw: str | None = None
    for candidate in (
        config.getoption("--reinwright-platform"),
        os.environ.get("REINWRIGHT_PLATFORM"),
        _get_ini_str(config, "reinwright_platform"),
    ):
        if candidate is not None:
            cleaned = str(candidate).strip()
            if cleaned:
                raw = cleaned
                break
    if raw is None:
        return "web"
    normalized = raw.lower()
    allowed = _allowed_platforms()
    if normalized not in allowed:
        raise ValueError(
            f"Unsupported Reinwright platform {raw!r}. Available platforms: {', '.join(allowed)}."
        )
    return normalized


def _resolve_device(config: pytest.Config) -> str | None:
    """Resolve device profile/name: CLI > env > ini > None."""
    for candidate in (
        config.getoption("--reinwright-device"),
        os.environ.get("REINWRIGHT_DEVICE"),
        _get_ini_str(config, "reinwright_device"),
    ):
        if candidate is not None:
            cleaned = str(candidate).strip()
            if cleaned:
                return cleaned
    return None
