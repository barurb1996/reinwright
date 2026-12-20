"""Native pytest11 plugin for Reinwright ("AI Drives & Probes, Human Judges").

Provides:
- CLI options & ini/environment configuration resolution.
- Lazy `reinwright_driver` (Playwright never starts for plain unit or API-only tests).
- `harness` (`AssertionHarness`), `ai` (`AIDriver`), `api` (`ReinwrightAPIClient`),
  `ai_api` (`AIAPIExplorer`), and `reinwright_api_transport` fixtures.
- Automatic Zero-Trust verification at the end of every test call so a test
  never silently passes when invariants, network contracts, or pillar checks fail.
- Session-level `evidence.json`, standalone `report.html`, optional JUnit XML &
  SARIF 2.1.0 outputs, and `pytest-xdist` worker isolation & merging.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import inspect
import os
import re
from collections.abc import Callable, Generator, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, TypeVar, cast

import pytest

from reinwright.exceptions import ZeroTrustViolationError
from reinwright.oracle_guard import OracleGuardMode
from reinwright.types import (
    AgentConfig,
    CacheMode,
    MobileDeviceConfig,
    MobilePlatform,
    ProviderConfig,
    ProviderName,
    TestEvidence,
    TestStatus,
    VerificationReport,
)

if TYPE_CHECKING:
    import httpx

    from reinwright.api.async_client import AsyncReinwrightAPIClient
    from reinwright.api.client import ReinwrightAPIClient
    from reinwright.api.explorer import AIAPIExplorer
    from reinwright.core.agent import AIDriver
    from reinwright.harness.assertions import AssertionHarness
    from reinwright.harness.async_harness import AsyncAssertionHarness
    from reinwright.protocols import BrowserDriver, LLMProvider, MobileDriver

_T = TypeVar("_T")
_D = TypeVar("_D")
_ReportPaths = tuple[Path, Path, Path | None, Path | None]
_TraceStopper = Callable[[Path | None], Path | None]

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
_STASH_TRACE_STOPPER: pytest.StashKey[_TraceStopper | None] = pytest.StashKey()
_STASH_TRACE_REL_PATH: pytest.StashKey[str | None] = pytest.StashKey()
_STASH_POST_EVIDENCE_CLEANUPS: pytest.StashKey[list[Callable[[], None]]] = pytest.StashKey()
_STASH_DROPIN_MODE: pytest.StashKey[bool] = pytest.StashKey()
_STASH_ZERO_TRUST_AUTO_BRIDGE: pytest.StashKey[Any | None] = pytest.StashKey()
_STASH_ZERO_TRUST_OWNED_HARNESS: pytest.StashKey[bool] = pytest.StashKey()
_STASH_REP_SETUP: pytest.StashKey[pytest.TestReport | None] = pytest.StashKey()
_STASH_REP_CALL: pytest.StashKey[pytest.TestReport | None] = pytest.StashKey()
_STASH_REP_TEARDOWN: pytest.StashKey[pytest.TestReport | None] = pytest.StashKey()
_STASH_TEARDOWN_REPORT: pytest.StashKey[VerificationReport | None] = pytest.StashKey()
_STASH_TEARDOWN_ERROR: pytest.StashKey[ZeroTrustViolationError | None] = pytest.StashKey()
_STASH_PAGE_VIEWPORT: pytest.StashKey[tuple[int, int] | None] = pytest.StashKey()
_STASH_REP_BY_WHEN: dict[str, pytest.StashKey[pytest.TestReport | None]] = {
    "setup": _STASH_REP_SETUP,
    "call": _STASH_REP_CALL,
    "teardown": _STASH_REP_TEARDOWN,
}

_PENDING_ASYNC_CLOSE_TASKS: set[asyncio.Task[Any]] = set()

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
    "--reinwright-appium-url",
    "--reinwright-app",
    "--reinwright-udid",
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
    "reinwright_appium_url",
    "reinwright_app",
    "reinwright_udid",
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
        "reinwright_driver",
        "mobile_driver",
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


def _is_collect_only(config: pytest.Config) -> bool:
    """Return ``True`` when pytest is running in ``--collect-only`` / ``--co`` mode."""
    option = getattr(config, "option", None)
    if option is not None and hasattr(option, "collectonly"):
        return bool(option.collectonly)
    try:
        return bool(config.getoption("--collect-only"))
    except (ValueError, KeyError, AttributeError):
        return False


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register Reinwright CLI flags and pytest ini options."""
    group = parser.getgroup("reinwright", "Reinwright Zero-Trust AI E2E testing")
    group.addoption(
        "--reinwright-provider",
        action="store",
        default=None,
        help="LLM provider: openai, anthropic, gemini, ollama, mock (env: REINWRIGHT_PROVIDER, default: openai).",
    )
    group.addoption(
        "--reinwright-model",
        action="store",
        default=None,
        help="LLM model override (env: REINWRIGHT_MODEL).",
    )
    group.addoption(
        "--reinwright-api-key",
        action="store",
        default=None,
        help="Explicit API key override for the selected LLM provider.",
    )
    group.addoption(
        "--reinwright-base-url",
        action="store",
        default=None,
        help="Custom REST base URL for the selected LLM provider.",
    )
    group.addoption(
        "--reinwright-api-base-url",
        action="store",
        default=None,
        help="Base URL for the `api` (ReinwrightAPIClient) fixture (env: REINWRIGHT_API_BASE_URL).",
    )
    group.addoption(
        "--reinwright-browser",
        action="store",
        default=None,
        choices=["chromium", "firefox", "webkit"],
        help="Playwright browser engine (default: chromium).",
    )
    group.addoption(
        "--reinwright-headed",
        action="store_true",
        default=False,
        help="Run Playwright browser in headed (visible) mode.",
    )
    group.addoption(
        "--reinwright-max-steps",
        action="store",
        type=int,
        default=None,
        help="Maximum AI driving steps per ai.achieve() goal (default: 15).",
    )
    group.addoption(
        "--reinwright-timeout",
        action="store",
        type=float,
        default=None,
        help="Wall-clock timeout in seconds per ai.achieve() goal (default: 90.0).",
    )
    group.addoption(
        "--reinwright-cache",
        action="store",
        default=None,
        choices=["off", "record", "replay", "heal"],
        help="Replay cache mode for ai.achieve(): off, record, replay, heal (env: REINWRIGHT_CACHE).",
    )
    group.addoption(
        "--reinwright-cache-dir",
        action="store",
        default=None,
        help="Directory for AI replay cache files (env: REINWRIGHT_CACHE_DIR, default: .reinwright-cache).",
    )
    group.addoption(
        "--reinwright-update-baselines",
        action="store_true",
        default=False,
        help="Update visual regression baseline screenshots instead of failing on diff/missing.",
    )
    group.addoption(
        "--reinwright-update-contracts",
        action="store_true",
        default=False,
        help="Update API traffic schema snapshot baselines instead of failing on breaking drift.",
    )
    group.addoption(
        "--reinwright-screenshots",
        action="store",
        default=None,
        choices=["all", "on-failure", "none", "external", "off"],
        help=(
            "Screenshot retention mode: all, on-failure, none, external, off "
            "(env: REINWRIGHT_SCREENSHOTS, default: all)."
        ),
    )
    group.addoption(
        "--reinwright-no-screenshots",
        action="store_true",
        default=False,
        help="Disable screenshot capture in AgentConfig (DOM-only grounding mode).",
    )
    group.addoption(
        "--reinwright-trace",
        action="store",
        default=None,
        choices=["off", "on-failure", "all"],
        help=(
            "Playwright trace recording mode: off, on-failure, all "
            "(env: REINWRIGHT_TRACE, default: off)."
        ),
    )
    group.addoption(
        "--reinwright-report-dir",
        action="store",
        default=None,
        help="Directory for evidence.json and standalone HTML report (default: .reinwright-report).",
    )
    group.addoption(
        "--reinwright-report",
        action="store",
        default=None,
        help=(
            "Optional output path for standalone HTML report (e.g. report.html); "
            "complements --reinwright-report-dir."
        ),
    )
    group.addoption(
        "--reinwright-zero-trust",
        action="store_true",
        default=False,
        help=(
            "Automatically attach Zero-Trust runtime invariants (no 5xx, no console.error, "
            "no pageerror) to any test using the standard `page` fixture without modifying "
            "test code (env: REINWRIGHT_ZERO_TRUST=1)."
        ),
    )
    group.addoption(
        "--reinwright-junit",
        action="store",
        default=None,
        help="Optional output path for JUnit XML test report.",
    )
    group.addoption(
        "--reinwright-sarif",
        action="store",
        default=None,
        help="Optional output path for SARIF 2.1.0 report.",
    )
    group.addoption(
        "--reinwright-no-auto-verify",
        action="store_true",
        default=False,
        help="Disable automatic Zero-Trust verification at test completion.",
    )
    group.addoption(
        "--reinwright-oracle-guard",
        action="store",
        default=None,
        choices=("strict", "warn", "off"),
        help=(
            "Zero-Trust AI Oracle Guard mode: strict, warn, off "
            "(env: REINWRIGHT_ORACLE_GUARD, default: strict)."
        ),
    )
    group.addoption(
        "--reinwright-platform",
        action="store",
        default=None,
        choices=("web", "android", "ios"),
        help=(
            "Target execution platform: web, android, ios (env: REINWRIGHT_PLATFORM, default: web)."
        ),
    )
    group.addoption(
        "--reinwright-device",
        action="store",
        default=None,
        help=(
            "Device preset for mobile web emulation or mobile device name "
            "(e.g. 'iPhone 15', 'Pixel 8'; env: REINWRIGHT_DEVICE)."
        ),
    )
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
    group.addoption(
        "--reinwright-no-dotenv",
        action="store_true",
        default=False,
        help="Disable automatic loading of local .env file (env: REINWRIGHT_NO_DOTENV=1).",
    )

    parser.addini(
        "reinwright_provider",
        "Default Reinwright LLM provider (openai, anthropic, gemini, ollama, mock).",
        default="",
    )
    parser.addini(
        "reinwright_model",
        "Default Reinwright LLM model.",
        default="",
    )
    parser.addini(
        "reinwright_api_base_url",
        "Default base URL for ReinwrightAPIClient fixture.",
        default="",
    )
    parser.addini(
        "reinwright_browser",
        "Default Playwright browser engine (chromium, firefox, webkit).",
        default="",
    )
    parser.addini(
        "reinwright_max_steps",
        "Default max steps per ai.achieve() call.",
        default="",
    )
    parser.addini(
        "reinwright_timeout",
        "Default timeout in seconds per ai.achieve() call.",
        default="",
    )
    parser.addini(
        "reinwright_cache",
        "Default replay cache mode (off, record, replay, heal).",
        default="",
    )
    parser.addini(
        "reinwright_cache_dir",
        "Default directory for AI replay cache files.",
        default="",
    )
    parser.addini(
        "reinwright_screenshots",
        "Default screenshot retention mode (all, on-failure, none, external, off).",
        default="",
    )
    parser.addini(
        "reinwright_trace",
        "Default Playwright trace recording mode (off, on-failure, all).",
        default="",
    )
    parser.addini(
        "reinwright_report_dir",
        "Default output directory for Reinwright evidence reports.",
        default="",
    )
    parser.addini(
        "reinwright_junit",
        "Default output path for JUnit XML report.",
        default="",
    )
    parser.addini(
        "reinwright_sarif",
        "Default output path for SARIF 2.1.0 report.",
        default="",
    )
    parser.addini(
        "reinwright_oracle_guard",
        "Default Zero-Trust AI Oracle Guard mode (strict, warn, off).",
        default="",
    )
    parser.addini(
        "reinwright_platform",
        "Default execution platform (web, android, ios).",
        default="",
    )
    parser.addini(
        "reinwright_device",
        "Default mobile emulation preset or device name.",
        default="",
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
    parser.addini(
        "reinwright_zero_trust",
        "Enable automatic Zero-Trust drop-in monitoring for all `page` fixture tests.",
        default="",
    )


def _has_reinwright_config_options(config: pytest.Config) -> bool:
    """Return True when any Reinwright CLI flag, ini option, or env var is explicitly active."""
    for opt in _REINWRIGHT_CLI_OPTIONS:
        try:
            val = config.getoption(opt)
        except (ValueError, KeyError, AttributeError):
            continue
        if val not in (None, False, ""):
            return True
    for ini in _REINWRIGHT_INI_OPTIONS:
        if _get_ini_str(config, ini):
            return True
    return any(
        key.startswith("REINWRIGHT_") and key != "REINWRIGHT_NO_DOTENV" and bool(val.strip())
        for key, val in os.environ.items()
    )


def _ensure_reinwright_session_initialized(config: pytest.Config) -> None:
    """Lazily load `.env` and clean stale xdist shards once Reinwright is actually active."""
    if _stash_get(config, _STASH_SESSION_INITIALIZED, False):
        return
    _stash_set(config, _STASH_SESSION_INITIALIZED, True)

    from reinwright.harness.dotenv import auto_load_dotenv

    try:
        no_dotenv = bool(config.getoption("--reinwright-no-dotenv"))
    except (ValueError, KeyError, AttributeError):
        no_dotenv = False
    search_dirs: list[Path] = [Path.cwd()]
    rootpath = getattr(config, "rootpath", None)
    if rootpath is not None:
        search_dirs.append(Path(rootpath))
    auto_load_dotenv(search_dirs=search_dirs, disabled=no_dotenv)

    if not os.environ.get("PYTEST_XDIST_WORKER") and not _is_collect_only(config):
        from reinwright.harness.xdist_merge import cleanup_stale_shards

        report_dir = _resolve_report_dir(config)
        cleanup_stale_shards(report_dir)


def _is_xdist_controller(config: pytest.Config) -> bool:
    """Return True when running as the pytest-xdist controller process (not a worker)."""
    if os.environ.get("PYTEST_XDIST_WORKER"):
        return False
    numproc: Any = None
    try:
        numproc = config.getoption("numprocesses")
    except (ValueError, KeyError, AttributeError, TypeError):
        numproc = getattr(getattr(config, "option", None), "numprocesses", None)
    if numproc is None or numproc is False:
        return False
    return str(numproc).strip().lower() not in {"", "0", "false", "none"}


def pytest_configure(config: pytest.Config) -> None:
    """Initialize per-session evidence storage and markers (deferring `.env`/shard I/O until active)."""
    _stash_set(config, _STASH_EVIDENCES, [], legacy_attr=_EVIDENCES_KEY)
    _stash_set(config, _STASH_REPORT_PATHS, None, legacy_attr=_REPORT_PATHS_KEY)
    _stash_set(config, _STASH_SESSION_INITIALIZED, False)
    config.addinivalue_line(
        "markers",
        "reinwright: Zero-Trust AI E2E browser test driven by Reinwright.",
    )

    if _has_reinwright_config_options(config):
        _ensure_reinwright_session_initialized(config)
    elif _is_xdist_controller(config) and not _is_collect_only(config):
        # xdist controllers do not execute collection hooks or fixtures, so clear stale
        # worker shards upfront without mutating os.environ (.env) on unrelated suites.
        from reinwright.harness.xdist_merge import cleanup_stale_shards

        cleanup_stale_shards(_resolve_report_dir(config))


def pytest_collection_modifyitems(
    session: pytest.Session,
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    """Activate `.env` loading and stale shard cleanup when collected tests use Reinwright."""
    if _stash_get(config, _STASH_SESSION_INITIALIZED, False):
        return
    for item in items:
        fixturenames = getattr(item, "fixturenames", ())
        if any(name in _REINWRIGHT_FIXTURE_NAMES for name in fixturenames):
            _ensure_reinwright_session_initialized(config)
            return
        if item.get_closest_marker("reinwright") is not None:
            _ensure_reinwright_session_initialized(config)
            return


def _get_ini_str(config: pytest.Config, name: str) -> str:
    try:
        value = config.getini(name)
    except ValueError:
        return ""
    return str(value).strip() if value else ""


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


_ScreenshotMode = Literal["all", "on-failure", "none", "external", "off"]
_VALID_SCREENSHOT_MODES = ("all", "on-failure", "none", "external", "off")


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


_TraceMode = Literal["off", "on-failure", "all"]
_VALID_TRACE_MODES = ("off", "on-failure", "all")
_TRACE_FILENAME_UNSAFE_RE = re.compile(r"[^A-Za-z0-9_-]+")
_TRACE_FILENAME_MAX_STEM = 80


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


def _sanitize_trace_filename(nodeid: str) -> str:
    """Sanitize a pytest nodeid into a safe, collision-resistant filename stem."""
    raw = str(nodeid or "")
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:8]
    cleaned = _TRACE_FILENAME_UNSAFE_RE.sub("_", raw).strip("_-")
    if len(cleaned) > _TRACE_FILENAME_MAX_STEM:
        cleaned = cleaned[:_TRACE_FILENAME_MAX_STEM].rstrip("_-")
    if not cleaned:
        return f"trace_{digest}"
    return f"{cleaned}_{digest}"


def _start_page_tracing(page: Any) -> Callable[[Path | None], Path | None] | None:
    """Start Playwright tracing on *page*'s context and return an idempotent stopper."""
    page_ctx = getattr(page, "context", None)
    page_tracing = getattr(page_ctx, "tracing", None)
    start_fn = getattr(page_tracing, "start", None)
    stop_fn = getattr(page_tracing, "stop", None)
    if not callable(start_fn) or not callable(stop_fn):
        return None
    try:
        start_fn(screenshots=True, snapshots=True, sources=False)
    except Exception:
        return None

    active = True

    def _stop(output_path: Path | None = None) -> Path | None:
        nonlocal active
        if not active:
            return None
        active = False
        if output_path is not None:
            out = Path(output_path)
            try:
                out.parent.mkdir(parents=True, exist_ok=True)
                stop_fn(path=str(out))
                return out
            except Exception:
                return None
        with contextlib.suppress(Exception):
            stop_fn()
        return None

    return _stop


def _finalize_trace_recording(
    request: pytest.FixtureRequest,
    *,
    trace_mode: _TraceMode,
    test_failed: bool,
) -> str | None:
    """Stop active tracing, saving to ``traces/<sanitized>.zip`` when retained."""
    stopper = _stash_get(
        request.node,
        _STASH_TRACE_STOPPER,
        None,
        legacy_attr="_reinwright_trace_stopper",
    )
    _stash_set(
        request.node,
        _STASH_TRACE_STOPPER,
        None,
        legacy_attr="_reinwright_trace_stopper",
    )
    if not callable(stopper):
        return None

    should_save = trace_mode == "all" or (trace_mode == "on-failure" and test_failed)
    if should_save:
        rel_trace = f"traces/{_sanitize_trace_filename(request.node.nodeid)}.zip"
        abs_trace = _resolve_report_dir(request.config) / rel_trace
        saved: Any = None
        with contextlib.suppress(Exception):
            saved = stopper(abs_trace)
        if abs_trace.exists() or (saved is not None and Path(saved).exists()):
            return rel_trace
        return None

    with contextlib.suppress(Exception):
        stopper(None)
    return None


def _resolve_report_html_path(config: pytest.Config) -> Path | None:
    try:
        raw = config.getoption("--reinwright-report")
    except (ValueError, KeyError, AttributeError):
        return None
    if isinstance(raw, (str, Path)):
        cleaned = str(raw).strip()
        if cleaned:
            return Path(cleaned)
    return None


def _resolve_report_dir(config: pytest.Config) -> Path:
    raw = (
        config.getoption("--reinwright-report-dir")
        or _get_ini_str(config, "reinwright_report_dir")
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


def _is_async_playwright_page(page: Any) -> bool:
    """Duck-type detect ``playwright.async_api.Page`` without eagerly importing ``playwright``."""
    mod = getattr(type(page), "__module__", "")
    if isinstance(mod, str) and mod.startswith("playwright.async_api"):
        return True
    for attr in ("goto", "evaluate", "title", "content", "wait_for_selector", "close"):
        fn = getattr(page, attr, None)
        if inspect.iscoroutinefunction(fn):
            return True
    return False


def _enable_zero_trust_redaction(active_harness: AssertionHarness) -> None:
    """Wrap telemetry recording on an auto-created zero-trust harness to redact secrets eagerly."""
    if getattr(active_harness, "_reinwright_zt_redaction_wrapped", False):
        return

    from reinwright.redaction import (
        redact_body,
        redact_headers,
        redact_inline_secrets,
        redact_text,
        redact_url,
    )

    orig_network = active_harness.record_network
    orig_console = active_harness.record_console_error
    orig_page_error = active_harness.record_page_error

    def _redacted_network(record: Any) -> None:
        # Mutate in-place under harness lock so async response-body capture tasks
        # holding a reference to *record* still populate the registered instance.
        lock = getattr(active_harness, "_lock", None)
        ctx = lock if lock is not None else contextlib.nullcontext()
        with ctx:
            record.url = redact_url(record.url)
            record.request_headers = redact_headers(record.request_headers)
            record.response_headers = redact_headers(record.response_headers)
            record.request_body = redact_body(record.request_body)
            record.response_body = redact_body(record.response_body)
            if record.failure_text is not None:
                record.failure_text = redact_text(record.failure_text)
        orig_network(record)

    def _redacted_console(message: str) -> None:
        orig_console(redact_inline_secrets(message))

    def _redacted_page_error(message: str) -> None:
        orig_page_error(redact_inline_secrets(message))

    active_harness.record_network = _redacted_network  # type: ignore[method-assign]
    active_harness.record_console_error = _redacted_console  # type: ignore[method-assign]
    active_harness.record_page_error = _redacted_page_error  # type: ignore[method-assign]
    active_harness._reinwright_zt_redaction_wrapped = True  # type: ignore[attr-defined]


def _attach_zero_trust_page_bridge(page: Any, active_harness: AssertionHarness) -> Any:
    """Attach sync or async Zero-Trust bridge with default runtime invariants and redaction enabled."""
    _enable_zero_trust_redaction(active_harness)
    if _is_async_playwright_page(page):
        from reinwright.harness.async_playwright_bridge import attach_async_playwright_page

        return attach_async_playwright_page(
            page,
            active_harness,
            default_invariants=True,
        )
    from reinwright.harness.playwright_bridge import attach_playwright_page

    return attach_playwright_page(
        page,
        active_harness,
        default_invariants=True,
    )


def _resolve_junit_path(config: pytest.Config) -> Path | None:
    raw = config.getoption("--reinwright-junit") or _get_ini_str(config, "reinwright_junit")
    return Path(str(raw)) if raw else None


def _resolve_sarif_path(config: pytest.Config) -> Path | None:
    raw = config.getoption("--reinwright-sarif") or _get_ini_str(config, "reinwright_sarif")
    return Path(str(raw)) if raw else None


_VALID_ORACLE_GUARD_MODES: tuple[str, ...] = ("strict", "warn", "off")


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


def _resolve_platform(config: pytest.Config) -> MobilePlatform:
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
        return MobilePlatform.WEB
    return MobilePlatform(raw.lower())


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


def _resolve_appium_url(config: pytest.Config) -> str:
    """Resolve Appium server URL: CLI > env > ini > 'http://127.0.0.1:4723'."""
    for candidate in (
        config.getoption("--reinwright-appium-url"),
        os.environ.get("REINWRIGHT_APPIUM_URL"),
        _get_ini_str(config, "reinwright_appium_url"),
    ):
        if candidate is not None:
            cleaned = str(candidate).strip()
            if cleaned:
                return cleaned
    return "http://127.0.0.1:4723"


def _resolve_app(config: pytest.Config) -> str | None:
    """Resolve mobile app path/URI: CLI > env > ini > None."""
    for candidate in (
        config.getoption("--reinwright-app"),
        os.environ.get("REINWRIGHT_APP"),
        _get_ini_str(config, "reinwright_app"),
    ):
        if candidate is not None:
            cleaned = str(candidate).strip()
            if cleaned:
                return cleaned
    return None


def _resolve_udid(config: pytest.Config) -> str | None:
    """Resolve mobile device UDID/serial: CLI > env > ini > None."""
    for candidate in (
        config.getoption("--reinwright-udid"),
        os.environ.get("REINWRIGHT_UDID"),
        _get_ini_str(config, "reinwright_udid"),
    ):
        if candidate is not None:
            cleaned = str(candidate).strip()
            if cleaned:
                return cleaned
    return None


def _build_mobile_device_config(
    config: pytest.Config,
    *,
    platform: MobilePlatform | None = None,
) -> MobileDeviceConfig:
    resolved_platform = platform if platform is not None else _resolve_platform(config)
    if resolved_platform == MobilePlatform.WEB:
        resolved_platform = MobilePlatform.ANDROID
    return MobileDeviceConfig(
        platform=resolved_platform,
        appium_url=_resolve_appium_url(config),
        device_name=_resolve_device(config) or "",
        udid=_resolve_udid(config),
        app_path=_resolve_app(config),
    )


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_setup(item: pytest.Item) -> Generator[None, Any, None]:
    """Attach Zero-Trust observers automatically to any ``page`` fixture when ``--reinwright-zero-trust`` is enabled."""
    outcome = yield
    if outcome.excinfo is not None:
        return
    if not _resolve_zero_trust_enabled(item.config):
        return

    funcargs = getattr(item, "funcargs", None)
    if not isinstance(funcargs, Mapping) or "page" not in funcargs:
        return
    page = funcargs.get("page")
    if page is None or not callable(getattr(page, "on", None)):
        return

    existing_harness = _stash_get(
        item,
        _STASH_HARNESS,
        None,
        legacy_attr="_reinwright_harness",
    )
    if existing_harness is not None:
        existing_bridge = existing_harness.get_playwright_bridge()
        if existing_bridge is not None and getattr(existing_bridge, "page", None) is page:
            return
        target_harness: Any = existing_harness
        async_arg = funcargs.get("async_harness")
        if async_arg is not None and getattr(async_arg, "sync_harness", None) is existing_harness:
            target_harness = async_arg
        bridge = _attach_zero_trust_page_bridge(page, target_harness)
        _stash_set(item, _STASH_ZERO_TRUST_AUTO_BRIDGE, bridge)
        _stash_set(item, _STASH_ZERO_TRUST_OWNED_HARNESS, False)
        _stash_set(item, _STASH_DROPIN_MODE, True, legacy_attr="_reinwright_dropin_mode")
        return

    _ensure_reinwright_session_initialized(item.config)
    from reinwright.harness.assertions import AssertionHarness

    update_baselines = bool(item.config.getoption("--reinwright-update-baselines"))
    update_contracts = bool(item.config.getoption("--reinwright-update-contracts"))
    active_harness = AssertionHarness(
        driver=None,
        test_name=item.nodeid,
        update_visual_baselines=update_baselines,
        update_contract_baselines=update_contracts,
    )
    bridge = _attach_zero_trust_page_bridge(page, active_harness)
    _stash_set(item, _STASH_HARNESS, active_harness, legacy_attr="_reinwright_harness")
    _stash_set(item, _STASH_VERIFIED_IN_CALL, False, legacy_attr="_reinwright_verified_in_call")
    _stash_set(item, _STASH_CALL_ERROR, None, legacy_attr="_reinwright_call_error")
    _stash_set(item, _STASH_DROPIN_MODE, True, legacy_attr="_reinwright_dropin_mode")
    _stash_set(item, _STASH_ZERO_TRUST_AUTO_BRIDGE, bridge)
    _stash_set(item, _STASH_ZERO_TRUST_OWNED_HARNESS, True)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Generator[None, Any, None]:
    """Automatically run Zero-Trust verification at the end of passing test calls."""
    outcome = yield
    if outcome.excinfo is not None:
        return

    active_harness = _stash_get(
        item,
        _STASH_HARNESS,
        None,
        legacy_attr="_reinwright_harness",
    )
    if active_harness is None:
        return
    if item.config.getoption("--reinwright-no-auto-verify"):
        return

    _stash_set(
        item,
        _STASH_VERIFIED_IN_CALL,
        True,
        legacy_attr="_reinwright_verified_in_call",
    )
    try:
        funcargs = getattr(item, "funcargs", None)
        async_arg = funcargs.get("async_harness") if isinstance(funcargs, Mapping) else None
        async_report = (
            getattr(async_arg, "_last_async_report", None)
            if async_arg is not None and getattr(async_arg, "sync_harness", None) is active_harness
            else None
        )
        if async_report is not None:
            active_harness._verify_report(async_report)
        else:
            active_harness.verify()
    except ZeroTrustViolationError as exc:
        _stash_set(
            item,
            _STASH_CALL_ERROR,
            exc,
            legacy_attr="_reinwright_call_error",
        )
        outcome.force_exception(exc)


def _read_viewport_size(obj: Any) -> tuple[int, int] | None:
    """Safely extract ``(width, height)`` from a Playwright page or driver without raising."""
    if obj is None:
        return None
    with contextlib.suppress(Exception):
        vp = getattr(obj, "viewport_size", None)
        if isinstance(vp, Mapping) and vp.get("width") and vp.get("height"):
            return int(vp["width"]), int(vp["height"])
    return None


def _finalize_item_evidence(
    item: pytest.Item,
    active_harness: AssertionHarness,
    *,
    fixturenames: tuple[str, ...] | list[str] = (),
    page_ref: Any = None,
    trace_mode: _TraceMode | None = None,
    request: pytest.FixtureRequest | None = None,
    force_dropin_mode: bool = False,
) -> ZeroTrustViolationError | None:
    """Unified evidence builder & session recorder for both `harness` and drop-in zero-trust."""
    rep_setup = _stash_get(
        item,
        _STASH_REP_SETUP,
        None,
        legacy_attr="_reinwright_rep_setup",
    )
    rep_call = _stash_get(
        item,
        _STASH_REP_CALL,
        None,
        legacy_attr="_reinwright_rep_call",
    )
    setup_failed = rep_setup is not None and rep_setup.failed
    setup_skipped = rep_setup is not None and rep_setup.skipped
    call_failed = rep_call is not None and rep_call.failed
    call_skipped = rep_call is not None and rep_call.skipped
    verified_in_call = bool(
        _stash_get(
            item,
            _STASH_VERIFIED_IN_CALL,
            False,
            legacy_attr="_reinwright_verified_in_call",
        )
    )
    no_auto_verify = bool(item.config.getoption("--reinwright-no-auto-verify"))
    call_error = _stash_get(
        item,
        _STASH_CALL_ERROR,
        None,
        legacy_attr="_reinwright_call_error",
    )
    cached_report = _stash_get(item, _STASH_TEARDOWN_REPORT, None)
    if verified_in_call and cached_report is None and active_harness._last_report is not None:
        cached_report = active_harness._last_report

    teardown_error = _stash_get(item, _STASH_TEARDOWN_ERROR, None)
    if (
        teardown_error is None
        and cached_report is None
        and not setup_failed
        and not setup_skipped
        and not call_failed
        and not call_skipped
        and not verified_in_call
        and not no_auto_verify
    ):
        try:
            active_harness.verify()
        except ZeroTrustViolationError as exc:
            teardown_error = exc
        if active_harness._last_report is not None:
            cached_report = active_harness._last_report

    status: TestStatus | None = None
    error_message: str | None = None
    skip_reason: str | None = None
    if setup_failed:
        status = TestStatus.ERROR
        if rep_setup is not None:
            error_message = _extract_failure_message(rep_setup)
    elif setup_skipped or call_skipped:
        status = TestStatus.SKIPPED
        skip_reason = _extract_skip_reason(rep_setup if setup_skipped else rep_call)
    elif call_failed:
        status = TestStatus.FAILED
        if call_error is not None:
            error_message = str(call_error)
        elif rep_call is not None:
            error_message = _extract_failure_message(rep_call)
    elif teardown_error is not None:
        status = TestStatus.FAILED
        error_message = str(teardown_error)

    is_dropin = (
        force_dropin_mode
        or bool(
            _stash_get(
                item,
                _STASH_DROPIN_MODE,
                False,
                legacy_attr="_reinwright_dropin_mode",
            )
        )
        or active_harness.playwright_bridge is not None
    )
    uses_llm = (
        "ai" in fixturenames
        or "ai_api" in fixturenames
        or bool(active_harness.goals)
        or active_harness.token_usage is not None
    )
    provider_label = (
        "none" if (is_dropin and not uses_llm) else _resolve_provider_name(item.config).value
    )

    platform = _resolve_platform(item.config)
    device = _resolve_device(item.config)
    metadata: dict[str, Any] = {
        "nodeid": item.nodeid,
        "provider": provider_label,
        "browser": _resolve_browser(item.config),
        "platform": platform.value,
    }
    if device:
        metadata["device"] = device
    if is_dropin and not uses_llm:
        metadata["mode"] = "drop-in-zero-trust"
    if skip_reason:
        metadata["skip_reason"] = skip_reason

    vp_tuple = _stash_get(item, _STASH_PAGE_VIEWPORT, None) or _read_viewport_size(page_ref)
    if vp_tuple is None and active_harness._driver is not None:
        active_driver = active_harness._driver
        driver_page = getattr(active_driver, "page", None) or getattr(active_driver, "_page", None)
        vp_tuple = _read_viewport_size(driver_page) or _read_viewport_size(active_driver)
    if vp_tuple is not None:
        metadata["viewport_width"], metadata["viewport_height"] = vp_tuple
    elif active_harness._driver is not None and active_harness.steps:
        metadata["viewport_width"] = 1280
        metadata["viewport_height"] = 720

    evidence = _build_evidence_with_cached_report(
        active_harness,
        cached_report=cached_report,
        status=status,
        error_message=error_message,
        metadata=metadata,
    )

    if request is not None and trace_mode is not None:
        verification_failed = (
            evidence.verification is not None and not evidence.verification.passed
        )
        test_failed = (
            status in (TestStatus.FAILED, TestStatus.ERROR)
            or teardown_error is not None
            or verification_failed
        )
        trace_rel_path = _stash_get(
            item,
            _STASH_TRACE_REL_PATH,
            None,
            legacy_attr="_reinwright_trace_rel_path",
        )
        if trace_rel_path is None:
            trace_rel_path = _finalize_trace_recording(
                request,
                trace_mode=trace_mode,
                test_failed=test_failed,
            )
        if trace_rel_path:
            evidence = evidence.model_copy(
                update={"metadata": {**evidence.metadata, "trace_path": trace_rel_path}}
            )

        screenshot_mode = _resolve_screenshot_mode(item.config)
        if screenshot_mode in ("none", "off") or (
            screenshot_mode == "on-failure"
            and evidence.status == TestStatus.PASSED
            and (evidence.verification is None or evidence.verification.passed)
        ):
            evidence = _strip_step_screenshots(evidence)

    evidences = _stash_get(
        item.config,
        _STASH_EVIDENCES,
        None,
        legacy_attr=_EVIDENCES_KEY,
    )
    if evidences is None:
        evidences = []
        _stash_set(
            item.config,
            _STASH_EVIDENCES,
            evidences,
            legacy_attr=_EVIDENCES_KEY,
        )
    evidences.append(evidence)
    return teardown_error


@pytest.hookimpl(tryfirst=True, hookwrapper=True)
def pytest_runtest_teardown(
    item: pytest.Item,
    nextitem: pytest.Item | None,
) -> Generator[None, Any, None]:
    """Evaluate/detach Playwright bridges BEFORE user `page` fixtures close to prevent TargetClosedError."""
    auto_bridge = _stash_get(item, _STASH_ZERO_TRUST_AUTO_BRIDGE, None)
    owned_harness = bool(_stash_get(item, _STASH_ZERO_TRUST_OWNED_HARNESS, False))
    _stash_set(item, _STASH_ZERO_TRUST_AUTO_BRIDGE, None)
    _stash_set(item, _STASH_ZERO_TRUST_OWNED_HARNESS, False)

    active_harness = _stash_get(
        item,
        _STASH_HARNESS,
        None,
        legacy_attr="_reinwright_harness",
    )
    active_bridge = auto_bridge
    if active_bridge is None and active_harness is not None:
        active_bridge = active_harness.get_playwright_bridge()

    page_ref = getattr(active_bridge, "page", None) if active_bridge is not None else None
    vp_tuple = _read_viewport_size(page_ref)
    if vp_tuple is not None:
        _stash_set(item, _STASH_PAGE_VIEWPORT, vp_tuple)

    teardown_error: ZeroTrustViolationError | None = None
    if owned_harness and active_harness is not None:
        try:
            teardown_error = _finalize_item_evidence(
                item,
                active_harness,
                page_ref=page_ref,
                force_dropin_mode=True,
            )
        finally:
            if active_bridge is not None:
                with contextlib.suppress(Exception):
                    active_bridge.detach()
    elif active_harness is not None and active_bridge is not None:
        # Preserve drop-in metadata before detaching the bridge clears harness.playwright_bridge.
        _stash_set(item, _STASH_DROPIN_MODE, True, legacy_attr="_reinwright_dropin_mode")
        # For `def test_x(harness, page):` (or `zero_trust_page`), pytest tears down `page`
        # BEFORE `harness`. Evaluate & cache report while `page` is still open, then detach
        # the bridge so `harness` teardown never inspects a closed Playwright page.
        rep_setup = _stash_get(item, _STASH_REP_SETUP, None, legacy_attr="_reinwright_rep_setup")
        rep_call = _stash_get(item, _STASH_REP_CALL, None, legacy_attr="_reinwright_rep_call")
        setup_failed = rep_setup is not None and rep_setup.failed
        setup_skipped = rep_setup is not None and rep_setup.skipped
        call_failed = rep_call is not None and rep_call.failed
        call_skipped = rep_call is not None and rep_call.skipped
        verified_in_call = bool(
            _stash_get(item, _STASH_VERIFIED_IN_CALL, False, legacy_attr="_reinwright_verified_in_call")
        )
        no_auto_verify = bool(item.config.getoption("--reinwright-no-auto-verify"))
        existing_cached = _stash_get(item, _STASH_TEARDOWN_REPORT, None)

        if existing_cached is None and active_harness._last_report is None:
            if (
                not setup_failed
                and not setup_skipped
                and not call_failed
                and not call_skipped
                and not verified_in_call
                and not no_auto_verify
            ):
                try:
                    active_harness.verify()
                except ZeroTrustViolationError as exc:
                    _stash_set(item, _STASH_TEARDOWN_ERROR, exc)
                if active_harness._last_report is not None:
                    _stash_set(item, _STASH_TEARDOWN_REPORT, active_harness._last_report)
            else:
                with contextlib.suppress(Exception):
                    evaluated = active_harness.evaluate()
                    _stash_set(item, _STASH_TEARDOWN_REPORT, evaluated)
        elif existing_cached is None and active_harness._last_report is not None:
            _stash_set(item, _STASH_TEARDOWN_REPORT, active_harness._last_report)
        with contextlib.suppress(Exception):
            active_bridge.detach()
    elif auto_bridge is not None:
        with contextlib.suppress(Exception):
            auto_bridge.detach()

    outcome = yield
    if teardown_error is not None and outcome.excinfo is None:
        outcome.force_exception(teardown_error)


@pytest.hookimpl(tryfirst=True, hookwrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item,
    call: pytest.CallInfo[Any],
) -> Generator[None, Any, None]:
    """Record phase outcomes on the pytest item so fixture teardown sees call status."""
    outcome = yield
    rep = outcome.get_result()
    rep_key = _STASH_REP_BY_WHEN.get(rep.when)
    if rep_key is not None:
        _stash_set(item, rep_key, rep, legacy_attr=f"_reinwright_rep_{rep.when}")


def _extract_failure_message(rep: pytest.TestReport) -> str:
    longrepr = getattr(rep, "longrepr", None)
    reprcrash = getattr(longrepr, "reprcrash", None)
    crash_msg = getattr(reprcrash, "message", None)
    if isinstance(crash_msg, str) and crash_msg.strip():
        return crash_msg.strip()
    text = getattr(rep, "longreprtext", "")
    if isinstance(text, str) and text.strip():
        lines = [line.strip() for line in text.strip().splitlines() if line.strip()]
        return lines[-1] if lines else text.strip()
    return "Test failed."


def _extract_skip_reason(rep: pytest.TestReport | None) -> str | None:
    if rep is None:
        return None
    longrepr = getattr(rep, "longrepr", None)
    if isinstance(longrepr, tuple) and len(longrepr) >= 3:
        reason = str(longrepr[2]).strip()
        if reason.startswith("Skipped:"):
            reason = reason[len("Skipped:") :].strip()
        return reason or None
    if isinstance(longrepr, str) and longrepr.strip():
        return longrepr.strip()
    text = getattr(rep, "longreprtext", "")
    if isinstance(text, str) and text.strip():
        return text.strip().splitlines()[-1].strip()
    return None


def _strip_step_screenshots(evidence: TestEvidence) -> TestEvidence:
    if not evidence.steps:
        return evidence
    stripped_steps = [
        step.model_copy(
            update={
                "screenshot_b64": None,
                "annotated_screenshot_b64": None,
                "outcome": step.outcome.model_copy(update={"screenshot_b64": None}),
            }
        )
        for step in evidence.steps
    ]
    return evidence.model_copy(update={"steps": stripped_steps})


@pytest.fixture
def reinwright_provider_config(request: pytest.FixtureRequest) -> ProviderConfig:
    """Resolve :class:`ProviderConfig` from CLI flags, env vars, and pytest ini."""
    cfg = request.config
    _ensure_reinwright_session_initialized(cfg)
    return ProviderConfig(
        provider=_resolve_provider_name(cfg),
        model=_resolve_model(cfg),
        api_key=cfg.getoption("--reinwright-api-key"),
        base_url=cfg.getoption("--reinwright-base-url"),
    )


@pytest.fixture
def reinwright_agent_config(request: pytest.FixtureRequest) -> AgentConfig:
    """Resolve :class:`AgentConfig` guardrails from CLI flags and pytest ini."""
    cfg = request.config
    _ensure_reinwright_session_initialized(cfg)
    screenshot_mode, screenshot_explicit = _resolve_screenshot_setting(cfg)
    include_screenshots = screenshot_mode not in ("none", "off") and not bool(
        cfg.getoption("--reinwright-no-screenshots")
    )
    turbo_replay = not (screenshot_explicit and screenshot_mode == "all")
    return AgentConfig(
        max_steps=_resolve_max_steps(cfg),
        timeout_s=_resolve_timeout(cfg),
        cache_mode=_resolve_cache_mode(cfg),
        cache_dir=_resolve_cache_dir(cfg),
        include_screenshots=include_screenshots,
        screenshot_mode=screenshot_mode,
        turbo_replay=turbo_replay,
        oracle_guard_mode=_resolve_oracle_guard_mode(cfg),
    )


class _ReplayOnlyProvider:
    """Zero-secret fallback provider used in `--reinwright-cache=replay` when no LLM API key is set."""

    name = "replay-only"
    provider_name = "replay-only"
    model = "replay-cache"

    def decide_action(self, **kwargs: Any) -> Any:
        from reinwright.exceptions import ReplayCacheError

        raise ReplayCacheError(
            "No LLM API key configured in `--reinwright-cache=replay` mode; "
            "all actions must be served from the replay cache."
        )

    def extract(self, **kwargs: Any) -> Any:
        from reinwright.exceptions import ReplayCacheError

        raise ReplayCacheError(
            "No LLM API key configured in `--reinwright-cache=replay` mode; "
            "all extractions must be served from the replay cache."
        )


@pytest.fixture
def reinwright_provider(
    reinwright_provider_config: ProviderConfig,
    reinwright_agent_config: AgentConfig,
) -> Generator[LLMProvider, None, None]:
    """Instantiate the configured :class:`LLMProvider` (overrideable in offline tests)."""
    from reinwright.core.providers import create_provider
    from reinwright.exceptions import ProviderError

    try:
        provider: LLMProvider = create_provider(reinwright_provider_config)
    except ProviderError:
        if reinwright_agent_config.cache_mode == CacheMode.REPLAY:
            provider = _ReplayOnlyProvider()
        else:
            raise
    try:
        yield provider
    finally:
        close_fn = getattr(provider, "close", None)
        if callable(close_fn):
            with contextlib.suppress(Exception):
                close_fn()


@pytest.fixture
def reinwright_api_transport() -> httpx.BaseTransport | None:
    """Optional `httpx.BaseTransport` override for offline `api` / `ai_api` tests."""
    return None


@pytest.fixture
def reinwright_async_api_transport() -> httpx.AsyncBaseTransport | None:
    """Optional `httpx.AsyncBaseTransport` override for offline `async_api_client` tests."""
    return None


@pytest.fixture
def reinwright_asgi_app() -> Any:
    """Optional ASGI 3.0 callable override for in-process `api` tests (FastAPI/Starlette/ASGI)."""
    return None


@pytest.fixture
def reinwright_wsgi_app() -> Any:
    """Optional WSGI callable override for in-process `api` tests (Flask/Django/WSGI)."""
    return None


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
    from reinwright.core.mobile import AppiumW3CDriver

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


@pytest.fixture
def reinwright_driver(
    request: pytest.FixtureRequest,
    reinwright_agent_config: AgentConfig,
) -> Generator[BrowserDriver, None, None]:
    """Lazily launch a Playwright browser or polymorphic mobile driver.

    When ``--reinwright-platform`` is ``android`` or ``ios``, delegates to
    :func:`mobile_driver` so tests requesting ``(ai, harness)`` work
    polymorphically without changing test code. When ``web`` (default),
    launches :meth:`PlaywrightDriver.launch` with optional ``--reinwright-device``.

    Override this fixture in `conftest.py` with a fake/mock driver for 100% offline
    unit tests. Never runs unless a test requests `reinwright_driver` or `ai`.
    """
    platform = _resolve_platform(request.config)
    if platform in (MobilePlatform.ANDROID, MobilePlatform.IOS):
        driver_mobile: BrowserDriver = request.getfixturevalue("mobile_driver")
        yield driver_mobile
        return

    from reinwright.core.driver import PlaywrightDriver

    browser_name = _resolve_browser(request.config)
    headed = bool(request.config.getoption("--reinwright-headed"))
    device = _resolve_device(request.config)

    driver: PlaywrightDriver | None = None
    try:
        driver = PlaywrightDriver.launch(
            browser_type=browser_name,
            headless=not headed,
            device=device,
            annotate_som=reinwright_agent_config.annotate_som,
            max_elements=reinwright_agent_config.max_dom_elements,
            include_screenshots=reinwright_agent_config.include_screenshots,
        )
        if reinwright_agent_config.allowed_upload_dirs is not None:
            driver._allowed_upload_dirs = tuple(
                Path(d) for d in reinwright_agent_config.allowed_upload_dirs
            )
        yield driver
    finally:
        if driver is not None:
            with contextlib.suppress(Exception):
                driver.close()


def _build_evidence_with_cached_report(
    active_harness: AssertionHarness,
    *,
    cached_report: VerificationReport | None,
    status: TestStatus | None,
    error_message: str | None,
    metadata: dict[str, Any],
) -> TestEvidence:
    """Build ``TestEvidence``, reusing *cached_report* to avoid redundant ``evaluate()`` calls."""
    if cached_report is None:
        return active_harness.build_evidence(
            status=status,
            error_message=error_message,
            metadata=metadata,
        )
    had_instance_attr = "evaluate" in active_harness.__dict__
    prev_attr = active_harness.__dict__.get("evaluate")
    active_harness.evaluate = lambda: cached_report  # type: ignore[method-assign]
    try:
        return active_harness.build_evidence(
            status=status,
            error_message=error_message,
            metadata=metadata,
        )
    finally:
        if had_instance_attr:
            active_harness.__dict__["evaluate"] = prev_attr
        else:
            active_harness.__dict__.pop("evaluate", None)


@pytest.fixture
def harness(request: pytest.FixtureRequest) -> Generator[AssertionHarness, None, None]:
    """Deterministic Human Assertion Harness, decoupled from Playwright launch.

    Automatically attaches `reinwright_driver` only when the test requests
    `reinwright_driver` or `ai`, so API-only `(api, harness)` tests never start
    a browser.
    """
    _ensure_reinwright_session_initialized(request.config)
    from reinwright.harness.assertions import AssertionHarness

    update_baselines = bool(request.config.getoption("--reinwright-update-baselines"))
    update_contracts = bool(request.config.getoption("--reinwright-update-contracts"))
    trace_mode = _resolve_trace_mode(request.config)
    active_harness = AssertionHarness(
        driver=None,
        test_name=request.node.nodeid,
        update_visual_baselines=update_baselines,
        update_contract_baselines=update_contracts,
    )
    _stash_set(
        request.node,
        _STASH_TRACE_STOPPER,
        None,
        legacy_attr="_reinwright_trace_stopper",
    )
    _stash_set(
        request.node,
        _STASH_TRACE_REL_PATH,
        None,
        legacy_attr="_reinwright_trace_rel_path",
    )
    _stash_set(request.node, _STASH_TEARDOWN_REPORT, None)
    _stash_set(request.node, _STASH_TEARDOWN_ERROR, None)
    _stash_set(request.node, _STASH_PAGE_VIEWPORT, None)

    if "reinwright_driver" in request.fixturenames or "ai" in request.fixturenames:
        driver: BrowserDriver = request.getfixturevalue("reinwright_driver")
        active_harness.attach_driver(driver)
        if trace_mode in ("on-failure", "all"):
            start_tracing_fn = getattr(driver, "start_tracing", None)
            stop_tracing_fn = getattr(driver, "stop_tracing", None)
            if callable(start_tracing_fn) and callable(stop_tracing_fn):
                started = False
                with contextlib.suppress(Exception):
                    started = bool(start_tracing_fn())
                if started:
                    _stash_set(
                        request.node,
                        _STASH_TRACE_STOPPER,
                        stop_tracing_fn,
                        legacy_attr="_reinwright_trace_stopper",
                    )
    elif "mobile_driver" in request.fixturenames:
        mobile_drv: BrowserDriver = request.getfixturevalue("mobile_driver")
        active_harness.attach_driver(mobile_drv)

    _stash_set(
        request.node,
        _STASH_HARNESS,
        active_harness,
        legacy_attr="_reinwright_harness",
    )
    _stash_set(
        request.node,
        _STASH_VERIFIED_IN_CALL,
        False,
        legacy_attr="_reinwright_verified_in_call",
    )
    _stash_set(
        request.node,
        _STASH_CALL_ERROR,
        None,
        legacy_attr="_reinwright_call_error",
    )
    post_cleanups: list[Callable[[], None]] = []
    _stash_set(
        request.node,
        _STASH_POST_EVIDENCE_CLEANUPS,
        post_cleanups,
        legacy_attr="_reinwright_post_evidence_cleanups",
    )

    yield active_harness

    try:
        teardown_error = _finalize_item_evidence(
            request.node,
            active_harness,
            fixturenames=request.fixturenames,
            trace_mode=trace_mode,
            request=request,
        )
        if teardown_error is not None:
            raise teardown_error
    finally:
        leftover_stopper = _stash_get(
            request.node,
            _STASH_TRACE_STOPPER,
            None,
            legacy_attr="_reinwright_trace_stopper",
        )
        if callable(leftover_stopper):
            _stash_set(
                request.node,
                _STASH_TRACE_STOPPER,
                None,
                legacy_attr="_reinwright_trace_stopper",
            )
            with contextlib.suppress(Exception):
                leftover_stopper(None)
        for cleanup in reversed(post_cleanups):
            with contextlib.suppress(Exception):
                cleanup()


def _has_fixture(request: pytest.FixtureRequest, name: str) -> bool:
    """Return True if a pytest fixture named *name* is defined for this test node."""
    if name in request.fixturenames:
        return True
    fm = getattr(request, "_fixturemanager", None)
    getfixturedefs = getattr(fm, "getfixturedefs", None)
    if callable(getfixturedefs):
        try:
            defs = getfixturedefs(name, request.node)
            if defs:
                return True
        except TypeError:
            with contextlib.suppress(Exception):
                defs = getfixturedefs(name, request.node.nodeid)
                if defs:
                    return True
        except Exception:
            return False
    return False


@pytest.fixture
def zero_trust_page(
    request: pytest.FixtureRequest,
    harness: AssertionHarness,
) -> Generator[Any, None, None]:
    """Drop-in Zero-Trust Playwright `Page` fixture with 0 LLM calls (`$0.00`).

    Reuses an existing `page` fixture (e.g. from `pytest-playwright` or a user's
    `conftest.py`) when available; otherwise lazily launches a standalone
    Playwright browser/context/page and closes it cleanly after evidence capture.

    Never initializes `AIDriver` or any `LLMProvider`, and never closes a
    user-provided `page`.
    """
    pw: Any = None
    browser: Any = None
    context: Any = None
    owned_page: Any = None
    bridge: Any = None
    yielded = False
    trace_mode = _resolve_trace_mode(request.config)
    page_trace_stopper: Callable[[Path | None], Path | None] | None = None

    def _close_standalone() -> None:
        nonlocal owned_page, context, browser, pw
        for resource in (owned_page, context, browser):
            if resource is not None:
                with contextlib.suppress(Exception):
                    resource.close()
        owned_page = None
        context = None
        browser = None
        if pw is not None:
            with contextlib.suppress(Exception):
                pw.stop()
            pw = None

    try:
        reused_driver_page: Any = None
        if harness._driver is not None:
            reused_driver_page = getattr(harness._driver, "page", None) or getattr(
                harness._driver, "_page", None
            )

        if reused_driver_page is not None:
            page = reused_driver_page
            yielded = True
            yield page
            return

        if _has_fixture(request, "page"):
            page = request.getfixturevalue("page")
        else:
            try:
                from playwright.sync_api import sync_playwright
            except ImportError as exc:
                raise ImportError(
                    "Playwright is required for the managed browser pytest fixture. "
                    'Install it with: pip install "reinwright[web]"'
                ) from exc

            browser_name = _resolve_browser(request.config)
            headed = bool(request.config.getoption("--reinwright-headed"))
            device = _resolve_device(request.config)
            context_kwargs: dict[str, Any] = {}
            if device:
                from reinwright.core.driver import build_device_context_options

                context_kwargs = build_device_context_options(device)
            pw = sync_playwright().start()
            launcher = getattr(pw, browser_name)
            browser = launcher.launch(headless=not headed)
            context = browser.new_context(**context_kwargs)
            owned_page = context.new_page()
            page = owned_page

        _stash_set(
            request.node,
            _STASH_DROPIN_MODE,
            True,
            legacy_attr="_reinwright_dropin_mode",
        )
        harness.attach(page)
        bridge = harness.playwright_bridge
        if trace_mode in ("on-failure", "all"):
            page_trace_stopper = _start_page_tracing(page)
            if page_trace_stopper is not None:
                _stash_set(
                    request.node,
                    _STASH_TRACE_STOPPER,
                    page_trace_stopper,
                    legacy_attr="_reinwright_trace_stopper",
                )
        yielded = True
        yield page
    finally:
        if bridge is not None:
            with contextlib.suppress(Exception):
                bridge.detach()
        if owned_page is None and page_trace_stopper is not None:
            rep_setup = _stash_get(
                request.node,
                _STASH_REP_SETUP,
                None,
                legacy_attr="_reinwright_rep_setup",
            )
            rep_call = _stash_get(
                request.node,
                _STASH_REP_CALL,
                None,
                legacy_attr="_reinwright_rep_call",
            )
            setup_failed = rep_setup is not None and rep_setup.failed
            call_failed = rep_call is not None and rep_call.failed
            skipped = (rep_setup is not None and rep_setup.skipped) or (
                rep_call is not None and rep_call.skipped
            )
            zt_failed = harness._last_report is not None and not harness._last_report.passed
            if (
                trace_mode == "on-failure"
                and not zt_failed
                and not setup_failed
                and not call_failed
                and not skipped
                and harness._last_report is None
            ):
                with contextlib.suppress(Exception):
                    evaluated = harness.evaluate()
                    _stash_set(request.node, _STASH_TEARDOWN_REPORT, evaluated)
                    zt_failed = not evaluated.passed
            rel_trace = _finalize_trace_recording(
                request,
                trace_mode=trace_mode,
                test_failed=setup_failed or call_failed or zt_failed,
            )
            if rel_trace:
                _stash_set(
                    request.node,
                    _STASH_TRACE_REL_PATH,
                    rel_trace,
                    legacy_attr="_reinwright_trace_rel_path",
                )
        if owned_page is not None or context is not None or browser is not None or pw is not None:
            deferred = False
            if yielded:
                post_cleanups = _stash_get(
                    request.node,
                    _STASH_POST_EVIDENCE_CLEANUPS,
                    None,
                    legacy_attr="_reinwright_post_evidence_cleanups",
                )
                if isinstance(post_cleanups, list):
                    post_cleanups.append(_close_standalone)
                    deferred = True
            if not deferred:
                if page_trace_stopper is not None:
                    _stash_set(
                        request.node,
                        _STASH_TRACE_STOPPER,
                        None,
                        legacy_attr="_reinwright_trace_stopper",
                    )
                    with contextlib.suppress(Exception):
                        page_trace_stopper(None)
                _close_standalone()


@pytest.fixture
def ai(
    request: pytest.FixtureRequest,
    reinwright_driver: BrowserDriver,
    reinwright_provider: LLMProvider,
    reinwright_agent_config: AgentConfig,
    harness: AssertionHarness,
) -> AIDriver:
    """Bounded AI actuator & typed sensor wired to the active driver and harness."""
    from reinwright.core.agent import AIDriver

    harness.attach_driver(reinwright_driver)
    return AIDriver(
        reinwright_driver,
        reinwright_provider,
        config=reinwright_agent_config,
        hooks=[harness],
        test_name=request.node.nodeid,
    )


@pytest.fixture
def api(
    request: pytest.FixtureRequest,
    harness: AssertionHarness,
    reinwright_api_transport: httpx.BaseTransport | None,
    reinwright_asgi_app: Any,
    reinwright_wsgi_app: Any,
) -> Generator[ReinwrightAPIClient, None, None]:
    """Deterministic HTTP/GraphQL API client wired to `harness` network & assertion trails."""
    from reinwright.api.client import ReinwrightAPIClient

    base_url = _resolve_api_base_url(request.config)
    if reinwright_api_transport is not None:
        client = ReinwrightAPIClient(
            base_url=base_url,
            transport=reinwright_api_transport,
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        )
    elif reinwright_asgi_app is not None:
        client = ReinwrightAPIClient.from_asgi(
            reinwright_asgi_app,
            base_url=base_url or "http://testserver",
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        )
    elif reinwright_wsgi_app is not None:
        client = ReinwrightAPIClient.from_wsgi(
            reinwright_wsgi_app,
            base_url=base_url or "http://testserver",
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        )
    else:
        client = ReinwrightAPIClient(
            base_url=base_url,
            transport=None,
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        )
    try:
        yield client
    finally:
        with contextlib.suppress(Exception):
            client.close()


@pytest.fixture
def async_harness(
    request: pytest.FixtureRequest,
    harness: AssertionHarness,
) -> Generator[AsyncAssertionHarness, None, None]:
    """Async Zero-Trust assertion harness composing the per-test ``harness``.

    Defined as a standard pytest generator fixture so it works seamlessly both
    with ``pytest-asyncio`` / ``anyio`` (in ``async def`` tests) and without
    ``pytest-asyncio`` installed (in ``asyncio.run(...)`` tests or collection).
    """
    from reinwright.harness.async_harness import AsyncAssertionHarness

    wrapped = AsyncAssertionHarness(
        test_name=request.node.nodeid,
        sync_harness=harness,
    )
    try:
        yield wrapped
    finally:
        wrapped._detach_sync()


@pytest.fixture
def async_api_client(
    request: pytest.FixtureRequest,
    harness: AssertionHarness,
    reinwright_async_api_transport: httpx.AsyncBaseTransport | None,
    reinwright_asgi_app: Any,
) -> Generator[AsyncReinwrightAPIClient, None, None]:
    """Native async HTTP/GraphQL/SSE API client wired to ``harness`` telemetry.

    Works seamlessly with ``async with async_api_client as client:`` or direct
    ``await async_api_client.get(...)`` calls, both with and without
    ``pytest-asyncio`` installed.
    """
    from reinwright.api.async_client import AsyncReinwrightAPIClient

    base_url = _resolve_api_base_url(request.config)
    if reinwright_async_api_transport is not None:
        client = AsyncReinwrightAPIClient(
            base_url=base_url,
            transport=reinwright_async_api_transport,
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        )
    elif reinwright_asgi_app is not None:
        client = AsyncReinwrightAPIClient.from_asgi(
            reinwright_asgi_app,
            base_url=base_url or "http://testserver",
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        )
    else:
        client = AsyncReinwrightAPIClient(
            base_url=base_url,
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        )
    try:
        yield client
    finally:
        if not client.closed:
            owner_loop = getattr(client, "_loop", None)
            running_loop: asyncio.AbstractEventLoop | None = None
            with contextlib.suppress(RuntimeError):
                running_loop = asyncio.get_running_loop()

            if running_loop is not None and (owner_loop is None or owner_loop is running_loop):
                with contextlib.suppress(Exception):
                    task = running_loop.create_task(client.aclose())
                    _PENDING_ASYNC_CLOSE_TASKS.add(task)
                    task.add_done_callback(_PENDING_ASYNC_CLOSE_TASKS.discard)
            elif (
                running_loop is None
                and owner_loop is not None
                and not owner_loop.is_closed()
                and not owner_loop.is_running()
            ):
                with contextlib.suppress(Exception):
                    owner_loop.run_until_complete(client.aclose())
            else:
                # Never call asyncio.run(client.aclose()) on a brand-new event loop
                # after the test's event loop is already closed.
                client._close_sync_fallback()


@pytest.fixture
def ai_api(
    request: pytest.FixtureRequest,
    api: ReinwrightAPIClient,
    reinwright_provider: LLMProvider,
    harness: AssertionHarness,
) -> AIAPIExplorer:
    """Bounded AI API probe explorer wired to the active `api` client and LLM provider."""
    from reinwright.api.explorer import AIAPIExplorer

    return AIAPIExplorer(
        api,
        reinwright_provider,
        oracle_guard_mode=_resolve_oracle_guard_mode(request.config),
        on_oracle_event=harness.record_oracle_violation,
    )


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Persist collected TestEvidence JSON and generate HTML/JUnit/SARIF reports."""
    if _is_collect_only(session.config):
        return

    evidences = _stash_get(
        session.config,
        _STASH_EVIDENCES,
        [],
        legacy_attr=_EVIDENCES_KEY,
    )
    is_xdist_ctrl = _is_xdist_controller(session.config)
    if (
        not evidences
        and not _stash_get(session.config, _STASH_SESSION_INITIALIZED, False)
        and not _has_reinwright_config_options(session.config)
        and not is_xdist_ctrl
    ):
        return

    from reinwright.harness.xdist_merge import (
        discover_worker_shards,
        generate_merged_reports,
        save_worker_shard,
    )
    report_dir = _resolve_report_dir(session.config)
    worker_id = os.environ.get("PYTEST_XDIST_WORKER")

    if worker_id:
        if not evidences:
            return
        screenshot_mode = _resolve_screenshot_mode(session.config)
        save_worker_shard(
            evidences,
            report_dir,
            worker_id,
            also_write_legacy_workers_dir=False,
            screenshot_mode=screenshot_mode,
        )
        return

    has_worker_files = bool(discover_worker_shards(report_dir))
    if not evidences and not has_worker_files:
        return

    screenshot_mode = _resolve_screenshot_mode(session.config)
    junit_target = _resolve_junit_path(session.config)
    sarif_target = _resolve_sarif_path(session.config)
    merged_evidences, report_paths = generate_merged_reports(
        report_dir,
        local_evidences=evidences,
        junit_path=junit_target,
        sarif_path=sarif_target,
        screenshot_mode=screenshot_mode,
    )
    if not merged_evidences:
        return

    custom_html_path = _resolve_report_html_path(session.config)
    if (
        custom_html_path is not None
        and custom_html_path.suffix.lower() in {".html", ".htm"}
        and custom_html_path.resolve() != report_paths[1].resolve()
    ):
        from reinwright.reporter.html_report import generate_html_report

        written_custom = generate_html_report(
            merged_evidences,
            custom_html_path,
            external_assets=(screenshot_mode == "external"),
            screenshot_mode=screenshot_mode,
        )
        report_paths = (report_paths[0], written_custom, report_paths[2], report_paths[3])

    _stash_set(
        session.config,
        _STASH_EVIDENCES,
        merged_evidences,
        legacy_attr=_EVIDENCES_KEY,
    )
    _stash_set(
        session.config,
        _STASH_REPORT_PATHS,
        report_paths,
        legacy_attr=_REPORT_PATHS_KEY,
    )


def pytest_terminal_summary(
    terminalreporter: Any,
    exitstatus: int,
    config: pytest.Config,
) -> None:
    """Print a concise Zero-Trust evidence summary and generated report paths."""
    if os.environ.get("PYTEST_XDIST_WORKER") or _is_collect_only(config):
        return

    evidences = _stash_get(
        config,
        _STASH_EVIDENCES,
        [],
        legacy_attr=_EVIDENCES_KEY,
    )
    if not evidences and (
        _stash_get(config, _STASH_SESSION_INITIALIZED, False)
        or _has_reinwright_config_options(config)
        or _is_xdist_controller(config)
    ):
        from reinwright.harness.xdist_merge import discover_worker_shards, merge_worker_shards

        report_dir = _resolve_report_dir(config)
        if discover_worker_shards(report_dir):
            with contextlib.suppress(Exception):
                evidences = merge_worker_shards(report_dir)

    if not evidences:
        return

    terminalreporter.section("Reinwright Zero-Trust Evidence", sep="-")
    try:
        from reinwright.reporter.summary import format_terminal_summary

        summary_text = format_terminal_summary(evidences)
    except Exception:
        passed = sum(1 for item in evidences if item.status == TestStatus.PASSED)
        skipped = sum(1 for item in evidences if item.status == TestStatus.SKIPPED)
        failed = len(evidences) - passed - skipped
        summary_text = (
            f"Tests recorded: {len(evidences)} "
            f"({passed} passed, {failed} failed, {skipped} skipped)"
        )

    for line in summary_text.splitlines():
        terminalreporter.write_line(line)

    report_paths = _stash_get(
        config,
        _STASH_REPORT_PATHS,
        None,
        legacy_attr=_REPORT_PATHS_KEY,
    )
    if report_paths is not None:
        evidence_path, html_path, junit_path, sarif_path = report_paths
        terminalreporter.write_line(f"Evidence JSON : {evidence_path}")
        terminalreporter.write_line(f"HTML Report   : {html_path}")
        if junit_path is not None:
            terminalreporter.write_line(f"JUnit XML     : {junit_path}")
        if sarif_path is not None:
            terminalreporter.write_line(f"SARIF Report  : {sarif_path}")
