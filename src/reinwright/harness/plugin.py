"""Native pytest11 plugin for Reinwright ("AI Drives, Human Judges").

Provides:
- CLI options & ini/environment configuration resolution.
- Lazy `reinwright_driver` (Playwright never starts for plain unit tests).
- `harness` (`AssertionHarness`) and `ai` (`AIDriver`) fixtures.
- Automatic Zero-Trust verification at the end of every test call so a test
  never silently passes when invariants or network contracts are violated.
- Session-level `evidence.json` + standalone `report.html` generation and
  terminal summary output.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Generator
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from reinwright.exceptions import ZeroTrustViolationError
from reinwright.harness.assertions import AssertionHarness
from reinwright.types import (
    AgentConfig,
    ProviderConfig,
    ProviderName,
    TestEvidence,
    TestStatus,
)

if TYPE_CHECKING:
    from reinwright.core.agent import AIDriver
    from reinwright.protocols import BrowserDriver, LLMProvider

_EVIDENCES_KEY = "_reinwright_evidences"
_REPORT_PATHS_KEY = "_reinwright_report_paths"


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register Reinwright CLI flags and pytest ini options."""
    group = parser.getgroup("reinwright", "Reinwright Zero-Trust AI E2E testing")
    group.addoption(
        "--reinwright-provider",
        action="store",
        default=None,
        help="LLM provider: openai, anthropic, gemini, mock (env: REINWRIGHT_PROVIDER, default: openai).",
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
        "--reinwright-report-dir",
        action="store",
        default=None,
        help="Directory for evidence.json and standalone HTML report (default: .reinwright-report).",
    )
    group.addoption(
        "--reinwright-no-auto-verify",
        action="store_true",
        default=False,
        help="Disable automatic Zero-Trust verification at test completion.",
    )

    parser.addini(
        "reinwright_provider",
        "Default Reinwright LLM provider (openai, anthropic, gemini, mock).",
        default="",
    )
    parser.addini(
        "reinwright_model",
        "Default Reinwright LLM model.",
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
        "reinwright_report_dir",
        "Default output directory for Reinwright evidence reports.",
        default="",
    )


def pytest_configure(config: pytest.Config) -> None:
    """Initialize per-session evidence storage and register custom markers."""
    setattr(config, _EVIDENCES_KEY, [])
    setattr(config, _REPORT_PATHS_KEY, None)
    config.addinivalue_line(
        "markers",
        "reinwright: Zero-Trust AI E2E browser test driven by Reinwright.",
    )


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


def _resolve_report_dir(config: pytest.Config) -> Path:
    raw = (
        config.getoption("--reinwright-report-dir")
        or _get_ini_str(config, "reinwright_report_dir")
        or ".reinwright-report"
    )
    return Path(str(raw))


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Generator[None, None, None]:
    """Automatically run Zero-Trust verification at the end of passing test calls."""
    outcome = yield
    if outcome.excinfo is not None:
        return

    active_harness: AssertionHarness | None = getattr(item, "_reinwright_harness", None)
    if active_harness is None:
        return
    if item.config.getoption("--reinwright-no-auto-verify"):
        return

    item._reinwright_verified_in_call = True  # type: ignore[attr-defined]
    try:
        active_harness.verify()
    except ZeroTrustViolationError as exc:
        item._reinwright_call_error = exc  # type: ignore[attr-defined]
        outcome.force_exception(exc)


@pytest.hookimpl(tryfirst=True, hookwrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item,
    call: pytest.CallInfo[Any],
) -> Generator[None, None, None]:
    """Record phase outcomes on the pytest item so fixture teardown sees call status."""
    outcome = yield
    rep = outcome.get_result()
    setattr(item, f"_reinwright_rep_{rep.when}", rep)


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


@pytest.fixture
def reinwright_provider_config(request: pytest.FixtureRequest) -> ProviderConfig:
    """Resolve :class:`ProviderConfig` from CLI flags, env vars, and pytest ini."""
    cfg = request.config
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
    return AgentConfig(
        max_steps=_resolve_max_steps(cfg),
        timeout_s=_resolve_timeout(cfg),
    )


@pytest.fixture
def reinwright_provider(reinwright_provider_config: ProviderConfig) -> LLMProvider:
    """Instantiate the configured :class:`LLMProvider` (overrideable in offline tests)."""
    from reinwright.core.providers import create_provider

    return create_provider(reinwright_provider_config)


@pytest.fixture
def reinwright_driver(
    request: pytest.FixtureRequest,
    reinwright_agent_config: AgentConfig,
) -> Generator[BrowserDriver, None, None]:
    """Lazily launch a Playwright browser and yield a :class:`PlaywrightDriver`.

    Override this fixture in `conftest.py` with a fake/mock driver for 100% offline
    unit tests. Never runs unless a test requests `reinwright_driver`, `harness`, or `ai`.
    """
    from playwright.sync_api import sync_playwright

    from reinwright.core.driver import PlaywrightDriver

    browser_name = _resolve_browser(request.config)
    headed = bool(request.config.getoption("--reinwright-headed"))

    pw = sync_playwright().start()
    browser = None
    context = None
    driver: PlaywrightDriver | None = None
    try:
        launcher = getattr(pw, browser_name)
        browser = launcher.launch(headless=not headed)
        context = browser.new_context()
        page = context.new_page()
        driver = PlaywrightDriver(
            page,
            annotate_som=reinwright_agent_config.annotate_som,
            max_elements=reinwright_agent_config.max_dom_elements,
            include_screenshots=reinwright_agent_config.include_screenshots,
        )
        yield driver
    finally:
        if driver is not None:
            with contextlib.suppress(Exception):
                driver.close()
        if context is not None:
            with contextlib.suppress(Exception):
                context.close()
        if browser is not None:
            with contextlib.suppress(Exception):
                browser.close()
        with contextlib.suppress(Exception):
            pw.stop()


@pytest.fixture
def harness(
    request: pytest.FixtureRequest,
    reinwright_driver: BrowserDriver,
) -> Generator[AssertionHarness, None, None]:
    """Deterministic Human Assertion Harness wired to the active browser driver."""
    active_harness = AssertionHarness(
        driver=reinwright_driver,
        test_name=request.node.nodeid,
    )
    request.node._reinwright_harness = active_harness  # type: ignore[attr-defined]
    request.node._reinwright_verified_in_call = False  # type: ignore[attr-defined]
    request.node._reinwright_call_error = None  # type: ignore[attr-defined]

    yield active_harness

    rep_call: pytest.TestReport | None = getattr(request.node, "_reinwright_rep_call", None)
    call_failed = rep_call is not None and rep_call.failed
    verified_in_call = bool(getattr(request.node, "_reinwright_verified_in_call", False))
    no_auto_verify = bool(request.config.getoption("--reinwright-no-auto-verify"))
    call_error: Exception | None = getattr(request.node, "_reinwright_call_error", None)

    teardown_error: ZeroTrustViolationError | None = None
    if not call_failed and not verified_in_call and not no_auto_verify:
        try:
            active_harness.verify()
        except ZeroTrustViolationError as exc:
            teardown_error = exc

    status: TestStatus | None = None
    error_message: str | None = None
    if call_failed:
        status = TestStatus.FAILED
        if call_error is not None:
            error_message = str(call_error)
        elif rep_call is not None:
            error_message = _extract_failure_message(rep_call)
    elif teardown_error is not None:
        status = TestStatus.FAILED
        error_message = str(teardown_error)

    evidence = active_harness.build_evidence(
        status=status,
        error_message=error_message,
        metadata={
            "nodeid": request.node.nodeid,
            "provider": _resolve_provider_name(request.config).value,
            "browser": _resolve_browser(request.config),
        },
    )
    evidences: list[TestEvidence] = getattr(request.config, _EVIDENCES_KEY, [])
    evidences.append(evidence)
    setattr(request.config, _EVIDENCES_KEY, evidences)

    if teardown_error is not None:
        raise teardown_error


@pytest.fixture
def ai(
    reinwright_driver: BrowserDriver,
    reinwright_provider: LLMProvider,
    reinwright_agent_config: AgentConfig,
    harness: AssertionHarness,
) -> AIDriver:
    """Bounded AI actuator & typed sensor wired to the active driver and harness."""
    from reinwright.core.agent import AIDriver

    return AIDriver(
        reinwright_driver,
        reinwright_provider,
        config=reinwright_agent_config,
        hooks=[harness],
    )


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Persist collected TestEvidence JSON and generate standalone HTML report."""
    evidences: list[TestEvidence] = getattr(session.config, _EVIDENCES_KEY, [])
    if not evidences:
        return

    report_dir = _resolve_report_dir(session.config)
    report_dir.mkdir(parents=True, exist_ok=True)

    from reinwright.reporter.html_report import generate_html_report
    from reinwright.reporter.summary import save_evidence

    evidence_path = save_evidence(evidences, report_dir / "evidence.json")
    html_path = generate_html_report(evidences, report_dir / "report.html")
    setattr(session.config, _REPORT_PATHS_KEY, (evidence_path, html_path))


def pytest_terminal_summary(
    terminalreporter: Any,
    exitstatus: int,
    config: pytest.Config,
) -> None:
    """Print a concise Zero-Trust evidence summary and report paths."""
    evidences: list[TestEvidence] = getattr(config, _EVIDENCES_KEY, [])
    if not evidences:
        return

    terminalreporter.section("Reinwright Zero-Trust Evidence", sep="-")
    try:
        from reinwright.reporter.summary import format_terminal_summary

        summary_text = format_terminal_summary(evidences)
    except Exception:  # noqa: BLE001
        passed = sum(1 for item in evidences if item.status == TestStatus.PASSED)
        failed = len(evidences) - passed
        summary_text = f"Tests recorded: {len(evidences)} ({passed} passed, {failed} failed)"

    for line in summary_text.splitlines():
        terminalreporter.write_line(line)

    report_paths = getattr(config, _REPORT_PATHS_KEY, None)
    if report_paths is not None:
        evidence_path, html_path = report_paths
        terminalreporter.write_line(f"Evidence JSON : {evidence_path}")
        terminalreporter.write_line(f"HTML Report   : {html_path}")
