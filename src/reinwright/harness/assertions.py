"""Deterministic Human Assertion Harness for Reinwright ("AI Drives, Human Judges").

Observes the real browser runtime via :class:`BrowserDriver`, records every AI step,
typed extraction, and token usage through :class:`HarnessHook`, exposes
deterministic browser-state assertions, API/WebSocket/OpenAPI/CDC contracts, visual
regression diffs, Core Web Vitals, load SLA tests, accessibility & security audits,
and enforces Zero-Trust verification.
"""

from __future__ import annotations

import contextlib
import inspect
import io
import re
import threading
import weakref
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from reinwright.api.security_probes import run_auth_matrix, run_idempotency_probe
from reinwright.audits.a11y import run_a11y_audit
from reinwright.audits.mobile_a11y import MobileA11yAuditor
from reinwright.audits.security import run_security_audit
from reinwright.contracts.cdc import ContractRecorder
from reinwright.contracts.fuzzer import run_openapi_fuzz
from reinwright.contracts.openapi import OpenAPIValidator
from reinwright.contracts.realtime import RealtimeContractMatcher, RealtimeContractRule
from reinwright.contracts.snapshot import compare_traffic_against_snapshot
from reinwright.core.chaos import ChaosConfig, ChaosProfile, NetworkChaosController
from reinwright.core.visual import compare_screenshots, default_mobile_mask_regions
from reinwright.exceptions import (
    AccessibilityViolationError,
    ContractViolationError,
    InvariantViolationError,
    NetworkContractError,
    ReinwrightError,
    SecurityViolationError,
    SLABudgetError,
    VisualRegressionError,
    ZeroTrustViolationError,
)
from reinwright.harness.evaluator import (
    RegisteredNetworkRule,
    ZeroTrustEvaluator,
    _is_ignored,
)
from reinwright.harness.oracles import SQLOracle, WebhookCall, WebhookCaptureServer
from reinwright.harness.oracles import expect_webhook as _expect_webhook
from reinwright.harness.playwright_bridge import attach_playwright_page
from reinwright.harness.upstream_mock import UpstreamChaosProfile, UpstreamMockServer
from reinwright.perf.journey_bridge import records_to_load_targets
from reinwright.perf.load_runner import LoadRunner
from reinwright.perf.web_vitals import collect_web_vitals as _collect_web_vitals
from reinwright.protocols import BrowserDriver
from reinwright.redaction import redact_inline_secrets
from reinwright.types import (
    A11yImpact,
    A11yReport,
    AppLogRecord,
    AssertionResult,
    AuthMatrixCase,
    AuthMatrixReport,
    CDCContract,
    ContractViolation,
    ExtractionRecord,
    FuzzReport,
    GoalResult,
    IdempotencyReport,
    InvariantConfig,
    InvariantViolation,
    LoadTarget,
    LoadTestConfig,
    LoadTestResult,
    MaskRegion,
    MobileA11yReport,
    MobilePlatform,
    MockRouteConfig,
    NetworkExpectation,
    NetworkRecord,
    OracleGuardEvent,
    SchemaDriftItem,
    SecurityReport,
    SLABudget,
    StepRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
    VerificationReport,
    VisualDiffResult,
    WebSocketMessageRecord,
    WebVitalsReport,
    utc_now,
)

if TYPE_CHECKING:
    from reinwright.harness.playwright_bridge import PlaywrightZeroTrustBridge

_UNSET: Any = object()


def _schema_name(schema: Any) -> str | None:
    if schema is None:
        return None
    name = getattr(schema, "__name__", None)
    if isinstance(name, str) and name:
        return name
    return str(schema)


def _format_failure_report(test_name: str, report: VerificationReport) -> str:
    lines = [
        f"Zero-Trust verification failed for {test_name!r} ({len(report.all_failures)} failure(s)):"
    ]
    for item in report.all_failures:
        lines.append(f"  - {item}")
    return "\n".join(lines)


def _aggregate_usages(usages: Sequence[TokenUsage]) -> TokenUsage | None:
    if not usages:
        return None
    prompt_tokens = sum(u.prompt_tokens for u in usages)
    completion_tokens = sum(u.completion_tokens for u in usages)
    total_tokens = sum(u.total_tokens for u in usages)
    cost_usd = sum(u.cost_usd for u in usages)
    cache_creation_tokens = sum(u.cache_creation_tokens for u in usages)
    cache_read_tokens = sum(u.cache_read_tokens for u in usages)
    model = next((u.model for u in reversed(usages) if u.model), "")
    provider = next((u.provider for u in reversed(usages) if u.provider), "")
    all_cached = all(u.cached for u in usages)
    return TokenUsage(
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
        cost_usd=cost_usd,
        model=model,
        provider=provider,
        cached=all_cached,
        cache_creation_tokens=cache_creation_tokens,
        cache_read_tokens=cache_read_tokens,
    )


class _HarnessChaosController(NetworkChaosController):
    """NetworkChaosController bound to an AssertionHarness negative-probe scope."""

    def __init__(
        self,
        target: Any,
        config: ChaosConfig,
        *,
        harness: AssertionHarness,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        super().__init__(target, config, sleep_fn=sleep_fn)
        self._harness = harness
        self._probe_active = False

    def activate(self) -> NetworkChaosController:
        result = super().activate()
        with self._harness._lock:
            if self.active and not self._probe_active:
                self._harness._negative_probe_depth += 1
                self._probe_active = True
        return result

    def deactivate(self) -> None:
        try:
            super().deactivate()
        finally:
            with self._harness._lock:
                if self._probe_active:
                    self._harness._negative_probe_depth = max(
                        0, self._harness._negative_probe_depth - 1
                    )
                    self._probe_active = False


class AssertionHarness:
    """Deterministic human oracle and runtime observer for Reinwright tests.

    Implements :class:`reinwright.protocols.HarnessHook` so :class:`AIDriver`
    reports every goal, driving step, typed extraction, and token telemetry
    directly to the harness.
    """

    def __init__(
        self,
        driver: BrowserDriver | None = None,
        *,
        test_name: str = "unnamed_test",
        invariants: InvariantConfig | None = None,
        update_visual_baselines: bool = False,
        update_contract_baselines: bool = False,
    ) -> None:
        self._lock = threading.RLock()
        self._driver: BrowserDriver | None = None
        self._attached_drivers: weakref.WeakSet[Any] = weakref.WeakSet()
        self._attached_non_weakref_drivers: list[Any] = []
        self._playwright_bridge: PlaywrightZeroTrustBridge | None = None
        self.test_name = test_name
        self._started_at = utc_now()
        self._invariants = (invariants or InvariantConfig()).model_copy(deep=True)
        self._invariants_customized = invariants is not None
        self._update_visual_baselines = update_visual_baselines
        self._update_contract_baselines = update_contract_baselines
        self._ignore_http_urls: list[str] = list(self._invariants.ignore_http_urls)
        self._ignore_console_patterns: list[str] = list(self._invariants.ignore_console_patterns)
        self._negative_probe_depth: int = 0

        self._network_expectations: list[NetworkExpectation] = []
        self._network_rules: list[RegisteredNetworkRule] = []
        self._network_records: list[NetworkRecord] = []
        self._console_errors: list[str] = []
        self._page_errors: list[str] = []

        self._goals: list[str] = []
        self._goal_results: list[GoalResult] = []
        self._steps: list[StepRecord] = []
        self._extractions: list[ExtractionRecord] = []
        self._assertions: list[AssertionResult] = []

        self._token_usages: list[TokenUsage] = []
        self._ws_messages: list[WebSocketMessageRecord] = []
        self._realtime_rules: list[RealtimeContractRule] = []
        self._openapi_validators: list[OpenAPIValidator] = []
        self._contract_violations: list[ContractViolation] = []
        self._cdc_contracts: list[CDCContract] = []
        self._visual_diffs: list[VisualDiffResult] = []
        self._web_vitals: list[WebVitalsReport] = []
        self._load_results: list[LoadTestResult] = []
        self._a11y_reports: list[A11yReport] = []
        self._mobile_a11y_reports: list[MobileA11yReport] = []
        self._security_reports: list[SecurityReport] = []
        self._auth_matrix_reports: list[AuthMatrixReport] = []
        self._fuzz_reports: list[FuzzReport] = []
        self._idempotency_reports: list[IdempotencyReport] = []
        self._app_logs: list[AppLogRecord] = []
        self._oracle_violations: list[OracleGuardEvent] = []
        self._last_drained_log_batch: tuple[str, ...] = ()

        self._evaluator = ZeroTrustEvaluator()
        self._last_report: VerificationReport | None = None

        if driver is not None:
            self.attach_driver(driver)

    def _is_driver_attached_unlocked(self, driver: BrowserDriver) -> bool:
        with contextlib.suppress(TypeError):
            if driver in self._attached_drivers:
                return True
        return any(existing is driver for existing in self._attached_non_weakref_drivers)

    def _mark_driver_attached_unlocked(self, driver: BrowserDriver) -> None:
        try:
            self._attached_drivers.add(driver)
        except TypeError:
            if not any(existing is driver for existing in self._attached_non_weakref_drivers):
                self._attached_non_weakref_drivers.append(driver)

    def _unmark_driver_attached_unlocked(self, driver: BrowserDriver) -> None:
        with contextlib.suppress(TypeError):
            self._attached_drivers.discard(driver)
        self._attached_non_weakref_drivers = [
            existing for existing in self._attached_non_weakref_drivers if existing is not driver
        ]

    def attach_driver(self, driver: BrowserDriver) -> None:
        """Attach a :class:`BrowserDriver` and wire runtime observers idempotently."""
        with self._lock:
            if (
                self._playwright_bridge is not None
                and self._playwright_bridge.driver is driver
                and not self._playwright_bridge.attached
            ):
                self._unmark_driver_attached_unlocked(driver)

            already_attached = self._is_driver_attached_unlocked(driver)
            if self._driver is driver and already_attached:
                return

            self._driver = driver
            if already_attached:
                return
            self._mark_driver_attached_unlocked(driver)

        attach_fn = driver.attach_observer
        sig = inspect.signature(attach_fn)
        accepts_ws = "on_ws_message" in sig.parameters or any(
            param.kind == inspect.Parameter.VAR_KEYWORD for param in sig.parameters.values()
        )
        observer_kwargs: dict[str, Any] = {
            "on_network": self.record_network,
            "on_console_error": self.record_console_error,
            "on_page_error": self.record_page_error,
        }
        if accepts_ws:
            observer_kwargs["on_ws_message"] = self.record_ws_message
        try:
            attach_fn(**observer_kwargs)
        except Exception:
            with self._lock:
                self._unmark_driver_attached_unlocked(driver)
            raise

    def attach(self, page: Any, **invariant_overrides: Any) -> AssertionHarness:
        """Attach an existing Playwright `Page` (or `BrowserDriver`) for Zero-Trust checks.

        Enables drop-in 1-line usage on existing Playwright tests with 0 LLM calls
        and `$0.00` token cost::

            harness.attach(page).invariants(no_5xx=True, no_page_errors=True)

        If *page* already implements :class:`BrowserDriver` (exposes both
        ``attach_observer`` and ``execute_action``), delegates to
        :meth:`attach_driver`. Otherwise wraps *page* via
        :func:`attach_playwright_page` without taking ownership of the browser
        or page lifecycle.
        """
        if callable(getattr(page, "attach_observer", None)) and callable(
            getattr(page, "execute_action", None)
        ):
            self.attach_driver(page)
            if invariant_overrides:
                self.invariants(**invariant_overrides)
            return self

        bridge = attach_playwright_page(
            page,
            self,
            invariants=invariant_overrides or None,
        )
        self._playwright_bridge = bridge
        return self

    @property
    def playwright_bridge(self) -> PlaywrightZeroTrustBridge | None:
        """Return the active :class:`PlaywrightZeroTrustBridge`, if attached via :meth:`attach`."""
        return self._playwright_bridge

    # ------------------------------------------------------------------
    # Fluent configuration
    # ------------------------------------------------------------------

    def invariants(
        self,
        *,
        no_console_errors: bool | None = None,
        no_page_errors: bool | None = None,
        no_5xx: bool | None = None,
        no_4xx: bool | None = None,
        no_http_errors: bool | None = None,
        max_failed_requests: int | None = _UNSET,
        allowed_domains: Sequence[str] | None = _UNSET,
        forbidden_url_patterns: Sequence[str] | None = None,
        max_step_duration_ms: float | None = _UNSET,
        max_llm_cost_usd: float | None = _UNSET,
        max_llm_tokens: int | None = _UNSET,
        no_graphql_errors: bool | None = None,
        max_lcp_ms: float | None = _UNSET,
        max_cls: float | None = _UNSET,
        max_ttfb_ms: float | None = _UNSET,
        max_transfer_kb: float | None = _UNSET,
        no_a11y_violations: bool | None = None,
        a11y_min_impact: A11yImpact | None = None,
        require_security_headers: bool | None = None,
        no_secret_leaks: bool | None = None,
        https_only: bool | None = None,
        secure_cookies: bool | None = None,
        ignore_http_urls: Sequence[str] | None = None,
        ignore_console_patterns: Sequence[str] | None = None,
        merge_ignores: bool = True,
        ignore_aborted_requests: bool | None = None,
        ignore_failure_patterns: Sequence[str] | None = None,
        no_app_crashes: bool | None = None,
        no_anr: bool | None = None,
    ) -> AssertionHarness:
        """Configure background runtime invariants enforced during verification."""
        updates: dict[str, Any] = {}

        if no_console_errors is not None:
            updates["no_console_errors"] = no_console_errors
        if no_page_errors is not None:
            updates["no_page_errors"] = no_page_errors

        if no_http_errors is not None:
            updates["no_5xx"] = no_http_errors
            updates["no_4xx"] = no_http_errors
        if no_5xx is not None:
            updates["no_5xx"] = no_5xx
        if no_4xx is not None:
            updates["no_4xx"] = no_4xx

        if max_failed_requests is not _UNSET:
            updates["max_failed_requests"] = max_failed_requests
        if allowed_domains is not _UNSET:
            updates["allowed_domains"] = (
                list(allowed_domains) if allowed_domains is not None else None
            )
        if forbidden_url_patterns is not None:
            updates["forbidden_url_patterns"] = list(forbidden_url_patterns)
        if max_step_duration_ms is not _UNSET:
            updates["max_step_duration_ms"] = max_step_duration_ms

        if max_llm_cost_usd is not _UNSET:
            updates["max_llm_cost_usd"] = max_llm_cost_usd
        if max_llm_tokens is not _UNSET:
            updates["max_llm_tokens"] = max_llm_tokens
        if no_graphql_errors is not None:
            updates["no_graphql_errors"] = no_graphql_errors

        if max_lcp_ms is not _UNSET:
            updates["max_lcp_ms"] = max_lcp_ms
        if max_cls is not _UNSET:
            updates["max_cls"] = max_cls
        if max_ttfb_ms is not _UNSET:
            updates["max_ttfb_ms"] = max_ttfb_ms
        if max_transfer_kb is not _UNSET:
            updates["max_transfer_kb"] = max_transfer_kb

        if no_a11y_violations is not None:
            updates["no_a11y_violations"] = no_a11y_violations
        if a11y_min_impact is not None:
            updates["a11y_min_impact"] = a11y_min_impact

        if require_security_headers is not None:
            updates["require_security_headers"] = require_security_headers
        if no_secret_leaks is not None:
            updates["no_secret_leaks"] = no_secret_leaks
        if https_only is not None:
            updates["https_only"] = https_only
        if secure_cookies is not None:
            updates["secure_cookies"] = secure_cookies
        if ignore_aborted_requests is not None:
            updates["ignore_aborted_requests"] = ignore_aborted_requests
        if ignore_failure_patterns is not None:
            updates["ignore_failure_patterns"] = list(ignore_failure_patterns)
        if no_app_crashes is not None:
            updates["no_app_crashes"] = no_app_crashes
        if no_anr is not None:
            updates["no_anr"] = no_anr

        with self._lock:
            if ignore_http_urls is not None:
                if merge_ignores:
                    self._ignore_http_urls = list(
                        dict.fromkeys([*self._ignore_http_urls, *ignore_http_urls])
                    )
                else:
                    self._ignore_http_urls = list(ignore_http_urls)
                updates["ignore_http_urls"] = list(self._ignore_http_urls)
                self._invariants_customized = True
            if ignore_console_patterns is not None:
                if merge_ignores:
                    self._ignore_console_patterns = list(
                        dict.fromkeys([*self._ignore_console_patterns, *ignore_console_patterns])
                    )
                else:
                    self._ignore_console_patterns = list(ignore_console_patterns)
                updates["ignore_console_patterns"] = list(self._ignore_console_patterns)
                self._invariants_customized = True

            if updates:
                self._invariants = self._invariants.model_copy(update=updates)
                self._invariants_customized = True

        return self

    def expect_network(
        self,
        url_pattern: str,
        *,
        method: str | None = None,
        status: int | Iterable[int] | None = None,
        status_range: tuple[int, int] | None = None,
        request_schema: Any | None = None,
        response_schema: Any | None = None,
        request_validator: Callable[[Any], bool] | None = None,
        response_validator: Callable[[Any], bool] | None = None,
        predicate: Callable[[NetworkRecord], bool] | None = None,
        min_calls: int = 1,
        max_calls: int | None = None,
        min_count: int | None = None,
        max_count: int | None = None,
        max_duration_ms: float | None = None,
        description: str | None = None,
    ) -> AssertionHarness:
        """Register a deterministic HTTP network contract verified against real traffic."""
        resolved_min = min_count if min_count is not None else min_calls
        resolved_max = max_count if max_count is not None else max_calls

        exact_status: int | None = None
        resolved_range: tuple[int, int] | None = status_range
        allowed_statuses: tuple[int, ...] | None = None

        if isinstance(status, int) and not isinstance(status, bool):
            exact_status = status
        elif isinstance(status, range):
            if status.step == 1 and len(status) > 0:
                resolved_range = (status.start, status.stop - 1)
            else:
                allowed_statuses = tuple(status)
        elif isinstance(status, bool):
            raise TypeError(f"Expected HTTP status code(s), got bool: {status!r}")
        elif status is not None:
            allowed_statuses = tuple(int(code) for code in status)

        expectation = NetworkExpectation(
            description=description or "",
            url_pattern=url_pattern,
            method=method.upper() if method else None,
            status=exact_status,
            status_range=resolved_range,
            request_schema_name=_schema_name(request_schema),
            response_schema_name=_schema_name(response_schema),
            min_calls=resolved_min,
            max_calls=resolved_max,
            max_duration_ms=max_duration_ms,
        )
        rule = RegisteredNetworkRule(
            expectation=expectation,
            request_schema=request_schema,
            response_schema=response_schema,
            request_validator=request_validator,
            response_validator=response_validator,
            predicate=predicate,
            allowed_statuses=allowed_statuses,
        )
        with self._lock:
            self._network_expectations.append(expectation)
            self._network_rules.append(rule)
        return self

    def mock_network(
        self,
        url_pattern: str,
        *,
        method: str | None = None,
        status: int = 200,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        body: str | None = None,
        delay_ms: int = 0,
        abort: bool = False,
    ) -> AssertionHarness:
        """Register a deterministic route mock or abort rule on the active driver."""
        driver = self._require_driver()
        mock_fn = getattr(driver, "mock_route", None)
        if not callable(mock_fn):
            raise ReinwrightError(
                f"Active BrowserDriver ({type(driver).__name__}) does not support mock_route()."
            )
        config = MockRouteConfig(
            url_pattern=url_pattern,
            method=method.upper() if method else None,
            status=status,
            headers=dict(headers) if headers else {},
            json_body=json_body,
            body=body,
            delay_ms=delay_ms,
            abort=abort,
        )
        mock_fn(config)
        return self

    def clear_network_mocks(self) -> AssertionHarness:
        """Clear all registered route mocks on the active driver if supported."""
        driver = self._require_driver()
        clear_fn = getattr(driver, "clear_routes", None)
        if callable(clear_fn):
            clear_fn()
        return self

    # ------------------------------------------------------------------
    # Browser state inspection helpers
    # ------------------------------------------------------------------

    def _require_driver(self) -> BrowserDriver:
        if self._driver is None:
            raise ReinwrightError(
                "AssertionHarness has no attached BrowserDriver; cannot inspect browser state."
            )
        return self._driver

    @property
    def url(self) -> str:
        """Return the browser's current URL."""
        return self._require_driver().current_url()

    @property
    def current_url(self) -> str:
        """Alias for :attr:`url` returning the browser's current URL."""
        return self._require_driver().current_url()

    @property
    def title(self) -> str:
        """Return the browser's current document title."""
        return self._require_driver().title()

    @property
    def page_text(self) -> str:
        """Return the visible body text of the current page."""
        return self._require_driver().page_text()

    @property
    def cookies(self) -> list[dict[str, Any]]:
        """Return current browser context cookies."""
        return self._require_driver().cookies()

    @property
    def local_storage(self) -> dict[str, str]:
        """Return key/value pairs from ``window.localStorage``."""
        return self._require_driver().local_storage()

    @property
    def session_storage(self) -> dict[str, str]:
        """Return key/value pairs from ``window.sessionStorage`` if supported by driver."""
        driver = self._require_driver()
        getter = getattr(driver, "session_storage", None)
        if callable(getter):
            return dict(getter())
        return {}

    def get_local_storage(self, key: str, default: str | None = None) -> str | None:
        """Return a single ``window.localStorage`` value by *key*."""
        return self.local_storage.get(key, default)

    def get_cookie(self, name: str) -> dict[str, Any] | None:
        """Return the first browser cookie matching *name*, or ``None``."""
        for cookie in self.cookies:
            if cookie.get("name") == name:
                return cookie
        return None

    # ------------------------------------------------------------------
    # Read-only audit log accessors
    # ------------------------------------------------------------------

    @property
    def invariant_config(self) -> InvariantConfig:
        """Return the active :class:`InvariantConfig`."""
        with self._lock:
            return self._invariants

    @property
    def network_records(self) -> list[NetworkRecord]:
        """Return all captured network records."""
        with self._lock:
            return list(self._network_records)

    @property
    def network_expectations(self) -> list[NetworkExpectation]:
        """Return all registered serializable network expectations."""
        with self._lock:
            return list(self._network_expectations)

    @property
    def console_errors(self) -> list[str]:
        """Return all recorded browser console errors."""
        with self._lock:
            return list(self._console_errors)

    @property
    def page_errors(self) -> list[str]:
        """Return all recorded uncaught page errors."""
        with self._lock:
            return list(self._page_errors)

    @property
    def goals(self) -> list[str]:
        """Return all AI goals started during this test."""
        with self._lock:
            return list(self._goals)

    @property
    def steps(self) -> list[StepRecord]:
        """Return all AI driving steps recorded during this test."""
        with self._lock:
            return list(self._steps)

    @property
    def extractions(self) -> list[ExtractionRecord]:
        """Return all typed ``ai.read()`` extraction records."""
        with self._lock:
            return list(self._extractions)

    @property
    def assertions(self) -> list[AssertionResult]:
        """Return all recorded deterministic human assertions."""
        with self._lock:
            return list(self._assertions)

    @property
    def ws_messages(self) -> list[WebSocketMessageRecord]:
        """Return all recorded WebSocket/SSE messages."""
        with self._lock:
            return list(self._ws_messages)

    @property
    def web_vitals(self) -> list[WebVitalsReport]:
        """Return all captured Web Vitals snapshots."""
        with self._lock:
            return list(self._web_vitals)

    @property
    def load_results(self) -> list[LoadTestResult]:
        """Return all recorded load test results."""
        with self._lock:
            return list(self._load_results)

    @property
    def visual_diffs(self) -> list[VisualDiffResult]:
        """Return all recorded visual regression comparison results."""
        with self._lock:
            return list(self._visual_diffs)

    @property
    def a11y_reports(self) -> list[A11yReport]:
        """Return all recorded accessibility audit reports."""
        with self._lock:
            return list(self._a11y_reports)

    @property
    def mobile_a11y_reports(self) -> list[MobileA11yReport]:
        """Return all recorded mobile accessibility audit reports."""
        with self._lock:
            return list(self._mobile_a11y_reports)

    @property
    def app_logs(self) -> list[AppLogRecord]:
        """Return all recorded native mobile device/application logs."""
        with self._lock:
            return list(self._app_logs)

    @property
    def oracle_violations(self) -> list[OracleGuardEvent]:
        """Return all recorded Zero-Trust AI Oracle Guard violations/warnings."""
        with self._lock:
            return list(self._oracle_violations)

    @property
    def security_reports(self) -> list[SecurityReport]:
        """Return all recorded security audit reports."""
        with self._lock:
            return list(self._security_reports)

    @property
    def auth_matrix_reports(self) -> list[AuthMatrixReport]:
        """Return all recorded OWASP API #1 BOLA/IDOR auth matrix reports."""
        with self._lock:
            return list(self._auth_matrix_reports)

    @property
    def fuzz_reports(self) -> list[FuzzReport]:
        """Return all recorded deterministic OpenAPI fuzzing reports."""
        with self._lock:
            return list(self._fuzz_reports)

    @property
    def idempotency_reports(self) -> list[IdempotencyReport]:
        """Return all recorded concurrent idempotency probe reports."""
        with self._lock:
            return list(self._idempotency_reports)

    @property
    def cdc_contracts(self) -> list[CDCContract]:
        """Return all recorded Consumer-Driven Contracts."""
        with self._lock:
            return list(self._cdc_contracts)

    @property
    def token_usage(self) -> TokenUsage | None:
        """Return aggregated LLM token and cost telemetry recorded so far."""
        return self._aggregated_token_usage()

    # ------------------------------------------------------------------
    # Deterministic browser state, pillar & custom human assertions
    # ------------------------------------------------------------------

    def expect_url(
        self,
        pattern: str,
        *,
        regex: bool = False,
        name: str | None = None,
        fail_fast: bool = False,
    ) -> AssertionResult:
        """Assert that the current browser URL contains or matches *pattern*."""
        actual_url = self.current_url
        passed = bool(re.search(pattern, actual_url)) if regex else pattern in actual_url
        label = name or f"url matches {pattern!r}"
        message = (
            f"URL {actual_url!r} matched {pattern!r}."
            if passed
            else f"Expected URL to match {pattern!r} (regex={regex}), got {actual_url!r}."
        )
        result = self.record_assertion(
            label,
            passed=passed,
            message=message,
            expected=pattern,
            actual=actual_url,
            category="state",
        )
        if fail_fast and not result.passed:
            report = self.evaluate()
            raise ZeroTrustViolationError(
                _format_failure_report(self.test_name, report),
                report=report,
            )
        return result

    def require_url(
        self,
        pattern: str,
        *,
        regex: bool = False,
        name: str | None = None,
    ) -> AssertionResult:
        """Assert current URL matches *pattern* and raise immediately on failure."""
        return self.expect_url(pattern, regex=regex, name=name, fail_fast=True)

    def expect_title(
        self,
        expected: str,
        *,
        exact: bool = False,
        name: str | None = None,
    ) -> AssertionResult:
        """Assert that the current page title equals or contains *expected*."""
        actual_title = self.title
        passed = actual_title == expected if exact else expected in actual_title
        label = name or f"title matches {expected!r}"
        message = (
            f"Title {actual_title!r} matched {expected!r}."
            if passed
            else f"Expected title to match {expected!r} (exact={exact}), got {actual_title!r}."
        )
        return self.record_assertion(
            label,
            passed=passed,
            message=message,
            expected=expected,
            actual=actual_title,
            category="state",
        )

    def expect_cookie(
        self,
        name: str,
        *,
        value: str | None = None,
        exists: bool = True,
    ) -> AssertionResult:
        """Assert presence, absence, or exact value of browser cookie *name*."""
        matched = self.get_cookie(name)
        if not exists:
            passed = matched is None
            expected_desc: Any = {"name": name, "exists": False}
            actual_desc: Any = None if matched is None else matched.get("value")
            message = (
                f"Cookie {name!r} is absent."
                if passed
                else f"Expected cookie {name!r} to be absent, found value {actual_desc!r}."
            )
        elif value is None:
            passed = matched is not None
            expected_desc = {"name": name, "exists": True}
            actual_desc = None if matched is None else matched.get("value")
            message = (
                f"Cookie {name!r} is present."
                if passed
                else f"Expected cookie {name!r} to exist, but it was not found."
            )
        else:
            actual_val = None if matched is None else matched.get("value")
            passed = matched is not None and actual_val == value
            expected_desc = value
            actual_desc = actual_val
            message = (
                f"Cookie {name!r} equals {value!r}."
                if passed
                else f"Expected cookie {name!r} == {value!r}, got {actual_val!r}."
            )

        return self.record_assertion(
            f"cookie:{name}",
            passed=passed,
            message=message,
            expected=expected_desc,
            actual=actual_desc,
            category="state",
        )

    def expect_local_storage(
        self,
        key: str,
        *,
        value: str | None = None,
        exists: bool = True,
    ) -> AssertionResult:
        """Assert presence, absence, or exact value of ``localStorage[key]``."""
        storage = self.local_storage
        present = key in storage
        actual_val = storage.get(key)

        if not exists:
            passed = not present
            expected_desc: Any = {"key": key, "exists": False}
            message = (
                f"localStorage[{key!r}] is absent."
                if passed
                else f"Expected localStorage[{key!r}] to be absent, found {actual_val!r}."
            )
        elif value is None:
            passed = present
            expected_desc = {"key": key, "exists": True}
            message = (
                f"localStorage[{key!r}] is present."
                if passed
                else f"Expected localStorage[{key!r}] to exist, but it was missing."
            )
        else:
            passed = present and actual_val == value
            expected_desc = value
            message = (
                f"localStorage[{key!r}] equals {value!r}."
                if passed
                else f"Expected localStorage[{key!r}] == {value!r}, got {actual_val!r}."
            )

        return self.record_assertion(
            f"local_storage:{key}",
            passed=passed,
            message=message,
            expected=expected_desc,
            actual=actual_val,
            category="state",
        )

    def expect_text(
        self,
        text: str,
        *,
        present: bool = True,
        name: str | None = None,
    ) -> AssertionResult:
        """Assert that visible page text contains (or excludes) *text*."""
        body = self.page_text
        found = text in body
        passed = found if present else not found
        label = name or (f"page contains {text!r}" if present else f"page omits {text!r}")
        if present:
            message = (
                f"Found expected text {text!r} on page."
                if passed
                else f"Expected text {text!r} was not found in page body."
            )
        else:
            message = (
                f"Confirmed text {text!r} is absent from page."
                if passed
                else f"Forbidden text {text!r} was unexpectedly found on page."
            )
        return self.record_assertion(
            label,
            passed=passed,
            message=message,
            expected={"text": text, "present": present},
            actual={"found": found},
            category="state",
        )

    def expect_sql_row(
        self,
        connection_or_path: Any,
        query: str,
        params: Sequence[Any] | Mapping[str, Any] = (),
        *,
        expected: Mapping[str, Any] | None = None,
        min_rows: int = 1,
        max_rows: int | None = None,
        predicate: Callable[[list[dict[str, Any]]], bool] | None = None,
        name: str | None = None,
        timeout_s: float = 0.0,
        poll_interval_ms: int = 50,
        rollback_on_retry: bool = False,
    ) -> AssertionResult:
        """Execute a deterministic parameterized SQL backend oracle and record its verdict."""
        result = SQLOracle.expect_row(
            connection_or_path,
            query,
            params,
            expected=expected,
            min_rows=min_rows,
            max_rows=max_rows,
            predicate=predicate,
            name=name,
            timeout_s=timeout_s,
            poll_interval_ms=poll_interval_ms,
            rollback_on_retry=rollback_on_retry,
        )
        return self.record_assertion_result(result)

    def mock_upstream(
        self,
        *,
        profile: UpstreamChaosProfile = "ok",
        seed: int = 42,
        failure_rate: float | None = None,
        delay_ms: int = 250,
        min_ms: int = 50,
        max_ms: int = 200,
        retry_after_s: int = 1,
        status_code: int = 503,
        host: str = "127.0.0.1",
        port: int = 0,
        max_body_bytes: int = 10 * 1024 * 1024,
        socket_timeout: float = 10.0,
    ) -> UpstreamMockServer:
        """Create a local stdlib :class:`UpstreamMockServer` with deterministic chaos profiles."""
        return UpstreamMockServer(
            profile=profile,
            seed=seed,
            failure_rate=failure_rate,
            delay_ms=delay_ms,
            min_ms=min_ms,
            max_ms=max_ms,
            retry_after_s=retry_after_s,
            status_code=status_code,
            host=host,
            port=port,
            max_body_bytes=max_body_bytes,
            socket_timeout=socket_timeout,
        )

    def expect_auth_matrix(
        self,
        client: Any,
        *,
        roles: Mapping[str, Mapping[str, str]],
        cases: Sequence[AuthMatrixCase],
        name: str | None = None,
    ) -> AuthMatrixReport:
        """Run an OWASP API #1 BOLA/IDOR authorization matrix probe and record SARIF findings."""
        with self._negative_probe_scope():
            report = run_auth_matrix(client, roles=roles, cases=cases)
        with self._lock:
            self._auth_matrix_reports.append(report)

        label = name or f"auth_matrix ({len(cases)} case(s), {len(roles)} role(s))"
        if report.passed:
            msg = f"Auth matrix passed ({report.passed_checks}/{report.total_checks} checks)."
        else:
            preview = "; ".join(v.message for v in report.violations[:3])
            msg = (
                f"Auth matrix detected {report.failed_checks}/{report.total_checks} "
                f"BOLA/IDOR violation(s): {preview}"
            )
        self.record_assertion(
            label,
            passed=report.passed,
            message=msg,
            expected={"failed_checks": 0},
            actual={
                "total_checks": report.total_checks,
                "failed_checks": report.failed_checks,
            },
            category="security",
        )
        if report.security_findings:
            with self._lock:
                self._security_reports.append(
                    SecurityReport(
                        url=getattr(client, "base_url", "") or "api",
                        findings=list(report.security_findings),
                        passed=False,
                    )
                )
        return report

    def expect_idempotent(
        self,
        client: Any,
        method: str,
        path: str,
        *,
        concurrency: int = 5,
        json_body: Any = None,
        headers: Mapping[str, str] | None = None,
        idempotency_key: str | None = None,
        id_json_path: str | None = "id",
        state_check: Callable[[], bool] | None = None,
        allowed_statuses: set[int] | None = None,
        name: str | None = None,
    ) -> IdempotencyReport:
        """Probe concurrent idempotency/race behavior and record the deterministic verdict."""
        with self._negative_probe_scope():
            report = run_idempotency_probe(
                client,
                method,
                path,
                concurrency=concurrency,
                json_body=json_body,
                headers=headers,
                idempotency_key=idempotency_key,
                id_json_path=id_json_path,
                state_check=state_check,
                allowed_statuses=allowed_statuses,
            )
        with self._lock:
            self._idempotency_reports.append(report)
        label = name or f"idempotency:{method.upper()} {path}"
        self.record_assertion(
            label,
            passed=report.passed,
            message=report.message,
            expected={"concurrency": concurrency, "duplicate_ids_detected": False},
            actual={
                "statuses": report.statuses,
                "unique_ids": report.unique_ids,
                "duplicate_ids_detected": report.duplicate_ids_detected,
                "state_check_passed": report.state_check_passed,
            },
            category="api",
        )
        return report

    def fuzz_openapi(
        self,
        client: Any,
        spec: dict[str, Any] | str | Path,
        *,
        seed: int = 42,
        max_cases_per_endpoint: int = 12,
        include_methods: Sequence[str] = ("GET", "POST", "PUT", "PATCH", "DELETE"),
        fail_on_5xx: bool = True,
        fail_on_secret_leak: bool = True,
        headers: Mapping[str, str] | None = None,
        name: str | None = None,
    ) -> FuzzReport:
        """Run deterministic ($0.00) OpenAPI fuzzing via *client* and record SARIF findings."""
        extra_headers = dict(headers) if headers else {}

        def _request_fn(
            method: str,
            path: str,
            req_headers: dict[str, str],
            json_body: Any,
        ) -> NetworkRecord:
            merged_headers = {**extra_headers, **req_headers}
            try:
                resp = client.request(
                    method,
                    path,
                    headers=merged_headers or None,
                    json=json_body,
                )
                return resp.record
            except Exception as exc:
                return NetworkRecord(
                    method=method.upper(),
                    url=f"{getattr(client, 'base_url', '')}{path}",
                    status=None,
                    failed=True,
                    failure_text=f"{type(exc).__name__}: {exc}",
                    source="api",
                    is_negative_probe=True,
                )

        with self._negative_probe_scope():
            report = run_openapi_fuzz(
                _request_fn,
                spec,
                seed=seed,
                max_cases_per_endpoint=max_cases_per_endpoint,
                include_methods=include_methods,
                fail_on_5xx=fail_on_5xx,
                fail_on_secret_leak=fail_on_secret_leak,
            )
        with self._lock:
            self._fuzz_reports.append(report)

        label = name or f"openapi_fuzz (seed={seed}, {report.total_cases} case(s))"
        if report.passed:
            msg = (
                f"OpenAPI fuzzing passed ({report.total_cases} cases across "
                f"{len(report.endpoints_tested)} endpoint(s), 0 failures)."
            )
        else:
            msg = (
                f"OpenAPI fuzzing failed ({len(report.findings)} finding(s): "
                f"5xx={report.server_errors}, stack_traces={report.stack_trace_leaks}, "
                f"secret_leaks={report.secret_leaks})."
            )
        self.record_assertion(
            label,
            passed=report.passed,
            message=msg,
            expected={"server_errors": 0, "stack_trace_leaks": 0, "secret_leaks": 0},
            actual={
                "total_cases": report.total_cases,
                "server_errors": report.server_errors,
                "stack_trace_leaks": report.stack_trace_leaks,
                "secret_leaks": report.secret_leaks,
            },
            category="security",
        )
        if report.security_findings:
            with self._lock:
                self._security_reports.append(
                    SecurityReport(
                        url=getattr(client, "base_url", "") or "api",
                        findings=list(report.security_findings),
                        passed=report.passed,
                    )
                )
        return report

    def expect_schema_snapshot(
        self,
        baseline_path: str | Path,
        *,
        records: Sequence[NetworkRecord] | None = None,
        update_baseline: bool | None = None,
        fail_on_breaking: bool = True,
        name: str | None = None,
    ) -> list[SchemaDriftItem]:
        """Compare observed API traffic against a committed schema snapshot baseline."""
        resolved_update = (
            self._update_contract_baselines if update_baseline is None else update_baseline
        )
        if records is not None:
            source_records = list(records)
        else:
            with self._lock:
                source_records = list(self._network_records)
        drift = compare_traffic_against_snapshot(
            source_records,
            baseline_path,
            update_baseline=resolved_update,
        )
        breaking = [item for item in drift if item.breaking]
        passed = not (fail_on_breaking and breaking)

        if fail_on_breaking and breaking:
            with self._lock:
                for item in breaking:
                    self._contract_violations.append(
                        ContractViolation(
                            kind="schema_drift",
                            endpoint=item.endpoint,
                            method=item.method,
                            path=item.field_path,
                            message=item.message,
                            expected=item.previous,
                            actual=item.current,
                            severity="error",
                        )
                    )

        label = name or f"schema_snapshot:{Path(baseline_path).name}"
        if resolved_update:
            msg = f"Updated API schema snapshot baseline at {baseline_path}."
        elif passed:
            msg = (
                f"Traffic matched schema snapshot {baseline_path} "
                f"({len(drift)} non-breaking change(s))."
            )
        else:
            preview = "; ".join(item.message for item in breaking[:3])
            msg = f"Detected {len(breaking)} breaking schema drift change(s): {preview}"
        self.record_assertion(
            label,
            passed=passed,
            message=msg,
            expected={"breaking_changes": 0},
            actual={
                "total_changes": len(drift),
                "breaking_changes": len(breaking),
            },
            category="contract",
        )
        return drift

    def capture_webhooks(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        response_status: int = 200,
        response_body: dict[str, Any] | str = '{"ok": true}',
        max_body_bytes: int = 10 * 1024 * 1024,
        socket_timeout: float = 10.0,
    ) -> WebhookCaptureServer:
        """Create a local :class:`WebhookCaptureServer` wired to this harness's Zero-Trust oracle."""
        return WebhookCaptureServer(
            host=host,
            port=port,
            response_status=response_status,
            response_body=response_body,
            on_assertion=self.record_assertion_result,
            max_body_bytes=max_body_bytes,
            socket_timeout=socket_timeout,
        )

    def expect_webhook(
        self,
        calls: Sequence[WebhookCall],
        path_pattern: str,
        *,
        method: str | None = "POST",
        schema: Any | None = None,
        predicate: Callable[[WebhookCall], bool] | None = None,
        min_calls: int = 1,
        max_calls: int | None = None,
        name: str | None = None,
    ) -> AssertionResult:
        """Validate captured :class:`WebhookCall` records and record the deterministic verdict."""
        result = _expect_webhook(
            calls,
            path_pattern,
            method=method,
            schema=schema,
            predicate=predicate,
            min_calls=min_calls,
            max_calls=max_calls,
            name=name,
        )
        return self.record_assertion_result(result)

    def simulate_network(
        self,
        *,
        profile: ChaosProfile,
        url_pattern: str = "**/*",
        seed: int = 42,
        failure_rate: float = 0.5,
        status_code: int = 503,
        min_ms: int = 100,
        max_ms: int = 600,
        latency_ms: int = 400,
        download_kbps: float = 400.0,
        upload_kbps: float = 150.0,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> NetworkChaosController:
        """Return a deterministic network chaos context manager bound to the active browser."""
        driver = self._require_driver()
        config = ChaosConfig(
            profile=profile,
            url_pattern=url_pattern,
            seed=seed,
            failure_rate=failure_rate,
            status_code=status_code,
            min_ms=min_ms,
            max_ms=max_ms,
            latency_ms=latency_ms,
            download_kbps=download_kbps,
            upload_kbps=upload_kbps,
        )
        return _HarnessChaosController(
            driver,
            config,
            harness=self,
            sleep_fn=sleep_fn,
        )

    def expect_visual_match(
        self,
        name: str,
        *,
        baseline_dir: str | Path = ".reinwright-baselines",
        threshold: float = 0.01,
        mask_regions: Sequence[MaskRegion] = (),
        mask_mobile_bars: bool = False,
        update_baseline: bool | None = None,
    ) -> VisualDiffResult:
        """Capture current page screenshot and compare against deterministic baseline."""
        driver = self._require_driver()
        snapshot = driver.snapshot()
        png_bytes = snapshot.decode_screenshot(annotated=False)
        if png_bytes is None:
            page = getattr(driver, "page", None) or getattr(driver, "_page", None)
            screenshot_fn = getattr(page, "screenshot", None)
            if callable(screenshot_fn):
                raw = screenshot_fn(type="png")
                if isinstance(raw, (bytes, bytearray)):
                    png_bytes = bytes(raw)
        if png_bytes is None:
            raise ReinwrightError(
                "BrowserDriver did not produce screenshot bytes for expect_visual_match()."
            )

        resolved_masks: list[MaskRegion] = list(mask_regions)
        if mask_mobile_bars:
            img_w = snapshot.viewport_width
            img_h = snapshot.viewport_height
            with contextlib.suppress(Exception):
                from PIL import Image

                with Image.open(io.BytesIO(png_bytes)) as img:
                    img_w, img_h = img.size
            raw_platform = getattr(driver, "platform", None)
            if not isinstance(raw_platform, MobilePlatform):
                profile = getattr(driver, "device_profile", None)
                raw_platform = getattr(profile, "platform", None)
            mobile_platform = (
                raw_platform
                if isinstance(raw_platform, MobilePlatform)
                and raw_platform in (MobilePlatform.ANDROID, MobilePlatform.IOS)
                else MobilePlatform.ANDROID
            )
            resolved_masks.extend(default_mobile_mask_regions(img_w, img_h, mobile_platform))

        resolved_update = (
            self._update_visual_baselines if update_baseline is None else update_baseline
        )
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "visual"
        filename = safe_name if safe_name.lower().endswith(".png") else f"{safe_name}.png"
        baseline_path = Path(baseline_dir) / filename

        result = compare_screenshots(
            png_bytes,
            baseline_path,
            name=name,
            threshold=threshold,
            mask_regions=resolved_masks,
            update_baseline=resolved_update,
        )
        with self._lock:
            self._visual_diffs.append(result)
        return result

    def expect_openapi_conformance(
        self,
        spec: str | Path | dict[str, Any],
        *,
        strict_paths: bool = False,
    ) -> AssertionHarness:
        """Register an OpenAPI 3.0/3.1 spec validated against recorded traffic."""
        validator = OpenAPIValidator(spec, strict_paths=strict_paths)
        with self._lock:
            self._openapi_validators.append(validator)
        return self

    def record_contract(
        self,
        *,
        consumer: str,
        provider: str,
        output_path: str | Path | None = None,
        version: str = "1.0.0",
        anonymize: bool = True,
        url_filter: str | None = None,
        include_statuses: Sequence[int] | None = None,
    ) -> CDCContract:
        """Record an anonymized Consumer-Driven Contract from captured traffic."""
        recorder = ContractRecorder()
        with self._lock:
            records_snapshot = list(self._network_records)
        contract = recorder.record_from_network(
            records_snapshot,
            consumer=consumer,
            provider=provider,
            version=version,
            anonymize=anonymize,
            url_filter=url_filter,
            include_statuses=include_statuses,
        )
        with self._lock:
            self._cdc_contracts.append(contract)
        if output_path is not None:
            recorder.save_contract(contract, output_path)
        return contract

    def expect_ws_message(
        self,
        url_pattern: str,
        *,
        schema: Any | None = None,
        direction: str | None = None,
        event_type: str | None = None,
        min_messages: int = 1,
        max_messages: int | None = None,
        description: str = "",
    ) -> AssertionHarness:
        """Register a deterministic WebSocket or SSE message stream contract."""
        with self._lock:
            self._realtime_rules.append(
                RealtimeContractRule(
                    url_pattern=url_pattern,
                    schema=schema,
                    direction=direction,
                    event_type=event_type,
                    min_messages=min_messages,
                    max_messages=max_messages,
                    description=description,
                )
            )
        return self

    def collect_web_vitals(self) -> WebVitalsReport:
        """Capture Core Web Vitals and resource telemetry from the active browser."""
        report = _collect_web_vitals(self._require_driver())
        with self._lock:
            self._web_vitals.append(report)
        return report

    def run_load_test(
        self,
        targets: Sequence[LoadTarget] | LoadTarget | None = None,
        config: LoadTestConfig | None = None,
        *,
        sla: SLABudget | None = None,
        name: str = "load_test",
        transport: Any | None = None,
        include_methods: Sequence[str] = ("GET", "POST", "PUT", "PATCH", "DELETE"),
        exclude_static: bool = True,
        url_filter: str | None = None,
    ) -> LoadTestResult:
        """Run a concurrent HTTP load test (explicit targets or bridged from traffic)."""
        resolved_targets: Sequence[LoadTarget] | LoadTarget
        if targets is None:
            with self._lock:
                records_snapshot = list(self._network_records)
            bridged = records_to_load_targets(
                records_snapshot,
                include_methods=include_methods,
                exclude_static=exclude_static,
                url_filter=url_filter,
            )
            if not bridged:
                raise ReinwrightError(
                    "No HTTP requests captured to bridge into LoadTargets for run_load_test()."
                )
            resolved_targets = bridged
        else:
            resolved_targets = targets

        result = LoadRunner(transport=transport).run(
            resolved_targets,
            config,
            sla=sla,
            name=name,
        )
        with self._lock:
            self._load_results.append(result)
        return result

    def audit_a11y(
        self,
        *,
        min_impact: A11yImpact | None = None,
    ) -> A11yReport:
        """Run a deterministic WCAG 2.1 Level A/AA audit on the active browser."""
        resolved_impact = min_impact if min_impact is not None else self._invariants.a11y_min_impact
        report = run_a11y_audit(self._require_driver(), min_impact=resolved_impact)
        with self._lock:
            self._a11y_reports.append(report)
        return report

    def audit_mobile_a11y(
        self,
        driver_or_xml: Any = None,
        *,
        platform: MobilePlatform | str | None = None,
        screen: str = "",
        min_impact: A11yImpact | str = A11yImpact.MODERATE,
        density: float | None = None,
        scale: float | None = None,
        rules: Collection[str] | None = None,
        fail_on_violation: bool = True,
    ) -> MobileA11yReport:
        """Run a deterministic mobile view-hierarchy accessibility audit (Android / iOS)."""
        auditor = MobileA11yAuditor(
            min_impact=min_impact,
            density=density,
            scale=scale,
            rules=rules,
        )
        if isinstance(driver_or_xml, str):
            report = auditor.audit_xml(
                driver_or_xml,
                platform=platform,
                screen=screen,
                min_impact=min_impact,
                density=density,
                scale=scale,
                rules=rules,
            )
        else:
            target: Any = driver_or_xml if driver_or_xml is not None else self._require_driver()
            if platform is not None:
                xml_source = target.page_source()
                resolved_screen = screen
                if not resolved_screen and callable(getattr(target, "current_url", None)):
                    with contextlib.suppress(Exception):
                        resolved_screen = str(target.current_url() or "")
                resolved_density = density
                if resolved_density is None:
                    raw_driver_density = getattr(target, "display_density", None)
                    if isinstance(raw_driver_density, (int, float)) and raw_driver_density > 0:
                        resolved_density = float(raw_driver_density)
                report = auditor.audit_xml(
                    xml_source,
                    platform=platform,
                    screen=resolved_screen,
                    min_impact=min_impact,
                    density=resolved_density,
                    scale=scale,
                    rules=rules,
                )
            else:
                report = auditor.audit_driver(
                    target,
                    screen=screen,
                    min_impact=min_impact,
                    density=density,
                    scale=scale,
                    rules=rules,
                )
        with self._lock:
            self._mobile_a11y_reports.append(report)
        if fail_on_violation and not report.passed:
            ver = self.evaluate()
            raise AccessibilityViolationError(
                _format_failure_report(self.test_name, ver),
                violations=list(report.violations),
                report=ver,
            )
        return report

    def audit_security(
        self,
        *,
        check_headers: bool = True,
        check_cookies: bool = True,
        check_secrets: bool = True,
        check_https: bool = False,
    ) -> SecurityReport:
        """Run a deterministic security hygiene audit across browser & network artifacts."""
        url = ""
        cookies: list[dict[str, Any]] = []
        local_storage: dict[str, str] = {}
        if self._driver is not None:
            url = self._driver.current_url()
            cookies = self._driver.cookies()
            local_storage = self._driver.local_storage()

        with self._lock:
            network_snapshot = list(self._network_records)
            console_snapshot = list(self._console_errors)
            page_snapshot = list(self._page_errors)

        report = run_security_audit(
            url=url,
            network_records=network_snapshot,
            cookies=cookies,
            local_storage=local_storage,
            console_errors=console_snapshot,
            page_errors=page_snapshot,
            check_headers=check_headers,
            check_cookies=check_cookies,
            check_secrets=check_secrets,
            check_https=check_https,
        )
        with self._lock:
            self._security_reports.append(report)
        return report

    def record_assertion(
        self,
        name: str,
        passed: bool,
        message: str = "",
        expected: Any = None,
        actual: Any = None,
        category: str = "custom",
    ) -> AssertionResult:
        """Record an explicit deterministic human assertion in the evidence trail."""
        result = AssertionResult(
            name=name,
            category=category,
            passed=bool(passed),
            message=message,
            expected=expected,
            actual=actual,
        )
        with self._lock:
            self._assertions.append(result)
        return result

    def record_assertion_result(self, result: AssertionResult) -> AssertionResult:
        """Append a pre-constructed :class:`AssertionResult` (e.g. from ``APIResponse``)."""
        with self._lock:
            self._assertions.append(result)
        return result

    def check(
        self,
        name: str,
        condition: bool,
        detail: str = "",
        *,
        expected: Any = None,
        actual: Any = None,
    ) -> AssertionResult:
        """Record a non-throwing deterministic human check for the evidence report."""
        msg = detail or ("Passed." if condition else f"Check {name!r} evaluated to False.")
        return self.record_assertion(
            name=name,
            passed=bool(condition),
            message=msg,
            expected=expected,
            actual=actual,
            category="custom",
        )

    def assert_that(
        self,
        name: str,
        condition: bool,
        detail: str = "",
        *,
        expected: Any = None,
        actual: Any = None,
    ) -> AssertionResult:
        """Record a deterministic human check and raise immediately if it fails."""
        result = self.check(name, condition, detail, expected=expected, actual=actual)
        if not result.passed:
            report = self.evaluate()
            raise ZeroTrustViolationError(
                _format_failure_report(self.test_name, report),
                report=report,
            )
        return result

    # ------------------------------------------------------------------
    # Runtime observer callbacks & HarnessHook implementation
    # ------------------------------------------------------------------

    @contextlib.contextmanager
    def _negative_probe_scope(self) -> Iterator[None]:
        """Mark all network records captured within this scope as ``is_negative_probe=True``."""
        with self._lock:
            self._negative_probe_depth += 1
        try:
            yield
        finally:
            with self._lock:
                self._negative_probe_depth = max(0, self._negative_probe_depth - 1)

    def record_network(self, record: NetworkRecord) -> None:
        """Record a captured HTTP request/response observed from browser or API client."""
        with self._lock:
            if self._negative_probe_depth > 0 and not record.is_negative_probe:
                record = record.model_copy(update={"is_negative_probe": True})
            self._network_records.append(record)

    def record_ws_message(self, message: WebSocketMessageRecord) -> None:
        """Record a captured WebSocket or SSE message frame."""
        with self._lock:
            self._ws_messages.append(message)

    def record_console_error(self, message: str) -> None:
        """Record a ``console.error`` message observed from the browser."""
        with self._lock:
            self._console_errors.append(message)

    def record_page_error(self, message: str) -> None:
        """Record an uncaught JavaScript exception observed from the browser."""
        with self._lock:
            self._page_errors.append(message)

    def record_app_log(self, record: AppLogRecord) -> None:
        """Record a native mobile device/application log entry."""
        with self._lock:
            self._app_logs.append(record)

    def collect_device_logs(
        self,
        driver: Any = None,
        *,
        clear: bool = False,
    ) -> list[AppLogRecord]:
        """Collect native device logs from *driver* (or attached driver) into evidence."""
        target = driver if driver is not None else self._driver
        if target is None:
            return []
        device_logs_fn = getattr(target, "device_logs", None)
        if not callable(device_logs_fn):
            return []
        try:
            raw_logs = device_logs_fn(clear=clear)
        except TypeError:
            raw_logs = device_logs_fn()
        collected: list[AppLogRecord] = []
        for entry in raw_logs or ():
            if isinstance(entry, AppLogRecord):
                collected.append(entry)
            else:
                collected.append(AppLogRecord.model_validate(entry))
        with self._lock:
            self._app_logs.extend(collected)
        return collected

    def record_oracle_violation(self, event: OracleGuardEvent) -> None:
        """Record a Zero-Trust AI Oracle Guard violation or warning event."""
        with self._lock:
            self._oracle_violations.append(event)

    def on_oracle_violation(self, event: OracleGuardEvent) -> None:
        """HarnessHook callback invoked when AIDriver triggers the Zero-Trust Oracle Guard."""
        self.record_oracle_violation(event)

    def on_goal_start(self, goal: str) -> None:
        """HarnessHook callback invoked when ``ai.achieve(goal)`` starts."""
        with self._lock:
            self._goals.append(goal)

    def on_step_complete(self, step: StepRecord) -> None:
        """HarnessHook callback invoked after each AI driving step."""
        with self._lock:
            self._steps.append(step)

    def on_goal_end(self, result: GoalResult) -> None:
        """HarnessHook callback invoked when ``ai.achieve(goal)`` finishes."""
        with self._lock:
            self._goal_results.append(result)

    def on_extraction(self, record: ExtractionRecord) -> None:
        """HarnessHook callback invoked after each ``ai.read(...)`` extraction."""
        with self._lock:
            self._extractions.append(record)

    def on_token_usage(self, usage: TokenUsage) -> None:
        """Optional HarnessHook callback invoked when LLM token telemetry is emitted."""
        with self._lock:
            self._token_usages.append(usage)

    # ------------------------------------------------------------------
    # Verdict & Evidence construction
    # ------------------------------------------------------------------

    def _aggregated_token_usage(self) -> TokenUsage | None:
        with self._lock:
            if self._token_usages:
                return _aggregate_usages(list(self._token_usages))
            fallback: list[TokenUsage] = [
                step.token_usage for step in self._steps if step.token_usage is not None
            ]
            fallback.extend(
                ext.token_usage for ext in self._extractions if ext.token_usage is not None
            )
        return _aggregate_usages(fallback)

    def _collect_contract_violations(self) -> list[ContractViolation]:
        with self._lock:
            violations: list[ContractViolation] = list(self._contract_violations)
            validators = list(self._openapi_validators)
            network_snapshot = list(self._network_records)
            ignore_http_urls = list(self._ignore_http_urls)
            realtime_rules = list(self._realtime_rules)
            ws_messages = list(self._ws_messages)

        if validators:
            checked_records = [
                rec for rec in network_snapshot if not _is_ignored(rec.url, ignore_http_urls)
            ]
            for validator in validators:
                for rec in checked_records:
                    violations.extend(validator.validate_record(rec))

        if realtime_rules:
            violations.extend(RealtimeContractMatcher().evaluate(realtime_rules, ws_messages))

        return violations

    def evaluate(self) -> VerificationReport:
        """Deterministically evaluate all invariants, contracts, pillars, and assertions."""
        probe_violations: list[InvariantViolation] = []
        with self._lock:
            invariants = self._invariants
            driver = self._driver
            should_auto_a11y = (
                invariants.no_a11y_violations
                and not self._a11y_reports
                and not self._mobile_a11y_reports
                and driver is not None
            )

        if should_auto_a11y:
            try:
                self.audit_a11y(min_impact=invariants.a11y_min_impact)
            except Exception as exc:
                err_text = redact_inline_secrets(str(exc))
                probe_violations.append(
                    InvariantViolation(
                        rule="no_a11y_violations",
                        message=(
                            "Accessibility audit failed while no_a11y_violations is active: "
                            f"{type(exc).__name__}: {err_text}"
                        ),
                        details={
                            "source": "audit_a11y",
                            "error_type": type(exc).__name__,
                            "error": err_text,
                        },
                    )
                )

        cookies: list[dict[str, Any]] = []
        current_url = ""
        local_storage: dict[str, str] = {}
        if driver is not None:
            device_logs_fn = getattr(driver, "device_logs", None)
            if callable(device_logs_fn):
                with contextlib.suppress(Exception):
                    try:
                        drained_raw = device_logs_fn(clear=True)
                    except TypeError:
                        drained_raw = device_logs_fn()
                    drained = [
                        entry
                        if isinstance(entry, AppLogRecord)
                        else AppLogRecord.model_validate(entry)
                        for entry in (drained_raw or ())
                    ]
                    if drained:
                        batch_sig = tuple(item.model_dump_json() for item in drained)
                        with self._lock:
                            if batch_sig != self._last_drained_log_batch:
                                self._last_drained_log_batch = batch_sig
                                self._app_logs.extend(drained)
            try:
                current_url = driver.current_url()
            except Exception as exc:
                current_url = ""
                if invariants.https_only:
                    err_text = redact_inline_secrets(str(exc))
                    probe_violations.append(
                        InvariantViolation(
                            rule="https_only",
                            message=(
                                "Failed to inspect driver.current_url() while https_only is active: "
                                f"{type(exc).__name__}: {err_text}"
                            ),
                            details={
                                "source": "driver.current_url",
                                "error_type": type(exc).__name__,
                                "error": err_text,
                            },
                        )
                    )
            try:
                cookies = driver.cookies()
            except Exception as exc:
                cookies = []
                if invariants.secure_cookies:
                    err_text = redact_inline_secrets(str(exc))
                    probe_violations.append(
                        InvariantViolation(
                            rule="secure_cookies",
                            message=(
                                "Failed to inspect driver.cookies() while secure_cookies is active: "
                                f"{type(exc).__name__}: {err_text}"
                            ),
                            details={
                                "source": "driver.cookies",
                                "error_type": type(exc).__name__,
                                "error": err_text,
                            },
                        )
                    )
            try:
                local_storage = driver.local_storage()
            except Exception as exc:
                local_storage = {}
                if invariants.no_secret_leaks:
                    err_text = redact_inline_secrets(str(exc))
                    probe_violations.append(
                        InvariantViolation(
                            rule="no_secret_leaks",
                            message=(
                                "Failed to inspect driver.local_storage() while no_secret_leaks is active: "
                                f"{type(exc).__name__}: {err_text}"
                            ),
                            details={
                                "source": "driver.local_storage",
                                "error_type": type(exc).__name__,
                                "error": err_text,
                            },
                        )
                    )

        contract_violations = self._collect_contract_violations()
        with self._lock:
            invariants_snap = self._invariants
            network_records_snap = list(self._network_records)
            network_rules_snap = list(self._network_rules)
            console_errors_snap = list(self._console_errors)
            page_errors_snap = list(self._page_errors)
            steps_snap = list(self._steps)
            assertions_snap = list(self._assertions)
            ignore_http_snap = list(self._ignore_http_urls)
            ignore_console_snap = list(self._ignore_console_patterns)
            web_vitals_snap = list(self._web_vitals)
            a11y_reports_snap = list(self._a11y_reports)
            mobile_a11y_snap = list(self._mobile_a11y_reports)
            security_reports_snap = list(self._security_reports)
            visual_diffs_snap = list(self._visual_diffs)
            load_results_snap = list(self._load_results)
            app_logs_snap = list(self._app_logs)
            auth_matrix_snap = list(self._auth_matrix_reports)
            fuzz_reports_snap = list(self._fuzz_reports)
            idempotency_snap = list(self._idempotency_reports)

        report = self._evaluator.evaluate(
            invariants=invariants_snap,
            network_records=network_records_snap,
            network_rules=network_rules_snap,
            console_errors=console_errors_snap,
            page_errors=page_errors_snap,
            steps=steps_snap,
            assertions=assertions_snap,
            ignore_http_urls=ignore_http_snap,
            ignore_console_patterns=ignore_console_snap,
            token_usage=self._aggregated_token_usage(),
            web_vitals=web_vitals_snap,
            a11y_reports=a11y_reports_snap,
            mobile_a11y_reports=mobile_a11y_snap,
            security_reports=security_reports_snap,
            contract_violations=contract_violations,
            visual_diffs=visual_diffs_snap,
            sla_results=load_results_snap,
            cookies=cookies,
            current_url=current_url,
            local_storage=local_storage,
            app_logs=app_logs_snap,
            extra_invariant_violations=probe_violations,
        )
        report = report.model_copy(
            update={
                "auth_matrix_reports": auth_matrix_snap,
                "fuzz_reports": fuzz_reports_snap,
                "idempotency_reports": idempotency_snap,
            }
        )
        with self._lock:
            self._last_report = report
        return report

    def verify(self) -> VerificationReport:
        """Enforce Zero-Trust verification and raise a typed violation error on failure."""
        report = self.evaluate()
        if report.passed:
            return report

        message = _format_failure_report(self.test_name, report)
        has_invariants = len(report.invariant_violations) > 0
        failed_network = [r for r in report.network_results if not r.passed]
        failed_assertions = [r for r in report.assertion_results if not r.passed]
        contract_violations = list(report.contract_violations)
        failed_visuals = [v for v in report.visual_diffs if not v.passed]
        failed_sla = [s for s in report.sla_results if not s.sla_passed]
        failed_a11y_reports = [r for r in report.a11y_reports if not r.passed]
        failed_mobile_a11y_reports = [r for r in report.mobile_a11y_reports if not r.passed]
        failed_sec_reports = [r for r in report.security_reports if not r.passed]

        active_buckets = [
            name
            for name, active in (
                ("invariants", has_invariants),
                ("network", bool(failed_network)),
                ("assertions", bool(failed_assertions)),
                ("contracts", bool(contract_violations)),
                ("visual", bool(failed_visuals)),
                ("sla", bool(failed_sla)),
                ("a11y", bool(failed_a11y_reports) or bool(failed_mobile_a11y_reports)),
                ("security", bool(failed_sec_reports)),
            )
            if active
        ]

        if active_buckets == ["invariants"]:
            raise InvariantViolationError(
                message,
                violations=list(report.invariant_violations),
                report=report,
            )
        if active_buckets == ["network"]:
            raise NetworkContractError(
                message,
                failed_results=failed_network,
                report=report,
            )
        if active_buckets == ["contracts"]:
            raise ContractViolationError(
                message,
                violations=contract_violations,
                report=report,
            )
        if active_buckets == ["visual"]:
            raise VisualRegressionError(
                message,
                diffs=failed_visuals,
                report=report,
            )
        if active_buckets == ["sla"]:
            sla_msgs = [v for s in failed_sla for v in s.sla_violations]
            raise SLABudgetError(
                message,
                violations=sla_msgs,
                report=report,
            )
        if active_buckets == ["a11y"] or (
            set(active_buckets) == {"invariants", "a11y"}
            and all(v.rule == "no_a11y_violations" for v in report.invariant_violations)
        ):
            a11y_violations: list[Any] = [v for r in failed_a11y_reports for v in r.violations]
            a11y_violations.extend(v for r in failed_mobile_a11y_reports for v in r.violations)
            raise AccessibilityViolationError(
                message,
                violations=a11y_violations,
                report=report,
            )
        _security_invariant_rules = frozenset(
            {"no_secret_leaks", "require_security_headers", "https_only", "secure_cookies"}
        )
        all_assertions_security = bool(failed_assertions) and all(
            a.category == "security" for a in failed_assertions
        )
        if (
            set(active_buckets) <= {"security", "invariants", "assertions"}
            and (bool(failed_sec_reports) or all_assertions_security)
            and (
                not has_invariants
                or all(v.rule in _security_invariant_rules for v in report.invariant_violations)
            )
            and (not failed_assertions or all_assertions_security)
        ):
            sec_findings = [f for r in failed_sec_reports for f in r.findings]
            raise SecurityViolationError(
                message,
                findings=sec_findings,
                report=report,
            )

        raise ZeroTrustViolationError(message, report=report)

    def build_evidence(
        self,
        *,
        status: TestStatus | None = None,
        error_message: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> TestEvidence:
        """Assemble a complete :class:`TestEvidence` snapshot for reporting."""
        report = self.evaluate()
        finished_at = utc_now()
        duration_ms = max(0.0, (finished_at - self._started_at).total_seconds() * 1000.0)

        if status is not None:
            resolved_status = status
        elif error_message:
            resolved_status = TestStatus.FAILED
        else:
            resolved_status = TestStatus.PASSED if report.passed else TestStatus.FAILED

        resolved_error = error_message
        if resolved_error is None and not report.passed:
            resolved_error = "; ".join(report.all_failures)

        resolved_metadata = dict(metadata) if metadata else {}
        if self._driver is not None and (
            "viewport_width" not in resolved_metadata or "viewport_height" not in resolved_metadata
        ):
            page = getattr(self._driver, "page", None) or getattr(self._driver, "_page", None)
            vp = getattr(page, "viewport_size", None) if page is not None else None
            if not (isinstance(vp, Mapping) and vp.get("width") and vp.get("height")):
                vp = getattr(self._driver, "viewport_size", None)
            if isinstance(vp, Mapping) and vp.get("width") and vp.get("height"):
                resolved_metadata.setdefault("viewport_width", int(vp["width"]))
                resolved_metadata.setdefault("viewport_height", int(vp["height"]))

        with self._lock:
            return TestEvidence(
                test_name=self.test_name,
                status=resolved_status,
                started_at=self._started_at,
                finished_at=finished_at,
                duration_ms=duration_ms,
                goals=list(self._goals),
                steps=list(self._steps),
                extractions=list(self._extractions),
                network=[rec.without_raw_snapshot() for rec in self._network_records],
                console_errors=list(self._console_errors),
                page_errors=list(self._page_errors),
                invariants=self._invariants.model_copy(deep=True),
                network_expectations=list(self._network_expectations),
                verification=report,
                error_message=resolved_error,
                metadata=resolved_metadata,
                token_usage=self._aggregated_token_usage(),
                ws_messages=list(self._ws_messages),
                web_vitals=list(self._web_vitals),
                load_results=list(self._load_results),
                visual_diffs=list(report.visual_diffs),
                contract_violations=list(report.contract_violations),
                a11y_reports=list(report.a11y_reports),
                mobile_a11y_reports=list(report.mobile_a11y_reports),
                security_reports=list(report.security_reports),
                auth_matrix_reports=list(report.auth_matrix_reports),
                fuzz_reports=list(report.fuzz_reports),
                idempotency_reports=list(report.idempotency_reports),
                cdc_contracts=list(self._cdc_contracts),
                app_logs=list(self._app_logs),
                oracle_violations=list(self._oracle_violations),
            )


# Convenience alias
Harness = AssertionHarness
