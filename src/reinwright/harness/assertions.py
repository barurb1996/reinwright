"""Deterministic Human Assertion Harness for Reinwright ("AI Drives, Human Judges").

Observes the real browser runtime via :class:`BrowserDriver`, records every AI step,
typed extraction, and token usage through :class:`HarnessHook`, exposes
deterministic browser-state assertions, API/WebSocket/OpenAPI/CDC contracts, visual
regression diffs, Core Web Vitals, load SLA tests, accessibility & security audits,
and enforces Zero-Trust verification via lazily-instantiated subsystems.
"""

from __future__ import annotations

import contextlib
import fnmatch
import inspect
import threading
import weakref
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlparse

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
from reinwright.harness.evaluator import ZeroTrustEvaluator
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
    from reinwright.contracts.openapi import OpenAPIValidator
    from reinwright.contracts.realtime import RealtimeContractRule
    from reinwright.core.chaos import ChaosProfile, NetworkChaosController
    from reinwright.harness.evaluator import RegisteredNetworkRule
    from reinwright.harness.oracles import WebhookCall, WebhookCaptureServer
    from reinwright.harness.playwright_bridge import PlaywrightZeroTrustBridge
    from reinwright.harness.subsystems.audits import AuditsSubsystem
    from reinwright.harness.subsystems.chaos import ChaosSubsystem
    from reinwright.harness.subsystems.contracts import ContractsSubsystem
    from reinwright.harness.subsystems.network import NetworkSubsystem
    from reinwright.harness.subsystems.oracles import OraclesSubsystem
    from reinwright.harness.upstream_mock import UpstreamChaosProfile, UpstreamMockServer

_UNSET: Any = object()


def _format_failure_report(test_name: str, report: VerificationReport) -> str:
    lines = [
        f"Zero-Trust verification failed for {test_name!r} ({len(report.all_failures)} failure(s)):"
    ]
    for item in report.all_failures:
        lines.append(f"  - {item}")
    return "\n".join(lines)


def _matches_probe_url(record: NetworkRecord, pattern: str | None) -> bool:
    """Return True when *record* matches a URL-scoped negative probe *pattern*."""
    if pattern is None or pattern in ("", "*", "**", "**/*"):
        return True
    raw_url = record.unredacted_record().url
    has_glob = "*" in pattern or "?" in pattern or ("[" in pattern and "]" in pattern)
    norm_pat = pattern.split("?", 1)[0]
    for candidate in (record.url, raw_url):
        if not candidate:
            continue
        url_no_query = candidate.split("?", 1)[0]
        path = urlparse(candidate).path
        if has_glob:
            if (
                fnmatch.fnmatchcase(candidate, pattern)
                or fnmatch.fnmatchcase(url_no_query, pattern)
                or fnmatch.fnmatchcase(path, pattern)
            ):
                return True
        else:
            if (
                candidate == pattern
                or url_no_query == norm_pat
                or path == norm_pat
                or path.rstrip("/") == norm_pat.rstrip("/")
            ):
                return True
    return False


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


class AssertionHarness:
    """Deterministic human oracle and runtime observer for Reinwright tests.

    Implements :class:`reinwright.protocols.HarnessHook` so :class:`AIDriver`
    reports every goal, driving step, typed extraction, and token telemetry
    directly to the harness. Pillar functionality is organized into five
    lazily-instantiated subsystems (:attr:`net`, :attr:`audits`,
    :attr:`oracles`, :attr:`chaos`, :attr:`contracts`).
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
        self._probe_local = threading.local()
        self._negative_probe_rules: list[tuple[int, str | None]] = []
        self._next_probe_rule_id: int = 1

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

        self._net_subsystem: NetworkSubsystem | None = None
        self._audits_subsystem: AuditsSubsystem | None = None
        self._oracles_subsystem: OraclesSubsystem | None = None
        self._chaos_subsystem: ChaosSubsystem | None = None
        self._contracts_subsystem: ContractsSubsystem | None = None

        if driver is not None:
            self.attach_driver(driver)

    # ------------------------------------------------------------------
    # Lazily-instantiated subsystems
    # ------------------------------------------------------------------

    @property
    def net(self) -> NetworkSubsystem:
        """Return the lazily-instantiated :class:`NetworkSubsystem`."""
        with self._lock:
            if self._net_subsystem is None:
                from reinwright.harness.subsystems.network import NetworkSubsystem

                self._net_subsystem = NetworkSubsystem(self)
            return self._net_subsystem

    @property
    def audits(self) -> AuditsSubsystem:
        """Return the lazily-instantiated :class:`AuditsSubsystem`."""
        with self._lock:
            if self._audits_subsystem is None:
                from reinwright.harness.subsystems.audits import AuditsSubsystem

                self._audits_subsystem = AuditsSubsystem(self)
            return self._audits_subsystem

    @property
    def oracles(self) -> OraclesSubsystem:
        """Return the lazily-instantiated :class:`OraclesSubsystem`."""
        with self._lock:
            if self._oracles_subsystem is None:
                from reinwright.harness.subsystems.oracles import OraclesSubsystem

                self._oracles_subsystem = OraclesSubsystem(self)
            return self._oracles_subsystem

    @property
    def chaos(self) -> ChaosSubsystem:
        """Return the lazily-instantiated :class:`ChaosSubsystem`."""
        with self._lock:
            if self._chaos_subsystem is None:
                from reinwright.harness.subsystems.chaos import ChaosSubsystem

                self._chaos_subsystem = ChaosSubsystem(self)
            return self._chaos_subsystem

    @property
    def contracts(self) -> ContractsSubsystem:
        """Return the lazily-instantiated :class:`ContractsSubsystem`."""
        with self._lock:
            if self._contracts_subsystem is None:
                from reinwright.harness.subsystems.contracts import ContractsSubsystem

                self._contracts_subsystem = ContractsSubsystem(self)
            return self._contracts_subsystem

    # ------------------------------------------------------------------
    # Driver & Playwright bridge integration
    # ------------------------------------------------------------------

    def _is_driver_attached_unlocked(self, driver: Any) -> bool:
        with contextlib.suppress(TypeError):
            if driver in self._attached_drivers:
                return True
        return any(existing is driver for existing in self._attached_non_weakref_drivers)

    def _mark_driver_attached_unlocked(self, driver: Any) -> None:
        try:
            self._attached_drivers.add(driver)
        except TypeError:
            if not any(existing is driver for existing in self._attached_non_weakref_drivers):
                self._attached_non_weakref_drivers.append(driver)

    def _unmark_driver_attached_unlocked(self, driver: Any) -> None:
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

    def detach_driver(self, driver: Any) -> None:
        """Unregister harness telemetry callbacks from *driver* and clear attachment tracking."""
        detach_fn = getattr(driver, "detach_observer", None)
        try:
            if callable(detach_fn):
                sig = inspect.signature(detach_fn)
                accepts_ws = "on_ws_message" in sig.parameters or any(
                    param.kind == inspect.Parameter.VAR_KEYWORD
                    for param in sig.parameters.values()
                )
                observer_kwargs: dict[str, Any] = {
                    "on_network": self.record_network,
                    "on_console_error": self.record_console_error,
                    "on_page_error": self.record_page_error,
                }
                if accepts_ws:
                    observer_kwargs["on_ws_message"] = self.record_ws_message
                detach_fn(**observer_kwargs)
        finally:
            with self._lock:
                self._unmark_driver_attached_unlocked(driver)
                if self._driver is driver:
                    self._driver = None

    def get_playwright_bridge(self) -> PlaywrightZeroTrustBridge | None:
        """Return the active :class:`PlaywrightZeroTrustBridge`, if any."""
        with self._lock:
            return self._playwright_bridge

    def set_playwright_bridge(self, bridge: PlaywrightZeroTrustBridge | None) -> None:
        """Set or clear the active :class:`PlaywrightZeroTrustBridge`."""
        with self._lock:
            self._playwright_bridge = bridge

    def ensure_default_invariants(self, **kwargs: Any) -> None:
        """Apply default invariants only if the caller has not customized invariants."""
        with self._lock:
            if self._invariants_customized:
                return
            if kwargs:
                self.invariants(**kwargs)
                self._invariants_customized = False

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

        from reinwright.harness.playwright_bridge import attach_playwright_page

        bridge = attach_playwright_page(
            page,
            self,
            invariants=invariant_overrides or None,
        )
        self.set_playwright_bridge(bridge)
        return self

    @property
    def playwright_bridge(self) -> PlaywrightZeroTrustBridge | None:
        """Return the active :class:`PlaywrightZeroTrustBridge`, if attached via :meth:`attach`."""
        return self.get_playwright_bridge()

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

    # ------------------------------------------------------------------
    # Thin delegates to NetworkSubsystem (`harness.net`)
    # ------------------------------------------------------------------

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
        return self.net.expect_network(
            url_pattern,
            method=method,
            status=status,
            status_range=status_range,
            request_schema=request_schema,
            response_schema=response_schema,
            request_validator=request_validator,
            response_validator=response_validator,
            predicate=predicate,
            min_calls=min_calls,
            max_calls=max_calls,
            min_count=min_count,
            max_count=max_count,
            max_duration_ms=max_duration_ms,
            description=description,
        )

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
        return self.net.mock_network(
            url_pattern,
            method=method,
            status=status,
            headers=headers,
            json_body=json_body,
            body=body,
            delay_ms=delay_ms,
            abort=abort,
        )

    def clear_network_mocks(self) -> AssertionHarness:
        """Clear all registered route mocks on the active driver if supported."""
        return self.net.clear_network_mocks()

    def run_load_test(
        self,
        targets: Sequence[LoadTarget] | LoadTarget | None = None,
        config: LoadTestConfig | None = None,
        *,
        sla: SLABudget | None = None,
        name: str = "load_test",
        transport: Any | None = None,
        transport_factory: Callable[[], Any] | None = None,
        expected_statuses: Collection[int] | None = None,
        lock_shared_transport: bool = True,
        include_methods: Sequence[str] = ("GET", "POST", "PUT", "PATCH", "DELETE"),
        exclude_static: bool = True,
        url_filter: str | None = None,
    ) -> LoadTestResult:
        """Run a concurrent HTTP load test (explicit targets or bridged from traffic)."""
        if (
            transport_factory is None
            and expected_statuses is None
            and lock_shared_transport is True
        ):
            return self.net.run_load_test(
                targets,
                config,
                sla=sla,
                name=name,
                transport=transport,
                include_methods=include_methods,
                exclude_static=exclude_static,
                url_filter=url_filter,
            )

        net_fn = self.net.run_load_test
        net_params = inspect.signature(net_fn).parameters
        if (
            "transport_factory" in net_params
            and "expected_statuses" in net_params
            and "lock_shared_transport" in net_params
        ):
            return net_fn(  # type: ignore[call-arg]
                targets,
                config,
                sla=sla,
                name=name,
                transport=transport,
                transport_factory=transport_factory,
                expected_statuses=expected_statuses,
                lock_shared_transport=lock_shared_transport,
                include_methods=include_methods,
                exclude_static=exclude_static,
                url_filter=url_filter,
            )

        resolved_targets: Sequence[LoadTarget] | LoadTarget
        if targets is None:
            from reinwright.perf.journey_bridge import records_to_load_targets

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

        from reinwright.perf.load_runner import LoadRunner

        result = LoadRunner(
            transport=transport,
            transport_factory=transport_factory,
            expected_statuses=expected_statuses,
            lock_shared_transport=lock_shared_transport,
        ).run(
            resolved_targets,
            config,
            sla=sla,
            name=name,
        )
        with self._lock:
            self._load_results.append(result)
        return result

    # ------------------------------------------------------------------
    # Browser state inspection helpers
    # ------------------------------------------------------------------

    def _require_driver(self) -> BrowserDriver:
        if self._driver is None:
            raise ReinwrightError(
                "AssertionHarness has no attached BrowserDriver; cannot inspect browser state."
            )
        return self._driver

    def _format_failure_report(self, report: VerificationReport) -> str:
        return _format_failure_report(self.test_name, report)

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
    # Thin delegates to OraclesSubsystem (`harness.oracles`)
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
        return self.oracles.expect_url(
            pattern,
            regex=regex,
            name=name,
            fail_fast=fail_fast,
        )

    def require_url(
        self,
        pattern: str,
        *,
        regex: bool = False,
        name: str | None = None,
    ) -> AssertionResult:
        """Assert current URL matches *pattern* and raise immediately on failure."""
        return self.oracles.require_url(pattern, regex=regex, name=name)

    def expect_title(
        self,
        expected: str,
        *,
        exact: bool = False,
        name: str | None = None,
    ) -> AssertionResult:
        """Assert that the current page title equals or contains *expected*."""
        return self.oracles.expect_title(expected, exact=exact, name=name)

    def expect_cookie(
        self,
        name: str,
        *,
        value: str | None = None,
        exists: bool = True,
    ) -> AssertionResult:
        """Assert presence, absence, or exact value of browser cookie *name*."""
        return self.oracles.expect_cookie(name, value=value, exists=exists)

    def expect_local_storage(
        self,
        key: str,
        *,
        value: str | None = None,
        exists: bool = True,
    ) -> AssertionResult:
        """Assert presence, absence, or exact value of ``localStorage[key]``."""
        return self.oracles.expect_local_storage(key, value=value, exists=exists)

    def expect_text(
        self,
        text: str,
        *,
        present: bool = True,
        name: str | None = None,
    ) -> AssertionResult:
        """Assert that visible page text contains (or excludes) *text*."""
        return self.oracles.expect_text(text, present=present, name=name)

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
        return self.oracles.expect_sql_row(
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
        return self.oracles.capture_webhooks(
            host=host,
            port=port,
            response_status=response_status,
            response_body=response_body,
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
        return self.oracles.expect_webhook(
            calls,
            path_pattern,
            method=method,
            schema=schema,
            predicate=predicate,
            min_calls=min_calls,
            max_calls=max_calls,
            name=name,
        )

    # ------------------------------------------------------------------
    # Thin delegates to ChaosSubsystem (`harness.chaos`)
    # ------------------------------------------------------------------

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
        return self.chaos.mock_upstream(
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
        return self.chaos.simulate_network(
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
            sleep_fn=sleep_fn,
        )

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
        return self.chaos.expect_idempotent(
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
            name=name,
        )

    # ------------------------------------------------------------------
    # Thin delegates to AuditsSubsystem (`harness.audits`)
    # ------------------------------------------------------------------

    def expect_auth_matrix(
        self,
        client: Any,
        *,
        roles: Mapping[str, Mapping[str, str]],
        cases: Sequence[AuthMatrixCase],
        name: str | None = None,
    ) -> AuthMatrixReport:
        """Run an OWASP API #1 BOLA/IDOR authorization matrix probe and record SARIF findings."""
        return self.audits.expect_auth_matrix(
            client,
            roles=roles,
            cases=cases,
            name=name,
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
        return self.audits.expect_visual_match(
            name,
            baseline_dir=baseline_dir,
            threshold=threshold,
            mask_regions=mask_regions,
            mask_mobile_bars=mask_mobile_bars,
            update_baseline=update_baseline,
        )

    def collect_web_vitals(self) -> WebVitalsReport:
        """Capture Core Web Vitals and resource telemetry from the active browser."""
        return self.audits.collect_web_vitals()

    def audit_a11y(
        self,
        *,
        min_impact: A11yImpact | None = None,
        engine: Literal["axe", "minimal"] = "axe",
        tags: Sequence[str] | None = None,
        context: str | list[Any] | dict[str, Any] | None = None,
        options: Mapping[str, Any] | None = None,
        include_frames: bool = True,
    ) -> A11yReport:
        """Run a deterministic WCAG 2.1 Level A/AA audit on the active browser."""
        return self.audits.audit_a11y(
            min_impact=min_impact,
            engine=engine,
            tags=tags,
            context=context,
            options=options,
            include_frames=include_frames,
        )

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
        return self.audits.audit_mobile_a11y(
            driver_or_xml,
            platform=platform,
            screen=screen,
            min_impact=min_impact,
            density=density,
            scale=scale,
            rules=rules,
            fail_on_violation=fail_on_violation,
        )

    def audit_security(
        self,
        *,
        check_headers: bool = True,
        check_cookies: bool = True,
        check_secrets: bool = True,
        check_https: bool = False,
        trusted_origins: Sequence[str] | None = None,
        httponly_exempt_cookies: Collection[str] | None = None,
        auth_token_response_paths: Collection[str] | None = None,
    ) -> SecurityReport:
        """Run a deterministic security hygiene audit across browser & network artifacts."""
        return self.audits.audit_security(
            check_headers=check_headers,
            check_cookies=check_cookies,
            check_secrets=check_secrets,
            check_https=check_https,
            trusted_origins=trusted_origins,
            httponly_exempt_cookies=httponly_exempt_cookies,
            auth_token_response_paths=auth_token_response_paths,
        )

    # ------------------------------------------------------------------
    # Thin delegates to ContractsSubsystem (`harness.contracts`)
    # ------------------------------------------------------------------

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
        validate_responses: bool = True,
        fail_on_schema_violation: bool = True,
        spec_base_dir: str | Path | None = None,
        headers: Mapping[str, str] | None = None,
        name: str | None = None,
    ) -> FuzzReport:
        """Run deterministic ($0.00) OpenAPI fuzzing via *client* and record SARIF findings."""
        return self.contracts.fuzz_openapi(
            client,
            spec,
            seed=seed,
            max_cases_per_endpoint=max_cases_per_endpoint,
            include_methods=include_methods,
            fail_on_5xx=fail_on_5xx,
            fail_on_secret_leak=fail_on_secret_leak,
            validate_responses=validate_responses,
            fail_on_schema_violation=fail_on_schema_violation,
            spec_base_dir=spec_base_dir,
            headers=headers,
            name=name,
        )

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
        return self.contracts.expect_schema_snapshot(
            baseline_path,
            records=records,
            update_baseline=update_baseline,
            fail_on_breaking=fail_on_breaking,
            name=name,
        )

    def expect_openapi_conformance(
        self,
        spec: str | Path | dict[str, Any],
        *,
        strict_paths: bool = False,
    ) -> AssertionHarness:
        """Register an OpenAPI 3.0/3.1 spec validated against recorded traffic."""
        return self.contracts.expect_openapi_conformance(spec, strict_paths=strict_paths)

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
        return self.contracts.record_contract(
            consumer=consumer,
            provider=provider,
            output_path=output_path,
            version=version,
            anonymize=anonymize,
            url_filter=url_filter,
            include_statuses=include_statuses,
        )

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
        return self.contracts.expect_ws_message(
            url_pattern,
            schema=schema,
            direction=direction,
            event_type=event_type,
            min_messages=min_messages,
            max_messages=max_messages,
            description=description,
        )

    # ------------------------------------------------------------------
    # Explicit human assertions
    # ------------------------------------------------------------------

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

    def _get_thread_probe_patterns(self) -> list[str | None]:
        patterns: list[str | None] | None = getattr(self._probe_local, "patterns", None)
        if patterns is None:
            patterns = []
            self._probe_local.patterns = patterns
        return patterns

    @property
    def _negative_probe_depth(self) -> int:
        with self._lock:
            return len(self._get_thread_probe_patterns()) + len(self._negative_probe_rules)

    def _push_negative_probe_rule(self, url_pattern: str | None = None) -> int:
        """Register a URL-scoped (cross-thread) negative probe rule and return its token."""
        with self._lock:
            token = self._next_probe_rule_id
            self._next_probe_rule_id += 1
            self._negative_probe_rules.append((token, url_pattern))
            return token

    def _pop_negative_probe_rule(self, token: int) -> None:
        """Remove a previously registered URL-scoped negative probe rule by *token*."""
        with self._lock:
            self._negative_probe_rules = [
                entry for entry in self._negative_probe_rules if entry[0] != token
            ]

    @contextlib.contextmanager
    def _negative_probe_scope(
        self,
        url_pattern: str | None = None,
        *,
        cross_thread: bool = False,
    ) -> Iterator[None]:
        """Mark matching network records captured within this scope as ``is_negative_probe=True``.

        By default, scopes are thread-local so concurrent probes never silence real errors
        on other threads. Pass ``cross_thread=True`` with a specific ``url_pattern`` when
        a probe executes across worker threads (e.g. concurrent idempotency probes).
        """
        if cross_thread:
            token = self._push_negative_probe_rule(url_pattern)
            try:
                yield
            finally:
                self._pop_negative_probe_rule(token)
            return

        patterns = self._get_thread_probe_patterns()
        patterns.append(url_pattern)
        try:
            yield
        finally:
            if patterns:
                patterns.pop()

    def _matches_active_negative_probe_unlocked(self, record: NetworkRecord) -> bool:
        thread_patterns: Sequence[str | None] = getattr(self._probe_local, "patterns", ())
        for pat in thread_patterns:
            if _matches_probe_url(record, pat):
                return True
        for _, rule_pat in self._negative_probe_rules:
            if _matches_probe_url(record, rule_pat):
                return True
        return False

    def record_network(self, record: NetworkRecord) -> None:
        """Record a captured HTTP request/response observed from browser or API client."""
        with self._lock:
            if not record.is_negative_probe and self._matches_active_negative_probe_unlocked(
                record
            ):
                record.is_negative_probe = True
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
            has_contract_work = bool(
                self._contract_violations or self._openapi_validators or self._realtime_rules
            )
        if not has_contract_work:
            return []
        return self.contracts.collect_violations()

    def _evaluate_with_browser_state(
        self,
        *,
        current_url: str = "",
        cookies: Sequence[Mapping[str, Any]] = (),
        local_storage: Mapping[str, str] | None = None,
        session_storage: Mapping[str, str] | None = None,
        extra_probe_violations: Sequence[InvariantViolation] = (),
    ) -> VerificationReport:
        """Run :class:`ZeroTrustEvaluator` using pre-collected browser state and cache the report."""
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
            auth_matrix_reports=auth_matrix_snap,
            fuzz_reports=fuzz_reports_snap,
            idempotency_reports=idempotency_snap,
            contract_violations=contract_violations,
            visual_diffs=visual_diffs_snap,
            sla_results=load_results_snap,
            cookies=cookies,
            current_url=current_url,
            local_storage=local_storage,
            session_storage=session_storage,
            app_logs=app_logs_snap,
            extra_invariant_violations=extra_probe_violations,
        )
        with self._lock:
            self._last_report = report
        return report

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
        session_storage: dict[str, str] = {}
        if driver is not None:
            device_logs_fn = getattr(driver, "device_logs", None)
            if callable(device_logs_fn):
                try:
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
                except Exception as exc:
                    err_text = redact_inline_secrets(str(exc))
                    for rule_name, active in (
                        ("no_app_crashes", invariants.no_app_crashes),
                        ("no_anr", invariants.no_anr),
                    ):
                        if active:
                            probe_violations.append(
                                InvariantViolation(
                                    rule=rule_name,
                                    message=(
                                        f"Failed to inspect driver.device_logs() while {rule_name} "
                                        f"is active: {type(exc).__name__}: {err_text}"
                                    ),
                                    details={
                                        "source": "driver.device_logs",
                                        "error_type": type(exc).__name__,
                                        "error": err_text,
                                    },
                                )
                            )
            try:
                current_url = driver.current_url()
            except Exception as exc:
                current_url = ""
                err_text = redact_inline_secrets(str(exc))
                for rule_name, active in (
                    ("https_only", invariants.https_only),
                    ("allowed_domains", invariants.allowed_domains is not None),
                    ("forbidden_url_patterns", bool(invariants.forbidden_url_patterns)),
                ):
                    if active:
                        probe_violations.append(
                            InvariantViolation(
                                rule=rule_name,
                                message=(
                                    f"Failed to inspect driver.current_url() while {rule_name} "
                                    f"is active: {type(exc).__name__}: {err_text}"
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
            session_storage_fn = getattr(driver, "session_storage", None)
            if callable(session_storage_fn):
                try:
                    raw_ss = session_storage_fn()
                    session_storage = dict(raw_ss) if isinstance(raw_ss, Mapping) else {}
                except Exception as exc:
                    session_storage = {}
                    if invariants.no_secret_leaks:
                        err_text = redact_inline_secrets(str(exc))
                        probe_violations.append(
                            InvariantViolation(
                                rule="no_secret_leaks",
                                message=(
                                    "Failed to inspect driver.session_storage() while no_secret_leaks "
                                    f"is active: {type(exc).__name__}: {err_text}"
                                ),
                                details={
                                    "source": "driver.session_storage",
                                    "error_type": type(exc).__name__,
                                    "error": err_text,
                                },
                            )
                        )

        return self._evaluate_with_browser_state(
            current_url=current_url,
            cookies=cookies,
            local_storage=local_storage,
            session_storage=session_storage,
            extra_probe_violations=probe_violations,
        )

    def _verify_report(self, report: VerificationReport) -> VerificationReport:
        """Raise the appropriate typed Zero-Trust exception when *report* failed."""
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
        failed_auth_matrix = [r for r in report.auth_matrix_reports if not r.passed]
        failed_fuzz = [r for r in report.fuzz_reports if not r.passed]
        failed_idempotency = [r for r in report.idempotency_reports if not r.passed]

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
                (
                    "security",
                    bool(failed_sec_reports) or bool(failed_auth_matrix) or bool(failed_fuzz),
                ),
                ("idempotency", bool(failed_idempotency)),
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
        all_assertions_contract = bool(failed_assertions) and all(
            a.category == "contract" for a in failed_assertions
        )
        if (
            bool(contract_violations)
            and set(active_buckets) <= {"contracts", "assertions"}
            and (not failed_assertions or all_assertions_contract)
        ):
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
        has_security_failure = (
            bool(failed_sec_reports)
            or bool(failed_auth_matrix)
            or bool(failed_fuzz)
            or all_assertions_security
        )
        if (
            set(active_buckets) <= {"security", "invariants", "assertions"}
            and has_security_failure
            and (
                not has_invariants
                or all(v.rule in _security_invariant_rules for v in report.invariant_violations)
            )
            and (not failed_assertions or all_assertions_security)
        ):
            sec_findings: list[Any] = []
            seen_sec: set[tuple[str, str, str, str]] = set()
            for finding in (
                *(f for r in failed_sec_reports for f in r.findings),
                *(f for r in failed_auth_matrix for f in r.security_findings),
                *(f for r in failed_fuzz for f in r.security_findings),
            ):
                key = (
                    finding.rule_id,
                    finding.location,
                    finding.message,
                    finding.redacted_evidence,
                )
                if key not in seen_sec:
                    seen_sec.add(key)
                    sec_findings.append(finding)
            raise SecurityViolationError(
                message,
                findings=sec_findings,
                report=report,
            )

        raise ZeroTrustViolationError(message, report=report)

    def verify(self) -> VerificationReport:
        """Enforce Zero-Trust verification and raise a typed violation error on failure."""
        return self._verify_report(self.evaluate())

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
