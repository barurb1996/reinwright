"""Native asynchronous Zero-Trust assertion harness for Reinwright.

Composes :class:`AssertionHarness` so runtime invariants, redaction, evidence
building, HTML/JUnit/SARIF reporting, and deterministic checks stay 100%
consistent between sync and async test suites.
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import inspect
import json
import logging
import random
import time
import warnings
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from reinwright.exceptions import (
    InvariantViolationError,
    NetworkContractError,
    ReinwrightError,
    SecurityViolationError,
    ZeroTrustViolationError,
)
from reinwright.harness.assertions import AssertionHarness, _format_failure_report
from reinwright.harness.async_playwright_bridge import (
    AsyncPlaywrightZeroTrustBridge,
    attach_async_playwright_page,
)
from reinwright.redaction import (
    REDACTED,
    is_sensitive_header_name,
    is_sensitive_key,
    redact_inline_secrets,
    redact_url,
)
from reinwright.types import (
    A11yImpact,
    A11yReport,
    AssertionResult,
    AuthMatrixCase,
    AuthMatrixReport,
    ExtractionRecord,
    FuzzReport,
    GoalResult,
    IdempotencyReport,
    InvariantConfig,
    InvariantViolation,
    LoadTestResult,
    NetworkExpectation,
    NetworkRecord,
    OracleGuardEvent,
    SchemaDriftItem,
    SecurityReport,
    SecuritySeverity,
    StepRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
    VerificationReport,
    VisualDiffResult,
    WebSocketMessageRecord,
    WebVitalsReport,
)

if TYPE_CHECKING:
    from reinwright.api.assertions import APIResponse
    from reinwright.api.async_client import AsyncReinwrightAPIClient
    from reinwright.core.chaos import ChaosConfig, ChaosProfile
    from reinwright.harness.oracles import WebhookCall, WebhookCaptureServer
    from reinwright.harness.upstream_mock import UpstreamChaosProfile, UpstreamMockServer

_LOGGER = logging.getLogger(__name__)

_SEVERITY_RANK: dict[SecuritySeverity, int] = {
    SecuritySeverity.LOW: 1,
    SecuritySeverity.MEDIUM: 2,
    SecuritySeverity.HIGH: 3,
    SecuritySeverity.CRITICAL: 4,
}

_ASYNC_UPSTREAM_MOCK_CLS: type[Any] | None = None


def _get_async_upstream_mock_cls() -> type[Any]:
    """Lazily construct an UpstreamMockServer subclass supporting ``async with``."""
    global _ASYNC_UPSTREAM_MOCK_CLS
    if _ASYNC_UPSTREAM_MOCK_CLS is not None:
        return _ASYNC_UPSTREAM_MOCK_CLS

    from reinwright.harness.upstream_mock import UpstreamMockServer

    class _AsyncUpstreamMockServer(UpstreamMockServer):
        """UpstreamMockServer supporting both synchronous ``with`` and ``async with``."""

        async def __aenter__(self) -> _AsyncUpstreamMockServer:
            await asyncio.to_thread(self.start)
            return self

        async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            await asyncio.to_thread(self.stop)

    _ASYNC_UPSTREAM_MOCK_CLS = _AsyncUpstreamMockServer
    return _ASYNC_UPSTREAM_MOCK_CLS


def _resolve_fail_on_severity(fail_on: SecuritySeverity | str) -> int:
    if isinstance(fail_on, SecuritySeverity):
        return _SEVERITY_RANK[fail_on]
    normalized = str(fail_on).strip().lower()
    for sev, rank in _SEVERITY_RANK.items():
        if sev.value == normalized:
            return rank
    raise ValueError(
        f"Invalid fail_on severity {fail_on!r}; expected one of 'low', 'medium', 'high', 'critical'."
    )


def _is_async_api_client(client: Any) -> bool:
    """Return True when *client* is an async API client (not a sync ReinwrightAPIClient)."""
    from reinwright.api.async_client import AsyncReinwrightAPIClient
    from reinwright.api.client import ReinwrightAPIClient

    if isinstance(client, AsyncReinwrightAPIClient):
        return True
    if isinstance(client, ReinwrightAPIClient):
        return False
    req_fn = getattr(client, "request", None)
    if inspect.iscoroutinefunction(req_fn):
        return True
    return callable(client) and inspect.iscoroutinefunction(client)


def _driver_accepts_ws_observer(fn: Callable[..., Any]) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    return "on_ws_message" in sig.parameters or any(
        param.kind == inspect.Parameter.VAR_KEYWORD for param in sig.parameters.values()
    )


class AsyncNetworkChaosController:
    """Async-aware deterministic network chaos controller supporting ``async with`` and ``with``."""

    def __init__(
        self,
        target: Any,
        config: ChaosConfig,
        *,
        harness: AssertionHarness,
        sleep_fn: Callable[[float], Any] | None = None,
    ) -> None:
        from reinwright.core.chaos import _compile_route_pattern, _resolve_playwright_page

        self._page = _resolve_playwright_page(target)
        self._config = config
        self._harness = harness
        self._sleep = sleep_fn
        self._pattern = _compile_route_pattern(config.url_pattern)
        self._rng = random.Random(config.seed)
        self._handler: Callable[..., Any] | None = None
        self._cdp_session: Any | None = None
        self._cdp_attached = False
        self._probe_rule_token: int | None = None

        self.active = False
        self.intercepted_count = 0
        self.aborted_count = 0
        self.failed_count = 0
        self.delayed_count = 0
        self.decisions: list[dict[str, Any]] = []

    @property
    def config(self) -> ChaosConfig:
        """Return the immutable chaos configuration for this controller."""
        return self._config

    @property
    def page(self) -> Any:
        """Return the resolved Playwright ``Page`` object."""
        return self._page

    @property
    def pattern(self) -> Any:
        """Return the compiled Playwright route matcher."""
        return self._pattern

    def _push_probe_rule(self) -> None:
        with self._harness._lock:
            if self._probe_rule_token is None:
                self._probe_rule_token = self._harness._push_negative_probe_rule(
                    self._config.url_pattern
                )

    def _pop_probe_rule(self) -> None:
        with self._harness._lock:
            if self._probe_rule_token is not None:
                self._harness._pop_negative_probe_rule(self._probe_rule_token)
                self._probe_rule_token = None

    async def _aattach_slow_3g_cdp(self) -> None:
        context = getattr(self._page, "context", None)
        new_cdp = getattr(context, "new_cdp_session", None)
        if not callable(new_cdp):
            return
        session: Any | None = None
        try:
            session = await _maybe_await(new_cdp(self._page))
            send = getattr(session, "send", None)
            if not callable(send):
                return
            await _maybe_await(
                send(
                    "Network.emulateNetworkConditions",
                    {
                        "offline": False,
                        "latency": self._config.latency_ms,
                        "downloadThroughput": self._config.download_kbps * 1024.0 / 8.0,
                        "uploadThroughput": self._config.upload_kbps * 1024.0 / 8.0,
                    },
                )
            )
            self._cdp_session = session
            self._cdp_attached = True
        except Exception:
            if session is not None:
                detach = getattr(session, "detach", None)
                if callable(detach):
                    with contextlib.suppress(Exception):
                        await _maybe_await(detach())
            self._cdp_session = None
            self._cdp_attached = False

    async def _adetach_cdp(self) -> None:
        session = self._cdp_session
        self._cdp_session = None
        self._cdp_attached = False
        if session is None:
            return
        send = getattr(session, "send", None)
        if callable(send):
            with contextlib.suppress(Exception):
                await _maybe_await(
                    send(
                        "Network.emulateNetworkConditions",
                        {
                            "offline": False,
                            "latency": 0,
                            "downloadThroughput": -1,
                            "uploadThroughput": -1,
                        },
                    )
                )
        detach = getattr(session, "detach", None)
        if callable(detach):
            with contextlib.suppress(Exception):
                await _maybe_await(detach())

    async def _adelay_route_ms(self, delay_ms: int) -> None:
        from reinwright.core.chaos import MAX_CHAOS_DELAY_MS

        if delay_ms <= 0:
            return
        capped_ms = min(int(delay_ms), MAX_CHAOS_DELAY_MS)
        if self._sleep is not None:
            await _maybe_await(self._sleep(capped_ms / 1000.0))
            return
        await asyncio.sleep(capped_ms / 1000.0)

    def _build_async_route_handler(self) -> Callable[..., Any]:
        cfg = self._config

        async def _handle_route(route: Any, request: Any = None) -> None:
            if not self.active:
                fallback = getattr(route, "fallback", None)
                if callable(fallback):
                    await _maybe_await(fallback())
                else:
                    await _maybe_await(route.continue_())
                return
            req = request if request is not None else getattr(route, "request", None)
            req_url = str(
                getattr(req, "url", "")
                or getattr(route, "url", "")
                or cfg.url_pattern
            )
            self.intercepted_count += 1

            if cfg.profile == "offline":
                self.aborted_count += 1
                try:
                    await _maybe_await(route.abort("internetdisconnected"))
                except TypeError:
                    await _maybe_await(route.abort())
                self.decisions.append(
                    {"url": req_url, "action": "abort", "status": None, "delay_ms": 0}
                )
                return

            if cfg.profile == "flaky_503":
                roll = self._rng.random()
                if roll < cfg.failure_rate:
                    self.failed_count += 1
                    body = json.dumps(
                        {
                            "error": "Simulated network chaos failure",
                            "status": cfg.status_code,
                            "profile": "flaky_503",
                        }
                    )
                    await _maybe_await(
                        route.fulfill(
                            status=cfg.status_code,
                            content_type="application/json",
                            body=body,
                        )
                    )
                    self.decisions.append(
                        {
                            "url": req_url,
                            "action": "fulfill_error",
                            "status": cfg.status_code,
                            "delay_ms": 0,
                        }
                    )
                else:
                    await _maybe_await(route.continue_())
                    self.decisions.append(
                        {"url": req_url, "action": "continue", "status": None, "delay_ms": 0}
                    )
                return

            if cfg.profile == "jitter":
                delay_ms = self._rng.randint(cfg.min_ms, cfg.max_ms)
                if delay_ms > 0:
                    await self._adelay_route_ms(delay_ms)
                    self.delayed_count += 1
                elif self._sleep is not None:
                    await _maybe_await(self._sleep(0.0))
                await _maybe_await(route.continue_())
                self.decisions.append(
                    {"url": req_url, "action": "delay", "status": None, "delay_ms": delay_ms}
                )
                return

            # slow_3g
            if not self._cdp_attached:
                delay_ms = cfg.latency_ms
                if delay_ms > 0:
                    await self._adelay_route_ms(delay_ms)
                    self.delayed_count += 1
                await _maybe_await(route.continue_())
                self.decisions.append(
                    {"url": req_url, "action": "delay", "status": None, "delay_ms": delay_ms}
                )
                return

            await _maybe_await(route.continue_())
            self.decisions.append(
                {"url": req_url, "action": "cdp_throttle", "status": None, "delay_ms": 0}
            )

        return _handle_route

    async def aactivate(self) -> AsyncNetworkChaosController:
        """Asynchronously install chaos route handlers (and optional CDP throttling)."""
        if self.active:
            return self
        self._rng = random.Random(self._config.seed)
        if self._config.profile == "slow_3g":
            await self._aattach_slow_3g_cdp()

        handler = self._build_async_route_handler()
        try:
            await _maybe_await(self._page.route(self._pattern, handler))
        except Exception:
            await self._adetach_cdp()
            raise

        self._handler = handler
        self.active = True
        self._push_probe_rule()
        return self

    async def adeactivate(self) -> None:
        """Asynchronously remove chaos route handlers and restore normal network conditions."""
        if (
            not self.active
            and self._handler is None
            and self._cdp_session is None
            and self._probe_rule_token is None
        ):
            return
        self.active = False
        handler = self._handler
        self._handler = None
        try:
            if handler is not None:
                unroute = getattr(self._page, "unroute", None)
                if callable(unroute):
                    try:
                        await _maybe_await(unroute(self._pattern, handler))
                    except Exception as exc:
                        _LOGGER.debug(
                            "Ignoring error while unrouting async chaos handler for %r: %s",
                            self._pattern,
                            exc,
                        )
            await self._adetach_cdp()
        finally:
            self._pop_probe_rule()

    def activate(self) -> AsyncNetworkChaosController:
        """Synchronously activate chaos on a sync-compatible page/mock."""
        if self.active:
            return self
        from reinwright.core.chaos import NetworkChaosController

        sync_ctrl = NetworkChaosController(
            self._page,
            self._config,
            sleep_fn=self._sleep if not inspect.iscoroutinefunction(self._sleep) else None,
        )
        self._rng = random.Random(self._config.seed)
        route_fn = self._page.route
        if inspect.iscoroutinefunction(route_fn):
            raise TypeError(
                "Async Playwright page requires `async with harness.simulate_network(...):`."
            )
        handler = sync_ctrl._build_route_handler()
        res = route_fn(self._pattern, handler)
        if inspect.isawaitable(res):
            if inspect.iscoroutine(res):
                res.close()
            raise TypeError(
                "Async Playwright page requires `async with harness.simulate_network(...):`."
            )
        self._handler = handler
        self._sync_delegate: NetworkChaosController | None = sync_ctrl
        sync_ctrl.active = True
        self.active = True
        self._push_probe_rule()
        return self

    def deactivate(self) -> None:
        """Synchronously deactivate chaos installed via :meth:`activate`."""
        sync_ctrl = getattr(self, "_sync_delegate", None)
        if sync_ctrl is not None:
            sync_ctrl.active = False
            self.intercepted_count += sync_ctrl.intercepted_count
            self.aborted_count += sync_ctrl.aborted_count
            self.failed_count += sync_ctrl.failed_count
            self.delayed_count += sync_ctrl.delayed_count
            self.decisions.extend(sync_ctrl.decisions)
            self._sync_delegate = None
        self.active = False
        handler = self._handler
        self._handler = None
        try:
            if handler is not None:
                unroute = getattr(self._page, "unroute", None)
                if callable(unroute) and not inspect.iscoroutinefunction(unroute):
                    with contextlib.suppress(Exception):
                        res = unroute(self._pattern, handler)
                        if inspect.iscoroutine(res):
                            res.close()
        finally:
            self._pop_probe_rule()

    async def __aenter__(self) -> AsyncNetworkChaosController:
        return await self.aactivate()

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: Any,
    ) -> Literal[False]:
        await self.adeactivate()
        return False

    def __enter__(self) -> AsyncNetworkChaosController:
        return self.activate()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: Any,
    ) -> Literal[False]:
        self.deactivate()
        return False

_LOCAL_STORAGE_JS = """() => {
  const out = {};
  try {
    for (let i = 0; i < window.localStorage.length; i++) {
      const key = window.localStorage.key(i);
      if (key !== null) {
        out[key] = window.localStorage.getItem(key) ?? '';
      }
    }
  } catch (e) {}
  return out;
}"""

_SESSION_STORAGE_JS = """() => {
  const out = {};
  try {
    for (let i = 0; i < window.sessionStorage.length; i++) {
      const key = window.sessionStorage.key(i);
      if (key !== null) {
        out[key] = window.sessionStorage.getItem(key) ?? '';
      }
    }
  } catch (e) {}
  return out;
}"""


def _redact_storage_value(key: str, value: str | None) -> str | None:
    """Redact sensitive cookie / storage values before embedding in messages or evidence."""
    if value is None:
        return None
    if is_sensitive_key(key) or is_sensitive_header_name(key):
        return REDACTED
    return redact_inline_secrets(value)


_PAGE_TEXT_JS = (
    "() => (document.body && document.body.innerText) ? document.body.innerText : ''"
)

_SELECTOR_VISIBLE_JS = """(selector) => {
  const el = document.querySelector(selector);
  if (!el) return false;
  const style = window.getComputedStyle(el);
  if (!style || style.display === 'none' || style.visibility === 'hidden') return false;
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
}"""


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


class AsyncAssertionHarness:
    """Native async deterministic oracle composing :class:`AssertionHarness`.

    Supports ``async with AsyncAssertionHarness(...) as harness:`` with
    automatic Zero-Trust invariant verification on clean exit, native ``async``
    DOM/page assertions with deterministic polling, :class:`AsyncPlaywrightZeroTrustBridge`
    attachment, and :class:`AsyncReinwrightAPIClient` network observation.
    """

    def __init__(
        self,
        *,
        test_name: str = "unnamed_async_test",
        invariants: InvariantConfig | None = None,
        update_visual_baselines: bool = False,
        update_contract_baselines: bool = False,
        sync_harness: AssertionHarness | None = None,
    ) -> None:
        if sync_harness is not None:
            self._sync = sync_harness
        else:
            self._sync = AssertionHarness(
                driver=None,
                test_name=test_name,
                invariants=invariants,
                update_visual_baselines=update_visual_baselines,
                update_contract_baselines=update_contract_baselines,
            )
        self._page: Any | None = None
        self._async_bridge: AsyncPlaywrightZeroTrustBridge | None = None
        self._async_driver: Any | None = None
        self._attached_api_clients: list[Any] = []
        self._last_async_report: VerificationReport | None = None
        self._last_async_report_state: tuple[Any, ...] | None = None

    def _sync_state_snapshot_key(self) -> tuple[Any, ...]:
        """Return a deterministic fingerprint of composed sync harness state to detect post-eval mutations."""
        with self._sync._lock:
            return (
                len(self._sync._network_records),
                len(self._sync._console_errors),
                len(self._sync._page_errors),
                len(self._sync._assertions),
                len(self._sync._network_rules),
                len(self._sync._a11y_reports),
                len(self._sync._security_reports),
                len(self._sync._auth_matrix_reports),
                len(self._sync._fuzz_reports),
                len(self._sync._idempotency_reports),
                len(self._sync._oracle_violations),
                len(self._sync._ws_messages),
                len(self._sync._web_vitals),
                len(self._sync._load_results),
                len(self._sync._visual_diffs),
                len(self._sync._steps),
                len(self._sync._goals),
                len(self._sync._extractions),
                self._sync.invariant_config.model_dump_json(),
            )

    def has_fresh_async_report(self) -> bool:
        """Return True iff ``_last_async_report`` matches the current harness state without post-eval mutations."""
        return (
            self._last_async_report is not None
            and self._last_async_report_state == self._sync_state_snapshot_key()
        )

    def has_active_async_page_invariants(self) -> bool:
        """Return True when an async page/driver is attached and browser-state invariants require ``aevaluate()``."""
        if self._resolve_active_page_or_started_driver() is None:
            return False
        inv = self._sync.invariant_config
        with self._sync._lock:
            needs_auto_a11y = inv.no_a11y_violations and not self._sync._a11y_reports
        return bool(
            inv.https_only
            or inv.secure_cookies
            or inv.no_secret_leaks
            or inv.allowed_domains is not None
            or inv.forbidden_url_patterns
            or needs_auto_a11y
        )

    # ------------------------------------------------------------------
    # Core composition & lifecycle
    # ------------------------------------------------------------------

    @property
    def sync_harness(self) -> AssertionHarness:
        """Return the underlying :class:`AssertionHarness` instance."""
        return self._sync

    @property
    def test_name(self) -> str:
        """Name/nodeid of the test tracked by this harness."""
        return self._sync.test_name

    @property
    def async_driver(self) -> Any | None:
        """Currently attached async browser driver, if any."""
        return self._async_driver

    def _resolve_active_page(self) -> Any | None:
        """Resolve the live async page dynamically (supporting lazy-started drivers)."""
        if self._page is not None:
            return self._page
        if self._async_bridge is not None and self._async_bridge.page is not None:
            return self._async_bridge.page
        if self._async_driver is not None:
            driver_page = getattr(self._async_driver, "page", None)
            if driver_page is not None:
                return driver_page
            driver_page = getattr(self._async_driver, "_page", None)
            if driver_page is not None:
                return driver_page
        return None

    def _resolve_active_page_or_started_driver(self) -> Any | None:
        """Return active page, or attached non-lazy/started async driver without launching browsers."""
        page = self._resolve_active_page()
        if page is not None:
            return page
        driver = self._async_driver
        if driver is None:
            return None
        # Do not force-launch a lazy driver that has not yet been started by the test.
        if callable(getattr(driver, "start", None)):
            started = getattr(driver, "started", None)
            if started is None:
                started = getattr(driver, "_started", False)
            if not started:
                return None
        return driver

    @property
    def page(self) -> Any | None:
        """Currently attached async Playwright ``Page`` (including lazy-started drivers), if any."""
        return self._resolve_active_page()

    @property
    def playwright_bridge(self) -> Any:
        """Active Playwright bridge attached to this harness, if any."""
        return self._async_bridge or self._sync.get_playwright_bridge()

    def get_playwright_bridge(self) -> Any:
        """Return the active Playwright bridge (sync or async), if any."""
        return self._async_bridge or self._sync.get_playwright_bridge()

    def set_playwright_bridge(self, bridge: Any | None) -> None:
        """Set or clear the active Playwright bridge reference."""
        self._async_bridge = bridge if isinstance(bridge, AsyncPlaywrightZeroTrustBridge) else None
        if self._async_bridge is not None and self._page is None:
            self._page = self._async_bridge.page
        self._sync.set_playwright_bridge(bridge)

    @property
    def evidence(self) -> TestEvidence:
        """Build and return a :class:`TestEvidence` snapshot from the composed harness."""
        return self._sync.build_evidence(report=self._last_async_report)

    @property
    def invariant_config(self) -> InvariantConfig:
        """Return the active :class:`InvariantConfig`."""
        return self._sync.invariant_config

    @property
    def network_records(self) -> list[NetworkRecord]:
        """Return all captured network records."""
        return self._sync.network_records

    @property
    def network_expectations(self) -> list[NetworkExpectation]:
        """Return all registered serializable network expectations."""
        return self._sync.network_expectations

    @property
    def console_errors(self) -> list[str]:
        """Return all captured console errors."""
        return self._sync.console_errors

    @property
    def page_errors(self) -> list[str]:
        """Return all captured uncaught page errors."""
        return self._sync.page_errors

    @property
    def ws_messages(self) -> list[WebSocketMessageRecord]:
        """Return all captured WebSocket/SSE messages."""
        return self._sync.ws_messages

    @property
    def assertions(self) -> list[AssertionResult]:
        """Return all recorded deterministic assertions."""
        return self._sync.assertions

    @property
    def goals(self) -> list[str]:
        """Return all AI goals started during this test."""
        return self._sync.goals

    @property
    def steps(self) -> list[StepRecord]:
        """Return all AI driving steps recorded during this test."""
        return self._sync.steps

    @property
    def extractions(self) -> list[ExtractionRecord]:
        """Return all typed ``ai.read()`` extraction records."""
        return self._sync.extractions

    @property
    def web_vitals(self) -> list[WebVitalsReport]:
        """Return all captured Core Web Vitals snapshots."""
        return self._sync.web_vitals

    @property
    def load_results(self) -> list[LoadTestResult]:
        """Return all recorded load test results."""
        return self._sync.load_results

    @property
    def visual_diffs(self) -> list[VisualDiffResult]:
        """Return all recorded visual regression comparison results."""
        return self._sync.visual_diffs

    @property
    def a11y_reports(self) -> list[A11yReport]:
        """Return all recorded accessibility audit reports."""
        return self._sync.a11y_reports

    @property
    def security_reports(self) -> list[SecurityReport]:
        """Return all recorded security audit reports."""
        return self._sync.security_reports

    @property
    def auth_matrix_reports(self) -> list[AuthMatrixReport]:
        """Return all recorded OWASP API #1 BOLA/IDOR auth matrix reports."""
        return self._sync.auth_matrix_reports

    @property
    def fuzz_reports(self) -> list[FuzzReport]:
        """Return all recorded deterministic OpenAPI fuzzing reports."""
        return self._sync.fuzz_reports

    @property
    def idempotency_reports(self) -> list[IdempotencyReport]:
        """Return all recorded concurrent idempotency probe reports."""
        return self._sync.idempotency_reports

    @property
    def oracle_violations(self) -> list[OracleGuardEvent]:
        """Return all recorded Zero-Trust AI Oracle Guard violations/warnings."""
        return self._sync.oracle_violations

    @property
    def token_usage(self) -> TokenUsage | None:
        """Return aggregated LLM token and cost telemetry recorded so far."""
        return self._sync.token_usage

    def _detach_api_clients(self) -> None:
        clients = list(self._attached_api_clients)
        self._attached_api_clients.clear()
        for client in clients:
            detach_fn = getattr(client, "detach_observer", None)
            if callable(detach_fn):
                with contextlib.suppress(Exception):
                    try:
                        detach_fn(
                            on_network=self.record_network,
                            on_assertion=self._sync.record_assertion_result,
                        )
                    except TypeError:
                        detach_fn(on_network=self.record_network)

    def _detach_sync(self) -> None:
        """Synchronously detach bridges, async drivers, and API observers without closing resources."""
        if self._async_bridge is not None:
            with contextlib.suppress(Exception):
                self._async_bridge.detach()
            self._async_bridge = None
        self.detach_async_driver()
        self._detach_api_clients()

    async def __aenter__(self) -> AsyncAssertionHarness:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> Literal[False]:
        try:
            if self._async_bridge is not None:
                with contextlib.suppress(Exception):
                    await self._async_bridge.adrain()
            if self._async_driver is not None:
                adrain_fn = getattr(self._async_driver, "adrain", None)
                if callable(adrain_fn):
                    with contextlib.suppress(Exception):
                        await _maybe_await(adrain_fn())
            if exc_type is None:
                await self.afinalize()
        finally:
            if self._async_bridge is not None:
                with contextlib.suppress(Exception):
                    await self._async_bridge.aclose()
                self._async_bridge = None
            self.detach_async_driver()
            self._detach_api_clients()
        return False

    async def audit_a11y(
        self,
        *,
        min_impact: A11yImpact | None = None,
        engine: Literal["axe"] = "axe",
        tags: Sequence[str] | None = None,
        context: str | list[Any] | dict[str, Any] | None = None,
        options: Mapping[str, Any] | None = None,
        include_frames: bool = True,
    ) -> A11yReport:
        """Run a deterministic async WCAG accessibility audit via axe-core on the attached page."""
        from reinwright.audits.a11y import (
            _build_axe_options,
            evaluate_axe_results,
        )

        if engine != "axe":
            raise ValueError(
                f"Unsupported a11y engine {engine!r}; only 'axe' (axe-core) is supported."
            )

        page = self._require_page()
        resolved_impact = (
            min_impact if min_impact is not None else self._sync.invariant_config.a11y_min_impact
        )
        page_url = await self._read_page_url(page)

        try:
            from axe_playwright_python.async_playwright import Axe as AsyncAxe
        except ImportError as exc:
            raise ImportError(
                "axe-core accessibility audits require the optional 'axe-playwright-python' "
                'package. Install it with: pip install "reinwright[a11y]".'
            ) from exc

        axe = AsyncAxe()
        if include_frames:
            axe_script = getattr(axe, "axe_script", None)
            frames = getattr(page, "frames", None)
            main_frame = getattr(page, "main_frame", None)
            if isinstance(axe_script, str) and axe_script and isinstance(frames, Sequence):
                for frame in frames:
                    if main_frame is not None and frame is main_frame:
                        continue
                    frame_eval = getattr(frame, "evaluate", None)
                    if callable(frame_eval):
                        with contextlib.suppress(Exception):
                            await _maybe_await(frame_eval(axe_script))
        axe_options = _build_axe_options(
            tags=tags,
            options=options,
            include_frames=include_frames,
        )
        axe_results = await axe.run(page, context=context, options=axe_options)
        report = evaluate_axe_results(axe_results, min_impact=resolved_impact)
        if not report.url and page_url:
            report = report.model_copy(update={"url": page_url})

        with self._sync._lock:
            self._sync._a11y_reports.append(report)
        return report

    async def audit_security(
        self,
        *,
        fail_on: SecuritySeverity | str | None = None,
        check_headers: bool = True,
        check_cookies: bool = True,
        check_secrets: bool = True,
        check_storage: bool = True,
        check_https: bool = False,
        trusted_origins: Sequence[str] | None = None,
        httponly_exempt_cookies: Collection[str] | None = None,
        auth_token_response_paths: Collection[str] | None = None,
    ) -> SecurityReport:
        """Run a deterministic async security hygiene audit across page & network telemetry."""
        from reinwright.audits.security import run_security_audit

        fail_threshold = _resolve_fail_on_severity(fail_on) if fail_on is not None else None

        if self._async_bridge is not None:
            with contextlib.suppress(Exception):
                await self._async_bridge.adrain()
        if self._async_driver is not None:
            adrain_fn = getattr(self._async_driver, "adrain", None)
            if callable(adrain_fn):
                with contextlib.suppress(Exception):
                    await _maybe_await(adrain_fn())

        url = ""
        cookies: list[dict[str, Any]] = []
        local_storage: dict[str, str] = {}
        session_storage: dict[str, str] = {}

        active_target = self._resolve_active_page_or_started_driver()
        if active_target is not None:
            url = await self._read_page_url(active_target)
            if check_cookies:
                cookies = await self._read_cookies(active_target)
            if check_storage:
                local_storage = await self._read_local_storage(active_target)
                session_storage = await self._read_session_storage(active_target)

        with self._sync._lock:
            network_snapshot = list(self._sync._network_records)
            console_snapshot = list(self._sync._console_errors)
            page_snapshot = list(self._sync._page_errors)

        report = run_security_audit(
            url=url,
            network_records=network_snapshot,
            cookies=cookies,
            local_storage=local_storage,
            session_storage=session_storage,
            console_errors=console_snapshot,
            page_errors=page_snapshot,
            check_headers=check_headers,
            check_cookies=check_cookies,
            check_secrets=check_secrets,
            check_https=check_https,
            trusted_origins=trusted_origins,
            httponly_exempt_cookies=httponly_exempt_cookies,
            auth_token_response_paths=auth_token_response_paths,
        )
        with self._sync._lock:
            self._sync._security_reports.append(report)

        if fail_threshold is not None:
            triggered = [
                f for f in report.findings if _SEVERITY_RANK.get(f.severity, 0) >= fail_threshold
            ]
            if triggered:
                ver_report = self._sync.evaluate()
                raise SecurityViolationError(
                    _format_failure_report(self.test_name, ver_report),
                    findings=triggered,
                    report=ver_report,
                )

        return report

    async def collect_web_vitals(self, *, timeout_s: float = 0.0) -> WebVitalsReport:
        """Evaluate Core Web Vitals telemetry on the attached async page and record it."""
        from reinwright.perf.web_vitals import WEB_VITALS_JS, parse_web_vitals

        target = self._require_page()
        eval_fn = getattr(target, "evaluate", None)
        if not callable(eval_fn):
            nested_page = getattr(target, "page", None) or getattr(target, "_page", None)
            eval_fn = getattr(nested_page, "evaluate", None) if nested_page is not None else None
        if not callable(eval_fn):
            raise ReinwrightError(
                "collect_web_vitals requires an attached async page exposing .evaluate(js)."
            )

        if timeout_s > 0.0:
            raw = await asyncio.wait_for(_maybe_await(eval_fn(WEB_VITALS_JS)), timeout=timeout_s)
        else:
            raw = await _maybe_await(eval_fn(WEB_VITALS_JS))

        fallback_url = await self._read_page_url(target)
        raw_dict = raw if isinstance(raw, dict) else {}
        explicit_url = "" if raw_dict.get("url") else fallback_url
        report = parse_web_vitals(raw_dict, url=explicit_url)

        with self._sync._lock:
            self._sync._web_vitals.append(report)
        return report

    async def expect_auth_matrix(
        self,
        client: Any,
        cases: Sequence[AuthMatrixCase] | None = None,
        *,
        roles: Mapping[str, Mapping[str, str]],
        body_predicate: Any = None,
        name: str | None = None,
    ) -> AuthMatrixReport:
        """Run an OWASP API #1 BOLA/IDOR auth matrix probe and raise on violation."""
        if cases is None:
            raise TypeError("expect_auth_matrix() requires 'cases'.")

        from reinwright.api.security_probes import arun_auth_matrix, run_auth_matrix

        with self._sync._negative_probe_scope(cross_thread=True):
            if _is_async_api_client(client) or callable(client):
                report = await arun_auth_matrix(
                    client,
                    roles=roles,
                    cases=cases,
                    body_predicate=body_predicate,
                )
            else:
                report = await asyncio.to_thread(
                    run_auth_matrix,
                    client,
                    roles=roles,
                    cases=cases,
                    body_predicate=body_predicate,
                )

        with self._sync._lock:
            self._sync._auth_matrix_reports.append(report)

        label = name or f"auth_matrix ({len(cases)} case(s), {len(roles)} role(s))"
        if report.passed:
            msg = f"Auth matrix passed ({report.passed_checks}/{report.total_checks} checks)."
        else:
            preview = "; ".join(v.message for v in report.violations[:3])
            msg = (
                f"Auth matrix detected {report.failed_checks}/{report.total_checks} "
                f"BOLA/IDOR violation(s): {preview}"
            )
        self._sync.record_assertion(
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
            with self._sync._lock:
                self._sync._security_reports.append(
                    SecurityReport(
                        url=getattr(client, "base_url", "") or "api",
                        findings=list(report.security_findings),
                        passed=False,
                    )
                )
        if not report.passed:
            ver_report = self._sync.evaluate()
            raise SecurityViolationError(
                _format_failure_report(self.test_name, ver_report),
                findings=list(report.security_findings),
                report=ver_report,
            )
        return report

    async def expect_idempotent(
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
        state_check: Callable[[], Any] | None = None,
        allowed_statuses: set[int] | None = None,
        name: str | None = None,
    ) -> IdempotencyReport:
        """Run a concurrent idempotency/race probe and raise on violation."""
        from reinwright.api.security_probes import arun_idempotency_probe, run_idempotency_probe

        with self._sync._negative_probe_scope(url_pattern=path, cross_thread=True):
            if _is_async_api_client(client):
                report = await arun_idempotency_probe(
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
            else:
                report = await asyncio.to_thread(
                    run_idempotency_probe,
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

        with self._sync._lock:
            self._sync._idempotency_reports.append(report)
        label = name or f"idempotency:{method.upper()} {path}"
        self._sync.record_assertion(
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
        if not report.passed:
            ver_report = self._sync.evaluate()
            raise ZeroTrustViolationError(
                _format_failure_report(self.test_name, ver_report),
                report=ver_report,
            )
        return report

    async def fuzz_openapi(
        self,
        client: Any,
        spec_or_validator: dict[str, Any] | str | Path | Any,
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
        """Run deterministic ($0.00) OpenAPI fuzzing on an async or sync client."""
        from reinwright.contracts.fuzzer import arun_openapi_fuzz, run_openapi_fuzz

        if hasattr(spec_or_validator, "spec") and callable(
            getattr(spec_or_validator, "validate_record", None)
        ):
            resolved_spec: Any = spec_or_validator.spec
            resolved_base_dir = spec_base_dir or getattr(
                spec_or_validator, "_spec_base_dir", None
            )
        else:
            resolved_spec = spec_or_validator
            resolved_base_dir = spec_base_dir

        extra_headers = dict(headers) if headers else {}

        with self._sync._negative_probe_scope(cross_thread=True):
            if _is_async_api_client(client):

                async def _async_request_fn(
                    method: str,
                    path: str,
                    req_headers: dict[str, str],
                    json_body: Any,
                ) -> NetworkRecord:
                    merged_headers = {**extra_headers, **req_headers}
                    try:
                        resp = await client.request(
                            method,
                            path,
                            headers=merged_headers or None,
                            json=json_body,
                        )
                        resp.record.is_negative_probe = True
                        return resp.record
                    except Exception as exc:
                        return NetworkRecord(
                            method=method.upper(),
                            url=redact_inline_secrets(
                                redact_url(f"{getattr(client, 'base_url', '')}{path}")
                            ),
                            status=None,
                            failed=True,
                            failure_text=redact_inline_secrets(f"{type(exc).__name__}: {exc}"),
                            source="api",
                            is_negative_probe=True,
                        )

                report = await arun_openapi_fuzz(
                    _async_request_fn,
                    resolved_spec,
                    seed=seed,
                    max_cases_per_endpoint=max_cases_per_endpoint,
                    include_methods=include_methods,
                    fail_on_5xx=fail_on_5xx,
                    fail_on_secret_leak=fail_on_secret_leak,
                    validate_responses=validate_responses,
                    fail_on_schema_violation=fail_on_schema_violation,
                    spec_base_dir=resolved_base_dir,
                )
            else:

                def _sync_request_fn(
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
                        resp.record.is_negative_probe = True
                        return resp.record
                    except Exception as exc:
                        return NetworkRecord(
                            method=method.upper(),
                            url=redact_inline_secrets(
                                redact_url(f"{getattr(client, 'base_url', '')}{path}")
                            ),
                            status=None,
                            failed=True,
                            failure_text=redact_inline_secrets(f"{type(exc).__name__}: {exc}"),
                            source="api",
                            is_negative_probe=True,
                        )

                report = await asyncio.to_thread(
                    run_openapi_fuzz,
                    _sync_request_fn,
                    resolved_spec,
                    seed=seed,
                    max_cases_per_endpoint=max_cases_per_endpoint,
                    include_methods=include_methods,
                    fail_on_5xx=fail_on_5xx,
                    fail_on_secret_leak=fail_on_secret_leak,
                    validate_responses=validate_responses,
                    fail_on_schema_violation=fail_on_schema_violation,
                    spec_base_dir=resolved_base_dir,
                )

        with self._sync._lock:
            self._sync._fuzz_reports.append(report)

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
        self._sync.record_assertion(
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
            with self._sync._lock:
                self._sync._security_reports.append(
                    SecurityReport(
                        url=getattr(client, "base_url", "") or "api",
                        findings=list(report.security_findings),
                        passed=report.passed,
                    )
                )
        return report

    def expect_openapi_conformance(
        self,
        validator_or_spec: Any,
        *,
        strict_paths: bool = False,
    ) -> AsyncAssertionHarness:
        """Register an OpenAPI 3.0/3.1 spec or validator checked against recorded traffic."""
        if callable(getattr(validator_or_spec, "validate_record", None)):
            with self._sync._lock:
                self._sync._openapi_validators.append(validator_or_spec)
            return self
        self._sync.expect_openapi_conformance(validator_or_spec, strict_paths=strict_paths)
        return self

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
    ) -> AsyncAssertionHarness:
        """Register a deterministic WebSocket or SSE message stream contract."""
        self._sync.expect_ws_message(
            url_pattern,
            schema=schema,
            direction=direction,
            event_type=event_type,
            min_messages=min_messages,
            max_messages=max_messages,
            description=description,
        )
        return self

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
        return self._sync.expect_schema_snapshot(
            baseline_path,
            records=records,
            update_baseline=update_baseline,
            fail_on_breaking=fail_on_breaking,
            name=name,
        )

    async def expect_sql_row(
        self,
        connection_or_path: Any,
        query: str,
        params: Sequence[Any] | Mapping[str, Any] = (),
        *,
        expected: Mapping[str, Any] | None = None,
        min_rows: int = 1,
        max_rows: int | None = None,
        predicate: Callable[[list[dict[str, Any]]], Any] | None = None,
        name: str | None = None,
        timeout_s: float = 0.0,
        poll_interval_ms: int = 50,
        rollback_on_retry: bool | None = False,
    ) -> AssertionResult:
        """Execute a deterministic async/sync SQL backend oracle, record verdict, and raise on failure."""
        from reinwright.harness.oracles import SQLOracle

        result = await SQLOracle.aexpect_row(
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
        self._sync.record_assertion_result(result)
        if not result.passed:
            report = self._sync.evaluate()
            raise ZeroTrustViolationError(
                _format_failure_report(self.test_name, report),
                report=report,
            )
        return result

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
        """Create a local :class:`WebhookCaptureServer` (supporting ``with`` and ``async with``)."""
        return self._sync.capture_webhooks(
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
        return self._sync.expect_webhook(
            calls,
            path_pattern,
            method=method,
            schema=schema,
            predicate=predicate,
            min_calls=min_calls,
            max_calls=max_calls,
            name=name,
        )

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
        """Create a local :class:`UpstreamMockServer` supporting both ``with`` and ``async with``."""
        async_cls = _get_async_upstream_mock_cls()
        server: UpstreamMockServer = async_cls(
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
        return server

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
        sleep_fn: Callable[[float], Any] | None = None,
    ) -> AsyncNetworkChaosController:
        """Return an async-aware network chaos context manager supporting ``async with`` and ``with``."""
        from reinwright.core.chaos import ChaosConfig

        target = self._resolve_active_page() or self._async_driver
        if target is None:
            raise ReinwrightError(
                "AsyncAssertionHarness has no attached async page or driver; "
                "call attach_async_page(page) or attach_async_driver(driver) first."
            )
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
        return AsyncNetworkChaosController(
            target,
            config,
            harness=self._sync,
            sleep_fn=sleep_fn,
        )

    async def aevaluate(self) -> VerificationReport:
        """Drain pending async bridge/driver tasks, inspect async page state, and evaluate invariants."""
        if self._async_bridge is not None:
            with contextlib.suppress(Exception):
                await self._async_bridge.adrain()
        if self._async_driver is not None:
            adrain_fn = getattr(self._async_driver, "adrain", None)
            if callable(adrain_fn):
                with contextlib.suppress(Exception):
                    await _maybe_await(adrain_fn())

        active_page = self._resolve_active_page_or_started_driver()
        if active_page is None:
            report = self._sync.evaluate()
            self._last_async_report = report
            self._last_async_report_state = self._sync_state_snapshot_key()
            return report

        invariants = self._sync.invariant_config
        probe_violations: list[InvariantViolation] = []

        with self._sync._lock:
            should_auto_a11y = (
                invariants.no_a11y_violations
                and not self._sync._a11y_reports
            )

        if should_auto_a11y:
            try:
                await self.audit_a11y(min_impact=invariants.a11y_min_impact)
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

        current_url = ""
        try:
            current_url = await self._read_page_url(active_page)
        except Exception as exc:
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
                                f"Failed to inspect async page URL while {rule_name} is active: "
                                f"{type(exc).__name__}: {err_text}"
                            ),
                            details={
                                "source": "page.url",
                                "error_type": type(exc).__name__,
                                "error": err_text,
                            },
                        )
                    )

        cookies: list[dict[str, Any]] = []
        try:
            cookies = await self._read_cookies(active_page)
        except Exception as exc:
            if invariants.secure_cookies:
                err_text = redact_inline_secrets(str(exc))
                probe_violations.append(
                    InvariantViolation(
                        rule="secure_cookies",
                        message=(
                            "Failed to inspect async page cookies while secure_cookies is active: "
                            f"{type(exc).__name__}: {err_text}"
                        ),
                        details={
                            "source": "page.context.cookies",
                            "error_type": type(exc).__name__,
                            "error": err_text,
                        },
                    )
                )

        local_storage: dict[str, str] = {}
        try:
            local_storage = await self._read_local_storage(active_page)
        except Exception as exc:
            if invariants.no_secret_leaks:
                err_text = redact_inline_secrets(str(exc))
                probe_violations.append(
                    InvariantViolation(
                        rule="no_secret_leaks",
                        message=(
                            "Failed to inspect async page localStorage while no_secret_leaks is active: "
                            f"{type(exc).__name__}: {err_text}"
                        ),
                        details={
                            "source": "page.localStorage",
                            "error_type": type(exc).__name__,
                            "error": err_text,
                        },
                    )
                )

        session_storage: dict[str, str] = {}
        try:
            session_storage = await self._read_session_storage(active_page)
        except Exception as exc:
            if invariants.no_secret_leaks:
                err_text = redact_inline_secrets(str(exc))
                probe_violations.append(
                    InvariantViolation(
                        rule="no_secret_leaks",
                        message=(
                            "Failed to inspect async page sessionStorage while no_secret_leaks is active: "
                            f"{type(exc).__name__}: {err_text}"
                        ),
                        details={
                            "source": "page.sessionStorage",
                            "error_type": type(exc).__name__,
                            "error": err_text,
                        },
                    )
                )

        from reinwright.plugins import collect_plugin_extensions

        with self._sync._lock:
            existing_ext = copy.deepcopy(self._sync._extensions)
            driver = self._async_driver or self._sync._driver
        collected_ext = collect_plugin_extensions(driver, existing_ext)
        if collected_ext:
            with self._sync._lock:
                for ns, val in collected_ext.items():
                    if (
                        isinstance(val, Mapping)
                        and isinstance(self._sync._extensions.get(ns), Mapping)
                    ):
                        merged_ns = dict(self._sync._extensions[ns])
                        merged_ns.update(val)
                        self._sync._extensions[ns] = merged_ns
                    else:
                        self._sync._extensions[ns] = val

        report = self._sync._evaluate_with_browser_state(
            current_url=current_url,
            cookies=cookies,
            local_storage=local_storage,
            session_storage=session_storage,
            extra_probe_violations=probe_violations,
        )
        self._last_async_report = report
        self._last_async_report_state = self._sync_state_snapshot_key()
        return report

    async def afinalize(self) -> VerificationReport:
        """Drain pending async bridge tasks and enforce Zero-Trust verification."""
        report = await self.aevaluate()
        return self._sync._verify_report(report)

    def finalize(self) -> VerificationReport:
        """Synchronously enforce Zero-Trust verification via the composed harness."""
        return self._sync.verify()

    def evaluate(self) -> VerificationReport:
        """Evaluate all invariants, network expectations, and recorded assertions."""
        return self._sync.evaluate()

    def verify(self) -> VerificationReport:
        """Alias for :meth:`finalize` matching :class:`AssertionHarness`."""
        return self._sync.verify()

    def build_evidence(
        self,
        *,
        status: TestStatus | None = None,
        error_message: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> TestEvidence:
        """Build a :class:`TestEvidence` snapshot from the composed harness."""
        return self._sync.build_evidence(
            status=status,
            error_message=error_message,
            metadata=metadata,
            report=self._last_async_report,
        )

    # ------------------------------------------------------------------
    # Attachment helpers
    # ------------------------------------------------------------------

    def attach_async_page(
        self,
        page: Any,
        *,
        invariants: Mapping[str, Any] | None = None,
        default_invariants: bool = True,
    ) -> AsyncPlaywrightZeroTrustBridge:
        """Attach an existing ``playwright.async_api.Page`` with Zero-Trust observers."""
        self._page = page
        bridge = attach_async_playwright_page(
            page,
            self,
            invariants=invariants,
            default_invariants=default_invariants,
        )
        self._async_bridge = bridge
        return bridge

    def attach_async_driver(self, driver: Any) -> AsyncAssertionHarness:
        """Attach an async browser driver and wire runtime observers idempotently."""
        if driver is None:
            raise ValueError("attach_async_driver() requires a non-None driver.")
        if self._async_driver is driver:
            return self
        if self._async_driver is not None:
            self.detach_async_driver()

        attach_fn = getattr(driver, "attach_observer", None)
        if not callable(attach_fn):
            raise TypeError(
                "attach_async_driver() requires a driver exposing `.attach_observer(...)`."
            )
        observer_kwargs: dict[str, Any] = {
            "on_network": self.record_network,
            "on_console_error": self.record_console_error,
            "on_page_error": self.record_page_error,
        }
        if _driver_accepts_ws_observer(attach_fn):
            observer_kwargs["on_ws_message"] = self.record_ws_message
        attach_fn(**observer_kwargs)
        self._async_driver = driver
        return self

    def detach_async_driver(self) -> None:
        """Unregister telemetry observers from the attached async driver, if any."""
        driver = self._async_driver
        self._async_driver = None
        if driver is None:
            return
        detach_fn = getattr(driver, "detach_observer", None)
        if callable(detach_fn):
            observer_kwargs: dict[str, Any] = {
                "on_network": self.record_network,
                "on_console_error": self.record_console_error,
                "on_page_error": self.record_page_error,
            }
            if _driver_accepts_ws_observer(detach_fn):
                observer_kwargs["on_ws_message"] = self.record_ws_message
            with contextlib.suppress(Exception):
                detach_fn(**observer_kwargs)

    def attach_async_api(self, client: AsyncReinwrightAPIClient | Any) -> AsyncAssertionHarness:
        """Connect an :class:`AsyncReinwrightAPIClient` network observer to this harness."""
        attach_fn = getattr(client, "attach_observer", None)
        if not callable(attach_fn):
            raise TypeError(
                "attach_async_api() requires a client exposing `.attach_observer(on_network=...)`."
            )
        try:
            attach_fn(
                on_network=self.record_network,
                on_assertion=self._sync.record_assertion_result,
            )
        except TypeError:
            attach_fn(on_network=self.record_network)
        if client not in self._attached_api_clients:
            self._attached_api_clients.append(client)
        return self

    # ------------------------------------------------------------------
    # Delegating configuration & recording helpers
    # ------------------------------------------------------------------

    def invariants(self, **kwargs: Any) -> AsyncAssertionHarness:
        """Configure runtime invariants on the composed harness."""
        self._sync.invariants(**kwargs)
        return self

    @property
    def extensions(self) -> dict[str, Any]:
        """Return a shallow copy of plugin-owned evidence extensions."""
        return self._sync.extensions

    def set_extension(self, namespace: str, value: Any) -> AsyncAssertionHarness:
        """Store plugin-owned data under *namespace* in ``TestEvidence.extensions``."""
        self._sync.set_extension(namespace, value)
        return self

    def get_extension(self, namespace: str, default: Any = None) -> Any:
        """Retrieve plugin-owned data stored under *namespace*."""
        return self._sync.get_extension(namespace, default)

    def ensure_default_invariants(self, **kwargs: Any) -> None:
        """Apply default invariants only if caller has not customized them."""
        self._sync.ensure_default_invariants(**kwargs)

    def expect_network(self, url_pattern: str, **kwargs: Any) -> AsyncAssertionHarness:
        """Register a declarative HTTP network expectation on the composed harness."""
        self._sync.expect_network(url_pattern, **kwargs)
        return self

    def record_network(self, record: NetworkRecord) -> None:
        """Record a captured HTTP network record."""
        self._sync.record_network(record)

    def record_console_error(self, message: str) -> None:
        """Record a browser ``console.error`` message."""
        self._sync.record_console_error(message)

    def record_page_error(self, message: str) -> None:
        """Record an uncaught JavaScript page error."""
        self._sync.record_page_error(message)

    def record_ws_message(self, message: WebSocketMessageRecord) -> None:
        """Record a WebSocket/SSE message frame."""
        self._sync.record_ws_message(message)

    # ------------------------------------------------------------------
    # HarnessHook protocol implementation (delegating to composed harness)
    # ------------------------------------------------------------------

    def on_goal_start(self, goal: str) -> None:
        """HarnessHook callback invoked when ``ai.achieve(goal)`` starts."""
        self._sync.on_goal_start(goal)

    def on_step_complete(self, step: StepRecord) -> None:
        """HarnessHook callback invoked after each AI driving step."""
        self._sync.on_step_complete(step)

    def on_goal_end(self, result: GoalResult) -> None:
        """HarnessHook callback invoked when ``ai.achieve(goal)`` finishes."""
        self._sync.on_goal_end(result)

    def on_extraction(self, record: ExtractionRecord) -> None:
        """HarnessHook callback invoked after each ``ai.read(...)`` extraction."""
        self._sync.on_extraction(record)

    def on_token_usage(self, usage: TokenUsage) -> None:
        """Optional HarnessHook callback invoked when LLM token telemetry is emitted."""
        self._sync.on_token_usage(usage)

    def record_oracle_violation(self, event: OracleGuardEvent) -> None:
        """Record a Zero-Trust AI Oracle Guard violation or warning event."""
        self._sync.record_oracle_violation(event)

    def on_oracle_violation(self, event: OracleGuardEvent) -> None:
        """HarnessHook callback invoked when an AI driver triggers the Oracle Guard."""
        self._sync.on_oracle_violation(event)

    def record_assertion(
        self,
        name: str,
        passed: bool,
        message: str = "",
        expected: Any = None,
        actual: Any = None,
        category: str = "custom",
    ) -> AssertionResult:
        """Record a deterministic assertion result."""
        return self._sync.record_assertion(
            name,
            passed,
            message=message,
            expected=expected,
            actual=actual,
            category=category,
        )

    def check(
        self,
        name: str,
        condition: bool,
        detail: str = "",
        *,
        expected: Any = None,
        actual: Any = None,
    ) -> AssertionResult:
        """Record a non-throwing deterministic check."""
        return self._sync.check(name, condition, detail, expected=expected, actual=actual)

    def assert_that(
        self,
        name: str,
        condition: bool,
        detail: str = "",
        *,
        expected: Any = None,
        actual: Any = None,
    ) -> AssertionResult:
        """Record a deterministic check and raise immediately if it fails."""
        return self._sync.assert_that(name, condition, detail, expected=expected, actual=actual)

    # ------------------------------------------------------------------
    # Deterministic runtime & API assertions (v3 standardized expect_*)
    # ------------------------------------------------------------------

    def expect_no_5xx(self) -> AssertionResult:
        """Assert that no non-ignored HTTP 5xx responses have been recorded."""
        from reinwright.harness.invariants._common import _is_ignored
        from reinwright.harness.invariants.network import _is_expected_error_status

        ignore_urls = self._sync.invariant_config.ignore_http_urls
        with self._sync._lock:
            network_rules = list(self._sync._network_rules)
        bad: list[NetworkRecord] = []
        for rec in self._sync.network_records:
            if rec.is_negative_probe or rec.status is None:
                continue
            if (
                500 <= rec.status <= 599
                and not _is_ignored(rec.url, ignore_urls)
                and not _is_expected_error_status(rec, network_rules)
            ):
                bad.append(rec)

        passed = len(bad) == 0
        if passed:
            return self._sync.record_assertion(
                "no_5xx",
                passed=True,
                message="No HTTP 5xx responses detected.",
                expected=0,
                actual=0,
                category="invariant",
            )

        summary = ", ".join(f"{r.method} {r.url} -> {r.status}" for r in bad[:5])
        msg = f"Detected {len(bad)} HTTP 5xx response(s): {summary}"
        self._sync.record_assertion(
            "no_5xx",
            passed=False,
            message=msg,
            expected=0,
            actual=len(bad),
            category="invariant",
        )
        violation = InvariantViolation(
            rule="no_5xx",
            message=msg,
            details={"count": len(bad), "responses": [f"{r.method} {r.url} ({r.status})" for r in bad]},
        )
        report = self._sync.evaluate()
        raise InvariantViolationError(msg, violations=[violation], report=report)

    def assert_no_5xx(self) -> AssertionResult:
        """Deprecated alias for :meth:`expect_no_5xx`."""
        warnings.warn(
            "AsyncAssertionHarness.assert_no_5xx() is deprecated in v3.0.0; "
            "use expect_no_5xx() instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.expect_no_5xx()

    def expect_no_console_errors(self) -> AssertionResult:
        """Assert that no non-ignored browser ``console.error`` events occurred."""
        from reinwright.harness.invariants._common import _is_ignored

        ignore_patterns = self._sync.invariant_config.ignore_console_patterns
        active = [
            redact_inline_secrets(err)
            for err in self._sync.console_errors
            if not _is_ignored(err, ignore_patterns)
        ]
        if not active:
            return self._sync.record_assertion(
                "no_console_errors",
                passed=True,
                message="No browser console errors detected.",
                expected=0,
                actual=0,
                category="invariant",
            )

        msg = f"Detected {len(active)} browser console error(s): {'; '.join(active[:3])}"
        self._sync.record_assertion(
            "no_console_errors",
            passed=False,
            message=msg,
            expected=0,
            actual=len(active),
            category="invariant",
        )
        violation = InvariantViolation(
            rule="no_console_errors",
            message=msg,
            details={"count": len(active), "errors": active},
        )
        report = self._sync.evaluate()
        raise InvariantViolationError(msg, violations=[violation], report=report)

    def assert_no_console_errors(self) -> AssertionResult:
        """Deprecated alias for :meth:`expect_no_console_errors`."""
        warnings.warn(
            "AsyncAssertionHarness.assert_no_console_errors() is deprecated in v3.0.0; "
            "use expect_no_console_errors() instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.expect_no_console_errors()

    def expect_no_page_errors(self) -> AssertionResult:
        """Assert that no uncaught JavaScript page errors occurred."""
        errors = [redact_inline_secrets(err) for err in self._sync.page_errors]
        if not errors:
            return self._sync.record_assertion(
                "no_page_errors",
                passed=True,
                message="No uncaught page errors detected.",
                expected=0,
                actual=0,
                category="invariant",
            )

        msg = f"Detected {len(errors)} uncaught page error(s): {'; '.join(errors[:3])}"
        self._sync.record_assertion(
            "no_page_errors",
            passed=False,
            message=msg,
            expected=0,
            actual=len(errors),
            category="invariant",
        )
        violation = InvariantViolation(
            rule="no_page_errors",
            message=msg,
            details={"count": len(errors), "errors": errors},
        )
        report = self._sync.evaluate()
        raise InvariantViolationError(msg, violations=[violation], report=report)

    def assert_no_page_errors(self) -> AssertionResult:
        """Deprecated alias for :meth:`expect_no_page_errors`."""
        warnings.warn(
            "AsyncAssertionHarness.assert_no_page_errors() is deprecated in v3.0.0; "
            "use expect_no_page_errors() instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.expect_no_page_errors()

    def expect_network_called(
        self,
        url_pattern: str,
        *,
        method: str | None = None,
        status: int | Iterable[int] | None = None,
        status_range: tuple[int, int] | None = None,
        min_calls: int = 1,
        max_calls: int | None = None,
    ) -> AssertionResult:
        """Assert that matching HTTP traffic was observed by this harness."""
        allowed_statuses: set[int] | None = None
        if status is not None:
            if isinstance(status, bool):
                raise TypeError(f"Expected HTTP status code(s), got bool: {status!r}")
            if isinstance(status, int):
                allowed_statuses = {status}
            else:
                allowed_statuses = {int(code) for code in status}

        matched: list[NetworkRecord] = []
        from reinwright.harness.invariants._common import matches_pattern

        for rec in self._sync.network_records:
            raw_url = rec.unredacted_record().url
            if not (matches_pattern(rec.url, url_pattern) or matches_pattern(raw_url, url_pattern)):
                continue
            if method is not None and rec.method.upper() != method.upper():
                continue
            if allowed_statuses is not None and rec.status not in allowed_statuses:
                continue
            if status_range is not None:
                low, high = status_range
                if rec.status is None or not (low <= rec.status <= high):
                    continue
            matched.append(rec)

        count = len(matched)
        passed = count >= min_calls and (max_calls is None or count <= max_calls)
        label = f"network_called:{method.upper() + ' ' if method else ''}{url_pattern}"
        expected_desc = (
            f"{min_calls}..{max_calls}" if max_calls is not None else f">={min_calls}"
        )
        msg = (
            f"Observed {count} matching request(s) for {url_pattern!r} (expected {expected_desc})."
            if passed
            else f"Expected {expected_desc} matching request(s) for {url_pattern!r}, observed {count}."
        )
        result = self._sync.record_assertion(
            label,
            passed=passed,
            message=msg,
            expected=expected_desc,
            actual=count,
            category="network",
        )
        if not passed:
            report = self._sync.evaluate()
            raise NetworkContractError(msg, failed_results=[result], report=report)
        return result

    def assert_network_called(
        self,
        url_pattern: str,
        *,
        method: str | None = None,
        status: int | Iterable[int] | None = None,
        status_range: tuple[int, int] | None = None,
        min_calls: int = 1,
        max_calls: int | None = None,
    ) -> AssertionResult:
        """Deprecated alias for :meth:`expect_network_called`."""
        warnings.warn(
            "AsyncAssertionHarness.assert_network_called() is deprecated in v3.0.0; "
            "use expect_network_called() instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.expect_network_called(
            url_pattern,
            method=method,
            status=status,
            status_range=status_range,
            min_calls=min_calls,
            max_calls=max_calls,
        )

    def expect_api(
        self,
        response: APIResponse | Any,
        *,
        status: int | Sequence[int] | range | None = None,
        schema: Any | None = None,
        json_path: str | tuple[str, Any] | Mapping[str, Any] | None = None,
        headers: Mapping[str, str | None] | None = None,
        max_latency_ms: float | None = None,
        no_graphql_errors: bool = False,
    ) -> Any:
        """Deterministically validate an :class:`APIResponse` and record verdicts into the harness."""
        has_callback_attr = hasattr(response, "_on_assertion")
        prev_callback = getattr(response, "_on_assertion", None)
        already_wired = False
        if prev_callback is not None:
            owner = getattr(prev_callback, "__self__", None)
            observers = getattr(owner, "_assertion_observers", None)
            if (
                prev_callback == self._sync.record_assertion_result
                or (
                    isinstance(observers, list)
                    and self._sync.record_assertion_result in observers
                )
            ):
                already_wired = True

        def _chained_on_assertion(res: AssertionResult) -> None:
            if callable(prev_callback):
                prev_callback(res)
            self._sync.record_assertion_result(res)

        if has_callback_attr and not already_wired:
            response._on_assertion = _chained_on_assertion
        try:
            if status is not None:
                response.expect_status(status)
            if schema is not None:
                response.expect_schema(schema)
            if json_path is not None:
                if isinstance(json_path, str):
                    response.expect_json_path(json_path)
                elif isinstance(json_path, tuple) and len(json_path) == 2:
                    response.expect_json_path(json_path[0], json_path[1])
                elif isinstance(json_path, Mapping):
                    for path_key, expected_val in json_path.items():
                        response.expect_json_path(path_key, expected_val)
                else:
                    raise TypeError(
                        "json_path must be a str, a (path, expected) tuple, or a {path: expected} mapping."
                    )
            if headers is not None:
                for header_name, expected_val in headers.items():
                    if expected_val is None:
                        response.expect_header(header_name)
                    else:
                        response.expect_header(header_name, expected_val)
            if max_latency_ms is not None:
                response.expect_latency_under(max_latency_ms)
            if no_graphql_errors:
                response.expect_no_graphql_errors()
        except AssertionError as exc:
            report = self._sync.evaluate()
            raise ZeroTrustViolationError(str(exc), report=report) from exc
        finally:
            if has_callback_attr and not already_wired:
                response._on_assertion = prev_callback
        return response

    def assert_api(
        self,
        response: APIResponse | Any,
        *,
        status: int | Sequence[int] | range | None = None,
        schema: Any | None = None,
        json_path: str | tuple[str, Any] | Mapping[str, Any] | None = None,
        headers: Mapping[str, str | None] | None = None,
        max_latency_ms: float | None = None,
        no_graphql_errors: bool = False,
    ) -> Any:
        """Deprecated alias for :meth:`expect_api`."""
        warnings.warn(
            "AsyncAssertionHarness.assert_api() is deprecated in v3.0.0; "
            "use expect_api() instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.expect_api(
            response,
            status=status,
            schema=schema,
            json_path=json_path,
            headers=headers,
            max_latency_ms=max_latency_ms,
            no_graphql_errors=no_graphql_errors,
        )

    # ------------------------------------------------------------------
    # Native async DOM / page assertions (with deterministic polling)
    # ------------------------------------------------------------------

    def _require_page(self) -> Any:
        target = self._resolve_active_page()
        if target is not None:
            return target
        if self._async_driver is not None:
            return self._async_driver
        raise ReinwrightError(
            "AsyncAssertionHarness has no attached async page or driver; "
            "call attach_async_page(page) or attach_async_driver(driver) first."
        )

    async def _poll(
        self,
        check_fn: Callable[[], Any],
        *,
        timeout_s: float = 0.0,
        interval_s: float = 0.05,
    ) -> tuple[bool, Any]:
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        sleep_step = max(0.005, float(interval_s))
        while True:
            ok, actual = await _maybe_await(check_fn())
            if ok:
                return True, actual
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return False, actual
            await asyncio.sleep(min(sleep_step, remaining))

    def _record_and_raise_if_failed(
        self,
        *,
        name: str,
        passed: bool,
        message: str,
        expected: Any,
        actual: Any,
        category: str = "state",
    ) -> AssertionResult:
        result = self._sync.record_assertion(
            name=name,
            passed=passed,
            message=message,
            expected=expected,
            actual=actual,
            category=category,
        )
        if not passed:
            report = self._sync.evaluate()
            raise ZeroTrustViolationError(
                _format_failure_report(self.test_name, report),
                report=report,
            )
        return result

    async def _read_page_url(self, page: Any) -> str:
        current_url_fn = getattr(page, "current_url", None)
        if callable(current_url_fn):
            return str(await _maybe_await(current_url_fn()) or "")
        raw_url = getattr(page, "url", "")
        if callable(raw_url):
            raw_url = await _maybe_await(raw_url())
        return str(raw_url or "")

    async def _read_page_title(self, page: Any) -> str:
        title_attr = getattr(page, "title", "")
        if callable(title_attr):
            title_attr = await _maybe_await(title_attr())
        return str(title_attr or "")

    async def _read_page_text(self, page: Any) -> str:
        eval_fn = getattr(page, "evaluate", None)
        if callable(eval_fn):
            try:
                text = await _maybe_await(eval_fn(_PAGE_TEXT_JS))
                if isinstance(text, str):
                    return text
            except Exception:
                pass
        page_text_fn = getattr(page, "page_text", None)
        if callable(page_text_fn):
            try:
                text = await _maybe_await(page_text_fn())
                if isinstance(text, str):
                    return text
            except Exception:
                pass
        inner_text_fn = getattr(page, "inner_text", None)
        if callable(inner_text_fn):
            try:
                text = await _maybe_await(inner_text_fn("body"))
                if isinstance(text, str):
                    return text
            except Exception:
                pass
        content_fn = getattr(page, "content", None)
        if callable(content_fn):
            try:
                text = await _maybe_await(content_fn())
                if isinstance(text, str):
                    return text
            except Exception:
                pass
        return ""

    async def _check_selector_visible(self, page: Any, selector: str) -> bool:
        locator_fn = getattr(page, "locator", None)
        if callable(locator_fn):
            try:
                loc = locator_fn(selector)
                target = getattr(loc, "first", loc)
                is_visible_fn = getattr(target, "is_visible", None)
                if callable(is_visible_fn):
                    return bool(await _maybe_await(is_visible_fn()))
            except Exception:
                pass
        is_visible_fn = getattr(page, "is_visible", None)
        if callable(is_visible_fn):
            try:
                return bool(await _maybe_await(is_visible_fn(selector)))
            except Exception:
                pass
        eval_fn = getattr(page, "evaluate", None)
        if callable(eval_fn):
            try:
                return bool(await _maybe_await(eval_fn(_SELECTOR_VISIBLE_JS, selector)))
            except Exception:
                pass
        return False

    async def _read_cookies(self, page: Any) -> list[dict[str, Any]]:
        ctx = getattr(page, "context", None)
        cookies_fn = getattr(ctx, "cookies", None) if ctx is not None else None
        if not callable(cookies_fn):
            cookies_fn = getattr(page, "cookies", None)
        if not callable(cookies_fn):
            return []
        raw = await _maybe_await(cookies_fn())
        return [dict(c) for c in (raw or ())]

    async def _read_local_storage(self, page: Any) -> dict[str, str]:
        eval_fn = getattr(page, "evaluate", None)
        if callable(eval_fn):
            raw = await _maybe_await(eval_fn(_LOCAL_STORAGE_JS))
            if isinstance(raw, Mapping):
                return {str(k): str(v) for k, v in raw.items()}
        ls_attr = getattr(page, "local_storage", None)
        if callable(ls_attr):
            raw = await _maybe_await(ls_attr())
            if isinstance(raw, Mapping):
                return {str(k): str(v) for k, v in raw.items()}
        elif isinstance(ls_attr, Mapping):
            return {str(k): str(v) for k, v in ls_attr.items()}
        return {}

    async def _read_session_storage(self, page: Any) -> dict[str, str]:
        eval_fn = getattr(page, "evaluate", None)
        if callable(eval_fn):
            raw = await _maybe_await(eval_fn(_SESSION_STORAGE_JS))
            if isinstance(raw, Mapping):
                return {str(k): str(v) for k, v in raw.items()}
        ss_attr = getattr(page, "session_storage", None)
        if callable(ss_attr):
            raw = await _maybe_await(ss_attr())
            if isinstance(raw, Mapping):
                return {str(k): str(v) for k, v in raw.items()}
        elif isinstance(ss_attr, Mapping):
            return {str(k): str(v) for k, v in ss_attr.items()}
        return {}

    async def expect_url(
        self,
        expected: str,
        *,
        contains: bool = False,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Assert that the attached async page URL equals (or contains) *expected*."""
        page = self._require_page()

        async def _check() -> tuple[bool, str]:
            actual = await self._read_page_url(page)
            ok = (expected in actual) if contains else (actual == expected)
            return ok, actual

        passed, actual = await self._poll(_check, timeout_s=timeout_s)
        safe_expected = redact_inline_secrets(redact_url(expected))
        safe_actual = redact_inline_secrets(redact_url(actual))
        msg = (
            f"URL {safe_actual!r} matched {safe_expected!r}."
            if passed
            else f"Expected URL {'containing' if contains else 'equal to'} {safe_expected!r}, got {safe_actual!r}."
        )
        return self._record_and_raise_if_failed(
            name=f"url:{safe_expected}",
            passed=passed,
            message=msg,
            expected=safe_expected,
            actual=safe_actual,
        )

    async def assert_url(
        self,
        expected: str,
        *,
        contains: bool = False,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Deprecated alias for :meth:`expect_url`."""
        warnings.warn(
            "AsyncAssertionHarness.assert_url() is deprecated in v3.0.0; "
            "use expect_url() instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return await self.expect_url(expected, contains=contains, timeout_s=timeout_s)

    async def expect_title(
        self,
        expected: str,
        *,
        contains: bool = False,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Assert that the attached async page title equals (or contains) *expected*."""
        page = self._require_page()

        async def _check() -> tuple[bool, str]:
            actual = await self._read_page_title(page)
            ok = (expected in actual) if contains else (actual == expected)
            return ok, actual

        passed, actual = await self._poll(_check, timeout_s=timeout_s)
        msg = (
            f"Title {actual!r} matched {expected!r}."
            if passed
            else f"Expected title {'containing' if contains else 'equal to'} {expected!r}, got {actual!r}."
        )
        return self._record_and_raise_if_failed(
            name=f"title:{expected}",
            passed=passed,
            message=msg,
            expected=expected,
            actual=actual,
        )

    async def assert_title(
        self,
        expected: str,
        *,
        contains: bool = False,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Deprecated alias for :meth:`expect_title`."""
        warnings.warn(
            "AsyncAssertionHarness.assert_title() is deprecated in v3.0.0; "
            "use expect_title() instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return await self.expect_title(expected, contains=contains, timeout_s=timeout_s)

    async def expect_text(
        self,
        text: str,
        *,
        present: bool = True,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Assert that *text* is visible in (or absent from) the attached async page body."""
        page = self._require_page()

        async def _check() -> tuple[bool, str]:
            body = await self._read_page_text(page)
            found = text in body
            return (found if present else not found), body

        passed, body = await self._poll(_check, timeout_s=timeout_s)
        safe_text = redact_inline_secrets(text)
        safe_body = redact_inline_secrets(body[:200])
        if present:
            msg = (
                f"Found visible text {safe_text!r} on page."
                if passed
                else f"Expected visible text {safe_text!r} was not found on page."
            )
        else:
            msg = (
                f"Confirmed text {safe_text!r} is absent from page."
                if passed
                else f"Forbidden text {safe_text!r} was unexpectedly found on page."
            )
        return self._record_and_raise_if_failed(
            name=f"text_visible:{safe_text}" if present else f"text_absent:{safe_text}",
            passed=passed,
            message=msg,
            expected=safe_text if present else {"text": safe_text, "present": False},
            actual=safe_body,
        )

    async def assert_text_visible(
        self,
        text: str,
        *,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Deprecated alias for :meth:`expect_text`."""
        warnings.warn(
            "AsyncAssertionHarness.assert_text_visible() is deprecated in v3.0.0; "
            "use expect_text() instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return await self.expect_text(text, present=True, timeout_s=timeout_s)

    async def expect_selector_visible(
        self,
        selector: str,
        *,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Assert that DOM element matching *selector* is visible on the attached async page."""
        page = self._require_page()

        async def _check() -> tuple[bool, bool]:
            visible = await self._check_selector_visible(page, selector)
            return visible, visible

        passed, visible = await self._poll(_check, timeout_s=timeout_s)
        msg = (
            f"Selector {selector!r} is visible."
            if passed
            else f"Expected selector {selector!r} to be visible, but it was not."
        )
        return self._record_and_raise_if_failed(
            name=f"selector_visible:{selector}",
            passed=passed,
            message=msg,
            expected=True,
            actual=visible,
        )

    async def assert_selector_visible(
        self,
        selector: str,
        *,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Deprecated alias for :meth:`expect_selector_visible`."""
        warnings.warn(
            "AsyncAssertionHarness.assert_selector_visible() is deprecated in v3.0.0; "
            "use expect_selector_visible() instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return await self.expect_selector_visible(selector, timeout_s=timeout_s)

    async def expect_cookie(
        self,
        name: str,
        *,
        value: str | None = None,
        exists: bool = True,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Assert presence, absence, or exact value of browser cookie *name*."""
        page = self._require_page()

        async def _check() -> tuple[bool, str | None]:
            cookies = await self._read_cookies(page)
            matched = next((c for c in cookies if c.get("name") == name), None)
            if not exists:
                return matched is None, (None if matched is None else matched.get("value"))
            if matched is None:
                return False, None
            actual_val = matched.get("value")
            if value is None:
                return True, actual_val
            return actual_val == value, actual_val

        passed, actual_val = await self._poll(_check, timeout_s=timeout_s)
        safe_actual = _redact_storage_value(
            name, str(actual_val) if actual_val is not None else None
        )
        if not exists:
            msg = (
                f"Cookie {name!r} is absent."
                if passed
                else f"Expected cookie {name!r} to be absent, found value {safe_actual!r}."
            )
            expected_desc: Any = {"name": name, "exists": False}
        elif value is None:
            msg = (
                f"Cookie {name!r} is present."
                if passed
                else f"Expected cookie {name!r} to exist, but it was not found."
            )
            expected_desc = {"name": name, "exists": True}
        else:
            safe_expected = _redact_storage_value(name, value)
            msg = (
                f"Cookie {name!r} equals {safe_expected!r}."
                if passed
                else f"Expected cookie {name!r} == {safe_expected!r}, got {safe_actual!r}."
            )
            expected_desc = safe_expected
        return self._record_and_raise_if_failed(
            name=f"cookie:{name}",
            passed=passed,
            message=msg,
            expected=expected_desc,
            actual=safe_actual,
        )

    async def assert_cookie(
        self,
        name: str,
        *,
        value: str | None = None,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Deprecated alias for :meth:`expect_cookie`."""
        warnings.warn(
            "AsyncAssertionHarness.assert_cookie() is deprecated in v3.0.0; "
            "use expect_cookie() instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return await self.expect_cookie(name, value=value, exists=True, timeout_s=timeout_s)

    async def expect_local_storage(
        self,
        key: str,
        *,
        value: str | None = None,
        exists: bool = True,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Assert presence, absence, or exact value of ``window.localStorage[key]``."""
        page = self._require_page()

        async def _check() -> tuple[bool, str | None]:
            storage = await self._read_local_storage(page)
            if not exists:
                return key not in storage, storage.get(key)
            if key not in storage:
                return False, None
            actual_val = storage[key]
            if value is None:
                return True, actual_val
            return actual_val == value, actual_val

        passed, actual_val = await self._poll(_check, timeout_s=timeout_s)
        safe_actual = _redact_storage_value(key, actual_val)
        if not exists:
            msg = (
                f"localStorage[{key!r}] is absent."
                if passed
                else f"Expected localStorage[{key!r}] to be absent, found {safe_actual!r}."
            )
            expected_desc: Any = {"key": key, "exists": False}
        elif value is None:
            msg = (
                f"localStorage[{key!r}] is present."
                if passed
                else f"Expected localStorage[{key!r}] to exist, but it was missing."
            )
            expected_desc = {"key": key, "exists": True}
        else:
            safe_expected = _redact_storage_value(key, value)
            msg = (
                f"localStorage[{key!r}] equals {safe_expected!r}."
                if passed
                else f"Expected localStorage[{key!r}] == {safe_expected!r}, got {safe_actual!r}."
            )
            expected_desc = safe_expected
        return self._record_and_raise_if_failed(
            name=f"local_storage:{key}",
            passed=passed,
            message=msg,
            expected=expected_desc,
            actual=safe_actual,
        )

    async def assert_local_storage(
        self,
        key: str,
        *,
        value: str | None = None,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Deprecated alias for :meth:`expect_local_storage`."""
        warnings.warn(
            "AsyncAssertionHarness.assert_local_storage() is deprecated in v3.0.0; "
            "use expect_local_storage() instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return await self.expect_local_storage(key, value=value, exists=True, timeout_s=timeout_s)

    async def expect_session_storage(
        self,
        key: str,
        *,
        value: str | None = None,
        exists: bool = True,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Assert presence, absence, or exact value of ``window.sessionStorage[key]``."""
        page = self._require_page()

        async def _check() -> tuple[bool, str | None]:
            storage = await self._read_session_storage(page)
            if not exists:
                return key not in storage, storage.get(key)
            if key not in storage:
                return False, None
            actual_val = storage[key]
            if value is None:
                return True, actual_val
            return actual_val == value, actual_val

        passed, actual_val = await self._poll(_check, timeout_s=timeout_s)
        safe_actual = _redact_storage_value(key, actual_val)
        if not exists:
            msg = (
                f"sessionStorage[{key!r}] is absent."
                if passed
                else f"Expected sessionStorage[{key!r}] to be absent, found {safe_actual!r}."
            )
            expected_desc: Any = {"key": key, "exists": False}
        elif value is None:
            msg = (
                f"sessionStorage[{key!r}] is present."
                if passed
                else f"Expected sessionStorage[{key!r}] to exist, but it was missing."
            )
            expected_desc = {"key": key, "exists": True}
        else:
            safe_expected = _redact_storage_value(key, value)
            msg = (
                f"sessionStorage[{key!r}] equals {safe_expected!r}."
                if passed
                else f"Expected sessionStorage[{key!r}] == {safe_expected!r}, got {safe_actual!r}."
            )
            expected_desc = safe_expected
        return self._record_and_raise_if_failed(
            name=f"session_storage:{key}",
            passed=passed,
            message=msg,
            expected=expected_desc,
            actual=safe_actual,
        )

    async def assert_session_storage(
        self,
        key: str,
        *,
        value: str | None = None,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Deprecated alias for :meth:`expect_session_storage`."""
        warnings.warn(
            "AsyncAssertionHarness.assert_session_storage() is deprecated in v3.0.0; "
            "use expect_session_storage() instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return await self.expect_session_storage(key, value=value, exists=True, timeout_s=timeout_s)

    async def wait_until(
        self,
        predicate: Callable[[], Any],
        *,
        timeout_s: float = 5.0,
        interval_s: float = 0.05,
        description: str = "condition",
    ) -> Any:
        """Deterministically poll a sync or async *predicate* until truthy or timeout."""
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        sleep_step = max(0.005, float(interval_s))
        last_exc: Exception | None = None
        while True:
            try:
                result = await _maybe_await(predicate())
                if result:
                    return result
                last_exc = None
            except Exception as exc:
                last_exc = exc

            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                detail = (
                    f" (last error: {type(last_exc).__name__}: {redact_inline_secrets(str(last_exc))})"
                    if last_exc
                    else ""
                )
                raise TimeoutError(
                    f"Timed out after {timeout_s:.2f}s waiting for {description}{detail}."
                )
            await asyncio.sleep(min(sleep_step, remaining))


__all__ = [
    "AsyncAssertionHarness",
    "AsyncNetworkChaosController",
]
