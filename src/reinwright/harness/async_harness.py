"""Native asynchronous Zero-Trust assertion harness for Reinwright.

Composes :class:`AssertionHarness` so runtime invariants, redaction, evidence
building, HTML/JUnit/SARIF reporting, and deterministic checks stay 100%
consistent between sync and async test suites.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import time
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from reinwright._sans_io import maybe_await
from reinwright.core._driver_actions import _register_async_route_mock
from reinwright.core._driver_security import MAX_RESPONSE_BODY_BYTES
from reinwright.core.chaos import AsyncNetworkChaosController
from reinwright.exceptions import (
    ReinwrightError,
    SecurityViolationError,
    VisualRegressionError,
    ZeroTrustViolationError,
)
from reinwright.harness._harness_helpers import (
    _active_url_rules,
    _aexpect_kv_check,
    _aexpect_webhook_target,
    _auth_matrix_probe_patterns,
    _check_selector_visible,
    _format_failure_report,
    _has_active_page_invariants,
    _poll_async,
    _read_cookies,
    _read_kv_storage,
    _read_local_storage,
    _read_page_text,
    _read_page_title,
    _read_page_url,
    _read_session_storage,
    _record_probe_failure,
    _strip_unfired_network_results,
    _wait_until_async,
)
from reinwright.harness.assertions import _UNSET, AssertionHarness
from reinwright.harness.async_playwright_bridge import (
    AsyncPlaywrightZeroTrustBridge,
    attach_async_playwright_page,
)
from reinwright.harness.subsystems.oracles import (
    _eval_match_verdict,
    _eval_text_verdict,
)
from reinwright.redaction import redact_inline_secrets
from reinwright.types import (
    A11yImpact,
    A11yReport,
    AssertionResult,
    AuthMatrixCase,
    AuthMatrixReport,
    ExtractionRecord,
    GoalResult,
    IdempotencyReport,
    InvariantConfig,
    InvariantViolation,
    MaskRegion,
    MockRouteConfig,
    NetworkExpectation,
    NetworkRecord,
    OracleGuardEvent,
    SecurityReport,
    SecuritySeverity,
    StepRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
    VerificationReport,
    VisualDiffResult,
    WebVitalsReport,
)

if TYPE_CHECKING:
    from reinwright.api.assertions import APIResponse
    from reinwright.api.async_client import AsyncReinwrightAPIClient
    from reinwright.core.chaos import ChaosProfile
    from reinwright.harness.oracles import WebhookCall, WebhookCaptureServer
    from reinwright.harness.upstream_mock import AsyncUpstreamMockServer, UpstreamChaosProfile

_SYNC_STATE_ATTRS: tuple[str, ...] = (
    "_network_records",
    "_console_errors",
    "_page_errors",
    "_assertions",
    "_network_expectations",
    "_network_rules",
    "_token_usages",
    "_a11y_reports",
    "_security_reports",
    "_auth_matrix_reports",
    "_idempotency_reports",
    "_oracle_violations",
    "_web_vitals",
    "_visual_diffs",
    "_steps",
    "_goals",
    "_goal_results",
    "_extractions",
)


def _is_async_api_client(client: Any) -> bool:
    from reinwright.api.async_client import AsyncReinwrightAPIClient
    from reinwright.api.client import ReinwrightAPIClient

    if isinstance(client, AsyncReinwrightAPIClient):
        return True
    if isinstance(client, ReinwrightAPIClient):
        return False
    req_fn = getattr(client, "request", None)
    return inspect.iscoroutinefunction(req_fn) or (
        callable(client) and inspect.iscoroutinefunction(client)
    )


class AsyncAssertionHarness:
    """Native async deterministic oracle composing :class:`AssertionHarness`."""

    _accepts_raw_telemetry: bool = True

    def __init__(
        self,
        *,
        test_name: str = "unnamed_async_test",
        invariants: InvariantConfig | None = None,
        update_visual_baselines: bool = False,
        sync_harness: AssertionHarness | None = None,
    ) -> None:
        self._sync = sync_harness or AssertionHarness(
            driver=None,
            test_name=test_name,
            invariants=invariants,
            update_visual_baselines=update_visual_baselines,
        )
        self._page: Any | None = None
        self._async_bridge: AsyncPlaywrightZeroTrustBridge | None = None
        self._async_driver: Any | None = None
        self._attached_api_clients: list[Any] = []
        self._page_route_handlers: list[tuple[Any, Any, Any]] = []
        self._session_start = time.perf_counter()
        self._last_async_report: VerificationReport | None = None
        self._last_async_report_state: tuple[Any, ...] | None = None

    def _sync_state_snapshot_key(self) -> tuple[Any, ...]:
        s = self._sync
        with s._lock:
            return (
                *(len(getattr(s, a)) for a in _SYNC_STATE_ATTRS),
                tuple(s._ignore_http_urls),
                tuple(s._ignore_console_patterns),
                s.invariant_config.model_dump_json(),
            )

    def has_fresh_async_report(self) -> bool:
        return (
            self._last_async_report is not None
            and self._last_async_report_state == self._sync_state_snapshot_key()
        )

    def _has_pending_async_body_tasks(self) -> bool:
        for holder in (self._async_bridge, self._async_driver):
            queue = getattr(holder, "_body_queue", None) if holder is not None else None
            pending = getattr(queue, "pending_tasks", None) if queue is not None else None
            if pending and any(not t.done() for t in list(pending)):
                return True
        return False

    def has_active_async_page_invariants(self) -> bool:
        if self._has_pending_async_body_tasks():
            return True
        if self._resolve_active_page_or_started_driver() is None:
            return False
        with self._sync._lock:
            has_a11y = bool(self._sync._a11y_reports)
        return _has_active_page_invariants(self._sync.invariant_config, has_a11y_reports=has_a11y)

    @property
    def sync_harness(self) -> AssertionHarness:
        return self._sync

    @property
    def test_name(self) -> str:
        return self._sync.test_name

    @property
    def async_driver(self) -> Any | None:
        return self._async_driver

    @property
    def page(self) -> Any | None:
        return self._resolve_active_page()

    @property
    def playwright_bridge(self) -> Any:
        return self._async_bridge or self._sync.get_playwright_bridge()

    @property
    def evidence(self) -> TestEvidence:
        cached = self._last_async_report if self.has_fresh_async_report() else None
        return self._sync.build_evidence(report=cached)

    @property
    def invariant_config(self) -> InvariantConfig:
        return self._sync.invariant_config

    @property
    def network_records(self) -> list[NetworkRecord]:
        return self._sync.network_records

    @property
    def network_expectations(self) -> list[NetworkExpectation]:
        return self._sync.network_expectations

    @property
    def console_errors(self) -> list[str]:
        return self._sync.console_errors

    @property
    def page_errors(self) -> list[str]:
        return self._sync.page_errors

    @property
    def assertions(self) -> list[AssertionResult]:
        return self._sync.assertions

    @property
    def goals(self) -> list[str]:
        return self._sync.goals

    @property
    def steps(self) -> list[StepRecord]:
        return self._sync.steps

    @property
    def extractions(self) -> list[ExtractionRecord]:
        return self._sync.extractions

    @property
    def web_vitals(self) -> list[WebVitalsReport]:
        return self._sync.web_vitals

    @property
    def visual_diffs(self) -> list[VisualDiffResult]:
        return self._sync.visual_diffs

    @property
    def a11y_reports(self) -> list[A11yReport]:
        return self._sync.a11y_reports

    @property
    def security_reports(self) -> list[SecurityReport]:
        return self._sync.security_reports

    @property
    def auth_matrix_reports(self) -> list[AuthMatrixReport]:
        return self._sync.auth_matrix_reports

    @property
    def idempotency_reports(self) -> list[IdempotencyReport]:
        return self._sync.idempotency_reports

    @property
    def oracle_violations(self) -> list[OracleGuardEvent]:
        return self._sync.oracle_violations

    @property
    def token_usage(self) -> TokenUsage | None:
        return self._sync.token_usage

    def _resolve_active_page(self) -> Any | None:
        if self._page is not None:
            return self._page
        if self._async_bridge is not None and self._async_bridge.page is not None:
            return self._async_bridge.page
        if self._async_driver is not None:
            return getattr(self._async_driver, "page", None) or getattr(
                self._async_driver, "_page", None
            )
        return None

    def _resolve_active_page_or_started_driver(self) -> Any | None:
        if (page := self._resolve_active_page()) is not None:
            return page
        driver = self._async_driver
        if driver is None:
            return None
        if callable(getattr(driver, "start", None)):
            started = getattr(driver, "started", None)
            if not (started if started is not None else getattr(driver, "_started", False)):
                return None
        return driver

    def get_playwright_bridge(self) -> Any:
        return self._async_bridge or self._sync.get_playwright_bridge()

    def set_playwright_bridge(self, bridge: Any | None) -> None:
        self._async_bridge = bridge if isinstance(bridge, AsyncPlaywrightZeroTrustBridge) else None
        if self._async_bridge is not None and self._page is None:
            self._page = self._async_bridge.page
        self._sync.set_playwright_bridge(bridge)

    async def _adrain_observers(self) -> None:
        if self._async_bridge is not None:
            with contextlib.suppress(Exception):
                await self._async_bridge.adrain()
        if self._async_driver is not None and callable(
            adrain_fn := getattr(self._async_driver, "adrain", None)
        ):
            with contextlib.suppress(Exception):
                await maybe_await(adrain_fn())

    def _detach_api_clients(self) -> None:
        clients, self._attached_api_clients = list(self._attached_api_clients), []
        for client in clients:
            if callable(detach_fn := getattr(client, "detach_observer", None)):
                with contextlib.suppress(Exception):
                    try:
                        detach_fn(
                            on_network=self.record_network,
                            on_assertion=self._sync.record_assertion_result,
                        )
                    except TypeError:
                        detach_fn(on_network=self.record_network)

    def _detach_sync(self) -> None:
        if self._async_bridge is not None:
            with contextlib.suppress(Exception):
                self._async_bridge.detach()
            self._async_bridge = None
        self.detach_async_driver()
        self._detach_api_clients()

    async def _aclose_observers(self) -> None:
        await self._adrain_observers()
        if self._async_bridge is not None:
            with contextlib.suppress(Exception):
                await self._async_bridge.aclose()
            self._async_bridge = None
        self.detach_async_driver()
        self._detach_api_clients()

    async def __aenter__(self) -> AsyncAssertionHarness:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> Literal[False]:
        try:
            await self._adrain_observers()
            if exc_type is None:
                await self.averify()
        finally:
            await self._aclose_observers()
        return False

    # --- Audits, Web Vitals, Visual Match, Security & Fuzzing ---

    async def audit_a11y(
        self,
        *,
        min_impact: A11yImpact | None = None,
        engine: Literal["axe"] = "axe",
        tags: Sequence[str] | None = None,
        rules: Sequence[str] | Mapping[str, Any] | None = None,
        context: str | list[Any] | dict[str, Any] | None = None,
        options: Mapping[str, Any] | None = None,
        include_frames: bool = True,
    ) -> A11yReport:
        """Run a deterministic async WCAG accessibility audit via axe-core."""
        from reinwright.audits.a11y import arun_a11y_audit

        resolved_impact = (
            min_impact if min_impact is not None else self._sync.invariant_config.a11y_min_impact
        )
        report = await arun_a11y_audit(
            self._require_page(),
            min_impact=resolved_impact,
            engine=engine,
            tags=tags,
            rules=rules,
            context=context,
            options=options,
            include_frames=include_frames,
        )
        with self._sync._lock:
            self._sync._a11y_reports.append(report)
        return report

    async def _raise_fail_fast(self, exc_cls: type[ZeroTrustViolationError], **kw: Any) -> None:
        ver_report = _strip_unfired_network_results(await self.aevaluate())
        raise exc_cls(_format_failure_report(self.test_name, ver_report), report=ver_report, **kw)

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
        min_severity: SecuritySeverity | str = SecuritySeverity.MEDIUM,
        require_httponly_all: bool = False,
    ) -> SecurityReport:
        """Run a deterministic async security hygiene audit across page & network telemetry."""
        from reinwright.audits.security import normalize_security_severity

        resolved_fail_on = normalize_security_severity(fail_on) if fail_on is not None else None
        await self._adrain_observers()
        url, cookies, ls, ss = "", [], {}, {}
        if (active_target := self._resolve_active_page_or_started_driver()) is not None:
            url = await _read_page_url(active_target)
            cookies = await _read_cookies(active_target) if check_cookies else []
            if check_storage:
                ls, ss = (
                    await _read_local_storage(active_target),
                    await _read_session_storage(active_target),
                )
        report, triggered = self._sync.audits._run_and_record_security(
            url=url,
            cookies=cookies,
            local_storage=ls,
            session_storage=ss,
            resolved_fail_on=resolved_fail_on,
            check_headers=check_headers,
            check_cookies=check_cookies,
            check_secrets=check_secrets,
            check_https=check_https,
            trusted_origins=trusted_origins,
            httponly_exempt_cookies=httponly_exempt_cookies,
            auth_token_response_paths=auth_token_response_paths,
            min_severity=min_severity,
            require_httponly_all=require_httponly_all,
        )
        if triggered:
            await self._raise_fail_fast(SecurityViolationError, findings=triggered)
        return report

    async def collect_web_vitals(self, *, timeout_s: float = 0.0) -> WebVitalsReport:
        from reinwright.audits.web_vitals import WEB_VITALS_JS, parse_web_vitals

        target = self._require_page()
        eval_fn = getattr(target, "evaluate", None)
        if not callable(eval_fn):
            nested = getattr(target, "page", None) or getattr(target, "_page", None)
            eval_fn = getattr(nested, "evaluate", None) if nested is not None else None
        if not callable(eval_fn):
            raise ReinwrightError(
                "collect_web_vitals requires an attached async page exposing .evaluate(js)."
            )
        coro = maybe_await(eval_fn(WEB_VITALS_JS))
        raw = await (asyncio.wait_for(coro, timeout=timeout_s) if timeout_s > 0.0 else coro)
        raw_dict = raw if isinstance(raw, dict) else {}
        report = parse_web_vitals(
            raw_dict, url="" if raw_dict.get("url") else await _read_page_url(target)
        )
        with self._sync._lock:
            self._sync._web_vitals.append(report)
        return report

    async def expect_visual_match(
        self,
        name: str,
        *,
        baseline_dir: str | Path = ".reinwright-baselines",
        threshold: float = 0.01,
        mask_regions: Sequence[MaskRegion] = (),
        update_baseline: bool | None = None,
        fail_fast: bool = False,
    ) -> VisualDiffResult:
        """Capture current async page screenshot and compare against deterministic baseline."""
        from reinwright.core.visual import compare_screenshots

        png_bytes: bytes | None = None
        if self._async_driver is not None and callable(
            snap_fn := getattr(self._async_driver, "snapshot", None)
        ):
            snap = await maybe_await(snap_fn())
            if callable(dec := getattr(snap, "decode_screenshot", None)):
                png_bytes = dec(annotated=False)
        if png_bytes is None and callable(
            ss_fn := getattr(self._require_page(), "screenshot", None)
        ):
            raw = await maybe_await(ss_fn(type="png"))
            if isinstance(raw, (bytes, bytearray)):
                png_bytes = bytes(raw)
        if png_bytes is None:
            raise ReinwrightError(
                "Async page/driver did not produce screenshot bytes for expect_visual_match()."
            )
        baseline_path, resolved_update = self._sync.audits._resolve_visual_params(
            name, baseline_dir, update_baseline
        )
        result = await asyncio.to_thread(
            compare_screenshots,
            png_bytes,
            baseline_path,
            name=name,
            threshold=threshold,
            mask_regions=list(mask_regions),
            update_baseline=resolved_update,
        )
        with self._sync._lock:
            self._sync._visual_diffs.append(result)
        if fail_fast and not result.passed:
            await self._raise_fail_fast(VisualRegressionError, diffs=[result])
        return result

    async def expect_auth_matrix(
        self,
        client: Any,
        cases: Sequence[AuthMatrixCase] | None = None,
        *,
        roles: Mapping[str, Mapping[str, str]],
        body_predicate: Any = None,
        name: str | None = None,
        fail_fast: bool = False,
    ) -> AuthMatrixReport:
        if cases is None:
            raise TypeError("expect_auth_matrix() requires 'cases'.")
        from reinwright.api.security_probes import arun_auth_matrix, run_auth_matrix

        with contextlib.ExitStack() as stack:
            for pat in _auth_matrix_probe_patterns(client, cases):
                stack.enter_context(
                    self._sync._negative_probe_scope(url_pattern=pat, cross_thread=True)
                )
            report = (
                await arun_auth_matrix(
                    client, roles=roles, cases=cases, body_predicate=body_predicate
                )
                if (_is_async_api_client(client) or callable(client))
                else await asyncio.to_thread(
                    run_auth_matrix, client, roles=roles, cases=cases, body_predicate=body_predicate
                )
            )
        self._sync.audits._record_auth_matrix_report(
            report, client=client, cases=cases, roles=roles, name=name
        )
        if fail_fast and not report.passed:
            await self._raise_fail_fast(
                SecurityViolationError, findings=list(report.security_findings)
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
        fail_fast: bool = False,
    ) -> IdempotencyReport:
        from reinwright.api.security_probes import arun_idempotency_probe, run_idempotency_probe

        probe_kw: dict[str, Any] = {
            "concurrency": concurrency,
            "json_body": json_body,
            "headers": headers,
            "idempotency_key": idempotency_key,
            "id_json_path": id_json_path,
            "state_check": state_check,
            "allowed_statuses": allowed_statuses,
        }
        with self._sync._negative_probe_scope(url_pattern=path, cross_thread=True):
            report = (
                await arun_idempotency_probe(client, method, path, **probe_kw)
                if _is_async_api_client(client)
                else await asyncio.to_thread(
                    run_idempotency_probe, client, method, path, **probe_kw
                )
            )
        self._sync.chaos._record_idempotency_report(
            report, method=method, path=path, concurrency=concurrency, name=name
        )
        if fail_fast and not report.passed:
            await self._raise_fail_fast(ZeroTrustViolationError)
        return report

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
        fail_fast: bool = False,
    ) -> AssertionResult:
        from reinwright.harness.oracles import SQLOracle

        result = await SQLOracle.aexpect_row(
            connection_or_path=connection_or_path,
            query=query,
            params=params,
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
        if fail_fast and not result.passed:
            await self._raise_fail_fast(ZeroTrustViolationError)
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
        fail_fast: bool = False,
    ) -> AssertionResult:
        return self._sync.expect_webhook(
            calls=calls,
            path_pattern=path_pattern,
            method=method,
            schema=schema,
            predicate=predicate,
            min_calls=min_calls,
            max_calls=max_calls,
            name=name,
            fail_fast=fail_fast,
        )

    async def aexpect_webhook(
        self,
        calls_or_server: WebhookCaptureServer | Sequence[WebhookCall],
        path_pattern: str,
        *,
        method: str | None = "POST",
        schema: Any | None = None,
        predicate: Callable[[WebhookCall], bool] | None = None,
        min_calls: int = 1,
        max_calls: int | None = None,
        name: str | None = None,
        timeout_s: float = 0.0,
        poll_interval_ms: int = 50,
        fail_fast: bool = False,
    ) -> AssertionResult:
        result = await _aexpect_webhook_target(
            calls_or_server,
            path_pattern,
            self._sync.record_assertion_result,
            method=method,
            schema=schema,
            predicate=predicate,
            min_calls=min_calls,
            max_calls=max_calls,
            name=name,
            timeout_s=timeout_s,
            poll_interval_ms=poll_interval_ms,
        )
        if fail_fast and not result.passed:
            await self._raise_fail_fast(ZeroTrustViolationError)
        return result

    async def aassert_that(
        self,
        name: str,
        condition: bool,
        detail: str = "",
        *,
        expected: Any = None,
        actual: Any = None,
    ) -> AssertionResult:
        result = self._sync.check(name, condition, detail, expected=expected, actual=actual)
        if not result.passed:
            await self._raise_fail_fast(ZeroTrustViolationError)
        return result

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
    ) -> AsyncUpstreamMockServer:
        from reinwright.harness.upstream_mock import AsyncUpstreamMockServer

        return AsyncUpstreamMockServer(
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

    async def mock_network(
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
    ) -> AsyncAssertionHarness:
        driver = self._async_driver
        cfg = MockRouteConfig(
            url_pattern=url_pattern,
            method=method.upper() if method else None,
            status=status,
            headers=dict(headers) if headers else {},
            json_body=json_body,
            body=body,
            delay_ms=delay_ms,
            abort=abort,
        )
        if driver is not None:
            mock_fn = getattr(driver, "mock_route", None)
            if not callable(mock_fn):
                raise ReinwrightError(
                    f"Attached async driver ({type(driver).__name__}) does not support mock_route()."
                )
            await maybe_await(mock_fn(cfg))
            return self
        if (page := self._resolve_active_page()) is not None:
            if not callable(getattr(page, "route", None)):
                raise ReinwrightError(
                    f"Attached async page ({type(page).__name__}) does not support route()."
                )
            bridge = self._async_bridge
            mark_mocked = (
                getattr(bridge, "mark_request_mocked", None) if bridge is not None else None
            )
            pat, handler = await _register_async_route_mock(
                page,
                cfg,
                on_record=self.record_network,
                session_start=self._session_start,
                max_bytes=MAX_RESPONSE_BODY_BYTES,
                mark_mocked=mark_mocked if callable(mark_mocked) else None,
            )
            self._page_route_handlers.append((page, pat, handler))
            return self
        raise ReinwrightError(
            "mock_network() requires an attached async page or driver via attach_async_page(page) or attach_async_driver(driver)."
        )

    async def clear_network_mocks(self) -> AsyncAssertionHarness:
        driver, page = self._async_driver, self._resolve_active_page()
        if driver is None and page is None:
            raise ReinwrightError(
                "clear_network_mocks() requires an attached async page or driver via attach_async_page(page) or attach_async_driver(driver)."
            )
        if driver is not None and callable(clear_fn := getattr(driver, "clear_routes", None)):
            await maybe_await(clear_fn())
        if self._page_route_handlers:
            pending, self._page_route_handlers = list(self._page_route_handlers), []
            for target_page, pat, handler in pending:
                if callable(unroute_fn := getattr(target_page, "unroute", None)):
                    with contextlib.suppress(Exception):
                        await maybe_await(unroute_fn(pat, handler))
        return self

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
        from reinwright.core.chaos import ChaosConfig

        target = self._resolve_active_page() or self._async_driver
        if target is None:
            raise ReinwrightError(
                "AsyncAssertionHarness has no attached async page or driver; call attach_async_page(page) or attach_async_driver(driver) first."
            )
        return AsyncNetworkChaosController(
            target,
            ChaosConfig(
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
            ),
            harness=self._sync,
            sleep_fn=sleep_fn,
        )

    # --- Evaluation, Verification & Evidence ---

    async def _probe_async_state(
        self,
        coro: Any,
        *,
        default: Any,
        source: str,
        label: str,
        active_rules: Sequence[str],
        violations: list[InvariantViolation],
    ) -> Any:
        try:
            return await coro
        except Exception as exc:
            _record_probe_failure(
                exc,
                source=source,
                label=f"async page {label}",
                active_rules=active_rules,
                violations=violations,
            )
            return default

    async def aevaluate(self) -> VerificationReport:
        """Drain pending async bridge/driver tasks, inspect async page state, and evaluate invariants."""
        await self._adrain_observers()
        active_page = self._resolve_active_page_or_started_driver()
        if active_page is None:
            report = self._sync.evaluate()
            self._last_async_report, self._last_async_report_state = (
                report,
                self._sync_state_snapshot_key(),
            )
            return report

        inv = self._sync.invariant_config
        pv: list[InvariantViolation] = []
        with self._sync._lock:
            should_auto_a11y = inv.no_a11y_violations and not self._sync._a11y_reports
        if should_auto_a11y:
            await self._probe_async_state(
                self.audit_a11y(min_impact=inv.a11y_min_impact),
                default=None,
                source="audit_a11y",
                label="accessibility",
                active_rules=("no_a11y_violations",),
                violations=pv,
            )
        sec_rules = ("no_secret_leaks",) if inv.no_secret_leaks else ()
        current_url = await self._probe_async_state(
            _read_page_url(active_page),
            default="",
            source="page.url",
            label="URL",
            active_rules=_active_url_rules(inv),
            violations=pv,
        )
        cookies = await self._probe_async_state(
            _read_cookies(active_page),
            default=[],
            source="page.context.cookies",
            label="cookies",
            active_rules=("secure_cookies",) if inv.secure_cookies else (),
            violations=pv,
        )
        ls = await self._probe_async_state(
            _read_local_storage(active_page),
            default={},
            source="page.localStorage",
            label="localStorage",
            active_rules=sec_rules,
            violations=pv,
        )
        ss = await self._probe_async_state(
            _read_session_storage(active_page),
            default={},
            source="page.sessionStorage",
            label="sessionStorage",
            active_rules=sec_rules,
            violations=pv,
        )
        report = self._sync._evaluate_with_browser_state(
            current_url=current_url,
            cookies=cookies,
            local_storage=ls,
            session_storage=ss,
            extra_probe_violations=pv,
        )
        self._last_async_report, self._last_async_report_state = (
            report,
            self._sync_state_snapshot_key(),
        )
        return report

    async def averify(self) -> VerificationReport:
        """Drain async observers, evaluate invariants/oracles, and raise on failure."""
        return self._sync._verify_report(await self.aevaluate())

    async def afinalize(self) -> VerificationReport:
        """Alias for :meth:`averify`."""
        return await self.averify()

    def _reject_sync_with_async_target(self) -> None:
        if (
            self._async_driver is not None
            or self._page is not None
            or self._async_bridge is not None
        ):
            raise RuntimeError(
                "AsyncAssertionHarness has an attached async driver/page/bridge; "
                "await averify()/aevaluate() instead."
            )

    def finalize(self) -> VerificationReport:
        self._reject_sync_with_async_target()
        return self._sync.verify()

    def evaluate(self) -> VerificationReport:
        self._reject_sync_with_async_target()
        return self._sync.evaluate()

    def verify(self) -> VerificationReport:
        self._reject_sync_with_async_target()
        return self._sync.verify()

    def build_evidence(
        self,
        *,
        status: TestStatus | None = None,
        error_message: str | None = None,
        metadata: dict[str, Any] | None = None,
        report: VerificationReport | None = None,
    ) -> TestEvidence:
        cached = self._last_async_report if self.has_fresh_async_report() else None
        return self._sync.build_evidence(
            status=status,
            error_message=error_message,
            metadata=metadata,
            report=cached if report is None else report,
        )

    # --- Attachment, configuration & HarnessHook forwarders ---

    def attach_async_page(
        self,
        page: Any,
        *,
        invariants: Mapping[str, Any] | None = None,
        default_invariants: bool = True,
    ) -> AsyncPlaywrightZeroTrustBridge:
        self._page = page
        bridge = attach_async_playwright_page(
            page, self, invariants=invariants, default_invariants=default_invariants
        )
        self._async_bridge = bridge
        return bridge

    def attach_async_driver(self, driver: Any) -> AsyncAssertionHarness:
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
        attach_fn(**self._sync._observer_kwargs())
        self._async_driver = driver
        return self

    def detach_async_driver(self) -> None:
        driver, self._async_driver = self._async_driver, None
        if driver is not None and callable(detach_fn := getattr(driver, "detach_observer", None)):
            with contextlib.suppress(Exception):
                detach_fn(**self._sync._observer_kwargs())

    def attach_async_api(self, client: AsyncReinwrightAPIClient | Any) -> AsyncAssertionHarness:
        attach_fn = getattr(client, "attach_observer", None)
        if not callable(attach_fn):
            raise TypeError(
                "attach_async_api() requires a client exposing `.attach_observer(on_network=...)`."
            )
        try:
            attach_fn(
                on_network=self.record_network, on_assertion=self._sync.record_assertion_result
            )
        except TypeError:
            attach_fn(on_network=self.record_network)
        if client not in self._attached_api_clients:
            self._attached_api_clients.append(client)
        return self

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
    ) -> AsyncAssertionHarness:
        self._sync.invariants(
            no_console_errors=no_console_errors,
            no_page_errors=no_page_errors,
            no_5xx=no_5xx,
            no_4xx=no_4xx,
            no_http_errors=no_http_errors,
            max_failed_requests=max_failed_requests,
            allowed_domains=allowed_domains,
            forbidden_url_patterns=forbidden_url_patterns,
            max_step_duration_ms=max_step_duration_ms,
            max_llm_cost_usd=max_llm_cost_usd,
            max_llm_tokens=max_llm_tokens,
            no_graphql_errors=no_graphql_errors,
            max_lcp_ms=max_lcp_ms,
            max_cls=max_cls,
            max_ttfb_ms=max_ttfb_ms,
            max_transfer_kb=max_transfer_kb,
            no_a11y_violations=no_a11y_violations,
            a11y_min_impact=a11y_min_impact,
            require_security_headers=require_security_headers,
            no_secret_leaks=no_secret_leaks,
            https_only=https_only,
            secure_cookies=secure_cookies,
            ignore_http_urls=ignore_http_urls,
            ignore_console_patterns=ignore_console_patterns,
            merge_ignores=merge_ignores,
            ignore_aborted_requests=ignore_aborted_requests,
            ignore_failure_patterns=ignore_failure_patterns,
        )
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
    ) -> AsyncAssertionHarness:
        self._sync.expect_network(
            url_pattern=url_pattern,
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
        return self

    def ensure_default_invariants(self, **kwargs: Any) -> None:
        self._sync.ensure_default_invariants(**kwargs)

    def record_network(self, record: NetworkRecord) -> NetworkRecord:
        return self._sync.record_network(record)

    def record_console_error(self, message: str) -> None:
        self._sync.record_console_error(message)

    def record_page_error(self, message: str) -> None:
        self._sync.record_page_error(message)

    def on_goal_start(self, goal: str) -> None:
        self._sync.on_goal_start(goal)

    def on_step_complete(self, step: StepRecord) -> None:
        self._sync.on_step_complete(step)

    def on_goal_end(self, result: GoalResult) -> None:
        self._sync.on_goal_end(result)

    def on_extraction(self, record: ExtractionRecord) -> None:
        self._sync.on_extraction(record)

    def on_token_usage(self, usage: TokenUsage) -> None:
        self._sync.on_token_usage(usage)

    def record_oracle_violation(self, event: OracleGuardEvent) -> None:
        self._sync.record_oracle_violation(event)

    def on_oracle_violation(self, event: OracleGuardEvent) -> None:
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
        return self._sync.record_assertion(
            name, passed, message=message, expected=expected, actual=actual, category=category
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
        return self._sync.assert_that(name, condition, detail, expected=expected, actual=actual)

    # --- Immediate runtime & API assertions ---

    def expect_no_5xx(self) -> AssertionResult:
        return self._sync.oracles._check_no_5xx()

    def expect_no_console_errors(self) -> AssertionResult:
        return self._sync.oracles._check_no_console_errors()

    def expect_no_page_errors(self) -> AssertionResult:
        return self._sync.oracles._check_no_page_errors()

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
        return self._sync.oracles._check_network_called(
            url_pattern=url_pattern,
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
        return self._sync.oracles._check_api(
            response=response,
            status=status,
            schema=schema,
            json_path=json_path,
            headers=headers,
            max_latency_ms=max_latency_ms,
            no_graphql_errors=no_graphql_errors,
        )

    # --- Native async DOM / page assertions (with deterministic polling) ---

    def _require_page(self) -> Any:
        if (target := self._resolve_active_page()) is not None:
            return target
        if self._async_driver is not None:
            return self._async_driver
        raise ReinwrightError(
            "AsyncAssertionHarness has no attached async page or driver; "
            "call attach_async_page(page) or attach_async_driver(driver) first."
        )

    async def _poll(
        self, check_fn: Callable[[], Any], *, timeout_s: float = 0.0, interval_s: float = 0.05
    ) -> tuple[bool, Any]:
        return await _poll_async(check_fn, timeout_s=timeout_s, interval_s=interval_s)

    async def _arecord_and_raise_if_failed(
        self,
        *,
        name: str,
        passed: bool,
        message: str,
        expected: Any,
        actual: Any,
        category: str = "state",
        fail_fast: bool = False,
    ) -> AssertionResult:
        result = self._sync.record_assertion(
            name=name,
            passed=passed,
            message=message,
            expected=expected,
            actual=actual,
            category=category,
        )
        if fail_fast and not passed:
            await self._raise_fail_fast(ZeroTrustViolationError)
        return result

    async def expect_url(
        self,
        pattern: str,
        *,
        regex: bool = False,
        exact: bool = False,
        contains: bool | None = None,
        name: str | None = None,
        fail_fast: bool = False,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Assert that the attached async page URL matches *pattern* (substring by default)."""
        page = self._require_page()

        async def _check() -> tuple[bool, Any]:
            res = _eval_match_verdict(
                "url",
                pattern,
                await _read_page_url(page),
                regex=regex,
                exact=exact,
                contains=contains,
                name=name,
            )
            return res[0], res

        _, (p, lbl, msg, exp, act) = await self._poll(_check, timeout_s=timeout_s)
        return await self._arecord_and_raise_if_failed(
            name=lbl, passed=p, message=msg, expected=exp, actual=act, fail_fast=fail_fast
        )

    async def require_url(
        self,
        pattern: str,
        *,
        regex: bool = False,
        exact: bool = False,
        contains: bool | None = None,
        name: str | None = None,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Assert current async URL matches *pattern* and raise immediately on failure."""
        return await self.expect_url(
            pattern,
            regex=regex,
            exact=exact,
            contains=contains,
            name=name,
            fail_fast=True,
            timeout_s=timeout_s,
        )

    async def expect_title(
        self,
        expected: str,
        *,
        exact: bool = False,
        contains: bool | None = None,
        name: str | None = None,
        fail_fast: bool = False,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Assert that the attached async page title matches *expected* (substring by default)."""
        page = self._require_page()

        async def _check() -> tuple[bool, Any]:
            res = _eval_match_verdict(
                "title",
                expected,
                await _read_page_title(page),
                exact=exact,
                contains=contains,
                name=name,
            )
            return res[0], res

        _, (p, lbl, msg, exp, act) = await self._poll(_check, timeout_s=timeout_s)
        return await self._arecord_and_raise_if_failed(
            name=lbl, passed=p, message=msg, expected=exp, actual=act, fail_fast=fail_fast
        )

    async def expect_text(
        self,
        text: str,
        *,
        present: bool = True,
        name: str | None = None,
        fail_fast: bool = False,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        page = self._require_page()

        async def _check() -> tuple[bool, Any]:
            body = await _read_page_text(page)
            res = _eval_text_verdict(text, body, present=present, name=name)
            return res[0], (res, body)

        _, ((passed, label, msg, expected_desc), body) = await self._poll(
            _check, timeout_s=timeout_s
        )
        return await self._arecord_and_raise_if_failed(
            name=label,
            passed=passed,
            message=msg,
            expected=expected_desc,
            actual=redact_inline_secrets(body)[:200],
            fail_fast=fail_fast,
        )

    async def expect_selector_visible(
        self, selector: str, *, fail_fast: bool = False, timeout_s: float = 0.0
    ) -> AssertionResult:
        page = self._require_page()

        async def _check() -> tuple[bool, bool]:
            vis = await _check_selector_visible(page, selector)
            return vis, vis

        passed, visible = await self._poll(_check, timeout_s=timeout_s)
        msg = (
            f"Selector {selector!r} is visible."
            if passed
            else f"Expected selector {selector!r} to be visible, but it was not."
        )
        return await self._arecord_and_raise_if_failed(
            name=f"selector_visible:{selector}",
            passed=passed,
            message=msg,
            expected=True,
            actual=visible,
            fail_fast=fail_fast,
        )

    async def _aexpect_kv(
        self,
        *,
        kind: str,
        key: str,
        reader: Callable[[], Any],
        value: str | None,
        exists: bool,
        fail_fast: bool,
        timeout_s: float,
    ) -> AssertionResult:
        passed, msg, expected_desc, safe_actual = await _aexpect_kv_check(
            kind=kind, key=key, reader=reader, value=value, exists=exists, timeout_s=timeout_s
        )
        return await self._arecord_and_raise_if_failed(
            name=f"{kind}:{key}",
            passed=passed,
            message=msg,
            expected=expected_desc,
            actual=safe_actual,
            fail_fast=fail_fast,
        )

    async def expect_cookie(
        self,
        name: str,
        *,
        value: str | None = None,
        exists: bool = True,
        fail_fast: bool = False,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        page = self._require_page()

        async def _read() -> tuple[bool, str | None]:
            matched = next((c for c in await _read_cookies(page) if c.get("name") == name), None)
            return (matched is not None), (None if matched is None else matched.get("value"))

        return await self._aexpect_kv(
            kind="cookie",
            key=name,
            reader=_read,
            value=value,
            exists=exists,
            fail_fast=fail_fast,
            timeout_s=timeout_s,
        )

    async def _aexpect_storage_key(
        self,
        kind: str,
        js: str,
        key: str,
        value: str | None,
        exists: bool,
        fail_fast: bool,
        timeout_s: float,
    ) -> AssertionResult:
        page = self._require_page()
        return await self._aexpect_kv(
            kind=kind,
            key=key,
            reader=lambda: _read_kv_storage(page, js, kind, key),
            value=value,
            exists=exists,
            fail_fast=fail_fast,
            timeout_s=timeout_s,
        )

    async def expect_local_storage(
        self,
        key: str,
        *,
        value: str | None = None,
        exists: bool = True,
        fail_fast: bool = False,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        from reinwright.core._driver_security import _LOCAL_STORAGE_JS

        return await self._aexpect_storage_key(
            "local_storage", _LOCAL_STORAGE_JS, key, value, exists, fail_fast, timeout_s
        )

    async def expect_session_storage(
        self,
        key: str,
        *,
        value: str | None = None,
        exists: bool = True,
        fail_fast: bool = False,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        from reinwright.core._driver_security import _SESSION_STORAGE_JS

        return await self._aexpect_storage_key(
            "session_storage", _SESSION_STORAGE_JS, key, value, exists, fail_fast, timeout_s
        )

    async def wait_until(
        self,
        predicate: Callable[[], Any],
        *,
        timeout_s: float = 5.0,
        interval_s: float = 0.05,
        description: str = "condition",
    ) -> Any:
        return await _wait_until_async(
            predicate, timeout_s=timeout_s, interval_s=interval_s, description=description
        )


__all__ = ["AsyncAssertionHarness", "AsyncNetworkChaosController"]
