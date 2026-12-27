"""Native asynchronous Zero-Trust assertion harness for Reinwright.

Composes :class:`AssertionHarness` so runtime invariants, redaction, evidence
building, HTML/JUnit/SARIF reporting, and deterministic checks stay 100%
consistent between sync and async test suites.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import re
import time
import warnings
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from reinwright.core.chaos import AsyncNetworkChaosController
from reinwright.exceptions import (
    ReinwrightError,
    SecurityViolationError,
    VisualRegressionError,
    ZeroTrustViolationError,
)
from reinwright.harness.assertions import _UNSET, AssertionHarness, _format_failure_report
from reinwright.harness.async_playwright_bridge import (
    AsyncPlaywrightZeroTrustBridge,
    attach_async_playwright_page,
)
from reinwright.harness.subsystems.oracles import _redact_storage_value
from reinwright.redaction import redact_inline_secrets, redact_url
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
    MaskRegion,
    MockRouteConfig,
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
    from reinwright.core.chaos import ChaosProfile
    from reinwright.harness.oracles import WebhookCall, WebhookCaptureServer
    from reinwright.harness.upstream_mock import UpstreamChaosProfile, UpstreamMockServer

_SEVERITY_RANK: dict[SecuritySeverity, int] = {
    SecuritySeverity.LOW: 1,
    SecuritySeverity.MEDIUM: 2,
    SecuritySeverity.HIGH: 3,
    SecuritySeverity.CRITICAL: 4,
}
_ASYNC_UPSTREAM_MOCK_CLS: type[Any] | None = None
_LOCAL_STORAGE_JS = (
    "() => { const out = {}; try { for (let i = 0; i < window.localStorage.length; i++) "
    "{ const k = window.localStorage.key(i); if (k !== null) out[k] = window.localStorage.getItem(k) ?? ''; } } "
    "catch (e) {} return out; }"
)
_SESSION_STORAGE_JS = _LOCAL_STORAGE_JS.replace("localStorage", "sessionStorage")
_PAGE_TEXT_JS = "() => (document.body && document.body.innerText) ? document.body.innerText : ''"
_SELECTOR_VISIBLE_JS = (
    "(selector) => { const el = document.querySelector(selector); if (!el) return false; "
    "const s = window.getComputedStyle(el); if (!s || s.display === 'none' || s.visibility === 'hidden') return false; "
    "const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0; }"
)


def _get_async_upstream_mock_cls() -> type[Any]:
    global _ASYNC_UPSTREAM_MOCK_CLS
    if _ASYNC_UPSTREAM_MOCK_CLS is None:
        from reinwright.harness.upstream_mock import UpstreamMockServer

        class _AsyncUpstreamMockServer(UpstreamMockServer):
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
    if (
        rank := next((r for s, r in _SEVERITY_RANK.items() if s.value == normalized), None)
    ) is not None:
        return rank
    raise ValueError(
        f"Invalid fail_on severity {fail_on!r}; expected one of 'low', 'medium', 'high', 'critical'."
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


def _driver_accepts_ws_observer(fn: Callable[..., Any]) -> bool:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return "on_ws_message" in params or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
    )


def _warn_deprecated(old: str, new: str) -> None:
    warnings.warn(
        f"AsyncAssertionHarness.{old}() is deprecated in v3.0.0; use {new}() instead.",
        DeprecationWarning,
        stacklevel=3,
    )


async def _maybe_await(value: Any) -> Any:
    return (await value) if inspect.isawaitable(value) else value


def _fwd(ns: dict[str, Any], *drop: str) -> dict[str, Any]:
    return {k: v for k, v in ns.items() if k != "self" and k not in drop}


def _make_fuzz_error_record(client: Any, method: str, path: str, exc: Exception) -> NetworkRecord:
    return NetworkRecord(
        method=method.upper(),
        url=redact_inline_secrets(redact_url(f"{getattr(client, 'base_url', '')}{path}")),
        status=None,
        failed=True,
        failure_text=redact_inline_secrets(f"{type(exc).__name__}: {exc}"),
        source="api",
        is_negative_probe=True,
    )


class AsyncAssertionHarness:
    """Native async deterministic oracle composing :class:`AssertionHarness`."""

    def __init__(
        self,
        *,
        test_name: str = "unnamed_async_test",
        invariants: InvariantConfig | None = None,
        update_visual_baselines: bool = False,
        update_contract_baselines: bool = False,
        sync_harness: AssertionHarness | None = None,
    ) -> None:
        self._sync = sync_harness or AssertionHarness(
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
        s = self._sync
        with s._lock:
            try:
                ext_key = json.dumps(s._extensions, sort_keys=True, default=repr)
            except (TypeError, ValueError):
                ext_key = repr(s._extensions)
            return (
                *(
                    len(getattr(s, a))
                    for a in (
                        "_network_records",
                        "_console_errors",
                        "_page_errors",
                        "_assertions",
                        "_network_expectations",
                        "_network_rules",
                        "_realtime_rules",
                        "_openapi_validators",
                        "_contract_violations",
                        "_token_usages",
                        "_a11y_reports",
                        "_security_reports",
                        "_auth_matrix_reports",
                        "_fuzz_reports",
                        "_idempotency_reports",
                        "_oracle_violations",
                        "_ws_messages",
                        "_web_vitals",
                        "_load_results",
                        "_visual_diffs",
                        "_steps",
                        "_goals",
                        "_goal_results",
                        "_extractions",
                    )
                ),
                ext_key,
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
            if holder is None:
                continue
            queue = getattr(holder, "_body_queue", None)
            pending = getattr(queue, "pending_tasks", None) if queue is not None else None
            if pending and any(not t.done() for t in list(pending)):
                return True
        return False

    def has_active_async_page_invariants(self) -> bool:
        if self._has_pending_async_body_tasks():
            return True
        if self._resolve_active_page_or_started_driver() is None:
            return False
        inv = self._sync.invariant_config
        with self._sync._lock:
            needs_auto_a11y = inv.no_a11y_violations and not self._sync._a11y_reports
            has_openapi = bool(self._sync._openapi_validators)
        return bool(
            inv.https_only
            or inv.secure_cookies
            or inv.no_secret_leaks
            or inv.no_graphql_errors
            or inv.allowed_domains is not None
            or inv.forbidden_url_patterns
            or needs_auto_a11y
            or has_openapi
        )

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
    def ws_messages(self) -> list[WebSocketMessageRecord]:
        return self._sync.ws_messages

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
    def load_results(self) -> list[LoadTestResult]:
        return self._sync.load_results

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
    def fuzz_reports(self) -> list[FuzzReport]:
        return self._sync.fuzz_reports

    @property
    def idempotency_reports(self) -> list[IdempotencyReport]:
        return self._sync.idempotency_reports

    @property
    def oracle_violations(self) -> list[OracleGuardEvent]:
        return self._sync.oracle_violations

    @property
    def token_usage(self) -> TokenUsage | None:
        return self._sync.token_usage

    @property
    def extensions(self) -> dict[str, Any]:
        return self._sync.extensions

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
                await _maybe_await(adrain_fn())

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

    async def __aenter__(self) -> AsyncAssertionHarness:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> Literal[False]:
        try:
            await self._adrain_observers()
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

    # ------------------------------------------------------------------
    # Audits, Web Vitals, Visual Match, Security & Fuzzing
    # ------------------------------------------------------------------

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
        """Run a deterministic async WCAG accessibility audit via axe-core."""
        from reinwright.audits.a11y import _build_axe_options, evaluate_axe_results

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
            axe_script, frames, main_frame = (
                getattr(axe, "axe_script", None),
                getattr(page, "frames", None),
                getattr(page, "main_frame", None),
            )
            if isinstance(axe_script, str) and axe_script and isinstance(frames, Sequence):
                for frame in frames:
                    if frame is not main_frame and callable(
                        frame_eval := getattr(frame, "evaluate", None)
                    ):
                        with contextlib.suppress(Exception):
                            await _maybe_await(frame_eval(axe_script))
        axe_results = await axe.run(
            page,
            context=context,
            options=_build_axe_options(tags=tags, options=options, include_frames=include_frames),
        )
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
        await self._adrain_observers()
        url, cookies, local_storage, session_storage = "", [], {}, {}
        if (active_target := self._resolve_active_page_or_started_driver()) is not None:
            url = await self._read_page_url(active_target)
            cookies = await self._read_cookies(active_target) if check_cookies else []
            if check_storage:
                local_storage, session_storage = (
                    await self._read_local_storage(active_target),
                    await self._read_session_storage(active_target),
                )
        with self._sync._lock:
            net, con, pge = (
                list(self._sync._network_records),
                list(self._sync._console_errors),
                list(self._sync._page_errors),
            )
        report = run_security_audit(
            url=url,
            network_records=net,
            cookies=cookies,
            local_storage=local_storage,
            session_storage=session_storage,
            console_errors=con,
            page_errors=pge,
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
        if fail_threshold is not None and (
            triggered := [
                f for f in report.findings if _SEVERITY_RANK.get(f.severity, 0) >= fail_threshold
            ]
        ):
            ver_report = await self.aevaluate()
            raise SecurityViolationError(
                _format_failure_report(self.test_name, ver_report),
                findings=triggered,
                report=ver_report,
            )
        return report

    async def collect_web_vitals(self, *, timeout_s: float = 0.0) -> WebVitalsReport:
        from reinwright.perf.web_vitals import WEB_VITALS_JS, parse_web_vitals

        target = self._require_page()
        eval_fn = getattr(target, "evaluate", None)
        if not callable(eval_fn):
            nested = getattr(target, "page", None) or getattr(target, "_page", None)
            eval_fn = getattr(nested, "evaluate", None) if nested is not None else None
        if not callable(eval_fn):
            raise ReinwrightError(
                "collect_web_vitals requires an attached async page exposing .evaluate(js)."
            )
        coro = _maybe_await(eval_fn(WEB_VITALS_JS))
        raw = await (asyncio.wait_for(coro, timeout=timeout_s) if timeout_s > 0.0 else coro)
        raw_dict = raw if isinstance(raw, dict) else {}
        report = parse_web_vitals(
            raw_dict, url="" if raw_dict.get("url") else await self._read_page_url(target)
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
    ) -> VisualDiffResult:
        """Capture current async page screenshot and compare against deterministic baseline."""
        from reinwright.core.visual import compare_screenshots

        png_bytes: bytes | None = None
        if self._async_driver is not None and callable(
            snap_fn := getattr(self._async_driver, "snapshot", None)
        ):
            snap = await _maybe_await(snap_fn())
            if callable(dec := getattr(snap, "decode_screenshot", None)):
                png_bytes = dec(annotated=False)
        if png_bytes is None and callable(
            ss_fn := getattr(self._require_page(), "screenshot", None)
        ):
            raw = await _maybe_await(ss_fn(type="png"))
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
        if not result.passed:
            ver_report = await self.aevaluate()
            raise VisualRegressionError(
                _format_failure_report(self.test_name, ver_report),
                diffs=[result],
                report=ver_report,
            )
        return result

    async def expect_auth_matrix(
        self,
        client: Any,
        cases: Sequence[AuthMatrixCase] | None = None,
        *,
        roles: Mapping[str, Mapping[str, str]],
        body_predicate: Any = None,
        name: str | None = None,
    ) -> AuthMatrixReport:
        if cases is None:
            raise TypeError("expect_auth_matrix() requires 'cases'.")
        from reinwright.api.security_probes import arun_auth_matrix, run_auth_matrix

        with self._sync._negative_probe_scope(cross_thread=True):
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
        if not report.passed:
            ver_report = await self.aevaluate()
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
        kw = _fwd(locals(), "client", "method", "path", "name")
        from reinwright.api.security_probes import arun_idempotency_probe, run_idempotency_probe

        with self._sync._negative_probe_scope(url_pattern=path, cross_thread=True):
            report = (
                await arun_idempotency_probe(client, method, path, **kw)
                if _is_async_api_client(client)
                else await asyncio.to_thread(run_idempotency_probe, client, method, path, **kw)
            )
        self._sync.chaos._record_idempotency_report(
            report, method=method, path=path, concurrency=concurrency, name=name
        )
        if not report.passed:
            ver_report = await self.aevaluate()
            raise ZeroTrustViolationError(
                _format_failure_report(self.test_name, ver_report), report=ver_report
            )
        return report

    async def fuzz_openapi(
        self,
        client: Any,
        spec: dict[str, Any] | str | Path | Any,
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
        kw = _fwd(locals(), "client", "spec", "headers", "name")
        from reinwright.contracts.fuzzer import arun_openapi_fuzz, run_openapi_fuzz

        if hasattr(spec, "spec") and callable(getattr(spec, "validate_record", None)):
            resolved_spec = spec.spec
            kw["spec_base_dir"] = spec_base_dir or getattr(spec, "_spec_base_dir", None)
        else:
            resolved_spec = spec
        extra_headers = dict(headers) if headers else {}
        with self._sync._negative_probe_scope(cross_thread=True):
            if _is_async_api_client(client):

                async def _areq(m: str, p: str, h: dict[str, str], b: Any) -> NetworkRecord:
                    try:
                        resp = await client.request(
                            m, p, headers={**extra_headers, **h} or None, json=b
                        )
                        resp.record.is_negative_probe = True
                        return resp.record
                    except Exception as exc:
                        return _make_fuzz_error_record(client, m, p, exc)

                report = await arun_openapi_fuzz(_areq, resolved_spec, **kw)
            else:

                def _sreq(m: str, p: str, h: dict[str, str], b: Any) -> NetworkRecord:
                    try:
                        resp = client.request(m, p, headers={**extra_headers, **h} or None, json=b)
                        resp.record.is_negative_probe = True
                        return resp.record
                    except Exception as exc:
                        return _make_fuzz_error_record(client, m, p, exc)

                report = await asyncio.to_thread(run_openapi_fuzz, _sreq, resolved_spec, **kw)
        return self._sync.contracts._record_fuzz_report(report, client=client, seed=seed, name=name)

    def expect_openapi_conformance(
        self, spec: Any, *, strict_paths: bool = False
    ) -> AsyncAssertionHarness:
        if callable(getattr(spec, "validate_record", None)):
            with self._sync._lock:
                self._sync._openapi_validators.append(spec)
            return self
        self._sync.expect_openapi_conformance(spec, strict_paths=strict_paths)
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
        self._sync.expect_ws_message(**_fwd(locals()))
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
        return self._sync.expect_schema_snapshot(**_fwd(locals()))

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
        kw = _fwd(locals())
        from reinwright.harness.oracles import SQLOracle

        result = await SQLOracle.aexpect_row(**kw)
        self._sync.record_assertion_result(result)
        if not result.passed:
            report = await self.aevaluate()
            raise ZeroTrustViolationError(
                _format_failure_report(self.test_name, report), report=report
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
        return self._sync.capture_webhooks(**_fwd(locals()))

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
        return self._sync.expect_webhook(**_fwd(locals()))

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
        server: UpstreamMockServer = _get_async_upstream_mock_cls()(**_fwd(locals()))
        return server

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
        if driver is None:
            raise ReinwrightError(
                "mock_network() requires an attached async driver via attach_async_driver(driver)."
            )
        mock_fn = getattr(driver, "mock_route", None)
        if not callable(mock_fn):
            raise ReinwrightError(
                f"Attached async driver ({type(driver).__name__}) does not support mock_route()."
            )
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
        await _maybe_await(mock_fn(cfg))
        return self

    async def clear_network_mocks(self) -> AsyncAssertionHarness:
        driver = self._async_driver
        if driver is None:
            raise ReinwrightError(
                "clear_network_mocks() requires an attached async driver via attach_async_driver(driver)."
            )
        if callable(clear_fn := getattr(driver, "clear_routes", None)):
            await _maybe_await(clear_fn())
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
        cfg_kw = _fwd(locals(), "sleep_fn")
        from reinwright.core.chaos import ChaosConfig

        target = self._resolve_active_page() or self._async_driver
        if target is None:
            raise ReinwrightError(
                "AsyncAssertionHarness has no attached async page or driver; call attach_async_page(page) or attach_async_driver(driver) first."
            )
        return AsyncNetworkChaosController(
            target, ChaosConfig(**cfg_kw), harness=self._sync, sleep_fn=sleep_fn
        )

    # ------------------------------------------------------------------
    # Evaluation, Verification & Evidence
    # ------------------------------------------------------------------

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
            err_text = redact_inline_secrets(str(exc))
            for rule in active_rules:
                violations.append(
                    InvariantViolation(
                        rule=rule,
                        message=f"Failed to inspect async page {label} while {rule} is active: {type(exc).__name__}: {err_text}",
                        details={
                            "source": source,
                            "error_type": type(exc).__name__,
                            "error": err_text,
                        },
                    )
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
        probe_violations: list[InvariantViolation] = []
        with self._sync._lock:
            should_auto_a11y = inv.no_a11y_violations and not self._sync._a11y_reports
            driver = self._async_driver or self._sync._driver
        if should_auto_a11y:
            await self._probe_async_state(
                self.audit_a11y(min_impact=inv.a11y_min_impact),
                default=None,
                source="audit_a11y",
                label="accessibility",
                active_rules=("no_a11y_violations",),
                violations=probe_violations,
            )
        url_rules = tuple(
            r
            for r, on in (
                ("https_only", inv.https_only),
                ("allowed_domains", inv.allowed_domains is not None),
                ("forbidden_url_patterns", bool(inv.forbidden_url_patterns)),
            )
            if on
        )
        current_url = await self._probe_async_state(
            self._read_page_url(active_page),
            default="",
            source="page.url",
            label="URL",
            active_rules=url_rules,
            violations=probe_violations,
        )
        cookies = await self._probe_async_state(
            self._read_cookies(active_page),
            default=[],
            source="page.context.cookies",
            label="cookies",
            active_rules=("secure_cookies",) if inv.secure_cookies else (),
            violations=probe_violations,
        )
        local_storage = await self._probe_async_state(
            self._read_local_storage(active_page),
            default={},
            source="page.localStorage",
            label="localStorage",
            active_rules=("no_secret_leaks",) if inv.no_secret_leaks else (),
            violations=probe_violations,
        )
        session_storage = await self._probe_async_state(
            self._read_session_storage(active_page),
            default={},
            source="page.sessionStorage",
            label="sessionStorage",
            active_rules=("no_secret_leaks",) if inv.no_secret_leaks else (),
            violations=probe_violations,
        )

        self._sync._merge_plugin_extensions(driver)
        report = self._sync._evaluate_with_browser_state(
            current_url=current_url,
            cookies=cookies,
            local_storage=local_storage,
            session_storage=session_storage,
            extra_probe_violations=probe_violations,
        )
        self._last_async_report, self._last_async_report_state = (
            report,
            self._sync_state_snapshot_key(),
        )
        return report

    async def afinalize(self) -> VerificationReport:
        return self._sync._verify_report(await self.aevaluate())

    def finalize(self) -> VerificationReport:
        return self._sync.verify()

    def evaluate(self) -> VerificationReport:
        return self._sync.evaluate()

    def verify(self) -> VerificationReport:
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

    # ------------------------------------------------------------------
    # Attachment, configuration & HarnessHook forwarders
    # ------------------------------------------------------------------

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

    def _driver_obs_kwargs(self, fn: Callable[..., Any]) -> dict[str, Any]:
        obs: dict[str, Any] = {
            "on_network": self.record_network,
            "on_console_error": self.record_console_error,
            "on_page_error": self.record_page_error,
        }
        if _driver_accepts_ws_observer(fn):
            obs["on_ws_message"] = self.record_ws_message
        return obs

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
        attach_fn(**self._driver_obs_kwargs(attach_fn))
        self._async_driver = driver
        return self

    def detach_async_driver(self) -> None:
        driver, self._async_driver = self._async_driver, None
        if driver is not None and callable(detach_fn := getattr(driver, "detach_observer", None)):
            with contextlib.suppress(Exception):
                detach_fn(**self._driver_obs_kwargs(detach_fn))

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
        plugin_options: Mapping[str, Any] | None = None,
    ) -> AsyncAssertionHarness:
        self._sync.invariants(**_fwd(locals()))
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
        self._sync.expect_network(**_fwd(locals()))
        return self

    def set_extension(self, namespace: str, value: Any) -> AsyncAssertionHarness:
        self._sync.set_extension(namespace, value)
        return self

    def get_extension(self, namespace: str, default: Any = None) -> Any:
        return self._sync.get_extension(namespace, default)

    def ensure_default_invariants(self, **kwargs: Any) -> None:
        self._sync.ensure_default_invariants(**kwargs)

    def record_network(self, record: NetworkRecord) -> None:
        self._sync.record_network(record)

    def record_console_error(self, message: str) -> None:
        self._sync.record_console_error(message)

    def record_page_error(self, message: str) -> None:
        self._sync.record_page_error(message)

    def record_ws_message(self, message: WebSocketMessageRecord) -> None:
        self._sync.record_ws_message(message)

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

    # ------------------------------------------------------------------
    # Immediate runtime & API assertions
    # ------------------------------------------------------------------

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
        return self._sync.oracles._check_network_called(**_fwd(locals()))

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
        return self._sync.oracles._check_api(**_fwd(locals()))

    # ------------------------------------------------------------------
    # Native async DOM / page assertions (with deterministic polling)
    # ------------------------------------------------------------------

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
        deadline, sleep_step = (
            time.monotonic() + max(0.0, float(timeout_s)),
            max(0.005, float(interval_s)),
        )
        while True:
            ok, actual = await _maybe_await(check_fn())
            if ok:
                return True, actual
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return False, actual
            await asyncio.sleep(min(sleep_step, remaining))

    async def _arecord_and_raise_if_failed(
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
            report = await self.aevaluate()
            raise ZeroTrustViolationError(
                _format_failure_report(self.test_name, report), report=report
            )
        return result

    async def _read_page_url(self, page: Any) -> str:
        if callable(fn := getattr(page, "current_url", None)):
            return str(await _maybe_await(fn()) or "")
        raw = getattr(page, "url", "")
        return str((await _maybe_await(raw()) if callable(raw) else raw) or "")

    async def _read_page_title(self, page: Any) -> str:
        raw = getattr(page, "title", "")
        return str((await _maybe_await(raw()) if callable(raw) else raw) or "")

    async def _read_page_text(self, page: Any) -> str:
        for attr, args in (
            ("evaluate", (_PAGE_TEXT_JS,)),
            ("page_text", ()),
            ("inner_text", ("body",)),
            ("content", ()),
        ):
            if callable(fn := getattr(page, attr, None)):
                with contextlib.suppress(Exception):
                    if isinstance(text := await _maybe_await(fn(*args)), str):
                        return text
        return ""

    async def _check_selector_visible(self, page: Any, selector: str) -> bool:
        if callable(locator_fn := getattr(page, "locator", None)):
            with contextlib.suppress(Exception):
                loc = locator_fn(selector)
                if callable(vis_fn := getattr(getattr(loc, "first", loc), "is_visible", None)):
                    return bool(await _maybe_await(vis_fn()))
        if callable(vis_fn := getattr(page, "is_visible", None)):
            with contextlib.suppress(Exception):
                return bool(await _maybe_await(vis_fn(selector)))
        if callable(eval_fn := getattr(page, "evaluate", None)):
            with contextlib.suppress(Exception):
                return bool(await _maybe_await(eval_fn(_SELECTOR_VISIBLE_JS, selector)))
        return False

    async def _read_cookies(self, page: Any) -> list[dict[str, Any]]:
        ctx = getattr(page, "context", None)
        fn = (getattr(ctx, "cookies", None) if ctx is not None else None) or getattr(
            page, "cookies", None
        )
        return [dict(c) for c in ((await _maybe_await(fn())) or ())] if callable(fn) else []

    async def _read_storage(self, page: Any, js: str, attr: str) -> dict[str, str]:
        if callable(eval_fn := getattr(page, "evaluate", None)) and isinstance(
            raw := await _maybe_await(eval_fn(js)), Mapping
        ):
            return {str(k): str(v) for k, v in raw.items()}
        obj = getattr(page, attr, None)
        raw = await _maybe_await(obj()) if callable(obj) else obj
        return {str(k): str(v) for k, v in raw.items()} if isinstance(raw, Mapping) else {}

    async def _read_local_storage(self, page: Any) -> dict[str, str]:
        return await self._read_storage(page, _LOCAL_STORAGE_JS, "local_storage")

    async def _read_session_storage(self, page: Any) -> dict[str, str]:
        return await self._read_storage(page, _SESSION_STORAGE_JS, "session_storage")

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
        _ = fail_fast
        page, use_exact = self._require_page(), ((not contains) if contains is not None else exact)

        async def _check() -> tuple[bool, str]:
            actual = await self._read_page_url(page)
            return (
                bool(re.search(pattern, actual))
                if regex
                else ((actual == pattern) if use_exact else (pattern in actual))
            ), actual

        passed, actual = await self._poll(_check, timeout_s=timeout_s)
        safe_expected, safe_actual = (
            redact_inline_secrets(redact_url(pattern)),
            redact_inline_secrets(redact_url(actual)),
        )
        mode_desc = "matching regex" if regex else ("equal to" if use_exact else "containing")
        msg = (
            f"URL {safe_actual!r} matched {safe_expected!r}."
            if passed
            else f"Expected URL {mode_desc} {safe_expected!r}, got {safe_actual!r}."
        )
        return await self._arecord_and_raise_if_failed(
            name=name or f"url:{safe_expected}",
            passed=passed,
            message=msg,
            expected=safe_expected,
            actual=safe_actual,
        )

    async def expect_title(
        self,
        expected: str,
        *,
        exact: bool = False,
        contains: bool | None = None,
        name: str | None = None,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Assert that the attached async page title matches *expected* (substring by default)."""
        page, use_exact = self._require_page(), ((not contains) if contains is not None else exact)

        async def _check() -> tuple[bool, str]:
            actual = await self._read_page_title(page)
            return ((actual == expected) if use_exact else (expected in actual)), actual

        passed, actual = await self._poll(_check, timeout_s=timeout_s)
        msg = (
            f"Title {actual!r} matched {expected!r}."
            if passed
            else f"Expected title {'equal to' if use_exact else 'containing'} {expected!r}, got {actual!r}."
        )
        return await self._arecord_and_raise_if_failed(
            name=name or f"title:{expected}",
            passed=passed,
            message=msg,
            expected=expected,
            actual=actual,
        )

    async def expect_text(
        self,
        text: str,
        *,
        present: bool = True,
        name: str | None = None,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        page = self._require_page()

        async def _check() -> tuple[bool, str]:
            body = await self._read_page_text(page)
            return ((text in body) if present else (text not in body)), body

        passed, body = await self._poll(_check, timeout_s=timeout_s)
        safe_text, safe_body = redact_inline_secrets(text), redact_inline_secrets(body[:200])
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
        return await self._arecord_and_raise_if_failed(
            name=name or (f"text_visible:{safe_text}" if present else f"text_absent:{safe_text}"),
            passed=passed,
            message=msg,
            expected=safe_text if present else {"text": safe_text, "present": False},
            actual=safe_body,
        )

    async def expect_selector_visible(
        self, selector: str, *, timeout_s: float = 0.0
    ) -> AssertionResult:
        page = self._require_page()

        async def _check() -> tuple[bool, bool]:
            vis = await self._check_selector_visible(page, selector)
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
        )

    async def _aexpect_kv(
        self,
        *,
        kind: str,
        key: str,
        reader: Callable[[], Any],
        value: str | None,
        exists: bool,
        timeout_s: float,
    ) -> AssertionResult:
        async def _check() -> tuple[bool, str | None]:
            found, actual_val = await reader()
            if not exists:
                return not found, actual_val
            return (
                (False, None)
                if not found
                else ((True if value is None else actual_val == value), actual_val)
            )

        passed, actual_val = await self._poll(_check, timeout_s=timeout_s)
        safe_actual = _redact_storage_value(
            key, str(actual_val) if actual_val is not None else None
        )
        label_prefix = {
            "cookie": f"Cookie {key!r}",
            "local_storage": f"localStorage[{key!r}]",
            "session_storage": f"sessionStorage[{key!r}]",
        }[kind]
        key_field = "name" if kind == "cookie" else "key"
        expected_desc: Any
        if not exists:
            msg, expected_desc = (
                (
                    f"{label_prefix} is absent."
                    if passed
                    else f"Expected {label_prefix} to be absent, found {safe_actual!r}."
                ),
                {key_field: key, "exists": False},
            )
        elif value is None:
            msg, expected_desc = (
                (
                    f"{label_prefix} is present."
                    if passed
                    else f"Expected {label_prefix} to exist, but it was missing."
                ),
                {key_field: key, "exists": True},
            )
        else:
            safe_expected = _redact_storage_value(key, value)
            msg, expected_desc = (
                (
                    f"{label_prefix} equals {safe_expected!r}."
                    if passed
                    else f"Expected {label_prefix} == {safe_expected!r}, got {safe_actual!r}."
                ),
                safe_expected,
            )
        return await self._arecord_and_raise_if_failed(
            name=f"{kind}:{key}",
            passed=passed,
            message=msg,
            expected=expected_desc,
            actual=safe_actual,
        )

    async def expect_cookie(
        self, name: str, *, value: str | None = None, exists: bool = True, timeout_s: float = 0.0
    ) -> AssertionResult:
        page = self._require_page()

        async def _read() -> tuple[bool, str | None]:
            matched = next(
                (c for c in await self._read_cookies(page) if c.get("name") == name), None
            )
            return (matched is not None), (None if matched is None else matched.get("value"))

        return await self._aexpect_kv(
            kind="cookie", key=name, reader=_read, value=value, exists=exists, timeout_s=timeout_s
        )

    async def _aexpect_storage_key(
        self,
        kind: str,
        js: str,
        attr: str,
        key: str,
        value: str | None,
        exists: bool,
        timeout_s: float,
    ) -> AssertionResult:
        page = self._require_page()

        async def _read() -> tuple[bool, str | None]:
            storage = await self._read_storage(page, js, attr)
            return (key in storage), storage.get(key)

        return await self._aexpect_kv(
            kind=kind, key=key, reader=_read, value=value, exists=exists, timeout_s=timeout_s
        )

    async def expect_local_storage(
        self, key: str, *, value: str | None = None, exists: bool = True, timeout_s: float = 0.0
    ) -> AssertionResult:
        return await self._aexpect_storage_key(
            "local_storage", _LOCAL_STORAGE_JS, "local_storage", key, value, exists, timeout_s
        )

    async def expect_session_storage(
        self, key: str, *, value: str | None = None, exists: bool = True, timeout_s: float = 0.0
    ) -> AssertionResult:
        return await self._aexpect_storage_key(
            "session_storage", _SESSION_STORAGE_JS, "session_storage", key, value, exists, timeout_s
        )

    async def wait_until(
        self,
        predicate: Callable[[], Any],
        *,
        timeout_s: float = 5.0,
        interval_s: float = 0.05,
        description: str = "condition",
    ) -> Any:
        deadline, sleep_step, last_exc = (
            time.monotonic() + max(0.0, float(timeout_s)),
            max(0.005, float(interval_s)),
            None,
        )
        while True:
            try:
                if result := await _maybe_await(predicate()):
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

    # ------------------------------------------------------------------
    # Deprecated v2.x assert_* aliases (kept for v3.x semver compat)
    # ------------------------------------------------------------------

    def assert_no_5xx(self) -> AssertionResult:
        _warn_deprecated("assert_no_5xx", "expect_no_5xx")
        return self.expect_no_5xx()

    def assert_no_console_errors(self) -> AssertionResult:
        _warn_deprecated("assert_no_console_errors", "expect_no_console_errors")
        return self.expect_no_console_errors()

    def assert_no_page_errors(self) -> AssertionResult:
        _warn_deprecated("assert_no_page_errors", "expect_no_page_errors")
        return self.expect_no_page_errors()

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
        _warn_deprecated("assert_network_called", "expect_network_called")
        return self.expect_network_called(**_fwd(locals()))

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
        _warn_deprecated("assert_api", "expect_api")
        return self.expect_api(**_fwd(locals()))

    async def assert_url(
        self, expected: str, *, contains: bool = False, timeout_s: float = 0.0
    ) -> AssertionResult:
        _warn_deprecated("assert_url", "expect_url")
        return await self.expect_url(expected, exact=not contains, timeout_s=timeout_s)

    async def assert_title(
        self, expected: str, *, contains: bool = False, timeout_s: float = 0.0
    ) -> AssertionResult:
        _warn_deprecated("assert_title", "expect_title")
        return await self.expect_title(expected, exact=not contains, timeout_s=timeout_s)

    async def assert_text_visible(self, text: str, *, timeout_s: float = 0.0) -> AssertionResult:
        _warn_deprecated("assert_text_visible", "expect_text")
        return await self.expect_text(text, present=True, timeout_s=timeout_s)

    async def assert_selector_visible(
        self, selector: str, *, timeout_s: float = 0.0
    ) -> AssertionResult:
        _warn_deprecated("assert_selector_visible", "expect_selector_visible")
        return await self.expect_selector_visible(selector, timeout_s=timeout_s)

    async def assert_cookie(
        self, name: str, *, value: str | None = None, timeout_s: float = 0.0
    ) -> AssertionResult:
        _warn_deprecated("assert_cookie", "expect_cookie")
        return await self.expect_cookie(name, value=value, exists=True, timeout_s=timeout_s)

    async def assert_local_storage(
        self, key: str, *, value: str | None = None, timeout_s: float = 0.0
    ) -> AssertionResult:
        _warn_deprecated("assert_local_storage", "expect_local_storage")
        return await self.expect_local_storage(key, value=value, exists=True, timeout_s=timeout_s)

    async def assert_session_storage(
        self, key: str, *, value: str | None = None, timeout_s: float = 0.0
    ) -> AssertionResult:
        _warn_deprecated("assert_session_storage", "expect_session_storage")
        return await self.expect_session_storage(key, value=value, exists=True, timeout_s=timeout_s)


__all__ = [
    "AsyncAssertionHarness",
    "AsyncNetworkChaosController",
]
