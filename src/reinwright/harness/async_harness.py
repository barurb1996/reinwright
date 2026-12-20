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
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal

from reinwright.exceptions import (
    InvariantViolationError,
    NetworkContractError,
    ReinwrightError,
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
)
from reinwright.types import (
    A11yImpact,
    A11yReport,
    AssertionResult,
    InvariantConfig,
    InvariantViolation,
    NetworkRecord,
    TestEvidence,
    TestStatus,
    VerificationReport,
    WebSocketMessageRecord,
)

if TYPE_CHECKING:
    from reinwright.api.assertions import APIResponse
    from reinwright.api.async_client import AsyncReinwrightAPIClient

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
        self._attached_api_clients: list[Any] = []
        self._last_async_report: VerificationReport | None = None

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
    def page(self) -> Any | None:
        """Currently attached async Playwright ``Page``, if any."""
        return self._page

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
        """Synchronously detach bridges and API observers without closing user resources."""
        if self._async_bridge is not None:
            with contextlib.suppress(Exception):
                self._async_bridge.detach()
            self._async_bridge = None
        self._detach_api_clients()

    async def __aenter__(self) -> AsyncAssertionHarness:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> Literal[False]:
        try:
            if self._async_bridge is not None:
                with contextlib.suppress(Exception):
                    await self._async_bridge.adrain()
            if exc_type is None:
                await self.afinalize()
        finally:
            if self._async_bridge is not None:
                with contextlib.suppress(Exception):
                    await self._async_bridge.aclose()
                self._async_bridge = None
            self._detach_api_clients()
        return False

    async def audit_a11y(
        self,
        *,
        min_impact: A11yImpact | None = None,
        engine: Literal["axe", "minimal"] = "axe",
        tags: Sequence[str] | None = None,
        context: str | list[Any] | dict[str, Any] | None = None,
        options: Mapping[str, Any] | None = None,
        include_frames: bool = True,
    ) -> A11yReport:
        """Run a deterministic async WCAG accessibility audit on the attached async page."""
        from reinwright.audits.a11y import (
            A11Y_AUDIT_JS,
            _build_axe_options,
            _dedupe_raw_findings,
            _extract_findings_from_payload,
            evaluate_a11y_findings,
            evaluate_axe_results,
        )

        if engine not in ("axe", "minimal"):
            raise ValueError(f"Unsupported a11y engine {engine!r}; expected 'axe' or 'minimal'.")

        page = self._require_page()
        resolved_impact = (
            min_impact if min_impact is not None else self._sync.invariant_config.a11y_min_impact
        )
        page_url = await self._read_page_url(page)

        if engine == "axe":
            try:
                from axe_playwright_python.async_playwright import Axe as AsyncAxe
            except ImportError as exc:
                raise ImportError(
                    "axe-core accessibility audits require the optional 'axe-playwright-python' "
                    'package. Install it with: pip install "reinwright[a11y]" '
                    '(or pass engine="minimal").'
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
            axe_options = _build_axe_options(tags=tags, options=options)
            axe_results = await axe.run(page, context=context, options=axe_options)
            report = evaluate_axe_results(axe_results, min_impact=resolved_impact)
            if not report.url and page_url:
                report = report.model_copy(update={"url": page_url})
        else:
            eval_fn = getattr(page, "evaluate", None)
            if not callable(eval_fn):
                raise ReinwrightError(
                    "Attached async page does not expose `.evaluate(...)` for a11y audit."
                )
            raw_result = await _maybe_await(eval_fn(A11Y_AUDIT_JS))
            url, combined = _extract_findings_from_payload(raw_result)
            if include_frames:
                frames = getattr(page, "frames", None)
                main_frame = getattr(page, "main_frame", None)
                if isinstance(frames, Sequence):
                    for idx, frame in enumerate(frames):
                        if main_frame is not None and frame is main_frame:
                            continue
                        frame_eval = getattr(frame, "evaluate", None)
                        if not callable(frame_eval):
                            continue
                        with contextlib.suppress(Exception):
                            raw_frame = await _maybe_await(frame_eval(A11Y_AUDIT_JS))
                            frame_name = getattr(frame, "name", "") or f"frame-{idx}"
                            _, extra = _extract_findings_from_payload(
                                raw_frame,
                                frame_prefix=f"iframe[{frame_name}] >>>",
                            )
                            combined.extend(extra)
            report = evaluate_a11y_findings(
                _dedupe_raw_findings(combined),
                url=url or page_url,
                min_impact=resolved_impact,
            )

        with self._sync._lock:
            self._sync._a11y_reports.append(report)
        return report

    async def aevaluate(self) -> VerificationReport:
        """Drain pending async bridge tasks, inspect async page state, and evaluate invariants."""
        if self._async_bridge is not None:
            with contextlib.suppress(Exception):
                await self._async_bridge.adrain()

        active_page = self._page or (
            self._async_bridge.page if self._async_bridge is not None else None
        )
        if active_page is None:
            return self._sync.evaluate()

        invariants = self._sync.invariant_config
        probe_violations: list[InvariantViolation] = []

        with self._sync._lock:
            should_auto_a11y = (
                invariants.no_a11y_violations
                and not self._sync._a11y_reports
                and not self._sync._mobile_a11y_reports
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

        report = self._sync._evaluate_with_browser_state(
            current_url=current_url,
            cookies=cookies,
            local_storage=local_storage,
            session_storage=session_storage,
            extra_probe_violations=probe_violations,
        )
        self._last_async_report = report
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
    # Deterministic runtime & API assertions
    # ------------------------------------------------------------------

    def assert_no_5xx(self) -> AssertionResult:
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

    def assert_no_console_errors(self) -> AssertionResult:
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

    def assert_no_page_errors(self) -> AssertionResult:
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

    # ------------------------------------------------------------------
    # Native async DOM / page assertions (with deterministic polling)
    # ------------------------------------------------------------------

    def _require_page(self) -> Any:
        if self._page is None:
            raise ReinwrightError(
                "AsyncAssertionHarness has no attached async page; call attach_async_page(page) first."
            )
        return self._page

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

    async def assert_url(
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
        msg = (
            f"URL {actual!r} matched {expected!r}."
            if passed
            else f"Expected URL {'containing' if contains else 'equal to'} {expected!r}, got {actual!r}."
        )
        return self._record_and_raise_if_failed(
            name=f"url:{expected}",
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

    async def assert_text_visible(
        self,
        text: str,
        *,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Assert that *text* is visible in the attached async page body."""
        page = self._require_page()

        async def _check() -> tuple[bool, str]:
            body = await self._read_page_text(page)
            return text in body, body

        passed, body = await self._poll(_check, timeout_s=timeout_s)
        msg = (
            f"Found visible text {text!r} on page."
            if passed
            else f"Expected visible text {text!r} was not found on page."
        )
        return self._record_and_raise_if_failed(
            name=f"text_visible:{text}",
            passed=passed,
            message=msg,
            expected=text,
            actual=body[:200],
        )

    async def assert_selector_visible(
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

    async def assert_cookie(
        self,
        name: str,
        *,
        value: str | None = None,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Assert presence (and optional exact value) of browser cookie *name*."""
        page = self._require_page()

        async def _check() -> tuple[bool, str | None]:
            cookies = await self._read_cookies(page)
            matched = next((c for c in cookies if c.get("name") == name), None)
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
        if value is None:
            msg = (
                f"Cookie {name!r} is present."
                if passed
                else f"Expected cookie {name!r} to exist, but it was not found."
            )
            expected_desc: Any = {"name": name, "exists": True}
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

    async def assert_local_storage(
        self,
        key: str,
        *,
        value: str | None = None,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Assert presence (and optional exact value) of ``window.localStorage[key]``."""
        page = self._require_page()

        async def _check() -> tuple[bool, str | None]:
            storage = await self._read_local_storage(page)
            if key not in storage:
                return False, None
            actual_val = storage[key]
            if value is None:
                return True, actual_val
            return actual_val == value, actual_val

        passed, actual_val = await self._poll(_check, timeout_s=timeout_s)
        safe_actual = _redact_storage_value(key, actual_val)
        if value is None:
            msg = (
                f"localStorage[{key!r}] is present."
                if passed
                else f"Expected localStorage[{key!r}] to exist, but it was missing."
            )
            expected_desc: Any = {"key": key, "exists": True}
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

    async def assert_session_storage(
        self,
        key: str,
        *,
        value: str | None = None,
        timeout_s: float = 0.0,
    ) -> AssertionResult:
        """Assert presence (and optional exact value) of ``window.sessionStorage[key]``."""
        page = self._require_page()

        async def _check() -> tuple[bool, str | None]:
            storage = await self._read_session_storage(page)
            if key not in storage:
                return False, None
            actual_val = storage[key]
            if value is None:
                return True, actual_val
            return actual_val == value, actual_val

        passed, actual_val = await self._poll(_check, timeout_s=timeout_s)
        safe_actual = _redact_storage_value(key, actual_val)
        if value is None:
            msg = (
                f"sessionStorage[{key!r}] is present."
                if passed
                else f"Expected sessionStorage[{key!r}] to exist, but it was missing."
            )
            expected_desc: Any = {"key": key, "exists": True}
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
                detail = f" (last error: {type(last_exc).__name__}: {last_exc})" if last_exc else ""
                raise TimeoutError(
                    f"Timed out after {timeout_s:.2f}s waiting for {description}{detail}."
                )
            await asyncio.sleep(min(sleep_step, remaining))


__all__ = [
    "AsyncAssertionHarness",
]
