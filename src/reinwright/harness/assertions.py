"""Deterministic Human Assertion Harness for Reinwright ("AI Drives, Human Judges").

Observes the real browser runtime via :class:`BrowserDriver`, records every AI step
and typed extraction through :class:`HarnessHook`, exposes deterministic browser-state
assertions and declarative network contracts, and enforces Zero-Trust verification.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from typing import Any

from reinwright.exceptions import (
    InvariantViolationError,
    NetworkContractError,
    ReinwrightError,
    ZeroTrustViolationError,
)
from reinwright.harness.evaluator import RegisteredNetworkRule, ZeroTrustEvaluator
from reinwright.protocols import BrowserDriver
from reinwright.types import (
    AssertionResult,
    ExtractionRecord,
    GoalResult,
    InvariantConfig,
    NetworkExpectation,
    NetworkRecord,
    StepRecord,
    TestEvidence,
    TestStatus,
    VerificationReport,
    utc_now,
)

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
        f"Zero-Trust verification failed for {test_name!r} "
        f"({len(report.all_failures)} failure(s)):"
    ]
    for item in report.all_failures:
        lines.append(f"  - {item}")
    return "\n".join(lines)


class AssertionHarness:
    """Deterministic human oracle and runtime observer for Reinwright tests.

    Implements :class:`reinwright.protocols.HarnessHook` so :class:`AIDriver`
    reports every goal, driving step, and typed extraction directly to the harness.
    """

    def __init__(
        self,
        driver: BrowserDriver | None = None,
        *,
        test_name: str = "unnamed_test",
        invariants: InvariantConfig | None = None,
    ) -> None:
        self._driver = driver
        self.test_name = test_name
        self._started_at = utc_now()
        self._invariants = (invariants or InvariantConfig()).model_copy(deep=True)
        self._ignore_http_urls: list[str] = []
        self._ignore_console_patterns: list[str] = []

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

        self._evaluator = ZeroTrustEvaluator()
        self._last_report: VerificationReport | None = None

        if self._driver is not None:
            self._driver.attach_observer(
                on_network=self.record_network,
                on_console_error=self.record_console_error,
                on_page_error=self.record_page_error,
            )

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
        ignore_http_urls: Sequence[str] | None = None,
        ignore_console_patterns: Sequence[str] | None = None,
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

        if updates:
            self._invariants = self._invariants.model_copy(update=updates)

        if ignore_http_urls is not None:
            self._ignore_http_urls = list(ignore_http_urls)
        if ignore_console_patterns is not None:
            self._ignore_console_patterns = list(ignore_console_patterns)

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
        self._network_expectations.append(expectation)
        self._network_rules.append(rule)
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
        return self._invariants

    @property
    def network_records(self) -> list[NetworkRecord]:
        """Return all captured network records."""
        return list(self._network_records)

    @property
    def network_expectations(self) -> list[NetworkExpectation]:
        """Return all registered serializable network expectations."""
        return list(self._network_expectations)

    @property
    def console_errors(self) -> list[str]:
        """Return all recorded browser console errors."""
        return list(self._console_errors)

    @property
    def page_errors(self) -> list[str]:
        """Return all recorded uncaught page errors."""
        return list(self._page_errors)

    @property
    def goals(self) -> list[str]:
        """Return all AI goals started during this test."""
        return list(self._goals)

    @property
    def steps(self) -> list[StepRecord]:
        """Return all AI driving steps recorded during this test."""
        return list(self._steps)

    @property
    def extractions(self) -> list[ExtractionRecord]:
        """Return all typed ``ai.read()`` extraction records."""
        return list(self._extractions)

    @property
    def assertions(self) -> list[AssertionResult]:
        """Return all recorded deterministic human assertions."""
        return list(self._assertions)

    # ------------------------------------------------------------------
    # Deterministic browser state & custom human assertions
    # ------------------------------------------------------------------

    def expect_url(
        self,
        pattern: str,
        *,
        regex: bool = False,
        name: str | None = None,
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
        return self.record_assertion(
            label,
            passed=passed,
            message=message,
            expected=pattern,
            actual=actual_url,
            category="state",
        )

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

    def record_network(self, record: NetworkRecord) -> None:
        """Record a captured HTTP request/response observed from the browser."""
        self._network_records.append(record)

    def record_console_error(self, message: str) -> None:
        """Record a ``console.error`` message observed from the browser."""
        self._console_errors.append(message)

    def record_page_error(self, message: str) -> None:
        """Record an uncaught JavaScript exception observed from the browser."""
        self._page_errors.append(message)

    def on_goal_start(self, goal: str) -> None:
        """HarnessHook callback invoked when ``ai.achieve(goal)`` starts."""
        self._goals.append(goal)

    def on_step_complete(self, step: StepRecord) -> None:
        """HarnessHook callback invoked after each AI driving step."""
        self._steps.append(step)

    def on_goal_end(self, result: GoalResult) -> None:
        """HarnessHook callback invoked when ``ai.achieve(goal)`` finishes."""
        self._goal_results.append(result)

    def on_extraction(self, record: ExtractionRecord) -> None:
        """HarnessHook callback invoked after each ``ai.read(...)`` extraction."""
        self._extractions.append(record)

    # ------------------------------------------------------------------
    # Verdict & Evidence construction
    # ------------------------------------------------------------------

    def evaluate(self) -> VerificationReport:
        """Deterministically evaluate all invariants, network contracts, and assertions."""
        report = self._evaluator.evaluate(
            invariants=self._invariants,
            network_records=self._network_records,
            network_rules=self._network_rules,
            console_errors=self._console_errors,
            page_errors=self._page_errors,
            steps=self._steps,
            assertions=self._assertions,
            ignore_http_urls=self._ignore_http_urls,
            ignore_console_patterns=self._ignore_console_patterns,
        )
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

        if has_invariants and not failed_network and not failed_assertions:
            raise InvariantViolationError(
                message,
                violations=list(report.invariant_violations),
                report=report,
            )
        if failed_network and not has_invariants and not failed_assertions:
            raise NetworkContractError(
                message,
                failed_results=failed_network,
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

        return TestEvidence(
            test_name=self.test_name,
            status=resolved_status,
            started_at=self._started_at,
            finished_at=finished_at,
            duration_ms=duration_ms,
            goals=list(self._goals),
            steps=list(self._steps),
            extractions=list(self._extractions),
            network=list(self._network_records),
            console_errors=list(self._console_errors),
            page_errors=list(self._page_errors),
            invariants=self._invariants.model_copy(deep=True),
            network_expectations=list(self._network_expectations),
            verification=report,
            error_message=resolved_error,
            metadata=dict(metadata) if metadata else {},
        )


# Convenience alias
Harness = AssertionHarness
