"""Deterministic browser-state and backend-state (SQL, webhook) oracles subsystem."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from reinwright.exceptions import ZeroTrustViolationError
from reinwright.redaction import (
    REDACTED,
    is_sensitive_header_name,
    is_sensitive_key,
    redact_inline_secrets,
    redact_url,
)
from reinwright.types import AssertionResult


def _redact_storage_value(key: str, value: Any) -> Any:
    if value is None:
        return None
    if is_sensitive_key(key) or is_sensitive_header_name(key):
        return REDACTED
    return redact_inline_secrets(str(value)) if isinstance(value, str) else value

if TYPE_CHECKING:
    from reinwright.harness.assertions import AssertionHarness
    from reinwright.harness.oracles import WebhookCall, WebhookCaptureServer


class OraclesSubsystem:
    """Lazily-instantiated browser & backend state oracles subsystem."""

    def __init__(self, harness: AssertionHarness) -> None:
        self._harness = harness

    def expect_url(
        self,
        pattern: str,
        *,
        regex: bool = False,
        name: str | None = None,
        fail_fast: bool = False,
    ) -> AssertionResult:
        """Assert that the current browser URL contains or matches *pattern*."""
        actual_url = self._harness.current_url
        passed = bool(re.search(pattern, actual_url)) if regex else pattern in actual_url
        safe_pattern = redact_inline_secrets(redact_url(pattern))
        safe_actual = redact_inline_secrets(redact_url(actual_url))
        label = redact_inline_secrets(name) if name is not None else f"url matches {safe_pattern!r}"
        message = (
            f"URL {safe_actual!r} matched {safe_pattern!r}."
            if passed
            else f"Expected URL to match {safe_pattern!r} (regex={regex}), got {safe_actual!r}."
        )
        result = self._harness.record_assertion(
            label,
            passed=passed,
            message=message,
            expected=safe_pattern,
            actual=safe_actual,
            category="state",
        )
        if fail_fast and not result.passed:
            report = self._harness.evaluate()
            raise ZeroTrustViolationError(
                self._harness._format_failure_report(report),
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
        actual_title = self._harness.title
        passed = actual_title == expected if exact else expected in actual_title
        label = name or f"title matches {expected!r}"
        message = (
            f"Title {actual_title!r} matched {expected!r}."
            if passed
            else f"Expected title to match {expected!r} (exact={exact}), got {actual_title!r}."
        )
        return self._harness.record_assertion(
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
        matched = self._harness.get_cookie(name)
        raw_actual = None if matched is None else matched.get("value")
        safe_actual = _redact_storage_value(name, raw_actual)
        if not exists:
            passed = matched is None
            expected_desc: Any = {"name": name, "exists": False}
            actual_desc: Any = safe_actual
            message = (
                f"Cookie {name!r} is absent."
                if passed
                else f"Expected cookie {name!r} to be absent, found value {safe_actual!r}."
            )
        elif value is None:
            passed = matched is not None
            expected_desc = {"name": name, "exists": True}
            actual_desc = safe_actual
            message = (
                f"Cookie {name!r} is present."
                if passed
                else f"Expected cookie {name!r} to exist, but it was not found."
            )
        else:
            passed = matched is not None and raw_actual == value
            safe_expected = _redact_storage_value(name, value)
            expected_desc = safe_expected
            actual_desc = safe_actual
            message = (
                f"Cookie {name!r} equals {safe_expected!r}."
                if passed
                else f"Expected cookie {name!r} == {safe_expected!r}, got {safe_actual!r}."
            )

        return self._harness.record_assertion(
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
        storage = self._harness.local_storage
        present = key in storage
        actual_val = storage.get(key)
        safe_actual = _redact_storage_value(key, actual_val)

        if not exists:
            passed = not present
            expected_desc: Any = {"key": key, "exists": False}
            message = (
                f"localStorage[{key!r}] is absent."
                if passed
                else f"Expected localStorage[{key!r}] to be absent, found {safe_actual!r}."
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
            safe_expected = _redact_storage_value(key, value)
            expected_desc = safe_expected
            message = (
                f"localStorage[{key!r}] equals {safe_expected!r}."
                if passed
                else f"Expected localStorage[{key!r}] == {safe_expected!r}, got {safe_actual!r}."
            )

        return self._harness.record_assertion(
            f"local_storage:{key}",
            passed=passed,
            message=message,
            expected=expected_desc,
            actual=safe_actual,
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
        body = self._harness.page_text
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
        return self._harness.record_assertion(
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
        rollback_on_retry: bool | None = False,
    ) -> AssertionResult:
        """Execute a deterministic parameterized SQL backend oracle and record its verdict."""
        from reinwright.harness.oracles import SQLOracle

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
        return self._harness.record_assertion_result(result)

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
        from reinwright.harness.oracles import WebhookCaptureServer

        return WebhookCaptureServer(
            host=host,
            port=port,
            response_status=response_status,
            response_body=response_body,
            on_assertion=self._harness.record_assertion_result,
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
        from reinwright.harness.oracles import expect_webhook as _expect_webhook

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
        return self._harness.record_assertion_result(result)


__all__ = ["OraclesSubsystem"]
