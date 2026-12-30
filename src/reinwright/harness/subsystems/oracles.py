"""Deterministic browser-state and backend-state (SQL, webhook) oracles subsystem."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from reinwright.exceptions import (
    InvariantViolationError,
    NetworkContractError,
    ZeroTrustViolationError,
)
from reinwright.redaction import (
    REDACTED,
    is_sensitive_header_name,
    is_sensitive_key,
    redact_inline_secrets,
    redact_url,
)
from reinwright.types import AssertionResult, InvariantViolation


def _redact_storage_value(key: str, value: Any) -> Any:
    if value is None:
        return None
    if is_sensitive_key(key) or is_sensitive_header_name(key):
        return REDACTED
    return redact_inline_secrets(str(value)) if isinstance(value, str) else value


def _eval_text_verdict(
    text: str, body: str, *, present: bool, name: str | None
) -> tuple[bool, str, str, Any]:
    found = text in body
    passed = found if present else not found
    safe_text = redact_inline_secrets(text)
    label = (
        redact_inline_secrets(name)
        if name is not None
        else (f"page contains {safe_text!r}" if present else f"page omits {safe_text!r}")
    )
    msgs = {
        (True, True): f"Found expected text {safe_text!r} on page.",
        (True, False): f"Expected text {safe_text!r} was not found in page body.",
        (False, True): f"Confirmed text {safe_text!r} is absent from page.",
        (False, False): f"Forbidden text {safe_text!r} was unexpectedly found on page.",
    }
    return passed, label, msgs[(present, passed)], {"text": safe_text, "present": present}


def _eval_match_verdict(
    kind: str,
    pattern: str,
    actual: str,
    *,
    regex: bool = False,
    exact: bool = False,
    contains: bool | None = None,
    name: str | None = None,
) -> tuple[bool, str, str, str, str]:
    use_exact = (not contains) if contains is not None else exact
    passed = (
        bool(re.search(pattern, actual))
        if regex
        else ((actual == pattern) if use_exact else (pattern in actual))
    )
    safe_pat = redact_inline_secrets(redact_url(pattern) if kind == "url" else pattern)
    safe_act = redact_inline_secrets(redact_url(actual) if kind == "url" else actual)
    label = redact_inline_secrets(name) if name is not None else f"{kind}:{safe_pat}"
    mode = "matching regex" if regex else ("equal to" if use_exact else "containing")
    msg = (
        f"{kind.upper() if kind == 'url' else kind.title()} {safe_act!r} matched {safe_pat!r}."
        if passed
        else f"Expected {kind} {mode} {safe_pat!r}, got {safe_act!r}."
    )
    return passed, label, msg, safe_pat, safe_act


def _eval_kv_verdict(
    *,
    kind: str,
    key: str,
    present: bool,
    raw_actual: Any,
    value: str | None,
    exists: bool,
) -> tuple[bool, str, Any, Any]:
    safe_actual = _redact_storage_value(key, raw_actual)
    prefix = {
        "cookie": f"Cookie {key!r}",
        "local_storage": f"localStorage[{key!r}]",
        "session_storage": f"sessionStorage[{key!r}]",
    }[kind]
    field = "name" if kind == "cookie" else "key"
    if not exists:
        passed, expected = not present, {field: key, "exists": False}
        msg = (
            f"{prefix} is absent."
            if passed
            else f"Expected {prefix} to be absent, found {safe_actual!r}."
        )
    elif value is None:
        passed, expected = present, {field: key, "exists": True}
        msg = (
            f"{prefix} is present."
            if passed
            else f"Expected {prefix} to exist, but it was missing."
        )
    else:
        safe_expected = _redact_storage_value(key, value)
        passed, expected = present and raw_actual == value, safe_expected
        msg = (
            f"{prefix} equals {safe_expected!r}."
            if passed
            else f"Expected {prefix} == {safe_expected!r}, got {safe_actual!r}."
        )
    return passed, msg, expected, safe_actual


if TYPE_CHECKING:
    from reinwright.api.assertions import APIResponse
    from reinwright.harness.assertions import AssertionHarness
    from reinwright.harness.oracles import WebhookCall, WebhookCaptureServer


class OraclesSubsystem:
    """Lazily-instantiated browser & backend state oracles subsystem."""

    def __init__(self, harness: AssertionHarness) -> None:
        self._harness = harness

    def _raise_if_fail_fast(self, result: AssertionResult, fail_fast: bool) -> AssertionResult:
        if fail_fast and not result.passed:
            from reinwright.harness._harness_helpers import _strip_unfired_network_results

            report = _strip_unfired_network_results(self._harness.evaluate())
            raise ZeroTrustViolationError(
                self._harness._format_failure_report(report), report=report
            )
        return result

    def expect_url(
        self,
        pattern: str,
        *,
        regex: bool = False,
        exact: bool = False,
        contains: bool | None = None,
        name: str | None = None,
        fail_fast: bool = False,
    ) -> AssertionResult:
        """Assert that the current browser URL matches *pattern* (substring by default)."""
        passed, label, message, safe_pat, safe_act = _eval_match_verdict(
            "url",
            pattern,
            self._harness.current_url,
            regex=regex,
            exact=exact,
            contains=contains,
            name=name,
        )
        return self._raise_if_fail_fast(
            self._harness.record_assertion(
                label,
                passed=passed,
                message=message,
                expected=safe_pat,
                actual=safe_act,
                category="state",
            ),
            fail_fast,
        )

    def require_url(
        self,
        pattern: str,
        *,
        regex: bool = False,
        exact: bool = False,
        contains: bool | None = None,
        name: str | None = None,
    ) -> AssertionResult:
        """Assert current URL matches *pattern* and raise immediately on failure."""
        return self.expect_url(
            pattern, regex=regex, exact=exact, contains=contains, name=name, fail_fast=True
        )

    def expect_title(
        self,
        expected: str,
        *,
        exact: bool = False,
        contains: bool | None = None,
        name: str | None = None,
        fail_fast: bool = False,
    ) -> AssertionResult:
        """Assert that the current page title matches *expected* (substring by default)."""
        passed, label, message, safe_pat, safe_act = _eval_match_verdict(
            "title", expected, self._harness.title, exact=exact, contains=contains, name=name
        )
        return self._raise_if_fail_fast(
            self._harness.record_assertion(
                label,
                passed=passed,
                message=message,
                expected=safe_pat,
                actual=safe_act,
                category="state",
            ),
            fail_fast,
        )

    def _expect_kv(
        self,
        *,
        kind: str,
        key: str,
        present: bool,
        raw_actual: Any,
        value: str | None,
        exists: bool,
        fail_fast: bool,
    ) -> AssertionResult:
        passed, message, expected_desc, safe_actual = _eval_kv_verdict(
            kind=kind, key=key, present=present, raw_actual=raw_actual, value=value, exists=exists
        )
        return self._raise_if_fail_fast(
            self._harness.record_assertion(
                f"{kind}:{key}",
                passed=passed,
                message=message,
                expected=expected_desc,
                actual=safe_actual,
                category="state",
            ),
            fail_fast,
        )

    def expect_cookie(
        self, name: str, *, value: str | None = None, exists: bool = True, fail_fast: bool = False
    ) -> AssertionResult:
        """Assert presence, absence, or exact value of browser cookie *name*."""
        matched = self._harness.get_cookie(name)
        return self._expect_kv(
            kind="cookie",
            key=name,
            present=matched is not None,
            raw_actual=None if matched is None else matched.get("value"),
            value=value,
            exists=exists,
            fail_fast=fail_fast,
        )

    def expect_local_storage(
        self, key: str, *, value: str | None = None, exists: bool = True, fail_fast: bool = False
    ) -> AssertionResult:
        """Assert presence, absence, or exact value of ``localStorage[key]``."""
        storage = self._harness.local_storage
        return self._expect_kv(
            kind="local_storage",
            key=key,
            present=key in storage,
            raw_actual=storage.get(key),
            value=value,
            exists=exists,
            fail_fast=fail_fast,
        )

    def expect_text(
        self, text: str, *, present: bool = True, name: str | None = None, fail_fast: bool = False
    ) -> AssertionResult:
        """Assert that visible page text contains (or excludes) *text*."""
        passed, label, message, expected_desc = _eval_text_verdict(
            text, self._harness.page_text, present=present, name=name
        )
        return self._raise_if_fail_fast(
            self._harness.record_assertion(
                label,
                passed=passed,
                message=message,
                expected=expected_desc,
                actual={"found": passed if present else not passed},
                category="state",
            ),
            fail_fast,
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
        fail_fast: bool = False,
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
        return self._raise_if_fail_fast(self._harness.record_assertion_result(result), fail_fast)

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
        fail_fast: bool = False,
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
        return self._raise_if_fail_fast(self._harness.record_assertion_result(result), fail_fast)

    def _finish_invariant_check(
        self,
        rule: str,
        items: Sequence[Any],
        ok_msg: str,
        fail_msg: str,
        detail_key: str,
        detail_items: list[str],
    ) -> AssertionResult:
        if not items:
            return self._harness.record_assertion(
                rule, passed=True, message=ok_msg, expected=0, actual=0, category="invariant"
            )
        self._harness.record_assertion(
            rule,
            passed=False,
            message=fail_msg,
            expected=0,
            actual=len(items),
            category="invariant",
        )
        violation = InvariantViolation(
            rule=rule, message=fail_msg, details={"count": len(items), detail_key: detail_items}
        )
        raise InvariantViolationError(
            fail_msg, violations=[violation], report=self._harness.evaluate()
        )

    def _check_no_5xx(self) -> AssertionResult:
        from reinwright.harness.invariants._common import _is_ignored
        from reinwright.harness.invariants.network import _is_expected_error_status

        ignore_urls = self._harness.invariant_config.ignore_http_urls
        with self._harness._lock:
            rules = list(self._harness._network_rules)
        bad = [
            r
            for r in self._harness.network_records
            if not r.is_negative_probe
            and r.status is not None
            and 500 <= r.status <= 599
            and not _is_ignored(r.url, ignore_urls)
            and not _is_expected_error_status(r, rules)
        ]
        bad_urls = [redact_inline_secrets(redact_url(r.url)) for r in bad]
        summary = ", ".join(
            f"{r.method} {u} -> {r.status}" for r, u in zip(bad[:5], bad_urls[:5], strict=True)
        )
        return self._finish_invariant_check(
            "no_5xx",
            bad,
            "No HTTP 5xx responses detected.",
            f"Detected {len(bad)} HTTP 5xx response(s): {summary}",
            "responses",
            [f"{r.method} {u} ({r.status})" for r, u in zip(bad, bad_urls, strict=True)],
        )

    def _check_no_console_errors(self) -> AssertionResult:
        from reinwright.harness.invariants._common import _is_ignored

        ignore = self._harness.invariant_config.ignore_console_patterns
        active = [
            redact_inline_secrets(e)
            for e in self._harness.console_errors
            if not _is_ignored(e, ignore)
        ]
        return self._finish_invariant_check(
            "no_console_errors",
            active,
            "No browser console errors detected.",
            f"Detected {len(active)} browser console error(s): {'; '.join(active[:3])}",
            "errors",
            active,
        )

    def _check_no_page_errors(self) -> AssertionResult:
        errors = [redact_inline_secrets(e) for e in self._harness.page_errors]
        return self._finish_invariant_check(
            "no_page_errors",
            errors,
            "No uncaught page errors detected.",
            f"Detected {len(errors)} uncaught page error(s): {'; '.join(errors[:3])}",
            "errors",
            errors,
        )

    def _check_network_called(
        self,
        url_pattern: str,
        *,
        method: str | None = None,
        status: int | Iterable[int] | None = None,
        status_range: tuple[int, int] | None = None,
        min_calls: int = 1,
        max_calls: int | None = None,
    ) -> AssertionResult:
        from reinwright.harness.invariants._common import matches_pattern

        allowed_statuses: set[int] | None = None
        if status is not None:
            if isinstance(status, bool):
                raise TypeError(f"Expected HTTP status code(s), got bool: {status!r}")
            allowed_statuses = {status} if isinstance(status, int) else {int(c) for c in status}
        matched = [
            rec
            for rec in self._harness.network_records
            if (
                matches_pattern(rec.url, url_pattern)
                or matches_pattern(rec.unredacted_record().url, url_pattern)
            )
            and (method is None or rec.method.upper() == method.upper())
            and (allowed_statuses is None or rec.status in allowed_statuses)
            and (
                status_range is None
                or (rec.status is not None and status_range[0] <= rec.status <= status_range[1])
            )
        ]
        count, passed = (
            len(matched),
            len(matched) >= min_calls and (max_calls is None or len(matched) <= max_calls),
        )
        safe_pattern = redact_inline_secrets(redact_url(url_pattern))
        expected_desc = f"{min_calls}..{max_calls}" if max_calls is not None else f">={min_calls}"
        msg = (
            f"Observed {count} matching request(s) for {safe_pattern!r} (expected {expected_desc})."
            if passed
            else f"Expected {expected_desc} matching request(s) for {safe_pattern!r}, observed {count}."
        )
        result = self._harness.record_assertion(
            f"network_called:{method.upper() + ' ' if method else ''}{safe_pattern}",
            passed=passed,
            message=msg,
            expected=expected_desc,
            actual=count,
            category="network",
        )
        if not passed:
            raise NetworkContractError(
                msg, failed_results=[result], report=self._harness.evaluate()
            )
        return result

    def _check_api(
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
        has_cb, prev_cb = (
            hasattr(response, "_on_assertion"),
            getattr(response, "_on_assertion", None),
        )
        owner = getattr(prev_cb, "__self__", None) if prev_cb is not None else None
        observers = getattr(owner, "_assertion_observers", None)
        already_wired = prev_cb == self._harness.record_assertion_result or (
            isinstance(observers, list) and self._harness.record_assertion_result in observers
        )

        def _chained(res: AssertionResult) -> None:
            if callable(prev_cb):
                prev_cb(res)
            self._harness.record_assertion_result(res)

        if has_cb and not already_wired:
            response._on_assertion = _chained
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
                    for k, v in json_path.items():
                        response.expect_json_path(k, v)
                else:
                    raise TypeError(
                        "json_path must be a str, a (path, expected) tuple, or a {path: expected} mapping."
                    )
            if headers is not None:
                for k, v in headers.items():
                    response.expect_header(k) if v is None else response.expect_header(k, v)
            if max_latency_ms is not None:
                response.expect_latency_under(max_latency_ms)
            if no_graphql_errors:
                response.expect_no_graphql_errors()
        except AssertionError as exc:
            raise ZeroTrustViolationError(
                redact_inline_secrets(str(exc)), report=self._harness.evaluate()
            ) from None
        finally:
            if has_cb and not already_wired:
                response._on_assertion = prev_cb
        return response


__all__ = ["OraclesSubsystem"]
