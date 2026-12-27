"""Stage 1 (P0 Hardening) regression tests for Reinwright Harness & Zero-Trust modules.

Covers:
1. Fail-closed behavior in AssertionHarness.evaluate() when active invariant probes raise.
2. Typed SecurityViolationError routing in AssertionHarness.verify() for expect_auth_matrix()
   and fuzz_openapi().
3. Thread safety (RLock) and _negative_probe_scope() wrapping expect_idempotent().
4. WeakSet driver attachment tracking (eliminating id() reuse after GC + non-weakref fallback).
5. Glob vs regex separation in invariants._common.matches_pattern (no regex fallback on globs).
6. _is_expected_error_status checking both redacted and unredacted URLs.
7. SQLOracle rollback_on_retry auto-default (True for non-sqlite3, False for sqlite3),
   syntax-before-transient error ordering, and
   WebhookCall.verify_hmac algorithm validation.
8. UpstreamMockServer & WebhookCaptureServer HTTP/1.1 hardening (max_body_bytes 413, chunked
   transfer encoding, socket timeout, silent handle_error, no Content-Length on 204/304,
   try...finally stop() cleanup).
"""

from __future__ import annotations

import gc
import hmac
import socket
import sqlite3
import threading
import time
import weakref
from typing import Any

import httpx
import pytest

from reinwright.api.client import ReinwrightAPIClient
from reinwright.exceptions import (
    InvariantViolationError,
    SecurityViolationError,
    ZeroTrustViolationError,
)
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.evaluator import RegisteredNetworkRule
from reinwright.harness.invariants._common import matches_pattern
from reinwright.harness.invariants.network import _is_expected_error_status
from reinwright.harness.oracles import (
    SQLOracle,
    WebhookCall,
    WebhookCaptureServer,
    _is_non_transient_sql_error,
    _matches_pattern,
    expect_sql_row,
)
from reinwright.harness.upstream_mock import UpstreamMockServer
from reinwright.types import AuthMatrixCase, NetworkExpectation, NetworkRecord

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _FailingProbeDriver:
    """Minimal BrowserDriver test double with configurable probe failures."""

    def __init__(
        self,
        *,
        fail_url: Exception | None = None,
        fail_cookies: Exception | None = None,
        fail_local_storage: Exception | None = None,
        fail_a11y: Exception | None = None,
    ) -> None:
        self._fail_url = fail_url
        self._fail_cookies = fail_cookies
        self._fail_local_storage = fail_local_storage
        self._fail_a11y = fail_a11y
        self.attach_calls = 0

    def attach_observer(self, **kwargs: Any) -> None:
        self.attach_calls += 1

    def current_url(self) -> str:
        if self._fail_url is not None:
            raise self._fail_url
        return "https://app.example.test/dashboard"

    def cookies(self) -> list[dict[str, Any]]:
        if self._fail_cookies is not None:
            raise self._fail_cookies
        return []

    def local_storage(self) -> dict[str, str]:
        if self._fail_local_storage is not None:
            raise self._fail_local_storage
        return {}

    def evaluate(self, script: str, *args: Any) -> Any:
        if self._fail_a11y is not None:
            raise self._fail_a11y
        return {"url": "https://app.example.test/dashboard", "findings": []}


def _recv_http_response(sock: socket.socket) -> bytes:
    chunks: list[bytes] = []
    while True:
        try:
            data = sock.recv(4096)
        except TimeoutError:
            break
        if not data:
            break
        chunks.append(data)
    return b"".join(chunks)


# ---------------------------------------------------------------------------
# 1. Fail-closed in AssertionHarness.evaluate()
# ---------------------------------------------------------------------------


class TestFailClosedEvaluate:
    def test_audit_a11y_exception_records_violation_when_no_a11y_active(self) -> None:
        driver = _FailingProbeDriver(fail_a11y=RuntimeError("browser crashed during a11y"))
        harness = AssertionHarness(driver, test_name="fail_closed_a11y")  # type: ignore[arg-type]
        harness.invariants(no_a11y_violations=True)

        report = harness.evaluate()
        assert report.passed is False
        a11y_violations = [
            v for v in report.invariant_violations if v.rule == "no_a11y_violations"
        ]
        assert len(a11y_violations) == 1
        assert "RuntimeError" in a11y_violations[0].message
        assert "browser crashed during a11y" in a11y_violations[0].message

        # Re-evaluating does not duplicate violations
        report2 = harness.evaluate()
        assert (
            len([v for v in report2.invariant_violations if v.rule == "no_a11y_violations"]) == 1
        )

        with pytest.raises(InvariantViolationError):
            harness.verify()

    def test_current_url_exception_fails_closed_when_https_only_active(self) -> None:
        driver = _FailingProbeDriver(fail_url=RuntimeError("target page closed"))
        harness = AssertionHarness(driver, test_name="fail_closed_https")  # type: ignore[arg-type]
        harness.invariants(https_only=True)

        report = harness.evaluate()
        assert report.passed is False
        https_violations = [v for v in report.invariant_violations if v.rule == "https_only"]
        assert len(https_violations) == 1
        assert "target page closed" in https_violations[0].message

    def test_cookies_exception_fails_closed_when_secure_cookies_active(self) -> None:
        driver = _FailingProbeDriver(fail_cookies=RuntimeError("context destroyed"))
        harness = AssertionHarness(driver, test_name="fail_closed_cookies")  # type: ignore[arg-type]
        harness.invariants(secure_cookies=True)

        report = harness.evaluate()
        assert report.passed is False
        cookie_violations = [
            v for v in report.invariant_violations if v.rule == "secure_cookies"
        ]
        assert len(cookie_violations) == 1
        assert "context destroyed" in cookie_violations[0].message

    def test_local_storage_exception_fails_closed_and_redacts_secrets_when_active(self) -> None:
        raw_secret = "sk-proj-abc1234567890SECRETKEY"
        driver = _FailingProbeDriver(
            fail_local_storage=RuntimeError(f"SecurityError reading storage {raw_secret}")
        )
        harness = AssertionHarness(driver, test_name="fail_closed_ls")  # type: ignore[arg-type]
        harness.invariants(no_secret_leaks=True)

        report = harness.evaluate()
        assert report.passed is False
        secret_violations = [
            v for v in report.invariant_violations if v.rule == "no_secret_leaks"
        ]
        assert len(secret_violations) == 1
        assert "local_storage" in secret_violations[0].message
        assert raw_secret not in secret_violations[0].message
        assert raw_secret not in report.model_dump_json()

    def test_probe_exceptions_ignored_when_corresponding_invariants_inactive(self) -> None:
        driver = _FailingProbeDriver(
            fail_url=RuntimeError("url error"),
            fail_cookies=RuntimeError("cookies error"),
            fail_local_storage=RuntimeError("ls error"),
            fail_a11y=RuntimeError("a11y error"),
        )
        harness = AssertionHarness(driver, test_name="inactive_invariants")  # type: ignore[arg-type]
        harness.invariants(
            no_a11y_violations=False,
            https_only=False,
            secure_cookies=False,
            no_secret_leaks=False,
        )

        report = harness.verify()
        assert report.passed is True
        assert report.invariant_violations == []


# ---------------------------------------------------------------------------
# 2. Exception routing in AssertionHarness.verify()
# ---------------------------------------------------------------------------


class TestVerifySecurityExceptionRouting:
    def test_failed_expect_auth_matrix_raises_security_violation_error(self) -> None:
        def _bola_handler(request: httpx.Request) -> httpx.Response:
            # Vulnerable BOLA endpoint: returns 200 to user_b as well
            return httpx.Response(200, json={"order_id": 1, "owner": "user_a"})

        harness = AssertionHarness(test_name="bola_verify_routing")
        harness.invariants(no_4xx=True, no_5xx=True)
        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(_bola_handler),
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        ) as client:
            auth_rep = harness.expect_auth_matrix(
                client,
                roles={
                    "user_a": {"Authorization": "Bearer tok-a"},
                    "user_b": {"Authorization": "Bearer tok-b"},
                },
                cases=[
                    AuthMatrixCase(
                        name="get_order_1",
                        method="GET",
                        path="/orders/1",
                        expected_statuses={"user_a": {200}, "user_b": {403}},
                    )
                ],
            )
            assert auth_rep.passed is False

        with pytest.raises(SecurityViolationError) as exc_info:
            harness.verify()
        assert exc_info.value.report is not None
        assert len(exc_info.value.findings) >= 1
        assert exc_info.value.findings[0].rule_id == "bola-idor-access-violation"

    def test_failed_fuzz_openapi_raises_security_violation_error(self) -> None:
        spec = {
            "openapi": "3.0.3",
            "paths": {
                "/items": {
                    "post": {
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["name"],
                                        "properties": {"name": {"type": "string"}},
                                    }
                                }
                            },
                        },
                        "responses": {"200": {"description": "OK"}},
                    }
                }
            },
        }

        def _crash_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                500,
                text='Traceback (most recent call last):\n  File "/app.py", line 1\nValueError: boom',
            )

        harness = AssertionHarness(test_name="fuzz_verify_routing")
        harness.invariants(no_5xx=True, no_secret_leaks=True)
        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(_crash_handler),
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        ) as client:
            fuzz_rep = harness.fuzz_openapi(client, spec, seed=42, max_cases_per_endpoint=3)
            assert fuzz_rep.passed is False

        with pytest.raises(SecurityViolationError) as exc_info:
            harness.verify()
        assert exc_info.value.report is not None
        assert len(exc_info.value.findings) >= 1

    def test_mixed_security_and_custom_assertion_falls_back_to_zero_trust_error(self) -> None:
        def _bola_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"id": 1})

        harness = AssertionHarness(test_name="mixed_sec_and_custom")
        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(_bola_handler),
            on_record=harness.record_network,
        ) as client:
            harness.expect_auth_matrix(
                client,
                roles={"user_b": {"Authorization": "Bearer tok-b"}},
                cases=[
                    AuthMatrixCase(
                        method="GET",
                        path="/orders/1",
                        expected_statuses={"user_b": {403}},
                    )
                ],
            )
        harness.check("non_security_check", False, "business rule failed")

        with pytest.raises(ZeroTrustViolationError) as exc_info:
            harness.verify()
        assert type(exc_info.value) is ZeroTrustViolationError


# ---------------------------------------------------------------------------
# 3. Thread safety & _negative_probe_scope() in expect_idempotent()
# ---------------------------------------------------------------------------


class TestThreadSafetyAndNegativeProbeScope:
    def test_harness_uses_rlock_and_handles_concurrent_recording_and_evaluation(self) -> None:
        harness = AssertionHarness(test_name="thread_safe_harness")
        assert isinstance(harness._lock, type(threading.RLock()))

        errors: list[BaseException] = []
        per_thread = 40
        num_threads = 6

        def _worker(tid: int) -> None:
            try:
                for i in range(per_thread):
                    if i % 2 == 0:
                        with harness._negative_probe_scope():
                            harness.record_network(
                                NetworkRecord(
                                    method="POST",
                                    url=f"https://api.test/t{tid}/probe/{i}",
                                    status=409,
                                )
                            )
                    else:
                        harness.record_network(
                            NetworkRecord(
                                method="GET",
                                url=f"https://api.test/t{tid}/ok/{i}",
                                status=200,
                            )
                        )
                    harness.record_console_error(f"err-{tid}-{i}")
                    harness.record_assertion(f"chk-{tid}-{i}", passed=True)
                    if i % 10 == 0:
                        harness.evaluate()
                        _ = harness.network_records
            except BaseException as exc:  # pragma: no cover - test failure diagnostic
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(t,)) for t in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        assert errors == []
        assert harness._negative_probe_depth == 0
        assert len(harness.network_records) == num_threads * per_thread
        assert len(harness.console_errors) == num_threads * per_thread
        assert len(harness.assertions) == num_threads * per_thread

    def test_expect_idempotent_wrapped_in_negative_probe_scope(self) -> None:
        lock = threading.Lock()
        seen_keys: set[str] = set()

        def _handler(request: httpx.Request) -> httpx.Response:
            key = request.headers.get("idempotency-key", "")
            with lock:
                if key in seen_keys:
                    return httpx.Response(409, json={"error": "duplicate"})
                seen_keys.add(key)
                return httpx.Response(201, json={"id": "pay-1"})

        harness = AssertionHarness(test_name="idempotent_probe_scope")
        harness.invariants(no_4xx=True, no_5xx=True)
        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(_handler),
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        ) as client:
            idem = harness.expect_idempotent(
                client,
                "POST",
                "/payments",
                concurrency=5,
                json_body={"amount": 100},
                idempotency_key="idem-key-1",
                id_json_path="id",
                allowed_statuses={200, 201, 409},
            )
            assert idem.passed is True
            assert 409 in idem.statuses

        assert len(harness.network_records) == 5
        assert all(rec.is_negative_probe is True for rec in harness.network_records)
        assert harness._negative_probe_depth == 0

        # 409 Conflict from expect_idempotent must NOT trip no_4xx!
        report = harness.verify()
        assert report.passed is True
        assert report.invariant_violations == []


# ---------------------------------------------------------------------------
# 4. WeakSet driver attachment tracking
# ---------------------------------------------------------------------------


class TestWeakSetDriverAttachment:
    def test_weakset_evicts_gc_drivers_and_prevents_id_reuse_bug(self) -> None:
        harness = AssertionHarness(test_name="weakset_test")
        assert isinstance(harness._attached_drivers, weakref.WeakSet)
        assert not hasattr(harness, "_attached_driver_ids")

        d1 = _FailingProbeDriver()
        harness.attach_driver(d1)  # type: ignore[arg-type]
        assert d1.attach_calls == 1
        assert len(harness._attached_drivers) == 1

        # Re-attaching the same driver is idempotent
        harness.attach_driver(d1)  # type: ignore[arg-type]
        assert d1.attach_calls == 1

        # Detach by attaching another driver, then drop all refs to d1 and GC
        d2 = _FailingProbeDriver()
        harness.attach_driver(d2)  # type: ignore[arg-type]
        assert d2.attach_calls == 1
        del d1
        gc.collect()
        assert len(harness._attached_drivers) == 1

        # Drop d2 and verify WeakSet empties completely when no strong refs remain
        harness._driver = None
        del d2
        gc.collect()
        assert len(harness._attached_drivers) == 0

        # Newly allocated driver (even if Python reuses memory address) is freshly attached
        d3 = _FailingProbeDriver()
        harness.attach_driver(d3)  # type: ignore[arg-type]
        assert d3.attach_calls == 1

    def test_non_weakrefable_driver_attaches_idempotently(self) -> None:
        class _SlottedDriver:
            __slots__ = ("attach_calls",)

            def __init__(self) -> None:
                self.attach_calls = 0

            def attach_observer(self, **kwargs: Any) -> None:
                self.attach_calls += 1

        driver = _SlottedDriver()
        with pytest.raises(TypeError):
            weakref.ref(driver)

        harness = AssertionHarness(test_name="slotted_driver")
        harness.attach_driver(driver)  # type: ignore[arg-type]
        harness.attach_driver(driver)  # type: ignore[arg-type]
        assert driver.attach_calls == 1


# ---------------------------------------------------------------------------
# 5. Glob vs regex matching in matches_pattern
# ---------------------------------------------------------------------------


class TestMatchesPatternGlobVsRegex:
    def test_glob_patterns_do_not_fall_back_to_regex(self) -> None:
        # Bug fix: "/api/users*" MUST NOT match "/api/user" via regex s*
        assert matches_pattern("/api/user", "/api/users*") is False
        assert matches_pattern("https://app.test/api/user", "/api/users*") is False
        assert matches_pattern("/api/users", "/api/users*") is True
        assert matches_pattern("https://app.test/api/users/42", "/api/users*") is True

        # "?" glob MUST NOT match zero characters via regex s?
        assert matches_pattern("/api/user", "/api/users?") is False
        assert matches_pattern("/api/users1", "/api/users?") is True

        # Character class globs including glob negation [!...]
        assert matches_pattern("/api/v1/orders", "/api/v[12]/orders") is True
        assert matches_pattern("/api/v3/orders", "/api/v[12]/orders") is False
        assert matches_pattern("/api/v2/orders", "/api/v[!1]/orders") is True
        assert matches_pattern("/api/v1/orders", "/api/v[!1]/orders") is False

        # oracles._matches_pattern stays aligned
        assert _matches_pattern("/hooks/order", "/hooks/orders*") is False
        assert _matches_pattern("/hooks/orders/1", "/hooks/orders*") is True

    def test_genuine_regex_patterns_continue_working(self) -> None:
        assert matches_pattern("https://api.example.com/v2/users/42", r"/users/\d+$") is True
        assert matches_pattern("https://api.example.com/v2/users/abc", r"/users/\d+$") is False
        assert matches_pattern("https://app.test/api/orders", r"/api/(orders|items)") is True
        assert matches_pattern("https://app.test/api/users", r"/api/(orders|items)") is False
        assert matches_pattern("ResizeObserver loop limit exceeded", r"ResizeObserver.*") is True
        assert matches_pattern("/api/v2/orders", r"/api/v[^1]/orders") is True
        assert matches_pattern("/api/v1/orders", r"/api/v[^1]/orders") is False


# ---------------------------------------------------------------------------
# 6. _is_expected_error_status checks both redacted and unredacted URLs
# ---------------------------------------------------------------------------


class TestExpectedErrorStatusRedactedUrl:
    def test_matches_both_redacted_and_unredacted_urls(self) -> None:
        rec = NetworkRecord(
            method="GET",
            url="https://api.example.test/v1/auth?token=[REDACTED]",
            status=401,
        ).with_raw_snapshot(url="https://api.example.test/v1/auth?token=super_secret_token_999")

        assert "super_secret_token_999" not in rec.url
        assert "super_secret_token_999" in rec.unredacted_record().url

        rule_unredacted = RegisteredNetworkRule(
            expectation=NetworkExpectation(
                url_pattern="*/v1/auth?token=super_secret_token_999",
                method="GET",
                status=401,
            )
        )
        rule_redacted = RegisteredNetworkRule(
            expectation=NetworkExpectation(
                url_pattern="/v1/auth?token=[REDACTED]",
                method="GET",
                status=401,
            )
        )
        assert _is_expected_error_status(rec, [rule_unredacted]) is True
        assert _is_expected_error_status(rec, [rule_redacted]) is True

        # End-to-end via ReinwrightAPIClient + AssertionHarness with no_4xx=True
        harness = AssertionHarness(test_name="expected_401_redacted_url")
        harness.invariants(no_4xx=True)
        harness.expect_network(
            "*/v1/auth?token=super_secret_token_999",
            method="GET",
            status=401,
        )
        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(lambda req: httpx.Response(401, json={"err": "denied"})),
            on_record=harness.record_network,
        ) as client:
            client.get("/v1/auth?token=super_secret_token_999")

        assert "super_secret_token_999" not in harness.network_records[0].url
        report = harness.verify()
        assert report.passed is True
        assert report.invariant_violations == []


# ---------------------------------------------------------------------------
# 7. SQLOracle rollback_on_retry, error ordering, & WebhookCall.verify_hmac
# ---------------------------------------------------------------------------


class TestSQLOracleAndWebhookHmacHardening:
    def test_sql_oracle_auto_rolls_back_external_dbapi_and_honors_false_override(self) -> None:
        class _Cursor:
            def __init__(self, conn: Any) -> None:
                self._conn = conn
                self.description = [("status",)]

            def execute(self, query: str, *args: Any) -> None:
                self._conn.attempts += 1

            def fetchall(self) -> list[tuple[Any, ...]]:
                if self._conn.attempts >= 2:
                    return [("ready",)]
                return [("pending",)]

            def close(self) -> None:
                return None

        class _TxConn:
            def __init__(self) -> None:
                self.attempts = 0
                self.rollbacks = 0

            def cursor(self) -> _Cursor:
                return _Cursor(self)

            def rollback(self) -> None:
                self.rollbacks += 1

        # Default rollback_on_retry=False preserves caller transactions (zero implicit rollbacks)
        conn_default = _TxConn()
        res_default = SQLOracle.expect_row(
            conn_default,
            "SELECT status FROM jobs",
            expected={"status": "ready"},
            timeout_s=1.0,
            poll_interval_ms=10,
        )
        assert res_default.passed is True
        assert conn_default.attempts >= 2
        assert conn_default.rollbacks == 0

        # Explicit rollback_on_retry=True enables rollback for external DB-API connections
        conn_opt_in = _TxConn()
        res_opt_in = SQLOracle.expect_row(
            conn_opt_in,
            "SELECT status FROM jobs",
            expected={"status": "ready"},
            timeout_s=1.0,
            poll_interval_ms=10,
            rollback_on_retry=True,
        )
        assert res_opt_in.passed is True
        assert conn_opt_in.attempts >= 2
        assert conn_opt_in.rollbacks >= 1

    def test_sql_oracle_rolls_back_when_rollback_on_retry_opted_in(self) -> None:
        class _Cursor:
            def __init__(self, conn: Any) -> None:
                self._conn = conn
                self.description = [("status",)]

            def execute(self, query: str, *args: Any) -> None:
                if self._conn.aborted:
                    raise RuntimeError("current transaction is aborted")
                self._conn.attempts += 1
                if self._conn.attempts == 1:
                    self._conn.aborted = True
                    raise sqlite3.OperationalError("no such table: jobs")

            def fetchall(self) -> list[tuple[Any, ...]]:
                return [("done",)]

            def close(self) -> None:
                return None

        class _PGConn:
            def __init__(self) -> None:
                self.attempts = 0
                self.rollbacks = 0
                self.aborted = False

            def cursor(self) -> _Cursor:
                return _Cursor(self)

            def rollback(self) -> None:
                self.rollbacks += 1
                self.aborted = False

        pg1 = _PGConn()
        res1 = expect_sql_row(
            pg1,
            "SELECT status FROM jobs",
            expected={"status": "done"},
            timeout_s=1.0,
            poll_interval_ms=10,
            rollback_on_retry=True,
        )
        assert res1.passed is True
        assert pg1.rollbacks >= 1

        pg2 = _PGConn()
        harness = AssertionHarness(test_name="sql_rollback_opt_in")
        res2 = harness.expect_sql_row(
            pg2,
            "SELECT status FROM jobs",
            expected={"status": "done"},
            timeout_s=1.0,
            poll_interval_ms=10,
            rollback_on_retry=True,
        )
        assert res2.passed is True
        assert pg2.rollbacks >= 1

    def test_sql_syntax_error_containing_transient_keyword_fails_fast(self) -> None:
        # Direct classifier checks
        assert (
            _is_non_transient_sql_error(sqlite3.OperationalError('near "busy": syntax error'))
            is True
        )
        assert (
            _is_non_transient_sql_error(
                sqlite3.ProgrammingError('syntax error at or near "deadlock"')
            )
            is True
        )
        assert (
            _is_non_transient_sql_error(
                sqlite3.OperationalError('syntax error near "does not exist"')
            )
            is True
        )
        # Genuine transient errors remain transient
        assert (
            _is_non_transient_sql_error(sqlite3.OperationalError("no such table: orders")) is False
        )
        assert (
            _is_non_transient_sql_error(
                sqlite3.ProgrammingError('relation "orders" does not exist')
            )
            is False
        )
        assert (
            _is_non_transient_sql_error(sqlite3.OperationalError("database is locked")) is False
        )

        # End-to-end polling fails fast on attempt 1 with real SQLite
        conn = sqlite3.connect(":memory:")
        try:
            t0 = time.monotonic()
            res = SQLOracle.expect_row(
                conn,
                "SELECT * FROM busy WHERE =",
                timeout_s=2.0,
                poll_interval_ms=50,
            )
            elapsed = time.monotonic() - t0
            assert res.passed is False
            assert res.actual["attempts"] == 1
            assert "failed fast" in res.message
            assert elapsed < 0.5
        finally:
            conn.close()

    @pytest.mark.parametrize(
        "bad_algorithm",
        [
            "pbkdf2_hmac",
            "scrypt",
            "algorithms_available",
            "algorithms_guaranteed",
            "new",
            "file_digest",
            "__name__",
            "shake_128",
            "shake_256",
            "",
            "   ",
            "not_a_real_hash",
        ],
    )
    def test_verify_hmac_rejects_invalid_and_non_hash_algorithms(
        self, bad_algorithm: str
    ) -> None:
        call = WebhookCall(method="POST", path="/hooks/test", raw_body='{"ok": true}')
        with pytest.raises(ValueError, match="Unsupported HMAC algorithm"):
            call.verify_hmac("secret", algorithm=bad_algorithm)

    def test_verify_hmac_accepts_valid_hash_algorithms(self) -> None:
        secret = "whsec_test"
        body = b'{"event":"paid"}'
        for alg in ("sha256", "SHA256", "sha512", "sha1", "blake2b"):
            digest = hmac.new(secret.encode("utf-8"), body, alg.lower()).hexdigest()
            call = WebhookCall(method="POST", path="/hooks/test", raw_body=body.decode("utf-8"))
            call._raw_headers = {"x-sig": f"{alg.lower()}={digest}"}
            call._raw_body_bytes = body
            assert call.verify_hmac(secret, header="x-sig", algorithm=alg) is True


# ---------------------------------------------------------------------------
# 8. UpstreamMockServer & WebhookCaptureServer HTTP/1.1 hardening
# ---------------------------------------------------------------------------


class TestUpstreamAndWebhookServerHardening:
    def test_upstream_mock_chunked_encoding_and_max_body_bytes_413(self) -> None:
        payload = b'{"order_id":"ord-77","amount":1234}'
        chunk1, chunk2 = payload[:12], payload[12:]

        with UpstreamMockServer(profile="ok", max_body_bytes=64) as up:
            up.route("POST", "/v1/orders", status=201, json_body={"accepted": True})

            # Valid chunked request
            raw_chunked = (
                (
                    f"POST /v1/orders HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{up.port}\r\n"
                    f"Transfer-Encoding: chunked\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Connection: close\r\n"
                    f"\r\n"
                    f"{len(chunk1):x}\r\n"
                ).encode("ascii")
                + chunk1
                + b"\r\n"
                + f"{len(chunk2):x}\r\n".encode("ascii")
                + chunk2
                + b"\r\n0\r\n\r\n"
            )
            with socket.create_connection(("127.0.0.1", up.port), timeout=5.0) as sock:
                sock.sendall(raw_chunked)
                resp_raw = _recv_http_response(sock)
            assert b"201" in resp_raw.splitlines()[0]
            assert up.total_requests == 1
            assert up.requests[0].body == {"order_id": "ord-77", "amount": 1234}

            # Oversized chunked request -> 413, not recorded
            big = b"x" * 100
            raw_big_chunked = (
                (
                    f"POST /v1/orders HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{up.port}\r\n"
                    f"Transfer-Encoding: chunked\r\n"
                    f"Connection: close\r\n"
                    f"\r\n"
                    f"{len(big):x}\r\n"
                ).encode("ascii")
                + big
                + b"\r\n0\r\n\r\n"
            )
            with socket.create_connection(("127.0.0.1", up.port), timeout=5.0) as sock:
                sock.sendall(raw_big_chunked)
                resp_big = _recv_http_response(sock)
            assert b"413" in resp_big.splitlines()[0]
            assert up.total_requests == 1

            # Oversized Content-Length -> 413, not recorded
            r_413 = httpx.post(up.url_for("/v1/orders"), content=b"y" * 100, timeout=5.0)
            assert r_413.status_code == 413
            assert up.total_requests == 1

    @pytest.mark.parametrize("status_code", [204, 304])
    def test_upstream_mock_omits_content_length_for_204_and_304(self, status_code: int) -> None:
        with UpstreamMockServer(profile="ok") as up:
            up.route("GET", "/empty", status=status_code)

            raw_req = (
                f"GET /empty HTTP/1.1\r\nHost: 127.0.0.1:{up.port}\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            with socket.create_connection(("127.0.0.1", up.port), timeout=5.0) as sock:
                sock.sendall(raw_req)
                raw_resp = _recv_http_response(sock)

            header_block, _, body = raw_resp.partition(b"\r\n\r\n")
            headers_lower = header_block.decode("latin1").lower()
            assert f" {status_code} " in headers_lower.splitlines()[0]
            assert "content-length:" not in headers_lower
            assert body == b""

    @pytest.mark.parametrize("status_code", [204, 304])
    def test_webhook_server_omits_content_length_for_204_and_304(self, status_code: int) -> None:
        with WebhookCaptureServer(response_status=status_code) as wh:
            raw_req = (
                f"POST /hook HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{wh.port}\r\n"
                f"Content-Length: 2\r\n"
                f"Connection: close\r\n"
                f"\r\n"
                f"{{}}"
            ).encode("ascii")
            with socket.create_connection(("127.0.0.1", wh.port), timeout=5.0) as sock:
                sock.sendall(raw_req)
                raw_resp = _recv_http_response(sock)

            header_block, _, body = raw_resp.partition(b"\r\n\r\n")
            headers_lower = header_block.decode("latin1").lower()
            assert f" {status_code} " in headers_lower.splitlines()[0]
            assert "content-length:" not in headers_lower
            assert body == b""
            assert len(wh.calls) == 1

    def test_socket_timeout_and_silent_handle_error_on_both_servers(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with (
            UpstreamMockServer(profile="ok", socket_timeout=0.15) as up,
            WebhookCaptureServer(socket_timeout=0.15) as wh,
        ):
            up.route("GET", "/ok", json_body={"ok": True})

            # Stalled TCP connection (sends nothing) must time out cleanly without stderr spam
            for port in (up.port, wh.port):
                with socket.create_connection(("127.0.0.1", port), timeout=2.0) as stalled:
                    stalled.settimeout(1.5)
                    # Wait for server to close after its 0.15s socket timeout
                    data = stalled.recv(1024)
                    assert data == b""

            # Abrupt connection reset mid-request must not spam stderr
            for port in (up.port, wh.port):
                sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                sock.sendall(b"POST /reset HTTP/1.1\r\nContent-Length: 5000\r\n\r\npartial")
                sock.close()

            # Both servers remain healthy and responsive
            assert httpx.get(up.url_for("/ok"), timeout=2.0).status_code == 200
            assert httpx.post(wh.url_for("/ok"), json={"ok": True}, timeout=2.0).status_code == 200

        captured = capsys.readouterr()
        assert "Traceback" not in captured.err

    def test_stop_uses_try_finally_when_shutdown_raises(self) -> None:
        class _BrokenServer:
            def __init__(self) -> None:
                self.closed = False

            def shutdown(self) -> None:
                raise RuntimeError("shutdown boom")

            def server_close(self) -> None:
                self.closed = True

        class _FakeThread:
            def __init__(self) -> None:
                self.joined = False

            def is_alive(self) -> bool:
                return True

            def join(self, timeout: float | None = None) -> None:
                self.joined = True

        for server_obj in (UpstreamMockServer(profile="ok"), WebhookCaptureServer()):
            fake_srv = _BrokenServer()
            fake_thr = _FakeThread()
            server_obj._server = fake_srv  # type: ignore[assignment]
            server_obj._thread = fake_thr  # type: ignore[assignment]

            with pytest.raises(RuntimeError, match="shutdown boom"):
                server_obj.stop()

            assert fake_srv.closed is True
            assert fake_thr.joined is True
            assert server_obj._server is None
            assert server_obj._thread is None

    def test_invalid_server_options_raise_value_error(self) -> None:
        with pytest.raises(ValueError, match="max_body_bytes"):
            UpstreamMockServer(max_body_bytes=-1)
        with pytest.raises(ValueError, match="max_body_bytes"):
            UpstreamMockServer(max_body_bytes=True)
        with pytest.raises(ValueError, match="socket_timeout"):
            UpstreamMockServer(socket_timeout=0.0)
        with pytest.raises(ValueError, match="socket_timeout"):
            UpstreamMockServer(socket_timeout=-1.0)
        with pytest.raises(ValueError, match="socket_timeout"):
            WebhookCaptureServer(socket_timeout=0.0)
        with pytest.raises(ValueError, match="socket_timeout"):
            WebhookCaptureServer(socket_timeout=float("nan"))
