"""Offline deterministic tests for SQL and Webhook Backend State Oracles."""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import BaseModel

from reinwright.exceptions import ZeroTrustViolationError
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.oracles import (
    SQLOracle,
    WebhookCall,
    WebhookCaptureServer,
    _redact_webhook_headers,
    expect_sql_row,
    expect_webhook,
)


def _create_orders_db(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            email TEXT NOT NULL,
            status TEXT NOT NULL,
            total_cents INTEGER NOT NULL
        )
        """
    )
    conn.executemany(
        "INSERT INTO orders (id, email, status, total_cents) VALUES (?, ?, ?, ?)",
        [
            (1, "alice@example.com", "paid", 4900),
            (2, "bob@example.com", "pending", 1500),
            (3, "alice@example.com", "paid", 2500),
        ],
    )
    conn.commit()


# ---------------------------------------------------------------------------
# SQL Backend State Oracle tests
# ---------------------------------------------------------------------------


def test_sql_oracle_in_memory_positional_and_named_params() -> None:
    conn = sqlite3.connect(":memory:")
    try:
        _create_orders_db(conn)

        rows_pos = SQLOracle.query_rows(
            conn,
            "SELECT id, email, status, total_cents FROM orders WHERE id = ?",
            (1,),
        )
        assert rows_pos == [
            {"id": 1, "email": "alice@example.com", "status": "paid", "total_cents": 4900}
        ]

        rows_named = SQLOracle.query_rows(
            conn,
            "SELECT id, status FROM orders WHERE email = :email AND status = :status ORDER BY id",
            {"email": "alice@example.com", "status": "paid"},
        )
        assert rows_named == [
            {"id": 1, "status": "paid"},
            {"id": 3, "status": "paid"},
        ]

        res = expect_sql_row(
            conn,
            "SELECT id, email, status, total_cents FROM orders WHERE email = :email",
            {"email": "alice@example.com"},
            expected={"status": "paid"},
            min_rows=2,
            max_rows=2,
            predicate=lambda matched: sum(r["total_cents"] for r in matched) == 7400,
            name="alice_paid_orders",
        )
        assert res.passed is True
        assert res.category == "state"
        assert res.name == "alice_paid_orders"
        assert res.actual["matched_count"] == 2
    finally:
        conn.close()


def test_sql_oracle_failure_cases_and_diagnostics() -> None:
    conn = sqlite3.connect(":memory:")
    try:
        _create_orders_db(conn)

        # Missing row
        missing = expect_sql_row(
            conn,
            "SELECT * FROM orders WHERE email = ?",
            ("nobody@example.com",),
            min_rows=1,
        )
        assert missing.passed is False
        assert missing.category == "state"
        assert "at least 1" in missing.message

        # Wrong column value shows actual row diagnostics
        wrong_val = expect_sql_row(
            conn,
            "SELECT id, email, status FROM orders WHERE id = ?",
            (2,),
            expected={"status": "paid"},
        )
        assert wrong_val.passed is False
        assert "pending" in wrong_val.message
        assert "actual rows" in wrong_val.message

        # Exceeds max_rows
        too_many = expect_sql_row(
            conn,
            "SELECT id, status FROM orders WHERE status = ?",
            ("paid",),
            min_rows=1,
            max_rows=1,
        )
        assert too_many.passed is False
        assert "at most 1" in too_many.message

        # Predicate failure
        pred_fail = expect_sql_row(
            conn,
            "SELECT id, total_cents FROM orders WHERE id = ?",
            (2,),
            predicate=lambda rows: rows[0]["total_cents"] > 5000,
        )
        assert pred_fail.passed is False
        assert "predicate returned False" in pred_fail.message

        # SQL syntax error handled cleanly
        bad_sql = expect_sql_row(conn, "SELEC * FORM orders")
        assert bad_sql.passed is False
        assert bad_sql.category == "state"
        assert bad_sql.actual is None
        assert "SQL oracle query failed:" in bad_sql.message

        # Empty query validation
        with pytest.raises(ValueError, match="non-empty"):
            SQLOracle.query_rows(conn, "   ")
        empty_res = expect_sql_row(conn, "")
        assert empty_res.passed is False
        assert "SQL oracle query failed:" in empty_res.message
    finally:
        conn.close()


def test_sql_oracle_file_path_read_only_enforcement(tmp_path: Path) -> None:
    db_path = tmp_path / "orders.sqlite"
    setup_conn = sqlite3.connect(db_path)
    try:
        _create_orders_db(setup_conn)
    finally:
        setup_conn.close()

    # SELECT succeeds on Path and str
    select_res = expect_sql_row(
        db_path,
        "SELECT email, status, total_cents FROM orders WHERE id = ?",
        (1,),
        expected={"email": "alice@example.com", "status": "paid", "total_cents": 4900},
    )
    assert select_res.passed is True

    rows_str = SQLOracle.query_rows(str(db_path), "SELECT COUNT(*) AS cnt FROM orders")
    assert rows_str == [{"cnt": 3}]

    # Attempting INSERT/UPDATE on file path fails due to ?mode=ro
    insert_res = expect_sql_row(
        db_path,
        "INSERT INTO orders (id, email, status, total_cents) VALUES (99, 'x@y.com', 'paid', 100)",
        min_rows=0,
    )
    assert insert_res.passed is False
    assert insert_res.actual is None
    assert "readonly" in insert_res.message.lower()

    update_res = expect_sql_row(
        db_path,
        "UPDATE orders SET status = 'refunded' WHERE id = 1",
        min_rows=0,
    )
    assert update_res.passed is False
    assert "readonly" in update_res.message.lower()

    # Missing file path raises FileNotFoundError in query_rows and fails expect_sql_row
    missing_path = tmp_path / "does_not_exist.sqlite"
    with pytest.raises(FileNotFoundError):
        SQLOracle.query_rows(missing_path, "SELECT 1")

    missing_res = expect_sql_row(missing_path, "SELECT 1")
    assert missing_res.passed is False
    assert missing_res.actual is None
    assert "SQL oracle query failed:" in missing_res.message


def test_sql_oracle_duck_typed_dbapi_connection() -> None:
    class _FakeCursor:
        def __init__(self) -> None:
            self.description = [("user_id",), ("tier",)]
            self.executed: list[tuple[str, Any]] = []
            self.closed = False

        def execute(self, query: str, params: Any = ()) -> None:
            self.executed.append((query, params))

        def fetchall(self) -> list[tuple[Any, ...]]:
            return [(42, "pro")]

        def close(self) -> None:
            self.closed = True

    class _FakeConnection:
        def __init__(self) -> None:
            self.last_cursor: _FakeCursor | None = None

        def cursor(self) -> _FakeCursor:
            self.last_cursor = _FakeCursor()
            return self.last_cursor

    fake_conn = _FakeConnection()
    res = expect_sql_row(
        fake_conn,
        "SELECT user_id, tier FROM users WHERE user_id = %s",
        (42,),
        expected={"user_id": 42, "tier": "pro"},
        min_rows=1,
        max_rows=1,
    )
    assert res.passed is True
    assert fake_conn.last_cursor is not None
    assert fake_conn.last_cursor.closed is True
    assert fake_conn.last_cursor.executed == [
        ("SELECT user_id, tier FROM users WHERE user_id = %s", (42,))
    ]


def test_sql_oracle_zero_trust_harness_integration() -> None:
    conn = sqlite3.connect(":memory:")
    try:
        _create_orders_db(conn)

        # Passing oracle integrates cleanly with harness.verify()
        harness_ok = AssertionHarness(test_name="sql_pass")
        harness_ok.record_assertion_result(
            expect_sql_row(
                conn,
                "SELECT status FROM orders WHERE id = ?",
                (1,),
                expected={"status": "paid"},
                name="order_1_paid",
            )
        )
        report = harness_ok.verify()
        assert report.passed is True

        # Failing oracle triggers ZeroTrustViolationError on harness.verify()
        harness_fail = AssertionHarness(test_name="sql_fail")
        harness_fail.record_assertion_result(
            expect_sql_row(
                conn,
                "SELECT status FROM orders WHERE id = ?",
                (2,),
                expected={"status": "paid"},
                name="order_2_paid",
            )
        )
        with pytest.raises(ZeroTrustViolationError) as exc_info:
            harness_fail.verify()
        assert "[state:order_2_paid]" in str(exc_info.value)
        assert exc_info.value.report is not None
        assert exc_info.value.report.passed is False
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Local Webhook Capture Oracle tests
# ---------------------------------------------------------------------------


def test_redact_webhook_headers_covers_all_sensitive_names_and_fragments() -> None:
    raw = {
        "Authorization": "Bearer super-secret-jwt",
        "Proxy-Authorization": "Basic dXNlcjpwYXNz",
        "Cookie": "session=xyz",
        "Set-Cookie": "session=xyz; HttpOnly",
        "X-API-Key": "sk-live-1234",
        "X-Auth-Token": "tok-abc",
        "X-Webhook-Secret": "whsec_123",
        "X-Hub-Signature": "sha1=deadbeef",
        "X-Hub-Signature-256": "sha256=cafebabe",
        "Stripe-Signature": "t=123,v1=abc",
        "X-Custom-ApiKey": "mykey",
        "X-Partner-Secret-Header": "topsecret",
        "Content-Type": "application/json",
        "X-Request-Id": "req-001",
    }
    redacted = _redact_webhook_headers(raw)

    for sensitive_key in (
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-webhook-secret",
        "x-hub-signature",
        "x-hub-signature-256",
        "stripe-signature",
        "x-custom-apikey",
        "x-partner-secret-header",
    ):
        assert redacted[sensitive_key] == "[REDACTED]"

    assert redacted["content-type"] == "application/json"
    assert redacted["x-request-id"] == "req-001"
    serialized = str(redacted)
    for secret in ("super-secret-jwt", "whsec_123", "sk-live-1234", "tok-abc", "topsecret"):
        assert secret not in serialized


def test_webhook_capture_server_real_http_and_redaction() -> None:
    with WebhookCaptureServer(response_status=202, response_body={"accepted": True}) as server:
        assert server.port > 0
        assert server.url == f"http://127.0.0.1:{server.port}"
        assert server.url_for("/webhooks/orders") == f"{server.url}/webhooks/orders"
        assert server.url_for("webhooks/orders") == f"{server.url}/webhooks/orders"

        with httpx.Client(timeout=5.0) as client:
            r1 = client.post(
                server.url_for("/webhooks/orders/42?source=checkout"),
                json={"event": "order.paid", "order_id": 42, "amount": 4900},
                headers={
                    "Authorization": "Bearer super-secret",
                    "X-Webhook-Secret": "whsec_123",
                    "X-Event-Id": "evt_42",
                },
            )
            assert r1.status_code == 202
            assert r1.json() == {"accepted": True}

            r2 = client.put(
                server.url_for("/webhooks/plain"),
                content="hello-webhook",
                headers={"Content-Type": "text/plain"},
            )
            assert r2.status_code == 202

            r3 = client.delete(server.url_for("/webhooks/orders/42"))
            assert r3.status_code == 202

        calls = server.calls
        assert len(calls) == 3

        first = calls[0]
        assert first.method == "POST"
        assert first.path == "/webhooks/orders/42"
        assert first.query == "source=checkout"
        assert first.body == {"event": "order.paid", "order_id": 42, "amount": 4900}
        assert first.headers["authorization"] == "[REDACTED]"
        assert first.headers["x-webhook-secret"] == "[REDACTED]"
        assert first.headers["x-event-id"] == "evt_42"
        assert "super-secret" not in str(first.headers)
        assert "whsec_123" not in str(first.headers)

        second = calls[1]
        assert second.method == "PUT"
        assert second.path == "/webhooks/plain"
        assert second.body == "hello-webhook"
        assert second.raw_body == "hello-webhook"

        third = calls[2]
        assert third.method == "DELETE"
        assert third.body is None

        server.clear()
        assert server.calls == []


def test_webhook_capture_server_wait_for_calls() -> None:
    with WebhookCaptureServer() as server:

        def _send_delayed() -> None:
            time.sleep(0.05)
            with httpx.Client(timeout=5.0) as client:
                client.post(server.url_for("/hooks/async"), json={"ok": True})

        sender = threading.Thread(target=_send_delayed, daemon=True)
        sender.start()
        captured = server.wait_for_calls(count=1, timeout_s=3.0)
        sender.join(timeout=2.0)

        assert len(captured) == 1
        assert captured[0].path == "/hooks/async"


def test_expect_webhook_patterns_schema_predicate_and_counts() -> None:
    class OrderWebhookPayload(BaseModel):
        event: str
        order_id: int
        amount: int

    calls = [
        WebhookCall(
            method="POST",
            path="/webhooks/orders/101",
            body={"event": "order.paid", "order_id": 101, "amount": 4900},
        ),
        WebhookCall(
            method="POST",
            path="/webhooks/orders/102",
            body={"event": "order.refunded", "order_id": 102, "amount": 1200},
        ),
        WebhookCall(
            method="PUT",
            path="/webhooks/inventory/sku-9",
            body={"sku": "sku-9", "delta": -1},
        ),
    ]

    # Substring match
    sub_res = expect_webhook(calls, "/webhooks/orders", method="post", min_calls=2, max_calls=2)
    assert sub_res.passed is True
    assert sub_res.category == "state"

    # Glob (fnmatch) match
    glob_res = expect_webhook(calls, "/webhooks/orders/*", method="POST", min_calls=2)
    assert glob_res.passed is True

    # Regex match
    regex_res = expect_webhook(calls, r"^/webhooks/orders/\d+$", method="POST", min_calls=2)
    assert regex_res.passed is True

    # Method=None matches across POST & PUT
    any_method = expect_webhook(calls, "/webhooks/*", method=None, min_calls=3, max_calls=3)
    assert any_method.passed is True

    # Pydantic schema pass
    schema_ok = expect_webhook(
        calls,
        "/webhooks/orders/*",
        method="POST",
        schema=OrderWebhookPayload,
        min_calls=2,
        max_calls=2,
    )
    assert schema_ok.passed is True

    # Pydantic schema fail
    bad_calls = [
        WebhookCall(
            method="POST",
            path="/webhooks/orders/999",
            body={"event": "order.paid", "order_id": "not-an-int"},
        )
    ]
    schema_fail = expect_webhook(
        bad_calls,
        "/webhooks/orders/*",
        method="POST",
        schema=OrderWebhookPayload,
        min_calls=1,
    )
    assert schema_fail.passed is False
    assert "OrderWebhookPayload" in schema_fail.message
    assert "order_id" in schema_fail.message

    # Predicate pass (filters to 1 matching call out of 2)
    pred_ok = expect_webhook(
        calls,
        "/webhooks/orders/*",
        method="POST",
        schema=OrderWebhookPayload,
        predicate=lambda c: c.body["event"] == "order.paid",
        min_calls=1,
        max_calls=1,
    )
    assert pred_ok.passed is True

    # Predicate fail
    pred_fail = expect_webhook(
        calls,
        "/webhooks/orders/*",
        method="POST",
        predicate=lambda c: c.body["event"] == "order.cancelled",
        min_calls=1,
    )
    assert pred_fail.passed is False
    assert "failed predicate" in pred_fail.message

    # max_calls exceeded
    max_fail = expect_webhook(calls, "/webhooks/orders/*", method="POST", min_calls=1, max_calls=1)
    assert max_fail.passed is False
    assert "at most 1" in max_fail.message


def test_webhook_server_on_assertion_zero_trust_harness_integration() -> None:
    class InvoicePayload(BaseModel):
        invoice_id: str
        paid: bool

    # 1. Missing webhook triggers ZeroTrustViolationError via on_assertion
    harness_missing = AssertionHarness(test_name="webhook_missing")
    with WebhookCaptureServer(on_assertion=harness_missing.record_assertion_result) as server:
        res = server.expect_webhook("/hooks/invoice", name="invoice_webhook_received")
        assert res.passed is False

    with pytest.raises(ZeroTrustViolationError) as exc_missing:
        harness_missing.verify()
    assert "[state:invoice_webhook_received]" in str(exc_missing.value)

    # 2. Invalid schema webhook triggers ZeroTrustViolationError via on_assertion
    harness_invalid = AssertionHarness(test_name="webhook_bad_schema")
    with WebhookCaptureServer(on_assertion=harness_invalid.record_assertion_result) as server:
        with httpx.Client(timeout=5.0) as client:
            client.post(server.url_for("/hooks/invoice"), json={"invoice_id": "inv_1"})
        res = server.expect_webhook(
            "/hooks/invoice",
            schema=InvoicePayload,
            name="invoice_schema_valid",
        )
        assert res.passed is False

    with pytest.raises(ZeroTrustViolationError) as exc_invalid:
        harness_invalid.verify()
    assert "[state:invoice_schema_valid]" in str(exc_invalid.value)
    assert "InvoicePayload" in str(exc_invalid.value)

    # 3. Valid webhook passes harness.verify()
    harness_ok = AssertionHarness(test_name="webhook_ok")
    with WebhookCaptureServer(on_assertion=harness_ok.record_assertion_result) as server:
        with httpx.Client(timeout=5.0) as client:
            client.post(
                server.url_for("/hooks/invoice"),
                json={"invoice_id": "inv_2", "paid": True},
            )
        res = server.expect_webhook(
            "/hooks/invoice",
            schema=InvoicePayload,
            predicate=lambda c: c.body["paid"] is True,
            min_calls=1,
            max_calls=1,
            name="invoice_paid_webhook",
        )
        assert res.passed is True

    report = harness_ok.verify()
    assert report.passed is True
