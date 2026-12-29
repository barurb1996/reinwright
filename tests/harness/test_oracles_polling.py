"""Offline deterministic tests for eventual-consistency polling in SQL and Webhook Oracles."""

from __future__ import annotations

import math
import sqlite3
import threading
import time
import warnings
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import BaseModel

from reinwright.harness.oracles import (
    SQLOracle,
    WebhookCall,
    WebhookCaptureServer,
    expect_sql_row,
    expect_webhook,
)
from reinwright.types import AssertionResult


def _init_orders_db(db_path: Path) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                status TEXT NOT NULL,
                total_cents INTEGER NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# SQL Oracle polling tests
# ---------------------------------------------------------------------------


def test_sql_oracle_polling_passes_when_row_arrives_asynchronously(tmp_path: Path) -> None:
    db_path = tmp_path / "async_orders.sqlite"
    _init_orders_db(db_path)

    def _delayed_insert() -> None:
        time.sleep(0.15)
        conn = sqlite3.connect(db_path)
        try:
            conn.execute(
                "INSERT INTO orders (id, status, total_cents) VALUES (?, ?, ?)",
                (101, "paid", 4900),
            )
            conn.commit()
        finally:
            conn.close()

    writer = threading.Thread(target=_delayed_insert, daemon=True)
    writer.start()
    try:
        res = SQLOracle.expect_row(
            db_path,
            "SELECT id, status, total_cents FROM orders WHERE id = ?",
            (101,),
            expected={"status": "paid", "total_cents": 4900},
            timeout_s=2.0,
            poll_interval_ms=25,
            name="async_order_paid",
        )
    finally:
        writer.join(timeout=2.0)

    assert res.passed is True
    assert res.name == "async_order_paid"
    assert res.category == "state"
    assert isinstance(res.actual, dict)
    assert res.actual["matched_count"] == 1
    assert res.actual["attempts"] >= 2
    assert isinstance(res.actual["elapsed_s"], float)
    assert res.actual["elapsed_s"] >= 0.1
    assert "matched after" in res.message
    assert f"{res.actual['attempts']} attempt(s)" in res.message
    assert "s)" in res.message


def test_sql_oracle_polling_times_out_deterministically(tmp_path: Path) -> None:
    db_path = tmp_path / "timeout_orders.sqlite"
    _init_orders_db(db_path)
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "INSERT INTO orders (id, status, total_cents) VALUES (?, ?, ?)",
            (1, "pending", 1200),
        )
        conn.commit()
    finally:
        conn.close()

    started = time.monotonic()
    res = expect_sql_row(
        db_path,
        "SELECT id, status FROM orders WHERE id = ?",
        (1,),
        expected={"status": "never"},
        timeout_s=0.1,
        poll_interval_ms=25,
        name="never_status",
    )
    wall_elapsed = time.monotonic() - started

    assert res.passed is False
    assert res.name == "never_status"
    assert isinstance(res.actual, dict)
    assert res.actual["attempts"] >= 2
    assert isinstance(res.actual["elapsed_s"], float)
    assert res.actual["elapsed_s"] >= 0.08
    assert wall_elapsed < 1.0
    assert "timed out after" in res.message
    assert f"across {res.actual['attempts']} attempt(s)" in res.message


def test_sql_oracle_zero_timeout_backwards_compatibility(tmp_path: Path) -> None:
    db_path = tmp_path / "compat_orders.sqlite"
    _init_orders_db(db_path)

    started = time.monotonic()
    res = expect_sql_row(
        db_path,
        "SELECT id, status FROM orders WHERE id = ?",
        (999,),
        expected={"status": "paid"},
        timeout_s=0.0,
        poll_interval_ms=25,
    )
    elapsed = time.monotonic() - started

    assert res.passed is False
    assert elapsed < 0.25
    assert isinstance(res.actual, dict)
    assert "attempts" not in res.actual
    assert "elapsed_s" not in res.actual
    assert "timed out" not in res.message
    assert "attempt(s)" not in res.message
    assert "returned 0 row(s)" in res.message


def test_sql_oracle_polling_retries_transient_file_and_table_creation(tmp_path: Path) -> None:
    db_path = tmp_path / "delayed_creation.sqlite"
    assert not db_path.exists()

    def _create_later() -> None:
        time.sleep(0.15)
        conn = sqlite3.connect(db_path)
        try:
            conn.execute("CREATE TABLE jobs (id INTEGER PRIMARY KEY, state TEXT NOT NULL)")
            conn.execute("INSERT INTO jobs (id, state) VALUES (?, ?)", (7, "done"))
            conn.commit()
        finally:
            conn.close()

    creator = threading.Thread(target=_create_later, daemon=True)
    creator.start()
    try:
        res = expect_sql_row(
            db_path,
            "SELECT id, state FROM jobs WHERE id = ?",
            (7,),
            expected={"state": "done"},
            timeout_s=2.0,
            poll_interval_ms=25,
        )
    finally:
        creator.join(timeout=2.0)

    assert res.passed is True
    assert isinstance(res.actual, dict)
    assert res.actual["attempts"] >= 2
    assert "matched after" in res.message


def test_sql_oracle_polling_retries_database_locked_and_wraps_none_actual_on_timeout(
    tmp_path: Path,
) -> None:
    class _FlakyCursor:
        def __init__(self, attempt: int) -> None:
            self._attempt = attempt
            self.description = [("id",), ("status",)]

        def execute(self, query: str, params: Any = ()) -> None:
            if self._attempt < 3:
                raise sqlite3.OperationalError("database is locked")

        def fetchall(self) -> list[tuple[Any, ...]]:
            return [(5, "committed")]

        def close(self) -> None:
            return None

    class _FlakyConnection:
        def __init__(self) -> None:
            self.calls = 0

        def cursor(self) -> _FlakyCursor:
            self.calls += 1
            return _FlakyCursor(self.calls)

    flaky = _FlakyConnection()
    ok = SQLOracle.expect_row(
        flaky,
        "SELECT id, status FROM tx WHERE id = ?",
        (5,),
        expected={"status": "committed"},
        timeout_s=1.0,
        poll_interval_ms=10,
    )
    assert ok.passed is True
    assert ok.actual["attempts"] == 3
    assert flaky.calls == 3

    # Persistent missing DB file times out and wraps None actual into a dict with polling stats
    missing_path = tmp_path / "never_created.sqlite"
    timed_out = expect_sql_row(
        missing_path,
        "SELECT 1",
        timeout_s=0.08,
        poll_interval_ms=20,
    )
    assert timed_out.passed is False
    assert isinstance(timed_out.actual, dict)
    assert timed_out.actual["attempts"] >= 2
    assert isinstance(timed_out.actual["elapsed_s"], float)
    assert "SQL oracle query failed:" in timed_out.message
    assert "timed out after" in timed_out.message


# ---------------------------------------------------------------------------
# Webhook Oracle polling tests
# ---------------------------------------------------------------------------


def test_webhook_polling_passes_when_event_arrives_and_invokes_on_assertion_once() -> None:
    class EventPayload(BaseModel):
        event: str
        order_id: int

    recorded: list[AssertionResult] = []
    with WebhookCaptureServer(on_assertion=recorded.append) as wh:

        def _send_delayed() -> None:
            time.sleep(0.15)
            httpx.post(
                wh.url_for("/events"),
                json={"event": "order.shipped", "order_id": 42},
                timeout=5.0,
            )

        sender = threading.Thread(target=_send_delayed, daemon=True)
        sender.start()
        try:
            res = wh.expect_webhook(
                "/events",
                schema=EventPayload,
                predicate=lambda c: c.body["event"] == "order.shipped",
                timeout_s=2.0,
                poll_interval_ms=25,
                name="order_shipped_event",
            )
        finally:
            sender.join(timeout=2.0)

    assert res.passed is True
    assert res.name == "order_shipped_event"
    assert len(recorded) == 1
    assert recorded[0] == res
    assert isinstance(res.actual, dict)
    assert res.actual["valid_call_count"] == 1
    assert res.actual["attempts"] >= 2
    assert isinstance(res.actual["elapsed_s"], float)
    assert "matched after" in res.message
    assert f"{res.actual['attempts']} attempt(s)" in res.message


def test_webhook_polling_wakes_immediately_on_arrival() -> None:
    recorded: list[AssertionResult] = []
    with WebhookCaptureServer(on_assertion=recorded.append) as wh:

        def _send_delayed() -> None:
            time.sleep(0.1)
            httpx.post(wh.url_for("/fast-wake"), json={"ok": True}, timeout=5.0)

        sender = threading.Thread(target=_send_delayed, daemon=True)
        sender.start()
        started = time.monotonic()
        try:
            # Large poll_interval_ms verifies condition.notify_all() wakes immediately
            res = wh.expect_webhook(
                "/fast-wake",
                timeout_s=3.0,
                poll_interval_ms=2000,
            )
        finally:
            sender.join(timeout=2.0)
        elapsed = time.monotonic() - started

    assert res.passed is True
    assert elapsed < 1.0
    assert res.actual["attempts"] == 2
    assert len(recorded) == 1


def test_webhook_polling_times_out_and_invokes_on_assertion_once() -> None:
    recorded: list[AssertionResult] = []
    with WebhookCaptureServer(on_assertion=recorded.append) as wh:
        started = time.monotonic()
        res = wh.expect_webhook(
            "/never",
            timeout_s=0.1,
            poll_interval_ms=25,
            name="missing_webhook",
        )
        wall_elapsed = time.monotonic() - started

    assert res.passed is False
    assert res.name == "missing_webhook"
    assert len(recorded) == 1
    assert recorded[0] == res
    assert wall_elapsed < 1.0
    assert isinstance(res.actual, dict)
    assert res.actual["attempts"] >= 2
    assert isinstance(res.actual["elapsed_s"], float)
    assert "timed out after" in res.message
    assert f"across {res.actual['attempts']} attempt(s)" in res.message


def test_webhook_zero_timeout_backwards_compatibility() -> None:
    recorded: list[AssertionResult] = []
    with WebhookCaptureServer(on_assertion=recorded.append) as wh:
        res = wh.expect_webhook("/absent", timeout_s=0.0, poll_interval_ms=25)

    assert res.passed is False
    assert len(recorded) == 1
    assert isinstance(res.actual, dict)
    assert "attempts" not in res.actual
    assert "elapsed_s" not in res.actual
    assert "timed out" not in res.message
    assert "attempt(s)" not in res.message


# ---------------------------------------------------------------------------
# Polling option validation tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_timeout", [-0.1, -5.0, math.nan, math.inf, -math.inf, True])
def test_polling_rejects_invalid_timeout_s(bad_timeout: Any) -> None:
    conn = sqlite3.connect(":memory:")
    try:
        with pytest.raises(ValueError, match="timeout_s"):
            SQLOracle.expect_row(conn, "SELECT 1", timeout_s=bad_timeout)
        with pytest.raises(ValueError, match="timeout_s"):
            expect_sql_row(conn, "SELECT 1", timeout_s=bad_timeout)
    finally:
        conn.close()

    server = WebhookCaptureServer()
    with pytest.raises(ValueError, match="timeout_s"):
        server.expect_webhook("/events", timeout_s=bad_timeout)


@pytest.mark.parametrize("bad_interval", [0, -1, -50, False])
def test_polling_rejects_invalid_poll_interval_ms(bad_interval: Any) -> None:
    conn = sqlite3.connect(":memory:")
    try:
        with pytest.raises(ValueError, match="poll_interval_ms"):
            SQLOracle.expect_row(conn, "SELECT 1", poll_interval_ms=bad_interval)
        with pytest.raises(ValueError, match="poll_interval_ms"):
            expect_sql_row(conn, "SELECT 1", poll_interval_ms=bad_interval)
    finally:
        conn.close()

    server = WebhookCaptureServer()
    with pytest.raises(ValueError, match="poll_interval_ms"):
        server.expect_webhook("/events", poll_interval_ms=bad_interval)


# ---------------------------------------------------------------------------
# Sync oracle async-predicate rejection tests (no RuntimeWarning, no TCP bind)
# ---------------------------------------------------------------------------


def test_sync_sql_and_webhook_oracles_reject_async_predicates_without_warning() -> None:
    async def _async_sql_pred(_rows: list[dict[str, Any]]) -> bool:
        return True

    async def _async_webhook_pred(_call: WebhookCall) -> bool:
        return True

    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
    conn.execute("INSERT INTO t (id) VALUES (1)")
    sample_call = WebhookCall(method="POST", path="/events", body={"ok": True})
    server = WebhookCaptureServer()
    server._record_call(sample_call)

    try:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with pytest.raises(TypeError, match="async|awaitable|coroutine"):
                SQLOracle.expect_row(conn, "SELECT id FROM t", predicate=_async_sql_pred)  # type: ignore[arg-type]
            with pytest.raises(TypeError, match="async|awaitable|coroutine"):
                expect_sql_row(
                    conn,
                    "SELECT id FROM t",
                    predicate=lambda rows: _async_sql_pred(rows),  # type: ignore[arg-type]
                )
            with pytest.raises(TypeError, match="async|awaitable|coroutine"):
                expect_webhook([sample_call], "/events", predicate=_async_webhook_pred)  # type: ignore[arg-type]
            with pytest.raises(TypeError, match="async|awaitable|coroutine"):
                expect_webhook(
                    [sample_call],
                    "/events",
                    predicate=lambda call: _async_webhook_pred(call),  # type: ignore[arg-type]
                )
            with pytest.raises(TypeError, match="async|awaitable|coroutine"):
                server.expect_webhook("/events", predicate=_async_webhook_pred)  # type: ignore[arg-type]
    finally:
        conn.close()

    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]


def test_sync_sql_oracle_rejects_awaitable_async_context_manager_without_warning() -> None:
    class _CoroCM:
        def __init__(self) -> None:
            async def _inner() -> None:
                return None

            self._coro = _inner()

        def __await__(self) -> Any:
            return self._coro.__await__()

        def close(self) -> None:
            self._coro.close()

        async def __aenter__(self) -> Any:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

    class _AsyncCursorConn:
        def cursor(self) -> Any:
            return _CoroCM()

    class _AsyncEngine:
        def connect(self) -> Any:
            return _CoroCM()

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with pytest.raises(TypeError, match="awaitable|async"):
            SQLOracle.query_rows(_AsyncCursorConn(), "SELECT 1")
        with pytest.raises(TypeError, match="awaitable|async"):
            SQLOracle.query_rows(_AsyncEngine(), "SELECT 1")

    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]
