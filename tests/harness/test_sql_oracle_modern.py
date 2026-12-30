"""Offline duck-typed tests for modern sync & async SQLOracle support.

Verifies zero-dependency duck-typing across:
- SQLAlchemy sync `Engine` (closes checked-out conn), `Connection` & `Session`
  (never closes caller-owned handles; `.exec_driver_sql`, `.connection().exec_driver_sql`,
  `.execute`, `.mappings().all()`, `.keys()` + `.fetchall()`).
- SQLAlchemy async `AsyncEngine` (`async with engine.connect()`), `AsyncConnection`,
  and `AsyncSession` (including async `rollback_on_retry`).
- `asyncpg` connections (`await conn.fetch(query, *positional_params)`) and pools
  (`async with pool.acquire() as conn:`), including `Record`-like mapping rows.
- `psycopg` v3 sync `Connection` and `AsyncConnection` (`async with conn.cursor() as cur:`,
  `cur.description`, `await conn.rollback()` on polling retry).
- Sync handles & SQLite file paths inside `aquery_rows` / `aexpect_row` / `aexpect_sql_row`.
- Async polling (`timeout_s`, `poll_interval_ms`, non-transient fail-fast, secret redaction).
- Fail-closed `TypeError` when passing async handles to sync `SQLOracle.query_rows`.
"""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import Iterator, Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from reinwright.harness.oracles import SQLOracle, aexpect_sql_row, expect_sql_row

# ---------------------------------------------------------------------------
# Duck-typed SQLAlchemy Sync & Async Doubles
# ---------------------------------------------------------------------------


class _FakeMappingsResult:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows

    def all(self) -> list[dict[str, Any]]:
        return list(self._rows)


class _FakeSAResultMappings:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows
        self.closed = False

    def mappings(self) -> _FakeMappingsResult:
        return _FakeMappingsResult(self._rows)

    def close(self) -> None:
        self.closed = True


class _FakeSAResultKeysFetchall:
    def __init__(self, columns: list[str], rows: list[tuple[Any, ...]]) -> None:
        self._columns = columns
        self._rows = rows
        self.closed = False

    def keys(self) -> list[str]:
        return list(self._columns)

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)

    def close(self) -> None:
        self.closed = True


class _FakeSASyncConnection:
    def __init__(self, rows: list[dict[str, Any]], *, use_keys_result: bool = False) -> None:
        self._rows = rows
        self._use_keys_result = use_keys_result
        self.closed = False
        self.executed: list[tuple[str, Any]] = []
        self.rollbacks = 0

    def exec_driver_sql(self, statement: str, parameters: Any = None) -> Any:
        self.executed.append((statement, parameters))
        if self._use_keys_result:
            cols = list(self._rows[0].keys()) if self._rows else ["id"]
            tuples = [tuple(r[c] for c in cols) for r in self._rows]
            return _FakeSAResultKeysFetchall(cols, tuples)
        return _FakeSAResultMappings(self._rows)

    def rollback(self) -> None:
        self.rollbacks += 1

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> _FakeSASyncConnection:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class _FakeSASyncEngine:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows
        self.checked_out: list[_FakeSASyncConnection] = []

    def connect(self) -> _FakeSASyncConnection:
        conn = _FakeSASyncConnection(self._rows)
        self.checked_out.append(conn)
        return conn

    def dispose(self) -> None:
        return None


class _FakeSASyncSession:
    def __init__(self, rows: list[dict[str, Any]], *, expose_connection: bool = False) -> None:
        self._rows = rows
        self._expose_connection = expose_connection
        self.closed = False
        self.rollbacks = 0
        self.executed: list[tuple[str, Any]] = []
        self._conn = _FakeSASyncConnection(rows)
        if expose_connection:
            self.connection = self._get_conn  # type: ignore[method-assign]

    def _get_conn(self) -> _FakeSASyncConnection:
        return self._conn

    def execute(self, statement: str, params: Any = None) -> Any:
        self.executed.append((statement, params))
        return _FakeSAResultMappings(self._rows)

    def rollback(self) -> None:
        self.rollbacks += 1

    def close(self) -> None:
        self.closed = True


class _FakeSAAsyncConnection:
    def __init__(self, rows: list[dict[str, Any]], *, use_keys_result: bool = False) -> None:
        self._rows = rows
        self._use_keys_result = use_keys_result
        self.closed = False
        self.rollbacks = 0
        self.executed: list[tuple[str, Any]] = []

    async def exec_driver_sql(self, statement: str, parameters: Any = None) -> Any:
        self.executed.append((statement, parameters))
        if self._use_keys_result:
            cols = list(self._rows[0].keys()) if self._rows else ["id"]
            tuples = [tuple(r[c] for c in cols) for r in self._rows]
            return _FakeSAResultKeysFetchall(cols, tuples)
        return _FakeSAResultMappings(self._rows)

    async def rollback(self) -> None:
        self.rollbacks += 1

    async def close(self) -> None:
        self.closed = True

    async def __aenter__(self) -> _FakeSAAsyncConnection:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()


class _FakeSAAsyncEngine:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows
        self.checked_out: list[_FakeSAAsyncConnection] = []

    def connect(self) -> _FakeSAAsyncConnection:
        conn = _FakeSAAsyncConnection(self._rows)
        self.checked_out.append(conn)
        return conn

    async def dispose(self) -> None:
        return None


class _FakeSAAsyncSession:
    def __init__(self, snapshots: list[list[dict[str, Any]]]) -> None:
        self._snapshots = list(snapshots)
        self.closed = False
        self.rollbacks = 0
        self.attempt = 0

    async def execute(self, statement: str, params: Any = None) -> Any:
        idx = min(self.attempt, len(self._snapshots) - 1)
        rows = self._snapshots[idx]
        return _FakeSAResultMappings(rows)

    async def rollback(self) -> None:
        self.rollbacks += 1
        self.attempt += 1

    async def close(self) -> None:
        self.closed = True


# ---------------------------------------------------------------------------
# Duck-typed asyncpg & psycopg v3 Async Doubles
# ---------------------------------------------------------------------------


class _FakeAsyncpgRecord(Mapping[str, Any]):
    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)


class _FakeAsyncpgConn:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    async def fetch(self, query: str, *args: Any) -> list[_FakeAsyncpgRecord]:
        self.calls.append((query, args))
        return [_FakeAsyncpgRecord(r) for r in self._rows]


class _FakeAsyncpgPoolAcquire:
    def __init__(self, pool: _FakeAsyncpgPool) -> None:
        self._pool = pool

    async def __aenter__(self) -> _FakeAsyncpgConn:
        self._pool.acquired += 1
        return self._pool.conn

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._pool.released += 1


class _FakeAsyncpgPool:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.conn = _FakeAsyncpgConn(rows)
        self.acquired = 0
        self.released = 0

    def acquire(self) -> _FakeAsyncpgPoolAcquire:
        return _FakeAsyncpgPoolAcquire(self)

    # Real asyncpg.Pool also exposes .fetch(); verify .acquire() is preferred
    async def fetch(self, query: str, *args: Any) -> list[_FakeAsyncpgRecord]:
        raise AssertionError("Expected pool.acquire() context manager to be used")


class _FakePsycopgAsyncCursor:
    def __init__(self, conn: _FakePsycopgAsyncConn) -> None:
        self._conn = conn
        self.description: list[Any] = [SimpleNamespace(name="id"), SimpleNamespace(name="status")]
        self.closed = False

    async def execute(self, query: str, params: Any = None) -> None:
        self._conn.executed.append((query, params))

    async def fetchall(self) -> list[tuple[Any, ...]]:
        idx = min(self._conn.rollbacks, len(self._conn.snapshots) - 1)
        return list(self._conn.snapshots[idx])

    async def __aenter__(self) -> _FakePsycopgAsyncCursor:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.closed = True


class _FakePsycopgAsyncConn:
    def __init__(self, snapshots: list[list[tuple[Any, ...]]]) -> None:
        self.snapshots = snapshots
        self.rollbacks = 0
        self.executed: list[tuple[str, Any]] = []
        self.cursors: list[_FakePsycopgAsyncCursor] = []
        self.closed = False

    def cursor(self) -> _FakePsycopgAsyncCursor:
        cur = _FakePsycopgAsyncCursor(self)
        self.cursors.append(cur)
        return cur

    async def rollback(self) -> None:
        self.rollbacks += 1

    async def close(self) -> None:
        self.closed = True


# ---------------------------------------------------------------------------
# Tests: Sync SQLAlchemy Engine / Connection / Session & psycopg sync
# ---------------------------------------------------------------------------


def test_sync_sqlalchemy_engine_connection_session_lifecycle() -> None:
    # 1. Engine checks out and closes connection cleanly
    engine = _FakeSASyncEngine([{"id": 10, "status": "paid"}])
    res_engine = expect_sql_row(
        engine,
        "SELECT id, status FROM orders WHERE id = :id",
        {"id": 10},
        expected={"status": "paid"},
    )
    assert res_engine.passed is True
    assert len(engine.checked_out) == 1
    assert engine.checked_out[0].closed is True

    # 2. Caller-owned Connection is NEVER closed (supports keys()+fetchall())
    conn = _FakeSASyncConnection([{"id": 11, "status": "shipped"}], use_keys_result=True)
    rows = SQLOracle.query_rows(conn, "SELECT id, status FROM orders WHERE id = ?", (11,))
    assert rows == [{"id": 11, "status": "shipped"}]
    assert conn.closed is False

    # 3. Caller-owned Session via .execute() is NEVER closed
    session = _FakeSASyncSession([{"id": 12, "status": "complete"}])
    res_session = expect_sql_row(
        session,
        "SELECT id, status FROM orders",
        expected={"status": "complete"},
    )
    assert res_session.passed is True
    assert session.closed is False
    assert len(session.executed) == 1

    # 4. SQLAlchemy 2.0-style Session exposing .connection().exec_driver_sql()
    sa2_session = _FakeSASyncSession([{"id": 13, "status": "paid"}], expose_connection=True)
    rows_sa2 = SQLOracle.query_rows(sa2_session, "SELECT id, status FROM orders WHERE id = :id", {"id": 13})
    assert rows_sa2 == [{"id": 13, "status": "paid"}]
    assert sa2_session.closed is False
    assert sa2_session._conn.closed is False
    assert len(sa2_session._conn.executed) == 1

    # 5. Passing async handles to sync query_rows fails closed with TypeError
    async_engine = _FakeSAAsyncEngine([{"id": 1}])
    with pytest.raises(TypeError, match="aquery_rows"):
        SQLOracle.query_rows(async_engine, "SELECT 1")

    asyncpg_conn = _FakeAsyncpgConn([{"id": 1}])
    with pytest.raises(TypeError, match="aquery_rows"):
        SQLOracle.query_rows(asyncpg_conn, "SELECT 1")


# ---------------------------------------------------------------------------
# Tests: Async SQLAlchemy, asyncpg, psycopg v3, and Sync Handles in Async
# ---------------------------------------------------------------------------


def test_async_sqlalchemy_engine_connection_and_session_with_polling_rollback() -> None:
    async def _run() -> None:
        # 1. AsyncEngine closes checked-out AsyncConnection automatically
        engine = _FakeSAAsyncEngine([{"id": 1, "tier": "pro"}])
        res = await aexpect_sql_row(
            engine,
            "SELECT id, tier FROM accounts WHERE id = :id",
            {"id": 1},
            expected={"tier": "pro"},
        )
        assert res.passed is True
        assert len(engine.checked_out) == 1
        assert engine.checked_out[0].closed is True

        # 2. Caller-owned AsyncConnection is NEVER closed (keys()+fetchall())
        conn = _FakeSAAsyncConnection([{"id": 2, "tier": "enterprise"}], use_keys_result=True)
        rows = await SQLOracle.aquery_rows(conn, "SELECT id, tier FROM accounts")
        assert rows == [{"id": 2, "tier": "enterprise"}]
        assert conn.closed is False

        # 3. AsyncSession polling invokes `await session.rollback()` when rollback_on_retry=True
        session = _FakeSAAsyncSession(
            snapshots=[
                [{"id": 3, "status": "pending"}],
                [{"id": 3, "status": "pending"}],
                [{"id": 3, "status": "paid"}],
            ]
        )
        polled = await SQLOracle.aexpect_row(
            session,
            "SELECT id, status FROM orders WHERE id = :id",
            {"id": 3},
            expected={"status": "paid"},
            timeout_s=1.0,
            poll_interval_ms=10,
            rollback_on_retry=True,
        )
        assert polled.passed is True
        assert session.rollbacks == 2
        assert session.closed is False
        assert polled.actual["attempts"] == 3

    asyncio.run(_run())


def test_asyncpg_connection_and_pool_support() -> None:
    async def _run() -> None:
        # 1. Direct asyncpg Connection with positional params ($1, $2)
        conn = _FakeAsyncpgConn([{"id": 7, "email": "ada@example.test"}])
        res = await aexpect_sql_row(
            conn,
            "SELECT id, email FROM users WHERE id = $1 AND active = $2",
            (7, True),
            expected={"email": "ada@example.test"},
            predicate=lambda rows: len(rows) == 1,
        )
        assert res.passed is True
        assert conn.calls == [("SELECT id, email FROM users WHERE id = $1 AND active = $2", (7, True))]

        # Mapping params rejected fail-closed on asyncpg
        bad_params = await aexpect_sql_row(
            conn,
            "SELECT id FROM users WHERE id = :id",
            {"id": 7},
            timeout_s=0.5,
            poll_interval_ms=10,
        )
        assert bad_params.passed is False
        assert "failed fast" in bad_params.message
        assert bad_params.actual["attempts"] == 1

        # 2. asyncpg Pool uses `async with pool.acquire() as conn:`
        pool = _FakeAsyncpgPool([{"id": 9, "role": "admin"}])
        pool_rows = await SQLOracle.aquery_rows(pool, "SELECT id, role FROM users WHERE id = $1", (9,))
        assert pool_rows == [{"id": 9, "role": "admin"}]
        assert pool.acquired == 1
        assert pool.released == 1

    asyncio.run(_run())


def test_psycopg_v3_async_connection_and_polling_rollback() -> None:
    async def _run() -> None:
        conn = _FakePsycopgAsyncConn(
            snapshots=[
                [(42, "processing")],
                [(42, "settled")],
            ]
        )

        async def _async_pred(rows: list[dict[str, Any]]) -> bool:
            return rows[0]["id"] == 42

        res = await aexpect_sql_row(
            conn,
            "SELECT id, status FROM transfers WHERE id = %s",
            (42,),
            expected={"status": "settled"},
            predicate=_async_pred,
            timeout_s=1.0,
            poll_interval_ms=10,
            rollback_on_retry=True,
        )
        assert res.passed is True
        assert conn.rollbacks == 1
        assert conn.closed is False
        assert all(cur.closed for cur in conn.cursors)
        assert res.actual["attempts"] == 2

    asyncio.run(_run())


def test_async_oracle_accepts_sync_handles_sqlite_path_fail_fast_and_secret_redaction(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "modern_async.sqlite"
    setup = sqlite3.connect(db_path)
    try:
        setup.execute(
            "CREATE TABLE secrets_tbl (id INTEGER PRIMARY KEY, status TEXT, api_key TEXT)"
        )
        setup.execute(
            "INSERT INTO secrets_tbl (id, status, api_key) VALUES (1, 'pending', 'sk-live-secret9999999999999999')"
        )
        setup.commit()
    finally:
        setup.close()

    async def _run() -> None:
        # 1. SQLite file path works asynchronously (read-only via asyncio.to_thread)
        path_res = await aexpect_sql_row(
            db_path,
            "SELECT id, status, api_key FROM secrets_tbl WHERE id = ?",
            (1,),
            expected={"status": "pending"},
        )
        assert path_res.passed is True
        # Row preview in actual MUST redact secret column values
        assert path_res.actual["rows"][0]["api_key"] == "[REDACTED]"
        assert "sk-live-secret9999999999999999" not in path_res.model_dump_json()

        # 2. Live sqlite3.Connection (default check_same_thread=True) works cleanly in async
        mem_conn = sqlite3.connect(":memory:")
        try:
            mem_conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
            mem_conn.execute("INSERT INTO items (id, name) VALUES (1, 'alpha')")
            mem_conn.commit()
            mem_res = await aexpect_sql_row(
                mem_conn,
                "SELECT id, name FROM items WHERE id = ?",
                (1,),
                expected={"name": "alpha"},
            )
            assert mem_res.passed is True

            # 3. Non-transient SQL syntax error fails fast in 1 attempt and redacts inline secrets
            bad_sql = await aexpect_sql_row(
                mem_conn,
                "SELEC * FORM items -- Bearer super-secret-token-12345",
                timeout_s=1.0,
                poll_interval_ms=10,
            )
            assert bad_sql.passed is False
            assert bad_sql.actual["attempts"] == 1
            assert "failed fast" in bad_sql.message
            assert "super-secret-token-12345" not in bad_sql.message
        finally:
            mem_conn.close()

        # 4. Sync SQLAlchemy Engine works inside aexpect_sql_row via asyncio.to_thread
        sync_engine = _FakeSASyncEngine([{"id": 5, "status": "ok"}])
        sync_in_async = await aexpect_sql_row(
            sync_engine,
            "SELECT id, status FROM orders",
            expected={"status": "ok"},
        )
        assert sync_in_async.passed is True
        assert sync_engine.checked_out[0].closed is True

    asyncio.run(_run())


def test_sql_oracle_close_never_masks_db_errors_and_closes_unused_connection() -> None:
    class _BrokenCursor:
        def execute(self, _q: str, _p: Any = None) -> None:
            raise RuntimeError("deadlock detected")

        def close(self) -> None:
            raise OSError("broken pipe on close")

    class _BrokenConn:
        def cursor(self) -> _BrokenCursor:
            return _BrokenCursor()

    with pytest.raises(RuntimeError, match="deadlock detected"):
        SQLOracle.query_rows(_BrokenConn(), "SELECT 1")

    class _BrokenAsyncCursor:
        async def execute(self, _q: str, _p: Any = None) -> None:
            raise RuntimeError("async deadlock detected")

        async def close(self) -> None:
            raise OSError("async broken pipe on close")

    class _BrokenAsyncConn:
        def cursor(self) -> _BrokenAsyncCursor:
            return _BrokenAsyncCursor()

    with pytest.raises(RuntimeError, match="async deadlock detected"):
        asyncio.run(SQLOracle.aquery_rows(_BrokenAsyncConn(), "SELECT 1"))

    class _UnusedConn:
        def __init__(self) -> None:
            self.closed = False

        def close(self) -> None:
            self.closed = True

    class _SessionWithoutExecDriver:
        def __init__(self) -> None:
            self.conn = _UnusedConn()

        def connection(self) -> _UnusedConn:
            return self.conn

        def execute(self, _query: str) -> _FakeSAResultMappings:
            return _FakeSAResultMappings([{"id": 1}])

    sess = _SessionWithoutExecDriver()
    rows = SQLOracle.query_rows(sess, "SELECT 1")
    assert rows == [{"id": 1}]
    assert sess.conn.closed is True
