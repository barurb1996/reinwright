"""Deterministic Backend State Oracles for Reinwright ("AI Drives, Human Judges").

Provides zero-LLM, zero-dependency deterministic state verifiers:
- :class:`SQLOracle` / :func:`expect_sql_row` / :func:`aexpect_sql_row`
- :class:`WebhookCall` / :class:`WebhookCaptureServer` / :func:`expect_webhook`
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import sqlite3
import time
from collections.abc import Callable, Generator, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote

from reinwright.core._sans_io import _maybe_await, _run_async, _run_sync
from reinwright.harness._webhook_oracle import (
    WebhookCall,
    WebhookCaptureServer,
    _validate_polling_options,
    _with_polling_metadata,
    expect_webhook,
)
from reinwright.harness._webhook_oracle import _matches_pattern as _matches_pattern
from reinwright.harness._webhook_oracle import _redact_webhook_headers as _redact_webhook_headers
from reinwright.redaction import redact_body, redact_inline_secrets
from reinwright.types import AssertionResult

__all__ = [
    "SQLOracle",
    "WebhookCall",
    "WebhookCaptureServer",
    "aexpect_sql_row",
    "expect_sql_row",
    "expect_webhook",
]

_TRANSIENT_SQL_MARKERS = (
    "no such table",
    "relation ",
    "table ",
    "doesn't exist",
    "undefined table",
    "unknown table",
    "database is locked",
    "table is locked",
    "unable to open database file",
    "busy",
    "deadlock",
    "lock wait timeout",
    "serialization failure",
)
_NON_TRANSIENT_OPERATIONAL_MARKERS = (
    "syntax error",
    'near "',
    "near '",
    "unrecognized token",
    "incomplete input",
    "parse error",
    "misuse",
    "no such function",
    "no such column",
    "undefined column",
    "unknown column",
    "column ",
    "function ",
    "operator ",
    "wrong number of arguments",
    "readonly database",
)


def _row_matches_expected(row: Mapping[str, Any], expected: Mapping[str, Any]) -> bool:
    return all(col in row and row[col] == val for col, val in expected.items())


def _is_empty_params(params: Sequence[Any] | Mapping[str, Any] | None) -> bool:
    if params is None:
        return True
    if isinstance(params, (Sequence, Mapping)) and not isinstance(params, (str, bytes, bytearray)):
        return len(params) == 0
    return False


def _is_non_transient_sql_error(exc: Exception) -> bool:
    if isinstance(exc, FileNotFoundError):
        return False
    if isinstance(exc, (ValueError, TypeError)):
        return True
    msg = str(exc).lower()
    if any(marker in msg for marker in _NON_TRANSIENT_OPERATIONAL_MARKERS):
        return True
    if any(marker in msg for marker in _TRANSIENT_SQL_MARKERS):
        return False
    mro_names = {cls.__name__ for cls in type(exc).__mro__}
    return "ProgrammingError" in mro_names or any("SyntaxError" in name for name in mro_names)


def _close_unawaited_coroutine(obj: Any) -> None:
    if inspect.iscoroutine(obj):
        with contextlib.suppress(Exception):
            obj.close()


def _column_name(col: Any) -> str:
    if isinstance(col, str):
        return col
    if isinstance(name := getattr(col, "name", None), str) and name:
        return name
    return str(col[0])


def _rows_to_dicts(columns: Sequence[str], raw_rows: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for raw in raw_rows or ():
        if isinstance(raw, Mapping):
            rows.append({col: raw.get(col) for col in columns})
        elif hasattr(raw, "_mapping"):
            mapping = raw._mapping
            rows.append({col: mapping.get(col) for col in columns})
        else:
            rows.append(dict(zip(columns, raw, strict=False)))
    return rows


def _gen_extract_sqlalchemy_result(
    result: Any, owner: Any
) -> Generator[Any, Any, list[dict[str, Any]]]:
    try:
        if getattr(result, "returns_rows", True) is False:
            return []
        if callable(mappings_fn := getattr(result, "mappings", None)):
            mapped = yield ("call", mappings_fn, ())
            for fetch_attr in ("all", "fetchall"):
                if callable(fetch_fn := getattr(mapped, fetch_attr, None)):
                    raw_mapped = yield ("call", fetch_fn, ())
                    return [dict(r) for r in (raw_mapped or ())]
            return [dict(r) for r in mapped]
        if callable(keys_fn := getattr(result, "keys", None)):
            raw_keys = yield ("call", keys_fn, ())
            columns = [str(k) for k in (raw_keys or ())]
            if not columns:
                return []
            if callable(fetchall_fn := getattr(result, "fetchall", None)):
                raw_rows = yield ("call", fetchall_fn, ())
            elif callable(all_fn := getattr(result, "all", None)):
                raw_rows = yield ("call", all_fn, ())
            else:
                raw_rows = list(result)
            return _rows_to_dicts(columns, raw_rows)
        if description := getattr(result, "description", None):
            columns = [_column_name(col) for col in description]
            fetchall_fn = getattr(result, "fetchall", None)
            raw_rows = (yield ("call", fetchall_fn, ())) if callable(fetchall_fn) else list(result)
            return _rows_to_dicts(columns, raw_rows)
        return []
    finally:
        if result is not owner and callable(close_fn := getattr(result, "close", None)):
            yield ("close_result", close_fn)


def _gen_query_sqlalchemy(
    target: Any, query: str, params: Sequence[Any] | Mapping[str, Any]
) -> Generator[Any, Any, list[dict[str, Any]]]:
    args: tuple[Any, ...] = (query,) if _is_empty_params(params) else (query, params)
    if callable(exec_driver := getattr(target, "exec_driver_sql", None)):
        result = yield ("call", exec_driver, args)
        return (yield from _gen_extract_sqlalchemy_result(result, target))
    if callable(conn_fn := getattr(target, "connection", None)):
        conn = yield ("call", conn_fn, ())
        if callable(conn_exec := getattr(conn, "exec_driver_sql", None)):
            result = yield ("call", conn_exec, args)
            return (yield from _gen_extract_sqlalchemy_result(result, conn))
    if callable(exec_fn := getattr(target, "execute", None)):
        result = yield ("call", exec_fn, args)
        return (yield from _gen_extract_sqlalchemy_result(result, target))
    raise TypeError(f"Unsupported SQL connection/session type: {type(target).__name__}")


def _sync_sa_dispatch(effect: tuple[Any, ...]) -> Any:
    kind = effect[0]
    if kind == "call":
        res = effect[1](*effect[2])
        if inspect.isawaitable(res):
            _close_unawaited_coroutine(res)
            raise TypeError(
                "Async SQL handle requires SQLOracle.aquery_rows() or aexpect_sql_row()."
            )
        return res
    if kind == "close_result":
        if not inspect.iscoroutinefunction(effect[1]):
            with contextlib.suppress(Exception):
                effect[1]()
        return None
    raise AssertionError(f"Unknown sync SQL effect: {kind!r}")  # pragma: no cover


async def _async_sa_dispatch(effect: tuple[Any, ...]) -> Any:
    kind = effect[0]
    if kind == "call":
        return await _maybe_await(effect[1](*effect[2]))
    if kind == "close_result":
        with contextlib.suppress(Exception):
            await _maybe_await(effect[1]())
        return None
    raise AssertionError(f"Unknown async SQL effect: {kind!r}")  # pragma: no cover


def _query_dbapi_cursor_sync(
    conn: Any, query: str, params: Sequence[Any] | Mapping[str, Any]
) -> list[dict[str, Any]]:
    cursor: Any = None
    try:
        cursor = conn.cursor()
        if (
            inspect.isawaitable(cursor)
            or (hasattr(cursor, "__aenter__") and not hasattr(cursor, "__enter__"))
            or inspect.iscoroutinefunction(getattr(cursor, "execute", None))
        ):
            _close_unawaited_coroutine(cursor)
            cursor = None
            raise TypeError(
                "Async SQL connection requires SQLOracle.aquery_rows() or aexpect_sql_row()."
            )
        exec_res = (
            cursor.execute(query) if _is_empty_params(params) else cursor.execute(query, params)
        )
        if inspect.isawaitable(exec_res):
            _close_unawaited_coroutine(exec_res)
            raise TypeError(
                "Async SQL connection requires SQLOracle.aquery_rows() or aexpect_sql_row()."
            )
        if not (description := getattr(cursor, "description", None)):
            return []
        return _rows_to_dicts([_column_name(col) for col in description], cursor.fetchall())
    finally:
        if (
            cursor is not None
            and callable(close_cur := getattr(cursor, "close", None))
            and not inspect.iscoroutinefunction(close_cur)
        ):
            close_cur()


def _query_sqlalchemy_conn_or_session_sync(
    target: Any, query: str, params: Sequence[Any] | Mapping[str, Any]
) -> list[dict[str, Any]]:
    return _run_sync(_gen_query_sqlalchemy(target, query, params), _sync_sa_dispatch)


async def _aquery_sqlalchemy_conn_or_session(
    target: Any, query: str, params: Sequence[Any] | Mapping[str, Any]
) -> list[dict[str, Any]]:
    return await _run_async(_gen_query_sqlalchemy(target, query, params), _async_sa_dispatch)


async def _aquery_asyncpg_conn(
    conn: Any, query: str, params: Sequence[Any] | Mapping[str, Any]
) -> list[dict[str, Any]]:
    fetch_fn = getattr(conn, "fetch", None)
    if not callable(fetch_fn):
        raise TypeError(
            f"Expected asyncpg-compatible connection exposing .fetch(), got {type(conn).__name__}"
        )
    if _is_empty_params(params):
        raw_rows = await _maybe_await(fetch_fn(query))
    elif isinstance(params, Mapping):
        raise TypeError(
            "asyncpg connections require positional sequence parameters (e.g. $1, $2), not a mapping."
        )
    elif isinstance(params, Sequence) and not isinstance(params, (str, bytes, bytearray)):
        raw_rows = await _maybe_await(fetch_fn(query, *params))
    else:
        raw_rows = await _maybe_await(fetch_fn(query, params))

    rows: list[dict[str, Any]] = []
    for raw in raw_rows or ():
        if isinstance(raw, Mapping):
            rows.append(dict(raw))
        elif callable(keys_fn := getattr(raw, "keys", None)):
            rows.append({str(k): raw[k] for k in keys_fn()})
        else:
            rows.append(dict(raw))
    return rows


async def _aextract_cursor_rows(cur: Any) -> list[dict[str, Any]]:
    if not (description := getattr(cur, "description", None)):
        return []
    return _rows_to_dicts(
        [_column_name(col) for col in description], await _maybe_await(cur.fetchall())
    )


async def _aquery_async_cursor_obj(
    cur_or_cm: Any, query: str, params: Sequence[Any] | Mapping[str, Any]
) -> list[dict[str, Any]]:
    empty = _is_empty_params(params)
    if hasattr(cur_or_cm, "__aenter__") and hasattr(cur_or_cm, "__aexit__"):
        async with cur_or_cm as cur:
            await _maybe_await(cur.execute(query) if empty else cur.execute(query, params))
            return await _aextract_cursor_rows(cur)
    cur = await _maybe_await(cur_or_cm)
    try:
        await _maybe_await(cur.execute(query) if empty else cur.execute(query, params))
        return await _aextract_cursor_rows(cur)
    finally:
        if callable(close_fn := getattr(cur, "close", None)):
            await _maybe_await(close_fn())


def _is_async_handle(obj: Any) -> bool:
    if hasattr(obj, "__aenter__"):
        return True
    return any(
        inspect.iscoroutinefunction(getattr(obj, attr, None))
        for attr in (
            "exec_driver_sql",
            "execute",
            "cursor",
            "connection",
            "rollback",
            "close",
            "fetch",
        )
    )


async def _run_sync_with_thread_fallback(fn: Callable[..., Any], *args: Any) -> Any:
    try:
        return await asyncio.to_thread(fn, *args)
    except Exception as exc:
        orig = getattr(exc, "orig", None)
        is_sqlite_prog = isinstance(exc, sqlite3.ProgrammingError) or isinstance(
            orig, sqlite3.ProgrammingError
        )
        mro_names = {c.__name__ for c in type(exc).__mro__}
        if (is_sqlite_prog or "ProgrammingError" in mro_names) and (
            "same thread" in str(exc).lower()
            or (orig is not None and "same thread" in str(orig).lower())
        ):
            return fn(*args)
        raise


class SQLOracle:
    """Deterministic SQL backend state oracle (SQLite, DB-API 2.0, SQLAlchemy, asyncpg, psycopg)."""

    @staticmethod
    def _query_checked_out_sync(
        conn: Any, query: str, params: Sequence[Any] | Mapping[str, Any]
    ) -> list[dict[str, Any]]:
        if isinstance(conn, sqlite3.Connection) or callable(getattr(conn, "cursor", None)):
            return _query_dbapi_cursor_sync(conn, query, params)
        if callable(getattr(conn, "exec_driver_sql", None)) or callable(
            getattr(conn, "execute", None)
        ):
            return _query_sqlalchemy_conn_or_session_sync(conn, query, params)
        raise TypeError(
            f"Checked-out connection must expose .cursor(), .exec_driver_sql(), or .execute(); got {type(conn).__name__}"
        )

    @staticmethod
    async def _aquery_checked_out(
        conn: Any, query: str, params: Sequence[Any] | Mapping[str, Any]
    ) -> list[dict[str, Any]]:
        if callable(getattr(conn, "fetch", None)):
            return await _aquery_asyncpg_conn(conn, query, params)
        if callable(getattr(conn, "exec_driver_sql", None)) or callable(
            getattr(conn, "execute", None)
        ):
            return await _aquery_sqlalchemy_conn_or_session(conn, query, params)
        if callable(getattr(conn, "cursor", None)):
            return await _aquery_async_cursor_obj(conn.cursor(), query, params)
        raise TypeError(
            f"Checked-out async connection must expose .exec_driver_sql(), .execute(), .fetch(), or .cursor(); got {type(conn).__name__}"
        )

    @staticmethod
    def query_rows(
        connection_or_path: Any, query: str, params: Sequence[Any] | Mapping[str, Any] = ()
    ) -> list[dict[str, Any]]:
        """Execute a parameterized SQL *query* and return rows as dictionaries."""
        if not isinstance(query, str) or not query.strip():
            raise ValueError("SQL query must be a non-empty string.")
        if isinstance(connection_or_path, (str, Path)):
            resolved = Path(connection_or_path).expanduser().resolve()
            if not resolved.exists():
                raise FileNotFoundError(f"SQLite database file not found: {resolved}")
            conn: Any = sqlite3.connect(
                f"file:{quote(resolved.as_posix(), safe='/:')}?mode=ro", uri=True
            )
            try:
                return _query_dbapi_cursor_sync(conn, query, params)
            finally:
                conn.close()
        if isinstance(connection_or_path, sqlite3.Connection) or callable(
            getattr(connection_or_path, "cursor", None)
        ):
            return _query_dbapi_cursor_sync(connection_or_path, query, params)
        if callable(getattr(connection_or_path, "exec_driver_sql", None)) or callable(
            getattr(connection_or_path, "execute", None)
        ):
            return _query_sqlalchemy_conn_or_session_sync(connection_or_path, query, params)
        if callable(connect_fn := getattr(connection_or_path, "connect", None)):
            cm = connect_fn()
            if (hasattr(cm, "__aenter__") and not hasattr(cm, "__enter__")) or inspect.isawaitable(
                cm
            ):
                _close_unawaited_coroutine(cm)
                raise TypeError(
                    "Async SQL engine requires SQLOracle.aquery_rows() or aexpect_sql_row()."
                )
            if hasattr(cm, "__enter__") and hasattr(cm, "__exit__"):
                with cm as checked_out:
                    return SQLOracle._query_checked_out_sync(checked_out, query, params)
            try:
                return SQLOracle._query_checked_out_sync(cm, query, params)
            finally:
                if callable(close_fn := getattr(cm, "close", None)):
                    close_fn()
        if callable(getattr(connection_or_path, "acquire", None)) or callable(
            getattr(connection_or_path, "fetch", None)
        ):
            raise TypeError(
                "Async database connection/pool requires SQLOracle.aquery_rows() or aexpect_sql_row()."
            )
        raise TypeError(
            "connection_or_path must be a sqlite3.Connection, a SQLite file path (str | Path), "
            f"a DB-API 2.0 / psycopg connection, or a SQLAlchemy Engine/Connection/Session; got {type(connection_or_path).__name__}"
        )

    @staticmethod
    async def aquery_rows(
        connection_or_path: Any, query: str, params: Sequence[Any] | Mapping[str, Any] = ()
    ) -> list[dict[str, Any]]:
        """Asynchronously execute a parameterized SQL *query* and return rows as dictionaries."""
        if not isinstance(query, str) or not query.strip():
            raise ValueError("SQL query must be a non-empty string.")
        if isinstance(connection_or_path, (str, Path)):
            return await asyncio.to_thread(SQLOracle.query_rows, connection_or_path, query, params)
        if isinstance(connection_or_path, sqlite3.Connection):
            return SQLOracle.query_rows(connection_or_path, query, params)
        if callable(acquire_fn := getattr(connection_or_path, "acquire", None)):
            acquired = acquire_fn()
            if hasattr(acquired, "__aenter__") and hasattr(acquired, "__aexit__"):
                async with acquired as conn:
                    return await _aquery_asyncpg_conn(conn, query, params)
            conn = await _maybe_await(acquired)
            try:
                return await _aquery_asyncpg_conn(conn, query, params)
            finally:
                if callable(release_fn := getattr(connection_or_path, "release", None)):
                    await _maybe_await(release_fn(conn))
        if callable(getattr(connection_or_path, "fetch", None)):
            return await _aquery_asyncpg_conn(connection_or_path, query, params)
        if callable(cursor_fn := getattr(connection_or_path, "cursor", None)):
            mod_name = getattr(type(connection_or_path), "__module__", "") or ""
            if (
                _is_async_handle(connection_or_path)
                or inspect.iscoroutinefunction(cursor_fn)
                or mod_name.startswith(("aiosqlite", "aiomysql", "asyncmy"))
            ):
                return await _aquery_async_cursor_obj(connection_or_path.cursor(), query, params)

            def _exec_sync_conn() -> list[dict[str, Any]] | Any:
                try:
                    cur = connection_or_path.cursor()
                except RuntimeError as exc:
                    err_low = str(exc).lower()
                    if "no running event loop" in err_low or "no current event loop" in err_low:
                        return ("__needs_event_loop__", None)
                    raise
                if (
                    inspect.isawaitable(cur)
                    or hasattr(cur, "__aenter__")
                    or inspect.iscoroutinefunction(getattr(cur, "execute", None))
                ):
                    return ("__async_cursor__", cur)
                try:
                    cur.execute(query) if _is_empty_params(params) else cur.execute(query, params)
                    if not (desc := getattr(cur, "description", None)):
                        return []
                    return _rows_to_dicts([_column_name(col) for col in desc], cur.fetchall())
                finally:
                    if callable(close_cur := getattr(cur, "close", None)):
                        close_cur()

            outcome = await _run_sync_with_thread_fallback(_exec_sync_conn)
            if isinstance(outcome, tuple) and len(outcome) == 2:
                if outcome[0] == "__needs_event_loop__":
                    return await _aquery_async_cursor_obj(
                        connection_or_path.cursor(), query, params
                    )
                if outcome[0] == "__async_cursor__":
                    return await _aquery_async_cursor_obj(outcome[1], query, params)
            return outcome
        if callable(getattr(connection_or_path, "exec_driver_sql", None)) or callable(
            getattr(connection_or_path, "execute", None)
        ):
            if _is_async_handle(connection_or_path):
                return await _aquery_sqlalchemy_conn_or_session(connection_or_path, query, params)
            return await _run_sync_with_thread_fallback(
                _query_sqlalchemy_conn_or_session_sync, connection_or_path, query, params
            )
        if callable(connect_fn := getattr(connection_or_path, "connect", None)):
            dispose_fn = getattr(connection_or_path, "dispose", None)
            if callable(dispose_fn) and not inspect.iscoroutinefunction(dispose_fn):
                return await _run_sync_with_thread_fallback(
                    SQLOracle.query_rows, connection_or_path, query, params
                )
            if _is_async_handle(connection_or_path) or inspect.iscoroutinefunction(connect_fn):
                cm = connect_fn()
            else:

                def _open_and_query_sync() -> Any:
                    try:
                        opened = connect_fn()
                    except RuntimeError as exc:
                        err_low = str(exc).lower()
                        if "no running event loop" in err_low or "no current event loop" in err_low:
                            return ("__needs_event_loop__", None)
                        raise
                    if hasattr(opened, "__aenter__") and hasattr(opened, "__aexit__"):
                        return ("__async_cm__", opened)
                    if inspect.isawaitable(opened):
                        return ("__awaitable__", opened)
                    if hasattr(opened, "__enter__") and hasattr(opened, "__exit__"):
                        with opened as checked_out:
                            return (
                                "__rows__",
                                SQLOracle._query_checked_out_sync(checked_out, query, params),
                            )
                    try:
                        return (
                            "__rows__",
                            SQLOracle._query_checked_out_sync(opened, query, params),
                        )
                    finally:
                        if callable(close_fn := getattr(opened, "close", None)):
                            close_fn()

                tag, payload = await _run_sync_with_thread_fallback(_open_and_query_sync)
                if tag == "__rows__":
                    return list(payload)
                cm = connect_fn() if tag == "__needs_event_loop__" else payload

            if hasattr(cm, "__aenter__") and hasattr(cm, "__aexit__"):
                async with cm as conn:
                    return await SQLOracle._aquery_checked_out(conn, query, params)
            if inspect.isawaitable(cm):
                conn = await cm
                try:
                    return await SQLOracle._aquery_checked_out(conn, query, params)
                finally:
                    if callable(close_fn := getattr(conn, "close", None)):
                        await _maybe_await(close_fn())
            if hasattr(cm, "__enter__") and hasattr(cm, "__exit__"):

                def _run_sync_cm() -> list[dict[str, Any]]:
                    with cm as checked_out:
                        return SQLOracle._query_checked_out_sync(checked_out, query, params)

                return await _run_sync_with_thread_fallback(_run_sync_cm)

            def _run_sync_direct() -> list[dict[str, Any]]:
                try:
                    return SQLOracle._query_checked_out_sync(cm, query, params)
                finally:
                    if callable(close_fn := getattr(cm, "close", None)):
                        close_fn()

            return await _run_sync_with_thread_fallback(_run_sync_direct)
        raise TypeError(
            f"connection_or_path must be a supported sync or async SQL handle; got {type(connection_or_path).__name__}"
        )

    @staticmethod
    def _build_rows_assertion_result(
        rows: list[dict[str, Any]],
        *,
        label: str,
        expected_summary: dict[str, Any],
        expected: Mapping[str, Any] | None,
        min_rows: int,
        max_rows: int | None,
        predicate_error: str | None = None,
        predicate_ok: bool | None = None,
    ) -> AssertionResult:
        matched_rows = (
            [r for r in rows if _row_matches_expected(r, expected)]
            if expected is not None
            else list(rows)
        )
        safe_expected = redact_body(dict(expected)) if expected is not None else None
        matched_count = len(matched_rows)
        errors: list[str] = []
        if matched_count < min_rows:
            if safe_expected is not None:
                if not rows:
                    errors.append(
                        f"expected at least {min_rows} row(s) matching {safe_expected!r}, but query returned 0 row(s)"
                    )
                else:
                    errors.append(
                        f"expected at least {min_rows} row(s) matching {safe_expected!r}, "
                        f"matched {matched_count} of {len(rows)} returned row(s); actual rows: {redact_body(rows[:3])!r}"
                    )
            else:
                errors.append(f"expected at least {min_rows} row(s), returned {matched_count}")
        if max_rows is not None and matched_count > max_rows:
            if safe_expected is not None:
                errors.append(
                    f"expected at most {max_rows} row(s) matching {safe_expected!r}, matched {matched_count}"
                )
            else:
                errors.append(f"expected at most {max_rows} row(s), returned {matched_count}")
        if predicate_error is not None:
            errors.append(predicate_error)
        elif predicate_ok is False:
            errors.append(
                f"predicate returned False for {matched_count} matched row(s): {redact_body(matched_rows[:3])!r}"
            )

        passed = not errors
        message = (
            (
                f"SQL oracle matched {matched_count} row(s) satisfying {safe_expected!r} (out of {len(rows)} returned)."
                if safe_expected is not None
                else f"SQL oracle returned {matched_count} row(s) satisfying expectation."
            )
            if passed
            else "; ".join(errors)
        )
        return AssertionResult(
            name=label,
            category="state",
            passed=passed,
            message=message,
            expected=expected_summary,
            actual={
                "row_count": len(rows),
                "matched_count": matched_count,
                "rows": redact_body(rows[:10]),
            },
        )

    @staticmethod
    def _prepare_expectation(
        query: str,
        *,
        expected: Mapping[str, Any] | None,
        min_rows: int,
        max_rows: int | None,
        name: str | None,
        timeout_s: float,
        poll_interval_ms: int,
    ) -> tuple[str, dict[str, Any]]:
        if min_rows < 0:
            raise ValueError("min_rows must be >= 0.")
        if max_rows is not None and max_rows < 0:
            raise ValueError("max_rows must be >= 0.")
        _validate_polling_options(timeout_s, poll_interval_ms)
        compact = redact_inline_secrets(
            " ".join(query.split()) if isinstance(query, str) else str(query)
        )
        label = (
            redact_inline_secrets(name)
            if name is not None
            else f"sql:{compact if len(compact) <= 80 else f'{compact[:77]}...'}"
        )
        summary: dict[str, Any] = {"min_rows": min_rows}
        if max_rows is not None:
            summary["max_rows"] = max_rows
        if expected is not None:
            summary["expected"] = redact_body(dict(expected))
        return label, summary

    @classmethod
    def _gen_expect_row(
        cls,
        connection_or_path: Any,
        query: str,
        params: Sequence[Any] | Mapping[str, Any],
        *,
        expected: Mapping[str, Any] | None,
        min_rows: int,
        max_rows: int | None,
        predicate: Callable[[list[dict[str, Any]]], Any] | None,
        name: str | None,
        timeout_s: float,
        poll_interval_ms: int,
        rollback_on_retry: bool | None,
    ) -> Generator[Any, Any, AssertionResult]:
        label, expected_summary = cls._prepare_expectation(
            query,
            expected=expected,
            min_rows=min_rows,
            max_rows=max_rows,
            name=name,
            timeout_s=timeout_s,
            poll_interval_ms=poll_interval_ms,
        )

        def _gen_attempt() -> Generator[Any, Any, tuple[AssertionResult, bool]]:
            try:
                rows: list[dict[str, Any]] = yield ("query", connection_or_path, query, params)
            except Exception as exc:
                return (
                    AssertionResult(
                        name=label,
                        category="state",
                        passed=False,
                        message=f"SQL oracle query failed: {redact_inline_secrets(str(exc))}",
                        expected=expected_summary,
                        actual=None,
                    ),
                    _is_non_transient_sql_error(exc),
                )
            matched = (
                [r for r in rows if _row_matches_expected(r, expected)]
                if expected is not None
                else list(rows)
            )
            pred_err: str | None = None
            pred_ok: bool | None = None
            if predicate is not None:
                try:
                    pred_ok = bool((yield ("predicate", predicate, matched)))
                except Exception as exc:
                    pred_err = (
                        f"predicate raised {type(exc).__name__}: {redact_inline_secrets(str(exc))}"
                    )
            return (
                cls._build_rows_assertion_result(
                    rows,
                    label=label,
                    expected_summary=expected_summary,
                    expected=expected,
                    min_rows=min_rows,
                    max_rows=max_rows,
                    predicate_error=pred_err,
                    predicate_ok=pred_ok,
                ),
                False,
            )

        if timeout_s == 0.0:
            res, _ = yield from _gen_attempt()
            return res

        start = time.monotonic()
        deadline = start + timeout_s
        interval_s = poll_interval_ms / 1000.0
        attempts = 0
        has_live_conn = not isinstance(connection_or_path, (str, Path))
        should_rollback = bool(rollback_on_retry)
        while True:
            attempts += 1
            result, fail_fast = yield from _gen_attempt()
            now = time.monotonic()
            elapsed = max(0.0, now - start)
            if result.passed:
                return _with_polling_metadata(result, attempts=attempts, elapsed_s=elapsed)
            if fail_fast:
                return _with_polling_metadata(
                    result, attempts=attempts, elapsed_s=elapsed, failed_fast=True
                )
            if has_live_conn and should_rollback:
                yield ("rollback", connection_or_path)
            if (remaining := deadline - now) <= 0.0:
                return _with_polling_metadata(result, attempts=attempts, elapsed_s=elapsed)
            yield ("sleep", min(interval_s, max(0.0, remaining)))

    @classmethod
    def expect_row(
        cls,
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
        """Execute *query* and deterministically assert row content, counts, and predicates."""

        def _dispatch(effect: tuple[Any, ...]) -> Any:
            kind = effect[0]
            if kind == "query":
                return cls.query_rows(effect[1], effect[2], effect[3])
            if kind == "predicate":
                return effect[1](effect[2])
            if kind == "rollback":
                if callable(rb := getattr(effect[1], "rollback", None)):
                    with contextlib.suppress(Exception):
                        rb()
                return None
            if kind == "sleep":
                time.sleep(effect[1])
                return None
            raise AssertionError(f"Unknown sync oracle effect: {kind!r}")  # pragma: no cover

        return _run_sync(
            cls._gen_expect_row(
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
            ),
            _dispatch,
        )

    @classmethod
    async def aexpect_row(
        cls,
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
        """Asynchronously execute *query* and deterministically assert row content and predicates."""

        async def _adispatch(effect: tuple[Any, ...]) -> Any:
            kind = effect[0]
            if kind == "query":
                return await cls.aquery_rows(effect[1], effect[2], effect[3])
            if kind == "predicate":
                return await _maybe_await(effect[1](effect[2]))
            if kind == "rollback":
                if callable(rb := getattr(effect[1], "rollback", None)):
                    with contextlib.suppress(Exception):
                        if inspect.iscoroutinefunction(rb):
                            await rb()
                        else:
                            await _maybe_await(await _run_sync_with_thread_fallback(rb))
                return None
            if kind == "sleep":
                await asyncio.sleep(effect[1])
                return None
            raise AssertionError(f"Unknown async oracle effect: {kind!r}")  # pragma: no cover

        return await _run_async(
            cls._gen_expect_row(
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
            ),
            _adispatch,
        )


def expect_sql_row(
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
    """Convenience wrapper delegating to :meth:`SQLOracle.expect_row`."""
    return SQLOracle.expect_row(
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


async def aexpect_sql_row(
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
    """Async convenience wrapper delegating to :meth:`SQLOracle.aexpect_row`."""
    return await SQLOracle.aexpect_row(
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
