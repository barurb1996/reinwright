"""Deterministic Backend State Oracles for Reinwright ("AI Drives, Human Judges").

Provides zero-LLM, zero-dependency deterministic state verifiers:
- :class:`SQLOracle` / :func:`expect_sql_row` / :func:`aexpect_sql_row`: verifies
  persisted SQL rows via ``sqlite3.Connection``, read-only SQLite file paths,
  DB-API 2.0 / ``psycopg`` sync & async connections, duck-typed SQLAlchemy
  sync/async ``Engine``/``Connection``/``Session``, and ``asyncpg`` connections/pools.
- :class:`WebhookCaptureServer` / :func:`expect_webhook`: spins up an ephemeral local
  HTTP capture server (supporting both ``with`` and ``async with``) with automatic
  secret-header redaction to assert outbound webhooks.
"""

from __future__ import annotations

import asyncio
import contextlib
import fnmatch
import hashlib
import hmac
import inspect
import json
import math
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, TypeAdapter, ValidationError

from reinwright.harness._http_server_common import (
    DEFAULT_MAX_BODY_BYTES as _DEFAULT_MAX_WEBHOOK_BODY_BYTES,
)
from reinwright.harness._http_server_common import (
    DEFAULT_SOCKET_TIMEOUT as _DEFAULT_SOCKET_TIMEOUT,
)
from reinwright.harness._http_server_common import (
    BaseDispatchHTTPHandler,
    PayloadTooLargeError,
    create_silent_http_server,
    decode_json_or_text,
    format_http_url,
    read_http_request_body,
    send_http_response,
    send_json_error,
)
from reinwright.harness._http_server_common import (
    redact_http_headers as _redact_webhook_headers,
)
from reinwright.redaction import redact_body, redact_inline_secrets, redact_url
from reinwright.types import AssertionResult, utc_now

__all__ = [
    "SQLOracle",
    "WebhookCall",
    "WebhookCaptureServer",
    "aexpect_sql_row",
    "expect_sql_row",
    "expect_webhook",
]

_REGEX_ONLY_TOKENS = (".*", ".+", "\\", "^", "$", "(", ")", "{", "}", "|", "+")


def _schema_name(schema: Any) -> str:
    name = getattr(schema, "__name__", None)
    if isinstance(name, str) and name:
        return name
    return str(schema)


def _matches_pattern(text: str, pattern: str) -> bool:
    """Match *text* against a substring, glob (``fnmatch``), or regex *pattern*."""
    if not pattern:
        return True
    if pattern in text:
        return True

    has_glob = "*" in pattern or "?" in pattern or ("[" in pattern and "]" in pattern)
    has_regex_only = any(tok in pattern for tok in _REGEX_ONLY_TOKENS)
    if has_glob and not has_regex_only:
        return fnmatch.fnmatchcase(text, pattern) or fnmatch.fnmatchcase(text, f"*{pattern}*")

    try:
        if re.search(pattern, text) is not None:
            return True
    except re.error:
        return fnmatch.fnmatchcase(text, pattern)

    return False


def _validate_schema(schema: Any, payload: Any) -> str | None:
    """Validate *payload* against a Pydantic model or TypeAdapter-compatible schema."""
    data = payload
    if isinstance(payload, str) and schema is not str:
        try:
            data = json.loads(payload)
        except json.JSONDecodeError as exc:
            return f"invalid JSON payload: {exc.msg}"

    try:
        TypeAdapter(schema).validate_python(data)
    except ValidationError as exc:
        parts: list[str] = []
        for err in exc.errors():
            loc = ".".join(str(segment) for segment in err.get("loc", ())) or "<root>"
            parts.append(f"{loc}: {err.get('msg', 'validation failed')}")
        return "; ".join(parts)
    except Exception as exc:
        return f"schema validation error: {exc}"
    return None


def _row_matches_expected(row: Mapping[str, Any], expected: Mapping[str, Any]) -> bool:
    """Return True when every ``(column, value)`` pair in *expected* matches *row*."""
    return all(col in row and row[col] == val for col, val in expected.items())


def _validate_polling_options(timeout_s: float, poll_interval_ms: int) -> None:
    """Validate eventual-consistency polling parameters."""
    if isinstance(timeout_s, bool) or not math.isfinite(timeout_s) or timeout_s < 0.0:
        raise ValueError("timeout_s must be a finite number >= 0.0.")
    if isinstance(poll_interval_ms, bool) or poll_interval_ms < 1:
        raise ValueError("poll_interval_ms must be >= 1.")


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

_ALLOWED_HMAC_ALGORITHMS: frozenset[str] = frozenset(
    name.lower()
    for name in (hashlib.algorithms_guaranteed | hashlib.algorithms_available)
    if not name.lower().startswith("shake_")
)


def _is_empty_params(params: Sequence[Any] | Mapping[str, Any] | None) -> bool:
    """Return True when *params* is empty and should be omitted from ``cursor.execute``."""
    if params is None:
        return True
    if isinstance(params, (Sequence, Mapping)) and not isinstance(params, (str, bytes, bytearray)):
        return len(params) == 0
    return False


def _is_non_transient_sql_error(exc: Exception) -> bool:
    """Return True for non-transient SQL errors that should fail fast during polling."""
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


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def _close_unawaited_coroutine(obj: Any) -> None:
    if inspect.iscoroutine(obj):
        with contextlib.suppress(Exception):
            obj.close()


def _column_name(col: Any) -> str:
    if isinstance(col, str):
        return col
    name = getattr(col, "name", None)
    if isinstance(name, str) and name:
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


def _extract_sqlalchemy_result_sync(result: Any, owner: Any) -> list[dict[str, Any]]:
    if inspect.isawaitable(result):
        _close_unawaited_coroutine(result)
        raise TypeError(
            "Async SQL handle requires SQLOracle.aquery_rows() or aexpect_sql_row()."
        )
    try:
        if getattr(result, "returns_rows", True) is False:
            return []
        mappings_fn = getattr(result, "mappings", None)
        if callable(mappings_fn):
            mapped = mappings_fn()
            all_fn = getattr(mapped, "all", None)
            if callable(all_fn):
                return [dict(r) for r in (all_fn() or ())]
            fetchall_fn = getattr(mapped, "fetchall", None)
            if callable(fetchall_fn):
                return [dict(r) for r in (fetchall_fn() or ())]
            return [dict(r) for r in mapped]
        keys_fn = getattr(result, "keys", None)
        if callable(keys_fn):
            columns = [str(k) for k in keys_fn()]
            if not columns:
                return []
            fetchall_fn = getattr(result, "fetchall", None)
            all_fn = getattr(result, "all", None)
            if callable(fetchall_fn):
                raw_rows = fetchall_fn()
            elif callable(all_fn):
                raw_rows = all_fn()
            else:
                raw_rows = list(result)
            return _rows_to_dicts(columns, raw_rows)
        description = getattr(result, "description", None)
        if description:
            columns = [_column_name(col) for col in description]
            fetchall_fn = getattr(result, "fetchall", None)
            raw_rows = fetchall_fn() if callable(fetchall_fn) else list(result)
            return _rows_to_dicts(columns, raw_rows)
        return []
    finally:
        if result is not owner:
            close_fn = getattr(result, "close", None)
            if callable(close_fn) and not inspect.iscoroutinefunction(close_fn):
                with contextlib.suppress(Exception):
                    close_fn()


async def _aextract_sqlalchemy_result(result: Any, owner: Any) -> list[dict[str, Any]]:
    try:
        if getattr(result, "returns_rows", True) is False:
            return []
        mappings_fn = getattr(result, "mappings", None)
        if callable(mappings_fn):
            mapped = await _maybe_await(mappings_fn())
            all_fn = getattr(mapped, "all", None)
            if callable(all_fn):
                raw_mapped = await _maybe_await(all_fn())
                return [dict(r) for r in (raw_mapped or ())]
            fetchall_fn = getattr(mapped, "fetchall", None)
            if callable(fetchall_fn):
                raw_mapped = await _maybe_await(fetchall_fn())
                return [dict(r) for r in (raw_mapped or ())]
            return [dict(r) for r in mapped]
        keys_fn = getattr(result, "keys", None)
        if callable(keys_fn):
            raw_keys = await _maybe_await(keys_fn())
            columns = [str(k) for k in (raw_keys or ())]
            if not columns:
                return []
            fetchall_fn = getattr(result, "fetchall", None)
            all_fn = getattr(result, "all", None)
            if callable(fetchall_fn):
                raw_rows = await _maybe_await(fetchall_fn())
            elif callable(all_fn):
                raw_rows = await _maybe_await(all_fn())
            else:
                raw_rows = list(result)
            return _rows_to_dicts(columns, raw_rows)
        description = getattr(result, "description", None)
        if description:
            columns = [_column_name(col) for col in description]
            fetchall_fn = getattr(result, "fetchall", None)
            raw_rows = await _maybe_await(fetchall_fn()) if callable(fetchall_fn) else list(result)
            return _rows_to_dicts(columns, raw_rows)
        return []
    finally:
        if result is not owner:
            close_fn = getattr(result, "close", None)
            if callable(close_fn):
                with contextlib.suppress(Exception):
                    await _maybe_await(close_fn())


def _query_dbapi_cursor_sync(
    conn: Any,
    query: str,
    params: Sequence[Any] | Mapping[str, Any],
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
        if _is_empty_params(params):
            exec_res = cursor.execute(query)
        else:
            exec_res = cursor.execute(query, params)
        if inspect.isawaitable(exec_res):
            _close_unawaited_coroutine(exec_res)
            raise TypeError(
                "Async SQL connection requires SQLOracle.aquery_rows() or aexpect_sql_row()."
            )
        description = getattr(cursor, "description", None)
        if not description:
            return []
        columns = [_column_name(col) for col in description]
        raw_rows = cursor.fetchall()
        return _rows_to_dicts(columns, raw_rows)
    finally:
        if cursor is not None:
            close_cursor = getattr(cursor, "close", None)
            if callable(close_cursor) and not inspect.iscoroutinefunction(close_cursor):
                close_cursor()


def _query_sqlalchemy_conn_or_session_sync(
    target: Any,
    query: str,
    params: Sequence[Any] | Mapping[str, Any],
) -> list[dict[str, Any]]:
    empty = _is_empty_params(params)
    exec_driver = getattr(target, "exec_driver_sql", None)
    if callable(exec_driver):
        result = exec_driver(query) if empty else exec_driver(query, params)
        return _extract_sqlalchemy_result_sync(result, target)

    # SQLAlchemy 2.0 Session exposes `.connection()` returning a Connection with `.exec_driver_sql`.
    conn_fn = getattr(target, "connection", None)
    if callable(conn_fn):
        conn = conn_fn()
        if inspect.isawaitable(conn):
            _close_unawaited_coroutine(conn)
            raise TypeError(
                "Async SQL session requires SQLOracle.aquery_rows() or aexpect_sql_row()."
            )
        conn_exec = getattr(conn, "exec_driver_sql", None)
        if callable(conn_exec):
            result = conn_exec(query) if empty else conn_exec(query, params)
            return _extract_sqlalchemy_result_sync(result, conn)

    exec_fn = getattr(target, "execute", None)
    if callable(exec_fn):
        result = exec_fn(query) if empty else exec_fn(query, params)
        return _extract_sqlalchemy_result_sync(result, target)

    raise TypeError(
        f"Unsupported SQL connection/session type: {type(target).__name__}"
    )


async def _aquery_asyncpg_conn(
    conn: Any,
    query: str,
    params: Sequence[Any] | Mapping[str, Any],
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
            "asyncpg connections require positional sequence parameters (e.g. $1, $2), "
            "not a mapping."
        )
    elif isinstance(params, Sequence) and not isinstance(params, (str, bytes, bytearray)):
        raw_rows = await _maybe_await(fetch_fn(query, *params))
    else:
        raw_rows = await _maybe_await(fetch_fn(query, params))

    rows: list[dict[str, Any]] = []
    for raw in raw_rows or ():
        if isinstance(raw, Mapping):
            rows.append(dict(raw))
        else:
            keys_fn = getattr(raw, "keys", None)
            if callable(keys_fn):
                rows.append({str(k): raw[k] for k in keys_fn()})
            else:
                rows.append(dict(raw))
    return rows


async def _aextract_cursor_rows(cur: Any) -> list[dict[str, Any]]:
    description = getattr(cur, "description", None)
    if not description:
        return []
    columns = [_column_name(col) for col in description]
    raw_rows = await _maybe_await(cur.fetchall())
    return _rows_to_dicts(columns, raw_rows)


async def _aquery_async_cursor_obj(
    cur_or_cm: Any,
    query: str,
    params: Sequence[Any] | Mapping[str, Any],
) -> list[dict[str, Any]]:
    empty = _is_empty_params(params)
    if hasattr(cur_or_cm, "__aenter__") and hasattr(cur_or_cm, "__aexit__"):
        async with cur_or_cm as cur:
            if empty:
                await _maybe_await(cur.execute(query))
            else:
                await _maybe_await(cur.execute(query, params))
            return await _aextract_cursor_rows(cur)

    cur = await _maybe_await(cur_or_cm)
    try:
        if empty:
            await _maybe_await(cur.execute(query))
        else:
            await _maybe_await(cur.execute(query, params))
        return await _aextract_cursor_rows(cur)
    finally:
        close_fn = getattr(cur, "close", None)
        if callable(close_fn):
            await _maybe_await(close_fn())


async def _aquery_sqlalchemy_conn_or_session(
    target: Any,
    query: str,
    params: Sequence[Any] | Mapping[str, Any],
) -> list[dict[str, Any]]:
    empty = _is_empty_params(params)
    exec_driver = getattr(target, "exec_driver_sql", None)
    if callable(exec_driver):
        result = await _maybe_await(exec_driver(query) if empty else exec_driver(query, params))
        return await _aextract_sqlalchemy_result(result, target)

    conn_fn = getattr(target, "connection", None)
    if callable(conn_fn):
        conn = await _maybe_await(conn_fn())
        conn_exec = getattr(conn, "exec_driver_sql", None)
        if callable(conn_exec):
            result = await _maybe_await(conn_exec(query) if empty else conn_exec(query, params))
            return await _aextract_sqlalchemy_result(result, conn)

    exec_fn = getattr(target, "execute", None)
    if callable(exec_fn):
        result = await _maybe_await(exec_fn(query) if empty else exec_fn(query, params))
        return await _aextract_sqlalchemy_result(result, target)

    raise TypeError(
        f"Unsupported async SQL connection/session type: {type(target).__name__}"
    )


def _is_async_handle(obj: Any) -> bool:
    """Return True if *obj* exposes coroutine SQL lifecycle methods or async context entry."""
    if hasattr(obj, "__aenter__"):
        return True
    for attr in ("exec_driver_sql", "execute", "cursor", "connection", "rollback", "close", "fetch"):
        fn = getattr(obj, attr, None)
        if inspect.iscoroutinefunction(fn):
            return True
    return False


async def _run_sync_with_thread_fallback(fn: Callable[..., Any], *args: Any) -> Any:
    """Run synchronous DB I/O in a worker thread, falling back cleanly on sqlite3 thread-affinity errors."""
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


def _with_polling_metadata(
    result: AssertionResult,
    *,
    attempts: int,
    elapsed_s: float,
    failed_fast: bool = False,
) -> AssertionResult:
    """Return a copy of *result* enriched with polling attempt count and elapsed time."""
    if result.passed:
        message = f"{result.message} (matched after {attempts} attempt(s) in {elapsed_s:.2f}s)"
    elif failed_fast:
        message = (
            f"{result.message} (failed fast after {attempts} attempt(s) in {elapsed_s:.2f}s)"
        )
    else:
        message = (
            f"{result.message} (timed out after {elapsed_s:.2f}s across {attempts} attempt(s))"
        )

    if isinstance(result.actual, dict):
        actual: dict[str, Any] = {
            **result.actual,
            "attempts": attempts,
            "elapsed_s": round(elapsed_s, 3),
        }
    elif result.actual is None:
        actual = {
            "attempts": attempts,
            "elapsed_s": round(elapsed_s, 3),
        }
    else:
        actual = {
            "value": result.actual,
            "attempts": attempts,
            "elapsed_s": round(elapsed_s, 3),
        }

    return result.model_copy(update={"message": message, "actual": actual})


class SQLOracle:
    """Deterministic SQL backend state oracle (SQLite, DB-API 2.0, SQLAlchemy, asyncpg, psycopg)."""

    @staticmethod
    def _query_checked_out_sync(
        conn: Any,
        query: str,
        params: Sequence[Any] | Mapping[str, Any],
    ) -> list[dict[str, Any]]:
        if isinstance(conn, sqlite3.Connection) or callable(getattr(conn, "cursor", None)):
            return _query_dbapi_cursor_sync(conn, query, params)
        if callable(getattr(conn, "exec_driver_sql", None)) or callable(
            getattr(conn, "execute", None)
        ):
            return _query_sqlalchemy_conn_or_session_sync(conn, query, params)
        raise TypeError(
            "Checked-out connection must expose .cursor(), .exec_driver_sql(), or .execute(); "
            f"got {type(conn).__name__}"
        )

    @staticmethod
    async def _aquery_checked_out(
        conn: Any,
        query: str,
        params: Sequence[Any] | Mapping[str, Any],
    ) -> list[dict[str, Any]]:
        if callable(getattr(conn, "fetch", None)):
            return await _aquery_asyncpg_conn(conn, query, params)
        if callable(getattr(conn, "exec_driver_sql", None)) or callable(
            getattr(conn, "execute", None)
        ):
            return await _aquery_sqlalchemy_conn_or_session(conn, query, params)
        if callable(getattr(conn, "cursor", None)):
            cur = conn.cursor()
            return await _aquery_async_cursor_obj(cur, query, params)
        raise TypeError(
            "Checked-out async connection must expose .exec_driver_sql(), .execute(), .fetch(), "
            f"or .cursor(); got {type(conn).__name__}"
        )

    @staticmethod
    def query_rows(
        connection_or_path: Any,
        query: str,
        params: Sequence[Any] | Mapping[str, Any] = (),
    ) -> list[dict[str, Any]]:
        """Execute a parameterized SQL *query* and return rows as dictionaries.

        Supports (purely via duck-typing, zero extra dependencies):
        1. ``sqlite3.Connection``
        2. ``Path`` or ``str`` path to an existing SQLite database file (opened strictly
           read-only via SQLite URI ``?mode=ro`` and closed cleanly in ``finally``).
        3. Any DB-API 2.0 or ``psycopg`` sync connection exposing ``.cursor()``.
        4. SQLAlchemy sync ``Engine`` (exposing ``.connect()``, checked-out connection
           closed automatically), ``Connection``, and ``Session`` (caller-owned, never closed).
        """
        if not isinstance(query, str) or not query.strip():
            raise ValueError("SQL query must be a non-empty string.")

        if isinstance(connection_or_path, (str, Path)):
            resolved = Path(connection_or_path).expanduser().resolve()
            if not resolved.exists():
                raise FileNotFoundError(f"SQLite database file not found: {resolved}")
            quoted_path = quote(resolved.as_posix(), safe="/:")
            conn: Any = sqlite3.connect(f"file:{quoted_path}?mode=ro", uri=True)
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

        connect_fn = getattr(connection_or_path, "connect", None)
        if callable(connect_fn):
            cm = connect_fn()
            if hasattr(cm, "__aenter__") and not hasattr(cm, "__enter__"):
                raise TypeError(
                    "Async SQL engine requires SQLOracle.aquery_rows() or aexpect_sql_row()."
                )
            if inspect.isawaitable(cm):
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
                close_fn = getattr(cm, "close", None)
                if callable(close_fn):
                    close_fn()

        if callable(getattr(connection_or_path, "acquire", None)) or callable(
            getattr(connection_or_path, "fetch", None)
        ):
            raise TypeError(
                "Async database connection/pool requires SQLOracle.aquery_rows() or "
                "aexpect_sql_row()."
            )

        raise TypeError(
            "connection_or_path must be a sqlite3.Connection, a SQLite file path "
            "(str | Path), a DB-API 2.0 / psycopg connection exposing .cursor(), or a "
            "SQLAlchemy Engine/Connection/Session; "
            f"got {type(connection_or_path).__name__}"
        )

    @staticmethod
    async def aquery_rows(
        connection_or_path: Any,
        query: str,
        params: Sequence[Any] | Mapping[str, Any] = (),
    ) -> list[dict[str, Any]]:
        """Asynchronously execute a parameterized SQL *query* and return rows as dictionaries.

        Supports (purely via duck-typing, zero extra dependencies):
        1. SQLAlchemy async ``AsyncEngine`` (``async with engine.connect() as conn:``),
           ``AsyncConnection``, and ``AsyncSession``.
        2. ``asyncpg`` connections (``await conn.fetch(query, *params)``) and pools
           (``async with pool.acquire() as conn:``).
        3. ``psycopg`` v3 ``AsyncConnection`` (``async with conn.cursor() as cur:``).
        4. All synchronous handles supported by :meth:`query_rows` (SQLite file paths,
           ``sqlite3.Connection``, DB-API 2.0 / ``psycopg`` sync, SQLAlchemy sync
           ``Engine``/``Connection``/``Session``), running blocking I/O via
           :func:`asyncio.to_thread` when safe.
        """
        if not isinstance(query, str) or not query.strip():
            raise ValueError("SQL query must be a non-empty string.")

        # 1. SQLite file path -> offload read-only open/query/close to worker thread
        if isinstance(connection_or_path, (str, Path)):
            return await asyncio.to_thread(SQLOracle.query_rows, connection_or_path, query, params)

        # 2. Live sqlite3.Connection -> run directly to respect check_same_thread affinity
        if isinstance(connection_or_path, sqlite3.Connection):
            return SQLOracle.query_rows(connection_or_path, query, params)

        # 3. asyncpg Pool (.acquire())
        acquire_fn = getattr(connection_or_path, "acquire", None)
        if callable(acquire_fn):
            acquired = acquire_fn()
            if hasattr(acquired, "__aenter__") and hasattr(acquired, "__aexit__"):
                async with acquired as conn:
                    return await _aquery_asyncpg_conn(conn, query, params)
            conn = await _maybe_await(acquired)
            try:
                return await _aquery_asyncpg_conn(conn, query, params)
            finally:
                release_fn = getattr(connection_or_path, "release", None)
                if callable(release_fn):
                    await _maybe_await(release_fn(conn))

        # 4. asyncpg Connection (.fetch())
        if callable(getattr(connection_or_path, "fetch", None)):
            return await _aquery_asyncpg_conn(connection_or_path, query, params)

        # 5. psycopg v3 AsyncConnection or sync DB-API connection (.cursor())
        if callable(getattr(connection_or_path, "cursor", None)):
            if _is_async_handle(connection_or_path):
                cur = connection_or_path.cursor()
                return await _aquery_async_cursor_obj(cur, query, params)
            # Probe cursor in case a lightweight fake async connection only defines cursor()
            cur = connection_or_path.cursor()
            if (
                inspect.isawaitable(cur)
                or hasattr(cur, "__aenter__")
                or inspect.iscoroutinefunction(getattr(cur, "execute", None))
            ):
                return await _aquery_async_cursor_obj(cur, query, params)

            def _exec_sync_cursor() -> list[dict[str, Any]]:
                try:
                    if _is_empty_params(params):
                        cur.execute(query)
                    else:
                        cur.execute(query, params)
                    description = getattr(cur, "description", None)
                    if not description:
                        return []
                    columns = [_column_name(col) for col in description]
                    raw_rows = cur.fetchall()
                    return _rows_to_dicts(columns, raw_rows)
                finally:
                    close_cursor = getattr(cur, "close", None)
                    if callable(close_cursor):
                        close_cursor()

            return await _run_sync_with_thread_fallback(_exec_sync_cursor)

        # 6. SQLAlchemy AsyncConnection / AsyncSession or sync Connection / Session
        if callable(getattr(connection_or_path, "exec_driver_sql", None)) or callable(
            getattr(connection_or_path, "execute", None)
        ):
            if _is_async_handle(connection_or_path):
                return await _aquery_sqlalchemy_conn_or_session(connection_or_path, query, params)
            return await _run_sync_with_thread_fallback(
                _query_sqlalchemy_conn_or_session_sync,
                connection_or_path,
                query,
                params,
            )

        # 7. SQLAlchemy AsyncEngine or sync Engine (.connect())
        connect_fn = getattr(connection_or_path, "connect", None)
        if callable(connect_fn):
            dispose_fn = getattr(connection_or_path, "dispose", None)
            if callable(dispose_fn) and not inspect.iscoroutinefunction(dispose_fn):
                return await _run_sync_with_thread_fallback(
                    SQLOracle.query_rows,
                    connection_or_path,
                    query,
                    params,
                )
            cm = connect_fn()
            if hasattr(cm, "__aenter__") and hasattr(cm, "__aexit__"):
                async with cm as conn:
                    return await SQLOracle._aquery_checked_out(conn, query, params)
            if inspect.isawaitable(cm):
                conn = await cm
                try:
                    return await SQLOracle._aquery_checked_out(conn, query, params)
                finally:
                    close_fn = getattr(conn, "close", None)
                    if callable(close_fn):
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
                    close_fn = getattr(cm, "close", None)
                    if callable(close_fn):
                        close_fn()

            return await _run_sync_with_thread_fallback(_run_sync_direct)

        raise TypeError(
            "connection_or_path must be a supported sync or async SQL handle "
            "(SQLite path/connection, DB-API 2.0 / psycopg, SQLAlchemy sync/async "
            "Engine/Connection/Session, or asyncpg connection/pool); "
            f"got {type(connection_or_path).__name__}"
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
        if expected is not None:
            matched_rows = [row for row in rows if _row_matches_expected(row, expected)]
        else:
            matched_rows = list(rows)

        safe_expected = redact_body(dict(expected)) if expected is not None else None
        safe_rows_preview = redact_body(rows[:3])
        safe_matched_preview = redact_body(matched_rows[:3])
        safe_rows_actual = redact_body(rows[:10])

        matched_count = len(matched_rows)
        errors: list[str] = []

        if matched_count < min_rows:
            if safe_expected is not None:
                if not rows:
                    errors.append(
                        f"expected at least {min_rows} row(s) matching {safe_expected!r}, "
                        "but query returned 0 row(s)"
                    )
                else:
                    errors.append(
                        f"expected at least {min_rows} row(s) matching {safe_expected!r}, "
                        f"matched {matched_count} of {len(rows)} returned row(s); "
                        f"actual rows: {safe_rows_preview!r}"
                    )
            else:
                errors.append(f"expected at least {min_rows} row(s), returned {matched_count}")

        if max_rows is not None and matched_count > max_rows:
            if safe_expected is not None:
                errors.append(
                    f"expected at most {max_rows} row(s) matching {safe_expected!r}, "
                    f"matched {matched_count}"
                )
            else:
                errors.append(f"expected at most {max_rows} row(s), returned {matched_count}")

        if predicate_error is not None:
            errors.append(predicate_error)
        elif predicate_ok is False:
            errors.append(
                f"predicate returned False for {matched_count} matched row(s): "
                f"{safe_matched_preview!r}"
            )

        passed = len(errors) == 0
        if passed:
            if safe_expected is not None:
                message = (
                    f"SQL oracle matched {matched_count} row(s) satisfying "
                    f"{safe_expected!r} (out of {len(rows)} returned)."
                )
            else:
                message = f"SQL oracle returned {matched_count} row(s) satisfying expectation."
        else:
            message = "; ".join(errors)

        actual_summary: dict[str, Any] = {
            "row_count": len(rows),
            "matched_count": matched_count,
            "rows": safe_rows_actual,
        }
        return AssertionResult(
            name=label,
            category="state",
            passed=passed,
            message=message,
            expected=expected_summary,
            actual=actual_summary,
        )

    @classmethod
    def _evaluate_expect_row_attempt(
        cls,
        connection_or_path: Any,
        query: str,
        params: Sequence[Any] | Mapping[str, Any],
        *,
        label: str,
        expected_summary: dict[str, Any],
        expected: Mapping[str, Any] | None,
        min_rows: int,
        max_rows: int | None,
        predicate: Callable[[list[dict[str, Any]]], bool] | None,
    ) -> tuple[AssertionResult, bool]:
        """Perform a single SQL expectation check and return ``(result, fail_fast)``."""
        try:
            rows = cls.query_rows(connection_or_path, query, params)
        except Exception as exc:
            fail_fast = _is_non_transient_sql_error(exc)
            return (
                AssertionResult(
                    name=label,
                    category="state",
                    passed=False,
                    message=f"SQL oracle query failed: {redact_inline_secrets(str(exc))}",
                    expected=expected_summary,
                    actual=None,
                ),
                fail_fast,
            )

        matched_rows = (
            [row for row in rows if _row_matches_expected(row, expected)]
            if expected is not None
            else list(rows)
        )
        predicate_error: str | None = None
        predicate_ok: bool | None = None
        if predicate is not None:
            try:
                predicate_ok = bool(predicate(matched_rows))
            except Exception as exc:
                predicate_error = (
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
                predicate_error=predicate_error,
                predicate_ok=predicate_ok,
            ),
            False,
        )

    @classmethod
    async def _aevaluate_expect_row_attempt(
        cls,
        connection_or_path: Any,
        query: str,
        params: Sequence[Any] | Mapping[str, Any],
        *,
        label: str,
        expected_summary: dict[str, Any],
        expected: Mapping[str, Any] | None,
        min_rows: int,
        max_rows: int | None,
        predicate: Callable[[list[dict[str, Any]]], Any] | None,
    ) -> tuple[AssertionResult, bool]:
        """Perform a single async SQL expectation check and return ``(result, fail_fast)``."""
        try:
            rows = await cls.aquery_rows(connection_or_path, query, params)
        except Exception as exc:
            fail_fast = _is_non_transient_sql_error(exc)
            return (
                AssertionResult(
                    name=label,
                    category="state",
                    passed=False,
                    message=f"SQL oracle query failed: {redact_inline_secrets(str(exc))}",
                    expected=expected_summary,
                    actual=None,
                ),
                fail_fast,
            )

        matched_rows = (
            [row for row in rows if _row_matches_expected(row, expected)]
            if expected is not None
            else list(rows)
        )
        predicate_error: str | None = None
        predicate_ok: bool | None = None
        if predicate is not None:
            try:
                predicate_ok = bool(await _maybe_await(predicate(matched_rows)))
            except Exception as exc:
                predicate_error = (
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
                predicate_error=predicate_error,
                predicate_ok=predicate_ok,
            ),
            False,
        )

    @classmethod
    def _evaluate_expect_row(
        cls,
        connection_or_path: Any,
        query: str,
        params: Sequence[Any] | Mapping[str, Any],
        *,
        label: str,
        expected_summary: dict[str, Any],
        expected: Mapping[str, Any] | None,
        min_rows: int,
        max_rows: int | None,
        predicate: Callable[[list[dict[str, Any]]], bool] | None,
    ) -> AssertionResult:
        """Perform a single immediate SQL expectation check."""
        result, _ = cls._evaluate_expect_row_attempt(
            connection_or_path,
            query,
            params,
            label=label,
            expected_summary=expected_summary,
            expected=expected,
            min_rows=min_rows,
            max_rows=max_rows,
            predicate=predicate,
        )
        return result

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
        rollback_on_retry: bool | None = None,
    ) -> AssertionResult:
        """Execute *query* and deterministically assert row content, counts, and predicates.

        When *timeout_s* is greater than ``0.0``, polls at *poll_interval_ms* intervals
        until the expectation passes or the deadline expires, retrying transient SQL
        errors (such as missing database files, missing tables, or lock contention).

        When *rollback_on_retry* is ``None`` (default), automatically rolls back
        non-``sqlite3`` DB-API connections between polling attempts so Postgres/MySQL
        ``REPEATABLE READ`` snapshots observe newly committed rows, while skipping
        rollback on ``sqlite3.Connection`` instances unless explicitly enabled.
        """
        if min_rows < 0:
            raise ValueError("min_rows must be >= 0.")
        if max_rows is not None and max_rows < 0:
            raise ValueError("max_rows must be >= 0.")
        _validate_polling_options(timeout_s, poll_interval_ms)

        compact_query = redact_inline_secrets(
            " ".join(query.split()) if isinstance(query, str) else str(query)
        )
        preview_query = compact_query if len(compact_query) <= 80 else f"{compact_query[:77]}..."
        label = redact_inline_secrets(name) if name is not None else f"sql:{preview_query}"

        expected_summary: dict[str, Any] = {"min_rows": min_rows}
        if max_rows is not None:
            expected_summary["max_rows"] = max_rows
        if expected is not None:
            expected_summary["expected"] = redact_body(dict(expected))

        if timeout_s == 0.0:
            return cls._evaluate_expect_row(
                connection_or_path,
                query,
                params,
                label=label,
                expected_summary=expected_summary,
                expected=expected,
                min_rows=min_rows,
                max_rows=max_rows,
                predicate=predicate,
            )

        start = time.monotonic()
        deadline = start + timeout_s
        interval_s = poll_interval_ms / 1000.0
        attempts = 0
        has_live_connection = not isinstance(connection_or_path, (str, Path))
        should_rollback = (
            not isinstance(connection_or_path, sqlite3.Connection)
            if rollback_on_retry is None
            else bool(rollback_on_retry)
        )

        while True:
            attempts += 1
            result, fail_fast = cls._evaluate_expect_row_attempt(
                connection_or_path,
                query,
                params,
                label=label,
                expected_summary=expected_summary,
                expected=expected,
                min_rows=min_rows,
                max_rows=max_rows,
                predicate=predicate,
            )
            now = time.monotonic()
            elapsed = max(0.0, now - start)
            if result.passed:
                return _with_polling_metadata(result, attempts=attempts, elapsed_s=elapsed)

            if fail_fast:
                return _with_polling_metadata(
                    result,
                    attempts=attempts,
                    elapsed_s=elapsed,
                    failed_fast=True,
                )

            if has_live_connection and should_rollback:
                rollback_fn = getattr(connection_or_path, "rollback", None)
                if callable(rollback_fn):
                    with contextlib.suppress(Exception):
                        rollback_fn()

            remaining = deadline - now
            if remaining <= 0.0:
                return _with_polling_metadata(result, attempts=attempts, elapsed_s=elapsed)

            time.sleep(min(interval_s, max(0.0, remaining)))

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
        rollback_on_retry: bool | None = None,
    ) -> AssertionResult:
        """Asynchronously execute *query* and deterministically assert row content and predicates.

        Supports all sync and async SQL handles handled by :meth:`aquery_rows` with
        non-blocking ``asyncio.sleep`` eventual-consistency polling, fail-fast on
        non-transient SQL errors, optional async/sync ``rollback_on_retry``, and strict
        secret redaction on errors and row previews.
        """
        if min_rows < 0:
            raise ValueError("min_rows must be >= 0.")
        if max_rows is not None and max_rows < 0:
            raise ValueError("max_rows must be >= 0.")
        _validate_polling_options(timeout_s, poll_interval_ms)

        compact_query = redact_inline_secrets(
            " ".join(query.split()) if isinstance(query, str) else str(query)
        )
        preview_query = compact_query if len(compact_query) <= 80 else f"{compact_query[:77]}..."
        label = redact_inline_secrets(name) if name is not None else f"sql:{preview_query}"

        expected_summary: dict[str, Any] = {"min_rows": min_rows}
        if max_rows is not None:
            expected_summary["max_rows"] = max_rows
        if expected is not None:
            expected_summary["expected"] = redact_body(dict(expected))

        if timeout_s == 0.0:
            result, _ = await cls._aevaluate_expect_row_attempt(
                connection_or_path,
                query,
                params,
                label=label,
                expected_summary=expected_summary,
                expected=expected,
                min_rows=min_rows,
                max_rows=max_rows,
                predicate=predicate,
            )
            return result

        start = time.monotonic()
        deadline = start + timeout_s
        interval_s = poll_interval_ms / 1000.0
        attempts = 0
        has_live_connection = not isinstance(connection_or_path, (str, Path))
        should_rollback = (
            not isinstance(connection_or_path, sqlite3.Connection)
            if rollback_on_retry is None
            else bool(rollback_on_retry)
        )

        while True:
            attempts += 1
            result, fail_fast = await cls._aevaluate_expect_row_attempt(
                connection_or_path,
                query,
                params,
                label=label,
                expected_summary=expected_summary,
                expected=expected,
                min_rows=min_rows,
                max_rows=max_rows,
                predicate=predicate,
            )
            now = time.monotonic()
            elapsed = max(0.0, now - start)
            if result.passed:
                return _with_polling_metadata(result, attempts=attempts, elapsed_s=elapsed)

            if fail_fast:
                return _with_polling_metadata(
                    result,
                    attempts=attempts,
                    elapsed_s=elapsed,
                    failed_fast=True,
                )

            if has_live_connection and should_rollback:
                rollback_fn = getattr(connection_or_path, "rollback", None)
                if callable(rollback_fn):
                    with contextlib.suppress(Exception):
                        if inspect.iscoroutinefunction(rollback_fn):
                            await rollback_fn()
                        else:
                            res = await _run_sync_with_thread_fallback(rollback_fn)
                            if inspect.isawaitable(res):
                                await res

            remaining = deadline - now
            if remaining <= 0.0:
                return _with_polling_metadata(result, attempts=attempts, elapsed_s=elapsed)

            await asyncio.sleep(min(interval_s, max(0.0, remaining)))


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
    rollback_on_retry: bool | None = None,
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
    rollback_on_retry: bool | None = None,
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


class WebhookCall(BaseModel):
    """Recorded incoming HTTP webhook request captured by :class:`WebhookCaptureServer`."""

    model_config = ConfigDict(extra="forbid")

    method: str
    path: str
    query: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    body: Any = None
    raw_body: str = ""
    received_at: datetime = Field(default_factory=utc_now)

    _raw_headers: dict[str, str] = PrivateAttr(default_factory=dict)
    _raw_body_bytes: bytes | None = PrivateAttr(default=None)

    def verify_hmac(
        self,
        secret: str | bytes,
        *,
        header: str = "x-hub-signature-256",
        algorithm: str = "sha256",
        prefix: str | None = None,
    ) -> bool:
        """Verify an HMAC signature header using constant-time comparison.

        Uses the unredacted internal request signature header and raw payload
        bytes so verification works even though ``self.headers`` remains
        strictly redacted for persistence and reporting.
        """
        if not isinstance(algorithm, str):
            raise ValueError(f"Unsupported HMAC algorithm: {algorithm!r}")
        alg_name = algorithm.strip().lower()
        if not alg_name or alg_name not in _ALLOWED_HMAC_ALGORITHMS:
            raise ValueError(f"Unsupported HMAC algorithm: {algorithm!r}")

        header_key = header.strip().lower()
        provided = self._raw_headers.get(header_key)
        if provided is None:
            candidate = self.headers.get(header_key)
            if candidate is not None and candidate != "[REDACTED]":
                provided = candidate
        if not provided or provided == "[REDACTED]":
            return False

        key_bytes = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
        payload_bytes = (
            self._raw_body_bytes
            if self._raw_body_bytes is not None
            else self.raw_body.encode("utf-8")
        )

        try:
            expected_hex = hmac.new(key_bytes, payload_bytes, alg_name).hexdigest().lower()
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Unsupported HMAC algorithm: {algorithm!r}") from exc
        sig_value = provided.strip()

        if prefix is not None:
            if not sig_value.startswith(prefix):
                return False
            actual_hex = sig_value[len(prefix) :].strip().lower()
            return hmac.compare_digest(actual_hex, expected_hex)

        alg_prefix = f"{alg_name}="
        if sig_value.lower().startswith(alg_prefix):
            actual_hex = sig_value[len(alg_prefix) :].strip().lower()
            return hmac.compare_digest(actual_hex, expected_hex)

        return hmac.compare_digest(sig_value.lower(), expected_hex)


class WebhookCaptureServer:
    """Ephemeral local HTTP server capturing webhook calls for deterministic assertions."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        response_status: int = 200,
        response_body: dict[str, Any] | str = '{"ok": true}',
        on_assertion: Callable[[AssertionResult], Any] | None = None,
        max_body_bytes: int = _DEFAULT_MAX_WEBHOOK_BODY_BYTES,
        socket_timeout: float = _DEFAULT_SOCKET_TIMEOUT,
    ) -> None:
        if isinstance(max_body_bytes, bool) or max_body_bytes < 0:
            raise ValueError("max_body_bytes must be a non-negative integer.")
        if (
            isinstance(socket_timeout, bool)
            or not math.isfinite(socket_timeout)
            or socket_timeout <= 0.0
        ):
            raise ValueError("socket_timeout must be a finite number > 0.0.")
        self._host = host
        self._requested_port = port
        self._bound_port: int | None = None
        self._response_status = response_status
        self._response_body = response_body
        self._on_assertion = on_assertion
        self._max_body_bytes = max_body_bytes
        self._socket_timeout = float(socket_timeout)

        self._lock = threading.Lock()
        self._condition = threading.Condition(self._lock)
        self._calls: list[WebhookCall] = []
        self._calls_version: int = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        """Return the bind host of the capture server."""
        return self._host

    @property
    def port(self) -> int:
        """Return the bound port (or requested port before startup)."""
        with self._lock:
            if self._bound_port is not None:
                return self._bound_port
            return self._requested_port

    @property
    def url(self) -> str:
        """Return the base HTTP URL (``http://<host>:<port>``, bracketing IPv6)."""
        return format_http_url(self._host, self.port)

    @property
    def calls(self) -> list[WebhookCall]:
        """Return a thread-safe shallow copy of all captured webhook calls."""
        with self._lock:
            return list(self._calls)

    def clear(self) -> None:
        """Discard all captured webhook calls."""
        with self._lock:
            self._calls.clear()
            self._calls_version += 1

    def url_for(self, path: str) -> str:
        """Build a full URL under this capture server for *path*."""
        if not path:
            return self.url
        suffix = path if path.startswith("/") else f"/{path}"
        return f"{self.url}{suffix}"

    def _record_call(self, call: WebhookCall) -> None:
        with self._condition:
            self._calls.append(call)
            self._calls_version += 1
            self._condition.notify_all()

    def _encode_response(self) -> tuple[bytes, str]:
        if isinstance(self._response_body, Mapping):
            payload = json.dumps(dict(self._response_body)).encode("utf-8")
            return payload, "application/json; charset=utf-8"
        text = str(self._response_body)
        stripped = text.lstrip()
        content_type = (
            "application/json; charset=utf-8"
            if stripped.startswith(("{", "["))
            else "text/plain; charset=utf-8"
        )
        return text.encode("utf-8"), content_type

    def start(self) -> WebhookCaptureServer:
        """Start the local HTTP capture server in a background daemon thread."""
        with self._lock:
            if self._server is not None:
                return self

            owner = self

            class _WebhookHandler(BaseDispatchHTTPHandler):
                timeout = owner._socket_timeout

                def _handle_request(self) -> None:
                    try:
                        raw_bytes = read_http_request_body(
                            self.rfile, self.headers, owner._max_body_bytes
                        )
                    except PayloadTooLargeError:
                        send_json_error(self, 413, b'{"error": "payload too large"}')
                        return
                    except ValueError:
                        send_json_error(self, 400, b'{"error": "bad request"}')
                        return

                    raw_body, body = decode_json_or_text(raw_bytes)
                    redacted_body = redact_body(body)
                    if raw_body:
                        redacted_raw = redact_body(raw_body)
                        safe_raw_body = (
                            redacted_raw
                            if isinstance(redacted_raw, str)
                            else redact_inline_secrets(str(redacted_raw))
                        )
                    else:
                        safe_raw_body = ""
                    safe_target = redact_inline_secrets(redact_url(self.path))
                    safe_parsed = urlsplit(safe_target)
                    call = WebhookCall(
                        method=self.command.upper(),
                        path=safe_parsed.path,
                        query=safe_parsed.query,
                        headers=_redact_webhook_headers(self.headers),
                        body=redacted_body,
                        raw_body=safe_raw_body,
                    )
                    call._raw_headers = {str(k).lower(): str(v) for k, v in self.headers.items()}
                    call._raw_body_bytes = raw_bytes
                    owner._record_call(call)

                    status_code = owner._response_status
                    no_body_status = status_code in (204, 304) or 100 <= status_code < 200
                    if no_body_status:
                        send_http_response(self, status_code, b"")
                    else:
                        payload_bytes, content_type = owner._encode_response()
                        send_http_response(
                            self,
                            status_code,
                            payload_bytes,
                            headers=(("Content-Type", content_type),),
                        )

            server = create_silent_http_server(self._host, self._requested_port, _WebhookHandler)
            self._bound_port = int(server.server_address[1])
            self._server = server
            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.05},
                daemon=True,
                name=f"reinwright-webhook-{self._bound_port}",
            )
            self._thread = thread
            thread.start()
        return self

    def stop(self) -> None:
        """Stop the local HTTP capture server and join its daemon thread."""
        with self._lock:
            server = self._server
            thread = self._thread
            self._server = None
            self._thread = None
        try:
            if server is not None:
                try:
                    server.shutdown()
                finally:
                    server.server_close()
        finally:
            if thread is not None and thread.is_alive():
                thread.join(timeout=2.0)

    def __enter__(self) -> WebhookCaptureServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    async def __aenter__(self) -> WebhookCaptureServer:
        return await asyncio.to_thread(self.start)

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await asyncio.to_thread(self.stop)

    def wait_for_calls(self, count: int = 1, *, timeout_s: float = 5.0) -> list[WebhookCall]:
        """Block until at least *count* webhook calls are captured or *timeout_s* elapses."""
        deadline = time.monotonic() + max(0.0, timeout_s)
        with self._condition:
            while len(self._calls) < count:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._condition.wait(timeout=remaining)
            return list(self._calls)

    def expect_webhook(
        self,
        path_pattern: str,
        *,
        method: str | None = "POST",
        schema: Any | None = None,
        predicate: Callable[[WebhookCall], bool] | None = None,
        min_calls: int = 1,
        max_calls: int | None = None,
        name: str | None = None,
        timeout_s: float = 0.0,
        poll_interval_ms: int = 50,
    ) -> AssertionResult:
        """Assert captured webhook calls match *path_pattern* and constraints.

        When *timeout_s* is greater than ``0.0``, polls captured calls until the
        assertion passes or *timeout_s* elapses, waking immediately on incoming
        webhooks via the internal condition variable. ``on_assertion`` is invoked
        at most once with the final result.
        """
        _validate_polling_options(timeout_s, poll_interval_ms)

        if timeout_s == 0.0:
            result = expect_webhook(
                self.calls,
                path_pattern,
                method=method,
                schema=schema,
                predicate=predicate,
                min_calls=min_calls,
                max_calls=max_calls,
                name=name,
            )
            if self._on_assertion is not None:
                self._on_assertion(result)
            return result

        start = time.monotonic()
        deadline = start + timeout_s
        interval_s = poll_interval_ms / 1000.0
        attempts = 0

        while True:
            attempts += 1
            with self._condition:
                snapshot = list(self._calls)
                seen_version = self._calls_version

            result = expect_webhook(
                snapshot,
                path_pattern,
                method=method,
                schema=schema,
                predicate=predicate,
                min_calls=min_calls,
                max_calls=max_calls,
                name=name,
            )
            now = time.monotonic()
            elapsed = max(0.0, now - start)
            if result.passed:
                final_result = _with_polling_metadata(
                    result,
                    attempts=attempts,
                    elapsed_s=elapsed,
                )
                break

            remaining = deadline - now
            if remaining <= 0.0:
                final_result = _with_polling_metadata(
                    result,
                    attempts=attempts,
                    elapsed_s=elapsed,
                )
                break

            with self._condition:
                if self._calls_version == seen_version:
                    wait_remaining = deadline - time.monotonic()
                    if wait_remaining > 0.0:
                        self._condition.wait(timeout=min(interval_s, wait_remaining))

        if self._on_assertion is not None:
            self._on_assertion(final_result)
        return final_result


def expect_webhook(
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
    """Deterministically assert that captured webhook *calls* satisfy contract rules."""
    if min_calls < 0:
        raise ValueError("min_calls must be >= 0.")
    if max_calls is not None and max_calls < 0:
        raise ValueError("max_calls must be >= 0.")

    expected_method = method.upper() if method is not None else None
    method_prefix = f"{expected_method} " if expected_method else ""
    label = name or f"webhook:{method_prefix}{path_pattern}"

    route_matched = [
        call
        for call in calls
        if _matches_pattern(call.path, path_pattern)
        and (expected_method is None or call.method.upper() == expected_method)
    ]

    valid_calls: list[WebhookCall] = []
    schema_errors: list[str] = []
    predicate_errors: list[str] = []
    predicate_rejections = 0

    for idx, call in enumerate(route_matched, start=1):
        prefix = f"call #{idx} ({call.method} {call.path})"
        call_valid = True

        if schema is not None:
            schema_err = _validate_schema(schema, call.body)
            if schema_err is not None:
                call_valid = False
                schema_errors.append(
                    f"{prefix}: schema({_schema_name(schema)}) failed: {schema_err}"
                )

        if predicate is not None:
            try:
                ok = bool(predicate(call))
            except Exception as exc:
                call_valid = False
                predicate_errors.append(
                    f"{prefix}: predicate raised {type(exc).__name__}: "
                    f"{redact_inline_secrets(str(exc))}"
                )
            else:
                if not ok:
                    call_valid = False
                    predicate_rejections += 1

        if call_valid:
            valid_calls.append(call)

    errors: list[str] = []
    if len(valid_calls) < min_calls:
        errors.append(
            f"expected at least {min_calls} valid webhook call(s) matching "
            f"{method_prefix}{path_pattern!r}, matched {len(valid_calls)} "
            f"(route matches: {len(route_matched)})"
        )
        errors.extend(schema_errors)
        errors.extend(predicate_errors)
        if predicate_rejections > 0:
            errors.append(f"{predicate_rejections} matching call(s) failed predicate")
    elif schema_errors and predicate is None:
        errors.extend(schema_errors)

    if max_calls is not None and len(valid_calls) > max_calls:
        errors.append(
            f"expected at most {max_calls} valid webhook call(s) matching "
            f"{method_prefix}{path_pattern!r}, matched {len(valid_calls)}"
        )

    expected_summary: dict[str, Any] = {
        "path_pattern": path_pattern,
        "min_calls": min_calls,
    }
    if expected_method is not None:
        expected_summary["method"] = expected_method
    if max_calls is not None:
        expected_summary["max_calls"] = max_calls
    if schema is not None:
        expected_summary["schema"] = _schema_name(schema)

    actual_summary: dict[str, Any] = {
        "total_calls": len(calls),
        "route_matched_count": len(route_matched),
        "valid_call_count": len(valid_calls),
        "paths": [call.path for call in route_matched[:10]],
    }

    passed = len(errors) == 0
    message = (
        f"Matched {len(valid_calls)} webhook call(s) satisfying {method_prefix}{path_pattern!r}."
        if passed
        else "; ".join(errors)
    )
    return AssertionResult(
        name=label,
        category="state",
        passed=passed,
        message=message,
        expected=expected_summary,
        actual=actual_summary,
    )
