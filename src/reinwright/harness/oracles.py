"""Deterministic Backend State Oracles for Reinwright ("AI Drives, Human Judges").

Provides zero-LLM, zero-dependency deterministic state verifiers:
- :class:`SQLOracle` / :func:`expect_sql_row`: verifies persisted SQL rows via
  ``sqlite3.Connection``, read-only SQLite file paths, or any DB-API 2.0 connection.
- :class:`WebhookCaptureServer` / :func:`expect_webhook`: spins up an ephemeral local
  HTTP capture server with automatic secret-header redaction to assert outbound webhooks.
"""

from __future__ import annotations

import fnmatch
import json
import math
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from reinwright.types import AssertionResult, utc_now

__all__ = [
    "SQLOracle",
    "WebhookCall",
    "WebhookCaptureServer",
    "expect_sql_row",
    "expect_webhook",
]

_REGEX_ONLY_TOKENS = (".*", ".+", "\\", "^", "$", "(", ")", "{", "}", "|", "+")

_SENSITIVE_HEADER_NAMES = frozenset(
    {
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
    }
)

_SENSITIVE_HEADER_FRAGMENTS = (
    "auth",
    "token",
    "secret",
    "signature",
    "api-key",
    "apikey",
    "cookie",
)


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

    has_glob = "*" in pattern or "?" in pattern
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
    except Exception as exc:  # noqa: BLE001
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


def _with_polling_metadata(
    result: AssertionResult,
    *,
    attempts: int,
    elapsed_s: float,
) -> AssertionResult:
    """Return a copy of *result* enriched with polling attempt count and elapsed time."""
    if result.passed:
        message = f"{result.message} (matched after {attempts} attempt(s) in {elapsed_s:.2f}s)"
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
    """Deterministic SQL backend state oracle (SQLite + DB-API 2.0)."""

    @staticmethod
    def query_rows(
        connection_or_path: Any,
        query: str,
        params: Sequence[Any] | Mapping[str, Any] = (),
    ) -> list[dict[str, Any]]:
        """Execute a parameterized SQL *query* and return rows as dictionaries.

        Supports:
        1. ``sqlite3.Connection``
        2. ``Path`` or ``str`` path to an existing SQLite database file (opened strictly
           read-only via SQLite URI ``?mode=ro`` and closed cleanly in ``finally``).
        3. Any DB-API 2.0 connection object exposing ``.cursor()``.
        """
        if not isinstance(query, str) or not query.strip():
            raise ValueError("SQL query must be a non-empty string.")

        owns_connection = False
        if isinstance(connection_or_path, (str, Path)):
            resolved = Path(connection_or_path).expanduser().resolve()
            if not resolved.exists():
                raise FileNotFoundError(f"SQLite database file not found: {resolved}")
            conn: Any = sqlite3.connect(f"file:{resolved.as_posix()}?mode=ro", uri=True)
            owns_connection = True
        elif isinstance(connection_or_path, sqlite3.Connection) or callable(
            getattr(connection_or_path, "cursor", None)
        ):
            conn = connection_or_path
        else:
            raise TypeError(
                "connection_or_path must be a sqlite3.Connection, a SQLite file path "
                "(str | Path), or a DB-API 2.0 connection exposing .cursor(); "
                f"got {type(connection_or_path).__name__}"
            )

        cursor: Any = None
        try:
            cursor = conn.cursor()
            cursor.execute(query, params)
            description = getattr(cursor, "description", None)
            if not description:
                return []
            columns = [col[0] for col in description]
            raw_rows = cursor.fetchall()
            rows: list[dict[str, Any]] = []
            for raw in raw_rows:
                if isinstance(raw, Mapping):
                    rows.append({col: raw.get(col) for col in columns})
                else:
                    rows.append(dict(zip(columns, raw, strict=False)))
            return rows
        finally:
            if cursor is not None:
                close_cursor = getattr(cursor, "close", None)
                if callable(close_cursor):
                    close_cursor()
            if owns_connection:
                conn.close()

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
        try:
            rows = cls.query_rows(connection_or_path, query, params)
        except Exception as exc:  # noqa: BLE001
            return AssertionResult(
                name=label,
                category="state",
                passed=False,
                message=f"SQL oracle query failed: {exc}",
                expected=expected_summary,
                actual=None,
            )

        if expected is not None:
            matched_rows = [row for row in rows if _row_matches_expected(row, expected)]
        else:
            matched_rows = list(rows)

        matched_count = len(matched_rows)
        errors: list[str] = []

        if matched_count < min_rows:
            if expected is not None:
                if not rows:
                    errors.append(
                        f"expected at least {min_rows} row(s) matching {dict(expected)!r}, "
                        "but query returned 0 row(s)"
                    )
                else:
                    errors.append(
                        f"expected at least {min_rows} row(s) matching {dict(expected)!r}, "
                        f"matched {matched_count} of {len(rows)} returned row(s); "
                        f"actual rows: {rows[:3]!r}"
                    )
            else:
                errors.append(f"expected at least {min_rows} row(s), returned {matched_count}")

        if max_rows is not None and matched_count > max_rows:
            if expected is not None:
                errors.append(
                    f"expected at most {max_rows} row(s) matching {dict(expected)!r}, "
                    f"matched {matched_count}"
                )
            else:
                errors.append(f"expected at most {max_rows} row(s), returned {matched_count}")

        if predicate is not None:
            try:
                predicate_ok = bool(predicate(matched_rows))
            except Exception as exc:  # noqa: BLE001
                errors.append(f"predicate raised {type(exc).__name__}: {exc}")
            else:
                if not predicate_ok:
                    errors.append(
                        f"predicate returned False for {matched_count} matched row(s): "
                        f"{matched_rows[:3]!r}"
                    )

        passed = len(errors) == 0
        if passed:
            if expected is not None:
                message = (
                    f"SQL oracle matched {matched_count} row(s) satisfying "
                    f"{dict(expected)!r} (out of {len(rows)} returned)."
                )
            else:
                message = f"SQL oracle returned {matched_count} row(s) satisfying expectation."
        else:
            message = "; ".join(errors)

        actual_summary: dict[str, Any] = {
            "row_count": len(rows),
            "matched_count": matched_count,
            "rows": rows[:10],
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
    ) -> AssertionResult:
        """Execute *query* and deterministically assert row content, counts, and predicates.

        When *timeout_s* is greater than ``0.0``, polls at *poll_interval_ms* intervals
        until the expectation passes or the deadline expires, retrying transient SQL
        errors (such as missing database files, missing tables, or lock contention).
        """
        if min_rows < 0:
            raise ValueError("min_rows must be >= 0.")
        if max_rows is not None and max_rows < 0:
            raise ValueError("max_rows must be >= 0.")
        _validate_polling_options(timeout_s, poll_interval_ms)

        compact_query = " ".join(query.split()) if isinstance(query, str) else str(query)
        preview_query = compact_query if len(compact_query) <= 80 else f"{compact_query[:77]}..."
        label = name or f"sql:{preview_query}"

        expected_summary: dict[str, Any] = {"min_rows": min_rows}
        if max_rows is not None:
            expected_summary["max_rows"] = max_rows
        if expected is not None:
            expected_summary["expected"] = dict(expected)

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

        while True:
            attempts += 1
            result = cls._evaluate_expect_row(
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

            remaining = deadline - now
            if remaining <= 0.0:
                return _with_polling_metadata(result, attempts=attempts, elapsed_s=elapsed)

            time.sleep(min(interval_s, max(0.0, remaining)))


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


def _redact_webhook_headers(headers: Mapping[str, str] | Any) -> dict[str, str]:
    """Lowercase header names and redact values for sensitive auth/secret headers."""
    items = headers.items() if hasattr(headers, "items") else list(headers)
    redacted: dict[str, str] = {}
    for key, value in items:
        lower_key = str(key).lower()
        if lower_key in _SENSITIVE_HEADER_NAMES or any(
            fragment in lower_key for fragment in _SENSITIVE_HEADER_FRAGMENTS
        ):
            redacted[lower_key] = "[REDACTED]"
        else:
            redacted[lower_key] = str(value)
    return redacted


class _SilentThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class WebhookCaptureServer:
    """Ephemeral local HTTP server capturing webhook calls for deterministic assertions."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        response_status: int = 200,
        response_body: dict[str, Any] | str = '{"ok": true}',
        on_assertion: Callable[[AssertionResult], None] | None = None,
    ) -> None:
        self._host = host
        self._requested_port = port
        self._bound_port: int | None = None
        self._response_status = response_status
        self._response_body = response_body
        self._on_assertion = on_assertion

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
        if self._bound_port is not None:
            return self._bound_port
        return self._requested_port

    @property
    def url(self) -> str:
        """Return the base HTTP URL (``http://<host>:<port>``)."""
        return f"http://{self._host}:{self.port}"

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
        if self._server is not None:
            return self

        owner = self

        class _WebhookHandler(BaseHTTPRequestHandler):
            def _handle_request(self) -> None:
                parsed = urlsplit(self.path)
                raw_bytes = b""
                content_length_hdr = self.headers.get("Content-Length")
                if content_length_hdr is not None:
                    try:
                        length = max(0, int(content_length_hdr))
                    except ValueError:
                        length = 0
                    if length > 0:
                        raw_bytes = self.rfile.read(length)

                raw_body = raw_bytes.decode("utf-8", errors="replace")
                if raw_body:
                    try:
                        body: Any = json.loads(raw_body)
                    except json.JSONDecodeError:
                        body = raw_body
                else:
                    body = None

                call = WebhookCall(
                    method=self.command.upper(),
                    path=parsed.path,
                    query=parsed.query,
                    headers=_redact_webhook_headers(self.headers),
                    body=body,
                    raw_body=raw_body,
                )
                owner._record_call(call)

                payload_bytes, content_type = owner._encode_response()
                self.send_response(owner._response_status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload_bytes)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command.upper() != "HEAD":
                    self.wfile.write(payload_bytes)

            def do_GET(self) -> None:  # noqa: N802
                self._handle_request()

            def do_POST(self) -> None:  # noqa: N802
                self._handle_request()

            def do_PUT(self) -> None:  # noqa: N802
                self._handle_request()

            def do_PATCH(self) -> None:  # noqa: N802
                self._handle_request()

            def do_DELETE(self) -> None:  # noqa: N802
                self._handle_request()

            def do_HEAD(self) -> None:  # noqa: N802
                self._handle_request()

            def do_OPTIONS(self) -> None:  # noqa: N802
                self._handle_request()

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return None

        server = _SilentThreadingHTTPServer((self._host, self._requested_port), _WebhookHandler)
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
        server = self._server
        thread = self._thread
        self._server = None
        self._thread = None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

    def __enter__(self) -> WebhookCaptureServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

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
            except Exception as exc:  # noqa: BLE001
                call_valid = False
                predicate_errors.append(f"{prefix}: predicate raised {type(exc).__name__}: {exc}")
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
