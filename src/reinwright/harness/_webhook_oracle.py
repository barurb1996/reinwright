"""Deterministic local HTTP webhook capture server and assertion oracle."""

from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import hmac
import json
import math
import re
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from http.server import ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, TypeAdapter, ValidationError

from reinwright._sans_io import assert_sync_callable, reject_awaitable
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

_REGEX_ONLY_TOKENS = (".*", ".+", "\\", "^", "$", "(", ")", "{", "}", "|", "+")
_ALLOWED_HMAC_ALGORITHMS: frozenset[str] = frozenset(
    name.lower()
    for name in (hashlib.algorithms_guaranteed | hashlib.algorithms_available)
    if not name.lower().startswith("shake_")
)


def _schema_name(schema: Any) -> str:
    name = getattr(schema, "__name__", None)
    return name if isinstance(name, str) and name else str(schema)


def _matches_pattern(text: str, pattern: str) -> bool:
    if not pattern or pattern in text:
        return True
    has_glob = "*" in pattern or "?" in pattern or ("[" in pattern and "]" in pattern)
    if has_glob and not any(tok in pattern for tok in _REGEX_ONLY_TOKENS):
        return fnmatch.fnmatchcase(text, pattern) or fnmatch.fnmatchcase(text, f"*{pattern}*")
    try:
        return re.search(pattern, text) is not None
    except re.error:
        return fnmatch.fnmatchcase(text, pattern)


def _validate_schema(schema: Any, payload: Any) -> str | None:
    data = payload
    if isinstance(payload, str) and schema is not str:
        try:
            data = json.loads(payload)
        except json.JSONDecodeError as exc:
            return f"invalid JSON payload: {exc.msg}"
    try:
        TypeAdapter(schema).validate_python(data)
    except ValidationError as exc:
        return "; ".join(
            f"{'.'.join(str(s) for s in err.get('loc', ())) or '<root>'}: {err.get('msg', 'validation failed')}"
            for err in exc.errors()
        )
    except Exception as exc:
        return f"schema validation error: {exc}"
    return None


def _validate_polling_options(timeout_s: float, poll_interval_ms: int) -> None:
    if isinstance(timeout_s, bool) or not math.isfinite(timeout_s) or timeout_s < 0.0:
        raise ValueError("timeout_s must be a finite number >= 0.0.")
    if isinstance(poll_interval_ms, bool) or poll_interval_ms < 1:
        raise ValueError("poll_interval_ms must be >= 1.")


def _with_polling_metadata(
    result: AssertionResult, *, attempts: int, elapsed_s: float, failed_fast: bool = False
) -> AssertionResult:
    if result.passed:
        suffix = f"(matched after {attempts} attempt(s) in {elapsed_s:.2f}s)"
    elif failed_fast:
        suffix = f"(failed fast after {attempts} attempt(s) in {elapsed_s:.2f}s)"
    else:
        suffix = f"(timed out after {elapsed_s:.2f}s across {attempts} attempt(s))"
    base_actual = (
        dict(result.actual)
        if isinstance(result.actual, dict)
        else ({} if result.actual is None else {"value": result.actual})
    )
    actual = {**base_actual, "attempts": attempts, "elapsed_s": round(elapsed_s, 3)}
    return result.model_copy(update={"message": f"{result.message} {suffix}", "actual": actual})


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
        """Verify an HMAC signature header using constant-time comparison."""
        if not isinstance(algorithm, str):
            raise ValueError(f"Unsupported HMAC algorithm: {algorithm!r}")
        alg_name = algorithm.strip().lower()
        if not alg_name or alg_name not in _ALLOWED_HMAC_ALGORITHMS:
            raise ValueError(f"Unsupported HMAC algorithm: {algorithm!r}")

        header_key = header.strip().lower()
        provided = self._raw_headers.get(header_key)
        if provided is None and (cand := self.headers.get(header_key)) not in (None, "[REDACTED]"):
            provided = cand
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
            return sig_value.startswith(prefix) and hmac.compare_digest(
                sig_value[len(prefix) :].strip().lower(), expected_hex
            )
        alg_prefix = f"{alg_name}="
        if sig_value.lower().startswith(alg_prefix):
            return hmac.compare_digest(sig_value[len(alg_prefix) :].strip().lower(), expected_hex)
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
        return self._host

    @property
    def port(self) -> int:
        with self._lock:
            return self._bound_port if self._bound_port is not None else self._requested_port

    @property
    def url(self) -> str:
        return format_http_url(self._host, self.port)

    @property
    def calls(self) -> list[WebhookCall]:
        with self._lock:
            return list(self._calls)

    def clear(self) -> None:
        with self._lock:
            self._calls.clear()
            self._calls_version += 1

    def url_for(self, path: str) -> str:
        return self.url if not path else f"{self.url}{path if path.startswith('/') else f'/{path}'}"

    def _record_call(self, call: WebhookCall) -> None:
        with self._condition:
            self._calls.append(call)
            self._calls_version += 1
            self._condition.notify_all()

    def _encode_response(self) -> tuple[bytes, str]:
        if isinstance(self._response_body, Mapping):
            return json.dumps(dict(self._response_body)).encode(
                "utf-8"
            ), "application/json; charset=utf-8"
        text = str(self._response_body)
        ct = (
            "application/json; charset=utf-8"
            if text.lstrip().startswith(("{", "["))
            else "text/plain; charset=utf-8"
        )
        return text.encode("utf-8"), ct

    def start(self) -> WebhookCaptureServer:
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
                        safe_raw = (
                            redacted_raw
                            if isinstance(redacted_raw, str)
                            else redact_inline_secrets(str(redacted_raw))
                        )
                    else:
                        safe_raw = ""
                    safe_parsed = urlsplit(redact_inline_secrets(redact_url(self.path)))
                    call = WebhookCall(
                        method=self.command.upper(),
                        path=safe_parsed.path,
                        query=safe_parsed.query,
                        headers=_redact_webhook_headers(self.headers),
                        body=redacted_body,
                        raw_body=safe_raw,
                    )
                    call._raw_headers = {str(k).lower(): str(v) for k, v in self.headers.items()}
                    call._raw_body_bytes = raw_bytes
                    owner._record_call(call)

                    status_code = owner._response_status
                    if status_code in (204, 304) or 100 <= status_code < 200:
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
            self._thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.05},
                daemon=True,
                name=f"reinwright-webhook-{self._bound_port}",
            )
            self._thread.start()
        return self

    def stop(self) -> None:
        with self._lock:
            server, thread = self._server, self._thread
            self._server = self._thread = None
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
        deadline = time.monotonic() + max(0.0, timeout_s)
        with self._condition:
            while len(self._calls) < count:
                if (remaining := deadline - time.monotonic()) <= 0:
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
        _validate_polling_options(timeout_s, poll_interval_ms)
        if predicate is not None:
            assert_sync_callable(predicate, name="predicate")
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
                snapshot, seen_version = list(self._calls), self._calls_version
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
            if result.passed or (deadline - now) <= 0.0:
                final_result = _with_polling_metadata(result, attempts=attempts, elapsed_s=elapsed)
                break
            with self._condition:
                if (
                    self._calls_version == seen_version
                    and (wait_rem := deadline - time.monotonic()) > 0.0
                ):
                    self._condition.wait(timeout=min(interval_s, wait_rem))

        if self._on_assertion is not None:
            self._on_assertion(final_result)
        return final_result

    async def aexpect_webhook(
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
        """Non-blocking async webhook expectation using worker-thread validation and async polling."""
        _validate_polling_options(timeout_s, poll_interval_ms)
        if predicate is not None:
            assert_sync_callable(predicate, name="predicate")
        start = time.monotonic()
        deadline = start + timeout_s
        interval_s = poll_interval_ms / 1000.0
        attempts = 0
        while True:
            attempts += 1
            result = await asyncio.to_thread(
                expect_webhook,
                self.calls,
                path_pattern,
                method=method,
                schema=schema,
                predicate=predicate,
                min_calls=min_calls,
                max_calls=max_calls,
                name=name,
            )
            if timeout_s == 0.0:
                final_result = result
                break
            now = time.monotonic()
            if result.passed or (deadline - now) <= 0.0:
                final_result = _with_polling_metadata(
                    result, attempts=attempts, elapsed_s=max(0.0, now - start)
                )
                break
            await asyncio.sleep(min(interval_s, deadline - now))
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
    if predicate is not None:
        assert_sync_callable(predicate, name="predicate")

    expected_method = method.upper() if method is not None else None
    method_prefix = f"{expected_method} " if expected_method else ""
    safe_pattern = redact_inline_secrets(redact_url(path_pattern))
    label = redact_inline_secrets(name) if name else f"webhook:{method_prefix}{safe_pattern}"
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
        if schema is not None and (schema_err := _validate_schema(schema, call.body)) is not None:
            call_valid = False
            schema_errors.append(f"{prefix}: schema({_schema_name(schema)}) failed: {schema_err}")
        if predicate is not None:
            try:
                raw_ok = predicate(call)
            except Exception as exc:
                call_valid = False
                predicate_errors.append(
                    f"{prefix}: predicate raised {type(exc).__name__}: {redact_inline_secrets(str(exc))}"
                )
            else:
                if not bool(reject_awaitable(raw_ok, name="predicate")):
                    call_valid = False
                    predicate_rejections += 1
        if call_valid:
            valid_calls.append(call)

    errors: list[str] = []
    if len(valid_calls) < min_calls:
        errors.append(
            f"expected at least {min_calls} valid webhook call(s) matching "
            f"{method_prefix}{safe_pattern!r}, matched {len(valid_calls)} (route matches: {len(route_matched)})"
        )
        errors.extend(schema_errors)
        errors.extend(predicate_errors)
        if predicate_rejections > 0:
            errors.append(f"{predicate_rejections} matching call(s) failed predicate")
    elif schema_errors and predicate is None:
        errors.extend(schema_errors)

    if max_calls is not None and len(valid_calls) > max_calls:
        errors.append(
            f"expected at most {max_calls} valid webhook call(s) matching {method_prefix}{safe_pattern!r}, matched {len(valid_calls)}"
        )

    expected_summary: dict[str, Any] = {"path_pattern": safe_pattern, "min_calls": min_calls}
    if expected_method is not None:
        expected_summary["method"] = expected_method
    if max_calls is not None:
        expected_summary["max_calls"] = max_calls
    if schema is not None:
        expected_summary["schema"] = _schema_name(schema)

    passed = not errors
    return AssertionResult(
        name=label,
        category="state",
        passed=passed,
        message=(
            f"Matched {len(valid_calls)} webhook call(s) satisfying {method_prefix}{safe_pattern!r}."
            if passed
            else "; ".join(errors)
        ),
        expected=expected_summary,
        actual={
            "total_calls": len(calls),
            "route_matched_count": len(route_matched),
            "valid_call_count": len(valid_calls),
            "paths": [call.path for call in route_matched[:10]],
        },
    )
