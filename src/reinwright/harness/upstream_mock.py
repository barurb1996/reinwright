"""Deterministic Upstream Chaos & Mock HTTP Server for Reinwright.

Provides a zero-dependency, stdlib-only local HTTP mock server with seeded
deterministic fault injection so backend services can be tested against flaky
upstreams, timeouts, latency jitter, malformed JSON payloads, and HTTP 429
rate limits without Playwright or external infrastructure.
"""

from __future__ import annotations

import fnmatch
import json
import math
import random
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from http.server import ThreadingHTTPServer
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

from reinwright.harness._http_server_common import (
    DEFAULT_MAX_BODY_BYTES as _DEFAULT_MAX_BODY_BYTES,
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
    redact_http_headers as _redact_headers,
)
from reinwright.redaction import redact_body, redact_headers, redact_inline_secrets, redact_url
from reinwright.types import utc_now

__all__ = [
    "UpstreamChaosProfile",
    "UpstreamMockServer",
    "UpstreamRequest",
]

UpstreamChaosProfile = Literal[
    "ok",
    "flaky_503",
    "timeout",
    "jitter",
    "malformed_json",
    "rate_limit_429",
]

_VALID_PROFILES: frozenset[str] = frozenset(
    {
        "ok",
        "flaky_503",
        "timeout",
        "jitter",
        "malformed_json",
        "rate_limit_429",
    }
)

_DEFAULT_FAILURE_RATES: dict[str, float] = {
    "ok": 0.0,
    "flaky_503": 0.5,
    "timeout": 1.0,
    "jitter": 1.0,
    "malformed_json": 1.0,
    "rate_limit_429": 1.0,
}

_MALFORMED_JSON_PAYLOAD: bytes = b'{"broken": [1, 2'


class UpstreamRequest(BaseModel):
    """Recorded incoming HTTP request handled by :class:`UpstreamMockServer`."""

    model_config = ConfigDict(extra="forbid")

    method: str
    path: str
    query: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    body: Any = None
    raw_body: str = ""
    response_status: int = 200
    fault_injected: str | None = None
    delay_ms: float = 0.0
    received_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def _redact_sensitive_fields(self) -> UpstreamRequest:
        raw_target = f"{self.path}?{self.query}" if self.query else self.path
        safe_parsed = urlsplit(redact_inline_secrets(redact_url(raw_target)))
        self.path = safe_parsed.path
        self.query = safe_parsed.query
        self.headers = redact_headers(self.headers)
        self.body = redact_body(self.body)
        if self.raw_body:
            red_raw = redact_body(self.raw_body)
            self.raw_body = (
                red_raw if isinstance(red_raw, str) else redact_inline_secrets(str(red_raw))
            )
        return self


@dataclass(frozen=True, slots=True)
class _MockRoute:
    method: str
    path: str
    status: int
    payload: bytes
    content_type: str | None
    headers: tuple[tuple[str, str], ...]


class UpstreamMockServer:
    """Ephemeral local HTTP upstream mock server with deterministic chaos profiles."""

    def __init__(
        self,
        *,
        profile: UpstreamChaosProfile = "ok",
        seed: int = 42,
        failure_rate: float | None = None,
        delay_ms: int = 250,
        min_ms: int = 50,
        max_ms: int = 200,
        retry_after_s: int = 1,
        status_code: int = 503,
        host: str = "127.0.0.1",
        port: int = 0,
        max_body_bytes: int = _DEFAULT_MAX_BODY_BYTES,
        socket_timeout: float = _DEFAULT_SOCKET_TIMEOUT,
    ) -> None:
        if profile not in _VALID_PROFILES:
            raise ValueError(
                f"Unknown upstream chaos profile {profile!r}. "
                f"Expected one of: {', '.join(sorted(_VALID_PROFILES))}."
            )

        if failure_rate is not None:
            if (
                isinstance(failure_rate, bool)
                or math.isnan(failure_rate)
                or not (0.0 <= failure_rate <= 1.0)
            ):
                raise ValueError("failure_rate must be between 0.0 and 1.0 inclusive.")
            resolved_failure_rate = float(failure_rate)
        else:
            resolved_failure_rate = _DEFAULT_FAILURE_RATES[profile]

        if isinstance(delay_ms, bool) or delay_ms < 0:
            raise ValueError("delay_ms must be >= 0.")
        if isinstance(min_ms, bool) or min_ms < 0:
            raise ValueError("min_ms must be >= 0.")
        if isinstance(max_ms, bool) or max_ms < min_ms:
            raise ValueError("max_ms must be >= min_ms.")
        if isinstance(retry_after_s, bool) or retry_after_s < 0:
            raise ValueError("retry_after_s must be >= 0.")
        if isinstance(status_code, bool) or not (100 <= status_code <= 599):
            raise ValueError("status_code must be a valid HTTP status code (100..599).")
        if isinstance(max_body_bytes, bool) or max_body_bytes < 0:
            raise ValueError("max_body_bytes must be a non-negative integer.")
        if (
            isinstance(socket_timeout, bool)
            or not math.isfinite(socket_timeout)
            or socket_timeout <= 0.0
        ):
            raise ValueError("socket_timeout must be a finite number > 0.0.")

        self._profile: UpstreamChaosProfile = profile
        self._seed = seed
        self._effective_failure_rate = resolved_failure_rate
        self._delay_ms = delay_ms
        self._min_ms = min_ms
        self._max_ms = max_ms
        self._retry_after_s = retry_after_s
        self._status_code = status_code
        self._host = host
        self._requested_port = port
        self._bound_port: int | None = None
        self._max_body_bytes = max_body_bytes
        self._socket_timeout = float(socket_timeout)

        self._lock = threading.Lock()
        self._rng = random.Random(seed)
        self._routes: list[_MockRoute] = []
        self._requests: list[UpstreamRequest] = []
        self._stop_event = threading.Event()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        """Return the bind host of the mock server."""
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
    def requests(self) -> list[UpstreamRequest]:
        """Return a thread-safe shallow copy of all recorded requests."""
        with self._lock:
            return list(self._requests)

    @property
    def total_requests(self) -> int:
        """Return the total number of requests received."""
        with self._lock:
            return len(self._requests)

    @property
    def faults_injected(self) -> int:
        """Return the number of requests that had a chaos fault injected."""
        with self._lock:
            return sum(1 for req in self._requests if req.fault_injected is not None)

    @property
    def succeeded_requests(self) -> int:
        """Return the number of requests served without fault injection."""
        with self._lock:
            return sum(1 for req in self._requests if req.fault_injected is None)

    def url_for(self, path: str) -> str:
        """Build a full URL under this mock server for *path*."""
        if not path:
            return self.url
        suffix = path if path.startswith("/") else f"/{path}"
        return f"{self.url}{suffix}"

    def clear(self) -> None:
        """Discard all recorded requests."""
        with self._lock:
            self._requests.clear()

    def route(
        self,
        method: str,
        path: str,
        *,
        status: int = 200,
        json_body: Any = None,
        body: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> UpstreamMockServer:
        """Register a mocked HTTP route (fluent API returning ``self``).

        Supports exact path matching, ``fnmatch`` glob patterns (e.g. ``/v1/orders/*``),
        and ``"*"`` as a wildcard HTTP method.
        """
        normalized_method = method.strip().upper()
        if not normalized_method:
            raise ValueError("HTTP method must be a non-empty string or '*'.")
        if not isinstance(path, str) or not path:
            raise ValueError("Route path must be a non-empty string.")
        if isinstance(status, bool) or not (100 <= status <= 599):
            raise ValueError("Route status must be a valid HTTP status code (100..599).")
        if json_body is not None and body is not None:
            raise ValueError("Specify at most one of 'json_body' or 'body'.")

        normalized_path = path if path.startswith(("/", "*")) else f"/{path}"

        custom_headers: list[tuple[str, str]] = []
        has_content_type = False
        if headers is not None:
            for key, value in headers.items():
                key_str = str(key)
                lower_key = key_str.lower()
                if lower_key in ("content-length", "connection"):
                    continue
                if lower_key == "content-type":
                    has_content_type = True
                custom_headers.append((key_str, str(value)))

        if json_body is not None:
            payload = json.dumps(json_body).encode("utf-8")
            content_type = None if has_content_type else "application/json; charset=utf-8"
        elif body is not None:
            payload = body.encode("utf-8")
            if has_content_type:
                content_type = None
            else:
                stripped = body.lstrip()
                content_type = (
                    "application/json; charset=utf-8"
                    if stripped.startswith(("{", "["))
                    else "text/plain; charset=utf-8"
                )
        else:
            payload = b""
            content_type = (
                None if has_content_type or status in (204, 304) else "text/plain; charset=utf-8"
            )

        entry = _MockRoute(
            method=normalized_method,
            path=normalized_path,
            status=status,
            payload=payload,
            content_type=content_type,
            headers=tuple(custom_headers),
        )
        with self._lock:
            self._routes.append(entry)
        return self

    def _match_route_unlocked(self, method: str, path: str) -> _MockRoute | None:
        exact_method_exact_path: _MockRoute | None = None
        any_method_exact_path: _MockRoute | None = None
        exact_method_glob_path: _MockRoute | None = None
        any_method_glob_path: _MockRoute | None = None

        for entry in reversed(self._routes):
            is_exact_path = entry.path == path
            is_glob_match = not is_exact_path and fnmatch.fnmatchcase(path, entry.path)
            if not (is_exact_path or is_glob_match):
                continue

            if entry.method == method:
                if is_exact_path and exact_method_exact_path is None:
                    exact_method_exact_path = entry
                elif is_glob_match and exact_method_glob_path is None:
                    exact_method_glob_path = entry
            elif entry.method == "*":
                if is_exact_path and any_method_exact_path is None:
                    any_method_exact_path = entry
                elif is_glob_match and any_method_glob_path is None:
                    any_method_glob_path = entry

        return (
            exact_method_exact_path
            or any_method_exact_path
            or exact_method_glob_path
            or any_method_glob_path
        )

    def _resolve_normal_response(
        self,
        route: _MockRoute | None,
        path: str,
    ) -> tuple[int, bytes, list[tuple[str, str]]]:
        if route is None:
            payload = json.dumps({"error": "not_found", "path": path}).encode("utf-8")
            return 404, payload, [("Content-Type", "application/json")]

        headers = list(route.headers)
        if route.content_type is not None:
            headers.append(("Content-Type", route.content_type))
        return route.status, route.payload, headers

    def _plan_and_record(
        self,
        *,
        method: str,
        path: str,
        query: str,
        headers: dict[str, str],
        body: Any,
        raw_body: str,
    ) -> tuple[int, bytes, list[tuple[str, str]], float]:
        with self._lock:
            matched_route = self._match_route_unlocked(method, path)
            fault_injected: str | None = None
            injected_delay_ms = 0.0

            if self._profile == "ok":
                status_code, payload, response_headers = self._resolve_normal_response(
                    matched_route, path
                )
            elif self._profile == "flaky_503":
                if self._rng.random() < self._effective_failure_rate:
                    fault_injected = "flaky_503"
                    status_code = self._status_code
                    payload = json.dumps(
                        {"error": "upstream_unavailable", "fault": "flaky_503"}
                    ).encode("utf-8")
                    response_headers = [("Content-Type", "application/json")]
                else:
                    status_code, payload, response_headers = self._resolve_normal_response(
                        matched_route, path
                    )
            elif self._profile == "timeout":
                status_code, payload, response_headers = self._resolve_normal_response(
                    matched_route, path
                )
                if self._rng.random() < self._effective_failure_rate:
                    fault_injected = "timeout"
                    injected_delay_ms = float(self._delay_ms)
            elif self._profile == "jitter":
                status_code, payload, response_headers = self._resolve_normal_response(
                    matched_route, path
                )
                if self._rng.random() < self._effective_failure_rate:
                    fault_injected = "jitter"
                    injected_delay_ms = float(self._rng.uniform(self._min_ms, self._max_ms))
            elif self._profile == "malformed_json":
                if self._rng.random() < self._effective_failure_rate:
                    fault_injected = "malformed_json"
                    status_code = 200
                    payload = _MALFORMED_JSON_PAYLOAD
                    response_headers = [("Content-Type", "application/json")]
                else:
                    status_code, payload, response_headers = self._resolve_normal_response(
                        matched_route, path
                    )
            elif self._profile == "rate_limit_429":
                if self._rng.random() < self._effective_failure_rate:
                    fault_injected = "rate_limit_429"
                    status_code = 429
                    payload = json.dumps(
                        {"error": "rate_limited", "retry_after": self._retry_after_s}
                    ).encode("utf-8")
                    response_headers = [
                        ("Content-Type", "application/json"),
                        ("Retry-After", str(self._retry_after_s)),
                    ]
                else:
                    status_code, payload, response_headers = self._resolve_normal_response(
                        matched_route, path
                    )
            else:  # pragma: no cover - validated in __init__
                status_code, payload, response_headers = self._resolve_normal_response(
                    matched_route, path
                )

            record = UpstreamRequest(
                method=method,
                path=path,
                query=query,
                headers=headers,
                body=body,
                raw_body=raw_body,
                response_status=status_code,
                fault_injected=fault_injected,
                delay_ms=injected_delay_ms,
            )
            self._requests.append(record)

        return status_code, payload, response_headers, injected_delay_ms

    def start(self) -> UpstreamMockServer:
        """Start the local upstream mock HTTP server in a background daemon thread."""
        with self._lock:
            if self._server is not None:
                return self

            self._stop_event.clear()
            owner = self

            class _UpstreamHandler(BaseDispatchHTTPHandler):
                timeout = owner._socket_timeout

                def _handle_request(self) -> None:
                    parsed = urlsplit(self.path)
                    try:
                        raw_bytes = read_http_request_body(
                            self.rfile, self.headers, owner._max_body_bytes
                        )
                    except PayloadTooLargeError:
                        send_json_error(self, 413, b'{"error": "payload too large"}')
                        return None
                    except ValueError:
                        send_json_error(self, 400, b'{"error": "bad request"}')
                        return None

                    raw_body, body = decode_json_or_text(raw_bytes)
                    method = self.command.upper()
                    status_code, payload, response_headers, delay_ms = owner._plan_and_record(
                        method=method,
                        path=parsed.path,
                        query=parsed.query,
                        headers=_redact_headers(self.headers),
                        body=body,
                        raw_body=raw_body,
                    )

                    if delay_ms > 0.0:
                        owner._stop_event.wait(timeout=delay_ms / 1000.0)

                    send_http_response(self, status_code, payload, headers=response_headers)
                    return None

            server = create_silent_http_server(self._host, self._requested_port, _UpstreamHandler)
            self._bound_port = int(server.server_address[1])
            self._server = server
            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.05},
                daemon=True,
                name=f"reinwright-upstream-mock-{self._bound_port}",
            )
            self._thread = thread
            thread.start()
        return self

    def stop(self) -> None:
        """Stop the local mock server and join its daemon thread."""
        self._stop_event.set()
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

    def __enter__(self) -> UpstreamMockServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()
