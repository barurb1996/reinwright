"""Shared stdlib HTTP/1.1 server, body parser, and IPv6 helpers for local test servers.

Used internally by :mod:`reinwright.harness.oracles` (``WebhookCaptureServer``)
and :mod:`reinwright.harness.upstream_mock` (``UpstreamMockServer``).
"""

from __future__ import annotations

import ipaddress
import json
import socket
import sys
from collections.abc import Mapping, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from reinwright.redaction import redact_headers as _shared_redact_headers

DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024
DEFAULT_SOCKET_TIMEOUT = 10.0

_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")
_CLIENT_DISCONNECT_ERRORS = (
    BrokenPipeError,
    ConnectionAbortedError,
    ConnectionResetError,
    TimeoutError,
)


class PayloadTooLargeError(Exception):
    """Raised when an incoming HTTP request body exceeds ``max_body_bytes``."""


def normalize_bind_host(host: str) -> str:
    """Strip surrounding IPv6 brackets (e.g. ``'[::1]'`` -> ``'::1'``) for socket binding."""
    stripped = host.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        return stripped[1:-1]
    return stripped


def format_http_url(host: str, port: int) -> str:
    """Format ``http://<host>:<port>``, bracketing IPv6 literals per RFC 3986."""
    bare = normalize_bind_host(host)
    if ":" in bare:
        return f"http://[{bare}]:{port}"
    return f"http://{bare}:{port}"


def is_ipv6_host(host: str) -> bool:
    """Return ``True`` when *host* is an IPv6 literal address."""
    try:
        return ipaddress.ip_address(normalize_bind_host(host)).version == 6
    except ValueError:
        return False


def redact_http_headers(headers: Mapping[str, str] | Any) -> dict[str, str]:
    """Lowercase header names and redact values for sensitive auth/secret headers."""
    if isinstance(headers, Mapping):
        return _shared_redact_headers(headers, lowercase_keys=True)
    raw_items: Any = headers.items() if hasattr(headers, "items") else headers
    return _shared_redact_headers(list(raw_items), lowercase_keys=True)


def read_exact_bytes(rfile: Any, length: int) -> bytes:
    """Read up to *length* bytes from *rfile*, handling short reads cleanly."""
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = rfile.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_chunked_body(rfile: Any, max_body_bytes: int) -> bytes:
    """Decode an HTTP/1.1 ``Transfer-Encoding: chunked`` body with size cap and EOF validation."""
    chunks: list[bytes] = []
    total = 0
    while True:
        size_line = rfile.readline(65536)
        if not size_line or not size_line.endswith(b"\n"):
            raise ValueError("Truncated chunked request body")
        size_token = size_line.split(b";", 1)[0].strip()
        if not size_token or not all(b in _HEX_DIGITS for b in size_token):
            raise ValueError(f"Invalid chunk size line: {size_line!r}")
        chunk_size = int(size_token, 16)
        if chunk_size == 0:
            while True:
                trailer = rfile.readline(65536)
                if not trailer or not trailer.endswith(b"\n"):
                    raise ValueError("Truncated chunked request trailer")
                if trailer in (b"\r\n", b"\n"):
                    break
            break
        if total + chunk_size > max_body_bytes:
            raise PayloadTooLargeError(
                f"Chunked request body exceeds max_body_bytes={max_body_bytes}"
            )
        data = read_exact_bytes(rfile, chunk_size)
        if len(data) < chunk_size:
            raise ValueError("Truncated chunked request body")
        chunks.append(data)
        total += len(data)
        terminator = rfile.readline(65536)
        if terminator not in (b"\r\n", b"\n"):
            raise ValueError("Malformed chunk terminator")
    return b"".join(chunks)


def parse_content_length(headers: Any) -> int | None:
    """Parse and strictly validate HTTP ``Content-Length`` header(s)."""
    get_all = getattr(headers, "get_all", None)
    if callable(get_all):
        raw_values = get_all("Content-Length") or []
    else:
        val = headers.get("Content-Length")
        raw_values = [val] if val is not None else []
    if not raw_values:
        return None

    parsed_lengths: list[int] = []
    for raw in raw_values:
        for part in str(raw).split(","):
            token = part.strip()
            if not token or not token.isascii() or not token.isdigit():
                raise ValueError(f"Invalid Content-Length header: {raw!r}")
            parsed_lengths.append(int(token))

    first = parsed_lengths[0]
    if any(length != first for length in parsed_lengths[1:]):
        raise ValueError("Conflicting Content-Length headers")
    return first


def read_http_request_body(rfile: Any, headers: Any, max_body_bytes: int) -> bytes:
    """Read and validate an HTTP/1.1 request body (chunked or Content-Length)."""
    transfer_encoding = (headers.get("Transfer-Encoding") or "").lower()
    if "chunked" in transfer_encoding:
        return read_chunked_body(rfile, max_body_bytes)

    length = parse_content_length(headers)
    if length is None:
        return b""
    if length > max_body_bytes:
        raise PayloadTooLargeError(
            f"Request body ({length} bytes) exceeds max_body_bytes={max_body_bytes}"
        )
    if length == 0:
        return b""
    raw_bytes = read_exact_bytes(rfile, length)
    if len(raw_bytes) < length:
        raise ValueError("Truncated request body")
    return raw_bytes


def decode_json_or_text(raw_bytes: bytes) -> tuple[str, Any]:
    """Decode raw UTF-8 body bytes and parse JSON when valid."""
    raw_body = raw_bytes.decode("utf-8", errors="replace")
    if not raw_body:
        return "", None
    try:
        return raw_body, json.loads(raw_body)
    except json.JSONDecodeError:
        return raw_body, raw_body


def send_http_response(
    handler: BaseHTTPRequestHandler,
    status_code: int,
    payload: bytes,
    headers: Sequence[tuple[str, str]] = (),
) -> None:
    """Write an HTTP/1.1 response, suppressing benign client disconnects."""
    no_body_status = status_code in (204, 304) or 100 <= status_code < 200
    try:
        handler.send_response(status_code)
        for header_key, header_val in headers:
            if no_body_status and header_key.lower() == "content-length":
                continue
            handler.send_header(header_key, header_val)
        if not no_body_status:
            handler.send_header("Content-Length", str(len(payload)))
        handler.send_header("Connection", "close")
        handler.end_headers()
        if handler.command.upper() != "HEAD" and not no_body_status and payload:
            handler.wfile.write(payload)
    except _CLIENT_DISCONNECT_ERRORS:
        return None


def send_json_error(
    handler: BaseHTTPRequestHandler,
    status_code: int,
    payload: bytes,
) -> None:
    """Write a JSON error response with ``Connection: close``."""
    send_http_response(
        handler,
        status_code,
        payload,
        headers=(("Content-Type", "application/json; charset=utf-8"),),
    )


class SilentThreadingHTTPServer(ThreadingHTTPServer):
    """Threaded HTTP server silencing benign client disconnect tracebacks."""

    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        _, exc, _ = sys.exc_info()
        if exc is None or isinstance(
            exc,
            (
                BrokenPipeError,
                ConnectionAbortedError,
                ConnectionResetError,
                TimeoutError,
                OSError,
            ),
        ):
            return None
        super().handle_error(request, client_address)


class SilentThreadingHTTPServerV6(SilentThreadingHTTPServer):
    """IPv6 variant of :class:`SilentThreadingHTTPServer`."""

    address_family = socket.AF_INET6


def create_silent_http_server(
    host: str,
    port: int,
    handler_cls: type[BaseHTTPRequestHandler],
) -> ThreadingHTTPServer:
    """Create a bound IPv4 or IPv6 :class:`SilentThreadingHTTPServer`."""
    bind_host = normalize_bind_host(host)
    server_cls = (
        SilentThreadingHTTPServerV6 if is_ipv6_host(bind_host) else SilentThreadingHTTPServer
    )
    return server_cls((bind_host, port), handler_cls)


class BaseDispatchHTTPHandler(BaseHTTPRequestHandler):
    """HTTP handler dispatching all standard verbs to ``_handle_request()``."""

    def _handle_request(self) -> None:
        raise NotImplementedError

    def do_GET(self) -> None:
        self._handle_request()

    def do_POST(self) -> None:
        self._handle_request()

    def do_PUT(self) -> None:
        self._handle_request()

    def do_PATCH(self) -> None:
        self._handle_request()

    def do_DELETE(self) -> None:
        self._handle_request()

    def do_HEAD(self) -> None:
        self._handle_request()

    def do_OPTIONS(self) -> None:
        self._handle_request()

    def log_message(self, format: str, *args: Any) -> None:
        return None


__all__ = [
    "DEFAULT_MAX_BODY_BYTES",
    "DEFAULT_SOCKET_TIMEOUT",
    "BaseDispatchHTTPHandler",
    "PayloadTooLargeError",
    "SilentThreadingHTTPServer",
    "SilentThreadingHTTPServerV6",
    "create_silent_http_server",
    "decode_json_or_text",
    "format_http_url",
    "is_ipv6_host",
    "normalize_bind_host",
    "parse_content_length",
    "read_chunked_body",
    "read_exact_bytes",
    "read_http_request_body",
    "redact_http_headers",
    "send_http_response",
    "send_json_error",
]
