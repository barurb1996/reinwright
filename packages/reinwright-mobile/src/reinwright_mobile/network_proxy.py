"""Real Zero-Trust HTTP/HTTPS network proxy interception for native mobile apps.

Captures live HTTP requests and responses from Android/iOS emulators, simulators,
and physical devices into Reinwright's deterministic :class:`~reinwright.types.NetworkRecord`
pipeline (feeding ``no_5xx``, ``no_secret_leaks``, ``expect_network()``,
``OpenAPIValidator``, HTML5 waterfall, JUnit, and SARIF 2.1.0).

* **Zero new required dependencies**: stdlib :mod:`http.server` + :mod:`httpx`
  power both Reverse Proxy mode (``target_base_url="http://..."`` or ``"https://..."``)
  and Forward HTTP Proxy mode (``target_base_url=None``).
* **Optional HTTPS MITM extra**: ``pip install "reinwright-mobile[https]"`` adds
  ``mitmproxy`` support via :class:`MitmproxyNetworkAddon` (always lazily imported).
* **Zero-Trust Redaction**: serialized fields on :class:`NetworkRecord` are scrubbed
  strictly through :mod:`reinwright.redaction`, while an in-memory-only
  ``_raw_snapshot`` (via :meth:`~reinwright.types.NetworkRecord.with_raw_snapshot`)
  allows deterministic in-memory oracles (``no_secret_leaks``, ``expect_network``,
  ``OpenAPIValidator``) to inspect real unredacted traffic without persisting raw
  secrets to disk or reports.
"""

from __future__ import annotations

import contextlib
import copy
import fnmatch
import importlib
import ipaddress
import json
import logging
import math
import re
import socket
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any, TypeAlias
from urllib.parse import urlsplit, urlunsplit

import httpx

from reinwright.redaction import (
    REDACTED,
    redact_body,
    redact_headers,
    redact_inline_secrets,
    redact_url,
)
from reinwright.types import NetworkRecord

logger = logging.getLogger(__name__)

_DEFAULT_MAX_BODY_BYTES = 1_048_576
_DEFAULT_MAX_REQUEST_READ_BYTES = 16 * 1024 * 1024
_DEFAULT_UPSTREAM_TIMEOUT = 30.0
_SOCKET_TIMEOUT_S = 10.0
_MAX_CHUNK_TRAILER_LINES = 64

_HTTPX_DECODED_ENCODINGS: frozenset[str] = frozenset({"gzip", "x-gzip", "deflate", "identity"})

_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "fd00:ec2::254",
    }
)
_BLOCKED_IPV4_LINK_LOCAL = ipaddress.ip_network("169.254.0.0/16")
_BLOCKED_IPV6_METADATA = ipaddress.ip_network("fd00:ec2::/32")

_VALID_HOST_HEADER_RE = re.compile(
    r"^(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+)(?::\d{1,5})?$"
)
_STRICT_HEX_RE = re.compile(rb"^[0-9a-fA-F]{1,16}$")
_TRUNCATED_JSON_SECRET_TAIL_RE = re.compile(
    r'("[^"]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|'
    r'private[_-]?key|auth|credential|session|cookie|jwt|bearer)[^"]*"\s*:\s*")([^"\r\n]*)$',
    re.IGNORECASE,
)


class _BodyTooLargeError(ValueError):
    """Raised when an incoming HTTP request body exceeds the proxy read limit."""


class _ProxyTargetError(ValueError):
    """Raised when a proxy target URL is rejected (HTTP 400/403)."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code

_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)

_GQL_NAMED_OP_RE = re.compile(
    r"^\s*(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)

_MITMPROXY_INSTALL_HINT = (
    'Install optional HTTPS MITM support with: pip install "reinwright-mobile[https]"'
)


class _NonClosingTransport(httpx.BaseTransport):
    """Wraps a caller-provided ``httpx.BaseTransport`` so proxy shutdown never closes it."""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        return self._inner.handle_request(request)

    def close(self) -> None:
        return None


def _decode_header_part(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("latin-1", errors="replace")
    return str(value)


if TYPE_CHECKING:
    _HeaderSource: TypeAlias = (
        Mapping[str, Any] | Message[str, str] | Iterable[tuple[Any, Any]] | None
    )


def _iter_header_pairs(headers: _HeaderSource) -> list[tuple[str, str]]:
    if headers is None:
        return []
    multi_items = getattr(headers, "multi_items", None)
    if callable(multi_items):
        return [(_decode_header_part(k), _decode_header_part(v)) for k, v in multi_items()]
    if isinstance(headers, (Mapping, Message)):
        items_fn: Any = headers.items
        try:
            raw_items = items_fn(multi=True)
        except TypeError:
            raw_items = items_fn()
        return [(_decode_header_part(k), _decode_header_part(v)) for k, v in raw_items]
    items_attr = getattr(headers, "items", None)
    if callable(items_attr):
        try:
            raw_items = items_attr(multi=True)
        except TypeError:
            raw_items = items_attr()
        return [(_decode_header_part(k), _decode_header_part(v)) for k, v in raw_items]
    return [(_decode_header_part(k), _decode_header_part(v)) for k, v in headers]


def _normalize_headers(headers: _HeaderSource) -> dict[str, str]:
    """Normalize arbitrary header mappings/iterables into ``dict[str, str]``.

    Multiple ``Set-Cookie`` headers are joined with ``"\\n"`` (RFC 9110); other
    repeated headers are comma-joined.
    """
    grouped: dict[str, tuple[str, list[str]]] = {}
    for name, value in _iter_header_pairs(headers):
        lower = name.lower()
        if lower not in grouped:
            grouped[lower] = (name, [value])
        else:
            grouped[lower][1].append(value)

    normalized: dict[str, str] = {}
    for lower, (original_name, values) in grouped.items():
        if len(values) == 1:
            normalized[original_name] = values[0]
        elif lower == "set-cookie":
            normalized[original_name] = "\n".join(values)
        else:
            normalized[original_name] = ", ".join(values)
    return normalized


def _lookup_header_ci(headers: Mapping[str, str], target_lower: str) -> str:
    for key, value in headers.items():
        if key.lower() == target_lower:
            return value
    return ""


def _parse_body_payload(
    raw_body: Any,
    *,
    content_type: str = "",
    max_body_bytes: int = _DEFAULT_MAX_BODY_BYTES,
) -> Any:
    """Parse JSON bodies when content-type is JSON, falling back to truncated UTF-8 text."""
    if raw_body is None:
        return None
    ct_lower = (content_type or "").lower()
    is_json_ct = "json" in ct_lower

    if isinstance(raw_body, (bytes, bytearray)):
        raw_bytes = bytes(raw_body)
        if not raw_bytes:
            return None
        truncated = len(raw_bytes) > max_body_bytes
        sliced = raw_bytes[:max_body_bytes] if truncated else raw_bytes
        decoded = sliced.decode("utf-8", errors="replace")
        if is_json_ct or (not ct_lower and not truncated and decoded.lstrip().startswith(("{", "["))):
            try:
                return json.loads(decoded)
            except (json.JSONDecodeError, ValueError):
                return decoded
        return decoded

    if isinstance(raw_body, str):
        if raw_body == "":
            return None
        encoded = raw_body.encode("utf-8", errors="replace")
        truncated = len(encoded) > max_body_bytes
        text = encoded[:max_body_bytes].decode("utf-8", errors="ignore") if truncated else raw_body
        if is_json_ct or (not ct_lower and not truncated and text.lstrip().startswith(("{", "["))):
            try:
                return json.loads(text)
            except (json.JSONDecodeError, ValueError):
                return text
        return text

    return raw_body


def _detect_graphql_operation(request_body: Any) -> str | None:
    """Infer GraphQL ``operationName`` (or query/mutation/subscription name) from JSON body."""
    if not isinstance(request_body, Mapping):
        return None
    raw_op = request_body.get("operationName")
    if isinstance(raw_op, str) and raw_op.strip():
        return raw_op.strip()
    raw_query = request_body.get("query")
    if isinstance(raw_query, str) and raw_query.strip():
        match = _GQL_NAMED_OP_RE.search(raw_query)
        if match is not None:
            return match.group(1)
        stripped = raw_query.lstrip().lower()
        if stripped.startswith("mutation"):
            return "mutation"
        if stripped.startswith("subscription"):
            return "subscription"
        return "query"
    return None


def _normalize_host_pattern(pattern: str) -> str:
    cleaned = pattern.strip().lower()
    if "://" in cleaned:
        parsed = urlsplit(cleaned)
        if parsed.port is not None and parsed.hostname:
            return f"{parsed.hostname.lower()}:{parsed.port}"
        return (parsed.hostname or "").lower()
    return cleaned.split("/", 1)[0]


def _host_matches_pattern(hostname: str, hostport: str, pattern: str) -> bool:
    norm_pat = _normalize_host_pattern(pattern)
    if not norm_pat:
        return False
    if ":" in norm_pat and not (norm_pat.startswith("[") and norm_pat.endswith("]")):
        return fnmatch.fnmatchcase(hostport, norm_pat)
    target_pat = norm_pat.strip("[]")
    return fnmatch.fnmatchcase(hostname, target_pat)


def _should_record_url(
    url: str,
    *,
    include_hosts: Sequence[str] | None,
    exclude_hosts: Sequence[str] | None,
) -> bool:
    """Return True if *url*'s host passes ``include_hosts`` / ``exclude_hosts`` filters."""
    if include_hosts is None and not exclude_hosts:
        return True
    parsed = urlsplit(url)
    hostname = (parsed.hostname or "").lower()
    netloc = (parsed.netloc or "").lower()
    hostport = netloc.rsplit("@", 1)[-1] if "@" in netloc else netloc

    if exclude_hosts and any(
        _host_matches_pattern(hostname, hostport, pat) for pat in exclude_hosts
    ):
        return False
    if include_hosts is not None:
        return any(_host_matches_pattern(hostname, hostport, pat) for pat in include_hosts)
    return True


def _format_proxy_url(host: str, port: int) -> str:
    if ":" in host and not (host.startswith("[") and host.endswith("]")):
        return f"http://[{host}]:{port}"
    return f"http://{host}:{port}"


def _build_reverse_target_url(target_base_url: str, raw_request_target: str) -> str:
    """Combine *target_base_url* with an incoming request path and query string."""
    parsed_req = urlsplit(raw_request_target)
    req_path = parsed_req.path or "/"
    req_query = parsed_req.query

    parsed_base = urlsplit(target_base_url)
    base_path = parsed_base.path.rstrip("/")
    joined_path = (base_path or "/") if req_path == "/" else f"{base_path}/{req_path.lstrip('/')}"
    if req_path.endswith("/") and not joined_path.endswith("/"):
        joined_path += "/"

    if parsed_base.query and req_query:
        joined_query = f"{parsed_base.query}&{req_query}"
    else:
        joined_query = req_query or parsed_base.query

    return urlunsplit((parsed_base.scheme, parsed_base.netloc, joined_path, joined_query, ""))


def _connection_header_tokens(headers: Iterable[tuple[str, str]]) -> set[str]:
    tokens: set[str] = set()
    for name, value in headers:
        if name.lower() == "connection":
            for item in value.split(","):
                tok = item.strip().lower()
                if tok:
                    tokens.add(tok)
    return tokens


def _filter_accept_encoding(raw_value: str) -> str | None:
    """Keep only encodings natively decoded by stdlib/httpx (`gzip`, `deflate`, `identity`)."""
    kept: list[str] = []
    for part in raw_value.split(","):
        token = part.strip()
        if not token:
            continue
        encoding = token.split(";", 1)[0].strip().lower()
        if encoding in _HTTPX_DECODED_ENCODINGS:
            kept.append(token)
    return ", ".join(kept) if kept else None


def _filter_forward_request_headers(
    headers: Iterable[tuple[str, str]],
) -> list[tuple[str, str]]:
    """Strip hop-by-hop headers, ``host``/``content-length``, and undecodable ``Accept-Encoding``."""
    pairs = list(headers)
    extra_hop = _connection_header_tokens(pairs)
    skip = _HOP_BY_HOP_HEADERS | extra_hop | {"host", "content-length"}
    filtered: list[tuple[str, str]] = []
    for k, v in pairs:
        low = k.lower()
        if low in skip:
            continue
        if low == "accept-encoding":
            safe_ae = _filter_accept_encoding(v)
            if safe_ae:
                filtered.append((k, safe_ae))
            continue
        filtered.append((k, v))
    return filtered


def _response_encoding_was_decoded(headers: Iterable[tuple[str, str]]) -> bool:
    """Return True if all response ``Content-Encoding`` tokens are decoded by ``httpx``."""
    encodings: list[str] = []
    for name, value in headers:
        if name.lower() == "content-encoding":
            for part in value.split(","):
                tok = part.strip().lower()
                if tok:
                    encodings.append(tok)
    if not encodings:
        return True
    return all(enc in _HTTPX_DECODED_ENCODINGS for enc in encodings)


def _filter_relay_response_headers(
    headers: Iterable[tuple[str, str]],
    *,
    preserve_content_length: bool = False,
    strip_content_encoding: bool = True,
) -> list[tuple[str, str]]:
    """Strip hop-by-hop headers (and ``Content-Encoding`` only when decoded) before relay."""
    pairs = list(headers)
    extra_hop = _connection_header_tokens(pairs)
    skip = _HOP_BY_HOP_HEADERS | extra_hop
    if strip_content_encoding:
        skip = skip | {"content-encoding"}
    if not preserve_content_length:
        skip = skip | {"content-length"}
    return [(k, v) for k, v in pairs if k.lower() not in skip]


def _header_values_ci(headers: Mapping[str, Any] | Message[str, str], target_name: str) -> list[str]:
    """Return all values for *target_name* (case-insensitive) from Message or Mapping."""
    get_all = getattr(headers, "get_all", None)
    if callable(get_all):
        raw = get_all(target_name)
        if raw:
            return [str(v) for v in raw]
        return []
    target_low = target_name.lower()
    return [str(v) for k, v in _iter_header_pairs(headers) if k.lower() == target_low]


def _read_exact_bytes(rfile: Any, count: int) -> bytes:
    """Read exactly *count* bytes or raise ``ValueError`` on premature EOF."""
    if count <= 0:
        return b""
    buf = bytearray()
    remaining = count
    while remaining > 0:
        piece = rfile.read(remaining)
        if not piece:
            raise ValueError("Truncated HTTP request body (unexpected EOF)")
        buf.extend(piece)
        remaining -= len(piece)
    return bytes(buf)


def _read_incoming_body(
    rfile: Any,
    headers: Mapping[str, Any] | Message[str, str],
    *,
    max_read_bytes: int = _DEFAULT_MAX_REQUEST_READ_BYTES,
) -> bytes:
    """Read an HTTP/1.x request body strictly enforcing RFC 9112 framing & size limits."""
    te_values = _header_values_ci(headers, "Transfer-Encoding")
    te_tokens = [
        tok.strip().lower()
        for val in te_values
        for tok in val.split(",")
        if tok.strip()
    ]
    cl_values = [v.strip() for v in _header_values_ci(headers, "Content-Length") if v.strip()]

    if te_tokens:
        if "chunked" not in te_tokens or te_tokens[-1] != "chunked":
            raise ValueError("Unsupported or malformed Transfer-Encoding header")
        chunks: list[bytes] = []
        total_read = 0
        while True:
            size_line = rfile.readline(65536)
            if not size_line:
                raise ValueError("Truncated chunked HTTP body (missing terminator)")
            if not size_line.endswith(b"\n"):
                raise ValueError("Overlong HTTP chunk size line")
            size_token = size_line.rstrip(b"\r\n").split(b";", 1)[0].strip()
            if not size_token or _STRICT_HEX_RE.match(size_token) is None:
                raise ValueError("Invalid HTTP chunk size")
            chunk_size = int(size_token, 16)
            if chunk_size == 0:
                for _ in range(_MAX_CHUNK_TRAILER_LINES + 1):
                    trailer = rfile.readline(16384)
                    if not trailer:
                        raise ValueError("Truncated chunked HTTP trailers")
                    if trailer in (b"\r\n", b"\n"):
                        break
                else:
                    raise ValueError("Too many HTTP chunk trailer lines")
                break
            total_read += chunk_size
            if total_read > max_read_bytes:
                raise _BodyTooLargeError(
                    f"Request body exceeds maximum allowed size ({max_read_bytes} bytes)"
                )
            chunk = _read_exact_bytes(rfile, chunk_size)
            chunks.append(chunk)
            crlf = _read_exact_bytes(rfile, 2)
            if crlf != b"\r\n":
                raise ValueError("Malformed HTTP chunk terminator (expected CRLF)")
        return b"".join(chunks)

    if not cl_values:
        return b""

    parsed_lengths: set[int] = set()
    for raw_len in cl_values:
        if not raw_len.isdigit():
            raise ValueError("Invalid Content-Length header")
        parsed_lengths.add(int(raw_len))
    if len(parsed_lengths) > 1:
        raise ValueError("Conflicting Content-Length headers")
    content_length = next(iter(parsed_lengths))
    if content_length > max_read_bytes:
        raise _BodyTooLargeError(
            f"Content-Length ({content_length} bytes) exceeds maximum allowed size ({max_read_bytes} bytes)"
        )
    if content_length == 0:
        return b""
    return _read_exact_bytes(rfile, content_length)


def _scrub_truncated_secret_tail(body: Any) -> Any:
    """Scrub unclosed sensitive JSON string values that crossed ``max_body_bytes`` truncation."""
    if not isinstance(body, str) or not body:
        return body
    return _TRUNCATED_JSON_SECRET_TAIL_RE.sub(rf"\1{REDACTED}", body)


def _is_blocked_metadata_target(url: str) -> bool:
    """Return True when *url* targets a cloud metadata endpoint or link-local metadata IP."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    if host in _BLOCKED_METADATA_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return ip in _BLOCKED_IPV4_LINK_LOCAL
    if ip.ipv4_mapped is not None and ip.ipv4_mapped in _BLOCKED_IPV4_LINK_LOCAL:
        return True
    return ip in _BLOCKED_IPV6_METADATA


def _validate_host_header(host_header: str) -> tuple[str, int | None] | None:
    """Validate an HTTP ``Host`` header against authority/userinfo/path/fragment injection."""
    cleaned = host_header.strip()
    if not cleaned or _VALID_HOST_HEADER_RE.match(cleaned) is None:
        return None
    parsed = urlsplit(f"http://{cleaned}")
    if parsed.username is not None or parsed.password is not None:
        return None
    if parsed.path or parsed.query or parsed.fragment or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    return parsed.hostname.lower(), port


def build_mobile_network_record(
    *,
    method: str,
    url: str,
    status: int | None = None,
    request_headers: _HeaderSource = None,
    response_headers: _HeaderSource = None,
    request_body: Any = None,
    response_body: Any = None,
    request_content_type: str | None = None,
    response_content_type: str | None = None,
    failed: bool = False,
    failure_text: str | None = None,
    duration_ms: float = 0.0,
    started_offset_ms: float = 0.0,
    resource_type: str = "fetch",
    max_body_bytes: int = _DEFAULT_MAX_BODY_BYTES,
    source: str = "mobile_proxy",
    graphql_operation: str | None = None,
) -> NetworkRecord:
    """Build a Zero-Trust redacted :class:`NetworkRecord` with an in-memory raw snapshot.

    * Serialized fields (``url``, ``request_headers``, ``response_headers``,
      ``request_body``, ``response_body``, ``failure_text``) are redacted strictly
      through :mod:`reinwright.redaction` so raw secrets never serialize to
      ``evidence.json``, HTML, JUnit, or SARIF.
    * The in-memory-only ``_raw_snapshot`` (via :meth:`NetworkRecord.with_raw_snapshot`)
      retains unredacted traffic so core's ``no_secret_leaks``, ``expect_network()``,
      and ``OpenAPIValidator`` inspect real payloads.
    """
    if isinstance(max_body_bytes, bool) or max_body_bytes < 0:
        raise ValueError("max_body_bytes must be a non-negative integer.")

    upper_method = (method or "GET").strip().upper()
    raw_req_headers = _normalize_headers(request_headers)
    raw_resp_headers = _normalize_headers(response_headers)

    req_ct = (
        request_content_type
        if request_content_type is not None
        else _lookup_header_ci(raw_req_headers, "content-type")
    )
    resp_ct = (
        response_content_type
        if response_content_type is not None
        else _lookup_header_ci(raw_resp_headers, "content-type")
    )

    parsed_req_body = _parse_body_payload(
        request_body,
        content_type=req_ct,
        max_body_bytes=max_body_bytes,
    )
    parsed_resp_body = _parse_body_payload(
        response_body,
        content_type=resp_ct,
        max_body_bytes=max_body_bytes,
    )

    resolved_gql = (
        graphql_operation
        if graphql_operation is not None
        else _detect_graphql_operation(parsed_req_body)
    )
    safe_gql = redact_inline_secrets(resolved_gql) if resolved_gql else resolved_gql

    safe_url = redact_url(url)
    safe_req_headers = redact_headers(raw_req_headers, redact_values=True)
    safe_resp_headers = redact_headers(raw_resp_headers, redact_values=True)
    safe_req_body = _scrub_truncated_secret_tail(redact_body(parsed_req_body))
    safe_resp_body = _scrub_truncated_secret_tail(redact_body(parsed_resp_body))
    safe_failure = redact_inline_secrets(failure_text) if failure_text else failure_text

    return NetworkRecord(
        method=upper_method,
        url=safe_url,
        status=status,
        resource_type=resource_type,
        request_headers=safe_req_headers,
        response_headers=safe_resp_headers,
        request_body=safe_req_body,
        response_body=safe_resp_body,
        failed=bool(failed),
        failure_text=safe_failure,
        duration_ms=max(0.0, float(duration_ms)),
        graphql_operation=safe_gql,
        source=source,
        started_offset_ms=max(0.0, float(started_offset_ms)),
    ).with_raw_snapshot(
        url=url,
        request_headers=dict(raw_req_headers),
        response_headers=dict(raw_resp_headers),
        request_body=copy.deepcopy(parsed_req_body) if parsed_req_body is not None else None,
        response_body=copy.deepcopy(parsed_resp_body) if parsed_resp_body is not None else None,
        failure_text=failure_text,
        has_request_body=True,
        has_response_body=True,
        has_failure_text=failure_text is not None,
    )


class _SilentThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class _SilentThreadingHTTPServerV6(_SilentThreadingHTTPServer):
    address_family = socket.AF_INET6


class MobileNetworkProxy:
    """Zero-dependency local HTTP forward/reverse proxy capturing Zero-Trust mobile traffic.

    Supports two modes:

    * **Reverse Proxy mode** (``target_base_url`` set, e.g. ``"http://127.0.0.1:8080"``
      or ``"https://api.staging.example.com"``): mobile app points its API base URL to
      ``proxy.proxy_url`` (or ``proxy.android_emulator_url`` on Android emulators).
    * **Forward HTTP Proxy mode** (``target_base_url=None``): handles standard absolute-URI
      HTTP proxy requests (``GET http://api.example.com/v1/orders HTTP/1.1``).
    """

    def __init__(
        self,
        *,
        harness: Any | None = None,
        on_record: Callable[[NetworkRecord], None] | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
        target_base_url: str | None = None,
        include_hosts: Sequence[str] | None = None,
        exclude_hosts: Sequence[str] | None = None,
        max_body_bytes: int = _DEFAULT_MAX_BODY_BYTES,
        upstream_timeout: float = _DEFAULT_UPSTREAM_TIMEOUT,
        upstream_transport: httpx.BaseTransport | None = None,
        verify_tls: bool = True,
    ) -> None:
        if isinstance(max_body_bytes, bool) or max_body_bytes < 0:
            raise ValueError("max_body_bytes must be a non-negative integer.")
        if (
            isinstance(upstream_timeout, bool)
            or not math.isfinite(upstream_timeout)
            or upstream_timeout <= 0.0
        ):
            raise ValueError("upstream_timeout must be a finite number > 0.0.")

        cleaned_target: str | None = None
        if target_base_url is not None:
            stripped = target_base_url.strip()
            if stripped:
                parsed = urlsplit(stripped)
                if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
                    raise ValueError(
                        f"target_base_url must be a valid http:// or https:// URL, "
                        f"got {target_base_url!r}."
                    )
                cleaned_target = stripped

        self._host = host
        self._requested_port = int(port)
        self._bound_port: int | None = None
        self._target_base_url = cleaned_target
        self._include_hosts: tuple[str, ...] | None = (
            tuple(include_hosts) if include_hosts is not None else None
        )
        self._exclude_hosts: tuple[str, ...] | None = (
            tuple(exclude_hosts) if exclude_hosts is not None else None
        )
        self._max_body_bytes = int(max_body_bytes)
        self._upstream_timeout = float(upstream_timeout)
        self._upstream_transport = upstream_transport
        self._verify_tls = bool(verify_tls)

        self._lock = threading.RLock()
        self._harness: Any | None = None
        self._on_record = on_record
        self._records: list[NetworkRecord] = []
        self._server: _SilentThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._client: httpx.Client | None = None
        self._started_perf: float = time.perf_counter()
        self._active_handlers: set[threading.Thread] = set()

        if harness is not None:
            self.attach_harness(harness)

    @property
    def host(self) -> str:
        """Bind host address for the proxy server."""
        return self._host

    @property
    def port(self) -> int:
        """Bound TCP port (or requested port prior to :meth:`start`)."""
        with self._lock:
            return self._bound_port if self._bound_port is not None else self._requested_port

    @property
    def proxy_url(self) -> str:
        """Local HTTP URL of this proxy (``http://<host>:<port>``)."""
        return _format_proxy_url(self._host, self.port)

    @property
    def android_emulator_url(self) -> str:
        """Android emulator host-loopback URL (``http://10.0.2.2:<port>``)."""
        return f"http://10.0.2.2:{self.port}"

    @property
    def target_base_url(self) -> str | None:
        """Configured reverse-proxy upstream base URL, or ``None`` in forward-proxy mode."""
        return self._target_base_url

    @property
    def records(self) -> list[NetworkRecord]:
        """Return a thread-safe shallow copy of captured :class:`NetworkRecord` objects."""
        with self._lock:
            return list(self._records)

    @property
    def is_running(self) -> bool:
        """Return True while the local proxy server thread is active."""
        with self._lock:
            return self._server is not None

    def attach_harness(self, harness: Any) -> None:
        """Wire *harness* so every captured record is forwarded to ``harness.record_network``."""
        record_fn = getattr(harness, "record_network", None)
        if not callable(record_fn):
            raise TypeError(
                "attach_harness requires a harness object exposing a callable .record_network(record) method."
            )
        with self._lock:
            self._harness = harness

    def clear_records(self) -> None:
        """Discard all records accumulated in :attr:`records`."""
        with self._lock:
            self._records.clear()

    def _emit_record(self, record: NetworkRecord) -> None:
        with self._lock:
            self._records.append(record)
            harness = self._harness
            on_record = self._on_record
        if harness is not None:
            try:
                harness.record_network(record)
            except Exception as exc:
                logger.warning("MobileNetworkProxy harness.record_network failed: %s", exc)
        if on_record is not None:
            try:
                on_record(record)
            except Exception as exc:
                logger.warning("MobileNetworkProxy on_record callback failed: %s", exc)

    def _create_upstream_client(self) -> httpx.Client:
        client_kwargs: dict[str, Any] = {
            "timeout": self._upstream_timeout,
            "follow_redirects": False,
            "trust_env": False,
        }
        if self._upstream_transport is not None:
            client_kwargs["transport"] = _NonClosingTransport(self._upstream_transport)
        else:
            client_kwargs["verify"] = self._verify_tls
        return httpx.Client(**client_kwargs)

    def _is_self_target(self, url: str) -> bool:
        """Return True when *url* targets this proxy's own listening address/port."""
        bound_port = self._bound_port
        if bound_port is None or bound_port <= 0:
            return False
        parsed = urlsplit(url)
        try:
            target_port = parsed.port
        except ValueError:
            return True
        effective_port = target_port if target_port is not None else (
            443 if parsed.scheme.lower() == "https" else 80
        )
        if effective_port != bound_port:
            return False
        target_host = (parsed.hostname or "").strip().lower().strip("[]")
        self_hosts = {
            self._host.strip().lower().strip("[]"),
            "127.0.0.1",
            "localhost",
            "::1",
            "0.0.0.0",
            "::",
        }
        return target_host in self_hosts

    def _resolve_upstream_url(
        self,
        raw_target: str,
        headers: Mapping[str, Any] | Message[str, str],
    ) -> str | None:
        if self._target_base_url is not None:
            candidate = _build_reverse_target_url(self._target_base_url, raw_target)
            if _is_blocked_metadata_target(candidate):
                raise _ProxyTargetError(
                    403,
                    "Blocked proxy request to cloud metadata / link-local endpoint.",
                )
            if self._is_self_target(candidate):
                raise _ProxyTargetError(
                    400,
                    "Refused recursive self-proxy target pointing back to MobileNetworkProxy.",
                )
            return candidate

        parsed = urlsplit(raw_target)
        if parsed.scheme.lower() in ("http", "https") and parsed.netloc:
            if _is_blocked_metadata_target(raw_target):
                raise _ProxyTargetError(
                    403,
                    "Blocked proxy request to cloud metadata / link-local endpoint.",
                )
            if self._is_self_target(raw_target):
                raise _ProxyTargetError(
                    400,
                    "Refused recursive self-proxy target pointing back to MobileNetworkProxy.",
                )
            return raw_target

        # Fallback: relative path with strictly validated non-self Host header
        host_header = str(headers.get("Host") or "").strip()
        if host_header:
            validated_host = _validate_host_header(host_header)
            if validated_host is None:
                raise _ProxyTargetError(400, "Malformed or unsafe Host header.")
            hostname, port = validated_host
            host_part = f"[{hostname}]" if ":" in hostname else hostname
            authority = f"{host_part}:{port}" if port is not None else host_part
            path_part = raw_target if raw_target.startswith("/") else f"/{raw_target}"
            candidate = f"http://{authority}{path_part}"
            if _is_blocked_metadata_target(candidate):
                raise _ProxyTargetError(
                    403,
                    "Blocked proxy request to cloud metadata / link-local endpoint.",
                )
            if self._is_self_target(candidate):
                return None
            return candidate
        return None

    def _register_handler_thread(self) -> threading.Thread:
        current = threading.current_thread()
        with self._lock:
            self._active_handlers.add(current)
        return current

    def _unregister_handler_thread(self, current: threading.Thread) -> None:
        with self._lock:
            self._active_handlers.discard(current)

    def start(self) -> MobileNetworkProxy:
        """Start the local HTTP proxy in a background daemon thread (idempotent)."""
        with self._lock:
            if self._server is not None:
                return self

            owner = self
            client = self._create_upstream_client()
            self._client = client
            self._started_perf = time.perf_counter()

            class _MobileProxyHandler(BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"
                timeout = _SOCKET_TIMEOUT_S

                def log_message(self, format: str, *args: Any) -> None:
                    return None

                def _send_json(self, status_code: int, payload: Mapping[str, Any]) -> None:
                    body = json.dumps(dict(payload)).encode("utf-8")
                    with contextlib.suppress(BrokenPipeError, ConnectionResetError, OSError):
                        self.send_response(status_code)
                        self.send_header("Content-Type", "application/json; charset=utf-8")
                        self.send_header("Content-Length", str(len(body)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        if self.command.upper() != "HEAD":
                            self.wfile.write(body)

                def _proxy_request(self) -> None:
                    worker_thread = owner._register_handler_thread()
                    try:
                        self.close_connection = True
                        method = self.command.upper()
                        try:
                            upstream_url = owner._resolve_upstream_url(self.path, self.headers)
                        except _ProxyTargetError as exc:
                            self._send_json(exc.status_code, {"error": str(exc)})
                            return
                        if upstream_url is None:
                            self._send_json(
                                400,
                                {
                                    "error": "Forward HTTP proxy requires an absolute target URL.",
                                    "hint": (
                                        "Configure your HTTP client to use this proxy with full URLs "
                                        "(e.g. GET http://api.example.com/v1/orders), or initialize "
                                        'MobileNetworkProxy(target_base_url="http://...") for '
                                        "reverse-proxy mode."
                                    ),
                                },
                            )
                            return

                        try:
                            raw_req_bytes = _read_incoming_body(
                                self.rfile,
                                self.headers,
                                max_read_bytes=max(
                                    owner._max_body_bytes * 4,
                                    _DEFAULT_MAX_REQUEST_READ_BYTES,
                                ),
                            )
                        except _BodyTooLargeError as exc:
                            self._send_json(413, {"error": redact_inline_secrets(str(exc))})
                            return
                        except ValueError as exc:
                            self._send_json(
                                400,
                                {"error": f"Malformed request body: {redact_inline_secrets(str(exc))}"},
                            )
                            return

                        incoming_pairs = _iter_header_pairs(self.headers)
                        forward_headers = _filter_forward_request_headers(incoming_pairs)
                        should_record = _should_record_url(
                            upstream_url,
                            include_hosts=owner._include_hosts,
                            exclude_hosts=owner._exclude_hosts,
                        )

                        start_perf = time.perf_counter()
                        started_offset_ms = max(0.0, (start_perf - owner._started_perf) * 1000.0)

                        try:
                            upstream_resp = client.request(
                                method,
                                upstream_url,
                                headers=forward_headers,
                                content=raw_req_bytes if raw_req_bytes else None,
                            )
                        except Exception as exc:
                            duration_ms = max(0.0, (time.perf_counter() - start_perf) * 1000.0)
                            raw_failure = f"{type(exc).__name__}: {exc}"
                            if should_record:
                                failed_rec = build_mobile_network_record(
                                    method=method,
                                    url=upstream_url,
                                    status=None,
                                    request_headers=incoming_pairs,
                                    response_headers={},
                                    request_body=raw_req_bytes,
                                    response_body=None,
                                    failed=True,
                                    failure_text=raw_failure,
                                    duration_ms=duration_ms,
                                    started_offset_ms=started_offset_ms,
                                    max_body_bytes=owner._max_body_bytes,
                                )
                                owner._emit_record(failed_rec)
                            self._send_json(
                                502,
                                {
                                    "error": "Upstream request failed",
                                    "detail": redact_inline_secrets(raw_failure),
                                },
                            )
                            return

                        duration_ms = max(0.0, (time.perf_counter() - start_perf) * 1000.0)
                        resp_bytes = upstream_resp.content
                        upstream_req_headers = _iter_header_pairs(upstream_resp.request.headers)
                        upstream_resp_headers = _iter_header_pairs(upstream_resp.headers)

                        if should_record:
                            rec = build_mobile_network_record(
                                method=method,
                                url=str(upstream_resp.request.url),
                                status=upstream_resp.status_code,
                                request_headers=upstream_req_headers,
                                response_headers=upstream_resp_headers,
                                request_body=raw_req_bytes,
                                response_body=resp_bytes,
                                failed=False,
                                failure_text=None,
                                duration_ms=duration_ms,
                                started_offset_ms=started_offset_ms,
                                max_body_bytes=owner._max_body_bytes,
                            )
                            owner._emit_record(rec)

                        status_code = upstream_resp.status_code
                        no_body = (
                            method == "HEAD"
                            or status_code in (204, 304)
                            or (100 <= status_code < 200)
                        )
                        relay_headers = _filter_relay_response_headers(
                            upstream_resp_headers,
                            preserve_content_length=(method == "HEAD"),
                            strip_content_encoding=_response_encoding_was_decoded(
                                upstream_resp_headers
                            ),
                        )

                        with contextlib.suppress(BrokenPipeError, ConnectionResetError, OSError):
                            self.send_response(status_code)
                            for h_name, h_val in relay_headers:
                                self.send_header(h_name, h_val)
                            if not no_body:
                                self.send_header("Content-Length", str(len(resp_bytes)))
                            self.send_header("Connection", "close")
                            self.end_headers()
                            if not no_body and resp_bytes:
                                self.wfile.write(resp_bytes)
                    finally:
                        owner._unregister_handler_thread(worker_thread)

                def do_CONNECT(self) -> None:
                    self.close_connection = True
                    self._send_json(
                        501,
                        {
                            "error": (
                                "HTTPS CONNECT interception requires optional mitmproxy support "
                                "or reverse-proxy mode."
                            ),
                            "hint": (
                                f"{_MITMPROXY_INSTALL_HINT}, or run MobileNetworkProxy in "
                                'reverse-proxy mode with target_base_url="https://...".'
                            ),
                        },
                    )

                def do_GET(self) -> None:
                    self._proxy_request()

                def do_POST(self) -> None:
                    self._proxy_request()

                def do_PUT(self) -> None:
                    self._proxy_request()

                def do_PATCH(self) -> None:
                    self._proxy_request()

                def do_DELETE(self) -> None:
                    self._proxy_request()

                def do_HEAD(self) -> None:
                    self._proxy_request()

                def do_OPTIONS(self) -> None:
                    self._proxy_request()

                def do_TRACE(self) -> None:
                    self._proxy_request()

            server_cls = (
                _SilentThreadingHTTPServerV6
                if ":" in self._host
                else _SilentThreadingHTTPServer
            )
            try:
                server = server_cls(
                    (self._host.strip("[]"), self._requested_port),
                    _MobileProxyHandler,
                )
            except Exception:
                client.close()
                self._client = None
                raise

            self._bound_port = int(server.server_address[1])
            self._server = server
            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.05},
                daemon=True,
                name=f"reinwright-mobile-proxy-{self._bound_port}",
            )
            self._thread = thread
            thread.start()
        return self

    def stop(self) -> None:
        """Stop the local HTTP proxy, join threads, and close all sockets cleanly."""
        with self._lock:
            server = self._server
            thread = self._thread
            client = self._client
            self._server = None
            self._thread = None
            self._client = None

        try:
            if server is not None:
                try:
                    server.shutdown()
                finally:
                    server.server_close()
        finally:
            if thread is not None and thread.is_alive():
                thread.join(timeout=3.0)
            with self._lock:
                handlers = list(self._active_handlers)
            for handler_thread in handlers:
                if handler_thread is not threading.current_thread() and handler_thread.is_alive():
                    handler_thread.join(timeout=2.0)
            if client is not None:
                with contextlib.suppress(Exception):
                    client.close()

    def __enter__(self) -> MobileNetworkProxy:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# Optional HTTPS MITM support (`mitmproxy` extra — strictly lazy import)
# ---------------------------------------------------------------------------


def require_mitmproxy() -> Any:
    """Lazily import ``mitmproxy`` or raise an actionable :class:`ImportError`."""
    try:
        return importlib.import_module("mitmproxy")
    except ImportError as exc:
        raise ImportError(
            f"Optional HTTPS MITM proxy support requires mitmproxy. {_MITMPROXY_INSTALL_HINT}"
        ) from exc


def start_mitmproxy_hint(
    *,
    host: str = "127.0.0.1",
    port: int = 8080,
    addon_script: str | None = None,
) -> str:
    """Return a concise setup hint for running ``mitmproxy`` HTTPS MITM with Reinwright."""
    script_flag = f" -s {addon_script}" if addon_script else ""
    return (
        f"{_MITMPROXY_INSTALL_HINT}\n"
        f"Start mitmdump: mitmdump --listen-host {host} --listen-port {port}{script_flag}\n"
        f"Android emulator proxy: 10.0.2.2:{port} (or `adb reverse tcp:{port} tcp:{port}` "
        f"and proxy 127.0.0.1:{port})."
    )


def _extract_flow_url(req: Any) -> str:
    raw_url = getattr(req, "url", None)
    if isinstance(raw_url, str) and raw_url:
        return raw_url
    pretty_url = getattr(req, "pretty_url", None)
    if isinstance(pretty_url, str) and pretty_url:
        return pretty_url
    scheme = str(getattr(req, "scheme", "https") or "https")
    host = str(getattr(req, "host", "") or "")
    port = getattr(req, "port", None)
    path = str(getattr(req, "path", "/") or "/")
    if host:
        default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        netloc = host if (port is None or default_port) else f"{host}:{port}"
        return f"{scheme}://{netloc}{path}"
    return path


def _extract_flow_body(message: Any) -> Any:
    if message is None:
        return None
    try:
        content = getattr(message, "content", None)
    except (ValueError, LookupError, TypeError):
        content = None
    if content is not None:
        return content
    raw_content = getattr(message, "raw_content", None)
    if raw_content is not None:
        return raw_content
    try:
        text = getattr(message, "text", None)
    except (ValueError, LookupError, TypeError):
        text = None
    if text is not None:
        return text
    return getattr(message, "body", None)


class MitmproxyNetworkAddon:
    """``mitmproxy`` addon capturing HTTPS flows as Zero-Trust :class:`NetworkRecord`s.

    Works with duck-typed ``flow`` objects exposing ``flow.request`` and
    ``flow.response`` / ``flow.error`` so it can be unit-tested 100% offline
    without ``mitmproxy`` installed.
    """

    def __init__(
        self,
        *,
        harness: Any | None = None,
        on_record: Callable[[NetworkRecord], None] | None = None,
        include_hosts: Sequence[str] | None = None,
        exclude_hosts: Sequence[str] | None = None,
        max_body_bytes: int = _DEFAULT_MAX_BODY_BYTES,
    ) -> None:
        if isinstance(max_body_bytes, bool) or max_body_bytes < 0:
            raise ValueError("max_body_bytes must be a non-negative integer.")
        self._lock = threading.RLock()
        self._harness: Any | None = None
        self._on_record = on_record
        self._include_hosts: tuple[str, ...] | None = (
            tuple(include_hosts) if include_hosts is not None else None
        )
        self._exclude_hosts: tuple[str, ...] | None = (
            tuple(exclude_hosts) if exclude_hosts is not None else None
        )
        self._max_body_bytes = int(max_body_bytes)
        self._records: list[NetworkRecord] = []
        self._started_perf = time.perf_counter()

        if harness is not None:
            self.attach_harness(harness)

    @property
    def records(self) -> list[NetworkRecord]:
        """Return a thread-safe shallow copy of captured :class:`NetworkRecord` objects."""
        with self._lock:
            return list(self._records)

    def attach_harness(self, harness: Any) -> None:
        """Wire *harness* so captured flows are passed to ``harness.record_network``."""
        record_fn = getattr(harness, "record_network", None)
        if not callable(record_fn):
            raise TypeError(
                "attach_harness requires a harness object exposing a callable .record_network(record) method."
            )
        with self._lock:
            self._harness = harness

    def clear_records(self) -> None:
        """Discard all records accumulated in :attr:`records`."""
        with self._lock:
            self._records.clear()

    def _emit_record(self, record: NetworkRecord) -> None:
        with self._lock:
            self._records.append(record)
            harness = self._harness
            on_record = self._on_record
        if harness is not None:
            try:
                harness.record_network(record)
            except Exception as exc:
                logger.warning("MobileNetworkProxy harness.record_network failed: %s", exc)
        if on_record is not None:
            try:
                on_record(record)
            except Exception as exc:
                logger.warning("MobileNetworkProxy on_record callback failed: %s", exc)

    def response(self, flow: Any) -> NetworkRecord | None:
        """``mitmproxy`` response hook converting a completed HTTP/HTTPS flow to a record."""
        req = getattr(flow, "request", None)
        resp = getattr(flow, "response", None)
        if req is None or resp is None:
            return None

        url = _extract_flow_url(req)
        if not _should_record_url(
            url,
            include_hosts=self._include_hosts,
            exclude_hosts=self._exclude_hosts,
        ):
            return None

        method = str(getattr(req, "method", "GET") or "GET").upper()
        req_start = getattr(req, "timestamp_start", None)
        resp_end = getattr(resp, "timestamp_end", None)
        if (
            isinstance(req_start, (int, float))
            and not isinstance(req_start, bool)
            and isinstance(resp_end, (int, float))
            and not isinstance(resp_end, bool)
        ):
            duration_ms = max(0.0, (float(resp_end) - float(req_start)) * 1000.0)
        else:
            duration_ms = 0.0

        status_raw = getattr(resp, "status_code", None)
        status = int(status_raw) if isinstance(status_raw, int) and not isinstance(status_raw, bool) else None

        rec = build_mobile_network_record(
            method=method,
            url=url,
            status=status,
            request_headers=getattr(req, "headers", None),
            response_headers=getattr(resp, "headers", None),
            request_body=_extract_flow_body(req),
            response_body=_extract_flow_body(resp),
            failed=False,
            failure_text=None,
            duration_ms=duration_ms,
            started_offset_ms=max(0.0, (time.perf_counter() - self._started_perf) * 1000.0),
            max_body_bytes=self._max_body_bytes,
            source="mobile_proxy",
        )
        self._emit_record(rec)
        return rec

    def error(self, flow: Any) -> NetworkRecord | None:
        """``mitmproxy`` error hook converting a failed HTTP/HTTPS flow to a failed record."""
        req = getattr(flow, "request", None)
        if req is None:
            return None

        url = _extract_flow_url(req)
        if not _should_record_url(
            url,
            include_hosts=self._include_hosts,
            exclude_hosts=self._exclude_hosts,
        ):
            return None

        method = str(getattr(req, "method", "GET") or "GET").upper()
        err_obj = getattr(flow, "error", None)
        failure_text = str(getattr(err_obj, "msg", None) or err_obj or "mitmproxy flow error")

        req_start = getattr(req, "timestamp_start", None)
        err_ts = getattr(err_obj, "timestamp", None)
        if (
            isinstance(req_start, (int, float))
            and not isinstance(req_start, bool)
            and isinstance(err_ts, (int, float))
            and not isinstance(err_ts, bool)
        ):
            duration_ms = max(0.0, (float(err_ts) - float(req_start)) * 1000.0)
        else:
            duration_ms = 0.0

        rec = build_mobile_network_record(
            method=method,
            url=url,
            status=None,
            request_headers=getattr(req, "headers", None),
            response_headers={},
            request_body=_extract_flow_body(req),
            response_body=None,
            failed=True,
            failure_text=failure_text,
            duration_ms=duration_ms,
            started_offset_ms=max(0.0, (time.perf_counter() - self._started_perf) * 1000.0),
            max_body_bytes=self._max_body_bytes,
            source="mobile_proxy",
        )
        self._emit_record(rec)
        return rec


def create_mitmproxy_addon(
    *,
    harness: Any | None = None,
    on_record: Callable[[NetworkRecord], None] | None = None,
    include_hosts: Sequence[str] | None = None,
    exclude_hosts: Sequence[str] | None = None,
    max_body_bytes: int = _DEFAULT_MAX_BODY_BYTES,
    verify_installed: bool = False,
) -> MitmproxyNetworkAddon:
    """Create a :class:`MitmproxyNetworkAddon` wired to *harness* and/or *on_record*.

    Set ``verify_installed=True`` to eagerly validate that the optional
    ``mitmproxy`` dependency is installed via :func:`require_mitmproxy`.
    """
    if verify_installed:
        require_mitmproxy()
    return MitmproxyNetworkAddon(
        harness=harness,
        on_record=on_record,
        include_hosts=include_hosts,
        exclude_hosts=exclude_hosts,
        max_body_bytes=max_body_bytes,
    )


__all__ = [
    "MitmproxyNetworkAddon",
    "MobileNetworkProxy",
    "build_mobile_network_record",
    "create_mitmproxy_addon",
    "require_mitmproxy",
    "start_mitmproxy_hint",
]
