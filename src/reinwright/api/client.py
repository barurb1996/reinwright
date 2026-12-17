"""Synchronous HTTP & GraphQL API client with header redaction and Zero-Trust recording."""

from __future__ import annotations

import base64
import contextlib
import copy
import json
import re
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import unquote_plus, urlsplit, urlunsplit

import httpx

from reinwright.api.assertions import APIResponse
from reinwright.api.transports import SyncASGITransport, build_wsgi_transport
from reinwright.types import AssertionResult, NetworkRecord

SECRET_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "x-api-key",
        "cookie",
        "set-cookie",
        "proxy-authorization",
        "x-auth-token",
        "x-access-token",
        "x-session-token",
        "x-goog-api-key",
        "api-key",
    }
)

_SENSITIVE_HEADER_KEYWORDS: tuple[str, ...] = (
    "auth",
    "token",
    "secret",
    "api-key",
    "apikey",
    "cookie",
    "password",
    "credential",
    "signature",
    "session",
    "private-key",
)

_SENSITIVE_QUERY_EXACT: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "key",
        "auth",
        "sig",
        "signature",
        "private_key",
        "authorization",
    }
)

_SENSITIVE_QUERY_SUBSTRINGS: tuple[str, ...] = (
    "api_key",
    "apikey",
    "token",
    "secret",
    "password",
    "passwd",
    "private_key",
    "privatekey",
    "signature",
    "credential",
)

_SENSITIVE_BODY_KEY_SUBSTRINGS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "private_key",
    "privatekey",
    "token",
    "authorization",
)

_URL_USERINFO_PAIR_RE = re.compile(r"((?:https?|wss?|ftp)://)([^/@\s:]+):([^/@\s]+)@")
_URL_USERINFO_USER_RE = re.compile(r"((?:https?|wss?|ftp)://)([^/@\s:]+)@")
_TEXT_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&])("
    r"[A-Za-z0-9_.-]*(?:api[_-]?key|apikey|token|secret|password|passwd|private[_-]?key|signature|credential)[A-Za-z0-9_.-]*"
    r"|key|auth|sig|pwd"
    r")(=)([^&\s#'\"<>)\]]+)"
)
_BEARER_BASIC_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{4,})")
_JSON_SECRET_KV_RE = re.compile(
    r"(?i)(([\"'])[A-Za-z0-9_.-]*"
    r"(?:password|passwd|secret|api[_-]?key|apikey|private[_-]?key|privatekey|token|authorization)"
    r"[A-Za-z0-9_.-]*\2\s*:\s*)([\"'])(?:\\.|[^\\\"'])*\3"
)
_EQ_SECRET_KV_RE = re.compile(
    r"(?i)(\b[A-Za-z0-9_-]*"
    r"(?:password|passwd|secret|api[_-]?key|apikey|private[_-]?key|privatekey|token|authorization)"
    r"[A-Za-z0-9_-]*=)([^\s\"',;&{}\[\]()<>]+)"
)

_GQL_NAMED_OP_RE = re.compile(
    r"^\s*(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)


def bearer_auth(token: str) -> dict[str, str]:
    """Return an ``Authorization: Bearer <token>`` header dictionary."""
    return {"Authorization": f"Bearer {token}"}


def basic_auth(username: str, password: str) -> dict[str, str]:
    """Return an ``Authorization: Basic <base64>`` header dictionary."""
    raw = f"{username}:{password}".encode()
    encoded = base64.b64encode(raw).decode("ascii")
    return {"Authorization": f"Basic {encoded}"}


def api_key_auth(key: str, *, header: str = "X-API-Key") -> dict[str, str]:
    """Return an API key header dictionary using *header* (default ``X-API-Key``)."""
    return {header: key}


def redact_headers(
    headers: Mapping[str, str],
    *,
    extra_secret_names: frozenset[str] | set[str] | None = None,
) -> dict[str, str]:
    """Return a copy of *headers* with sensitive auth/cookie/token values masked."""
    secret_set = (
        SECRET_HEADER_NAMES | {k.lower() for k in extra_secret_names}
        if extra_secret_names
        else SECRET_HEADER_NAMES
    )
    redacted: dict[str, str] = {}
    for name, value in headers.items():
        lower = name.lower()
        normalized = lower.replace("_", "-")
        if (
            lower in secret_set
            or normalized in secret_set
            or any(kw in lower or kw in normalized for kw in _SENSITIVE_HEADER_KEYWORDS)
        ):
            redacted[name] = "[REDACTED]"
        else:
            redacted[name] = value
    return redacted


def _is_sensitive_query_param(name: str) -> bool:
    norm = name.lower().replace("-", "_")
    if norm in _SENSITIVE_QUERY_EXACT:
        return True
    return any(sub in norm for sub in _SENSITIVE_QUERY_SUBSTRINGS)


def _is_sensitive_body_key(name: str) -> bool:
    norm = name.lower().replace("-", "_")
    return any(sub in norm for sub in _SENSITIVE_BODY_KEY_SUBSTRINGS)


def _redact_query_pairs(query: str, *, use_body_keys: bool = False) -> str:
    if not query:
        return query
    parts: list[str] = []
    changed = False
    for pair in query.split("&"):
        if "=" in pair:
            raw_key, _raw_val = pair.split("=", 1)
            decoded_key = unquote_plus(raw_key)
            is_sensitive = _is_sensitive_query_param(decoded_key) or (
                use_body_keys and _is_sensitive_body_key(decoded_key)
            )
            if is_sensitive:
                parts.append(f"{raw_key}=[REDACTED]")
                changed = True
                continue
        parts.append(pair)
    return "&".join(parts) if changed else query


def redact_url(url: str) -> str:
    """Redact credentials in URL userinfo and sensitive query/fragment parameters."""
    if not url:
        return url
    parsed = urlsplit(url)
    netloc = parsed.netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        redacted_userinfo = "[REDACTED]:[REDACTED]" if ":" in userinfo else "[REDACTED]"
        netloc = f"{redacted_userinfo}@{hostport}"

    query = _redact_query_pairs(parsed.query)
    fragment = _redact_query_pairs(parsed.fragment) if "=" in parsed.fragment else parsed.fragment
    return urlunsplit((parsed.scheme, netloc, parsed.path, query, fragment))


def redact_text(text: str) -> str:
    """Scrub URL userinfo, sensitive query params, auth tokens, and inline secrets from *text*."""
    if not text:
        return text
    out = _URL_USERINFO_PAIR_RE.sub(r"\1[REDACTED]:[REDACTED]@", text)
    out = _URL_USERINFO_USER_RE.sub(r"\1[REDACTED]@", out)
    out = _TEXT_QUERY_SECRET_RE.sub(r"\1\2\3[REDACTED]", out)
    out = _BEARER_BASIC_RE.sub(r"\1 [REDACTED]", out)
    out = _JSON_SECRET_KV_RE.sub(r"\1\3[REDACTED]\3", out)
    out = _EQ_SECRET_KV_RE.sub(r"\1[REDACTED]", out)
    return out


def redact_body(body: Any) -> Any:
    """Return a redacted copy of *body* without mutating the original payload."""
    if body is None or isinstance(body, (bool, int, float)):
        return body

    if isinstance(body, Mapping):
        redacted_map: dict[Any, Any] = {}
        for key, value in body.items():
            if isinstance(key, str) and _is_sensitive_body_key(key):
                redacted_map[key] = "[REDACTED]"
            else:
                redacted_map[key] = redact_body(value)
        return redacted_map

    if isinstance(body, list):
        redacted_list: list[Any] = []
        for item in body:
            if (
                isinstance(item, tuple)
                and len(item) == 2
                and isinstance(item[0], str)
                and _is_sensitive_body_key(item[0])
            ):
                redacted_list.append((item[0], "[REDACTED]"))
            else:
                redacted_list.append(redact_body(item))
        return redacted_list

    if isinstance(body, tuple):
        if len(body) == 2 and isinstance(body[0], str) and _is_sensitive_body_key(body[0]):
            return (body[0], "[REDACTED]")
        return tuple(redact_body(item) for item in body)

    if isinstance(body, (bytes, bytearray)):
        decoded = bytes(body).decode("utf-8", errors="replace")
        return redact_body(decoded)

    if isinstance(body, str):
        stripped = body.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(body)
            except (json.JSONDecodeError, ValueError):
                return redact_text(body)
            return json.dumps(redact_body(parsed))

        if (
            "\n" not in body
            and "\r" not in body
            and "=" in body
            and not stripped.startswith("<")
        ):
            form_redacted = _redact_query_pairs(body, use_body_keys=True)
            if form_redacted != body:
                return form_redacted

        return redact_text(body)

    return body


def _extract_headers(headers: httpx.Headers) -> dict[str, str]:
    """Convert ``httpx.Headers`` to ``dict[str, str]`` preserving multi-value headers.

    RFC 9110 forbids comma-folding ``Set-Cookie`` headers because ``Expires``
    attributes contain commas; multiple ``Set-Cookie`` headers are joined with
    ``"\\n"`` while other repeated headers are comma-joined.
    """
    grouped: dict[str, tuple[str, list[str]]] = {}
    for name, value in headers.multi_items():
        lower = name.lower()
        if lower not in grouped:
            grouped[lower] = (name, [value])
        else:
            grouped[lower][1].append(value)

    extracted: dict[str, str] = {}
    for lower, (original_name, values) in grouped.items():
        if len(values) == 1:
            extracted[original_name] = values[0]
        elif lower == "set-cookie":
            extracted[original_name] = "\n".join(values)
        else:
            extracted[original_name] = ", ".join(values)
    return extracted


class _NonClosingTransport(httpx.BaseTransport):
    """Wraps a shared ``httpx.BaseTransport`` so per-thread clones do not close it."""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        return self._inner.handle_request(request)

    def close(self) -> None:
        return None


def _infer_graphql_operation(query: str, operation_name: str | None) -> str:
    if operation_name:
        return operation_name
    match = _GQL_NAMED_OP_RE.search(query)
    if match is not None:
        return match.group(1)
    stripped = query.lstrip().lower()
    if stripped.startswith("mutation"):
        return "mutation"
    if stripped.startswith("subscription"):
        return "subscription"
    return "query"


def _parse_response_body(response: httpx.Response) -> Any:
    text = response.text
    if not text:
        return None
    content_type = response.headers.get("content-type", "").lower()
    stripped = text.lstrip()
    if "json" in content_type or stripped.startswith(("{", "[")):
        try:
            return response.json()
        except (json.JSONDecodeError, ValueError):
            return text[:4000]
    return text[:4000]


def _extract_request_body(
    *,
    json_body: Any = None,
    data: Any = None,
    content: bytes | str | None = None,
) -> Any:
    if json_body is not None:
        return json_body
    if data is not None:
        return data
    if content is not None:
        if isinstance(content, bytes):
            decoded = content.decode("utf-8", errors="replace")
        else:
            decoded = content
        stripped = decoded.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                return json.loads(decoded)
            except json.JSONDecodeError:
                return decoded[:4000]
        return decoded[:4000]
    return None


class ReinwrightAPIClient:
    """Synchronous HTTP/GraphQL client recording redacted ``NetworkRecord`` entries."""

    def __init__(
        self,
        base_url: str = "",
        *,
        headers: dict[str, str] | None = None,
        auth_headers: dict[str, str] | None = None,
        timeout_s: float = 30.0,
        transport: httpx.BaseTransport | None = None,
        on_record: Callable[[NetworkRecord], None] | None = None,
        on_assertion: Callable[[AssertionResult], None] | None = None,
    ) -> None:
        self.base_url = base_url
        merged_headers: dict[str, str] = {}
        if headers:
            merged_headers.update(headers)
        if auth_headers:
            merged_headers.update(auth_headers)
        self._secret_header_names: frozenset[str] = frozenset(
            k.lower() for k in (auth_headers or {})
        )

        self._on_record = on_record
        self._on_assertion = on_assertion
        self.records: list[NetworkRecord] = []
        self._session_start = time.perf_counter()
        self._lock = threading.RLock()

        client_kwargs: dict[str, Any] = {
            "base_url": base_url,
            "headers": merged_headers,
            "timeout": timeout_s,
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        self._client = httpx.Client(**client_kwargs)

    @classmethod
    def from_asgi(
        cls,
        app: Any,
        *,
        base_url: str = "http://testserver",
        raise_app_exceptions: bool = True,
        root_path: str = "",
        lifespan: bool = True,
        headers: dict[str, str] | None = None,
        auth_headers: dict[str, str] | None = None,
        timeout_s: float = 30.0,
        on_record: Callable[[NetworkRecord], None] | None = None,
        on_assertion: Callable[[AssertionResult], None] | None = None,
    ) -> ReinwrightAPIClient:
        """Create an in-process client bound directly to an ASGI 3.0 application."""
        transport = SyncASGITransport(
            app=app,
            raise_app_exceptions=raise_app_exceptions,
            root_path=root_path,
            lifespan=lifespan,
        )
        return cls(
            base_url=base_url,
            headers=headers,
            auth_headers=auth_headers,
            timeout_s=timeout_s,
            transport=transport,
            on_record=on_record,
            on_assertion=on_assertion,
        )

    @classmethod
    def from_wsgi(
        cls,
        app: Any,
        *,
        base_url: str = "http://testserver",
        raise_app_exceptions: bool = True,
        script_name: str = "",
        headers: dict[str, str] | None = None,
        auth_headers: dict[str, str] | None = None,
        timeout_s: float = 30.0,
        on_record: Callable[[NetworkRecord], None] | None = None,
        on_assertion: Callable[[AssertionResult], None] | None = None,
    ) -> ReinwrightAPIClient:
        """Create an in-process client bound directly to a WSGI application."""
        transport = build_wsgi_transport(
            app=app,
            raise_app_exceptions=raise_app_exceptions,
            script_name=script_name,
        )
        return cls(
            base_url=base_url,
            headers=headers,
            auth_headers=auth_headers,
            timeout_s=timeout_s,
            transport=transport,
            on_record=on_record,
            on_assertion=on_assertion,
        )

    def __enter__(self) -> ReinwrightAPIClient:
        transport = getattr(self._client, "_transport", None)
        if isinstance(transport, SyncASGITransport):
            transport.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying ``httpx.Client`` session."""
        with self._lock:
            self._client.close()

    def _emit_record(self, record: NetworkRecord) -> None:
        with self._lock:
            self.records.append(record)
            if self._on_record is not None:
                self._on_record(record)

    def _clone_isolated_client(self, *, inherit_cookies: bool = True) -> ReinwrightAPIClient:
        """Create a thread-isolated client clone sharing the transport without closing it."""
        with self._lock:
            base_url = str(self._client.base_url)
            header_items = list(self._client.headers.multi_items())
            timeout = self._client.timeout
            transport = self._client._transport
            mounts = dict(getattr(self._client, "_mounts", {}))
            follow_redirects = self._client.follow_redirects
            auth = self._client.auth
            secret_header_names = self._secret_header_names
            session_start = self._session_start
            on_assertion = self._on_assertion
            initial_cookies = (
                [copy.deepcopy(cookie) for cookie in self._client.cookies.jar]
                if inherit_cookies
                else []
            )

        worker = ReinwrightAPIClient(
            base_url=base_url,
            transport=_NonClosingTransport(transport),
            on_record=self._emit_record,
            on_assertion=on_assertion,
        )
        worker._client.headers = httpx.Headers(header_items)
        worker._client.timeout = timeout
        worker._client.follow_redirects = follow_redirects
        worker._client.auth = auth
        if mounts:
            worker._client._mounts = {
                pattern: (_NonClosingTransport(tr) if tr is not None else None)
                for pattern, tr in mounts.items()
            }
        worker._secret_header_names = secret_header_names
        worker._session_start = session_start
        for cookie in initial_cookies:
            worker._client.cookies.jar.set_cookie(cookie)
        return worker

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        json: Any = None,
        data: Any = None,
        content: bytes | str | None = None,
        timeout: float | None = None,
        graphql_operation: str | None = None,
        **kwargs: Any,
    ) -> APIResponse:
        """Send an HTTP request, record a redacted ``NetworkRecord``, and return ``APIResponse``."""
        upper_method = method.upper()
        req_kwargs: dict[str, Any] = dict(kwargs)
        if params is not None:
            req_kwargs["params"] = params
        if headers is not None:
            req_kwargs["headers"] = headers
        if json is not None:
            req_kwargs["json"] = json
        if data is not None:
            req_kwargs["data"] = data
        if content is not None:
            req_kwargs["content"] = content
        if timeout is not None:
            req_kwargs["timeout"] = timeout

        req_body = _extract_request_body(json_body=json, data=data, content=content)
        start = time.perf_counter()
        started_offset_ms = max(0.0, (start - self._session_start) * 1000.0)

        try:
            response = self._client.request(upper_method, path, **req_kwargs)
        except httpx.HTTPError as exc:
            duration_ms = max(0.0, (time.perf_counter() - start) * 1000.0)
            with self._lock:
                merged_req_headers: dict[str, str] = _extract_headers(self._client.headers)
                secret_header_names = self._secret_header_names
                base_url = self._client.base_url
            if headers:
                merged_req_headers.update(headers)
            exc_request = getattr(exc, "request", None)
            if exc_request is not None:
                raw_failed_url = str(exc_request.url)
            else:
                raw_failed_url = str(base_url.join(path)) if base_url else path
                if params is not None:
                    with contextlib.suppress(Exception):
                        raw_failed_url = str(httpx.URL(raw_failed_url).copy_merge_params(params))
            failed_record = NetworkRecord(
                method=upper_method,
                url=redact_url(raw_failed_url),
                status=None,
                resource_type="fetch",
                request_headers=redact_headers(
                    merged_req_headers, extra_secret_names=secret_header_names
                ),
                response_headers={},
                request_body=redact_body(req_body),
                response_body=None,
                failed=True,
                failure_text=redact_text(str(exc)),
                duration_ms=duration_ms,
                graphql_operation=graphql_operation,
                source="api",
                started_offset_ms=started_offset_ms,
            )
            self._emit_record(failed_record)
            raise

        duration_ms = max(0.0, (time.perf_counter() - start) * 1000.0)
        with self._lock:
            secret_header_names = self._secret_header_names
        raw_req_headers = _extract_headers(response.request.headers)
        raw_resp_headers = _extract_headers(response.headers)
        parsed_body = _parse_response_body(response)

        record = NetworkRecord(
            method=upper_method,
            url=redact_url(str(response.url)),
            status=response.status_code,
            resource_type="fetch",
            request_headers=redact_headers(
                raw_req_headers, extra_secret_names=secret_header_names
            ),
            response_headers=redact_headers(
                raw_resp_headers, extra_secret_names=secret_header_names
            ),
            request_body=redact_body(req_body),
            response_body=redact_body(parsed_body),
            failed=False,
            failure_text=None,
            duration_ms=duration_ms,
            graphql_operation=graphql_operation,
            source="api",
            started_offset_ms=started_offset_ms,
        )
        self._emit_record(record)

        return APIResponse(
            status_code=response.status_code,
            headers=raw_resp_headers,
            url=str(response.url),
            method=upper_method,
            duration_ms=duration_ms,
            text=response.text,
            content=response.content,
            body=parsed_body,
            record=record,
            on_assertion=self._on_assertion,
        )

    def get(self, path: str, **kwargs: Any) -> APIResponse:
        """Send an HTTP GET request."""
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> APIResponse:
        """Send an HTTP POST request."""
        return self.request("POST", path, **kwargs)

    def put(self, path: str, **kwargs: Any) -> APIResponse:
        """Send an HTTP PUT request."""
        return self.request("PUT", path, **kwargs)

    def patch(self, path: str, **kwargs: Any) -> APIResponse:
        """Send an HTTP PATCH request."""
        return self.request("PATCH", path, **kwargs)

    def delete(self, path: str, **kwargs: Any) -> APIResponse:
        """Send an HTTP DELETE request."""
        return self.request("DELETE", path, **kwargs)

    def head(self, path: str, **kwargs: Any) -> APIResponse:
        """Send an HTTP HEAD request."""
        return self.request("HEAD", path, **kwargs)

    def options(self, path: str, **kwargs: Any) -> APIResponse:
        """Send an HTTP OPTIONS request."""
        return self.request("OPTIONS", path, **kwargs)

    def graphql(
        self,
        path: str,
        query: str,
        *,
        variables: dict[str, Any] | None = None,
        operation_name: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> APIResponse:
        """Execute a GraphQL query or mutation over HTTP POST."""
        payload: dict[str, Any] = {"query": query}
        if variables is not None:
            payload["variables"] = variables
        if operation_name is not None:
            payload["operationName"] = operation_name

        op_name = _infer_graphql_operation(query, operation_name)
        return self.request(
            "POST",
            path,
            json=payload,
            headers=headers,
            graphql_operation=op_name,
        )


__all__ = [
    "ReinwrightAPIClient",
    "SECRET_HEADER_NAMES",
    "api_key_auth",
    "basic_auth",
    "bearer_auth",
    "redact_body",
    "redact_headers",
    "redact_text",
    "redact_url",
]
