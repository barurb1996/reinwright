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

import httpx

from reinwright.api.assertions import APIResponse
from reinwright.api.transports import SyncASGITransport, build_wsgi_transport
from reinwright.redaction import (
    SECRET_HEADER_NAMES,
    SENSITIVE_BODY_KEY_SUBSTRINGS,
    SENSITIVE_HEADER_KEYWORDS,
    SENSITIVE_QUERY_EXACT,
    SENSITIVE_QUERY_SUBSTRINGS,
    is_sensitive_key,
    is_sensitive_query_param,
    redact_body,
    redact_headers,
    redact_text,
    redact_url,
)
from reinwright.types import AssertionResult, NetworkRecord

_SENSITIVE_HEADER_KEYWORDS = SENSITIVE_HEADER_KEYWORDS
_SENSITIVE_QUERY_EXACT = SENSITIVE_QUERY_EXACT
_SENSITIVE_QUERY_SUBSTRINGS = SENSITIVE_QUERY_SUBSTRINGS
_SENSITIVE_BODY_KEY_SUBSTRINGS = SENSITIVE_BODY_KEY_SUBSTRINGS
_is_sensitive_query_param = is_sensitive_query_param
_is_sensitive_body_key = is_sensitive_key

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
        headers: Mapping[str, str] | None = None,
        auth_headers: Mapping[str, str] | None = None,
        timeout_s: float = 30.0,
        follow_redirects: bool = False,
        redactor: Callable[[Any], Any] | Any | None = None,
        openapi_validator: Any | None = None,
        transport: httpx.BaseTransport | None = None,
        on_record: Callable[[NetworkRecord], None] | None = None,
        on_assertion: Callable[[AssertionResult], Any] | None = None,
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

        self._redactor = redactor
        self._openapi_validator = openapi_validator
        self._on_record = on_record
        self._on_assertion = on_assertion
        self._network_observers: list[Callable[[NetworkRecord], Any]] = []
        self._assertion_observers: list[Callable[[AssertionResult], Any]] = []
        if on_record is not None:
            self._network_observers.append(on_record)
        if on_assertion is not None:
            self._assertion_observers.append(on_assertion)

        self.records: list[NetworkRecord] = []
        self.history: list[NetworkRecord] = self.records
        self.openapi_violations: list[Any] = []
        self._session_start = time.perf_counter()
        self._lock = threading.RLock()
        self._negative_probe_depth: int = 0
        self._delegate_record_emit: bool = False

        client_kwargs: dict[str, Any] = {
            "base_url": base_url,
            "headers": merged_headers,
            "timeout": timeout_s,
            "follow_redirects": follow_redirects,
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
        headers: Mapping[str, str] | None = None,
        auth_headers: Mapping[str, str] | None = None,
        timeout_s: float = 30.0,
        follow_redirects: bool = False,
        redactor: Callable[[Any], Any] | Any | None = None,
        openapi_validator: Any | None = None,
        on_record: Callable[[NetworkRecord], None] | None = None,
        on_assertion: Callable[[AssertionResult], Any] | None = None,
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
            follow_redirects=follow_redirects,
            redactor=redactor,
            openapi_validator=openapi_validator,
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
        headers: Mapping[str, str] | None = None,
        auth_headers: Mapping[str, str] | None = None,
        timeout_s: float = 30.0,
        follow_redirects: bool = False,
        redactor: Callable[[Any], Any] | Any | None = None,
        openapi_validator: Any | None = None,
        on_record: Callable[[NetworkRecord], None] | None = None,
        on_assertion: Callable[[AssertionResult], Any] | None = None,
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
            follow_redirects=follow_redirects,
            redactor=redactor,
            openapi_validator=openapi_validator,
            transport=transport,
            on_record=on_record,
            on_assertion=on_assertion,
        )

    def attach_observer(
        self,
        on_network: Callable[[NetworkRecord], Any] | None = None,
        *,
        on_assertion: Callable[[AssertionResult], Any] | None = None,
    ) -> ReinwrightAPIClient:
        """Register telemetry observer callback(s) idempotently."""
        with self._lock:
            if on_network is not None and on_network not in self._network_observers:
                self._network_observers.append(on_network)
            if on_assertion is not None and on_assertion not in self._assertion_observers:
                self._assertion_observers.append(on_assertion)
        return self

    def detach_observer(
        self,
        on_network: Callable[[NetworkRecord], Any] | None = None,
        *,
        on_assertion: Callable[[AssertionResult], Any] | None = None,
    ) -> None:
        """Unregister previously attached observer callback(s)."""
        with self._lock:
            if on_network is not None:
                self._network_observers[:] = [
                    cb for cb in self._network_observers if cb != on_network
                ]
            if on_assertion is not None:
                self._assertion_observers[:] = [
                    cb for cb in self._assertion_observers if cb != on_assertion
                ]

    def _emit_assertion(self, result: AssertionResult) -> None:
        with self._lock:
            observers = list(self._assertion_observers)
        for cb in observers:
            cb(result)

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

    def _redact_url_value(self, url: str) -> str:
        safe = redact_url(url)
        fn = getattr(self._redactor, "redact_url", None)
        if callable(fn):
            return str(fn(safe))
        return safe

    def _redact_headers_value(
        self,
        headers: Mapping[str, str],
        *,
        extra_secret_names: frozenset[str],
    ) -> dict[str, str]:
        safe = redact_headers(headers, extra_secret_names=extra_secret_names)
        fn = getattr(self._redactor, "redact_headers", None)
        if callable(fn):
            try:
                return dict(fn(safe, extra_secret_names=extra_secret_names))
            except TypeError:
                return dict(fn(safe))
        return safe

    def _redact_body_value(self, body: Any) -> Any:
        safe = redact_body(body)
        fn = getattr(self._redactor, "redact_body", None)
        if callable(fn):
            return fn(safe)
        return safe

    def _redact_text_value(self, text: str) -> str:
        safe = redact_text(text)
        fn = getattr(self._redactor, "redact_text", None)
        if callable(fn):
            return str(fn(safe))
        return safe

    def _apply_record_redactor(self, record: NetworkRecord) -> NetworkRecord:
        if callable(self._redactor):
            result = self._redactor(record)
            if isinstance(result, NetworkRecord):
                return result
        return record

    def _emit_record(self, record: NetworkRecord) -> None:
        if self._delegate_record_emit:
            with self._lock:
                observers = list(self._network_observers)
            for cb in observers:
                cb(record)
            return

        record = self._apply_record_redactor(record)
        with self._lock:
            self.records.append(record)
            validator = self._openapi_validator
            observers = list(self._network_observers)

        if validator is not None:
            validate_fn = getattr(validator, "validate_record", None)
            if callable(validate_fn):
                violations = validate_fn(record)
                if violations:
                    with self._lock:
                        self.openapi_violations.extend(violations)

        for cb in observers:
            cb(record)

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
            redactor = self._redactor
            negative_probe_depth = self._negative_probe_depth
            initial_cookies = (
                [copy.deepcopy(cookie) for cookie in self._client.cookies.jar]
                if inherit_cookies
                else []
            )

        worker = ReinwrightAPIClient(
            base_url=base_url,
            follow_redirects=follow_redirects,
            redactor=redactor,
            transport=_NonClosingTransport(transport),
            on_record=self._emit_record,
            on_assertion=self._emit_assertion,
        )
        worker._delegate_record_emit = True
        worker._negative_probe_depth = negative_probe_depth
        worker._client.headers = httpx.Headers(header_items)
        worker._client.timeout = timeout
        worker._client.follow_redirects = follow_redirects
        if auth is not None:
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
                is_neg_probe = self._negative_probe_depth > 0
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
                url=self._redact_url_value(raw_failed_url),
                status=None,
                resource_type="fetch",
                request_headers=self._redact_headers_value(
                    merged_req_headers, extra_secret_names=secret_header_names
                ),
                response_headers={},
                request_body=self._redact_body_value(req_body),
                response_body=None,
                failed=True,
                failure_text=self._redact_text_value(str(exc)),
                duration_ms=duration_ms,
                graphql_operation=graphql_operation,
                source="api",
                is_negative_probe=is_neg_probe,
                started_offset_ms=started_offset_ms,
            ).with_raw_snapshot(
                url=raw_failed_url,
                request_headers=merged_req_headers,
                response_headers={},
                request_body=copy.deepcopy(req_body) if req_body is not None else None,
                response_body=None,
                failure_text=str(exc),
                has_request_body=True,
                has_response_body=True,
                has_failure_text=True,
            )
            self._emit_record(failed_record)
            raise

        duration_ms = max(0.0, (time.perf_counter() - start) * 1000.0)
        with self._lock:
            secret_header_names = self._secret_header_names
            is_neg_probe = self._negative_probe_depth > 0
        raw_req_headers = _extract_headers(response.request.headers)
        raw_resp_headers = _extract_headers(response.headers)
        parsed_body = _parse_response_body(response)
        raw_url = str(response.url)

        record = NetworkRecord(
            method=upper_method,
            url=self._redact_url_value(raw_url),
            status=response.status_code,
            resource_type="fetch",
            request_headers=self._redact_headers_value(
                raw_req_headers, extra_secret_names=secret_header_names
            ),
            response_headers=self._redact_headers_value(
                raw_resp_headers, extra_secret_names=secret_header_names
            ),
            request_body=self._redact_body_value(req_body),
            response_body=self._redact_body_value(parsed_body),
            failed=False,
            failure_text=None,
            duration_ms=duration_ms,
            graphql_operation=graphql_operation,
            source="api",
            is_negative_probe=is_neg_probe,
            started_offset_ms=started_offset_ms,
        ).with_raw_snapshot(
            url=raw_url,
            request_headers=raw_req_headers,
            response_headers=raw_resp_headers,
            request_body=copy.deepcopy(req_body) if req_body is not None else None,
            response_body=copy.deepcopy(parsed_body) if parsed_body is not None else None,
            has_request_body=True,
            has_response_body=True,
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
            on_assertion=self._emit_assertion,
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
