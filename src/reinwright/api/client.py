"""Synchronous HTTP & GraphQL API client with header redaction and Zero-Trust recording."""

from __future__ import annotations

import base64
import json
import re
import time
from collections.abc import Callable, Mapping
from typing import Any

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
        if lower in secret_set or any(kw in lower for kw in _SENSITIVE_HEADER_KEYWORDS):
            redacted[name] = "[REDACTED]"
        else:
            redacted[name] = value
    return redacted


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
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying ``httpx.Client`` session."""
        self._client.close()

    def _emit_record(self, record: NetworkRecord) -> None:
        self.records.append(record)
        if self._on_record is not None:
            self._on_record(record)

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
            merged_req_headers: dict[str, str] = dict(self._client.headers)
            if headers:
                merged_req_headers.update(headers)
            failed_url = str(self._client.base_url.join(path)) if self._client.base_url else path
            failed_record = NetworkRecord(
                method=upper_method,
                url=failed_url,
                status=None,
                resource_type="fetch",
                request_headers=redact_headers(
                    merged_req_headers, extra_secret_names=self._secret_header_names
                ),
                response_headers={},
                request_body=req_body,
                response_body=None,
                failed=True,
                failure_text=str(exc),
                duration_ms=duration_ms,
                graphql_operation=graphql_operation,
                source="api",
                started_offset_ms=started_offset_ms,
            )
            self._emit_record(failed_record)
            raise

        duration_ms = max(0.0, (time.perf_counter() - start) * 1000.0)
        raw_req_headers = dict(response.request.headers)
        raw_resp_headers = dict(response.headers)
        parsed_body = _parse_response_body(response)

        record = NetworkRecord(
            method=upper_method,
            url=str(response.url),
            status=response.status_code,
            resource_type="fetch",
            request_headers=redact_headers(
                raw_req_headers, extra_secret_names=self._secret_header_names
            ),
            response_headers=redact_headers(
                raw_resp_headers, extra_secret_names=self._secret_header_names
            ),
            request_body=req_body,
            response_body=parsed_body,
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
    "redact_headers",
]
