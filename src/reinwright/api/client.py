"""Synchronous HTTP & GraphQL API client with header redaction and Zero-Trust recording."""

from __future__ import annotations

import copy
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

import httpx

from reinwright.api._client_base import (
    _BaseAPIClient,
    _build_req_kwargs,
    _extract_headers,
    _extract_request_body,
    _infer_graphql_operation,
    _parse_response_body,
    api_key_auth,
    basic_auth,
    bearer_auth,
)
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


class _NonClosingTransport(httpx.BaseTransport):
    """Wraps a shared ``httpx.BaseTransport`` so per-thread clones do not close it."""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        return self._inner.handle_request(request)

    def close(self) -> None:
        return None


class ReinwrightAPIClient(_BaseAPIClient):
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
        self._init_api_common(
            base_url=base_url,
            auth_headers=auth_headers,
            redactor=redactor,
            openapi_validator=openapi_validator,
            on_record=on_record,
            on_assertion=on_assertion,
        )
        merged_headers = {**(headers or {}), **(auth_headers or {})}
        self._lock = threading.RLock()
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
            app=app, raise_app_exceptions=raise_app_exceptions, script_name=script_name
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
        if isinstance(transport := getattr(self._client, "_transport", None), SyncASGITransport):
            transport.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            self._client.close()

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
        if (
            validator is not None
            and callable(validate_fn := getattr(validator, "validate_record", None))
            and (violations := validate_fn(record))
        ):
            with self._lock:
                self.openapi_violations.extend(violations)
        for cb in observers:
            cb(record)

    def _clone_isolated_client(self, *, inherit_cookies: bool = True) -> ReinwrightAPIClient:
        with self._lock:
            base_url = str(self._client.base_url)
            header_items = list(self._client.headers.multi_items())
            timeout, transport = self._client.timeout, self._client._transport
            mounts = dict(getattr(self._client, "_mounts", {}))
            follow_redirects, auth = self._client.follow_redirects, self._client.auth
            secret_header_names, session_start = self._secret_header_names, self._session_start
            redactor, negative_probe_depth = self._redactor, self._negative_probe_depth
            initial_cookies = (
                [copy.deepcopy(c) for c in self._client.cookies.jar] if inherit_cookies else []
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
                pat: (_NonClosingTransport(tr) if tr is not None else None)
                for pat, tr in mounts.items()
            }
        worker._secret_header_names, worker._session_start = secret_header_names, session_start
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
        upper_method = method.upper()
        req_kwargs = _build_req_kwargs(
            params=params,
            headers=headers,
            json_body=json,
            data=data,
            content=content,
            timeout=timeout,
            extra=kwargs,
        )
        req_body = _extract_request_body(json_body=json, data=data, content=content)
        start = time.perf_counter()
        started_offset_ms = max(0.0, (start - self._session_start) * 1000.0)

        try:
            response = self._client.request(upper_method, path, **req_kwargs)
        except httpx.HTTPError as exc:
            duration_ms = max(0.0, (time.perf_counter() - start) * 1000.0)
            with self._lock:
                client_hdrs = _extract_headers(self._client.headers)
                secret_names = self._secret_header_names
                base_url = self._client.base_url
                is_neg = self._negative_probe_depth > 0
            self._emit_record(
                self._build_failed_record_common(
                    method=upper_method,
                    path=path,
                    params=params,
                    headers=headers,
                    req_body=req_body,
                    exc=exc,
                    duration_ms=duration_ms,
                    started_offset_ms=started_offset_ms,
                    graphql_operation=graphql_operation,
                    client_headers=client_hdrs,
                    base_url=base_url,
                    secret_header_names=secret_names,
                    is_negative_probe=is_neg,
                )
            )
            raise

        duration_ms = max(0.0, (time.perf_counter() - start) * 1000.0)
        with self._lock:
            secret_names = self._secret_header_names
            is_neg = self._negative_probe_depth > 0
        record, api_resp = self._build_success_record_and_response(
            upper_method=upper_method,
            response=response,
            req_body=req_body,
            duration_ms=duration_ms,
            started_offset_ms=started_offset_ms,
            graphql_operation=graphql_operation,
            secret_header_names=secret_names,
            is_negative_probe=is_neg,
            on_assertion=self._emit_assertion,
        )
        self._emit_record(record)
        return api_resp

    def get(self, path: str, **kwargs: Any) -> APIResponse:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> APIResponse:
        return self.request("POST", path, **kwargs)

    def put(self, path: str, **kwargs: Any) -> APIResponse:
        return self.request("PUT", path, **kwargs)

    def patch(self, path: str, **kwargs: Any) -> APIResponse:
        return self.request("PATCH", path, **kwargs)

    def delete(self, path: str, **kwargs: Any) -> APIResponse:
        return self.request("DELETE", path, **kwargs)

    def head(self, path: str, **kwargs: Any) -> APIResponse:
        return self.request("HEAD", path, **kwargs)

    def options(self, path: str, **kwargs: Any) -> APIResponse:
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
        payload, op_name = self._build_graphql_payload(query, variables, operation_name)
        return self.request("POST", path, json=payload, headers=headers, graphql_operation=op_name)


__all__ = [
    "ReinwrightAPIClient",
    "SECRET_HEADER_NAMES",
    "_extract_headers",
    "_extract_request_body",
    "_infer_graphql_operation",
    "_parse_response_body",
    "api_key_auth",
    "basic_auth",
    "bearer_auth",
    "redact_body",
    "redact_headers",
    "redact_text",
    "redact_url",
]
