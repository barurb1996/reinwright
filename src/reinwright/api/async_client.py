"""Native asynchronous HTTP, GraphQL, and SSE API client built on ``httpx.AsyncClient``."""

from __future__ import annotations

import asyncio
import contextlib
import copy
import inspect
import json
import time
from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import dataclass
from typing import Any

import httpx

from reinwright.api._asgi_lifespan import _ASGILifespanManager
from reinwright.api._client_base import (
    _BaseAPIClient,
    _build_req_kwargs,
    _extract_headers,
    _extract_request_body,
)
from reinwright.api.assertions import APIResponse
from reinwright.types import AssertionResult, NetworkRecord


@dataclass(frozen=True)
class SSEEvent:
    """Single parsed Server-Sent Events (WHATWG / RFC 8895) message."""

    event: str = "message"
    data: str = ""
    id: str | None = None
    retry: int | None = None

    def json(self) -> Any:
        return json.loads(self.data)


class AsyncStreamingResponse:
    """Wrapper over an open streaming ``httpx.Response`` with SSE parsing support."""

    def __init__(
        self, response: httpx.Response, *, method: str, headers: dict[str, str], url: str
    ) -> None:
        self._response = response
        self.method = method
        self.status_code: int = response.status_code
        self.headers: dict[str, str] = dict(headers)
        self.url: str = url
        self.record: NetworkRecord | None = None

    async def aiter_bytes(self, chunk_size: int | None = None) -> AsyncIterator[bytes]:
        async for chunk in self._response.aiter_bytes(chunk_size=chunk_size):
            yield chunk

    async def aiter_text(self, chunk_size: int | None = None) -> AsyncIterator[str]:
        async for chunk in self._response.aiter_text(chunk_size=chunk_size):
            yield chunk

    async def aiter_lines(self) -> AsyncIterator[str]:
        async for line in self._response.aiter_lines():
            yield line

    async def aiter_sse(self) -> AsyncIterator[SSEEvent]:
        """Parse and yield :class:`SSEEvent` items incrementally from the stream."""
        event_name: str | None = None
        data_lines: list[str] = []
        last_event_id: str | None = None
        retry_ms: int | None = None
        first_line = True

        def _build_event() -> SSEEvent:
            return SSEEvent(
                event=event_name or "message",
                data="\n".join(data_lines),
                id=last_event_id,
                retry=retry_ms,
            )

        async for raw_line in self._response.aiter_lines():
            line = raw_line.removeprefix("\ufeff") if first_line else raw_line
            first_line = False
            line = line.rstrip("\r\n")
            if line == "":
                if data_lines:
                    yield _build_event()
                    data_lines = []
                event_name, retry_ms = None, None
                continue
            if line.startswith(":"):
                continue
            if ":" in line:
                field, value = line.split(":", 1)
                if value.startswith(" "):
                    value = value[1:]
            else:
                field, value = line, ""
            if field == "event":
                event_name = value
            elif field == "data":
                data_lines.append(value)
            elif field == "id":
                if "\x00" not in value:
                    last_event_id = value
            elif field == "retry" and value.isascii() and value.isdigit():
                retry_ms = int(value)
        if data_lines:
            yield _build_event()

    async def aread(self) -> bytes:
        return await self._response.aread()

    async def aclose(self) -> None:
        await self._response.aclose()


class AsyncReinwrightAPIClient(_BaseAPIClient):
    """Native asynchronous HTTP/GraphQL/SSE client recording redacted ``NetworkRecord`` entries."""

    def __init__(
        self,
        base_url: str = "",
        *,
        asgi_app: Any = None,
        transport: httpx.AsyncBaseTransport | None = None,
        headers: Mapping[str, str] | None = None,
        auth_headers: Mapping[str, str] | None = None,
        timeout_s: float = 30.0,
        follow_redirects: bool = False,
        redactor: Any | None = None,
        openapi_validator: Any | None = None,
        lifespan: bool = True,
        lifespan_timeout_s: float = 10.0,
        raise_app_exceptions: bool = True,
        root_path: str = "",
        on_record: Callable[[NetworkRecord], Any] | None = None,
        on_assertion: Callable[[AssertionResult], Any] | None = None,
    ) -> None:
        if asgi_app is not None and transport is not None:
            raise ValueError("Specify at most one of `asgi_app` or `transport`.")
        resolved_base_url = base_url or ("http://testserver" if asgi_app is not None else "")
        self._init_api_common(
            base_url=resolved_base_url,
            auth_headers=auth_headers,
            redactor=redactor,
            openapi_validator=openapi_validator,
            on_record=on_record,
            on_assertion=on_assertion,
        )
        merged_headers = {**(headers or {}), **(auth_headers or {})}
        self._asgi_app = asgi_app
        self._lifespan_manager: _ASGILifespanManager | None = (
            _ASGILifespanManager(asgi_app, timeout_s=lifespan_timeout_s)
            if (asgi_app is not None and lifespan)
            else None
        )
        resolved_transport: httpx.AsyncBaseTransport | None = (
            httpx.ASGITransport(
                app=asgi_app, raise_app_exceptions=raise_app_exceptions, root_path=root_path
            )
            if asgi_app is not None
            else transport
        )
        client_kwargs: dict[str, Any] = {
            "base_url": resolved_base_url,
            "headers": merged_headers,
            "timeout": timeout_s,
            "follow_redirects": follow_redirects,
        }
        if resolved_transport is not None:
            client_kwargs["transport"] = resolved_transport
        self._client = httpx.AsyncClient(**client_kwargs)
        self._closed = False
        self._loop: asyncio.AbstractEventLoop | None = None

    @classmethod
    def from_asgi(
        cls,
        app: Any,
        *,
        base_url: str = "http://testserver",
        raise_app_exceptions: bool = True,
        root_path: str = "",
        lifespan: bool = True,
        lifespan_timeout_s: float = 10.0,
        headers: Mapping[str, str] | None = None,
        auth_headers: Mapping[str, str] | None = None,
        timeout_s: float = 30.0,
        follow_redirects: bool = False,
        redactor: Any | None = None,
        openapi_validator: Any | None = None,
        on_record: Callable[[NetworkRecord], Any] | None = None,
        on_assertion: Callable[[AssertionResult], Any] | None = None,
    ) -> AsyncReinwrightAPIClient:
        return cls(
            base_url=base_url,
            asgi_app=app,
            raise_app_exceptions=raise_app_exceptions,
            root_path=root_path,
            lifespan=lifespan,
            lifespan_timeout_s=lifespan_timeout_s,
            headers=headers,
            auth_headers=auth_headers,
            timeout_s=timeout_s,
            follow_redirects=follow_redirects,
            redactor=redactor,
            openapi_validator=openapi_validator,
            on_record=on_record,
            on_assertion=on_assertion,
        )

    @property
    def closed(self) -> bool:
        return self._closed

    def attach_observer(
        self,
        on_network: Callable[[NetworkRecord], Any] | None = None,
        *,
        on_assertion: Callable[[AssertionResult], Any] | None = None,
    ) -> AsyncReinwrightAPIClient:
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
        if on_network is not None:
            self._network_observers[:] = [cb for cb in self._network_observers if cb != on_network]
        if on_assertion is not None:
            self._assertion_observers[:] = [
                cb for cb in self._assertion_observers if cb != on_assertion
            ]

    def _emit_assertion(self, result: AssertionResult) -> None:
        for cb in list(self._assertion_observers):
            cb(result)

    async def _ensure_started(self) -> None:
        if self._closed:
            raise RuntimeError("AsyncReinwrightAPIClient is closed.")
        with contextlib.suppress(RuntimeError):
            self._loop = asyncio.get_running_loop()
        if self._lifespan_manager is not None:
            await self._lifespan_manager.startup()

    def _close_sync_fallback(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._lifespan_manager is not None:
            self._lifespan_manager._reset_sync()
        self._network_observers.clear()
        self._assertion_observers.clear()

    async def astart(self) -> AsyncReinwrightAPIClient:
        await self._ensure_started()
        return self

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if self._lifespan_manager is not None:
                await self._lifespan_manager.shutdown()
        finally:
            await self._client.aclose()

    async def __aenter__(self) -> AsyncReinwrightAPIClient:
        await self._ensure_started()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    async def _emit_record(self, record: NetworkRecord) -> None:
        record = self._apply_record_redactor(record)
        self.records.append(record)
        if (
            self._openapi_validator is not None
            and callable(validate_fn := getattr(self._openapi_validator, "validate_record", None))
            and (violations := validate_fn(record))
        ):
            self.openapi_violations.extend(violations)
        for cb in list(self._network_observers):
            res = cb(record)
            if inspect.isawaitable(res):
                await res

    def _build_failed_record(
        self,
        *,
        method: str,
        path: str,
        params: Mapping[str, Any] | None,
        headers: Mapping[str, str] | None,
        req_body: Any,
        exc: Exception,
        duration_ms: float,
        started_offset_ms: float,
        graphql_operation: str | None,
    ) -> NetworkRecord:
        return self._build_failed_record_common(
            method=method,
            path=path,
            params=params,
            headers=headers,
            req_body=req_body,
            exc=exc,
            duration_ms=duration_ms,
            started_offset_ms=started_offset_ms,
            graphql_operation=graphql_operation,
            client_headers=_extract_headers(self._client.headers),
            base_url=self._client.base_url,
            secret_header_names=self._secret_header_names,
            is_negative_probe=self._negative_probe_depth > 0,
        )

    async def request(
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
        await self._ensure_started()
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
            response = await self._client.request(upper_method, path, **req_kwargs)
        except httpx.HTTPError as exc:
            await self._emit_record(
                self._build_failed_record(
                    method=upper_method,
                    path=path,
                    params=params,
                    headers=headers,
                    req_body=req_body,
                    exc=exc,
                    duration_ms=max(0.0, (time.perf_counter() - start) * 1000.0),
                    started_offset_ms=started_offset_ms,
                    graphql_operation=graphql_operation,
                )
            )
            raise

        record, api_resp = self._build_success_record_and_response(
            upper_method=upper_method,
            response=response,
            req_body=req_body,
            duration_ms=max(0.0, (time.perf_counter() - start) * 1000.0),
            started_offset_ms=started_offset_ms,
            graphql_operation=graphql_operation,
            secret_header_names=self._secret_header_names,
            is_negative_probe=self._negative_probe_depth > 0,
            on_assertion=self._emit_assertion,
        )
        await self._emit_record(record)
        return api_resp

    async def get(self, path: str, **kwargs: Any) -> APIResponse:
        return await self.request("GET", path, **kwargs)

    async def post(self, path: str, **kwargs: Any) -> APIResponse:
        return await self.request("POST", path, **kwargs)

    async def put(self, path: str, **kwargs: Any) -> APIResponse:
        return await self.request("PUT", path, **kwargs)

    async def patch(self, path: str, **kwargs: Any) -> APIResponse:
        return await self.request("PATCH", path, **kwargs)

    async def delete(self, path: str, **kwargs: Any) -> APIResponse:
        return await self.request("DELETE", path, **kwargs)

    async def head(self, path: str, **kwargs: Any) -> APIResponse:
        return await self.request("HEAD", path, **kwargs)

    async def options(self, path: str, **kwargs: Any) -> APIResponse:
        return await self.request("OPTIONS", path, **kwargs)

    async def graphql(
        self,
        path: str,
        query: str,
        *,
        variables: dict[str, Any] | None = None,
        operation_name: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> APIResponse:
        payload, op_name = self._build_graphql_payload(query, variables, operation_name)
        return await self.request(
            "POST", path, json=payload, headers=headers, graphql_operation=op_name
        )

    @contextlib.asynccontextmanager
    async def stream(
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
        **kwargs: Any,
    ) -> AsyncIterator[AsyncStreamingResponse]:
        """Open a streaming HTTP response and record redacted telemetry on completion."""
        await self._ensure_started()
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
        recorded = False
        try:
            async with self._client.stream(upper_method, path, **req_kwargs) as response:
                raw_req_headers = _extract_headers(response.request.headers)
                raw_resp_headers = _extract_headers(response.headers)
                raw_url = str(response.url)
                streaming = AsyncStreamingResponse(
                    response, method=upper_method, headers=raw_resp_headers, url=raw_url
                )
                stream_exc: BaseException | None = None
                try:
                    yield streaming
                except BaseException as exc:
                    stream_exc = exc
                    raise
                finally:
                    with contextlib.suppress(Exception):
                        await streaming.aclose()
                    is_http_err = isinstance(stream_exc, httpx.HTTPError)
                    failure_text = str(stream_exc) if is_http_err else None
                    record = NetworkRecord(
                        method=upper_method,
                        url=self._redact_url_value(raw_url),
                        status=response.status_code,
                        resource_type=(
                            "eventsource"
                            if "text/event-stream"
                            in response.headers.get("content-type", "").lower()
                            else "fetch"
                        ),
                        request_headers=self._redact_headers_value(raw_req_headers),
                        response_headers=self._redact_headers_value(raw_resp_headers),
                        request_body=self._redact_body_value(req_body),
                        response_body=None,
                        failed=is_http_err,
                        failure_text=self._redact_text_value(failure_text)
                        if failure_text is not None
                        else None,
                        duration_ms=max(0.0, (time.perf_counter() - start) * 1000.0),
                        source="api",
                        is_negative_probe=self._negative_probe_depth > 0,
                        started_offset_ms=started_offset_ms,
                    ).with_raw_snapshot(
                        url=raw_url,
                        request_headers=raw_req_headers,
                        response_headers=raw_resp_headers,
                        request_body=copy.deepcopy(req_body) if req_body is not None else None,
                        response_body=None,
                        failure_text=failure_text,
                        has_request_body=True,
                        has_response_body=True,
                        has_failure_text=is_http_err,
                    )
                    streaming.record = record
                    recorded = True
                    await self._emit_record(record)
        except httpx.HTTPError as exc:
            if not recorded:
                await self._emit_record(
                    self._build_failed_record(
                        method=upper_method,
                        path=path,
                        params=params,
                        headers=headers,
                        req_body=req_body,
                        exc=exc,
                        duration_ms=max(0.0, (time.perf_counter() - start) * 1000.0),
                        started_offset_ms=started_offset_ms,
                        graphql_operation=None,
                    )
                )
            raise

    async def stream_sse(
        self,
        path: str,
        *,
        method: str = "GET",
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        json: Any = None,
        data: Any = None,
        content: bytes | str | None = None,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> AsyncIterator[SSEEvent]:
        merged_headers = dict(headers) if headers else {}
        if not any(k.lower() == "accept" for k in merged_headers):
            merged_headers["Accept"] = "text/event-stream"
        stream_cm = self.stream(
            method,
            path,
            params=params,
            headers=merged_headers,
            json=json,
            data=data,
            content=content,
            timeout=timeout,
            **kwargs,
        )
        resp = await stream_cm.__aenter__()
        sse_iter = resp.aiter_sse()
        exc_info: tuple[Any, Any, Any] = (None, None, None)
        try:
            async for event in sse_iter:
                yield event
        except BaseException as exc:
            exc_info = (type(exc), exc, exc.__traceback__)
            raise
        finally:
            if callable(aclose_iter := getattr(sse_iter, "aclose", None)):
                with contextlib.suppress(Exception):
                    await aclose_iter()
            with contextlib.suppress(Exception):
                await resp.aclose()
            await stream_cm.__aexit__(*exc_info)


__all__ = [
    "AsyncReinwrightAPIClient",
    "AsyncStreamingResponse",
    "SSEEvent",
]
