"""Native asynchronous HTTP, GraphQL, and SSE API client built on ``httpx.AsyncClient``.

Supports in-process ASGI 3.0 applications (FastAPI, Starlette, raw ASGI) with
full ``lifespan.startup`` / ``lifespan.shutdown`` lifecycle handling, automatic
secret redaction, observer callbacks, and native async streaming / Server-Sent
Events (SSE) parsing.
"""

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

from reinwright.api.assertions import APIResponse
from reinwright.api.client import (
    _extract_headers,
    _extract_request_body,
    _infer_graphql_operation,
    _parse_response_body,
)
from reinwright.redaction import (
    redact_body,
    redact_headers,
    redact_text,
    redact_url,
)
from reinwright.types import AssertionResult, NetworkRecord


@dataclass(frozen=True)
class SSEEvent:
    """Single parsed Server-Sent Events (WHATWG / RFC 8895) message."""

    event: str = "message"
    data: str = ""
    id: str | None = None
    retry: int | None = None

    def json(self) -> Any:
        """Parse :attr:`data` as JSON."""
        return json.loads(self.data)


class _ASGILifespanManager:
    """Lightweight native asyncio ASGI 3.0 lifespan manager.

    Sends ``lifespan.startup`` and awaits ``lifespan.startup.complete`` on
    :meth:`startup`, and sends ``lifespan.shutdown`` and awaits
    ``lifespan.shutdown.complete`` on :meth:`shutdown`.

    Gracefully handles ASGI callables that do not implement the lifespan
    protocol (exiting or raising before sending any startup event), while
    propagating real ``lifespan.startup.failed`` errors cleanly.
    """

    def __init__(self, app: Any, *, timeout_s: float = 10.0) -> None:
        self._app = app
        self._timeout_s = max(0.1, float(timeout_s))
        self._lock: asyncio.Lock | None = None
        self._started = False
        self._active = False
        self._task: asyncio.Task[Any] | None = None
        self._receive_queue: asyncio.Queue[dict[str, Any]] | None = None
        self._shutdown_event: asyncio.Event | None = None
        self._shutdown_error: str | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    @property
    def active(self) -> bool:
        """Return ``True`` when the ASGI lifespan task is currently running."""
        return self._active

    def _get_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    def _reset_sync(self) -> None:
        """Clear internal state synchronously when the owning event loop is already closed."""
        self._active = False
        self._started = False
        self._task = None
        self._receive_queue = None
        self._shutdown_event = None
        self._lock = None
        self._loop = None

    async def startup(self) -> None:
        """Start ASGI lifespan once (idempotent)."""
        async with self._get_lock():
            if self._started:
                return
            self._started = True
            self._loop = asyncio.get_running_loop()
            try:
                await self._start_lifespan()
            except BaseException:
                self._started = False
                raise

    async def _start_lifespan(self) -> None:
        self._shutdown_error = None
        receive_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        startup_complete = asyncio.Event()
        shutdown_complete = asyncio.Event()
        startup_failed_msg: list[str] = []
        startup_received = False

        async def _receive() -> dict[str, Any]:
            nonlocal startup_received
            msg = await receive_queue.get()
            if msg.get("type") == "lifespan.startup":
                startup_received = True
            return msg

        async def _send(message: dict[str, Any]) -> None:
            msg_type = message.get("type")
            if msg_type == "lifespan.startup.complete":
                startup_complete.set()
            elif msg_type == "lifespan.startup.failed":
                startup_failed_msg.append(str(message.get("message", "")))
                startup_complete.set()
            elif msg_type == "lifespan.shutdown.complete":
                shutdown_complete.set()
            elif msg_type == "lifespan.shutdown.failed":
                self._shutdown_error = str(message.get("message", ""))
                shutdown_complete.set()

        scope: dict[str, Any] = {
            "type": "lifespan",
            "asgi": {"version": "3.0", "spec_version": "2.0"},
            "state": {},
        }
        await receive_queue.put({"type": "lifespan.startup"})
        task = asyncio.create_task(self._app(scope, _receive, _send))

        startup_waiter = asyncio.create_task(startup_complete.wait())
        try:
            done, _ = await asyncio.wait(
                {task, startup_waiter},
                timeout=self._timeout_s,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            if not startup_waiter.done():
                startup_waiter.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await startup_waiter

        if startup_failed_msg:
            if not task.done():
                task.cancel()
                with contextlib.suppress(BaseException):
                    await task
            else:
                with contextlib.suppress(BaseException):
                    task.exception()
            detail = startup_failed_msg[0]
            raise RuntimeError(
                f"ASGI lifespan startup failed: {detail}"
                if detail
                else "ASGI lifespan startup failed."
            )

        if startup_complete.is_set():
            self._active = True
            self._task = task
            self._receive_queue = receive_queue
            self._shutdown_event = shutdown_complete
            return

        if task in done:
            self._active = False
            exc = task.exception() if not task.cancelled() else None
            if exc is not None and startup_received:
                # The app accepted lifespan.startup via receive() and then crashed.
                raise exc
            # Otherwise the app rejected scope["type"] == "lifespan" before receiving
            # or returned without sending any lifespan event -> lifespan unsupported.
            return

        task.cancel()
        with contextlib.suppress(BaseException):
            await task
        raise TimeoutError(f"ASGI lifespan startup timed out after {self._timeout_s}s.")

    async def shutdown(self) -> None:
        """Shut down ASGI lifespan cleanly if active (idempotent), propagating errors."""
        async with self._get_lock():
            if not self._active:
                self._started = False
                return
            self._active = False
            self._started = False
            task = self._task
            receive_queue = self._receive_queue
            shutdown_event = self._shutdown_event
            self._task = None
            self._receive_queue = None
            self._shutdown_event = None

            if task is None or receive_queue is None or shutdown_event is None:
                return
            if task.done():
                exc = task.exception() if not task.cancelled() else None
                if self._shutdown_error is not None:
                    detail = self._shutdown_error
                    self._shutdown_error = None
                    raise RuntimeError(
                        f"ASGI lifespan shutdown failed: {detail}"
                        if detail
                        else "ASGI lifespan shutdown failed."
                    )
                if exc is not None:
                    raise exc
                return

            await receive_queue.put({"type": "lifespan.shutdown"})
            shutdown_waiter = asyncio.create_task(shutdown_event.wait())
            try:
                await asyncio.wait(
                    {task, shutdown_waiter},
                    timeout=self._timeout_s,
                    return_when=asyncio.FIRST_COMPLETED,
                )
            finally:
                if not shutdown_waiter.done():
                    shutdown_waiter.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await shutdown_waiter

            timed_out = False
            if not task.done():
                try:
                    await asyncio.wait_for(
                        asyncio.shield(task),
                        timeout=min(1.0, self._timeout_s),
                    )
                except TimeoutError:
                    timed_out = not shutdown_event.is_set()
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task

            if self._shutdown_error is not None:
                if task.done() and not task.cancelled():
                    with contextlib.suppress(BaseException):
                        task.exception()
                detail = self._shutdown_error
                self._shutdown_error = None
                raise RuntimeError(
                    f"ASGI lifespan shutdown failed: {detail}"
                    if detail
                    else "ASGI lifespan shutdown failed."
                )

            if task.done() and not task.cancelled():
                exc = task.exception()
                if exc is not None:
                    raise exc

            if timed_out:
                raise TimeoutError(f"ASGI lifespan shutdown timed out after {self._timeout_s}s.")


class AsyncStreamingResponse:
    """Wrapper over an open streaming ``httpx.Response`` with SSE parsing support."""

    def __init__(
        self,
        response: httpx.Response,
        *,
        method: str,
        headers: dict[str, str],
        url: str,
    ) -> None:
        self._response = response
        self.method = method
        self.status_code: int = response.status_code
        self.headers: dict[str, str] = dict(headers)
        self.url: str = url
        self.record: NetworkRecord | None = None

    async def aiter_bytes(self, chunk_size: int | None = None) -> AsyncIterator[bytes]:
        """Yield raw response bytes chunks asynchronously."""
        async for chunk in self._response.aiter_bytes(chunk_size=chunk_size):
            yield chunk

    async def aiter_text(self, chunk_size: int | None = None) -> AsyncIterator[str]:
        """Yield decoded text chunks asynchronously."""
        async for chunk in self._response.aiter_text(chunk_size=chunk_size):
            yield chunk

    async def aiter_lines(self) -> AsyncIterator[str]:
        """Yield response lines asynchronously."""
        async for line in self._response.aiter_lines():
            yield line

    async def aiter_sse(self) -> AsyncIterator[SSEEvent]:
        """Parse and yield :class:`SSEEvent` items incrementally from the stream.

        Follows WHATWG / RFC 8895 Server-Sent Events rules:
        - Strips an optional leading UTF-8 BOM on the first line.
        - Ignores comment lines beginning with ``:``.
        - Joins multi-line ``data:`` fields with ``"\\n"``.
        - Preserves ``id:`` across events (ignoring values containing ``"\\x00"``).
        - Parses integer ``retry:`` values when strictly ASCII digits.
        - Flushes an event on blank lines and at stream EOF when data was buffered.
        """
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
            line = raw_line
            if first_line:
                first_line = False
                line = line.removeprefix("\ufeff")
            line = line.rstrip("\r\n")

            if line == "":
                if data_lines:
                    ev = _build_event()
                    event_name = None
                    data_lines = []
                    retry_ms = None
                    yield ev
                else:
                    event_name = None
                    retry_ms = None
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
        """Read and return the full remaining response content."""
        return await self._response.aread()

    async def aclose(self) -> None:
        """Close the underlying streaming response."""
        await self._response.aclose()


class AsyncReinwrightAPIClient:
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
        self.base_url = resolved_base_url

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
        self._asgi_app = asgi_app
        self._lifespan_manager: _ASGILifespanManager | None = (
            _ASGILifespanManager(asgi_app, timeout_s=lifespan_timeout_s)
            if (asgi_app is not None and lifespan)
            else None
        )

        resolved_transport: httpx.AsyncBaseTransport | None = transport
        if asgi_app is not None:
            resolved_transport = httpx.ASGITransport(
                app=asgi_app,
                raise_app_exceptions=raise_app_exceptions,
                root_path=root_path,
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
        self._session_start = time.perf_counter()
        self._closed = False
        self._loop: asyncio.AbstractEventLoop | None = None
        self._negative_probe_depth: int = 0

        self.records: list[NetworkRecord] = []
        self.history: list[NetworkRecord] = self.records
        self.openapi_violations: list[Any] = []

        self._network_observers: list[Callable[[NetworkRecord], Any]] = []
        self._assertion_observers: list[Callable[[AssertionResult], Any]] = []
        if on_record is not None:
            self._network_observers.append(on_record)
        if on_assertion is not None:
            self._assertion_observers.append(on_assertion)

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
        """Create an in-process async client bound directly to an ASGI 3.0 application."""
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
        """Return ``True`` once :meth:`aclose` has been called."""
        return self._closed

    def attach_observer(
        self,
        on_network: Callable[[NetworkRecord], Any] | None = None,
        *,
        on_assertion: Callable[[AssertionResult], Any] | None = None,
    ) -> AsyncReinwrightAPIClient:
        """Register telemetry observer callback(s) idempotently."""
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
        if on_network is not None:
            self._network_observers[:] = [
                cb for cb in self._network_observers if cb != on_network
            ]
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
        """Mark closed synchronously when the owning event loop is already gone."""
        if self._closed:
            return
        self._closed = True
        if self._lifespan_manager is not None:
            self._lifespan_manager._reset_sync()
        self._network_observers.clear()
        self._assertion_observers.clear()

    async def astart(self) -> AsyncReinwrightAPIClient:
        """Explicitly start ASGI lifespan (if configured) and return ``self``."""
        await self._ensure_started()
        return self

    async def aclose(self) -> None:
        """Shut down ASGI lifespan (if active) and close the underlying ``httpx.AsyncClient``."""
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

    # ------------------------------------------------------------------
    # Redaction helpers (core reinwright.redaction ALWAYS runs first)
    # ------------------------------------------------------------------

    def _redact_url_value(self, url: str) -> str:
        safe = redact_url(url)
        fn = getattr(self._redactor, "redact_url", None)
        if callable(fn):
            return str(fn(safe))
        return safe

    def _redact_headers_value(self, headers: Mapping[str, str]) -> dict[str, str]:
        safe = redact_headers(headers, extra_secret_names=self._secret_header_names)
        fn = getattr(self._redactor, "redact_headers", None)
        if callable(fn):
            try:
                return dict(fn(safe, extra_secret_names=self._secret_header_names))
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

    async def _emit_record(self, record: NetworkRecord) -> None:
        record = self._apply_record_redactor(record)
        self.records.append(record)

        if self._openapi_validator is not None:
            validate_fn = getattr(self._openapi_validator, "validate_record", None)
            if callable(validate_fn):
                violations = validate_fn(record)
                if violations:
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
        merged_req_headers = _extract_headers(self._client.headers)
        if headers:
            merged_req_headers.update(headers)
        exc_request = getattr(exc, "request", None)
        if exc_request is not None:
            raw_failed_url = str(exc_request.url)
        else:
            raw_failed_url = (
                str(self._client.base_url.join(path)) if self._client.base_url else path
            )
            if params is not None:
                with contextlib.suppress(Exception):
                    raw_failed_url = str(httpx.URL(raw_failed_url).copy_merge_params(params))
        return NetworkRecord(
            method=method,
            url=self._redact_url_value(raw_failed_url),
            status=None,
            resource_type="fetch",
            request_headers=self._redact_headers_value(merged_req_headers),
            response_headers={},
            request_body=self._redact_body_value(req_body),
            response_body=None,
            failed=True,
            failure_text=self._redact_text_value(str(exc)),
            duration_ms=duration_ms,
            graphql_operation=graphql_operation,
            source="api",
            is_negative_probe=self._negative_probe_depth > 0,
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

    # ------------------------------------------------------------------
    # Standard async HTTP & GraphQL verbs
    # ------------------------------------------------------------------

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
        """Send an async HTTP request, record a redacted ``NetworkRecord``, and return ``APIResponse``."""
        await self._ensure_started()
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
            response = await self._client.request(upper_method, path, **req_kwargs)
        except httpx.HTTPError as exc:
            duration_ms = max(0.0, (time.perf_counter() - start) * 1000.0)
            failed_record = self._build_failed_record(
                method=upper_method,
                path=path,
                params=params,
                headers=headers,
                req_body=req_body,
                exc=exc,
                duration_ms=duration_ms,
                started_offset_ms=started_offset_ms,
                graphql_operation=graphql_operation,
            )
            await self._emit_record(failed_record)
            raise

        duration_ms = max(0.0, (time.perf_counter() - start) * 1000.0)
        raw_req_headers = _extract_headers(response.request.headers)
        raw_resp_headers = _extract_headers(response.headers)
        parsed_body = _parse_response_body(response)
        raw_url = str(response.url)

        record = NetworkRecord(
            method=upper_method,
            url=self._redact_url_value(raw_url),
            status=response.status_code,
            resource_type="fetch",
            request_headers=self._redact_headers_value(raw_req_headers),
            response_headers=self._redact_headers_value(raw_resp_headers),
            request_body=self._redact_body_value(req_body),
            response_body=self._redact_body_value(parsed_body),
            failed=False,
            failure_text=None,
            duration_ms=duration_ms,
            graphql_operation=graphql_operation,
            source="api",
            is_negative_probe=self._negative_probe_depth > 0,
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
        await self._emit_record(record)

        return APIResponse(
            status_code=response.status_code,
            headers=raw_resp_headers,
            url=raw_url,
            method=upper_method,
            duration_ms=duration_ms,
            text=response.text,
            content=response.content,
            body=parsed_body,
            record=record,
            on_assertion=self._emit_assertion,
        )

    async def get(self, path: str, **kwargs: Any) -> APIResponse:
        """Send an async HTTP GET request."""
        return await self.request("GET", path, **kwargs)

    async def post(self, path: str, **kwargs: Any) -> APIResponse:
        """Send an async HTTP POST request."""
        return await self.request("POST", path, **kwargs)

    async def put(self, path: str, **kwargs: Any) -> APIResponse:
        """Send an async HTTP PUT request."""
        return await self.request("PUT", path, **kwargs)

    async def patch(self, path: str, **kwargs: Any) -> APIResponse:
        """Send an async HTTP PATCH request."""
        return await self.request("PATCH", path, **kwargs)

    async def delete(self, path: str, **kwargs: Any) -> APIResponse:
        """Send an async HTTP DELETE request."""
        return await self.request("DELETE", path, **kwargs)

    async def head(self, path: str, **kwargs: Any) -> APIResponse:
        """Send an async HTTP HEAD request."""
        return await self.request("HEAD", path, **kwargs)

    async def options(self, path: str, **kwargs: Any) -> APIResponse:
        """Send an async HTTP OPTIONS request."""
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
        """Execute an async GraphQL query or mutation over HTTP POST."""
        payload: dict[str, Any] = {"query": query}
        if variables is not None:
            payload["variables"] = variables
        if operation_name is not None:
            payload["operationName"] = operation_name

        op_name = _infer_graphql_operation(query, operation_name)
        return await self.request(
            "POST",
            path,
            json=payload,
            headers=headers,
            graphql_operation=op_name,
        )

    # ------------------------------------------------------------------
    # Native async streaming & Server-Sent Events (SSE)
    # ------------------------------------------------------------------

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

        recorded = False
        try:
            async with self._client.stream(upper_method, path, **req_kwargs) as response:
                raw_req_headers = _extract_headers(response.request.headers)
                raw_resp_headers = _extract_headers(response.headers)
                raw_url = str(response.url)
                streaming = AsyncStreamingResponse(
                    response,
                    method=upper_method,
                    headers=raw_resp_headers,
                    url=raw_url,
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
                    duration_ms = max(0.0, (time.perf_counter() - start) * 1000.0)
                    is_http_err = isinstance(stream_exc, httpx.HTTPError)
                    failure_text = str(stream_exc) if is_http_err else None
                    record = NetworkRecord(
                        method=upper_method,
                        url=self._redact_url_value(raw_url),
                        status=response.status_code,
                        resource_type="eventsource"
                        if "text/event-stream" in response.headers.get("content-type", "").lower()
                        else "fetch",
                        request_headers=self._redact_headers_value(raw_req_headers),
                        response_headers=self._redact_headers_value(raw_resp_headers),
                        request_body=self._redact_body_value(req_body),
                        response_body=None,
                        failed=is_http_err,
                        failure_text=(
                            self._redact_text_value(failure_text)
                            if failure_text is not None
                            else None
                        ),
                        duration_ms=duration_ms,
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
                duration_ms = max(0.0, (time.perf_counter() - start) * 1000.0)
                failed_record = self._build_failed_record(
                    method=upper_method,
                    path=path,
                    params=params,
                    headers=headers,
                    req_body=req_body,
                    exc=exc,
                    duration_ms=duration_ms,
                    started_offset_ms=started_offset_ms,
                    graphql_operation=None,
                )
                await self._emit_record(failed_record)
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
        """Connect to a Server-Sent Events endpoint and yield parsed :class:`SSEEvent` items."""
        merged_headers: dict[str, str] = dict(headers) if headers else {}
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
            aclose_iter = getattr(sse_iter, "aclose", None)
            if callable(aclose_iter):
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
