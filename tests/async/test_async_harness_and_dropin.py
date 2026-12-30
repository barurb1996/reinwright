"""Tests for AsyncReinwrightAPIClient, AsyncPlaywrightZeroTrustBridge, AsyncAssertionHarness, and --reinwright-zero-trust."""

from __future__ import annotations

import asyncio
import contextlib
import http.server
import json
import os
import socketserver
import sys
import threading
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from pydantic import BaseModel

from reinwright.api.async_client import (
    AsyncReinwrightAPIClient,
    AsyncStreamingResponse,
    SSEEvent,
)
from reinwright.exceptions import (
    InvariantViolationError,
    NetworkContractError,
    ZeroTrustViolationError,
)
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.async_harness import AsyncAssertionHarness
from reinwright.harness.async_playwright_bridge import (
    AsyncPlaywrightZeroTrustBridge,
    attach_async_playwright_page,
)
from reinwright.types import NetworkRecord

pytest_plugins = ["pytester"]

_REAL_USER_HOME = Path.home()
_REAL_PW_BROWSERS_PATH = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")


def _resolve_playwright_browsers_path() -> str | None:
    if _REAL_PW_BROWSERS_PATH:
        return _REAL_PW_BROWSERS_PATH
    if sys.platform == "darwin":
        candidate = _REAL_USER_HOME / "Library" / "Caches" / "ms-playwright"
    elif sys.platform == "win32":
        candidate = _REAL_USER_HOME / "AppData" / "Local" / "ms-playwright"
    else:
        candidate = _REAL_USER_HOME / ".cache" / "ms-playwright"
    return str(candidate) if candidate.exists() else None


# ---------------------------------------------------------------------------
# Starlette ASGI test application with full lifespan, REST, GraphQL, SSE
# ---------------------------------------------------------------------------


def _build_starlette_app() -> tuple[Any, dict[str, Any]]:
    pytest.importorskip("starlette", reason="optional starlette dependency not installed")
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse, PlainTextResponse, StreamingResponse
    from starlette.routing import Route

    lifecycle: dict[str, Any] = {
        "startup_count": 0,
        "shutdown_count": 0,
        "ready": False,
    }

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        lifecycle["startup_count"] += 1
        lifecycle["ready"] = True
        try:
            yield
        finally:
            lifecycle["shutdown_count"] += 1
            lifecycle["ready"] = False

    async def health(request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "ready": lifecycle["ready"],
                "auth_seen": "authorization" in request.headers,
                "token_param": request.query_params.get("token"),
            },
            headers={"X-Service": "reinwright-async-test"},
        )

    async def echo(request: Request) -> JSONResponse:
        body = await request.json()
        return JSONResponse(
            {
                "method": request.method,
                "received": body,
                "api_key": "sk-live-secret9999999999999999",
            },
            status_code=201 if request.method == "POST" else 200,
        )

    async def fail_500(_request: Request) -> JSONResponse:
        return JSONResponse({"error": "database_down"}, status_code=503)

    async def graphql_endpoint(request: Request) -> JSONResponse:
        payload = await request.json()
        query = str(payload.get("query", ""))
        if "broken" in query:
            return JSONResponse({"data": None, "errors": [{"message": "field broken"}]})
        return JSONResponse({"data": {"viewer": {"id": 42, "name": "Ada"}}})

    async def chunks(_request: Request) -> StreamingResponse:
        async def _gen() -> AsyncIterator[bytes]:
            for part in (b"chunk-1\n", b"chunk-2\n", b"chunk-3\n"):
                await asyncio.sleep(0)
                yield part

        return StreamingResponse(_gen(), media_type="text/plain")

    async def sse_events(_request: Request) -> StreamingResponse:
        async def _gen() -> AsyncIterator[str]:
            yield ": keep-alive comment\n"
            yield "id: 1\n"
            yield "event: progress\n"
            yield "retry: 2500\n"
            yield 'data: {"step": 1}\n'
            yield "\n"
            yield "id: 2\n"
            yield "data: line-a\n"
            yield "data: line-b\n"
            yield "\n"
            yield "event: done\n"
            yield 'data: {"ok": true}\n'
            yield "\n"

        return StreamingResponse(_gen(), media_type="text/event-stream")

    async def no_content(_request: Request) -> PlainTextResponse:
        return PlainTextResponse("", status_code=204)

    app = Starlette(
        routes=[
            Route("/health", health, methods=["GET", "HEAD", "OPTIONS"]),
            Route("/echo", echo, methods=["POST", "PUT", "PATCH", "DELETE"]),
            Route("/fail", fail_500, methods=["GET"]),
            Route("/graphql", graphql_endpoint, methods=["POST"]),
            Route("/chunks", chunks, methods=["GET"]),
            Route("/events", sse_events, methods=["GET"]),
            Route("/empty", no_content, methods=["DELETE"]),
        ],
        lifespan=lifespan,
    )
    return app, lifecycle


# ---------------------------------------------------------------------------
# Fake async Playwright Page for deterministic offline unit/integration tests
# ---------------------------------------------------------------------------


class _FakeAsyncLocator:
    def __init__(self, page: _FakeAsyncPage, selector: str) -> None:
        self._page = page
        self._selector = selector

    @property
    def first(self) -> _FakeAsyncLocator:
        return self

    async def is_visible(self) -> bool:
        return self._selector in self._page.visible_selectors


class _FakeAsyncContext:
    def __init__(self, cookies: list[dict[str, Any]] | None = None) -> None:
        self._cookies: list[dict[str, Any]] = list(cookies or [])
        self.closed = False

    async def cookies(self) -> list[dict[str, Any]]:
        return list(self._cookies)

    async def close(self) -> None:
        self.closed = True


class _FakeAsyncPage:
    """Async Playwright Page double exposing coroutine DOM methods and event emitters."""

    def __init__(
        self,
        *,
        url: str = "https://app.example.com/home",
        title: str = "Async Dashboard",
        body_text: str = "Welcome Async User",
        visible_selectors: set[str] | None = None,
        cookies: list[dict[str, Any]] | None = None,
        local_storage: dict[str, str] | None = None,
        session_storage: dict[str, str] | None = None,
        axe_violations: list[dict[str, Any]] | None = None,
    ) -> None:
        self.url = url
        self._title = title
        self._body_text = body_text
        self.visible_selectors: set[str] = set(visible_selectors or {"#main", ".ready"})
        self.context = _FakeAsyncContext(cookies)
        self._local_storage: dict[str, str] = dict(local_storage or {})
        self._session_storage: dict[str, str] = dict(session_storage or {})
        self._axe_violations: list[dict[str, Any]] = list(axe_violations or [])
        self.listeners: dict[str, list[Callable[..., Any]]] = {}
        self.closed = False
        self.viewport_size = {"width": 1280, "height": 720}

    def on(self, event: str, handler: Callable[..., Any]) -> None:
        self.listeners.setdefault(event, []).append(handler)

    def remove_listener(self, event: str, handler: Callable[..., Any]) -> None:
        handlers = self.listeners.get(event)
        if handlers and handler in handlers:
            handlers.remove(handler)

    def emit(self, event: str, payload: Any) -> None:
        for handler in list(self.listeners.get(event, ())):
            handler(payload)

    async def goto(self, url: str) -> None:
        self.url = url

    async def title(self) -> str:
        return self._title

    async def evaluate(self, script: str, arg: Any = None) -> Any:
        if "window.sessionStorage" in script:
            return dict(self._session_storage)
        if "window.localStorage" in script:
            return dict(self._local_storage)
        if "axe.run(" in script:
            return {"url": self.url, "violations": list(self._axe_violations), "passes": []}
        if "document.body.innerText" in script:
            return self._body_text
        if "querySelector" in script and isinstance(arg, str):
            return arg in self.visible_selectors
        return None

    def locator(self, selector: str) -> _FakeAsyncLocator:
        return _FakeAsyncLocator(self, selector)

    async def close(self) -> None:
        self.closed = True

    def emit_response(
        self,
        url: str,
        *,
        status: int = 200,
        method: str = "GET",
        req_headers: dict[str, str] | None = None,
        resp_headers: dict[str, str] | None = None,
        body: str | None = None,
        async_body: bool = True,
    ) -> None:
        request = SimpleNamespace(
            method=method,
            url=url,
            resource_type="fetch",
            headers=dict(req_headers or {}),
            post_data=None,
        )
        headers = dict(resp_headers or {"content-type": "application/json"})

        if async_body:
            async def _text() -> str:
                return body if body is not None else '{"ok": true}'
        else:
            def _text() -> str:  # type: ignore[misc]
                return body if body is not None else '{"ok": true}'

        response = SimpleNamespace(
            request=request,
            url=url,
            status=status,
            headers=headers,
            text=_text,
        )
        self.emit("request", request)
        self.emit("response", response)

    def emit_request_failed(self, url: str, *, failure: str = "net::ERR_CONNECTION_REFUSED") -> None:
        request = SimpleNamespace(
            method="POST",
            url=url,
            resource_type="fetch",
            headers={"authorization": "Bearer sk-failsecret12345678901234"},
            post_data=None,
            failure=failure,
        )
        self.emit("request", request)
        self.emit("requestfailed", request)

    def emit_console_error(self, text: str) -> None:
        self.emit("console", SimpleNamespace(type="error", text=text))

    def emit_console_log(self, text: str) -> None:
        self.emit("console", SimpleNamespace(type="log", text=text))

    def emit_page_error(self, message: str) -> None:
        self.emit("pageerror", RuntimeError(message))

    def emit_websocket_message(
        self,
        ws_url: str,
        payload: str,
        direction: str = "received",
    ) -> None:
        ws_handlers: dict[str, list[Callable[..., Any]]] = {}

        def _ws_on(evt: str, fn: Callable[..., Any]) -> None:
            ws_handlers.setdefault(evt, []).append(fn)

        def _ws_remove(evt: str, fn: Callable[..., Any]) -> None:
            if evt in ws_handlers and fn in ws_handlers[evt]:
                ws_handlers[evt].remove(fn)

        ws = SimpleNamespace(url=ws_url, on=_ws_on, remove_listener=_ws_remove)
        self.emit("websocket", ws)
        event_name = "framesent" if direction == "sent" else "framereceived"
        for fn in ws_handlers.get(event_name, ()):
            fn(payload)


# ---------------------------------------------------------------------------
# 1. AsyncReinwrightAPIClient tests (Starlette ASGI, lifespan, GraphQL, SSE)
# ---------------------------------------------------------------------------


class TestAsyncReinwrightAPIClient:
    def test_starlette_lifespan_verbs_graphql_and_redaction(self) -> None:
        app, lifecycle = _build_starlette_app()
        observed: list[NetworkRecord] = []

        async def _run() -> None:
            assert lifecycle["startup_count"] == 0
            assert lifecycle["ready"] is False

            async with AsyncReinwrightAPIClient(
                asgi_app=app,
                headers={"Authorization": "Bearer sk-supersecret1234567890123456"},
                auth_headers={"X-Custom-Secret": "my-secret-val"},
            ) as client:
                client.attach_observer(on_network=observed.append)
                assert lifecycle["startup_count"] == 1
                assert lifecycle["ready"] is True

                # GET with sensitive query parameter
                resp = await client.get("/health", params={"token": "tok-secret-xyz"})
                resp.expect_status(200).expect_json_path("ready", True).expect_header(
                    "X-Service", "reinwright-async-test"
                )
                assert resp.json()["auth_seen"] is True

                # POST / PUT / PATCH / DELETE / HEAD / OPTIONS
                post_resp = await client.post(
                    "/echo",
                    json={"user": "ada", "password": "plain-password-123"},
                )
                post_resp.expect_status(201).expect_json_path("method", "POST")

                (await client.put("/echo", json={"v": 1})).expect_status(200)
                (await client.patch("/echo", json={"v": 2})).expect_status(200)
                (await client.delete("/empty")).expect_status(204)
                (await client.head("/health")).expect_status(200)
                (await client.options("/health")).expect_status(200)

                # GraphQL query
                gql_resp = await client.graphql(
                    "/graphql",
                    "query GetViewer { viewer { id name } }",
                )
                gql_resp.expect_status(200).expect_no_graphql_errors().expect_json_path(
                    "data.viewer.name", "Ada"
                )

                # History & redaction checks
                assert len(client.history) == 8
                assert len(observed) == 8

                health_rec = client.history[0]
                assert "tok-secret-xyz" not in health_rec.url
                assert "[REDACTED]" in health_rec.url
                assert health_rec.request_headers.get("authorization") == "[REDACTED]" or (
                    health_rec.request_headers.get("Authorization") == "[REDACTED]"
                )
                assert health_rec.request_headers.get("x-custom-secret") == "[REDACTED]" or (
                    health_rec.request_headers.get("X-Custom-Secret") == "[REDACTED]"
                )

                post_rec = client.history[1]
                assert post_rec.request_body["password"] == "[REDACTED]"
                assert post_rec.response_body["api_key"] == "[REDACTED]"

                gql_rec = client.history[-1]
                assert gql_rec.graphql_operation == "GetViewer"

                # Detach observer stops further notifications
                client.detach_observer(on_network=observed.append)
                await client.get("/health")
                assert len(observed) == 8
                assert len(client.history) == 9

            # Shutdown ran on __aexit__
            assert lifecycle["shutdown_count"] == 1
            assert lifecycle["ready"] is False

        asyncio.run(_run())

    def test_lazy_lifespan_startup_and_aclose(self) -> None:
        app, lifecycle = _build_starlette_app()

        async def _run() -> None:
            client = AsyncReinwrightAPIClient.from_asgi(app)
            assert lifecycle["startup_count"] == 0
            resp = await client.get("/health")
            assert resp.status_code == 200
            assert resp.json()["ready"] is True
            assert lifecycle["startup_count"] == 1
            await client.aclose()
            assert lifecycle["shutdown_count"] == 1
            assert client.closed is True
            # Idempotent aclose
            await client.aclose()
            assert lifecycle["shutdown_count"] == 1

        asyncio.run(_run())

    def test_non_lifespan_asgi_app_and_startup_error_propagation(self) -> None:
        async def raw_http_only_asgi(scope: dict[str, Any], receive: Any, send: Any) -> None:
            if scope["type"] != "http":
                raise RuntimeError("Lifespan unsupported")
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send({"type": "http.response.body", "body": b'{"ok": true}'})

        async def failing_lifespan_asgi(scope: dict[str, Any], receive: Any, send: Any) -> None:
            if scope["type"] == "lifespan":
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.failed", "message": "db init boom"})
                return
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        async def _run() -> None:
            async with AsyncReinwrightAPIClient(asgi_app=raw_http_only_asgi) as client:
                resp = await client.get("/ping")
                assert resp.status_code == 200
                assert resp.json() == {"ok": True}

            with pytest.raises(RuntimeError, match="db init boom"):
                async with AsyncReinwrightAPIClient(asgi_app=failing_lifespan_asgi):
                    pass

        asyncio.run(_run())

    def test_streaming_chunks_and_sse_parsing(self) -> None:
        app, _ = _build_starlette_app()
        async_events_seen: list[NetworkRecord] = []

        async def _async_observer(rec: NetworkRecord) -> None:
            await asyncio.sleep(0)
            async_events_seen.append(rec)

        async def _run() -> None:
            async with AsyncReinwrightAPIClient(
                asgi_app=app,
                headers={"Authorization": "Bearer sk-streamsecret99999999999999"},
            ) as client:
                client.attach_observer(on_network=_async_observer)

                # Chunked streaming response
                received_chunks: list[bytes] = []
                async with client.stream("GET", "/chunks") as stream_resp:
                    assert isinstance(stream_resp, AsyncStreamingResponse)
                    assert stream_resp.status_code == 200
                    async for chunk in stream_resp.aiter_bytes():
                        received_chunks.append(chunk)
                assert b"".join(received_chunks) == b"chunk-1\nchunk-2\nchunk-3\n"
                assert stream_resp.record is not None
                assert stream_resp.record.status == 200
                assert stream_resp.record.duration_ms >= 0.0
                auth_val = stream_resp.record.request_headers.get(
                    "authorization"
                ) or stream_resp.record.request_headers.get("Authorization")
                assert auth_val == "[REDACTED]"

                # Multi-event SSE stream
                sse_events: list[SSEEvent] = []
                async for ev in client.stream_sse("/events"):
                    sse_events.append(ev)

                assert len(sse_events) == 3
                assert sse_events[0] == SSEEvent(
                    event="progress",
                    data='{"step": 1}',
                    id="1",
                    retry=2500,
                )
                assert sse_events[0].json() == {"step": 1}
                assert sse_events[1] == SSEEvent(
                    event="message",
                    data="line-a\nline-b",
                    id="2",
                    retry=None,
                )
                assert sse_events[2] == SSEEvent(
                    event="done",
                    data='{"ok": true}',
                    id="2",
                    retry=None,
                )
                assert sse_events[2].json() == {"ok": True}

                assert len(client.history) == 2
                assert client.history[1].resource_type == "eventsource"
                assert len(async_events_seen) == 2

        asyncio.run(_run())

    def test_mock_transport_error_recording(self) -> None:
        def _handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/boom":
                raise httpx.ConnectError("connection refused", request=request)
            return httpx.Response(500, json={"error": "oops"}, request=request)

        async def _run() -> None:
            transport = httpx.MockTransport(_handler)
            async with AsyncReinwrightAPIClient(
                base_url="https://api.example.com",
                transport=transport,
            ) as client:
                resp = await client.get("/status")
                assert resp.status_code == 500

                with pytest.raises(httpx.ConnectError):
                    await client.get("/boom")

                assert len(client.history) == 2
                assert client.history[1].failed is True
                assert "connection refused" in (client.history[1].failure_text or "")

        asyncio.run(_run())

    def test_asgi_lifespan_propagates_startup_crash_and_shutdown_errors(self) -> None:
        async def startup_crash_after_receive(
            scope: dict[str, Any], receive: Any, send: Any
        ) -> None:
            if scope["type"] == "lifespan":
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    raise ValueError("database pool init exploded")
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        async def shutdown_failed_event(scope: dict[str, Any], receive: Any, send: Any) -> None:
            if scope["type"] == "lifespan":
                while True:
                    msg = await receive()
                    if msg["type"] == "lifespan.startup":
                        await send({"type": "lifespan.startup.complete"})
                    elif msg["type"] == "lifespan.shutdown":
                        await send(
                            {"type": "lifespan.shutdown.failed", "message": "flush failed"}
                        )
                        return

        async def shutdown_crash_exception(
            scope: dict[str, Any], receive: Any, send: Any
        ) -> None:
            if scope["type"] == "lifespan":
                while True:
                    msg = await receive()
                    if msg["type"] == "lifespan.startup":
                        await send({"type": "lifespan.startup.complete"})
                    elif msg["type"] == "lifespan.shutdown":
                        raise RuntimeError("shutdown crash boom")

        async def _run() -> None:
            with pytest.raises(ValueError, match="database pool init exploded"):
                async with AsyncReinwrightAPIClient(asgi_app=startup_crash_after_receive):
                    pass

            with pytest.raises(RuntimeError, match="flush failed"):
                async with AsyncReinwrightAPIClient(asgi_app=shutdown_failed_event):
                    pass

            with pytest.raises(RuntimeError, match="shutdown crash boom"):
                async with AsyncReinwrightAPIClient(asgi_app=shutdown_crash_exception):
                    pass

        asyncio.run(_run())

    def test_stream_sse_early_break_closes_stream_and_records_network_in_finally(self) -> None:
        app, _ = _build_starlette_app()

        async def _run() -> None:
            async with AsyncReinwrightAPIClient(asgi_app=app) as client:
                sse_gen = client.stream_sse("/events")
                first: SSEEvent | None = None
                try:
                    async for ev in sse_gen:
                        first = ev
                        break
                finally:
                    await sse_gen.aclose()
                assert first is not None and first.event == "progress"
                assert len(client.history) == 1
                assert client.history[0].resource_type == "eventsource"
                assert client.history[0].status == 200

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. AsyncPlaywrightZeroTrustBridge & AsyncAssertionHarness tests
# ---------------------------------------------------------------------------


class TestAsyncPlaywrightBridgeAndHarness:
    def test_bridge_captures_events_redacts_secrets_and_never_closes_page(self) -> None:
        async def _run() -> None:
            page = _FakeAsyncPage()
            harness = AssertionHarness(test_name="test_async_bridge_sync_harness")

            async with AsyncPlaywrightZeroTrustBridge(page, harness) as bridge:
                assert bridge.attached is True
                assert bridge.page is page
                assert bridge.harness is harness

                # Idempotent attach
                bridge.attach()
                attach_async_playwright_page(page, harness)

                page.emit_console_log("benign info message")
                page.emit_response(
                    "https://app.example.com/api/orders?api_key=secret-key-999",
                    status=502,
                    method="POST",
                    req_headers={"Authorization": "Bearer sk-bridge1234567890123456"},
                    body='{"error": "bad gateway", "token": "tok-leak"}',
                )
                page.emit_request_failed("https://app.example.com/api/timeout")
                page.emit_console_error("Failed with token=sk-console1234567890123456")
                page.emit_page_error("Uncaught TypeError: boom")

            # Exiting context manager drains tasks and detaches without closing page
            assert bridge.attached is False
            assert page.closed is False
            assert page.context.closed is False
            assert all(len(handlers) == 0 for handlers in page.listeners.values())

            # Events after detach are ignored
            before = len(harness.console_errors)
            page.emit_console_error("after detach ignored")
            assert len(harness.console_errors) == before

            # Verify redaction & captured artifacts
            assert len(harness.network_records) == 2
            rec_502 = harness.network_records[0]
            assert "secret-key-999" not in rec_502.url
            assert rec_502.request_headers["authorization"] == "[REDACTED]"
            assert rec_502.response_body["token"] == "[REDACTED]"
            assert "sk-console1234567890123456" not in harness.console_errors[0]

            with pytest.raises(InvariantViolationError) as exc_info:
                harness.verify()
            rules = {v.rule for v in exc_info.value.violations}
            assert {"no_5xx", "no_console_errors", "no_page_errors"}.issubset(rules)

        asyncio.run(_run())

    def test_attach_async_playwright_page_does_not_duplicate_attached_async_driver_listeners(
        self,
    ) -> None:
        from reinwright.core.async_driver import AsyncPlaywrightDriver

        async def _run() -> None:
            page = _FakeAsyncPage()
            other_page = _FakeAsyncPage()
            driver = AsyncPlaywrightDriver(page, include_screenshots=False, annotate_som=False)
            ah = AsyncAssertionHarness(test_name="test_no_duplicate_async_listeners")
            ah.attach_async_driver(driver)

            async with attach_async_playwright_page(
                page,
                ah,
                invariants={
                    "no_5xx": False,
                    "no_console_errors": False,
                    "no_page_errors": False,
                    "max_failed_requests": 1,
                },
            ) as bridge:
                assert bridge.attached is True
                # Only the driver's single listener set should be registered on `page`
                assert all(len(handlers) == 1 for handlers in page.listeners.values())

                page.emit_response("https://app.example.com/api/items", status=200)
                page.emit_request_failed("https://app.example.com/api/boom")
                page.emit_console_error("single console error")
                page.emit_page_error("single page error")
                await ah.averify()

            # Driver remains attached after exiting the delegating bridge context
            assert all(len(handlers) == 1 for handlers in page.listeners.values())
            assert len(ah.network_records) == 2
            assert len(ah.console_errors) == 1
            assert len(ah.page_errors) == 1

            # A different page (e.g. popup tab) still attaches its own real bridge listeners
            async with attach_async_playwright_page(other_page, ah) as popup_bridge:
                assert popup_bridge.attached is True
                assert all(len(handlers) == 1 for handlers in other_page.listeners.values())
            assert all(len(handlers) == 0 for handlers in other_page.listeners.values())

        asyncio.run(_run())

    def test_async_harness_dom_assertions_polling_and_wait_until(self) -> None:
        async def _run() -> None:
            page = _FakeAsyncPage(
                url="https://app.example.com/loading",
                title="Loading...",
                body_text="Please wait",
                visible_selectors=set(),
                cookies=[],
                local_storage={},
            )

            async def _mutate_page_later() -> None:
                await asyncio.sleep(0.06)
                page.url = "https://app.example.com/dashboard?tab=overview"
                page._title = "Reinwright Async Dashboard"
                page._body_text = "Welcome back, Ada!"
                page.visible_selectors.add("#dashboard-root")
                page.context._cookies.append({"name": "session_id", "value": "abc-123"})
                page._local_storage["theme"] = "dark"

            async with AsyncAssertionHarness(test_name="test_async_dom") as harness:
                bridge = harness.attach_async_page(page)
                assert bridge.attached is True

                mutator = asyncio.create_task(_mutate_page_later())
                try:
                    await harness.expect_url("/dashboard", contains=True, timeout_s=1.0)
                    await harness.expect_url(
                        "https://app.example.com/dashboard?tab=overview",
                        exact=True,
                        timeout_s=0.2,
                    )
                    await harness.expect_title("Async Dashboard", contains=True, timeout_s=0.2)
                    await harness.expect_title("Reinwright Async Dashboard", exact=True, timeout_s=0.2)
                    await harness.expect_text("Welcome back, Ada!", timeout_s=0.2)
                    await harness.expect_selector_visible("#dashboard-root", timeout_s=0.2)
                    await harness.expect_cookie("session_id", value="abc-123", timeout_s=0.2)
                    await harness.expect_local_storage("theme", value="dark", timeout_s=0.2)

                    # wait_until with sync and async predicates
                    counter = {"n": 0}

                    def _sync_pred() -> bool:
                        counter["n"] += 1
                        return counter["n"] >= 2

                    assert await harness.wait_until(_sync_pred, timeout_s=0.5, interval_s=0.01)

                    async def _async_pred() -> str:
                        await asyncio.sleep(0.01)
                        return "ready-token"

                    assert (
                        await harness.wait_until(_async_pred, timeout_s=0.5, interval_s=0.01)
                        == "ready-token"
                    )

                    with pytest.raises(TimeoutError, match="never ready"):
                        await harness.wait_until(
                            lambda: False,
                            timeout_s=0.05,
                            interval_s=0.01,
                            description="never ready",
                        )

                    # Clean invariants pass
                    harness.expect_no_5xx()
                    harness.expect_no_console_errors()
                    harness.expect_no_page_errors()
                finally:
                    await mutator

                assert harness.evidence.status.value == "passed"
                assert harness.sync_harness.test_name == "test_async_dom"

            assert page.closed is False
            assert all(len(h) == 0 for h in page.listeners.values())

        asyncio.run(_run())

    def test_async_harness_with_starlette_asgi_client_and_violations(self) -> None:
        app, _ = _build_starlette_app()

        class _HealthModel(BaseModel):
            status: str
            ready: bool

        async def _run() -> None:
            # Clean flow with attach_async_api + assert_api + assert_network_called
            async with (
                AsyncReinwrightAPIClient(asgi_app=app) as client,
                AsyncAssertionHarness(test_name="test_async_api_ok") as harness,
            ):
                harness.attach_async_api(client)
                resp = await client.get("/health")
                harness.expect_api(
                    resp,
                    status=200,
                    schema=_HealthModel,
                    json_path={"status": "ok", "ready": True},
                    headers={"X-Service": "reinwright-async-test"},
                    max_latency_ms=5000.0,
                )
                harness.expect_network_called("/health", method="GET", status=200, min_calls=1)
                harness.expect_no_5xx()
                report = harness.finalize()
                assert report.passed is True

            # 5xx response fails automatically on __aexit__ (afinalize)
            with pytest.raises(InvariantViolationError) as exc_info:
                async with (
                    AsyncReinwrightAPIClient(asgi_app=app) as client,
                    AsyncAssertionHarness(test_name="test_async_api_5xx") as harness,
                ):
                    harness.attach_async_api(client)
                    await client.get("/fail")
            assert any(v.rule == "no_5xx" for v in exc_info.value.violations)

            # expect_network_called failure raises NetworkContractError
            harness_missing = AsyncAssertionHarness(test_name="test_missing_call")
            with pytest.raises(NetworkContractError):
                harness_missing.expect_network_called("/never-called")

            # Failing DOM assertion raises ZeroTrustViolationError when fail_fast=True
            page = _FakeAsyncPage(url="https://app.example.com/wrong")
            harness_dom = AsyncAssertionHarness(test_name="test_dom_fail")
            harness_dom.attach_async_page(page)
            with pytest.raises(ZeroTrustViolationError):
                await harness_dom.expect_url(
                    "https://app.example.com/expected", exact=True, fail_fast=True
                )
            harness_dom._detach_sync()

        asyncio.run(_run())

    def test_async_harness_enforces_page_invariants_redaction_assert_api_and_expected_5xx(
        self,
    ) -> None:
        app, _ = _build_starlette_app()

        async def _run() -> None:
            # 1. https_only, secure_cookies, no_secret_leaks (localStorage + sessionStorage), no_a11y_violations
            bad_page = _FakeAsyncPage(
                url="http://insecure.example.com/login",
                cookies=[
                    {
                        "name": "session_id",
                        "value": "raw-cookie-secret-999",
                        "secure": False,
                        "httpOnly": False,
                    }
                ],
                local_storage={"api_token": "sk-proj-1234567890abcdef1234567890"},
                session_storage={"session_secret": "AKIAIOSFODNN7EXAMPLE"},
                axe_violations=[
                    {
                        "id": "img-alt",
                        "impact": "critical",
                        "description": "Images must have alternate text",
                        "nodes": [{"target": ["img.hero"]}],
                    }
                ],
            )
            harness_sec = AsyncAssertionHarness(test_name="async_invariants_active")
            harness_sec.attach_async_page(bad_page)
            harness_sec.invariants(
                https_only=True,
                secure_cookies=True,
                no_secret_leaks=True,
                no_a11y_violations=True,
            )
            report = await harness_sec.aevaluate()
            assert report.passed is False
            rules = {v.rule for v in report.invariant_violations}
            assert {"https_only", "secure_cookies", "no_secret_leaks", "no_a11y_violations"}.issubset(
                rules
            )
            secret_viol = next(v for v in report.invariant_violations if v.rule == "no_secret_leaks")
            locations = {item["location"] for item in secret_viol.details["findings"]}
            assert any(loc.startswith("localStorage:") for loc in locations)
            assert any(loc.startswith("sessionStorage:") for loc in locations)
            harness_sec._detach_sync()

            # 2. Secret redaction in cookie / localStorage / sessionStorage violation messages
            red_page = _FakeAsyncPage(
                cookies=[{"name": "session_id", "value": "super-secret-cookie-val"}],
                local_storage={"api_key": "sk-live-secret9999999999999999"},
                session_storage={"auth_token": "ghp_1234567890abcdefghij123456"},
            )
            h_red = AsyncAssertionHarness(test_name="async_storage_redaction")
            h_red.attach_async_page(red_page)
            with pytest.raises(ZeroTrustViolationError) as cookie_exc:
                await h_red.expect_cookie(
                    "session_id", value="wrong-cookie-secret", fail_fast=True
                )
            assert "super-secret-cookie-val" not in str(cookie_exc.value)
            assert "wrong-cookie-secret" not in str(cookie_exc.value)

            with pytest.raises(ZeroTrustViolationError) as ls_exc:
                await h_red.expect_local_storage(
                    "api_key", value="sk-live-expected00000000000000", fail_fast=True
                )
            assert "sk-live-secret9999999999999999" not in str(ls_exc.value)
            assert "sk-live-expected00000000000000" not in str(ls_exc.value)

            with pytest.raises(ZeroTrustViolationError) as ss_exc:
                await h_red.expect_session_storage(
                    "auth_token", value="ghp_expected00000000000000000", fail_fast=True
                )
            assert "ghp_1234567890abcdefghij123456" not in str(ss_exc.value)
            assert "ghp_expected00000000000000000" not in str(ss_exc.value)
            h_red._detach_sync()

            # 3. expect_api records assertions even when client is NOT attached (non-None _on_assertion)
            async with AsyncReinwrightAPIClient(asgi_app=app) as client:
                resp = await client.get("/health")
                h_unattached = AsyncAssertionHarness(test_name="assert_api_unattached")
                assert getattr(resp, "_on_assertion", None) is not None
                h_unattached.expect_api(resp, status=200, json_path=("status", "ok"))
                assert len(h_unattached.assertions) == 2

                # And does not double-record when client IS attached
                h_attached = AsyncAssertionHarness(test_name="assert_api_attached")
                h_attached.attach_async_api(client)
                resp2 = await client.get("/health")
                h_attached.expect_api(resp2, status=200)
                assert len(h_attached.assertions) == 1
                h_attached._detach_sync()

            # 4. expect_no_5xx respects _is_expected_error_status
            h_5xx = AsyncAssertionHarness(test_name="expected_5xx")
            h_5xx.expect_network("/fail", status=503)
            h_5xx.record_network(
                NetworkRecord(method="GET", url="http://testserver/fail", status=503)
            )
            res_5xx = h_5xx.expect_no_5xx()
            assert res_5xx.passed is True

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Zero-config drop-in `pytest --reinwright-zero-trust` & async fixtures
# ---------------------------------------------------------------------------


class TestZeroConfigDropInPlugin:
    def _write_dropin_suite(self, pytester: pytest.Pytester) -> None:
        pytester.makeconftest(
            """
            from types import SimpleNamespace
            import pytest

            class FakeSyncPage:
                def __init__(self):
                    self.url = "https://shop.example.com/cart"
                    self.listeners = {}
                    self.closed = False
                    self.viewport_size = {"width": 1280, "height": 720}
                    self.context = SimpleNamespace(closed=False, cookies=lambda: [])

                def on(self, event, fn):
                    self.listeners.setdefault(event, []).append(fn)

                def remove_listener(self, event, fn):
                    if event in self.listeners and fn in self.listeners[event]:
                        self.listeners[event].remove(fn)

                def emit(self, event, payload):
                    for fn in list(self.listeners.get(event, ())):
                        fn(payload)

                def goto(self, url):
                    self.url = url

                def title(self):
                    return "Shop Cart"

                def evaluate(self, script, arg=None):
                    return {} if "localStorage" in script else "Cart Page"

                def close(self):
                    self.closed = True

                def trigger_response(self, url, status=200, headers=None):
                    req = SimpleNamespace(
                        method="POST",
                        url=url,
                        resource_type="fetch",
                        headers={"authorization": "Bearer sk-dropinsecret1234567890123456"},
                        post_data=None,
                    )
                    resp = SimpleNamespace(
                        request=req,
                        url=url,
                        status=status,
                        headers=headers or {"content-type": "application/json"},
                        text=lambda: '{"ok": false}',
                    )
                    self.emit("request", req)
                    self.emit("response", resp)

                def trigger_console_error(self, msg):
                    self.emit("console", SimpleNamespace(type="error", text=msg))

                def trigger_page_error(self, msg):
                    self.emit("pageerror", RuntimeError(msg))

            @pytest.fixture
            def page():
                p = FakeSyncPage()
                yield p
                # Assert Reinwright NEVER closed user's page and detached listeners cleanly
                assert p.closed is False
                assert all(len(v) == 0 for v in p.listeners.values())
            """
        )

        # Completely UNMODIFIED standard Playwright-style tests (no Reinwright imports!)
        pytester.makepyfile(
            test_existing_suite="""
            def test_clean_checkout(page):
                page.goto("https://shop.example.com/checkout")
                page.trigger_response("https://shop.example.com/api/checkout", status=200)
                assert page.url.endswith("/checkout")

            def test_silent_500_bug(page):
                page.goto("https://shop.example.com/checkout")
                page.trigger_response(
                    "https://shop.example.com/api/charge?api_key=secret-charge-key",
                    status=500,
                )
                assert True

            def test_silent_console_error_bug(page):
                page.goto("https://shop.example.com/checkout")
                page.trigger_console_error(
                    "TypeError: failed auth Bearer sk-leakedtoken9876543210987654"
                )
                assert True

            def test_silent_page_error_bug(page):
                page.goto("https://shop.example.com/checkout")
                page.trigger_page_error("ReferenceError: checkoutTotal is not defined")
                assert True
            """
        )

    def test_without_zero_trust_flag_existing_behavior_unchanged(
        self, pytester: pytest.Pytester
    ) -> None:
        self._write_dropin_suite(pytester)
        result = pytester.runpytest()
        result.assert_outcomes(passed=4)

    def test_zero_trust_cli_flag_catches_bugs_redacts_and_writes_html_and_sarif(
        self, pytester: pytest.Pytester
    ) -> None:
        self._write_dropin_suite(pytester)
        html_out = pytester.path / "out" / "zero-trust.html"
        sarif_out = pytester.path / "out" / "zero-trust.sarif"

        result = pytester.runpytest(
            "--reinwright-zero-trust",
            f"--reinwright-report={html_out}",
            f"--reinwright-sarif={sarif_out}",
        )
        result.assert_outcomes(passed=1, failed=3)

        # Output diagnostics must redact secrets
        stdout = result.stdout.str()
        assert "sk-leakedtoken9876543210987654" not in stdout
        assert "secret-charge-key" not in stdout

        # HTML, evidence.json, and SARIF are generated automatically
        assert html_out.exists()
        assert sarif_out.exists()
        evidence_path = html_out.parent / "evidence.json"
        assert evidence_path.exists()

        evidences = json.loads(evidence_path.read_text(encoding="utf-8"))
        assert len(evidences) == 4
        by_name = {ev["test_name"].split("::")[-1]: ev for ev in evidences}
        assert by_name["test_clean_checkout"]["status"] == "passed"
        assert by_name["test_silent_500_bug"]["status"] == "failed"
        assert by_name["test_silent_console_error_bug"]["status"] == "failed"
        assert by_name["test_silent_page_error_bug"]["status"] == "failed"
        assert by_name["test_clean_checkout"]["metadata"]["mode"] == "drop-in-zero-trust"
        assert by_name["test_clean_checkout"]["metadata"]["provider"] == "none"

        # Verify secrets are redacted in persisted evidence, HTML, and SARIF
        for artifact_path in (evidence_path, html_out, sarif_out):
            raw_text = artifact_path.read_text(encoding="utf-8")
            assert "sk-leakedtoken9876543210987654" not in raw_text
            assert "sk-dropinsecret1234567890123456" not in raw_text

        sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
        assert sarif_doc["version"] == "2.1.0"
        assert len(sarif_doc["runs"]) == 1

    def test_zero_trust_env_var_and_async_page_detection(
        self,
        pytester: pytest.Pytester,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_ZERO_TRUST", "1")
        pytester.makeconftest(
            """
            from types import SimpleNamespace
            import pytest

            class FakeAsyncPageFixture:
                def __init__(self):
                    self.url = "https://async.example.com/"
                    self.listeners = {}
                    self.closed = False

                def on(self, event, fn):
                    self.listeners.setdefault(event, []).append(fn)

                def remove_listener(self, event, fn):
                    if event in self.listeners and fn in self.listeners[event]:
                        self.listeners[event].remove(fn)

                async def goto(self, url):
                    self.url = url

                async def evaluate(self, script):
                    return ""

                async def close(self):
                    self.closed = True

                def emit_500(self):
                    req = SimpleNamespace(
                        method="GET",
                        url="https://async.example.com/api/boom",
                        resource_type="fetch",
                        headers={},
                        post_data=None,
                    )
                    resp = SimpleNamespace(
                        request=req,
                        url="https://async.example.com/api/boom",
                        status=500,
                        headers={"content-type": "application/json"},
                    )
                    for fn in list(self.listeners.get("response", ())):
                        fn(resp)

            @pytest.fixture
            def page():
                p = FakeAsyncPageFixture()
                yield p
                assert p.closed is False
                assert all(len(v) == 0 for v in p.listeners.values())
            """
        )
        pytester.makepyfile(
            test_async_dropin="""
            import asyncio

            def test_async_page_clean(page):
                asyncio.run(page.goto("https://async.example.com/ok"))

            def test_async_page_500(page):
                asyncio.run(page.goto("https://async.example.com/err"))
                page.emit_500()
            """
        )
        report_dir = pytester.path / "async-env-report"
        result = pytester.runpytest(f"--reinwright-report-dir={report_dir}")
        result.assert_outcomes(passed=1, failed=1)
        assert (report_dir / "report.html").exists()

    def test_async_harness_and_async_api_client_fixtures_work_without_pytest_asyncio(
        self, pytester: pytest.Pytester
    ) -> None:
        pytest.importorskip("starlette", reason="optional starlette dependency not installed")
        pytester.makeconftest(
            """
            import pytest
            from starlette.applications import Starlette
            from starlette.responses import JSONResponse
            from starlette.routing import Route

            async def ok(_request):
                return JSONResponse({"ok": True})

            async def fail(_request):
                return JSONResponse({"error": "boom"}, status_code=503)

            @pytest.fixture
            def reinwright_asgi_app():
                return Starlette(
                    routes=[
                        Route("/ok", ok, methods=["GET"]),
                        Route("/fail", fail, methods=["GET"]),
                    ]
                )
            """
        )
        pytester.makepyfile(
            test_async_fixtures="""
            import pytest

            @pytest.mark.asyncio
            async def test_async_fixtures_pass(async_harness, async_api_client):
                async with async_api_client as client:
                    resp = await client.get("/ok")
                    async_harness.expect_api(resp, status=200, json_path=("ok", True))
                    async_harness.expect_network_called("/ok", status=200)

            @pytest.mark.asyncio
            async def test_async_fixtures_catch_5xx(async_harness, async_api_client):
                async with async_api_client as client:
                    await client.get("/fail")
            """
        )
        report_dir = pytester.path / "fixture-report"
        result = pytester.runpytest(
            "-o",
            "asyncio_default_fixture_loop_scope=function",
            f"--reinwright-report-dir={report_dir}",
        )
        result.assert_outcomes(passed=1, failed=1)
        assert (report_dir / "evidence.json").exists()
        assert (report_dir / "report.html").exists()

    def test_zero_trust_async_playwright_preserves_redacted_response_body(
        self, pytester: pytest.Pytester
    ) -> None:
        pytester.makeconftest(
            """
            import asyncio
            from types import SimpleNamespace
            import pytest

            class AsyncBodyPage:
                def __init__(self):
                    self.url = "https://async.example.com/checkout"
                    self.listeners = {}
                    self.closed = False
                    self.viewport_size = {"width": 1280, "height": 720}

                def on(self, event, fn):
                    self.listeners.setdefault(event, []).append(fn)

                def remove_listener(self, event, fn):
                    if event in self.listeners and fn in self.listeners[event]:
                        self.listeners[event].remove(fn)

                async def goto(self, url):
                    self.url = url

                async def evaluate(self, script):
                    return {}

                async def close(self):
                    self.closed = True

                async def emit_async_json_response(self):
                    req = SimpleNamespace(
                        method="POST",
                        url="https://async.example.com/api/orders",
                        resource_type="fetch",
                        headers={},
                        post_data=None,
                    )

                    async def _text():
                        await asyncio.sleep(0.01)
                        return '{"order_id": "ord-42", "api_key": "sk-live-secret9999999999999999"}'

                    resp = SimpleNamespace(
                        request=req,
                        url="https://async.example.com/api/orders",
                        status=200,
                        headers={"content-type": "application/json"},
                        text=_text,
                    )
                    for fn in list(self.listeners.get("request", ())):
                        fn(req)
                    for fn in list(self.listeners.get("response", ())):
                        fn(resp)
                    await asyncio.sleep(0.05)

            @pytest.fixture
            def page():
                p = AsyncBodyPage()
                yield p
                assert p.closed is False
            """
        )
        pytester.makepyfile(
            test_zt_async_body="""
            import asyncio

            def test_async_response_body_preserved(page):
                asyncio.run(page.emit_async_json_response())
            """
        )
        report_dir = pytester.path / "zt-async-body"
        result = pytester.runpytest(
            "--reinwright-zero-trust",
            f"--reinwright-report-dir={report_dir}",
        )
        result.assert_outcomes(passed=1)
        evidence_path = report_dir / "evidence.json"
        assert evidence_path.exists()
        evidences = json.loads(evidence_path.read_text(encoding="utf-8"))
        assert len(evidences) == 1
        net = evidences[0]["network"]
        assert len(net) == 1
        assert net[0]["response_body"] == {"order_id": "ord-42", "api_key": "[REDACTED]"}
        assert "sk-live-secret9999999999999999" not in evidence_path.read_text(encoding="utf-8")

    def test_harness_before_page_teardown_avoids_target_closed_error_and_async_client_no_new_loop(
        self, pytester: pytest.Pytester
    ) -> None:
        pytester.makeconftest(
            """
            import pytest

            class StrictClosedPage:
                def __init__(self):
                    self.url = "https://app.example.com/items"
                    self.listeners = {}
                    self.closed = False
                    self.viewport_size = {"width": 1280, "height": 720}
                    self.context = self

                def on(self, event, fn):
                    self.listeners.setdefault(event, []).append(fn)

                def remove_listener(self, event, fn):
                    if event in self.listeners and fn in self.listeners[event]:
                        self.listeners[event].remove(fn)

                def cookies(self):
                    if self.closed:
                        raise RuntimeError("TargetClosedError: Target page, context or browser has been closed")
                    return []

                def evaluate(self, script):
                    if self.closed:
                        raise RuntimeError("TargetClosedError: Target page, context or browser has been closed")
                    return {}

                def title(self):
                    if self.closed:
                        raise RuntimeError("TargetClosedError: Target page, context or browser has been closed")
                    return "Items"

                def close(self):
                    self.closed = True

            @pytest.fixture
            def page():
                p = StrictClosedPage()
                yield p
                p.close()
            """
        )
        pytester.makepyfile(
            test_teardown_order="""
            import asyncio
            import httpx
            import pytest

            def test_harness_before_page_no_auto_verify(harness, page):
                harness.attach(page).invariants(secure_cookies=True, no_secret_leaks=True)
                assert page.url.endswith("/items")

            def test_harness_before_page_failing_body(harness, page):
                harness.attach(page).invariants(secure_cookies=True)
                assert False, "intentional call failure"

            @pytest.mark.asyncio
            async def test_async_api_client_teardown_does_not_call_asyncio_run(
                async_api_client, monkeypatch
            ):
                # Leave client unclosed intentionally so fixture teardown handles it
                assert async_api_client.closed is False
                orig_run = asyncio.run

                def _forbid_new_loop(*args, **kwargs):
                    raise AssertionError("fixture teardown must NOT call asyncio.run()")

                monkeypatch.setattr(asyncio, "run", _forbid_new_loop)
                assert orig_run is not None
            """
        )
        report_dir = pytester.path / "teardown-order"
        result = pytester.runpytest(
            "-o",
            "asyncio_default_fixture_loop_scope=function",
            "--reinwright-no-auto-verify",
            f"--reinwright-report-dir={report_dir}",
        )
        # 2 pass, 1 expected call failure, 0 teardown errors!
        result.assert_outcomes(passed=2, failed=1, errors=0)
        assert "TargetClosedError" not in result.stdout.str()


# ---------------------------------------------------------------------------
# 4. Real headless Chromium integration tests (@pytest.mark.browser)
# ---------------------------------------------------------------------------


def _start_local_test_server() -> tuple[socketserver.TCPServer, str, threading.Thread]:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return None

        def do_GET(self) -> None:
            if self.path == "/clean":
                body = (
                    b"<!doctype html><html><head><title>Async Chromium Clean</title></head>"
                    b"<body><h1 id='hero'>Hello Async Reinwright</h1>"
                    b"<script>"
                    b"localStorage.setItem('rw_mode', 'async');"
                    b"document.cookie = 'rw_session=ok123; path=/';"
                    b"fetch('/api/ok');"
                    b"</script></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/api/ok":
                body = b'{"status": "ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/api/fail":
                body = b'{"error": "server crash"}'
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/broken":
                body = (
                    b"<!doctype html><html><head><title>Broken Page</title></head>"
                    b"<body><h1>Broken</h1>"
                    b"<script>"
                    b"console.error('async chromium console failure');"
                    b"fetch('/api/fail');"
                    b"setTimeout(() => { throw new Error('uncaught async chromium boom'); }, 10);"
                    b"</script></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    class _ReusableServer(socketserver.TCPServer):
        allow_reuse_address = True

    server = _ReusableServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}", thread


@pytest.mark.browser
class TestAsyncChromiumEndToEnd:
    def test_real_async_playwright_bridge_and_harness_in_chromium(self) -> None:
        playwright_async = pytest.importorskip("playwright.async_api")
        server, base_url, thread = _start_local_test_server()

        async def _run() -> None:
            async with playwright_async.async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                context = await browser.new_context()
                page = await context.new_page()
                try:
                    # Clean page passes all DOM & invariant assertions
                    async with AsyncAssertionHarness(test_name="chromium_clean") as harness:
                        harness.attach_async_page(page)
                        await page.goto(f"{base_url}/clean", wait_until="networkidle")
                        await harness.expect_url("/clean", contains=True)
                        await harness.expect_title("Async Chromium Clean", exact=True)
                        await harness.expect_text("Hello Async Reinwright")
                        await harness.expect_selector_visible("#hero")
                        await harness.expect_local_storage("rw_mode", value="async")
                        await harness.expect_cookie("rw_session", value="ok123")
                        harness.expect_network_called("/api/ok", status=200)
                        harness.expect_no_5xx()

                    assert page.is_closed() is False

                    # Broken page fails on 5xx, console.error, and pageerror
                    with pytest.raises(InvariantViolationError) as exc_info:
                        async with AsyncAssertionHarness(test_name="chromium_broken") as harness:
                            harness.attach_async_page(page)
                            await page.goto(f"{base_url}/broken", wait_until="networkidle")
                            await page.wait_for_timeout(150)

                    rules = {v.rule for v in exc_info.value.violations}
                    assert {"no_5xx", "no_console_errors", "no_page_errors"}.issubset(rules)
                    assert page.is_closed() is False
                finally:
                    await context.close()
                    await browser.close()

        try:
            asyncio.run(_run())
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

    def test_real_chromium_zero_trust_cli_dropin(
        self, pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pytest.importorskip("playwright.sync_api")
        pw_browsers = _resolve_playwright_browsers_path()
        if pw_browsers is not None:
            monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", pw_browsers)
        server, base_url, thread = _start_local_test_server()
        try:
            pytester.makeconftest(
                """
                import pytest
                from playwright.sync_api import sync_playwright

                @pytest.fixture
                def page():
                    with sync_playwright() as p:
                        browser = p.chromium.launch(headless=True)
                        context = browser.new_context()
                        pg = context.new_page()
                        yield pg
                        assert pg.is_closed() is False
                        context.close()
                        browser.close()
                """
            )
            pytester.makepyfile(
                test_chromium_dropin=f"""
                def test_clean_chromium(page):
                    page.goto("{base_url}/clean", wait_until="networkidle")
                    assert page.title() == "Async Chromium Clean"

                def test_broken_chromium(page):
                    page.goto("{base_url}/broken", wait_until="networkidle")
                    page.wait_for_timeout(150)
                    assert page.title() == "Broken Page"
                """
            )
            html_out = pytester.path / "chromium-report.html"
            sarif_out = pytester.path / "chromium.sarif"
            result = pytester.runpytest(
                "--reinwright-zero-trust",
                f"--reinwright-report={html_out}",
                f"--reinwright-sarif={sarif_out}",
            )
            result.assert_outcomes(passed=1, failed=1)
            assert html_out.exists()
            assert sarif_out.exists()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)
