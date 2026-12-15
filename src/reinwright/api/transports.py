"""In-process ASGI 3.0 and WSGI transports for synchronous ``ReinwrightAPIClient`` execution.

Provides zero-network, zero-Playwright transport adapters built strictly on
Python stdlib and ``httpx``.
"""

from __future__ import annotations

import asyncio
import contextlib
import threading
from typing import Any

import httpx


class SyncASGITransport(httpx.BaseTransport):
    """Thread-safe synchronous ``httpx.BaseTransport`` wrapping ``httpx.ASGITransport``.

    Dispatches ASGI coroutines onto a lazily started, dedicated background daemon
    ``asyncio`` event loop via ``asyncio.run_coroutine_threadsafe``. This keeps
    synchronous ``ReinwrightAPIClient`` calls safe both inside an already running
    event loop (such as ``pytest-asyncio``) and across concurrent worker threads.
    """

    def __init__(
        self,
        app: Any,
        *,
        raise_app_exceptions: bool = True,
        root_path: str = "",
        client: tuple[str, int] = ("127.0.0.1", 123),
    ) -> None:
        self._asgi_transport = httpx.ASGITransport(
            app=app,
            raise_app_exceptions=raise_app_exceptions,
            root_path=root_path,
            client=client,
        )
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._closed = False

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        with self._lock:
            if self._closed:
                raise RuntimeError("SyncASGITransport is closed.")
            if self._loop is not None and self._loop.is_running():
                return self._loop

            ready = threading.Event()
            loop_holder: list[asyncio.AbstractEventLoop] = []

            def _run_event_loop() -> None:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                loop_holder.append(loop)
                loop.call_soon(ready.set)
                try:
                    loop.run_forever()
                finally:
                    try:
                        pending = asyncio.all_tasks(loop)
                        for task in pending:
                            task.cancel()
                        if pending:
                            loop.run_until_complete(
                                asyncio.gather(*pending, return_exceptions=True)
                            )
                        loop.run_until_complete(loop.shutdown_asyncgens())
                    finally:
                        loop.close()

            thread = threading.Thread(
                target=_run_event_loop,
                name="reinwright-asgi-transport",
                daemon=True,
            )
            thread.start()
            ready.wait()

            self._loop = loop_holder[0]
            self._thread = thread
            return self._loop

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """Execute an ASGI request synchronously and return a fully buffered response."""
        loop = self._ensure_loop()

        if isinstance(request.stream, httpx.AsyncByteStream):
            async_request = request
        else:
            raw_body = request.read()
            async_request = httpx.Request(
                method=request.method,
                url=request.url,
                headers=request.headers,
                content=raw_body,
                extensions=dict(request.extensions),
            )

        async def _dispatch() -> httpx.Response:
            async_response = await self._asgi_transport.handle_async_request(async_request)
            try:
                content = await async_response.aread()
            finally:
                await async_response.aclose()
            return httpx.Response(
                status_code=async_response.status_code,
                headers=async_response.headers,
                content=content,
                request=request,
                extensions=dict(async_response.extensions),
            )

        future = asyncio.run_coroutine_threadsafe(_dispatch(), loop)
        return future.result()

    def close(self) -> None:
        """Close the wrapped ASGI transport and shut down the background event loop."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            loop = self._loop
            thread = self._thread
            self._loop = None
            self._thread = None

        if loop is not None and loop.is_running():
            with contextlib.suppress(Exception):
                close_future = asyncio.run_coroutine_threadsafe(
                    self._asgi_transport.aclose(), loop
                )
                close_future.result(timeout=5.0)
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(loop.stop)

        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5.0)

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.close()


def build_wsgi_transport(
    app: Any,
    *,
    raise_app_exceptions: bool = True,
    script_name: str = "",
    remote_addr: str = "127.0.0.1",
) -> httpx.WSGITransport:
    """Build an in-process ``httpx.WSGITransport`` for a WSGI callable."""
    return httpx.WSGITransport(
        app=app,
        raise_app_exceptions=raise_app_exceptions,
        script_name=script_name,
        remote_addr=remote_addr,
    )


__all__ = [
    "SyncASGITransport",
    "build_wsgi_transport",
]
