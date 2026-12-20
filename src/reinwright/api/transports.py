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


def _extract_request_timeout(request: httpx.Request) -> float | None:
    """Extract the effective read/request timeout (in seconds) from ``request.extensions``."""
    raw = request.extensions.get("timeout")
    if raw is None:
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return max(0.0, float(raw))
    if isinstance(raw, httpx.Timeout):
        if raw.read is not None:
            return max(0.0, float(raw.read))
        return None
    if isinstance(raw, dict):
        if "read" in raw:
            read_val = raw["read"]
            if isinstance(read_val, (int, float)) and not isinstance(read_val, bool):
                return max(0.0, float(read_val))
            return None
        for key in ("timeout", "write", "connect", "pool"):
            val = raw.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                return max(0.0, float(val))
    return None


class SyncASGITransport(httpx.BaseTransport):
    """Thread-safe synchronous ``httpx.BaseTransport`` wrapping ``httpx.ASGITransport``.

    Dispatches ASGI coroutines onto a lazily started, dedicated background daemon
    ``asyncio`` event loop via ``asyncio.run_coroutine_threadsafe``. This keeps
    synchronous ``ReinwrightAPIClient`` calls safe both inside an already running
    event loop (such as ``pytest-asyncio``) and across concurrent worker threads.

    Supports optional ASGI 3.0 lifespan events (``lifespan.startup`` on enter or
    first request and ``lifespan.shutdown`` on close), gracefully skipping
    lifespan when the target ASGI callable does not implement lifespan handling.
    """

    def __init__(
        self,
        app: Any,
        *,
        raise_app_exceptions: bool = True,
        root_path: str = "",
        client: tuple[str, int] = ("127.0.0.1", 123),
        lifespan: bool = True,
        lifespan_timeout_s: float = 10.0,
    ) -> None:
        self._app = app
        self._lifespan_enabled = bool(lifespan)
        self._lifespan_timeout_s = max(0.1, float(lifespan_timeout_s))
        self._asgi_transport = httpx.ASGITransport(
            app=app,
            raise_app_exceptions=raise_app_exceptions,
            root_path=root_path,
            client=client,
        )
        self._lock = threading.Lock()
        self._startup_lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._closed = False

        # Lifespan state (all asyncio primitives live on self._loop)
        self._lifespan_started = False
        self._lifespan_active = False
        self._lifespan_task: asyncio.Task[Any] | None = None
        self._lifespan_receive_queue: asyncio.Queue[dict[str, Any]] | None = None
        self._lifespan_shutdown_event: asyncio.Event | None = None
        self._lifespan_shutdown_error: str | None = None

    def _ensure_loop_locked(self) -> asyncio.AbstractEventLoop:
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

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        with self._lock:
            return self._ensure_loop_locked()

    async def _start_lifespan_coro(self) -> None:
        self._lifespan_shutdown_error = None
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
                self._lifespan_shutdown_error = str(message.get("message", ""))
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
                timeout=self._lifespan_timeout_s,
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
                # Consume any exception stored on the task to avoid GC warnings
                with contextlib.suppress(BaseException):
                    task.exception()
            detail = startup_failed_msg[0]
            raise RuntimeError(
                f"ASGI lifespan startup failed: {detail}"
                if detail
                else "ASGI lifespan startup failed."
            )

        if startup_complete.is_set():
            self._lifespan_active = True
            self._lifespan_task = task
            self._lifespan_receive_queue = receive_queue
            self._lifespan_shutdown_event = shutdown_complete
            return

        if task in done:
            self._lifespan_active = False
            exc = task.exception() if not task.cancelled() else None
            if exc is not None and startup_received:
                # The app accepted lifespan.startup via receive() and then crashed.
                raise exc
            # Otherwise the app rejected scope["type"] == "lifespan" before receiving
            # or returned without sending any lifespan event -> lifespan unsupported.
            return

        # Startup timed out without completing or exiting
        task.cancel()
        with contextlib.suppress(BaseException):
            await task
        raise TimeoutError(
            f"ASGI lifespan startup timed out after {self._lifespan_timeout_s}s."
        )

    async def _shutdown_lifespan_coro(self) -> None:
        if not self._lifespan_active:
            return
        self._lifespan_active = False
        task = self._lifespan_task
        receive_queue = self._lifespan_receive_queue
        shutdown_event = self._lifespan_shutdown_event
        self._lifespan_task = None
        self._lifespan_receive_queue = None
        self._lifespan_shutdown_event = None

        if task is None or receive_queue is None or shutdown_event is None:
            return
        if task.done():
            exc = task.exception() if not task.cancelled() else None
            if self._lifespan_shutdown_error is not None:
                detail = self._lifespan_shutdown_error
                self._lifespan_shutdown_error = None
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
                timeout=self._lifespan_timeout_s,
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
                    timeout=min(1.0, self._lifespan_timeout_s),
                )
            except TimeoutError:
                timed_out = not shutdown_event.is_set()
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

        if self._lifespan_shutdown_error is not None:
            if task.done() and not task.cancelled():
                with contextlib.suppress(BaseException):
                    task.exception()
            detail = self._lifespan_shutdown_error
            self._lifespan_shutdown_error = None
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
            raise TimeoutError(
                f"ASGI lifespan shutdown timed out after {self._lifespan_timeout_s}s."
            )

    def _ensure_started(self) -> asyncio.AbstractEventLoop:
        with self._startup_lock:
            with self._lock:
                loop = self._ensure_loop_locked()
                should_start_lifespan = self._lifespan_enabled and not self._lifespan_started
                if should_start_lifespan:
                    self._lifespan_started = True

            if should_start_lifespan:
                future = asyncio.run_coroutine_threadsafe(self._start_lifespan_coro(), loop)
                try:
                    future.result(timeout=self._lifespan_timeout_s + 1.0)
                except Exception:
                    with self._lock:
                        self._lifespan_started = False
                    raise
            return loop

    def __enter__(self) -> SyncASGITransport:
        self._ensure_started()
        return self

    def __exit__(
        self,
        exc_type: Any = None,
        exc: Any = None,
        tb: Any = None,
    ) -> None:
        self.close()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """Execute an ASGI request synchronously and return a fully buffered response."""
        loop = self._ensure_started()
        timeout_s = _extract_request_timeout(request)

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

        async def _run_with_timeout() -> httpx.Response:
            if timeout_s is not None:
                return await asyncio.wait_for(_dispatch(), timeout=timeout_s)
            return await _dispatch()

        future = asyncio.run_coroutine_threadsafe(_run_with_timeout(), loop)
        if timeout_s is None:
            return future.result()

        try:
            return future.result(timeout=timeout_s + 0.05)
        except TimeoutError as exc:
            future.cancel()
            raise httpx.ReadTimeout(
                f"ASGI request timed out after {timeout_s}s for {request.method} {request.url}",
                request=request,
            ) from exc

    def close(self) -> None:
        """Shut down ASGI lifespan (if active), close transport, and stop the event loop."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            loop = self._loop
            thread = self._thread
            self._loop = None
            self._thread = None

        shutdown_exc: BaseException | None = None
        if loop is not None and loop.is_running():
            if self._lifespan_active:
                shutdown_future = asyncio.run_coroutine_threadsafe(
                    self._shutdown_lifespan_coro(), loop
                )
                try:
                    shutdown_future.result(timeout=self._lifespan_timeout_s + 1.0)
                except BaseException as exc:
                    shutdown_exc = exc
            with contextlib.suppress(Exception):
                close_future = asyncio.run_coroutine_threadsafe(
                    self._asgi_transport.aclose(), loop
                )
                close_future.result(timeout=5.0)
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(loop.stop)

        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5.0)

        if shutdown_exc is not None:
            raise shutdown_exc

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
