"""Lightweight native asyncio ASGI 3.0 lifespan manager for ``AsyncReinwrightAPIClient``."""

from __future__ import annotations

import asyncio
import contextlib
from typing import Any


class _ASGILifespanManager:
    """Native asyncio ASGI 3.0 lifespan startup/shutdown coordinator."""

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
        return self._active

    def _get_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    def _reset_sync(self) -> None:
        self._active = self._started = False
        self._task = self._receive_queue = self._shutdown_event = self._lock = self._loop = None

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
                {task, startup_waiter}, timeout=self._timeout_s, return_when=asyncio.FIRST_COMPLETED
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
            self._task, self._receive_queue, self._shutdown_event = (
                task,
                receive_queue,
                shutdown_complete,
            )
            return

        if task in done:
            self._active = False
            exc = task.exception() if not task.cancelled() else None
            if exc is not None and startup_received:
                raise exc
            return

        task.cancel()
        with contextlib.suppress(BaseException):
            await task
        raise TimeoutError(f"ASGI lifespan startup timed out after {self._timeout_s}s.")

    async def shutdown(self) -> None:
        """Shut down ASGI lifespan cleanly if active (idempotent), propagating errors."""
        running_loop = asyncio.get_running_loop()
        if self._loop is not None and self._loop is not running_loop:
            prev_loop, task = self._loop, self._task
            self._reset_sync()
            if task is not None and not task.done() and not prev_loop.is_closed():
                with contextlib.suppress(Exception):
                    if prev_loop.is_running():
                        prev_loop.call_soon_threadsafe(task.cancel)
                    else:
                        task.cancel()
            return
        async with self._get_lock():
            if not self._active:
                self._started = False
                return
            self._active = self._started = False
            task, receive_queue, shutdown_event = (
                self._task,
                self._receive_queue,
                self._shutdown_event,
            )
            self._task = self._receive_queue = self._shutdown_event = None
            if task is None or receive_queue is None or shutdown_event is None:
                return
            if task.done():
                exc = task.exception() if not task.cancelled() else None
                if self._shutdown_error is not None:
                    detail, self._shutdown_error = self._shutdown_error, None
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
                if shutdown_event.is_set():
                    try:
                        await asyncio.wait_for(
                            asyncio.shield(task), timeout=min(1.0, self._timeout_s)
                        )
                    except TimeoutError:
                        task.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await task
                else:
                    timed_out = True
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task

            if self._shutdown_error is not None:
                if task.done() and not task.cancelled():
                    with contextlib.suppress(BaseException):
                        task.exception()
                detail, self._shutdown_error = self._shutdown_error, None
                raise RuntimeError(
                    f"ASGI lifespan shutdown failed: {detail}"
                    if detail
                    else "ASGI lifespan shutdown failed."
                )
            if task.done() and not task.cancelled() and (exc := task.exception()) is not None:
                raise exc
            if timed_out:
                raise TimeoutError(f"ASGI lifespan shutdown timed out after {self._timeout_s}s.")
