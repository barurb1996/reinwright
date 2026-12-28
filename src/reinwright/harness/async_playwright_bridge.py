"""Lightweight Zero-Trust drop-in bridge for ``playwright.async_api.Page`` objects.

Attaches Reinwright's deterministic runtime observers onto any existing async
Playwright ``Page`` with zero LLM calls, zero eager ``playwright`` imports, and
zero browser ownership (never launches or closes the caller's page/browser).
"""

from __future__ import annotations

import contextlib
import time
import weakref
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Literal

from reinwright.core._driver_common import (
    _extract_request_body,
    _pop_weak_entry,
    _record_weak_entry,
    _remove_event_listener,
    _safe_raw_headers,
    _should_capture_body,
    build_failed_network_record,
    build_response_network_record,
    extract_console_error_text,
)
from reinwright.core._driver_observers import _AsyncBodyTaskQueue
from reinwright.core._driver_security import MAX_RESPONSE_BODY_BYTES
from reinwright.redaction import redact_inline_secrets

if TYPE_CHECKING:
    from reinwright.harness.assertions import AssertionHarness
    from reinwright.harness.async_harness import AsyncAssertionHarness


def _harness_scans_secrets(harness: Any) -> bool:
    inv = getattr(harness, "invariant_config", None) or getattr(
        getattr(harness, "_sync", None), "invariant_config", None
    )
    return bool(getattr(inv, "no_secret_leaks", False))


class AsyncPlaywrightZeroTrustBridge:
    """Zero-Trust runtime observer bridge for ``playwright.async_api.Page``."""

    def __init__(
        self,
        page: Any,
        harness: AssertionHarness | AsyncAssertionHarness | Any,
        *,
        auto_attach: bool = True,
        max_response_body_bytes: int = MAX_RESPONSE_BODY_BYTES,
    ) -> None:
        if page is None:
            raise ValueError(
                "AsyncPlaywrightZeroTrustBridge requires a non-None Playwright async page."
            )
        if harness is None:
            raise ValueError("AsyncPlaywrightZeroTrustBridge requires a non-None AssertionHarness.")

        self._page = page
        self._harness: Any = harness
        self._max_response_body_bytes = max(1, int(max_response_body_bytes))
        self._session_start = time.perf_counter()
        self._attached = False
        self._detached = False

        self._request_start_times: weakref.WeakKeyDictionary[Any, float] = (
            weakref.WeakKeyDictionary()
        )
        self._request_start_times_fallback: dict[int, tuple[Any, float]] = {}
        self._body_queue = _AsyncBodyTaskQueue(self._max_response_body_bytes)
        self._pending_tasks = self._body_queue.pending_tasks
        if auto_attach:
            self.attach()

    @property
    def page(self) -> Any:
        return self._page

    @property
    def harness(self) -> Any:
        return self._harness

    @property
    def attached(self) -> bool:
        return self._attached and not self._detached

    def _get_bridge_slot(self) -> Any:
        getter = getattr(self._harness, "get_playwright_bridge", None)
        return getter() if callable(getter) else getattr(self._harness, "_playwright_bridge", None)

    def _set_bridge_slot(self, bridge: Any | None) -> None:
        if callable(setter := getattr(self._harness, "set_playwright_bridge", None)):
            setter(bridge)

    def _harness_lock(self) -> Any | None:
        lock = getattr(self._harness, "_lock", None)
        if lock is None:
            sync_h = getattr(self._harness, "sync_harness", None)
            lock = getattr(sync_h, "_lock", None)
        return lock

    def attach(self) -> AsyncPlaywrightZeroTrustBridge:
        """Attach runtime listeners to :attr:`page` idempotently."""
        if self._attached and not self._detached:
            self._set_bridge_slot(self)
            return self
        self._detached = False
        on_fn = getattr(self._page, "on", None)
        if not callable(on_fn):
            raise TypeError(
                "AsyncPlaywrightZeroTrustBridge requires a page object exposing `.on(event, handler)`."
            )
        on_fn("request", self._handle_request)
        on_fn("response", self._handle_response)
        on_fn("requestfailed", self._handle_request_failed)
        on_fn("console", self._handle_console)
        on_fn("pageerror", self._handle_page_error)
        self._attached = True
        self._set_bridge_slot(self)
        return self

    def detach(self) -> None:
        """Idempotently remove all Reinwright listeners without ever closing the user's page."""
        if self._detached or not self._attached:
            self._detached = True
            if self._get_bridge_slot() is self:
                self._set_bridge_slot(None)
            return
        try:
            page_pairs: tuple[tuple[str, Any], ...] = (
                ("request", self._handle_request),
                ("response", self._handle_response),
                ("requestfailed", self._handle_request_failed),
                ("console", self._handle_console),
                ("pageerror", self._handle_page_error),
            )
            for event_name, handler in page_pairs:
                _remove_event_listener(self._page, event_name, handler)

            self._body_queue.cancel_all()
            self._request_start_times.clear()
            self._request_start_times_fallback.clear()
        finally:
            if self._get_bridge_slot() is self:
                self._set_bridge_slot(None)
            self._attached = False
            self._detached = True

    async def adrain(self, *, timeout_s: float = 0.5) -> None:
        """Await any in-flight async response-body capture tasks with a bounded timeout."""
        await self._body_queue.adrain(timeout_s=timeout_s)

    async def aclose(self) -> None:
        """Drain pending body-read tasks and detach all listeners without closing :attr:`page`."""
        with contextlib.suppress(Exception):
            await self.adrain()
        self.detach()

    async def __aenter__(self) -> AsyncPlaywrightZeroTrustBridge:
        if not self._attached or self._detached:
            self.attach()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> Literal[False]:
        await self.aclose()
        return False

    def _handle_request(self, request: Any) -> None:
        _record_weak_entry(
            request,
            time.perf_counter(),
            self._request_start_times,
            self._request_start_times_fallback,
        )

    def _handle_response(self, response: Any) -> None:
        try:
            request = getattr(response, "request", None)
            now = time.perf_counter()
            start = _pop_weak_entry(
                request, self._request_start_times, self._request_start_times_fallback
            )
            duration_ms = (now - start) * 1000.0 if start is not None else 0.0
            started_offset_ms = max(
                0.0, ((start if start is not None else now) - self._session_start) * 1000.0
            )
            raw_url = str(getattr(response, "url", "") or getattr(request, "url", "") or "")
            status = int(getattr(response, "status", 200))
            raw_req_headers = _safe_raw_headers(request)
            raw_resp_headers = _safe_raw_headers(response)
            content_type = raw_resp_headers.get("content-type", "").lower()
            req_body = _extract_request_body(
                request, raw_req_headers, max_bytes=self._max_response_body_bytes
            )
            record = build_response_network_record(
                request=request,
                raw_url=raw_url,
                status=status,
                raw_req_headers=raw_req_headers,
                raw_resp_headers=raw_resp_headers,
                req_body=req_body,
                response_body=None,
                duration_ms=duration_ms,
                started_offset_ms=started_offset_ms,
                redact=True,
            )
        except Exception:
            return

        if _should_capture_body(
            status, content_type, scan_secrets=_harness_scans_secrets(self._harness)
        ):
            self._body_queue.schedule_body_capture(
                response, record, content_type, raw_resp_headers, lock=self._harness_lock()
            )
        self._harness.record_network(record)

    def _handle_request_failed(self, request: Any) -> None:
        try:
            now = time.perf_counter()
            start = _pop_weak_entry(
                request, self._request_start_times, self._request_start_times_fallback
            )
            duration_ms = (now - start) * 1000.0 if start is not None else 0.0
            started_offset_ms = max(
                0.0, ((start if start is not None else now) - self._session_start) * 1000.0
            )
            failure = getattr(request, "failure", None)
            raw_failure_text = str(failure) if failure else "request failed"
            raw_url = str(getattr(request, "url", "") or "")
            raw_req_headers = _safe_raw_headers(request)
            req_body = _extract_request_body(
                request, raw_req_headers, max_bytes=self._max_response_body_bytes
            )
            record = build_failed_network_record(
                request=request,
                raw_url=raw_url,
                raw_req_headers=raw_req_headers,
                req_body=req_body,
                raw_failure_text=raw_failure_text,
                duration_ms=duration_ms,
                started_offset_ms=started_offset_ms,
                redact=True,
            )
        except Exception:
            return
        self._harness.record_network(record)

    def _handle_console(self, message: Any) -> None:
        if (rendered := extract_console_error_text(message, redact=True)) is not None:
            self._harness.record_console_error(rendered)

    def _handle_page_error(self, error: Any) -> None:
        self._harness.record_page_error(redact_inline_secrets(str(error)))


def attach_async_playwright_page(
    page: Any,
    harness: AssertionHarness | AsyncAssertionHarness | Any,
    *,
    invariants: Mapping[str, Any] | None = None,
    default_invariants: bool = True,
) -> AsyncPlaywrightZeroTrustBridge:
    """Attach an existing async Playwright ``Page`` to *harness* with Zero-Trust observers."""
    getter = getattr(harness, "get_playwright_bridge", None)
    existing = getter() if callable(getter) else None
    if isinstance(existing, AsyncPlaywrightZeroTrustBridge) and existing.page is page:
        bridge = existing
        if not bridge.attached:
            bridge.attach()
    else:
        if existing is not None and callable(detach_fn := getattr(existing, "detach", None)):
            detach_fn()
        bridge = AsyncPlaywrightZeroTrustBridge(page, harness, auto_attach=True)

    if invariants:
        harness.invariants(**dict(invariants))
    elif default_invariants and callable(
        ensure_fn := getattr(harness, "ensure_default_invariants", None)
    ):
        ensure_fn(no_5xx=True, no_page_errors=True, no_console_errors=True)
    return bridge


__all__ = [
    "AsyncPlaywrightZeroTrustBridge",
    "attach_async_playwright_page",
]
