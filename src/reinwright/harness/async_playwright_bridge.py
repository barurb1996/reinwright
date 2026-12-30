"""Lightweight Zero-Trust drop-in bridge for ``playwright.async_api.Page`` objects.

Attaches Reinwright's deterministic runtime observers onto any existing async
Playwright ``Page`` with zero LLM calls, zero eager ``playwright`` imports, and
zero browser ownership (never launches or closes the caller's page/browser).
"""

from __future__ import annotations

import contextlib
import logging
import time
import weakref
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Literal

from reinwright.core._driver_common import (
    _consume_observed_obj,
    _mark_observed_obj,
    _pop_weak_entry,
    _record_weak_entry,
    _remove_event_listener,
    _should_capture_body,
    extract_console_error_text,
)
from reinwright.core._driver_observers import (
    _AsyncBodyTaskQueue,
    _build_observed_failed_record,
    _build_observed_response_record,
)
from reinwright.core._driver_security import MAX_RESPONSE_BODY_BYTES
from reinwright.redaction import redact_inline_secrets, redact_url
from reinwright.types import NetworkRecord

_LOGGER = logging.getLogger(__name__)


def _safe_attr(obj: Any, name: str, default: Any = None) -> Any:
    try:
        return getattr(obj, name, default)
    except Exception:
        return default


def _fallback_network_record(
    primary: Any,
    exc: Exception,
    *,
    request: Any = None,
    is_failure: bool = False,
) -> NetworkRecord:
    req = request if request is not None else _safe_attr(primary, "request")
    raw_url = str(_safe_attr(primary, "url", "") or _safe_attr(req, "url", "") or "")
    status_val: int | None = None
    if not is_failure:
        raw_status = _safe_attr(primary, "status")
        with contextlib.suppress(TypeError, ValueError):
            if raw_status is not None:
                status_val = int(raw_status)
    failure = _safe_attr(primary, "failure") if is_failure else None
    fail_text = (
        str(failure)
        if failure
        else f"bridge_{'request_failed' if is_failure else 'response'}_error: {type(exc).__name__}"
    )
    return NetworkRecord(
        method=str(_safe_attr(req, "method", "GET") or "GET").upper(),
        url=redact_url(raw_url) if raw_url else "<unknown>",
        status=status_val,
        resource_type=str(_safe_attr(req, "resource_type", "") or ""),
        failed=is_failure or status_val is None,
        failure_text=redact_inline_secrets(fail_text),
        source="browser",
    )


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
        _driver_delegate: Any | None = None,
    ) -> None:
        if page is None:
            raise ValueError(
                "AsyncPlaywrightZeroTrustBridge requires a non-None Playwright async page."
            )
        if harness is None:
            raise ValueError("AsyncPlaywrightZeroTrustBridge requires a non-None AssertionHarness.")

        self._page = page
        self._harness: Any = harness
        self._driver_delegate: Any | None = _driver_delegate
        self._max_response_body_bytes = max(1, int(max_response_body_bytes))
        self._session_start = time.perf_counter()
        self._attached = False
        self._detached = False

        self._request_start_times: weakref.WeakKeyDictionary[Any, float] = (
            weakref.WeakKeyDictionary()
        )
        self._request_start_times_fallback: dict[int, tuple[Any, float]] = {}
        self._mocked_requests: weakref.WeakSet[Any] = weakref.WeakSet()
        self._mocked_requests_fallback: dict[int, Any] = {}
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
        if (self._attached and not self._detached) or self._driver_delegate is not None:
            self._detached = False
            self._attached = True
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
        if self._detached or not self._attached or self._driver_delegate is not None:
            self._detached = True
            self._attached = False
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
            self._mocked_requests.clear()
            self._mocked_requests_fallback.clear()
        finally:
            if self._get_bridge_slot() is self:
                self._set_bridge_slot(None)
            self._attached = False
            self._detached = True

    async def adrain(self, *, timeout_s: float = 0.5) -> None:
        """Await any in-flight async response-body capture tasks with a bounded timeout."""
        if self._driver_delegate is not None:
            if callable(adrain_fn := getattr(self._driver_delegate, "adrain", None)):
                await adrain_fn(timeout_s=timeout_s)
            return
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

    def mark_request_mocked(self, request: Any) -> None:
        if request is not None:
            _mark_observed_obj(request, self._mocked_requests, self._mocked_requests_fallback)

    def _consume_mocked_request(self, request: Any) -> bool:
        return _consume_observed_obj(request, self._mocked_requests, self._mocked_requests_fallback)

    def _pop_start(self, request: Any) -> float | None:
        return _pop_weak_entry(
            request, self._request_start_times, self._request_start_times_fallback
        )

    def _skip_mocked(self, request: Any) -> bool:
        if self._consume_mocked_request(request):
            self._pop_start(request)
            return True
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
            if self._skip_mocked(request):
                return
            record, status, content_type, raw_resp_headers = _build_observed_response_record(
                response,
                request=request,
                start=self._pop_start(request),
                session_start=self._session_start,
                max_bytes=self._max_response_body_bytes,
                redact=True,
            )
        except Exception as exc:
            _LOGGER.debug(
                "AsyncPlaywrightZeroTrustBridge emitting fallback record on response error: %s",
                exc,
            )
            self._harness.record_network(_fallback_network_record(response, exc))
            return

        stored = self._harness.record_network(record)
        target = stored if isinstance(stored, NetworkRecord) else record
        if _should_capture_body(
            status, content_type, scan_secrets=_harness_scans_secrets(self._harness)
        ):
            self._body_queue.schedule_body_capture(
                response, target, content_type, raw_resp_headers, lock=self._harness_lock()
            )

    def _handle_request_failed(self, request: Any) -> None:
        try:
            if self._skip_mocked(request):
                return
            record = _build_observed_failed_record(
                request,
                start=self._pop_start(request),
                session_start=self._session_start,
                max_bytes=self._max_response_body_bytes,
                redact=True,
            )
        except Exception as exc:
            _LOGGER.debug(
                "AsyncPlaywrightZeroTrustBridge emitting fallback record on requestfailed error: %s",
                exc,
            )
            self._harness.record_network(
                _fallback_network_record(request, exc, request=request, is_failure=True)
            )
            return
        self._harness.record_network(record)

    def _handle_console(self, message: Any) -> None:
        if (raw := extract_console_error_text(message, redact=False)) is not None:
            accepts_raw = getattr(self._harness, "_accepts_raw_telemetry", False) is True
            self._harness.record_console_error(raw if accepts_raw else redact_inline_secrets(raw))

    def _handle_page_error(self, error: Any) -> None:
        raw = str(error)
        accepts_raw = getattr(self._harness, "_accepts_raw_telemetry", False) is True
        self._harness.record_page_error(raw if accepts_raw else redact_inline_secrets(raw))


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
        drv = getattr(harness, "async_driver", None) or getattr(harness, "_async_driver", None)
        drv_observes_page = (
            drv is not None
            and getattr(drv, "page", None) is page
            and getattr(drv, "_listeners_attached", True)
        )
        if drv_observes_page:
            bridge = AsyncPlaywrightZeroTrustBridge(
                page, harness, auto_attach=False, _driver_delegate=drv
            ).attach()
        else:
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
