"""Lightweight Zero-Trust drop-in bridge for existing Playwright `Page` objects.

Attaches Reinwright's deterministic runtime observers (HTTP responses, failed
requests, `console.error`, uncaught `pageerror`, and WebSocket frames) onto any
existing Playwright `Page` — with zero LLM calls, `$0.00` token cost, and zero
browser ownership (never launches or closes the caller's page/context/browser).
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any, Literal

from reinwright.core.driver import PlaywrightDriver

if TYPE_CHECKING:
    from reinwright.harness.assertions import AssertionHarness


def _remove_callback(callbacks: list[Callable[..., Any]], target: Callable[..., Any]) -> None:
    """Remove all occurrences of *target* from *callbacks* in place."""
    callbacks[:] = [cb for cb in callbacks if cb != target]


class PlaywrightZeroTrustBridge:
    """Zero-Trust runtime observer bridge wrapping an existing Playwright `Page`.

    Wraps *page* with a lightweight :class:`PlaywrightDriver` (screenshots and
    Set-of-Mark annotations disabled) and forwards live runtime telemetry into
    *harness* without ever initializing an LLM provider or closing *page*.
    """

    def __init__(
        self,
        page: Any,
        harness: AssertionHarness,
        *,
        auto_attach: bool = True,
    ) -> None:
        if page is None:
            raise ValueError("PlaywrightZeroTrustBridge requires a non-None Playwright page.")
        if harness is None:
            raise ValueError("PlaywrightZeroTrustBridge requires a non-None AssertionHarness.")

        self._page = page
        self._harness = harness
        self._driver = PlaywrightDriver(
            page,
            include_screenshots=False,
            annotate_som=False,
            capture_action_screenshots=False,
        )
        self._attached = False
        self._detached = False

        if auto_attach:
            self.attach()

    @property
    def page(self) -> Any:
        """The wrapped Playwright `Page` (or page-like object)."""
        return self._page

    @property
    def driver(self) -> PlaywrightDriver:
        """The lightweight :class:`PlaywrightDriver` adapter bound to :attr:`page`."""
        return self._driver

    @property
    def harness(self) -> AssertionHarness:
        """The :class:`AssertionHarness` receiving observed runtime telemetry."""
        return self._harness

    @property
    def attached(self) -> bool:
        """Return ``True`` while Reinwright observers are actively attached."""
        return self._attached and not self._detached

    def attach(self) -> PlaywrightZeroTrustBridge:
        """Attach runtime observers to :attr:`page` idempotently."""
        if self._attached and not self._detached:
            self._harness._playwright_bridge = self
            return self

        self._detached = False
        self._harness.attach_driver(self._driver)
        self._harness._playwright_bridge = self
        self._attached = True
        return self

    def detach(self) -> None:
        """Remove Reinwright listeners cleanly without closing the user's page/context/browser."""
        if self._detached or not self._attached:
            self._detached = True
            return

        remove_fn = getattr(self._page, "remove_listener", None)
        if not callable(remove_fn):
            remove_fn = getattr(self._page, "off", None)

        listener_pairs = (
            ("request", self._driver._handle_request),
            ("response", self._driver._handle_response),
            ("requestfailed", self._driver._handle_request_failed),
            ("console", self._driver._handle_console),
            ("pageerror", self._driver._handle_page_error),
            ("websocket", self._driver._handle_websocket),
        )
        if callable(remove_fn):
            for event_name, handler in listener_pairs:
                with contextlib.suppress(Exception):
                    remove_fn(event_name, handler)

        _remove_callback(self._driver._network_callbacks, self._harness.record_network)
        _remove_callback(self._driver._console_callbacks, self._harness.record_console_error)
        _remove_callback(self._driver._page_error_callbacks, self._harness.record_page_error)
        _remove_callback(self._driver._ws_callbacks, self._harness.record_ws_message)

        self._driver._listeners_attached = False
        self._driver._observed_page_ids.discard(id(self._page))
        self._driver._request_start_times.clear()

        attached_ids = getattr(self._harness, "_attached_driver_ids", None)
        if isinstance(attached_ids, set):
            attached_ids.discard(id(self._driver))

        self._attached = False
        self._detached = True

    def __enter__(self) -> PlaywrightZeroTrustBridge:
        if not self._attached or self._detached:
            self.attach()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Literal[False]:
        self.detach()
        return False


def attach_playwright_page(
    page: Any,
    harness: AssertionHarness,
    *,
    invariants: Mapping[str, Any] | None = None,
    default_invariants: bool = True,
) -> PlaywrightZeroTrustBridge:
    """Attach an existing Playwright `Page` to *harness* with Zero-Trust observers.

    Args:
        page: Existing Playwright `Page` (or compatible page-like mock).
        harness: :class:`AssertionHarness` that records runtime events and enforces
            deterministic invariants, audits, and reporting.
        invariants: Optional mapping of keyword arguments forwarded to
            ``harness.invariants(**invariants)``.
        default_invariants: When ``True`` and *invariants* is not provided, ensures
            standard Zero-Trust invariants (``no_5xx``, ``no_page_errors``,
            ``no_console_errors``) remain enabled without overriding any invariants
            the caller has already customized.

    Returns:
        The active :class:`PlaywrightZeroTrustBridge` (never owns or closes *page*).
    """
    existing = getattr(harness, "_playwright_bridge", None)
    if isinstance(existing, PlaywrightZeroTrustBridge) and existing.page is page:
        bridge = existing
        if not bridge.attached:
            bridge.attach()
    else:
        bridge = PlaywrightZeroTrustBridge(page, harness, auto_attach=True)
        harness._playwright_bridge = bridge

    if invariants:
        harness.invariants(**dict(invariants))
    elif default_invariants and not getattr(harness, "_invariants_customized", False):
        harness.invariants(
            no_5xx=True,
            no_page_errors=True,
            no_console_errors=True,
        )
        if hasattr(harness, "_invariants_customized"):
            harness._invariants_customized = False

    return bridge


__all__ = [
    "PlaywrightZeroTrustBridge",
    "attach_playwright_page",
]
