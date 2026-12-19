"""Lightweight Zero-Trust drop-in bridge for existing Playwright `Page` objects.

Attaches Reinwright's deterministic runtime observers (HTTP responses, failed
requests, `console.error`, uncaught `pageerror`, and WebSocket frames) onto any
existing Playwright `Page` — with zero LLM calls, `$0.00` token cost, and zero
browser ownership (never launches or closes the caller's page/context/browser).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable

if TYPE_CHECKING:
    from reinwright.harness.assertions import AssertionHarness


@runtime_checkable
class BridgeDriverProtocol(Protocol):
    """Public observer-lifecycle interface expected from a bridge-managed driver."""

    @property
    def page(self) -> Any: ...

    def attach_observer(
        self,
        on_network: Callable[[Any], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
        on_ws_message: Callable[[Any], None] | None = None,
    ) -> None: ...

    def detach_observer(
        self,
        on_network: Callable[[Any], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
        on_ws_message: Callable[[Any], None] | None = None,
        *,
        remove_listeners: bool = False,
    ) -> None: ...

    def detach_listeners(self) -> None: ...


@runtime_checkable
class BridgeHarnessProtocol(Protocol):
    """Public bridge-integration interface expected from an assertion harness."""

    def attach_driver(self, driver: Any) -> None: ...

    def detach_driver(self, driver: Any) -> None: ...

    def get_playwright_bridge(self) -> Any: ...

    def set_playwright_bridge(self, bridge: Any | None) -> None: ...

    invariants: Callable[..., Any]

    def ensure_default_invariants(self, **kwargs: Any) -> None: ...


class PlaywrightZeroTrustBridge:
    """Zero-Trust runtime observer bridge wrapping an existing Playwright `Page`.

    Wraps *page* with a lightweight :class:`PlaywrightDriver` (screenshots and
    Set-of-Mark annotations disabled) and forwards live runtime telemetry into
    *harness* without ever initializing an LLM provider or closing *page*.
    """

    def __init__(
        self,
        page: Any,
        harness: AssertionHarness | BridgeHarnessProtocol,
        *,
        auto_attach: bool = True,
        driver: Any | None = None,
    ) -> None:
        if page is None:
            raise ValueError("PlaywrightZeroTrustBridge requires a non-None Playwright page.")
        if harness is None:
            raise ValueError("PlaywrightZeroTrustBridge requires a non-None AssertionHarness.")

        self._page = page
        self._harness: Any = harness
        if driver is not None:
            self._driver: Any = driver
        else:
            from reinwright.core.driver import PlaywrightDriver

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
    def driver(self) -> Any:
        """The lightweight driver adapter bound to :attr:`page`."""
        return self._driver

    @property
    def harness(self) -> Any:
        """The assertion harness receiving observed runtime telemetry."""
        return self._harness

    @property
    def attached(self) -> bool:
        """Return ``True`` while Reinwright observers are actively attached."""
        return self._attached and not self._detached

    def attach(self) -> PlaywrightZeroTrustBridge:
        """Attach runtime observers to :attr:`page` idempotently."""
        if self._attached and not self._detached:
            self._harness.set_playwright_bridge(self)
            return self

        self._detached = False
        self._harness.attach_driver(self._driver)
        self._harness.set_playwright_bridge(self)
        self._attached = True
        return self

    def detach(self) -> None:
        """Remove Reinwright listeners cleanly without closing the user's page/context/browser."""
        if self._detached or not self._attached:
            self._detached = True
            if self._harness.get_playwright_bridge() is self:
                self._harness.set_playwright_bridge(None)
            return

        try:
            self._harness.detach_driver(self._driver)
            detach_listeners = getattr(self._driver, "detach_listeners", None)
            if callable(detach_listeners):
                detach_listeners()
        finally:
            if self._harness.get_playwright_bridge() is self:
                self._harness.set_playwright_bridge(None)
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
    harness: AssertionHarness | BridgeHarnessProtocol,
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
    existing = harness.get_playwright_bridge()
    if isinstance(existing, PlaywrightZeroTrustBridge) and existing.page is page:
        bridge = existing
        if not bridge.attached:
            bridge.attach()
    else:
        if existing is not None:
            detach_fn = getattr(existing, "detach", None)
            if callable(detach_fn):
                detach_fn()
        bridge = PlaywrightZeroTrustBridge(page, harness, auto_attach=True)
        harness.set_playwright_bridge(bridge)

    if invariants:
        harness.invariants(**dict(invariants))
    elif default_invariants:
        harness.ensure_default_invariants(
            no_5xx=True,
            no_page_errors=True,
            no_console_errors=True,
        )

    return bridge


__all__ = [
    "BridgeDriverProtocol",
    "BridgeHarnessProtocol",
    "PlaywrightZeroTrustBridge",
    "attach_playwright_page",
]
