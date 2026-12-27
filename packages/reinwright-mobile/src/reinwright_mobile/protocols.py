"""Mobile driver structural protocol extending core ``BrowserDriver``."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from reinwright.protocols import BrowserDriver
from reinwright_mobile.types import AppLogRecord, MobilePlatform


@runtime_checkable
class MobileDriver(BrowserDriver, Protocol):
    """Contract implemented by native/hybrid mobile drivers (e.g. AppiumW3CDriver, FakeMobileDriver).

    Extends core :class:`reinwright.protocols.BrowserDriver` so any ``MobileDriver``
    can be passed directly to ``AIDriver`` and ``AssertionHarness``.
    """

    @property
    def platform(self) -> MobilePlatform:
        """Target mobile platform (``MobilePlatform.ANDROID``, ``MobilePlatform.IOS``, or ``WEB``)."""
        ...

    def launch_app(self, app_id: str | None = None) -> None:
        """Launch or activate the application identified by *app_id* (or configured default)."""
        ...

    def terminate_app(self, app_id: str | None = None) -> None:
        """Terminate the application identified by *app_id* (or configured default)."""
        ...

    def open_deep_link(self, url: str) -> None:
        """Open a mobile deep link / universal link URI."""
        ...

    def device_logs(self, *, clear: bool = False) -> list[AppLogRecord]:
        """Return captured native device/app log records, optionally clearing the buffer."""
        ...

    def switch_context(self, context_name: str) -> None:
        """Switch active Appium context (e.g. ``'NATIVE_APP'`` or ``'WEBVIEW_...'``)."""
        ...

    def contexts(self) -> list[str]:
        """Return available Appium contexts for the current session."""
        ...

    def page_source(self) -> str:
        """Return the raw XML view hierarchy (native) or HTML DOM (webview) source."""
        ...


__all__ = ["MobileDriver"]
