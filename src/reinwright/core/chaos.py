"""Deterministic network chaos & resilience simulator for Reinwright.

Provides seeded, reproducible Playwright route fault injection and optional
Chromium CDP network throttling without modifying production application code.
"""

from __future__ import annotations

import contextlib
import json
import logging
import random
import re
import time
from collections.abc import Callable
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

_LOGGER = logging.getLogger(__name__)

MAX_CHAOS_DELAY_MS: int = 30_000

ChaosProfile = Literal["slow_3g", "offline", "flaky_503", "jitter"]


class ChaosConfig(BaseModel):
    """Configuration for deterministic network fault injection and throttling."""

    model_config = ConfigDict(extra="forbid")

    profile: ChaosProfile
    url_pattern: str = "**/*"
    seed: int = 42
    failure_rate: float = Field(default=0.5, ge=0.0, le=1.0)
    status_code: int = Field(default=503, ge=400, le=599)
    min_ms: int = Field(default=100, ge=0)
    max_ms: int = Field(default=600, ge=0)
    latency_ms: int = Field(default=400, ge=0)
    download_kbps: float = Field(default=400.0, gt=0)
    upload_kbps: float = Field(default=150.0, gt=0)

    @model_validator(mode="after")
    def _validate_jitter_bounds(self) -> ChaosConfig:
        if self.max_ms < self.min_ms:
            raise ValueError(
                f"max_ms ({self.max_ms}) must be greater than or equal to min_ms ({self.min_ms})"
            )
        return self


def _compile_route_pattern(url_pattern: str) -> str | re.Pattern[str]:
    """Convert substring/regex/glob URL pattern into a Playwright `page.route` matcher."""
    if url_pattern.startswith("regex:"):
        return re.compile(url_pattern[6:])
    if any(ch in url_pattern for ch in ("*", "?", "://")):
        return url_pattern
    if url_pattern.startswith("/"):
        return f"**{url_pattern}*"
    return f"**/*{url_pattern}*"


def _resolve_playwright_page(target: Any) -> Any:
    """Extract a Playwright `Page`-like object exposing `.route(...)` from *target*."""
    if target is not None:
        if callable(getattr(target, "route", None)):
            return target

        for attr in ("page", "_page"):
            candidate = getattr(target, attr, None)
            if candidate is not None and callable(getattr(candidate, "route", None)):
                return candidate

    raise ValueError(
        "Target must be a Playwright Page or driver exposing a Playwright page with a callable `.route(...)`"
    )


class NetworkChaosController:
    """Context-managed controller for seeded Playwright network chaos simulation."""

    def __init__(
        self,
        target: Any,
        config: ChaosConfig,
        *,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        self._page = _resolve_playwright_page(target)
        self._config = config
        self._sleep: Callable[[float], None] | None = sleep_fn
        self._pattern: str | re.Pattern[str] = _compile_route_pattern(config.url_pattern)
        self._rng: random.Random = random.Random(config.seed)
        self._handler: Callable[..., None] | None = None
        self._cdp_session: Any | None = None
        self._cdp_attached: bool = False

        self.active: bool = False
        self.intercepted_count: int = 0
        self.aborted_count: int = 0
        self.failed_count: int = 0
        self.delayed_count: int = 0
        self.decisions: list[dict[str, Any]] = []

    @property
    def config(self) -> ChaosConfig:
        """Return the immutable chaos configuration for this controller."""
        return self._config

    @property
    def page(self) -> Any:
        """Return the resolved Playwright `Page` object."""
        return self._page

    @property
    def pattern(self) -> str | re.Pattern[str]:
        """Return the compiled Playwright route matcher."""
        return self._pattern

    def _attach_slow_3g_cdp(self) -> None:
        """Attempt to attach a Chromium CDP session for native Slow 3G throttling."""
        context = getattr(self._page, "context", None)
        new_cdp = getattr(context, "new_cdp_session", None)
        if not callable(new_cdp):
            return

        session: Any | None = None
        try:
            session = new_cdp(self._page)
            send = getattr(session, "send", None)
            if not callable(send):
                return
            send(
                "Network.emulateNetworkConditions",
                {
                    "offline": False,
                    "latency": self._config.latency_ms,
                    "downloadThroughput": self._config.download_kbps * 1024.0 / 8.0,
                    "uploadThroughput": self._config.upload_kbps * 1024.0 / 8.0,
                },
            )
            self._cdp_session = session
            self._cdp_attached = True
        except Exception:
            if session is not None:
                detach = getattr(session, "detach", None)
                if callable(detach):
                    with contextlib.suppress(Exception):
                        detach()
            self._cdp_session = None
            self._cdp_attached = False

    def _detach_cdp(self) -> None:
        """Reset Chromium CDP network throttling and detach the CDP session if active."""
        session = self._cdp_session
        self._cdp_session = None
        self._cdp_attached = False
        if session is None:
            return

        send = getattr(session, "send", None)
        if callable(send):
            with contextlib.suppress(Exception):
                send(
                    "Network.emulateNetworkConditions",
                    {
                        "offline": False,
                        "latency": 0,
                        "downloadThroughput": -1,
                        "uploadThroughput": -1,
                    },
                )

        detach = getattr(session, "detach", None)
        if callable(detach):
            with contextlib.suppress(Exception):
                detach()

    def _delay_route_ms(self, delay_ms: int) -> None:
        """Apply a bounded route delay without freezing Playwright's sync event loop.

        Honors an injected `sleep_fn` when provided (e.g. deterministic unit tests).
        Otherwise uses `page.wait_for_timeout(...)` so Playwright's greenlet dispatcher
        continues processing concurrent routes and page events while this route waits,
        falling back to capped `time.sleep(...)` only when `wait_for_timeout` is absent.
        """
        if delay_ms <= 0:
            return
        capped_ms = min(int(delay_ms), MAX_CHAOS_DELAY_MS)
        if self._sleep is not None:
            self._sleep(capped_ms / 1000.0)
            return
        is_closed_fn = getattr(self._page, "is_closed", None)
        if callable(is_closed_fn):
            with contextlib.suppress(Exception):
                if is_closed_fn():
                    return
        wait_fn = getattr(self._page, "wait_for_timeout", None)
        if callable(wait_fn):
            try:
                wait_fn(capped_ms)
                return
            except Exception as exc:
                _LOGGER.debug("Chaos route wait_for_timeout(%dms) interrupted: %s", capped_ms, exc)
                return
        time.sleep(capped_ms / 1000.0)

    def _build_route_handler(self) -> Callable[..., None]:
        """Construct the Playwright route callback for the configured chaos profile."""
        cfg = self._config

        def _handle_route(route: Any, request: Any = None) -> None:
            if not self.active:
                fallback = getattr(route, "fallback", None)
                if callable(fallback):
                    fallback()
                else:
                    route.continue_()
                return
            req = request if request is not None else getattr(route, "request", None)
            req_url = str(
                getattr(req, "url", "")
                or getattr(route, "url", "")
                or cfg.url_pattern
            )
            self.intercepted_count += 1

            if cfg.profile == "offline":
                self.aborted_count += 1
                try:
                    route.abort("internetdisconnected")
                except TypeError:
                    route.abort()
                self.decisions.append(
                    {
                        "url": req_url,
                        "action": "abort",
                        "status": None,
                        "delay_ms": 0,
                    }
                )
                return

            if cfg.profile == "flaky_503":
                roll = self._rng.random()
                if roll < cfg.failure_rate:
                    self.failed_count += 1
                    body = json.dumps(
                        {
                            "error": "Simulated network chaos failure",
                            "status": cfg.status_code,
                            "profile": "flaky_503",
                        }
                    )
                    route.fulfill(
                        status=cfg.status_code,
                        content_type="application/json",
                        body=body,
                    )
                    self.decisions.append(
                        {
                            "url": req_url,
                            "action": "fulfill_error",
                            "status": cfg.status_code,
                            "delay_ms": 0,
                        }
                    )
                else:
                    route.continue_()
                    self.decisions.append(
                        {
                            "url": req_url,
                            "action": "continue",
                            "status": None,
                            "delay_ms": 0,
                        }
                    )
                return

            if cfg.profile == "jitter":
                delay_ms = self._rng.randint(cfg.min_ms, cfg.max_ms)
                if delay_ms > 0:
                    self._delay_route_ms(delay_ms)
                    self.delayed_count += 1
                elif self._sleep is not None:
                    self._sleep(0.0)
                route.continue_()
                self.decisions.append(
                    {
                        "url": req_url,
                        "action": "delay",
                        "status": None,
                        "delay_ms": delay_ms,
                    }
                )
                return

            # cfg.profile == "slow_3g"
            if not self._cdp_attached:
                delay_ms = cfg.latency_ms
                if delay_ms > 0:
                    self._delay_route_ms(delay_ms)
                    self.delayed_count += 1
                route.continue_()
                self.decisions.append(
                    {
                        "url": req_url,
                        "action": "delay",
                        "status": None,
                        "delay_ms": delay_ms,
                    }
                )
                return

            route.continue_()
            self.decisions.append(
                {
                    "url": req_url,
                    "action": "cdp_throttle",
                    "status": None,
                    "delay_ms": 0,
                }
            )

        return _handle_route

    def activate(self) -> NetworkChaosController:
        """Install chaos route handlers (and optional CDP throttling) on the target page."""
        if self.active:
            return self

        self._rng = random.Random(self._config.seed)

        if self._config.profile == "slow_3g":
            self._attach_slow_3g_cdp()

        handler = self._build_route_handler()
        try:
            self._page.route(self._pattern, handler)
        except Exception:
            self._detach_cdp()
            raise

        self._handler = handler
        self.active = True
        return self

    def deactivate(self) -> None:
        """Remove chaos route handlers and restore normal network conditions. Idempotent."""
        if not self.active and self._handler is None and self._cdp_session is None:
            return

        self.active = False

        handler = self._handler
        self._handler = None
        if handler is not None:
            unroute = getattr(self._page, "unroute", None)
            if callable(unroute):
                try:
                    # Only unroute the specific chaos handler so unrelated mock_route
                    # handlers registered for the same URL pattern remain intact.
                    unroute(self._pattern, handler)
                except Exception as exc:
                    logging.getLogger(__name__).debug(
                        "Ignoring error while unrouting chaos handler for %r: %s",
                        self._pattern,
                        exc,
                    )

        self._detach_cdp()

    def __enter__(self) -> NetworkChaosController:
        return self.activate()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: Any,
    ) -> Literal[False]:
        self.deactivate()
        return False


def simulate_network(
    target: Any,
    *,
    profile: ChaosProfile,
    url_pattern: str = "**/*",
    seed: int = 42,
    failure_rate: float = 0.5,
    status_code: int = 503,
    min_ms: int = 100,
    max_ms: int = 600,
    latency_ms: int = 400,
    download_kbps: float = 400.0,
    upload_kbps: float = 150.0,
    sleep_fn: Callable[[float], None] | None = None,
) -> NetworkChaosController:
    """Create a deterministic :class:`NetworkChaosController` context manager."""
    config = ChaosConfig(
        profile=profile,
        url_pattern=url_pattern,
        seed=seed,
        failure_rate=failure_rate,
        status_code=status_code,
        min_ms=min_ms,
        max_ms=max_ms,
        latency_ms=latency_ms,
        download_kbps=download_kbps,
        upload_kbps=upload_kbps,
    )
    return NetworkChaosController(target, config, sleep_fn=sleep_fn)


__all__ = [
    "ChaosConfig",
    "ChaosProfile",
    "NetworkChaosController",
    "simulate_network",
]
