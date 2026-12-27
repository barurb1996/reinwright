"""Deterministic network chaos & resilience simulator for Reinwright.

Provides seeded, reproducible sync and async Playwright route fault injection
and optional Chromium CDP network throttling without modifying production code.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import logging
import random
import re
import time
from collections.abc import Callable
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from reinwright.core._sans_io import _maybe_await

_LOGGER = logging.getLogger(__name__)

MAX_CHAOS_DELAY_MS: int = 30_000

ChaosProfile = Literal["slow_3g", "offline", "flaky_503", "jitter"]

_CDP_RESET_PARAMS: dict[str, Any] = {
    "offline": False,
    "latency": 0,
    "downloadThroughput": -1,
    "uploadThroughput": -1,
}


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
    """Convert substring/regex/glob URL pattern into a Playwright ``page.route`` matcher."""
    if url_pattern.startswith("regex:"):
        return re.compile(url_pattern[6:])
    if any(ch in url_pattern for ch in ("*", "?", "://")):
        return url_pattern
    if url_pattern.startswith("/"):
        return f"**{url_pattern}*"
    return f"**/*{url_pattern}*"


def _resolve_playwright_page(target: Any) -> Any:
    """Extract a Playwright ``Page``-like object exposing ``.route(...)`` from *target*."""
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


class _BaseChaosController:
    """Shared seeded decision state and CDP configuration for sync/async chaos controllers."""

    def __init__(
        self,
        target: Any,
        config: ChaosConfig,
        *,
        sleep_fn: Callable[[float], Any] | None = None,
    ) -> None:
        self._page = _resolve_playwright_page(target)
        self._config = config
        self._sleep: Callable[[float], Any] | None = sleep_fn
        self._pattern: str | re.Pattern[str] = _compile_route_pattern(config.url_pattern)
        self._rng: random.Random = random.Random(config.seed)
        self._handler: Callable[..., Any] | None = None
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
        """Return the resolved Playwright ``Page`` object."""
        return self._page

    @property
    def pattern(self) -> str | re.Pattern[str]:
        """Return the compiled Playwright route matcher."""
        return self._pattern

    def _slow_3g_cdp_params(self) -> dict[str, Any]:
        return {
            "offline": False,
            "latency": self._config.latency_ms,
            "downloadThroughput": self._config.download_kbps * 1024.0 / 8.0,
            "uploadThroughput": self._config.upload_kbps * 1024.0 / 8.0,
        }

    def _flaky_error_body(self) -> str:
        return json.dumps(
            {
                "error": "Simulated network chaos failure",
                "status": self._config.status_code,
                "profile": "flaky_503",
            }
        )

    def _decide_route_step(self, route: Any, request: Any) -> tuple[str, int]:
        """Compute deterministic chaos action, update counters/decisions, and return ``(action, delay_ms)``."""
        cfg = self._config
        req = request if request is not None else getattr(route, "request", None)
        req_url = str(getattr(req, "url", "") or getattr(route, "url", "") or cfg.url_pattern)
        self.intercepted_count += 1

        if cfg.profile == "offline":
            self.aborted_count += 1
            self.decisions.append(
                {"url": req_url, "action": "abort", "status": None, "delay_ms": 0}
            )
            return "abort", 0

        if cfg.profile == "flaky_503":
            if self._rng.random() < cfg.failure_rate:
                self.failed_count += 1
                self.decisions.append(
                    {
                        "url": req_url,
                        "action": "fulfill_error",
                        "status": cfg.status_code,
                        "delay_ms": 0,
                    }
                )
                return "fulfill_error", 0
            self.decisions.append(
                {"url": req_url, "action": "continue", "status": None, "delay_ms": 0}
            )
            return "continue", 0

        if cfg.profile == "jitter":
            delay_ms = self._rng.randint(cfg.min_ms, cfg.max_ms)
            if delay_ms > 0:
                self.delayed_count += 1
            self.decisions.append(
                {"url": req_url, "action": "delay", "status": None, "delay_ms": delay_ms}
            )
            return "delay_jitter", delay_ms

        # cfg.profile == "slow_3g"
        if not self._cdp_attached:
            delay_ms = cfg.latency_ms
            if delay_ms > 0:
                self.delayed_count += 1
            self.decisions.append(
                {"url": req_url, "action": "delay", "status": None, "delay_ms": delay_ms}
            )
            return "delay_slow_3g", delay_ms

        self.decisions.append(
            {"url": req_url, "action": "cdp_throttle", "status": None, "delay_ms": 0}
        )
        return "continue", 0

    def _attach_slow_3g_cdp(self) -> None:
        context = getattr(self._page, "context", None)
        new_cdp = getattr(context, "new_cdp_session", None)
        if not callable(new_cdp) or inspect.iscoroutinefunction(new_cdp):
            return
        session: Any | None = None
        try:
            session = new_cdp(self._page)
            if inspect.isawaitable(session):
                if inspect.iscoroutine(session):
                    session.close()
                return
            send = getattr(session, "send", None)
            if not callable(send) or inspect.iscoroutinefunction(send):
                return
            send("Network.emulateNetworkConditions", self._slow_3g_cdp_params())
            self._cdp_session = session
            self._cdp_attached = True
        except Exception:
            if session is not None and callable(detach := getattr(session, "detach", None)):
                with contextlib.suppress(Exception):
                    detach()
            self._cdp_session = None
            self._cdp_attached = False

    def _detach_cdp(self) -> None:
        session = self._cdp_session
        self._cdp_session = None
        self._cdp_attached = False
        if session is None:
            return
        if callable(send := getattr(session, "send", None)) and not inspect.iscoroutinefunction(
            send
        ):
            with contextlib.suppress(Exception):
                send("Network.emulateNetworkConditions", _CDP_RESET_PARAMS)
        if callable(detach := getattr(session, "detach", None)) and not inspect.iscoroutinefunction(
            detach
        ):
            with contextlib.suppress(Exception):
                detach()

    def _delay_route_ms(self, delay_ms: int) -> None:
        if delay_ms <= 0:
            return
        capped_ms = min(int(delay_ms), MAX_CHAOS_DELAY_MS)
        if self._sleep is not None and not inspect.iscoroutinefunction(self._sleep):
            self._sleep(capped_ms / 1000.0)
            return
        if callable(is_closed_fn := getattr(self._page, "is_closed", None)):
            with contextlib.suppress(Exception):
                if is_closed_fn():
                    return
        if callable(
            wait_fn := getattr(self._page, "wait_for_timeout", None)
        ) and not inspect.iscoroutinefunction(wait_fn):
            try:
                wait_fn(capped_ms)
                return
            except Exception as exc:
                _LOGGER.debug("Chaos route wait_for_timeout(%dms) interrupted: %s", capped_ms, exc)
                return
        time.sleep(capped_ms / 1000.0)

    def _build_route_handler(self) -> Callable[..., None]:
        def _handle_route(route: Any, request: Any = None) -> None:
            if not self.active:
                fallback = getattr(route, "fallback", None)
                (fallback if callable(fallback) else route.continue_)()
                return
            action, delay_ms = self._decide_route_step(route, request)
            if action == "abort":
                try:
                    route.abort("internetdisconnected")
                except TypeError:
                    route.abort()
            elif action == "fulfill_error":
                route.fulfill(
                    status=self._config.status_code,
                    content_type="application/json",
                    body=self._flaky_error_body(),
                )
            else:
                if delay_ms > 0:
                    self._delay_route_ms(delay_ms)
                elif (
                    action == "delay_jitter"
                    and self._sleep is not None
                    and not inspect.iscoroutinefunction(self._sleep)
                ):
                    self._sleep(0.0)
                route.continue_()

        return _handle_route


class NetworkChaosController(_BaseChaosController):
    """Context-managed controller for seeded sync Playwright network chaos simulation."""

    def __init__(
        self,
        target: Any,
        config: ChaosConfig,
        *,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        super().__init__(target, config, sleep_fn=sleep_fn)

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
        handler, self._handler = self._handler, None
        if handler is not None and callable(unroute := getattr(self._page, "unroute", None)):
            try:
                unroute(self._pattern, handler)
            except Exception as exc:
                _LOGGER.debug(
                    "Ignoring error while unrouting chaos handler for %r: %s", self._pattern, exc
                )
        self._detach_cdp()

    def __enter__(self) -> NetworkChaosController:
        return self.activate()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Literal[False]:
        self.deactivate()
        return False


class AsyncNetworkChaosController(_BaseChaosController):
    """Async-aware deterministic network chaos controller supporting ``async with`` and ``with``."""

    def __init__(
        self,
        target: Any,
        config: ChaosConfig,
        *,
        harness: Any | None = None,
        sleep_fn: Callable[[float], Any] | None = None,
    ) -> None:
        super().__init__(target, config, sleep_fn=sleep_fn)
        self._harness = harness
        self._probe_rule_token: int | None = None

    def _push_probe_rule(self) -> None:
        if self._harness is None:
            return
        lock = getattr(self._harness, "_lock", None)
        push = getattr(self._harness, "_push_negative_probe_rule", None)
        if not callable(push):
            return
        with lock if lock is not None else contextlib.nullcontext():
            if self._probe_rule_token is None:
                self._probe_rule_token = push(self._config.url_pattern)

    def _pop_probe_rule(self) -> None:
        if self._harness is None:
            return
        lock = getattr(self._harness, "_lock", None)
        pop = getattr(self._harness, "_pop_negative_probe_rule", None)
        if not callable(pop):
            return
        with lock if lock is not None else contextlib.nullcontext():
            if self._probe_rule_token is not None:
                pop(self._probe_rule_token)
                self._probe_rule_token = None

    async def _aattach_slow_3g_cdp(self) -> None:
        context = getattr(self._page, "context", None)
        new_cdp = getattr(context, "new_cdp_session", None)
        if not callable(new_cdp):
            return
        session: Any | None = None
        try:
            session = await _maybe_await(new_cdp(self._page))
            send = getattr(session, "send", None)
            if not callable(send):
                return
            await _maybe_await(send("Network.emulateNetworkConditions", self._slow_3g_cdp_params()))
            self._cdp_session = session
            self._cdp_attached = True
        except Exception:
            if session is not None and callable(detach := getattr(session, "detach", None)):
                with contextlib.suppress(Exception):
                    await _maybe_await(detach())
            self._cdp_session = None
            self._cdp_attached = False

    async def _adetach_cdp(self) -> None:
        session = self._cdp_session
        self._cdp_session = None
        self._cdp_attached = False
        if session is None:
            return
        if callable(send := getattr(session, "send", None)):
            with contextlib.suppress(Exception):
                await _maybe_await(send("Network.emulateNetworkConditions", _CDP_RESET_PARAMS))
        if callable(detach := getattr(session, "detach", None)):
            with contextlib.suppress(Exception):
                await _maybe_await(detach())

    async def _adelay_route_ms(self, delay_ms: int) -> None:
        if delay_ms <= 0:
            return
        capped_s = min(int(delay_ms), MAX_CHAOS_DELAY_MS) / 1000.0
        if self._sleep is not None:
            await _maybe_await(self._sleep(capped_s))
            return
        await asyncio.sleep(capped_s)

    def _build_async_route_handler(self) -> Callable[..., Any]:
        async def _handle_route(route: Any, request: Any = None) -> None:
            if not self.active:
                fallback = getattr(route, "fallback", None)
                await _maybe_await((fallback if callable(fallback) else route.continue_)())
                return
            action, delay_ms = self._decide_route_step(route, request)
            if action == "abort":
                try:
                    await _maybe_await(route.abort("internetdisconnected"))
                except TypeError:
                    await _maybe_await(route.abort())
            elif action == "fulfill_error":
                await _maybe_await(
                    route.fulfill(
                        status=self._config.status_code,
                        content_type="application/json",
                        body=self._flaky_error_body(),
                    )
                )
            else:
                if delay_ms > 0:
                    await self._adelay_route_ms(delay_ms)
                elif action == "delay_jitter" and self._sleep is not None:
                    await _maybe_await(self._sleep(0.0))
                await _maybe_await(route.continue_())

        return _handle_route

    async def aactivate(self) -> AsyncNetworkChaosController:
        """Asynchronously install chaos route handlers (and optional CDP throttling)."""
        if self.active:
            return self
        self._rng = random.Random(self._config.seed)
        if self._config.profile == "slow_3g":
            await self._aattach_slow_3g_cdp()
        handler = self._build_async_route_handler()
        try:
            await _maybe_await(self._page.route(self._pattern, handler))
        except Exception:
            await self._adetach_cdp()
            raise
        self._handler = handler
        self.active = True
        self._push_probe_rule()
        return self

    async def adeactivate(self) -> None:
        """Asynchronously remove chaos route handlers and restore normal network conditions."""
        if (
            not self.active
            and self._handler is None
            and self._cdp_session is None
            and self._probe_rule_token is None
        ):
            return
        self.active = False
        handler, self._handler = self._handler, None
        try:
            if handler is not None and callable(unroute := getattr(self._page, "unroute", None)):
                try:
                    await _maybe_await(unroute(self._pattern, handler))
                except Exception as exc:
                    _LOGGER.debug(
                        "Ignoring error while unrouting async chaos handler for %r: %s",
                        self._pattern,
                        exc,
                    )
            await self._adetach_cdp()
        finally:
            self._pop_probe_rule()

    def activate(self) -> AsyncNetworkChaosController:
        """Synchronously activate chaos on a sync-compatible page/mock."""
        if self.active:
            return self
        route_fn = self._page.route
        if inspect.iscoroutinefunction(route_fn):
            raise TypeError(
                "Async Playwright page requires `async with harness.simulate_network(...):`."
            )
        self._rng = random.Random(self._config.seed)
        if self._config.profile == "slow_3g":
            self._attach_slow_3g_cdp()
        handler = self._build_route_handler()
        try:
            res = route_fn(self._pattern, handler)
            if inspect.isawaitable(res):
                if inspect.iscoroutine(res):
                    res.close()
                raise TypeError(
                    "Async Playwright page requires `async with harness.simulate_network(...):`."
                )
        except Exception:
            self._detach_cdp()
            raise
        self._handler = handler
        self.active = True
        self._push_probe_rule()
        return self

    def deactivate(self) -> None:
        """Synchronously deactivate chaos installed via :meth:`activate`."""
        if (
            not self.active
            and self._handler is None
            and self._cdp_session is None
            and self._probe_rule_token is None
        ):
            return
        self.active = False
        handler, self._handler = self._handler, None
        try:
            if (
                handler is not None
                and callable(unroute := getattr(self._page, "unroute", None))
                and not inspect.iscoroutinefunction(unroute)
            ):
                with contextlib.suppress(Exception):
                    if inspect.iscoroutine(res := unroute(self._pattern, handler)):
                        res.close()
            self._detach_cdp()
        finally:
            self._pop_probe_rule()

    async def __aenter__(self) -> AsyncNetworkChaosController:
        return await self.aactivate()

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Literal[False]:
        await self.adeactivate()
        return False

    def __enter__(self) -> AsyncNetworkChaosController:
        return self.activate()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Literal[False]:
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
    "AsyncNetworkChaosController",
    "ChaosConfig",
    "ChaosProfile",
    "NetworkChaosController",
    "simulate_network",
]
