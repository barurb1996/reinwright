"""Native asynchronous HTTP transport base for Reinwright LLM providers.

Built directly on ``httpx.AsyncClient`` with bounded exponential backoff,
equal jitter via ``asyncio.sleep``, ``Retry-After`` header handling,
wall-clock timeout budgets (``provider_timeout_budget``), and automatic
secret redaction via ``reinwright.redaction``.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Awaitable, Callable
from typing import Any, Self

import httpx

from reinwright.core.providers.base import (
    _PROVIDER_TIMEOUT_BUDGET_S,
    _TRANSIENT_HTTPX_ERRORS,
    DEFAULT_HTTP_BACKOFF_BASE_S,
    DEFAULT_HTTP_BACKOFF_MAX_S,
    RETRYABLE_HTTP_STATUS_CODES,
    _compute_backoff_delay,
    _parse_retry_after_seconds,
    _ProviderCore,
)
from reinwright.exceptions import ProviderError
from reinwright.types import ProviderConfig

_PENDING_CLIENT_CLOSE_TASKS: set[asyncio.Task[Any]] = set()


def _close_replaced_async_client(
    client: httpx.AsyncClient,
    prev_loop: asyncio.AbstractEventLoop | None,
    running_loop: asyncio.AbstractEventLoop | None,
) -> None:
    """Close or schedule closure of a replaced ``httpx.AsyncClient`` when event loops switch."""
    if client.is_closed:
        return
    if prev_loop is not None and not prev_loop.is_closed():
        if prev_loop.is_running():
            with contextlib.suppress(Exception):
                prev_loop.call_soon_threadsafe(prev_loop.create_task, client.aclose())
            return
        with contextlib.suppress(Exception):
            prev_loop.run_until_complete(client.aclose())
            return
    if running_loop is not None and not running_loop.is_closed():
        with contextlib.suppress(Exception):
            task = running_loop.create_task(client.aclose())
            _PENDING_CLIENT_CLOSE_TASKS.add(task)
            task.add_done_callback(_PENDING_CLIENT_CLOSE_TASKS.discard)


class AsyncBaseHTTPProvider(_ProviderCore):
    """Native async HTTP provider base managing ``httpx.AsyncClient`` and async retries."""

    provider_name: str = "base"

    def __init__(
        self,
        config: ProviderConfig,
        *,
        api_key: str,
        model: str,
        base_url: str,
        async_transport: httpx.AsyncBaseTransport | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        max_retries: int | None = None,
        backoff_base_s: float = DEFAULT_HTTP_BACKOFF_BASE_S,
        backoff_max_s: float = DEFAULT_HTTP_BACKOFF_MAX_S,
        async_sleep_fn: Callable[[float], Awaitable[None]] | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            config,
            api_key=api_key,
            model=model,
            base_url=base_url,
            max_retries=max_retries,
            backoff_base_s=backoff_base_s,
            backoff_max_s=backoff_max_s,
            **kwargs,
        )
        self._async_transport: httpx.AsyncBaseTransport | None = (
            async_transport if async_transport is not None else transport
        )
        self._async_client: httpx.AsyncClient | None = None
        self._async_loop: asyncio.AbstractEventLoop | None = None
        resolved_sleep = async_sleep_fn if async_sleep_fn is not None else sleep_fn
        self._async_sleep: Callable[[float], Awaitable[None]] = (
            resolved_sleep if resolved_sleep is not None else asyncio.sleep
        )

    def _get_async_client(self) -> httpx.AsyncClient:
        """Return (lazily creating) the underlying ``httpx.AsyncClient``."""
        running_loop: asyncio.AbstractEventLoop | None = None
        with contextlib.suppress(RuntimeError):
            running_loop = asyncio.get_running_loop()
        loop_changed = (
            running_loop is not None
            and self._async_loop is not None
            and running_loop is not self._async_loop
        )
        if self._async_client is None or self._async_client.is_closed or loop_changed:
            prev_client, prev_loop = self._async_client, self._async_loop
            if prev_client is not None and not prev_client.is_closed:
                _close_replaced_async_client(prev_client, prev_loop, running_loop)
            self._async_client = httpx.AsyncClient(
                timeout=self.config.timeout_s,
                transport=self._async_transport,
            )
        self._async_loop = running_loop
        return self._async_client

    async def _apost_json(
        self,
        url: str,
        *,
        headers: dict[str, str],
        payload: dict[str, Any],
        max_retries: int | None = None,
        backoff_base_s: float | None = None,
        backoff_max_s: float | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] | None = None,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        """Asynchronously POST JSON with bounded equal-jitter retry and timeout budget."""
        self._clear_last_usage()
        retries = self._max_retries if max_retries is None else max(0, int(max_retries))
        base_delay = (
            self._backoff_base_s if backoff_base_s is None else max(0.0, float(backoff_base_s))
        )
        max_delay = (
            self._backoff_max_s if backoff_max_s is None else max(0.0, float(backoff_max_s))
        )
        sleeper = sleep_fn if sleep_fn is not None else self._async_sleep

        active_budget = timeout_s if timeout_s is not None else _PROVIDER_TIMEOUT_BUDGET_S.get()
        deadline: float | None = None
        if active_budget is not None:
            if active_budget <= 0.0:
                raise ProviderError(
                    f"{self.provider_name} request timed out: timeout budget exhausted",
                    provider=self.provider_name,
                    retryable=False,
                )
            deadline = time.perf_counter() + float(active_budget)

        client = self._get_async_client()
        response: httpx.Response | None = None
        for attempt in range(retries + 1):
            post_kwargs: dict[str, Any] = {}
            if deadline is not None:
                remaining_s = deadline - time.perf_counter()
                if remaining_s <= 0.0:
                    raise ProviderError(
                        f"{self.provider_name} request timed out: timeout budget exhausted",
                        provider=self.provider_name,
                        retryable=False,
                    )
                post_kwargs["timeout"] = min(float(self.config.timeout_s), remaining_s)
            try:
                response = await client.post(url, headers=headers, json=payload, **post_kwargs)
            except httpx.HTTPError as exc:
                is_retryable = isinstance(exc, _TRANSIENT_HTTPX_ERRORS)
                if is_retryable and attempt < retries:
                    delay = _compute_backoff_delay(
                        attempt,
                        base_delay_s=base_delay,
                        max_delay_s=max_delay,
                    )
                    if deadline is not None:
                        remaining_s = deadline - time.perf_counter()
                        if remaining_s <= 0.0 or delay >= remaining_s:
                            safe_msg = self._redact_error_text(str(exc))
                            raise ProviderError(
                                f"{self.provider_name} request failed: {safe_msg}",
                                provider=self.provider_name,
                                retryable=is_retryable,
                            ) from None
                    await sleeper(delay)
                    continue
                safe_msg = self._redact_error_text(str(exc))
                raise ProviderError(
                    f"{self.provider_name} request failed: {safe_msg}",
                    provider=self.provider_name,
                    retryable=is_retryable,
                ) from None

            if response.status_code >= 400:
                is_retryable = response.status_code in RETRYABLE_HTTP_STATUS_CODES
                if is_retryable and attempt < retries:
                    retry_after = _parse_retry_after_seconds(
                        response.headers,
                        max_delay_s=max_delay,
                    )
                    delay = (
                        retry_after
                        if retry_after is not None
                        else _compute_backoff_delay(
                            attempt,
                            base_delay_s=base_delay,
                            max_delay_s=max_delay,
                        )
                    )
                    if deadline is not None:
                        remaining_s = deadline - time.perf_counter()
                        if remaining_s <= 0.0 or delay >= remaining_s:
                            body_preview = self._redact_error_text(response.text[:500])
                            raise ProviderError(
                                f"{self.provider_name} API returned HTTP {response.status_code}: {body_preview}",
                                provider=self.provider_name,
                                status_code=response.status_code,
                                retryable=is_retryable,
                            )
                    await sleeper(delay)
                    continue
                body_preview = self._redact_error_text(response.text[:500])
                raise ProviderError(
                    f"{self.provider_name} API returned HTTP {response.status_code}: {body_preview}",
                    provider=self.provider_name,
                    status_code=response.status_code,
                    retryable=is_retryable,
                )
            break

        if response is None:  # pragma: no cover
            raise ProviderError(
                f"{self.provider_name} request did not produce an HTTP response.",
                provider=self.provider_name,
            )

        return self._decode_json_response(response)

    async def aclose(self) -> None:
        """Close the underlying ``httpx.AsyncClient`` (and sync client if present)."""
        if self._async_client is not None and not self._async_client.is_closed:
            await self._async_client.aclose()
        self._async_loop = None
        sync_client = getattr(self, "_client", None)
        if isinstance(sync_client, httpx.Client) and not sync_client.is_closed:
            sync_client.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()


__all__ = ["AsyncBaseHTTPProvider"]
