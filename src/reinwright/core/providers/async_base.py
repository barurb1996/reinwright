"""Native asynchronous HTTP transport base and shared structured provider mixin."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Awaitable, Callable, Sequence
from typing import Any, Self

import httpx

from reinwright.core._sans_io import _run_async
from reinwright.core.providers.base import (
    DEFAULT_HTTP_BACKOFF_BASE_S,
    DEFAULT_HTTP_BACKOFF_MAX_S,
    EXTRACT_SYSTEM_PROMPT,
    BaseHTTPProvider,
    _ProviderCore,
    build_action_system_prompt,
    build_action_user_prompt,
    build_batch_action_user_prompt,
    build_extract_user_prompt,
    parse_agent_action,
    parse_agent_actions,
    parse_json_payload,
    select_action_screenshot_b64,
    select_extract_screenshot_b64,
)
from reinwright.exceptions import ProviderError
from reinwright.types import AgentAction, PageSnapshot, ProviderConfig, StepRecord

_PENDING_CLIENT_CLOSE_TASKS: set[asyncio.Task[Any]] = set()


def _close_replaced_async_client(
    client: httpx.AsyncClient,
    prev_loop: asyncio.AbstractEventLoop | None,
    running_loop: asyncio.AbstractEventLoop | None,
    *,
    shared_transport: httpx.AsyncBaseTransport | None = None,
) -> None:
    """Close or schedule closure of a replaced ``httpx.AsyncClient`` when event loops switch."""
    if client.is_closed:
        return
    if shared_transport is not None and getattr(client, "_transport", None) is shared_transport:
        # Detach the caller-owned transport before closing the old client wrapper
        # so the replacement client on the new event loop can keep reusing it.
        client._transport = httpx.AsyncBaseTransport()
    if prev_loop is not None and not prev_loop.is_closed():
        if prev_loop.is_running():

            def _schedule_on_prev() -> None:
                task = prev_loop.create_task(client.aclose())
                _PENDING_CLIENT_CLOSE_TASKS.add(task)
                task.add_done_callback(_PENDING_CLIENT_CLOSE_TASKS.discard)

            with contextlib.suppress(Exception):
                prev_loop.call_soon_threadsafe(_schedule_on_prev)
            return
        if running_loop is None:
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
                _close_replaced_async_client(
                    prev_client,
                    prev_loop,
                    running_loop,
                    shared_transport=self._async_transport,
                )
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
        sleeper = sleep_fn if sleep_fn is not None else self._async_sleep

        async def _adispatch(op: tuple[Any, ...]) -> Any:
            if op[0] == "post":
                _, req_url, req_headers, req_payload, post_kwargs = op
                return await self._get_async_client().post(
                    req_url, headers=req_headers, json=req_payload, **post_kwargs
                )
            await sleeper(op[1])
            return None

        return await _run_async(
            self._gen_post_json(
                url,
                headers=headers,
                payload=payload,
                max_retries=max_retries,
                backoff_base_s=backoff_base_s,
                backoff_max_s=backoff_max_s,
                timeout_s=timeout_s,
            ),
            _adispatch,
        )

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


class _StructuredHTTPProvider(BaseHTTPProvider, AsyncBaseHTTPProvider):
    """Shared sync/async `decide_action`, `decide_actions`, and `extract` orchestration."""

    def _post_with_fallback(
        self,
        url: str,
        *,
        headers: dict[str, str],
        payload: dict[str, Any],
        fallback_fn: Callable[[ProviderError], dict[str, Any] | None] | None,
        parse_fn: Callable[[dict[str, Any]], Any],
    ) -> Any:
        try:
            data = self._post_json(url, headers=headers, payload=payload)
        except ProviderError as exc:
            fallback = fallback_fn(exc) if fallback_fn is not None else None
            if fallback is None:
                raise
            data = self._post_json(url, headers=headers, payload=fallback)
        return parse_fn(data)

    async def _apost_with_fallback(
        self,
        url: str,
        *,
        headers: dict[str, str],
        payload: dict[str, Any],
        fallback_fn: Callable[[ProviderError], dict[str, Any] | None] | None,
        parse_fn: Callable[[dict[str, Any]], Any],
    ) -> Any:
        try:
            data = await self._apost_json(url, headers=headers, payload=payload)
        except ProviderError as exc:
            fallback = fallback_fn(exc) if fallback_fn is not None else None
            if fallback is None:
                raise
            data = await self._apost_json(url, headers=headers, payload=fallback)
        return parse_fn(data)

    def _action_screenshot(self, snapshot: PageSnapshot) -> str | None:
        return select_action_screenshot_b64(
            snapshot,
            compress_jpeg=self.config.compress_vision_jpeg,
            max_width=self.config.vision_max_width,
            quality=self.config.vision_jpeg_quality,
        )

    def _extract_screenshot(
        self, snapshot: PageSnapshot, *, include_screenshot: bool
    ) -> str | None:
        return select_extract_screenshot_b64(
            snapshot,
            include_screenshot=include_screenshot,
            compress_jpeg=self.config.compress_vision_jpeg,
            max_width=self.config.vision_max_width,
            quality=self.config.vision_jpeg_quality,
        )

    def _action_request_kwargs(self) -> dict[str, Any]:
        raise NotImplementedError

    def _batch_request_kwargs(self, max_actions: int) -> dict[str, Any]:
        raise NotImplementedError

    def _extract_request_kwargs(
        self, json_schema: dict[str, Any]
    ) -> tuple[dict[str, Any], Callable[[Any], Any] | None]:
        raise NotImplementedError

    def _structured_request(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        **kwargs: Any,
    ) -> Any:
        raise NotImplementedError

    async def _astructured_request(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        **kwargs: Any,
    ) -> Any:
        raise NotImplementedError

    def _finalize_extract(self, raw: Any, postprocess: Callable[[Any], Any] | None) -> Any:
        parsed = (
            parse_json_payload(raw, provider=self.provider_name, secret=self._api_key or None)
            if isinstance(raw, str)
            else raw
        )
        return postprocess(parsed) if postprocess is not None else parsed

    def decide_action(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
    ) -> AgentAction:
        raw = self._structured_request(
            system_prompt=build_action_system_prompt(snapshot, batch=False),
            user_prompt=build_action_user_prompt(
                goal=goal, snapshot=snapshot, history=history, context=context
            ),
            screenshot_b64=self._action_screenshot(snapshot),
            **self._action_request_kwargs(),
        )
        return parse_agent_action(raw, provider=self.provider_name, secret=self._api_key or None)

    async def adecide_action(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
    ) -> AgentAction:
        raw = await self._astructured_request(
            system_prompt=build_action_system_prompt(snapshot, batch=False),
            user_prompt=build_action_user_prompt(
                goal=goal, snapshot=snapshot, history=history, context=context
            ),
            screenshot_b64=self._action_screenshot(snapshot),
            **self._action_request_kwargs(),
        )
        return parse_agent_action(raw, provider=self.provider_name, secret=self._api_key or None)

    def decide_actions(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
        max_actions: int = 4,
    ) -> list[AgentAction]:
        raw = self._structured_request(
            system_prompt=build_action_system_prompt(snapshot, batch=True),
            user_prompt=build_batch_action_user_prompt(
                goal=goal,
                snapshot=snapshot,
                history=history,
                context=context,
                max_actions=max_actions,
            ),
            screenshot_b64=self._action_screenshot(snapshot),
            **self._batch_request_kwargs(max_actions),
        )
        return parse_agent_actions(
            raw,
            provider=self.provider_name,
            secret=self._api_key or None,
            max_actions=max_actions,
        )

    async def adecide_actions(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
        max_actions: int = 4,
    ) -> list[AgentAction]:
        raw = await self._astructured_request(
            system_prompt=build_action_system_prompt(snapshot, batch=True),
            user_prompt=build_batch_action_user_prompt(
                goal=goal,
                snapshot=snapshot,
                history=history,
                context=context,
                max_actions=max_actions,
            ),
            screenshot_b64=self._action_screenshot(snapshot),
            **self._batch_request_kwargs(max_actions),
        )
        return parse_agent_actions(
            raw,
            provider=self.provider_name,
            secret=self._api_key or None,
            max_actions=max_actions,
        )

    def extract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool = True,
    ) -> Any:
        extra, postprocess = self._extract_request_kwargs(json_schema)
        raw = self._structured_request(
            system_prompt=EXTRACT_SYSTEM_PROMPT,
            user_prompt=build_extract_user_prompt(
                prompt=prompt, json_schema=json_schema, snapshot=snapshot
            ),
            screenshot_b64=self._extract_screenshot(
                snapshot, include_screenshot=include_screenshot
            ),
            **extra,
        )
        return self._finalize_extract(raw, postprocess)

    async def aextract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool = True,
    ) -> Any:
        extra, postprocess = self._extract_request_kwargs(json_schema)
        raw = await self._astructured_request(
            system_prompt=EXTRACT_SYSTEM_PROMPT,
            user_prompt=build_extract_user_prompt(
                prompt=prompt, json_schema=json_schema, snapshot=snapshot
            ),
            screenshot_b64=self._extract_screenshot(
                snapshot, include_screenshot=include_screenshot
            ),
            **extra,
        )
        return self._finalize_extract(raw, postprocess)


__all__ = ["AsyncBaseHTTPProvider"]
