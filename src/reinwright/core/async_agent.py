"""Native asynchronous bounded AI actuator (`await ai.achieve`) and typed sensor (`await ai.read`).

Zero-Trust Separation of Powers:
``AsyncAIDriver`` can ONLY drive the browser UI and extract typed data from the page.
It deliberately exposes NO ``assert_that()`` or ``verify()`` oracle API; final
pass/fail judgment belongs exclusively to the deterministic Human Assertion Harness.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable, Sequence
from typing import Any, Literal, TypeVar

from reinwright._sans_io import maybe_await, run_async
from reinwright.core._agent_core import _BaseAIDriver
from reinwright.core._agent_flows import _gen_achieve, _gen_read
from reinwright.core._agent_helpers import _RAF_SETTLE_JS
from reinwright.core.providers.base import provider_timeout_budget
from reinwright.core.replay_cache import ReplayCacheStore
from reinwright.protocols import AsyncBrowserDriver, AsyncLLMProvider, HarnessHook, LLMProvider
from reinwright.types import AgentConfig, GoalResult, OracleGuardEvent

T = TypeVar("T")


class AsyncAIDriver(_BaseAIDriver):
    """Native async bounded browser actuator (``achieve``) and typed data sensor (``read``)."""

    _is_async: bool = True

    def __init__(
        self,
        driver: AsyncBrowserDriver,
        provider: AsyncLLMProvider | LLMProvider,
        *,
        config: AgentConfig | None = None,
        hooks: Sequence[HarnessHook | Any] | None = None,
        cache_store: ReplayCacheStore | None = None,
        test_name: str = "default",
        on_oracle_event: Callable[[OracleGuardEvent], None] | None = None,
        allowed_navigate_origins: Sequence[str] | None = None,
        allowed_navigate_domains: Sequence[str] | None = None,
    ) -> None:
        super().__init__(
            driver,
            provider,
            config=config,
            hooks=hooks,
            cache_store=cache_store,
            test_name=test_name,
            on_oracle_event=on_oracle_event,
            allowed_navigate_origins=allowed_navigate_origins,
            allowed_navigate_domains=allowed_navigate_domains,
        )

    def add_hook(self, hook: HarnessHook | Any) -> None:
        """Register an additional lifecycle hook."""
        super().add_hook(hook)

    async def _adispatch(self, op: tuple[Any, ...]) -> Any:
        kind = op[0]
        if kind == "snapshot":
            return await maybe_await(
                self.driver.snapshot(**op[1]) if op[1] else self.driver.snapshot()
            )
        if kind == "current_url":
            try:
                return await maybe_await(self.driver.current_url())
            except Exception:
                return ""
        if kind == "execute_action":
            _, action, marks, kwargs = op
            res = (
                self.driver.execute_action(action, marks, **kwargs)
                if kwargs
                else self.driver.execute_action(action, marks)
            )
            return await maybe_await(res)
        if kind == "goto":
            _, url, kwargs = op
            return await maybe_await(
                self.driver.goto(url, **kwargs) if kwargs else self.driver.goto(url)
            )
        if kind == "wait_for_paint":
            page = getattr(self.driver, "page", None)
            if callable(eval_fn := getattr(page, "evaluate", None)):
                with contextlib.suppress(Exception):
                    await maybe_await(eval_fn(_RAF_SETTLE_JS))
            return None
        if kind == "sleep":
            await asyncio.sleep(op[1])
            return None
        if kind == "hook":
            _, method_name, arg = op
            for hook in self._hooks:
                if callable(cb := getattr(hook, method_name, None)):
                    await maybe_await(cb(arg))
            return None
        if kind == "provider_decide_action":
            _, kwargs, timeout_s = op
            with provider_timeout_budget(timeout_s):
                if self._provider_has_async_decide_action:
                    return await self.provider.adecide_action(**kwargs)
                return await asyncio.to_thread(self.provider.decide_action, **kwargs)
        if kind == "provider_decide_actions":
            _, kwargs, timeout_s = op
            with provider_timeout_budget(timeout_s):
                if self._provider_has_async_decide_actions:
                    return list(await self.provider.adecide_actions(**kwargs))
                return list(await asyncio.to_thread(self.provider.decide_actions, **kwargs))
        if kind == "provider_extract":
            _, kwargs, timeout_s = op
            with provider_timeout_budget(timeout_s):
                if self._provider_has_async_extract:
                    return await self.provider.aextract(**kwargs)
                return await asyncio.to_thread(self.provider.extract, **kwargs)
        if kind == "page_eval":
            _, js, arg = op
            page = getattr(self.driver, "page", None)
            eval_fn = getattr(page, "evaluate", None)
            if not callable(eval_fn):
                return None
            return await maybe_await(eval_fn(js) if arg is None else eval_fn(js, arg))
        if kind == "cache_call":
            _, fn, args, kwargs = op
            return await asyncio.to_thread(fn, *args, **kwargs)
        raise AssertionError(f"Unknown AsyncAIDriver effect: {kind!r}")  # pragma: no cover

    async def goto(
        self,
        url: str,
        *,
        wait_until: Literal["load", "domcontentloaded", "networkidle", "commit"] | None = None,
    ) -> None:
        """Asynchronously navigate the browser to ``url``."""
        await run_async(self._gen_goto(url, wait_until=wait_until), self._adispatch)

    async def achieve(
        self,
        goal: str,
        *,
        max_steps: int | None = None,
        timeout_s: float | None = None,
        context: str | None = None,
        data: dict[str, Any] | None = None,
        until_url: str | None = None,
        cache_key: str | None = None,
    ) -> GoalResult:
        """Asynchronously drive the browser UI toward ``goal`` within strict bounds."""
        return await run_async(
            _gen_achieve(
                self,
                goal,
                max_steps=max_steps,
                timeout_s=timeout_s,
                context=context,
                data=data,
                until_url=until_url,
                cache_key=cache_key,
            ),
            self._adispatch,
        )

    async def read(
        self,
        prompt: str,
        schema: type[T],
        *,
        include_screenshot: bool = True,
        cache_key: str | None = None,
        timeout_s: float | None = None,
    ) -> T:
        """Asynchronously extract typed data from the page and validate via Pydantic v2."""
        return await run_async(
            _gen_read(
                self,
                prompt,
                schema,
                include_screenshot=include_screenshot,
                cache_key=cache_key,
                timeout_s=timeout_s,
            ),
            self._adispatch,
        )


__all__ = ["AsyncAIDriver"]
