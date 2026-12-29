"""v3.1 Sans-I/O AIDriver <-> AsyncAIDriver parity regression tests."""

from __future__ import annotations

import asyncio
import inspect
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from reinwright.core.agent import AIDriver
from reinwright.core.async_agent import AsyncAIDriver
from reinwright.core.providers import MockProvider
from reinwright.core.replay_cache import ReplayCacheStore
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AgentConfig,
    BoundingBox,
    CacheMode,
    ElementMark,
    PageSnapshot,
)


class _FakeRecipePage:
    def __init__(self, *, is_async: bool) -> None:
        self._is_async = is_async
        self.calls: list[str] = []
        self.live_value = "$99.50"

    def _eval_impl(self, script: str, arg: Any = None) -> dict[str, Any]:
        self.calls.append(script)
        if '"action": "find"' in script:
            return {
                "selector": '[data-testid="order-total"]',
                "txt": f"Total: {self.live_value}",
                "anchor": {"type": "testid", "text": "order-total"},
            }
        return {"found": True, "text": f"Total: {self.live_value}"}

    def evaluate(self, script: str, arg: Any = None) -> Any:
        if self._is_async:
            async def _run() -> dict[str, Any]:
                return self._eval_impl(script, arg)

            return _run()
        return self._eval_impl(script, arg)


class _ParitySyncDriver:
    def __init__(self) -> None:
        self._url = "https://shop.example.test/cart"
        self.executed: list[AgentAction] = []
        self.page: Any = _FakeRecipePage(is_async=False)

    def goto(self, url: str) -> None:
        self._url = url

    def current_url(self) -> str:
        return self._url

    def snapshot(self, **kwargs: Any) -> PageSnapshot:
        return PageSnapshot(
            url=self._url,
            title="Cart",
            text_excerpt="Order Total: $99.50",
            marks=[
                ElementMark(
                    mark_id=1,
                    tag="button",
                    text="Submit Order",
                    bbox=BoundingBox(x=10, y=10, width=100, height=30),
                )
            ],
        )

    def execute_action(self, action: AgentAction, marks: Any, **kwargs: Any) -> ActionOutcome:
        self.executed.append(action)
        if action.action == ActionType.CLICK:
            self._url = "https://shop.example.test/done"
        return ActionOutcome(success=True, url_after=self._url, duration_ms=1.0)


class _FakeAsyncRecipePage(_FakeRecipePage):
    def __init__(self) -> None:
        super().__init__(is_async=True)

    async def evaluate(self, script: str, arg: Any = None) -> dict[str, Any]:
        return self._eval_impl(script, arg)


class _ParityAsyncDriver(_ParitySyncDriver):
    def __init__(self) -> None:
        super().__init__()
        self.page = _FakeAsyncRecipePage()

    async def goto(self, url: str) -> None:  # type: ignore[override]
        super().goto(url)

    async def current_url(self) -> str:  # type: ignore[override]
        return super().current_url()

    async def snapshot(self, **kwargs: Any) -> PageSnapshot:  # type: ignore[override]
        return super().snapshot(**kwargs)

    async def execute_action(self, action: AgentAction, marks: Any, **kwargs: Any) -> ActionOutcome:  # type: ignore[override]
        return super().execute_action(action, marks, **kwargs)


class _OrderTotal(BaseModel):
    total: float


def test_aidriver_and_async_aidriver_have_identical_public_signatures_and_shared_base() -> None:
    """AIDriver and AsyncAIDriver must share a common Sans-I/O base and expose identical parameters (incl. cache_key)."""
    for method_name in ("__init__", "goto", "achieve", "read", "add_hook"):
        s_params = list(inspect.signature(getattr(AIDriver, method_name)).parameters)
        a_params = list(inspect.signature(getattr(AsyncAIDriver, method_name)).parameters)
        assert s_params == a_params, f"{method_name} params drifted: sync={s_params} vs async={a_params}"

    shared_bases = (set(AIDriver.__mro__) & set(AsyncAIDriver.__mro__)) - {object}
    assert shared_bases, "AIDriver and AsyncAIDriver must share a Sans-I/O base class"


def test_sync_and_async_aidriver_cache_key_parity_across_record_and_replay(tmp_path: Path) -> None:
    """Explicit cache_key works identically in sync AIDriver and AsyncAIDriver for achieve() and read()."""
    sync_store = ReplayCacheStore(tmp_path / "sync_cache")
    sync_driver = _ParitySyncDriver()
    sync_rec = AIDriver(
        sync_driver,
        MockProvider(
            actions=[
                AgentAction(action=ActionType.CLICK, mark_id=1, reason="submit"),
                AgentAction(action=ActionType.DONE, reason="done"),
            ],
            extractions=[{"total": 99.5}],
        ),
        config=AgentConfig(cache_mode=CacheMode.RECORD, cache_dir=str(tmp_path / "sync_cache")),
        cache_store=sync_store,
        test_name="test_cache_key_sync",
    )
    res_rec = sync_rec.achieve("Submit order", cache_key="checkout-flow")
    assert res_rec.completed is True
    val_rec = sync_rec.read("Extract total", _OrderTotal, cache_key="total-key")
    assert val_rec.total == pytest.approx(99.5)

    # Replay with zero LLM calls via explicit cache_key
    sync_driver._url = "https://shop.example.test/cart"
    sync_rep = AIDriver(
        sync_driver,
        MockProvider(),
        config=AgentConfig(cache_mode=CacheMode.REPLAY, cache_dir=str(tmp_path / "sync_cache")),
        cache_store=sync_store,
        test_name="test_cache_key_sync",
    )
    res_rep = sync_rep.achieve("Submit order", cache_key="checkout-flow")
    assert res_rep.completed is True
    assert res_rep.cache_hits == 2

    # Async twin with identical explicit cache_key flow
    async def _run_async() -> None:
        async_store = ReplayCacheStore(tmp_path / "async_cache")
        async_driver = _ParityAsyncDriver()
        async_rec = AsyncAIDriver(
            async_driver,
            MockProvider(
                actions=[
                    AgentAction(action=ActionType.CLICK, mark_id=1, reason="submit"),
                    AgentAction(action=ActionType.DONE, reason="done"),
                ],
                extractions=[{"total": 99.5}],
            ),
            config=AgentConfig(cache_mode=CacheMode.RECORD, cache_dir=str(tmp_path / "async_cache")),
            cache_store=async_store,
            test_name="test_cache_key_async",
        )
        a_res = await async_rec.achieve("Submit order", cache_key="checkout-flow")
        assert a_res.completed is True
        a_val = await async_rec.read("Extract total", _OrderTotal, cache_key="total-key")
        assert a_val.total == pytest.approx(99.5)

        async_driver._url = "https://shop.example.test/cart"
        async_rep = AsyncAIDriver(
            async_driver,
            MockProvider(),
            config=AgentConfig(cache_mode=CacheMode.REPLAY, cache_dir=str(tmp_path / "async_cache")),
            cache_store=async_store,
            test_name="test_cache_key_async",
        )
        a_rep = await async_rep.achieve("Submit order", cache_key="checkout-flow")
        assert a_rep.completed is True
        assert a_rep.cache_hits == 2

        # Verify async live DOM recipe recorded WITHOUT text anchor and replays updated DOM value at 0 LLM calls
        rec_recipe = async_store.get_extraction("test_cache_key_async", "total-key")
        assert rec_recipe is not None
        assert "dom" in rec_recipe["fields"]["total"]
        assert "text" not in rec_recipe["fields"]["total"]
        assert async_driver.page.calls, "Async live DOM evaluate() must have been invoked"
        async_driver.page.live_value = "$142.75"
        a_read_rep = await async_rep.read("Extract total", _OrderTotal, cache_key="total-key")
        assert a_read_rep.total == pytest.approx(142.75)

    asyncio.run(_run_async())


def test_sync_and_async_agent_notify_goal_end_does_not_mask_max_steps_or_timeout_on_closed_page() -> (
    None
):
    """AIDriver/AsyncAIDriver must keep original MaxStepsExceededError/GoalTimeoutError if current_url() raises."""
    from reinwright.exceptions import GoalTimeoutError, MaxStepsExceededError
    from reinwright.types import ActionOutcome, GoalResult

    class _SyncClosedUrlDriver:
        def __init__(self, *, close_after_step: bool) -> None:
            self._closed = False
            self._close_after_step = close_after_step

        def snapshot(self, **_kw: Any) -> PageSnapshot:
            return PageSnapshot(
                url="https://shop.example.test/step1",
                title="Step 1",
                text_excerpt="Open",
            )

        def execute_action(self, _action: AgentAction, _marks: Any, **_kw: Any) -> ActionOutcome:
            if self._close_after_step:
                self._closed = True
            return ActionOutcome(
                success=True, url_after="https://shop.example.test/after-click", duration_ms=1.0
            )

        def current_url(self) -> str:
            if self._closed:
                raise RuntimeError("Page is closed")
            return "https://shop.example.test/step1"

    class _AsyncClosedUrlDriver(_SyncClosedUrlDriver):
        async def snapshot(self, **_kw: Any) -> PageSnapshot:  # type: ignore[override]
            return super().snapshot(**_kw)

        async def execute_action(  # type: ignore[override]
            self, _action: AgentAction, _marks: Any, **_kw: Any
        ) -> ActionOutcome:
            return super().execute_action(_action, _marks, **_kw)

        async def current_url(self) -> str:  # type: ignore[override]
            return super().current_url()

    class _EndHook:
        def __init__(self) -> None:
            self.ended: list[GoalResult] = []

        def on_goal_end(self, result: GoalResult) -> None:
            self.ended.append(result)

    # Sync MaxStepsExceededError (page closes on step 1 -> falls back to steps[-1].url_after)
    sync_hook = _EndHook()
    sync_ai = AIDriver(
        _SyncClosedUrlDriver(close_after_step=True),  # type: ignore[arg-type]
        MockProvider(actions=[AgentAction(action=ActionType.WAIT, reason="wait")]),
        hooks=[sync_hook],
    )
    with pytest.raises(MaxStepsExceededError):
        sync_ai.achieve("Reach checkout", max_steps=1)
    assert len(sync_hook.ended) == 1
    assert sync_hook.ended[0].final_url == "https://shop.example.test/after-click"

    # Sync GoalTimeoutError (page already closed)
    sync_to_drv = _SyncClosedUrlDriver(close_after_step=False)
    sync_to_drv._closed = True
    sync_to_hook = _EndHook()
    sync_to_ai = AIDriver(
        sync_to_drv,  # type: ignore[arg-type]
        MockProvider(actions=[AgentAction(action=ActionType.WAIT, reason="wait")]),
        hooks=[sync_to_hook],
    )
    with pytest.raises(GoalTimeoutError):
        sync_to_ai.achieve("Reach checkout", timeout_s=0.0)
    assert len(sync_to_hook.ended) == 1
    assert sync_to_hook.ended[0].final_url == ""

    async def _run_async() -> None:
        async_hook = _EndHook()
        async_ai = AsyncAIDriver(
            _AsyncClosedUrlDriver(close_after_step=True),  # type: ignore[arg-type]
            MockProvider(actions=[AgentAction(action=ActionType.WAIT, reason="wait")]),
            hooks=[async_hook],
        )
        with pytest.raises(MaxStepsExceededError):
            await async_ai.achieve("Reach checkout", max_steps=1)
        assert len(async_hook.ended) == 1
        assert async_hook.ended[0].final_url == "https://shop.example.test/after-click"

        async_to_drv = _AsyncClosedUrlDriver(close_after_step=False)
        async_to_drv._closed = True
        async_to_hook = _EndHook()
        async_to_ai = AsyncAIDriver(
            async_to_drv,  # type: ignore[arg-type]
            MockProvider(actions=[AgentAction(action=ActionType.WAIT, reason="wait")]),
            hooks=[async_to_hook],
        )
        with pytest.raises(GoalTimeoutError):
            await async_to_ai.achieve("Reach checkout", timeout_s=0.0)
        assert len(async_to_hook.ended) == 1
        assert async_to_hook.ended[0].final_url == ""

    asyncio.run(_run_async())

