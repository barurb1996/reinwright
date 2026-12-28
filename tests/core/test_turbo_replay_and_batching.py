"""Offline tests for Turbo Replay fast-path, until_url, anti-loop, and safe form batching."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from pydantic import BaseModel

from reinwright.core._agent_helpers import _url_matches
from reinwright.core.agent import AIDriver
from reinwright.core.driver import PlaywrightDriver
from reinwright.core.providers import MockProvider
from reinwright.exceptions import ReplayCacheError, ZeroTrustViolationError
from reinwright.harness.assertions import AssertionHarness
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AgentConfig,
    BoundingBox,
    CacheMode,
    ElementMark,
    PageSnapshot,
    StepRecord,
    TokenUsage,
)
from tests.conftest import FakeBrowserDriver, default_element_marks, make_png_bytes


class _SpyBrowserDriver(FakeBrowserDriver):
    """FakeBrowserDriver that records `snapshot` and `execute_action` turbo kwargs."""

    def __init__(self, *args: Any, fail_on_action: set[int] | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.snapshot_calls: list[dict[str, Any]] = []
        self.execute_calls: list[dict[str, Any]] = []
        self._fail_on_action = set(fail_on_action or ())

    def snapshot(
        self,
        *,
        include_screenshot: bool | None = None,
        annotate_som: bool | None = None,
    ) -> PageSnapshot:
        self.snapshot_calls.append(
            {
                "include_screenshot": include_screenshot,
                "annotate_som": annotate_som,
            }
        )
        encoded = (
            None
            if include_screenshot is False
            else PageSnapshot.encode_png(self._screenshot_png)
        )
        annotated = None if (include_screenshot is False or annotate_som is False) else encoded
        return PageSnapshot(
            url=self._url,
            title=self._title,
            viewport_width=160,
            viewport_height=100,
            marks=list(self._marks),
            text_excerpt=self._page_text,
            screenshot_b64=encoded,
            annotated_screenshot_b64=annotated,
        )

    def execute_action(
        self,
        action: AgentAction,
        marks: Sequence[ElementMark],
        *,
        capture_screenshot: bool | None = None,
    ) -> ActionOutcome:
        call_idx = len(self.execute_calls) + 1
        self.execute_calls.append(
            {
                "action": action,
                "capture_screenshot": capture_screenshot,
            }
        )
        if call_idx in self._fail_on_action:
            self.executed_actions.append(action)
            return ActionOutcome(
                success=False,
                error=f"Simulated failure on call {call_idx}",
                target_x=50.0,
                target_y=50.0,
                target_description="simulated-fail",
                url_after=self._url,
                duration_ms=5.0,
                screenshot_b64=(
                    None
                    if capture_screenshot is False
                    else PageSnapshot.encode_png(self._screenshot_png)
                ),
            )
        outcome = super().execute_action(action, marks)
        if capture_screenshot is False:
            return outcome.model_copy(update={"screenshot_b64": None})
        return outcome


class _ScriptedBatchProvider:
    """Deterministic provider exposing `decide_actions` for batching tests."""

    name = "scripted_batch"

    def __init__(self, batches: Sequence[Sequence[AgentAction]]) -> None:
        self._batches = [list(b) for b in batches]
        self.decide_actions_calls: list[dict[str, Any]] = []
        self.decide_action_calls: list[dict[str, Any]] = []
        self.last_token_usage: TokenUsage | None = None
        self.total_token_usage = TokenUsage(provider=self.name, model="batch-1")

    def _record_usage(self, pt: int = 100, ct: int = 25, cr: int = 40, cc: int = 10) -> None:
        u = TokenUsage(
            prompt_tokens=pt,
            completion_tokens=ct,
            total_tokens=pt + ct,
            cost_usd=0.001,
            model="batch-1",
            provider=self.name,
            cache_creation_tokens=cc,
            cache_read_tokens=cr,
        )
        self.last_token_usage = u
        self.total_token_usage = TokenUsage(
            prompt_tokens=self.total_token_usage.prompt_tokens + pt,
            completion_tokens=self.total_token_usage.completion_tokens + ct,
            total_tokens=self.total_token_usage.total_tokens + pt + ct,
            cost_usd=self.total_token_usage.cost_usd + 0.001,
            model="batch-1",
            provider=self.name,
            cache_creation_tokens=self.total_token_usage.cache_creation_tokens + cc,
            cache_read_tokens=self.total_token_usage.cache_read_tokens + cr,
        )

    def decide_actions(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
        max_actions: int = 4,
    ) -> list[AgentAction]:
        self.decide_actions_calls.append(
            {
                "goal": goal,
                "url": snapshot.url,
                "marks": list(snapshot.marks),
                "history": list(history),
                "context": context,
                "max_actions": max_actions,
            }
        )
        self._record_usage()
        if self._batches:
            return self._batches.pop(0)
        return [AgentAction(action=ActionType.DONE, reason="exhausted")]

    def decide_action(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
    ) -> AgentAction:
        self.decide_action_calls.append(
            {
                "goal": goal,
                "url": snapshot.url,
                "history": list(history),
                "context": context,
            }
        )
        self._record_usage(50, 10, 20, 5)
        if self._batches:
            batch = self._batches.pop(0)
            if batch:
                return batch[0]
        return AgentAction(action=ActionType.DONE, reason="single fallback")

    def extract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool = True,
    ) -> Any:
        return {}


class _OrderSummary(BaseModel):
    subtotal: float
    items: int


# ---------------------------------------------------------------------------
# 1. PlaywrightDriver snapshot/execute_action kwargs & keyboard delay=0
# ---------------------------------------------------------------------------


class TestPlaywrightDriverTurboHooks:
    def test_snapshot_and_execute_action_honor_screenshot_overrides_and_zero_type_delay(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        extract_calls: list[dict[str, Any]] = []

        def fake_extract(page: Any, **kwargs: Any) -> PageSnapshot:
            extract_calls.append(kwargs)
            return PageSnapshot(url="https://shop.example.com/login", marks=default_element_marks())

        monkeypatch.setattr("reinwright.core.driver.extract_page_snapshot", fake_extract)

        page = MagicMock()
        page.url = "https://shop.example.com/login"
        page.viewport_size = {"width": 1280, "height": 720}
        page.screenshot.return_value = make_png_bytes()

        driver = PlaywrightDriver(page, include_screenshots=True, annotate_som=True)

        # Default snapshot preserves driver defaults
        driver.snapshot()
        assert extract_calls[-1]["include_screenshot"] is True
        assert extract_calls[-1]["annotate_som"] is True

        # Turbo DOM-only snapshot overrides both flags
        driver.snapshot(include_screenshot=False, annotate_som=False)
        assert extract_calls[-1]["include_screenshot"] is False
        assert extract_calls[-1]["annotate_som"] is False

        # Use selector-less coordinate targets so keyboard fallback (delay=0) is exercised
        # consistently alongside capture_screenshot overrides regardless of locator-first dispatch.
        fill_outcome = driver.execute_action(
            AgentAction(action=ActionType.FILL, x=50.0, y=20.0, text="standard_user"),
            [],
            capture_screenshot=False,
        )
        assert fill_outcome.success is True
        assert fill_outcome.screenshot_b64 is None
        page.screenshot.assert_not_called()
        page.keyboard.type.assert_called_once_with("standard_user", delay=0)

        # TYPE also uses delay=0 and captures screenshot when capture_screenshot is omitted
        type_outcome = driver.execute_action(
            AgentAction(action=ActionType.TYPE, x=50.0, y=50.0, text="secret"),
            [],
        )
        assert type_outcome.success is True
        assert type_outcome.screenshot_b64 is not None
        assert page.screenshot.call_count == 1
        assert page.keyboard.type.call_args_list[-1].kwargs == {"delay": 0}


# ---------------------------------------------------------------------------
# 2. Turbo Replay Fast-Path (achieve & read)
# ---------------------------------------------------------------------------


class TestTurboReplayFastPath:
    def test_turbo_replay_skips_screenshots_and_step_delay_on_cache_hits(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cache_dir = tmp_path / "turbo-cache"

        # RECORD pass
        rec_driver = _SpyBrowserDriver(url="https://shop.example.com/login")
        rec_provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.FILL, mark_id=1, text="alice", reason="User"),
                AgentAction(action=ActionType.CLICK, mark_id=3, reason="Login"),
                AgentAction(action=ActionType.DONE, reason="Logged in"),
            ]
        )
        rec_ai = AIDriver(
            rec_driver,
            rec_provider,
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(cache_dir),
                step_delay_ms=0,
            ),
            test_name="test_turbo_hit",
        )
        assert rec_ai.achieve("Log in").completed is True

        # REPLAY pass with turbo_replay=True (default) and large step_delay_ms
        sleep_calls: list[float] = []
        monkeypatch.setattr("reinwright.core.agent.time.sleep", lambda s: sleep_calls.append(s))

        rep_driver = _SpyBrowserDriver(url="https://shop.example.com/login")
        rep_provider = MockProvider(actions=[])
        rep_ai = AIDriver(
            rep_driver,
            rep_provider,
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(cache_dir),
                step_delay_ms=500,
                turbo_replay=True,
            ),
            test_name="test_turbo_hit",
        )
        res = rep_ai.achieve("Log in")

        assert res.completed is True
        assert res.cache_hits == 3
        assert len(rep_provider.action_calls) == 0
        # Every snapshot was DOM-only
        assert rep_driver.snapshot_calls == [
            {"include_screenshot": False, "annotate_som": False},
            {"include_screenshot": False, "annotate_som": False},
            {"include_screenshot": False, "annotate_som": False},
        ]
        # Every executed action skipped post-action screenshot
        assert len(rep_driver.execute_calls) == 2
        assert all(c["capture_screenshot"] is False for c in rep_driver.execute_calls)
        # No step_delay_ms sleep on turbo replay hits
        assert sleep_calls == []
        # Step records have no heavy screenshots attached
        for step in res.steps:
            assert step.screenshot_b64 is None
            assert step.annotated_screenshot_b64 is None
            assert step.outcome.screenshot_b64 is None

    def test_turbo_replay_captures_screenshot_on_cache_miss_and_failed_action(
        self, tmp_path: Path
    ) -> None:
        cache_dir = tmp_path / "turbo-errors"

        # 1. Cache miss raises ReplayCacheError without taking a redundant discarded screenshot
        miss_driver = _SpyBrowserDriver(url="https://shop.example.com/login")
        miss_ai = AIDriver(
            miss_driver,
            MockProvider(),
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(cache_dir),
                turbo_replay=True,
                include_screenshots=True,
            ),
            test_name="missing_test",
        )
        with pytest.raises(ReplayCacheError):
            miss_ai.achieve("Uncached goal")

        assert miss_driver.snapshot_calls == [
            {"include_screenshot": False, "annotate_som": False},
        ]

        # 2. Failed action on cache hit captures on-demand failure screenshot
        rec_driver = _SpyBrowserDriver(url="https://shop.example.com/login")
        rec_ai = AIDriver(
            rec_driver,
            MockProvider(
                actions=[
                    AgentAction(action=ActionType.CLICK, mark_id=3, reason="Click"),
                    AgentAction(action=ActionType.DONE, reason="Done"),
                ]
            ),
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(cache_dir),
                step_delay_ms=0,
            ),
            test_name="failing_replay_step",
        )
        rec_ai.achieve("Click login")

        fail_driver = _SpyBrowserDriver(
            url="https://shop.example.com/login",
            fail_on_action={1},
        )
        fail_ai = AIDriver(
            fail_driver,
            MockProvider(),
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(cache_dir),
                step_delay_ms=0,
                turbo_replay=True,
                include_screenshots=True,
            ),
            test_name="failing_replay_step",
        )
        res = fail_ai.achieve("Click login")
        assert res.steps[0].outcome.success is False
        assert res.steps[0].annotated_screenshot_b64 is not None
        assert {"include_screenshot": True, "annotate_som": False} in fail_driver.snapshot_calls

    def test_turbo_replay_false_preserves_full_screenshots_and_step_delay(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cache_dir = tmp_path / "non-turbo"

        rec_ai = AIDriver(
            _SpyBrowserDriver(url="https://shop.example.com/login"),
            MockProvider(
                actions=[
                    AgentAction(action=ActionType.CLICK, mark_id=3, reason="Click"),
                    AgentAction(action=ActionType.DONE, reason="Done"),
                ]
            ),
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(cache_dir),
                step_delay_ms=0,
            ),
            test_name="full_replay",
        )
        rec_ai.achieve("Click login")

        sleep_calls: list[float] = []
        monkeypatch.setattr("reinwright.core.agent.time.sleep", lambda s: sleep_calls.append(s))

        rep_driver = _SpyBrowserDriver(url="https://shop.example.com/login")
        rep_ai = AIDriver(
            rep_driver,
            MockProvider(),
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(cache_dir),
                step_delay_ms=25,
                turbo_replay=False,
            ),
            test_name="full_replay",
        )
        res = rep_ai.achieve("Click login")

        assert res.completed is True
        assert rep_driver.snapshot_calls == [
            {"include_screenshot": None, "annotate_som": None},
            {"include_screenshot": None, "annotate_som": None},
        ]
        assert rep_driver.execute_calls[0]["capture_screenshot"] is None
        assert all(step.annotated_screenshot_b64 is not None for step in res.steps)
        assert len(sleep_calls) == 1

    def test_turbo_replay_settles_transient_spa_dom_after_click(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Turbo replay polls briefly when an SPA route renders stale marks right after a click."""
        cache_dir = tmp_path / "turbo-spa-settle"
        login_marks = default_element_marks()
        inventory_marks = [
            ElementMark(
                mark_id=1,
                tag="select",
                name="sort",
                selector="[data-test='sort']",
                bbox=BoundingBox(x=10, y=10, width=120, height=28),
            )
        ]

        class _SPATransitionDriver(_SpyBrowserDriver):
            def __init__(self, *, stale_reads_after_click: int = 0) -> None:
                super().__init__(url="https://shop.example.com/login")
                self._stale_remaining = 0
                self._stale_on_click = stale_reads_after_click
                self._on_inventory = False

            def execute_action(
                self,
                action: AgentAction,
                marks: Sequence[ElementMark],
                *,
                capture_screenshot: bool | None = None,
            ) -> ActionOutcome:
                out = super().execute_action(
                    action, marks, capture_screenshot=capture_screenshot
                )
                if action.action == ActionType.CLICK:
                    self._on_inventory = True
                    self._url = "https://shop.example.com/inventory"
                    self._stale_remaining = self._stale_on_click
                    return out.model_copy(update={"url_after": self._url})
                return out

            def snapshot(
                self,
                *,
                include_screenshot: bool | None = None,
                annotate_som: bool | None = None,
            ) -> PageSnapshot:
                self.snapshot_calls.append(
                    {"include_screenshot": include_screenshot, "annotate_som": annotate_som}
                )
                if self._on_inventory:
                    if self._stale_remaining > 0:
                        self._stale_remaining -= 1
                        marks = login_marks
                    else:
                        marks = inventory_marks
                else:
                    marks = login_marks
                encoded = (
                    None
                    if include_screenshot is False
                    else PageSnapshot.encode_png(self._screenshot_png)
                )
                return PageSnapshot(
                    url=self._url,
                    title="Shop",
                    marks=marks,
                    text_excerpt=self._page_text,
                    screenshot_b64=encoded,
                    annotated_screenshot_b64=(
                        None if (include_screenshot is False or annotate_som is False) else encoded
                    ),
                )

        # Record clean transition
        rec_ai = AIDriver(
            _SPATransitionDriver(stale_reads_after_click=0),
            MockProvider(
                actions=[
                    AgentAction(action=ActionType.CLICK, mark_id=3, reason="Login"),
                    AgentAction(
                        action=ActionType.SELECT,
                        mark_id=1,
                        text="Price",
                        reason="Sort",
                    ),
                    AgentAction(action=ActionType.DONE, reason="Done"),
                ]
            ),
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(cache_dir),
                step_delay_ms=0,
            ),
            test_name="spa_settle_test",
        )
        rec_res = rec_ai.achieve("Login and sort")
        assert rec_res.completed is True

        # Replay where the first post-click snapshot still exposes stale login marks
        sleep_calls: list[float] = []
        monkeypatch.setattr("reinwright.core.agent.time.sleep", lambda s: sleep_calls.append(s))

        rep_driver = _SPATransitionDriver(stale_reads_after_click=1)
        rep_ai = AIDriver(
            rep_driver,
            MockProvider(),
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(cache_dir),
                turbo_replay=True,
                step_delay_ms=150,
            ),
            test_name="spa_settle_test",
        )
        rep_res = rep_ai.achieve("Login and sort")
        assert rep_res.completed is True
        assert rep_res.cache_hits == 3
        assert len(sleep_calls) == 1

    def test_until_url_flushes_browser_paint_on_live_page(self, tmp_path: Path) -> None:
        """Reaching until_url flushes animation frames on Playwright-like page objects."""
        from tests.fakes import FakePage

        fake_page = FakePage(eval_result=True)
        eval_scripts = fake_page.evaluated_scripts

        class _NavDriver(_SpyBrowserDriver):
            def __init__(self) -> None:
                super().__init__(url="https://shop.example.com/checkout-step-two.html")
                self.page = fake_page

            def execute_action(
                self,
                action: AgentAction,
                marks: Sequence[ElementMark],
                *,
                capture_screenshot: bool | None = None,
            ) -> ActionOutcome:
                out = super().execute_action(
                    action, marks, capture_screenshot=capture_screenshot
                )
                self._url = "https://shop.example.com/checkout-complete.html"
                return out.model_copy(update={"url_after": self._url})

        ai = AIDriver(
            _NavDriver(),
            MockProvider(
                actions=[AgentAction(action=ActionType.CLICK, mark_id=3, reason="Finish")]
            ),
            config=AgentConfig(step_delay_ms=0, cache_dir=str(tmp_path)),
            test_name="paint_flush_test",
        )
        res = ai.achieve("Finish order", until_url="checkout-complete.html")
        assert res.completed is True
        assert any("requestAnimationFrame" in s for s in eval_scripts)

    def test_read_replay_and_heal_fast_path_skips_screenshots(self, tmp_path: Path) -> None:
        cache_dir = tmp_path / "turbo-read"

        rec_driver = _SpyBrowserDriver(
            url="https://shop.example.com/checkout",
            page_text="Order\nSubtotal: $29.99\nItems: 2",
        )
        rec_ai = AIDriver(
            rec_driver,
            MockProvider(extractions=[{"subtotal": 29.99, "items": 2}]),
            config=AgentConfig(cache_mode=CacheMode.RECORD, cache_dir=str(cache_dir)),
            test_name="turbo_read_test",
        )
        assert rec_ai.read("Read order", _OrderSummary) == _OrderSummary(subtotal=29.99, items=2)

        # REPLAY fast-path: DOM-only snapshot, zero screenshots, zero LLM calls
        rep_driver = _SpyBrowserDriver(
            url="https://shop.example.com/checkout",
            page_text="Order\nSubtotal: $54.25\nItems: 3",
        )
        rep_provider = MockProvider(extractions=[])
        rep_ai = AIDriver(
            rep_driver,
            rep_provider,
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(cache_dir),
                turbo_replay=True,
            ),
            test_name="turbo_read_test",
        )
        assert rep_ai.read("Read order", _OrderSummary) == _OrderSummary(subtotal=54.25, items=3)
        assert rep_provider.extract_calls == []
        assert rep_driver.snapshot_calls == [{"include_screenshot": False, "annotate_som": False}]

        # HEAL fallback on DOM mutation: DOM-only first, then refreshes with include_screenshot=True
        heal_driver = _SpyBrowserDriver(
            url="https://shop.example.com/checkout",
            page_text="Totally changed layout: USD 77.00 / Qty=4",
        )
        heal_provider = MockProvider(extractions=[{"subtotal": 77.0, "items": 4}])
        heal_ai = AIDriver(
            heal_driver,
            heal_provider,
            config=AgentConfig(
                cache_mode=CacheMode.HEAL,
                cache_dir=str(cache_dir),
                turbo_replay=True,
            ),
            test_name="turbo_read_test",
        )
        assert heal_ai.read("Read order", _OrderSummary) == _OrderSummary(subtotal=77.0, items=4)
        assert len(heal_provider.extract_calls) == 1
        assert heal_driver.snapshot_calls == [
            {"include_screenshot": False, "annotate_som": False},
            {"include_screenshot": True, "annotate_som": None},
        ]
        assert heal_provider.extract_calls[0]["snapshot"].screenshot_b64 is not None


# ---------------------------------------------------------------------------
# 3. until_url Stop Condition & Anti-Loop Detector & expect_url/require_url
# ---------------------------------------------------------------------------


class TestUntilUrlAndAntiLoop:
    def test_url_matches_substring_and_regex(self) -> None:
        url = "https://www.saucedemo.com/checkout-step-two.html"
        assert _url_matches(url, "checkout-step-two.html") is True
        assert _url_matches(url, r"checkout-step-(one|two)\.html$") is True
        assert _url_matches(url, "regex:checkout-step-two\\.html$") is True
        assert _url_matches(url, "checkout-complete.html") is False
        assert _url_matches(url, "") is False

    def test_until_url_stops_immediately_prevents_overshoot_and_replays_cleanly(
        self, tmp_path: Path
    ) -> None:
        cache_dir = tmp_path / "until-url-cache"

        def on_action(drv: FakeBrowserDriver, action: AgentAction, step_num: int) -> None:
            if action.action == ActionType.CLICK and action.mark_id == 3:
                if "checkout-step-one" in drv.current_url():
                    drv.set_state(url="https://shop.example.com/checkout-step-two.html")
                else:
                    drv.set_state(url="https://shop.example.com/checkout-complete.html")

        # RECORD: batch attempts to overshoot by clicking mark 3 twice (Continue then Finish)
        rec_driver = _SpyBrowserDriver(
            url="https://shop.example.com/checkout-step-one.html",
            on_action=on_action,
        )
        rec_provider = _ScriptedBatchProvider(
            batches=[
                [
                    AgentAction(action=ActionType.FILL, mark_id=1, text="Jane", reason="First"),
                    AgentAction(action=ActionType.CLICK, mark_id=3, reason="Continue"),
                    AgentAction(
                        action=ActionType.CLICK,
                        mark_id=3,
                        reason="Overshoot Finish button",
                    ),
                ]
            ]
        )
        rec_ai = AIDriver(
            rec_driver,
            rec_provider,
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(cache_dir),
                step_delay_ms=0,
            ),
            test_name="s3_checkout_stop",
        )
        rec_res = rec_ai.achieve(
            "Fill checkout info and continue to overview",
            until_url="checkout-step-two.html",
        )

        assert rec_res.completed is True
        assert rec_res.final_url == "https://shop.example.com/checkout-step-two.html"
        assert rec_res.steps_taken == 2
        assert "checkout-step-two.html" in rec_res.final_reason
        # Prompt context included STOP CONDITION
        sent_ctx = rec_provider.decide_actions_calls[0]["context"] or ""
        assert "STOP CONDITION:" in sent_ctx
        assert "checkout-step-two.html" in sent_ctx

        # REPLAY: replays the exact 2 steps with 0 LLM calls and stops at checkout-step-two.html
        rep_driver = _SpyBrowserDriver(
            url="https://shop.example.com/checkout-step-one.html",
            on_action=on_action,
        )
        rep_provider = MockProvider(actions=[])
        rep_ai = AIDriver(
            rep_driver,
            rep_provider,
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(cache_dir),
                step_delay_ms=0,
            ),
            test_name="s3_checkout_stop",
        )
        rep_res = rep_ai.achieve(
            "Fill checkout info and continue to overview",
            until_url="checkout-step-two.html",
        )
        assert rep_res.completed is True
        assert rep_res.steps_taken == 2
        assert rep_res.cache_hits == 2
        assert rep_res.final_url == "https://shop.example.com/checkout-step-two.html"
        assert rep_provider.action_calls == []

    def test_until_url_already_matched_returns_immediately_with_zero_steps(self) -> None:
        driver = _SpyBrowserDriver(url="https://shop.example.com/checkout-step-two.html")
        provider = MockProvider(
            actions=[AgentAction(action=ActionType.CLICK, mark_id=3, reason="Should not run")]
        )
        ai = AIDriver(driver, provider, config=AgentConfig(step_delay_ms=0))

        res = ai.achieve("Continue to overview", until_url="checkout-step-two.html")
        assert res.completed is True
        assert res.steps_taken == 0
        assert res.final_url == "https://shop.example.com/checkout-step-two.html"
        assert provider.action_calls == []
        assert driver.snapshot_calls == []

    def test_anti_loop_escalates_on_2_and_3_repeated_identical_actions(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.CLICK, mark_id=4, reason="Click dropdown 1"),
                AgentAction(action=ActionType.CLICK, mark_id=4, reason="Click dropdown 2"),
                AgentAction(action=ActionType.CLICK, mark_id=4, reason="Click dropdown 3"),
                AgentAction(action=ActionType.SELECT, mark_id=4, text="lohi", reason="Select opt"),
                AgentAction(action=ActionType.DONE, reason="Sorted"),
            ]
        )
        ai = AIDriver(
            fake_driver,
            provider,
            config=AgentConfig(max_steps=6, step_delay_ms=0),
        )
        res = ai.achieve("Sort products", context="Base context")

        assert res.completed is True
        assert len(provider.action_calls) == 5

        ctx_0 = provider.action_calls[0]["context"] or ""
        ctx_1 = provider.action_calls[1]["context"] or ""
        ctx_2 = provider.action_calls[2]["context"] or ""
        ctx_3 = provider.action_calls[3]["context"] or ""

        assert "LOOP WARNING" not in ctx_0
        assert "LOOP WARNING" not in ctx_1
        assert "LOOP WARNING" in ctx_2
        assert "CRITICAL LOOP WARNING" not in ctx_2
        assert "CRITICAL LOOP WARNING (3 repeats)" in ctx_3
        assert "CORRECTIVE STRATEGY REQUIRED" in ctx_3

        # 3-repeat also injects corrective hint into history passed to provider without mutating res.steps
        hist_3: list[StepRecord] = provider.action_calls[3]["history"]
        assert "LOOP DETECTED x3" in hist_3[-1].action.reason
        assert "LOOP DETECTED" not in res.steps[2].action.reason

    def test_expect_url_fail_fast_require_url_and_cache_token_aggregation(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        harness = AssertionHarness(fake_driver, test_name="url_and_tokens")
        assert harness.expect_url("/login", fail_fast=True).passed is True
        assert harness.require_url(r"/login$", regex=True).passed is True

        with pytest.raises(ZeroTrustViolationError):
            harness.expect_url("/checkout-step-two", fail_fast=True)

        with pytest.raises(ZeroTrustViolationError):
            harness.require_url("/checkout-complete")

        # Verify cache_creation_tokens and cache_read_tokens are preserved everywhere
        u1 = TokenUsage(
            prompt_tokens=100,
            completion_tokens=20,
            total_tokens=120,
            cost_usd=0.001,
            cache_creation_tokens=500,
            cache_read_tokens=0,
            model="claude-haiku-4-5",
            provider="anthropic",
        )
        u2 = TokenUsage(
            prompt_tokens=80,
            completion_tokens=15,
            total_tokens=95,
            cost_usd=0.0005,
            cache_creation_tokens=0,
            cache_read_tokens=500,
            model="claude-haiku-4-5",
            provider="anthropic",
        )
        summed = TokenUsage.sum([u1, u2])
        assert summed is not None
        assert summed.cache_creation_tokens == 500
        assert summed.cache_read_tokens == 500

        harness.on_token_usage(u1)
        harness.on_token_usage(u2)
        assert harness.token_usage is not None
        assert harness.token_usage.cache_creation_tokens == 500
        assert harness.token_usage.cache_read_tokens == 500

        step1 = StepRecord(
            step_index=1,
            goal="g",
            url_before="https://a",
            action=AgentAction(action=ActionType.CLICK, mark_id=1),
            outcome=ActionOutcome(success=True),
            token_usage=u1,
        )
        step2 = StepRecord(
            step_index=2,
            goal="g",
            url_before="https://a",
            action=AgentAction(action=ActionType.DONE),
            outcome=ActionOutcome(success=True),
            token_usage=u2,
        )
        agg = TokenUsage.sum([s.token_usage for s in (step1, step2) if s.token_usage is not None])
        assert agg is not None
        assert agg.cache_creation_tokens == 500
        assert agg.cache_read_tokens == 500


# ---------------------------------------------------------------------------
# 4. Safe Form Action Batching
# ---------------------------------------------------------------------------


class TestSafeFormActionBatching:
    def test_batching_enabled_by_default_and_replays_as_individual_steps(
        self, tmp_path: Path
    ) -> None:
        assert AgentConfig().enable_action_batching is True
        assert AgentConfig().batching_enabled is True
        assert AgentConfig(enable_action_batching=False).batching_enabled is False
        assert AgentConfig(enable_action_batching=False).batching_enabled is False

        cache_dir = tmp_path / "batch-cache"

        def on_action(drv: FakeBrowserDriver, action: AgentAction, step_num: int) -> None:
            if action.action == ActionType.CLICK and action.mark_id == 3:
                drv.set_state(url="https://shop.example.com/inventory")

        rec_driver = _SpyBrowserDriver(
            url="https://shop.example.com/login",
            on_action=on_action,
        )
        rec_provider = _ScriptedBatchProvider(
            batches=[
                [
                    AgentAction(action=ActionType.FILL, mark_id=1, text="alice", reason="User"),
                    AgentAction(action=ActionType.FILL, mark_id=2, text="pw", reason="Pass"),
                    AgentAction(action=ActionType.CLICK, mark_id=3, reason="Login"),
                ],
                [AgentAction(action=ActionType.DONE, reason="Logged in")],
            ]
        )
        # Default AgentConfig has batching enabled automatically
        rec_ai = AIDriver(
            rec_driver,
            rec_provider,
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(cache_dir),
                step_delay_ms=0,
            ),
            test_name="batch_login_flow",
        )
        rec_res = rec_ai.achieve("Log into shop", data={"password": "pw"})

        assert rec_res.completed is True
        assert rec_res.steps_taken == 4
        assert len(rec_provider.decide_actions_calls) == 2
        assert len(rec_provider.decide_action_calls) == 0

        # REPLAY replays all 4 steps independently with 0 LLM calls
        rep_driver = _SpyBrowserDriver(
            url="https://shop.example.com/login",
            on_action=on_action,
        )
        rep_provider = _ScriptedBatchProvider(batches=[])
        rep_ai = AIDriver(
            rep_driver,
            rep_provider,
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(cache_dir),
                step_delay_ms=0,
            ),
            test_name="batch_login_flow",
        )
        rep_res = rep_ai.achieve("Log into shop", data={"password": "pw"})

        assert rep_res.completed is True
        assert rep_res.steps_taken == 4
        assert rep_res.cache_hits == 4
        assert rep_res.final_url == "https://shop.example.com/inventory"
        assert rep_provider.decide_actions_calls == []
        assert rep_provider.decide_action_calls == []

    def test_select_inside_batch_clears_remaining_pending_actions(self) -> None:
        driver = _SpyBrowserDriver(url="https://shop.example.com/inventory")
        provider = _ScriptedBatchProvider(
            batches=[
                [
                    AgentAction(action=ActionType.FILL, mark_id=1, text="query", reason="Filter"),
                    AgentAction(action=ActionType.SELECT, mark_id=4, text="lohi", reason="Sort"),
                    AgentAction(
                        action=ActionType.CLICK,
                        mark_id=3,
                        reason="Must be dropped after SELECT re-renders DOM",
                    ),
                ],
                [AgentAction(action=ActionType.DONE, reason="Re-planned after SELECT")],
            ]
        )
        ai = AIDriver(driver, provider, config=AgentConfig(step_delay_ms=0))
        res = ai.achieve("Filter and sort inventory")

        assert res.completed is True
        assert len(provider.decide_actions_calls) == 2
        assert [a.action for a in driver.executed_actions] == [
            ActionType.FILL,
            ActionType.SELECT,
        ]

    def test_stale_mark_id_change_clears_batch_and_replans(self, tmp_path: Path) -> None:
        cache_dir = tmp_path / "stale-batch"

        def mutate_marks_on_first_fill(
            drv: FakeBrowserDriver, action: AgentAction, step_num: int
        ) -> None:
            if step_num == 1:
                # Re-render DOM: mark_id=2 changes selector/tag so queued FILL(mark=2) is stale!
                drv._marks = [
                    drv._marks[0],
                    ElementMark(
                        mark_id=2,
                        tag="button",
                        role="button",
                        name="Delete Account",
                        text="Delete Account",
                        selector="#delete-account-btn",
                        bbox=BoundingBox(x=20.0, y=50.0, width=100.0, height=24.0),
                    ),
                    drv._marks[2],
                    drv._marks[3],
                ]

        driver = _SpyBrowserDriver(
            url="https://shop.example.com/form",
            on_action=mutate_marks_on_first_fill,
        )
        provider = _ScriptedBatchProvider(
            batches=[
                [
                    AgentAction(action=ActionType.FILL, mark_id=1, text="alice", reason="User"),
                    AgentAction(
                        action=ActionType.FILL,
                        mark_id=2,
                        text="secret",
                        reason="Stale password mark",
                    ),
                ],
                [AgentAction(action=ActionType.DONE, reason="Re-planned after DOM mutation")],
            ]
        )
        ai = AIDriver(
            driver,
            provider,
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(cache_dir),
                step_delay_ms=0,
            ),
            test_name="stale_mark_guardrail",
        )
        res = ai.achieve("Fill form safely")

        assert res.completed is True
        # Stale mark_id=2 action was NEVER executed; fresh LLM planning ran instead
        assert len(driver.executed_actions) == 1
        assert driver.executed_actions[0].mark_id == 1
        assert len(provider.decide_actions_calls) == 2

    def test_non_batchable_actions_are_not_queued_into_pending_batch(self) -> None:
        driver = _SpyBrowserDriver(url="https://shop.example.com/list")
        provider = _ScriptedBatchProvider(
            batches=[
                [
                    AgentAction(action=ActionType.FILL, mark_id=1, text="item", reason="Search"),
                    AgentAction(action=ActionType.SCROLL, direction="down", amount=300),
                    AgentAction(action=ActionType.CLICK, mark_id=3, reason="Should wait"),
                ],
                [AgentAction(action=ActionType.DONE, reason="Fresh plan before scroll")],
            ]
        )
        ai = AIDriver(driver, provider, config=AgentConfig(step_delay_ms=0))
        res = ai.achieve("Search and scroll")

        assert res.completed is True
        assert [a.action for a in driver.executed_actions] == [ActionType.FILL]
        assert len(provider.decide_actions_calls) == 2
