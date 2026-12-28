"""Stage 1 (P0 Hardening) regression tests for core agent, replay cache, extraction, loop guard, and providers."""

from __future__ import annotations

import json
import os
import stat
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest

from reinwright.core._agent_helpers import _url_matches
from reinwright.core.agent import AIDriver
from reinwright.core.extraction_recipes import (
    anchor_in_text,
    coerce_float_string,
    execute_extraction_recipe,
    synthesize_extraction_recipe,
)
from reinwright.core.loop_guard import (
    apply_loop_guard,
    count_consecutive_repeats,
    count_oscillation_cycles,
    step_repeat_signature,
)
from reinwright.core.providers import GeminiProvider, MockProvider, OpenAIProvider
from reinwright.core.providers.base import parse_agent_action, parse_json_payload
from reinwright.core.replay_cache import (
    FileLock,
    ReplayCacheStore,
    compute_mark_similarity,
    element_fingerprint,
    find_matching_mark,
    sanitize_test_name,
)
from reinwright.exceptions import ProviderError, ReplayCacheError
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AgentConfig,
    BoundingBox,
    CacheMode,
    ElementMark,
    PageSnapshot,
    ProviderConfig,
    ProviderName,
    StepRecord,
)
from tests.conftest import FakeBrowserDriver, default_element_marks


def _make_mark(
    mark_id: int,
    *,
    tag: str = "button",
    role: str = "button",
    name: str = "Add to Cart",
    text: str = "Add to Cart",
    selector: str = "button.add-to-cart",
    context: str = "",
) -> ElementMark:
    return ElementMark(
        mark_id=mark_id,
        tag=tag,
        role=role,
        name=name,
        text=text,
        selector=selector,
        context=context,
        bbox=BoundingBox(x=10.0, y=10.0 * mark_id, width=100.0, height=30.0),
    )


def _make_step(
    step_index: int,
    action: AgentAction,
    *,
    url_before: str = "https://shop.example.com/list",
    url_after: str | None = None,
) -> StepRecord:
    return StepRecord(
        step_index=step_index,
        goal="Complete task",
        url_before=url_before,
        url_after=url_before if url_after is None else url_after,
        action=action,
        outcome=ActionOutcome(success=True),
    )


# ---------------------------------------------------------------------------
# 1. ReplayCacheStore & FileLock P0 fixes
# ---------------------------------------------------------------------------


class TestStage1ReplayCacheAndFileLock:
    def test_read_paths_succeed_on_readonly_dir_without_creating_lockfiles(
        self, tmp_path: Path
    ) -> None:
        cache_dir = tmp_path / "ro-cache"
        store = ReplayCacheStore(cache_dir)
        test_name = "tests/test_ro.py::test_readonly_reads"
        marks = default_element_marks()
        key = store.compute_key(
            goal="Sign in",
            url="https://app.example.com/login",
            step_index=1,
            marks=marks,
        )
        action = AgentAction(action=ActionType.CLICK, mark_id=3, reason="Login")
        store.put_action(
            test_name,
            key,
            action,
            marks=marks,
            goal="Sign in",
            url="https://app.example.com/login",
            step_index=1,
        )
        ext_key = store.compute_extraction_key(
            prompt="Read total",
            url="https://app.example.com/login",
            schema_json={"type": "object"},
        )
        store.put_extraction(
            test_name,
            ext_key,
            {"version": 1, "wrapped": False, "fields": {"total": {"kind": "float"}}},
        )

        # Ensure no lock files remain after writes
        assert not list(cache_dir.glob("*.lock"))

        # Make cache directory and file strictly read-only
        cache_file = store.path_for(test_name)
        os.chmod(cache_file, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        os.chmod(
            cache_dir,
            stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH,
        )
        try:
            assert store.get_action(test_name, key) == action
            meta = store.get_entry_meta(test_name, key)
            assert meta is not None
            assert meta["target_fingerprint"]["selector"] == "#login-btn"

            fuzzy = store.find_fuzzy_action(
                test_name,
                goal="Sign in",
                url="https://app.example.com/login",
                step_index=1,
                marks=[m.model_copy(update={"mark_id": m.mark_id + 10}) for m in marks],
            )
            assert fuzzy is not None
            assert fuzzy.mark_id == 13

            recipe = store.get_extraction(test_name, ext_key)
            assert recipe is not None
            assert recipe["version"] == 1

            # Missing test lookup on read-only dir also returns None without error
            assert store.get_action("nonexistent_test", "k") is None
            assert not list(cache_dir.glob("*.lock"))
        finally:
            os.chmod(cache_dir, stat.S_IRWXU)
            os.chmod(cache_file, stat.S_IRUSR | stat.S_IWUSR)

    def test_file_lock_toctou_unlink_if_owned_never_unlinks_other_or_empty_lock(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "cache.json"
        lock = FileLock(target, timeout_s=1.0, stale_after_s=30.0)
        lock.acquire()
        orig_stat = os.lstat(lock.lock_path)
        orig_identity = (orig_stat.st_dev, orig_stat.st_ino)
        orig_token = lock.lock_path.read_text(encoding="ascii").strip()

        # Simulate another process replacing lock_path with a brand-new empty lockfile
        # (different inode, empty content before os.write finishes)
        lock.lock_path.unlink()
        new_fd = os.open(str(lock.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(new_fd)
        new_stat = os.lstat(lock.lock_path)

        # Calling _unlink_if_owned with original token/identity MUST NOT delete the new lock!
        lock._unlink_if_owned(orig_token, orig_identity)
        assert lock.lock_path.exists()
        assert os.lstat(lock.lock_path).st_ino == new_stat.st_ino

        # Even without identity, empty content must NOT match expected_token!
        lock._unlink_if_owned(orig_token, None)
        assert lock.lock_path.exists()

        # Release must also leave the other process's fresh lock untouched
        lock.release()
        assert lock.lock_path.exists()
        lock.lock_path.unlink()

    def test_file_lock_stale_recovery_aborts_if_replaced_before_unlink(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "race.json"
        lock = FileLock(target, timeout_s=1.0, stale_after_s=1.0)
        lock.lock_path.write_text("999999:1:1\n", encoding="ascii")
        old_ts = time.time() - 60.0
        os.utime(lock.lock_path, (old_ts, old_ts))

        # Inject a race where another process replaces the stale lock with a fresh one
        # between stat1 and acquiring the .reaping sentinel
        real_open = os.open
        replaced = False

        def racing_open(path: str, flags: int, mode: int = 0o777) -> int:
            nonlocal replaced
            if not replaced and path.endswith(".reaping"):
                replaced = True
                lock.lock_path.unlink()
                lock.lock_path.write_text("888888:2:2\n", encoding="ascii")
            return real_open(path, flags, mode)

        monkeypatch.setattr(os, "open", racing_open)
        assert lock._try_clear_stale_lock() is False
        assert lock.lock_path.exists()
        assert lock.lock_path.read_text(encoding="ascii").strip() == "888888:2:2"
        assert not Path(f"{lock.lock_path}.reaping").exists()

    def test_element_fingerprint_and_similarity_disambiguate_by_context(
        self, tmp_path: Path
    ) -> None:
        backpack_btn = _make_mark(1, context="Sauce Labs Backpack $29.99")
        bike_btn = _make_mark(2, context="Sauce Labs Bike Light $9.99")
        shirt_btn = _make_mark(3, context="Sauce Labs Bolt T-Shirt $15.99")

        fp = element_fingerprint(bike_btn)
        assert fp["context"] == "Sauce Labs Bike Light $9.99"

        sim_same = compute_mark_similarity(bike_btn, bike_btn.model_copy(update={"mark_id": 7}))
        sim_other = compute_mark_similarity(bike_btn, backpack_btn)
        assert sim_same == pytest.approx(1.0)
        assert sim_same > sim_other

        # Shifted mark_ids on replay: identical buttons in different cards
        reordered = [
            backpack_btn.model_copy(update={"mark_id": 10}),
            shirt_btn.model_copy(update={"mark_id": 11}),
            bike_btn.model_copy(update={"mark_id": 12}),
        ]
        matched = find_matching_mark(fp, reordered)
        assert matched is not None
        assert matched.mark_id == 12
        assert matched.context == "Sauce Labs Bike Light $9.99"

        # End-to-end ReplayCacheStore.find_fuzzy_action picks the exact card button
        store = ReplayCacheStore(tmp_path)
        key = store.compute_key(
            goal="Add bike light to cart",
            url="https://shop.example.com/inventory",
            step_index=1,
            marks=[backpack_btn, bike_btn, shirt_btn],
        )
        store.put_action(
            "test_card_context",
            key,
            AgentAction(action=ActionType.CLICK, mark_id=2, reason="Add bike light"),
            marks=[backpack_btn, bike_btn, shirt_btn],
            goal="Add bike light to cart",
            url="https://shop.example.com/inventory",
            step_index=1,
        )
        resolved = store.find_fuzzy_action(
            "test_card_context",
            goal="Add bike light to cart",
            url="https://shop.example.com/inventory",
            step_index=1,
            marks=reordered,
        )
        assert resolved is not None
        assert resolved.mark_id == 12

    def test_sanitize_test_name_hash_and_collision_free_cache_paths(
        self, tmp_path: Path
    ) -> None:
        name_a = "tests/a.py::test_x[a/b]"
        name_b = "tests/a.py::test_x[a_b]"
        name_c = "tests/a.py::test_one"
        name_d = "tests_a.py_test_one"

        # Explicit include_hash=True always appends deterministic hash suffix
        h_a = sanitize_test_name(name_a, include_hash=True)
        h_b = sanitize_test_name(name_b, include_hash=True)
        assert h_a != h_b
        assert h_a == sanitize_test_name(name_a, include_hash=True)

        # ReplayCacheStore.path_for produces distinct files for all colliding names
        store = ReplayCacheStore(tmp_path)
        assert store.path_for(name_a) != store.path_for(name_b)
        assert store.path_for(name_c) != store.path_for(name_d)

        act_a = AgentAction(action=ActionType.CLICK, mark_id=1, reason="A")
        act_b = AgentAction(action=ActionType.CLICK, mark_id=2, reason="B")
        store.put_action(name_a, "k1", act_a)
        store.put_action(name_b, "k1", act_b)
        assert store.get_action(name_a, "k1") == act_a
        assert store.get_action(name_b, "k1") == act_b

        # Backward-compatible read of pre-existing legacy unhashed cache file
        legacy_name = "legacy_test_case"
        legacy_path = tmp_path / f"{sanitize_test_name(legacy_name)}.json"
        legacy_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "test_name": legacy_name,
                    "entries": {"k_leg": act_a.model_dump(mode="json")},
                }
            ),
            encoding="utf-8",
        )
        assert store.get_action(legacy_name, "k_leg") == act_a


# ---------------------------------------------------------------------------
# 2. Extraction Recipes P0 fixes
# ---------------------------------------------------------------------------


class TestStage1ExtractionRecipes:
    def test_anchor_in_text_never_returns_unverified_broken_spec(self) -> None:
        # Repeated 3-line blocks: single-line ("Value: ") AND 2-line lookback
        # ("Header\nSpacer\nValue: ") both capture "10" first instead of "20".
        ambiguous_text = "Header\nSpacer\nValue: 10\nHeader\nSpacer\nValue: 20"
        spec = anchor_in_text(ambiguous_text, ["20"], "int")
        # Must return None rather than a broken spec that silently captures "10"!
        assert spec is None

        # When a later occurrence of the needle CAN be uniquely anchored, advance and find it!
        mixed_text = "Header\nSpacer\nValue: 10\nHeader\nSpacer\nValue: 20\nTarget Price: 20"
        spec2 = anchor_in_text(mixed_text, ["20"], "int")
        assert spec2 is not None
        assert "Target Price" in spec2["prefix"]

    def test_execute_extraction_recipe_falls_back_from_dom_to_text_spec(self) -> None:
        recipe = {
            "version": 1,
            "wrapped": False,
            "fields": {
                "total": {
                    "kind": "float",
                    "dom": {
                        "selector": "#stale-price",
                        "prefix": "Total: $",
                        "suffix": "",
                        "pattern": r"(?<!\d)(-?(?:\d+(?:\.\d+)?))(?!\d)",
                    },
                    "text": {
                        "prefix": "Order Total: $",
                        "suffix": "",
                        "pattern": r"(?<!\d)(-?(?:\d+(?:\.\d+)?))(?!\d)",
                    },
                }
            },
        }
        snapshot = PageSnapshot(
            url="https://shop.example.com/checkout",
            text_excerpt="Summary\nOrder Total: $42.75\nThanks",
        )

        # Case A: DOM selector not found -> falls back cleanly to live text_spec
        missing_page = MagicMock()
        missing_page.evaluate.return_value = {"found": False, "text": ""}
        assert execute_extraction_recipe(recipe, page=missing_page, snapshot=snapshot) == {
            "total": 42.75
        }

        # Case B: DOM selector found, but DOM text no longer matches anchor -> falls back to text_spec
        drifted_page = MagicMock()
        drifted_page.evaluate.return_value = {"found": True, "text": "Unrelated widget text"}
        assert execute_extraction_recipe(recipe, page=drifted_page, snapshot=snapshot) == {
            "total": 42.75
        }

        # Case C: Both DOM and text fail -> raises ValueError
        broken_snap = PageSnapshot(url="https://shop.example.com/checkout", text_excerpt="Empty")
        with pytest.raises(ValueError, match="Cached DOM selector"):
            execute_extraction_recipe(recipe, page=missing_page, snapshot=broken_snap)

    def test_safe_eu_us_float_parsing_without_1000x_corruption(self) -> None:
        # Unambiguous US decimals with 3 fractional digits are NEVER multiplied by 1000
        assert coerce_float_string("1.234") == pytest.approx(1.234)
        assert coerce_float_string("12.345") == pytest.approx(12.345)
        assert coerce_float_string("100.000") == pytest.approx(100.0)
        # Leading-zero comma decimals are NEVER treated as thousands separators
        assert coerce_float_string("00,123") == pytest.approx(0.123)
        assert coerce_float_string("01,234") == pytest.approx(1.234)
        # Mixed US/EU separators and multi-group thousands still parse cleanly
        assert coerce_float_string("1,234.56") == pytest.approx(1234.56)
        assert coerce_float_string("1.234,56") == pytest.approx(1234.56)
        assert coerce_float_string("1,234,567") == pytest.approx(1234567.0)
        assert coerce_float_string("1.234.567") == pytest.approx(1234567.0)
        # Explicit decimal_sep disambiguates single-separator 3-digit values
        assert coerce_float_string("1,234", decimal_sep=",") == pytest.approx(1.234)
        assert coerce_float_string("1.234", decimal_sep=",") == pytest.approx(1234.0)
        assert coerce_float_string("1.234", decimal_sep=".") == pytest.approx(1.234)
        assert coerce_float_string("1,234", decimal_sep=".") == pytest.approx(1234.0)

        # Malformed leading-zero thousands groups are rejected
        for bad in ("0,123.45", "0.123,45", "0.123.456", "0,123,456", "0 123.45"):
            with pytest.raises(ValueError):
                coerce_float_string(bad)

        # End-to-end EU decimal recipe: 2-decimal record -> 3-decimal live replay (no 1000x bug!)
        rec_snap = PageSnapshot(url="https://eu.shop/item", text_excerpt="Gewicht: 1,25 kg")
        recipe = synthesize_extraction_recipe(
            validated_serializable={"weight": 1.25},
            wrapped=False,
            page=None,
            snapshot=rec_snap,
        )
        assert recipe is not None
        rep_snap = PageSnapshot(url="https://eu.shop/item", text_excerpt="Gewicht: 1,250 kg")
        assert execute_extraction_recipe(recipe, page=None, snapshot=rep_snap) == {
            "weight": pytest.approx(1.25)
        }

        # End-to-end EU 3-decimal record ("1,234" = 1.234)
        rec_snap3 = PageSnapshot(url="https://eu.shop/item", text_excerpt="Gewicht: 1,234 kg")
        recipe3 = synthesize_extraction_recipe(
            validated_serializable={"weight": 1.234},
            wrapped=False,
            page=None,
            snapshot=rec_snap3,
        )
        assert recipe3 is not None
        rep_snap3 = PageSnapshot(url="https://eu.shop/item", text_excerpt="Gewicht: 2,345 kg")
        assert execute_extraction_recipe(recipe3, page=None, snapshot=rep_snap3) == {
            "weight": pytest.approx(2.345)
        }


# ---------------------------------------------------------------------------
# 3. AIDriver P0 fixes (batch drift in OFF, HEAL, cache miss, _url_matches)
# ---------------------------------------------------------------------------


class _BatchProviderStub:
    name = "batch_stub"

    def __init__(self, batches: Sequence[Sequence[AgentAction]]) -> None:
        self._batches = [list(b) for b in batches]
        self.calls: list[dict[str, Any]] = []

    def decide_actions(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
        max_actions: int = 4,
    ) -> list[AgentAction]:
        self.calls.append({"snapshot": snapshot, "history": list(history), "context": context})
        if self._batches:
            return self._batches.pop(0)
        return [AgentAction(action=ActionType.DONE, reason="done")]

    def decide_action(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
    ) -> AgentAction:
        return AgentAction(action=ActionType.DONE, reason="done")

    def extract(self, **kwargs: Any) -> Any:
        return {}


class _SnapshotCountingDriver(FakeBrowserDriver):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.snapshot_calls: list[dict[str, Any]] = []

    def snapshot(
        self,
        *,
        include_screenshot: bool | None = None,
        annotate_som: bool | None = None,
    ) -> PageSnapshot:
        self.snapshot_calls.append(
            {"include_screenshot": include_screenshot, "annotate_som": annotate_som}
        )
        return super().snapshot()


class TestStage1AgentHardening:
    def test_execute_batch_checks_dom_drift_in_cache_mode_off(self) -> None:
        def mutate_mark_2(drv: FakeBrowserDriver, action: AgentAction, step_num: int) -> None:
            if step_num == 1:
                drv._marks = [
                    drv._marks[0],
                    ElementMark(
                        mark_id=2,
                        tag="button",
                        role="button",
                        name="Delete Account",
                        text="Delete Account",
                        selector="#delete-account",
                        bbox=BoundingBox(x=10.0, y=50.0, width=100.0, height=24.0),
                    ),
                    drv._marks[2],
                    drv._marks[3],
                ]

        driver = FakeBrowserDriver(url="https://app.example.com/form", on_action=mutate_mark_2)
        provider = _BatchProviderStub(
            batches=[
                [
                    AgentAction(action=ActionType.FILL, mark_id=1, text="alice", reason="User"),
                    AgentAction(
                        action=ActionType.FILL,
                        mark_id=2,
                        text="pw",
                        reason="Must be aborted on drift",
                    ),
                ],
                [AgentAction(action=ActionType.DONE, reason="Replanned safely")],
            ]
        )
        ai = AIDriver(
            driver,
            provider,
            config=AgentConfig(
                cache_mode=CacheMode.OFF,
                enable_action_batching=True,
                step_delay_ms=0,
            ),
        )
        res = ai.achieve("Fill form safely")
        assert res.completed is True
        assert len(driver.executed_actions) == 1
        assert driver.executed_actions[0].mark_id == 1
        assert len(provider.calls) == 2

    def test_heal_saves_remapped_action_back_to_cache(self, tmp_path: Path) -> None:
        store = ReplayCacheStore(tmp_path)
        marks = default_element_marks()
        url = "https://app.example.com/login"
        k1 = store.compute_key(goal="Click login", url=url, step_index=1, marks=marks)
        k2 = store.compute_key(goal="Click login", url=url, step_index=2, marks=marks)

        # Seed step 1 with a stale mark_id=999 whose target_fingerprint matches mark_id=3 (#login-btn)
        login_mark = next(m for m in marks if m.mark_id == 3)
        store.put_action(
            "heal_remap_test",
            k1,
            AgentAction(action=ActionType.CLICK, mark_id=999, reason="Stale mark id"),
            target_mark=login_mark,
            goal="Click login",
            url=url,
            step_index=1,
        )
        store.put_action(
            "heal_remap_test",
            k2,
            AgentAction(action=ActionType.DONE, reason="Done"),
            goal="Click login",
            url=url,
            step_index=2,
        )

        # HEAL remaps 999 -> 3 using fingerprint without calling LLM and saves mark_id=3 back to cache!
        heal_driver = FakeBrowserDriver(url=url, marks=marks)
        heal_provider = MockProvider(
            actions=[AgentAction(action=ActionType.FAIL, reason="Must not invoke LLM")]
        )
        ai_heal = AIDriver(
            heal_driver,
            heal_provider,
            config=AgentConfig(
                cache_mode=CacheMode.HEAL,
                cache_dir=str(tmp_path),
                step_delay_ms=0,
            ),
            test_name="heal_remap_test",
        )
        res = ai_heal.achieve("Click login")
        assert res.completed is True
        assert len(heal_provider.action_calls) == 0
        # Failed mark_id=999 was attempted first, then remapped mark_id=3 succeeded
        assert [a.mark_id for a in heal_driver.executed_actions] == [999, 3]

        # Verify cache file was updated directly at k1 with remapped mark_id=3
        updated_cached = store.get_action("heal_remap_test", k1)
        assert updated_cached is not None
        assert updated_cached.mark_id == 3

    def test_heal_preserves_failed_attempts_in_history_and_refreshes_snapshot_for_llm(
        self, tmp_path: Path
    ) -> None:
        store = ReplayCacheStore(tmp_path)
        url = "https://app.example.com/login"

        class _MutatingFailDriver(_SnapshotCountingDriver):
            def execute_action(
                self,
                action: AgentAction,
                marks: Sequence[ElementMark],
                *,
                capture_screenshot: bool | None = None,
            ) -> ActionOutcome:
                if action.mark_id == 999:
                    # Simulate a failed cached attempt that mutates the live DOM/page text
                    self.set_state(page_text="ERROR BANNER: Stale button clicked; new modal open")
                    return ActionOutcome(
                        success=False,
                        error="Element mark_id=999 not found",
                        url_after=self._url,
                        duration_ms=4.0,
                    )
                return super().execute_action(action, marks)

        driver = _MutatingFailDriver(url=url, page_text="Initial login page")
        marks = driver.snapshot().marks
        driver.snapshot_calls.clear()

        k1 = store.compute_key(goal="Sign in", url=url, step_index=1, marks=marks)
        store.put_action(
            "heal_history_snap_test",
            k1,
            AgentAction(action=ActionType.CLICK, mark_id=999, reason="Broken cached click"),
            goal="Sign in",
            url=url,
            step_index=1,
        )

        provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.CLICK, mark_id=3, reason="Click real Login"),
                AgentAction(action=ActionType.DONE, reason="Done"),
            ]
        )
        ai = AIDriver(
            driver,
            provider,
            config=AgentConfig(
                cache_mode=CacheMode.HEAL,
                cache_dir=str(tmp_path),
                step_delay_ms=0,
            ),
            test_name="heal_history_snap_test",
        )
        res = ai.achieve("Sign in")
        assert res.completed is True
        assert len(provider.action_calls) == 2

        first_call = provider.action_calls[0]
        # 1. Failed cached attempt MUST be present in history passed to LLM
        failed_hist: list[StepRecord] = first_call["history"]
        assert len(failed_hist) == 1
        assert failed_hist[0].action.mark_id == 999
        assert failed_hist[0].outcome.success is False
        assert "999" in (failed_hist[0].outcome.error or "")
        # 2. Snapshot passed to LLM MUST be fresh (reflecting post-failure DOM mutation)
        assert "ERROR BANNER" in first_call["snapshot"].text_excerpt

    def test_turbo_replay_cache_miss_does_not_take_redundant_discarded_snapshot(
        self, tmp_path: Path
    ) -> None:
        driver = _SnapshotCountingDriver(url="https://shop.example.com/login")
        ai = AIDriver(
            driver,
            MockProvider(),
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(tmp_path),
                turbo_replay=True,
                include_screenshots=True,
            ),
            test_name="no_redundant_miss_snap",
        )
        with pytest.raises(ReplayCacheError):
            ai.achieve("Uncached goal")

        # Exactly ONE snapshot taken for step lookup — no discarded second screenshot call
        assert driver.snapshot_calls == [{"include_screenshot": False, "annotate_som": False}]

    def test_url_matches_does_not_treat_plain_dots_as_regex_wildcards(self) -> None:
        assert _url_matches("https://example.com/dashboard", "example.com") is True
        assert _url_matches("https://exampleXcom/dashboard", "example.com") is False
        assert _url_matches("https://shop.test/checkout-step-twoXhtml", "checkout-step-two.html") is False
        assert _url_matches("https://shop.test/searchq=1", "search?q=1") is False
        assert _url_matches("https://shop.test/search?q=1", "search?q=1") is True
        # Explicit regex: prefix and standard regex metacharacters still work
        assert _url_matches("https://exampleXcom/dashboard", "regex:example.com") is True
        assert _url_matches("https://shop.test/checkout-step-two.html", r"checkout-step-(one|two)\.html$") is True


# ---------------------------------------------------------------------------
# 4. Loop Guard P0 fixes
# ---------------------------------------------------------------------------


class TestStage1LoopGuard:
    def test_step_repeat_signature_includes_extended_action_fields(self) -> None:
        s_tab = _make_step(1, AgentAction(action=ActionType.PRESS, key="Tab"))
        s_enter = _make_step(2, AgentAction(action=ActionType.PRESS, key="Enter"))
        assert step_repeat_signature(s_tab) != step_repeat_signature(s_enter)
        assert count_consecutive_repeats([s_tab, s_enter], s_tab.url_before) == 1

        s_down = _make_step(1, AgentAction(action=ActionType.SCROLL, direction="down", amount=400))
        s_up = _make_step(2, AgentAction(action=ActionType.SCROLL, direction="up", amount=400))
        s_down_big = _make_step(3, AgentAction(action=ActionType.SCROLL, direction="down", amount=800))
        assert step_repeat_signature(s_down) != step_repeat_signature(s_up)
        assert step_repeat_signature(s_down) != step_repeat_signature(s_down_big)

        s_nav1 = _make_step(1, AgentAction(action=ActionType.NAVIGATE, url="https://a.test/1"))
        s_nav2 = _make_step(2, AgentAction(action=ActionType.NAVIGATE, url="https://a.test/2"))
        assert step_repeat_signature(s_nav1) != step_repeat_signature(s_nav2)

        s_dnd1 = _make_step(1, AgentAction(action=ActionType.DRAG_AND_DROP, mark_id=1, target_mark_id=2))
        s_dnd2 = _make_step(2, AgentAction(action=ActionType.DRAG_AND_DROP, mark_id=1, target_mark_id=3))
        assert step_repeat_signature(s_dnd1) != step_repeat_signature(s_dnd2)

        s_tab0 = _make_step(1, AgentAction(action=ActionType.SWITCH_TAB, tab_index=0))
        s_tab1 = _make_step(2, AgentAction(action=ActionType.SWITCH_TAB, tab_index=1))
        assert step_repeat_signature(s_tab0) != step_repeat_signature(s_tab1)

        # Identical scroll actions still count as consecutive repeats
        s_down_dup = _make_step(2, AgentAction(action=ActionType.SCROLL, direction="down", amount=400))
        assert count_consecutive_repeats([s_down, s_down_dup], s_down.url_before) == 2

    def test_two_step_oscillation_detection_a_b_a_b(self) -> None:
        url = "https://shop.example.com/list"
        act_a = AgentAction(action=ActionType.CLICK, mark_id=1, reason="Open filter")
        act_b = AgentAction(action=ActionType.CLICK, mark_id=2, reason="Close filter")

        two_steps = [_make_step(1, act_a), _make_step(2, act_b)]
        assert count_oscillation_cycles(two_steps, url) == 0

        four_steps = [
            _make_step(1, act_a),
            _make_step(2, act_b),
            _make_step(3, act_a),
            _make_step(4, act_b),
        ]
        assert count_oscillation_cycles(four_steps, url) == 2
        ctx, hist = apply_loop_guard(four_steps, url_before=url, context="Base")
        assert ctx is not None
        assert "LOOP WARNING (2-step oscillation)" in ctx
        assert "OSCILLATION LOOP DETECTED x2" in hist[-1].action.reason
        # Original step record is not mutated
        assert "OSCILLATION" not in four_steps[-1].action.reason

        six_steps = [
            *four_steps,
            _make_step(5, act_a),
            _make_step(6, act_b),
        ]
        assert count_oscillation_cycles(six_steps, url) == 3
        ctx3, hist3 = apply_loop_guard(six_steps, url_before=url, context=None)
        assert ctx3 is not None
        assert "CRITICAL LOOP WARNING (oscillation x3)" in ctx3
        assert "OSCILLATION LOOP DETECTED x3" in hist3[-1].action.reason

        # URL change breaks oscillation detection
        url_changed = [
            _make_step(1, act_a, url_after="https://shop.example.com/other"),
            _make_step(2, act_b),
            _make_step(3, act_a),
            _make_step(4, act_b),
        ]
        assert count_oscillation_cycles(url_changed, url) == 0


# ---------------------------------------------------------------------------
# 5. Providers P0 fixes (base.py, gemini.py, openai.py)
# ---------------------------------------------------------------------------


class TestStage1Providers:
    def test_parse_json_payload_ignores_inline_bracket_markers(self) -> None:
        raw = 'Element [1] is the Submit button, so I will click it: {"action": "click", "mark_id": 1, "reason": "Submit"}'
        parsed = parse_json_payload(raw, provider="openai")
        assert parsed == {"action": "click", "mark_id": 1, "reason": "Submit"}

        act = parse_agent_action(raw, provider="openai")
        assert act.action == ActionType.CLICK
        assert act.mark_id == 1

        # Multiple inline badges before a JSON array of objects
        raw_arr = 'Checked [1] and [2]. Items: [{"name": "Alpha"}, {"name": "Beta"}]'
        assert parse_json_payload(raw_arr, provider="gemini") == [
            {"name": "Alpha"},
            {"name": "Beta"},
        ]

        # Inline badge before a string array
        raw_tags = 'Badge [3] shows tags: ["red", "green"]'
        assert parse_json_payload(raw_tags, provider="gemini") == ["red", "green"]

        # Direct JSON array `[1]` still parses as `[1]`
        assert parse_json_payload("[1]", provider="gemini") == [1]

    def test_gemini_accounts_for_thoughts_and_cached_content_tokens(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {"thought": True, "text": "Reasoning..."},
                                    {"text": '{"action": "done", "reason": "ok"}'},
                                ]
                            }
                        }
                    ],
                    "usageMetadata": {
                        "promptTokenCount": 1000,
                        "cachedContentTokenCount": 600,
                        "candidatesTokenCount": 100,
                        "thoughtsTokenCount": 250,
                        "totalTokenCount": 1350,
                    },
                },
            )

        provider = GeminiProvider(
            ProviderConfig(
                provider=ProviderName.GEMINI,
                model="gemini-2.5-flash",
                api_key="AIza-test",
            ),
            transport=httpx.MockTransport(handler),
        )
        action = provider.decide_action(goal="Finish", snapshot=sample_snapshot, history=[])
        assert action.action == ActionType.DONE

        usage = provider.last_token_usage
        assert usage is not None
        assert usage.prompt_tokens == 400
        assert usage.cache_read_tokens == 600
        assert usage.completion_tokens == 350  # 100 candidates + 250 thoughts
        assert usage.total_tokens == 1350
        # gemini-2.5-flash GA pricing: $0.30/1M in, 10% cached ($0.03/1M), $2.50/1M out (incl. thoughts)
        expected_cost = (400 * 0.30 + 600 * 0.30 * 0.10 + 350 * 2.50) / 1_000_000.0
        assert usage.cost_usd == pytest.approx(expected_cost)

    def test_gemini_narrow_http_400_fallback_only_for_schema_errors(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        # 1. Non-schema HTTP 400 MUST NOT retry/downgrade
        non_schema_calls = 0

        def bad_image_handler(request: httpx.Request) -> httpx.Response:
            nonlocal non_schema_calls
            non_schema_calls += 1
            return httpx.Response(
                400,
                json={"error": {"message": "Unable to process input image"}},
            )

        provider = GeminiProvider(
            ProviderConfig(provider=ProviderName.GEMINI, api_key="AIza-test"),
            transport=httpx.MockTransport(bad_image_handler),
            max_retries=0,
        )
        with pytest.raises(ProviderError, match="Unable to process input image"):
            provider.decide_action(goal="Click", snapshot=sample_snapshot, history=[])
        assert non_schema_calls == 1

        # 2. Schema-related HTTP 400 DOES retry without responseSchema
        schema_calls: list[dict[str, Any]] = []

        def schema_err_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            schema_calls.append(body)
            if "responseSchema" in body["generationConfig"]:
                return httpx.Response(
                    400,
                    json={"error": {"message": "Invalid generation_config.response_schema"}},
                )
            return httpx.Response(
                200,
                json={"candidates": [{"content": {"parts": [{"text": '{"action": "done"}'}]}}]},
            )

        provider_ok = GeminiProvider(
            ProviderConfig(provider=ProviderName.GEMINI, api_key="AIza-test"),
            transport=httpx.MockTransport(schema_err_handler),
            max_retries=0,
        )
        act = provider_ok.decide_action(goal="Click", snapshot=sample_snapshot, history=[])
        assert act.action == ActionType.DONE
        assert len(schema_calls) == 2
        assert "responseSchema" in schema_calls[0]["generationConfig"]
        assert "responseSchema" not in schema_calls[1]["generationConfig"]

    def test_openai_narrow_http_400_422_fallback_only_for_schema_errors(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        cfg = ProviderConfig(
            provider=ProviderName.OPENAI,
            model="gpt-4o-mini",
            api_key="sk-test-123",
        )

        # 1. Unrelated HTTP 400 (context length) MUST NOT retry
        ctx_calls = 0

        def ctx_len_handler(request: httpx.Request) -> httpx.Response:
            nonlocal ctx_calls
            ctx_calls += 1
            return httpx.Response(
                400,
                json={"error": {"message": "This model's maximum context length is 128000 tokens"}},
            )

        with (
            OpenAIProvider(
                cfg,
                transport=httpx.MockTransport(ctx_len_handler),
                max_retries=0,
            ) as provider,
            pytest.raises(ProviderError, match="maximum context length"),
        ):
            provider.decide_action(goal="Click", snapshot=sample_snapshot, history=[])
        assert ctx_calls == 1

        # 2. Unrelated HTTP 422 (bad image) MUST NOT retry
        img_calls = 0

        def bad_img_handler(request: httpx.Request) -> httpx.Response:
            nonlocal img_calls
            img_calls += 1
            return httpx.Response(
                422,
                json={"error": {"message": "Invalid image data provided"}},
            )

        with (
            OpenAIProvider(
                cfg,
                transport=httpx.MockTransport(bad_img_handler),
                max_retries=0,
            ) as provider,
            pytest.raises(ProviderError, match="Invalid image data"),
        ):
            provider.decide_action(goal="Click", snapshot=sample_snapshot, history=[])
        assert img_calls == 1

        # 3. Schema / response_format HTTP 400 DOES fall back to json_object
        seen_formats: list[dict[str, Any]] = []

        def schema_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            seen_formats.append(body["response_format"])
            if body["response_format"].get("type") == "json_schema":
                return httpx.Response(
                    400,
                    json={"error": {"message": "Invalid schema for response_format"}},
                )
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": '{"action": "done", "reason": "ok"}'}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                },
            )

        with OpenAIProvider(
            cfg,
            transport=httpx.MockTransport(schema_handler),
            max_retries=0,
        ) as provider:
            act = provider.decide_action(goal="Click", snapshot=sample_snapshot, history=[])
        assert act.action == ActionType.DONE
        assert seen_formats[0]["type"] == "json_schema"
        assert seen_formats[1] == {"type": "json_object"}
