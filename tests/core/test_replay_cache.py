"""Offline unit tests for ReplayCacheStore and AIDriver record/replay/heal modes."""

from __future__ import annotations

from pathlib import Path

import pytest

from reinwright.core.agent import AIDriver
from reinwright.core.providers import MockProvider
from reinwright.core.replay_cache import ReplayCacheStore
from reinwright.exceptions import ReplayCacheError
from reinwright.types import (
    ActionType,
    AgentAction,
    AgentConfig,
    BoundingBox,
    CacheMode,
    ElementMark,
)
from tests.conftest import FakeBrowserDriver


class TestReplayCacheStore:
    def test_compute_key_deterministic_and_sensitive_to_changes(self) -> None:
        store = ReplayCacheStore()
        m1 = ElementMark(
            mark_id=1,
            tag="input",
            name="username",
            selector="#username",
            bbox=BoundingBox(x=10, y=10, width=100, height=20),
        )
        m2 = ElementMark(
            mark_id=2,
            tag="button",
            name="Login",
            selector="#login",
            bbox=BoundingBox(x=10, y=40, width=80, height=24),
        )

        k_a = store.compute_key(
            goal="  Log   Into App ",
            url="https://staging.example.com/login?token=abc",
            step_index=1,
            marks=[m1, m2],
        )
        k_b = store.compute_key(
            goal="log into app",
            url="http://localhost:8000/login?token=xyz",
            step_index=1,
            marks=[m2, m1],
        )
        assert k_a == k_b

        k_diff_step = store.compute_key(
            goal="log into app",
            url="http://localhost:8000/login",
            step_index=2,
            marks=[m1, m2],
        )
        assert k_diff_step != k_a

        k_diff_path = store.compute_key(
            goal="log into app",
            url="http://localhost:8000/checkout",
            step_index=1,
            marks=[m1, m2],
        )
        assert k_diff_path != k_a

    def test_put_get_invalidate_and_corrupt_json(self, tmp_path: Path) -> None:
        store = ReplayCacheStore(tmp_path)
        action = AgentAction(action=ActionType.CLICK, mark_id=3, reason="Click Login")

        written_path = store.put_action("tests/test_app.py::test_login", "key_1", action)
        assert written_path.exists()
        assert written_path.parent == tmp_path

        loaded = store.get_action("tests/test_app.py::test_login", "key_1")
        assert loaded == action
        assert store.get_action("tests/test_app.py::test_login", "missing") is None

        store.invalidate("tests/test_app.py::test_login")
        assert not written_path.exists()
        assert store.get_action("tests/test_app.py::test_login", "key_1") is None

        corrupt_path = store.path_for("corrupt_test")
        corrupt_path.parent.mkdir(parents=True, exist_ok=True)
        corrupt_path.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(ReplayCacheError):
            store.get_action("corrupt_test", "any_key")


class TestAIDriverReplayCacheIntegration:
    def test_record_then_replay_zero_llm_calls(self, tmp_path: Path) -> None:
        driver_rec = FakeBrowserDriver()
        rec_provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.FILL, mark_id=1, text="alice", reason="Username"),
                AgentAction(action=ActionType.CLICK, mark_id=3, reason="Submit"),
                AgentAction(action=ActionType.DONE, reason="Completed"),
            ]
        )
        ai_rec = AIDriver(
            driver_rec,
            rec_provider,
            config=AgentConfig(
                step_delay_ms=0,
                cache_mode=CacheMode.RECORD,
                cache_dir=str(tmp_path),
            ),
            test_name="test_login_flow",
        )
        rec_result = ai_rec.achieve("Log into the application")
        assert rec_result.completed is True
        assert len(rec_provider.action_calls) == 3

        # Replay with an empty MockProvider that would fail/exhaust if called; verify 0 LLM calls
        driver_rep = FakeBrowserDriver()
        rep_provider = MockProvider(
            actions=[AgentAction(action=ActionType.FAIL, reason="Must never call LLM in replay")]
        )
        ai_rep = AIDriver(
            driver_rep,
            rep_provider,
            config=AgentConfig(
                step_delay_ms=0,
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(tmp_path),
            ),
            test_name="test_login_flow",
        )
        rep_result = ai_rep.achieve("Log into the application")

        assert rep_result.completed is True
        assert rep_result.steps_taken == 3
        assert rep_result.cache_hits == 3
        assert rep_result.healed_steps == 0
        assert len(rep_provider.action_calls) == 0
        assert all(step.from_cache for step in rep_result.steps)
        assert all(
            step.token_usage is not None and step.token_usage.cached for step in rep_result.steps
        )

    def test_replay_miss_raises_replay_cache_error(self, tmp_path: Path) -> None:
        ai = AIDriver(
            FakeBrowserDriver(),
            MockProvider(),
            config=AgentConfig(
                step_delay_ms=0,
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(tmp_path),
            ),
            test_name="uncached_test",
        )
        with pytest.raises(ReplayCacheError):
            ai.achieve("Click button")

    def test_heal_mode_repairs_only_broken_step(self, tmp_path: Path) -> None:
        store = ReplayCacheStore(tmp_path)
        driver = FakeBrowserDriver()
        marks = driver.snapshot().marks

        # Pre-seed step 1 (valid), step 2 (broken mark_id=999), step 3 (DONE)
        k1 = store.compute_key(
            goal="Sign in",
            url="https://app.example.com/login",
            step_index=1,
            marks=marks,
        )
        k2 = store.compute_key(
            goal="Sign in",
            url="https://app.example.com/login",
            step_index=2,
            marks=marks,
        )
        k3 = store.compute_key(
            goal="Sign in",
            url="https://app.example.com/login",
            step_index=3,
            marks=marks,
        )
        store.put_action(
            "heal_test",
            k1,
            AgentAction(action=ActionType.FILL, mark_id=1, text="alice", reason="Cached fill"),
        )
        store.put_action(
            "heal_test",
            k2,
            AgentAction(action=ActionType.CLICK, mark_id=999, reason="Stale broken mark"),
        )
        store.put_action(
            "heal_test",
            k3,
            AgentAction(action=ActionType.DONE, reason="Cached done"),
        )

        heal_provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.CLICK, mark_id=3, reason="Healed login click"),
            ]
        )
        ai_heal = AIDriver(
            driver,
            heal_provider,
            config=AgentConfig(
                step_delay_ms=0,
                cache_mode=CacheMode.HEAL,
                cache_dir=str(tmp_path),
            ),
            test_name="heal_test",
        )
        heal_result = ai_heal.achieve("Sign in")

        assert heal_result.completed is True
        # Includes the failed cached attempt (steps[1]) recorded for TestEvidence visibility
        assert heal_result.steps_taken == 4
        assert heal_result.cache_hits == 2
        assert heal_result.healed_steps == 1
        assert len(heal_provider.action_calls) == 1
        assert heal_result.steps[0].from_cache is True
        assert heal_result.steps[0].healed is False
        assert heal_result.steps[1].from_cache is True
        assert heal_result.steps[1].outcome.success is False
        assert heal_result.steps[2].from_cache is False
        assert heal_result.steps[2].healed is True
        assert heal_result.steps[3].from_cache is True

        # Subsequent strict REPLAY succeeds with 0 LLM calls using healed cache entry
        driver_replay = FakeBrowserDriver()
        ai_replay = AIDriver(
            driver_replay,
            MockProvider(),
            config=AgentConfig(
                step_delay_ms=0,
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(tmp_path),
            ),
            test_name="heal_test",
        )
        replay_result = ai_replay.achieve("Sign in")
        assert replay_result.completed is True
        assert replay_result.cache_hits == 3
        assert replay_result.steps[1].action.mark_id == 3


class TestAIDriverRecordsUrlAfterForEject:
    def test_record_persists_url_after_in_entry_meta(self, tmp_path: Path) -> None:
        """v2.2.0: AIDriver wires `url_after` into cache metadata for `reinwright eject`."""
        import json

        driver = FakeBrowserDriver()
        provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.FILL, mark_id=1, text="alice", reason="Username"),
                AgentAction(action=ActionType.CLICK, mark_id=3, reason="Submit"),
                AgentAction(action=ActionType.DONE, reason="Completed"),
            ]
        )
        ai = AIDriver(
            driver,
            provider,
            config=AgentConfig(
                step_delay_ms=0, cache_mode=CacheMode.RECORD, cache_dir=str(tmp_path)
            ),
            test_name="test_url_after_flow",
        )
        assert ai.achieve("Log into the application").completed is True

        cache_files = list(tmp_path.rglob("*.json"))
        assert cache_files, "RECORD mode must persist a replay cache file"
        found: list[str] = []

        def _walk(node: object) -> None:
            if isinstance(node, dict):
                for key, value in node.items():
                    if key == "url_after" and isinstance(value, str) and value:
                        found.append(value)
                    _walk(value)
            elif isinstance(node, list):
                for item in node:
                    _walk(item)

        for cache_file in cache_files:
            _walk(json.loads(cache_file.read_text(encoding="utf-8")))
        assert len(found) >= 3, f"expected url_after on every recorded step, got {found!r}"
        current = driver.current_url()
        assert all(current.split("?", 1)[0] in value or value in current for value in found)


class TestReplayCacheRealismClassE:
    def test_normalize_url_path_normalizes_numeric_ids_uuids_and_hex_hashes(self) -> None:
        from reinwright.core.replay_cache import _normalize_url_path

        norm = _normalize_url_path(
            "https://shop.example.com/orders/98231/items/550e8400-e29b-41d4-a716-446655440000"
        )
        assert "98231" not in norm
        assert "550e8400-e29b-41d4-a716-446655440000" not in norm
        assert norm == _normalize_url_path(
            "https://shop.example.com/orders/111/items/6ba7b810-9dad-11d1-80b4-00c04fd430c8"
        )
        norm_hex = _normalize_url_path("/commits/deadbeef12345678/view")
        assert "deadbeef12345678" not in norm_hex
        assert norm_hex == _normalize_url_path("/commits/0123456789abcdef/view")

    def test_compute_context_hash_stable_across_volatile_data_values(self) -> None:
        from reinwright.core.replay_cache import _compute_context_hash

        h1 = _compute_context_hash(
            context="Create user",
            data={"email": "run-123@example.com", "nonce": "aaa", "meta": {"id": 1}},
        )
        h2 = _compute_context_hash(
            context="Create user",
            data={"email": "run-999@example.com", "nonce": "zzz", "meta": {"id": 999}},
        )
        h_diff_keys = _compute_context_hash(
            context="Create user",
            data={"email": "run-999@example.com", "role": "admin"},
        )
        assert h1 is not None and h1 == h2
        assert h_diff_keys != h1

    def test_fuzzy_lookup_tolerates_step_index_shift_from_cookie_banner(
        self, tmp_path: Path
    ) -> None:
        store = ReplayCacheStore(tmp_path)
        btn = ElementMark(
            mark_id=2,
            tag="button",
            text="Checkout",
            selector='[data-testid="checkout-btn"]',
            bbox=BoundingBox(x=10, y=50, width=120, height=36),
        )
        rec_action = AgentAction(action=ActionType.CLICK, mark_id=2, reason="Click checkout")
        key = store.compute_key(
            goal="Checkout",
            url="https://shop.example.com/cart",
            step_index=2,
            marks=[btn],
        )
        store.put_action(
            "test_cookie_banner_shift",
            key,
            rec_action,
            marks=[btn],
            goal="Checkout",
            url="https://shop.example.com/cart",
            step_index=2,
        )

        # Cookie banner shifted checkout from mark_id=2/step=2 to mark_id=5/step=4 (+2)
        shifted_btn = btn.model_copy(update={"mark_id": 5})
        cookie_btn = ElementMark(
            mark_id=1,
            tag="button",
            text="Accept Cookies",
            selector="#accept-cookies",
            bbox=BoundingBox(x=0, y=0, width=100, height=30),
        )
        found_plus2 = store.find_fuzzy_action(
            "test_cookie_banner_shift",
            goal="Checkout",
            url="https://shop.example.com/cart",
            step_index=4,
            marks=[cookie_btn, shifted_btn],
        )
        assert found_plus2 is not None
        assert found_plus2.mark_id == 5

        # Negative shift (-1) within ±2 tolerance also resolves
        found_minus1 = store.find_fuzzy_action(
            "test_cookie_banner_shift",
            goal="Checkout",
            url="https://shop.example.com/cart",
            step_index=1,
            marks=[shifted_btn],
        )
        assert found_minus1 is not None
        assert found_minus1.mark_id == 5

        # Shift of +3 is outside ±2 tolerance -> None
        assert (
            store.find_fuzzy_action(
                "test_cookie_banner_shift",
                goal="Checkout",
                url="https://shop.example.com/cart",
                step_index=5,
                marks=[cookie_btn, shifted_btn],
            )
            is None
        )

    def test_replace_stale_preserves_sibling_parameterized_entries(self, tmp_path: Path) -> None:
        store = ReplayCacheStore(tmp_path)
        btn = ElementMark(
            mark_id=1,
            tag="button",
            text="Save",
            selector="#save-btn",
            bbox=BoundingBox(x=10, y=10, width=80, height=30),
        )
        alice_data = {"user": "alice"}
        bob_data = {"user": "bob"}
        act_alice = AgentAction(action=ActionType.FILL, mark_id=1, text="alice", reason="Alice")
        act_bob = AgentAction(action=ActionType.FILL, mark_id=1, text="bob", reason="Bob")
        act_alice_v2 = AgentAction(
            action=ActionType.FILL, mark_id=1, text="alice-healed", reason="Alice healed"
        )
        k_alice = store.compute_key(
            goal="Save user", url="/profile", step_index=1, marks=[btn], data=alice_data
        )
        k_bob = store.compute_key(
            goal="Save user", url="/profile", step_index=1, marks=[btn], data=bob_data
        )
        store.put_action(
            "test_param_heal",
            k_alice,
            act_alice,
            marks=[btn],
            goal="Save user",
            url="/profile",
            step_index=1,
            data=alice_data,
            replace_stale=True,
        )
        store.put_action(
            "test_param_heal",
            k_bob,
            act_bob,
            marks=[btn],
            goal="Save user",
            url="/profile",
            step_index=1,
            data=bob_data,
            replace_stale=True,
        )
        assert store.get_action("test_param_heal", k_alice) == act_alice
        assert store.get_action("test_param_heal", k_bob) == act_bob

        # Healing Alice with a new key evicts old Alice without touching Bob
        store.put_action(
            "test_param_heal",
            "k_alice_healed",
            act_alice_v2,
            marks=[btn],
            goal="Save user",
            url="/profile",
            step_index=1,
            data=alice_data,
            replace_stale=True,
        )
        assert store.get_action("test_param_heal", k_alice) is None
        assert store.get_action("test_param_heal", "k_alice_healed") == act_alice_v2
        assert store.get_action("test_param_heal", k_bob) == act_bob

    def test_fuzzy_lookup_allows_click_across_data_values_but_blocks_literal_fill_cross_replay(
        self, tmp_path: Path
    ) -> None:
        store = ReplayCacheStore(tmp_path)
        submit = ElementMark(
            mark_id=1,
            tag="button",
            text="Submit",
            selector="#submit",
            bbox=BoundingBox(x=10, y=10, width=80, height=30),
        )
        name_input = ElementMark(
            mark_id=2,
            tag="input",
            name="User",
            selector="#user",
            bbox=BoundingBox(x=10, y=50, width=160, height=30),
        )
        alice_data = {"user": "alice"}
        bob_data = {"user": "bob"}

        k_click = store.compute_key(
            goal="Submit form", url="/form", step_index=1, marks=[submit], data=alice_data
        )
        store.put_action(
            "test_fuzzy_values",
            k_click,
            AgentAction(action=ActionType.CLICK, mark_id=1, reason="Submit"),
            marks=[submit],
            goal="Submit form",
            url="/form",
            step_index=1,
            data=alice_data,
        )
        k_fill = store.compute_key(
            goal="Fill form", url="/form", step_index=1, marks=[name_input], data=alice_data
        )
        store.put_action(
            "test_fuzzy_values",
            k_fill,
            AgentAction(action=ActionType.FILL, mark_id=2, text="alice", reason="Literal fill"),
            marks=[name_input],
            goal="Fill form",
            url="/form",
            step_index=1,
            data=alice_data,
        )
        k_param_fill = store.compute_key(
            goal="Fill param", url="/form", step_index=1, marks=[name_input], data=alice_data
        )
        store.put_action(
            "test_fuzzy_values",
            k_param_fill,
            AgentAction(
                action=ActionType.FILL, mark_id=2, text="${DATA:user}", reason="Param fill"
            ),
            marks=[name_input],
            goal="Fill param",
            url="/form",
            step_index=1,
            data=alice_data,
        )

        # Volatile-value CLICK fuzzy-hits for bob
        shifted_submit = submit.model_copy(update={"mark_id": 4})
        hit_click = store.find_fuzzy_action(
            "test_fuzzy_values",
            goal="Submit form",
            url="/form",
            step_index=1,
            marks=[shifted_submit],
            data=bob_data,
        )
        assert hit_click is not None and hit_click.mark_id == 4

        # Literal FILL("alice") must NOT cross-replay for bob, yet still hits for alice
        shifted_input = name_input.model_copy(update={"mark_id": 5})
        assert (
            store.find_fuzzy_action(
                "test_fuzzy_values",
                goal="Fill form",
                url="/form",
                step_index=1,
                marks=[shifted_input],
                data=bob_data,
            )
            is None
        )
        hit_alice = store.find_fuzzy_action(
            "test_fuzzy_values",
            goal="Fill form",
            url="/form",
            step_index=1,
            marks=[shifted_input],
            data=alice_data,
        )
        assert hit_alice is not None and hit_alice.mark_id == 5 and hit_alice.text == "alice"

        # Parameterized ${DATA:user} FILL still fuzzy-hits for bob
        hit_param = store.find_fuzzy_action(
            "test_fuzzy_values",
            goal="Fill param",
            url="/form",
            step_index=1,
            marks=[shifted_input],
            data=bob_data,
        )
        assert hit_param is not None and hit_param.text == "${DATA:user}"

    def test_fuzzy_lookup_blocks_cross_user_navigate_dialog_and_upload(
        self, tmp_path: Path
    ) -> None:
        store = ReplayCacheStore(tmp_path)
        upload_input = ElementMark(
            mark_id=3,
            tag="input",
            input_type="file",
            name="Report",
            selector="#report",
            bbox=BoundingBox(x=10, y=90, width=160, height=30),
        )
        alice_data = {"user": "alice"}
        bob_data = {"user": "bob"}

        cases = [
            (
                "Go to profile",
                [],
                AgentAction(
                    action=ActionType.NAVIGATE,
                    url="https://app.example.test/users/alice",
                    reason="Alice profile",
                ),
            ),
            (
                "Confirm deletion",
                [],
                AgentAction(
                    action=ActionType.HANDLE_DIALOG,
                    dialog_action="accept",
                    dialog_prompt_text="alice-confirm",
                    reason="Alice prompt",
                ),
            ),
            (
                "Upload report",
                [upload_input],
                AgentAction(
                    action=ActionType.UPLOAD_FILE,
                    mark_id=3,
                    file_paths=["/tmp/alice-report.csv"],
                    reason="Alice file",
                ),
            ),
        ]
        for goal, marks, action in cases:
            key = store.compute_key(
                goal=goal, url="/form", step_index=1, marks=marks, data=alice_data
            )
            store.put_action(
                "test_fuzzy_literals_a4",
                key,
                action,
                marks=marks,
                goal=goal,
                url="/form",
                step_index=1,
                data=alice_data,
            )
            shifted_marks = [m.model_copy(update={"mark_id": m.mark_id + 4}) for m in marks]
            assert (
                store.find_fuzzy_action(
                    "test_fuzzy_literals_a4",
                    goal=goal,
                    url="/form",
                    step_index=1,
                    marks=shifted_marks,
                    data=bob_data,
                )
                is None
            ), f"Cross-user fuzzy replay leaked for {action.action}"
            hit_alice = store.find_fuzzy_action(
                "test_fuzzy_literals_a4",
                goal=goal,
                url="/form",
                step_index=1,
                marks=shifted_marks,
                data=alice_data,
            )
            assert hit_alice is not None and hit_alice.action == action.action

    def test_heal_step_index_strictly_monotonic(self, tmp_path: Path) -> None:
        store = ReplayCacheStore(tmp_path)
        url = "https://app.example.com/login"
        driver = FakeBrowserDriver(url=url)
        marks = driver.snapshot().marks
        k1 = store.compute_key(goal="Sign in", url=url, step_index=1, marks=marks)
        k2 = store.compute_key(goal="Sign in", url=url, step_index=2, marks=marks)
        k3 = store.compute_key(goal="Sign in", url=url, step_index=3, marks=marks)
        store.put_action(
            "heal_mono", k1, AgentAction(action=ActionType.CLICK, mark_id=3, reason="ok"),
            goal="Sign in", url=url, step_index=1,
        )
        store.put_action(
            "heal_mono", k2, AgentAction(action=ActionType.CLICK, mark_id=999, reason="stale"),
            target_mark=next(m for m in marks if m.mark_id == 3),
            goal="Sign in", url=url, step_index=2,
        )
        store.put_action(
            "heal_mono", k3, AgentAction(action=ActionType.DONE, reason="done"),
            goal="Sign in", url=url, step_index=3,
        )
        ai = AIDriver(
            driver,
            MockProvider(actions=[AgentAction(action=ActionType.CLICK, mark_id=3, reason="heal")]),
            config=AgentConfig(step_delay_ms=0, cache_mode=CacheMode.HEAL, cache_dir=str(tmp_path)),
            test_name="heal_mono",
        )
        res = ai.achieve("Sign in")
        indices = [s.step_index for s in res.steps]
        assert indices == sorted(set(indices))
        assert indices == [1, 2, 3, 4]

    def test_ai_read_include_screenshot_false_skips_screenshot_and_som(
        self, tmp_path: Path
    ) -> None:
        from pydantic import BaseModel

        class _Out(BaseModel):
            total: float

        class _CountingDriver(FakeBrowserDriver):
            def __init__(self) -> None:
                super().__init__()
                self.snapshot_calls: list[dict[str, object]] = []

            def snapshot(
                self,
                *,
                include_screenshot: bool | None = None,
                annotate_som: bool | None = None,
            ) -> object:
                self.snapshot_calls.append(
                    {"include_screenshot": include_screenshot, "annotate_som": annotate_som}
                )
                return super().snapshot()

        driver = _CountingDriver()
        ai = AIDriver(
            driver,
            MockProvider(extractions=[{"total": 19.99}]),
            config=AgentConfig(
                include_screenshots=True, cache_mode=CacheMode.OFF, cache_dir=str(tmp_path)
            ),
        )
        val = ai.read("Get total", _Out, include_screenshot=False)
        assert val.total == 19.99
        assert driver.snapshot_calls == [{"include_screenshot": False, "annotate_som": False}]

    def test_ai_read_record_warns_on_unsupported_nested_schema(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        import logging

        from pydantic import BaseModel

        class _Item(BaseModel):
            name: str

        class _Nested(BaseModel):
            items: list[_Item]

        ai = AIDriver(
            FakeBrowserDriver(),
            MockProvider(extractions=[{"items": [{"name": "Widget"}]}]),
            config=AgentConfig(cache_mode=CacheMode.RECORD, cache_dir=str(tmp_path)),
            test_name="nested_warn_test",
        )
        with (
            caplog.at_level(logging.WARNING),
            pytest.warns(UserWarning, match="Skipping extraction recipe"),
        ):
            out = ai.read("List items", _Nested, include_screenshot=False)
        assert out.items[0].name == "Widget"
        assert any("Skipping extraction recipe" in rec.message for rec in caplog.records)
