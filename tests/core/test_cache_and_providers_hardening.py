"""100% offline unit tests for Reinwright v1.7.0 P1 Cache, Float Sensor, and Provider Hardening.

Covers:
1. Live-DOM `ai.read()` float regex & coercion across US/EU/space-grouped currencies.
2. Fuzzy mark matching (`target_fingerprint` + `find_matching_mark`) in REPLAY/HEAL,
   resilient cache keys (`context`/`data`, query strings, SPA `#hash` routes),
   and race-free `WeakValueDictionary` `FileLock` path registry.
3. Provider prompt mobile actions + domain-agnostic rules, `GeminiProvider`
   `thinkingConfig` & strict `responseSchema`, and `BaseHTTPProvider` thread-safe usage locks.
"""

from __future__ import annotations

import gc
import json
import re
import threading
import weakref
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import BaseModel

from reinwright.core.agent import (
    AIDriver,
    _coerce_extracted_scalar,
    _value_regex_for_kind,
)
from reinwright.core.mobile import FakeMobileDriver, default_mobile_marks
from reinwright.core.providers import (
    AnthropicProvider,
    GeminiProvider,
    MockProvider,
    OllamaProvider,
    OpenAIProvider,
)
from reinwright.core.providers.base import (
    ACTION_SYSTEM_PROMPT,
    BATCH_ACTION_SYSTEM_PROMPT,
    MOBILE_ACTION_PROMPT_ADDENDUM,
    BaseHTTPProvider,
    build_action_system_prompt,
    is_mobile_snapshot,
)
from reinwright.core.providers.gemini import to_gemini_response_schema
from reinwright.core.replay_cache import (
    _PATH_LOCKS,
    FileLock,
    ReplayCacheStore,
    _lock_for_path,
    compute_extraction_key,
)
from reinwright.exceptions import ReplayCacheError
from reinwright.types import (
    ActionType,
    AgentAction,
    AgentConfig,
    BoundingBox,
    CacheMode,
    ElementMark,
    MobilePlatform,
    PageSnapshot,
    ProviderConfig,
    ProviderName,
)
from tests.conftest import FakeBrowserDriver, default_element_marks

# ---------------------------------------------------------------------------
# 1. Live-DOM ai.read() float regex & coercion fix
# ---------------------------------------------------------------------------


class TestFloatExtractionHardening:
    @pytest.mark.parametrize(
        ("raw_text", "expected"),
        [
            ("$1,234.56", 1234.56),
            ("1,234.56", 1234.56),
            ("1.234,56 €", 1234.56),
            ("1.234,56", 1234.56),
            ("1 234.56", 1234.56),
            ("1 234,56", 1234.56),
            ("1\u00a0234,56 €", 1234.56),
            ("1\u202f234.56", 1234.56),
            ("12.34", 12.34),
            ("12,34", 12.34),
            ("-1,234.56", -1234.56),
            ("-$1,234.56", -1234.56),
            ("$-1,234.56", -1234.56),
            ("-1.234,56 €", -1234.56),
            ("-1 234,56", -1234.56),
            ("1,234", 1234.0),
            ("-1,234", -1234.0),
            ("1,234,567.89", 1234567.89),
            ("1.234.567,89", 1234567.89),
            ("1.234.567", 1234567.0),
            ("1 234 567,89", 1234567.89),
            ("0.123", 0.123),
            ("0,123", 0.123),
            ("1234.5678", 1234.5678),
            ("42", 42.0),
        ],
    )
    def test_coerce_extracted_scalar_float_formats(self, raw_text: str, expected: float) -> None:
        assert _coerce_extracted_scalar(raw_text, "float") == pytest.approx(expected)

    @pytest.mark.parametrize("bad_text", ["", "N/A", "12 34", "1,23.45", "1.23,45", "abc"])
    def test_coerce_extracted_scalar_rejects_invalid_floats(self, bad_text: str) -> None:
        with pytest.raises(ValueError):
            _coerce_extracted_scalar(bad_text, "float")

    @pytest.mark.parametrize(
        ("line", "expected_capture", "expected_float"),
        [
            ("Total: $1,234.56", "1,234.56", 1234.56),
            ("Summe: 1.234,56 €", "1.234,56", 1234.56),
            ("Amount: 1 234.56 USD", "1 234.56", 1234.56),
            ("Montant: 1 234,56 €", "1 234,56", 1234.56),
            ("Simple: 12.34", "12.34", 12.34),
            ("Comma: 12,34", "12,34", 12.34),
            ("Delta: -1,234.56", "-1,234.56", -1234.56),
            ("Count: 1,234", "1,234", 1234.0),
            ("Precise: 1.2345", "1.2345", 1.2345),
            ("Large: 1,234,567.89", "1,234,567.89", 1234567.89),
        ],
    )
    def test_value_regex_for_float_captures_full_grouped_number(
        self, line: str, expected_capture: str, expected_float: float
    ) -> None:
        pattern = _value_regex_for_kind("float", expected_capture, has_suffix=False)
        match = re.search(pattern, line)
        assert match is not None
        assert match.group(1) == expected_capture
        assert _coerce_extracted_scalar(match.group(1), "float") == pytest.approx(expected_float)

    @pytest.mark.parametrize(
        ("recorded_text", "recorded_val", "replayed_text", "replayed_val"),
        [
            ("Order Total: $1,234.56", 1234.56, "Order Total: $2,345.67", 2345.67),
            ("Gesamt: 1.234,56 €", 1234.56, "Gesamt: 9.876,54 €", 9876.54),
            ("Prix: 1 234,56 €", 1234.56, "Prix: 4 321,05 €", 4321.05),
            ("Amount: 1 234.56 USD", 1234.56, "Amount: 7 890.12 USD", 7890.12),
            ("Balance: -1,234.56", -1234.56, "Balance: -987.65", -987.65),
            ("Units: 1,234", 1234.0, "Units: 5,678", 5678.0),
        ],
    )
    def test_live_dom_read_record_then_replay_preserves_formatted_floats(
        self,
        tmp_path: Path,
        recorded_text: str,
        recorded_val: float,
        replayed_text: str,
        replayed_val: float,
    ) -> None:
        class _Total(BaseModel):
            total: float

        rec_driver = FakeBrowserDriver(
            url="https://shop.example.com/checkout",
            page_text=recorded_text,
        )
        rec_provider = MockProvider(extractions=[{"total": recorded_val}])
        ai_rec = AIDriver(
            rec_driver,
            rec_provider,
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(tmp_path),
                step_delay_ms=0,
            ),
            test_name=f"float_read_{abs(hash(recorded_text))}",
        )
        rec_out = ai_rec.read("Extract total amount", _Total)
        assert rec_out.total == pytest.approx(recorded_val)
        assert len(rec_provider.extract_calls) == 1

        rep_driver = FakeBrowserDriver(
            url="https://shop.example.com/checkout",
            page_text=replayed_text,
        )
        rep_provider = MockProvider(extractions=[{"total": -999999.0}])
        ai_rep = AIDriver(
            rep_driver,
            rep_provider,
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(tmp_path),
                step_delay_ms=0,
            ),
            test_name=ai_rec._test_name,
        )
        rep_out = ai_rep.read("Extract total amount", _Total)
        assert rep_out.total == pytest.approx(replayed_val)
        assert len(rep_provider.extract_calls) == 0


# ---------------------------------------------------------------------------
# 2. Fuzzy mark matching, resilient cache keys, and WeakValueDictionary FileLock
# ---------------------------------------------------------------------------


class TestResilientCacheKeysAndFuzzyMatching:
    def test_compute_key_hashes_context_data_query_and_spa_hash(self) -> None:
        store = ReplayCacheStore()
        marks = default_element_marks()

        # Different `data` never collide; reordered keys produce identical digest
        k_alice = store.compute_key(
            goal="Log in",
            url="https://app.example.com/login",
            step_index=1,
            marks=marks,
            data={"user": "alice", "role": "admin"},
        )
        k_alice_reordered = store.compute_key(
            goal="Log in",
            url="https://app.example.com/login",
            step_index=1,
            marks=marks,
            data={"role": "admin", "user": "alice"},
        )
        k_bob = store.compute_key(
            goal="Log in",
            url="https://app.example.com/login",
            step_index=1,
            marks=marks,
            data={"user": "bob", "role": "admin"},
        )
        assert k_alice == k_alice_reordered
        assert k_alice != k_bob

        # Different `context` strings never collide; extra whitespace normalizes
        k_ctx_a = store.compute_key(
            goal="Log in",
            url="https://app.example.com/login",
            step_index=1,
            marks=marks,
            context="Use   enterprise SSO",
        )
        k_ctx_a_norm = store.compute_key(
            goal="Log in",
            url="https://app.example.com/login",
            step_index=1,
            marks=marks,
            context="Use enterprise SSO",
        )
        k_ctx_b = store.compute_key(
            goal="Log in",
            url="https://app.example.com/login",
            step_index=1,
            marks=marks,
            context="Use local password",
        )
        assert k_ctx_a == k_ctx_a_norm
        assert k_ctx_a != k_ctx_b

        # Non-volatile query strings are preserved & sorted; volatile tokens stripped
        k_q1 = store.compute_key(
            goal="View items",
            url="https://app.example.com/items?tab=billing&page=2&token=abc&utm_source=nav",
            step_index=1,
            marks=marks,
        )
        k_q1_reordered = store.compute_key(
            goal="View items",
            url="https://app.example.com/items?page=2&tab=billing&token=xyz",
            step_index=1,
            marks=marks,
        )
        k_q2 = store.compute_key(
            goal="View items",
            url="https://app.example.com/items?tab=profile&page=2",
            step_index=1,
            marks=marks,
        )
        assert k_q1 == k_q1_reordered
        assert k_q1 != k_q2

        # SPA `#hash` routes are distinct (and query params inside hash are normalized)
        k_hash_a = store.compute_key(
            goal="Open settings",
            url="https://app.example.com/#/settings?tab=security&utm_campaign=1",
            step_index=1,
            marks=marks,
        )
        k_hash_a_same = store.compute_key(
            goal="Open settings",
            url="https://app.example.com/#/settings?tab=security&utm_campaign=2",
            step_index=1,
            marks=marks,
        )
        k_hash_b = store.compute_key(
            goal="Open settings",
            url="https://app.example.com/#/profile?tab=security",
            step_index=1,
            marks=marks,
        )
        assert k_hash_a == k_hash_a_same
        assert k_hash_a != k_hash_b

        # Extraction keys also distinguish SPA hash and query views
        e1 = compute_extraction_key(
            prompt="Read heading",
            url="https://app.example.com/#/billing",
            schema_json={"type": "string"},
        )
        e2 = compute_extraction_key(
            prompt="Read heading",
            url="https://app.example.com/#/profile",
            schema_json={"type": "string"},
        )
        assert e1 != e2

    def test_parameterized_achieve_calls_never_collide_in_replay_cache(
        self, tmp_path: Path
    ) -> None:
        # Record for Alice and Bob under the same test_name and URL
        rec_driver_a = FakeBrowserDriver()
        rec_ai_a = AIDriver(
            rec_driver_a,
            MockProvider(
                actions=[
                    AgentAction(action=ActionType.FILL, mark_id=1, text="alice", reason="Alice"),
                    AgentAction(action=ActionType.DONE, reason="Done"),
                ]
            ),
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(tmp_path),
                step_delay_ms=0,
            ),
            test_name="param_login",
        )
        rec_ai_a.achieve("Fill username", data={"username": "alice"})

        rec_driver_b = FakeBrowserDriver()
        rec_ai_b = AIDriver(
            rec_driver_b,
            MockProvider(
                actions=[
                    AgentAction(action=ActionType.FILL, mark_id=1, text="bob", reason="Bob"),
                    AgentAction(action=ActionType.DONE, reason="Done"),
                ]
            ),
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(tmp_path),
                step_delay_ms=0,
            ),
            test_name="param_login",
        )
        rec_ai_b.achieve("Fill username", data={"username": "bob"})

        # Replay for Alice and Bob independently -> each gets its own recorded text at $0.00
        rep_driver_a = FakeBrowserDriver()
        rep_ai_a = AIDriver(
            rep_driver_a,
            MockProvider(),
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(tmp_path),
                step_delay_ms=0,
            ),
            test_name="param_login",
        )
        res_a = rep_ai_a.achieve("Fill username", data={"username": "alice"})
        assert res_a.completed is True
        assert res_a.cache_hits == 2
        assert rep_driver_a.executed_actions[0].text == "alice"

        rep_driver_b = FakeBrowserDriver()
        rep_ai_b = AIDriver(
            rep_driver_b,
            MockProvider(),
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(tmp_path),
                step_delay_ms=0,
            ),
            test_name="param_login",
        )
        res_b = rep_ai_b.achieve("Fill username", data={"username": "bob"})
        assert res_b.completed is True
        assert res_b.cache_hits == 2
        assert rep_driver_b.executed_actions[0].text == "bob"

    def test_put_action_persists_target_fingerprint_and_replays_shifted_marks_and_counters(
        self, tmp_path: Path
    ) -> None:
        base_marks = [
            ElementMark(
                mark_id=1,
                tag="a",
                role="link",
                name="Inbox (3)",
                text="Inbox (3)",
                selector="#inbox-link",
                bbox=BoundingBox(x=10, y=5, width=90, height=20),
            ),
            ElementMark(
                mark_id=2,
                tag="input",
                role="textbox",
                name="username",
                placeholder="Username",
                selector="#username",
                bbox=BoundingBox(x=10, y=40, width=120, height=24),
            ),
            ElementMark(
                mark_id=3,
                tag="button",
                role="button",
                name="Sign In",
                text="Sign In",
                selector="#login-btn",
                bbox=BoundingBox(x=10, y=80, width=100, height=30),
            ),
        ]

        rec_driver = FakeBrowserDriver(
            url="https://app.example.com/login",
            marks=base_marks,
            page_text="Inbox (3) | Login page",
        )
        rec_provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.FILL, mark_id=2, text="alice", reason="Enter user"),
                AgentAction(action=ActionType.CLICK, mark_id=3, reason="Click Sign In"),
                AgentAction(action=ActionType.DONE, reason="Logged in"),
            ]
        )
        ai_rec = AIDriver(
            rec_driver,
            rec_provider,
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(tmp_path),
                step_delay_ms=0,
            ),
            test_name="fuzzy_replay_test",
        )
        assert ai_rec.achieve("Sign in as alice").completed is True

        # Verify target_fingerprint was persisted in cache JSON
        store = ReplayCacheStore(tmp_path)
        cache_doc = json.loads(store.path_for("fuzzy_replay_test").read_text(encoding="utf-8"))
        assert "entry_meta" in cache_doc
        fps = [
            meta.get("target_fingerprint")
            for meta in cache_doc["entry_meta"].values()
            if "target_fingerprint" in meta
        ]
        assert any(fp.get("selector") == "#username" for fp in fps)
        assert any(fp.get("selector") == "#login-btn" for fp in fps)

        # Replay with BOTH a counter change ("Inbox (3)" -> "Inbox (4)") AND a shifted mark_id (+1)!
        shifted_marks = [
            ElementMark(
                mark_id=1,
                tag="button",
                role="button",
                name="Dismiss promo",
                text="Dismiss promo",
                selector="#promo-dismiss",
                bbox=BoundingBox(x=0, y=0, width=120, height=20),
            ),
            ElementMark(
                mark_id=2,
                tag="a",
                role="link",
                name="Inbox (4)",
                text="Inbox (4)",
                selector="#inbox-link",
                bbox=BoundingBox(x=10, y=25, width=90, height=20),
            ),
            ElementMark(
                mark_id=3,
                tag="input",
                role="textbox",
                name="username",
                placeholder="Username",
                selector="#username",
                bbox=BoundingBox(x=10, y=60, width=120, height=24),
            ),
            ElementMark(
                mark_id=4,
                tag="button",
                role="button",
                name="Sign In",
                text="Sign In",
                selector="#login-btn",
                bbox=BoundingBox(x=10, y=100, width=100, height=30),
            ),
        ]

        rep_driver = FakeBrowserDriver(
            url="https://app.example.com/login",
            marks=shifted_marks,
            page_text="Inbox (4) | Login page",
        )
        rep_provider = MockProvider(
            actions=[AgentAction(action=ActionType.FAIL, reason="Must not call LLM")]
        )
        ai_rep = AIDriver(
            rep_driver,
            rep_provider,
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(tmp_path),
                step_delay_ms=0,
            ),
            test_name="fuzzy_replay_test",
        )
        rep_res = ai_rep.achieve("Sign in as alice")
        assert rep_res.completed is True
        assert rep_res.cache_hits == 3
        assert rep_res.healed_steps == 0
        assert len(rep_provider.action_calls) == 0
        assert rep_res.token_usage is not None
        assert rep_res.token_usage.cost_usd == 0.0
        # Verify mark_ids were remapped from 2->3 and 3->4!
        assert rep_driver.executed_actions[0].mark_id == 3
        assert rep_driver.executed_actions[1].mark_id == 4

        # HEAL mode also replays shifted marks at $0.00 without calling LLM
        heal_driver = FakeBrowserDriver(
            url="https://app.example.com/login",
            marks=shifted_marks,
            page_text="Inbox (4) | Login page",
        )
        heal_provider = MockProvider(
            actions=[AgentAction(action=ActionType.FAIL, reason="Must not call LLM")]
        )
        ai_heal = AIDriver(
            heal_driver,
            heal_provider,
            config=AgentConfig(
                cache_mode=CacheMode.HEAL,
                cache_dir=str(tmp_path),
                step_delay_ms=0,
            ),
            test_name="fuzzy_replay_test",
        )
        heal_res = ai_heal.achieve("Sign in as alice")
        assert heal_res.completed is True
        assert heal_res.cache_hits == 3
        assert heal_res.healed_steps == 0
        assert len(heal_provider.action_calls) == 0

    def test_mobile_shifted_marks_replay_at_zero_cost_via_fingerprint(
        self, tmp_path: Path
    ) -> None:
        rec_driver = FakeMobileDriver(platform=MobilePlatform.ANDROID)
        rec_ai = AIDriver(
            rec_driver,
            MockProvider(
                actions=[
                    AgentAction(action=ActionType.FILL, mark_id=1, text="u@example.com"),
                    AgentAction(action=ActionType.TAP, mark_id=3, reason="Tap Sign In"),
                    AgentAction(action=ActionType.DONE, reason="Done"),
                ]
            ),
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(tmp_path),
                step_delay_ms=0,
            ),
            test_name="mobile_shift_test",
        )
        assert rec_ai.achieve("Sign in on mobile").completed is True

        # Insert a top banner so every existing mark_id shifts by +1
        banner = ElementMark(
            mark_id=1,
            tag="button",
            role="button",
            name="New Feature Banner",
            text="New Feature Banner",
            selector="~promo_banner",
            bbox=BoundingBox(x=0, y=40, width=1080, height=80),
            accessibility_id="promo_banner",
            resource_id="com.example.app:id/promo_banner",
            element_class="android.widget.Button",
        )
        shifted_mobile = [banner] + [
            m.model_copy(update={"mark_id": m.mark_id + 1})
            for m in default_mobile_marks(MobilePlatform.ANDROID)
        ]

        rep_driver = FakeMobileDriver(platform=MobilePlatform.ANDROID, marks=shifted_mobile)
        rep_provider = MockProvider()
        rep_ai = AIDriver(
            rep_driver,
            rep_provider,
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(tmp_path),
                step_delay_ms=0,
            ),
            test_name="mobile_shift_test",
        )
        rep_res = rep_ai.achieve("Sign in on mobile")
        assert rep_res.completed is True
        assert rep_res.cache_hits == 3
        assert len(rep_provider.action_calls) == 0
        assert rep_driver.executed_actions[0].mark_id == 2
        assert rep_driver.executed_actions[1].mark_id == 4

    def test_fuzzy_replay_rejects_completely_unrelated_page(self, tmp_path: Path) -> None:
        rec_driver = FakeBrowserDriver(url="https://app.example.com/login")
        rec_ai = AIDriver(
            rec_driver,
            MockProvider(
                actions=[
                    AgentAction(action=ActionType.CLICK, mark_id=3, reason="Click Login"),
                    AgentAction(action=ActionType.DONE, reason="Done"),
                ]
            ),
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(tmp_path),
                step_delay_ms=0,
            ),
            test_name="unrelated_page_test",
        )
        assert rec_ai.achieve("Click login").completed is True

        unrelated_marks = [
            ElementMark(
                mark_id=1,
                tag="button",
                role="button",
                name="Contact Support",
                text="Contact Support",
                selector="#support-500",
                bbox=BoundingBox(x=10, y=10, width=100, height=30),
            )
        ]
        rep_driver = FakeBrowserDriver(
            url="https://app.example.com/login",
            marks=unrelated_marks,
        )
        rep_ai = AIDriver(
            rep_driver,
            MockProvider(),
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(tmp_path),
                step_delay_ms=0,
            ),
            test_name="unrelated_page_test",
        )
        with pytest.raises(ReplayCacheError):
            rep_ai.achieve("Click login")

    def test_file_lock_weak_value_dictionary_never_evicts_active_lock(
        self, tmp_path: Path
    ) -> None:
        assert isinstance(_PATH_LOCKS, weakref.WeakValueDictionary)

        held_path = tmp_path / "held_target.json.lock"
        held_lock_obj = FileLock(held_path)
        held_rlock = held_lock_obj._thread_lock

        # Churn well past the old 1024 eviction threshold
        for idx in range(1500):
            _ = _lock_for_path(tmp_path / f"ephemeral_{idx}.json.lock")

        # Active lock MUST still map to the exact same RLock instance
        assert _lock_for_path(held_path) is held_rlock

        # Dropping ephemeral references allows garbage collection without leaking
        gc.collect()
        assert len(_PATH_LOCKS) < 100

        # Concurrent threads acquiring FileLock on the same path serialize cleanly
        shared_file = tmp_path / "shared_cache.json"
        active_holders = 0
        max_concurrent = 0
        guard = threading.Lock()
        errors: list[BaseException] = []

        def worker() -> None:
            nonlocal active_holders, max_concurrent
            try:
                for _ in range(15):
                    with FileLock(shared_file, timeout_s=5.0):
                        with guard:
                            active_holders += 1
                            max_concurrent = max(max_concurrent, active_holders)
                        with guard:
                            active_holders -= 1
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors
        assert max_concurrent == 1


# ---------------------------------------------------------------------------
# 3. Providers hardening: prompts, Gemini thinkingConfig/responseSchema, usage lock
# ---------------------------------------------------------------------------


class TestProviderPromptsAndMobileAddendum:
    def test_system_prompts_include_mobile_actions_and_remove_ecommerce_heuristics(self) -> None:
        mobile_actions = (
            "tap",
            "long_press",
            "swipe",
            "pinch",
            "press_back",
            "hide_keyboard",
            "deep_link",
            "background_app",
        )
        forbidden_ecommerce_phrases = (
            "Put in basket",
            "Add to cart",
            "Drop item",
            "View details...",
            "cart badge",
            "Complete order",
        )
        for prompt in (ACTION_SYSTEM_PROMPT, BATCH_ACTION_SYSTEM_PROMPT):
            for act in mobile_actions:
                assert f'"{act}"' in prompt
            for phrase in forbidden_ecommerce_phrases:
                assert phrase not in prompt

    def test_build_action_system_prompt_appends_mobile_addendum_only_for_mobile(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        assert is_mobile_snapshot(sample_snapshot) is False
        assert build_action_system_prompt(sample_snapshot, batch=False) == ACTION_SYSTEM_PROMPT
        assert (
            build_action_system_prompt(sample_snapshot, batch=True) == BATCH_ACTION_SYSTEM_PROMPT
        )

        mobile_snap = PageSnapshot(
            url="myapp://login",
            title="Login",
            viewport_width=1080,
            viewport_height=2400,
            marks=default_mobile_marks(MobilePlatform.ANDROID),
        )
        assert is_mobile_snapshot(mobile_snap) is True
        single_mobile_prompt = build_action_system_prompt(mobile_snap, batch=False)
        batch_mobile_prompt = build_action_system_prompt(mobile_snap, batch=True)
        assert MOBILE_ACTION_PROMPT_ADDENDUM in single_mobile_prompt
        assert MOBILE_ACTION_PROMPT_ADDENDUM in batch_mobile_prompt

    def test_all_http_providers_send_mobile_addendum_for_mobile_snapshot(self) -> None:
        mobile_snap = PageSnapshot(
            url="myapp://home",
            title="Home",
            viewport_width=1080,
            viewport_height=2400,
            marks=default_mobile_marks(MobilePlatform.ANDROID),
        )

        # OpenAI
        oa_body: dict[str, Any] = {}

        def oa_handler(req: httpx.Request) -> httpx.Response:
            nonlocal oa_body
            oa_body = json.loads(req.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": json.dumps({"action": "done"})}}]},
            )

        OpenAIProvider(
            ProviderConfig(provider=ProviderName.OPENAI, api_key="sk-test"),
            transport=httpx.MockTransport(oa_handler),
        ).decide_action(goal="Tap login", snapshot=mobile_snap, history=[])
        assert MOBILE_ACTION_PROMPT_ADDENDUM in oa_body["messages"][0]["content"]

        # Anthropic
        ant_body: dict[str, Any] = {}

        def ant_handler(req: httpx.Request) -> httpx.Response:
            nonlocal ant_body
            ant_body = json.loads(req.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "id": "msg_1",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "t1",
                            "name": "reinwright_action",
                            "input": {"action": "tap", "mark_id": 3},
                        }
                    ],
                },
            )

        AnthropicProvider(
            ProviderConfig(provider=ProviderName.ANTHROPIC, api_key="sk-ant-test"),
            transport=httpx.MockTransport(ant_handler),
        ).decide_action(goal="Tap login", snapshot=mobile_snap, history=[])
        ant_sys = (
            ant_body["system"][0]["text"]
            if isinstance(ant_body["system"], list)
            else ant_body["system"]
        )
        assert MOBILE_ACTION_PROMPT_ADDENDUM in ant_sys

        # Gemini
        gem_body: dict[str, Any] = {}

        def gem_handler(req: httpx.Request) -> httpx.Response:
            nonlocal gem_body
            gem_body = json.loads(req.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={"candidates": [{"content": {"parts": [{"text": '{"action":"done"}'}]}}]},
            )

        GeminiProvider(
            ProviderConfig(provider=ProviderName.GEMINI, api_key="AIza-test"),
            transport=httpx.MockTransport(gem_handler),
        ).decide_action(goal="Tap login", snapshot=mobile_snap, history=[])
        assert (
            MOBILE_ACTION_PROMPT_ADDENDUM
            in gem_body["systemInstruction"]["parts"][0]["text"]
        )

        # Ollama
        ol_body: dict[str, Any] = {}

        def ol_handler(req: httpx.Request) -> httpx.Response:
            nonlocal ol_body
            ol_body = json.loads(req.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={"message": {"role": "assistant", "content": '{"action":"done"}'}},
            )

        OllamaProvider(
            ProviderConfig(provider=ProviderName.OLLAMA, model="llama3.2-vision"),
            transport=httpx.MockTransport(ol_handler),
        ).decide_action(goal="Tap login", snapshot=mobile_snap, history=[])
        assert MOBILE_ACTION_PROMPT_ADDENDUM in ol_body["messages"][0]["content"]


class TestGeminiThinkingConfigAndResponseSchema:
    def _ok_gemini_handler(self, captured: dict[str, Any], text: str = '{"action":"done"}'):
        def handler(request: httpx.Request) -> httpx.Response:
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={"candidates": [{"content": {"parts": [{"text": text}]}}]},
            )

        return handler

    @pytest.mark.parametrize(
        ("model", "expected_budget"),
        [
            ("gemini-2.5-flash", 0),
            ("gemini-2.5-flash-lite", 0),
            ("google/gemini-2.5-flash", 0),
            ("gemini-2.5-pro", 128),
            ("gemini-2.0-flash", None),
            ("gemini-1.5-pro", None),
        ],
    )
    def test_default_thinking_config_per_model(
        self,
        sample_snapshot: PageSnapshot,
        monkeypatch: pytest.MonkeyPatch,
        model: str,
        expected_budget: int | None,
    ) -> None:
        monkeypatch.delenv("REINWRIGHT_GEMINI_THINKING_BUDGET", raising=False)
        captured: dict[str, Any] = {}
        provider = GeminiProvider(
            ProviderConfig(provider=ProviderName.GEMINI, model=model, api_key="AIza-test"),
            transport=httpx.MockTransport(self._ok_gemini_handler(captured)),
        )
        assert provider.thinking_budget == expected_budget
        provider.decide_action(goal="Done", snapshot=sample_snapshot, history=[])
        gen_cfg = captured["body"]["generationConfig"]
        if expected_budget is None:
            assert "thinkingConfig" not in gen_cfg
        else:
            assert gen_cfg["thinkingConfig"] == {"thinkingBudget": expected_budget}

    def test_thinking_budget_user_and_env_overrides(
        self,
        sample_snapshot: PageSnapshot,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Explicit integer override
        captured: dict[str, Any] = {}
        provider = GeminiProvider(
            ProviderConfig(
                provider=ProviderName.GEMINI,
                model="gemini-2.5-flash",
                api_key="AIza-test",
            ),
            transport=httpx.MockTransport(self._ok_gemini_handler(captured)),
            thinking_budget=512,
        )
        provider.decide_action(goal="Done", snapshot=sample_snapshot, history=[])
        assert captured["body"]["generationConfig"]["thinkingConfig"] == {"thinkingBudget": 512}

        # Explicit None disables thinkingConfig even on gemini-2.5-flash
        captured2: dict[str, Any] = {}
        provider_none = GeminiProvider(
            ProviderConfig(
                provider=ProviderName.GEMINI,
                model="gemini-2.5-flash",
                api_key="AIza-test",
            ),
            transport=httpx.MockTransport(self._ok_gemini_handler(captured2)),
            thinking_budget=None,
        )
        provider_none.decide_action(goal="Done", snapshot=sample_snapshot, history=[])
        assert "thinkingConfig" not in captured2["body"]["generationConfig"]

        # Environment variable override
        monkeypatch.setenv("REINWRIGHT_GEMINI_THINKING_BUDGET", "256")
        captured3: dict[str, Any] = {}
        provider_env = GeminiProvider(
            ProviderConfig(
                provider=ProviderName.GEMINI,
                model="gemini-2.5-flash",
                api_key="AIza-test",
            ),
            transport=httpx.MockTransport(self._ok_gemini_handler(captured3)),
        )
        provider_env.decide_action(goal="Done", snapshot=sample_snapshot, history=[])
        assert captured3["body"]["generationConfig"]["thinkingConfig"] == {"thinkingBudget": 256}

    def test_thought_parts_are_excluded_from_json_response(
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
                                    {"thought": True, "text": "Let me think: {not json}"},
                                    {"text": '{"action": "click", "mark_id": 3, "reason": "Go"}'},
                                ]
                            }
                        }
                    ]
                },
            )

        provider = GeminiProvider(
            ProviderConfig(
                provider=ProviderName.GEMINI,
                model="gemini-2.5-pro",
                api_key="AIza-test",
            ),
            transport=httpx.MockTransport(handler),
        )
        action = provider.decide_action(goal="Click login", snapshot=sample_snapshot, history=[])
        assert action.action == ActionType.CLICK
        assert action.mark_id == 3

    def test_strict_response_schema_sent_and_falls_back_on_http_400(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        captured: dict[str, Any] = {}
        provider = GeminiProvider(
            ProviderConfig(provider=ProviderName.GEMINI, api_key="AIza-test"),
            transport=httpx.MockTransport(self._ok_gemini_handler(captured)),
        )
        provider.decide_action(goal="Done", snapshot=sample_snapshot, history=[])
        schema = captured["body"]["generationConfig"]["responseSchema"]
        assert schema["type"] == "object"
        assert "tap" in schema["properties"]["action"]["enum"]
        assert "$defs" not in schema
        assert "additionalProperties" not in schema

        # Batch schema
        captured_batch: dict[str, Any] = {}
        provider_batch = GeminiProvider(
            ProviderConfig(provider=ProviderName.GEMINI, api_key="AIza-test"),
            transport=httpx.MockTransport(
                self._ok_gemini_handler(
                    captured_batch,
                    text='{"actions":[{"action":"done","reason":"ok"}]}',
                )
            ),
        )
        actions = provider_batch.decide_actions(goal="Done", snapshot=sample_snapshot, history=[])
        assert len(actions) == 1
        batch_schema = captured_batch["body"]["generationConfig"]["responseSchema"]
        assert batch_schema["properties"]["actions"]["type"] == "array"

        # Extract schema conversion handles $defs, anyOf nullability, and omits empty objects
        class _Item(BaseModel):
            name: str
            note: str | None = None

        class _Payload(BaseModel):
            items: list[_Item]
            total: float

        converted = to_gemini_response_schema(_Payload.model_json_schema())
        assert converted is not None
        assert "$defs" not in converted
        item_props = converted["properties"]["items"]["items"]["properties"]
        assert item_props["note"]["type"] == "string"
        assert item_props["note"]["nullable"] is True
        assert to_gemini_response_schema({"type": "object"}) is None

        # HTTP 400 fallback retries without responseSchema
        requests_seen: list[dict[str, Any]] = []

        def fallback_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            requests_seen.append(body)
            if "responseSchema" in body["generationConfig"]:
                return httpx.Response(400, json={"error": {"message": "Invalid responseSchema"}})
            return httpx.Response(
                200,
                json={"candidates": [{"content": {"parts": [{"text": '{"total": 10.5}'}]}}]},
            )

        provider_fb = GeminiProvider(
            ProviderConfig(provider=ProviderName.GEMINI, api_key="AIza-test"),
            transport=httpx.MockTransport(fallback_handler),
        )
        extracted = provider_fb.extract(
            prompt="Extract total",
            json_schema=_Payload.model_json_schema(),
            snapshot=sample_snapshot,
        )
        assert extracted == {"total": 10.5}
        assert len(requests_seen) == 2
        assert "responseSchema" in requests_seen[0]["generationConfig"]
        assert "responseSchema" not in requests_seen[1]["generationConfig"]


class TestBaseHTTPProviderThreadSafety:
    def test_concurrent_record_usage_is_thread_safe(self) -> None:
        provider = BaseHTTPProvider(
            ProviderConfig(
                provider=ProviderName.OPENAI,
                api_key="sk-test",
                pricing_per_1m=(1.0, 2.0),
            ),
            api_key="sk-test",
            model="gpt-4o-mini",
            base_url="https://api.example.test/v1",
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})),
        )

        num_threads = 16
        iters_per_thread = 100
        barrier = threading.Barrier(num_threads)
        errors: list[BaseException] = []

        def worker() -> None:
            try:
                barrier.wait()
                for _ in range(iters_per_thread):
                    provider._record_usage(
                        prompt_tokens=10,
                        completion_tokens=5,
                        cache_creation_tokens=2,
                        cache_read_tokens=3,
                    )
                    _ = provider.last_token_usage
                    _ = provider.total_token_usage
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors
        total_calls = num_threads * iters_per_thread
        tot = provider.total_token_usage
        assert tot.prompt_tokens == total_calls * 10
        assert tot.completion_tokens == total_calls * 5
        assert tot.cache_creation_tokens == total_calls * 2
        assert tot.cache_read_tokens == total_calls * 3
        assert tot.total_tokens == total_calls * 20
        assert provider.last_token_usage is not None
        assert provider.last_token_usage.prompt_tokens == 10


class TestProviderConfigPricingOverrides:
    def test_provider_config_pricing_overrides_and_env_end_to_end(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        sample_snapshot: PageSnapshot,
    ) -> None:
        from reinwright.core.providers.base import (
            PRICING_FILE_ENV_VAR,
            PRICING_OVERRIDES_ENV_VAR,
            estimate_cost_usd,
        )

        # 1. ProviderConfig.pricing_overrides applies end-to-end in BaseHTTPProvider._record_usage
        def _ok_handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": json.dumps({"action": "done"})}}],
                    "usage": {"prompt_tokens": 100_000, "completion_tokens": 50_000},
                },
            )

        cfg = ProviderConfig(
            provider=ProviderName.OPENAI,
            model="custom-enterprise-model-v2",
            api_key="sk-test",
            pricing_overrides={"custom-enterprise-model-v2": (10.0, 20.0)},
        )
        provider = OpenAIProvider(cfg, transport=httpx.MockTransport(_ok_handler))
        provider.decide_action(goal="Finish", snapshot=sample_snapshot, history=[])
        # (100_000 * 10 + 50_000 * 20) / 1_000_000 = 1.0 + 1.0 = 2.0
        assert provider.total_token_usage.cost_usd == pytest.approx(2.0)

        # 2. ProviderConfig.pricing_file accepts Path or str and overrides env/defaults
        pricing_json = tmp_path / "custom_pricing.json"
        pricing_json.write_text(
            json.dumps({"file-only-model": {"input": 4.0, "output": 8.0}}),
            encoding="utf-8",
        )
        cfg_file = ProviderConfig(
            provider=ProviderName.OPENAI,
            model="file-only-model",
            api_key="sk-test",
            pricing_file=pricing_json,
        )
        assert estimate_cost_usd("file-only-model", 500_000, 250_000, config=cfg_file) == pytest.approx(4.0)

        # 3. REINWRIGHT_PRICING_OVERRIDES env var works end-to-end and is overridden by config
        monkeypatch.delenv(PRICING_FILE_ENV_VAR, raising=False)
        monkeypatch.setenv(
            PRICING_OVERRIDES_ENV_VAR,
            json.dumps({"env-model-x": [3.0, 6.0], "custom-enterprise-model-v2": [99.0, 99.0]}),
        )
        assert estimate_cost_usd("env-model-x", 1_000_000, 500_000) == pytest.approx(6.0)
        # Config pricing_overrides takes precedence over env var
        assert estimate_cost_usd("custom-enterprise-model-v2", 100_000, 50_000, config=cfg) == pytest.approx(2.0)
        # Explicit pricing_per_1m takes precedence over pricing_overrides
        cfg_explicit = cfg.model_copy(update={"pricing_per_1m": (1.0, 2.0)})
        assert estimate_cost_usd(
            "custom-enterprise-model-v2", 1_000_000, 500_000, config=cfg_explicit
        ) == pytest.approx(2.0)
