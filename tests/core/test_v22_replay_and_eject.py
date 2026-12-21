"""Comprehensive v2.2.0 tests for ReplayCacheStore v2, Eject-to-Playwright compiler, and loop_guard."""

from __future__ import annotations

import ast
import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from reinwright.core import replay_cache as rc_mod
from reinwright.core.compiler import (
    EjectOptions,
    _build_receiver,
    _build_url_expect_stmt,
    _format_frame_selector,
    compile_cache_to_playwright,
    compile_steps_to_playwright,
    resolve_playwright_locator,
)
from reinwright.core.loop_guard import (
    apply_loop_guard,
    count_consecutive_repeats,
    count_oscillation_cycles,
    normalize_target_description,
)
from reinwright.core.replay_cache import (
    FileLock,
    ReplayCacheStore,
    _cleanup_dead_thread_lock_entries,
    _fingerprint_matches_page_structure,
    _is_pid_alive,
    _parse_lock_metadata,
    _reset_process_lock_state,
    compute_mark_similarity,
    element_fingerprint,
    find_matching_mark,
    is_ephemeral_id,
    normalize_selector_for_fingerprint,
    normalize_text_for_fingerprint,
)
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    BoundingBox,
    ElementMark,
    StepRecord,
)


def _mark(
    mark_id: int,
    *,
    tag: str = "button",
    role: str = "button",
    name: str = "",
    text: str = "",
    placeholder: str = "",
    aria_label: str = "",
    input_type: str = "",
    selector: str = "",
    context: str = "",
    frame_path: list[str] | None = None,
) -> ElementMark:
    return ElementMark(
        mark_id=mark_id,
        tag=tag,
        role=role,
        name=name,
        text=text,
        placeholder=placeholder,
        aria_label=aria_label,
        input_type=input_type,
        selector=selector,
        context=context,
        frame_path=frame_path or [],
        bbox=BoundingBox(x=10.0, y=10.0 * mark_id, width=100.0, height=30.0),
    )


# ---------------------------------------------------------------------------
# 1. ReplayCacheStore v2: Stable Structural Keys & Dynamic/Ephemeral Tolerance
# ---------------------------------------------------------------------------


class TestReplayCacheV2StructuralKeys:
    @pytest.mark.parametrize(
        "ephemeral",
        [
            ":r1:",
            ":R1a:",
            r"\:r1\:",
            "«r1»",
            "_r_1_",
            "mui-98431",
            "mui-p-12345-T-1",
            "radix-:r1:",
            "radix-:r1:-trigger",
            "radix-12345",
            "radix-wrapper-9",
            "chakra-modal-12",
            "chakra-popover--header-:r1:",
            "headlessui-listbox-button-12",
            "headlessui-menu-item-:r1:",
            "field-:r2:",
            "menu-button-42",
            "react-aria1234567890-1",
            "react-select-2-input",
            "downshift-0-input",
            "mantine-9x8y7z6w",
            "550e8400-e29b-41d4-a716-446655440000",
            "item-550e8400-e29b-41d4-a716-446655440000",
            "a1b2c3d4",
            "btn-9f8e7d6c",
            "comp-98431",
            "987654",
        ],
    )
    def test_is_ephemeral_id_detects_generated_ids(self, ephemeral: str) -> None:
        assert is_ephemeral_id(ephemeral) is True

    @pytest.mark.parametrize(
        "stable",
        [
            "login-btn",
            "username",
            "mui-theme-toggle",
            "row-1",
            "step-2",
            "coffee",
            "checkout-form",
        ],
    )
    def test_is_ephemeral_id_preserves_semantic_ids(self, stable: str) -> None:
        assert is_ephemeral_id(stable) is False

    def test_compute_key_stable_across_badges_counters_timestamps_and_ephemeral_ids(self) -> None:
        store = ReplayCacheStore()

        marks_run1 = [
            _mark(
                1,
                tag="button",
                name="Inbox (3)",
                text="Inbox (3)",
                selector="#:r1:",
            ),
            _mark(
                2,
                tag="button",
                name="Notifications [99+]",
                text="Updated 2026-04-12T10:15:00Z",
                selector="div#mui-12345 > button#radix-:r1:-trigger.css-1a2b3c4",
            ),
            _mark(
                3,
                tag="a",
                role="link",
                name="Last synced 3 mins ago at 09:05 AM",
                text="Last synced 3 mins ago at 09:05 AM",
                selector='[id="chakra-modal-12"] > a#item-550e8400-e29b-41d4-a716-446655440000',
            ),
            _mark(
                4,
                tag="button",
                name="Cart $29.99",
                text="Cart $29.99",
                selector="#btn-a1b2c3d4",
            ),
        ]

        marks_run2 = [
            _mark(
                1,
                tag="button",
                name="Inbox (17)",
                text="Inbox (17)",
                selector=r"#\:r9\:",
            ),
            _mark(
                2,
                tag="button",
                name="Notifications [4]",
                text="Updated 2026-12-20T21:58:39.456+02:00",
                selector="div#mui-98431 > button#radix-:r8:-trigger.css-9z8y7x6",
            ),
            _mark(
                3,
                tag="a",
                role="link",
                name="Last synced just now at 14:35:22",
                text="Last synced just now at 14:35:22",
                selector='[id="chakra-modal-99"] > a#item-11111111-2222-3333-4444-555555555555',
            ),
            _mark(
                4,
                tag="button",
                name="Cart $149.50",
                text="Cart $149.50",
                selector="#btn-9f8e7d6c",
            ),
        ]

        key1 = store.compute_key(
            goal="Open Cart",
            url="https://app.example.com/dashboard?ts=100",
            step_index=1,
            marks=marks_run1,
        )
        key2 = store.compute_key(
            goal="Open Cart",
            url="https://app.example.com/dashboard?ts=999",
            step_index=1,
            marks=marks_run2,
        )
        assert key1 == key2

        # Semantic selector or label changes still invalidate the key
        marks_changed = list(marks_run2)
        marks_changed[3] = _mark(
            4,
            tag="button",
            name="Checkout",
            text="Checkout",
            selector="#checkout-btn",
        )
        key_changed = store.compute_key(
            goal="Open Cart",
            url="https://app.example.com/dashboard",
            step_index=1,
            marks=marks_changed,
        )
        assert key_changed != key1

    def test_normalize_selector_and_text_helpers(self) -> None:
        assert normalize_selector_for_fingerprint("div#mui-98431 > button#:r1:") == (
            "div#<ephemeral> > button#<ephemeral>"
        )
        assert normalize_selector_for_fingerprint("#login-btn:nth-of-type(1)") == (
            "#login-btn:nth-of-type(1)"
        )
        assert normalize_text_for_fingerprint("Saved Apr 12, 2026 at 2:35 PM (3 mins ago)") == (
            "saved <date> at <time> (<reltime>)"
        )

    def test_legacy_v1_cache_file_remains_readable(self, tmp_path: Path) -> None:
        store = ReplayCacheStore(tmp_path)
        marks = [_mark(1, tag="button", name="Sign In", text="Sign In", selector="#signin")]
        legacy_key = store.compute_legacy_key(
            goal="Sign in",
            url="https://app.example.com/login",
            step_index=1,
            marks=marks,
        )
        action = AgentAction(action=ActionType.CLICK, mark_id=1, reason="Click Sign In")
        store.put_action(
            "legacy_flow",
            legacy_key,
            action,
            marks=marks,
            goal="Sign in",
            url="https://app.example.com/login",
            step_index=1,
        )

        # Direct legacy key lookup works
        assert store.get_action("legacy_flow", legacy_key) == action
        # Fuzzy lookup with v2 store also resolves legacy entry seamlessly
        fuzzy = store.find_fuzzy_action(
            "legacy_flow",
            goal="Sign in",
            url="https://app.example.com/login",
            step_index=1,
            marks=marks,
        )
        assert fuzzy == action


# ---------------------------------------------------------------------------
# 2. ReplayCacheStore v2: In-Memory Caching & External Change Invalidation
# ---------------------------------------------------------------------------


class TestReplayCacheInMemoryCache:
    def test_in_memory_cache_avoids_reparsing_and_invalidates_on_write_and_external_edit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store = ReplayCacheStore(tmp_path)
        test_name = "test_mem_cache"
        a1 = AgentAction(action=ActionType.CLICK, mark_id=1, reason="First")
        a2 = AgentAction(action=ActionType.CLICK, mark_id=2, reason="Second")
        store.put_action(test_name, "k1", a1)

        parse_count = 0
        real_loads = json.loads

        def counting_loads(*args: Any, **kwargs: Any) -> Any:
            nonlocal parse_count
            parse_count += 1
            return real_loads(*args, **kwargs)

        monkeypatch.setattr(rc_mod.json, "loads", counting_loads)

        # First read parses from disk once; repeated reads hit in-memory cache (0 extra parses)
        assert store.get_action(test_name, "k1") == a1
        assert store.get_action(test_name, "k1") == a1
        assert store.get_action_with_meta(test_name, "k1") is not None
        assert store.get_action(test_name, "missing_key") is None
        assert parse_count == 1

        # Writing via store invalidates the in-memory cache
        store.put_action(test_name, "k2", a2)
        assert store.get_action(test_name, "k2") == a2
        # 1 parse inside put_action (_read_document_for_write) + 1 parse on first read after write
        assert parse_count == 3
        # Subsequent read hits memory cache again
        assert store.get_action(test_name, "k1") == a1
        assert parse_count == 3

        # External/cross-process modification invalidates cache via mtime_ns / size / inode change
        other_store = ReplayCacheStore(tmp_path)
        a3 = AgentAction(action=ActionType.DONE, reason="External process update")
        other_store.put_action(test_name, "k3", a3)

        assert store.get_action(test_name, "k3") == a3
        assert parse_count == 5  # 1 inside other_store.put_action + 1 refresh in store

        # invalidate() clears memory cache too
        store.invalidate(test_name)
        assert store.get_action(test_name, "k1") is None


# ---------------------------------------------------------------------------
# 3. ReplayCacheStore v2: Fail-Closed Ambiguity Detection
# ---------------------------------------------------------------------------


class TestFailClosedAmbiguityDetection:
    def test_identical_repeated_buttons_fail_closed_and_log_warning(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        identical_buttons = [
            _mark(i, tag="button", name="Add to Cart", text="Add to Cart", selector="button.add")
            for i in range(1, 11)
        ]
        ref_fp = element_fingerprint(identical_buttons[3])

        with caplog.at_level(logging.WARNING, logger="reinwright.core.replay_cache"):
            matched = find_matching_mark(ref_fp, identical_buttons)

        assert matched is None
        assert any("Ambiguous replay mark match" in rec.message for rec in caplog.records)

        # End-to-end find_fuzzy_action also fails closed instead of clicking button #1
        store = ReplayCacheStore(tmp_path)
        key = store.compute_key(
            goal="Add item to cart",
            url="https://shop.example.com/items",
            step_index=1,
            marks=identical_buttons,
        )
        store.put_action(
            "ambiguous_cart",
            key,
            AgentAction(action=ActionType.CLICK, mark_id=4, reason="Click 4th Add to Cart"),
            marks=identical_buttons,
            goal="Add item to cart",
            url="https://shop.example.com/items",
            step_index=1,
        )
        shifted = [m.model_copy(update={"mark_id": m.mark_id + 100}) for m in identical_buttons]
        assert (
            store.find_fuzzy_action(
                "ambiguous_cart",
                goal="Add item to cart",
                url="https://shop.example.com/items",
                step_index=1,
                marks=shifted,
            )
            is None
        )

        # Non-mark page-structure check still recognizes the page even with repeated buttons
        assert _fingerprint_matches_page_structure(ref_fp, shifted) is True

    def test_distinguishing_context_selector_or_frame_resolves_unambiguously(self) -> None:
        # 1. Distinct frame_path disambiguates identical buttons
        f_a = _mark(1, text="Submit", name="Submit", selector="button.pay", frame_path=["frame_a"])
        f_b = _mark(2, text="Submit", name="Submit", selector="button.pay", frame_path=["frame_b"])
        assert find_matching_mark(element_fingerprint(f_b), [f_a, f_b]) == f_b

        # 2. Distinct structural row selector disambiguates identical Delete buttons
        r1 = _mark(1, text="Delete", name="Delete", selector="tr:nth-of-type(1) > td > button")
        r2 = _mark(2, text="Delete", name="Delete", selector="tr:nth-of-type(2) > td > button")
        assert find_matching_mark(element_fingerprint(r2), [r1, r2]) == r2

        # 3. Exact numeric context match wins over normalized-only sibling; missing exact fails closed
        o1 = _mark(1, text="Delete", name="Delete", selector="button.del", context="Order #101")
        o2 = _mark(2, text="Delete", name="Delete", selector="button.del", context="Order #102")
        o3 = _mark(3, text="Delete", name="Delete", selector="button.del", context="Order #103")
        assert find_matching_mark(element_fingerprint(o2), [o1, o2]) == o2
        assert find_matching_mark(element_fingerprint(o3), [o1, o2]) is None

        # 4. Single ephemeral ID mutation still matches cleanly
        old_btn = _mark(1, text="Save", name="Save", selector="button#mui-12345")
        new_btn = _mark(7, text="Save", name="Save", selector="button#mui-98431")
        assert compute_mark_similarity(old_btn, new_btn) > 0.9
        assert find_matching_mark(element_fingerprint(old_btn), [new_btn]) == new_btn

    def test_p0_single_remaining_wrong_row_and_conflicting_testid_fail_closed(self) -> None:
        # Case 1: Recorded Delete for Order 1002 (#row-2 > button.delete); only Order 1001 left.
        rec = _mark(
            2,
            tag="button",
            role="button",
            name="Delete",
            text="Delete",
            aria_label="Delete",
            selector="#row-2 > button.delete",
            context="Order 1002",
        )
        cur = _mark(
            1,
            tag="button",
            role="button",
            name="Delete",
            text="Delete",
            aria_label="Delete",
            selector="#row-1 > button.delete",
            context="Order 1001",
        )
        assert find_matching_mark(element_fingerprint(rec), [cur]) is None

        # Case 2: Generic shared class selector + conflicting row context -> must also fail closed.
        rec_generic = _mark(2, name="Delete", text="Delete", selector="button.delete", context="Order 1002")
        cur_generic = _mark(1, name="Delete", text="Delete", selector="button.delete", context="Order 1001")
        assert find_matching_mark(element_fingerprint(rec_generic), [cur_generic]) is None

        # Case 3: Price variant with conflicting data-testid MUST disqualify match.
        rec_price = _mark(
            1,
            name="Buy Now",
            text="Buy Now",
            selector='button[data-testid="buy-19"]',
            context="Widget $19.99",
        )
        cur_price_diff_tid = _mark(
            2,
            name="Buy Now",
            text="Buy Now",
            selector='button[data-testid="buy-24"]',
            context="Widget $24.99",
        )
        assert compute_mark_similarity(rec_price, cur_price_diff_tid) == 0.0
        assert find_matching_mark(element_fingerprint(rec_price), [cur_price_diff_tid]) is None

        # Case 4: Same data-testid with updated price still matches cleanly!
        cur_price_same_tid = _mark(
            3,
            name="Buy Now",
            text="Buy Now",
            selector='button[data-testid="buy-19"]',
            context="Widget $24.99",
        )
        assert find_matching_mark(element_fingerprint(rec_price), [cur_price_same_tid]) == cur_price_same_tid


# ---------------------------------------------------------------------------
# 4. ReplayCacheStore v2: FileLock PID Liveness & Per-Process Cleanup
# ---------------------------------------------------------------------------


class TestFileLockPidLivenessAndCleanup:
    def test_pid_liveness_handles_process_lookup_and_permission_errors(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert _is_pid_alive(os.getpid()) is True
        assert _is_pid_alive(0) is False
        assert _is_pid_alive(-5) is False

        def raise_lookup(_pid: int, _sig: int) -> None:
            raise ProcessLookupError()

        def raise_perm(_pid: int, _sig: int) -> None:
            raise PermissionError()

        monkeypatch.setattr(os, "kill", raise_lookup)
        assert _is_pid_alive(12345) is False

        monkeypatch.setattr(os, "kill", raise_perm)
        assert _is_pid_alive(12345) is True

    def test_lock_writes_pid_metadata_and_fast_reaps_dead_same_host_pid(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "pid_lock.json"
        with FileLock(target, timeout_s=1.0, stale_after_s=3600.0) as lk:
            payload = lk.lock_path.read_text(encoding="ascii").strip()
            parsed_pid, parsed_host = _parse_lock_metadata(payload)
            assert parsed_pid == os.getpid()
            assert parsed_host == rc_mod._LOCAL_HOST_ID

        # Dead same-host PID is reaped immediately even when mtime is fresh and stale_after_s is huge
        lock = FileLock(target, timeout_s=1.0, stale_after_s=3600.0)
        lock.lock_path.write_text(
            f"pid=9999999;tid=1;ns=1;host={rc_mod._LOCAL_HOST_ID}\n",
            encoding="ascii",
        )
        monkeypatch.setattr(rc_mod, "_is_pid_alive", lambda pid: pid == os.getpid())
        with lock:
            assert lock.lock_path.exists()
            new_pid, _ = _parse_lock_metadata(lock.lock_path.read_text(encoding="ascii"))
            assert new_pid == os.getpid()
        assert not lock.lock_path.exists()

    def test_live_pid_lock_is_not_stolen_even_past_stale_after_s(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "live_pid.json"
        lock = FileLock(target, timeout_s=0.05, stale_after_s=0.1, max_stale_after_s=120.0)
        lock.lock_path.write_text(
            f"pid=424242;tid=1;ns=1;host={rc_mod._LOCAL_HOST_ID}\n",
            encoding="ascii",
        )
        old_ts = time.time() - 10.0
        os.utime(lock.lock_path, (old_ts, old_ts))

        monkeypatch.setattr(rc_mod, "_is_pid_alive", lambda pid: pid == 424242)
        with pytest.raises(TimeoutError):
            lock.acquire()
        assert lock.lock_path.exists()
        lock.lock_path.unlink()

    def test_p2_reused_or_namespaced_pid_reclaimed_after_max_stale_and_touch_heartbeat(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "reused_pid.json"
        lock = FileLock(target, timeout_s=0.5, stale_after_s=0.1, max_stale_after_s=1.0)
        lock.lock_path.write_text(
            f"pid=1;tid=1;ns=1;host={rc_mod._LOCAL_HOST_ID}\n",
            encoding="ascii",
        )
        ancient_ts = time.time() - 60.0
        os.utime(lock.lock_path, (ancient_ts, ancient_ts))

        # PID 1 reports alive (e.g. PID reuse / container namespace), but age >= max_stale_after_s
        # falls back to age-based reclaim instead of deadlocking forever.
        monkeypatch.setattr(rc_mod, "_is_pid_alive", lambda _pid: True)
        with lock:
            assert lock.lock_path.exists()
            before_mtime = os.lstat(lock.lock_path).st_mtime_ns
            old_hold_ts = time.time() - 5.0
            os.utime(lock.lock_path, (old_hold_ts, old_hold_ts))
            assert lock.touch() is True
            assert os.lstat(lock.lock_path).st_mtime_ns > before_mtime - 1_000_000_000
        assert not lock.lock_path.exists()

    def test_dead_thread_tracking_cleanup_and_fork_reset(self) -> None:
        dead_tid = 999_999_999_123
        fake_key = ("/tmp/fake.lock", dead_tid)
        with rc_mod._PATH_LOCKS_GUARD:
            rc_mod._HELD_LOCK_DEPTHS[fake_key] = 1
            rc_mod._HELD_LOCK_TOKENS[fake_key] = "stale"
            rc_mod._HELD_LOCK_IDENTITIES[fake_key] = (1, 2)
            _cleanup_dead_thread_lock_entries()
            assert fake_key not in rc_mod._HELD_LOCK_DEPTHS
            assert fake_key not in rc_mod._HELD_LOCK_TOKENS
            assert fake_key not in rc_mod._HELD_LOCK_IDENTITIES

        # Verify fork reset clears tracking structures cleanly without leaving stale state
        saved_depths = dict(rc_mod._HELD_LOCK_DEPTHS)
        try:
            rc_mod._HELD_LOCK_DEPTHS[("/tmp/other.lock", threading.get_ident())] = 1
            _reset_process_lock_state()
            assert rc_mod._HELD_LOCK_DEPTHS == {}
            assert rc_mod._HELD_LOCK_TOKENS == {}
            assert rc_mod._HELD_LOCK_IDENTITIES == {}
        finally:
            rc_mod._HELD_LOCK_DEPTHS.update(saved_depths)


# ---------------------------------------------------------------------------
# 5. ReplayCacheStore v2 url_after + Compiler Navigation Assertions
# ---------------------------------------------------------------------------


class TestUrlAfterPersistenceAndEjectAssertions:
    def test_put_action_persists_url_after_and_compiler_emits_navigation_assertions(
        self, tmp_path: Path
    ) -> None:
        store = ReplayCacheStore(tmp_path)
        test_name = "tests/test_nav.py::test_checkout_nav"
        marks = [
            _mark(1, tag="input", role="textbox", name="Email", input_type="email", selector="#email"),
            _mark(2, tag="button", role="button", text="Continue", selector="#continue"),
        ]
        k1 = store.compute_key(goal="Checkout", url="https://shop.example.com/cart", step_index=1, marks=marks)
        k2 = store.compute_key(goal="Checkout", url="https://shop.example.com/cart", step_index=2, marks=marks)

        # Step 1 stays on /cart (no spurious URL assertion should be emitted!)
        store.put_action(
            test_name,
            k1,
            AgentAction(action=ActionType.FILL, mark_id=1, text="buyer@example.com"),
            marks=marks,
            goal="Checkout",
            url="https://shop.example.com/cart",
            url_after="https://shop.example.com/cart?token=secret_should_strip",
            step_index=1,
        )
        # Step 2 navigates to /confirm?step=2 (with volatile token stripped)
        cache_path = store.put_action(
            test_name,
            k2,
            AgentAction(action=ActionType.CLICK, mark_id=2),
            marks=marks,
            goal="Checkout",
            url="https://shop.example.com/cart",
            url_after="https://shop.example.com/confirm?token=secret123&step=2",
            step_index=2,
        )

        meta1 = store.get_entry_meta(test_name, k1)
        meta2 = store.get_entry_meta(test_name, k2)
        assert meta1 is not None and meta1["url_after"] == "https://shop.example.com/cart"
        assert meta2 is not None and meta2["url_after"] == "https://shop.example.com/confirm?step=2"
        assert "secret123" not in cache_path.read_text(encoding="utf-8")

        # Default url_after=None keeps backward compatibility
        k3 = store.compute_key(goal="Checkout", url="https://shop.example.com/confirm", step_index=3, marks=marks)
        store.put_action(
            test_name,
            k3,
            AgentAction(action=ActionType.DONE, reason="Done"),
            goal="Checkout",
            url="https://shop.example.com/confirm?step=2",
            step_index=3,
        )
        meta3 = store.get_entry_meta(test_name, k3)
        assert meta3 is not None and "url_after" not in meta3

        # Compile cache: should emit path-only regex expect(page).to_have_url(...) ONLY for /confirm
        res = compile_cache_to_playwright(
            cache_path,
            options=EjectOptions(include_harness=False, emit_expect_assertions=True),
        )
        assert res.ast_valid is True
        ast.parse(res.code)
        assert 'expect(page).to_have_url(re.compile("/confirm(?:[?#].*)?$"))' in res.code
        assert "shop.example.com" not in res.code
        assert res.code.count("to_have_url") == 1

    def test_p1_url_userinfo_query_secrets_and_frame_path_sanitization(
        self, tmp_path: Path
    ) -> None:
        # 1. userinfo URL must not crash with ValueError and must drop credentials cleanly
        sanitized = rc_mod._sanitize_url_for_meta(
            "https://alice:s3cr3tPass@app.example.com:8443/x?code=abc&otp=123456&"
            "client_secret=cs_1&auth=a1&key=k1&secret=s1&assertion=as1&"
            "SAMLResponse=saml1&api_key=sk-live-1234567890abcdef1234&tab=2"
        )
        assert sanitized == "https://app.example.com:8443/x?tab=2"
        for leaked in (
            "alice",
            "s3cr3tPass",
            "code=",
            "otp=",
            "client_secret",
            "auth=",
            "key=",
            "secret=",
            "assertion=",
            "SAMLResponse",
            "api_key",
            "sk-live-",
            "REDACTED",
        ):
            assert leaked not in sanitized

        # 2. Malformed bracket URL falls back cleanly instead of raising ValueError
        assert rc_mod._sanitize_url_for_meta("https://[not-ipv6]:bad/path?secret=x").startswith("/")

        # 3. _normalize_url_path / meta["path"] strips sensitive query params and inline secrets
        store = ReplayCacheStore(tmp_path)
        iframe_mark = _mark(
            1,
            tag="button",
            text="Confirm",
            selector="#confirm",
            frame_path=[
                "https://u:p@auth.example.com/embed?client_secret=cs_999&token=tok_888&view=card",
                "iframe >> nth=0",
            ],
        )
        fp = element_fingerprint(iframe_mark)
        assert fp["frame_path"] == ["https://auth.example.com/embed?view=card", "iframe >> nth=0"]

        key = store.compute_key(
            goal="Confirm OAuth",
            url="https://app.example.com/callback?api_key=sk-live-1234567890abcdef1234&code=oauth_code&step=1",
            step_index=1,
            marks=[iframe_mark],
        )
        cache_path = store.put_action(
            "test_url_hygiene",
            key,
            AgentAction(action=ActionType.CLICK, mark_id=1),
            marks=[iframe_mark],
            goal="Confirm OAuth",
            url="https://app.example.com/callback?api_key=sk-live-1234567890abcdef1234&code=oauth_code&step=1",
            url_after="https://user:pw@recording-host:9999/done?SAMLResponse=xyz&b=2&a=1",
            step_index=1,
        )
        raw_json = cache_path.read_text(encoding="utf-8")
        for leaked in ("sk-live-", "oauth_code", "cs_999", "tok_888", "user:pw", "SAMLResponse"):
            assert leaked not in raw_json

        meta = store.get_entry_meta("test_url_hygiene", key)
        assert meta is not None
        assert meta["path"] == "/callback?step=1"
        assert meta["url_after"] == "https://recording-host:9999/done?a=1&b=2"

        # 4. Ejected test uses path-only regex for cache-derived url_after (no hardcoded recording host)
        res = compile_cache_to_playwright(cache_path, options=EjectOptions(include_harness=False))
        assert res.ast_valid is True
        ast.parse(res.code)
        assert 'expect(page).to_have_url(re.compile("/done(?:[?#].*)?$"))' in res.code
        assert "recording-host" not in res.code

        # 5. _build_url_expect_stmt redacts inline secrets and never emits exact redacted full URLs
        used: set[str] = set()
        stmt = _build_url_expect_stmt(
            "https://app.example.com/auth?token=ghp_1234567890abcdefghijklmnop",
            await_prefix="",
            used_imports=used,
        )
        assert "ghp_1234567890abcdefghijklmnop" not in stmt
        assert "REDACTED" not in stmt
        assert 're.compile("/auth(?:[?#].*)?$")' in stmt
        assert "re" in used


# ---------------------------------------------------------------------------
# 6. Compiler v2.2: Container Scoping, Nested/Unnamed Iframes, SWITCH_TAB
# ---------------------------------------------------------------------------


class TestCompilerV22Polish:
    def test_container_scoping_for_repeatable_elements_without_testid(self) -> None:
        # 1. Explicit container_selector + row_text
        expr1, strat1 = resolve_playwright_locator(
            {
                "tag": "button",
                "text": "Add to Cart",
                "container_selector": ".product-card",
                "row_text": "Camp Lantern",
            }
        )
        assert strat1 == "get_by_role"
        assert expr1 == (
            'page.locator(".product-card").filter(has_text="Camp Lantern")'
            '.get_by_role("button", name="Add to Cart", exact=True)'
        )

        # 2. ARIA [role="row"] ancestor with context
        expr2, strat2 = resolve_playwright_locator(
            _mark(
                1,
                tag="button",
                text="Delete",
                context="Bob Jones",
                selector='div[role="row"]:nth-of-type(2) > button',
            )
        )
        assert strat2 == "get_by_role"
        assert expr2 == (
            'page.locator("div[role=\\"row\\"]").filter(has_text="Bob Jones")'
            '.get_by_role("button", name="Delete", exact=True)'
        )

        # 3. Repeatable table row / list item / article / card at nth >= 2 WITHOUT context
        expr3, strat3 = resolve_playwright_locator(
            _mark(
                2,
                tag="button",
                text="Delete",
                selector="tbody > tr:nth-of-type(3) > td:nth-of-type(4) > button:nth-of-type(1)",
            )
        )
        assert strat3 == "get_by_role"
        assert expr3 == 'page.locator("tr").nth(2).get_by_role("button", name="Delete", exact=True)'

        expr4, strat4 = resolve_playwright_locator(
            _mark(
                3,
                tag="button",
                text="Remove",
                selector="ul > li:nth-of-type(2) > button:nth-of-type(1)",
            )
        )
        assert strat4 == "get_by_role"
        assert expr4 == 'page.locator("li").nth(1).get_by_role("button", name="Remove", exact=True)'

        expr5, strat5 = resolve_playwright_locator(
            _mark(
                4,
                tag="button",
                text="Buy",
                selector="div.product-card:nth-of-type(4) > button",
            )
        )
        assert strat5 == "get_by_role"
        assert expr5 == (
            'page.locator("div.product-card").nth(3).get_by_role("button", name="Buy", exact=True)'
        )

    @pytest.mark.parametrize(
        ("raw_frame", "expected"),
        [
            ("iframe >> nth=1", "iframe >> nth=1"),
            ("iframe:nth-of-type(2)", "iframe:nth-of-type(2)"),
            ('iframe[data-testid="card-frame"]', 'iframe[data-testid="card-frame"]'),
            ("iframe#checkout-frame", "iframe#checkout-frame"),
            ("div.modal > iframe", "div.modal > iframe"),
            ("frame_1", "iframe >> nth=0"),
            ("frame_3", "iframe >> nth=2"),
            ("iframe_2", "iframe >> nth=1"),
            ("unnamed", "iframe >> nth=0"),
            ("unnamed_2", "iframe >> nth=1"),
            ("nth=2", "iframe >> nth=2"),
            ("about:srcdoc", "iframe >> nth=0"),
            ("about:srcdoc#2", "iframe >> nth=2"),
            ("about:blank[1]", "iframe >> nth=1"),
            ("about:srcdoc >> nth=3", "iframe >> nth=3"),
            ("about:blank#frame_2", "iframe >> nth=1"),
            ("about:srcdoc:nth(1)", "iframe >> nth=1"),
            ("data:text/html,<h1>hi</h1>", "iframe >> nth=0"),
            ("blob:https://example.com/1234", "iframe >> nth=0"),
            ("payment_frame", 'iframe[name="payment_frame"]'),
            ("outer frame", 'iframe[name="outer frame"]'),
            ("https://pay.example.com/embed/card?pk=1", 'iframe[src*="/embed/card"]'),
        ],
    )
    def test_format_frame_selector_handles_nested_and_unnamed_iframes(
        self, raw_frame: str, expected: str
    ) -> None:
        assert _format_frame_selector(raw_frame) == expected

    def test_build_receiver_nested_chains_and_cache_roundtrip(self, tmp_path: Path) -> None:
        nested_receiver = _build_receiver(
            "page",
            {"frame_path": ["outer_frame", "about:srcdoc#1", 'iframe[data-testid="card"]']},
        )
        assert nested_receiver == (
            'page.frame_locator("iframe[name=\\"outer_frame\\"]")'
            '.frame_locator("iframe >> nth=1")'
            '.frame_locator("iframe[data-testid=\\"card\\"]")'
        )
        # String chain with >> splits nested frames while preserving >> nth=k
        assert _build_receiver("page", {"frame_path": "#outer >> iframe >> nth=1"}) == (
            'page.frame_locator("#outer").frame_locator("iframe >> nth=1")'
        )

        # Round-trip through ReplayCacheStore preserves frame_path in compiled Playwright code
        store = ReplayCacheStore(tmp_path)
        nested_mark = _mark(
            1,
            tag="button",
            text="Pay Now",
            selector="button.pay",
            frame_path=["#checkout-shell", "about:srcdoc#1"],
        )
        key = store.compute_key(
            goal="Pay in iframe",
            url="https://shop.example.com/pay",
            step_index=1,
            marks=[nested_mark],
        )
        cache_path = store.put_action(
            "test_nested_iframe",
            key,
            AgentAction(action=ActionType.CLICK, mark_id=1),
            marks=[nested_mark],
            goal="Pay in iframe",
            url="https://shop.example.com/pay",
            step_index=1,
        )
        res = compile_cache_to_playwright(cache_path, options=EjectOptions(include_harness=False))
        assert res.ast_valid is True
        ast.parse(res.code)
        assert (
            'page.frame_locator("#checkout-shell").frame_locator("iframe >> nth=1")'
            '.get_by_role("button", name="Pay Now", exact=True).click()'
        ) in res.code

    def test_compile_switch_tab_sync_async_and_executable(self) -> None:
        steps = [
            StepRecord(
                step_index=1,
                goal="Open and inspect receipt tab",
                url_before="https://app.example.com/orders",
                url_after="https://app.example.com/orders",
                action=AgentAction(action=ActionType.CLICK, mark_id=1),
                outcome=ActionOutcome(success=True, target_description="[1] <a> View Receipt"),
            ),
            StepRecord(
                step_index=2,
                goal="Open and inspect receipt tab",
                url_before="https://app.example.com/orders",
                url_after="https://app.example.com/receipt/42",
                action=AgentAction(action=ActionType.SWITCH_TAB, tab_index=1),
                outcome=ActionOutcome(success=True),
            ),
            StepRecord(
                step_index=3,
                goal="Open and inspect receipt tab",
                url_before="https://app.example.com/receipt/42",
                url_after="https://app.example.com/receipt/42",
                action=AgentAction(action=ActionType.CLICK, mark_id=2),
                outcome=ActionOutcome(success=True, target_description="[2] <button> Download PDF"),
            ),
            StepRecord(
                step_index=4,
                goal="Open and inspect receipt tab",
                url_before="https://app.example.com/receipt/42",
                url_after="https://app.example.com/orders",
                action=AgentAction(action=ActionType.SWITCH_TAB, tab_index=-2),
                outcome=ActionOutcome(success=True),
            ),
        ]

        sync_res = compile_steps_to_playwright(
            steps,
            test_name="multi_tab_receipt",
            options=EjectOptions(include_harness=False, async_mode=False),
        )
        assert sync_res.ast_valid is True
        ast.parse(sync_res.code)
        assert "_pages = page.context.pages" in sync_res.code
        assert "assert len(_pages) > 1" in sync_res.code
        assert "page = _pages[1]" in sync_res.code
        assert "page.bring_to_front()" in sync_res.code
        assert 'expect(page).to_have_url("https://app.example.com/receipt/42")' in sync_res.code
        assert "assert len(_pages) >= 2" in sync_res.code
        assert "page = _pages[-2]" in sync_res.code
        assert "review multi-tab handling" not in sync_res.code

        # Execute the generated sync test function against mock Playwright pages!
        page0 = MagicMock(name="page0")
        page1 = MagicMock(name="page1")
        ctx = MagicMock(name="context")
        ctx.pages = [page0, page1]
        page0.context = ctx
        page1.context = ctx

        ns: dict[str, Any] = {}
        exec(compile(sync_res.code, "<ejected>", "exec"), ns)
        ns["expect"] = MagicMock()
        ns["test_multi_tab_receipt"](page0)
        page1.bring_to_front.assert_called_once()
        page1.get_by_role.assert_called_once_with("button", name="Download PDF", exact=True)
        page0.bring_to_front.assert_called_once()

        # Async mode emits await page.bring_to_front()
        async_res = compile_steps_to_playwright(
            steps,
            test_name="multi_tab_receipt",
            options=EjectOptions(include_harness=False, async_mode=True),
        )
        assert async_res.ast_valid is True
        ast.parse(async_res.code)
        assert "await page.bring_to_front()" in async_res.code
        assert 'await expect(page).to_have_url("https://app.example.com/receipt/42")' in async_res.code


# ---------------------------------------------------------------------------
# 7. Loop Guard Alignment with Volatile URLs & Dynamic Descriptions
# ---------------------------------------------------------------------------


class TestLoopGuardVolatileAlignment:
    def test_volatile_query_params_do_not_bypass_repeat_or_oscillation_detection(self) -> None:
        click_a = AgentAction(action=ActionType.CLICK, mark_id=4, reason="Click")
        click_b = AgentAction(action=ActionType.CLICK, mark_id=5, reason="Other")

        repeated_steps = [
            StepRecord(
                step_index=1,
                goal="Sort",
                url_before="https://shop.example.com/list?_t=100",
                url_after="https://shop.example.com/list?_t=101",
                action=click_a,
                outcome=ActionOutcome(success=True),
            ),
            StepRecord(
                step_index=2,
                goal="Sort",
                url_before="https://shop.example.com/list?_t=101",
                url_after="https://shop.example.com/list?_t=102",
                action=click_a,
                outcome=ActionOutcome(success=True),
            ),
        ]
        assert count_consecutive_repeats(repeated_steps, "https://shop.example.com/list?_t=102") == 2
        ctx, _ = apply_loop_guard(
            repeated_steps,
            url_before="https://shop.example.com/list?_t=102",
            context=None,
        )
        assert ctx is not None and "LOOP WARNING" in ctx

        # Meaningful query param change still breaks loop detection
        paged_steps = [
            StepRecord(
                step_index=1,
                goal="Paginate",
                url_before="https://shop.example.com/list?page=1",
                url_after="https://shop.example.com/list?page=2",
                action=click_a,
                outcome=ActionOutcome(success=True),
            ),
            StepRecord(
                step_index=2,
                goal="Paginate",
                url_before="https://shop.example.com/list?page=2",
                url_after="https://shop.example.com/list?page=3",
                action=click_a,
                outcome=ActionOutcome(success=True),
            ),
        ]
        assert count_consecutive_repeats(paged_steps, "https://shop.example.com/list?page=3") == 0

        # Oscillation across volatile timestamps is detected
        osc_steps = [
            StepRecord(
                step_index=i + 1,
                goal="Filter",
                url_before=f"https://shop.example.com/list?ts={100 + i}",
                url_after=f"https://shop.example.com/list?ts={101 + i}",
                action=click_a if i % 2 == 0 else click_b,
                outcome=ActionOutcome(success=True),
            )
            for i in range(4)
        ]
        assert count_oscillation_cycles(osc_steps, "https://shop.example.com/list?ts=104") == 2

    def test_normalize_target_description_aligns_with_replay_cache(self) -> None:
        d1 = normalize_target_description("[4] <button> Inbox (3) #mui-12345 2026-04-12T10:00:00Z")
        d2 = normalize_target_description("[9] <button> Inbox (12) #mui-98431 2026-12-20T21:58:39Z")
        assert d1 == d2
