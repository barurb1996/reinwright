"""Focused v2.2.0 offline tests for PlaywrightDriver locator-first execution,
SPA settling, Shadow DOM, unnamed/nested iframes, SSE detection, and non-blocking route delays.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest

from reinwright.core._driver_security import (
    _SELECT_BY_POINT_JS,
    _SPA_ACTIVITY_TRACKER_JS,
    _SPA_SETTLE_JS,
)
from reinwright.core.chaos import MAX_CHAOS_DELAY_MS, simulate_network
from reinwright.core.driver import (
    MAX_ROUTE_DELAY_MS,
    PlaywrightDriver,
)
from reinwright.types import (
    ActionType,
    AgentAction,
    BoundingBox,
    ElementMark,
    MockRouteConfig,
)
from tests.fakes import FakeFrame, FakeMouse, FakePage, FakeRequest, FakeRoute

# ---------------------------------------------------------------------------
# Full Playwright-like Locator / FrameLocator test doubles
# ---------------------------------------------------------------------------


class _RichLocator:
    """Locator test double implementing full Playwright actionability methods."""

    def __init__(
        self,
        selector: str,
        owner: Any,
        *,
        scope_path: tuple[str, ...] = (),
        nth_index: int | None = None,
    ) -> None:
        self.selector = selector
        self.owner = owner
        self.scope_path = scope_path
        self.nth_index = nth_index

    @property
    def first(self) -> _RichLocator:
        return _RichLocator(self.selector, self.owner, scope_path=self.scope_path, nth_index=0)

    def nth(self, index: int) -> _RichLocator:
        return _RichLocator(self.selector, self.owner, scope_path=self.scope_path, nth_index=index)

    def count(self) -> int:
        if self.selector in self.owner.locator_counts:
            return self.owner.locator_counts[self.selector]
        return 1

    def bounding_box(self) -> dict[str, float] | None:
        boxes = self.owner.locator_boxes.get(self.selector)
        if boxes is not None and self.nth_index is not None and 0 <= self.nth_index < len(boxes):
            return boxes[self.nth_index]
        return None

    def _record(self, op: str, **kwargs: Any) -> None:
        self.owner.locator_calls.append(
            {
                "scope": self.scope_path,
                "selector": self.selector,
                "nth": self.nth_index,
                "op": op,
                **kwargs,
            }
        )
        err = self.owner.fail_ops.get(op)
        if err is not None:
            raise err

    def click(self, *, button: str = "left", timeout: int | None = None) -> None:
        self._record("click", button=button, timeout=timeout)

    def dblclick(self, *, timeout: int | None = None) -> None:
        self._record("dblclick", timeout=timeout)

    def hover(self, *, timeout: int | None = None) -> None:
        self._record("hover", timeout=timeout)

    def fill(self, value: str, *, timeout: int | None = None) -> None:
        self._record("fill", value=value, timeout=timeout)

    def press_sequentially(
        self, text: str, *, delay: int = 0, timeout: int | None = None
    ) -> None:
        self._record("press_sequentially", text=text, delay=delay, timeout=timeout)

    def press(self, key: str, *, timeout: int | None = None) -> None:
        self._record("press", key=key, timeout=timeout)

    def select_option(
        self,
        *,
        label: str | None = None,
        value: str | None = None,
        timeout: int | None = None,
    ) -> None:
        self._record("select_option", label=label, value=value, timeout=timeout)
        if label is not None and label in self.owner.fail_select_labels:
            raise TimeoutError(f"No option with label {label!r}")


class _RichFrameLocator:
    def __init__(self, owner: Any, scope_path: tuple[str, ...]) -> None:
        self.owner = owner
        self.scope_path = scope_path

    def frame_locator(self, selector: str) -> _RichFrameLocator:
        return _RichFrameLocator(self.owner, (*self.scope_path, selector))

    def locator(self, selector: str) -> _RichLocator:
        return _RichLocator(selector, self.owner, scope_path=self.scope_path)


class _RichPage(FakePage):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.locator_calls: list[dict[str, Any]] = []
        self.locator_counts: dict[str, int] = {}
        self.locator_boxes: dict[str, list[dict[str, float]]] = {}
        self.fail_ops: dict[str, Exception] = {}
        self.init_scripts: list[str] = []

    def add_init_script(self, script: str) -> None:
        self.init_scripts.append(script)

    def frame_locator(self, selector: str) -> _RichFrameLocator:
        return _RichFrameLocator(self, (selector,))

    def locator(self, selector: str) -> _RichLocator:  # type: ignore[override]
        return _RichLocator(selector, self, scope_path=())


def _sample_marks() -> list[ElementMark]:
    return [
        ElementMark(
            mark_id=1,
            tag="button",
            name="Submit",
            text="Submit",
            selector="#submit-btn",
            bbox=BoundingBox(x=10.0, y=20.0, width=100.0, height=30.0),
        ),
        ElementMark(
            mark_id=2,
            tag="input",
            name="Email",
            input_type="email",
            selector="#email",
            bbox=BoundingBox(x=10.0, y=70.0, width=200.0, height=30.0),
        ),
        ElementMark(
            mark_id=3,
            tag="select",
            name="Country",
            selector="#country",
            bbox=BoundingBox(x=10.0, y=120.0, width=140.0, height=30.0),
        ),
        ElementMark(
            mark_id=4,
            tag="button",
            name="Disabled Save",
            text="Save",
            selector="#disabled-save",
            bbox=BoundingBox(x=10.0, y=170.0, width=100.0, height=30.0),
            disabled=True,
        ),
        ElementMark(
            mark_id=5,
            tag="div",
            name="No Selector Widget",
            selector="",
            bbox=BoundingBox(x=300.0, y=200.0, width=80.0, height=40.0),
        ),
    ]


# ---------------------------------------------------------------------------
# 1. Locator-first execution & fail-closed actionability
# ---------------------------------------------------------------------------


class TestLocatorFirstExecution:
    def test_all_seven_actions_use_native_locator_first_without_mouse_or_keyboard(self) -> None:
        page = _RichPage()
        driver = PlaywrightDriver(page, include_screenshots=False, action_timeout_ms=4_500)
        marks = _sample_marks()

        assert driver.execute_action(AgentAction(action=ActionType.CLICK, mark_id=1), marks).success
        assert driver.execute_action(
            AgentAction(action=ActionType.FILL, mark_id=2, text="alice@example.com"), marks
        ).success
        assert driver.execute_action(
            AgentAction(action=ActionType.TYPE, mark_id=2, text="+1"), marks
        ).success
        assert driver.execute_action(AgentAction(action=ActionType.HOVER, mark_id=1), marks).success
        assert driver.execute_action(
            AgentAction(action=ActionType.DOUBLE_CLICK, mark_id=1), marks
        ).success
        assert driver.execute_action(
            AgentAction(action=ActionType.RIGHT_CLICK, mark_id=1), marks
        ).success
        assert driver.execute_action(
            AgentAction(action=ActionType.SELECT, mark_id=3, text="Poland"), marks
        ).success

        # Zero raw mouse/keyboard events used when locators are resolvable!
        assert page.mouse.events == []
        assert page.keyboard.events == []

        ops = [(c["op"], c["selector"], c.get("button")) for c in page.locator_calls]
        assert ops == [
            ("click", "#submit-btn", "left"),
            ("fill", "#email", None),
            ("press_sequentially", "#email", None),
            ("hover", "#submit-btn", None),
            ("dblclick", "#submit-btn", None),
            ("click", "#submit-btn", "right"),
            ("select_option", "#country", None),
        ]
        assert page.locator_calls[0]["timeout"] == 4_500
        assert page.locator_calls[1]["value"] == "alice@example.com"
        assert page.locator_calls[2]["text"] == "+1"
        assert page.locator_calls[2]["delay"] == 0
        assert page.locator_calls[6]["label"] == "Poland"
        assert page.locator_calls[6]["timeout"] == 2_000

    @pytest.mark.parametrize(
        ("action", "fail_op"),
        [
            (AgentAction(action=ActionType.CLICK, mark_id=1), "click"),
            (AgentAction(action=ActionType.FILL, mark_id=2, text="abc"), "fill"),
            (AgentAction(action=ActionType.TYPE, mark_id=2, text="abc"), "press_sequentially"),
            (AgentAction(action=ActionType.HOVER, mark_id=1), "hover"),
            (AgentAction(action=ActionType.DOUBLE_CLICK, mark_id=1), "dblclick"),
            (AgentAction(action=ActionType.RIGHT_CLICK, mark_id=1), "click"),
            (AgentAction(action=ActionType.SELECT, mark_id=3, text="Poland"), "select_option"),
        ],
    )
    def test_actionability_errors_never_swallowed_into_coordinate_clicks(
        self,
        action: AgentAction,
        fail_op: str,
    ) -> None:
        page = _RichPage()
        page.fail_ops[fail_op] = TimeoutError("Element is obscured or detached")
        driver = PlaywrightDriver(page, include_screenshots=False)
        marks = _sample_marks()

        outcome = driver.execute_action(action, marks)
        assert outcome.success is False
        assert outcome.error is not None
        assert "obscured or detached" in outcome.error
        assert page.mouse.events == []
        assert page.keyboard.events == []

    def test_zero_match_detached_locator_fails_closed_instead_of_coordinate_fallback(self) -> None:
        page = _RichPage()
        page.locator_counts["#submit-btn"] = 0
        page.fail_ops["click"] = TimeoutError("Locator '#submit-btn' waiting for visible element")
        driver = PlaywrightDriver(page, include_screenshots=False)

        outcome = driver.execute_action(
            AgentAction(action=ActionType.CLICK, mark_id=1),
            _sample_marks(),
        )
        assert outcome.success is False
        assert "waiting for visible element" in (outcome.error or "")
        assert page.mouse.events == []

    def test_multi_match_locator_disambiguates_by_bounding_box(self) -> None:
        page = _RichPage()
        page.locator_counts["button.delete"] = 3
        page.locator_boxes["button.delete"] = [
            {"x": 100.0, "y": 50.0, "width": 80.0, "height": 30.0},
            {"x": 100.0, "y": 150.0, "width": 80.0, "height": 30.0},
            {"x": 100.0, "y": 250.0, "width": 80.0, "height": 30.0},
        ]
        marks = [
            ElementMark(
                mark_id=1,
                tag="button",
                text="Delete",
                selector="button.delete",
                bbox=BoundingBox(x=100.0, y=150.0, width=80.0, height=30.0),
            )
        ]
        driver = PlaywrightDriver(page, include_screenshots=False)
        outcome = driver.execute_action(AgentAction(action=ActionType.CLICK, mark_id=1), marks)
        assert outcome.success is True
        assert page.mouse.events == []
        assert len(page.locator_calls) == 1
        assert page.locator_calls[0]["nth"] == 1

    def test_coordinate_fallback_only_when_no_selector_or_ambiguous_and_logs_debug(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        page = _RichPage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        marks = _sample_marks()

        with caplog.at_level(logging.DEBUG, logger="reinwright.core.driver"):
            # Mark 5 has empty selector -> controlled coordinate fallback
            out_no_sel = driver.execute_action(
                AgentAction(action=ActionType.CLICK, mark_id=5), marks
            )
            assert out_no_sel.success is True
            assert ("click", 340.0, 220.0, "left") in page.mouse.events

            # Coordinate-only action (no mark_id) -> controlled coordinate fallback
            out_coords = driver.execute_action(
                AgentAction(action=ActionType.HOVER, x=42.0, y=84.0), marks
            )
            assert out_coords.success is True
            assert ("move", 42.0, 84.0) in page.mouse.events

        assert any("coordinate fallback" in rec.message for rec in caplog.records)

    @pytest.mark.parametrize(
        "action",
        [
            AgentAction(action=ActionType.CLICK, mark_id=4),
            AgentAction(action=ActionType.FILL, mark_id=4, text="hello"),
            AgentAction(action=ActionType.TYPE, mark_id=4, text="hello"),
            AgentAction(action=ActionType.DOUBLE_CLICK, mark_id=4),
            AgentAction(action=ActionType.RIGHT_CLICK, mark_id=4),
            AgentAction(action=ActionType.SELECT, mark_id=4, text="Option A"),
            AgentAction(action=ActionType.DRAG_AND_DROP, mark_id=4, target_mark_id=1),
            AgentAction(action=ActionType.PRESS, mark_id=4, key="Enter"),
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=4, file_paths=["/tmp/a.txt"]),
        ],
    )
    def test_disabled_mark_fails_closed_before_execution(self, action: AgentAction) -> None:
        page = _RichPage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        marks = _sample_marks()

        outcome = driver.execute_action(action, marks)
        assert outcome.success is False
        assert outcome.error is not None
        assert "disabled" in outcome.error.lower()
        assert page.locator_calls == []
        assert page.mouse.events == []
        assert page.keyboard.events == []
        assert page.evaluated_scripts == []

    def test_press_without_mark_still_executes_even_with_disabled_marks_on_page(self) -> None:
        page = _RichPage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        outcome = driver.execute_action(
            AgentAction(action=ActionType.PRESS, key="Escape"),
            _sample_marks(),
        )
        assert outcome.success is True
        assert ("press", "Escape") in page.keyboard.events

    def test_single_match_bbox_sanity_check_rejects_2d_jump_but_allows_scroll(self) -> None:
        page = _RichPage()
        page.locator_counts["#submit-btn"] = 1
        # Small vertical scroll within threshold (dy=100 <= 150) keeps native locator
        page.locator_boxes["#submit-btn"] = [
            {"x": 10.0, "y": 120.0, "width": 100.0, "height": 30.0},
        ]
        driver = PlaywrightDriver(page, include_screenshots=False)
        marks = _sample_marks()
        out_scrolled = driver.execute_action(AgentAction(action=ActionType.CLICK, mark_id=1), marks)
        assert out_scrolled.success is True
        assert len(page.locator_calls) == 1
        assert page.mouse.events == []

        # Large 1D vertical jump (dy=800 > 150) rejects single match
        page.locator_calls.clear()
        page.locator_boxes["#submit-btn"] = [
            {"x": 10.0, "y": 820.0, "width": 100.0, "height": 30.0},
        ]
        out_jumped_1d = driver.execute_action(AgentAction(action=ActionType.CLICK, mark_id=1), marks)
        assert out_jumped_1d.success is True
        assert page.locator_calls == []
        assert ("click", 60.0, 35.0, "left") in page.mouse.events

        # Severe 2D jump (both X and Y far away from mark_id=1 at (10, 20, 100x30)) rejects single match
        page.locator_calls.clear()
        page.mouse.events.clear()
        page.locator_boxes["#submit-btn"] = [
            {"x": 800.0, "y": 500.0, "width": 100.0, "height": 30.0},
        ]
        out_jumped = driver.execute_action(AgentAction(action=ActionType.CLICK, mark_id=1), marks)
        assert out_jumped.success is True
        assert page.locator_calls == []
        assert ("click", 60.0, 35.0, "left") in page.mouse.events

    def test_drag_and_drop_uses_smooth_steps_10_and_handles_legacy_mouse_stub(self) -> None:
        page = _RichPage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        marks = _sample_marks()

        out = driver.execute_action(
            AgentAction(action=ActionType.DRAG_AND_DROP, mark_id=1, target_mark_id=2),
            marks,
        )
        assert out.success is True
        assert page.mouse.events == [
            ("move", 60.0, 35.0),
            ("down",),
            ("move", 110.0, 85.0, {"steps": 10}),
            ("up",),
        ]

        # Mouse stub without `steps=` keyword still works cleanly
        class _StrictMouse(FakeMouse):
            def move(self, x: float, y: float) -> None:  # type: ignore[override]
                self.events.append(("move", x, y))

        page_legacy = _RichPage()
        page_legacy.mouse = _StrictMouse()
        driver_legacy = PlaywrightDriver(page_legacy, include_screenshots=False)
        out_legacy = driver_legacy.execute_action(
            AgentAction(action=ActionType.DRAG_AND_DROP, mark_id=1, target_mark_id=2),
            marks,
        )
        assert out_legacy.success is True
        assert ("move", 110.0, 85.0) in page_legacy.mouse.events


# ---------------------------------------------------------------------------
# 2. Real SPA settling
# ---------------------------------------------------------------------------


class TestSPASettling:
    def test_spa_settle_scripts_loaded_from_asset_file_and_exclude_sse(self) -> None:
        asset_path = (
            Path(__file__).resolve().parents[2]
            / "src"
            / "reinwright"
            / "core"
            / "assets"
            / "spa_settle.js"
        )
        assert asset_path.is_file()
        asset_text = asset_path.read_text(encoding="utf-8")
        assert "/* __SPA_SETTLE_SPLIT__ */" in asset_text
        assert "MutationObserver" in _SPA_SETTLE_JS
        assert "requestAnimationFrame" in _SPA_SETTLE_JS
        assert "__rwInflightCount" in _SPA_SETTLE_JS
        assert "__rwInflightCount" in _SPA_ACTIVITY_TRACKER_JS
        assert "XMLHttpRequest" in _SPA_ACTIVITY_TRACKER_JS
        assert "window.fetch" in _SPA_ACTIVITY_TRACKER_JS
        assert "text/event-stream" in _SPA_ACTIVITY_TRACKER_JS
        assert "MAX_INFLIGHT_TRACK_MS" in _SPA_ACTIVITY_TRACKER_JS
        assert "__rwIsSseXhr" in _SPA_ACTIVITY_TRACKER_JS

    def test_settle_uses_bounded_wait_for_function_and_skips_when_dialog_pending(self) -> None:
        wf_calls: list[dict[str, Any]] = []

        class _BoundedWaitPage(_RichPage):
            def wait_for_function(
                self,
                expression: str,
                *,
                arg: Any = None,
                timeout: int | None = None,
            ) -> Any:
                wf_calls.append({"expr": expression, "arg": arg, "timeout": timeout})
                return {"settled": True}

        page = _BoundedWaitPage()
        driver = PlaywrightDriver(page, include_screenshots=False, action_timeout_ms=5_000)

        # Uses bounded wait_for_function with explicit timeout (never unbounded page.evaluate)
        driver._arm_spa_activity_tracker()
        driver._settle_after_navigation()
        assert len(wf_calls) == 2
        assert wf_calls[0]["expr"] is _SPA_ACTIVITY_TRACKER_JS
        assert wf_calls[0]["timeout"] == 250
        assert wf_calls[1]["expr"] is _SPA_SETTLE_JS
        assert wf_calls[1]["timeout"] is not None
        assert wf_calls[1]["timeout"] <= 1_350
        assert page.evaluated_scripts == []

        # When a dialog listener is pending, tracker & settle JS are skipped to avoid deadlock
        wf_calls.clear()
        driver.execute_action(
            AgentAction(action=ActionType.HANDLE_DIALOG, dialog_action="accept"),
            _sample_marks(),
        )
        driver._arm_spa_activity_tracker()
        driver._settle_after_navigation()
        assert wf_calls == []
        assert page.evaluated_scripts == []

    def test_settle_after_navigation_caps_timeout_and_retries_context_destroyed(self) -> None:
        attempts: list[dict[str, Any]] = []
        load_waits: list[tuple[str, int]] = []

        class _NavPage(_RichPage):
            def wait_for_load_state(self, state: str = "load", *, timeout: int = 2000) -> None:
                load_waits.append((state, timeout))

            def evaluate(self, script: str, arg: Any = None) -> Any:
                if script is _SPA_SETTLE_JS:
                    attempts.append(dict(arg))
                    if len(attempts) == 1:
                        raise RuntimeError("Execution context was destroyed, most likely because of a navigation")
                    return {"settled": True, "reason": "quiet", "elapsedMs": 42}
                return super().evaluate(script, arg)

        page = _NavPage()
        driver = PlaywrightDriver(page, include_screenshots=False, action_timeout_ms=10_000)
        driver._settle_after_navigation()

        assert len(attempts) == 2
        assert attempts[0]["quietMs"] <= 50
        assert attempts[0]["maxWaitMs"] <= 1_200
        assert len(load_waits) == 2

    def test_settle_after_navigation_fails_safe_on_minimal_fake_page(self) -> None:
        class _MinimalPage:
            url = "https://app.example.test/"

            def evaluate(self, _script: str, _arg: Any = None) -> Any:
                raise RuntimeError("evaluate unsupported")

        driver = PlaywrightDriver(_MinimalPage(), include_screenshots=False)
        # Must not raise
        driver._settle_after_navigation()


# ---------------------------------------------------------------------------
# 3. Shadow DOM, unnamed/nested iframes, SSE, non-blocking route delays, logging
# ---------------------------------------------------------------------------


class TestShadowDomIframesSSEAndRoutes:
    def test_select_by_point_js_pierces_open_shadow_dom_recursively(self) -> None:
        assert "shadowRoot" in _SELECT_BY_POINT_JS
        assert "elementsFromPoint" in _SELECT_BY_POINT_JS
        assert "elementFromPoint" in _SELECT_BY_POINT_JS
        assert "composed: true" in _SELECT_BY_POINT_JS
        assert "disabled" in _SELECT_BY_POINT_JS

    def test_resolve_locator_walks_nested_and_unnamed_frame_paths_via_frame_locator(self) -> None:
        page = _RichPage()
        driver = PlaywrightDriver(page, include_screenshots=False)

        # Nested unnamed iframes (`iframe >> nth=1` -> `iframe >> nth=0`)
        loc1 = driver._resolve_locator("#inner-btn", frame_path=["iframe >> nth=1", "iframe >> nth=0"])
        loc1.click()
        assert page.locator_calls[-1]["scope"] == ("iframe >> nth=1", "iframe >> nth=0")
        assert page.locator_calls[-1]["selector"] == "#inner-btn"

        # 1-based `frame_<N>` -> 0-based `iframe >> nth=<N-1>`
        loc2 = driver._resolve_locator("#pay", frame_path=["frame_2"])
        loc2.click()
        assert page.locator_calls[-1]["scope"] == ("iframe >> nth=1",)

        # Raw CSS selectors: data-testid, id, nth-of-type
        loc3 = driver._resolve_locator(
            "#cvv",
            frame_path=['iframe[data-testid="checkout"]', "iframe#card-frame", "iframe:nth-of-type(2)"],
        )
        loc3.click()
        assert page.locator_calls[-1]["scope"] == (
            'iframe[data-testid="checkout"]',
            "iframe#card-frame",
            "iframe:nth-of-type(2)",
        )

        # about:srcdoc and about:blank translate to frame_locator selectors when not in frame tree
        loc4 = driver._resolve_locator("#doc-btn", frame_path=["about:srcdoc"])
        loc4.click()
        assert page.locator_calls[-1]["scope"] == ("iframe[srcdoc]",)

    def test_resolve_locator_walks_nested_frame_tree_and_never_falls_back_to_top_level(self) -> None:
        page = FakePage()  # No frame_locator() -> pure Frame tree walk
        outer = FakeFrame(name="outer", url="https://app.example.test/outer", parent_frame=page)
        inner_target = FakeFrame(name="shared", url="https://app.example.test/inner", parent_frame=outer)
        top_decoy = FakeFrame(name="shared", url="https://app.example.test/decoy", parent_frame=page)
        unnamed_1 = FakeFrame(name="", url="about:srcdoc", parent_frame=page)
        unnamed_2 = FakeFrame(name="", url="about:srcdoc", parent_frame=page)
        page.frames = [page, top_decoy, outer, inner_target, unnamed_1, unnamed_2]

        driver = PlaywrightDriver(page, include_screenshots=False)

        # Nested named path ["outer", "shared"] resolves to inner_target, NOT top_decoy
        loc_nested = driver._resolve_locator("#country", frame_path=["outer", "shared"])
        loc_nested.select_option(label="Poland")
        assert len(inner_target.selected_options) == 1
        assert top_decoy.selected_options == []
        assert page.selected_options == []

        # Unnamed sibling index (`iframe >> nth=2` -> 3rd child of page: unnamed_1)
        loc_nth = driver._resolve_locator("#opt", frame_path=["iframe >> nth=2"])
        loc_nth.select_option(label="A")
        assert len(unnamed_1.selected_options) == 1

        # 1-based `frame_4` -> 4th child of page: unnamed_2
        loc_f4 = driver._resolve_locator("#opt2", frame_path=["frame_4"])
        loc_f4.select_option(label="B")
        assert len(unnamed_2.selected_options) == 1

        # Ambiguous multiple `about:srcdoc` without index fails closed (no silent top-level fallback!)
        with pytest.raises(ValueError, match="Ambiguous frame_path segment"):
            driver._resolve_locator("#opt", frame_path=["about:srcdoc"])

        # Ambiguous sibling frames sharing the same name MUST fail closed (never silently pick first!)
        dup_a = FakeFrame(name="dup_widget", url="https://app.example.test/a", parent_frame=page)
        dup_b = FakeFrame(name="dup_widget", url="https://app.example.test/b", parent_frame=page)
        page.frames.extend([dup_a, dup_b])
        with pytest.raises(ValueError, match="same name"):
            driver._resolve_locator("#btn", frame_path=["dup_widget"])

        # Ambiguous sibling frames sharing the same non-about URL also fail closed
        dup_url_a = FakeFrame(name="", url="https://app.example.test/same", parent_frame=page)
        dup_url_b = FakeFrame(name="", url="https://app.example.test/same", parent_frame=page)
        page.frames.extend([dup_url_a, dup_url_b])
        with pytest.raises(ValueError, match="same URL"):
            driver._resolve_locator("#btn", frame_path=["https://app.example.test/same"])

        # Non-existent frame NEVER falls back to top-level self._page.locator
        with pytest.raises(ValueError, match="Could not resolve iframe"):
            driver._resolve_locator("#btn", frame_path=["does_not_exist"])

        # Empty segment fails closed
        with pytest.raises(ValueError, match="Invalid empty segment"):
            driver._resolve_locator("#btn", frame_path=[""])

    def test_driver_has_zero_playwright_private_internals(self) -> None:
        driver_src = (
            Path(__file__).resolve().parents[2] / "src" / "reinwright" / "core" / "driver.py"
        ).read_text(encoding="utf-8")
        assert "_impl_obj" not in driver_src
        assert "_finished_promise" not in driver_src

    def test_route_delay_uses_page_wait_for_timeout_not_blocking_sleep(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def _forbid_sleep(_seconds: float) -> None:
            raise AssertionError("Blocking time.sleep must not be called when wait_for_timeout exists")

        monkeypatch.setattr("reinwright.core.driver.time.sleep", _forbid_sleep)
        monkeypatch.setattr("reinwright.core.chaos.time.sleep", _forbid_sleep)

        page = FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        driver.mock_route(
            MockRouteConfig(
                url_pattern="**/api/slow",
                status=200,
                json_body={"ok": True},
                delay_ms=250,
            )
        )
        _, handler = page.routes[0]
        route = FakeRoute(FakeRequest("https://app.example.test/api/slow"))
        handler(route)
        assert route.fulfilled is not None
        assert page.waits == [250]

        # Oversized delay is capped at MAX_ROUTE_DELAY_MS
        page.waits.clear()
        driver.mock_route(
            MockRouteConfig(
                url_pattern="**/api/huge",
                status=200,
                body="ok",
                delay_ms=MAX_ROUTE_DELAY_MS + 99_999,
            )
        )
        _, huge_handler = page.routes[-1]
        huge_handler(FakeRoute(FakeRequest("https://app.example.test/api/huge")))
        assert page.waits == [MAX_ROUTE_DELAY_MS]

        # Chaos controller without sleep_fn also uses page.wait_for_timeout (never time.sleep)
        page2 = FakePage()
        with simulate_network(page2, profile="jitter", seed=7, min_ms=120, max_ms=120):
            r = FakeRoute(FakeRequest("https://app.example.test/api/jitter"))
            page2.dispatch(r)
            assert r.continued is True
        assert page2.waits == [120]

        page3 = FakePage()
        with simulate_network(page3, profile="slow_3g", latency_ms=MAX_CHAOS_DELAY_MS + 5_000):
            r = FakeRoute(FakeRequest("https://app.example.test/api/slow3g"))
            page3.dispatch(r)
            assert r.continued is True
        assert page3.waits == [MAX_CHAOS_DELAY_MS]

    def test_observer_handlers_log_errors_at_debug_instead_of_silent_return(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        page = FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        driver.attach_observer(on_network=lambda _rec: None, on_console_error=lambda _msg: None)

        class _BrokenResponse:
            @property
            def request(self) -> Any:
                raise RuntimeError("boom response")

        class _BrokenRequest:
            @property
            def url(self) -> str:
                raise RuntimeError("boom failed request")

        with caplog.at_level(logging.DEBUG, logger="reinwright.core.driver"):
            driver._handle_response(_BrokenResponse())
            driver._handle_request_failed(_BrokenRequest())

        messages = [rec.message for rec in caplog.records]
        assert any("boom response" in m for m in messages)
        assert any("boom failed request" in m for m in messages)

    @pytest.mark.parametrize(
        ("box", "expected"),
        [
            ({"x": 10.0, "y": 820.0, "width": 100.0, "height": 30.0}, True),  # dx=0, dy=800
            ({"x": 610.0, "y": 20.0, "width": 100.0, "height": 30.0}, True),  # dx=600, dy=0
            ({"x": 10.0, "y": 120.0, "width": 100.0, "height": 30.0}, False),  # dx=0, dy=100
        ],
    )
    def test_single_match_bbox_divergent_catches_1d_jumps(
        self, box: dict[str, float], expected: bool
    ) -> None:
        from reinwright.core._driver_locators import _is_single_match_bbox_divergent

        mark = ElementMark(
            mark_id=1,
            tag="button",
            text="Submit",
            selector="#submit-btn",
            bbox=BoundingBox(x=10.0, y=20.0, width=100.0, height=30.0),
        )
        assert _is_single_match_bbox_divergent(box, mark) is expected
