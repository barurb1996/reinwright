"""Regression tests for Reinwright v2.1.0 P1 Compiler, Grounding v2, and Extraction Recipes."""

from __future__ import annotations

import ast
import importlib.util
import json
import re
from pathlib import Path

import pytest

from reinwright.core import compiler as compiler_mod
from reinwright.core.compiler import (
    EjectOptions,
    _NormalizedStep,
    _order_cache_steps,
    compile_cache_to_playwright,
    compile_steps_to_playwright,
    resolve_playwright_locator,
)
from reinwright.core.extraction_recipes import (
    anchor_in_text,
    coerce_extracted_scalar,
    execute_extraction_recipe,
    find_dom_locator_via_page,
    query_dom_selector_via_page,
    synthesize_extraction_recipe,
    value_regex_for_kind,
)
from reinwright.core.grounding import (
    _DOM_EXTRACT_JS,
    extract_page_snapshot,
    format_marks_for_prompt,
)
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    BoundingBox,
    ElementMark,
    PageSnapshot,
    StepRecord,
)


def _bbox(x: float = 10.0, y: float = 20.0, w: float = 100.0, h: float = 36.0) -> BoundingBox:
    return BoundingBox(x=x, y=y, width=w, height=h)


def _mark(
    mark_id: int,
    *,
    tag: str = "button",
    role: str = "",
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
        bbox=_bbox(),
    )


# ---------------------------------------------------------------------------
# 1. Eject-to-Playwright Compiler: priority, accessible name, context scoping, ordering
# ---------------------------------------------------------------------------


class TestV21CompilerLocatorPriorityAndScoping:
    def test_test_id_attributes_take_priority_over_get_by_role_and_label(self) -> None:
        # data-testid wins over button role+text
        expr, strat = resolve_playwright_locator(
            _mark(1, tag="button", text="Add to cart", selector='[data-testid="add-backpack"]')
        )
        assert strat == "get_by_test_id"
        assert expr == 'page.get_by_test_id("add-backpack")'

        # data-test-id wins over button role+text
        expr, strat = resolve_playwright_locator(
            _mark(2, tag="button", text="Delete", selector='[data-test-id="delete-row-2"]')
        )
        assert strat == "locator"
        assert expr == 'page.locator("[data-test-id=\\"delete-row-2\\"]")'

        # data-test wins over textbox role+aria_label
        expr, strat = resolve_playwright_locator(
            _mark(
                3,
                tag="input",
                input_type="text",
                aria_label="Email",
                selector='[data-test="email-input"]',
            )
        )
        assert strat == "locator"
        assert expr == 'page.locator("[data-test=\\"email-input\\"]")'

        # Ancestor data-testid does NOT hijack child's semantic role locator
        expr, strat = resolve_playwright_locator(
            _mark(
                4,
                tag="button",
                text="Save",
                selector='[data-testid="modal-root"] > button:nth-of-type(1)',
            )
        )
        assert strat == "get_by_role"
        assert expr == 'page.get_by_role("button", name="Save", exact=True)'

    def test_context_scoping_for_repeated_card_and_table_controls(self) -> None:
        # Semantic <article> container strips synthesized " - $price" suffix
        expr, strat = resolve_playwright_locator(
            _mark(
                1,
                tag="button",
                text="Add to cart",
                context="Sauce Labs Bike Light - $9.99",
                selector="article:nth-of-type(2) > button:nth-of-type(1)",
            )
        )
        assert strat == "get_by_role"
        assert expr == (
            'page.locator("article").filter(has_text="Sauce Labs Bike Light")'
            '.get_by_role("button", name="Add to cart", exact=True)'
        )

        # Semantic <tr> table row container
        expr, strat = resolve_playwright_locator(
            _mark(
                2,
                tag="button",
                text="Edit",
                context="Alice Smith",
                selector="tr:nth-of-type(3) > td:nth-of-type(4) > button:nth-of-type(1)",
            )
        )
        assert strat == "get_by_role"
        assert expr == (
            'page.locator("tr").filter(has_text="Alice Smith")'
            '.get_by_role("button", name="Edit", exact=True)'
        )

        # Generic <div> card uses innermost container (.filter(has=...).last)
        expr, strat = resolve_playwright_locator(
            _mark(
                3,
                tag="button",
                text="Select Plan",
                context="Pro Plan - $49.00",
                selector="div:nth-of-type(2) > button:nth-of-type(1)",
            )
        )
        assert strat == "get_by_role"
        assert '.filter(has_text="Pro Plan")' in expr
        assert '.filter(has=page.get_by_role("button", name="Select Plan", exact=True)).last' in expr
        assert expr.endswith('.get_by_role("button", name="Select Plan", exact=True)')

        # Context equal to own label does NOT redundantly scope
        expr, strat = resolve_playwright_locator(
            _mark(
                4,
                tag="a",
                text="Sauce Labs Backpack",
                context="Sauce Labs Backpack",
                selector="article:nth-of-type(1) > a:nth-of-type(1)",
            )
        )
        assert strat == "get_by_role"
        assert expr == 'page.get_by_role("link", name="Sauce Labs Backpack", exact=True)'

    def test_compile_steps_disambiguates_repeated_marks_without_context(self) -> None:
        marks = [
            _mark(1, tag="button", text="Delete", selector="div:nth-of-type(1) > button:nth-of-type(1)"),
            _mark(2, tag="button", text="Delete", selector="div:nth-of-type(2) > button:nth-of-type(1)"),
        ]
        steps = [
            StepRecord(
                step_index=1,
                goal="Delete second row",
                url_before="https://app.example.com/items",
                url_after="https://app.example.com/items",
                action=AgentAction(action=ActionType.CLICK, mark_id=2),
                outcome=ActionOutcome(success=True, target_description="[2] <button> Delete"),
            )
        ]
        res = compile_steps_to_playwright(
            steps,
            test_name="delete_second",
            marks=marks,
            options=EjectOptions(include_harness=False),
        )
        assert res.ast_valid is True
        assert 'page.get_by_role("button", name="Delete", exact=True).nth(1).click()' in res.code

    def test_accessible_name_separated_from_html_name_attribute(self) -> None:
        # Updated grounding.js output: name="" (no accessible name), selector='input[name="user_email"]'
        expr, strat = resolve_playwright_locator(
            _mark(
                1,
                tag="input",
                input_type="text",
                name="",
                selector='input[name="user_email"]',
            )
        )
        assert strat == "locator"
        assert expr == 'page.locator("input[name=\\"user_email\\"]")'
        assert "get_by_role" not in expr
        assert "get_by_label" not in expr

        # With placeholder, emits get_by_placeholder instead of broken get_by_role/get_by_label
        expr, strat = resolve_playwright_locator(
            _mark(
                2,
                tag="input",
                input_type="email",
                name="",
                placeholder="Work email",
                selector='input[name="user_email"]',
            )
        )
        assert strat == "get_by_placeholder"
        assert expr == 'page.get_by_placeholder("Work email")'

        # Legacy cache where name=="user_email" came from HTML name="user_email"
        expr, strat = resolve_playwright_locator(
            {
                "tag": "input",
                "input_type": "text",
                "name": "user_email",
                "selector": 'input[name="user_email"]',
            }
        )
        assert strat == "locator"
        assert expr == 'page.locator("input[name=\\"user_email\\"]")'

        # Legacy password input with HTML name="user_pass" must NOT emit get_by_label("user_pass")
        expr, strat = resolve_playwright_locator(
            {
                "tag": "input",
                "input_type": "password",
                "name": "user_pass",
                "selector": 'input[name="user_pass"]',
            }
        )
        assert strat == "locator"
        assert expr == 'page.locator("input[name=\\"user_pass\\"]")'

        # Explicit html_name without selector synthesizes input[name="..."]
        expr, strat = resolve_playwright_locator(
            {
                "tag": "input",
                "input_type": "text",
                "html_name": "user_email",
            }
        )
        assert strat == "locator"
        assert expr == 'page.locator("input[name=\\"user_email\\"]")'

        # True aria-label or <label> still emits get_by_role / get_by_label
        expr, strat = resolve_playwright_locator(
            {
                "tag": "input",
                "input_type": "text",
                "aria_label": "Email Address",
                "html_name": "user_email",
                "selector": 'input[name="user_email"]',
            }
        )
        assert strat == "get_by_role"
        assert expr == 'page.get_by_role("textbox", name="Email Address", exact=True)'

    def test_dead_css_escape_regexes_removed(self) -> None:
        assert not hasattr(compiler_mod, "_CSS_HEX_ESCAPE_RE")
        assert not hasattr(compiler_mod, "_CSS_CHAR_ESCAPE_RE")


class TestV21CompilerStepOrdering:
    def test_repeated_goal_with_different_context_hash_does_not_interleave(self) -> None:
        items = [
            (
                "k_r2_s2",
                0,
                _NormalizedStep(
                    action_name="click",
                    step_index=2,
                    goal="add item",
                    cache_path="/item/2",
                    context_hash="ctx_b",
                    recorded_at=201.0,
                    reason="run2_step2",
                ),
            ),
            (
                "k_r1_s1",
                1,
                _NormalizedStep(
                    action_name="click",
                    step_index=1,
                    goal="add item",
                    cache_path="/catalog",
                    context_hash="ctx_a",
                    recorded_at=100.0,
                    reason="run1_step1",
                ),
            ),
            (
                "k_mid",
                2,
                _NormalizedStep(
                    action_name="click",
                    step_index=1,
                    goal="return to catalog",
                    cache_path="/cart",
                    context_hash=None,
                    recorded_at=150.0,
                    reason="middle_goal",
                ),
            ),
            (
                "k_r2_s1",
                3,
                _NormalizedStep(
                    action_name="click",
                    step_index=1,
                    goal="add item",
                    cache_path="/catalog",
                    context_hash="ctx_b",
                    recorded_at=200.0,
                    reason="run2_step1",
                ),
            ),
            (
                "k_r1_s2",
                4,
                _NormalizedStep(
                    action_name="done",
                    step_index=2,
                    goal="add item",
                    cache_path="/item/1",
                    context_hash="ctx_a",
                    recorded_at=101.0,
                    reason="run1_step2",
                ),
            ),
        ]
        ordered = _order_cache_steps(items)
        assert [s.reason for s in ordered] == [
            "run1_step1",
            "run1_step2",
            "middle_goal",
            "run2_step1",
            "run2_step2",
        ]

    def test_repeated_goal_with_same_context_hash_preserves_sessions(self) -> None:
        items = [
            (
                "k4",
                0,
                _NormalizedStep(
                    action_name="done",
                    step_index=2,
                    goal="add item",
                    cache_path="/page2",
                    context_hash=None,
                    recorded_at=201.0,
                    reason="run2_done",
                ),
            ),
            (
                "k3",
                1,
                _NormalizedStep(
                    action_name="click",
                    step_index=1,
                    goal="add item",
                    cache_path="/page2",
                    context_hash=None,
                    recorded_at=200.0,
                    reason="run2_click",
                ),
            ),
            (
                "k2",
                2,
                _NormalizedStep(
                    action_name="done",
                    step_index=2,
                    goal="add item",
                    cache_path="/page1",
                    context_hash=None,
                    recorded_at=101.0,
                    reason="run1_done",
                ),
            ),
            (
                "k1",
                3,
                _NormalizedStep(
                    action_name="click",
                    step_index=1,
                    goal="add item",
                    cache_path="/page1",
                    context_hash=None,
                    recorded_at=100.0,
                    reason="run1_click",
                ),
            ),
        ]
        ordered = _order_cache_steps(items)
        assert [s.reason for s in ordered] == [
            "run1_click",
            "run1_done",
            "run2_click",
            "run2_done",
        ]

    def test_healed_earlier_step_merges_back_into_original_session(self) -> None:
        items = [
            (
                "k_s1_healed",
                0,
                _NormalizedStep(
                    action_name="click",
                    step_index=1,
                    goal="checkout",
                    cache_path="/cart",
                    context_hash="c1",
                    recorded_at=2000.0,
                    reason="healed_step1",
                ),
            ),
            (
                "k_s2",
                1,
                _NormalizedStep(
                    action_name="click",
                    step_index=2,
                    goal="checkout",
                    cache_path="/confirm",
                    context_hash="c1",
                    recorded_at=1001.0,
                    reason="orig_step2",
                ),
            ),
            (
                "k_s3",
                2,
                _NormalizedStep(
                    action_name="done",
                    step_index=3,
                    goal="checkout",
                    cache_path="/thanks",
                    context_hash="c1",
                    recorded_at=1002.0,
                    reason="orig_step3",
                ),
            ),
            (
                "k_next",
                3,
                _NormalizedStep(
                    action_name="click",
                    step_index=1,
                    goal="logout",
                    cache_path="/thanks",
                    context_hash=None,
                    recorded_at=1005.0,
                    reason="logout_step",
                ),
            ),
        ]
        ordered = _order_cache_steps(items)
        assert [s.reason for s in ordered] == [
            "healed_step1",
            "orig_step2",
            "orig_step3",
            "logout_step",
        ]

    def test_compile_cache_with_repeated_goal_emits_sequential_actions(self, tmp_path: Path) -> None:
        cache_doc = {
            "version": 1,
            "test_name": "test_add_two_items",
            "entries": {
                "a_run2_step2": {"action": "click", "mark_id": 2, "reason": "Confirm item 2"},
                "b_run1_step1": {"action": "click", "mark_id": 1, "reason": "Open item 1"},
                "c_run2_step1": {"action": "click", "mark_id": 1, "reason": "Open item 2"},
                "d_run1_step2": {"action": "click", "mark_id": 2, "reason": "Confirm item 1"},
            },
            "entry_meta": {
                "b_run1_step1": {
                    "goal": "add product",
                    "path": "/catalog",
                    "step_index": 1,
                    "context_hash": "item_1",
                    "recorded_at": 100.0,
                    "target_fingerprint": {"tag": "button", "text": "Open Backpack"},
                },
                "d_run1_step2": {
                    "goal": "add product",
                    "path": "/product/1",
                    "step_index": 2,
                    "context_hash": "item_1",
                    "recorded_at": 101.0,
                    "target_fingerprint": {"tag": "button", "text": "Confirm Backpack"},
                },
                "c_run2_step1": {
                    "goal": "add product",
                    "path": "/catalog",
                    "step_index": 1,
                    "context_hash": "item_2",
                    "recorded_at": 200.0,
                    "target_fingerprint": {"tag": "button", "text": "Open Lantern"},
                },
                "a_run2_step2": {
                    "goal": "add product",
                    "path": "/product/2",
                    "step_index": 2,
                    "context_hash": "item_2",
                    "recorded_at": 201.0,
                    "target_fingerprint": {"tag": "button", "text": "Confirm Lantern"},
                },
            },
        }
        cache_file = tmp_path / "repeated_goal.json"
        cache_file.write_text(json.dumps(cache_doc), encoding="utf-8")

        res = compile_cache_to_playwright(cache_file, options=EjectOptions(include_harness=False))
        assert res.ast_valid is True
        ast.parse(res.code)
        p1 = res.code.index("Open Backpack")
        p2 = res.code.index("Confirm Backpack")
        p3 = res.code.index("Open Lantern")
        p4 = res.code.index("Confirm Lantern")
        assert p1 < p2 < p3 < p4


# ---------------------------------------------------------------------------
# 2. Grounding v2: format_marks_for_prompt & real Chromium dom_helpers/grounding.js
# ---------------------------------------------------------------------------


class TestV21GroundingPromptAndDomHardening:
    def test_format_marks_for_prompt_surfaces_html_name_without_polluting_mark_name(self) -> None:
        mark = _mark(
            1,
            tag="input",
            input_type="email",
            name="",
            selector='input[name="user_email"]',
        )
        rendered = format_marks_for_prompt([mark])
        assert 'name="user_email"' in rendered
        assert "label=" not in rendered

    @pytest.mark.browser
    def test_dom_helpers_data_test_id_and_ephemeral_id_filtering_in_chromium(self) -> None:
        playwright_sync = pytest.importorskip("playwright.sync_api")

        html = """<!doctype html>
        <html>
          <body style="margin:20px;">
            <button id=":r0:" data-test-id="react-save-btn">Save React</button>
            <button id="mui-12345" data-test-id="mui-submit">Submit MUI</button>
            <button id="radix-:r1:-trigger" data-test="radix-open">Open Radix</button>
            <button id="550e8400-e29b-41d4-a716-446655440000" data-testid="uuid-btn">UUID Action</button>
            <div id="radix-wrapper-9">
              <button id="field-550e8400-e29b-41d4-a716-446655440000">Nested Ephemeral</button>
            </div>
            <button id="stable-checkout-btn">Stable Checkout</button>
            <button id="mui-theme-toggle">Toggle Theme</button>
            <input type="text" name="user_email" />
            <input type="text" name="user_phone" placeholder="Phone number" />
            <span id="lbl-org">Organization</span>
            <input type="text" name="org_slug" aria-labelledby="lbl-org" />
          </body>
        </html>
        """

        with playwright_sync.sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 720})
                page.set_content(html)
                raw = page.evaluate(_DOM_EXTRACT_JS, {"maxElements": 50, "pierceShadowDom": True})
                by_text = {el["text"]: el for el in raw["elements"] if el["text"]}
                by_html_name = {el["html_name"]: el for el in raw["elements"] if el.get("html_name")}

                # Ephemeral IDs filtered -> data-test-id / data-test / data-testid / structural used
                assert by_text["Save React"]["selector"] == '[data-test-id="react-save-btn"]'
                assert by_text["Submit MUI"]["selector"] == '[data-test-id="mui-submit"]'
                assert by_text["Open Radix"]["selector"] == '[data-test="radix-open"]'
                assert by_text["UUID Action"]["selector"] == '[data-testid="uuid-btn"]'
                # Ancestor ephemeral ID #radix-wrapper-9 must also be filtered out
                assert "radix-wrapper-9" not in by_text["Nested Ephemeral"]["selector"]
                assert "550e8400" not in by_text["Nested Ephemeral"]["selector"]

                # Stable IDs preserved
                assert by_text["Stable Checkout"]["selector"] == "#stable-checkout-btn"
                assert by_text["Toggle Theme"]["selector"] == "#mui-theme-toggle"

                # Accessible name separated from HTML name="..." attribute
                email_el = by_html_name["user_email"]
                assert email_el["name"] == ""
                assert email_el["selector"] == 'input[name="user_email"]'
                email_loc, email_strat = resolve_playwright_locator(email_el)
                assert email_strat == "locator"
                assert email_loc == 'page.locator("input[name=\\"user_email\\"]")'

                # Placeholder-only input has empty accessible name and resolves to get_by_placeholder
                phone_el = by_html_name["user_phone"]
                assert phone_el["name"] == ""
                assert phone_el["placeholder"] == "Phone number"
                phone_loc, phone_strat = resolve_playwright_locator(phone_el)
                assert phone_strat == "get_by_placeholder"
                assert phone_loc == 'page.get_by_placeholder("Phone number")'

                # aria-labelledby provides true accessible name
                org_el = by_html_name["org_slug"]
                assert org_el["name"] == "Organization"
                org_loc, org_strat = resolve_playwright_locator(org_el)
                assert org_strat == "get_by_role"
                assert org_loc == 'page.get_by_role("textbox", name="Organization", exact=True)'
            finally:
                browser.close()

    @pytest.mark.browser
    def test_grounding_prioritizes_open_modals_and_excludes_occluded_elements_in_chromium(
        self,
    ) -> None:
        playwright_sync = pytest.importorskip("playwright.sync_api")

        bg_buttons = "\n".join(
            f'<button id="bg-btn-{i}" style="width:90px;height:28px;margin:2px;">BG {i}</button>'
            for i in range(140)
        )

        # Case 1: Custom aria-modal dialog + full-screen backdrop covering 140 background buttons
        backdrop_modal_html = f"""<!doctype html>
        <html>
          <body style="margin:0;">
            <div id="page-grid" style="display:flex;flex-wrap:wrap;width:1280px;">{bg_buttons}</div>
            <div id="backdrop" style="position:fixed;inset:0;background:rgba(0,0,0,0.5);z-index:100;"></div>
            <div role="dialog" aria-modal="true" style="position:fixed;top:150px;left:350px;width:400px;height:200px;background:#fff;z-index:101;padding:16px;">
              <button id="modal-confirm">Confirm Delete</button>
              <button id="modal-cancel">Cancel</button>
            </div>
          </body>
        </html>
        """

        # Case 2: Non-backdrop <dialog open> at end of body with 140 unobstructed background buttons
        open_dialog_html = f"""<!doctype html>
        <html>
          <body style="margin:0;">
            <div id="page-grid" style="display:flex;flex-wrap:wrap;width:1280px;">{bg_buttons}</div>
            <dialog open style="position:fixed;bottom:20px;right:20px;margin:0;padding:12px;z-index:50;">
              <button id="dlg-accept">Accept Cookies</button>
              <button id="dlg-decline">Decline Cookies</button>
            </dialog>
            <div role="dialog" style="display:none;">
              <button id="hidden-dlg-btn">Hidden Dialog CTA</button>
            </div>
          </body>
        </html>
        """

        # Case 3: Native dialog.showModal() top-layer modal
        native_show_modal_html = f"""<!doctype html>
        <html>
          <body style="margin:0;">
            <div id="page-grid" style="display:flex;flex-wrap:wrap;width:1280px;">{bg_buttons}</div>
            <dialog id="native-modal">
              <button id="native-ok">Native OK</button>
            </dialog>
            <script>document.getElementById('native-modal').showModal();</script>
          </body>
        </html>
        """

        with playwright_sync.sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 720})

                # Case 1: Occluded background buttons behind backdrop must NOT consume slots
                page.set_content(backdrop_modal_html)
                snap1 = extract_page_snapshot(
                    page,
                    max_elements=20,
                    include_screenshot=False,
                    pierce_iframes=False,
                )
                selectors1 = [m.selector for m in snap1.marks]
                assert selectors1 == ["#modal-confirm", "#modal-cancel"]

                # Case 2: Open <dialog open> prioritized BEFORE maxElements=10 cap hits 140 BG buttons
                page.set_content(open_dialog_html)
                snap2 = extract_page_snapshot(
                    page,
                    max_elements=10,
                    include_screenshot=False,
                    pierce_iframes=False,
                )
                selectors2 = [m.selector for m in snap2.marks]
                assert len(selectors2) == 10
                assert selectors2[0] == "#dlg-accept"
                assert selectors2[1] == "#dlg-decline"
                assert "#hidden-dlg-btn" not in selectors2

                # Case 3: Native showModal() exposes only modal controls
                page.set_content(native_show_modal_html)
                snap3 = extract_page_snapshot(
                    page,
                    max_elements=20,
                    include_screenshot=False,
                    pierce_iframes=False,
                )
                selectors3 = [m.selector for m in snap3.marks]
                assert selectors3 == ["#native-ok"]
            finally:
                browser.close()

    @pytest.mark.browser
    def test_ejected_scoped_card_and_html_name_locators_execute_in_strict_chromium(
        self, tmp_path: Path
    ) -> None:
        playwright_sync = pytest.importorskip("playwright.sync_api")

        html = """<!doctype html>
        <html>
          <body style="margin:20px;">
            <div class="catalog-wrapper">
              <div class="product-card">
                <h3 class="product-title">Trail Backpack</h3>
                <span class="product-price">$29.99</span>
                <button onclick="document.getElementById('picked').textContent='backpack'">Add to cart</button>
              </div>
              <div class="product-card">
                <h3 class="product-title">Camp Lantern</h3>
                <span class="product-price">$15.50</span>
                <button onclick="document.getElementById('picked').textContent='lantern'">Add to cart</button>
              </div>
            </div>
            <input type="text" name="user_email" />
            <div id="picked">none</div>
          </body>
        </html>
        """

        with playwright_sync.sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 720})
                page.set_content(html)
                snap = extract_page_snapshot(
                    page,
                    include_screenshot=False,
                    pierce_iframes=False,
                )
                lantern_btn = next(
                    m for m in snap.marks if m.tag == "button" and "Camp Lantern" in m.context
                )
                email_input = next(
                    m for m in snap.marks if m.selector == 'input[name="user_email"]'
                )

                steps = [
                    StepRecord(
                        step_index=1,
                        goal="Add Camp Lantern and enter email",
                        url_before="",
                        url_after="",
                        action=AgentAction(action=ActionType.CLICK, mark_id=lantern_btn.mark_id),
                        outcome=ActionOutcome(success=True),
                    ),
                    StepRecord(
                        step_index=2,
                        goal="Add Camp Lantern and enter email",
                        url_before="",
                        url_after="",
                        action=AgentAction(
                            action=ActionType.FILL,
                            mark_id=email_input.mark_id,
                            text="camper@example.com",
                        ),
                        outcome=ActionOutcome(success=True),
                    ),
                ]
                out_file = tmp_path / "test_strict_cards.py"
                res = compile_steps_to_playwright(
                    steps,
                    test_name="strict_cards_flow",
                    marks=snap.marks,
                    options=EjectOptions(include_harness=False, emit_expect_assertions=False),
                    output_path=out_file,
                )
                assert res.ast_valid is True
                assert 'has_text="Camp Lantern"' in res.code
                assert 'page.locator("input[name=\\"user_email\\"]").fill("camper@example.com")' in res.code

                # Execute the compiled test verbatim against live Chromium strict mode
                spec = importlib.util.spec_from_file_location("ejected_strict_mod", out_file)
                assert spec is not None and spec.loader is not None
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                getattr(mod, res.test_names[0])(page)

                assert page.inner_text("#picked") == "lantern"
                assert page.input_value('input[name="user_email"]') == "camper@example.com"
            finally:
                browser.close()


# ---------------------------------------------------------------------------
# 3. Extraction Recipes: comma-grouped int regex & fail-closed ambiguous DOM matches
# ---------------------------------------------------------------------------


class TestV21ExtractionRecipesHardening:
    @pytest.mark.parametrize(
        ("line", "expected_raw", "expected_int"),
        [
            ("Items: 500", "500", 500),
            ("Items: 1,200", "1,200", 1200),
            ("Items: 1,234,567", "1,234,567", 1234567),
            ("Delta: -1,200", "-1,200", -1200),
            ("Items: 1200", "1200", 1200),
            ("Items: 500, active", "500", 500),
            ("Items: 1,200, active", "1,200", 1200),
        ],
    )
    def test_int_regex_handles_comma_grouped_numbers_without_truncation(
        self, line: str, expected_raw: str, expected_int: int
    ) -> None:
        # Even when recorded needle was "500" (no comma), regex must capture "1,200" intact
        pattern = value_regex_for_kind("int", "500", has_suffix=False)
        match = re.search(pattern, line)
        assert match is not None
        assert match.group(1) == expected_raw
        assert coerce_extracted_scalar(match.group(1), "int") == expected_int

    @pytest.mark.parametrize("bad_line", ["Price: 12.50", "Total: 1,200.50", "Preis: 12,50", "Bad: 1,2345"])
    def test_int_regex_rejects_floats_and_malformed_comma_groups(self, bad_line: str) -> None:
        pattern = value_regex_for_kind("int", "500", has_suffix=False)
        assert re.search(pattern, bad_line) is None

    def test_recorded_500_replays_1200_without_truncating_to_1(self) -> None:
        rec_snap = PageSnapshot(url="https://shop.example.com/stats", text_excerpt="Orders: 500")
        recipe = synthesize_extraction_recipe(
            validated_serializable={"orders": 500},
            wrapped=False,
            page=None,
            snapshot=rec_snap,
        )
        assert recipe is not None

        rep_snap = PageSnapshot(url="https://shop.example.com/stats", text_excerpt="Orders: 1,200")
        assert execute_extraction_recipe(recipe, page=None, snapshot=rep_snap) == {"orders": 1200}

        rep_snap_large = PageSnapshot(
            url="https://shop.example.com/stats", text_excerpt="Orders: 1,234,567"
        )
        assert execute_extraction_recipe(recipe, page=None, snapshot=rep_snap_large) == {
            "orders": 1234567
        }

    def test_anchor_in_text_rejects_unanchored_ambiguous_duplicate_scalar(self) -> None:
        assert anchor_in_text("1\n1", ["1"], "int") is None

    @pytest.mark.browser
    def test_extraction_recipes_js_rejects_ambiguous_scalars_and_accepts_unambiguous_in_chromium(
        self,
    ) -> None:
        playwright_sync = pytest.importorskip("playwright.sync_api")

        ambiguous_html = """<!doctype html>
        <html>
          <body>
            <div id="stepper"><span>Step:</span> <span id="step-num">1</span></div>
            <div id="notifications"><span id="notif-badge">1</span></div>
            <div id="cart-box"><span>Cart:</span> <span id="cart-count">1</span></div>
          </body>
        </html>
        """

        unambiguous_html = """<!doctype html>
        <html>
          <body>
            <span id="price">$19.99</span>
            <span id="hidden-one" style="display:none;">1</span>
            <div id="cart-box"><span id="cart-count">1</span></div>
          </body>
        </html>
        """

        duplicate_selector_html = """<!doctype html>
        <html>
          <body>
            <span class="qty">1</span>
            <span class="qty">2</span>
          </body>
        </html>
        """

        with playwright_sync.sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 720})

                # 1. Multiple visible nodes match "1" without anchor/container -> FAIL-CLOSED (None)
                page.set_content(ambiguous_html)
                assert find_dom_locator_via_page(page, ["1"], kind="int") is None

                # Providing an unambiguous anchor or container resolves the exact intended node
                by_anchor = find_dom_locator_via_page(page, ["1"], kind="int", anchor="Cart:")
                assert by_anchor is not None
                assert by_anchor["selector"] == "#cart-count"

                by_container = find_dom_locator_via_page(
                    page, ["1"], kind="int", container="#cart-box"
                )
                assert by_container is not None
                assert by_container["selector"] == "#cart-count"

                # 2. Single visible whole-token "1" (ignoring "$19.99" and display:none) succeeds
                page.set_content(unambiguous_html)
                hit = find_dom_locator_via_page(page, ["1"], kind="int")
                assert hit is not None
                assert hit["selector"] == "#cart-count"
                assert hit["txt"] == "1"

                # 3. query fails closed when a selector matches multiple visible elements
                page.set_content(duplicate_selector_html)
                supported, found, text = query_dom_selector_via_page(page, ".qty")
                assert supported is True
                assert found is False
                assert text == ""
            finally:
                browser.close()
