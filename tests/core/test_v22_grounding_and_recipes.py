"""Tests for Reinwright v2.2.0 Grounding v2 and Structural Extraction Recipes."""

from __future__ import annotations

import base64
import io
from typing import Any
from unittest.mock import patch

import pytest
from pydantic import BaseModel, TypeAdapter

from reinwright.core import extraction_recipes as extraction_recipes_mod
from reinwright.core import grounding as grounding_mod
from reinwright.core._agent_helpers import _prepare_step_screenshots
from reinwright.core.agent import AIDriver
from reinwright.core.extraction_recipes import (
    RecipeSynthesisResult,
    check_schema_field_complexity,
    execute_extraction_recipe,
    find_dom_locator_via_page,
    query_dom_selector_via_page,
    synthesize_extraction_recipe,
    synthesize_extraction_recipe_with_diagnostics,
)
from reinwright.core.grounding import (
    _compute_frame_path,
    draw_action_marker,
    draw_som_overlay,
    extract_page_snapshot,
)
from reinwright.core.providers import MockProvider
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
from tests.conftest import FakeBrowserDriver, make_png_bytes

# ---------------------------------------------------------------------------
# Offline fakes for frame path, iframe dedupe, and single-pass screenshot tests
# ---------------------------------------------------------------------------


class _FakeAttrElement:
    def __init__(
        self,
        *,
        attrs: dict[str, str] | None = None,
        bbox: dict[str, float] | None = None,
    ) -> None:
        self._attrs = dict(attrs or {})
        self._bbox = bbox or {"x": 0.0, "y": 0.0, "width": 300.0, "height": 200.0}

    def get_attribute(self, name: str) -> str | None:
        return self._attrs.get(name)

    def bounding_box(self) -> dict[str, float]:
        return dict(self._bbox)


class _FakeNestedFrame:
    def __init__(
        self,
        *,
        name: str = "",
        url: str = "about:srcdoc",
        parent_frame: Any = None,
        attrs: dict[str, str] | None = None,
        dom_index: int | None = None,
        text_excerpt: str = "",
        elements: list[dict[str, Any]] | None = None,
    ) -> None:
        self.name = name
        self.url = url
        self.parent_frame = parent_frame
        self.child_frames: list[_FakeNestedFrame] = []
        self._el = _FakeAttrElement(attrs=attrs)
        self._dom_index = dom_index
        self._text_excerpt = text_excerpt
        self._elements = elements or []
        self.evaluate_calls: list[Any] = []
        if parent_frame is not None and hasattr(parent_frame, "child_frames"):
            parent_frame.child_frames.append(self)

    def frame_element(self) -> _FakeAttrElement:
        return self._el

    def evaluate(self, script: str, arg: Any = None) -> Any:
        self.evaluate_calls.append((script, arg))
        if "indexOf(el)" in script:
            for idx, ch in enumerate(self.child_frames):
                if ch.frame_element() is arg:
                    return ch._dom_index if ch._dom_index is not None else idx
            return -1
        return {
            "viewportWidth": 1280,
            "viewportHeight": 720,
            "textExcerpt": self._text_excerpt,
            "elements": self._elements,
        }


class _FakeRootPage:
    def __init__(
        self,
        *,
        url: str = "https://app.example.test/",
        title: str = "Root",
        text_excerpt: str = "Main content",
        elements: list[dict[str, Any]] | None = None,
        screenshot_png: bytes | None = None,
    ) -> None:
        self.url = url
        self._title = title
        self._text_excerpt = text_excerpt
        self._elements = elements or []
        self._screenshot_png = screenshot_png
        self.main_frame = self
        self.parent_frame = None
        self.child_frames: list[_FakeNestedFrame] = []
        self.frames: list[Any] = [self]
        self.evaluate_calls: list[Any] = []

    def title(self) -> str:
        return self._title

    def screenshot(self, *, type: str = "png") -> bytes | None:
        return self._screenshot_png

    def evaluate(self, script: str, arg: Any = None) -> Any:
        self.evaluate_calls.append((script, arg))
        if "indexOf(el)" in script:
            for idx, ch in enumerate(self.child_frames):
                if ch.frame_element() is arg:
                    return ch._dom_index if ch._dom_index is not None else idx
            return -1
        return {
            "viewportWidth": 1280,
            "viewportHeight": 720,
            "textExcerpt": self._text_excerpt,
            "elements": self._elements,
        }


# ---------------------------------------------------------------------------
# 1. Accurate nested/unnamed frame_path & same-origin iframe text deduplication
# ---------------------------------------------------------------------------


class TestFramePathAndIframeDedupe:
    def test_frame_path_priority_name_testid_id_unique_url_and_per_parent_nth(self) -> None:
        root = _FakeRootPage()
        named = _FakeNestedFrame(name="payment_frame", url="about:srcdoc", parent_frame=root)
        by_testid = _FakeNestedFrame(
            name="",
            url="about:srcdoc",
            attrs={"data-testid": "billing-widget"},
            parent_frame=root,
        )
        by_id = _FakeNestedFrame(
            name="",
            url="about:srcdoc",
            attrs={"id": "card-frame"},
            parent_frame=root,
        )
        ephemeral_id_unique_url = _FakeNestedFrame(
            name="",
            url="https://embed.example.com/unique",
            attrs={"id": ":r0:"},
            parent_frame=root,
        )
        dup_url_a = _FakeNestedFrame(
            name="",
            url="https://embed.example.com/shared",
            parent_frame=root,
        )
        dup_url_b = _FakeNestedFrame(
            name="",
            url="https://embed.example.com/shared",
            parent_frame=root,
        )
        unnamed_outer = _FakeNestedFrame(
            name="",
            url="about:srcdoc",
            parent_frame=root,
        )
        # Nested unnamed srcdoc frame inside unnamed_outer: MUST be nth=0 inside its parent,
        # NOT flat global fallback_idx!
        nested_inner_0 = _FakeNestedFrame(
            name="",
            url="about:srcdoc",
            parent_frame=unnamed_outer,
        )
        nested_inner_1 = _FakeNestedFrame(
            name="",
            url="about:blank",
            parent_frame=unnamed_outer,
        )

        all_frames: list[Any] = [
            root,
            named,
            by_testid,
            by_id,
            ephemeral_id_unique_url,
            dup_url_a,
            dup_url_b,
            unnamed_outer,
            nested_inner_0,
            nested_inner_1,
        ]
        root.frames = all_frames

        assert _compute_frame_path(named, root, 1, all_frames=all_frames) == ["payment_frame"]
        assert _compute_frame_path(by_testid, root, 2, all_frames=all_frames) == [
            'iframe[data-testid="billing-widget"]'
        ]
        assert _compute_frame_path(by_id, root, 3, all_frames=all_frames) == ["iframe#card-frame"]
        assert _compute_frame_path(ephemeral_id_unique_url, root, 4, all_frames=all_frames) == [
            "https://embed.example.com/unique"
        ]
        # Duplicate URL siblings fall through to per-parent 0-based nth
        assert _compute_frame_path(dup_url_a, root, 5, all_frames=all_frames) == ["iframe >> nth=4"]
        assert _compute_frame_path(dup_url_b, root, 6, all_frames=all_frames) == ["iframe >> nth=5"]
        # Nested unnamed srcdoc frames use per-parent 0-based index (0 and 1), not global 8 and 9
        assert _compute_frame_path(nested_inner_0, root, 8, all_frames=all_frames) == [
            "iframe >> nth=6",
            "iframe >> nth=0",
        ]
        assert _compute_frame_path(nested_inner_1, root, 9, all_frames=all_frames) == [
            "iframe >> nth=6",
            "iframe >> nth=1",
        ]

    def test_duplicate_sibling_frame_name_falls_through_to_dom_index(self) -> None:
        root = _FakeRootPage()
        dup_a = _FakeNestedFrame(name="dup_widget", url="about:srcdoc", parent_frame=root)
        dup_b = _FakeNestedFrame(name="dup_widget", url="about:srcdoc", parent_frame=root)
        dup_c_testid = _FakeNestedFrame(
            name="dup_widget",
            url="about:srcdoc",
            attrs={"data-testid": "widget-3"},
            parent_frame=root,
        )
        all_frames: list[Any] = [root, dup_a, dup_b, dup_c_testid]
        root.frames = all_frames

        assert _compute_frame_path(dup_a, root, 1, all_frames=all_frames) == ["iframe >> nth=0"]
        assert _compute_frame_path(dup_b, root, 2, all_frames=all_frames) == ["iframe >> nth=1"]
        assert _compute_frame_path(dup_c_testid, root, 3, all_frames=all_frames) == [
            'iframe[data-testid="widget-3"]'
        ]

    def test_load_dom_helpers_js_deduplicated_between_grounding_and_recipes(self) -> None:
        assert extraction_recipes_mod._load_dom_helpers_js is grounding_mod._load_dom_helpers_js

    def test_extract_page_snapshot_suppresses_js_iframe_text_when_piercing_child_frames(
        self,
    ) -> None:
        root = _FakeRootPage(text_excerpt="Outer page")
        child = _FakeNestedFrame(
            name="inner_box",
            url="about:srcdoc",
            parent_frame=root,
            text_excerpt="Unique iframe text",
        )
        root.frames = [root, child]

        snap = extract_page_snapshot(
            root,
            include_screenshot=False,
            pierce_iframes=True,
        )
        # Main frame & child frame both received includeIframeText=False to avoid duplication
        assert root.evaluate_calls[0][1]["includeIframeText"] is False
        assert child.evaluate_calls[0][1]["includeIframeText"] is False
        assert snap.text_excerpt.count("Unique iframe text") == 1
        assert "[iframe: inner_box]" in snap.text_excerpt


# ---------------------------------------------------------------------------
# 2. Single-pass screenshot annotation & compression (grounding.py + agent.py)
# ---------------------------------------------------------------------------


class TestSinglePassScreenshotPipeline:
    def test_draw_som_overlay_and_action_marker_direct_jpeg_resize(self) -> None:
        Image = pytest.importorskip("PIL.Image")
        raw_png = make_png_bytes(width=1280, height=720, color=(230, 238, 248))
        mark = ElementMark(
            mark_id=1,
            tag="button",
            text="Checkout",
            bbox=BoundingBox(x=100, y=100, width=140, height=40),
        )

        som_jpeg = draw_som_overlay(
            raw_png,
            [mark],
            viewport_width=1280,
            viewport_height=720,
            output_format="jpeg",
            quality=72,
            max_width=640,
        )
        with Image.open(io.BytesIO(som_jpeg)) as img:
            assert img.format == "JPEG"
            assert img.size == (640, 360)

        marker_jpeg = draw_action_marker(
            raw_png,
            170.0,
            120.0,
            label="CLICK #1",
            viewport_width=1280,
            viewport_height=720,
            output_format="jpeg",
            quality=72,
            max_width=640,
        )
        with Image.open(io.BytesIO(marker_jpeg)) as img:
            assert img.format == "JPEG"
            assert img.size == (640, 360)

    def test_extract_page_snapshot_single_pil_open_when_compressing(self) -> None:
        Image = pytest.importorskip("PIL.Image")
        raw_png = make_png_bytes(width=1280, height=720, color=(200, 220, 240))
        root = _FakeRootPage(
            elements=[
                {
                    "tag": "button",
                    "name": "Save",
                    "text": "Save",
                    "selector": "#save",
                    "bbox": {"x": 20, "y": 20, "width": 90, "height": 32},
                }
            ],
            screenshot_png=raw_png,
        )
        open_calls = 0
        orig_open = Image.open

        def _counting_open(*args: Any, **kwargs: Any) -> Any:
            nonlocal open_calls
            open_calls += 1
            return orig_open(*args, **kwargs)

        with patch.object(Image, "open", side_effect=_counting_open):
            snap = extract_page_snapshot(
                root,
                annotate_som=True,
                include_screenshot=True,
                pierce_iframes=False,
                screenshot_format="jpeg",
                screenshot_quality=72,
                screenshot_max_width=640,
            )

        assert open_calls == 1
        assert snap.screenshot_b64 is not None and snap.screenshot_b64.startswith("/9j/")
        assert (
            snap.annotated_screenshot_b64 is not None
            and snap.annotated_screenshot_b64.startswith("/9j/")
        )

    def test_prepare_step_screenshots_single_pass_without_redundant_reencode(self) -> None:
        Image = pytest.importorskip("PIL.Image")
        raw_png = make_png_bytes(width=1280, height=720, color=(215, 225, 235))
        raw_b64 = PageSnapshot.encode_png(raw_png)
        snap = PageSnapshot(
            url="https://app.example.test",
            viewport_width=1280,
            viewport_height=720,
            screenshot_b64=raw_b64,
            annotated_screenshot_b64=raw_b64,
        )
        action = AgentAction(action=ActionType.CLICK, mark_id=1, reason="Click")
        outcome = ActionOutcome(success=True, target_x=200.0, target_y=150.0)
        cfg = AgentConfig(
            screenshot_format="jpeg",
            screenshot_quality=72,
            screenshot_max_width=640,
            store_raw_step_screenshot=False,
        )

        with patch(
            "reinwright.core._agent_helpers.encode_compressed_screenshot",
            wraps=grounding_mod.encode_compressed_screenshot,
        ) as spy_compress:
            raw_out, ann_out, _clean_outcome = _prepare_step_screenshots(snap, action, outcome, cfg)

        # Single-pass draw_action_marker handled annotation + resize + JPEG encode directly!
        assert spy_compress.call_count == 0
        assert raw_out is None
        assert ann_out is not None and ann_out.startswith("/9j/")
        with Image.open(io.BytesIO(base64.b64decode(ann_out))) as img:
            assert img.format == "JPEG"
            assert img.size == (640, 360)


# ---------------------------------------------------------------------------
# 3. Extraction Recipes v2: fail-closed complex & unanchored field diagnostics
# ---------------------------------------------------------------------------


class _Address(BaseModel):
    city: str
    zip_code: str


class _ComplexOrder(BaseModel):
    order_id: str
    items: list[str]


class _NestedOrder(BaseModel):
    order_id: str
    shipping: _Address


class _DictOrder(BaseModel):
    order_id: str
    metadata: dict[str, Any]


class _UnionComplexOrder(BaseModel):
    order_id: str
    payload: str | dict[str, Any]


class TestExtractionRecipesFailClosedDiagnostics:
    @pytest.mark.parametrize(
        ("schema_cls", "sample_value", "expected_reason_substr"),
        [
            (_ComplexOrder, {"order_id": "ORD-1", "items": ["Hat"]}, "complex_type:array"),
            (
                _NestedOrder,
                {"order_id": "ORD-1", "shipping": {"city": "NYC", "zip_code": "10001"}},
                "complex_type:object",
            ),
            (
                _DictOrder,
                {"order_id": "ORD-1", "metadata": {"k": "v"}},
                "complex_type:object",
            ),
            # Even when runtime value happened to be scalar "ok", union with dict MUST fail closed!
            (
                _UnionComplexOrder,
                {"order_id": "ORD-1", "payload": "ok"},
                "complex_type:union",
            ),
        ],
    )
    def test_complex_schema_fields_fail_closed_with_diagnostic_reason(
        self,
        schema_cls: type[BaseModel],
        sample_value: dict[str, Any],
        expected_reason_substr: str,
    ) -> None:
        wire_schema = TypeAdapter(schema_cls).json_schema()
        snap = PageSnapshot(
            url="https://shop.example.test/order",
            text_excerpt="Order ID: ORD-1\nPayload: ok\nItems: Hat",
        )
        res = synthesize_extraction_recipe_with_diagnostics(
            validated_serializable=sample_value,
            wrapped=False,
            page=None,
            snapshot=snap,
            json_schema=wire_schema,
        )
        assert isinstance(res, RecipeSynthesisResult)
        assert res.accepted is False
        assert res.recipe is None
        assert res.rejected_reason is not None
        assert expected_reason_substr in res.rejected_reason
        assert len(res.field_reasons) >= 1

        # Backward-compatible wrapper returns None
        assert (
            synthesize_extraction_recipe(
                validated_serializable=sample_value,
                wrapped=False,
                page=None,
                snapshot=snap,
                json_schema=wire_schema,
            )
            is None
        )

    def test_wrapped_list_schema_fails_closed(self) -> None:
        inner = TypeAdapter(list[str]).json_schema()
        wire = {"type": "object", "properties": {"value": inner}, "required": ["value"]}
        snap = PageSnapshot(url="https://shop.example.test", text_excerpt="Items: a, b")
        res = synthesize_extraction_recipe_with_diagnostics(
            validated_serializable=["a", "b"],
            wrapped=True,
            page=None,
            snapshot=snap,
            json_schema=wire,
        )
        assert res.recipe is None
        assert res.rejected_reason is not None
        assert "complex_type:array" in res.rejected_reason

    def test_unanchored_bare_text_fails_closed(self) -> None:
        snap = PageSnapshot(url="https://shop.example.test", text_excerpt="42")
        res = synthesize_extraction_recipe_with_diagnostics(
            validated_serializable={"count": 42},
            wrapped=False,
            page=None,
            snapshot=snap,
        )
        assert res.recipe is None
        assert res.rejected_reason is not None
        assert "no_structural_anchor" in res.rejected_reason

    def test_check_schema_field_complexity_allows_optional_scalar(self) -> None:
        opt_int = {"anyOf": [{"type": "integer"}, {"type": "null"}]}
        assert check_schema_field_complexity(opt_int, {}) is None

    def test_ai_read_does_not_cache_recipe_for_complex_schema(self, tmp_path: Any) -> None:
        driver = FakeBrowserDriver(
            url="https://shop.example.test/order",
            page_text="Order ID: ORD-1\nPayload: ok",
        )
        provider = MockProvider(extractions=[{"order_id": "ORD-1", "payload": "ok"}])
        ai = AIDriver(
            driver,
            provider,
            config=AgentConfig(cache_mode=CacheMode.RECORD, cache_dir=str(tmp_path)),
            test_name="complex_union_no_cache",
        )
        result = ai.read("Read order payload", _UnionComplexOrder)
        assert result == _UnionComplexOrder(order_id="ORD-1", payload="ok")
        assert ai._cache_store is not None
        cache_files = list(tmp_path.glob("*.json"))
        # No extraction recipe should have been saved for the complex union schema
        for f in cache_files:
            assert '"extractions": {}' in f.read_text(encoding="utf-8") or '"fields"' not in f.read_text(
                encoding="utf-8"
            )


# ---------------------------------------------------------------------------
# 4. Live Chromium tests for Grounding v2 & Structural Extraction Recipes v2
# ---------------------------------------------------------------------------


@pytest.mark.browser
class TestGroundingV2LiveChromium:
    def test_scrollable_and_hidden_overflow_clipping_including_shadow_dom(self) -> None:
        playwright_sync = pytest.importorskip("playwright.sync_api")

        html = """<!doctype html>
        <html>
          <body style="margin:20px;">
            <div id="scroll-box" style="width:260px;height:80px;overflow:auto;border:1px solid #ccc;">
              <button id="in-scroll-visible" style="display:block;height:32px;margin:8px;">Visible In Scroll</button>
              <div style="height:200px;">spacer</div>
              <button id="in-scroll-clipped" style="display:block;height:32px;margin:8px;">Clipped Below Scroll</button>
            </div>

            <div id="hidden-box" style="width:200px;height:0px;overflow:hidden;">
              <button id="collapsed-btn">Collapsed Accordion CTA</button>
            </div>

            <div id="clip-box" style="width:200px;height:40px;overflow:clip;position:relative;">
              <button id="clipped-right" style="position:absolute;left:260px;top:4px;width:80px;height:28px;">Clipped Right</button>
            </div>

            <div id="shadow-host">
              <button id="slotted-hidden">Slotted Clipped Button</button>
            </div>
            <div id="outer-clip" style="width:120px;height:40px;overflow:hidden;">
              <div id="shadow-host-2"></div>
            </div>

            <script>
              const host1 = document.getElementById('shadow-host');
              const sr1 = host1.attachShadow({ mode: 'open' });
              sr1.innerHTML = `
                <div style="width:200px;height:40px;overflow:hidden;">
                  <div style="height:120px;">spacer</div>
                  <slot></slot>
                </div>
              `;

              const host2 = document.getElementById('shadow-host-2');
              const sr2 = host2.attachShadow({ mode: 'open' });
              sr2.innerHTML = `
                <div style="height:120px;">spacer</div>
                <button id="shadow-outer-clipped">Shadow Outer Clipped</button>
              `;
            </script>
          </body>
        </html>
        """

        with playwright_sync.sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 720})
                page.set_content(html)
                snap = extract_page_snapshot(page, include_screenshot=False, pierce_iframes=False)
                selectors = {m.selector for m in snap.marks}

                assert "#in-scroll-visible" in selectors
                assert "#in-scroll-clipped" not in selectors
                assert "#collapsed-btn" not in selectors
                assert "#clipped-right" not in selectors
                assert "#slotted-hidden" not in selectors
                assert "#shadow-outer-clipped" not in selectors

                # After scrolling #scroll-box down, #in-scroll-clipped becomes visible and marked!
                page.evaluate("document.getElementById('scroll-box').scrollTop = 260")
                snap2 = extract_page_snapshot(page, include_screenshot=False, pierce_iframes=False)
                selectors2 = {m.selector for m in snap2.marks}
                assert "#in-scroll-clipped" in selectors2
                assert "#in-scroll-visible" not in selectors2
            finally:
                browser.close()

    def test_occlusion_sticky_header_shadow_overlay_and_dense_portal_modal(self) -> None:
        playwright_sync = pytest.importorskip("playwright.sync_api")

        bg_buttons = "\n".join(
            f'<button id="dense-btn-{i}" style="width:76px;height:26px;margin:2px;">B{i}</button>'
            for i in range(180)
        )

        # Case A: Sticky header covers top button + Shadow DOM overlay covers shadow button
        sticky_and_shadow_html = """<!doctype html>
        <html>
          <body style="margin:0;">
            <header style="position:fixed;top:0;left:0;right:0;height:60px;background:#111;color:#fff;z-index:20;">
              <button id="header-home" style="margin:12px;">Home</button>
            </header>
            <button id="under-header" style="position:fixed;top:12px;left:180px;width:100px;height:30px;z-index:1;">Behind Header</button>
            <button id="below-header" style="position:fixed;top:90px;left:40px;width:120px;height:32px;">Clear Button</button>
            <div id="sh-occlude" style="position:fixed;top:160px;left:40px;width:200px;height:80px;"></div>
            <script>
              const sr = document.getElementById('sh-occlude').attachShadow({ mode: 'open' });
              sr.innerHTML = `
                <div style="position:relative;width:200px;height:80px;">
                  <button id="shadow-covered" style="position:absolute;inset:10px;">Covered Shadow Btn</button>
                  <div style="position:absolute;inset:0;background:rgba(0,0,0,0.6);z-index:5;"></div>
                </div>
              `;
            </script>
          </body>
        </html>
        """

        # Case B: Custom portal modal (NO role="dialog"!) at end of <body> over 180 background buttons
        portal_html = f"""<!doctype html>
        <html>
          <body style="margin:0;">
            <div id="dense-grid" style="display:flex;flex-wrap:wrap;width:1280px;">{bg_buttons}</div>
            <div class="modal-backdrop" style="position:fixed;inset:0;background:rgba(0,0,0,0.5);z-index:999;"></div>
            <div class="modal-portal" data-portal="true" style="position:fixed;top:180px;left:420px;width:360px;height:180px;background:#fff;z-index:1000;padding:16px;">
              <button id="portal-confirm">Confirm Portal</button>
              <button id="portal-close">Close Portal</button>
            </div>
          </body>
        </html>
        """

        with playwright_sync.sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 720})

                page.set_content(sticky_and_shadow_html)
                snap_a = extract_page_snapshot(page, include_screenshot=False, pierce_iframes=False)
                sels_a = {m.selector for m in snap_a.marks}
                assert "#header-home" in sels_a
                assert "#below-header" in sels_a
                assert "#under-header" not in sels_a
                assert "#shadow-covered" not in sels_a

                page.set_content(portal_html)
                snap_b = extract_page_snapshot(
                    page,
                    max_elements=40,
                    include_screenshot=False,
                    pierce_iframes=False,
                )
                sels_b = [m.selector for m in snap_b.marks]
                assert sels_b == ["#portal-confirm", "#portal-close"]
            finally:
                browser.close()

    def test_non_aria_clickable_heuristic_without_ancestor_spam(self) -> None:
        playwright_sync = pytest.importorskip("playwright.sync_api")

        html = """<!doctype html>
        <html>
          <head>
            <style>
              .ptr { cursor: pointer; }
              .chip { display: inline-block; padding: 6px 12px; cursor: pointer; }
              .list-wrap { cursor: pointer; padding: 8px; }
              .list-row { display: block; padding: 6px; }
              .card-with-btn { cursor: pointer; padding: 12px; border: 1px solid #ccc; }
              .hidden-chk { display: none; }
            </style>
          </head>
          <body style="margin:20px;">
            <!-- 1. Compact clickable div with nested span: must emit 1 mark, not 2 -->
            <div id="custom-div-cta" class="ptr" style="display:inline-block;padding:8px 16px;">
              <span id="inner-span-text">Launch App</span>
            </div>

            <!-- 2. Clickable span chip -->
            <span id="filter-chip" class="chip">Active Only</span>

            <!-- 3. Custom toggle label for hidden checkbox -->
            <input id="dark-mode-chk" type="checkbox" class="hidden-chk" />
            <label id="dark-mode-lbl" for="dark-mode-chk" class="ptr">Dark Mode</label>

            <!-- 4. Custom element with cursor:pointer -->
            <x-action-pill id="custom-el" class="ptr" style="display:inline-block;padding:6px;">Upgrade</x-action-pill>

            <!-- 5. Non-ARIA element with tabindex="0" -->
            <div id="tabbable-tile" tabindex="0" style="display:inline-block;padding:6px;">Open Details</div>

            <!-- 6. Wrapper with cursor:pointer enclosing real <button>: must NOT spam wrapper or <h3> -->
            <div id="card-wrapper" class="card-with-btn">
              <h3 id="card-heading">Starter Plan</h3>
              <button id="real-btn">Choose Plan</button>
            </div>

            <!-- 7. Multi-row container with inherited cursor:pointer: mark rows, NOT container -->
            <div id="row-container" class="list-wrap">
              <div id="row-1" class="list-row">Row Alpha</div>
              <div id="row-2" class="list-row">Row Beta</div>
            </div>
          </body>
        </html>
        """

        with playwright_sync.sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 720})
                page.set_content(html)
                snap = extract_page_snapshot(page, include_screenshot=False, pierce_iframes=False)
                sels = {m.selector for m in snap.marks}

                assert "#custom-div-cta" in sels
                assert "#inner-span-text" not in sels
                assert "#filter-chip" in sels
                assert "#dark-mode-lbl" in sels
                assert "#custom-el" in sels
                assert "#tabbable-tile" in sels
                assert "#real-btn" in sels
                assert "#card-wrapper" not in sels
                assert "#card-heading" not in sels
                assert "#row-container" not in sels
                assert "#row-1" in sels
                assert "#row-2" in sels
            finally:
                browser.close()

    def test_same_origin_iframe_text_dedupe_and_nested_unnamed_frame_path_in_chromium(
        self,
    ) -> None:
        playwright_sync = pytest.importorskip("playwright.sync_api")

        inner_doc = (
            "<!doctype html><html><body>"
            "<p>Deep Nested Receipt #9981</p>"
            "<button id='deep-btn'>Deep Confirm</button>"
            "</body></html>"
        )
        outer_2_doc = (
            "<!doctype html><html><body>"
            "<p>Second Outer Frame Text</p>"
            f"<iframe srcdoc=\"{inner_doc.replace(chr(34), '&quot;')}\" width='240' height='100'></iframe>"
            "</body></html>"
        )
        main_html = f"""<!doctype html>
        <html>
          <body style="margin:12px;">
            <p>Main Shell Header</p>
            <iframe srcdoc="<p>First Unnamed Frame</p><button id='f1-btn'>First Frame CTA</button>" width="260" height="80"></iframe>
            <iframe srcdoc="{outer_2_doc.replace('"', '&quot;')}" width="320" height="180"></iframe>
          </body>
        </html>
        """

        with playwright_sync.sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 720})
                page.set_content(main_html)
                snap = extract_page_snapshot(page, include_screenshot=False, pierce_iframes=True)

                # Same-origin iframe text MUST NOT be duplicated!
                assert snap.text_excerpt.count("First Unnamed Frame") == 1
                assert snap.text_excerpt.count("Second Outer Frame Text") == 1
                assert snap.text_excerpt.count("Deep Nested Receipt #9981") == 1

                by_sel = {m.selector: m for m in snap.marks}
                assert by_sel["#f1-btn"].frame_path == ["iframe >> nth=0"]
                assert by_sel["#deep-btn"].frame_path == ["iframe >> nth=1", "iframe >> nth=0"]

                # Verify Playwright frame_locator resolves the nested button accurately!
                loc = (
                    page.frame_locator(by_sel["#deep-btn"].frame_path[0])
                    .frame_locator(by_sel["#deep-btn"].frame_path[1])
                    .locator("#deep-btn")
                )
                assert loc.inner_text() == "Deep Confirm"
            finally:
                browser.close()

    def test_shadow_dom_iframe_index_matches_playwright_nth_and_duplicate_names_fall_through(
        self,
    ) -> None:
        playwright_sync = pytest.importorskip("playwright.sync_api")

        html = """<!doctype html>
        <html>
          <body>
            <div id="host-with-iframe"></div>
            <iframe name="dup_frame" srcdoc="<button id='light-btn-1'>Light One</button>" width="200" height="60"></iframe>
            <iframe name="dup_frame" srcdoc="<button id='light-btn-2'>Light Two</button>" width="200" height="60"></iframe>
            <script>
              (() => {
                const sr = document.getElementById('host-with-iframe').attachShadow({ mode: 'open' });
                sr.innerHTML = `<iframe srcdoc="<button id='shadow-iframe-btn'>Shadow Iframe CTA</button>" width="200" height="60"></iframe>`;
              })();
            </script>
          </body>
        </html>
        """

        with playwright_sync.sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 720})
                page.set_content(html)
                snap = extract_page_snapshot(page, include_screenshot=False, pierce_iframes=True)
                by_sel = {m.selector: m for m in snap.marks}

                # Playwright's CSS engine orders light-DOM iframes in the root first, then open shadow roots.
                # Duplicate-named light iframes fall through to nth=0/nth=1; shadow-hosted iframe is nth=2.
                assert by_sel["#light-btn-1"].frame_path == ["iframe >> nth=0"]
                assert by_sel["#light-btn-2"].frame_path == ["iframe >> nth=1"]
                assert by_sel["#shadow-iframe-btn"].frame_path == ["iframe >> nth=2"]

                # Every emitted frame_path resolves to the exact expected button via Playwright frame_locator
                assert (
                    page.frame_locator("iframe >> nth=0").locator("#light-btn-1").inner_text()
                    == "Light One"
                )
                assert (
                    page.frame_locator("iframe >> nth=1").locator("#light-btn-2").inner_text()
                    == "Light Two"
                )
                assert (
                    page.frame_locator("iframe >> nth=2").locator("#shadow-iframe-btn").inner_text()
                    == "Shadow Iframe CTA"
                )
            finally:
                browser.close()


@pytest.mark.browser
class TestExtractionRecipesV2LiveChromium:
    def test_structural_dt_th_and_shadow_dom_recipes_survive_reordering_and_fail_closed_unanchored(
        self,
    ) -> None:
        playwright_sync = pytest.importorskip("playwright.sync_api")

        record_html = """<!doctype html>
        <html>
          <body>
            <dl id="order-dl">
              <dt>Subtotal</dt><dd>$25.00</dd>
              <dt>Shipping</dt><dd>$5.99</dd>
            </dl>
            <table id="metrics-tbl">
              <tr><th>Active Users</th><td>420</td></tr>
            </table>
            <div id="shadow-summary"></div>
            <div id="shadow-direct"></div>
            <script>
              (() => {
                const sr = document.getElementById('shadow-summary').attachShadow({ mode: 'open' });
                sr.innerHTML = `
                  <section data-testid="balance-card">
                    <h3>Account Balance</h3>
                    <span data-testid="balance-amount">$142.50</span>
                  </section>
                `;
                const sr2 = document.getElementById('shadow-direct').attachShadow({ mode: 'open' });
                sr2.innerHTML = `
                  <h3>Renewal Fee</h3>
                  <span>$19.00</span>
                `;
              })();
            </script>
          </body>
        </html>
        """

        # Reordered DOM on replay: new <dt>Discount</dt><dd>-$10.00</dd> inserted ABOVE Shipping,
        # new <tr> inserted above Active Users, and Shadow DOM value updated!
        replay_html = """<!doctype html>
        <html>
          <body>
            <dl id="order-dl">
              <dt>Subtotal</dt><dd>$25.00</dd>
              <dt>Discount</dt><dd>-$10.00</dd>
              <dt>Shipping</dt><dd>$8.50</dd>
            </dl>
            <table id="metrics-tbl">
              <tr><th>Pending Users</th><td>99</td></tr>
              <tr><th>Active Users</th><td>1,250</td></tr>
            </table>
            <div id="shadow-summary"></div>
            <div id="shadow-direct"></div>
            <script>
              (() => {
                const sr = document.getElementById('shadow-summary').attachShadow({ mode: 'open' });
                sr.innerHTML = `
                  <section data-testid="balance-card">
                    <h3>Account Balance</h3>
                    <span data-testid="balance-amount">$399.75</span>
                  </section>
                `;
                const sr2 = document.getElementById('shadow-direct').attachShadow({ mode: 'open' });
                sr2.innerHTML = `
                  <h3>Renewal Fee</h3>
                  <span>$24.50</span>
                `;
              })();
            </script>
          </body>
        </html>
        """

        unanchored_html = """<!doctype html>
        <html>
          <body>
            <div><div><span>42</span></div></div>
          </body>
        </html>
        """

        with playwright_sync.sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 720})
                page.set_content(record_html)
                rec_snap = extract_page_snapshot(page, include_screenshot=False, pierce_iframes=False)

                synthesis = synthesize_extraction_recipe_with_diagnostics(
                    validated_serializable={
                        "shipping": 5.99,
                        "active_users": 420,
                        "balance": 142.50,
                        "renewal_fee": 19.00,
                    },
                    wrapped=False,
                    page=page,
                    snapshot=rec_snap,
                )
                assert synthesis.accepted is True
                assert synthesis.recipe is not None
                assert synthesis.recipe["version"] == 2

                fields = synthesis.recipe["fields"]
                assert fields["shipping"]["dom"]["anchor"]["type"] == "dt"
                assert fields["active_users"]["dom"]["anchor"]["type"] == "th"
                assert fields["balance"]["dom"]["in_shadow_dom"] is True
                assert ">>>" in fields["balance"]["dom"]["selector"]
                assert fields["renewal_fee"]["dom"]["in_shadow_dom"] is True
                assert fields["renewal_fee"]["dom"]["anchor"]["type"] == "heading"
                # Live DOM v2 recipes MUST NOT fall back to blind text scanning
                assert "text" not in fields["shipping"]
                assert "text" not in fields["balance"]

                # Replay on mutated/reordered DOM + updated Shadow DOM value
                page.set_content(replay_html)
                rep_snap = extract_page_snapshot(page, include_screenshot=False, pierce_iframes=False)
                replayed = execute_extraction_recipe(
                    synthesis.recipe,
                    page=page,
                    snapshot=rep_snap,
                )
                assert replayed == {
                    "shipping": pytest.approx(8.50),
                    "active_users": 1250,
                    "balance": pytest.approx(399.75),
                    "renewal_fee": pytest.approx(24.50),
                }

                # Unanchored DOM node MUST fail closed with clear diagnostic reason
                page.set_content(unanchored_html)
                unanch_snap = extract_page_snapshot(
                    page, include_screenshot=False, pierce_iframes=False
                )
                rejected = synthesize_extraction_recipe_with_diagnostics(
                    validated_serializable={"mystery": 42},
                    wrapped=False,
                    page=page,
                    snapshot=unanch_snap,
                )
                assert rejected.accepted is False
                assert rejected.recipe is None
                assert rejected.rejected_reason is not None
                assert "no_structural_anchor" in rejected.rejected_reason
                assert find_dom_locator_via_page(page, ["42"], kind="int") is None

                # Querying shadow piercing selector directly works cleanly
                page.set_content(replay_html)
                supported, found, text = query_dom_selector_via_page(
                    page, '#shadow-summary >>> [data-testid="balance-amount"]'
                )
                assert supported is True
                assert found is True
                assert text.strip() == "$399.75"
            finally:
                browser.close()

    def test_container_scoped_anchor_fails_closed_and_exact_label_match_prevents_substring_corruption(
        self,
    ) -> None:
        playwright_sync = pytest.importorskip("playwright.sync_api")

        # 1. Two separate cards with identical "Total" heading; #card-b is recorded, then removed on replay.
        # Replay MUST fail closed instead of falling back to document-wide search and reading #card-a!
        two_cards_record = """<!doctype html>
        <html>
          <body>
            <section id="card-a"><h3>Total</h3><span>$10.00</span></section>
            <section id="card-b"><h3>Total</h3><span>$99.00</span></section>
          </body>
        </html>
        """
        two_cards_missing_b = """<!doctype html>
        <html>
          <body>
            <section id="card-a"><h3>Total</h3><span>$10.00</span></section>
          </body>
        </html>
        """

        # 2. Substring collision: recorded anchor "Total" must NOT match "Subtotal" when DOM shifts!
        subtotal_shift_html = """<!doctype html>
        <html>
          <body>
            <section id="summary-box">
              <div class="row"><strong>Subtotal</strong><span>$25.00</span></div>
            </section>
          </body>
        </html>
        """

        with playwright_sync.sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 720})
                page.set_content(two_cards_record)
                rec_snap = extract_page_snapshot(page, include_screenshot=False, pierce_iframes=False)
                recipe = synthesize_extraction_recipe(
                    validated_serializable={"total": 99.0},
                    wrapped=False,
                    page=page,
                    snapshot=rec_snap,
                )
                assert recipe is not None
                assert recipe["fields"]["total"]["dom"]["anchor"]["container_selector"] == "#card-b"

                # Removing #card-b must fail closed (never silently read $10.00 from #card-a)
                page.set_content(two_cards_missing_b)
                rep_snap = extract_page_snapshot(page, include_screenshot=False, pierce_iframes=False)
                with pytest.raises(ValueError, match="not found"):
                    execute_extraction_recipe(recipe, page=page, snapshot=rep_snap)

                # Substring label collision ("Subtotal" contains "Total"): verifyElementAnchor MUST reject!
                page.set_content(subtotal_shift_html)
                supported, found, text = query_dom_selector_via_page(
                    page,
                    "#summary-box > div:nth-of-type(1) > span:nth-of-type(1)",
                    anchor={
                        "type": "label",
                        "text": "Total",
                        "container_selector": "#summary-box",
                        "relative_selector": "span:nth-of-type(1)",
                    },
                )
                assert supported is True
                assert found is False
                assert text == ""
            finally:
                browser.close()
