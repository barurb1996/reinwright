"""Unit and live-browser tests for RW-11 off-screen CTA summary and auto JPEG compression."""

from __future__ import annotations

import base64
import io

import pytest

from reinwright.core.grounding import compress_vision_screenshot_b64, extract_page_snapshot
from reinwright.core.providers.base import (
    ACTION_SYSTEM_PROMPT,
    BATCH_ACTION_SYSTEM_PROMPT,
    build_action_user_prompt,
    build_batch_action_user_prompt,
    detect_image_media_type,
    select_action_screenshot_b64,
    select_extract_screenshot_b64,
)
from reinwright.types import PageSnapshot
from tests.conftest import skip_or_fail_if_browser_required


def _make_solid_png_b64(
    width: int, height: int, color: tuple[int, int, int] = (240, 244, 248)
) -> str:
    pil_img = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
    img = pil_img.new("RGB", (width, height), color=color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _make_noisy_png_b64(width: int = 320, height: int = 320) -> str:
    """Create a deterministic high-entropy PNG guaranteed to exceed 16 KB."""
    pixels = bytearray(width * height * 3)
    state = 0x12345678
    for idx in range(0, len(pixels), 3):
        state = (1103515245 * state + 12345) & 0x7FFFFFFF
        pixels[idx] = (state >> 16) & 0xFF
        pixels[idx + 1] = (state >> 8) & 0xFF
        pixels[idx + 2] = state & 0xFF
    pil_img = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
    img = pil_img.frombytes("RGB", (width, height), bytes(pixels))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    raw = buf.getvalue()
    assert len(raw) >= 16_384
    return base64.b64encode(raw).decode("ascii")


class TestCompressVisionScreenshotAuto:
    def test_small_png_below_min_bytes_and_max_width_stays_png(self) -> None:
        small_b64 = _make_solid_png_b64(160, 100)
        assert len(base64.b64decode(small_b64)) < 16_384
        result = compress_vision_screenshot_b64(small_b64, max_width=960, min_bytes=16_384)
        assert result == small_b64
        assert result is not None
        assert detect_image_media_type(result) == "image/png"

    def test_large_png_above_min_bytes_compresses_to_jpeg(self) -> None:
        large_b64 = _make_noisy_png_b64(320, 320)
        result = compress_vision_screenshot_b64(large_b64, max_width=960, min_bytes=16_384)
        assert result is not None
        assert result.startswith("/9j/")
        assert detect_image_media_type(result) == "image/jpeg"

    def test_wide_small_png_above_max_width_compresses_to_jpeg(self) -> None:
        wide_b64 = _make_solid_png_b64(1280, 720)
        assert len(base64.b64decode(wide_b64)) < 16_384
        result = compress_vision_screenshot_b64(wide_b64, max_width=960, min_bytes=16_384)
        assert result is not None
        assert result.startswith("/9j/")
        assert detect_image_media_type(result) == "image/jpeg"
        pil_img = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
        with pil_img.open(io.BytesIO(base64.b64decode(result))) as out_img:
            assert out_img.width == 960

    def test_min_bytes_none_forces_jpeg_even_for_small_png(self) -> None:
        small_b64 = _make_solid_png_b64(160, 100)
        result = compress_vision_screenshot_b64(small_b64, max_width=960, min_bytes=None)
        assert result is not None
        assert result.startswith("/9j/")


class TestSelectScreenshotCompressionModes:
    def test_select_action_screenshot_modes(self) -> None:
        small_b64 = _make_solid_png_b64(160, 100)
        large_b64 = _make_noisy_png_b64(320, 320)

        small_snap = PageSnapshot(
            url="https://example.com",
            screenshot_b64=small_b64,
            annotated_screenshot_b64=small_b64,
        )
        large_snap = PageSnapshot(
            url="https://example.com",
            screenshot_b64=large_b64,
            annotated_screenshot_b64=large_b64,
        )

        # False -> untouched
        assert select_action_screenshot_b64(small_snap, compress_jpeg=False) == small_b64
        assert select_action_screenshot_b64(large_snap, compress_jpeg=False) == large_b64

        # True -> always JPEG
        res_true_small = select_action_screenshot_b64(small_snap, compress_jpeg=True)
        res_true_large = select_action_screenshot_b64(large_snap, compress_jpeg=True)
        assert res_true_small is not None and res_true_small.startswith("/9j/")
        assert res_true_large is not None and res_true_large.startswith("/9j/")

        # "auto" -> small PNG stays PNG, large PNG becomes JPEG
        res_auto_small = select_action_screenshot_b64(small_snap, compress_jpeg="auto")
        res_auto_large = select_action_screenshot_b64(large_snap, compress_jpeg="auto")
        assert res_auto_small == small_b64
        assert res_auto_large is not None and res_auto_large.startswith("/9j/")

    def test_select_extract_screenshot_modes(self) -> None:
        small_b64 = _make_solid_png_b64(160, 100)
        large_b64 = _make_noisy_png_b64(320, 320)

        small_snap = PageSnapshot(url="https://example.com", screenshot_b64=small_b64)
        large_snap = PageSnapshot(url="https://example.com", screenshot_b64=large_b64)

        assert (
            select_extract_screenshot_b64(
                large_snap, include_screenshot=False, compress_jpeg="auto"
            )
            is None
        )

        # False -> untouched
        assert (
            select_extract_screenshot_b64(small_snap, include_screenshot=True, compress_jpeg=False)
            == small_b64
        )
        assert (
            select_extract_screenshot_b64(large_snap, include_screenshot=True, compress_jpeg=False)
            == large_b64
        )

        # True -> always JPEG
        res_true_small = select_extract_screenshot_b64(
            small_snap, include_screenshot=True, compress_jpeg=True
        )
        res_true_large = select_extract_screenshot_b64(
            large_snap, include_screenshot=True, compress_jpeg=True
        )
        assert res_true_small is not None and res_true_small.startswith("/9j/")
        assert res_true_large is not None and res_true_large.startswith("/9j/")

        # "auto" -> small PNG stays PNG, large PNG becomes JPEG
        res_auto_small = select_extract_screenshot_b64(
            small_snap, include_screenshot=True, compress_jpeg="auto"
        )
        res_auto_large = select_extract_screenshot_b64(
            large_snap, include_screenshot=True, compress_jpeg="auto"
        )
        assert res_auto_small == small_b64
        assert res_auto_large is not None and res_auto_large.startswith("/9j/")


class TestOffscreenPromptFormatting:
    def test_prompts_include_offscreen_section_when_populated(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        summary = [
            'OFF-SCREEN BELOW VIEWPORT: <button> [CTA] "Put in basket" (x2; in: "Product A - $9.99", "Product B - $15.99")',
            'OFF-SCREEN BELOW VIEWPORT: <button> [CTA] "Finish" (in: "Checkout")',
        ]
        snap = sample_snapshot.model_copy(update={"offscreen_summary": summary})

        single_prompt = build_action_user_prompt(
            goal="Add Product A to basket",
            snapshot=snap,
            history=[],
        )
        batch_prompt = build_batch_action_user_prompt(
            goal="Add Product A to basket",
            snapshot=snap,
            history=[],
        )

        for prompt in (single_prompt, batch_prompt):
            assert "OFF-SCREEN INTERACTIVE ELEMENTS:" in prompt
            assert summary[0] in prompt
            assert summary[1] in prompt
            som_idx = prompt.index("INTERACTIVE ELEMENTS (Set-of-Mark):")
            off_idx = prompt.index("OFF-SCREEN INTERACTIVE ELEMENTS:")
            text_idx = prompt.index("VISIBLE PAGE TEXT EXCERPT:")
            assert som_idx < off_idx < text_idx

    def test_prompts_omit_offscreen_section_when_empty(self, sample_snapshot: PageSnapshot) -> None:
        snap = sample_snapshot.model_copy(update={"offscreen_summary": []})
        single_prompt = build_action_user_prompt(goal="Login", snapshot=snap, history=[])
        batch_prompt = build_batch_action_user_prompt(goal="Login", snapshot=snap, history=[])

        assert "OFF-SCREEN INTERACTIVE ELEMENTS:" not in single_prompt
        assert "OFF-SCREEN INTERACTIVE ELEMENTS:" not in batch_prompt

    def test_system_prompts_contain_offscreen_scroll_rule(self) -> None:
        for system_prompt in (ACTION_SYSTEM_PROMPT, BATCH_ACTION_SYSTEM_PROMPT):
            assert "OFF-SCREEN BELOW VIEWPORT" in system_prompt
            assert "OFF-SCREEN ABOVE VIEWPORT" in system_prompt
            assert "IMMEDIATELY scroll down" in system_prompt

    def test_extract_page_snapshot_reads_offscreen_summary(self) -> None:
        from tests.fakes import FakePage

        page = FakePage(
            url="https://shop.example.com",
            title="Shop",
            body_text="Shop catalog",
            elements=[],
            offscreen_summary=[
                'OFF-SCREEN BELOW VIEWPORT: <button> [CTA] "Put in basket" (in: "Widget - $12.00")'
            ],
        )

        snap = extract_page_snapshot(
            page,
            include_screenshot=False,
            pierce_iframes=False,
        )
        assert snap.offscreen_summary == [
            'OFF-SCREEN BELOW VIEWPORT: <button> [CTA] "Put in basket" (in: "Widget - $12.00")'
        ]

    def test_hidden_iframe_bounding_box_none_is_skipped(self) -> None:
        class _FrameEl:
            def __init__(self, box: dict[str, float] | None) -> None:
                self._box = box

            def bounding_box(self) -> dict[str, float] | None:
                return self._box

        class _Frame:
            def __init__(self, name: str, box: dict[str, float] | None, elements: list[dict[str, object]]) -> None:
                self.name = name
                self.url = f"https://example.test/{name}"
                self._box = box
                self._elements = elements
                self.parent_frame = None
                self.eval_args: list[dict[str, object]] = []

            def frame_element(self) -> _FrameEl:
                return _FrameEl(self._box)

            def evaluate(self, script: str, arg: object = None) -> dict[str, object]:
                if isinstance(arg, dict):
                    self.eval_args.append(arg)
                    elems = self._elements if arg.get("maxElements", 0) else []
                    return {"elements": elems, "textExcerpt": f"{self.name} text"}
                return {"url": self.url, "title": "Main", "viewportWidth": 1280, "viewportHeight": 720, "elements": [], "textExcerpt": "main"}

        class _Page(_Frame):
            def __init__(self, children: list[_Frame]) -> None:
                super().__init__("main", {"x": 0, "y": 0, "width": 1280, "height": 720}, [])
                self.main_frame = self
                self.frames = [self, *children]

        hidden = _Frame(
            "hidden_frame",
            None,
            [{"tag": "button", "text": "Hidden Btn", "selector": "#hidden", "bbox": {"x": 0, "y": 0, "w": 100, "h": 30}}],
        )
        visible = _Frame(
            "visible_frame",
            {"x": 10, "y": 20, "width": 300, "height": 200},
            [{"tag": "button", "text": "Visible Btn", "selector": "#vis", "bbox": {"x": 5, "y": 5, "w": 100, "h": 30}}],
        )
        page = _Page([hidden, visible])
        snap = extract_page_snapshot(page, include_screenshot=False, pierce_iframes=True)
        assert hidden.eval_args == []
        assert "hidden_frame text" not in snap.text_excerpt
        assert "visible_frame text" in snap.text_excerpt
        assert [m.text for m in snap.marks] == ["Visible Btn"]
        assert snap.marks[0].bbox.x == 15.0 and snap.marks[0].bbox.y == 25.0


@pytest.mark.browser
class TestOffscreenLiveChromium:
    @pytest.mark.browser
    def test_offscreen_below_viewport_cta_detected_and_visible_after_scroll(self) -> None:
        playwright_sync = pytest.importorskip("playwright.sync_api")

        html = """<!doctype html>
        <html>
          <head><title>Catalog</title></head>
          <body style="margin:0; height:2400px; position:relative;">
            <header style="position:absolute; top:20px; left:40px;">
              <button id="top-cta">Header Action</button>
            </header>
            <article class="product-card" style="position:absolute; top:1100px; left:40px; width:300px;">
              <h3 class="product-title">Trail Backpack</h3>
              <span class="product-price">$29.99</span>
              <button id="add-btn">Put in basket</button>
            </article>
            <article class="product-card" style="position:absolute; top:1300px; left:40px; width:300px;">
              <h3 class="product-title">Camp Lantern</h3>
              <span class="product-price">$15.50</span>
              <button id="add-btn-2">Put in basket</button>
            </article>
          </body>
        </html>
        """

        with playwright_sync.sync_playwright() as p:
            try:
                browser = p.chromium.launch(headless=True)
            except Exception as exc:
                skip_or_fail_if_browser_required(
                    f"Chromium unavailable in test environment: {exc}"
                )
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 720})
                page.set_content(html)

                snap_top = extract_page_snapshot(
                    page,
                    include_screenshot=False,
                    pierce_iframes=False,
                )
                assert not any("Put in basket" in (m.text or m.name) for m in snap_top.marks)
                assert any(
                    "OFF-SCREEN BELOW VIEWPORT" in line
                    and "Put in basket" in line
                    and "(x2;" in line
                    and "Trail Backpack" in line
                    for line in snap_top.offscreen_summary
                )

                page.evaluate("window.scrollTo(0, 900)")
                snap_scrolled = extract_page_snapshot(
                    page,
                    include_screenshot=False,
                    pierce_iframes=False,
                )
                assert any("Put in basket" in (m.text or m.name) for m in snap_scrolled.marks)
                assert any(
                    "OFF-SCREEN ABOVE VIEWPORT" in line and "Header Action" in line
                    for line in snap_scrolled.offscreen_summary
                )
            finally:
                browser.close()
