"""Unit tests for v1.1/v1.2 grounding, vision JPEG compression, and Anthropic prompt caching.

Covers:
- RW-06: `<select>` options metadata in `format_marks_for_prompt()` and prompt rules
  in `ACTION_SYSTEM_PROMPT` & `BATCH_ACTION_SYSTEM_PROMPT` (including safe batching).
- RW-08: `[LINK]` vs `[CTA]` disambiguation, `(in: "...")` card title + price context,
  and optional vision JPEG compression (`max_width=960`, `quality=75`) with graceful fallback.
- Anthropic Prompt Caching: `cache_control: {"type": "ephemeral"}` on `system` and last
  tool entry, `cache_creation_tokens` / `cache_read_tokens` telemetry, discounted cost
  calculation, and `prompt_caching=False` opt-out.
"""

from __future__ import annotations

import base64
import io
import json
import random
from typing import Any

import httpx
import pytest

from reinwright.core import grounding as grounding_mod
from reinwright.core.grounding import (
    _DOM_EXTRACT_JS,
    _append_dom_elements,
    compress_vision_screenshot_b64,
    format_marks_for_prompt,
)
from reinwright.core.providers import AnthropicProvider
from reinwright.core.providers.base import (
    ACTION_SYSTEM_PROMPT,
    BATCH_ACTION_SYSTEM_PROMPT,
    estimate_cost_usd,
    select_action_screenshot_b64,
    select_extract_screenshot_b64,
)
from reinwright.types import (
    ActionType,
    BoundingBox,
    ElementMark,
    PageSnapshot,
    ProviderConfig,
    ProviderName,
)


def _make_rich_png(width: int = 1280, height: int = 720) -> bytes:
    """Create a deterministic non-uniform PNG that compresses well as JPEG."""
    pil_img = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
    pil_draw = pytest.importorskip(
        "PIL.ImageDraw", reason="optional pillow dependency not installed"
    )
    rng = random.Random(1337)
    img = pil_img.new("RGB", (width, height))
    px = img.load()
    assert px is not None
    for y in range(height):
        for x in range(width):
            px[x, y] = (
                (x * 3 + rng.randint(0, 35)) % 256,
                (y * 5 + rng.randint(0, 35)) % 256,
                ((x + y) * 2 + rng.randint(0, 35)) % 256,
            )
    draw = pil_draw.Draw(img)
    for idx in range(10):
        x0 = (idx * 103) % (width - 120)
        y0 = (idx * 61) % (height - 80)
        draw.rectangle([x0, y0, x0 + 110, y0 + 70], fill=(40 + idx * 15, 90, 190))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class TestRW06SelectOptionsAndPromptRules:
    def test_format_marks_for_prompt_lists_select_options_and_selected_state(self) -> None:
        mark = ElementMark(
            mark_id=5,
            tag="select",
            name="Sort products",
            value="Name (A to Z)",
            options=[
                {"value": "az", "text": "Name (A to Z)", "selected": True},
                {"value": "za", "text": "Name (Z to A)", "selected": False},
                {"value": "lohi", "text": "Price (low to high)", "selected": False},
                {"value": "hilo", "text": "Price (high to low)", "selected": False},
            ],
            bbox=BoundingBox(x=900, y=60, width=180, height=32),
        )
        rendered = format_marks_for_prompt([mark])
        assert "[5] <select>" in rendered
        assert 'label="Sort products"' in rendered
        assert 'value="Name (A to Z)"' in rendered
        assert 'options=[' in rendered
        assert '"Name (A to Z)" (value="az") (selected)' in rendered
        assert '"Name (Z to A)" (value="za")' in rendered
        assert '"Price (low to high)" (value="lohi")' in rendered
        assert '"Price (high to low)" (value="hilo")' in rendered

    def test_format_marks_for_prompt_handles_identical_option_text_and_value(self) -> None:
        mark = ElementMark(
            mark_id=2,
            tag="select",
            name="Quantity",
            value="2",
            options=[
                {"value": "1", "text": "1", "selected": False},
                {"value": "2", "text": "2", "selected": True},
            ],
            bbox=BoundingBox(x=20, y=20, width=60, height=28),
        )
        rendered = format_marks_for_prompt([mark])
        assert '"1"' in rendered
        assert '"2" (selected)' in rendered
        assert '(value="2")' not in rendered

    def test_action_and_batch_system_prompts_enforce_select_and_safe_batching(self) -> None:
        for prompt in (ACTION_SYSTEM_PROMPT, BATCH_ACTION_SYSTEM_PROMPT):
            assert "<select>" in prompt
            assert "NEVER" in prompt
            assert 'action: "select"' in prompt

        assert "2-4" in BATCH_ACTION_SYSTEM_PROMPT
        assert "navigation" in BATCH_ACTION_SYSTEM_PROMPT.lower()
        assert "reorder" in BATCH_ACTION_SYSTEM_PROMPT.lower()

    def test_dom_extract_js_keeps_select_label_clean_and_extracts_card_price_context(self) -> None:
        assert "tag === 'select'" in _DOM_EXTRACT_JS
        assert "priceSelectors" in _DOM_EXTRACT_JS
        assert "formatWithPrice" in _DOM_EXTRACT_JS


class TestRW08CardContextAndVisionCompression:
    def test_format_marks_disambiguates_card_links_vs_ctas_with_title_and_price_context(
        self,
    ) -> None:
        marks: list[ElementMark] = []
        _append_dom_elements(
            marks,
            [
                {
                    "tag": "a",
                    "role": "button",
                    "name": "Sauce Labs Backpack",
                    "text": "Sauce Labs Backpack",
                    "href": "/item/4",
                    "context": "Sauce Labs Backpack",
                    "bbox": {"x": 20, "y": 100, "width": 180, "height": 24},
                },
                {
                    "tag": "button",
                    "role": "button",
                    "name": "Put in basket",
                    "text": "Put in basket",
                    "context": "Sauce Labs Backpack - $29.99",
                    "bbox": {"x": 20, "y": 160, "width": 140, "height": 34},
                },
                {
                    "tag": "button",
                    "role": "button",
                    "name": "Put in basket",
                    "text": "Put in basket",
                    "context": "Sauce Labs Onesie - $7.99",
                    "bbox": {"x": 240, "y": 160, "width": 140, "height": 34},
                },
                {
                    "tag": "input",
                    "input_type": "submit",
                    "name": "Checkout",
                    "context": "",
                    "bbox": {"x": 240, "y": 300, "width": 120, "height": 36},
                },
            ],
            max_elements=20,
        )

        rendered = format_marks_for_prompt(marks)
        lines = rendered.splitlines()
        assert len(lines) == 4

        # Product link is tagged [LINK], not [CTA], and suppresses misleading role=button
        assert "[LINK]" in lines[0]
        assert "[CTA]" not in lines[0]
        assert "role=button" not in lines[0]
        assert '(in: "Sauce Labs Backpack")' not in lines[0]

        # Identically named card CTAs are disambiguated by title + price context
        assert "[CTA]" in lines[1]
        assert '(in: "Sauce Labs Backpack - $29.99")' in lines[1]
        assert "[CTA]" in lines[2]
        assert '(in: "Sauce Labs Onesie - $7.99")' in lines[2]

        # Submit input is tagged [CTA]
        assert "[CTA]" in lines[3]

    def test_compress_vision_screenshot_b64_reduces_size_and_resizes_to_jpeg(self) -> None:
        raw_png = _make_rich_png(1280, 720)
        png_b64 = base64.b64encode(raw_png).decode("ascii")

        jpeg_b64 = compress_vision_screenshot_b64(png_b64, max_width=960, quality=75)
        assert jpeg_b64 is not None
        assert jpeg_b64.startswith("/9j/")
        assert len(jpeg_b64) < len(png_b64) * 0.40

        pil_img = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
        with pil_img.open(io.BytesIO(base64.b64decode(jpeg_b64))) as img:
            assert img.format == "JPEG"
            assert img.size == (960, 540)

    def test_compress_vision_screenshot_b64_graceful_fallbacks(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # None and empty strings pass through untouched
        assert compress_vision_screenshot_b64(None) is None
        assert compress_vision_screenshot_b64("") == ""

        # Invalid base64 or non-image bytes fall back to original without raising
        dummy_bad = "!!!not-valid-base64!!!"
        assert compress_vision_screenshot_b64(dummy_bad) == dummy_bad

        dummy_text_b64 = base64.b64encode(b"plain text not an image").decode("ascii")
        assert compress_vision_screenshot_b64(dummy_text_b64) == dummy_text_b64

        # Simulated missing Pillow / ImportError falls back gracefully
        raw_png_b64 = base64.b64encode(_make_rich_png(100, 60)).decode("ascii")

        def _raise_import_error(*args: Any, **kwargs: Any) -> str:
            raise ImportError("Pillow not installed")

        monkeypatch.setattr(grounding_mod, "encode_compressed_screenshot", _raise_import_error)
        assert compress_vision_screenshot_b64(raw_png_b64) == raw_png_b64

    def test_select_screenshot_helpers_respect_compress_jpeg_flag(self) -> None:
        png_b64 = base64.b64encode(_make_rich_png(1280, 720)).decode("ascii")
        snap = PageSnapshot(
            url="https://shop.example.com",
            screenshot_b64=png_b64,
            annotated_screenshot_b64=png_b64,
        )

        # Default keeps original PNG
        assert select_action_screenshot_b64(snap) == png_b64
        assert select_extract_screenshot_b64(snap, include_screenshot=True) == png_b64
        assert select_extract_screenshot_b64(snap, include_screenshot=False) is None

        # compress_jpeg=True returns JPEG
        action_jpeg = select_action_screenshot_b64(snap, compress_jpeg=True, max_width=960, quality=75)
        extract_jpeg = select_extract_screenshot_b64(
            snap, include_screenshot=True, compress_jpeg=True, max_width=960, quality=75
        )
        assert action_jpeg is not None and action_jpeg.startswith("/9j/")
        assert extract_jpeg is not None and extract_jpeg.startswith("/9j/")
        assert len(action_jpeg) < len(png_b64)

    def test_anthropic_provider_sends_image_jpeg_when_compress_vision_jpeg_enabled(self) -> None:
        png_b64 = base64.b64encode(_make_rich_png(1280, 720)).decode("ascii")
        snap = PageSnapshot(
            url="https://shop.example.com/inventory",
            title="Products",
            screenshot_b64=png_b64,
            annotated_screenshot_b64=png_b64,
        )
        captured_bodies: list[dict[str, Any]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            captured_bodies.append(body)
            tool_name = body["tools"][0]["name"]
            if tool_name == "reinwright_action":
                payload: dict[str, Any] = {"action": "done", "reason": "ok"}
            elif tool_name == "reinwright_actions":
                payload = {"actions": [{"action": "done", "reason": "ok"}]}
            else:
                payload = {"count": 3}
            return httpx.Response(
                200,
                json={
                    "id": "msg_jpeg",
                    "content": [
                        {"type": "tool_use", "id": "toolu_1", "name": tool_name, "input": payload}
                    ],
                },
            )

        provider = AnthropicProvider(
            ProviderConfig(
                provider=ProviderName.ANTHROPIC,
                model="claude-haiku-4-5-20251001",
                api_key="sk-ant-test-jpeg",
                compress_vision_jpeg=True,
                vision_max_width=960,
                vision_jpeg_quality=75,
            ),
            transport=httpx.MockTransport(handler),
        )

        provider.decide_action(goal="Finish", snapshot=snap, history=[])
        provider.decide_actions(goal="Finish", snapshot=snap, history=[])
        provider.extract(
            prompt="Count",
            json_schema={"type": "object", "properties": {"count": {"type": "integer"}}},
            snapshot=snap,
            include_screenshot=True,
        )

        assert len(captured_bodies) == 3
        for body in captured_bodies:
            image_blocks = [
                blk for blk in body["messages"][0]["content"] if blk.get("type") == "image"
            ]
            assert len(image_blocks) == 1
            source = image_blocks[0]["source"]
            assert source["media_type"] == "image/jpeg"
            assert source["data"].startswith("/9j/")
            assert len(source["data"]) < len(png_b64)


class TestAnthropicPromptCaching:
    def test_prompt_caching_enabled_by_default_sets_cache_control_on_system_and_last_tool(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        captured: list[dict[str, Any]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            captured.append(body)
            tool_name = body["tools"][0]["name"]
            if tool_name == "reinwright_action":
                tool_input: dict[str, Any] = {"action": "done", "reason": "Done"}
            elif tool_name == "reinwright_actions":
                tool_input = {"actions": [{"action": "done", "reason": "Done"}]}
            else:
                tool_input = {"total": 10}
            return httpx.Response(
                200,
                json={
                    "id": "msg_cache_on",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_cache",
                            "name": tool_name,
                            "input": tool_input,
                        }
                    ],
                },
            )

        provider = AnthropicProvider(
            ProviderConfig(
                provider=ProviderName.ANTHROPIC,
                model="claude-haiku-4-5-20251001",
                api_key="sk-ant-test-cache",
            ),
            transport=httpx.MockTransport(handler),
        )

        assert provider.config.prompt_caching is True
        action = provider.decide_action(goal="Finish", snapshot=sample_snapshot, history=[])
        assert action.action == ActionType.DONE
        provider.decide_actions(goal="Finish", snapshot=sample_snapshot, history=[])
        provider.extract(
            prompt="Total",
            json_schema={"type": "object", "properties": {"total": {"type": "integer"}}},
            snapshot=sample_snapshot,
        )

        assert len(captured) == 3
        for body in captured:
            assert isinstance(body["system"], list)
            assert len(body["system"]) == 1
            assert body["system"][0]["type"] == "text"
            assert body["system"][0]["cache_control"] == {"type": "ephemeral"}
            assert body["tools"][-1]["cache_control"] == {"type": "ephemeral"}

    def test_prompt_caching_disabled_omits_cache_control(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            captured["body"] = body
            return httpx.Response(
                200,
                json={
                    "id": "msg_cache_off",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_off",
                            "name": "reinwright_action",
                            "input": {"action": "done", "reason": "Done"},
                        }
                    ],
                },
            )

        provider = AnthropicProvider(
            ProviderConfig(
                provider=ProviderName.ANTHROPIC,
                model="claude-haiku-4-5-20251001",
                api_key="sk-ant-test-nocache",
                prompt_caching=False,
            ),
            transport=httpx.MockTransport(handler),
        )
        provider.decide_action(goal="Finish", snapshot=sample_snapshot, history=[])

        body = captured["body"]
        assert isinstance(body["system"], str)
        assert "cache_control" not in body["tools"][-1]

    def test_prompt_caching_only_tags_last_tool_without_mutating_caller_list(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "id": "msg_multi_tool",
                    "content": [{"type": "text", "text": '{"ok": true}'}],
                },
            )

        provider = AnthropicProvider(
            ProviderConfig(
                provider=ProviderName.ANTHROPIC,
                api_key="sk-ant-test-multi",
                prompt_caching=True,
            ),
            transport=httpx.MockTransport(handler),
        )
        original_tools = [
            {"name": "tool_a", "input_schema": {"type": "object"}},
            {"name": "tool_b", "input_schema": {"type": "object"}},
        ]
        provider._messages_request(
            system_prompt="sys",
            user_prompt="usr",
            screenshot_b64=None,
            tools=original_tools,
        )

        sent_tools = captured["body"]["tools"]
        assert "cache_control" not in sent_tools[0]
        assert sent_tools[1]["cache_control"] == {"type": "ephemeral"}
        # Original caller dicts must remain unmutated
        assert "cache_control" not in original_tools[1]

    def test_cache_token_telemetry_and_discounted_cost_calculation(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        responses = iter(
            [
                # Call 1: cache write (1000 tokens written at 1.25x, 200 regular input, 100 output)
                {
                    "input_tokens": 200,
                    "cache_creation_input_tokens": 1000,
                    "cache_read_input_tokens": 0,
                    "output_tokens": 100,
                },
                # Call 2: cache read hit (1000 tokens read at 0.10x, 200 regular input, 100 output)
                {
                    "input_tokens": 200,
                    "cache_creation_input_tokens": 0,
                    "cache_read_input_tokens": 1000,
                    "output_tokens": 100,
                },
            ]
        )

        def handler(request: httpx.Request) -> httpx.Response:
            usage = next(responses)
            return httpx.Response(
                200,
                json={
                    "id": "msg_usage",
                    "usage": usage,
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_usage",
                            "name": "reinwright_action",
                            "input": {"action": "done", "reason": "ok"},
                        }
                    ],
                },
            )

        # claude-haiku-4-5-20251001 pricing: $1.00 / 1M input, $5.00 / 1M output
        provider = AnthropicProvider(
            ProviderConfig(
                provider=ProviderName.ANTHROPIC,
                model="claude-haiku-4-5-20251001",
                api_key="sk-ant-test-usage",
            ),
            transport=httpx.MockTransport(handler),
        )

        # Step 1: cache creation
        provider.decide_action(goal="Step 1", snapshot=sample_snapshot, history=[])
        u1 = provider.last_token_usage
        assert u1 is not None
        assert u1.prompt_tokens == 200
        assert u1.cache_creation_tokens == 1000
        assert u1.cache_read_tokens == 0
        assert u1.completion_tokens == 100
        assert u1.total_tokens == 1300
        expected_cost_1 = (200 * 1.0 + 1000 * 1.25 + 100 * 5.0) / 1_000_000.0
        assert u1.cost_usd == pytest.approx(expected_cost_1)

        # Step 2: cache read (90% discount on cached tokens)
        provider.decide_action(goal="Step 2", snapshot=sample_snapshot, history=[])
        u2 = provider.last_token_usage
        assert u2 is not None
        assert u2.prompt_tokens == 200
        assert u2.cache_creation_tokens == 0
        assert u2.cache_read_tokens == 1000
        assert u2.completion_tokens == 100
        assert u2.total_tokens == 1300
        expected_cost_2 = (200 * 1.0 + 1000 * 0.10 + 100 * 5.0) / 1_000_000.0
        assert u2.cost_usd == pytest.approx(expected_cost_2)

        # Cache read call must be strictly cheaper than uncached equivalent
        uncached_cost = estimate_cost_usd("claude-haiku-4-5-20251001", 1200, 100)
        assert u2.cost_usd < uncached_cost

        # Total usage accumulates across both calls
        total = provider.total_token_usage
        assert total.prompt_tokens == 400
        assert total.cache_creation_tokens == 1000
        assert total.cache_read_tokens == 1000
        assert total.completion_tokens == 200
        assert total.total_tokens == 2600
        assert total.cost_usd == pytest.approx(expected_cost_1 + expected_cost_2)

    def test_custom_pricing_per_1m_applies_cache_multipliers(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "id": "msg_custom_price",
                    "usage": {
                        "input_tokens": 100,
                        "cache_creation_input_tokens": 400,
                        "cache_read_input_tokens": 2000,
                        "output_tokens": 50,
                    },
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_cp",
                            "name": "reinwright_action",
                            "input": {"action": "done", "reason": "ok"},
                        }
                    ],
                },
            )

        provider = AnthropicProvider(
            ProviderConfig(
                provider=ProviderName.ANTHROPIC,
                model="custom-claude-model",
                api_key="sk-ant-test-cp",
                pricing_per_1m=(4.0, 20.0),
            ),
            transport=httpx.MockTransport(handler),
        )
        provider.decide_action(goal="Check pricing", snapshot=sample_snapshot, history=[])
        usage = provider.last_token_usage
        assert usage is not None
        expected_cost = (100 * 4.0 + 400 * 5.0 + 2000 * 0.4 + 50 * 20.0) / 1_000_000.0
        assert usage.cost_usd == pytest.approx(expected_cost)


@pytest.mark.browser
def test_rw11_extract_price_skips_pricebar_wrapper_enclosing_cta_button() -> None:
    """RW-11: `.v2_pricebar` enclosing `<button>` must not leak CTA text into link context."""
    from reinwright.core.driver import PlaywrightDriver
    from tests.conftest import skip_or_fail_if_browser_required

    html = """<!doctype html>
<html><body>
  <div class="v2_inventory_item">
    <a href="#" id="v2_img_link"><img alt="Sauce Labs Onesie" width="120" height="80" src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7" /></a>
    <div class="v2_inventory_item_name">Sauce Labs Onesie</div>
    <div class="v2_pricebar">
      <div class="v2_inventory_item_price">$7.99</div>
      <button type="button">Put in basket</button>
    </div>
  </div>
</body></html>"""
    try:
        driver = PlaywrightDriver.launch(headless=True, include_screenshots=False)
    except Exception as exc:
        if "Executable doesn't exist" in str(exc) or "playwright install" in str(exc):
            skip_or_fail_if_browser_required(f"Playwright Chromium unavailable: {exc}")
        raise
    try:
        driver.page.set_content(html)
        snap = driver.snapshot()
        link_marks = [m for m in snap.marks if m.tag == "a"]
        btn_marks = [m for m in snap.marks if m.tag == "button"]
        assert len(link_marks) == 1
        assert len(btn_marks) == 1
        assert link_marks[0].context == "Sauce Labs Onesie - $7.99"
        assert "Put in basket" not in link_marks[0].context
        assert btn_marks[0].context == "Sauce Labs Onesie - $7.99"
    finally:
        driver.close()
