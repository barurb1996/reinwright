"""Offline tests for multi-provider action batching (`decide_actions`), vision JPEG
compression modes (`"auto"`, `True`, `False`), telemetry, and secret redaction.

Uses `httpx.MockTransport` for OpenAI, Google Gemini, and Anthropic Claude with zero
network calls and zero real API keys.
"""

from __future__ import annotations

import base64
import io
import json
import random
from functools import lru_cache
from typing import Any, Literal

import httpx
import pytest

from reinwright.core.providers import (
    AnthropicProvider,
    GeminiProvider,
    OpenAIProvider,
)
from reinwright.core.providers.base import BATCH_ACTION_SYSTEM_PROMPT, estimate_cost_usd
from reinwright.exceptions import ProviderError
from reinwright.types import (
    ActionType,
    PageSnapshot,
    ProviderConfig,
    ProviderName,
)
from tests.conftest import default_element_marks


@lru_cache(maxsize=4)
def _make_small_png_b64(width: int = 64, height: int = 64) -> str:
    """Create a small solid-color synthetic PNG (< 16KB, width <= 960)."""
    pil_img = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
    img = pil_img.new("RGB", (width, height), color=(230, 236, 245))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    raw = buf.getvalue()
    assert len(raw) < 16_384
    encoded = PageSnapshot.encode_png(raw)
    assert encoded is not None
    return encoded


@lru_cache(maxsize=4)
def _make_large_realistic_png_b64(width: int = 1280, height: int = 720) -> str:
    """Create a deterministic noisy/patterned 1280x720 PNG (> 16KB) that compresses well to JPEG."""
    pil_img = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
    pil_draw = pytest.importorskip(
        "PIL.ImageDraw", reason="optional pillow dependency not installed"
    )
    rng = random.Random(1337)
    # Generate a textured 256x144 patch and scale/tile it with crisp UI rectangles on top
    patch_w, patch_h = 256, 144
    patch_bytes = rng.randbytes(patch_w * patch_h * 3)
    patch = pil_img.frombytes("RGB", (patch_w, patch_h), patch_bytes)
    img = patch.resize((width, height), pil_img.Resampling.BILINEAR)
    draw = pil_draw.Draw(img)
    for idx in range(20):
        x0 = (idx * 97) % (width - 160)
        y0 = (idx * 61) % (height - 90)
        draw.rectangle(
            [x0, y0, x0 + 150, y0 + 80],
            fill=((40 + idx * 17) % 256, (100 + idx * 11) % 256, (210 - idx * 7) % 256),
            outline=(255, 255, 255),
            width=2,
        )
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    raw = buf.getvalue()
    assert len(raw) > 16_384
    encoded = PageSnapshot.encode_png(raw)
    assert encoded is not None
    return encoded


def _make_snapshot_with_b64(b64_data: str, *, width: int = 1280, height: int = 720) -> PageSnapshot:
    return PageSnapshot(
        url="https://shop.example.com/login",
        title="Shop Login",
        viewport_width=width,
        viewport_height=height,
        marks=default_element_marks(),
        text_excerpt="Please enter your username and password to sign in.",
        screenshot_b64=b64_data,
        annotated_screenshot_b64=b64_data,
    )


def _sample_three_actions() -> list[dict[str, Any]]:
    return [
        {
            "action": "fill",
            "mark_id": 1,
            "text": "standard_user",
            "reason": "Enter username",
        },
        {
            "action": "fill",
            "mark_id": 2,
            "text": "secret_sauce",
            "reason": "Enter password",
        },
        {
            "action": "click",
            "mark_id": 3,
            "reason": "Click Login button",
        },
    ]


def _sample_five_actions() -> list[dict[str, Any]]:
    return [
        {"action": "fill", "mark_id": 1, "text": "alice", "reason": "Step 1"},
        {"action": "fill", "mark_id": 2, "text": "pw123", "reason": "Step 2"},
        {"action": "click", "mark_id": 3, "reason": "Step 3"},
        {"action": "wait", "duration_ms": 200, "reason": "Step 4"},
        {"action": "done", "reason": "Step 5"},
    ]


def _extract_image_from_request(
    provider_name: ProviderName, body: dict[str, Any]
) -> tuple[str, str]:
    """Return `(media_type, base64_data)` from a captured provider HTTP request body."""
    if provider_name == ProviderName.OPENAI:
        user_msg = next(m for m in body["messages"] if m["role"] == "user")
        img_block = next(b for b in user_msg["content"] if b.get("type") == "image_url")
        url: str = img_block["image_url"]["url"]
        header, b64_data = url.split(",", 1)
        media_type = header.removeprefix("data:").removesuffix(";base64")
        return media_type, b64_data

    if provider_name == ProviderName.GEMINI:
        parts = body["contents"][0]["parts"]
        inline = next(p["inlineData"] for p in parts if "inlineData" in p)
        return inline["mimeType"], inline["data"]

    if provider_name == ProviderName.ANTHROPIC:
        content = body["messages"][0]["content"]
        img_block = next(b for b in content if b.get("type") == "image")
        return img_block["source"]["media_type"], img_block["source"]["data"]

    raise AssertionError(f"Unsupported provider: {provider_name}")


def _extract_prompts_from_request(
    provider_name: ProviderName, body: dict[str, Any]
) -> tuple[str, str]:
    """Return `(system_prompt, user_prompt)` from a captured provider HTTP request body."""
    if provider_name == ProviderName.OPENAI:
        sys_msg = next(m for m in body["messages"] if m["role"] == "system")
        user_msg = next(m for m in body["messages"] if m["role"] == "user")
        text_block = next(b for b in user_msg["content"] if b.get("type") == "text")
        return sys_msg["content"], text_block["text"]

    if provider_name == ProviderName.GEMINI:
        sys_prompt = body["systemInstruction"]["parts"][0]["text"]
        text_part = next(p["text"] for p in body["contents"][0]["parts"] if "text" in p)
        return sys_prompt, text_part

    if provider_name == ProviderName.ANTHROPIC:
        raw_sys = body["system"]
        sys_prompt = raw_sys[0]["text"] if isinstance(raw_sys, list) else str(raw_sys)
        content = body["messages"][0]["content"]
        text_block = next(b for b in content if b.get("type") == "text")
        return sys_prompt, text_block["text"]

    raise AssertionError(f"Unsupported provider: {provider_name}")


def _build_provider_response(
    provider_name: ProviderName,
    *,
    actions: list[dict[str, Any]] | None = None,
    single_action: dict[str, Any] | None = None,
    extract_obj: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct a realistic native JSON API response with token usage for any provider."""
    if actions is not None:
        payload: dict[str, Any] = {"actions": actions}
        tool_name = "reinwright_actions"
    elif single_action is not None:
        payload = single_action
        tool_name = "reinwright_action"
    elif extract_obj is not None:
        payload = extract_obj
        tool_name = "reinwright_extract"
    else:
        raise ValueError("Provide one of actions, single_action, or extract_obj")

    if provider_name == ProviderName.OPENAI:
        return {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(payload),
                    }
                }
            ],
            "usage": {
                "prompt_tokens": 1200,
                "completion_tokens": 250,
                "total_tokens": 1450,
            },
        }

    if provider_name == ProviderName.GEMINI:
        return {
            "candidates": [
                {
                    "content": {
                        "parts": [{"text": json.dumps(payload)}],
                    }
                }
            ],
            "usageMetadata": {
                "promptTokenCount": 1000,
                "candidatesTokenCount": 200,
                "totalTokenCount": 1200,
            },
        }

    if provider_name == ProviderName.ANTHROPIC:
        return {
            "id": "msg_test_01",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_test_01",
                    "name": tool_name,
                    "input": payload,
                }
            ],
            "usage": {
                "input_tokens": 1000,
                "output_tokens": 200,
                "cache_creation_input_tokens": 400,
                "cache_read_input_tokens": 800,
            },
        }

    raise AssertionError(f"Unsupported provider: {provider_name}")


def _make_provider(
    provider_name: ProviderName,
    handler: Any,
    *,
    api_key: str = "test-secret-key-12345",
    compress_vision_jpeg: bool | Literal["auto"] = "auto",
    vision_max_width: int = 960,
    vision_jpeg_quality: int = 75,
) -> OpenAIProvider | GeminiProvider | AnthropicProvider:
    transport = httpx.MockTransport(handler)
    if provider_name == ProviderName.OPENAI:
        return OpenAIProvider(
            ProviderConfig(
                provider=ProviderName.OPENAI,
                model="gpt-4o-mini",
                api_key=api_key,
                compress_vision_jpeg=compress_vision_jpeg,
                vision_max_width=vision_max_width,
                vision_jpeg_quality=vision_jpeg_quality,
            ),
            transport=transport,
        )
    if provider_name == ProviderName.GEMINI:
        return GeminiProvider(
            ProviderConfig(
                provider=ProviderName.GEMINI,
                model="gemini-2.5-flash",
                api_key=api_key,
                compress_vision_jpeg=compress_vision_jpeg,
                vision_max_width=vision_max_width,
                vision_jpeg_quality=vision_jpeg_quality,
            ),
            transport=transport,
        )
    if provider_name == ProviderName.ANTHROPIC:
        return AnthropicProvider(
            ProviderConfig(
                provider=ProviderName.ANTHROPIC,
                model="claude-3-5-sonnet-latest",
                api_key=api_key,
                compress_vision_jpeg=compress_vision_jpeg,
                vision_max_width=vision_max_width,
                vision_jpeg_quality=vision_jpeg_quality,
            ),
            transport=transport,
        )
    raise AssertionError(f"Unsupported provider: {provider_name}")


ALL_PROVIDERS = [ProviderName.OPENAI, ProviderName.GEMINI, ProviderName.ANTHROPIC]


# ---------------------------------------------------------------------------
# 1. Multi-provider `decide_actions` batching, clamping, and token telemetry
# ---------------------------------------------------------------------------


class TestMultiProviderDecideActions:
    @pytest.mark.parametrize("provider_name", ALL_PROVIDERS)
    def test_decide_actions_batches_form_actions_and_sends_batch_prompts(
        self,
        provider_name: ProviderName,
        sample_snapshot: PageSnapshot,
    ) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json=_build_provider_response(provider_name, actions=_sample_three_actions()),
            )

        provider = _make_provider(provider_name, handler)
        actions = provider.decide_actions(
            goal="Sign in as standard_user",
            snapshot=sample_snapshot,
            history=[],
            context="Use test account credentials.",
            max_actions=4,
        )

        assert len(actions) == 3
        assert [a.action for a in actions] == [
            ActionType.FILL,
            ActionType.FILL,
            ActionType.CLICK,
        ]
        assert actions[0].mark_id == 1
        assert actions[0].text == "standard_user"
        assert actions[1].mark_id == 2
        assert actions[1].text == "secret_sauce"
        assert actions[2].mark_id == 3

        system_prompt, user_prompt = _extract_prompts_from_request(provider_name, captured["body"])
        assert system_prompt == BATCH_ACTION_SYSTEM_PROMPT
        assert "BATCHING LIMIT:" in user_prompt
        assert "between 1 and 4 consecutive actions" in user_prompt
        assert "Use test account credentials." in user_prompt

        if provider_name == ProviderName.ANTHROPIC:
            assert captured["body"]["tools"][0]["name"] == "reinwright_actions"
            assert captured["body"]["tool_choice"] == {
                "type": "tool",
                "name": "reinwright_actions",
            }

    @pytest.mark.parametrize("provider_name", ALL_PROVIDERS)
    def test_decide_actions_clamps_to_max_actions(
        self,
        provider_name: ProviderName,
        sample_snapshot: PageSnapshot,
    ) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json=_build_provider_response(provider_name, actions=_sample_five_actions()),
            )

        provider = _make_provider(provider_name, handler)
        actions = provider.decide_actions(
            goal="Log in and finish",
            snapshot=sample_snapshot,
            history=[],
            max_actions=3,
        )

        assert len(actions) == 3
        assert [a.action for a in actions] == [
            ActionType.FILL,
            ActionType.FILL,
            ActionType.CLICK,
        ]
        _, user_prompt = _extract_prompts_from_request(provider_name, captured["body"])
        assert "between 1 and 3 consecutive actions" in user_prompt

    @pytest.mark.parametrize("provider_name", ALL_PROVIDERS)
    def test_decide_actions_records_last_and_total_token_usage_and_cost(
        self,
        provider_name: ProviderName,
        sample_snapshot: PageSnapshot,
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json=_build_provider_response(provider_name, actions=_sample_three_actions()),
            )

        provider = _make_provider(provider_name, handler)
        assert provider.last_token_usage is None
        assert provider.total_token_usage.total_tokens == 0

        # Call decide_actions twice to verify both last_token_usage and cumulative total_token_usage
        provider.decide_actions(goal="Batch 1", snapshot=sample_snapshot, history=[])
        first_last = provider.last_token_usage
        assert first_last is not None

        provider.decide_actions(goal="Batch 2", snapshot=sample_snapshot, history=[])
        second_last = provider.last_token_usage
        assert second_last is not None
        total = provider.total_token_usage

        if provider_name == ProviderName.OPENAI:
            expected_cost = estimate_cost_usd("gpt-4o-mini", 1200, 250)
            assert first_last.prompt_tokens == 1200
            assert first_last.completion_tokens == 250
            assert first_last.total_tokens == 1450
            assert first_last.cost_usd == pytest.approx(expected_cost)
            assert first_last.provider == "openai"
            assert first_last.model == "gpt-4o-mini"

            assert total.prompt_tokens == 2400
            assert total.completion_tokens == 500
            assert total.total_tokens == 2900
            assert total.cost_usd == pytest.approx(expected_cost * 2)

        elif provider_name == ProviderName.GEMINI:
            expected_cost = estimate_cost_usd("gemini-2.5-flash", 1000, 200)
            assert first_last.prompt_tokens == 1000
            assert first_last.completion_tokens == 200
            assert first_last.total_tokens == 1200
            assert first_last.cost_usd == pytest.approx(expected_cost)
            assert first_last.provider == "gemini"
            assert first_last.model == "gemini-2.5-flash"

            assert total.prompt_tokens == 2000
            assert total.completion_tokens == 400
            assert total.total_tokens == 2400
            assert total.cost_usd == pytest.approx(expected_cost * 2)

        elif provider_name == ProviderName.ANTHROPIC:
            expected_cost = estimate_cost_usd(
                "claude-3-5-sonnet-latest",
                1000,
                200,
                cache_creation_tokens=400,
                cache_read_tokens=800,
            )
            assert first_last.prompt_tokens == 1000
            assert first_last.completion_tokens == 200
            assert first_last.cache_creation_tokens == 400
            assert first_last.cache_read_tokens == 800
            assert first_last.total_tokens == 2400
            assert first_last.cost_usd == pytest.approx(expected_cost)
            assert first_last.provider == "anthropic"
            assert first_last.model == "claude-3-5-sonnet-latest"

            assert total.prompt_tokens == 2000
            assert total.completion_tokens == 400
            assert total.cache_creation_tokens == 800
            assert total.cache_read_tokens == 1600
            assert total.total_tokens == 4800
            assert total.cost_usd == pytest.approx(expected_cost * 2)


# ---------------------------------------------------------------------------
# 2. Vision JPEG compression modes (`"auto"`, `True`, `False`) across providers
# ---------------------------------------------------------------------------


class TestMultiProviderVisionCompression:
    @pytest.mark.parametrize("provider_name", ALL_PROVIDERS)
    @pytest.mark.parametrize(
        ("mode", "expected_media_type"),
        [
            ("auto", "image/png"),
            (True, "image/jpeg"),
            (False, "image/png"),
        ],
    )
    def test_small_synthetic_png_compression_modes(
        self,
        provider_name: ProviderName,
        mode: bool | Literal["auto"],
        expected_media_type: str,
    ) -> None:
        small_b64 = _make_small_png_b64(64, 64)
        snapshot = _make_snapshot_with_b64(small_b64, width=64, height=64)
        captured_bodies: list[dict[str, Any]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            captured_bodies.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(
                200,
                json=_build_provider_response(provider_name, actions=_sample_three_actions()),
            )

        provider = _make_provider(provider_name, handler, compress_vision_jpeg=mode)
        provider.decide_actions(goal="Log in", snapshot=snapshot, history=[])

        media_type, sent_b64 = _extract_image_from_request(provider_name, captured_bodies[0])
        assert media_type == expected_media_type
        if expected_media_type == "image/jpeg":
            assert sent_b64.startswith("/9j/")
        else:
            assert sent_b64 == small_b64

    @pytest.mark.parametrize("provider_name", ALL_PROVIDERS)
    @pytest.mark.parametrize("method_name", ["decide_action", "decide_actions", "extract"])
    def test_large_realistic_png_auto_compresses_to_smaller_jpeg_across_all_methods(
        self,
        provider_name: ProviderName,
        method_name: str,
    ) -> None:
        large_b64 = _make_large_realistic_png_b64(1280, 720)
        original_bytes = base64.b64decode(large_b64)
        snapshot = _make_snapshot_with_b64(large_b64, width=1280, height=720)
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["body"] = json.loads(request.content.decode("utf-8"))
            if method_name == "decide_action":
                resp = _build_provider_response(
                    provider_name,
                    single_action={"action": "click", "mark_id": 3, "reason": "Login"},
                )
            elif method_name == "decide_actions":
                resp = _build_provider_response(provider_name, actions=_sample_three_actions())
            else:
                resp = _build_provider_response(provider_name, extract_obj={"ok": True})
            return httpx.Response(200, json=resp)

        provider = _make_provider(provider_name, handler, compress_vision_jpeg="auto")
        if method_name == "decide_action":
            provider.decide_action(goal="Login", snapshot=snapshot, history=[])
        elif method_name == "decide_actions":
            provider.decide_actions(goal="Login", snapshot=snapshot, history=[])
        else:
            provider.extract(
                prompt="Check status",
                json_schema={"type": "object", "properties": {"ok": {"type": "boolean"}}},
                snapshot=snapshot,
            )

        media_type, sent_b64 = _extract_image_from_request(provider_name, captured["body"])
        assert media_type == "image/jpeg"
        assert sent_b64.startswith("/9j/")
        compressed_bytes = base64.b64decode(sent_b64)
        assert len(compressed_bytes) < len(original_bytes)
        pil_img = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
        with pil_img.open(io.BytesIO(compressed_bytes)) as img:
            assert img.format == "JPEG"
            assert img.width <= 960

    @pytest.mark.parametrize("provider_name", ALL_PROVIDERS)
    @pytest.mark.parametrize("method_name", ["decide_action", "decide_actions", "extract"])
    def test_large_realistic_png_stays_png_when_compression_disabled(
        self,
        provider_name: ProviderName,
        method_name: str,
    ) -> None:
        large_b64 = _make_large_realistic_png_b64(1280, 720)
        snapshot = _make_snapshot_with_b64(large_b64, width=1280, height=720)
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["body"] = json.loads(request.content.decode("utf-8"))
            if method_name == "decide_action":
                resp = _build_provider_response(
                    provider_name,
                    single_action={"action": "click", "mark_id": 3, "reason": "Login"},
                )
            elif method_name == "decide_actions":
                resp = _build_provider_response(provider_name, actions=_sample_three_actions())
            else:
                resp = _build_provider_response(provider_name, extract_obj={"ok": True})
            return httpx.Response(200, json=resp)

        provider = _make_provider(provider_name, handler, compress_vision_jpeg=False)
        if method_name == "decide_action":
            provider.decide_action(goal="Login", snapshot=snapshot, history=[])
        elif method_name == "decide_actions":
            provider.decide_actions(goal="Login", snapshot=snapshot, history=[])
        else:
            provider.extract(
                prompt="Check status",
                json_schema={"type": "object", "properties": {"ok": {"type": "boolean"}}},
                snapshot=snapshot,
            )

        media_type, sent_b64 = _extract_image_from_request(provider_name, captured["body"])
        assert media_type == "image/png"
        assert sent_b64 == large_b64


# ---------------------------------------------------------------------------
# 3. API key redaction on HTTP errors (401 / 500) during `decide_actions`
# ---------------------------------------------------------------------------


class TestMultiProviderBatchSecretRedaction:
    @pytest.mark.parametrize("provider_name", ALL_PROVIDERS)
    @pytest.mark.parametrize("status_code", [401, 500])
    def test_http_error_during_decide_actions_never_leaks_api_key(
        self,
        provider_name: ProviderName,
        status_code: int,
        sample_snapshot: PageSnapshot,
    ) -> None:
        secret = f"rw-ultra-secret-{provider_name.value}-{status_code}-DO-NOT-LEAK"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                status_code,
                json={"error": {"message": f"Auth/server failure for key {secret}"}},
            )

        provider = _make_provider(provider_name, handler, api_key=secret)

        with pytest.raises(ProviderError) as exc_info:
            provider.decide_actions(goal="Sign in", snapshot=sample_snapshot, history=[])

        err_text = str(exc_info.value)
        assert exc_info.value.status_code == status_code
        assert exc_info.value.provider == provider_name.value
        assert secret not in err_text
        assert "[REDACTED]" in err_text
