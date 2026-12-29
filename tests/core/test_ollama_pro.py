"""Offline unit tests for Ollama First-Class Local LLM Pro parity.

Covers:
- Grammar-constrained JSON Schema `format` payloads for `decide_action`,
  `decide_actions`, and `extract` (with top-level `$defs` preservation)
- Automatic single-retry HTTP 400 fallback to `format: "json"` for older Ollama servers
- `options.num_ctx` (default 8192, custom, and omitted when `None`)
- Top-level `keep_alive` (configured vs omitted when `None`)
- Form action batching (`decide_actions`) parsing `[fill, fill, click]`
- Auto-JPEG vision compression (>16 KB PNG -> JPEG `/9j/`, <16 KB PNG -> PNG `iVBOR`)
"""

from __future__ import annotations

import io
import json
import random
from typing import Any

import httpx
import pytest

from reinwright.core.providers.ollama import OllamaProvider
from reinwright.exceptions import ProviderError
from reinwright.protocols import LLMProvider, TokenAwareProvider
from reinwright.types import (
    ActionType,
    AgentAction,
    PageSnapshot,
    ProviderConfig,
    ProviderName,
)
from tests.conftest import default_element_marks, make_png_bytes


def _make_large_noisy_png(width: int = 1200, height: int = 800) -> bytes:
    """Create a deterministic noisy RGB PNG guaranteed to exceed 16 KB."""
    pil_img = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
    rng = random.Random(42)
    raw_pixels = rng.randbytes(width * height * 3)
    image = pil_img.frombytes("RGB", (width, height), raw_pixels)
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    data = buf.getvalue()
    assert len(data) > 16_384
    return data


def _make_snapshot_with_png(png_bytes: bytes) -> PageSnapshot:
    encoded = PageSnapshot.encode_png(png_bytes)
    return PageSnapshot(
        url="https://app.example.com/login",
        title="Example Login",
        viewport_width=1280,
        viewport_height=800,
        marks=default_element_marks(),
        text_excerpt="Sign in to your account",
        screenshot_b64=encoded,
        annotated_screenshot_b64=encoded,
    )


def _ollama_ok_response(
    content: str | dict[str, Any],
    *,
    prompt_eval_count: int = 250,
    eval_count: int = 40,
) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "model": "llama3.2-vision",
            "prompt_eval_count": prompt_eval_count,
            "eval_count": eval_count,
            "message": {
                "role": "assistant",
                "content": content,
            },
        },
    )


class TestOllamaStructuredOutputsAndOptions:
    def test_decide_action_sends_schema_default_num_ctx_and_omits_keep_alive(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return _ollama_ok_response(
                json.dumps({"action": "click", "mark_id": 3, "reason": "Click Login"})
            )

        provider = OllamaProvider(
            ProviderConfig(provider=ProviderName.OLLAMA),
            transport=httpx.MockTransport(handler),
        )
        assert isinstance(provider, LLMProvider)
        assert isinstance(provider, TokenAwareProvider)

        action = provider.decide_action(goal="Log in", snapshot=sample_snapshot, history=[])

        assert action.action == ActionType.CLICK
        assert action.mark_id == 3
        assert captured["url"] == "http://localhost:11434/api/chat"
        assert captured["body"]["stream"] is False
        assert captured["body"]["format"] == AgentAction.model_json_schema()
        assert isinstance(captured["body"]["format"], dict)
        assert captured["body"]["options"]["num_ctx"] == 8192
        assert "keep_alive" not in captured["body"]
        assert provider.last_token_usage is not None
        assert provider.last_token_usage.cost_usd == 0.0

    def test_custom_num_ctx_and_keep_alive_and_none_omission(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        bodies: list[dict[str, Any]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            bodies.append(json.loads(request.content.decode("utf-8")))
            return _ollama_ok_response(json.dumps({"action": "done", "reason": "Finished"}))

        custom_provider = OllamaProvider(
            ProviderConfig(
                provider=ProviderName.OLLAMA,
                ollama_num_ctx=16384,
                ollama_keep_alive="15m",
            ),
            transport=httpx.MockTransport(handler),
        )
        custom_provider.decide_action(goal="Check", snapshot=sample_snapshot, history=[])
        assert bodies[0]["options"]["num_ctx"] == 16384
        assert bodies[0]["keep_alive"] == "15m"

        no_ctx_provider = OllamaProvider(
            ProviderConfig(
                provider=ProviderName.OLLAMA,
                ollama_num_ctx=None,
                ollama_keep_alive=None,
            ),
            transport=httpx.MockTransport(handler),
        )
        no_ctx_provider.decide_action(goal="Check", snapshot=sample_snapshot, history=[])
        assert "num_ctx" not in bodies[1]["options"]
        assert "keep_alive" not in bodies[1]

    def test_fallback_to_format_json_on_http_400_for_older_ollama(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        requests_seen: list[dict[str, Any]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            requests_seen.append(body)
            if isinstance(body.get("format"), dict):
                return httpx.Response(400, json={"error": "invalid format parameter"})
            return _ollama_ok_response(
                json.dumps({"action": "click", "mark_id": 3, "reason": "Fallback succeeded"})
            )

        provider = OllamaProvider(
            ProviderConfig(
                provider=ProviderName.OLLAMA,
                ollama_num_ctx=16384,
                ollama_keep_alive="5m",
            ),
            transport=httpx.MockTransport(handler),
        )

        action = provider.decide_action(goal="Login", snapshot=sample_snapshot, history=[])

        assert action.action == ActionType.CLICK
        assert action.mark_id == 3
        assert len(requests_seen) == 2
        assert isinstance(requests_seen[0]["format"], dict)
        assert requests_seen[1]["format"] == "json"
        assert requests_seen[1]["options"]["num_ctx"] == 16384
        assert requests_seen[1]["keep_alive"] == "5m"

    def test_no_retry_on_non_400_or_already_json_format(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        calls_500 = 0
        formats_500: list[Any] = []

        def handler_500(request: httpx.Request) -> httpx.Response:
            nonlocal calls_500
            calls_500 += 1
            body = json.loads(request.content.decode("utf-8"))
            formats_500.append(body.get("format"))
            return httpx.Response(500, json={"error": "internal error"})

        provider_500 = OllamaProvider(
            ProviderConfig(provider=ProviderName.OLLAMA),
            transport=httpx.MockTransport(handler_500),
            max_retries=0,
        )
        with pytest.raises(ProviderError) as exc_500:
            provider_500.decide_action(goal="Login", snapshot=sample_snapshot, history=[])
        assert exc_500.value.status_code == 500
        assert exc_500.value.retryable is True
        assert calls_500 == 1
        assert all(isinstance(fmt, dict) for fmt in formats_500)

        calls_400_twice = 0

        def handler_always_400(request: httpx.Request) -> httpx.Response:
            nonlocal calls_400_twice
            calls_400_twice += 1
            return httpx.Response(400, json={"error": "bad request"})

        provider_400 = OllamaProvider(
            ProviderConfig(provider=ProviderName.OLLAMA),
            transport=httpx.MockTransport(handler_always_400),
        )
        with pytest.raises(ProviderError) as exc_400:
            provider_400.decide_action(goal="Login", snapshot=sample_snapshot, history=[])
        assert exc_400.value.status_code == 400
        assert calls_400_twice == 2

        calls_json_400 = 0

        def handler_json_400(request: httpx.Request) -> httpx.Response:
            nonlocal calls_json_400
            calls_json_400 += 1
            return httpx.Response(400, json={"error": "bad request"})

        provider_json = OllamaProvider(
            ProviderConfig(provider=ProviderName.OLLAMA),
            transport=httpx.MockTransport(handler_json_400),
        )
        with pytest.raises(ProviderError) as exc_json:
            provider_json._chat_json(
                system_prompt="sys",
                user_prompt="usr",
                screenshot_b64=None,
                format_schema="json",
            )
        assert exc_json.value.status_code == 400
        assert calls_json_400 == 1


class TestOllamaBatchActionsAndExtract:
    def test_decide_actions_sends_valid_batch_schema_and_parses_three_actions(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return _ollama_ok_response(
                json.dumps(
                    {
                        "actions": [
                            {
                                "action": "fill",
                                "mark_id": 1,
                                "text": "alice",
                                "reason": "Fill username",
                            },
                            {
                                "action": "fill",
                                "mark_id": 2,
                                "text": "s3cr3t",
                                "reason": "Fill password",
                            },
                            {
                                "action": "click",
                                "mark_id": 3,
                                "reason": "Click Login button",
                            },
                        ]
                    }
                )
            )

        provider = OllamaProvider(
            ProviderConfig(provider=ProviderName.OLLAMA),
            transport=httpx.MockTransport(handler),
        )
        actions = provider.decide_actions(
            goal="Sign in as alice",
            snapshot=sample_snapshot,
            history=[],
            max_actions=3,
        )

        assert [a.action for a in actions] == [
            ActionType.FILL,
            ActionType.FILL,
            ActionType.CLICK,
        ]
        assert actions[0].mark_id == 1
        assert actions[0].text == "alice"
        assert actions[1].mark_id == 2
        assert actions[1].text == "s3cr3t"
        assert actions[2].mark_id == 3

        fmt = captured["body"]["format"]
        assert isinstance(fmt, dict)
        assert fmt["type"] == "object"
        assert fmt["required"] == ["actions"]
        actions_prop = fmt["properties"]["actions"]
        assert actions_prop["type"] == "array"
        assert actions_prop["minItems"] == 1
        assert actions_prop["maxItems"] == 3
        assert "$defs" in fmt
        assert "ActionType" in fmt["$defs"]
        assert "$defs" not in actions_prop["items"]
        assert actions_prop["items"]["properties"]["action"] == {"$ref": "#/$defs/ActionType"}

    def test_extract_passes_caller_json_schema_in_format(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        captured: dict[str, Any] = {}
        caller_schema: dict[str, Any] = {
            "type": "object",
            "properties": {
                "subtotal": {"type": "number"},
                "item_count": {"type": "integer"},
            },
            "required": ["subtotal", "item_count"],
        }

        def handler(request: httpx.Request) -> httpx.Response:
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return _ollama_ok_response(json.dumps({"subtotal": 49.5, "item_count": 2}))

        provider = OllamaProvider(
            ProviderConfig(provider=ProviderName.OLLAMA),
            transport=httpx.MockTransport(handler),
        )
        result = provider.extract(
            prompt="Extract cart subtotal and item count",
            json_schema=caller_schema,
            snapshot=sample_snapshot,
        )

        assert result == {"subtotal": 49.5, "item_count": 2}
        assert captured["body"]["format"] == caller_schema
        assert captured["body"]["options"]["num_ctx"] == 8192

    def test_extract_respects_include_screenshot_false(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return _ollama_ok_response(json.dumps({"ok": True}))

        provider = OllamaProvider(
            ProviderConfig(provider=ProviderName.OLLAMA),
            transport=httpx.MockTransport(handler),
        )
        result = provider.extract(
            prompt="Check ok",
            json_schema={"type": "object", "properties": {"ok": {"type": "boolean"}}},
            snapshot=sample_snapshot,
            include_screenshot=False,
        )
        assert result == {"ok": True}
        assert "images" not in captured["body"]["messages"][1]


class TestOllamaAutoJpegVisionCompression:
    def test_large_png_compressed_to_jpeg_in_all_methods(self) -> None:
        large_png = _make_large_noisy_png(1200, 800)
        snapshot = _make_snapshot_with_png(large_png)
        sent_images: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            sent_images.append(body["messages"][1]["images"][0])
            if "actions" in body["format"].get("properties", {}):
                content = json.dumps(
                    {"actions": [{"action": "click", "mark_id": 3, "reason": "Click"}]}
                )
            elif "price" in body["format"].get("properties", {}):
                content = json.dumps({"price": 19.99})
            else:
                content = json.dumps({"action": "click", "mark_id": 3, "reason": "Click"})
            return _ollama_ok_response(content)

        provider = OllamaProvider(
            ProviderConfig(provider=ProviderName.OLLAMA, compress_vision_jpeg="auto"),
            transport=httpx.MockTransport(handler),
        )

        provider.decide_action(goal="Click", snapshot=snapshot, history=[])
        provider.decide_actions(goal="Click", snapshot=snapshot, history=[], max_actions=2)
        provider.extract(
            prompt="Read price",
            json_schema={"type": "object", "properties": {"price": {"type": "number"}}},
            snapshot=snapshot,
        )

        assert len(sent_images) == 3
        for img_b64 in sent_images:
            assert img_b64.startswith("/9j/"), "Expected large PNG (>16 KB) to compress to JPEG"

    def test_tiny_png_stays_png_under_auto_compression(self) -> None:
        tiny_png = make_png_bytes(16, 16, color=(120, 140, 160))
        assert len(tiny_png) < 16_384
        snapshot = _make_snapshot_with_png(tiny_png)
        sent_images: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            sent_images.append(body["messages"][1]["images"][0])
            if "actions" in body["format"].get("properties", {}):
                content = json.dumps(
                    {"actions": [{"action": "done", "reason": "Done"}]}
                )
            elif "flag" in body["format"].get("properties", {}):
                content = json.dumps({"flag": True})
            else:
                content = json.dumps({"action": "done", "reason": "Done"})
            return _ollama_ok_response(content)

        provider = OllamaProvider(
            ProviderConfig(provider=ProviderName.OLLAMA, compress_vision_jpeg="auto"),
            transport=httpx.MockTransport(handler),
        )

        provider.decide_action(goal="Done", snapshot=snapshot, history=[])
        provider.decide_actions(goal="Done", snapshot=snapshot, history=[], max_actions=2)
        provider.extract(
            prompt="Read flag",
            json_schema={"type": "object", "properties": {"flag": {"type": "boolean"}}},
            snapshot=snapshot,
        )

        assert len(sent_images) == 3
        for img_b64 in sent_images:
            assert img_b64.startswith("iVBOR"), "Expected tiny PNG (<16 KB) to remain PNG"
