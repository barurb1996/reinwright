"""Deterministic offline regression tests for Reinwright v1.0.0 (`RW-01`..`RW-10`).

Every test in this module runs 100% deterministically with zero external LLM
calls, using `httpx.MockTransport`, `MockProvider`, local `http.server` /
Playwright Chromium, `FakeBrowserDriver`, and `pytester`.
"""

from __future__ import annotations

import base64
import http.server
import io
import json
import logging
import random
import threading
import xml.etree.ElementTree as ET
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import BaseModel

from reinwright.core.agent import AIDriver
from reinwright.core.driver import PlaywrightDriver
from reinwright.core.grounding import encode_compressed_screenshot, format_marks_for_prompt
from reinwright.core.providers import (
    AnthropicProvider,
    MockProvider,
    estimate_cost_usd,
)
from reinwright.core.providers import base as providers_base
from reinwright.core.providers.base import (
    ACTION_SYSTEM_PROMPT,
    build_action_user_prompt,
    parse_agent_action,
    parse_json_payload,
)
from reinwright.core.replay_cache import ReplayCacheStore
from reinwright.exceptions import (
    ActionExecutionError,
    ProviderError,
    ReplayCacheError,
    SensorValidationError,
    ZeroTrustViolationError,
)
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.cli import main as cli_main
from reinwright.reporter.html_report import generate_html_report, render_html_report
from reinwright.reporter.junit import render_junit_xml
from reinwright.reporter.scripts import REPORT_JS
from reinwright.reporter.sections import _build_invariant_rows
from reinwright.reporter.summary import format_terminal_summary, load_evidence
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AgentConfig,
    BoundingBox,
    CacheMode,
    ElementMark,
    NetworkRecord,
    PageSnapshot,
    ProviderConfig,
    ProviderName,
    StepRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
)
from tests.conftest import (
    FakeBrowserDriver,
    make_png_bytes,
    skip_or_fail_if_browser_required,
)

pytest_plugins = ["pytester"]


@contextmanager
def _local_html_server(html_body: str) -> Iterator[str]:
    """Serve a single deterministic HTML document on 127.0.0.1 with an ephemeral port."""
    payload = html_body.encode("utf-8")

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}/index.html"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _launch_playwright_or_skip(**kwargs: Any) -> PlaywrightDriver:
    """Launch real Playwright Chromium or skip cleanly when browser binaries are absent."""
    try:
        return PlaywrightDriver.launch(**kwargs)
    except Exception as exc:
        msg = str(exc)
        if "Executable doesn't exist" in msg or "playwright install" in msg:
            skip_or_fail_if_browser_required(
                f"Playwright Chromium binary is not installed in this environment: {exc}"
            )
        raise


def _make_non_uniform_png(width: int = 1280, height: int = 720) -> bytes:
    """Create a deterministic non-uniform PNG that compresses realistically in JPEG vs PNG."""
    pil_img = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
    pil_draw = pytest.importorskip(
        "PIL.ImageDraw", reason="optional pillow dependency not installed"
    )
    rng = random.Random(42)
    img = pil_img.new("RGB", (width, height))
    px = img.load()
    assert px is not None
    for y in range(height):
        for x in range(width):
            px[x, y] = (
                (x * 3 + rng.randint(0, 40)) % 256,
                (y * 5 + rng.randint(0, 40)) % 256,
                ((x + y) * 2 + rng.randint(0, 40)) % 256,
            )
    draw = pil_draw.Draw(img)
    for idx in range(12):
        x0 = (idx * 97) % (width - 120)
        y0 = (idx * 53) % (height - 80)
        draw.rectangle([x0, y0, x0 + 110, y0 + 70], fill=(20 + idx * 15, 80, 200), outline=(255, 255, 255))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


# ---------------------------------------------------------------------------
# RW-01: Anthropic native tools, robust JSON parsing, token accounting & retries
# ---------------------------------------------------------------------------


class TestRW01AnthropicToolsParsingAndRetries:
    def test_anthropic_sends_tools_and_tool_choice_across_all_methods(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        captured_bodies: list[dict[str, Any]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            captured_bodies.append(body)
            tool_name = body["tools"][0]["name"]
            if tool_name == "reinwright_action":
                tool_input: dict[str, Any] = {
                    "action": "click",
                    "mark_id": 3,
                    "reason": "Click Login",
                }
            elif tool_name == "reinwright_actions":
                tool_input = {
                    "actions": [
                        {"action": "fill", "mark_id": 1, "text": "alice", "reason": "Username"},
                        {"action": "click", "mark_id": 3, "reason": "Submit"},
                    ]
                }
            else:
                schema_props = body["tools"][0]["input_schema"].get("properties", {})
                if "value" in schema_props:
                    tool_input = {"value": ["alpha", "beta"]}
                else:
                    tool_input = {"total": 42}
            return httpx.Response(
                200,
                json={
                    "id": "msg_rw01",
                    "usage": {"input_tokens": 120, "output_tokens": 30},
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_01",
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
                api_key="sk-ant-test-rw01",
            ),
            transport=httpx.MockTransport(handler),
        )

        # 1. decide_action
        action = provider.decide_action(goal="Login", snapshot=sample_snapshot, history=[])
        assert action.action == ActionType.CLICK
        assert action.mark_id == 3
        action_req = captured_bodies[0]
        assert action_req["tool_choice"] == {"type": "tool", "name": "reinwright_action"}
        assert action_req["tools"][0]["name"] == "reinwright_action"
        action_schema = action_req["tools"][0]["input_schema"]
        action_schema_str = json.dumps(action_schema)
        assert "$defs" not in action_schema_str
        assert "$ref" not in action_schema_str
        amount_desc = action_schema["properties"]["amount"]["description"]
        assert "pixels" in amount_desc.lower()
        assert "400" in amount_desc
        assert "600" in amount_desc

        # 2. decide_actions
        actions = provider.decide_actions(
            goal="Login", snapshot=sample_snapshot, history=[], max_actions=3
        )
        assert [a.action for a in actions] == [ActionType.FILL, ActionType.CLICK]
        batch_req = captured_bodies[1]
        assert batch_req["tool_choice"] == {"type": "tool", "name": "reinwright_actions"}
        assert batch_req["tools"][0]["name"] == "reinwright_actions"

        # 3. extract with non-object schema (array + $defs) -> wraps & unwraps ["value"]
        non_obj_schema = {
            "type": "array",
            "items": {"$ref": "#/$defs/Tag"},
            "$defs": {"Tag": {"type": "string"}},
        }
        extracted_list = provider.extract(
            prompt="List tags",
            json_schema=non_obj_schema,
            snapshot=sample_snapshot,
        )
        assert extracted_list == ["alpha", "beta"]
        ext_wrapped_req = captured_bodies[2]
        assert ext_wrapped_req["tool_choice"] == {"type": "tool", "name": "reinwright_extract"}
        wrapped_schema = ext_wrapped_req["tools"][0]["input_schema"]
        assert wrapped_schema["type"] == "object"
        assert wrapped_schema["required"] == ["value"]
        assert "value" in wrapped_schema["properties"]
        assert "$defs" in wrapped_schema

        # 4. extract with object schema -> passes directly
        extracted_obj = provider.extract(
            prompt="Get total",
            json_schema={"type": "object", "properties": {"total": {"type": "integer"}}},
            snapshot=sample_snapshot,
        )
        assert extracted_obj == {"total": 42}

    def test_parse_json_payload_and_parse_agent_action_edge_cases(self) -> None:
        prose_fenced = (
            "I will click the button now.\n"
            "```json\n"
            '{"action": "click", "mark_id": 3, "reason": "Proceed"}\n'
            "```\n"
            "Let me know if you need anything else!"
        )
        assert parse_json_payload(prose_fenced, provider="anthropic") == {
            "action": "click",
            "mark_id": 3,
            "reason": "Proceed",
        }

        xml_and_braces = (
            "<function_calls>\n"
            '{"action": "fill", "mark_id": 1, "text": "val with } brace", "reason": "Fill"}\n'
            "</function_calls>\n"
            "Trailing prose with {unmatched brace} and [extra]."
        )
        parsed = parse_json_payload(xml_and_braces, provider="anthropic")
        assert parsed["action"] == "fill"
        assert parsed["text"] == "val with } brace"

        wrapped_list = parse_agent_action(
            '[{"name": "reinwright_action", "arguments": {"action": "done", "reason": "ok"}}]',
            provider="anthropic",
        )
        assert wrapped_list.action == ActionType.DONE
        assert wrapped_list.reason == "ok"

        wrapped_dict = parse_agent_action(
            {"arguments": {"action": "click", "mark_id": 2, "reason": "go"}},
            provider="anthropic",
        )
        assert wrapped_dict.action == ActionType.CLICK
        assert wrapped_dict.mark_id == 2

    def test_aidriver_emits_token_usage_on_provider_error_without_double_emit(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        class _FailAfterUsageProvider:
            name = "fake_usage_fail"

            def __init__(self) -> None:
                self.last_token_usage: TokenUsage | None = None
                self.total_token_usage = TokenUsage(provider="fake", model="m1")

            def _record(self, pt: int, ct: int, cost: float) -> None:
                u = TokenUsage(
                    prompt_tokens=pt,
                    completion_tokens=ct,
                    total_tokens=pt + ct,
                    cost_usd=cost,
                    model="m1",
                    provider="fake",
                )
                self.last_token_usage = u
                self.total_token_usage = TokenUsage(
                    prompt_tokens=self.total_token_usage.prompt_tokens + pt,
                    completion_tokens=self.total_token_usage.completion_tokens + ct,
                    total_tokens=self.total_token_usage.total_tokens + pt + ct,
                    cost_usd=self.total_token_usage.cost_usd + cost,
                    model="m1",
                    provider="fake",
                )

            def decide_action(
                self,
                *,
                goal: str,
                snapshot: PageSnapshot,
                history: Sequence[StepRecord],
                context: str | None = None,
            ) -> AgentAction:
                self._record(100, 25, 0.002)
                raise ProviderError("non-retryable parse failure", provider="fake", retryable=False)

            def extract(
                self,
                *,
                prompt: str,
                json_schema: dict[str, Any],
                snapshot: PageSnapshot,
                include_screenshot: bool = True,
            ) -> Any:
                self._record(80, 20, 0.0015)
                raise ProviderError("non-retryable extract failure", provider="fake", retryable=False)

        harness = AssertionHarness(fake_driver, test_name="rw01_finally")
        ai = AIDriver(
            fake_driver,
            _FailAfterUsageProvider(),
            config=AgentConfig(max_parse_retries=1, step_delay_ms=0),
            hooks=[harness],
        )

        with pytest.raises(ProviderError, match="non-retryable parse failure"):
            ai.achieve("Click login")
        assert len(harness._token_usages) == 1
        assert harness.token_usage is not None
        assert harness.token_usage.total_tokens == 125
        assert harness.token_usage.cost_usd == pytest.approx(0.002)

        with pytest.raises(ProviderError, match="non-retryable extract failure"):
            ai.read("Read title", str)
        assert len(harness._token_usages) == 2
        assert harness.token_usage.total_tokens == 225
        assert harness.token_usage.cost_usd == pytest.approx(0.0035)

    def test_aidriver_retries_retryable_provider_error_and_never_retries_sensor_validation(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        class _FlakyParseProvider:
            name = "flaky"

            def __init__(self) -> None:
                self.action_attempts = 0
                self.extract_attempts = 0
                self.extract_prompts: list[str] = []
                self.action_contexts: list[str | None] = []
                self.last_token_usage: TokenUsage | None = None
                self.total_token_usage = TokenUsage(provider="flaky", model="m1")

            def _record(self, pt: int, ct: int, cost: float) -> None:
                u = TokenUsage(
                    prompt_tokens=pt,
                    completion_tokens=ct,
                    total_tokens=pt + ct,
                    cost_usd=cost,
                    model="m1",
                    provider="flaky",
                )
                self.last_token_usage = u
                self.total_token_usage = TokenUsage(
                    prompt_tokens=self.total_token_usage.prompt_tokens + pt,
                    completion_tokens=self.total_token_usage.completion_tokens + ct,
                    total_tokens=self.total_token_usage.total_tokens + pt + ct,
                    cost_usd=self.total_token_usage.cost_usd + cost,
                    model="m1",
                    provider="flaky",
                )

            def decide_action(
                self,
                *,
                goal: str,
                snapshot: PageSnapshot,
                history: Sequence[StepRecord],
                context: str | None = None,
            ) -> AgentAction:
                self.action_attempts += 1
                self.action_contexts.append(context)
                if self.action_attempts == 1:
                    self._record(50, 10, 0.001)
                    raise ProviderError("bad json", provider="flaky", retryable=True, status_code=None)
                self._record(60, 15, 0.002)
                return AgentAction(action=ActionType.DONE, reason="Recovered on retry")

            def extract(
                self,
                *,
                prompt: str,
                json_schema: dict[str, Any],
                snapshot: PageSnapshot,
                include_screenshot: bool = True,
            ) -> Any:
                self.extract_attempts += 1
                self.extract_prompts.append(prompt)
                if self.extract_attempts == 1:
                    self._record(40, 10, 0.001)
                    raise ProviderError("xml prose", provider="flaky", retryable=True, status_code=None)
                self._record(45, 12, 0.0015)
                return {"value": 7}

        provider = _FlakyParseProvider()
        harness = AssertionHarness(fake_driver, test_name="rw01_retry")
        ai = AIDriver(
            fake_driver,
            provider,
            config=AgentConfig(max_parse_retries=1, step_delay_ms=0),
            hooks=[harness],
        )

        goal_res = ai.achieve("Finish immediately")
        assert goal_res.completed is True
        assert provider.action_attempts == 2
        assert "FORMAT ERROR ON PREVIOUS ATTEMPT" in (provider.action_contexts[1] or "")
        assert goal_res.token_usage is not None
        assert goal_res.token_usage.total_tokens == 135
        assert goal_res.token_usage.cost_usd == pytest.approx(0.003)

        val = ai.read("Extract count", int)
        assert val == 7
        assert provider.extract_attempts == 2
        assert "FORMAT ERROR ON PREVIOUS ATTEMPT" in provider.extract_prompts[1]
        assert harness.extractions[-1].token_usage is not None
        assert harness.extractions[-1].token_usage.total_tokens == 107

        # SensorValidationError must NOT trigger a retry in ai.read()
        bad_schema_provider = MockProvider(extractions=[{"value": "not-an-integer"}])
        ai_no_retry = AIDriver(
            fake_driver,
            bad_schema_provider,
            config=AgentConfig(max_parse_retries=2, step_delay_ms=0),
        )
        with pytest.raises(SensorValidationError):
            ai_no_retry.read("Extract integer", int)
        assert len(bad_schema_provider.extract_calls) == 1


# ---------------------------------------------------------------------------
# RW-02: PlaywrightDriver.goto() default wait_until="load" + 1-arg compat
# ---------------------------------------------------------------------------


class TestRW02PlaywrightGotoLoadWait:
    def test_playwright_driver_goto_defaults_to_load_and_honors_override(self) -> None:
        goto_calls: list[tuple[str, dict[str, Any]]] = []

        class _MockPage:
            def goto(self, url: str, **kwargs: Any) -> None:
                goto_calls.append((url, kwargs))

        driver = PlaywrightDriver(_MockPage(), action_timeout_ms=7500)
        driver.goto("https://example.com/a")
        driver.goto("https://example.com/b", wait_until="domcontentloaded")

        assert goto_calls == [
            ("https://example.com/a", {"wait_until": "load", "timeout": 7500}),
            ("https://example.com/b", {"wait_until": "domcontentloaded", "timeout": 7500}),
        ]

    @pytest.mark.browser
    def test_real_playwright_catches_body_onload_error_without_workaround(self) -> None:
        html = """<!doctype html>
<html>
<head><title>Onload Error Test</title></head>
<body onload="throw new Error('boom')">
  <h1>Loaded</h1>
</body>
</html>"""
        with _local_html_server(html) as url:
            driver = _launch_playwright_or_skip(headless=True)
            try:
                harness = AssertionHarness(driver, test_name="rw02_onload")
                harness.invariants(no_page_errors=True)
                ai = AIDriver(driver, MockProvider(), hooks=[harness])

                ai.goto(url)

                assert any("boom" in err for err in harness.page_errors)
                with pytest.raises(ZeroTrustViolationError, match="no_page_errors"):
                    harness.verify()
            finally:
                driver.close()

    def test_aidriver_goto_preserves_1_arg_fake_driver_compatibility(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        ai = AIDriver(fake_driver, MockProvider())
        ai.goto("https://app.example.com/one-arg")
        ai.goto("https://app.example.com/explicit-fallback", wait_until="domcontentloaded")

        assert fake_driver.visited_urls[-2:] == [
            "https://app.example.com/one-arg",
            "https://app.example.com/explicit-fallback",
        ]


# ---------------------------------------------------------------------------
# RW-03: AIDriver.read() Replay Cache Support (Live-DOM Recipe)
# ---------------------------------------------------------------------------


class _CartTotals(BaseModel):
    subtotal: float
    items: int


class TestRW03ReadReplayCache:
    def test_record_then_replay_extracts_live_values_with_zero_llm_calls(
        self, tmp_path: Path
    ) -> None:
        cache_dir = tmp_path / "rw03-cache"

        # RECORD pass
        rec_driver = FakeBrowserDriver(
            url="https://shop.example.com/checkout",
            page_text="Order Summary\nSubtotal: $29.99\nItems: 2\nThank you",
        )
        rec_provider = MockProvider(
            extractions=[{"subtotal": 29.99, "items": 2}],
            token_usages=[TokenUsage(prompt_tokens=80, completion_tokens=20, cost_usd=0.005)],
        )
        rec_harness = AssertionHarness(rec_driver, test_name="test_rw03_live_replay")
        rec_ai = AIDriver(
            rec_driver,
            rec_provider,
            config=AgentConfig(cache_mode=CacheMode.RECORD, cache_dir=str(cache_dir)),
            hooks=[rec_harness],
            test_name="test_rw03_live_replay",
        )
        recorded = rec_ai.read("Extract subtotal and item count", _CartTotals)
        assert recorded == _CartTotals(subtotal=29.99, items=2)
        assert len(rec_provider.extract_calls) == 1

        # REPLAY pass with mutated live values and ZERO scripted extractions
        rep_driver = FakeBrowserDriver(
            url="https://shop.example.com/checkout",
            page_text="Order Summary\nSubtotal: $45.50\nItems: 5\nThank you",
        )
        rep_provider = MockProvider(extractions=[])
        rep_harness = AssertionHarness(rep_driver, test_name="test_rw03_live_replay")
        rep_ai = AIDriver(
            rep_driver,
            rep_provider,
            config=AgentConfig(cache_mode=CacheMode.REPLAY, cache_dir=str(cache_dir)),
            hooks=[rep_harness],
            test_name="test_rw03_live_replay",
        )
        replayed = rep_ai.read("Extract subtotal and item count", _CartTotals)
        assert replayed == _CartTotals(subtotal=45.50, items=5)
        assert len(rep_provider.extract_calls) == 0
        assert rep_harness.extractions[-1].token_usage is not None
        assert rep_harness.extractions[-1].token_usage.cached is True
        assert rep_harness.extractions[-1].token_usage.cost_usd == 0.0

    def test_achieve_read_achieve_preserves_entries_and_extractions_in_cache(
        self, tmp_path: Path
    ) -> None:
        cache_dir = tmp_path / "rw03-mixed-cache"
        test_id = "test_s1_checkout"

        def on_action(drv: FakeBrowserDriver, action: AgentAction, step_num: int) -> None:
            if action.action == ActionType.CLICK and action.mark_id == 3:
                drv.set_state(
                    url="https://shop.example.com/summary",
                    page_text="Subtotal: $19.50\nItems: 1",
                )

        rec_driver = FakeBrowserDriver(
            url="https://shop.example.com/login",
            on_action=on_action,
        )
        rec_provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.CLICK, mark_id=3, reason="Go to summary"),
                AgentAction(action=ActionType.DONE, reason="At summary"),
                AgentAction(action=ActionType.DONE, reason="Confirmed"),
            ],
            extractions=[{"subtotal": 19.50, "items": 1}],
        )
        rec_ai = AIDriver(
            rec_driver,
            rec_provider,
            config=AgentConfig(
                cache_mode=CacheMode.RECORD, cache_dir=str(cache_dir), step_delay_ms=0
            ),
            test_name=test_id,
        )
        rec_ai.achieve("Go to summary")
        totals = rec_ai.read("Read totals", _CartTotals)
        assert totals == _CartTotals(subtotal=19.50, items=1)
        rec_ai.achieve("Confirm")

        store = ReplayCacheStore(cache_dir)
        raw_doc = json.loads(store.path_for(test_id).read_text(encoding="utf-8"))
        assert raw_doc.get("entries")
        assert raw_doc.get("extractions")

        # Full REPLAY of achieve -> read -> achieve with 0 LLM calls
        rep_driver = FakeBrowserDriver(
            url="https://shop.example.com/login",
            on_action=on_action,
        )
        rep_provider = MockProvider(actions=[], extractions=[])
        rep_ai = AIDriver(
            rep_driver,
            rep_provider,
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY, cache_dir=str(cache_dir), step_delay_ms=0
            ),
            test_name=test_id,
        )
        assert rep_ai.achieve("Go to summary").completed is True
        rep_driver.set_state(page_text="Subtotal: $88.00\nItems: 4")
        assert rep_ai.read("Read totals", _CartTotals) == _CartTotals(subtotal=88.00, items=4)
        assert rep_ai.achieve("Confirm").completed is True
        assert rep_provider.action_calls == []
        assert rep_provider.extract_calls == []

    def test_replay_raises_sensor_validation_error_on_broken_dom_and_replay_cache_error_on_miss(
        self, tmp_path: Path
    ) -> None:
        cache_dir = tmp_path / "rw03-errors"

        # Missing cache -> ReplayCacheError
        miss_driver = FakeBrowserDriver(url="https://shop.example.com/checkout")
        miss_ai = AIDriver(
            miss_driver,
            MockProvider(),
            config=AgentConfig(cache_mode=CacheMode.REPLAY, cache_dir=str(cache_dir)),
            test_name="test_missing_cache",
        )
        with pytest.raises(ReplayCacheError):
            miss_ai.read("Read totals", _CartTotals)

        # Record valid recipe, then break live page text
        rec_driver = FakeBrowserDriver(
            url="https://shop.example.com/checkout",
            page_text="Subtotal: $29.99\nItems: 2",
        )
        rec_ai = AIDriver(
            rec_driver,
            MockProvider(extractions=[{"subtotal": 29.99, "items": 2}]),
            config=AgentConfig(cache_mode=CacheMode.RECORD, cache_dir=str(cache_dir)),
            test_name="test_broken_dom",
        )
        rec_ai.read("Read totals", _CartTotals)

        broken_driver = FakeBrowserDriver(
            url="https://shop.example.com/checkout",
            page_text="Subtotal: INVALID\nItems: broken",
        )
        broken_ai = AIDriver(
            broken_driver,
            MockProvider(extractions=[]),
            config=AgentConfig(cache_mode=CacheMode.REPLAY, cache_dir=str(cache_dir)),
            test_name="test_broken_dom",
        )
        with pytest.raises(SensorValidationError):
            broken_ai.read("Read totals", _CartTotals)

    def test_heal_mode_reuses_matching_recipe_and_heals_mutated_dom(
        self, tmp_path: Path
    ) -> None:
        cache_dir = tmp_path / "rw03-heal"
        test_id = "test_heal_read"

        rec_driver = FakeBrowserDriver(
            url="https://shop.example.com/checkout",
            page_text="Subtotal: $10.00\nItems: 1",
        )
        rec_ai = AIDriver(
            rec_driver,
            MockProvider(extractions=[{"subtotal": 10.0, "items": 1}]),
            config=AgentConfig(cache_mode=CacheMode.RECORD, cache_dir=str(cache_dir)),
            test_name=test_id,
        )
        assert rec_ai.read("Read totals", _CartTotals) == _CartTotals(subtotal=10.0, items=1)

        # 1. HEAL when live text matches recipe -> 0 LLM calls
        match_driver = FakeBrowserDriver(
            url="https://shop.example.com/checkout",
            page_text="Subtotal: $22.50\nItems: 3",
        )
        match_provider = MockProvider(extractions=[])
        match_ai = AIDriver(
            match_driver,
            match_provider,
            config=AgentConfig(cache_mode=CacheMode.HEAL, cache_dir=str(cache_dir)),
            test_name=test_id,
        )
        assert match_ai.read("Read totals", _CartTotals) == _CartTotals(subtotal=22.5, items=3)
        assert len(match_provider.extract_calls) == 0

        # 2. HEAL when DOM text layout mutates -> calls provider.extract and heals cache
        mutated_driver = FakeBrowserDriver(
            url="https://shop.example.com/checkout",
            page_text="Total Due: USD 99.25\nQuantity=7",
        )
        heal_provider = MockProvider(extractions=[{"subtotal": 99.25, "items": 7}])
        heal_ai = AIDriver(
            mutated_driver,
            heal_provider,
            config=AgentConfig(cache_mode=CacheMode.HEAL, cache_dir=str(cache_dir)),
            test_name=test_id,
        )
        assert heal_ai.read("Read totals", _CartTotals) == _CartTotals(subtotal=99.25, items=7)
        assert len(heal_provider.extract_calls) == 1

        # Subsequent REPLAY uses the healed recipe with 0 LLM calls
        mutated_driver.set_state(page_text="Total Due: USD 12.00\nQuantity=2")
        post_heal_provider = MockProvider(extractions=[])
        post_heal_ai = AIDriver(
            mutated_driver,
            post_heal_provider,
            config=AgentConfig(cache_mode=CacheMode.REPLAY, cache_dir=str(cache_dir)),
            test_name=test_id,
        )
        assert post_heal_ai.read("Read totals", _CartTotals) == _CartTotals(subtotal=12.0, items=2)
        assert len(post_heal_provider.extract_calls) == 0

    def test_concurrent_put_action_and_put_extraction_preserve_all_keys(
        self, tmp_path: Path
    ) -> None:
        store = ReplayCacheStore(tmp_path / "rw03-concurrent-cache")
        n_workers_per_kind = 4
        n_keys_per_worker = 8
        barrier = threading.Barrier(n_workers_per_kind * 2)
        errors: list[BaseException] = []

        def _write_and_read_actions(worker_id: int) -> None:
            try:
                barrier.wait(timeout=5.0)
                for idx in range(n_keys_per_worker):
                    key = f"act_{worker_id}_{idx}"
                    action = AgentAction(
                        action=ActionType.CLICK,
                        mark_id=worker_id * 100 + idx + 1,
                        reason=f"step {worker_id}:{idx}",
                    )
                    store.put_action("same_test", key, action)
                    read_back = store.get_action("same_test", key)
                    if read_back != action:
                        raise AssertionError(f"Lost/mismatched action for {key}: {read_back!r}")
            except BaseException as exc:
                errors.append(exc)

        def _write_and_read_extractions(worker_id: int) -> None:
            try:
                barrier.wait(timeout=5.0)
                for idx in range(n_keys_per_worker):
                    key = f"ext_{worker_id}_{idx}"
                    recipe = {
                        "version": 1,
                        "wrapped": True,
                        "fields": {
                            "value": {
                                "kind": "int",
                                "text": {
                                    "prefix": f"Item {worker_id}:{idx}: ",
                                    "suffix": "",
                                    "pattern": r"(-?\d+)",
                                },
                            }
                        },
                    }
                    store.put_extraction("same_test", key, recipe)
                    read_back = store.get_extraction("same_test", key)
                    if read_back != recipe:
                        raise AssertionError(f"Lost/mismatched recipe for {key}: {read_back!r}")
            except BaseException as exc:
                errors.append(exc)

        threads: list[threading.Thread] = []
        for worker_id in range(n_workers_per_kind):
            threads.append(threading.Thread(target=_write_and_read_actions, args=(worker_id,)))
            threads.append(threading.Thread(target=_write_and_read_extractions, args=(worker_id,)))

        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)
            assert not t.is_alive()

        assert not errors
        doc = json.loads(store.path_for("same_test").read_text(encoding="utf-8"))
        expected_count = n_workers_per_kind * n_keys_per_worker
        assert len(doc["entries"]) == expected_count
        assert len(doc["extractions"]) == expected_count
        for worker_id in range(n_workers_per_kind):
            for idx in range(n_keys_per_worker):
                assert f"act_{worker_id}_{idx}" in doc["entries"]
                assert f"ext_{worker_id}_{idx}" in doc["extractions"]

    def test_read_bool_word_boundary_prevents_matching_untrue(self, tmp_path: Path) -> None:
        cache_dir = tmp_path / "rw03-bool-boundary"
        store = ReplayCacheStore(cache_dir)

        # 1. RECORD on "Status: untrue" must NOT synthesize a broken substring recipe
        # Bare `bool` extraction requires explicitly disabling the Zero-Trust Oracle Guard.
        untrue_driver = FakeBrowserDriver(
            url="https://app.example.com/status",
            page_text="Status: untrue",
        )
        untrue_ai = AIDriver(
            untrue_driver,
            MockProvider(extractions=[{"value": True}]),
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(cache_dir),
                oracle_guard_mode="off",
            ),
            test_name="test_bool_untrue_record",
        )
        assert untrue_ai.read("Read status flag", bool) is True
        assert not store.path_for("test_bool_untrue_record").exists()

        # 2. RECORD valid bool on "Status: true", then REPLAY on "Status: untrue" -> must reject
        valid_driver = FakeBrowserDriver(
            url="https://app.example.com/status",
            page_text="Status: true",
        )
        valid_ai = AIDriver(
            valid_driver,
            MockProvider(extractions=[{"value": True}]),
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(cache_dir),
                oracle_guard_mode="off",
            ),
            test_name="test_bool_word_boundary_replay",
        )
        assert valid_ai.read("Read status flag", bool) is True

        replay_untrue_driver = FakeBrowserDriver(
            url="https://app.example.com/status",
            page_text="Status: untrue",
        )
        replay_ai = AIDriver(
            replay_untrue_driver,
            MockProvider(extractions=[]),
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(cache_dir),
                oracle_guard_mode="off",
            ),
            test_name="test_bool_word_boundary_replay",
        )
        with pytest.raises(SensorValidationError):
            replay_ai.read("Read status flag", bool)

    def test_read_int_boundary_rejects_decimal_truncation_on_replay(
        self, tmp_path: Path
    ) -> None:
        cache_dir = tmp_path / "rw03-int-boundary"

        rec_driver = FakeBrowserDriver(
            url="https://app.example.com/cart",
            page_text="Items: 5",
        )
        rec_ai = AIDriver(
            rec_driver,
            MockProvider(extractions=[{"value": 5}]),
            config=AgentConfig(cache_mode=CacheMode.RECORD, cache_dir=str(cache_dir)),
            test_name="test_int_boundary",
        )
        assert rec_ai.read("Read item count", int) == 5

        for decimal_text in ("Items: 5.99", "Items: 52.99"):
            rep_driver = FakeBrowserDriver(
                url="https://app.example.com/cart",
                page_text=decimal_text,
            )
            rep_ai = AIDriver(
                rep_driver,
                MockProvider(extractions=[]),
                config=AgentConfig(cache_mode=CacheMode.REPLAY, cache_dir=str(cache_dir)),
                test_name="test_int_boundary",
            )
            with pytest.raises(SensorValidationError):
                rep_ai.read("Read item count", int)


# ---------------------------------------------------------------------------
# RW-04: TestStatus.SKIPPED across plugin, JUnit XML, HTML, summary & CLI
# ---------------------------------------------------------------------------


class TestRW04SkippedTestStatus:
    def test_skipped_tests_with_harness_plugin_junit_html_summary_and_cli(
        self, pytester: pytest.Pytester
    ) -> None:
        pytester.makepyfile(
            test_rw04_skips="""
            import pytest

            @pytest.fixture
            def skip_during_setup(harness):
                pytest.skip("skipped in setup fixture")

            def test_passing_with_harness(harness):
                harness.record_assertion("ok", passed=True)

            @pytest.mark.skip(reason="not ready yet")
            def test_marked_skip_with_harness(harness):
                pass

            def test_setup_skip_with_harness(skip_during_setup):
                pass

            def test_runtime_skip_with_harness(harness):
                pytest.skip("skipped at runtime")
            """
        )

        report_dir = pytester.path / "rw04-report"
        junit_path = report_dir / "junit.xml"
        result = pytester.runpytest(
            "--reinwright-provider=mock",
            f"--reinwright-report-dir={report_dir}",
            f"--reinwright-junit={junit_path}",
        )
        result.assert_outcomes(passed=1, skipped=3)

        # Terminal summary (2 harness-recorded skips: setup_skipped + call_skipped)
        stdout_text = result.stdout.str()
        assert "| 2 skipped" in stdout_text
        assert "[SKIP]" in stdout_text

        # evidence.json
        evidences = load_evidence(report_dir / "evidence.json")
        assert len(evidences) == 3
        skipped_evs = [ev for ev in evidences if ev.status == TestStatus.SKIPPED]
        assert len(skipped_evs) == 2
        for ev in skipped_evs:
            assert ev.error_message is None
            assert ev.metadata.get("skip_reason")

        # JUnit XML
        tree = ET.fromstring(junit_path.read_text(encoding="utf-8"))
        suite = tree.find("testsuite")
        assert suite is not None
        assert suite.attrib["tests"] == "3"
        assert suite.attrib["skipped"] == "2"
        assert suite.attrib["failures"] == "0"
        assert suite.attrib["errors"] == "0"
        skipped_tags = suite.findall(".//testcase/skipped")
        assert len(skipped_tags) == 2

        # HTML report + scripts.py filter logic + pass_rate excluding skipped
        html_doc = (report_dir / "report.html").read_text(encoding="utf-8")
        assert 'data-status="skipped"' in html_doc
        assert 'data-filter="skipped"' in html_doc
        assert "SKIPPED" in html_doc
        assert 'activeFilter === "skipped" && status === "skipped"' in REPORT_JS
        # 1 passed out of (3 - 2) executed = 100% pass rate
        assert '<div class="kpi-label">Pass Rate</div><div class="kpi-value">100%</div>' in html_doc

        # All-skipped pass_rate -> 0%
        all_skipped_html = render_html_report(skipped_evs)
        assert '<div class="kpi-label">Pass Rate</div><div class="kpi-value">0%</div>' in all_skipped_html

        # Terminal summary helper directly
        summary_str = format_terminal_summary(evidences)
        assert "| 2 skipped" in summary_str
        assert "[SKIP]" in summary_str

        # _cmd_report exits 0 when tests are PASSED and SKIPPED
        cli_html = pytester.path / "cli_out.html"
        rc = cli_main(["report", str(report_dir / "evidence.json"), "--output", str(cli_html)])
        assert rc == 0
        assert cli_html.exists()

        # render_junit_xml standalone sanity
        xml_str = render_junit_xml(evidences)
        assert 'skipped="2"' in xml_str


# ---------------------------------------------------------------------------
# RW-05: Claude 4.5/4.x pricing, unknown model warning dedup & pricing override
# ---------------------------------------------------------------------------


class TestRW05ModelPricingAndOverrides:
    def test_claude_45_pricing_and_provider_prefix_stripping(self) -> None:
        expected = (1000 * 1.00 + 500 * 5.00) / 1_000_000.0
        assert expected == pytest.approx(0.0035)
        assert estimate_cost_usd("claude-haiku-4-5-20251001", 1000, 500) == pytest.approx(0.0035)
        assert estimate_cost_usd("anthropic/claude-haiku-4-5", 1000, 500) == pytest.approx(0.0035)

    def test_unknown_model_warns_once_and_pricing_per_1m_overrides_cost(
        self,
        caplog: pytest.LogCaptureFixture,
        sample_snapshot: PageSnapshot,
    ) -> None:
        unknown_model = "rw05-unknown-model-unique"
        providers_base._WARNED_UNKNOWN_MODELS.discard(unknown_model)

        with caplog.at_level(logging.WARNING, logger="reinwright.core.providers"):
            c1 = estimate_cost_usd(unknown_model, 1000, 500)
            c2 = estimate_cost_usd(unknown_model, 2000, 1000)

        assert c1 == 0.0
        assert c2 == 0.0
        matching_warnings = [
            rec for rec in caplog.records if unknown_model in rec.getMessage()
        ]
        assert len(matching_warnings) == 1

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "id": "msg_rw05",
                    "usage": {"input_tokens": 1000, "output_tokens": 500},
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_05",
                            "name": "reinwright_action",
                            "input": {"action": "done", "reason": "ok"},
                        }
                    ],
                },
            )

        provider = AnthropicProvider(
            ProviderConfig(
                provider=ProviderName.ANTHROPIC,
                model=unknown_model,
                api_key="sk-ant-test-rw05",
                pricing_per_1m=(2.0, 8.0),
            ),
            transport=httpx.MockTransport(handler),
        )
        provider.decide_action(goal="Done", snapshot=sample_snapshot, history=[])
        assert provider.last_token_usage is not None
        assert provider.last_token_usage.cost_usd == pytest.approx(0.006)


# ---------------------------------------------------------------------------
# RW-06: <select> options in grounding, ACTION_SYSTEM_PROMPT rule & loop detector
# ---------------------------------------------------------------------------


class TestRW06SelectOptionsPromptAndLoopDetector:
    def test_format_marks_for_prompt_includes_select_options_and_selected_flag(self) -> None:
        mark = ElementMark(
            mark_id=3,
            tag="select",
            role="combobox",
            name="Sort",
            value="Name (A to Z)",
            options=[
                {"value": "az", "text": "Name (A to Z)", "selected": True},
                {"value": "lohi", "text": "Price (low to high)", "selected": False},
            ],
            bbox=BoundingBox(x=10, y=10, width=100, height=24),
        )
        rendered = format_marks_for_prompt([mark])
        assert '"Name (A to Z)" (value="az") (selected)' in rendered
        assert '"Price (low to high)" (value="lohi")' in rendered

    def test_action_system_prompt_contains_select_rule(self) -> None:
        assert "<select>" in ACTION_SYSTEM_PROMPT
        assert "NEVER" in ACTION_SYSTEM_PROMPT
        assert 'action: "select"' in ACTION_SYSTEM_PROMPT

    def test_aidriver_injects_loop_warning_after_two_identical_repeated_actions(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.CLICK, mark_id=4, reason="Try clicking select 1"),
                AgentAction(action=ActionType.CLICK, mark_id=4, reason="Try clicking select 2"),
                AgentAction(action=ActionType.SELECT, mark_id=4, text="lohi", reason="Use select"),
                AgentAction(action=ActionType.DONE, reason="Sorted"),
            ]
        )
        ai = AIDriver(
            fake_driver,
            provider,
            config=AgentConfig(max_steps=6, step_delay_ms=0),
        )
        result = ai.achieve("Sort products low to high", context="Initial context")
        assert result.completed is True
        assert len(provider.action_calls) == 4
        assert "LOOP WARNING" not in (provider.action_calls[0]["context"] or "")
        assert "LOOP WARNING" not in (provider.action_calls[1]["context"] or "")
        assert "LOOP WARNING" in (provider.action_calls[2]["context"] or "")

    @pytest.mark.browser
    def test_live_playwright_dom_extract_js_captures_select_options(self) -> None:
        html = """<!doctype html>
<html><body>
  <select id="sort" aria-label="Sort order">
    <option value="az" selected>Name (A to Z)</option>
    <option value="za">Name (Z to A)</option>
    <option value="lohi">Price (low to high)</option>
  </select>
</body></html>"""
        with _local_html_server(html) as url:
            driver = _launch_playwright_or_skip(headless=True, include_screenshots=False)
            try:
                driver.goto(url)
                snap = driver.snapshot()
                select_marks = [m for m in snap.marks if m.tag == "select"]
                assert len(select_marks) == 1
                opts = select_marks[0].options
                assert len(opts) == 3
                assert opts[0] == {"value": "az", "text": "Name (A to Z)", "selected": True}
                assert opts[2] == {"value": "lohi", "text": "Price (low to high)", "selected": False}
            finally:
                driver.close()


# ---------------------------------------------------------------------------
# RW-07: JPEG screenshot compression, deduplication, SVG viewBox & modes
# ---------------------------------------------------------------------------


class TestRW07ScreenshotCompressionAndReporting:
    def test_encode_compressed_screenshot_reduces_size_and_preserves_aspect_ratio(self) -> None:
        pil_img = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
        raw_png = _make_non_uniform_png(1280, 720)
        b64_jpeg = encode_compressed_screenshot(raw_png, fmt="jpeg", quality=72, max_width=960)
        jpeg_bytes = base64.b64decode(b64_jpeg)

        with pil_img.open(io.BytesIO(jpeg_bytes)) as img:
            assert img.format == "JPEG"
            assert img.size == (960, 540)

        assert len(jpeg_bytes) <= len(raw_png) * 0.30

    def test_aidriver_compresses_and_deduplicates_step_screenshots_across_exit_paths(
        self,
    ) -> None:
        big_png = _make_non_uniform_png(1280, 720)
        driver = FakeBrowserDriver(screenshot_png=big_png)
        provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.CLICK, mark_id=3, reason="Click"),
                AgentAction(action=ActionType.DONE, reason="Finished"),
            ]
        )
        ai = AIDriver(
            driver,
            provider,
            config=AgentConfig(step_delay_ms=0, store_raw_step_screenshot=False),
        )
        res = ai.achieve("Click and finish")
        assert len(res.steps) == 2
        for step in res.steps:
            assert step.screenshot_b64 is None
            assert step.outcome.screenshot_b64 is None
            assert step.annotated_screenshot_b64 is not None
            assert step.annotated_screenshot_b64.startswith("/9j/")

        # Also verify FAIL exit path compresses and deduplicates
        fail_driver = FakeBrowserDriver(screenshot_png=big_png)
        fail_provider = MockProvider(
            actions=[AgentAction(action=ActionType.FAIL, reason="Cannot proceed")]
        )
        captured_steps: list[StepRecord] = []

        class _Hook:
            def on_goal_start(self, goal: str) -> None:
                return

            def on_step_complete(self, step: StepRecord) -> None:
                captured_steps.append(step)

            def on_goal_end(self, result: Any) -> None:
                return

            def on_extraction(self, record: Any) -> None:
                return

        fail_ai = AIDriver(
            fail_driver,
            fail_provider,
            config=AgentConfig(step_delay_ms=0, store_raw_step_screenshot=False),
            hooks=[_Hook()],
        )
        with pytest.raises(ActionExecutionError):
            fail_ai.achieve("Fail path")
        assert len(captured_steps) == 1
        assert captured_steps[0].screenshot_b64 is None
        assert captured_steps[0].outcome.screenshot_b64 is None
        assert captured_steps[0].annotated_screenshot_b64 is not None
        assert captured_steps[0].annotated_screenshot_b64.startswith("/9j/")

    def test_render_html_report_mime_viewbox_alignment_and_external_assets(
        self, tmp_path: Path
    ) -> None:
        raw_png_1280 = _make_non_uniform_png(1280, 720)
        jpeg_b64 = encode_compressed_screenshot(raw_png_1280, fmt="jpeg", quality=72, max_width=960)
        legacy_png_b64 = PageSnapshot.encode_png(make_png_bytes(180, 110))

        ev_jpeg = TestEvidence(
            test_name="test_jpeg_with_viewport",
            status=TestStatus.PASSED,
            metadata={"viewport_width": 1280, "viewport_height": 720},
            steps=[
                StepRecord(
                    step_index=1,
                    goal="Click",
                    url_before="https://example.com",
                    action=AgentAction(action=ActionType.CLICK, mark_id=1, reason="Click"),
                    outcome=ActionOutcome(success=True, target_x=640.0, target_y=360.0),
                    annotated_screenshot_b64=jpeg_b64,
                )
            ],
        )
        ev_legacy = TestEvidence(
            test_name="test_legacy_png_no_viewport",
            status=TestStatus.PASSED,
            metadata={},
            steps=[
                StepRecord(
                    step_index=1,
                    goal="Click",
                    url_before="https://example.com",
                    action=AgentAction(action=ActionType.CLICK, mark_id=1, reason="Click"),
                    outcome=ActionOutcome(success=True, target_x=90.0, target_y=55.0),
                    annotated_screenshot_b64=legacy_png_b64,
                )
            ],
        )

        html_doc = render_html_report([ev_jpeg, ev_legacy])
        assert "data:image/jpeg;base64," in html_doc
        assert "data:image/png;base64," in html_doc
        assert 'viewBox="0 0 1280 720"' in html_doc
        assert 'viewBox="0 0 180 110"' in html_doc

        # External assets mode
        out_html = tmp_path / "ext-report" / "report.html"
        written = generate_html_report([ev_jpeg, ev_legacy], out_html, external_assets=True)
        assets_dir = written.parent / "assets"
        assert assets_dir.is_dir()
        asset_files = list(assets_dir.iterdir())
        assert any(p.suffix in {".webp", ".jpg"} for p in asset_files)
        assert any(p.suffix == ".png" for p in asset_files)
        ext_html_text = written.read_text(encoding="utf-8")
        assert 'src="assets/' in ext_html_text

    def test_pytester_screenshots_on_failure_mode(self, pytester: pytest.Pytester) -> None:
        pytester.makeconftest(
            """
            import pytest
            from tests.conftest import FakeBrowserDriver
            from reinwright.core.providers import MockProvider
            from reinwright.types import ActionType, AgentAction

            @pytest.fixture
            def reinwright_driver():
                return FakeBrowserDriver(url="https://app.example.com/home")

            @pytest.fixture
            def reinwright_provider():
                return MockProvider(
                    actions=[
                        AgentAction(action=ActionType.CLICK, mark_id=3, reason="Click"),
                        AgentAction(action=ActionType.DONE, reason="Done"),
                    ]
                )
            """
        )
        pytester.makepyfile(
            test_rw07_modes="""
            def test_passing_strips_shots(ai, harness):
                ai.achieve("Click once")
                harness.expect_url("/home")

            def test_failing_retains_shots(ai, harness):
                ai.achieve("Click once")
                harness.expect_url("/missing-page")
            """
        )
        report_dir = pytester.path / "on-fail-report"
        result = pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-screenshots=on-failure",
            f"--reinwright-report-dir={report_dir}",
        )
        result.assert_outcomes(passed=1, failed=1)

        evidences = load_evidence(report_dir / "evidence.json")
        by_name = {ev.test_name.split("::")[-1]: ev for ev in evidences}
        passing_ev = by_name["test_passing_strips_shots"]
        failing_ev = by_name["test_failing_retains_shots"]

        assert passing_ev.steps
        for step in passing_ev.steps:
            assert step.screenshot_b64 is None
            assert step.annotated_screenshot_b64 is None
            assert step.outcome.screenshot_b64 is None

        assert failing_ev.steps
        assert any(step.annotated_screenshot_b64 is not None for step in failing_ev.steps)


# ---------------------------------------------------------------------------
# RW-08: Grounding context, optional batching & fail-fast expect_url/require_url
# ---------------------------------------------------------------------------


class TestRW08GroundingContextBatchingAndFailFastUrl:
    def test_format_marks_for_prompt_renders_container_context_and_link_vs_cta(self) -> None:
        marks = [
            ElementMark(
                mark_id=1,
                tag="a",
                role="button",
                text="Sauce Labs Onesie",
                href="#",
                context="Sauce Labs Onesie",
                bbox=BoundingBox(x=10, y=10, width=120, height=20),
            ),
            ElementMark(
                mark_id=2,
                tag="button",
                role="button",
                text="Put in basket",
                context="Sauce Labs Onesie",
                bbox=BoundingBox(x=10, y=40, width=100, height=24),
            ),
        ]
        rendered = format_marks_for_prompt(marks)
        lines = rendered.splitlines()
        assert "[LINK]" in lines[0]
        assert "role=button" not in lines[0]
        assert '(in: "Sauce Labs Onesie")' not in lines[0]
        assert "[CTA]" in lines[1]
        assert '(in: "Sauce Labs Onesie")' in lines[1]

    def test_build_action_user_prompt_history_includes_target_description_and_navigation(
        self, sample_snapshot: PageSnapshot
    ) -> None:
        history = [
            StepRecord(
                step_index=1,
                goal="Add onesie and go to cart",
                url_before="https://shop.example.com/inventory",
                url_after="https://shop.example.com/inventory",
                action=AgentAction(
                    action=ActionType.FILL,
                    mark_id=2,
                    text="alice",
                    reason="Fill field",
                ),
                outcome=ActionOutcome(
                    success=True,
                    target_description="Username input",
                    url_after="https://shop.example.com/inventory",
                ),
            ),
            StepRecord(
                step_index=2,
                goal="Add onesie and go to cart",
                url_before="https://shop.example.com/inventory",
                url_after="https://shop.example.com/cart",
                action=AgentAction(
                    action=ActionType.CLICK,
                    mark_id=5,
                    reason="Open cart",
                ),
                outcome=ActionOutcome(
                    success=True,
                    target_description="[5] <button> Cart",
                    url_after="https://shop.example.com/cart",
                ),
            ),
        ]
        prompt = build_action_user_prompt(
            goal="Verify cart",
            snapshot=sample_snapshot,
            history=history,
        )
        assert "RECENT HISTORY:" in prompt
        assert "mark=2 (Username input)" in prompt
        assert "[5] <button> Cart" in prompt
        assert "navigated to https://shop.example.com/cart" in prompt

    def test_enable_batching_executes_multi_action_batch_and_stops_on_url_change(self) -> None:
        class _BatchProvider:
            name = "batch_mock"

            def __init__(self) -> None:
                self.decide_actions_calls: list[dict[str, Any]] = []
                self.decide_action_calls: list[dict[str, Any]] = []
                self.last_token_usage: TokenUsage | None = None
                self.total_token_usage = TokenUsage(provider="batch_mock", model="m1")

            def _record(self, pt: int, ct: int, cost: float) -> None:
                u = TokenUsage(
                    prompt_tokens=pt,
                    completion_tokens=ct,
                    total_tokens=pt + ct,
                    cost_usd=cost,
                    model="m1",
                    provider="batch_mock",
                )
                self.last_token_usage = u
                self.total_token_usage = TokenUsage(
                    prompt_tokens=self.total_token_usage.prompt_tokens + pt,
                    completion_tokens=self.total_token_usage.completion_tokens + ct,
                    total_tokens=self.total_token_usage.total_tokens + pt + ct,
                    cost_usd=self.total_token_usage.cost_usd + cost,
                    model="m1",
                    provider="batch_mock",
                )

            def decide_action(
                self,
                *,
                goal: str,
                snapshot: PageSnapshot,
                history: Sequence[StepRecord],
                context: str | None = None,
            ) -> AgentAction:
                self.decide_action_calls.append({"goal": goal})
                return AgentAction(action=ActionType.DONE, reason="fallback")

            def decide_actions(
                self,
                *,
                goal: str,
                snapshot: PageSnapshot,
                history: Sequence[StepRecord],
                context: str | None = None,
                max_actions: int = 4,
            ) -> list[AgentAction]:
                self.decide_actions_calls.append({"goal": goal, "url": snapshot.url})
                if len(self.decide_actions_calls) == 1:
                    self._record(120, 40, 0.004)
                    return [
                        AgentAction(action=ActionType.FILL, mark_id=1, text="alice", reason="User"),
                        AgentAction(action=ActionType.FILL, mark_id=2, text="pw", reason="Pass"),
                        AgentAction(action=ActionType.CLICK, mark_id=3, reason="Login"),
                        AgentAction(
                            action=ActionType.CLICK,
                            mark_id=4,
                            reason="Should be skipped after URL change",
                        ),
                    ]
                self._record(30, 10, 0.001)
                return [AgentAction(action=ActionType.DONE, reason="Logged in")]

            def extract(
                self,
                *,
                prompt: str,
                json_schema: dict[str, Any],
                snapshot: PageSnapshot,
                include_screenshot: bool = True,
            ) -> Any:
                return {}

        def on_action(drv: FakeBrowserDriver, action: AgentAction, step_num: int) -> None:
            if action.action == ActionType.CLICK and action.mark_id == 3:
                drv.set_state(url="https://app.example.com/inventory")

        driver = FakeBrowserDriver(url="https://app.example.com/login", on_action=on_action)
        provider = _BatchProvider()
        ai = AIDriver(
            driver,
            provider,
            config=AgentConfig(enable_action_batching=True, max_batch_size=4, step_delay_ms=0),
        )
        res = ai.achieve("Sign in")
        assert res.completed is True
        assert res.final_url == "https://app.example.com/inventory"
        # 1 call for [FILL, FILL, CLICK] (4th skipped on URL change) + 1 call for DONE
        assert len(provider.decide_actions_calls) == 2
        assert len(provider.decide_action_calls) == 0
        # 4th action in batch was never executed because URL changed on step 3
        assert len(driver.executed_actions) == 3
        assert [a.action for a in driver.executed_actions] == [
            ActionType.FILL,
            ActionType.FILL,
            ActionType.CLICK,
        ]
        # TokenUsage attached ONLY to first step of batch 1
        assert res.steps[0].token_usage is not None
        assert res.steps[0].token_usage.total_tokens == 160
        assert res.steps[1].token_usage is None
        assert res.steps[2].token_usage is None
        # Total aggregated tokens = 160 (batch 1) + 40 (DONE) = 200
        assert res.token_usage is not None
        assert res.token_usage.total_tokens == 200

        # Also verify single-call batch completion with [FILL, DONE]
        driver2 = FakeBrowserDriver(url="https://app.example.com/login")

        class _OneCallBatchProvider(_BatchProvider):
            def decide_actions(
                self,
                *,
                goal: str,
                snapshot: PageSnapshot,
                history: Sequence[StepRecord],
                context: str | None = None,
                max_actions: int = 4,
            ) -> list[AgentAction]:
                self.decide_actions_calls.append({"goal": goal})
                self._record(50, 20, 0.002)
                return [
                    AgentAction(action=ActionType.FILL, mark_id=1, text="bob", reason="User"),
                    AgentAction(action=ActionType.DONE, reason="Done in 1 LLM call"),
                ]

        p2 = _OneCallBatchProvider()
        ai2 = AIDriver(
            driver2,
            p2,
            config=AgentConfig(enable_action_batching=True, step_delay_ms=0),
        )
        res2 = ai2.achieve("Fill and finish")
        assert res2.completed is True
        assert len(p2.decide_actions_calls) == 1
        assert len(res2.steps) == 2
        assert res2.steps[0].token_usage is not None
        assert res2.steps[1].token_usage is None

    def test_expect_url_fail_fast_and_require_url(self, fake_driver: FakeBrowserDriver) -> None:
        harness = AssertionHarness(fake_driver, test_name="rw08_url")

        soft = harness.expect_url("/expected", fail_fast=False)
        assert soft.passed is False

        with pytest.raises(ZeroTrustViolationError):
            harness.expect_url("/expected", fail_fast=True)

        with pytest.raises(ZeroTrustViolationError):
            harness.require_url("/expected")


# ---------------------------------------------------------------------------
# RW-09: --reinwright-cache-dir CLI, REINWRIGHT_CACHE_DIR env & ini precedence
# ---------------------------------------------------------------------------


class TestRW09CacheDirConfiguration:
    def test_cache_dir_precedence_cli_over_env_over_ini_over_default(
        self, pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pytester.makepyfile(
            test_rw09_cache_dir="""
            def test_assert_cache_dir(reinwright_agent_config, request):
                expected = request.config.getoption("--reinwright-cache-dir")
                import os
                if expected is None:
                    expected = os.environ.get("REINWRIGHT_CACHE_DIR") or request.config.getini("reinwright_cache_dir") or ".reinwright-cache"
                assert reinwright_agent_config.cache_dir == expected
            """
        )

        # 1. Default
        monkeypatch.delenv("REINWRIGHT_CACHE_DIR", raising=False)
        res_default = pytester.runpytest("--reinwright-provider=mock")
        res_default.assert_outcomes(passed=1)

        # 2. Ini option
        pytester.makeini("[pytest]\nreinwright_cache_dir = .ini-cache\n")
        res_ini = pytester.runpytest("--reinwright-provider=mock")
        res_ini.assert_outcomes(passed=1)

        # 3. Env var overrides ini
        monkeypatch.setenv("REINWRIGHT_CACHE_DIR", ".env-cache")
        res_env = pytester.runpytest("--reinwright-provider=mock")
        res_env.assert_outcomes(passed=1)

        # 4. CLI flag overrides env and ini
        res_cli = pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-cache-dir=.cli-cache",
        )
        res_cli.assert_outcomes(passed=1)

        # Direct verification of reinwright_agent_config.cache_dir value via pytester
        pytester.makepyfile(
            test_rw09_exact="""
            def test_exact_cli_dir(reinwright_agent_config):
                assert reinwright_agent_config.cache_dir == ".cli-explicit"
            """
        )
        res_exact = pytester.runpytest(
            "test_rw09_exact.py",
            "--reinwright-provider=mock",
            "--reinwright-cache-dir=.cli-explicit",
        )
        res_exact.assert_outcomes(passed=1)


# ---------------------------------------------------------------------------
# RW-10: Ignore benign net::ERR_ABORTED cancellations in max_failed_requests
# ---------------------------------------------------------------------------


class TestRW10IgnoreAbortedRequests:
    def test_err_aborted_browser_request_ignored_by_default_and_aligned_in_html(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        harness = AssertionHarness(fake_driver, test_name="rw10_aborted_default")
        harness.invariants(max_failed_requests=0)
        fake_driver.emit_network(
            NetworkRecord(
                method="GET",
                url="https://app.example.com/logo.png",
                resource_type="image",
                failed=True,
                failure_text="net::ERR_ABORTED",
                source="browser",
            )
        )
        report = harness.verify()
        assert report.passed is True

        ev = harness.build_evidence(status=TestStatus.PASSED)
        rows = {row["name"]: row for row in _build_invariant_rows(ev)}
        assert rows["max_failed_requests"]["status"] == "PASS"
        assert rows["max_failed_requests"]["actual"] == "0 failed request(s) (1 ignored)"
        html_doc = render_html_report(ev)
        assert "0 failed request(s)" in html_doc

    def test_err_aborted_fails_when_ignore_aborted_requests_is_false(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        harness = AssertionHarness(fake_driver, test_name="rw10_aborted_strict")
        harness.invariants(max_failed_requests=0, ignore_aborted_requests=False)
        fake_driver.emit_network(
            NetworkRecord(
                method="GET",
                url="https://app.example.com/font.woff2",
                resource_type="font",
                failed=True,
                failure_text="net::ERR_ABORTED",
                source="browser",
            )
        )
        with pytest.raises(ZeroTrustViolationError, match="max_failed_requests"):
            harness.verify()

    def test_connection_refused_and_mock_aborts_still_fail_and_patterns_suppress(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        # Real connection refused still fails
        h_conn = AssertionHarness(fake_driver, test_name="rw10_conn_refused")
        h_conn.invariants(max_failed_requests=0)
        fake_driver.emit_network(
            NetworkRecord(
                method="GET",
                url="https://app.example.com/api/data",
                resource_type="fetch",
                failed=True,
                failure_text="net::ERR_CONNECTION_REFUSED",
                source="browser",
            )
        )
        with pytest.raises(ZeroTrustViolationError, match="max_failed_requests"):
            h_conn.verify()

        # source="mock" abort still fails even if failure_text mentions err_aborted
        d_mock = FakeBrowserDriver()
        h_mock = AssertionHarness(d_mock, test_name="rw10_mock_abort")
        h_mock.invariants(max_failed_requests=0)
        d_mock.emit_network(
            NetworkRecord(
                method="GET",
                url="https://app.example.com/api/orders",
                resource_type="fetch",
                failed=True,
                failure_text="net::ERR_ABORTED",
                source="mock",
            )
        )
        with pytest.raises(ZeroTrustViolationError, match="max_failed_requests"):
            h_mock.verify()

        # ignore_failure_patterns suppresses matching failure text
        d_pat = FakeBrowserDriver()
        h_pat = AssertionHarness(d_pat, test_name="rw10_patterns")
        h_pat.invariants(
            max_failed_requests=0,
            ignore_failure_patterns=["ERR_BLOCKED_BY_CLIENT"],
        )
        d_pat.emit_network(
            NetworkRecord(
                method="GET",
                url="https://analytics.example.com/track.js",
                resource_type="script",
                failed=True,
                failure_text="net::ERR_BLOCKED_BY_CLIENT",
                source="browser",
            )
        )
        assert h_pat.verify().passed is True
