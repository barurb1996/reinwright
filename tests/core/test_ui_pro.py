"""Offline unit tests for Wave 1 UI Pro capabilities.

Covers:
- Shadow DOM & iframe piercing + DOM-only mode (`grounding.py`)
- 7 new `ActionType`s, `mock_route`/`clear_routes`, WebSocket observer (`driver.py`)
- `OllamaProvider`, `MODEL_PRICING_PER_1M`, `estimate_cost_usd`, `TokenAwareProvider`
- `AIDriver` token telemetry propagation and optional `hook.on_token_usage`
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from reinwright.core import (
    AIDriver,
    AnthropicProvider,
    GeminiProvider,
    MockProvider,
    OllamaProvider,
    OpenAIProvider,
    PlaywrightDriver,
    create_provider,
    estimate_cost_usd,
)
from reinwright.core.grounding import (
    _DOM_EXTRACT_JS,
    extract_page_snapshot,
    format_marks_for_prompt,
)
from reinwright.protocols import BrowserDriver, RouteMockableDriver, TokenAwareProvider
from reinwright.types import (
    ActionType,
    AgentAction,
    AgentConfig,
    BoundingBox,
    ElementMark,
    ExtractionRecord,
    GoalResult,
    MockRouteConfig,
    NetworkRecord,
    PageSnapshot,
    ProviderConfig,
    ProviderName,
    StepRecord,
    TokenUsage,
    WebSocketMessageRecord,
)
from tests.conftest import FakeBrowserDriver
from tests.fakes import FakeContext as _FakeContext
from tests.fakes import FakeDialog as _FakeDialog
from tests.fakes import FakeFrame as _FakeFrame
from tests.fakes import FakePage as _FakePlaywrightPage
from tests.fakes import FakeRoute as _FakeRoute
from tests.fakes import FakeWebSocket as _FakeWebSocket


class TestGroundingUIPro:
    def test_dom_extract_js_contains_shadow_dom_piercing(self) -> None:
        assert "shadowRoot" in _DOM_EXTRACT_JS
        assert "pierceShadowDom" in _DOM_EXTRACT_JS
        assert "in_shadow_dom" in _DOM_EXTRACT_JS

    def test_shadow_dom_and_iframe_piercing_offsets_and_numbering(self) -> None:
        main_el = {
            "tag": "button",
            "name": "Shadow Submit",
            "text": "Shadow Submit",
            "selector": "#shadow-submit",
            "bbox": {"x": 10.0, "y": 20.0, "width": 100.0, "height": 30.0},
            "in_shadow_dom": True,
        }
        child_el = {
            "tag": "input",
            "name": "Card Number",
            "placeholder": "4242...",
            "selector": "#card",
            "bbox": {"x": 15.0, "y": 25.0, "width": 180.0, "height": 28.0},
            "in_shadow_dom": False,
        }
        page = _FakePlaywrightPage(elements=[main_el])
        child_frame = _FakeFrame(
            name="payment_frame",
            url="https://pay.example.com/embed",
            elements=[child_el],
            offset=(200.0, 100.0),
            parent_frame=page,
        )
        page.frames = [page, child_frame]

        snap = extract_page_snapshot(
            page,
            annotate_som=False,
            include_screenshot=False,
            pierce_shadow_dom=True,
            pierce_iframes=True,
        )

        assert page.screenshot_calls == 0
        assert snap.screenshot_b64 is None
        assert snap.annotated_screenshot_b64 is None
        assert page.evaluate_calls[-1]["pierceShadowDom"] is True
        assert len(snap.marks) == 2

        m1, m2 = snap.marks
        assert m1.mark_id == 1
        assert m1.in_shadow_dom is True
        assert m1.frame_path == []

        assert m2.mark_id == 2
        assert m2.frame_path == ["payment_frame"]
        assert m2.bbox.x == pytest.approx(215.0)
        assert m2.bbox.y == pytest.approx(125.0)

        formatted = format_marks_for_prompt(snap.marks)
        assert "shadow" in formatted
        assert "frame=payment_frame" in formatted

    def test_pierce_iframes_false_skips_child_frames(self) -> None:
        page = _FakePlaywrightPage(
            elements=[
                {
                    "tag": "button",
                    "name": "Main",
                    "selector": "#main",
                    "bbox": {"x": 5.0, "y": 5.0, "width": 50.0, "height": 20.0},
                }
            ]
        )
        child_frame = _FakeFrame(
            name="iframe_1",
            url="https://sub.example.com",
            elements=[
                {
                    "tag": "button",
                    "name": "Inside",
                    "selector": "#inside",
                    "bbox": {"x": 5.0, "y": 5.0, "width": 50.0, "height": 20.0},
                }
            ],
            parent_frame=page,
        )
        page.frames = [page, child_frame]

        snap = extract_page_snapshot(
            page,
            include_screenshot=False,
            pierce_iframes=False,
        )
        assert len(snap.marks) == 1
        assert len(child_frame.evaluate_calls) == 0


class TestPlaywrightDriverUIPro:
    def test_driver_implements_protocols_and_passes_pierce_flags(self) -> None:
        page = _FakePlaywrightPage()
        driver = PlaywrightDriver(
            page,
            include_screenshots=False,
            pierce_shadow_dom=False,
            pierce_iframes=False,
        )
        assert isinstance(driver, BrowserDriver)
        assert isinstance(driver, RouteMockableDriver)

        driver.snapshot()
        assert page.evaluate_calls[-1] == {"maxElements": 120, "pierceShadowDom": False}

    def test_seven_new_action_types(self, tmp_path: Path) -> None:
        page_1 = _FakePlaywrightPage(url="https://app.example.com/1")
        page_2 = _FakePlaywrightPage(url="https://app.example.com/2")
        ctx = _FakeContext(pages=[page_1, page_2])
        page_1.context = ctx
        page_2.context = ctx

        avatar_file = tmp_path / "avatar.png"
        avatar_file.write_bytes(b"\x89PNG\r\n\x1a\n")
        driver = PlaywrightDriver(
            page_1,
            include_screenshots=False,
            allowed_upload_dirs=[str(tmp_path)],
        )
        marks = [
            ElementMark(
                mark_id=1,
                tag="div",
                name="Draggable",
                selector="#drag",
                bbox=BoundingBox(x=10.0, y=10.0, width=40.0, height=20.0),
            ),
            ElementMark(
                mark_id=2,
                tag="div",
                name="Dropzone",
                selector="#drop",
                bbox=BoundingBox(x=200.0, y=100.0, width=80.0, height=40.0),
            ),
            ElementMark(
                mark_id=3,
                tag="input",
                input_type="file",
                name="Avatar",
                selector="#avatar-input",
                bbox=BoundingBox(x=10.0, y=60.0, width=100.0, height=20.0),
            ),
        ]

        assert driver.execute_action(AgentAction(action=ActionType.HOVER, mark_id=1), marks).success
        assert ("move", 30.0, 20.0) in page_1.mouse.events

        assert driver.execute_action(
            AgentAction(action=ActionType.DOUBLE_CLICK, mark_id=1), marks
        ).success
        assert ("dblclick", 30.0, 20.0) in page_1.mouse.events

        assert driver.execute_action(
            AgentAction(action=ActionType.RIGHT_CLICK, mark_id=2), marks
        ).success
        assert ("click", 240.0, 120.0, "right") in page_1.mouse.events

        drag_outcome = driver.execute_action(
            AgentAction(action=ActionType.DRAG_AND_DROP, mark_id=1, target_mark_id=2),
            marks,
        )
        assert drag_outcome.success
        assert ("move", 30.0, 20.0) in page_1.mouse.events
        assert ("down",) in page_1.mouse.events
        assert ("move", 240.0, 120.0, {"steps": 10}) in page_1.mouse.events
        assert ("up",) in page_1.mouse.events

        upload_outcome = driver.execute_action(
            AgentAction(
                action=ActionType.UPLOAD_FILE,
                mark_id=3,
                file_paths=[str(avatar_file)],
            ),
            marks,
        )
        assert upload_outcome.success
        assert page_1.uploaded_files == [("#avatar-input", [str(avatar_file.resolve())])]

        dialog_outcome = driver.execute_action(
            AgentAction(
                action=ActionType.HANDLE_DIALOG,
                dialog_action="accept",
                dialog_prompt_text="confirmed",
            ),
            marks,
        )
        assert dialog_outcome.success
        dialog = _FakeDialog()
        page_1.emit("dialog", dialog)
        assert dialog.accepted_with == (True, "confirmed")

        switch_outcome = driver.execute_action(
            AgentAction(action=ActionType.SWITCH_TAB, tab_index=1),
            marks,
        )
        assert switch_outcome.success
        assert driver.page is page_2
        assert page_2.brought_to_front == 1
        assert switch_outcome.url_after == "https://app.example.com/2"

    def test_mock_route_fulfill_abort_and_clear_routes(self) -> None:
        page = _FakePlaywrightPage(has_unroute=False)
        driver = PlaywrightDriver(page, include_screenshots=False)
        observed: list[NetworkRecord] = []
        driver.attach_observer(on_network=observed.append)

        driver.mock_route(
            MockRouteConfig(
                url_pattern="**/api/orders",
                method="POST",
                status=201,
                json_body={"id": 42, "status": "created"},
            )
        )
        assert len(page.routes) == 1
        _pattern, handler = page.routes[0]

        get_route = _FakeRoute("https://app.example.com/api/orders", method="GET", resource_type="xhr")
        handler(get_route)
        assert get_route.fell_back is True
        assert observed == []

        post_route = _FakeRoute("https://app.example.com/api/orders", method="POST", resource_type="xhr")
        handler(post_route)
        assert post_route.fulfilled is not None
        assert post_route.fulfilled["status"] == 201
        assert json.loads(post_route.fulfilled["body"]) == {"id": 42, "status": "created"}
        assert len(observed) == 1
        assert observed[0].source == "mock"
        assert observed[0].status == 201

        driver.mock_route(MockRouteConfig(url_pattern="/api/fail", abort=True))
        _pat2, abort_handler = page.routes[1]
        abort_route = _FakeRoute("https://app.example.com/api/fail", method="GET", resource_type="xhr")
        abort_handler(abort_route)
        assert abort_route.aborted is True
        assert observed[-1].failed is True
        assert observed[-1].source == "mock"

        driver.clear_routes()
        assert page.unroute_all_calls == 1
        assert page.routes == []

    def test_attach_observer_ws_and_backward_compatibility(self) -> None:
        page = _FakePlaywrightPage()
        driver = PlaywrightDriver(page, include_screenshots=False)

        net_records: list[NetworkRecord] = []
        ws_records: list[WebSocketMessageRecord] = []

        # Backward compatible 3-arg call first
        driver.attach_observer(
            on_network=net_records.append,
            on_console_error=lambda _: None,
            on_page_error=lambda _: None,
        )
        # Optional on_ws_message attached afterwards
        driver.attach_observer(on_ws_message=ws_records.append)

        ws = _FakeWebSocket("wss://app.example.com/stream")
        page.emit("websocket", ws)
        ws.emit("framesent", json.dumps({"op": "subscribe", "channel": "orders"}))
        ws.emit("framereceived", b'{"event":"tick","price":12.5}')

        assert len(ws_records) == 2
        assert ws_records[0].direction == "sent"
        assert ws_records[0].payload == {"op": "subscribe", "channel": "orders"}
        assert ws_records[1].direction == "received"
        assert ws_records[1].payload == {"event": "tick", "price": 12.5}
        assert ws_records[1].event_type == "websocket"

    def test_select_in_iframe_resolves_frame_locator(self) -> None:
        page = _FakePlaywrightPage()
        named_frame = _FakeFrame(
            name="checkout_frame",
            url="https://pay.example.com/form",
            elements=[],
            offset=(200.0, 100.0),
            parent_frame=page,
        )
        url_frame = _FakeFrame(
            name="",
            url="https://embed.example.com/region",
            elements=[],
            offset=(50.0, 300.0),
            parent_frame=page,
        )
        url_frame.fail_select_labels.add("us")
        page.frames = [page, named_frame, url_frame]

        driver = PlaywrightDriver(page, include_screenshots=False)
        marks = [
            ElementMark(
                mark_id=1,
                tag="select",
                name="Country",
                selector="#country",
                bbox=BoundingBox(x=220.0, y=140.0, width=140.0, height=30.0),
                frame_path=["checkout_frame"],
            ),
            ElementMark(
                mark_id=2,
                tag="select",
                name="Region",
                selector="#region",
                bbox=BoundingBox(x=70.0, y=320.0, width=120.0, height=28.0),
                frame_path=["https://embed.example.com/region"],
            ),
            ElementMark(
                mark_id=3,
                tag="select",
                name="Main Currency",
                selector="#currency",
                bbox=BoundingBox(x=20.0, y=20.0, width=100.0, height=28.0),
            ),
        ]

        outcome = driver.execute_action(
            AgentAction(action=ActionType.SELECT, mark_id=1, text="Poland"),
            marks,
        )
        assert outcome.success
        assert named_frame.selected_options == [
            ("#country", {"label": "Poland", "value": None, "timeout": 2_000})
        ]
        assert page.selected_options == []
        assert page.evaluate_calls == []

        # Frame matched by URL when frame.name is empty, falling back from label to value.
        outcome_url = driver.execute_action(
            AgentAction(action=ActionType.SELECT, mark_id=2, text="us"),
            marks,
        )
        assert outcome_url.success
        assert url_frame.selected_options == [
            ("#region", {"label": None, "value": "us", "timeout": 10_000})
        ]

        # Main-frame select uses locator-first directly without falling back to coordinate JS.
        outcome_main = driver.execute_action(
            AgentAction(action=ActionType.SELECT, mark_id=3, text="EUR"),
            marks,
        )
        assert outcome_main.success
        assert page.evaluate_calls == []
        assert page.selected_options == [
            ("#currency", {"label": "EUR", "value": None, "timeout": 2_000})
        ]


class TestOllamaAndTokenTelemetry:
    def test_ollama_provider_and_factory(self, sample_snapshot: PageSnapshot) -> None:
        captured: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "model": "llama3.2-vision",
                    "prompt_eval_count": 320,
                    "eval_count": 48,
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(
                            {"action": "click", "mark_id": 3, "reason": "Click login"}
                        ),
                    },
                },
            )

        provider = create_provider(
            ProviderConfig(provider=ProviderName.OLLAMA),
            transport=httpx.MockTransport(handler),
        )
        assert isinstance(provider, OllamaProvider)
        assert isinstance(provider, TokenAwareProvider)
        assert provider.name == "ollama"

        action = provider.decide_action(goal="Login", snapshot=sample_snapshot, history=[])
        assert action.action == ActionType.CLICK
        assert action.mark_id == 3
        assert captured["url"] == "http://localhost:11434/api/chat"
        assert captured["body"]["stream"] is False
        assert isinstance(captured["body"]["format"], dict)
        assert "action" in captured["body"]["format"].get("properties", {})
        assert len(captured["body"]["messages"][1]["images"]) == 1

        usage = provider.last_token_usage
        assert usage is not None
        assert usage.prompt_tokens == 320
        assert usage.completion_tokens == 48
        assert usage.total_tokens == 368
        assert usage.cost_usd == 0.0
        assert usage.provider == "ollama"

    def test_provider_token_usage_and_cost_estimation(self, sample_snapshot: PageSnapshot) -> None:
        assert estimate_cost_usd("gpt-4o-mini", 1_000_000, 1_000_000) == pytest.approx(0.75)
        assert estimate_cost_usd("gpt-4o-mini-2024-07-18", 500_000, 0) == pytest.approx(0.075)
        assert estimate_cost_usd("unknown-local-model", 1000, 500) == 0.0

        def openai_handler(_: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {"message": {"content": json.dumps({"action": "done", "reason": "ok"})}}
                    ],
                    "usage": {
                        "prompt_tokens": 1000,
                        "completion_tokens": 200,
                        "total_tokens": 1200,
                    },
                },
            )

        openai = OpenAIProvider(
            ProviderConfig(provider=ProviderName.OPENAI, model="gpt-4o-mini", api_key="sk-test"),
            transport=httpx.MockTransport(openai_handler),
        )
        assert isinstance(openai, TokenAwareProvider)
        openai.decide_action(goal="g", snapshot=sample_snapshot, history=[])
        openai.decide_action(goal="g", snapshot=sample_snapshot, history=[])
        assert openai.last_token_usage is not None
        assert openai.last_token_usage.total_tokens == 1200
        assert openai.total_token_usage.total_tokens == 2400
        assert openai.total_token_usage.cost_usd > 0.0

        def anthropic_handler(_: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "content": [
                        {"type": "text", "text": json.dumps({"action": "done", "reason": "ok"})}
                    ],
                    "usage": {"input_tokens": 500, "output_tokens": 100},
                },
            )

        anthropic = AnthropicProvider(
            ProviderConfig(provider=ProviderName.ANTHROPIC, api_key="sk-ant-test"),
            transport=httpx.MockTransport(anthropic_handler),
        )
        anthropic.decide_action(goal="g", snapshot=sample_snapshot, history=[])
        assert anthropic.last_token_usage is not None
        assert anthropic.last_token_usage.prompt_tokens == 500
        assert anthropic.last_token_usage.completion_tokens == 100

        def gemini_handler(_: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {
                                "parts": [{"text": json.dumps({"action": "done", "reason": "ok"})}]
                            }
                        }
                    ],
                    "usageMetadata": {
                        "promptTokenCount": 400,
                        "candidatesTokenCount": 50,
                        "totalTokenCount": 450,
                    },
                },
            )

        gemini = GeminiProvider(
            ProviderConfig(provider=ProviderName.GEMINI, api_key="AIza-test"),
            transport=httpx.MockTransport(gemini_handler),
        )
        gemini.decide_action(goal="g", snapshot=sample_snapshot, history=[])
        assert gemini.last_token_usage is not None
        assert gemini.last_token_usage.total_tokens == 450

    def test_ai_driver_propagates_token_usage_and_calls_optional_hook(
        self, fake_driver: FakeBrowserDriver
    ) -> None:
        class _TokenHook:
            def __init__(self) -> None:
                self.usages: list[TokenUsage] = []
                self.steps: list[StepRecord] = []
                self.extractions: list[ExtractionRecord] = []
                self.goals: list[GoalResult] = []

            def on_goal_start(self, goal: str) -> None:
                return None

            def on_step_complete(self, step: StepRecord) -> None:
                self.steps.append(step)

            def on_goal_end(self, result: GoalResult) -> None:
                self.goals.append(result)

            def on_extraction(self, record: ExtractionRecord) -> None:
                self.extractions.append(record)

            def on_token_usage(self, usage: TokenUsage) -> None:
                self.usages.append(usage)

        provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.CLICK, mark_id=3, reason="Click Login"),
                AgentAction(action=ActionType.DONE, reason="Done"),
            ],
            extractions=[{"value": 42}],
            token_usages=[
                TokenUsage(prompt_tokens=100, completion_tokens=20, cost_usd=0.001),
                TokenUsage(prompt_tokens=110, completion_tokens=15, cost_usd=0.0011),
                TokenUsage(prompt_tokens=80, completion_tokens=10, cost_usd=0.0005),
            ],
        )
        hook = _TokenHook()
        ai = AIDriver(
            fake_driver,
            provider,
            config=AgentConfig(step_delay_ms=0),
            hooks=[hook],
        )

        goal_res = ai.achieve("Log in")
        assert goal_res.token_usage is not None
        assert goal_res.token_usage.prompt_tokens == 210
        assert goal_res.token_usage.completion_tokens == 35
        assert goal_res.token_usage.total_tokens == 245
        assert goal_res.token_usage.cost_usd == pytest.approx(0.0021)
        assert hook.steps[0].token_usage is not None
        assert hook.steps[0].token_usage.total_tokens == 120

        val = ai.read("Get count", int)
        assert val == 42
        assert len(hook.extractions) == 1
        assert hook.extractions[0].token_usage is not None
        assert hook.extractions[0].token_usage.total_tokens == 90
        assert len(hook.usages) == 3

        # Backward compatibility: hook WITHOUT on_token_usage must not fail
        class _MinimalHook:
            def on_goal_start(self, goal: str) -> None:
                pass

            def on_step_complete(self, step: StepRecord) -> None:
                pass

            def on_goal_end(self, result: GoalResult) -> None:
                pass

            def on_extraction(self, record: ExtractionRecord) -> None:
                pass

        ai_min = AIDriver(
            fake_driver,
            MockProvider(
                actions=[AgentAction(action=ActionType.DONE, reason="Done")],
                token_usages=[TokenUsage(prompt_tokens=10, completion_tokens=5, total_tokens=15)],
            ),
            config=AgentConfig(step_delay_ms=0),
            hooks=[_MinimalHook()],
        )
        res_min = ai_min.achieve("Minimal hook check")
        assert res_min.completed is True
