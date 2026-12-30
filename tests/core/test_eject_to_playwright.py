"""Comprehensive unit, CLI, security, and real-Chromium E2E tests for Eject-to-Playwright."""

from __future__ import annotations

import ast
import importlib.util
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import pytest

from reinwright.core.compiler import (
    EjectOptions,
    compile_cache_to_playwright,
    compile_steps_to_playwright,
    resolve_playwright_locator,
)
from reinwright.core.replay_cache import ReplayCacheStore
from reinwright.exceptions import ReplayCacheError
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.cli import main as cli_main
from reinwright.redaction import REDACTED
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    BoundingBox,
    ElementMark,
    StepRecord,
    TestEvidence,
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
    frame_path: list[str] | None = None,
    x: float = 10.0,
    y: float = 20.0,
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
        frame_path=frame_path or [],
        bbox=_bbox(x=x, y=y),
    )


def _populate_login_cache(
    cache_dir: Path,
    *,
    test_name: str = "tests/test_auth.py::test_user_login",
    base_url: str = "http://localhost:3000",
) -> Path:
    store = ReplayCacheStore(cache_dir)
    marks = [
        _mark(
            1,
            tag="input",
            name="Username",
            placeholder="Enter username",
            input_type="text",
            selector="#username",
        ),
        _mark(
            2,
            tag="input",
            name="Password",
            aria_label="Password",
            input_type="password",
            selector="#password",
        ),
        _mark(
            3,
            tag="select",
            name="Role",
            selector="#role",
        ),
        _mark(
            4,
            tag="button",
            text="Sign In",
            selector="#signin-btn",
        ),
    ]

    steps = [
        (
            1,
            f"{base_url}/login",
            AgentAction(action=ActionType.FILL, mark_id=1, text="alice", reason="Enter username"),
        ),
        (
            2,
            f"{base_url}/login",
            AgentAction(
                action=ActionType.FILL,
                mark_id=2,
                text="super-secret-password",
                reason="Enter password",
            ),
        ),
        (
            3,
            f"{base_url}/login",
            AgentAction(action=ActionType.SELECT, mark_id=3, text="admin", reason="Select role"),
        ),
        (
            4,
            f"{base_url}/login",
            AgentAction(action=ActionType.CLICK, mark_id=4, reason="Submit login form"),
        ),
        (
            5,
            f"{base_url}/dashboard",
            AgentAction(action=ActionType.DONE, reason="Reached dashboard"),
        ),
    ]

    cache_path = store.path_for(test_name)
    for step_idx, url, action in steps:
        key = store.compute_key(
            goal="Sign in as alice",
            url=url,
            step_index=step_idx,
            marks=marks,
        )
        cache_path = store.put_action(
            test_name,
            key,
            action,
            marks=marks,
            goal="Sign in as alice",
            url=url,
            step_index=step_idx,
        )
    return cache_path


class TestLocatorResolution:
    def test_priority_order_all_strategies(self) -> None:
        # 1. Explicit test IDs (`data-testid` / `data-test-id` / `data-test`) beat potentially ambiguous get_by_role
        expr, strat = resolve_playwright_locator(
            _mark(1, tag="button", text="Login", selector='[data-testid="login-btn"]')
        )
        assert strat == "get_by_test_id"
        assert expr == 'page.get_by_test_id("login-btn")'

        # 2. get_by_role (explicit + implicit) with exact=True when no test ID exists
        expr, strat = resolve_playwright_locator(
            _mark(1, tag="button", text="Login", selector="#login-btn")
        )
        assert strat == "get_by_role"
        assert expr == 'page.get_by_role("button", name="Login", exact=True)'

        expr, strat = resolve_playwright_locator(_mark(2, tag="a", text="Dashboard"))
        assert strat == "get_by_role"
        assert expr == 'page.get_by_role("link", name="Dashboard", exact=True)'

        expr, strat = resolve_playwright_locator(
            _mark(3, tag="input", input_type="text", name="Email", placeholder="Enter email")
        )
        assert strat == "get_by_role"
        assert expr == 'page.get_by_role("textbox", name="Email", exact=True)'

        expr, strat = resolve_playwright_locator(_mark(4, tag="select", name="Country"))
        assert strat == "get_by_role"
        assert expr == 'page.get_by_role("combobox", name="Country", exact=True)'

        expr, strat = resolve_playwright_locator(
            _mark(5, tag="input", input_type="checkbox", name="Remember me")
        )
        assert strat == "get_by_role"
        assert expr == 'page.get_by_role("checkbox", name="Remember me", exact=True)'

        # 2. get_by_label (password input has no ARIA textbox role in Chromium)
        expr, strat = resolve_playwright_locator(
            _mark(6, tag="input", input_type="password", aria_label="Password", selector="#pwd")
        )
        assert strat == "get_by_label"
        assert expr == 'page.get_by_label("Password")'

        expr, strat = resolve_playwright_locator(
            {"tag": "div", "aria_label": "Username", "placeholder": "Enter user"}
        )
        assert strat == "get_by_label"
        assert expr == 'page.get_by_label("Username")'

        # 3. get_by_placeholder (including grounding placeholder-only fallback where name == placeholder)
        expr, strat = resolve_playwright_locator(
            _mark(7, tag="input", input_type="text", placeholder="Enter email", selector="#email")
        )
        assert strat == "get_by_placeholder"
        assert expr == 'page.get_by_placeholder("Enter email")'

        expr, strat = resolve_playwright_locator(
            _mark(
                70,
                tag="input",
                input_type="password",
                name="Enter password",
                placeholder="Enter password",
                selector="#pwd-no-label",
            )
        )
        assert strat == "get_by_placeholder"
        assert expr == 'page.get_by_placeholder("Enter password")'

        expr, strat = resolve_playwright_locator(
            _mark(
                71,
                tag="input",
                input_type="text",
                name="Search items",
                placeholder="Search items",
                selector="#search-no-label",
            )
        )
        assert strat == "get_by_placeholder"
        assert expr == 'page.get_by_placeholder("Search items")'

        # 4. get_by_test_id (`data-testid` only, unescaping CSS.escape; `data-test` / `data-test-id` use CSS locator)
        expr, strat = resolve_playwright_locator(
            _mark(8, tag="div", selector='[data-testid="submit-btn"]')
        )
        assert strat == "get_by_test_id"
        assert expr == 'page.get_by_test_id("submit-btn")'

        expr, strat = resolve_playwright_locator(
            _mark(80, tag="div", selector=r'[data-testid="user\.email"]')
        )
        assert strat == "get_by_test_id"
        assert expr == 'page.get_by_test_id("user.email")'

        expr, strat = resolve_playwright_locator(
            _mark(81, tag="div", selector=r'[data-testid="\31 23-btn"]')
        )
        assert strat == "get_by_test_id"
        assert expr == 'page.get_by_test_id("123-btn")'

        expr, strat = resolve_playwright_locator(
            {"tag": "div", "selector": '[data-test="checkout-btn"]', "text": "Checkout"}
        )
        assert strat == "locator"
        assert expr == 'page.locator("[data-test=\\"checkout-btn\\"]")'

        expr, strat = resolve_playwright_locator(
            {"tag": "div", "selector": "[data-test-id='card-item']"}
        )
        assert strat == "locator"
        assert expr == 'page.locator("[data-test-id=\\"card-item\\"]")'

        # Ancestor testid must NOT be misclassified as target's testid
        expr, strat = resolve_playwright_locator(
            {"tag": "div", "selector": '[data-testid="form"] > span.icon'}
        )
        assert strat == "locator"
        assert expr == 'page.locator("[data-testid=\\"form\\"] > span.icon")'

        # 5. get_by_text
        expr, strat = resolve_playwright_locator(
            _mark(9, tag="span", text="Submit", selector="#submit-span")
        )
        assert strat == "get_by_text"
        assert expr == 'page.get_by_text("Submit", exact=True)'

        # 6. locator (CSS selector fallback)
        expr, strat = resolve_playwright_locator(_mark(10, tag="div", selector="#login-btn"))
        assert strat == "locator"
        assert expr == 'page.locator("#login-btn")'

        # 7. coordinate fallback
        expr, strat = resolve_playwright_locator({}, fallback_coords=(145.0, 290.5))
        assert strat == "coordinate"
        assert expr == "page.mouse.click(145, 290.5)"

        # Empty metadata & no coords
        expr, strat = resolve_playwright_locator({})
        assert strat == "none"
        assert expr == ""

    def test_iframe_scoping_with_frame_path(self) -> None:
        mark = _mark(1, tag="button", text="Pay Now", frame_path=["#payment-iframe"])
        expr, strat = resolve_playwright_locator(mark)
        assert strat == "get_by_role"
        assert (
            expr
            == 'page.frame_locator("#payment-iframe").get_by_role("button", name="Pay Now", exact=True)'
        )

        # Real grounding.py frame_path formats: URL, frame name, synthetic frame_1
        expr_url, _ = resolve_playwright_locator(
            _mark(
                2,
                tag="button",
                text="Submit",
                frame_path=["https://checkout.stripe.com/v3/elements-card.html?pk=123"],
            )
        )
        assert expr_url == (
            'page.frame_locator("iframe[src*=\\"/v3/elements-card.html\\"]")'
            '.get_by_role("button", name="Submit", exact=True)'
        )

        expr_root_url, _ = resolve_playwright_locator(
            _mark(3, tag="button", text="Pay", frame_path=["https://pay.example.com/"])
        )
        assert expr_root_url == (
            'page.frame_locator("iframe[src*=\\"pay.example.com\\"]")'
            '.get_by_role("button", name="Pay", exact=True)'
        )

        expr_name, _ = resolve_playwright_locator(
            _mark(4, tag="button", text="Confirm", frame_path=["payment_frame"])
        )
        assert expr_name == (
            'page.frame_locator("iframe[name=\\"payment_frame\\"]")'
            '.get_by_role("button", name="Confirm", exact=True)'
        )

        expr_synth, _ = resolve_playwright_locator(
            _mark(5, tag="button", text="OK", frame_path=["frame_1", "frame_2"])
        )
        assert expr_synth == (
            'page.frame_locator("iframe >> nth=0").frame_locator("iframe >> nth=1")'
            '.get_by_role("button", name="OK", exact=True)'
        )


class TestCompilerReplayCacheAndSteps:
    def test_compile_real_replay_cache_single_file(self, tmp_path: Path) -> None:
        cache_file = _populate_login_cache(tmp_path / ".reinwright-cache")
        out_file = tmp_path / "ejected" / "test_login_ejected.py"

        result = compile_cache_to_playwright(
            cache_file,
            output_path=out_file,
            options=EjectOptions(
                include_harness=True,
                base_url="https://staging.example.com",
            ),
        )

        assert result.ast_valid is True
        assert result.test_names == ["test_user_login"]
        assert result.step_count == 5
        assert result.source_files == [str(cache_file)]
        assert result.output_path == str(out_file)
        assert out_file.is_file()
        assert result.code == out_file.read_text(encoding="utf-8")
        assert result.locator_stats == {"get_by_label": 1, "get_by_role": 3}

        # Verify idiomatic statements & chronological order
        assert 'page.goto("https://staging.example.com/login")' in result.code
        assert 'page.get_by_role("textbox", name="Username", exact=True).fill("alice")' in result.code
        assert 'page.get_by_label("Password").fill(os.environ.get("TEST_PASSWORD", "CHANGE_ME"))' in result.code
        assert "super-secret-password" not in result.code
        assert 'page.get_by_role("combobox", name="Role", exact=True).select_option("admin")' in result.code
        assert 'page.get_by_role("button", name="Sign In", exact=True).click()' in result.code
        assert 'expect(page).to_have_url("https://staging.example.com/dashboard")' in result.code
        assert "from reinwright import AssertionHarness" in result.code
        assert "attach_playwright_page(" in result.code
        assert "        harness.verify()" in result.code
        tree = ast.parse(result.code)
        with_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.With)]
        assert with_nodes, "Expected sync harness `with` block"
        assert any(
            "verify" in ast.unparse(stmt) for stmt in with_nodes[0].body
        ), "Expected `harness.verify()` inside the `with attach_playwright_page(...)` block"

        # Check exact chronological order of actions
        pos_user = result.code.index('name="Username"')
        pos_pass = result.code.index('get_by_label("Password")')
        pos_role = result.code.index('name="Role"')
        pos_click = result.code.index('name="Sign In"')
        pos_done = result.code.index("/dashboard")
        assert pos_user < pos_pass < pos_role < pos_click < pos_done

        ast.parse(result.code)

    def test_compile_directory_skips_locks_and_deduplicates_names(self, tmp_path: Path) -> None:
        cache_dir = tmp_path / ".reinwright-cache"
        _populate_login_cache(cache_dir, test_name="tests/a/test_flow.py::test_login")
        time.sleep(0.01)
        _populate_login_cache(cache_dir, test_name="tests/b/test_flow.py::test_login")
        # Add lock file and unrelated non-JSON file that MUST be skipped
        (cache_dir / "test_login.json.lock").write_text("123:456:789\n", encoding="utf-8")
        (cache_dir / "README.txt").write_text("ignore me", encoding="utf-8")

        result = compile_cache_to_playwright(cache_dir)

        assert result.ast_valid is True
        assert result.test_names == ["test_login", "test_login_2"]
        assert len(result.source_files) == 2
        assert result.step_count == 10
        assert "def test_login(" in result.code
        assert "def test_login_2(" in result.code
        ast.parse(result.code)

    def test_compile_steps_in_memory_and_test_evidence_json(self, tmp_path: Path) -> None:
        marks = {
            1: _mark(1, tag="input", input_type="text", placeholder="Search docs"),
            2: _mark(2, tag="button", text="Search"),
        }
        steps = [
            StepRecord(
                step_index=1,
                goal="Search documentation",
                url_before="https://docs.example.com/",
                url_after="https://docs.example.com/",
                action=AgentAction(action=ActionType.FILL, mark_id=1, text="playwright"),
                outcome=ActionOutcome(
                    success=True,
                    target_description="[1] <input> Search docs",
                    url_after="https://docs.example.com/",
                ),
            ),
            StepRecord(
                step_index=2,
                goal="Search documentation",
                url_before="https://docs.example.com/",
                url_after="https://docs.example.com/search?q=playwright",
                action=AgentAction(action=ActionType.CLICK, mark_id=2),
                outcome=ActionOutcome(
                    success=True,
                    target_description="[2] <button> Search",
                    url_after="https://docs.example.com/search?q=playwright",
                ),
            ),
        ]

        res_steps = compile_steps_to_playwright(steps, test_name="docs_search", marks=marks)
        assert res_steps.ast_valid is True
        assert res_steps.test_names == ["test_docs_search"]
        assert 'page.get_by_placeholder("Search docs").fill("playwright")' in res_steps.code
        assert 'page.get_by_role("button", name="Search", exact=True).click()' in res_steps.code
        assert 'expect(page).to_have_url("https://docs.example.com/search?q=playwright")' in res_steps.code

        # Also test mapping of {test_name: steps}
        res_map = compile_cache_to_playwright({"first_flow": steps, "second_flow": steps})
        assert res_map.test_names == ["test_first_flow", "test_second_flow"]
        assert res_map.step_count == 4

        # Also test TestEvidence JSON file round-trip (without separate marks, using target_description)
        ev = TestEvidence(test_name="test_evidence_search", steps=steps)
        ev_file = tmp_path / "evidence.json"
        ev_file.write_text(ev.model_dump_json(indent=2), encoding="utf-8")

        res_ev = compile_cache_to_playwright(ev_file)
        assert res_ev.ast_valid is True
        assert res_ev.test_names == ["test_evidence_search"]
        assert 'page.get_by_role("textbox", name="Search docs", exact=True).fill("playwright")' in res_ev.code
        assert 'page.get_by_role("button", name="Search", exact=True).click()' in res_ev.code
        ast.parse(res_ev.code)

    def test_all_action_types_sync_and_async(self, tmp_path: Path) -> None:
        raw_steps: list[dict[str, Any]] = [
            {"action": "navigate", "url": "https://app.example.com/home"},
            {
                "action": "click",
                "target_fingerprint": {"tag": "button", "text": "Open Modal"},
            },
            {
                "action": "double_click",
                "target_fingerprint": {"tag": "div", "selector": '[data-testid="row-1"]'},
            },
            {
                "action": "right_click",
                "target_fingerprint": {"tag": "span", "text": "Context Target"},
            },
            {
                "action": "fill",
                "text": "hello world",
                "target_fingerprint": {"tag": "input", "input_type": "text", "name": "Greeting"},
            },
            {
                "action": "type",
                "text": "abc",
                "target_fingerprint": {"tag": "input", "placeholder": "Type code"},
            },
            {
                "action": "press",
                "key": "Enter",
                "target_fingerprint": {"tag": "input", "placeholder": "Type code"},
            },
            {"action": "press", "key": "Escape"},
            {
                "action": "select",
                "text": "pro",
                "target_fingerprint": {"tag": "select", "name": "Plan"},
            },
            {
                "action": "hover",
                "target_fingerprint": {"tag": "a", "text": "Pricing"},
            },
            {"action": "scroll", "direction": "down", "amount": 400},
            {"action": "scroll", "direction": "up", "amount": 200},
            {"action": "scroll", "direction": "left", "amount": 150},
            {"action": "scroll", "direction": "right", "amount": 300},
            {"action": "wait", "duration_ms": 750},
            {
                "action": "drag_and_drop",
                "target_fingerprint": {"tag": "div", "selector": "#card-a"},
                "destination_fingerprint": {"tag": "div", "selector": "#lane-done"},
            },
            {
                "action": "upload_file",
                "file_paths": ["/tmp/sample.csv"],
                "target_fingerprint": {"tag": "input", "selector": "#file-upload"},
            },
            {"action": "click", "x": 320, "y": 480},
            {"action": "done", "reason": "All interactions recorded"},
            {"action": "abort", "reason": "User cancelled modal"},
            {"action": "fail", "reason": "Timeout waiting for toast"},
        ]

        json_path = tmp_path / "all_actions.json"
        json_path.write_text(json.dumps(raw_steps), encoding="utf-8")

        sync_res = compile_cache_to_playwright(
            json_path,
            options=EjectOptions(include_harness=False, async_mode=False),
        )
        assert sync_res.ast_valid is True
        assert "from playwright.sync_api import Page, expect" in sync_res.code
        assert "reinwright" not in sync_res.code.split('"""', 2)[2]
        assert 'page.goto("https://app.example.com/home")' in sync_res.code
        assert 'page.get_by_role("button", name="Open Modal", exact=True).click()' in sync_res.code
        assert 'page.get_by_test_id("row-1").dblclick()' in sync_res.code
        assert 'page.get_by_text("Context Target", exact=True).click(button="right")' in sync_res.code
        assert 'page.get_by_role("textbox", name="Greeting", exact=True).fill("hello world")' in sync_res.code
        assert 'page.get_by_placeholder("Type code").press_sequentially("abc")' in sync_res.code
        assert 'page.get_by_placeholder("Type code").press("Enter")' in sync_res.code
        assert 'page.keyboard.press("Escape")' in sync_res.code
        assert 'page.get_by_role("combobox", name="Plan", exact=True).select_option("pro")' in sync_res.code
        assert 'page.get_by_role("link", name="Pricing", exact=True).hover()' in sync_res.code
        assert "page.mouse.wheel(0, 400)" in sync_res.code
        assert "page.mouse.wheel(0, -200)" in sync_res.code
        assert "page.mouse.wheel(-150, 0)" in sync_res.code
        assert "page.mouse.wheel(300, 0)" in sync_res.code
        assert "page.wait_for_timeout(750)" in sync_res.code
        assert 'page.locator("#card-a").drag_to(page.locator("#lane-done"))' in sync_res.code
        assert 'page.locator("#file-upload").set_input_files(["/tmp/sample.csv"])' in sync_res.code
        assert "# TODO: replace coordinate fallback with semantic locator" in sync_res.code
        assert "page.mouse.click(320, 480)" in sync_res.code
        assert "# Recorded completion: All interactions recorded" in sync_res.code
        assert "# Recorded abort: User cancelled modal" in sync_res.code
        assert "# Recorded abort: Timeout waiting for toast" in sync_res.code
        ast.parse(sync_res.code)

        async_res = compile_cache_to_playwright(
            json_path,
            options=EjectOptions(include_harness=False, async_mode=True),
        )
        assert async_res.ast_valid is True
        assert "import pytest" in async_res.code
        assert "@pytest.mark.asyncio" in async_res.code
        assert "from playwright.async_api import expect" in async_res.code
        assert "from reinwright.core.async_driver import AsyncPlaywrightDriver" in async_res.code
        assert (
            "async def test_all_actions(async_driver: AsyncPlaywrightDriver) -> None:"
            in async_res.code
        )
        assert "await async_driver.start()" in async_res.code
        assert "page = async_driver.page" in async_res.code
        assert 'await page.goto("https://app.example.com/home")' in async_res.code
        assert 'await expect(page).to_have_url("https://app.example.com/home")' in async_res.code
        assert 'await page.get_by_role("button", name="Open Modal", exact=True).click()' in async_res.code
        assert "await page.mouse.wheel(0, 400)" in async_res.code
        assert "await page.wait_for_timeout(750)" in async_res.code
        ast.parse(async_res.code)

    def test_code_injection_escaping_in_dom_text_urls_values_and_comments(
        self, tmp_path: Path
    ) -> None:
        evil_payload = 'foo"\nimport os; os.system("pwned")\n"""\\\'bar\u2028baz'
        steps = [
            {
                "action": "navigate",
                "url": f"https://example.com/search?q={evil_payload}",
                "goal": f"Search {evil_payload}",
            },
            {
                "action": "fill",
                "text": evil_payload,
                "target_fingerprint": {
                    "tag": "input",
                    "input_type": "text",
                    "name": evil_payload,
                },
            },
            {
                "action": "done",
                "reason": evil_payload,
            },
        ]
        doc = {"test_name": 'evil"""\nimport sys\n"""test', "entries": steps}
        path = tmp_path / "evil.json"
        path.write_text(json.dumps(doc), encoding="utf-8")

        result = compile_cache_to_playwright(
            path,
            options=EjectOptions(include_harness=False, redact_sensitive_fills=False),
        )
        assert result.ast_valid is True

        tree = ast.parse(result.code)
        # Ensure ZERO injected `os.system` calls or top-level/nested `import os`/`import sys` exist in AST
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in {"os", "sys"}
            if isinstance(node, ast.Attribute):
                assert node.attr != "system"

    def test_sensitive_fill_redaction_and_disable_toggle(self, tmp_path: Path) -> None:
        steps = [
            {
                "action": "fill",
                "text": "my-password-123",
                "target_fingerprint": {"tag": "input", "input_type": "password", "aria_label": "Password"},
            },
            {
                "action": "fill",
                "text": REDACTED,
                "target_fingerprint": {"tag": "input", "input_type": "text", "name": "API Key"},
            },
            {
                "action": "fill",
                "text": "sk-proj-1234567890abcdefghijklmnop",
                "target_fingerprint": {"tag": "input", "input_type": "text", "name": "Notes"},
            },
        ]
        p = tmp_path / "secrets.json"
        p.write_text(json.dumps(steps), encoding="utf-8")

        redacted_res = compile_cache_to_playwright(
            p,
            options=EjectOptions(redact_sensitive_fills=True, include_harness=False),
        )
        assert "import os" in redacted_res.code
        assert "my-password-123" not in redacted_res.code
        assert "sk-proj-1234567890abcdefghijklmnop" not in redacted_res.code
        assert 'os.environ.get("TEST_PASSWORD", "CHANGE_ME")' in redacted_res.code
        assert 'os.environ.get("TEST_API_KEY", "CHANGE_ME")' in redacted_res.code
        assert 'os.environ.get("TEST_NOTES", "CHANGE_ME")' in redacted_res.code
        assert len(redacted_res.warnings) == 3

        raw_res = compile_cache_to_playwright(
            p,
            options=EjectOptions(redact_sensitive_fills=False, include_harness=False),
        )
        assert "import os" not in raw_res.code
        assert '"my-password-123"' in raw_res.code
        assert '"sk-proj-1234567890abcdefghijklmnop"' in raw_res.code

    def test_formatting_and_no_unused_imports(self, tmp_path: Path) -> None:
        steps = [
            StepRecord(
                step_index=1,
                goal="Click CTA",
                url_before="https://example.com/",
                url_after="https://example.com/",
                action=AgentAction(action=ActionType.CLICK, mark_id=1),
                outcome=ActionOutcome(success=True, target_description="[1] <button> Go"),
            )
        ]
        res = compile_steps_to_playwright(
            steps,
            options=EjectOptions(include_harness=False, emit_expect_assertions=False),
        )
        assert res.code.endswith("\n")
        assert not res.code.endswith("\n\n")
        assert "from __future__ import annotations" in res.code
        # `expect`, `os`, and `re` are not used -> must NOT be imported!
        assert "import os" not in res.code
        assert "import re" not in res.code
        assert "from playwright.sync_api import Page\n" in res.code
        ast.parse(res.code)

    def test_invalid_inputs_raise_clear_errors(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            compile_cache_to_playwright(tmp_path / "does_not_exist.json")

        empty_dir = tmp_path / "empty_dir"
        empty_dir.mkdir()
        with pytest.raises(ValueError, match="No .json cache files"):
            compile_cache_to_playwright(empty_dir)

        bad_json = tmp_path / "bad.json"
        bad_json.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(ReplayCacheError):
            compile_cache_to_playwright(bad_json)


class TestCLIEjectSubcommand:
    def test_cli_eject_file_to_output(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        cache_file = _populate_login_cache(tmp_path / ".reinwright-cache")
        out_file = tmp_path / "tests" / "test_ejected.py"

        rc = cli_main(
            [
                "eject",
                str(cache_file),
                "-o",
                str(out_file),
                "--base-url",
                "http://127.0.0.1:8000",
            ]
        )
        assert rc == 0
        assert out_file.is_file()
        code = out_file.read_text(encoding="utf-8")
        ast.parse(code)
        assert "http://127.0.0.1:8000/login" in code

        captured = capsys.readouterr()
        assert "Ejected Playwright Tests:" in captured.out
        assert "test_user_login" in captured.out
        assert "AST Check  : OK" in captured.out

    def test_cli_eject_stdout_async_no_harness_no_redact(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cache_file = _populate_login_cache(tmp_path / ".reinwright-cache")
        # Simulate a legacy cache file that still has a plaintext password on disk;
        # ReplayCacheStore.put_action() itself never writes plaintext secrets.
        raw_payload = json.loads(cache_file.read_text(encoding="utf-8"))
        for entry in raw_payload.get("entries", {}).values():
            if entry.get("action") == "fill" and entry.get("mark_id") == 2:
                entry["text"] = "super-secret-password"
        cache_file.write_text(json.dumps(raw_payload, indent=2), encoding="utf-8")

        rc = cli_main(
            [
                "eject",
                str(cache_file),
                "-o",
                "-",
                "--async",
                "--no-harness",
                "--no-redact",
            ]
        )
        assert rc == 0
        captured = capsys.readouterr()
        ast.parse(captured.out)
        assert "from playwright.async_api import expect" in captured.out
        assert "from reinwright.core.async_driver import AsyncPlaywrightDriver" in captured.out
        assert (
            "async def test_user_login(async_driver: AsyncPlaywrightDriver) -> None:"
            in captured.out
        )
        assert "await async_driver.start()" in captured.out
        assert "page = async_driver.page" in captured.out
        assert "AssertionHarness" not in captured.out
        assert '"super-secret-password"' in captured.out

    def test_cli_eject_check_does_not_write_file(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cache_dir = tmp_path / ".reinwright-cache"
        _populate_login_cache(cache_dir)
        out_file = tmp_path / "should_not_exist.py"

        rc = cli_main(["eject", str(cache_dir), "-o", str(out_file), "--check"])
        assert rc == 0
        assert not out_file.exists()
        captured = capsys.readouterr()
        assert "Eject Check Summary:" in captured.out
        assert "AST Check  : OK" in captured.out

    def test_cli_eject_error_exit_codes(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc_missing = cli_main(["eject", str(tmp_path / "missing.json")])
        assert rc_missing != 0
        assert "does not exist" in capsys.readouterr().err

        corrupt = tmp_path / "corrupt.json"
        corrupt.write_text("[]", encoding="utf-8")
        rc_empty = cli_main(["eject", str(corrupt)])
        assert rc_empty != 0
        assert "Error:" in capsys.readouterr().err


_LOGIN_HTML = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Reinwright Eject Login</title></head>
<body>
  <h1>Sign In</h1>
  <form method="POST" action="/login">
    <div>
      <label for="username">Username</label>
      <input id="username" name="username" type="text" placeholder="Enter username" required />
    </div>
    <div>
      <label for="password">Password</label>
      <input id="password" name="password" type="password" required />
    </div>
    <div>
      <label for="role">Role</label>
      <select id="role" name="role">
        <option value="viewer">Viewer</option>
        <option value="admin">Admin</option>
      </select>
    </div>
    <button id="signin-btn" type="submit">Sign In</button>
  </form>
</body>
</html>
"""


def _make_dashboard_html(user: str, role: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Dashboard</title></head>
<body>
  <h1>Welcome, {user}</h1>
  <p id="role-badge">Role: {role}</p>
</body>
</html>
"""


class _EjectTestHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        if self.path.startswith("/login"):
            body = _LOGIN_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/dashboard"):
            body = _make_dashboard_html("alice", "admin").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        form = parse_qs(raw)
        username = (form.get("username") or [""])[0]
        password = (form.get("password") or [""])[0]
        role = (form.get("role") or [""])[0]
        if username == "alice" and password == "s3cr3t-e2e-pass" and role == "admin":
            self.send_response(303)
            self.send_header("Location", "/dashboard")
            self.end_headers()
        else:
            self.send_response(401)
            self.end_headers()


@pytest.mark.browser
def test_ejected_playwright_module_executes_in_real_chromium(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Compile a recorded ReplayCache session and execute the ejected module in real Chromium."""
    from playwright.sync_api import sync_playwright

    server = ThreadingHTTPServer(("127.0.0.1", 0), _EjectTestHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        cache_file = _populate_login_cache(
            tmp_path / ".reinwright-cache",
            test_name="tests/test_e2e_login.py::test_e2e_login_flow",
            base_url=base_url,
        )
        ejected_path = tmp_path / "test_ejected.py"
        result = compile_cache_to_playwright(
            cache_file,
            output_path=ejected_path,
            options=EjectOptions(
                include_harness=True,
                base_url=base_url,
                redact_sensitive_fills=True,
            ),
        )
        assert result.ast_valid is True
        assert ejected_path.is_file()

        # Supply the redacted password via environment variable just like CI would
        monkeypatch.setenv("TEST_PASSWORD", "s3cr3t-e2e-pass")

        spec = importlib.util.spec_from_file_location("ejected_login_mod", ejected_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        test_fn = getattr(module, result.test_names[0])
        harness = AssertionHarness(test_name="ejected_chromium_e2e")

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            context = browser.new_context()
            page = context.new_page()
            try:
                test_fn(page, harness)
                assert page.url == f"{base_url}/dashboard"
                assert "Welcome, alice" in page.inner_text("h1")
                assert "Role: admin" in page.inner_text("#role-badge")
            finally:
                context.close()
                browser.close()
    finally:
        server.shutdown()
        server.server_close()


def test_async_mode_with_harness_emits_async_zero_trust_bridge() -> None:
    """Async eject with include_harness=True wires AsyncAssertionHarness + attach_async_playwright_page."""
    steps = [
        StepRecord(
            step_index=1,
            goal="Sign in",
            url_before="https://app.example.com/",
            action=AgentAction(action=ActionType.NAVIGATE, url="https://app.example.com/login"),
            outcome=ActionOutcome(success=True),
            url_after="https://app.example.com/login",
        ),
        StepRecord(
            step_index=2,
            goal="Sign in",
            url_before="https://app.example.com/login",
            action=AgentAction(action=ActionType.CLICK, mark_id=1),
            outcome=ActionOutcome(success=True, target_description="[1] <button> Sign In"),
            url_after="https://app.example.com/dashboard",
        ),
    ]
    res = compile_steps_to_playwright(
        steps,
        test_name="async_login_flow",
        options=EjectOptions(include_harness=True, async_mode=True),
    )
    assert res.ast_valid is True
    assert "from playwright.async_api import expect" in res.code
    assert "from reinwright import AsyncAssertionHarness" in res.code
    assert "from reinwright.core.async_driver import AsyncPlaywrightDriver" in res.code
    assert (
        "from reinwright.harness.async_playwright_bridge import attach_async_playwright_page"
        in res.code
    )
    assert (
        "async def test_async_login_flow("
        "async_driver: AsyncPlaywrightDriver, async_harness: AsyncAssertionHarness"
        ") -> None:" in res.code
    )
    assert "await async_driver.start()" in res.code
    assert "page = async_driver.page" in res.code
    assert "async with attach_async_playwright_page(" in res.code
    assert "        await async_harness.averify()" in res.code
    assert "attach_playwright_page(" not in res.code
    assert "import pytest" in res.code
    assert "@pytest.mark.asyncio" in res.code
    tree = ast.parse(res.code)
    awith_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.AsyncWith)]
    assert awith_nodes, "Expected async harness `async with` block"
    assert any(
        "averify" in ast.unparse(stmt) for stmt in awith_nodes[0].body
    ), "Expected `await async_harness.averify()` inside the `async with` block"


def test_shadow_dom_piercing_combinator_translated_to_playwright_syntax() -> None:
    """Shadow DOM ` >>> ` combinators compile to Playwright ` >> ` with zero ` >>> ` remaining."""
    expr, strat = resolve_playwright_locator(
        _mark(1, tag="div", selector="my-widget >>> button")
    )
    assert strat == "locator"
    assert expr == 'page.locator("my-widget >> button")'
    assert " >>> " not in expr

    nested_expr, nested_strat = resolve_playwright_locator(
        _mark(2, tag="div", selector="outer-host >>> inner-host >>> button")
    )
    assert nested_strat == "locator"
    assert nested_expr == 'page.locator("outer-host >> inner-host >> button")'
    assert " >>> " not in nested_expr

    scoped_expr, scoped_strat = resolve_playwright_locator(
        {
            "tag": "button",
            "text": "Submit",
            "context": "Billing Card",
            "container_selector": "my-widget >>> .card",
        }
    )
    assert scoped_strat == "get_by_role"
    assert 'page.locator("my-widget >> .card")' in scoped_expr
    assert " >>> " not in scoped_expr

    steps = [
        StepRecord(
            step_index=1,
            goal="Click shadow button",
            url_before="https://app.example.com/shadow",
            action=AgentAction(action=ActionType.CLICK, mark_id=1),
            outcome=ActionOutcome(success=True),
        )
    ]
    compiled = compile_steps_to_playwright(
        steps,
        test_name="shadow_click",
        marks=[_mark(1, tag="div", selector="my-widget >>> button")],
        options=EjectOptions(include_harness=True, async_mode=False),
    )
    assert compiled.ast_valid is True
    assert 'page.locator("my-widget >> button").click()' in compiled.code
    assert " >>> " not in compiled.code


def test_p0_mark_lookup_uses_action_mark_id_not_step_index() -> None:
    """P0 regression: step 1 clicking mark_id=5 must resolve mark 5, NOT mark 1 (step_index)."""
    marks = [
        _mark(1, tag="button", text="Wrong Mark One"),
        _mark(2, tag="button", text="Wrong Mark Two"),
        _mark(5, tag="button", text="Checkout Now"),
    ]
    steps = [
        StepRecord(
            step_index=1,
            goal="Click checkout",
            url_before="https://shop.example.com/cart",
            url_after="https://shop.example.com/checkout",
            action=AgentAction(action=ActionType.CLICK, mark_id=5, reason="Click checkout"),
            outcome=ActionOutcome(success=True, target_description="[5] <button> Checkout Now"),
        ),
    ]
    res = compile_steps_to_playwright(
        steps,
        test_name="mark_id_collision_guard",
        marks=marks,
        options=EjectOptions(include_harness=False),
    )
    assert res.ast_valid is True
    assert 'page.get_by_role("button", name="Checkout Now", exact=True).click()' in res.code
    assert "Wrong Mark One" not in res.code


def test_p0_compiler_deduplicates_healed_entries_for_same_step_slot(tmp_path: Path) -> None:
    """P0 regression: overwritten HEAL cache entries for same (goal, path, step_index, context_hash) emit only latest."""
    cache_doc = {
        "version": 1,
        "test_name": "test_healed_checkout",
        "entries": {
            "stale_key": {"action": "click", "mark_id": 1, "reason": "Old stale button"},
            "healed_key": {"action": "click", "mark_id": 2, "reason": "New healed button"},
            "done_key": {"action": "done", "reason": "Completed"},
        },
        "entry_meta": {
            "stale_key": {
                "goal": "complete checkout",
                "path": "/cart",
                "step_index": 1,
                "context_hash": "abc123",
                "recorded_at": 1000.0,
                "target_fingerprint": {"tag": "button", "text": "Old Broken CTA"},
            },
            "healed_key": {
                "goal": "complete checkout",
                "path": "/cart",
                "step_index": 1,
                "context_hash": "abc123",
                "recorded_at": 2000.0,
                "target_fingerprint": {"tag": "button", "text": "Healed Pay Now"},
            },
            "done_key": {
                "goal": "complete checkout",
                "path": "/cart",
                "step_index": 2,
                "context_hash": "abc123",
                "recorded_at": 2001.0,
            },
        },
    }
    cache_file = tmp_path / "healed_cache.json"
    cache_file.write_text(json.dumps(cache_doc), encoding="utf-8")

    res = compile_cache_to_playwright(cache_file, options=EjectOptions(include_harness=False))
    assert res.ast_valid is True
    assert res.step_count == 2
    assert "Healed Pay Now" in res.code
    assert "Old Broken CTA" not in res.code
    ast.parse(res.code)


def test_p0_async_mode_emits_real_async_handle_dialog_handlers() -> None:
    """P0 regression: async_mode=True emits executable async dialog handlers and @pytest.mark.asyncio."""
    steps = [
        StepRecord(
            step_index=1,
            goal="Handle dialogs",
            url_before="https://app.example.com/dialog",
            action=AgentAction(
                action=ActionType.HANDLE_DIALOG,
                dialog_action="accept",
                dialog_prompt_text="confirm-yes",
            ),
            outcome=ActionOutcome(success=True),
        ),
        StepRecord(
            step_index=2,
            goal="Handle dialogs",
            url_before="https://app.example.com/dialog",
            action=AgentAction(action=ActionType.HANDLE_DIALOG, dialog_action="dismiss"),
            outcome=ActionOutcome(success=True),
        ),
    ]
    res = compile_steps_to_playwright(
        steps,
        test_name="async_dialogs",
        options=EjectOptions(include_harness=False, async_mode=True),
    )
    assert res.ast_valid is True
    assert "import pytest" in res.code
    assert "@pytest.mark.asyncio" in res.code
    assert 'await dialog.accept("confirm-yes")' in res.code
    assert "await dialog.dismiss()" in res.code
    assert res.code.count('page.once("dialog",') == 2
    ast.parse(res.code)


def test_p0_cli_eject_empty_cache_does_not_write_output_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """P0 regression: `reinwright eject -o out.py` rejects empty cache BEFORE writing any file."""
    empty_cache = tmp_path / "empty_cache.json"
    empty_cache.write_text(json.dumps({"test_name": "test_empty", "entries": {}}), encoding="utf-8")
    out_file = tmp_path / "should_not_be_created.py"

    rc = cli_main(["eject", str(empty_cache), "-o", str(out_file)])
    assert rc == 2
    assert not out_file.exists()
    assert "no recorded steps" in capsys.readouterr().err
