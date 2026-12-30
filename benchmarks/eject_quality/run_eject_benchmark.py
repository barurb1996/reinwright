"""Deterministic offline quality and pass-rate benchmark for ``reinwright eject``.

Compiles realistic recorded ReplayCache v2 fixtures via
``compile_cache_to_playwright`` in both sync and ``--async`` modes and measures:

1. Valid Python AST (``ast.parse``) and ``ruff`` lint cleanliness.
2. Zero secret leakage (canary passwords/API keys/OTPs absent; replaced by ``os.environ.get(...)``).
3. Locator-first hygiene (ratio of semantic ``get_by_*`` locators vs CSS and raw coordinates).
4. Deterministic execution pass-rate against an offline Fake Playwright ``Page`` +
   real Reinwright ``AssertionHarness`` / ``AsyncAssertionHarness`` (sync and async).

Run locally:
    python benchmarks/eject_quality/run_eject_benchmark.py
"""

from __future__ import annotations

import ast
import asyncio
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from reinwright import AssertionHarness, AsyncAssertionHarness, __version__  # noqa: E402
from reinwright.core.compiler import EjectOptions, compile_cache_to_playwright  # noqa: E402

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
_VERSION_SLUG = re.sub(r"[^0-9A-Za-z]+", "_", __version__).strip("_")
DEFAULT_OUTPUT_PATH = REPO_ROOT / "benchmarks" / "results" / f"eject_quality_v{_VERSION_SLUG}.json"

SEMANTIC_STRATEGIES: frozenset[str] = frozenset(
    {
        "get_by_test_id",
        "get_by_role",
        "get_by_label",
        "get_by_placeholder",
        "get_by_text",
    }
)


@dataclass(frozen=True)
class ScenarioSpec:
    """Fixture scenario metadata, secret canaries, and simulated navigation rules."""

    scenario_id: str
    fixture_name: str
    description: str
    secret_canaries: tuple[str, ...] = ()
    expected_env_vars: tuple[str, ...] = ()
    nav_triggers: tuple[tuple[str, str, str], ...] = ()
    popup_triggers: tuple[tuple[str, str], ...] = ()


SCENARIOS: tuple[ScenarioSpec, ...] = (
    ScenarioSpec(
        scenario_id="EQ1_login_secrets",
        fixture_name="01_login_with_secrets.json",
        description="Login with password, API key, OTP secret fills, select, and submit",
        secret_canaries=(
            "DummyBenchPass_9942!",
            "dummy_bench_api_secret_value_8811",
            "dummy_bench_session_tok_948271",
        ),
        expected_env_vars=(
            "TEST_PASSWORD",
            "TEST_API_KEY",
            "TEST_SESSION_TOKEN",
        ),
        nav_triggers=(
            ("click", "Sign In", "https://app.example.test/dashboard"),
        ),
    ),
    ScenarioSpec(
        scenario_id="EQ2_checkout_flow",
        fixture_name="02_checkout_flow.json",
        description="Multi-page checkout with container-scoped card buttons and URL transitions",
        nav_triggers=(
            ("click", "cart-link", "https://app.example.test/cart"),
            ("click", "Checkout", "https://app.example.test/checkout"),
            ("click", "place-order-btn", "https://app.example.test/order-complete"),
        ),
    ),
    ScenarioSpec(
        scenario_id="EQ3_shadow_iframe_tabs",
        fixture_name="03_shadow_dom_and_iframe_roles.json",
        description="Shadow DOM roles, nested iframes, dialog handling, and tab switching",
        popup_triggers=(
            ("View Latest Receipt", "https://app.example.test/receipts/inv-42"),
        ),
    ),
    ScenarioSpec(
        scenario_id="EQ4_onboarding_wizard",
        fixture_name="04_multi_step_form_and_uploads.json",
        description="Multi-step form with type, select, file upload, drag-and-drop, hover, and press",
        nav_triggers=(
            ("click", "next-step-btn", "https://app.example.test/onboarding/step-2"),
            ("press", "finish-setup", "https://app.example.test/onboarding/done"),
        ),
    ),
    ScenarioSpec(
        scenario_id="EQ5_mixed_fallback_hygiene",
        fixture_name="05_mixed_fallback_hygiene.json",
        description="Mixed semantic locators, legacy CSS selector, wheel scroll, and 1 canvas coordinate click",
        nav_triggers=(
            ("click", "Export CSV", "https://app.example.test/analytics/exported"),
        ),
    ),
)


# ---------------------------------------------------------------------------
# Offline Fake Playwright Sync & Async Harness
# ---------------------------------------------------------------------------


@dataclass
class _ExecutionTrace:
    actions: list[str] = field(default_factory=list)
    url_assertions: list[str] = field(default_factory=list)


class _SyncFakeMouse:
    def __init__(self, trace: _ExecutionTrace) -> None:
        self._trace = trace

    def click(self, x: float, y: float, **kwargs: Any) -> None:
        self._trace.actions.append(f"mouse.click({x},{y})")

    def dblclick(self, x: float, y: float) -> None:
        self._trace.actions.append(f"mouse.dblclick({x},{y})")

    def move(self, x: float, y: float) -> None:
        self._trace.actions.append(f"mouse.move({x},{y})")

    def down(self) -> None:
        self._trace.actions.append("mouse.down")

    def up(self) -> None:
        self._trace.actions.append("mouse.up")

    def wheel(self, dx: float, dy: float) -> None:
        self._trace.actions.append(f"mouse.wheel({dx},{dy})")


class _SyncFakeKeyboard:
    def __init__(self, trace: _ExecutionTrace) -> None:
        self._trace = trace

    def type(self, text: str) -> None:
        self._trace.actions.append(f"keyboard.type({len(text)})")

    def press(self, key: str) -> None:
        self._trace.actions.append(f"keyboard.press({key})")


class _SyncFakeLocator:
    def __init__(self, page: _SyncFakePage, desc: str) -> None:
        self._page = page
        self._desc = desc

    def _chain(self, suffix: str) -> _SyncFakeLocator:
        return _SyncFakeLocator(self._page, f"{self._desc}.{suffix}")

    def locator(self, selector: str) -> _SyncFakeLocator:
        return self._chain(f"locator({selector!r})")

    def filter(self, **kwargs: Any) -> _SyncFakeLocator:
        return self._chain(f"filter({kwargs!r})")

    def nth(self, index: int) -> _SyncFakeLocator:
        return self._chain(f"nth({index})")

    @property
    def first(self) -> _SyncFakeLocator:
        return self._chain("first")

    @property
    def last(self) -> _SyncFakeLocator:
        return self._chain("last")

    def get_by_test_id(self, test_id: str) -> _SyncFakeLocator:
        return self._chain(f"get_by_test_id({test_id!r})")

    def get_by_role(self, role: str, *, name: str = "", exact: bool = False) -> _SyncFakeLocator:
        return self._chain(f"get_by_role({role!r}, name={name!r}, exact={exact})")

    def get_by_label(self, text: str) -> _SyncFakeLocator:
        return self._chain(f"get_by_label({text!r})")

    def get_by_placeholder(self, text: str) -> _SyncFakeLocator:
        return self._chain(f"get_by_placeholder({text!r})")

    def get_by_text(self, text: str, *, exact: bool = False) -> _SyncFakeLocator:
        return self._chain(f"get_by_text({text!r}, exact={exact})")

    def frame_locator(self, selector: str) -> _SyncFakeLocator:
        return self._chain(f"frame_locator({selector!r})")

    def click(self, **kwargs: Any) -> None:
        self._page._record_locator_action("click", self._desc)

    def dblclick(self) -> None:
        self._page._record_locator_action("dblclick", self._desc)

    def fill(self, value: str) -> None:
        self._page._record_locator_action("fill", f"{self._desc}={len(value)}ch")

    def press_sequentially(self, value: str) -> None:
        self._page._record_locator_action("type", f"{self._desc}={len(value)}ch")

    def select_option(self, value: str) -> None:
        self._page._record_locator_action("select", f"{self._desc}={value}")

    def hover(self) -> None:
        self._page._record_locator_action("hover", self._desc)

    def press(self, key: str) -> None:
        self._page._record_locator_action("press", f"{self._desc}:{key}")

    def set_input_files(self, files: list[str]) -> None:
        self._page._record_locator_action("upload", f"{self._desc}:{len(files)}")

    def drag_to(self, target: _SyncFakeLocator) -> None:
        self._page._record_locator_action("drag_to", f"{self._desc}->{target._desc}")


class _SyncFakeContext:
    def __init__(self, initial_page: _SyncFakePage) -> None:
        self.pages: list[_SyncFakePage] = [initial_page]

    def cookies(self) -> list[dict[str, Any]]:
        return []


class _SyncFakePage:
    def __init__(self, spec: ScenarioSpec, trace: _ExecutionTrace, *, url: str = "about:blank") -> None:
        self._spec = spec
        self._trace = trace
        self.url = url
        self.mouse = _SyncFakeMouse(trace)
        self.keyboard = _SyncFakeKeyboard(trace)
        self.context = _SyncFakeContext(self)
        self._listeners: dict[str, list[Any]] = {}

    def on(self, event: str, callback: Any) -> None:
        self._listeners.setdefault(event, []).append(callback)

    def once(self, event: str, callback: Any) -> None:
        self._trace.actions.append(f"page.once({event})")
        self._listeners.setdefault(event, []).append(callback)

    def remove_listener(self, event: str, callback: Any) -> None:
        if event in self._listeners:
            self._listeners[event] = [cb for cb in self._listeners[event] if cb is not callback]

    def goto(self, url: str) -> None:
        self.url = url
        self._trace.actions.append(f"page.goto({url})")

    def wait_for_timeout(self, ms: int) -> None:
        self._trace.actions.append(f"page.wait_for_timeout({ms})")

    def bring_to_front(self) -> None:
        self._trace.actions.append(f"page.bring_to_front({self.url})")

    def evaluate(self, _script: str, *_args: Any) -> Any:
        return {}

    def title(self) -> str:
        return "Benchmark App"

    def _record_locator_action(self, action: str, desc: str) -> None:
        self._trace.actions.append(f"{action}:{desc}")
        for trig_action, needle, target_url in self._spec.nav_triggers:
            if action == trig_action and needle in desc:
                self.url = target_url
        if action == "click":
            for needle, popup_url in self._spec.popup_triggers:
                if needle in desc:
                    popup = _SyncFakePage(self._spec, self._trace, url=popup_url)
                    popup.context = self.context
                    self.context.pages.append(popup)

    def locator(self, selector: str) -> _SyncFakeLocator:
        return _SyncFakeLocator(self, f"locator({selector!r})")

    def frame_locator(self, selector: str) -> _SyncFakeLocator:
        return _SyncFakeLocator(self, f"frame_locator({selector!r})")

    def get_by_test_id(self, test_id: str) -> _SyncFakeLocator:
        return _SyncFakeLocator(self, f"get_by_test_id({test_id!r})")

    def get_by_role(self, role: str, *, name: str = "", exact: bool = False) -> _SyncFakeLocator:
        return _SyncFakeLocator(self, f"get_by_role({role!r}, name={name!r}, exact={exact})")

    def get_by_label(self, text: str) -> _SyncFakeLocator:
        return _SyncFakeLocator(self, f"get_by_label({text!r})")

    def get_by_placeholder(self, text: str) -> _SyncFakeLocator:
        return _SyncFakeLocator(self, f"get_by_placeholder({text!r})")

    def get_by_text(self, text: str, *, exact: bool = False) -> _SyncFakeLocator:
        return _SyncFakeLocator(self, f"get_by_text({text!r}, exact={exact})")


class _SyncFakeExpect:
    def __init__(self, target: _SyncFakePage) -> None:
        self._target = target

    def to_have_url(self, expected: str | re.Pattern[str]) -> None:
        actual = self._target.url
        if isinstance(expected, re.Pattern):
            matched = expected.search(actual) is not None
            label = f"regex:{expected.pattern}"
        else:
            matched = actual == expected
            label = expected
        if not matched:
            raise AssertionError(f"Expected page URL {label!r}, got {actual!r}")
        self._target._trace.url_assertions.append(label)


class _AsyncFakeMouse:
    def __init__(self, trace: _ExecutionTrace) -> None:
        self._trace = trace

    async def click(self, x: float, y: float, **kwargs: Any) -> None:
        self._trace.actions.append(f"mouse.click({x},{y})")

    async def dblclick(self, x: float, y: float) -> None:
        self._trace.actions.append(f"mouse.dblclick({x},{y})")

    async def move(self, x: float, y: float) -> None:
        self._trace.actions.append(f"mouse.move({x},{y})")

    async def down(self) -> None:
        self._trace.actions.append("mouse.down")

    async def up(self) -> None:
        self._trace.actions.append("mouse.up")

    async def wheel(self, dx: float, dy: float) -> None:
        self._trace.actions.append(f"mouse.wheel({dx},{dy})")


class _AsyncFakeKeyboard:
    def __init__(self, trace: _ExecutionTrace) -> None:
        self._trace = trace

    async def type(self, text: str) -> None:
        self._trace.actions.append(f"keyboard.type({len(text)})")

    async def press(self, key: str) -> None:
        self._trace.actions.append(f"keyboard.press({key})")


class _AsyncFakeLocator:
    def __init__(self, page: _AsyncFakePage, desc: str) -> None:
        self._page = page
        self._desc = desc

    def _chain(self, suffix: str) -> _AsyncFakeLocator:
        return _AsyncFakeLocator(self._page, f"{self._desc}.{suffix}")

    def locator(self, selector: str) -> _AsyncFakeLocator:
        return self._chain(f"locator({selector!r})")

    def filter(self, **kwargs: Any) -> _AsyncFakeLocator:
        return self._chain(f"filter({kwargs!r})")

    def nth(self, index: int) -> _AsyncFakeLocator:
        return self._chain(f"nth({index})")

    @property
    def first(self) -> _AsyncFakeLocator:
        return self._chain("first")

    @property
    def last(self) -> _AsyncFakeLocator:
        return self._chain("last")

    def get_by_test_id(self, test_id: str) -> _AsyncFakeLocator:
        return self._chain(f"get_by_test_id({test_id!r})")

    def get_by_role(self, role: str, *, name: str = "", exact: bool = False) -> _AsyncFakeLocator:
        return self._chain(f"get_by_role({role!r}, name={name!r}, exact={exact})")

    def get_by_label(self, text: str) -> _AsyncFakeLocator:
        return self._chain(f"get_by_label({text!r})")

    def get_by_placeholder(self, text: str) -> _AsyncFakeLocator:
        return self._chain(f"get_by_placeholder({text!r})")

    def get_by_text(self, text: str, *, exact: bool = False) -> _AsyncFakeLocator:
        return self._chain(f"get_by_text({text!r}, exact={exact})")

    def frame_locator(self, selector: str) -> _AsyncFakeLocator:
        return self._chain(f"frame_locator({selector!r})")

    async def click(self, **kwargs: Any) -> None:
        self._page._record_locator_action("click", self._desc)

    async def dblclick(self) -> None:
        self._page._record_locator_action("dblclick", self._desc)

    async def fill(self, value: str) -> None:
        self._page._record_locator_action("fill", f"{self._desc}={len(value)}ch")

    async def press_sequentially(self, value: str) -> None:
        self._page._record_locator_action("type", f"{self._desc}={len(value)}ch")

    async def select_option(self, value: str) -> None:
        self._page._record_locator_action("select", f"{self._desc}={value}")

    async def hover(self) -> None:
        self._page._record_locator_action("hover", self._desc)

    async def press(self, key: str) -> None:
        self._page._record_locator_action("press", f"{self._desc}:{key}")

    async def set_input_files(self, files: list[str]) -> None:
        self._page._record_locator_action("upload", f"{self._desc}:{len(files)}")

    async def drag_to(self, target: _AsyncFakeLocator) -> None:
        self._page._record_locator_action("drag_to", f"{self._desc}->{target._desc}")


class _AsyncFakeContext:
    def __init__(self, initial_page: _AsyncFakePage) -> None:
        self.pages: list[_AsyncFakePage] = [initial_page]

    async def cookies(self) -> list[dict[str, Any]]:
        return []


class _AsyncFakePage:
    def __init__(self, spec: ScenarioSpec, trace: _ExecutionTrace, *, url: str = "about:blank") -> None:
        self._spec = spec
        self._trace = trace
        self.url = url
        self.mouse = _AsyncFakeMouse(trace)
        self.keyboard = _AsyncFakeKeyboard(trace)
        self.context = _AsyncFakeContext(self)
        self._listeners: dict[str, list[Any]] = {}

    def on(self, event: str, callback: Any) -> None:
        self._listeners.setdefault(event, []).append(callback)

    def once(self, event: str, callback: Any) -> None:
        self._trace.actions.append(f"page.once({event})")
        self._listeners.setdefault(event, []).append(callback)

    def remove_listener(self, event: str, callback: Any) -> None:
        if event in self._listeners:
            self._listeners[event] = [cb for cb in self._listeners[event] if cb is not callback]

    async def goto(self, url: str) -> None:
        self.url = url
        self._trace.actions.append(f"page.goto({url})")

    async def wait_for_timeout(self, ms: int) -> None:
        self._trace.actions.append(f"page.wait_for_timeout({ms})")

    async def bring_to_front(self) -> None:
        self._trace.actions.append(f"page.bring_to_front({self.url})")

    async def evaluate(self, _script: str, *_args: Any) -> Any:
        return {}

    async def title(self) -> str:
        return "Benchmark App"

    def _record_locator_action(self, action: str, desc: str) -> None:
        self._trace.actions.append(f"{action}:{desc}")
        for trig_action, needle, target_url in self._spec.nav_triggers:
            if action == trig_action and needle in desc:
                self.url = target_url
        if action == "click":
            for needle, popup_url in self._spec.popup_triggers:
                if needle in desc:
                    popup = _AsyncFakePage(self._spec, self._trace, url=popup_url)
                    popup.context = self.context
                    self.context.pages.append(popup)

    def locator(self, selector: str) -> _AsyncFakeLocator:
        return _AsyncFakeLocator(self, f"locator({selector!r})")

    def frame_locator(self, selector: str) -> _AsyncFakeLocator:
        return _AsyncFakeLocator(self, f"frame_locator({selector!r})")

    def get_by_test_id(self, test_id: str) -> _AsyncFakeLocator:
        return _AsyncFakeLocator(self, f"get_by_test_id({test_id!r})")

    def get_by_role(self, role: str, *, name: str = "", exact: bool = False) -> _AsyncFakeLocator:
        return _AsyncFakeLocator(self, f"get_by_role({role!r}, name={name!r}, exact={exact})")

    def get_by_label(self, text: str) -> _AsyncFakeLocator:
        return _AsyncFakeLocator(self, f"get_by_label({text!r})")

    def get_by_placeholder(self, text: str) -> _AsyncFakeLocator:
        return _AsyncFakeLocator(self, f"get_by_placeholder({text!r})")

    def get_by_text(self, text: str, *, exact: bool = False) -> _AsyncFakeLocator:
        return _AsyncFakeLocator(self, f"get_by_text({text!r}, exact={exact})")


class _AsyncFakeExpect:
    def __init__(self, target: _AsyncFakePage) -> None:
        self._target = target

    async def to_have_url(self, expected: str | re.Pattern[str]) -> None:
        actual = self._target.url
        if isinstance(expected, re.Pattern):
            matched = expected.search(actual) is not None
            label = f"regex:{expected.pattern}"
        else:
            matched = actual == expected
            label = expected
        if not matched:
            raise AssertionError(f"Expected page URL {label!r}, got {actual!r}")
        self._target._trace.url_assertions.append(label)


# ---------------------------------------------------------------------------
# Quality & Execution Evaluators
# ---------------------------------------------------------------------------


def _locate_ruff() -> str | None:
    for exe_path in (Path(sys.executable), Path(sys.executable).resolve()):
        candidate = exe_path.parent / "ruff"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which("ruff")


def _check_ruff_hygiene(code: str, ruff_bin: str | None) -> tuple[bool | None, int, list[str]]:
    if ruff_bin is None:
        return None, 0, []
    with tempfile.TemporaryDirectory(prefix="rw-eject-lint-") as tmpdir:
        out_file = Path(tmpdir) / "test_ejected.py"
        out_file.write_text(code, encoding="utf-8")
        proc = subprocess.run(
            [
                ruff_bin,
                "check",
                "--no-fix",
                "--select",
                "E,F,I,UP,B,SIM",
                "--ignore",
                "E501",
                str(out_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            return True, 0, []
        lines = [line for line in proc.stdout.splitlines() if line.strip() and not line.startswith("Found ")]
        return False, len(lines), lines


def _execute_ejected_module(
    code: str,
    test_name: str,
    spec: ScenarioSpec,
    *,
    async_mode: bool,
) -> tuple[bool, int, int, float, str | None]:
    """Execute a compiled test function against the offline fake Playwright page + real harness."""
    namespace: dict[str, Any] = {}
    t0 = time.perf_counter()
    try:
        exec(compile(code, f"<ejected:{spec.scenario_id}:{'async' if async_mode else 'sync'}>", "exec"), namespace)
        func = namespace[test_name]
        trace = _ExecutionTrace()
        if async_mode:
            namespace["expect"] = _AsyncFakeExpect
            fake_page = _AsyncFakePage(spec, trace)

            class _FakeAsyncDriver:
                page = fake_page

                async def start(self) -> _FakeAsyncDriver:
                    return self

            harness = AsyncAssertionHarness(test_name=f"{spec.scenario_id}_async")
            asyncio.run(func(_FakeAsyncDriver(), harness))
        else:
            namespace["expect"] = _SyncFakeExpect
            fake_page = _SyncFakePage(spec, trace)
            harness = AssertionHarness(test_name=f"{spec.scenario_id}_sync")
            func(fake_page, harness)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return True, len(trace.actions), len(trace.url_assertions), round(elapsed_ms, 3), None
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return False, 0, 0, round(elapsed_ms, 3), f"{type(exc).__name__}: {exc}"


def evaluate_scenario(spec: ScenarioSpec, *, async_mode: bool, ruff_bin: str | None) -> dict[str, Any]:
    """Compile and evaluate a single fixture in sync or async mode."""
    fixture_path = FIXTURES_DIR / spec.fixture_name
    options = EjectOptions(
        include_harness=True,
        async_mode=async_mode,
        base_url="https://app.example.test",
        redact_sensitive_fills=True,
        emit_expect_assertions=True,
    )

    compile_start = time.perf_counter()
    result = compile_cache_to_playwright(fixture_path, options=options)
    compile_ms = round((time.perf_counter() - compile_start) * 1000.0, 3)

    # 1. AST parse & Ruff lint
    ast_ok = False
    try:
        ast.parse(result.code)
        ast_ok = True
    except SyntaxError:
        ast_ok = False

    ruff_passed, ruff_error_count, ruff_errors = _check_ruff_hygiene(result.code, ruff_bin)

    # 2. Secret leakage check
    leaked_canaries = [canary for canary in spec.secret_canaries if canary in result.code]
    missing_env_vars = [
        env_var
        for env_var in spec.expected_env_vars
        if f'os.environ.get("{env_var}"' not in result.code
    ]
    zero_secret_leakage = len(leaked_canaries) == 0 and len(missing_env_vars) == 0

    # 3. Locator-first hygiene
    stats = dict(result.locator_stats)
    semantic_count = sum(v for k, v in stats.items() if k in SEMANTIC_STRATEGIES)
    css_count = stats.get("locator", 0)
    coord_count = stats.get("coordinate", 0)
    total_locators = semantic_count + css_count + coord_count
    semantic_ratio = round(semantic_count / total_locators, 4) if total_locators else 1.0
    non_coord_ratio = (
        round((semantic_count + css_count) / total_locators, 4) if total_locators else 1.0
    )

    # 4. Deterministic execution pass-rate
    test_fn_name = result.test_names[0]
    exec_passed, actions_executed, url_assertions_checked, exec_ms, exec_error = (
        _execute_ejected_module(result.code, test_fn_name, spec, async_mode=async_mode)
    )

    return {
        "scenario_id": spec.scenario_id,
        "fixture": spec.fixture_name,
        "description": spec.description,
        "mode": "async" if async_mode else "sync",
        "test_name": test_fn_name,
        "step_count": result.step_count,
        "generated_loc": len(result.code.splitlines()),
        "compile_ms": compile_ms,
        "ast_valid": ast_ok and result.ast_valid,
        "ruff_checked": ruff_passed is not None,
        "ruff_clean": bool(ruff_passed) if ruff_passed is not None else None,
        "ruff_error_count": ruff_error_count,
        "ruff_errors": ruff_errors,
        "secret_canaries_checked": len(spec.secret_canaries),
        "leaked_canaries": leaked_canaries,
        "missing_env_placeholders": missing_env_vars,
        "zero_secret_leakage": zero_secret_leakage,
        "locator_stats": stats,
        "semantic_locators": semantic_count,
        "css_fallback_locators": css_count,
        "coordinate_fallbacks": coord_count,
        "total_locators": total_locators,
        "semantic_locator_ratio": semantic_ratio,
        "non_coordinate_ratio": non_coord_ratio,
        "execution_passed": exec_passed,
        "actions_executed": actions_executed,
        "url_assertions_checked": url_assertions_checked,
        "execution_ms": exec_ms,
        "execution_error": exec_error,
        "warnings": list(result.warnings),
    }


def run_benchmark(output_path: Path = DEFAULT_OUTPUT_PATH) -> dict[str, Any]:
    """Execute the full sync + async eject quality benchmark and persist JSON results."""
    ruff_bin = _locate_ruff()
    runs: list[dict[str, Any]] = []
    for spec in SCENARIOS:
        for async_mode in (False, True):
            runs.append(evaluate_scenario(spec, async_mode=async_mode, ruff_bin=ruff_bin))

    total_runs = len(runs)
    ast_valid_count = sum(1 for r in runs if r["ast_valid"])
    ruff_checked_runs = [r for r in runs if r["ruff_checked"]]
    ruff_clean_count = sum(1 for r in ruff_checked_runs if r["ruff_clean"])
    zero_leak_count = sum(1 for r in runs if r["zero_secret_leakage"])
    exec_pass_count = sum(1 for r in runs if r["execution_passed"])
    sync_runs = [r for r in runs if r["mode"] == "sync"]
    async_runs = [r for r in runs if r["mode"] == "async"]

    # Locator ratios computed once across the 5 unique scenarios (sync and async emit identical locators)
    loc_totals: Counter[str] = Counter()
    for r in sync_runs:
        loc_totals.update(r["locator_stats"])
    semantic_total = sum(v for k, v in loc_totals.items() if k in SEMANTIC_STRATEGIES)
    css_total = loc_totals.get("locator", 0)
    coord_total = loc_totals.get("coordinate", 0)
    all_loc_total = semantic_total + css_total + coord_total

    payload: dict[str, Any] = {
        "benchmark": "reinwright_eject_quality",
        "release_target": __version__,
        "measured_runtime_version": __version__,
        "measurement_type": "deterministic_offline",
        "llm_calls": 0,
        "llm_cost_usd": 0.0,
        "timestamp_utc": datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "ruff_available": ruff_bin is not None,
        },
        "aggregate": {
            "scenarios": len(SCENARIOS),
            "compiled_artifacts": total_runs,
            "sync_artifacts": len(sync_runs),
            "async_artifacts": len(async_runs),
            "total_steps_compiled": sum(r["step_count"] for r in runs),
            "ast_valid_count": ast_valid_count,
            "ast_valid_rate": round(ast_valid_count / total_runs, 4),
            "ruff_clean_count": ruff_clean_count,
            "ruff_clean_rate": (
                round(ruff_clean_count / len(ruff_checked_runs), 4)
                if ruff_checked_runs
                else None
            ),
            "secret_canaries_tested": sum(r["secret_canaries_checked"] for r in runs),
            "zero_secret_leakage_count": zero_leak_count,
            "zero_secret_leakage_rate": round(zero_leak_count / total_runs, 4),
            "locator_totals_per_mode": dict(sorted(loc_totals.items())),
            "semantic_locators": semantic_total,
            "css_fallback_locators": css_total,
            "coordinate_fallbacks": coord_total,
            "total_locators": all_loc_total,
            "semantic_locator_ratio": (
                round(semantic_total / all_loc_total, 4) if all_loc_total else 1.0
            ),
            "non_coordinate_ratio": (
                round((semantic_total + css_total) / all_loc_total, 4) if all_loc_total else 1.0
            ),
            "execution_pass_count": exec_pass_count,
            "execution_pass_rate": round(exec_pass_count / total_runs, 4),
            "sync_pass_rate": round(
                sum(1 for r in sync_runs if r["execution_passed"]) / len(sync_runs), 4
            ),
            "async_pass_rate": round(
                sum(1 for r in async_runs if r["execution_passed"]) / len(async_runs), 4
            ),
            "total_url_assertions_verified": sum(r["url_assertions_checked"] for r in runs),
            "mean_compile_ms": round(sum(r["compile_ms"] for r in runs) / total_runs, 3),
            "mean_execution_ms": round(sum(r["execution_ms"] for r in runs) / total_runs, 3),
        },
        "runs": runs,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def _print_summary(payload: dict[str, Any]) -> None:
    agg = payload["aggregate"]
    print(f"Reinwright Eject Quality Benchmark (v{payload['release_target']}, offline, $0.00 LLM)")
    print("-" * 78)
    print(
        f"Artifacts compiled : {agg['compiled_artifacts']} "
        f"({agg['sync_artifacts']} sync + {agg['async_artifacts']} async)"
    )
    print(f"AST validity       : {agg['ast_valid_count']}/{agg['compiled_artifacts']} ({agg['ast_valid_rate']*100:.1f}%)")
    if agg["ruff_clean_rate"] is not None:
        print(
            f"Ruff lint clean    : {agg['ruff_clean_count']}/{agg['compiled_artifacts']} "
            f"({agg['ruff_clean_rate']*100:.1f}%)"
        )
    print(
        f"Zero secret leaks  : {agg['zero_secret_leakage_count']}/{agg['compiled_artifacts']} "
        f"({agg['zero_secret_leakage_rate']*100:.1f}%, {agg['secret_canaries_tested']} canaries checked)"
    )
    print(
        f"Locator hygiene    : {agg['semantic_locators']}/{agg['total_locators']} semantic "
        f"({agg['semantic_locator_ratio']*100:.1f}%), "
        f"{agg['css_fallback_locators']} CSS fallback, "
        f"{agg['coordinate_fallbacks']} coordinate fallback "
        f"({agg['non_coordinate_ratio']*100:.1f}% non-coordinate)"
    )
    print(
        f"Execution pass rate: {agg['execution_pass_count']}/{agg['compiled_artifacts']} "
        f"({agg['execution_pass_rate']*100:.1f}% — sync {agg['sync_pass_rate']*100:.1f}%, "
        f"async {agg['async_pass_rate']*100:.1f}%)"
    )
    print(
        f"Timing             : mean compile {agg['mean_compile_ms']:.2f} ms, "
        f"mean offline exec {agg['mean_execution_ms']:.2f} ms"
    )
    print("-" * 78)
    for run in payload["runs"]:
        status = "PASS" if run["execution_passed"] and run["ast_valid"] and run["zero_secret_leakage"] else "FAIL"
        ruff_status = "N/A" if not run["ruff_checked"] else ("OK" if run["ruff_clean"] else "ERR")
        print(
            f"[{status}] {run['scenario_id']:<26} {run['mode']:<5} "
            f"steps={run['step_count']:<2} sem={run['semantic_locators']}/{run['total_locators']} "
            f"ruff={ruff_status} "
            f"urls={run['url_assertions_checked']} compile={run['compile_ms']:.2f}ms"
        )
        if run["execution_error"]:
            print(f"       ERROR: {run['execution_error']}")
        if run["ruff_errors"]:
            for err in run["ruff_errors"][:3]:
                print(f"       RUFF: {err}")


def main() -> int:
    payload = run_benchmark(DEFAULT_OUTPUT_PATH)
    _print_summary(payload)
    agg = payload["aggregate"]
    ok = (
        agg["ast_valid_count"] == agg["compiled_artifacts"]
        and agg["zero_secret_leakage_count"] == agg["compiled_artifacts"]
        and agg["execution_pass_count"] == agg["compiled_artifacts"]
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
