"""CRITICAL End-to-End Record -> Eject -> Execute Pytest on Real Chromium tests.

Exercises the full "Zero Vendor Lock-In" pipeline 100% locally and offline:
1. Drive a multi-step flow on real headless Chromium in `CacheMode.RECORD` (via `MockProvider`).
2. Eject the recorded cache into a standalone Playwright test file (`reinwright eject` /
   `compile_cache_to_playwright`).
3. Execute the generated Playwright `.py` test file via a real `pytest` subprocess
   (preserving `PLAYWRIGHT_BROWSERS_PATH` and `PYTHONPATH`) against the live local
   SPA Torture Test server on real Chromium and assert PASS!
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import Page

from reinwright.core.agent import AIDriver
from reinwright.core.compiler import (
    EjectOptions,
    compile_cache_to_playwright,
    compile_steps_to_playwright,
)
from reinwright.core.driver import PlaywrightDriver
from reinwright.core.replay_cache import ReplayCacheStore
from reinwright.harness.cli import main as cli_main
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AgentConfig,
    CacheMode,
    ElementMark,
    PageSnapshot,
    StepRecord,
)

pytestmark = pytest.mark.browser

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = _REPO_ROOT / "src"

_EJECTED_CONFTEST_PY = """\
from __future__ import annotations

from collections.abc import Generator

import pytest
from playwright.sync_api import Page, sync_playwright


@pytest.fixture
def page() -> Generator[Page, None, None]:
    pw = sync_playwright().start()
    browser = pw.chromium.launch(headless=True)
    context = browser.new_context(viewport={"width": 1280, "height": 720})
    pg = context.new_page()
    pg.set_default_timeout(10_000)
    try:
        yield pg
    finally:
        context.close()
        browser.close()
        pw.stop()
"""


class _ScriptedRecordProvider:
    """Offline deterministic provider choosing actions from live snapshots during RECORD."""

    def __init__(self, resolvers: Sequence[Any]) -> None:
        self._resolvers = list(resolvers)
        self._idx = 0

    @property
    def name(self) -> str:
        return "mock-eject"

    def decide_action(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
    ) -> AgentAction:
        if self._idx >= len(self._resolvers):
            return AgentAction(action=ActionType.DONE, reason="Eject flow complete")
        fn = self._resolvers[self._idx]
        self._idx += 1
        return fn(snapshot)

    def extract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool = True,
    ) -> Any:
        raise AssertionError("Unexpected extract call")


def _run_ejected_pytest(
    test_dir: Path,
    ejected_file: Path,
    *,
    base_url: str,
    async_mode: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Execute an ejected Playwright test file via subprocess pytest preserving Playwright env."""
    if not async_mode:
        (test_dir / "conftest.py").write_text(_EJECTED_CONFTEST_PY, encoding="utf-8")

    env = dict(os.environ)
    env["BASE_URL"] = base_url
    # Explicitly preserve PLAYWRIGHT_BROWSERS_PATH when present in the environment.
    if "PLAYWRIGHT_BROWSERS_PATH" in os.environ:
        env["PLAYWRIGHT_BROWSERS_PATH"] = os.environ["PLAYWRIGHT_BROWSERS_PATH"]

    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{_SRC_DIR}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else str(_SRC_DIR)
    )

    return subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            str(ejected_file),
            "-v",
            "-o",
            "addopts=",
            "--rootdir",
            str(test_dir),
            "-c",
            os.devnull,
        ],
        cwd=str(test_dir),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _find_plain_invoice_button(marks: Sequence[ElementMark], row_label: str, btn_text: str) -> ElementMark:
    """Locate the plain (no data-testid) button belonging to a specific invoice row."""
    candidates = [
        m
        for m in marks
        if m.tag == "button"
        and (m.text or "").strip() == btn_text
        and "data-testid" not in (m.selector or "")
    ]
    assert len(candidates) == 3, f"Expected 3 plain {btn_text!r} buttons, found {len(candidates)}"
    # Prefer matching by context if populated, otherwise deterministic top-to-bottom row order.
    for mark in candidates:
        if row_label in (mark.context or ""):
            return mark
    ordered = sorted(candidates, key=lambda m: m.bbox.y)
    row_index = {"Invoice Alpha": 0, "Invoice Beta": 1, "Invoice Gamma": 2}[row_label]
    return ordered[row_index]


@pytest.mark.browser
def test_e2e_record_eject_and_execute_pytest_on_real_chromium(
    browser_page: Page,
    spa_torture_server: str,
    tmp_path: Path,
) -> None:
    """CRITICAL E2E: Record multi-step repeatable-row + navigation flow -> eject -> run pytest on Chromium."""
    cache_dir = tmp_path / "cache"
    store = ReplayCacheStore(cache_dir)
    test_name = "test_repeatable_row_navigation_flow"

    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    driver.goto(f"{spa_torture_server}/repeatable-rows")

    def _click_invoice_beta_edit(snap: PageSnapshot) -> AgentAction:
        mark = _find_plain_invoice_button(snap.marks, "Invoice Beta", "Edit")
        return AgentAction(action=ActionType.CLICK, mark_id=mark.mark_id)

    def _click_continue_summary(snap: PageSnapshot) -> AgentAction:
        mark = next(m for m in snap.marks if "Continue to Summary" in (m.text or ""))
        return AgentAction(action=ActionType.CLICK, mark_id=mark.mark_id)

    ai = AIDriver(
        driver,
        _ScriptedRecordProvider([_click_invoice_beta_edit, _click_continue_summary]),
        config=AgentConfig(
            cache_mode=CacheMode.RECORD,
            cache_dir=str(cache_dir),
            include_screenshots=False,
            annotate_som=False,
        ),
        cache_store=store,
        test_name=test_name,
    )
    goal_res = ai.achieve("Edit Invoice Beta and continue to summary")
    assert goal_res.completed is True
    assert browser_page.locator("#rows-final-action").inner_text() == "action:edited:Invoice Beta"
    assert driver.current_url().endswith("/repeatable-rows/done")

    # Eject recorded replay cache to a standalone Playwright test module.
    ejected_dir = tmp_path / "ejected_suite"
    ejected_dir.mkdir(parents=True, exist_ok=True)
    ejected_file = ejected_dir / "test_ejected_repeatable_flow.py"

    eject_res = compile_cache_to_playwright(
        cache_dir,
        output_path=ejected_file,
        options=EjectOptions(
            include_harness=True,
            base_url=spa_torture_server,
            emit_expect_assertions=True,
        ),
    )
    assert eject_res.ast_valid is True
    ast.parse(eject_res.code)
    assert "expect(page).to_have_url(" in eject_res.code
    assert (
        "/repeatable-rows/done" in eject_res.code
        or "/repeatable\\\\-rows/done" in eject_res.code
        or "/repeatable\\-rows/done" in eject_res.code
    )

    # Execute the ejected test file on real Chromium via subprocess pytest!
    proc = _run_ejected_pytest(ejected_dir, ejected_file, base_url=spa_torture_server)
    assert proc.returncode == 0, (
        f"Ejected Playwright test failed!\n"
        f"--- GENERATED CODE ---\n{eject_res.code}\n"
        f"--- STDOUT ---\n{proc.stdout}\n"
        f"--- STDERR ---\n{proc.stderr}"
    )


@pytest.mark.browser
def test_e2e_record_eject_cli_and_execute_form_navigation_flow(
    browser_page: Page,
    spa_torture_server: str,
    tmp_path: Path,
) -> None:
    """Record multi-step form + History API navigation flow -> `reinwright eject` CLI -> pytest PASS."""
    cache_dir = tmp_path / "cli_cache"
    store = ReplayCacheStore(cache_dir)
    test_name = "test_form_navigation_cli_eject"

    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    driver.goto(f"{spa_torture_server}/forms-and-actions")

    def _fill_customer(snap: PageSnapshot) -> AgentAction:
        mark = next(m for m in snap.marks if "Customer Name" in (m.name or ""))
        return AgentAction(action=ActionType.FILL, mark_id=mark.mark_id, text="Margaret Hamilton")

    def _fill_quantity(snap: PageSnapshot) -> AgentAction:
        mark = next(m for m in snap.marks if "Quantity" in (m.name or ""))
        return AgentAction(action=ActionType.FILL, mark_id=mark.mark_id, text="5")

    def _select_priority(snap: PageSnapshot) -> AgentAction:
        mark = next(m for m in snap.marks if "Priority" in (m.name or ""))
        return AgentAction(action=ActionType.SELECT, mark_id=mark.mark_id, text="High")

    def _click_save(snap: PageSnapshot) -> AgentAction:
        mark = next(m for m in snap.marks if "Save Order" in (m.text or ""))
        return AgentAction(action=ActionType.CLICK, mark_id=mark.mark_id)

    ai = AIDriver(
        driver,
        _ScriptedRecordProvider([_fill_customer, _fill_quantity, _select_priority, _click_save]),
        config=AgentConfig(
            cache_mode=CacheMode.RECORD,
            cache_dir=str(cache_dir),
            include_screenshots=False,
            annotate_som=False,
        ),
        cache_store=store,
        test_name=test_name,
    )
    res = ai.achieve("Complete order form and save order")
    assert res.completed is True
    assert driver.current_url().endswith("/forms-and-actions/submitted")

    ejected_dir = tmp_path / "cli_ejected"
    ejected_dir.mkdir(parents=True, exist_ok=True)
    ejected_file = ejected_dir / "test_cli_ejected_form.py"

    exit_code = cli_main(
        [
            "eject",
            str(cache_dir),
            "-o",
            str(ejected_file),
            "--base-url",
            spa_torture_server,
        ]
    )
    assert exit_code == 0
    assert ejected_file.exists()
    code = ejected_file.read_text(encoding="utf-8")
    ast.parse(code)
    assert "expect(page).to_have_url(" in code
    assert (
        "/forms-and-actions/submitted" in code
        or "/forms\\\\-and\\\\-actions/submitted" in code
        or "/forms\\-and\\-actions/submitted" in code
    )

    proc = _run_ejected_pytest(ejected_dir, ejected_file, base_url=spa_torture_server)
    assert proc.returncode == 0, (
        f"CLI-ejected Playwright test failed!\n"
        f"--- GENERATED CODE ---\n{code}\n"
        f"--- STDOUT ---\n{proc.stdout}\n"
        f"--- STDERR ---\n{proc.stderr}"
    )


@pytest.mark.browser
def test_eject_compiles_switch_tab_and_executes_on_real_chromium(
    browser_page: Page,
    spa_torture_server: str,
    tmp_path: Path,
) -> None:
    """Ejected SWITCH_TAB emits executable tab-switching Playwright code and passes on Chromium."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    start_url = f"{spa_torture_server}/realtime-and-errors"
    driver.goto(start_url, wait_until="domcontentloaded")
    snap1 = driver.snapshot()
    popup_link = next(m for m in snap1.marks if "Open Detail Tab" in (m.text or ""))

    with browser_page.context.expect_page() as popup_info:
        out1 = driver.execute_action(
            AgentAction(action=ActionType.CLICK, mark_id=popup_link.mark_id),
            snap1.marks,
        )
        assert out1.success is True
    popup_page = popup_info.value
    popup_page.wait_for_load_state("load")

    out_sw = driver.execute_action(
        AgentAction(action=ActionType.SWITCH_TAB, tab_index=1),
        snap1.marks,
    )
    assert out_sw.success is True

    snap2 = driver.snapshot()
    confirm_mark = next(m for m in snap2.marks if "Confirm In Tab" in (m.text or ""))
    out2 = driver.execute_action(
        AgentAction(action=ActionType.CLICK, mark_id=confirm_mark.mark_id),
        snap2.marks,
    )
    assert out2.success is True
    browser_page.evaluate("() => window.__sseSource && window.__sseSource.close()")

    steps = [
        StepRecord(
            step_index=1,
            goal="Open detail tab and confirm",
            url_before=start_url,
            url_after=start_url,
            action=AgentAction(action=ActionType.CLICK, mark_id=101),
            outcome=ActionOutcome(success=True, url_after=start_url),
        ),
        StepRecord(
            step_index=2,
            goal="Open detail tab and confirm",
            url_before=start_url,
            url_after=f"{spa_torture_server}/popup-target",
            action=AgentAction(action=ActionType.SWITCH_TAB, tab_index=1),
            outcome=ActionOutcome(success=True, url_after=f"{spa_torture_server}/popup-target"),
        ),
        StepRecord(
            step_index=3,
            goal="Open detail tab and confirm",
            url_before=f"{spa_torture_server}/popup-target",
            url_after=f"{spa_torture_server}/popup-target",
            action=AgentAction(action=ActionType.CLICK, mark_id=102),
            outcome=ActionOutcome(success=True, url_after=f"{spa_torture_server}/popup-target"),
        ),
    ]
    marks_map = {
        101: popup_link.model_copy(update={"mark_id": 101}),
        102: confirm_mark.model_copy(update={"mark_id": 102}),
    }

    ejected_dir = tmp_path / "switch_tab_ejected"
    ejected_dir.mkdir(parents=True, exist_ok=True)
    ejected_file = ejected_dir / "test_ejected_switch_tab.py"
    eject_res = compile_steps_to_playwright(
        steps,
        test_name="test_switch_tab_flow",
        marks=marks_map,
        options=EjectOptions(include_harness=False, base_url=spa_torture_server),
        output_path=ejected_file,
    )
    assert eject_res.ast_valid is True
    # Must emit executable tab-switching code (not just a TODO comment!).
    assert "pages[" in eject_res.code or "bring_to_front()" in eject_res.code

    proc = _run_ejected_pytest(ejected_dir, ejected_file, base_url=spa_torture_server)
    assert proc.returncode == 0, (
        f"Ejected SWITCH_TAB test failed!\n"
        f"--- GENERATED CODE ---\n{eject_res.code}\n"
        f"--- STDOUT ---\n{proc.stdout}\n"
        f"--- STDERR ---\n{proc.stderr}"
    )


@pytest.mark.browser
def test_eject_compiles_unnamed_nested_iframe_and_executes_on_real_chromium(
    browser_page: Page,
    spa_torture_server: str,
    tmp_path: Path,
) -> None:
    """Ejected unnamed & nested iframe steps emit valid frame_locator chains and pass on Chromium."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    url = f"{spa_torture_server}/iframes"
    driver.goto(url)
    browser_page.wait_for_function(
        """() => {
            const iframes = document.querySelectorAll('iframe');
            if (iframes.length < 4) return false;
            const outer = iframes[2];
            if (!outer.contentDocument) return false;
            const inner = outer.contentDocument.querySelector('iframe');
            return Boolean(
                inner &&
                inner.contentDocument &&
                inner.contentDocument.querySelector('[data-testid="deep-nested-btn"]')
            );
        }"""
    )

    snap = driver.snapshot()
    srcdoc_a = next(m for m in snap.marks if "Srcdoc Alpha Action" in (m.text or ""))
    deep_btn = next(m for m in snap.marks if "Deep Nested Trigger" in (m.text or ""))

    steps = [
        StepRecord(
            step_index=1,
            goal="Click buttons inside unnamed and nested iframes",
            url_before=url,
            url_after=url,
            action=AgentAction(action=ActionType.CLICK, mark_id=srcdoc_a.mark_id),
            outcome=ActionOutcome(success=True, url_after=url),
        ),
        StepRecord(
            step_index=2,
            goal="Click buttons inside unnamed and nested iframes",
            url_before=url,
            url_after=url,
            action=AgentAction(action=ActionType.CLICK, mark_id=deep_btn.mark_id),
            outcome=ActionOutcome(success=True, url_after=url),
        ),
    ]

    ejected_dir = tmp_path / "iframe_ejected"
    ejected_dir.mkdir(parents=True, exist_ok=True)
    ejected_file = ejected_dir / "test_ejected_iframes.py"
    eject_res = compile_steps_to_playwright(
        steps,
        test_name="test_nested_unnamed_iframes_flow",
        marks=snap.marks,
        options=EjectOptions(include_harness=True, base_url=spa_torture_server),
        output_path=ejected_file,
    )
    assert eject_res.ast_valid is True
    assert "frame_locator(" in eject_res.code

    proc = _run_ejected_pytest(ejected_dir, ejected_file, base_url=spa_torture_server)
    assert proc.returncode == 0, (
        f"Ejected iframe test failed!\n"
        f"--- GENERATED CODE ---\n{eject_res.code}\n"
        f"--- STDOUT ---\n{proc.stdout}\n"
        f"--- STDERR ---\n{proc.stderr}"
    )


@pytest.mark.browser
def test_eject_compiles_repeatable_row_without_testid_and_executes_strict_mode(
    browser_page: Page,
    spa_torture_server: str,
    tmp_path: Path,
) -> None:
    """Ejected click on repeatable row without data-testid scopes to row container & passes strict mode."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    url = f"{spa_torture_server}/repeatable-rows"
    driver.goto(url)
    snap = driver.snapshot()

    beta_delete = _find_plain_invoice_button(snap.marks, "Invoice Beta", "Delete")
    # Ensure context reflects the row text if grounding captured it, otherwise attach row context
    # to test compiler container scoping directly.
    target_mark = (
        beta_delete
        if "Invoice Beta" in (beta_delete.context or "")
        else beta_delete.model_copy(update={"context": "Invoice Beta"})
    )

    steps = [
        StepRecord(
            step_index=1,
            goal="Delete Invoice Beta row",
            url_before=url,
            url_after=url,
            action=AgentAction(action=ActionType.CLICK, mark_id=target_mark.mark_id),
            outcome=ActionOutcome(success=True, url_after=url),
        ),
    ]
    ejected_dir = tmp_path / "repeatable_ejected"
    ejected_dir.mkdir(parents=True, exist_ok=True)
    ejected_file = ejected_dir / "test_ejected_repeatable_strict.py"
    eject_res = compile_steps_to_playwright(
        steps,
        test_name="test_repeatable_row_strict_scope",
        marks=[target_mark],
        options=EjectOptions(include_harness=True, base_url=spa_torture_server),
        output_path=ejected_file,
    )
    assert eject_res.ast_valid is True
    # Must scope locator to container/row rather than bare unscoped get_by_role("button", name="Delete")!
    assert "filter(" in eject_res.code or "nth(" in eject_res.code or "nth-of-type" in eject_res.code

    proc = _run_ejected_pytest(ejected_dir, ejected_file, base_url=spa_torture_server)
    assert proc.returncode == 0, (
        f"Ejected repeatable row strict-mode test failed!\n"
        f"--- GENERATED CODE ---\n{eject_res.code}\n"
        f"--- STDOUT ---\n{proc.stdout}\n"
        f"--- STDERR ---\n{proc.stderr}"
    )


@pytest.mark.browser
def test_e2e_record_eject_async_cli_and_execute_pytest_asyncio_on_real_chromium(
    browser_page: Page,
    spa_torture_server: str,
    tmp_path: Path,
) -> None:
    """Record multi-step form flow -> `reinwright eject --async` -> run under pytest-asyncio + Chromium."""
    cache_dir = tmp_path / "async_cli_cache"
    store = ReplayCacheStore(cache_dir)
    test_name = "test_form_navigation_async_cli_eject"

    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    driver.goto(f"{spa_torture_server}/forms-and-actions")

    def _fill_customer(snap: PageSnapshot) -> AgentAction:
        mark = next(m for m in snap.marks if "Customer Name" in (m.name or ""))
        return AgentAction(action=ActionType.FILL, mark_id=mark.mark_id, text="Grace Hopper")

    def _fill_quantity(snap: PageSnapshot) -> AgentAction:
        mark = next(m for m in snap.marks if "Quantity" in (m.name or ""))
        return AgentAction(action=ActionType.FILL, mark_id=mark.mark_id, text="3")

    def _select_priority(snap: PageSnapshot) -> AgentAction:
        mark = next(m for m in snap.marks if "Priority" in (m.name or ""))
        return AgentAction(action=ActionType.SELECT, mark_id=mark.mark_id, text="High")

    def _click_save(snap: PageSnapshot) -> AgentAction:
        mark = next(m for m in snap.marks if "Save Order" in (m.text or ""))
        return AgentAction(action=ActionType.CLICK, mark_id=mark.mark_id)

    ai = AIDriver(
        driver,
        _ScriptedRecordProvider([_fill_customer, _fill_quantity, _select_priority, _click_save]),
        config=AgentConfig(
            cache_mode=CacheMode.RECORD,
            cache_dir=str(cache_dir),
            include_screenshots=False,
            annotate_som=False,
        ),
        cache_store=store,
        test_name=test_name,
    )
    res = ai.achieve("Complete order form and save order")
    assert res.completed is True
    assert driver.current_url().endswith("/forms-and-actions/submitted")

    ejected_dir = tmp_path / "async_cli_ejected"
    ejected_dir.mkdir(parents=True, exist_ok=True)
    ejected_file = ejected_dir / "test_async_cli_ejected_form.py"

    exit_code = cli_main(
        [
            "eject",
            str(cache_dir),
            "--async",
            "-o",
            str(ejected_file),
            "--base-url",
            spa_torture_server,
        ]
    )
    assert exit_code == 0
    assert ejected_file.exists()
    code = ejected_file.read_text(encoding="utf-8")
    ast.parse(code)
    assert "@pytest.mark.asyncio" in code
    assert "async def test_" in code
    assert "async_driver: AsyncPlaywrightDriver" in code
    assert "await async_driver.start()" in code
    assert "page = async_driver.page" in code
    assert "async with attach_async_playwright_page(" in code
    assert "        await async_harness.averify()" in code
    assert "await expect(page).to_have_url(" in code

    # Zero custom conftest.py — must run out-of-the-box with Reinwright's built-in async_driver!
    assert not (ejected_dir / "conftest.py").exists()
    proc = _run_ejected_pytest(
        ejected_dir,
        ejected_file,
        base_url=spa_torture_server,
        async_mode=True,
    )
    assert proc.returncode == 0, (
        f"Async CLI-ejected Playwright test failed!\n"
        f"--- GENERATED CODE ---\n{code}\n"
        f"--- STDOUT ---\n{proc.stdout}\n"
        f"--- STDERR ---\n{proc.stderr}"
    )


@pytest.mark.browser
@pytest.mark.parametrize("async_mode", [False, True])
def test_eject_shadow_dom_and_attached_verify_on_real_chromium(
    spa_torture_server: str,
    tmp_path: Path,
    async_mode: bool,
) -> None:
    """Ejected Shadow DOM (`>>>` -> `>>`) sync and --async tests pass on real Chromium while attached."""
    from reinwright.types import BoundingBox

    url = f"{spa_torture_server}/shadow-dom"
    bbox = BoundingBox(x=10.0, y=10.0, width=100.0, height=32.0)
    marks = [
        ElementMark(
            mark_id=1,
            tag="div",
            selector="#shadow-controls-host >>> #shadow-btn",
            bbox=bbox,
        ),
        ElementMark(
            mark_id=2,
            tag="div",
            selector="#outer-shadow-host >>> #inner-shadow-host >>> #nested-shadow-btn",
            bbox=bbox,
        ),
    ]
    steps = [
        StepRecord(
            step_index=1,
            goal="Click shadow buttons",
            url_before=url,
            url_after=url,
            action=AgentAction(action=ActionType.CLICK, mark_id=1),
            outcome=ActionOutcome(success=True, url_after=url),
        ),
        StepRecord(
            step_index=2,
            goal="Click nested shadow button",
            url_before=url,
            url_after=url,
            action=AgentAction(action=ActionType.CLICK, mark_id=2),
            outcome=ActionOutcome(success=True, url_after=url),
        ),
    ]

    ejected_dir = tmp_path / ("shadow_async" if async_mode else "shadow_sync")
    ejected_dir.mkdir(parents=True, exist_ok=True)
    ejected_file = ejected_dir / "test_shadow_ejected.py"
    eject_res = compile_steps_to_playwright(
        steps,
        test_name="shadow_dom_flow",
        marks=marks,
        options=EjectOptions(
            include_harness=True,
            async_mode=async_mode,
            base_url=spa_torture_server,
        ),
        output_path=ejected_file,
    )
    assert eject_res.ast_valid is True
    assert " >>> " not in eject_res.code
    assert '#shadow-controls-host >> #shadow-btn' in eject_res.code
    assert '#outer-shadow-host >> #inner-shadow-host >> #nested-shadow-btn' in eject_res.code

    tree = ast.parse(eject_res.code)
    if async_mode:
        assert "async_driver: AsyncPlaywrightDriver" in eject_res.code
        assert "page = async_driver.page" in eject_res.code
        assert "        await async_harness.averify()" in eject_res.code
        blocks = [n for n in ast.walk(tree) if isinstance(n, ast.AsyncWith)]
        assert blocks and any("averify" in ast.unparse(s) for s in blocks[0].body)
        assert not (ejected_dir / "conftest.py").exists()
    else:
        assert "        harness.verify()" in eject_res.code
        blocks = [n for n in ast.walk(tree) if isinstance(n, ast.With)]
        assert blocks and any("verify" in ast.unparse(s) for s in blocks[0].body)

    proc = _run_ejected_pytest(
        ejected_dir,
        ejected_file,
        base_url=spa_torture_server,
        async_mode=async_mode,
    )
    assert proc.returncode == 0, (
        f"Ejected Shadow DOM test (async_mode={async_mode}) failed!\n"
        f"--- GENERATED CODE ---\n{eject_res.code}\n"
        f"--- STDOUT ---\n{proc.stdout}\n"
        f"--- STDERR ---\n{proc.stderr}"
    )


@pytest.mark.browser
def test_ejected_async_driver_and_bridge_record_events_once_on_real_chromium(
    local_test_server: str,
    tmp_path: Path,
) -> None:
    """Real Chromium: async_driver + async_harness + attach_async_playwright_page records each event once."""
    ejected_dir = tmp_path / "async_single_obs"
    ejected_dir.mkdir(parents=True, exist_ok=True)
    ejected_file = ejected_dir / "test_single_observer.py"
    ejected_file.write_text(
        f"""\
from __future__ import annotations

import pytest

from reinwright import AsyncAssertionHarness
from reinwright.core.async_driver import AsyncPlaywrightDriver
from reinwright.harness.async_playwright_bridge import attach_async_playwright_page


@pytest.mark.asyncio
async def test_single_observer(
    async_driver: AsyncPlaywrightDriver, async_harness: AsyncAssertionHarness
) -> None:
    await async_driver.start()
    page = async_driver.page
    async with attach_async_playwright_page(
        page,
        async_harness,
        invariants={{"no_5xx": False, "no_console_errors": False, "no_page_errors": False}},
    ):
        await page.goto({local_test_server + "/bridge-500"!r})
        await page.wait_for_function("() => window.__fetch500Done === true")
        await page.evaluate("() => console.error('once-only-err')")
        await page.wait_for_timeout(50)
        await async_harness.averify()
    fail_500 = [r for r in async_harness.network_records if "/api/fail-500" in r.url]
    assert len(fail_500) == 1, f"Expected 1 /api/fail-500 record, got {{len(fail_500)}}: {{fail_500}}"
    errs = [e for e in async_harness.console_errors if "once-only-err" in e]
    assert len(errs) == 1, f"Expected 1 console error, got {{len(errs)}}: {{errs}}"
""",
        encoding="utf-8",
    )
    proc = _run_ejected_pytest(
        ejected_dir, ejected_file, base_url=local_test_server, async_mode=True
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
