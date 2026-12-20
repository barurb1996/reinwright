"""Real Chromium E2E tests for Zero-Trust bridge, chaos/mocks, replay stability, and extraction recipes.

Covers non-blocking SSE with concurrent clicks, silent HTTP 500 detection despite optimistic UI,
uncaught pageerror capture, route mocking & chaos on the torture API, ephemeral ID & dynamic
badge replay stability, repeatable-row ambiguity fail-closed vs data-testid replay, and
structural-anchor / Shadow DOM / fail-closed complex extraction recipes.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlencode
from urllib.request import urlopen

import pytest
from playwright.sync_api import Page
from pydantic import BaseModel

from reinwright.core.agent import AIDriver
from reinwright.core.chaos import ChaosConfig, NetworkChaosController
from reinwright.core.driver import PlaywrightDriver
from reinwright.core.extraction_recipes import synthesize_extraction_recipe
from reinwright.core.grounding import extract_page_snapshot
from reinwright.core.providers.mock import MockProvider
from reinwright.core.replay_cache import (
    ReplayCacheStore,
    element_fingerprint,
    find_matching_mark,
)
from reinwright.exceptions import InvariantViolationError
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.playwright_bridge import PlaywrightZeroTrustBridge
from reinwright.types import (
    ActionType,
    AgentAction,
    AgentConfig,
    CacheMode,
    MockRouteConfig,
    PageSnapshot,
    StepRecord,
)

pytestmark = pytest.mark.browser


class _OrderSummary(BaseModel):
    order_id: str
    customer_name: str
    total_amount: float


class _LineItem(BaseModel):
    name: str
    qty: int


class _ComplexOrder(BaseModel):
    order_id: str
    items: list[_LineItem]


class _DynamicStepProvider:
    """Offline deterministic provider resolving mark_ids dynamically during RECORD runs."""

    def __init__(self, resolvers: Sequence[Any]) -> None:
        self._resolvers = list(resolvers)
        self._idx = 0
        self.calls = 0

    @property
    def name(self) -> str:
        return "mock-dynamic"

    def decide_action(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None = None,
    ) -> AgentAction:
        self.calls += 1
        if self._idx >= len(self._resolvers):
            return AgentAction(action=ActionType.DONE, reason="Dynamic script complete")
        resolver = self._resolvers[self._idx]
        self._idx += 1
        return resolver(snapshot)

    def extract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool = True,
    ) -> Any:
        raise AssertionError("Unexpected extract call")


@pytest.mark.browser
def test_bridge_sse_non_blocking_with_concurrent_page_actions(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Open SSE stream emits incremental events while page clicks and fetches run unblocked."""
    harness = AssertionHarness(test_name="torture_sse_non_blocking")
    harness.invariants(no_5xx=True, no_page_errors=True, no_console_errors=True)

    with PlaywrightZeroTrustBridge(browser_page, harness) as bridge:
        browser_page.goto(f"{spa_torture_server}/realtime-and-errors", wait_until="domcontentloaded")
        browser_page.wait_for_function("() => window.__sseEvents.length >= 2", timeout=5_000)

        # Page actions execute immediately while SSE stays open.
        snap = bridge.driver.snapshot(include_screenshot=False, annotate_som=False)
        ping_mark = next(m for m in snap.marks if "Ping Server" in (m.text or ""))
        res = bridge.driver.execute_action(
            AgentAction(action=ActionType.CLICK, mark_id=ping_mark.mark_id),
            snap.marks,
        )
        assert res.success is True
        browser_page.wait_for_function(
            "() => document.getElementById('ping-status').textContent === 'ping:ok'",
            timeout=5_000,
        )

        # Bridge captured both SSE stream and concurrent /api/ping cleanly.
        sse_recs = [r for r in harness.network_records if "/api/sse" in r.url]
        ping_recs = [r for r in harness.network_records if "/api/ping" in r.url]
        assert len(sse_recs) == 1 and sse_recs[0].status == 200
        assert len(ping_recs) == 1 and ping_recs[0].status == 200

        report = harness.verify()
        assert report.passed is True
        browser_page.evaluate("() => window.__sseSource && window.__sseSource.close()")


@pytest.mark.browser
def test_bridge_silent_http_500_caught_despite_optimistic_ui(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Zero-Trust bridge catches silent HTTP 500 even when the SPA renders green optimistic UI."""
    harness = AssertionHarness(test_name="torture_silent_500")
    harness.invariants(no_5xx=True, no_page_errors=True, no_console_errors=False)

    with PlaywrightZeroTrustBridge(browser_page, harness):
        browser_page.goto(f"{spa_torture_server}/realtime-and-errors", wait_until="domcontentloaded")
        browser_page.locator("#trigger-500-btn").click()
        browser_page.wait_for_function("() => window.__silent500Done === true", timeout=5_000)
        browser_page.wait_for_timeout(100)

        # Optimistic UI pretends everything succeeded!
        assert browser_page.locator("#silent-ui-status").inner_text() == "Saved (optimistic)"

        # Zero-Trust AssertionHarness catches the silent backend 500!
        with pytest.raises(InvariantViolationError) as exc_info:
            harness.verify()
        assert "no_5xx" in {v.rule for v in exc_info.value.violations}
        browser_page.evaluate("() => window.__sseSource && window.__sseSource.close()")


@pytest.mark.browser
def test_bridge_uncaught_pageerror_caught_on_click(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Clicking the pageerror trigger produces an uncaught runtime exception caught by harness."""
    harness = AssertionHarness(test_name="torture_pageerror_click")
    harness.invariants(no_5xx=True, no_page_errors=True, no_console_errors=True)

    with PlaywrightZeroTrustBridge(browser_page, harness):
        browser_page.goto(f"{spa_torture_server}/realtime-and-errors", wait_until="domcontentloaded")
        browser_page.locator("#trigger-pageerror-btn").click()
        browser_page.wait_for_function("() => window.__pageErrorFired === true", timeout=5_000)
        browser_page.wait_for_timeout(100)

        assert any(
            "Torture SPA uncaught runtime exception" in err for err in harness.page_errors
        )
        with pytest.raises(InvariantViolationError) as exc_info:
            harness.verify()
        assert "no_page_errors" in {v.rule for v in exc_info.value.violations}
        browser_page.evaluate("() => window.__sseSource && window.__sseSource.close()")


@pytest.mark.browser
def test_driver_mock_route_and_chaos_on_torture_api(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Verify PlaywrightDriver.mock_route (with delay + JSON override) and NetworkChaosController."""
    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    driver.goto(f"{spa_torture_server}/realtime-and-errors", wait_until="domcontentloaded")

    # 1. Mock /api/pricing with deterministic Enterprise response + 40ms delay.
    driver.mock_route(
        MockRouteConfig(
            url_pattern="/api/pricing",
            status=200,
            json_body={"plan": "Enterprise", "price": 499},
            delay_ms=40,
        )
    )
    browser_page.locator("#fetch-pricing-btn").click()
    browser_page.wait_for_function(
        "() => document.getElementById('pricing-status').textContent.includes('Enterprise')",
        timeout=5_000,
    )
    assert browser_page.locator("#pricing-status").inner_text() == "pricing:200:Enterprise:499"

    # 2. Clear routes -> real local server returns Starter:19 again.
    driver.clear_routes()
    browser_page.locator("#fetch-pricing-btn").click()
    browser_page.wait_for_function(
        "() => document.getElementById('pricing-status').textContent.includes('Starter')",
        timeout=5_000,
    )
    assert browser_page.locator("#pricing-status").inner_text() == "pricing:200:Starter:19"

    # 3. NetworkChaosController injects deterministic 503s on /api/pricing.
    chaos_cfg = ChaosConfig(
        profile="flaky_503",
        url_pattern="/api/pricing",
        seed=7,
        failure_rate=0.5,
        status_code=503,
    )
    statuses: list[int] = []
    with NetworkChaosController(browser_page, chaos_cfg) as chaos:
        for _ in range(8):
            status = browser_page.evaluate(
                "async () => (await fetch('/api/pricing', { cache: 'no-store' })).status"
            )
            statuses.append(int(status))
        assert chaos.intercepted_count == 8
    assert 503 in statuses and 200 in statuses
    browser_page.evaluate("() => window.__sseSource && window.__sseSource.close()")


@pytest.mark.browser
def test_replay_ephemeral_ids_and_dynamic_badges_stability(
    browser_page: Page,
    spa_torture_server: str,
    tmp_path: Path,
) -> None:
    """Record on `/forms-and-actions`, reload with rotated `:rN:`/`mui-*` IDs & badges, replay 0-LLM."""
    cache_dir = tmp_path / "replay-cache"
    store = ReplayCacheStore(cache_dir)
    test_name = "torture_ephemeral_ids_replay"

    def _fill_name(snap: PageSnapshot) -> AgentAction:
        mark = next(m for m in snap.marks if "Customer Name" in (m.name or ""))
        return AgentAction(action=ActionType.FILL, mark_id=mark.mark_id, text="Linus Torvalds")

    def _fill_qty(snap: PageSnapshot) -> AgentAction:
        mark = next(m for m in snap.marks if "Quantity" in (m.name or ""))
        return AgentAction(action=ActionType.FILL, mark_id=mark.mark_id, text="7")

    def _click_save(snap: PageSnapshot) -> AgentAction:
        mark = next(m for m in snap.marks if "Save Order" in (m.text or ""))
        return AgentAction(action=ActionType.CLICK, mark_id=mark.mark_id)

    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)

    # 1. RECORD pass
    driver.goto(f"{spa_torture_server}/forms-and-actions")
    first_id = browser_page.locator('input[name="customer_name"]').get_attribute("id")
    first_badge = browser_page.locator("#alerts-badge-btn").inner_text()

    record_ai = AIDriver(
        driver,
        _DynamicStepProvider([_fill_name, _fill_qty, _click_save]),
        config=AgentConfig(
            cache_mode=CacheMode.RECORD,
            cache_dir=str(cache_dir),
            include_screenshots=False,
            annotate_som=False,
        ),
        cache_store=store,
        test_name=test_name,
    )
    record_res = record_ai.achieve("Submit order form")
    assert record_res.completed is True
    assert "/forms-and-actions/submitted" in driver.current_url()

    # 2. Reload page -> server rotates ephemeral IDs (:rN:, mui-XXXXX), alert counter, and timestamp!
    driver.goto(f"{spa_torture_server}/forms-and-actions")
    second_id = browser_page.locator('input[name="customer_name"]').get_attribute("id")
    second_badge = browser_page.locator("#alerts-badge-btn").inner_text()
    assert second_id != first_id
    assert second_badge != first_badge

    # Strict zero-LLM provider for REPLAY mode: any LLM call immediately fails.
    strict_replay_provider = MockProvider(
        actions=[],
        exhausted_action=AgentAction(
            action=ActionType.FAIL,
            reason="Unexpected LLM call during CacheMode.REPLAY",
        ),
    )
    replay_ai = AIDriver(
        driver,
        strict_replay_provider,
        config=AgentConfig(
            cache_mode=CacheMode.REPLAY,
            cache_dir=str(cache_dir),
            include_screenshots=False,
            annotate_som=False,
            turbo_replay=True,
        ),
        cache_store=store,
        test_name=test_name,
    )
    replay_res = replay_ai.achieve("Submit order form")
    assert replay_res.completed is True
    assert replay_res.cache_hits >= 3
    assert len(strict_replay_provider.action_calls) == 0
    assert "/forms-and-actions/submitted" in driver.current_url()
    assert "order:Linus Torvalds||7|" in browser_page.locator("#form-result").inner_text()


@pytest.mark.browser
def test_replay_repeatable_rows_ambiguity_fails_closed(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Identical buttons without distinguishing selector/context must fail closed (`None`)."""
    browser_page.goto(f"{spa_torture_server}/repeatable-rows", wait_until="load")
    snap = extract_page_snapshot(browser_page, annotate_som=False, include_screenshot=False)

    # 3 identical 'Remove Item' buttons with no data-testid and no row heading/context.
    ambiguous_buttons = [
        m
        for m in snap.marks
        if m.tag == "button" and (m.text or "").strip() == "Remove Item"
    ]
    assert len(ambiguous_buttons) == 3

    # Build an ambiguous fingerprint with only tag/role/text — no distinguishing selector/context.
    ambiguous_fp = {
        "tag": "button",
        "role": "button",
        "text": "Remove Item",
        "name": "Remove Item",
    }
    matched = find_matching_mark(ambiguous_fp, ambiguous_buttons)
    assert matched is None, (
        f"Expected fail-closed None for 3 identical ambiguous buttons, got {matched!r}"
    )


@pytest.mark.browser
def test_replay_repeatable_rows_with_testid_replays_exact_row(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """A repeatable row button WITH unique data-testid resolves unambiguously to the exact row."""
    browser_page.goto(f"{spa_torture_server}/repeatable-rows", wait_until="load")
    snap = extract_page_snapshot(browser_page, annotate_som=False, include_screenshot=False)

    beta_delete = next(
        m for m in snap.marks if 'delete-beta' in (m.selector or "")
    )
    fp = element_fingerprint(beta_delete)
    matched = find_matching_mark(fp, snap.marks)
    assert matched is not None
    assert matched.selector == beta_delete.selector

    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    outcome = driver.execute_action(
        AgentAction(action=ActionType.CLICK, mark_id=matched.mark_id),
        snap.marks,
    )
    assert outcome.success is True
    assert browser_page.locator("#row-action-log").inner_text() == "action:deleted:Beta Service"


@pytest.mark.browser
def test_extraction_recipe_structural_anchor_live_replay(
    browser_page: Page,
    spa_torture_server: str,
    tmp_path: Path,
) -> None:
    """ai.read() synthesizes structural-anchor recipe in RECORD and reads LIVE updated DOM in REPLAY."""
    cache_dir = tmp_path / "recipe-cache"
    store = ReplayCacheStore(cache_dir)
    test_name = "torture_structured_recipe"

    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    urlopen(f"{spa_torture_server}/api/set-structured-data?reset=1").read()
    try:
        driver.goto(f"{spa_torture_server}/structured-data")

        record_provider = MockProvider(
            extractions=[
                {
                    "order_id": "ORD-9042",
                    "customer_name": "Ada Lovelace",
                    "total_amount": 49.99,
                }
            ]
        )
        record_ai = AIDriver(
            driver,
            record_provider,
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(cache_dir),
                include_screenshots=False,
                annotate_som=False,
            ),
            cache_store=store,
            test_name=test_name,
        )
        recorded = record_ai.read("Read order summary", _OrderSummary)
        assert recorded == _OrderSummary(
            order_id="ORD-9042",
            customer_name="Ada Lovelace",
            total_amount=49.99,
        )
        assert len(record_provider.extract_calls) == 1

        # Update server-side live data while keeping the EXACT same URL (`/structured-data`)!
        qs = urlencode({"order": "ORD-9999", "customer": "Grace Hopper", "total": "249.75"})
        urlopen(f"{spa_torture_server}/api/set-structured-data?{qs}").read()
        driver.goto(f"{spa_torture_server}/structured-data")

        replay_provider = MockProvider(extractions=[])
        replay_ai = AIDriver(
            driver,
            replay_provider,
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(cache_dir),
                include_screenshots=False,
                annotate_som=False,
            ),
            cache_store=store,
            test_name=test_name,
        )
        replayed = replay_ai.read("Read order summary", _OrderSummary)
        assert replayed == _OrderSummary(
            order_id="ORD-9999",
            customer_name="Grace Hopper",
            total_amount=249.75,
        )
        assert len(replay_provider.extract_calls) == 0
    finally:
        urlopen(f"{spa_torture_server}/api/set-structured-data?reset=1").read()


@pytest.mark.browser
def test_extraction_recipe_shadow_dom_price_card_live_replay(
    browser_page: Page,
    spa_torture_server: str,
    tmp_path: Path,
) -> None:
    """ai.read() synthesizes a Shadow DOM recipe in RECORD and reads live updated Shadow DOM price in REPLAY."""
    cache_dir = tmp_path / "shadow-recipe-cache"
    store = ReplayCacheStore(cache_dir)
    test_name = "torture_shadow_recipe"

    driver = PlaywrightDriver(browser_page, include_screenshots=False, annotate_som=False)
    urlopen(f"{spa_torture_server}/api/set-structured-data?reset=1").read()
    try:
        driver.goto(f"{spa_torture_server}/structured-data")

        record_provider = MockProvider(extractions=[{"value": 79.0}])
        record_ai = AIDriver(
            driver,
            record_provider,
            config=AgentConfig(
                cache_mode=CacheMode.RECORD,
                cache_dir=str(cache_dir),
                include_screenshots=False,
                annotate_som=False,
            ),
            cache_store=store,
            test_name=test_name,
        )
        first_price = record_ai.read("Read Pro Plan Price", float)
        assert first_price == pytest.approx(79.0)

        # Update live Shadow DOM price on the server while keeping the exact same URL!
        urlopen(f"{spa_torture_server}/api/set-structured-data?shadow_price=129.50").read()
        driver.goto(f"{spa_torture_server}/structured-data")

        replay_provider = MockProvider(extractions=[])
        replay_ai = AIDriver(
            driver,
            replay_provider,
            config=AgentConfig(
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(cache_dir),
                include_screenshots=False,
                annotate_som=False,
            ),
            cache_store=store,
            test_name=test_name,
        )
        live_price = replay_ai.read("Read Pro Plan Price", float)
        assert live_price == pytest.approx(129.50)
        assert len(replay_provider.extract_calls) == 0
    finally:
        urlopen(f"{spa_torture_server}/api/set-structured-data?reset=1").read()


@pytest.mark.browser
def test_extraction_recipe_fail_closed_on_complex_list_and_unanchored(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Extraction recipe synthesis must fail closed (`None`) on complex list/nested schemas and unanchored fields."""
    browser_page.goto(f"{spa_torture_server}/structured-data", wait_until="load")
    snap = extract_page_snapshot(browser_page, annotate_som=False, include_screenshot=False)

    # 1. Complex nested list schema must fail closed (never synthesize a corrupt partial recipe).
    complex_payload = _ComplexOrder(
        order_id="ORD-9042",
        items=[_LineItem(name="Widget Alpha", qty=2), _LineItem(name="Widget Beta", qty=1)],
    ).model_dump(mode="json")
    complex_recipe = synthesize_extraction_recipe(
        validated_serializable=complex_payload,
        wrapped=False,
        page=browser_page,
        snapshot=snap,
    )
    assert complex_recipe is None

    # 2. Unanchored ambiguous repeated scalar ("42" appears 3 times with no labels) must fail closed.
    unanchored_recipe = synthesize_extraction_recipe(
        validated_serializable=42,
        wrapped=True,
        page=browser_page,
        snapshot=snap,
    )
    assert unanchored_recipe is None
