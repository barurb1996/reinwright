"""Real headless Chromium async E2E tests (AsyncPlaywrightDriver + AsyncAIDriver + AsyncAssertionHarness)."""

from __future__ import annotations

import http.server
import os
import sys
import threading
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from reinwright.core.async_agent import AsyncAIDriver
from reinwright.core.async_driver import AsyncPlaywrightDriver
from reinwright.core.providers import MockProvider
from reinwright.exceptions import ZeroTrustViolationError
from reinwright.harness.async_harness import AsyncAssertionHarness
from reinwright.types import ActionType, AgentAction, AgentConfig

pytestmark = [pytest.mark.browser, pytest.mark.asyncio]
pytest_plugins = ["pytester"]
_REAL_USER_HOME = Path.home()
_REAL_PW_BROWSERS_PATH = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")


def _make_async_test_server() -> tuple[http.server.ThreadingHTTPServer, str]:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/" or self.path.startswith("/?"):
                body = (
                    b"<!doctype html><html><head><title>Async E2E App</title></head><body>"
                    b"<h1>Async Checkout</h1>"
                    b'<button id="pay-btn" onclick="pay()">Pay Now</button>'
                    b'<div id="status">idle</div>'
                    b"<script>"
                    b"async function pay() {"
                    b"  const r = await fetch('/api/pay');"
                    b"  const j = await r.json();"
                    b"  document.getElementById('status').textContent = j.receipt;"
                    b"}"
                    b"</script></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/api/pay":
                body = b'{"receipt":"ORDER-ASYNC-901","ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/leak":
                body = b"<html><head><title>Leak</title></head><body>Key: AKIAIOSFODNN7EXAMPLE</body></html>"
                self.send_response(500)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


@pytest.fixture(scope="module")
def async_demo_server() -> Generator[str, None, None]:
    server, base_url = _make_async_test_server()
    try:
        yield base_url
    finally:
        server.shutdown()
        server.server_close()


async def test_real_chromium_async_driver_ai_and_harness_end_to_end(async_demo_server: str) -> None:
    """Real async Chromium: AsyncPlaywrightDriver + AsyncAIDriver + AsyncAssertionHarness end-to-end."""
    try:
        driver = await AsyncPlaywrightDriver.launch(
            browser_type="chromium",
            headless=True,
            include_screenshots=False,
        )
    except Exception as exc:
        if os.environ.get("REINWRIGHT_REQUIRE_BROWSER") == "1":
            raise
        pytest.skip(f"Headless Chromium unavailable: {exc}")

    class _Receipt(BaseModel):
        receipt: str

    harness = AsyncAssertionHarness(test_name="test_real_chromium_async_e2e")
    harness.attach_async_driver(driver)
    harness.invariants(no_5xx=True, no_console_errors=True, no_page_errors=True)
    harness.expect_network("/api/pay", status=200, min_count=1)

    try:
        await driver.goto(async_demo_server)
        snap = await driver.snapshot()
        pay_mark = next(m.mark_id for m in snap.marks if "Pay Now" in (m.text or ""))

        provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.CLICK, mark_id=pay_mark, reason="click Pay Now"),
                AgentAction(action=ActionType.DONE, reason="paid"),
            ],
            extractions=[{"receipt": "ORDER-ASYNC-901"}],
        )
        ai = AsyncAIDriver(
            driver,
            provider,
            config=AgentConfig(include_screenshots=False),
            hooks=[harness],
        )
        goal_res = await ai.achieve("Complete payment")
        assert goal_res.completed is True

        receipt = await ai.read("Extract receipt code", _Receipt)
        assert receipt.receipt == "ORDER-ASYNC-901"

        await harness.expect_text("ORDER-ASYNC-901")
        report = await harness.afinalize()
        assert report.passed is True
    finally:
        await driver.aclose()


async def test_real_chromium_async_bridge_catches_500_html_secret_leak(async_demo_server: str) -> None:
    """Real async Playwright Page + AsyncPlaywrightZeroTrustBridge detects secret leaked in HTTP 500 HTML."""
    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:
        if os.environ.get("REINWRIGHT_REQUIRE_BROWSER") == "1":
            raise
        pytest.skip(f"playwright async_api unavailable: {exc}")

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        try:
            page = await browser.new_page()
            with pytest.raises(ZeroTrustViolationError) as exc_info:
                async with AsyncAssertionHarness(test_name="test_async_bridge_leak") as harness:
                    harness.attach_async_page(
                        page,
                        invariants={"no_5xx": False, "no_console_errors": False, "no_secret_leaks": True},
                    )
                    await page.goto(f"{async_demo_server}/leak")
            assert any(v.rule == "no_secret_leaks" for v in exc_info.value.report.invariant_violations)
        finally:
            await browser.close()


@pytest.mark.browser
@pytest.mark.asyncio
async def test_real_chromium_pytest_asyncio_fixtures_zero_leaks(
    pytester: pytest.Pytester,
    monkeypatch: pytest.MonkeyPatch,
    async_demo_server: str,
) -> None:
    """Non-mocked acceptance gate: 3 consecutive tests using built-in async_driver + async_harness."""
    import subprocess

    pytest.importorskip("playwright.async_api")
    if _REAL_PW_BROWSERS_PATH:
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", _REAL_PW_BROWSERS_PATH)
    else:
        cache_dir = (
            _REAL_USER_HOME / "Library" / "Caches" / "ms-playwright"
            if sys.platform == "darwin"
            else (
                _REAL_USER_HOME / "AppData" / "Local" / "ms-playwright"
                if sys.platform == "win32"
                else _REAL_USER_HOME / ".cache" / "ms-playwright"
            )
        )
        if cache_dir.exists():
            monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(cache_dir))

    def _playwright_child_pids() -> set[int]:
        out = subprocess.check_output(["ps", "-axo", "pid,args"], text=True)
        pids: set[int] = set()
        for line in out.splitlines():
            low = line.lower()
            if "chrome-headless-shell" in low or "playwright/driver" in low or "chromium" in low:
                parts = line.strip().split(None, 1)
                if parts and parts[0].isdigit():
                    pids.add(int(parts[0]))
        return pids

    before_pids = _playwright_child_pids()
    pytester.makepyfile(
        test_three_async_browser_tests=f"""
        import pytest

        pytestmark = [pytest.mark.browser, pytest.mark.asyncio]

        async def test_one(async_driver, async_harness):
            await async_driver.goto("{async_demo_server}/")
            await async_harness.expect_title("Async E2E App")
            await async_harness.expect_text("Async Checkout")

        async def test_two(async_driver, async_harness):
            await async_driver.goto("{async_demo_server}/")
            await async_harness.expect_url("{async_demo_server}")
            res = await async_harness.expect_text("Pay Now")
            assert res.passed is True

        async def test_three(async_driver, async_harness):
            await async_driver.goto("{async_demo_server}/")
            await async_harness.expect_selector_visible("#pay-btn")
            await async_harness.expect_text("idle")
        """
    )
    proc = pytester.runpytest_subprocess(
        "-W",
        "error::ResourceWarning",
        "-o",
        "asyncio_default_fixture_loop_scope=function",
        f"--reinwright-report-dir={pytester.path / 'rpt'}",
        "-v",
    )
    assert proc.ret == 0, f"STDOUT:\n{proc.stdout.str()}\nSTDERR:\n{proc.stderr.str()}"
    proc.stdout.fnmatch_lines(["*3 passed*"])
    assert "ResourceWarning" not in proc.stderr.str()
    assert "ResourceWarning" not in proc.stdout.str()
    leaked_pids = _playwright_child_pids() - before_pids
    assert not leaked_pids, f"Leaked Chromium/Playwright child process PIDs: {sorted(leaked_pids)}"


@pytest.mark.browser
@pytest.mark.asyncio
async def test_sync_record_dom_recipe_replayed_in_async_aidriver_zero_llm_calls(
    tmp_path: Path,
    spa_torture_server: str,
) -> None:
    """Review Focus #4: sync AIDriver.read() RECORD -> dom_spec (no text_anchor) -> AsyncAIDriver.read() REPLAY at 0 LLM calls."""
    import asyncio

    from playwright.async_api import async_playwright
    from playwright.sync_api import sync_playwright

    from reinwright.core.agent import AIDriver
    from reinwright.core.driver import PlaywrightDriver
    from reinwright.core.replay_cache import ReplayCacheStore
    from reinwright.types import CacheMode

    class _OrderTotal(BaseModel):
        total: float

    cache_dir = tmp_path / "cross_mode_recipe_cache"
    store = ReplayCacheStore(cache_dir)
    test_name = "test_rf4_cross_mode_recipe"

    def _sync_record() -> float:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                driver = PlaywrightDriver(page, include_screenshots=False, annotate_som=False)
                driver.goto(f"{spa_torture_server}/structured-data?total=49.99")
                rec_provider = MockProvider(extractions=[{"total": 49.99}])
                ai = AIDriver(
                    driver,
                    rec_provider,
                    config=AgentConfig(
                        include_screenshots=False,
                        cache_mode=CacheMode.RECORD,
                        cache_dir=str(cache_dir),
                    ),
                    cache_store=store,
                    test_name=test_name,
                )
                res = ai.read("Extract total amount", _OrderTotal, cache_key="rf4-total")
                assert len(rec_provider.extract_calls) == 1
                return res.total
            finally:
                browser.close()

    recorded_total = await asyncio.to_thread(_sync_record)
    assert recorded_total == pytest.approx(49.99)

    saved_recipe = store.get_extraction(test_name, "rf4-total")
    assert saved_recipe is not None, "Expected sync AIDriver.read() RECORD to persist recipe"
    field_spec = saved_recipe["fields"]["total"]
    assert "dom" in field_spec, f"Expected dom_spec in saved recipe: {saved_recipe}"
    assert "text" not in field_spec, f"Expected no text_anchor fallback when dom_spec saved: {saved_recipe}"

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        try:
            page = await browser.new_page()
            async_driver = AsyncPlaywrightDriver(page, include_screenshots=False, annotate_som=False)
            await async_driver.goto(f"{spa_torture_server}/structured-data?total=88.50")
            replay_provider = MockProvider()
            async_ai = AsyncAIDriver(
                async_driver,
                replay_provider,
                config=AgentConfig(
                    include_screenshots=False,
                    cache_mode=CacheMode.REPLAY,
                    cache_dir=str(cache_dir),
                ),
                cache_store=store,
                test_name=test_name,
            )
            replayed = await async_ai.read("Extract total amount", _OrderTotal, cache_key="rf4-total")
            assert replayed.total == pytest.approx(88.50)
            assert len(replay_provider.extract_calls) == 0
        finally:
            await browser.close()


async def test_real_chromium_session_storage_leak_and_closed_page_fail_closed(
    async_demo_server: str,
) -> None:
    """Review Focus #2 on REAL Chromium: sync sessionStorage leak + closed-page fail-closed (sync & async)."""
    import asyncio

    from playwright.async_api import async_playwright
    from playwright.sync_api import sync_playwright

    from reinwright.core.driver import PlaywrightDriver
    from reinwright.harness.assertions import AssertionHarness

    secret = "AKIAIOSFODNN7EXAMPLE"

    def _run_sync_checks() -> None:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                driver = PlaywrightDriver(page, include_screenshots=False)
                harness = AssertionHarness(driver, test_name="rf2_sync_real_chromium")
                harness.invariants(https_only=True, secure_cookies=True, no_secret_leaks=True)
                driver.goto(async_demo_server)
                page.evaluate("val => window.sessionStorage.setItem('aws_key', val)", secret)
                assert driver.session_storage()["aws_key"] == secret
                with pytest.raises(ZeroTrustViolationError) as leak_exc:
                    harness.verify()
                assert any(
                    v.rule == "no_secret_leaks" for v in leak_exc.value.report.invariant_violations
                )

                # Clear secret, then close page -> verify() MUST fail closed (never passed=True)
                page.evaluate("() => window.sessionStorage.clear()")
                page.close()
                with pytest.raises(ZeroTrustViolationError) as closed_exc:
                    harness.verify()
                assert closed_exc.value.report.passed is False
                assert closed_exc.value.report.invariant_violations
            finally:
                browser.close()

    await asyncio.to_thread(_run_sync_checks)

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        try:
            page = await browser.new_page()
            adriver = AsyncPlaywrightDriver(page, include_screenshots=False)
            aharness = AsyncAssertionHarness(test_name="rf2_async_real_chromium")
            aharness.attach_async_driver(adriver)
            aharness.invariants(https_only=True, secure_cookies=True, no_secret_leaks=True)
            await adriver.goto(async_demo_server)
            await page.evaluate("val => window.sessionStorage.setItem('aws_key', val)", secret)
            assert (await adriver.session_storage())["aws_key"] == secret

            # Sync verify()/evaluate()/finalize() MUST raise RuntimeError naming averify()/aevaluate()
            with pytest.raises(RuntimeError, match="averify"):
                aharness.verify()

            await page.close()
            with pytest.raises(Exception, match="(?i)closed"):
                await aharness.expect_text("Internal Server Error", present=False)
            with pytest.raises(Exception, match="(?i)closed"):
                await aharness.expect_title("", exact=True)
            with pytest.raises(ZeroTrustViolationError) as aclosed_exc:
                await aharness.averify()
            assert aclosed_exc.value.report.passed is False
            assert aclosed_exc.value.report.invariant_violations
        finally:
            await browser.close()


async def test_real_chromium_console_and_pageerror_secret_leaks_and_closed_sync_oracles(
    async_demo_server: str,
) -> None:
    """Real Chromium: console.error/pageerror secret leaks fail closed while public lists stay redacted."""
    import asyncio

    from playwright.async_api import async_playwright
    from playwright.sync_api import sync_playwright

    from reinwright.core.driver import PlaywrightDriver
    from reinwright.harness.assertions import AssertionHarness

    aws_key = "AKIAIOSFODNN7EXAMPLE"
    sk_key = "sk-proj-1234567890abcdef1234567890"

    def _run_sync() -> None:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                driver = PlaywrightDriver(page, include_screenshots=False)
                harness = AssertionHarness(driver, test_name="sync_console_secret_chromium")
                harness.invariants(no_console_errors=False, no_page_errors=False, no_secret_leaks=True)
                driver.goto(async_demo_server)
                page.evaluate("k => console.error('Auth key ' + k)", aws_key)
                page.evaluate("k => setTimeout(() => { throw new Error('Token ' + k); }, 0)", sk_key)
                page.wait_for_timeout(100)

                assert harness.console_errors and all(aws_key not in m for m in harness.console_errors)
                assert harness.page_errors and all(sk_key not in m for m in harness.page_errors)
                report = harness.evaluate()
                assert report.passed is False
                assert any(v.rule == "no_secret_leaks" for v in report.invariant_violations)
                sec_report = harness.audit_security(check_headers=False, check_cookies=False, check_secrets=True)
                assert sec_report.passed is False
                assert aws_key not in sec_report.model_dump_json()
                assert sk_key not in sec_report.model_dump_json()

                page.close()
                with pytest.raises(Exception, match="(?i)closed"):
                    harness.expect_text("Internal Server Error", present=False)
                with pytest.raises(Exception, match="(?i)closed"):
                    harness.expect_title("", exact=True)
            finally:
                browser.close()

    await asyncio.to_thread(_run_sync)

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        try:
            page = await browser.new_page()
            harness = AsyncAssertionHarness(test_name="async_console_secret_chromium")
            harness.attach_async_page(
                page,
                invariants={"no_console_errors": False, "no_page_errors": False, "no_secret_leaks": True},
            )
            await page.goto(async_demo_server)
            await page.evaluate("k => console.error('Auth key ' + k)", aws_key)
            await page.evaluate("k => setTimeout(() => { throw new Error('Token ' + k); }, 0)", sk_key)
            await page.wait_for_timeout(100)

            assert harness.console_errors and all(aws_key not in m for m in harness.console_errors)
            assert harness.page_errors and all(sk_key not in m for m in harness.page_errors)
            report = await harness.aevaluate()
            assert report.passed is False
            assert any(v.rule == "no_secret_leaks" for v in report.invariant_violations)
            sec_report = await harness.audit_security(
                check_headers=False, check_cookies=False, check_secrets=True
            )
            assert sec_report.passed is False
            assert aws_key not in sec_report.model_dump_json()
            assert sk_key not in sec_report.model_dump_json()
        finally:
            await browser.close()

