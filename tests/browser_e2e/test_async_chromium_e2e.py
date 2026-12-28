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
