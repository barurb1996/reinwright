"""Real headless Chromium E2E tests for `--reinwright-zero-trust --reinwright-trace`."""

from __future__ import annotations

import http.server
import json
import os
import threading
import zipfile
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest

pytestmark = [pytest.mark.browser]
pytest_plugins = ["pytester"]

_REAL_USER_HOME = Path.home()
_REAL_PW_BROWSERS_PATH = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")


def _make_dropin_server() -> tuple[http.server.ThreadingHTTPServer, str]:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_html(self, status: int, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/ok":
                self._send_html(
                    200,
                    b"<!doctype html><html><head><title>OK</title></head><body><h1>All good</h1></body></html>",
                )
            elif self.path == "/silent-500":
                self._send_html(
                    200,
                    (
                        b"<!doctype html><html><head><title>Silent 500</title></head><body>"
                        b"<h1>Rendered OK</h1>"
                        b"<script>fetch('/api/boom');</script>"
                        b"</body></html>"
                    ),
                )
            elif self.path == "/api/boom":
                body = b'{"error":"internal"}'
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/pageerror":
                self._send_html(
                    200,
                    (
                        b"<!doctype html><html><head><title>Page Error</title></head><body>"
                        b"<h1>Crash</h1>"
                        b"<script>setTimeout(() => { throw new Error('uncaught boom'); }, 10);</script>"
                        b"</body></html>"
                    ),
                )
            else:
                self.send_response(404)
                self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


@pytest.fixture(scope="module")
def dropin_server() -> Generator[str, None, None]:
    server, base_url = _make_dropin_server()
    try:
        yield base_url
    finally:
        server.shutdown()
        server.server_close()


def _configure_pw_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(_REAL_USER_HOME))
    if _REAL_PW_BROWSERS_PATH:
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", _REAL_PW_BROWSERS_PATH)


def _assert_valid_trace_zip(zip_path: Path) -> None:
    assert zip_path.is_file(), f"Missing trace archive: {zip_path}"
    assert zip_path.stat().st_size > 0, f"Empty trace archive: {zip_path}"
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        assert names, f"Trace zip has no entries: {zip_path}"
        assert any(name.endswith(".trace") or "trace" in name for name in names), (
            f"Unexpected trace zip contents in {zip_path}: {names[:10]}"
        )


def _load_jsonl_records(report_dir: Path) -> list[dict[str, Any]]:
    jsonl_path = report_dir / "evidence.jsonl"
    assert jsonl_path.is_file(), f"Expected evidence.jsonl in {report_dir}"
    return [
        json.loads(line)
        for line in jsonl_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


@pytest.mark.parametrize("fail_route", ["/silent-500", "/pageerror"])
def test_sync_dropin_zero_trust_trace_on_failure(
    pytester: pytest.Pytester,
    monkeypatch: pytest.MonkeyPatch,
    dropin_server: str,
    fail_route: str,
) -> None:
    """Sync unmodified `page`: 0 traces on pass, valid linked .zip on Zero-Trust failure."""
    _configure_pw_env(monkeypatch)
    pytester.makeconftest(
        """
        import pytest
        from playwright.sync_api import sync_playwright

        @pytest.fixture
        def page():
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                context = browser.new_context()
                pg = context.new_page()
                try:
                    yield pg
                finally:
                    context.close()
                    browser.close()
        """
    )
    pytester.makepyfile(
        test_sync_dropin=f"""
        def test_pass_sync(page):
            page.goto("{dropin_server}/ok")
            assert page.locator("h1").inner_text() == "All good"

        def test_fail_sync(page):
            page.goto("{dropin_server}{fail_route}")
            page.wait_for_timeout(150)
        """
    )
    report_dir = pytester.path / "report"
    result = pytester.runpytest(
        "--reinwright-zero-trust",
        "--reinwright-trace=on-failure",
        f"--reinwright-report-dir={report_dir}",
        "-v",
    )
    result.assert_outcomes(passed=1, failed=1)

    zips = sorted((report_dir / "traces").glob("*.zip")) if (report_dir / "traces").is_dir() else []
    assert len(zips) == 1, f"Expected exactly 1 trace zip for failing test, got: {zips}"
    _assert_valid_trace_zip(zips[0])

    records = _load_jsonl_records(report_dir)
    by_name = {r["test_name"].split("::")[-1]: r for r in records}
    assert not by_name["test_pass_sync"]["metadata"].get("trace_path")
    trace_rel = by_name["test_fail_sync"]["metadata"].get("trace_path")
    assert trace_rel and trace_rel.startswith("traces/") and trace_rel.endswith(".zip")
    assert (report_dir / trace_rel).resolve() == zips[0].resolve()

    html = (report_dir / "report.html").read_text(encoding="utf-8")
    assert trace_rel in html


def test_async_dropin_zero_trust_trace_on_failure(
    pytester: pytest.Pytester,
    monkeypatch: pytest.MonkeyPatch,
    dropin_server: str,
) -> None:
    """Async unmodified `page` under pytest-asyncio: 0 traces on pass, valid linked .zip on fail."""
    _configure_pw_env(monkeypatch)
    pytester.makeconftest(
        """
        import pytest_asyncio
        from playwright.async_api import async_playwright

        @pytest_asyncio.fixture
        async def page():
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                context = await browser.new_context()
                pg = await context.new_page()
                try:
                    yield pg
                finally:
                    await context.close()
                    await browser.close()
        """
    )
    pytester.makepyfile(
        test_async_dropin=f"""
        import pytest

        pytestmark = pytest.mark.asyncio

        async def test_pass_async(page):
            await page.goto("{dropin_server}/ok")
            assert await page.locator("h1").inner_text() == "All good"

        async def test_fail_async(page):
            await page.goto("{dropin_server}/silent-500")
            await page.wait_for_timeout(150)

        async def test_pytest_fail_async(page):
            await page.goto("{dropin_server}/ok")
            pytest.fail("explicit BaseException failure")
        """
    )
    report_dir = pytester.path / "report-async"
    result = pytester.runpytest(
        "--reinwright-zero-trust",
        "--reinwright-trace=on-failure",
        f"--reinwright-report-dir={report_dir}",
        "-v",
    )
    result.assert_outcomes(passed=1, failed=2)

    zips = sorted((report_dir / "traces").glob("*.zip")) if (report_dir / "traces").is_dir() else []
    assert len(zips) == 2, f"Expected 2 trace zips for failing async tests, got: {zips}"
    for zp in zips:
        _assert_valid_trace_zip(zp)

    records = _load_jsonl_records(report_dir)
    by_name = {r["test_name"].split("::")[-1]: r for r in records}
    assert not by_name["test_pass_async"]["metadata"].get("trace_path")
    html = (report_dir / "report.html").read_text(encoding="utf-8")
    seen_paths: set[str] = set()
    for failing_name in ("test_fail_async", "test_pytest_fail_async"):
        trace_rel = by_name[failing_name]["metadata"].get("trace_path")
        assert trace_rel and trace_rel.startswith("traces/") and trace_rel.endswith(".zip")
        assert (report_dir / trace_rel).is_file()
        assert trace_rel in html
        seen_paths.add((report_dir / trace_rel).resolve().as_posix())
    assert seen_paths == {zp.resolve().as_posix() for zp in zips}


def test_async_dropin_zero_trust_default_trace_off_no_unverified_teardown(
    pytester: pytest.Pytester,
    monkeypatch: pytest.MonkeyPatch,
    dropin_server: str,
) -> None:
    """Default `--reinwright-zero-trust` (`--reinwright-trace=off`) drains async bodies in call phase."""
    _configure_pw_env(monkeypatch)
    pytester.makeconftest(
        """
        import pytest_asyncio
        from playwright.async_api import async_playwright

        @pytest_asyncio.fixture
        async def page():
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                context = await browser.new_context()
                pg = await context.new_page()
                try:
                    yield pg
                finally:
                    await context.close()
                    await browser.close()
        """
    )
    pytester.makepyfile(
        test_async_default_off=f"""
        import pytest

        pytestmark = pytest.mark.asyncio

        async def test_fail_default_trace_off(page):
            await page.goto("{dropin_server}/silent-500")
            await page.wait_for_timeout(150)
        """
    )
    report_dir = pytester.path / "report-default-off"
    result = pytester.runpytest(
        "--reinwright-zero-trust",
        f"--reinwright-report-dir={report_dir}",
        "-v",
    )
    result.assert_outcomes(failed=1)
    stdout = result.stdout.str()
    assert "async_teardown_unverified" not in stdout
    zips = sorted((report_dir / "traces").glob("*.zip")) if (report_dir / "traces").is_dir() else []
    assert zips == []
    records = _load_jsonl_records(report_dir)
    assert len(records) == 1
    rules = {v["rule"] for v in records[0]["verification"]["invariant_violations"]}
    assert "no_5xx" in rules
    assert "async_teardown_unverified" not in rules
    assert not records[0]["metadata"].get("trace_path")


def test_async_preattached_bridge_preserves_dropin_trace_on_failure(
    pytester: pytest.Pytester,
    monkeypatch: pytest.MonkeyPatch,
    dropin_server: str,
) -> None:
    """Pre-attached async bridge inside setup still records `--reinwright-trace=on-failure`."""
    _configure_pw_env(monkeypatch)
    pytester.makeconftest(
        """
        import pytest_asyncio
        from playwright.async_api import async_playwright

        @pytest_asyncio.fixture
        async def page():
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                context = await browser.new_context()
                pg = await context.new_page()
                try:
                    yield pg
                finally:
                    await context.close()
                    await browser.close()

        @pytest_asyncio.fixture
        async def preattached_page(page, async_harness):
            async_harness.attach_async_page(page, default_invariants=True)
            return page
        """
    )
    pytester.makepyfile(
        test_preattached=f"""
        import pytest

        pytestmark = pytest.mark.asyncio

        async def test_preattached_fail(preattached_page, page):
            await preattached_page.goto("{dropin_server}/silent-500")
            await preattached_page.wait_for_timeout(150)
        """
    )
    report_dir = pytester.path / "report-preattached"
    result = pytester.runpytest(
        "--reinwright-zero-trust",
        "--reinwright-trace=on-failure",
        f"--reinwright-report-dir={report_dir}",
        "-v",
    )
    result.assert_outcomes(failed=1)
    zips = sorted((report_dir / "traces").glob("*.zip")) if (report_dir / "traces").is_dir() else []
    assert len(zips) == 1
    _assert_valid_trace_zip(zips[0])
    records = _load_jsonl_records(report_dir)
    trace_rel = records[0]["metadata"].get("trace_path")
    assert trace_rel and (report_dir / trace_rel).resolve() == zips[0].resolve()
    html = (report_dir / "report.html").read_text(encoding="utf-8")
    assert trace_rel in html


def test_async_dropin_page_and_sync_harness_active_page_invariants_fail_closed(
    pytester: pytest.Pytester,
    monkeypatch: pytest.MonkeyPatch,
    dropin_server: str,
) -> None:
    """Async (page, harness) under --reinwright-zero-trust with https_only/no_secret_leaks MUST fail closed."""
    _configure_pw_env(monkeypatch)
    pytester.makeconftest(
        """
        import pytest_asyncio
        from playwright.async_api import async_playwright

        @pytest_asyncio.fixture
        async def page():
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                context = await browser.new_context()
                pg = await context.new_page()
                try:
                    yield pg
                finally:
                    await context.close()
                    await browser.close()
        """
    )
    pytester.makepyfile(
        test_async_page_and_sync_harness=f"""
        import pytest

        pytestmark = pytest.mark.asyncio

        async def test_https_only_fails_closed(page, harness):
            harness.invariants(https_only=True)
            await page.goto("{dropin_server}/ok")

        async def test_secret_leak_in_session_storage_fails_closed(page, harness):
            harness.invariants(no_secret_leaks=True)
            await page.goto("{dropin_server}/ok")
            await page.evaluate("() => window.sessionStorage.setItem('tok', 'AKIAIOSFODNN7EXAMPLE')")
        """
    )
    report_dir = pytester.path / "report-async-page-harness"
    result = pytester.runpytest(
        "--reinwright-zero-trust",
        f"--reinwright-report-dir={report_dir}",
        "-v",
    )
    result.assert_outcomes(failed=2)
    records = _load_jsonl_records(report_dir)
    by_name = {r["test_name"].split("::")[-1]: r for r in records}
    https_rules = {
        v["rule"] for v in by_name["test_https_only_fails_closed"]["verification"]["invariant_violations"]
    }
    leak_rules = {
        v["rule"]
        for v in by_name["test_secret_leak_in_session_storage_fails_closed"]["verification"][
            "invariant_violations"
        ]
    }
    assert "https_only" in https_rules
    assert "no_secret_leaks" in leak_rules

