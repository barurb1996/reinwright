"""Real pytest-asyncio integration and v3.1 async runtime hardening tests."""

from __future__ import annotations

import asyncio
import inspect
import threading
import warnings
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import BaseModel

from reinwright.core.async_agent import AsyncAIDriver
from reinwright.core.async_driver import AsyncPlaywrightDriver
from reinwright.core.providers import MockProvider
from reinwright.core.providers.async_base import AsyncBaseHTTPProvider
from reinwright.core.replay_cache import ReplayCacheStore
from reinwright.exceptions import ZeroTrustViolationError
from reinwright.harness.async_harness import AsyncAssertionHarness
from reinwright.harness.async_playwright_bridge import AsyncPlaywrightZeroTrustBridge
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AgentConfig,
    BoundingBox,
    CacheMode,
    ElementMark,
    PageSnapshot,
    ProviderConfig,
)


class _FakeAsyncPage:
    """Minimal async Playwright Page stub supporting `.on()` / `.remove_listener()`."""

    def __init__(self, url: str = "https://app.example.test/") -> None:
        self.url = url
        self._listeners: dict[str, list[Any]] = {}

    def on(self, event: str, handler: Any) -> None:
        self._listeners.setdefault(event, []).append(handler)

    def remove_listener(self, event: str, handler: Any) -> None:
        handlers = self._listeners.get(event, [])
        if handler in handlers:
            handlers.remove(handler)

    def emit(self, event: str, payload: Any) -> None:
        for handler in list(self._listeners.get(event, [])):
            handler(payload)

    async def title(self) -> str:
        return "App"

    async def inner_text(self, selector: str) -> str:
        return "Loaded"

    async def evaluate(self, script: str, *args: Any) -> Any:
        return {}


class _FakeAsyncRequest:
    def __init__(self, url: str, method: str = "GET", resource_type: str = "document") -> None:
        self.url = url
        self.method = method
        self.resource_type = resource_type
        self.headers: dict[str, str] = {}
        self.post_data = None


class _FakeAsyncResponse:
    def __init__(
        self,
        url: str,
        *,
        status: int,
        content_type: str,
        body: str,
        delay_s: float = 0.01,
    ) -> None:
        self.url = url
        self.status = status
        self.headers = {"content-type": content_type}
        self.request = _FakeAsyncRequest(url)
        self._body = body
        self._delay_s = delay_s

    async def text(self) -> str:
        await asyncio.sleep(self._delay_s)
        return self._body


@pytest.mark.asyncio
async def test_async_bridge_captures_html_xml_js_bodies_for_error_and_secret_leaks() -> None:
    """AsyncPlaywrightZeroTrustBridge must capture HTML/XML/JS bodies when status>=400 or no_secret_leaks=True."""
    page = _FakeAsyncPage("https://app.example.test/dashboard")
    harness = AsyncAssertionHarness(test_name="test_html_xml_js_body_capture")
    harness.invariants(no_5xx=False, no_secret_leaks=True)
    bridge = AsyncPlaywrightZeroTrustBridge(page, harness)

    try:
        # 1. HTTP 500 HTML error page containing a leaked AWS key
        page.emit(
            "response",
            _FakeAsyncResponse(
                "https://app.example.test/error",
                status=500,
                content_type="text/html; charset=utf-8",
                body="<html><body>Error: AWS_KEY=AKIAIOSFODNN7EXAMPLE</body></html>",
            ),
        )
        # 2. HTTP 200 JS bundle leaking an OpenAI-style key (no_secret_leaks=True)
        page.emit(
            "response",
            _FakeAsyncResponse(
                "https://app.example.test/app.js",
                status=200,
                content_type="application/javascript",
                body="window.__CFG = { key: 'sk-ant-api03-secretvalue1234567890abcdef' };",
            ),
        )
        # 3. HTTP 400 XML fault body
        page.emit(
            "response",
            _FakeAsyncResponse(
                "https://app.example.test/soap",
                status=400,
                content_type="application/xml",
                body="<fault><detail>Invalid token</detail></fault>",
            ),
        )

        # afinalize() must await adrain() and detect the secret leaks fail-closed
        with pytest.raises(ZeroTrustViolationError) as exc_info:
            await harness.afinalize()

        assert any(v.rule == "no_secret_leaks" for v in exc_info.value.report.invariant_violations)
        records = harness.network_records
        assert len(records) == 3
        assert all(r.response_body is not None for r in records)
        # Stored response_body is redacted (raw secret never exposed on public NetworkRecord)
        assert "AKIAIOSFODNN7EXAMPLE" not in str(records[0].response_body)
    finally:
        await bridge.aclose()


@pytest.mark.asyncio
async def test_async_harness_fixture_auto_attaches_async_driver_without_async_ai(
    async_driver: AsyncPlaywrightDriver,
    async_harness: AsyncAssertionHarness,
) -> None:
    """Requesting (async_driver, async_harness) without async_ai must still wire runtime observers."""
    assert async_harness._async_driver is async_driver
    assert async_driver._listeners_requested is True


def test_async_base_provider_closes_previous_client_on_event_loop_switch() -> None:
    """Switching event loops must close the previous httpx.AsyncClient instead of leaking sockets."""

    class _DummyAsyncProvider(AsyncBaseHTTPProvider):
        provider_name = "dummy"

    provider = _DummyAsyncProvider(
        ProviderConfig(provider="mock", api_key="test-key", model="test-model"),
        api_key="test-key",
        model="test-model",
        base_url="https://api.example.test",
        async_transport=httpx.MockTransport(lambda _req: httpx.Response(200, json={"ok": True})),
    )

    clients: list[httpx.AsyncClient] = []

    async def _touch() -> httpx.AsyncClient:
        client = provider._get_async_client()
        clients.append(client)
        await asyncio.sleep(0)
        return client

    first = asyncio.run(_touch())
    second = asyncio.run(_touch())
    assert first is not second
    assert first.is_closed is True
    asyncio.run(provider.aclose())
    assert second.is_closed is True


@pytest.mark.asyncio
async def test_async_agent_offloads_replay_cache_io_to_worker_thread(tmp_path: Path) -> None:
    """AsyncAIDriver must offload ReplayCacheStore disk reads/writes via asyncio.to_thread."""
    loop_thread = threading.get_ident()
    io_threads: list[tuple[str, int]] = []

    class _ThreadTrackingCacheStore(ReplayCacheStore):
        def put_action(self, *args: Any, **kwargs: Any) -> Any:
            io_threads.append(("put_action", threading.get_ident()))
            return super().put_action(*args, **kwargs)

        def get_action_with_meta(self, *args: Any, **kwargs: Any) -> Any:
            io_threads.append(("get_action_with_meta", threading.get_ident()))
            return super().get_action_with_meta(*args, **kwargs)

        def put_extraction(self, *args: Any, **kwargs: Any) -> Any:
            io_threads.append(("put_extraction", threading.get_ident()))
            return super().put_extraction(*args, **kwargs)

        def get_extraction(self, *args: Any, **kwargs: Any) -> Any:
            io_threads.append(("get_extraction", threading.get_ident()))
            return super().get_extraction(*args, **kwargs)

    class _FakeAsyncDriver:
        def __init__(self) -> None:
            self._url = "https://shop.example.test/cart"

        async def snapshot(self, **kwargs: Any) -> PageSnapshot:
            return PageSnapshot(
                url=self._url,
                title="Cart",
                text_excerpt="Subtotal: $42.00",
                marks=[
                    ElementMark(
                        mark_id=1,
                        tag="button",
                        text="Checkout",
                        bbox=BoundingBox(x=10, y=10, width=100, height=32),
                    )
                ],
            )

        async def execute_action(self, action: AgentAction, marks: Any) -> ActionOutcome:
            return ActionOutcome(success=True, url_after=self._url, duration_ms=1.0)

        async def current_url(self) -> str:
            return self._url

    class _Price(BaseModel):
        subtotal: str

    store = _ThreadTrackingCacheStore(tmp_path / "cache")
    driver = _FakeAsyncDriver()

    # Record phase: put_action + put_extraction
    rec_provider = MockProvider(
        actions=[
            AgentAction(action=ActionType.CLICK, mark_id=1, reason="click checkout"),
            AgentAction(action=ActionType.DONE, reason="done"),
        ],
        extractions=[{"subtotal": "$42.00"}],
    )
    ai_rec = AsyncAIDriver(
        driver,
        rec_provider,
        config=AgentConfig(cache_mode=CacheMode.RECORD, cache_dir=str(tmp_path / "cache")),
        cache_store=store,
        test_name="test_async_cache_offload",
    )
    res = await ai_rec.achieve("Complete checkout")
    assert res.completed is True
    val = await ai_rec.read("Extract subtotal", _Price)
    assert val.subtotal == "$42.00"

    # Replay phase: get_action_with_meta
    ai_rep = AsyncAIDriver(
        driver,
        MockProvider(),
        config=AgentConfig(cache_mode=CacheMode.REPLAY, cache_dir=str(tmp_path / "cache")),
        cache_store=store,
        test_name="test_async_cache_offload",
    )
    rep_res = await ai_rep.achieve("Complete checkout")
    assert rep_res.completed is True
    assert rep_res.cache_hits >= 1

    assert io_threads, "Expected ReplayCacheStore operations to be recorded"
    assert any(op == "put_action" for op, _ in io_threads)
    assert any(op == "get_action_with_meta" for op, _ in io_threads)
    for op, tid in io_threads:
        assert tid != loop_thread, f"ReplayCacheStore.{op} ran synchronously on event loop thread!"


def test_async_driver_close_sync_fallback_has_no_private_impl_obj_and_warns() -> None:
    """AsyncPlaywrightDriver must not touch private Playwright _impl_obj and should warn on unawaited drop."""
    src = inspect.getsource(AsyncPlaywrightDriver)
    assert "_impl_obj" not in src

    driver = AsyncPlaywrightDriver.lazy()
    driver._owned_playwright = object()
    driver._started = True
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        driver._close_sync_fallback()
    assert any(issubclass(w.category, ResourceWarning) for w in caught)


pytest_plugins = ["pytester"]


def test_async_harness_auto_verifies_in_call_phase_not_teardown(
    pytester: pytest.Pytester,
) -> None:
    """async_harness must verify automatically in the call phase (FAILED, 0 teardown ERRORs)."""
    pytester.makeconftest(
        """
        import pytest

        class FakeAsyncPage:
            def __init__(self, url="http://insecure.example.test/"):
                self.url = url
                self.context = self
                self._listeners = {}

            def on(self, event, handler):
                self._listeners.setdefault(event, []).append(handler)

            def remove_listener(self, event, handler):
                if event in self._listeners and handler in self._listeners[event]:
                    self._listeners[event].remove(handler)

            async def title(self):
                return "App"

            async def cookies(self):
                return []

            async def evaluate(self, script, *args):
                if "innerText" in script:
                    return "Hello"
                return {}

        @pytest.fixture
        def fake_page():
            return FakeAsyncPage()
        """
    )
    pytester.makepyfile(
        test_call_phase="""
        import pytest

        @pytest.mark.asyncio
        async def test_deferred_expect_fails_in_call_phase(async_harness, fake_page):
            async_harness.attach_async_page(fake_page)
            res = await async_harness.expect_text("Missing Text")
            assert res.passed is False

        @pytest.mark.asyncio
        async def test_https_only_invariant_fails_in_call_phase(async_harness, fake_page):
            async_harness.attach_async_page(fake_page)
            async_harness.invariants(https_only=True)
        """
    )
    result = pytester.runpytest(
        "-o",
        "asyncio_default_fixture_loop_scope=function",
        f"--reinwright-report-dir={pytester.path / 'rpt'}",
    )
    result.assert_outcomes(failed=2, errors=0)
    out = result.stdout.str()
    assert "Missing Text" in out
    assert "https_only" in out
    assert "async_teardown_unverified" not in out
    assert "ERROR at teardown" not in out


def test_sync_test_requesting_async_fixtures_fails_fast_mentioning_pytest_asyncio(
    pytester: pytest.Pytester,
) -> None:
    """Review Focus #2: sync def test_* requesting async_* fixtures fails fast mentioning pytest-asyncio."""
    pytester.makepyfile(
        test_sync_async_mismatch="""
        def test_sync_with_async_driver(async_driver):
            assert async_driver is not None

        def test_sync_with_async_harness(async_harness):
            assert async_harness is not None
        """
    )
    result = pytester.runpytest(
        f"--reinwright-report-dir={pytester.path / 'rpt'}",
    )
    result.assert_outcomes(errors=2)
    assert "pytest-asyncio" in result.stdout.str()


def test_sync_reinwright_driver_forwards_agent_config_fields(
    pytester: pytest.Pytester,
) -> None:
    """Sync reinwright_driver fixture must forward navigation/shadow/iframe fields from AgentConfig."""
    pytester.makeconftest(
        """
        import pytest
        from reinwright.types import AgentConfig

        @pytest.fixture
        def reinwright_agent_config():
            return AgentConfig(
                allowed_navigate_origins=["https://allowed.example.test"],
                allowed_navigate_domains=["allowed.example.test"],
                pierce_shadow_dom=False,
                pierce_iframes=False,
            )
        """
    )
    pytester.makepyfile(
        test_driver_kwargs="""
        from reinwright.core.driver import PlaywrightDriver

        class _DummyDriver:
            def close(self):
                pass

        def test_forwards_guardrails(monkeypatch, request):
            captured = {}

            def _fake_launch(cls, **kwargs):
                captured.update(kwargs)
                return _DummyDriver()

            monkeypatch.setattr(PlaywrightDriver, "launch", classmethod(_fake_launch))
            _ = request.getfixturevalue("reinwright_driver")
            assert captured["allowed_navigate_origins"] == ["https://allowed.example.test"]
            assert captured["allowed_navigate_domains"] == ["allowed.example.test"]
            assert captured["pierce_shadow_dom"] is False
            assert captured["pierce_iframes"] is False
        """
    )
    result = pytester.runpytest(f"--reinwright-report-dir={pytester.path / 'rpt'}")
    result.assert_outcomes(passed=1)


@pytest.mark.asyncio
async def test_async_mock_upstream_and_aexpect_webhook_non_blocking() -> None:
    """mock_upstream() returns AsyncUpstreamMockServer and aexpect_webhook() does not block the loop."""
    from reinwright.harness.upstream_mock import AsyncUpstreamMockServer

    harness = AsyncAssertionHarness(test_name="async_mocks")
    async with harness.mock_upstream(profile="ok") as upstream:
        assert isinstance(upstream, AsyncUpstreamMockServer)
        upstream.route("GET", "/ping", json_body={"pong": True})
        async with httpx.AsyncClient() as client:
            resp = await client.get(upstream.url_for("/ping"))
            assert resp.status_code == 200
            assert resp.json() == {"pong": True}

    async with harness.capture_webhooks() as wh:
        ticks = 0
        stop_heartbeat = asyncio.Event()

        async def _heartbeat() -> None:
            nonlocal ticks
            while not stop_heartbeat.is_set():
                ticks += 1
                await asyncio.sleep(0.015)

        async def _send_delayed() -> None:
            await asyncio.sleep(0.08)
            async with httpx.AsyncClient() as client:
                await client.post(wh.url_for("/hook"), json={"ok": True})

        hb = asyncio.create_task(_heartbeat())
        sender = asyncio.create_task(_send_delayed())
        try:
            res = await wh.aexpect_webhook("/hook", timeout_s=1.0, poll_interval_ms=15)
        finally:
            stop_heartbeat.set()
            await asyncio.gather(hb, sender)
        assert res.passed is True
        assert ticks >= 3


@pytest.mark.parametrize("trace_mode", ["on-failure", "all"])
def test_async_driver_fixture_respects_reinwright_trace_flag(
    pytester: pytest.Pytester,
    trace_mode: str,
) -> None:
    """async_driver fixture must start/stop tracing and record trace_path for on-failure|all."""
    pytester.makepyfile(
        test_async_driver_trace="""
        import json
        from pathlib import Path
        import pytest
        from reinwright.core.async_driver import AsyncPlaywrightDriver

        events = []

        async def _fake_start(self):
            self._page = object()
            self._started = True
            events.append("start")
            return self

        async def _fake_start_tracing(self, **_kw):
            self._tracing_active = True
            events.append("start_tracing")
            return True

        async def _fake_stop_tracing(self, output_path=None):
            self._tracing_active = False
            events.append(("stop_tracing", str(output_path) if output_path else None))
            if output_path is not None:
                p = Path(output_path)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"PK\\x03\\x04fake")
                return p
            return None

        @pytest.mark.asyncio
        async def test_pass_trace(monkeypatch, async_driver, async_harness):
            monkeypatch.setattr(AsyncPlaywrightDriver, "start", _fake_start)
            monkeypatch.setattr(AsyncPlaywrightDriver, "start_tracing", _fake_start_tracing)
            monkeypatch.setattr(AsyncPlaywrightDriver, "stop_tracing", _fake_stop_tracing)
            await async_driver.start()
            assert "start_tracing" in events

        @pytest.mark.asyncio
        async def test_fail_trace(monkeypatch, async_driver, async_harness):
            monkeypatch.setattr(AsyncPlaywrightDriver, "start", _fake_start)
            monkeypatch.setattr(AsyncPlaywrightDriver, "start_tracing", _fake_start_tracing)
            monkeypatch.setattr(AsyncPlaywrightDriver, "stop_tracing", _fake_stop_tracing)
            await async_driver.start()
            assert False, "intentional failure"
        """
    )
    report_dir = pytester.path / f"rpt-{trace_mode}"
    result = pytester.runpytest(
        "-o",
        "asyncio_default_fixture_loop_scope=function",
        f"--reinwright-trace={trace_mode}",
        f"--reinwright-report-dir={report_dir}",
        "-v",
    )
    result.assert_outcomes(passed=1, failed=1)
    zips = sorted((report_dir / "traces").glob("*.zip")) if (report_dir / "traces").is_dir() else []
    expected_count = 2 if trace_mode == "all" else 1
    assert len(zips) == expected_count, f"trace_mode={trace_mode}: expected {expected_count} zips, got {zips}"
    import json

    records = [
        json.loads(line)
        for line in (report_dir / "evidence.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    by_name = {r["test_name"].split("::")[-1]: r for r in records}
    assert by_name["test_fail_trace"]["metadata"].get("trace_path")
    if trace_mode == "all":
        assert by_name["test_pass_trace"]["metadata"].get("trace_path")
    else:
        assert not by_name["test_pass_trace"]["metadata"].get("trace_path")


def test_async_bridge_emits_fallback_record_on_handler_exception() -> None:
    """_handle_response and _handle_request_failed must emit minimal fallback records instead of dropping 5xx/failures."""
    page = _FakeAsyncPage("https://app.example.test/")
    harness = AsyncAssertionHarness(test_name="bridge_fallback")
    bridge = AsyncPlaywrightZeroTrustBridge(page, harness)

    class _ExplodingHeadersResponse:
        url = "https://app.example.test/api/boom"
        status = 502
        request = _FakeAsyncRequest("https://app.example.test/api/boom", method="POST")

        @property
        def headers(self) -> Any:
            raise RuntimeError("headers exploded")

    class _ExplodingHeadersFailedRequest:
        url = "https://app.example.test/api/netfail"
        method = "GET"
        resource_type = "fetch"
        failure = "net::ERR_CONNECTION_RESET"
        post_data = None

        @property
        def headers(self) -> Any:
            raise RuntimeError("req headers exploded")

    try:
        # Force build_response_network_record / build_failed_network_record failure path by raising inside _safe_raw_headers?
        # Note _safe_raw_headers catches; instead poison `request.method` property to break build_* AFTER status/url read
        bad_resp = _ExplodingHeadersResponse()
        bad_req = _ExplodingHeadersFailedRequest()

        from unittest.mock import patch

        with (
            patch(
                "reinwright.core._driver_observers.build_response_network_record",
                side_effect=RuntimeError("record builder boom"),
            ),
            patch(
                "reinwright.core._driver_observers.build_failed_network_record",
                side_effect=RuntimeError("failed builder boom"),
            ),
        ):
            bridge._handle_response(bad_resp)
            bridge._handle_request_failed(bad_req)

        assert len(harness.network_records) == 2
        r_resp, r_fail = harness.network_records
        assert r_resp.status == 502
        assert r_resp.url.endswith("/api/boom")
        assert r_fail.failed is True
        assert r_fail.url.endswith("/api/netfail")
        assert "ERR_CONNECTION_RESET" in (r_fail.failure_text or "")
    finally:
        bridge.detach()


