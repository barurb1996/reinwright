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
