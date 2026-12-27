"""TDD regression tests for P1/Important findings from the independent v3.1.0 code review."""

from __future__ import annotations

import asyncio
import json
import time
import warnings
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest

from reinwright.api._asgi_lifespan import _ASGILifespanManager
from reinwright.api.async_client import AsyncReinwrightAPIClient
from reinwright.api.explorer import AIAPIExplorer, AsyncAIAPIExplorer
from reinwright.api.security_probes import arun_idempotency_probe
from reinwright.api.transports import SyncASGITransport
from reinwright.audits.security import scan_secrets
from reinwright.core._driver_observers import _AsyncBodyTaskQueue
from reinwright.core.async_driver import AsyncPlaywrightDriver
from reinwright.core.chaos import AsyncNetworkChaosController, ChaosConfig
from reinwright.core.driver import PlaywrightDriver
from reinwright.core.grounding import _gen_frame_segment_selector
from reinwright.core.providers.openai import OpenAIProvider
from reinwright.harness.async_harness import AsyncAssertionHarness
from reinwright.harness.mcp.ssrf import _install_ssrf_route_guard, _validate_http_url
from reinwright.harness.oracles import SQLOracle
from reinwright.types import ProviderConfig

REPO_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# P1-1: AsyncBaseHTTPProvider loop switch must not close shared transport or warn
# ---------------------------------------------------------------------------


def test_async_provider_loop_switch_preserves_shared_transport_and_emits_no_warnings() -> None:
    closed_count = 0

    class _TrackingTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            del request
            if closed_count > 0:
                raise RuntimeError("Transport was closed!")
            return httpx.Response(200, json={"ok": True})

        async def aclose(self) -> None:
            nonlocal closed_count
            closed_count += 1

    provider = OpenAIProvider(
        ProviderConfig(api_key="sk-test-key"),
        async_transport=_TrackingTransport(),
    )

    loop1 = asyncio.new_event_loop()
    loop2 = asyncio.new_event_loop()
    try:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", RuntimeWarning)
            res1 = loop1.run_until_complete(
                provider._apost_json("https://api.example.test/v1", headers={}, payload={})
            )
            assert res1 == {"ok": True}
            # Switch while loop1 is still open (not closed yet)
            res2 = loop2.run_until_complete(
                provider._apost_json("https://api.example.test/v1", headers={}, payload={})
            )
            res3 = loop2.run_until_complete(
                provider._apost_json("https://api.example.test/v1", headers={}, payload={})
            )
            assert res2 == {"ok": True} and res3 == {"ok": True}
            assert closed_count == 0
            unawaited = [w for w in caught if "was never awaited" in str(w.message)]
            assert not unawaited
    finally:
        loop2.run_until_complete(provider.aclose())
        loop1.close()
        loop2.close()


# ---------------------------------------------------------------------------
# P1-2: ASGI lifespan shutdown timeout precision & cross-loop safety
# ---------------------------------------------------------------------------


def test_asgi_lifespan_shutdown_timeout_does_not_double_wait() -> None:
    async def hanging_shutdown_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "lifespan":
            return
        msg = await receive()
        if msg["type"] == "lifespan.startup":
            await send({"type": "lifespan.startup.complete"})
        msg2 = await receive()
        if msg2["type"] == "lifespan.shutdown":
            await asyncio.sleep(5.0)

    transport = SyncASGITransport(hanging_shutdown_app, lifespan=True, lifespan_timeout_s=0.2)
    transport.__enter__()
    t0 = time.perf_counter()
    with pytest.raises(TimeoutError):
        transport.close()
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.35, f"Shutdown waited {elapsed:.2f}s instead of ~0.2s"


def test_asgi_lifespan_cross_loop_aclose_does_not_crash() -> None:
    async def ok_lifespan_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "lifespan":
            return
        msg = await receive()
        if msg["type"] == "lifespan.startup":
            await send({"type": "lifespan.startup.complete"})
        msg2 = await receive()
        if msg2["type"] == "lifespan.shutdown":
            await send({"type": "lifespan.shutdown.complete"})

    mgr = _ASGILifespanManager(ok_lifespan_app, timeout_s=1.0)
    loop1 = asyncio.new_event_loop()
    loop2 = asyncio.new_event_loop()
    try:
        loop1.run_until_complete(mgr.startup())
        assert mgr.active is True
        # Closing from a different event loop must not raise RuntimeError
        loop2.run_until_complete(mgr.shutdown())
        assert mgr.active is False
    finally:
        loop1.close()
        loop2.close()


# ---------------------------------------------------------------------------
# P1-3: AsyncAIAPIExplorer parity with AIAPIExplorer on rejected VERIFY method
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_api_explorer_matches_sync_on_rejected_verify_method() -> None:
    class _StubProvider:
        def __init__(self) -> None:
            self._calls = 0

        @property
        def name(self) -> str:
            return "stub"

        def extract(self, **kwargs: Any) -> Any:
            del kwargs
            self._calls += 1
            if self._calls == 1:
                return {"method": "VERIFY", "path": "/items", "done": False}
            return {"done": True, "summary": "ok"}

    async def _handler(req: httpx.Request) -> httpx.Response:
        del req
        return httpx.Response(200, json={"items": []})

    async with AsyncReinwrightAPIClient(
        base_url="http://test.local", transport=httpx.MockTransport(_handler)
    ) as client:
        exp = AsyncAIAPIExplorer(client, _StubProvider())  # type: ignore[arg-type]
        report = await exp.explore("Explore items", allowed_methods=("GET",), max_rejections=3)
    assert report.stopped_reason == "completed"

    # Confirm sync behaves identically
    from reinwright.api.client import ReinwrightAPIClient

    with ReinwrightAPIClient(
        base_url="http://test.local",
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"items": []})),
    ) as sclient:
        srep = AIAPIExplorer(sclient, _StubProvider()).explore(  # type: ignore[arg-type]
            "Explore items", allowed_methods=("GET",), max_rejections=3
        )
    assert srep.stopped_reason == "completed"


# ---------------------------------------------------------------------------
# P1-4: SSRF ::ffff:0:0/96, server_addr fail-closed, cross-origin Host strip
# ---------------------------------------------------------------------------


def test_ssrf_blocks_ipv4_translated_and_server_addr_error_and_strips_host() -> None:
    with pytest.raises(ValueError):
        _validate_http_url("http://[::ffff:0:169.254.169.254]/latest/meta-data/")

    handlers: list[Any] = []

    class _FakePage:
        def route(self, pattern: str, handler: Any) -> None:
            del pattern
            handlers.append(handler)

    class _FakeDriver:
        page = _FakePage()

    class _ExplodingAddrResp:
        status = 200
        headers = {"Content-Type": "text/html"}

        def server_addr(self) -> Any:
            raise RuntimeError("socket closed")

    aborted: list[str] = []
    fulfilled: list[Any] = []
    seen_kwargs: list[dict[str, Any]] = []

    class _FakeReq:
        url = "https://origin-a.example.com/start"
        method = "GET"
        headers = {"Host": "origin-a.example.com", "Authorization": "Bearer secret", "Accept": "*/*"}

    class _FakeRoute:
        request = _FakeReq()

        def __init__(self, responses: list[Any]) -> None:
            self._responses = list(responses)

        def fetch(self, **kwargs: Any) -> Any:
            seen_kwargs.append(dict(kwargs))
            return self._responses.pop(0)

        def fulfill(self, **kwargs: Any) -> None:
            fulfilled.append(kwargs)

        def abort(self, reason: str = "blockedbyclient") -> None:
            aborted.append(reason)

    with patch("reinwright.harness.mcp.ssrf._validate_resolved_dns", return_value=None):
        _install_ssrf_route_guard(_FakeDriver(), allow_private_network=False)
        guard = handlers[0]

        # 1) server_addr() exception must fail closed (abort, NOT fulfill)
        guard(_FakeRoute([_ExplodingAddrResp()]))
        assert aborted and not fulfilled

        # 2) Cross-origin redirect must strip Host and Authorization
        class _RedirectResp:
            def __init__(self, status: int, headers: dict[str, str]) -> None:
                self.status = status
                self.headers = headers

            def server_addr(self) -> dict[str, Any]:
                return {"ipAddress": "93.184.216.34", "port": 443}

        seen_kwargs.clear()
        aborted.clear()
        fulfilled.clear()
        guard(
            _FakeRoute(
                [
                    _RedirectResp(302, {"Location": "https://origin-b.example.org/final"}),
                    _RedirectResp(200, {"Content-Type": "text/html"}),
                ]
            )
        )
        assert len(fulfilled) == 1 and not aborted
        hop_hdrs = {k.lower(): v for k, v in seen_kwargs[1].get("headers", {}).items()}
        assert "host" not in hop_hdrs
        assert "authorization" not in hop_hdrs
        assert hop_hdrs.get("accept") == "*/*"


# ---------------------------------------------------------------------------
# P1-5: PlaywrightDriver.close detaches listeners; AsyncPlaywrightDriver scans secrets;
#       _AsyncBodyTaskQueue closes inner coroutine when no loop is running
# ---------------------------------------------------------------------------


def test_playwright_driver_close_detaches_listeners_and_body_queue_no_coro_leak() -> None:
    class _FakePage:
        def __init__(self) -> None:
            self.handlers: dict[str, list[Any]] = {}

        def on(self, event: str, handler: Any) -> None:
            self.handlers.setdefault(event, []).append(handler)

        def remove_listener(self, event: str, handler: Any) -> None:
            if event in self.handlers and handler in self.handlers[event]:
                self.handlers[event].remove(handler)

    page = _FakePage()
    drv = PlaywrightDriver(page)
    drv.attach_observer(on_network=lambda rec: None)
    assert any(page.handlers.values())
    drv.close()
    assert not any(page.handlers.values())

    # _AsyncBodyTaskQueue with no running loop must close inner coroutine cleanly
    q = _AsyncBodyTaskQueue()

    async def _inner() -> str:
        return "hi"

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)
        coro = _inner()
        assert q.spawn_awaitable(coro) is None
        assert coro.cr_frame is None
        assert not [w for w in caught if "was never awaited" in str(w.message)]


@pytest.mark.asyncio
async def test_async_driver_captures_html_body_when_attached_harness_scans_secrets() -> None:
    class _FakePage:
        def __init__(self) -> None:
            self.handlers: dict[str, list[Any]] = {}

        def on(self, event: str, handler: Any) -> None:
            self.handlers.setdefault(event, []).append(handler)

        def remove_listener(self, event: str, handler: Any) -> None:
            if event in self.handlers and handler in self.handlers[event]:
                self.handlers[event].remove(handler)

    class _FakeReq:
        method = "GET"
        url = "https://example.test/page"
        resource_type = "document"
        headers: dict[str, str] = {}
        post_data = None

    class _FakeResp:
        url = "https://example.test/page"
        status = 200
        headers = {"content-type": "text/html"}
        request = _FakeReq()

        async def text(self) -> str:
            return "<html><body>key=AKIAIOSFODNN7EXAMPLE</body></html>"

    page = _FakePage()
    drv = AsyncPlaywrightDriver(page)
    h = AsyncAssertionHarness(test_name="async_driver_secret_scan")
    h.attach_async_driver(drv)
    h.invariants(no_secret_leaks=True)

    drv._handle_response(_FakeResp())
    await drv.adrain()
    assert len(h.network_records) == 1
    assert h.network_records[0].response_body is not None


# ---------------------------------------------------------------------------
# P1-6: AsyncNetworkChaosController sync `with` live counters & slow_3g CDP
# ---------------------------------------------------------------------------


def test_async_chaos_controller_sync_context_updates_counters_and_attaches_cdp() -> None:
    cdp_calls: list[tuple[str, Any]] = []
    routes: list[Any] = []

    class _FakeCDP:
        def send(self, method: str, params: Any = None) -> None:
            cdp_calls.append((method, params))

        def detach(self) -> None:
            cdp_calls.append(("detach", None))

    class _FakeContext:
        def new_cdp_session(self, page: Any) -> _FakeCDP:
            del page
            return _FakeCDP()

    class _FakePage:
        context = _FakeContext()

        def route(self, pattern: str, handler: Any) -> None:
            del pattern
            routes.append(handler)

        def unroute(self, pattern: str, handler: Any) -> None:
            del pattern, handler

    class _FakeRoute:
        request = type("R", (), {"url": "https://example.test/api"})()
        continued = False

        def continue_(self) -> None:
            self.continued = True

    page = _FakePage()
    with AsyncNetworkChaosController(page, ChaosConfig(profile="slow_3g")) as ctrl:
        assert any(m == "Network.emulateNetworkConditions" for m, _ in cdp_calls)
        routes[0](_FakeRoute())
        assert ctrl.intercepted_count == 1
    assert any(m == "detach" for m, _ in cdp_calls)


# ---------------------------------------------------------------------------
# P1-7: grounding sibling frame error suppression, SQLOracle async cursor,
#       arun_idempotency_probe depth leak, >1KB JWT chunk boundary, action.yml
# ---------------------------------------------------------------------------


def test_grounding_sibling_frame_attr_error_does_not_crash() -> None:
    class _BrokenSibling:
        @property
        def name(self) -> str:
            raise RuntimeError("frame detached")

        @property
        def url(self) -> str:
            raise RuntimeError("frame detached")

    class _GoodFrame:
        name = "checkout_frame"
        url = "https://example.test/checkout"

    class _MainFrame:
        child_frames = [_GoodFrame(), _BrokenSibling()]

    gen = _gen_frame_segment_selector(
        _GoodFrame(), _MainFrame(), _MainFrame(), 1, [_MainFrame(), _GoodFrame(), _BrokenSibling()]
    )
    with pytest.raises(StopIteration) as stop:
        next(gen)
    assert stop.value.value == "checkout_frame"


@pytest.mark.asyncio
async def test_sql_oracle_aquery_rows_handles_async_cursor_requiring_running_loop() -> None:
    class _LoopBoundAsyncCursor:
        description = [("id",)]

        async def execute(self, query: str, *args: Any) -> None:
            del query, args

        async def fetchall(self) -> list[tuple[int]]:
            return [(42,)]

        async def close(self) -> None:
            return None

    class _LoopBoundConn:
        def cursor(self) -> _LoopBoundAsyncCursor:
            asyncio.get_running_loop()
            return _LoopBoundAsyncCursor()

    rows = await SQLOracle.aquery_rows(_LoopBoundConn(), "SELECT 42 AS id")
    assert rows == [{"id": 42}]


@pytest.mark.asyncio
async def test_arun_idempotency_probe_restores_negative_probe_depth_on_worker_prep_error() -> None:
    class _FakeClient:
        _negative_probe_depth = 0

        def request(self, *args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            raise AssertionError("should not be reached")

    client = _FakeClient()
    with (
        patch(
            "reinwright.api.security_probes._prepare_isolated_sync_workers",
            side_effect=RuntimeError("clone failed"),
        ),
        pytest.raises(RuntimeError, match="clone failed"),
    ):
        await arun_idempotency_probe(client, "POST", "/pay", concurrency=2)
    assert client._negative_probe_depth == 0


def test_scan_secrets_catches_enterprise_jwt_spanning_chunk_boundary() -> None:
    header = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
    payload = "eyJzdWIiOiIxMjM0NTY3ODkwIiwiZ3JvdXBzIjpb" + ("Q" * 1400)
    sig = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    jwt_token = f"{header}.{payload}.{sig}"
    blob = ("x" * 255_300) + " " + jwt_token + " " + ("y" * 20_000)
    findings = scan_secrets(blob, location="https://example.test/app.js")
    assert any(f.rule_id == "secret-jwt" for f in findings)


def test_action_yml_hardening_case_insensitive_fail_and_stale_evidence_purge() -> None:
    yml = (REPO_ROOT / "action" / "action.yml").read_text(encoding="utf-8")
    assert '"a11y"' in yml
    assert "evidence.json" in yml
    # Case-insensitive fail-on-error normalization
    assert "tr '[:upper:]' '[:lower:]'" in yml or ".lower()" in yml
    # PEP 440 specifier allows spaces
    assert r"\s" in yml.split('os.environ.get("RW_VERSION"')[1][:200]
    _ = json  # keep module used


# ---------------------------------------------------------------------------
# Round 2 P1 & P2 Regressions (from adversarial P0/code re-audit)
# ---------------------------------------------------------------------------


def test_openapi_fuzzer_fails_closed_on_transport_errors_even_when_fail_on_5xx_false() -> None:
    """Transport/connect errors must fail closed even when fail_on_5xx=False."""
    from reinwright.contracts.fuzzer import run_openapi_fuzz

    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Test", "version": "1.0.0"},
        "paths": {"/items": {"post": {"responses": {"200": {"description": "ok"}}}}},
    }

    def broken_request(method: str, path: str, headers: dict[str, str], body: Any) -> Any:
        del method, path, headers, body
        raise httpx.ConnectError("unreachable")

    rep = run_openapi_fuzz(broken_request, spec, max_cases_per_endpoint=2, fail_on_5xx=False)
    assert rep.passed is False
    assert any(f.kind == "request_error" for f in rep.findings)


@pytest.mark.asyncio
async def test_arun_openapi_fuzz_offloads_plain_sync_callable_to_worker_thread() -> None:
    """arun_openapi_fuzz must offload plain synchronous request_fn callables off the event loop."""
    import threading

    from reinwright.contracts.fuzzer import arun_openapi_fuzz
    from reinwright.types import NetworkRecord

    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Test", "version": "1.0.0"},
        "paths": {"/ping": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }
    loop_thread = threading.get_ident()
    seen_threads: list[int] = []

    def sync_fn(method: str, path: str, headers: dict[str, str], body: Any) -> NetworkRecord:
        del headers, body
        seen_threads.append(threading.get_ident())
        return NetworkRecord(method=method, url=f"http://test.local{path}", status=200)

    rep = await arun_openapi_fuzz(sync_fn, spec, max_cases_per_endpoint=2)
    assert rep.passed is True
    assert seen_threads and all(tid != loop_thread for tid in seen_threads)


def test_oracle_guard_validation_alias_split_alias_context_and_2fa_verdict_verbs() -> None:
    """Oracle guard must catch validation_alias, AliasChoices, split-alias context, and 2FA assertion verbs."""
    from pydantic import AliasChoices, BaseModel, Field

    from reinwright.exceptions import AIOracleForbiddenError
    from reinwright.oracle_guard import validate_no_ai_oracle

    class _ValAliasModel(BaseModel):
        flag: bool = Field(validation_alias="test_passed")

    class _AliasChoicesModel(BaseModel):
        flag: bool = Field(validation_alias=AliasChoices("test_passed", "passed"))

    class _SplitAliasContext(BaseModel):
        flag: bool = Field(alias="passed")
        reason: str = Field(alias="note")

    for cls in (_ValAliasModel, _AliasChoicesModel, _SplitAliasContext):
        with pytest.raises(AIOracleForbiddenError):
            validate_no_ai_oracle("Extract data", entrypoint="ai.read", schema=cls, mode="strict")

    for bad_prompt in (
        "Verify the 2FA code is displayed",
        "Verify the 2FA token must be valid",
        "Verify the 2FA code should be 6 digits",
        "Verify the account code worked",
        "Verify the 2FA code == 123456",
        "Verify the email token returned 200",
        "Verify the verification page loaded",
    ):
        with pytest.raises(AIOracleForbiddenError, match="Zero-Trust|prohibited|oracle"):
            validate_no_ai_oracle(bad_prompt, entrypoint="ai.achieve", mode="strict")

    # Legitimate 2FA UI steps remain allowed
    assert (
        validate_no_ai_oracle(
            "Enter and verify the 2FA code", entrypoint="ai.achieve", mode="strict"
        )
        is None
    )


def test_hybrid_provider_sync_close_closes_async_client() -> None:
    """Calling sync close() on a hybrid provider must also close its lazily created _async_client."""
    from reinwright.core.providers.openai import OpenAIProvider

    async def _use_and_close() -> None:
        provider = OpenAIProvider(
            ProviderConfig(provider="openai", api_key="test-key", model="gpt-4o-mini"),
            async_transport=httpx.MockTransport(
                lambda _req: httpx.Response(200, json={"choices": []})
            ),
        )
        client = provider._get_async_client()
        assert client.is_closed is False
        provider.close()
        await asyncio.sleep(0)
        assert client.is_closed is True

    asyncio.run(_use_and_close())


@pytest.mark.asyncio
async def test_sql_oracle_aquery_rows_handles_no_current_loop_and_offloads_sync_connect_without_dispose() -> None:
    """SQLOracle.aquery_rows must handle 'no current event loop' in cursor() and offload sync .connect() without .dispose()."""
    import threading

    class _GetEventLoopCursor:
        description = [("val",)]

        async def execute(self, query: str, *args: Any) -> None:
            del query, args

        async def fetchall(self) -> list[tuple[int]]:
            return [(7,)]

        async def close(self) -> None:
            return None

    calls = {"n": 0}

    class _LegacyAsyncConn:
        def cursor(self) -> _GetEventLoopCursor:
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("There is no current event loop in thread 'worker'.")
            return _GetEventLoopCursor()

    assert await SQLOracle.aquery_rows(_LegacyAsyncConn(), "SELECT 7 AS val") == [{"val": 7}]

    loop_thread = threading.get_ident()
    connect_threads: list[int] = []

    class _SyncCursor:
        description = [("v",)]

        def execute(self, query: str, *args: Any) -> None:
            del query, args

        def fetchall(self) -> list[tuple[str]]:
            return [("ok",)]

        def close(self) -> None:
            return None

    class _SyncConn:
        def cursor(self) -> _SyncCursor:
            return _SyncCursor()

        def close(self) -> None:
            return None

    class _SyncPoolWithoutDispose:
        def connect(self) -> _SyncConn:
            connect_threads.append(threading.get_ident())
            return _SyncConn()

    rows = await SQLOracle.aquery_rows(_SyncPoolWithoutDispose(), "SELECT 'ok' AS v")
    assert rows == [{"v": "ok"}]
    assert connect_threads and all(tid != loop_thread for tid in connect_threads)


def test_ssrf_blocks_ipv6_teredo_embedding_metadata_ip() -> None:
    """IPv6 Teredo literal embedding 169.254.169.254 must be blocked by SSRF guard."""
    import ipaddress

    from reinwright.harness.mcp.ssrf import _is_blocked_ssrf_ip

    teredo_ip = ipaddress.IPv6Address("2001:0:4136:e378:8000:63bf:5601:5601")
    assert teredo_ip.teredo is not None
    assert _is_blocked_ssrf_ip(teredo_ip) is True
    with pytest.raises(ValueError):
        _validate_http_url("http://[2001:0:4136:e378:8000:63bf:5601:5601]/latest/meta-data/")
