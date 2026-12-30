"""100% offline unit tests for SyncASGITransport, binary APIResponse, and AIAPIExplorer hardening."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

import httpx
import pytest

from reinwright.api import (
    AIAPIExplorer,
    APIResponse,
    ReinwrightAPIClient,
    SyncASGITransport,
)
from reinwright.core.providers.mock import MockProvider
from reinwright.types import NetworkRecord, TokenUsage

# ---------------------------------------------------------------------------
# 1. ASGI Lifespan & Timeouts (src/reinwright/api/transports.py)
# ---------------------------------------------------------------------------


def test_sync_asgi_transport_respects_request_timeout_and_cancels_hung_handler() -> None:
    cancelled_flag = False

    async def slow_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        nonlocal cancelled_flag
        if scope["type"] != "http":
            return
        if scope["path"] == "/hang":
            try:
                await asyncio.sleep(5.0)
            except asyncio.CancelledError:
                cancelled_flag = True
                raise
        body = b'{"ok": true}'
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})

    with ReinwrightAPIClient.from_asgi(slow_app, timeout_s=5.0) as client:
        # Fast request succeeds
        assert client.get("/fast").expect_status(200).json() == {"ok": True}

        # Hung request times out promptly instead of deadlocking forever
        t0 = time.perf_counter()
        with pytest.raises(httpx.ReadTimeout):
            client.get("/hang", timeout=0.05)
        elapsed = time.perf_counter() - t0
        assert elapsed < 1.5

        # Client recorded the failed NetworkRecord
        assert client.records[-1].failed is True
        assert client.records[-1].status is None

    assert cancelled_flag is True


def test_sync_asgi_transport_direct_extensions_timeout() -> None:
    async def hang_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return
        await asyncio.sleep(5.0)

    with SyncASGITransport(hang_app, lifespan=False) as transport:
        req_dict_timeout = httpx.Request(
            "GET",
            "http://testserver/hang",
            extensions={"timeout": {"connect": 5.0, "read": 0.05, "write": 5.0, "pool": 5.0}},
        )
        t0 = time.perf_counter()
        with pytest.raises(httpx.ReadTimeout):
            transport.handle_request(req_dict_timeout)
        assert time.perf_counter() - t0 < 1.5

        req_scalar_timeout = httpx.Request(
            "GET",
            "http://testserver/hang",
            extensions={"timeout": 0.05},
        )
        with pytest.raises(httpx.ReadTimeout):
            transport.handle_request(req_scalar_timeout)


def test_sync_asgi_transport_lifespan_startup_and_shutdown_lifecycle() -> None:
    events: list[str] = []
    app_state: dict[str, Any] = {"ready": False}

    async def lifespan_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            while True:
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    events.append("startup")
                    app_state["ready"] = True
                    await send({"type": "lifespan.startup.complete"})
                elif msg["type"] == "lifespan.shutdown":
                    events.append("shutdown")
                    app_state["ready"] = False
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        elif scope["type"] == "http":
            payload = json.dumps({"ready": app_state["ready"]}).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send({"type": "http.response.body", "body": payload, "more_body": False})

    # Context manager triggers startup on enter and shutdown on exit
    with ReinwrightAPIClient.from_asgi(lifespan_app) as client:
        assert events == ["startup"]
        resp = client.get("/status").expect_status(200)
        assert resp.json() == {"ready": True}
    assert events == ["startup", "shutdown"]
    assert app_state["ready"] is False

    # Lazy startup without context manager + shutdown on close()
    events.clear()
    client2 = ReinwrightAPIClient.from_asgi(lifespan_app)
    assert events == []
    resp2 = client2.get("/status").expect_status(200)
    assert resp2.json() == {"ready": True}
    assert events == ["startup"]
    client2.close()
    assert events == ["startup", "shutdown"]

    # lifespan=False disables lifespan events completely
    events.clear()
    with ReinwrightAPIClient.from_asgi(lifespan_app, lifespan=False) as client3:
        resp3 = client3.get("/status").expect_status(200)
        assert resp3.json() == {"ready": False}
    assert events == []


def test_sync_asgi_transport_skips_lifespan_gracefully_for_non_lifespan_apps() -> None:
    async def assert_http_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        assert scope["type"] == "http"
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b'{"mode": "assert"}', "more_body": False})

    async def ignore_non_http_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b'{"mode": "noop"}', "more_body": False})

    with ReinwrightAPIClient.from_asgi(assert_http_app, lifespan=True) as c1:
        assert c1.get("/ping").expect_status(200).json() == {"mode": "assert"}

    with ReinwrightAPIClient.from_asgi(ignore_non_http_app, lifespan=True) as c2:
        assert c2.get("/ping").expect_status(200).json() == {"mode": "noop"}


def test_sync_asgi_transport_raises_on_explicit_lifespan_startup_failed() -> None:
    async def failing_lifespan_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.failed", "message": "database unavailable"})
            return

    transport = SyncASGITransport(failing_lifespan_app, lifespan=True)
    try:
        with pytest.raises(RuntimeError, match="database unavailable"):
            transport.__enter__()
    finally:
        transport.close()


# ---------------------------------------------------------------------------
# 2. APIResponse.content & Binary Payloads (assertions.py & client.py)
# ---------------------------------------------------------------------------


def test_api_response_exposes_exact_binary_content_without_corruption() -> None:
    # Raw PNG header + non-UTF-8 bytes that UTF-8 decoding would corrupt into U+FFFD
    binary_payload = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe\xfd\x80\x81\x90"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/logo.png":
            return httpx.Response(
                200,
                content=binary_payload,
                headers={"Content-Type": "image/png"},
            )
        return httpx.Response(200, json={"ok": True})

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    ) as client:
        resp = client.get("/logo.png").expect_status(200)
        assert isinstance(resp.content, bytes)
        assert resp.content == binary_payload
        # NetworkRecord remains safely JSON-serializable
        assert json.loads(resp.record.model_dump_json())["status"] == 200

        json_resp = client.get("/json").expect_status(200)
        assert json_resp.content == b'{"ok":true}'

    # Direct construction defaults content safely from text when omitted
    direct = APIResponse(
        status_code=200,
        headers={},
        url="https://api.example.test/hello",
        method="GET",
        duration_ms=1.0,
        text="hello café",
        body="hello café",
        record=NetworkRecord(method="GET", url="https://api.example.test/hello", status=200),
    )
    assert direct.content == "hello café".encode()

    # Direct construction with explicit raw bytes preserves bytes verbatim
    direct_bin = APIResponse(
        status_code=200,
        headers={},
        url="https://api.example.test/bin",
        method="GET",
        duration_ms=1.0,
        text="",
        content=binary_payload,
        body=None,
        record=NetworkRecord(method="GET", url="https://api.example.test/bin", status=200),
    )
    assert direct_bin.content == binary_payload


# ---------------------------------------------------------------------------
# 3. AIAPIExplorer Hardening (src/reinwright/api/explorer.py)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "evil_path",
    [
        "/api/public/%252e%252e/admin/delete",
        "/api/public/%25252e%25252e/admin/delete",
        "/api/public/%252e%252e%252fadmin",
        "/api/public/%255c..%255cadmin",
        "/api/public/%2e%252e/secret",
    ],
)
def test_ai_api_explorer_blocks_multi_encoded_path_traversal(evil_path: str) -> None:
    dispatched: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        dispatched.append(str(request.url))
        return httpx.Response(200, json={"ok": True})

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    ) as client:
        provider = MockProvider(extractions=[{"method": "GET", "path": evil_path, "done": False}])
        report = AIAPIExplorer(client, provider).explore(
            "Probe public routes",
            allowed_methods=("GET",),
            allowed_paths=("/api/public/*",),
            max_requests=3,
        )

    assert dispatched == []
    assert report.requests_sent == 0
    assert report.stopped_reason.startswith("disallowed_path:")


def test_ai_api_explorer_redacts_response_previews_and_aggregates_token_usage() -> None:
    fake_aws = "AKIAIOSFODNN7EXAMPLE"
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTQyIn0.signature_abcdef123456"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/me":
            return httpx.Response(
                200,
                json={
                    "user": "alice",
                    "access_token": "super-secret-access-token-999",
                    "password": "hunter2-password",
                    "note": f"Bearer bearer-leak-xyz aws={fake_aws} jwt={fake_jwt}",
                },
            )
        return httpx.Response(200, json={"items": [1, 2]})

    provider = MockProvider(
        extractions=[
            {"method": "GET", "path": "/v1/me?api_key=query-secret-777", "done": False},
            {"method": "GET", "path": "/v1/items", "done": False},
            {"done": True, "reason": "Finished exploration"},
        ],
        token_usages=[
            TokenUsage(prompt_tokens=100, completion_tokens=20, cost_usd=0.001, model="gpt-4o-mini"),
            TokenUsage(prompt_tokens=150, completion_tokens=30, cost_usd=0.002, model="gpt-4o-mini"),
            TokenUsage(prompt_tokens=120, completion_tokens=10, cost_usd=0.001, model="gpt-4o-mini"),
        ],
    )

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    ) as client:
        report = AIAPIExplorer(client, provider).explore(
            "Explore user profile and items",
            allowed_methods=("GET",),
            allowed_paths=("/v1/*",),
            max_requests=5,
        )

    assert report.requests_sent == 2
    assert report.stopped_reason == "Finished exploration"

    # Aggregated TokenUsage across all 3 extract calls
    assert report.token_usage is not None
    assert report.token_usage.prompt_tokens == 370
    assert report.token_usage.completion_tokens == 60
    assert report.token_usage.total_tokens == 430
    assert report.token_usage.cost_usd == pytest.approx(0.004)
    assert report.token_usage.model == "gpt-4o-mini"

    # Snapshot sent to LLM on turn 2 must NOT contain any leaked secrets
    turn2_excerpt = provider.extract_calls[1]["snapshot"].text_excerpt
    for secret in (
        "super-secret-access-token-999",
        "hunter2-password",
        "bearer-leak-xyz",
        fake_aws,
        fake_jwt,
        "query-secret-777",
    ):
        assert secret not in turn2_excerpt
    assert "[REDACTED]" in turn2_excerpt
    assert '"user": "alice"' in turn2_excerpt


def test_ai_api_explorer_feeds_guardrail_rejection_feedback_and_recovers() -> None:
    dispatched: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        dispatched.append((request.method, request.url.path))
        return httpx.Response(200, json={"users": [{"id": 1}]})

    provider = MockProvider(
        extractions=[
            # 1st proposal violates allowed_methods
            {"method": "DELETE", "path": "/v1/users/1", "done": False},
            # 2nd proposal violates path traversal guardrail
            {"method": "GET", "path": "/v1/users/%252e%252e/admin", "done": False},
            # 3rd proposal recovers after receiving guardrail feedback!
            {"method": "GET", "path": "/v1/users", "done": False},
            {"done": True, "reason": "Recovered and listed users"},
        ]
    )

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    ) as client:
        report = AIAPIExplorer(client, provider).explore(
            "List users",
            allowed_methods=("GET",),
            allowed_paths=("/v1/users",),
            max_requests=5,
            max_rejections=3,
        )

    assert dispatched == [("GET", "/v1/users")]
    assert report.requests_sent == 1
    assert report.stopped_reason == "Recovered and listed users"
    # Turn 2 received rejection feedback from turn 1
    assert "REJECTED" in provider.extract_calls[1]["snapshot"].text_excerpt
    assert "disallowed_method:DELETE" in provider.extract_calls[1]["prompt"]
    # Turn 3 received rejection feedback from turn 2
    assert "disallowed_path:" in provider.extract_calls[2]["prompt"]


def test_ai_api_explorer_stops_after_max_consecutive_rejections() -> None:
    dispatched: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        dispatched.append(request.url.path)
        return httpx.Response(200, json={})

    provider = MockProvider(
        extractions=[
            {"method": "DELETE", "path": "/v1/users/1", "done": False},
            {"method": "POST", "path": "/v1/users", "done": False},
            {"method": "PUT", "path": "/v1/users/1", "done": False},
            {"method": "GET", "path": "/v1/users", "done": False},
        ]
    )

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    ) as client:
        report = AIAPIExplorer(client, provider).explore(
            "List users",
            allowed_methods=("GET",),
            allowed_paths=("/v1/users",),
            max_requests=5,
            max_rejections=3,
        )

    assert dispatched == []
    assert report.requests_sent == 0
    assert report.stopped_reason == "disallowed_method:PUT"
    assert len(provider.extract_calls) == 3


def test_stream_sse_cancelled_during_aclose_still_exits_stream_cm_and_records_telemetry() -> None:
    from reinwright.api.async_client import AsyncReinwrightAPIClient

    recorded: list[NetworkRecord] = []

    class _SSEStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> Any:
            yield b"event: tick\ndata: {\"n\": 1}\n\n"

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_SSEStream(),
        )

    async def _run() -> None:
        exited = False
        async with AsyncReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(_handler),
            on_record=recorded.append,
        ) as client:
            orig_stream = client.stream

            def _wrapped_stream(*args: Any, **kwargs: Any) -> Any:
                cm = orig_stream(*args, **kwargs)

                class _CM:
                    async def __aenter__(self) -> Any:
                        resp = await cm.__aenter__()
                        orig_aclose = resp.aclose

                        async def _cancelling_aclose() -> None:
                            await orig_aclose()
                            raise asyncio.CancelledError("cancelled during resp.aclose")

                        resp.aclose = _cancelling_aclose  # type: ignore[method-assign]
                        return resp

                    async def __aexit__(self, *exc_info: Any) -> Any:
                        nonlocal exited
                        exited = True
                        return await cm.__aexit__(*exc_info)

                return _CM()

            client.stream = _wrapped_stream  # type: ignore[method-assign]
            gen = client.stream_sse("/events")
            event = await gen.__anext__()
            assert event.event == "tick"
            with pytest.raises(asyncio.CancelledError):
                await gen.aclose()
            assert exited is True
            assert len(recorded) == 1
            assert recorded[0].status == 200

    asyncio.run(_run())


