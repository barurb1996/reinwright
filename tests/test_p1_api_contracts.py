"""100% offline unit tests for Reinwright v1.7.0 P1 API & Contracts hardening.

Covers:
1. SyncASGITransport request timeouts (`request.extensions["timeout"]`) and optional
   ASGI 3.0 lifespan (`lifespan.startup` / `lifespan.shutdown`) with graceful skip
   for non-lifespan ASGI apps.
2. `APIResponse.content: bytes` preservation for binary payloads without corruption.
3. `AIAPIExplorer`: iterative percent-decoding against double/triple-encoded path
   traversal, response preview redaction before LLM calls, aggregated `TokenUsage`
   on `APIExploreReport.token_usage`, and guardrail rejection feedback loop.
4. `OpenAPIValidator`: query & header parameter validation, JSON Schema `format`
   checks (`email`, `uuid`, `date-time`, `uri`, `ipv4`), and `Content-Type` matching.
5. `fuzzer`: secret detection/recording even when `fail_on_secret_leak=False`,
   per-case `request_fn` exception isolation, query/header parameter fuzzing, and
   `spec["servers"]` base path prefixes.
6. `ContractVerifier` (CDC): `response_headers` verification, case-insensitive
   header overrides, and avoiding literal `"[REDACTED]"` replay in bodies/query params.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from reinwright.api import (
    AIAPIExplorer,
    APIResponse,
    ReinwrightAPIClient,
    SyncASGITransport,
)
from reinwright.contracts import (
    ContractRecorder,
    ContractVerifier,
    OpenAPIValidator,
    generate_fuzz_cases,
    run_openapi_fuzz,
)
from reinwright.core.providers.mock import MockProvider
from reinwright.types import (
    CDCContract,
    CDCInteraction,
    NetworkRecord,
    SecuritySeverity,
    TokenUsage,
)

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


# ---------------------------------------------------------------------------
# 4. OpenAPI Validator Hardening (src/reinwright/contracts/openapi.py)
# ---------------------------------------------------------------------------


def _p1_openapi_spec() -> dict[str, Any]:
    return {
        "openapi": "3.1.0",
        "info": {"title": "P1 Hardening API", "version": "1.0.0"},
        "paths": {
            "/users": {
                "get": {
                    "parameters": [
                        {
                            "name": "page",
                            "in": "query",
                            "required": True,
                            "schema": {"type": "integer", "minimum": 1},
                        },
                        {
                            "name": "active",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "boolean"},
                        },
                        {
                            "name": "X-Correlation-Id",
                            "in": "header",
                            "required": True,
                            "schema": {"type": "string", "format": "uuid"},
                        },
                        {
                            "name": "X-API-Key",
                            "in": "header",
                            "required": False,
                            "schema": {"type": "string", "minLength": 20},
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": [
                                            "id",
                                            "email",
                                            "created_at",
                                            "homepage",
                                            "client_ip",
                                        ],
                                        "properties": {
                                            "id": {"type": "string", "format": "uuid"},
                                            "email": {"type": "string", "format": "email"},
                                            "created_at": {"type": "string", "format": "date-time"},
                                            "homepage": {"type": "string", "format": "uri"},
                                            "client_ip": {"type": "string", "format": "ipv4"},
                                            "custom": {"type": "string", "format": "x-custom"},
                                        },
                                    }
                                }
                            },
                        }
                    },
                },
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["email"],
                                    "properties": {
                                        "email": {"type": "string", "format": "email"}
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {
                                "application/*": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["ok"],
                                        "properties": {"ok": {"type": "boolean"}},
                                    }
                                }
                            },
                        }
                    },
                },
            }
        },
    }


def test_openapi_validates_query_header_params_formats_and_content_type() -> None:
    validator = OpenAPIValidator(_p1_openapi_spec(), strict_paths=True)

    valid_body = {
        "id": "550e8400-e29b-41d4-a716-446655440000",
        "email": "alice@example.com",
        "created_at": "2026-04-17T12:30:00Z",
        "homepage": "https://example.com/users/alice",
        "client_ip": "192.168.1.10",
        "custom": "anything-goes",
    }

    # 1. Valid record passes (case-insensitive header, charset on content-type, [REDACTED] skipped)
    ok_record = NetworkRecord(
        method="GET",
        url="https://api.example.test/users?page=2&active=true",
        status=200,
        request_headers={
            "x-correlation-id": "550e8400-e29b-41d4-a716-446655440000",
            "x-api-key": "[REDACTED]",
        },
        response_headers={"Content-Type": "application/json; charset=utf-8"},
        response_body=valid_body,
    )
    assert validator.validate_record(ok_record) == []

    # 2. Missing required query + missing required header + wrong response Content-Type
    bad_record = NetworkRecord(
        method="GET",
        url="https://api.example.test/users",
        status=200,
        request_headers={},
        response_headers={"Content-Type": "text/html; charset=utf-8"},
        response_body=valid_body,
    )
    violations = validator.validate_record(bad_record)
    kinds = {(v.kind, v.path) for v in violations}
    assert ("openapi_missing_query_param", "query.page") in kinds
    assert ("openapi_missing_header_param", "header.X-Correlation-Id") in kinds
    assert ("openapi_content_type_mismatch", "responseHeaders.content-type") in kinds

    # 3. Invalid query type + invalid header format + invalid JSON Schema formats
    bad_formats = validator.validate_interaction(
        method="GET",
        url_or_path="/users?page=not-int&active=maybe",
        status=200,
        request_headers={"X-Correlation-Id": "not-a-uuid"},
        response_headers={"Content-Type": "application/json"},
        response_body={
            "id": "12345",
            "email": "not-an-email",
            "created_at": "2026-02-30T25:00:00Z",
            "homepage": "/relative/not-a-uri",
            "client_ip": "999.1.2.3",
        },
    )
    by_path = {(v.path, v.kind) for v in bad_formats}
    assert ("query.page", "openapi_type_mismatch") in by_path
    assert ("query.active", "openapi_type_mismatch") in by_path
    assert ("header.X-Correlation-Id", "openapi_format_mismatch") in by_path
    assert ("responseBody.id", "openapi_format_mismatch") in by_path
    assert ("responseBody.email", "openapi_format_mismatch") in by_path
    assert ("responseBody.created_at", "openapi_format_mismatch") in by_path
    assert ("responseBody.homepage", "openapi_format_mismatch") in by_path
    assert ("responseBody.client_ip", "openapi_format_mismatch") in by_path

    # 4. Request Content-Type mismatch + wildcard response media type match (`application/*`)
    post_ok = validator.validate_interaction(
        method="POST",
        url_or_path="/users",
        status=201,
        request_headers={"Content-Type": "application/json; charset=utf-8"},
        request_body={"email": "bob@example.org"},
        response_headers={"Content-Type": "application/vnd.api+json"},
        response_body={"ok": True},
    )
    assert post_ok == []

    post_bad_ct = validator.validate_interaction(
        method="POST",
        url_or_path="/users",
        status=201,
        request_headers={"Content-Type": "application/xml"},
        request_body={"email": "bob@example.org"},
        response_headers={"Content-Type": "text/plain"},
        response_body={"ok": True},
    )
    ct_paths = {(v.kind, v.path) for v in post_bad_ct}
    assert ("openapi_content_type_mismatch", "requestHeaders.content-type") in ct_paths
    assert ("openapi_content_type_mismatch", "responseHeaders.content-type") in ct_paths


# ---------------------------------------------------------------------------
# 5. OpenAPI Fuzzer Hardening (src/reinwright/contracts/fuzzer.py)
# ---------------------------------------------------------------------------


def test_fuzzer_detects_and_records_secrets_even_when_fail_on_secret_leak_false() -> None:
    spec = {
        "openapi": "3.0.3",
        "paths": {"/ping": {"get": {"responses": {"200": {"description": "OK"}}}}},
    }
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTk5In0.signature_abcdef123456"

    def request_fn(method: str, path: str, headers: dict[str, str], body: Any) -> NetworkRecord:
        return NetworkRecord(
            method=method,
            url=f"http://test.local{path}",
            status=200,
            response_body={"ok": True, "debug_jwt": fake_jwt},
        )

    # fail_on_secret_leak=False: still detects, records, and redacts, but does not fail report
    report_warn = run_openapi_fuzz(
        request_fn,
        spec,
        seed=1,
        fail_on_secret_leak=False,
    )
    assert report_warn.passed is True
    assert report_warn.secret_leaks == 1
    assert any(f.kind == "secret_leak" for f in report_warn.findings)
    assert any(sf.rule_id == "openapi-fuzz-secret-leak" for sf in report_warn.security_findings)
    assert fake_jwt not in report_warn.model_dump_json()

    # fail_on_secret_leak=True: fails report
    report_fail = run_openapi_fuzz(
        request_fn,
        spec,
        seed=1,
        fail_on_secret_leak=True,
    )
    assert report_fail.passed is False
    assert report_fail.secret_leaks == 1
    assert fake_jwt not in report_fail.model_dump_json()


def test_fuzzer_catches_request_fn_exceptions_per_case_and_continues() -> None:
    spec = {
        "openapi": "3.0.3",
        "paths": {
            "/items/{id}": {
                "parameters": [
                    {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}
                ],
                "get": {"responses": {"200": {"description": "OK"}}},
            }
        },
    }
    calls: list[str] = []
    secret_in_exc = "AKIAIOSFODNN7EXAMPLE"

    def flaky_request_fn(
        method: str, path: str, headers: dict[str, str], body: Any
    ) -> NetworkRecord:
        calls.append(path)
        if path == "/items/-1":
            raise httpx.ReadTimeout(f"socket hung key={secret_in_exc}")
        if path == "/items/0":
            return NetworkRecord(method=method, url=f"http://test.local{path}", status=500)
        return NetworkRecord(method=method, url=f"http://test.local{path}", status=400)

    report = run_openapi_fuzz(flaky_request_fn, spec, seed=42, max_cases_per_endpoint=20)
    # All cases ran despite exception on /items/-1
    assert len(calls) == report.total_cases
    assert "/items/-1" in calls
    assert "/items/0" in calls
    assert report.passed is False
    assert report.server_errors == 1
    req_err_findings = [f for f in report.findings if f.kind == "request_error"]
    assert len(req_err_findings) == 1
    assert req_err_findings[0].status is None
    assert req_err_findings[0].severity == SecuritySeverity.HIGH
    # Secrets inside exception message are redacted
    assert secret_in_exc not in report.model_dump_json()


def test_fuzzer_fuzzes_query_and_header_params_and_respects_servers_prefix() -> None:
    spec = {
        "openapi": "3.1.0",
        "servers": [
            {
                "url": "https://api.example.test/{env}/v2",
                "variables": {"env": {"default": "prod"}},
            }
        ],
        "paths": {
            "/search": {
                "get": {
                    "parameters": [
                        {
                            "name": "limit",
                            "in": "query",
                            "required": True,
                            "schema": {"type": "integer", "minimum": 1},
                        },
                        {
                            "name": "q",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "X-Tenant",
                            "in": "header",
                            "required": True,
                            "schema": {"type": "string", "enum": ["acme", "beta"]},
                        },
                    ],
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }

    cases_a = generate_fuzz_cases(spec, seed=7, max_cases_per_endpoint=50)
    cases_b = generate_fuzz_cases(spec, seed=7, max_cases_per_endpoint=50)
    assert [c.model_dump() for c in cases_a] == [c.model_dump() for c in cases_b]
    assert cases_a

    # Every case respects the spec["servers"] base path prefix (/prod/v2)
    for case in cases_a:
        assert urlsplit(case.path).path == "/prod/v2/search"

    mutations = {c.mutation for c in cases_a}
    assert "query_param_missing" in mutations
    assert "query_param_negative" in mutations
    assert "query_param_wrong_type" in mutations
    assert "query_param_sqli_canary" in mutations
    assert "header_param_missing" in mutations
    assert "header_param_invalid_enum" in mutations

    # Verify missing required query param actually omits `limit`
    missing_q = [c for c in cases_a if c.mutation == "query_param_missing"]
    assert missing_q
    assert "limit" not in parse_qs(urlsplit(missing_q[0].path).query)

    # Verify missing required header param actually omits `X-Tenant`
    missing_h = [c for c in cases_a if c.mutation == "header_param_missing"]
    assert missing_h
    assert "X-Tenant" not in missing_h[0].headers

    # Verify invalid enum header sends `__invalid_enum__`
    bad_enum_h = [c for c in cases_a if c.mutation == "header_param_invalid_enum"]
    assert bad_enum_h
    assert bad_enum_h[0].headers["X-Tenant"] == "__invalid_enum__"


# ---------------------------------------------------------------------------
# 6. CDC ContractVerifier Hardening (src/reinwright/contracts/cdc.py)
# ---------------------------------------------------------------------------


def test_cdc_verifier_checks_response_headers_and_skips_volatile_headers() -> None:
    contract = CDCContract(
        consumer="web",
        provider="orders",
        interactions=[
            CDCInteraction(
                method="GET",
                path="/orders/1",
                response_status=200,
                response_headers={
                    "Content-Type": "application/json",
                    "X-API-Version": "2",
                    "Set-Cookie": "[REDACTED]",
                    "Date": "Mon, 01 Jan 2024 00:00:00 GMT",
                    "X-Request-Id": "old-req-id-123",
                },
                response_body={"id": 1},
            )
        ],
    )

    # Matching provider (different volatile Date / X-Request-Id + charset param on Content-Type)
    def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"id": 1},
            headers={
                "content-type": "application/json; charset=utf-8",
                "x-api-version": "2",
                "set-cookie": "sid=fresh-cookie-value",
                "date": "Thu, 17 Dec 2026 12:00:00 GMT",
                "x-request-id": "new-req-id-999",
            },
        )

    assert (
        ContractVerifier(transport=httpx.MockTransport(ok_handler)).verify(
            contract, base_url="https://api.example.test"
        )
        == []
    )

    # Drifted provider: wrong X-API-Version, missing Set-Cookie, wrong Content-Type
    def bad_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"id": 1},
            headers={
                "Content-Type": "text/plain",
                "X-API-Version": "1",
            },
        )

    violations = ContractVerifier(transport=httpx.MockTransport(bad_handler)).verify(
        contract, base_url="https://api.example.test"
    )
    by_path = {(v.kind, v.path) for v in violations}
    assert ("cdc_header_mismatch", "responseHeaders.Content-Type") in by_path
    assert ("cdc_header_mismatch", "responseHeaders.X-API-Version") in by_path
    assert ("cdc_missing_response_header", "responseHeaders.Set-Cookie") in by_path


def test_cdc_verifier_case_insensitive_header_override_and_no_literal_redacted_replay() -> None:
    recorder = ContractRecorder()
    recorded = [
        NetworkRecord(
            method="POST",
            url="https://api.example.test/login?api_key=orig-key-123&tenant=acme&email=alice@example.com",
            status=200,
            request_headers={
                "accept": "text/plain",
                "x-tenant": "old-tenant",
                "Authorization": "Bearer orig-secret-token",
            },
            request_body={
                "user": {
                    "email": "alice@example.com",
                    "password": "orig-password-999",
                    "name": "Alice",
                },
                "api_key": "body-orig-secret",
                "unused_secret": "drop-me-when-unreplaced",
            },
            response_headers={"Content-Type": "application/json"},
            response_body={"ok": True},
        )
    ]
    contract = recorder.record_from_network(recorded, consumer="web", provider="auth")
    interaction = contract.interactions[0]
    assert interaction.query["api_key"] == "[REDACTED]"
    assert interaction.query["email"] == "[REDACTED_EMAIL]"
    assert interaction.request_body["user"]["password"] == "[REDACTED]"
    assert interaction.request_body["user"]["email"] == "[REDACTED_EMAIL]"

    captured_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(200, json={"ok": True})

    # 1. With replacements + differently-cased header overrides
    verifier = ContractVerifier(transport=httpx.MockTransport(handler))
    violations = verifier.verify(
        contract,
        base_url="https://api.example.test",
        headers={
            "Accept": "application/json",
            "X-Tenant": "new-tenant",
            "Authorization": "Bearer replay-test-token",
        },
        replacements={
            "query.api_key": "replay-query-key",
            "user.password": "replay-password",
            "[REDACTED_EMAIL]": "replay@example.test",
            "body.api_key": "replay-body-key",
        },
    )
    assert violations == []
    assert len(captured_requests) == 1
    req = captured_requests[0]

    # Case-insensitive header override produced NO duplicate Accept or X-Tenant headers
    assert req.headers.get_list("accept") == ["application/json"]
    assert req.headers.get_list("x-tenant") == ["new-tenant"]
    assert req.headers.get_list("authorization") == ["Bearer replay-test-token"]

    # Query params used replacements and never sent literal "[REDACTED]"
    assert req.url.params["api_key"] == "replay-query-key"
    assert req.url.params["email"] == "replay@example.test"
    assert req.url.params["tenant"] == "acme"
    assert "[REDACTED" not in str(req.url)

    # Request body used replacements and omitted unreplaced `unused_secret`
    sent_body = json.loads(req.content.decode("utf-8"))
    assert sent_body == {
        "user": {
            "email": "replay@example.test",
            "password": "replay-password",
            "name": "Alice",
        },
        "api_key": "replay-body-key",
    }
    assert "[REDACTED" not in req.content.decode("utf-8")

    # 2. Without replacements: redacted query params & body fields are cleanly omitted (never literal "[REDACTED]")
    captured_requests.clear()
    violations2 = verifier.verify(
        contract,
        base_url="https://api.example.test",
    )
    assert violations2 == []
    req2 = captured_requests[0]
    assert "[REDACTED" not in str(req2.url)
    assert dict(req2.url.params) == {"tenant": "acme"}
    sent_body2 = json.loads(req2.content.decode("utf-8"))
    assert sent_body2 == {"user": {"name": "Alice"}}
    assert "[REDACTED" not in req2.content.decode("utf-8")
