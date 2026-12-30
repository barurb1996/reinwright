"""Offline regression tests for v2.1 API assertions redaction, AIAPIExplorer, and SyncASGITransport."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest
from pydantic import BaseModel

from reinwright.api import AIAPIExplorer, APIResponse, ReinwrightAPIClient, SyncASGITransport
from reinwright.api.explorer import _is_path_allowed, _normalize_path
from reinwright.core.providers.mock import MockProvider
from reinwright.types import AssertionResult, NetworkRecord

# ---------------------------------------------------------------------------
# 1. [P0] Secret redaction in APIResponse.expect_*
# ---------------------------------------------------------------------------


class TestAPIResponseAssertionRedaction:
    def test_expect_header_redacts_sensitive_headers_on_pass_and_failure(self) -> None:
        recorded: list[AssertionResult] = []
        resp = APIResponse(
            status_code=200,
            headers={
                "Authorization": "Bearer live-secret-jwt-999",
                "Set-Cookie": "sid=cookie-secret-abc; HttpOnly; Secure",
                "X-API-Key": "sk-live-key-secret-777",
                "X-Debug-Info": "upstream=https://alice:dbpass@db.internal/?token=dbg-tok-42",
                "X-Request-Id": "req-plain-123",
            },
            url="https://user:urlpass@api.example.test/auth?api_key=url-key-888",
            method="GET",
            duration_ms=12.5,
            text="{}",
            body={},
            record=NetworkRecord(method="GET", url="https://api.example.test/auth", status=200),
            on_assertion=recorded.append,
        )

        # Passing sensitive header checks still verify raw values, but recorded results are redacted
        resp.expect_header("Authorization", "Bearer live-secret-jwt-999")
        resp.expect_header("Set-Cookie", contains="sid=cookie-secret-abc")
        resp.expect_header("X-API-Key", "sk-live-key-secret-777")
        resp.expect_header("X-Request-Id", "req-plain-123")

        assert recorded[0].passed is True
        assert recorded[0].expected == "[REDACTED]"
        assert recorded[0].actual == "[REDACTED]"
        assert recorded[1].expected == "[REDACTED]"
        assert recorded[1].actual == "[REDACTED]"
        assert recorded[2].expected == "[REDACTED]"
        assert recorded[2].actual == "[REDACTED]"
        assert recorded[3].expected == "req-plain-123"
        assert recorded[3].actual == "req-plain-123"

        # Failing exact match on Authorization must NOT leak expected or actual secrets
        with pytest.raises(AssertionError) as auth_exc:
            resp.expect_header("Authorization", "Bearer wrong-expected-secret-111")
        assert "live-secret-jwt-999" not in str(auth_exc.value)
        assert "wrong-expected-secret-111" not in str(auth_exc.value)
        assert "[REDACTED]" in str(auth_exc.value)

        # Failing contains match on Set-Cookie must NOT leak expected or actual cookie secrets
        with pytest.raises(AssertionError) as cookie_exc:
            resp.expect_header("Set-Cookie", contains="sid=expected-cookie-secret-222")
        assert "cookie-secret-abc" not in str(cookie_exc.value)
        assert "expected-cookie-secret-222" not in str(cookie_exc.value)
        assert "[REDACTED]" in str(cookie_exc.value)

        # Failing missing sensitive header must NOT leak expected secret
        with pytest.raises(AssertionError):
            resp.expect_header("X-Session-Token", "expected-missing-session-333")
        assert recorded[-1].expected == "[REDACTED]"

        # Non-sensitive header containing inline URL/token secrets is also scrubbed
        with pytest.raises(AssertionError) as dbg_exc:
            resp.expect_header("X-Debug-Info", "expected-value")
        assert "dbpass" not in str(dbg_exc.value)
        assert "dbg-tok-42" not in str(dbg_exc.value)

        # Full serialized evidence across all recorded AssertionResult objects leaks zero secrets
        evidence_blob = json.dumps([r.model_dump(mode="json") for r in recorded])
        for secret in (
            "live-secret-jwt-999",
            "cookie-secret-abc",
            "sk-live-key-secret-777",
            "wrong-expected-secret-111",
            "expected-cookie-secret-222",
            "expected-missing-session-333",
            "dbpass",
            "dbg-tok-42",
        ):
            assert secret not in evidence_blob

    def test_expect_json_path_redacts_sensitive_keys_and_inline_secrets(self) -> None:
        recorded: list[AssertionResult] = []
        payload = {
            "user": {
                "name": "ada",
                "password": "actual-user-password-999",
                "api_key": "actual-api-key-888",
                "secret": "actual-secret-777",
            },
            "entries": [{"token": "actual-entry-token-666"}],
            "tokens": ["actual-list-token-555"],
            "note": "Bearer inline-bearer-444",
            "prompt_tokens": 128,
        }
        resp = APIResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            url="https://api.example.test/profile",
            method="GET",
            duration_ms=5.0,
            text=json.dumps(payload),
            body=payload,
            record=NetworkRecord(method="GET", url="https://api.example.test/profile", status=200),
            on_assertion=recorded.append,
        )

        # Live unredacted comparisons still pass, while recorded AssertionResults are redacted
        resp.expect_json_path("user.password", "actual-user-password-999")
        resp.expect_json_path("entries[0].token", "actual-entry-token-666")
        resp.expect_json_path("tokens[0]", "actual-list-token-555")
        resp.expect_json_path("user.api_key")
        # Non-sensitive metadata key (prompt_tokens) is NOT falsely redacted
        resp.expect_json_path("prompt_tokens", 128)
        assert recorded[-1].expected == 128
        assert recorded[-1].actual == 128

        # Failing exact value check on sensitive path redacts BOTH expected and actual
        with pytest.raises(AssertionError) as pw_exc:
            resp.expect_json_path("user.password", "wrong-password-111")
        assert "actual-user-password-999" not in str(pw_exc.value)
        assert "wrong-password-111" not in str(pw_exc.value)
        assert "[REDACTED]" in str(pw_exc.value)

        # Failing exists=False on sensitive path redacts found secret
        with pytest.raises(AssertionError) as absent_exc:
            resp.expect_json_path("user.secret", exists=False)
        assert "actual-secret-777" not in str(absent_exc.value)
        assert "[REDACTED]" in str(absent_exc.value)

        # Failing nested object comparison on non-sensitive parent key redacts nested secrets
        with pytest.raises(AssertionError) as obj_exc:
            resp.expect_json_path("user", {"name": "bob"})
        assert "actual-user-password-999" not in str(obj_exc.value)
        assert "actual-api-key-888" not in str(obj_exc.value)
        assert "actual-secret-777" not in str(obj_exc.value)
        assert "'name': 'ada'" in str(obj_exc.value)

        # Failing check on non-sensitive field with inline Bearer token scrubs inline secret
        with pytest.raises(AssertionError) as inline_exc:
            resp.expect_json_path("note", "expected-note")
        assert "inline-bearer-444" not in str(inline_exc.value)

        # Missing sensitive path redacts expected secret
        with pytest.raises(AssertionError):
            resp.expect_json_path("user.refresh_token", "expected-refresh-333")
        assert recorded[-1].expected == "[REDACTED]"

        evidence_blob = json.dumps([r.model_dump(mode="json") for r in recorded])
        for secret in (
            "actual-user-password-999",
            "actual-api-key-888",
            "actual-secret-777",
            "actual-entry-token-666",
            "actual-list-token-555",
            "inline-bearer-444",
            "wrong-password-111",
            "expected-refresh-333",
        ):
            assert secret not in evidence_blob

    def test_status_schema_latency_and_graphql_redact_urls_and_payload_secrets(self) -> None:
        class _ExpectedModel(BaseModel):
            id: int

        recorded: list[AssertionResult] = []
        secret_url = "https://bob:url-pass-999@api.example.test/graphql?api_key=q-secret-888"
        gql_body = {
            "errors": [
                {
                    "message": "Auth failed for Bearer gql-bearer-777",
                    "extensions": {"password": "gql-pw-666"},
                }
            ]
        }
        resp = APIResponse(
            status_code=500,
            headers={"Content-Type": "application/json"},
            url=secret_url,
            method="POST",
            duration_ms=250.0,
            text=json.dumps(gql_body),
            body=gql_body,
            record=NetworkRecord(method="POST", url="https://api.example.test/graphql", status=500),
            on_assertion=recorded.append,
        )

        with pytest.raises(AssertionError) as status_exc:
            resp.expect_status(200)
        assert "url-pass-999" not in str(status_exc.value)
        assert "q-secret-888" not in str(status_exc.value)

        with pytest.raises(AssertionError) as schema_exc:
            resp.expect_schema(_ExpectedModel)
        assert "url-pass-999" not in str(schema_exc.value)
        assert "q-secret-888" not in str(schema_exc.value)

        with pytest.raises(AssertionError) as gql_exc:
            resp.expect_no_graphql_errors()
        assert "gql-bearer-777" not in str(gql_exc.value)
        assert "gql-pw-666" not in str(gql_exc.value)

        with pytest.raises(AssertionError):
            resp.expect_latency_under(10.0)

        evidence_blob = json.dumps([r.model_dump(mode="json") for r in recorded])
        for secret in ("url-pass-999", "q-secret-888", "gql-bearer-777", "gql-pw-666"):
            assert secret not in evidence_blob


# ---------------------------------------------------------------------------
# 2. [P1] AIAPIExplorer query merging, _is_path_allowed, and LLM call cap
# ---------------------------------------------------------------------------


class TestAIAPIExplorerV21Fixes:
    def test_merges_url_query_params_with_proposal_query_without_dropping(self) -> None:
        observed_queries: list[list[tuple[str, str]]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            observed_queries.append(list(request.url.params.multi_items()))
            return httpx.Response(200, json={"ok": True})

        provider = MockProvider(
            extractions=[
                {
                    "method": "GET",
                    "path": "/v1/items?filter=active&page=1",
                    "query": {"limit": 10},
                    "done": False,
                },
                {
                    "method": "GET",
                    "path": "/v1/items?filter=old&sort=asc",
                    "query": {"filter": "new", "tag": ["a", "b"]},
                    "done": False,
                },
                {"done": True, "reason": "done"},
            ]
        )

        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(handler),
        ) as client:
            report = AIAPIExplorer(client, provider).explore(
                "Probe filtered items",
                allowed_methods=("GET",),
                allowed_paths=("/v1/items",),
                max_requests=5,
            )

        assert report.requests_sent == 2
        assert observed_queries[0] == [("filter", "active"), ("page", "1"), ("limit", "10")]
        assert observed_queries[1] == [
            ("filter", "new"),
            ("sort", "asc"),
            ("tag", "a"),
            ("tag", "b"),
        ]

    def test_is_path_allowed_root_prefixes_globs_and_bypasses(self) -> None:
        # Root "/" prefix consistently matches root and subpaths
        assert _is_path_allowed("/", ["/"]) is True
        assert _is_path_allowed("/users", ["/"]) is True
        assert _is_path_allowed("/v1/orders/42", ["/"]) is True

        # Empty or traversal patterns never silently widen to "/"
        assert _is_path_allowed("/users", [""]) is False
        assert _is_path_allowed("/", ["   "]) is False
        assert _is_path_allowed("/admin", ["/api/.."]) is False

        # Segment-boundary prefix matching prevents sibling bypasses
        assert _is_path_allowed("/api", ["/api"]) is True
        assert _is_path_allowed("/api/users", ["/api"]) is True
        assert _is_path_allowed("/api/users", ["/api/"]) is True
        assert _is_path_allowed("/api-admin", ["/api"]) is False
        assert _is_path_allowed("/apiv2", ["/api"]) is False

        # Encoded leading slash collapses cleanly (no POSIX "//host" scheme-relative bypass)
        assert _normalize_path("/%2fevil.example/users") == "/evil.example/users"
        assert _normalize_path("/%2f") == "/"
        assert _is_path_allowed("/%2fevil.example/users", ["/users"]) is False

        # Bracket glob patterns match via fnmatch only (no unintended prefix fallthrough)
        assert _is_path_allowed("/v1/items/3", ["/v1/items/[0-9]"]) is True
        assert _is_path_allowed("/v1/items/[0-9]/secret", ["/v1/items/[0-9]"]) is False

        # Unsafe path traversal rejected even when calling _is_path_allowed directly
        assert _is_path_allowed("/api/../admin", ["/api"]) is False

    def test_hard_cap_on_total_llm_calls_prevents_alternating_rejection_multiplication(
        self,
    ) -> None:
        dispatched: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            dispatched.append(request.url.path)
            return httpx.Response(200, json={"ok": True})

        # Alternating 2 rejections + 1 valid request would previously run 5 * 3 = 15 LLM calls
        alternating_proposals: list[dict[str, Any]] = []
        for idx in range(10):
            alternating_proposals.extend(
                [
                    {"method": "DELETE", "path": "/v1/items/1", "done": False},
                    {"method": "GET", "path": "/admin/secret", "done": False},
                    {"method": "GET", "path": f"/v1/items/{idx}", "done": False},
                ]
            )

        provider = MockProvider(extractions=alternating_proposals)
        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(handler),
        ) as client:
            report = AIAPIExplorer(client, provider).explore(
                "Explore items",
                allowed_methods=("GET",),
                allowed_paths=("/v1/items",),
                max_requests=5,
                max_rejections=3,
            )

        # Default hard cap = max_requests + max_rejections = 8 (far below 15)
        assert len(provider.extract_calls) == 8
        assert report.requests_sent == 2
        assert report.stopped_reason == "max_llm_calls_reached"

        # Explicit max_llm_calls override is honored strictly
        provider2 = MockProvider(extractions=alternating_proposals)
        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(handler),
        ) as client:
            report2 = AIAPIExplorer(client, provider2).explore(
                "Explore items bounded",
                allowed_methods=("GET",),
                allowed_paths=("/v1/items",),
                max_requests=5,
                max_rejections=3,
                max_llm_calls=4,
            )

        assert len(provider2.extract_calls) == 4
        assert report2.stopped_reason == "max_llm_calls_reached"

        with (
            ReinwrightAPIClient(
                base_url="https://api.example.test",
                transport=httpx.MockTransport(handler),
            ) as client,
            pytest.raises(ValueError, match="max_llm_calls"),
        ):
            AIAPIExplorer(client, provider2).explore("Invalid cap", max_llm_calls=0)


# ---------------------------------------------------------------------------
# 3. [P1] ASGI lifespan parity in SyncASGITransport
# ---------------------------------------------------------------------------


class TestSyncASGITransportLifespanParity:
    def test_propagates_startup_crash_after_receive_and_shutdown_errors(self) -> None:
        async def startup_crash_after_receive(
            scope: dict[str, Any], receive: Any, send: Any
        ) -> None:
            if scope["type"] == "lifespan":
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    raise ValueError("database pool init exploded")
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        async def shutdown_failed_event(scope: dict[str, Any], receive: Any, send: Any) -> None:
            if scope["type"] == "lifespan":
                while True:
                    msg = await receive()
                    if msg["type"] == "lifespan.startup":
                        await send({"type": "lifespan.startup.complete"})
                    elif msg["type"] == "lifespan.shutdown":
                        await send(
                            {"type": "lifespan.shutdown.failed", "message": "flush failed"}
                        )
                        return

        async def shutdown_crash_exception(
            scope: dict[str, Any], receive: Any, send: Any
        ) -> None:
            if scope["type"] == "lifespan":
                while True:
                    msg = await receive()
                    if msg["type"] == "lifespan.startup":
                        await send({"type": "lifespan.startup.complete"})
                    elif msg["type"] == "lifespan.shutdown":
                        raise RuntimeError("shutdown crash boom")

        async def shutdown_hang(scope: dict[str, Any], receive: Any, send: Any) -> None:
            if scope["type"] == "lifespan":
                while True:
                    msg = await receive()
                    if msg["type"] == "lifespan.startup":
                        await send({"type": "lifespan.startup.complete"})
                    elif msg["type"] == "lifespan.shutdown":
                        await asyncio.sleep(10.0)

        with (
            pytest.raises(ValueError, match="database pool init exploded"),
            ReinwrightAPIClient.from_asgi(startup_crash_after_receive),
        ):
            pass

        with (
            pytest.raises(RuntimeError, match="ASGI lifespan shutdown failed: flush failed"),
            ReinwrightAPIClient.from_asgi(shutdown_failed_event),
        ):
            pass

        with (
            pytest.raises(RuntimeError, match="shutdown crash boom"),
            ReinwrightAPIClient.from_asgi(shutdown_crash_exception),
        ):
            pass

        # Shutdown timeout propagates TimeoutError and still stops the background thread cleanly
        transport = SyncASGITransport(shutdown_hang, lifespan=True, lifespan_timeout_s=0.15)
        transport.__enter__()
        bg_thread = transport._thread
        assert bg_thread is not None and bg_thread.is_alive()
        with pytest.raises(TimeoutError, match="lifespan shutdown timed out"):
            transport.close()
        assert not bg_thread.is_alive()
        # Repeated close() is idempotent
        transport.close()

    def test_explorer_strips_duplicated_base_url_prefix(self) -> None:
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(200, json={"ok": True})

        provider = MockProvider(
            extractions=[
                {"method": "GET", "path": "https://api.example.com/v1/users", "done": False},
                {"method": "GET", "path": "/v1/users", "done": False},
                {"method": "GET", "path": "/v1-admin/secret", "done": False},
                {"method": "GET", "path": "/users", "done": False},
                {"done": True, "reason": "done"},
            ]
        )
        with ReinwrightAPIClient(
            base_url="https://api.example.com/v1",
            transport=httpx.MockTransport(handler),
        ) as client:
            report = AIAPIExplorer(client, provider).explore(
                "Inspect users",
                allowed_methods=("GET",),
                allowed_paths=("/v1/users",),
                max_requests=5,
                max_rejections=3,
            )
        assert seen == [
            "https://api.example.com/v1/users",
            "https://api.example.com/v1/users",
            "https://api.example.com/v1/users",
        ]
        assert report.requests_sent == 3
        assert _normalize_path("/v1/users", "/v1") == "/users"
        assert _normalize_path("/v1", "/v1") == "/"
        assert _normalize_path("/v1-admin/secret", "/v1") == "/v1-admin/secret"
