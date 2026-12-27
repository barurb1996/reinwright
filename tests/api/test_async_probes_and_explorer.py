"""Offline tests for API client parity, native async security probes, fuzzer, and AsyncAIAPIExplorer."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest

from reinwright.api import (
    AsyncAIAPIExplorer,
    AsyncReinwrightAPIClient,
    ReinwrightAPIClient,
    arun_auth_matrix,
    arun_idempotency_probe,
    bearer_auth,
)
from reinwright.contracts import arun_openapi_fuzz
from reinwright.exceptions import AIOracleForbiddenError
from reinwright.types import (
    AuthMatrixCase,
    NetworkRecord,
    OracleGuardEvent,
    PageSnapshot,
    SecuritySeverity,
    TokenUsage,
)

FORBIDDEN_ORACLE_NAMES = (
    "assert_that",
    "verify",
    "ai_assert",
    "judge",
    "check_that",
    "assert_page",
    "llm_judge",
)


# ---------------------------------------------------------------------------
# 1. Sync & Async API Client Parity (follow_redirects, openapi_validator,
#    attach_observer / detach_observer, non-bypassable redactor hook)
# ---------------------------------------------------------------------------


def test_sync_and_async_client_option_parity_and_non_bypassable_redactor() -> None:
    secret_token = "sk-live-supersecret99999999999999"

    class _PassThroughRedactor:
        """Attempts to return headers/url/body unchanged + adds custom PII masking."""

        def redact_url(self, url: str) -> str:
            return url.replace("CUST-9988", "[CUST]")

        def redact_headers(self, headers: dict[str, str]) -> dict[str, str]:
            return dict(headers)

        def redact_body(self, body: Any) -> Any:
            if isinstance(body, dict) and "customer_code" in body:
                return {**body, "customer_code": "[CUST]"}
            return body

    class _FakeOpenAPIValidator:
        def __init__(self) -> None:
            self.seen: list[str] = []

        def validate_record(self, record: NetworkRecord) -> list[str]:
            self.seen.append(record.url)
            return ["missing_field"] if record.status == 200 else []

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/redirect":
            return httpx.Response(302, headers={"Location": "/final"})
        return httpx.Response(
            200,
            json={
                "customer_code": "CUST-9988",
                "api_key": secret_token,
            },
        )

    # Sync ReinwrightAPIClient parity
    sync_validator = _FakeOpenAPIValidator()
    sync_observed_net: list[NetworkRecord] = []
    sync_observed_asserts: list[Any] = []
    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        auth_headers=bearer_auth(secret_token),
        follow_redirects=False,
        redactor=_PassThroughRedactor(),
        openapi_validator=sync_validator,
        transport=httpx.MockTransport(_handler),
    ) as sync_client:
        sync_client.attach_observer(
            on_network=sync_observed_net.append,
            on_assertion=sync_observed_asserts.append,
        )
        r_redir = sync_client.get("/redirect")
        assert r_redir.status_code == 302

        r_ok = sync_client.get("/customers/CUST-9988?token=query-secret-123").expect_status(200)
        assert r_ok.status_code == 200
        assert len(sync_observed_net) == 2
        assert len(sync_observed_asserts) == 1
        assert sync_client.openapi_violations == ["missing_field"]
        assert sync_client.history is sync_client.records

        rec = sync_client.records[-1]
        # Core redaction CANNOT be bypassed by pass-through custom redactor
        assert rec.request_headers["authorization"] == "[REDACTED]"
        assert rec.response_body["api_key"] == "[REDACTED]"
        assert "query-secret-123" not in rec.url
        assert secret_token not in rec.model_dump_json()
        # Custom redactor ran AFTER core redaction
        assert "[CUST]" in rec.url
        assert rec.response_body["customer_code"] == "[CUST]"

        # Detach stops further notifications
        sync_client.detach_observer(
            on_network=sync_observed_net.append,
            on_assertion=sync_observed_asserts.append,
        )
        sync_client.get("/redirect").expect_status(302)
        assert len(sync_observed_net) == 2
        assert len(sync_observed_asserts) == 1

    # Sync follow_redirects=True follows 302
    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        follow_redirects=True,
        transport=httpx.MockTransport(_handler),
    ) as follow_client:
        assert follow_client.get("/redirect").status_code == 200

    # Async AsyncReinwrightAPIClient non-bypassable redactor + callable record redactor
    async def _run_async() -> None:
        async_validator = _FakeOpenAPIValidator()
        async with AsyncReinwrightAPIClient(
            base_url="https://api.example.test",
            auth_headers=bearer_auth(secret_token),
            follow_redirects=False,
            redactor=_PassThroughRedactor(),
            openapi_validator=async_validator,
            transport=httpx.MockTransport(_handler),
        ) as async_client:
            assert (await async_client.get("/redirect")).status_code == 302
            await async_client.get("/customers/CUST-9988?token=query-secret-123")
            rec = async_client.records[-1]
            assert rec.request_headers["authorization"] == "[REDACTED]"
            assert rec.response_body["api_key"] == "[REDACTED]"
            assert "query-secret-123" not in rec.url
            assert secret_token not in rec.model_dump_json()
            assert "[CUST]" in rec.url
            assert rec.response_body["customer_code"] == "[CUST]"
            assert async_client.openapi_violations == ["missing_field"]

        # Callable redactor hook applied after core redaction on both clients
        def _callable_redactor(record: NetworkRecord) -> NetworkRecord:
            return record.model_copy(update={"url": record.url.replace("CUST-9988", "[MASKED]")})

        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            auth_headers=bearer_auth(secret_token),
            redactor=_callable_redactor,
            transport=httpx.MockTransport(_handler),
        ) as c_sync:
            c_sync.get("/customers/CUST-9988")
            assert "[MASKED]" in c_sync.records[0].url
            assert secret_token not in c_sync.records[0].model_dump_json()

        async with AsyncReinwrightAPIClient(
            base_url="https://api.example.test",
            auth_headers=bearer_auth(secret_token),
            redactor=_callable_redactor,
            transport=httpx.MockTransport(_handler),
        ) as c_async:
            await c_async.get("/customers/CUST-9988")
            assert "[MASKED]" in c_async.records[0].url
            assert secret_token not in c_async.records[0].model_dump_json()

    asyncio.run(_run_async())


# ---------------------------------------------------------------------------
# 2. Native Async Security Probes (arun_auth_matrix & arun_idempotency_probe)
# ---------------------------------------------------------------------------


def _make_async_probe_asgi(*, vulnerable_bola: bool = False, use_lock: bool = True) -> tuple[Any, list[dict[str, Any]]]:
    orders = {
        "1": {"id": "1", "owner": "user_a"},
        "2": {"id": "2", "owner": "user_b"},
    }
    tokens = {
        "Bearer tok-user-a-secret-111": "user_a",
        "Bearer tok-user-b-secret-222": "user_b",
        "Bearer tok-admin-secret-999": "admin",
    }
    lock = asyncio.Lock()
    charges: dict[str, dict[str, Any]] = {}
    created_list: list[dict[str, Any]] = []
    seq = 0

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        nonlocal seq
        if scope["type"] != "http":
            return
        while True:
            msg = await receive()
            if not msg.get("more_body", False):
                break
        headers = {
            k.decode("latin1").lower(): v.decode("latin1")
            for k, v in scope.get("headers", [])
        }
        method = scope["method"].upper()
        path = scope["path"]

        async def _send_json(status: int, payload: Any) -> None:
            encoded = json.dumps(payload).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(encoded)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": encoded, "more_body": False})

        if method == "GET" and path.startswith("/orders/"):
            order_id = path.removeprefix("/orders/")
            order = orders.get(order_id)
            if order is None:
                await _send_json(404, {"error": "not_found"})
                return
            principal = tokens.get(headers.get("authorization", ""))
            if principal is None:
                await _send_json(401, {"error": "unauthorized"})
                return
            if principal == "admin" or order["owner"] == principal:
                await _send_json(200, order)
                return
            if vulnerable_bola and principal == "user_b" and order_id == "1":
                await _send_json(200, order)
                return
            await _send_json(403, {"error": "forbidden"})
            return

        if method == "POST" and path == "/charges":
            idem_key = headers.get("idempotency-key", "default")
            if use_lock:
                async with lock:
                    if idem_key in charges:
                        await _send_json(200, charges[idem_key])
                        return
                    await asyncio.sleep(0.01)
                    seq += 1
                    record = {"data": {"payment": {"id": f"pay-{seq}"}}}
                    charges[idem_key] = record
                    created_list.append(record)
                    await _send_json(201, record)
                return
            if idem_key in charges:
                await _send_json(200, charges[idem_key])
                return
            await asyncio.sleep(0.02)
            seq += 1
            record = {"data": {"payment": {"id": f"pay-race-{seq}"}}}
            charges[idem_key] = record
            created_list.append(record)
            await _send_json(201, record)
            return

        await _send_json(404, {"error": "not_found"})

    return app, created_list


def test_arun_auth_matrix_pass_bola_detection_negative_probes_and_redaction() -> None:
    roles = {
        "anonymous": {},
        "user_a": bearer_auth("tok-user-a-secret-111"),
        "user_b": bearer_auth("tok-user-b-secret-222"),
        "admin": bearer_auth("tok-admin-secret-999"),
    }
    cases = [
        AuthMatrixCase(
            name="get_order_1",
            method="GET",
            path="/orders/1",
            expected_statuses={
                "anonymous": {401},
                "user_a": {200},
                "user_b": {403, 404},
                "admin": {200},
            },
        )
    ]

    async def _run() -> None:
        safe_app, _ = _make_async_probe_asgi(vulnerable_bola=False)
        observed_flags: list[bool] = []
        # Attach stale admin auth to verify anonymous/other roles never inherit it
        async with AsyncReinwrightAPIClient.from_asgi(
            safe_app,
            auth_headers=bearer_auth("tok-admin-secret-999"),
        ) as client:
            client.attach_observer(on_network=lambda rec: observed_flags.append(rec.is_negative_probe))
            report = await arun_auth_matrix(client, roles=roles, cases=cases)
            assert report.passed is True
            assert report.total_checks == 4
            assert report.failed_checks == 0
            assert observed_flags == [True, True, True, True]
            assert all(r.is_negative_probe for r in client.records)
            assert "tok-admin-secret-999" not in report.model_dump_json()
            assert "tok-user-a-secret-111" not in report.model_dump_json()

            # Default admin auth header restored on shared client
            after = await client.get("/orders/1")
            assert after.status_code == 200
            assert after.record.is_negative_probe is False

        # Vulnerable BOLA detection with async client factory + async body predicate
        vuln_app, _ = _make_async_probe_asgi(vulnerable_bola=True)
        closed_count = 0

        async def _factory(_role: str, role_headers: Any) -> AsyncReinwrightAPIClient:
            client = AsyncReinwrightAPIClient.from_asgi(vuln_app, auth_headers=dict(role_headers))
            orig_aclose = client.aclose

            async def _tracked_aclose() -> None:
                nonlocal closed_count
                closed_count += 1
                await orig_aclose()

            client.aclose = _tracked_aclose  # type: ignore[method-assign]
            return client

        vuln_report = await arun_auth_matrix(_factory, roles=roles, cases=cases)
        assert vuln_report.passed is False
        assert vuln_report.failed_checks == 1
        assert vuln_report.violations[0].role == "user_b"
        assert vuln_report.security_findings[0].severity == SecuritySeverity.CRITICAL
        assert closed_count == 4
        assert "tok-user-b-secret-222" not in vuln_report.model_dump_json()

    asyncio.run(_run())


def test_arun_idempotency_probe_barrier_concurrency_pass_and_race_detection() -> None:
    async def _run() -> None:
        # 1. Locked ASGI endpoint passes under true Barrier-synchronized burst
        safe_app, safe_created = _make_async_probe_asgi(use_lock=True)
        async with AsyncReinwrightAPIClient.from_asgi(safe_app) as client:

            async def _async_state_check() -> bool:
                return len(safe_created) == 1

            ok_report = await arun_idempotency_probe(
                client,
                "POST",
                "/charges",
                concurrency=6,
                json_body={"amount": 2500},
                idempotency_key="idem-async-ok",
                id_json_path="data.payment.id",
                state_check=_async_state_check,
                allowed_statuses={200, 201},
            )
            assert ok_report.passed is True
            assert ok_report.unique_ids == ["pay-1"]
            assert ok_report.duplicate_ids_detected is False
            assert ok_report.state_check_passed is True
            assert all(r.is_negative_probe for r in client.records)

        # 2. Unlocked ASGI endpoint catches duplicate resource IDs under concurrent Barrier burst
        buggy_app, buggy_created = _make_async_probe_asgi(use_lock=False)
        async with AsyncReinwrightAPIClient.from_asgi(buggy_app) as client:
            race_report = await arun_idempotency_probe(
                client,
                "POST",
                "/charges",
                concurrency=5,
                json_body={"amount": 2500},
                idempotency_key="idem-async-race",
                id_json_path="data.payment.id",
                state_check=lambda: len(buggy_created) == 1,
            )
            assert race_report.passed is False
            assert race_report.duplicate_ids_detected is True
            assert len(race_report.unique_ids) > 1
            assert race_report.state_check_passed is False

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Native Async OpenAPI Fuzzer (arun_openapi_fuzz)
# ---------------------------------------------------------------------------


def test_arun_openapi_fuzz_deterministic_detects_5xx_and_secret_leaks() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Fuzz Target", "version": "1.0.0"},
        "paths": {
            "/users": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["email"],
                                    "properties": {
                                        "email": {"type": "string", "format": "email"},
                                        "age": {"type": "integer"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"400": {"description": "Bad Request"}},
                }
            }
        },
    }

    fake_aws_key = "AKIAIOSFODNN7EXAMPLE"

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        if isinstance(body, dict) and body.get("age") == -1:
            return httpx.Response(
                500,
                json={"error": f"Traceback (most recent call last):\nleak={fake_aws_key}"},
            )
        return httpx.Response(400, json={"error": "invalid"})

    async def _run() -> None:
        async with AsyncReinwrightAPIClient(
            base_url="https://fuzz.example.test",
            transport=httpx.MockTransport(_handler),
        ) as client:
            report = await arun_openapi_fuzz(
                client,
                spec,
                seed=42,
                max_cases_per_endpoint=8,
                validate_responses=False,
            )
            assert report.passed is False
            assert report.server_errors >= 1
            assert report.stack_trace_leaks >= 1
            assert report.secret_leaks >= 1
            assert fake_aws_key not in report.model_dump_json()
            assert all(rec.is_negative_probe for rec in client.records)

        # Also works with an async callback directly
        async def _clean_cb(
            method: str, path: str, headers: dict[str, str], json_body: Any
        ) -> NetworkRecord:
            return NetworkRecord(
                method=method,
                url=f"https://clean.example.test{path}",
                status=400,
                response_body={"error": "rejected"},
            )

        clean_report = await arun_openapi_fuzz(
            _clean_cb,
            spec,
            seed=42,
            max_cases_per_endpoint=4,
            validate_responses=False,
        )
        assert clean_report.passed is True
        assert clean_report.total_cases == 4

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 4. AsyncAIAPIExplorer (Zero-Trust Oracle Guard, async & sync providers, redaction)
# ---------------------------------------------------------------------------


class _FakeAsyncProvider:
    name = "fake-async"

    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []
        self.last_token_usage: TokenUsage | None = None

    async def aextract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool = True,
    ) -> Any:
        self.calls.append({"prompt": prompt, "snapshot": snapshot})
        self.last_token_usage = TokenUsage(
            prompt_tokens=50,
            completion_tokens=15,
            total_tokens=65,
            cost_usd=0.001,
            model="async-mock",
        )
        return self._responses.pop(0) if self._responses else {"done": True, "reason": "exhausted"}


class _FakeSyncOnlyProvider:
    name = "fake-sync-only"

    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []
        self.last_token_usage: TokenUsage | None = None

    def decide_action(self, **kwargs: Any) -> Any:
        raise NotImplementedError

    def extract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool = True,
    ) -> Any:
        self.calls.append({"prompt": prompt, "snapshot": snapshot})
        self.last_token_usage = TokenUsage(
            prompt_tokens=30,
            completion_tokens=10,
            total_tokens=40,
            cost_usd=0.0005,
            model="sync-mock",
        )
        return self._responses.pop(0) if self._responses else {"done": True, "reason": "done"}


def test_async_ai_api_explorer_zero_trust_guardrails_providers_and_redaction() -> None:
    # 1. Zero forbidden oracle methods on AsyncAIAPIExplorer
    for forbidden in FORBIDDEN_ORACLE_NAMES:
        assert not hasattr(AsyncAIAPIExplorer, forbidden)

    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTQyIn0.signature_abcdef123456"

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/profile":
            return httpx.Response(
                200,
                json={
                    "user": "alice",
                    "access_token": "super-secret-token-777",
                    "note": f"jwt={fake_jwt}",
                },
            )
        return httpx.Response(200, json={"items": [1, 2]})

    async def _run() -> None:
        async with AsyncReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(_handler),
        ) as client:
            # 2. Oracle Guard blocks verdict prompts BEFORE any LLM call
            guard_events: list[OracleGuardEvent] = []
            blocked_provider = _FakeAsyncProvider([{"method": "GET", "path": "/v1/profile"}])
            explorer = AsyncAIAPIExplorer(
                client,
                blocked_provider,
                oracle_guard_mode="strict",
                on_oracle_event=guard_events.append,
            )
            with pytest.raises(AIOracleForbiddenError):
                await explorer.explore("Verify that /v1/profile returns valid user")
            assert blocked_provider.calls == []
            assert len(guard_events) == 1

            # 3. Native async provider + guardrail rejection recovery + secret redaction
            async_provider = _FakeAsyncProvider(
                [
                    {"method": "DELETE", "path": "/v1/profile", "done": False},  # rejected method
                    {"method": "GET", "path": "/v1/../admin", "done": False},  # rejected traversal
                    {"method": "GET", "path": "/v1/profile?api_key=raw-query-secret", "done": False},
                    {"method": "GET", "path": "/v1/items", "done": False},
                    {"done": True, "reason": "explored all"},
                ]
            )
            report = await AsyncAIAPIExplorer(client, async_provider).aexplore(
                "Probe user profile and items endpoints",
                allowed_methods=("GET",),
                allowed_paths=("/v1/*",),
                max_requests=5,
                seed_context="Auth note: Bearer seed-secret-99999999",
            )
            assert report.requests_sent == 2
            assert report.endpoints_probed == ["GET /v1/profile", "GET /v1/items"]
            assert report.stopped_reason == "explored all"
            assert report.token_usage is not None
            assert report.token_usage.total_tokens == 325

            # Secrets must never leak into subsequent LLM snapshots
            turn4_excerpt = async_provider.calls[3]["snapshot"].text_excerpt
            assert "super-secret-token-777" not in turn4_excerpt
            assert "raw-query-secret" not in turn4_excerpt
            assert "seed-secret-99999999" not in turn4_excerpt
            assert fake_jwt not in turn4_excerpt

            # 4. Sync-only LLMProvider works via asyncio.to_thread fallback
            sync_provider = _FakeSyncOnlyProvider(
                [
                    {"method": "GET", "path": "/v1/items", "done": False},
                    {"done": True, "reason": "sync fallback ok"},
                ]
            )
            sync_report = await AsyncAIAPIExplorer(client, sync_provider).explore(
                "Probe items endpoint",
                allowed_methods=("GET",),
                allowed_paths=("/v1/*",),
                max_requests=3,
            )
            assert sync_report.requests_sent == 1
            assert sync_report.stopped_reason == "sync fallback ok"
            assert sync_report.token_usage is not None
            assert sync_report.token_usage.total_tokens == 80

    asyncio.run(_run())
