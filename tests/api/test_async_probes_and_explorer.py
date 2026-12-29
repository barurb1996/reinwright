"""Offline tests for API client parity, native async security probes, and AsyncAIAPIExplorer."""

from __future__ import annotations

import asyncio
import json
import warnings
from typing import Any

import httpx
import pytest

from reinwright.api import (
    AIAPIExplorer,
    AsyncAIAPIExplorer,
    AsyncReinwrightAPIClient,
    ReinwrightAPIClient,
    arun_auth_matrix,
    arun_idempotency_probe,
    bearer_auth,
    run_auth_matrix,
    run_idempotency_probe,
)
from reinwright.core.providers import MockProvider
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
# 1. Sync & Async API Client Parity (follow_redirects,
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
    sync_observed_net: list[NetworkRecord] = []
    sync_observed_asserts: list[Any] = []
    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        auth_headers=bearer_auth(secret_token),
        follow_redirects=False,
        redactor=_PassThroughRedactor(),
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
        async with AsyncReinwrightAPIClient(
            base_url="https://api.example.test",
            auth_headers=bearer_auth(secret_token),
            follow_redirects=False,
            redactor=_PassThroughRedactor(),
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


# ---------------------------------------------------------------------------
# 5. Class C Fail-Closed Auth Matrix, Sync Async-Predicate Rejection,
#    BasicAuth Stripping, Async Concurrency Lock & Explorer Hardening
# ---------------------------------------------------------------------------


def test_auth_matrix_fails_closed_when_total_checks_is_zero() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    mismatched_case = AuthMatrixCase(
        name="admin_only",
        method="GET",
        path="/admin",
        expected_statuses={"admin": {200}},
    )
    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(_handler),
    ) as client:
        r_mismatch = run_auth_matrix(client, roles={"viewer": {}}, cases=[mismatched_case])
        assert r_mismatch.total_checks == 0
        assert r_mismatch.passed is False

        r_empty = run_auth_matrix(client, roles={"viewer": {}}, cases=[])
        assert r_empty.total_checks == 0
        assert r_empty.passed is False

    async def _run_async() -> None:
        async with AsyncReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(_handler),
        ) as aclient:
            ar_mismatch = await arun_auth_matrix(
                aclient, roles={"viewer": {}}, cases=[mismatched_case]
            )
            assert ar_mismatch.total_checks == 0
            assert ar_mismatch.passed is False

            ar_empty = await arun_auth_matrix(aclient, roles={"viewer": {}}, cases=[])
            assert ar_empty.total_checks == 0
            assert ar_empty.passed is False

    asyncio.run(_run_async())


def test_sync_security_probes_reject_async_predicates_without_runtime_warning() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"id": "1"})

    async def _async_body_pred(_case: AuthMatrixCase, _role: str, _resp: Any) -> bool:
        return True

    async def _async_state_check() -> bool:
        return True

    case = AuthMatrixCase(
        name="ok_case",
        method="GET",
        path="/item",
        expected_statuses={"user": {200}},
    )

    class _SubCase(AuthMatrixCase):
        body_predicate: Any = None

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(_handler),
        ) as client:
            with pytest.raises(TypeError, match="async|awaitable|coroutine"):
                run_auth_matrix(
                    client,
                    roles={"user": {}},
                    cases=[case],
                    body_predicate=_async_body_pred,  # type: ignore[arg-type]
                )
            with pytest.raises(TypeError, match="async|awaitable|coroutine"):
                run_auth_matrix(
                    client,
                    roles={"user": {}},
                    cases=[case],
                    body_predicate=lambda _c, _r, _resp: _async_body_pred(_c, _r, _resp),  # type: ignore[arg-type]
                )
            with pytest.raises(TypeError, match="async|awaitable|coroutine"):
                run_auth_matrix(
                    client,
                    roles={"user": {}},
                    cases=[
                        _SubCase(
                            name="sub",
                            method="GET",
                            path="/item",
                            expected_statuses={"user": {200}},
                            body_predicate={"user": _async_body_pred},
                        )
                    ],
                )
            with pytest.raises(TypeError, match="async|awaitable|coroutine"):
                run_idempotency_probe(
                    client,
                    "POST",
                    "/orders",
                    concurrency=2,
                    state_check=_async_state_check,  # type: ignore[arg-type]
                )
            with pytest.raises(TypeError, match="async|awaitable|coroutine"):
                run_idempotency_probe(
                    client,
                    "POST",
                    "/orders",
                    concurrency=2,
                    state_check=lambda: _async_state_check(),  # type: ignore[arg-type]
                )
    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]


def test_scoped_client_strips_and_restores_basic_auth_and_serializes_async_probes() -> None:
    seen_auth: list[str | None] = []
    secret_pw = "super-secret-basic-pw-99"

    def _sync_handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers.get("authorization"))
        if request.headers.get("authorization"):
            return httpx.Response(200, json={"owner": "admin"})
        return httpx.Response(401, json={"error": "unauthorized"})

    case = AuthMatrixCase(
        name="private_doc",
        method="GET",
        path="/doc",
        expected_statuses={"anonymous": {401}},
    )
    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(_sync_handler),
    ) as client:
        client._client.auth = httpx.BasicAuth("admin", secret_pw)
        report = run_auth_matrix(client, roles={"anonymous": {}}, cases=[case])
        assert report.passed is True
        assert seen_auth == [None]
        assert isinstance(client._client.auth, httpx.BasicAuth)
        # After probe completes, BasicAuth is restored for subsequent calls
        after = client.get("/doc")
        assert after.status_code == 200
        assert seen_auth[-1] is not None and seen_auth[-1].startswith("Basic ")
        assert secret_pw not in report.model_dump_json()

    async def _run_async() -> None:
        in_flight = 0
        max_in_flight = 0
        seen_async_headers: list[tuple[str | None, str | None]] = []

        async def _async_handler(request: httpx.Request) -> httpx.Response:
            nonlocal in_flight, max_in_flight
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
            try:
                await asyncio.sleep(0.02)
                seen_async_headers.append(
                    (request.headers.get("authorization"), request.headers.get("x-role"))
                )
                if request.headers.get("authorization"):
                    return httpx.Response(200, json={"ok": True})
                return httpx.Response(401, json={"error": "unauthorized"})
            finally:
                in_flight -= 1

        async with AsyncReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(_async_handler),
        ) as aclient:
            aclient._client.auth = httpx.BasicAuth("admin", secret_pw)
            r1, r2 = await asyncio.gather(
                arun_auth_matrix(aclient, roles={"anonymous": {}}, cases=[case]),
                arun_auth_matrix(
                    aclient,
                    roles={"user": {"Authorization": "Bearer user-tok", "X-Role": "user"}},
                    cases=[
                        AuthMatrixCase(
                            name="user_doc",
                            method="GET",
                            path="/doc",
                            expected_statuses={"user": {200}},
                        )
                    ],
                ),
            )
            assert r1.passed is True
            assert r2.passed is True
            assert max_in_flight == 1
            assert isinstance(aclient._client.auth, httpx.BasicAuth)
            assert (None, None) in seen_async_headers
            assert ("Bearer user-tok", "user") in seen_async_headers

    asyncio.run(_run_async())


def test_ai_api_explorer_fails_closed_on_deep_percent_encoding_and_pre_record_error() -> None:
    calls = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if request.url.path == "/v1/ok":
            return httpx.Response(200, json={"ok": True})
        raise httpx.ConnectError("pre-record failure", request=request)

    encoded_seg = "%2e"
    for _ in range(11):
        encoded_seg = encoded_seg.replace("%", "%25")
    deeply_encoded = f"/v1/{encoded_seg}{encoded_seg}/admin"
    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(_handler),
    ) as client:
        # 1. >10 percent-encoding layers fails closed without sending any request
        enc_provider = MockProvider(
            extractions=[{"method": "GET", "path": deeply_encoded, "done": False}]
        )
        enc_report = AIAPIExplorer(client, enc_provider).explore(
            "Probe v1 endpoints",
            allowed_methods=("GET",),
            allowed_paths=("/v1/*",),
            max_requests=2,
            max_rejections=1,
        )
        assert enc_report.requests_sent == 0
        assert calls == 0
        assert enc_report.stopped_reason.startswith("disallowed_path:")

        # 2. Transport error that does NOT append a new client record does not duplicate prior record
        class _PreRecordFailClient:
            base_url = "https://api.example.test"

            def __init__(self) -> None:
                self.records: list[NetworkRecord] = []

            def request(self, method: str, path: str, **kwargs: Any) -> Any:
                if path == "/v1/ok":
                    rec = NetworkRecord(method=method, url=f"{self.base_url}{path}", status=200)
                    self.records.append(rec)

                    class _Resp:
                        status_code = 200
                        body = {"ok": True}
                        text = '{"ok": true}'
                        record = rec

                    return _Resp()
                raise httpx.ConnectError("boom before recording")

        fake_client = _PreRecordFailClient()
        err_provider = MockProvider(
            extractions=[
                {"method": "GET", "path": "/v1/ok", "done": False},
                {"method": "GET", "path": "/v1/fail", "done": False},
                {"done": True, "reason": "done"},
            ]
        )
        err_report = AIAPIExplorer(fake_client, err_provider).explore(  # type: ignore[arg-type]
            "Probe ok then failing endpoint",
            allowed_methods=("GET",),
            allowed_paths=("/v1/*",),
            max_requests=3,
        )
        assert err_report.requests_sent == 2
        assert len(err_report.records) == 1
        assert err_report.records[0].url == "https://api.example.test/v1/ok"


def test_auth_matrix_zero_checks_emits_finding_clean_message_and_redacts_metadata() -> None:
    from reinwright.exceptions import SecurityViolationError
    from reinwright.harness.assertions import AssertionHarness

    secret_token = "sk-zero-check-secret-9876543210"
    secret_url = f"https://api.example.test/?api_key={secret_token}"
    cases = [
        AuthMatrixCase(
            name="admin_only",
            method="GET",
            path="/admin",
            expected_statuses={"admin": {200}},
        )
    ]

    with ReinwrightAPIClient(
        base_url=secret_url,
        transport=httpx.MockTransport(lambda _req: httpx.Response(200)),
    ) as client:
        sync_rep = run_auth_matrix(client, roles={"anon": {}}, cases=cases)
        assert sync_rep.total_checks == 0
        assert sync_rep.passed is False
        assert len(sync_rep.security_findings) == 1
        assert sync_rep.security_findings[0].rule_id == "auth-matrix-zero-checks"

        harness = AssertionHarness(test_name="zero_checks")
        with pytest.raises(SecurityViolationError) as exc_info:
            harness.expect_auth_matrix(
                client,
                cases,
                roles={"anon": {}},
                name=f"matrix?token={secret_token}",
                fail_fast=True,
            )
        assert len(exc_info.value.findings) == 1
        assert exc_info.value.findings[0].rule_id == "auth-matrix-zero-checks"
        assert "0/0 BOLA/IDOR violation(s): " not in str(exc_info.value)
        assert "0 checks" in str(exc_info.value)
        assert secret_token not in harness.assertions[-1].name
        assert secret_token not in harness.security_reports[-1].url
        assert secret_token not in str(exc_info.value)

    async def _run_async() -> None:
        async with AsyncReinwrightAPIClient(
            base_url=secret_url,
            transport=httpx.MockTransport(lambda _req: httpx.Response(200)),
        ) as aclient:
            async_rep = await arun_auth_matrix(aclient, roles={"anon": {}}, cases=cases)
            assert async_rep.total_checks == 0
            assert async_rep.passed is False
            assert len(async_rep.security_findings) == 1
            assert async_rep.security_findings[0].rule_id == "auth-matrix-zero-checks"

    asyncio.run(_run_async())


@pytest.mark.parametrize("status_code", [404, 401, 422])
def test_idempotency_probe_fails_closed_when_zero_2xx_unless_non_2xx_allowed(
    status_code: int,
) -> None:
    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, json={"error": "rejected"})

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(_handler),
    ) as client:
        rep = run_idempotency_probe(client, "POST", "/pay", concurrency=5)
        assert rep.success_count == 0
        assert rep.passed is False
        assert "zero 2xx" in rep.message.lower()

        # Explicitly allowing only non-2xx statuses permits the probe to pass
        allowed_rep = run_idempotency_probe(
            client, "POST", "/pay", concurrency=5, allowed_statuses={status_code}
        )
        assert allowed_rep.passed is True

    async def _run_async() -> None:
        async with AsyncReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(_handler),
        ) as aclient:
            arep = await arun_idempotency_probe(aclient, "POST", "/pay", concurrency=5)
            assert arep.success_count == 0
            assert arep.passed is False
            assert "zero 2xx" in arep.message.lower()

            # Mixed {200, status_code} with zero 2xx still fails closed
            mixed_rep = await arun_idempotency_probe(
                aclient, "POST", "/pay", concurrency=5, allowed_statuses={200, status_code}
            )
            assert mixed_rep.passed is False

            allowed_arep = await arun_idempotency_probe(
                aclient, "POST", "/pay", concurrency=5, allowed_statuses={status_code}
            )
            assert allowed_arep.passed is True

    asyncio.run(_run_async())


@pytest.mark.asyncio
async def test_async_client_contextvar_probe_depth_and_scoped_auth_matrix_do_not_mute_5xx() -> None:
    from reinwright.exceptions import ZeroTrustViolationError
    from reinwright.harness.async_harness import AsyncAssertionHarness

    probe_started = asyncio.Event()
    release_probe = asyncio.Event()

    async def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/orders/1":
            probe_started.set()
            await release_probe.wait()
            return httpx.Response(401, json={"error": "unauthorized"})
        if request.url.path == "/boom":
            return httpx.Response(500, json={"error": "real outage"})
        return httpx.Response(200, json={"ok": True})

    cases = [
        AuthMatrixCase(
            name="order_1",
            method="GET",
            path="/orders/1",
            expected_statuses={"anon": {401}},
        )
    ]
    harness = AsyncAssertionHarness(test_name="scoped_probe_isolation")
    harness.invariants(no_5xx=True, no_4xx=False)

    async with AsyncReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(_handler),
    ) as client:
        harness.attach_async_api(client)

        async def _normal_call() -> Any:
            await probe_started.wait()
            try:
                return await client.get("/boom")
            finally:
                release_probe.set()

        matrix_rep, boom_resp = await asyncio.gather(
            harness.expect_auth_matrix(client, cases, roles={"anon": {}}),
            _normal_call(),
        )
        assert matrix_rep.passed is True
        assert boom_resp.status_code == 500
        assert boom_resp.record.is_negative_probe is False
        assert any(
            r.url.endswith("/orders/1") and r.is_negative_probe for r in harness.network_records
        )
        assert any(
            r.url.endswith("/boom") and not r.is_negative_probe for r in harness.network_records
        )
        with pytest.raises(ZeroTrustViolationError) as exc_info:
            await harness.averify()
        assert any(v.rule == "no_5xx" for v in exc_info.value.report.invariant_violations)

