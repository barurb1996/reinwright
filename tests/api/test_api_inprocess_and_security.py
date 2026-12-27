"""Offline tests for in-process ASGI/WSGI transports and OWASP API security probes."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from typing import Any

import pytest

from reinwright.api import (
    ReinwrightAPIClient,
    SyncASGITransport,
    api_key_auth,
    bearer_auth,
    build_wsgi_transport,
    extract_id_by_path,
    run_auth_matrix,
    run_idempotency_probe,
)
from reinwright.types import (
    AssertionResult,
    AuthMatrixCase,
    NetworkRecord,
    SecuritySeverity,
)


def _make_asgi_app(*, vulnerable_bola: bool = False) -> Any:
    """Create a minimal stdlib-only ASGI 3.0 application for offline testing."""
    orders = {
        "1": {"id": "1", "owner": "user_a", "amount": 100},
        "2": {"id": "2", "owner": "user_b", "amount": 250},
    }
    token_to_user = {
        "Bearer tok-user-a-secret-111": "user_a",
        "Bearer tok-user-b-secret-222": "user_b",
        "Bearer tok-admin-secret-999": "admin",
    }
    proof_to_user = {
        "custom-proof-user-b-secret-777": "user_b",
    }

    async_lock = asyncio.Lock()
    asgi_payments: dict[str, dict[str, Any]] = {}
    asgi_counter = 0

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        nonlocal asgi_counter
        assert scope["type"] == "http"

        body_chunks: list[bytes] = []
        while True:
            message = await receive()
            chunk = message.get("body", b"")
            if chunk:
                body_chunks.append(chunk)
            if not message.get("more_body", False):
                break
        raw_body = b"".join(body_chunks)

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
            await send(
                {
                    "type": "http.response.body",
                    "body": encoded,
                    "more_body": False,
                }
            )

        if method == "GET" and path == "/health":
            await _send_json(
                200,
                {
                    "status": "ok",
                    "root_path": scope.get("root_path", ""),
                    "has_auth": "authorization" in headers,
                },
            )
            return

        if method == "POST" and path == "/echo":
            parsed = json.loads(raw_body.decode("utf-8")) if raw_body else None
            await _send_json(
                201,
                {
                    "received": parsed,
                    "query": scope.get("query_string", b"").decode("latin1"),
                    "has_auth": "authorization" in headers,
                },
            )
            return

        if method == "GET" and path.startswith("/orders/"):
            order_id = path.removeprefix("/orders/")
            order = orders.get(order_id)
            if order is None:
                await _send_json(404, {"error": "not_found"})
                return

            auth_header = headers.get("authorization", "")
            proof_header = headers.get("x-tenant-proof", "")
            principal = token_to_user.get(auth_header) or proof_to_user.get(proof_header)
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

        if method == "POST" and path == "/asgi-payments":
            idem_key = headers.get("idempotency-key", "")
            async with async_lock:
                if idem_key in asgi_payments:
                    await _send_json(200, asgi_payments[idem_key])
                    return
                await asyncio.sleep(0.005)
                asgi_counter += 1
                created = {"data": {"payment": {"id": f"asgi-pay-{asgi_counter}"}}}
                asgi_payments[idem_key] = created
                await _send_json(201, created)
            return

        if method == "POST" and path == "/boom":
            await _send_json(500, {"error": "internal_error"})
            return

        await _send_json(404, {"error": "unknown_route"})

    return app


def _make_wsgi_app(
    *,
    use_lock: bool = True,
    duplicate_mode: str = "replay",
) -> tuple[Any, list[dict[str, Any]]]:
    """Create a minimal stdlib-only WSGI application with toggleable race protection."""
    lock = threading.Lock()
    payments_by_key: dict[str, dict[str, Any]] = {}
    created_records: list[dict[str, Any]] = []
    counter = 0

    def app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
        nonlocal counter
        method = environ["REQUEST_METHOD"].upper()
        path = environ.get("PATH_INFO", "")
        script_name = environ.get("SCRIPT_NAME", "")
        content_length = int(environ.get("CONTENT_LENGTH") or 0)
        raw_body = environ["wsgi.input"].read(content_length) if content_length > 0 else b""

        def _respond(status_line: str, payload: Any) -> list[bytes]:
            encoded = json.dumps(payload).encode("utf-8")
            start_response(
                status_line,
                [
                    ("Content-Type", "application/json"),
                    ("Content-Length", str(len(encoded))),
                ],
            )
            return [encoded]

        if method == "GET" and path == "/health":
            return _respond(
                "200 OK",
                {
                    "status": "ok",
                    "script_name": script_name,
                    "has_api_key": "HTTP_X_API_KEY" in environ,
                },
            )

        if method == "POST" and path == "/items":
            parsed = json.loads(raw_body.decode("utf-8")) if raw_body else None
            return _respond("201 Created", {"item": parsed})

        if method == "GET" and path == "/admin/stats":
            auth = environ.get("HTTP_AUTHORIZATION", "")
            if not auth:
                return _respond("401 Unauthorized", {"error": "missing_auth"})
            if auth == "Bearer admin-wsgi-secret":
                return _respond("200 OK", {"active_users": 42})
            return _respond("403 Forbidden", {"error": "forbidden"})

        if method == "POST" and path == "/charges":
            idem_key = environ.get("HTTP_IDEMPOTENCY_KEY", "default")
            if use_lock:
                with lock:
                    if idem_key in payments_by_key:
                        if duplicate_mode == "conflict":
                            return _respond("409 Conflict", {"error": "duplicate_request"})
                        return _respond("200 OK", payments_by_key[idem_key])
                    time.sleep(0.01)
                    counter += 1
                    record = {"data": {"payment": {"id": f"chg-{counter}"}}}
                    payments_by_key[idem_key] = record
                    created_records.append(record)
                    return _respond("201 Created", record)
            else:
                if idem_key in payments_by_key:
                    return _respond("200 OK", payments_by_key[idem_key])
                # Intentional race window between check and insert
                time.sleep(0.03)
                counter += 1
                record = {"data": {"payment": {"id": f"chg-race-{counter}"}}}
                payments_by_key[idem_key] = record
                created_records.append(record)
                return _respond("201 Created", record)

        return _respond("404 Not Found", {"error": "not_found"})

    return app, created_records


def test_from_asgi_get_post_recording_and_redaction() -> None:
    app = _make_asgi_app()
    recorded: list[NetworkRecord] = []
    assertions: list[AssertionResult] = []
    secret_token = "asgi-super-secret-token-123"

    with ReinwrightAPIClient.from_asgi(
        app,
        root_path="/v1",
        auth_headers=bearer_auth(secret_token),
        on_record=recorded.append,
        on_assertion=assertions.append,
    ) as api:
        health = api.get("/health").expect_status(200).expect_json_path("status", "ok")
        assert health.json()["root_path"] == "/v1"
        assert health.json()["has_auth"] is True

        echo = (
            api.post("/echo", params={"mode": "fast"}, json={"hello": "world"})
            .expect_status(201)
            .expect_json_path("received.hello", "world")
        )
        assert echo.json()["query"] == "mode=fast"

    assert len(recorded) == 2
    assert len(assertions) == 4
    assert all(a.passed for a in assertions)
    for rec in recorded:
        assert rec.request_headers.get("authorization") == "[REDACTED]"
        assert secret_token not in rec.model_dump_json()


def test_from_asgi_safe_inside_running_asyncio_event_loop() -> None:
    """SyncASGITransport must work synchronously even inside an active asyncio event loop."""
    app = _make_asgi_app()

    async def _run_inside_loop() -> None:
        assert asyncio.get_running_loop().is_running()
        with ReinwrightAPIClient.from_asgi(app) as api:
            resp = api.get("/health").expect_status(200)
            assert resp.json()["status"] == "ok"

            posted = api.post("/echo", json={"nested_loop": True}).expect_status(201)
            assert posted.json()["received"] == {"nested_loop": True}

    asyncio.run(_run_inside_loop())


def test_from_wsgi_get_post_recording_and_redaction() -> None:
    wsgi_app, _ = _make_wsgi_app()
    recorded: list[NetworkRecord] = []
    assertions: list[AssertionResult] = []
    secret_key = "wsgi-api-key-secret-456"

    with ReinwrightAPIClient.from_wsgi(
        wsgi_app,
        script_name="/api",
        auth_headers=api_key_auth(secret_key),
        on_record=recorded.append,
        on_assertion=assertions.append,
    ) as api:
        health = api.get("/health").expect_status(200).expect_json_path("script_name", "/api")
        assert health.json()["has_api_key"] is True

        created = (
            api.post("/items", json={"sku": "RW-100"})
            .expect_status(201)
            .expect_json_path("item.sku", "RW-100")
        )
        assert created.status_code == 201

    assert len(recorded) == 2
    assert len(assertions) == 4
    for rec in recorded:
        assert rec.request_headers.get("x-api-key") == "[REDACTED]"
        assert secret_key not in rec.model_dump_json()


def test_transport_helpers_direct_construction() -> None:
    app = _make_asgi_app()
    wsgi_app, _ = _make_wsgi_app()

    asgi_transport = SyncASGITransport(app)
    asgi_transport.close()
    with (
        pytest.raises(RuntimeError, match="closed"),
        ReinwrightAPIClient(base_url="http://testserver", transport=asgi_transport) as api,
    ):
        api.get("/health")

    wsgi_transport = build_wsgi_transport(wsgi_app, script_name="/svc")
    with ReinwrightAPIClient(base_url="http://testserver", transport=wsgi_transport) as api:
        resp = api.get("/health").expect_status(200)
        assert resp.json()["script_name"] == "/svc"


def test_run_auth_matrix_pass_and_prevents_stale_default_auth_leakage() -> None:
    app = _make_asgi_app(vulnerable_bola=False)
    stale_token = "tok-admin-secret-999"
    user_a_token = "tok-user-a-secret-111"
    user_b_proof = "custom-proof-user-b-secret-777"

    roles = {
        "anonymous": {},
        "user_a": bearer_auth(user_a_token),
        "user_b": {"X-Tenant-Proof": user_b_proof},
        "admin": bearer_auth(stale_token),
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
        ),
        AuthMatrixCase(
            name="get_order_2",
            method="GET",
            path="/orders/2",
            expected_statuses={
                "anonymous": {401},
                "user_a": {403},
                "user_b": {200},
                "admin": {200},
            },
        ),
    ]

    # Configure stale admin auth on the client directly to verify anonymous/other
    # roles do not inherit it, and that the client's original header is restored.
    with ReinwrightAPIClient.from_asgi(app, auth_headers=bearer_auth(stale_token)) as api:
        report = run_auth_matrix(api, roles=roles, cases=cases)

        assert report.passed is True
        assert report.total_checks == 8
        assert report.passed_checks == 8
        assert report.failed_checks == 0
        assert report.violations == []
        assert report.security_findings == []
        assert report.duration_ms >= 0.0

        dumped = report.model_dump_json()
        assert stale_token not in dumped
        assert user_a_token not in dumped
        assert user_b_proof not in dumped

        # Verify default auth header on the shared client was cleanly restored
        after = api.get("/orders/1").expect_status(200)
        assert after.json()["id"] == "1"


def test_run_auth_matrix_detects_bola_idor_violation_and_redacts_secrets() -> None:
    app = _make_asgi_app(vulnerable_bola=True)
    user_a_token = "tok-user-a-secret-111"
    user_b_proof = "custom-proof-user-b-secret-777"
    admin_token = "tok-admin-secret-999"

    roles = {
        "anonymous": {},
        "user_a": bearer_auth(user_a_token),
        "user_b": {"X-Tenant-Proof": user_b_proof},
        "admin": bearer_auth(admin_token),
    }
    cases = [
        AuthMatrixCase(
            name="order_1_isolation",
            method="GET",
            path="/orders/1",
            expected_statuses={
                "anonymous": {401},
                "user_a": {200},
                "user_b": {403, 404},
                "admin": {200},
            },
        ),
    ]

    created_clients: list[ReinwrightAPIClient] = []

    def client_factory(_role: str, role_headers: Any) -> ReinwrightAPIClient:
        client = ReinwrightAPIClient.from_asgi(app, auth_headers=dict(role_headers))
        created_clients.append(client)
        return client

    try:
        report = run_auth_matrix(client_factory, roles=roles, cases=cases)
    finally:
        for client in created_clients:
            client.close()

    assert report.passed is False
    assert report.total_checks == 4
    assert report.passed_checks == 3
    assert report.failed_checks == 1
    assert len(report.violations) == 1

    violation = report.violations[0]
    assert violation.role == "user_b"
    assert violation.actual_status == 200
    assert violation.expected_statuses == [403, 404]
    assert violation.passed is False
    assert violation.redacted_request_headers.get("x-tenant-proof") == "[REDACTED]"

    assert len(report.security_findings) == 1
    sec = report.security_findings[0]
    assert sec.rule_id == "bola-idor-access-violation"
    assert sec.category == "authz"
    assert sec.severity == SecuritySeverity.CRITICAL
    assert sec.location == "GET /orders/1"

    serialized = report.model_dump_json()
    assert user_a_token not in serialized
    assert user_b_proof not in serialized
    assert admin_token not in serialized


def test_run_auth_matrix_supports_zero_arg_factory() -> None:
    wsgi_app, _ = _make_wsgi_app()
    created: list[ReinwrightAPIClient] = []

    def zero_arg_factory() -> ReinwrightAPIClient:
        client = ReinwrightAPIClient.from_wsgi(wsgi_app)
        created.append(client)
        return client

    try:
        report = run_auth_matrix(
            zero_arg_factory,
            roles={
                "anon": {},
                "user": bearer_auth("user-wsgi-token"),
                "admin": bearer_auth("admin-wsgi-secret"),
            },
            cases=[
                AuthMatrixCase(
                    method="GET",
                    path="/admin/stats",
                    expected_statuses={"anon": {401}, "user": {403}, "admin": {200}},
                )
            ],
        )
    finally:
        for client in created:
            client.close()

    assert report.passed is True
    assert report.total_checks == 3
    assert "admin-wsgi-secret" not in report.model_dump_json()


def test_run_idempotency_probe_detects_buggy_race_condition() -> None:
    buggy_app, created_records = _make_wsgi_app(use_lock=False)

    with ReinwrightAPIClient.from_wsgi(buggy_app) as api:
        report = run_idempotency_probe(
            api,
            "POST",
            "/charges",
            concurrency=5,
            json_body={"amount": 5000},
            idempotency_key="idem-race-key-1",
            id_json_path="data.payment.id",
            state_check=lambda: len(created_records) == 1,
        )

    assert report.passed is False
    assert report.duplicate_ids_detected is True
    assert len(report.unique_ids) > 1
    assert report.state_check_passed is False
    assert report.idempotency_key == "idem-race-key-1"
    assert report.concurrency == 5
    assert report.duration_ms >= 0.0


def test_run_idempotency_probe_passes_with_locked_replay_and_conflict() -> None:
    replay_app, replay_records = _make_wsgi_app(use_lock=True, duplicate_mode="replay")
    with ReinwrightAPIClient.from_wsgi(replay_app) as api:
        replay_report = run_idempotency_probe(
            api,
            "POST",
            "/charges",
            concurrency=5,
            json_body={"amount": 5000},
            idempotency_key="idem-fixed-replay",
            id_json_path="data.payment.id",
            state_check=lambda: len(replay_records) == 1,
            allowed_statuses={200, 201},
        )

    assert replay_report.passed is True
    assert replay_report.duplicate_ids_detected is False
    assert replay_report.unique_ids == ["chg-1"]
    assert replay_report.success_count == 5
    assert replay_report.conflict_or_error_count == 0
    assert replay_report.state_check_passed is True

    conflict_app, conflict_records = _make_wsgi_app(use_lock=True, duplicate_mode="conflict")
    with ReinwrightAPIClient.from_wsgi(conflict_app) as api:
        conflict_report = run_idempotency_probe(
            api,
            "POST",
            "/charges",
            concurrency=5,
            json_body={"amount": 5000},
            idempotency_key="idem-fixed-conflict",
            id_json_path="data.payment.id",
            state_check=lambda: len(conflict_records) == 1,
            allowed_statuses={201, 409},
        )

    assert conflict_report.passed is True
    assert conflict_report.duplicate_ids_detected is False
    assert conflict_report.unique_ids == ["chg-1"]
    assert conflict_report.success_count == 1
    assert conflict_report.conflict_or_error_count == 4
    assert conflict_report.state_check_passed is True


def test_run_idempotency_probe_concurrent_asgi_and_5xx_failure() -> None:
    app = _make_asgi_app()

    with ReinwrightAPIClient.from_asgi(app) as api:
        asgi_report = run_idempotency_probe(
            api,
            "POST",
            "/asgi-payments",
            concurrency=6,
            idempotency_key="idem-asgi-1",
            id_json_path="data.payment.id",
            allowed_statuses={200, 201},
        )
        assert asgi_report.passed is True
        assert asgi_report.unique_ids == ["asgi-pay-1"]
        assert asgi_report.duplicate_ids_detected is False

        boom_report = run_idempotency_probe(
            api,
            "POST",
            "/boom",
            concurrency=3,
            idempotency_key="idem-boom-1",
        )
        assert boom_report.passed is False
        assert boom_report.statuses == [500, 500, 500]
        assert "5xx" in boom_report.message


def test_extract_id_by_path_edge_cases() -> None:
    assert extract_id_by_path({"id": 42}, "id") == "42"
    assert extract_id_by_path({"data": {"payment": {"id": "p_1"}}}, "data.payment.id") == "p_1"
    assert extract_id_by_path({"items": [{"id": "first"}]}, "items[0].id") == "first"
    assert extract_id_by_path({"data": {"id": None}}, "data.id") is None
    assert extract_id_by_path({"data": {"nested": {"a": 1}}}, "data.nested") is None
    assert extract_id_by_path(None, "id") is None
