"""100% offline tests for `reinwright.api` using `httpx.MockTransport` and `MockProvider`."""

from __future__ import annotations

import ast
import base64
import json
from pathlib import Path

import httpx
import pytest
from pydantic import BaseModel

import reinwright
from reinwright.api import (
    AIAPIExplorer,
    APIResponse,
    ReinwrightAPIClient,
    api_key_auth,
    basic_auth,
    bearer_auth,
    redact_headers,
)
from reinwright.core.providers import MockProvider
from reinwright.protocols import APIClientProtocol
from reinwright.types import AssertionResult, NetworkRecord


class UserDTO(BaseModel):
    id: int
    name: str


class OrderListDTO(BaseModel):
    items: list[UserDTO]


def test_public_exports_and_protocols() -> None:
    assert reinwright.ReinwrightAPIClient is ReinwrightAPIClient
    assert reinwright.APIResponse is APIResponse
    assert reinwright.AIAPIExplorer is AIAPIExplorer

    transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True}))
    with ReinwrightAPIClient(base_url="https://api.example.com", transport=transport) as client:
        assert isinstance(client, APIClientProtocol)


def test_zero_trust_and_acyclicity_in_api_package() -> None:
    for forbidden in ("assert_that", "verify", "ai_assert"):
        assert not hasattr(AIAPIExplorer, forbidden)

    api_dir = Path(__file__).resolve().parents[1] / "src" / "reinwright" / "api"
    forbidden_roots = {"core", "contracts", "perf", "audits", "reporter", "harness"}
    for py_file in api_dir.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    parts = alias.name.split(".")
                    if parts[0] == "reinwright" and len(parts) > 1:
                        assert parts[1] not in forbidden_roots, (
                            f"{py_file.name} imports {alias.name}"
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                parts = node.module.split(".")
                if parts[0] == "reinwright" and len(parts) > 1:
                    assert parts[1] not in forbidden_roots, f"{py_file.name} imports {node.module}"


def test_auth_helpers_and_secret_header_redaction() -> None:
    assert bearer_auth("tok-123") == {"Authorization": "Bearer tok-123"}

    basic = basic_auth("alice", "s3cr3t!")
    assert basic["Authorization"].startswith("Basic ")
    decoded = base64.b64decode(basic["Authorization"].split(" ", 1)[1]).decode("utf-8")
    assert decoded == "alice:s3cr3t!"

    assert api_key_auth("k-999") == {"X-API-Key": "k-999"}
    assert api_key_auth("k-999", header="X-Service-Key") == {"X-Service-Key": "k-999"}

    raw_headers = {
        "Authorization": "Bearer super-secret",
        "x-api-key": "raw-api-key",
        "Cookie": "session=abc",
        "set-cookie": "session=xyz; HttpOnly",
        "PROXY-AUTHORIZATION": "Basic xyz",
        "Content-Type": "application/json",
        "X-Trace-Id": "trace-42",
    }
    redacted = redact_headers(raw_headers)
    assert redacted["Authorization"] == "[REDACTED]"
    assert redacted["x-api-key"] == "[REDACTED]"
    assert redacted["Cookie"] == "[REDACTED]"
    assert redacted["set-cookie"] == "[REDACTED]"
    assert redacted["PROXY-AUTHORIZATION"] == "[REDACTED]"
    assert redacted["Content-Type"] == "application/json"
    assert redacted["X-Trace-Id"] == "trace-42"
    # Ensure input mapping was not mutated
    assert raw_headers["Authorization"] == "Bearer super-secret"


def test_client_methods_redaction_and_callbacks() -> None:
    captured_requests: list[tuple[str, str, dict[str, str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append((request.method, str(request.url), dict(request.headers)))
        if request.method in {"HEAD", "OPTIONS"}:
            return httpx.Response(200, headers={"Allow": "GET, POST"})
        if request.url.path == "/users":
            return httpx.Response(
                200,
                json={"items": [{"id": 1, "name": "Ada"}]},
                headers={
                    "X-Request-Id": "req-100",
                    "Set-Cookie": "sid=secret-cookie; HttpOnly",
                },
            )
        if request.url.path == "/users/1" and request.method in {"PUT", "PATCH"}:
            return httpx.Response(200, json={"id": 1, "name": "Updated"})
        if request.url.path == "/users/1" and request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(201, json={"created": True})

    records: list[NetworkRecord] = []
    assertions: list[AssertionResult] = []

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        headers={"X-Client": "reinwright-test"},
        auth_headers=bearer_auth("top-secret-token"),
        transport=httpx.MockTransport(handler),
        on_record=records.append,
        on_assertion=assertions.append,
    ) as client:
        resp = client.get("/users", headers=api_key_auth("secret-key"))
        (
            resp.expect_status(200)
            .expect_schema(OrderListDTO)
            .expect_json_path("items[0].name", "Ada")
            .expect_header("x-request-id", "req-100")
            .expect_latency_under(5000.0)
        )

        client.post("/items", json={"sku": "A1"}).expect_status(range(200, 300))
        client.put("/users/1", json={"name": "Updated"}).expect_status(200)
        client.patch("/users/1", json={"name": "Updated"}).expect_status([200, 204])
        client.delete("/users/1").expect_status(204)
        client.head("/users").expect_status(200)
        client.options("/users").expect_header("Allow", contains="POST")

    assert [m for m, _, _ in captured_requests] == [
        "GET",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "HEAD",
        "OPTIONS",
    ]
    # Actual wire request still received the secret auth headers
    assert captured_requests[0][2]["authorization"] == "Bearer top-secret-token"
    assert captured_requests[0][2]["x-api-key"] == "secret-key"

    # Stored NetworkRecords must NEVER contain raw secrets
    assert len(records) == 7
    assert records == client.records
    first_rec = records[0]
    assert first_rec.source == "api"
    assert first_rec.request_headers["authorization"] == "[REDACTED]"
    assert first_rec.request_headers["x-api-key"] == "[REDACTED]"
    assert first_rec.response_headers["set-cookie"] == "[REDACTED]"
    assert first_rec.request_headers["x-client"] == "reinwright-test"
    assert "top-secret-token" not in first_rec.model_dump_json()
    assert "secret-key" not in first_rec.model_dump_json()
    assert "secret-cookie" not in first_rec.model_dump_json()

    # Assertions were forwarded to on_assertion
    assert len(assertions) == 11
    assert all(a.passed for a in assertions)


def test_client_transport_error_records_failed_network_record() -> None:
    def failing_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    records: list[NetworkRecord] = []
    with (
        ReinwrightAPIClient(
            base_url="https://down.example.test",
            auth_headers=bearer_auth("never-leak-me"),
            transport=httpx.MockTransport(failing_handler),
            on_record=records.append,
        ) as client,
        pytest.raises(httpx.ConnectError),
    ):
        client.get("/health")

    assert len(records) == 1
    rec = records[0]
    assert rec.failed is True
    assert rec.status is None
    assert rec.source == "api"
    assert "connection refused" in (rec.failure_text or "")
    assert rec.request_headers["authorization"] == "[REDACTED]"
    assert "never-leak-me" not in rec.model_dump_json()


def test_graphql_client_and_assertions() -> None:
    seen_payloads: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen_payloads.append(body)
        if body.get("operationName") == "BrokenOp":
            return httpx.Response(
                200,
                json={"data": None, "errors": [{"message": "Permission denied"}]},
            )
        return httpx.Response(
            200,
            json={"data": {"user": {"id": "u1", "roles": ["admin", "qa"]}}},
        )

    assertions: list[AssertionResult] = []
    with ReinwrightAPIClient(
        base_url="https://gql.example.test",
        transport=httpx.MockTransport(handler),
        on_assertion=assertions.append,
    ) as client:
        ok_resp = client.graphql(
            "/graphql",
            "query GetUser($id: ID!) { user(id: $id) { id roles } }",
            variables={"id": "u1"},
        )
        (
            ok_resp.expect_status(200)
            .expect_no_graphql_errors()
            .expect_json_path("data.user.roles[1]", "qa")
        )
        assert ok_resp.record.graphql_operation == "GetUser"

        anon_mut = client.graphql("/graphql", "mutation { ping }")
        assert anon_mut.record.graphql_operation == "mutation"

        err_resp = client.graphql(
            "/graphql",
            "query BrokenOp { secret }",
            operation_name="BrokenOp",
        )
        assert err_resp.record.graphql_operation == "BrokenOp"
        with pytest.raises(AssertionError, match="GraphQL response contained errors"):
            err_resp.expect_no_graphql_errors()

    assert seen_payloads[0]["variables"] == {"id": "u1"}
    assert assertions[-1].passed is False


def test_api_response_assertion_edge_cases() -> None:
    assertions: list[AssertionResult] = []
    payload = {
        "meta": {"nullable": None, "count": 0},
        "items": [{"id": 10}, {"id": 20}],
    }
    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json=payload,
            headers={"Content-Type": "application/json", "X-Env": "staging"},
        )
    )

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=transport,
        on_assertion=assertions.append,
    ) as client:
        resp = client.get("/data")

        # Presence of None value vs missing path
        resp.expect_json_path("meta.nullable")
        resp.expect_json_path("meta.nullable", None)
        resp.expect_json_path("meta.count", 0)
        resp.expect_json_path("$.items[-1].id", 20)
        resp.expect_json_path("meta.nonexistent", exists=False)
        resp.expect_json_path("items[99]", exists=False)

        with pytest.raises(AssertionError, match="to be absent"):
            resp.expect_json_path("meta.nullable", exists=False)

        with pytest.raises(AssertionError, match="to be absent"):
            resp.expect_json_path("meta.count", exists=False)

        with pytest.raises(AssertionError, match="missing"):
            resp.expect_json_path("meta.missing_key")

        with pytest.raises(AssertionError, match="got 10"):
            resp.expect_json_path("items[0].id", 99)

        with pytest.raises(AssertionError, match="Expected HTTP status"):
            resp.expect_status(201)

        with pytest.raises(AssertionError, match="failed Pydantic schema"):
            resp.expect_schema(OrderListDTO)

        with pytest.raises(AssertionError, match="missing"):
            resp.expect_header("X-Missing")

        with pytest.raises(AssertionError, match="=="):
            resp.expect_header("X-Env", "production")

        with pytest.raises(AssertionError, match="contain"):
            resp.expect_header("X-Env", contains="prod")

        resp.duration_ms = 250.0
        with pytest.raises(AssertionError, match="exceeded budget"):
            resp.expect_latency_under(100.0)

    assert any(not a.passed for a in assertions)


def test_ai_api_explorer_happy_path() -> None:
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == "/users":
            return httpx.Response(200, json=[{"id": 1, "name": "Ada"}])
        if request.url.path == "/users/1":
            return httpx.Response(200, json={"id": 1, "name": "Ada", "role": "admin"})
        return httpx.Response(404, json={"error": "not found"})

    provider = MockProvider(
        extractions=[
            {"method": "GET", "path": "/users", "query": {"limit": 5}, "done": False},
            {"method": "GET", "path": "/users/1", "done": False},
            {"done": True, "reason": "Found user role details"},
        ]
    )

    with ReinwrightAPIClient(
        base_url="https://api.example.test", transport=httpx.MockTransport(handler)
    ) as client:
        explorer = AIAPIExplorer(client, provider)
        report = explorer.explore(
            "Discover user roles",
            allowed_methods=("GET",),
            allowed_paths=("/users",),
            max_requests=5,
            seed_context="Start from /users",
        )

    assert calls == [("GET", "/users"), ("GET", "/users/1")]
    assert report.goal == "Discover user roles"
    assert report.requests_sent == 2
    assert report.endpoints_probed == ["GET /users", "GET /users/1"]
    assert report.stopped_reason == "Found user role details"
    assert len(report.records) == 2
    assert "Seed Context: Start from /users" in provider.extract_calls[0]["snapshot"].text_excerpt
    assert "GET /users -> 200" in provider.extract_calls[1]["snapshot"].text_excerpt


def test_ai_api_explorer_enforces_guardrails_before_http_calls() -> None:
    dispatched: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        dispatched.append(f"{request.method} {request.url.path}")
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)

    # 1. Disallowed HTTP method
    with ReinwrightAPIClient(base_url="https://api.example.test", transport=transport) as client:
        provider = MockProvider(
            extractions=[{"method": "DELETE", "path": "/users/1", "done": False}]
        )
        report = AIAPIExplorer(client, provider).explore(
            "Check users",
            allowed_methods=("GET",),
            allowed_paths=("/users",),
        )
    assert dispatched == []
    assert report.requests_sent == 0
    assert report.stopped_reason == "disallowed_method:DELETE"

    # 2. Disallowed path (including boundary check: /users-admin != /users)
    with ReinwrightAPIClient(base_url="https://api.example.test", transport=transport) as client:
        provider = MockProvider(
            extractions=[{"method": "GET", "path": "/users-admin", "done": False}]
        )
        report = AIAPIExplorer(client, provider).explore(
            "Check users",
            allowed_methods=("GET",),
            allowed_paths=("/users",),
        )
    assert dispatched == []
    assert report.requests_sent == 0
    assert report.stopped_reason == "disallowed_path:/users-admin"

    # 3. Disallowed external host
    with ReinwrightAPIClient(base_url="https://api.example.test", transport=transport) as client:
        provider = MockProvider(
            extractions=[{"method": "GET", "path": "https://evil.example/users", "done": False}]
        )
        report = AIAPIExplorer(client, provider).explore(
            "Check users",
            allowed_methods=("GET",),
            allowed_paths=("/users",),
        )
    assert dispatched == []
    assert report.requests_sent == 0
    assert report.stopped_reason == "disallowed_host:evil.example"

    # 4. max_requests enforcement
    with ReinwrightAPIClient(base_url="https://api.example.test", transport=transport) as client:
        provider = MockProvider(
            extractions=[
                {"method": "GET", "path": "/v1/a", "done": False},
                {"method": "GET", "path": "/v1/b", "done": False},
                {"method": "GET", "path": "/v1/c", "done": False},
            ]
        )
        report = AIAPIExplorer(client, provider).explore(
            "Bounded scan",
            allowed_methods=("GET",),
            allowed_paths=("/v1/*",),
            max_requests=2,
        )
    assert len(dispatched) == 2
    assert report.requests_sent == 2
    assert report.stopped_reason == "max_requests_reached"


def test_ai_api_explorer_rejects_external_host_when_base_url_empty() -> None:
    dispatched: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        dispatched.append(f"{request.method} {request.url}")
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    with ReinwrightAPIClient(base_url="", transport=transport) as client:
        provider = MockProvider(
            extractions=[{"method": "GET", "path": "https://evil.example/users", "done": False}]
        )
        report = AIAPIExplorer(client, provider).explore(
            "Check users",
            allowed_methods=("GET",),
            allowed_paths=["/users"],
        )

    assert dispatched == []
    assert report.requests_sent == 0
    assert report.stopped_reason == "disallowed_host:evil.example"

    # Scheme-relative URLs and non-matching relative paths are also blocked when base_url=""
    with ReinwrightAPIClient(base_url="", transport=transport) as client:
        provider = MockProvider(
            extractions=[{"method": "GET", "path": "//evil.example/users", "done": False}]
        )
        scheme_rel_report = AIAPIExplorer(client, provider).explore(
            "Check users",
            allowed_methods=("GET",),
            allowed_paths=["/users"],
        )

    assert dispatched == []
    assert scheme_rel_report.requests_sent == 0
    assert scheme_rel_report.stopped_reason == "disallowed_host:evil.example"

    with ReinwrightAPIClient(base_url="", transport=transport) as client:
        provider = MockProvider(extractions=[{"method": "GET", "path": "/admin", "done": False}])
        rel_report = AIAPIExplorer(client, provider).explore(
            "Check users",
            allowed_methods=("GET",),
            allowed_paths=["/users"],
        )

    assert dispatched == []
    assert rel_report.requests_sent == 0
    assert rel_report.stopped_reason == "disallowed_path:/admin"


def test_api_response_non_json_and_explorer_transport_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/flaky":
            raise httpx.ConnectError("temporary outage", request=request)
        return httpx.Response(
            200, text="<html>plain text</html>", headers={"Content-Type": "text/html"}
        )

    transport = httpx.MockTransport(handler)
    with ReinwrightAPIClient(base_url="https://api.example.test", transport=transport) as client:
        html_resp = client.get("/page")
        with pytest.raises(AssertionError, match="not valid JSON"):
            html_resp.expect_json_path("data.id")
        with pytest.raises(AssertionError, match="not valid JSON"):
            html_resp.expect_no_graphql_errors()

        provider = MockProvider(
            extractions=[
                {"method": "GET", "path": "/flaky", "done": False},
                {"method": "GET", "path": "/page", "done": False},
                {"done": True, "reason": "Finished after fallback"},
            ]
        )
        report = AIAPIExplorer(client, provider).explore(
            "Probe resiliently",
            allowed_methods=("GET",),
            allowed_paths=("/flaky", "/page"),
            max_requests=5,
        )

    assert report.requests_sent == 2
    assert report.stopped_reason == "Finished after fallback"
    assert len(report.records) == 2
    assert report.records[0].failed is True
    assert report.records[1].status == 200
