"""100% offline unit tests for OpenAPIValidator, Fuzzer, and CDC ContractVerifier hardening."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx

from reinwright.contracts import (
    ContractRecorder,
    ContractVerifier,
    OpenAPIValidator,
    generate_fuzz_cases,
    run_openapi_fuzz,
)
from reinwright.types import (
    CDCContract,
    CDCInteraction,
    NetworkRecord,
    SecuritySeverity,
)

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
