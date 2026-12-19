"""Regression tests for API two-phase secret leak detection and OpenAPI redaction."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import BaseModel, Field

from reinwright.api.client import ReinwrightAPIClient, bearer_auth
from reinwright.exceptions import InvariantViolationError, SecurityViolationError
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.mcp_server import inspect_evidence
from reinwright.reporter.html_report import generate_html_report
from reinwright.reporter.junit import generate_junit_report
from reinwright.reporter.sarif import generate_sarif_report
from reinwright.reporter.summary import format_terminal_summary, save_evidence


class _TokenResponse(BaseModel):
    access_token: str = Field(min_length=20)
    secret_pin: int
    user: str


def test_p0_api_client_no_secret_leaks_detects_json_body_and_query_param_leaks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P0 regression: ReinwrightAPIClient must NOT silence no_secret_leaks=True,
    while NEVER leaking raw secrets to evidence.json, HTML5, JUnit, SARIF, terminal, or MCP.
    """
    leaked_password = "SuperSecretPassword99!"
    leaked_aws_key = "AKIAIOSFODNN7EXAMPLE"
    leaked_query_key = "AKIA9999888877776666"
    auth_token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop123456"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "user": "ada",
                "password": leaked_password,
                "api_key": leaked_aws_key,
            },
        )

    harness = AssertionHarness(test_name="test_p0_secret_leak_regression")
    harness.invariants(no_secret_leaks=True, no_5xx=True)

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        auth_headers=bearer_auth(auth_token),
        transport=httpx.MockTransport(handler),
        on_record=harness.record_network,
    ) as client:
        resp = client.get("/v1/profile", params={"api_key": leaked_query_key, "page": "1"})
        assert resp.status_code == 200
        # Public record in client.records is still redacted
        rec = client.records[0]
        assert leaked_aws_key not in rec.model_dump_json()
        assert leaked_password not in rec.model_dump_json()
        assert leaked_query_key not in rec.model_dump_json()
        assert auth_token not in rec.model_dump_json()

    # Phase 1: in-memory verification MUST detect both JSON body secrets and query param secret
    with pytest.raises(InvariantViolationError) as exc_info:
        harness.verify()

    err_text = str(exc_info.value)
    assert "no_secret_leaks" in err_text
    assert "secret-aws-key" in err_text
    assert "secret-hardcoded-password" in err_text
    for raw_secret in (leaked_password, leaked_aws_key, leaked_query_key, auth_token):
        assert raw_secret not in err_text

    # Also verify explicit audit_security() catches the leaks and triggers SecurityViolationError
    sec_report = harness.audit_security(check_headers=False, check_cookies=False, check_secrets=True)
    assert not sec_report.passed
    rule_ids = {f.rule_id for f in sec_report.findings}
    assert {"secret-aws-key", "secret-hardcoded-password", "secret-query-param"} <= rule_ids
    with pytest.raises(SecurityViolationError):
        harness.verify()

    # Phase 2: persistence & all export formats MUST contain ZERO raw secrets
    evidence = harness.build_evidence()
    assert evidence.verification is not None
    assert not evidence.verification.passed
    inv_rules = [v.rule for v in evidence.verification.invariant_violations]
    assert "no_secret_leaks" in inv_rules

    ev_path = tmp_path / "evidence.json"
    html_path = tmp_path / "report.html"
    junit_path = tmp_path / "junit.xml"
    sarif_path = tmp_path / "results.sarif"

    save_evidence(evidence, ev_path)
    generate_html_report(evidence, html_path)
    generate_junit_report(evidence, junit_path)
    generate_sarif_report(evidence, sarif_path)
    terminal_summary = format_terminal_summary(evidence)

    monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
    mcp_resp = inspect_evidence(str(ev_path))
    mcp_text = json.dumps(mcp_resp)

    artifacts: dict[str, str] = {
        "evidence.model_dump_json": evidence.model_dump_json(),
        "evidence.json": ev_path.read_text(encoding="utf-8"),
        "report.html": html_path.read_text(encoding="utf-8"),
        "junit.xml": junit_path.read_text(encoding="utf-8"),
        "results.sarif": sarif_path.read_text(encoding="utf-8"),
        "terminal_summary": terminal_summary,
        "mcp_inspect_evidence": mcp_text,
    }
    for artifact_name, content in artifacts.items():
        for raw_secret in (leaked_password, leaked_aws_key, leaked_query_key, auth_token):
            assert raw_secret not in content, (
                f"Raw secret {raw_secret!r} leaked into {artifact_name}"
            )


def test_p0_api_client_schema_and_openapi_validation_no_false_failure(tmp_path: Path) -> None:
    """P0 regression: expect_network(response_schema=...) and OpenAPIValidator must validate
    against unredacted in-memory payloads (no false failure from 10-char '[REDACTED]'),
    while persisted artifacts still redact every sensitive value.
    """
    real_token = "tok_live_1234567890abcdef1234567890"
    real_pin = 987654
    auth_token = "bearer_client_secret_token_value_123456"

    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Auth API", "version": "1.0.0"},
        "paths": {
            "/auth/token": {
                "post": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["access_token", "secret_pin", "user"],
                                        "properties": {
                                            "access_token": {"type": "string", "minLength": 20},
                                            "secret_pin": {"type": "integer"},
                                            "user": {"type": "string"},
                                        },
                                    }
                                }
                            },
                        }
                    }
                }
            }
        },
    }

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"access_token": real_token, "secret_pin": real_pin, "user": "ada"},
        )

    harness = AssertionHarness(test_name="test_p0_schema_and_openapi_pass")
    harness.invariants(no_5xx=True, no_secret_leaks=True)
    harness.expect_network("/auth/token", method="POST", status=200, response_schema=_TokenResponse)
    harness.expect_openapi_conformance(spec)

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        auth_headers=bearer_auth(auth_token),
        transport=httpx.MockTransport(handler),
        on_record=harness.record_network,
    ) as client:
        resp = client.post("/auth/token", json={"username": "ada", "password": "LoginPass123!"})
        assert resp.status_code == 200
        assert resp.body["access_token"] == real_token

    # Must pass BOTH expect_network(response_schema) and OpenAPIValidator without false failure!
    report = harness.verify()
    assert report.passed is True
    assert report.contract_violations == []
    assert all(r.passed for r in report.network_results)

    # Persisted evidence must redact access_token, secret_pin, password, and Authorization header
    evidence = harness.build_evidence()
    ev_path = tmp_path / "evidence.json"
    save_evidence(evidence, ev_path)
    saved = ev_path.read_text(encoding="utf-8")
    for raw_secret in (real_token, str(real_pin), "LoginPass123!", auth_token):
        assert raw_secret not in saved


def test_p0_openapi_violation_on_sensitive_field_never_leaks_secret() -> None:
    """When OpenAPI validation fails on a sensitive field, ContractViolation redacts actual."""
    bad_secret = "not-an-int-secret-AKIAIOSFODNN7EXAMPLE"
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Auth API", "version": "1.0.0"},
        "paths": {
            "/auth/pin": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"secret_pin": {"type": "integer"}},
                                    }
                                }
                            },
                        }
                    }
                }
            }
        },
    }

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"secret_pin": bad_secret})

    harness = AssertionHarness(test_name="test_p0_openapi_redacts_failure")
    harness.expect_openapi_conformance(spec)

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
        on_record=harness.record_network,
    ) as client:
        client.get("/auth/pin")

    report = harness.evaluate()
    assert not report.passed
    assert len(report.contract_violations) >= 1
    dumped = report.model_dump_json()
    assert bad_secret not in dumped
    assert "AKIAIOSFODNN7EXAMPLE" not in dumped

