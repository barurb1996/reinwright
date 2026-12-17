"""Reinwright v1.8.0 P0/P1/P2 regression tests: Unified Redaction, API Two-Phase Verification,
MCP SSRF DNS/Redirect Guard, Mobile XML XXE Guard, and OpenAI Provider Parity."""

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
from reinwright.redaction import (
    mask_secret_match,
    redact_body,
    redact_headers,
    redact_inline_secrets,
    redact_url,
)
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


def test_unified_redaction_module_helpers() -> None:
    """Smoke-test canonical helpers in Foundation module `reinwright.redaction`."""
    assert redact_url("https://alice:pw@example.com/p?api_key=AKIAIOSFODNN7EXAMPLE&page=2") == (
        "https://[REDACTED]:[REDACTED]@example.com/p?api_key=[REDACTED]&page=2"
    )
    assert redact_headers({"Authorization": "Bearer abc123", "X-Ok": "1"}) == {
        "Authorization": "[REDACTED]",
        "X-Ok": "1",
    }
    body = redact_body({"total_tokens": 500, "access_token": "secret-val", "ok": True})
    assert body == {"total_tokens": 500, "access_token": "[REDACTED]", "ok": True}
    text = redact_inline_secrets("key=sk-ant-api03-11223344556677889900aabb total_tokens=500")
    assert "sk-ant-" not in text
    assert "total_tokens=500" in text
    assert "AKIAIOSFODNN7EXAMPLE" not in mask_secret_match("AKIAIOSFODNN7EXAMPLE")


# ---------------------------------------------------------------------------
# P1: MCP SSRF DNS Rebinding & Playwright Route/Redirect Guard
# ---------------------------------------------------------------------------


def test_p1_mcp_ssrf_blocks_dns_rebinding_and_wildcard_metadata_domains(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket

    from reinwright.harness.mcp_server import _validate_http_url

    # 1. Wildcard metadata DNS hostnames blocked even offline
    for host in (
        "http://169.254.169.254.nip.io/latest/meta-data/",
        "https://169-254-169-254.sslip.io/latest/meta-data/",
        "http://100.100.100.200.nip.io/",
    ):
        with pytest.raises(ValueError, match="SSRF|Blocked"):
            _validate_http_url(host)

    # 2. Arbitrary domain resolving via DNS to link-local/metadata IP is blocked
    def fake_getaddrinfo(
        host: str, port: Any, *args: Any, **kwargs: Any
    ) -> list[tuple[Any, ...]]:
        if host == "rebind.attacker.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", int(port)))]
        if host == "ipv6-rebind.attacker.test":
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd00:ec2::254", int(port), 0, 0))]
        if host == "safe.public.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", int(port)))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    with pytest.raises(ValueError, match="Blocked DNS resolution.*169\\.254\\.169\\.254"):
        _validate_http_url("http://rebind.attacker.test/meta")

    with pytest.raises(ValueError, match="Blocked DNS resolution.*fd00:ec2::254"):
        _validate_http_url("http://ipv6-rebind.attacker.test/meta")

    # Localhost and safe public IPs remain allowed
    assert _validate_http_url("http://localhost:3000/app") == "http://localhost:3000/app"
    assert _validate_http_url("http://127.0.0.1:8080/health") == "http://127.0.0.1:8080/health"
    assert _validate_http_url("http://[::1]:8080/health") == "http://[::1]:8080/health"
    assert _validate_http_url("https://safe.public.test/home") == "https://safe.public.test/home"


def test_p1_mcp_ssrf_playwright_route_guard_blocks_redirects_and_subrequests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket

    from reinwright.harness.mcp_server import _install_ssrf_route_guard

    registered: list[tuple[str, Any]] = []

    class _FakePage:
        def route(self, pattern: str, handler: Any) -> None:
            registered.append((pattern, handler))

    class _FakeDriver:
        def __init__(self) -> None:
            self.page = _FakePage()

    class _FakeRoute:
        def __init__(self, url: str) -> None:
            self.request = type("_Req", (), {"url": url})()
            self.aborted: str | None = None
            self.continued = False

        def abort(self, error_code: str = "failed") -> None:
            self.aborted = error_code

        def continue_(self) -> None:
            self.continued = True

    def fake_getaddrinfo(
        host: str, port: Any, *args: Any, **kwargs: Any
    ) -> list[tuple[Any, ...]]:
        if host == "evil-redirect.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", int(port)))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    driver = _FakeDriver()
    blocked_log = _install_ssrf_route_guard(driver)
    assert len(registered) == 1
    assert registered[0][0] == "**/*"
    guard = registered[0][1]

    # 1. Redirect / subrequest to AWS metadata IP is aborted
    r_meta = _FakeRoute("http://169.254.169.254/latest/meta-data/iam/")
    guard(r_meta)
    assert r_meta.aborted == "blockedbyclient"
    assert not r_meta.continued

    # 2. Redirect to DNS-rebinding domain is aborted
    r_rebind = _FakeRoute("http://evil-redirect.test/secret")
    guard(r_rebind)
    assert r_rebind.aborted == "blockedbyclient"
    assert not r_rebind.continued

    # 3. Non-HTTP file:// subrequest is aborted
    r_file = _FakeRoute("file:///etc/passwd")
    guard(r_file)
    assert r_file.aborted == "blockedbyclient"
    assert not r_file.continued

    # 4. Safe public URL and localhost are allowed through
    r_ok = _FakeRoute("https://safe.example.test/api/data")
    guard(r_ok)
    assert r_ok.continued is True
    assert r_ok.aborted is None

    r_local = _FakeRoute("http://127.0.0.1:8000/app.js")
    guard(r_local)
    assert r_local.continued is True
    assert r_local.aborted is None
    assert len(blocked_log) == 3


# ---------------------------------------------------------------------------
# P1: Mobile XML XXE / Billion Laughs / Oversized Payload Guard
# ---------------------------------------------------------------------------


def test_p1_mobile_xml_guard_rejects_xxe_billion_laughs_and_oversized() -> None:
    from reinwright.audits.mobile_a11y import MobileA11yAuditor
    from reinwright.core.mobile.grounding import (
        extract_page_text_from_xml,
        parse_mobile_xml,
    )
    from reinwright.xml_safe import safe_parse_xml

    xxe_payload = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        '<hierarchy><node text="&xxe;" bounds="[0,0][100,100]" clickable="true"/></hierarchy>'
    )
    billion_laughs_payload = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE lolz ['
        '<!ENTITY lol "lol">'
        '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
        ']>'
        '<hierarchy><node text="&lol2;" bounds="[0,0][100,100]"/></hierarchy>'
    )
    orphan_entity_payload = '<!ENTITY secret "x"><hierarchy/>'
    oversized_payload = "<hierarchy>" + ("a" * (10 * 1024 * 1024 + 64)) + "</hierarchy>"

    auditor = MobileA11yAuditor()

    for bad_xml in (xxe_payload, billion_laughs_payload, orphan_entity_payload):
        with pytest.raises(ValueError, match="DOCTYPE|ENTITY|forbidden"):
            safe_parse_xml(bad_xml)
        with pytest.raises(ValueError, match="DOCTYPE|ENTITY|forbidden"):
            parse_mobile_xml(bad_xml)
        with pytest.raises(ValueError, match="DOCTYPE|ENTITY|forbidden"):
            extract_page_text_from_xml(bad_xml)
        with pytest.raises(ValueError, match="DOCTYPE|ENTITY|forbidden"):
            auditor.audit_xml(bad_xml)

    # Oversized payload (>10 MiB) rejected before ET.fromstring
    with pytest.raises(ValueError, match="exceeds limit"):
        safe_parse_xml(oversized_payload)
    with pytest.raises(ValueError, match="exceeds limit"):
        parse_mobile_xml(oversized_payload)
    with pytest.raises(ValueError, match="exceeds limit"):
        auditor.audit_xml(oversized_payload)

    # Valid Android XML still parses cleanly
    valid_xml = (
        '<hierarchy rotation="0">'
        '<node class="android.widget.Button" text="Pay Now" content-desc="Pay Now" '
        'clickable="true" enabled="true" displayed="true" bounds="[10,10][200,100]"/>'
        "</hierarchy>"
    )
    marks = parse_mobile_xml(valid_xml)
    assert len(marks) == 1
    assert marks[0].text == "Pay Now"
    a11y_rep = auditor.audit_xml(valid_xml)
    assert a11y_rep.passed is True


# ---------------------------------------------------------------------------
# P2: OpenAI Structured Outputs (`json_schema` + fallback) & `cached_tokens`
# ---------------------------------------------------------------------------


def test_p2_openai_json_schema_structured_outputs_and_fallback_to_json_object() -> None:
    from reinwright.core.providers.openai import OpenAIProvider
    from reinwright.types import ActionType, PageSnapshot, ProviderConfig, ProviderName

    captured_payloads: list[dict[str, Any]] = []

    def handler_strict(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_payloads.append(body)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps({"action": "done", "reason": "Finished"}),
                        }
                    }
                ],
                "usage": {
                    "prompt_tokens": 1000,
                    "completion_tokens": 200,
                    "total_tokens": 1200,
                    "prompt_tokens_details": {"cached_tokens": 600},
                },
            },
        )

    cfg = ProviderConfig(provider=ProviderName.OPENAI, model="gpt-4o-mini", api_key="sk-test-123")
    snap = PageSnapshot(url="https://example.test", title="Example")

    with OpenAIProvider(cfg, transport=httpx.MockTransport(handler_strict)) as provider:
        action = provider.decide_action(goal="Finish task", snapshot=snap, history=[])
        assert action.action == ActionType.DONE
        assert len(captured_payloads) == 1
        rf = captured_payloads[0]["response_format"]
        assert rf["type"] == "json_schema"
        assert rf["json_schema"]["strict"] is True
        assert rf["json_schema"]["schema"]["additionalProperties"] is False

        # Verify cached_tokens parsed and factored into discounted USD cost
        usage = provider.last_token_usage
        assert usage is not None
        assert usage.cache_read_tokens == 600
        assert usage.prompt_tokens == 400
        assert usage.completion_tokens == 200
        assert usage.total_tokens == 1200
        # gpt-4o-mini: $0.15/1M in, 50% cached ($0.075/1M), $0.60/1M out
        expected_cost = (400 * 0.15 + 600 * 0.15 * 0.50 + 200 * 0.60) / 1_000_000.0
        assert usage.cost_usd == pytest.approx(expected_cost)
        uncached_cost = (1000 * 0.15 + 200 * 0.60) / 1_000_000.0
        assert usage.cost_usd < uncached_cost

    # Test safe fallback to {"type": "json_object"} when endpoint returns HTTP 400 on json_schema
    fallback_payloads: list[dict[str, Any]] = []

    def handler_fallback(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        fallback_payloads.append(body)
        if body.get("response_format", {}).get("type") == "json_schema":
            return httpx.Response(400, json={"error": {"message": "json_schema not supported"}})
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps({"price": 19.99})}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
            },
        )

    extract_schema = {
        "type": "object",
        "properties": {"price": {"type": "number"}},
        "required": ["price"],
    }
    with OpenAIProvider(
        cfg,
        transport=httpx.MockTransport(handler_fallback),
        max_retries=0,
    ) as provider:
        result = provider.extract(
            prompt="Extract price",
            json_schema=extract_schema,
            snapshot=snap,
            include_screenshot=False,
        )
        assert result == {"price": 19.99}
        assert len(fallback_payloads) == 2
        assert fallback_payloads[0]["response_format"]["type"] == "json_schema"
        assert fallback_payloads[1]["response_format"] == {"type": "json_object"}


