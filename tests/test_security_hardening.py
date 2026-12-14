"""Offline regression tests for security hardening and code-review fixes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from reinwright.api.client import ReinwrightAPIClient, api_key_auth
from reinwright.api.explorer import AIAPIExplorer
from reinwright.audits.security import (
    audit_mixed_content,
    audit_security_headers,
    run_security_audit,
)
from reinwright.contracts.cdc import ContractVerifier
from reinwright.contracts.openapi import OpenAPIValidator
from reinwright.core.agent import AIDriver
from reinwright.core.driver import PlaywrightDriver
from reinwright.core.providers.mock import MockProvider
from reinwright.core.providers.ollama import OllamaProvider
from reinwright.exceptions import (
    AccessibilityViolationError,
    ContractSchemaError,
    SecurityViolationError,
)
from reinwright.harness.assertions import AssertionHarness
from reinwright.perf.journey_bridge import records_to_load_targets
from reinwright.perf.load_runner import LoadRunner
from reinwright.perf.web_vitals import WEB_VITALS_JS
from reinwright.reporter.summary import save_evidence
from reinwright.types import (
    A11yImpact,
    A11yReport,
    A11yViolation,
    ActionOutcome,
    ActionType,
    AgentAction,
    AgentConfig,
    CDCContract,
    CDCInteraction,
    LoadProfile,
    LoadTarget,
    LoadTestConfig,
    MockRouteConfig,
    NetworkRecord,
    PageSnapshot,
    ProviderConfig,
    ProviderName,
    SecurityFinding,
    SecurityReport,
    SecuritySeverity,
    StepRecord,
    TestEvidence,
    TestStatus,
)


class _DummyDriver:
    def __init__(self) -> None:
        self.executed: list[AgentAction] = []

    def goto(self, url: str) -> None:
        return None

    def current_url(self) -> str:
        return "https://app.example.test/form"

    def snapshot(self, *, annotate: bool = True) -> PageSnapshot:
        return PageSnapshot(url="https://app.example.test/form", title="Form")

    def execute_action(self, action: AgentAction, marks: Any) -> ActionOutcome:
        self.executed.append(action)
        return ActionOutcome(success=True, url_after="https://app.example.test/form")

    def page_text(self) -> str:
        return "Form"

    def element_exists(self, selector: str) -> bool:
        return False

    def element_text(self, selector: str) -> str | None:
        return None

    def cookies(self) -> list[dict[str, Any]]:
        return []

    def local_storage(self) -> dict[str, str]:
        return {}

    def screenshot_png(self) -> bytes:
        return b""

    def on_network(self, callback: Any) -> None:
        return None

    def on_console_error(self, callback: Any) -> None:
        return None

    def on_page_error(self, callback: Any) -> None:
        return None

    def close(self) -> None:
        return None


def test_ai_api_explorer_blocks_traversal_and_https_downgrade() -> None:
    dispatched: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        dispatched.append(str(request.url))
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    with ReinwrightAPIClient(base_url="https://api.example.test", transport=transport) as client:
        for evil_path in (
            "/api/public/../admin/delete",
            "/api/public/%2e%2e/admin/delete",
            "/api/public\\..\\admin",
            "http://api.example.test/api/public/items",
        ):
            provider = MockProvider(
                extractions=[{"method": "GET", "path": evil_path, "done": False}]
            )
            report = AIAPIExplorer(client, provider).explore(
                "Probe public endpoints",
                allowed_methods=["GET"],
                allowed_paths=["/api/public/*"],
                max_requests=3,
            )
            assert report.requests_sent == 0
            assert report.stopped_reason.startswith(("disallowed_path:", "disallowed_scheme:"))
    assert dispatched == []


def test_ai_driver_blocks_unauthorized_upload_and_unsafe_navigate(tmp_path: Path) -> None:
    secret_file = tmp_path / "outside.txt"
    secret_file.write_text("top-secret", encoding="utf-8")
    allowed_dir = tmp_path / "uploads"
    allowed_dir.mkdir()
    ok_file = allowed_dir / "avatar.png"
    ok_file.write_bytes(b"png")

    driver = _DummyDriver()
    provider = MockProvider(
        actions=[
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(secret_file)]),
            AgentAction(action=ActionType.NAVIGATE, url="file:///etc/passwd"),
            AgentAction(action=ActionType.NAVIGATE, url="javascript:alert(1)"),
            AgentAction(action=ActionType.DONE, reason="done"),
        ]
    )
    ai = AIDriver(driver, provider, config=AgentConfig(max_steps=5, step_delay_ms=0))
    res = ai.achieve("Test guardrails")
    assert res.completed is True
    assert driver.executed == []
    assert all(not step.outcome.success for step in res.steps[:3])

    # Allowed upload dir permits files inside it and blocks files outside it.
    driver2 = _DummyDriver()
    provider2 = MockProvider(
        actions=[
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(secret_file)]),
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(ok_file)]),
            AgentAction(action=ActionType.DONE, reason="done"),
        ]
    )
    ai2 = AIDriver(
        driver2,
        provider2,
        config=AgentConfig(max_steps=5, step_delay_ms=0, allowed_upload_dirs=[str(allowed_dir)]),
    )
    res2 = ai2.achieve("Upload allowed file")
    assert res2.completed is True
    assert len(driver2.executed) == 1
    assert driver2.executed[0].action == ActionType.UPLOAD_FILE


def test_reinwright_api_client_redacts_custom_auth_headers() -> None:
    transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True}))
    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        auth_headers=api_key_auth("super-secret-value", header="X-Custom-Tenant-Key"),
        transport=transport,
    ) as client:
        resp = client.get("/items", headers={"X-Session-Token": "tok-12345"})
        assert resp.record.request_headers["x-custom-tenant-key"] == "[REDACTED]"
        assert resp.record.request_headers["x-session-token"] == "[REDACTED]"


def test_cdc_verifier_rejects_ssrf_absolute_path() -> None:
    bad_contract = CDCContract(
        consumer="web",
        provider="api",
        interactions=[
            CDCInteraction(
                method="GET",
                path="https://attacker.example/exfil",
                response_status=200,
            )
        ],
    )
    transport = httpx.MockTransport(lambda req: httpx.Response(200, json={}))
    verifier = ContractVerifier(transport=transport)
    with pytest.raises(ContractSchemaError, match="relative path"):
        verifier.verify(bad_contract, base_url="https://api.example.test")


def test_openapi_hyphenated_param_and_invalid_pattern_do_not_crash() -> None:
    spec = {
        "openapi": "3.1.0",
        "info": {"title": "Test", "version": "1.0.0"},
        "paths": {
            "/items/{item-id}": {
                "get": {
                    "parameters": [
                        {
                            "name": "item-id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "integer"},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "code": {"type": "string", "pattern": "[unclosed"}
                                        },
                                    }
                                }
                            },
                        }
                    },
                }
            }
        },
    }
    validator = OpenAPIValidator(spec, strict_paths=True)
    violations = validator.validate_interaction(
        method="GET",
        url_or_path="/items/not-int",
        status=200,
        response_body={"code": "abc"},
    )
    kinds = {v.kind for v in violations}
    assert "openapi_type_mismatch" in kinds
    assert "openapi_invalid_pattern" in kinds


def test_load_runner_does_not_close_shared_transport_and_bridge_strips_redacted() -> None:
    class _CountingTransport(httpx.BaseTransport):
        def __init__(self) -> None:
            self.closed = 0
            self.calls = 0

        def handle_request(self, request: httpx.Request) -> httpx.Response:
            assert self.closed == 0, "Shared transport was closed while still in use!"
            self.calls += 1
            return httpx.Response(200, json={"ok": True})

        def close(self) -> None:
            self.closed += 1

    transport = _CountingTransport()
    runner = LoadRunner(transport=transport)
    target = LoadTarget(method="GET", url="https://api.example.test/health")
    cfg = LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=4, iterations=12)

    r1 = runner.run(target, cfg)
    r2 = runner.run(target, cfg)
    assert r1.success_count == 12
    assert r2.success_count == 12
    assert transport.closed == 0

    targets = records_to_load_targets(
        [
            NetworkRecord(
                method="GET",
                url="https://api.example.test/orders",
                status=200,
                request_headers={"authorization": "[REDACTED]", "accept": "application/json"},
            )
        ]
    )
    assert "authorization" not in targets[0].headers
    assert targets[0].headers["accept"] == "application/json"


def test_web_vitals_js_uses_buffered_performance_observer() -> None:
    assert "PerformanceObserver" in WEB_VITALS_JS
    assert "buffered: true" in WEB_VITALS_JS


def test_provider_config_hides_api_key_in_repr() -> None:
    cfg = ProviderConfig(provider=ProviderName.OPENAI, api_key="sk-live-very-secret-key")
    assert "sk-live-very-secret-key" not in repr(cfg)


def test_ollama_provider_normalizes_schemeless_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_HOST", "127.0.0.1:11434")
    provider = OllamaProvider(ProviderConfig(provider=ProviderName.OLLAMA))
    assert provider._base_url == "http://127.0.0.1:11434"
    provider.close()


def test_playwright_driver_redacts_headers_and_deduplicates_mock_route() -> None:
    class _FakeReq:
        url = "https://app.example.test/api/me"
        method = "GET"
        resource_type = "fetch"
        headers = {
            "Authorization": "Bearer topsecret",
            "Cookie": "sid=abc",
            "Accept": "application/json",
        }
        post_data = None

    class _FakeRoute:
        def __init__(self, req: Any) -> None:
            self.request = req

        def fulfill(self, **kwargs: Any) -> None:
            return None

    class _FakeResp:
        def __init__(self, req: Any) -> None:
            self.request = req
            self.url = req.url
            self.status = 200
            self.headers = {"set-cookie": "sid=xyz", "content-type": "application/json"}

        def text(self) -> str:
            return '{"ok":true}'

    class _FakePage:
        def __init__(self) -> None:
            self.routes: list[tuple[Any, Any]] = []
            self.listeners: dict[str, list[Any]] = {}

        def on(self, event: str, handler: Any) -> None:
            self.listeners.setdefault(event, []).append(handler)

        def route(self, pattern: Any, handler: Any) -> None:
            self.routes.append((pattern, handler))

    page = _FakePage()
    driver = PlaywrightDriver(page, include_screenshots=False)
    records: list[NetworkRecord] = []
    driver.attach_observer(on_network=records.append)

    driver.mock_route(
        MockRouteConfig(
            url_pattern="**/api/me",
            status=200,
            headers={"Set-Cookie": "sid=mocked-secret"},
            json_body={"user": "alice"},
        )
    )
    req = _FakeReq()
    _, handler = page.routes[0]
    handler(_FakeRoute(req))
    # Simulate Playwright also firing page.on("response") for the mocked request.
    for cb in page.listeners["response"]:
        cb(_FakeResp(req))

    assert len(records) == 1
    assert records[0].source == "mock"
    assert records[0].request_headers["authorization"] == "[REDACTED]"
    assert records[0].request_headers["cookie"] == "[REDACTED]"
    assert records[0].response_headers["set-cookie"] == "[REDACTED]"


def test_harness_raises_typed_a11y_and_security_errors_with_invariants_enabled() -> None:
    h_a11y = AssertionHarness(test_name="test_a11y_typed")
    h_a11y.invariants(no_a11y_violations=True)
    h_a11y._a11y_reports.append(
        A11yReport(
            url="https://app.example.test",
            passed=False,
            violations=[
                A11yViolation(
                    rule_id="img-alt",
                    wcag="2.1-A",
                    impact=A11yImpact.CRITICAL,
                    selector="img.hero",
                    message="Missing alt",
                )
            ],
        )
    )
    with pytest.raises(AccessibilityViolationError):
        h_a11y.verify()

    h_sec = AssertionHarness(test_name="test_sec_typed")
    h_sec.invariants(no_secret_leaks=True)
    h_sec._security_reports.append(
        SecurityReport(
            url="https://app.example.test",
            passed=False,
            findings=[
                SecurityFinding(
                    rule_id="secret-openai-key",
                    category="secret_leak",
                    severity=SecuritySeverity.CRITICAL,
                    location="localStorage:key",
                    message="Leaked key",
                    redacted_evidence="sk-p***1234",
                )
            ],
        )
    )
    with pytest.raises(SecurityViolationError):
        h_sec.verify()


def test_save_evidence_defensively_redacts_secrets_on_disk(tmp_path: Path) -> None:
    ev = TestEvidence(
        test_name="test_disk_redaction",
        status=TestStatus.PASSED,
        steps=[
            StepRecord(
                step_index=1,
                goal="Enter password and sign in",
                url_before="https://app.example.test/login",
                url_after="https://app.example.test/login",
                action=AgentAction(action=ActionType.TYPE, mark_id=1, text="SuperSecretPass123!"),
                outcome=ActionOutcome(success=True, target_description="input field"),
            )
        ],
        network=[
            NetworkRecord(
                method="GET",
                url="https://app.example.test/api",
                status=200,
                request_headers={"Authorization": "Bearer raw-secret-token"},
                response_headers={"Set-Cookie": "session=raw-cookie-val"},
            )
        ],
    )
    out = save_evidence(ev, tmp_path / "evidence.json")
    raw = out.read_text(encoding="utf-8")
    assert "SuperSecretPass123!" not in raw
    assert "raw-secret-token" not in raw
    assert "raw-cookie-val" not in raw


def test_security_audits_ws_mixed_content_weak_headers_and_url_secret_redaction() -> None:
    findings = audit_mixed_content(
        "https://app.example.test",
        [NetworkRecord(method="GET", url="ws://app.example.test/stream?token=mysecretvalue12345")],
    )
    assert len(findings) == 1
    assert "mysecretvalue12345" not in findings[0].location

    checked, hdr_findings = audit_security_headers(
        {
            "strict-transport-security": "max-age=0",
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "ALLOWALL",
            "referrer-policy": "strict-origin",
        },
        url="https://user:superpass@app.example.test/?access_token=secret_token_99999",
    )
    assert checked["strict-transport-security"] is False
    assert checked["x-frame-options"] is False
    assert len(hdr_findings) == 2
    for f in hdr_findings:
        assert "superpass" not in f.location
        assert "secret_token_99999" not in f.location

    rep = run_security_audit(
        url="https://user:superpass@app.example.test/home?token=secret_token_99999",
        network_records=[],
        check_https=True,
    )
    assert "superpass" not in rep.url
    assert "secret_token_99999" not in rep.url
