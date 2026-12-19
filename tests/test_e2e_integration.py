"""100% Offline Cross-Pillar End-to-End Integration Test for Reinwright v1.0.0.

Exercises all 6 pillars + Zero-Trust AssertionHarness + Reporting v2 in a single
cohesive offline flow using `httpx.MockTransport`, `FakeBrowserDriver`, and
`MockProvider` (zero real LLM keys, zero network calls):

1. API Seed (`ReinwrightAPIClient` + Bearer auth redaction + Pydantic schema)
2. UI Driving (`AIDriver` + `ReplayCacheStore` RECORD -> REPLAY 0 LLM calls +
   `mock_network` + `expect_visual_match`)
3. Contract Validation (OpenAPI 3.0.3 + CDC `record_contract` + `ContractVerifier`
   + WebSocket `expect_ws_message`)
4. Performance & SLA (`collect_web_vitals` + `records_to_load_targets` +
   `run_load_test` + `SLAGate` + `compare_perf_baselines`)
5. Audits (`audit_a11y` + `audit_security` including secret redaction guardrails)
6. Deterministic `AssertionHarness.verify()` + `build_evidence()` ->
   `HTMLReportSink` (v2 tabs, inline SVG, zero CDN, XSS safe), `JUnitXMLSink`,
   `SARIFSink` (SARIF 2.1.0), and `save_worker_evidence` + `merge_evidences`.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from pydantic import BaseModel, Field

from reinwright import (
    A11yImpact,
    AgentAction,
    AgentConfig,
    AIDriver,
    AssertionHarness,
    CacheMode,
    ContractVerifier,
    HTMLReportSink,
    JUnitXMLSink,
    LoadProfile,
    LoadTestConfig,
    MockProvider,
    MockRouteConfig,
    NetworkRecord,
    ReinwrightAPIClient,
    ReplayCacheStore,
    SARIFSink,
    SecurityViolationError,
    SLABudget,
    SLAGate,
    TestEvidence,
    TestStatus,
    TokenUsage,
    WebSocketMessageRecord,
    compare_perf_baselines,
    merge_evidences,
)
from reinwright.api import bearer_auth
from reinwright.perf import records_to_load_targets
from reinwright.reporter.merge import save_worker_evidence
from tests.conftest import FakeBrowserDriver, make_png_bytes

_SECURITY_HEADERS = {
    "strict-transport-security": "max-age=63072000; includeSubDomains",
    "content-security-policy": "default-src 'self'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "content-type": "application/json",
}

_OPENAPI_SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Orders E2E API", "version": "1.0.0"},
    "paths": {
        "/api/orders": {
            "post": {
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["item", "qty"],
                                "properties": {
                                    "item": {"type": "string"},
                                    "qty": {"type": "integer", "minimum": 1},
                                },
                            }
                        }
                    },
                },
                "responses": {
                    "201": {
                        "description": "Created",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["order_id", "status", "total_cents"],
                                    "properties": {
                                        "order_id": {"type": "string"},
                                        "status": {"type": "string"},
                                        "total_cents": {"type": "integer", "minimum": 1},
                                    },
                                }
                            }
                        },
                    }
                },
            }
        },
        "/api/orders/{order_id}": {
            "get": {
                "responses": {
                    "200": {
                        "description": "Order",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["order_id", "status", "total_cents"],
                                    "properties": {
                                        "order_id": {"type": "string"},
                                        "status": {"type": "string"},
                                        "total_cents": {"type": "integer", "minimum": 1},
                                    },
                                }
                            }
                        },
                    }
                }
            }
        },
    },
}


class _OrderCreated(BaseModel):
    order_id: str
    status: str
    total_cents: int = Field(gt=0)


class _CartSummary(BaseModel):
    item_count: int = Field(ge=1)
    total_cents: int = Field(gt=0)


class _E2ECapableDriver(FakeBrowserDriver):
    """Offline driver supporting route mocking, WebSocket callbacks, and JS evaluation."""

    def __init__(self, *, eval_router: Callable[[str], Any], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._ws_callbacks: list[Callable[[WebSocketMessageRecord], None]] = []
        self.mocked_routes: list[MockRouteConfig] = []
        self._eval_router = eval_router
        self.page = SimpleNamespace(url=self._url, evaluate=self._evaluate)

    def _evaluate(self, script: str) -> Any:
        return self._eval_router(script)

    def attach_observer(
        self,
        *,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
        on_ws_message: Callable[[WebSocketMessageRecord], None] | None = None,
    ) -> None:
        super().attach_observer(
            on_network=on_network,
            on_console_error=on_console_error,
            on_page_error=on_page_error,
        )
        if on_ws_message is not None:
            self._ws_callbacks.append(on_ws_message)

    def emit_ws_message(self, message: WebSocketMessageRecord) -> None:
        for cb in self._ws_callbacks:
            cb(message)

    def mock_route(self, config: MockRouteConfig) -> None:
        self.mocked_routes.append(config)

    def clear_routes(self) -> None:
        self.mocked_routes.clear()


def _build_api_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/api/orders":
            return httpx.Response(
                201,
                headers=_SECURITY_HEADERS,
                json={"order_id": "ord_101", "status": "confirmed", "total_cents": 4999},
            )
        if request.method == "GET" and request.url.path == "/api/orders/ord_101":
            return httpx.Response(
                200,
                headers=_SECURITY_HEADERS,
                json={"order_id": "ord_101", "status": "confirmed", "total_cents": 4999},
            )
        return httpx.Response(404, headers=_SECURITY_HEADERS, json={"error": "not_found"})

    return httpx.MockTransport(handler)


def test_full_cross_pillar_e2e_offline(tmp_path: Path) -> None:
    """Exercise all 6 Reinwright v1.0.0 pillars + Reporting v2 completely offline."""
    bearer_secret = "rw-bearer-secret-token-e2e-9999"
    leaked_api_key = "sk-proj-E2ELEAKEDSECRET1234567890"
    xss_probe = "<script>alert('xss-e2e')</script>"
    base_url = "https://shop.example.test"

    def _eval_js(script: str) -> Any:
        if "largest-contentful-paint" in script:
            return {
                "url": f"{base_url}/checkout",
                "lcp_ms": 1150.0,
                "cls": 0.02,
                "inp_ms": 45.0,
                "fcp_ms": 620.0,
                "ttfb_ms": 95.0,
                "dom_nodes": 210,
                "js_heap_mb": 14.2,
                "transfer_kb": 180.5,
            }
        if "axe.run(" in script:
            return {
                "url": f"{base_url}/checkout",
                "violations": [],
                "passes": [{"id": "document-title", "nodes": []}],
            }
        if "img-alt" in script:
            return {"url": f"{base_url}/checkout", "findings": []}
        return {}

    def _on_ui_action(drv: FakeBrowserDriver, action: AgentAction, step_num: int) -> None:
        if action.action == "click" and action.mark_id == 3:
            drv.set_state(
                url=f"{base_url}/checkout",
                title="Checkout Confirmed",
                page_text="Order ord_101 confirmed. Total: $49.99",
                local_storage={"cart_state": "confirmed"},
            )

    baseline_png = make_png_bytes(160, 100, color=(236, 244, 250))
    driver = _E2ECapableDriver(
        eval_router=_eval_js,
        url=f"{base_url}/cart",
        title="Cart",
        page_text="Pro Keyboard in cart",
        cookies=[
            {"name": "sid", "value": "ok", "secure": True, "httpOnly": True, "sameSite": "Lax"}
        ],
        screenshot_png=baseline_png,
        on_action=_on_ui_action,
    )

    harness = AssertionHarness(driver, test_name=f"e2e_all_pillars_{xss_probe}")
    harness.invariants(
        no_console_errors=True,
        no_page_errors=True,
        no_5xx=True,
        no_4xx=True,
        allowed_domains=["shop.example.test"],
        max_llm_cost_usd=0.10,
        max_llm_tokens=5000,
        max_lcp_ms=2500.0,
        max_cls=0.10,
        max_ttfb_ms=500.0,
        no_a11y_violations=True,
        a11y_min_impact=A11yImpact.SERIOUS,
        require_security_headers=True,
        no_secret_leaks=True,
        https_only=True,
        secure_cookies=True,
    )

    # ------------------------------------------------------------------
    # 1. API Seed via ReinwrightAPIClient + MockTransport + Bearer Redaction
    # ------------------------------------------------------------------
    api_transport = _build_api_transport()
    with ReinwrightAPIClient(
        base_url=base_url,
        auth_headers=bearer_auth(bearer_secret),
        transport=api_transport,
        on_record=harness.record_network,
        on_assertion=harness.record_assertion_result,
    ) as api:
        seed_resp = api.post("/api/orders", json={"item": "keyboard", "qty": 1})
        seed_resp.expect_status(201).expect_schema(_OrderCreated).expect_json_path(
            "status", "confirmed"
        )
        fetch_resp = api.get("/api/orders/ord_101")
        fetch_resp.expect_status(200).expect_json_path("total_cents", 4999)

    assert len(harness.network_records) == 2
    for rec in harness.network_records:
        lowered_headers = {k.lower(): v for k, v in rec.request_headers.items()}
        assert lowered_headers.get("authorization") == "[REDACTED]"
        assert bearer_secret not in json.dumps(rec.model_dump(mode="json"))

    # ------------------------------------------------------------------
    # 2. UI Driving + Replay Cache (RECORD -> REPLAY 0 LLM calls) + Mock + Visual
    # ------------------------------------------------------------------
    harness.mock_network("**/recommendations", method="GET", status=200, json_body={"items": []})
    assert len(driver.mocked_routes) == 1

    cache_dir = tmp_path / "replay-cache"
    cache_store = ReplayCacheStore(cache_dir)
    record_provider = MockProvider(
        actions=[
            AgentAction(action="click", mark_id=3, reason="Proceed to checkout"),
            AgentAction(action="done", reason="Checkout page reached"),
        ],
        extractions=[{"item_count": 1, "total_cents": 4999}],
        token_usages=[
            TokenUsage(
                prompt_tokens=150,
                completion_tokens=40,
                total_tokens=190,
                cost_usd=0.0012,
                model="gpt-4o-mini",
                provider="mock",
            ),
            TokenUsage(
                prompt_tokens=120,
                completion_tokens=20,
                total_tokens=140,
                cost_usd=0.0008,
                model="gpt-4o-mini",
                provider="mock",
            ),
            TokenUsage(
                prompt_tokens=90,
                completion_tokens=25,
                total_tokens=115,
                cost_usd=0.0005,
                model="gpt-4o-mini",
                provider="mock",
            ),
        ],
    )
    ai_record = AIDriver(
        driver,
        record_provider,
        config=AgentConfig(cache_mode=CacheMode.RECORD, cache_dir=str(cache_dir)),
        hooks=[harness],
        cache_store=cache_store,
        test_name="checkout_e2e",
    )
    record_goal = ai_record.achieve("Complete checkout")
    assert record_goal.completed is True
    assert len(record_provider.action_calls) == 2

    summary = ai_record.read("Read cart summary", _CartSummary)
    assert summary.item_count == 1
    assert summary.total_cents == 4999

    # Baseline visual capture + deterministic replay with ZERO LLM action calls
    baseline_dir = tmp_path / "baselines"
    diff_update = harness.expect_visual_match(
        "checkout_screen",
        baseline_dir=baseline_dir,
        update_baseline=True,
    )
    assert diff_update.passed is True and diff_update.baseline_updated is True

    # Reset driver back to /cart for CacheMode.REPLAY verification
    driver.set_state(url=f"{base_url}/cart", title="Cart", page_text="Pro Keyboard in cart")
    replay_provider = MockProvider(actions=[])
    ai_replay = AIDriver(
        driver,
        replay_provider,
        config=AgentConfig(cache_mode=CacheMode.REPLAY, cache_dir=str(cache_dir)),
        hooks=[harness],
        cache_store=cache_store,
        test_name="checkout_e2e",
    )
    replay_goal = ai_replay.achieve("Complete checkout")
    assert replay_goal.completed is True
    assert replay_goal.cache_hits == 2
    assert len(replay_provider.action_calls) == 0  # 0 LLM calls on replay!

    diff_check = harness.expect_visual_match(
        "checkout_screen",
        baseline_dir=baseline_dir,
        update_baseline=False,
    )
    assert diff_check.passed is True

    # ------------------------------------------------------------------
    # 3. Contracts: OpenAPI 3.0.3 + CDC Record & Verify + WebSocket
    # ------------------------------------------------------------------
    harness.expect_openapi_conformance(_OPENAPI_SPEC)
    harness.expect_ws_message(
        r"/ws/orders",
        schema=_OrderCreated,
        direction="received",
        min_messages=1,
    )
    driver.emit_ws_message(
        WebSocketMessageRecord(
            url="wss://shop.example.test/ws/orders",
            direction="received",
            payload={"order_id": "ord_101", "status": "confirmed", "total_cents": 4999},
        )
    )

    cdc_path = tmp_path / "cdc" / "web-orders.json"
    cdc = harness.record_contract(
        consumer="web-ui",
        provider="orders-api",
        output_path=cdc_path,
        url_filter=r"/api/orders",
    )
    assert len(cdc.interactions) == 2
    assert bearer_secret not in cdc_path.read_text(encoding="utf-8")

    cdc_violations = ContractVerifier(transport=_build_api_transport()).verify(
        cdc_path,
        base_url=base_url,
    )
    assert cdc_violations == []

    # ------------------------------------------------------------------
    # 4. Performance: Web Vitals + Journey Bridge + LoadRunner + SLA Gate
    # ------------------------------------------------------------------
    vitals = harness.collect_web_vitals()
    assert vitals.lcp_ms == 1150.0
    assert vitals.cls == 0.02

    targets = records_to_load_targets(harness.network_records)
    assert len(targets) == 2

    sla_budget = SLABudget(max_p95_ms=500.0, max_error_rate=0.0, min_rps=1.0)
    load_res = harness.run_load_test(
        targets,
        LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=2, iterations=6),
        sla=sla_budget,
        name="orders_journey_load",
        transport=_build_api_transport(),
    )
    gated = SLAGate().evaluate(load_res, sla_budget)
    assert gated.sla_passed is True
    assert gated.total_requests == 6

    perf_diff = compare_perf_baselines(load_res, gated)
    assert perf_diff.regressed is False

    # ------------------------------------------------------------------
    # 5. Audits: A11y + Security + Secret Leak Redaction Proof
    # ------------------------------------------------------------------
    a11y_rep = harness.audit_a11y(min_impact=A11yImpact.SERIOUS)
    assert a11y_rep.passed is True

    sec_rep = harness.audit_security(check_https=True)
    assert sec_rep.passed is True

    # Deterministic human checks
    assert harness.expect_url("/checkout").passed
    assert harness.expect_text("Order ord_101 confirmed").passed
    assert harness.expect_local_storage("cart_state", value="confirmed").passed

    # Full Zero-Trust verify passes
    report = harness.verify()
    assert report.passed is True
    e2e_evidence = harness.build_evidence()
    assert e2e_evidence.status == TestStatus.PASSED
    assert e2e_evidence.token_usage is not None
    assert e2e_evidence.token_usage.total_tokens == 445

    # Separate security leak check: raw secret MUST be masked in redacted_evidence
    # and MUST NEVER leak into VerificationReport, Evidence JSON, HTML, or SARIF.
    leak_driver = _E2ECapableDriver(
        eval_router=_eval_js,
        url="https://shop.example.test/debug",
        cookies=[
            {"name": "sid", "value": "ok", "secure": True, "httpOnly": True, "sameSite": "Lax"}
        ],
        local_storage={"leaked_key": leaked_api_key},
    )
    leak_harness = AssertionHarness(leak_driver, test_name="e2e_secret_redaction_guard")
    leak_harness.record_network(
        NetworkRecord(
            method="GET",
            url="https://shop.example.test/debug",
            status=200,
            response_headers=_SECURITY_HEADERS,
        )
    )
    leak_sec_report = leak_harness.audit_security(check_https=True)
    assert leak_sec_report.passed is False
    assert any(f.rule_id == "secret-openai-key" for f in leak_sec_report.findings)
    for finding in leak_sec_report.findings:
        assert leaked_api_key not in finding.redacted_evidence
        assert leaked_api_key not in finding.message

    with pytest.raises(SecurityViolationError):
        leak_harness.verify()
    leak_evidence = leak_harness.build_evidence()

    # ------------------------------------------------------------------
    # 6. Reporting v2: xdist Merge + HTML5 v2 + JUnit XML + SARIF 2.1.0
    # ------------------------------------------------------------------
    report_dir = tmp_path / "report-out"
    save_worker_evidence([e2e_evidence], report_dir, "gw0")
    save_worker_evidence([leak_evidence], report_dir, "gw1")
    merged: list[TestEvidence] = merge_evidences(report_dir)
    assert len(merged) == 2

    html_path = HTMLReportSink(title="Reinwright E2E v2").write(merged, report_dir / "report.html")
    html_text = html_path.read_text(encoding="utf-8")
    for expected_tab in (
        "UI Timeline",
        "API &amp; Waterfall",
        "Contracts",
        "Performance",
        "A11y &amp; Security",
        "Visual Diff",
        "LLM Cost",
    ):
        assert expected_tab in html_text
    assert "<svg" in html_text
    assert "CACHE HIT" in html_text
    assert not re.search(r'<script[^>]+src=["\']https?://', html_text, re.IGNORECASE)
    assert not re.search(r'<link[^>]+href=["\']https?://', html_text, re.IGNORECASE)
    assert xss_probe not in html_text
    assert bearer_secret not in html_text
    assert leaked_api_key not in html_text

    junit_path = JUnitXMLSink().write(merged, report_dir / "junit.xml")
    junit_xml = junit_path.read_text(encoding="utf-8")
    junit_root = ET.fromstring(junit_xml)
    assert junit_root.tag == "testsuites"
    suite = junit_root.find("testsuite")
    assert suite is not None
    assert suite.attrib["tests"] == "2"
    assert suite.attrib["failures"] == "1"
    assert leaked_api_key not in junit_xml
    assert bearer_secret not in junit_xml

    sarif_path = SARIFSink().write(merged, report_dir / "results.sarif")
    sarif_text = sarif_path.read_text(encoding="utf-8")
    sarif_doc = json.loads(sarif_text)
    assert sarif_doc["version"] == "2.1.0"
    assert any(r["ruleId"] == "security/secret-openai-key" for r in sarif_doc["runs"][0]["results"])
    assert leaked_api_key not in sarif_text
    assert bearer_secret not in sarif_text
