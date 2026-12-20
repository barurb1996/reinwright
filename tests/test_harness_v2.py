"""100% offline tests for Wave 2 `reinwright.harness` v2 integration."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from reinwright.exceptions import (
    AccessibilityViolationError,
    ContractViolationError,
    InvariantViolationError,
    NetworkContractError,
    ReinwrightError,
    SecurityViolationError,
    SLABudgetError,
    VisualRegressionError,
)
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.cli import main as cli_main
from reinwright.harness.evaluator import ZeroTrustEvaluator
from reinwright.harness.plugin import _EVIDENCES_KEY, pytest_configure, pytest_sessionfinish
from reinwright.types import (
    A11yImpact,
    ActionOutcome,
    ActionType,
    AgentAction,
    InvariantConfig,
    LoadProfile,
    LoadTestConfig,
    LoadTestResult,
    MaskRegion,
    MockRouteConfig,
    NetworkRecord,
    SLABudget,
    StepRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
    WebSocketMessageRecord,
)
from tests.conftest import FakeBrowserDriver, make_png_bytes

pytest_plugins = ["pytester"]


class _FullCapableDriver(FakeBrowserDriver):
    """Fake driver implementing mock_route, clear_routes, on_ws_message, and page.evaluate."""

    def __init__(self, *, eval_router: Callable[[str], Any] | None = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._ws_callbacks: list[Callable[[WebSocketMessageRecord], None]] = []
        self.mocked_routes: list[MockRouteConfig] = []
        self.routes_cleared = 0
        self.attach_calls = 0
        self._eval_router = eval_router
        self.page = SimpleNamespace(url=self._url, evaluate=self._evaluate)

    def _evaluate(self, script: str) -> Any:
        if self._eval_router is not None:
            return self._eval_router(script)
        return {}

    def attach_observer(
        self,
        *,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
        on_ws_message: Callable[[WebSocketMessageRecord], None] | None = None,
    ) -> None:
        self.attach_calls += 1
        super().attach_observer(
            on_network=on_network,
            on_console_error=on_console_error,
            on_page_error=on_page_error,
        )
        if on_ws_message is not None:
            self._ws_callbacks.append(on_ws_message)

    def emit_ws_message(self, msg: WebSocketMessageRecord) -> None:
        for cb in self._ws_callbacks:
            cb(msg)

    def mock_route(self, config: MockRouteConfig) -> None:
        self.mocked_routes.append(config)

    def clear_routes(self) -> None:
        self.routes_cleared += 1
        self.mocked_routes.clear()


class _KwargsObserverDriver(FakeBrowserDriver):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.received_kwargs: dict[str, Any] = {}

    def attach_observer(self, **kwargs: Any) -> None:
        self.received_kwargs = dict(kwargs)
        super().attach_observer(
            on_network=kwargs.get("on_network"),
            on_console_error=kwargs.get("on_console_error"),
            on_page_error=kwargs.get("on_page_error"),
        )


# ---------------------------------------------------------------------------
# Driver attachment & idempotency
# ---------------------------------------------------------------------------


def test_attach_driver_inspects_signature_and_is_idempotent() -> None:
    # Legacy 3-kwarg FakeBrowserDriver must attach cleanly without on_ws_message
    legacy = FakeBrowserDriver()
    h_legacy = AssertionHarness(legacy, test_name="legacy_attach")
    h_legacy.attach_driver(legacy)  # idempotent second call
    legacy.emit_console_error("err-1")
    assert h_legacy.console_errors == ["err-1"]

    # WS-aware driver receives on_ws_message and is attached only once
    ws_driver = _FullCapableDriver()
    h_ws = AssertionHarness(test_name="ws_attach")
    h_ws.attach_driver(ws_driver)
    h_ws.attach_driver(ws_driver)
    assert ws_driver.attach_calls == 1
    ws_driver.emit_ws_message(
        WebSocketMessageRecord(url="wss://app.example.com/ws", payload={"ping": 1})
    )
    assert len(h_ws.ws_messages) == 1

    # **kwargs observer receives on_ws_message
    kw_driver = _KwargsObserverDriver()
    AssertionHarness(kw_driver, test_name="kwargs_attach")
    assert "on_ws_message" in kw_driver.received_kwargs


# ---------------------------------------------------------------------------
# Network latency, route mocking, and visual diff
# ---------------------------------------------------------------------------


def test_expect_network_max_duration_ms_enforced() -> None:
    driver = FakeBrowserDriver()
    harness = AssertionHarness(driver, test_name="test_net_latency")
    harness.expect_network("/api/orders", method="POST", status=201, max_duration_ms=100.0)

    driver.emit_network(
        NetworkRecord(
            method="POST",
            url="https://app.example.com/api/orders",
            status=201,
            duration_ms=250.0,
        )
    )
    with pytest.raises(NetworkContractError) as exc_info:
        harness.verify()
    assert "max_duration_ms=100.00ms" in str(exc_info.value)


def test_mock_network_and_clear_mocks() -> None:
    driver = _FullCapableDriver()
    harness = AssertionHarness(driver, test_name="test_mock_route")
    harness.mock_network("/api/user", method="GET", status=200, json_body={"id": 1})
    assert len(driver.mocked_routes) == 1
    assert driver.mocked_routes[0].json_body == {"id": 1}

    harness.clear_network_mocks()
    assert driver.routes_cleared == 1
    assert driver.mocked_routes == []

    plain = FakeBrowserDriver()
    plain_harness = AssertionHarness(plain, test_name="test_no_mock")
    with pytest.raises(ReinwrightError, match="mock_route"):
        plain_harness.mock_network("/api/user")


def test_expect_visual_match_baseline_mask_and_regression(tmp_path: Path) -> None:
    base_png = make_png_bytes(80, 60, color=(10, 20, 30))
    driver = FakeBrowserDriver(screenshot_png=base_png)
    harness = AssertionHarness(driver, test_name="test_visual_update", update_visual_baselines=True)

    diff_update = harness.expect_visual_match("home", baseline_dir=tmp_path)
    assert diff_update.passed is True
    assert diff_update.baseline_updated is True
    assert (tmp_path / "home.png").exists()

    # Exact match passes
    h_match = AssertionHarness(FakeBrowserDriver(screenshot_png=base_png), test_name="visual_match")
    res_ok = h_match.expect_visual_match("home", baseline_dir=tmp_path)
    assert res_ok.passed is True
    assert h_match.verify().passed is True

    # Different image fails with VisualRegressionError, unless masked
    changed_png = make_png_bytes(80, 60, color=(200, 50, 50))
    h_masked = AssertionHarness(
        FakeBrowserDriver(screenshot_png=changed_png),
        test_name="visual_masked",
    )
    res_masked = h_masked.expect_visual_match(
        "home",
        baseline_dir=tmp_path,
        mask_regions=[MaskRegion(x=0, y=0, width=80, height=60)],
    )
    assert res_masked.passed is True

    h_fail = AssertionHarness(
        FakeBrowserDriver(screenshot_png=changed_png),
        test_name="visual_fail",
    )
    res_fail = h_fail.expect_visual_match("home", baseline_dir=tmp_path, threshold=0.01)
    assert res_fail.passed is False
    with pytest.raises(VisualRegressionError) as exc_info:
        h_fail.verify()
    assert len(exc_info.value.diffs) == 1
    ev = h_fail.build_evidence()
    assert len(ev.visual_diffs) == 1


# ---------------------------------------------------------------------------
# Contracts: OpenAPI, CDC, WebSockets
# ---------------------------------------------------------------------------


def test_openapi_conformance_cdc_and_websocket_contracts(tmp_path: Path) -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Orders", "version": "1.0.0"},
        "paths": {
            "/orders": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["id"],
                                        "properties": {"id": {"type": "integer"}},
                                    }
                                }
                            },
                        }
                    }
                }
            }
        },
    }

    driver = _FullCapableDriver()
    harness = AssertionHarness(driver, test_name="test_contracts")
    harness.expect_openapi_conformance(spec)
    harness.expect_ws_message(
        r"/ws/updates",
        schema=dict,
        direction="received",
        min_messages=1,
    )

    driver.emit_network(
        NetworkRecord(
            method="GET",
            url="https://api.example.com/orders",
            status=200,
            request_headers={"Authorization": "Bearer secret-tok-123"},
            response_body={"id": "not-an-int"},
        )
    )
    # Missing WS message + OpenAPI type mismatch -> ContractViolationError
    with pytest.raises(ContractViolationError) as exc_info:
        harness.verify()
    kinds = {v.kind for v in exc_info.value.violations}
    assert "openapi_type_mismatch" in kinds
    assert "realtime_min_messages" in kinds

    ev = harness.build_evidence()
    assert len(ev.contract_violations) >= 2


# ---------------------------------------------------------------------------
# Performance: Web Vitals & Load SLA
# ---------------------------------------------------------------------------


def test_web_vitals_invariants_and_load_sla_enforcement() -> None:
    def _eval(script: str) -> Any:
        if "largest-contentful-paint" in script:
            return {
                "url": "https://app.example.com/",
                "lcp_ms": 3500.0,
                "cls": 0.05,
                "ttfb_ms": 120.0,
                "transfer_kb": 450.0,
            }
        return {}

    driver = _FullCapableDriver(eval_router=_eval)
    harness = AssertionHarness(driver, test_name="test_perf")
    harness.invariants(max_lcp_ms=2500.0, max_cls=0.1)

    wv = harness.collect_web_vitals()
    assert wv.lcp_ms == 3500.0

    with pytest.raises(InvariantViolationError) as exc_info:
        harness.verify()
    assert any(v.rule == "max_lcp_ms" for v in exc_info.value.violations)

    # Load test bridged from captured network traffic with failing SLA
    transport = httpx.MockTransport(lambda req: httpx.Response(500, json={"err": True}))
    h_load = AssertionHarness(test_name="test_load_sla")
    h_load.record_network(
        NetworkRecord(method="GET", url="https://api.example.com/items", status=200)
    )
    res = h_load.run_load_test(
        config=LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=2, iterations=4),
        sla=SLABudget(max_error_rate=0.0),
        transport=transport,
    )
    assert res.sla_passed is False
    with pytest.raises(SLABudgetError) as sla_exc:
        h_load.verify()
    assert sla_exc.value.violations
    ev = h_load.build_evidence()
    assert len(ev.load_results) == 1


# ---------------------------------------------------------------------------
# Audits: Accessibility & Security + LLM Token/GraphQL Budgets
# ---------------------------------------------------------------------------


def test_a11y_and_security_audits_and_invariants() -> None:
    def _eval(script: str) -> Any:
        if "axe.run(" in script:
            return {
                "url": "https://app.example.com/",
                "violations": [
                    {
                        "id": "image-alt",
                        "impact": "critical",
                        "tags": ["wcag2a", "wcag111"],
                        "help": "Images must have alternate text",
                        "nodes": [
                            {
                                "target": ["img.hero"],
                                "html": '<img class="hero" src="/hero.png">',
                                "failureSummary": "Missing alt attribute",
                            }
                        ],
                    }
                ],
                "passes": [{"id": "document-title", "nodes": []}],
            }
        if "img-alt" in script:
            return {
                "url": "https://app.example.com/",
                "findings": [
                    {
                        "rule_id": "img-alt",
                        "wcag": "2.1-A",
                        "impact": "critical",
                        "selector": "img.hero",
                        "message": "Missing alt attribute",
                    }
                ],
            }
        return {}

    driver = _FullCapableDriver(eval_router=_eval)
    h_a11y = AssertionHarness(driver, test_name="test_a11y")
    rep = h_a11y.audit_a11y(min_impact=A11yImpact.SERIOUS)
    assert rep.passed is False
    with pytest.raises(AccessibilityViolationError) as exc_info:
        h_a11y.verify()
    assert len(exc_info.value.violations) == 1

    # Security audit direct call -> SecurityViolationError
    raw_secret = "sk-proj-abc1234567890SECRETKEY"
    driver_sec = _FullCapableDriver(
        url="http://insecure.example.com/app",
        cookies=[{"name": "sid", "value": "123", "secure": False}],
        local_storage={"api_token": raw_secret},
    )
    h_sec = AssertionHarness(driver_sec, test_name="test_sec_direct")
    h_sec.record_network(
        NetworkRecord(
            method="GET",
            url="http://insecure.example.com/app",
            status=200,
            response_headers={},
        )
    )
    sec_rep = h_sec.audit_security(check_https=True)
    assert sec_rep.passed is False
    with pytest.raises(SecurityViolationError) as sec_exc:
        h_sec.verify()
    assert raw_secret not in str(sec_exc.value)
    assert raw_secret not in h_sec.build_evidence().model_dump_json()

    # Security invariants WITHOUT calling audit_security() explicitly -> InvariantViolationError
    h_sec_inv = AssertionHarness(driver_sec, test_name="test_sec_invariants")
    h_sec_inv.invariants(
        require_security_headers=True,
        no_secret_leaks=True,
        https_only=True,
        secure_cookies=True,
    )
    h_sec_inv.record_network(
        NetworkRecord(
            method="GET",
            url="http://insecure.example.com/app",
            status=200,
            response_headers={},
            response_body={"leaked": raw_secret},
        )
    )
    with pytest.raises(InvariantViolationError) as inv_exc:
        h_sec_inv.verify()
    rules = {v.rule for v in inv_exc.value.violations}
    assert {"require_security_headers", "no_secret_leaks", "https_only", "secure_cookies"} <= rules
    assert raw_secret not in str(inv_exc.value)
    inv_ev = h_sec_inv.build_evidence()
    assert inv_ev.verification is not None
    assert raw_secret not in inv_ev.verification.model_dump_json()
    assert raw_secret not in (inv_ev.error_message or "")


def test_zero_trust_evaluator_no_secret_leaks_default_local_storage() -> None:
    evaluator = ZeroTrustEvaluator()
    clean_report = evaluator.evaluate(
        invariants=InvariantConfig(no_secret_leaks=True),
        network_records=[],
        network_rules=[],
        console_errors=[],
        page_errors=[],
        steps=[],
        assertions=[],
    )
    assert clean_report.passed is True
    assert clean_report.invariant_violations == []

    aws_secret = "AKIAIOSFODNN7EXAMPLE"
    leak_report = evaluator.evaluate(
        invariants=InvariantConfig(no_secret_leaks=True),
        network_records=[],
        network_rules=[],
        console_errors=[f"AWS key leaked: {aws_secret}"],
        page_errors=[],
        steps=[],
        assertions=[],
    )
    assert leak_report.passed is False
    assert {"no_console_errors", "no_secret_leaks"} <= {
        v.rule for v in leak_report.invariant_violations
    }
    assert aws_secret not in leak_report.model_dump_json()


def test_no_secret_leaks_redacts_secrets_across_all_invariant_violations() -> None:
    aws_secret = "AKIAIOSFODNN7EXAMPLE"
    openai_secret = "sk-proj-abc1234567890SECRETKEY"
    gh_secret = "ghp_1234567890abcdef123456"
    anthropic_secret = "sk-ant-api03-SECRETTOKEN123"
    all_secrets = (aws_secret, openai_secret, gh_secret, anthropic_secret)

    driver = _FullCapableDriver(url="https://app.example.com/")
    harness = AssertionHarness(driver, test_name="test_redact_all_invariants")
    harness.invariants(
        no_secret_leaks=True,
        no_console_errors=True,
        no_page_errors=True,
        no_5xx=True,
        no_4xx=True,
        max_failed_requests=0,
        allowed_domains=["app.example.com"],
        forbidden_url_patterns=[r"/leak"],
        https_only=True,
        no_graphql_errors=True,
    )

    harness.record_console_error(f"Console leaked {aws_secret}")
    harness.record_page_error(f"Uncaught error with {openai_secret}")
    harness.record_network(
        NetworkRecord(
            method="GET",
            url=f"https://app.example.com/api/500?key={aws_secret}",
            status=500,
        )
    )
    harness.record_network(
        NetworkRecord(
            method="GET",
            url=f"https://app.example.com/api/404?token={gh_secret}",
            status=404,
        )
    )
    harness.record_network(
        NetworkRecord(
            method="POST",
            url=f"https://app.example.com/leak?api_key={anthropic_secret}",
            failed=True,
            failure_text=f"Connection reset for {anthropic_secret}",
        )
    )
    harness.record_network(
        NetworkRecord(
            method="POST",
            url=f"https://app.example.com/graphql?key={aws_secret}",
            status=200,
            graphql_operation="LeakOp",
            response_body={"errors": [{"message": f"Denied for {aws_secret}"}]},
        )
    )
    harness.on_step_complete(
        StepRecord(
            step_index=1,
            goal="Check redirect",
            url_before="https://app.example.com/",
            url_after=f"http://evil.test/leak?key={aws_secret}",
            action=AgentAction(action=ActionType.DONE, reason="done"),
            outcome=ActionOutcome(
                success=True,
                url_after=f"http://evil.test/leak?key={aws_secret}",
            ),
        )
    )

    with pytest.raises(InvariantViolationError) as exc_info:
        harness.verify()

    report = exc_info.value.report
    assert report is not None
    rules = {v.rule for v in report.invariant_violations}
    assert {
        "no_secret_leaks",
        "no_console_errors",
        "no_page_errors",
        "no_5xx",
        "no_4xx",
        "max_failed_requests",
        "allowed_domains",
        "forbidden_url_patterns",
        "https_only",
        "no_graphql_errors",
    } <= rules

    err_str = str(exc_info.value)
    report_json = report.model_dump_json()
    for secret in all_secrets:
        assert secret not in err_str
        assert secret not in report_json
        for violation in report.invariant_violations:
            assert secret not in violation.message
            assert secret not in json.dumps(violation.details)


def test_llm_token_cost_and_graphql_invariants() -> None:
    driver = FakeBrowserDriver()
    harness = AssertionHarness(driver, test_name="test_llm_budgets")
    harness.invariants(
        max_llm_cost_usd=0.005,
        max_llm_tokens=100,
        no_graphql_errors=True,
    )
    harness.on_token_usage(
        TokenUsage(
            prompt_tokens=80,
            completion_tokens=40,
            total_tokens=120,
            cost_usd=0.012,
            model="gpt-4o-mini",
            provider="openai",
        )
    )
    harness.record_network(
        NetworkRecord(
            method="POST",
            url="https://api.example.com/graphql",
            status=200,
            graphql_operation="GetOrders",
            response_body={"errors": [{"message": "Unauthorized"}]},
        )
    )
    with pytest.raises(InvariantViolationError) as exc_info:
        harness.verify()
    rules = {v.rule for v in exc_info.value.violations}
    assert {"max_llm_cost_usd", "max_llm_tokens", "no_graphql_errors"} <= rules
    ev = harness.build_evidence()
    assert ev.token_usage is not None
    assert ev.token_usage.total_tokens == 120


# ---------------------------------------------------------------------------
# Pytest plugin v2: API-only without Playwright, hybrid, CLI flags, xdist
# ---------------------------------------------------------------------------


def test_api_only_harness_never_starts_playwright_and_hybrid_works(
    pytester: pytest.Pytester,
) -> None:
    pytester.makeconftest(
        """
        import httpx
        import pytest
        from reinwright.core.providers import MockProvider
        from reinwright.types import ActionOutcome, ActionType, AgentAction, PageSnapshot

        @pytest.fixture(autouse=True)
        def _forbid_playwright_launch(monkeypatch):
            import playwright.sync_api as pw_sync
            def _boom(*args, **kwargs):
                raise RuntimeError("Playwright must NOT launch for API-only tests!")
            monkeypatch.setattr(pw_sync, "sync_playwright", _boom)

        @pytest.fixture
        def reinwright_api_transport():
            def handler(request: httpx.Request) -> httpx.Response:
                if request.url.path == "/health":
                    return httpx.Response(200, json={"status": "ok"})
                if request.url.path == "/fail":
                    return httpx.Response(500, json={"error": "boom"})
                if request.url.path == "/probe":
                    return httpx.Response(200, json={"items": [1, 2]})
                return httpx.Response(404)
            return httpx.MockTransport(handler)

        @pytest.fixture
        def reinwright_provider():
            return MockProvider(
                extractions=[
                    {"method": "GET", "path": "/probe", "done": False, "reason": "check probe"},
                    {"done": True, "reason": "finished"},
                ]
            )
        """
    )
    pytester.makepyfile(
        test_api_only="""
        def test_api_passes_without_browser(api, harness):
            harness.invariants(no_5xx=True)
            harness.expect_network("/health", method="GET", status=200)
            resp = api.get("/health")
            resp.expect_status(200).expect_json_path("status", "ok")

        def test_api_5xx_caught_by_harness_teardown(api, harness):
            api.get("/fail")

        def test_ai_api_explorer_fixture(ai_api, harness):
            report = ai_api.explore("Probe /probe", allowed_methods=["GET"], allowed_paths=["/probe"])
            assert report.requests_sent == 1
            assert len(harness.network_records) == 1
        """
    )

    report_dir = pytester.path / "api-report"
    result = pytester.runpytest(
        "--reinwright-provider=mock",
        "--reinwright-api-base-url=https://api.example.test",
        f"--reinwright-report-dir={report_dir}",
    )
    result.assert_outcomes(passed=2, failed=1)
    assert (report_dir / "evidence.json").exists()
    assert (report_dir / "report.html").exists()


def test_plugin_wires_cache_no_screenshots_baselines_and_test_name(
    pytester: pytest.Pytester,
) -> None:
    pytester.makeconftest(
        """
        import pytest
        from reinwright.core.providers import MockProvider
        from reinwright.types import ActionOutcome, ActionType, AgentAction, PageSnapshot

        class StubDriver:
            def __init__(self):
                self._url = "https://app.example.com/"
                self.attach_calls = 0
            def goto(self, url): self._url = url
            def snapshot(self): return PageSnapshot(url=self._url, title="Stub")
            def execute_action(self, action, marks): return ActionOutcome(success=True, url_after=self._url)
            def current_url(self): return self._url
            def title(self): return "Stub"
            def page_text(self): return "Stub"
            def cookies(self): return []
            def local_storage(self): return {}
            def attach_observer(self, *, on_network=None, on_console_error=None, on_page_error=None):
                self.attach_calls += 1
            def close(self): pass

        @pytest.fixture
        def reinwright_driver():
            return StubDriver()

        @pytest.fixture
        def reinwright_provider():
            return MockProvider(actions=[AgentAction(action=ActionType.DONE, reason="done")])
        """
    )
    pytester.makepyfile(
        test_wiring="""
        from reinwright.types import CacheMode

        def test_v2_options_wired(ai, harness, reinwright_driver, reinwright_agent_config):
            assert reinwright_agent_config.cache_mode == CacheMode.RECORD
            assert reinwright_agent_config.include_screenshots is False
            assert harness._update_visual_baselines is True
            assert reinwright_driver.attach_calls == 1
            assert "test_v2_options_wired" in ai._test_name
        """
    )

    result = pytester.runpytest(
        "--reinwright-provider=mock",
        "--reinwright-cache=record",
        "--reinwright-no-screenshots",
        "--reinwright-update-baselines",
        f"--reinwright-report-dir={pytester.path / 'wired-report'}",
    )
    result.assert_outcomes(passed=1)


def test_plugin_xdist_worker_and_controller_merge_with_junit_sarif(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report_dir = tmp_path / "xdist-report"
    workers_dir = report_dir / "workers"
    workers_dir.mkdir(parents=True)
    stale = workers_dir / "stale.json"
    stale.write_text("[]", encoding="utf-8")

    junit_out = tmp_path / "out.xml"
    sarif_out = tmp_path / "out.sarif"

    class _FakeConfig:
        def __init__(self) -> None:
            self._opts = {
                "--reinwright-report-dir": str(report_dir),
                "--reinwright-junit": str(junit_out),
                "--reinwright-sarif": str(sarif_out),
            }
            self.markers: list[str] = []

        def getoption(self, name: str) -> Any:
            return self._opts.get(name)

        def getini(self, name: str) -> str:
            return ""

        def addinivalue_line(self, name: str, line: str) -> None:
            self.markers.append(line)

    # 1. Controller configure clears stale workers/*.json
    monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
    ctrl_cfg = _FakeConfig()
    pytest_configure(ctrl_cfg)  # type: ignore[arg-type]
    assert not stale.exists()

    # 2. Worker gw0 sessionfinish saves canonical evidence.gw0.json shard, not evidence.json
    monkeypatch.setenv("PYTEST_XDIST_WORKER", "gw0")
    worker_cfg = _FakeConfig()
    setattr(
        worker_cfg, _EVIDENCES_KEY, [TestEvidence(test_name="test_w0", status=TestStatus.PASSED)]
    )
    pytest_sessionfinish(SimpleNamespace(config=worker_cfg), 0)  # type: ignore[arg-type]
    assert (report_dir / "evidence.gw0.json").exists()
    assert not (workers_dir / "gw0.json").exists()
    assert not (report_dir / "evidence.json").exists()

    # 3. Controller sessionfinish merges worker evidences and emits HTML, JUnit, SARIF
    monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
    pytest_sessionfinish(SimpleNamespace(config=ctrl_cfg), 0)  # type: ignore[arg-type]
    evidence_path = report_dir / "evidence.json"
    html_path = report_dir / "report.html"
    assert evidence_path.exists()
    assert html_path.exists()
    assert junit_out.exists()
    assert sarif_out.exists()

    merged_data = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert [item["test_name"] for item in merged_data] == ["test_w0"]
    junit_xml = junit_out.read_text(encoding="utf-8")
    assert "test_w0" in junit_xml
    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_data.get("version") == "2.1.0"


# ---------------------------------------------------------------------------
# CLI v2 commands: init --template, perf-compare, verify-contract, doctor
# ---------------------------------------------------------------------------


def test_cli_init_templates(tmp_path: Path) -> None:
    api_dir = tmp_path / "api_proj"
    assert cli_main(["init", "--dir", str(api_dir), "--template", "api"]) == 0
    assert (api_dir / "tests" / "test_reinwright_api_example.py").exists()
    assert not (api_dir / "tests" / "test_reinwright_example.py").exists()

    full_dir = tmp_path / "full_proj"
    assert cli_main(["init", str(full_dir), "--template", "full"]) == 0
    assert (full_dir / "tests" / "test_reinwright_example.py").exists()
    assert (full_dir / "tests" / "test_reinwright_api_example.py").exists()


def test_cli_perf_compare(tmp_path: Path) -> None:
    baseline = LoadTestResult(
        name="baseline",
        total_requests=100,
        success_count=100,
        rps=100.0,
        p95_ms=50.0,
        error_rate=0.0,
    )
    ok_current = LoadTestResult(
        name="current_ok",
        total_requests=100,
        success_count=100,
        rps=95.0,
        p95_ms=55.0,
        error_rate=0.0,
    )
    bad_current = LoadTestResult(
        name="current_bad",
        total_requests=100,
        success_count=90,
        error_count=10,
        rps=40.0,
        p95_ms=150.0,
        error_rate=0.10,
    )
    base_path = tmp_path / "base.json"
    ok_path = tmp_path / "ok.json"
    bad_path = tmp_path / "bad.json"
    base_path.write_text(baseline.model_dump_json(), encoding="utf-8")
    ok_path.write_text(ok_current.model_dump_json(), encoding="utf-8")
    bad_path.write_text(bad_current.model_dump_json(), encoding="utf-8")

    assert cli_main(["perf-compare", str(base_path), str(ok_path)]) == 0
    assert (
        cli_main(
            [
                "perf-compare",
                str(base_path),
                str(bad_path),
                "--max-p95-pct",
                "20.0",
                "--max-rps-drop-pct",
                "20.0",
            ]
        )
        == 1
    )
    assert cli_main(["perf-compare", str(tmp_path / "missing.json"), str(ok_path)]) == 2


def test_cli_verify_contract_against_local_http_server(tmp_path: Path) -> None:
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps({"id": 42, "status": "ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        good_spec = {
            "openapi": "3.0.3",
            "info": {"title": "Orders API", "version": "1.0.0"},
            "paths": {
                "/orders/42": {
                    "get": {
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "required": ["id", "status"],
                                            "properties": {
                                                "id": {"type": "integer"},
                                                "status": {"type": "string"},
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
        good_path = tmp_path / "good_openapi.json"
        good_path.write_text(json.dumps(good_spec), encoding="utf-8")
        assert cli_main(["verify-contract", str(good_path), "--base-url", base_url]) == 0

        bad_spec = {
            "openapi": "3.0.3",
            "info": {"title": "Orders API", "version": "1.0.0"},
            "paths": {
                "/orders/42": {
                    "get": {
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "required": ["id", "missing_field"],
                                            "properties": {
                                                "id": {"type": "integer"},
                                                "missing_field": {"type": "string"},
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
        bad_path = tmp_path / "bad_openapi.json"
        bad_path.write_text(json.dumps(bad_spec), encoding="utf-8")
        assert cli_main(["verify-contract", str(bad_path), "--base-url", base_url]) == 1
    finally:
        server.shutdown()
        server.server_close()


def test_cli_doctor_never_prints_secret_values(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret_val = "sk-super-secret-value-999999"
    monkeypatch.setenv("OPENAI_API_KEY", secret_val)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

    rc = cli_main(["doctor"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "OPENAI_API_KEY" in out
    assert "set" in out
    assert secret_val not in out


def test_cli_report_generates_junit_and_sarif_reports(tmp_path: Path) -> None:
    ev_path = tmp_path / "evidence.json"
    html_path = tmp_path / "report.html"
    junit_path = tmp_path / "junit.xml"
    sarif_path = tmp_path / "report.sarif"

    evidence = TestEvidence(
        test_name="test_report_v2",
        status=TestStatus.PASSED,
        duration_ms=42.0,
    )
    ev_path.write_text(
        json.dumps([evidence.model_dump(mode="json")]),
        encoding="utf-8",
    )

    rc = cli_main(
        [
            "report",
            str(ev_path),
            "--output",
            str(html_path),
            "--junit",
            str(junit_path),
            "--sarif",
            str(sarif_path),
            "--no-open",
        ]
    )
    assert rc == 0
    assert html_path.exists()
    assert junit_path.exists()
    assert sarif_path.exists()
    sarif_data = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif_data.get("version") == "2.1.0"
