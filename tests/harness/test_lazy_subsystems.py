"""Unit tests for lazy AssertionHarness subsystems, unified ZeroTrustEvaluator,
and clean PlaywrightZeroTrustBridge protocols.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from reinwright.api.client import ReinwrightAPIClient
from reinwright.exceptions import SecurityViolationError, ZeroTrustViolationError
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.evaluator import ZeroTrustEvaluator
from reinwright.harness.oracles import WebhookCall
from reinwright.harness.playwright_bridge import (
    BridgeDriverProtocol,
    BridgeHarnessProtocol,
    PlaywrightZeroTrustBridge,
)
from reinwright.harness.subsystems import (
    AuditsSubsystem,
    ChaosSubsystem,
    ContractsSubsystem,
    NetworkSubsystem,
    OraclesSubsystem,
)
from reinwright.types import (
    AuthMatrixCase,
    AuthMatrixFinding,
    AuthMatrixReport,
    FuzzFinding,
    FuzzReport,
    IdempotencyReport,
    InvariantConfig,
    LoadProfile,
    LoadTarget,
    LoadTestConfig,
    NetworkRecord,
    SecurityFinding,
    SecuritySeverity,
    WebSocketMessageRecord,
)
from tests.conftest import FakeBrowserDriver

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SRC_ROOT = REPO_ROOT / "src"


def _run_import_probe(code: str) -> dict[str, bool]:
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(SRC_ROOT)
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    return json.loads(proc.stdout.strip())


# ---------------------------------------------------------------------------
# 1. Subprocess sys.modules tests for lazy imports
# ---------------------------------------------------------------------------


class TestLazyHarnessImports:
    FORBIDDEN_MODULES = (
        "PIL",
        "reinwright.audits.a11y",
        "reinwright.perf.load_runner",
        "reinwright.contracts.fuzzer",
        "reinwright.core.chaos",
        "reinwright.core.visual",
        "reinwright.core.driver",
    )

    def test_import_and_instantiate_harness_does_not_eagerly_load_heavy_pillars(self) -> None:
        targets = list(self.FORBIDDEN_MODULES)
        code = (
            "import json, sys; "
            "from reinwright.harness.assertions import AssertionHarness; "
            "h = AssertionHarness(test_name='api_only'); "
            f"targets = {targets!r}; "
            "print(json.dumps({m: (m in sys.modules) for m in targets}))"
        )
        loaded = _run_import_probe(code)
        eager = [mod for mod, is_loaded in loaded.items() if is_loaded]
        assert eager == [], f"Heavy pillar module(s) eagerly imported: {eager}"

    def test_accessing_all_subsystem_properties_and_bridge_module_stays_lazy(self) -> None:
        targets = list(self.FORBIDDEN_MODULES)
        code = (
            "import json, sys; "
            "from reinwright.harness.assertions import AssertionHarness; "
            "from reinwright.harness.evaluator import ZeroTrustEvaluator; "
            "from reinwright.harness.playwright_bridge import PlaywrightZeroTrustBridge; "
            "h = AssertionHarness(test_name='subsystem_access'); "
            "_ = (h.net, h.audits, h.oracles, h.chaos, h.contracts, ZeroTrustEvaluator()); "
            f"targets = {targets!r}; "
            "print(json.dumps({m: (m in sys.modules) for m in targets}))"
        )
        loaded = _run_import_probe(code)
        eager = [mod for mod, is_loaded in loaded.items() if is_loaded]
        assert eager == [], f"Heavy pillar module(s) eagerly imported on subsystem access: {eager}"

    def test_evaluator_backward_compat_lazy_reexports(self) -> None:
        import reinwright.harness.evaluator as evaluator_mod

        assert callable(evaluator_mod.matches_pattern)
        assert evaluator_mod.matches_pattern("https://example.com/api/orders", "/api/orders")
        assert callable(evaluator_mod._is_ignored)
        assert evaluator_mod._is_ignored("https://cdn.test/img.png", ["cdn.test"])


# ---------------------------------------------------------------------------
# 2. Lazy subsystem instantiation and thin-delegate parity
# ---------------------------------------------------------------------------


class TestLazySubsystemsAndParity:
    def test_subsystems_are_lazily_created_and_cached(self) -> None:
        harness = AssertionHarness(test_name="lazy_cache")

        assert harness._net_subsystem is None
        assert harness._audits_subsystem is None
        assert harness._oracles_subsystem is None
        assert harness._chaos_subsystem is None
        assert harness._contracts_subsystem is None

        net = harness.net
        assert isinstance(net, NetworkSubsystem)
        assert harness.net is net
        assert harness._audits_subsystem is None

        audits = harness.audits
        assert isinstance(audits, AuditsSubsystem)
        assert harness.audits is audits
        assert harness._oracles_subsystem is None

        oracles = harness.oracles
        assert isinstance(oracles, OraclesSubsystem)
        assert harness.oracles is oracles
        assert harness._chaos_subsystem is None

        chaos = harness.chaos
        assert isinstance(chaos, ChaosSubsystem)
        assert harness.chaos is chaos
        assert harness._contracts_subsystem is None

        contracts = harness.contracts
        assert isinstance(contracts, ContractsSubsystem)
        assert harness.contracts is contracts

    def test_network_subsystem_delegate_parity(self) -> None:
        class _MockableFakeDriver(FakeBrowserDriver):
            def __init__(self, **kwargs: Any) -> None:
                super().__init__(**kwargs)
                self.mocked_routes: list[Any] = []

            def mock_route(self, config: Any) -> None:
                self.mocked_routes.append(config)

            def clear_routes(self) -> None:
                self.mocked_routes.clear()

        driver = _MockableFakeDriver(url="https://app.test/home")
        harness = AssertionHarness(driver, test_name="net_parity")

        returned = harness.net.expect_network("/api/items", method="GET", status=200)
        assert returned is harness
        assert len(harness.network_expectations) == 1
        assert len(harness.net.expectations) == 1

        harness.expect_network("/api/orders", method="POST", status=201)
        assert len(harness.network_expectations) == 2

        harness.net.mock_network("/api/mocked", status=202, json_body={"ok": True})
        assert len(driver.mocked_routes) == 1
        harness.clear_network_mocks()
        assert len(driver.mocked_routes) == 0

        transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True}))
        load_res = harness.net.run_load_test(
            LoadTarget(url="https://api.test/ping", method="GET"),
            LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=1, iterations=2),
            transport=transport,
            name="ping_load",
        )
        assert load_res.total_requests == 2
        assert len(harness.load_results) == 1
        assert harness.net.load_results == harness.load_results

    def test_oracles_subsystem_delegate_parity(self) -> None:
        driver = FakeBrowserDriver(
            url="https://app.test/checkout",
            title="Checkout Page",
            page_text="Order confirmed #42",
            cookies=[{"name": "sid", "value": "tok123"}],
            local_storage={"theme": "dark"},
        )
        harness = AssertionHarness(driver, test_name="oracles_parity")

        assert harness.oracles.expect_url("/checkout").passed is True
        assert harness.expect_title("Checkout").passed is True
        assert harness.oracles.expect_cookie("sid", value="tok123").passed is True
        assert harness.expect_local_storage("theme", value="dark").passed is True
        assert harness.oracles.expect_text("Order confirmed").passed is True

        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE orders (id INT, status TEXT)")
            conn.execute("INSERT INTO orders VALUES (42, 'paid')")
            conn.commit()
            sql_res = harness.oracles.expect_sql_row(
                conn,
                "SELECT id, status FROM orders WHERE id = ?",
                (42,),
                expected={"status": "paid"},
            )
            assert sql_res.passed is True
        finally:
            conn.close()

        wh_res = harness.oracles.expect_webhook(
            [WebhookCall(method="POST", path="/hooks/paid", body={"order_id": 42})],
            "/hooks/paid",
        )
        assert wh_res.passed is True
        assert len(harness.assertions) == 7

    def test_audits_subsystem_delegate_parity(self) -> None:
        driver = FakeBrowserDriver(url="https://app.test/secure")
        harness = AssertionHarness(driver, test_name="audits_parity")

        sec = harness.audits.audit_security(check_headers=False)
        assert sec.passed is True
        assert len(harness.security_reports) == 1
        assert harness.audits.security_reports == harness.security_reports

        def _auth_handler(request: httpx.Request) -> httpx.Response:
            token = request.headers.get("Authorization", "")
            if token == "Bearer admin":
                return httpx.Response(200, json={"ok": True})
            return httpx.Response(403, json={"error": "forbidden"})

        with ReinwrightAPIClient(
            base_url="https://api.test",
            transport=httpx.MockTransport(_auth_handler),
            on_record=harness.record_network,
        ) as client:
            auth_rep = harness.audits.expect_auth_matrix(
                client,
                roles={
                    "admin": {"Authorization": "Bearer admin"},
                    "guest": {"Authorization": "Bearer guest"},
                },
                cases=[
                    AuthMatrixCase(
                        name="admin_only",
                        method="GET",
                        path="/admin",
                        expected_statuses={"admin": {200}, "guest": {403}},
                    )
                ],
            )
            assert auth_rep.passed is True
            assert len(harness.auth_matrix_reports) == 1
            assert harness.audits.auth_matrix_reports == harness.auth_matrix_reports

    def test_chaos_subsystem_delegate_parity(self) -> None:
        from reinwright.harness.upstream_mock import UpstreamMockServer

        harness = AssertionHarness(test_name="chaos_parity")

        upstream = harness.chaos.mock_upstream(profile="flaky_503", seed=99)
        assert isinstance(upstream, UpstreamMockServer)
        assert upstream.total_requests == 0
        assert upstream.host == "127.0.0.1"

        def _idem_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"id": "pay-1"})

        with ReinwrightAPIClient(
            base_url="https://api.test",
            transport=httpx.MockTransport(_idem_handler),
            on_record=harness.record_network,
        ) as client:
            idem = harness.chaos.expect_idempotent(
                client,
                "POST",
                "/payments",
                concurrency=3,
                json_body={"amount": 10},
            )
            assert idem.passed is True
            assert len(harness.idempotency_reports) == 1
            assert harness.chaos.idempotency_reports == harness.idempotency_reports

    def test_contracts_subsystem_delegate_parity(self, tmp_path: Path) -> None:
        harness = AssertionHarness(test_name="contracts_parity")
        harness.record_network(
            NetworkRecord(
                method="GET",
                url="https://api.test/users/1",
                status=200,
                response_headers={"content-type": "application/json"},
                response_body='{"id": 1, "name": "Alice"}',
                source="api",
            )
        )
        harness.record_ws_message(
            WebSocketMessageRecord(
                url="wss://api.test/ws",
                direction="received",
                payload='{"event": "ping"}',
            )
        )

        returned = harness.contracts.expect_ws_message("wss://api.test/ws", min_messages=1)
        assert returned is harness

        cdc = harness.contracts.record_contract(consumer="web", provider="users-api")
        assert len(harness.cdc_contracts) == 1
        assert harness.contracts.cdc_contracts == [cdc]

        baseline = tmp_path / "schema.json"
        drift = harness.contracts.expect_schema_snapshot(baseline, update_baseline=True)
        assert drift == []
        assert baseline.exists()

        spec = {
            "openapi": "3.0.3",
            "paths": {
                "/health": {
                    "get": {
                        "responses": {"200": {"description": "OK"}},
                    }
                }
            },
        }
        with ReinwrightAPIClient(
            base_url="https://api.test",
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True})),
            on_record=harness.record_network,
        ) as client:
            fuzz = harness.contracts.fuzz_openapi(client, spec, seed=7, max_cases_per_endpoint=2)
            assert fuzz.passed is True
            assert len(harness.fuzz_reports) == 1
            assert harness.contracts.fuzz_reports == harness.fuzz_reports

        assert harness.verify().passed is True


# ---------------------------------------------------------------------------
# 3. ZeroTrustEvaluator unified evaluation (no post-factum model_copy)
# ---------------------------------------------------------------------------


class TestZeroTrustEvaluatorUnifiedReports:
    def _base_eval_kwargs(self) -> dict[str, Any]:
        return {
            "invariants": InvariantConfig(),
            "network_records": (),
            "network_rules": (),
            "console_errors": (),
            "page_errors": (),
            "steps": (),
            "assertions": (),
        }

    def test_evaluator_defaults_optional_report_lists_for_backward_compat(self) -> None:
        report = ZeroTrustEvaluator().evaluate(**self._base_eval_kwargs())
        assert report.passed is True
        assert report.auth_matrix_reports == []
        assert report.fuzz_reports == []
        assert report.idempotency_reports == []

    def test_evaluator_fails_directly_on_failed_auth_matrix_report(self) -> None:
        auth_fail = AuthMatrixReport(
            total_checks=1,
            passed_checks=0,
            failed_checks=1,
            passed=False,
            results=[
                AuthMatrixFinding(
                    case_name="order_1",
                    role="user_b",
                    method="GET",
                    path="/orders/1",
                    expected_statuses=[403],
                    actual_status=200,
                    passed=False,
                    message="BOLA leak: user_b received 200",
                )
            ],
            violations=[
                AuthMatrixFinding(
                    case_name="order_1",
                    role="user_b",
                    method="GET",
                    path="/orders/1",
                    expected_statuses=[403],
                    actual_status=200,
                    passed=False,
                    message="BOLA leak: user_b received 200",
                )
            ],
            security_findings=[
                SecurityFinding(
                    rule_id="bola-idor-access-violation",
                    severity=SecuritySeverity.CRITICAL,
                    category="authorization",
                    message="BOLA leak",
                    location="GET /orders/1",
                )
            ],
        )
        report = ZeroTrustEvaluator().evaluate(
            **self._base_eval_kwargs(),
            auth_matrix_reports=[auth_fail],
        )
        assert report.passed is False
        assert report.auth_matrix_reports == [auth_fail]
        assert any("[auth_matrix:user_b:GET /orders/1]" in f for f in report.all_failures)

    def test_evaluator_fails_directly_on_failed_fuzz_report(self) -> None:
        fuzz_fail = FuzzReport(
            seed=42,
            total_cases=2,
            server_errors=1,
            passed=False,
            findings=[
                FuzzFinding(
                    case_id="fuzz-1",
                    method="POST",
                    path="/items",
                    mutation="null_body",
                    status=500,
                    kind="server_5xx",
                    message="Unhandled 500 on null payload",
                )
            ],
        )
        report = ZeroTrustEvaluator().evaluate(
            **self._base_eval_kwargs(),
            fuzz_reports=[fuzz_fail],
        )
        assert report.passed is False
        assert report.fuzz_reports == [fuzz_fail]
        assert any("[fuzz:server_5xx:POST /items]" in f for f in report.all_failures)

    def test_evaluator_fails_directly_on_failed_idempotency_report(self) -> None:
        idem_fail = IdempotencyReport(
            method="POST",
            path="/payments",
            concurrency=4,
            statuses=[201, 201, 201, 201],
            success_count=4,
            unique_ids=["p-1", "p-2"],
            duplicate_ids_detected=True,
            passed=False,
            message="Duplicate IDs created",
        )
        report = ZeroTrustEvaluator().evaluate(
            **self._base_eval_kwargs(),
            idempotency_reports=[idem_fail],
        )
        assert report.passed is False
        assert report.idempotency_reports == [idem_fail]
        assert any("[idempotency:POST /payments]" in f for f in report.all_failures)

    def test_harness_evaluate_returns_evaluator_report_without_model_copy(self) -> None:
        harness = AssertionHarness(test_name="no_split_brain")
        auth_ok = AuthMatrixReport(total_checks=1, passed_checks=1, failed_checks=0, passed=True)
        fuzz_ok = FuzzReport(seed=1, total_cases=1, passed=True)
        idem_ok = IdempotencyReport(method="POST", path="/pay", concurrency=2, passed=True)
        harness._auth_matrix_reports.append(auth_ok)
        harness._fuzz_reports.append(fuzz_ok)
        harness._idempotency_reports.append(idem_ok)

        captured_return: list[Any] = []
        original_evaluate = harness._evaluator.evaluate

        def _spy_evaluate(*args: Any, **kwargs: Any) -> Any:
            assert kwargs["auth_matrix_reports"] == [auth_ok]
            assert kwargs["fuzz_reports"] == [fuzz_ok]
            assert kwargs["idempotency_reports"] == [idem_ok]
            res = original_evaluate(*args, **kwargs)
            captured_return.append(res)
            return res

        harness._evaluator.evaluate = _spy_evaluate  # type: ignore[method-assign]
        report = harness.evaluate()

        assert len(captured_return) == 1
        assert report is captured_return[0]
        assert report.passed is True
        assert report.auth_matrix_reports == [auth_ok]
        assert report.fuzz_reports == [fuzz_ok]
        assert report.idempotency_reports == [idem_ok]

    def test_harness_verify_routes_direct_auth_and_idempotency_failures(self) -> None:
        harness_auth = AssertionHarness(test_name="direct_auth_fail")
        harness_auth._auth_matrix_reports.append(
            AuthMatrixReport(
                total_checks=1,
                passed_checks=0,
                failed_checks=1,
                passed=False,
                security_findings=[
                    SecurityFinding(
                        rule_id="bola-idor-access-violation",
                        severity=SecuritySeverity.HIGH,
                        category="authorization",
                        message="Unauthorized access",
                        location="GET /secret",
                    )
                ],
            )
        )
        with pytest.raises(SecurityViolationError) as sec_exc:
            harness_auth.verify()
        assert len(sec_exc.value.findings) == 1

        harness_idem = AssertionHarness(test_name="direct_idem_fail")
        harness_idem._idempotency_reports.append(
            IdempotencyReport(
                method="POST",
                path="/orders",
                concurrency=3,
                duplicate_ids_detected=True,
                passed=False,
                message="Duplicate order IDs created",
            )
        )
        with pytest.raises(ZeroTrustViolationError) as zt_exc:
            harness_idem.verify()
        assert type(zt_exc.value) is ZeroTrustViolationError


# ---------------------------------------------------------------------------
# 4. PlaywrightZeroTrustBridge clean protocol tests
# ---------------------------------------------------------------------------


class _StrictProtocolStubDriver:
    """Protocol-compliant stub driver that forbids any private `_...` attribute access."""

    def __init__(self, page: Any) -> None:
        object.__setattr__(self, "_state", {
            "page": page,
            "attached_callbacks": [],
            "detached_callbacks": [],
            "detach_listeners_calls": 0,
        })

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AssertionError(f"PlaywrightZeroTrustBridge accessed private driver attr: {name!r}")
        raise AttributeError(name)

    @property
    def page(self) -> Any:
        return object.__getattribute__(self, "_state")["page"]

    def attach_observer(
        self,
        on_network: Callable[[Any], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
        on_ws_message: Callable[[Any], None] | None = None,
    ) -> None:
        object.__getattribute__(self, "_state")["attached_callbacks"].append(
            (on_network, on_console_error, on_page_error, on_ws_message)
        )

    def detach_observer(
        self,
        on_network: Callable[[Any], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
        on_ws_message: Callable[[Any], None] | None = None,
        *,
        remove_listeners: bool = False,
    ) -> None:
        object.__getattribute__(self, "_state")["detached_callbacks"].append(
            (on_network, on_console_error, on_page_error, on_ws_message, remove_listeners)
        )

    def detach_listeners(self) -> None:
        object.__getattribute__(self, "_state")["detach_listeners_calls"] += 1

    def get_telemetry(self) -> dict[str, Any]:
        return object.__getattribute__(self, "_state")


class TestPlaywrightBridgeProtocol:
    def test_protocol_runtime_checks(self) -> None:
        page = object()
        driver = _StrictProtocolStubDriver(page)
        harness = AssertionHarness(test_name="protocol_check")

        assert isinstance(driver, BridgeDriverProtocol)
        assert isinstance(harness, BridgeHarnessProtocol)

    def test_bridge_detach_uses_public_protocol_and_clears_bridge_reference(self) -> None:
        page = object()
        driver = _StrictProtocolStubDriver(page)
        harness = AssertionHarness(test_name="bridge_protocol_detach")

        bridge = PlaywrightZeroTrustBridge(page, harness, driver=driver)
        assert bridge.attached is True
        assert harness.get_playwright_bridge() is bridge
        assert harness.playwright_bridge is bridge
        assert harness._playwright_bridge is bridge

        telemetry = driver.get_telemetry()
        assert len(telemetry["attached_callbacks"]) == 1
        assert telemetry["attached_callbacks"][0] == (
            harness.record_network,
            harness.record_console_error,
            harness.record_page_error,
            harness.record_ws_message,
        )

        # Detach must ONLY call public protocol methods and clear bridge reference
        bridge.detach()
        assert bridge.attached is False
        assert harness.get_playwright_bridge() is None
        assert harness.playwright_bridge is None
        assert harness._playwright_bridge is None

        assert len(telemetry["detached_callbacks"]) == 1
        assert telemetry["detached_callbacks"][0] == (
            harness.record_network,
            harness.record_console_error,
            harness.record_page_error,
            harness.record_ws_message,
            False,
        )
        assert telemetry["detach_listeners_calls"] == 1

        # Re-attaching works cleanly because detach_driver removed tracking
        bridge.attach()
        assert bridge.attached is True
        assert harness.get_playwright_bridge() is bridge
        assert len(telemetry["attached_callbacks"]) == 2

        # Context manager exit detaches and clears bridge
        with bridge:
            assert bridge.attached is True
        assert bridge.attached is False
        assert harness.get_playwright_bridge() is None
        assert telemetry["detach_listeners_calls"] == 2

    def test_detach_does_not_clear_newer_bridge_reference(self) -> None:
        harness = AssertionHarness(test_name="bridge_replace")
        bridge1 = PlaywrightZeroTrustBridge(
            object(),
            harness,
            driver=_StrictProtocolStubDriver(object()),
        )
        bridge2 = PlaywrightZeroTrustBridge(
            object(),
            harness,
            driver=_StrictProtocolStubDriver(object()),
        )
        assert harness.get_playwright_bridge() is bridge2

        bridge1.detach()
        assert harness.get_playwright_bridge() is bridge2

        bridge2.detach()
        assert harness.get_playwright_bridge() is None

    def test_ensure_default_invariants_respects_customization_without_flipping_flag(self) -> None:
        harness = AssertionHarness(test_name="default_invariants")
        assert harness._invariants_customized is False

        harness.ensure_default_invariants(
            no_5xx=True,
            no_page_errors=True,
            no_console_errors=True,
        )
        assert harness.invariant_config.no_5xx is True
        assert harness.invariant_config.no_page_errors is True
        assert harness.invariant_config.no_console_errors is True
        assert harness._invariants_customized is False

        # Once caller customizes invariants, ensure_default_invariants must NOT override them
        harness.invariants(no_console_errors=False)
        assert harness._invariants_customized is True
        harness.ensure_default_invariants(no_console_errors=True, no_4xx=True)
        assert harness.invariant_config.no_console_errors is False
        assert harness.invariant_config.no_4xx is False
