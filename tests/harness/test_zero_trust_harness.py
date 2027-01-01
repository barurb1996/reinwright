"""Critical Zero-Trust tests for AssertionHarness and ZeroTrustEvaluator.

Proves the core Reinwright invariant ("AI Drives, Human Judges"):
EVEN WHEN `ai.achieve(...)` returns `GoalResult(completed=True)`, deterministic
runtime invariants, network Pydantic contracts, and browser state assertions
strictly control the final PASS/FAIL verdict.
"""

from __future__ import annotations

import warnings

import pytest
from pydantic import BaseModel

from reinwright.core.agent import AIDriver
from reinwright.core.providers import MockProvider
from reinwright.exceptions import (
    InvariantViolationError,
    NetworkContractError,
    ZeroTrustViolationError,
)
from reinwright.harness.assertions import AssertionHarness
from reinwright.types import (
    ActionType,
    AgentAction,
    AgentConfig,
    NetworkRecord,
    TestStatus,
)
from tests.conftest import FakeBrowserDriver


class CreateOrderRequest(BaseModel):
    sku: str
    qty: int


class CreateOrderResponse(BaseModel):
    order_id: str
    total: float


def _run_happy_ai_click(driver: FakeBrowserDriver, harness: AssertionHarness) -> None:
    """Run an AI driver that always claims `completed=True` after one click."""
    provider = MockProvider(
        actions=[
            AgentAction(action=ActionType.CLICK, mark_id=3, reason="Click submit"),
            AgentAction(action=ActionType.DONE, reason="UI looks done"),
        ]
    )
    ai = AIDriver(
        driver,
        provider,
        config=AgentConfig(step_delay_ms=0),
        hooks=[harness],
    )
    result = ai.achieve("Complete action")
    assert result.completed is True


class TestZeroTrustInvariants:
    def test_console_error_fails_even_when_ai_reports_completed(self) -> None:
        def trigger_console_error(driver: FakeBrowserDriver, action: AgentAction, _: int) -> None:
            driver.emit_console_error("TypeError: Cannot read properties of undefined")

        driver = FakeBrowserDriver(on_action=trigger_console_error)
        harness = AssertionHarness(driver, test_name="test_console_error")
        harness.invariants(no_console_errors=True)

        _run_happy_ai_click(driver, harness)

        with pytest.raises(InvariantViolationError) as exc_info:
            harness.verify()

        assert exc_info.value.report is not None
        assert exc_info.value.report.passed is False
        assert any(
            v.rule == "no_console_errors" for v in exc_info.value.report.invariant_violations
        )

    def test_uncaught_pageerror_fails_even_when_ai_reports_completed(self) -> None:
        def trigger_page_error(driver: FakeBrowserDriver, action: AgentAction, _: int) -> None:
            driver.emit_page_error("Uncaught ReferenceError: checkoutTotal is not defined")

        driver = FakeBrowserDriver(on_action=trigger_page_error)
        harness = AssertionHarness(driver, test_name="test_page_error")
        harness.invariants(no_page_errors=True)

        _run_happy_ai_click(driver, harness)

        with pytest.raises(InvariantViolationError) as exc_info:
            harness.verify()

        assert exc_info.value.report is not None
        assert any(v.rule == "no_page_errors" for v in exc_info.value.report.invariant_violations)

    def test_http_5xx_fails_by_default_even_when_ai_reports_completed(self) -> None:
        def trigger_500(driver: FakeBrowserDriver, action: AgentAction, _: int) -> None:
            driver.emit_network(
                NetworkRecord(
                    method="POST",
                    url="https://app.example.com/api/checkout",
                    status=500,
                    response_body={"error": "Internal Server Error"},
                )
            )

        driver = FakeBrowserDriver(on_action=trigger_500)
        harness = AssertionHarness(driver, test_name="test_http_5xx")

        _run_happy_ai_click(driver, harness)

        with pytest.raises(InvariantViolationError) as exc_info:
            harness.verify()

        assert exc_info.value.report is not None
        assert any(v.rule == "no_5xx" for v in exc_info.value.report.invariant_violations)

    def test_http_4xx_fails_when_enabled_and_passes_when_disabled(self) -> None:
        def trigger_404(driver: FakeBrowserDriver, action: AgentAction, _: int) -> None:
            driver.emit_network(
                NetworkRecord(
                    method="GET",
                    url="https://app.example.com/api/missing",
                    status=404,
                )
            )

        driver_strict = FakeBrowserDriver(on_action=trigger_404)
        harness_strict = AssertionHarness(driver_strict, test_name="test_4xx_strict")
        harness_strict.invariants(no_4xx=True)
        _run_happy_ai_click(driver_strict, harness_strict)

        with pytest.raises(InvariantViolationError) as exc_info:
            harness_strict.verify()
        assert any(v.rule == "no_4xx" for v in exc_info.value.report.invariant_violations)

        driver_lenient = FakeBrowserDriver(on_action=trigger_404)
        harness_lenient = AssertionHarness(driver_lenient, test_name="test_4xx_lenient")
        harness_lenient.invariants(no_4xx=False)
        _run_happy_ai_click(driver_lenient, harness_lenient)
        report = harness_lenient.verify()
        assert report.passed is True

    def test_failed_network_request_violates_max_failed_requests(self) -> None:
        def trigger_net_fail(driver: FakeBrowserDriver, action: AgentAction, _: int) -> None:
            driver.emit_network(
                NetworkRecord(
                    method="GET",
                    url="https://app.example.com/api/data",
                    failed=True,
                    failure_text="net::ERR_CONNECTION_REFUSED",
                )
            )

        driver = FakeBrowserDriver(on_action=trigger_net_fail)
        harness = AssertionHarness(driver, test_name="test_failed_req")
        harness.invariants(max_failed_requests=0)

        _run_happy_ai_click(driver, harness)

        with pytest.raises(InvariantViolationError) as exc_info:
            harness.verify()
        assert any(
            v.rule == "max_failed_requests" for v in exc_info.value.report.invariant_violations
        )

    def test_allowed_domains_and_forbidden_url_patterns(self) -> None:
        def navigate_offsite(driver: FakeBrowserDriver, action: AgentAction, _: int) -> None:
            driver.set_state(url="https://phishing.evil.test/steal")

        driver = FakeBrowserDriver(on_action=navigate_offsite)
        harness = AssertionHarness(driver, test_name="test_domain_guard")
        harness.invariants(
            allowed_domains=["app.example.com"],
            forbidden_url_patterns=[r"/steal"],
        )

        _run_happy_ai_click(driver, harness)

        with pytest.raises(InvariantViolationError) as exc_info:
            harness.verify()

        rules = {v.rule for v in exc_info.value.report.invariant_violations}
        assert "allowed_domains" in rules
        assert "forbidden_url_patterns" in rules

    def test_allowed_domains_backslash_and_empty_host_fail_closed(self) -> None:
        from reinwright.harness.invariants.network import _is_domain_allowed

        for bad in (
            "http://169.254.169.254\\@public.example/latest/meta-data/",
            "ws://127.0.0.1\\@public.example/admin",
            "http://127.0.0.1\t@public.example/",
            "http:///no-host",
            "https://",
            "file:///etc/passwd",
            "javascript:alert(1)",
            " javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "blob:https://evil.test/123",
            "about:config",
        ):
            assert _is_domain_allowed(bad, ["public.example"]) is False, bad
        assert _is_domain_allowed("about:blank", ["public.example"]) is True
        assert _is_domain_allowed("about:srcdoc", ["public.example"]) is True
        assert _is_domain_allowed("/relative/path", ["public.example"]) is True
        assert _is_domain_allowed("https://app.public.example/ok", ["public.example"]) is True

    def test_max_step_duration_ms_invariant(self) -> None:
        driver = FakeBrowserDriver(step_duration_ms=250.0)
        harness = AssertionHarness(driver, test_name="test_slow_step")
        harness.invariants(max_step_duration_ms=50.0)

        _run_happy_ai_click(driver, harness)

        with pytest.raises(InvariantViolationError) as exc_info:
            harness.verify()
        assert any(
            v.rule == "max_step_duration_ms" for v in exc_info.value.report.invariant_violations
        )


class TestZeroTrustNetworkContracts:
    def test_missing_expected_network_request_fails(self) -> None:
        driver = FakeBrowserDriver()
        harness = AssertionHarness(driver, test_name="test_missing_network")
        harness.expect_network("/api/orders", method="POST", status=201)

        _run_happy_ai_click(driver, harness)

        with pytest.raises(NetworkContractError) as exc_info:
            harness.verify()

        assert exc_info.value.report is not None
        assert exc_info.value.report.passed is False

    def test_valid_pydantic_request_and_response_schemas_pass(self) -> None:
        def emit_valid_order(driver: FakeBrowserDriver, action: AgentAction, _: int) -> None:
            driver.emit_network(
                NetworkRecord(
                    method="POST",
                    url="https://app.example.com/api/orders",
                    status=201,
                    request_body={"sku": "BACKPACK-1", "qty": 2},
                    response_body={"order_id": "ORD-9001", "total": 59.98},
                )
            )

        driver = FakeBrowserDriver(on_action=emit_valid_order)
        harness = AssertionHarness(driver, test_name="test_valid_schema")
        harness.expect_network(
            "/api/orders",
            method="POST",
            status=201,
            request_schema=CreateOrderRequest,
            response_schema=CreateOrderResponse,
            min_calls=1,
            max_calls=1,
        )

        _run_happy_ai_click(driver, harness)
        report = harness.verify()

        assert report.passed is True
        assert len(report.network_results) == 1
        assert report.network_results[0].passed is True

    def test_invalid_response_schema_fails_network_contract(self) -> None:
        def emit_bad_response(driver: FakeBrowserDriver, action: AgentAction, _: int) -> None:
            driver.emit_network(
                NetworkRecord(
                    method="POST",
                    url="https://app.example.com/api/orders",
                    status=201,
                    request_body={"sku": "BACKPACK-1", "qty": 2},
                    response_body={"order_id": "ORD-9001", "total": "NOT_A_NUMBER"},
                )
            )

        driver = FakeBrowserDriver(on_action=emit_bad_response)
        harness = AssertionHarness(driver, test_name="test_bad_response_schema")
        harness.expect_network(
            "/api/orders",
            method="POST",
            status=201,
            request_schema=CreateOrderRequest,
            response_schema=CreateOrderResponse,
        )

        _run_happy_ai_click(driver, harness)

        with pytest.raises(NetworkContractError):
            harness.verify()

    def test_invalid_request_schema_fails_network_contract(self) -> None:
        def emit_bad_request(driver: FakeBrowserDriver, action: AgentAction, _: int) -> None:
            driver.emit_network(
                NetworkRecord(
                    method="POST",
                    url="https://app.example.com/api/orders",
                    status=201,
                    request_body={"sku": "BACKPACK-1", "qty": "two"},
                    response_body={"order_id": "ORD-9001", "total": 59.98},
                )
            )

        driver = FakeBrowserDriver(on_action=emit_bad_request)
        harness = AssertionHarness(driver, test_name="test_bad_request_schema")
        harness.expect_network(
            "/api/orders",
            method="POST",
            status_range=(200, 204),
            request_schema=CreateOrderRequest,
            response_schema=CreateOrderResponse,
        )

        _run_happy_ai_click(driver, harness)

        with pytest.raises(NetworkContractError):
            harness.verify()

    def test_max_calls_and_custom_validator_enforced(self) -> None:
        def emit_two_calls(driver: FakeBrowserDriver, action: AgentAction, _: int) -> None:
            for idx in range(2):
                driver.emit_network(
                    NetworkRecord(
                        method="POST",
                        url="https://app.example.com/api/charge",
                        status=200,
                        response_body={"attempt": idx, "charged": False},
                    )
                )

        driver = FakeBrowserDriver(on_action=emit_two_calls)
        harness = AssertionHarness(driver, test_name="test_max_calls_and_validator")
        harness.expect_network(
            "/api/charge",
            method="POST",
            status=200,
            max_calls=1,
            response_validator=lambda body: isinstance(body, dict) and body.get("charged") is True,
        )

        _run_happy_ai_click(driver, harness)

        with pytest.raises(NetworkContractError):
            harness.verify()


class TestDeterministicStateAssertionsAndEvidence:
    def test_state_assertions_pass_and_build_evidence(self) -> None:
        driver = FakeBrowserDriver(
            url="https://app.example.com/checkout/complete?order=42",
            title="Order Complete - Example Shop",
            page_text="Thank you for your order #42!",
            cookies=[{"name": "session_id", "value": "abc123"}],
            local_storage={"cart_items": "[]", "theme": "dark"},
        )
        harness = AssertionHarness(driver, test_name="test_state_pass")

        assert harness.expect_url("/checkout/complete").passed is True
        assert harness.expect_url(r"order=\d+", regex=True).passed is True
        assert harness.expect_title("Order Complete").passed is True
        assert harness.expect_title("Order Complete - Example Shop", exact=True).passed is True
        assert harness.expect_cookie("session_id", value="abc123").passed is True
        assert harness.expect_cookie("deleted_cookie", exists=False).passed is True
        assert harness.expect_local_storage("cart_items", value="[]").passed is True
        assert harness.expect_local_storage("missing_key", exists=False).passed is True
        assert harness.expect_text("Thank you for your order").passed is True
        assert harness.expect_text("Payment Declined", present=False).passed is True
        assert harness.record_assertion("total_math", True, "29.99 + 2.40 == 32.39").passed is True

        report = harness.verify()
        assert report.passed is True

        evidence = harness.build_evidence(status=TestStatus.PASSED)
        assert evidence.test_name == "test_state_pass"
        assert evidence.status == TestStatus.PASSED
        assert evidence.verification is not None
        assert evidence.verification.passed is True
        assert len(evidence.verification.assertion_results) == 11

    def test_failing_state_or_custom_assertion_raises_zero_trust_violation(self) -> None:
        driver = FakeBrowserDriver(
            url="https://app.example.com/cart",
            title="Cart",
            page_text="Cart is empty",
        )
        harness = AssertionHarness(driver, test_name="test_state_fail")

        res_url = harness.expect_url("/checkout/complete")
        res_cookie = harness.expect_cookie("session_id", exists=True)
        res_custom = harness.record_assertion(
            "subtotal_check",
            False,
            message="Expected subtotal 29.99, got 0.00",
            expected=29.99,
            actual=0.00,
        )

        assert res_url.passed is False
        assert res_cookie.passed is False
        assert res_custom.passed is False

        with pytest.raises(ZeroTrustViolationError) as exc_info:
            harness.verify()

        assert exc_info.value.report is not None
        assert len(exc_info.value.report.all_failures) >= 3


class TestClassCFailClosedOraclesAndTelemetry:
    def test_expect_network_rejects_async_predicates_without_runtime_warning(self) -> None:
        async def _async_pred(_rec: NetworkRecord) -> bool:
            return True

        async def _async_val(_body: object) -> bool:
            return True

        rec = NetworkRecord(
            method="POST",
            url="https://app.example.com/api/orders",
            status=201,
            request_body={"sku": "A"},
            response_body={"ok": True},
        )
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            for kwargs in (
                {"predicate": _async_pred},
                {"predicate": lambda r: _async_pred(r)},
                {"request_validator": _async_val},
                {"response_validator": _async_val},
                {"response_validator": lambda b: _async_val(b)},
            ):
                driver = FakeBrowserDriver()
                harness = AssertionHarness(driver, test_name="test_async_net_pred")
                driver.emit_network(rec)
                harness.expect_network("/api/orders", **kwargs)  # type: ignore[arg-type]
                with pytest.raises(TypeError, match="async|awaitable|coroutine"):
                    harness.evaluate()
        assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]

    def test_forbidden_url_patterns_catches_current_url_with_zero_steps_or_records(self) -> None:
        secret_tok = "sk-live-patternsecret9999999999"
        driver = FakeBrowserDriver(url=f"https://app.example.com/admin?token={secret_tok}")
        harness = AssertionHarness(driver, test_name="test_forbidden_current_url")
        harness.invariants(forbidden_url_patterns=[f"/admin\\?token={secret_tok}"])

        report = harness.evaluate()
        assert report.passed is False
        hits = [v for v in report.invariant_violations if v.rule == "forbidden_url_patterns"]
        assert len(hits) == 1
        assert secret_tok not in report.model_dump_json()

    def test_normalize_domain_handles_malformed_trailing_dot_and_ipv6(self) -> None:
        from reinwright.harness.invariants.network import _is_domain_allowed

        assert _is_domain_allowed("https://example.com/a", ["http://[::1"]) is False
        assert _is_domain_allowed("https://example.com/a", ["example.com."]) is True
        assert _is_domain_allowed("https://evil.com/a", ["example.com."]) is False
        assert _is_domain_allowed("http://[::1]/", ["[::1]"]) is True
        assert _is_domain_allowed("http://[::1]:8080/a", ["[::1]:8080"]) is True

    def test_missing_telemetry_fails_closed_for_a11y_and_security_headers(self) -> None:
        # Bare harness (no driver, zero reports, zero network records)
        h_a11y = AssertionHarness(test_name="test_missing_a11y")
        h_a11y.invariants(no_a11y_violations=True)
        rep_a11y = h_a11y.evaluate()
        assert rep_a11y.passed is False
        assert any(v.rule == "missing_telemetry:a11y" for v in rep_a11y.invariant_violations)

        h_sec = AssertionHarness(test_name="test_missing_sec_headers")
        h_sec.invariants(require_security_headers=True)
        rep_sec = h_sec.evaluate()
        assert rep_sec.passed is False
        assert any(
            v.rule == "missing_telemetry:security_headers" for v in rep_sec.invariant_violations
        )

    def test_require_security_headers_fails_closed_on_status_none_records(self) -> None:
        driver = FakeBrowserDriver()
        harness = AssertionHarness(driver, test_name="test_status_none_sec_headers")
        harness.invariants(require_security_headers=True, max_failed_requests=None)
        driver.emit_network(
            NetworkRecord(
                method="GET",
                url="https://app.example.com/",
                status=None,
                failed=True,
                failure_text="net::ERR_NAME_NOT_RESOLVED",
            )
        )

        report = harness.evaluate()
        assert report.passed is False
        assert any(
            v.rule == "missing_telemetry:security_headers" for v in report.invariant_violations
        )

    def test_invariants_clears_max_limits_with_none_and_has_no_skip_attr(self) -> None:
        harness = AssertionHarness(test_name="test_invariants_clear_max")
        harness.invariants(
            max_failed_requests=1,
            max_step_duration_ms=250.0,
            max_llm_cost_usd=0.5,
            max_llm_tokens=1000,
            max_lcp_ms=2500.0,
            max_cls=0.1,
            max_ttfb_ms=800.0,
            max_transfer_kb=500.0,
            no_5xx=True,
        )
        cfg = harness.invariant_config
        assert not hasattr(cfg, "_skip")
        assert "_skip" not in cfg.__dict__
        assert cfg.max_failed_requests == 1
        assert cfg.max_transfer_kb == 500.0

        harness.invariants(
            max_failed_requests=None,
            max_step_duration_ms=None,
            max_llm_cost_usd=None,
            max_llm_tokens=None,
            max_lcp_ms=None,
            max_cls=None,
            max_ttfb_ms=None,
            max_transfer_kb=None,
        )
        cleared = harness.invariant_config
        assert not hasattr(cleared, "_skip")
        for field_name in (
            "max_failed_requests",
            "max_step_duration_ms",
            "max_llm_cost_usd",
            "max_llm_tokens",
            "max_lcp_ms",
            "max_cls",
            "max_ttfb_ms",
            "max_transfer_kb",
        ):
            assert getattr(cleared, field_name) is None, f"{field_name} was not cleared to None"
        assert cleared.no_5xx is True

    def test_evaluate_releases_lock_before_running_evaluator_callbacks(self) -> None:
        import threading

        driver = FakeBrowserDriver()
        harness = AssertionHarness(driver, test_name="test_eval_no_deadlock")
        driver.emit_network(
            NetworkRecord(
                method="POST",
                url="https://app.example.com/api/orders",
                status=200,
                request_body={"sku": "A"},
            )
        )
        worker_done = threading.Event()
        worker_errors: list[BaseException] = []

        def _cross_thread_validator(_body: object) -> bool:
            def _emit() -> None:
                try:
                    harness.record_console_error("emitted-during-evaluate")
                    harness.record_network(
                        NetworkRecord(
                            method="GET",
                            url="https://app.example.com/api/side",
                            status=200,
                        )
                    )
                except BaseException as exc:  # pragma: no cover
                    worker_errors.append(exc)
                finally:
                    worker_done.set()

            t = threading.Thread(target=_emit, daemon=True)
            t.start()
            assert worker_done.wait(timeout=2.0), "self._lock was held during evaluate()!"
            t.join(timeout=1.0)
            return True

        harness.expect_network(
            "/api/orders", method="POST", request_validator=_cross_thread_validator
        )
        report = harness.evaluate()
        assert report.passed is True
        assert not worker_errors
        assert "emitted-during-evaluate" in harness.console_errors
        assert any("/api/side" in r.url for r in harness.network_records)

    def test_closed_page_expect_text_absent_and_expect_title_empty_fail_closed(self) -> None:
        """Closed pages must never yield AssertionResult(passed=True) on negative text or empty title."""
        import asyncio

        from reinwright.core.async_driver import AsyncPlaywrightDriver
        from reinwright.core.driver import PlaywrightDriver
        from reinwright.harness.async_harness import AsyncAssertionHarness

        class _TargetClosedError(RuntimeError):
            pass

        class _ClosedSyncPage:
            url = "https://app.example.test/"

            def __init__(self, *, closed: bool = True) -> None:
                self._closed = closed

            def is_closed(self) -> bool:
                return self._closed

            def title(self) -> str:
                raise _TargetClosedError("Target page, context or browser has been closed")

            def evaluate(self, _js: str, *_args: object) -> object:
                raise _TargetClosedError("Target page, context or browser has been closed")

        class _ClosedAsyncPage(_ClosedSyncPage):
            async def title(self) -> str:  # type: ignore[override]
                raise _TargetClosedError("Target page, context or browser has been closed")

            async def evaluate(self, _js: str, *_args: object) -> object:
                raise _TargetClosedError("Target page, context or browser has been closed")

        sync_h = AssertionHarness(PlaywrightDriver(_ClosedSyncPage(), include_screenshots=False))
        with pytest.raises(RuntimeError, match="closed"):
            sync_h.expect_text("Internal Server Error", present=False)
        with pytest.raises(RuntimeError, match="closed"):
            sync_h.expect_title("", exact=True)

        # Even if is_closed() lagged behind a race, TargetClosedError from Playwright must propagate.
        sync_race_h = AssertionHarness(
            PlaywrightDriver(_ClosedSyncPage(closed=False), include_screenshots=False)
        )
        with pytest.raises(_TargetClosedError):
            sync_race_h.expect_text("Internal Server Error", present=False)
        with pytest.raises(_TargetClosedError):
            sync_race_h.expect_title("", exact=True)

        async def _run_async() -> None:
            drv = AsyncPlaywrightDriver(_ClosedAsyncPage(), include_screenshots=False)
            with pytest.raises(RuntimeError, match="closed"):
                await drv.page_text()
            with pytest.raises(RuntimeError, match="closed"):
                await drv.title()

            ah_closed = AsyncAssertionHarness(test_name="closed_async_page")
            ah_closed._page = _ClosedAsyncPage(closed=True)
            with pytest.raises(RuntimeError, match="closed"):
                await ah_closed.expect_text("Internal Server Error", present=False)
            with pytest.raises(RuntimeError, match="closed"):
                await ah_closed.expect_title("", exact=True)

            ah_race = AsyncAssertionHarness(test_name="race_closed_async_page")
            ah_race._page = _ClosedAsyncPage(closed=False)
            with pytest.raises(_TargetClosedError):
                await ah_race.expect_text("Internal Server Error", present=False)
            with pytest.raises(_TargetClosedError):
                await ah_race.expect_title("", exact=True)

        asyncio.run(_run_async())


def test_c1_invariants_override_order_and_sync_auth_matrix_scope() -> None:
    """C1 P0-2: explicit no_5xx/no_4xx override no_http_errors; sync auth matrix scopes probe."""
    import httpx

    from reinwright.api.client import ReinwrightAPIClient
    from reinwright.types import AuthMatrixCase

    h1 = AssertionHarness(FakeBrowserDriver()).invariants(no_http_errors=False, no_5xx=True)
    assert h1._invariants.no_5xx is True
    assert h1._invariants.no_4xx is False

    h2 = AssertionHarness(FakeBrowserDriver()).invariants(no_http_errors=True, no_4xx=False)
    assert h2._invariants.no_5xx is True
    assert h2._invariants.no_4xx is False

    h3 = AssertionHarness(FakeBrowserDriver()).invariants(no_5xx=True, no_4xx=True)

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/orders/1":
            role = request.headers.get("X-Role")
            return httpx.Response(200 if role == "owner" else 403, json={"id": 1})
        if request.url.path == "/charge":
            return httpx.Response(500, json={"error": "boom"})
        return httpx.Response(404)

    client = ReinwrightAPIClient(
        base_url="https://api.example.com",
        transport=httpx.MockTransport(_handler),
        on_record=h3.record_network,
    )

    def _body_pred(resp: object) -> bool:
        client.post("/charge", json={"amount": 100})
        return True

    h3.expect_auth_matrix(
        client,
        cases=[
            AuthMatrixCase(
                name="order_read",
                method="GET",
                path="/api/orders/1",
                expected_statuses={"owner": [200], "other": [403]},
            )
        ],
        roles={"owner": {"X-Role": "owner"}, "other": {"X-Role": "other"}},
        body_predicate=_body_pred,
    )
    report = h3.evaluate()
    assert report.passed is False
    assert any(v.rule == "no_5xx" for v in report.invariant_violations)


def test_c1_read_page_text_reraises_when_fallback_reader_errors() -> None:
    """C1 P0-7: _read_page_text never masks last_exc behind saw_none."""
    import asyncio

    from reinwright.harness._harness_helpers import _read_page_text

    class _FlakyAsyncPage:
        async def evaluate(self, script: str) -> None:
            return None

        async def inner_text(self, selector: str) -> str:
            raise RuntimeError("context destroyed")

    with pytest.raises(RuntimeError, match="context destroyed"):
        asyncio.run(_read_page_text(_FlakyAsyncPage()))


def test_mid_test_assert_that_and_fail_fast_exclude_unfired_expect_network() -> None:
    driver = FakeBrowserDriver(url="https://app.example.com/cart")
    harness = AssertionHarness(driver, test_name="mid_test_noise")
    harness.expect_network("/api/checkout", method="POST", status=201)

    with pytest.raises(ZeroTrustViolationError) as exc_info:
        harness.assert_that("cart rendered", False, "bad subtotal")
    assert exc_info.value.report is not None
    assert any(a.name == "cart rendered" for a in exc_info.value.report.assertion_results)
    assert not any("/api/checkout" in r.name for r in exc_info.value.report.network_results)
    assert "captured 0" not in str(exc_info.value)

    with pytest.raises(ZeroTrustViolationError) as url_exc:
        harness.expect_url("/checkout/complete", fail_fast=True)
    assert url_exc.value.report is not None
    assert not any("/api/checkout" in r.name for r in url_exc.value.report.network_results)

    # Full evaluate()/verify() MUST still fail on unfired expect_network (captured 0)
    full_rep = harness.evaluate()
    assert any(
        "/api/checkout" in r.name and not r.passed and "captured 0" in r.message
        for r in full_rep.network_results
    )


def test_expect_auth_matrix_single_bola_failure_not_triple_counted_in_all_failures() -> None:
    import httpx

    from reinwright.api.client import ReinwrightAPIClient
    from reinwright.reporter.sarif import render_sarif_report
    from reinwright.types import AuthMatrixCase

    def _bola_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"order_id": 1})

    harness = AssertionHarness(test_name="bola_dedup")
    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(_bola_handler),
        on_record=harness.record_network,
    ) as client:
        harness.expect_auth_matrix(
            client,
            roles={"user_a": {"X-Role": "a"}, "user_b": {"X-Role": "b"}},
            cases=[
                AuthMatrixCase(
                    name="get_order_1",
                    method="GET",
                    path="/orders/1",
                    expected_statuses={"user_a": {200}, "user_b": {403}},
                )
            ],
        )

    report = harness.evaluate()
    assert report.passed is False
    assert len(report.all_failures) == 1
    assert "[auth_matrix:user_b:GET /orders/1]" in report.all_failures[0]
    # SARIF & HTML evidence remain fully populated
    assert report.security_reports
    assert report.auth_matrix_reports
    ev = harness.build_evidence(report=report)
    sarif = render_sarif_report(ev)
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "security/bola-idor-access-violation" in rule_ids
