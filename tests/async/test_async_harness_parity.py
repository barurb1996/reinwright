"""Comprehensive offline tests for AsyncAssertionHarness v3 parity with AssertionHarness.

Covers:
- Standardized `expect_*` expectation methods and deprecated `assert_*` aliases
  (verifying `DeprecationWarning` on every legacy alias and non-deprecation of `assert_that`).
- `HarnessHook` protocol compliance & telemetry properties.
- `attach_async_driver()` / `detach_async_driver()` including lazy-started driver
  dynamic `page` resolution and clean teardown on `_detach_sync()` / `__aexit__()`.
- All newly wired capabilities: `audit_security` (including `fail_on` & `check_storage`),
  `collect_web_vitals`, `expect_auth_matrix` (async & sync clients), `expect_idempotent`
  (async & sync clients), `fuzz_openapi` (async & sync clients), `expect_openapi_conformance`,
  `expect_schema_snapshot`, `expect_sql_row` (sync & async DB handles), `capture_webhooks`
  & `expect_webhook`, `mock_upstream` (`async with`), and `simulate_network` (`async with` & `with`).
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import warnings
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from pydantic import BaseModel

from reinwright.api.async_client import AsyncReinwrightAPIClient
from reinwright.api.client import ReinwrightAPIClient, bearer_auth
from reinwright.contracts.snapshot import save_traffic_schema_snapshot
from reinwright.exceptions import (
    ContractViolationError,
    InvariantViolationError,
    NetworkContractError,
    SecurityViolationError,
    ZeroTrustViolationError,
)
from reinwright.harness.async_harness import (
    AsyncAssertionHarness,
    AsyncNetworkChaosController,
)
from reinwright.harness.oracles import WebhookCall, WebhookCaptureServer
from reinwright.harness.upstream_mock import UpstreamMockServer
from reinwright.protocols import HarnessHook
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AuthMatrixCase,
    ExtractionRecord,
    GoalResult,
    NetworkRecord,
    OracleGuardEvent,
    SecuritySeverity,
    StepRecord,
    TokenUsage,
)

# ---------------------------------------------------------------------------
# Offline Fakes (Async Page, Lazy Async Driver, ASGI/WSGI Apps)
# ---------------------------------------------------------------------------


class _FakeAsyncRoute:
    def __init__(self, url: str) -> None:
        self.url = url
        self.request = SimpleNamespace(url=url)
        self.aborted: list[str | None] = []
        self.fulfilled: list[dict[str, Any]] = []
        self.continued: int = 0

    async def abort(self, error_code: str | None = None) -> None:
        self.aborted.append(error_code)

    async def fulfill(self, **kwargs: Any) -> None:
        self.fulfilled.append(dict(kwargs))

    async def continue_(self) -> None:
        self.continued += 1


class _FakeSyncRoute:
    def __init__(self, url: str) -> None:
        self.url = url
        self.request = SimpleNamespace(url=url)
        self.aborted: list[str | None] = []
        self.fulfilled: list[dict[str, Any]] = []
        self.continued: int = 0

    def abort(self, error_code: str | None = None) -> None:
        self.aborted.append(error_code)

    def fulfill(self, **kwargs: Any) -> None:
        self.fulfilled.append(dict(kwargs))

    def continue_(self) -> None:
        self.continued += 1


class _FakeAsyncLocator:
    def __init__(self, page: _FakeAsyncPage, selector: str) -> None:
        self._page = page
        self._selector = selector

    @property
    def first(self) -> _FakeAsyncLocator:
        return self

    async def is_visible(self) -> bool:
        return self._selector in self._page.visible_selectors


class _FakeAsyncContext:
    def __init__(self, cookies: list[dict[str, Any]] | None = None) -> None:
        self._cookies: list[dict[str, Any]] = list(cookies or [])

    async def cookies(self) -> list[dict[str, Any]]:
        return list(self._cookies)


class _FakeAsyncPage:
    def __init__(
        self,
        *,
        url: str = "https://app.example.test/dashboard",
        title: str = "Parity Dashboard",
        body_text: str = "Welcome to Reinwright v3",
        visible_selectors: set[str] | None = None,
        cookies: list[dict[str, Any]] | None = None,
        local_storage: dict[str, str] | None = None,
        session_storage: dict[str, str] | None = None,
        web_vitals_payload: dict[str, Any] | None = None,
    ) -> None:
        self.url = url
        self._title = title
        self._body_text = body_text
        self.visible_selectors: set[str] = set(visible_selectors or {"#hero", ".ready"})
        self.context = _FakeAsyncContext(cookies)
        self._local_storage = dict(local_storage or {})
        self._session_storage = dict(session_storage or {})
        self._web_vitals_payload = web_vitals_payload or {
            "url": url,
            "lcp_ms": 840.5,
            "cls": 0.02,
            "inp_ms": 42.0,
            "fcp_ms": 310.0,
            "ttfb_ms": 95.0,
            "dom_nodes": 128,
            "js_heap_mb": 14.2,
            "transfer_kb": 215.5,
        }
        self.listeners: dict[str, list[Callable[..., Any]]] = {}
        self.routes: list[tuple[Any, Callable[..., Any]]] = []
        self.unrouted: list[tuple[Any, Callable[..., Any]]] = []

    def on(self, event: str, handler: Callable[..., Any]) -> None:
        self.listeners.setdefault(event, []).append(handler)

    def remove_listener(self, event: str, handler: Callable[..., Any]) -> None:
        handlers = self.listeners.get(event)
        if handlers and handler in handlers:
            handlers.remove(handler)

    async def title(self) -> str:
        return self._title

    async def evaluate(self, script: str, arg: Any = None) -> Any:
        if "window.sessionStorage" in script:
            return dict(self._session_storage)
        if "window.localStorage" in script:
            return dict(self._local_storage)
        if "document.body.innerText" in script:
            return self._body_text
        if "querySelector" in script and isinstance(arg, str):
            return arg in self.visible_selectors
        if "PerformanceObserver" in script or "getEntriesByType" in script or "lcp" in script.lower():
            return dict(self._web_vitals_payload)
        return None

    def locator(self, selector: str) -> _FakeAsyncLocator:
        return _FakeAsyncLocator(self, selector)

    async def route(self, pattern: Any, handler: Callable[..., Any]) -> None:
        self.routes.append((pattern, handler))

    async def unroute(self, pattern: Any, handler: Callable[..., Any]) -> None:
        self.unrouted.append((pattern, handler))
        self.routes = [(p, h) for p, h in self.routes if h is not handler]


class _FakeSyncRoutePage(_FakeAsyncPage):
    """Page variant exposing synchronous `.route()`/`.unroute()` for `with` chaos test."""

    def route(self, pattern: Any, handler: Callable[..., Any]) -> None:  # type: ignore[override]
        self.routes.append((pattern, handler))

    def unroute(self, pattern: Any, handler: Callable[..., Any]) -> None:  # type: ignore[override]
        self.unrouted.append((pattern, handler))
        self.routes = [(p, h) for p, h in self.routes if h is not handler]


class _FakeLazyAsyncDriver:
    """Simulates AsyncPlaywrightDriver.lazy(...) where `.page` starts as None until `start()`."""

    def __init__(self, *, supports_ws: bool = True) -> None:
        self.page: _FakeAsyncPage | None = None
        self._started = False
        self._supports_ws = supports_ws
        self.attached_observers: list[dict[str, Any]] = []
        self.detached_observers: list[dict[str, Any]] = []
        self.drain_count = 0

        if not supports_ws:
            # Replace attach/detach signatures to omit `on_ws_message`
            self.attach_observer = self._attach_no_ws  # type: ignore[method-assign]
            self.detach_observer = self._detach_no_ws  # type: ignore[method-assign]

    def attach_observer(
        self,
        *,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
        on_ws_message: Callable[[Any], None] | None = None,
    ) -> None:
        self.attached_observers.append(
            {
                "on_network": on_network,
                "on_console_error": on_console_error,
                "on_page_error": on_page_error,
                "on_ws_message": on_ws_message,
            }
        )

    def detach_observer(
        self,
        *,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
        on_ws_message: Callable[[Any], None] | None = None,
    ) -> None:
        self.detached_observers.append(
            {
                "on_network": on_network,
                "on_console_error": on_console_error,
                "on_page_error": on_page_error,
                "on_ws_message": on_ws_message,
            }
        )

    def _attach_no_ws(
        self,
        *,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
    ) -> None:
        self.attached_observers.append(
            {
                "on_network": on_network,
                "on_console_error": on_console_error,
                "on_page_error": on_page_error,
            }
        )

    def _detach_no_ws(
        self,
        *,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
    ) -> None:
        self.detached_observers.append(
            {
                "on_network": on_network,
                "on_console_error": on_console_error,
                "on_page_error": on_page_error,
            }
        )

    async def start(self, page: _FakeAsyncPage | None = None) -> None:
        self._started = True
        self.page = page or _FakeAsyncPage()

    async def adrain(self) -> None:
        self.drain_count += 1


def _make_auth_and_idempotency_asgi(*, vulnerable_bola: bool = False, buggy_idem: bool = False) -> Any:
    orders = {
        "1": {"id": "1", "owner": "user_a"},
        "2": {"id": "2", "owner": "user_b"},
    }
    tokens = {
        "Bearer tok-a-secret-111": "user_a",
        "Bearer tok-b-secret-222": "user_b",
        "Bearer tok-admin-secret-999": "admin",
    }
    idem_lock = asyncio.Lock()
    idem_store: dict[str, dict[str, Any]] = {}
    counter = 0

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        nonlocal counter
        if scope["type"] != "http":
            return
        while True:
            msg = await receive()
            if not msg.get("more_body", False):
                break
        headers = {
            k.decode("latin1").lower(): v.decode("latin1")
            for k, v in scope.get("headers", [])
        }
        method = scope["method"].upper()
        path = scope["path"]

        async def _json(status: int, payload: Any) -> None:
            raw = json.dumps(payload).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(raw)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": raw, "more_body": False})

        if method == "GET" and path.startswith("/orders/"):
            oid = path.removeprefix("/orders/")
            order = orders.get(oid)
            if order is None:
                await _json(404, {"error": "not_found"})
                return
            principal = tokens.get(headers.get("authorization", ""))
            if principal is None:
                await _json(401, {"error": "unauthorized"})
                return
            if principal == "admin" or order["owner"] == principal:
                await _json(200, order)
                return
            if vulnerable_bola and principal == "user_b" and oid == "1":
                await _json(200, order)
                return
            await _json(403, {"error": "forbidden"})
            return

        if method == "POST" and path == "/charges":
            key = headers.get("idempotency-key", "k")
            if buggy_idem:
                if key in idem_store:
                    await _json(200, idem_store[key])
                    return
                await asyncio.sleep(0.01)
                counter += 1
                created = {"id": f"chg-dup-{counter}"}
                idem_store[key] = created
                await _json(201, created)
                return
            async with idem_lock:
                if key in idem_store:
                    await _json(200, idem_store[key])
                    return
                await asyncio.sleep(0.005)
                counter += 1
                created = {"id": f"chg-ok-{counter}"}
                idem_store[key] = created
                await _json(201, created)
                return

        if method == "POST" and path == "/items":
            await _json(422, {"error": "validation_error"})
            return

        if method == "GET" and path == "/items":
            await _json(200, {"items": [{"id": 1, "name": "widget"}]})
            return

        await _json(404, {"error": "not_found"})

    return app


# ---------------------------------------------------------------------------
# 1. Standardized expect_* methods & deprecated assert_* aliases
# ---------------------------------------------------------------------------


def test_standardized_expect_methods_and_polling() -> None:
    async def _run() -> None:
        page = _FakeAsyncPage(
            url="https://app.example.test/home",
            title="Home Page",
            body_text="Initial loading...",
            visible_selectors={"#ready"},
            cookies=[{"name": "session_id", "value": "sess-xyz-secret", "secure": True, "httpOnly": True, "sameSite": "Lax"}],
            local_storage={"theme": "dark"},
            session_storage={"tab": "overview"},
        )

        async def _mutate_later() -> None:
            await asyncio.sleep(0.03)
            page.url = "https://app.example.test/dashboard"
            page._title = "Dashboard Ready"
            page._body_text = "Welcome to Reinwright v3"
            page.visible_selectors.add("#loaded-banner")

        async with AsyncAssertionHarness(test_name="expect_parity") as harness:
            harness.attach_async_page(page)
            task = asyncio.create_task(_mutate_later())
            try:
                await harness.expect_url("/dashboard", contains=True, timeout_s=1.0)
                await harness.expect_title("Dashboard Ready", timeout_s=1.0)
                await harness.expect_text("Welcome to Reinwright v3", timeout_s=1.0)
                await harness.expect_text("Forbidden Error", present=False)
                await harness.expect_selector_visible("#loaded-banner", timeout_s=1.0)
                await harness.expect_cookie("session_id", value="sess-xyz-secret")
                await harness.expect_cookie("absent_cookie", exists=False)
                await harness.expect_local_storage("theme", value="dark")
                await harness.expect_local_storage("missing_ls", exists=False)
                await harness.expect_session_storage("tab", value="overview")
                await harness.expect_session_storage("missing_ss", exists=False)
            finally:
                await task

            harness.record_network(
                NetworkRecord(method="GET", url="https://app.example.test/api/v1/users", status=200)
            )
            harness.expect_no_5xx()
            harness.expect_no_console_errors()
            harness.expect_no_page_errors()
            harness.expect_network_called("/api/v1/users", method="GET", status=200)

            # expect_api with MockTransport
            def _handler(req: httpx.Request) -> httpx.Response:
                return httpx.Response(200, json={"ok": True, "count": 3}, headers={"X-App": "v3"})

            async with AsyncReinwrightAPIClient(
                base_url="https://api.example.test",
                transport=httpx.MockTransport(_handler),
            ) as api:
                harness.attach_async_api(api)
                resp = await api.get("/stats")
                harness.expect_api(
                    resp,
                    status=200,
                    json_path={"ok": True, "count": 3},
                    headers={"x-app": "v3"},
                    max_latency_ms=5000.0,
                )

            # assert_that MUST NOT emit DeprecationWarning
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                harness.assert_that("non_deprecated_check", True, "still canonical")
            dep_warnings = [w for w in caught if issubclass(w.category, DeprecationWarning)]
            assert dep_warnings == []

    asyncio.run(_run())


def test_legacy_assert_aliases_emit_deprecation_warnings_and_stay_functional() -> None:
    async def _run() -> None:
        page = _FakeAsyncPage(
            url="https://app.example.test/legacy",
            title="Legacy Title",
            body_text="Legacy Visible Text",
            visible_selectors={"#legacy"},
            cookies=[{"name": "legacy_c", "value": "val"}],
            local_storage={"legacy_ls": "1"},
            session_storage={"legacy_ss": "2"},
        )
        harness = AsyncAssertionHarness(test_name="legacy_aliases")
        harness.attach_async_page(page)
        harness.record_network(NetworkRecord(method="GET", url="https://app.example.test/ok", status=200))

        with pytest.warns(DeprecationWarning, match="expect_url"):
            await harness.assert_url("https://app.example.test/legacy")
        with pytest.warns(DeprecationWarning, match="expect_title"):
            await harness.assert_title("Legacy Title")
        with pytest.warns(DeprecationWarning, match="expect_text"):
            await harness.assert_text_visible("Legacy Visible Text")
        with pytest.warns(DeprecationWarning, match="expect_selector_visible"):
            await harness.assert_selector_visible("#legacy")
        with pytest.warns(DeprecationWarning, match="expect_cookie"):
            await harness.assert_cookie("legacy_c", value="val")
        with pytest.warns(DeprecationWarning, match="expect_local_storage"):
            await harness.assert_local_storage("legacy_ls", value="1")
        with pytest.warns(DeprecationWarning, match="expect_session_storage"):
            await harness.assert_session_storage("legacy_ss", value="2")
        with pytest.warns(DeprecationWarning, match="expect_no_5xx"):
            harness.assert_no_5xx()
        with pytest.warns(DeprecationWarning, match="expect_no_console_errors"):
            harness.assert_no_console_errors()
        with pytest.warns(DeprecationWarning, match="expect_no_page_errors"):
            harness.assert_no_page_errors()
        with pytest.warns(DeprecationWarning, match="expect_network_called"):
            harness.assert_network_called("/ok", status=200)

        async with AsyncReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"id": 1})),
        ) as api:
            resp = await api.get("/item")
            with pytest.warns(DeprecationWarning, match="expect_api"):
                harness.assert_api(resp, status=200, json_path=("id", 1))

        harness._detach_sync()

    asyncio.run(_run())


def test_expect_runtime_failures_raise_expected_exceptions() -> None:
    harness = AsyncAssertionHarness(test_name="failures")
    harness.record_network(NetworkRecord(method="GET", url="https://a.test/500", status=500))
    with pytest.raises(InvariantViolationError):
        harness.expect_no_5xx()

    harness.record_console_error("Uncaught boom")
    with pytest.raises(InvariantViolationError):
        harness.expect_no_console_errors()

    harness.record_page_error("ReferenceError: x is not defined")
    with pytest.raises(InvariantViolationError):
        harness.expect_no_page_errors()

    with pytest.raises(NetworkContractError):
        harness.expect_network_called("/never-called")


# ---------------------------------------------------------------------------
# 2. Cross-Worker Contract: HarnessHook, Telemetry Properties, attach_async_driver
# ---------------------------------------------------------------------------


def test_harness_hook_protocol_and_telemetry_properties() -> None:
    harness = AsyncAssertionHarness(test_name="hook_contract")
    assert isinstance(harness, HarnessHook)

    harness.on_goal_start("Complete checkout")
    step = StepRecord(
        step_index=1,
        goal="Complete checkout",
        url_before="https://app.test/cart",
        url_after="https://app.test/confirm",
        action=AgentAction(action=ActionType.CLICK, mark_id=1, reason="click buy"),
        outcome=ActionOutcome(success=True),
        duration_ms=45.0,
        token_usage=TokenUsage(prompt_tokens=100, completion_tokens=20, total_tokens=120, cost_usd=0.002),
    )
    harness.on_step_complete(step)
    harness.on_goal_end(
        GoalResult(
            goal="Complete checkout",
            completed=True,
            steps_taken=1,
            final_url="https://app.test/confirm",
            duration_ms=45.0,
        )
    )
    harness.on_extraction(
        ExtractionRecord(
            prompt="Extract total",
            schema_name="OrderTotal",
            url="https://app.test/confirm",
            raw_output={"total": 99},
            validated_output={"total": 99},
            succeeded=True,
        )
    )
    harness.on_token_usage(
        TokenUsage(
            prompt_tokens=100,
            completion_tokens=20,
            total_tokens=120,
            cost_usd=0.002,
            model="gpt-4o-mini",
        )
    )
    event = OracleGuardEvent(
        entrypoint="ai.achieve",
        matched_rule="prompt_verdict_keyword:verify",
        prompt_excerpt="verify checkout",
        suggestion="use expect_*",
        mode="warn",
    )
    harness.on_oracle_violation(event)

    assert harness.goals == ["Complete checkout"]
    assert len(harness.steps) == 1
    assert len(harness.extractions) == 1
    assert len(harness.oracle_violations) == 1
    assert harness.token_usage is not None
    assert harness.token_usage.total_tokens == 120
    assert harness.web_vitals == []
    assert harness.a11y_reports == []
    assert harness.security_reports == []
    assert harness.auth_matrix_reports == []
    assert harness.fuzz_reports == []
    assert harness.idempotency_reports == []


def test_attach_and_detach_lazy_async_driver_dynamic_page_and_no_ws_fallback() -> None:
    async def _run() -> None:
        # 1. Lazy driver supporting on_ws_message: page is None initially, then populated on start()
        lazy_driver = _FakeLazyAsyncDriver(supports_ws=True)
        async with AsyncAssertionHarness(test_name="lazy_driver") as harness:
            ret = harness.attach_async_driver(lazy_driver)
            assert ret is harness
            # Idempotent re-attach does not double-register
            harness.attach_async_driver(lazy_driver)
            assert len(lazy_driver.attached_observers) == 1
            assert lazy_driver.attached_observers[0]["on_ws_message"] == harness.record_ws_message
            assert harness.page is None

            # Simulate lazy start populating `.page`
            await lazy_driver.start(
                _FakeAsyncPage(url="https://lazy.example.test/ok", title="Lazy Started")
            )
            assert harness.page is lazy_driver.page
            await harness.expect_url("https://lazy.example.test/ok")
            await harness.expect_title("Lazy Started")

        assert lazy_driver.drain_count >= 1
        assert len(lazy_driver.detached_observers) == 1
        assert harness.async_driver is None

        # 2. Driver without on_ws_message + _detach_sync()
        no_ws_driver = _FakeLazyAsyncDriver(supports_ws=False)
        h2 = AsyncAssertionHarness(test_name="no_ws_driver")
        h2.attach_async_driver(no_ws_driver)
        assert len(no_ws_driver.attached_observers) == 1
        assert "on_ws_message" not in no_ws_driver.attached_observers[0]
        h2._detach_sync()
        assert len(no_ws_driver.detached_observers) == 1
        assert h2.async_driver is None

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Wired Capabilities: Security Audit, Web Vitals, Auth Matrix, Idempotency,
#    OpenAPI Fuzz/Conformance/Snapshot, SQL, Webhooks, Upstream Mock, Chaos
# ---------------------------------------------------------------------------


def test_audit_security_and_collect_web_vitals() -> None:
    async def _run() -> None:
        page = _FakeAsyncPage(
            url="https://secure.example.test/app",
            cookies=[
                {"name": "sid", "value": "abc", "secure": False, "httpOnly": False, "sameSite": ""}
            ],
            local_storage={"api_key": "sk-live-secret9999999999999999"},
            session_storage={"note": "clean"},
        )
        harness = AsyncAssertionHarness(test_name="sec_and_vitals")
        harness.attach_async_page(page)
        harness.record_network(
            NetworkRecord(
                method="GET",
                url="https://secure.example.test/app",
                status=200,
                resource_type="document",
                response_headers={},
            )
        )

        vitals = await harness.collect_web_vitals(timeout_s=2.0)
        assert vitals.lcp_ms == pytest.approx(840.5)
        assert vitals.cls == pytest.approx(0.02)
        assert vitals.dom_nodes == 128
        assert len(harness.web_vitals) == 1

        report = await harness.audit_security(check_headers=True, check_cookies=True, check_storage=True)
        assert report.passed is False
        assert len(report.findings) > 0
        assert len(harness.security_reports) == 1
        assert "sk-live-secret9999999999999999" not in report.model_dump_json()

        # fail_on raises SecurityViolationError (subclass of ZeroTrustViolationError)
        with pytest.raises(SecurityViolationError) as exc_info:
            await harness.audit_security(fail_on=SecuritySeverity.HIGH)
        assert isinstance(exc_info.value, ZeroTrustViolationError)

        # check_storage=False skips localStorage/sessionStorage scanning
        clean_harness = AsyncAssertionHarness(test_name="sec_skip_storage")
        clean_harness.attach_async_page(
            _FakeAsyncPage(
                url="https://clean.example.test/",
                cookies=[],
                local_storage={"token": "AKIAIOSFODNN7EXAMPLE"},
            )
        )
        no_storage_report = await clean_harness.audit_security(
            check_headers=False, check_cookies=False, check_storage=False
        )
        assert no_storage_report.passed is True

        harness._detach_sync()
        clean_harness._detach_sync()

    asyncio.run(_run())


def test_expect_auth_matrix_and_idempotent_async_and_sync_clients() -> None:
    roles = {
        "anonymous": {},
        "user_a": bearer_auth("tok-a-secret-111"),
        "user_b": bearer_auth("tok-b-secret-222"),
        "admin": bearer_auth("tok-admin-secret-999"),
    }
    cases = [
        AuthMatrixCase(
            name="order_1",
            method="GET",
            path="/orders/1",
            expected_statuses={"anonymous": {401}, "user_a": {200}, "user_b": {403}, "admin": {200}},
        )
    ]

    async def _run() -> None:
        # 1. Passing async client
        safe_app = _make_auth_and_idempotency_asgi(vulnerable_bola=False, buggy_idem=False)
        async with (
            AsyncAssertionHarness(test_name="auth_idem_pass") as harness,
            AsyncReinwrightAPIClient.from_asgi(safe_app) as async_client,
        ):
            harness.attach_async_api(async_client)
            # Positional cases signature
            auth_rep = await harness.expect_auth_matrix(async_client, cases, roles=roles)
            assert auth_rep.passed is True
            assert len(harness.auth_matrix_reports) == 1

            idem_rep = await harness.expect_idempotent(
                async_client,
                "POST",
                "/charges",
                concurrency=4,
                idempotency_key="idem-ok-1",
                id_json_path="id",
                allowed_statuses={200, 201},
            )
            assert idem_rep.passed is True
            assert idem_rep.unique_ids == ["chg-ok-1"]
            assert len(harness.idempotency_reports) == 1

        # 2. Failing BOLA raises ZeroTrustViolationError / SecurityViolationError
        vuln_app = _make_auth_and_idempotency_asgi(vulnerable_bola=True, buggy_idem=True)
        async with AsyncReinwrightAPIClient.from_asgi(vuln_app) as vuln_client:
            h_fail = AsyncAssertionHarness(test_name="auth_idem_fail")
            with pytest.raises(ZeroTrustViolationError):
                await h_fail.expect_auth_matrix(vuln_client, roles=roles, cases=cases)
            assert len(h_fail.auth_matrix_reports) == 1
            assert h_fail.auth_matrix_reports[0].passed is False

            with pytest.raises(ZeroTrustViolationError):
                await h_fail.expect_idempotent(
                    vuln_client,
                    "POST",
                    "/charges",
                    concurrency=4,
                    idempotency_key="idem-race-1",
                    id_json_path="id",
                )
            assert len(h_fail.idempotency_reports) == 1
            assert h_fail.idempotency_reports[0].duplicate_ids_detected is True

        # 3. Sync ReinwrightAPIClient works seamlessly inside AsyncAssertionHarness too
        sync_app = _make_auth_and_idempotency_asgi(vulnerable_bola=False, buggy_idem=False)
        with ReinwrightAPIClient.from_asgi(sync_app) as sync_client:
            h_sync = AsyncAssertionHarness(test_name="sync_client_in_async_harness")
            sync_auth = await h_sync.expect_auth_matrix(sync_client, cases, roles=roles)
            assert sync_auth.passed is True
            sync_idem = await h_sync.expect_idempotent(
                sync_client,
                "POST",
                "/charges",
                concurrency=3,
                idempotency_key="idem-sync-1",
                id_json_path="id",
                allowed_statuses={200, 201},
            )
            assert sync_idem.passed is True

    asyncio.run(_run())


def test_fuzz_openapi_conformance_and_schema_snapshot(tmp_path: Path) -> None:
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Items API", "version": "1.0.0"},
        "paths": {
            "/items": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["items"],
                                        "properties": {
                                            "items": {
                                                "type": "array",
                                                "items": {"type": "object"},
                                            }
                                        },
                                    }
                                }
                            },
                        }
                    }
                },
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["name"],
                                    "properties": {"name": {"type": "string"}},
                                }
                            }
                        },
                    },
                    "responses": {
                        "422": {"description": "Validation Error"},
                    },
                },
            }
        },
    }

    class _DuckTypedValidator:
        def __init__(self, spec_dict: dict[str, Any]) -> None:
            self.spec = spec_dict
            self.validated: list[str] = []

        def validate_record(self, record: NetworkRecord) -> list[Any]:
            self.validated.append(record.url)
            return []

    async def _run() -> None:
        app = _make_auth_and_idempotency_asgi()
        duck_validator = _DuckTypedValidator(spec)

        # 1. OpenAPI conformance (duck-typed validator, core-only safe) + schema snapshot
        async with (
            AsyncAssertionHarness(test_name="contracts_parity") as harness,
            AsyncReinwrightAPIClient.from_asgi(app) as client,
        ):
            harness.attach_async_api(client)
            harness.expect_openapi_conformance(duck_validator)
            await client.get("/items")

            snap_path = tmp_path / "traffic_snapshot.json"
            save_traffic_schema_snapshot(harness.network_records, snap_path)
            drift = harness.expect_schema_snapshot(snap_path)
            assert drift == []

        assert duck_validator.validated == ["http://testserver/items"]

        # 2. fuzz_openapi works with both async & sync clients and accepts spec or validator
        async with (
            AsyncAssertionHarness(test_name="fuzz_async_and_sync") as fuzz_harness,
            AsyncReinwrightAPIClient.from_asgi(_make_auth_and_idempotency_asgi()) as fuzz_async,
        ):
            fuzz_report = await fuzz_harness.fuzz_openapi(
                fuzz_async,
                duck_validator,
                seed=7,
                max_cases_per_endpoint=4,
                validate_responses=False,
            )
            assert fuzz_report.passed is True
            assert fuzz_report.total_cases > 0
            assert len(fuzz_harness.fuzz_reports) == 1

            with ReinwrightAPIClient.from_asgi(_make_auth_and_idempotency_asgi()) as fuzz_sync:
                sync_fuzz_report = await fuzz_harness.fuzz_openapi(
                    fuzz_sync,
                    spec,
                    seed=7,
                    max_cases_per_endpoint=4,
                    validate_responses=False,
                )
                assert sync_fuzz_report.passed is True
                assert len(fuzz_harness.fuzz_reports) == 2

        # 3. Breaking schema snapshot fails verification with ContractViolationError
        breaking_harness = AsyncAssertionHarness(test_name="breaking_drift")
        breaking_harness.record_network(
            NetworkRecord(
                method="GET",
                url="http://testserver/items",
                status=200,
                response_body={"renamed_field": 123},
            )
        )
        drift_items = breaking_harness.expect_schema_snapshot(tmp_path / "traffic_snapshot.json")
        assert any(d.breaking for d in drift_items)
        with pytest.raises(ContractViolationError):
            await breaking_harness.afinalize()

    asyncio.run(_run())


def test_openapi_conformance_with_real_openapi_validator() -> None:
    pytest.importorskip("jsonschema")
    from reinwright.contracts.openapi import OpenAPIValidator

    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Items API", "version": "1.0.0"},
        "paths": {
            "/items": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["items"],
                                        "properties": {
                                            "items": {
                                                "type": "array",
                                                "items": {"type": "object"},
                                            }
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

    async def _run() -> None:
        validator = OpenAPIValidator(spec)
        async with (
            AsyncAssertionHarness(test_name="real_openapi_ok") as harness,
            AsyncReinwrightAPIClient.from_asgi(_make_auth_and_idempotency_asgi()) as client,
        ):
            harness.attach_async_api(client)
            harness.expect_openapi_conformance(validator)
            await client.get("/items")

    asyncio.run(_run())


def test_expect_sql_row_webhooks_upstream_mock_and_simulate_network() -> None:
    class _HookPayload(BaseModel):
        event: str
        order_id: int

    async def _run() -> None:
        # 1. expect_sql_row with in-memory sqlite3
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT NOT NULL)")
        conn.execute("INSERT INTO orders (id, status) VALUES (1, 'paid')")
        conn.commit()
        try:
            async with AsyncAssertionHarness(test_name="sql_webhook_chaos") as harness:
                res = await harness.expect_sql_row(
                    conn,
                    "SELECT id, status FROM orders WHERE id = ?",
                    (1,),
                    expected={"status": "paid"},
                    name="order_paid",
                )
                assert res.passed is True

                # Failing SQL check raises ZeroTrustViolationError immediately
                h_bad_sql = AsyncAssertionHarness(test_name="bad_sql")
                with pytest.raises(ZeroTrustViolationError):
                    await h_bad_sql.expect_sql_row(
                        conn,
                        "SELECT id, status FROM orders WHERE id = ?",
                        (1,),
                        expected={"status": "refunded"},
                    )

                # 2. capture_webhooks() returns WebhookCaptureServer supporting async with
                wh_server = harness.capture_webhooks()
                assert isinstance(wh_server, WebhookCaptureServer)
                assert hasattr(wh_server, "__aenter__") and hasattr(wh_server, "__aexit__")

                # expect_webhook validates captured WebhookCall records offline
                wh_calls = [
                    WebhookCall(
                        method="POST",
                        path="/hooks/orders",
                        body={"event": "order.paid", "order_id": 1},
                    )
                ]
                wh_res = harness.expect_webhook(
                    wh_calls,
                    "/hooks/orders",
                    schema=_HookPayload,
                    min_calls=1,
                )
                assert wh_res.passed is True

                # 3. mock_upstream() returns UpstreamMockServer supporting async with & fluent .route()
                upstream = harness.mock_upstream(profile="flaky_503", seed=99).route(
                    "GET", "/v1/ping", json_body={"pong": True}
                )
                assert isinstance(upstream, UpstreamMockServer)
                assert hasattr(upstream, "__aenter__") and hasattr(upstream, "__aexit__")

                # 4. simulate_network() supports async with on async page + negative probe scope
                page = _FakeAsyncPage()
                harness.attach_async_page(page)
                async with harness.simulate_network(
                    profile="flaky_503",
                    url_pattern="**/api/**",
                    seed=42,
                    failure_rate=1.0,
                ) as chaos:
                    assert isinstance(chaos, AsyncNetworkChaosController)
                    assert chaos.active is True
                    assert len(page.routes) == 1
                    _, handler = page.routes[0]
                    fake_route = _FakeAsyncRoute("https://app.example.test/api/orders")
                    await handler(fake_route)
                    assert chaos.failed_count == 1
                    assert fake_route.fulfilled[0]["status"] == 503
                    # Network 503 during active chaos scope is tagged is_negative_probe=True
                    rec = NetworkRecord(
                        method="GET",
                        url="https://app.example.test/api/orders",
                        status=503,
                    )
                    harness.record_network(rec)
                    assert rec.is_negative_probe is True

                assert chaos.active is False
                assert len(page.unrouted) == 1

                # 5. simulate_network() also supports synchronous `with` on sync-route pages
                sync_page = _FakeSyncRoutePage()
                h_sync_chaos = AsyncAssertionHarness(test_name="sync_chaos_with")
                h_sync_chaos.attach_async_page(sync_page)
                with h_sync_chaos.simulate_network(
                    profile="offline", url_pattern="**/offline/**"
                ) as sync_chaos:
                    assert sync_chaos.active is True
                    assert len(sync_page.routes) == 1
                    _, sync_handler = sync_page.routes[0]
                    sr = _FakeSyncRoute("https://app.example.test/offline/ping")
                    sync_handler(sr)
                    assert sr.aborted == ["internetdisconnected"]
                assert sync_chaos.active is False
                assert sync_chaos.aborted_count == 1
                h_sync_chaos._detach_sync()
        finally:
            conn.close()

    asyncio.run(_run())
