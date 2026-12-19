"""Offline & live local-server tests for the Drop-In Playwright Zero-Trust Bridge."""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
import xml.etree.ElementTree as ET
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from reinwright.audits.a11y import A11Y_AUDIT_JS
from reinwright.exceptions import InvariantViolationError
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.playwright_bridge import (
    PlaywrightZeroTrustBridge,
    attach_playwright_page,
)
from reinwright.perf.web_vitals import WEB_VITALS_JS
from reinwright.reporter.html_report import HTMLReportSink
from reinwright.reporter.junit import JUnitXMLSink
from reinwright.reporter.sarif import SARIFSink
from reinwright.types import A11yImpact, InvariantConfig
from tests.conftest import FakeBrowserDriver
from tests.fakes import FakeContext, FakePage

pytest_plugins = ["pytester"]


# ---------------------------------------------------------------------------
# Minimal fake Playwright Page for 100% offline deterministic tests
# ---------------------------------------------------------------------------


class _BridgeFakePage(FakePage):
    """FakePage preconfigured with Web Vitals, a11y, localStorage, and body text dispatch."""

    def __init__(
        self,
        *,
        url: str = "https://app.example.com/dashboard",
        title: str = "Example Dashboard",
        body_text: str = "Welcome to Dashboard",
        html: str = "<html lang='en'><body><h1>Welcome to Dashboard</h1></body></html>",
        cookies: list[dict[str, Any]] | None = None,
        local_storage: dict[str, str] | None = None,
        vitals_payload: dict[str, Any] | None = None,
        a11y_findings: list[dict[str, Any]] | None = None,
    ) -> None:
        self._vitals_payload = dict(
            vitals_payload
            if vitals_payload is not None
            else {
                "url": url,
                "lcp_ms": 920.0,
                "cls": 0.02,
                "inp_ms": 40.0,
                "fcp_ms": 410.0,
                "ttfb_ms": 110.0,
                "dom_nodes": 48,
                "js_heap_mb": 12.5,
                "transfer_kb": 180.0,
            }
        )
        self._a11y_findings = list(a11y_findings or [])
        super().__init__(
            url=url,
            title=title,
            body_text=body_text,
            html=html,
            context=FakeContext(cookies),
            local_storage=local_storage,
            eval_handler=self._dispatch_eval,
        )

    def _dispatch_eval(self, script: str, _arg: Any = None) -> Any:
        if script == WEB_VITALS_JS or "largest-contentful-paint" in script:
            return dict(self._vitals_payload)
        if "axe.run(" in script:
            violations = [
                {
                    "id": item.get("rule_id", "unknown"),
                    "impact": item.get("impact", "serious"),
                    "tags": ["wcag2a"],
                    "help": item.get("message", "Accessibility violation"),
                    "helpUrl": item.get("help_url", ""),
                    "nodes": [
                        {
                            "target": [item.get("selector", "")],
                            "html": item.get("html_snippet", ""),
                            "failureSummary": item.get("message", ""),
                        }
                    ],
                }
                for item in self._a11y_findings
            ]
            return {
                "url": self.url,
                "violations": violations,
                "passes": [{"id": "document-title", "nodes": []}],
            }
        if script == A11Y_AUDIT_JS or "html-has-lang" in script:
            return {"url": self.url, "findings": list(self._a11y_findings)}
        if "window.localStorage" in script:
            return dict(self._local_storage)
        if "document.body.innerText" in script:
            return self._body_text
        return None

    def emit_response(
        self,
        url: str,
        *,
        status: int = 200,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: str | None = None,
        resource_type: str = "fetch",
    ) -> None:
        resp_headers = dict(headers or {"content-type": "application/json"})
        request = SimpleNamespace(
            method=method,
            url=url,
            resource_type=resource_type,
            headers={},
            post_data=None,
        )
        response = SimpleNamespace(
            request=request,
            url=url,
            status=status,
            headers=resp_headers,
            text=lambda: body if body is not None else "{}",
        )
        self.emit("request", request)
        self.emit("response", response)

    def emit_console_error(self, text: str) -> None:
        self.emit("console", SimpleNamespace(type="error", text=text))

    def emit_console_log(self, text: str) -> None:
        self.emit("console", SimpleNamespace(type="log", text=text))

    def emit_page_error(self, message: str) -> None:
        self.emit("pageerror", RuntimeError(message))

    def emit_websocket_message(self, ws_url: str, payload: str, direction: str = "received") -> None:
        ws_handlers: dict[str, list[Callable[..., Any]]] = {}

        def _ws_on(evt: str, fn: Callable[..., Any]) -> None:
            ws_handlers.setdefault(evt, []).append(fn)

        ws = SimpleNamespace(url=ws_url, on=_ws_on)
        self.emit("websocket", ws)
        event_name = "framesent" if direction == "sent" else "framereceived"
        for fn in ws_handlers.get(event_name, ()):
            fn(payload)


_FakePlaywrightPage = _BridgeFakePage


_SECURE_HEADERS = {
    "content-type": "application/json",
    "strict-transport-security": "max-age=63072000; includeSubDomains",
    "content-security-policy": "default-src 'self'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
}


# ---------------------------------------------------------------------------
# Unit tests: PlaywrightZeroTrustBridge & AssertionHarness.attach()
# ---------------------------------------------------------------------------


class TestPlaywrightZeroTrustBridge:
    def test_catches_5xx_pageerror_and_console_error_with_zero_llm_cost(self) -> None:
        page = _FakePlaywrightPage()
        harness = AssertionHarness(test_name="test_dropin_errors")

        returned = harness.attach(page)
        assert returned is harness
        assert harness.playwright_bridge is not None
        assert harness.playwright_bridge.page is page
        assert harness.playwright_bridge.attached is True

        # Non-error console messages are ignored
        page.emit_console_log("info log should be ignored")
        # Real runtime failures are captured deterministically
        page.emit_response("https://app.example.com/api/orders", status=503, method="POST")
        page.emit_console_error("TypeError: Cannot read properties of undefined")
        page.emit_page_error("Uncaught ReferenceError: brokenFn is not defined")

        with pytest.raises(InvariantViolationError) as exc_info:
            harness.verify()

        rules = {v.rule for v in exc_info.value.violations}
        assert {"no_5xx", "no_console_errors", "no_page_errors"}.issubset(rules)
        assert harness.token_usage is None
        evidence = harness.build_evidence()
        assert evidence.token_usage is None

        # Detaching removes Reinwright listeners and NEVER closes user's page/context
        bridge = harness.playwright_bridge
        assert bridge is not None
        bridge.detach()
        assert bridge.attached is False
        assert harness.playwright_bridge is None
        assert page.closed is False
        assert page.context.closed is False
        assert all(len(handlers) == 0 for handlers in page.listeners.values())

        # Events after detach are not recorded
        before_console = len(harness.console_errors)
        page.emit_console_error("post-detach error ignored")
        assert len(harness.console_errors) == before_console

    def test_context_manager_and_idempotent_attach(self) -> None:
        page = _FakePlaywrightPage()
        harness = AssertionHarness(test_name="test_idempotent")

        with PlaywrightZeroTrustBridge(page, harness) as bridge:
            assert bridge.attached is True
            assert bridge.harness is harness
            assert bridge.driver.page is page

            # Re-attaching is idempotent (no duplicate listeners or events)
            bridge.attach()
            harness.attach(page)
            attach_playwright_page(page, harness)

            page.emit_console_error("single console error")
            assert len(harness.console_errors) == 1

        # Exited context manager -> detached, page still open
        assert bridge.attached is False
        assert page.closed is False
        assert page.context.closed is False

    def test_preserves_custom_invariants_and_supports_overrides(self) -> None:
        page = _FakePlaywrightPage()

        # Pre-customized invariants must not be clobbered by default_invariants=True
        harness_pre = AssertionHarness(
            test_name="test_pre_custom",
            invariants=InvariantConfig(no_console_errors=False),
        )
        harness_pre.attach(page)
        assert harness_pre.invariant_config.no_console_errors is False
        assert harness_pre.invariant_config.no_5xx is True

        # Calling invariants() before attach() is also preserved
        page2 = _FakePlaywrightPage()
        harness_fluent = AssertionHarness(test_name="test_fluent_pre")
        harness_fluent.invariants(no_page_errors=False)
        harness_fluent.attach(page2)
        assert harness_fluent.invariant_config.no_page_errors is False

        # Explicit overrides via attach(page, ...) apply cleanly
        page3 = _FakePlaywrightPage()
        harness_override = AssertionHarness(test_name="test_override")
        harness_override.attach(page3, no_4xx=True, no_5xx=True)
        assert harness_override.invariant_config.no_4xx is True
        assert harness_override.invariant_config.no_5xx is True

    def test_attach_delegates_when_passed_existing_browser_driver(self) -> None:
        driver = FakeBrowserDriver(url="https://app.example.com/items", page_text="Items Ready")
        harness = AssertionHarness(test_name="test_driver_delegate")

        result = harness.attach(driver, no_4xx=True)
        assert result is harness
        assert harness.playwright_bridge is None
        assert harness.invariant_config.no_4xx is True
        assert harness.expect_url("app.example.com/items").passed is True
        assert harness.expect_text("Items Ready").passed is True

    def test_full_pillars_and_html_junit_sarif_reports_at_zero_cost(self, tmp_path: Path) -> None:
        page = _FakePlaywrightPage(
            url="https://app.example.com/checkout",
            title="Checkout — Demo",
            body_text="Order Summary: Total $42.00",
            cookies=[
                {
                    "name": "session_id",
                    "value": "abc",
                    "secure": True,
                    "httpOnly": True,
                    "sameSite": "Strict",
                }
            ],
            local_storage={"theme": "dark"},
        )
        harness = AssertionHarness(test_name="test_dropin_full_pillars")
        harness.attach(page).invariants(
            no_5xx=True,
            no_page_errors=True,
            no_console_errors=True,
            max_lcp_ms=2500.0,
            no_a11y_violations=True,
            require_security_headers=True,
            no_secret_leaks=True,
            https_only=True,
            secure_cookies=True,
        )
        harness.expect_network("/api/checkout", method="POST", status=201)
        harness.expect_ws_message("wss://app.example.com/ws", min_messages=1)

        page.emit_response(
            "https://app.example.com/api/checkout",
            status=201,
            method="POST",
            headers=_SECURE_HEADERS,
            body='{"order_id": "ord-1"}',
        )
        page.emit_websocket_message(
            "wss://app.example.com/ws",
            '{"event": "order_confirmed"}',
            direction="received",
        )

        assert harness.expect_url("/checkout").passed is True
        assert harness.expect_title("Checkout").passed is True
        assert harness.expect_text("Order Summary").passed is True
        assert harness.expect_cookie("session_id", value="abc").passed is True
        assert harness.expect_local_storage("theme", value="dark").passed is True

        vitals = harness.collect_web_vitals()
        a11y = harness.audit_a11y(min_impact=A11yImpact.SERIOUS)
        sec = harness.audit_security()

        assert vitals.lcp_ms == 920.0
        assert a11y.passed is True
        assert sec.passed is True

        report = harness.verify()
        assert report.passed is True
        assert harness.token_usage is None

        evidence = harness.build_evidence(
            metadata={"mode": "drop-in-zero-trust", "provider": "none"}
        )
        assert evidence.token_usage is None
        assert len(evidence.web_vitals) == 1
        assert len(evidence.a11y_reports) == 1
        assert len(evidence.security_reports) == 1
        assert len(evidence.ws_messages) == 1

        html_path = HTMLReportSink().write([evidence], tmp_path / "report.html")
        junit_path = JUnitXMLSink().write([evidence], tmp_path / "junit.xml")
        sarif_path = SARIFSink().write([evidence], tmp_path / "results.sarif")

        html_text = html_path.read_text(encoding="utf-8")
        assert "test_dropin_full_pillars" in html_text
        assert "none" in html_text

        junit_root = ET.fromstring(junit_path.read_text(encoding="utf-8"))
        assert junit_root.tag in ("testsuite", "testsuites")

        sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
        assert sarif_doc["version"] == "2.1.0"
        assert sarif_doc["runs"]


# ---------------------------------------------------------------------------
# Pytest plugin integration tests (`zero_trust_page` + `harness.attach(page)`)
# ---------------------------------------------------------------------------


class TestZeroTrustPageFixture:
    def test_zero_trust_page_reuses_user_page_never_inits_llm_and_writes_all_reports(
        self,
        pytester: pytest.Pytester,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Ensure zero API keys exist in the environment
        for key in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"):
            monkeypatch.delenv(key, raising=False)

        pytester.makeconftest(
            """
            from types import SimpleNamespace
            import pytest

            class UserFakePage:
                def __init__(self):
                    self.url = "https://shop.example.com/cart"
                    self.viewport_size = {"width": 1280, "height": 720}
                    self.listeners = {}
                    self.closed = False
                    self.context = SimpleNamespace(cookies=lambda: [])

                def on(self, event, handler):
                    self.listeners.setdefault(event, []).append(handler)

                def remove_listener(self, event, handler):
                    if event in self.listeners:
                        self.listeners[event] = [h for h in self.listeners[event] if h != handler]

                def title(self):
                    return "Cart"

                def evaluate(self, script, *_args):
                    if "largest-contentful-paint" in script:
                        return {"url": self.url, "lcp_ms": 500.0, "cls": 0.0, "dom_nodes": 12}
                    if "axe.run(" in script:
                        return {
                            "url": self.url,
                            "violations": [],
                            "passes": [{"id": "document-title", "nodes": []}],
                        }
                    if "html-has-lang" in script:
                        return {"url": self.url, "findings": []}
                    if "window.localStorage" in script:
                        return {}
                    return "Your cart is ready"

                def is_closed(self):
                    return self.closed

                def close(self):
                    self.closed = True

                def emit_500(self):
                    req = SimpleNamespace(
                        method="GET",
                        url="https://shop.example.com/api/cart",
                        resource_type="fetch",
                        headers={},
                        post_data=None,
                    )
                    resp = SimpleNamespace(
                        request=req,
                        url="https://shop.example.com/api/cart",
                        status=500,
                        headers={"content-type": "application/json"},
                        text=lambda: '{"error": "boom"}',
                    )
                    for fn in list(self.listeners.get("response", ())):
                        fn(resp)

            @pytest.fixture
            def page():
                p = UserFakePage()
                yield p
                # Must still be open when zero_trust_page finishes; only user fixture closes it
                assert p.closed is False
                p.close()

            @pytest.fixture
            def reinwright_provider():
                pytest.fail("reinwright_provider MUST NEVER be initialized for zero_trust_page!")
            """
        )

        pytester.makepyfile(
            test_dropin_plugin="""
            def test_clean_zero_trust_page_passes(zero_trust_page, page, harness):
                assert zero_trust_page is page
                assert harness.expect_url("shop.example.com/cart").passed
                assert harness.expect_text("Your cart is ready").passed
                vitals = harness.collect_web_vitals()
                assert vitals.lcp_ms == 500.0
                a11y = harness.audit_a11y()
                assert a11y.passed is True
                sec = harness.audit_security(check_headers=False)
                assert sec.passed is True
                assert harness.token_usage is None

            def test_silent_500_fails_automatically(zero_trust_page):
                # No manual harness.verify() call — Zero-Trust auto-verify catches the 500
                zero_trust_page.emit_500()

            def test_attach_pattern_with_existing_page(page, harness):
                harness.attach(page)
                assert harness.expect_url("shop.example.com/cart").passed
                assert harness.token_usage is None
            """
        )

        report_dir = pytester.path / "dropin-report"
        junit_path = report_dir / "junit.xml"
        sarif_path = report_dir / "results.sarif"

        result = pytester.runpytest(
            f"--reinwright-report-dir={report_dir}",
            f"--reinwright-junit={junit_path}",
            f"--reinwright-sarif={sarif_path}",
        )

        result.assert_outcomes(passed=2, failed=1)
        result.stdout.fnmatch_lines(["*no_5xx*"])

        evidence_path = report_dir / "evidence.json"
        html_path = report_dir / "report.html"
        assert evidence_path.exists()
        assert html_path.exists()
        assert junit_path.exists()
        assert sarif_path.exists()

        evidences = json.loads(evidence_path.read_text(encoding="utf-8"))
        assert len(evidences) == 3
        for ev in evidences:
            assert ev["token_usage"] is None
            assert ev["metadata"]["provider"] == "none"
            assert ev["metadata"]["mode"] == "drop-in-zero-trust"

        junit_root = ET.fromstring(junit_path.read_text(encoding="utf-8"))
        assert junit_root.tag in ("testsuite", "testsuites")

        sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
        assert sarif_doc["version"] == "2.1.0"


# ---------------------------------------------------------------------------
# Live local HTTP server test with real Playwright Chromium (auto-skips if absent)
# ---------------------------------------------------------------------------


class _LocalTestHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/ok":
            body = (
                b'<!doctype html><html lang="en"><head><title>Healthy App</title></head>'
                b"<body><h1>Healthy Zero-Trust Page</h1><p>All systems nominal.</p></body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/broken":
            body = (
                b'<!doctype html><html lang="en"><head><title>Broken App</title></head>'
                b"<body><h1>Broken Page</h1>"
                b"<script>"
                b"fetch('/api/boom');"
                b"window.addEventListener('load', () => { throw new Error('uncaught onload boom'); });"
                b"</script></body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/api/boom":
            body = b'{"error": "internal failure"}'
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.end_headers()


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


@pytest.fixture
def local_test_server() -> Any:
    server = _ThreadedHTTPServer(("127.0.0.1", 0), _LocalTestHandler)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()


def test_live_playwright_page_bridge_clean_and_broken_zero_cost(
    local_test_server: str,
) -> None:
    """Real Playwright `Page` + local HTTP server: catches 500 + onload error at $0.00."""
    from playwright.sync_api import sync_playwright

    pw = sync_playwright().start()
    browser = None
    try:
        try:
            browser = pw.chromium.launch(headless=True)
        except Exception as exc:
            pytest.skip(f"Playwright Chromium unavailable in this environment: {exc}")

        context = browser.new_context()
        page = context.new_page()

        # 1. Clean page: passes Zero-Trust invariants + vitals + a11y + security at $0.00
        clean_harness = AssertionHarness(test_name="live_clean_page")
        clean_harness.attach(page).invariants(
            no_5xx=True,
            no_page_errors=True,
            no_console_errors=True,
        )
        page.goto(f"{local_test_server}/ok", wait_until="load")

        assert clean_harness.expect_url("/ok").passed is True
        assert clean_harness.expect_text("Healthy Zero-Trust Page").passed is True
        vitals = clean_harness.collect_web_vitals()
        a11y = clean_harness.audit_a11y(min_impact=A11yImpact.SERIOUS)
        sec = clean_harness.audit_security(check_headers=False)

        assert vitals.dom_nodes is not None and vitals.dom_nodes > 0
        assert a11y.passed is True
        assert sec.passed is True
        assert clean_harness.verify().passed is True
        assert clean_harness.token_usage is None

        # Detach must leave the user's real Playwright page open
        clean_bridge = clean_harness.playwright_bridge
        assert clean_bridge is not None
        clean_bridge.detach()
        assert clean_bridge.attached is False
        assert clean_harness.playwright_bridge is None
        assert page.is_closed() is False

        # 2. Broken page: catches HTTP 500 + uncaught window.onload JS exception at $0.00
        broken_harness = AssertionHarness(test_name="live_broken_page")
        broken_harness.attach(page).invariants(
            no_5xx=True,
            no_page_errors=True,
            no_console_errors=True,
        )
        page.goto(f"{local_test_server}/broken", wait_until="networkidle")
        page.wait_for_timeout(150)

        with pytest.raises(InvariantViolationError) as exc_info:
            broken_harness.verify()

        violated_rules = {v.rule for v in exc_info.value.violations}
        assert "no_5xx" in violated_rules
        assert "no_page_errors" in violated_rules
        assert broken_harness.token_usage is None

        broken_bridge = broken_harness.playwright_bridge
        assert broken_bridge is not None
        broken_bridge.detach()
        assert broken_bridge.attached is False
        assert broken_harness.playwright_bridge is None
        assert page.is_closed() is False
    finally:
        if browser is not None:
            browser.close()
        pw.stop()
