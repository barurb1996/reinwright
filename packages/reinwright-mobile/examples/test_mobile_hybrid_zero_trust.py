"""Hybrid Native Mobile + Real API Zero-Trust Showcase ("AI Drives, Human Judges").

Demonstrates the complete ``reinwright-mobile`` Zero-Trust thesis in one runnable test:

1. **Selector-Free Native Grounding**: ``AIDriver`` drives the mobile checkout screen
   via Set-of-Mark + XML grounding with zero brittle XPaths.
2. **Real API Network Interception**: ``MobileNetworkProxy`` captures real HTTP traffic
   from the mobile app into ``AssertionHarness.record_network()`` and enforces
   ``expect_network()``, ``no_5xx=True``, and ``no_secret_leaks=True``.
3. **Deterministic Mobile Accessibility**: ``audit_mobile_a11y(harness)`` enforces
   48dp/44pt touch targets, accessible labels, and unique IDs.
4. **Deterministic Crash & ANR Oracles**: ``MobilePlugin`` automatically drains
   ``driver.device_logs()`` and enforces ``no_app_crashes`` and ``no_anr``.
5. **Audit-Grade Reports**: Exports self-contained HTML5 v2 + SARIF 2.1.0 artifacts.
6. **Zero Vendor Lock-In (Replay & Eject)**: Record once with ``--reinwright-cache=record``
   and replay in CI for ``$0.00`` LLM spend (``--reinwright-cache=replay``), or eject
   web/WebView flows with ``reinwright eject`` and drive pure W3C Appium directly.

Run completely offline (uses local stdlib backend + ``MobileNetworkProxy`` + ``FakeMobileDriver``)::

    pytest packages/reinwright-mobile/examples/test_mobile_hybrid_zero_trust.py -v
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
from pydantic import BaseModel, Field
from reinwright_mobile.fakes import FakeMobileDriver
from reinwright_mobile.network_proxy import MobileNetworkProxy
from reinwright_mobile.plugin import MobilePlugin, audit_mobile_a11y
from reinwright_mobile.types import AppLogRecord, MobilePlatform

from reinwright import (
    ActionType,
    AgentAction,
    AgentConfig,
    AIDriver,
    AssertionHarness,
    HTMLReportSink,
    MockProvider,
    SARIFSink,
    save_evidence,
)
from reinwright.plugins import register_plugin

_CHECKOUT_SCREEN_XML = """<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <android.widget.LinearLayout bounds="[0,0][1080,1920]">
    <android.widget.TextView resource-id="com.example.shop:id/cart_title"
      text="Checkout - Sauce Labs Backpack ($29.99)" bounds="[48,140][1032,220]" />
    <android.widget.Button resource-id="com.example.shop:id/place_order_btn"
      content-desc="Place Order" text="Place Order" clickable="true" enabled="true"
      bounds="[48,320][1032,464]" />
  </android.widget.LinearLayout>
</hierarchy>
"""

_CONFIRMATION_SCREEN_XML = """<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <android.widget.LinearLayout bounds="[0,0][1080,1920]">
    <android.widget.TextView resource-id="com.example.shop:id/order_banner"
      text="Order ord_9042 confirmed" bounds="[48,160][1032,240]" />
    <android.widget.Button resource-id="com.example.shop:id/continue_shopping"
      content-desc="Continue Shopping" text="Continue Shopping" clickable="true" enabled="true"
      bounds="[48,320][1032,464]" />
  </android.widget.LinearLayout>
</hierarchy>
"""


class OrderResponse(BaseModel):
    """Deterministic Pydantic v2 contract for the mobile checkout API response."""

    order_id: str = Field(min_length=1)
    status: str = Field(pattern="^confirmed$")
    total_cents: int = Field(gt=0)


class OrderConfirmationReadout(BaseModel):
    """Typed factual order summary extracted from the confirmation screen."""

    order_id: str = Field(min_length=1)
    total_usd: float = Field(gt=0)


@contextmanager
def _local_mobile_api_backend() -> Iterator[str]:
    """Run a deterministic local HTTP backend representing the mobile app's API."""

    class _CheckoutAPIHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            content_len = int(self.headers.get("Content-Length") or 0)
            if content_len > 0:
                self.rfile.read(content_len)
            if self.path == "/api/v1/orders":
                payload = json.dumps(
                    {
                        "order_id": "ord_9042",
                        "status": "confirmed",
                        "total_cents": 2999,
                    }
                ).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _CheckoutAPIHandler)
    port = server.server_address[1]
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5.0)


def test_mobile_hybrid_zero_trust_checkout(tmp_path: Path) -> None:
    """Drive native checkout, intercept real API traffic, audit a11y/logs, and export reports."""
    register_plugin(MobilePlugin())

    harness = AssertionHarness(test_name="examples::test_mobile_hybrid_zero_trust_checkout")
    harness.invariants(
        no_5xx=True,
        no_secret_leaks=True,
        plugin_options={"mobile": {"no_app_crashes": True, "no_anr": True}},
    )
    harness.expect_network(
        "/api/v1/orders",
        method="POST",
        status=201,
        response_schema=OrderResponse,
    )

    with (
        _local_mobile_api_backend() as backend_url,
        MobileNetworkProxy(
            harness=harness,
            target_base_url=backend_url,
        ) as proxy,
    ):
        # On a real Android Emulator, configure your app's API base URL to:
        #   proxy.android_emulator_url  ->  "http://10.0.2.2:<port>"
        # (or run `adb reverse tcp:<port> tcp:<port>` and point the app at proxy.proxy_url).
        def _simulate_native_checkout(
            drv: FakeMobileDriver,
            action: AgentAction,
            _step: int,
        ) -> None:
            if action.action == ActionType.TAP and action.mark_id == 1:
                with httpx.Client(base_url=proxy.proxy_url, timeout=5.0) as client:
                    client.post(
                        "/api/v1/orders",
                        json={"sku": "backpack-01", "quantity": 1},
                        headers={"Authorization": "Bearer mobile-session-demo-token"},
                    )
                drv.set_state(
                    url="android://com.example.shop/.OrderConfirmedActivity",
                    xml_source=_CONFIRMATION_SCREEN_XML,
                    logs=[
                        AppLogRecord(
                            platform=MobilePlatform.ANDROID,
                            level="INFO",
                            tag="CheckoutVM",
                            message="Order ord_9042 persisted cleanly",
                        )
                    ],
                )

        driver = FakeMobileDriver(
            platform=MobilePlatform.ANDROID,
            url="android://com.example.shop/.CheckoutActivity",
            xml_source=_CHECKOUT_SCREEN_XML,
            on_action=_simulate_native_checkout,
        )
        harness.attach_driver(driver)

        provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.TAP, mark_id=1, reason="Tap Place Order"),
                AgentAction(action=ActionType.DONE, reason="Order confirmation visible"),
            ],
            extractions=[{"order_id": "ord_9042", "total_usd": 29.99}],
        )
        ai = AIDriver(
            driver,
            provider,
            config=AgentConfig(step_delay_ms=0),
            hooks=[harness],
            test_name="mobile_hybrid_checkout",
        )

        # 1. Native AI driving + typed sensor extraction (zero XPaths, zero AI pass/fail verdicts)
        goal_result = ai.achieve("Tap Place Order and wait for order confirmation.")
        readout = ai.read(
            "Extract the confirmed order ID and order total in USD.",
            OrderConfirmationReadout,
        )

        # 2. Deterministic human assertions across UI + intercepted API traffic
        harness.record_assertion(
            "goal_completed",
            passed=goal_result.completed,
            message="Checkout journey completed",
        )
        harness.record_assertion(
            "proxy_captured_api_traffic",
            passed=len(proxy.records) == 1,
            message=f"Captured {len(proxy.records)} HTTP call(s) via MobileNetworkProxy",
            expected=1,
            actual=len(proxy.records),
        )
        harness.record_assertion(
            "ui_matches_api_order_id",
            passed=readout.order_id == "ord_9042" and abs(readout.total_usd - 29.99) <= 0.01,
            message="UI readout matches deterministic backend order payload",
            expected={"order_id": "ord_9042", "total_usd": 29.99},
            actual=readout.model_dump(),
        )
        harness.expect_url(".OrderConfirmedActivity")
        harness.expect_text("Order ord_9042 confirmed")

        # 3. Deterministic Mobile Accessibility (48dp touch targets, labels, unique IDs)
        audit_mobile_a11y(harness)

        # 4. Final Zero-Trust verification (enforces expect_network, no_5xx, no_secret_leaks,
        #    no_app_crashes, no_anr, and all recorded human assertions)
        report = harness.verify()

    # 5. Export offline HTML5 v2 + SARIF 2.1.0 + JSON evidence artifacts
    evidence = harness.build_evidence(metadata={"platform": "android"}, report=report)
    report_dir = tmp_path / ".reinwright-mobile-report"
    html_path = HTMLReportSink().write([evidence], report_dir / "report.html")
    sarif_path = SARIFSink().write([evidence], report_dir / "results.sarif")
    evidence_path = save_evidence([evidence], report_dir / "evidence.json")

    if not (html_path.exists() and html_path.stat().st_size > 0):
        raise AssertionError(f"Expected non-empty HTML report at {html_path}")
    if not (sarif_path.exists() and sarif_path.stat().st_size > 0):
        raise AssertionError(f"Expected non-empty SARIF report at {sarif_path}")
    if not (evidence_path.exists() and evidence_path.stat().st_size > 0):
        raise AssertionError(f"Expected non-empty evidence JSON at {evidence_path}")

    # Zero Vendor Lock-In Note:
    # - Run with `--reinwright-cache=record` once, then `--reinwright-cache=replay` in CI
    #   for $0.00 LLM spend and deterministic execution.
    # - For hybrid WebView / web steps, compile cached flows into standalone pytest+Playwright
    #   files at any time via `reinwright eject` (`compile_cache_to_playwright`).
    driver.close()
