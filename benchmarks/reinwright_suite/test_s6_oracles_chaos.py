"""Scenario S6 — Full-Stack Backend State Oracles + Deterministic Network Chaos.

Exercises Reinwright v1.4.0's zero-LLM ($0.00) deterministic resilience and
backend verification stack against a live local checkout app + SQLite DB +
ephemeral outbound webhook capture server:
- `harness.simulate_network(profile="flaky_503", url_pattern="**/api/orders**", seed=7, failure_rate=0.5)`
- `harness.capture_webhooks()` with automatic sensitive header redaction
- `harness.expect_sql_row(...)` read-only SQLite URI verification
- Negative Zero-Trust check proving `expect_sql_row` catches corrupted DB state
"""

from __future__ import annotations

import json
import sqlite3
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from reinwright import AssertionHarness

ORDER_ID = "ord-v140"
ORDER_TOTAL_CENTS = 2999
POST_CHAOS_ORDER_ID = "ord-v140-post"


class OrderPaidWebhook(BaseModel):
    """Typed Pydantic v2 contract for outbound order-paid webhooks."""

    event: str
    order_id: str
    status: str
    total_cents: int = Field(gt=0)


def _init_orders_db(db_path: Path) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "CREATE TABLE orders ("
            "id TEXT PRIMARY KEY, "
            "status TEXT NOT NULL, "
            "total_cents INTEGER NOT NULL)"
        )
        conn.commit()
    finally:
        conn.close()


def _checkout_html() -> str:
    return """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Reinwright S6 Mini Checkout</title></head>
<body>
  <h1>Mini Checkout</h1>
  <button id="place-order" type="button">Place Order</button>
  <p id="status">Idle</p>
  <p id="attempts">0</p>
  <script>
    const btn = document.getElementById("place-order");
    const statusEl = document.getElementById("status");
    const attemptsEl = document.getElementById("attempts");
    btn.addEventListener("click", async () => {
      statusEl.textContent = "Submitting...";
      for (let attempt = 1; attempt <= 3; attempt++) {
        attemptsEl.textContent = String(attempt);
        const resp = await fetch("/api/orders", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({id: "ord-v140", total_cents: 2999}),
        });
        if (resp.ok) {
          const data = await resp.json();
          statusEl.textContent = "Order Confirmed: " + data.id;
          return;
        }
        if (resp.status !== 503) {
          statusEl.textContent = "Order Failed: HTTP " + resp.status;
          return;
        }
      }
      statusEl.textContent = "Order Failed After Retries";
    });
  </script>
</body>
</html>
"""


class _CheckoutServer:
    """Ephemeral local ThreadingHTTPServer backed by a real SQLite DB."""

    def __init__(self, db_path: Path, webhook_target_url: str) -> None:
        self._db_path = db_path
        self._webhook_target_url = webhook_target_url
        self._db_lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> _CheckoutServer:
        owner = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path in ("/", "/checkout"):
                    body = _checkout_html().encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                if self.path != "/api/orders":
                    self.send_response(404)
                    self.end_headers()
                    return

                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                payload = json.loads(raw.decode("utf-8"))
                order_id = str(payload.get("id", ORDER_ID))
                total_cents = int(payload.get("total_cents", ORDER_TOTAL_CENTS))

                with owner._db_lock:
                    conn = sqlite3.connect(owner._db_path)
                    try:
                        conn.execute(
                            "INSERT OR REPLACE INTO orders(id, status, total_cents) VALUES (?, ?, ?)",
                            (order_id, "paid", total_cents),
                        )
                        conn.commit()
                    finally:
                        conn.close()

                # Dispatch outbound webhook with sensitive headers (must be redacted by oracle)
                if order_id == ORDER_ID:
                    hook_payload = json.dumps(
                        {
                            "event": "order.paid",
                            "order_id": order_id,
                            "status": "paid",
                            "total_cents": total_cents,
                        }
                    ).encode("utf-8")
                    req = urllib.request.Request(
                        owner._webhook_target_url,
                        data=hook_payload,
                        method="POST",
                        headers={
                            "Content-Type": "application/json",
                            "Authorization": "Bearer bench-secret-token",
                            "X-Webhook-Secret": "whsec_bench_999",
                        },
                    )
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        resp.read()

                resp_bytes = json.dumps(
                    {"id": order_id, "status": "paid", "total_cents": total_cents}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                self.wfile.write(resp_bytes)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return None

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.daemon_threads = True
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> _CheckoutServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def test_s6_backend_oracles_and_network_chaos(
    zero_trust_page: Any,
    harness: AssertionHarness,
    tmp_path: Path,
) -> None:
    """S6: Deterministic flaky_503 chaos retry + SQLite oracle + redacted webhook oracle."""
    # Allow intentional injected 503 responses while strictly guarding JS page errors
    # and any unexpected console errors.
    harness.invariants(
        no_5xx=False,
        no_page_errors=True,
        no_console_errors=True,
        ignore_console_patterns=["status of 503", "503"],
    )

    sqlite_db_path = tmp_path / "checkout_s6.db"
    _init_orders_db(sqlite_db_path)

    with harness.capture_webhooks() as wh:
        webhook_url = wh.url_for("/hooks/order-paid")
        with _CheckoutServer(sqlite_db_path, webhook_url) as server:
            zero_trust_page.goto(f"{server.base_url}/checkout", wait_until="load")

            # Seed 7 with failure_rate=0.5 deterministically yields:
            # attempt 1 -> 0.324 (503), attempt 2 -> 0.151 (503), attempt 3 -> 0.651 (200 OK).
            with harness.simulate_network(
                profile="flaky_503",
                url_pattern="**/api/orders**",
                seed=7,
                failure_rate=0.5,
            ) as chaos:
                zero_trust_page.get_by_role("button", name="Place Order").click()
                zero_trust_page.get_by_text("Order Confirmed").wait_for(
                    state="visible",
                    timeout=10_000,
                )

            assert chaos.active is False
            assert chaos.failed_count >= 1
            assert chaos.intercepted_count == chaos.failed_count + 1

            # Verify clean unroute: post-chaos request returns 200 with 0 new chaos interceptions.
            intercepted_before = chaos.intercepted_count
            failed_before = chaos.failed_count
            post_status: int = zero_trust_page.evaluate(
                """async () => {
                    const resp = await fetch("/api/orders", {
                        method: "POST",
                        headers: {"Content-Type": "application/json"},
                        body: JSON.stringify({id: "ord-v140-post", total_cents: 1200}),
                    });
                    return resp.status;
                }"""
            )
            assert post_status == 200
            assert chaos.intercepted_count == intercepted_before
            assert chaos.failed_count == failed_before

            # Wait briefly to ensure webhook arrival is visible (already synchronous in server).
            wh.wait_for_calls(1, timeout_s=5.0)

            # 1. Read-only SQLite backend state oracle (PASS)
            sql_res = harness.expect_sql_row(
                sqlite_db_path,
                "SELECT id, status, total_cents FROM orders WHERE id = ?",
                (ORDER_ID,),
                expected={"status": "paid", "total_cents": ORDER_TOTAL_CENTS},
                name="sql_order_persisted",
            )
            assert sql_res.passed

            # 2. Outbound Webhook Pydantic oracle + secret header redaction (PASS)
            wh_res = wh.expect_webhook(
                "/hooks/order-paid",
                method="POST",
                schema=OrderPaidWebhook,
                predicate=lambda c: c.body["total_cents"] == ORDER_TOTAL_CENTS,
                name="webhook_order_paid",
            )
            assert wh_res.passed
            assert len(wh.calls) == 1
            assert wh.calls[0].headers["authorization"] == "[REDACTED]"
            assert wh.calls[0].headers["x-webhook-secret"] == "[REDACTED]"

            # 3. Negative Zero-Trust check on a separate AssertionHarness:
            #    prove expect_sql_row catches corrupted/mismatched DB state (passed=False).
            neg_harness = AssertionHarness(test_name="s6_negative_sql_oracle")
            neg_sql = neg_harness.expect_sql_row(
                sqlite_db_path,
                "SELECT id, status, total_cents FROM orders WHERE id = ?",
                (ORDER_ID,),
                expected={"status": "refunded"},
                name="sql_corrupted_state_detected",
            )
            assert neg_sql.passed is False
            assert neg_harness.evaluate().passed is False

            harness.check(
                "s6_oracles_chaos_metrics",
                True,
                detail=(
                    f"chaos_intercepted={chaos.intercepted_count}, "
                    f"chaos_503_injected={chaos.failed_count}, "
                    f"unroute_status={post_status}, "
                    f"sql_pass={sql_res.passed}, "
                    f"webhook_pass={wh_res.passed}, "
                    f"headers_redacted=True, "
                    f"negative_sql_caught={not neg_sql.passed}"
                ),
                actual={
                    "chaos_seed": 7,
                    "chaos_failure_rate": 0.5,
                    "chaos_intercepted_count": chaos.intercepted_count,
                    "chaos_failed_503_count": chaos.failed_count,
                    "post_unroute_status": post_status,
                    "unroute_clean": chaos.intercepted_count == intercepted_before,
                    "sql_oracle_passed": sql_res.passed,
                    "webhook_oracle_passed": wh_res.passed,
                    "webhook_calls_captured": len(wh.calls),
                    "webhook_auth_redacted": wh.calls[0].headers.get("authorization") == "[REDACTED]",
                    "webhook_secret_redacted": (
                        wh.calls[0].headers.get("x-webhook-secret") == "[REDACTED]"
                    ),
                    "negative_sql_caught": not neg_sql.passed,
                },
            )
