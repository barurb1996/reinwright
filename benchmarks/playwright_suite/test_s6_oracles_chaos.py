"""Scenario S6 (Raw Playwright) — Full-Stack Backend State Oracles + Deterministic Network Chaos.

Fair, production-quality Standard Playwright equivalent of Reinwright v1.4.0 S6
(zero Reinwright imports, $0.00 LLM cost). Exercises the exact same local checkout
app (`ThreadingHTTPServer` + SQLite DB + 3x retry on HTTP 503 + outbound webhook
with sensitive headers), hand-rolling what Reinwright provides natively:
- Seeded `random.Random(7)` `page.route("**/api/orders**", ...)` flaky 503 chaos
  with manual `try/finally` `page.unroute(...)` cleanup
- Ephemeral local `ThreadingHTTPServer` webhook receiver with manual header
  redaction and manual Pydantic v2 contract validation
- Read-only SQLite URI (`?mode=ro`) query oracle + negative corrupted-state check
"""

from __future__ import annotations

import json
import os
import random
import sqlite3
import threading
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from playwright.sync_api import Page, Route
from pydantic import BaseModel, Field, ValidationError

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
<head><meta charset="utf-8"><title>Playwright S6 Mini Checkout</title></head>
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


# BEGIN_MANUAL_HARNESS_BOILERPLATE
SENSITIVE_HEADER_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-webhook-secret",
        "x-api-key",
        "x-auth-token",
        "cookie",
        "set-cookie",
    }
)


@dataclass
class _CapturedWebhook:
    method: str
    path: str
    headers: dict[str, str]
    body: Any


@dataclass
class _ManualChaosController:
    """Manual seeded flaky-503 Playwright route injector with try/finally unroute."""

    page: Page
    url_pattern: str
    seed: int = 7
    failure_rate: float = 0.5
    active: bool = False
    intercepted_count: int = 0
    failed_count: int = 0
    _rng: random.Random = field(init=False)
    _handler: Callable[[Route], None] | None = field(default=None, init=False)

    def __post_init__(self) -> None:
        self._rng = random.Random(self.seed)

    def _route_handler(self, route: Route) -> None:
        self.intercepted_count += 1
        if self._rng.random() < self.failure_rate:
            self.failed_count += 1
            route.fulfill(
                status=503,
                content_type="application/json",
                body=json.dumps({"error": "service_unavailable", "injected": True}),
            )
            return
        route.continue_()

    def __enter__(self) -> _ManualChaosController:
        self._handler = self._route_handler
        self.page.route(self.url_pattern, self._handler)
        self.active = True
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            if self._handler is not None:
                self.page.unroute(self.url_pattern, self._handler)
        finally:
            self.active = False


class _ManualWebhookCaptureServer:
    """Hand-rolled ephemeral webhook server with header redaction & Pydantic checks."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._event = threading.Event()
        self._calls: list[_CapturedWebhook] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def calls(self) -> list[_CapturedWebhook]:
        with self._lock:
            return list(self._calls)

    def url_for(self, path: str) -> str:
        normalized = path if path.startswith("/") else f"/{path}"
        return f"http://127.0.0.1:{self.port}{normalized}"

    def _redact_headers(self, raw_headers: Any) -> dict[str, str]:
        redacted: dict[str, str] = {}
        for key, value in raw_headers.items():
            lower_key = key.lower()
            if lower_key in SENSITIVE_HEADER_KEYS or "secret" in lower_key or "token" in lower_key:
                redacted[lower_key] = "[REDACTED]"
            else:
                redacted[lower_key] = value
        return redacted

    def start(self) -> _ManualWebhookCaptureServer:
        owner = self

        class _HookHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b""
                try:
                    parsed: Any = json.loads(raw.decode("utf-8")) if raw else None
                except json.JSONDecodeError:
                    parsed = raw.decode("utf-8", errors="replace")

                record = _CapturedWebhook(
                    method="POST",
                    path=self.path,
                    headers=owner._redact_headers(self.headers),
                    body=parsed,
                )
                with owner._lock:
                    owner._calls.append(record)
                    owner._event.set()

                resp = b'{"received":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return None

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _HookHandler)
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

    def wait_for_calls(self, count: int, timeout_s: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if len(self.calls) >= count:
                return True
            self._event.wait(timeout=0.05)
            self._event.clear()
        return len(self.calls) >= count

    def verify_webhook(
        self,
        path: str,
        *,
        method: str = "POST",
        schema: type[BaseModel],
        predicate: Callable[[_CapturedWebhook], bool],
    ) -> tuple[bool, str]:
        matching = [c for c in self.calls if c.path == path and c.method == method]
        if not matching:
            return False, f"No {method} webhook captured for {path}"
        call = matching[-1]
        try:
            schema.model_validate(call.body)
        except ValidationError as exc:
            return False, f"Schema validation failed: {exc}"
        if not predicate(call):
            return False, "Predicate check returned False"
        return True, "ok"

    def __enter__(self) -> _ManualWebhookCaptureServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def _verify_sqlite_row_readonly(
    db_path: Path,
    query: str,
    params: tuple[Any, ...],
    expected: dict[str, Any],
) -> tuple[bool, dict[str, Any] | None, str]:
    """Read-only SQLite URI verification oracle (`?mode=ro`)."""
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute(query, params)
        row = cur.fetchone()
    finally:
        conn.close()

    if row is None:
        return False, None, "Query returned no rows"

    actual = dict(row)
    mismatches = {
        k: {"expected": v, "actual": actual.get(k)}
        for k, v in expected.items()
        if actual.get(k) != v
    }
    if mismatches:
        return False, actual, f"Mismatched columns: {mismatches}"
    return True, actual, "ok"


# END_MANUAL_HARNESS_BOILERPLATE


def _write_sidecar(payload: dict[str, Any]) -> None:
    sidecar = os.environ.get("PW_METRICS_SIDECAR")
    if sidecar:
        out = Path(sidecar)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")


def test_s6_backend_oracles_and_network_chaos(page: Page, tmp_path: Path) -> None:
    """S6 (Raw Playwright): Manual flaky_503 chaos + read-only SQLite + redacted webhook."""
    t0 = time.perf_counter()
    page_errors: list[str] = []
    console_errors: list[str] = []

    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text)
        if msg.type == "error" and "503" not in msg.text
        else None,
    )

    sqlite_db_path = tmp_path / "checkout_s6_pw.db"
    _init_orders_db(sqlite_db_path)

    with _ManualWebhookCaptureServer() as wh:
        webhook_url = wh.url_for("/hooks/order-paid")
        with _CheckoutServer(sqlite_db_path, webhook_url) as server:
            page.goto(f"{server.base_url}/checkout", wait_until="load")

            with _ManualChaosController(
                page=page,
                url_pattern="**/api/orders**",
                seed=7,
                failure_rate=0.5,
            ) as chaos:
                page.get_by_role("button", name="Place Order").click()
                page.get_by_text("Order Confirmed").wait_for(
                    state="visible",
                    timeout=10_000,
                )

            assert chaos.active is False
            assert chaos.failed_count >= 1
            assert chaos.intercepted_count == chaos.failed_count + 1

            # Verify clean unroute: post-chaos request succeeds with 0 new chaos interceptions.
            intercepted_before = chaos.intercepted_count
            failed_before = chaos.failed_count
            post_status: int = page.evaluate(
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

            assert wh.wait_for_calls(1, timeout_s=5.0)

            # 1. Read-only SQLite backend state oracle (PASS)
            sql_ok, _sql_row, sql_msg = _verify_sqlite_row_readonly(
                sqlite_db_path,
                "SELECT id, status, total_cents FROM orders WHERE id = ?",
                (ORDER_ID,),
                expected={"status": "paid", "total_cents": ORDER_TOTAL_CENTS},
            )
            assert sql_ok, sql_msg

            # 2. Outbound webhook Pydantic oracle + secret header redaction (PASS)
            wh_ok, wh_msg = wh.verify_webhook(
                "/hooks/order-paid",
                method="POST",
                schema=OrderPaidWebhook,
                predicate=lambda c: c.body["total_cents"] == ORDER_TOTAL_CENTS,
            )
            assert wh_ok, wh_msg
            assert len(wh.calls) == 1
            assert wh.calls[0].headers["authorization"] == "[REDACTED]"
            assert wh.calls[0].headers["x-webhook-secret"] == "[REDACTED]"

            # 3. Negative check: prove read-only SQLite helper catches corrupted DB state
            neg_sql_ok, _neg_row, _neg_msg = _verify_sqlite_row_readonly(
                sqlite_db_path,
                "SELECT id, status, total_cents FROM orders WHERE id = ?",
                (ORDER_ID,),
                expected={"status": "refunded"},
            )
            assert neg_sql_ok is False

            assert not page_errors, f"Unexpected page errors: {page_errors}"
            assert not console_errors, f"Unexpected console errors: {console_errors}"

            in_test_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            metrics = {
                "in_test_duration_ms": in_test_ms,
                "chaos_seed": 7,
                "chaos_failure_rate": 0.5,
                "chaos_intercepted_count": chaos.intercepted_count,
                "chaos_failed_503_count": chaos.failed_count,
                "post_unroute_status": post_status,
                "unroute_clean": chaos.intercepted_count == intercepted_before,
                "sql_oracle_passed": sql_ok,
                "webhook_oracle_passed": wh_ok,
                "webhook_calls_captured": len(wh.calls),
                "webhook_auth_redacted": wh.calls[0].headers.get("authorization") == "[REDACTED]",
                "webhook_secret_redacted": (
                    wh.calls[0].headers.get("x-webhook-secret") == "[REDACTED]"
                ),
                "negative_sql_caught": not neg_sql_ok,
                "native_chaos_profiles": False,
                "native_webhook_oracle": False,
                "native_sql_oracle": False,
            }
            _write_sidecar(metrics)
            print(f"S6_PW_METRICS={json.dumps(metrics)}")
