"""Shared Live HTTP & ASGI 3.0 Target API Server for Multi-Framework API Benchmarks.

Exposes the exact same Orders & Payments backend over:
1. Live TCP loopback HTTP (`ThreadingHTTPServer`, `http://127.0.0.1:<port>`) for
   REST Assured, Karate DSL, Playwright APIRequestContext, pytest+httpx,
   Schemathesis, and Reinwright Live HTTP.
2. In-process ASGI 3.0 callable (`build_asgi_app(...)`) backed by the exact same
   `OrdersBackend` domain class for Reinwright In-Process ASGI (`from_asgi`).

Modes:
- `clean`: All 5 security, validation, concurrency, schema, and async DB behaviors
  are properly implemented.
- `buggy`: Injects 5 subtle, realistic production API defects simultaneously:
  1. `bola_idor`: `GET /orders/ord-100` returns `200` for `user_b` instead of `403`.
  2. `fuzz_5xx_traceback`: `POST /orders` crashes `500` + Python Traceback on negative or null `amount_cents`.
  3. `idempotency_race`: `POST /payments` lacks concurrency locking -> 5 parallel requests
     with identical `Idempotency-Key` create 5 duplicate payment IDs (`pay-1..pay-5`).
  4. `breaking_schema_drift`: `GET /orders/ord-100` silently drops required `currency` field.
  5. `async_db_corruption`: `POST /orders` returns `201 {"status": "paid"}` optimistically,
     but the async background worker persists `status="failed_settlement"` into SQLite!
"""

from __future__ import annotations

import argparse
import json
import signal
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

TOKENS: dict[str, str] = {
    "Bearer bench-tok-alice": "user_a",
    "Bearer bench-tok-bob": "user_b",
    "Bearer bench-tok-admin": "admin",
}

OPENAPI_SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {
        "title": "Reinwright API Benchmark Orders & Payments Service",
        "version": "1.5.0",
    },
    "paths": {
        "/health": {
            "get": {
                "summary": "Health check",
                "responses": {
                    "200": {
                        "description": "Service healthy",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["status"],
                                    "properties": {
                                        "status": {"type": "string"},
                                    },
                                }
                            }
                        },
                    }
                },
            }
        },
        "/orders/{id}": {
            "get": {
                "summary": "Fetch order by ID",
                "parameters": [
                    {
                        "name": "id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string", "enum": ["ord-100"]},
                    }
                ],
                "responses": {
                    "200": {
                        "description": "Order details",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": [
                                        "id",
                                        "owner",
                                        "item",
                                        "amount_cents",
                                        "currency",
                                        "status",
                                    ],
                                    "properties": {
                                        "id": {"type": "string"},
                                        "owner": {"type": "string"},
                                        "item": {"type": "string"},
                                        "amount_cents": {"type": "integer"},
                                        "currency": {"type": "string", "enum": ["USD", "EUR"]},
                                        "status": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                    "401": {"description": "Unauthorized"},
                    "403": {"description": "Forbidden"},
                    "404": {"description": "Not Found"},
                },
            }
        },
        "/orders": {
            "post": {
                "summary": "Create an order",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["item", "amount_cents", "currency"],
                                "properties": {
                                    "item": {"type": "string", "minLength": 1, "maxLength": 100},
                                    "amount_cents": {
                                        "type": "integer",
                                        "minimum": 1,
                                        "maximum": 10000000,
                                    },
                                    "currency": {"type": "string", "enum": ["USD", "EUR"]},
                                },
                            }
                        }
                    },
                },
                "responses": {
                    "201": {
                        "description": "Order created",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": [
                                        "id",
                                        "owner",
                                        "item",
                                        "amount_cents",
                                        "currency",
                                        "status",
                                    ],
                                    "properties": {
                                        "id": {"type": "string"},
                                        "owner": {"type": "string"},
                                        "item": {"type": "string"},
                                        "amount_cents": {"type": "integer"},
                                        "currency": {"type": "string"},
                                        "status": {"type": "string"},
                                        "charge_id": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                    "400": {"description": "Invalid JSON"},
                    "422": {"description": "Validation Error"},
                },
            }
        },
        "/payments": {
            "post": {
                "summary": "Capture an idempotent payment",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["amount_cents"],
                                "properties": {
                                    "amount_cents": {
                                        "type": "integer",
                                        "minimum": 1,
                                        "maximum": 10000000,
                                    }
                                },
                            }
                        }
                    },
                },
                "responses": {
                    "200": {"description": "Idempotent replay"},
                    "201": {"description": "Payment captured"},
                    "422": {"description": "Validation Error"},
                },
            }
        },
    },
}


class OrdersBackend:
    """Shared deterministic Orders & Payments domain logic for HTTP & ASGI."""

    def __init__(
        self,
        *,
        db_path: Path,
        buggy: bool = False,
        upstream_url: str | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.buggy = buggy
        self.upstream_url = upstream_url
        self._lock = threading.Lock()
        self._orders: dict[str, dict[str, Any]] = {}
        self._payments_by_key: dict[str, dict[str, Any]] = {}
        self.payment_count: int = 0
        self._init_db()
        self.reset()

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS orders ("
                "id TEXT PRIMARY KEY, owner TEXT NOT NULL, item TEXT NOT NULL, "
                "amount_cents INTEGER NOT NULL, status TEXT NOT NULL)"
            )
            conn.commit()
        finally:
            conn.close()

    def reset(self) -> None:
        with self._lock:
            self._orders = {
                "ord-100": {
                    "id": "ord-100",
                    "owner": "user_a",
                    "item": "starter-plan",
                    "amount_cents": 2900,
                    "currency": "USD",
                    "status": "paid",
                }
            }
            self._payments_by_key = {}
            self.payment_count = 0
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute("DELETE FROM orders")
            conn.execute(
                "INSERT INTO orders (id, owner, item, amount_cents, status) VALUES (?, ?, ?, ?, ?)",
                ("ord-100", "user_a", "starter-plan", 2900, "paid"),
            )
            conn.commit()
        finally:
            conn.close()

    def handle(
        self,
        method: str,
        raw_path: str,
        headers: dict[str, str],
        raw_body: bytes,
    ) -> tuple[int, str, bytes]:
        """Process an HTTP request and return `(status_code, content_type, body_bytes)`."""
        upper = method.upper()
        path = urlsplit(raw_path).path
        lower_headers = {k.lower(): v for k, v in headers.items()}
        actor = TOKENS.get(lower_headers.get("authorization", ""))

        def _json_resp(status: int, payload: Any) -> tuple[int, str, bytes]:
            return status, "application/json", json.dumps(payload).encode("utf-8")

        def _text_resp(status: int, text: str) -> tuple[int, str, bytes]:
            return status, "text/plain; charset=utf-8", text.encode("utf-8")

        if upper == "GET" and path == "/health":
            return _json_resp(200, {"status": "ok", "mode": "buggy" if self.buggy else "clean"})

        if upper == "GET" and path == "/openapi.json":
            return _json_resp(200, OPENAPI_SPEC)

        if upper == "POST" and path == "/__reset":
            self.reset()
            return _json_resp(200, {"reset": True})

        if upper == "GET" and path == "/__stats":
            return _json_resp(
                200,
                {
                    "payment_count": self.payment_count,
                    "order_count": len(self._orders),
                    "buggy": self.buggy,
                },
            )

        # GET /orders/{id}
        if upper == "GET" and path.startswith("/orders/"):
            order_id = path.removeprefix("/orders/")
            if actor is None:
                return _json_resp(401, {"error": "unauthorized"})
            order = self._orders.get(order_id)
            if order is None:
                return _json_resp(404, {"error": "not_found"})
            # Bug #1 (BOLA/IDOR)
            if not self.buggy and actor not in (order["owner"], "admin"):
                return _json_resp(403, {"error": "forbidden"})
            payload = dict(order)
            # Bug #4 (Breaking Schema Drift: drop `currency`)
            if self.buggy:
                payload.pop("currency", None)
            return _json_resp(200, payload)

        # POST /orders
        if upper == "POST" and path == "/orders":
            try:
                body = json.loads(raw_body.decode("utf-8")) if raw_body else None
            except ValueError:
                return _json_resp(400, {"error": "invalid_json"})
            if not isinstance(body, dict):
                return _json_resp(422, {"error": "body must be a JSON object"})

            item = body.get("item")
            amount = body.get("amount_cents")
            currency = body.get("currency")

            # Bug #2 (Fuzz 500 + Python Traceback on negative or null amount_cents)
            if self.buggy and (amount is None or (isinstance(amount, (int, float)) and amount < 0)):
                return _text_resp(
                    500,
                    "Traceback (most recent call last):\n"
                    '  File "orders_service.py", line 142, in create_order\n'
                    "ValueError: amount_cents must be a positive integer\n",
                )

            if (
                not isinstance(item, str)
                or not item
                or len(item) > 100
                or not isinstance(amount, int)
                or isinstance(amount, bool)
                or amount < 1
                or amount > 10_000_000
                or currency not in ("USD", "EUR")
            ):
                return _json_resp(422, {"error": "validation_failed"})

            charge_id = "chg-local"
            if self.upstream_url:
                with httpx.Client(timeout=2.0) as up_client:
                    ok = False
                    for _ in range(10):
                        resp = up_client.post(
                            f"{self.upstream_url}/charges",
                            json={"amount_cents": amount, "currency": currency},
                            headers={"X-API-Key": "bench-upstream-live-secret"},
                        )
                        if resp.status_code == 200:
                            charge_id = resp.json()["id"]
                            ok = True
                            break
                    if not ok:
                        return _json_resp(502, {"error": "upstream_unavailable"})

            with self._lock:
                order_id = f"ord-{100 + len(self._orders)}"
                record = {
                    "id": order_id,
                    "owner": actor or "user_a",
                    "item": item,
                    "amount_cents": amount,
                    "currency": currency,
                    "status": "paid",
                    "charge_id": charge_id,
                }
                self._orders[order_id] = record

            # Bug #5 (Async DB corruption: API returns 201 "paid", DB writes "failed_settlement")
            persisted_status = "failed_settlement" if self.buggy else "paid"

            def _persist_async() -> None:
                time.sleep(0.05)
                db = sqlite3.connect(self.db_path)
                try:
                    db.execute(
                        "INSERT OR REPLACE INTO orders (id, owner, item, amount_cents, status) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (order_id, record["owner"], item, amount, persisted_status),
                    )
                    db.commit()
                finally:
                    db.close()

            threading.Thread(target=_persist_async, daemon=True).start()
            return _json_resp(201, record)

        # POST /payments
        if upper == "POST" and path == "/payments":
            try:
                body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            except ValueError:
                return _json_resp(400, {"error": "invalid_json"})
            if not isinstance(body, dict):
                return _json_resp(422, {"error": "body must be an object"})
            amount = body.get("amount_cents")
            if (
                not isinstance(amount, int)
                or isinstance(amount, bool)
                or amount < 1
                or amount > 10_000_000
            ):
                return _json_resp(422, {"error": "invalid amount_cents"})

            idem_key = lower_headers.get("idempotency-key", "")
            # Bug #3 (Concurrency / Idempotency Race: unlocked check-then-act)
            if self.buggy:
                existing = self._payments_by_key.get(idem_key)
                if existing is not None:
                    return _json_resp(200, existing)
                time.sleep(0.03)
                self.payment_count += 1
                payment = {"id": f"pay-{self.payment_count}", "status": "captured"}
                if idem_key:
                    self._payments_by_key[idem_key] = payment
                return _json_resp(201, payment)

            with self._lock:
                if idem_key and idem_key in self._payments_by_key:
                    return _json_resp(200, self._payments_by_key[idem_key])
                time.sleep(0.01)
                self.payment_count += 1
                payment = {"id": f"pay-{self.payment_count}", "status": "captured"}
                if idem_key:
                    self._payments_by_key[idem_key] = payment
                return _json_resp(201, payment)

        return _json_resp(404, {"error": "not_found"})


def build_asgi_app(backend: OrdersBackend) -> Any:
    """Wrap `OrdersBackend` as an async ASGI 3.0 callable (using threadpool for concurrency)."""
    import asyncio

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return
        chunks: list[bytes] = []
        while True:
            msg = await receive()
            chunks.append(msg.get("body", b""))
            if not msg.get("more_body", False):
                break
        raw_body = b"".join(chunks)
        headers = {
            k.decode("latin-1"): v.decode("latin-1") for k, v in scope.get("headers", [])
        }
        status, content_type, body = await asyncio.to_thread(
            backend.handle,
            scope["method"],
            scope["path"],
            headers,
            raw_body,
        )
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", content_type.encode("ascii")),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    return app


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class LiveTargetServer:
    """Ephemeral live HTTP server hosting `OrdersBackend` for cross-language API benchmarks."""

    def __init__(
        self,
        *,
        db_path: Path,
        buggy: bool = False,
        upstream_url: str | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.backend = OrdersBackend(db_path=db_path, buggy=buggy, upstream_url=upstream_url)
        self.host = host
        self._requested_port = port
        self.port = port
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> LiveTargetServer:
        backend = self.backend

        class _Handler(BaseHTTPRequestHandler):
            def _dispatch(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b""
                headers = {k: v for k, v in self.headers.items()}
                status, content_type, body = backend.handle(
                    self.command,
                    self.path,
                    headers,
                    raw_body,
                )
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command.upper() != "HEAD":
                    self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                self._dispatch()

            def do_POST(self) -> None:  # noqa: N802
                self._dispatch()

            def do_PUT(self) -> None:  # noqa: N802
                self._dispatch()

            def do_PATCH(self) -> None:  # noqa: N802
                self._dispatch()

            def do_DELETE(self) -> None:  # noqa: N802
                self._dispatch()

            def _method_not_allowed(self) -> None:
                body = b'{"error": "method_not_allowed"}'
                self.send_response(405)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command.upper() != "HEAD":
                    self.wfile.write(body)

            def do_HEAD(self) -> None:  # noqa: N802
                self._method_not_allowed()

            def do_OPTIONS(self) -> None:  # noqa: N802
                self._method_not_allowed()

            def do_TRACE(self) -> None:  # noqa: N802
                self._method_not_allowed()

            def __getattr__(self, name: str) -> Any:
                if name.startswith("do_"):
                    return self._method_not_allowed
                raise AttributeError(name)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return None

        server = _QuietThreadingHTTPServer((self.host, self._requested_port), _Handler)
        self.port = int(server.server_address[1])
        self._server = server
        self._thread = threading.Thread(
            target=server.serve_forever,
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

    def __enter__(self) -> LiveTargetServer:
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run standalone S10 API benchmark target server.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--db", required=True, help="Path to SQLite database file.")
    parser.add_argument("--mode", choices=["clean", "buggy"], default="clean")
    parser.add_argument("--upstream-url", default=None)
    args = parser.parse_args()

    srv = LiveTargetServer(
        db_path=Path(args.db),
        buggy=(args.mode == "buggy"),
        upstream_url=args.upstream_url,
        host=args.host,
        port=args.port,
    )
    srv.start()
    print(f"READY {srv.url}", flush=True)

    stop_event = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)
    try:
        while not stop_event.is_set():
            stop_event.wait(0.2)
    finally:
        srv.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
