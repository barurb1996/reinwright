"""Shared ASGI 3.0 Orders & Payments mini-backend for Benchmark S9 ($0.00, 0 deps).

Provides a realistic backend service with:
- `GET /orders/{id}`: bearer-authenticated order lookup
- `POST /orders`: order creation calling an upstream payment gateway (with retries)
  and persisting asynchronously into SQLite
- `POST /payments`: idempotent payment capture (`Idempotency-Key`)

When `buggy=True`, four subtle production regressions are enabled simultaneously:
1. BOLA / IDOR (`GET /orders/{id}`): `user_b` can read `user_a`'s order (`200` instead of `403`).
2. Unhandled Fuzz 500 + Python Stack Trace (`POST /orders`): negative or null `amount_cents`
   crashes with HTTP `500` and leaks a Python traceback.
3. Concurrency / Idempotency Race (`POST /payments`): missing async lock allows concurrent
   requests with the same `Idempotency-Key` to create duplicate payment IDs.
4. Breaking Schema Drift (`GET /orders/{id}`): removes required `currency` field from response.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

import httpx

S9_OPENAPI_SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "S9 Orders & Payments API", "version": "1.5.0"},
    "paths": {
        "/orders": {
            "post": {
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["item", "amount_cents", "currency"],
                                "properties": {
                                    "item": {"type": "string"},
                                    "amount_cents": {"type": "integer", "minimum": 1},
                                    "currency": {"type": "string", "enum": ["USD", "EUR"]},
                                },
                            }
                        }
                    },
                },
                "responses": {"201": {"description": "Created"}},
            }
        },
        "/orders/{id}": {
            "get": {
                "parameters": [
                    {
                        "name": "id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"200": {"description": "OK"}},
            }
        },
    },
}

S9_TOKENS: dict[str, str] = {
    "Bearer s9-tok-alice": "user_a",
    "Bearer s9-tok-bob": "user_b",
    "Bearer s9-tok-admin": "admin",
}


def build_s9_asgi_app(
    *,
    db_path: Path,
    upstream_url: str | None = None,
    buggy: bool = False,
) -> tuple[Any, dict[str, Any]]:
    """Construct the S9 ASGI 3.0 backend application and return `(app, state)`."""
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS orders ("
        "id TEXT PRIMARY KEY, owner TEXT NOT NULL, item TEXT NOT NULL, "
        "amount_cents INTEGER NOT NULL, status TEXT NOT NULL)"
    )
    conn.commit()
    conn.close()

    state: dict[str, Any] = {
        "orders": {
            "ord-100": {
                "id": "ord-100",
                "owner": "user_a",
                "item": "starter-plan",
                "amount_cents": 2900,
                "currency": "USD",
                "status": "paid",
            }
        },
        "payments_by_key": {},
        "payment_count": 0,
        "async_lock": None,
    }

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return

        method = scope["method"].upper()
        path = scope["path"]
        raw_headers = {
            k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])
        }

        chunks: list[bytes] = []
        while True:
            msg = await receive()
            chunks.append(msg.get("body", b""))
            if not msg.get("more_body", False):
                break
        raw_body = b"".join(chunks)

        async def _send_json(status: int, payload: Any) -> None:
            body_bytes = json.dumps(payload).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body_bytes)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body_bytes})

        async def _send_text(status: int, text: str) -> None:
            body_bytes = text.encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [
                        (b"content-type", b"text/plain; charset=utf-8"),
                        (b"content-length", str(len(body_bytes)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body_bytes})

        actor = S9_TOKENS.get(raw_headers.get("authorization", ""))

        # GET /orders/{id}
        if method == "GET" and path.startswith("/orders/"):
            order_id = path.removeprefix("/orders/")
            if actor is None:
                await _send_json(401, {"error": "unauthorized"})
                return
            order = state["orders"].get(order_id)
            if order is None:
                await _send_json(404, {"error": "not_found"})
                return
            # Bug #1 (BOLA/IDOR): missing owner check when buggy=True
            if not buggy and actor not in (order["owner"], "admin"):
                await _send_json(403, {"error": "forbidden"})
                return
            payload = dict(order)
            # Bug #4 (Breaking Schema Drift): removed `currency` field when buggy=True
            if buggy:
                payload.pop("currency", None)
            await _send_json(200, payload)
            return

        # POST /orders
        if method == "POST" and path == "/orders":
            try:
                body = json.loads(raw_body.decode("utf-8")) if raw_body else None
            except ValueError:
                await _send_json(400, {"error": "invalid_json"})
                return
            if not isinstance(body, dict):
                await _send_json(422, {"error": "body must be object"})
                return

            item = body.get("item")
            amount = body.get("amount_cents")
            currency = body.get("currency")

            # Bug #2 (Fuzz 500 + stack trace leak on negative/null amount)
            if buggy and (amount is None or (isinstance(amount, (int, float)) and amount < 0)):
                await _send_text(
                    500,
                    "Traceback (most recent call last):\n"
                    '  File "s9_orders.py", line 118, in create_order\n'
                    "ValueError: negative or null amount_cents in charge calculation\n",
                )
                return

            if (
                not isinstance(item, str)
                or not item
                or len(item) > 200
                or not isinstance(amount, int)
                or isinstance(amount, bool)
                or amount <= 0
                or amount > 10_000_000
                or currency not in ("USD", "EUR")
            ):
                await _send_json(422, {"error": "validation_failed"})
                return

            charge_id = "chg-direct"
            if upstream_url:
                with httpx.Client(timeout=2.0) as up_client:
                    ok = False
                    for _ in range(10):
                        resp = up_client.post(
                            f"{upstream_url}/charges",
                            json={"amount_cents": amount, "currency": currency},
                            headers={"X-API-Key": "s9-upstream-secret-key"},
                        )
                        if resp.status_code == 200:
                            charge_id = resp.json()["id"]
                            ok = True
                            break
                    if not ok:
                        await _send_json(502, {"error": "upstream_unavailable"})
                        return

            order_id = f"ord-{100 + len(state['orders'])}"
            order_rec = {
                "id": order_id,
                "owner": actor or "user_a",
                "item": item,
                "amount_cents": amount,
                "currency": currency,
                "status": "paid",
                "charge_id": charge_id,
            }
            state["orders"][order_id] = order_rec

            def _persist_async() -> None:
                time.sleep(0.06)
                db = sqlite3.connect(db_path)
                db.execute(
                    "INSERT OR REPLACE INTO orders (id, owner, item, amount_cents, status) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (order_id, order_rec["owner"], item, amount, "paid"),
                )
                db.commit()
                db.close()

            threading.Thread(target=_persist_async, daemon=True).start()
            await _send_json(201, order_rec)
            return

        # POST /payments
        if method == "POST" and path == "/payments":
            idem_key = raw_headers.get("idempotency-key", "")
            # Bug #3 (Concurrency / Idempotency Race): missing lock when buggy=True
            if buggy:
                existing = state["payments_by_key"].get(idem_key)
                if existing is not None:
                    await _send_json(200, existing)
                    return
                await asyncio.sleep(0.03)
                state["payment_count"] += 1
                payment = {"id": f"pay-{state['payment_count']}", "status": "captured"}
                if idem_key:
                    state["payments_by_key"][idem_key] = payment
                await _send_json(201, payment)
                return

            if state["async_lock"] is None:
                state["async_lock"] = asyncio.Lock()
            async with state["async_lock"]:
                if idem_key and idem_key in state["payments_by_key"]:
                    await _send_json(200, state["payments_by_key"][idem_key])
                    return
                await asyncio.sleep(0.01)
                state["payment_count"] += 1
                payment = {"id": f"pay-{state['payment_count']}", "status": "captured"}
                if idem_key:
                    state["payments_by_key"][idem_key] = payment
                await _send_json(201, payment)
                return

        await _send_json(404, {"error": "not_found"})

    return app, state
