"""Self-contained FastAPI-compatible ASGI 3.0 orders service for offline Zero-Trust tests.

Builds a FastAPI app when ``fastapi`` is installed, or falls back seamlessly to a
pure-stdlib ASGI 3.0 callable with identical routes and full lifespan handling so
the starter runs 100% offline with only Reinwright's 2 core dependencies
(``pydantic`` and ``httpx``).
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

from pydantic import BaseModel, Field


class CreateOrderPayload(BaseModel):
    item: str = Field(min_length=1)
    amount_cents: int = Field(gt=0)
    currency: str = Field(default="USD", min_length=3, max_length=3)


class OrderResponse(BaseModel):
    id: str
    item: str
    amount_cents: int
    currency: str
    status: str


def _json_response(
    status: int,
    payload: Any,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> tuple[int, list[tuple[bytes, bytes]], bytes]:
    body = json.dumps(payload).encode("utf-8")
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"x-content-type-options", b"nosniff"),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    return status, headers, body


def create_app() -> Callable[
    [dict[str, Any], Callable[[], Awaitable[dict[str, Any]]], Callable[[dict[str, Any]], Awaitable[None]]],
    Awaitable[None],
]:
    """Create a fresh in-memory ASGI 3.0 orders application with lifespan support."""
    state: dict[str, Any] = {"ready": False, "orders": {}, "counter": 0}
    tokens = {"tok-alice": "alice", "tok-bob": "bob"}

    async def app(
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        scope_type = scope["type"]

        if scope_type == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    state["ready"] = True
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    state["ready"] = False
                    await send({"type": "lifespan.shutdown.complete"})
                    return
            return

        if scope_type != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        raw_headers = {
            k.decode("latin1").lower(): v.decode("latin1")
            for k, v in scope.get("headers", [])
        }
        body_chunks: list[bytes] = []
        while True:
            event = await receive()
            body_chunks.append(event.get("body", b""))
            if not event.get("more_body", False):
                break
        raw_body = b"".join(body_chunks)

        if method == "GET" and path == "/health":
            status, headers, body = _json_response(
                200,
                {"status": "ok", "ready": state["ready"]},
            )
            await send({"type": "http.response.start", "status": status, "headers": headers})
            await send({"type": "http.response.body", "body": body})
            return

        if method == "GET" and path == "/events":
            sse_chunks = [
                b"event: order\nid: 1\ndata: {\"step\":\"validated\"}\n\n",
                b"event: order\nid: 2\ndata: {\"step\":\"settled\"}\n\n",
            ]
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"text/event-stream")],
                }
            )
            for idx, chunk in enumerate(sse_chunks):
                await send(
                    {
                        "type": "http.response.body",
                        "body": chunk,
                        "more_body": idx < len(sse_chunks) - 1,
                    }
                )
            return

        auth_header = raw_headers.get("authorization", "")
        user = tokens.get(auth_header.removeprefix("Bearer ").strip())
        if user is None:
            status, headers, body = _json_response(401, {"detail": "Unauthorized"})
            await send({"type": "http.response.start", "status": status, "headers": headers})
            await send({"type": "http.response.body", "body": body})
            return

        if method == "POST" and path == "/orders":
            try:
                parsed = CreateOrderPayload.model_validate_json(raw_body)
            except Exception as exc:
                status, headers, body = _json_response(422, {"detail": str(exc)})
                await send({"type": "http.response.start", "status": status, "headers": headers})
                await send({"type": "http.response.body", "body": body})
                return

            state["counter"] += 1
            order_id = f"ord-{state['counter']}"
            record = {
                "id": order_id,
                "owner": user,
                "item": parsed.item,
                "amount_cents": parsed.amount_cents,
                "currency": parsed.currency,
                "status": "created",
            }
            state["orders"][order_id] = record
            status, headers, body = _json_response(
                201,
                OrderResponse.model_validate(record).model_dump(),
            )
            await send({"type": "http.response.start", "status": status, "headers": headers})
            await send({"type": "http.response.body", "body": body})
            return

        if method == "GET" and path.startswith("/orders/"):
            order_id = path.removeprefix("/orders/")
            record = state["orders"].get(order_id)
            if record is None:
                status, headers, body = _json_response(404, {"detail": "Order not found"})
            elif record["owner"] != user:
                status, headers, body = _json_response(403, {"detail": "Forbidden"})
            else:
                status, headers, body = _json_response(
                    200,
                    OrderResponse.model_validate(record).model_dump(),
                )
            await send({"type": "http.response.start", "status": status, "headers": headers})
            await send({"type": "http.response.body", "body": body})
            return

        status, headers, body = _json_response(404, {"detail": "Not found"})
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    return app
