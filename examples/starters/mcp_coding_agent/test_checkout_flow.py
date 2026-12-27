"""Sample Zero-Trust checkout flow invoked by coding agents via MCP `verify_flow`.

Coding agents call the Reinwright MCP Verification Gate tool:
    verify_flow(target="examples/starters/mcp_coding_agent/test_checkout_flow.py")

Run directly offline:
    pytest examples/starters/mcp_coding_agent/test_checkout_flow.py -v
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

from pydantic import BaseModel

from reinwright import AssertionHarness, ReinwrightAPIClient
from reinwright.api import bearer_auth


class CheckoutReceipt(BaseModel):
    order_id: str
    subtotal_cents: int
    tax_cents: int
    total_cents: int
    status: str


def _build_checkout_asgi() -> Callable[
    [dict[str, Any], Callable[[], Awaitable[dict[str, Any]]], Callable[[dict[str, Any]], Awaitable[None]]],
    Awaitable[None],
]:
    async def app(
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope["type"] != "http":
            return
        body_parts: list[bytes] = []
        while True:
            msg = await receive()
            body_parts.append(msg.get("body", b""))
            if not msg.get("more_body", False):
                break
        if scope["method"] == "POST" and scope["path"] == "/api/checkout":
            payload = json.loads(b"".join(body_parts).decode("utf-8"))
            subtotal = int(payload["subtotal_cents"])
            tax = round(subtotal * 0.08)
            receipt = {
                "order_id": "ord-mcp-001",
                "subtotal_cents": subtotal,
                "tax_cents": tax,
                "total_cents": subtotal + tax,
                "status": "paid",
            }
            encoded = json.dumps(receipt).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 201,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send({"type": "http.response.body", "body": encoded})
            return
        await send({"type": "http.response.start", "status": 404, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    return app


def test_checkout_flow_for_mcp_verify_flow(harness: AssertionHarness) -> None:
    """Deterministic checkout flow verified by coding agents through `verify_flow`."""
    harness.invariants(no_5xx=True, no_secret_leaks=True)
    harness.expect_network("/api/checkout", method="POST", status=201)

    with ReinwrightAPIClient.from_asgi(
        _build_checkout_asgi(),
        on_record=harness.record_network,
        on_assertion=harness.record_assertion_result,
    ) as api:
        resp = api.post(
            "/api/checkout",
            headers=bearer_auth("mcp-demo-token"),
            json={"items": ["zero-trust-book"], "subtotal_cents": 2500},
        )
        resp.expect_status(201).expect_schema(CheckoutReceipt)
        receipt = CheckoutReceipt.model_validate(resp.body)
        harness.assert_that(
            "checkout_math_exact",
            receipt.subtotal_cents + receipt.tax_cents == receipt.total_cents,
            f"Expected subtotal + tax == total, got {receipt}",
        )
        harness.verify()
