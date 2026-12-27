"""Offline Async ASGI Zero-Trust starter test (2 core deps, 0 browser launches, $0.00).

Run directly with plain pytest (no pytest-asyncio plugin required):
    pytest examples/starters/fastapi_async_zero_trust/test_api_zero_trust.py -v
"""

from __future__ import annotations

import asyncio

from app import OrderResponse, create_app

from reinwright import AsyncAssertionHarness, AsyncReinwrightAPIClient
from reinwright.api import bearer_auth
from reinwright.redaction import REDACTED


async def _run_orders_lifecycle() -> None:
    app = create_app()
    async with (
        AsyncAssertionHarness(test_name="test_async_asgi_orders_zero_trust") as harness,
        AsyncReinwrightAPIClient.from_asgi(app) as api,
    ):
        harness.attach_async_api(api)
        harness.invariants(no_5xx=True, no_secret_leaks=True)
        harness.expect_network("/orders", method="POST", status=201)

        # 1. Verify ASGI lifespan startup ran cleanly
        health = await api.get("/health")
        health.expect_status(200).expect_json_path("ready", True)

        # 2. Create an order with automatic Authorization redaction in telemetry
        created = await api.post(
            "/orders",
            headers=bearer_auth("tok-alice"),
            json={"item": "mechanical-keyboard", "amount_cents": 12900, "currency": "USD"},
        )
        created.expect_status(201).expect_schema(OrderResponse).expect_json_path("status", "created")
        order_id = created.body["id"]

        # 3. Verify tenant isolation (owner allowed, another user forbidden)
        owner_read = await api.get(f"/orders/{order_id}", headers=bearer_auth("tok-alice"))
        owner_read.expect_status(200).expect_json_path("amount_cents", 12900)

        other_user_read = await api.get(f"/orders/{order_id}", headers=bearer_auth("tok-bob"))
        other_user_read.expect_status(403)

        # 4. Verify secrets are redacted in captured NetworkRecord telemetry
        auth_records = [r for r in harness.network_records if "authorization" in {k.lower() for k in r.request_headers}]
        harness.assert_that(
            "bearer_tokens_redacted",
            all(
                v == REDACTED
                for rec in auth_records
                for k, v in rec.request_headers.items()
                if k.lower() == "authorization"
            ),
            "All recorded Authorization headers must be redacted.",
        )

        # 5. Verify native async Server-Sent Events (SSE) streaming
        events = [ev.json()["step"] async for ev in api.stream_sse("/events")]
        harness.assert_that(
            "sse_order_steps",
            events == ["validated", "settled"],
            f"Unexpected SSE events: {events!r}",
        )


def test_async_asgi_orders_zero_trust() -> None:
    """Execute the full async ASGI Zero-Trust verification flow offline."""
    asyncio.run(_run_orders_lifecycle())
