"""Idiomatic Playwright `APIRequestContext` API test suite (0 Reinwright imports)."""

from __future__ import annotations

import os

from playwright.sync_api import sync_playwright

ALICE_HEADERS = {"Authorization": "Bearer bench-tok-alice"}


def test_playwright_api_request_context() -> None:
    """Standard Playwright APIRequestContext suite against live HTTP `API_BASE_URL`."""
    base_url = os.environ["API_BASE_URL"]

    with sync_playwright() as pw:
        ctx = pw.request.new_context(base_url=base_url)
        try:
            # 1. Health check
            health = ctx.get("/health")
            assert health.status == 200
            assert health.json()["status"] == "ok"

            # 2. Authenticated GET /orders/ord-100
            order_resp = ctx.get("/orders/ord-100", headers=ALICE_HEADERS)
            assert order_resp.status == 200
            order = order_resp.json()
            assert order["id"] == "ord-100"
            assert order["status"] == "paid"

            # 3. Unauthenticated GET returns 401
            anon_resp = ctx.get("/orders/ord-100")
            assert anon_resp.status == 401

            # 4. Create order (POST /orders)
            create_resp = ctx.post(
                "/orders",
                data={"item": "enterprise-seat", "amount_cents": 4900, "currency": "USD"},
                headers=ALICE_HEADERS,
            )
            assert create_resp.status == 201
            created = create_resp.json()
            assert created["item"] == "enterprise-seat"
            assert created["status"] == "paid"

            # 5. Sequential idempotent payment retry (POST /payments)
            p1 = ctx.post(
                "/payments",
                data={"amount_cents": 4900},
                headers={"Idempotency-Key": "pw-idem-key-1"},
            )
            p2 = ctx.post(
                "/payments",
                data={"amount_cents": 4900},
                headers={"Idempotency-Key": "pw-idem-key-1"},
            )
            assert p1.status in (200, 201)
            assert p2.status in (200, 201)
            assert p1.json()["id"] == p2.json()["id"]
        finally:
            ctx.dispose()
