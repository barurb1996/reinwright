"""Idiomatic `pytest + httpx` API test suite (0 Reinwright imports)."""

from __future__ import annotations

import os

import httpx

ALICE_HEADERS = {"Authorization": "Bearer bench-tok-alice"}


def test_httpx_live_api() -> None:
    """Standard pytest + httpx suite against live HTTP `API_BASE_URL`."""
    base_url = os.environ["API_BASE_URL"]

    with httpx.Client(base_url=base_url, timeout=5.0) as client:
        # 1. Health check
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        # 2. Authenticated GET /orders/ord-100
        order_resp = client.get("/orders/ord-100", headers=ALICE_HEADERS)
        assert order_resp.status_code == 200
        order = order_resp.json()
        assert order["id"] == "ord-100"
        assert order["status"] == "paid"

        # 3. Unauthenticated GET returns 401
        anon_resp = client.get("/orders/ord-100")
        assert anon_resp.status_code == 401

        # 4. Create order (POST /orders)
        create_resp = client.post(
            "/orders",
            json={"item": "enterprise-seat", "amount_cents": 4900, "currency": "USD"},
            headers=ALICE_HEADERS,
        )
        assert create_resp.status_code == 201
        created = create_resp.json()
        assert created["item"] == "enterprise-seat"
        assert created["status"] == "paid"

        # 5. Sequential idempotent payment retry (POST /payments)
        p1 = client.post(
            "/payments",
            json={"amount_cents": 4900},
            headers={"Idempotency-Key": "httpx-idem-key-1"},
        )
        p2 = client.post(
            "/payments",
            json={"amount_cents": 4900},
            headers={"Idempotency-Key": "httpx-idem-key-1"},
        )
        assert p1.status_code in (200, 201)
        assert p2.status_code in (200, 201)
        assert p1.json()["id"] == p2.json()["id"]
