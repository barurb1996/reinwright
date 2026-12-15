"""Scenario S9 (Standard pytest + httpx) — Backend API Test Suite (0 Reinwright imports).

Represents a typical standard Python API test suite using `pytest` + `httpx.ASGITransport`
against the shared S9 Orders & Payments ASGI application (clean vs buggy variants).
"""

from __future__ import annotations

import asyncio
import sqlite3
import time
from pathlib import Path

import httpx
import pytest
from benchmarks.s9_app import build_s9_asgi_app


async def _run_standard_httpx_checks(db_path: Path, *, buggy: bool) -> dict[str, int]:
    """Execute standard happy-path CRUD + sequential payment checks with raw `httpx`."""
    app, _state = build_s9_asgi_app(db_path=db_path, buggy=buggy)
    transport = httpx.ASGITransport(app=app)
    alice_headers = {"Authorization": "Bearer s9-tok-alice"}

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Authenticated GET /orders/ord-100
        resp_get = await client.get("/orders/ord-100", headers=alice_headers)
        assert resp_get.status_code == 200
        order_data = resp_get.json()
        assert order_data["id"] == "ord-100"
        assert order_data["status"] == "paid"

        # 2. Unauthenticated GET returns 401
        resp_anon = await client.get("/orders/ord-100")
        assert resp_anon.status_code == 401

        # 3. Happy-path POST /orders
        resp_create = await client.post(
            "/orders",
            json={"item": "enterprise-seat", "amount_cents": 4900, "currency": "USD"},
            headers=alice_headers,
        )
        assert resp_create.status_code == 201
        created_id = resp_create.json()["id"]

        # Manual sleep for async SQLite write
        time.sleep(0.15)
        conn = sqlite3.connect(db_path)
        try:
            row = conn.execute(
                "SELECT item, amount_cents, status FROM orders WHERE id = ?",
                (created_id,),
            ).fetchone()
        finally:
            conn.close()
        assert row == ("enterprise-seat", 4900, "paid")

        # 4. Sequential idempotent POST /payments retry
        p1 = await client.post(
            "/payments",
            json={"amount_cents": 4900},
            headers={"Idempotency-Key": "pay-key-1"},
        )
        p2 = await client.post(
            "/payments",
            json={"amount_cents": 4900},
            headers={"Idempotency-Key": "pay-key-1"},
        )
        assert p1.status_code in (200, 201)
        assert p2.status_code in (200, 201)
        assert p1.json()["id"] == p2.json()["id"]

    return {"bugs_detected": 0}


def test_s9_httpx_clean_backend(tmp_path: Path) -> None:
    """Standard pytest + httpx passes on clean backend."""
    result = asyncio.run(_run_standard_httpx_checks(tmp_path / "clean.db", buggy=False))
    assert result["bugs_detected"] == 0


@pytest.mark.parametrize("buggy", [True])
def test_s9_httpx_buggy_backend_silent_fp(tmp_path: Path, buggy: bool) -> None:
    """Standard pytest + httpx ALSO passes on buggy backend — missing all 4 subtle bugs (Silent FP)."""
    result = asyncio.run(_run_standard_httpx_checks(tmp_path / "buggy.db", buggy=buggy))
    assert result["bugs_detected"] == 0
