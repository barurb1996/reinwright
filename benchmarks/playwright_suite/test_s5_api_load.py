"""Scenario S5: Browserless API + OpenAPI 3.0 Contract + Concurrent Load SLA.

Uses Playwright's browserless `APIRequestContext` (zero Chromium browser launch),
a shared minimal OpenAPI 3.0 spec validator, and an async `APIRequestContext`
concurrent mini load runner (`vus=4`, `iterations=20`, SLA `max_p95_ms=1500.0`,
`max_error_rate=0.05`).
"""

from __future__ import annotations

import asyncio
import json
import math
import time
from typing import Any

from playwright.async_api import async_playwright
from playwright.sync_api import sync_playwright

BASE_URL = "https://jsonplaceholder.typicode.com"
REQUEST_TIMEOUT_MS = 10_000
LOAD_VUS = 4
LOAD_ITERATIONS = 20
SLA_MAX_P95_MS = 1500.0
SLA_MAX_ERROR_RATE = 0.05

OPENAPI_SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "JSONPlaceholder Benchmark Contract", "version": "1.0.0"},
    "paths": {
        "/posts/{id}": {
            "get": {
                "responses": {
                    "200": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["userId", "id", "title", "body"],
                                    "properties": {
                                        "userId": {"type": "integer"},
                                        "id": {"type": "integer"},
                                        "title": {"type": "string", "minLength": 1},
                                        "body": {"type": "string", "minLength": 1},
                                    },
                                }
                            }
                        }
                    }
                }
            }
        },
        "/users/{id}": {
            "get": {
                "responses": {
                    "200": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["id", "name", "username", "email", "address"],
                                    "properties": {
                                        "id": {"type": "integer"},
                                        "name": {"type": "string", "minLength": 1},
                                        "username": {"type": "string", "minLength": 1},
                                        "email": {"type": "string", "format": "email"},
                                        "address": {
                                            "type": "object",
                                            "required": ["street", "city", "geo"],
                                            "properties": {
                                                "street": {"type": "string"},
                                                "city": {"type": "string"},
                                                "geo": {
                                                    "type": "object",
                                                    "required": ["lat", "lng"],
                                                    "properties": {
                                                        "lat": {"type": "string"},
                                                        "lng": {"type": "string"},
                                                    },
                                                },
                                            },
                                        },
                                    },
                                }
                            }
                        }
                    }
                }
            }
        },
    },
}


def _validate_schema(value: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Validate a decoded JSON value against an OpenAPI 3.0 schema subset."""
    errors: list[str] = []
    expected_type = schema.get("type")

    if expected_type == "object":
        if not isinstance(value, dict):
            return [f"{path}: expected object, got {type(value).__name__}"]
        for req in schema.get("required", []):
            if req not in value:
                errors.append(f"{path}.{req}: missing required field")
        for prop, prop_schema in schema.get("properties", {}).items():
            if prop in value:
                errors.extend(_validate_schema(value[prop], prop_schema, f"{path}.{prop}"))
    elif expected_type == "integer":
        if not isinstance(value, int) or isinstance(value, bool):
            errors.append(f"{path}: expected integer, got {type(value).__name__}")
    elif expected_type == "string":
        if not isinstance(value, str):
            errors.append(f"{path}: expected string, got {type(value).__name__}")
        else:
            min_len = schema.get("minLength", 0)
            if len(value) < min_len:
                errors.append(f"{path}: string shorter than minLength={min_len}")
            if schema.get("format") == "email" and "@" not in value:
                errors.append(f"{path}: invalid email format {value!r}")
    return errors


def _validate_openapi_response(
    spec: dict[str, Any],
    path_template: str,
    method: str,
    status_code: int,
    content_type: str,
    body: Any,
) -> None:
    op = spec["paths"][path_template][method.lower()]
    resp_spec = op["responses"].get(str(status_code))
    assert resp_spec is not None, f"Unexpected HTTP {status_code} for {method} {path_template}"
    assert "application/json" in content_type.lower(), f"Expected JSON content-type, got {content_type!r}"
    schema = resp_spec["content"]["application/json"]["schema"]
    errors = _validate_schema(body, schema)
    assert not errors, f"OpenAPI contract violations for {method} {path_template}: {errors}"


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    rank = max(0, min(len(sorted_values) - 1, math.ceil((pct / 100.0) * len(sorted_values)) - 1))
    return sorted_values[rank]


async def _run_concurrent_load_test(vus: int, iterations: int) -> dict[str, Any]:
    endpoints = ["/posts/1", "/users/1"]
    sem = asyncio.Semaphore(vus)
    latencies_ms: list[float] = []
    errors = 0

    async with async_playwright() as apw:
        req_ctx = await apw.request.new_context(base_url=BASE_URL, timeout=REQUEST_TIMEOUT_MS)
        try:
            async def _hit(idx: int) -> None:
                nonlocal errors
                endpoint = endpoints[idx % len(endpoints)]
                async with sem:
                    t0 = time.perf_counter()
                    try:
                        resp = await req_ctx.get(endpoint)
                        elapsed_ms = (time.perf_counter() - t0) * 1000.0
                        latencies_ms.append(elapsed_ms)
                        if resp.status != 200:
                            errors += 1
                    except Exception:
                        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                        errors += 1

            wall_start = time.perf_counter()
            await asyncio.gather(*(_hit(i) for i in range(iterations)))
            wall_s = max(time.perf_counter() - wall_start, 1e-6)
        finally:
            await req_ctx.dispose()

    sorted_lat = sorted(latencies_ms)
    error_rate = errors / max(iterations, 1)
    return {
        "vus": vus,
        "iterations": iterations,
        "errors": errors,
        "error_rate": round(error_rate, 4),
        "p50_ms": round(_percentile(sorted_lat, 50), 2),
        "p95_ms": round(_percentile(sorted_lat, 95), 2),
        "p99_ms": round(_percentile(sorted_lat, 99), 2),
        "rps": round(iterations / wall_s, 2),
    }


def test_s5_api_contract_and_load_sla() -> None:
    """S5: Browserless REST + OpenAPI 3.0 contract + concurrent load test with p95 SLA."""
    with sync_playwright() as pw:
        api = pw.request.new_context(base_url=BASE_URL, timeout=REQUEST_TIMEOUT_MS)
        try:
            # 1. GET /posts/1 + OpenAPI contract
            post_resp = api.get("/posts/1")
            assert post_resp.status == 200
            post_data = post_resp.json()
            _validate_openapi_response(
                OPENAPI_SPEC, "/posts/{id}", "GET", post_resp.status,
                post_resp.headers.get("content-type", ""), post_data,
            )
            assert post_data["id"] == 1
            assert isinstance(post_data["userId"], int)
            assert post_data["title"].strip() != ""

            # 2. GET /users/1 + OpenAPI contract
            user_resp = api.get("/users/1")
            assert user_resp.status == 200
            user_data = user_resp.json()
            _validate_openapi_response(
                OPENAPI_SPEC, "/users/{id}", "GET", user_resp.status,
                user_resp.headers.get("content-type", ""), user_data,
            )
            assert user_data["id"] == 1
            assert "@" in user_data["email"]
            assert user_data["address"]["geo"]["lat"] and user_data["address"]["geo"]["lng"]

            # 3. POST /posts
            create_payload = {"title": "reinwright-bench", "body": "zero-trust", "userId": 1}
            create_resp = api.post("/posts", data=create_payload)
            assert create_resp.status == 201
            created = create_resp.json()
            assert created["id"] == 101
            assert created["title"] == "reinwright-bench"
        finally:
            api.dispose()

    # 4. Concurrent mini load test (vus=4, iterations=20, SLA p95<=1500ms, err<=5%)
    load_stats = asyncio.run(_run_concurrent_load_test(LOAD_VUS, LOAD_ITERATIONS))
    print(f"S5_LOAD_SUMMARY={json.dumps(load_stats)}")
    assert load_stats["p95_ms"] <= SLA_MAX_P95_MS, (
        f"Load SLA breached: p95={load_stats['p95_ms']}ms > {SLA_MAX_P95_MS}ms"
    )
    assert load_stats["error_rate"] <= SLA_MAX_ERROR_RATE, (
        f"Load SLA breached: error_rate={load_stats['error_rate']} > {SLA_MAX_ERROR_RATE}"
    )
