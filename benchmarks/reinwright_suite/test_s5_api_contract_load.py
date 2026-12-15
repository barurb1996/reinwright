"""Scenario S5 — Browserless API + OpenAPI 3.0 Contract + Concurrent Load SLA.

Uses Reinwright v1.0.0's native browserless `(api, harness)` fixtures (Playwright
never starts!), `harness.expect_openapi_conformance(...)`, and `harness.run_load_test(...)`.
Zero explicit selectors, zero LLM calls.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from reinwright import (
    AssertionHarness,
    LoadProfile,
    LoadTarget,
    LoadTestConfig,
    ReinwrightAPIClient,
    SLABudget,
)

BASE_URL = "https://jsonplaceholder.typicode.com"


class Post(BaseModel):
    userId: int
    id: int
    title: str
    body: str


class Geo(BaseModel):
    lat: str
    lng: str


class Address(BaseModel):
    street: str
    suite: str
    city: str
    zipcode: str
    geo: Geo


class User(BaseModel):
    id: int
    name: str
    username: str
    email: str
    address: Address


OPENAPI_SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "JSONPlaceholder Benchmark Contract", "version": "1.0.0"},
    "paths": {
        "/posts/{id}": {
            "get": {
                "parameters": [
                    {
                        "name": "id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "integer"},
                    }
                ],
                "responses": {
                    "200": {
                        "description": "Single post",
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
                        },
                    }
                },
            }
        },
        "/users/{id}": {
            "get": {
                "parameters": [
                    {
                        "name": "id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "integer"},
                    }
                ],
                "responses": {
                    "200": {
                        "description": "Single user",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["id", "name", "username", "email", "address"],
                                    "properties": {
                                        "id": {"type": "integer"},
                                        "name": {"type": "string"},
                                        "username": {"type": "string"},
                                        "email": {"type": "string"},
                                        "address": {
                                            "type": "object",
                                            "required": ["geo"],
                                            "properties": {
                                                "geo": {
                                                    "type": "object",
                                                    "required": ["lat", "lng"],
                                                    "properties": {
                                                        "lat": {"type": "string"},
                                                        "lng": {"type": "string"},
                                                    },
                                                }
                                            },
                                        },
                                    },
                                }
                            }
                        },
                    }
                },
            }
        },
        "/posts": {
            "post": {
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["title", "body", "userId"],
                                "properties": {
                                    "title": {"type": "string"},
                                    "body": {"type": "string"},
                                    "userId": {"type": "integer"},
                                },
                            }
                        }
                    },
                },
                "responses": {
                    "201": {
                        "description": "Created post",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["id", "title", "body", "userId"],
                                    "properties": {
                                        "id": {"type": "integer"},
                                        "title": {"type": "string"},
                                        "body": {"type": "string"},
                                        "userId": {"type": "integer"},
                                    },
                                }
                            }
                        },
                    }
                },
            }
        },
    },
}


def test_s5_jsonplaceholder_api_contract_load(
    api: ReinwrightAPIClient,
    harness: AssertionHarness,
) -> None:
    """S5: Browserless REST schema checks + OpenAPI 3.0 conformance + concurrent Load SLA."""
    harness.invariants(no_5xx=True, no_4xx=True)
    harness.expect_openapi_conformance(OPENAPI_SPEC, strict_paths=True)

    # 1. Functional REST checks with Pydantic schema & JSON path assertions
    post_resp = (
        api.get(f"{BASE_URL}/posts/1", timeout=10.0)
        .expect_status(200)
        .expect_schema(Post)
        .expect_json_path("id", 1)
    )
    harness.assert_that(
        "post_title_non_empty",
        bool(post_resp.json()["title"].strip()),
        detail="GET /posts/1 title is non-empty",
    )

    user_resp = (
        api.get(f"{BASE_URL}/users/1", timeout=10.0)
        .expect_status(200)
        .expect_schema(User)
        .expect_json_path("id", 1)
    )
    user_data = user_resp.json()
    harness.assert_that(
        "user_email_and_geo_valid",
        "@" in user_data["email"]
        and bool(user_data["address"]["geo"]["lat"])
        and bool(user_data["address"]["geo"]["lng"]),
        detail=f"email={user_data['email']}",
    )

    (
        api.post(
            f"{BASE_URL}/posts",
            json={"title": "reinwright-bench", "body": "zero-trust", "userId": 1},
            timeout=10.0,
        )
        .expect_status(201)
        .expect_json_path("id", 101)
        .expect_json_path("title", "reinwright-bench")
    )

    # 2. Concurrent Mini Load Test + p95 SLA Gate
    targets = [
        LoadTarget(method="GET", url=f"{BASE_URL}/posts/1", name="get_post_1"),
        LoadTarget(method="GET", url=f"{BASE_URL}/users/1", name="get_user_1"),
    ]
    load_result = harness.run_load_test(
        targets,
        LoadTestConfig(
            profile=LoadProfile.FIXED_ITERATIONS,
            vus=4,
            iterations=20,
            timeout_s=10.0,
        ),
        sla=SLABudget(max_p95_ms=1500.0, max_error_rate=0.05),
        name="jsonplaceholder_mini_load",
    )
    harness.assert_that(
        "load_test_sla_passed",
        load_result.sla_passed and load_result.total_requests == 20,
        detail=(
            f"total={load_result.total_requests}, p50={load_result.p50_ms:.1f}ms, "
            f"p95={load_result.p95_ms:.1f}ms, err_rate={load_result.error_rate:.3f}, "
            f"rps={load_result.rps:.1f}"
        ),
        expected={"sla_passed": True, "total_requests": 20},
        actual={
            "sla_passed": load_result.sla_passed,
            "total_requests": load_result.total_requests,
            "p95_ms": round(load_result.p95_ms, 2),
            "error_rate": round(load_result.error_rate, 4),
        },
    )
