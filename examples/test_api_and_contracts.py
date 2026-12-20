"""Example: Zero-Trust API, GraphQL, OpenAPI 3.0, Schema Snapshots & k6 Export.

Demonstrates:
- Browserless `(api, harness)` testing — Playwright NEVER launches for API-only tests.
- Automatic Bearer auth header redaction in captured `NetworkRecord`s.
- Fluent deterministic `APIResponse` assertions (`expect_status`, `expect_schema`,
  `expect_json_path`, `expect_latency_under`, `expect_no_graphql_errors`).
- Bounded AI API probing (`ai_api.explore(...)`) with deterministic allowlists
  (`allowed_methods`, `allowed_paths`, `max_requests`) and NO `ai.assert_that()`.
- OpenAPI 3.0 conformance (`harness.expect_openapi_conformance`), traffic schema
  snapshot gating (`harness.expect_schema_snapshot`), and secret-redacted Grafana k6
  load script generation (`records_to_k6_script()`).

Run against your API server:
    pytest examples/test_api_and_contracts.py \\
        --reinwright-api-base-url=https://api.example.com \\
        --reinwright-provider=openai
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from reinwright import (
    AIAPIExplorer,
    AssertionHarness,
    ReinwrightAPIClient,
)
from reinwright.api import bearer_auth
from reinwright.perf.journey_bridge import records_to_k6_script

ORDERS_OPENAPI_SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Orders Service", "version": "1.0.0"},
    "paths": {
        "/health": {
            "get": {
                "responses": {
                    "200": {
                        "description": "Service healthy",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["status"],
                                    "properties": {"status": {"type": "string"}},
                                }
                            }
                        },
                    }
                }
            }
        },
        "/api/orders": {
            "post": {
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["sku", "quantity"],
                                "properties": {
                                    "sku": {"type": "string"},
                                    "quantity": {"type": "integer", "minimum": 1},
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
                                    "required": ["order_id", "status", "total_cents"],
                                    "properties": {
                                        "order_id": {"type": "string"},
                                        "status": {"type": "string"},
                                        "total_cents": {"type": "integer", "minimum": 1},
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


class HealthPayload(BaseModel):
    """Typed healthcheck contract."""

    status: str


class OrderCreated(BaseModel):
    """Typed order creation response."""

    order_id: str
    status: str
    total_cents: int = Field(gt=0)


def test_rest_api_openapi_snapshot_and_k6_export(
    api: ReinwrightAPIClient,
    harness: AssertionHarness,
    tmp_path: Path,
) -> None:
    """Validate REST responses against Pydantic v2, OpenAPI 3.0, schema snapshot, and export k6."""
    harness.invariants(
        no_5xx=True,
        no_secret_leaks=True,
        require_security_headers=False,
    )
    harness.expect_openapi_conformance(ORDERS_OPENAPI_SPEC)
    harness.expect_network(
        r"/api/orders$",
        method="POST",
        status=201,
        response_schema=OrderCreated,
        max_duration_ms=500.0,
    )

    # 1. Health check with fluent deterministic assertions
    api.get("/health").expect_status(200).expect_schema(HealthPayload).expect_json_path(
        "status", "ok"
    ).expect_latency_under(300.0)

    # 2. Authenticated POST request (Authorization header is automatically redacted)
    created = api.post(
        "/api/orders",
        headers=bearer_auth("demo-session-token"),
        json={"sku": "KB-PRO-01", "quantity": 2},
    )
    created.expect_status(201).expect_schema(OrderCreated).expect_json_path("status", "confirmed")

    # 3. Record/verify a traffic schema snapshot baseline and export a redacted k6 script
    snapshot_file = tmp_path / "orders_schema_snapshot.json"
    drift = harness.expect_schema_snapshot(snapshot_file, update_baseline=True)
    assert drift == []
    assert snapshot_file.exists()

    k6_script = records_to_k6_script(harness.network_records, vus=10, duration="30s")
    assert "demo-session-token" not in k6_script
    assert "import http from 'k6/http';" in k6_script

    harness.verify()


def test_graphql_and_bounded_ai_api_exploration(
    api: ReinwrightAPIClient,
    ai_api: AIAPIExplorer,
    harness: AssertionHarness,
) -> None:
    """Exercise GraphQL error invariants and bounded AI API probing ("AI Probes, Human Judges")."""
    harness.invariants(
        no_5xx=True,
        no_graphql_errors=True,
        no_secret_leaks=True,
    )

    # 1. Deterministic GraphQL query check
    gql_resp = api.graphql(
        "/graphql",
        """
        query GetCatalog {
          products {
            id
            name
          }
        }
        """,
    )
    gql_resp.expect_status(200).expect_no_graphql_errors().expect_json_path(
        "data.products[0].id", exists=True
    )

    # 2. Untrusted AI proposes read-only probes strictly within allowlisted paths/methods
    report = ai_api.explore(
        "Probe catalog and health endpoints for unexpected 5xx errors or schema anomalies",
        allowed_methods=["GET"],
        allowed_paths=["/health", "/api/products*"],
        max_requests=5,
        seed_context="Start with /health then check /api/products",
    )
    assert report.requests_sent <= 5

    # Human AssertionHarness deterministically verifies no 5xx or secret leaks occurred
    harness.verify()
