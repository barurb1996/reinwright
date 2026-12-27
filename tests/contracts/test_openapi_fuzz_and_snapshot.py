"""Offline unit tests for deterministic OpenAPI fuzzing and traffic schema snapshots."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from reinwright.contracts import (
    FuzzCase,
    build_traffic_snapshot,
    compare_traffic_against_snapshot,
    detect_schema_drift,
    generate_fuzz_cases,
    load_traffic_schema_snapshot,
    run_openapi_fuzz,
    save_traffic_schema_snapshot,
)
from reinwright.types import NetworkRecord, SecuritySeverity, TestEvidence


def _sample_openapi_spec() -> dict[str, Any]:
    return {
        "openapi": "3.0.3",
        "info": {"title": "Orders API", "version": "1.0.0"},
        "components": {
            "schemas": {
                "CreateOrderRequest": {
                    "type": "object",
                    "required": ["item", "price", "priority"],
                    "properties": {
                        "item": {"type": "string", "minLength": 2},
                        "price": {"type": "number", "minimum": 0},
                        "quantity": {"type": "integer", "minimum": 1},
                        "rush": {"type": "boolean"},
                        "priority": {"type": "string", "enum": ["low", "normal", "high"]},
                        "api_key": {"type": "string"},
                    },
                },
                "RecursiveNode": {
                    "type": "object",
                    "properties": {
                        "label": {"type": "string"},
                        "parent": {"$ref": "#/components/schemas/RecursiveNode"},
                    },
                },
            }
        },
        "paths": {
            "/orders": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/CreateOrderRequest"}
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            },
            "/orders/{id}": {
                "parameters": [
                    {
                        "name": "id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "integer"},
                    }
                ],
                "get": {
                    "responses": {"200": {"description": "OK"}},
                },
                "delete": {
                    "responses": {"204": {"description": "Deleted"}},
                },
            },
            "/tree": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/RecursiveNode"}
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }


def test_generate_fuzz_cases_determinism_and_seed_diversity() -> None:
    spec = _sample_openapi_spec()

    run_a = generate_fuzz_cases(spec, seed=42, max_cases_per_endpoint=12)
    run_b = generate_fuzz_cases(spec, seed=42, max_cases_per_endpoint=12)
    run_c = generate_fuzz_cases(spec, seed=99, max_cases_per_endpoint=12)

    assert run_a
    assert all(isinstance(c, FuzzCase) for c in run_a)
    assert [c.model_dump() for c in run_a] == [c.model_dump() for c in run_b]
    assert [c.model_dump() for c in run_a] != [c.model_dump() for c in run_c]

    # Respects max_cases_per_endpoint per endpoint/method
    post_orders = [c for c in run_a if c.method == "POST" and c.path == "/orders"]
    assert len(post_orders) == 12


def test_generate_fuzz_cases_covers_all_mutation_categories_and_refs() -> None:
    spec = _sample_openapi_spec()
    cases = generate_fuzz_cases(spec, seed=7, max_cases_per_endpoint=100)

    order_cases = [c for c in cases if c.method == "POST" and c.path == "/orders"]
    mutations = {c.mutation for c in order_cases}

    # All required mutation categories are present
    expected_mutations = {
        "missing_required",
        "null_value",
        "wrong_type",
        "negative_number",
        "zero_number",
        "extreme_number",
        "empty_string",
        "long_string",
        "sqli_canary",
        "xss_canary",
        "invalid_enum",
        "empty_body",
        "wrong_root_type",
    }
    assert expected_mutations.issubset(mutations)

    # Verify specific mutation payloads
    missing_fields = {c.field_path for c in order_cases if c.mutation == "missing_required"}
    assert missing_fields == {"item", "price", "priority"}
    for case in order_cases:
        if case.mutation == "missing_required":
            assert isinstance(case.json_body, dict)
            assert case.field_path not in case.json_body
        elif case.mutation == "null_value":
            assert case.json_body[case.field_path] is None
        elif case.mutation == "wrong_type":
            if case.field_path in {"price", "quantity"}:
                assert case.json_body[case.field_path] == "not-a-number"
            elif case.field_path in {"item", "priority", "api_key"}:
                assert case.json_body[case.field_path] == 12345
            elif case.field_path == "rush":
                assert case.json_body[case.field_path] == "yes"
        elif case.mutation == "negative_number":
            assert case.json_body[case.field_path] == -1
        elif case.mutation == "zero_number":
            assert case.json_body[case.field_path] == 0
        elif case.mutation == "extreme_number":
            assert case.json_body[case.field_path] == 10**12
        elif case.mutation == "empty_string":
            assert case.json_body[case.field_path] == ""
        elif case.mutation == "long_string":
            assert case.json_body[case.field_path] == "A" * 10_000
        elif case.mutation == "sqli_canary":
            assert case.json_body[case.field_path] == "' OR '1'='1"
        elif case.mutation == "xss_canary":
            assert case.json_body[case.field_path] == "<script>alert(1)</script>"
        elif case.mutation == "invalid_enum":
            assert case.json_body[case.field_path] == "__invalid_enum__"
        elif case.mutation == "empty_body":
            assert case.json_body == {}

    wrong_root_bodies = [c.json_body for c in order_cases if c.mutation == "wrong_root_type"]
    assert [] in wrong_root_bodies
    assert "invalid" in wrong_root_bodies

    # Path parameter substitution + negative/boundary path values for GET/DELETE
    get_order_paths = {c.path for c in cases if c.method == "GET" and c.path.startswith("/orders/")}
    assert {"/orders/1", "/orders/-1", "/orders/0", "/orders/invalid-id"}.issubset(get_order_paths)

    del_order_paths = {
        c.path for c in cases if c.method == "DELETE" and c.path.startswith("/orders/")
    }
    assert {"/orders/1", "/orders/-1", "/orders/0", "/orders/invalid-id"}.issubset(del_order_paths)

    # Cyclic $ref (/tree -> RecursiveNode) did not infinite-loop and still produced cases
    tree_cases = [c for c in cases if c.method == "POST" and c.path == "/tree"]
    assert tree_cases


def test_generate_fuzz_cases_include_methods_filter() -> None:
    spec = _sample_openapi_spec()
    only_get = generate_fuzz_cases(spec, seed=42, include_methods=("GET",))
    assert only_get
    assert {c.method for c in only_get} == {"GET"}


def test_run_openapi_fuzz_detects_500_stack_trace_and_secret_leak_with_redaction(
    tmp_path: Path,
) -> None:
    spec = _sample_openapi_spec()
    spec_file = tmp_path / "openapi.json"
    spec_file.write_text(json.dumps(spec), encoding="utf-8")

    fake_aws_key = "AKIAIOSFODNN7EXAMPLE"
    fake_gh_token = "ghp_1234567890abcdefghij1234567890abcd"

    def request_fn(method: str, path: str, headers: dict[str, str], json_body: Any) -> NetworkRecord:
        if method == "POST" and path == "/orders" and isinstance(json_body, dict):
            price = json_body.get("price")
            if price is None or (isinstance(price, (int, float)) and price < 0):
                return NetworkRecord(
                    method=method,
                    url=f"http://test.local{path}",
                    status=500,
                    request_body=json_body,
                    response_body=(
                        "Traceback (most recent call last):\n"
                        '  File "/app/orders.py", line 42, in create_order\n'
                        "    total = price * qty\n"
                        "TypeError: unsupported operand type(s)\n"
                        f"DEBUG_AWS={fake_aws_key}"
                    ),
                )
            item = json_body.get("item")
            if isinstance(item, str) and len(item) >= 10_000:
                return NetworkRecord(
                    method=method,
                    url=f"http://test.local{path}",
                    status=500,
                    request_body=json_body,
                    response_body=f'{{"error": "overflow", "token": "{fake_gh_token}"}}',
                )
        if method == "GET" and path == "/orders/-1":
            return NetworkRecord(
                method=method,
                url=f"http://test.local{path}",
                status=500,
                response_body="sqlite3.OperationalError: near '-': syntax error",
            )
        return NetworkRecord(
            method=method,
            url=f"http://test.local{path}",
            status=422,
            request_body=json_body,
            response_body={"error": "validation_failed"},
        )

    report = run_openapi_fuzz(request_fn, spec_file, seed=42, max_cases_per_endpoint=50)

    assert report.passed is False
    assert report.seed == 42
    assert report.total_cases > 0
    assert report.server_errors >= 3
    assert report.stack_trace_leaks >= 2
    assert report.secret_leaks >= 2
    assert "POST /orders" in report.endpoints_tested

    kinds = {f.kind for f in report.findings}
    assert {"server_error", "stack_trace", "secret_leak"}.issubset(kinds)

    rule_ids = {sf.rule_id for sf in report.security_findings}
    assert {
        "openapi-fuzz-5xx",
        "openapi-fuzz-stack-trace",
        "openapi-fuzz-secret-leak",
    }.issubset(rule_ids)

    secret_findings = [f for f in report.findings if f.kind == "secret_leak"]
    assert all(f.severity == SecuritySeverity.CRITICAL for f in secret_findings)

    # Raw secrets MUST NEVER appear anywhere in the serialized report!
    serialized = report.model_dump_json()
    assert fake_aws_key not in serialized
    assert fake_gh_token not in serialized
    assert "[REDACTED]" in serialized

    # Long payload string (10k chars) must be truncated and sensitive keys redacted
    long_findings = [f for f in report.findings if f.mutation == "long_string"]
    assert long_findings
    payload = long_findings[0].redacted_payload
    assert isinstance(payload, dict)
    assert "(len=10000)" in str(payload["item"])
    assert len(str(payload["item"])) < 250
    assert payload["api_key"] == "[REDACTED]"


def test_run_openapi_fuzz_passes_when_endpoint_validates_inputs() -> None:
    spec = _sample_openapi_spec()

    def strict_handler(
        method: str, path: str, headers: dict[str, str], json_body: Any
    ) -> NetworkRecord:
        return NetworkRecord(
            method=method,
            url=f"http://test.local{path}",
            status=400 if method in {"POST", "PUT", "PATCH"} else 404,
            request_body=json_body,
            response_body={"detail": "Invalid input rejected"},
        )

    report = run_openapi_fuzz(strict_handler, spec, seed=42, max_cases_per_endpoint=12)
    assert report.passed is True
    assert report.server_errors == 0
    assert report.stack_trace_leaks == 0
    assert report.secret_leaks == 0
    assert report.findings == []
    assert report.security_findings == []


def test_run_openapi_fuzz_fail_flags_behavior() -> None:
    spec = {
        "openapi": "3.0.3",
        "paths": {
            "/ping": {
                "get": {"responses": {"200": {"description": "OK"}}},
            }
        },
    }
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEyMyJ9.signature_abcdef123456"

    def leaky_500(method: str, path: str, headers: dict[str, str], json_body: Any) -> NetworkRecord:
        return NetworkRecord(
            method=method,
            url=f"http://test.local{path}",
            status=503,
            response_body={"msg": "unavailable", "jwt": fake_jwt},
        )

    report = run_openapi_fuzz(
        leaky_500,
        spec,
        seed=1,
        fail_on_5xx=False,
        fail_on_secret_leak=False,
    )
    assert report.passed is True
    assert report.server_errors == 1
    assert report.secret_leaks == 1
    # Even when fail_on_secret_leak=False, secrets are still detected, recorded, and redacted
    assert fake_jwt not in report.model_dump_json()


def test_traffic_schema_snapshot_save_compare_and_breaking_drift(tmp_path: Path) -> None:
    baseline_records = [
        NetworkRecord(
            method="GET",
            url="https://api.example.com/v1/orders",
            status=200,
            response_body={
                "items": [{"id": 1, "total": 19.99, "currency": "USD"}],
                "count": 1,
            },
        ),
        NetworkRecord(
            method="POST",
            url="https://api.example.com/v1/orders",
            status=201,
            response_body={"id": 2, "status": "created"},
        ),
    ]
    snapshot_path = tmp_path / "contracts" / "orders.snapshot.json"

    # Missing baseline with update_baseline=False raises helpful FileNotFoundError
    with pytest.raises(FileNotFoundError, match="--reinwright-update-contracts"):
        compare_traffic_against_snapshot(baseline_records, snapshot_path, update_baseline=False)

    # update_baseline=True creates snapshot and returns []
    assert compare_traffic_against_snapshot(baseline_records, snapshot_path, update_baseline=True) == []
    assert snapshot_path.exists()
    raw_bytes = snapshot_path.read_bytes()
    assert b"\r\n" not in raw_bytes
    assert raw_bytes.endswith(b"\n")

    # Identical traffic produces no drift
    assert compare_traffic_against_snapshot(baseline_records, snapshot_path) == []

    # Saved snapshot is directly compatible with detect_schema_drift
    loaded = load_traffic_schema_snapshot(snapshot_path)
    assert loaded["GET /v1/orders"]["x-status-codes"] == [200]
    assert loaded["POST /v1/orders"]["x-status-codes"] == [201]
    assert detect_schema_drift(loaded, build_traffic_snapshot(baseline_records)) == []

    # Breaking changes: removed field (`currency`), changed type (`count`: integer -> string),
    # and removed status code (`201` -> `200` on POST /v1/orders)
    drifted_records = [
        NetworkRecord(
            method="GET",
            url="https://api.example.com/v1/orders",
            status=200,
            response_body={
                "items": [{"id": 1, "total": 19.99}],
                "count": "one",
            },
        ),
        NetworkRecord(
            method="POST",
            url="https://api.example.com/v1/orders",
            status=200,
            response_body={"id": 2, "status": "created"},
        ),
    ]

    drift = compare_traffic_against_snapshot(drifted_records, snapshot_path)
    by_change = {(d.method, d.endpoint, d.change_type, d.field_path): d for d in drift}

    removed_currency = by_change[("GET", "/v1/orders", "field_removed", "$.items[].currency")]
    assert removed_currency.breaking is True

    changed_count = by_change[("GET", "/v1/orders", "type_changed", "$.count")]
    assert changed_count.breaking is True
    assert changed_count.previous == "integer"
    assert changed_count.current == "string"

    removed_status = by_change[("POST", "/v1/orders", "status_code_removed", "$status")]
    assert removed_status.breaking is True
    assert removed_status.previous == 201
    assert removed_status.current == [200]


def test_load_traffic_schema_snapshot_supports_snapshot_and_test_evidence_json(
    tmp_path: Path,
) -> None:
    records = [
        NetworkRecord(
            method="GET",
            url="https://api.example.com/users/42",
            status=200,
            response_body={"id": 42, "email": "alice@example.com"},
        ),
        NetworkRecord(
            method="GET",
            url="https://api.example.com/users/42",
            status=500,
            response_body={"error": "transient"},
        ),
    ]

    snap_file = save_traffic_schema_snapshot(records, tmp_path / "direct.snapshot.json")
    direct_loaded = load_traffic_schema_snapshot(snap_file)

    evidence = TestEvidence(test_name="test_user_profile", network=records)
    evidence_file = tmp_path / "evidence.json"
    evidence_file.write_text(evidence.model_dump_json(indent=2), encoding="utf-8")

    evidence_loaded = load_traffic_schema_snapshot(evidence_file)
    assert evidence_loaded == direct_loaded
    assert evidence_loaded["GET /users/{id}"]["x-status-codes"] == [200]
    assert set(evidence_loaded["GET /users/{id}"]["properties"].keys()) == {"email", "id"}
