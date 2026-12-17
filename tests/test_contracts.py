"""100% offline tests for `reinwright.contracts` (OpenAPI, Drift, CDC, Realtime)."""

from __future__ import annotations

import ast
import builtins
import json
import sys
import types
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import BaseModel

import reinwright
from reinwright.contracts import (
    ContractRecorder,
    ContractVerifier,
    OpenAPIValidator,
    RealtimeContractMatcher,
    RealtimeContractRule,
    anonymize_value,
    detect_schema_drift,
    infer_json_schema,
    load_openapi_spec,
    snapshot_traffic_schemas,
)
from reinwright.exceptions import ContractSchemaError
from reinwright.types import CDCContract, NetworkRecord, WebSocketMessageRecord


class OrderEvent(BaseModel):
    event: str
    order_id: int


def _sample_openapi_31_spec() -> dict[str, Any]:
    return {
        "openapi": "3.1.0",
        "info": {"title": "Orders API", "version": "1.0.0"},
        "servers": [{"url": "https://api.example.test/v1"}],
        "components": {
            "schemas": {
                "Node": {
                    "type": "object",
                    "required": ["id"],
                    "properties": {
                        "id": {"type": "string"},
                        "next": {"$ref": "#/components/schemas/Node"},
                    },
                },
                "Address": {
                    "type": "object",
                    "required": ["city", "zip"],
                    "additionalProperties": False,
                    "properties": {
                        "city": {"type": "string", "minLength": 2, "maxLength": 50},
                        "zip": {"type": "string", "pattern": r"^\d{5}$"},
                    },
                },
                "OrderItem": {
                    "type": "object",
                    "required": ["sku", "qty", "price"],
                    "properties": {
                        "sku": {"type": "string", "minLength": 1},
                        "qty": {"type": "integer", "minimum": 1, "maximum": 100},
                        "price": {"type": "number", "exclusiveMinimum": 0},
                    },
                },
                "Order": {
                    "type": "object",
                    "required": ["id", "status", "items"],
                    "properties": {
                        "id": {"type": "integer", "minimum": 1},
                        "status": {"type": "string", "enum": ["pending", "paid", "shipped"]},
                        "version": {"const": 1},
                        "note": {"type": ["string", "null"]},
                        "legacy_note": {"type": "string", "nullable": True},
                        "address": {"$ref": "#/components/schemas/Address"},
                        "items": {
                            "type": "array",
                            "minItems": 1,
                            "items": {"$ref": "#/components/schemas/OrderItem"},
                        },
                        "meta": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                        },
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
                                "schema": {
                                    "type": "object",
                                    "required": ["items"],
                                    "properties": {
                                        "items": {
                                            "type": "array",
                                            "items": {"$ref": "#/components/schemas/OrderItem"},
                                        }
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Order"}
                                }
                            },
                        },
                        "4XX": {
                            "description": "Client error",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["error"],
                                        "properties": {"error": {"type": "string"}},
                                    }
                                }
                            },
                        },
                        "default": {
                            "description": "Fallback",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["message"],
                                        "properties": {"message": {"type": "string"}},
                                    }
                                }
                            },
                        },
                    },
                }
            },
            "/orders/{id}": {
                "parameters": [
                    {
                        "name": "id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "integer", "minimum": 1},
                    }
                ],
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Order"}
                                }
                            },
                        }
                    }
                },
            },
            "/nodes/{id}": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "Cyclic node",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Node"}
                                }
                            },
                        }
                    }
                }
            },
        },
    }


def test_top_level_and_package_exports() -> None:
    assert reinwright.OpenAPIValidator is OpenAPIValidator
    assert reinwright.ContractVerifier is ContractVerifier
    assert reinwright.detect_schema_drift is detect_schema_drift


def test_load_openapi_spec_json_dict_and_missing(tmp_path: Path) -> None:
    spec = _sample_openapi_31_spec()
    assert load_openapi_spec(spec) == spec
    assert load_openapi_spec(json.dumps(spec)) == spec

    json_file = tmp_path / "openapi.json"
    json_file.write_text(json.dumps(spec), encoding="utf-8")
    assert load_openapi_spec(json_file) == spec

    with pytest.raises(ContractSchemaError, match="not found"):
        load_openapi_spec(tmp_path / "missing.json")

    with pytest.raises(ContractSchemaError, match="Invalid OpenAPI JSON"):
        load_openapi_spec("{invalid json")


def test_load_openapi_spec_yaml_missing_and_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    yaml_file = tmp_path / "openapi.yaml"
    yaml_file.write_text("openapi: '3.0.3'\npaths: {}\n", encoding="utf-8")

    # Simulate PyYAML missing
    orig_import = builtins.__import__

    def _mock_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "yaml":
            raise ImportError("No module named 'yaml'")
        return orig_import(name, *args, **kwargs)

    monkeypatch.delitem(sys.modules, "yaml", raising=False)
    monkeypatch.setattr(builtins, "__import__", _mock_import)

    with pytest.raises(ContractSchemaError, match=r"pip install reinwright\[contracts\]"):
        load_openapi_spec(yaml_file)

    # Simulate PyYAML installed via lightweight fake module
    monkeypatch.undo()
    fake_yaml = types.ModuleType("yaml")
    fake_yaml.safe_load = lambda _text: {"openapi": "3.0.3", "paths": {}}  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "yaml", fake_yaml)

    loaded = load_openapi_spec(yaml_file)
    assert loaded == {"openapi": "3.0.3", "paths": {}}


def test_openapi_validator_valid_requests_and_responses() -> None:
    validator = OpenAPIValidator(_sample_openapi_31_spec())

    valid_order = {
        "id": 42,
        "status": "paid",
        "version": 1,
        "note": None,
        "legacy_note": None,
        "address": {"city": "Warsaw", "zip": "00123"},
        "items": [{"sku": "BOOK-1", "qty": 2, "price": 19.99}],
        "meta": {"channel": "web"},
    }
    record = NetworkRecord(
        method="POST",
        url="https://api.example.test/v1/orders?dry_run=false",
        status=201,
        request_body={"items": [{"sku": "BOOK-1", "qty": 2, "price": 19.99}]},
        response_body=valid_order,
    )
    assert validator.validate_record(record) == []

    # Path template with server prefix stripped + path parameter integer check
    assert (
        validator.validate_interaction(
            method="GET",
            url_or_path="/v1/orders/42",
            status=200,
            response_body=valid_order,
        )
        == []
    )

    # Wildcard 4XX and default fallback
    assert (
        validator.validate_interaction(
            method="POST",
            url_or_path="/orders",
            status=422,
            request_body={"items": []},
            response_body={"error": "bad payload"},
        )
        == []
    )
    assert (
        validator.validate_interaction(
            method="POST",
            url_or_path="/orders",
            status=503,
            request_body={"items": []},
            response_body={"message": "unavailable"},
        )
        == []
    )


def test_openapi_validator_catches_all_schema_violations() -> None:
    validator = OpenAPIValidator(_sample_openapi_31_spec(), strict_paths=True)

    # Unknown path & method not allowed
    unknown = validator.validate_interaction(method="GET", url_or_path="/nope", status=200)
    assert [v.kind for v in unknown] == ["openapi_unknown_path"]

    bad_method = validator.validate_interaction(
        method="DELETE", url_or_path="/orders/1", status=200
    )
    assert [v.kind for v in bad_method] == ["openapi_method_not_allowed"]

    # Unexpected status on GET /orders/{id} (only 200 defined)
    bad_status = validator.validate_interaction(method="GET", url_or_path="/orders/1", status=404)
    assert any(v.kind == "openapi_unexpected_status" for v in bad_status)

    # Missing required requestBody + invalid path param
    missing_req = validator.validate_interaction(
        method="POST", url_or_path="/orders", status=201, request_body=None, response_body={}
    )
    assert any(v.kind == "openapi_missing_request_body" for v in missing_req)

    bad_path_param = validator.validate_interaction(
        method="GET",
        url_or_path="/orders/not-an-int",
        status=200,
        response_body={"id": 1, "status": "paid", "items": [{"sku": "A", "qty": 1, "price": 1.0}]},
    )
    assert any(v.path == "path.id" and v.kind == "openapi_type_mismatch" for v in bad_path_param)

    # Multiple nested constraint failures + boolean-not-int check
    bad_order = {
        "id": True,  # bool is NOT integer
        "status": "cancelled",  # not in enum
        "version": 2,  # const mismatch
        "address": {
            "city": "A",
            "zip": "ABC",
            "extra": 1,
        },  # minLength, pattern, additionalProperties
        "items": [],  # minItems
        "meta": {"k": 123},  # additionalProperties schema violation
    }
    violations = validator.validate_interaction(
        method="GET", url_or_path="/orders/5", status=200, response_body=bad_order
    )
    kinds = {v.kind for v in violations}
    assert {
        "openapi_type_mismatch",
        "openapi_enum_mismatch",
        "openapi_const_mismatch",
        "openapi_min_length",
        "openapi_pattern_mismatch",
        "openapi_additional_property",
        "openapi_min_items",
    } <= kinds


def test_openapi_validator_cyclic_ref_and_combinators() -> None:
    validator = OpenAPIValidator(_sample_openapi_31_spec())
    # Cyclic $ref Node -> Node should terminate cleanly without RecursionError
    cyclic_payload = {"id": "root", "next": {"id": "child", "next": {"id": "leaf"}}}
    assert (
        validator.validate_interaction(
            method="GET",
            url_or_path="/nodes/root",
            status=200,
            response_body=cyclic_payload,
        )
        == []
    )

    # allOf / oneOf / anyOf combinator checks
    combo_spec = {
        "openapi": "3.1.0",
        "paths": {
            "/events": {
                "post": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "allOf": [
                                            {
                                                "type": "object",
                                                "required": ["id"],
                                                "properties": {"id": {"type": "integer"}},
                                            }
                                        ],
                                        "oneOf": [
                                            {
                                                "type": "object",
                                                "required": ["kind"],
                                                "properties": {"kind": {"const": "a"}},
                                            },
                                            {
                                                "type": "object",
                                                "required": ["kind"],
                                                "properties": {"kind": {"const": "b"}},
                                            },
                                        ],
                                        "anyOf": [
                                            {
                                                "required": ["score"],
                                                "properties": {
                                                    "score": {"type": "integer", "maximum": 10}
                                                },
                                            },
                                            {
                                                "required": ["label"],
                                                "properties": {"label": {"type": "string"}},
                                            },
                                        ],
                                    }
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    combo_validator = OpenAPIValidator(combo_spec)
    assert (
        combo_validator.validate_interaction(
            method="POST",
            url_or_path="/events",
            status=200,
            response_body={"id": 1, "kind": "a", "score": 5},
        )
        == []
    )
    combo_fail = combo_validator.validate_interaction(
        method="POST",
        url_or_path="/events",
        status=200,
        response_body={"id": "bad", "kind": "c", "score": 99},
    )
    assert len(combo_fail) >= 3


def test_schema_inference_snapshot_and_drift_detection() -> None:
    inferred = infer_json_schema(
        {
            "id": 1,
            "active": True,
            "price": 9.5,
            "tags": ["a", "b"],
            "nested": {"ok": None},
        }
    )
    assert inferred["properties"]["id"] == {"type": "integer"}
    assert inferred["properties"]["active"] == {"type": "boolean"}
    assert inferred["properties"]["price"] == {"type": "number"}
    assert inferred["properties"]["tags"] == {"type": "array", "items": {"type": "string"}}
    assert inferred["properties"]["nested"]["properties"]["ok"] == {"type": "null"}

    baseline_records = [
        NetworkRecord(
            method="GET",
            url="https://api.example.test/orders?page=1",
            status=200,
            response_body={
                "id": 1,
                "total": 42.5,
                "customer": {"email": "a@example.com"},
                "items": [{"sku": "A1", "qty": 2}],
            },
        ),
        NetworkRecord(
            method="GET",
            url="https://api.example.test/health",
            status=200,
            response_body={"status": "ok"},
        ),
        NetworkRecord(
            method="GET",
            url="https://api.example.test/ignored-error",
            status=500,
            response_body={"error": "boom"},
        ),
    ]
    baseline = snapshot_traffic_schemas(baseline_records)
    assert "GET /orders" in baseline
    assert "GET /ignored-error" not in baseline

    current = {
        "GET /orders": {
            "type": "object",
            "required": ["id", "total", "customer", "items", "currency"],
            "properties": {
                "id": {"type": "string"},  # breaking type change
                "total": {"type": "number"},
                # customer.email removed (breaking), customer.tier optional (non-breaking)
                "customer": {
                    "type": "object",
                    "required": [],
                    "properties": {"tier": {"type": "string"}},
                },
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["sku", "qty"],
                        "properties": {
                            "sku": {"type": "string"},
                            "qty": {"type": "integer"},
                            "discount": {"type": "number"},  # non-breaking optional
                        },
                    },
                },
                "currency": {"type": "string"},  # additive response field (non-breaking)
            },
        },
        "POST /orders": {
            "type": "object",
            "required": ["id"],
            "properties": {"id": {"type": "integer"}},
        },
    }

    drift = detect_schema_drift(baseline, current)
    by_type = {(d.change_type, d.field_path): d for d in drift}

    assert by_type[("endpoint_removed", "$")].breaking is True
    assert by_type[("endpoint_added", "$")].breaking is False
    assert by_type[("type_changed", "$.id")].breaking is True
    assert by_type[("field_removed", "$.customer.email")].breaking is True
    assert by_type[("field_added", "$.customer.tier")].breaking is False
    assert by_type[("field_added", "$.items[].discount")].breaking is False
    assert by_type[("field_added", "$.currency")].breaking is False


def test_anonymize_value_masks_secrets_and_pii_recursively() -> None:
    raw = {
        "headers": {
            "Authorization": "Bearer super-secret-jwt-token",
            "X-API-Key": "sk-1234567890abcdef123456",
            "Content-Type": "application/json",
        },
        "user": {
            "email": "alice@example.com",
            "password": "hunter2",
            "name": "Alice",
        },
        "notes": ["Contact bob@company.org", "AWS AKIAIOSFODNN7EXAMPLE12"],
    }
    masked = anonymize_value(raw)
    serialized = json.dumps(masked)

    assert "super-secret-jwt-token" not in serialized
    assert "sk-1234567890abcdef123456" not in serialized
    assert "alice@example.com" not in serialized
    assert "bob@company.org" not in serialized
    assert "hunter2" not in serialized
    assert "AKIAIOSFODNN7EXAMPLE12" not in serialized
    assert masked["headers"]["Content-Type"] == "application/json"
    assert masked["user"]["name"] == "Alice"


def test_cdc_record_save_load_and_verify_offline(tmp_path: Path) -> None:
    recorder = ContractRecorder()
    records = [
        NetworkRecord(
            method="GET",
            url="https://api.example.test/users/1?include=profile",
            status=200,
            request_headers={"Authorization": "Bearer secret-abc", "Accept": "application/json"},
            response_body={
                "id": 1,
                "email": "alice@example.com",
                "role": "admin",
                "tags": ["staff"],
            },
        ),
        NetworkRecord(
            method="POST",
            url="https://api.example.test/orders",
            status=201,
            request_body={"sku": "WIDGET", "qty": 2},
            response_body={"order_id": 99, "status": "created"},
        ),
    ]
    contract = recorder.record_from_network(records, consumer="web-ui", provider="orders-api")
    assert isinstance(contract, CDCContract)
    assert len(contract.interactions) == 2
    assert contract.interactions[0].request_headers["Authorization"] == "[REDACTED]"
    assert contract.interactions[0].response_body["email"] == "[REDACTED_EMAIL]"

    contract_path = tmp_path / "contracts" / "web-orders.json"
    saved = recorder.save_contract(contract, contract_path)
    loaded = recorder.load_contract(saved)
    assert loaded.consumer == "web-ui"

    # Passing provider via MockTransport (concrete values differ, structure/types match)
    def _ok_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/users/1":
            assert request.url.params.get("include") == "profile"
            return httpx.Response(
                200,
                json={
                    "id": 777,
                    "email": "provider-real@example.org",
                    "role": "member",
                    "tags": ["vip", "beta"],
                },
            )
        if request.method == "POST" and request.url.path == "/orders":
            return httpx.Response(201, json={"order_id": 1001, "status": "created"})
        return httpx.Response(404)

    verifier = ContractVerifier(transport=httpx.MockTransport(_ok_handler))
    assert verifier.verify(contract_path, base_url="https://api.example.test") == []

    # Failing provider: wrong status + missing field + type mismatch
    def _bad_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/users/1":
            return httpx.Response(
                200,
                json={
                    "id": "not-an-int",
                    "email": "a@b.com",
                    # missing "role"
                    "tags": [123],
                },
            )
        return httpx.Response(500, json={"error": "down"})

    bad_verifier = ContractVerifier(transport=httpx.MockTransport(_bad_handler))
    violations = bad_verifier.verify(loaded, base_url="https://api.example.test")
    kinds = {v.kind for v in violations}
    assert "cdc_type_mismatch" in kinds
    assert "cdc_missing_field" in kinds
    assert "cdc_status_mismatch" in kinds

    with pytest.raises(ContractSchemaError):
        recorder.load_contract(tmp_path / "missing-contract.json")


def test_realtime_contract_matcher() -> None:
    messages = [
        WebSocketMessageRecord(
            url="wss://ws.example.test/orders",
            direction="received",
            event_type="websocket",
            payload={"event": "created", "order_id": 10},
        ),
        WebSocketMessageRecord(
            url="wss://ws.example.test/orders",
            direction="received",
            event_type="websocket",
            raw_text='{"event": "updated", "order_id": 10}',
        ),
        WebSocketMessageRecord(
            url="wss://ws.example.test/orders",
            direction="sent",
            event_type="websocket",
            payload={"action": "subscribe"},
        ),
        WebSocketMessageRecord(
            url="https://api.example.test/stream",
            direction="received",
            event_type="sse",
            payload={"event": "broken", "order_id": "bad-int"},
        ),
    ]

    matcher = RealtimeContractMatcher()

    passing_rules = [
        RealtimeContractRule(
            url_pattern=r"/orders$",
            schema=OrderEvent,
            direction="received",
            event_type="websocket",
            min_messages=2,
            max_messages=2,
        )
    ]
    assert matcher.evaluate(passing_rules, messages) == []

    failing_rules = [
        RealtimeContractRule(
            url_pattern=r"/orders$",
            direction="received",
            min_messages=5,
            max_messages=1,
            description="count bounds",
        ),
        RealtimeContractRule(
            url_pattern=r"/stream$",
            schema=OrderEvent,
            event_type="sse",
            min_messages=1,
        ),
    ]
    violations = matcher.evaluate(failing_rules, messages)
    kinds = {v.kind for v in violations}
    assert kinds == {
        "realtime_min_messages",
        "realtime_max_messages",
        "realtime_schema_mismatch",
    }


def test_contracts_package_acyclic_and_zero_llm() -> None:
    contracts_dir = Path(__file__).resolve().parents[1] / "src" / "reinwright" / "contracts"
    forbidden_roots = {
        "reinwright.core",
        "reinwright.api",
        "reinwright.perf",
        "reinwright.audits",
        "reinwright.reporter",
        "reinwright.harness",
    }
    for py_file in contracts_dir.glob("*.py"):
        source = py_file.read_text(encoding="utf-8")
        assert "assert_that" not in source
        tree = ast.parse(source, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    for forbidden in forbidden_roots:
                        assert not alias.name.startswith(forbidden), (
                            f"{py_file.name} imports forbidden module {alias.name}"
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                for forbidden in forbidden_roots:
                    assert not node.module.startswith(forbidden), (
                        f"{py_file.name} imports forbidden module {node.module}"
                    )
