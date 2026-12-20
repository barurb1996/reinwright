"""100% offline tests for `reinwright.contracts` (OpenAPI, Drift, Realtime)."""

from __future__ import annotations

import builtins
import json
import sys
import types
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

import reinwright
from reinwright.contracts import (
    OpenAPIValidator,
    RealtimeContractMatcher,
    RealtimeContractRule,
    detect_schema_drift,
    infer_json_schema,
    load_openapi_spec,
    snapshot_traffic_schemas,
)
from reinwright.exceptions import ContractSchemaError
from reinwright.types import NetworkRecord, TestEvidence, WebSocketMessageRecord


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
    assert reinwright.detect_schema_drift is detect_schema_drift
    assert not hasattr(reinwright, "ContractVerifier")
    assert not hasattr(reinwright, "CDCContract")
    assert not hasattr(reinwright, "CDCInteraction")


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


def test_legacy_evidence_json_with_cdc_contracts_loads_cleanly() -> None:
    """Old evidence.json files containing legacy `cdc_contracts` must deserialize cleanly."""
    legacy_payload = {
        "test_name": "tests/test_legacy.py::test_checkout",
        "status": "passed",
        "duration_ms": 125.0,
        "cdc_contracts": [
            {
                "consumer": "web-ui",
                "provider": "orders-api",
                "version": "1.0.0",
                "interactions": [
                    {
                        "method": "GET",
                        "path": "/api/orders/1",
                        "response_status": 200,
                        "response_body": {"id": 1},
                    }
                ],
            }
        ],
    }

    # Direct dict and JSON validation silently drop legacy cdc_contracts without mutating caller dict
    original_copy = dict(legacy_payload)
    ev_from_dict = TestEvidence.model_validate(legacy_payload)
    assert ev_from_dict.test_name == "tests/test_legacy.py::test_checkout"
    assert "cdc_contracts" in legacy_payload
    assert legacy_payload == original_copy

    ev_from_json = TestEvidence.model_validate_json(json.dumps(legacy_payload))
    assert ev_from_json.test_name == "tests/test_legacy.py::test_checkout"
    assert "cdc_contracts" not in ev_from_json.model_dump()

    # Unknown extra fields remain strictly forbidden
    with pytest.raises(ValidationError):
        TestEvidence.model_validate({"test_name": "bad", "unexpected_legacy_key": 123})


def test_legacy_evidence_json_with_cdc_contracts_loads_in_trends(tmp_path: Path) -> None:
    """`load_evidence` and `compute_trends` load legacy `evidence.json` containing `cdc_contracts`."""
    from reinwright.reporter.summary import load_evidence
    from reinwright.reporter.trends import compute_trends

    legacy_payload = {
        "test_name": "tests/test_legacy.py::test_checkout",
        "status": "passed",
        "duration_ms": 125.0,
        "cdc_contracts": [
            {
                "consumer": "web-ui",
                "provider": "orders-api",
                "version": "1.0.0",
                "interactions": [],
            }
        ],
    }
    run_file = tmp_path / "run_01_evidence.json"
    run_file.write_text(json.dumps([legacy_payload]), encoding="utf-8")
    loaded = load_evidence(run_file)
    assert len(loaded) == 1
    assert loaded[0].test_name == "tests/test_legacy.py::test_checkout"

    trend = compute_trends([run_file])
    assert trend.total_runs == 1
    assert len(trend.tests) == 1
    assert trend.tests[0].test_name == "tests/test_legacy.py::test_checkout"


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
