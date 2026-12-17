"""100% offline unit tests for Stage 2 Contracts P0 fixes (Drift, OpenAPI $ref, SSE)."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from reinwright.contracts.drift import (
    detect_schema_drift,
    infer_json_schema,
    normalize_endpoint_path,
    snapshot_traffic_schemas,
)
from reinwright.contracts.openapi import OpenAPIValidator, _unescape_json_pointer
from reinwright.contracts.realtime import (
    RealtimeContractMatcher,
    RealtimeContractRule,
    parse_sse_stream,
)
from reinwright.contracts.snapshot import (
    build_traffic_snapshot,
    compare_traffic_against_snapshot,
    diff_traffic_snapshots,
)
from reinwright.types import NetworkRecord


class _OrderUpdateEvent(BaseModel):
    order_id: str
    status: str
    total_cents: int


# ---------------------------------------------------------------------------
# P0 #8: Response vs Request Drift Semantics, Dynamic URL Normalization & []
# ---------------------------------------------------------------------------


def test_response_drift_semantics_are_covariant_and_not_inverted() -> None:
    baseline = {
        "type": "object",
        "required": ["id", "always_present", "removed_field"],
        "properties": {
            "id": {"type": "integer"},
            "always_present": {"type": "string"},
            "sometimes_present": {"type": "string"},
            "removed_field": {"type": "string"},
        },
    }
    current = {
        "type": "object",
        "required": ["id", "sometimes_present", "new_field"],
        "properties": {
            "id": {"type": "integer"},
            "always_present": {"type": "string"},  # became optional -> BREAKING
            "sometimes_present": {"type": "string"},  # became always-present -> NON-BREAKING
            # removed_field omitted -> BREAKING
            "new_field": {"type": "string"},  # additive response field -> NON-BREAKING
        },
    }

    drift = detect_schema_drift(baseline, current)  # default direction="response"
    by_key = {(d.change_type, d.field_path): d for d in drift}

    assert ("field_added", "$.new_field") in by_key
    assert by_key[("field_added", "$.new_field")].breaking is False
    assert ("required_field_added", "$.new_field") not in by_key

    assert by_key[("field_became_optional", "$.always_present")].breaking is True
    assert by_key[("field_removed", "$.removed_field")].breaking is True
    assert by_key[("field_became_required", "$.sometimes_present")].breaking is False


def test_response_drift_from_live_traffic_additive_field_is_non_breaking() -> None:
    baseline_records = [
        NetworkRecord(
            method="GET",
            url="https://api.example.test/v1/orders",
            status=200,
            response_body={"id": 1, "total": 100},
        )
    ]
    current_records = [
        NetworkRecord(
            method="GET",
            url="https://api.example.test/v1/orders",
            status=200,
            response_body={"id": 1, "total": 100, "loyalty_points": 50},
        )
    ]

    drift = detect_schema_drift(
        snapshot_traffic_schemas(baseline_records),
        snapshot_traffic_schemas(current_records),
    )
    assert len(drift) == 1
    assert drift[0].change_type == "field_added"
    assert drift[0].field_path == "$.loyalty_points"
    assert drift[0].breaking is False


def test_request_drift_semantics_preserve_contravariant_rules() -> None:
    baseline = {
        "type": "object",
        "required": ["email", "old_required", "removed_req"],
        "properties": {
            "email": {"type": "string"},
            "old_required": {"type": "string"},
            "was_optional": {"type": "string"},
            "removed_req": {"type": "string"},
        },
    }
    current = {
        "type": "object",
        "required": ["email", "was_optional", "new_required"],
        "properties": {
            "email": {"type": ["string", "null"]},  # widened request type -> non-breaking
            "old_required": {"type": "string"},  # required -> optional -> non-breaking
            "was_optional": {"type": "string"},  # optional -> required -> BREAKING
            "new_required": {"type": "string"},  # new required request field -> BREAKING
            "new_optional": {"type": "string"},  # new optional request field -> non-breaking
        },
    }

    drift = detect_schema_drift(baseline, current, direction="request")
    by_key = {(d.change_type, d.field_path): d for d in drift}

    assert by_key[("required_field_added", "$.new_required")].breaking is True
    assert by_key[("field_added", "$.new_optional")].breaking is False
    assert by_key[("field_became_optional", "$.old_required")].breaking is False
    assert by_key[("field_became_required", "$.was_optional")].breaking is True
    assert by_key[("field_removed", "$.removed_req")].breaking is True
    assert by_key[("type_changed", "$.email")].breaking is False


def test_detect_schema_drift_rejects_invalid_direction() -> None:
    with pytest.raises(ValueError, match="direction"):
        detect_schema_drift({"type": "object"}, {"type": "object"}, direction="sideways")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        # Dynamic IDs -> {id}
        ("/orders/9821", "/orders/{id}"),
        ("https://api.example.test/v1/orders/9821?expand=items", "/v1/orders/{id}"),
        (
            "/users/550e8400-e29b-41d4-a716-446655440000",
            "/users/{id}",
        ),
        (
            "/users/550e8400-e29b-41d4-a716-446655440000/orders/ord-101",
            "/users/{id}/orders/{id}",
        ),
        ("/records/507f1f77bcf86cd799439011", "/records/{id}"),
        ("/orders/ord-101", "/orders/{id}"),
        ("/accounts/usr_abc123", "/accounts/{id}"),
        ("/invoices/inv_01J9XYZ", "/invoices/{id}"),
        ("/customers/cus_NffrFeUfNV2Hib", "/customers/{id}"),
        ("/events/01ARZ3NDEKTSV4RRFFQ69G5FAV", "/events/{id}"),
        # Static paths, versions, and kebab/snake-case English words MUST stay intact
        ("/", "/"),
        ("/v1/users", "/v1/users"),
        ("/api/v2/health-check", "/api/v2/health-check"),
        ("/user-profile", "/user-profile"),
        ("/auth/reset-password", "/auth/reset-password"),
        ("/api/v1/order_items", "/api/v1/order_items"),
        ("/api-v2/oauth2/callback", "/api-v2/oauth2/callback"),
        ("/orders/{id}", "/orders/{id}"),
    ],
)
def test_normalize_endpoint_path_cases(raw: str, expected: str) -> None:
    assert normalize_endpoint_path(raw) == expected


def test_dynamic_ids_across_runs_never_trigger_false_endpoint_removed(tmp_path: Path) -> None:
    run1 = [
        NetworkRecord(
            method="GET",
            url="https://api.example.test/v1/orders/9821",
            status=200,
            response_body={"id": 9821, "status": "paid"},
        ),
        NetworkRecord(
            method="GET",
            url="https://api.example.test/v1/users/550e8400-e29b-41d4-a716-446655440000",
            status=200,
            response_body={"user_id": "550e8400-e29b-41d4-a716-446655440000", "name": "Alice"},
        ),
        NetworkRecord(
            method="GET",
            url="https://api.example.test/v1/invoices/inv_01J9XYZ",
            status=200,
            response_body={"invoice_id": "inv_01J9XYZ", "amount": 4200},
        ),
    ]
    run2 = [
        NetworkRecord(
            method="GET",
            url="https://api.example.test/v1/orders/9822",
            status=200,
            response_body={"id": 9822, "status": "shipped"},
        ),
        NetworkRecord(
            method="GET",
            url="https://api.example.test/v1/users/660f9511-f3ac-52e5-b827-557766551111",
            status=200,
            response_body={"user_id": "660f9511-f3ac-52e5-b827-557766551111", "name": "Bob"},
        ),
        NetworkRecord(
            method="GET",
            url="https://api.example.test/v1/invoices/inv_99K8ABC",
            status=200,
            response_body={"invoice_id": "inv_99K8ABC", "amount": 9900},
        ),
    ]

    snap1 = build_traffic_snapshot(run1)
    assert set(snap1.keys()) == {
        "GET /v1/orders/{id}",
        "GET /v1/users/{id}",
        "GET /v1/invoices/{id}",
    }

    baseline_file = tmp_path / "baseline.snapshot.json"
    assert compare_traffic_against_snapshot(run1, baseline_file, update_baseline=True) == []
    drift = compare_traffic_against_snapshot(run2, baseline_file, update_baseline=False)
    assert drift == []

    # Even direct dict diffs with unnormalized legacy keys collapse cleanly without endpoint_removed
    legacy_base = {"GET /orders/9821": infer_json_schema({"id": 9821, "total": 10})}
    legacy_curr = {"GET /orders/9822": infer_json_schema({"id": 9822, "total": 20})}
    assert detect_schema_drift(legacy_base, legacy_curr) == []
    assert diff_traffic_snapshots(legacy_base, legacy_curr) == []


def test_empty_array_in_current_traffic_does_not_emit_false_field_removed() -> None:
    baseline_records = [
        NetworkRecord(
            method="GET",
            url="https://api.example.test/v1/orders",
            status=200,
            response_body={
                "count": 2,
                "items": [
                    {"sku": "BOOK-1", "qty": 1, "price": 12.5},
                    {"sku": "BOOK-2", "qty": 3, "price": 9.99},
                ],
            },
        ),
        NetworkRecord(
            method="GET",
            url="https://api.example.test/v1/tags",
            status=200,
            response_body=[{"id": 1, "label": "urgent"}],
        ),
    ]
    current_records = [
        NetworkRecord(
            method="GET",
            url="https://api.example.test/v1/orders",
            status=200,
            response_body={"count": 0, "items": []},
        ),
        NetworkRecord(
            method="GET",
            url="https://api.example.test/v1/tags",
            status=200,
            response_body=[],
        ),
    ]

    drift = diff_traffic_snapshots(
        build_traffic_snapshot(baseline_records),
        build_traffic_snapshot(current_records),
    )
    assert drift == []

    # Non-empty current array missing a field MUST still catch real field_removed drift
    broken_records = [
        NetworkRecord(
            method="GET",
            url="https://api.example.test/v1/orders",
            status=200,
            response_body={"count": 1, "items": [{"sku": "BOOK-1", "qty": 1}]},
        ),
        NetworkRecord(
            method="GET",
            url="https://api.example.test/v1/tags",
            status=200,
            response_body=[],
        ),
    ]
    real_drift = diff_traffic_snapshots(
        build_traffic_snapshot(baseline_records),
        build_traffic_snapshot(broken_records),
    )
    assert any(
        d.change_type == "field_removed" and d.field_path == "$.items[].price" and d.breaking
        for d in real_drift
    )


# ---------------------------------------------------------------------------
# P0 #9: OpenAPI Recursive $ref, External $ref, Root # & RFC 6901 Escaping
# ---------------------------------------------------------------------------


def _recursive_tree_spec() -> dict[str, Any]:
    return {
        "openapi": "3.1.0",
        "components": {
            "schemas": {
                "Node": {
                    "type": "object",
                    "required": ["id"],
                    "properties": {
                        "id": {"type": "integer"},
                        "children": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/Node"},
                        },
                    },
                },
                "DirectLoop": {"$ref": "#/components/schemas/DirectLoop"},
                "MutualA": {"$ref": "#/components/schemas/MutualB"},
                "MutualB": {"$ref": "#/components/schemas/MutualA"},
                "AllOfLoop": {
                    "type": "object",
                    "required": ["id"],
                    "properties": {"id": {"type": "integer"}},
                    "allOf": [{"$ref": "#/components/schemas/AllOfLoop"}],
                },
            }
        },
        "paths": {
            "/tree": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Node"}
                                }
                            },
                        }
                    }
                }
            },
            "/direct-loop": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/DirectLoop"}
                                }
                            },
                        }
                    }
                }
            },
            "/mutual-loop": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/MutualA"}
                                }
                            },
                        }
                    }
                }
            },
            "/allof-loop": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/AllOfLoop"}
                                }
                            },
                        }
                    }
                }
            },
        },
    }


def test_openapi_recursive_ref_validates_children_at_depth_1_and_2() -> None:
    validator = OpenAPIValidator(_recursive_tree_spec())

    valid_tree = {
        "id": 1,
        "children": [
            {"id": 2, "children": [{"id": 3, "children": []}]},
            {"id": 4},
        ],
    }
    assert (
        validator.validate_interaction(
            method="GET", url_or_path="/tree", status=200, response_body=valid_tree
        )
        == []
    )

    # Invalid child at depth 1
    bad_depth_1 = {
        "id": 1,
        "children": [{"id": "not-an-int"}],
    }
    v1 = validator.validate_interaction(
        method="GET", url_or_path="/tree", status=200, response_body=bad_depth_1
    )
    assert any(
        v.kind == "openapi_type_mismatch" and v.path == "responseBody.children[0].id" for v in v1
    )

    # Invalid grandchild at depth 2 (both type mismatch and missing required field)
    bad_depth_2 = {
        "id": 1,
        "children": [
            {
                "id": 2,
                "children": [
                    {"id": "bad-depth-2"},
                    {"children": []},  # missing required "id"
                ],
            }
        ],
    }
    v2 = validator.validate_interaction(
        method="GET", url_or_path="/tree", status=200, response_body=bad_depth_2
    )
    assert any(
        v.kind == "openapi_type_mismatch"
        and v.path == "responseBody.children[0].children[0].id"
        for v in v2
    )
    assert any(
        v.kind == "openapi_missing_required"
        and v.path == "responseBody.children[0].children[1].id"
        for v in v2
    )


def test_openapi_circular_self_ref_without_descent_terminates_cleanly() -> None:
    validator = OpenAPIValidator(_recursive_tree_spec())

    assert (
        validator.validate_interaction(
            method="GET", url_or_path="/direct-loop", status=200, response_body={"any": 1}
        )
        == []
    )
    assert (
        validator.validate_interaction(
            method="GET", url_or_path="/mutual-loop", status=200, response_body={"any": 1}
        )
        == []
    )
    # Self-referential allOf still validates outer constraints without infinite loop
    assert (
        validator.validate_interaction(
            method="GET", url_or_path="/allof-loop", status=200, response_body={"id": 42}
        )
        == []
    )
    bad_allof = validator.validate_interaction(
        method="GET", url_or_path="/allof-loop", status=200, response_body={"id": "oops"}
    )
    assert any(v.kind == "openapi_type_mismatch" and v.path == "responseBody.id" for v in bad_allof)

    # Cyclic Python runtime object hits safe max-depth cap instead of RecursionError
    cyclic_obj: dict[str, Any] = {"id": 1}
    cyclic_obj["children"] = [cyclic_obj]
    depth_violations = validator.validate_interaction(
        method="GET", url_or_path="/tree", status=200, response_body=cyclic_obj
    )
    assert any(v.kind == "openapi_max_depth_exceeded" for v in depth_violations)


def test_openapi_external_local_json_and_yaml_refs_resolve_when_base_dir_known(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    schemas_dir = tmp_path / "schemas"
    schemas_dir.mkdir()

    # External JSON file with an internal $ref of its own
    common_json = schemas_dir / "common.json"
    common_json.write_text(
        json.dumps(
            {
                "components": {
                    "schemas": {
                        "Address": {
                            "type": "object",
                            "required": ["city"],
                            "properties": {"city": {"type": "string", "minLength": 2}},
                        },
                        "User": {
                            "type": "object",
                            "required": ["id", "address"],
                            "properties": {
                                "id": {"type": "integer"},
                                "address": {"$ref": "#/components/schemas/Address"},
                            },
                        },
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    spec_dict: dict[str, Any] = {
        "openapi": "3.1.0",
        "paths": {
            "/users/{id}": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "$ref": "./schemas/common.json#/components/schemas/User"
                                    }
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    spec_file = tmp_path / "openapi.json"
    spec_file.write_text(json.dumps(spec_dict), encoding="utf-8")

    # 1. Loading directly from file path infers spec_base_dir automatically
    validator_from_file = OpenAPIValidator(spec_file)
    assert (
        validator_from_file.validate_interaction(
            method="GET",
            url_or_path="/users/1",
            status=200,
            response_body={"id": 1, "address": {"city": "Gdansk"}},
        )
        == []
    )
    invalid = validator_from_file.validate_interaction(
        method="GET",
        url_or_path="/users/1",
        status=200,
        response_body={"id": "wrong", "address": {"city": "X"}},
    )
    assert {(v.kind, v.path) for v in invalid} >= {
        ("openapi_type_mismatch", "responseBody.id"),
        ("openapi_min_length", "responseBody.address.city"),
    }

    # 2. Loading from dict with explicit spec_base_dir resolves identically
    validator_from_dict = OpenAPIValidator(spec_dict, spec_base_dir=tmp_path)
    assert (
        validator_from_dict.validate_interaction(
            method="GET",
            url_or_path="/users/1",
            status=200,
            response_body={"id": 7, "address": {"city": "Krakow"}},
        )
        == []
    )

    # 2b. Whole-file external JSON $ref without `#` fragment resolves cleanly
    standalone = schemas_dir / "standalone_error.json"
    standalone.write_text(
        json.dumps(
            {
                "type": "object",
                "required": ["code"],
                "properties": {"code": {"type": "string"}},
            }
        ),
        encoding="utf-8",
    )
    whole_file_spec = {
        "openapi": "3.1.0",
        "paths": {
            "/err": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "./schemas/standalone_error.json"}
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    wf_validator = OpenAPIValidator(whole_file_spec, spec_base_dir=tmp_path)
    assert (
        wf_validator.validate_interaction(
            method="GET", url_or_path="/err", status=200, response_body={"code": "E_BAD"}
        )
        == []
    )
    wf_bad = wf_validator.validate_interaction(
        method="GET", url_or_path="/err", status=200, response_body={"code": 404}
    )
    assert any(v.kind == "openapi_type_mismatch" and v.path == "responseBody.code" for v in wf_bad)

    # 3. Local YAML external $ref works when yaml module is available
    yaml_models = tmp_path / "models.yaml"
    yaml_models.write_text("User:\n  type: object\n", encoding="utf-8")
    fake_yaml = types.ModuleType("yaml")
    fake_yaml.safe_load = lambda _raw: {  # type: ignore[attr-defined]
        "User": {
            "type": "object",
            "required": ["name"],
            "properties": {"name": {"type": "string"}},
        }
    }
    monkeypatch.setitem(sys.modules, "yaml", fake_yaml)
    yaml_ref_spec = {
        "openapi": "3.1.0",
        "paths": {
            "/yaml-user": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "./models.yaml#/User"}
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    yaml_validator = OpenAPIValidator(yaml_ref_spec, spec_base_dir=tmp_path)
    assert (
        yaml_validator.validate_interaction(
            method="GET", url_or_path="/yaml-user", status=200, response_body={"name": "Ada"}
        )
        == []
    )
    yaml_bad = yaml_validator.validate_interaction(
        method="GET", url_or_path="/yaml-user", status=200, response_body={"name": 123}
    )
    assert any(v.kind == "openapi_type_mismatch" and v.path == "responseBody.name" for v in yaml_bad)


@pytest.mark.parametrize(
    "bad_ref",
    [
        "#",
        "#invalid_no_slash",
        "#/components/schemas/DoesNotExist",
        "./missing.json#/User",
        "common.json#/components/schemas/Error",
        "../outside.json#/Secret",
        "https://evil.example.test/schemas/user.json#/User",
        "http://127.0.0.1:9999/schema.json",
    ],
)
def test_openapi_unresolvable_external_and_bad_refs_emit_explicit_violation(
    tmp_path: Path,
    bad_ref: str,
) -> None:
    # Create an outside file to ensure path traversal confinement blocks it
    base_dir = tmp_path / "specs"
    base_dir.mkdir()
    (tmp_path / "outside.json").write_text(
        json.dumps({"Secret": {"type": "object"}}), encoding="utf-8"
    )

    spec = {
        "openapi": "3.1.0",
        "paths": {
            "/test": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": bad_ref},
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    validator = OpenAPIValidator(spec, spec_base_dir=base_dir)
    violations = validator.validate_interaction(
        method="GET", url_or_path="/test", status=200, response_body={"anything": True}
    )
    assert len(violations) == 1
    assert violations[0].kind == "openapi_unresolved_ref"
    assert violations[0].actual == bad_ref

    # Also verify dict spec without spec_base_dir never silently passes external $ref
    no_base_validator = OpenAPIValidator(spec)
    no_base_violations = no_base_validator.validate_interaction(
        method="GET", url_or_path="/test", status=200, response_body={"anything": True}
    )
    assert any(v.kind == "openapi_unresolved_ref" for v in no_base_violations)


def test_openapi_rfc6901_percent_decoding_and_tilde_escaping() -> None:
    # Direct unit tests for RFC 6901 decoding order (percent-decode first, then ~1 -> /, ~0 -> ~)
    assert _unescape_json_pointer("My%20Type") == "My Type"
    assert _unescape_json_pointer("a~1b") == "a/b"
    assert _unescape_json_pointer("a~0b") == "a~b"
    assert _unescape_json_pointer("a~01b") == "a~1b"
    assert _unescape_json_pointer("a%7E1b") == "a/b"
    assert _unescape_json_pointer("100%25%20OK") == "100% OK"

    spec = {
        "openapi": "3.1.0",
        "components": {
            "schemas": {
                "My Type": {
                    "type": "object",
                    "required": ["code"],
                    "properties": {"code": {"type": "integer"}},
                },
                "Slash/Name~1": {
                    "type": "object",
                    "required": ["label"],
                    "properties": {"label": {"type": "string"}},
                },
            }
        },
        "paths": {
            "/spaced": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/My%20Type"}
                                }
                            },
                        }
                    }
                }
            },
            "/escaped": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Slash~1Name~01"}
                                }
                            },
                        }
                    }
                }
            },
        },
    }
    validator = OpenAPIValidator(spec)

    assert (
        validator.validate_interaction(
            method="GET", url_or_path="/spaced", status=200, response_body={"code": 200}
        )
        == []
    )
    bad_spaced = validator.validate_interaction(
        method="GET", url_or_path="/spaced", status=200, response_body={"code": "not-int"}
    )
    assert any(v.kind == "openapi_type_mismatch" and v.path == "responseBody.code" for v in bad_spaced)

    assert (
        validator.validate_interaction(
            method="GET", url_or_path="/escaped", status=200, response_body={"label": "ok"}
        )
        == []
    )
    bad_escaped = validator.validate_interaction(
        method="GET", url_or_path="/escaped", status=200, response_body={"label": 99}
    )
    assert any(
        v.kind == "openapi_type_mismatch" and v.path == "responseBody.label" for v in bad_escaped
    )


# ---------------------------------------------------------------------------
# P0 #10 part 2: RFC 8895 SSE Parser & RealtimeContractMatcher
# ---------------------------------------------------------------------------


def test_parse_sse_stream_rfc8895_full_frame_handling() -> None:
    raw_stream = (
        "\ufeff"
        ": keep-alive heartbeat\r\n"
        "\r\n"
        "id: evt-1\r\n"
        "retry: 3000\r\n"
        "event: order.updated\r\n"
        'data: {"order_id": "ord-101", "status": "paid", "total_cents": 2500}\r\n'
        "\r\n"
        "data: line one\n"
        "data:  line two\n"
        "\n"
        "event: only-name-no-data\r\r"
        "data: {\r"
        'data:   "order_id": "ord-102",\r'
        'data:   "status": "shipped",\r'
        'data:   "total_cents": 5000\r'
        "data: }\r\r"
    )
    url = "https://api.example.test/v1/events/stream"
    records = parse_sse_stream(raw_stream, url=url)

    assert len(records) == 3

    # 1. Named JSON event with CRLF, id:, retry:, preceded by comment
    assert records[0].url == url
    assert records[0].direction == "received"
    assert records[0].event_type == "order.updated"
    assert records[0].payload == {
        "order_id": "ord-101",
        "status": "paid",
        "total_cents": 2500,
    }

    # 2. Unnamed multi-line plain-text event (event_type defaults to "sse", single leading space stripped)
    assert records[1].direction == "received"
    assert records[1].event_type == "sse"
    assert records[1].payload == "line one\n line two"
    assert records[1].raw_text == "line one\n line two"

    # 3. Multi-line JSON event with CR line endings, after event-only frame was ignored
    assert records[2].direction == "received"
    assert records[2].event_type == "sse"
    assert records[2].payload == {
        "order_id": "ord-102",
        "status": "shipped",
        "total_cents": 5000,
    }


def test_realtime_contract_matcher_matches_sse_event_types_schemas_and_predicates() -> None:
    sse_body = (
        ": stream started\n\n"
        "event: order.updated\n"
        'data: {"order_id": "ord-1", "status": "paid", "total_cents": 1999}\n\n'
        'data: {"order_id": "ord-2", "status": "pending", "total_cents": 500}\n\n'
        "event: order.updated\n"
        'data: {"order_id": "ord-3", "status": "shipped", "total_cents": 3500}\n\n'
    )
    url = "https://api.example.test/v1/orders/stream"
    messages = parse_sse_stream(sse_body, url=url)
    matcher = RealtimeContractMatcher()

    passing_rules = [
        RealtimeContractRule(
            url_pattern=r"/orders/stream$",
            direction="received",
            event_type="order.updated",
            schema=_OrderUpdateEvent,
            min_messages=2,
            max_messages=2,
            predicate=lambda p: p["total_cents"] >= 1000,
            description="order updates >= $10",
        ),
        RealtimeContractRule(
            url_pattern=r"/orders/stream$",
            direction="received",
            event_type="sse",
            schema=_OrderUpdateEvent,
            min_messages=1,
            max_messages=1,
            predicate=lambda p: p["status"] == "pending",
            description="default sse event",
        ),
    ]
    assert matcher.evaluate(passing_rules, messages) == []
    assert matcher.evaluate_sse(passing_rules, sse_body, url=url) == []

    # Failing schema + failing predicate + missing event type
    bad_sse = (
        "event: order.updated\n"
        'data: {"order_id": "ord-9", "status": "cancelled", "total_cents": "bad"}\n\n'
        'data: {"order_id": "ord-10", "status": "paid", "total_cents": 50}\n\n'
    )
    failing_rules = [
        RealtimeContractRule(
            url_pattern=r"/orders/stream$",
            event_type="order.updated",
            schema=_OrderUpdateEvent,
            min_messages=1,
        ),
        RealtimeContractRule(
            url_pattern=r"/orders/stream$",
            event_type="sse",
            schema=_OrderUpdateEvent,
            min_messages=1,
            predicate=lambda p: p["total_cents"] >= 1000,
        ),
        RealtimeContractRule(
            url_pattern=r"/orders/stream$",
            event_type="order.deleted",
            min_messages=1,
        ),
    ]
    violations = matcher.evaluate_sse(failing_rules, bad_sse, url=url)
    kinds = {v.kind for v in violations}
    assert kinds == {
        "realtime_schema_mismatch",
        "realtime_predicate_failed",
        "realtime_min_messages",
    }
