"""100% offline tests for Draft 2020-12 OpenAPI validation, cookies, response headers,
partial-segment templates, lazy optional dependencies, and fuzzer response validation.
"""

from __future__ import annotations

import builtins
import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from reinwright.contracts import (
    OpenAPIValidator,
    generate_fuzz_cases,
    load_openapi_spec,
    run_openapi_fuzz,
)
from reinwright.exceptions import ContractSchemaError
from reinwright.types import NetworkRecord

# ---------------------------------------------------------------------------
# 1. Lazy Optional Dependency Loading (`jsonschema`, `pyyaml`)
# ---------------------------------------------------------------------------


def test_optional_dependencies_are_not_imported_at_module_top_level() -> None:
    """Importing contracts OpenAPI & fuzzer modules must not eagerly import jsonschema or yaml."""
    script = (
        "import sys\n"
        "import reinwright.contracts.openapi\n"
        "import reinwright.contracts.openapi_loader\n"
        "import reinwright.contracts.openapi_params\n"
        "import reinwright.contracts.openapi_schema\n"
        "import reinwright.contracts.fuzzer\n"
        "loaded = [m for m in ('jsonschema', 'referencing', 'yaml') if m in sys.modules]\n"
        "assert not loaded, f'Eagerly imported optional deps: {loaded}'\n"
    )
    src_dir = str(Path(__file__).resolve().parents[2] / "src")
    proc = subprocess.run(
        [sys.executable, "-c", script],
        env={"PYTHONPATH": src_dir},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"


def test_missing_yaml_raises_import_error_with_install_instructions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    yaml_file = tmp_path / "spec.yaml"
    yaml_file.write_text("openapi: '3.1.0'\npaths: {}\n", encoding="utf-8")

    orig_import = builtins.__import__

    def _block_yaml(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "yaml" or name.startswith("yaml."):
            raise ImportError("No module named 'yaml'")
        return orig_import(name, *args, **kwargs)

    monkeypatch.delitem(sys.modules, "yaml", raising=False)
    monkeypatch.setattr(builtins, "__import__", _block_yaml)

    with pytest.raises(ImportError, match=r'pip install "reinwright\[openapi\]"') as exc_info:
        load_openapi_spec(yaml_file)
    # Also remains a ContractSchemaError for backwards compatibility.
    assert isinstance(exc_info.value, ContractSchemaError)


def test_missing_jsonschema_raises_import_error_with_install_instructions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec = {
        "openapi": "3.1.0",
        "paths": {
            "/items": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"type": "object", "required": ["id"]}
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    validator = OpenAPIValidator(spec)

    orig_import = builtins.__import__

    def _block_jsonschema(name: str, *args: Any, **kwargs: Any) -> Any:
        if name in {"jsonschema", "referencing"} or name.startswith(("jsonschema.", "referencing.")):
            raise ImportError(f"No module named {name!r}")
        return orig_import(name, *args, **kwargs)

    for mod_name in list(sys.modules):
        if mod_name in {"jsonschema", "referencing"} or mod_name.startswith(
            ("jsonschema.", "referencing.")
        ):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)
    monkeypatch.setattr(builtins, "__import__", _block_jsonschema)

    with pytest.raises(ImportError, match=r'pip install "reinwright\[openapi\]"') as exc_info:
        validator.validate_interaction(
            method="GET", url_or_path="/items", status=200, response_body={"id": 1}
        )
    assert isinstance(exc_info.value, ContractSchemaError)


# ---------------------------------------------------------------------------
# 2. Draft 2020-12 & OpenAPI 3.1 / 3.0 Schema Features
# ---------------------------------------------------------------------------


def test_draft202012_keywords_multiple_of_unique_items_pattern_props_if_then_else_prefix_items() -> (
    None
):
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "paths": {
            "/draft2020": {
                "post": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "amount": {"type": "number", "multipleOf": 0.01},
                                            "step": {"type": "integer", "multipleOf": 5},
                                            "tags": {"type": "array", "uniqueItems": True},
                                            "labels": {
                                                "type": "object",
                                                "patternProperties": {
                                                    r"^x-[a-z]+$": {
                                                        "type": "string",
                                                        "minLength": 2,
                                                    }
                                                },
                                                "additionalProperties": False,
                                            },
                                            "coords": {
                                                "type": "array",
                                                "prefixItems": [
                                                    {"type": "number"},
                                                    {"type": "number"},
                                                    {"type": "string"},
                                                ],
                                                "items": False,
                                            },
                                            "country_order": {
                                                "type": "object",
                                                "properties": {
                                                    "country": {"type": "string"},
                                                    "postal_code": {"type": "string"},
                                                },
                                                "if": {
                                                    "properties": {"country": {"const": "US"}},
                                                    "required": ["country"],
                                                },
                                                "then": {
                                                    "properties": {
                                                        "postal_code": {"pattern": r"^\d{5}$"}
                                                    },
                                                    "required": ["postal_code"],
                                                },
                                                "else": {
                                                    "properties": {
                                                        "postal_code": {
                                                            "pattern": r"^[A-Z0-9-]{3,10}$"
                                                        }
                                                    }
                                                },
                                            },
                                            "payment": {
                                                "type": "object",
                                                "dependentRequired": {
                                                    "credit_card": ["billing_address"]
                                                },
                                            },
                                            "scores": {
                                                "type": "array",
                                                "contains": {"type": "integer", "minimum": 90},
                                                "minContains": 1,
                                                "maxContains": 2,
                                            },
                                        },
                                    }
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    original_copy = copy.deepcopy(spec)
    validator = OpenAPIValidator(spec)

    # Valid Draft 2020-12 payload (including float 19.99 % 0.01 == 0 and distinct [1, True])
    valid = {
        "amount": 19.99,
        "step": 15,
        "tags": [1, True, "alpha"],
        "labels": {"x-env": "prod", "x-tier": "gold"},
        "coords": [52.23, 21.01, "Warsaw"],
        "country_order": {"country": "US", "postal_code": "10001"},
        "payment": {"credit_card": "4111", "billing_address": "Main St"},
        "scores": [50, 95, 99],
    }
    assert (
        validator.validate_interaction(
            method="POST", url_or_path="/draft2020", status=200, response_body=valid
        )
        == []
    )
    # Else branch passes for non-US country
    assert (
        validator.validate_interaction(
            method="POST",
            url_or_path="/draft2020",
            status=200,
            response_body={
                "country_order": {"country": "PL", "postal_code": "00-001"},
            },
        )
        == []
    )

    # Invalid values across every Draft 2020-12 keyword
    invalid = {
        "amount": 19.995,  # violates multipleOf: 0.01
        "step": 12,  # violates multipleOf: 5
        "tags": [1, 1.0],  # violates uniqueItems
        "labels": {"x-env": "a", "bad_key": "ok"},  # patternProperties minLength + additionalProperties
        "coords": [52.23, "bad", "Warsaw", "extra"],  # prefixItems type + items: false
        "country_order": {"country": "US", "postal_code": "ABC"},  # if/then pattern failure
        "payment": {"credit_card": "4111"},  # missing dependentRequired billing_address
        "scores": [91, 92, 93],  # violates maxContains: 2
    }
    violations = validator.validate_interaction(
        method="POST", url_or_path="/draft2020", status=200, response_body=invalid
    )
    by_path_kind = {(v.path, v.kind) for v in violations}
    assert ("responseBody.amount", "openapi_multiple_of") in by_path_kind
    assert ("responseBody.step", "openapi_multiple_of") in by_path_kind
    assert ("responseBody.tags", "openapi_unique_items") in by_path_kind
    assert ("responseBody.labels.x-env", "openapi_min_length") in by_path_kind
    assert ("responseBody.labels.bad_key", "openapi_additional_property") in by_path_kind
    assert ("responseBody.coords[1]", "openapi_type_mismatch") in by_path_kind
    assert ("responseBody.country_order.postal_code", "openapi_pattern_mismatch") in by_path_kind
    assert ("responseBody.payment", "openapi_dependent_required") in by_path_kind
    assert ("responseBody.scores", "openapi_contains") in by_path_kind

    # Original caller spec dict MUST NEVER be mutated
    assert spec == original_copy


def test_draft202012_unevaluated_properties_and_ref_siblings_and_nullable_and_bool_strictness() -> (
    None
):
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "components": {
            "schemas": {
                "BaseEntity": {
                    "type": "object",
                    "required": ["id"],
                    "properties": {
                        "id": {"type": "integer", "minimum": 1},
                    },
                },
                "ShortCode": {
                    "type": "string",
                    "maxLength": 10,
                },
                "Address": {
                    "type": "object",
                    "required": ["city"],
                    "properties": {"city": {"type": "string", "minLength": 2}},
                },
            }
        },
        "paths": {
            "/entities": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "$ref": "#/components/schemas/BaseEntity",
                                    "properties": {
                                        "server_id": {"type": "string", "readOnly": True},
                                        "secret_code": {"type": "string", "writeOnly": True},
                                        "code": {
                                            "$ref": "#/components/schemas/ShortCode",
                                            "minLength": 4,
                                            "description": "Sibling minLength constraint alongside $ref",
                                        },
                                        "nullable_ref_addr": {
                                            "$ref": "#/components/schemas/Address",
                                            "nullable": True,
                                        },
                                        "openapi31_nullable": {"type": ["string", "null"]},
                                        "legacy_nullable": {"type": "string", "nullable": True},
                                        "count": {"type": "integer"},
                                        "ratio": {
                                            "type": "number",
                                            "minimum": 0,
                                            "exclusiveMinimum": True,
                                        },
                                    },
                                    "unevaluatedProperties": False,
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["server_id", "secret_code"],
                                        "properties": {
                                            "server_id": {"type": "string", "readOnly": True},
                                            "secret_code": {"type": "string", "writeOnly": True},
                                        },
                                    }
                                }
                            },
                        }
                    },
                }
            }
        },
    }
    validator = OpenAPIValidator(spec)

    # Valid request (nulls accepted, sibling minLength=4 satisfied, writeOnly allowed in request,
    # writeOnly omitted in response even though listed in `required`)
    assert (
        validator.validate_interaction(
            method="POST",
            url_or_path="/entities",
            status=200,
            request_body={
                "id": 1,
                "secret_code": "top-secret",
                "code": "ABCD",
                "nullable_ref_addr": None,
                "openapi31_nullable": None,
                "legacy_nullable": None,
                "count": 5,
                "ratio": 0.5,
            },
            response_body={"server_id": "srv-1"},
        )
        == []
    )

    # Invalid cases:
    # - sibling minLength: 4 failed ("AB" passes ShortCode maxLength=10, fails sibling minLength=4)
    # - nullable $ref with non-null invalid value reports nested city minLength error
    # - bool rejected for integer (`count: True`) and number (`ratio: False`)
    # - unevaluatedProperties rejects undeclared `rogue` key while allowing `$ref`'s `id`
    # - readOnly `server_id` rejected in request, writeOnly `secret_code` rejected in response
    violations = validator.validate_interaction(
        method="POST",
        url_or_path="/entities",
        status=200,
        request_body={
            "id": 1,
            "server_id": "cannot-send-readonly",
            "code": "AB",
            "nullable_ref_addr": {"city": "X"},
            "count": True,
            "ratio": False,
            "rogue": "unexpected",
        },
        response_body={"server_id": "srv-1", "secret_code": "leaked-writeonly"},
    )
    by_path_kind = {(v.path, v.kind) for v in violations}
    assert ("requestBody.server_id", "openapi_read_only") in by_path_kind
    assert ("requestBody.code", "openapi_min_length") in by_path_kind
    assert ("requestBody.nullable_ref_addr.city", "openapi_min_length") in by_path_kind
    assert ("requestBody.count", "openapi_type_mismatch") in by_path_kind
    assert ("requestBody.ratio", "openapi_type_mismatch") in by_path_kind
    assert ("requestBody", "openapi_unevaluated_property") in by_path_kind
    assert ("responseBody.secret_code", "openapi_write_only") in by_path_kind

    # OpenAPI 3.0 boolean exclusiveMinimum: true rejects boundary 0
    excl_violations = validator.validate_interaction(
        method="POST",
        url_or_path="/entities",
        status=200,
        request_body={"id": 1, "ratio": 0},
        response_body={"server_id": "srv-1"},
    )
    assert any(
        v.path == "requestBody.ratio" and v.kind == "openapi_minimum" for v in excl_violations
    )


def test_standard_openapi_formats_without_external_format_extras() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "paths": {
            "/formats": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "email": {"type": "string", "format": "email"},
                                            "uuid": {"type": "string", "format": "uuid"},
                                            "date": {"type": "string", "format": "date"},
                                            "date_time": {"type": "string", "format": "date-time"},
                                            "time": {"type": "string", "format": "time"},
                                            "uri": {"type": "string", "format": "uri"},
                                            "ipv4": {"type": "string", "format": "ipv4"},
                                            "ipv6": {"type": "string", "format": "ipv6"},
                                            "hostname": {"type": "string", "format": "hostname"},
                                            "byte": {"type": "string", "format": "byte"},
                                            "int32": {"type": "integer", "format": "int32"},
                                            "int64": {"type": "integer", "format": "int64"},
                                        },
                                    }
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    validator = OpenAPIValidator(spec)

    valid_payload = {
        "email": "ada@example.org",
        "uuid": "550e8400-e29b-41d4-a716-446655440000",
        "date": "2026-12-19",
        "date_time": "2026-12-19T17:45:00Z",
        "time": "17:45:00+02:00",
        "uri": "https://api.example.org/v1/items",
        "ipv4": "10.0.0.1",
        "ipv6": "2001:db8::42",
        "hostname": "api-01.example.org",
        "byte": "UmVpbndyaWdodA==",
        "int32": 2147483647,
        "int64": 9223372036854775807,
    }
    assert (
        validator.validate_interaction(
            method="GET", url_or_path="/formats", status=200, response_body=valid_payload
        )
        == []
    )

    bad_payload = {
        "email": "missing-tld@localhost",
        "uuid": "550e8400e29b41d4a716446655440000",  # missing hyphens
        "date": "2026-02-30",
        "date_time": "2026-12-19 17:45:00",  # missing timezone offset
        "time": "24:00:00Z",
        "uri": "http://",
        "ipv4": "256.0.0.1",
        "ipv6": "2001:db8::1%eth0",
        "hostname": "-invalid-.example.com",
        "byte": "%%%not-base64%%%",
        "int32": 2147483648,
        "int64": 9223372036854775808,
    }
    violations = validator.validate_interaction(
        method="GET", url_or_path="/formats", status=200, response_body=bad_payload
    )
    failed_paths = {v.path for v in violations if v.kind == "openapi_format_mismatch"}
    for field_name in bad_payload:
        assert f"responseBody.{field_name}" in failed_paths


def test_openapi_discriminator_mapping() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "components": {
            "schemas": {
                "Cat": {
                    "type": "object",
                    "required": ["petType", "meows"],
                    "properties": {
                        "petType": {"type": "string"},
                        "meows": {"type": "boolean"},
                    },
                },
                "Dog": {
                    "type": "object",
                    "required": ["petType", "bark"],
                    "properties": {
                        "petType": {"type": "string"},
                        "bark": {"type": "boolean"},
                    },
                },
            }
        },
        "paths": {
            "/pets": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "oneOf": [
                                            {"$ref": "#/components/schemas/Cat"},
                                            {"$ref": "#/components/schemas/Dog"},
                                        ],
                                        "discriminator": {
                                            "propertyName": "petType",
                                            "mapping": {
                                                "feline": "#/components/schemas/Cat",
                                                "canine": "Dog",
                                            },
                                        },
                                    }
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    validator = OpenAPIValidator(spec)

    assert (
        validator.validate_interaction(
            method="GET",
            url_or_path="/pets",
            status=200,
            response_body={"petType": "feline", "meows": True},
        )
        == []
    )
    # Wrong mapped branch: petType="canine" maps to Dog, so missing `bark` fails even though `meows` is present
    bad = validator.validate_interaction(
        method="GET",
        url_or_path="/pets",
        status=200,
        response_body={"petType": "canine", "meows": True},
    )
    assert any(v.kind == "openapi_missing_required" and v.path == "responseBody.bark" for v in bad)


# ---------------------------------------------------------------------------
# 3. Cookie Parameters, Response Headers & Partial-Segment Path Templates
# ---------------------------------------------------------------------------


def test_openapi_cookie_parameter_validation() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "paths": {
            "/dashboard": {
                "get": {
                    "parameters": [
                        {
                            "name": "session_id",
                            "in": "cookie",
                            "required": True,
                            "schema": {"type": "string", "format": "uuid"},
                        },
                        {
                            "name": "debug",
                            "in": "cookie",
                            "required": False,
                            "schema": {"type": "integer", "enum": [0, 1]},
                        },
                    ],
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    validator = OpenAPIValidator(spec)

    # Valid cookies (multiple cookies, quoted value, case-insensitive Cookie header name)
    assert (
        validator.validate_interaction(
            method="GET",
            url_or_path="/dashboard",
            status=200,
            request_headers={
                "cookie": 'session_id="550e8400-e29b-41d4-a716-446655440000"; debug=1'
            },
        )
        == []
    )

    # Missing required cookie
    missing = validator.validate_interaction(
        method="GET",
        url_or_path="/dashboard",
        status=200,
        request_headers={"Cookie": "debug=0"},
    )
    assert [(v.kind, v.path) for v in missing] == [
        ("openapi_missing_cookie_param", "cookie.session_id")
    ]

    # Invalid cookie format & enum violation
    invalid = validator.validate_interaction(
        method="GET",
        url_or_path="/dashboard",
        status=200,
        request_headers={"Cookie": "session_id=not-a-uuid; debug=9"},
    )
    by_path = {(v.path, v.kind) for v in invalid}
    assert ("cookie.session_id", "openapi_format_mismatch") in by_path
    assert ("cookie.debug", "openapi_enum_mismatch") in by_path

    # Redacted Cookie header does not produce false failures
    assert (
        validator.validate_interaction(
            method="GET",
            url_or_path="/dashboard",
            status=200,
            request_headers={"Cookie": "[REDACTED]"},
        )
        == []
    )


def test_openapi_response_headers_validation_and_content_type_ignored() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "components": {
            "headers": {
                "XRequestId": {
                    "required": True,
                    "schema": {"type": "string", "format": "uuid"},
                }
            }
        },
        "paths": {
            "/reports": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "headers": {
                                "X-Rate-Limit": {
                                    "required": True,
                                    "schema": {"type": "integer", "minimum": 1},
                                },
                                "X-Request-Id": {"$ref": "#/components/headers/XRequestId"},
                                "X-Cache": {
                                    "required": False,
                                    "schema": {"type": "string", "enum": ["HIT", "MISS"]},
                                },
                                # Per OpenAPI 3.0/3.1 spec, Content-Type under `headers` MUST be ignored.
                                "Content-Type": {
                                    "required": True,
                                    "schema": {"type": "integer"},
                                },
                            },
                            "content": {
                                "application/json": {
                                    "schema": {"type": "object", "required": ["ok"]}
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    validator = OpenAPIValidator(spec)

    # Valid (case-insensitive response headers; Content-Type ignored under `headers`)
    assert (
        validator.validate_interaction(
            method="GET",
            url_or_path="/reports",
            status=200,
            response_headers={
                "content-type": "application/json; charset=utf-8",
                "x-rate-limit": "100",
                "x-request-id": "550e8400-e29b-41d4-a716-446655440000",
                "x-cache": "HIT",
            },
            response_body={"ok": True},
        )
        == []
    )

    # Missing required response headers
    missing = validator.validate_interaction(
        method="GET",
        url_or_path="/reports",
        status=200,
        response_headers={"Content-Type": "application/json"},
        response_body={"ok": True},
    )
    missing_set = {(v.kind, v.path) for v in missing}
    assert ("openapi_missing_response_header", "responseHeaders.X-Rate-Limit") in missing_set
    assert ("openapi_missing_response_header", "responseHeaders.X-Request-Id") in missing_set
    assert ("openapi_missing_response_header", "responseHeaders.Content-Type") not in missing_set

    # Invalid response header schemas
    invalid = validator.validate_interaction(
        method="GET",
        url_or_path="/reports",
        status=200,
        response_headers={
            "Content-Type": "application/json",
            "X-Rate-Limit": "0",
            "X-Request-Id": "bad-uuid",
            "X-Cache": "STALE",
        },
        response_body={"ok": True},
    )
    invalid_set = {(v.path, v.kind) for v in invalid}
    assert ("responseHeaders.X-Rate-Limit", "openapi_minimum") in invalid_set
    assert ("responseHeaders.X-Request-Id", "openapi_format_mismatch") in invalid_set
    assert ("responseHeaders.X-Cache", "openapi_enum_mismatch") in invalid_set


def test_partial_segment_path_templates_and_route_precedence() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "paths": {
            # Deliberately register generic routes BEFORE more specific ones to verify sorting!
            "/files/{id}": {
                "parameters": [
                    {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}
                ],
                "get": {
                    "responses": {
                        "200": {
                            "description": "Generic file by int id",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["route"],
                                        "properties": {"route": {"const": "generic"}},
                                    }
                                }
                            },
                        }
                    }
                },
            },
            "/files/{name}.json": {
                "parameters": [
                    {
                        "name": "name",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string", "pattern": r"^[a-z0-9_-]+$"},
                    }
                ],
                "get": {
                    "responses": {
                        "200": {
                            "description": "JSON file by name",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["route"],
                                        "properties": {"route": {"const": "json_partial"}},
                                    }
                                }
                            },
                        }
                    }
                },
            },
            "/files/latest.json": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "Static latest file",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["route"],
                                        "properties": {"route": {"const": "static_latest"}},
                                    }
                                }
                            },
                        }
                    }
                }
            },
            "/items/v{version}-{id}.xml": {
                "parameters": [
                    {
                        "name": "version",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "integer", "minimum": 1},
                    },
                    {
                        "name": "id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string", "minLength": 2},
                    },
                ],
                "get": {"responses": {"200": {"description": "OK"}}},
            },
            "/users/prefix-{id}-suffix": {
                "parameters": [
                    {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}
                ],
                "get": {"responses": {"200": {"description": "OK"}}},
            },
        },
    }
    validator = OpenAPIValidator(spec, strict_paths=True)

    # 1. Static `/files/latest.json` beats partial `/files/{name}.json` and generic `/files/{id}`
    assert (
        validator.validate_interaction(
            method="GET",
            url_or_path="/files/latest.json",
            status=200,
            response_body={"route": "static_latest"},
        )
        == []
    )

    # 2. Partial `/files/{name}.json` beats generic `/files/{id}`
    assert (
        validator.validate_interaction(
            method="GET",
            url_or_path="/files/report_2026.json",
            status=200,
            response_body={"route": "json_partial"},
        )
        == []
    )
    bad_name = validator.validate_interaction(
        method="GET",
        url_or_path="/files/BAD!.json",
        status=200,
        response_body={"route": "json_partial"},
    )
    assert any(v.path == "path.name" and v.kind == "openapi_pattern_mismatch" for v in bad_name)

    # 3. Generic `/files/{id}` still matches non-.json paths
    assert (
        validator.validate_interaction(
            method="GET",
            url_or_path="/files/42",
            status=200,
            response_body={"route": "generic"},
        )
        == []
    )

    # 4. Multi-placeholder partial segment `/items/v{version}-{id}.xml`
    assert (
        validator.validate_interaction(
            method="GET",
            url_or_path="/items/v2-abc-123.xml",
            status=200,
        )
        == []
    )
    bad_multi = validator.validate_interaction(
        method="GET",
        url_or_path="/items/v0-x.xml",
        status=200,
    )
    bad_multi_set = {(v.path, v.kind) for v in bad_multi}
    assert ("path.version", "openapi_minimum") in bad_multi_set
    assert ("path.id", "openapi_min_length") in bad_multi_set

    # 5. Prefix + suffix partial segment `/users/prefix-{id}-suffix`
    assert (
        validator.validate_interaction(
            method="GET",
            url_or_path="/users/prefix-99-suffix",
            status=200,
        )
        == []
    )
    bad_prefix = validator.validate_interaction(
        method="GET",
        url_or_path="/users/prefix-nope-suffix",
        status=200,
    )
    assert any(v.path == "path.id" and v.kind == "openapi_type_mismatch" for v in bad_prefix)


# ---------------------------------------------------------------------------
# 4. Fuzzer Response Schema Validation & Shared `openapi_loader` `$ref` Reuse
# ---------------------------------------------------------------------------


def test_fuzzer_catches_broken_200_response_schema_violations() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "components": {
            "schemas": {
                "Order": {
                    "type": "object",
                    "required": ["id", "total"],
                    "properties": {
                        "id": {"type": "integer", "minimum": 1},
                        "total": {"type": "number", "multipleOf": 0.01},
                    },
                }
            }
        },
        "paths": {
            "/orders/{id}": {
                "parameters": [
                    {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}
                ],
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "headers": {
                                "X-Request-Id": {
                                    "required": True,
                                    "schema": {"type": "string", "format": "uuid"},
                                }
                            },
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Order"}
                                }
                            },
                        }
                    }
                },
            }
        },
    }

    # Buggy server returns HTTP 200 OK (not 500!) with broken schema + missing required header
    def broken_200_handler(
        method: str, path: str, headers: dict[str, str], body: Any
    ) -> NetworkRecord:
        if path == "/orders/1":
            return NetworkRecord(
                method=method,
                url=f"http://test.local{path}",
                status=200,
                response_headers={"Content-Type": "application/json"},
                response_body={"id": "not-an-int"},  # wrong type + missing `total` + missing header
            )
        # Normal 400 rejection for invalid negative/bad path params
        return NetworkRecord(
            method=method,
            url=f"http://test.local{path}",
            status=400,
            response_body={"error": "invalid_id"},
        )

    report = run_openapi_fuzz(broken_200_handler, spec, seed=42, max_cases_per_endpoint=20)
    assert report.passed is False
    assert report.server_errors == 0
    assert report.schema_violations >= 3
    schema_findings = [f for f in report.findings if f.kind == "schema_violation"]
    assert len(schema_findings) == report.schema_violations
    finding_fields = {f.field_path for f in schema_findings}
    assert "responseBody.id" in finding_fields
    assert "responseBody.total" in finding_fields
    assert "responseHeaders.X-Request-Id" in finding_fields

    # When server returns a conformant 200 OK (and 400 on mutated inputs), fuzzer passes!
    def conformant_handler(
        method: str, path: str, headers: dict[str, str], body: Any
    ) -> NetworkRecord:
        if path == "/orders/1":
            return NetworkRecord(
                method=method,
                url=f"http://test.local{path}",
                status=200,
                response_headers={
                    "Content-Type": "application/json",
                    "X-Request-Id": "550e8400-e29b-41d4-a716-446655440000",
                },
                response_body={"id": 1, "total": 19.99},
            )
        return NetworkRecord(
            method=method,
            url=f"http://test.local{path}",
            status=400,
            response_body={"error": "invalid_id"},
        )

    ok_report = run_openapi_fuzz(conformant_handler, spec, seed=42, max_cases_per_endpoint=20)
    assert ok_report.passed is True
    assert ok_report.findings == []

    # validate_responses=False disables response schema checking when desired
    skipped_report = run_openapi_fuzz(
        broken_200_handler, spec, seed=42, max_cases_per_endpoint=20, validate_responses=False
    )
    assert skipped_report.passed is True
    assert skipped_report.findings == []


def test_fuzzer_catches_undocumented_2xx_and_documented_422_schema_violation() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "paths": {
            "/widgets": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["name"],
                                    "properties": {"name": {"type": "string"}},
                                }
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["id"],
                                        "properties": {"id": {"type": "integer"}},
                                    }
                                }
                            },
                        },
                        "422": {
                            "description": "Validation Error",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["error_code"],
                                        "properties": {"error_code": {"type": "string"}},
                                    }
                                }
                            },
                        },
                    },
                }
            }
        },
    }

    def bad_status_and_422_handler(
        method: str, path: str, headers: dict[str, str], body: Any
    ) -> NetworkRecord:
        if body == {}:
            # Undocumented 200 instead of 201!
            return NetworkRecord(
                method=method,
                url=f"http://test.local{path}",
                status=200,
                response_body={"id": 1},
            )
        # Documented 422 violating required `error_code`
        return NetworkRecord(
            method=method,
            url=f"http://test.local{path}",
            status=422,
            response_body={"msg": "missing error_code"},
        )

    report = run_openapi_fuzz(bad_status_and_422_handler, spec, seed=1, max_cases_per_endpoint=20)
    assert report.passed is False
    schema_findings = [f for f in report.findings if f.kind == "schema_violation"]
    assert any(f.status == 200 and f.field_path == "status" for f in schema_findings)
    assert any(
        f.status == 422 and f.field_path == "responseBody.error_code" for f in schema_findings
    )


def test_fuzzer_reuses_openapi_loader_external_ref_resolution(tmp_path: Path) -> None:
    """Fuzzer reuses `openapi_loader._RefResolver` for local relative external `$ref` files."""
    schemas_dir = tmp_path / "schemas"
    schemas_dir.mkdir()
    (schemas_dir / "models.json").write_text(
        json.dumps(
            {
                "CreateUser": {
                    "type": "object",
                    "required": ["email", "age"],
                    "properties": {
                        "email": {"type": "string", "format": "email"},
                        "age": {"type": "integer", "minimum": 18},
                    },
                },
                "UserResponse": {
                    "type": "object",
                    "required": ["id", "email"],
                    "properties": {
                        "id": {"type": "integer"},
                        "email": {"type": "string", "format": "email"},
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    spec_file = tmp_path / "openapi.yaml"
    spec_file.write_text(
        "\n".join(
            [
                "openapi: '3.1.0'",
                "info:",
                "  title: External Ref API",
                "  version: '1.0.0'",
                "paths:",
                "  /users:",
                "    post:",
                "      requestBody:",
                "        required: true",
                "        content:",
                "          application/json:",
                "            schema:",
                "              $ref: './schemas/models.json#/CreateUser'",
                "      responses:",
                "        '201':",
                "          description: Created",
                "          content:",
                "            application/json:",
                "              schema:",
                "                $ref: './schemas/models.json#/UserResponse'",
            ]
        ),
        encoding="utf-8",
    )

    cases = generate_fuzz_cases(spec_file, seed=42, max_cases_per_endpoint=50)
    missing_fields = {c.field_path for c in cases if c.mutation == "missing_required"}
    assert missing_fields == {"email", "age"}

    # Fuzzer also validates response against the external `$ref` UserResponse schema!
    def broken_ext_response(
        method: str, path: str, headers: dict[str, str], body: Any
    ) -> NetworkRecord:
        return NetworkRecord(
            method=method,
            url=f"http://test.local{path}",
            status=201,
            response_body={"id": 1, "email": "not-an-email"},
        )

    report = run_openapi_fuzz(broken_ext_response, spec_file, seed=42, max_cases_per_endpoint=5)
    assert report.passed is False
    assert report.schema_violations >= 1
    assert any(
        f.kind == "schema_violation" and f.field_path == "responseBody.email"
        for f in report.findings
    )


# ---------------------------------------------------------------------------
# 5. Regression tests for Draft 2020-12 $anchor/$id, literal preservation,
#    allOf readOnly+required, invalid patternProperties regex, and fuzzer fixes
# ---------------------------------------------------------------------------


def test_draft202012_anchor_and_in_memory_id_refs_resolve_while_remote_stays_blocked() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "components": {
            "schemas": {
                "RemoteIdTarget": {
                    "$id": "https://example.com/schemas/positive-int",
                    "$anchor": "posIntId",
                    "type": "integer",
                    "minimum": 1,
                },
                "ComponentAnchor": {
                    "$anchor": "compTag",
                    "type": "string",
                    "minLength": 2,
                },
            }
        },
        "paths": {
            "/anchors": {
                "post": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "$defs": {
                                            "pos": {
                                                "$anchor": "posInt",
                                                "type": "integer",
                                                "minimum": 1,
                                            }
                                        },
                                        "type": "object",
                                        "properties": {
                                            "local_anchor": {"$ref": "#posInt"},
                                            "by_id": {
                                                "$ref": "https://example.com/schemas/positive-int"
                                            },
                                            "by_id_anchor": {
                                                "$ref": "https://example.com/schemas/positive-int#posIntId"
                                            },
                                            "comp_anchor": {"$ref": "#compTag"},
                                        },
                                    }
                                }
                            },
                        }
                    }
                }
            },
            "/remote": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "$ref": "https://unregistered.example.test/remote.json"
                                    }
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
            method="POST",
            url_or_path="/anchors",
            status=200,
            response_body={
                "local_anchor": 5,
                "by_id": 10,
                "by_id_anchor": 2,
                "comp_anchor": "ok",
            },
        )
        == []
    )

    bad = validator.validate_interaction(
        method="POST",
        url_or_path="/anchors",
        status=200,
        response_body={"local_anchor": 0, "by_id": -3, "by_id_anchor": 0, "comp_anchor": "x"},
    )
    by_path_kind = {(v.path, v.kind) for v in bad}
    assert ("responseBody.local_anchor", "openapi_minimum") in by_path_kind
    assert ("responseBody.by_id", "openapi_minimum") in by_path_kind
    assert ("responseBody.by_id_anchor", "openapi_minimum") in by_path_kind
    assert ("responseBody.comp_anchor", "openapi_min_length") in by_path_kind

    remote_violations = validator.validate_interaction(
        method="GET", url_or_path="/remote", status=200, response_body={"x": 1}
    )
    assert any(v.kind == "openapi_unresolved_ref" for v in remote_violations)


def test_normalize_openapi_schema_does_not_mutate_const_enum_default_or_example_literals() -> None:
    literal_obj = {"nullable": True, "type": "string", "minimum": 1, "exclusiveMinimum": True}
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "paths": {
            "/literals": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "exact": {"const": copy.deepcopy(literal_obj)},
                                            "choice": {"enum": [copy.deepcopy(literal_obj)]},
                                            "meta": {
                                                "type": "object",
                                                "default": copy.deepcopy(literal_obj),
                                                "example": copy.deepcopy(literal_obj),
                                            },
                                        },
                                    }
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    validator = OpenAPIValidator(spec)
    assert (
        validator.validate_interaction(
            method="GET",
            url_or_path="/literals",
            status=200,
            response_body={"exact": literal_obj, "choice": literal_obj, "meta": literal_obj},
        )
        == []
    )
    # A normalized-looking mutated dict must NOT match the original literal const/enum
    mutated = {"type": ["string", "null"], "exclusiveMinimum": 1}
    bad = validator.validate_interaction(
        method="GET",
        url_or_path="/literals",
        status=200,
        response_body={"exact": mutated, "choice": mutated},
    )
    assert {(v.path, v.kind) for v in bad} == {
        ("responseBody.exact", "openapi_const_mismatch"),
        ("responseBody.choice", "openapi_enum_mismatch"),
    }


def test_allof_inherited_readonly_and_required_does_not_falsely_fail_requests() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "components": {
            "schemas": {
                "ReadOnlyBase": {
                    "type": "object",
                    "properties": {"id": {"type": "integer", "readOnly": True}},
                }
            }
        },
        "paths": {
            "/items": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "allOf": [
                                        {"$ref": "#/components/schemas/ReadOnlyBase"},
                                        {
                                            "type": "object",
                                            "required": ["id", "name"],
                                            "properties": {"name": {"type": "string"}},
                                        },
                                    ]
                                }
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "allOf": [
                                            {"$ref": "#/components/schemas/ReadOnlyBase"},
                                            {
                                                "type": "object",
                                                "required": ["id", "name"],
                                                "properties": {"name": {"type": "string"}},
                                            },
                                        ]
                                    }
                                }
                            },
                        }
                    },
                }
            }
        },
    }
    validator = OpenAPIValidator(spec)
    # Omitting readOnly `id` in request MUST pass even though sibling allOf lists `id` in required
    assert (
        validator.validate_interaction(
            method="POST",
            url_or_path="/items",
            status=201,
            request_body={"name": "Widget"},
            response_body={"id": 42, "name": "Widget"},
        )
        == []
    )
    # Omitting `id` in response MUST still fail
    missing_resp = validator.validate_interaction(
        method="POST",
        url_or_path="/items",
        status=201,
        request_body={"name": "Widget"},
        response_body={"name": "Widget"},
    )
    assert any(
        v.kind == "openapi_missing_required" and v.path == "responseBody.id"
        for v in missing_resp
    )


def test_invalid_pattern_properties_regex_with_additional_properties_false_does_not_crash() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "paths": {
            "/badregex": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "patternProperties": {"[unclosed": {"type": "string"}},
                                        "additionalProperties": False,
                                    }
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    validator = OpenAPIValidator(spec)
    violations = validator.validate_interaction(
        method="GET", url_or_path="/badregex", status=200, response_body={"foo": "bar"}
    )
    assert any(v.kind == "openapi_invalid_pattern" for v in violations)


def test_fuzzer_validates_default_error_schema_on_4xx_and_numeric_exclusive_bounds() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "paths": {
            "/quotes": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["qty", "discount"],
                                    "properties": {
                                        "qty": {"type": "integer", "exclusiveMinimum": 5},
                                        "discount": {
                                            "type": "number",
                                            "exclusiveMinimum": 0,
                                            "exclusiveMaximum": 1,
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"type": "object", "required": ["ok"]}
                                }
                            },
                        },
                        "default": {
                            "description": "Error",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["error_code"],
                                        "properties": {"error_code": {"type": "string"}},
                                    }
                                }
                            },
                        },
                    },
                }
            }
        },
    }
    cases = generate_fuzz_cases(spec, seed=7, max_cases_per_endpoint=30)
    # Baseline values derived for non-mutated fields must satisfy OpenAPI 3.1 exclusiveMinimum/Maximum
    missing_discount_case = next(
        c for c in cases if c.mutation == "missing_required" and c.field_path == "discount"
    )
    assert missing_discount_case.json_body["qty"] > 5
    missing_qty_case = next(
        c for c in cases if c.mutation == "missing_required" and c.field_path == "qty"
    )
    assert 0 < missing_qty_case.json_body["discount"] < 1

    # 400 response violating `default` error schema MUST be caught and counted in schema_violations
    def bad_400_handler(
        method: str, path: str, headers: dict[str, str], body: Any
    ) -> NetworkRecord:
        return NetworkRecord(
            method=method,
            url=f"http://test.local{path}",
            status=400,
            response_body={"msg": "missing required error_code"},
        )

    report = run_openapi_fuzz(bad_400_handler, spec, seed=7, max_cases_per_endpoint=5)
    assert report.passed is False
    assert report.schema_violations >= 1
    assert any(
        f.kind == "schema_violation" and f.status == 400 and f.field_path == "responseBody.error_code"
        for f in report.findings
    )
