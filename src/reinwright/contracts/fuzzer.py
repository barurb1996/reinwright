"""Deterministic OpenAPI 3.0/3.1 boundary and negative fuzzer ($0.00, 0 LLM).

Generates reproducible negative and boundary HTTP request cases from an OpenAPI
specification using a seeded RNG and evaluates responses for HTTP 5xx errors,
unhandled stack traces, and leaked secrets (always redacted).
"""

from __future__ import annotations

import copy
import json
import random
import re
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

from pydantic import BaseModel, ConfigDict, Field

from reinwright.contracts.openapi import load_openapi_spec
from reinwright.types import (
    FuzzFinding,
    FuzzReport,
    NetworkRecord,
    SecurityFinding,
    SecuritySeverity,
)

_SUPPORTED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_PATH_PARAM_RE = re.compile(r"\{([^}/]+)\}")

_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "private_key",
    "access_key",
    "credential",
)

# Local stdlib secret detection patterns (never import sibling pillar `audits`).
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
            r"[\s\S]{0,8192}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
        ),
    ),
    (
        "private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{12,}\b")),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    (
        "github_token",
        re.compile(r"\b(?:(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
)

_STACK_TRACE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("python_traceback", re.compile(r"Traceback \(most recent call last\):?")),
    (
        "jvm_exception",
        re.compile(
            r"(?:\bNullPointerException\b|\bException in thread\b|"
            r"\bat\s+java\.[A-Za-z0-9_.$]+\([^)\r\n]*\))"
        ),
    ),
    (
        "js_error",
        re.compile(r"\b(?:ReferenceError|TypeError|SyntaxError):\s*[^\r\n]{1,200}"),
    ),
    (
        "sql_error",
        re.compile(
            r"(?:sqlite3\.OperationalError|psycopg2\.[A-Za-z0-9_]+|"
            r"SQL syntax|ORA-\d{4,5}|PG::SyntaxError)",
            re.IGNORECASE,
        ),
    ),
)

_MAX_SCAN_CHARS = 512_000
_MAX_EXCERPT_CHARS = 400
_MAX_PAYLOAD_STRING_CHARS = 200
_LONG_STRING_LEN = 10_000
_SQLI_CANARY = "' OR '1'='1"
_XSS_CANARY = "<script>alert(1)</script>"

# Priority order ensures high-signal mutation categories are preserved first
# when `max_cases_per_endpoint` caps total candidates for an endpoint.
_MUTATION_PRIORITY: dict[str, int] = {
    "missing_required": 0,
    "null_value": 1,
    "wrong_type": 2,
    "negative_number": 3,
    "zero_number": 4,
    "extreme_number": 5,
    "empty_string": 6,
    "long_string": 7,
    "sqli_canary": 8,
    "xss_canary": 9,
    "invalid_enum": 10,
    "empty_body": 11,
    "wrong_root_type": 12,
    "path_param_negative": 13,
    "path_param_zero": 14,
    "path_param_invalid": 15,
    "path_param_extreme": 16,
    "query_param_missing": 17,
    "query_param_wrong_type": 18,
    "query_param_negative": 19,
    "query_param_zero": 20,
    "query_param_extreme": 21,
    "query_param_empty": 22,
    "query_param_long": 23,
    "query_param_sqli_canary": 24,
    "query_param_xss_canary": 25,
    "query_param_invalid_enum": 26,
    "header_param_missing": 27,
    "header_param_wrong_type": 28,
    "header_param_negative": 29,
    "header_param_extreme": 30,
    "header_param_empty": 31,
    "header_param_long": 32,
    "header_param_sqli_canary": 33,
    "header_param_xss_canary": 34,
    "header_param_invalid_enum": 35,
    "baseline": 36,
}


class FuzzCase(BaseModel):
    """Single deterministic boundary or negative fuzz case generated from OpenAPI."""

    model_config = ConfigDict(extra="forbid")

    case_id: str
    method: str
    path: str
    mutation: str
    field_path: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    json_body: Any = None


def _unescape_json_pointer(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


def _resolve_ref(
    spec: dict[str, Any],
    node: Any,
    seen_refs: frozenset[str] = frozenset(),
) -> tuple[Any, frozenset[str], bool]:
    """Resolve local `#/...` OpenAPI `$ref` pointers safely with cycle protection."""
    current = node
    refs = seen_refs
    while isinstance(current, dict) and isinstance(current.get("$ref"), str):
        ref = current["$ref"]
        if ref in refs:
            return current, refs, True
        if not ref.startswith("#/"):
            return current, refs, False
        target: Any = spec
        resolvable = True
        for raw_part in ref[2:].split("/"):
            part = _unescape_json_pointer(raw_part)
            if isinstance(target, dict) and part in target:
                target = target[part]
            elif isinstance(target, list) and part.isdigit():
                idx = int(part)
                if 0 <= idx < len(target):
                    target = target[idx]
                else:
                    resolvable = False
                    break
            else:
                resolvable = False
                break
        if not resolvable:
            return current, refs, False
        refs = refs | {ref}
        if isinstance(target, dict):
            siblings = {k: v for k, v in current.items() if k != "$ref"}
            if siblings:
                merged = dict(target)
                merged.update(siblings)
                current = merged
            else:
                current = target
        else:
            current = target
    return current, refs, False


def _pick_json_content_schema(content: Any) -> dict[str, Any] | None:
    if not isinstance(content, dict) or not content:
        return None
    if "application/json" in content and isinstance(content["application/json"], dict):
        schema = content["application/json"].get("schema")
        if isinstance(schema, dict):
            return schema
    for media_type in sorted(content.keys()):
        media_obj = content[media_type]
        if "json" in media_type.lower() and isinstance(media_obj, dict):
            schema = media_obj.get("schema")
            if isinstance(schema, dict):
                return schema
    if "*/*" in content and isinstance(content["*/*"], dict):
        schema = content["*/*"].get("schema")
        if isinstance(schema, dict):
            return schema
    return None


def _normalize_schema(
    spec: dict[str, Any],
    schema: Any,
    seen_refs: frozenset[str] = frozenset(),
    depth: int = 0,
) -> tuple[dict[str, Any], frozenset[str]]:
    """Resolve `$ref` and merge `allOf` (or select first non-null `anyOf`/`oneOf`)."""
    if depth > 8 or not isinstance(schema, dict):
        return {}, seen_refs
    resolved, next_seen, cyclic = _resolve_ref(spec, schema, seen_refs)
    if cyclic or not isinstance(resolved, dict):
        return {}, next_seen

    merged: dict[str, Any] = {
        k: v for k, v in resolved.items() if k not in {"allOf", "anyOf", "oneOf"}
    }

    if isinstance(resolved.get("allOf"), list):
        props: dict[str, Any] = dict(merged.get("properties", {})) if isinstance(merged.get("properties"), dict) else {}
        required: set[str] = set(merged.get("required", [])) if isinstance(merged.get("required"), list) else set()
        for sub in resolved["allOf"]:
            sub_norm, next_seen = _normalize_schema(spec, sub, next_seen, depth + 1)
            if not sub_norm:
                continue
            if "type" not in merged and "type" in sub_norm:
                merged["type"] = sub_norm["type"]
            if isinstance(sub_norm.get("properties"), dict):
                props.update(sub_norm["properties"])
            if isinstance(sub_norm.get("required"), list):
                required.update(str(r) for r in sub_norm["required"])
            for extra_key in ("enum", "minimum", "maximum", "format", "items", "example", "default"):
                if extra_key not in merged and extra_key in sub_norm:
                    merged[extra_key] = sub_norm[extra_key]
        if props:
            merged["properties"] = props
            merged.setdefault("type", "object")
        if required:
            merged["required"] = sorted(required)

    for combo_key in ("anyOf", "oneOf"):
        if isinstance(resolved.get(combo_key), list) and not merged.get("type") and not merged.get("properties"):
            for sub in resolved[combo_key]:
                sub_norm, sub_seen = _normalize_schema(spec, sub, next_seen, depth + 1)
                if sub_norm and sub_norm.get("type") != "null":
                    combined = dict(sub_norm)
                    combined.update(merged)
                    merged = combined
                    next_seen = sub_seen
                    break

    return merged, next_seen


def _primary_type(schema: dict[str, Any]) -> str:
    raw_type = schema.get("type")
    if isinstance(raw_type, str):
        return raw_type
    if isinstance(raw_type, list):
        for candidate in raw_type:
            if isinstance(candidate, str) and candidate != "null":
                return candidate
        if raw_type and isinstance(raw_type[0], str):
            return raw_type[0]
    if isinstance(schema.get("properties"), dict):
        return "object"
    if isinstance(schema.get("items"), dict):
        return "array"
    return "string"


def _build_sample_value(
    spec: dict[str, Any],
    schema: Any,
    seen_refs: frozenset[str] = frozenset(),
    depth: int = 0,
) -> Any:
    """Build a deterministic valid baseline value for a JSON schema."""
    if depth > 6 or not isinstance(schema, dict):
        return "sample"
    norm, next_seen = _normalize_schema(spec, schema, seen_refs, depth)
    if not norm:
        return "sample"

    if "const" in norm:
        return copy.deepcopy(norm["const"])
    if isinstance(norm.get("enum"), list) and norm["enum"]:
        return copy.deepcopy(norm["enum"][0])
    if "example" in norm and norm["example"] is not None:
        return copy.deepcopy(norm["example"])
    if "default" in norm and norm["default"] is not None:
        return copy.deepcopy(norm["default"])

    kind = _primary_type(norm)
    if kind == "object":
        props = norm.get("properties")
        if not isinstance(props, dict):
            return {}
        return {
            prop_name: _build_sample_value(spec, props[prop_name], next_seen, depth + 1)
            for prop_name in sorted(props.keys())
        }
    if kind == "array":
        items = norm.get("items")
        if isinstance(items, dict):
            return [_build_sample_value(spec, items, next_seen, depth + 1)]
        return []
    if kind == "integer":
        minimum = norm.get("minimum")
        if isinstance(minimum, (int, float)) and not isinstance(minimum, bool):
            base = int(minimum) + (1 if norm.get("exclusiveMinimum") is True else 0)
            return max(base, 1) if minimum >= 0 else base
        return 1
    if kind == "number":
        minimum = norm.get("minimum")
        if isinstance(minimum, (int, float)) and not isinstance(minimum, bool):
            base_f = float(minimum) + (1.0 if norm.get("exclusiveMinimum") is True else 0.0)
            return max(base_f, 1.0) if minimum >= 0 else base_f
        return 10.5
    if kind == "boolean":
        return True
    if kind == "null":
        return None

    fmt = str(norm.get("format") or "").lower()
    if fmt == "email":
        return "fuzz-user@example.com"
    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000001"
    if fmt == "date":
        return "2026-01-01"
    if fmt == "date-time":
        return "2026-01-01T00:00:00Z"
    if fmt in {"uri", "url"}:
        return "https://example.com/resource"
    min_len = norm.get("minLength")
    sample_str = "sample"
    if isinstance(min_len, int) and min_len > len(sample_str):
        sample_str = sample_str.ljust(min_len, "x")
    return sample_str


def _collect_path_params(
    spec: dict[str, Any],
    template: str,
    path_item: dict[str, Any],
    operation: dict[str, Any],
) -> tuple[list[str], dict[str, dict[str, Any]]]:
    """Return ordered placeholder names and resolved schemas for path parameters."""
    placeholders = _PATH_PARAM_RE.findall(template)
    param_schemas: dict[str, dict[str, Any]] = {}
    for source_list in (path_item.get("parameters"), operation.get("parameters")):
        if not isinstance(source_list, list):
            continue
        for raw_param in source_list:
            param, _, cyclic = _resolve_ref(spec, raw_param)
            if (
                not cyclic
                and isinstance(param, dict)
                and param.get("in") == "path"
                and isinstance(param.get("name"), str)
            ):
                raw_schema = param.get("schema")
                if isinstance(raw_schema, dict):
                    norm_schema, _ = _normalize_schema(spec, raw_schema)
                    param_schemas[param["name"]] = norm_schema
                else:
                    param_schemas[param["name"]] = {}
    return placeholders, param_schemas


def _sample_path_param_value(name: str, schema: dict[str, Any]) -> str:
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return str(schema["enum"][0])
    if "example" in schema and schema["example"] is not None:
        return str(schema["example"])
    kind = _primary_type(schema) if schema else ""
    if kind in {"integer", "number"}:
        return "1"
    fmt = str(schema.get("format") or "").lower()
    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000001"
    if name.lower() == "id" or name.lower().endswith("_id") or name.lower().endswith("id"):
        return "1"
    return "sample"


def _extract_server_base_prefix(spec: dict[str, Any]) -> str:
    """Return the normalized base path prefix from `spec["servers"][0]["url"]`, if any."""
    servers = spec.get("servers")
    if not isinstance(servers, list):
        return ""
    for srv in servers:
        if not isinstance(srv, dict):
            continue
        raw_url = srv.get("url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            continue
        url = raw_url.strip()
        variables = srv.get("variables")
        if isinstance(variables, dict):
            for var_name, var_spec in variables.items():
                if isinstance(var_spec, dict) and "default" in var_spec:
                    url = url.replace(f"{{{var_name}}}", str(var_spec["default"]))
        parsed = urlsplit(url)
        prefix = parsed.path.rstrip("/")
        if not prefix or prefix == "/":
            return ""
        return prefix if prefix.startswith("/") else f"/{prefix}"
    return ""


def _join_server_prefix(prefix: str, path: str) -> str:
    norm_path = path if path.startswith("/") else f"/{path}"
    if not prefix:
        return norm_path
    if norm_path == "/":
        return prefix
    if norm_path == prefix or norm_path.startswith(f"{prefix}/"):
        return norm_path
    return f"{prefix}{norm_path}"


def _collect_query_and_header_params(
    spec: dict[str, Any],
    path_item: dict[str, Any],
    operation: dict[str, Any],
) -> tuple[dict[str, tuple[bool, dict[str, Any]]], dict[str, tuple[bool, dict[str, Any]]]]:
    """Return `(query_params, header_params)` mapping name -> `(required, norm_schema)`."""
    query_params: dict[str, tuple[bool, dict[str, Any]]] = {}
    header_params_ci: dict[str, tuple[str, bool, dict[str, Any]]] = {}
    for source_list in (path_item.get("parameters"), operation.get("parameters")):
        if not isinstance(source_list, list):
            continue
        for raw_param in source_list:
            param, _, cyclic = _resolve_ref(spec, raw_param)
            if cyclic or not isinstance(param, dict):
                continue
            loc = param.get("in")
            name = param.get("name")
            if not isinstance(name, str) or not name.strip():
                continue
            raw_schema = param.get("schema")
            norm_schema, _ = (
                _normalize_schema(spec, raw_schema) if isinstance(raw_schema, dict) else ({}, frozenset())
            )
            required = param.get("required") is True
            if loc == "query":
                query_params[name] = (required, norm_schema)
            elif loc == "header":
                header_params_ci[name.lower()] = (name, required, norm_schema)
    header_params = {orig_name: (req, schema) for orig_name, req, schema in header_params_ci.values()}
    return query_params, header_params


def _sample_scalar_param_value(name: str, schema: dict[str, Any]) -> str:
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return str(schema["enum"][0])
    if "example" in schema and schema["example"] is not None:
        return str(schema["example"])
    if "default" in schema and schema["default"] is not None:
        return str(schema["default"])
    kind = _primary_type(schema) if schema else ""
    if kind == "integer":
        return "1"
    if kind == "number":
        return "1.5"
    if kind == "boolean":
        return "true"
    fmt = str(schema.get("format") or "").lower()
    if fmt == "email":
        return "fuzz-user@example.com"
    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000001"
    if fmt == "date-time":
        return "2026-01-01T00:00:00Z"
    if fmt == "ipv4":
        return "127.0.0.1"
    if fmt in {"uri", "url"}:
        return "https://example.com/resource"
    if name.lower() == "id" or name.lower().endswith("_id") or name.lower().endswith("id"):
        return "1"
    return "sample"


def _attach_query_params(path: str, query_values: dict[str, str]) -> str:
    if not query_values:
        return path
    encoded = urlencode(sorted(query_values.items()))
    sep = "&" if "?" in path else "?"
    return f"{path}{sep}{encoded}"


def _substitute_path(template: str, values: dict[str, str]) -> str:
    def _replace(match: re.Match[str]) -> str:
        param_name = match.group(1)
        return values.get(param_name, "1")

    return _PATH_PARAM_RE.sub(_replace, template)


def _wrong_type_value(prop_type: str) -> Any:
    if prop_type in {"integer", "number"}:
        return "not-a-number"
    if prop_type == "string":
        return 12345
    if prop_type == "boolean":
        return "yes"
    if prop_type == "array":
        return "not-an-array"
    if prop_type == "object":
        return "not-an-object"
    return 12345


def _select_endpoint_candidates(
    candidates: list[tuple[str, str, str, dict[str, str], Any]],
    max_cases: int,
    rng: random.Random,
) -> list[tuple[str, str, str, dict[str, str], Any]]:
    """Deterministically select up to `max_cases` candidates with mutation diversity."""
    if max_cases <= 0 or not candidates:
        return []
    if len(candidates) <= max_cases:
        ordered = list(candidates)
        rng.shuffle(ordered)
        return ordered

    # Group by mutation category so every distinct mutation category gets represented first.
    buckets: dict[str, list[tuple[str, str, str, dict[str, str], Any]]] = {}
    for cand in candidates:
        buckets.setdefault(cand[0], []).append(cand)

    for items in buckets.values():
        rng.shuffle(items)

    sorted_categories = sorted(
        buckets.keys(),
        key=lambda cat: (_MUTATION_PRIORITY.get(cat, 99), cat),
    )

    selected: list[tuple[str, str, str, dict[str, str], Any]] = []
    leftovers: list[tuple[str, str, str, dict[str, str], Any]] = []
    for cat in sorted_categories:
        items = buckets[cat]
        if len(selected) < max_cases:
            selected.append(items[0])
            leftovers.extend(items[1:])
        else:
            leftovers.extend(items)

    if len(selected) < max_cases and leftovers:
        rng.shuffle(leftovers)
        needed = max_cases - len(selected)
        selected.extend(leftovers[:needed])

    rng.shuffle(selected)
    return selected


def generate_fuzz_cases(
    spec: dict[str, Any],
    *,
    seed: int = 42,
    max_cases_per_endpoint: int = 12,
    include_methods: Sequence[str] = ("GET", "POST", "PUT", "PATCH", "DELETE"),
) -> list[FuzzCase]:
    """Deterministically generate boundary and negative fuzz cases from an OpenAPI spec.

    Resolves local `#/components/schemas/...` `$ref` pointers with cycle protection and
    produces identical results for identical `(spec, seed, max_cases_per_endpoint)`.
    """
    loaded_spec = load_openapi_spec(spec)
    paths_obj = loaded_spec.get("paths")
    if not isinstance(paths_obj, dict) or not paths_obj:
        return []

    allowed_methods = {m.upper() for m in include_methods} & _SUPPORTED_HTTP_METHODS
    if not allowed_methods or max_cases_per_endpoint <= 0:
        return []

    rng = random.Random(seed)
    server_prefix = _extract_server_base_prefix(loaded_spec)
    cases: list[FuzzCase] = []
    case_counter = 0

    for template in sorted(k for k in paths_obj if isinstance(k, str)):
        raw_path_item = paths_obj[template]
        path_item, _, path_cyclic = _resolve_ref(loaded_spec, raw_path_item)
        if path_cyclic or not isinstance(path_item, dict):
            continue

        method_keys = sorted(
            m for m in path_item if isinstance(m, str) and m.upper() in allowed_methods
        )
        for op_key in method_keys:
            method = op_key.upper()
            operation, _, op_cyclic = _resolve_ref(loaded_spec, path_item[op_key])
            if op_cyclic or not isinstance(operation, dict):
                continue

            placeholders, param_schemas = _collect_path_params(
                loaded_spec, template, path_item, operation
            )
            query_params, header_params = _collect_query_and_header_params(
                loaded_spec, path_item, operation
            )
            valid_param_values = {
                name: _sample_path_param_value(name, param_schemas.get(name, {}))
                for name in placeholders
            }
            valid_base_path = _join_server_prefix(
                server_prefix, _substitute_path(template, valid_param_values)
            )
            baseline_query = {
                q_name: _sample_scalar_param_value(q_name, q_schema)
                for q_name, (q_req, q_schema) in sorted(query_params.items())
                if q_req
            }
            valid_path = _attach_query_params(valid_base_path, baseline_query)

            baseline_extra_headers = {
                h_name: _sample_scalar_param_value(h_name, h_schema)
                for h_name, (h_req, h_schema) in sorted(header_params.items())
                if h_req
            }

            # Resolve JSON requestBody schema if present.
            req_schema: dict[str, Any] | None = None
            if "requestBody" in operation:
                req_body_spec, _, req_cyclic = _resolve_ref(loaded_spec, operation["requestBody"])
                if not req_cyclic and isinstance(req_body_spec, dict):
                    raw_schema = _pick_json_content_schema(req_body_spec.get("content"))
                    if raw_schema is not None:
                        norm_req, _ = _normalize_schema(loaded_spec, raw_schema)
                        if norm_req:
                            req_schema = norm_req

            # Candidate tuple: (mutation, field_path, concrete_path, headers, json_body)
            candidates: list[tuple[str, str, str, dict[str, str], Any]] = []
            base_headers = {"Accept": "application/json", **baseline_extra_headers}
            json_headers = {
                "Accept": "application/json",
                "Content-Type": "application/json",
                **baseline_extra_headers,
            }

            # 1. Request body mutations (for endpoints declaring JSON requestBody)
            if req_schema is not None:
                req_type = _primary_type(req_schema)
                if req_type == "object" and isinstance(req_schema.get("properties"), dict):
                    base_payload = _build_sample_value(loaded_spec, req_schema)
                    if not isinstance(base_payload, dict):
                        base_payload = {}
                    properties: dict[str, Any] = req_schema["properties"]
                    required_fields = (
                        sorted(str(f) for f in req_schema.get("required", []))
                        if isinstance(req_schema.get("required"), list)
                        else []
                    )

                    # 1a. Missing each required field (one omitted at a time)
                    for req_field in required_fields:
                        if req_field in base_payload:
                            mutated = copy.deepcopy(base_payload)
                            mutated.pop(req_field, None)
                            candidates.append(
                                ("missing_required", req_field, valid_path, json_headers, mutated)
                            )

                    # 1b. Per-property mutations (sorted field order for determinism)
                    for prop_name in sorted(properties.keys()):
                        prop_schema, _ = _normalize_schema(loaded_spec, properties[prop_name])
                        prop_type = _primary_type(prop_schema)

                        # null value
                        mutated_null = copy.deepcopy(base_payload)
                        mutated_null[prop_name] = None
                        candidates.append(
                            ("null_value", prop_name, valid_path, json_headers, mutated_null)
                        )

                        # wrong type
                        mutated_wrong = copy.deepcopy(base_payload)
                        mutated_wrong[prop_name] = _wrong_type_value(prop_type)
                        candidates.append(
                            ("wrong_type", prop_name, valid_path, json_headers, mutated_wrong)
                        )

                        # numeric boundaries
                        if prop_type in {"integer", "number"}:
                            for mut_name, num_val in (
                                ("negative_number", -1),
                                ("zero_number", 0),
                                ("extreme_number", 10**12),
                            ):
                                mutated_num = copy.deepcopy(base_payload)
                                mutated_num[prop_name] = num_val
                                candidates.append(
                                    (mut_name, prop_name, valid_path, json_headers, mutated_num)
                                )

                        # string boundaries & benign canary probes
                        if prop_type == "string":
                            for mut_name, str_val in (
                                ("empty_string", ""),
                                ("long_string", "A" * _LONG_STRING_LEN),
                                ("sqli_canary", _SQLI_CANARY),
                                ("xss_canary", _XSS_CANARY),
                            ):
                                mutated_str = copy.deepcopy(base_payload)
                                mutated_str[prop_name] = str_val
                                candidates.append(
                                    (mut_name, prop_name, valid_path, json_headers, mutated_str)
                                )

                        # invalid enum value
                        enum_vals = prop_schema.get("enum")
                        if isinstance(enum_vals, list) and enum_vals:
                            invalid_enum = "__invalid_enum__"
                            if invalid_enum in enum_vals:
                                invalid_enum = "__invalid_enum_value__"
                            mutated_enum = copy.deepcopy(base_payload)
                            mutated_enum[prop_name] = invalid_enum
                            candidates.append(
                                ("invalid_enum", prop_name, valid_path, json_headers, mutated_enum)
                            )

                    # 1c. Empty {} body and wrong root types ([] / "invalid")
                    candidates.append(("empty_body", "$", valid_path, json_headers, {}))
                    candidates.append(("wrong_root_type", "$", valid_path, json_headers, []))
                    candidates.append(("wrong_root_type", "$", valid_path, json_headers, "invalid"))
                else:
                    # Non-object root requestBody schema
                    candidates.append(("empty_body", "$", valid_path, json_headers, {}))
                    candidates.append(("null_value", "$", valid_path, json_headers, None))
                    candidates.append(("wrong_root_type", "$", valid_path, json_headers, "invalid"))

            # 2. Path parameter boundary/negative mutations
            baseline_body = (
                _build_sample_value(loaded_spec, req_schema) if req_schema is not None else None
            )
            param_headers = json_headers if req_schema is not None else base_headers
            if placeholders:
                if not candidates:
                    # Include a valid sample substitution for path-only endpoints
                    candidates.append(
                        ("baseline", "", valid_path, param_headers, copy.deepcopy(baseline_body))
                    )
                for param_name in placeholders:
                    for mut_name, bad_val in (
                        ("path_param_negative", "-1"),
                        ("path_param_zero", "0"),
                        ("path_param_invalid", "invalid-id"),
                        ("path_param_extreme", "999999999999"),
                    ):
                        mutated_params = dict(valid_param_values)
                        mutated_params[param_name] = bad_val
                        mutated_path = _attach_query_params(
                            _join_server_prefix(
                                server_prefix, _substitute_path(template, mutated_params)
                            ),
                            baseline_query,
                        )
                        candidates.append(
                            (
                                mut_name,
                                f"path.{param_name}",
                                mutated_path,
                                param_headers,
                                copy.deepcopy(baseline_body),
                            )
                        )

            # 3. Query parameter boundary/negative mutations
            if query_params:
                for q_name in sorted(query_params.keys()):
                    q_req, q_schema = query_params[q_name]
                    q_type = _primary_type(q_schema) if q_schema else "string"
                    if q_req:
                        omitted_q = {k: v for k, v in baseline_query.items() if k != q_name}
                        candidates.append(
                            (
                                "query_param_missing",
                                f"query.{q_name}",
                                _attach_query_params(valid_base_path, omitted_q),
                                param_headers,
                                copy.deepcopy(baseline_body),
                            )
                        )
                    q_mutations: list[tuple[str, str]] = [("query_param_empty", "")]
                    if q_type in {"integer", "number"}:
                        q_mutations.extend(
                            [
                                ("query_param_negative", "-1"),
                                ("query_param_zero", "0"),
                                ("query_param_wrong_type", "not-a-number"),
                                ("query_param_extreme", "999999999999"),
                            ]
                        )
                    elif q_type == "boolean":
                        q_mutations.append(("query_param_wrong_type", "not-a-bool"))
                    else:
                        q_mutations.extend(
                            [
                                ("query_param_long", "A" * 2048),
                                ("query_param_sqli_canary", _SQLI_CANARY),
                                ("query_param_xss_canary", _XSS_CANARY),
                            ]
                        )
                    q_enum = q_schema.get("enum")
                    if isinstance(q_enum, list) and q_enum:
                        invalid_q_enum = (
                            "__invalid_enum_value__"
                            if "__invalid_enum__" in q_enum
                            else "__invalid_enum__"
                        )
                        q_mutations.append(("query_param_invalid_enum", invalid_q_enum))

                    for mut_name, bad_val in q_mutations:
                        mutated_q = dict(baseline_query)
                        mutated_q[q_name] = bad_val
                        candidates.append(
                            (
                                mut_name,
                                f"query.{q_name}",
                                _attach_query_params(valid_base_path, mutated_q),
                                param_headers,
                                copy.deepcopy(baseline_body),
                            )
                        )

            # 4. Header parameter boundary/negative mutations
            if header_params:
                for h_name in sorted(header_params.keys()):
                    h_req, h_schema = header_params[h_name]
                    h_type = _primary_type(h_schema) if h_schema else "string"
                    if h_req:
                        omitted_h = {
                            k: v for k, v in param_headers.items() if k.lower() != h_name.lower()
                        }
                        candidates.append(
                            (
                                "header_param_missing",
                                f"header.{h_name}",
                                valid_path,
                                omitted_h,
                                copy.deepcopy(baseline_body),
                            )
                        )
                    h_mutations: list[tuple[str, str]] = [("header_param_empty", "")]
                    if h_type in {"integer", "number"}:
                        h_mutations.extend(
                            [
                                ("header_param_negative", "-1"),
                                ("header_param_wrong_type", "not-a-number"),
                                ("header_param_extreme", "999999999999"),
                            ]
                        )
                    elif h_type == "boolean":
                        h_mutations.append(("header_param_wrong_type", "not-a-bool"))
                    else:
                        h_mutations.extend(
                            [
                                ("header_param_long", "A" * 2048),
                                ("header_param_sqli_canary", _SQLI_CANARY),
                                ("header_param_xss_canary", _XSS_CANARY),
                            ]
                        )
                    h_enum = h_schema.get("enum")
                    if isinstance(h_enum, list) and h_enum:
                        invalid_h_enum = (
                            "__invalid_enum_value__"
                            if "__invalid_enum__" in h_enum
                            else "__invalid_enum__"
                        )
                        h_mutations.append(("header_param_invalid_enum", invalid_h_enum))

                    for mut_name, bad_val in h_mutations:
                        mutated_h = {
                            k: v for k, v in param_headers.items() if k.lower() != h_name.lower()
                        }
                        mutated_h[h_name] = bad_val
                        candidates.append(
                            (
                                mut_name,
                                f"header.{h_name}",
                                valid_path,
                                mutated_h,
                                copy.deepcopy(baseline_body),
                            )
                        )

            # 5. Endpoints without requestBody or parameters still get a baseline probe
            if not candidates:
                candidates.append(("baseline", "", valid_path, base_headers, None))

            selected = _select_endpoint_candidates(candidates, max_cases_per_endpoint, rng)
            for mutation, field_path, concrete_path, headers, json_body in selected:
                case_counter += 1
                cases.append(
                    FuzzCase(
                        case_id=f"fuzz-{case_counter:04d}",
                        method=method,
                        path=concrete_path,
                        mutation=mutation,
                        field_path=field_path,
                        headers=dict(headers),
                        json_body=json_body,
                    )
                )

    return cases


def _response_body_to_text(body: Any) -> str:
    if body is None:
        return ""
    if isinstance(body, str):
        return body[:_MAX_SCAN_CHARS]
    if isinstance(body, bytes):
        return body.decode("utf-8", errors="replace")[:_MAX_SCAN_CHARS]
    if isinstance(body, (dict, list)):
        try:
            return json.dumps(body, default=str)[:_MAX_SCAN_CHARS]
        except Exception:  # noqa: BLE001
            return str(body)[:_MAX_SCAN_CHARS]
    return str(body)[:_MAX_SCAN_CHARS]


def _redact_secrets_in_text(text: str) -> str:
    """Replace any matched secret token/key with `[REDACTED]`."""
    out = text
    for _, pattern in _SECRET_PATTERNS:
        out = pattern.sub("[REDACTED]", out)
    return out


def _detect_secrets(text: str) -> list[str]:
    """Return deduplicated list of secret types matched in *text* (never raw values)."""
    found: list[str] = []
    seen: set[str] = set()
    for label, pattern in _SECRET_PATTERNS:
        if label in seen:
            continue
        if pattern.search(text) is not None:
            seen.add(label)
            found.append(label)
    return found


def _detect_stack_trace(text: str) -> tuple[str, str] | None:
    """Return `(kind, redacted_excerpt)` if *text* contains an unhandled stack trace."""
    for label, pattern in _STACK_TRACE_PATTERNS:
        match = pattern.search(text)
        if match is not None:
            start = max(0, match.start() - 40)
            end = min(len(text), match.end() + 260)
            snippet = _redact_secrets_in_text(text[start:end].strip())
            if len(snippet) > _MAX_EXCERPT_CHARS:
                snippet = f"{snippet[:_MAX_EXCERPT_CHARS]}..."
            return label, snippet
    return None


def _is_sensitive_key(key: str) -> bool:
    lower = key.lower()
    return any(tok in lower for tok in _SENSITIVE_KEY_TOKENS)


def _redact_and_truncate_payload(value: Any, *, depth: int = 0) -> Any:
    """Redact sensitive fields and truncate oversized strings for safe evidence storage."""
    if depth > 8:
        return "[TRUNCATED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        redacted = _redact_secrets_in_text(value)
        if len(redacted) > _MAX_PAYLOAD_STRING_CHARS:
            return f"{redacted[:160]}... (len={len(value)})"
        return redacted
    if isinstance(value, list):
        items = [_redact_and_truncate_payload(item, depth=depth + 1) for item in value[:20]]
        if len(value) > 20:
            items.append(f"... ({len(value)} items)")
        return items
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                result[key_str] = "[REDACTED]"
            else:
                result[key_str] = _redact_and_truncate_payload(v, depth=depth + 1)
        return result
    return _redact_and_truncate_payload(str(value), depth=depth + 1)


def _make_safe_excerpt(text: str) -> str:
    redacted = _redact_secrets_in_text(text.strip())
    if len(redacted) > _MAX_EXCERPT_CHARS:
        return f"{redacted[:_MAX_EXCERPT_CHARS]}..."
    return redacted


def run_openapi_fuzz(
    request_fn: Callable[[str, str, dict[str, str], Any], NetworkRecord],
    spec: dict[str, Any] | str | Path,
    *,
    seed: int = 42,
    max_cases_per_endpoint: int = 12,
    include_methods: Sequence[str] = ("GET", "POST", "PUT", "PATCH", "DELETE"),
    fail_on_5xx: bool = True,
    fail_on_secret_leak: bool = True,
) -> FuzzReport:
    """Execute deterministic OpenAPI fuzz cases via an injected `request_fn` callback.

    Detects HTTP 5xx server errors, unhandled stack traces, and leaked secrets
    (with all raw secrets redacted to `[REDACTED]` before storage).
    """
    started = time.perf_counter()
    loaded_spec = load_openapi_spec(spec)
    cases = generate_fuzz_cases(
        loaded_spec,
        seed=seed,
        max_cases_per_endpoint=max_cases_per_endpoint,
        include_methods=include_methods,
    )

    endpoints_tested: list[str] = []
    seen_endpoints: set[str] = set()
    findings: list[FuzzFinding] = []
    security_findings: list[SecurityFinding] = []
    server_errors = 0
    request_errors = 0
    stack_trace_leaks = 0
    secret_leaks = 0

    for case in cases:
        endpoint_key = f"{case.method.upper()} {case.path}"
        if endpoint_key not in seen_endpoints:
            seen_endpoints.add(endpoint_key)
            endpoints_tested.append(endpoint_key)

        safe_payload = _redact_and_truncate_payload(case.json_body)
        try:
            record = request_fn(case.method, case.path, dict(case.headers), case.json_body)
        except Exception as exc:  # noqa: BLE001
            request_errors += 1
            safe_err = _make_safe_excerpt(f"{type(exc).__name__}: {exc}")
            msg = (
                f"Request error ({type(exc).__name__}) on {case.method} {case.path} "
                f"(mutation={case.mutation}, field={case.field_path or '$'}): {safe_err}"
            )
            findings.append(
                FuzzFinding(
                    case_id=case.case_id,
                    method=case.method,
                    path=case.path,
                    mutation=case.mutation,
                    field_path=case.field_path,
                    status=None,
                    kind="request_error",
                    severity=SecuritySeverity.HIGH,
                    message=msg,
                    redacted_payload=safe_payload,
                    response_excerpt=safe_err,
                )
            )
            continue

        response_text = _response_body_to_text(record.response_body)
        safe_excerpt = _make_safe_excerpt(response_text)

        # 1. HTTP 5xx detection
        if record.status is not None and record.status >= 500:
            server_errors += 1
            msg = (
                f"HTTP {record.status} server error on {case.method} {case.path} "
                f"(mutation={case.mutation}, field={case.field_path or '$'})."
            )
            findings.append(
                FuzzFinding(
                    case_id=case.case_id,
                    method=case.method,
                    path=case.path,
                    mutation=case.mutation,
                    field_path=case.field_path,
                    status=record.status,
                    kind="server_error",
                    severity=SecuritySeverity.HIGH,
                    message=msg,
                    redacted_payload=safe_payload,
                    response_excerpt=safe_excerpt,
                )
            )
            security_findings.append(
                SecurityFinding(
                    rule_id="openapi-fuzz-5xx",
                    category="resilience",
                    severity=SecuritySeverity.HIGH,
                    location=endpoint_key,
                    message=msg,
                    redacted_evidence=safe_excerpt,
                )
            )

        # 2. Unhandled stack trace detection
        trace_hit = _detect_stack_trace(response_text)
        if trace_hit is not None:
            trace_kind, trace_excerpt = trace_hit
            stack_trace_leaks += 1
            msg = (
                f"Unhandled stack trace ({trace_kind}) leaked on {case.method} {case.path} "
                f"(mutation={case.mutation}, field={case.field_path or '$'})."
            )
            findings.append(
                FuzzFinding(
                    case_id=case.case_id,
                    method=case.method,
                    path=case.path,
                    mutation=case.mutation,
                    field_path=case.field_path,
                    status=record.status,
                    kind="stack_trace",
                    severity=SecuritySeverity.HIGH,
                    message=msg,
                    redacted_payload=safe_payload,
                    response_excerpt=trace_excerpt,
                )
            )
            security_findings.append(
                SecurityFinding(
                    rule_id="openapi-fuzz-stack-trace",
                    category="information-disclosure",
                    severity=SecuritySeverity.HIGH,
                    location=endpoint_key,
                    message=msg,
                    redacted_evidence=trace_excerpt,
                )
            )

        # 3. Secret leak detection (always detected & redacted; fail_on_secret_leak only gates pass/fail)
        if response_text:
            for secret_label in _detect_secrets(response_text):
                secret_leaks += 1
                msg = (
                    f"Potential {secret_label} secret leaked in response for "
                    f"{case.method} {case.path} (mutation={case.mutation})."
                )
                findings.append(
                    FuzzFinding(
                        case_id=case.case_id,
                        method=case.method,
                        path=case.path,
                        mutation=case.mutation,
                        field_path=case.field_path,
                        status=record.status,
                        kind="secret_leak",
                        severity=SecuritySeverity.CRITICAL,
                        message=msg,
                        redacted_payload=safe_payload,
                        response_excerpt=safe_excerpt,
                    )
                )
                security_findings.append(
                    SecurityFinding(
                        rule_id="openapi-fuzz-secret-leak",
                        category="secret-leak",
                        severity=SecuritySeverity.CRITICAL,
                        location=endpoint_key,
                        message=msg,
                        redacted_evidence=f"{secret_label}: [REDACTED]",
                    )
                )

    failed = (
        (fail_on_5xx and (server_errors > 0 or request_errors > 0))
        or stack_trace_leaks > 0
        or (fail_on_secret_leak and secret_leaks > 0)
    )
    duration_ms = round((time.perf_counter() - started) * 1000.0, 2)

    return FuzzReport(
        seed=seed,
        total_cases=len(cases),
        endpoints_tested=endpoints_tested,
        server_errors=server_errors,
        stack_trace_leaks=stack_trace_leaks,
        secret_leaks=secret_leaks,
        passed=not failed,
        findings=findings,
        security_findings=security_findings,
        duration_ms=duration_ms,
    )
