"""JSON Schema validation helpers for OpenAPI 3.0 and 3.1 contracts."""

from __future__ import annotations

import ipaddress
import math
import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, TypeGuard
from urllib.parse import urlsplit

from reinwright.contracts.openapi_loader import _RefResolver, _unresolved_ref_violation
from reinwright.types import ContractViolation

_MAX_VALIDATION_DEPTH = 128

_EMAIL_FORMAT_RE = re.compile(r"^[^@\s]+@[^@\s@]+\.[^@\s@]+$")
_UUID_FORMAT_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_DATETIME_FORMAT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$"
)
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_HIERARCHICAL_NET_SCHEMES = frozenset({"http", "https", "ftp", "ws", "wss"})


@dataclass(frozen=True, slots=True)
class _SchemaContext:
    """Contextual state threaded across recursive schema keyword validators."""

    resolver: _RefResolver
    endpoint: str
    method: str
    json_path: str
    seen_refs: frozenset[str]
    doc: Any
    doc_dir: Path | None
    depth: int


def _is_int_like(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number_like(value: Any) -> TypeGuard[int | float]:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    if isinstance(value, float):
        return not (math.isnan(value) or math.isinf(value))
    return False


def _json_equal(a: Any, b: Any) -> bool:
    """Strict JSON-aware equality (distinguishes True/False from 1/0)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a is b
    if _is_number_like(a) and _is_number_like(b):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    return bool(a == b)


def _matches_json_type(value: Any, expected_type: str) -> bool:
    if expected_type == "null":
        return value is None
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return _is_int_like(value)
    if expected_type == "number":
        return _is_number_like(value)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return True


def _validate_string_format(value: str, fmt: str) -> bool:
    """Validate common JSON Schema string formats (`email`, `uuid`, `date-time`, `uri`, `ipv4`)."""
    norm = fmt.strip().lower()
    if norm == "email":
        if len(value) > 254 or _EMAIL_FORMAT_RE.match(value) is None:
            return False
        local, domain = value.rsplit("@", 1)
        if not (1 <= len(local) <= 64):
            return False
        return not (domain.startswith(".") or domain.endswith(".") or ".." in domain)
    if norm == "uuid":
        if _UUID_FORMAT_RE.match(value) is None:
            return False
        try:
            uuid.UUID(value)
        except ValueError:
            return False
        return True
    if norm == "date-time":
        if _DATETIME_FORMAT_RE.match(value) is None:
            return False
        normalized = value.replace("z", "+00:00").replace("Z", "+00:00")
        try:
            datetime.fromisoformat(normalized)
        except ValueError:
            return False
        return True
    if norm == "uri":
        if not value or any(ch.isspace() or ord(ch) < 32 for ch in value):
            return False
        if _URI_SCHEME_RE.match(value) is None:
            return False
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        if not scheme:
            return False
        if scheme in _HIERARCHICAL_NET_SCHEMES:
            return bool(parsed.netloc and parsed.hostname)
        return bool(parsed.netloc or parsed.path)
    if norm == "ipv4":
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            return False
        return True
    return True


def _validate_composition(
    value: Any,
    resolved: dict[str, Any],
    ctx: _SchemaContext,
) -> list[ContractViolation]:
    """Validate JSON Schema composition keywords (`allOf`, `anyOf`, `oneOf`, `not`)."""
    violations: list[ContractViolation] = []

    if isinstance(resolved.get("allOf"), list):
        for subschema in resolved["allOf"]:
            violations.extend(
                validate_schema(
                    ctx.resolver,
                    value=value,
                    schema=subschema,
                    endpoint=ctx.endpoint,
                    method=ctx.method,
                    json_path=ctx.json_path,
                    seen_refs=ctx.seen_refs,
                    doc=ctx.doc,
                    doc_dir=ctx.doc_dir,
                    depth=ctx.depth + 1,
                )
            )

    if isinstance(resolved.get("anyOf"), list):
        any_matched = False
        unresolved_in_any: list[ContractViolation] = []
        for subschema in resolved["anyOf"]:
            sub_errors = validate_schema(
                ctx.resolver,
                value=value,
                schema=subschema,
                endpoint=ctx.endpoint,
                method=ctx.method,
                json_path=ctx.json_path,
                seen_refs=ctx.seen_refs,
                doc=ctx.doc,
                doc_dir=ctx.doc_dir,
                depth=ctx.depth + 1,
            )
            unresolved_in_any.extend(
                err for err in sub_errors if err.kind == "openapi_unresolved_ref"
            )
            if not sub_errors:
                any_matched = True
                break
        if not any_matched:
            violations.extend(unresolved_in_any)
            violations.append(
                ContractViolation(
                    kind="openapi_schema_violation",
                    endpoint=ctx.endpoint,
                    method=ctx.method,
                    path=ctx.json_path,
                    message=f"Value at {ctx.json_path} did not match any schema in anyOf.",
                    expected="anyOf match",
                    actual=value,
                )
            )

    if isinstance(resolved.get("oneOf"), list):
        match_count = 0
        unresolved_in_one: list[ContractViolation] = []
        for subschema in resolved["oneOf"]:
            sub_errors = validate_schema(
                ctx.resolver,
                value=value,
                schema=subschema,
                endpoint=ctx.endpoint,
                method=ctx.method,
                json_path=ctx.json_path,
                seen_refs=ctx.seen_refs,
                doc=ctx.doc,
                doc_dir=ctx.doc_dir,
                depth=ctx.depth + 1,
            )
            unresolved_in_one.extend(
                err for err in sub_errors if err.kind == "openapi_unresolved_ref"
            )
            if not sub_errors:
                match_count += 1
        if unresolved_in_one:
            violations.extend(unresolved_in_one)
        if match_count != 1:
            violations.append(
                ContractViolation(
                    kind="openapi_schema_violation",
                    endpoint=ctx.endpoint,
                    method=ctx.method,
                    path=ctx.json_path,
                    message=(
                        f"Value at {ctx.json_path} matched {match_count} schemas in oneOf "
                        "(expected exactly 1)."
                    ),
                    expected="exactly 1 oneOf match",
                    actual=match_count,
                )
            )

    if "not" in resolved:
        not_errors = validate_schema(
            ctx.resolver,
            value=value,
            schema=resolved["not"],
            endpoint=ctx.endpoint,
            method=ctx.method,
            json_path=ctx.json_path,
            seen_refs=ctx.seen_refs,
            doc=ctx.doc,
            doc_dir=ctx.doc_dir,
            depth=ctx.depth + 1,
        )
        unresolved_in_not = [err for err in not_errors if err.kind == "openapi_unresolved_ref"]
        if unresolved_in_not:
            violations.extend(unresolved_in_not)
        elif not not_errors:
            violations.append(
                ContractViolation(
                    kind="openapi_schema_violation",
                    endpoint=ctx.endpoint,
                    method=ctx.method,
                    path=ctx.json_path,
                    message=f"Value at {ctx.json_path} matched forbidden 'not' schema.",
                    expected="not matching schema",
                    actual=value,
                )
            )

    return violations


def _validate_type(
    value: Any,
    resolved: dict[str, Any],
    ctx: _SchemaContext,
    *,
    nullable: bool,
) -> ContractViolation | None:
    """Validate OpenAPI 3.0 string or OpenAPI 3.1 list `type` keyword."""
    schema_type = resolved.get("type")
    if schema_type is None:
        return None
    allowed_types: Sequence[str] = (
        [schema_type] if isinstance(schema_type, str) else list(schema_type)
    )
    if nullable and "null" not in allowed_types:
        allowed_types = [*allowed_types, "null"]
    if any(_matches_json_type(value, t) for t in allowed_types):
        return None
    return ContractViolation(
        kind="openapi_type_mismatch",
        endpoint=ctx.endpoint,
        method=ctx.method,
        path=ctx.json_path,
        message=(
            f"Type mismatch at {ctx.json_path}: expected {allowed_types}, "
            f"got {type(value).__name__} ({value!r})."
        ),
        expected=list(allowed_types),
        actual=type(value).__name__,
    )


def _validate_enum_and_const(
    value: Any,
    resolved: dict[str, Any],
    ctx: _SchemaContext,
) -> list[ContractViolation]:
    """Validate `enum` and `const` constraints."""
    violations: list[ContractViolation] = []
    if (
        "enum" in resolved
        and isinstance(resolved["enum"], list)
        and not any(_json_equal(value, allowed) for allowed in resolved["enum"])
    ):
        violations.append(
            ContractViolation(
                kind="openapi_enum_mismatch",
                endpoint=ctx.endpoint,
                method=ctx.method,
                path=ctx.json_path,
                message=(
                    f"Value at {ctx.json_path} ({value!r}) is not in enum {resolved['enum']!r}."
                ),
                expected=resolved["enum"],
                actual=value,
            )
        )

    if "const" in resolved and not _json_equal(value, resolved["const"]):
        violations.append(
            ContractViolation(
                kind="openapi_const_mismatch",
                endpoint=ctx.endpoint,
                method=ctx.method,
                path=ctx.json_path,
                message=(
                    f"Value at {ctx.json_path} ({value!r}) does not equal const {resolved['const']!r}."
                ),
                expected=resolved["const"],
                actual=value,
            )
        )
    return violations


def _validate_string_constraints(
    value: str,
    resolved: dict[str, Any],
    ctx: _SchemaContext,
) -> list[ContractViolation]:
    """Validate string keywords (`minLength`, `maxLength`, `pattern`, `format`)."""
    violations: list[ContractViolation] = []
    min_len = resolved.get("minLength")
    if isinstance(min_len, int) and len(value) < min_len:
        violations.append(
            ContractViolation(
                kind="openapi_min_length",
                endpoint=ctx.endpoint,
                method=ctx.method,
                path=ctx.json_path,
                message=(
                    f"String at {ctx.json_path} has length {len(value)} < minLength {min_len}."
                ),
                expected=f">= {min_len}",
                actual=len(value),
            )
        )
    max_len = resolved.get("maxLength")
    if isinstance(max_len, int) and len(value) > max_len:
        violations.append(
            ContractViolation(
                kind="openapi_max_length",
                endpoint=ctx.endpoint,
                method=ctx.method,
                path=ctx.json_path,
                message=(
                    f"String at {ctx.json_path} has length {len(value)} > maxLength {max_len}."
                ),
                expected=f"<= {max_len}",
                actual=len(value),
            )
        )
    pattern = resolved.get("pattern")
    if isinstance(pattern, str):
        try:
            matched_pattern = re.search(pattern, value) is not None
        except re.error as exc:
            violations.append(
                ContractViolation(
                    kind="openapi_invalid_pattern",
                    endpoint=ctx.endpoint,
                    method=ctx.method,
                    path=ctx.json_path,
                    message=(
                        f"Invalid OpenAPI regex pattern {pattern!r} at {ctx.json_path}: {exc}"
                    ),
                    expected=pattern,
                    actual=value,
                )
            )
            matched_pattern = True
        if not matched_pattern:
            violations.append(
                ContractViolation(
                    kind="openapi_pattern_mismatch",
                    endpoint=ctx.endpoint,
                    method=ctx.method,
                    path=ctx.json_path,
                    message=f"String at {ctx.json_path} ({value!r}) does not match pattern {pattern!r}.",
                    expected=pattern,
                    actual=value,
                )
            )
    fmt = resolved.get("format")
    if isinstance(fmt, str) and fmt.strip() and not _validate_string_format(value, fmt):
        violations.append(
            ContractViolation(
                kind="openapi_format_mismatch",
                endpoint=ctx.endpoint,
                method=ctx.method,
                path=ctx.json_path,
                message=(f"String at {ctx.json_path} ({value!r}) does not match format {fmt!r}."),
                expected=fmt,
                actual=value,
            )
        )
    return violations


def _validate_numeric_constraints(
    value: int | float,
    resolved: dict[str, Any],
    ctx: _SchemaContext,
) -> list[ContractViolation]:
    """Validate numeric bounds (`minimum`, `exclusiveMinimum`, `maximum`, `exclusiveMaximum`)."""
    violations: list[ContractViolation] = []

    minimum = resolved.get("minimum")
    exclusive_min = resolved.get("exclusiveMinimum")
    if _is_number_like(minimum):
        if exclusive_min is True and value <= minimum:
            violations.append(
                ContractViolation(
                    kind="openapi_minimum",
                    endpoint=ctx.endpoint,
                    method=ctx.method,
                    path=ctx.json_path,
                    message=f"Value at {ctx.json_path} ({value}) must be > {minimum}.",
                    expected=f"> {minimum}",
                    actual=value,
                )
            )
        elif exclusive_min is not True and value < minimum:
            violations.append(
                ContractViolation(
                    kind="openapi_minimum",
                    endpoint=ctx.endpoint,
                    method=ctx.method,
                    path=ctx.json_path,
                    message=f"Value at {ctx.json_path} ({value}) < minimum {minimum}.",
                    expected=f">= {minimum}",
                    actual=value,
                )
            )
    if _is_number_like(exclusive_min) and value <= exclusive_min:
        violations.append(
            ContractViolation(
                kind="openapi_minimum",
                endpoint=ctx.endpoint,
                method=ctx.method,
                path=ctx.json_path,
                message=f"Value at {ctx.json_path} ({value}) <= exclusiveMinimum {exclusive_min}.",
                expected=f"> {exclusive_min}",
                actual=value,
            )
        )

    maximum = resolved.get("maximum")
    exclusive_max = resolved.get("exclusiveMaximum")
    if _is_number_like(maximum):
        if exclusive_max is True and value >= maximum:
            violations.append(
                ContractViolation(
                    kind="openapi_maximum",
                    endpoint=ctx.endpoint,
                    method=ctx.method,
                    path=ctx.json_path,
                    message=f"Value at {ctx.json_path} ({value}) must be < {maximum}.",
                    expected=f"< {maximum}",
                    actual=value,
                )
            )
        elif exclusive_max is not True and value > maximum:
            violations.append(
                ContractViolation(
                    kind="openapi_maximum",
                    endpoint=ctx.endpoint,
                    method=ctx.method,
                    path=ctx.json_path,
                    message=f"Value at {ctx.json_path} ({value}) > maximum {maximum}.",
                    expected=f"<= {maximum}",
                    actual=value,
                )
            )
    if _is_number_like(exclusive_max) and value >= exclusive_max:
        violations.append(
            ContractViolation(
                kind="openapi_maximum",
                endpoint=ctx.endpoint,
                method=ctx.method,
                path=ctx.json_path,
                message=f"Value at {ctx.json_path} ({value}) >= exclusiveMaximum {exclusive_max}.",
                expected=f"< {exclusive_max}",
                actual=value,
            )
        )
    return violations


def _validate_array_constraints(
    value: list[Any],
    resolved: dict[str, Any],
    ctx: _SchemaContext,
) -> list[ContractViolation]:
    """Validate array keywords (`minItems`, `maxItems`, `items`)."""
    violations: list[ContractViolation] = []
    min_items = resolved.get("minItems")
    if isinstance(min_items, int) and len(value) < min_items:
        violations.append(
            ContractViolation(
                kind="openapi_min_items",
                endpoint=ctx.endpoint,
                method=ctx.method,
                path=ctx.json_path,
                message=f"Array at {ctx.json_path} has {len(value)} items < minItems {min_items}.",
                expected=f">= {min_items}",
                actual=len(value),
            )
        )
    max_items = resolved.get("maxItems")
    if isinstance(max_items, int) and len(value) > max_items:
        violations.append(
            ContractViolation(
                kind="openapi_max_items",
                endpoint=ctx.endpoint,
                method=ctx.method,
                path=ctx.json_path,
                message=f"Array at {ctx.json_path} has {len(value)} items > maxItems {max_items}.",
                expected=f"<= {max_items}",
                actual=len(value),
            )
        )
    items_schema = resolved.get("items")
    if items_schema is not None:
        for idx, item in enumerate(value):
            # Value descent into array element: reset seen_refs for the child value node.
            violations.extend(
                validate_schema(
                    ctx.resolver,
                    value=item,
                    schema=items_schema,
                    endpoint=ctx.endpoint,
                    method=ctx.method,
                    json_path=f"{ctx.json_path}[{idx}]",
                    seen_refs=frozenset(),
                    doc=ctx.doc,
                    doc_dir=ctx.doc_dir,
                    depth=ctx.depth + 1,
                )
            )
    return violations


def _validate_object_constraints(
    value: dict[str, Any],
    resolved: dict[str, Any],
    ctx: _SchemaContext,
) -> list[ContractViolation]:
    """Validate object keywords (`required`, `properties`, `additionalProperties`)."""
    violations: list[ContractViolation] = []
    required_keys = resolved.get("required")
    if isinstance(required_keys, list):
        for req_key in required_keys:
            if isinstance(req_key, str) and req_key not in value:
                violations.append(
                    ContractViolation(
                        kind="openapi_missing_required",
                        endpoint=ctx.endpoint,
                        method=ctx.method,
                        path=f"{ctx.json_path}.{req_key}",
                        message=f"Missing required property {req_key!r} at {ctx.json_path}.",
                        expected=req_key,
                        actual=sorted(value.keys()),
                    )
                )

    properties = resolved.get("properties")
    prop_dict = properties if isinstance(properties, dict) else {}
    for prop_name, prop_schema in prop_dict.items():
        if prop_name in value:
            # Value descent into property value: reset seen_refs for the child value node.
            violations.extend(
                validate_schema(
                    ctx.resolver,
                    value=value[prop_name],
                    schema=prop_schema,
                    endpoint=ctx.endpoint,
                    method=ctx.method,
                    json_path=f"{ctx.json_path}.{prop_name}",
                    seen_refs=frozenset(),
                    doc=ctx.doc,
                    doc_dir=ctx.doc_dir,
                    depth=ctx.depth + 1,
                )
            )

    additional = resolved.get("additionalProperties")
    if additional is not None:
        extra_keys = [k for k in value if k not in prop_dict]
        if additional is False:
            for extra_key in extra_keys:
                violations.append(
                    ContractViolation(
                        kind="openapi_additional_property",
                        endpoint=ctx.endpoint,
                        method=ctx.method,
                        path=f"{ctx.json_path}.{extra_key}",
                        message=(
                            f"Additional property {extra_key!r} is not allowed at {ctx.json_path}."
                        ),
                        expected="no additional properties",
                        actual=extra_key,
                    )
                )
        elif isinstance(additional, dict):
            for extra_key in extra_keys:
                # Value descent into additional property value: reset seen_refs.
                violations.extend(
                    validate_schema(
                        ctx.resolver,
                        value=value[extra_key],
                        schema=additional,
                        endpoint=ctx.endpoint,
                        method=ctx.method,
                        json_path=f"{ctx.json_path}.{extra_key}",
                        seen_refs=frozenset(),
                        doc=ctx.doc,
                        doc_dir=ctx.doc_dir,
                        depth=ctx.depth + 1,
                    )
                )
    return violations


def validate_schema(
    resolver: _RefResolver,
    *,
    value: Any,
    schema: Any,
    endpoint: str,
    method: str,
    json_path: str,
    seen_refs: frozenset[str],
    doc: Any = None,
    doc_dir: Path | None = None,
    depth: int = 0,
) -> list[ContractViolation]:
    """Recursively validate *value* against an OpenAPI 3.0/3.1 JSON Schema."""
    if depth > _MAX_VALIDATION_DEPTH:
        return [
            ContractViolation(
                kind="openapi_max_depth_exceeded",
                endpoint=endpoint,
                method=method,
                path=json_path,
                message=(
                    f"Maximum OpenAPI validation recursion depth ({_MAX_VALIDATION_DEPTH}) "
                    f"exceeded at {json_path}."
                ),
                expected=f"depth <= {_MAX_VALIDATION_DEPTH}",
                actual=depth,
            )
        ]

    if isinstance(schema, bool):
        if schema:
            return []
        return [
            ContractViolation(
                kind="openapi_schema_violation",
                endpoint=endpoint,
                method=method,
                path=json_path,
                message=f"Value at {json_path} disallowed by boolean false schema.",
                expected="nothing",
                actual=value,
            )
        ]

    if not isinstance(schema, dict):
        return []

    res = resolver.resolve_ref(schema, seen_refs, doc=doc, doc_dir=doc_dir)
    if res.error is not None:
        return [
            _unresolved_ref_violation(
                endpoint=endpoint,
                method=method,
                json_path=json_path,
                res=res,
            )
        ]
    resolved = res.node
    if res.cycle_detected or not isinstance(resolved, dict):
        return []

    ctx = _SchemaContext(
        resolver=resolver,
        endpoint=endpoint,
        method=method,
        json_path=json_path,
        seen_refs=res.seen_refs,
        doc=res.doc,
        doc_dir=res.doc_dir,
        depth=depth,
    )

    violations = _validate_composition(value, resolved, ctx)

    # OpenAPI 3.0 nullable handling
    nullable = resolved.get("nullable") is True
    if value is None and nullable:
        # Still validate enum/const if explicitly specified without null, unless allowed.
        if "const" in resolved and resolved["const"] is not None:
            violations.append(
                ContractViolation(
                    kind="openapi_const_mismatch",
                    endpoint=endpoint,
                    method=method,
                    path=json_path,
                    message=f"Value at {json_path} expected const {resolved['const']!r}, got None.",
                    expected=resolved["const"],
                    actual=None,
                )
            )
        return violations

    type_violation = _validate_type(value, resolved, ctx, nullable=nullable)
    if type_violation is not None:
        violations.append(type_violation)
        return violations

    violations.extend(_validate_enum_and_const(value, resolved, ctx))

    if isinstance(value, str):
        violations.extend(_validate_string_constraints(value, resolved, ctx))
    if _is_number_like(value):
        violations.extend(_validate_numeric_constraints(value, resolved, ctx))
    if isinstance(value, list):
        violations.extend(_validate_array_constraints(value, resolved, ctx))
    if isinstance(value, dict):
        violations.extend(_validate_object_constraints(value, resolved, ctx))

    return violations
