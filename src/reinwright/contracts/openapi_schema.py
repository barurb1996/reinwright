"""JSON Schema Draft 2020-12 / OpenAPI 3.0 & 3.1 validation backed by `jsonschema`."""

from __future__ import annotations

import base64
import contextvars
import ipaddress
import math
import re
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from pathlib import Path
from typing import Any, Literal, TypeGuard
from urllib.parse import urljoin, urlsplit

from reinwright.contracts.openapi_loader import (
    _EXTERNAL_SCHEME_PREFIXES,
    MissingOptionalDependencyError,
    _RefResolver,
)
from reinwright.types import ContractViolation

_MAX_VALIDATION_DEPTH = 128

_EMAIL_FORMAT_RE = re.compile(r"^[^@\s]+@[^@\s@]+\.[^@\s@]+$")
_UUID_FORMAT_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_DATE_FORMAT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_DATETIME_FORMAT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$"
)
_TIME_FORMAT_RE = re.compile(
    r"^(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})(?:\.\d+)?(?P<tz>[Zz]|[+-](?P<tzh>\d{2}):(?P<tzm>\d{2}))$"
)
_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_HIERARCHICAL_NET_SCHEMES = frozenset({"http", "https", "ftp", "ws", "wss"})

_SYNTHETIC_SPEC_PREFIX = "http://reinwright-local.invalid/__spec__/"

# Container keys whose direct children are user-defined names rather than schema keywords.
_SCHEMA_MAP_CONTAINER_KEYS = frozenset(
    {
        "properties",
        "patternProperties",
        "$defs",
        "definitions",
        "dependentSchemas",
        "schemas",
        "paths",
        "headers",
        "parameters",
        "responses",
        "content",
        "requestBodies",
        "callbacks",
        "links",
        "examples",
    }
)

_INT32_MIN = -(2**31)
_INT32_MAX = 2**31 - 1
_INT64_MIN = -(2**63)
_INT64_MAX = 2**63 - 1
_FLOAT32_MAX = 3.4028234663852886e38


@dataclass
class _ValidationRunState:
    """Thread-safe per-validation state tracked via `ContextVar`."""

    active_refs: set[tuple[int, str]] = field(default_factory=set)
    retrieve_errors: dict[str, str] = field(default_factory=dict)
    direction: Literal["request", "response"] | None = None


_VALIDATION_STATE: contextvars.ContextVar[_ValidationRunState | None] = contextvars.ContextVar(
    "reinwright_openapi_validation_state",
    default=None,
)

# Cache keyed by the Draft202012Validator class object so monkeypatching/reloading works safely.
_VALIDATOR_CLASS_CACHE: dict[type[Any], tuple[type[Any], Any]] = {}


def _import_jsonschema() -> tuple[Any, Any, Any, Any, Any]:
    """Lazily import `jsonschema` and `referencing`, raising clear install guidance if absent."""
    try:
        import jsonschema
        from jsonschema import Draft202012Validator, FormatChecker, ValidationError, validators
        from referencing import Registry, Resource
        from referencing.exceptions import Unresolvable
        from referencing.jsonschema import DRAFT202012
    except ImportError as exc:
        raise MissingOptionalDependencyError(
            "jsonschema is required for OpenAPI schema validation. "
            'Install it with: pip install "reinwright[openapi]" '
            "(or pip install reinwright[contracts])"
        ) from exc
    return (
        jsonschema,
        (Draft202012Validator, FormatChecker, ValidationError, validators),
        (Registry, Resource, DRAFT202012, Unresolvable),
        None,
        None,
    )


def _is_int_like(value: Any) -> TypeGuard[int]:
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


def _check_email(value: str) -> bool:
    if len(value) > 254 or _EMAIL_FORMAT_RE.match(value) is None:
        return False
    local, domain = value.rsplit("@", 1)
    if not (1 <= len(local) <= 64):
        return False
    return not (domain.startswith(".") or domain.endswith(".") or ".." in domain)


def _check_uuid(value: str) -> bool:
    if _UUID_FORMAT_RE.match(value) is None:
        return False
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


def _check_date(value: str) -> bool:
    if _DATE_FORMAT_RE.match(value) is None:
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _check_date_time(value: str) -> bool:
    if _DATETIME_FORMAT_RE.match(value) is None:
        return False
    normalized = value.replace("z", "+00:00").replace("Z", "+00:00")
    try:
        datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return True


def _check_time(value: str) -> bool:
    match = _TIME_FORMAT_RE.match(value)
    if match is None:
        return False
    hour = int(match.group("h"))
    minute = int(match.group("m"))
    second = int(match.group("s"))
    if not (0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 60):
        return False
    tzh = match.group("tzh")
    tzm = match.group("tzm")
    if tzh is None or tzm is None:
        return True
    return 0 <= int(tzh) <= 23 and 0 <= int(tzm) <= 59


def _check_uri(value: str) -> bool:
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


def _check_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def _check_ipv6(value: str) -> bool:
    try:
        addr = ipaddress.IPv6Address(value)
    except ValueError:
        return False
    return not getattr(addr, "scope_id", "")


def _check_hostname(value: str) -> bool:
    if not value:
        return False
    host = value[:-1] if value.endswith(".") else value
    if not host or len(host) > 253:
        return False
    return all(_HOSTNAME_LABEL_RE.match(label) is not None for label in host.split("."))


def _check_byte(value: str) -> bool:
    try:
        raw = value.encode("ascii")
        base64.b64decode(raw, validate=True)
    except (UnicodeEncodeError, ValueError):
        return False
    return True


def _check_regex(value: str) -> bool:
    try:
        re.compile(value)
    except re.error:
        return False
    return True


def _validate_string_format(value: str, fmt: str) -> bool:
    """Validate common OpenAPI / JSON Schema string formats."""
    norm = fmt.strip().lower()
    if norm in {"email", "idn-email"}:
        return _check_email(value)
    if norm == "uuid":
        return _check_uuid(value)
    if norm == "date":
        return _check_date(value)
    if norm == "date-time":
        return _check_date_time(value)
    if norm == "time":
        return _check_time(value)
    if norm == "uri":
        return _check_uri(value)
    if norm == "ipv4":
        return _check_ipv4(value)
    if norm == "ipv6":
        return _check_ipv6(value)
    if norm == "hostname":
        return _check_hostname(value)
    if norm == "byte":
        return _check_byte(value)
    if norm == "regex":
        return _check_regex(value)
    return True


def _build_format_checker(format_checker_cls: Any) -> Any:
    """Create a deterministic `FormatChecker` with stdlib-only OpenAPI/JSON Schema formats."""
    checker = format_checker_cls()

    def _str_checker(fn: Any) -> Any:
        def _wrapped(instance: object) -> bool:
            if not isinstance(instance, str):
                return True
            return bool(fn(instance))

        return _wrapped

    checker.checks("email")(_str_checker(_check_email))
    checker.checks("idn-email")(_str_checker(_check_email))
    checker.checks("uuid")(_str_checker(_check_uuid))
    checker.checks("date")(_str_checker(_check_date))
    checker.checks("date-time")(_str_checker(_check_date_time))
    checker.checks("time")(_str_checker(_check_time))
    checker.checks("uri")(_str_checker(_check_uri))
    checker.checks("ipv4")(_str_checker(_check_ipv4))
    checker.checks("ipv6")(_str_checker(_check_ipv6))
    checker.checks("hostname")(_str_checker(_check_hostname))
    checker.checks("byte")(_str_checker(_check_byte))
    checker.checks("regex")(_str_checker(_check_regex))

    @checker.checks("int32")
    def _check_int32(instance: object) -> bool:
        if not _is_int_like(instance):
            return True
        return _INT32_MIN <= instance <= _INT32_MAX

    @checker.checks("int64")
    def _check_int64(instance: object) -> bool:
        if not _is_int_like(instance):
            return True
        return _INT64_MIN <= instance <= _INT64_MAX

    @checker.checks("float")
    def _check_float(instance: object) -> bool:
        if not _is_number_like(instance):
            return True
        return abs(float(instance)) <= _FLOAT32_MAX

    @checker.checks("double")
    def _check_double(instance: object) -> bool:
        if isinstance(instance, bool) or not isinstance(instance, (int, float)):
            return True
        return _is_number_like(instance)

    return checker


def _normalize_openapi_schema(node: Any, *, _is_map_container: bool = False) -> Any:
    """Convert OpenAPI 3.0 constructs (`nullable`, boolean `exclusiveMinimum/Maximum`)
    to JSON Schema Draft 2020-12 without mutating caller objects.
    """
    if isinstance(node, list):
        return [_normalize_openapi_schema(item) for item in node]
    if not isinstance(node, dict):
        return node

    if _is_map_container:
        return {k: _normalize_openapi_schema(v) for k, v in node.items()}

    normalized: dict[str, Any] = {}
    for k, v in node.items():
        if k in _SCHEMA_MAP_CONTAINER_KEYS and isinstance(v, dict):
            normalized[k] = _normalize_openapi_schema(v, _is_map_container=True)
        else:
            normalized[k] = _normalize_openapi_schema(v)

    # Convert OpenAPI 3.0 boolean exclusiveMinimum / exclusiveMaximum to Draft 2020-12 numeric form.
    excl_min = normalized.get("exclusiveMinimum")
    if isinstance(excl_min, bool):
        if excl_min and _is_number_like(normalized.get("minimum")):
            normalized["exclusiveMinimum"] = normalized.pop("minimum")
        else:
            normalized.pop("exclusiveMinimum", None)

    excl_max = normalized.get("exclusiveMaximum")
    if isinstance(excl_max, bool):
        if excl_max and _is_number_like(normalized.get("maximum")):
            normalized["exclusiveMaximum"] = normalized.pop("maximum")
        else:
            normalized.pop("exclusiveMaximum", None)

    # Convert OpenAPI 3.0 `nullable: true` cleanly for Draft 2020-12.
    if normalized.get("nullable") is True:
        normalized.pop("nullable", None)
        if "const" in normalized and normalized["const"] is not None:
            # Preserve explicit non-null `const` rejection for None values.
            return normalized

        has_complex = any(
            kw in normalized for kw in ("$ref", "allOf", "anyOf", "oneOf", "not", "if")
        )
        if has_complex:
            return {
                "if": {"not": {"type": "null"}},
                "then": normalized,
            }

        raw_type = normalized.get("type")
        if isinstance(raw_type, str):
            if raw_type != "null":
                normalized["type"] = [raw_type, "null"]
        elif isinstance(raw_type, list) and "null" not in raw_type:
            normalized["type"] = [*raw_type, "null"]

        raw_enum = normalized.get("enum")
        if isinstance(raw_enum, list) and not any(item is None for item in raw_enum):
            normalized["enum"] = [*raw_enum, None]

    return normalized


def _check_value_depth(
    value: Any,
    *,
    max_depth: int,
    depth: int = 0,
    active_ids: set[int] | None = None,
) -> int | None:
    """Return the offending depth if *value* is cyclic or exceeds *max_depth*, else None."""
    if depth > max_depth:
        return depth
    if not isinstance(value, (dict, list)):
        return None
    seen = active_ids if active_ids is not None else set()
    obj_id = id(value)
    if obj_id in seen:
        return max_depth + 1
    seen.add(obj_id)
    try:
        items = value.values() if isinstance(value, dict) else value
        for item in items:
            if isinstance(item, (dict, list)):
                exceeded = _check_value_depth(
                    item,
                    max_depth=max_depth,
                    depth=depth + 1,
                    active_ids=seen,
                )
                if exceeded is not None:
                    return exceeded
    finally:
        seen.discard(obj_id)
    return None


def _build_validator_class(
    draft202012_cls: Any,
    format_checker_cls: Any,
    validation_error_cls: Any,
    validators_mod: Any,
    unresolvable_cls: Any,
) -> tuple[type[Any], Any]:
    """Build and cache our extended Draft 2020-12 validator class and format checker."""
    cached = _VALIDATOR_CLASS_CACHE.get(draft202012_cls)
    if cached is not None:
        return cached

    from jsonschema._utils import find_additional_properties
    from jsonschema.exceptions import _WrappedReferencingError

    format_checker = _build_format_checker(format_checker_cls)

    def _validate_multiple_of(validator: Any, d_b: Any, instance: Any, schema: Any) -> Any:
        if not _is_number_like(instance) or not _is_number_like(d_b) or d_b == 0:
            return
        failed = False
        try:
            rem = Decimal(str(instance)) % Decimal(str(d_b))
            failed = rem != 0
        except (InvalidOperation, ValueError, ZeroDivisionError):
            try:
                if abs(float(instance)) < 1e100 and abs(float(d_b)) < 1e100:
                    failed = (Fraction(str(instance)) % Fraction(str(d_b))) != 0
            except (ValueError, ZeroDivisionError, OverflowError):
                return
        if failed:
            yield validation_error_cls(f"{instance!r} is not a multiple of {d_b}")

    def _validate_pattern(validator: Any, patrn: Any, instance: Any, schema: Any) -> Any:
        if not validator.is_type(instance, "string") or not isinstance(patrn, str):
            return
        try:
            matched = re.search(patrn, instance) is not None
        except re.error as exc:
            yield validation_error_cls(
                f"Invalid OpenAPI regex pattern {patrn!r}: {exc}",
                validator="invalid_pattern",
                validator_value=patrn,
                instance=instance,
                schema=schema,
            )
            return
        if not matched:
            yield validation_error_cls(f"{instance!r} does not match {patrn!r}")

    def _validate_pattern_properties(
        validator: Any, pattern_props: Any, instance: Any, schema: Any
    ) -> Any:
        if not validator.is_type(instance, "object") or not isinstance(pattern_props, dict):
            return
        for patrn, subschema in pattern_props.items():
            try:
                compiled = re.compile(patrn)
            except re.error as exc:
                yield validation_error_cls(
                    f"Invalid OpenAPI regex pattern {patrn!r}: {exc}",
                    validator="invalid_pattern",
                    validator_value=patrn,
                    instance=instance,
                    schema=schema,
                )
                continue
            for key, val in instance.items():
                if compiled.search(key):
                    yield from validator.descend(val, subschema, path=key, schema_path=patrn)

    def _property_has_flag(validator: Any, prop_schema: Any, flag: str) -> bool:
        if not isinstance(prop_schema, dict):
            return False
        if prop_schema.get(flag) is True:
            return True
        ref = prop_schema.get("$ref")
        if isinstance(ref, str):
            try:
                resolved = validator._resolver.lookup(ref)
                if isinstance(resolved.contents, dict) and resolved.contents.get(flag) is True:
                    return True
            except Exception:
                return False
        return False

    def _validate_required(validator: Any, required: Any, instance: Any, schema: Any) -> Any:
        if not validator.is_type(instance, "object") or not isinstance(required, list):
            return
        state = _VALIDATION_STATE.get()
        direction = state.direction if state is not None else None
        props = schema.get("properties") if isinstance(schema, dict) else None
        prop_map = props if isinstance(props, dict) else {}

        for prop in required:
            if not isinstance(prop, str) or prop in instance:
                continue
            prop_schema = prop_map.get(prop)
            if direction == "request" and _property_has_flag(validator, prop_schema, "readOnly"):
                continue
            if direction == "response" and _property_has_flag(validator, prop_schema, "writeOnly"):
                continue
            yield validation_error_cls(
                f"Missing required property {prop!r}.",
                validator="required",
                validator_value=prop,
                path=[prop],
                instance=sorted(instance.keys()),
                schema=schema,
            )

    def _validate_additional_properties(
        validator: Any, a_p: Any, instance: Any, schema: Any
    ) -> Any:
        if not validator.is_type(instance, "object"):
            return
        extras = sorted(find_additional_properties(instance, schema), key=str)
        if validator.is_type(a_p, "object"):
            for extra in extras:
                yield from validator.descend(instance[extra], a_p, path=extra)
        elif not a_p and extras:
            for extra in extras:
                yield validation_error_cls(
                    f"Additional property {extra!r} is not allowed.",
                    validator="additionalProperties",
                    validator_value=False,
                    path=[extra],
                    instance=extra,
                    schema=schema,
                )

    def _validate_read_only(validator: Any, flag: Any, instance: Any, schema: Any) -> Any:
        state = _VALIDATION_STATE.get()
        if flag is True and state is not None and state.direction == "request":
            yield validation_error_cls(
                "Property is readOnly and must not be sent in requests.",
                validator="readOnly",
                validator_value=True,
                instance=instance,
                schema=schema,
            )

    def _validate_write_only(validator: Any, flag: Any, instance: Any, schema: Any) -> Any:
        state = _VALIDATION_STATE.get()
        if flag is True and state is not None and state.direction == "response":
            yield validation_error_cls(
                "Property is writeOnly and must not be returned in responses.",
                validator="writeOnly",
                validator_value=True,
                instance=instance,
                schema=schema,
            )

    def _validate_not(validator: Any, not_schema: Any, instance: Any, schema: Any) -> Any:
        errs = list(validator.descend(instance, not_schema))
        unresolved = [err for err in errs if err.validator == "unresolved_ref"]
        if unresolved:
            yield from unresolved
            return
        if not errs:
            yield validation_error_cls(f"{instance!r} matched forbidden 'not' schema.")

    def _validate_ref(validator: Any, ref: Any, instance: Any, schema: Any) -> Any:
        if not isinstance(ref, str):
            return

        state = _VALIDATION_STATE.get()
        file_part, hash_sep, frag = ref.partition("#")
        lower_file = file_part.lower()

        # Reject remote URI schemes, absolute filesystem paths, and malformed JSON pointers.
        if file_part:
            if "://" in file_part or lower_file.startswith(_EXTERNAL_SCHEME_PREFIXES):
                yield validation_error_cls(
                    f"Remote or URI-scheme external OpenAPI $ref is not resolvable offline: {ref!r}.",
                    validator="unresolved_ref",
                    validator_value=ref,
                    instance=ref,
                    schema=schema,
                )
                return
            if Path(file_part).is_absolute() or (
                len(file_part) >= 2 and file_part[1] == ":" and file_part[0].isalpha()
            ):
                yield validation_error_cls(
                    f"Absolute external OpenAPI $ref path is not permitted: {ref!r}.",
                    validator="unresolved_ref",
                    validator_value=ref,
                    instance=ref,
                    schema=schema,
                )
                return
            if hash_sep and frag and not frag.startswith("/"):
                yield validation_error_cls(
                    f"Invalid JSON Pointer fragment in external OpenAPI $ref: {ref!r}.",
                    validator="unresolved_ref",
                    validator_value=ref,
                    instance=ref,
                    schema=schema,
                )
                return
        elif not hash_sep or not frag.startswith("/"):
            yield validation_error_cls(
                f"Invalid or unresolvable OpenAPI $ref pointer: {ref!r}.",
                validator="unresolved_ref",
                validator_value=ref,
                instance=ref,
                schema=schema,
            )
            return

        base_uri = getattr(validator._resolver, "_base_uri", "")
        canonical_ref = urljoin(base_uri, ref) if base_uri else ref
        cycle_key = (id(instance), canonical_ref)
        if state is not None and cycle_key in state.active_refs:
            # Direct/mutual/allOf schema cycle without descending into child value -> terminate cleanly.
            return

        if state is not None:
            state.active_refs.add(cycle_key)
        try:
            try:
                resolved = validator._resolver.lookup(ref)
            except (unresolvable_cls, _WrappedReferencingError, LookupError) as exc:
                base_target_uri = canonical_ref.partition("#")[0]
                detail = (
                    state.retrieve_errors.get(base_target_uri)
                    if state is not None
                    else None
                )
                msg = detail or f"Unresolvable OpenAPI $ref {ref!r}: {exc}"
                yield validation_error_cls(
                    msg,
                    validator="unresolved_ref",
                    validator_value=ref,
                    instance=ref,
                    schema=schema,
                )
                return

            yield from validator.descend(
                instance,
                resolved.contents,
                resolver=resolved.resolver,
            )
        finally:
            if state is not None:
                state.active_refs.discard(cycle_key)

    def _validate_discriminator(
        validator: Any, discriminator: Any, instance: Any, schema: Any
    ) -> Any:
        if not isinstance(discriminator, dict) or not isinstance(instance, dict):
            return
        prop_name = discriminator.get("propertyName")
        if not isinstance(prop_name, str) or prop_name not in instance:
            return
        disc_val = instance[prop_name]
        if not isinstance(disc_val, str):
            return
        mapping = discriminator.get("mapping")
        if isinstance(mapping, dict) and disc_val in mapping:
            target_ref = mapping[disc_val]
            if isinstance(target_ref, str):
                if (
                    "#" not in target_ref
                    and "/" not in target_ref
                    and not target_ref.endswith((".json", ".yaml", ".yml"))
                ):
                    target_ref = f"#/components/schemas/{target_ref}"
                yield from _validate_ref(validator, target_ref, instance, schema)

    type_checker = draft202012_cls.TYPE_CHECKER.redefine(
        "number",
        lambda _checker, instance: _is_number_like(instance),
    )

    extended_cls = validators_mod.extend(
        draft202012_cls,
        validators={
            "$ref": _validate_ref,
            "multipleOf": _validate_multiple_of,
            "pattern": _validate_pattern,
            "patternProperties": _validate_pattern_properties,
            "required": _validate_required,
            "additionalProperties": _validate_additional_properties,
            "not": _validate_not,
            "readOnly": _validate_read_only,
            "writeOnly": _validate_write_only,
            "discriminator": _validate_discriminator,
        },
        type_checker=type_checker,
    )
    _VALIDATOR_CLASS_CACHE[draft202012_cls] = (extended_cls, format_checker)
    return extended_cls, format_checker


def _format_json_path(root_path: str, error_path: Any) -> str:
    """Format a `jsonschema` error path deque onto Reinwright's root path prefix."""
    path = root_path
    for seg in error_path:
        path = f"{path}[{seg}]" if isinstance(seg, int) else f"{path}.{seg}"
    return path


def _collect_unresolved_from_context(error: Any) -> list[Any]:
    """Recursively extract any `unresolved_ref` sub-errors from `anyOf`/`oneOf` contexts."""
    found: list[Any] = []
    for sub in getattr(error, "context", ()) or ():
        if getattr(sub, "validator", None) == "unresolved_ref":
            found.append(sub)
        found.extend(_collect_unresolved_from_context(sub))
    return found


def _error_to_violations(
    error: Any,
    *,
    endpoint: str,
    method: str,
    root_path: str,
) -> list[ContractViolation]:
    """Convert a `jsonschema.ValidationError` into one or more Reinwright `ContractViolation`s."""
    validator_name = getattr(error, "validator", None)
    full_path = _format_json_path(root_path, error.absolute_path)

    if validator_name == "unresolved_ref":
        return [
            ContractViolation(
                kind="openapi_unresolved_ref",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=str(error.message),
                expected="resolvable $ref",
                actual=error.validator_value,
            )
        ]

    if validator_name == "type":
        raw_expected = error.validator_value
        expected_types = [raw_expected] if isinstance(raw_expected, str) else list(raw_expected)
        return [
            ContractViolation(
                kind="openapi_type_mismatch",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=(
                    f"Type mismatch at {full_path}: expected {expected_types}, "
                    f"got {type(error.instance).__name__}."
                ),
                expected=expected_types,
                actual=type(error.instance).__name__,
            )
        ]

    if validator_name == "required":
        return [
            ContractViolation(
                kind="openapi_missing_required",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Missing required property {error.validator_value!r} at {full_path}.",
                expected=error.validator_value,
                actual=error.instance,
            )
        ]

    if validator_name == "additionalProperties":
        return [
            ContractViolation(
                kind="openapi_additional_property",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Additional property {error.instance!r} is not allowed at {full_path}.",
                expected="no additional properties",
                actual=error.instance,
            )
        ]

    if validator_name == "unevaluatedProperties":
        return [
            ContractViolation(
                kind="openapi_unevaluated_property",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Unevaluated property violation at {full_path}: {error.message}",
                expected="no unevaluated properties",
                actual=error.instance,
            )
        ]

    if validator_name == "enum":
        return [
            ContractViolation(
                kind="openapi_enum_mismatch",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Value at {full_path} is not in enum {error.validator_value!r}.",
                expected=error.validator_value,
                actual=error.instance,
            )
        ]

    if validator_name == "const":
        return [
            ContractViolation(
                kind="openapi_const_mismatch",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Value at {full_path} does not equal const {error.validator_value!r}.",
                expected=error.validator_value,
                actual=error.instance,
            )
        ]

    if validator_name == "minLength":
        return [
            ContractViolation(
                kind="openapi_min_length",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=(
                    f"String at {full_path} has length {len(error.instance)} "
                    f"< minLength {error.validator_value}."
                ),
                expected=f">= {error.validator_value}",
                actual=len(error.instance) if isinstance(error.instance, str) else error.instance,
            )
        ]

    if validator_name == "maxLength":
        return [
            ContractViolation(
                kind="openapi_max_length",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=(
                    f"String at {full_path} has length {len(error.instance)} "
                    f"> maxLength {error.validator_value}."
                ),
                expected=f"<= {error.validator_value}",
                actual=len(error.instance) if isinstance(error.instance, str) else error.instance,
            )
        ]

    if validator_name == "invalid_pattern":
        return [
            ContractViolation(
                kind="openapi_invalid_pattern",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=str(error.message),
                expected=error.validator_value,
                actual=error.instance,
            )
        ]

    if validator_name == "pattern":
        return [
            ContractViolation(
                kind="openapi_pattern_mismatch",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"String at {full_path} does not match pattern {error.validator_value!r}.",
                expected=error.validator_value,
                actual=error.instance,
            )
        ]

    if validator_name == "format":
        return [
            ContractViolation(
                kind="openapi_format_mismatch",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Value at {full_path} does not match format {error.validator_value!r}.",
                expected=error.validator_value,
                actual=error.instance,
            )
        ]

    if validator_name in {"minimum", "exclusiveMinimum"}:
        op = ">=" if validator_name == "minimum" else ">"
        return [
            ContractViolation(
                kind="openapi_minimum",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Value at {full_path} ({error.instance}) must be {op} {error.validator_value}.",
                expected=f"{op} {error.validator_value}",
                actual=error.instance,
            )
        ]

    if validator_name in {"maximum", "exclusiveMaximum"}:
        op = "<=" if validator_name == "maximum" else "<"
        return [
            ContractViolation(
                kind="openapi_maximum",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Value at {full_path} ({error.instance}) must be {op} {error.validator_value}.",
                expected=f"{op} {error.validator_value}",
                actual=error.instance,
            )
        ]

    if validator_name == "multipleOf":
        return [
            ContractViolation(
                kind="openapi_multiple_of",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Value at {full_path} ({error.instance}) is not a multiple of {error.validator_value}.",
                expected=f"multiple of {error.validator_value}",
                actual=error.instance,
            )
        ]

    if validator_name == "minItems":
        return [
            ContractViolation(
                kind="openapi_min_items",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=(
                    f"Array at {full_path} has {len(error.instance)} items "
                    f"< minItems {error.validator_value}."
                ),
                expected=f">= {error.validator_value}",
                actual=len(error.instance) if isinstance(error.instance, list) else error.instance,
            )
        ]

    if validator_name == "maxItems":
        return [
            ContractViolation(
                kind="openapi_max_items",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=(
                    f"Array at {full_path} has {len(error.instance)} items "
                    f"> maxItems {error.validator_value}."
                ),
                expected=f"<= {error.validator_value}",
                actual=len(error.instance) if isinstance(error.instance, list) else error.instance,
            )
        ]

    if validator_name == "uniqueItems":
        return [
            ContractViolation(
                kind="openapi_unique_items",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Array at {full_path} contains duplicate items (uniqueItems=true).",
                expected="unique items",
                actual=error.instance,
            )
        ]

    if validator_name == "minProperties":
        return [
            ContractViolation(
                kind="openapi_min_properties",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Object at {full_path} has fewer than {error.validator_value} properties.",
                expected=f">= {error.validator_value}",
                actual=len(error.instance) if isinstance(error.instance, dict) else error.instance,
            )
        ]

    if validator_name == "maxProperties":
        return [
            ContractViolation(
                kind="openapi_max_properties",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Object at {full_path} has more than {error.validator_value} properties.",
                expected=f"<= {error.validator_value}",
                actual=len(error.instance) if isinstance(error.instance, dict) else error.instance,
            )
        ]

    if validator_name == "dependentRequired":
        return [
            ContractViolation(
                kind="openapi_dependent_required",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Dependent required property missing at {full_path}: {error.message}",
                expected=error.validator_value,
                actual=sorted(error.instance.keys())
                if isinstance(error.instance, dict)
                else error.instance,
            )
        ]

    if validator_name in {"contains", "minContains", "maxContains"}:
        return [
            ContractViolation(
                kind="openapi_contains",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Array contains constraint failed at {full_path}: {error.message}",
                expected=error.validator_value,
                actual=error.instance,
            )
        ]

    if validator_name == "readOnly":
        return [
            ContractViolation(
                kind="openapi_read_only",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Read-only property at {full_path} must not be sent in requests.",
                expected="omitted in request",
                actual=error.instance,
            )
        ]

    if validator_name == "writeOnly":
        return [
            ContractViolation(
                kind="openapi_write_only",
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=f"Write-only property at {full_path} must not be returned in responses.",
                expected="omitted in response",
                actual=error.instance,
            )
        ]

    results: list[ContractViolation] = []
    if validator_name in {"anyOf", "oneOf"}:
        seen_refs: set[tuple[str, str]] = set()
        for sub in _collect_unresolved_from_context(error):
            sub_path = _format_json_path(root_path, sub.absolute_path)
            key = (sub_path, str(sub.validator_value))
            if key not in seen_refs:
                seen_refs.add(key)
                results.append(
                    ContractViolation(
                        kind="openapi_unresolved_ref",
                        endpoint=endpoint,
                        method=method,
                        path=sub_path,
                        message=str(sub.message),
                        expected="resolvable $ref",
                        actual=sub.validator_value,
                    )
                )

    results.append(
        ContractViolation(
            kind="openapi_schema_violation",
            endpoint=endpoint,
            method=method,
            path=full_path,
            message=f"Schema violation at {full_path}: {error.message}",
            expected=validator_name or "valid schema",
            actual=error.instance,
        )
    )
    return results


def _get_normalized_doc(resolver: _RefResolver, doc: Any) -> Any:
    doc_id = id(doc)
    if doc_id not in resolver.normalized_doc_cache:
        resolver.normalized_doc_cache[doc_id] = _normalize_openapi_schema(doc)
    return resolver.normalized_doc_cache[doc_id]


def _build_doc_uri(resolver: _RefResolver, doc: Any, doc_dir: Path | None) -> str:
    dir_prefix = ""
    if resolver.spec_base_dir is not None and doc_dir is not None:
        try:
            rel = doc_dir.resolve().relative_to(resolver.spec_base_dir)
            rel_str = rel.as_posix().strip("/")
            if rel_str and rel_str != ".":
                dir_prefix = f"{rel_str}/"
        except ValueError:
            dir_prefix = ""
    return f"{_SYNTHETIC_SPEC_PREFIX}{dir_prefix}__doc_{id(doc)}__.json"


def validate_schema(
    resolver: _RefResolver,
    *,
    value: Any,
    schema: Any,
    endpoint: str,
    method: str,
    json_path: str,
    seen_refs: frozenset[str] = frozenset(),
    doc: Any = None,
    doc_dir: Path | None = None,
    depth: int = 0,
    direction: Literal["request", "response"] | None = None,
) -> list[ContractViolation]:
    """Validate *value* against an OpenAPI 3.0/3.1 (JSON Schema Draft 2020-12) schema."""
    exceeded = _check_value_depth(value, max_depth=_MAX_VALIDATION_DEPTH, depth=depth)
    if exceeded is not None:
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
                actual=exceeded,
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

    _, js_types, ref_types, _, _ = _import_jsonschema()
    draft202012_cls, format_checker_cls, validation_error_cls, validators_mod = js_types
    registry_cls, resource_cls, draft202012_spec, unresolvable_cls = ref_types

    validator_cls, format_checker = _build_validator_class(
        draft202012_cls,
        format_checker_cls,
        validation_error_cls,
        validators_mod,
        unresolvable_cls,
    )

    active_doc = resolver.spec if doc is None else doc
    active_dir = resolver.spec_base_dir if doc is None and doc_dir is None else doc_dir
    doc_uri = _build_doc_uri(resolver, active_doc, active_dir)
    norm_doc = _get_normalized_doc(resolver, active_doc)
    norm_schema = _normalize_openapi_schema(schema)

    state = _ValidationRunState(direction=direction)

    def _retrieve(uri: str) -> Any:
        if not uri.startswith(_SYNTHETIC_SPEC_PREFIX):
            err = f"External OpenAPI $ref escapes spec_base_dir: {uri!r}."
            state.retrieve_errors[uri] = err
            raise LookupError(err)
        rel_path = uri[len(_SYNTHETIC_SPEC_PREFIX) :]
        ext_doc, _ext_dir, load_err = resolver.load_external_doc(rel_path, resolver.spec_base_dir)
        if load_err is not None:
            state.retrieve_errors[uri] = load_err
            raise LookupError(load_err)
        norm_ext = _get_normalized_doc(resolver, ext_doc)
        return resource_cls.from_contents(norm_ext, default_specification=draft202012_spec)

    registry = registry_cls(retrieve=_retrieve).with_resource(
        doc_uri,
        resource_cls.from_contents(norm_doc, default_specification=draft202012_spec),
    )

    validator = validator_cls(
        norm_schema,
        registry=registry,
        format_checker=format_checker,
    ).evolve(_resolver=registry.resolver(base_uri=doc_uri))

    token = _VALIDATION_STATE.set(state)
    violations: list[ContractViolation] = []
    try:
        for err in validator.iter_errors(value):
            violations.extend(
                _error_to_violations(
                    err,
                    endpoint=endpoint,
                    method=method,
                    root_path=json_path,
                )
            )
    finally:
        _VALIDATION_STATE.reset(token)

    return violations
