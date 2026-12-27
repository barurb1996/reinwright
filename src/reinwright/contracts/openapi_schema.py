"""JSON Schema Draft 2020-12 / OpenAPI 3.0 & 3.1 validation backed by `jsonschema`."""

from __future__ import annotations

import base64
import contextvars
import ipaddress
import math
import re
import uuid
from collections.abc import Callable, Mapping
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
# Schema keywords whose values are literal JSON data and must never be normalized.
_LITERAL_VALUE_KEYS = frozenset({"const", "enum", "default", "example"})
_INT32_MIN, _INT32_MAX, _INT64_MIN, _INT64_MAX = -(2**31), 2**31 - 1, -(2**63), 2**63 - 1
_FLOAT32_MAX = 3.4028234663852886e38


@dataclass
class _ValidationRunState:
    """Thread-safe per-validation state tracked via `ContextVar`."""

    active_refs: set[tuple[int, str]] = field(default_factory=set)
    retrieve_errors: dict[str, str] = field(default_factory=dict)
    direction: Literal["request", "response"] | None = None
    schema_resolver: Any = None
    doc_resolver: Any = None
    doc_anchors: dict[str, dict[str, Any]] = field(default_factory=dict)
    enclosing_schemas: list[tuple[int, dict[str, Any]]] = field(default_factory=list)


_VALIDATION_STATE: contextvars.ContextVar[_ValidationRunState | None] = contextvars.ContextVar(
    "reinwright_openapi_validation_state", default=None
)
_VALIDATOR_CLASS_CACHE: dict[type[Any], tuple[type[Any], Any]] = {}


def _import_jsonschema() -> tuple[Any, Any]:
    """Lazily import `jsonschema` and `referencing`, raising clear install guidance if absent."""
    try:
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
        (Draft202012Validator, FormatChecker, ValidationError, validators),
        (Registry, Resource, DRAFT202012, Unresolvable),
    )


def _is_int_like(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number_like(value: Any) -> TypeGuard[int | float]:
    if isinstance(value, bool):
        return False
    return isinstance(value, int) or (
        isinstance(value, float) and not (math.isnan(value) or math.isinf(value))
    )


def _try_parse(fn: Callable[[str], Any], *exc_types: type[BaseException]) -> Callable[[str], bool]:
    def _check(value: str) -> bool:
        try:
            fn(value)
            return True
        except exc_types:
            return False

    return _check


def _check_email(value: str) -> bool:
    if len(value) > 254 or _EMAIL_FORMAT_RE.match(value) is None:
        return False
    local, domain = value.rsplit("@", 1)
    return 1 <= len(local) <= 64 and not (
        domain.startswith(".") or domain.endswith(".") or ".." in domain
    )


def _check_time(value: str) -> bool:
    m = _TIME_FORMAT_RE.match(value)
    if m is None or not (
        0 <= int(m.group("h")) <= 23
        and 0 <= int(m.group("m")) <= 59
        and 0 <= int(m.group("s")) <= 60
    ):
        return False
    tzh, tzm = m.group("tzh"), m.group("tzm")
    return True if tzh is None or tzm is None else (0 <= int(tzh) <= 23 and 0 <= int(tzm) <= 59)


def _check_uri(value: str) -> bool:
    if (
        not value
        or any(ch.isspace() or ord(ch) < 32 for ch in value)
        or _URI_SCHEME_RE.match(value) is None
    ):
        return False
    parsed = urlsplit(value)
    scheme = parsed.scheme.lower()
    if not scheme:
        return False
    return (
        bool(parsed.netloc and parsed.hostname)
        if scheme in _HIERARCHICAL_NET_SCHEMES
        else bool(parsed.netloc or parsed.path)
    )


def _check_ipv6(value: str) -> bool:
    try:
        return not getattr(ipaddress.IPv6Address(value), "scope_id", "")
    except ValueError:
        return False


def _check_hostname(value: str) -> bool:
    host = value[:-1] if value.endswith(".") else value
    return (
        bool(host)
        and len(host) <= 253
        and all(_HOSTNAME_LABEL_RE.match(lbl) is not None for lbl in host.split("."))
    )


_STR_FORMAT_CHECKERS: dict[str, Callable[[str], bool]] = {
    "email": _check_email,
    "idn-email": _check_email,
    "uuid": lambda v: _UUID_FORMAT_RE.match(v) is not None and _try_parse(uuid.UUID, ValueError)(v),
    "date": lambda v: (
        _DATE_FORMAT_RE.match(v) is not None and _try_parse(date.fromisoformat, ValueError)(v)
    ),
    "date-time": lambda v: (
        _DATETIME_FORMAT_RE.match(v) is not None
        and _try_parse(
            lambda s: datetime.fromisoformat(s.replace("z", "+00:00").replace("Z", "+00:00")),
            ValueError,
        )(v)
    ),
    "time": _check_time,
    "uri": _check_uri,
    "ipv4": _try_parse(ipaddress.IPv4Address, ValueError),
    "ipv6": _check_ipv6,
    "hostname": _check_hostname,
    "byte": _try_parse(
        lambda s: base64.b64decode(s.encode("ascii"), validate=True), UnicodeEncodeError, ValueError
    ),
    "regex": _try_parse(re.compile, re.error),
}


def _build_format_checker(format_checker_cls: Any) -> Any:
    """Create a deterministic `FormatChecker` with stdlib-only OpenAPI/JSON Schema formats."""
    checker = format_checker_cls()
    for fmt_name, fn in _STR_FORMAT_CHECKERS.items():
        checker.checks(fmt_name)(lambda inst, _fn=fn: not isinstance(inst, str) or _fn(inst))
    checker.checks("int32")(lambda inst: not _is_int_like(inst) or _INT32_MIN <= inst <= _INT32_MAX)
    checker.checks("int64")(lambda inst: not _is_int_like(inst) or _INT64_MIN <= inst <= _INT64_MAX)
    checker.checks("float")(
        lambda inst: not _is_number_like(inst) or abs(float(inst)) <= _FLOAT32_MAX
    )
    checker.checks("double")(
        lambda inst: (
            isinstance(inst, bool) or not isinstance(inst, (int, float)) or _is_number_like(inst)
        )
    )
    return checker


def _normalize_openapi_schema(node: Any, *, _is_map_container: bool = False) -> Any:
    """Convert OpenAPI 3.0 constructs (`nullable`, boolean `exclusiveMinimum/Maximum`)
    to JSON Schema Draft 2020-12 without mutating caller objects or literal keywords.
    """
    if isinstance(node, list):
        return [_normalize_openapi_schema(item) for item in node]
    if not isinstance(node, dict):
        return node
    if _is_map_container:
        return {k: _normalize_openapi_schema(v) for k, v in node.items()}

    normalized: dict[str, Any] = {}
    for k, v in node.items():
        if k in _LITERAL_VALUE_KEYS or (k == "examples" and isinstance(v, list)):
            normalized[k] = v
        elif k in _SCHEMA_MAP_CONTAINER_KEYS and isinstance(v, dict):
            normalized[k] = _normalize_openapi_schema(v, _is_map_container=True)
        else:
            normalized[k] = _normalize_openapi_schema(v)

    for excl_key, bound_key in (("exclusiveMinimum", "minimum"), ("exclusiveMaximum", "maximum")):
        excl_val = normalized.get(excl_key)
        if isinstance(excl_val, bool):
            if excl_val and _is_number_like(normalized.get(bound_key)):
                normalized[excl_key] = normalized.pop(bound_key)
            else:
                normalized.pop(excl_key, None)

    if normalized.get("nullable") is True:
        normalized.pop("nullable", None)
        if "const" in normalized and normalized["const"] is not None:
            return normalized
        if any(kw in normalized for kw in ("$ref", "allOf", "anyOf", "oneOf", "not", "if")):
            wrapper: dict[str, Any] = {"if": {"not": {"type": "null"}}, "then": normalized}
            for access_flag in ("readOnly", "writeOnly"):
                if access_flag in normalized:
                    wrapper[access_flag] = normalized[access_flag]
            return wrapper
        raw_type = normalized.get("type")
        if isinstance(raw_type, str) and raw_type != "null":
            normalized["type"] = [raw_type, "null"]
        elif isinstance(raw_type, list) and "null" not in raw_type:
            normalized["type"] = [*raw_type, "null"]
        raw_enum = normalized.get("enum")
        if isinstance(raw_enum, list) and not any(item is None for item in raw_enum):
            normalized["enum"] = [*raw_enum, None]
    return normalized


def _check_value_depth(
    value: Any, *, max_depth: int, depth: int = 0, active_ids: set[int] | None = None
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
        for item in value.values() if isinstance(value, dict) else value:
            if isinstance(item, (dict, list)):
                exceeded = _check_value_depth(
                    item, max_depth=max_depth, depth=depth + 1, active_ids=seen
                )
                if exceeded is not None:
                    return exceeded
    finally:
        seen.discard(obj_id)
    return None


def _find_additional_properties_safe(
    instance: Mapping[str, Any], schema: Mapping[str, Any]
) -> list[str]:
    """Safely find object keys unmatched by `properties` or valid `patternProperties`."""
    prop_keys = schema["properties"] if isinstance(schema.get("properties"), dict) else {}
    compiled: list[re.Pattern[str]] = []
    if isinstance(schema.get("patternProperties"), dict):
        for pat in schema["patternProperties"]:
            try:
                compiled.append(re.compile(pat))
            except re.error:
                continue
    return sorted(
        (k for k in instance if k not in prop_keys and not any(cp.search(k) for cp in compiled)),
        key=str,
    )


def _lookup_ref(validator: Any, ref: str, state: _ValidationRunState | None) -> tuple[Any, Any]:
    """Resolve *ref* via active resolver, schema-local resolver, or document `$anchor` map."""
    try:
        resolved = validator._resolver.lookup(ref)
        return resolved.contents, resolved.resolver
    except Exception:
        if state is not None and ref.startswith("#"):
            for fallback in (state.schema_resolver, state.doc_resolver):
                if fallback is not None:
                    try:
                        resolved = fallback.lookup(ref)
                        return resolved.contents, resolved.resolver
                    except Exception:
                        pass
            anchor_target = state.doc_anchors.get(ref[1:])
            if anchor_target is not None:
                return anchor_target, validator._resolver
        raise


def _has_schema_flag(
    validator: Any, schema: Any, flag: str, prop: str | None = None, seen: set[int] | None = None
) -> bool:
    """Return True if *schema* (or its property *prop*) inherits *flag* via `$ref` or `allOf`."""
    if not isinstance(schema, dict):
        return False
    seen_ids = seen if seen is not None else set()
    if id(schema) in seen_ids:
        return False
    seen_ids.add(id(schema))

    if prop is None:
        if schema.get(flag) is True:
            return True
    else:
        props = schema.get("properties")
        if (
            isinstance(props, dict)
            and prop in props
            and _has_schema_flag(validator, props[prop], flag)
        ):
            return True

    ref = schema.get("$ref")
    if isinstance(ref, str):
        try:
            contents, _ = _lookup_ref(validator, ref, _VALIDATION_STATE.get())
            if _has_schema_flag(validator, contents, flag, prop, seen_ids):
                return True
        except Exception:
            pass
    all_of = schema.get("allOf")
    return isinstance(all_of, list) and any(
        _has_schema_flag(validator, sub, flag, prop, seen_ids) for sub in all_of
    )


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

    from jsonschema.exceptions import _WrappedReferencingError

    format_checker = _build_format_checker(format_checker_cls)

    def _validate_multiple_of(validator: Any, d_b: Any, instance: Any, schema: Any) -> Any:
        if not _is_number_like(instance) or not _is_number_like(d_b) or d_b == 0:
            return
        failed = False
        try:
            failed = (Decimal(str(instance)) % Decimal(str(d_b))) != 0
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
            if re.search(patrn, instance) is None:
                yield validation_error_cls(f"{instance!r} does not match {patrn!r}")
        except re.error as exc:
            yield validation_error_cls(
                f"Invalid OpenAPI regex pattern {patrn!r}: {exc}",
                validator="invalid_pattern",
                validator_value=patrn,
                instance=instance,
                schema=schema,
            )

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

    def _validate_all_of(validator: Any, all_of: Any, instance: Any, schema: Any) -> Any:
        if not isinstance(all_of, list):
            return
        state = _VALIDATION_STATE.get()
        pushed = state is not None and isinstance(instance, dict) and isinstance(schema, dict)
        if pushed and state is not None:
            state.enclosing_schemas.append((id(instance), schema))
        try:
            for idx, subschema in enumerate(all_of):
                yield from validator.descend(instance, subschema, schema_path=idx)
        finally:
            if pushed and state is not None:
                state.enclosing_schemas.pop()

    def _validate_required(validator: Any, required: Any, instance: Any, schema: Any) -> Any:
        if not validator.is_type(instance, "object") or not isinstance(required, list):
            return
        state = _VALIDATION_STATE.get()
        direction = state.direction if state is not None else None
        skip_flag = (
            "readOnly"
            if direction == "request"
            else ("writeOnly" if direction == "response" else None)
        )
        enclosing = (
            [s for inst_id, s in state.enclosing_schemas if inst_id == id(instance)]
            if (state is not None and skip_flag is not None)
            else []
        )
        for prop in required:
            if not isinstance(prop, str) or prop in instance:
                continue
            if skip_flag is not None and (
                _has_schema_flag(validator, schema, skip_flag, prop)
                or any(_has_schema_flag(validator, enc, skip_flag, prop) for enc in enclosing)
            ):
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
        extras = _find_additional_properties_safe(instance, schema)
        if validator.is_type(a_p, "object"):
            for extra in extras:
                yield from validator.descend(instance[extra], a_p, path=extra)
        elif not a_p:
            for extra in extras:
                yield validation_error_cls(
                    f"Additional property {extra!r} is not allowed.",
                    validator="additionalProperties",
                    validator_value=False,
                    path=[extra],
                    instance=extra,
                    schema=schema,
                )

    def _make_dir_validator(target_dir: Literal["request", "response"], kw: str, msg: str) -> Any:
        def _validate(validator: Any, flag: Any, instance: Any, schema: Any) -> Any:
            state = _VALIDATION_STATE.get()
            if flag is True and state is not None and state.direction == target_dir:
                yield validation_error_cls(
                    msg, validator=kw, validator_value=True, instance=instance, schema=schema
                )

        return _validate

    def _validate_not(validator: Any, not_schema: Any, instance: Any, schema: Any) -> Any:
        errs = list(validator.descend(instance, not_schema))
        unresolved = [err for err in errs if err.validator == "unresolved_ref"]
        if unresolved:
            yield from unresolved
        elif not errs:
            yield validation_error_cls(f"{instance!r} matched forbidden 'not' schema.")

    def _validate_ref(validator: Any, ref: Any, instance: Any, schema: Any) -> Any:
        if not isinstance(ref, str):
            return

        def _unresolved(msg: str) -> Any:
            return validation_error_cls(
                msg, validator="unresolved_ref", validator_value=ref, instance=ref, schema=schema
            )

        if not ref or ref == "#":
            yield _unresolved(f"Invalid or unresolvable OpenAPI $ref pointer: {ref!r}.")
            return
        file_part, _, _ = ref.partition("#")
        if file_part and (
            Path(file_part).is_absolute()
            or (len(file_part) >= 2 and file_part[1] == ":" and file_part[0].isalpha())
        ):
            yield _unresolved(f"Absolute external OpenAPI $ref path is not permitted: {ref!r}.")
            return

        state = _VALIDATION_STATE.get()
        base_uri = getattr(validator._resolver, "_base_uri", "")
        canonical_ref = urljoin(base_uri, ref) if base_uri else ref
        cycle_key = (id(instance), canonical_ref)
        if state is not None and cycle_key in state.active_refs:
            return
        if state is not None:
            state.active_refs.add(cycle_key)
        try:
            try:
                contents, next_resolver = _lookup_ref(validator, ref, state)
            except (unresolvable_cls, _WrappedReferencingError, LookupError) as exc:
                detail = (
                    state.retrieve_errors.get(canonical_ref.partition("#")[0])
                    if state is not None
                    else None
                )
                yield _unresolved(detail or f"Unresolvable OpenAPI $ref {ref!r}: {exc}")
                return
            yield from validator.descend(instance, contents, resolver=next_resolver)
        finally:
            if state is not None:
                state.active_refs.discard(cycle_key)

    def _validate_discriminator(
        validator: Any, discriminator: Any, instance: Any, schema: Any
    ) -> Any:
        if not isinstance(discriminator, dict) or not isinstance(instance, dict):
            return
        prop_name, mapping = discriminator.get("propertyName"), discriminator.get("mapping")
        if (
            not isinstance(prop_name, str)
            or prop_name not in instance
            or not isinstance(mapping, dict)
        ):
            return
        disc_val = instance[prop_name]
        target_ref = mapping.get(disc_val) if isinstance(disc_val, str) else None
        if isinstance(target_ref, str):
            if (
                "#" not in target_ref
                and "/" not in target_ref
                and not target_ref.endswith((".json", ".yaml", ".yml"))
            ):
                target_ref = f"#/components/schemas/{target_ref}"
            yield from _validate_ref(validator, target_ref, instance, schema)

    type_checker = draft202012_cls.TYPE_CHECKER.redefine(
        "number", lambda _c, inst: _is_number_like(inst)
    )
    extended_cls = validators_mod.extend(
        draft202012_cls,
        validators={
            "$ref": _validate_ref,
            "allOf": _validate_all_of,
            "multipleOf": _validate_multiple_of,
            "pattern": _validate_pattern,
            "patternProperties": _validate_pattern_properties,
            "required": _validate_required,
            "additionalProperties": _validate_additional_properties,
            "not": _validate_not,
            "discriminator": _validate_discriminator,
            "readOnly": _make_dir_validator(
                "request", "readOnly", "Property is readOnly and must not be sent in requests."
            ),
            "writeOnly": _make_dir_validator(
                "response",
                "writeOnly",
                "Property is writeOnly and must not be returned in responses.",
            ),
        },
        type_checker=type_checker,
    )
    _VALIDATOR_CLASS_CACHE[draft202012_cls] = (extended_cls, format_checker)
    return extended_cls, format_checker


def _format_json_path(root_path: str, error_path: Any) -> str:
    path = root_path
    for seg in error_path:
        path = f"{path}[{seg}]" if isinstance(seg, int) else f"{path}.{seg}"
    return path


def _collect_unresolved_from_context(error: Any) -> list[Any]:
    found: list[Any] = []
    for sub in getattr(error, "context", ()) or ():
        if getattr(sub, "validator", None) == "unresolved_ref":
            found.append(sub)
        found.extend(_collect_unresolved_from_context(sub))
    return found


_ErrorSpec = Callable[[Any, str], tuple[str, str, Any, Any]]


def _type_spec(err: Any, path: str) -> tuple[str, str, Any, Any]:
    exp = (
        [err.validator_value] if isinstance(err.validator_value, str) else list(err.validator_value)
    )
    act = type(err.instance).__name__
    return (
        "openapi_type_mismatch",
        f"Type mismatch at {path}: expected {exp}, got {act}.",
        exp,
        act,
    )


def _len_spec(kind: str, label: str, op: str, kw: str, coll_type: type[Any]) -> _ErrorSpec:
    exp_op = ">=" if op == "<" else "<="
    return lambda err, path: (
        kind,
        f"{label} at {path} has {len(err.instance) if isinstance(err.instance, coll_type) else err.instance} {op} {kw} {err.validator_value}.",
        f"{exp_op} {err.validator_value}",
        len(err.instance) if isinstance(err.instance, coll_type) else err.instance,
    )


_ERROR_SPECS: dict[str, _ErrorSpec] = {
    "unresolved_ref": lambda e, _p: (
        "openapi_unresolved_ref",
        str(e.message),
        "resolvable $ref",
        e.validator_value,
    ),
    "type": _type_spec,
    "required": lambda e, p: (
        "openapi_missing_required",
        f"Missing required property {e.validator_value!r} at {p}.",
        e.validator_value,
        e.instance,
    ),
    "additionalProperties": lambda e, p: (
        "openapi_additional_property",
        f"Additional property {e.instance!r} is not allowed at {p}.",
        "no additional properties",
        e.instance,
    ),
    "unevaluatedProperties": lambda e, p: (
        "openapi_unevaluated_property",
        f"Unevaluated property violation at {p}: {e.message}",
        "no unevaluated properties",
        e.instance,
    ),
    "enum": lambda e, p: (
        "openapi_enum_mismatch",
        f"Value at {p} is not in enum {e.validator_value!r}.",
        e.validator_value,
        e.instance,
    ),
    "const": lambda e, p: (
        "openapi_const_mismatch",
        f"Value at {p} does not equal const {e.validator_value!r}.",
        e.validator_value,
        e.instance,
    ),
    "minLength": _len_spec("openapi_min_length", "String", "<", "minLength", str),
    "maxLength": _len_spec("openapi_max_length", "String", ">", "maxLength", str),
    "invalid_pattern": lambda e, _p: (
        "openapi_invalid_pattern",
        str(e.message),
        e.validator_value,
        e.instance,
    ),
    "pattern": lambda e, p: (
        "openapi_pattern_mismatch",
        f"String at {p} does not match pattern {e.validator_value!r}.",
        e.validator_value,
        e.instance,
    ),
    "format": lambda e, p: (
        "openapi_format_mismatch",
        f"Value at {p} does not match format {e.validator_value!r}.",
        e.validator_value,
        e.instance,
    ),
    "minimum": lambda e, p: (
        "openapi_minimum",
        f"Value at {p} ({e.instance}) must be >= {e.validator_value}.",
        f">= {e.validator_value}",
        e.instance,
    ),
    "exclusiveMinimum": lambda e, p: (
        "openapi_minimum",
        f"Value at {p} ({e.instance}) must be > {e.validator_value}.",
        f"> {e.validator_value}",
        e.instance,
    ),
    "maximum": lambda e, p: (
        "openapi_maximum",
        f"Value at {p} ({e.instance}) must be <= {e.validator_value}.",
        f"<= {e.validator_value}",
        e.instance,
    ),
    "exclusiveMaximum": lambda e, p: (
        "openapi_maximum",
        f"Value at {p} ({e.instance}) must be < {e.validator_value}.",
        f"< {e.validator_value}",
        e.instance,
    ),
    "multipleOf": lambda e, p: (
        "openapi_multiple_of",
        f"Value at {p} ({e.instance}) is not a multiple of {e.validator_value}.",
        f"multiple of {e.validator_value}",
        e.instance,
    ),
    "minItems": _len_spec("openapi_min_items", "Array", "<", "minItems", list),
    "maxItems": _len_spec("openapi_max_items", "Array", ">", "maxItems", list),
    "uniqueItems": lambda e, p: (
        "openapi_unique_items",
        f"Array at {p} contains duplicate items (uniqueItems=true).",
        "unique items",
        e.instance,
    ),
    "minProperties": _len_spec("openapi_min_properties", "Object", "<", "minProperties", dict),
    "maxProperties": _len_spec("openapi_max_properties", "Object", ">", "maxProperties", dict),
    "dependentRequired": lambda e, p: (
        "openapi_dependent_required",
        f"Dependent required property missing at {p}: {e.message}",
        e.validator_value,
        sorted(e.instance.keys()) if isinstance(e.instance, dict) else e.instance,
    ),
    "contains": lambda e, p: (
        "openapi_contains",
        f"Array contains constraint failed at {p}: {e.message}",
        e.validator_value,
        e.instance,
    ),
    "minContains": lambda e, p: (
        "openapi_contains",
        f"Array contains constraint failed at {p}: {e.message}",
        e.validator_value,
        e.instance,
    ),
    "maxContains": lambda e, p: (
        "openapi_contains",
        f"Array contains constraint failed at {p}: {e.message}",
        e.validator_value,
        e.instance,
    ),
    "readOnly": lambda e, p: (
        "openapi_read_only",
        f"Read-only property at {p} must not be sent in requests.",
        "omitted in request",
        e.instance,
    ),
    "writeOnly": lambda e, p: (
        "openapi_write_only",
        f"Write-only property at {p} must not be returned in responses.",
        "omitted in response",
        e.instance,
    ),
}


def _error_to_violations(
    error: Any, *, endpoint: str, method: str, root_path: str
) -> list[ContractViolation]:
    """Convert a `jsonschema.ValidationError` into one or more Reinwright `ContractViolation`s."""
    validator_name = getattr(error, "validator", None)
    full_path = _format_json_path(root_path, error.absolute_path)

    spec_fn = _ERROR_SPECS.get(validator_name) if isinstance(validator_name, str) else None
    if spec_fn is not None:
        kind, msg, expected, actual = spec_fn(error, full_path)
        return [
            ContractViolation(
                kind=kind,
                endpoint=endpoint,
                method=method,
                path=full_path,
                message=msg,
                expected=expected,
                actual=actual,
            )
        ]

    results: list[ContractViolation] = []
    if validator_name in {"anyOf", "oneOf"}:
        emitted: set[tuple[str, str]] = set()
        for sub in _collect_unresolved_from_context(error):
            sub_path = _format_json_path(root_path, sub.absolute_path)
            key = (sub_path, str(sub.validator_value))
            if key not in emitted:
                emitted.add(key)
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
    if id(doc) not in resolver.normalized_doc_cache:
        resolver.normalized_doc_cache[id(doc)] = _normalize_openapi_schema(doc)
    return resolver.normalized_doc_cache[id(doc)]


def _build_doc_uri(resolver: _RefResolver, doc: Any, doc_dir: Path | None) -> str:
    dir_prefix = ""
    if resolver.spec_base_dir is not None and doc_dir is not None:
        try:
            rel = doc_dir.resolve().relative_to(resolver.spec_base_dir).as_posix().strip("/")
            if rel and rel != ".":
                dir_prefix = f"{rel}/"
        except ValueError:
            pass
    return f"{_SYNTHETIC_SPEC_PREFIX}{dir_prefix}__doc_{id(doc)}__.json"


def _register_component_resources(
    norm_doc: Any, registry: Any, resource_cls: Any, draft202012_spec: Any
) -> tuple[Any, dict[str, dict[str, Any]]]:
    """Register in-memory `$id` subschemas and `$anchor` targets in `components.schemas`."""
    anchors: dict[str, dict[str, Any]] = {}
    components = norm_doc.get("components") if isinstance(norm_doc, dict) else None
    schemas = components.get("schemas") if isinstance(components, dict) else None
    if not isinstance(schemas, dict):
        return registry, anchors

    def _walk(node: Any) -> None:
        nonlocal registry
        if not isinstance(node, dict):
            return
        sub_id = node.get("$id")
        if isinstance(sub_id, str) and sub_id:
            registry = registry.with_resource(
                sub_id, resource_cls.from_contents(node, default_specification=draft202012_spec)
            )
            return
        anchor = node.get("$anchor")
        if isinstance(anchor, str) and anchor:
            anchors.setdefault(anchor, node)
        for key, val in node.items():
            if key in _LITERAL_VALUE_KEYS:
                continue
            if isinstance(val, dict):
                _walk(val)
            elif isinstance(val, list):
                for item in val:
                    if isinstance(item, dict):
                        _walk(item)

    for comp_schema in schemas.values():
        _walk(comp_schema)
    return registry, anchors


def validate_schema(
    resolver: _RefResolver,
    *,
    value: Any,
    schema: Any,
    endpoint: str,
    method: str,
    json_path: str,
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
                message=f"Maximum OpenAPI validation recursion depth ({_MAX_VALIDATION_DEPTH}) exceeded at {json_path}.",
                expected=f"depth <= {_MAX_VALIDATION_DEPTH}",
                actual=exceeded,
            )
        ]
    if isinstance(schema, bool):
        return (
            []
            if schema
            else [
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
        )
    if not isinstance(schema, dict):
        return []

    js_types, ref_types = _import_jsonschema()
    draft202012_cls, format_checker_cls, validation_error_cls, validators_mod = js_types
    registry_cls, resource_cls, draft202012_spec, unresolvable_cls = ref_types
    validator_cls, format_checker = _build_validator_class(
        draft202012_cls, format_checker_cls, validation_error_cls, validators_mod, unresolvable_cls
    )

    active_doc = resolver.spec if doc is None else doc
    active_dir = resolver.spec_base_dir if doc is None and doc_dir is None else doc_dir
    doc_uri = _build_doc_uri(resolver, active_doc, active_dir)
    norm_doc, norm_schema = (
        _get_normalized_doc(resolver, active_doc),
        _normalize_openapi_schema(schema),
    )
    state = _ValidationRunState(direction=direction)

    def _retrieve(uri: str) -> Any:
        if not uri.startswith(_SYNTHETIC_SPEC_PREFIX):
            is_remote = (
                "://" in uri and not uri.startswith("http://reinwright-local.invalid/")
            ) or uri.lower().startswith(_EXTERNAL_SCHEME_PREFIXES)
            err = (
                f"Remote or URI-scheme external OpenAPI $ref is not resolvable offline: {uri!r}."
                if is_remote
                else f"External OpenAPI $ref escapes spec_base_dir: {uri!r}."
            )
            state.retrieve_errors[uri] = err
            raise LookupError(err)
        ext_doc, _ext_dir, load_err = resolver.load_external_doc(
            uri[len(_SYNTHETIC_SPEC_PREFIX) :], resolver.spec_base_dir
        )
        if load_err is not None:
            state.retrieve_errors[uri] = load_err
            raise LookupError(load_err)
        return resource_cls.from_contents(
            _get_normalized_doc(resolver, ext_doc), default_specification=draft202012_spec
        )

    schema_id = norm_schema.get("$id")
    schema_uri = (
        schema_id
        if isinstance(schema_id, str) and schema_id
        else f"{doc_uri[:-5]}__schema_{id(norm_schema)}__.json"
    )
    registry = (
        registry_cls(retrieve=_retrieve)
        .with_resource(
            doc_uri, resource_cls.from_contents(norm_doc, default_specification=draft202012_spec)
        )
        .with_resource(
            schema_uri,
            resource_cls.from_contents(norm_schema, default_specification=draft202012_spec),
        )
    )
    registry, state.doc_anchors = _register_component_resources(
        norm_doc, registry, resource_cls, draft202012_spec
    )
    state.schema_resolver = registry.resolver(base_uri=schema_uri)
    state.doc_resolver = registry.resolver(base_uri=doc_uri)
    validator = validator_cls(norm_schema, registry=registry, format_checker=format_checker).evolve(
        _resolver=registry.resolver(
            base_uri=schema_id if isinstance(schema_id, str) and schema_id else doc_uri
        )
    )

    token = _VALIDATION_STATE.set(state)
    violations: list[ContractViolation] = []
    try:
        for err in validator.iter_errors(value):
            violations.extend(
                _error_to_violations(err, endpoint=endpoint, method=method, root_path=json_path)
            )
    finally:
        _VALIDATION_STATE.reset(token)
    return violations
