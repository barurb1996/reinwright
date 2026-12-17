"""Deterministic JSON schema inference and breaking-change drift detection."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any, Literal
from urllib.parse import urlsplit

from reinwright.types import NetworkRecord, SchemaDriftItem

_VERSION_SEGMENT_RE = re.compile(
    r"^v\d+(?:\.\d+)*(?:(?:alpha|beta|rc)\d*)?$",
    re.IGNORECASE,
)
_NUMERIC_ID_RE = re.compile(r"^\d+$")
_UUID_RE = re.compile(
    r"^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$"
)
_HEX_24_PLUS_RE = re.compile(r"^[0-9a-fA-F]{24,}$")
_HEX_16_WITH_DIGIT_RE = re.compile(r"^(?=.*\d)[0-9a-fA-F]{16,}$")
_LONG_ALNUM_ID_RE = re.compile(r"^(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9]{12,}$")
_PREFIXED_ID_RE = re.compile(r"^([A-Za-z]{1,12})([-_])(.+)$")
_ALNUM_WITH_DIGIT_RE = re.compile(r"^(?=.*\d)[A-Za-z0-9]+$")
_MULTI_NUMERIC_RE = re.compile(r"^\d+(?:[-_]\d+)+$")


def _is_dynamic_path_segment(segment: str) -> bool:
    """Return True when a single URL path segment looks like a dynamic resource ID."""
    if not segment:
        return False
    # Preserve already-parameterized segments such as `{id}` or `:id`.
    if (segment.startswith("{") and segment.endswith("}") and len(segment) > 2) or (
        segment.startswith(":") and len(segment) > 1
    ):
        return False
    # Preserve API version prefixes (v1, v2, v1.0, v2beta1, etc.).
    if _VERSION_SEGMENT_RE.match(segment):
        return False
    # Numeric IDs (e.g. 42, 9821)
    if _NUMERIC_ID_RE.match(segment):
        return True
    # Standard UUIDs (e.g. 550e8400-e29b-41d4-a716-446655440000)
    if _UUID_RE.match(segment):
        return True
    # Hex object IDs (e.g. 24-char Mongo ObjectId, 32-char compact UUID, SHA digests)
    if _HEX_24_PLUS_RE.match(segment) or _HEX_16_WITH_DIGIT_RE.match(segment):
        return True
    # Long unprefixed opaque IDs (e.g. ULIDs, nanoids >= 12 mixed alnum chars)
    if _LONG_ALNUM_ID_RE.match(segment):
        return True

    # Prefixed opaque IDs (e.g. ord-101, usr_abc123, inv_01J9XYZ, cus_NffrFeUfNV2Hib)
    # while preserving kebab-case / snake_case endpoint words (health-check, user-profile).
    prefix_match = _PREFIXED_ID_RE.match(segment)
    if prefix_match is not None:
        prefix, sep, tail = prefix_match.groups()
        if _VERSION_SEGMENT_RE.match(tail):
            return False
        if _NUMERIC_ID_RE.match(tail):
            return True
        if _UUID_RE.match(tail):
            return True
        if _MULTI_NUMERIC_RE.match(tail):
            return True
        if _ALNUM_WITH_DIGIT_RE.match(tail):
            return True
        if len(prefix) <= 6 and ("-" in tail or "_" in tail):
            tail_parts = re.split(r"[-_]", tail)
            if tail_parts and any(
                (_NUMERIC_ID_RE.match(part) or _ALNUM_WITH_DIGIT_RE.match(part))
                and not _VERSION_SEGMENT_RE.match(part)
                for part in tail_parts
            ):
                return True
        if (
            sep == "_"
            and 2 <= len(prefix) <= 5
            and prefix.islower()
            and len(tail) >= 10
            and tail.isalpha()
            and sum(ch.isupper() for ch in tail) >= 2
            and sum(ch.islower() for ch in tail) >= 2
        ):
            return True

    return False


def normalize_endpoint_path(url_or_path: str) -> str:
    """Deterministically normalize dynamic ID path segments to `{id}`.

    Preserves static version prefixes (`v1`, `v2`, `api`) and normal words
    (including kebab-case / snake_case names such as `health-check` or `user-profile`)
    while collapsing numeric IDs, UUIDs, hex object IDs, and prefixed opaque IDs.
    """
    raw_path = urlsplit(url_or_path).path if url_or_path else "/"
    if not raw_path or raw_path == "/":
        return "/"
    segments = [seg for seg in raw_path.split("/") if seg]
    if not segments:
        return "/"
    normalized = ["{id}" if _is_dynamic_path_segment(seg) else seg for seg in segments]
    return "/" + "/".join(normalized)


def _type_set(schema: dict[str, Any]) -> set[str]:
    raw_type = schema.get("type")
    types: set[str] = set()
    if isinstance(raw_type, str):
        types.add(raw_type)
    elif isinstance(raw_type, list):
        types.update(t for t in raw_type if isinstance(t, str))
    if schema.get("nullable") is True:
        types.add("null")
    return types


def _format_type_value(types: set[str]) -> str | list[str] | None:
    if not types:
        return None
    if len(types) == 1:
        return next(iter(types))
    return sorted(types)


def _merge_schemas(first: dict[str, Any], second: dict[str, Any]) -> dict[str, Any]:
    if not first:
        return dict(second)
    if not second:
        return dict(first)
    if first == second:
        return dict(first)

    t1 = _type_set(first)
    t2 = _type_set(second)
    combined_types = t1 | t2

    merged: dict[str, Any] = {}
    formatted_type = _format_type_value(combined_types)
    if formatted_type is not None:
        merged["type"] = formatted_type

    if "object" in t1 and "object" in t2:
        raw_p1 = first.get("properties")
        raw_p2 = second.get("properties")
        props1: dict[str, Any] = raw_p1 if isinstance(raw_p1, dict) else {}
        props2: dict[str, Any] = raw_p2 if isinstance(raw_p2, dict) else {}
        all_keys = sorted(set(props1.keys()) | set(props2.keys()))
        merged_props: dict[str, Any] = {}
        for key in all_keys:
            if key in props1 and key in props2:
                merged_props[key] = _merge_schemas(props1[key], props2[key])
            elif key in props1:
                merged_props[key] = dict(props1[key])
            else:
                merged_props[key] = dict(props2[key])
        merged["properties"] = merged_props

        req1 = set(first.get("required", []))
        req2 = set(second.get("required", []))
        merged["required"] = sorted(req1 & req2)
    elif "object" in combined_types:
        obj_source = first if "object" in t1 else second
        if isinstance(obj_source.get("properties"), dict):
            merged["properties"] = dict(obj_source["properties"])
        if isinstance(obj_source.get("required"), list):
            merged["required"] = list(obj_source["required"])

    if "array" in t1 and "array" in t2:
        raw_i1 = first.get("items")
        raw_i2 = second.get("items")
        items1: dict[str, Any] = raw_i1 if isinstance(raw_i1, dict) else {}
        items2: dict[str, Any] = raw_i2 if isinstance(raw_i2, dict) else {}
        merged["items"] = _merge_schemas(items1, items2)
    elif "array" in combined_types:
        arr_source = first if "array" in t1 else second
        if isinstance(arr_source.get("items"), dict):
            merged["items"] = dict(arr_source["items"])

    return merged


def infer_json_schema(payload: Any) -> dict[str, Any]:
    """Deterministically infer a JSON Schema from a Python/JSON payload."""
    if payload is None:
        return {"type": "null"}
    if isinstance(payload, bool):
        return {"type": "boolean"}
    if isinstance(payload, int):
        return {"type": "integer"}
    if isinstance(payload, float):
        return {"type": "number"}
    if isinstance(payload, str):
        return {"type": "string"}
    if isinstance(payload, list):
        if not payload:
            return {"type": "array", "items": {}}
        item_schema = infer_json_schema(payload[0])
        for elem in payload[1:]:
            item_schema = _merge_schemas(item_schema, infer_json_schema(elem))
        return {"type": "array", "items": item_schema}
    if isinstance(payload, dict):
        properties = {str(k): infer_json_schema(v) for k, v in sorted(payload.items())}
        required = sorted(str(k) for k in payload)
        return {
            "type": "object",
            "properties": properties,
            "required": required,
        }
    return {"type": "string"}


def snapshot_traffic_schemas(records: Sequence[NetworkRecord]) -> dict[str, dict[str, Any]]:
    """Infer and merge response JSON schemas per normalized `METHOD /path` from network traffic."""
    snapshots: dict[str, dict[str, Any]] = {}
    for record in records:
        if record.failed:
            continue
        if record.status is not None and record.status >= 400:
            continue
        path = normalize_endpoint_path(record.url)
        key = f"{record.method.upper()} {path}"
        inferred = infer_json_schema(record.response_body)
        if key in snapshots:
            snapshots[key] = _merge_schemas(snapshots[key], inferred)
        else:
            snapshots[key] = inferred
    return snapshots


def _split_endpoint_key(key: str) -> tuple[str, str]:
    parts = key.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].isalpha():
        return parts[0].upper(), parts[1]
    return "", key


def _normalize_endpoint_key(key: str) -> str:
    method, raw_path = _split_endpoint_key(key)
    if method:
        return f"{method} {normalize_endpoint_path(raw_path)}"
    if raw_path.startswith("/") or "://" in raw_path:
        return normalize_endpoint_path(raw_path)
    return key


def _normalize_endpoint_map(mapping: dict[str, Any]) -> dict[str, dict[str, Any]]:
    normalized: dict[str, dict[str, Any]] = {}
    for key, value in mapping.items():
        norm_key = _normalize_endpoint_key(key)
        schema = dict(value) if isinstance(value, dict) else {}
        if norm_key in normalized:
            merged = _merge_schemas(normalized[norm_key], schema)
            normalized[norm_key] = merged
        else:
            normalized[norm_key] = schema
    return normalized


def _is_single_schema(mapping: dict[str, Any]) -> bool:
    if not mapping:
        return False
    if any(" " in k or k.startswith("/") for k in mapping):
        return False
    return bool({"type", "properties", "items"} & set(mapping.keys()))


def _diff_schemas(
    *,
    endpoint: str,
    method: str,
    field_path: str,
    baseline: dict[str, Any],
    current: dict[str, Any],
    direction: Literal["response", "request"] = "response",
) -> list[SchemaDriftItem]:
    if direction not in {"response", "request"}:
        raise ValueError(f"direction must be 'response' or 'request', got {direction!r}")

    items: list[SchemaDriftItem] = []

    base_types = _type_set(baseline)
    curr_types = _type_set(current)
    if base_types and curr_types and base_types != curr_types:
        # For responses (covariant): narrowing (e.g. ["string", "null"] -> "string") is
        # non-breaking for consumers; widening or changing to an incompatible type is breaking.
        # For requests (contravariant): widening accepted types is non-breaking for clients;
        # narrowing or changing to an incompatible type is breaking.
        if direction == "response":
            is_breaking = not curr_types.issubset(base_types)
        else:
            is_breaking = not base_types.issubset(curr_types)
        items.append(
            SchemaDriftItem(
                endpoint=endpoint,
                method=method,
                change_type="type_changed",
                field_path=field_path,
                breaking=is_breaking,
                previous=_format_type_value(base_types),
                current=_format_type_value(curr_types),
                message=(
                    f"Type changed at {field_path} from {_format_type_value(base_types)!r} "
                    f"to {_format_type_value(curr_types)!r}."
                ),
            )
        )
        if is_breaking and ("object" not in base_types or "object" not in curr_types):
            return items

    raw_bp = baseline.get("properties")
    raw_cp = current.get("properties")
    base_props: dict[str, Any] = raw_bp if isinstance(raw_bp, dict) else {}
    curr_props: dict[str, Any] = raw_cp if isinstance(raw_cp, dict) else {}
    base_req = (
        set(baseline.get("required", [])) if isinstance(baseline.get("required"), list) else set()
    )
    curr_req = (
        set(current.get("required", [])) if isinstance(current.get("required"), list) else set()
    )

    for prop in sorted(base_props.keys()):
        prop_path = f"{field_path}.{prop}"
        if prop not in curr_props:
            items.append(
                SchemaDriftItem(
                    endpoint=endpoint,
                    method=method,
                    change_type="field_removed",
                    field_path=prop_path,
                    breaking=True,
                    previous=base_props[prop],
                    current=None,
                    message=f"Field {prop_path} was removed.",
                )
            )
            continue

        if prop not in base_req and prop in curr_req:
            # Response: optional -> always present is additive/safer (non-breaking).
            # Request: optional -> required breaks clients that omit the field (breaking).
            items.append(
                SchemaDriftItem(
                    endpoint=endpoint,
                    method=method,
                    change_type="field_became_required",
                    field_path=prop_path,
                    breaking=(direction == "request"),
                    previous=False,
                    current=True,
                    message=f"Field {prop_path} became required.",
                )
            )
        elif prop in base_req and prop not in curr_req:
            # Response: always present -> optional breaks consumers expecting it (breaking).
            # Request: required -> optional is relaxed/compatible (non-breaking).
            items.append(
                SchemaDriftItem(
                    endpoint=endpoint,
                    method=method,
                    change_type="field_became_optional",
                    field_path=prop_path,
                    breaking=(direction == "response"),
                    previous=True,
                    current=False,
                    message=f"Field {prop_path} became optional.",
                )
            )

        if isinstance(base_props[prop], dict) and isinstance(curr_props[prop], dict):
            items.extend(
                _diff_schemas(
                    endpoint=endpoint,
                    method=method,
                    field_path=prop_path,
                    baseline=base_props[prop],
                    current=curr_props[prop],
                    direction=direction,
                )
            )

    for prop in sorted(curr_props.keys()):
        if prop in base_props:
            continue
        prop_path = f"{field_path}.{prop}"
        is_req = prop in curr_req
        if direction == "response":
            # Additive fields in responses are always non-breaking for consumers.
            items.append(
                SchemaDriftItem(
                    endpoint=endpoint,
                    method=method,
                    change_type="field_added",
                    field_path=prop_path,
                    breaking=False,
                    previous=None,
                    current=curr_props[prop],
                    message=f"New field {prop_path} added.",
                )
            )
        else:
            items.append(
                SchemaDriftItem(
                    endpoint=endpoint,
                    method=method,
                    change_type="required_field_added" if is_req else "field_added",
                    field_path=prop_path,
                    breaking=is_req,
                    previous=None,
                    current=curr_props[prop],
                    message=(
                        f"New required field {prop_path} added."
                        if is_req
                        else f"New optional field {prop_path} added."
                    ),
                )
            )

    base_items = baseline.get("items")
    curr_items = current.get("items")
    # Skip array item diff when either side observed only empty arrays (`items == {}`),
    # preventing false `field_removed` / `required_field_added` drift when no elements were sampled.
    if isinstance(base_items, dict) and isinstance(curr_items, dict) and base_items and curr_items:
        items.extend(
            _diff_schemas(
                endpoint=endpoint,
                method=method,
                field_path=f"{field_path}[]",
                baseline=base_items,
                current=curr_items,
                direction=direction,
            )
        )

    return items


def detect_schema_drift(
    baseline: dict[str, Any],
    current: dict[str, Any],
    *,
    direction: Literal["response", "request"] = "response",
) -> list[SchemaDriftItem]:
    """Compare baseline and current traffic schemas to detect breaking and non-breaking drift.

    Args:
        baseline: Baseline endpoint-to-schema mapping or single JSON Schema dict.
        current: Current endpoint-to-schema mapping or single JSON Schema dict.
        direction: Schema direction (`"response"` default for HTTP response payloads,
            or `"request"` for HTTP request payloads).
    """
    if direction not in {"response", "request"}:
        raise ValueError(f"direction must be 'response' or 'request', got {direction!r}")

    if _is_single_schema(baseline) or _is_single_schema(current):
        return _diff_schemas(
            endpoint="",
            method="",
            field_path="$",
            baseline=baseline,
            current=current,
            direction=direction,
        )

    norm_baseline = _normalize_endpoint_map(baseline)
    norm_current = _normalize_endpoint_map(current)

    drift: list[SchemaDriftItem] = []
    for key in sorted(norm_baseline.keys()):
        method, endpoint = _split_endpoint_key(key)
        if key not in norm_current:
            drift.append(
                SchemaDriftItem(
                    endpoint=endpoint,
                    method=method,
                    change_type="endpoint_removed",
                    field_path="$",
                    breaking=True,
                    previous=norm_baseline[key],
                    current=None,
                    message=f"Endpoint {key} was removed from current traffic.",
                )
            )
            continue
        base_schema = norm_baseline[key]
        curr_schema = norm_current[key]
        drift.extend(
            _diff_schemas(
                endpoint=endpoint,
                method=method,
                field_path="$",
                baseline=base_schema,
                current=curr_schema,
                direction=direction,
            )
        )

    for key in sorted(norm_current.keys()):
        if key in norm_baseline:
            continue
        method, endpoint = _split_endpoint_key(key)
        drift.append(
            SchemaDriftItem(
                endpoint=endpoint,
                method=method,
                change_type="endpoint_added",
                field_path="$",
                breaking=False,
                previous=None,
                current=norm_current[key],
                message=f"New endpoint {key} observed in current traffic.",
            )
        )

    return drift
