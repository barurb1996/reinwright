"""Deterministic JSON schema inference and breaking-change drift detection."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from urllib.parse import urlsplit

from reinwright.types import NetworkRecord, SchemaDriftItem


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
        props1 = first.get("properties") if isinstance(first.get("properties"), dict) else {}
        props2 = second.get("properties") if isinstance(second.get("properties"), dict) else {}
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
        items1 = first.get("items") if isinstance(first.get("items"), dict) else {}
        items2 = second.get("items") if isinstance(second.get("items"), dict) else {}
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
    """Infer and merge response JSON schemas per `METHOD /path` from network traffic."""
    snapshots: dict[str, dict[str, Any]] = {}
    for record in records:
        if record.failed:
            continue
        if record.status is not None and record.status >= 400:
            continue
        path = urlsplit(record.url).path or "/"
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
) -> list[SchemaDriftItem]:
    items: list[SchemaDriftItem] = []

    base_types = _type_set(baseline)
    curr_types = _type_set(current)
    if base_types and curr_types and base_types != curr_types:
        # Narrowing (e.g. ["string", "null"] -> "string") is non-breaking for consumers;
        # widening or changing to an incompatible type is breaking.
        is_breaking = not curr_types.issubset(base_types)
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

    base_props = baseline.get("properties") if isinstance(baseline.get("properties"), dict) else {}
    curr_props = current.get("properties") if isinstance(current.get("properties"), dict) else {}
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
            items.append(
                SchemaDriftItem(
                    endpoint=endpoint,
                    method=method,
                    change_type="field_became_required",
                    field_path=prop_path,
                    breaking=True,
                    previous=False,
                    current=True,
                    message=f"Field {prop_path} became required.",
                )
            )
        elif prop in base_req and prop not in curr_req:
            items.append(
                SchemaDriftItem(
                    endpoint=endpoint,
                    method=method,
                    change_type="field_became_optional",
                    field_path=prop_path,
                    breaking=False,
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
                )
            )

    for prop in sorted(curr_props.keys()):
        if prop in base_props:
            continue
        prop_path = f"{field_path}.{prop}"
        is_req = prop in curr_req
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
    if isinstance(base_items, dict) and isinstance(curr_items, dict) and (base_items or curr_items):
        items.extend(
            _diff_schemas(
                endpoint=endpoint,
                method=method,
                field_path=f"{field_path}[]",
                baseline=base_items,
                current=curr_items,
            )
        )

    return items


def detect_schema_drift(
    baseline: dict[str, Any],
    current: dict[str, Any],
) -> list[SchemaDriftItem]:
    """Compare baseline and current traffic schemas to detect breaking and non-breaking drift."""
    if _is_single_schema(baseline) or _is_single_schema(current):
        return _diff_schemas(
            endpoint="",
            method="",
            field_path="$",
            baseline=baseline,
            current=current,
        )

    drift: list[SchemaDriftItem] = []
    for key in sorted(baseline.keys()):
        method, endpoint = _split_endpoint_key(key)
        if key not in current:
            drift.append(
                SchemaDriftItem(
                    endpoint=endpoint,
                    method=method,
                    change_type="endpoint_removed",
                    field_path="$",
                    breaking=True,
                    previous=baseline[key],
                    current=None,
                    message=f"Endpoint {key} was removed from current traffic.",
                )
            )
            continue
        base_schema = baseline[key] if isinstance(baseline[key], dict) else {}
        curr_schema = current[key] if isinstance(current[key], dict) else {}
        drift.extend(
            _diff_schemas(
                endpoint=endpoint,
                method=method,
                field_path="$",
                baseline=base_schema,
                current=curr_schema,
            )
        )

    for key in sorted(current.keys()):
        if key in baseline:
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
                current=current[key],
                message=f"New endpoint {key} observed in current traffic.",
            )
        )

    return drift
