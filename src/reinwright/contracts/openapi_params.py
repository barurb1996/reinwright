"""OpenAPI path, query, header parameter and media-type validation helpers."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from reinwright.contracts.openapi_loader import _RefResolver, _unresolved_ref_violation
from reinwright.contracts.openapi_schema import validate_schema
from reinwright.types import ContractViolation


def _get_header_ci(headers: Mapping[str, str] | None, target: str) -> str | None:
    """Case-insensitive header lookup."""
    if not headers:
        return None
    lower_target = target.lower()
    for name, val in headers.items():
        if name.lower() == lower_target:
            return val
    return None


def _pick_json_content_schema(content: Any) -> dict[str, Any] | None:
    """Select the JSON or wildcard schema from an OpenAPI `content` map."""
    if not isinstance(content, dict) or not content:
        return None
    if "application/json" in content and isinstance(content["application/json"], dict):
        schema = content["application/json"].get("schema")
        if isinstance(schema, dict):
            return schema
    for media_type, media_obj in content.items():
        if "json" in media_type.lower() and isinstance(media_obj, dict):
            schema = media_obj.get("schema")
            if isinstance(schema, dict):
                return schema
    if "*/*" in content and isinstance(content["*/*"], dict):
        schema = content["*/*"].get("schema")
        if isinstance(schema, dict):
            return schema
    return None


def _match_content_media_type(
    content: Any,
    content_type_header: str,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Match an observed HTTP ``Content-Type`` header against an OpenAPI ``content`` map.

    Returns ``(matched, normalized_media_type, matched_schema_or_none)``.
    """
    media_type = content_type_header.split(";", 1)[0].strip().lower()
    if not media_type or not isinstance(content, dict) or not content:
        return True, media_type, _pick_json_content_schema(content)

    normalized_map: dict[str, Any] = {
        str(k).split(";", 1)[0].strip().lower(): v for k, v in content.items()
    }

    matched_obj: Any = None
    matched = False
    if media_type in normalized_map:
        matched = True
        matched_obj = normalized_map[media_type]
    else:
        main_type, sep, _ = media_type.partition("/")
        wildcard = f"{main_type}/*" if sep else ""
        if wildcard and wildcard in normalized_map:
            matched = True
            matched_obj = normalized_map[wildcard]
        elif "*/*" in normalized_map:
            matched = True
            matched_obj = normalized_map["*/*"]

    if not matched:
        return False, media_type, None
    if isinstance(matched_obj, dict):
        schema = matched_obj.get("schema")
        if isinstance(schema, dict):
            return True, media_type, schema
    return True, media_type, None


def _coerce_param_value(raw_val: str, resolved_schema: dict[str, Any]) -> Any:
    """Coerce a URL/header string parameter value according to its OpenAPI schema type."""
    raw_type = resolved_schema.get("type")
    if isinstance(raw_type, list):
        candidates = [t for t in raw_type if isinstance(t, str) and t != "null"]
        expected_type = candidates[0] if candidates else ""
    elif isinstance(raw_type, str):
        expected_type = raw_type
    else:
        expected_type = ""

    if expected_type == "integer":
        try:
            return int(raw_val)
        except ValueError:
            return raw_val
    if expected_type == "number":
        try:
            return float(raw_val)
        except ValueError:
            return raw_val
    if expected_type == "boolean":
        low = raw_val.lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return raw_val


def _collect_declared_parameters(
    resolver: _RefResolver,
    *,
    template: str,
    method: str,
    path_item: dict[str, Any],
    operation: dict[str, Any],
    path_doc: Any,
    path_doc_dir: Path | None,
    op_doc: Any,
    op_doc_dir: Path | None,
) -> tuple[
    dict[tuple[str, str], tuple[dict[str, Any], Any, Path | None]],
    list[ContractViolation],
]:
    """Merge path-item and operation-level OpenAPI parameters, resolving `$ref` entries."""
    violations: list[ContractViolation] = []
    combined_params: dict[tuple[str, str], tuple[dict[str, Any], Any, Path | None]] = {}
    for source_list, src_doc, src_dir in (
        (path_item.get("parameters"), path_doc, path_doc_dir),
        (operation.get("parameters"), op_doc, op_doc_dir),
    ):
        if not isinstance(source_list, list):
            continue
        for raw_param in source_list:
            param_res = resolver.resolve_ref(raw_param, doc=src_doc, doc_dir=src_dir)
            if param_res.error is not None:
                violations.append(
                    _unresolved_ref_violation(
                        endpoint=template,
                        method=method,
                        json_path="parameters",
                        res=param_res,
                    )
                )
                continue
            param = param_res.node
            if (
                isinstance(param, dict)
                and param.get("in") in {"path", "query", "header"}
                and isinstance(param.get("name"), str)
            ):
                loc = str(param["in"])
                raw_name = param["name"]
                dedup_name = raw_name.lower() if loc == "header" else raw_name
                combined_params[(loc, dedup_name)] = (param, param_res.doc, param_res.doc_dir)
    return combined_params, violations


def _validate_path_parameter(
    resolver: _RefResolver,
    *,
    template: str,
    method: str,
    name: str,
    json_path: str,
    schema: Any,
    param_doc: Any,
    param_dir: Path | None,
    path_params: dict[str, str],
) -> list[ContractViolation]:
    if name not in path_params or not isinstance(schema, dict):
        return []
    raw_val = path_params[name]
    schema_res = resolver.resolve_ref(schema, doc=param_doc, doc_dir=param_dir)
    if schema_res.error is not None:
        return [
            _unresolved_ref_violation(
                endpoint=template,
                method=method,
                json_path=json_path,
                res=schema_res,
            )
        ]
    resolved_schema = schema_res.node
    if schema_res.cycle_detected or not isinstance(resolved_schema, dict):
        return []
    coerced = _coerce_param_value(raw_val, resolved_schema)
    return validate_schema(
        resolver,
        value=coerced,
        schema=resolved_schema,
        endpoint=template,
        method=method,
        json_path=json_path,
        seen_refs=schema_res.seen_refs,
        doc=schema_res.doc,
        doc_dir=schema_res.doc_dir,
        depth=0,
    )


def _validate_query_parameter(
    resolver: _RefResolver,
    *,
    template: str,
    method: str,
    name: str,
    is_required: bool,
    json_path: str,
    schema: Any,
    param_doc: Any,
    param_dir: Path | None,
    parsed_query: dict[str, list[str]],
) -> list[ContractViolation]:
    if name not in parsed_query:
        if is_required:
            return [
                ContractViolation(
                    kind="openapi_missing_query_param",
                    endpoint=template,
                    method=method,
                    path=json_path,
                    message=(f"Missing required query parameter {name!r} for {method} {template}."),
                    expected=name,
                    actual=sorted(parsed_query.keys()),
                )
            ]
        return []
    if not isinstance(schema, dict):
        return []
    schema_res = resolver.resolve_ref(schema, doc=param_doc, doc_dir=param_dir)
    if schema_res.error is not None:
        return [
            _unresolved_ref_violation(
                endpoint=template,
                method=method,
                json_path=json_path,
                res=schema_res,
            )
        ]
    resolved_schema = schema_res.node
    if schema_res.cycle_detected or not isinstance(resolved_schema, dict):
        return []

    raw_values = parsed_query[name]
    schema_type = resolved_schema.get("type")
    is_array = schema_type == "array" or (isinstance(schema_type, list) and "array" in schema_type)
    if is_array:
        items_schema = resolved_schema.get("items")
        items_resolved: dict[str, Any] = {}
        if isinstance(items_schema, dict):
            item_res = resolver.resolve_ref(
                items_schema,
                seen_refs=schema_res.seen_refs,
                doc=schema_res.doc,
                doc_dir=schema_res.doc_dir,
            )
            if item_res.error is None and isinstance(item_res.node, dict):
                items_resolved = item_res.node
        if any(v == "[REDACTED]" for v in raw_values):
            return []
        coerced_list = [
            _coerce_param_value(v, items_resolved) if items_resolved else v for v in raw_values
        ]
        return validate_schema(
            resolver,
            value=coerced_list,
            schema=resolved_schema,
            endpoint=template,
            method=method,
            json_path=json_path,
            seen_refs=schema_res.seen_refs,
            doc=schema_res.doc,
            doc_dir=schema_res.doc_dir,
            depth=0,
        )

    raw_val = raw_values[0]
    if raw_val == "[REDACTED]":
        return []
    coerced = _coerce_param_value(raw_val, resolved_schema)
    return validate_schema(
        resolver,
        value=coerced,
        schema=resolved_schema,
        endpoint=template,
        method=method,
        json_path=json_path,
        seen_refs=schema_res.seen_refs,
        doc=schema_res.doc,
        doc_dir=schema_res.doc_dir,
        depth=0,
    )


def _validate_header_parameter(
    resolver: _RefResolver,
    *,
    template: str,
    method: str,
    name: str,
    is_required: bool,
    json_path: str,
    schema: Any,
    param_doc: Any,
    param_dir: Path | None,
    lowered_headers: dict[str, str],
    request_headers: Mapping[str, str] | None,
) -> list[ContractViolation]:
    lower_name = name.lower()
    if lower_name not in lowered_headers:
        if is_required:
            return [
                ContractViolation(
                    kind="openapi_missing_header_param",
                    endpoint=template,
                    method=method,
                    path=json_path,
                    message=(
                        f"Missing required header parameter {name!r} for {method} {template}."
                    ),
                    expected=name,
                    actual=sorted((request_headers or {}).keys()),
                )
            ]
        return []
    raw_val = lowered_headers[lower_name]
    if raw_val == "[REDACTED]" or not isinstance(schema, dict):
        return []
    schema_res = resolver.resolve_ref(schema, doc=param_doc, doc_dir=param_dir)
    if schema_res.error is not None:
        return [
            _unresolved_ref_violation(
                endpoint=template,
                method=method,
                json_path=json_path,
                res=schema_res,
            )
        ]
    resolved_schema = schema_res.node
    if schema_res.cycle_detected or not isinstance(resolved_schema, dict):
        return []
    coerced = _coerce_param_value(raw_val, resolved_schema)
    return validate_schema(
        resolver,
        value=coerced,
        schema=resolved_schema,
        endpoint=template,
        method=method,
        json_path=json_path,
        seen_refs=schema_res.seen_refs,
        doc=schema_res.doc,
        doc_dir=schema_res.doc_dir,
        depth=0,
    )


def validate_parameters(
    resolver: _RefResolver,
    *,
    template: str,
    method: str,
    url_or_path: str,
    path_item: dict[str, Any],
    operation: dict[str, Any],
    path_params: dict[str, str],
    request_headers: Mapping[str, str] | None = None,
    path_doc: Any = None,
    path_doc_dir: Path | None = None,
    op_doc: Any = None,
    op_doc_dir: Path | None = None,
) -> list[ContractViolation]:
    """Validate path, query, and header parameters declared in an OpenAPI path/operation."""
    combined_params, violations = _collect_declared_parameters(
        resolver,
        template=template,
        method=method,
        path_item=path_item,
        operation=operation,
        path_doc=path_doc,
        path_doc_dir=path_doc_dir,
        op_doc=op_doc,
        op_doc_dir=op_doc_dir,
    )

    parsed_query = parse_qs(urlsplit(url_or_path).query, keep_blank_values=True)
    lowered_headers = {k.lower(): v for k, v in (request_headers or {}).items()}

    for (loc, _), (param_spec, param_doc, param_dir) in combined_params.items():
        name = str(param_spec["name"])
        is_required = param_spec.get("required") is True
        json_path = f"{loc}.{name}"
        schema = param_spec.get("schema")

        if loc == "path":
            violations.extend(
                _validate_path_parameter(
                    resolver,
                    template=template,
                    method=method,
                    name=name,
                    json_path=json_path,
                    schema=schema,
                    param_doc=param_doc,
                    param_dir=param_dir,
                    path_params=path_params,
                )
            )
        elif loc == "query":
            violations.extend(
                _validate_query_parameter(
                    resolver,
                    template=template,
                    method=method,
                    name=name,
                    is_required=is_required,
                    json_path=json_path,
                    schema=schema,
                    param_doc=param_doc,
                    param_dir=param_dir,
                    parsed_query=parsed_query,
                )
            )
        elif loc == "header":
            violations.extend(
                _validate_header_parameter(
                    resolver,
                    template=template,
                    method=method,
                    name=name,
                    is_required=is_required,
                    json_path=json_path,
                    schema=schema,
                    param_doc=param_doc,
                    param_dir=param_dir,
                    lowered_headers=lowered_headers,
                    request_headers=request_headers,
                )
            )
    return violations
