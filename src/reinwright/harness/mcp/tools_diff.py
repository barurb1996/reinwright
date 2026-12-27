"""MCP API contract diffing tool (OpenAPI spec vs spec, spec vs traffic, snapshot vs spec/traffic)."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from reinwright.harness.mcp.ssrf import (
    _redact_strict_nested,
    _redact_strict_text,
    _redact_strict_url,
    _validate_evidence_path,
    _validate_workspace_file,
)
from reinwright.redaction import is_sensitive_header_name

if TYPE_CHECKING:
    from reinwright.contracts.openapi import OpenAPIValidator
    from reinwright.types import NetworkRecord

_OPENAPI_HTTP_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
)
_STANDARD_TRANSPORT_HEADERS = frozenset(
    {
        "content-type",
        "content-length",
        "date",
        "server",
        "connection",
        "transfer-encoding",
        "etag",
        "cache-control",
        "vary",
        "keep-alive",
        "x-powered-by",
        "content-encoding",
        "accept-ranges",
        "last-modified",
        "expires",
        "pragma",
        "age",
        "via",
    }
)
_PATH_PARAM_SEGMENT_RE = re.compile(r"^\{[^/]+\}$")


def _change(
    kind: str, method: str, endpoint: str, path: str, message: str, **extra: Any
) -> dict[str, Any]:
    return {
        "kind": kind,
        "method": method,
        "endpoint": endpoint,
        "path": path,
        **extra,
        "message": message,
    }


def _append_snapshot_drift(
    drift_items: Sequence[Any], breaking: list[dict[str, Any]], non_breaking: list[dict[str, Any]]
) -> None:
    for item in drift_items:
        entry = _change(
            item.change_type,
            item.method,
            _redact_strict_url(item.endpoint),
            item.field_path,
            _redact_strict_text(item.message),
            previous=_redact_strict_nested(item.previous),
            current=_redact_strict_nested(item.current),
        )
        (breaking if item.breaking else non_breaking).append(entry)


def _extract_openapi_media_schema(
    validator: OpenAPIValidator, spec_obj: dict[str, Any], doc: Any, doc_dir: Path | None
) -> dict[str, Any] | None:
    """Resolve the primary JSON schema for an OpenAPI response or requestBody object."""
    content = spec_obj.get("content")
    if not isinstance(content, dict):
        return None
    media = content.get("application/json")
    if not isinstance(media, dict):
        media = next(
            (
                v
                for k, v in content.items()
                if isinstance(k, str) and "json" in k.lower() and isinstance(v, dict)
            ),
            None,
        )
    if not isinstance(media, dict) or not isinstance(media.get("schema"), dict):
        return None
    resolved = validator._resolve_ref(media["schema"], doc=doc, doc_dir=doc_dir)
    return resolved.node if resolved.error is None and isinstance(resolved.node, dict) else None


def _resolve_openapi_schema_deep(
    validator: OpenAPIValidator,
    schema: Any,
    *,
    doc: Any = None,
    doc_dir: Path | None = None,
    depth: int = 0,
) -> dict[str, Any]:
    """Recursively dereference local OpenAPI ``$ref`` nodes up to bounded depth."""
    if depth > 12 or not isinstance(schema, dict):
        return {}
    res = validator._resolve_ref(schema, doc=doc, doc_dir=doc_dir)
    if res.error is not None or not isinstance(res.node, dict):
        return {}
    node = dict(res.node)
    if isinstance(node.get("properties"), dict):
        node["properties"] = {
            str(k): _resolve_openapi_schema_deep(
                validator, v, doc=res.doc, doc_dir=res.doc_dir, depth=depth + 1
            )
            for k, v in node["properties"].items()
        }
    if isinstance(node.get("items"), dict):
        node["items"] = _resolve_openapi_schema_deep(
            validator, node["items"], doc=res.doc, doc_dir=res.doc_dir, depth=depth + 1
        )
    return node


def _collect_openapi_operations(
    validator: OpenAPIValidator,
) -> dict[tuple[str, str], tuple[dict[str, Any], Any, Path | None, list[Any]]]:
    ops: dict[tuple[str, str], tuple[dict[str, Any], Any, Path | None, list[Any]]] = {}
    for path_tpl, raw_item in (validator.spec.get("paths") or {}).items():
        if not isinstance(path_tpl, str):
            continue
        item_res = validator._resolve_ref(raw_item)
        if item_res.error is not None or not isinstance(item_res.node, dict):
            continue
        path_params = (
            list(item_res.node["parameters"])
            if isinstance(item_res.node.get("parameters"), list)
            else []
        )
        for method_key, raw_op in item_res.node.items():
            if method_key.lower() in _OPENAPI_HTTP_METHODS:
                op_res = validator._resolve_ref(raw_op, doc=item_res.doc, doc_dir=item_res.doc_dir)
                if op_res.error is None and isinstance(op_res.node, dict):
                    ops[(method_key.upper(), path_tpl)] = (
                        op_res.node,
                        op_res.doc,
                        op_res.doc_dir,
                        path_params,
                    )
    return ops


def _collect_operation_parameters(
    validator: OpenAPIValidator,
    path_params: Sequence[Any],
    op_node: dict[str, Any],
    doc: Any,
    doc_dir: Path | None,
) -> dict[tuple[str, str], tuple[dict[str, Any], Any, Path | None]]:
    raw_op_params = op_node.get("parameters")
    resolved_map: dict[tuple[str, str], tuple[dict[str, Any], Any, Path | None]] = {}
    for raw_p in [*path_params, *(raw_op_params if isinstance(raw_op_params, list) else [])]:
        p_res = validator._resolve_ref(raw_p, doc=doc, doc_dir=doc_dir)
        if p_res.error is not None or not isinstance(p_res.node, dict):
            continue
        p_in, p_name = (
            str(p_res.node.get("in", "")).strip().lower(),
            str(p_res.node.get("name", "")).strip(),
        )
        if p_in and p_name:
            resolved_map[(p_in, p_name.lower() if p_in == "header" else p_name)] = (
                p_res.node,
                p_res.doc,
                p_res.doc_dir,
            )
    return resolved_map


def _diff_openapi_parameters(
    *,
    method: str,
    path_tpl: str,
    base_validator: OpenAPIValidator,
    curr_validator: OpenAPIValidator,
    base_params: dict[tuple[str, str], tuple[dict[str, Any], Any, Path | None]],
    curr_params: dict[tuple[str, str], tuple[dict[str, Any], Any, Path | None]],
    breaking: list[dict[str, Any]],
    non_breaking: list[dict[str, Any]],
) -> None:
    from reinwright.contracts.drift import detect_schema_drift

    for key in sorted(curr_params.keys()):
        if key in base_params:
            continue
        p_in = key[0]
        c_node = curr_params[key][0]
        c_name = str(c_node.get("name", key[1]))
        c_req = bool(c_node.get("required", False)) or p_in == "path"
        (breaking if c_req else non_breaking).append(
            _change(
                "added_required_parameter" if c_req else "added_optional_parameter",
                method,
                path_tpl,
                f"parameters.{p_in}.{c_name}",
                f"New {'required' if c_req else 'optional'} {p_in} parameter {c_name!r} added to {method} {path_tpl}.",
            )
        )

    for key in sorted(base_params.keys()):
        p_in = key[0]
        b_node, b_doc, b_dir = base_params[key]
        b_name = str(b_node.get("name", key[1]))
        b_req = bool(b_node.get("required", False)) or p_in == "path"
        p_path = f"parameters.{p_in}.{b_name}"
        if key not in curr_params:
            (breaking if p_in == "path" else non_breaking).append(
                _change(
                    "removed_parameter",
                    method,
                    path_tpl,
                    p_path,
                    f"Parameter {b_name!r} ({p_in}) was removed from {method} {path_tpl}.",
                )
            )
            continue

        c_node, c_doc, c_dir = curr_params[key]
        c_req = bool(c_node.get("required", False)) or p_in == "path"
        if not b_req and c_req:
            breaking.append(
                _change(
                    "parameter_became_required",
                    method,
                    path_tpl,
                    p_path,
                    f"Optional {p_in} parameter {b_name!r} became required on {method} {path_tpl}.",
                )
            )
        elif b_req and not c_req:
            non_breaking.append(
                _change(
                    "parameter_became_optional",
                    method,
                    path_tpl,
                    p_path,
                    f"Required {p_in} parameter {b_name!r} became optional on {method} {path_tpl}.",
                )
            )

        b_schema = _resolve_openapi_schema_deep(
            base_validator, b_node.get("schema"), doc=b_doc, doc_dir=b_dir
        )
        c_schema = _resolve_openapi_schema_deep(
            curr_validator, c_node.get("schema"), doc=c_doc, doc_dir=c_dir
        )
        if b_schema and c_schema:
            for item in detect_schema_drift(
                {f"{method} {path_tpl}": b_schema},
                {f"{method} {path_tpl}": c_schema},
                direction="request",
            ):
                (breaking if item.breaking else non_breaking).append(
                    _change(
                        f"parameter_schema_{item.change_type}",
                        method,
                        path_tpl,
                        p_path,
                        item.message,
                    )
                )
            b_enum, c_enum = b_schema.get("enum"), c_schema.get("enum")
            if isinstance(c_enum, list):
                if not isinstance(b_enum, list):
                    breaking.append(
                        _change(
                            "parameter_enum_restricted",
                            method,
                            path_tpl,
                            p_path,
                            f"Parameter {b_name!r} ({p_in}) on {method} {path_tpl} restricted to enum {c_enum!r}.",
                        )
                    )
                else:
                    removed = [v for v in b_enum if v not in c_enum]
                    if removed:
                        breaking.append(
                            _change(
                                "parameter_enum_narrowed",
                                method,
                                path_tpl,
                                p_path,
                                f"Enum values {removed!r} removed from {p_in} parameter {b_name!r} on {method} {path_tpl}.",
                            )
                        )


def _diff_openapi_request_body(
    *,
    method: str,
    path_tpl: str,
    base_validator: OpenAPIValidator,
    curr_validator: OpenAPIValidator,
    base_op: dict[str, Any],
    base_doc: Any,
    base_dir: Path | None,
    curr_op: dict[str, Any],
    curr_doc: Any,
    curr_dir: Path | None,
    breaking: list[dict[str, Any]],
    non_breaking: list[dict[str, Any]],
) -> None:
    from reinwright.contracts.drift import detect_schema_drift

    b_res = (
        base_validator._resolve_ref(base_op["requestBody"], doc=base_doc, doc_dir=base_dir)
        if "requestBody" in base_op
        else None
    )
    c_res = (
        curr_validator._resolve_ref(curr_op["requestBody"], doc=curr_doc, doc_dir=curr_dir)
        if "requestBody" in curr_op
        else None
    )
    b_rb = b_res.node if (b_res and b_res.error is None and isinstance(b_res.node, dict)) else None
    c_rb = c_res.node if (c_res and c_res.error is None and isinstance(c_res.node, dict)) else None
    b_req, c_req = (
        bool(b_rb.get("required", False)) if b_rb else False,
        bool(c_rb.get("required", False)) if c_rb else False,
    )

    if b_rb is None and c_rb is not None:
        (breaking if c_req else non_breaking).append(
            _change(
                "request_body_became_required" if c_req else "added_request_body",
                method,
                path_tpl,
                "requestBody",
                f"{'Required' if c_req else 'Optional'} requestBody was added to {method} {path_tpl}.",
            )
        )
        return
    if b_rb is not None and c_rb is None:
        non_breaking.append(
            _change(
                "removed_request_body",
                method,
                path_tpl,
                "requestBody",
                f"requestBody was removed from {method} {path_tpl}.",
            )
        )
        return
    if b_rb is None or c_rb is None or b_res is None or c_res is None:
        return

    if not b_req and c_req:
        breaking.append(
            _change(
                "request_body_became_required",
                method,
                path_tpl,
                "requestBody",
                f"Optional requestBody became required on {method} {path_tpl}.",
            )
        )
    elif b_req and not c_req:
        non_breaking.append(
            _change(
                "request_body_became_optional",
                method,
                path_tpl,
                "requestBody",
                f"Required requestBody became optional on {method} {path_tpl}.",
            )
        )

    b_raw = _extract_openapi_media_schema(base_validator, b_rb, b_res.doc, b_res.doc_dir)
    c_raw = _extract_openapi_media_schema(curr_validator, c_rb, c_res.doc, c_res.doc_dir)
    if b_raw is not None and c_raw is None:
        breaking.append(
            _change(
                "removed_request_body_schema",
                method,
                path_tpl,
                "requestBody.content",
                f"Request body JSON schema was removed on {method} {path_tpl}.",
            )
        )
    elif b_raw is not None and c_raw is not None:
        b_schema = _resolve_openapi_schema_deep(
            base_validator, b_raw, doc=b_res.doc, doc_dir=b_res.doc_dir
        )
        c_schema = _resolve_openapi_schema_deep(
            curr_validator, c_raw, doc=c_res.doc, doc_dir=c_res.doc_dir
        )
        for item in detect_schema_drift(
            {f"{method} {path_tpl}": b_schema},
            {f"{method} {path_tpl}": c_schema},
            direction="request",
        ):
            (breaking if item.breaking else non_breaking).append(
                _change(
                    f"request_schema_{item.change_type}",
                    method,
                    path_tpl,
                    f"requestBody.{item.field_path}",
                    item.message,
                )
            )


def _diff_openapi_specs(
    baseline_validator: OpenAPIValidator, current_validator: OpenAPIValidator
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Compare two OpenAPI 3.x specs and return ``(breaking_changes, non_breaking_changes)``."""
    from reinwright.contracts.drift import detect_schema_drift

    breaking: list[dict[str, Any]] = []
    non_breaking: list[dict[str, Any]] = []
    base_ops = _collect_openapi_operations(baseline_validator)
    curr_ops = _collect_openapi_operations(current_validator)

    for method, path_tpl in sorted(base_ops.keys() - curr_ops.keys()):
        breaking.append(
            _change(
                "removed_endpoint",
                method,
                path_tpl,
                "$",
                f"Endpoint {method} {path_tpl} was removed from the OpenAPI spec.",
            )
        )
    for method, path_tpl in sorted(curr_ops.keys() - base_ops.keys()):
        non_breaking.append(
            _change(
                "added_endpoint",
                method,
                path_tpl,
                "$",
                f"New endpoint {method} {path_tpl} added to the OpenAPI spec.",
            )
        )

    for key in sorted(base_ops.keys() & curr_ops.keys()):
        method, path_tpl = key
        base_op, base_doc, base_dir, base_path_params = base_ops[key]
        curr_op, curr_doc, curr_dir, curr_path_params = curr_ops[key]

        _diff_openapi_parameters(
            method=method,
            path_tpl=path_tpl,
            base_validator=baseline_validator,
            curr_validator=current_validator,
            base_params=_collect_operation_parameters(
                baseline_validator, base_path_params, base_op, base_doc, base_dir
            ),
            curr_params=_collect_operation_parameters(
                current_validator, curr_path_params, curr_op, curr_doc, curr_dir
            ),
            breaking=breaking,
            non_breaking=non_breaking,
        )
        _diff_openapi_request_body(
            method=method,
            path_tpl=path_tpl,
            base_validator=baseline_validator,
            curr_validator=current_validator,
            base_op=base_op,
            base_doc=base_doc,
            base_dir=base_dir,
            curr_op=curr_op,
            curr_doc=curr_doc,
            curr_dir=curr_dir,
            breaking=breaking,
            non_breaking=non_breaking,
        )

        raw_b_resps = base_op.get("responses")
        raw_c_resps = curr_op.get("responses")
        base_responses: dict[str, Any] = raw_b_resps if isinstance(raw_b_resps, dict) else {}
        curr_responses: dict[str, Any] = raw_c_resps if isinstance(raw_c_resps, dict) else {}

        for status_code in sorted(base_responses.keys()):
            if status_code not in curr_responses:
                breaking.append(
                    _change(
                        "removed_status_code",
                        method,
                        path_tpl,
                        f"responses.{status_code}",
                        f"Response status {status_code} for {method} {path_tpl} was removed.",
                    )
                )
                continue
            b_resp_res = baseline_validator._resolve_ref(
                base_responses[status_code], doc=base_doc, doc_dir=base_dir
            )
            c_resp_res = current_validator._resolve_ref(
                curr_responses[status_code], doc=curr_doc, doc_dir=curr_dir
            )
            if (
                b_resp_res.error
                or c_resp_res.error
                or not isinstance(b_resp_res.node, dict)
                or not isinstance(c_resp_res.node, dict)
            ):
                continue

            b_hdrs = (
                {
                    str(k).lower(): (str(k), v)
                    for k, v in (b_resp_res.node.get("headers") or {}).items()
                }
                if isinstance(b_resp_res.node.get("headers"), dict)
                else {}
            )
            c_hdrs = (
                {
                    str(k).lower(): (str(k), v)
                    for k, v in (c_resp_res.node.get("headers") or {}).items()
                }
                if isinstance(c_resp_res.node.get("headers"), dict)
                else {}
            )
            for h_low, (h_orig, h_spec) in sorted(b_hdrs.items()):
                h_res = baseline_validator._resolve_ref(
                    h_spec, doc=b_resp_res.doc, doc_dir=b_resp_res.doc_dir
                )
                if (
                    h_low not in c_hdrs
                    and isinstance(h_res.node, dict)
                    and bool(h_res.node.get("required", False))
                ):
                    breaking.append(
                        _change(
                            "missing_required_header",
                            method,
                            path_tpl,
                            f"responses.{status_code}.headers.{h_orig}",
                            f"Required response header {h_orig!r} for {method} {path_tpl} ({status_code}) was removed.",
                        )
                    )
            for h_low, (h_orig, _) in sorted(c_hdrs.items()):
                if h_low not in b_hdrs:
                    non_breaking.append(
                        _change(
                            "added_response_header",
                            method,
                            path_tpl,
                            f"responses.{status_code}.headers.{h_orig}",
                            f"New response header {h_orig!r} added for {method} {path_tpl} ({status_code}).",
                        )
                    )

            b_raw = _extract_openapi_media_schema(
                baseline_validator, b_resp_res.node, b_resp_res.doc, b_resp_res.doc_dir
            )
            c_raw = _extract_openapi_media_schema(
                current_validator, c_resp_res.node, c_resp_res.doc, c_resp_res.doc_dir
            )
            if b_raw is not None and c_raw is None:
                breaking.append(
                    _change(
                        "removed_response_schema",
                        method,
                        path_tpl,
                        f"responses.{status_code}.content",
                        f"Response JSON schema for {method} {path_tpl} ({status_code}) was removed.",
                        status=status_code,
                    )
                )
            elif b_raw is None and c_raw is not None:
                non_breaking.append(
                    _change(
                        "added_response_schema",
                        method,
                        path_tpl,
                        f"responses.{status_code}.content",
                        f"Response JSON schema added for {method} {path_tpl} ({status_code}).",
                        status=status_code,
                    )
                )
            elif b_raw is not None and c_raw is not None:
                b_schema = _resolve_openapi_schema_deep(
                    baseline_validator, b_raw, doc=b_resp_res.doc, doc_dir=b_resp_res.doc_dir
                )
                c_schema = _resolve_openapi_schema_deep(
                    current_validator, c_raw, doc=c_resp_res.doc, doc_dir=c_resp_res.doc_dir
                )
                for item in detect_schema_drift(
                    {f"{method} {path_tpl}": b_schema},
                    {f"{method} {path_tpl}": c_schema},
                    direction="response",
                ):
                    (breaking if item.breaking else non_breaking).append(
                        _change(
                            f"schema_{item.change_type}",
                            method,
                            path_tpl,
                            item.field_path,
                            item.message,
                            status=status_code,
                        )
                    )

        for status_code in sorted(curr_responses.keys() - base_responses.keys()):
            non_breaking.append(
                _change(
                    "added_status_code",
                    method,
                    path_tpl,
                    f"responses.{status_code}",
                    f"New response status {status_code} added for {method} {path_tpl}.",
                )
            )

    return breaking, non_breaking


def _openapi_spec_to_traffic_snapshot(validator: OpenAPIValidator) -> dict[str, dict[str, Any]]:
    """Convert an OpenAPI 3.x spec into a normalized traffic-snapshot dict."""
    from reinwright.contracts.drift import normalize_endpoint_path

    snapshot: dict[str, dict[str, Any]] = {}
    for (method, path_tpl), (op_node, op_doc, op_dir, _) in _collect_openapi_operations(
        validator
    ).items():
        segs = ["{id}" if _PATH_PARAM_SEGMENT_RE.match(s) else s for s in path_tpl.split("/") if s]
        key = f"{method} {normalize_endpoint_path('/' + '/'.join(segs)) if segs else '/'}"
        responses = op_node.get("responses")
        if not isinstance(responses, dict):
            continue
        status_codes: list[int] = []
        primary_schema: dict[str, Any] = {}
        for status_str, raw_resp in sorted(responses.items()):
            if (
                isinstance(status_str, str)
                and status_str.isdigit()
                and 200 <= int(status_str) < 400
            ):
                status_codes.append(int(status_str))
                if not primary_schema:
                    r_res = validator._resolve_ref(raw_resp, doc=op_doc, doc_dir=op_dir)
                    if r_res.error is None and isinstance(r_res.node, dict):
                        raw_s = _extract_openapi_media_schema(
                            validator, r_res.node, r_res.doc, r_res.doc_dir
                        )
                        if raw_s is not None:
                            primary_schema = _resolve_openapi_schema_deep(
                                validator, raw_s, doc=r_res.doc, doc_dir=r_res.doc_dir
                            )
        entry = dict(primary_schema)
        if status_codes:
            entry["x-status-codes"] = sorted(set(status_codes))
        snapshot[key] = entry
    return snapshot


def _load_records_for_contract_diff(
    evidence_path: str | None, records: Sequence[dict[str, Any]] | None
) -> list[NetworkRecord]:
    from reinwright.reporter.summary import _load_summary_evidences
    from reinwright.types import NetworkRecord

    loaded: list[NetworkRecord] = []
    if records is not None:
        if not isinstance(records, Sequence) or isinstance(records, (str, bytes)):
            raise ValueError("records must be a list of network record objects.")
        for item in records:
            if not isinstance(item, dict):
                raise ValueError("Each item in records must be a JSON object.")
            loaded.append(NetworkRecord.model_validate(item))
    if evidence_path is not None:
        target = _validate_evidence_path(evidence_path)
        if target.is_file():
            raw = json.loads(target.read_text(encoding="utf-8"))
            if (
                isinstance(raw, list)
                and raw
                and isinstance(raw[0], dict)
                and "url" in raw[0]
                and "test_name" not in raw[0]
            ):
                loaded.extend(
                    NetworkRecord.model_validate(item) for item in raw if isinstance(item, dict)
                )
                return loaded
        for ev in _load_summary_evidences(target):
            loaded.extend(ev.network)
    return loaded


def _load_openapi_validator(
    spec_path: str | None, inline_spec: dict[str, Any] | None, *, path_field: str, inline_field: str
) -> tuple[OpenAPIValidator, str]:
    from reinwright.contracts.openapi import OpenAPIValidator

    if spec_path is not None:
        resolved = _validate_workspace_file(spec_path, field_name=path_field)
        return OpenAPIValidator(resolved, strict_paths=False, spec_base_dir=resolved.parent), str(
            resolved
        )
    if not isinstance(inline_spec, dict):
        raise ValueError(f"{inline_field} must be an OpenAPI object dictionary.")
    return OpenAPIValidator(inline_spec, strict_paths=False), f"inline:{inline_field}"


def diff_api_contract(
    baseline_spec_path: str | None = None,
    baseline_spec: dict[str, Any] | None = None,
    baseline_snapshot_path: str | None = None,
    evidence_path: str | None = None,
    records: list[dict[str, Any]] | None = None,
    current_spec_path: str | None = None,
    current_spec: dict[str, Any] | None = None,
    check_removed_endpoints: bool = False,
) -> dict[str, Any]:
    """Compare API traffic or a current OpenAPI spec against a baseline OpenAPI spec or snapshot."""
    from reinwright.contracts.drift import normalize_endpoint_path
    from reinwright.contracts.snapshot import (
        build_traffic_snapshot,
        diff_traffic_snapshots,
        load_traffic_schema_snapshot,
    )

    has_baseline_spec = baseline_spec_path is not None or baseline_spec is not None
    has_baseline_snapshot = baseline_snapshot_path is not None
    if not has_baseline_spec and not has_baseline_snapshot:
        raise ValueError(
            "Provide either 'baseline_spec_path', 'baseline_spec', or 'baseline_snapshot_path'."
        )

    has_current_spec = current_spec_path is not None or current_spec is not None
    has_current_traffic = evidence_path is not None or records is not None
    if not has_current_spec and not has_current_traffic:
        raise ValueError(
            "Provide current API input via 'evidence_path', 'records', 'current_spec_path', or 'current_spec'."
        )

    breaking: list[dict[str, Any]] = []
    non_breaking: list[dict[str, Any]] = []
    checked_requests = 0

    # Path A: Baseline traffic snapshot vs current spec and/or current traffic
    if has_baseline_snapshot and not has_baseline_spec:
        assert_path = _validate_workspace_file(
            baseline_snapshot_path or "", field_name="baseline_snapshot_path"
        )
        spec_source = str(assert_path)
        baseline_snap = load_traffic_schema_snapshot(assert_path)
        if has_current_spec:
            curr_val, _ = _load_openapi_validator(
                current_spec_path,
                current_spec,
                path_field="current_spec_path",
                inline_field="current_spec",
            )
            _append_snapshot_drift(
                diff_traffic_snapshots(baseline_snap, _openapi_spec_to_traffic_snapshot(curr_val)),
                breaking,
                non_breaking,
            )
        if has_current_traffic:
            net_records = _load_records_for_contract_diff(evidence_path, records)
            checked_requests = len(net_records)
            _append_snapshot_drift(
                diff_traffic_snapshots(baseline_snap, build_traffic_snapshot(net_records)),
                breaking,
                non_breaking,
            )
            for rec in net_records:
                if rec.status is not None and rec.status >= 500:
                    safe_u = _redact_strict_url(rec.url)
                    breaking.append(
                        _change(
                            "undocumented_5xx",
                            rec.method.upper(),
                            safe_u,
                            "status",
                            f"Observed HTTP {rec.status} server error on {rec.method.upper()} {safe_u}.",
                            status=rec.status,
                        )
                    )
    else:
        base_validator, spec_source = _load_openapi_validator(
            baseline_spec_path,
            baseline_spec,
            path_field="baseline_spec_path",
            inline_field="baseline_spec",
        )

        if has_current_spec:
            curr_val, _ = _load_openapi_validator(
                current_spec_path,
                current_spec,
                path_field="current_spec_path",
                inline_field="current_spec",
            )
            sb, snb = _diff_openapi_specs(base_validator, curr_val)
            breaking.extend(sb)
            non_breaking.extend(snb)

        if has_current_traffic:
            net_records = _load_records_for_contract_diff(evidence_path, records)
            observed_ops: set[tuple[str, str]] = set()
            seen_new: set[tuple[str, str]] = set()
            seen_fields: set[tuple[str, str, str]] = set()
            seen_hdrs: set[tuple[str, str, str]] = set()

            for rec in net_records:
                checked_requests += 1
                method, safe_url = rec.method.upper(), _redact_strict_url(rec.url)
                matched = base_validator._match_path(rec.url)
                if matched is None:
                    norm_path = normalize_endpoint_path(rec.url)
                    if rec.status is not None and rec.status >= 500:
                        breaking.append(
                            _change(
                                "undocumented_5xx",
                                method,
                                norm_path,
                                "status",
                                f"Undocumented HTTP {rec.status} on {method} {safe_url}.",
                                status=rec.status,
                            )
                        )
                    elif (method, norm_path) not in seen_new:
                        seen_new.add((method, norm_path))
                        non_breaking.append(
                            _change(
                                "new_endpoint",
                                method,
                                norm_path,
                                "$",
                                f"Newly observed endpoint {method} {norm_path} not yet defined in baseline spec.",
                            )
                        )
                    continue

                template, _ = matched
                observed_ops.add((method, template))
                violations = base_validator.validate_record(rec)
                violated_paths: set[str] = set()
                for v in violations:
                    violated_paths.add(v.path)
                    if v.kind == "openapi_unexpected_status":
                        kind = (
                            "undocumented_5xx"
                            if rec.status is not None and rec.status >= 500
                            else "status_regression"
                        )
                    elif "header" in v.kind:
                        kind = "missing_required_header"
                    elif v.kind == "openapi_method_not_allowed":
                        kind = "method_not_allowed"
                    elif v.kind.startswith("openapi_"):
                        kind = "schema_violation"
                    else:
                        kind = v.kind
                    breaking.append(
                        _change(
                            kind,
                            v.method,
                            v.endpoint,
                            v.path,
                            _redact_strict_text(v.message),
                            expected=_redact_strict_nested(v.expected),
                            actual=_redact_strict_nested(v.actual),
                        )
                    )

                # Inspect non-breaking additions (extra optional response fields & extra response headers)
                path_res = base_validator._resolve_ref(
                    (base_validator.spec.get("paths") or {}).get(template, {})
                )
                if (
                    path_res.error
                    or not isinstance(path_res.node, dict)
                    or path_res.node.get(method.lower()) is None
                ):
                    continue
                op_res = base_validator._resolve_ref(
                    path_res.node[method.lower()], doc=path_res.doc, doc_dir=path_res.doc_dir
                )
                if (
                    op_res.error
                    or not isinstance(op_res.node, dict)
                    or not isinstance(op_res.node.get("responses"), dict)
                    or rec.status is None
                ):
                    continue
                selected = base_validator._select_response(op_res.node["responses"], rec.status)
                if selected is None:
                    continue
                resp_res = base_validator._resolve_ref(
                    selected[1], doc=op_res.doc, doc_dir=op_res.doc_dir
                )
                if resp_res.error or not isinstance(resp_res.node, dict):
                    continue

                resp_schema = _extract_openapi_media_schema(
                    base_validator, resp_res.node, resp_res.doc, resp_res.doc_dir
                )
                if (
                    isinstance(resp_schema, dict)
                    and resp_schema.get("additionalProperties") is not False
                    and isinstance(rec.response_body, dict)
                    and isinstance(resp_schema.get("properties"), dict)
                ):
                    declared = set(resp_schema["properties"].keys())
                    for fn in sorted(rec.response_body.keys()):
                        fstr = str(fn)
                        if fstr in declared or (
                            violated_paths
                            & {f"responseBody.{fstr}", f"$.{fstr}", f"response.{fstr}"}
                        ):
                            continue
                        if (method, template, fstr) not in seen_fields:
                            seen_fields.add((method, template, fstr))
                            non_breaking.append(
                                _change(
                                    "added_optional_field",
                                    method,
                                    template,
                                    f"responseBody.{fstr}",
                                    f"Observed extra response field {fstr!r} on {method} {template} not in baseline schema.",
                                )
                            )

                spec_hdrs = (
                    {str(h).lower() for h in (resp_res.node.get("headers") or {})}
                    if isinstance(resp_res.node.get("headers"), dict)
                    else set()
                )
                for h_name in sorted(rec.response_headers.keys()):
                    low_h = str(h_name).lower()
                    if (
                        low_h in spec_hdrs
                        or low_h in _STANDARD_TRANSPORT_HEADERS
                        or is_sensitive_header_name(low_h)
                    ):
                        continue
                    if (method, template, low_h) not in seen_hdrs:
                        seen_hdrs.add((method, template, low_h))
                        non_breaking.append(
                            _change(
                                "extra_response_header",
                                method,
                                template,
                                f"responseHeaders.{h_name}",
                                f"Observed extra response header {h_name!r} on {method} {template}.",
                            )
                        )

            if check_removed_endpoints:
                for op_pair in sorted(
                    _collect_openapi_operations(base_validator).keys() - observed_ops
                ):
                    breaking.append(
                        _change(
                            "removed_endpoint",
                            op_pair[0],
                            op_pair[1],
                            "$",
                            f"Baseline endpoint {op_pair[0]} {op_pair[1]} was not observed in traffic.",
                        )
                    )

    passed = len(breaking) == 0
    return {
        "gate_status": "PASS" if passed else "FAIL",
        "passed": passed,
        "breaking_count": len(breaking),
        "non_breaking_count": len(non_breaking),
        "breaking_changes": _redact_strict_nested(breaking),
        "non_breaking_changes": _redact_strict_nested(non_breaking),
        "checked_requests": checked_requests,
        "spec_source": _redact_strict_text(spec_source),
    }
