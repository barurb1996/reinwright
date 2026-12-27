"""Deterministic OpenAPI fuzz-case generation and schema sampling helpers."""

from __future__ import annotations

import copy
import math
import random
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any, TypeGuard
from urllib.parse import urlencode

from pydantic import BaseModel, ConfigDict, Field

from reinwright.contracts.openapi_loader import (
    _extract_primary_server_prefix,
    _RefResolver,
    load_openapi_spec,
    resolve_spec_base_dir,
)
from reinwright.contracts.openapi_params import _pick_json_content_schema

_SUPPORTED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_PATH_PARAM_RE = re.compile(r"\{([^}/]+)\}")
_LONG_STRING_LEN = 10_000
_SQLI_CANARY = "' OR '1'='1"
_XSS_CANARY = "<script>alert(1)</script>"

_MUTATION_PRIORITY: dict[str, int] = {
    name: idx
    for idx, name in enumerate(
        (
            "missing_required",
            "null_value",
            "wrong_type",
            "negative_number",
            "zero_number",
            "extreme_number",
            "empty_string",
            "long_string",
            "sqli_canary",
            "xss_canary",
            "invalid_enum",
            "empty_body",
            "wrong_root_type",
            "path_param_negative",
            "path_param_zero",
            "path_param_invalid",
            "path_param_extreme",
            "query_param_missing",
            "query_param_wrong_type",
            "query_param_negative",
            "query_param_zero",
            "query_param_extreme",
            "query_param_empty",
            "query_param_long",
            "query_param_sqli_canary",
            "query_param_xss_canary",
            "query_param_invalid_enum",
            "header_param_missing",
            "header_param_wrong_type",
            "header_param_negative",
            "header_param_extreme",
            "header_param_empty",
            "header_param_long",
            "header_param_sqli_canary",
            "header_param_xss_canary",
            "header_param_invalid_enum",
            "baseline",
        )
    )
}

_Candidate = tuple[str, str, str, dict[str, str], Any]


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


def _normalize_schema(
    resolver: _RefResolver,
    schema: Any,
    seen_refs: frozenset[str] = frozenset(),
    depth: int = 0,
    *,
    doc: Any = None,
    doc_dir: Path | None = None,
) -> tuple[dict[str, Any], frozenset[str], Any, Path | None]:
    active_doc = resolver.spec if doc is None else doc
    active_dir = resolver.spec_base_dir if doc is None and doc_dir is None else doc_dir
    if depth > 8 or not isinstance(schema, dict):
        return {}, seen_refs, active_doc, active_dir

    res = resolver.resolve_ref(schema, seen_refs, doc=active_doc, doc_dir=active_dir)
    if res.cycle_detected or res.error is not None or not isinstance(res.node, dict):
        return {}, res.seen_refs, res.doc, res.doc_dir

    resolved, next_seen, resolved_doc, resolved_dir = res.node, res.seen_refs, res.doc, res.doc_dir
    merged: dict[str, Any] = {
        k: v for k, v in resolved.items() if k not in {"allOf", "anyOf", "oneOf"}
    }

    if isinstance(resolved.get("allOf"), list):
        props: dict[str, Any] = (
            dict(merged["properties"]) if isinstance(merged.get("properties"), dict) else {}
        )
        required: set[str] = (
            set(merged["required"]) if isinstance(merged.get("required"), list) else set()
        )
        for sub in resolved["allOf"]:
            sub_norm, next_seen, _, _ = _normalize_schema(
                resolver, sub, next_seen, depth + 1, doc=resolved_doc, doc_dir=resolved_dir
            )
            if not sub_norm:
                continue
            if "type" not in merged and "type" in sub_norm:
                merged["type"] = sub_norm["type"]
            if isinstance(sub_norm.get("properties"), dict):
                props.update(sub_norm["properties"])
            if isinstance(sub_norm.get("required"), list):
                required.update(str(r) for r in sub_norm["required"])
            for k in (
                "enum",
                "minimum",
                "maximum",
                "exclusiveMinimum",
                "exclusiveMaximum",
                "format",
                "items",
                "example",
                "default",
            ):
                if k not in merged and k in sub_norm:
                    merged[k] = sub_norm[k]
        if props:
            merged["properties"] = props
            merged.setdefault("type", "object")
        if required:
            merged["required"] = sorted(required)

    for combo_key in ("anyOf", "oneOf"):
        if (
            isinstance(resolved.get(combo_key), list)
            and not merged.get("type")
            and not merged.get("properties")
        ):
            for sub in resolved[combo_key]:
                sub_norm, sub_seen, sub_doc, sub_dir = _normalize_schema(
                    resolver, sub, next_seen, depth + 1, doc=resolved_doc, doc_dir=resolved_dir
                )
                if sub_norm and sub_norm.get("type") != "null":
                    merged = {**sub_norm, **merged}
                    next_seen, resolved_doc, resolved_dir = sub_seen, sub_doc, sub_dir
                    break
    return merged, next_seen, resolved_doc, resolved_dir


def _primary_type(schema: dict[str, Any]) -> str:
    raw_type = schema.get("type")
    if isinstance(raw_type, str):
        return raw_type
    if isinstance(raw_type, list):
        for cand in raw_type:
            if isinstance(cand, str) and cand != "null":
                return cand
        if raw_type and isinstance(raw_type[0], str):
            return raw_type[0]
    if isinstance(schema.get("properties"), dict):
        return "object"
    if isinstance(schema.get("items"), dict):
        return "array"
    return "string"


def _is_num(val: Any) -> TypeGuard[int | float]:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _sample_numeric_value(norm: dict[str, Any], *, is_int: bool) -> int | float:
    raw_min, raw_emin = norm.get("minimum"), norm.get("exclusiveMinimum")
    raw_max, raw_emax = norm.get("maximum"), norm.get("exclusiveMaximum")
    low, low_excl = (
        (float(raw_min), False)
        if _is_num(raw_emin) and _is_num(raw_min) and float(raw_min) > float(raw_emin)
        else (
            (float(raw_emin), True)
            if _is_num(raw_emin)
            else ((float(raw_min), raw_emin is True) if _is_num(raw_min) else (None, False))
        )
    )
    high, high_excl = (
        (float(raw_max), False)
        if _is_num(raw_emax) and _is_num(raw_max) and float(raw_max) < float(raw_emax)
        else (
            (float(raw_emax), True)
            if _is_num(raw_emax)
            else ((float(raw_max), raw_emax is True) if _is_num(raw_max) else (None, False))
        )
    )
    if is_int:
        lo = (math.floor(low) + 1 if low_excl else math.ceil(low)) if low is not None else None
        hi = (math.ceil(high) - 1 if high_excl else math.floor(high)) if high is not None else None
        if lo is not None and hi is not None:
            return 1 if lo <= 1 <= hi else lo
        if lo is not None:
            return max(lo, 1) if (low is not None and low >= 0) else lo
        return min(1, hi) if hi is not None else 1

    if low is not None and high is not None:
        return (low + high) / 2.0 if low < high else low
    if low is not None:
        base_f = low + (1.0 if low_excl else 0.0)
        return max(base_f, 1.0) if low >= 0 else base_f
    if high is not None:
        return min(10.5, high - (1.0 if high_excl else 0.0))
    return 10.5


def _build_sample_value(
    resolver: _RefResolver,
    schema: Any,
    seen_refs: frozenset[str] = frozenset(),
    depth: int = 0,
    *,
    doc: Any = None,
    doc_dir: Path | None = None,
) -> Any:
    if depth > 6 or not isinstance(schema, dict):
        return "sample"
    norm, next_seen, norm_doc, norm_dir = _normalize_schema(
        resolver, schema, seen_refs, depth, doc=doc, doc_dir=doc_dir
    )
    if not norm:
        return "sample"
    if "const" in norm:
        return copy.deepcopy(norm["const"])
    if isinstance(norm.get("enum"), list) and norm["enum"]:
        return copy.deepcopy(norm["enum"][0])
    for key in ("example", "default"):
        if norm.get(key) is not None:
            return copy.deepcopy(norm[key])

    kind = _primary_type(norm)
    if kind == "object":
        props = norm.get("properties")
        return (
            {
                p: _build_sample_value(
                    resolver, props[p], next_seen, depth + 1, doc=norm_doc, doc_dir=norm_dir
                )
                for p in sorted(props.keys())
            }
            if isinstance(props, dict)
            else {}
        )
    if kind == "array":
        items = norm.get("items")
        return (
            [
                _build_sample_value(
                    resolver, items, next_seen, depth + 1, doc=norm_doc, doc_dir=norm_dir
                )
            ]
            if isinstance(items, dict)
            else []
        )
    if kind in {"integer", "number"}:
        return _sample_numeric_value(norm, is_int=(kind == "integer"))
    if kind == "boolean":
        return True
    if kind == "null":
        return None
    fmt_samples = {
        "email": "fuzz-user@example.com",
        "uuid": "00000000-0000-4000-8000-000000000001",
        "date": "2026-01-01",
        "date-time": "2026-01-01T00:00:00Z",
        "uri": "https://example.com/resource",
        "url": "https://example.com/resource",
    }
    if (sample := fmt_samples.get(str(norm.get("format") or "").lower())) is not None:
        return sample
    min_len = norm.get("minLength")
    return "sample".ljust(min_len, "x") if isinstance(min_len, int) and min_len > 6 else "sample"


def _collect_operation_params(
    resolver: _RefResolver,
    template: str,
    path_item: dict[str, Any],
    operation: dict[str, Any],
    *,
    path_doc: Any,
    path_doc_dir: Path | None,
    op_doc: Any,
    op_doc_dir: Path | None,
) -> tuple[
    list[str],
    dict[str, dict[str, Any]],
    dict[str, tuple[bool, dict[str, Any]]],
    dict[str, tuple[bool, dict[str, Any]]],
]:
    placeholders = _PATH_PARAM_RE.findall(template)
    path_schemas: dict[str, dict[str, Any]] = {}
    query_params: dict[str, tuple[bool, dict[str, Any]]] = {}
    header_params_ci: dict[str, tuple[str, bool, dict[str, Any]]] = {}
    for source_list, src_doc, src_dir in (
        (path_item.get("parameters"), path_doc, path_doc_dir),
        (operation.get("parameters"), op_doc, op_doc_dir),
    ):
        if not isinstance(source_list, list):
            continue
        for raw_param in source_list:
            param_res = resolver.resolve_ref(raw_param, doc=src_doc, doc_dir=src_dir)
            param = param_res.node
            if (
                param_res.cycle_detected
                or param_res.error is not None
                or not isinstance(param, dict)
            ):
                continue
            loc, name = param.get("in"), param.get("name")
            if not isinstance(name, str) or not name.strip():
                continue
            raw_schema = param.get("schema")
            norm_schema = (
                _normalize_schema(
                    resolver, raw_schema, doc=param_res.doc, doc_dir=param_res.doc_dir
                )[0]
                if isinstance(raw_schema, dict)
                else {}
            )
            required = param.get("required") is True
            if loc == "path":
                path_schemas[name] = norm_schema
            elif loc == "query":
                query_params[name] = (required, norm_schema)
            elif loc == "header":
                header_params_ci[name.lower()] = (name, required, norm_schema)
    header_params = {orig: (req, sc) for orig, req, sc in header_params_ci.values()}
    return placeholders, path_schemas, query_params, header_params


def _sample_scalar_param_value(name: str, schema: dict[str, Any], *, is_path: bool = False) -> str:
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return str(schema["enum"][0])
    if schema.get("example") is not None:
        return str(schema["example"])
    if not is_path and schema.get("default") is not None:
        return str(schema["default"])
    kind = _primary_type(schema) if schema else ""
    has_bounds = any(
        k in schema for k in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum")
    )
    if kind == "integer":
        return str(_sample_numeric_value(schema, is_int=True)) if has_bounds else "1"
    if kind == "number":
        return (
            str(_sample_numeric_value(schema, is_int=False))
            if has_bounds
            else ("1" if is_path else "1.5")
        )
    if kind == "boolean" and not is_path:
        return "true"
    fmt_map = {
        "uuid": "00000000-0000-4000-8000-000000000001",
        "email": "fuzz-user@example.com",
        "date-time": "2026-01-01T00:00:00Z",
        "ipv4": "127.0.0.1",
        "uri": "https://example.com/resource",
        "url": "https://example.com/resource",
    }
    fmt = str(schema.get("format") or "").lower()
    if fmt == "uuid" or (not is_path and fmt in fmt_map):
        return fmt_map[fmt]
    if name.lower() == "id" or name.lower().endswith(("id", "_id")):
        return "1"
    return "sample"


def _join_server_prefix(prefix: str, path: str) -> str:
    norm_path = path if path.startswith("/") else f"/{path}"
    if not prefix or norm_path == prefix or norm_path.startswith(f"{prefix}/"):
        return norm_path
    return prefix if norm_path == "/" else f"{prefix}{norm_path}"


def _attach_query_params(path: str, query_values: dict[str, str]) -> str:
    if not query_values:
        return path
    return f"{path}{'&' if '?' in path else '?'}{urlencode(sorted(query_values.items()))}"


def _substitute_path(template: str, values: dict[str, str]) -> str:
    return _PATH_PARAM_RE.sub(lambda m: values.get(m.group(1), "1"), template)


def _wrong_type_value(prop_type: str) -> Any:
    return {
        "integer": "not-a-number",
        "number": "not-a-number",
        "string": 12345,
        "boolean": "yes",
        "array": "not-an-array",
        "object": "not-an-object",
    }.get(prop_type, 12345)


def _generate_body_candidates(
    resolver: _RefResolver,
    req_schema: dict[str, Any],
    req_doc: Any,
    req_dir: Path | None,
    valid_path: str,
    json_headers: dict[str, str],
) -> list[_Candidate]:
    candidates: list[_Candidate] = []
    if _primary_type(req_schema) != "object" or not isinstance(req_schema.get("properties"), dict):
        return [
            ("empty_body", "$", valid_path, json_headers, {}),
            ("null_value", "$", valid_path, json_headers, None),
            ("wrong_root_type", "$", valid_path, json_headers, "invalid"),
        ]

    base_payload = _build_sample_value(resolver, req_schema, doc=req_doc, doc_dir=req_dir)
    if not isinstance(base_payload, dict):
        base_payload = {}
    properties: dict[str, Any] = req_schema["properties"]
    required_fields = (
        sorted(str(f) for f in req_schema["required"])
        if isinstance(req_schema.get("required"), list)
        else []
    )
    for req_field in required_fields:
        if req_field in base_payload:
            mutated = copy.deepcopy(base_payload)
            mutated.pop(req_field, None)
            candidates.append(("missing_required", req_field, valid_path, json_headers, mutated))

    for prop_name in sorted(properties.keys()):
        prop_schema, _, _, _ = _normalize_schema(
            resolver, properties[prop_name], doc=req_doc, doc_dir=req_dir
        )
        prop_type = _primary_type(prop_schema)
        mutations: list[tuple[str, Any]] = [
            ("null_value", None),
            ("wrong_type", _wrong_type_value(prop_type)),
        ]
        if prop_type in {"integer", "number"}:
            mutations.extend(
                (("negative_number", -1), ("zero_number", 0), ("extreme_number", 10**12))
            )
        if prop_type == "string":
            mutations.extend(
                (
                    ("empty_string", ""),
                    ("long_string", "A" * _LONG_STRING_LEN),
                    ("sqli_canary", _SQLI_CANARY),
                    ("xss_canary", _XSS_CANARY),
                )
            )
        if isinstance(enum_vals := prop_schema.get("enum"), list) and enum_vals:
            mutations.append(
                (
                    "invalid_enum",
                    "__invalid_enum_value__"
                    if "__invalid_enum__" in enum_vals
                    else "__invalid_enum__",
                )
            )
        for mut_name, val in mutations:
            mutated = copy.deepcopy(base_payload)
            mutated[prop_name] = val
            candidates.append((mut_name, prop_name, valid_path, json_headers, mutated))

    candidates.extend(
        (
            ("empty_body", "$", valid_path, json_headers, {}),
            ("wrong_root_type", "$", valid_path, json_headers, []),
            ("wrong_root_type", "$", valid_path, json_headers, "invalid"),
        )
    )
    return candidates


def _scalar_param_mutations(
    prefix: str, p_type: str, p_schema: dict[str, Any], *, include_zero: bool
) -> list[tuple[str, str]]:
    muts: list[tuple[str, str]] = [(f"{prefix}_empty", "")]
    if p_type in {"integer", "number"}:
        muts.append((f"{prefix}_negative", "-1"))
        if include_zero:
            muts.append((f"{prefix}_zero", "0"))
        muts.extend(
            ((f"{prefix}_wrong_type", "not-a-number"), (f"{prefix}_extreme", "999999999999"))
        )
    elif p_type == "boolean":
        muts.append((f"{prefix}_wrong_type", "not-a-bool"))
    else:
        muts.extend(
            (
                (f"{prefix}_long", "A" * 2048),
                (f"{prefix}_sqli_canary", _SQLI_CANARY),
                (f"{prefix}_xss_canary", _XSS_CANARY),
            )
        )
    if isinstance(enum_vals := p_schema.get("enum"), list) and enum_vals:
        muts.append(
            (
                f"{prefix}_invalid_enum",
                "__invalid_enum_value__" if "__invalid_enum__" in enum_vals else "__invalid_enum__",
            )
        )
    return muts


def _select_endpoint_candidates(
    candidates: list[_Candidate], max_cases: int, rng: random.Random
) -> list[_Candidate]:
    if max_cases <= 0 or not candidates:
        return []
    if len(candidates) <= max_cases:
        ordered = list(candidates)
        rng.shuffle(ordered)
        return ordered
    buckets: dict[str, list[_Candidate]] = {}
    for cand in candidates:
        buckets.setdefault(cand[0], []).append(cand)
    for items in buckets.values():
        rng.shuffle(items)
    selected: list[_Candidate] = []
    leftovers: list[_Candidate] = []
    for cat in sorted(buckets.keys(), key=lambda c: (_MUTATION_PRIORITY.get(c, 99), c)):
        items = buckets[cat]
        if len(selected) < max_cases:
            selected.append(items[0])
            leftovers.extend(items[1:])
        else:
            leftovers.extend(items)
    if len(selected) < max_cases and leftovers:
        rng.shuffle(leftovers)
        selected.extend(leftovers[: max_cases - len(selected)])
    rng.shuffle(selected)
    return selected


def generate_fuzz_cases(
    spec: dict[str, Any] | str | Path,
    *,
    seed: int = 42,
    max_cases_per_endpoint: int = 12,
    include_methods: Sequence[str] = ("GET", "POST", "PUT", "PATCH", "DELETE"),
    spec_base_dir: str | Path | None = None,
) -> list[FuzzCase]:
    """Deterministically generate boundary and negative fuzz cases from an OpenAPI spec."""
    loaded_spec = load_openapi_spec(spec)
    paths_obj = loaded_spec.get("paths")
    allowed_methods = {m.upper() for m in include_methods} & _SUPPORTED_HTTP_METHODS
    if (
        not isinstance(paths_obj, dict)
        or not paths_obj
        or not allowed_methods
        or max_cases_per_endpoint <= 0
    ):
        return []

    resolver = _RefResolver(loaded_spec, spec_base_dir=resolve_spec_base_dir(spec, spec_base_dir))
    rng = random.Random(seed)
    server_prefix = _extract_primary_server_prefix(loaded_spec)
    cases: list[FuzzCase] = []
    case_counter = 0

    for template in sorted(k for k in paths_obj if isinstance(k, str)):
        path_item_res = resolver.resolve_ref(paths_obj[template])
        path_item = path_item_res.node
        if (
            path_item_res.cycle_detected
            or path_item_res.error is not None
            or not isinstance(path_item, dict)
        ):
            continue
        for op_key in sorted(
            m for m in path_item if isinstance(m, str) and m.upper() in allowed_methods
        ):
            method = op_key.upper()
            op_res = resolver.resolve_ref(
                path_item[op_key], doc=path_item_res.doc, doc_dir=path_item_res.doc_dir
            )
            operation = op_res.node
            if op_res.cycle_detected or op_res.error is not None or not isinstance(operation, dict):
                continue

            placeholders, param_schemas, query_params, header_params = _collect_operation_params(
                resolver,
                template,
                path_item,
                operation,
                path_doc=path_item_res.doc,
                path_doc_dir=path_item_res.doc_dir,
                op_doc=op_res.doc,
                op_doc_dir=op_res.doc_dir,
            )
            valid_param_values = {
                n: _sample_scalar_param_value(n, param_schemas.get(n, {}), is_path=True)
                for n in placeholders
            }
            valid_base_path = _join_server_prefix(
                server_prefix, _substitute_path(template, valid_param_values)
            )
            baseline_query = {
                qn: _sample_scalar_param_value(qn, qs)
                for qn, (qreq, qs) in sorted(query_params.items())
                if qreq
            }
            valid_path = _attach_query_params(valid_base_path, baseline_query)
            baseline_headers = {
                hn: _sample_scalar_param_value(hn, hs)
                for hn, (hreq, hs) in sorted(header_params.items())
                if hreq
            }

            req_schema: dict[str, Any] | None = None
            req_doc, req_dir = op_res.doc, op_res.doc_dir
            if "requestBody" in operation:
                req_res = resolver.resolve_ref(
                    operation["requestBody"], doc=op_res.doc, doc_dir=op_res.doc_dir
                )
                if (
                    not req_res.cycle_detected
                    and req_res.error is None
                    and isinstance(req_res.node, dict)
                    and (raw_sc := _pick_json_content_schema(req_res.node.get("content")))
                    is not None
                ):
                    norm_req, _, norm_doc, norm_dir = _normalize_schema(
                        resolver, raw_sc, doc=req_res.doc, doc_dir=req_res.doc_dir
                    )
                    if norm_req:
                        req_schema, req_doc, req_dir = norm_req, norm_doc, norm_dir

            base_headers = {"Accept": "application/json", **baseline_headers}
            json_headers = {
                "Accept": "application/json",
                "Content-Type": "application/json",
                **baseline_headers,
            }
            candidates: list[_Candidate] = (
                _generate_body_candidates(
                    resolver, req_schema, req_doc, req_dir, valid_path, json_headers
                )
                if req_schema is not None
                else []
            )
            baseline_body = (
                _build_sample_value(resolver, req_schema, doc=req_doc, doc_dir=req_dir)
                if req_schema is not None
                else None
            )
            param_headers = json_headers if req_schema is not None else base_headers

            if placeholders:
                if not candidates:
                    candidates.append(
                        ("baseline", "", valid_path, param_headers, copy.deepcopy(baseline_body))
                    )
                for pname in placeholders:
                    for mname, bad_val in (
                        ("path_param_negative", "-1"),
                        ("path_param_zero", "0"),
                        ("path_param_invalid", "invalid-id"),
                        ("path_param_extreme", "999999999999"),
                    ):
                        mp = {**valid_param_values, pname: bad_val}
                        mpath = _attach_query_params(
                            _join_server_prefix(server_prefix, _substitute_path(template, mp)),
                            baseline_query,
                        )
                        candidates.append(
                            (
                                mname,
                                f"path.{pname}",
                                mpath,
                                param_headers,
                                copy.deepcopy(baseline_body),
                            )
                        )

            for qn in sorted(query_params.keys()):
                qreq, qs = query_params[qn]
                if qreq:
                    omitted = {k: v for k, v in baseline_query.items() if k != qn}
                    candidates.append(
                        (
                            "query_param_missing",
                            f"query.{qn}",
                            _attach_query_params(valid_base_path, omitted),
                            param_headers,
                            copy.deepcopy(baseline_body),
                        )
                    )
                for mname, bad_val in _scalar_param_mutations(
                    "query_param", _primary_type(qs) if qs else "string", qs, include_zero=True
                ):
                    candidates.append(
                        (
                            mname,
                            f"query.{qn}",
                            _attach_query_params(valid_base_path, {**baseline_query, qn: bad_val}),
                            param_headers,
                            copy.deepcopy(baseline_body),
                        )
                    )

            for hn in sorted(header_params.keys()):
                hreq, hs = header_params[hn]
                stripped_h = {k: v for k, v in param_headers.items() if k.lower() != hn.lower()}
                if hreq:
                    candidates.append(
                        (
                            "header_param_missing",
                            f"header.{hn}",
                            valid_path,
                            stripped_h,
                            copy.deepcopy(baseline_body),
                        )
                    )
                for mname, bad_val in _scalar_param_mutations(
                    "header_param", _primary_type(hs) if hs else "string", hs, include_zero=False
                ):
                    candidates.append(
                        (
                            mname,
                            f"header.{hn}",
                            valid_path,
                            {**stripped_h, hn: bad_val},
                            copy.deepcopy(baseline_body),
                        )
                    )

            if not candidates:
                candidates.append(("baseline", "", valid_path, base_headers, None))

            for (
                mutation,
                field_path,
                concrete_path,
                headers,
                json_body,
            ) in _select_endpoint_candidates(candidates, max_cases_per_endpoint, rng):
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
