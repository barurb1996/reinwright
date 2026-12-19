"""Deterministic OpenAPI 3.0 and 3.1 contract validator."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal
from urllib.parse import unquote

from reinwright.contracts.openapi_loader import (
    _EXTERNAL_SCHEME_PREFIXES as _EXTERNAL_SCHEME_PREFIXES,
)
from reinwright.contracts.openapi_loader import (
    _compile_path_entry,
    _CompiledPathTemplate,
    _extract_path_prefixes,
    _normalize_url_path,
    _RefResolution,
    _RefResolver,
    _unresolved_ref_violation,
    load_openapi_spec,
    resolve_spec_base_dir,
)
from reinwright.contracts.openapi_loader import (
    _compile_path_template as _compile_path_template,
)
from reinwright.contracts.openapi_loader import (
    _resolve_json_pointer as _resolve_json_pointer,
)
from reinwright.contracts.openapi_loader import (
    _unescape_json_pointer as _unescape_json_pointer,
)
from reinwright.contracts.openapi_params import (
    _coerce_param_value as _coerce_param_value,
)
from reinwright.contracts.openapi_params import (
    _get_header_ci,
    _match_content_media_type,
    _pick_json_content_schema,
    validate_parameters,
    validate_response_headers,
)
from reinwright.contracts.openapi_schema import (
    _DATETIME_FORMAT_RE as _DATETIME_FORMAT_RE,
)
from reinwright.contracts.openapi_schema import (
    _EMAIL_FORMAT_RE as _EMAIL_FORMAT_RE,
)
from reinwright.contracts.openapi_schema import (
    _HIERARCHICAL_NET_SCHEMES as _HIERARCHICAL_NET_SCHEMES,
)
from reinwright.contracts.openapi_schema import (
    _MAX_VALIDATION_DEPTH as _MAX_VALIDATION_DEPTH,
)
from reinwright.contracts.openapi_schema import (
    _URI_SCHEME_RE as _URI_SCHEME_RE,
)
from reinwright.contracts.openapi_schema import (
    _UUID_FORMAT_RE as _UUID_FORMAT_RE,
)
from reinwright.contracts.openapi_schema import (
    _is_int_like as _is_int_like,
)
from reinwright.contracts.openapi_schema import (
    _is_number_like as _is_number_like,
)
from reinwright.contracts.openapi_schema import (
    _json_equal as _json_equal,
)
from reinwright.contracts.openapi_schema import (
    _matches_json_type as _matches_json_type,
)
from reinwright.contracts.openapi_schema import (
    _validate_string_format as _validate_string_format,
)
from reinwright.contracts.openapi_schema import (
    validate_schema,
)
from reinwright.exceptions import ContractSchemaError
from reinwright.redaction import (
    REDACTED,
    is_sensitive_header_name,
    is_sensitive_key,
    is_sensitive_query_param,
    redact_body,
    redact_inline_secrets,
    redact_url,
)
from reinwright.types import ContractViolation, NetworkRecord

__all__ = [
    "OpenAPIValidator",
    "load_openapi_spec",
]

_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "trace"})


def _is_sensitive_violation_path(path: str) -> bool:
    """Return True if a ContractViolation path points to a sensitive field/param/header."""
    if not path:
        return False
    # Extract trailing segment after '.', '[', or ':'
    tail = re.split(r"[.\[\]:]", path.strip())[-1].strip("'\"")
    if not tail:
        return False
    return (
        is_sensitive_key(tail) or is_sensitive_query_param(tail) or is_sensitive_header_name(tail)
    )


def _sanitize_contract_violation(violation: ContractViolation) -> ContractViolation:
    """Ensure no raw secret leaks into a ContractViolation produced on unredacted traffic."""
    sensitive_path = _is_sensitive_violation_path(violation.path)
    red_endpoint = redact_url(violation.endpoint) if violation.endpoint else violation.endpoint
    red_path = redact_inline_secrets(violation.path)
    red_message = redact_inline_secrets(violation.message)
    if sensitive_path and isinstance(violation.actual, str) and violation.actual:
        red_message = red_message.replace(violation.actual, REDACTED)
    red_expected = redact_body(violation.expected)
    red_actual = (
        REDACTED
        if violation.actual is not None and sensitive_path
        else redact_body(violation.actual)
    )
    if (
        red_endpoint == violation.endpoint
        and red_path == violation.path
        and red_message == violation.message
        and red_expected == violation.expected
        and red_actual == violation.actual
    ):
        return violation
    return violation.model_copy(
        update={
            "endpoint": red_endpoint,
            "path": red_path,
            "message": red_message,
            "expected": red_expected,
            "actual": red_actual,
        }
    )


class OpenAPIValidator:
    """Deterministic validator for OpenAPI 3.0 and 3.1 specifications."""

    def __init__(
        self,
        spec: str | Path | dict[str, Any],
        *,
        strict_paths: bool = False,
        spec_base_dir: str | Path | None = None,
    ) -> None:
        self.spec: dict[str, Any] = load_openapi_spec(spec)
        self.strict_paths = strict_paths
        resolved_base_dir = resolve_spec_base_dir(spec, spec_base_dir)
        self._resolver = _RefResolver(self.spec, spec_base_dir=resolved_base_dir)
        self._spec_base_dir: Path | None = self._resolver.spec_base_dir
        self._external_doc_cache: dict[Path, Any] = self._resolver.external_doc_cache

        raw_paths = self.spec.get("paths")
        if raw_paths is None:
            raw_paths = {}
        if not isinstance(raw_paths, dict):
            raise ContractSchemaError("OpenAPI specification 'paths' must be an object.")
        self._server_prefixes = _extract_path_prefixes(self.spec)
        self._compiled_paths: list[_CompiledPathTemplate] = [
            _compile_path_entry(template) for template in raw_paths if isinstance(template, str)
        ]
        # Prefer exact static paths, then more specific partial-segment templates, then wildcards.
        self._compiled_paths.sort(key=lambda entry: entry.sort_key)

    @staticmethod
    def _unresolved_ref_violation(
        *,
        endpoint: str,
        method: str,
        json_path: str,
        res: _RefResolution,
    ) -> ContractViolation:
        return _unresolved_ref_violation(
            endpoint=endpoint,
            method=method,
            json_path=json_path,
            res=res,
        )

    def _load_external_doc(
        self,
        file_part: str,
        current_doc_dir: Path | None,
    ) -> tuple[Any, Path | None, str | None]:
        """Safely load a local relative external JSON/YAML `$ref` confined to `spec_base_dir`."""
        return self._resolver.load_external_doc(file_part, current_doc_dir)

    def _resolve_ref(
        self,
        node: Any,
        seen_refs: frozenset[str] = frozenset(),
        *,
        doc: Any = None,
        doc_dir: Path | None = None,
    ) -> _RefResolution:
        """Resolve internal and local relative external `$ref` chains with cycle protection."""
        return self._resolver.resolve_ref(node, seen_refs, doc=doc, doc_dir=doc_dir)

    def _match_path(self, url_or_path: str) -> tuple[str, dict[str, str]] | None:
        raw_path = _normalize_url_path(url_or_path)
        candidates = [raw_path]
        for prefix in self._server_prefixes:
            if raw_path == prefix:
                candidates.append("/")
            elif raw_path.startswith(prefix + "/"):
                candidates.append(raw_path[len(prefix) :])

        for candidate in candidates:
            for entry in self._compiled_paths:
                match = entry.regex.match(candidate)
                if match is not None:
                    return entry.template, {
                        entry.param_map[k]: unquote(v) for k, v in match.groupdict().items()
                    }
        return None

    def _select_response(
        self,
        responses: dict[str, Any],
        status: int,
        *,
        allow_default: bool = True,
    ) -> tuple[str, dict[str, Any]] | None:
        status_str = str(status)
        if status_str in responses:
            return status_str, responses[status_str]
        wildcard_upper = f"{status // 100}XX"
        wildcard_lower = f"{status // 100}xx"
        if wildcard_upper in responses:
            return wildcard_upper, responses[wildcard_upper]
        if wildcard_lower in responses:
            return wildcard_lower, responses[wildcard_lower]
        if allow_default and "default" in responses:
            return "default", responses["default"]
        return None

    def validate_record(self, record: NetworkRecord) -> list[ContractViolation]:
        """Validate a captured `NetworkRecord` against the OpenAPI specification."""
        raw = record.unredacted_record()
        violations = self.validate_interaction(
            method=raw.method,
            url_or_path=raw.url,
            status=raw.status,
            request_body=raw.request_body,
            response_body=raw.response_body,
            request_headers=raw.request_headers,
            response_headers=raw.response_headers,
        )
        if not violations:
            return violations
        return [_sanitize_contract_violation(v) for v in violations]

    def _validate_request_body(
        self,
        *,
        template: str,
        method: str,
        operation: dict[str, Any],
        request_body: Any,
        request_headers: Mapping[str, str] | None,
        op_doc: Any,
        op_doc_dir: Path | None,
    ) -> list[ContractViolation]:
        if "requestBody" not in operation:
            return []
        req_res = self._resolve_ref(
            operation["requestBody"],
            doc=op_doc,
            doc_dir=op_doc_dir,
        )
        if req_res.error is not None:
            return [
                self._unresolved_ref_violation(
                    endpoint=template,
                    method=method,
                    json_path="requestBody",
                    res=req_res,
                )
            ]
        if not isinstance(req_res.node, dict):
            return []

        req_body_spec = req_res.node
        is_required = bool(req_body_spec.get("required", False))
        req_content = req_body_spec.get("content")
        req_ct_header = _get_header_ci(request_headers, "content-type")
        req_schema: dict[str, Any] | None = None
        violations: list[ContractViolation] = []

        if request_body is None:
            if is_required:
                violations.append(
                    ContractViolation(
                        kind="openapi_missing_request_body",
                        endpoint=template,
                        method=method,
                        path="requestBody",
                        message=f"Required request body is missing for {method} {template}.",
                        expected="non-null request body",
                        actual=None,
                    )
                )
            return violations

        if req_ct_header and isinstance(req_content, dict) and req_content:
            ct_ok, norm_ct, matched_schema = _match_content_media_type(req_content, req_ct_header)
            if not ct_ok:
                violations.append(
                    ContractViolation(
                        kind="openapi_content_type_mismatch",
                        endpoint=template,
                        method=method,
                        path="requestHeaders.content-type",
                        message=(
                            f"Request Content-Type {norm_ct!r} does not match "
                            f"OpenAPI spec media types {sorted(req_content.keys())} "
                            f"for {method} {template}."
                        ),
                        expected=sorted(req_content.keys()),
                        actual=norm_ct,
                    )
                )
            else:
                req_schema = matched_schema
        else:
            req_schema = _pick_json_content_schema(req_content)

        if req_schema is not None:
            violations.extend(
                self._validate_schema(
                    value=request_body,
                    schema=req_schema,
                    endpoint=template,
                    method=method,
                    json_path="requestBody",
                    seen_refs=frozenset(),
                    doc=req_res.doc,
                    doc_dir=req_res.doc_dir,
                    depth=0,
                    direction="request",
                )
            )
        return violations

    def _validate_response(
        self,
        *,
        template: str,
        method: str,
        operation: dict[str, Any],
        status: int | None,
        response_body: Any,
        response_headers: Mapping[str, str] | None,
        op_doc: Any,
        op_doc_dir: Path | None,
        allow_undocumented_status: bool = False,
        allow_default_fallback: bool = True,
    ) -> list[ContractViolation]:
        if status is None:
            return []
        responses = operation.get("responses")
        if not isinstance(responses, dict) or not responses:
            return []

        selected = self._select_response(responses, status, allow_default=allow_default_fallback)
        if selected is None:
            if allow_undocumented_status:
                return []
            return [
                ContractViolation(
                    kind="openapi_unexpected_status",
                    endpoint=template,
                    method=method,
                    path="status",
                    message=(
                        f"Unexpected status {status} for {method} {template}; "
                        f"expected one of {sorted(responses.keys())}."
                    ),
                    expected=sorted(responses.keys()),
                    actual=status,
                )
            ]

        _, resp_spec_raw = selected
        resp_res = self._resolve_ref(
            resp_spec_raw,
            doc=op_doc,
            doc_dir=op_doc_dir,
        )
        if resp_res.error is not None:
            return [
                self._unresolved_ref_violation(
                    endpoint=template,
                    method=method,
                    json_path="responseBody",
                    res=resp_res,
                )
            ]
        if not isinstance(resp_res.node, dict):
            return []

        resp_content = resp_res.node.get("content")
        resp_ct_header = _get_header_ci(response_headers, "content-type")
        resp_schema: dict[str, Any] | None = None
        violations: list[ContractViolation] = []

        violations.extend(
            validate_response_headers(
                self._resolver,
                template=template,
                method=method,
                response_spec=resp_res.node,
                response_headers=response_headers,
                resp_doc=resp_res.doc,
                resp_doc_dir=resp_res.doc_dir,
            )
        )

        if resp_ct_header and isinstance(resp_content, dict) and resp_content:
            ct_ok, norm_ct, matched_schema = _match_content_media_type(resp_content, resp_ct_header)
            if not ct_ok:
                violations.append(
                    ContractViolation(
                        kind="openapi_content_type_mismatch",
                        endpoint=template,
                        method=method,
                        path="responseHeaders.content-type",
                        message=(
                            f"Response Content-Type {norm_ct!r} does not match "
                            f"OpenAPI spec media types {sorted(resp_content.keys())} "
                            f"for {method} {template}."
                        ),
                        expected=sorted(resp_content.keys()),
                        actual=norm_ct,
                    )
                )
            else:
                resp_schema = matched_schema
        else:
            resp_schema = _pick_json_content_schema(resp_content)

        if resp_schema is not None:
            violations.extend(
                self._validate_schema(
                    value=response_body,
                    schema=resp_schema,
                    endpoint=template,
                    method=method,
                    json_path="responseBody",
                    seen_refs=frozenset(),
                    doc=resp_res.doc,
                    doc_dir=resp_res.doc_dir,
                    depth=0,
                    direction="response",
                )
            )
        return violations

    def validate_response(
        self,
        *,
        method: str,
        url_or_path: str,
        status: int | None,
        response_body: Any = None,
        response_headers: Mapping[str, str] | None = None,
        allow_undocumented_status: bool = False,
        allow_default_fallback: bool = True,
    ) -> list[ContractViolation]:
        """Validate only the HTTP response (status, headers, content-type, body) against the spec.

        Useful for negative/fuzz testing where requests are intentionally malformed
        while server responses must still conform to documented OpenAPI schemas.
        """
        norm_method = method.upper()
        matched = self._match_path(url_or_path)
        if matched is None:
            return []

        template, _ = matched
        raw_path_item = self.spec.get("paths", {}).get(template, {})
        path_item_res = self._resolve_ref(raw_path_item)
        if path_item_res.error is not None or not isinstance(path_item_res.node, dict):
            return []

        op_key = norm_method.lower()
        if op_key not in path_item_res.node:
            return []

        op_res = self._resolve_ref(
            path_item_res.node[op_key],
            doc=path_item_res.doc,
            doc_dir=path_item_res.doc_dir,
        )
        if op_res.error is not None or not isinstance(op_res.node, dict):
            return []

        violations = self._validate_response(
            template=template,
            method=norm_method,
            operation=op_res.node,
            status=status,
            response_body=response_body,
            response_headers=response_headers,
            op_doc=op_res.doc,
            op_doc_dir=op_res.doc_dir,
            allow_undocumented_status=allow_undocumented_status,
            allow_default_fallback=allow_default_fallback,
        )
        if not violations:
            return violations
        return [_sanitize_contract_violation(v) for v in violations]

    def validate_interaction(
        self,
        *,
        method: str,
        url_or_path: str,
        status: int | None,
        request_body: Any = None,
        response_body: Any = None,
        request_headers: Mapping[str, str] | None = None,
        response_headers: Mapping[str, str] | None = None,
    ) -> list[ContractViolation]:
        """Validate a single HTTP interaction against the OpenAPI specification."""
        norm_method = method.upper()
        matched = self._match_path(url_or_path)
        if matched is None:
            if self.strict_paths:
                return [
                    ContractViolation(
                        kind="openapi_unknown_path",
                        endpoint=_normalize_url_path(url_or_path),
                        method=norm_method,
                        path="$",
                        message=f"Endpoint {norm_method} {url_or_path!r} is not defined in OpenAPI spec.",
                        expected="documented OpenAPI path",
                        actual=_normalize_url_path(url_or_path),
                    )
                ]
            return []

        template, path_params = matched
        raw_path_item = self.spec.get("paths", {}).get(template, {})
        path_item_res = self._resolve_ref(raw_path_item)
        if path_item_res.error is not None:
            return [
                self._unresolved_ref_violation(
                    endpoint=template,
                    method=norm_method,
                    json_path="$",
                    res=path_item_res,
                )
            ]
        path_item = path_item_res.node
        if not isinstance(path_item, dict):
            return []

        op_key = norm_method.lower()
        if op_key not in path_item:
            return [
                ContractViolation(
                    kind="openapi_method_not_allowed",
                    endpoint=template,
                    method=norm_method,
                    path="$",
                    message=f"Method {norm_method} is not defined for OpenAPI path {template!r}.",
                    expected=[m.upper() for m in path_item if m.lower() in _HTTP_METHODS],
                    actual=norm_method,
                )
            ]

        op_res = self._resolve_ref(
            path_item[op_key],
            doc=path_item_res.doc,
            doc_dir=path_item_res.doc_dir,
        )
        if op_res.error is not None:
            return [
                self._unresolved_ref_violation(
                    endpoint=template,
                    method=norm_method,
                    json_path="$",
                    res=op_res,
                )
            ]
        operation = op_res.node
        if not isinstance(operation, dict):
            return []

        violations: list[ContractViolation] = []
        violations.extend(
            self._validate_parameters(
                template=template,
                method=norm_method,
                url_or_path=url_or_path,
                path_item=path_item,
                operation=operation,
                path_params=path_params,
                request_headers=request_headers,
                path_doc=path_item_res.doc,
                path_doc_dir=path_item_res.doc_dir,
                op_doc=op_res.doc,
                op_doc_dir=op_res.doc_dir,
            )
        )
        violations.extend(
            self._validate_request_body(
                template=template,
                method=norm_method,
                operation=operation,
                request_body=request_body,
                request_headers=request_headers,
                op_doc=op_res.doc,
                op_doc_dir=op_res.doc_dir,
            )
        )
        violations.extend(
            self._validate_response(
                template=template,
                method=norm_method,
                operation=operation,
                status=status,
                response_body=response_body,
                response_headers=response_headers,
                op_doc=op_res.doc,
                op_doc_dir=op_res.doc_dir,
            )
        )
        return violations

    def _validate_parameters(
        self,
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
        return validate_parameters(
            self._resolver,
            template=template,
            method=method,
            url_or_path=url_or_path,
            path_item=path_item,
            operation=operation,
            path_params=path_params,
            request_headers=request_headers,
            path_doc=path_doc,
            path_doc_dir=path_doc_dir,
            op_doc=op_doc,
            op_doc_dir=op_doc_dir,
        )

    def _validate_schema(
        self,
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
        direction: Literal["request", "response"] | None = None,
    ) -> list[ContractViolation]:
        return validate_schema(
            self._resolver,
            value=value,
            schema=schema,
            endpoint=endpoint,
            method=method,
            json_path=json_path,
            seen_refs=seen_refs,
            doc=doc,
            doc_dir=doc_dir,
            depth=depth,
            direction=direction,
        )
