"""Deterministic OpenAPI 3.0 and 3.1 contract validator."""

from __future__ import annotations

import ipaddress
import json
import math
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from reinwright.exceptions import ContractSchemaError
from reinwright.types import ContractViolation, NetworkRecord

_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "trace"})
_MAX_VALIDATION_DEPTH = 128
_EXTERNAL_SCHEME_PREFIXES = ("http:", "https:", "file:", "ftp:", "urn:", "data:")

_EMAIL_FORMAT_RE = re.compile(r"^[^@\s]+@[^@\s@]+\.[^@\s@]+$")
_UUID_FORMAT_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_DATETIME_FORMAT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$"
)
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_HIERARCHICAL_NET_SCHEMES = frozenset({"http", "https", "ftp", "ws", "wss"})


@dataclass(frozen=True)
class _RefResolution:
    """Result of resolving an OpenAPI `$ref` chain."""

    node: Any
    seen_refs: frozenset[str]
    cycle_detected: bool
    doc: Any
    doc_dir: Path | None
    error: str | None = None
    failed_ref: str | None = None


def load_openapi_spec(source: str | Path | dict[str, Any]) -> dict[str, Any]:
    """Load an OpenAPI 3.0/3.1 specification from a dict, JSON string, or JSON/YAML file.

    JSON files are parsed using Python's stdlib `json`. YAML files (`.yaml`/`.yml`)
    lazily import `yaml` (PyYAML) and raise `ContractSchemaError` with installation
    instructions if `pyyaml` is not installed.
    """
    if isinstance(source, dict):
        return dict(source)

    if isinstance(source, str):
        stripped = source.lstrip()
        if stripped.startswith("{"):
            try:
                loaded = json.loads(source)
            except json.JSONDecodeError as exc:
                raise ContractSchemaError(f"Invalid OpenAPI JSON string: {exc}") from exc
            if not isinstance(loaded, dict):
                raise ContractSchemaError("OpenAPI specification root must be a JSON object.")
            return loaded
        path = Path(source)
    elif isinstance(source, Path):
        path = source
    else:
        raise ContractSchemaError(f"Unsupported OpenAPI spec source type: {type(source).__name__}")

    if not path.exists() or not path.is_file():
        raise ContractSchemaError(f"OpenAPI specification file not found: {path}")

    raw_text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()

    if suffix in {".yaml", ".yml"}:
        try:
            import yaml
        except ImportError as exc:
            raise ContractSchemaError(
                "PyYAML is required to load YAML OpenAPI specifications. "
                "Install it with: pip install reinwright[contracts]"
            ) from exc
        try:
            loaded = yaml.safe_load(raw_text)
        except Exception as exc:  # noqa: BLE001
            raise ContractSchemaError(f"Failed to parse YAML OpenAPI spec {path}: {exc}") from exc
    else:
        try:
            loaded = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ContractSchemaError(f"Failed to parse JSON OpenAPI spec {path}: {exc}") from exc

    if not isinstance(loaded, dict):
        raise ContractSchemaError(f"OpenAPI specification root in {path} must be an object.")
    return loaded


def _unescape_json_pointer(token: str) -> str:
    """Decode an RFC 6901 URI-fragment JSON Pointer token (percent-decode first, then ~1 / ~0)."""
    return unquote(token).replace("~1", "/").replace("~0", "~")


def _resolve_json_pointer(doc: Any, pointer: str, raw_ref: str) -> tuple[Any, str | None]:
    """Traverse an RFC 6901 JSON Pointer (starting with `/`) within *doc*."""
    target: Any = doc
    for raw_part in pointer[1:].split("/"):
        part = _unescape_json_pointer(raw_part)
        if isinstance(target, dict) and part in target:
            target = target[part]
        elif isinstance(target, list) and part.isdigit():
            idx = int(part)
            if 0 <= idx < len(target):
                target = target[idx]
            else:
                return None, f"Unresolvable OpenAPI $ref {raw_ref!r}: index {idx} out of range."
        else:
            return None, f"Unresolvable OpenAPI $ref {raw_ref!r}: segment {part!r} not found."
    return target, None


def _extract_path_prefixes(spec: dict[str, Any]) -> list[str]:
    servers = spec.get("servers")
    if not isinstance(servers, list):
        return []
    prefixes: list[str] = []
    for srv in servers:
        if not isinstance(srv, dict):
            continue
        raw_url = srv.get("url")
        if not isinstance(raw_url, str) or not raw_url:
            continue
        parsed = urlsplit(raw_url)
        path = parsed.path.rstrip("/")
        if path and path != "/":
            prefixes.append(path)
    # Longest prefixes first so `/api/v1` is tried before `/api`.
    prefixes.sort(key=len, reverse=True)
    return prefixes


def _normalize_url_path(url_or_path: str) -> str:
    if not url_or_path:
        return "/"
    parsed = urlsplit(url_or_path)
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = f"/{path}"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return path


def _compile_path_template(template: str) -> tuple[re.Pattern[str], int, int, dict[str, str]]:
    """Return `(regex, literal_segment_count, param_count, group_to_param_name)`."""
    normalized = template if template.startswith("/") else f"/{template}"
    if len(normalized) > 1 and normalized.endswith("/"):
        normalized = normalized.rstrip("/")
    if normalized == "/":
        return re.compile(r"^/$"), 1, 0, {}

    segments = [seg for seg in normalized.split("/") if seg]
    regex_parts: list[str] = []
    param_map: dict[str, str] = {}
    literal_count = 0
    param_count = 0
    for seg in segments:
        if seg.startswith("{") and seg.endswith("}") and len(seg) > 2:
            group_name = f"p{param_count}"
            param_map[group_name] = seg[1:-1]
            regex_parts.append(f"(?P<{group_name}>[^/]+)")
            param_count += 1
        else:
            regex_parts.append(re.escape(seg))
            literal_count += 1
    pattern = re.compile("^/" + "/".join(regex_parts) + "$")
    return pattern, literal_count, param_count, param_map


def _is_int_like(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number_like(value: Any) -> bool:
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


def _get_header_ci(headers: Mapping[str, str] | None, target: str) -> str | None:
    """Case-insensitive header lookup."""
    if not headers:
        return None
    lower_target = target.lower()
    for name, val in headers.items():
        if name.lower() == lower_target:
            return val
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


def _pick_json_content_schema(content: Any) -> dict[str, Any] | None:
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
        if spec_base_dir is not None:
            self._spec_base_dir: Path | None = Path(spec_base_dir).resolve()
        elif isinstance(spec, Path):
            self._spec_base_dir = spec.resolve().parent
        elif isinstance(spec, str) and not spec.lstrip().startswith("{"):
            self._spec_base_dir = Path(spec).resolve().parent
        else:
            self._spec_base_dir = None
        self._external_doc_cache: dict[Path, Any] = {}
        raw_paths = self.spec.get("paths")
        if raw_paths is None:
            raw_paths = {}
        if not isinstance(raw_paths, dict):
            raise ContractSchemaError("OpenAPI specification 'paths' must be an object.")
        self._server_prefixes = _extract_path_prefixes(self.spec)
        self._compiled_paths: list[tuple[str, re.Pattern[str], int, int, dict[str, str]]] = []
        for template in raw_paths:
            if isinstance(template, str):
                regex, literals, params, param_map = _compile_path_template(template)
                self._compiled_paths.append((template, regex, literals, params, param_map))
        # Prefer exact/more literal paths before parameterized ones.
        self._compiled_paths.sort(key=lambda item: (item[3], -item[2], -len(item[0])))

    @staticmethod
    def _unresolved_ref_violation(
        *,
        endpoint: str,
        method: str,
        json_path: str,
        res: _RefResolution,
    ) -> ContractViolation:
        return ContractViolation(
            kind="openapi_unresolved_ref",
            endpoint=endpoint,
            method=method,
            path=json_path,
            message=res.error or f"Unresolvable OpenAPI $ref at {json_path}: {res.failed_ref!r}.",
            expected="resolvable $ref",
            actual=res.failed_ref,
        )

    def _load_external_doc(
        self,
        file_part: str,
        current_doc_dir: Path | None,
    ) -> tuple[Any, Path | None, str | None]:
        """Safely load a local relative external JSON/YAML `$ref` confined to `spec_base_dir`."""
        lower_file = file_part.lower()
        if "://" in file_part or lower_file.startswith(_EXTERNAL_SCHEME_PREFIXES):
            return (
                None,
                None,
                f"Remote or URI-scheme external OpenAPI $ref is not resolvable offline: {file_part!r}.",
            )
        if self._spec_base_dir is None or current_doc_dir is None:
            return (
                None,
                None,
                f"External OpenAPI $ref {file_part!r} cannot be resolved without spec_base_dir.",
            )

        decoded_file = unquote(file_part)
        if Path(decoded_file).is_absolute() or (
            len(decoded_file) >= 2 and decoded_file[1] == ":" and decoded_file[0].isalpha()
        ):
            return (
                None,
                None,
                f"Absolute external OpenAPI $ref path is not permitted: {file_part!r}.",
            )

        try:
            candidate = (current_doc_dir / decoded_file).resolve()
            candidate.relative_to(self._spec_base_dir)
        except (OSError, ValueError):
            return (
                None,
                None,
                f"External OpenAPI $ref {file_part!r} escapes spec_base_dir.",
            )

        if candidate in self._external_doc_cache:
            return self._external_doc_cache[candidate], candidate.parent, None

        if not candidate.exists() or not candidate.is_file():
            return (
                None,
                None,
                f"External OpenAPI $ref file not found: {file_part!r}.",
            )

        try:
            raw_text = candidate.read_text(encoding="utf-8")
        except OSError as exc:
            return None, None, f"Failed to read external OpenAPI $ref {file_part!r}: {exc}"

        suffix = candidate.suffix.lower()
        if suffix in {".yaml", ".yml"}:
            try:
                import yaml
            except ImportError:
                return (
                    None,
                    None,
                    f"PyYAML is required to resolve YAML external OpenAPI $ref {file_part!r}.",
                )
            try:
                loaded = yaml.safe_load(raw_text)
            except Exception as exc:  # noqa: BLE001
                return (
                    None,
                    None,
                    f"Failed to parse YAML external OpenAPI $ref {file_part!r}: {exc}",
                )
        else:
            try:
                loaded = json.loads(raw_text)
            except json.JSONDecodeError as exc:
                return (
                    None,
                    None,
                    f"Failed to parse JSON external OpenAPI $ref {file_part!r}: {exc}",
                )

        if not isinstance(loaded, (dict, list)):
            return (
                None,
                None,
                f"External OpenAPI $ref document {file_part!r} must be a JSON/YAML object or array.",
            )

        self._external_doc_cache[candidate] = loaded
        return loaded, candidate.parent, None

    def _resolve_ref(
        self,
        node: Any,
        seen_refs: frozenset[str] = frozenset(),
        *,
        doc: Any = None,
        doc_dir: Path | None = None,
    ) -> _RefResolution:
        """Resolve internal and local relative external `$ref` chains with cycle protection."""
        active_doc: Any = self.spec if doc is None else doc
        active_dir: Path | None = self._spec_base_dir if doc is None and doc_dir is None else doc_dir
        current = node
        refs = seen_refs

        while isinstance(current, dict) and isinstance(current.get("$ref"), str):
            ref = current["$ref"]
            file_part, hash_sep, frag = ref.partition("#")

            if file_part == "":
                # Internal reference within the active document.
                if not hash_sep or not frag.startswith("/"):
                    return _RefResolution(
                        node=current,
                        seen_refs=refs,
                        cycle_detected=False,
                        doc=active_doc,
                        doc_dir=active_dir,
                        error=f"Invalid or unresolvable OpenAPI $ref pointer: {ref!r}.",
                        failed_ref=ref,
                    )
                canonical = f"{id(active_doc)}#{frag}"
                if canonical in refs:
                    return _RefResolution(
                        node=current,
                        seen_refs=refs,
                        cycle_detected=True,
                        doc=active_doc,
                        doc_dir=active_dir,
                    )
                target, err = _resolve_json_pointer(active_doc, frag, ref)
                if err is not None:
                    return _RefResolution(
                        node=current,
                        seen_refs=refs,
                        cycle_detected=False,
                        doc=active_doc,
                        doc_dir=active_dir,
                        error=err,
                        failed_ref=ref,
                    )
                refs = refs | {canonical}
                target_doc = active_doc
                target_dir = active_dir
            else:
                ext_doc, ext_dir, load_err = self._load_external_doc(file_part, active_dir)
                if load_err is not None:
                    return _RefResolution(
                        node=current,
                        seen_refs=refs,
                        cycle_detected=False,
                        doc=active_doc,
                        doc_dir=active_dir,
                        error=load_err,
                        failed_ref=ref,
                    )
                if frag == "":
                    canonical = f"{id(ext_doc)}#"
                    if canonical in refs:
                        return _RefResolution(
                            node=current,
                            seen_refs=refs,
                            cycle_detected=True,
                            doc=ext_doc,
                            doc_dir=ext_dir,
                        )
                    target = ext_doc
                elif frag.startswith("/"):
                    canonical = f"{id(ext_doc)}#{frag}"
                    if canonical in refs:
                        return _RefResolution(
                            node=current,
                            seen_refs=refs,
                            cycle_detected=True,
                            doc=ext_doc,
                            doc_dir=ext_dir,
                        )
                    target, err = _resolve_json_pointer(ext_doc, frag, ref)
                    if err is not None:
                        return _RefResolution(
                            node=current,
                            seen_refs=refs,
                            cycle_detected=False,
                            doc=ext_doc,
                            doc_dir=ext_dir,
                            error=err,
                            failed_ref=ref,
                        )
                else:
                    return _RefResolution(
                        node=current,
                        seen_refs=refs,
                        cycle_detected=False,
                        doc=active_doc,
                        doc_dir=active_dir,
                        error=f"Invalid JSON Pointer fragment in external OpenAPI $ref: {ref!r}.",
                        failed_ref=ref,
                    )
                refs = refs | {canonical}
                target_doc = ext_doc
                target_dir = ext_dir

            if isinstance(target, dict):
                # OpenAPI 3.1 allows sibling keywords alongside $ref.
                siblings = {k: v for k, v in current.items() if k != "$ref"}
                if siblings:
                    merged = dict(target)
                    merged.update(siblings)
                    current = merged
                else:
                    current = target
            else:
                current = target
            active_doc = target_doc
            active_dir = target_dir

        return _RefResolution(
            node=current,
            seen_refs=refs,
            cycle_detected=False,
            doc=active_doc,
            doc_dir=active_dir,
        )

    def _match_path(self, url_or_path: str) -> tuple[str, dict[str, str]] | None:
        raw_path = _normalize_url_path(url_or_path)
        candidates = [raw_path]
        for prefix in self._server_prefixes:
            if raw_path == prefix:
                candidates.append("/")
            elif raw_path.startswith(prefix + "/"):
                candidates.append(raw_path[len(prefix) :])

        for candidate in candidates:
            for template, regex, _, _, param_map in self._compiled_paths:
                match = regex.match(candidate)
                if match is not None:
                    return template, {param_map[k]: v for k, v in match.groupdict().items()}
        return None

    def _select_response(
        self,
        responses: dict[str, Any],
        status: int,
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
        if "default" in responses:
            return "default", responses["default"]
        return None

    def validate_record(self, record: NetworkRecord) -> list[ContractViolation]:
        """Validate a captured `NetworkRecord` against the OpenAPI specification."""
        return self.validate_interaction(
            method=record.method,
            url_or_path=record.url,
            status=record.status,
            request_body=record.request_body,
            response_body=record.response_body,
            request_headers=record.request_headers,
            response_headers=record.response_headers,
        )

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

        # Validate path, query, and header parameters declared in OpenAPI parameters.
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

        # Validate requestBody if defined.
        if "requestBody" in operation:
            req_res = self._resolve_ref(
                operation["requestBody"],
                doc=op_res.doc,
                doc_dir=op_res.doc_dir,
            )
            if req_res.error is not None:
                violations.append(
                    self._unresolved_ref_violation(
                        endpoint=template,
                        method=norm_method,
                        json_path="requestBody",
                        res=req_res,
                    )
                )
            elif isinstance(req_res.node, dict):
                req_body_spec = req_res.node
                is_required = bool(req_body_spec.get("required", False))
                req_content = req_body_spec.get("content")
                req_ct_header = _get_header_ci(request_headers, "content-type")
                req_schema: dict[str, Any] | None = None

                if request_body is None:
                    if is_required:
                        violations.append(
                            ContractViolation(
                                kind="openapi_missing_request_body",
                                endpoint=template,
                                method=norm_method,
                                path="requestBody",
                                message=f"Required request body is missing for {norm_method} {template}.",
                                expected="non-null request body",
                                actual=None,
                            )
                        )
                else:
                    if req_ct_header and isinstance(req_content, dict) and req_content:
                        ct_ok, norm_ct, matched_schema = _match_content_media_type(
                            req_content, req_ct_header
                        )
                        if not ct_ok:
                            violations.append(
                                ContractViolation(
                                    kind="openapi_content_type_mismatch",
                                    endpoint=template,
                                    method=norm_method,
                                    path="requestHeaders.content-type",
                                    message=(
                                        f"Request Content-Type {norm_ct!r} does not match "
                                        f"OpenAPI spec media types {sorted(req_content.keys())} "
                                        f"for {norm_method} {template}."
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
                                method=norm_method,
                                json_path="requestBody",
                                seen_refs=frozenset(),
                                doc=req_res.doc,
                                doc_dir=req_res.doc_dir,
                                depth=0,
                            )
                        )

        # Validate response status & body when status is known.
        if status is not None:
            responses = operation.get("responses")
            if isinstance(responses, dict) and responses:
                selected = self._select_response(responses, status)
                if selected is None:
                    violations.append(
                        ContractViolation(
                            kind="openapi_unexpected_status",
                            endpoint=template,
                            method=norm_method,
                            path="status",
                            message=(
                                f"Unexpected status {status} for {norm_method} {template}; "
                                f"expected one of {sorted(responses.keys())}."
                            ),
                            expected=sorted(responses.keys()),
                            actual=status,
                        )
                    )
                else:
                    _, resp_spec_raw = selected
                    resp_res = self._resolve_ref(
                        resp_spec_raw,
                        doc=op_res.doc,
                        doc_dir=op_res.doc_dir,
                    )
                    if resp_res.error is not None:
                        violations.append(
                            self._unresolved_ref_violation(
                                endpoint=template,
                                method=norm_method,
                                json_path="responseBody",
                                res=resp_res,
                            )
                        )
                    elif isinstance(resp_res.node, dict):
                        resp_content = resp_res.node.get("content")
                        resp_ct_header = _get_header_ci(response_headers, "content-type")
                        resp_schema: dict[str, Any] | None = None

                        if resp_ct_header and isinstance(resp_content, dict) and resp_content:
                            ct_ok, norm_ct, matched_schema = _match_content_media_type(
                                resp_content, resp_ct_header
                            )
                            if not ct_ok:
                                violations.append(
                                    ContractViolation(
                                        kind="openapi_content_type_mismatch",
                                        endpoint=template,
                                        method=norm_method,
                                        path="responseHeaders.content-type",
                                        message=(
                                            f"Response Content-Type {norm_ct!r} does not match "
                                            f"OpenAPI spec media types {sorted(resp_content.keys())} "
                                            f"for {norm_method} {template}."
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
                                    method=norm_method,
                                    json_path="responseBody",
                                    seen_refs=frozenset(),
                                    doc=resp_res.doc,
                                    doc_dir=resp_res.doc_dir,
                                    depth=0,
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
        violations: list[ContractViolation] = []
        combined_params: dict[tuple[str, str], tuple[dict[str, Any], Any, Path | None]] = {}
        for source_list, src_doc, src_dir in (
            (path_item.get("parameters"), path_doc, path_doc_dir),
            (operation.get("parameters"), op_doc, op_doc_dir),
        ):
            if not isinstance(source_list, list):
                continue
            for raw_param in source_list:
                param_res = self._resolve_ref(raw_param, doc=src_doc, doc_dir=src_dir)
                if param_res.error is not None:
                    violations.append(
                        self._unresolved_ref_violation(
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

        parsed_query = parse_qs(urlsplit(url_or_path).query, keep_blank_values=True)
        lowered_headers = {k.lower(): v for k, v in (request_headers or {}).items()}

        for (loc, _), (param_spec, param_doc, param_dir) in combined_params.items():
            name = str(param_spec["name"])
            is_required = param_spec.get("required") is True
            json_path = f"{loc}.{name}"
            schema = param_spec.get("schema")

            if loc == "path":
                if name not in path_params:
                    continue
                raw_val = path_params[name]
                if not isinstance(schema, dict):
                    continue
                schema_res = self._resolve_ref(schema, doc=param_doc, doc_dir=param_dir)
                if schema_res.error is not None:
                    violations.append(
                        self._unresolved_ref_violation(
                            endpoint=template,
                            method=method,
                            json_path=json_path,
                            res=schema_res,
                        )
                    )
                    continue
                resolved_schema = schema_res.node
                if schema_res.cycle_detected or not isinstance(resolved_schema, dict):
                    continue
                coerced = _coerce_param_value(raw_val, resolved_schema)
                violations.extend(
                    self._validate_schema(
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
                )
            elif loc == "query":
                if name not in parsed_query:
                    if is_required:
                        violations.append(
                            ContractViolation(
                                kind="openapi_missing_query_param",
                                endpoint=template,
                                method=method,
                                path=json_path,
                                message=(
                                    f"Missing required query parameter {name!r} for "
                                    f"{method} {template}."
                                ),
                                expected=name,
                                actual=sorted(parsed_query.keys()),
                            )
                        )
                    continue
                if not isinstance(schema, dict):
                    continue
                schema_res = self._resolve_ref(schema, doc=param_doc, doc_dir=param_dir)
                if schema_res.error is not None:
                    violations.append(
                        self._unresolved_ref_violation(
                            endpoint=template,
                            method=method,
                            json_path=json_path,
                            res=schema_res,
                        )
                    )
                    continue
                resolved_schema = schema_res.node
                if schema_res.cycle_detected or not isinstance(resolved_schema, dict):
                    continue

                raw_values = parsed_query[name]
                schema_type = resolved_schema.get("type")
                is_array = schema_type == "array" or (
                    isinstance(schema_type, list) and "array" in schema_type
                )
                if is_array:
                    items_schema = resolved_schema.get("items")
                    items_resolved: dict[str, Any] = {}
                    if isinstance(items_schema, dict):
                        item_res = self._resolve_ref(
                            items_schema,
                            seen_refs=schema_res.seen_refs,
                            doc=schema_res.doc,
                            doc_dir=schema_res.doc_dir,
                        )
                        if item_res.error is None and isinstance(item_res.node, dict):
                            items_resolved = item_res.node
                    if any(v == "[REDACTED]" for v in raw_values):
                        continue
                    coerced_list = [
                        _coerce_param_value(v, items_resolved) if items_resolved else v
                        for v in raw_values
                    ]
                    violations.extend(
                        self._validate_schema(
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
                    )
                else:
                    raw_val = raw_values[0]
                    if raw_val == "[REDACTED]":
                        continue
                    coerced = _coerce_param_value(raw_val, resolved_schema)
                    violations.extend(
                        self._validate_schema(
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
                    )
            elif loc == "header":
                lower_name = name.lower()
                if lower_name not in lowered_headers:
                    if is_required:
                        violations.append(
                            ContractViolation(
                                kind="openapi_missing_header_param",
                                endpoint=template,
                                method=method,
                                path=json_path,
                                message=(
                                    f"Missing required header parameter {name!r} for "
                                    f"{method} {template}."
                                ),
                                expected=name,
                                actual=sorted((request_headers or {}).keys()),
                            )
                        )
                    continue
                raw_val = lowered_headers[lower_name]
                if raw_val == "[REDACTED]" or not isinstance(schema, dict):
                    continue
                schema_res = self._resolve_ref(schema, doc=param_doc, doc_dir=param_dir)
                if schema_res.error is not None:
                    violations.append(
                        self._unresolved_ref_violation(
                            endpoint=template,
                            method=method,
                            json_path=json_path,
                            res=schema_res,
                        )
                    )
                    continue
                resolved_schema = schema_res.node
                if schema_res.cycle_detected or not isinstance(resolved_schema, dict):
                    continue
                coerced = _coerce_param_value(raw_val, resolved_schema)
                violations.extend(
                    self._validate_schema(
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
                )
        return violations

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
    ) -> list[ContractViolation]:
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

        res = self._resolve_ref(schema, seen_refs, doc=doc, doc_dir=doc_dir)
        if res.error is not None:
            return [
                self._unresolved_ref_violation(
                    endpoint=endpoint,
                    method=method,
                    json_path=json_path,
                    res=res,
                )
            ]
        resolved = res.node
        next_seen = res.seen_refs
        next_doc = res.doc
        next_doc_dir = res.doc_dir
        if res.cycle_detected or not isinstance(resolved, dict):
            return []

        violations: list[ContractViolation] = []

        # Composition keywords: allOf / anyOf / oneOf / not (same value node -> preserve seen_refs)
        if isinstance(resolved.get("allOf"), list):
            for subschema in resolved["allOf"]:
                violations.extend(
                    self._validate_schema(
                        value=value,
                        schema=subschema,
                        endpoint=endpoint,
                        method=method,
                        json_path=json_path,
                        seen_refs=next_seen,
                        doc=next_doc,
                        doc_dir=next_doc_dir,
                        depth=depth + 1,
                    )
                )

        if isinstance(resolved.get("anyOf"), list):
            any_matched = False
            unresolved_in_any: list[ContractViolation] = []
            for subschema in resolved["anyOf"]:
                sub_errors = self._validate_schema(
                    value=value,
                    schema=subschema,
                    endpoint=endpoint,
                    method=method,
                    json_path=json_path,
                    seen_refs=next_seen,
                    doc=next_doc,
                    doc_dir=next_doc_dir,
                    depth=depth + 1,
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
                        endpoint=endpoint,
                        method=method,
                        path=json_path,
                        message=f"Value at {json_path} did not match any schema in anyOf.",
                        expected="anyOf match",
                        actual=value,
                    )
                )

        if isinstance(resolved.get("oneOf"), list):
            match_count = 0
            unresolved_in_one: list[ContractViolation] = []
            for subschema in resolved["oneOf"]:
                sub_errors = self._validate_schema(
                    value=value,
                    schema=subschema,
                    endpoint=endpoint,
                    method=method,
                    json_path=json_path,
                    seen_refs=next_seen,
                    doc=next_doc,
                    doc_dir=next_doc_dir,
                    depth=depth + 1,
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
                        endpoint=endpoint,
                        method=method,
                        path=json_path,
                        message=(
                            f"Value at {json_path} matched {match_count} schemas in oneOf "
                            "(expected exactly 1)."
                        ),
                        expected="exactly 1 oneOf match",
                        actual=match_count,
                    )
                )

        if "not" in resolved:
            not_errors = self._validate_schema(
                value=value,
                schema=resolved["not"],
                endpoint=endpoint,
                method=method,
                json_path=json_path,
                seen_refs=next_seen,
                doc=next_doc,
                doc_dir=next_doc_dir,
                depth=depth + 1,
            )
            unresolved_in_not = [err for err in not_errors if err.kind == "openapi_unresolved_ref"]
            if unresolved_in_not:
                violations.extend(unresolved_in_not)
            elif not not_errors:
                violations.append(
                    ContractViolation(
                        kind="openapi_schema_violation",
                        endpoint=endpoint,
                        method=method,
                        path=json_path,
                        message=f"Value at {json_path} matched forbidden 'not' schema.",
                        expected="not matching schema",
                        actual=value,
                    )
                )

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

        # Type check (OpenAPI 3.0 string or OpenAPI 3.1 list of type strings)
        schema_type = resolved.get("type")
        if schema_type is not None:
            allowed_types: Sequence[str] = (
                [schema_type] if isinstance(schema_type, str) else list(schema_type)
            )
            if nullable and "null" not in allowed_types:
                allowed_types = [*allowed_types, "null"]
            if not any(_matches_json_type(value, t) for t in allowed_types):
                violations.append(
                    ContractViolation(
                        kind="openapi_type_mismatch",
                        endpoint=endpoint,
                        method=method,
                        path=json_path,
                        message=(
                            f"Type mismatch at {json_path}: expected {allowed_types}, "
                            f"got {type(value).__name__} ({value!r})."
                        ),
                        expected=list(allowed_types),
                        actual=type(value).__name__,
                    )
                )
                return violations

        # enum / const
        if (
            "enum" in resolved
            and isinstance(resolved["enum"], list)
            and not any(_json_equal(value, allowed) for allowed in resolved["enum"])
        ):
            violations.append(
                ContractViolation(
                    kind="openapi_enum_mismatch",
                    endpoint=endpoint,
                    method=method,
                    path=json_path,
                    message=(
                        f"Value at {json_path} ({value!r}) is not in enum {resolved['enum']!r}."
                    ),
                    expected=resolved["enum"],
                    actual=value,
                )
            )

        if "const" in resolved and not _json_equal(value, resolved["const"]):
            violations.append(
                ContractViolation(
                    kind="openapi_const_mismatch",
                    endpoint=endpoint,
                    method=method,
                    path=json_path,
                    message=(
                        f"Value at {json_path} ({value!r}) does not equal const {resolved['const']!r}."
                    ),
                    expected=resolved["const"],
                    actual=value,
                )
            )

        # String constraints
        if isinstance(value, str):
            min_len = resolved.get("minLength")
            if isinstance(min_len, int) and len(value) < min_len:
                violations.append(
                    ContractViolation(
                        kind="openapi_min_length",
                        endpoint=endpoint,
                        method=method,
                        path=json_path,
                        message=(
                            f"String at {json_path} has length {len(value)} < minLength {min_len}."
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
                        endpoint=endpoint,
                        method=method,
                        path=json_path,
                        message=(
                            f"String at {json_path} has length {len(value)} > maxLength {max_len}."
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
                            endpoint=endpoint,
                            method=method,
                            path=json_path,
                            message=(
                                f"Invalid OpenAPI regex pattern {pattern!r} at {json_path}: {exc}"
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
                            endpoint=endpoint,
                            method=method,
                            path=json_path,
                            message=f"String at {json_path} ({value!r}) does not match pattern {pattern!r}.",
                            expected=pattern,
                            actual=value,
                        )
                    )
            fmt = resolved.get("format")
            if isinstance(fmt, str) and fmt.strip() and not _validate_string_format(value, fmt):
                violations.append(
                    ContractViolation(
                        kind="openapi_format_mismatch",
                        endpoint=endpoint,
                        method=method,
                        path=json_path,
                        message=(
                            f"String at {json_path} ({value!r}) does not match format {fmt!r}."
                        ),
                        expected=fmt,
                        actual=value,
                    )
                )

        # Numeric constraints
        if _is_number_like(value):
            minimum = resolved.get("minimum")
            exclusive_min = resolved.get("exclusiveMinimum")
            if _is_number_like(minimum):
                if exclusive_min is True and value <= minimum:
                    violations.append(
                        ContractViolation(
                            kind="openapi_minimum",
                            endpoint=endpoint,
                            method=method,
                            path=json_path,
                            message=f"Value at {json_path} ({value}) must be > {minimum}.",
                            expected=f"> {minimum}",
                            actual=value,
                        )
                    )
                elif exclusive_min is not True and value < minimum:
                    violations.append(
                        ContractViolation(
                            kind="openapi_minimum",
                            endpoint=endpoint,
                            method=method,
                            path=json_path,
                            message=f"Value at {json_path} ({value}) < minimum {minimum}.",
                            expected=f">= {minimum}",
                            actual=value,
                        )
                    )
            if _is_number_like(exclusive_min) and value <= exclusive_min:
                violations.append(
                    ContractViolation(
                        kind="openapi_minimum",
                        endpoint=endpoint,
                        method=method,
                        path=json_path,
                        message=f"Value at {json_path} ({value}) <= exclusiveMinimum {exclusive_min}.",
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
                            endpoint=endpoint,
                            method=method,
                            path=json_path,
                            message=f"Value at {json_path} ({value}) must be < {maximum}.",
                            expected=f"< {maximum}",
                            actual=value,
                        )
                    )
                elif exclusive_max is not True and value > maximum:
                    violations.append(
                        ContractViolation(
                            kind="openapi_maximum",
                            endpoint=endpoint,
                            method=method,
                            path=json_path,
                            message=f"Value at {json_path} ({value}) > maximum {maximum}.",
                            expected=f"<= {maximum}",
                            actual=value,
                        )
                    )
            if _is_number_like(exclusive_max) and value >= exclusive_max:
                violations.append(
                    ContractViolation(
                        kind="openapi_maximum",
                        endpoint=endpoint,
                        method=method,
                        path=json_path,
                        message=f"Value at {json_path} ({value}) >= exclusiveMaximum {exclusive_max}.",
                        expected=f"< {exclusive_max}",
                        actual=value,
                    )
                )

        # Array constraints
        if isinstance(value, list):
            min_items = resolved.get("minItems")
            if isinstance(min_items, int) and len(value) < min_items:
                violations.append(
                    ContractViolation(
                        kind="openapi_min_items",
                        endpoint=endpoint,
                        method=method,
                        path=json_path,
                        message=f"Array at {json_path} has {len(value)} items < minItems {min_items}.",
                        expected=f">= {min_items}",
                        actual=len(value),
                    )
                )
            max_items = resolved.get("maxItems")
            if isinstance(max_items, int) and len(value) > max_items:
                violations.append(
                    ContractViolation(
                        kind="openapi_max_items",
                        endpoint=endpoint,
                        method=method,
                        path=json_path,
                        message=f"Array at {json_path} has {len(value)} items > maxItems {max_items}.",
                        expected=f"<= {max_items}",
                        actual=len(value),
                    )
                )
            items_schema = resolved.get("items")
            if items_schema is not None:
                for idx, item in enumerate(value):
                    # Value descent into array element: reset seen_refs for the child value node.
                    violations.extend(
                        self._validate_schema(
                            value=item,
                            schema=items_schema,
                            endpoint=endpoint,
                            method=method,
                            json_path=f"{json_path}[{idx}]",
                            seen_refs=frozenset(),
                            doc=next_doc,
                            doc_dir=next_doc_dir,
                            depth=depth + 1,
                        )
                    )

        # Object constraints
        if isinstance(value, dict):
            required_keys = resolved.get("required")
            if isinstance(required_keys, list):
                for req_key in required_keys:
                    if isinstance(req_key, str) and req_key not in value:
                        violations.append(
                            ContractViolation(
                                kind="openapi_missing_required",
                                endpoint=endpoint,
                                method=method,
                                path=f"{json_path}.{req_key}",
                                message=f"Missing required property {req_key!r} at {json_path}.",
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
                        self._validate_schema(
                            value=value[prop_name],
                            schema=prop_schema,
                            endpoint=endpoint,
                            method=method,
                            json_path=f"{json_path}.{prop_name}",
                            seen_refs=frozenset(),
                            doc=next_doc,
                            doc_dir=next_doc_dir,
                            depth=depth + 1,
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
                                endpoint=endpoint,
                                method=method,
                                path=f"{json_path}.{extra_key}",
                                message=(
                                    f"Additional property {extra_key!r} is not allowed at {json_path}."
                                ),
                                expected="no additional properties",
                                actual=extra_key,
                            )
                        )
                elif isinstance(additional, dict):
                    for extra_key in extra_keys:
                        # Value descent into additional property value: reset seen_refs.
                        violations.extend(
                            self._validate_schema(
                                value=value[extra_key],
                                schema=additional,
                                endpoint=endpoint,
                                method=method,
                                json_path=f"{json_path}.{extra_key}",
                                seen_refs=frozenset(),
                                doc=next_doc,
                                doc_dir=next_doc_dir,
                                depth=depth + 1,
                            )
                        )

        return violations
