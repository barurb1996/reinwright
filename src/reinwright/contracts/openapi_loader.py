"""OpenAPI 3.0/3.1 specification loading, `$ref` resolution, and path template helpers."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from reinwright.exceptions import ContractSchemaError
from reinwright.types import ContractViolation

_EXTERNAL_SCHEME_PREFIXES = ("http:", "https:", "file:", "ftp:", "urn:", "data:")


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
        except Exception as exc:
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


def _unresolved_ref_violation(
    *,
    endpoint: str,
    method: str,
    json_path: str,
    res: _RefResolution,
) -> ContractViolation:
    """Build a `ContractViolation` for an unresolvable `$ref` resolution result."""
    return ContractViolation(
        kind="openapi_unresolved_ref",
        endpoint=endpoint,
        method=method,
        path=json_path,
        message=res.error or f"Unresolvable OpenAPI $ref at {json_path}: {res.failed_ref!r}.",
        expected="resolvable $ref",
        actual=res.failed_ref,
    )


def _extract_path_prefixes(spec: dict[str, Any]) -> list[str]:
    """Extract normalized server URL path prefixes ordered longest-first."""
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
    """Normalize a URL or path string to a leading-slash path without trailing slash."""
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


class _RefResolver:
    """Resolves internal and local relative external OpenAPI `$ref` chains safely."""

    def __init__(self, spec: dict[str, Any], *, spec_base_dir: Path | None = None) -> None:
        self.spec = spec
        self.spec_base_dir = spec_base_dir
        self.external_doc_cache: dict[Path, Any] = {}

    def load_external_doc(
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
        if self.spec_base_dir is None or current_doc_dir is None:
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
            candidate.relative_to(self.spec_base_dir)
        except (OSError, ValueError):
            return (
                None,
                None,
                f"External OpenAPI $ref {file_part!r} escapes spec_base_dir.",
            )

        if candidate in self.external_doc_cache:
            return self.external_doc_cache[candidate], candidate.parent, None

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
            except Exception as exc:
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

        self.external_doc_cache[candidate] = loaded
        return loaded, candidate.parent, None

    def resolve_ref(
        self,
        node: Any,
        seen_refs: frozenset[str] = frozenset(),
        *,
        doc: Any = None,
        doc_dir: Path | None = None,
    ) -> _RefResolution:
        """Resolve internal and local relative external `$ref` chains with cycle protection."""
        active_doc: Any = self.spec if doc is None else doc
        active_dir: Path | None = self.spec_base_dir if doc is None and doc_dir is None else doc_dir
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
                ext_doc, ext_dir, load_err = self.load_external_doc(file_part, active_dir)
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
