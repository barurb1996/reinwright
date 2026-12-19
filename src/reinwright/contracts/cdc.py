"""Consumer-Driven Contracts (CDC): anonymization, recording, and deterministic replay."""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
from pydantic import ValidationError

from reinwright.exceptions import ContractSchemaError
from reinwright.redaction import (
    BEARER_BASIC_RE as _BEARER_RE,
)
from reinwright.redaction import (
    INLINE_KEY_PATTERNS as _INLINE_KEY_PATTERNS,
)
from reinwright.redaction import (
    is_sensitive_header_name,
    is_sensitive_key,
    is_sensitive_query_param,
)
from reinwright.types import CDCContract, CDCInteraction, ContractViolation, NetworkRecord

_CDC_EXTRA_SENSITIVE_EXACT = frozenset({"ssn", "credit_card", "session", "session_id"})
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

_HOP_BY_HOP_HEADERS = frozenset({"host", "content-length", "connection", "transfer-encoding"})

_VOLATILE_RESPONSE_HEADERS = frozenset(
    {
        "date",
        "etag",
        "last-modified",
        "age",
        "expires",
        "x-request-id",
        "x-correlation-id",
        "x-trace-id",
        "cf-ray",
        "server",
        "via",
        "content-length",
        "connection",
        "transfer-encoding",
        "keep-alive",
    }
)

_REDACTED_SENTINELS = frozenset({"[REDACTED]", "[REDACTED_EMAIL]"})
_REDACTED_PLACEHOLDER_LITERALS = frozenset({"[REDACTED]", "[REDACTED_EMAIL]", "<REDACTED>"})
_NOT_FOUND: Any = object()


def _is_redacted_placeholder(value: Any) -> bool:
    """Return True if *value* is a redaction sentinel such as ``[REDACTED]``, ``<REDACTED>``, or ``***``."""
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped:
        return False
    if stripped.upper() in _REDACTED_PLACEHOLDER_LITERALS:
        return True
    return len(stripped) >= 3 and set(stripped) == {"*"}


def _expected_type_label(expected: Any) -> str:
    if expected is None:
        return "null"
    if isinstance(expected, dict):
        return "object"
    if isinstance(expected, list):
        return "array"
    if isinstance(expected, bool):
        return "boolean"
    if isinstance(expected, int):
        return "integer"
    if isinstance(expected, float):
        return "number"
    if isinstance(expected, str):
        if _is_redacted_placeholder(expected):
            return "non-empty string"
        return "string"
    return type(expected).__name__


def _is_nullable_path(json_path: str, nullable_paths: frozenset[str]) -> bool:
    if not nullable_paths:
        return False
    if json_path in nullable_paths:
        return True
    stripped = json_path.removeprefix("responseBody.")
    return stripped in nullable_paths


def _is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    if lowered in _CDC_EXTRA_SENSITIVE_EXACT:
        return True
    return (
        is_sensitive_key(key)
        or is_sensitive_header_name(key)
        or is_sensitive_query_param(key)
    )


def _anonymize_string(text: str) -> str:
    masked = _BEARER_RE.sub("[REDACTED]", text)
    for pattern in _INLINE_KEY_PATTERNS:
        masked = pattern.sub("[REDACTED]", masked)
    masked = _EMAIL_RE.sub("[REDACTED_EMAIL]", masked)
    return masked


def anonymize_value(value: Any) -> Any:
    """Recursively mask auth headers, tokens, secrets, and email addresses in values."""
    if isinstance(value, dict):
        result: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and _is_sensitive_key(k):
                if isinstance(v, (dict, list, tuple)):
                    result[k] = anonymize_value(v)
                elif v is None:
                    result[k] = None
                else:
                    result[k] = "[REDACTED]"
            else:
                result[k] = anonymize_value(v)
        return result
    if isinstance(value, list):
        return [anonymize_value(item) for item in value]
    if isinstance(value, tuple):
        return [anonymize_value(item) for item in value]
    if isinstance(value, str):
        return _anonymize_string(value)
    return value


def _url_matches_filter(url: str, url_filter: str) -> bool:
    try:
        return re.search(url_filter, url) is not None
    except re.error:
        return url_filter in url


def _normalize_query(raw_query: str, *, anonymize: bool) -> dict[str, Any]:
    parsed = parse_qs(raw_query, keep_blank_values=True)
    normalized: dict[str, Any] = {}
    for key, values in parsed.items():
        val: Any = values[0] if len(values) == 1 else list(values)
        normalized[key] = anonymize_value(val) if anonymize else val
    return anonymize_value(normalized) if anonymize else normalized


def _normalize_headers(headers: dict[str, str], *, anonymize: bool) -> dict[str, str]:
    cleaned = {k: v for k, v in headers.items() if k.lower() not in _HOP_BY_HOP_HEADERS}
    if not anonymize:
        return cleaned
    masked = anonymize_value(cleaned)
    return {str(k): str(v) for k, v in masked.items()}


class ContractRecorder:
    """Records anonymized Consumer-Driven Contracts from observed HTTP traffic."""

    def record_from_network(
        self,
        records: Sequence[NetworkRecord],
        *,
        consumer: str,
        provider: str,
        version: str = "1.0.0",
        anonymize: bool = True,
        url_filter: str | None = None,
        include_statuses: Sequence[int] | None = None,
    ) -> CDCContract:
        """Build a `CDCContract` from a sequence of `NetworkRecord` entries."""
        allowed_statuses = set(include_statuses) if include_statuses is not None else None
        interactions: list[CDCInteraction] = []

        for record in records:
            if record.failed and record.status is None:
                continue
            if url_filter is not None and not _url_matches_filter(record.url, url_filter):
                continue
            status = record.status if record.status is not None else 200
            if allowed_statuses is not None and status not in allowed_statuses:
                continue

            split = urlsplit(record.url)
            path = split.path or "/"
            method = record.method.upper()
            query = _normalize_query(split.query, anonymize=anonymize)
            req_headers = _normalize_headers(record.request_headers, anonymize=anonymize)
            resp_headers = _normalize_headers(record.response_headers, anonymize=anonymize)
            req_body = anonymize_value(record.request_body) if anonymize else record.request_body
            resp_body = anonymize_value(record.response_body) if anonymize else record.response_body

            interactions.append(
                CDCInteraction(
                    description=f"{method} {path}",
                    method=method,
                    path=path,
                    query=query,
                    request_headers=req_headers,
                    request_body=req_body,
                    response_status=status,
                    response_headers=resp_headers,
                    response_body=resp_body,
                )
            )

        return CDCContract(
            consumer=consumer,
            provider=provider,
            version=version,
            interactions=interactions,
        )

    def save_contract(self, contract: CDCContract, path: str | Path) -> Path:
        """Persist a `CDCContract` as formatted UTF-8 JSON."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(contract.model_dump_json(indent=2), encoding="utf-8")
        return target

    def load_contract(self, path: str | Path) -> CDCContract:
        """Load and validate a `CDCContract` JSON file."""
        target = Path(path)
        if not target.exists() or not target.is_file():
            raise ContractSchemaError(f"CDC contract file not found: {target}")
        raw = target.read_text(encoding="utf-8")
        try:
            return CDCContract.model_validate_json(raw)
        except (ValidationError, ValueError) as exc:
            raise ContractSchemaError(f"Invalid CDC contract file {target}: {exc}") from exc


def _compare_contract_body(
    *,
    expected: Any,
    actual: Any,
    endpoint: str,
    method: str,
    json_path: str,
    allow_empty_lists: bool = False,
    nullable_paths: Collection[str] | None = None,
) -> list[ContractViolation]:
    nullable_set = (
        nullable_paths
        if isinstance(nullable_paths, frozenset)
        else frozenset(nullable_paths or ())
    )

    if expected is None:
        if actual is None or _is_nullable_path(json_path, nullable_set):
            return []
        return [
            ContractViolation(
                kind="cdc_type_mismatch",
                endpoint=endpoint,
                method=method,
                path=json_path,
                message=f"Expected null at {json_path}, got {type(actual).__name__}.",
                expected="null",
                actual=type(actual).__name__,
            )
        ]

    if actual is None:
        if _is_nullable_path(json_path, nullable_set):
            return []
        exp_label = _expected_type_label(expected)
        return [
            ContractViolation(
                kind="cdc_type_mismatch",
                endpoint=endpoint,
                method=method,
                path=json_path,
                message=f"Expected {exp_label} at {json_path}, got None.",
                expected=exp_label,
                actual=None,
            )
        ]

    if _is_redacted_placeholder(expected):
        if not isinstance(actual, str):
            return [
                ContractViolation(
                    kind="cdc_type_mismatch",
                    endpoint=endpoint,
                    method=method,
                    path=json_path,
                    message=(
                        f"Expected non-empty string for redacted field at {json_path}, "
                        f"got {type(actual).__name__}."
                    ),
                    expected="non-empty string",
                    actual=type(actual).__name__,
                )
            ]
        if not actual.strip():
            return [
                ContractViolation(
                    kind="cdc_type_mismatch",
                    endpoint=endpoint,
                    method=method,
                    path=json_path,
                    message=(
                        f"Expected non-empty string for redacted field at {json_path}, "
                        "got empty string."
                    ),
                    expected="non-empty string",
                    actual="",
                )
            ]
        if (
            str(expected).strip().upper() == "[REDACTED_EMAIL]"
            and actual.strip().upper() != "[REDACTED_EMAIL]"
            and _EMAIL_RE.search(actual) is None
        ):
            return [
                ContractViolation(
                    kind="cdc_type_mismatch",
                    endpoint=endpoint,
                    method=method,
                    path=json_path,
                    message=f"Expected email string at {json_path}, got non-email string.",
                    expected="email string",
                    actual="str",
                )
            ]
        return []

    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return [
                ContractViolation(
                    kind="cdc_type_mismatch",
                    endpoint=endpoint,
                    method=method,
                    path=json_path,
                    message=f"Expected object at {json_path}, got {type(actual).__name__}.",
                    expected="object",
                    actual=type(actual).__name__,
                )
            ]
        violations: list[ContractViolation] = []
        for key, exp_val in expected.items():
            child_path = f"{json_path}.{key}"
            if key not in actual:
                violations.append(
                    ContractViolation(
                        kind="cdc_missing_field",
                        endpoint=endpoint,
                        method=method,
                        path=child_path,
                        message=f"Provider response missing expected field {child_path}.",
                        expected=key,
                        actual=sorted(actual.keys()),
                    )
                )
                continue
            violations.extend(
                _compare_contract_body(
                    expected=exp_val,
                    actual=actual[key],
                    endpoint=endpoint,
                    method=method,
                    json_path=child_path,
                    allow_empty_lists=allow_empty_lists,
                    nullable_paths=nullable_set,
                )
            )
        return violations

    if isinstance(expected, list):
        if not isinstance(actual, list):
            return [
                ContractViolation(
                    kind="cdc_type_mismatch",
                    endpoint=endpoint,
                    method=method,
                    path=json_path,
                    message=f"Expected array at {json_path}, got {type(actual).__name__}.",
                    expected="array",
                    actual=type(actual).__name__,
                )
            ]
        if expected:
            if not actual:
                if allow_empty_lists:
                    return []
                return [
                    ContractViolation(
                        kind="cdc_empty_array",
                        endpoint=endpoint,
                        method=method,
                        path=json_path,
                        message=(
                            f"Expected non-empty array at {json_path} "
                            "(contract specifies element shape), got empty list []."
                        ),
                        expected="non-empty array",
                        actual=[],
                    )
                ]
            violations = []
            sample_expected = next((item for item in expected if item is not None), expected[0])
            for idx, elem in enumerate(actual):
                violations.extend(
                    _compare_contract_body(
                        expected=sample_expected,
                        actual=elem,
                        endpoint=endpoint,
                        method=method,
                        json_path=f"{json_path}[{idx}]",
                        allow_empty_lists=allow_empty_lists,
                        nullable_paths=nullable_set,
                    )
                )
            return violations
        return []

    if isinstance(expected, bool):
        if not isinstance(actual, bool):
            return [
                ContractViolation(
                    kind="cdc_type_mismatch",
                    endpoint=endpoint,
                    method=method,
                    path=json_path,
                    message=f"Expected boolean at {json_path}, got {type(actual).__name__}.",
                    expected="boolean",
                    actual=type(actual).__name__,
                )
            ]
        return []

    if isinstance(expected, int):
        if not (isinstance(actual, int) and not isinstance(actual, bool)):
            return [
                ContractViolation(
                    kind="cdc_type_mismatch",
                    endpoint=endpoint,
                    method=method,
                    path=json_path,
                    message=f"Expected integer at {json_path}, got {type(actual).__name__}.",
                    expected="integer",
                    actual=type(actual).__name__,
                )
            ]
        return []

    if isinstance(expected, float):
        if not (isinstance(actual, (int, float)) and not isinstance(actual, bool)):
            return [
                ContractViolation(
                    kind="cdc_type_mismatch",
                    endpoint=endpoint,
                    method=method,
                    path=json_path,
                    message=f"Expected number at {json_path}, got {type(actual).__name__}.",
                    expected="number",
                    actual=type(actual).__name__,
                )
            ]
        return []

    if isinstance(expected, str):
        if not isinstance(actual, str):
            return [
                ContractViolation(
                    kind="cdc_type_mismatch",
                    endpoint=endpoint,
                    method=method,
                    path=json_path,
                    message=f"Expected string at {json_path}, got {type(actual).__name__}.",
                    expected="string",
                    actual=type(actual).__name__,
                )
            ]
        if _is_redacted_placeholder(actual) and not _contains_redacted_placeholder(expected):
            return [
                ContractViolation(
                    kind="cdc_redacted_value",
                    endpoint=endpoint,
                    method=method,
                    path=json_path,
                    message=(
                        f"Unexpected redacted placeholder {actual!r} at {json_path} where a "
                        "non-redacted string was expected."
                    ),
                    expected="string",
                    actual=actual,
                )
            ]

    return []


def _lookup_replacement(
    replacements: dict[str, Any] | None,
    *,
    scope: str,
    dotted_path: str,
    key: str | None,
    placeholder: str,
) -> Any:
    if not replacements:
        return _NOT_FOUND
    candidates: list[str] = []
    if dotted_path:
        candidates.append(f"{scope}.{dotted_path}")
        candidates.append(dotted_path)
    if key:
        candidates.append(f"{scope}.{key}")
        candidates.append(key)
    candidates.append(placeholder)
    for cand in candidates:
        if cand in replacements:
            return replacements[cand]
    return _NOT_FOUND


def _contains_redacted_placeholder(text: str) -> bool:
    return "[REDACTED]" in text or "[REDACTED_EMAIL]" in text


def _substitute_redacted_string(
    text: str,
    *,
    replacements: dict[str, Any] | None,
    scope: str,
    dotted_path: str,
    key: str | None,
) -> tuple[bool, Any]:
    """Return `(keep, resolved_value)` for a string that may contain redacted placeholders."""
    if not _contains_redacted_placeholder(text):
        return True, text

    if text in _REDACTED_SENTINELS:
        found = _lookup_replacement(
            replacements,
            scope=scope,
            dotted_path=dotted_path,
            key=key,
            placeholder=text,
        )
        if found is _NOT_FOUND:
            return False, None
        return True, found

    updated = text
    for sentinel in ("[REDACTED_EMAIL]", "[REDACTED]"):
        if sentinel not in updated:
            continue
        found = _lookup_replacement(
            replacements,
            scope=scope,
            dotted_path=dotted_path,
            key=key,
            placeholder=sentinel,
        )
        if found is not _NOT_FOUND:
            updated = updated.replace(sentinel, str(found))
    if _contains_redacted_placeholder(updated):
        return False, None
    return True, updated


def _resolve_redacted_query(
    query: dict[str, Any],
    replacements: dict[str, Any] | None,
) -> dict[str, Any]:
    """Replace or strip redacted placeholders in CDC query parameters before replay."""
    resolved: dict[str, Any] = {}
    for key, value in query.items():
        if isinstance(value, str):
            keep, new_val = _substitute_redacted_string(
                value,
                replacements=replacements,
                scope="query",
                dotted_path=key,
                key=key,
            )
            if keep:
                resolved[key] = new_val
        elif isinstance(value, list):
            new_items: list[Any] = []
            for item in value:
                if isinstance(item, str):
                    keep, new_val = _substitute_redacted_string(
                        item,
                        replacements=replacements,
                        scope="query",
                        dotted_path=key,
                        key=key,
                    )
                    if keep:
                        new_items.append(new_val)
                else:
                    new_items.append(item)
            if new_items:
                resolved[key] = new_items
        else:
            resolved[key] = value
    return resolved


def _resolve_redacted_body(
    body: Any,
    replacements: dict[str, Any] | None,
    *,
    dotted_path: str = "",
    key: str | None = None,
) -> tuple[bool, Any]:
    """Recursively replace or strip redacted placeholders in a CDC request body."""
    if isinstance(body, dict):
        cleaned: dict[Any, Any] = {}
        for k, v in body.items():
            k_str = str(k)
            child_path = f"{dotted_path}.{k_str}" if dotted_path else k_str
            keep, new_val = _resolve_redacted_body(
                v,
                replacements,
                dotted_path=child_path,
                key=k_str,
            )
            if keep:
                cleaned[k] = new_val
        return True, cleaned
    if isinstance(body, list):
        cleaned_list: list[Any] = []
        for idx, item in enumerate(body):
            child_path = f"{dotted_path}[{idx}]" if dotted_path else f"[{idx}]"
            keep, new_val = _resolve_redacted_body(
                item,
                replacements,
                dotted_path=child_path,
                key=key,
            )
            if keep:
                cleaned_list.append(new_val)
        return True, cleaned_list
    if isinstance(body, str):
        if _contains_redacted_placeholder(body):
            # Support form-urlencoded raw body strings like "user=ada&password=[REDACTED]"
            if "=" in body and "\n" not in body and "\r" not in body and not body.lstrip().startswith(("{", "[", "<")):
                pairs = body.split("&")
                kept_pairs: list[str] = []
                for pair in pairs:
                    if "=" in pair:
                        p_key, p_val = pair.split("=", 1)
                        if _contains_redacted_placeholder(p_val):
                            keep_p, new_p = _substitute_redacted_string(
                                p_val,
                                replacements=replacements,
                                scope="body",
                                dotted_path=p_key,
                                key=p_key,
                            )
                            if keep_p:
                                kept_pairs.append(f"{p_key}={new_p}")
                            continue
                    kept_pairs.append(pair)
                return True, "&".join(kept_pairs)
            return _substitute_redacted_string(
                body,
                replacements=replacements,
                scope="body",
                dotted_path=dotted_path,
                key=key,
            )
        return True, body
    return True, body


def _verify_response_headers(
    *,
    expected_headers: dict[str, str],
    actual_headers: httpx.Headers,
    endpoint: str,
    method: str,
) -> list[ContractViolation]:
    """Verify recorded CDC `response_headers` against the provider's actual response headers."""
    if not expected_headers:
        return []
    violations: list[ContractViolation] = []
    actual_lower = {k.lower(): v for k, v in actual_headers.items()}

    for exp_name, exp_val in expected_headers.items():
        lower_name = exp_name.lower()
        if lower_name in _VOLATILE_RESPONSE_HEADERS:
            continue
        if lower_name not in actual_lower:
            violations.append(
                ContractViolation(
                    kind="cdc_missing_response_header",
                    endpoint=endpoint,
                    method=method,
                    path=f"responseHeaders.{exp_name}",
                    message=(
                        f"Provider response for {method} {endpoint} missing expected header "
                        f"{exp_name!r}."
                    ),
                    expected=exp_val,
                    actual=None,
                )
            )
            continue

        actual_val = actual_lower[lower_name]
        if "[REDACTED" in exp_val:
            if not actual_val.strip():
                violations.append(
                    ContractViolation(
                        kind="cdc_header_mismatch",
                        endpoint=endpoint,
                        method=method,
                        path=f"responseHeaders.{exp_name}",
                        message=(
                            f"Header {exp_name!r} for {method} {endpoint} expected non-empty "
                            "redacted value, got empty string."
                        ),
                        expected="non-empty value",
                        actual=actual_val,
                    )
                )
            continue

        if lower_name == "content-type":
            exp_mt = exp_val.split(";", 1)[0].strip().lower()
            act_mt = actual_val.split(";", 1)[0].strip().lower()
            if exp_mt != act_mt:
                violations.append(
                    ContractViolation(
                        kind="cdc_header_mismatch",
                        endpoint=endpoint,
                        method=method,
                        path=f"responseHeaders.{exp_name}",
                        message=(
                            f"Header {exp_name!r} mismatch for {method} {endpoint}: "
                            f"expected {exp_mt!r}, got {act_mt!r}."
                        ),
                        expected=exp_mt,
                        actual=act_mt,
                    )
                )
        elif actual_val.strip() != exp_val.strip():
            violations.append(
                ContractViolation(
                    kind="cdc_header_mismatch",
                    endpoint=endpoint,
                    method=method,
                    path=f"responseHeaders.{exp_name}",
                    message=(
                        f"Header {exp_name!r} mismatch for {method} {endpoint}: "
                        f"expected {exp_val!r}, got {actual_val!r}."
                    ),
                    expected=exp_val,
                    actual=actual_val,
                )
            )

    return violations


class ContractVerifier:
    """Deterministic HTTP replay verifier for Consumer-Driven Contracts (0 LLM calls)."""

    def __init__(
        self,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout_s: float = 30.0,
    ) -> None:
        self._transport = transport
        self._timeout_s = timeout_s

    def verify(
        self,
        contract: CDCContract | str | Path,
        *,
        base_url: str,
        headers: dict[str, str] | None = None,
        replacements: dict[str, Any] | None = None,
        verify_response_headers: bool = True,
        allow_empty_lists: bool = False,
        nullable_paths: Collection[str] | None = None,
    ) -> list[ContractViolation]:
        """Replay every interaction in `contract` against `base_url` and collect violations."""
        loaded = (
            contract
            if isinstance(contract, CDCContract)
            else ContractRecorder().load_contract(contract)
        )
        violations: list[ContractViolation] = []

        base_path = urlsplit(base_url.strip()).path.rstrip("/")

        with httpx.Client(
            base_url=base_url,
            transport=self._transport,
            timeout=self._timeout_s,
        ) as client:
            for interaction in loaded.interactions:
                parsed_path = urlsplit(interaction.path.strip())
                if (
                    parsed_path.scheme
                    or parsed_path.netloc
                    or not interaction.path.startswith("/")
                    or interaction.path.startswith("//")
                ):
                    raise ContractSchemaError(
                        f"CDC interaction path must be a relative path starting with '/', "
                        f"got {interaction.path!r}"
                    )

                # Prevent double base-path joining (e.g. base_url="https://host/api/v3"
                # + recorded path="/api/v3/store/inventory" -> "/api/v3/api/v3/store/inventory").
                request_path = interaction.path
                if base_path and (
                    request_path == base_path or request_path.startswith(f"{base_path}/")
                ):
                    request_path = request_path[len(base_path) :] or "/"

                # Case-insensitive header override (omitting unreplaced redacted headers)
                header_map: dict[str, tuple[str, str]] = {}
                for k, v in interaction.request_headers.items():
                    if "[REDACTED" in v:
                        continue
                    header_map[k.lower()] = (k, v)
                if headers:
                    for k, v in headers.items():
                        header_map[k.lower()] = (k, v)
                req_headers = {orig_k: val for orig_k, val in header_map.values()}

                resolved_query = (
                    _resolve_redacted_query(interaction.query, replacements)
                    if interaction.query
                    else {}
                )

                request_kwargs: dict[str, Any] = {
                    "method": interaction.method,
                    "url": request_path,
                    "headers": req_headers or None,
                    "params": resolved_query or None,
                }
                if interaction.request_body is not None:
                    keep_body, resolved_body = _resolve_redacted_body(
                        interaction.request_body,
                        replacements,
                    )
                    if keep_body:
                        if isinstance(resolved_body, (dict, list)):
                            request_kwargs["json"] = resolved_body
                        elif isinstance(resolved_body, str):
                            request_kwargs["content"] = resolved_body
                        elif resolved_body is not None:
                            request_kwargs["json"] = resolved_body

                try:
                    response = client.request(**request_kwargs)
                except httpx.HTTPError as exc:
                    violations.append(
                        ContractViolation(
                            kind="cdc_request_error",
                            endpoint=interaction.path,
                            method=interaction.method,
                            path="$",
                            message=(
                                f"CDC replay request failed for {interaction.method} "
                                f"{interaction.path}: {exc}"
                            ),
                            expected=interaction.response_status,
                            actual=str(exc),
                        )
                    )
                    continue

                if response.status_code != interaction.response_status:
                    violations.append(
                        ContractViolation(
                            kind="cdc_status_mismatch",
                            endpoint=interaction.path,
                            method=interaction.method,
                            path="status",
                            message=(
                                f"Status mismatch for {interaction.method} {interaction.path}: "
                                f"expected {interaction.response_status}, got {response.status_code}."
                            ),
                            expected=interaction.response_status,
                            actual=response.status_code,
                        )
                    )

                if verify_response_headers and interaction.response_headers:
                    violations.extend(
                        _verify_response_headers(
                            expected_headers=interaction.response_headers,
                            actual_headers=response.headers,
                            endpoint=interaction.path,
                            method=interaction.method,
                        )
                    )

                if interaction.response_body is not None:
                    if isinstance(interaction.response_body, str):
                        try:
                            actual_body: Any = response.json()
                        except (json.JSONDecodeError, ValueError):
                            actual_body = response.text
                    else:
                        try:
                            actual_body = response.json()
                        except (json.JSONDecodeError, ValueError) as exc:
                            violations.append(
                                ContractViolation(
                                    kind="cdc_invalid_json",
                                    endpoint=interaction.path,
                                    method=interaction.method,
                                    path="responseBody",
                                    message=(
                                        f"Expected JSON response body for {interaction.method} "
                                        f"{interaction.path}, but parsing failed: {exc}"
                                    ),
                                    expected="valid JSON",
                                    actual=response.text,
                                )
                            )
                            continue

                    violations.extend(
                        _compare_contract_body(
                            expected=interaction.response_body,
                            actual=actual_body,
                            endpoint=interaction.path,
                            method=interaction.method,
                            json_path="responseBody",
                            allow_empty_lists=allow_empty_lists,
                            nullable_paths=nullable_paths,
                        )
                    )

        return violations
