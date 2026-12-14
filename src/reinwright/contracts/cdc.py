"""Consumer-Driven Contracts (CDC): anonymization, recording, and deterministic replay."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
from pydantic import ValidationError

from reinwright.exceptions import ContractSchemaError
from reinwright.types import CDCContract, CDCInteraction, ContractViolation, NetworkRecord

_SENSITIVE_KEY_EXACT = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "cookie",
        "set-cookie",
        "session",
        "session_id",
        "private_key",
        "ssn",
        "credit_card",
    }
)

_SENSITIVE_KEY_SUBSTRINGS = (
    "secret",
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
    "private_key",
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_BEARER_RE = re.compile(r"\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_TOKEN_RE = re.compile(
    r"\b(?:"
    r"sk-ant-[A-Za-z0-9_-]{8,}"
    r"|sk-[A-Za-z0-9_-]{12,}"
    r"|AKIA[0-9A-Z]{16,}"
    r"|gh[pousr]_[A-Za-z0-9_]{12,}"
    r"|eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"
    r")\b"
)

_HOP_BY_HOP_HEADERS = frozenset({"host", "content-length", "connection", "transfer-encoding"})


def _is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    if lowered in _SENSITIVE_KEY_EXACT:
        return True
    return any(sub in lowered for sub in _SENSITIVE_KEY_SUBSTRINGS)


def _anonymize_string(text: str) -> str:
    masked = _BEARER_RE.sub("[REDACTED]", text)
    masked = _TOKEN_RE.sub("[REDACTED]", masked)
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
) -> list[ContractViolation]:
    if expected is None:
        return []

    if isinstance(expected, str) and expected in {"[REDACTED]", "[REDACTED_EMAIL]"}:
        if actual is None:
            return [
                ContractViolation(
                    kind="cdc_type_mismatch",
                    endpoint=endpoint,
                    method=method,
                    path=json_path,
                    message=f"Expected non-null value at {json_path}, got None.",
                    expected="non-null string",
                    actual=None,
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
        if expected and actual:
            violations = []
            sample_expected = expected[0]
            for idx, elem in enumerate(actual):
                violations.extend(
                    _compare_contract_body(
                        expected=sample_expected,
                        actual=elem,
                        endpoint=endpoint,
                        method=method,
                        json_path=f"{json_path}[{idx}]",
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

    if isinstance(expected, str) and not isinstance(actual, str):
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

    return []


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
    ) -> list[ContractViolation]:
        """Replay every interaction in `contract` against `base_url` and collect violations."""
        loaded = (
            contract
            if isinstance(contract, CDCContract)
            else ContractRecorder().load_contract(contract)
        )
        violations: list[ContractViolation] = []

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

                req_headers = {
                    k: v for k, v in interaction.request_headers.items() if "[REDACTED" not in v
                }
                if headers:
                    req_headers.update(headers)

                request_kwargs: dict[str, Any] = {
                    "method": interaction.method,
                    "url": interaction.path,
                    "headers": req_headers or None,
                    "params": interaction.query or None,
                }
                if isinstance(interaction.request_body, (dict, list)):
                    request_kwargs["json"] = interaction.request_body
                elif isinstance(interaction.request_body, str):
                    request_kwargs["content"] = interaction.request_body
                elif interaction.request_body is not None:
                    request_kwargs["json"] = interaction.request_body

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
                        )
                    )

        return violations
