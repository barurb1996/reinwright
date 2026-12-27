"""Shared redaction, record building, and request helpers for sync & async API clients."""

from __future__ import annotations

import base64
import contextlib
import copy
import json
import re
import time
from collections.abc import Callable, Mapping
from typing import Any

import httpx

from reinwright.api.assertions import APIResponse
from reinwright.redaction import (
    redact_body,
    redact_headers,
    redact_text,
    redact_url,
)
from reinwright.types import AssertionResult, NetworkRecord

_GQL_NAMED_OP_RE = re.compile(
    r"^\s*(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)


def bearer_auth(token: str) -> dict[str, str]:
    """Return an ``Authorization: Bearer <token>`` header dictionary."""
    return {"Authorization": f"Bearer {token}"}


def basic_auth(username: str, password: str) -> dict[str, str]:
    """Return an ``Authorization: Basic <base64>`` header dictionary."""
    encoded = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return {"Authorization": f"Basic {encoded}"}


def api_key_auth(key: str, *, header: str = "X-API-Key") -> dict[str, str]:
    """Return an API key header dictionary using *header* (default ``X-API-Key``)."""
    return {header: key}


def _extract_headers(headers: httpx.Headers) -> dict[str, str]:
    """Convert ``httpx.Headers`` to ``dict[str, str]`` preserving multi-value headers."""
    grouped: dict[str, tuple[str, list[str]]] = {}
    for name, value in headers.multi_items():
        lower = name.lower()
        if lower not in grouped:
            grouped[lower] = (name, [value])
        else:
            grouped[lower][1].append(value)
    return {
        orig: (vals[0] if len(vals) == 1 else ("\n" if lower == "set-cookie" else ", ").join(vals))
        for lower, (orig, vals) in grouped.items()
    }


def _infer_graphql_operation(query: str, operation_name: str | None) -> str:
    if operation_name:
        return operation_name
    if (match := _GQL_NAMED_OP_RE.search(query)) is not None:
        return match.group(1)
    stripped = query.lstrip().lower()
    if stripped.startswith("mutation"):
        return "mutation"
    if stripped.startswith("subscription"):
        return "subscription"
    return "query"


def _parse_response_body(response: httpx.Response) -> Any:
    text = response.text
    if not text:
        return None
    content_type = response.headers.get("content-type", "").lower()
    if "json" in content_type or text.lstrip().startswith(("{", "[")):
        try:
            return response.json()
        except (json.JSONDecodeError, ValueError):
            return text[:4000]
    return text[:4000]


def _extract_request_body(
    *, json_body: Any = None, data: Any = None, content: bytes | str | None = None
) -> Any:
    if json_body is not None:
        return json_body
    if data is not None:
        return data
    if content is not None:
        decoded = (
            content.decode("utf-8", errors="replace") if isinstance(content, bytes) else content
        )
        if decoded.lstrip().startswith(("{", "[")):
            try:
                return json.loads(decoded)
            except json.JSONDecodeError:
                return decoded[:4000]
        return decoded[:4000]
    return None


def _build_req_kwargs(
    *,
    params: Mapping[str, Any] | None,
    headers: Mapping[str, str] | None,
    json_body: Any,
    data: Any,
    content: bytes | str | None,
    timeout: float | None,
    extra: Mapping[str, Any],
) -> dict[str, Any]:
    req_kwargs: dict[str, Any] = dict(extra)
    for key, val in (
        ("params", params),
        ("headers", headers),
        ("json", json_body),
        ("data", data),
        ("content", content),
        ("timeout", timeout),
    ):
        if val is not None:
            req_kwargs[key] = val
    return req_kwargs


class _BaseAPIClient:
    """Shared telemetry, redaction, and record-construction logic for sync/async API clients."""

    _client: Any

    def _init_api_common(
        self,
        *,
        base_url: str,
        auth_headers: Mapping[str, str] | None,
        redactor: Any | None,
        openapi_validator: Any | None,
        on_record: Callable[[NetworkRecord], Any] | None,
        on_assertion: Callable[[AssertionResult], Any] | None,
    ) -> None:
        self.base_url = base_url
        self._secret_header_names: frozenset[str] = frozenset(
            k.lower() for k in (auth_headers or {})
        )
        self._redactor = redactor
        self._openapi_validator = openapi_validator
        self._on_record = on_record
        self._on_assertion = on_assertion
        self._network_observers: list[Callable[[NetworkRecord], Any]] = []
        self._assertion_observers: list[Callable[[AssertionResult], Any]] = []
        if on_record is not None:
            self._network_observers.append(on_record)
        if on_assertion is not None:
            self._assertion_observers.append(on_assertion)
        self.records: list[NetworkRecord] = []
        self.history: list[NetworkRecord] = self.records
        self.openapi_violations: list[Any] = []
        self._session_start = time.perf_counter()
        self._negative_probe_depth: int = 0

    def _redact_url_value(self, url: str) -> str:
        safe = redact_url(url)
        return (
            str(fn(safe)) if callable(fn := getattr(self._redactor, "redact_url", None)) else safe
        )

    def _redact_headers_value(
        self, headers: Mapping[str, str], *, extra_secret_names: frozenset[str] | None = None
    ) -> dict[str, str]:
        secrets = self._secret_header_names if extra_secret_names is None else extra_secret_names
        safe = redact_headers(headers, extra_secret_names=secrets)
        if callable(fn := getattr(self._redactor, "redact_headers", None)):
            try:
                return dict(fn(safe, extra_secret_names=secrets))
            except TypeError:
                return dict(fn(safe))
        return safe

    def _redact_body_value(self, body: Any) -> Any:
        safe = redact_body(body)
        return fn(safe) if callable(fn := getattr(self._redactor, "redact_body", None)) else safe

    def _redact_text_value(self, text: str) -> str:
        safe = redact_text(text)
        return (
            str(fn(safe)) if callable(fn := getattr(self._redactor, "redact_text", None)) else safe
        )

    def _apply_record_redactor(self, record: NetworkRecord) -> NetworkRecord:
        if callable(self._redactor) and isinstance(res := self._redactor(record), NetworkRecord):
            return res
        return record

    def _build_failed_record_common(
        self,
        *,
        method: str,
        path: str,
        params: Mapping[str, Any] | None,
        headers: Mapping[str, str] | None,
        req_body: Any,
        exc: Exception,
        duration_ms: float,
        started_offset_ms: float,
        graphql_operation: str | None,
        client_headers: dict[str, str],
        base_url: Any,
        secret_header_names: frozenset[str],
        is_negative_probe: bool,
    ) -> NetworkRecord:
        merged_req_headers = dict(client_headers)
        if headers:
            merged_req_headers.update(headers)
        if (exc_req := getattr(exc, "request", None)) is not None:
            raw_failed_url = str(exc_req.url)
        else:
            raw_failed_url = str(base_url.join(path)) if base_url else path
            if params is not None:
                with contextlib.suppress(Exception):
                    raw_failed_url = str(httpx.URL(raw_failed_url).copy_merge_params(params))
        return NetworkRecord(
            method=method,
            url=self._redact_url_value(raw_failed_url),
            status=None,
            resource_type="fetch",
            request_headers=self._redact_headers_value(
                merged_req_headers, extra_secret_names=secret_header_names
            ),
            response_headers={},
            request_body=self._redact_body_value(req_body),
            response_body=None,
            failed=True,
            failure_text=self._redact_text_value(str(exc)),
            duration_ms=duration_ms,
            graphql_operation=graphql_operation,
            source="api",
            is_negative_probe=is_negative_probe,
            started_offset_ms=started_offset_ms,
        ).with_raw_snapshot(
            url=raw_failed_url,
            request_headers=merged_req_headers,
            response_headers={},
            request_body=copy.deepcopy(req_body) if req_body is not None else None,
            response_body=None,
            failure_text=str(exc),
            has_request_body=True,
            has_response_body=True,
            has_failure_text=True,
        )

    def _build_success_record_and_response(
        self,
        *,
        upper_method: str,
        response: httpx.Response,
        req_body: Any,
        duration_ms: float,
        started_offset_ms: float,
        graphql_operation: str | None,
        secret_header_names: frozenset[str],
        is_negative_probe: bool,
        on_assertion: Callable[[AssertionResult], Any],
    ) -> tuple[NetworkRecord, APIResponse]:
        raw_req_headers = _extract_headers(response.request.headers)
        raw_resp_headers = _extract_headers(response.headers)
        parsed_body = _parse_response_body(response)
        raw_url = str(response.url)
        record = NetworkRecord(
            method=upper_method,
            url=self._redact_url_value(raw_url),
            status=response.status_code,
            resource_type="fetch",
            request_headers=self._redact_headers_value(
                raw_req_headers, extra_secret_names=secret_header_names
            ),
            response_headers=self._redact_headers_value(
                raw_resp_headers, extra_secret_names=secret_header_names
            ),
            request_body=self._redact_body_value(req_body),
            response_body=self._redact_body_value(parsed_body),
            failed=False,
            failure_text=None,
            duration_ms=duration_ms,
            graphql_operation=graphql_operation,
            source="api",
            is_negative_probe=is_negative_probe,
            started_offset_ms=started_offset_ms,
        ).with_raw_snapshot(
            url=raw_url,
            request_headers=raw_req_headers,
            response_headers=raw_resp_headers,
            request_body=copy.deepcopy(req_body) if req_body is not None else None,
            response_body=copy.deepcopy(parsed_body) if parsed_body is not None else None,
            has_request_body=True,
            has_response_body=True,
        )
        api_resp = APIResponse(
            status_code=response.status_code,
            headers=raw_resp_headers,
            url=raw_url,
            method=upper_method,
            duration_ms=duration_ms,
            text=response.text,
            content=response.content,
            body=parsed_body,
            record=record,
            on_assertion=on_assertion,
        )
        return record, api_resp

    @staticmethod
    def _build_graphql_payload(
        query: str, variables: dict[str, Any] | None, operation_name: str | None
    ) -> tuple[dict[str, Any], str]:
        payload: dict[str, Any] = {"query": query}
        if variables is not None:
            payload["variables"] = variables
        if operation_name is not None:
            payload["operationName"] = operation_name
        return payload, _infer_graphql_operation(query, operation_name)
