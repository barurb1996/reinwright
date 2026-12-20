"""Deterministic fluent assertions for HTTP and GraphQL API responses."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from typing import Any

from pydantic import TypeAdapter, ValidationError

from reinwright.redaction import (
    REDACTED,
    is_sensitive_header_name,
    is_sensitive_key,
    redact_body,
    redact_inline_secrets,
    redact_url,
)
from reinwright.types import AssertionResult, NetworkRecord

_UNSET: Any = object()
_MISSING: Any = object()

_PATH_TOKEN_RE = re.compile(r"([^.\[\]]+)|\[(-?\d+)\]")


def _parse_json_path_tokens(path: str) -> list[str | int] | None:
    """Parse a dot-and-index JSON path into tokens, returning ``None`` if malformed."""
    cleaned = path.strip()
    if cleaned.startswith("$."):
        cleaned = cleaned[2:]
    elif cleaned == "$":
        return []

    if not cleaned:
        return []

    pos = 0
    tokens: list[str | int] = []
    while pos < len(cleaned):
        if cleaned[pos] == ".":
            pos += 1
            if pos >= len(cleaned):
                return None
            continue
        match = _PATH_TOKEN_RE.match(cleaned, pos)
        if match is None:
            return None
        key, idx = match.groups()
        if key is not None:
            tokens.append(key)
        else:
            tokens.append(int(idx))
        pos = match.end()
    return tokens


def _path_targets_sensitive_key(path: str) -> bool:
    """Return True when any key segment in *path* refers to a sensitive field."""
    tokens = _parse_json_path_tokens(path)
    if tokens is not None:
        return any(isinstance(tok, str) and is_sensitive_key(tok) for tok in tokens)
    cleaned = path.strip()
    if cleaned.startswith("$."):
        cleaned = cleaned[2:]
    return any(is_sensitive_key(part) for part in re.split(r"[.\[\]]+", cleaned) if part)


def _redact_json_path_value(value: Any, *, sensitive: bool) -> Any:
    """Redact *value* for safe assertion diagnostics and evidence persistence."""
    if sensitive:
        return None if value is None else REDACTED
    return redact_body(value)


def _resolve_json_path(data: Any, path: str) -> Any:
    """Resolve a dot-and-index path like ``data.items[0].id`` against *data*.

    Returns ``_MISSING`` if any segment cannot be resolved.
    """
    tokens = _parse_json_path_tokens(path)
    if tokens is None:
        return _MISSING

    current = data
    for token in tokens:
        if isinstance(token, int):
            if isinstance(current, (list, tuple)) and -len(current) <= token < len(current):
                current = current[token]
            else:
                return _MISSING
        else:
            if isinstance(current, dict) and token in current:
                current = current[token]
            else:
                return _MISSING
    return current


class APIResponse:
    """Wrapped HTTP response with deterministic, fluent Zero-Trust assertions."""

    def __init__(
        self,
        *,
        status_code: int,
        headers: dict[str, str],
        url: str,
        method: str,
        duration_ms: float,
        text: str,
        body: Any,
        record: NetworkRecord,
        content: bytes | None = None,
        on_assertion: Callable[[AssertionResult], Any] | None = None,
    ) -> None:
        self.status_code = status_code
        self.headers = dict(headers)
        self.url = url
        self.method = method
        self.duration_ms = duration_ms
        self.text = text
        self.content: bytes = (
            bytes(content) if content is not None else text.encode("utf-8")
        )
        self.body = body
        self.record = record
        self._on_assertion = on_assertion

    def json(self) -> Any:
        """Return the parsed JSON body, decoding ``self.text`` if needed."""
        if isinstance(self.body, (dict, list, int, float, bool)) or (
            self.body is None and self.text.strip() == "null"
        ):
            return self.body
        return json.loads(self.text)

    def _record_and_check(
        self,
        *,
        name: str,
        passed: bool,
        message: str,
        expected: Any = None,
        actual: Any = None,
        category: str = "network",
    ) -> APIResponse:
        safe_name = redact_inline_secrets(name)
        safe_message = redact_inline_secrets(message)
        safe_expected = redact_body(expected)
        safe_actual = redact_body(actual)
        result = AssertionResult(
            name=safe_name,
            category=category,
            passed=bool(passed),
            message=safe_message,
            expected=safe_expected,
            actual=safe_actual,
        )
        if self._on_assertion is not None:
            self._on_assertion(result)
        if not result.passed:
            raise AssertionError(safe_message)
        return self

    def expect_status(self, expected: int | Sequence[int] | range) -> APIResponse:
        """Assert that ``self.status_code`` matches *expected*."""
        if isinstance(expected, int) and not isinstance(expected, bool):
            passed = self.status_code == expected
            expected_repr: Any = expected
        elif isinstance(expected, range):
            passed = self.status_code in expected
            expected_repr = f"{expected.start}..{expected.stop - 1}"
        elif isinstance(expected, bool):
            raise TypeError(f"Expected HTTP status code(s), got bool: {expected!r}")
        else:
            allowed = [int(code) for code in expected]
            passed = self.status_code in allowed
            expected_repr = allowed

        safe_url = redact_url(self.url)
        label = f"api_status:{self.method} {safe_url}"
        message = (
            f"Status {self.status_code} matched expected {expected_repr!r}."
            if passed
            else f"Expected HTTP status {expected_repr!r} for {self.method} {safe_url}, got {self.status_code}."
        )
        return self._record_and_check(
            name=label,
            passed=passed,
            message=message,
            expected=expected_repr,
            actual=self.status_code,
        )

    def expect_schema(self, schema: Any) -> APIResponse:
        """Validate the response payload against a Pydantic v2 model or type via ``TypeAdapter``."""
        schema_name = getattr(schema, "__name__", None) or str(schema)
        label = f"api_schema:{schema_name}"
        safe_url = redact_url(self.url)

        payload: Any = self.body
        if schema is str:
            payload = self.text if self.body is None else self.body
        elif isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except json.JSONDecodeError as exc:
                msg = (
                    f"Schema {schema_name} validation failed for {self.method} {safe_url}: "
                    f"invalid JSON payload ({exc.msg})."
                )
                return self._record_and_check(
                    name=label,
                    passed=False,
                    message=msg,
                    expected=schema_name,
                    actual=None,
                )
        elif payload is None and self.text:
            try:
                payload = json.loads(self.text)
            except json.JSONDecodeError:
                payload = None

        try:
            TypeAdapter(schema).validate_python(payload)
        except ValidationError as exc:
            details = "; ".join(
                f"{'.'.join(str(p) for p in err.get('loc', ())) or '<root>'}: "
                f"{err.get('msg', 'validation failed')}"
                for err in exc.errors()
            )
            return self._record_and_check(
                name=label,
                passed=False,
                message=(
                    f"Response failed Pydantic schema {schema_name} for "
                    f"{self.method} {safe_url}: {details}"
                ),
                expected=schema_name,
                actual=redact_body(payload),
            )

        return self._record_and_check(
            name=label,
            passed=True,
            message=f"Response matched schema {schema_name}.",
            expected=schema_name,
            actual=schema_name,
        )

    def expect_json_path(
        self,
        path: str,
        expected: Any = _UNSET,
        *,
        exists: bool = True,
    ) -> APIResponse:
        """Assert presence, absence, or value of a dot/index JSON path."""
        label = f"api_json_path:{path}"
        sensitive = _path_targets_sensitive_key(path)
        safe_expected = (
            _redact_json_path_value(expected, sensitive=sensitive)
            if expected is not _UNSET
            else _UNSET
        )
        try:
            data = self.json()
        except (json.JSONDecodeError, ValueError) as exc:
            return self._record_and_check(
                name=label,
                passed=False,
                message=f"Cannot evaluate JSON path {path!r}: response is not valid JSON ({exc}).",
                expected=safe_expected if safe_expected is not _UNSET else {"exists": exists},
                actual=None,
            )

        actual = _resolve_json_path(data, path)
        found = actual is not _MISSING
        safe_actual = _redact_json_path_value(actual, sensitive=sensitive) if found else None

        if not exists:
            passed = not found
            msg = (
                f"JSON path {path!r} is absent."
                if passed
                else f"Expected JSON path {path!r} to be absent, but found {safe_actual!r}."
            )
            return self._record_and_check(
                name=label,
                passed=passed,
                message=msg,
                expected={"path": path, "exists": False},
                actual=None if not found else safe_actual,
            )

        if not found:
            return self._record_and_check(
                name=label,
                passed=False,
                message=f"Expected JSON path {path!r} to exist, but it was missing.",
                expected=(
                    safe_expected if safe_expected is not _UNSET else {"path": path, "exists": True}
                ),
                actual=None,
            )

        if expected is _UNSET:
            return self._record_and_check(
                name=label,
                passed=True,
                message=f"JSON path {path!r} exists.",
                expected={"path": path, "exists": True},
                actual=safe_actual,
            )

        passed = actual == expected
        msg = (
            f"JSON path {path!r} matched {safe_expected!r}."
            if passed
            else f"Expected JSON path {path!r} == {safe_expected!r}, got {safe_actual!r}."
        )
        return self._record_and_check(
            name=label,
            passed=passed,
            message=msg,
            expected=safe_expected,
            actual=safe_actual,
        )

    def expect_header(
        self,
        name: str,
        expected: str | None = None,
        *,
        contains: str | None = None,
    ) -> APIResponse:
        """Assert header presence, exact value, or substring match (case-insensitive name)."""
        lowered = {k.lower(): v for k, v in self.headers.items()}
        target = name.lower()
        label = f"api_header:{name}"
        sensitive = is_sensitive_header_name(name)
        safe_expected = (
            (REDACTED if sensitive else redact_inline_secrets(expected))
            if expected is not None
            else None
        )
        safe_contains = (
            (REDACTED if sensitive else redact_inline_secrets(contains))
            if contains is not None
            else None
        )

        if target not in lowered:
            return self._record_and_check(
                name=label,
                passed=False,
                message=f"Expected header {name!r} to be present, but it was missing.",
                expected=safe_expected if expected is not None else safe_contains,
                actual=None,
            )

        actual = lowered[target]
        safe_actual = REDACTED if sensitive else redact_inline_secrets(actual)
        if expected is not None and actual != expected:
            return self._record_and_check(
                name=label,
                passed=False,
                message=f"Expected header {name!r} == {safe_expected!r}, got {safe_actual!r}.",
                expected=safe_expected,
                actual=safe_actual,
            )

        if contains is not None and contains not in actual:
            return self._record_and_check(
                name=label,
                passed=False,
                message=f"Expected header {name!r} to contain {safe_contains!r}, got {safe_actual!r}.",
                expected=safe_contains,
                actual=safe_actual,
            )

        return self._record_and_check(
            name=label,
            passed=True,
            message=f"Header {name!r} satisfied expectation.",
            expected=safe_expected if expected is not None else safe_contains,
            actual=safe_actual,
        )

    def expect_latency_under(self, max_ms: float) -> APIResponse:
        """Assert that request round-trip duration did not exceed ``max_ms``."""
        passed = self.duration_ms <= max_ms
        safe_url = redact_url(self.url)
        label = f"api_latency:{self.method} {safe_url}"
        message = (
            f"Latency {self.duration_ms:.2f}ms <= {max_ms:.2f}ms."
            if passed
            else f"API latency {self.duration_ms:.2f}ms exceeded budget {max_ms:.2f}ms."
        )
        return self._record_and_check(
            name=label,
            passed=passed,
            message=message,
            expected=max_ms,
            actual=self.duration_ms,
        )

    def expect_no_graphql_errors(self) -> APIResponse:
        """Assert that a GraphQL JSON response contains no ``errors`` entries."""
        safe_url = redact_url(self.url)
        label = f"graphql_no_errors:{safe_url}"
        try:
            data = self.json()
        except (json.JSONDecodeError, ValueError) as exc:
            redacted_text = redact_body(self.text)
            safe_preview = (
                redacted_text
                if isinstance(redacted_text, str)
                else redact_inline_secrets(str(redacted_text))
            )[:200]
            return self._record_and_check(
                name=label,
                passed=False,
                message=f"GraphQL response is not valid JSON: {exc}.",
                expected="no graphql errors",
                actual=safe_preview,
            )

        if not isinstance(data, dict):
            return self._record_and_check(
                name=label,
                passed=False,
                message=f"Expected GraphQL JSON object response, got {type(data).__name__}.",
                expected="no graphql errors",
                actual=type(data).__name__,
            )

        errors = data.get("errors")
        has_errors = bool(errors)
        if has_errors:
            safe_errors = redact_body(errors)
            return self._record_and_check(
                name=label,
                passed=False,
                message=f"GraphQL response contained errors: {safe_errors!r}",
                expected=[],
                actual=safe_errors,
            )

        return self._record_and_check(
            name=label,
            passed=True,
            message="GraphQL response returned no errors.",
            expected=[],
            actual=[],
        )


__all__ = ["APIResponse"]
