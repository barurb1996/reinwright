"""Deterministic fluent assertions for HTTP and GraphQL API responses."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from typing import Any

from pydantic import TypeAdapter, ValidationError

from reinwright.types import AssertionResult, NetworkRecord

_UNSET: Any = object()
_MISSING: Any = object()

_PATH_TOKEN_RE = re.compile(r"([^.\[\]]+)|\[(-?\d+)\]")


def _resolve_json_path(data: Any, path: str) -> Any:
    """Resolve a dot-and-index path like ``data.items[0].id`` against *data*.

    Returns ``_MISSING`` if any segment cannot be resolved.
    """
    cleaned = path.strip()
    if cleaned.startswith("$."):
        cleaned = cleaned[2:]
    elif cleaned == "$":
        return data

    if not cleaned:
        return data

    # Validate overall path token coverage so malformed syntax doesn't silently succeed
    pos = 0
    tokens: list[str | int] = []
    while pos < len(cleaned):
        if cleaned[pos] == ".":
            pos += 1
            if pos >= len(cleaned):
                return _MISSING
            continue
        match = _PATH_TOKEN_RE.match(cleaned, pos)
        if match is None:
            return _MISSING
        key, idx = match.groups()
        if key is not None:
            tokens.append(key)
        else:
            tokens.append(int(idx))
        pos = match.end()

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
        result = AssertionResult(
            name=name,
            category=category,
            passed=bool(passed),
            message=message,
            expected=expected,
            actual=actual,
        )
        if self._on_assertion is not None:
            self._on_assertion(result)
        if not result.passed:
            raise AssertionError(message)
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

        label = f"api_status:{self.method} {self.url}"
        message = (
            f"Status {self.status_code} matched expected {expected_repr!r}."
            if passed
            else f"Expected HTTP status {expected_repr!r} for {self.method} {self.url}, got {self.status_code}."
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

        payload: Any = self.body
        if schema is str:
            payload = self.text if self.body is None else self.body
        elif isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except json.JSONDecodeError as exc:
                msg = (
                    f"Schema {schema_name} validation failed for {self.method} {self.url}: "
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
                    f"{self.method} {self.url}: {details}"
                ),
                expected=schema_name,
                actual=payload,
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
        try:
            data = self.json()
        except (json.JSONDecodeError, ValueError) as exc:
            return self._record_and_check(
                name=label,
                passed=False,
                message=f"Cannot evaluate JSON path {path!r}: response is not valid JSON ({exc}).",
                expected=expected if expected is not _UNSET else {"exists": exists},
                actual=None,
            )

        actual = _resolve_json_path(data, path)
        found = actual is not _MISSING

        if not exists:
            passed = not found
            msg = (
                f"JSON path {path!r} is absent."
                if passed
                else f"Expected JSON path {path!r} to be absent, but found {actual!r}."
            )
            return self._record_and_check(
                name=label,
                passed=passed,
                message=msg,
                expected={"path": path, "exists": False},
                actual=None if not found else actual,
            )

        if not found:
            return self._record_and_check(
                name=label,
                passed=False,
                message=f"Expected JSON path {path!r} to exist, but it was missing.",
                expected=expected if expected is not _UNSET else {"path": path, "exists": True},
                actual=None,
            )

        if expected is _UNSET:
            return self._record_and_check(
                name=label,
                passed=True,
                message=f"JSON path {path!r} exists.",
                expected={"path": path, "exists": True},
                actual=actual,
            )

        passed = actual == expected
        msg = (
            f"JSON path {path!r} matched {expected!r}."
            if passed
            else f"Expected JSON path {path!r} == {expected!r}, got {actual!r}."
        )
        return self._record_and_check(
            name=label,
            passed=passed,
            message=msg,
            expected=expected,
            actual=actual,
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

        if target not in lowered:
            return self._record_and_check(
                name=label,
                passed=False,
                message=f"Expected header {name!r} to be present, but it was missing.",
                expected=expected if expected is not None else contains,
                actual=None,
            )

        actual = lowered[target]
        if expected is not None and actual != expected:
            return self._record_and_check(
                name=label,
                passed=False,
                message=f"Expected header {name!r} == {expected!r}, got {actual!r}.",
                expected=expected,
                actual=actual,
            )

        if contains is not None and contains not in actual:
            return self._record_and_check(
                name=label,
                passed=False,
                message=f"Expected header {name!r} to contain {contains!r}, got {actual!r}.",
                expected=contains,
                actual=actual,
            )

        return self._record_and_check(
            name=label,
            passed=True,
            message=f"Header {name!r} satisfied expectation.",
            expected=expected if expected is not None else contains,
            actual=actual,
        )

    def expect_latency_under(self, max_ms: float) -> APIResponse:
        """Assert that request round-trip duration did not exceed ``max_ms``."""
        passed = self.duration_ms <= max_ms
        label = f"api_latency:{self.method} {self.url}"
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
        label = f"graphql_no_errors:{self.url}"
        try:
            data = self.json()
        except (json.JSONDecodeError, ValueError) as exc:
            return self._record_and_check(
                name=label,
                passed=False,
                message=f"GraphQL response is not valid JSON: {exc}.",
                expected="no graphql errors",
                actual=self.text[:200],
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
            return self._record_and_check(
                name=label,
                passed=False,
                message=f"GraphQL response contained errors: {errors!r}",
                expected=[],
                actual=errors,
            )

        return self._record_and_check(
            name=label,
            passed=True,
            message="GraphQL response returned no errors.",
            expected=[],
            actual=[],
        )


__all__ = ["APIResponse"]
