"""Deterministic WebSocket and Server-Sent Events (SSE) realtime contract matching."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from pydantic import TypeAdapter, ValidationError

from reinwright.types import ContractViolation, WebSocketMessageRecord


@dataclass
class RealtimeContractRule:
    """Declarative deterministic rule for WebSocket or SSE message streams."""

    url_pattern: str
    schema: Any | None = None
    direction: str | None = None
    event_type: str | None = None
    min_messages: int = 1
    max_messages: int | None = None
    description: str = ""
    predicate: Callable[[Any], bool] | None = None


def parse_sse_stream(raw_text: str, url: str = "") -> list[WebSocketMessageRecord]:
    """Parse an RFC 8895 / WHATWG Server-Sent Events stream into `WebSocketMessageRecord`s.

    Handles `event:`, multi-line `data:` (joined with `\\n`), `id:`, `retry:`, comment lines
    starting with `:`, and `\\r\\n` / `\\n` / `\\r` line endings. Defaults `event_type` to `"sse"`
    when `event:` is omitted, parses valid JSON payloads (falling back to the raw string), and
    sets `direction="received"`.
    """
    if not raw_text:
        return []

    text = raw_text.lstrip("\ufeff")
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")

    records: list[WebSocketMessageRecord] = []
    event_name = ""
    data_lines: list[str] = []

    def _dispatch() -> None:
        nonlocal event_name, data_lines
        if data_lines:
            joined_data = "\n".join(data_lines)
            try:
                parsed_payload: Any = json.loads(joined_data)
            except (json.JSONDecodeError, ValueError):
                parsed_payload = joined_data
            records.append(
                WebSocketMessageRecord(
                    url=url,
                    direction="received",
                    payload=parsed_payload,
                    raw_text=joined_data,
                    event_type=event_name if event_name else "sse",
                )
            )
        event_name = ""
        data_lines = []

    for line in normalized.split("\n"):
        if line == "":
            _dispatch()
            continue
        if line.startswith(":"):
            # Comment / heartbeat line per RFC 8895.
            continue
        if ":" in line:
            field, value = line.split(":", 1)
            if value.startswith(" "):
                value = value[1:]
        else:
            field = line
            value = ""

        if field == "event":
            event_name = value
        elif field == "data":
            data_lines.append(value)
        elif field in {"id", "retry"}:
            # Valid RFC 8895 metadata fields; parsed and ignored for payload construction.
            continue

    if data_lines:
        _dispatch()

    return records


def _matches_url(pattern: str, url: str) -> bool:
    try:
        return re.search(pattern, url) is not None
    except re.error:
        return pattern in url


def _extract_payload(msg: WebSocketMessageRecord, schema: Any) -> Any:
    if msg.payload is not None:
        if schema is str and not isinstance(msg.payload, str) and msg.raw_text:
            return msg.raw_text
        return msg.payload
    if msg.raw_text:
        if schema is str:
            return msg.raw_text
        try:
            return json.loads(msg.raw_text)
        except (json.JSONDecodeError, ValueError):
            return msg.raw_text
    return None


class RealtimeContractMatcher:
    """Evaluates captured `WebSocketMessageRecord` streams against `RealtimeContractRule`s."""

    def evaluate_sse(
        self,
        rules: Sequence[RealtimeContractRule],
        raw_text: str,
        url: str = "",
    ) -> list[ContractViolation]:
        """Parse an SSE stream and evaluate all realtime contract rules against it."""
        return self.evaluate(rules, parse_sse_stream(raw_text, url=url))

    def evaluate(
        self,
        rules: Sequence[RealtimeContractRule],
        messages: Sequence[WebSocketMessageRecord],
    ) -> list[ContractViolation]:
        """Evaluate all realtime contract rules deterministically."""
        violations: list[ContractViolation] = []

        for rule in rules:
            matched: list[WebSocketMessageRecord] = []
            for msg in messages:
                if not _matches_url(rule.url_pattern, msg.url):
                    continue
                if rule.direction is not None and msg.direction.lower() != rule.direction.lower():
                    continue
                if (
                    rule.event_type is not None
                    and msg.event_type.strip().lower() != rule.event_type.strip().lower()
                ):
                    continue
                matched.append(msg)

            label = rule.description or rule.url_pattern
            count = len(matched)

            if count < rule.min_messages:
                violations.append(
                    ContractViolation(
                        kind="realtime_min_messages",
                        endpoint=rule.url_pattern,
                        method=rule.direction or "",
                        path="count",
                        message=(
                            f"Realtime contract {label!r} expected at least {rule.min_messages} "
                            f"matching message(s), observed {count}."
                        ),
                        expected=f">= {rule.min_messages}",
                        actual=count,
                    )
                )

            if rule.max_messages is not None and count > rule.max_messages:
                violations.append(
                    ContractViolation(
                        kind="realtime_max_messages",
                        endpoint=rule.url_pattern,
                        method=rule.direction or "",
                        path="count",
                        message=(
                            f"Realtime contract {label!r} expected at most {rule.max_messages} "
                            f"matching message(s), observed {count}."
                        ),
                        expected=f"<= {rule.max_messages}",
                        actual=count,
                    )
                )

            adapter = TypeAdapter(rule.schema) if rule.schema is not None else None
            for idx, msg in enumerate(matched):
                payload = _extract_payload(msg, rule.schema)
                if adapter is not None:
                    try:
                        adapter.validate_python(payload)
                    except ValidationError as exc:
                        violations.append(
                            ContractViolation(
                                kind="realtime_schema_mismatch",
                                endpoint=msg.url,
                                method=msg.direction,
                                path=f"messages[{idx}].payload",
                                message=(
                                    f"Realtime message #{idx + 1} for {label!r} failed schema "
                                    f"validation: {exc}"
                                ),
                                expected=getattr(rule.schema, "__name__", repr(rule.schema)),
                                actual=payload,
                            )
                        )
                if rule.predicate is not None:
                    try:
                        passed = bool(rule.predicate(payload))
                    except Exception as exc:  # noqa: BLE001
                        passed = False
                        pred_err = f" (raised {type(exc).__name__}: {exc})"
                    else:
                        pred_err = ""
                    if not passed:
                        violations.append(
                            ContractViolation(
                                kind="realtime_predicate_failed",
                                endpoint=msg.url,
                                method=msg.direction,
                                path=f"messages[{idx}].payload",
                                message=(
                                    f"Realtime message #{idx + 1} for {label!r} failed payload "
                                    f"predicate{pred_err}."
                                ),
                                expected="predicate to return True",
                                actual=payload,
                            )
                        )

        return violations
