"""Deterministic WebSocket and Server-Sent Events (SSE) realtime contract matching."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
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


def _matches_url(pattern: str, url: str) -> bool:
    try:
        return re.search(pattern, url) is not None
    except re.error:
        return pattern in url


def _extract_payload(msg: WebSocketMessageRecord, schema: Any) -> Any:
    if msg.payload is not None:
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
                    and msg.event_type.lower() != rule.event_type.lower()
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

            if rule.schema is not None:
                adapter = TypeAdapter(rule.schema)
                for idx, msg in enumerate(matched):
                    payload = _extract_payload(msg, rule.schema)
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

        return violations
