"""Shared pattern matching and redaction helpers for invariant evaluators."""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Mapping, Sequence
from typing import Any

from reinwright.redaction import (
    REDACTED,
    is_sensitive_key,
)
from reinwright.redaction import (
    mask_inline_secrets as _redact_inline_secrets,
)

_REGEX_ONLY_TOKENS = (".*", ".+", "\\", "^", "$", "(", ")", "{", "}", "|", "+")


def matches_pattern(text: str, pattern: str) -> bool:
    """Match *text* against a substring, glob, or regular expression *pattern*."""
    if not pattern:
        return True
    if pattern in text:
        return True

    has_glob = "*" in pattern or "?" in pattern or ("[" in pattern and "]" in pattern)
    has_regex_only = any(tok in pattern for tok in _REGEX_ONLY_TOKENS)
    if has_glob and not has_regex_only:
        return fnmatch.fnmatchcase(text, pattern) or fnmatch.fnmatchcase(text, f"*{pattern}*")

    try:
        if re.search(pattern, text) is not None:
            return True
    except re.error:
        return fnmatch.fnmatchcase(text, pattern)

    return False


def _is_ignored(text: str, ignore_patterns: Sequence[str]) -> bool:
    return any(matches_pattern(text, pat) for pat in ignore_patterns)


def _merge_patterns(*groups: Sequence[str]) -> list[str]:
    """Merge string pattern sequences deduplicating while preserving order."""
    merged: list[str] = []
    seen: set[str] = set()
    for group in groups:
        for pat in group:
            if pat not in seen:
                seen.add(pat)
                merged.append(pat)
    return merged


def _maybe_redact(text: str, *, redact: bool) -> str:
    return _redact_inline_secrets(text) if redact else text


def _maybe_redact_value(value: Any, *, redact: bool) -> Any:
    if not redact:
        return value
    if isinstance(value, str):
        return _redact_inline_secrets(value)
    if isinstance(value, list):
        return [_maybe_redact_value(item, redact=True) for item in value]
    if isinstance(value, tuple):
        return [_maybe_redact_value(item, redact=True) for item in value]
    if isinstance(value, Mapping):
        return {
            k: (
                REDACTED
                if (isinstance(k, str) and is_sensitive_key(k))
                else _maybe_redact_value(v, redact=True)
            )
            for k, v in value.items()
        }
    return value
