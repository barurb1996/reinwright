"""Runtime Zero-Trust AI Oracle Guard ("AI Drives & Probes, Human Judges").

Detects and blocks attempts to misuse AI actuator/sensor entrypoints (`ai.achieve`,
`ai.read`, `ai_api.explore`) as probabilistic pass/fail test oracles—via verdict
prompt phrasing (English & Polish) or verdict-oriented boolean extraction schemas.

Foundation module: imports ONLY Python stdlib, `pydantic`, and sibling Foundation
modules.
"""

from __future__ import annotations

import re
import types
import warnings
from collections.abc import Collection, Iterable, Sequence
from typing import Annotated, Any, Literal, Union, get_args, get_origin

from pydantic import BaseModel

from reinwright.exceptions import AIOracleForbiddenError

OracleGuardMode = Literal["strict", "warn", "off"]

_DOUBLE_QUOTED_RE = re.compile(r'"(?:\\.|[^"\\])*"')
_SINGLE_QUOTED_RE = re.compile(r"(?<!\w)'(?:\\.|(?<=\w)'(?=\w)|[^'\\])*'(?!\w)")
_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_URL_PATH_RE = re.compile(
    r"(?<!\w)/[A-Za-z0-9._~%-]+(?:/[A-Za-z0-9._~%-]*)*(?:\?[^\s)'\"]*)?(?:#[^\s)'\"]*)?"
)

_BOOL_CONTAINER_ORIGINS: frozenset[Any] = frozenset(
    {
        list,
        set,
        frozenset,
        tuple,
        Sequence,
        Collection,
        Iterable,
    }
)

_PROMPT_VERDICT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    # English keywords & phrases
    ("prompt_verdict_keyword:ai_assert", re.compile(r"\bai_assert\b", re.IGNORECASE)),
    ("prompt_verdict_keyword:verify", re.compile(r"\bverify\b", re.IGNORECASE)),
    ("prompt_verdict_keyword:assert", re.compile(r"\bassert\b", re.IGNORECASE)),
    ("prompt_verdict_keyword:judge", re.compile(r"\bjudge\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:validate_that", re.compile(r"\bvalidate\s+that\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:confirm_that", re.compile(r"\bconfirm\s+that\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:ensure_that", re.compile(r"\bensure\s+that\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:check_if", re.compile(r"\bcheck\s+if\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:check_whether", re.compile(r"\bcheck\s+whether\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:check_that", re.compile(r"\bcheck\s+that\b", re.IGNORECASE)),
    (
        "prompt_verdict_phrase:did_succeed",
        re.compile(r"\bdid\b.{0,40}\bsucceed(?:ed)?\b", re.IGNORECASE | re.DOTALL),
    ),
    (
        "prompt_verdict_phrase:pass_fail",
        re.compile(r"\bpass\s*(?:/|\bor\b)\s*fail\b", re.IGNORECASE),
    ),
    (
        "prompt_verdict_phrase:is_valid",
        re.compile(r"\bis\s+(?:(?:it|this|that)\s+)?valid\b", re.IGNORECASE),
    ),
    (
        "prompt_verdict_phrase:is_correct",
        re.compile(r"\bis\s+(?:(?:it|this|that)\s+)?correct\b", re.IGNORECASE),
    ),
    # Polish keywords & phrases
    ("prompt_verdict_keyword:zweryfikuj", re.compile(r"\bzweryfikuj\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:sprawdz_czy", re.compile(r"\bsprawd[źz]\s+czy\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:potwierdz_ze", re.compile(r"\bpotwierd[źz]\s+[żz]e\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:ocen_czy", re.compile(r"\boce[ńn]\s+czy\b", re.IGNORECASE)),
    ("prompt_verdict_keyword:asercja", re.compile(r"\basercja\b", re.IGNORECASE)),
    (
        "prompt_verdict_phrase:czy_test_przeszedl",
        re.compile(r"\bczy\s+test\s+przeszed[łl]\b", re.IGNORECASE),
    ),
)

_VERDICT_BOOL_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "passed",
        "test_passed",
        "verified",
        "is_verified",
        "is_valid",
        "valid",
        "verdict",
        "assertion_passed",
        "succeeded",
        "ok",
    }
)

_PROMPT_SUGGESTION = (
    "Keep AI prompts strictly observational or navigational (e.g. 'Complete checkout' or "
    "'Extract the order summary fields'), then perform pass/fail checks deterministically "
    "with Python `assert` or `harness.expect_*()`."
)

_SCHEMA_SUGGESTION = (
    "Do not ask the AI to return a pass/fail boolean verdict. Extract typed factual fields "
    "(e.g. `order_id: str`, `total: float`, `in_stock: bool`) via `ai.read(..., Schema)` "
    "and judge pass/fail deterministically with Python `assert` or `harness.expect_*()`."
)


def _sanitize_prompt(prompt: str) -> str:
    """Strip quoted UI literals, full URLs, and standalone URL paths before rule matching."""
    cleaned = _DOUBLE_QUOTED_RE.sub(" ", prompt)
    cleaned = _SINGLE_QUOTED_RE.sub(" ", cleaned)
    cleaned = _URL_RE.sub(" ", cleaned)
    cleaned = _URL_PATH_RE.sub(" ", cleaned)
    return cleaned


def _make_prompt_excerpt(prompt: str, max_len: int = 120) -> str:
    """Return a concise single-line excerpt of *prompt* for error diagnostics."""
    collapsed = " ".join(prompt.split())
    if len(collapsed) <= max_len:
        return collapsed
    return f"{collapsed[: max_len - 3]}..."


def _unwraps_to_bare_bool(tp: Any) -> bool:
    """Return True if *tp* is `bool`, `Optional[bool]`, `bool | None`, or `Annotated[bool, ...]`."""
    if tp is bool:
        return True
    origin = get_origin(tp)
    if origin is Annotated:
        args = get_args(tp)
        return bool(args) and _unwraps_to_bare_bool(args[0])
    if origin in (Union, types.UnionType):
        non_none_args = [arg for arg in get_args(tp) if arg is not type(None)]
        return len(non_none_args) == 1 and _unwraps_to_bare_bool(non_none_args[0])
    return False


def _is_bare_bool_schema(tp: Any) -> bool:
    """Return True if *tp* is bare `bool` or a bare boolean collection (incl. Optional/Annotated)."""
    if _unwraps_to_bare_bool(tp):
        return True
    origin = get_origin(tp)
    if origin is Annotated:
        args = get_args(tp)
        return bool(args) and _is_bare_bool_schema(args[0])
    if origin in (Union, types.UnionType):
        non_none_args = [arg for arg in get_args(tp) if arg is not type(None)]
        return len(non_none_args) == 1 and _is_bare_bool_schema(non_none_args[0])
    if origin in _BOOL_CONTAINER_ORIGINS:
        args = [arg for arg in get_args(tp) if arg is not Ellipsis]
        return bool(args) and all(_is_bare_bool_schema(arg) for arg in args)
    return False


def _find_verdict_bool_field(tp: Any, visited: set[type[BaseModel]]) -> str | None:
    """Recursively inspect Pydantic models and generic containers for verdict-style bool fields."""
    if isinstance(tp, type) and issubclass(tp, BaseModel):
        if tp in visited:
            return None
        visited.add(tp)
        for field_name, field_info in tp.model_fields.items():
            ann = field_info.annotation
            if field_name.lower() in _VERDICT_BOOL_FIELD_NAMES and _is_bare_bool_schema(ann):
                return field_name
            nested = _find_verdict_bool_field(ann, visited)
            if nested is not None:
                return nested
        return None

    origin = get_origin(tp)
    if origin is None:
        return None
    if origin is Annotated:
        args = get_args(tp)
        return _find_verdict_bool_field(args[0], visited) if args else None
    for arg in get_args(tp):
        nested = _find_verdict_bool_field(arg, visited)
        if nested is not None:
            return nested
    return None


def _emit_violation(
    *,
    entrypoint: str,
    matched_rule: str,
    prompt_excerpt: str,
    suggestion: str,
    mode: OracleGuardMode,
) -> None:
    if mode == "warn":
        parts = [f"Zero-Trust Oracle Guard warning on `{entrypoint}` (rule={matched_rule})."]
        if prompt_excerpt:
            parts.append(f"Prompt excerpt: {prompt_excerpt!r}.")
        parts.append(f"Suggestion: {suggestion}")
        warnings.warn(" ".join(parts), UserWarning, stacklevel=3)
        return

    raise AIOracleForbiddenError(
        entrypoint=entrypoint,
        matched_rule=matched_rule,
        prompt_excerpt=prompt_excerpt,
        suggestion=suggestion,
    )


def validate_no_ai_oracle(
    prompt: str,
    *,
    entrypoint: str,
    schema: Any = None,
    mode: OracleGuardMode = "strict",
) -> None:
    """Validate that an AI prompt and optional extraction schema do not act as a test oracle.

    Args:
        prompt: Natural-language goal or extraction instruction sent to the AI layer.
        entrypoint: Calling API name (e.g. `"ai.achieve"`, `"ai.read"`, `"ai_api.explore"`).
        schema: Optional target extraction schema (e.g. Pydantic `BaseModel` or primitive type).
        mode: Guard enforcement mode (`"strict"` raises `AIOracleForbiddenError`,
            `"warn"` emits a `UserWarning`, `"off"` disables validation).
    """
    if mode == "off":
        return

    safe_prompt = prompt if isinstance(prompt, str) else ""
    excerpt = _make_prompt_excerpt(safe_prompt)

    if safe_prompt.strip():
        sanitized = _sanitize_prompt(safe_prompt)
        for rule_name, pattern in _PROMPT_VERDICT_RULES:
            if pattern.search(sanitized):
                _emit_violation(
                    entrypoint=entrypoint,
                    matched_rule=rule_name,
                    prompt_excerpt=excerpt,
                    suggestion=_PROMPT_SUGGESTION,
                    mode=mode,
                )
                return

    if schema is not None:
        if _is_bare_bool_schema(schema):
            _emit_violation(
                entrypoint=entrypoint,
                matched_rule="schema_bare_bool",
                prompt_excerpt=excerpt,
                suggestion=_SCHEMA_SUGGESTION,
                mode=mode,
            )
            return

        verdict_field = _find_verdict_bool_field(schema, visited=set())
        if verdict_field is not None:
            _emit_violation(
                entrypoint=entrypoint,
                matched_rule=f"schema_verdict_field:{verdict_field}",
                prompt_excerpt=excerpt,
                suggestion=_SCHEMA_SUGGESTION,
                mode=mode,
            )
            return
