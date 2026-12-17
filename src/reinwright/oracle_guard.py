"""Runtime Zero-Trust AI Oracle Guard ("AI Drives & Probes, Human Judges").

Detects and blocks attempts to misuse AI actuator/sensor entrypoints (`ai.achieve`,
`ai.read`, `ai_api.explore`) as probabilistic pass/fail test oracles—via verdict
prompt phrasing (English & Polish) or verdict-oriented boolean extraction schemas.

Foundation module: imports ONLY Python stdlib, `pydantic`, and sibling Foundation
modules.
"""

from __future__ import annotations

import ast
import dataclasses
import enum
import re
import types
import warnings
from collections.abc import (
    Callable,
    Collection,
    Iterable,
    Mapping,
    MutableSequence,
    MutableSet,
    Sequence,
)
from collections.abc import (
    Set as AbstractSet,
)
from typing import (
    Annotated,
    Any,
    ForwardRef,
    Literal,
    NotRequired,
    Required,
    Union,
    get_args,
    get_origin,
    get_type_hints,
    is_typeddict,
)

from pydantic import BaseModel
from pydantic.fields import FieldInfo

from reinwright.exceptions import AIOracleForbiddenError
from reinwright.types import OracleGuardEvent

OracleGuardMode = Literal["strict", "warn", "off"]

_MAX_UI_LABEL_QUOTE_LEN = 40

_UI_CONTEXT_WORD = (
    r"(?:click(?:ing|ed)?|press(?:ing)?|tap(?:ping)?|select(?:ing)?|"
    r"choose|choosing|hover(?:ing)?|focus(?:ing)?|uncheck(?:ing)?|"
    r"toggle|toggling|button|btn|link|tab|label(?:ed|led)?|option|"
    r"menu(?:item)?|field|input|checkbox|radio|switch|icon|item|"
    r"heading|header|text|badge|chip|pill|tooltip|placeholder|"
    r"kliknij|naci[śs]nij|wybierz|przycisk)"
)
_UI_CONNECTOR = (
    r"(?:\s*[:=]\s*|"
    r"\s+(?:(?:on|over|in|the|a|an|with|labeled|labelled|named|called|titled)\s+){0,3})"
)

_UI_DOUBLE_QUOTED_RE = re.compile(
    rf'(?P<prefix>\b{_UI_CONTEXT_WORD}{_UI_CONNECTOR})"(?P<inner>(?:\\.|[^"\\])*)"',
    re.IGNORECASE,
)
_UI_SINGLE_QUOTED_RE = re.compile(
    rf"(?P<prefix>\b{_UI_CONTEXT_WORD}{_UI_CONNECTOR})"
    r"(?<!\w)'(?P<inner>(?:\\.|(?<=\w)'(?=\w)|[^'\\])*)'(?!\w)",
    re.IGNORECASE,
)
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
        MutableSequence,
        Collection,
        Iterable,
        AbstractSet,
        MutableSet,
    }
)

_WRAPPER_ORIGINS: frozenset[Any] = frozenset({Annotated, Required, NotRequired})

_PROMPT_VERDICT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    # English keywords & phrases
    ("prompt_verdict_keyword:ai_assert", re.compile(r"\bai_assert\b", re.IGNORECASE)),
    ("prompt_verdict_keyword:verify", re.compile(r"\bverif(?:y|ying|ies)\b", re.IGNORECASE)),
    ("prompt_verdict_keyword:assert", re.compile(r"\bassert(?:ing|s)?\b", re.IGNORECASE)),
    ("prompt_verdict_keyword:judge", re.compile(r"\bjudg(?:e|ing|es)\b", re.IGNORECASE)),
    (
        "prompt_verdict_phrase:validate_that",
        re.compile(r"\bvalidat(?:e|ing|es)\s+that\b", re.IGNORECASE),
    ),
    (
        "prompt_verdict_phrase:validate_if",
        re.compile(r"\bvalidat(?:e|ing|es)\s+(?:if|whether)\b", re.IGNORECASE),
    ),
    (
        "prompt_verdict_phrase:confirm_that",
        re.compile(r"\bconfirm(?:ing|s)?\s+that\b", re.IGNORECASE),
    ),
    (
        "prompt_verdict_phrase:confirm_if",
        re.compile(r"\bconfirm(?:ing|s)?\s+(?:if|whether)\b", re.IGNORECASE),
    ),
    (
        "prompt_verdict_phrase:ensure_that",
        re.compile(r"\bensur(?:e|ing|es)\s+that\b", re.IGNORECASE),
    ),
    (
        "prompt_verdict_phrase:determine_whether",
        re.compile(r"\bdetermin(?:e|ing|es)\s+(?:whether|if)\b", re.IGNORECASE),
    ),
    ("prompt_verdict_phrase:check_if", re.compile(r"\bcheck(?:ing|s)?\s+if\b", re.IGNORECASE)),
    (
        "prompt_verdict_phrase:check_whether",
        re.compile(r"\bcheck(?:ing|s)?\s+whether\b", re.IGNORECASE),
    ),
    ("prompt_verdict_phrase:check_that", re.compile(r"\bcheck(?:ing|s)?\s+that\b", re.IGNORECASE)),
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
    # Polish keywords & phrases (supporting optional comma and ASCII/diacritic variants)
    (
        "prompt_verdict_keyword:zweryfikuj",
        re.compile(r"\b(?:z?weryfikuj|zweryfikowa[ćc])\b", re.IGNORECASE),
    ),
    (
        "prompt_verdict_phrase:sprawdz_czy",
        re.compile(r"\bsprawd[źz](?:\s*,\s*|\s+)czy\b", re.IGNORECASE),
    ),
    (
        "prompt_verdict_phrase:sprawdz_ze",
        re.compile(r"\bsprawd[źz](?:\s*,\s*|\s+)[żz]e\b", re.IGNORECASE),
    ),
    (
        "prompt_verdict_phrase:potwierdz_ze",
        re.compile(r"\bpotwierd[źz](?:\s*,\s*|\s+)(?:[żz]e|czy)\b", re.IGNORECASE),
    ),
    (
        "prompt_verdict_phrase:ocen_czy",
        re.compile(r"\boce[ńn](?:\s*,\s*|\s+)czy\b", re.IGNORECASE),
    ),
    ("prompt_verdict_keyword:asercja", re.compile(r"\basercj[aęiey]\b", re.IGNORECASE)),
    (
        "prompt_verdict_phrase:czy_test_przeszedl",
        re.compile(r"\bczy\s+test\s+przeszed[łl]\b", re.IGNORECASE),
    ),
)

_VERDICT_BOOL_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "passed",
        "is_passed",
        "test_passed",
        "verified",
        "is_verified",
        "is_valid",
        "valid",
        "verdict",
        "assertion_passed",
        "assertion_ok",
        "succeeded",
        "success",
        "is_success",
        "is_correct",
        "correct",
        "matches",
        "is_matching",
        "confirmed",
        "is_confirmed",
        "failed",
        "is_failed",
        "test_failed",
        "is_ok",
        "ok",
        "result",
        "test_ok",
        "is_passing",
        "check_passed",
        "checks_passed",
    }
)

_VERDICT_LITERAL_VALUES: frozenset[str] = frozenset(
    {
        "pass",
        "fail",
        "passed",
        "failed",
        "ok",
        "not_ok",
        "error",
        "valid",
        "invalid",
        "yes",
        "no",
        "approved",
        "rejected",
        "true",
        "false",
        "success",
        "failure",
        "succeeded",
        "correct",
        "incorrect",
        "confirmed",
        "unconfirmed",
        "passing",
        "failing",
        "verified",
        "unverified",
    }
)

_PROMPT_SUGGESTION = (
    "Keep AI prompts strictly observational or navigational (e.g. 'Complete checkout' or "
    "'Extract the order summary fields'), then perform pass/fail checks deterministically "
    "with Python `assert` or `harness.expect_*()`."
)

_SCHEMA_SUGGESTION = (
    "Do not ask the AI to return a pass/fail boolean or verdict schema. Extract typed factual "
    "fields (e.g. `order_id: str`, `total: float`, `in_stock: bool`) via `ai.read(..., Schema)` "
    "and judge pass/fail deterministically with Python `assert` or `harness.expect_*()`."
)


def _strip_short_ui_quote(match: re.Match[str]) -> str:
    """Strip a quoted UI label only when short enough to be a literal control label."""
    inner = match.group("inner")
    if len(inner) <= _MAX_UI_LABEL_QUOTE_LEN:
        return f"{match.group('prefix')} "
    return match.group(0)


def _sanitize_prompt(prompt: str) -> str:
    """Strip only short UI-label quotes after UI verbs/nouns, full URLs, and URL paths."""
    cleaned = _UI_DOUBLE_QUOTED_RE.sub(_strip_short_ui_quote, prompt)
    cleaned = _UI_SINGLE_QUOTED_RE.sub(_strip_short_ui_quote, cleaned)
    cleaned = _URL_RE.sub(" ", cleaned)
    cleaned = _URL_PATH_RE.sub(" ", cleaned)
    return cleaned


def _make_prompt_excerpt(prompt: str, max_len: int = 120) -> str:
    """Return a concise single-line excerpt of *prompt* for error diagnostics."""
    collapsed = " ".join(prompt.split())
    if len(collapsed) <= max_len:
        return collapsed
    return f"{collapsed[: max_len - 3]}..."


def _match_prompt_verdict(text: str) -> str | None:
    """Return the first matching verdict prompt rule name for *text*, or ``None``."""
    if not text or not text.strip():
        return None
    sanitized = _sanitize_prompt(text)
    for rule_name, pattern in _PROMPT_VERDICT_RULES:
        if pattern.search(sanitized):
            return rule_name
    return None


def _normalize_field_name(name: str) -> str:
    """Normalize snake_case / camelCase / PascalCase / UPPER_CASE field names for lookup."""
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def _is_verdict_literal_value(value: Any) -> bool:
    """Return True if *value* is a bool or case-insensitive verdict literal string."""
    if isinstance(value, bool):
        return True
    return isinstance(value, str) and value.strip().lower() in _VERDICT_LITERAL_VALUES


def _is_mapping_origin(origin: Any) -> bool:
    return isinstance(origin, type) and issubclass(origin, Mapping)


def _is_namedtuple_type(tp: Any) -> bool:
    return (
        isinstance(tp, type)
        and issubclass(tp, tuple)
        and hasattr(tp, "_fields")
        and isinstance(getattr(tp, "_fields", None), tuple)
    )


def _is_typeddict(tp: Any) -> bool:
    """Return True for both ``typing.TypedDict`` and ``typing_extensions.TypedDict``."""
    return is_typeddict(tp) or (
        isinstance(tp, type)
        and issubclass(tp, dict)
        and isinstance(getattr(tp, "__required_keys__", None), frozenset)
        and isinstance(getattr(tp, "__optional_keys__", None), frozenset)
        and isinstance(getattr(tp, "__total__", None), bool)
    )


def _is_verdict_enum(tp: Any) -> bool:
    """Return True if *tp* is an ``Enum`` containing any verdict member name or value."""
    if not (isinstance(tp, type) and issubclass(tp, enum.Enum)):
        return False
    for member in tp:
        if member.name.lower() in _VERDICT_LITERAL_VALUES:
            return True
        if _is_verdict_literal_value(member.value):
            return True
    return False


def _ast_is_bare_bool(node: ast.AST) -> bool:
    """Static AST fallback for PEP 563 string annotations representing bare bool schemas."""
    if isinstance(node, ast.Name):
        return node.id == "bool"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _ast_is_bare_bool(node.left) or _ast_is_bare_bool(node.right)
    if isinstance(node, ast.Subscript):
        base = node.value.id if isinstance(node.value, ast.Name) else (
            node.value.attr if isinstance(node.value, ast.Attribute) else ""
        )
        elts = (
            list(node.slice.elts)
            if isinstance(node.slice, ast.Tuple)
            else [node.slice]
        )
        if base in ("Optional", "Required", "NotRequired", "Annotated"):
            return bool(elts) and _ast_is_bare_bool(elts[0])
        if base == "Union":
            return any(_ast_is_bare_bool(e) for e in elts)
        if base in ("list", "List", "set", "Set", "frozenset", "FrozenSet", "Sequence",
                    "MutableSequence", "Collection", "Iterable", "tuple", "Tuple"):
            non_ellipsis = [
                e for e in elts if not (isinstance(e, ast.Constant) and e.value is Ellipsis)
            ]
            return bool(non_ellipsis) and all(_ast_is_bare_bool(e) for e in non_ellipsis)
        if base in ("dict", "Dict", "Mapping", "MutableMapping"):
            return len(elts) == 2 and _ast_is_bare_bool(elts[1])
        if base == "Literal":
            return any(isinstance(e, ast.Constant) and isinstance(e.value, bool) for e in elts)
    return False


def _ast_inspect_string_annotation(ann: str) -> str | None:
    """Inspect an unresolved PEP 563 string annotation for verdict literals or bool unions."""
    try:
        tree = ast.parse(ann, mode="eval").body
    except SyntaxError:
        return None

    def _walk(node: ast.AST) -> str | None:
        if isinstance(node, ast.Subscript):
            base = node.value.id if isinstance(node.value, ast.Name) else (
                node.value.attr if isinstance(node.value, ast.Attribute) else ""
            )
            elts = (
                list(node.slice.elts)
                if isinstance(node.slice, ast.Tuple)
                else [node.slice]
            )
            if base == "Literal":
                for elt in elts:
                    if isinstance(elt, ast.Constant) and _is_verdict_literal_value(elt.value):
                        return "schema_verdict_literal"
                return None
            if (
                base in ("dict", "Dict", "Mapping", "MutableMapping")
                and len(elts) == 2
                and _ast_is_bare_bool(elts[1])
            ):
                return "schema_bare_bool"
            if base == "Union":
                non_none = [
                    e for e in elts if not (isinstance(e, ast.Constant) and e.value is None)
                ]
                if len(non_none) > 1 and any(_ast_is_bare_bool(e) for e in non_none):
                    return "schema_bare_bool"
            for elt in elts:
                res = _walk(elt)
                if res is not None:
                    return res
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            parts: list[ast.AST] = []

            def _flatten_bitor(n: ast.AST) -> None:
                if isinstance(n, ast.BinOp) and isinstance(n.op, ast.BitOr):
                    _flatten_bitor(n.left)
                    _flatten_bitor(n.right)
                else:
                    parts.append(n)

            _flatten_bitor(node)
            non_none_parts: list[ast.AST] = [
                p for p in parts if not (isinstance(p, ast.Constant) and p.value is None)
            ]
            if len(non_none_parts) > 1 and any(_ast_is_bare_bool(p) for p in non_none_parts):
                return "schema_bare_bool"
            for p in non_none_parts:
                res = _walk(p)
                if res is not None:
                    return res
        return None

    return _walk(tree)


def _unwraps_to_bare_bool(tp: Any) -> bool:
    """Return True if *tp* is `bool`, `Optional[bool]`, `bool | None`, or wrapped `bool`."""
    if isinstance(tp, ForwardRef):
        tp = tp.__forward_arg__
    if tp is bool:
        return True
    if isinstance(tp, str):
        if not tp.strip():
            return False
        try:
            return _ast_is_bare_bool(ast.parse(tp, mode="eval").body)
        except SyntaxError:
            return False
    origin = get_origin(tp)
    if origin in _WRAPPER_ORIGINS:
        args = get_args(tp)
        return bool(args) and _unwraps_to_bare_bool(args[0])
    if origin in (Union, types.UnionType):
        non_none_args = [arg for arg in get_args(tp) if arg is not type(None)]
        return len(non_none_args) == 1 and _unwraps_to_bare_bool(non_none_args[0])
    return False


def _is_bare_bool_schema(tp: Any) -> bool:
    """Return True if *tp* is bare `bool`, a bool union/container/mapping, or `Literal[bool]`."""
    if isinstance(tp, ForwardRef):
        tp = tp.__forward_arg__
    if tp is bool:
        return True
    if isinstance(tp, str):
        try:
            return _ast_is_bare_bool(ast.parse(tp, mode="eval").body)
        except SyntaxError:
            return False
    origin = get_origin(tp)
    if origin in _WRAPPER_ORIGINS:
        args = get_args(tp)
        return bool(args) and _is_bare_bool_schema(args[0])
    if origin in (Union, types.UnionType):
        non_none_args = [arg for arg in get_args(tp) if arg is not type(None)]
        return bool(non_none_args) and any(_is_bare_bool_schema(arg) for arg in non_none_args)
    if origin in _BOOL_CONTAINER_ORIGINS:
        container_args = [arg for arg in get_args(tp) if arg is not Ellipsis]
        return bool(container_args) and all(_is_bare_bool_schema(arg) for arg in container_args)
    if _is_mapping_origin(origin):
        args = get_args(tp)
        return len(args) == 2 and _is_bare_bool_schema(args[1])
    if origin is Literal:
        return any(isinstance(arg, bool) for arg in get_args(tp))
    return False


def _inspect_metadata_text(text: Any, *, kind: str = "description") -> str | None:
    if not isinstance(text, str):
        return None
    rule = _match_prompt_verdict(text)
    if rule is not None:
        return f"schema_verdict_{kind}:{rule}"
    return None


def _inspect_json_schema_extra(extra: Any, visited: set[int]) -> str | None:
    if not isinstance(extra, Mapping):
        return None
    obj_id = id(extra)
    if obj_id in visited:
        return None
    visited.add(obj_id)
    for key in ("description", "title"):
        if key in extra:
            found = _inspect_metadata_text(extra[key], kind=key)
            if found is not None:
                return found
    for val in extra.values():
        if isinstance(val, Mapping):
            found = _inspect_json_schema_extra(val, visited)
            if found is not None:
                return found
    return None


def _inspect_field_info_metadata(field_info: FieldInfo, visited: set[int]) -> str | None:
    found = _inspect_metadata_text(field_info.description, kind="description")
    if found is not None:
        return found
    found = _inspect_metadata_text(field_info.title, kind="title")
    if found is not None:
        return found
    extra = field_info.json_schema_extra
    if isinstance(extra, Mapping):
        found = _inspect_json_schema_extra(extra, visited)
        if found is not None:
            return found
    for meta in getattr(field_info, "metadata", ()) or ():
        if isinstance(meta, FieldInfo):
            found = _inspect_field_info_metadata(meta, visited)
            if found is not None:
                return found
        elif isinstance(meta, str):
            found = _inspect_metadata_text(meta, kind="description")
            if found is not None:
                return found
    return None


def _json_schema_is_bool_like(sub: Mapping[str, Any]) -> bool:
    """Return True if a JSON Schema sub-object represents a boolean or nullable boolean."""
    raw_type = sub.get("type")
    if raw_type == "boolean":
        return True
    if isinstance(raw_type, list) and "boolean" in raw_type:
        return True
    for combiner in ("anyOf", "oneOf"):
        branches = sub.get(combiner)
        if isinstance(branches, list) and any(
            isinstance(b, Mapping) and _json_schema_is_bool_like(b) for b in branches
        ):
            return True
    if raw_type == "array" and isinstance(sub.get("items"), Mapping):
        return _json_schema_is_bool_like(sub["items"])
    return False


def _inspect_json_schema_dict(
    schema_dict: Mapping[str, Any],
    visited: set[int],
    *,
    is_top_level: bool = False,
) -> str | None:
    """Recursively inspect a raw JSON Schema mapping for verdict types or wording."""
    obj_id = id(schema_dict)
    if obj_id in visited:
        return None
    visited.add(obj_id)

    for key in ("description", "title"):
        found = _inspect_metadata_text(schema_dict.get(key), kind=key)
        if found is not None:
            return found

    raw_type = schema_dict.get("type")
    if is_top_level:
        if raw_type == "boolean":
            return "schema_bare_bool"
        if isinstance(raw_type, list) and "boolean" in raw_type:
            return "schema_bare_bool"
    elif isinstance(raw_type, list):
        non_null = [t for t in raw_type if t != "null"]
        if "boolean" in non_null and len(non_null) > 1:
            return "schema_bare_bool"

    if "const" in schema_dict and _is_verdict_literal_value(schema_dict["const"]):
        return "schema_verdict_literal"

    raw_enum = schema_dict.get("enum")
    if isinstance(raw_enum, list) and any(_is_verdict_literal_value(v) for v in raw_enum):
        return "schema_verdict_literal"

    raw_props = schema_dict.get("properties")
    if isinstance(raw_props, Mapping):
        for prop_name, prop_schema in raw_props.items():
            if not isinstance(prop_schema, Mapping):
                continue
            if (
                isinstance(prop_name, str)
                and _normalize_field_name(prop_name) in _VERDICT_BOOL_FIELD_NAMES
                and _json_schema_is_bool_like(prop_schema)
            ):
                return f"schema_verdict_field:{prop_name}"
            found = _inspect_json_schema_dict(prop_schema, visited, is_top_level=False)
            if found is not None:
                return found

    items = schema_dict.get("items")
    if isinstance(items, Mapping):
        if is_top_level and items.get("type") == "boolean":
            return "schema_bare_bool"
        found = _inspect_json_schema_dict(items, visited, is_top_level=is_top_level)
        if found is not None:
            return found
    elif isinstance(items, list):
        for item in items:
            if isinstance(item, Mapping):
                found = _inspect_json_schema_dict(item, visited, is_top_level=False)
                if found is not None:
                    return found

    add_props = schema_dict.get("additionalProperties")
    if isinstance(add_props, Mapping):
        if add_props.get("type") == "boolean":
            return "schema_bare_bool"
        found = _inspect_json_schema_dict(add_props, visited, is_top_level=True)
        if found is not None:
            return found

    for combiner in ("anyOf", "oneOf", "allOf"):
        branches = schema_dict.get(combiner)
        if isinstance(branches, list):
            non_null_branches = [
                b for b in branches if isinstance(b, Mapping) and b.get("type") != "null"
            ]
            if (is_top_level or len(non_null_branches) > 1) and any(
                b.get("type") == "boolean" for b in non_null_branches
            ):
                return "schema_bare_bool"
            for branch in non_null_branches:
                found = _inspect_json_schema_dict(branch, visited, is_top_level=is_top_level)
                if found is not None:
                    return found

    for defs_key in ("$defs", "definitions"):
        defs = schema_dict.get(defs_key)
        if isinstance(defs, Mapping):
            for sub in defs.values():
                if isinstance(sub, Mapping):
                    found = _inspect_json_schema_dict(sub, visited, is_top_level=False)
                    if found is not None:
                        return found

    return None


def _safe_get_type_hints(cls: type[Any]) -> dict[str, Any]:
    """Resolve type hints with extras, falling back to raw ``__annotations__`` if needed."""
    try:
        return get_type_hints(cls, include_extras=True)
    except Exception:
        raw = getattr(cls, "__annotations__", None)
        return dict(raw) if isinstance(raw, Mapping) else {}


def _inspect_structured_fields(
    fields: Iterable[tuple[str, Any, Mapping[str, Any] | None]],
    visited: set[int],
    *,
    has_any_annotations: bool = True,
) -> str | None:
    """Inspect fields of a TypedDict, dataclass, or NamedTuple for verdict patterns."""
    for field_name, ann, metadata in fields:
        if isinstance(metadata, Mapping):
            for key in ("description", "title"):
                found = _inspect_metadata_text(metadata.get(key), kind=key)
                if found is not None:
                    return found

        is_verdict_name = _normalize_field_name(field_name) in _VERDICT_BOOL_FIELD_NAMES
        if is_verdict_name and (not has_any_annotations or _is_bare_bool_schema(ann)):
            return f"schema_verdict_field:{field_name}"

        nested = _inspect_schema(ann, visited, is_top_level=False)
        if nested is not None:
            return nested
    return None


def _inspect_schema(
    tp: Any,
    visited: set[int],
    *,
    is_top_level: bool = False,
) -> str | None:
    """Recursively inspect schemas (Pydantic, TypedDict, dataclass, NamedTuple, generics, JSON)."""
    if tp is None or tp is type(None):
        return None

    if isinstance(tp, Mapping):
        return _inspect_json_schema_dict(tp, visited, is_top_level=is_top_level)

    if is_top_level and _is_bare_bool_schema(tp):
        return "schema_bare_bool"

    if isinstance(tp, ForwardRef):
        tp = tp.__forward_arg__

    if isinstance(tp, str):
        return _ast_inspect_string_annotation(tp)

    # Enum with verdict members
    if _is_verdict_enum(tp):
        return f"schema_verdict_enum:{tp.__name__}"

    # Pydantic BaseModel
    if isinstance(tp, type) and issubclass(tp, BaseModel):
        obj_id = id(tp)
        if obj_id in visited:
            return None
        visited.add(obj_id)

        # Inspect explicit model_config title / json_schema_extra and own docstring
        model_cfg = getattr(tp, "model_config", None)
        if isinstance(model_cfg, Mapping):
            found = _inspect_metadata_text(model_cfg.get("title"), kind="title")
            if found is not None:
                return found
            found = _inspect_json_schema_extra(model_cfg.get("json_schema_extra"), visited)
            if found is not None:
                return found

        own_doc = tp.__dict__.get("__doc__")
        found = _inspect_metadata_text(own_doc, kind="description")
        if found is not None:
            return found

        for field_name, field_info in tp.model_fields.items():
            found = _inspect_field_info_metadata(field_info, visited)
            if found is not None:
                return found

            ann = field_info.annotation
            candidate_names = [field_name]
            if isinstance(field_info.alias, str) and field_info.alias:
                candidate_names.append(field_info.alias)
            for candidate in candidate_names:
                if (
                    _normalize_field_name(candidate) in _VERDICT_BOOL_FIELD_NAMES
                    and _is_bare_bool_schema(ann)
                ):
                    return f"schema_verdict_field:{candidate}"

            nested = _inspect_schema(ann, visited, is_top_level=False)
            if nested is not None:
                return nested
        return None

    # TypedDict (both typing.TypedDict and typing_extensions.TypedDict)
    if _is_typeddict(tp):
        obj_id = id(tp)
        if obj_id in visited:
            return None
        visited.add(obj_id)
        hints = _safe_get_type_hints(tp)
        return _inspect_structured_fields(
            ((name, ann, None) for name, ann in hints.items()),
            visited,
            has_any_annotations=bool(hints),
        )

    # @dataclass
    if dataclasses.is_dataclass(tp) and isinstance(tp, type):
        obj_id = id(tp)
        if obj_id in visited:
            return None
        visited.add(obj_id)
        hints = _safe_get_type_hints(tp)
        dc_fields = dataclasses.fields(tp)
        return _inspect_structured_fields(
            ((f.name, hints.get(f.name, f.type), f.metadata) for f in dc_fields),
            visited,
            has_any_annotations=True,
        )

    # NamedTuple (typing.NamedTuple or collections.namedtuple)
    if _is_namedtuple_type(tp):
        obj_id = id(tp)
        if obj_id in visited:
            return None
        visited.add(obj_id)
        hints = _safe_get_type_hints(tp)
        return _inspect_structured_fields(
            ((name, hints.get(name), None) for name in tp._fields),
            visited,
            has_any_annotations=bool(hints),
        )

    origin = get_origin(tp)
    if origin is None:
        return None

    args = get_args(tp)

    # Annotated[T, meta1, meta2, ...] / Required[T] / NotRequired[T]
    if origin in _WRAPPER_ORIGINS:
        if origin is Annotated:
            for meta in args[1:]:
                if isinstance(meta, FieldInfo):
                    found = _inspect_field_info_metadata(meta, visited)
                    if found is not None:
                        return found
                elif isinstance(meta, str):
                    found = _inspect_metadata_text(meta, kind="description")
                    if found is not None:
                        return found
                elif isinstance(meta, Mapping):
                    found = _inspect_json_schema_extra(meta, visited)
                    if found is not None:
                        return found
        return _inspect_schema(args[0], visited, is_top_level=is_top_level) if args else None

    # Literal[...]
    if origin is Literal:
        if any(_is_verdict_literal_value(arg) for arg in args):
            return "schema_verdict_literal"
        return None

    # Union / Optional (including PEP 604 `bool | str`)
    if origin in (Union, types.UnionType):
        non_none_args = [arg for arg in args if arg is not type(None)]
        # A mixed union containing bool (e.g. `bool | str`) is a verdict bypass even inside a model.
        if (is_top_level or len(non_none_args) > 1) and any(
            _is_bare_bool_schema(arg) for arg in non_none_args
        ):
            return "schema_bare_bool"
        for arg in non_none_args:
            nested = _inspect_schema(arg, visited, is_top_level=is_top_level)
            if nested is not None:
                return nested
        return None

    # dict[K, V] / Mapping[K, V]
    if _is_mapping_origin(origin):
        if len(args) == 2 and _is_bare_bool_schema(args[1]):
            return "schema_bare_bool"
        for arg in args:
            nested = _inspect_schema(arg, visited, is_top_level=False)
            if nested is not None:
                return nested
        return None

    # Generic containers (list, tuple, set, Sequence, etc.)
    for arg in args:
        if arg is Ellipsis:
            continue
        nested = _inspect_schema(arg, visited, is_top_level=False)
        if nested is not None:
            return nested
    return None


def _detect_oracle_violation(prompt: str, *, schema: Any = None) -> tuple[str, str] | None:
    """Evaluate prompt and schema once and return ``(matched_rule, suggestion)`` or ``None``."""
    prompt_rule = _match_prompt_verdict(prompt)
    if prompt_rule is not None:
        return (prompt_rule, _PROMPT_SUGGESTION)

    if schema is not None:
        schema_rule = _inspect_schema(schema, visited=set(), is_top_level=True)
        if schema_rule is not None:
            return (schema_rule, _SCHEMA_SUGGESTION)

    return None


def _emit_violation(
    *,
    entrypoint: str,
    matched_rule: str,
    prompt_excerpt: str,
    suggestion: str,
    mode: OracleGuardMode,
    on_violation: Callable[[OracleGuardEvent], Any] | None = None,
) -> OracleGuardEvent:
    event = OracleGuardEvent(
        entrypoint=entrypoint,
        matched_rule=matched_rule,
        prompt_excerpt=prompt_excerpt,
        suggestion=suggestion,
        mode="warn" if mode == "warn" else "strict",
    )
    if on_violation is not None:
        on_violation(event)

    if mode == "warn":
        parts = [f"Zero-Trust Oracle Guard warning on `{entrypoint}` (rule={matched_rule})."]
        if prompt_excerpt:
            parts.append(f"Prompt excerpt: {prompt_excerpt!r}.")
        parts.append(f"Suggestion: {suggestion}")
        warnings.warn(" ".join(parts), UserWarning, stacklevel=3)
        return event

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
    on_violation: Callable[[OracleGuardEvent], Any] | None = None,
) -> OracleGuardEvent | None:
    """Validate that an AI prompt and optional extraction schema do not act as a test oracle.

    Evaluates prompt and schema in a single pass and emits at most one violation/warning.

    Args:
        prompt: Natural-language goal or extraction instruction sent to the AI layer.
        entrypoint: Calling API name (e.g. `"ai.achieve"`, `"ai.read"`, `"ai_api.explore"`).
        schema: Optional target extraction schema (Pydantic `BaseModel`, `TypedDict`,
            `@dataclass`, `NamedTuple`, primitive/generic type, or raw JSON Schema dict).
        mode: Guard enforcement mode (`"strict"` raises `AIOracleForbiddenError`,
            `"warn"` emits a single `UserWarning` and returns the `OracleGuardEvent`,
            `"off"` disables validation).
        on_violation: Optional callback invoked once with the `OracleGuardEvent` when a
            violation is detected (in both `"strict"` and `"warn"` modes).

    Returns:
        The emitted `OracleGuardEvent` in `"warn"` mode when a violation is detected,
        otherwise `None`.
    """
    if mode == "off":
        return None

    safe_prompt = prompt if isinstance(prompt, str) else ""
    violation = _detect_oracle_violation(safe_prompt, schema=schema)
    if violation is None:
        return None

    matched_rule, suggestion = violation
    excerpt = _make_prompt_excerpt(safe_prompt)
    return _emit_violation(
        entrypoint=entrypoint,
        matched_rule=matched_rule,
        prompt_excerpt=excerpt,
        suggestion=suggestion,
        mode=mode,
        on_violation=on_violation,
    )
