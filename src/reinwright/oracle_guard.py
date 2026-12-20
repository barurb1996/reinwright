"""Runtime Zero-Trust AI Oracle Guard ("AI Drives & Probes, Human Judges").

Detects attempts to misuse AI actuator/sensor entrypoints (`ai.achieve`, `ai.read`,
`ai_api.explore`) as probabilistic pass/fail test oracles—via unambiguous verdict
prompt phrasing (English & Polish) or unambiguous boolean/verdict extraction schemas.

Lightweight ``mode="strict"`` (default, preserving Zero-Trust protection at ``$0.00``
LLM cost) scopes detection strictly to explicit top-level boolean/verdict schemas and
unambiguous verdict phrasing while allowing normal UI actions, labels, consent
prompts, and domain models with zero false positives.

Foundation module: imports ONLY Python stdlib, `pydantic`, and sibling Foundation
modules.
"""

from __future__ import annotations

import ast
import dataclasses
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
from collections.abc import Set as AbstractSet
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

from pydantic import BaseModel, RootModel
from pydantic.fields import FieldInfo

from reinwright.exceptions import AIOracleForbiddenError
from reinwright.types import OracleGuardEvent

OracleGuardMode = Literal["strict", "warn", "off"]

_MAX_UI_LABEL_LEN = 40

_UI_NOUN = (
    r"(?:button|btn|link|tab|label(?:ed|led)?|option|menu(?:item)?|field|input|"
    r"checkbox|radio|switch|icon|item|heading|header|text|badge|chip|pill|"
    r"tooltip|placeholder|banner|toast|modal|dialog|alert|notice|card|section|"
    r"panel|message|title|page|screen|popup|popover|dropdown|combobox|listbox|"
    r"select|filter|picker|control|przycisk|baner|komunikat|etykiet[aęy])"
)
_UI_ACTION = (
    r"(?:click(?:ing|ed)?|press(?:ing)?|tap(?:ping)?|select(?:ing)?|choose|choosing|"
    r"pick(?:ing)?|hover(?:ing)?|focus(?:ing)?|open(?:ing)?|read(?:ing)?|dismiss(?:ing)?|"
    r"close|closing|locate|locating|find(?:ing)?|uncheck(?:ing)?|toggle|toggling|"
    r"fill(?:ing)?(?:\s+(?:in|out))?|typ(?:e|ing)(?:\s+in(?:to)?)?|enter(?:ing)?(?:\s+in(?:to)?)?|"
    r"navigat(?:e|ing)(?:\s+to)?|go(?:ing)?\s+to|visit(?:ing)?|scroll(?:ing)?(?:\s+to)?|"
    r"follow(?:ing)?|switch(?:ing)?(?:\s+to)?|kliknij|naci[śs]nij|wybierz)"
)
_NON_VERDICT_MOD = (
    r"(?!(?:verif(?:y|ying|ies)|assert(?:ing|s)?|check(?:ing|s)?|confirm(?:ing|s)?|"
    r"validat(?:e|ing|es)|ensur(?:e|ing|es)|determin(?:e|ing|es)|judg(?:e|ing|es)|"
    r"sprawd[źz]|potwierd[źz]|zweryfikuj|oce[ńn])\b)[A-Za-z0-9_-]+"
)
_PREFIX_CONN = rf"(?:\s*[:=]\s*|\s+(?:{_NON_VERDICT_MOD}\s+){{0,4}})"
_SUFFIX_CONN = rf"\s+(?:{_NON_VERDICT_MOD}\s+){{0,2}}{_UI_NOUN}\b"
_DQ_INNER = r'"(?P<inner>(?:\\.|[^"\\])*)"'
_SQ_INNER = r"(?<!\w)'(?P<inner>(?:\\.|(?<=\w)'(?=\w)|[^'\\])*)'(?!\w)"

_UI_PREFIX_QUOTED_RES = (
    re.compile(rf"(?P<prefix>\b(?:{_UI_ACTION}|{_UI_NOUN}){_PREFIX_CONN}){_DQ_INNER}", re.IGNORECASE),
    re.compile(rf"(?P<prefix>\b(?:{_UI_ACTION}|{_UI_NOUN}){_PREFIX_CONN}){_SQ_INNER}", re.IGNORECASE),
)
_UI_SUFFIX_QUOTED_RES = (
    re.compile(rf"{_DQ_INNER}(?P<suffix>{_SUFFIX_CONN})", re.IGNORECASE),
    re.compile(rf"{_SQ_INNER}(?P<suffix>{_SUFFIX_CONN})", re.IGNORECASE),
)
_UNQUOTED_LABEL_WORD = r"(?!(?:that|if|whether|czy|[żz]e)\b)[A-Za-z0-9'_-]+"
_UNQUOTED_UI_LABEL_RE = re.compile(
    rf"(?P<prefix>\b{_UI_ACTION}\s+(?:the|a|an)\s+"
    r"(?:(?:blue|green|red|primary|secondary|top|bottom|left|right|main|next|first|last)\s+){0,2})"
    rf"(?P<inner>(?:{_UNQUOTED_LABEL_WORD}\s+){{1,4}})(?P<suffix>{_UI_NOUN}\b)",
    re.IGNORECASE,
)
_UNQUOTED_SELECT_FROM_UI_RE = re.compile(
    r"(?P<prefix>\b(?:select(?:ing)?|choose|choosing|pick(?:ing)?|click(?:ing)?|tap(?:ping)?|"
    r"press(?:ing)?|filter(?:ing)?\s+by)\s+)"
    r"(?P<inner>(?:(?!(?:that|if|whether|from|in|into|on|and|then|verif(?:y|ying|ies)|assert(?:ing|s)?|judg(?:e|ing|es)|validat(?:e|ing|es))\b)[^\s,.;:!?]+\s+){1,4})"
    rf"(?P<suffix>(?:from|in|into|on)\s+(?:the|a|an)\s+(?:[A-Za-z0-9_-]+\s+){{0,3}}{_UI_NOUN}\b)",
    re.IGNORECASE,
)
_DIRECT_UI_CLICK_RE = re.compile(
    r"(?P<prefix>\b(?:click(?:ing|ed)?|press(?:ing)?|tap(?:ping)?|hover(?:ing)?(?:\s+over)?|"
    r"focus(?:ing)?(?:\s+on)?)\s+)"
    r"(?P<inner>(?!(?:that|if|whether|to|the|a|an|and|then|or)\b)[A-Za-z0-9_-]+"
    r"(?:\s+(?!(?:that|if|whether|and|then|or|to)\b)[A-Za-z0-9_-]+){0,2})"
    r"(?=\s*(?:$|[.,;!?)])|\s+(?:and|then)\b)",
    re.IGNORECASE,
)
_UI_LINK_VERIFY_ACCOUNT_RE = re.compile(
    r"\b(?:click(?:ing|ed)?|press(?:ing)?|tap(?:ping)?|follow(?:ing)?|open(?:ing)?|select(?:ing)?)"
    r"\s+(?:the|a|an)\s+(?:[A-Za-z0-9_-]+\s+){0,2}(?:link|button|btn|option|item|url|cta)"
    r"\s+to\s+verif(?:y|ying)\s+(?:(?:your|my|the|their|user(?:'s)?)\s+)?"
    r"(?:account|email(?:\s+address)?|phone(?:\s+number)?|identity|address|number|code|profile|registration|membership)\b",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_URL_PATH_RE = re.compile(
    r"(?<!\w)/[A-Za-z0-9._~%-]+(?:/[A-Za-z0-9._~%-]*)*(?:\?[^\s)'\"]*)?(?:#[^\s)'\"]*)?"
)

_BOOL_CONTAINERS: frozenset[Any] = frozenset(
    {list, set, frozenset, Sequence, MutableSequence, Collection, Iterable, AbstractSet, MutableSet}
)
_AST_BOOL_CONTAINERS: frozenset[str] = frozenset(
    {"list", "List", "set", "Set", "frozenset", "FrozenSet", "Sequence", "MutableSequence", "Collection", "Iterable"}
)
_WRAPPER_ORIGINS: frozenset[Any] = frozenset({Annotated, Required, NotRequired})
_AST_WRAPPERS: frozenset[str] = frozenset({"Optional", "Required", "NotRequired", "Annotated", "RootModel"})

_PROMPT_VERDICT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("prompt_verdict_keyword:ai_assert", re.compile(r"\bai_assert\b", re.IGNORECASE)),
    ("prompt_verdict_keyword:verify", re.compile(r"\bverif(?:y|ying|ies)\b", re.IGNORECASE)),
    ("prompt_verdict_keyword:assert", re.compile(r"\bassert(?:ing|s)?\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:judge_whether", re.compile(r"\bjudg(?:e|ing|es)\s+(?:whether|if|that)\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:judge_verdict", re.compile(r"\bjudg(?:e|ing|es)\s+(?:pass\s*(?:/|\bor\b)\s*fail|(?:the\s+)?(?:test|result|outcome|verdict))\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:validate_that", re.compile(r"\bvalidat(?:e|ing|es)\s+that\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:validate_if", re.compile(r"\bvalidat(?:e|ing|es)\s+(?:if|whether)\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:confirm_that", re.compile(r"\bconfirm(?:ing|s)?\s+that\b(?!\s+you\b)", re.IGNORECASE)),
    ("prompt_verdict_phrase:confirm_if", re.compile(r"\bconfirm(?:ing|s)?\s+(?:if|whether)\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:ensure_that", re.compile(r"\bensur(?:e|ing|es)\s+that\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:determine_whether", re.compile(r"\bdetermin(?:e|ing|es)\s+(?:whether|if)\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:check_if", re.compile(r"\bcheck(?:ing|s)?\s+if\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:check_whether", re.compile(r"\bcheck(?:ing|s)?\s+whether\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:check_that", re.compile(r"\bcheck(?:ing|s)?\s+that\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:did_succeed", re.compile(r"\bdid\b.{0,40}\bsucceed(?:ed)?\b", re.IGNORECASE | re.DOTALL)),
    ("prompt_verdict_phrase:did_pass", re.compile(r"\bdid\b.{0,40}\b(?:test|check|checkout|login|flow|step|assertion)\b.{0,25}\b(?:pass(?:ed)?|fail(?:ed)?)\b|\bdid\s+(?:it|this|that)\s+(?:pass|fail)\b", re.IGNORECASE | re.DOTALL)),
    ("prompt_verdict_phrase:return_bool", re.compile(r"\b(?:return|respond(?:\s+with)?|answer(?:\s+with)?|output|reply(?:\s+with)?)\s+(?:a\s+)?(?:boolean|bool|true\s*(?:/|\bor\b)\s*false|pass\s*(?:/|\bor\b)\s*fail|yes\s*(?:/|\bor\b)\s*no)\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:pass_fail", re.compile(r"\bpass\s*(?:/|\bor\b)\s*fail\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:is_valid", re.compile(r"\bis\s+(?:(?:it|this|that)\s+)?valid\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:is_correct", re.compile(r"\bis\s+(?:(?:it|this|that)\s+)?correct\b", re.IGNORECASE)),
    ("prompt_verdict_keyword:zweryfikuj", re.compile(r"\b(?:z?weryfikuj|zweryfikowa[ćc])\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:sprawdz_czy", re.compile(r"\bsprawd[źz](?:\s*,\s*|\s+)czy\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:sprawdz_ze", re.compile(r"\bsprawd[źz](?:\s*,\s*|\s+)[żz]e\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:potwierdz_ze", re.compile(r"\bpotwierd[źz](?:\s*,\s*|\s+)(?:[żz]e|czy)\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:ocen_czy", re.compile(r"\boce[ńn](?:\s*,\s*|\s+)czy\b", re.IGNORECASE)),
    ("prompt_verdict_keyword:asercja", re.compile(r"\basercj[aęiey]\b", re.IGNORECASE)),
    ("prompt_verdict_phrase:czy_test_przeszedl", re.compile(r"\bczy\s+test\s+przeszed[łl]\b", re.IGNORECASE)),
)

_EXPLICIT_VERDICT_BOOL_FIELDS: frozenset[str] = frozenset(
    {"test_passed", "test_failed", "test_ok", "assertion_passed", "assertion_ok", "verdict", "check_passed", "checks_passed"}
)
_SINGLE_FIELD_VERDICT_BOOLS: frozenset[str] = _EXPLICIT_VERDICT_BOOL_FIELDS | frozenset(
    {"passed", "is_passed", "is_passing"}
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


def _strip_short(m: re.Match[str], template: str) -> str:
    return template.format(**m.groupdict()) if len(m.group("inner").strip()) <= _MAX_UI_LABEL_LEN else m.group(0)


def _sanitize_prompt(prompt: str) -> str:
    """Strip short UI-label quotes/phrases, consent-safe UI controls, URLs, and paths."""
    cleaned = prompt
    for pat in _UI_PREFIX_QUOTED_RES:
        cleaned = pat.sub(lambda m: _strip_short(m, "{prefix} "), cleaned)
    for pat in _UI_SUFFIX_QUOTED_RES:
        cleaned = pat.sub(lambda m: _strip_short(m, " {suffix}"), cleaned)
    cleaned = _UNQUOTED_UI_LABEL_RE.sub(lambda m: _strip_short(m, "{prefix} {suffix}"), cleaned)
    cleaned = _UNQUOTED_SELECT_FROM_UI_RE.sub(lambda m: _strip_short(m, "{prefix} {suffix}"), cleaned)
    cleaned = _DIRECT_UI_CLICK_RE.sub(lambda m: _strip_short(m, "{prefix}"), cleaned)
    cleaned = _UI_LINK_VERIFY_ACCOUNT_RE.sub(" ", cleaned)
    cleaned = _URL_RE.sub(" ", cleaned)
    return _URL_PATH_RE.sub(" ", cleaned)


def _make_prompt_excerpt(prompt: str, max_len: int = 120) -> str:
    collapsed = " ".join(prompt.split())
    return collapsed if len(collapsed) <= max_len else f"{collapsed[: max_len - 3]}..."


def _match_prompt_verdict(text: str) -> str | None:
    if not text or not text.strip():
        return None
    sanitized = _sanitize_prompt(text)
    return next((rule for rule, pat in _PROMPT_VERDICT_RULES if pat.search(sanitized)), None)


def _normalize_field_name(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def _is_namedtuple_type(tp: Any) -> bool:
    return isinstance(tp, type) and issubclass(tp, tuple) and isinstance(getattr(tp, "_fields", None), tuple)


def _is_typeddict(tp: Any) -> bool:
    return is_typeddict(tp) or (
        isinstance(tp, type)
        and issubclass(tp, dict)
        and isinstance(getattr(tp, "__required_keys__", None), frozenset)
        and isinstance(getattr(tp, "__optional_keys__", None), frozenset)
        and isinstance(getattr(tp, "__total__", None), bool)
    )


def _ast_non_none_union(node: ast.AST) -> list[ast.AST] | None:
    def _is_none(n: ast.AST) -> bool:
        return (isinstance(n, ast.Constant) and n.value is None) or (isinstance(n, ast.Name) and n.id == "None")

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        stack: list[ast.AST] = [node]
        parts: list[ast.AST] = []
        while stack:
            cur = stack.pop()
            if isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.BitOr):
                stack.extend((cur.right, cur.left))
            elif not _is_none(cur):
                parts.append(cur)
        return parts
    if isinstance(node, ast.Subscript):
        base = node.value.id if isinstance(node.value, ast.Name) else (node.value.attr if isinstance(node.value, ast.Attribute) else "")
        if base == "Union":
            elts = list(node.slice.elts) if isinstance(node.slice, ast.Tuple) else [node.slice]
            return [e for e in elts if not _is_none(e)]
    return None


def _ast_subscript(node: ast.Subscript) -> tuple[str, list[ast.AST]]:
    base = node.value.id if isinstance(node.value, ast.Name) else (node.value.attr if isinstance(node.value, ast.Attribute) else "")
    return base, (list(node.slice.elts) if isinstance(node.slice, ast.Tuple) else [node.slice])


def _ast_is_scalar(node: ast.AST, target: str) -> bool:
    if isinstance(node, ast.Name):
        return node.id == target
    union_parts = _ast_non_none_union(node)
    if union_parts is not None:
        return bool(union_parts) and all(_ast_is_scalar(p, target) for p in union_parts)
    if isinstance(node, ast.Subscript):
        base, elts = _ast_subscript(node)
        if base in _AST_WRAPPERS:
            return bool(elts) and _ast_is_scalar(elts[0], target)
        if target == "bool" and base == "Literal":
            return bool(elts) and all(isinstance(e, ast.Constant) and isinstance(e.value, bool) for e in elts)
    return False


def _ast_is_top_bool(node: ast.AST) -> bool:
    if _ast_is_scalar(node, "bool"):
        return True
    union_parts = _ast_non_none_union(node)
    if union_parts is not None:
        return bool(union_parts) and all(_ast_is_top_bool(p) for p in union_parts)
    if isinstance(node, ast.Subscript):
        base, elts = _ast_subscript(node)
        if base in _AST_WRAPPERS:
            return bool(elts) and _ast_is_top_bool(elts[0])
        if base in ("tuple", "Tuple"):
            non_ell = [e for e in elts if not (isinstance(e, ast.Constant) and e.value is Ellipsis)]
            if not non_ell:
                return False
            if all(_ast_is_scalar(e, "bool") for e in non_ell):
                return True
            if len(non_ell) == len(elts) == 2:
                return (_ast_is_scalar(non_ell[0], "str") and _ast_is_scalar(non_ell[1], "bool")) or (
                    _ast_is_scalar(non_ell[0], "bool") and _ast_is_scalar(non_ell[1], "str")
                )
        if base in _AST_BOOL_CONTAINERS:
            return bool(elts) and all(_ast_is_scalar(e, "bool") for e in elts)
    return False


def _eval_ast_str(ann: str, fn: Callable[[ast.AST], bool]) -> bool:
    if not ann.strip():
        return False
    try:
        return fn(ast.parse(ann, mode="eval").body)
    except SyntaxError:
        return False


def _is_scalar(tp: Any, target: type[Any], visited: set[int] | None = None) -> bool:
    if isinstance(tp, ForwardRef):
        tp = tp.__forward_arg__
    if tp is target:
        return True
    if isinstance(tp, str):
        return _eval_ast_str(tp, lambda n: _ast_is_scalar(n, target.__name__))
    if isinstance(tp, type) and issubclass(tp, RootModel) and tp is not RootModel:
        seen = visited if visited is not None else set()
        if id(tp) in seen:
            return False
        seen.add(id(tp))
        rf = tp.model_fields.get("root")
        return rf is not None and _is_scalar(rf.annotation, target, seen)
    origin = get_origin(tp)
    if origin in _WRAPPER_ORIGINS:
        args = get_args(tp)
        return bool(args) and _is_scalar(args[0], target, visited)
    if origin in (Union, types.UnionType):
        non_none = [a for a in get_args(tp) if a is not type(None)]
        return bool(non_none) and all(_is_scalar(a, target, visited) for a in non_none)
    if target is bool and origin is Literal:
        args = get_args(tp)
        return bool(args) and all(isinstance(a, bool) for a in args)
    return False


def _is_top_level_bool_oracle(tp: Any, visited: set[int] | None = None) -> bool:
    if _is_scalar(tp, bool):
        return True
    if isinstance(tp, ForwardRef):
        tp = tp.__forward_arg__
    if isinstance(tp, str):
        return _eval_ast_str(tp, _ast_is_top_bool)
    if isinstance(tp, type) and issubclass(tp, RootModel) and tp is not RootModel:
        seen = visited if visited is not None else set()
        if id(tp) in seen:
            return False
        seen.add(id(tp))
        rf = tp.model_fields.get("root")
        return rf is not None and _is_top_level_bool_oracle(rf.annotation, seen)
    origin = get_origin(tp)
    if origin in _WRAPPER_ORIGINS:
        args = get_args(tp)
        return bool(args) and _is_top_level_bool_oracle(args[0], visited)
    if origin in (Union, types.UnionType):
        non_none = [a for a in get_args(tp) if a is not type(None)]
        return bool(non_none) and all(_is_top_level_bool_oracle(a, visited) for a in non_none)
    if origin is tuple:
        raw = get_args(tp)
        if not raw:
            return False
        non_ell = [a for a in raw if a is not Ellipsis]
        if not non_ell:
            return False
        if all(_is_scalar(a, bool) for a in non_ell):
            return True
        return Ellipsis not in raw and len(raw) == 2 and (
            (_is_scalar(raw[0], str) and _is_scalar(raw[1], bool))
            or (_is_scalar(raw[0], bool) and _is_scalar(raw[1], str))
        )
    if origin in _BOOL_CONTAINERS:
        container_args = [a for a in get_args(tp) if a is not Ellipsis]
        return bool(container_args) and all(_is_scalar(a, bool) for a in container_args)
    return False


def _inspect_meta_text(text: Any, kind: str = "description") -> str | None:
    rule = _match_prompt_verdict(text) if isinstance(text, str) else None
    return f"schema_verdict_{kind}:{rule}" if rule is not None else None


def _inspect_extra(extra: Any, visited: set[int]) -> str | None:
    if not isinstance(extra, Mapping) or id(extra) in visited:
        return None
    visited.add(id(extra))
    for key in ("description", "title"):
        if (found := _inspect_meta_text(extra.get(key), key)) is not None:
            return found
    for val in extra.values():
        if isinstance(val, Mapping) and (found := _inspect_extra(val, visited)) is not None:
            return found
    return None


def _inspect_field_info(fi: FieldInfo, visited: set[int]) -> str | None:
    for text, kind in ((fi.description, "description"), (fi.title, "title")):
        if (found := _inspect_meta_text(text, kind)) is not None:
            return found
    if (found := _inspect_extra(fi.json_schema_extra, visited)) is not None:
        return found
    for meta in getattr(fi, "metadata", ()) or ():
        if isinstance(meta, FieldInfo) and (found := _inspect_field_info(meta, visited)) is not None:
            return found
        if isinstance(meta, str) and (found := _inspect_meta_text(meta, "description")) is not None:
            return found
    return None


def _json_is_scalar(sub: Mapping[str, Any], target: str) -> bool:
    raw_type = sub.get("type")
    if raw_type == target:
        return True
    if isinstance(raw_type, list):
        non_null = [t for t in raw_type if t != "null"]
        return bool(non_null) and all(t == target for t in non_null)
    if target == "boolean":
        if "const" in sub and isinstance(sub["const"], bool):
            return True
        raw_enum = sub.get("enum")
        if isinstance(raw_enum, list) and raw_enum and all(isinstance(v, bool) for v in raw_enum):
            return True
    for combiner in ("anyOf", "oneOf"):
        branches = sub.get(combiner)
        if isinstance(branches, list):
            non_null_b = [b for b in branches if isinstance(b, Mapping) and b.get("type") != "null"]
            if non_null_b and all(_json_is_scalar(b, target) for b in non_null_b):
                return True
    return False


def _json_is_bool_tuple(items: list[Any]) -> bool:
    maps = [i for i in items if isinstance(i, Mapping)]
    if not maps or len(maps) != len(items):
        return False
    if all(_json_is_scalar(m, "boolean") for m in maps):
        return True
    return len(maps) == 2 and (
        (_json_is_scalar(maps[0], "string") and _json_is_scalar(maps[1], "boolean"))
        or (_json_is_scalar(maps[0], "boolean") and _json_is_scalar(maps[1], "string"))
    )


def _inspect_json_schema(schema: Mapping[str, Any], visited: set[int], *, is_top_level: bool = False) -> str | None:
    if id(schema) in visited:
        return None
    visited.add(id(schema))
    for key in ("description", "title"):
        if (found := _inspect_meta_text(schema.get(key), key)) is not None:
            return found
    if is_top_level and _json_is_scalar(schema, "boolean"):
        return "schema_bare_bool"

    raw_props = schema.get("properties")
    if isinstance(raw_props, Mapping):
        verdict_names = _SINGLE_FIELD_VERDICT_BOOLS if len(raw_props) == 1 else _EXPLICIT_VERDICT_BOOL_FIELDS
        for name, prop in raw_props.items():
            if not isinstance(prop, Mapping):
                continue
            if isinstance(name, str) and _normalize_field_name(name) in verdict_names and _json_is_scalar(prop, "boolean"):
                return f"schema_verdict_field:{name}"
            if (found := _inspect_json_schema(prop, visited)) is not None:
                return found

    for list_key in ("prefixItems", "items"):
        val = schema.get(list_key)
        if isinstance(val, list):
            if is_top_level and _json_is_bool_tuple(val):
                return "schema_bare_bool"
            for item in val:
                if isinstance(item, Mapping) and (found := _inspect_json_schema(item, visited)) is not None:
                    return found
        elif list_key == "items" and isinstance(val, Mapping):
            if is_top_level and _json_is_scalar(val, "boolean"):
                return "schema_bare_bool"
            if (found := _inspect_json_schema(val, visited)) is not None:
                return found

    add_props = schema.get("additionalProperties")
    if isinstance(add_props, Mapping) and (found := _inspect_json_schema(add_props, visited)) is not None:
        return found

    for combiner in ("anyOf", "oneOf", "allOf"):
        branches = schema.get(combiner)
        if isinstance(branches, list):
            non_null = [b for b in branches if isinstance(b, Mapping) and b.get("type") != "null"]
            for branch in non_null:
                if (found := _inspect_json_schema(branch, visited, is_top_level=is_top_level and len(non_null) == 1)) is not None:
                    return found

    for defs_key in ("$defs", "definitions"):
        defs = schema.get(defs_key)
        if isinstance(defs, Mapping):
            for sub in defs.values():
                if isinstance(sub, Mapping) and (found := _inspect_json_schema(sub, visited)) is not None:
                    return found
    return None


def _safe_type_hints(cls: type[Any]) -> dict[str, Any]:
    try:
        return get_type_hints(cls, include_extras=True)
    except Exception:
        raw = getattr(cls, "__annotations__", None)
        return dict(raw) if isinstance(raw, Mapping) else {}


def _inspect_fields(
    fields: Sequence[tuple[str, Any, Mapping[str, Any] | None]], visited: set[int], *, has_annotations: bool = True
) -> str | None:
    verdict_names = _SINGLE_FIELD_VERDICT_BOOLS if len(fields) == 1 else _EXPLICIT_VERDICT_BOOL_FIELDS
    for name, ann, meta in fields:
        if isinstance(meta, Mapping):
            for key in ("description", "title"):
                if (found := _inspect_meta_text(meta.get(key), key)) is not None:
                    return found
        if _normalize_field_name(name) in verdict_names and (not has_annotations or _is_scalar(ann, bool)):
            return f"schema_verdict_field:{name}"
        if (nested := _inspect_schema(ann, visited)) is not None:
            return nested
    return None


def _inspect_schema(tp: Any, visited: set[int], *, is_top_level: bool = False) -> str | None:
    if tp is None or tp is type(None):
        return None
    if isinstance(tp, Mapping):
        return _inspect_json_schema(tp, visited, is_top_level=is_top_level)
    if is_top_level and _is_top_level_bool_oracle(tp):
        return "schema_bare_bool"
    if isinstance(tp, ForwardRef):
        tp = tp.__forward_arg__
    if isinstance(tp, str):
        return None

    if isinstance(tp, type) and issubclass(tp, BaseModel):
        if id(tp) in visited:
            return None
        visited.add(id(tp))
        cfg = getattr(tp, "model_config", None)
        if isinstance(cfg, Mapping):
            if (found := _inspect_meta_text(cfg.get("title"), "title")) is not None:
                return found
            if (found := _inspect_extra(cfg.get("json_schema_extra"), visited)) is not None:
                return found
        if (found := _inspect_meta_text(tp.__dict__.get("__doc__"), "description")) is not None:
            return found
        if issubclass(tp, RootModel) and tp is not RootModel:
            rf = tp.model_fields.get("root")
            if rf is None:
                return None
            return _inspect_field_info(rf, visited) or _inspect_schema(rf.annotation, visited, is_top_level=is_top_level)

        verdict_names = _SINGLE_FIELD_VERDICT_BOOLS if len(tp.model_fields) == 1 else _EXPLICIT_VERDICT_BOOL_FIELDS
        for fname, fi in tp.model_fields.items():
            if (found := _inspect_field_info(fi, visited)) is not None:
                return found
            names = [fname, fi.alias] if isinstance(fi.alias, str) and fi.alias else [fname]
            for cand in names:
                if _normalize_field_name(cand) in verdict_names and _is_scalar(fi.annotation, bool):
                    return f"schema_verdict_field:{cand}"
            if (nested := _inspect_schema(fi.annotation, visited)) is not None:
                return nested
        return None

    if _is_typeddict(tp) or (dataclasses.is_dataclass(tp) and isinstance(tp, type)) or _is_namedtuple_type(tp):
        if id(tp) in visited:
            return None
        visited.add(id(tp))
        hints = _safe_type_hints(tp)
        if dataclasses.is_dataclass(tp):
            dc_fields = [(f.name, hints.get(f.name, f.type), f.metadata) for f in dataclasses.fields(tp)]
            return _inspect_fields(dc_fields, visited, has_annotations=True)
        if _is_namedtuple_type(tp):
            return _inspect_fields([(n, hints.get(n), None) for n in tp._fields], visited, has_annotations=bool(hints))
        return _inspect_fields([(n, ann, None) for n, ann in hints.items()], visited, has_annotations=bool(hints))

    origin = get_origin(tp)
    if origin is None:
        return None
    args = get_args(tp)
    if origin in _WRAPPER_ORIGINS:
        if origin is Annotated:
            for meta in args[1:]:
                if isinstance(meta, FieldInfo) and (found := _inspect_field_info(meta, visited)) is not None:
                    return found
                if isinstance(meta, str) and (found := _inspect_meta_text(meta, "description")) is not None:
                    return found
                if isinstance(meta, Mapping) and (found := _inspect_extra(meta, visited)) is not None:
                    return found
        return _inspect_schema(args[0], visited, is_top_level=is_top_level) if args else None
    if origin in (Union, types.UnionType):
        non_none = [a for a in args if a is not type(None)]
        for arg in non_none:
            if (nested := _inspect_schema(arg, visited, is_top_level=is_top_level and len(non_none) == 1)) is not None:
                return nested
        return None
    for arg in args:
        if arg is not Ellipsis and (nested := _inspect_schema(arg, visited)) is not None:
            return nested
    return None


def validate_no_ai_oracle(
    prompt: str,
    *,
    entrypoint: str = "ai",
    schema: Any = None,
    mode: OracleGuardMode = "strict",
    on_violation: Callable[[OracleGuardEvent], Any] | None = None,
) -> OracleGuardEvent | None:
    """Validate that an AI prompt and optional extraction schema do not act as a test oracle."""
    if mode == "off":
        return None
    safe_prompt = prompt if isinstance(prompt, str) else ""
    rule = _match_prompt_verdict(safe_prompt)
    suggestion = _PROMPT_SUGGESTION
    if rule is None and schema is not None:
        rule = _inspect_schema(schema, visited=set(), is_top_level=True)
        suggestion = _SCHEMA_SUGGESTION
    if rule is None:
        return None

    excerpt = _make_prompt_excerpt(safe_prompt)
    event = OracleGuardEvent(
        entrypoint=entrypoint,
        matched_rule=rule,
        prompt_excerpt=excerpt,
        suggestion=suggestion,
        mode="warn" if mode == "warn" else "strict",
    )
    if on_violation is not None:
        on_violation(event)
    if mode == "warn":
        msg = f"Zero-Trust Oracle Guard warning on `{entrypoint}` (rule={rule})."
        if excerpt:
            msg += f" Prompt excerpt: {excerpt!r}."
        warnings.warn(f"{msg} Suggestion: {suggestion}", UserWarning, stacklevel=3)
        return event
    raise AIOracleForbiddenError(
        entrypoint=entrypoint, matched_rule=rule, prompt_excerpt=excerpt, suggestion=suggestion
    )
