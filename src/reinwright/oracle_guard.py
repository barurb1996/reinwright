"""Runtime Zero-Trust AI Oracle Guard ("AI Drives & Probes, Human Judges").

Detects and blocks attempts to misuse AI actuator/sensor entrypoints (`ai.achieve`,
`ai.read`, `ai_api.explore`) as probabilistic pass/fail test oracles—via unambiguous
verdict prompt phrasing (English & Polish) or unambiguous boolean/verdict extraction
schemas.

Design decision — default ``mode="strict"`` with narrow, zero-false-positive rules:
    We keep the default enforcement mode as ``"strict"`` (preserving Zero-Trust
    protection out of the box at ``$0.00`` LLM cost and maintaining compatibility
    with ``AgentConfig``, ``AIAPIExplorer``, and pytest plugin defaults) while
    scoping detection strictly to unambiguous AI-oracle patterns:

    * **Unambiguous boolean/verdict schemas**: top-level ``bool``, ``Optional[bool]``,
      ``Annotated[bool, ...]``, ``Literal[True, False]``, ``RootModel[bool]`` (and
      subclasses), homogeneous boolean containers (``list[bool]``, ``set[bool]``,
      ``Sequence[bool]``, ``tuple[bool, ...]``), reason+boolean verdict pairs
      (``tuple[str, bool]``, ``tuple[bool, str]``), single-field verdict-only
      wrappers (e.g. ``class Verdict(BaseModel): passed: bool``), explicit
      test/assertion verdict fields (e.g. ``test_passed: bool``, ``verdict: bool``,
      ``assertion_passed: bool``), and schema descriptions/titles/docstrings that
      smuggle verdict prompts.
    * **Explicitly allowed domain schemas** (zero false positives): domain ``Enum``s
      (e.g. ``LoanStatus(APPROVED/REJECTED)``), string/multi-valued ``Literal``s
      (e.g. ``Literal["loading", "ready", "error"]``, ``Literal["yes", "no", "maybe"]``),
      structured models carrying domain ``bool`` attributes (e.g. ``is_verified``,
      ``valid``, ``confirmed``, ``failed``, ``is_active``, ``in_stock``), boolean
      mappings (``dict[str, bool]``, ``Mapping[str, bool]``), and mixed unions
      (``str | int | bool``).
    * **Explicitly allowed UI prompts** (zero false positives): normal UI action,
      navigation, and extraction prompts referencing quoted or unquoted UI labels,
      URLs/paths, or domain nouns like ``Judge`` (e.g. ``"Click the blue 'Verify'
      button"``, ``"Read the 'Verify your email' banner"``, ``"Open the Judge
      profile page"``).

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

from pydantic import BaseModel, RootModel
from pydantic.fields import FieldInfo

from reinwright.exceptions import AIOracleForbiddenError
from reinwright.types import OracleGuardEvent

OracleGuardMode = Literal["strict", "warn", "off"]

_MAX_UI_LABEL_QUOTE_LEN = 40

_UI_ELEMENT_NOUN = (
    r"(?:button|btn|link|tab|label(?:ed|led)?|option|"
    r"menu(?:item)?|field|input|checkbox|radio|switch|icon|item|"
    r"heading|header|text|badge|chip|pill|tooltip|placeholder|"
    r"banner|toast|modal|dialog|alert|notice|card|section|panel|"
    r"message|title|page|screen|popup|popover|"
    r"przycisk|baner|komunikat|etykiet[aęy])"
)

_UI_PREFIX_WORD = (
    r"(?:click(?:ing|ed)?|press(?:ing)?|tap(?:ping)?|select(?:ing)?|"
    r"choose|choosing|hover(?:ing)?|focus(?:ing)?|uncheck(?:ing)?|"
    r"toggle|toggling|dismiss(?:ing)?|"
    r"kliknij|naci[śs]nij|wybierz|"
    r"button|btn|link|tab|label(?:ed|led)?|option|"
    r"menu(?:item)?|field|input|checkbox|radio|switch|icon|item|"
    r"heading|header|text|badge|chip|pill|tooltip|placeholder|"
    r"banner|toast|modal|dialog|alert|notice|card|section|panel|"
    r"message|title|page|screen|popup|popover|"
    r"przycisk|baner|komunikat|etykiet[aęy])"
)

_NON_VERDICT_MODIFIER_WORD = (
    r"(?!(?:verif(?:y|ying|ies)|assert(?:ing|s)?|check(?:ing|s)?|"
    r"confirm(?:ing|s)?|validat(?:e|ing|es)|ensur(?:e|ing|es)|"
    r"determin(?:e|ing|es)|judg(?:e|ing|es)|sprawd[źz]|potwierd[źz]|"
    r"zweryfikuj|oce[ńn])\b)[A-Za-z0-9_-]+"
)

_UI_PREFIX_CONNECTOR = rf"(?:\s*[:=]\s*|\s+(?:{_NON_VERDICT_MODIFIER_WORD}\s+){{0,4}})"
_UI_SUFFIX_CONNECTOR = rf"\s+(?:{_NON_VERDICT_MODIFIER_WORD}\s+){{0,2}}{_UI_ELEMENT_NOUN}\b"

_UI_PREFIX_DOUBLE_QUOTED_RE = re.compile(
    rf'(?P<prefix>\b{_UI_PREFIX_WORD}{_UI_PREFIX_CONNECTOR})"(?P<inner>(?:\\.|[^"\\])*)"',
    re.IGNORECASE,
)
_UI_PREFIX_SINGLE_QUOTED_RE = re.compile(
    rf"(?P<prefix>\b{_UI_PREFIX_WORD}{_UI_PREFIX_CONNECTOR})"
    r"(?<!\w)'(?P<inner>(?:\\.|(?<=\w)'(?=\w)|[^'\\])*)'(?!\w)",
    re.IGNORECASE,
)
_UI_SUFFIX_DOUBLE_QUOTED_RE = re.compile(
    rf'"(?P<inner>(?:\\.|[^"\\])*)"(?P<suffix>{_UI_SUFFIX_CONNECTOR})',
    re.IGNORECASE,
)
_UI_SUFFIX_SINGLE_QUOTED_RE = re.compile(
    r"(?<!\w)'(?P<inner>(?:\\.|(?<=\w)'(?=\w)|[^'\\])*)'(?!\w)"
    rf"(?P<suffix>{_UI_SUFFIX_CONNECTOR})",
    re.IGNORECASE,
)

_UNQUOTED_UI_ACTION = (
    r"(?:click(?:ing|ed)?|press(?:ing)?|tap(?:ping)?|select(?:ing)?|"
    r"choose|choosing|hover(?:ing)?|focus(?:ing)?|open(?:ing)?|"
    r"read(?:ing)?|dismiss(?:ing)?|close|closing|locate|locating|find(?:ing)?)"
)
_UNQUOTED_LABEL_WORD = (
    r"(?!(?:that|if|whether|czy|[żz]e)\b)[A-Za-z0-9'_-]+"
)
_UNQUOTED_UI_LABEL_RE = re.compile(
    rf"(?P<prefix>\b{_UNQUOTED_UI_ACTION}\s+(?:the|a|an)\s+"
    r"(?:(?:blue|green|red|primary|secondary|top|bottom|left|right|main|next|first|last)\s+){0,2})"
    rf"(?P<inner>(?:{_UNQUOTED_LABEL_WORD}\s+){{1,4}})"
    rf"(?P<suffix>{_UI_ELEMENT_NOUN}\b)",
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
    (
        "prompt_verdict_phrase:judge_whether",
        re.compile(r"\bjudg(?:e|ing|es)\s+(?:whether|if|that)\b", re.IGNORECASE),
    ),
    (
        "prompt_verdict_phrase:judge_verdict",
        re.compile(
            r"\bjudg(?:e|ing|es)\s+(?:pass\s*(?:/|\bor\b)\s*fail|(?:the\s+)?(?:test|result|outcome|verdict))\b",
            re.IGNORECASE,
        ),
    ),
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
        "prompt_verdict_phrase:did_pass",
        re.compile(
            r"\bdid\b.{0,40}\b(?:test|check|checkout|login|flow|step|assertion)\b.{0,25}"
            r"\b(?:pass(?:ed)?|fail(?:ed)?)\b|\bdid\s+(?:it|this|that)\s+(?:pass|fail)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "prompt_verdict_phrase:return_bool",
        re.compile(
            r"\b(?:return|respond(?:\s+with)?|answer(?:\s+with)?|output|reply(?:\s+with)?)"
            r"\s+(?:a\s+)?(?:boolean|bool|true\s*(?:/|\bor\b)\s*false|"
            r"pass\s*(?:/|\bor\b)\s*fail|yes\s*(?:/|\bor\b)\s*no)\b",
            re.IGNORECASE,
        ),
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

# Explicit test/assertion/verdict bool field names blocked in any structured schema.
_EXPLICIT_VERDICT_BOOL_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "test_passed",
        "test_failed",
        "test_ok",
        "assertion_passed",
        "assertion_ok",
        "verdict",
        "check_passed",
        "checks_passed",
    }
)

# Additional verdict names blocked ONLY when a schema is a single-field bool wrapper
# (e.g. `class CheckResult(BaseModel): passed: bool`), avoiding false positives on
# multi-field domain models (e.g. `ExamScore(student_name, score, passed)`).
_SINGLE_FIELD_VERDICT_BOOL_NAMES: frozenset[str] = _EXPLICIT_VERDICT_BOOL_FIELD_NAMES | frozenset(
    {
        "passed",
        "is_passed",
        "is_passing",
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


def _strip_short_prefix_ui_quote(match: re.Match[str]) -> str:
    """Strip a quoted UI label after a UI verb/noun when short enough to be a control label."""
    inner = match.group("inner")
    if len(inner) <= _MAX_UI_LABEL_QUOTE_LEN:
        return f"{match.group('prefix')} "
    return match.group(0)


def _strip_short_suffix_ui_quote(match: re.Match[str]) -> str:
    """Strip a quoted UI label before a UI element noun when short enough to be a control label."""
    inner = match.group("inner")
    if len(inner) <= _MAX_UI_LABEL_QUOTE_LEN:
        return f" {match.group('suffix')}"
    return match.group(0)


def _strip_unquoted_ui_label(match: re.Match[str]) -> str:
    """Strip a short unquoted UI label framed by a UI action verb and a UI element noun."""
    inner = match.group("inner").strip()
    if len(inner) <= _MAX_UI_LABEL_QUOTE_LEN:
        return f"{match.group('prefix')} {match.group('suffix')}"
    return match.group(0)


def _sanitize_prompt(prompt: str) -> str:
    """Strip short UI-label quotes/phrases, full URLs, and URL paths before verdict matching."""
    cleaned = _UI_PREFIX_DOUBLE_QUOTED_RE.sub(_strip_short_prefix_ui_quote, prompt)
    cleaned = _UI_PREFIX_SINGLE_QUOTED_RE.sub(_strip_short_prefix_ui_quote, cleaned)
    cleaned = _UI_SUFFIX_DOUBLE_QUOTED_RE.sub(_strip_short_suffix_ui_quote, cleaned)
    cleaned = _UI_SUFFIX_SINGLE_QUOTED_RE.sub(_strip_short_suffix_ui_quote, cleaned)
    cleaned = _UNQUOTED_UI_LABEL_RE.sub(_strip_unquoted_ui_label, cleaned)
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


def _ast_flatten_bitor(node: ast.AST) -> list[ast.AST]:
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _ast_flatten_bitor(node.left) + _ast_flatten_bitor(node.right)
    return [node]


def _ast_is_none(node: ast.AST) -> bool:
    return (isinstance(node, ast.Constant) and node.value is None) or (
        isinstance(node, ast.Name) and node.id == "None"
    )


def _ast_subscript_parts(node: ast.Subscript) -> tuple[str, list[ast.AST]]:
    base = (
        node.value.id
        if isinstance(node.value, ast.Name)
        else (node.value.attr if isinstance(node.value, ast.Attribute) else "")
    )
    elts: list[ast.AST] = (
        list(node.slice.elts) if isinstance(node.slice, ast.Tuple) else [node.slice]
    )
    return base, elts


def _ast_node_is_scalar_bool(node: ast.AST) -> bool:
    """Return True if an AST annotation node represents bare/nullable `bool` or `Literal[bool]`."""
    if isinstance(node, ast.Name):
        return node.id == "bool"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        non_none = [p for p in _ast_flatten_bitor(node) if not _ast_is_none(p)]
        return bool(non_none) and all(_ast_node_is_scalar_bool(p) for p in non_none)
    if isinstance(node, ast.Subscript):
        base, elts = _ast_subscript_parts(node)
        if base in ("Optional", "Required", "NotRequired", "Annotated", "RootModel"):
            return bool(elts) and _ast_node_is_scalar_bool(elts[0])
        if base == "Union":
            non_none = [e for e in elts if not _ast_is_none(e)]
            return bool(non_none) and all(_ast_node_is_scalar_bool(e) for e in non_none)
        if base == "Literal":
            return bool(elts) and all(
                isinstance(e, ast.Constant) and isinstance(e.value, bool) for e in elts
            )
    return False


def _ast_node_is_scalar_str(node: ast.AST) -> bool:
    """Return True if an AST annotation node represents bare/nullable `str`."""
    if isinstance(node, ast.Name):
        return node.id == "str"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        non_none = [p for p in _ast_flatten_bitor(node) if not _ast_is_none(p)]
        return bool(non_none) and all(_ast_node_is_scalar_str(p) for p in non_none)
    if isinstance(node, ast.Subscript):
        base, elts = _ast_subscript_parts(node)
        if base in ("Optional", "Required", "NotRequired", "Annotated", "RootModel"):
            return bool(elts) and _ast_node_is_scalar_str(elts[0])
        if base == "Union":
            non_none = [e for e in elts if not _ast_is_none(e)]
            return bool(non_none) and all(_ast_node_is_scalar_str(e) for e in non_none)
    return False


def _ast_node_is_top_level_bool_oracle(node: ast.AST) -> bool:
    """Return True if an AST annotation node represents an unambiguous top-level bool oracle."""
    if _ast_node_is_scalar_bool(node):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        non_none = [p for p in _ast_flatten_bitor(node) if not _ast_is_none(p)]
        return bool(non_none) and all(_ast_node_is_top_level_bool_oracle(p) for p in non_none)
    if isinstance(node, ast.Subscript):
        base, elts = _ast_subscript_parts(node)
        if base in ("Optional", "Required", "NotRequired", "Annotated", "RootModel"):
            return bool(elts) and _ast_node_is_top_level_bool_oracle(elts[0])
        if base == "Union":
            non_none = [e for e in elts if not _ast_is_none(e)]
            return bool(non_none) and all(_ast_node_is_top_level_bool_oracle(e) for e in non_none)
        if base in ("tuple", "Tuple"):
            has_ellipsis = any(isinstance(e, ast.Constant) and e.value is Ellipsis for e in elts)
            non_ellipsis = [
                e for e in elts if not (isinstance(e, ast.Constant) and e.value is Ellipsis)
            ]
            if not non_ellipsis:
                return False
            if has_ellipsis:
                return all(_ast_node_is_scalar_bool(e) for e in non_ellipsis)
            if all(_ast_node_is_scalar_bool(e) for e in non_ellipsis):
                return True
            return len(non_ellipsis) == 2 and (
                (
                    _ast_node_is_scalar_str(non_ellipsis[0])
                    and _ast_node_is_scalar_bool(non_ellipsis[1])
                )
                or (
                    _ast_node_is_scalar_bool(non_ellipsis[0])
                    and _ast_node_is_scalar_str(non_ellipsis[1])
                )
            )
        if base in (
            "list",
            "List",
            "set",
            "Set",
            "frozenset",
            "FrozenSet",
            "Sequence",
            "MutableSequence",
            "Collection",
            "Iterable",
        ):
            return bool(elts) and all(_ast_node_is_scalar_bool(e) for e in elts)
    return False


def _ast_is_scalar_bool(ann: str) -> bool:
    if not ann.strip():
        return False
    try:
        return _ast_node_is_scalar_bool(ast.parse(ann, mode="eval").body)
    except SyntaxError:
        return False


def _ast_is_scalar_str(ann: str) -> bool:
    if not ann.strip():
        return False
    try:
        return _ast_node_is_scalar_str(ast.parse(ann, mode="eval").body)
    except SyntaxError:
        return False


def _ast_is_top_level_bool_oracle(ann: str) -> bool:
    if not ann.strip():
        return False
    try:
        return _ast_node_is_top_level_bool_oracle(ast.parse(ann, mode="eval").body)
    except SyntaxError:
        return False


def _is_scalar_bool(tp: Any, visited: set[int] | None = None) -> bool:
    """Return True if *tp* is bare/nullable `bool`, `Literal[True/False]`, or `RootModel[bool]`."""
    if isinstance(tp, ForwardRef):
        tp = tp.__forward_arg__
    if tp is bool:
        return True
    if isinstance(tp, str):
        return _ast_is_scalar_bool(tp)
    if isinstance(tp, type) and issubclass(tp, RootModel) and tp is not RootModel:
        seen = visited if visited is not None else set()
        obj_id = id(tp)
        if obj_id in seen:
            return False
        seen.add(obj_id)
        root_field = tp.model_fields.get("root")
        return root_field is not None and _is_scalar_bool(root_field.annotation, seen)
    origin = get_origin(tp)
    if origin in _WRAPPER_ORIGINS:
        args = get_args(tp)
        return bool(args) and _is_scalar_bool(args[0], visited)
    if origin in (Union, types.UnionType):
        non_none_args = [arg for arg in get_args(tp) if arg is not type(None)]
        return bool(non_none_args) and all(_is_scalar_bool(arg, visited) for arg in non_none_args)
    if origin is Literal:
        args = get_args(tp)
        return bool(args) and all(isinstance(arg, bool) for arg in args)
    return False


def _is_scalar_str(tp: Any, visited: set[int] | None = None) -> bool:
    """Return True if *tp* is `str`, nullable `str`, wrapped `str`, or `RootModel[str]`."""
    if isinstance(tp, ForwardRef):
        tp = tp.__forward_arg__
    if tp is str:
        return True
    if isinstance(tp, str):
        return _ast_is_scalar_str(tp)
    if isinstance(tp, type) and issubclass(tp, RootModel) and tp is not RootModel:
        seen = visited if visited is not None else set()
        obj_id = id(tp)
        if obj_id in seen:
            return False
        seen.add(obj_id)
        root_field = tp.model_fields.get("root")
        return root_field is not None and _is_scalar_str(root_field.annotation, seen)
    origin = get_origin(tp)
    if origin in _WRAPPER_ORIGINS:
        args = get_args(tp)
        return bool(args) and _is_scalar_str(args[0], visited)
    if origin in (Union, types.UnionType):
        non_none_args = [arg for arg in get_args(tp) if arg is not type(None)]
        return bool(non_none_args) and all(_is_scalar_str(arg, visited) for arg in non_none_args)
    return False


def _is_top_level_bool_oracle(tp: Any, visited: set[int] | None = None) -> bool:
    """Return True if *tp* is an unambiguous top-level boolean return oracle."""
    if _is_scalar_bool(tp):
        return True
    if isinstance(tp, ForwardRef):
        tp = tp.__forward_arg__
    if isinstance(tp, str):
        return _ast_is_top_level_bool_oracle(tp)
    if isinstance(tp, type) and issubclass(tp, RootModel) and tp is not RootModel:
        seen = visited if visited is not None else set()
        obj_id = id(tp)
        if obj_id in seen:
            return False
        seen.add(obj_id)
        root_field = tp.model_fields.get("root")
        return root_field is not None and _is_top_level_bool_oracle(root_field.annotation, seen)
    origin = get_origin(tp)
    if origin in _WRAPPER_ORIGINS:
        args = get_args(tp)
        return bool(args) and _is_top_level_bool_oracle(args[0], visited)
    if origin in (Union, types.UnionType):
        non_none_args = [arg for arg in get_args(tp) if arg is not type(None)]
        return bool(non_none_args) and all(
            _is_top_level_bool_oracle(arg, visited) for arg in non_none_args
        )
    if origin is tuple:
        raw_args = get_args(tp)
        if not raw_args:
            return False
        if Ellipsis in raw_args:
            non_ellipsis = [arg for arg in raw_args if arg is not Ellipsis]
            return bool(non_ellipsis) and all(_is_scalar_bool(arg) for arg in non_ellipsis)
        if all(_is_scalar_bool(arg) for arg in raw_args):
            return True
        return len(raw_args) == 2 and (
            (_is_scalar_str(raw_args[0]) and _is_scalar_bool(raw_args[1]))
            or (_is_scalar_bool(raw_args[0]) and _is_scalar_str(raw_args[1]))
        )
    if origin in _BOOL_CONTAINER_ORIGINS:
        container_args = [arg for arg in get_args(tp) if arg is not Ellipsis]
        return bool(container_args) and all(_is_scalar_bool(arg) for arg in container_args)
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


def _inspect_pydantic_model_metadata(tp: type[BaseModel], visited: set[int]) -> str | None:
    model_cfg = getattr(tp, "model_config", None)
    if isinstance(model_cfg, Mapping):
        found = _inspect_metadata_text(model_cfg.get("title"), kind="title")
        if found is not None:
            return found
        found = _inspect_json_schema_extra(model_cfg.get("json_schema_extra"), visited)
        if found is not None:
            return found
    own_doc = tp.__dict__.get("__doc__")
    return _inspect_metadata_text(own_doc, kind="description")


def _json_schema_is_scalar_bool(sub: Mapping[str, Any]) -> bool:
    """Return True if a JSON Schema sub-object represents only a boolean (or nullable boolean)."""
    raw_type = sub.get("type")
    if raw_type == "boolean":
        return True
    if isinstance(raw_type, list):
        non_null = [t for t in raw_type if t != "null"]
        return bool(non_null) and all(t == "boolean" for t in non_null)
    if "const" in sub and isinstance(sub["const"], bool):
        return True
    raw_enum = sub.get("enum")
    if isinstance(raw_enum, list) and raw_enum and all(isinstance(v, bool) for v in raw_enum):
        return True
    for combiner in ("anyOf", "oneOf"):
        branches = sub.get(combiner)
        if isinstance(branches, list):
            non_null_branches = [
                b for b in branches if isinstance(b, Mapping) and b.get("type") != "null"
            ]
            if non_null_branches and all(
                _json_schema_is_scalar_bool(b) for b in non_null_branches
            ):
                return True
    return False


def _json_schema_is_scalar_str(sub: Mapping[str, Any]) -> bool:
    """Return True if a JSON Schema sub-object represents only a string (or nullable string)."""
    raw_type = sub.get("type")
    if raw_type == "string":
        return True
    if isinstance(raw_type, list):
        non_null = [t for t in raw_type if t != "null"]
        return bool(non_null) and all(t == "string" for t in non_null)
    for combiner in ("anyOf", "oneOf"):
        branches = sub.get(combiner)
        if isinstance(branches, list):
            non_null_branches = [
                b for b in branches if isinstance(b, Mapping) and b.get("type") != "null"
            ]
            if non_null_branches and all(
                _json_schema_is_scalar_str(b) for b in non_null_branches
            ):
                return True
    return False


def _json_schema_is_bool_tuple(items: list[Any]) -> bool:
    """Return True if a JSON Schema tuple list is all-bool or a 2-element (str, bool) pair."""
    mappings = [item for item in items if isinstance(item, Mapping)]
    if not mappings or len(mappings) != len(items):
        return False
    if all(_json_schema_is_scalar_bool(m) for m in mappings):
        return True
    return len(mappings) == 2 and (
        (_json_schema_is_scalar_str(mappings[0]) and _json_schema_is_scalar_bool(mappings[1]))
        or (_json_schema_is_scalar_bool(mappings[0]) and _json_schema_is_scalar_str(mappings[1]))
    )


def _inspect_json_schema_dict(
    schema_dict: Mapping[str, Any],
    visited: set[int],
    *,
    is_top_level: bool = False,
) -> str | None:
    """Recursively inspect a raw JSON Schema mapping for unambiguous verdict types or wording."""
    obj_id = id(schema_dict)
    if obj_id in visited:
        return None
    visited.add(obj_id)

    for key in ("description", "title"):
        found = _inspect_metadata_text(schema_dict.get(key), kind=key)
        if found is not None:
            return found

    if is_top_level and _json_schema_is_scalar_bool(schema_dict):
        return "schema_bare_bool"

    raw_props = schema_dict.get("properties")
    if isinstance(raw_props, Mapping):
        verdict_names = (
            _SINGLE_FIELD_VERDICT_BOOL_NAMES
            if len(raw_props) == 1
            else _EXPLICIT_VERDICT_BOOL_FIELD_NAMES
        )
        for prop_name, prop_schema in raw_props.items():
            if not isinstance(prop_schema, Mapping):
                continue
            if (
                isinstance(prop_name, str)
                and _normalize_field_name(prop_name) in verdict_names
                and _json_schema_is_scalar_bool(prop_schema)
            ):
                return f"schema_verdict_field:{prop_name}"
            found = _inspect_json_schema_dict(prop_schema, visited, is_top_level=False)
            if found is not None:
                return found

    prefix_items = schema_dict.get("prefixItems")
    if isinstance(prefix_items, list):
        if is_top_level and _json_schema_is_bool_tuple(prefix_items):
            return "schema_bare_bool"
        for item in prefix_items:
            if isinstance(item, Mapping):
                found = _inspect_json_schema_dict(item, visited, is_top_level=False)
                if found is not None:
                    return found

    items = schema_dict.get("items")
    if isinstance(items, Mapping):
        if is_top_level and _json_schema_is_scalar_bool(items):
            return "schema_bare_bool"
        found = _inspect_json_schema_dict(items, visited, is_top_level=False)
        if found is not None:
            return found
    elif isinstance(items, list):
        if is_top_level and _json_schema_is_bool_tuple(items):
            return "schema_bare_bool"
        for item in items:
            if isinstance(item, Mapping):
                found = _inspect_json_schema_dict(item, visited, is_top_level=False)
                if found is not None:
                    return found

    add_props = schema_dict.get("additionalProperties")
    if isinstance(add_props, Mapping):
        found = _inspect_json_schema_dict(add_props, visited, is_top_level=False)
        if found is not None:
            return found

    for combiner in ("anyOf", "oneOf", "allOf"):
        branches = schema_dict.get(combiner)
        if isinstance(branches, list):
            non_null_branches = [
                b for b in branches if isinstance(b, Mapping) and b.get("type") != "null"
            ]
            for branch in non_null_branches:
                found = _inspect_json_schema_dict(
                    branch,
                    visited,
                    is_top_level=is_top_level and len(non_null_branches) == 1,
                )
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
    fields: Sequence[tuple[str, Any, Mapping[str, Any] | None]],
    visited: set[int],
    *,
    has_any_annotations: bool = True,
) -> str | None:
    """Inspect fields of a TypedDict, dataclass, or NamedTuple for unambiguous verdict patterns."""
    verdict_names = (
        _SINGLE_FIELD_VERDICT_BOOL_NAMES
        if len(fields) == 1
        else _EXPLICIT_VERDICT_BOOL_FIELD_NAMES
    )
    for field_name, ann, metadata in fields:
        if isinstance(metadata, Mapping):
            for key in ("description", "title"):
                found = _inspect_metadata_text(metadata.get(key), kind=key)
                if found is not None:
                    return found

        is_verdict_name = _normalize_field_name(field_name) in verdict_names
        if is_verdict_name and (not has_any_annotations or _is_scalar_bool(ann)):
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

    if is_top_level and _is_top_level_bool_oracle(tp):
        return "schema_bare_bool"

    if isinstance(tp, ForwardRef):
        tp = tp.__forward_arg__

    if isinstance(tp, str):
        return None

    # Pydantic BaseModel (including RootModel subclasses)
    if isinstance(tp, type) and issubclass(tp, BaseModel):
        obj_id = id(tp)
        if obj_id in visited:
            return None
        visited.add(obj_id)

        found = _inspect_pydantic_model_metadata(tp, visited)
        if found is not None:
            return found

        if issubclass(tp, RootModel) and tp is not RootModel:
            root_field = tp.model_fields.get("root")
            if root_field is not None:
                found = _inspect_field_info_metadata(root_field, visited)
                if found is not None:
                    return found
                return _inspect_schema(
                    root_field.annotation,
                    visited,
                    is_top_level=is_top_level,
                )
            return None

        verdict_names = (
            _SINGLE_FIELD_VERDICT_BOOL_NAMES
            if len(tp.model_fields) == 1
            else _EXPLICIT_VERDICT_BOOL_FIELD_NAMES
        )
        for field_name, field_info in tp.model_fields.items():
            found = _inspect_field_info_metadata(field_info, visited)
            if found is not None:
                return found

            ann = field_info.annotation
            candidate_names = [field_name]
            if isinstance(field_info.alias, str) and field_info.alias:
                candidate_names.append(field_info.alias)
            for candidate in candidate_names:
                if _normalize_field_name(candidate) in verdict_names and _is_scalar_bool(ann):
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
        td_fields = [(name, ann, None) for name, ann in hints.items()]
        return _inspect_structured_fields(
            td_fields,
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
        dc_fields = [
            (f.name, hints.get(f.name, f.type), f.metadata) for f in dataclasses.fields(tp)
        ]
        return _inspect_structured_fields(
            dc_fields,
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
        nt_fields = [(name, hints.get(name), None) for name in tp._fields]
        return _inspect_structured_fields(
            nt_fields,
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

    # Union / Optional (mixed unions like `str | int | bool` are explicitly allowed)
    if origin in (Union, types.UnionType):
        non_none_args = [arg for arg in args if arg is not type(None)]
        for arg in non_none_args:
            nested = _inspect_schema(
                arg,
                visited,
                is_top_level=is_top_level and len(non_none_args) == 1,
            )
            if nested is not None:
                return nested
        return None

    # Generic containers & mappings (list, tuple, set, dict, Mapping, Sequence, etc.)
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
        schema: Optional target extraction schema (Pydantic `BaseModel`, `RootModel`,
            `TypedDict`, `@dataclass`, `NamedTuple`, primitive/generic type, or raw JSON
            Schema dict).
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
