"""Runtime Zero-Trust AI Oracle Guard ("AI Drives & Probes, Human Judges").

Detects misuse of AI entrypoints (`ai.achieve`, `ai.read`, `ai_api.explore`) as pass/fail
test oracles via verdict prompt phrasing (EN/PL) or boolean/verdict extraction schemas.
Foundation module: imports ONLY Python stdlib, `pydantic`, and sibling Foundation modules.
"""

from __future__ import annotations

import ast
import collections.abc as _abc
import dataclasses
import enum
import re
import types
import typing
import warnings
from collections.abc import Callable, Mapping, Sequence
from typing import Annotated, Any, ForwardRef, Literal, Union, get_args, get_origin

from pydantic import BaseModel, RootModel
from pydantic.fields import FieldInfo

from reinwright.exceptions import AIOracleForbiddenError
from reinwright.types import OracleGuardEvent

OracleGuardMode = Literal["strict", "warn", "off"]
_MAX_UI_LABEL_LEN = 40
_DOTALL = re.IGNORECASE | re.DOTALL


def _rx(pattern: str, flags: int = re.IGNORECASE) -> re.Pattern[str]:
    return re.compile(pattern, flags)


_UI_NOUN = (
    r"(?:button|btn|link|tab|label(?:ed|led)?|option|menu(?:item)?|field|input|checkbox|radio|"
    r"switch|icon|item|heading|header|text|badge|chip|pill|tooltip|placeholder|banner|toast|"
    r"modal|dialog|alert|notice|card|section|panel|message|title|page|screen|popup|popover|"
    r"dropdown|combobox|listbox|select|filter|picker|control|przycisk|baner|komunikat|etykiet[aęy])"
)
_UI_ACTION = (
    r"(?:click(?:ing|ed)?|press(?:ing)?|tap(?:ping)?|select(?:ing)?|choose|choosing|pick(?:ing)?|"
    r"hover(?:ing)?|focus(?:ing)?|open(?:ing)?|read(?:ing)?|dismiss(?:ing)?|close|closing|"
    r"locate|locating|find(?:ing)?|uncheck(?:ing)?|toggle|toggling|fill(?:ing)?(?:\s+(?:in|out))?|"
    r"typ(?:e|ing)(?:\s+in(?:to)?)?|enter(?:ing)?(?:\s+in(?:to)?)?|navigat(?:e|ing)(?:\s+to)?|"
    r"go(?:ing)?\s+to|visit(?:ing)?|scroll(?:ing)?(?:\s+to)?|follow(?:ing)?|"
    r"switch(?:ing)?(?:\s+to)?|kliknij|naci[śs]nij|wybierz)"
)
_NON_VERDICT_MOD = (
    r"(?!(?:verif(?:y|ying|ies)|assert(?:ing|s)?|check(?:ing|s)?|confirm(?:ing|s)?|"
    r"validat(?:e|ing|es)|ensur(?:e|ing|es)|determin(?:e|ing|es)|judg(?:e|ing|es)|"
    r"sprawd[źz]|potwierd[źz]|zweryfikuj|oce[ńn])\b)[A-Za-z0-9_-]+"
)
_PREFIX_CONN = rf"(?:\s*[:=]\s*|\s+(?:{_NON_VERDICT_MOD}\s+){{0,4}})"
_SUFFIX_CONN = rf"\s+(?:{_NON_VERDICT_MOD}\s+){{0,2}}{_UI_NOUN}\b"
_QUOTES = (
    r'"(?P<inner>(?:\\.|[^"\\])*)"',
    r"(?<!\w)'(?P<inner>(?:\\.|(?<=\w)'(?=\w)|[^'\\])*)'(?!\w)",
)
_UNQUOTED_WORD = r"(?!(?:that|if|whether|czy|[żz]e)\b)[A-Za-z0-9'_-]+"
_UI_PREFIX_QUOTED_RES = tuple(
    _rx(rf"(?P<prefix>\b(?:{_UI_ACTION}|{_UI_NOUN}){_PREFIX_CONN}){q}") for q in _QUOTES
)
_UI_SUFFIX_QUOTED_RES = tuple(_rx(rf"{q}(?P<suffix>{_SUFFIX_CONN})") for q in _QUOTES)
_UNQUOTED_UI_LABEL_RE = _rx(
    rf"(?P<prefix>\b{_UI_ACTION}\s+(?:the|a|an)\s+"
    r"(?:(?:blue|green|red|primary|secondary|top|bottom|left|right|main|next|first|last)\s+){0,2})"
    rf"(?P<inner>(?:{_UNQUOTED_WORD}\s+){{1,4}})(?P<suffix>{_UI_NOUN}\b)"
)
_UNQUOTED_SELECT_FROM_UI_RE = _rx(
    r"(?P<prefix>\b(?:select(?:ing)?|choose|choosing|pick(?:ing)?|click(?:ing)?|tap(?:ping)?|"
    r"press(?:ing)?|filter(?:ing)?\s+by)\s+)(?P<inner>(?:(?!(?:that|if|whether|from|in|into|on|"
    r"and|then|verif(?:y|ying|ies)|assert(?:ing|s)?|judg(?:e|ing|es)|validat(?:e|ing|es))\b)"
    r"[^\s,.;:!?]+\s+){1,4})(?P<suffix>(?:from|in|into|on)\s+(?:the|a|an)\s+"
    rf"(?:[A-Za-z0-9_-]+\s+){{0,3}}{_UI_NOUN}\b)"
)
_DIRECT_UI_CLICK_RE = _rx(
    r"(?P<prefix>\b(?:click(?:ing|ed)?|press(?:ing)?|tap(?:ping)?|hover(?:ing)?(?:\s+over)?|"
    r"focus(?:ing)?(?:\s+on)?)\s+)(?P<inner>(?!(?:that|if|whether|to|the|a|an|and|then|or)\b)"
    r"[A-Za-z0-9_-]+(?:\s+(?!(?:that|if|whether|and|then|or|to)\b)[A-Za-z0-9_-]+){0,2})"
    r"(?=\s*(?:$|[.,;!?)])|\s+(?:and|then)\b)"
)
_SAFE_UI_STRIP_RES = (
    _rx(
        r"\b(?:click(?:ing|ed)?|press(?:ing)?|tap(?:ping)?|follow(?:ing)?|open(?:ing)?|"
        r"select(?:ing)?)\s+(?:the|a|an)\s+(?:[A-Za-z0-9_-]+\s+){0,2}"
        r"(?:link|button|btn|option|item|url|cta)\s+to\s+verif(?:y|ying)\s+"
        r"(?:(?:your|my|the|their|user(?:'s)?)\s+)?(?:account|email(?:\s+address)?|"
        r"phone(?:\s+number)?|identity|address|number|code|profile|registration|membership)\b"
    ),
    _rx(
        r"\bverif(?:y|ying)\s+(?:(?:the|your|my|this|that)\s+)?"
        r"(?:(?:2fa|mfa|otp|sms|verification|email|phone|identity|account|security)\s+"
        r"(?:code|token|pin|step|link)\b|(?:2fa|mfa|otp|sms)\b(?!\s+(?:code|token|pin|step|link)\b))"
        r"(?!(?:\s+(?:is|are|was|were|be|being|been|has|have|had|must|should|shall|will|would|can|"
        r"could|may|might|shows?|displays?|contains?|equals?|matches?|exists?|appears?|renders?|"
        r"works?|worked|loads?|loaded|returns?|returned|succeed(?:s|ed)?|pass(?:es|ed)?|"
        r"fail(?:s|ed)?|changed|updated)\b|\s*(?:==|!=|>=|<=|=|>|<)))"
    ),
    _rx(
        r"\b(?:check(?:ing|s)?\s+(?:if|whether)\s+(?:(?:a|an|the|any)\s+)?(?:[A-Za-z0-9_-]+\s+){0,3}"
        r"(?:modal|dialog|popup|popover|banner|toast|cookie|overlay|alert|notice|drawer|prompt|"
        r"tooltip)\b[^.!?\n]{0,40}\band\s+(?:close|dismiss|click|accept|reject|decline|skip|hide|"
        r"cancel)|confirm(?:ing|s)?\s+that\s+(?:(?:a|an|the|any)\s+)?(?:[A-Za-z0-9_-]+\s+){0,3}"
        r"(?:modal|dialog|popup|popover|banner|cookie|overlay|drawer)\s+(?:is\s+|has\s+)?"
        r"(?:gone|closed|dismissed|hidden|removed|disappeared)\s+before\s+(?:click(?:ing)?|"
        r"press(?:ing)?|tap(?:ping)?|continu(?:e|ing)|submit(?:ting)?|open(?:ing)?|fill(?:ing)?))\b"
    ),
    _rx(r"https?://\S+"),
    _rx(r"(?<!\w)/[A-Za-z0-9._~%-]+(?:/[A-Za-z0-9._~%-]*)*(?:\?[^\s)'\"]*)?(?:#[^\s)'\"]*)?"),
)
_DIRECT_CLICK_FORBIDDEN_MULTI_WORDS = frozenset(
    {"verify", "verifying", "verifies", "assert", "asserting", "asserts", "confirm", "confirming"}
    | {"confirms", "validate", "validating", "validates", "check", "checking", "checks", "judge"}
    | {"judging", "judges", "pass", "passed", "passes", "passing", "fail", "failed", "fails"}
    | {"failing", "succeeded", "valid", "invalid", "visible", "present", "matches"}
)
_BOOL_CONTAINERS = frozenset(
    {list, set, frozenset, Sequence, _abc.MutableSequence, _abc.Collection}
    | {_abc.Iterable, _abc.Set, _abc.MutableSet}
)
_BOOL_MAPPINGS = frozenset({dict, _abc.Mapping, _abc.MutableMapping})
_AST_BOOL_CONTAINERS = frozenset(
    {"list", "List", "set", "Set", "frozenset", "FrozenSet", "Sequence"}
    | {"MutableSequence", "Collection", "Iterable"}
)
_AST_BOOL_MAPPINGS = frozenset({"dict", "Dict", "Mapping", "MutableMapping"})
_WRAPPER_ORIGINS = frozenset({Annotated, typing.Required, typing.NotRequired})
_AST_WRAPPERS = frozenset({"Optional", "Required", "NotRequired", "Annotated", "RootModel"})
_DOTALL_RULES = frozenset({"prompt_verdict_phrase:did_succeed", "prompt_verdict_phrase:did_pass"})
_PROMPT_VERDICT_RULES = tuple(
    (name, _rx(pat, _DOTALL if name in _DOTALL_RULES else re.IGNORECASE))
    for name, pat in (
        ("prompt_verdict_keyword:ai_assert", r"\bai_assert\b"),
        ("prompt_verdict_keyword:verify", r"\bverif(?:y|ying|ies)\b"),
        ("prompt_verdict_keyword:assert", r"\bassert(?:ing|s)?\b"),
        ("prompt_verdict_phrase:judge_whether", r"\bjudg(?:e|ing|es)\s+(?:whether|if|that)\b"),
        (
            "prompt_verdict_phrase:judge_verdict",
            r"\bjudg(?:e|ing|es)\s+(?:pass\s*(?:/|\bor\b)\s*fail|(?:the\s+)?(?:test|result|outcome|verdict))\b",
        ),
        ("prompt_verdict_phrase:validate_that", r"\bvalidat(?:e|ing|es)\s+that\b"),
        ("prompt_verdict_phrase:validate_if", r"\bvalidat(?:e|ing|es)\s+(?:if|whether)\b"),
        ("prompt_verdict_phrase:confirm_that", r"\bconfirm(?:ing|s)?\s+that\b(?!\s+you\b)"),
        ("prompt_verdict_phrase:confirm_if", r"\bconfirm(?:ing|s)?\s+(?:if|whether)\b"),
        ("prompt_verdict_phrase:ensure_that", r"\bensur(?:e|ing|es)\s+that\b"),
        ("prompt_verdict_phrase:determine_whether", r"\bdetermin(?:e|ing|es)\s+(?:whether|if)\b"),
        ("prompt_verdict_phrase:check_if", r"\bcheck(?:ing|s)?\s+if\b"),
        ("prompt_verdict_phrase:check_whether", r"\bcheck(?:ing|s)?\s+whether\b"),
        ("prompt_verdict_phrase:check_that", r"\bcheck(?:ing|s)?\s+that\b"),
        ("prompt_verdict_phrase:did_succeed", r"\bdid\b.{0,40}\bsucceed(?:ed)?\b"),
        (
            "prompt_verdict_phrase:did_pass",
            r"\bdid\b.{0,40}\b(?:test|check|checkout|login|flow|step|assertion)\b.{0,25}\b(?:pass(?:ed)?|fail(?:ed)?)\b|\bdid\s+(?:it|this|that)\s+(?:pass|fail)\b",
        ),
        (
            "prompt_verdict_phrase:return_bool",
            r"\b(?:return|respond(?:\s+with)?|answer(?:\s+with)?|output|reply(?:\s+with)?)\s+(?:a\s+)?(?:boolean|bool|true\s*(?:/|\bor\b)\s*false|pass\s*(?:/|\bor\b)\s*fail|yes\s*(?:/|\bor\b)\s*no)\b",
        ),
        ("prompt_verdict_phrase:pass_fail", r"\bpass\s*(?:/|\bor\b)\s*fail\b"),
        ("prompt_verdict_phrase:is_valid", r"\bis\s+(?:(?:it|this|that)\s+)?valid\b"),
        ("prompt_verdict_phrase:is_correct", r"\bis\s+(?:(?:it|this|that)\s+)?correct\b"),
        ("prompt_verdict_keyword:zweryfikuj", r"\b(?:z?weryfikuj|zweryfikowa[ćc])\b"),
        ("prompt_verdict_phrase:sprawdz_czy", r"\bsprawd[źz](?:\s*,\s*|\s+)czy\b"),
        ("prompt_verdict_phrase:sprawdz_ze", r"\bsprawd[źz](?:\s*,\s*|\s+)[żz]e\b"),
        ("prompt_verdict_phrase:potwierdz_ze", r"\bpotwierd[źz](?:\s*,\s*|\s+)(?:[żz]e|czy)\b"),
        ("prompt_verdict_phrase:ocen_czy", r"\boce[ńn](?:\s*,\s*|\s+)czy\b"),
        ("prompt_verdict_keyword:asercja", r"\basercj[aęiey]\b"),
        ("prompt_verdict_phrase:czy_test_przeszedl", r"\bczy\s+test\s+przeszed[łl]\b"),
    )
)
_EXPLICIT_VERDICT_BOOL_FIELDS = frozenset(
    {"is_passing", "test_passed", "test_failed", "test_ok", "assertion_passed"}
    | {"assertion_ok", "verdict", "check_passed", "checks_passed"}
)
_CONTEXTUAL_VERDICT_BOOLS = frozenset(
    {"passed", "is_passed", "ok", "is_ok", "success", "succeeded", "valid", "is_valid"}
)
_VERDICT_AUX_FIELDS = frozenset(
    {"reason", "explanation", "message", "details", "detail", "error", "errors"}
    | {"confidence", "notes", "summary", "evidence", "rationale", "comment"}
)
_ALL_VERDICT_BOOLS = _EXPLICIT_VERDICT_BOOL_FIELDS | _CONTEXTUAL_VERDICT_BOOLS
_VERDICT_LITERAL_PAIRS = (
    frozenset({"pass", "fail"}),
    frozenset({"passed", "failed"}),
    frozenset({"yes", "no"}),
    frozenset({"true", "false"}),
    frozenset({"ok", "fail"}),
    frozenset({"ok", "error"}),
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


def _norm(name: str) -> str:
    return re.sub(
        r"([a-z0-9])([A-Z])", r"\1_\2", re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    ).lower()


def _verdict_field_names(names: Sequence[str]) -> frozenset[str]:
    if len(names) <= 1:
        return _ALL_VERDICT_BOOLS
    non_v = [n for raw in names if (n := _norm(raw)) not in _ALL_VERDICT_BOOLS]
    return (
        _ALL_VERDICT_BOOLS
        if all(n in _VERDICT_AUX_FIELDS for n in non_v)
        else _EXPLICIT_VERDICT_BOOL_FIELDS
    )


def _strip_short(tmpl: str) -> Callable[[re.Match[str]], str]:
    def _repl(m: re.Match[str]) -> str:
        return (
            tmpl.format(**m.groupdict())
            if len(m.group("inner").strip()) <= _MAX_UI_LABEL_LEN
            else m.group(0)
        )

    return _repl


def _strip_direct_click(m: re.Match[str]) -> str:
    inner = m.group("inner").strip()
    words = inner.lower().split()
    too_long = len(inner) > _MAX_UI_LABEL_LEN
    bad_multi = len(words) > 1 and any(w in _DIRECT_CLICK_FORBIDDEN_MULTI_WORDS for w in words)
    return m.group(0) if (too_long or bad_multi) else m.group("prefix")


def _match_prompt_verdict(text: str) -> str | None:
    if not text or not text.strip():
        return None
    cleaned = text
    for pat, tmpl in (
        *((p, "{prefix} ") for p in _UI_PREFIX_QUOTED_RES),
        *((p, " {suffix}") for p in _UI_SUFFIX_QUOTED_RES),
        (_UNQUOTED_UI_LABEL_RE, "{prefix} {suffix}"),
        (_UNQUOTED_SELECT_FROM_UI_RE, "{prefix} {suffix}"),
    ):
        cleaned = pat.sub(_strip_short(tmpl), cleaned)
    cleaned = _DIRECT_UI_CLICK_RE.sub(_strip_direct_click, cleaned)
    for pat in _SAFE_UI_STRIP_RES:
        cleaned = pat.sub(" ", cleaned)
    return next((rule for rule, pat in _PROMPT_VERDICT_RULES if pat.search(cleaned)), None)


def _is_namedtuple_type(tp: Any) -> bool:
    return (
        isinstance(tp, type)
        and issubclass(tp, tuple)
        and isinstance(getattr(tp, "_fields", None), tuple)
    )


def _is_typeddict(tp: Any) -> bool:
    return typing.is_typeddict(tp) or (
        isinstance(tp, type)
        and issubclass(tp, dict)
        and isinstance(getattr(tp, "__required_keys__", None), frozenset)
        and isinstance(getattr(tp, "__optional_keys__", None), frozenset)
        and isinstance(getattr(tp, "__total__", None), bool)
    )


def _is_verdict_literal_values(values: Sequence[Any]) -> bool:
    nn = [v for v in values if v is not None]
    if not nn:
        return False
    if all(isinstance(v, bool) for v in nn):
        return True
    return (
        all(isinstance(v, str) for v in nn)
        and {v.strip().lower() for v in nn} in _VERDICT_LITERAL_PAIRS
    )


def _is_pair_or_all_verdict(
    items: Sequence[Any], match: Callable[[Any, str], bool], *, allow_ellipsis: bool = False
) -> bool:
    non_ell = [x for x in items if not (allow_ellipsis and x is Ellipsis)]
    if not non_ell:
        return False
    if all(match(x, "verdict") for x in non_ell):
        return True
    return len(non_ell) == len(items) == 2 and (
        (match(non_ell[0], "str") and match(non_ell[1], "bool"))
        or (match(non_ell[0], "bool") and match(non_ell[1], "str"))
    )


def _ast_subscript(node: ast.Subscript) -> tuple[str, list[ast.AST]]:
    v = node.value
    base = v.id if isinstance(v, ast.Name) else (v.attr if isinstance(v, ast.Attribute) else "")
    return base, (list(node.slice.elts) if isinstance(node.slice, ast.Tuple) else [node.slice])


def _ast_non_none_union(node: ast.AST) -> list[ast.AST] | None:
    def _is_none(n: ast.AST) -> bool:
        return (isinstance(n, ast.Constant) and n.value is None) or (
            isinstance(n, ast.Name) and n.id == "None"
        )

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
    if isinstance(node, ast.Subscript) and (sub := _ast_subscript(node))[0] == "Union":
        return [e for e in sub[1] if not _is_none(e)]
    return None


def _ast_matches(node: ast.AST, mode: str) -> bool:
    if mode in ("bool", "str") and isinstance(node, ast.Name):
        return node.id == mode
    if (mode == "verdict" and _ast_matches(node, "bool")) or (
        mode == "top" and _ast_matches(node, "verdict")
    ):
        return True
    if (parts := _ast_non_none_union(node)) is not None:
        return bool(parts) and all(_ast_matches(p, mode) for p in parts)
    if not isinstance(node, ast.Subscript):
        return False
    base, elts = _ast_subscript(node)
    if base in _AST_WRAPPERS:
        return bool(elts) and _ast_matches(elts[0], mode)
    if base == "Literal" and mode in ("bool", "verdict"):
        vals = [e.value for e in elts if isinstance(e, ast.Constant)]
        ok = bool(vals) and len(vals) == len(elts)
        return ok and (
            all(isinstance(v, bool) for v in vals)
            if mode == "bool"
            else _is_verdict_literal_values(vals)
        )
    if mode == "verdict" and base in _AST_BOOL_MAPPINGS:
        return len(elts) == 2 and _ast_matches(elts[1], "verdict")
    if mode == "top" and base in ("tuple", "Tuple"):
        no_ell = [e for e in elts if not (isinstance(e, ast.Constant) and e.value is Ellipsis)]
        return (
            len(no_ell) == len(elts)
            and _is_pair_or_all_verdict(no_ell, _ast_matches)
            or (bool(no_ell) and all(_ast_matches(e, "verdict") for e in no_ell))
        )
    if mode == "top" and base in _AST_BOOL_CONTAINERS:
        return bool(elts) and all(_ast_matches(e, "verdict") for e in elts)
    return False


def _type_matches(tp: Any, mode: str, visited: frozenset[int] = frozenset()) -> bool:
    tp = tp.__forward_arg__ if isinstance(tp, ForwardRef) else tp
    if (mode == "bool" and tp is bool) or (mode == "str" and tp is str):
        return True
    if isinstance(tp, str):
        try:
            return bool(tp.strip()) and _ast_matches(ast.parse(tp, mode="eval").body, mode)
        except SyntaxError:
            return False
    if (mode == "verdict" and _type_matches(tp, "bool", visited)) or (
        mode == "top" and _type_matches(tp, "verdict", visited)
    ):
        return True
    if mode == "verdict" and isinstance(tp, type) and issubclass(tp, enum.Enum):
        return _is_verdict_literal_values([m.value for m in tp])
    if isinstance(tp, type) and issubclass(tp, RootModel) and tp is not RootModel:
        if id(tp) in visited or (rf := tp.model_fields.get("root")) is None:
            return False
        return _type_matches(rf.annotation, mode, visited | {id(tp)})
    origin, args = get_origin(tp), get_args(tp)
    if origin in _WRAPPER_ORIGINS:
        return bool(args) and _type_matches(args[0], mode, visited)
    if origin in (Union, types.UnionType):
        non_none = [a for a in args if a is not type(None)]
        return bool(non_none) and all(_type_matches(a, mode, visited) for a in non_none)
    if origin is Literal and mode in ("bool", "verdict"):
        return bool(args) and (
            all(isinstance(a, bool) for a in args)
            if mode == "bool"
            else _is_verdict_literal_values(args)
        )
    if mode == "verdict" and origin in _BOOL_MAPPINGS:
        return len(args) == 2 and _type_matches(args[1], "verdict", visited)
    if mode == "top" and origin is tuple:
        return _is_pair_or_all_verdict(
            args, lambda x, m: _type_matches(x, m, visited), allow_ellipsis=True
        )
    if mode == "top" and origin in _BOOL_CONTAINERS:
        c_args = [a for a in args if a is not Ellipsis]
        return bool(c_args) and all(_type_matches(a, "verdict", visited) for a in c_args)
    return False


def _meta_hit(text: Any, kind: str = "description") -> str | None:
    rule = _match_prompt_verdict(text) if isinstance(text, str) else None
    return f"schema_verdict_{kind}:{rule}" if rule is not None else None


def _inspect_meta(obj: Any, visited: set[int]) -> str | None:
    if isinstance(obj, str):
        return _meta_hit(obj)
    if isinstance(obj, FieldInfo):
        return (
            _meta_hit(obj.description)
            or _meta_hit(obj.title, "title")
            or _inspect_meta(obj.json_schema_extra, visited)
            or _first(getattr(obj, "metadata", ()) or (), lambda m: _inspect_meta(m, visited))
        )
    if isinstance(obj, Mapping) and id(obj) not in visited:
        visited.add(id(obj))
        return (
            _meta_hit(obj.get("description"))
            or _meta_hit(obj.get("title"), "title")
            or _first(
                obj.values(),
                lambda v: _inspect_meta(v, visited) if isinstance(v, Mapping) else None,
            )
        )
    return None


def _first(items: _abc.Iterable[Any], fn: Callable[[Any], str | None]) -> str | None:
    return next((r for x in items if (r := fn(x)) is not None), None)


def _resolve_json_ref(ref: str, root: Mapping[str, Any]) -> Mapping[str, Any] | None:
    if ref == "#":
        return root
    if not ref.startswith("#/"):
        return None
    cur: Any = root
    for raw_part in ref[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if not isinstance(cur, Mapping) or part not in cur:
            return None
        cur = cur[part]
    return cur if isinstance(cur, Mapping) else None


def _json_is_scalar(sub: Mapping[str, Any], target: str) -> bool:
    rt = sub.get("type")
    if rt == target:
        return True
    if isinstance(rt, list):
        nn = [t for t in rt if t != "null"]
        return bool(nn) and all(t == target for t in nn)
    if target == "boolean":
        if "const" in sub and isinstance(sub["const"], bool):
            return True
        re_list = sub.get("enum")
        if isinstance(re_list, list) and re_list and all(isinstance(v, bool) for v in re_list):
            return True
    for key in ("anyOf", "oneOf"):
        if isinstance((br := sub.get(key)), list):
            nn_b = [b for b in br if isinstance(b, Mapping) and b.get("type") != "null"]
            if nn_b and all(_json_is_scalar(b, target) for b in nn_b):
                return True
    return False


def _json_is_verdict(
    sub: Mapping[str, Any],
    root: Mapping[str, Any] | None = None,
    _seen: frozenset[int] = frozenset(),
) -> bool:
    if id(sub) in _seen:
        return False
    if (
        root is not None
        and isinstance((ref := sub.get("$ref")), str)
        and (t := _resolve_json_ref(ref, root)) is not None
    ):
        return _json_is_verdict(t, root, _seen | {id(sub)})
    return _json_is_scalar(sub, "boolean") or (
        isinstance(sub.get("enum"), list) and _is_verdict_literal_values(sub["enum"])
    )


def _inspect_json(
    schema: Mapping[str, Any],
    visited: set[int],
    *,
    is_top_level: bool = False,
    root_schema: Mapping[str, Any] | None = None,
) -> str | None:
    if id(schema) in visited:
        return None
    visited.add(id(schema))
    root = schema if root_schema is None else root_schema
    if found := _meta_hit(schema.get("description")) or _meta_hit(schema.get("title"), "title"):
        return found
    if (
        isinstance((ref := schema.get("$ref")), str)
        and (target := _resolve_json_ref(ref, root)) is not None
        and (found := _inspect_json(target, visited, is_top_level=is_top_level, root_schema=root))
    ):
        return found
    if is_top_level and _json_is_verdict(schema, root):
        return "schema_bare_bool"

    def scan(s: Any, top: bool = False) -> str | None:
        return (
            _inspect_json(s, visited, is_top_level=top, root_schema=root)
            if isinstance(s, Mapping)
            else None
        )

    raw_props = schema.get("properties")
    if isinstance(raw_props, Mapping):
        v_names = _verdict_field_names([k for k in raw_props if isinstance(k, str)])
        for name, prop in raw_props.items():
            if not isinstance(prop, Mapping):
                continue
            if isinstance(name, str) and _norm(name) in v_names and _json_is_verdict(prop, root):
                return f"schema_verdict_field:{name}"
            if found := scan(prop):
                return found
    for list_key in ("prefixItems", "items"):
        val = schema.get(list_key)
        if isinstance(val, list):
            if (
                is_top_level
                and all(isinstance(i, Mapping) for i in val)
                and _is_pair_or_all_verdict(
                    val,
                    lambda m, kind: (
                        _json_is_verdict(m, root)
                        if kind == "verdict"
                        else _json_is_scalar(m, "string" if kind == "str" else "boolean")
                    ),
                )
            ):
                return "schema_bare_bool"
            if found := _first(val, scan):
                return found
        elif list_key == "items" and isinstance(val, Mapping):
            if is_top_level and _json_is_verdict(val, root):
                return "schema_bare_bool"
            if found := scan(val):
                return found
    if isinstance((add_props := schema.get("additionalProperties")), Mapping):
        if is_top_level and not raw_props and _json_is_verdict(add_props, root):
            return "schema_bare_bool"
        if found := scan(add_props):
            return found
    for key in ("anyOf", "oneOf", "allOf"):
        if isinstance((br := schema.get(key)), list):
            nn = [b for b in br if isinstance(b, Mapping) and b.get("type") != "null"]
            only_one = is_top_level and len(nn) == 1
            for b in nn:
                if found := scan(b, only_one):
                    return found
    return _first(
        (d for k in ("$defs", "definitions") if isinstance((d := schema.get(k)), Mapping)),
        lambda d: _first(d.values(), scan),
    )


def _alias_names(obj: Any) -> list[str]:
    if isinstance(obj, str) and obj:
        return [obj]
    for attr in ("choices", "path"):
        seq = getattr(obj, attr, None)
        if isinstance(seq, Sequence) and not isinstance(seq, (str, bytes)):
            if attr == "choices":
                return [n for item in seq for n in _alias_names(item)]
            return [item for item in seq if isinstance(item, str) and item]
    return []


def _inspect_fields(
    fields: Sequence[tuple[str, Any, Mapping[str, Any] | None]],
    visited: set[int],
    *,
    has_ann: bool = True,
) -> str | None:
    v_names = _verdict_field_names([name for name, _, _ in fields])
    for name, ann, meta in fields:
        if isinstance(meta, Mapping) and (
            found := _meta_hit(meta.get("description")) or _meta_hit(meta.get("title"), "title")
        ):
            return found
        if _norm(name) in v_names and (not has_ann or _type_matches(ann, "verdict")):
            return f"schema_verdict_field:{name}"
        if nested := _inspect_schema(ann, visited):
            return nested
    return None


def _inspect_model(tp: type[BaseModel], visited: set[int], *, is_top_level: bool) -> str | None:
    if id(tp) in visited:
        return None
    visited.add(id(tp))
    cfg = getattr(tp, "model_config", None)
    if isinstance(cfg, Mapping) and (
        found := _meta_hit(cfg.get("title"), "title")
        or _inspect_meta(cfg.get("json_schema_extra"), visited)
    ):
        return found
    if found := _meta_hit(tp.__dict__.get("__doc__")):
        return found
    if issubclass(tp, RootModel) and tp is not RootModel:
        rf = tp.model_fields.get("root")
        return (
            None
            if rf is None
            else (
                _inspect_meta(rf, visited)
                or _inspect_schema(rf.annotation, visited, is_top_level=is_top_level)
            )
        )
    names_map = {
        fn: tuple(
            dict.fromkeys(
                [
                    fn,
                    *(
                        n
                        for a in ("alias", "validation_alias", "serialization_alias")
                        for n in _alias_names(getattr(fi, a, None))
                    ),
                ]
            )
        )
        for fn, fi in tp.model_fields.items()
    }
    has_domain = len(names_map) > 1 and any(
        all(_norm(c) not in (_ALL_VERDICT_BOOLS | _VERDICT_AUX_FIELDS) for c in cands)
        for cands in names_map.values()
    )
    v_names = _EXPLICIT_VERDICT_BOOL_FIELDS if has_domain else _ALL_VERDICT_BOOLS
    for fn, fi in tp.model_fields.items():
        if found := _inspect_meta(fi, visited):
            return found
        if hit := next(
            (
                c
                for c in names_map[fn]
                if _norm(c) in v_names and _type_matches(fi.annotation, "verdict")
            ),
            None,
        ):
            return f"schema_verdict_field:{hit}"
        if nested := _inspect_schema(fi.annotation, visited):
            return nested
    return None


def _inspect_schema(tp: Any, visited: set[int], *, is_top_level: bool = False) -> str | None:
    if tp is None or tp is type(None):
        return None
    if isinstance(tp, Mapping):
        return _inspect_json(tp, visited, is_top_level=is_top_level)
    if is_top_level and _type_matches(tp, "top"):
        return "schema_bare_bool"
    if isinstance(tp, (str, ForwardRef)):
        return None
    if isinstance(tp, type) and issubclass(tp, BaseModel):
        return _inspect_model(tp, visited, is_top_level=is_top_level)
    is_dc = dataclasses.is_dataclass(tp) and isinstance(tp, type)
    if _is_typeddict(tp) or is_dc or _is_namedtuple_type(tp):
        if id(tp) in visited:
            return None
        visited.add(id(tp))
        try:
            hints = typing.get_type_hints(tp, include_extras=True)
        except Exception:
            hints = (
                dict(raw)
                if isinstance((raw := getattr(tp, "__annotations__", None)), Mapping)
                else {}
            )
        if is_dc:
            return _inspect_fields(
                [(f.name, hints.get(f.name, f.type), f.metadata) for f in dataclasses.fields(tp)],
                visited,
            )
        names = tp._fields if _is_namedtuple_type(tp) else hints
        return _inspect_fields(
            [(n, hints.get(n), None) for n in names], visited, has_ann=bool(hints)
        )
    origin, args = get_origin(tp), get_args(tp)
    if origin is None:
        return None
    if origin in _WRAPPER_ORIGINS:
        if origin is Annotated and (found := _first(args[1:], lambda m: _inspect_meta(m, visited))):
            return found
        return _inspect_schema(args[0], visited, is_top_level=is_top_level) if args else None
    if origin in (Union, types.UnionType):
        nn = [a for a in args if a is not type(None)]
        return _first(
            nn, lambda a: _inspect_schema(a, visited, is_top_level=is_top_level and len(nn) == 1)
        )
    return _first((a for a in args if a is not Ellipsis), lambda a: _inspect_schema(a, visited))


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
    excerpt = " ".join(safe_prompt.split())
    excerpt = excerpt if len(excerpt) <= 120 else f"{excerpt[:117]}..."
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
