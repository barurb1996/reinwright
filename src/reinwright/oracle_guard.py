"""Runtime Zero-Trust AI Oracle Guard ("AI Drives & Probes, Human Judges")."""

from __future__ import annotations

import ast
import collections.abc as _abc
import dataclasses
import enum
import re
import types
import typing
import unicodedata
import warnings
from collections.abc import Callable, Mapping, Sequence
from typing import Annotated, Any, ForwardRef, Literal, Union, get_args, get_origin

from pydantic import BaseModel, RootModel
from pydantic.fields import FieldInfo

from reinwright.exceptions import AIOracleForbiddenError
from reinwright.redaction import _IGNORED_UNICODE_RE, redact_inline_secrets, redact_url
from reinwright.types import OracleGuardEvent

OracleGuardMode = Literal["strict", "warn", "off"]
_MAX_UI_LABEL_LEN = 40


def _rx(pattern: str, flags: int = re.IGNORECASE) -> re.Pattern[str]:
    return re.compile(pattern, flags)


_UI_NOUN = r"(?:button|btn|link|tab|label(?:ed|led)?|option|menu(?:item)?|field|input|checkbox|radio|switch|icon|item|heading|header|text|badge|chip|pill|tooltip|placeholder|banner|toast|modal|dialog|alert|notice|card|section|panel|message|title|page|screen|popup|popover|dropdown|combobox|listbox|select|filter|picker|control|przycisk|baner|komunikat|etykiet[aęy])"
_UI_ACTION = r"(?:click(?:ing|ed)?|press(?:ing)?|tap(?:ping)?|select(?:ing)?|choose|choosing|pick(?:ing)?|hover(?:ing)?|focus(?:ing)?|open(?:ing)?|read(?:ing)?|dismiss(?:ing)?|close|closing|locate|locating|find(?:ing)?|uncheck(?:ing)?|toggle|toggling|fill(?:ing)?(?:\s+(?:in|out))?|typ(?:e|ing)(?:\s+in(?:to)?)?|enter(?:ing)?(?:\s+in(?:to)?)?|navigat(?:e|ing)(?:\s+to)?|go(?:ing)?\s+to|visit(?:ing)?|scroll(?:ing)?(?:\s+to)?|follow(?:ing)?|switch(?:ing)?(?:\s+to)?|kliknij|naci[śs]nij|wybierz)"
_NON_VERDICT_MOD = r"(?!(?:verif(?:y|ying|ies)|assert(?:ing|s)?|check(?:ing|s)?|confirm(?:ing|s)?|validat(?:e|ing|es)|ensur(?:e|ing|es)|determin(?:e|ing|es)|judg(?:e|ing|es)|sprawd[źz]|potwierd[źz]|zweryfikuj|oce[ńn])\b)[A-Za-z0-9_-]+"
_Q1 = r'"(?P<inner>(?:\\.|[^"\\])*)"'
_Q2 = r"(?<!\w)'(?P<inner>(?:\\.|(?<=\w)'(?=\w)|[^'\\])*)'(?!\w)"
_PC = rf"(?:\s*[:=]\s*|\s+(?:{_NON_VERDICT_MOD}\s+){{0,4}})"
_SC = rf"\s+(?:{_NON_VERDICT_MOD}\s+){{0,2}}{_UI_NOUN}\b"
_UNQ_LABEL_PAT = rf"(?P<prefix>\b{_UI_ACTION}\s+(?:the|a|an)\s+(?:(?:blue|green|red|primary|secondary|top|bottom|left|right|main|next|first|last)\s+){{0,2}})(?P<inner>(?:(?!(?:that|if|whether|czy|[żz]e)\b)[A-Za-z0-9'_-]+\s+){{1,4}})(?P<suffix>{_UI_NOUN}\b)"
_UNQ_SEL_PAT = rf"(?P<prefix>\b(?:select(?:ing)?|choose|choosing|pick(?:ing)?|click(?:ing)?|tap(?:ping)?|press(?:ing)?|filter(?:ing)?\s+by)\s+)(?P<inner>(?:(?!(?:that|if|whether|from|in|into|on|and|then|verif(?:y|ying|ies)|assert(?:ing|s)?|judg(?:e|ing|es)|validat(?:e|ing|es))\b)[^\s,.;:!?]+\s+){{1,4}})(?P<suffix>(?:from|in|into|on)\s+(?:the|a|an)\s+(?:[A-Za-z0-9_-]+\s+){{0,3}}{_UI_NOUN}\b)"
_CLICK_PAT = r"(?P<prefix>\b(?:click(?:ing|ed)?|press(?:ing)?|tap(?:ping)?|hover(?:ing)?(?:\s+over)?|focus(?:ing)?(?:\s+on)?)\s+)(?P<inner>(?!(?:that|if|whether|to|the|a|an|and|then|or)\b)[A-Za-z0-9_-]+(?:\s+(?!(?:that|if|whether|and|then|or|to)\b)[A-Za-z0-9_-]+){0,2})(?=\s*(?:$|[.,;!?)])|\s+(?:and|then)\b)"
_PFX = rf"(?P<prefix>\b(?:{_UI_ACTION}|{_UI_NOUN}){_PC})"
_SHORT_UI_SPECS = (
    *((_rx(_PFX + q), "{prefix} ") for q in (_Q1, _Q2)),
    *((_rx(rf"{q}(?P<suffix>{_SC})"), " {suffix}") for q in (_Q1, _Q2)),
    (_rx(_UNQ_LABEL_PAT), "{prefix} {suffix}"),
    (_rx(_UNQ_SEL_PAT), "{prefix} {suffix}"),
)
_DIRECT_UI_CLICK_RE = _rx(_CLICK_PAT)
_UI_VERDICT_LOOKAHEAD = r"(?!(?:\s+(?:is|are|was|were|be|being|been|has|have|had|must|should|shall|will|would|can|could|may|might|(?:is|are|was|were|has|have|does|did|wo|ca|should|must)n't|actually|still|correctly|properly|truly|really|not|shows?|displays?|displayed|shown|visible|hidden|present|missing|empty|rejected|accepted|valid|invalid|matched|contains?|equals?|matches?|exists?|appears?|renders?|works?|worked|loads?|loaded|returns?|returned|succeed(?:s|ed)?|pass(?:es|ed)?|fail(?:s|ed)?|changed|updated)\b|\s*(?:==|!=|>=|<=|=|>|<)))"
_SAFE_UI_STRIP_RES = tuple(
    _rx(p)
    for p in (
        rf"\b(?:click(?:ing|ed)?|press(?:ing)?|tap(?:ping)?|follow(?:ing)?|open(?:ing)?|select(?:ing)?)\s+(?:the|a|an)\s+(?:[A-Za-z0-9_-]+\s+){{0,2}}(?:link|button|btn|option|item|url|cta)\s+to\s+verif(?:y|ying)\s+(?:(?:your|my|the|their|user(?:'s)?)\s+)?(?>email(?:\s+address)?|phone(?:\s+number)?|account|identity|address|number|code|profile|registration|membership)\b{_UI_VERDICT_LOOKAHEAD}",
        rf"\bverif(?:y|ying)\s+(?:(?:(?:the|your|my|this|that)\s+)?(?:(?:2fa|mfa|otp|sms|verification|email|phone|identity|account|security)\s+(?:code|token|pin|step|link)\b|(?:2fa|mfa|otp|sms)\b(?!\s+(?:code|token|pin|step|link)\b))|(?:your|my)\s+(?:(?:shipping|billing|mailing|delivery|home|work)\s+)?(?>email(?:\s+address)?|phone(?:\s+number)?|address|identity|account(?:\s+(?:details|info(?:rmation)?))?|profile(?:\s+(?:details|info(?:rmation)?))?|details|info(?:rmation)?)\b){_UI_VERDICT_LOOKAHEAD}",
        r"\b(?:(?:check(?:ing|s)?\s+(?:if|whether)|ensur(?:e|ing|es)\s+that)\s+(?:(?:a|an|the|any)\s+)?(?:[A-Za-z0-9_-]+\s+){0,3}(?:modal|dialog|popup|popover|banner|toast|cookie|overlay|alert|notice|drawer|prompt|tooltip|sidebar|menu|panel|accordion|section|dropdown|checkbox|toggle|switch|tab|form)\s+(?:(?:currently|already|still)\s+)?(?:is\s+(?:not\s+)?(?:open|closed|collapsed|expanded|visible|hidden|shown|checked|unchecked|enabled|disabled|selected|displayed|present|there|empty|filled|showing|gone|dismissed|removed|disappeared)|has\s+(?:closed|dismissed|disappeared)|appears?|pops?\s+up)\s+and\s+(?:close|dismiss|click|accept|reject|decline|skip|hide|cancel|expand|collapse|open|uncheck|toggle|select|enable|disable|submit|continue|proceed|save|fill|type)|confirm(?:ing|s)?\s+that\s+(?:(?:a|an|the|any)\s+)?(?:[A-Za-z0-9_-]+\s+){0,3}(?:modal|dialog|popup|popover|banner|toast|cookie|overlay|alert|notice|drawer|prompt|tooltip|sidebar|menu|panel|accordion|section|dropdown|checkbox|toggle|switch|tab|form)\s+(?:is\s+|has\s+)?(?:gone|closed|dismissed|hidden|removed|disappeared)\s+before\s+(?:click(?:ing)?|press(?:ing)?|tap(?:ping)?|continu(?:e|ing)|submit(?:ting)?|open(?:ing)?|fill(?:ing)?))\b",
        r"https?://\S+",
        r"(?<!\w)/[A-Za-z0-9._~%-]+(?:/[A-Za-z0-9._~%-]*)*(?:\?[^\s)'\"]*)?(?:#[^\s)'\"]*)?",
    )
)
_DIRECT_CLICK_FORBIDDEN = frozenset(
    {"verify", "verifying", "verifies", "assert", "asserting", "asserts", "confirm", "confirming"}
    | {"confirms", "validate", "validating", "validates", "check", "checking", "checks", "judge"}
    | {"judging", "judges", "pass", "passed", "passes", "passing", "fail", "failed", "fails"}
    | {"failing", "succeeded", "valid", "invalid", "visible", "present", "matches"}
)
_ABC_SEQ = (_abc.MutableSequence, _abc.Collection, _abc.Iterable, _abc.Set, _abc.MutableSet)
_BOOL_CONTAINERS = frozenset((list, set, frozenset, Sequence, *_ABC_SEQ))
_AST_BC1 = {"list", "List", "set", "Set", "frozenset", "FrozenSet", "Sequence"}
_AST_BOOL_CONTAINERS = _AST_BC1 | {"MutableSequence", "Collection", "Iterable"}
_AST_BOOL_MAPPINGS = frozenset({"dict", "Dict", "Mapping", "MutableMapping"})
_WRAPPER_ORIGINS = frozenset({Annotated, typing.Final, typing.Required, typing.NotRequired})
_AST_WRAPPERS = {"Optional", "Required", "NotRequired", "Annotated", "Final", "RootModel"}
_DOTALL_RULES = frozenset({"phrase:did_succeed", "phrase:did_pass"})
_RAW_PROMPT_RULES = r"""keyword:ai_assert \bai_assert\b
keyword:verify \bverif(?:y|ying|ies)\b
keyword:assert \bassert(?:ing|s)?\b
phrase:judge_whether \bjudg(?:e|ing|es)\s+(?:whether|if|that)\b
phrase:judge_verdict \bjudg(?:e|ing|es)\s+(?:pass\s*(?:/|\bor\b)\s*fail|(?:the\s+)?(?:test|result|outcome|verdict))\b
phrase:validate_that \bvalidat(?:e|ing|es)\s+that\b
phrase:validate_if \bvalidat(?:e|ing|es)\s+(?:if|whether)\b
phrase:confirm_that \bconfirm(?:ing|s)?\s+that\b(?!\s+you\b)
phrase:confirm_if \bconfirm(?:ing|s)?\s+(?:if|whether)\b
phrase:ensure_that \bensur(?:e|ing|es)\s+that\b
phrase:determine_whether \bdetermin(?:e|ing|es)\s+(?:whether|if)\b
phrase:check_if \bcheck(?:ing|s)?\s+if\b
phrase:check_whether \bcheck(?:ing|s)?\s+whether\b
phrase:check_that \bcheck(?:ing|s)?\s+that\b
phrase:did_succeed \bdid\b.{0,40}\bsucceed(?:ed)?\b
phrase:did_pass \bdid\b.{0,40}\b(?:test|check|checkout|login|flow|step|assertion)\b.{0,25}\b(?:pass(?:ed)?|fail(?:ed)?)\b|\bdid\s+(?:it|this|that)\s+(?:pass|fail)\b
phrase:return_bool \b(?:return|respond(?:\s+with)?|answer(?:\s+with)?|output|reply(?:\s+with)?)\s+(?:a\s+)?(?:boolean|bool|true\s*(?:/|\bor\b)\s*false|pass\s*(?:/|\bor\b)\s*fail|yes\s*(?:/|\bor\b)\s*no)\b
phrase:pass_fail \bpass\s*(?:/|\bor\b)\s*fail\b
phrase:is_valid \bis\s+(?:(?:it|this|that)\s+)?valid\b
phrase:is_correct \bis\s+(?:(?:it|this|that)\s+)?correct\b
keyword:zweryfikuj \b(?:z?weryfikuj|zweryfikowa[ćc])\b
phrase:sprawdz_czy \bsprawd[źz](?:\s*,\s*|\s+)czy\b
phrase:sprawdz_ze \bsprawd[źz](?:\s*,\s*|\s+)[żz]e\b
phrase:potwierdz_ze \bpotwierd[źz](?:\s*,\s*|\s+)(?:[żz]e|czy)\b
phrase:ocen_czy \boce[ńn](?:\s*,\s*|\s+)czy\b
keyword:asercja \basercj[aęiey]\b
phrase:czy_test_przeszedl \bczy\s+test\s+przeszed[łl]\b"""
_PROMPT_VERDICT_RULES = tuple(
    (f"prompt_verdict_{n}", _rx(p, re.I | re.S if n in _DOTALL_RULES else re.I))
    for n, p in (ln.split(" ", 1) for ln in _RAW_PROMPT_RULES.splitlines())
)
_EXPLICIT_VERDICT_BOOLS = frozenset(
    {"is_passing", "test_passed", "test_failed", "test_ok", "assertion_passed"}
) | {"assertion_ok", "verdict", "check_passed", "checks_passed", "is_correct"}
_CONTEXTUAL_VERDICT_BOOLS = frozenset(
    {"passed", "is_passed", "ok", "is_ok", "success", "succeeded", "valid", "is_valid"}
) | {"failed", "results"}
_VERDICT_ENUM_FIELDS = frozenset({"status", "outcome", "result", "passed", "is_passed"})
_VERDICT_AUX_FIELDS = frozenset(
    {"reason", "explanation", "message", "details", "detail", "error", "errors"}
) | {"confidence", "notes", "summary", "evidence", "rationale", "comment"}
_ALL_VERDICT_BOOLS = _EXPLICIT_VERDICT_BOOLS | _CONTEXTUAL_VERDICT_BOOLS
_AUX_OR_V = _ALL_VERDICT_BOOLS | _VERDICT_AUX_FIELDS
_VL = "pass fail,passed failed,yes no,true false,ok fail,ok error,valid invalid,pass fail error"
_VERDICT_LITERAL_PAIRS = frozenset(frozenset(g.split()) for g in _VL.split(","))
_JK = ("prefixItems", "items", "additionalProperties", "patternProperties", "$defs", "definitions")
_PROMPT_SUGGESTION = "Keep AI prompts strictly observational or navigational (e.g. 'Complete checkout' or 'Extract the order summary fields'), then perform pass/fail checks deterministically with Python `assert` or `harness.expect_*()`."
_SCHEMA_SUGGESTION = "Do not ask the AI to return a pass/fail boolean or verdict schema. Extract typed factual fields (e.g. `order_id: str`, `total: float`, `in_stock: bool`) via `ai.read(..., Schema)` and judge pass/fail deterministically with Python `assert` or `harness.expect_*()`."


def _norm(name: str) -> str:
    s = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s).lower()


def _verdict_field_names(names: Sequence[str]) -> frozenset[str]:
    ok = len(names) <= 1 or all(_norm(r) in _AUX_OR_V for r in names)
    return _ALL_VERDICT_BOOLS if ok else _EXPLICIT_VERDICT_BOOLS


def _match_prompt_verdict(text: str) -> str | None:
    if not text or not text.strip():
        return None
    s = unicodedata.normalize("NFKC", text)
    cleaned = _IGNORED_UNICODE_RE.sub("", "".join(c for c in s if unicodedata.category(c) != "Cf"))
    for pat, tmpl in _SHORT_UI_SPECS:

        def _fmt(m: re.Match[str], _t: str = tmpl) -> str:
            ok = len(m.group("inner").strip()) <= _MAX_UI_LABEL_LEN
            return _t.format(**m.groupdict()) if ok else m.group(0)

        cleaned = pat.sub(_fmt, cleaned)
    cleaned = _DIRECT_UI_CLICK_RE.sub(_strip_direct_click, cleaned)
    for pat in _SAFE_UI_STRIP_RES:
        cleaned = pat.sub(" ", cleaned)
    return next((rule for rule, pat in _PROMPT_VERDICT_RULES if pat.search(cleaned)), None)


def _is_verdict_literal_values(values: Sequence[Any], *, bool_only: bool = False) -> bool:
    nn = [v for v in values if v is not None]
    return bool(nn) and (
        all(isinstance(v, bool) for v in nn)
        or (
            not bool_only
            and all(isinstance(v, str) for v in nn)
            and {v.strip().lower() for v in nn} in _VERDICT_LITERAL_PAIRS
        )
    )


def _lit_union(items: Sequence[Any], fn: Callable[[Any], list[Any] | None], mode: str) -> bool:
    ps = [fn(x) for x in items] if mode in ("bool", "verdict") else [None]
    return all(p is not None for p in ps) and _is_verdict_literal_values(
        [v for p in ps if p for v in p], bool_only=mode == "bool"
    )


def _nn(b: Any) -> list[Any]:
    return (
        [x for x in b if isinstance(x, Mapping) and x.get("type") != "null"]
        if isinstance(b, list)
        else []
    )


def _lit_vals(tp: Any, seen: frozenset[int] = frozenset(), root: Any = None) -> list[Any] | None:
    if isinstance(tp, Mapping):
        if id(tp) in seen:
            return None
        ns = seen | {id(tp)}
        if t := _deref(tp, root):
            return _lit_vals(t, ns, root)
        if "const" in tp or isinstance(tp.get("enum"), list):
            return [tp["const"]] if "const" in tp else tp["enum"]
        if (ao := _nn(tp.get("allOf"))) and (
            ap := [p for b in ao if (p := _lit_vals(b, ns, root)) is not None]
        ):
            return [v for v in ap[0] if all(v in p for p in ap[1:])] or None
        if not (br := _nn(tp.get("anyOf") or tp.get("oneOf"))):
            return None
        parts = [_lit_vals(b, ns, root) for b in br]
    elif isinstance(tp, ast.AST):
        if (ps := _ast_non_none_union(tp)) is not None:
            parts = [_lit_vals(p) for p in ps]
        elif isinstance(tp, ast.Subscript) and (sub := _ast_subscript(tp))[0] in _AST_WRAPPERS:
            return _lit_vals(sub[1][0]) if sub[1] else None
        elif isinstance(tp, ast.Subscript) and sub[0] == "Literal":
            vs = [e.value for e in sub[1] if isinstance(e, ast.Constant)]
            return vs if len(vs) == len(sub[1]) > 0 else None
        else:
            return None
    elif (
        uw := _unwrap_alias(tp := tp.__forward_arg__ if isinstance(tp, ForwardRef) else tp)
    ) is not None:
        return None if id(tp) in seen else _lit_vals(uw, seen | {id(tp)})
    elif isinstance(tp, str):
        try:
            return _lit_vals(ast.parse(tp, mode="eval").body) if tp.strip() else None
        except SyntaxError:
            return None
    elif isinstance(tp, type) and issubclass(tp, enum.Enum):
        return [m.value for m in tp]
    elif isinstance(tp, type) and issubclass(tp, RootModel) and tp is not RootModel:
        rf = None if id(tp) in seen else tp.model_fields.get("root")
        return _lit_vals(rf.annotation, seen | {id(tp)}) if rf is not None else None
    elif (o := get_origin(tp)) in _WRAPPER_ORIGINS:
        return _lit_vals(a[0], seen) if (a := get_args(tp)) else None
    elif o is Literal:
        return list(get_args(tp))
    elif o in (Union, types.UnionType):
        parts = [_lit_vals(a, seen) for a in get_args(tp) if a is not type(None)]
    else:
        return None
    return (
        [v for p in parts if p for v in p] if parts and all(p is not None for p in parts) else None
    )


def _is_bool_str_pair(items: Sequence[Any], fn: Callable[[Any, str], bool]) -> bool:
    return (
        len(items) == 2 and any(fn(x, "bool") for x in items) and any(fn(x, "str") for x in items)
    )


def _is_pair_or_all_verdict(
    items: Sequence[Any], fn: Callable[[Any, str], bool], *, allow_ellipsis: bool = False
) -> bool:
    ne = [x for x in items if not (allow_ellipsis and x is Ellipsis)]
    return bool(ne) and (
        all(fn(x, "verdict") for x in ne)
        or (len(ne) == len(items) == 2 and _is_bool_str_pair(ne, fn))
    )


def _ast_subscript(node: ast.Subscript) -> tuple[str, list[ast.AST]]:
    v = node.value
    base = v.id if isinstance(v, ast.Name) else (v.attr if isinstance(v, ast.Attribute) else "")
    return base, (list(node.slice.elts) if isinstance(node.slice, ast.Tuple) else [node.slice])


def _ast_non_none_union(node: ast.AST) -> list[ast.AST] | None:
    raw: list[ast.AST] = []
    if isinstance(node, ast.Subscript) and (sub := _ast_subscript(node))[0] == "Union":
        raw = sub[1]
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        stack: list[ast.AST] = [node]
        while stack:
            cur = stack.pop()
            if isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.BitOr):
                stack.extend((cur.right, cur.left))
            elif isinstance(cur, ast.Subscript) and (s := _ast_subscript(cur))[0] == "Union":
                stack.extend(reversed(s[1]))
            else:
                raw.append(cur)
    else:
        return None
    return [
        e
        for e in raw
        if not (isinstance(e, ast.Constant) and e.value is None)
        and not (isinstance(e, ast.Name) and e.id == "None")
    ]


def _unwrap_alias(tp: Any) -> Any | None:
    tat = getattr(typing, "TypeAliasType", None)
    if tat and isinstance(tp, tat):
        return tp.__value__
    return (
        tp.__supertype__
        if callable(tp) and "__supertype__" in getattr(tp, "__dict__", ())
        else None
    )


def _strip_direct_click(m: re.Match[str]) -> str:
    inner = m.group("inner").strip()
    ws = inner.lower().split()
    bad = len(inner) > _MAX_UI_LABEL_LEN or (len(ws) > 1 and _DIRECT_CLICK_FORBIDDEN & set(ws))
    return m.group(0) if bad else m.group("prefix")


def _pattern_is_verdict(pat: str) -> bool:
    s = re.sub(
        r"^\^(?:\\s\*|\s*)|(?:\\s\*|\s*)\$$",
        "",
        re.sub(r"^(?:\(\?[a-zA-Z-]+\))+", "", pat.strip()).strip(),
    ).strip()
    while s.startswith("(") and s.endswith(")"):
        inner, depth = (s[3:-1] if s.startswith("(?:") else s[1:-1]), 0
        for ch in inner:
            depth += (ch == "(") - (ch == ")")
            if depth < 0:
                break
        if depth != 0:
            break
        s = inner.strip()
    return {p.strip().lower() for p in s.split("|") if p.strip()} in _VERDICT_LITERAL_PAIRS


def _ast_matches(node: ast.AST, mode: str) -> bool:
    if mode in ("bool", "str") and isinstance(node, ast.Name):
        return node.id == mode
    if (mode == "verdict" and _ast_matches(node, "bool")) or (
        mode == "top" and _ast_matches(node, "verdict")
    ):
        return True
    if (ps := _ast_non_none_union(node)) is not None:
        return bool(ps) and (
            all(_ast_matches(p, mode) for p in ps)
            or _lit_union(ps, _lit_vals, mode)
            or (mode == "top" and _is_bool_str_pair(ps, _ast_matches))
        )
    if not isinstance(node, ast.Subscript):
        return False
    base, elts = _ast_subscript(node)
    if base in _AST_WRAPPERS:
        return bool(elts) and _ast_matches(elts[0], mode)
    if base == "Literal" and mode in ("bool", "verdict"):
        return _lit_union([node], _lit_vals, mode)
    if mode == "verdict" and base in _AST_BOOL_MAPPINGS:
        return len(elts) == 2 and _ast_matches(elts[1], "verdict")
    if mode != "top":
        return False
    if base in ("tuple", "Tuple"):
        ne: list[Any] = [
            Ellipsis if isinstance(e, ast.Constant) and e.value is Ellipsis else e for e in elts
        ]
        return _is_pair_or_all_verdict(ne, _ast_matches, allow_ellipsis=True)
    return (
        base in _AST_BOOL_CONTAINERS
        and bool(elts)
        and all(_ast_matches(e, "verdict") for e in elts)
    )


def _type_matches(tp: Any, mode: str, visited: frozenset[int] = frozenset()) -> bool:
    tp = tp.__forward_arg__ if isinstance(tp, ForwardRef) else tp
    if (uw := _unwrap_alias(tp)) is not None:
        return False if id(tp) in visited else _type_matches(uw, mode, visited | {id(tp)})
    if (mode == "bool" and tp is bool) or (mode == "str" and tp is str):
        return True
    if isinstance(tp, str):
        try:
            return bool(tp.strip()) and _ast_matches(ast.parse(tp, mode="eval").body, mode)
        except SyntaxError:
            return False
    if mode == "verdict" and _type_matches(tp, "bool", visited):
        return True
    if mode == "top" and _type_matches(tp, "verdict", visited):
        return True
    if mode == "verdict" and isinstance(tp, type) and issubclass(tp, enum.Enum):
        return _is_verdict_literal_values([m.value for m in tp])
    if isinstance(tp, type) and issubclass(tp, RootModel) and tp is not RootModel:
        rf = None if id(tp) in visited else tp.model_fields.get("root")
        return rf is not None and _type_matches(rf.annotation, mode, visited | {id(tp)})
    origin, args = get_origin(tp), get_args(tp)
    if origin in _WRAPPER_ORIGINS:
        return bool(args) and _type_matches(args[0], mode, visited)
    if origin in (Union, types.UnionType):
        nn = [a for a in args if a is not type(None)]
        return bool(nn) and (
            all(_type_matches(a, mode, visited) for a in nn)
            or _lit_union(nn, lambda x: _lit_vals(x, visited), mode)
            or (mode == "top" and _is_bool_str_pair(nn, lambda x, m: _type_matches(x, m, visited)))
        )
    if origin is Literal and mode in ("bool", "verdict"):
        return _lit_union([tp], lambda x: _lit_vals(x, visited), mode)
    if mode == "verdict" and origin in (dict, _abc.Mapping, _abc.MutableMapping):
        return len(args) == 2 and _type_matches(args[1], "verdict", visited)
    if mode != "top":
        return False
    if origin is tuple:
        return _is_pair_or_all_verdict(
            args, lambda x, m: _type_matches(x, m, visited), allow_ellipsis=True
        )
    return (
        origin in _BOOL_CONTAINERS
        and bool(ca := [a for a in args if a is not Ellipsis])
        and all(_type_matches(a, "verdict", visited) for a in ca)
    )


def _first(items: _abc.Iterable[Any], fn: Callable[[Any], str | None]) -> str | None:
    return next((r for x in items if (r := fn(x)) is not None), None)


def _meta_hit(text: Any, kind: str = "description") -> str | None:
    if isinstance(text, Mapping):
        return _meta_hit(text.get("description")) or _meta_hit(text.get("title"), "title")
    r = _match_prompt_verdict(text) if isinstance(text, str) else None
    return f"schema_verdict_{kind}:{r}" if r else None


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
        return _meta_hit(obj) or _first(
            (v for v in obj.values() if isinstance(v, Mapping)), lambda v: _inspect_meta(v, visited)
        )
    return None


def _deref(sub: Mapping[str, Any], root: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    ref = sub.get("$ref")
    if not (root and isinstance(ref, str) and (ref == "#" or ref.startswith("#/"))):
        return None
    cur: Any = root
    for raw in () if ref == "#" else ref[2:].split("/"):
        part = raw.replace("~1", "/").replace("~0", "~")
        if not isinstance(cur, Mapping) or part not in cur:
            return None
        cur = cur[part]
    return cur if isinstance(cur, Mapping) else None


def _json_is_scalar(sub: Mapping[str, Any], target: str, root: Any = None, _seen: Any = ()) -> bool:
    if id(sub) in _seen:
        return False
    seen, tgt = (*_seen, id(sub)), {"bool": "boolean", "str": "string"}.get(target, target)
    if t := _deref(sub, root):
        return _json_is_scalar(t, tgt, root, seen)
    rt, el = sub.get("type"), sub.get("enum")
    ok_rt = rt == tgt or (
        isinstance(rt, list) and (n := [x for x in rt if x != "null"]) and all(x == tgt for x in n)
    )
    ok_b = tgt == "boolean" and (
        isinstance(sub.get("const"), bool)
        or (el and isinstance(el, list) and all(isinstance(v, bool) for v in el))
    )
    return bool(ok_rt or ok_b) or any(
        (n := _nn(sub.get(k))) and all(_json_is_scalar(b, tgt, root, seen) for b in n)
        for k in ("anyOf", "oneOf")
    )


def _json_is_verdict(
    sub: Mapping[str, Any],
    root: Any = None,
    _seen: Any = (),
    *,
    allow_top: bool = False,
    in_verdict: bool = False,
) -> bool:
    if id(sub) in _seen:
        return False
    seen = (*_seen, id(sub))
    if t := _deref(sub, root):
        return _json_is_verdict(t, root, seen, allow_top=allow_top, in_verdict=in_verdict)
    ev, rt, it, ps, pat = (sub.get(k) for k in ("enum", "type", "items", "properties", "pattern"))
    sc = lambda m, k: _json_is_scalar(m, k, root, seen)  # noqa: E731
    jv = lambda m: _json_is_verdict(m, root, seen)  # noqa: E731
    if (
        _json_is_scalar(sub, "boolean", root, _seen)
        or (isinstance(ev, list) and _is_verdict_literal_values(ev))
        or (isinstance(pat, str) and _pattern_is_verdict(pat))
    ):
        return True
    pm, pp = (ps if isinstance(ps, Mapping) else {}), sub.get("patternProperties")
    ap_ok = in_verdict or all(_norm(str(k)) in _AUX_OR_V for k in pm)
    extra = (*(pp.values() if isinstance(pp, Mapping) else ()), sub.get("additionalProperties"))
    if ap_ok and any(isinstance(v, Mapping) and jv(v) for v in extra):
        return True
    if allow_top and (
        (isinstance(rt, list) and {x for x in rt if x != "null"} == {"boolean", "string"})
        or (isinstance(it, Mapping) and jv(it))
    ):
        return True
    if allow_top and any(
        isinstance((lv := sub.get(lk)), list)
        and all(isinstance(i, Mapping) for i in lv)
        and _is_pair_or_all_verdict(lv, lambda m, k: jv(m) if k == "verdict" else sc(m, k))
        for lk in ("prefixItems", "items")
    ):
        return True
    for k in ("anyOf", "oneOf", "allOf"):
        if n := _nn(sub.get(k)):
            ok = [
                _json_is_verdict(b, root, seen, allow_top=allow_top, in_verdict=in_verdict)
                for b in n
            ]
            if (any(ok) if k == "allOf" else all(ok)) or (
                k != "allOf"
                and (
                    _lit_union(n, lambda b: _lit_vals(b, frozenset(seen), root), "verdict")
                    or (allow_top and _is_bool_str_pair(n, sc))
                )
            ):
                return True
    return False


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
    if found := _meta_hit(schema):
        return found
    if (t := _deref(schema, root)) and (
        found := _inspect_json(t, visited, is_top_level=is_top_level, root_schema=root)
    ):
        return found
    if is_top_level and _json_is_verdict(schema, root, allow_top=True):
        return "schema_bare_bool"

    def scan(s: Any, top: bool = False) -> str | None:
        return (
            _inspect_json(s, visited, is_top_level=top, root_schema=root)
            if isinstance(s, Mapping)
            else None
        )

    if isinstance((props := schema.get("properties")), Mapping):
        v_names = _verdict_field_names([k for k in props if isinstance(k, str)])
        for name, prop in props.items():
            if not isinstance(prop, Mapping):
                continue
            n = _norm(name) if isinstance(name, str) else ""
            pat = prop.get("pattern")
            v_ok = _json_is_verdict(prop, root, allow_top=True, in_verdict=n in v_names)
            e_ok = (isinstance(pat, str) and _pattern_is_verdict(pat)) or (
                v_ok and not _json_is_scalar(prop, "boolean", root)
            )
            if (n in v_names and v_ok) or (n in (v_names | _VERDICT_ENUM_FIELDS) and e_ok):
                return f"schema_verdict_field:{name}"
            if found := scan(prop):
                return found
    for k in _JK:
        v = schema.get(k)
        if isinstance(v, list) and (found := _first(v, scan)):
            return found
        if isinstance(v, Mapping) and (
            found := _first((v,) if k in ("items", "additionalProperties") else v.values(), scan)
        ):
            return found
    for k in ("anyOf", "oneOf", "allOf"):
        if (br := _nn(schema.get(k))) and (
            found := _first(br, lambda b: scan(b, is_top_level and len(br) == 1))
        ):
            return found
    return None


def _alias_names(obj: Any) -> list[str]:
    if isinstance(obj, str) and obj:
        return [obj]
    for a in ("choices", "path"):
        if isinstance((s := getattr(obj, a, None)), Sequence) and not isinstance(s, (str, bytes)):
            return (
                [n for i in s for n in _alias_names(i)]
                if a == "choices"
                else [i for i in s if isinstance(i, str) and i]
            )
    return []


def _has_verdict_pattern(items: _abc.Iterable[Any]) -> bool:
    return any(
        (isinstance(p := getattr(m, "pattern", None), str) and _pattern_is_verdict(p))
        or (isinstance(d := getattr(m, "metadata", None), list) and _has_verdict_pattern(d))
        for m in items
    )


def _field_hit(
    name: str, ann: Any, v_names: frozenset[str], *, has_ann: bool = True, has_pat: bool = False
) -> bool:
    n = _norm(name)
    if n in v_names and (not has_ann or _type_matches(ann, "top")):
        return True
    if n not in (v_names | _VERDICT_ENUM_FIELDS):
        return False
    uw = get_args(ann) if get_origin(ann) in (Union, types.UnionType) else (ann,)
    hp = has_pat or any(
        get_origin(a) is Annotated and _has_verdict_pattern(get_args(a)[1:]) for a in uw
    )
    return hp or (has_ann and _type_matches(ann, "top") and not _type_matches(ann, "bool"))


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
        if (rf := tp.model_fields.get("root")) is None:
            return None
        return _inspect_meta(rf, visited) or _inspect_schema(
            rf.annotation, visited, is_top_level=is_top_level
        )
    aliases = ("alias", "validation_alias", "serialization_alias")
    names_map = {
        fn: tuple(
            dict.fromkeys([fn, *(n for a in aliases for n in _alias_names(getattr(fi, a, None)))])
        )
        for fn, fi in tp.model_fields.items()
    }
    has_domain = len(names_map) > 1 and any(
        all(_norm(c) not in _AUX_OR_V for c in cs) for cs in names_map.values()
    )
    v_names = _EXPLICIT_VERDICT_BOOLS if has_domain else _ALL_VERDICT_BOOLS
    for fn, fi in tp.model_fields.items():
        if found := _inspect_meta(fi, visited):
            return found
        hp = _has_verdict_pattern(fi.metadata or ())
        if hit := next(
            (c for c in names_map[fn] if _field_hit(c, fi.annotation, v_names, has_pat=hp)), None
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
    if (uw := _unwrap_alias(tp)) is not None:
        if id(tp) in visited:
            return None
        visited.add(id(tp))
        return _inspect_schema(uw, visited, is_top_level=is_top_level)
    if is_top_level and _type_matches(tp, "top"):
        return "schema_bare_bool"
    if isinstance(tp, (str, ForwardRef)):
        return None
    if (is_t := isinstance(tp, type)) and issubclass(tp, BaseModel):
        return _inspect_model(tp, visited, is_top_level=is_top_level)
    is_dc = is_t and dataclasses.is_dataclass(tp)
    is_nt = is_t and issubclass(tp, tuple) and isinstance(getattr(tp, "_fields", None), tuple)
    is_td = typing.is_typeddict(tp) or (
        is_t
        and issubclass(tp, dict)
        and isinstance(getattr(tp, "__required_keys__", None), frozenset)
    )
    if is_td or is_dc or is_nt:
        if id(tp) in visited:
            return None
        visited.add(id(tp))
        try:
            hints = typing.get_type_hints(tp, include_extras=True)
        except Exception:
            raw = getattr(tp, "__annotations__", None)
            hints = dict(raw) if isinstance(raw, Mapping) else {}
        items = (
            [(f.name, hints.get(f.name, f.type), f.metadata) for f in dataclasses.fields(tp)]
            if is_dc
            else [(n, hints.get(n), None) for n in (tp._fields if is_nt else hints)]
        )
        v_names = _verdict_field_names([n for n, _, _ in items])
        for name, ann, meta in items:
            if found := _meta_hit(meta):
                return found
            if _field_hit(name, ann, v_names, has_ann=is_dc or bool(hints)):
                return f"schema_verdict_field:{name}"
            if nested := _inspect_schema(ann, visited):
                return nested
        return None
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
    safe = prompt if isinstance(prompt, str) else ""
    rule, suggestion = _match_prompt_verdict(safe), _PROMPT_SUGGESTION
    if rule is None and schema is not None:
        rule = _inspect_schema(schema, visited=set(), is_top_level=True)
        suggestion = _SCHEMA_SUGGESTION
    if rule is None:
        return None
    excerpt = " ".join(redact_inline_secrets(redact_url(safe)).split())
    excerpt = excerpt if len(excerpt) <= 120 else f"{excerpt[:117]}..."
    kw: dict[str, Any] = {
        "entrypoint": entrypoint,
        "matched_rule": rule,
        "prompt_excerpt": excerpt,
        "suggestion": suggestion,
    }
    event = OracleGuardEvent(**kw, mode="warn" if mode == "warn" else "strict")
    if on_violation is not None:
        on_violation(event)
    if mode != "warn":
        raise AIOracleForbiddenError(**kw)
    warnings.warn(
        f"Zero-Trust Oracle Guard warning on `{entrypoint}` (rule={rule})."
        f"{f' Prompt excerpt: {excerpt!r}.' if excerpt else ''} Suggestion: {suggestion}",
        UserWarning,
        stacklevel=3,
    )
    return event
