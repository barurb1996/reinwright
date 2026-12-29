"""Runtime Zero-Trust AI Oracle Guard ("AI Drives & Probes, Human Judges")."""

from __future__ import annotations

import ast
import collections.abc as _abc
import dataclasses
import enum
import functools
import re
import types
import typing
import warnings
from collections.abc import Callable, Mapping, Sequence
from typing import Annotated, Any, ForwardRef, Literal, Union, get_args, get_origin

from pydantic import BaseModel, RootModel
from pydantic.fields import FieldInfo

from reinwright.exceptions import AIOracleForbiddenError
from reinwright.redaction import redact_inline_secrets, redact_url
from reinwright.types import OracleGuardEvent

OracleGuardMode = Literal["strict", "warn", "off"]
_MAX_UI_LABEL_LEN = 40


def _rx(pattern: str, flags: int = re.IGNORECASE) -> re.Pattern[str]:
    return re.compile(pattern, flags)


_UI_NOUN = r"(?:button|btn|link|tab|label(?:ed|led)?|option|menu(?:item)?|field|input|checkbox|radio|switch|icon|item|heading|header|text|badge|chip|pill|tooltip|placeholder|banner|toast|modal|dialog|alert|notice|card|section|panel|message|title|page|screen|popup|popover|dropdown|combobox|listbox|select|filter|picker|control|przycisk|baner|komunikat|etykiet[aęy])"
_UI_ACTION = r"(?:click(?:ing|ed)?|press(?:ing)?|tap(?:ping)?|select(?:ing)?|choose|choosing|pick(?:ing)?|hover(?:ing)?|focus(?:ing)?|open(?:ing)?|read(?:ing)?|dismiss(?:ing)?|close|closing|locate|locating|find(?:ing)?|uncheck(?:ing)?|toggle|toggling|fill(?:ing)?(?:\s+(?:in|out))?|typ(?:e|ing)(?:\s+in(?:to)?)?|enter(?:ing)?(?:\s+in(?:to)?)?|navigat(?:e|ing)(?:\s+to)?|go(?:ing)?\s+to|visit(?:ing)?|scroll(?:ing)?(?:\s+to)?|follow(?:ing)?|switch(?:ing)?(?:\s+to)?|kliknij|naci[śs]nij|wybierz)"
_NON_VERDICT_MOD = r"(?!(?:verif(?:y|ying|ies)|assert(?:ing|s)?|check(?:ing|s)?|confirm(?:ing|s)?|validat(?:e|ing|es)|ensur(?:e|ing|es)|determin(?:e|ing|es)|judg(?:e|ing|es)|sprawd[źz]|potwierd[źz]|zweryfikuj|oce[ńn])\b)[A-Za-z0-9_-]+"
_QUOTES = (
    r'"(?P<inner>(?:\\.|[^"\\])*)"',
    r"(?<!\w)'(?P<inner>(?:\\.|(?<=\w)'(?=\w)|[^'\\])*)'(?!\w)",
)
_PC, _SC = (
    rf"(?:\s*[:=]\s*|\s+(?:{_NON_VERDICT_MOD}\s+){{0,4}})",
    rf"\s+(?:{_NON_VERDICT_MOD}\s+){{0,2}}{_UI_NOUN}\b",
)
_UI_PREFIX_QUOTED_RES = tuple(
    _rx(rf"(?P<prefix>\b(?:{_UI_ACTION}|{_UI_NOUN}){_PC}){q}") for q in _QUOTES
)
_UI_SUFFIX_QUOTED_RES = tuple(_rx(rf"{q}(?P<suffix>{_SC})") for q in _QUOTES)
_UNQUOTED_UI_LABEL_RE = _rx(
    rf"(?P<prefix>\b{_UI_ACTION}\s+(?:the|a|an)\s+(?:(?:blue|green|red|primary|secondary|top|bottom|left|right|main|next|first|last)\s+){{0,2}})(?P<inner>(?:(?!(?:that|if|whether|czy|[żz]e)\b)[A-Za-z0-9'_-]+\s+){{1,4}})(?P<suffix>{_UI_NOUN}\b)"
)
_UNQUOTED_SELECT_FROM_UI_RE = _rx(
    rf"(?P<prefix>\b(?:select(?:ing)?|choose|choosing|pick(?:ing)?|click(?:ing)?|tap(?:ping)?|press(?:ing)?|filter(?:ing)?\s+by)\s+)(?P<inner>(?:(?!(?:that|if|whether|from|in|into|on|and|then|verif(?:y|ying|ies)|assert(?:ing|s)?|judg(?:e|ing|es)|validat(?:e|ing|es))\b)[^\s,.;:!?]+\s+){{1,4}})(?P<suffix>(?:from|in|into|on)\s+(?:the|a|an)\s+(?:[A-Za-z0-9_-]+\s+){{0,3}}{_UI_NOUN}\b)"
)
_DIRECT_UI_CLICK_RE = _rx(
    r"(?P<prefix>\b(?:click(?:ing|ed)?|press(?:ing)?|tap(?:ping)?|hover(?:ing)?(?:\s+over)?|focus(?:ing)?(?:\s+on)?)\s+)(?P<inner>(?!(?:that|if|whether|to|the|a|an|and|then|or)\b)[A-Za-z0-9_-]+(?:\s+(?!(?:that|if|whether|and|then|or|to)\b)[A-Za-z0-9_-]+){0,2})(?=\s*(?:$|[.,;!?)])|\s+(?:and|then)\b)"
)
_SAFE_UI_STRIP_RES = (
    _rx(
        r"\b(?:click(?:ing|ed)?|press(?:ing)?|tap(?:ping)?|follow(?:ing)?|open(?:ing)?|select(?:ing)?)\s+(?:the|a|an)\s+(?:[A-Za-z0-9_-]+\s+){0,2}(?:link|button|btn|option|item|url|cta)\s+to\s+verif(?:y|ying)\s+(?:(?:your|my|the|their|user(?:'s)?)\s+)?(?:account|email(?:\s+address)?|phone(?:\s+number)?|identity|address|number|code|profile|registration|membership)\b"
    ),
    _rx(
        r"\bverif(?:y|ying)\s+(?:(?:(?:the|your|my|this|that)\s+)?(?:(?:2fa|mfa|otp|sms|verification|email|phone|identity|account|security)\s+(?:code|token|pin|step|link)\b|(?:2fa|mfa|otp|sms)\b(?!\s+(?:code|token|pin|step|link)\b))|(?:your|my)\s+(?:(?:shipping|billing|mailing|delivery|home|work)\s+)?(?:address|email|phone|identity|account|profile|details|info(?:rmation)?)\b)(?!(?:\s+(?:is|are|was|were|be|being|been|has|have|had|must|should|shall|will|would|can|could|may|might|shows?|displays?|contains?|equals?|matches?|exists?|appears?|renders?|works?|worked|loads?|loaded|returns?|returned|succeed(?:s|ed)?|pass(?:es|ed)?|fail(?:s|ed)?|changed|updated)\b|\s*(?:==|!=|>=|<=|=|>|<)))"
    ),
    _rx(
        r"\b(?:(?:check(?:ing|s)?\s+(?:if|whether)|ensur(?:e|ing|es)\s+that)\s+(?:(?:a|an|the|any)\s+)?(?:[A-Za-z0-9_-]+\s+){0,3}(?:modal|dialog|popup|popover|banner|toast|cookie|overlay|alert|notice|drawer|prompt|tooltip|sidebar|menu|panel|accordion|section|dropdown|checkbox|toggle|switch|tab|form)\s+(?:(?:currently|already|still)\s+)?(?:is\s+(?:not\s+)?(?:open|closed|collapsed|expanded|visible|hidden|shown|checked|unchecked|enabled|disabled|selected|displayed|present|there|empty|filled|showing|gone|dismissed|removed|disappeared)|has\s+(?:closed|dismissed|disappeared)|appears?|pops?\s+up)\s+and\s+(?:close|dismiss|click|accept|reject|decline|skip|hide|cancel|expand|collapse|open|uncheck|toggle|select|enable|disable|submit|continue|proceed|save|fill|type)|confirm(?:ing|s)?\s+that\s+(?:(?:a|an|the|any)\s+)?(?:[A-Za-z0-9_-]+\s+){0,3}(?:modal|dialog|popup|popover|banner|toast|cookie|overlay|alert|notice|drawer|prompt|tooltip|sidebar|menu|panel|accordion|section|dropdown|checkbox|toggle|switch|tab|form)\s+(?:is\s+|has\s+)?(?:gone|closed|dismissed|hidden|removed|disappeared)\s+before\s+(?:click(?:ing)?|press(?:ing)?|tap(?:ping)?|continu(?:e|ing)|submit(?:ting)?|open(?:ing)?|fill(?:ing)?))\b"
    ),
    _rx(r"https?://\S+"),
    _rx(r"(?<!\w)/[A-Za-z0-9._~%-]+(?:/[A-Za-z0-9._~%-]*)*(?:\?[^\s)'\"]*)?(?:#[^\s)'\"]*)?"),
)
_DIRECT_CLICK_FORBIDDEN = frozenset(
    {"verify", "verifying", "verifies", "assert", "asserting", "asserts", "confirm", "confirming"}
    | {"confirms", "validate", "validating", "validates", "check", "checking", "checks", "judge"}
    | {"judging", "judges", "pass", "passed", "passes", "passing", "fail", "failed", "fails"}
    | {"failing", "succeeded", "valid", "invalid", "visible", "present", "matches"}
)
_BOOL_CONTAINERS = frozenset(
    {list, set, frozenset, Sequence, _abc.MutableSequence, _abc.Collection}
) | {_abc.Iterable, _abc.Set, _abc.MutableSet}
_AST_BOOL_CONTAINERS = frozenset(
    {"list", "List", "set", "Set", "frozenset", "FrozenSet"}
) | frozenset({"Sequence", "MutableSequence", "Collection", "Iterable"})
_AST_BOOL_MAPPINGS = frozenset({"dict", "Dict", "Mapping", "MutableMapping"})
_WRAPPER_ORIGINS = frozenset({Annotated, typing.Required, typing.NotRequired})
_AST_WRAPPERS = frozenset({"Optional", "Required", "NotRequired", "Annotated", "RootModel"})
_DOTALL_RULES = frozenset({"prompt_verdict_phrase:did_succeed", "prompt_verdict_phrase:did_pass"})
_PROMPT_VERDICT_RULES = tuple(
    (name, _rx(pat, re.IGNORECASE | re.DOTALL if name in _DOTALL_RULES else re.IGNORECASE))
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
_VERDICT_LITERAL_PAIRS = (
    {frozenset({"pass", "fail"}), frozenset({"passed", "failed"}), frozenset({"yes", "no"})}
    | {frozenset({"true", "false"}), frozenset({"ok", "fail"}), frozenset({"ok", "error"})}
    | {frozenset({"valid", "invalid"}), frozenset({"pass", "fail", "error"})}
)
_PROMPT_SUGGESTION = "Keep AI prompts strictly observational or navigational (e.g. 'Complete checkout' or 'Extract the order summary fields'), then perform pass/fail checks deterministically with Python `assert` or `harness.expect_*()`."
_SCHEMA_SUGGESTION = "Do not ask the AI to return a pass/fail boolean or verdict schema. Extract typed factual fields (e.g. `order_id: str`, `total: float`, `in_stock: bool`) via `ai.read(..., Schema)` and judge pass/fail deterministically with Python `assert` or `harness.expect_*()`."


def _norm(name: str) -> str:
    return re.sub(
        r"([a-z0-9])([A-Z])", r"\1_\2", re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    ).lower()


def _verdict_field_names(names: Sequence[str]) -> frozenset[str]:
    if len(names) <= 1 or all(
        _norm(r) in (_ALL_VERDICT_BOOLS | _VERDICT_AUX_FIELDS) for r in names
    ):
        return _ALL_VERDICT_BOOLS
    return _EXPLICIT_VERDICT_BOOLS


def _match_short_ui(m: re.Match[str], tmpl: str) -> str:
    return (
        tmpl.format(**m.groupdict())
        if len(m.group("inner").strip()) <= _MAX_UI_LABEL_LEN
        else m.group(0)
    )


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
        cleaned = pat.sub(functools.partial(_match_short_ui, tmpl=tmpl), cleaned)
    cleaned = _DIRECT_UI_CLICK_RE.sub(_strip_direct_click, cleaned)
    for pat in _SAFE_UI_STRIP_RES:
        cleaned = pat.sub(" ", cleaned)
    return next((rule for rule, pat in _PROMPT_VERDICT_RULES if pat.search(cleaned)), None)


def _is_verdict_literal_values(values: Sequence[Any]) -> bool:
    nn = [v for v in values if v is not None]
    return bool(nn) and (
        all(isinstance(v, bool) for v in nn)
        or (
            all(isinstance(v, str) for v in nn)
            and {v.strip().lower() for v in nn} in _VERDICT_LITERAL_PAIRS
        )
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
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        stack: list[ast.AST] = [node]
        raw: list[ast.AST] = []
        while stack:
            cur = stack.pop()
            if isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.BitOr):
                stack.extend((cur.right, cur.left))
            else:
                raw.append(cur)
    elif isinstance(node, ast.Subscript) and (sub := _ast_subscript(node))[0] == "Union":
        raw = sub[1]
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
    if tat is not None and isinstance(tp, tat):
        return tp.__value__
    if callable(tp) and "__supertype__" in getattr(tp, "__dict__", ()):
        return tp.__supertype__
    return None


def _strip_direct_click(m: re.Match[str]) -> str:
    inner = m.group("inner").strip()
    words = inner.lower().split()
    if len(inner) > _MAX_UI_LABEL_LEN or (len(words) > 1 and _DIRECT_CLICK_FORBIDDEN & set(words)):
        return m.group(0)
    return m.group("prefix")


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
            or (mode == "top" and _is_bool_str_pair(ps, _ast_matches))
        )
    if not isinstance(node, ast.Subscript):
        return False
    base, elts = _ast_subscript(node)
    if base in _AST_WRAPPERS:
        return bool(elts) and _ast_matches(elts[0], mode)
    if base == "Literal" and mode in ("bool", "verdict"):
        vals = [e.value for e in elts if isinstance(e, ast.Constant)]
        return len(vals) == len(elts) > 0 and (
            all(isinstance(v, bool) for v in vals)
            if mode == "bool"
            else _is_verdict_literal_values(vals)
        )
    if mode == "verdict" and base in _AST_BOOL_MAPPINGS:
        return len(elts) == 2 and _ast_matches(elts[1], "verdict")
    if mode != "top":
        return False
    if base in ("tuple", "Tuple"):
        ne = [e for e in elts if not (isinstance(e, ast.Constant) and e.value is Ellipsis)]
        return (len(ne) == len(elts) and _is_pair_or_all_verdict(ne, _ast_matches)) or (
            bool(ne) and all(_ast_matches(e, "verdict") for e in ne)
        )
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
    if (mode == "verdict" and _type_matches(tp, "bool", visited)) or (
        mode == "top" and _type_matches(tp, "verdict", visited)
    ):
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
            or (mode == "top" and _is_bool_str_pair(nn, lambda x, m: _type_matches(x, m, visited)))
        )
    if origin is Literal and mode in ("bool", "verdict"):
        return bool(args) and (
            all(isinstance(a, bool) for a in args)
            if mode == "bool"
            else _is_verdict_literal_values(args)
        )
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
    if isinstance(text, str) and (r := _match_prompt_verdict(text)) is not None:
        return f"schema_verdict_{kind}:{r}"
    return None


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


def _resolve_json_ref(ref: str, root: Mapping[str, Any]) -> Mapping[str, Any] | None:
    if ref == "#" or not ref.startswith("#/"):
        return root if ref == "#" else None
    cur: Any = root
    for raw in ref[2:].split("/"):
        part = raw.replace("~1", "/").replace("~0", "~")
        if not isinstance(cur, Mapping) or part not in cur:
            return None
        cur = cur[part]
    return cur if isinstance(cur, Mapping) else None


def _json_is_scalar(sub: Mapping[str, Any], target: str) -> bool:
    rt, el = sub.get("type"), sub.get("enum")
    if rt == target or (
        isinstance(rt, list)
        and bool(nn := [t for t in rt if t != "null"])
        and all(t == target for t in nn)
    ):
        return True
    if target == "boolean" and (
        isinstance(sub.get("const"), bool)
        or (isinstance(el, list) and bool(el) and all(isinstance(v, bool) for v in el))
    ):
        return True
    return any(
        isinstance((br := sub.get(k)), list)
        and bool(nn := [b for b in br if isinstance(b, Mapping) and b.get("type") != "null"])
        and all(_json_is_scalar(b, target) for b in nn)
        for k in ("anyOf", "oneOf")
    )


def _json_is_verdict(
    sub: Mapping[str, Any],
    root: Mapping[str, Any] | None = None,
    _seen: frozenset[int] = frozenset(),
    *,
    allow_top: bool = False,
) -> bool:
    if id(sub) in _seen:
        return False
    seen = _seen | {id(sub)}
    ref = sub.get("$ref")
    if root is not None and isinstance(ref, str) and (t := _resolve_json_ref(ref, root)):
        return _json_is_verdict(t, root, seen, allow_top=allow_top)
    ev = sub.get("enum")
    if _json_is_scalar(sub, "boolean") or (isinstance(ev, list) and _is_verdict_literal_values(ev)):
        return True
    rt, items = sub.get("type"), sub.get("items")
    if (
        allow_top
        and isinstance(rt, list)
        and {t for t in rt if t != "null"} == {"boolean", "string"}
    ):
        return True
    if allow_top and isinstance(items, Mapping) and _json_is_verdict(items, root, seen):
        return True
    for k in ("anyOf", "oneOf", "allOf"):
        br = sub.get(k)
        nn = (
            [b for b in br if isinstance(b, Mapping) and b.get("type") != "null"]
            if isinstance(br, list)
            else []
        )
        if not nn:
            continue
        verdicts = [_json_is_verdict(b, root, seen, allow_top=allow_top) for b in nn]
        if any(verdicts) if k == "allOf" else all(verdicts):
            return True
        if (
            k != "allOf"
            and allow_top
            and _is_bool_str_pair(
                nn, lambda b, m: _json_is_scalar(b, "boolean" if m == "bool" else "string")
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
    if found := _meta_hit(schema.get("description")) or _meta_hit(schema.get("title"), "title"):
        return found
    ref = schema.get("$ref")
    if (
        isinstance(ref, str)
        and (t := _resolve_json_ref(ref, root))
        and (found := _inspect_json(t, visited, is_top_level=is_top_level, root_schema=root))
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

    props = schema.get("properties")
    if isinstance(props, Mapping):
        v_names = _verdict_field_names([k for k in props if isinstance(k, str)])
        for name, prop in props.items():
            if not isinstance(prop, Mapping):
                continue
            n = _norm(name) if isinstance(name, str) else ""
            pat = prop.get("pattern")
            v_ok = _json_is_verdict(prop, root, allow_top=True)
            e_ok = (isinstance(pat, str) and _pattern_is_verdict(pat)) or (
                v_ok and not _json_is_scalar(prop, "boolean")
            )
            if (n in v_names and v_ok) or (n in _VERDICT_ENUM_FIELDS and e_ok):
                return f"schema_verdict_field:{name}"
            if found := scan(prop):
                return found
    for lk in ("prefixItems", "items"):
        if isinstance((val := schema.get(lk)), list):
            ok_pair = (
                is_top_level
                and all(isinstance(i, Mapping) for i in val)
                and _is_pair_or_all_verdict(
                    val,
                    lambda m, k: (
                        _json_is_verdict(m, root)
                        if k == "verdict"
                        else _json_is_scalar(m, "boolean" if k == "bool" else "string")
                    ),
                )
            )
            if ok_pair:
                return "schema_bare_bool"
            if found := _first(val, scan):
                return found
    for sk, top in (("items", is_top_level), ("additionalProperties", is_top_level and not props)):
        if isinstance((val := schema.get(sk)), Mapping) and (
            found := "schema_bare_bool" if top and _json_is_verdict(val, root) else scan(val)
        ):
            return found
    for k in ("anyOf", "oneOf", "allOf"):
        if isinstance((br := schema.get(k)), list):
            nn = [b for b in br if isinstance(b, Mapping) and b.get("type") != "null"]
            for b in nn:
                if found := scan(b, is_top_level and len(nn) == 1):
                    return found
    defs = (d for k in ("$defs", "definitions") if isinstance((d := schema.get(k)), Mapping))
    return _first(defs, lambda d: _first(d.values(), scan))


def _alias_names(obj: Any) -> list[str]:
    if isinstance(obj, str) and obj:
        return [obj]
    for attr in ("choices", "path"):
        seq = getattr(obj, attr, None)
        if isinstance(seq, Sequence) and not isinstance(seq, (str, bytes)):
            return (
                [n for i in seq for n in _alias_names(i)]
                if attr == "choices"
                else [i for i in seq if isinstance(i, str) and i]
            )
    return []


def _field_hit(
    name: str, ann: Any, v_names: frozenset[str], *, has_ann: bool = True, has_pat: bool = False
) -> bool:
    n = _norm(name)
    if n in v_names and (not has_ann or _type_matches(ann, "top")):
        return True
    non_bool = has_ann and _type_matches(ann, "top") and not _type_matches(ann, "bool")
    return n in (v_names | _VERDICT_ENUM_FIELDS) and (has_pat or non_bool)


def _inspect_fields(
    fields: Sequence[tuple[str, Any, Mapping[str, Any] | None]],
    visited: set[int],
    *,
    has_ann: bool = True,
) -> str | None:
    v_names = _verdict_field_names([n for n, _, _ in fields])
    for name, ann, meta in fields:
        if isinstance(meta, Mapping) and (
            found := _meta_hit(meta.get("description")) or _meta_hit(meta.get("title"), "title")
        ):
            return found
        if _field_hit(name, ann, v_names, has_ann=has_ann):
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
    aliases = ("alias", "validation_alias", "serialization_alias")
    names_map = {
        fn: tuple(
            dict.fromkeys([fn, *(n for a in aliases for n in _alias_names(getattr(fi, a, None)))])
        )
        for fn, fi in tp.model_fields.items()
    }
    allowed_non_domain = _ALL_VERDICT_BOOLS | _VERDICT_AUX_FIELDS
    has_domain = len(names_map) > 1 and any(
        all(_norm(c) not in allowed_non_domain for c in cs) for cs in names_map.values()
    )
    v_names = _EXPLICIT_VERDICT_BOOLS if has_domain else _ALL_VERDICT_BOOLS
    for fn, fi in tp.model_fields.items():
        if found := _inspect_meta(fi, visited):
            return found
        hp = any(
            isinstance((p := getattr(m, "pattern", None)), str) and _pattern_is_verdict(p)
            for m in (getattr(fi, "metadata", ()) or ())
        )
        for cand in names_map[fn]:
            if _field_hit(cand, fi.annotation, v_names, has_pat=hp):
                return f"schema_verdict_field:{cand}"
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
    if isinstance(tp, type) and issubclass(tp, BaseModel):
        return _inspect_model(tp, visited, is_top_level=is_top_level)
    is_dc = dataclasses.is_dataclass(tp) and isinstance(tp, type)
    is_nt = (
        isinstance(tp, type)
        and issubclass(tp, tuple)
        and isinstance(getattr(tp, "_fields", None), tuple)
    )
    is_td = typing.is_typeddict(tp) or (
        isinstance(tp, type)
        and issubclass(tp, dict)
        and isinstance(getattr(tp, "__total__", None), bool)
        and isinstance(getattr(tp, "__required_keys__", None), frozenset)
    )
    if is_td or is_dc or is_nt:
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
        items = (
            [(f.name, hints.get(f.name, f.type), f.metadata) for f in dataclasses.fields(tp)]
            if is_dc
            else [(n, hints.get(n), None) for n in (tp._fields if is_nt else hints)]
        )
        return _inspect_fields(items, visited, has_ann=is_dc or bool(hints))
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
    if mode == "warn":
        ex = f" Prompt excerpt: {excerpt!r}." if excerpt else ""
        warnings.warn(
            f"Zero-Trust Oracle Guard warning on `{entrypoint}` (rule={rule}).{ex} Suggestion: {suggestion}",
            UserWarning,
            stacklevel=3,
        )
        return event
    raise AIOracleForbiddenError(**kw)
