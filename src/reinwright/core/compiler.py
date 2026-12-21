"""Eject-to-Playwright Compiler ("Zero Vendor Lock-In").

Compiles recorded Reinwright replay caches (`.reinwright-cache/*.json`),
`TestEvidence` files, or in-memory `StepRecord` sequences into clean,
PR-review-ready, idiomatic Playwright Python tests (`pytest` + `playwright`)
with optional Zero-Trust `AssertionHarness` runtime guards.
"""

from __future__ import annotations

import ast
import json
import keyword
import math
import os
import re
import tempfile
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from pydantic import ValidationError

from reinwright.exceptions import ReplayCacheError
from reinwright.redaction import (
    REDACTED,
    is_sensitive_field,
    is_sensitive_key,
    redact_inline_secrets,
)
from reinwright.types import ActionType, AgentAction, ElementMark, StepRecord, TestEvidence

_SEMANTIC_ROLES: frozenset[str] = frozenset(
    {
        "button",
        "link",
        "textbox",
        "checkbox",
        "radio",
        "combobox",
        "listbox",
        "option",
        "menuitem",
        "tab",
        "switch",
        "searchbox",
        "spinbutton",
        "slider",
        "heading",
        "img",
    }
)

_INPUT_VALUE_ROLES: frozenset[str] = frozenset(
    {
        "textbox",
        "searchbox",
        "spinbutton",
        "slider",
        "combobox",
        "listbox",
    }
)

_FORM_CONTROL_TAGS: frozenset[str] = frozenset({"input", "textarea", "select"})

_TEST_ID_SELECTOR_RE = re.compile(
    r"""\[\s*(data-test(?:-id|id)?)\s*=\s*(?:"((?:\\.|[^"\\])+)"|'((?:\\.|[^'\\])+)'|([^\]\s]+))\s*\]"""
)
_HTML_NAME_SELECTOR_RE = re.compile(
    r"""\[\s*name\s*=\s*(?:"((?:\\.|[^"\\])+)"|'((?:\\.|[^'\\])+)'|([^\]\s]+))\s*\]"""
)
_CONTEXT_PRICE_SUFFIX_RE = re.compile(
    r"\s+-\s+(?:[$€£¥₹₩₽₺₴₫₿¢]\s*)?\d[\d.,\s]*(?:\s*[$€£¥₹₩₽₺₴₫₿¢])?$"
)
_CONTAINER_TAG_RE = re.compile(r"(?:^|[\s>+~])(article|tr|li)(?:$|[#.\[:\s>+~])", re.IGNORECASE)
_REPEATABLE_CONTAINER_NTH_RE = re.compile(
    r"(?:^|[\s>+~])"
    r"((?:article|tr|li)"
    r"|(?:[a-z][a-z0-9_-]*)?\[role=(?:\"|\')?(?:row|listitem|article|treeitem|option)(?:\"|\')?\]"
    r"|(?:[a-z][a-z0-9_-]*)?\.[A-Za-z0-9_-]*(?:card|row|item|entry|tile|record)[A-Za-z0-9_-]*)"
    r":nth-(?:of-type|child)\((\d+)\)",
    re.IGNORECASE,
)
_SEMANTIC_CONTAINER_SELECTOR_RE = re.compile(
    r"(?:^|[\s>+~])"
    r"((?:[a-z][a-z0-9_-]*)?\[role=(?:\"|\')?(?:row|listitem|article|treeitem|option)(?:\"|\')?\]"
    r"|(?:[a-z][a-z0-9_-]*)?\[data-test(?:-id|id)?=(?:\"[^\"]+\"|\'[^\']+\')\]"
    r"|(?:[a-z][a-z0-9_-]*)?\.[A-Za-z0-9_-]*(?:card|row|item|entry|tile|record)[A-Za-z0-9_-]*)",
    re.IGNORECASE,
)
_DESCENDANT_COMBINATOR_RE = re.compile(r"[\s>+~]")
_TARGET_DESC_RE = re.compile(r"^(?:\[\d+\]\s*)?<([A-Za-z][A-Za-z0-9_-]*)>\s*(.*)$")
_COORD_DESC_RE = re.compile(r"^\(\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*\)$")
_NON_IDENT_RE = re.compile(r"[^A-Za-z0-9_]+")
_NON_ENV_RE = re.compile(r"[^A-Za-z0-9]+")
_WHITESPACE_RE = re.compile(r"\s+")
_RAW_FRAME_CSS_RE = re.compile(
    r"^(?:[#.\[:*]|(?:i?frame)(?:$|[#.\[:\s>+~]))|(?:^|[\s>+~])iframe(?:$|[#.\[:\s>+~])",
    re.IGNORECASE,
)
_SYNTHETIC_FRAME_RE = re.compile(r"^(?:i?frame|unnamed|anonymous)[_-](\d+)$", re.IGNORECASE)
_UNNAMED_FRAME_RE = re.compile(r"^(?:unnamed|anonymous)$", re.IGNORECASE)
_NTH_FRAME_RE = re.compile(r"^nth\s*=\s*(\d+)$", re.IGNORECASE)
_ABOUT_OR_SYNTH_URL_FRAME_RE = re.compile(
    r"^(?:about:(?:srcdoc|blank)|(?:data|blob|javascript):[^\s#\[\]]*)"
    r"(?:\s*>>\s*nth\s*=\s*(\d+)|\[(\d+)\]|(?::nth\((\d+)\))|#(?:nth\s*=\s*)?(\d+)|#(?:i?frame|unnamed)[_-](\d+))?$",
    re.IGNORECASE,
)
_FRAME_CHAIN_SPLIT_RE = re.compile(r"\s*>>(?!\s*nth\s*=)\s*", re.IGNORECASE)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]")


@dataclass(frozen=True)
class EjectOptions:
    """Configuration options controlling Eject-to-Playwright code generation."""

    include_harness: bool = True
    async_mode: bool = False
    base_url: str | None = None
    redact_sensitive_fills: bool = True
    emit_expect_assertions: bool = True


@dataclass(frozen=True)
class CompiledTestSpec:
    """Metadata describing a single compiled Playwright test function."""

    test_name: str
    original_name: str
    step_count: int
    locator_stats: dict[str, int] = field(default_factory=dict)
    initial_url: str = ""
    final_url: str = ""
    source_file: str | None = None
    warnings: list[str] = field(default_factory=list)


@dataclass
class EjectResult:
    """Result returned by `compile_cache_to_playwright` and `compile_steps_to_playwright`."""

    code: str
    test_names: list[str]
    step_count: int
    locator_stats: dict[str, int]
    source_files: list[str]
    warnings: list[str]
    ast_valid: bool
    output_path: str | None = None
    tests: list[CompiledTestSpec] = field(default_factory=list)


@dataclass
class _NormalizedStep:
    """Internal canonical representation of one recorded step for compilation."""

    action_name: str
    action: AgentAction | None = None
    step_index: int | None = None
    goal: str = ""
    url_before: str = ""
    url_after: str = ""
    target_meta: dict[str, Any] = field(default_factory=dict)
    destination_meta: dict[str, Any] = field(default_factory=dict)
    target_coords: tuple[float, float] | None = None
    destination_coords: tuple[float, float] | None = None
    target_description: str = ""
    reason: str = ""
    recorded_at: float = 0.0
    cache_path: str = ""
    context_hash: str | None = None
    session_id: str | None = None
    disambiguate_nth: int | None = None
    from_cache: bool = False


@dataclass
class _TestInput:
    """Internal bundle of normalized steps ready to compile into one test function."""

    original_name: str
    steps: list[_NormalizedStep]
    source_file: str | None = None


def _py_str(value: str) -> str:
    """Format *value* as a guaranteed syntax-safe double-quoted Python string literal."""
    encoded = json.dumps(str(value), ensure_ascii=False)
    return encoded.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def _py_list(values: Sequence[str]) -> str:
    """Format a sequence of strings as a safe Python list literal."""
    return "[" + ", ".join(_py_str(v) for v in values) + "]"


def _sanitize_comment(text: str, *, max_len: int = 120) -> str:
    """Collapse linebreaks and control characters so comment text can never inject code."""
    cleaned = _CONTROL_CHARS_RE.sub(" ", str(text))
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def _sanitize_docstring(text: str, *, max_len: int = 120) -> str:
    """Sanitize untrusted text for safe inclusion inside a triple-double-quoted docstring."""
    cleaned = _sanitize_comment(text, max_len=max_len)
    cleaned = cleaned.replace("\\", "\\\\").replace('"""', "'''")
    if cleaned.endswith('"'):
        cleaned = cleaned + " "
    return cleaned


def _format_coord(value: float) -> str:
    """Format a finite coordinate value cleanly as an int or 1-decimal float literal."""
    if not math.isfinite(value):
        return "0"
    rounded = round(float(value), 1)
    if rounded.is_integer():
        return str(int(rounded))
    return f"{rounded:.1f}"


def _sanitize_test_identifier(raw_name: str) -> str:
    """Convert an arbitrary pytest nodeid, filename, or label into a valid `test_*` identifier."""
    candidate = str(raw_name or "").strip()
    if "::" in candidate:
        parts = [p.strip() for p in candidate.split("::") if p.strip()]
        if len(parts) >= 2 and parts[-1].startswith("test_"):
            # Keep class + method if class-scoped, otherwise method name
            if len(parts) >= 3 and not parts[-2].endswith(".py"):
                candidate = f"{parts[-2]}_{parts[-1]}"
            else:
                candidate = parts[-1]
        elif parts:
            candidate = parts[-1]
    elif "/" in candidate or "\\" in candidate:
        candidate = Path(candidate).stem

    # Strip trailing 12-hex cache hash suffix if present (e.g. test_login_a1b2c3d4e5f6)
    candidate = re.sub(r"_[0-9a-f]{12}$", "", candidate)
    candidate = _NON_IDENT_RE.sub("_", candidate).strip("_").lower()
    if not candidate:
        candidate = "ejected_flow"
    if candidate[0].isdigit():
        candidate = f"flow_{candidate}"
    if not candidate.startswith("test_"):
        candidate = f"test_{candidate}"
    if keyword.iskeyword(candidate):
        candidate = f"{candidate}_flow"
    return candidate


def _deduplicate_test_name(base_name: str, used: set[str]) -> str:
    """Return a unique test identifier deterministically avoiding collisions in *used*."""
    if base_name not in used:
        used.add(base_name)
        return base_name
    counter = 2
    while f"{base_name}_{counter}" in used:
        counter += 1
    unique = f"{base_name}_{counter}"
    used.add(unique)
    return unique


def _atomic_write_text(path: Path, content: str) -> Path:
    """Atomically write UTF-8 text to *path* using a same-directory temporary file."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=".tmp-eject-",
        suffix=".py",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        for attempt in range(10):
            try:
                os.replace(tmp_path, target)
                break
            except PermissionError:
                if attempt == 9:
                    raise
                time.sleep(0.005 * (attempt + 1))
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return target


def _extract_coords_from_meta(
    meta: Mapping[str, Any] | None,
    fallback: tuple[float, float] | None = None,
) -> tuple[float, float] | None:
    """Extract finite `(x, y)` center coordinates from mark metadata or fallback tuple."""
    if isinstance(meta, Mapping):
        bbox = meta.get("bbox")
        if isinstance(bbox, Mapping):
            bx = bbox.get("x")
            by = bbox.get("y")
            bw = bbox.get("width", 0.0)
            bh = bbox.get("height", 0.0)
            if isinstance(bx, (int, float)) and isinstance(by, (int, float)):
                cx = float(bx) + (float(bw) / 2.0 if isinstance(bw, (int, float)) else 0.0)
                cy = float(by) + (float(bh) / 2.0 if isinstance(bh, (int, float)) else 0.0)
                if math.isfinite(cx) and math.isfinite(cy):
                    return (cx, cy)
        for x_key, y_key in (("target_x", "target_y"), ("x", "y")):
            xv = meta.get(x_key)
            yv = meta.get(y_key)
            if (
                isinstance(xv, (int, float))
                and not isinstance(xv, bool)
                and isinstance(yv, (int, float))
                and not isinstance(yv, bool)
                and math.isfinite(float(xv))
                and math.isfinite(float(yv))
            ):
                return (float(xv), float(yv))
    if fallback is not None:
        fx, fy = fallback
        if math.isfinite(fx) and math.isfinite(fy):
            return (float(fx), float(fy))
    return None


_CSS_SINGLE_PASS_ESCAPE_RE = re.compile(r"\\(?:([0-9a-fA-F]{1,6})[ \t\r\n\f]?|([^\r\n\f]))")


def _unescape_css_ident(value: str) -> str:
    """Reverse `CSS.escape()` sequences in a single pass (e.g. `user\\.email` -> `user.email`, `\\31 23` -> `123`)."""
    if "\\" not in value:
        return value

    def _replace_escape(match: re.Match[str]) -> str:
        hex_digits = match.group(1)
        if hex_digits is not None:
            code = int(hex_digits, 16)
            if code == 0 or code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
                return "\ufffd"
            return chr(code)
        return match.group(2)

    return _CSS_SINGLE_PASS_ESCAPE_RE.sub(_replace_escape, value)


def _extract_test_id_attr(meta: Mapping[str, Any]) -> tuple[str, str]:
    """Extract `(attr_name, unescaped_value)` for `data-testid`, `data-test-id`, or `data-test`."""
    for direct_key, attr_name in (
        ("test_id", "data-testid"),
        ("testid", "data-testid"),
        ("data_testid", "data-testid"),
        ("data_test_id", "data-test-id"),
        ("data_test", "data-test"),
    ):
        val = str(meta.get(direct_key) or "").strip()
        if val:
            return attr_name, val

    selector = str(meta.get("selector") or "").strip()
    if not selector:
        return "", ""
    matches = list(_TEST_ID_SELECTOR_RE.finditer(selector))
    if not matches:
        return "", ""
    last_match = matches[-1]
    # Ensure the testid belongs to the target element itself, not an ancestor
    trailing = selector[last_match.end() :]
    if _DESCENDANT_COMBINATOR_RE.search(trailing):
        return "", ""
    attr_name = last_match.group(1).lower()
    raw_val = (last_match.group(2) or last_match.group(3) or last_match.group(4) or "").strip()
    if not raw_val:
        return "", ""
    return attr_name, _unescape_css_ident(raw_val)


def _extract_test_id(meta: Mapping[str, Any]) -> str:
    """Extract an unescaped `data-testid` value when directly targeting the element."""
    attr_name, val = _extract_test_id_attr(meta)
    return val if attr_name == "data-testid" else ""


def _extract_html_name_attr(meta: Mapping[str, Any]) -> str:
    """Extract an unescaped HTML `name="..."` attribute value when present on the target."""
    for direct_key in ("html_name", "attr_name"):
        val = str(meta.get(direct_key) or "").strip()
        if val:
            return val

    selector = str(meta.get("selector") or "").strip()
    if not selector:
        return ""
    matches = list(_HTML_NAME_SELECTOR_RE.finditer(selector))
    if not matches:
        return ""
    last_match = matches[-1]
    trailing = selector[last_match.end() :]
    if _DESCENDANT_COMBINATOR_RE.search(trailing):
        return ""
    raw_val = (last_match.group(1) or last_match.group(2) or last_match.group(3) or "").strip()
    if not raw_val:
        return ""
    return _unescape_css_ident(raw_val)


def _clean_context_scope_text(context: str) -> str:
    """Strip synthesized ` - <price>` suffixes from grounding `context` for DOM text matching."""
    cleaned = str(context or "").strip()
    if not cleaned:
        return ""
    stripped = _CONTEXT_PRICE_SUFFIX_RE.sub("", cleaned).strip()
    return stripped or cleaned


def _apply_context_scope(
    receiver: str,
    target_call: str,
    meta: Mapping[str, Any],
    *,
    own_label: str,
) -> str:
    """Scope a potentially repeated locator to its enclosing card/row/list container."""
    raw_context = str(
        meta.get("context") or meta.get("row_text") or meta.get("container_text") or ""
    ).strip()
    container_sel = str(meta.get("container_selector") or "").strip()
    selector = str(meta.get("selector") or "").strip()
    ancestor_part = selector.rsplit(">", 1)[0].strip() if ">" in selector else ""

    if raw_context:
        scope_text = _clean_context_scope_text(raw_context)
        if not scope_text or (own_label and scope_text.lower() in own_label.lower()):
            if container_sel:
                return f"{receiver}.locator({_py_str(container_sel)}).{target_call}"
            return f"{receiver}.{target_call}"

        if container_sel:
            return (
                f"{receiver}.locator({_py_str(container_sel)})"
                f".filter(has_text={_py_str(scope_text)})"
                f".{target_call}"
            )

        tag_matches = _CONTAINER_TAG_RE.findall(ancestor_part) if ancestor_part else []
        if tag_matches:
            container_tag = tag_matches[-1].lower()
            return (
                f"{receiver}.locator({_py_str(container_tag)})"
                f".filter(has_text={_py_str(scope_text)})"
                f".{target_call}"
            )

        sem_matches = _SEMANTIC_CONTAINER_SELECTOR_RE.findall(ancestor_part) if ancestor_part else []
        if sem_matches:
            sem_container = sem_matches[-1].strip()
            return (
                f"{receiver}.locator({_py_str(sem_container)})"
                f".filter(has_text={_py_str(scope_text)})"
                f".{target_call}"
            )

        generic_container = 'article, li, tr, [role="listitem"], [role="row"], [role="article"], section, div'
        return (
            f"{receiver}.locator({_py_str(generic_container)})"
            f".filter(has_text={_py_str(scope_text)})"
            f".filter(has={receiver}.{target_call})"
            f".last.{target_call}"
        )

    if container_sel:
        return f"{receiver}.locator({_py_str(container_sel)}).{target_call}"

    # No text context available: if the element is inside a repeatable table row, list item,
    # article, ARIA row/listitem, or card/row container at nth >= 2, scope via container .nth(k).
    if ancestor_part:
        nth_matches = _REPEATABLE_CONTAINER_NTH_RE.findall(ancestor_part)
        if nth_matches:
            container_expr, raw_idx = nth_matches[-1]
            idx_1based = int(raw_idx)
            if idx_1based >= 2:
                return (
                    f"{receiver}.locator({_py_str(container_expr.strip())})"
                    f".nth({idx_1based - 1})"
                    f".{target_call}"
                )

    return f"{receiver}.{target_call}"


def _infer_semantic_role(tag: str, role: str, input_type: str) -> str:
    """Return an explicit or implicit ARIA role suitable for Playwright `get_by_role`."""
    explicit = role.strip().lower()
    if explicit in _SEMANTIC_ROLES:
        return explicit

    t = tag.strip().lower()
    itype = input_type.strip().lower()

    if t == "button":
        return "button"
    if t == "a":
        return "link"
    if t == "textarea":
        return "textbox"
    if t == "select":
        return "combobox"
    if t == "option":
        return "option"
    if t == "img":
        return "img"
    if t in {"h1", "h2", "h3", "h4", "h5", "h6"}:
        return "heading"
    if t == "input":
        if itype == "password":
            # HTML-AAM: <input type="password"> does NOT have ARIA role "textbox"
            return ""
        if itype in {"", "text", "email", "tel", "url"}:
            return "textbox"
        if itype == "search":
            return "searchbox"
        if itype == "number":
            return "spinbutton"
        if itype == "range":
            return "slider"
        if itype == "checkbox":
            return "checkbox"
        if itype == "radio":
            return "radio"
        if itype in {"submit", "button", "reset"}:
            return "button"
    return ""


def _normalize_meta_dict(mark_or_meta: ElementMark | Mapping[str, Any] | None) -> dict[str, Any]:
    """Normalize an `ElementMark` or arbitrary target metadata dict into a flat dict."""
    if mark_or_meta is None:
        return {}
    if isinstance(mark_or_meta, ElementMark):
        return {
            "tag": mark_or_meta.tag,
            "role": mark_or_meta.role,
            "name": mark_or_meta.name,
            "text": mark_or_meta.text,
            "placeholder": mark_or_meta.placeholder,
            "aria_label": mark_or_meta.aria_label,
            "input_type": mark_or_meta.input_type,
            "selector": mark_or_meta.selector,
            "context": mark_or_meta.context,
            "frame_path": list(mark_or_meta.frame_path),
            "bbox": {
                "x": mark_or_meta.bbox.x,
                "y": mark_or_meta.bbox.y,
                "width": mark_or_meta.bbox.width,
                "height": mark_or_meta.bbox.height,
            },
        }
    if isinstance(mark_or_meta, Mapping):
        raw = dict(mark_or_meta)
        # Unwrap nested containers commonly found in cache / step metadata
        for nested_key in ("target_fingerprint", "target_signature", "mark", "element"):
            nested = raw.get(nested_key)
            if isinstance(nested, ElementMark):
                merged = _normalize_meta_dict(nested)
                for k, v in raw.items():
                    if k != nested_key and v not in (None, ""):
                        merged.setdefault(k, v)
                return merged
            if isinstance(nested, Mapping):
                merged = dict(nested)
                for k, v in raw.items():
                    if k != nested_key and v not in (None, ""):
                        merged.setdefault(k, v)
                return merged
        return raw
    return {}


def _parse_target_description(desc: str) -> tuple[dict[str, Any], tuple[float, float] | None]:
    """Parse `ActionOutcome.target_description` (e.g. `'[3] <button> Sign In'`) into locator metadata."""
    cleaned = str(desc or "").strip()
    if not cleaned or cleaned in {"done", "fail"}:
        return {}, None

    coord_match = _COORD_DESC_RE.match(cleaned)
    if coord_match:
        return {}, (float(coord_match.group(1)), float(coord_match.group(2)))

    tag_match = _TARGET_DESC_RE.match(cleaned)
    if tag_match:
        tag = tag_match.group(1).strip().lower()
        label = tag_match.group(2).strip()
        meta: dict[str, Any] = {"tag": tag}
        if label and label.lower() != tag:
            if tag in _FORM_CONTROL_TAGS:
                meta["name"] = label
            else:
                meta["name"] = label
                meta["text"] = label
        return meta, None

    if cleaned.startswith(("#", ".", "[")):
        return {"selector": cleaned}, None

    return {}, None


def _format_frame_selector(raw_frame: str) -> str | None:
    """Convert a `grounding.py` frame_path segment into a valid Playwright `frame_locator` selector.

    Handles synthetic frame names (``frame_1``, ``iframe_2``, ``unnamed_1``),
    unnamed/anonymous frames, ``about:srcdoc`` / ``about:blank`` (with optional
    sibling indices such as ``about:srcdoc#1``, ``about:srcdoc[1]``,
    ``about:srcdoc >> nth=1``, ``about:srcdoc#frame_2``), ``data:`` / ``blob:``
    URLs, CSS/Playwright iframe selectors (``iframe >> nth=1``,
    ``iframe:nth-of-type(2)``, ``iframe[data-testid="..."]``, ``iframe#id``,
    ``div.modal > iframe``), HTTP(S)/path URLs, and named frames.
    """
    sel = str(raw_frame or "").strip()
    if not sel:
        return None
    if _UNNAMED_FRAME_RE.match(sel):
        return "iframe >> nth=0"
    nth_match = _NTH_FRAME_RE.match(sel)
    if nth_match:
        return f"iframe >> nth={int(nth_match.group(1))}"
    synth_match = _SYNTHETIC_FRAME_RE.match(sel)
    if synth_match:
        nth_idx = max(0, int(synth_match.group(1)) - 1)
        return f"iframe >> nth={nth_idx}"
    about_match = _ABOUT_OR_SYNTH_URL_FRAME_RE.match(sel)
    if about_match:
        zero_based = about_match.group(1) or about_match.group(2) or about_match.group(3) or about_match.group(4)
        one_based = about_match.group(5)
        if zero_based is not None:
            return f"iframe >> nth={int(zero_based)}"
        if one_based is not None:
            return f"iframe >> nth={max(0, int(one_based) - 1)}"
        return "iframe >> nth=0"
    if _RAW_FRAME_CSS_RE.search(sel):
        return sel
    if sel.lower().startswith(("about:", "data:", "blob:", "javascript:")):
        return "iframe >> nth=0"
    if "://" in sel or sel.startswith(("/", "//")):
        parsed = urlsplit(sel)
        src_part = parsed.path if parsed.path and parsed.path != "/" else parsed.netloc
        if not src_part:
            return "iframe >> nth=0"
        escaped_src = src_part.replace("\\", "\\\\").replace('"', '\\"')
        return f'iframe[src*="{escaped_src}"]'
    escaped_name = sel.replace("\\", "\\\\").replace('"', '\\"')
    return f'iframe[name="{escaped_name}"]'


def _expand_frame_segments(frame_path: Any) -> list[str]:
    """Flatten string or sequence `frame_path` values into ordered frame selector segments."""
    raw_items: list[str]
    if isinstance(frame_path, str):
        raw_items = [frame_path] if frame_path.strip() else []
    elif isinstance(frame_path, Sequence) and not isinstance(frame_path, (bytes, bytearray)):
        raw_items = [str(item or "").strip() for item in frame_path if str(item or "").strip()]
    else:
        return []

    segments: list[str] = []
    for item in raw_items:
        # Split nested frame chains like "#outer >> #inner" while preserving "iframe >> nth=1".
        if ">>" in item and _FRAME_CHAIN_SPLIT_RE.search(item):
            for part in _FRAME_CHAIN_SPLIT_RE.split(item):
                cleaned = part.strip()
                if cleaned:
                    segments.append(cleaned)
        else:
            segments.append(item)
    return segments


def _build_receiver(page_var: str, meta: Mapping[str, Any]) -> str:
    """Apply optional `frame_locator(...)` chaining when valid iframe selectors exist."""
    receiver = page_var
    for frame_sel in _expand_frame_segments(meta.get("frame_path")):
        formatted = _format_frame_selector(frame_sel)
        if formatted:
            receiver = f"{receiver}.frame_locator({_py_str(formatted)})"
    return receiver


def resolve_playwright_locator(
    mark_or_meta: ElementMark | Mapping[str, Any] | None,
    *,
    page_var: str = "page",
    fallback_coords: tuple[float, float] | None = None,
    nth: int | None = None,
) -> tuple[str, str]:
    """Resolve an `ElementMark` or fingerprint dict to `(playwright_locator_expr, strategy)`.

    Resolution priority:
      1. `get_by_test_id` / `data-test*`: `[data-testid="..."]`, `[data-test-id="..."]`, `[data-test="..."]`
      2. `get_by_role`: semantic explicit or implicit ARIA role with true accessible name (scoped via `context` if present)
      3. `get_by_label`: `aria_label` / `<label>` (true label, never HTML `name="..."` attribute)
      4. `get_by_placeholder`: `placeholder` attribute
      5. `get_by_text`: visible element text (`exact=True`)
      6. `locator`: CSS selector fallback (including `input[name="..."]` from HTML `name` attribute)
      7. `coordinate`: coordinate fallback marker (`x, y`) when no locator metadata exists
    """
    meta = _normalize_meta_dict(mark_or_meta)
    receiver = _build_receiver(page_var, meta)

    tag = str(meta.get("tag") or "").strip().lower()
    role = str(meta.get("role") or "").strip().lower()
    input_type = str(meta.get("input_type") or "").strip().lower()
    aria_label = str(meta.get("aria_label") or "").strip()
    explicit_label = str(meta.get("label") or "").strip()
    explicit_accessible_name = str(meta.get("accessible_name") or "").strip()
    name = str(meta.get("name") or "").strip()
    text = str(meta.get("text") or "").strip()
    placeholder = str(meta.get("placeholder") or "").strip()
    selector = str(meta.get("selector") or "").strip()
    html_name = _extract_html_name_attr(meta)

    def _with_nth(expr: str) -> str:
        if nth is not None and nth >= 0:
            return f"{expr}.nth({int(nth)})"
        return expr

    # 1. Explicit test hooks (`data-testid`, `data-test-id`, `data-test`) first —
    # unambiguous even on pages with repeated roles/text (avoids Playwright strict-mode errors).
    test_attr, test_id = _extract_test_id_attr(meta)
    if test_id:
        if test_attr == "data-testid":
            return (_with_nth(f"{receiver}.get_by_test_id({_py_str(test_id)})"), "get_by_test_id")
        escaped_val = test_id.replace("\\", "\\\\").replace('"', '\\"')
        attr_selector = f'[{test_attr}="{escaped_val}"]'
        return (
            _with_nth(f"{receiver}.locator({_py_str(attr_selector)})"),
            "locator",
        )

    # Separate true accessible name (`aria-label`, `<label>`, explicit `accessible_name`,
    # button/link text) from non-accessible form-control fallbacks (`placeholder` or HTML `name="..."`).
    name_is_placeholder_only = (
        tag in _FORM_CONTROL_TAGS
        and bool(placeholder)
        and not aria_label
        and not explicit_label
        and not explicit_accessible_name
        and (not name or name == placeholder)
    )
    name_is_html_name_only = (
        tag in _FORM_CONTROL_TAGS
        and bool(html_name)
        and not aria_label
        and not explicit_label
        and not explicit_accessible_name
        and name == html_name
    )
    trusted_form_name = (
        ""
        if (name_is_placeholder_only or name_is_html_name_only)
        else (aria_label or explicit_label or explicit_accessible_name or name)
    )

    # 2. get_by_role (with optional context scoping when inside a repeated card/row)
    effective_role = _infer_semantic_role(tag, role, input_type)
    if effective_role:
        if effective_role in _INPUT_VALUE_ROLES or tag in _FORM_CONTROL_TAGS:
            role_name = trusted_form_name
        else:
            role_name = aria_label or explicit_label or explicit_accessible_name or name or text
        if role_name:
            call = f"get_by_role({_py_str(effective_role)}, name={_py_str(role_name)}, exact=True)"
            scoped = _apply_context_scope(receiver, call, meta, own_label=role_name)
            return (_with_nth(scoped), "get_by_role")

    # 3. get_by_label (true aria-label / <label> only; never HTML `name="..."` or placeholder-only)
    label_text = (
        trusted_form_name
        if tag in _FORM_CONTROL_TAGS
        else (aria_label or explicit_label or explicit_accessible_name)
    )
    if label_text:
        call = f"get_by_label({_py_str(label_text)})"
        scoped = _apply_context_scope(receiver, call, meta, own_label=label_text)
        return (_with_nth(scoped), "get_by_label")

    # 4. get_by_placeholder
    if placeholder:
        call = f"get_by_placeholder({_py_str(placeholder)})"
        scoped = _apply_context_scope(receiver, call, meta, own_label=placeholder)
        return (_with_nth(scoped), "get_by_placeholder")

    # 5. get_by_text
    if text and len(text) <= 120 and "\n" not in text and "\r" not in text:
        call = f"get_by_text({_py_str(text)}, exact=True)"
        scoped = _apply_context_scope(receiver, call, meta, own_label=text)
        return (_with_nth(scoped), "get_by_text")

    # 6. locator (CSS selector fallback, or synthesized tag[name="..."] when html_name is known)
    if selector:
        return (_with_nth(f"{receiver}.locator({_py_str(selector)})"), "locator")

    if html_name:
        escaped_name = html_name.replace("\\", "\\\\").replace('"', '\\"')
        name_tag = tag or "input"
        name_selector = f'{name_tag}[name="{escaped_name}"]'
        return (_with_nth(f"{receiver}.locator({_py_str(name_selector)})"), "locator")

    # Fallback: if text was multi-line or long and no selector existed, still prefer get_by_text over coords
    if text:
        compact_text = _WHITESPACE_RE.sub(" ", text).strip()
        if compact_text:
            call = f"get_by_text({_py_str(compact_text)})"
            scoped = _apply_context_scope(receiver, call, meta, own_label=compact_text)
            return (_with_nth(scoped), "get_by_text")

    # 7. coordinate fallback
    coords = _extract_coords_from_meta(meta, fallback=fallback_coords)
    if coords is not None:
        cx, cy = coords
        return (
            f"{page_var}.mouse.click({_format_coord(cx)}, {_format_coord(cy)})",
            "coordinate",
        )

    return ("", "none")


def _rewrite_url(url: str, base_url: str | None) -> str:
    """Resolve relative paths or rewrite host/scheme when `base_url` is configured."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    if not base_url:
        return raw

    base = base_url.strip().rstrip("/")
    parsed_raw = urlsplit(raw)
    parsed_base = urlsplit(base)

    if not parsed_raw.scheme and not parsed_raw.netloc:
        rel_path = raw if raw.startswith("/") else f"/{raw}"
        return f"{base}{rel_path}"

    if parsed_raw.scheme in {"http", "https"} and parsed_base.scheme and parsed_base.netloc:
        base_path = parsed_base.path.rstrip("/")
        raw_path = parsed_raw.path or "/"
        combined_path = (
            f"{base_path}{raw_path}"
            if base_path and not raw_path.startswith(base_path)
            else raw_path
        )
        return urlunsplit(
            (
                parsed_base.scheme,
                parsed_base.netloc,
                combined_path,
                parsed_raw.query,
                parsed_raw.fragment,
            )
        )
    return raw


def _is_full_http_url(url: str) -> bool:
    parsed = urlsplit(url)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def _urls_represent_same_location(url_a: str, url_b: str) -> bool:
    """Return True when two URLs (possibly one relative path and one full URL) point to the same route."""
    a = str(url_a or "").strip()
    b = str(url_b or "").strip()
    if a == b:
        return True
    if not a or not b:
        return False
    pa = urlsplit(a)
    pb = urlsplit(b)
    loc_a = (pa.path or "/", pa.query, pa.fragment)
    loc_b = (pb.path or "/", pb.query, pb.fragment)
    if bool(pa.netloc) != bool(pb.netloc):
        return loc_a == loc_b
    return (pa.scheme.lower(), pa.netloc.lower(), *loc_a) == (
        pb.scheme.lower(),
        pb.netloc.lower(),
        *loc_b,
    )


def _derive_secret_env_name(meta: Mapping[str, Any], target_description: str) -> str:
    """Derive a clean, descriptive environment variable name for a redacted fill target."""
    candidates = [
        str(meta.get("aria_label") or ""),
        str(meta.get("label") or ""),
        str(meta.get("name") or ""),
        _extract_html_name_attr(meta),
        str(meta.get("placeholder") or ""),
        str(meta.get("input_type") or ""),
        target_description,
    ]
    for raw in candidates:
        cleaned = raw.strip()
        if not cleaned:
            continue
        # Strip leading `[n] <tag>` prefix from target_description
        tag_match = _TARGET_DESC_RE.match(cleaned)
        if tag_match:
            cleaned = tag_match.group(2).strip()
        slug = _NON_ENV_RE.sub("_", cleaned).strip("_").upper()
        if not slug or slug in {"INPUT", "TEXT", "ENTER", "YOUR"}:
            continue
        for prefix in ("ENTER_", "YOUR_", "TYPE_"):
            if slug.startswith(prefix) and len(slug) > len(prefix):
                slug = slug[len(prefix) :]
        if slug[0].isdigit():
            slug = f"SECRET_{slug}"
        if not slug.startswith("TEST_"):
            slug = f"TEST_{slug}"
        return slug[:48]
    return "TEST_SECRET"


def _is_sensitive_fill(
    value: str,
    meta: Mapping[str, Any],
    *,
    target_description: str,
    reason: str,
) -> bool:
    """Return True if a fill/type action targets a credential/secret field or carries a secret."""
    if value == REDACTED:
        return True
    input_type = str(meta.get("input_type") or "").strip().lower()
    if input_type == "password":
        return True

    descriptor_parts = [
        str(meta.get("aria_label") or ""),
        str(meta.get("label") or ""),
        str(meta.get("name") or ""),
        _extract_html_name_attr(meta),
        str(meta.get("placeholder") or ""),
        str(meta.get("selector") or ""),
        target_description,
        reason,
    ]
    for part in descriptor_parts:
        if not part:
            continue
        if is_sensitive_field(part) or is_sensitive_key(part):
            return True

    return bool(value and redact_inline_secrets(value) != value)


def _extract_url_path_only(url: str) -> str:
    """Return the normalized, secret-redacted URL path component for path-only regex assertions."""
    raw = str(url or "").strip()
    if not raw:
        return "/"
    try:
        parsed = urlsplit(raw)
        path = parsed.path or "/"
    except ValueError:
        cleaned = redact_inline_secrets(raw)
        path = cleaned.split("?", 1)[0].split("#", 1)[0] or "/"
    safe_path = redact_inline_secrets(path)
    return safe_path if safe_path.startswith("/") else f"/{safe_path}"


def _build_url_expect_stmt(
    url: str,
    *,
    await_prefix: str,
    used_imports: set[str],
    path_only_regex: bool = False,
) -> str:
    """Build a Playwright `expect(page).to_have_url(...)` statement for full or relative URLs.

    Applies `redact_inline_secrets` to prevent credential leakage and emits a
    path-only regex (`re.compile(re.escape(path) + r"(?:[?#].*)?$")`) for
    cache-derived `url_after` transitions or sanitized/redacted URLs so ejected
    tests never fail on re-sorted/dropped query params, redacted placeholders,
    or mismatched recording hosts.
    """
    safe_url = redact_inline_secrets(str(url or "").strip())
    has_redacted_marker = REDACTED in safe_url or "%5BREDACTED%5D" in safe_url.upper()
    if path_only_regex or has_redacted_marker:
        used_imports.add("re")
        path = _extract_url_path_only(safe_url)
        pattern = f"{re.escape(path)}(?:[?#].*)?$"
        return f"{await_prefix}expect(page).to_have_url(re.compile({_py_str(pattern)}))"
    if _is_full_http_url(safe_url):
        return f"{await_prefix}expect(page).to_have_url({_py_str(safe_url)})"
    # Relative path (e.g. "/dashboard" from ReplayCacheStore): use regex suffix matcher
    used_imports.add("re")
    escaped_path = re.escape(safe_url)
    pattern = rf"{escaped_path}(?:\?.*|#.*)?$" if "?" not in safe_url and "#" not in safe_url else rf"{escaped_path}$"
    return f"{await_prefix}expect(page).to_have_url(re.compile({_py_str(pattern)}))"


def _build_step_from_step_record(
    step: StepRecord,
    *,
    mark_lookup: Mapping[int, ElementMark | Mapping[str, Any]] | None = None,
) -> _NormalizedStep:
    """Convert a `StepRecord` (and optional `ElementMark` lookup) into `_NormalizedStep`."""
    action = step.action
    outcome = step.outcome

    meta: dict[str, Any] = {}
    disambiguate_nth: int | None = None
    if mark_lookup is not None:
        candidate_mark = (
            mark_lookup.get(action.mark_id) if action.mark_id is not None else None
        )
        if candidate_mark is None:
            fallback_mark = mark_lookup.get(step.step_index)
            if fallback_mark is not None:
                fb_id = (
                    fallback_mark.mark_id
                    if isinstance(fallback_mark, ElementMark)
                    else (
                        fallback_mark.get("mark_id")
                        if isinstance(fallback_mark, Mapping)
                        else None
                    )
                )
                if action.mark_id is None or fb_id is None or fb_id == action.mark_id:
                    candidate_mark = fallback_mark
        if candidate_mark is not None:
            meta = _normalize_meta_dict(candidate_mark)
            # Detect repeated marks sharing the same bare Playwright locator so emitted
            # tests never trigger Playwright strict-mode multi-element violations.
            target_expr, target_strat = resolve_playwright_locator(meta)
            if target_expr and target_strat not in ("coordinate", "none", "get_by_test_id"):
                matching_keys: list[int] = []
                for mk, mv in sorted(mark_lookup.items()):
                    other_expr, _ = resolve_playwright_locator(mv)
                    if other_expr == target_expr:
                        matching_keys.append(mk)
                if len(matching_keys) > 1:
                    chosen_key = (
                        action.mark_id
                        if action.mark_id in matching_keys
                        else (step.step_index if step.step_index in matching_keys else None)
                    )
                    if chosen_key is not None:
                        disambiguate_nth = matching_keys.index(chosen_key)

    parsed_desc_meta, parsed_desc_coords = _parse_target_description(outcome.target_description)
    if not meta and parsed_desc_meta:
        meta = parsed_desc_meta

    fallback_coords: tuple[float, float] | None = None
    if outcome.target_x is not None and outcome.target_y is not None:
        fallback_coords = (float(outcome.target_x), float(outcome.target_y))
    elif action.x is not None and action.y is not None:
        fallback_coords = (float(action.x), float(action.y))
    elif parsed_desc_coords is not None:
        fallback_coords = parsed_desc_coords

    target_coords = _extract_coords_from_meta(meta, fallback=fallback_coords)

    dest_meta: dict[str, Any] = {}
    if mark_lookup is not None and action.target_mark_id is not None:
        dest_mark = mark_lookup.get(action.target_mark_id)
        if dest_mark is not None:
            dest_meta = _normalize_meta_dict(dest_mark)
    dest_coords: tuple[float, float] | None = None
    if action.target_x is not None and action.target_y is not None:
        dest_coords = (float(action.target_x), float(action.target_y))
    dest_coords = _extract_coords_from_meta(dest_meta, fallback=dest_coords)

    return _NormalizedStep(
        action_name=action.action.value,
        action=action,
        step_index=step.step_index,
        goal=step.goal,
        url_before=step.url_before,
        url_after=step.url_after or outcome.url_after,
        target_meta=meta,
        destination_meta=dest_meta,
        target_coords=target_coords,
        destination_coords=dest_coords,
        target_description=outcome.target_description,
        reason=action.reason,
        recorded_at=step.timestamp.timestamp(),
        disambiguate_nth=disambiguate_nth,
    )


def _parse_action_dict(raw_action: Mapping[str, Any]) -> tuple[str, AgentAction | None]:
    """Parse an action dict into `(action_name, AgentAction | None)`, tolerating `'abort'`."""
    raw_name = str(raw_action.get("action") or "").strip().lower()
    if raw_name == "abort":
        return "abort", None
    try:
        parsed = AgentAction.model_validate(raw_action)
        return parsed.action.value, parsed
    except ValidationError:
        # Handle dicts with extra compiler/cache metadata keys attached alongside AgentAction fields
        action_fields = set(AgentAction.model_fields.keys())
        filtered = {k: v for k, v in raw_action.items() if k in action_fields}
        if raw_name:
            filtered["action"] = raw_name
        try:
            parsed = AgentAction.model_validate(filtered)
            return parsed.action.value, parsed
        except ValidationError as exc:
            raise ValueError(f"Invalid recorded action payload {raw_action!r}: {exc}") from exc


def _step_from_cache_entry(
    raw_entry: Mapping[str, Any],
    raw_meta: Mapping[str, Any] | None = None,
) -> _NormalizedStep:
    """Convert a `ReplayCacheStore` entry + `entry_meta` pair into `_NormalizedStep`."""
    meta_dict = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}

    # Entry may be the AgentAction dict itself, or a wrapper containing `"action": {...}`
    nested_action = raw_entry.get("action")
    if isinstance(nested_action, Mapping):
        action_source: Mapping[str, Any] = nested_action
        for k, v in raw_entry.items():
            if k != "action" and k not in meta_dict:
                meta_dict[k] = v
    else:
        action_source = raw_entry
        # Also pull any locator hints directly present on raw_entry
        for hint_key in (
            "target_fingerprint",
            "target_signature",
            "destination_fingerprint",
            "mark",
            "url",
            "url_before",
            "url_after",
            "path",
            "goal",
            "step_index",
            "recorded_at",
            "target_description",
            "selector",
            "role",
            "name",
            "html_name",
            "context",
            "row_text",
            "container_text",
            "container_selector",
            "placeholder",
            "aria_label",
            "tag",
            "input_type",
            "bbox",
            "frame_path",
            "session_id",
            "run_id",
        ):
            if hint_key in raw_entry and hint_key not in meta_dict:
                meta_dict[hint_key] = raw_entry[hint_key]

    action_name, parsed_action = _parse_action_dict(action_source)

    target_meta: dict[str, Any] = {}
    for fp_key in ("target_fingerprint", "target_signature", "mark", "element"):
        fp_val = meta_dict.get(fp_key)
        if isinstance(fp_val, Mapping):
            target_meta = _normalize_meta_dict(fp_val)
            break
    if not target_meta:
        # Check direct semantic keys in meta_dict
        direct_keys = {
            "tag",
            "role",
            "name",
            "html_name",
            "accessible_name",
            "text",
            "placeholder",
            "aria_label",
            "label",
            "input_type",
            "selector",
            "context",
            "row_text",
            "container_text",
            "container_selector",
            "test_id",
            "data_testid",
            "data_test_id",
            "data_test",
            "bbox",
            "frame_path",
        }
        direct = {k: meta_dict[k] for k in direct_keys if k in meta_dict and meta_dict[k] not in (None, "")}
        if direct:
            target_meta = direct

    target_desc = str(meta_dict.get("target_description") or "")
    if not target_meta and target_desc:
        parsed_desc_meta, _ = _parse_target_description(target_desc)
        target_meta = parsed_desc_meta

    dest_meta: dict[str, Any] = {}
    for dest_key in ("destination_fingerprint", "destination_mark", "target_destination"):
        dest_val = meta_dict.get(dest_key)
        if isinstance(dest_val, Mapping):
            dest_meta = _normalize_meta_dict(dest_val)
            break

    fallback_coords: tuple[float, float] | None = None
    if parsed_action is not None and parsed_action.x is not None and parsed_action.y is not None:
        fallback_coords = (float(parsed_action.x), float(parsed_action.y))
    target_coords = _extract_coords_from_meta(target_meta, fallback=fallback_coords)

    dest_fallback: tuple[float, float] | None = None
    if (
        parsed_action is not None
        and parsed_action.target_x is not None
        and parsed_action.target_y is not None
    ):
        dest_fallback = (float(parsed_action.target_x), float(parsed_action.target_y))
    dest_coords = _extract_coords_from_meta(dest_meta, fallback=dest_fallback)

    raw_step_idx = meta_dict.get("step_index")
    step_index = int(raw_step_idx) if isinstance(raw_step_idx, int) and not isinstance(raw_step_idx, bool) else None
    raw_rec_at = meta_dict.get("recorded_at")
    recorded_at = float(raw_rec_at) if isinstance(raw_rec_at, (int, float)) and not isinstance(raw_rec_at, bool) else 0.0

    url_before = str(meta_dict.get("url_before") or meta_dict.get("url") or meta_dict.get("path") or "")
    url_after = str(meta_dict.get("url_after") or "")
    reason = parsed_action.reason if parsed_action is not None else str(action_source.get("reason") or "")

    raw_ctx_hash = meta_dict.get("context_hash")
    context_hash = str(raw_ctx_hash) if raw_ctx_hash is not None else None
    raw_session = meta_dict.get("session_id") or meta_dict.get("run_id")
    session_id = str(raw_session) if raw_session is not None else None
    cache_path = str(meta_dict.get("path") or url_before or "")

    return _NormalizedStep(
        action_name=action_name,
        action=parsed_action,
        step_index=step_index,
        goal=str(meta_dict.get("goal") or ""),
        url_before=url_before,
        url_after=url_after,
        target_meta=target_meta,
        destination_meta=dest_meta,
        target_coords=target_coords,
        destination_coords=dest_coords,
        target_description=target_desc,
        reason=reason,
        recorded_at=recorded_at,
        cache_path=cache_path,
        context_hash=context_hash,
        session_id=session_id,
        from_cache=True,
    )


_TERMINAL_ACTIONS: frozenset[str] = frozenset(
    {ActionType.DONE.value, ActionType.FAIL.value, "abort"}
)


def _order_cache_steps(indexed_steps: list[tuple[str, int, _NormalizedStep]]) -> list[_NormalizedStep]:
    """Recover deterministic execution order from unordered dict-keyed ReplayCache entries.

    Deduplicates overwritten HEAL entries sharing `(goal, path, step_index, context_hash, session_id)`
    by retaining only the latest recorded action, then partitions entries chronologically into
    distinct goal execution sessions so repeating the same `goal` twice in one test preserves
    recording order and never interleaves steps across runs.
    """
    if len(indexed_steps) <= 1:
        return [item[2] for item in indexed_steps]

    # Deduplicate overwritten HEAL entries for the same (goal, path, step_index, context_hash, session_id)
    deduped_by_slot: dict[
        tuple[str, str, int, str | None, str | None], tuple[str, int, _NormalizedStep]
    ] = {}
    passthrough: list[tuple[str, int, _NormalizedStep]] = []
    for item in indexed_steps:
        _, orig_idx, step = item
        if step.step_index is None:
            passthrough.append(item)
            continue
        slot = (step.goal, step.cache_path, step.step_index, step.context_hash, step.session_id)
        existing = deduped_by_slot.get(slot)
        if existing is None or (step.recorded_at, orig_idx) > (existing[2].recorded_at, existing[1]):
            deduped_by_slot[slot] = item

    deduped_items = [*deduped_by_slot.values(), *passthrough]

    # Sort chronologically first so separate executions of the same goal remain separated in time.
    # Entries without timestamps (`recorded_at <= 0.0`) preserve their original order after timed entries.
    chronological = sorted(
        deduped_items,
        key=lambda item: (
            0 if item[2].recorded_at > 0.0 else 1,
            item[2].recorded_at if item[2].recorded_at > 0.0 else float("inf"),
            item[1],
            item[0],
        ),
    )

    # Partition into execution sessions without interleaving repeated invocations of the same goal.
    @dataclass
    class _GoalSession:
        identity: tuple[str, str | None, str | None]
        items: list[tuple[str, int, _NormalizedStep]] = field(default_factory=list)
        seen_indices: set[int] = field(default_factory=set)
        closed: bool = False

        def add(self, item: tuple[str, int, _NormalizedStep]) -> None:
            step = item[2]
            self.items.append(item)
            if step.step_index is not None:
                self.seen_indices.add(step.step_index)
            if step.action_name in _TERMINAL_ACTIONS:
                self.closed = True

        def accepts_healed_slot(self, step: _NormalizedStep) -> bool:
            if step.step_index is None or not self.seen_indices:
                return False
            if step.step_index in self.seen_indices:
                return False
            return step.step_index < max(self.seen_indices)

    sessions: list[_GoalSession] = []
    for item in chronological:
        _, _, step = item
        ident = (step.goal or "__default__", step.context_hash, step.session_id)

        if sessions and sessions[-1].identity == ident:
            cur = sessions[-1]
            idx_collides = step.step_index is not None and step.step_index in cur.seen_indices
            if not idx_collides and (not cur.closed or cur.accepts_healed_slot(step)):
                cur.add(item)
                continue

        # If a single earlier step of a previous session was healed later (so its `recorded_at`
        # is newer than the rest of that session), merge it back into that session rather than
        # splitting it off as a trailing orphan step.
        merged = False
        for prev in reversed(sessions):
            if prev.identity == ident and prev.accepts_healed_slot(step):
                prev.add(item)
                merged = True
                break
        if merged:
            continue

        new_session = _GoalSession(identity=ident)
        new_session.add(item)
        sessions.append(new_session)

    ordered: list[_NormalizedStep] = []
    for session in sessions:
        session.items.sort(
            key=lambda item: (
                item[2].step_index if item[2].step_index is not None else 10**9,
                item[2].recorded_at if item[2].recorded_at > 0.0 else float("inf"),
                item[1],
                item[0],
            )
        )
        ordered.extend(item[2] for item in session.items)
    return ordered


def _load_json_file(path: Path) -> list[_TestInput]:
    """Load one JSON file (ReplayCache v1/v2, TestEvidence, or step list) into `_TestInput`s."""
    try:
        raw_text = path.read_text(encoding="utf-8")
        payload: Any = json.loads(raw_text)
    except (OSError, ValueError) as exc:
        raise ReplayCacheError(f"Failed to read JSON cache file {path}: {exc}") from exc

    source_str = str(path)

    # Case 1: JSON array -> either list of TestEvidence objects or list of step/action dicts
    if isinstance(payload, list):
        if not payload:
            return []
        if all(isinstance(item, Mapping) and "steps" in item for item in payload):
            results: list[_TestInput] = []
            for idx, item in enumerate(payload):
                results.extend(_parse_test_evidence_or_steps_dict(item, f"{path.stem}_{idx + 1}", source_str))
            return results
        steps = [_parse_list_step_item(item) for item in payload if isinstance(item, Mapping)]
        return [_TestInput(original_name=path.stem, steps=steps, source_file=source_str)] if steps else []

    if not isinstance(payload, Mapping):
        raise ReplayCacheError(f"Unsupported JSON structure in {path}: expected object or array")

    # Case 2: TestEvidence JSON object (`{"test_name": ..., "steps": [...]}`)
    if "steps" in payload and isinstance(payload["steps"], list):
        return _parse_test_evidence_or_steps_dict(payload, path.stem, source_str)

    # Case 3: ReplayCacheStore v1/v2 document (`{"entries": ..., "entry_meta": ...}`)
    test_name = str(payload.get("test_name") or path.stem)
    if "entries" in payload:
        entries = payload.get("entries")
        entry_meta = payload.get("entry_meta")
        meta_map = entry_meta if isinstance(entry_meta, Mapping) else {}

        if isinstance(entries, Mapping):
            indexed: list[tuple[str, int, _NormalizedStep]] = []
            for idx, (entry_key, raw_entry) in enumerate(entries.items()):
                if not isinstance(raw_entry, Mapping):
                    continue
                raw_meta = meta_map.get(entry_key)
                step = _step_from_cache_entry(
                    raw_entry,
                    raw_meta if isinstance(raw_meta, Mapping) else None,
                )
                indexed.append((str(entry_key), idx, step))
            ordered = _order_cache_steps(indexed)
            return [_TestInput(original_name=test_name, steps=ordered, source_file=source_str)]

        if isinstance(entries, list):
            steps = [
                _step_from_cache_entry(item)
                for item in entries
                if isinstance(item, Mapping)
            ]
            return [_TestInput(original_name=test_name, steps=steps, source_file=source_str)]

        raise ReplayCacheError(f"Invalid 'entries' field in {path}: expected object or list")

    # Case 4: Legacy flat map `{cache_key: AgentAction_dict}`
    if all(isinstance(v, Mapping) and "action" in v for v in payload.values()) and payload:
        indexed = []
        for idx, (entry_key, raw_entry) in enumerate(payload.items()):
            step = _step_from_cache_entry(raw_entry)
            indexed.append((str(entry_key), idx, step))
        ordered = _order_cache_steps(indexed)
        return [_TestInput(original_name=path.stem, steps=ordered, source_file=source_str)]

    raise ReplayCacheError(
        f"Unrecognized cache/evidence JSON schema in {path}: expected 'entries', 'steps', or action map"
    )


def _parse_list_step_item(item: Mapping[str, Any]) -> _NormalizedStep:
    """Parse a single dict element from a JSON list (either `StepRecord` or cache entry)."""
    if "outcome" in item and isinstance(item.get("action"), Mapping):
        try:
            rec = StepRecord.model_validate(item)
            return _build_step_from_step_record(rec)
        except ValidationError:
            pass
    return _step_from_cache_entry(item)


def _parse_test_evidence_or_steps_dict(
    payload: Mapping[str, Any],
    fallback_name: str,
    source_file: str,
) -> list[_TestInput]:
    """Parse a `TestEvidence` dict or `{test_name, steps}` dict into `_TestInput`."""
    try:
        evidence = TestEvidence.model_validate(payload)
        steps = [_build_step_from_step_record(s) for s in evidence.steps]
        return [_TestInput(original_name=evidence.test_name or fallback_name, steps=steps, source_file=source_file)]
    except ValidationError:
        test_name = str(payload.get("test_name") or fallback_name)
        raw_steps = payload.get("steps") or []
        steps = [_parse_list_step_item(s) for s in raw_steps if isinstance(s, Mapping)]
        return [_TestInput(original_name=test_name, steps=steps, source_file=source_file)]


def _normalize_mark_lookup(
    marks: Mapping[int, ElementMark | Mapping[str, Any]] | Sequence[ElementMark | Mapping[str, Any]] | None,
) -> dict[int, ElementMark | Mapping[str, Any]] | None:
    if marks is None:
        return None
    if isinstance(marks, Mapping):
        return {int(k): v for k, v in marks.items()}
    lookup: dict[int, ElementMark | Mapping[str, Any]] = {}
    for idx, item in enumerate(marks, start=1):
        if isinstance(item, ElementMark):
            lookup[item.mark_id] = item
        elif isinstance(item, Mapping) and isinstance(item.get("mark_id"), int):
            lookup[int(item["mark_id"])] = item
        else:
            lookup[idx] = item
    return lookup


def _compile_single_test(
    test_input: _TestInput,
    *,
    func_name: str,
    options: EjectOptions,
    used_imports: set[str],
) -> tuple[list[str], CompiledTestSpec]:
    """Compile one `_TestInput` into Python source lines and a `CompiledTestSpec`."""
    await_prefix = "await " if options.async_mode else ""
    locator_counts: Counter[str] = Counter()
    warnings: list[str] = []
    body_lines: list[str] = []

    # Determine initial URL across steps
    first_step = test_input.steps[0] if test_input.steps else None
    first_is_navigate = first_step is not None and first_step.action_name == ActionType.NAVIGATE.value

    initial_raw_url = ""
    for st in test_input.steps:
        if st.action_name == ActionType.NAVIGATE.value and st.action is not None and st.action.url:
            initial_raw_url = st.action.url
            break
        if st.url_before:
            initial_raw_url = st.url_before
            break

    initial_url = _rewrite_url(initial_raw_url, options.base_url) if initial_raw_url else ""
    current_url = ""
    last_asserted_url = ""
    last_asserted_path_only = ""
    current_url_from_cache_after = False

    def _already_asserted(candidate_url: str, *, use_path_only: bool) -> bool:
        if last_asserted_url and _urls_represent_same_location(candidate_url, last_asserted_url):
            return True
        if last_asserted_path_only and _extract_url_path_only(candidate_url) == last_asserted_path_only:
            return True
        if use_path_only and last_asserted_url:
            return _extract_url_path_only(candidate_url) == _extract_url_path_only(last_asserted_url)
        return False

    # Emit initial navigation when recording didn't start with an explicit NAVIGATE step
    if initial_url and not first_is_navigate:
        if _is_full_http_url(initial_url):
            body_lines.append(f"{await_prefix}page.goto({_py_str(initial_url)})")
            current_url = initial_url
        else:
            used_imports.add("os")
            body_lines.append(
                'base_url = os.environ.get("BASE_URL", "http://localhost:3000").rstrip("/")'
            )
            rel = initial_url if initial_url.startswith("/") else f"/{initial_url}"
            body_lines.append(f"{await_prefix}page.goto(base_url + {_py_str(rel)})")
            warnings.append(
                f"{func_name}: relative start path {initial_url!r} uses BASE_URL env var (pass --base-url to hardcode)"
            )
            current_url = initial_url

    last_goal = ""
    compiled_step_count = 0

    for idx, step in enumerate(test_input.steps, start=1):
        compiled_step_count += 1
        if step.goal and step.goal != last_goal:
            body_lines.append(f"# Goal: {_sanitize_comment(step.goal)}")
            last_goal = step.goal

        action_name = step.action_name
        action = step.action

        # Detect URL transition observed between previous step and this step (e.g. ReplayCacheStore `path`)
        if (
            idx > 1
            and step.url_before
            and action_name not in (ActionType.NAVIGATE.value, ActionType.DONE.value)
        ):
            observed_before = _rewrite_url(step.url_before, options.base_url)
            if (
                observed_before
                and current_url
                and not _urls_represent_same_location(observed_before, current_url)
                and not (
                    last_asserted_path_only
                    and _extract_url_path_only(observed_before) == last_asserted_path_only
                )
            ):
                current_url = observed_before
                current_url_from_cache_after = False
                if options.emit_expect_assertions and not _already_asserted(
                    observed_before, use_path_only=False
                ):
                    used_imports.add("expect")
                    body_lines.append(
                        _build_url_expect_stmt(
                            observed_before,
                            await_prefix=await_prefix,
                            used_imports=used_imports,
                        )
                    )
                    last_asserted_url = observed_before
                    last_asserted_path_only = ""

        if action_name == ActionType.NAVIGATE.value:
            raw_nav = (action.url if action is not None and action.url else "") or step.url_after or step.url_before
            nav_url = _rewrite_url(raw_nav, options.base_url)
            if nav_url:
                if _is_full_http_url(nav_url):
                    body_lines.append(f"{await_prefix}page.goto({_py_str(nav_url)})")
                else:
                    used_imports.add("os")
                    rel = nav_url if nav_url.startswith("/") else f"/{nav_url}"
                    body_lines.append(
                        f'{await_prefix}page.goto(os.environ.get("BASE_URL", "http://localhost:3000").rstrip("/") + {_py_str(rel)})'
                    )
                current_url = nav_url
                if options.emit_expect_assertions:
                    used_imports.add("expect")
                    body_lines.append(
                        _build_url_expect_stmt(nav_url, await_prefix=await_prefix, used_imports=used_imports)
                    )
                    last_asserted_url = nav_url
            else:
                warnings.append(f"{func_name} step {idx}: NAVIGATE action missing URL")
                body_lines.append("# Skipped navigate: missing target URL")
            continue

        if action_name == ActionType.DONE.value:
            reason_note = _sanitize_comment(step.reason) if step.reason else "flow completed"
            body_lines.append(f"# Recorded completion: {reason_note}")
            done_from_cache_after = bool(step.from_cache and step.url_after)
            done_url = _rewrite_url(step.url_after or step.url_before or current_url, options.base_url)
            if done_url:
                current_url = done_url
                current_url_from_cache_after = done_from_cache_after
            if (
                options.emit_expect_assertions
                and current_url
                and not _already_asserted(current_url, use_path_only=done_from_cache_after)
            ):
                used_imports.add("expect")
                body_lines.append(
                    _build_url_expect_stmt(
                        current_url,
                        await_prefix=await_prefix,
                        used_imports=used_imports,
                        path_only_regex=done_from_cache_after,
                    )
                )
                last_asserted_url = current_url
                last_asserted_path_only = (
                    _extract_url_path_only(current_url) if done_from_cache_after else ""
                )
            continue

        if action_name in (ActionType.FAIL.value, "abort"):
            reason_note = _sanitize_comment(step.reason) if step.reason else "recorded failure/abort"
            body_lines.append(f"# Recorded abort: {reason_note}")
            warnings.append(f"{func_name} step {idx}: recorded {action_name} ({reason_note})")
            continue

        if action_name == ActionType.SCROLL.value:
            direction = (action.direction if action is not None and action.direction else "down").strip().lower()
            amount = int(action.amount) if action is not None and action.amount is not None else 500
            if direction == "up":
                dx, dy = 0, -amount
            elif direction == "left":
                dx, dy = -amount, 0
            elif direction == "right":
                dx, dy = amount, 0
            else:
                dx, dy = 0, amount
            body_lines.append(f"{await_prefix}page.mouse.wheel({dx}, {dy})")
            continue

        if action_name == ActionType.WAIT.value:
            ms = int(action.duration_ms) if action is not None and action.duration_ms is not None else 500
            body_lines.append(
                f"{await_prefix}page.wait_for_timeout({ms})  # TODO: replace fixed wait with deterministic assertion"
            )
            continue

        if action_name == ActionType.DEEP_LINK.value:
            raw_link = (action.url if action is not None and action.url else "") or step.url_after
            link_url = _rewrite_url(raw_link, options.base_url)
            if link_url:
                body_lines.append(f"{await_prefix}page.goto({_py_str(link_url)})")
                current_url = link_url
            else:
                body_lines.append("# Skipped deep_link: missing URL")
                warnings.append(f"{func_name} step {idx}: deep_link missing URL")
            continue

        if action_name == ActionType.HANDLE_DIALOG.value:
            dlg_action = (action.dialog_action if action is not None and action.dialog_action else "accept").strip().lower()
            prompt_text = action.dialog_prompt_text if action is not None else None
            if dlg_action == "dismiss":
                body_lines.append("# Recorded dialog handling: dismiss")
                if options.async_mode:
                    handler_name = f"_handle_dialog_{idx}"
                    body_lines.append(f"async def {handler_name}(dialog):")
                    body_lines.append("    await dialog.dismiss()")
                    body_lines.append(f'page.once("dialog", {handler_name})')
                else:
                    body_lines.append('page.once("dialog", lambda dialog: dialog.dismiss())')
            else:
                body_lines.append("# Recorded dialog handling: accept")
                if options.async_mode:
                    handler_name = f"_handle_dialog_{idx}"
                    body_lines.append(f"async def {handler_name}(dialog):")
                    if prompt_text is not None:
                        body_lines.append(f"    await dialog.accept({_py_str(prompt_text)})")
                    else:
                        body_lines.append("    await dialog.accept()")
                    body_lines.append(f'page.once("dialog", {handler_name})')
                else:
                    if prompt_text is not None:
                        body_lines.append(
                            f'page.once("dialog", lambda dialog: dialog.accept({_py_str(prompt_text)}))'
                        )
                    else:
                        body_lines.append('page.once("dialog", lambda dialog: dialog.accept())')
            continue

        if action_name == ActionType.SWITCH_TAB.value:
            raw_tab_idx = action.tab_index if action is not None else None
            tab_idx = int(raw_tab_idx) if raw_tab_idx is not None else 0
            if raw_tab_idx is None:
                warnings.append(
                    f"{func_name} step {idx}: switch_tab missing tab_index, defaulted to 0"
                )
            if tab_idx >= 0:
                min_pages = tab_idx + 1
                cond = f"len(page.context.pages) > {tab_idx}"
                assert_cond = f"len(_pages) > {tab_idx}"
            else:
                min_pages = abs(tab_idx)
                cond = f"len(page.context.pages) >= {min_pages}"
                assert_cond = f"len(_pages) >= {min_pages}"
            body_lines.append("for _ in range(30):")
            body_lines.append(f"    if {cond}:")
            body_lines.append("        break")
            body_lines.append(f"    {await_prefix}page.wait_for_timeout(50)")
            body_lines.append("_pages = page.context.pages")
            body_lines.append(
                f'assert {assert_cond}, '
                f'f"Expected at least {min_pages} open tabs, got {{len(_pages)}}"'
            )
            body_lines.append(f"page = _pages[{tab_idx}]")
            body_lines.append(f"{await_prefix}page.bring_to_front()")
            step_url_before = (
                _rewrite_url(step.url_before, options.base_url) if step.url_before else current_url
            )
            step_url_after = _rewrite_url(step.url_after, options.base_url) if step.url_after else ""
            cache_after_only = bool(step.from_cache and step.url_after)
            same_as_before = (
                _extract_url_path_only(step_url_after) == _extract_url_path_only(step_url_before)
                if cache_after_only and step_url_before
                else _urls_represent_same_location(step_url_after, step_url_before)
            )
            if step_url_after and not same_as_before:
                current_url = step_url_after
                current_url_from_cache_after = cache_after_only
                if options.emit_expect_assertions and not _already_asserted(
                    step_url_after, use_path_only=cache_after_only
                ):
                    used_imports.add("expect")
                    body_lines.append(
                        _build_url_expect_stmt(
                            step_url_after,
                            await_prefix=await_prefix,
                            used_imports=used_imports,
                            path_only_regex=cache_after_only,
                        )
                    )
                    last_asserted_url = step_url_after
                    last_asserted_path_only = (
                        _extract_url_path_only(step_url_after) if cache_after_only else ""
                    )
            continue

        # Target-based actions: resolve Playwright locator
        locator_expr, strategy = resolve_playwright_locator(
            step.target_meta,
            fallback_coords=step.target_coords,
            nth=step.disambiguate_nth,
        )
        if strategy != "none":
            locator_counts[strategy] += 1

        if action_name in (ActionType.CLICK.value, ActionType.TAP.value):
            if strategy not in ("coordinate", "none"):
                body_lines.append(f"{await_prefix}{locator_expr}.click()")
            elif strategy == "coordinate" and step.target_coords is not None:
                cx, cy = step.target_coords
                body_lines.append("# TODO: replace coordinate fallback with semantic locator")
                body_lines.append(f"{await_prefix}page.mouse.click({_format_coord(cx)}, {_format_coord(cy)})")
                warnings.append(f"{func_name} step {idx}: fell back to coordinate click")
            else:
                body_lines.append("# Skipped click: missing target locator and coordinates")
                warnings.append(f"{func_name} step {idx}: click missing target metadata")

        elif action_name == ActionType.DOUBLE_CLICK.value:
            if strategy not in ("coordinate", "none"):
                body_lines.append(f"{await_prefix}{locator_expr}.dblclick()")
            elif strategy == "coordinate" and step.target_coords is not None:
                cx, cy = step.target_coords
                body_lines.append("# TODO: replace coordinate fallback with semantic locator")
                body_lines.append(f"{await_prefix}page.mouse.dblclick({_format_coord(cx)}, {_format_coord(cy)})")
                warnings.append(f"{func_name} step {idx}: fell back to coordinate double-click")
            else:
                body_lines.append("# Skipped double_click: missing target locator")
                warnings.append(f"{func_name} step {idx}: double_click missing target metadata")

        elif action_name == ActionType.RIGHT_CLICK.value:
            if strategy not in ("coordinate", "none"):
                body_lines.append(f'{await_prefix}{locator_expr}.click(button="right")')
            elif strategy == "coordinate" and step.target_coords is not None:
                cx, cy = step.target_coords
                body_lines.append("# TODO: replace coordinate fallback with semantic locator")
                body_lines.append(
                    f'{await_prefix}page.mouse.click({_format_coord(cx)}, {_format_coord(cy)}, button="right")'
                )
                warnings.append(f"{func_name} step {idx}: fell back to coordinate right-click")
            else:
                body_lines.append("# Skipped right_click: missing target locator")
                warnings.append(f"{func_name} step {idx}: right_click missing target metadata")

        elif action_name in (ActionType.FILL.value, ActionType.TYPE.value):
            raw_val = action.text if action is not None and action.text is not None else ""
            is_sensitive = options.redact_sensitive_fills and _is_sensitive_fill(
                raw_val,
                step.target_meta,
                target_description=step.target_description,
                reason=step.reason,
            )
            if is_sensitive:
                used_imports.add("os")
                env_var = _derive_secret_env_name(step.target_meta, step.target_description)
                val_expr = f'os.environ.get({_py_str(env_var)}, "CHANGE_ME")'
                inline_note = "  # TODO: provide secret via environment variable"
                warnings.append(
                    f"{func_name} step {idx}: redacted sensitive {action_name} value into env var {env_var}"
                )
            else:
                val_expr = _py_str(raw_val)
                inline_note = ""

            method = "fill" if action_name == ActionType.FILL.value else "press_sequentially"
            if strategy not in ("coordinate", "none"):
                body_lines.append(f"{await_prefix}{locator_expr}.{method}({val_expr}){inline_note}")
            elif strategy == "coordinate" and step.target_coords is not None:
                cx, cy = step.target_coords
                body_lines.append("# TODO: replace coordinate fallback with semantic locator")
                body_lines.append(f"{await_prefix}page.mouse.click({_format_coord(cx)}, {_format_coord(cy)})")
                body_lines.append(f"{await_prefix}page.keyboard.type({val_expr}){inline_note}")
                warnings.append(f"{func_name} step {idx}: fell back to coordinate {action_name}")
            elif action_name == ActionType.TYPE.value:
                body_lines.append(f"{await_prefix}page.keyboard.type({val_expr}){inline_note}")
            else:
                body_lines.append(f"# Skipped {action_name}: missing target locator")
                warnings.append(f"{func_name} step {idx}: {action_name} missing target metadata")

        elif action_name == ActionType.PRESS.value:
            key = (action.key if action is not None and action.key else "") or (
                action.text if action is not None and action.text else "Enter"
            )
            if strategy not in ("coordinate", "none"):
                body_lines.append(f"{await_prefix}{locator_expr}.press({_py_str(key)})")
            else:
                body_lines.append(f"{await_prefix}page.keyboard.press({_py_str(key)})")

        elif action_name == ActionType.SELECT.value:
            option_val = action.text if action is not None and action.text is not None else ""
            if strategy not in ("coordinate", "none"):
                body_lines.append(f"{await_prefix}{locator_expr}.select_option({_py_str(option_val)})")
            else:
                body_lines.append(f"# Skipped select ({_sanitize_comment(option_val)}): missing target locator")
                warnings.append(f"{func_name} step {idx}: select missing target locator")

        elif action_name == ActionType.HOVER.value:
            if strategy not in ("coordinate", "none"):
                body_lines.append(f"{await_prefix}{locator_expr}.hover()")
            elif strategy == "coordinate" and step.target_coords is not None:
                cx, cy = step.target_coords
                body_lines.append("# TODO: replace coordinate fallback with semantic locator")
                body_lines.append(f"{await_prefix}page.mouse.move({_format_coord(cx)}, {_format_coord(cy)})")
                warnings.append(f"{func_name} step {idx}: fell back to coordinate hover")
            else:
                body_lines.append("# Skipped hover: missing target locator")
                warnings.append(f"{func_name} step {idx}: hover missing target metadata")

        elif action_name == ActionType.DRAG_AND_DROP.value:
            dest_expr, dest_strategy = resolve_playwright_locator(
                step.destination_meta,
                fallback_coords=step.destination_coords,
            )
            if dest_strategy != "none":
                locator_counts[dest_strategy] += 1
            if strategy not in ("coordinate", "none") and dest_strategy not in ("coordinate", "none"):
                body_lines.append(f"{await_prefix}{locator_expr}.drag_to({dest_expr})")
            elif step.target_coords is not None and step.destination_coords is not None:
                sx, sy = step.target_coords
                dx_c, dy_c = step.destination_coords
                body_lines.append("# TODO: replace coordinate fallback with semantic locator")
                body_lines.append(f"{await_prefix}page.mouse.move({_format_coord(sx)}, {_format_coord(sy)})")
                body_lines.append(f"{await_prefix}page.mouse.down()")
                body_lines.append(f"{await_prefix}page.mouse.move({_format_coord(dx_c)}, {_format_coord(dy_c)})")
                body_lines.append(f"{await_prefix}page.mouse.up()")
                warnings.append(f"{func_name} step {idx}: fell back to coordinate drag_and_drop")
            else:
                body_lines.append("# Skipped drag_and_drop: missing source or destination locator")
                warnings.append(f"{func_name} step {idx}: drag_and_drop missing locator metadata")

        elif action_name == ActionType.UPLOAD_FILE.value:
            files = (
                list(action.file_paths)
                if action is not None and action.file_paths
                else ([action.text] if action is not None and action.text else [])
            )
            if strategy not in ("coordinate", "none") and files:
                body_lines.append(f"{await_prefix}{locator_expr}.set_input_files({_py_list(files)})")
            else:
                body_lines.append("# Skipped upload_file: missing locator or file paths")
                warnings.append(f"{func_name} step {idx}: upload_file missing locator or files")

        else:
            body_lines.append(
                f"# Unsupported/mobile action {_sanitize_comment(action_name)} — manual review required"
            )
            warnings.append(f"{func_name} step {idx}: action {action_name!r} emitted as comment")

        # Emit URL transition assertion when an action navigates to a new URL
        step_url_before = _rewrite_url(step.url_before, options.base_url) if step.url_before else current_url
        step_url_after = _rewrite_url(step.url_after, options.base_url) if step.url_after else ""
        cache_after_only = bool(step.from_cache and step.url_after)
        same_as_before = (
            _extract_url_path_only(step_url_after) == _extract_url_path_only(step_url_before)
            if cache_after_only and step_url_before
            else _urls_represent_same_location(step_url_after, step_url_before)
        )
        if step_url_after and not same_as_before:
            current_url = step_url_after
            current_url_from_cache_after = cache_after_only
            if options.emit_expect_assertions and not _already_asserted(
                step_url_after, use_path_only=cache_after_only
            ):
                used_imports.add("expect")
                body_lines.append(
                    _build_url_expect_stmt(
                        step_url_after,
                        await_prefix=await_prefix,
                        used_imports=used_imports,
                        path_only_regex=cache_after_only,
                    )
                )
                last_asserted_url = step_url_after
                last_asserted_path_only = (
                    _extract_url_path_only(step_url_after) if cache_after_only else ""
                )
        elif step_url_before and not current_url:
            current_url = step_url_before

    # Final URL check if no explicit DONE step emitted it and URL changed from initial
    final_url = current_url or initial_url
    if (
        options.emit_expect_assertions
        and final_url
        and not _already_asserted(final_url, use_path_only=current_url_from_cache_after)
        and not _urls_represent_same_location(final_url, initial_url)
    ):
        used_imports.add("expect")
        body_lines.append(
            _build_url_expect_stmt(
                final_url,
                await_prefix=await_prefix,
                used_imports=used_imports,
                path_only_regex=current_url_from_cache_after,
            )
        )

    # Assemble function definition
    def_kw = "async def" if options.async_mode else "def"
    if options.include_harness:
        if options.async_mode:
            sig = f"{def_kw} {func_name}(page: Page, async_harness: AsyncAssertionHarness) -> None:"
        else:
            sig = f"{def_kw} {func_name}(page: Page, harness: AssertionHarness) -> None:"
    else:
        sig = f"{def_kw} {func_name}(page: Page) -> None:"
    func_lines: list[str] = []
    if options.async_mode:
        used_imports.add("pytest")
        func_lines.append("@pytest.mark.asyncio")
    func_lines.extend(
        [
            sig,
            f'    """Ejected Playwright test compiled from {_sanitize_docstring(test_input.original_name)}."""',
        ]
    )

    has_executable_stmt = any(line and not line.lstrip().startswith("#") for line in body_lines)

    if options.include_harness:
        if options.async_mode:
            func_lines.extend(
                [
                    "    async with attach_async_playwright_page(",
                    "        page,",
                    "        async_harness,",
                    "        invariants={",
                    '            "no_5xx": True,',
                    '            "no_console_errors": True,',
                    '            "no_page_errors": True,',
                    "        },",
                    "    ):",
                ]
            )
        else:
            func_lines.extend(
                [
                    "    with attach_playwright_page(",
                    "        page,",
                    "        harness,",
                    "        invariants={",
                    '            "no_5xx": True,',
                    '            "no_console_errors": True,',
                    '            "no_page_errors": True,',
                    "        },",
                    "    ):",
                ]
            )
        if not has_executable_stmt:
            for line in body_lines:
                func_lines.append(f"        {line}")
            func_lines.append("        pass")
        else:
            for line in body_lines:
                func_lines.append(f"        {line}")
        if options.async_mode:
            func_lines.append("    await async_harness.afinalize()")
        else:
            func_lines.append("    harness.verify()")
    else:
        if not has_executable_stmt:
            for line in body_lines:
                func_lines.append(f"    {line}")
            func_lines.append("    pass")
        else:
            for line in body_lines:
                func_lines.append(f"    {line}")

    spec = CompiledTestSpec(
        test_name=func_name,
        original_name=test_input.original_name,
        step_count=compiled_step_count,
        locator_stats=dict(sorted(locator_counts.items())),
        initial_url=initial_url,
        final_url=final_url,
        source_file=test_input.source_file,
        warnings=list(warnings),
    )
    return func_lines, spec


def _assemble_module(
    test_inputs: Sequence[_TestInput],
    *,
    options: EjectOptions,
    source_files: list[str],
) -> EjectResult:
    """Render all compiled tests into a formatted, AST-validated Python test module."""
    used_imports: set[str] = set()
    used_names: set[str] = set()
    func_blocks: list[list[str]] = []
    specs: list[CompiledTestSpec] = []
    total_locator_stats: Counter[str] = Counter()
    all_warnings: list[str] = []

    for test_input in test_inputs:
        base_name = _sanitize_test_identifier(test_input.original_name)
        func_name = _deduplicate_test_name(base_name, used_names)
        func_lines, spec = _compile_single_test(
            test_input,
            func_name=func_name,
            options=options,
            used_imports=used_imports,
        )
        func_blocks.append(func_lines)
        specs.append(spec)
        total_locator_stats.update(spec.locator_stats)
        all_warnings.extend(spec.warnings)

    header_lines: list[str] = [
        '"""Auto-generated deterministic Playwright tests ejected from Reinwright."""',
        "",
        "from __future__ import annotations",
        "",
    ]

    stdlib_imports = sorted(imp for imp in used_imports if imp in {"os", "re"})
    if stdlib_imports:
        for imp in stdlib_imports:
            header_lines.append(f"import {imp}")
        header_lines.append("")

    if "pytest" in used_imports:
        header_lines.append("import pytest")

    pw_mod = "playwright.async_api" if options.async_mode else "playwright.sync_api"
    pw_symbols = ["Page"]
    if "expect" in used_imports:
        pw_symbols.append("expect")
    header_lines.append(f"from {pw_mod} import {', '.join(pw_symbols)}")

    if options.include_harness:
        header_lines.append("")
        if options.async_mode:
            header_lines.append("from reinwright import AsyncAssertionHarness")
            header_lines.append(
                "from reinwright.harness.async_playwright_bridge import attach_async_playwright_page"
            )
        else:
            header_lines.append("from reinwright import AssertionHarness")
            header_lines.append("from reinwright.harness.playwright_bridge import attach_playwright_page")

    parts: list[str] = ["\n".join(header_lines)]
    for block in func_blocks:
        parts.append("\n".join(block))

    code = "\n\n\n".join(parts) + "\n"

    # Strict AST validation before returning or writing
    try:
        ast.parse(code)
    except SyntaxError as exc:
        raise ValueError(f"Ejected Playwright source failed AST validation: {exc}") from exc

    return EjectResult(
        code=code,
        test_names=[spec.test_name for spec in specs],
        step_count=sum(spec.step_count for spec in specs),
        locator_stats=dict(sorted(total_locator_stats.items())),
        source_files=list(source_files),
        warnings=all_warnings,
        ast_valid=True,
        tests=specs,
    )


def compile_steps_to_playwright(
    steps: Sequence[StepRecord],
    *,
    test_name: str = "ejected_flow",
    options: EjectOptions | None = None,
    marks: Mapping[int, ElementMark | Mapping[str, Any]]
    | Sequence[ElementMark | Mapping[str, Any]]
    | None = None,
    output_path: str | Path | None = None,
) -> EjectResult:
    """Compile an in-memory sequence of `StepRecord` objects into a Playwright test module."""
    resolved_options = options or EjectOptions()
    mark_lookup = _normalize_mark_lookup(marks)
    normalized = [_build_step_from_step_record(s, mark_lookup=mark_lookup) for s in steps]
    result = _assemble_module(
        [_TestInput(original_name=test_name, steps=normalized)],
        options=resolved_options,
        source_files=[],
    )
    if output_path is not None:
        written = _atomic_write_text(Path(output_path), result.code)
        result.output_path = str(written)
    return result


def compile_cache_to_playwright(
    source: str | Path | Sequence[StepRecord] | Mapping[str, Sequence[StepRecord]] | TestEvidence,
    *,
    output_path: str | Path | None = None,
    options: EjectOptions | None = None,
    test_name: str = "ejected_flow",
    marks: Mapping[int, ElementMark | Mapping[str, Any]]
    | Sequence[ElementMark | Mapping[str, Any]]
    | None = None,
) -> EjectResult:
    """Compile a Reinwright replay cache file/directory, `TestEvidence`, or `StepRecord`s into Playwright code.

    Args:
        source: One of:
            - `Path` / `str` pointing to a single `.json` cache or `TestEvidence` file
            - `Path` / `str` pointing to a directory of `.json` cache files (sorted deterministically)
            - In-memory `TestEvidence`
            - In-memory `Sequence[StepRecord]`
            - In-memory `Mapping[str, Sequence[StepRecord]]` mapping test names to steps
        output_path: Optional destination `.py` file path written atomically after AST validation.
        options: Optional :class:`EjectOptions` controlling async mode, harness, redaction, and assertions.
        test_name: Default test name when compiling a bare `Sequence[StepRecord]`.
        marks: Optional `ElementMark` lookup when compiling in-memory `StepRecord`s.

    Returns:
        :class:`EjectResult` containing generated source code, stats, warnings, and AST status.
    """
    resolved_options = options or EjectOptions()
    source_files: list[str] = []
    test_inputs: list[_TestInput] = []

    if isinstance(source, (str, Path)):
        src_path = Path(source)
        if not src_path.exists():
            raise FileNotFoundError(f"Cache source path does not exist: {src_path}")
        if src_path.is_dir():
            json_files = sorted(
                p
                for p in src_path.iterdir()
                if p.is_file()
                and p.suffix.lower() == ".json"
                and not p.name.endswith(".lock")
                and not p.name.startswith(".tmp-")
            )
            if not json_files:
                raise ValueError(f"No .json cache files found in directory: {src_path}")
            for json_file in json_files:
                loaded = _load_json_file(json_file)
                if loaded:
                    source_files.append(str(json_file))
                    test_inputs.extend(loaded)
        else:
            loaded = _load_json_file(src_path)
            source_files.append(str(src_path))
            test_inputs.extend(loaded)
    elif isinstance(source, TestEvidence):
        mark_lookup = _normalize_mark_lookup(marks)
        normalized = [_build_step_from_step_record(s, mark_lookup=mark_lookup) for s in source.steps]
        test_inputs.append(_TestInput(original_name=source.test_name or test_name, steps=normalized))
    elif isinstance(source, Mapping):
        mark_lookup = _normalize_mark_lookup(marks)
        for name, step_seq in source.items():
            normalized = [_build_step_from_step_record(s, mark_lookup=mark_lookup) for s in step_seq]
            test_inputs.append(_TestInput(original_name=str(name), steps=normalized))
    elif isinstance(source, Sequence) and not isinstance(source, (str, bytes)):
        mark_lookup = _normalize_mark_lookup(marks)
        normalized = []
        for item in source:
            if not isinstance(item, StepRecord):
                raise TypeError(f"Expected StepRecord in sequence, got {type(item).__name__}")
            normalized.append(_build_step_from_step_record(item, mark_lookup=mark_lookup))
        test_inputs.append(_TestInput(original_name=test_name, steps=normalized))
    else:
        raise TypeError(
            "source must be a Path/str, TestEvidence, Sequence[StepRecord], or Mapping[str, Sequence[StepRecord]]"
        )

    if not test_inputs:
        raise ValueError("No recorded tests or steps found in the provided source.")

    result = _assemble_module(
        test_inputs,
        options=resolved_options,
        source_files=source_files,
    )

    if output_path is not None:
        written = _atomic_write_text(Path(output_path), result.code)
        result.output_path = str(written)

    return result


__all__ = [
    "CompiledTestSpec",
    "EjectOptions",
    "EjectResult",
    "compile_cache_to_playwright",
    "compile_steps_to_playwright",
    "resolve_playwright_locator",
]
