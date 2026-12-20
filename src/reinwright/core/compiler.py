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
_CSS_HEX_ESCAPE_RE = re.compile(r"\\([0-9a-fA-F]{1,6})[ \t\r\n\f]?")
_CSS_CHAR_ESCAPE_RE = re.compile(r"\\([^\r\n\f0-9a-fA-F])")
_DESCENDANT_COMBINATOR_RE = re.compile(r"[\s>+~]")
_TARGET_DESC_RE = re.compile(r"^(?:\[\d+\]\s*)?<([A-Za-z][A-Za-z0-9_-]*)>\s*(.*)$")
_COORD_DESC_RE = re.compile(r"^\(\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*\)$")
_NON_IDENT_RE = re.compile(r"[^A-Za-z0-9_]+")
_NON_ENV_RE = re.compile(r"[^A-Za-z0-9]+")
_WHITESPACE_RE = re.compile(r"\s+")
_RAW_FRAME_CSS_RE = re.compile(r"^(?:[#.\[:*]|(?:i?frame)(?:$|[#.\[:\s>+~]))", re.IGNORECASE)
_SYNTHETIC_FRAME_RE = re.compile(r"^frame[_-](\d+)$", re.IGNORECASE)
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
    """Convert a `grounding.py` frame_path segment into a valid Playwright `frame_locator` selector."""
    sel = str(raw_frame or "").strip()
    if not sel:
        return None
    synth_match = _SYNTHETIC_FRAME_RE.match(sel)
    if synth_match:
        nth_idx = max(0, int(synth_match.group(1)) - 1)
        return f"iframe >> nth={nth_idx}"
    if _RAW_FRAME_CSS_RE.match(sel):
        return sel
    if sel.lower().startswith("about:"):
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


def _build_receiver(page_var: str, meta: Mapping[str, Any]) -> str:
    """Apply optional `frame_locator(...)` chaining when valid iframe selectors exist."""
    receiver = page_var
    frame_path = meta.get("frame_path")
    if isinstance(frame_path, Sequence) and not isinstance(frame_path, (str, bytes)):
        for frame_sel in frame_path:
            formatted = _format_frame_selector(str(frame_sel or ""))
            if formatted:
                receiver = f"{receiver}.frame_locator({_py_str(formatted)})"
    return receiver


def resolve_playwright_locator(
    mark_or_meta: ElementMark | Mapping[str, Any] | None,
    *,
    page_var: str = "page",
    fallback_coords: tuple[float, float] | None = None,
) -> tuple[str, str]:
    """Resolve an `ElementMark` or fingerprint dict to `(playwright_locator_expr, strategy)`.

    Resolution priority:
      1. `get_by_role`: semantic explicit or implicit ARIA role with accessible name
      2. `get_by_label`: `aria_label` / `label` (or form-control `name` without role)
      3. `get_by_placeholder`: `placeholder` attribute
      4. `get_by_test_id`: `[data-testid="..."]` or `[data-test-id="..."]`
      5. `get_by_text`: visible element text (`exact=True`)
      6. `locator`: CSS selector fallback
      7. `coordinate`: coordinate fallback marker (`x, y`) when no locator metadata exists
    """
    meta = _normalize_meta_dict(mark_or_meta)
    receiver = _build_receiver(page_var, meta)

    tag = str(meta.get("tag") or "").strip().lower()
    role = str(meta.get("role") or "").strip().lower()
    input_type = str(meta.get("input_type") or "").strip().lower()
    aria_label = str(meta.get("aria_label") or "").strip()
    explicit_label = str(meta.get("label") or "").strip()
    name = str(meta.get("name") or "").strip()
    text = str(meta.get("text") or "").strip()
    placeholder = str(meta.get("placeholder") or "").strip()
    selector = str(meta.get("selector") or "").strip()

    # Inputs without a <label> or aria-label whose `name` only came from `placeholder`
    # must use `get_by_placeholder(...)` instead of `get_by_label(...)` / `get_by_role(...)`.
    is_placeholder_only_input = (
        tag in _FORM_CONTROL_TAGS
        and bool(placeholder)
        and not aria_label
        and not explicit_label
        and (not name or name == placeholder)
    )

    # 1. get_by_role
    effective_role = _infer_semantic_role(tag, role, input_type)
    if effective_role and not is_placeholder_only_input:
        if effective_role in _INPUT_VALUE_ROLES:
            role_name = aria_label or explicit_label or name
        else:
            role_name = aria_label or explicit_label or name or text
        if role_name:
            return (
                f"{receiver}.get_by_role({_py_str(effective_role)}, name={_py_str(role_name)}, exact=True)",
                "get_by_role",
            )

    # 2. get_by_label
    label_text = (
        ""
        if is_placeholder_only_input
        else (aria_label or explicit_label or (name if tag in _FORM_CONTROL_TAGS else ""))
    )
    if label_text:
        return (f"{receiver}.get_by_label({_py_str(label_text)})", "get_by_label")

    # 3. get_by_placeholder
    if placeholder:
        return (f"{receiver}.get_by_placeholder({_py_str(placeholder)})", "get_by_placeholder")

    # 4. get_by_test_id (`data-testid` only; `data-test` / `data-test-id` use CSS locator)
    test_attr, test_id = _extract_test_id_attr(meta)
    if test_id:
        if test_attr == "data-testid":
            return (f"{receiver}.get_by_test_id({_py_str(test_id)})", "get_by_test_id")
        escaped_val = test_id.replace("\\", "\\\\").replace('"', '\\"')
        attr_selector = f'[{test_attr}="{escaped_val}"]'
        return (
            f"{receiver}.locator({_py_str(attr_selector)})",
            "locator",
        )

    # 5. get_by_text
    if text and len(text) <= 120 and "\n" not in text and "\r" not in text:
        return (f"{receiver}.get_by_text({_py_str(text)}, exact=True)", "get_by_text")

    # 6. locator (CSS selector fallback)
    if selector:
        return (f"{receiver}.locator({_py_str(selector)})", "locator")

    # Fallback: if text was multi-line or long and no selector existed, still prefer get_by_text over coords
    if text:
        compact_text = _WHITESPACE_RE.sub(" ", text).strip()
        if compact_text:
            return (f"{receiver}.get_by_text({_py_str(compact_text)})", "get_by_text")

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


def _derive_secret_env_name(meta: Mapping[str, Any], target_description: str) -> str:
    """Derive a clean, descriptive environment variable name for a redacted fill target."""
    candidates = [
        str(meta.get("aria_label") or ""),
        str(meta.get("label") or ""),
        str(meta.get("name") or ""),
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


def _build_url_expect_stmt(
    url: str,
    *,
    await_prefix: str,
    used_imports: set[str],
) -> str:
    """Build a Playwright `expect(page).to_have_url(...)` statement for full or relative URLs."""
    if _is_full_http_url(url):
        return f"{await_prefix}expect(page).to_have_url({_py_str(url)})"
    # Relative path (e.g. "/dashboard" from ReplayCacheStore): use regex suffix matcher
    used_imports.add("re")
    escaped_path = re.escape(url)
    pattern = rf"{escaped_path}(?:\?.*|#.*)?$" if "?" not in url and "#" not in url else rf"{escaped_path}$"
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
            "placeholder",
            "aria_label",
            "tag",
            "input_type",
            "bbox",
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
            "text",
            "placeholder",
            "aria_label",
            "label",
            "input_type",
            "selector",
            "test_id",
            "data_testid",
            "data_test_id",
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
    )


def _order_cache_steps(indexed_steps: list[tuple[str, int, _NormalizedStep]]) -> list[_NormalizedStep]:
    """Recover deterministic execution order from unordered dict-keyed ReplayCache entries.

    Deduplicates overwritten HEAL entries sharing `(goal, path, step_index, context_hash)`
    by retaining only the latest recorded action, groups entries by `goal` (preserving
    multi-goal chronological order via earliest `recorded_at`), and orders steps within
    each goal by `(step_index, recorded_at, key)`.
    """
    if len(indexed_steps) <= 1:
        return [item[2] for item in indexed_steps]

    # Deduplicate overwritten HEAL entries for the same (goal, path, step_index, context_hash)
    deduped_by_slot: dict[tuple[str, str, int, str | None], tuple[str, int, _NormalizedStep]] = {}
    passthrough: list[tuple[str, int, _NormalizedStep]] = []
    for item in indexed_steps:
        _, orig_idx, step = item
        if step.step_index is None:
            passthrough.append(item)
            continue
        slot = (step.goal, step.cache_path, step.step_index, step.context_hash)
        existing = deduped_by_slot.get(slot)
        if existing is None or (step.recorded_at, orig_idx) > (existing[2].recorded_at, existing[1]):
            deduped_by_slot[slot] = item

    deduped_items = [*deduped_by_slot.values(), *passthrough]

    groups: dict[str, list[tuple[str, int, _NormalizedStep]]] = {}
    for entry_key, orig_idx, step in deduped_items:
        group_key = step.goal or "__default__"
        groups.setdefault(group_key, []).append((entry_key, orig_idx, step))

    def _group_sort_key(group_items: list[tuple[str, int, _NormalizedStep]]) -> tuple[float, int, str]:
        timed = [s.recorded_at for _, _, s in group_items if s.recorded_at > 0.0]
        earliest_ts = min(timed) if timed else float("inf")
        min_idx = min(orig_idx for _, orig_idx, _ in group_items)
        min_key = min(k for k, _, _ in group_items)
        return (earliest_ts, min_idx, min_key)

    ordered_groups = sorted(groups.values(), key=_group_sort_key)
    ordered: list[_NormalizedStep] = []
    for group_items in ordered_groups:
        group_items.sort(
            key=lambda item: (
                item[2].step_index if item[2].step_index is not None else 10**9,
                item[2].recorded_at if item[2].recorded_at > 0.0 else float("inf"),
                item[1],
                item[0],
            )
        )
        ordered.extend(item[2] for item in group_items)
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
            if observed_before and current_url and observed_before != current_url:
                current_url = observed_before
                if options.emit_expect_assertions and observed_before != last_asserted_url:
                    used_imports.add("expect")
                    body_lines.append(
                        _build_url_expect_stmt(
                            observed_before,
                            await_prefix=await_prefix,
                            used_imports=used_imports,
                        )
                    )
                    last_asserted_url = observed_before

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
            done_url = _rewrite_url(step.url_after or step.url_before or current_url, options.base_url)
            if done_url:
                current_url = done_url
            if options.emit_expect_assertions and current_url and current_url != last_asserted_url:
                used_imports.add("expect")
                body_lines.append(
                    _build_url_expect_stmt(current_url, await_prefix=await_prefix, used_imports=used_imports)
                )
                last_asserted_url = current_url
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
            tab_idx = action.tab_index if action is not None and action.tab_index is not None else 0
            body_lines.append(f"# Recorded switch_tab (index={int(tab_idx)}) — review multi-tab handling")
            warnings.append(f"{func_name} step {idx}: switch_tab requires manual multi-page wiring")
            continue

        # Target-based actions: resolve Playwright locator
        locator_expr, strategy = resolve_playwright_locator(
            step.target_meta,
            fallback_coords=step.target_coords,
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
        if step_url_after and step_url_after != step_url_before:
            current_url = step_url_after
            if options.emit_expect_assertions and step_url_after != last_asserted_url:
                used_imports.add("expect")
                body_lines.append(
                    _build_url_expect_stmt(step_url_after, await_prefix=await_prefix, used_imports=used_imports)
                )
                last_asserted_url = step_url_after
        elif step_url_before and not current_url:
            current_url = step_url_before

    # Final URL check if no explicit DONE step emitted it and URL changed from initial
    final_url = current_url or initial_url
    if (
        options.emit_expect_assertions
        and final_url
        and final_url != last_asserted_url
        and final_url != initial_url
    ):
        used_imports.add("expect")
        body_lines.append(
            _build_url_expect_stmt(final_url, await_prefix=await_prefix, used_imports=used_imports)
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
