"""Deterministic Live-DOM extraction recipes and scalar coercion for `ai.read()`.

Synthesizes and executes DOM-selector + anchored-text recipes strictly against the
live page/snapshot so replay/heal runs remain zero-trust and never return stale
cached values.
"""

from __future__ import annotations

import json
import re
from typing import Any

from reinwright.types import PageSnapshot

_CURRENCY_SYMBOLS = "$€£¥₹₩₽₺₴₫₿¢"
_FLOAT_VALUE_PATTERN = (
    r"(?<!\d)(-?(?:"
    r"\d{1,3}(?:,\d{3})+(?:\.\d+)?"
    r"|\d{1,3}(?:\.\d{3})+(?:,\d+)?"
    r"|\d{1,3}(?:[ \u00a0\u202f]\d{3})+(?:[.,]\d+)?"
    r"|\d+(?:[.,]\d+)?"
    r"))(?!\d)"
)
_SPACE_GROUPED_FLOAT_RE = re.compile(r"^[1-9]\d{0,2}(?: \d{3})+(?:[.,]\d+)?$")
_US_THOUSANDS_INT_RE = re.compile(r"^[1-9]\d{0,2}(?:,\d{3})+$")
_EU_THOUSANDS_INT_RE = re.compile(r"^[1-9]\d{0,2}(?:\.\d{3})+$")


def normalize_lines(text: str) -> str:
    """Collapse horizontal whitespace per line while preserving line breaks."""
    lines = [" ".join(line.split()) for line in text.splitlines()]
    return "\n".join(line for line in lines if line)


def scalar_kind_and_needles(value: Any) -> tuple[str, list[str]] | None:
    """Return `(kind, candidate_strings)` for a scalar value, or `None` if unsupported."""
    if isinstance(value, bool):
        word = "true" if value else "false"
        return "bool", [word, word.capitalize(), word.upper()]
    if isinstance(value, int):
        return "int", [str(value), f"{value:,}"]
    if isinstance(value, float):
        base_strs = [f"{value:.2f}", str(value), f"{value:g}"]
        grouped_us_2f = f"{value:,.2f}"
        grouped_us_str = f"{value:,}"
        candidates: list[str] = [
            *base_strs,
            grouped_us_2f,
            grouped_us_str,
            *(s.replace(".", ",") for s in base_strs),
            grouped_us_2f.replace(",", "_").replace(".", ",").replace("_", "."),
            grouped_us_str.replace(",", "_").replace(".", ",").replace("_", "."),
            grouped_us_2f.replace(",", " "),
            grouped_us_2f.replace(",", " ").replace(".", ","),
            grouped_us_str.replace(",", " "),
            grouped_us_str.replace(",", " ").replace(".", ","),
        ]
        if value.is_integer():
            ival = int(value)
            candidates.extend(
                [
                    str(ival),
                    f"{ival:,}",
                    f"{ival:,}".replace(",", "."),
                    f"{ival:,}".replace(",", " "),
                ]
            )
        deduped = sorted(dict.fromkeys(candidates), key=len, reverse=True)
        return "float", deduped
    if isinstance(value, str):
        stripped = " ".join(value.split())
        if not stripped:
            return None
        return "str", [stripped]
    return None


def value_regex_for_kind(kind: str, matched_needle: str, has_suffix: bool) -> str:
    """Return an anchored capture regex for the extracted scalar kind."""
    if kind == "int":
        return (
            r"(?<!\d)(?<!\d\.)(-?\d+(?:,\d{3})*)(?![\d,])(?!\.\d)"
            if "," in matched_needle
            else r"(?<!\d)(?<!\d\.)(-?\d+)(?!\d|\.\d)"
        )
    if kind == "float":
        return _FLOAT_VALUE_PATTERN
    if kind == "bool":
        return r"\b(true|false|yes|no)\b"
    if has_suffix:
        return r"([^\n]+?)"
    return r"([^\n]+)"


def coerce_float_string(raw_text: str, *, decimal_sep: str | None = None) -> float:
    """Parse US/EU/space-grouped floats and currency strings cleanly without corruption.

    When *decimal_sep* is provided (``"."`` or ``","``), single-separator values with
    3 trailing digits (such as ``"1,234"`` in EU decimal format or ``"1.234"`` in EU
    thousands format) are disambiguated deterministically without 1000x corruption.
    """
    cleaned = (
        raw_text.replace("\u00a0", " ")
        .replace("\u202f", " ")
        .replace("\u2009", " ")
        .strip()
    )
    if not cleaned:
        raise ValueError(f"Cannot coerce {raw_text!r} to float")

    sign = ""
    if cleaned[0] in ("-", "+"):
        sign = cleaned[0]
        cleaned = cleaned[1:].strip()

    cleaned = cleaned.strip(_CURRENCY_SYMBOLS + " \t")

    if not sign and cleaned and cleaned[0] in ("-", "+"):
        sign = cleaned[0]
        cleaned = cleaned[1:].strip()

    cleaned = cleaned.strip(_CURRENCY_SYMBOLS + " \t")
    if not cleaned:
        raise ValueError(f"Cannot coerce {raw_text!r} to float")

    had_space_grouping = False
    if " " in cleaned:
        if not _SPACE_GROUPED_FLOAT_RE.fullmatch(cleaned):
            raise ValueError(f"Cannot coerce {raw_text!r} to float")
        had_space_grouping = True
        cleaned = cleaned.replace(" ", "")

    if had_space_grouping:
        cleaned = cleaned.replace(",", ".")
        return float(f"{sign}{cleaned}")

    has_comma = "," in cleaned
    has_dot = "." in cleaned

    if has_comma and has_dot:
        if cleaned.rfind(".") > cleaned.rfind(","):
            # US format: 1,234.56 or 1,234,567.89
            int_part, frac_part = cleaned.rsplit(".", 1)
            if "." in int_part or not _US_THOUSANDS_INT_RE.fullmatch(int_part):
                raise ValueError(f"Cannot coerce {raw_text!r} to float")
            cleaned = f"{int_part.replace(',', '')}.{frac_part}"
        else:
            # EU format: 1.234,56 or 1.234.567,89
            int_part, frac_part = cleaned.rsplit(",", 1)
            if "," in int_part or not _EU_THOUSANDS_INT_RE.fullmatch(int_part):
                raise ValueError(f"Cannot coerce {raw_text!r} to float")
            cleaned = f"{int_part.replace('.', '')}.{frac_part}"
    elif has_comma:
        if cleaned.count(",") > 1:
            if not _US_THOUSANDS_INT_RE.fullmatch(cleaned):
                raise ValueError(f"Cannot coerce {raw_text!r} to float")
            cleaned = cleaned.replace(",", "")
        else:
            int_part, frac_part = cleaned.split(",", 1)
            if (
                decimal_sep != ","
                and int_part.isdigit()
                and frac_part.isdigit()
                and len(frac_part) == 3
                and 1 <= len(int_part) <= 3
                and not int_part.startswith("0")
            ):
                # Grouped thousands integer such as "1,234"
                cleaned = f"{int_part}{frac_part}"
            else:
                cleaned = f"{int_part}.{frac_part}"
    elif has_dot:
        if cleaned.count(".") > 1:
            if not _EU_THOUSANDS_INT_RE.fullmatch(cleaned):
                raise ValueError(f"Cannot coerce {raw_text!r} to float")
            cleaned = cleaned.replace(".", "")
        elif decimal_sep == "," and _EU_THOUSANDS_INT_RE.fullmatch(cleaned):
            cleaned = cleaned.replace(".", "")

    return float(f"{sign}{cleaned}")


def _infer_float_decimal_sep(matched_text: str, expected_val: float) -> str | None:
    """Infer the decimal separator (``"."`` or ``","``) from a recorded float token."""
    cleaned = (
        matched_text.replace("\u00a0", " ")
        .replace("\u202f", " ")
        .replace("\u2009", " ")
        .strip()
        .lstrip("+-")
        .strip(_CURRENCY_SYMBOLS + " \t")
    )
    if not cleaned:
        return None
    has_comma = "," in cleaned
    has_dot = "." in cleaned
    if has_comma and has_dot:
        return "." if cleaned.rfind(".") > cleaned.rfind(",") else ","
    if has_comma:
        if cleaned.count(",") > 1:
            return "."
        try:
            eu_val = coerce_float_string(matched_text, decimal_sep=",")
        except ValueError:
            eu_val = None
        try:
            us_val = coerce_float_string(matched_text, decimal_sep=".")
        except ValueError:
            us_val = None
        eu_ok = eu_val is not None and abs(eu_val - expected_val) <= 1e-9
        us_ok = us_val is not None and abs(us_val - expected_val) <= 1e-9
        if eu_ok and not us_ok:
            return ","
        if us_ok and not eu_ok:
            return "."
        _, frac = cleaned.split(",", 1)
        return "," if len(frac) != 3 else None
    if has_dot:
        if cleaned.count(".") > 1:
            return ","
        try:
            eu_val = coerce_float_string(matched_text, decimal_sep=",")
        except ValueError:
            eu_val = None
        try:
            us_val = coerce_float_string(matched_text, decimal_sep=".")
        except ValueError:
            us_val = None
        if eu_val is not None and abs(eu_val - expected_val) <= 1e-9 and not (
            us_val is not None and abs(us_val - expected_val) <= 1e-9
        ):
            return ","
        return "."
    return None


def coerce_extracted_scalar(
    raw_text: str,
    kind: str,
    *,
    decimal_sep: str | None = None,
) -> Any:
    """Coerce a captured regex group string into the target scalar Python type."""
    cleaned = raw_text.strip()
    if kind == "int":
        return int(cleaned.replace(",", ""))
    if kind == "float":
        return coerce_float_string(cleaned, decimal_sep=decimal_sep)
    if kind == "bool":
        low = cleaned.lower()
        if low in ("true", "yes", "1"):
            return True
        if low in ("false", "no", "0"):
            return False
        raise ValueError(f"Cannot coerce {raw_text!r} to bool")
    return cleaned


def anchor_in_text(
    text: str,
    needles: list[str],
    kind: str,
) -> dict[str, str] | None:
    """Build prefix/suffix line anchors and regex for `needles` inside `text`."""
    norm = normalize_lines(text)
    if not norm:
        return None
    for needle in needles:
        start = 0
        while True:
            idx = norm.find(needle, start)
            if idx < 0:
                break
            end = idx + len(needle)
            if kind in ("int", "float"):
                prev_is_digit = idx > 0 and norm[idx - 1].isdigit()
                next_is_digit = end < len(norm) and norm[end].isdigit()
                prev_is_sep_digit = (
                    idx >= 2 and norm[idx - 1] in ".," and norm[idx - 2].isdigit()
                )
                next_is_sep_digit = (
                    end + 1 < len(norm) and norm[end] in ".," and norm[end + 1].isdigit()
                )
                if prev_is_digit or next_is_digit or prev_is_sep_digit or next_is_sep_digit:
                    start = idx + 1
                    continue
            elif kind == "bool":
                prev_is_alnum = idx > 0 and norm[idx - 1].isalnum()
                next_is_alnum = end < len(norm) and norm[end].isalnum()
                if prev_is_alnum or next_is_alnum:
                    start = idx + 1
                    continue
            line_start = norm.rfind("\n", 0, idx) + 1
            line_end = norm.find("\n", end)
            if line_end < 0:
                line_end = len(norm)
            prefix = norm[max(line_start, idx - 24) : idx]
            suffix = norm[end : min(line_end, end + 16)]
            # Keep suffix compact when prefix already has an alphanumeric label.
            has_label_prefix = any(ch.isalnum() for ch in prefix)
            if has_label_prefix and kind in ("int", "float", "bool"):
                suffix = ""
            pattern = value_regex_for_kind(kind, needle, bool(suffix))
            spec = {
                "prefix": prefix,
                "suffix": suffix,
                "pattern": pattern,
            }
            if has_label_prefix and match_anchored_text(norm, {**spec, "kind": kind}) == needle:
                return spec

            # On stacked mobile layouts (Android TextView / iOS StaticText), labels typically
            # sit on the line immediately preceding the value (e.g. "DHL Standard Delivery\n$5.99").
            # Expand prefix up to 2 preceding lines when the single-line anchor lacks label context
            # or matches an earlier occurrence ambiguously.
            prev_anchor_start = line_start
            for _ in range(2):
                if prev_anchor_start <= 0:
                    break
                prev_nl = norm.rfind("\n", 0, prev_anchor_start - 1)
                prev_anchor_start = prev_nl + 1 if prev_nl >= 0 else 0
                cand_prefix = norm[max(prev_anchor_start, idx - 64) : idx]
                cand_has_label = any(ch.isalnum() for ch in cand_prefix)
                cand_suffix = "" if cand_has_label and kind in ("int", "float", "bool") else suffix
                cand_pattern = value_regex_for_kind(kind, needle, bool(cand_suffix))
                cand_spec = {
                    "prefix": cand_prefix,
                    "suffix": cand_suffix,
                    "pattern": cand_pattern,
                }
                if match_anchored_text(norm, {**cand_spec, "kind": kind}) == needle:
                    return cand_spec

            if match_anchored_text(norm, {**spec, "kind": kind}) == needle:
                return spec
            start = idx + 1
    return None


def match_anchored_text(text: str, spec: dict[str, Any]) -> str | None:
    """Execute an anchored regex spec against `text` and return the captured value."""
    norm = normalize_lines(text)
    if not norm:
        return None
    prefix = str(spec.get("prefix") or "")
    suffix = str(spec.get("suffix") or "")
    pattern = str(spec.get("pattern") or "")
    if not pattern:
        return None
    kind = str(spec.get("kind") or "str")
    flags = re.IGNORECASE if kind == "bool" else 0
    full_regex = f"{re.escape(prefix)}{pattern}{re.escape(suffix)}"
    match = re.search(full_regex, norm, flags)
    if match is None:
        return None
    return match.group(1)


def find_dom_locator_via_page(page: Any, needles: list[str]) -> dict[str, Any] | None:
    """Locate the deepest visible DOM element containing a needle via 1-arg `page.evaluate`."""
    eval_fn = getattr(page, "evaluate", None)
    if not callable(eval_fn):
        return None
    params_json = json.dumps({"needles": needles})
    script = f"""(() => {{
  const params = {params_json};
  const needles = Array.isArray(params.needles) ? params.needles : [];
  if (!document || !document.body || needles.length === 0) return null;

  const escapeCss = (val) => {{
    if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {{
      return CSS.escape(val);
    }}
    return String(val).replace(/([^a-zA-Z0-9_-])/g, '\\\\$1');
  }};

  const buildSelector = (el) => {{
    if (el.id) {{
      const sel = '#' + escapeCss(el.id);
      try {{ if (document.querySelectorAll(sel).length === 1) return sel; }} catch (e) {{}}
    }}
    for (const attr of ['data-testid', 'data-test', 'data-ui-v2']) {{
      const v = el.getAttribute(attr);
      if (v) {{
        const sel = `[${{attr}}="${{escapeCss(v)}}"]`;
        try {{ if (document.querySelectorAll(sel).length === 1) return sel; }} catch (e) {{}}
      }}
    }}
    const parts = [];
    let cur = el;
    let depth = 0;
    while (cur && cur.nodeType === 1 && cur !== document.body && depth < 6) {{
      const tag = cur.tagName.toLowerCase();
      if (cur.id) {{
        parts.unshift('#' + escapeCss(cur.id));
        break;
      }}
      let idx = 1;
      let sib = cur.previousElementSibling;
      while (sib) {{
        if (sib.tagName === cur.tagName) idx += 1;
        sib = sib.previousElementSibling;
      }}
      parts.unshift(`${{tag}}:nth-of-type(${{idx}})`);
      cur = cur.parentElement;
      depth += 1;
    }}
    const sel = parts.join(' > ');
    try {{
      if (sel && document.querySelectorAll(sel).length === 1) return sel;
    }} catch (e) {{}}
    return null;
  }};

  const SKIP = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'META', 'LINK']);
  const normText = (el) => (el.innerText || el.textContent || '').replace(/[ \\t]+/g, ' ').trim();

  let best = null;
  const all = document.body.querySelectorAll('*');
  for (const el of all) {{
    if (SKIP.has(el.tagName)) continue;
    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity || '1') === 0) {{
      continue;
    }}
    const txt = normText(el);
    if (!txt || txt.length > 500) continue;
    let matchedNeedle = null;
    for (const n of needles) {{
      if (n && txt.includes(n)) {{
        matchedNeedle = n;
        break;
      }}
    }}
    if (!matchedNeedle) continue;
    let childHas = false;
    for (const child of el.children) {{
      if (SKIP.has(child.tagName)) continue;
      if (normText(child).includes(matchedNeedle)) {{
        childHas = true;
        break;
      }}
    }}
    if (childHas) continue;
    if (!best || txt.length < best.txt.length) {{
      const sel = buildSelector(el);
      if (sel) {{
        best = {{ selector: sel, txt, needle: matchedNeedle }};
      }}
    }}
  }}
  return best;
}})()"""
    try:
        res = eval_fn(script)
    except Exception:
        return None
    if isinstance(res, dict) and isinstance(res.get("selector"), str) and res.get("selector"):
        return res
    return None


def query_dom_selector_via_page(page: Any, selector: str) -> tuple[bool, bool, str]:
    """Query `selector` on `page` via 1-arg `evaluate`.

    Returns `(dom_supported, found, text)`.
    """
    eval_fn = getattr(page, "evaluate", None)
    if not callable(eval_fn):
        return False, False, ""
    selector_json = json.dumps(selector)
    script = f"""(() => {{
  const sel = {selector_json};
  if (!document || typeof document.querySelector !== 'function') return {{ found: false, text: '' }};
  const el = document.querySelector(sel);
  if (!el) return {{ found: false, text: '' }};
  const txt = (el.innerText || el.textContent || '');
  return {{ found: true, text: txt }};
}})()"""
    try:
        res = eval_fn(script)
    except Exception:
        return False, False, ""
    if not isinstance(res, dict) or "found" not in res:
        return False, False, ""
    return True, bool(res["found"]), str(res.get("text") or "")


def synthesize_extraction_recipe(
    *,
    validated_serializable: Any,
    wrapped: bool,
    page: Any,
    snapshot: PageSnapshot,
) -> dict[str, Any] | None:
    """Synthesize a deterministic Live-DOM Extraction Recipe for `ai.read()`."""
    if wrapped:
        target_fields: dict[str, Any] = {"value": validated_serializable}
    elif isinstance(validated_serializable, dict):
        target_fields = validated_serializable
    else:
        return None

    if not target_fields:
        return None

    fields_recipe: dict[str, dict[str, Any]] = {}
    for field_name, field_val in target_fields.items():
        scalar_info = scalar_kind_and_needles(field_val)
        if scalar_info is None:
            return None
        kind, needles = scalar_info

        dom_spec: dict[str, Any] | None = None
        dom_hit = find_dom_locator_via_page(page, needles) if page is not None else None
        if dom_hit is not None:
            dom_anchor = anchor_in_text(str(dom_hit.get("txt") or ""), needles, kind)
            if dom_anchor is not None:
                dom_spec = {
                    "selector": dom_hit["selector"],
                    "prefix": dom_anchor["prefix"],
                    "suffix": dom_anchor["suffix"],
                    "pattern": dom_anchor["pattern"],
                }

        text_anchor = anchor_in_text(snapshot.text_excerpt, needles, kind)
        if dom_spec is None and text_anchor is None:
            return None

        field_entry: dict[str, Any] = {"kind": kind}
        if kind == "float" and isinstance(field_val, float):
            sample_capture: str | None = None
            if dom_spec is not None and dom_hit is not None:
                sample_capture = match_anchored_text(
                    str(dom_hit.get("txt") or ""), {**dom_spec, "kind": kind}
                )
            if sample_capture is None and text_anchor is not None:
                sample_capture = match_anchored_text(
                    snapshot.text_excerpt, {**text_anchor, "kind": kind}
                )
            if sample_capture is not None:
                inferred_sep = _infer_float_decimal_sep(sample_capture, field_val)
                if inferred_sep is not None:
                    field_entry["decimal_sep"] = inferred_sep
        if dom_spec is not None:
            field_entry["dom"] = dom_spec
        if text_anchor is not None:
            field_entry["text"] = text_anchor
        fields_recipe[field_name] = field_entry

    return {
        "version": 1,
        "wrapped": wrapped,
        "fields": fields_recipe,
    }


def execute_extraction_recipe(
    recipe: dict[str, Any],
    *,
    page: Any,
    snapshot: PageSnapshot,
) -> Any:
    """Execute a Live-DOM Extraction Recipe strictly against the live page/snapshot."""
    fields = recipe.get("fields")
    if not isinstance(fields, dict) or not fields:
        raise ValueError("Extraction recipe contains no fields")

    extracted: dict[str, Any] = {}
    for field_name, field_spec in fields.items():
        if not isinstance(field_spec, dict):
            raise ValueError(f"Invalid recipe spec for field {field_name!r}")
        kind = str(field_spec.get("kind") or "str")
        raw_sep = field_spec.get("decimal_sep")
        decimal_sep = raw_sep if raw_sep in (".", ",") else None
        dom_spec = field_spec.get("dom")
        text_spec = field_spec.get("text")

        coerced: Any = None
        has_value = False
        dom_error: str | None = None
        if isinstance(dom_spec, dict) and dom_spec.get("selector") and page is not None:
            dom_supported, found, dom_text = query_dom_selector_via_page(
                page, str(dom_spec["selector"])
            )
            if dom_supported:
                if not found:
                    dom_error = (
                        f"Cached DOM selector {dom_spec['selector']!r} not found "
                        f"for field {field_name!r}"
                    )
                else:
                    dom_captured = match_anchored_text(dom_text, {**dom_spec, "kind": kind})
                    if dom_captured is None:
                        dom_error = (
                            f"Cached DOM element text did not match expected pattern "
                            f"for field {field_name!r}"
                        )
                    else:
                        try:
                            coerced = coerce_extracted_scalar(
                                dom_captured, kind, decimal_sep=decimal_sep
                            )
                            has_value = True
                        except ValueError as exc:
                            dom_error = str(exc)

        if not has_value:
            if isinstance(text_spec, dict):
                text_captured = match_anchored_text(
                    snapshot.text_excerpt, {**text_spec, "kind": kind}
                )
                if text_captured is None:
                    raise ValueError(
                        dom_error
                        or f"Live page text did not match anchored pattern for field {field_name!r}"
                    )
                coerced = coerce_extracted_scalar(
                    text_captured, kind, decimal_sep=decimal_sep
                )
                has_value = True
            elif dom_error is not None:
                raise ValueError(dom_error)
            else:
                raise ValueError(
                    f"No live text fallback anchor available for field {field_name!r}"
                )

        extracted[field_name] = coerced

    if recipe.get("wrapped"):
        return extracted.get("value")
    return extracted


# Private backward-compatibility aliases
_normalize_lines = normalize_lines
_scalar_kind_and_needles = scalar_kind_and_needles
_value_regex_for_kind = value_regex_for_kind
_coerce_float_string = coerce_float_string
_coerce_extracted_scalar = coerce_extracted_scalar
_anchor_in_text = anchor_in_text
_match_anchored_text = match_anchored_text
_find_dom_locator_via_page = find_dom_locator_via_page
_query_dom_selector_via_page = query_dom_selector_via_page
_synthesize_extraction_recipe = synthesize_extraction_recipe
_execute_extraction_recipe = execute_extraction_recipe

__all__ = [
    "_CURRENCY_SYMBOLS",
    "_EU_THOUSANDS_INT_RE",
    "_FLOAT_VALUE_PATTERN",
    "_SPACE_GROUPED_FLOAT_RE",
    "_US_THOUSANDS_INT_RE",
    "_anchor_in_text",
    "_coerce_extracted_scalar",
    "_coerce_float_string",
    "_execute_extraction_recipe",
    "_find_dom_locator_via_page",
    "_match_anchored_text",
    "_normalize_lines",
    "_query_dom_selector_via_page",
    "_scalar_kind_and_needles",
    "_synthesize_extraction_recipe",
    "_value_regex_for_kind",
    "anchor_in_text",
    "coerce_extracted_scalar",
    "coerce_float_string",
    "execute_extraction_recipe",
    "find_dom_locator_via_page",
    "match_anchored_text",
    "normalize_lines",
    "query_dom_selector_via_page",
    "scalar_kind_and_needles",
    "synthesize_extraction_recipe",
    "value_regex_for_kind",
]
