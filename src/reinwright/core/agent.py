"""Bounded AI browser actuator (`ai.achieve`) and typed page sensor (`ai.read`).

Zero-Trust Separation of Powers:
`AIDriver` can ONLY drive the browser UI and extract typed data from the page.
It deliberately exposes NO `assert_that()` or `verify()` oracle API; final
pass/fail judgment belongs exclusively to the deterministic Human Assertion Harness.
"""

from __future__ import annotations

import base64
import contextlib
import inspect
import json
import re
import time
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal, TypeVar
from urllib.parse import urlparse

from pydantic import TypeAdapter, ValidationError

from reinwright.core.grounding import draw_action_marker, encode_compressed_screenshot
from reinwright.core.replay_cache import ReplayCacheStore, find_matching_mark
from reinwright.exceptions import (
    ActionExecutionError,
    GoalTimeoutError,
    MaxStepsExceededError,
    ProviderError,
    ReplayCacheError,
    SensorValidationError,
)
from reinwright.oracle_guard import validate_no_ai_oracle
from reinwright.protocols import BrowserDriver, HarnessHook, LLMProvider
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    AgentConfig,
    CacheMode,
    ExtractionRecord,
    GoalResult,
    OracleGuardEvent,
    PageSnapshot,
    StepRecord,
    TokenUsage,
)

T = TypeVar("T")

_BATCHABLE_ACTIONS: frozenset[ActionType] = frozenset(
    {
        ActionType.FILL,
        ActionType.TYPE,
        ActionType.SELECT,
        ActionType.CLICK,
        ActionType.PRESS,
        ActionType.HOVER,
        ActionType.DONE,
    }
)

_FORBIDDEN_DEEP_LINK_SCHEMES: frozenset[str] = frozenset(
    {"javascript", "data", "vbscript", "file"}
)


def _url_matches(url: str, pattern: str) -> bool:
    """Return True if *url* matches *pattern* by substring or regex."""
    if not pattern:
        return False
    if pattern.startswith("regex:"):
        try:
            return bool(re.search(pattern[6:], url))
        except re.error:
            return False
    if pattern in url:
        return True
    try:
        return bool(re.search(pattern, url))
    except re.error:
        return False


def _schema_display_name(schema: Any) -> str:
    """Return a concise human-readable name for a Pydantic model or Python type."""
    name = getattr(schema, "__name__", None)
    if isinstance(name, str) and name:
        return name
    return str(schema)


def _iter_data_text_fragments(
    value: Any,
    *,
    _seen: set[int] | None = None,
) -> Iterator[str]:
    """Yield text fragments from `data` keys and values recursively for Oracle Guard checks."""
    if value is None or isinstance(value, (bool, int, float)):
        return
    if isinstance(value, str):
        if value.strip():
            yield value
        return
    if isinstance(value, (bytes, bytearray)):
        decoded = bytes(value).decode("utf-8", errors="replace")
        if decoded.strip():
            yield decoded
        return

    seen = _seen if _seen is not None else set()
    obj_id = id(value)
    if obj_id in seen:
        return

    if isinstance(value, Mapping):
        seen.add(obj_id)
        for k, v in value.items():
            yield from _iter_data_text_fragments(k, _seen=seen)
            yield from _iter_data_text_fragments(v, _seen=seen)
            if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip():
                yield f"{k} {v}"
        return

    if isinstance(value, (list, tuple, set, frozenset)):
        seen.add(obj_id)
        for item in value:
            yield from _iter_data_text_fragments(item, _seen=seen)
        return

    rendered = str(value)
    if rendered.strip():
        yield rendered


def _merge_context(context: str | None, data: dict[str, Any] | None) -> str | None:
    """Combine optional free-form context and structured input data for the LLM."""
    parts: list[str] = []
    if context:
        parts.append(context.strip())
    if data is not None:
        serialized = json.dumps(data, indent=2, default=str)
        parts.append(f"Input data:\n{serialized}")
    return "\n\n".join(parts) if parts else None


def _annotate_step_screenshot(
    snapshot: PageSnapshot,
    action: AgentAction,
    outcome: ActionOutcome,
) -> str | None:
    """Return a base64 PNG annotated with Set-of-Mark boxes and an action target marker."""
    base_b64 = (
        snapshot.annotated_screenshot_b64 or snapshot.screenshot_b64 or outcome.screenshot_b64
    )
    if outcome.target_x is None or outcome.target_y is None:
        return snapshot.annotated_screenshot_b64 or outcome.screenshot_b64

    if not base_b64:
        return None

    try:
        raw_png = base64.b64decode(base_b64)
        label = action.action.value.upper()
        if action.mark_id is not None:
            label = f"{label} #{action.mark_id}"
        marked_png = draw_action_marker(
            raw_png,
            outcome.target_x,
            outcome.target_y,
            label=label,
            viewport_width=snapshot.viewport_width,
            viewport_height=snapshot.viewport_height,
        )
        return PageSnapshot.encode_png(marked_png)
    except Exception:
        return base_b64


def _sum_token_usages(usages: Sequence[TokenUsage]) -> TokenUsage | None:
    """Sum token usages across retry attempts for a single step or extraction."""
    if not usages:
        return None
    if len(usages) == 1:
        return usages[0]
    prompt_tokens = sum(u.prompt_tokens for u in usages)
    completion_tokens = sum(u.completion_tokens for u in usages)
    total_tokens = sum(u.total_tokens for u in usages)
    cost_usd = sum(u.cost_usd for u in usages)
    cache_creation_tokens = sum(u.cache_creation_tokens for u in usages)
    cache_read_tokens = sum(u.cache_read_tokens for u in usages)
    model = next((u.model for u in reversed(usages) if u.model), "")
    provider = next((u.provider for u in reversed(usages) if u.provider), "")
    all_cached = all(u.cached for u in usages)
    return TokenUsage(
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
        cost_usd=cost_usd,
        model=model,
        provider=provider,
        cached=all_cached,
        cache_creation_tokens=cache_creation_tokens,
        cache_read_tokens=cache_read_tokens,
    )


def _step_repeat_signature(step: StepRecord) -> tuple[Any, ...]:
    """Return a canonical signature used by the consecutive-repeat loop detector."""
    return (
        step.url_before,
        step.action.action,
        step.action.mark_id,
        step.action.text,
        step.action.x,
        step.action.y,
    )


def _compress_b64_screenshot(b64_data: str | None, config: AgentConfig) -> str | None:
    """Compress a base64 PNG/image according to `AgentConfig` screenshot settings."""
    if not b64_data:
        return None
    if config.screenshot_format == "png" and config.screenshot_max_width is None:
        return b64_data
    try:
        raw_bytes = base64.b64decode(b64_data)
        return encode_compressed_screenshot(
            raw_bytes,
            fmt=config.screenshot_format,
            quality=config.screenshot_quality,
            max_width=config.screenshot_max_width,
        )
    except Exception:
        return b64_data


def _prepare_step_screenshots(
    snapshot: PageSnapshot,
    action: AgentAction | None,
    outcome: ActionOutcome,
    config: AgentConfig,
) -> tuple[str | None, str | None, ActionOutcome]:
    """Compress stored step screenshots and strip duplicate raw images when configured."""
    if action is None:
        ann_b64 = _compress_b64_screenshot(snapshot.annotated_screenshot_b64, config)
        if ann_b64 is not None and not config.store_raw_step_screenshot:
            raw_b64 = None
            clean_outcome = (
                outcome.model_copy(update={"screenshot_b64": None})
                if outcome.screenshot_b64 is not None
                else outcome
            )
        else:
            raw_b64 = _compress_b64_screenshot(snapshot.screenshot_b64, config)
            clean_outcome = (
                outcome.model_copy(
                    update={"screenshot_b64": _compress_b64_screenshot(outcome.screenshot_b64, config)}
                )
                if outcome.screenshot_b64 is not None
                else outcome
            )
        return raw_b64, ann_b64, clean_outcome

    ann_raw = _annotate_step_screenshot(snapshot, action, outcome)
    ann_b64 = _compress_b64_screenshot(ann_raw, config)
    if ann_b64 is not None and not config.store_raw_step_screenshot:
        raw_b64 = None
        clean_outcome = (
            outcome.model_copy(update={"screenshot_b64": None})
            if outcome.screenshot_b64 is not None
            else outcome
        )
    else:
        raw_b64 = _compress_b64_screenshot(snapshot.screenshot_b64 or outcome.screenshot_b64, config)
        clean_outcome = (
            outcome.model_copy(
                update={"screenshot_b64": _compress_b64_screenshot(outcome.screenshot_b64, config)}
            )
            if outcome.screenshot_b64 is not None
            else outcome
        )
    return raw_b64, ann_b64, clean_outcome


def _normalize_lines(text: str) -> str:
    """Collapse horizontal whitespace per line while preserving line breaks."""
    lines = [" ".join(line.split()) for line in text.splitlines()]
    return "\n".join(line for line in lines if line)


_CURRENCY_SYMBOLS = "$€£¥₹₩₽₺₴₫₿¢"
_FLOAT_VALUE_PATTERN = (
    r"(?<!\d)(-?(?:"
    r"\d{1,3}(?:,\d{3})+(?:\.\d+)?"
    r"|\d{1,3}(?:\.\d{3})+(?:,\d+)?"
    r"|\d{1,3}(?:[ \u00a0\u202f]\d{3})+(?:[.,]\d+)?"
    r"|\d+(?:[.,]\d+)?"
    r"))(?!\d)"
)
_SPACE_GROUPED_FLOAT_RE = re.compile(r"^\d{1,3}(?: \d{3})+(?:[.,]\d+)?$")
_US_THOUSANDS_INT_RE = re.compile(r"^\d{1,3}(?:,\d{3})+$")
_EU_THOUSANDS_INT_RE = re.compile(r"^\d{1,3}(?:\.\d{3})+$")


def _scalar_kind_and_needles(value: Any) -> tuple[str, list[str]] | None:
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


def _value_regex_for_kind(kind: str, matched_needle: str, has_suffix: bool) -> str:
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


def _coerce_float_string(raw_text: str) -> float:
    """Parse US/EU/space-grouped floats and currency strings cleanly without corruption."""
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
                int_part.isdigit()
                and frac_part.isdigit()
                and len(frac_part) == 3
                and 1 <= len(int_part) <= 3
                and int_part != "0"
            ):
                # Grouped thousands integer such as "1,234"
                cleaned = f"{int_part}{frac_part}"
            else:
                cleaned = f"{int_part}.{frac_part}"
    elif has_dot and cleaned.count(".") > 1:
        if not _EU_THOUSANDS_INT_RE.fullmatch(cleaned):
            raise ValueError(f"Cannot coerce {raw_text!r} to float")
        cleaned = cleaned.replace(".", "")

    return float(f"{sign}{cleaned}")


def _coerce_extracted_scalar(raw_text: str, kind: str) -> Any:
    """Coerce a captured regex group string into the target scalar Python type."""
    cleaned = raw_text.strip()
    if kind == "int":
        return int(cleaned.replace(",", ""))
    if kind == "float":
        return _coerce_float_string(cleaned)
    if kind == "bool":
        low = cleaned.lower()
        if low in ("true", "yes", "1"):
            return True
        if low in ("false", "no", "0"):
            return False
        raise ValueError(f"Cannot coerce {raw_text!r} to bool")
    return cleaned


def _anchor_in_text(
    text: str,
    needles: list[str],
    kind: str,
) -> dict[str, str] | None:
    """Build prefix/suffix line anchors and regex for `needles` inside `text`."""
    norm = _normalize_lines(text)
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
            # Keep suffix compact when prefix is already informative.
            if prefix and kind in ("int", "float", "bool"):
                suffix = ""
            pattern = _value_regex_for_kind(kind, needle, bool(suffix))
            return {
                "prefix": prefix,
                "suffix": suffix,
                "pattern": pattern,
            }
    return None


def _match_anchored_text(text: str, spec: dict[str, Any]) -> str | None:
    """Execute an anchored regex spec against `text` and return the captured value."""
    norm = _normalize_lines(text)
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


def _find_dom_locator_via_page(page: Any, needles: list[str]) -> dict[str, Any] | None:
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


def _query_dom_selector_via_page(page: Any, selector: str) -> tuple[bool, bool, str]:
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


def _synthesize_extraction_recipe(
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
        scalar_info = _scalar_kind_and_needles(field_val)
        if scalar_info is None:
            return None
        kind, needles = scalar_info

        dom_spec: dict[str, Any] | None = None
        dom_hit = _find_dom_locator_via_page(page, needles) if page is not None else None
        if dom_hit is not None:
            dom_anchor = _anchor_in_text(str(dom_hit.get("txt") or ""), needles, kind)
            if dom_anchor is not None:
                dom_spec = {
                    "selector": dom_hit["selector"],
                    "prefix": dom_anchor["prefix"],
                    "suffix": dom_anchor["suffix"],
                    "pattern": dom_anchor["pattern"],
                }

        text_anchor = _anchor_in_text(snapshot.text_excerpt, needles, kind)
        if dom_spec is None and text_anchor is None:
            return None

        field_entry: dict[str, Any] = {"kind": kind}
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


def _execute_extraction_recipe(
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
        dom_spec = field_spec.get("dom")
        text_spec = field_spec.get("text")

        captured: str | None = None
        used_dom = False
        if isinstance(dom_spec, dict) and dom_spec.get("selector") and page is not None:
            dom_supported, found, dom_text = _query_dom_selector_via_page(
                page, str(dom_spec["selector"])
            )
            if dom_supported:
                used_dom = True
                if not found:
                    raise ValueError(
                        f"Cached DOM selector {dom_spec['selector']!r} not found for field {field_name!r}"
                    )
                captured = _match_anchored_text(dom_text, {**dom_spec, "kind": kind})
                if captured is None:
                    raise ValueError(
                        f"Cached DOM element text did not match expected pattern for field {field_name!r}"
                    )

        if not used_dom:
            if not isinstance(text_spec, dict):
                raise ValueError(f"No live text fallback anchor available for field {field_name!r}")
            captured = _match_anchored_text(snapshot.text_excerpt, {**text_spec, "kind": kind})
            if captured is None:
                raise ValueError(
                    f"Live page text did not match anchored pattern for field {field_name!r}"
                )

        extracted[field_name] = _coerce_extracted_scalar(captured, kind)

    if recipe.get("wrapped"):
        return extracted.get("value")
    return extracted


def _aggregate_token_usage(steps: Sequence[StepRecord]) -> TokenUsage | None:
    """Aggregate per-step `TokenUsage` into a single `GoalResult.token_usage` summary."""
    usages = [s.token_usage for s in steps if s.token_usage is not None]
    if not usages:
        return None
    prompt_tokens = sum(u.prompt_tokens for u in usages)
    completion_tokens = sum(u.completion_tokens for u in usages)
    total_tokens = sum(u.total_tokens for u in usages)
    cost_usd = sum(u.cost_usd for u in usages)
    cache_creation_tokens = sum(u.cache_creation_tokens for u in usages)
    cache_read_tokens = sum(u.cache_read_tokens for u in usages)
    model = next((u.model for u in reversed(usages) if u.model), "")
    provider = next((u.provider for u in reversed(usages) if u.provider), "")
    all_cached = all(u.cached for u in usages)
    return TokenUsage(
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
        cost_usd=cost_usd,
        model=model,
        provider=provider,
        cached=all_cached,
        cache_creation_tokens=cache_creation_tokens,
        cache_read_tokens=cache_read_tokens,
    )


class AIDriver:
    """Bounded browser actuator (`achieve`) and typed data sensor (`read`)."""

    def __init__(
        self,
        driver: BrowserDriver,
        provider: LLMProvider,
        *,
        config: AgentConfig | None = None,
        hooks: Sequence[HarnessHook] | None = None,
        cache_store: ReplayCacheStore | None = None,
        test_name: str = "default",
        on_oracle_event: Callable[[OracleGuardEvent], None] | None = None,
    ) -> None:
        self.driver = driver
        self.provider = provider
        self.config = config or AgentConfig()
        self._hooks: list[HarnessHook] = list(hooks or ())
        self._test_name = test_name
        self._on_oracle_event = on_oracle_event
        if cache_store is None and self.config.cache_mode != CacheMode.OFF:
            self._cache_store: ReplayCacheStore | None = ReplayCacheStore(self.config.cache_dir)
        else:
            self._cache_store = cache_store

    def add_hook(self, hook: HarnessHook) -> None:
        """Register an additional lifecycle hook."""
        self._hooks.append(hook)

    def _has_oracle_listeners(self) -> bool:
        if self._on_oracle_event is not None:
            return True
        return any(callable(getattr(hook, "on_oracle_violation", None)) for hook in self._hooks)

    def _emit_oracle_event(self, event: OracleGuardEvent) -> None:
        if self._on_oracle_event is not None:
            self._on_oracle_event(event)
        for hook in self._hooks:
            cb = getattr(hook, "on_oracle_violation", None)
            if callable(cb):
                cb(event)

    def _enforce_oracle_guard(
        self,
        prompt: str,
        *,
        entrypoint: str,
        schema: Any = None,
    ) -> OracleGuardEvent | None:
        mode = self.config.oracle_guard_mode
        if mode == "off":
            return None
        on_violation = self._emit_oracle_event if self._has_oracle_listeners() else None
        return validate_no_ai_oracle(
            prompt,
            entrypoint=entrypoint,
            schema=schema,
            mode=mode,
            on_violation=on_violation,
        )

    def _enforce_achieve_oracle_guard(
        self,
        *,
        goal: str,
        context: str | None,
        data: dict[str, Any] | None,
    ) -> None:
        """Validate `goal`, `context`, and recursive `data` strings before any snapshot/LLM call."""
        if self.config.oracle_guard_mode == "off":
            return
        if self._enforce_oracle_guard(goal, entrypoint="ai.achieve") is not None:
            return
        if (
            context
            and context.strip()
            and self._enforce_oracle_guard(context, entrypoint="ai.achieve") is not None
        ):
            return
        if data is not None:
            for fragment in _iter_data_text_fragments(data):
                if self._enforce_oracle_guard(fragment, entrypoint="ai.achieve") is not None:
                    return

    def _take_snapshot(
        self,
        *,
        include_screenshot: bool | None = None,
        annotate_som: bool | None = None,
    ) -> PageSnapshot:
        """Capture a PageSnapshot, forwarding screenshot/SoM overrides when supported."""
        if include_screenshot is None and annotate_som is None:
            return self.driver.snapshot()

        kwargs: dict[str, Any] = {}
        try:
            sig = inspect.signature(self.driver.snapshot)
            has_var_kw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
            if include_screenshot is not None and (
                has_var_kw or "include_screenshot" in sig.parameters
            ):
                kwargs["include_screenshot"] = include_screenshot
            if annotate_som is not None and (has_var_kw or "annotate_som" in sig.parameters):
                kwargs["annotate_som"] = annotate_som
        except (TypeError, ValueError):
            kwargs = {}

        if kwargs:
            return self.driver.snapshot(**kwargs)  # type: ignore[call-arg]
        return self.driver.snapshot()

    def _wait_for_browser_paint(self) -> None:
        """Flush two animation frames on live browser pages so SPA DOM transitions settle."""
        page = getattr(self.driver, "page", None)
        eval_fn = getattr(page, "evaluate", None)
        if not callable(eval_fn):
            return
        with contextlib.suppress(Exception):
            eval_fn(
                "() => new Promise(resolve => requestAnimationFrame("
                "() => requestAnimationFrame(() => resolve(true))))"
            )

    def _execute_with_guardrails(
        self,
        action: AgentAction,
        snapshot: PageSnapshot,
        url_before: str,
        *,
        capture_screenshot: bool | None = None,
    ) -> ActionOutcome:
        """Apply deterministic pre-execution security guardrails before driving the browser."""
        if action.action == ActionType.UPLOAD_FILE:
            allowed_dirs = [Path(d).resolve() for d in self.config.allowed_upload_dirs]
            if not allowed_dirs:
                return ActionOutcome(
                    success=False,
                    error=(
                        "UPLOAD_FILE blocked by Zero-Trust guardrail: configure "
                        "AgentConfig(allowed_upload_dirs=[...]) to allow file uploads"
                    ),
                    url_after=self.driver.current_url() or url_before,
                    duration_ms=0.0,
                )
            for raw_path in action.file_paths:
                if not raw_path or "\x00" in raw_path or ".." in Path(raw_path).parts:
                    return ActionOutcome(
                        success=False,
                        error=f"UPLOAD_FILE blocked: invalid path {raw_path!r}",
                        url_after=self.driver.current_url() or url_before,
                        duration_ms=0.0,
                    )
                resolved = Path(raw_path).resolve()
                if not any(resolved.is_relative_to(root) for root in allowed_dirs):
                    return ActionOutcome(
                        success=False,
                        error=f"UPLOAD_FILE blocked: {raw_path!r} is outside allowed_upload_dirs",
                        url_after=self.driver.current_url() or url_before,
                        duration_ms=0.0,
                    )
        elif action.action == ActionType.NAVIGATE and action.url:
            scheme = urlparse(action.url.strip()).scheme.lower()
            if scheme not in ("http", "https"):
                return ActionOutcome(
                    success=False,
                    error=(
                        f"NAVIGATE blocked by Zero-Trust guardrail: scheme {scheme!r} "
                        "is not allowed (only http/https)"
                    ),
                    url_after=self.driver.current_url() or url_before,
                    duration_ms=0.0,
                )
        elif action.action == ActionType.DEEP_LINK:
            raw_url = (action.url or "").strip()
            scheme = urlparse(raw_url).scheme.lower() if raw_url else ""
            if not raw_url or "\x00" in raw_url or not scheme or scheme in _FORBIDDEN_DEEP_LINK_SCHEMES:
                return ActionOutcome(
                    success=False,
                    error=(
                        f"DEEP_LINK blocked by Zero-Trust guardrail: scheme {scheme!r} "
                        "is not allowed"
                    ),
                    url_after=self.driver.current_url() or url_before,
                    duration_ms=0.0,
                )
            supports_native_deep_link = callable(getattr(self.driver, "open_deep_link", None))
            if not supports_native_deep_link and scheme not in ("http", "https"):
                return ActionOutcome(
                    success=False,
                    error=(
                        f"DEEP_LINK blocked by Zero-Trust guardrail: scheme {scheme!r} "
                        "is not allowed on web drivers (only http/https)"
                    ),
                    url_after=self.driver.current_url() or url_before,
                    duration_ms=0.0,
                )
        if capture_screenshot is not None:
            accepts_capture = False
            try:
                sig = inspect.signature(self.driver.execute_action)
                accepts_capture = "capture_screenshot" in sig.parameters or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                )
            except (TypeError, ValueError):
                accepts_capture = False
            if accepts_capture:
                return self.driver.execute_action(
                    action,
                    snapshot.marks,
                    capture_screenshot=capture_screenshot,  # type: ignore[call-arg]
                )
        return self.driver.execute_action(action, snapshot.marks)

    def _read_provider_token_usage(self) -> TokenUsage | None:
        usage = getattr(self.provider, "last_token_usage", None)
        return usage if isinstance(usage, TokenUsage) else None

    def _emit_token_usage(self, usage: TokenUsage | None) -> None:
        if usage is None:
            return
        for hook in self._hooks:
            cb = getattr(hook, "on_token_usage", None)
            if callable(cb):
                cb(usage)

    def _decide_action_with_retry(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None,
    ) -> tuple[AgentAction, TokenUsage | None]:
        """Call `provider.decide_action` with `finally` token emission and parse-error retries."""
        max_retries = max(0, int(self.config.max_parse_retries))
        attempt_context = context
        usages: list[TokenUsage] = []

        for attempt in range(max_retries + 1):
            prev_usage = self._read_provider_token_usage()
            prev_total = getattr(self.provider, "total_token_usage", None)
            try:
                action = self.provider.decide_action(
                    goal=goal,
                    snapshot=snapshot,
                    history=history,
                    context=attempt_context,
                )
            except ProviderError as exc:
                if (
                    attempt < max_retries
                    and getattr(exc, "retryable", False)
                    and exc.status_code is None
                ):
                    note = (
                        f"FORMAT ERROR ON PREVIOUS ATTEMPT ({exc}): "
                        "Return ONLY a single valid JSON object matching the required action schema."
                    )
                    attempt_context = (
                        f"{attempt_context}\n\n{note}" if attempt_context else note
                    )
                    continue
                raise
            finally:
                cur_usage = self._read_provider_token_usage()
                cur_total = getattr(self.provider, "total_token_usage", None)
                is_new = cur_usage is not None and (
                    (cur_usage is not prev_usage)
                    or (cur_total is not None and cur_total != prev_total)
                )
                if is_new and cur_usage is not None:
                    self._emit_token_usage(cur_usage)
                    usages.append(cur_usage)
            return action, _sum_token_usages(usages)

        raise AssertionError("unreachable")  # pragma: no cover

    def _decide_actions_with_retry(
        self,
        *,
        goal: str,
        snapshot: PageSnapshot,
        history: Sequence[StepRecord],
        context: str | None,
        max_actions: int,
    ) -> tuple[list[AgentAction], TokenUsage | None]:
        """Call `provider.decide_actions` with `finally` token emission and parse-error retries."""
        max_retries = max(0, int(self.config.max_parse_retries))
        attempt_context = context
        usages: list[TokenUsage] = []
        decide_actions_fn = self.provider.decide_actions  # type: ignore[attr-defined]

        for attempt in range(max_retries + 1):
            prev_usage = self._read_provider_token_usage()
            prev_total = getattr(self.provider, "total_token_usage", None)
            try:
                actions = decide_actions_fn(
                    goal=goal,
                    snapshot=snapshot,
                    history=history,
                    context=attempt_context,
                    max_actions=max_actions,
                )
            except ProviderError as exc:
                if (
                    attempt < max_retries
                    and getattr(exc, "retryable", False)
                    and exc.status_code is None
                ):
                    note = (
                        f"FORMAT ERROR ON PREVIOUS ATTEMPT ({exc}): "
                        'Return ONLY a valid JSON object {"actions": [...]} matching the schema.'
                    )
                    attempt_context = (
                        f"{attempt_context}\n\n{note}" if attempt_context else note
                    )
                    continue
                raise
            finally:
                cur_usage = self._read_provider_token_usage()
                cur_total = getattr(self.provider, "total_token_usage", None)
                is_new = cur_usage is not None and (
                    (cur_usage is not prev_usage)
                    or (cur_total is not None and cur_total != prev_total)
                )
                if is_new and cur_usage is not None:
                    self._emit_token_usage(cur_usage)
                    usages.append(cur_usage)
            return list(actions), _sum_token_usages(usages)

        raise AssertionError("unreachable")  # pragma: no cover

    def _extract_with_retry(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
        include_screenshot: bool,
    ) -> tuple[Any, TokenUsage | None]:
        """Call `provider.extract` with `finally` token emission and parse-error retries."""
        max_retries = max(0, int(self.config.max_parse_retries))
        attempt_prompt = prompt
        usages: list[TokenUsage] = []

        for attempt in range(max_retries + 1):
            prev_usage = self._read_provider_token_usage()
            prev_total = getattr(self.provider, "total_token_usage", None)
            try:
                raw_output = self.provider.extract(
                    prompt=attempt_prompt,
                    json_schema=json_schema,
                    snapshot=snapshot,
                    include_screenshot=include_screenshot,
                )
            except ProviderError as exc:
                if (
                    attempt < max_retries
                    and getattr(exc, "retryable", False)
                    and exc.status_code is None
                ):
                    note = (
                        f"FORMAT ERROR ON PREVIOUS ATTEMPT ({exc}): "
                        "Return ONLY valid JSON strictly matching the target JSON Schema."
                    )
                    attempt_prompt = f"{attempt_prompt}\n\n{note}"
                    continue
                raise
            finally:
                cur_usage = self._read_provider_token_usage()
                cur_total = getattr(self.provider, "total_token_usage", None)
                is_new = cur_usage is not None and (
                    (cur_usage is not prev_usage)
                    or (cur_total is not None and cur_total != prev_total)
                )
                if is_new and cur_usage is not None:
                    self._emit_token_usage(cur_usage)
                    usages.append(cur_usage)
            return raw_output, _sum_token_usages(usages)

        raise AssertionError("unreachable")  # pragma: no cover

    def goto(
        self,
        url: str,
        *,
        wait_until: Literal["load", "domcontentloaded", "networkidle", "commit"] | None = None,
    ) -> None:
        """Navigate the browser to `url`."""
        if wait_until is None:
            self.driver.goto(url)
            return

        accepts_wait_until = False
        try:
            sig = inspect.signature(self.driver.goto)
            accepts_wait_until = "wait_until" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            accepts_wait_until = False

        if accepts_wait_until:
            self.driver.goto(url, wait_until=wait_until)  # type: ignore[call-arg]
        else:
            self.driver.goto(url)

    def achieve(
        self,
        goal: str,
        *,
        max_steps: int | None = None,
        timeout_s: float | None = None,
        context: str | None = None,
        data: dict[str, Any] | None = None,
        until_url: str | None = None,
    ) -> GoalResult:
        """Drive the browser UI toward `goal` within strict step and timeout bounds.

        NOTE: `GoalResult(completed=True)` only indicates the AI actuator stopped
        driving. Under Zero-Trust, it NEVER implies a test passed.
        """
        self._enforce_achieve_oracle_guard(goal=goal, context=context, data=data)

        effective_max_steps = max_steps if max_steps is not None else self.config.max_steps
        effective_timeout_s = timeout_s if timeout_s is not None else self.config.timeout_s
        effective_context = _merge_context(context, data)
        if until_url is not None:
            stop_hint = (
                f"STOP CONDITION: As soon as the current page URL matches {until_url!r}, "
                "IMMEDIATELY return action='done' and do NOT perform any further clicks."
            )
            effective_context = (
                f"{effective_context}\n\n{stop_hint}" if effective_context else stop_hint
            )
        cache_mode = self.config.cache_mode
        cache_store = self._cache_store
        turbo_replay_active = cache_mode == CacheMode.REPLAY and self.config.turbo_replay

        for hook in self._hooks:
            hook.on_goal_start(goal)

        goal_start = time.perf_counter()
        steps: list[StepRecord] = []
        cache_hits = 0
        healed_steps = 0
        pending_batch: deque[AgentAction] = deque()
        batch_snapshot: PageSnapshot | None = None
        batch_url_before = ""
        batch_healed = False

        for step_index in range(1, effective_max_steps + 1):
            elapsed_s = time.perf_counter() - goal_start
            if elapsed_s >= effective_timeout_s:
                self._notify_goal_end(
                    goal=goal,
                    completed=False,
                    steps=steps,
                    goal_start=goal_start,
                    final_reason=f"Timed out after {effective_timeout_s:.1f}s",
                    cache_hits=cache_hits,
                    healed_steps=healed_steps,
                )
                raise GoalTimeoutError(goal, effective_timeout_s)

            if until_url is not None:
                cur_url = self.driver.current_url()
                if cur_url and _url_matches(cur_url, until_url):
                    pending_batch.clear()
                    return self._notify_goal_end(
                        goal=goal,
                        completed=True,
                        steps=steps,
                        goal_start=goal_start,
                        final_reason=f"Reached target URL matching {until_url!r}",
                        cache_hits=cache_hits,
                        healed_steps=healed_steps,
                    )

            step_start = time.perf_counter()
            from_cache = False
            healed = False
            should_cache = False
            pre_outcome: ActionOutcome | None = None
            step_token_usage: TokenUsage | None = None
            queued_action: AgentAction | None = None
            refreshed_snapshot: PageSnapshot | None = None

            if pending_batch:
                if cache_mode in (CacheMode.RECORD, CacheMode.HEAL):
                    snapshot = self._take_snapshot()
                    refreshed_snapshot = snapshot
                    url_before = snapshot.url
                else:
                    snapshot = (
                        batch_snapshot if batch_snapshot is not None else self._take_snapshot()
                    )
                    url_before = self.driver.current_url() or batch_url_before

                if url_before != batch_url_before:
                    pending_batch.clear()
                else:
                    candidate = pending_batch[0]
                    mark_valid = True
                    if (
                        refreshed_snapshot is not None
                        and candidate.mark_id is not None
                        and batch_snapshot is not None
                    ):
                        orig_mark = next(
                            (m for m in batch_snapshot.marks if m.mark_id == candidate.mark_id),
                            None,
                        )
                        cur_mark = next(
                            (m for m in refreshed_snapshot.marks if m.mark_id == candidate.mark_id),
                            None,
                        )
                        if (
                            orig_mark is None
                            or cur_mark is None
                            or (cur_mark.tag, cur_mark.selector)
                            != (orig_mark.tag, orig_mark.selector)
                        ):
                            mark_valid = False

                    if not mark_valid:
                        pending_batch.clear()
                    else:
                        queued_action = pending_batch.popleft()
                        action = queued_action
                        cache_key = (
                            cache_store.compute_key(
                                goal=goal,
                                url=url_before,
                                step_index=step_index,
                                marks=snapshot.marks,
                                context=context,
                                data=data,
                            )
                            if cache_store is not None and cache_mode != CacheMode.OFF
                            else None
                        )
                        healed = batch_healed
                        if healed:
                            healed_steps += 1
                        should_cache = (
                            cache_mode in (CacheMode.RECORD, CacheMode.HEAL)
                            and cache_store is not None
                            and cache_key is not None
                            and action.action != ActionType.FAIL
                        )
                        step_token_usage = None

            if queued_action is None:
                if refreshed_snapshot is not None:
                    snapshot = refreshed_snapshot
                elif turbo_replay_active:
                    snapshot = self._take_snapshot(include_screenshot=False, annotate_som=False)
                else:
                    snapshot = self._take_snapshot()
                url_before = snapshot.url

                if until_url is not None and url_before and _url_matches(url_before, until_url):
                    pending_batch.clear()
                    return self._notify_goal_end(
                        goal=goal,
                        completed=True,
                        steps=steps,
                        goal_start=goal_start,
                        final_reason=f"Reached target URL matching {until_url!r}",
                        cache_hits=cache_hits,
                        healed_steps=healed_steps,
                    )

                cache_key = (
                    cache_store.compute_key(
                        goal=goal,
                        url=url_before,
                        step_index=step_index,
                        marks=snapshot.marks,
                        context=context,
                        data=data,
                    )
                    if cache_store is not None and cache_mode != CacheMode.OFF
                    else None
                )

                step_context = effective_context
                step_history: list[StepRecord] = list(steps)
                if len(steps) >= 2:
                    last_step = steps[-1]
                    last_sig = _step_repeat_signature(last_step)
                    repeat_count = 0
                    for prev_step in reversed(steps):
                        if (
                            prev_step.url_before == url_before
                            and (
                                not prev_step.url_after
                                or prev_step.url_after == prev_step.url_before
                            )
                            and _step_repeat_signature(prev_step) == last_sig
                        ):
                            repeat_count += 1
                        else:
                            break
                    if repeat_count >= 3:
                        loop_warning = (
                            f"CRITICAL LOOP WARNING ({repeat_count} repeats): The last "
                            f"{repeat_count} consecutive steps repeated the identical action "
                            f"({last_step.action.action.value}, mark_id={last_step.action.mark_id}, "
                            f"text={last_step.action.text!r}) on {url_before!r} without changing "
                            "the URL. CORRECTIVE STRATEGY REQUIRED: DO NOT repeat this action or "
                            f"target mark_id={last_step.action.mark_id} again. Choose a different "
                            "element/mark_id, scroll to reveal hidden controls, use "
                            "action='select' for <select> dropdowns, or return action='done' if "
                            "the goal is already satisfied."
                        )
                        step_context = (
                            f"{step_context}\n\n{loop_warning}" if step_context else loop_warning
                        )
                        last_reason = last_step.action.reason or ""
                        hint_suffix = (
                            f" [LOOP DETECTED x{repeat_count}: DO NOT repeat "
                            f"{last_step.action.action.value} on "
                            f"mark_id={last_step.action.mark_id}; try a different control/"
                            "strategy or return done]"
                        )
                        annotated_action = last_step.action.model_copy(
                            update={"reason": f"{last_reason}{hint_suffix}".strip()}
                        )
                        step_history[-1] = last_step.model_copy(update={"action": annotated_action})
                    elif repeat_count == 2:
                        loop_warning = (
                            f"LOOP WARNING: The last 2 consecutive steps repeated the identical action "
                            f"({last_step.action.action.value}, mark_id={last_step.action.mark_id}, "
                            f"text={last_step.action.text!r}) on {url_before!r} without changing the URL. "
                            "Switch strategy immediately (e.g., use action='select' with mark_id and "
                            "an option label/value on <select> elements instead of 'click', or return "
                            "action='done' if the goal is already complete)."
                        )
                        step_context = (
                            f"{step_context}\n\n{loop_warning}" if step_context else loop_warning
                        )

                can_batch = (
                    self.config.batching_enabled
                    and cache_mode != CacheMode.REPLAY
                    and callable(getattr(self.provider, "decide_actions", None))
                )

                need_llm = False
                is_heal_llm = False

                if cache_mode == CacheMode.REPLAY:
                    if cache_store is None or cache_key is None:
                        raise ReplayCacheError("Replay cache store is not configured")
                    cached_action = cache_store.get_action(self._test_name, cache_key)
                    if cached_action is None:
                        fuzzy_fn = getattr(cache_store, "find_fuzzy_action", None)
                        if callable(fuzzy_fn):
                            cached_action = fuzzy_fn(
                                self._test_name,
                                goal=goal,
                                url=url_before,
                                step_index=step_index,
                                marks=snapshot.marks,
                                context=context,
                                data=data,
                            )
                    if (
                        cached_action is None
                        and turbo_replay_active
                        and step_index > 1
                        and cache_store.path_for(self._test_name).exists()
                    ):
                        # Turbo replay skips post-action screenshots and step_delay_ms, so
                        # fast SPA transitions may briefly expose stale DOM marks on a new URL.
                        # Poll briefly for DOM stabilization before treating it as a cache miss.
                        for delay_s in (0.05, 0.10, 0.15, 0.25, 0.35):
                            remaining_s = effective_timeout_s - (time.perf_counter() - goal_start)
                            if remaining_s <= 0:
                                break
                            time.sleep(min(delay_s, remaining_s))
                            retry_snapshot = self._take_snapshot(
                                include_screenshot=False,
                                annotate_som=False,
                            )
                            retry_url = retry_snapshot.url
                            if (
                                until_url is not None
                                and retry_url
                                and _url_matches(retry_url, until_url)
                            ):
                                pending_batch.clear()
                                return self._notify_goal_end(
                                    goal=goal,
                                    completed=True,
                                    steps=steps,
                                    goal_start=goal_start,
                                    final_reason=f"Reached target URL matching {until_url!r}",
                                    cache_hits=cache_hits,
                                    healed_steps=healed_steps,
                                )
                            retry_key = cache_store.compute_key(
                                goal=goal,
                                url=retry_url,
                                step_index=step_index,
                                marks=retry_snapshot.marks,
                                context=context,
                                data=data,
                            )
                            cached_action = cache_store.get_action(self._test_name, retry_key)
                            if cached_action is None:
                                fuzzy_fn = getattr(cache_store, "find_fuzzy_action", None)
                                if callable(fuzzy_fn):
                                    cached_action = fuzzy_fn(
                                        self._test_name,
                                        goal=goal,
                                        url=retry_url,
                                        step_index=step_index,
                                        marks=retry_snapshot.marks,
                                        context=context,
                                        data=data,
                                    )
                            if cached_action is not None:
                                snapshot = retry_snapshot
                                url_before = retry_url
                                cache_key = retry_key
                                break
                    if cached_action is None:
                        if turbo_replay_active and self.config.include_screenshots:
                            self._take_snapshot(include_screenshot=True, annotate_som=False)
                        self._notify_goal_end(
                            goal=goal,
                            completed=False,
                            steps=steps,
                            goal_start=goal_start,
                            final_reason=f"Replay cache miss at step {step_index}",
                            cache_hits=cache_hits,
                            healed_steps=healed_steps,
                        )
                        raise ReplayCacheError(
                            f"Replay cache miss for test={self._test_name!r}, "
                            f"step={step_index}, url={url_before!r}"
                        )
                    action = cached_action
                    from_cache = True
                    cache_hits += 1
                    step_token_usage = TokenUsage(cached=True)
                    self._emit_token_usage(step_token_usage)

                elif (
                    cache_mode == CacheMode.HEAL
                    and cache_store is not None
                    and cache_key is not None
                ):
                    cached_action = cache_store.get_action(self._test_name, cache_key)
                    if cached_action is None:
                        fuzzy_fn = getattr(cache_store, "find_fuzzy_action", None)
                        if callable(fuzzy_fn):
                            cached_action = fuzzy_fn(
                                self._test_name,
                                goal=goal,
                                url=url_before,
                                step_index=step_index,
                                marks=snapshot.marks,
                                context=context,
                                data=data,
                            )
                    if cached_action is not None and cached_action.action == ActionType.DONE:
                        action = cached_action
                        from_cache = True
                        cache_hits += 1
                        step_token_usage = TokenUsage(cached=True)
                        self._emit_token_usage(step_token_usage)
                    elif cached_action is not None and cached_action.action != ActionType.FAIL:
                        candidate_outcome = self._execute_with_guardrails(
                            cached_action, snapshot, url_before
                        )
                        if not candidate_outcome.success and cached_action.mark_id is not None:
                            meta_fn = getattr(cache_store, "get_entry_meta", None)
                            entry_meta = (
                                meta_fn(self._test_name, cache_key) if callable(meta_fn) else None
                            )
                            target_fp = (
                                entry_meta.get("target_fingerprint")
                                if isinstance(entry_meta, Mapping)
                                else None
                            )
                            if isinstance(target_fp, Mapping) and target_fp:
                                matched_mark = find_matching_mark(target_fp, snapshot.marks)
                                if (
                                    matched_mark is not None
                                    and matched_mark.mark_id != cached_action.mark_id
                                ):
                                    remapped = cached_action.model_copy(
                                        update={"mark_id": matched_mark.mark_id}
                                    )
                                    remapped_outcome = self._execute_with_guardrails(
                                        remapped, snapshot, url_before
                                    )
                                    if remapped_outcome.success:
                                        cached_action = remapped
                                        candidate_outcome = remapped_outcome
                        if candidate_outcome.success:
                            action = cached_action
                            pre_outcome = candidate_outcome
                            from_cache = True
                            cache_hits += 1
                            step_token_usage = TokenUsage(cached=True)
                            self._emit_token_usage(step_token_usage)
                        else:
                            need_llm = True
                            is_heal_llm = True
                    else:
                        need_llm = True
                        is_heal_llm = True
                else:
                    need_llm = True

                if need_llm:
                    chosen_action: AgentAction | None = None
                    if can_batch:
                        batched, batch_usage = self._decide_actions_with_retry(
                            goal=goal,
                            snapshot=snapshot,
                            history=tuple(step_history),
                            context=step_context,
                            max_actions=self.config.max_batch_size,
                        )
                        if batched:
                            chosen_action = batched[0]
                            step_token_usage = batch_usage
                            if (
                                len(batched) > 1
                                and chosen_action.action in _BATCHABLE_ACTIONS
                                and chosen_action.action
                                not in (ActionType.DONE, ActionType.FAIL, ActionType.SELECT)
                            ):
                                safe_tail: list[AgentAction] = []
                                for next_act in batched[1:]:
                                    if next_act.action not in _BATCHABLE_ACTIONS:
                                        break
                                    safe_tail.append(next_act)
                                    if next_act.action == ActionType.DONE:
                                        break
                                if safe_tail:
                                    pending_batch = deque(safe_tail)
                                    batch_snapshot = snapshot
                                    batch_url_before = url_before
                                    batch_healed = is_heal_llm

                    if chosen_action is None:
                        chosen_action, single_usage = self._decide_action_with_retry(
                            goal=goal,
                            snapshot=snapshot,
                            history=tuple(step_history),
                            context=step_context,
                        )
                        step_token_usage = single_usage

                    action = chosen_action
                    if is_heal_llm:
                        healed = True
                        healed_steps += 1
                        should_cache = action.action != ActionType.FAIL
                    else:
                        should_cache = (
                            cache_mode == CacheMode.RECORD
                            and cache_store is not None
                            and cache_key is not None
                            and action.action != ActionType.FAIL
                        )

            if action.action == ActionType.DONE:
                pending_batch.clear()
                if should_cache and cache_store is not None and cache_key is not None:
                    cache_store.put_action(
                        self._test_name,
                        cache_key,
                        action,
                        marks=snapshot.marks,
                        goal=goal,
                        url=url_before,
                        step_index=step_index,
                        context=context,
                        data=data,
                    )
                step_duration_ms = (time.perf_counter() - step_start) * 1000.0
                url_after = self.driver.current_url() or url_before
                outcome = ActionOutcome(
                    success=True,
                    target_description="done",
                    url_after=url_after,
                    duration_ms=step_duration_ms,
                )
                if turbo_replay_active and from_cache:
                    raw_b64, annotated_b64, clean_outcome = None, None, outcome
                else:
                    raw_b64, annotated_b64, clean_outcome = _prepare_step_screenshots(
                        snapshot, None, outcome, self.config
                    )
                step = StepRecord(
                    step_index=step_index,
                    goal=goal,
                    url_before=url_before,
                    url_after=url_after,
                    action=action,
                    outcome=clean_outcome,
                    duration_ms=step_duration_ms,
                    screenshot_b64=raw_b64,
                    annotated_screenshot_b64=annotated_b64,
                    token_usage=step_token_usage,
                    from_cache=from_cache,
                    healed=healed,
                )
                steps.append(step)
                for hook in self._hooks:
                    hook.on_step_complete(step)

                result = self._notify_goal_end(
                    goal=goal,
                    completed=True,
                    steps=steps,
                    goal_start=goal_start,
                    final_reason=action.reason,
                    cache_hits=cache_hits,
                    healed_steps=healed_steps,
                )
                return result

            if action.action == ActionType.FAIL:
                pending_batch.clear()
                step_duration_ms = (time.perf_counter() - step_start) * 1000.0
                reason = action.reason or "AI reported failure"
                url_after = self.driver.current_url() or url_before
                outcome = ActionOutcome(
                    success=False,
                    error=reason,
                    target_description="fail",
                    url_after=url_after,
                    duration_ms=step_duration_ms,
                )
                raw_b64, annotated_b64, clean_outcome = _prepare_step_screenshots(
                    snapshot, None, outcome, self.config
                )
                step = StepRecord(
                    step_index=step_index,
                    goal=goal,
                    url_before=url_before,
                    url_after=url_after,
                    action=action,
                    outcome=clean_outcome,
                    duration_ms=step_duration_ms,
                    screenshot_b64=raw_b64,
                    annotated_screenshot_b64=annotated_b64,
                    token_usage=step_token_usage,
                    from_cache=from_cache,
                    healed=healed,
                )
                steps.append(step)
                for hook in self._hooks:
                    hook.on_step_complete(step)

                self._notify_goal_end(
                    goal=goal,
                    completed=False,
                    steps=steps,
                    goal_start=goal_start,
                    final_reason=reason,
                    cache_hits=cache_hits,
                    healed_steps=healed_steps,
                )
                raise ActionExecutionError(reason)

            # Enforce wall-clock timeout if LLM inference itself exceeded the budget.
            if (time.perf_counter() - goal_start) >= effective_timeout_s:
                self._notify_goal_end(
                    goal=goal,
                    completed=False,
                    steps=steps,
                    goal_start=goal_start,
                    final_reason=f"Timed out after {effective_timeout_s:.1f}s",
                    cache_hits=cache_hits,
                    healed_steps=healed_steps,
                )
                raise GoalTimeoutError(goal, effective_timeout_s)

            capture_action_shot = False if (turbo_replay_active and from_cache) else None
            outcome = (
                pre_outcome
                if pre_outcome is not None
                else self._execute_with_guardrails(
                    action,
                    snapshot,
                    url_before,
                    capture_screenshot=capture_action_shot,
                )
            )
            if (
                outcome.success
                and should_cache
                and cache_store is not None
                and cache_key is not None
            ):
                cache_store.put_action(
                    self._test_name,
                    cache_key,
                    action,
                    marks=snapshot.marks,
                    goal=goal,
                    url=url_before,
                    step_index=step_index,
                    context=context,
                    data=data,
                )
            step_duration_ms = (time.perf_counter() - step_start) * 1000.0
            url_after = outcome.url_after or self.driver.current_url() or url_before
            if (
                not outcome.success
                or url_after != url_before
                or action.action == ActionType.SELECT
            ):
                pending_batch.clear()

            if turbo_replay_active and from_cache:
                if outcome.success:
                    raw_b64 = None
                    annotated_b64 = None
                    clean_outcome = (
                        outcome.model_copy(update={"screenshot_b64": None})
                        if outcome.screenshot_b64 is not None
                        else outcome
                    )
                else:
                    failure_snapshot = snapshot
                    if self.config.include_screenshots:
                        failure_snapshot = self._take_snapshot(
                            include_screenshot=True,
                            annotate_som=False,
                        )
                    raw_b64, annotated_b64, clean_outcome = _prepare_step_screenshots(
                        failure_snapshot, action, outcome, self.config
                    )
            else:
                raw_b64, annotated_b64, clean_outcome = _prepare_step_screenshots(
                    snapshot, action, outcome, self.config
                )

            step = StepRecord(
                step_index=step_index,
                goal=goal,
                url_before=url_before,
                url_after=url_after,
                action=action,
                outcome=clean_outcome,
                duration_ms=step_duration_ms,
                screenshot_b64=raw_b64,
                annotated_screenshot_b64=annotated_b64,
                token_usage=step_token_usage,
                from_cache=from_cache,
                healed=healed,
            )
            steps.append(step)
            for hook in self._hooks:
                hook.on_step_complete(step)

            if until_url is not None and outcome.success and _url_matches(url_after, until_url):
                pending_batch.clear()
                self._wait_for_browser_paint()
                return self._notify_goal_end(
                    goal=goal,
                    completed=True,
                    steps=steps,
                    goal_start=goal_start,
                    final_reason=f"Reached target URL matching {until_url!r}",
                    cache_hits=cache_hits,
                    healed_steps=healed_steps,
                )

            if (
                turbo_replay_active
                and from_cache
                and outcome.success
                and url_after != url_before
            ):
                self._wait_for_browser_paint()

            if (
                self.config.step_delay_ms > 0
                and step_index < effective_max_steps
                and not (turbo_replay_active and from_cache and outcome.success)
            ):
                remaining_s = effective_timeout_s - (time.perf_counter() - goal_start)
                if remaining_s > 0:
                    time.sleep(min(self.config.step_delay_ms / 1000.0, remaining_s))

        self._notify_goal_end(
            goal=goal,
            completed=False,
            steps=steps,
            goal_start=goal_start,
            final_reason=f"Exceeded max_steps={effective_max_steps}",
            cache_hits=cache_hits,
            healed_steps=healed_steps,
        )
        raise MaxStepsExceededError(goal, effective_max_steps)

    def _notify_goal_end(
        self,
        *,
        goal: str,
        completed: bool,
        steps: list[StepRecord],
        goal_start: float,
        final_reason: str,
        cache_hits: int = 0,
        healed_steps: int = 0,
    ) -> GoalResult:
        final_url = self.driver.current_url() or (steps[-1].url_after if steps else "")
        result = GoalResult(
            goal=goal,
            completed=completed,
            steps_taken=len(steps),
            final_url=final_url,
            duration_ms=(time.perf_counter() - goal_start) * 1000.0,
            final_reason=final_reason,
            steps=list(steps),
            token_usage=_aggregate_token_usage(steps),
            cache_hits=cache_hits,
            healed_steps=healed_steps,
        )
        for hook in self._hooks:
            hook.on_goal_end(result)
        return result

    def read(
        self,
        prompt: str,
        schema: type[T],
        *,
        include_screenshot: bool = True,
    ) -> T:
        """Extract typed data from the current page and validate strictly via Pydantic v2."""
        self._enforce_oracle_guard(prompt, entrypoint="ai.read", schema=schema)

        start = time.perf_counter()
        cache_mode = self.config.cache_mode
        cache_store = self._cache_store
        cache_enabled = (
            cache_store is not None
            and self.config.cache_extractions
            and cache_mode != CacheMode.OFF
        )
        turbo_read = (
            cache_enabled
            and self.config.turbo_replay
            and cache_mode in (CacheMode.REPLAY, CacheMode.HEAL)
        )
        if turbo_read:
            snapshot = self._take_snapshot(include_screenshot=False, annotate_som=False)
        else:
            snapshot = self._take_snapshot()
        adapter: TypeAdapter[T] = TypeAdapter(schema)
        schema_name = _schema_display_name(schema)

        inner_schema = adapter.json_schema()
        wrapped = inner_schema.get("type") != "object"
        if wrapped:
            wire_schema: dict[str, Any] = {
                "type": "object",
                "properties": {"value": inner_schema},
                "required": ["value"],
                "additionalProperties": False,
            }
            if "$defs" in inner_schema:
                wire_schema["$defs"] = inner_schema.pop("$defs")
        else:
            wire_schema = inner_schema

        ext_key = (
            cache_store.compute_extraction_key(
                prompt=prompt,
                url=snapshot.url,
                schema_json=wire_schema,
            )
            if cache_enabled and cache_store is not None
            else None
        )
        driver_page = getattr(self.driver, "page", None)

        def _validate_candidate(candidate_val: Any) -> T:
            # Guard against Python's `bool` being a subclass of `int` when extracting numbers.
            if schema in (int, float) and isinstance(candidate_val, bool):
                raise TypeError(f"Expected {schema_name}, got boolean {candidate_val!r}")
            return adapter.validate_python(candidate_val)

        def _try_save_recipe(validated_serializable: Any) -> None:
            if not cache_enabled or cache_store is None or ext_key is None:
                return
            try:
                recipe = _synthesize_extraction_recipe(
                    validated_serializable=validated_serializable,
                    wrapped=wrapped,
                    page=driver_page,
                    snapshot=snapshot,
                )
                if recipe is None:
                    return
                re_candidate = _execute_extraction_recipe(
                    recipe,
                    page=driver_page,
                    snapshot=snapshot,
                )
                re_validated = _validate_candidate(re_candidate)
                re_serializable = adapter.dump_python(re_validated, mode="json")
                if re_serializable == validated_serializable:
                    cache_store.put_extraction(self._test_name, ext_key, recipe)
            except Exception:
                # Non-fatal if synthesis or round-trip check cannot match (e.g. dummy test text).
                return

        def _try_replay_recipe() -> tuple[bool, Any, T | None, str | None]:
            if cache_store is None or ext_key is None:
                return False, None, None, "Replay extraction cache store is not configured"
            recipe = cache_store.get_extraction(self._test_name, ext_key)
            if recipe is None:
                return False, None, None, None
            candidate_val: Any = None
            try:
                candidate_val = _execute_extraction_recipe(
                    recipe,
                    page=driver_page,
                    snapshot=snapshot,
                )
                validated_val = _validate_candidate(candidate_val)
                return True, candidate_val, validated_val, None
            except Exception as exc:
                return True, candidate_val, None, str(exc)

        if cache_enabled and cache_mode == CacheMode.REPLAY:
            found, raw_cached, validated_cached, replay_err = _try_replay_recipe()
            if not found:
                raise ReplayCacheError(
                    f"Replay extraction cache miss for test={self._test_name!r}, "
                    f"url={snapshot.url!r}"
                )
            cached_usage = TokenUsage(
                cached=True,
                provider="cache",
                model="replay-dom-recipe",
                cost_usd=0.0,
            )
            self._emit_token_usage(cached_usage)
            duration_ms = (time.perf_counter() - start) * 1000.0
            if replay_err is not None or validated_cached is None:
                err_msg = replay_err or "Cached extraction recipe failed live DOM validation"
                record = ExtractionRecord(
                    prompt=prompt,
                    schema_name=schema_name,
                    url=snapshot.url,
                    raw_output=raw_cached,
                    validated_output=None,
                    succeeded=False,
                    error=err_msg,
                    duration_ms=duration_ms,
                    token_usage=cached_usage,
                )
                for hook in self._hooks:
                    hook.on_extraction(record)
                raise SensorValidationError(
                    f"ai.read() cached recipe failed live validation against schema "
                    f"{schema_name}: {err_msg}",
                    raw_output=raw_cached,
                )

            validated_serializable = adapter.dump_python(validated_cached, mode="json")
            record = ExtractionRecord(
                prompt=prompt,
                schema_name=schema_name,
                url=snapshot.url,
                raw_output={"value": raw_cached} if wrapped else raw_cached,
                validated_output=validated_serializable,
                succeeded=True,
                error=None,
                duration_ms=duration_ms,
                token_usage=cached_usage,
            )
            for hook in self._hooks:
                hook.on_extraction(record)
            return validated_cached

        if cache_enabled and cache_mode == CacheMode.HEAL:
            found, raw_cached, validated_cached, replay_err = _try_replay_recipe()
            if found and replay_err is None and validated_cached is not None:
                cached_usage = TokenUsage(
                    cached=True,
                    provider="cache",
                    model="replay-dom-recipe",
                    cost_usd=0.0,
                )
                self._emit_token_usage(cached_usage)
                duration_ms = (time.perf_counter() - start) * 1000.0
                validated_serializable = adapter.dump_python(validated_cached, mode="json")
                record = ExtractionRecord(
                    prompt=prompt,
                    schema_name=schema_name,
                    url=snapshot.url,
                    raw_output={"value": raw_cached} if wrapped else raw_cached,
                    validated_output=validated_serializable,
                    succeeded=True,
                    error=None,
                    duration_ms=duration_ms,
                    token_usage=cached_usage,
                )
                for hook in self._hooks:
                    hook.on_extraction(record)
                return validated_cached

        if (
            turbo_read
            and include_screenshot
            and self.config.include_screenshots
            and snapshot.screenshot_b64 is None
        ):
            snapshot = self._take_snapshot(include_screenshot=True)

        raw_output, extract_token_usage = self._extract_with_retry(
            prompt=prompt,
            json_schema=wire_schema,
            snapshot=snapshot,
            include_screenshot=include_screenshot,
        )

        candidate = (
            raw_output["value"]
            if wrapped and isinstance(raw_output, dict) and "value" in raw_output
            else raw_output
        )

        try:
            validated = _validate_candidate(candidate)
        except (ValidationError, TypeError, ValueError) as exc:
            duration_ms = (time.perf_counter() - start) * 1000.0
            record = ExtractionRecord(
                prompt=prompt,
                schema_name=schema_name,
                url=snapshot.url,
                raw_output=raw_output,
                validated_output=None,
                succeeded=False,
                error=str(exc),
                duration_ms=duration_ms,
                token_usage=extract_token_usage,
            )
            for hook in self._hooks:
                hook.on_extraction(record)
            raise SensorValidationError(
                f"ai.read() output failed validation against schema {schema_name}: {exc}",
                raw_output=raw_output,
            ) from exc

        duration_ms = (time.perf_counter() - start) * 1000.0
        validated_serializable = adapter.dump_python(validated, mode="json")
        if cache_enabled and cache_mode in (CacheMode.RECORD, CacheMode.HEAL):
            _try_save_recipe(validated_serializable)

        record = ExtractionRecord(
            prompt=prompt,
            schema_name=schema_name,
            url=snapshot.url,
            raw_output=raw_output,
            validated_output=validated_serializable,
            succeeded=True,
            error=None,
            duration_ms=duration_ms,
            token_usage=extract_token_usage,
        )
        for hook in self._hooks:
            hook.on_extraction(record)
        return validated
