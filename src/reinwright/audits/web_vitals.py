"""Core Web Vitals telemetry collection and deterministic budget evaluation."""

from __future__ import annotations

import functools
import importlib.resources
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from reinwright.exceptions import ReinwrightError
from reinwright.types import WebVitalsReport

_CLS_MAX_GAP_MS = 1000.0
_CLS_MAX_WINDOW_MS = 5000.0

DEFAULT_MAX_LCP_MS: float = 2500.0
DEFAULT_MAX_CLS: float = 0.1
DEFAULT_MAX_INP_MS: float = 200.0
DEFAULT_MAX_TTFB_MS: float = 800.0


@dataclass(frozen=True, slots=True)
class WebVitalsSLAResult:
    """Deterministic SLA evaluation result for a `WebVitalsReport`."""

    passed: bool
    violations: list[str]
    checked_metrics: dict[str, float | None]
    thresholds: dict[str, float | None]


@functools.lru_cache(maxsize=1)
def _load_web_vitals_js() -> str:
    """Load the Core Web Vitals collection script from package assets."""
    return (
        importlib.resources.files("reinwright.audits")
        .joinpath("assets/web_vitals.js")
        .read_text(encoding="utf-8")
        .strip()
    )


WEB_VITALS_JS: str = _load_web_vitals_js()


def compute_cls_session_window(
    entries: Sequence[Mapping[str, Any]],
    *,
    observed: bool = True,
) -> float | None:
    """Compute CLS via the W3C session window algorithm (max 5s window, max 1s gap).

    Returns ``0.0`` when observation succeeded and zero qualifying layout shifts occurred,
    or ``None`` when ``observed=False`` and no entries were provided.
    """
    if not observed and not entries:
        return None

    qualifying: list[tuple[float, float]] = []
    for entry in entries:
        if entry.get("hadRecentInput"):
            continue
        val = _to_float(entry.get("value"))
        if val is None or val <= 0.0:
            continue
        ts = _to_float(entry.get("startTime"))
        qualifying.append((ts if ts is not None else 0.0, val))

    qualifying.sort(key=lambda item: item[0])

    max_session_value = 0.0
    session_value = 0.0
    first_entry_time = 0.0
    last_entry_time = 0.0

    for ts, val in qualifying:
        if (
            session_value > 0.0
            and (ts - last_entry_time) <= _CLS_MAX_GAP_MS
            and (ts - first_entry_time) <= _CLS_MAX_WINDOW_MS
        ):
            session_value += val
            last_entry_time = ts
        else:
            session_value = val
            first_entry_time = ts
            last_entry_time = ts
        if session_value > max_session_value:
            max_session_value = session_value

    return max_session_value


def compute_inp_p98(
    event_entries: Sequence[Mapping[str, Any]],
    first_input_entries: Sequence[Mapping[str, Any]] = (),
) -> float | None:
    """Compute W3C INP by grouping Event Timing entries by ``interactionId`` and taking p98.

    For each non-zero ``interactionId``, the maximum event duration is kept as that
    interaction's latency. Among all interactions sorted descending, the index
    ``min(n - 1, n // 50)`` yields the W3C p98 latency (worst interaction when ``n < 50``,
    ignoring 1 outlier per 50 interactions when ``n >= 50``).
    """
    interactions_by_id: dict[Any, float] = {}
    for entry in event_entries:
        interaction_id = entry.get("interactionId")
        if not interaction_id or isinstance(interaction_id, bool):
            continue
        duration = _to_float(entry.get("duration"))
        if duration is None or duration < 0.0:
            continue
        prev = interactions_by_id.get(interaction_id)
        if prev is None or duration > prev:
            interactions_by_id[interaction_id] = duration

    if interactions_by_id:
        durations_desc = sorted(interactions_by_id.values(), reverse=True)
        p98_idx = min(len(durations_desc) - 1, len(durations_desc) // 50)
        return durations_desc[p98_idx]

    if first_input_entries:
        first = first_input_entries[0]
        duration = _to_float(first.get("duration"))
        if duration is not None and duration >= 0.0:
            return duration
        proc_start = _to_float(first.get("processingStart"))
        start_time = _to_float(first.get("startTime"))
        if proc_start is not None and start_time is not None:
            return max(0.0, proc_start - start_time)

    return None


def compute_ttfb_ms(navigation_entry: Mapping[str, Any] | None) -> float | None:
    """Compute standard W3C TTFB as ``max(0.0, responseStart - activationStart)``."""
    if not isinstance(navigation_entry, Mapping):
        return None
    response_start = _to_float(navigation_entry.get("responseStart"))
    if response_start is None:
        return None
    activation_start = _to_float(navigation_entry.get("activationStart"))
    if activation_start is None or activation_start < 0.0:
        activation_start = 0.0
    return max(0.0, response_start - activation_start)


def _to_float(value: Any) -> float | None:
    """Convert raw numeric telemetry to a finite float, or None."""
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(parsed) or math.isinf(parsed):
        return None
    return parsed


def _to_int(value: Any) -> int | None:
    """Convert raw integer telemetry to an int, or None."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return None
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_web_vitals(raw: dict[str, Any] | None, *, url: str = "") -> WebVitalsReport:
    """Normalize a raw JS metrics dictionary into a deterministic `WebVitalsReport`."""
    data = raw if isinstance(raw, dict) else {}
    resolved_url = url or str(data.get("url") or "")

    lcp_raw = data.get("lcp_ms") if "lcp_ms" in data else data.get("lcp")
    inp_raw = data.get("inp_ms") if "inp_ms" in data else data.get("inp")
    fcp_raw = data.get("fcp_ms") if "fcp_ms" in data else data.get("fcp")
    ttfb_raw = data.get("ttfb_ms") if "ttfb_ms" in data else data.get("ttfb")

    return WebVitalsReport(
        url=resolved_url,
        lcp_ms=_to_float(lcp_raw),
        cls=_to_float(data.get("cls")),
        inp_ms=_to_float(inp_raw),
        fcp_ms=_to_float(fcp_raw),
        ttfb_ms=_to_float(ttfb_raw),
        dom_nodes=_to_int(data.get("dom_nodes")),
        js_heap_mb=_to_float(data.get("js_heap_mb")),
        transfer_kb=_to_float(data.get("transfer_kb")),
    )


def _resolve_evaluator_and_url(driver_or_page: Any) -> tuple[Any, str]:
    """Resolve an object exposing `.evaluate(js)` and best-effort page URL."""
    fallback_url = ""
    current_url_attr = getattr(driver_or_page, "current_url", None)
    if callable(current_url_attr):
        try:
            fallback_url = str(current_url_attr() or "")
        except Exception:
            fallback_url = ""

    if hasattr(driver_or_page, "evaluate") and callable(driver_or_page.evaluate):
        page = driver_or_page
    elif hasattr(driver_or_page, "page") and callable(
        getattr(driver_or_page.page, "evaluate", None)
    ):
        page = driver_or_page.page
    elif hasattr(driver_or_page, "_page") and callable(
        getattr(driver_or_page._page, "evaluate", None)
    ):
        page = driver_or_page._page
    else:
        raise ReinwrightError(
            "collect_web_vitals requires a Playwright Page, PlaywrightDriver, "
            "or object exposing .evaluate(js)"
        )

    if not fallback_url:
        page_url = getattr(page, "url", "")
        if callable(page_url):
            try:
                page_url = page_url()
            except Exception:
                page_url = ""
        fallback_url = str(page_url or "")

    return page, fallback_url


def collect_web_vitals(driver_or_page: Any) -> WebVitalsReport:
    """Evaluate `WEB_VITALS_JS` on a page or browser driver and return a `WebVitalsReport`."""
    page, fallback_url = _resolve_evaluator_and_url(driver_or_page)
    raw = page.evaluate(WEB_VITALS_JS)
    raw_dict = raw if isinstance(raw, dict) else {}
    explicit_url = "" if raw_dict.get("url") else fallback_url
    return parse_web_vitals(raw_dict, url=explicit_url)


def evaluate_web_vitals(
    report: WebVitalsReport,
    *,
    max_lcp_ms: float | None = DEFAULT_MAX_LCP_MS,
    max_cls: float | None = DEFAULT_MAX_CLS,
    max_inp_ms: float | None = DEFAULT_MAX_INP_MS,
    max_ttfb_ms: float | None = DEFAULT_MAX_TTFB_MS,
    max_fcp_ms: float | None = None,
    require_metrics: bool = False,
) -> WebVitalsSLAResult:
    """Evaluate a `WebVitalsReport` against deterministic Core Web Vitals thresholds.

    Defaults follow Google's Core Web Vitals "Good" budgets:
    ``LCP <= 2500ms``, ``CLS <= 0.1``, ``INP <= 200ms``, and ``TTFB <= 800ms``.
    Pass ``None`` for any metric threshold to skip checking that metric.
    """
    violations: list[str] = []
    checks: tuple[tuple[str, float | None, float | None, str], ...] = (
        ("lcp_ms", report.lcp_ms, max_lcp_ms, "ms"),
        ("cls", report.cls, max_cls, ""),
        ("inp_ms", report.inp_ms, max_inp_ms, "ms"),
        ("ttfb_ms", report.ttfb_ms, max_ttfb_ms, "ms"),
        ("fcp_ms", report.fcp_ms, max_fcp_ms, "ms"),
    )

    checked_metrics: dict[str, float | None] = {}
    thresholds: dict[str, float | None] = {}

    for metric_name, actual, limit, unit in checks:
        if limit is None:
            continue
        checked_metrics[metric_name] = actual
        thresholds[metric_name] = limit
        if actual is None:
            if require_metrics:
                violations.append(
                    f"{metric_name} metric was missing (required <= {limit:.4g}{unit})"
                )
            continue
        if actual > limit:
            if unit:
                violations.append(
                    f"{metric_name} {actual:.2f}{unit} exceeded budget {limit:.2f}{unit}"
                )
            else:
                violations.append(f"{metric_name} {actual:.4f} exceeded budget {limit:.4f}")

    return WebVitalsSLAResult(
        passed=len(violations) == 0,
        violations=violations,
        checked_metrics=checked_metrics,
        thresholds=thresholds,
    )


__all__ = [
    "DEFAULT_MAX_CLS",
    "DEFAULT_MAX_INP_MS",
    "DEFAULT_MAX_LCP_MS",
    "DEFAULT_MAX_TTFB_MS",
    "WEB_VITALS_JS",
    "WebVitalsSLAResult",
    "collect_web_vitals",
    "compute_cls_session_window",
    "compute_inp_p98",
    "compute_ttfb_ms",
    "evaluate_web_vitals",
    "parse_web_vitals",
]
