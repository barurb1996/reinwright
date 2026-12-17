"""Core Web Vitals and page resource telemetry collection."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from typing import Any

from reinwright.exceptions import ReinwrightError
from reinwright.types import WebVitalsReport

_CLS_MAX_GAP_MS = 1000.0
_CLS_MAX_WINDOW_MS = 5000.0

WEB_VITALS_JS = """async () => {
  const result = {
    url: (typeof window !== 'undefined' && window.location) ? window.location.href : '',
    lcp_ms: null,
    cls: null,
    inp_ms: null,
    fcp_ms: null,
    ttfb_ms: null,
    dom_nodes: null,
    js_heap_mb: null,
    transfer_kb: null,
  };

  if (typeof document !== 'undefined' && document.getElementsByTagName) {
    result.dom_nodes = document.getElementsByTagName('*').length;
  }

  if (typeof performance === 'undefined') {
    return result;
  }

  if (performance.memory && typeof performance.memory.usedJSHeapSize === 'number') {
    result.js_heap_mb = performance.memory.usedJSHeapSize / (1024 * 1024);
  }

  const getEntriesFallback = (entryType) => {
    try {
      return typeof performance.getEntriesByType === 'function'
        ? (performance.getEntriesByType(entryType) || [])
        : [];
    } catch (_) {
      return [];
    }
  };

  const collectBuffered = (entryType, extraOpts) => new Promise((resolve) => {
    const collected = [];
    if (typeof PerformanceObserver === 'function') {
      let observer = null;
      let settled = false;
      let observed = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        try {
          if (observer && typeof observer.takeRecords === 'function') {
            for (const entry of observer.takeRecords()) {
              collected.push(entry);
            }
          }
          if (observer) observer.disconnect();
        } catch (_) {}
        if (collected.length > 0) {
          resolve({ entries: collected, observed });
          return;
        }
        resolve({ entries: getEntriesFallback(entryType), observed });
      };
      try {
        observer = new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            collected.push(entry);
          }
        });
        const baseOpts = { type: entryType, buffered: true };
        const observeOpts = extraOpts ? Object.assign({}, baseOpts, extraOpts) : baseOpts;
        try {
          observer.observe(observeOpts);
          observed = true;
        } catch (_) {
          if (extraOpts) {
            observer.observe(baseOpts);
            observed = true;
          } else {
            throw _;
          }
        }
        setTimeout(finish, 50);
        return;
      } catch (_) {
        finish();
        return;
      }
    }
    const entries = getEntriesFallback(entryType);
    resolve({ entries, observed: entries.length > 0 });
  });

  if (typeof performance.getEntriesByType === 'function') {
    const navEntries = performance.getEntriesByType('navigation') || [];
    if (navEntries.length > 0) {
      const nav = navEntries[0];
      if (typeof nav.responseStart === 'number') {
        const activationStart =
          typeof nav.activationStart === 'number' && nav.activationStart > 0
            ? nav.activationStart
            : 0;
        result.ttfb_ms = Math.max(0, nav.responseStart - activationStart);
      }
    }

    const paintEntries = performance.getEntriesByType('paint') || [];
    for (const entry of paintEntries) {
      if (entry.name === 'first-contentful-paint' && typeof entry.startTime === 'number') {
        result.fcp_ms = entry.startTime;
      }
    }

    const resources = performance.getEntriesByType('resource') || [];
    let totalBytes = 0;
    let hasTransfer = false;
    for (const nav of navEntries) {
      if (typeof nav.transferSize === 'number') {
        totalBytes += nav.transferSize;
        hasTransfer = true;
      }
    }
    for (const res of resources) {
      if (typeof res.transferSize === 'number') {
        totalBytes += res.transferSize;
        hasTransfer = true;
      }
    }
    if (hasTransfer) {
      result.transfer_kb = totalBytes / 1024;
    }
  }

  const [lcpRes, lsRes, eventRes, firstInputRes] = await Promise.all([
    collectBuffered('largest-contentful-paint'),
    collectBuffered('layout-shift'),
    collectBuffered('event', { durationThreshold: 16 }),
    collectBuffered('first-input'),
  ]);

  const lcpEntries = lcpRes.entries;
  const lsEntries = lsRes.entries;
  const eventEntries = eventRes.entries;
  const firstInputEntries = firstInputRes.entries;

  if (lcpEntries.length > 0) {
    const last = lcpEntries[lcpEntries.length - 1];
    if (typeof last.startTime === 'number') {
      result.lcp_ms = last.startTime;
    }
  }

  // W3C CLS session window algorithm (max 5s window, max 1s gap between entries).
  if (lsRes.observed || lsEntries.length > 0) {
    const qualifying = lsEntries
      .filter((e) => e && !e.hadRecentInput && typeof e.value === 'number' && e.value > 0)
      .slice()
      .sort((a, b) => (typeof a.startTime === 'number' ? a.startTime : 0) - (typeof b.startTime === 'number' ? b.startTime : 0));

    let maxSessionValue = 0;
    let sessionValue = 0;
    let firstEntryTime = 0;
    let lastEntryTime = 0;

    for (const entry of qualifying) {
      const ts = typeof entry.startTime === 'number' ? entry.startTime : 0;
      if (
        sessionValue > 0 &&
        ts - lastEntryTime <= 1000 &&
        ts - firstEntryTime <= 5000
      ) {
        sessionValue += entry.value;
        lastEntryTime = ts;
      } else {
        sessionValue = entry.value;
        firstEntryTime = ts;
        lastEntryTime = ts;
      }
      if (sessionValue > maxSessionValue) {
        maxSessionValue = sessionValue;
      }
    }
    result.cls = maxSessionValue;
  }

  // W3C INP: group Event Timing entries by interactionId (max duration per interaction),
  // then select the p98 high-percentile interaction (ignoring 1 outlier per 50 interactions).
  const interactionsById = new Map();
  for (const entry of eventEntries) {
    if (entry && entry.interactionId && typeof entry.duration === 'number' && entry.duration >= 0) {
      const prev = interactionsById.get(entry.interactionId);
      if (prev === undefined || entry.duration > prev) {
        interactionsById.set(entry.interactionId, entry.duration);
      }
    }
  }

  let inpMs = null;
  if (interactionsById.size > 0) {
    const durationsDesc = Array.from(interactionsById.values()).sort((a, b) => b - a);
    const p98Idx = Math.min(durationsDesc.length - 1, Math.floor(durationsDesc.length / 50));
    inpMs = durationsDesc[p98Idx];
  } else if (firstInputEntries.length > 0) {
    const first = firstInputEntries[0];
    if (typeof first.duration === 'number' && first.duration >= 0) {
      inpMs = first.duration;
    } else if (typeof first.processingStart === 'number') {
      inpMs = Math.max(0, first.processingStart - first.startTime);
    }
  }
  result.inp_ms = inpMs;

  return result;
}"""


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
