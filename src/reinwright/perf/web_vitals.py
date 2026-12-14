"""Core Web Vitals and page resource telemetry collection."""

from __future__ import annotations

import math
from typing import Any

from reinwright.exceptions import ReinwrightError
from reinwright.types import WebVitalsReport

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

  const collectBuffered = (entryType) => new Promise((resolve) => {
    const collected = [];
    if (typeof PerformanceObserver === 'function') {
      let observer = null;
      let settled = false;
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
          resolve(collected);
          return;
        }
        try {
          resolve(
            typeof performance.getEntriesByType === 'function'
              ? (performance.getEntriesByType(entryType) || [])
              : []
          );
        } catch (_) {
          resolve([]);
        }
      };
      try {
        observer = new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            collected.push(entry);
          }
        });
        observer.observe({ type: entryType, buffered: true });
        setTimeout(finish, 50);
        return;
      } catch (_) {
        finish();
        return;
      }
    }
    try {
      resolve(
        typeof performance.getEntriesByType === 'function'
          ? (performance.getEntriesByType(entryType) || [])
          : []
      );
    } catch (_) {
      resolve([]);
    }
  });

  if (typeof performance.getEntriesByType === 'function') {
    const navEntries = performance.getEntriesByType('navigation') || [];
    if (navEntries.length > 0) {
      const nav = navEntries[0];
      if (typeof nav.responseStart === 'number') {
        const reqStart = typeof nav.requestStart === 'number' ? nav.requestStart : 0;
        const ttfb = nav.responseStart - reqStart;
        if (ttfb >= 0) {
          result.ttfb_ms = ttfb;
        }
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

  const [lcpEntries, lsEntries, eventEntries, firstInputEntries] = await Promise.all([
    collectBuffered('largest-contentful-paint'),
    collectBuffered('layout-shift'),
    collectBuffered('event'),
    collectBuffered('first-input'),
  ]);

  if (lcpEntries.length > 0) {
    const last = lcpEntries[lcpEntries.length - 1];
    if (typeof last.startTime === 'number') {
      result.lcp_ms = last.startTime;
    }
  }

  if (lsEntries.length > 0) {
    let clsScore = 0;
    for (const entry of lsEntries) {
      if (!entry.hadRecentInput && typeof entry.value === 'number') {
        clsScore += entry.value;
      }
    }
    result.cls = clsScore;
  }

  let maxInp = null;
  for (const entry of eventEntries) {
    if (entry.interactionId && typeof entry.duration === 'number') {
      if (maxInp === null || entry.duration > maxInp) {
        maxInp = entry.duration;
      }
    }
  }
  if (maxInp === null && firstInputEntries.length > 0) {
    const first = firstInputEntries[0];
    if (typeof first.processingStart === 'number') {
      maxInp = Math.max(0, first.processingStart - first.startTime);
    }
  }
  result.inp_ms = maxInp;

  return result;
}"""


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
