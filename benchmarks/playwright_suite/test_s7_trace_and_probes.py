"""Scenario S7 (Raw Playwright) — Manual Live Probe, Manual Trace on Failure & Capability Gaps.

Closest fair Standard Playwright equivalent of Reinwright v1.4.0 S7 (zero Reinwright
imports, $0.00 LLM cost):
- Part A: Hand-rolled live Zero-Trust probe on `https://www.saucedemo.com/` checking
  5 security headers, insecure cookies, 8 WCAG 2.1 A/AA rules via JS eval, and
  Core Web Vitals via the Performance API. Explicitly documents that Raw Playwright
  has NO native Zero-Trust MCP server (`reinwright mcp`) — `@playwright/mcp` is a
  separate Node/npm interactive IDE clicking tool, not a $0.00 Zero-Trust audit server.
- Part B: Manual `context.tracing.start(screenshots=True, snapshots=True, sources=True)`
  and `context.tracing.stop(path=...)` on failure vs discard on pass against the exact
  same local `_TraceDemoServer` (`/ok` -> 200, `/boom` -> 500), verifying valid `.zip`
  bytes & member count. Explicitly documents that Raw Playwright does NOT auto-link
  traces into a unified HTML5 Zero-Trust report without custom reporter wiring.
- Part C: Explicitly records `historical_trends_native: False` (Raw Playwright lacks a
  built-in multi-run flakiness / LLM cost trends CLI or offline SVG dashboard).
"""

from __future__ import annotations

import json
import os
import threading
import time
import zipfile
from collections.abc import Generator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from playwright.sync_api import Browser, BrowserContext, Page, Response

SAUCEDEMO_URL = "https://www.saucedemo.com/"
VIEWPORT = {"width": 1280, "height": 720}
ACTION_TIMEOUT_MS = 15_000


class _TraceDemoServer:
    """Minimal local HTTP server for deterministic Playwright Trace on Failure checks."""

    def __init__(self) -> None:
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> _TraceDemoServer:
        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/ok":
                    body = b"<!DOCTYPE html><html><body><h1>Trace OK</h1></body></html>"
                    self.send_response(200)
                else:
                    body = b"<!DOCTYPE html><html><body><h1>Trace Boom 500</h1></body></html>"
                    self.send_response(500)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return None

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.daemon_threads = True
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> _TraceDemoServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


# BEGIN_MANUAL_HARNESS_BOILERPLATE
REQUIRED_SECURITY_HEADERS: tuple[str, ...] = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
)

WEB_VITALS_INIT_JS = """
(() => {
  window.__pwS7Vitals = { lcp: null, cls: 0, fcp: null };
  try {
    new PerformanceObserver((list) => {
      const entries = list.getEntries();
      if (entries.length > 0) {
        window.__pwS7Vitals.lcp = entries[entries.length - 1].startTime;
      }
    }).observe({ type: 'largest-contentful-paint', buffered: true });
  } catch (e) {}
  try {
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries()) {
        if (!entry.hadRecentInput) window.__pwS7Vitals.cls += entry.value;
      }
    }).observe({ type: 'layout-shift', buffered: true });
  } catch (e) {}
  try {
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries()) {
        if (entry.name === 'first-contentful-paint') {
          window.__pwS7Vitals.fcp = entry.startTime;
        }
      }
    }).observe({ type: 'paint', buffered: true });
  } catch (e) {}
})();
"""

WCAG_PROBE_JS = """
() => {
  const checkedRules = [
    'img-alt', 'form-label', 'button-name', 'link-name',
    'html-has-lang', 'duplicate-id', 'heading-order', 'color-contrast'
  ];
  const violations = [];

  const isVisible = (el) => {
    if (!el || el.nodeType !== 1) return false;
    if (el.closest && el.closest('[aria-hidden="true"]')) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden') return false;
    if (parseFloat(style.opacity || '1') === 0) return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };

  const accessibleName = (el) => {
    const aria = (el.getAttribute('aria-label') || '').trim();
    if (aria) return aria;
    const labelledBy = (el.getAttribute('aria-labelledby') || '').trim();
    if (labelledBy) {
      const txt = labelledBy.split(/\\s+/)
        .map((id) => document.getElementById(id)?.textContent?.trim() || '')
        .join(' ').trim();
      if (txt) return txt;
    }
    const text = (el.innerText || el.textContent || '').trim();
    if (text) return text;
    if (el.tagName === 'INPUT') {
      const val = (el.getAttribute('value') || '').trim();
      if (val) return val;
    }
    return (el.getAttribute('title') || '').trim();
  };

  const parseRgb = (s) => {
    const m = (s || '').match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?\\)/);
    return m ? { r: +m[1], g: +m[2], b: +m[3], a: m[4] === undefined ? 1 : +m[4] } : null;
  };
  const lum = ({ r, g, b }) => {
    const lin = [r, g, b].map((c) => {
      const v = c / 255;
      return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2];
  };
  const effectiveBg = (el) => {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const bg = parseRgb(window.getComputedStyle(cur).backgroundColor);
      if (bg && bg.a > 0) return bg;
      cur = cur.parentElement;
    }
    return { r: 255, g: 255, b: 255, a: 1 };
  };

  if (!(document.documentElement.getAttribute('lang') || '').trim()) {
    violations.push({ rule: 'html-has-lang', target: 'html' });
  }
  const idCounts = new Map();
  for (const el of document.querySelectorAll('[id]')) {
    const id = el.getAttribute('id');
    if (id) idCounts.set(id, (idCounts.get(id) || 0) + 1);
  }
  for (const [id, count] of idCounts.entries()) {
    if (count > 1) violations.push({ rule: 'duplicate-id', target: '#' + id });
  }
  for (const img of document.querySelectorAll('img')) {
    if (!isVisible(img)) continue;
    if (!img.hasAttribute('alt') || !(img.getAttribute('alt') || '').trim()) {
      violations.push({ rule: 'img-alt', target: img.outerHTML.slice(0, 100) });
    }
  }
  for (const field of document.querySelectorAll('input, select, textarea')) {
    if (!isVisible(field)) continue;
    const type = (field.getAttribute('type') || '').toLowerCase();
    if (['hidden', 'submit', 'button', 'reset', 'image'].includes(type)) continue;
    const id = field.getAttribute('id');
    const hasFor = id && document.querySelector(`label[for="${CSS.escape(id)}"]`);
    const hasWrap = field.closest && field.closest('label');
    const hasAria = (field.getAttribute('aria-label') || '').trim()
      || (field.getAttribute('aria-labelledby') || '').trim()
      || (field.getAttribute('placeholder') || '').trim();
    if (!hasFor && !hasWrap && !hasAria) {
      violations.push({ rule: 'form-label', target: field.outerHTML.slice(0, 100) });
    }
  }
  for (const btn of document.querySelectorAll('button, [role="button"]')) {
    if (isVisible(btn) && !accessibleName(btn)) {
      violations.push({ rule: 'button-name', target: btn.outerHTML.slice(0, 100) });
    }
  }
  for (const link of document.querySelectorAll('a[href]')) {
    if (isVisible(link) && !accessibleName(link)) {
      violations.push({ rule: 'link-name', target: link.outerHTML.slice(0, 100) });
    }
  }
  let prevLevel = 0;
  for (const h of document.querySelectorAll('h1, h2, h3, h4, h5, h6')) {
    if (!isVisible(h)) continue;
    const level = parseInt(h.tagName.slice(1), 10);
    if (prevLevel > 0 && level > prevLevel + 1) {
      violations.push({ rule: 'heading-order', target: h.tagName.toLowerCase() });
    }
    prevLevel = level;
  }
  for (const el of document.querySelectorAll('a, button, p, span, div, h1, h2, h3, label')) {
    if (!isVisible(el)) continue;
    const directText = Array.from(el.childNodes)
      .filter((n) => n.nodeType === 3 && (n.nodeValue || '').trim().length > 0)
      .map((n) => n.nodeValue.trim()).join(' ');
    if (!directText) continue;
    const style = window.getComputedStyle(el);
    const fg = parseRgb(style.color);
    const bg = effectiveBg(el);
    if (!fg || !bg) continue;
    const l1 = lum(fg);
    const l2 = lum(bg);
    const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    const fontSize = parseFloat(style.fontSize || '16');
    const bold = parseInt(style.fontWeight || '400', 10) >= 700;
    const threshold = (fontSize >= 24 || (fontSize >= 18.66 && bold)) ? 3.0 : 4.5;
    if (ratio < threshold) {
      violations.push({ rule: 'color-contrast', target: el.outerHTML.slice(0, 80) });
    }
  }
  return { checked_rules: checkedRules, violations };
}
"""


def _manual_live_probe(browser: Browser, url: str) -> dict[str, Any]:
    """Hand-rolled live security + cookie + WCAG + Web Vitals probe in Raw Playwright."""
    probe_start = time.perf_counter()
    ctx = browser.new_context(viewport=VIEWPORT)
    ctx.set_default_timeout(ACTION_TIMEOUT_MS)
    ctx.add_init_script(WEB_VITALS_INIT_JS)
    page: Page = ctx.new_page()

    main_headers: dict[str, str] = {}

    def _on_response(resp: Response) -> None:
        if resp.request.is_navigation_request() and resp.url.startswith(url):
            main_headers.update({k.lower(): v for k, v in resp.headers.items()})

    page.on("response", _on_response)
    try:
        page.goto(url, wait_until="load")
        vitals: dict[str, Any] = page.evaluate(
            """() => {
              const nav = performance.getEntriesByType('navigation')[0];
              const resources = performance.getEntriesByType('resource');
              const transferBytes = resources.reduce((s, r) => s + (r.transferSize || 0), 0)
                + (nav ? (nav.transferSize || 0) : 0);
              const v = window.__pwS7Vitals || {};
              return {
                ttfb_ms: nav ? Number((nav.responseStart - nav.requestStart).toFixed(2)) : null,
                fcp_ms: v.fcp !== null ? Number(v.fcp.toFixed(2)) : null,
                lcp_ms: v.lcp !== null ? Number(v.lcp.toFixed(2)) : null,
                cls: Number((v.cls || 0).toFixed(4)),
                dom_nodes: document.querySelectorAll('*').length,
                transfer_size_kb: Number((transferBytes / 1024).toFixed(2)),
              };
            }"""
        )
        a11y: dict[str, Any] = page.evaluate(WCAG_PROBE_JS)
        cookies = ctx.cookies()
    finally:
        page.close()
        ctx.close()

    probe_ms = round((time.perf_counter() - probe_start) * 1000.0, 2)
    headers_checked = {h: (h in main_headers) for h in REQUIRED_SECURITY_HEADERS}
    missing_headers = [h for h, present in headers_checked.items() if not present]
    insecure_cookies = [
        c["name"]
        for c in cookies
        if not c.get("secure", False) or not c.get("httpOnly", False)
    ]
    return {
        "probe_ms": probe_ms,
        "headers_checked": headers_checked,
        "missing_headers": missing_headers,
        "insecure_cookies": insecure_cookies,
        "a11y": a11y,
        "web_vitals": vitals,
    }


@contextmanager
def _manual_trace_on_failure(
    context: BrowserContext,
    trace_output_path: Path,
) -> Generator[None, None, None]:
    """Hand-rolled Playwright trace-on-failure context manager (writes zip only on error)."""
    context.tracing.start(screenshots=True, snapshots=True, sources=True)
    failed = False
    try:
        yield
    except Exception:
        failed = True
        raise
    finally:
        if failed:
            trace_output_path.parent.mkdir(parents=True, exist_ok=True)
            context.tracing.stop(path=str(trace_output_path))
        else:
            context.tracing.stop()


# END_MANUAL_HARNESS_BOILERPLATE


def _write_sidecar(payload: dict[str, Any]) -> None:
    sidecar = os.environ.get("PW_METRICS_SIDECAR")
    if sidecar:
        out = Path(sidecar)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")


def test_s7_manual_probe_trace_and_gaps(browser: Browser, tmp_path: Path) -> None:
    """S7 (Raw Playwright): Manual live probe + manual trace on failure + native gap audit."""
    t0 = time.perf_counter()

    # ------------------------------------------------------------------
    # Part A: Manual Live Probe on SauceDemo (no native Zero-Trust MCP server)
    # ------------------------------------------------------------------
    probe = _manual_live_probe(browser, SAUCEDEMO_URL)
    assert len(probe["missing_headers"]) == 5
    assert len(probe["a11y"]["checked_rules"]) == 8
    assert probe["web_vitals"]["dom_nodes"] > 0

    # ------------------------------------------------------------------
    # Part B: Manual Playwright Trace on Failure (pass -> discard, fail -> .zip)
    # ------------------------------------------------------------------
    traces_dir = tmp_path / "pw_traces"
    pass_trace_path = traces_dir / "test_trace_pass.zip"
    fail_trace_path = traces_dir / "test_trace_fail.zip"

    with _TraceDemoServer() as demo_srv:
        # 1. Passing flow: trace must be discarded (no .zip written)
        pass_ctx = browser.new_context(viewport=VIEWPORT)
        pass_page = pass_ctx.new_page()
        try:
            with _manual_trace_on_failure(pass_ctx, pass_trace_path):
                resp_ok = pass_page.goto(f"{demo_srv.base_url}/ok", wait_until="load")
                assert resp_ok is not None and resp_ok.status < 500
                assert "Trace OK" in pass_page.locator("h1").inner_text()
        finally:
            pass_ctx.close()

        # 2. Failing flow: explicit HTTP 500 check triggers failure -> trace .zip written
        fail_ctx = browser.new_context(viewport=VIEWPORT)
        fail_page = fail_ctx.new_page()
        fail_caught = False
        try:
            try:
                with _manual_trace_on_failure(fail_ctx, fail_trace_path):
                    resp_boom = fail_page.goto(f"{demo_srv.base_url}/boom", wait_until="load")
                    if resp_boom is not None and resp_boom.status >= 500:
                        raise AssertionError(f"HTTP {resp_boom.status} from /boom")
            except AssertionError:
                fail_caught = True
        finally:
            fail_ctx.close()

    assert fail_caught is True
    assert not pass_trace_path.exists()
    assert fail_trace_path.is_file()
    assert zipfile.is_zipfile(fail_trace_path)
    with zipfile.ZipFile(fail_trace_path, "r") as zf:
        trace_members = zf.namelist()
    assert len(trace_members) > 0
    trace_zip_bytes = fail_trace_path.stat().st_size

    in_test_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    metrics = {
        "in_test_duration_ms": in_test_ms,
        # Part A: Live Probe + MCP capability gap
        "mcp_server_native": False,
        "mcp_gap_note": (
            "Raw Playwright has no native Zero-Trust MCP server (`reinwright mcp`). "
            "Playwright MCP (@playwright/mcp) is a separate Node/npm tool for interactive "
            "IDE browser clicking, not a $0.00 Zero-Trust security/a11y/evidence audit server."
        ),
        "probe_ms": probe["probe_ms"],
        "probe_llm_calls": 0,
        "probe_cost_usd": 0.0,
        "probe_missing_headers_count": len(probe["missing_headers"]),
        "probe_insecure_cookies_count": len(probe["insecure_cookies"]),
        "probe_a11y_rules_checked": len(probe["a11y"]["checked_rules"]),
        "probe_a11y_violations_count": len(probe["a11y"]["violations"]),
        "probe_web_vitals_dom_nodes": probe["web_vitals"].get("dom_nodes"),
        "probe_web_vitals_ttfb_ms": probe["web_vitals"].get("ttfb_ms"),
        "probe_web_vitals_lcp_ms": probe["web_vitals"].get("lcp_ms"),
        "probe_web_vitals_fcp_ms": probe["web_vitals"].get("fcp_ms"),
        "probe_web_vitals_cls": probe["web_vitals"].get("cls"),
        "probe_web_vitals_transfer_kb": probe["web_vitals"].get("transfer_size_kb"),
        # Part B: Manual Trace on Failure + HTML report gap
        "trace_zip_count": 1,
        "trace_zip_bytes": trace_zip_bytes,
        "trace_zip_members": len(trace_members),
        "trace_pass_has_no_zip": not pass_trace_path.exists(),
        "trace_auto_html_linked": False,
        "trace_gap_note": (
            "Raw Playwright requires manual context.tracing.start/stop wiring and does not "
            "auto-link trace .zip files into a unified HTML5 Zero-Trust report or evidence.json."
        ),
        # Part C: Historical Trends capability gap
        "historical_trends_native": False,
        "ci_flakiness_gates_native": False,
        "offline_svg_dashboard_native": False,
        "trends_gap_note": (
            "Raw Playwright has no built-in multi-run flakiness / LLM cost trends CLI "
            "or offline SVG dashboard."
        ),
    }
    _write_sidecar(metrics)
    print(f"S7_PW_METRICS={json.dumps(metrics)}")
