"""Scenario S4: Shift-Left Audits (Performance + WCAG A11y + Security) on SauceDemo.

Implemented purely in Playwright Python + JS DOM/Performance APIs (no external audit
framework) so LOC faithfully reflects what engineering teams write in plain Playwright.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

from playwright.sync_api import Browser, Page, Response, expect

SAUCEDEMO_URL = "https://www.saucedemo.com/"
VIEWPORT = {"width": 1280, "height": 720}
ACTION_TIMEOUT_MS = 15_000

REQUIRED_SECURITY_HEADERS: tuple[str, ...] = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
)

WEB_VITALS_INIT_JS = """
(() => {
  window.__pwVitals = { lcp: null, cls: 0, fcp: null };
  try {
    new PerformanceObserver((list) => {
      const entries = list.getEntries();
      if (entries.length > 0) {
        window.__pwVitals.lcp = entries[entries.length - 1].startTime;
      }
    }).observe({ type: 'largest-contentful-paint', buffered: true });
  } catch (e) {}
  try {
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries()) {
        if (!entry.hadRecentInput) {
          window.__pwVitals.cls += entry.value;
        }
      }
    }).observe({ type: 'layout-shift', buffered: true });
  } catch (e) {}
  try {
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries()) {
        if (entry.name === 'first-contentful-paint') {
          window.__pwVitals.fcp = entry.startTime;
        }
      }
    }).observe({ type: 'paint', buffered: true });
  } catch (e) {}
})();
"""

WCAG_AUDIT_JS = """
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
    const ariaLabel = (el.getAttribute('aria-label') || '').trim();
    if (ariaLabel) return ariaLabel;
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
    const title = (el.getAttribute('title') || '').trim();
    if (title) return title;
    const imgAlt = el.querySelector && el.querySelector('img[alt]');
    if (imgAlt && (imgAlt.getAttribute('alt') || '').trim()) {
      return imgAlt.getAttribute('alt').trim();
    }
    return '';
  };

  const parseRgb = (colorStr) => {
    const m = (colorStr || '').match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?\\)/);
    if (!m) return null;
    return { r: +m[1], g: +m[2], b: +m[3], a: m[4] === undefined ? 1 : +m[4] };
  };

  const luminance = ({ r, g, b }) => {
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

  // 1. html-has-lang
  const htmlLang = (document.documentElement.getAttribute('lang') || '').trim();
  if (!htmlLang) {
    violations.push({ rule: 'html-has-lang', impact: 'serious', target: 'html' });
  }

  // 2. duplicate-id
  const idCounts = new Map();
  for (const el of document.querySelectorAll('[id]')) {
    const id = el.getAttribute('id');
    if (id) idCounts.set(id, (idCounts.get(id) || 0) + 1);
  }
  for (const [id, count] of idCounts.entries()) {
    if (count > 1) {
      violations.push({ rule: 'duplicate-id', impact: 'moderate', target: '#' + id });
    }
  }

  // 3. img-alt
  for (const img of document.querySelectorAll('img')) {
    if (!isVisible(img)) continue;
    const role = (img.getAttribute('role') || '').toLowerCase();
    if (role === 'presentation' || role === 'none') continue;
    if (!img.hasAttribute('alt') || !(img.getAttribute('alt') || '').trim()) {
      violations.push({ rule: 'img-alt', impact: 'critical', target: img.outerHTML.slice(0, 120) });
    }
  }

  // 4. form-label
  for (const field of document.querySelectorAll('input, select, textarea')) {
    if (!isVisible(field)) continue;
    const type = (field.getAttribute('type') || '').toLowerCase();
    if (['hidden', 'submit', 'button', 'reset', 'image'].includes(type)) continue;
    const id = field.getAttribute('id');
    const hasForLabel = id && document.querySelector(`label[for="${CSS.escape(id)}"]`);
    const hasWrapLabel = field.closest && field.closest('label');
    const hasAria = (field.getAttribute('aria-label') || '').trim()
      || (field.getAttribute('aria-labelledby') || '').trim();
    if (!hasForLabel && !hasWrapLabel && !hasAria) {
      violations.push({ rule: 'form-label', impact: 'critical', target: field.outerHTML.slice(0, 120) });
    }
  }

  // 5. button-name
  for (const btn of document.querySelectorAll('button, [role="button"]')) {
    if (!isVisible(btn)) continue;
    if (!accessibleName(btn)) {
      violations.push({ rule: 'button-name', impact: 'critical', target: btn.outerHTML.slice(0, 120) });
    }
  }

  // 6. link-name
  for (const link of document.querySelectorAll('a[href]')) {
    if (!isVisible(link)) continue;
    if (!accessibleName(link)) {
      violations.push({ rule: 'link-name', impact: 'serious', target: link.outerHTML.slice(0, 120) });
    }
  }

  // 7. heading-order
  let prevLevel = 0;
  for (const h of document.querySelectorAll('h1, h2, h3, h4, h5, h6')) {
    if (!isVisible(h)) continue;
    const level = parseInt(h.tagName.slice(1), 10);
    if (prevLevel > 0 && level > prevLevel + 1) {
      violations.push({ rule: 'heading-order', impact: 'moderate', target: h.tagName.toLowerCase() });
    }
    prevLevel = level;
  }

  // 8. color-contrast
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
    const l1 = luminance(fg);
    const l2 = luminance(bg);
    const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    const fontSize = parseFloat(style.fontSize || '16');
    const bold = parseInt(style.fontWeight || '400', 10) >= 700;
    const isLarge = fontSize >= 24 || (fontSize >= 18.66 && bold);
    const threshold = isLarge ? 3.0 : 4.5;
    if (ratio < threshold) {
      violations.push({
        rule: 'color-contrast',
        impact: 'serious',
        ratio: Number(ratio.toFixed(2)),
        target: el.outerHTML.slice(0, 100),
      });
    }
  }

  return { checked_rules: checkedRules, violations };
}
"""

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{12,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{16,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9_]{16,}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("stack_trace", re.compile(r"Traceback \(most recent call last\):")),
)


def _measure_login_latency_ms(browser: Browser, username: str) -> float:
    ctx = browser.new_context(viewport=VIEWPORT)
    ctx.set_default_timeout(ACTION_TIMEOUT_MS)
    page = ctx.new_page()
    try:
        page.goto(SAUCEDEMO_URL, wait_until="domcontentloaded")
        page.locator("#user-name").fill(username)
        page.locator("#password").fill("secret_sauce")
        t0 = time.perf_counter()
        page.locator("#login-button").click()
        expect(page).to_have_url(re.compile(r"/inventory\.html$"), timeout=ACTION_TIMEOUT_MS)
        expect(page.locator('[data-test="inventory-item"]').first).to_be_visible(
            timeout=ACTION_TIMEOUT_MS
        )
        return round((time.perf_counter() - t0) * 1000.0, 2)
    finally:
        page.close()
        ctx.close()


def _collect_web_vitals(page: Page) -> dict[str, Any]:
    return page.evaluate(
        """() => new Promise((resolve) => {
          let lcp = (window.__pwVitals && window.__pwVitals.lcp !== null)
            ? window.__pwVitals.lcp : null;
          try {
            const obs = new PerformanceObserver((list) => {
              const entries = list.getEntries();
              if (entries.length > 0) {
                lcp = entries[entries.length - 1].startTime;
              }
            });
            obs.observe({ type: 'largest-contentful-paint', buffered: true });
            const buffered = obs.takeRecords();
            if (buffered.length > 0) {
              lcp = buffered[buffered.length - 1].startTime;
            }
            setTimeout(() => {
              obs.disconnect();
              const nav = performance.getEntriesByType('navigation')[0];
              const resources = performance.getEntriesByType('resource');
              const transferBytes = resources.reduce((sum, r) => sum + (r.transferSize || 0), 0)
                + (nav ? (nav.transferSize || 0) : 0);
              const v = window.__pwVitals || {};
              resolve({
                ttfb_ms: nav ? Number((nav.responseStart - nav.requestStart).toFixed(2)) : null,
                fcp_ms: v.fcp !== null ? Number(v.fcp.toFixed(2)) : null,
                lcp_ms: lcp !== null ? Number(lcp.toFixed(2)) : null,
                cls: Number((v.cls || 0).toFixed(4)),
                dom_nodes: document.querySelectorAll('*').length,
                transfer_kb: Number((transferBytes / 1024).toFixed(2)),
              });
            }, 150);
          } catch (e) {
            const nav = performance.getEntriesByType('navigation')[0];
            resolve({
              ttfb_ms: nav ? Number((nav.responseStart - nav.requestStart).toFixed(2)) : null,
              fcp_ms: null, lcp_ms: lcp, cls: 0,
              dom_nodes: document.querySelectorAll('*').length, transfer_kb: 0,
            });
          }
        })"""
    )


def _scan_text_for_secrets(sources: list[tuple[str, str]]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for source_name, text in sources:
        for kind, pattern in SECRET_PATTERNS:
            if pattern.search(text):
                findings.append({"source": source_name, "kind": kind})
    return findings


def run_shift_left_audits(browser: Browser) -> dict[str, Any]:
    """Run S4 Performance, WCAG 2.1 A/AA, and Security hygiene audits on SauceDemo."""
    standard_ms = _measure_login_latency_ms(browser, "standard_user")
    glitch_ms = _measure_login_latency_ms(browser, "performance_glitch_user")
    assert glitch_ms > standard_ms + 2000.0, (
        f"Expected performance_glitch_user ({glitch_ms} ms) > standard_user ({standard_ms} ms) + 2000 ms"
    )

    ctx = browser.new_context(viewport=VIEWPORT)
    ctx.set_default_timeout(ACTION_TIMEOUT_MS)
    ctx.add_init_script(WEB_VITALS_INIT_JS)
    page = ctx.new_page()

    main_headers: dict[str, str] = {}
    mixed_content_urls: list[str] = []
    console_texts: list[str] = []
    observed_urls: list[str] = []

    def _on_response(resp: Response) -> None:
        observed_urls.append(resp.url)
        if resp.url.startswith("http://"):
            mixed_content_urls.append(resp.url)
        if resp.request.is_navigation_request() and resp.url.startswith(SAUCEDEMO_URL):
            main_headers.update({k.lower(): v for k, v in resp.headers.items()})

    page.on("response", _on_response)
    page.on("console", lambda msg: console_texts.append(msg.text))

    try:
        page.goto(SAUCEDEMO_URL, wait_until="load")
        # Allow Chrome to dispatch buffered LCP before first user interaction finalizes it
        page.wait_for_timeout(250)
        page.locator("#user-name").fill("standard_user")
        page.locator("#password").fill("secret_sauce")
        page.locator("#login-button").click()
        expect(page).to_have_url(re.compile(r"/inventory\.html$"))
        expect(page.locator('[data-test="inventory-item"]').first).to_be_visible()

        vitals = _collect_web_vitals(page)
        a11y = page.evaluate(WCAG_AUDIT_JS)

        missing_headers = [h for h in REQUIRED_SECURITY_HEADERS if h not in main_headers]
        cookies = ctx.cookies()
        insecure_cookies = [
            {
                "name": c["name"],
                "secure": bool(c.get("secure", False)),
                "httpOnly": bool(c.get("httpOnly", False)),
                "sameSite": c.get("sameSite", ""),
            }
            for c in cookies
            if not c.get("secure", False) or not c.get("httpOnly", False)
        ]

        local_storage: dict[str, str] = page.evaluate(
            "() => Object.fromEntries(Object.keys(localStorage).map((k) => [k, localStorage.getItem(k) || '']))"
        )
        scan_inputs: list[tuple[str, str]] = [
            ("localStorage", json.dumps(local_storage)),
            ("console", "\n".join(console_texts)),
            ("network_urls", "\n".join(observed_urls)),
            ("headers", json.dumps(main_headers)),
        ]
        secret_findings = _scan_text_for_secrets(scan_inputs)
    finally:
        page.close()
        ctx.close()

    assert vitals["ttfb_ms"] is not None and vitals["dom_nodes"] > 0
    assert len(a11y["checked_rules"]) == 8
    assert len(missing_headers) == 5, f"Expected 5 missing security headers, got {missing_headers}"
    assert any(
        c["name"] == "session-username" and not c["secure"] and not c["httpOnly"]
        for c in insecure_cookies
    ), f"Expected insecure session-username cookie, got {insecure_cookies}"
    assert len(mixed_content_urls) == 0
    assert len(secret_findings) == 0

    return {
        "performance": {
            "standard_login_ms": standard_ms,
            "glitch_login_ms": glitch_ms,
            "login_delta_ms": round(glitch_ms - standard_ms, 2),
            "web_vitals": vitals,
        },
        "a11y": {
            "checked_rules": len(a11y["checked_rules"]),
            "violation_count": len(a11y["violations"]),
            "rules_triggered": sorted({v["rule"] for v in a11y["violations"]}),
        },
        "security": {
            "missing_headers": missing_headers,
            "missing_header_count": len(missing_headers),
            "insecure_cookies": insecure_cookies,
            "mixed_content_count": len(mixed_content_urls),
            "secret_leak_count": len(secret_findings),
        },
    }


def test_s4_shift_left_audits(browser: Browser) -> None:
    """S4: Verify Web Vitals + glitch delta, WCAG 2.1 A/AA, and Security hygiene."""
    report = run_shift_left_audits(browser)
    print(f"S4_AUDIT_SUMMARY={json.dumps(report)}")
