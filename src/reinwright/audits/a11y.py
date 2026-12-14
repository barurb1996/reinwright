"""Deterministic WCAG 2.1 Level A/AA accessibility audits for Reinwright.

Evaluates real DOM state via :data:`A11Y_AUDIT_JS` and filters findings
deterministically by :class:`reinwright.types.A11yImpact` threshold without
using any LLM oracle.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from reinwright.types import A11yImpact, A11yReport, A11yViolation

CHECKED_A11Y_RULES: tuple[str, ...] = (
    "img-alt",
    "form-label",
    "button-name",
    "link-name",
    "html-has-lang",
    "duplicate-id",
    "heading-order",
    "color-contrast",
)

_IMPACT_ORDER: dict[A11yImpact, int] = {
    A11yImpact.MINOR: 0,
    A11yImpact.MODERATE: 1,
    A11yImpact.SERIOUS: 2,
    A11yImpact.CRITICAL: 3,
}

_RULE_WCAG: dict[str, str] = {
    "img-alt": "2.1-A",
    "form-label": "2.1-A",
    "button-name": "2.1-A",
    "link-name": "2.1-A",
    "html-has-lang": "2.1-A",
    "duplicate-id": "2.1-A",
    "heading-order": "2.1-AA",
    "color-contrast": "2.1-AA",
}

_RULE_HELP_URLS: dict[str, str] = {
    "img-alt": "https://dequeuniversity.com/rules/axe/4.9/image-alt",
    "form-label": "https://dequeuniversity.com/rules/axe/4.9/label",
    "button-name": "https://dequeuniversity.com/rules/axe/4.9/button-name",
    "link-name": "https://dequeuniversity.com/rules/axe/4.9/link-name",
    "html-has-lang": "https://dequeuniversity.com/rules/axe/4.9/html-has-lang",
    "duplicate-id": "https://dequeuniversity.com/rules/axe/4.9/duplicate-id",
    "heading-order": "https://dequeuniversity.com/rules/axe/4.9/heading-order",
    "color-contrast": "https://dequeuniversity.com/rules/axe/4.9/color-contrast",
}

A11Y_AUDIT_JS: str = """() => {
  const checkedRules = [
    'img-alt',
    'form-label',
    'button-name',
    'link-name',
    'html-has-lang',
    'duplicate-id',
    'heading-order',
    'color-contrast'
  ];
  const findings = [];

  const escapeCss = (val) => {
    if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
      return CSS.escape(val);
    }
    return String(val).replace(/([^a-zA-Z0-9_-])/g, '\\\\$1');
  };

  const getSelector = (el) => {
    if (!el || !el.tagName) return '';
    if (el.id) {
      const sel = '#' + escapeCss(el.id);
      try {
        if (document.querySelectorAll(sel).length === 1) return sel;
      } catch (e) {}
    }
    const parts = [];
    let cur = el;
    let depth = 0;
    while (cur && cur.nodeType === 1 && depth < 4) {
      const tag = cur.tagName.toLowerCase();
      if (cur.id) {
        parts.unshift('#' + escapeCss(cur.id));
        break;
      }
      let idx = 1;
      let sib = cur.previousElementSibling;
      while (sib) {
        if (sib.tagName === cur.tagName) idx += 1;
        sib = sib.previousElementSibling;
      }
      parts.unshift(`${tag}:nth-of-type(${idx})`);
      cur = cur.parentElement;
      depth += 1;
    }
    return parts.join(' > ');
  };

  const snippet = (el) => {
    if (!el) return '';
    try {
      return (el.outerHTML || '').slice(0, 200);
    } catch (e) {
      return '<' + (el.tagName ? el.tagName.toLowerCase() : 'node') + '>';
    }
  };

  const isHiddenByAria = (el) => {
    return Boolean(el.closest && el.closest('[aria-hidden="true"]'));
  };

  const isVisible = (el) => {
    if (!el || el.nodeType !== 1) return false;
    if (isHiddenByAria(el)) return false;
    try {
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
        return false;
      }
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 && rect.height === 0 && el.tagName.toLowerCase() !== 'html') {
        return false;
      }
    } catch (e) {
      return true;
    }
    return true;
  };

  const resolveAriaLabelledBy = (el) => {
    const raw = el.getAttribute('aria-labelledby');
    if (!raw) return '';
    const texts = [];
    for (const id of raw.trim().split(/\\s+/)) {
      if (!id) continue;
      const ref = document.getElementById(id);
      if (ref) {
        const txt = (ref.innerText || ref.textContent || '').trim();
        if (txt) texts.push(txt);
      }
    }
    return texts.join(' ').trim();
  };

  const getAccessibleName = (el) => {
    const ariaLabel = (el.getAttribute('aria-label') || '').trim();
    if (ariaLabel) return ariaLabel;
    const labelledBy = resolveAriaLabelledBy(el);
    if (labelledBy) return labelledBy;
    const title = (el.getAttribute('title') || '').trim();
    if (title) return title;
    const text = (el.innerText || el.textContent || '').trim();
    if (text) return text;
    const imgs = el.querySelectorAll ? el.querySelectorAll('img[alt]') : [];
    for (const img of imgs) {
      const alt = (img.getAttribute('alt') || '').trim();
      if (alt) return alt;
    }
    const labelledChildren = el.querySelectorAll ? el.querySelectorAll('[aria-label]') : [];
    for (const child of labelledChildren) {
      const childLabel = (child.getAttribute('aria-label') || '').trim();
      if (childLabel) return childLabel;
    }
    return '';
  };

  const pushFinding = (ruleId, wcag, impact, el, message) => {
    findings.push({
      rule_id: ruleId,
      wcag,
      impact,
      selector: getSelector(el),
      html_snippet: snippet(el),
      message
    });
  };

  // 1. html-has-lang (WCAG 2.1-A)
  const htmlEl = document.documentElement;
  if (!htmlEl || !(htmlEl.getAttribute('lang') || '').trim()) {
    pushFinding(
      'html-has-lang',
      '2.1-A',
      'serious',
      htmlEl,
      '<html> element must have a non-empty lang attribute.'
    );
  }

  // 2. img-alt (WCAG 2.1-A)
  for (const img of document.querySelectorAll('img')) {
    if (isHiddenByAria(img)) continue;
    const role = (img.getAttribute('role') || '').toLowerCase();
    if (role === 'presentation' || role === 'none') continue;
    const hasAlt = img.hasAttribute('alt');
    const hasAria = Boolean(
      (img.getAttribute('aria-label') || '').trim() || resolveAriaLabelledBy(img)
    );
    if (!hasAlt && !hasAria) {
      pushFinding(
        'img-alt',
        '2.1-A',
        'critical',
        img,
        '<img> element is missing an alt attribute.'
      );
    }
  }
  for (const imgInput of document.querySelectorAll('input[type="image"]')) {
    if (isHiddenByAria(imgInput)) continue;
    const alt = (imgInput.getAttribute('alt') || '').trim();
    const label = getAccessibleName(imgInput);
    if (!alt && !label) {
      pushFinding(
        'img-alt',
        '2.1-A',
        'critical',
        imgInput,
        '<input type="image"> must have alt text or an accessible label.'
      );
    }
  }

  // 3. form-label (WCAG 2.1-A)
  const formControls = document.querySelectorAll(
    'input:not([type="hidden"]):not([type="submit"]):not([type="button"]):not([type="reset"]):not([type="image"]), select, textarea'
  );
  for (const ctrl of formControls) {
    if (!isVisible(ctrl)) continue;
    const ariaLabel = (ctrl.getAttribute('aria-label') || '').trim();
    const labelledBy = resolveAriaLabelledBy(ctrl);
    const title = (ctrl.getAttribute('title') || '').trim();
    let hasForLabel = false;
    if (ctrl.id) {
      try {
        const lbl = document.querySelector(`label[for="${escapeCss(ctrl.id)}"]`);
        if (lbl && (lbl.innerText || lbl.textContent || '').trim()) {
          hasForLabel = true;
        }
      } catch (e) {}
    }
    let hasParentLabel = false;
    const parentLabel = ctrl.closest ? ctrl.closest('label') : null;
    if (parentLabel && (parentLabel.innerText || parentLabel.textContent || '').trim()) {
      hasParentLabel = true;
    }
    if (!ariaLabel && !labelledBy && !title && !hasForLabel && !hasParentLabel) {
      pushFinding(
        'form-label',
        '2.1-A',
        'critical',
        ctrl,
        'Form control is missing an associated <label>, aria-label, or aria-labelledby.'
      );
    }
  }

  // 4. button-name (WCAG 2.1-A)
  for (const btn of document.querySelectorAll(
    'button, [role="button"], input[type="submit"], input[type="button"], input[type="reset"]'
  )) {
    if (!isVisible(btn)) continue;
    const tag = btn.tagName.toLowerCase();
    let name = '';
    if (tag === 'input') {
      const t = (btn.getAttribute('type') || '').toLowerCase();
      if (btn.hasAttribute('value')) {
        name = (btn.getAttribute('value') || '').trim();
      } else if (t === 'submit' || t === 'reset') {
        name = t;
      }
      if (!name) {
        name = getAccessibleName(btn);
      }
    } else {
      name = getAccessibleName(btn);
    }
    if (!name) {
      pushFinding(
        'button-name',
        '2.1-A',
        'critical',
        btn,
        'Button element must have discernible text or an accessible label.'
      );
    }
  }

  // 5. link-name (WCAG 2.1-A)
  for (const link of document.querySelectorAll('a[href], [role="link"]')) {
    if (!isVisible(link)) continue;
    if (!getAccessibleName(link)) {
      pushFinding(
        'link-name',
        '2.1-A',
        'serious',
        link,
        'Link element must have discernible text or an accessible label.'
      );
    }
  }

  // 6. duplicate-id (WCAG 2.1-A)
  const seenIds = new Map();
  for (const el of document.querySelectorAll('[id]')) {
    const idVal = el.getAttribute('id');
    if (!idVal) continue;
    if (seenIds.has(idVal)) {
      pushFinding(
        'duplicate-id',
        '2.1-A',
        'moderate',
        el,
        `Duplicate id attribute value "${idVal}" found in document.`
      );
    } else {
      seenIds.set(idVal, el);
    }
  }

  // 7. heading-order (WCAG 2.1-AA)
  let prevHeadingLevel = 0;
  for (const heading of document.querySelectorAll('h1, h2, h3, h4, h5, h6, [role="heading"][aria-level]')) {
    if (!isVisible(heading)) continue;
    let level = 0;
    const tag = heading.tagName.toLowerCase();
    if (/^h[1-6]$/.test(tag)) {
      level = parseInt(tag.slice(1), 10);
    } else {
      const parsed = parseInt(heading.getAttribute('aria-level') || '', 10);
      if (parsed >= 1 && parsed <= 6) level = parsed;
    }
    if (!level) continue;
    if (prevHeadingLevel > 0 && level > prevHeadingLevel + 1) {
      pushFinding(
        'heading-order',
        '2.1-AA',
        'moderate',
        heading,
        `Heading level skipped from h${prevHeadingLevel} to h${level}.`
      );
    }
    prevHeadingLevel = level;
  }

  // 8. color-contrast (WCAG 2.1-AA)
  const parseRgba = (raw) => {
    if (!raw || raw === 'transparent') return { r: 0, g: 0, b: 0, a: 0 };
    const m = raw.match(/rgba?\\(\\s*(\\d+(?:\\.\\d+)?)[,\\s]+(\\d+(?:\\.\\d+)?)[,\\s]+(\\d+(?:\\.\\d+)?)(?:[,/\\s]+(\\d+(?:\\.\\d+)?))?\\s*\\)/i);
    if (!m) return null;
    return {
      r: parseFloat(m[1]),
      g: parseFloat(m[2]),
      b: parseFloat(m[3]),
      a: m[4] !== undefined ? parseFloat(m[4]) : 1
    };
  };

  const blend = (fg, bg) => {
    const a = fg.a;
    return {
      r: fg.r * a + bg.r * (1 - a),
      g: fg.g * a + bg.g * (1 - a),
      b: fg.b * a + bg.b * (1 - a),
      a: 1
    };
  };

  const getEffectiveBg = (el) => {
    const layers = [];
    let cur = el;
    while (cur && cur.nodeType === 1) {
      try {
        const bg = parseRgba(window.getComputedStyle(cur).backgroundColor);
        if (bg && bg.a > 0) {
          layers.unshift(bg);
          if (bg.a >= 0.999) break;
        }
      } catch (e) {}
      cur = cur.parentElement;
    }
    let result = { r: 255, g: 255, b: 255, a: 1 };
    for (const layer of layers) {
      result = blend(layer, result);
    }
    return result;
  };

  const luminance = (c) => {
    const toLinear = (v) => {
      const srgb = v / 255;
      return srgb <= 0.03928 ? srgb / 12.92 : Math.pow((srgb + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * toLinear(c.r) + 0.7152 * toLinear(c.g) + 0.0722 * toLinear(c.b);
  };

  const skipTags = new Set(['script', 'style', 'noscript', 'svg', 'path', 'meta', 'link', 'head', 'title']);
  for (const el of document.querySelectorAll('body *')) {
    const tag = el.tagName.toLowerCase();
    if (skipTags.has(tag)) continue;
    if (!isVisible(el)) continue;
    let hasDirectText = false;
    for (const node of el.childNodes) {
      if (node.nodeType === 3 && (node.nodeValue || '').trim().length > 0) {
        hasDirectText = true;
        break;
      }
    }
    if (!hasDirectText) continue;
    try {
      const style = window.getComputedStyle(el);
      const rawFg = parseRgba(style.color);
      if (!rawFg || rawFg.a === 0) continue;
      const bg = getEffectiveBg(el);
      const fg = rawFg.a < 1 ? blend(rawFg, bg) : rawFg;
      const l1 = luminance(fg);
      const l2 = luminance(bg);
      const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      const fontSize = parseFloat(style.fontSize || '16') || 16;
      const fontWeightRaw = String(style.fontWeight || '400').toLowerCase();
      const fontWeight = fontWeightRaw === 'bold' ? 700 : (parseInt(fontWeightRaw, 10) || 400);
      const isLarge = fontSize >= 24 || (fontSize >= 18.66 && fontWeight >= 700);
      const threshold = isLarge ? 3.0 : 4.5;
      if (ratio < threshold) {
        pushFinding(
          'color-contrast',
          '2.1-AA',
          'serious',
          el,
          `Insufficient color contrast ${ratio.toFixed(2)}:1 (minimum ${threshold.toFixed(1)}:1 required).`
        );
      }
    } catch (e) {}
  }

  return {
    url: window.location ? (window.location.href || '') : '',
    findings,
    checkedRules
  };
}"""


def _normalize_impact(value: Any) -> A11yImpact:
    if isinstance(value, A11yImpact):
        return value
    raw = str(value or A11yImpact.SERIOUS).strip().lower()
    try:
        return A11yImpact(raw)
    except ValueError:
        return A11yImpact.SERIOUS


def evaluate_a11y_findings(
    raw_findings: Sequence[dict[str, Any]],
    *,
    url: str = "",
    min_impact: A11yImpact = A11yImpact.SERIOUS,
) -> A11yReport:
    """Filter raw accessibility findings deterministically by `min_impact` severity.

    Severity order: ``minor < moderate < serious < critical``.
    ``passed`` is ``True`` only when zero violations meet or exceed ``min_impact``.
    """
    resolved_min = _normalize_impact(min_impact)
    threshold_rank = _IMPACT_ORDER[resolved_min]

    violations: list[A11yViolation] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("rule_id") or item.get("id") or "unknown")
        impact = _normalize_impact(item.get("impact"))
        if _IMPACT_ORDER[impact] < threshold_rank:
            continue
        wcag = str(item.get("wcag") or _RULE_WCAG.get(rule_id, "2.1-A"))
        selector = str(item.get("selector") or "")
        html_snippet = str(item.get("html_snippet") or item.get("html") or "")[:250]
        message = str(item.get("message") or f"Accessibility rule {rule_id!r} violated.")
        help_url = str(item.get("help_url") or _RULE_HELP_URLS.get(rule_id, ""))
        violations.append(
            A11yViolation(
                rule_id=rule_id,
                wcag=wcag,
                impact=impact,
                selector=selector,
                html_snippet=html_snippet,
                message=message,
                help_url=help_url,
            )
        )

    return A11yReport(
        url=url,
        violations=violations,
        min_impact=resolved_min,
        passed=len(violations) == 0,
        checked_rules=list(CHECKED_A11Y_RULES),
    )


def _extract_url(page_or_driver: Any, target: Any) -> str:
    current_url = getattr(page_or_driver, "current_url", None)
    if callable(current_url):
        try:
            val = current_url()
            if isinstance(val, str):
                return val
        except Exception:
            pass
    for obj in (target, page_or_driver):
        url_attr = getattr(obj, "url", None)
        if callable(url_attr):
            try:
                val = url_attr()
                if isinstance(val, str):
                    return val
            except Exception:
                pass
        elif isinstance(url_attr, str):
            return url_attr
    return ""


def run_a11y_audit(
    page_or_driver: Any,
    *,
    min_impact: A11yImpact = A11yImpact.SERIOUS,
) -> A11yReport:
    """Execute :data:`A11Y_AUDIT_JS` on a Playwright Page, driver, or evaluator object."""
    target: Any = None
    inner_page = getattr(page_or_driver, "page", None)
    if inner_page is not None and callable(getattr(inner_page, "evaluate", None)):
        target = inner_page
    elif callable(getattr(page_or_driver, "evaluate", None)):
        target = page_or_driver
    elif callable(getattr(page_or_driver, "current_url", None)):
        # Offline BrowserDriver without JS evaluation capability (e.g. FakeBrowserDriver).
        return evaluate_a11y_findings(
            [],
            url=_extract_url(page_or_driver, None),
            min_impact=min_impact,
        )
    else:
        raise TypeError(
            "run_a11y_audit requires a Playwright Page, a driver with .page, "
            "or an object exposing .evaluate(js)."
        )

    raw_result = target.evaluate(A11Y_AUDIT_JS)
    url = ""
    raw_findings: Sequence[dict[str, Any]] = ()

    if isinstance(raw_result, dict):
        url = str(raw_result.get("url") or "")
        candidate = raw_result.get("findings")
        if candidate is None:
            candidate = raw_result.get("violations", [])
        if isinstance(candidate, Sequence) and not isinstance(candidate, (str, bytes)):
            raw_findings = candidate
    elif isinstance(raw_result, Sequence) and not isinstance(raw_result, (str, bytes)):
        raw_findings = raw_result

    if not url:
        url = _extract_url(page_or_driver, target)

    return evaluate_a11y_findings(raw_findings, url=url, min_impact=min_impact)


__all__ = [
    "A11Y_AUDIT_JS",
    "CHECKED_A11Y_RULES",
    "evaluate_a11y_findings",
    "run_a11y_audit",
]
