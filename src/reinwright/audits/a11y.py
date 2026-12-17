"""Deterministic WCAG 2.1 Level A/AA accessibility audits for Reinwright.

Evaluates real DOM state (including open Shadow DOM trees and accessible
same-origin ``<iframe>`` documents) via :data:`A11Y_AUDIT_JS`, supports
deterministic Python evaluation over collected DOM metadata snapshots via
:func:`evaluate_a11y_snapshot`, and filters findings deterministically by
:class:`reinwright.types.A11yImpact` threshold without using any LLM oracle.
"""

from __future__ import annotations

import contextlib
import logging
import math
import re
from collections.abc import Mapping, Sequence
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
    "document-title",
    "frame-title",
    "meta-viewport",
    "aria-hidden-focus",
    "aria-valid-attr-value",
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
    "document-title": "2.1-A",
    "frame-title": "2.1-A",
    "meta-viewport": "2.1-AA",
    "aria-hidden-focus": "2.1-A",
    "aria-valid-attr-value": "2.1-A",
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
    "document-title": "https://dequeuniversity.com/rules/axe/4.9/document-title",
    "frame-title": "https://dequeuniversity.com/rules/axe/4.9/frame-title",
    "meta-viewport": "https://dequeuniversity.com/rules/axe/4.9/meta-viewport",
    "aria-hidden-focus": "https://dequeuniversity.com/rules/axe/4.9/aria-hidden-focus",
    "aria-valid-attr-value": "https://dequeuniversity.com/rules/axe/4.9/aria-valid-attr-value",
}

_ARIA_ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "aria-hidden": frozenset({"true", "false"}),
    "aria-disabled": frozenset({"true", "false"}),
    "aria-expanded": frozenset({"true", "false"}),
    "aria-selected": frozenset({"true", "false"}),
    "aria-required": frozenset({"true", "false"}),
    "aria-readonly": frozenset({"true", "false"}),
    "aria-multiline": frozenset({"true", "false"}),
    "aria-multiselectable": frozenset({"true", "false"}),
    "aria-modal": frozenset({"true", "false"}),
    "aria-busy": frozenset({"true", "false"}),
    "aria-atomic": frozenset({"true", "false"}),
    "aria-checked": frozenset({"true", "false", "mixed"}),
    "aria-pressed": frozenset({"true", "false", "mixed"}),
    "aria-invalid": frozenset({"true", "false", "grammar", "spelling"}),
    "aria-live": frozenset({"off", "polite", "assertive"}),
    "aria-orientation": frozenset({"horizontal", "vertical"}),
    "aria-haspopup": frozenset({"true", "false", "menu", "listbox", "tree", "grid", "dialog"}),
    "aria-autocomplete": frozenset({"none", "inline", "list", "both"}),
    "aria-current": frozenset({"page", "step", "location", "date", "time", "true", "false"}),
    "aria-sort": frozenset({"none", "ascending", "descending", "other"}),
}

_ARIA_NUMERIC_ATTRS: frozenset[str] = frozenset(
    {
        "aria-valuenow",
        "aria-valuemin",
        "aria-valuemax",
        "aria-level",
        "aria-posinset",
        "aria-setsize",
    }
)

_REQUIRED_ARIA_ATTRS_BY_ROLE: dict[str, tuple[str, ...]] = {
    "checkbox": ("aria-checked",),
    "switch": ("aria-checked",),
    "radio": ("aria-checked",),
    "slider": ("aria-valuenow",),
    "progressbar": ("aria-valuenow",),
    "scrollbar": ("aria-valuenow",),
    "meter": ("aria-valuenow",),
    "combobox": ("aria-expanded",),
    "heading": ("aria-level",),
}

_SNAPSHOT_META_KEYS: frozenset[str] = frozenset(
    {"title", "document_title", "html_lang", "lang", "meta_viewports", "frames", "elements"}
)

_HEADING_TAG_RE = re.compile(r"^h([1-6])$")

A11Y_AUDIT_JS: str = """() => {
  const checkedRules = [
    'img-alt',
    'form-label',
    'button-name',
    'link-name',
    'html-has-lang',
    'duplicate-id',
    'heading-order',
    'color-contrast',
    'document-title',
    'frame-title',
    'meta-viewport',
    'aria-hidden-focus',
    'aria-valid-attr-value'
  ];
  const findings = [];

  const ariaAllowedValues = {
    'aria-hidden': new Set(['true', 'false']),
    'aria-disabled': new Set(['true', 'false']),
    'aria-expanded': new Set(['true', 'false']),
    'aria-selected': new Set(['true', 'false']),
    'aria-required': new Set(['true', 'false']),
    'aria-readonly': new Set(['true', 'false']),
    'aria-multiline': new Set(['true', 'false']),
    'aria-multiselectable': new Set(['true', 'false']),
    'aria-modal': new Set(['true', 'false']),
    'aria-busy': new Set(['true', 'false']),
    'aria-atomic': new Set(['true', 'false']),
    'aria-checked': new Set(['true', 'false', 'mixed']),
    'aria-pressed': new Set(['true', 'false', 'mixed']),
    'aria-invalid': new Set(['true', 'false', 'grammar', 'spelling']),
    'aria-live': new Set(['off', 'polite', 'assertive']),
    'aria-orientation': new Set(['horizontal', 'vertical']),
    'aria-haspopup': new Set(['true', 'false', 'menu', 'listbox', 'tree', 'grid', 'dialog']),
    'aria-autocomplete': new Set(['none', 'inline', 'list', 'both']),
    'aria-current': new Set(['page', 'step', 'location', 'date', 'time', 'true', 'false']),
    'aria-sort': new Set(['none', 'ascending', 'descending', 'other'])
  };

  const ariaNumericAttrs = new Set([
    'aria-valuenow',
    'aria-valuemin',
    'aria-valuemax',
    'aria-level',
    'aria-posinset',
    'aria-setsize'
  ]);

  const requiredAriaByRole = {
    checkbox: ['aria-checked'],
    switch: ['aria-checked'],
    radio: ['aria-checked'],
    slider: ['aria-valuenow'],
    progressbar: ['aria-valuenow'],
    scrollbar: ['aria-valuenow'],
    meter: ['aria-valuenow'],
    combobox: ['aria-expanded'],
    heading: ['aria-level']
  };

  const skipContrastTags = new Set([
    'script', 'style', 'noscript', 'svg', 'path', 'meta', 'link', 'head', 'title'
  ]);

  const escapeCss = (val) => {
    if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
      return CSS.escape(val);
    }
    return String(val).replace(/([^a-zA-Z0-9_-])/g, '\\\\$1');
  };

  const getLocalSelector = (el, rootNode) => {
    if (!el || !el.tagName) return '';
    if (el.id) {
      const sel = '#' + escapeCss(el.id);
      try {
        if (rootNode && rootNode.querySelectorAll && rootNode.querySelectorAll(sel).length === 1) {
          return sel;
        }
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
      if (cur.parentNode === rootNode) break;
      cur = cur.parentElement;
      depth += 1;
    }
    return parts.join(' > ');
  };

  const formatSelector = (el, rootNode, prefix) => {
    const local = getLocalSelector(el, rootNode);
    if (!prefix) return local;
    if (!local) return prefix;
    return `${prefix} > ${local}`;
  };

  const snippet = (el) => {
    if (!el) return '';
    try {
      return (el.outerHTML || '').slice(0, 200);
    } catch (e) {
      return '<' + (el.tagName ? el.tagName.toLowerCase() : 'node') + '>';
    }
  };

  const hasHiddenCss = (el, win) => {
    try {
      if (el.hasAttribute && el.hasAttribute('hidden')) return true;
      const style = (win || window).getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden') {
        return true;
      }
    } catch (e) {}
    return false;
  };

  const parseOpacity = (style) => {
    if (!style || style.opacity === undefined || style.opacity === '') return 1;
    const val = parseFloat(style.opacity);
    if (!Number.isFinite(val)) return 1;
    return Math.max(0, Math.min(1, val));
  };

  const isVisible = (el, win, ariaHidden) => {
    if (!el || el.nodeType !== 1) return false;
    if (ariaHidden) return false;
    try {
      if (el.hasAttribute && el.hasAttribute('hidden')) return false;
      const view = win || window;
      const style = view.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden' || parseOpacity(style) <= 0) {
        return false;
      }
      // Check ancestor opacity: 0 / display: none / hidden
      let anc = el.parentElement;
      while (anc && anc.nodeType === 1) {
        if (anc.hasAttribute && anc.hasAttribute('hidden')) return false;
        const ancStyle = view.getComputedStyle(anc);
        if (ancStyle.display === 'none' || parseOpacity(ancStyle) <= 0) {
          return false;
        }
        anc = anc.parentElement;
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

  const skipTextTags = new Set(['script', 'style', 'noscript', 'template']);
  const formControlTags = new Set(['select', 'option', 'optgroup', 'textarea', 'input']);

  const collectAccessibleText = (node, win, skipEl, skipFormControls) => {
    if (!node) return '';
    if (node.nodeType === 3) {
      return node.nodeValue || '';
    }
    if (node.nodeType !== 1) return '';
    if (skipEl && node === skipEl) return '';
    const tag = node.tagName ? node.tagName.toLowerCase() : '';
    if (skipTextTags.has(tag)) return '';
    if (skipFormControls && formControlTags.has(tag)) return '';
    if ((node.getAttribute && (node.getAttribute('aria-hidden') || '').trim().toLowerCase() === 'true')) {
      return '';
    }
    if (hasHiddenCss(node, win)) return '';
    if (tag === 'img') {
      const alt = (node.getAttribute('alt') || '').trim();
      return alt ? ' ' + alt + ' ' : '';
    }
    const parts = [];
    const childAriaLabel = node.getAttribute ? (node.getAttribute('aria-label') || '').trim() : '';
    if (childAriaLabel && node !== skipEl && !skipFormControls && node.childNodes && node.childNodes.length === 0) {
      return ' ' + childAriaLabel + ' ';
    }
    if (node.childNodes) {
      for (const child of node.childNodes) {
        const piece = collectAccessibleText(child, win, skipEl, skipFormControls);
        if (piece) parts.push(piece);
      }
    }
    const joined = parts.join('').replace(/\\s+/g, ' ').trim();
    if (joined) return ' ' + joined + ' ';
    if (childAriaLabel) return ' ' + childAriaLabel + ' ';
    return '';
  };

  const getAccessibleText = (el, win) => {
    if (!el) return '';
    const parts = [];
    if (el.childNodes) {
      for (const child of el.childNodes) {
        const piece = collectAccessibleText(child, win, null, false);
        if (piece) parts.push(piece);
      }
    }
    return parts.join('').replace(/\\s+/g, ' ').trim();
  };

  const getLabelOwnText = (labelEl, controlEl, win) => {
    if (!labelEl) return '';
    const parts = [];
    if (labelEl.childNodes) {
      for (const child of labelEl.childNodes) {
        const piece = collectAccessibleText(child, win, controlEl, true);
        if (piece) parts.push(piece);
      }
    }
    return parts.join('').replace(/\\s+/g, ' ').trim();
  };

  const resolveAriaLabelledBy = (el, rootNode, doc, win) => {
    const raw = el.getAttribute ? el.getAttribute('aria-labelledby') : '';
    if (!raw) return '';
    const texts = [];
    for (const id of raw.trim().split(/\\s+/)) {
      if (!id) continue;
      let ref = null;
      try {
        if (rootNode && typeof rootNode.getElementById === 'function') {
          ref = rootNode.getElementById(id);
        } else if (rootNode && typeof rootNode.querySelector === 'function') {
          ref = rootNode.querySelector('#' + escapeCss(id));
        }
      } catch (e) {}
      if (!ref && doc && typeof doc.getElementById === 'function') {
        try {
          ref = doc.getElementById(id);
        } catch (e) {}
      }
      if (ref) {
        const txt = getAccessibleText(ref, win) || (ref.textContent || '').trim();
        if (txt) texts.push(txt);
      }
    }
    return texts.join(' ').trim();
  };

  const getAccessibleName = (el, rootNode, doc, win) => {
    // W3C AccName precedence: aria-labelledby -> aria-label -> visible text/descendants -> title
    const labelledBy = resolveAriaLabelledBy(el, rootNode, doc, win);
    if (labelledBy) return labelledBy;
    const ariaLabel = (el.getAttribute('aria-label') || '').trim();
    if (ariaLabel) return ariaLabel;
    const text = getAccessibleText(el, win);
    if (text) return text;
    const title = (el.getAttribute('title') || '').trim();
    if (title) return title;
    return '';
  };

  const isFocusable = (el, win) => {
    if (!el || el.nodeType !== 1) return false;
    if (el.disabled || (el.hasAttribute && (el.hasAttribute('disabled') || el.hasAttribute('inert')))) {
      return false;
    }
    if (hasHiddenCss(el, win)) return false;
    const tag = el.tagName.toLowerCase();
    if (el.hasAttribute && el.hasAttribute('tabindex')) {
      const ti = parseInt((el.getAttribute('tabindex') || '').trim(), 10);
      if (!Number.isNaN(ti)) {
        return ti >= 0;
      }
    }
    if ((tag === 'a' || tag === 'area') && el.hasAttribute('href')) return true;
    if (tag === 'button' || tag === 'select' || tag === 'textarea' || tag === 'summary') return true;
    if (tag === 'input') {
      const inputType = (el.getAttribute('type') || 'text').toLowerCase();
      return inputType !== 'hidden';
    }
    if (el.hasAttribute && el.hasAttribute('contenteditable')) {
      const ce = (el.getAttribute('contenteditable') || '').trim().toLowerCase();
      return ce === '' || ce === 'true';
    }
    return false;
  };

  const checkMetaViewport = (content) => {
    if (!content) return null;
    const parts = content.split(/[,;]/);
    for (const rawPart of parts) {
      const piece = rawPart.trim();
      if (!piece) continue;
      const eqIdx = piece.indexOf('=');
      if (eqIdx === -1) continue;
      const key = piece.slice(0, eqIdx).trim().toLowerCase();
      const val = piece.slice(eqIdx + 1).trim().toLowerCase();
      if (key === 'user-scalable' && (val === 'no' || val === '0' || val === 'false')) {
        return `user-scalable=${val} disables zoom`;
      }
      if (key === 'maximum-scale') {
        const parsed = parseFloat(val);
        if (Number.isFinite(parsed) && parsed < 2) {
          return `maximum-scale=${val} restricts zoom below 2x`;
        }
      }
    }
    return null;
  };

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

  const over = (top, bottom) => {
    const a = top.a + bottom.a * (1 - top.a);
    if (a <= 0) return { r: 0, g: 0, b: 0, a: 0 };
    return {
      r: (top.r * top.a + bottom.r * bottom.a * (1 - top.a)) / a,
      g: (top.g * top.a + bottom.g * bottom.a * (1 - top.a)) / a,
      b: (top.b * top.a + bottom.b * bottom.a * (1 - top.a)) / a,
      a
    };
  };

  const hasNonSolidBackgroundImage = (style) => {
    if (!style) return false;
    const bgImg = String(style.backgroundImage || '').trim().toLowerCase();
    return Boolean(bgImg && bgImg !== 'none');
  };

  const resolveEffectiveColors = (el, rawFg, win) => {
    const view = win || window;
    const chain = [];
    let cur = el;
    while (cur && cur.nodeType === 1) {
      try {
        const st = view.getComputedStyle(cur);
        const op = parseOpacity(st);
        if (op <= 0) {
          return { skip: true };
        }
        if (hasNonSolidBackgroundImage(st)) {
          return { skip: true };
        }
        const bg = parseRgba(st.backgroundColor) || { r: 0, g: 0, b: 0, a: 0 };
        chain.push({ bg, opacity: op });
        if (bg.a >= 0.999 && op >= 0.999) {
          break;
        }
      } catch (e) {}
      if (cur.parentElement) {
        cur = cur.parentElement;
      } else {
        const rn = cur.getRootNode ? cur.getRootNode() : null;
        cur = rn && rn.host ? rn.host : null;
      }
    }

    let bgLayer = { r: 0, g: 0, b: 0, a: 0 };
    let fgLayer = { r: rawFg.r, g: rawFg.g, b: rawFg.b, a: rawFg.a };
    for (const layer of chain) {
      bgLayer = over(bgLayer, layer.bg);
      fgLayer = over(fgLayer, layer.bg);
      bgLayer = { r: bgLayer.r, g: bgLayer.g, b: bgLayer.b, a: bgLayer.a * layer.opacity };
      fgLayer = { r: fgLayer.r, g: fgLayer.g, b: fgLayer.b, a: fgLayer.a * layer.opacity };
    }

    const white = { r: 255, g: 255, b: 255, a: 1 };
    return {
      skip: false,
      fg: blend(fgLayer, white),
      bg: blend(bgLayer, white)
    };
  };

  const luminance = (c) => {
    const toLinear = (v) => {
      const srgb = v / 255;
      return srgb <= 0.03928 ? srgb / 12.92 : Math.pow((srgb + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * toLinear(c.r) + 0.7152 * toLinear(c.g) + 0.0722 * toLinear(c.b);
  };

  const pushFinding = (ruleId, wcag, impact, el, rootNode, prefix, message) => {
    findings.push({
      rule_id: ruleId,
      wcag,
      impact,
      selector: formatSelector(el, rootNode, prefix),
      html_snippet: snippet(el),
      message
    });
  };

  const visitedDocs = new Set();
  const isTopFrame = (() => {
    try {
      return window === window.top;
    } catch (e) {
      return false;
    }
  })();

  const auditDocument = (doc, framePrefix, isTopDoc) => {
    if (!doc || visitedDocs.has(doc)) return;
    visitedDocs.add(doc);
    const win = doc.defaultView || window;
    const htmlEl = doc.documentElement;

    // 1. html-has-lang (WCAG 3.1.1 / 2.1-A)
    if (isTopDoc) {
      if (!htmlEl || !(htmlEl.getAttribute('lang') || '').trim()) {
        pushFinding(
          'html-has-lang',
          '2.1-A',
          'serious',
          htmlEl,
          doc,
          framePrefix,
          '<html> element must have a non-empty lang attribute.'
        );
      }
    }

    // 2. document-title (WCAG 2.4.2 / 2.1-A)
    if (isTopDoc && isTopFrame) {
      const docTitle = (doc.title || '').trim();
      if (!docTitle) {
        const titleEl = doc.querySelector ? doc.querySelector('title') : null;
        pushFinding(
          'document-title',
          '2.1-A',
          'serious',
          titleEl || htmlEl,
          doc,
          framePrefix,
          'Document must have a non-empty <title> element (WCAG 2.4.2 A).'
        );
      }
    }

    let prevHeadingLevel = 0;

    const walkScope = (rootNode, prefix, inheritedAriaHidden) => {
      const seenIds = new Map();

      const visitElement = (el, ariaHiddenAncestor, inBody) => {
        if (!el || el.nodeType !== 1) return;
        const tag = el.tagName.toLowerCase();
        const selfAriaHidden = (el.getAttribute('aria-hidden') || '').trim().toLowerCase() === 'true';
        const effectiveAriaHidden = ariaHiddenAncestor || selfAriaHidden;
        const insideBody = inBody || tag === 'body';

        // meta-viewport (WCAG 1.4.4 / 2.1-AA)
        if (tag === 'meta' && (el.getAttribute('name') || '').trim().toLowerCase() === 'viewport') {
          const content = el.getAttribute('content') || '';
          const reason = checkMetaViewport(content);
          if (reason) {
            pushFinding(
              'meta-viewport',
              '2.1-AA',
              'critical',
              el,
              rootNode,
              prefix,
              `<meta name="viewport"> disables or restricts zoom (${reason}, WCAG 1.4.4 AA).`
            );
          }
        }

        // duplicate-id (WCAG 4.1.1 / 2.1-A, scoped per document / shadow root)
        if (el.hasAttribute('id')) {
          const idVal = el.getAttribute('id');
          if (idVal) {
            if (seenIds.has(idVal)) {
              pushFinding(
                'duplicate-id',
                '2.1-A',
                'moderate',
                el,
                rootNode,
                prefix,
                `Duplicate id attribute value "${idVal}" found in document.`
              );
            } else {
              seenIds.set(idVal, el);
            }
          }
        }

        // aria-hidden-focus (WCAG 4.1.2 / 2.1-A)
        if (effectiveAriaHidden && isFocusable(el, win)) {
          pushFinding(
            'aria-hidden-focus',
            '2.1-A',
            'serious',
            el,
            rootNode,
            prefix,
            'Focusable element must not be inside or marked with aria-hidden="true" (WCAG 4.1.2 A).'
          );
        }

        // aria-valid-attr-value & required ARIA attributes (WCAG 4.1.2 / 2.1-A)
        if (el.attributes) {
          for (const attr of el.attributes) {
            const attrName = (attr.name || '').toLowerCase();
            if (!attrName.startsWith('aria-')) continue;
            const rawVal = (attr.value || '').trim();
            const valLower = rawVal.toLowerCase();
            if (Object.prototype.hasOwnProperty.call(ariaAllowedValues, attrName)) {
              if (!ariaAllowedValues[attrName].has(valLower)) {
                pushFinding(
                  'aria-valid-attr-value',
                  '2.1-A',
                  'critical',
                  el,
                  rootNode,
                  prefix,
                  `Invalid value "${attr.value}" for ARIA attribute "${attrName}" (WCAG 4.1.2 A).`
                );
              }
            } else if (ariaNumericAttrs.has(attrName)) {
              if (!rawVal || !Number.isFinite(Number(rawVal))) {
                pushFinding(
                  'aria-valid-attr-value',
                  '2.1-A',
                  'critical',
                  el,
                  rootNode,
                  prefix,
                  `Invalid numeric value "${attr.value}" for ARIA attribute "${attrName}" (WCAG 4.1.2 A).`
                );
              }
            }
          }
        }

        const roleAttr = (el.getAttribute('role') || '').trim().toLowerCase();
        const primaryRole = roleAttr ? roleAttr.split(/\\s+/)[0] : '';
        if (
          primaryRole &&
          !effectiveAriaHidden &&
          !hasHiddenCss(el, win) &&
          Object.prototype.hasOwnProperty.call(requiredAriaByRole, primaryRole)
        ) {
          const inputType = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : '';
          const nativeSatisfied =
            ((primaryRole === 'checkbox' || primaryRole === 'switch') && tag === 'input' && inputType === 'checkbox') ||
            (primaryRole === 'radio' && tag === 'input' && inputType === 'radio') ||
            (primaryRole === 'slider' && tag === 'input' && inputType === 'range') ||
            (primaryRole === 'progressbar' && tag === 'progress') ||
            (primaryRole === 'meter' && tag === 'meter') ||
            (primaryRole === 'heading' && /^h[1-6]$/.test(tag));
          if (!nativeSatisfied) {
            for (const reqAttr of requiredAriaByRole[primaryRole]) {
              const reqVal = (el.getAttribute(reqAttr) || '').trim();
              if (!el.hasAttribute(reqAttr) || !reqVal) {
                pushFinding(
                  'aria-valid-attr-value',
                  '2.1-A',
                  'critical',
                  el,
                  rootNode,
                  prefix,
                  `Element with role="${primaryRole}" is missing required attribute "${reqAttr}" (WCAG 4.1.2 A).`
                );
              }
            }
          }
        }

        // frame-title (WCAG 4.1.2 / 2.1-A) + same-origin iframe traversal
        if (tag === 'iframe' || tag === 'frame') {
          const tabIdx = (el.getAttribute('tabindex') || '').trim();
          const decorative =
            effectiveAriaHidden ||
            tabIdx === '-1' ||
            primaryRole === 'presentation' ||
            primaryRole === 'none' ||
            hasHiddenCss(el, win);
          if (!decorative) {
            const frameTitle = (el.getAttribute('title') || '').trim();
            const frameAriaLabel = (el.getAttribute('aria-label') || '').trim();
            const frameLabelledBy = resolveAriaLabelledBy(el, rootNode, doc, win);
            if (!frameTitle && !frameAriaLabel && !frameLabelledBy) {
              pushFinding(
                'frame-title',
                '2.1-A',
                'serious',
                el,
                rootNode,
                prefix,
                `<${tag}> element must have a non-empty title, aria-label, or aria-labelledby attribute (WCAG 4.1.2 A).`
              );
            }
          }
          // Safely descend into same-origin iframe contentDocument; never throw on cross-origin
          let childDoc = null;
          try {
            childDoc = el.contentDocument || (el.contentWindow && el.contentWindow.document) || null;
          } catch (e) {
            childDoc = null;
          }
          if (childDoc && childDoc.documentElement && !visitedDocs.has(childDoc)) {
            const frameSel = formatSelector(el, rootNode, prefix);
            auditDocument(childDoc, `${frameSel} >>>`, false);
          }
        }

        const visible = isVisible(el, win, effectiveAriaHidden);

        // img-alt (WCAG 1.1.1 / 2.1-A) — only check visible images
        if (visible && tag === 'img' && !effectiveAriaHidden) {
          if (primaryRole !== 'presentation' && primaryRole !== 'none') {
            const hasAlt = el.hasAttribute('alt');
            const hasAria = Boolean(
              (el.getAttribute('aria-label') || '').trim() || resolveAriaLabelledBy(el, rootNode, doc, win)
            );
            if (!hasAlt && !hasAria) {
              pushFinding(
                'img-alt',
                '2.1-A',
                'critical',
                el,
                rootNode,
                prefix,
                '<img> element is missing an alt attribute.'
              );
            }
          }
        } else if (visible && tag === 'input' && (el.getAttribute('type') || '').toLowerCase() === 'image' && !effectiveAriaHidden) {
          const alt = (el.getAttribute('alt') || '').trim();
          const label = getAccessibleName(el, rootNode, doc, win);
          if (!alt && !label) {
            pushFinding(
              'img-alt',
              '2.1-A',
              'critical',
              el,
              rootNode,
              prefix,
              '<input type="image"> must have alt text or an accessible label.'
            );
          }
        }

        // form-label (WCAG 1.3.1 & 3.3.2 / 2.1-A)
        if (visible && (tag === 'select' || tag === 'textarea' || tag === 'input')) {
          const inputType = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : '';
          const nonLabeledTypes = new Set(['hidden', 'submit', 'button', 'reset', 'image']);
          if (tag !== 'input' || !nonLabeledTypes.has(inputType)) {
            const ariaLabel = (el.getAttribute('aria-label') || '').trim();
            const labelledBy = resolveAriaLabelledBy(el, rootNode, doc, win);
            const title = (el.getAttribute('title') || '').trim();
            let hasForLabel = false;
            if (el.id) {
              try {
                const selector = `label[for="${escapeCss(el.id)}"]`;
                const lbl =
                  (rootNode && rootNode.querySelector && rootNode.querySelector(selector)) ||
                  (doc && doc.querySelector && doc.querySelector(selector));
                if (lbl && getLabelOwnText(lbl, el, win)) {
                  hasForLabel = true;
                }
              } catch (e) {}
            }
            let hasParentLabel = false;
            const parentLabel = el.closest ? el.closest('label') : null;
            if (parentLabel && getLabelOwnText(parentLabel, el, win)) {
              hasParentLabel = true;
            }
            if (!ariaLabel && !labelledBy && !title && !hasForLabel && !hasParentLabel) {
              pushFinding(
                'form-label',
                '2.1-A',
                'critical',
                el,
                rootNode,
                prefix,
                'Form control is missing an associated <label>, aria-label, or aria-labelledby.'
              );
            }
          }
        }

        // button-name (WCAG 4.1.2 / 2.1-A)
        if (visible) {
          const inputType = tag === 'input' ? (el.getAttribute('type') || '').toLowerCase() : '';
          const isButton =
            tag === 'button' ||
            primaryRole === 'button' ||
            (tag === 'input' && (inputType === 'submit' || inputType === 'button' || inputType === 'reset'));
          if (isButton) {
            let name = '';
            if (tag === 'input') {
              if (el.hasAttribute('value')) {
                name = (el.getAttribute('value') || '').trim();
              } else if (inputType === 'submit' || inputType === 'reset') {
                name = inputType;
              }
              if (!name) {
                name = getAccessibleName(el, rootNode, doc, win);
              }
            } else {
              name = getAccessibleName(el, rootNode, doc, win);
            }
            if (!name) {
              pushFinding(
                'button-name',
                '2.1-A',
                'critical',
                el,
                rootNode,
                prefix,
                'Button element must have discernible text or an accessible label.'
              );
            }
          }
        }

        // link-name (WCAG 2.4.4 / 2.1-A)
        if (visible && ((tag === 'a' && el.hasAttribute('href')) || primaryRole === 'link')) {
          if (!getAccessibleName(el, rootNode, doc, win)) {
            pushFinding(
              'link-name',
              '2.1-A',
              'serious',
              el,
              rootNode,
              prefix,
              'Link element must have discernible text or an accessible label.'
            );
          }
        }

        // heading-order (WCAG 1.3.1 / 2.1-AA)
        if (visible) {
          let level = 0;
          if (/^h[1-6]$/.test(tag)) {
            level = parseInt(tag.slice(1), 10);
          } else if (primaryRole === 'heading' && el.hasAttribute('aria-level')) {
            const parsed = parseInt(el.getAttribute('aria-level') || '', 10);
            if (parsed >= 1 && parsed <= 6) level = parsed;
          }
          if (level > 0) {
            if (prevHeadingLevel > 0 && level > prevHeadingLevel + 1) {
              pushFinding(
                'heading-order',
                '2.1-AA',
                'moderate',
                el,
                rootNode,
                prefix,
                `Heading level skipped from h${prevHeadingLevel} to h${level}.`
              );
            }
            prevHeadingLevel = level;
          }
        }

        // color-contrast (WCAG 1.4.3 / 2.1-AA)
        if (visible && insideBody && tag !== 'body' && !skipContrastTags.has(tag)) {
          let hasDirectText = false;
          for (const node of el.childNodes) {
            if (node.nodeType === 3 && (node.nodeValue || '').trim().length > 0) {
              hasDirectText = true;
              break;
            }
          }
          if (hasDirectText) {
            try {
              const style = win.getComputedStyle(el);
              const rawFg = parseRgba(style.color);
              if (rawFg && rawFg.a > 0) {
                const resolved = resolveEffectiveColors(el, rawFg, win);
                if (!resolved.skip) {
                  const l1 = luminance(resolved.fg);
                  const l2 = luminance(resolved.bg);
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
                      rootNode,
                      prefix,
                      `Insufficient color contrast ${ratio.toFixed(2)}:1 (minimum ${threshold.toFixed(1)}:1 required).`
                    );
                  }
                }
              }
            } catch (e) {}
          }
        }

        // Traverse open Shadow DOM trees
        if (el.shadowRoot) {
          const shadowHostSel = formatSelector(el, rootNode, prefix);
          walkScope(el.shadowRoot, `${shadowHostSel} >> shadow-root`, effectiveAriaHidden);
        }

        // Recurse into light DOM children
        if (el.children) {
          for (const child of el.children) {
            visitElement(child, effectiveAriaHidden, insideBody);
          }
        }
      };

      if (rootNode && rootNode.children) {
        for (const child of rootNode.children) {
          visitElement(child, inheritedAriaHidden, rootNode !== doc);
        }
      }
    };

    if (htmlEl) {
      walkScope(doc, framePrefix, false);
    }
  };

  auditDocument(document, '', true);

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


def _check_meta_viewport_content(content: str) -> str | None:
    """Return a failure reason if a viewport meta content string disables/restricts zoom."""
    if not content:
        return None
    for raw_part in re.split(r"[,;]", content):
        piece = raw_part.strip()
        if not piece or "=" not in piece:
            continue
        key, val = piece.split("=", 1)
        key_norm = key.strip().lower()
        val_norm = val.strip().lower()
        if key_norm == "user-scalable" and val_norm in ("no", "0", "false"):
            return f"user-scalable={val_norm} disables zoom"
        if key_norm == "maximum-scale":
            try:
                parsed = float(val_norm)
            except ValueError:
                continue
            if math.isfinite(parsed) and parsed < 2.0:
                return f"maximum-scale={val_norm} restricts zoom below 2x"
    return None


def _is_snapshot_element_focusable(tag: str, attrs: Mapping[str, str], visible: bool) -> bool:
    if not visible:
        return False
    if "disabled" in attrs or "inert" in attrs or "hidden" in attrs:
        return False
    if "tabindex" in attrs:
        try:
            return int(attrs["tabindex"].strip()) >= 0
        except ValueError:
            pass
    if tag in ("a", "area") and "href" in attrs:
        return True
    if tag in ("button", "select", "textarea", "summary"):
        return True
    if tag == "input":
        return attrs.get("type", "text").strip().lower() != "hidden"
    if "contenteditable" in attrs:
        return attrs["contenteditable"].strip().lower() in ("", "true")
    return False


def _prefix_selector(prefix: str, selector: str) -> str:
    if not prefix:
        return selector
    if not selector:
        return prefix
    if selector.startswith(prefix):
        return selector
    sep = " " if prefix.endswith(">>>") else " > "
    return f"{prefix}{sep}{selector}"


def _evaluate_single_snapshot(
    snapshot: Mapping[str, Any],
    *,
    prefix: str = "",
    is_top_document: bool = True,
    out_findings: list[dict[str, Any]],
) -> None:
    """Deterministically evaluate WCAG 2.1 A/AA rules on a single DOM metadata snapshot."""
    frame_prefix = str(snapshot.get("frame_prefix") or prefix or "").strip()
    top_doc = bool(snapshot.get("is_top_document", is_top_document))

    def _emit(
        rule_id: str,
        impact: str,
        selector: str,
        message: str,
        html_snippet: str = "",
    ) -> None:
        out_findings.append(
            {
                "rule_id": rule_id,
                "wcag": _RULE_WCAG.get(rule_id, "2.1-A"),
                "impact": impact,
                "selector": _prefix_selector(frame_prefix, selector),
                "html_snippet": html_snippet,
                "message": message,
            }
        )

    # Carry forward any pre-collected JS findings present in the snapshot.
    raw_findings = snapshot.get("findings")
    if isinstance(raw_findings, Sequence) and not isinstance(raw_findings, (str, bytes)):
        for item in raw_findings:
            if isinstance(item, Mapping):
                copied = dict(item)
                if frame_prefix:
                    copied["selector"] = _prefix_selector(
                        frame_prefix, str(copied.get("selector") or "")
                    )
                out_findings.append(copied)

    # html-has-lang (only if explicitly provided in snapshot)
    if top_doc and ("html_lang" in snapshot or "lang" in snapshot):
        lang_val = snapshot.get("html_lang") if "html_lang" in snapshot else snapshot.get("lang")
        if not str(lang_val or "").strip():
            _emit(
                "html-has-lang",
                "serious",
                "html",
                "<html> element must have a non-empty lang attribute.",
                "<html>",
            )

    # document-title (WCAG 2.4.2 A, checked on top-level document when title metadata is present)
    if top_doc and ("title" in snapshot or "document_title" in snapshot):
        title_val = (
            snapshot.get("title") if "title" in snapshot else snapshot.get("document_title")
        )
        if not str(title_val or "").strip():
            _emit(
                "document-title",
                "serious",
                "head > title",
                "Document must have a non-empty <title> element (WCAG 2.4.2 A).",
                "<title></title>",
            )

    # meta-viewport (WCAG 1.4.4 AA)
    meta_viewports = snapshot.get("meta_viewports")
    if isinstance(meta_viewports, Sequence) and not isinstance(meta_viewports, (str, bytes)):
        for idx, entry in enumerate(meta_viewports):
            if isinstance(entry, str):
                content = entry
                sel = f'meta[name="viewport"]:nth-of-type({idx + 1})'
                snippet = f'<meta name="viewport" content="{content}">'
            elif isinstance(entry, Mapping):
                content = str(entry.get("content") or "")
                sel = str(entry.get("selector") or 'meta[name="viewport"]')
                snippet = str(
                    entry.get("html_snippet") or f'<meta name="viewport" content="{content}">'
                )
            else:
                continue
            reason = _check_meta_viewport_content(content)
            if reason is not None:
                _emit(
                    "meta-viewport",
                    "critical",
                    sel,
                    f'<meta name="viewport"> disables or restricts zoom ({reason}, WCAG 1.4.4 AA).',
                    snippet,
                )

    # frames / iframes metadata (frame-title + recursive same-origin evaluation)
    frames = snapshot.get("frames")
    if isinstance(frames, Sequence) and not isinstance(frames, (str, bytes)):
        for idx, frame in enumerate(frames):
            if not isinstance(frame, Mapping):
                continue
            f_tag = str(frame.get("tag") or "iframe").strip().lower()
            f_sel = str(frame.get("selector") or f"{f_tag}:nth-of-type({idx + 1})")
            f_snippet = str(frame.get("html_snippet") or f"<{f_tag}>")
            f_attrs_raw = frame.get("attrs") or {}
            f_attrs = {
                str(k).lower(): str(v) for k, v in f_attrs_raw.items() if v is not None
            } if isinstance(f_attrs_raw, Mapping) else {}

            aria_hidden = bool(frame.get("aria_hidden", False)) or (
                f_attrs.get("aria-hidden", "").strip().lower() == "true"
            )
            tabindex = frame.get("tabindex", f_attrs.get("tabindex"))
            role = str(frame.get("role") or f_attrs.get("role") or "").strip().lower()
            visible = bool(frame.get("visible", True))
            decorative = (
                aria_hidden
                or str(tabindex or "").strip() == "-1"
                or role in ("presentation", "none")
                or not visible
            )
            if not decorative:
                f_title = str(frame.get("title") or f_attrs.get("title") or "").strip()
                f_aria_label = str(
                    frame.get("aria_label") or f_attrs.get("aria-label") or ""
                ).strip()
                f_labelledby = str(frame.get("aria_labelledby_text") or "").strip()
                if not f_title and not f_aria_label and not f_labelledby:
                    _emit(
                        "frame-title",
                        "serious",
                        f_sel,
                        f"<{f_tag}> element must have a non-empty title, aria-label, "
                        "or aria-labelledby attribute (WCAG 4.1.2 A).",
                        f_snippet,
                    )

            child_doc = frame.get("document") or frame.get("snapshot")
            if isinstance(child_doc, Mapping):
                child_prefix = f"{_prefix_selector(frame_prefix, f_sel)} >>>"
                _evaluate_single_snapshot(
                    child_doc,
                    prefix=child_prefix,
                    is_top_document=False,
                    out_findings=out_findings,
                )

    # Elements evaluation (including Shadow DOM children)
    seen_ids: set[str] = set()
    prev_heading_level = 0
    elements = snapshot.get("elements")
    if isinstance(elements, Sequence) and not isinstance(elements, (str, bytes)):
        for idx, el in enumerate(elements):
            if not isinstance(el, Mapping):
                continue
            tag = str(el.get("tag") or "").strip().lower()
            raw_attrs = el.get("attrs") or {}
            attrs: dict[str, str] = (
                {str(k).lower(): str(v) for k, v in raw_attrs.items() if v is not None}
                if isinstance(raw_attrs, Mapping)
                else {}
            )
            sel = str(el.get("selector") or f"{tag or 'node'}:nth-of-type({idx + 1})")
            snippet = str(el.get("html_snippet") or (f"<{tag}>" if tag else ""))
            visible = bool(el.get("visible", True))
            self_aria_hidden = attrs.get("aria-hidden", "").strip().lower() == "true"
            aria_hidden_ancestor = bool(el.get("aria_hidden_ancestor", False))
            effective_aria_hidden = aria_hidden_ancestor or self_aria_hidden
            role_raw = attrs.get("role", "").strip().lower()
            primary_role = role_raw.split()[0] if role_raw else ""

            # meta-viewport in elements list
            if tag == "meta" and attrs.get("name", "").strip().lower() == "viewport":
                reason = _check_meta_viewport_content(attrs.get("content", ""))
                if reason is not None:
                    _emit(
                        "meta-viewport",
                        "critical",
                        sel,
                        f'<meta name="viewport"> disables or restricts zoom '
                        f"({reason}, WCAG 1.4.4 AA).",
                        snippet,
                    )

            # frame-title in elements list
            if tag in ("iframe", "frame"):
                decorative = (
                    effective_aria_hidden
                    or attrs.get("tabindex", "").strip() == "-1"
                    or primary_role in ("presentation", "none")
                    or not visible
                )
                if not decorative:
                    f_title = attrs.get("title", "").strip()
                    f_aria_label = attrs.get("aria-label", "").strip()
                    f_labelledby = str(el.get("aria_labelledby_text") or "").strip()
                    if not f_title and not f_aria_label and not f_labelledby:
                        _emit(
                            "frame-title",
                            "serious",
                            sel,
                            f"<{tag}> element must have a non-empty title, aria-label, "
                            "or aria-labelledby attribute (WCAG 4.1.2 A).",
                            snippet,
                        )

            # duplicate-id
            el_id = attrs.get("id", "").strip()
            if el_id:
                if el_id in seen_ids:
                    _emit(
                        "duplicate-id",
                        "moderate",
                        sel,
                        f'Duplicate id attribute value "{el_id}" found in document.',
                        snippet,
                    )
                else:
                    seen_ids.add(el_id)

            # aria-hidden-focus (WCAG 4.1.2 A)
            if effective_aria_hidden and _is_snapshot_element_focusable(tag, attrs, visible):
                _emit(
                    "aria-hidden-focus",
                    "serious",
                    sel,
                    'Focusable element must not be inside or marked with aria-hidden="true" '
                    "(WCAG 4.1.2 A).",
                    snippet,
                )

            # aria-valid-attr-value (invalid values)
            for attr_name, attr_val in attrs.items():
                if not attr_name.startswith("aria-"):
                    continue
                stripped = attr_val.strip()
                lowered = stripped.lower()
                if attr_name in _ARIA_ALLOWED_VALUES:
                    if lowered not in _ARIA_ALLOWED_VALUES[attr_name]:
                        _emit(
                            "aria-valid-attr-value",
                            "critical",
                            sel,
                            f'Invalid value "{attr_val}" for ARIA attribute "{attr_name}" '
                            "(WCAG 4.1.2 A).",
                            snippet,
                        )
                elif attr_name in _ARIA_NUMERIC_ATTRS:
                    try:
                        parsed_num = float(stripped)
                        valid_num = bool(stripped) and math.isfinite(parsed_num)
                    except ValueError:
                        valid_num = False
                    if not valid_num:
                        _emit(
                            "aria-valid-attr-value",
                            "critical",
                            sel,
                            f'Invalid numeric value "{attr_val}" for ARIA attribute '
                            f'"{attr_name}" (WCAG 4.1.2 A).',
                            snippet,
                        )

            # aria-valid-attr-value (missing required ARIA attributes for key roles)
            if (
                primary_role in _REQUIRED_ARIA_ATTRS_BY_ROLE
                and visible
                and not effective_aria_hidden
            ):
                input_type = attrs.get("type", "text").strip().lower() if tag == "input" else ""
                native_ok = (
                    (primary_role in ("checkbox", "switch") and tag == "input" and input_type == "checkbox")
                    or (primary_role == "radio" and tag == "input" and input_type == "radio")
                    or (primary_role == "slider" and tag == "input" and input_type == "range")
                    or (primary_role == "progressbar" and tag == "progress")
                    or (primary_role == "meter" and tag == "meter")
                    or (primary_role == "heading" and _HEADING_TAG_RE.match(tag) is not None)
                )
                if not native_ok:
                    for req_attr in _REQUIRED_ARIA_ATTRS_BY_ROLE[primary_role]:
                        if not attrs.get(req_attr, "").strip():
                            _emit(
                                "aria-valid-attr-value",
                                "critical",
                                sel,
                                f'Element with role="{primary_role}" is missing required '
                                f'attribute "{req_attr}" (WCAG 4.1.2 A).',
                                snippet,
                            )

            # img-alt (WCAG 1.1.1 A) — skip hidden images
            if (
                visible
                and tag == "img"
                and not effective_aria_hidden
                and primary_role
                not in (
                    "presentation",
                    "none",
                )
            ):
                has_alt = "alt" in attrs
                has_aria = bool(
                    attrs.get("aria-label", "").strip()
                    or str(el.get("aria_labelledby_text") or "").strip()
                )
                if not has_alt and not has_aria:
                    _emit(
                        "img-alt",
                        "critical",
                        sel,
                        "<img> element is missing an alt attribute.",
                        snippet,
                    )

            # button-name (WCAG 4.1.2 A) — text content takes precedence over title
            if visible and not effective_aria_hidden:
                input_type = attrs.get("type", "").strip().lower() if tag == "input" else ""
                is_button = (
                    tag == "button"
                    or primary_role == "button"
                    or (tag == "input" and input_type in ("submit", "button", "reset"))
                )
                if is_button:
                    acc_name = str(
                        el.get("accessible_name")
                        or el.get("aria_labelledby_text")
                        or attrs.get("aria-label")
                        or el.get("text")
                        or (attrs.get("value") if tag == "input" else "")
                        or attrs.get("title")
                        or ""
                    ).strip()
                    if not acc_name and tag == "input" and input_type in ("submit", "reset") and "value" not in attrs:
                        acc_name = input_type
                    if not acc_name:
                        _emit(
                            "button-name",
                            "critical",
                            sel,
                            "Button element must have discernible text or an accessible label.",
                            snippet,
                        )

            # link-name (WCAG 2.4.4 A) — text content takes precedence over title
            if (
                visible
                and not effective_aria_hidden
                and ((tag == "a" and "href" in attrs) or primary_role == "link")
            ):
                acc_name = str(
                    el.get("accessible_name")
                    or el.get("aria_labelledby_text")
                    or attrs.get("aria-label")
                    or el.get("text")
                    or attrs.get("title")
                    or ""
                ).strip()
                if not acc_name:
                    _emit(
                        "link-name",
                        "serious",
                        sel,
                        "Link element must have discernible text or an accessible label.",
                        snippet,
                    )

            # heading-order (WCAG 1.3.1 AA)
            if visible and not effective_aria_hidden:
                level = 0
                h_match = _HEADING_TAG_RE.match(tag)
                if h_match is not None:
                    level = int(h_match.group(1))
                elif primary_role == "heading" and "aria-level" in attrs:
                    try:
                        parsed_lvl = int(attrs["aria-level"].strip())
                        if 1 <= parsed_lvl <= 6:
                            level = parsed_lvl
                    except ValueError:
                        level = 0
                if level > 0:
                    if prev_heading_level > 0 and level > prev_heading_level + 1:
                        _emit(
                            "heading-order",
                            "moderate",
                            sel,
                            f"Heading level skipped from h{prev_heading_level} to h{level}.",
                            snippet,
                        )
                    prev_heading_level = level

            # Nested Shadow DOM snapshot on this host element
            shadow_root = el.get("shadow_root")
            if isinstance(shadow_root, Mapping):
                shadow_prefix = f"{_prefix_selector(frame_prefix, sel)} >> shadow-root"
                shadow_copy = dict(shadow_root)
                shadow_copy.setdefault("is_top_document", False)
                if effective_aria_hidden and isinstance(shadow_copy.get("elements"), Sequence):
                    propagated = []
                    for child in shadow_copy["elements"]:
                        if isinstance(child, Mapping):
                            c_copy = dict(child)
                            c_copy["aria_hidden_ancestor"] = True
                            propagated.append(c_copy)
                    shadow_copy["elements"] = propagated
                _evaluate_single_snapshot(
                    shadow_copy,
                    prefix=shadow_prefix,
                    is_top_document=False,
                    out_findings=out_findings,
                )


def _dedupe_raw_findings(raw_findings: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, str]] = set()
    deduped: list[dict[str, Any]] = []
    for item in raw_findings:
        if not isinstance(item, Mapping):
            continue
        key = (
            str(item.get("rule_id") or item.get("id") or "unknown"),
            str(item.get("selector") or ""),
            str(item.get("message") or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(dict(item))
    return deduped


def evaluate_a11y_snapshot(
    snapshot: Mapping[str, Any] | Sequence[Mapping[str, Any]],
    *,
    url: str = "",
    min_impact: A11yImpact = A11yImpact.SERIOUS,
) -> A11yReport:
    """Deterministically evaluate WCAG 2.1 A/AA rules on collected DOM metadata snapshot(s).

    Accepts either a single page snapshot mapping or a sequence of multi-frame
    snapshot mappings (e.g. collected across Playwright frames / shadow roots).
    """
    collected: list[dict[str, Any]] = []
    resolved_url = url

    if isinstance(snapshot, Mapping):
        if not resolved_url:
            resolved_url = str(snapshot.get("url") or "")
        _evaluate_single_snapshot(snapshot, is_top_document=True, out_findings=collected)
    elif isinstance(snapshot, Sequence) and not isinstance(snapshot, (str, bytes)):
        for idx, frame_snap in enumerate(snapshot):
            if not isinstance(frame_snap, Mapping):
                continue
            if not resolved_url and idx == 0:
                resolved_url = str(frame_snap.get("url") or "")
            _evaluate_single_snapshot(
                frame_snap,
                is_top_document=(idx == 0),
                out_findings=collected,
            )

    return evaluate_a11y_findings(
        _dedupe_raw_findings(collected),
        url=resolved_url,
        min_impact=min_impact,
    )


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


def _extract_findings_from_payload(
    raw_result: Any,
    *,
    frame_prefix: str = "",
    is_top_document: bool = True,
) -> tuple[str, list[dict[str, Any]]]:
    url = ""
    extracted: list[dict[str, Any]] = []

    if isinstance(raw_result, Mapping):
        url = str(raw_result.get("url") or "")
        has_snapshot_meta = any(k in raw_result for k in _SNAPSHOT_META_KEYS)
        if has_snapshot_meta:
            _evaluate_single_snapshot(
                raw_result,
                prefix=frame_prefix,
                is_top_document=is_top_document,
                out_findings=extracted,
            )
        else:
            candidate = raw_result.get("findings")
            if candidate is None:
                candidate = raw_result.get("violations", [])
            if isinstance(candidate, Sequence) and not isinstance(candidate, (str, bytes)):
                for item in candidate:
                    if isinstance(item, Mapping):
                        copied = dict(item)
                        if frame_prefix:
                            copied["selector"] = _prefix_selector(
                                frame_prefix, str(copied.get("selector") or "")
                            )
                        extracted.append(copied)
    elif isinstance(raw_result, Sequence) and not isinstance(raw_result, (str, bytes)):
        for item in raw_result:
            if isinstance(item, Mapping):
                copied = dict(item)
                if frame_prefix:
                    copied["selector"] = _prefix_selector(
                        frame_prefix, str(copied.get("selector") or "")
                    )
                extracted.append(copied)

    return url, extracted


def merge_frame_a11y_results(
    frame_results: Sequence[Mapping[str, Any] | Sequence[dict[str, Any]]],
    *,
    url: str = "",
    min_impact: A11yImpact = A11yImpact.SERIOUS,
) -> A11yReport:
    """Merge multi-frame Playwright a11y evaluation outputs or DOM snapshots into one report."""
    resolved_url = url
    combined: list[dict[str, Any]] = []

    for idx, frame_payload in enumerate(frame_results):
        frame_prefix = ""
        if isinstance(frame_payload, Mapping):
            explicit_prefix = str(frame_payload.get("frame_prefix") or "").strip()
            frame_name = str(frame_payload.get("frame_name") or "").strip()
            if explicit_prefix:
                frame_prefix = explicit_prefix
            elif idx > 0 and frame_name:
                frame_prefix = f"iframe[{frame_name}] >>>"
        payload_url, items = _extract_findings_from_payload(
            frame_payload,
            frame_prefix=frame_prefix,
            is_top_document=(idx == 0),
        )
        if not resolved_url and idx == 0 and payload_url:
            resolved_url = payload_url
        combined.extend(items)

    return evaluate_a11y_findings(
        _dedupe_raw_findings(combined),
        url=resolved_url,
        min_impact=min_impact,
    )


_LOGGER = logging.getLogger(__name__)


def _extract_url(page_or_driver: Any, target: Any) -> str:
    current_url = getattr(page_or_driver, "current_url", None)
    if callable(current_url):
        with contextlib.suppress(Exception):
            val = current_url()
            if isinstance(val, str):
                return val
    for obj in (target, page_or_driver):
        url_attr = getattr(obj, "url", None)
        if callable(url_attr):
            with contextlib.suppress(Exception):
                val = url_attr()
                if isinstance(val, str):
                    return val
        elif isinstance(url_attr, str):
            return url_attr
    return ""


def _collect_playwright_child_frames(target: Any) -> list[dict[str, Any]]:
    """Safely evaluate :data:`A11Y_AUDIT_JS` on detached/cross-origin Playwright child frames."""
    frames_attr = getattr(target, "frames", None)
    if not isinstance(frames_attr, Sequence) or isinstance(frames_attr, (str, bytes)):
        return []

    main_frame = getattr(target, "main_frame", None)
    child_findings: list[dict[str, Any]] = []

    for idx, frame in enumerate(frames_attr):
        if frame is None or frame is target or frame is main_frame:
            continue
        if not callable(getattr(frame, "evaluate", None)):
            continue
        try:
            raw_frame_result = frame.evaluate(A11Y_AUDIT_JS)
        except Exception as exc:
            _LOGGER.debug("Skipping child frame #%d during a11y audit: %s", idx, exc)
            continue

        frame_name = ""
        name_attr = getattr(frame, "name", None)
        if callable(name_attr):
            try:
                frame_name = str(name_attr() or "").strip()
            except Exception:
                frame_name = ""
        elif isinstance(name_attr, str):
            frame_name = name_attr.strip()

        frame_url = _extract_url(frame, frame)
        label = frame_name or frame_url or f"frame-{idx}"
        prefix = f"iframe[{label}] >>>"
        _, items = _extract_findings_from_payload(
            raw_frame_result,
            frame_prefix=prefix,
            is_top_document=False,
        )
        child_findings.extend(items)

    return child_findings


def run_a11y_audit(
    page_or_driver: Any = None,
    *,
    min_impact: A11yImpact = A11yImpact.SERIOUS,
    frame_results: Sequence[Mapping[str, Any] | Sequence[dict[str, Any]]] | None = None,
    include_frames: bool = True,
) -> A11yReport:
    """Execute :data:`A11Y_AUDIT_JS` on a Playwright Page, driver, or evaluator object.

    Optionally accepts pre-collected multi-frame results via ``frame_results``
    (or automatically evaluates child frames when a Playwright Page exposes
    ``.frames`` and ``include_frames=True``).
    """
    if page_or_driver is None and frame_results is not None:
        return merge_frame_a11y_results(frame_results, min_impact=min_impact)

    target: Any = None
    inner_page = getattr(page_or_driver, "page", None)
    if inner_page is not None and callable(getattr(inner_page, "evaluate", None)):
        target = inner_page
    elif callable(getattr(page_or_driver, "evaluate", None)):
        target = page_or_driver
    elif callable(getattr(page_or_driver, "current_url", None)):
        # Offline BrowserDriver without JS evaluation capability (e.g. FakeBrowserDriver).
        url = _extract_url(page_or_driver, None)
        if frame_results is not None:
            return merge_frame_a11y_results(frame_results, url=url, min_impact=min_impact)
        return evaluate_a11y_findings([], url=url, min_impact=min_impact)
    else:
        raise TypeError(
            "run_a11y_audit requires a Playwright Page, a driver with .page, "
            "or an object exposing .evaluate(js)."
        )

    raw_result = target.evaluate(A11Y_AUDIT_JS)
    url, combined_findings = _extract_findings_from_payload(raw_result, is_top_document=True)

    if include_frames:
        combined_findings.extend(_collect_playwright_child_frames(target))

    if frame_results is not None:
        for extra_payload in frame_results:
            extra_prefix = ""
            if isinstance(extra_payload, Mapping):
                extra_prefix = str(extra_payload.get("frame_prefix") or "").strip()
                if not extra_prefix and extra_payload.get("frame_name"):
                    extra_prefix = f"iframe[{extra_payload['frame_name']}] >>>"
            _, extra_items = _extract_findings_from_payload(
                extra_payload,
                frame_prefix=extra_prefix,
                is_top_document=False,
            )
            combined_findings.extend(extra_items)

    if not url:
        url = _extract_url(page_or_driver, target)

    return evaluate_a11y_findings(
        _dedupe_raw_findings(combined_findings),
        url=url,
        min_impact=min_impact,
    )


def audit_accessibility(
    page_or_driver: Any = None,
    *,
    min_impact: A11yImpact = A11yImpact.SERIOUS,
    frame_results: Sequence[Mapping[str, Any] | Sequence[dict[str, Any]]] | None = None,
    include_frames: bool = True,
) -> A11yReport:
    """Alias for :func:`run_a11y_audit` supporting single-page and multi-frame audits."""
    return run_a11y_audit(
        page_or_driver,
        min_impact=min_impact,
        frame_results=frame_results,
        include_frames=include_frames,
    )


__all__ = [
    "A11Y_AUDIT_JS",
    "CHECKED_A11Y_RULES",
    "audit_accessibility",
    "evaluate_a11y_findings",
    "evaluate_a11y_snapshot",
    "merge_frame_a11y_results",
    "run_a11y_audit",
]
