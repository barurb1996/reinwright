() => {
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
    return String(val).replace(/([^a-zA-Z0-9_-])/g, '\\$1');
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
    const joined = parts.join('').replace(/\s+/g, ' ').trim();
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
    return parts.join('').replace(/\s+/g, ' ').trim();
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
    return parts.join('').replace(/\s+/g, ' ').trim();
  };

  const resolveAriaLabelledBy = (el, rootNode, doc, win) => {
    const raw = el.getAttribute ? el.getAttribute('aria-labelledby') : '';
    if (!raw) return '';
    const texts = [];
    for (const id of raw.trim().split(/\s+/)) {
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
    const m = raw.match(/rgba?\(\s*(\d+(?:\.\d+)?)[,\s]+(\d+(?:\.\d+)?)[,\s]+(\d+(?:\.\d+)?)(?:[,/\s]+(\d+(?:\.\d+)?))?\s*\)/i);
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
        const primaryRole = roleAttr ? roleAttr.split(/\s+/)[0] : '';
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
}
