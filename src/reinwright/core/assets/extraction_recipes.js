(params) => {
  /* __DOM_HELPERS__ */
  const action = params && params.action;
  const pierceShadowDom = (params && 'pierceShadowDom' in params)
    ? Boolean(params.pierceShadowDom)
    : true;

  const SKIP = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'META', 'LINK']);

  const isVisible = (el) => {
    if (!el || el.nodeType !== 1) return false;
    if (el.hidden) return false;
    if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
      let cur = el;
      let guard = 0;
      while (cur && cur.nodeType === 1 && guard < 64) {
        if (cur.hidden) return false;
        const style = window.getComputedStyle(cur);
        if (
          !style ||
          style.display === 'none' ||
          style.visibility === 'hidden' ||
          style.visibility === 'collapse' ||
          parseFloat(style.opacity || '1') === 0
        ) {
          return false;
        }
        cur = getComposedParent(cur);
        guard += 1;
      }
    }
    return true;
  };

  const getVisibleText = (el) => {
    if (!isVisible(el)) return '';
    const tag = (el.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea') {
      const t = (el.getAttribute('type') || el.type || '').toLowerCase();
      if (t === 'password') return '';
      if (typeof el.value === 'string' && el.value.trim()) return el.value;
    } else if (tag === 'select') {
      const selOpt = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
      if (selOpt) return String(selOpt.text || selOpt.value || '');
    }
    if (typeof el.innerText === 'string') {
      return el.innerText;
    }
    return el.textContent || '';
  };

  const normText = (el) => getVisibleText(el).replace(/[ \t]+/g, ' ').trim();
  const normAnchorLabel = (s) => String(s || '').replace(/\s+/g, ' ').replace(/[:：]+$/, '').trim().toLowerCase();

  const resolveAriaLabelledBy = (el) => {
    const labelledBy = (el.getAttribute && el.getAttribute('aria-labelledby') || '').trim();
    if (!labelledBy) return '';
    const rootNode = queryRoot(el);
    const parts = [];
    for (const refId of labelledBy.split(/\s+/)) {
      if (!refId) continue;
      try {
        const refEl = (rootNode.querySelector && rootNode.querySelector(`#${escapeCss(refId)}`))
          || document.getElementById(refId);
        if (refEl) {
          const txt = normText(refEl);
          if (txt) parts.push(txt);
        }
      } catch (e) {}
    }
    return parts.join(' ').trim();
  };

  const findAssociatedFormLabel = (el) => {
    const rootNode = queryRoot(el);
    if (el.id) {
      try {
        const lbl = (rootNode.querySelector && rootNode.querySelector(`label[for="${escapeCss(el.id)}"]`))
          || document.querySelector(`label[for="${escapeCss(el.id)}"]`);
        if (lbl && isVisible(lbl)) {
          const txt = normText(lbl);
          if (txt) return { el: lbl, text: txt };
        }
      } catch (e) {}
    }
    const parentLabel = typeof el.closest === 'function' ? el.closest('label') : null;
    if (parentLabel && isVisible(parentLabel)) {
      const cloneTxt = normText(parentLabel);
      const ownTxt = normText(el);
      const stripped = (ownTxt && cloneTxt.includes(ownTxt))
        ? cloneTxt.replace(ownTxt, '').replace(/\s+/g, ' ').trim()
        : cloneTxt;
      if (stripped) return { el: parentLabel, text: stripped };
    }
    return null;
  };

  const findPrecedingDt = (el) => {
    const dd = (el.tagName === 'DD') ? el : (typeof el.closest === 'function' ? el.closest('dd') : null);
    if (!dd) return null;
    let sib = dd.previousElementSibling;
    while (sib) {
      if (sib.tagName === 'DT' && isVisible(sib)) {
        const txt = normText(sib);
        if (txt) return { el: sib, text: txt, container: dd.parentElement };
        break;
      }
      if (sib.tagName === 'DD') break;
      sib = sib.previousElementSibling;
    }
    return null;
  };

  const findTableThAnchor = (el) => {
    const td = (el.tagName === 'TD') ? el : (typeof el.closest === 'function' ? el.closest('td') : null);
    if (!td) return null;
    const tr = td.closest ? td.closest('tr') : null;
    if (!tr) return null;

    // 1. Row-level <th> in the same <tr> (key/value table row)
    const table = tr.closest ? tr.closest('table') : null;
    for (const cell of Array.from(tr.children)) {
      if (cell === td) continue;
      if (cell.tagName === 'TH' && isVisible(cell)) {
        const txt = normText(cell);
        if (txt) return { el: cell, text: txt, container: table || tr, row: tr, mode: 'row-th' };
      }
    }

    // 2. Column-level <th> in <thead> or first <tr> matching cellIndex
    const cells = Array.from(tr.children).filter((c) => c.tagName === 'TD' || c.tagName === 'TH');
    const colIdx = cells.indexOf(td);
    if (table && colIdx >= 0) {
      const headerRow = table.querySelector('thead tr') || table.querySelector('tr');
      if (headerRow && headerRow !== tr) {
        const hCells = Array.from(headerRow.children).filter((c) => c.tagName === 'TH' || c.tagName === 'TD');
        const hCell = hCells[colIdx];
        if (hCell && hCell.tagName === 'TH' && isVisible(hCell)) {
          const txt = normText(hCell);
          if (txt) return { el: hCell, text: txt, container: table, row: tr, mode: 'col-th' };
        }
      }
    }
    return null;
  };

  const isStableContainerSelector = (sel) => {
    if (!sel || typeof sel !== 'string') return false;
    return sel.includes('#') || sel.includes('[data-test') || sel.includes('[aria-');
  };

  const buildRelativeSelector = (el, container) => {
    if (!el || !container || el === container) return '';
    const testAttrs = ['data-testid', 'data-test-id', 'data-test'];
    for (const attr of testAttrs) {
      const v = el.getAttribute && el.getAttribute(attr);
      if (v) {
        const sel = `[${attr}="${escapeCss(v)}"]`;
        try {
          if (container.querySelectorAll(sel).length === 1) return sel;
        } catch (e) {}
      }
    }
    if (el.id && !isEphemeralId(el.id)) {
      const sel = '#' + escapeCss(el.id);
      try {
        if (container.querySelectorAll(sel).length === 1) return sel;
      } catch (e) {}
    }
    const parts = [];
    let cur = el;
    let depth = 0;
    while (cur && cur.nodeType === 1 && cur !== container && depth < 6) {
      const tag = cur.tagName.toLowerCase();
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
    if (cur !== container) return '';
    return parts.join(' > ');
  };

  const describeStructuralAnchor = (el, txt, needle) => {
    const testAttrs = ['data-testid', 'data-test-id', 'data-test'];
    for (const attr of testAttrs) {
      const v = (el.getAttribute(attr) || '').trim();
      if (v) {
        return {
          type: 'testid',
          text: v,
          container_selector: '',
          relative_selector: '',
          strength: 100,
        };
      }
    }

    // Semantic <dt>/<dd>
    const dtAnchor = findPrecedingDt(el);
    if (dtAnchor) {
      const cSel = dtAnchor.container
        ? (buildPiercingSelector(dtAnchor.container, { includeName: false, maxDepth: 5, stopAtBody: true, requireUnique: true }) || '')
        : '';
      return {
        type: 'dt',
        text: dtAnchor.text,
        container_selector: cSel,
        relative_selector: buildRelativeSelector(el, dtAnchor.container),
        strength: 96,
      };
    }

    // Semantic <th>/<td>
    const thAnchor = findTableThAnchor(el);
    if (thAnchor) {
      const cSel = thAnchor.container
        ? (buildPiercingSelector(thAnchor.container, { includeName: false, maxDepth: 5, stopAtBody: true, requireUnique: true }) || '')
        : '';
      return {
        type: 'th',
        text: thAnchor.text,
        container_selector: cSel,
        relative_selector: buildRelativeSelector(el, thAnchor.row || thAnchor.container),
        strength: 94,
      };
    }

    // Form <label>
    const formLabel = findAssociatedFormLabel(el);
    if (formLabel) {
      return {
        type: 'form-label',
        text: formLabel.text,
        container_selector: '',
        relative_selector: '',
        strength: 93,
      };
    }

    // aria-label / aria-labelledby
    const ariaLabel = (el.getAttribute('aria-label') || '').trim();
    if (ariaLabel) {
      return {
        type: 'aria-label',
        text: ariaLabel,
        container_selector: '',
        relative_selector: '',
        strength: 92,
      };
    }
    const ariaLabelledBy = resolveAriaLabelledBy(el);
    if (ariaLabelledBy) {
      return {
        type: 'aria-labelledby',
        text: ariaLabelledBy,
        container_selector: '',
        relative_selector: '',
        strength: 92,
      };
    }

    // Stable non-ephemeral id on the element itself
    if (el.id && !isEphemeralId(el.id)) {
      return {
        type: 'id',
        text: el.id,
        container_selector: '',
        relative_selector: '',
        strength: 91,
      };
    }

    // Form element name attribute
    const tag = (el.tagName || '').toLowerCase();
    const htmlName = (el.getAttribute('name') || '').trim();
    if (htmlName && (tag === 'input' || tag === 'select' || tag === 'textarea' || tag === 'output')) {
      return {
        type: 'form-name',
        text: htmlName,
        container_selector: '',
        relative_selector: '',
        strength: 88,
      };
    }

    // Preceding sibling label directly before el (works in both light DOM and direct ShadowRoot children)
    let directPrev = el.previousElementSibling;
    while (directPrev) {
      if (!SKIP.has(directPrev.tagName) && isVisible(directPrev)) {
        const pTxt = normText(directPrev);
        if (pTxt && pTxt.length <= 60 && /[a-zA-Z]/.test(pTxt) && pTxt !== txt) {
          const pTag = directPrev.tagName.toLowerCase();
          const aType = /^h[1-6]$/.test(pTag)
            ? 'heading'
            : (pTag === 'label' || pTag === 'dt' || pTag === 'th' || pTag === 'strong' || pTag === 'b'
              ? 'label'
              : 'sibling-label');
          const parentContainer = el.parentElement || (el.getRootNode && el.getRootNode().host) || null;
          const cSel = parentContainer && parentContainer !== document.body && parentContainer !== document.documentElement
            ? (buildPiercingSelector(parentContainer, { includeName: false, maxDepth: 5, stopAtBody: true, requireUnique: true }) || '')
            : '';
          const relSel = el.parentElement ? buildRelativeSelector(el, el.parentElement) : buildSelector(el, { includeName: false, maxDepth: 4, requireUnique: true }) || '';
          return {
            type: aType,
            text: pTxt,
            container_selector: cSel,
            relative_selector: relSel,
            strength: aType === 'heading' ? 86 : 82,
          };
        }
      }
      directPrev = directPrev.previousElementSibling;
    }

    // Walk up up to 4 container levels looking for heading / label + relative container
    const headingSel = 'h1, h2, h3, h4, h5, h6, [role="heading"], legend, caption';
    const labelSel = 'label, dt, th, [class*="label"], [class*="title"], [class*="key"], [data-testid*="label"], strong, b';
    let cur = el.parentElement;
    let depth = 0;
    while (cur && cur !== document.body && cur !== document.documentElement && depth < 4) {
      const containerSel = buildPiercingSelector(cur, {
        includeName: false,
        maxDepth: 5,
        stopAtBody: true,
        requireUnique: true,
      }) || '';
      const relSel = buildRelativeSelector(el, cur);

      // Heading inside relative container
      try {
        const headingEl = cur.querySelector(headingSel);
        if (headingEl && headingEl !== el && !el.contains(headingEl) && isVisible(headingEl)) {
          const hTxt = normText(headingEl);
          if (hTxt && hTxt.length <= 80 && /[a-zA-Z]/.test(hTxt) && hTxt !== txt) {
            return {
              type: 'heading',
              text: hTxt,
              container_selector: containerSel,
              relative_selector: relSel,
              strength: 85,
            };
          }
        }
      } catch (e) {}

      // Explicit label element inside relative container
      try {
        const lblEl = cur.querySelector(labelSel);
        if (lblEl && lblEl !== el && !el.contains(lblEl) && isVisible(lblEl)) {
          const lTxt = normText(lblEl);
          if (lTxt && lTxt.length <= 60 && /[a-zA-Z]/.test(lTxt) && lTxt !== txt) {
            return {
              type: 'label',
              text: lTxt,
              container_selector: containerSel,
              relative_selector: relSel,
              strength: 82,
            };
          }
        }
      } catch (e) {}

      // Stable container with testid/id
      if (isStableContainerSelector(containerSel)) {
        const stableAttr = (
          cur.getAttribute('data-testid') ||
          cur.getAttribute('data-test-id') ||
          cur.getAttribute('data-test') ||
          cur.id ||
          ''
        ).trim();
        if (stableAttr) {
          return {
            type: 'container',
            text: stableAttr,
            container_selector: containerSel,
            relative_selector: relSel,
            strength: 76,
          };
        }
      }

      cur = cur.parentElement;
      depth += 1;
    }

    // Inline alphabetic label prefix within el's own text (e.g. "Total: $49.99")
    if (needle && txt) {
      const idx = txt.indexOf(needle);
      if (idx > 0) {
        const prefix = txt.slice(0, idx).trim();
        if (prefix.length >= 2 && /[a-zA-Z]{2,}/.test(prefix)) {
          return {
            type: 'inline-label',
            text: prefix,
            container_selector: '',
            relative_selector: '',
            strength: 68,
          };
        }
      }
    }

    return null;
  };

  // Verify whether a queried element still matches its recorded structural anchor.
  const verifyElementAnchor = (el, anchor) => {
    if (!anchor || typeof anchor !== 'object') return true;
    const aType = String(anchor.type || '').trim();
    const expectedNorm = normAnchorLabel(anchor.text || '');
    if (!aType || !expectedNorm) return true;
    if (aType === 'testid' || aType === 'id' || aType === 'form-name' || aType === 'container' || aType === 'inline-label') {
      return true;
    }
    if (aType === 'dt') {
      const dt = findPrecedingDt(el);
      return Boolean(dt && normAnchorLabel(dt.text) === expectedNorm);
    }
    if (aType === 'th') {
      const th = findTableThAnchor(el);
      return Boolean(th && normAnchorLabel(th.text) === expectedNorm);
    }
    if (aType === 'form-label') {
      const fl = findAssociatedFormLabel(el);
      return Boolean(fl && normAnchorLabel(fl.text) === expectedNorm);
    }
    if (aType === 'aria-label') {
      return normAnchorLabel(el.getAttribute('aria-label') || '') === expectedNorm;
    }
    if (aType === 'aria-labelledby') {
      return normAnchorLabel(resolveAriaLabelledBy(el)) === expectedNorm;
    }
    if (aType === 'heading' || aType === 'label' || aType === 'sibling-label') {
      let prev = el.previousElementSibling;
      while (prev) {
        if (!SKIP.has(prev.tagName) && isVisible(prev) && normAnchorLabel(normText(prev)) === expectedNorm) {
          return true;
        }
        prev = prev.previousElementSibling;
      }
      const anchorQuery = aType === 'heading'
        ? 'h1, h2, h3, h4, h5, h6, [role="heading"], legend, caption'
        : 'label, dt, th, [class*="label"], [class*="title"], [class*="key"], [data-testid*="label"], strong, b, h1, h2, h3, h4, h5, h6, [role="heading"]';
      let cur = el.parentElement;
      let depth = 0;
      while (cur && cur !== document.body && cur !== document.documentElement && depth < 4) {
        try {
          for (const cand of cur.querySelectorAll(anchorQuery)) {
            if (cand === el || el.contains(cand)) continue;
            if (!isVisible(cand)) continue;
            if (normAnchorLabel(normText(cand)) === expectedNorm) {
              return true;
            }
          }
        } catch (e) {}
        cur = cur.parentElement;
        depth += 1;
      }
      return false;
    }
    return true;
  };

  // Resolve an element strictly via its structural anchor + container (piercing Shadow DOM).
  const resolveByStructuralAnchorInRoots = (anchor, searchRoots) => {
    const aType = String(anchor.type || '').trim();
    const expectedNorm = normAnchorLabel(anchor.text || '');
    if (!aType || !expectedNorm) return null;

    const nodes = [];
    for (const r of searchRoots) {
      if (r !== document && r.nodeType === 1) {
        nodes.push(r);
      }
      for (const item of collectElementsDeep(r, pierceShadowDom)) {
        nodes.push(item.el);
      }
    }

    const candidates = [];

    if (aType === 'dt') {
      for (const node of nodes) {
        if (node.tagName === 'DT' && isVisible(node) && normAnchorLabel(normText(node)) === expectedNorm) {
          let sib = node.nextElementSibling;
          while (sib) {
            if (sib.tagName === 'DD' && isVisible(sib)) {
              candidates.push(sib);
              break;
            }
            if (sib.tagName === 'DT') break;
            sib = sib.nextElementSibling;
          }
        }
      }
    } else if (aType === 'th') {
      for (const node of nodes) {
        if (node.tagName === 'TH' && isVisible(node) && normAnchorLabel(normText(node)) === expectedNorm) {
          const tr = node.closest ? node.closest('tr') : null;
          if (tr) {
            const tds = Array.from(tr.children).filter((c) => c.tagName === 'TD' && isVisible(c));
            if (tds.length === 1) {
              candidates.push(tds[0]);
              continue;
            }
            const relSel = String(anchor.relative_selector || '').trim();
            if (relSel) {
              try {
                const relMatches = Array.from(tr.querySelectorAll(relSel)).filter(isVisible);
                if (relMatches.length === 1) {
                  candidates.push(relMatches[0]);
                }
              } catch (e) {}
            }
          }
        }
      }
    } else if (aType === 'form-label') {
      for (const node of nodes) {
        if (node.tagName === 'LABEL' && isVisible(node)) {
          let target = node.control || null;
          if (!target) {
            const forId = (node.getAttribute('for') || '').trim();
            if (forId) {
              const r = queryRoot(node);
              try {
                target = (r.querySelector && r.querySelector(`#${escapeCss(forId)}`))
                  || document.getElementById(forId);
              } catch (e) {}
            }
          }
          if (!target || !isVisible(target)) continue;
          const rawLabel = normText(node);
          const targetTxt = normText(target);
          const strippedLabel = (targetTxt && node.contains(target) && rawLabel.includes(targetTxt))
            ? rawLabel.replace(targetTxt, '').replace(/\s+/g, ' ').trim()
            : rawLabel;
          if (normAnchorLabel(strippedLabel) === expectedNorm || normAnchorLabel(rawLabel) === expectedNorm) {
            candidates.push(target);
          }
        }
      }
    } else if (aType === 'aria-label') {
      for (const node of nodes) {
        if (isVisible(node) && normAnchorLabel(node.getAttribute('aria-label') || '') === expectedNorm) {
          candidates.push(node);
        }
      }
    } else if (aType === 'aria-labelledby') {
      for (const node of nodes) {
        if (isVisible(node) && normAnchorLabel(resolveAriaLabelledBy(node)) === expectedNorm) {
          candidates.push(node);
        }
      }
    } else if (aType === 'heading' || aType === 'label' || aType === 'sibling-label') {
      const relSel = String(anchor.relative_selector || '').trim();
      for (const node of nodes) {
        if (SKIP.has(node.tagName) || !isVisible(node)) continue;
        const txt = normText(node);
        if (!txt || txt.length > 80) continue;
        if (normAnchorLabel(txt) !== expectedNorm) continue;
        // Skip wrapper elements whose child already holds the exact anchor text
        let childHasExact = false;
        for (const ch of Array.from(node.children || [])) {
          if (isVisible(ch) && normAnchorLabel(normText(ch)) === expectedNorm) {
            childHasExact = true;
            break;
          }
        }
        if (childHasExact) continue;
        const parent = node.parentElement || node.parentNode;
        if (!parent || typeof parent.querySelectorAll !== 'function') continue;
        if (relSel) {
          try {
            const relMatched = Array.from(parent.querySelectorAll(relSel)).filter(isVisible);
            if (relMatched.length === 1 && relMatched[0] !== node) {
              candidates.push(relMatched[0]);
              continue;
            }
          } catch (e) {}
        }
        // Fallback: next visible sibling value element in same container
        const nextSib = node.nextElementSibling;
        if (nextSib && !SKIP.has(nextSib.tagName) && isVisible(nextSib)) {
          candidates.push(nextSib);
        }
      }
    }

    const unique = Array.from(new Set(candidates));
    return unique.length === 1 ? unique[0] : null;
  };

  const resolveByStructuralAnchor = (anchor) => {
    if (!anchor || typeof anchor !== 'object') return null;
    const containerSel = String(anchor.container_selector || '').trim();
    if (containerSel) {
      const containers = queryAllPiercing(containerSel, document).filter(isVisible);
      // Fail closed when a recorded container_selector is missing, ambiguous, or
      // no longer contains the anchored field — never fall back to document-wide search.
      if (containers.length !== 1) return null;
      return resolveByStructuralAnchorInRoots(anchor, [containers[0]]);
    }
    return resolveByStructuralAnchorInRoots(anchor, [document]);
  };

  if (action === 'query') {
    const sel = params.selector;
    const anchorSpec = (params && typeof params.anchor === 'object' && params.anchor !== null)
      ? params.anchor
      : null;

    if (!document || (typeof document.querySelector !== 'function' && typeof document.querySelectorAll !== 'function')) {
      return { found: false, text: '' };
    }

    if (sel && typeof sel === 'string') {
      const matched = queryAllPiercing(sel, document).filter(isVisible);
      if (matched.length === 1) {
        if (!anchorSpec || verifyElementAnchor(matched[0], anchorSpec)) {
          return { found: true, text: getVisibleText(matched[0]), resolvedBy: 'selector' };
        }
      }
    }

    if (anchorSpec) {
      const anchoredEl = resolveByStructuralAnchor(anchorSpec);
      if (anchoredEl) {
        return { found: true, text: getVisibleText(anchoredEl), resolvedBy: 'structural_anchor' };
      }
    }

    return { found: false, text: '' };
  }

  const needles = Array.isArray(params && params.needles) ? params.needles : [];
  if (!document || !document.body || needles.length === 0) return null;

  const kind = (params && typeof params.kind === 'string') ? params.kind : '';
  const anchor = (params && typeof params.anchor === 'string') ? params.anchor.trim().toLowerCase() : '';
  const fieldName = (params && typeof params.fieldName === 'string') ? params.fieldName.trim() : '';
  const containerSel = (params && typeof params.container === 'string') ? params.container.trim() : '';
  const requireStructuralAnchor = (params && 'requireStructuralAnchor' in params)
    ? Boolean(params.requireStructuralAnchor)
    : true;

  const isDigit = (ch) => ch >= '0' && ch <= '9';
  const isAlnum = (ch) => /[a-zA-Z0-9]/.test(ch);
  const isNumericNeedle = (n) => /^-?(?:\d{1,3}(?:[., \u00a0\u202f]\d{3})+|\d+)(?:[.,]\d+)?$/.test(n);

  const hasBoundedMatch = (txt, n) => {
    if (!n) return false;
    const checkNum = kind === 'int' || kind === 'float' || (!kind && isNumericNeedle(n));
    const checkBool = kind === 'bool';
    let start = 0;
    while (true) {
      const idx = txt.indexOf(n, start);
      if (idx < 0) return false;
      const end = idx + n.length;
      if (checkNum) {
        const prevDigit = idx > 0 && isDigit(txt[idx - 1]);
        const nextDigit = end < txt.length && isDigit(txt[end]);
        const prevSepDigit = idx >= 2 && (txt[idx - 1] === '.' || txt[idx - 1] === ',') && isDigit(txt[idx - 2]);
        const nextSepDigit = end + 1 < txt.length && (txt[end] === '.' || txt[end] === ',') && isDigit(txt[end + 1]);
        if (!prevDigit && !nextDigit && !prevSepDigit && !nextSepDigit) return true;
      } else if (checkBool) {
        const prevAlnum = idx > 0 && isAlnum(txt[idx - 1]);
        const nextAlnum = end < txt.length && isAlnum(txt[end]);
        if (!prevAlnum && !nextAlnum) return true;
      } else {
        return true;
      }
      start = idx + 1;
    }
  };

  let searchEntries = [];
  if (containerSel) {
    const containers = queryAllPiercing(containerSel, document).filter(isVisible);
    if (containers.length !== 1) return { rejectedReason: 'ambiguous_or_missing_container' };
    searchEntries = [
      { el: containers[0], inShadow: isInShadowDom(containers[0]) },
      ...collectElementsDeep(containers[0], pierceShadowDom),
    ];
  } else {
    searchEntries = collectElementsDeep(document.body, pierceShadowDom);
  }

  const matches = [];
  for (const entry of searchEntries) {
    const el = entry.el;
    if (SKIP.has(el.tagName)) continue;
    if (!isVisible(el)) continue;
    const txt = normText(el);
    if (!txt || txt.length > 500) continue;
    let matchedNeedle = null;
    for (const n of needles) {
      if (n && hasBoundedMatch(txt, n)) {
        matchedNeedle = n;
        break;
      }
    }
    if (!matchedNeedle) continue;

    // Prefer deepest element in light DOM or open shadow root containing the match.
    let childHas = false;
    const childPool = Array.from(el.children || []);
    if (pierceShadowDom && el.shadowRoot) {
      childPool.push(...Array.from(el.shadowRoot.children || []));
    }
    for (const child of childPool) {
      if (SKIP.has(child.tagName)) continue;
      if (!isVisible(child)) continue;
      if (hasBoundedMatch(normText(child), matchedNeedle)) {
        childHas = true;
        break;
      }
    }
    if (childHas) continue;

    const anchorInfo = describeStructuralAnchor(el, txt, matchedNeedle);
    matches.push({
      el,
      txt,
      needle: matchedNeedle,
      inShadow: entry.inShadow || isInShadowDom(el),
      anchorInfo,
    });
  }

  if (matches.length === 0) {
    return { rejectedReason: 'not_found' };
  }

  let resolved = matches;
  if (anchor) {
    const matchesExplicitAnchor = (entry) => {
      if (entry.anchorInfo && entry.anchorInfo.text.toLowerCase().includes(anchor)) return true;
      if (entry.txt.toLowerCase().includes(anchor)) return true;
      let cur = getComposedParent(entry.el);
      let depth = 0;
      while (cur && cur !== document.body && cur !== document.documentElement && depth < 4) {
        const ctxt = normText(cur).toLowerCase();
        if (ctxt.length <= 500 && ctxt.includes(anchor)) return true;
        cur = getComposedParent(cur);
        depth += 1;
      }
      return false;
    };
    resolved = resolved.filter(matchesExplicitAnchor);
    if (resolved.length !== 1) {
      return { rejectedReason: 'ambiguous_dom_matches', matchCount: resolved.length };
    }
  } else if (resolved.length > 1) {
    // Attempt deterministic structural disambiguation via fieldName tokens
    // against structural anchors (label/dt/th/heading/aria-label/id/testid).
    const fieldTokens = fieldName
      ? fieldName
        .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter((t) => t.length >= 2 && t !== 'value')
      : [];

    if (fieldTokens.length > 0) {
      const scored = resolved.map((entry) => {
        if (!entry.anchorInfo || !entry.anchorInfo.text) return { entry, score: 0 };
        const aNorm = entry.anchorInfo.text
          .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
          .toLowerCase();
        let hits = 0;
        for (const tok of fieldTokens) {
          if (aNorm.includes(tok)) hits += 1;
        }
        return { entry, score: hits > 0 ? hits * 100 + entry.anchorInfo.strength : 0 };
      });
      scored.sort((a, b) => b.score - a.score);
      if (scored[0].score > 0 && (scored.length === 1 || scored[0].score > scored[1].score)) {
        resolved = [scored[0].entry];
      } else {
        return { rejectedReason: 'ambiguous_dom_matches', matchCount: resolved.length };
      }
    } else {
      // Fail-closed: multiple visible DOM nodes match without an unambiguous anchor/container.
      return { rejectedReason: 'ambiguous_dom_matches', matchCount: resolved.length };
    }
  }

  const winner = resolved[0];
  if (requireStructuralAnchor && !anchor && !containerSel && !winner.anchorInfo) {
    return { rejectedReason: 'no_structural_anchor' };
  }

  const sel = buildPiercingSelector(winner.el, {
    includeName: false,
    maxDepth: 6,
    stopAtBody: true,
    requireUnique: true,
  });
  if (!sel) {
    return { rejectedReason: 'no_unique_selector' };
  }

  const result = {
    selector: sel,
    txt: winner.txt,
    needle: winner.needle,
    in_shadow_dom: Boolean(winner.inShadow),
  };
  if (winner.anchorInfo) {
    result.anchor = {
      type: winner.anchorInfo.type,
      text: winner.anchorInfo.text,
      container_selector: winner.anchorInfo.container_selector || '',
      relative_selector: winner.anchorInfo.relative_selector || '',
    };
  }
  return result;
}
