(arg) => {
  const maxElements = typeof arg === 'number'
    ? Math.max(0, arg)
    : ((arg && typeof arg === 'object' && 'maxElements' in arg && arg.maxElements !== null && arg.maxElements !== undefined)
      ? Math.max(0, Number(arg.maxElements))
      : 120);
  const pierceShadowDom = (arg && typeof arg === 'object' && 'pierceShadowDom' in arg)
    ? Boolean(arg.pierceShadowDom)
    : true;
  const includeIframeText = (arg && typeof arg === 'object' && 'includeIframeText' in arg)
    ? Boolean(arg.includeIframeText)
    : true;
  const containerHints = (arg && typeof arg === 'object' && Array.isArray(arg.containerHints))
    ? arg.containerHints
      .filter((h) => typeof h === 'string' && h.trim().length > 0)
      .map((h) => h.trim())
    : [];

  const INTERACTIVE_SELECTOR = [
    'a[href]',
    'button',
    'input:not([type="hidden"])',
    'textarea',
    'select',
    '[role="button"]',
    '[role="link"]',
    '[role="checkbox"]',
    '[role="radio"]',
    '[role="tab"]',
    '[role="menuitem"]',
    '[role="switch"]',
    '[role="combobox"]',
    '[role="textbox"]',
    '[role="option"]',
    '[onclick]',
    '[contenteditable="true"]',
    'summary'
  ].join(', ');

  const NON_CLICKABLE_TAGS = new Set([
    'HTML', 'BODY', 'HEAD', 'SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE',
    'META', 'LINK', 'BR', 'HR', 'SVG', 'PATH', 'G', 'CIRCLE', 'RECT',
    'LINE', 'POLYGON', 'POLYLINE', 'DEFS', 'USE', 'SYMBOL', 'CLIPPATH',
    'IFRAME', 'FRAME', 'FRAMESET', 'OPTION', 'OPTGROUP', 'FORM',
    'FIELDSET', 'TABLE', 'THEAD', 'TBODY', 'TFOOT', 'COLGROUP', 'COL',
    'UL', 'OL', 'DL', 'DIALOG'
  ]);

  const LANDMARK_TAGS = new Set(['MAIN', 'NAV', 'HEADER', 'FOOTER', 'ASIDE']);
  const LANDMARK_ROLES = new Set([
    'region', 'main', 'navigation', 'dialog', 'alertdialog', 'document',
    'application', 'tabpanel', 'tooltip', 'alert', 'status', 'banner',
    'contentinfo', 'complementary', 'form', 'search', 'list', 'grid', 'table'
  ]);
  const OVERFLOW_CLIP_VALUES = new Set(['hidden', 'clip', 'auto', 'scroll']);

  const vw = window.innerWidth || document.documentElement.clientWidth || 1280;
  const vh = window.innerHeight || document.documentElement.clientHeight || 720;

  /* __DOM_HELPERS__ */

  const getLabelText = (el) => {
    const rootNode = queryRoot(el);
    const labelledBy = (el.getAttribute('aria-labelledby') || '').trim();
    if (labelledBy) {
      const refTexts = [];
      for (const refId of labelledBy.split(/\s+/)) {
        if (!refId) continue;
        try {
          const refEl = (rootNode.querySelector && rootNode.querySelector(`#${escapeCss(refId)}`))
            || document.getElementById(refId);
          if (refEl) {
            const refTxt = (refEl.innerText || refEl.textContent || '').replace(/\s+/g, ' ').trim();
            if (refTxt) refTexts.push(refTxt);
          }
        } catch (e) {}
      }
      if (refTexts.length > 0) return refTexts.join(' ');
    }
    if (el.id) {
      try {
        const lbl = (rootNode.querySelector && rootNode.querySelector(`label[for="${escapeCss(el.id)}"]`))
          || document.querySelector(`label[for="${escapeCss(el.id)}"]`);
        if (lbl && lbl.innerText) return lbl.innerText.trim();
      } catch (e) {}
    }
    const parentLabel = el.closest('label');
    if (parentLabel && parentLabel.innerText) {
      return parentLabel.innerText.trim();
    }
    return '';
  };

  const getContainerContext = (el, ownText) => {
    const ownNorm = (ownText || '').replace(/\s+/g, ' ').trim();
    const titleSelectors = [
      'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
      '[class*="title"]', '[class*="name"]', '[class*="heading"]',
      '[data-testid*="title"]', '[data-testid*="name"]',
      '[data-test-id*="title"]', '[data-test-id*="name"]',
      '[data-test*="name"]'
    ].join(', ');
    const priceSelectors = [
      '[class*="price"]',
      '[data-testid*="price"]',
      '[data-test-id*="price"]',
      '[data-test*="price"]'
    ].join(', ');

    const extractPrice = (container) => {
      const candidates = container.querySelectorAll(priceSelectors);
      let best = '';
      for (const priceEl of candidates) {
        if (!priceEl || priceEl === el || el.contains(priceEl)) continue;
        // Skip wrapper containers that enclose interactive CTAs/links.
        if (priceEl.querySelector('button, a, input, select')) continue;
        const priceText = (priceEl.innerText || priceEl.textContent || '').replace(/\s+/g, ' ').trim();
        if (priceText && priceText.length <= 24 && priceText !== ownNorm) {
          if (!best || priceText.length < best.length) {
            best = priceText;
          }
        }
      }
      return best;
    };

    const formatWithPrice = (titleText, container) => {
      const priceText = extractPrice(container);
      if (priceText && !titleText.includes(priceText)) {
        return `${titleText} - ${priceText}`.slice(0, 80);
      }
      return titleText.slice(0, 80);
    };

    let cur = getComposedParent(el);
    let depth = 0;
    while (cur && cur !== document.body && cur !== document.documentElement && depth < 8) {
      let matchesHint = false;
      if (containerHints.length > 0 && typeof cur.matches === 'function') {
        for (const hint of containerHints) {
          try {
            if (cur.matches(hint)) {
              matchesHint = true;
              break;
            }
          } catch (e) {}
        }
      }
      const ctag = cur.tagName.toLowerCase();
      const role = (cur.getAttribute('role') || '').toLowerCase();
      const cls = typeof cur.className === 'string' ? cur.className.toLowerCase() : '';
      const dt = (
        cur.getAttribute('data-testid') ||
        cur.getAttribute('data-test-id') ||
        cur.getAttribute('data-test') ||
        ''
      ).toLowerCase();
      const isListWrapper = (
        (/(?:^|[-_\s])(lists?|grids?|items|cards|rows|tiles)$/.test(cls) &&
          !/(?:^|[-_\s])(card|item|row|tile|entry)(?:$|[-_\s])/.test(cls)) ||
        (/(?:^|[-_\s])(lists?|grids?|items|cards|rows|tiles)$/.test(dt) &&
          !/(?:^|[-_\s])(card|item|row|tile|entry)(?:$|[-_\s])/.test(dt))
      );
      const isContainer = matchesHint || (!isListWrapper && (
        ctag === 'article' ||
        ctag === 'li' ||
        ctag === 'tr' ||
        role === 'listitem' ||
        role === 'row' ||
        role === 'article' ||
        /card|item|row|tile|entry/.test(cls) ||
        /card|item|row|tile|entry/.test(dt)
      ));
      if (isContainer) {
        const titleEl = cur.querySelector(titleSelectors);
        if (titleEl && titleEl !== el && !el.contains(titleEl)) {
          const ctx = (titleEl.innerText || titleEl.textContent || '').replace(/\s+/g, ' ').trim();
          if (ctx && ctx !== ownNorm) {
            return formatWithPrice(ctx, cur);
          }
        }
        const fallbackEl = cur.querySelector('a[href], strong, b, td:first-child, th');
        if (fallbackEl && fallbackEl !== el && !el.contains(fallbackEl)) {
          const ctx = (fallbackEl.innerText || fallbackEl.textContent || '').replace(/\s+/g, ' ').trim();
          if (ctx && ctx !== ownNorm) {
            return formatWithPrice(ctx, cur);
          }
        }
        const imgEl = cur.querySelector('img[alt]');
        if (imgEl && imgEl !== el && !el.contains(imgEl)) {
          const altCtx = (imgEl.getAttribute('alt') || '').replace(/\s+/g, ' ').trim();
          if (altCtx && altCtx !== ownNorm) {
            return formatWithPrice(altCtx, cur);
          }
        }
      }
      cur = getComposedParent(cur);
      depth += 1;
    }
    return '';
  };

  const DIALOG_SELECTOR = 'dialog[open], [role="dialog"], [role="alertdialog"], [aria-modal="true"]';
  const PORTAL_ATTR_SELECTOR = '[data-portal], [data-radix-portal], [data-modal], [data-overlay]';
  const PORTAL_CLASS_RE = /(?:^|[-_\s])(modal|dialog|portal|drawer|sheet|popover|lightbox)(?:$|[-_\s])/i;

  const isVisibleDialog = (dlg) => {
    if (!dlg || dlg.nodeType !== 1) return false;
    if (dlg.hidden || dlg.getAttribute('aria-hidden') === 'true') return false;
    const st = window.getComputedStyle(dlg);
    if (
      !st ||
      st.display === 'none' ||
      st.visibility === 'hidden' ||
      parseFloat(st.opacity || '1') === 0
    ) {
      return false;
    }
    const r = dlg.getBoundingClientRect();
    return r.width >= 2 && r.height >= 2 && r.right > 0 && r.left < vw && r.bottom > 0 && r.top < vh;
  };

  const isSameOrDescendant = (ancestor, node) => {
    if (!ancestor || !node) return false;
    if (ancestor === node) return true;
    if (typeof ancestor.contains === 'function' && ancestor.contains(node)) return true;
    let cur = node;
    let guard = 0;
    while (cur && guard < 48) {
      if (cur === ancestor) return true;
      cur = getComposedParent(cur);
      guard += 1;
    }
    return false;
  };

  const isLabelForControl = (candidate, control) => {
    if (!candidate || candidate.nodeType !== 1) return false;
    const lbl = candidate.tagName === 'LABEL'
      ? candidate
      : (typeof candidate.closest === 'function' ? candidate.closest('label') : null);
    if (!lbl) return false;
    if (lbl.control === control) return true;
    if (control.id && lbl.getAttribute('for') === control.id) return true;
    return typeof lbl.contains === 'function' && lbl.contains(control);
  };

  const getOverlayPriorityTier = (el) => {
    let cur = el;
    let guard = 0;
    let foundPortal = false;
    while (cur && cur !== document.body && cur !== document.documentElement && guard < 40) {
      if (cur.nodeType === 1) {
        if (typeof cur.matches === 'function' && cur.matches(DIALOG_SELECTOR)) {
          if (isVisibleDialog(cur)) return 0;
        }
        if (!foundPortal && !LANDMARK_TAGS.has(cur.tagName)) {
          const st = window.getComputedStyle(cur);
          if (st && st.position === 'fixed') {
            const zIdx = parseInt(st.zIndex || '0', 10);
            const cls = typeof cur.className === 'string' ? cur.className : '';
            const idStr = typeof cur.id === 'string' ? cur.id : '';
            const isPortalHint = (
              (typeof cur.matches === 'function' && cur.matches(PORTAL_ATTR_SELECTOR)) ||
              PORTAL_CLASS_RE.test(cls) ||
              PORTAL_CLASS_RE.test(idStr)
            );
            if ((isPortalHint || (!Number.isNaN(zIdx) && zIdx >= 50)) && isVisibleDialog(cur)) {
              foundPortal = true;
            }
          }
        }
      }
      cur = getComposedParent(cur);
      guard += 1;
    }
    return foundPortal ? 1 : 2;
  };

  let activeTopLayerModal = null;
  try {
    const openDialogs = document.querySelectorAll('dialog[open]');
    for (const dlg of openDialogs) {
      if (typeof dlg.matches === 'function' && dlg.matches(':modal') && isVisibleDialog(dlg)) {
        activeTopLayerModal = dlg;
      }
    }
  } catch (e) {}

  // Compute the visible rect after clipping against the viewport AND all composed
  // ancestor overflow containers (overflow: hidden / clip / auto / scroll), crossing
  // Shadow DOM slots and shadow hosts via getComposedParent.
  const computeClippedVisibleRect = (el, elStyle, rect) => {
    let visLeft = Math.max(0, rect.left);
    let visTop = Math.max(0, rect.top);
    let visRight = Math.min(vw, rect.right);
    let visBottom = Math.min(vh, rect.bottom);
    if (visRight - visLeft < 2 || visBottom - visTop < 2) {
      return null;
    }

    let pendingPos = elStyle.position || 'static';
    let anc = getComposedParent(el);
    let guard = 0;
    while (anc && anc !== document.body && anc !== document.documentElement && guard < 64) {
      if (anc.nodeType === 1) {
        if (anc.hidden) return null;
        const aStyle = window.getComputedStyle(anc);
        if (!aStyle) {
          anc = getComposedParent(anc);
          guard += 1;
          continue;
        }
        if (
          aStyle.display === 'none' ||
          parseFloat(aStyle.opacity || '1') === 0
        ) {
          return null;
        }

        const isFixedCB = (
          aStyle.transform !== 'none' ||
          aStyle.filter !== 'none' ||
          aStyle.perspective !== 'none' ||
          (aStyle.backdropFilter && aStyle.backdropFilter !== 'none') ||
          /\b(paint|layout|strict|content)\b/.test(aStyle.contain || '')
        );

        let shouldClip = true;
        if (pendingPos === 'fixed') {
          if (!isFixedCB) {
            shouldClip = false;
          } else {
            pendingPos = aStyle.position || 'static';
          }
        } else if (pendingPos === 'absolute') {
          if (aStyle.position === 'static' && !isFixedCB) {
            shouldClip = false;
          } else {
            pendingPos = aStyle.position || 'static';
          }
        } else {
          pendingPos = aStyle.position || 'static';
        }

        if (shouldClip && aStyle.display !== 'inline' && aStyle.display !== 'contents') {
          const ox = aStyle.overflowX || aStyle.overflow || 'visible';
          const oy = aStyle.overflowY || aStyle.overflow || 'visible';
          const clipX = OVERFLOW_CLIP_VALUES.has(ox);
          const clipY = OVERFLOW_CLIP_VALUES.has(oy);
          if (clipX || clipY) {
            const aRect = anc.getBoundingClientRect();
            const bLeft = parseFloat(aStyle.borderLeftWidth) || 0;
            const bTop = parseFloat(aStyle.borderTopWidth) || 0;
            const bRight = parseFloat(aStyle.borderRightWidth) || 0;
            const bBottom = parseFloat(aStyle.borderBottomWidth) || 0;
            const innerLeft = aRect.left + bLeft;
            const innerTop = aRect.top + bTop;
            const rawRight = aRect.right - bRight;
            const rawBottom = aRect.bottom - bBottom;

            if (clipX) {
              const innerRight = Math.min(rawRight, innerLeft + anc.clientWidth);
              visLeft = Math.max(visLeft, innerLeft);
              visRight = Math.min(visRight, innerRight);
            }
            if (clipY) {
              const innerBottom = Math.min(rawBottom, innerTop + anc.clientHeight);
              visTop = Math.max(visTop, innerTop);
              visBottom = Math.min(visBottom, innerBottom);
            }
            if (visRight - visLeft < 2 || visBottom - visTop < 2) {
              return null;
            }
          }
        }
      }
      anc = getComposedParent(anc);
      guard += 1;
    }

    const visW = visRight - visLeft;
    const visH = visBottom - visTop;
    if (visW < 2 || visH < 2) return null;
    return { left: visLeft, top: visTop, right: visRight, bottom: visBottom, width: visW, height: visH };
  };

  // Shadow-piercing hit test at viewport coordinate (x, y).
  const deepTopElementFromPoint = (x, y) => {
    if (typeof document.elementsFromPoint !== 'function') return null;
    let root = document;
    let top = null;
    let guard = 0;
    while (root && typeof root.elementsFromPoint === 'function' && guard < 16) {
      let stack;
      try {
        stack = root.elementsFromPoint(x, y);
      } catch (e) {
        break;
      }
      if (!Array.isArray(stack) || stack.length === 0) break;
      const hit = stack[0];
      if (!hit || hit === top) break;
      top = hit;
      if (hit.shadowRoot && typeof hit.shadowRoot.elementsFromPoint === 'function') {
        root = hit.shadowRoot;
        guard += 1;
        continue;
      }
      break;
    }
    return top;
  };

  const isHitMatchingElement = (el, x, y) => {
    const topHit = deepTopElementFromPoint(x, y);
    if (!topHit) return true;
    return isSameOrDescendant(el, topHit) || isLabelForControl(topHit, el);
  };

  const isOccluded = (el, visLeft, visTop, visW, visH) => {
    if (activeTopLayerModal && !isSameOrDescendant(activeTopLayerModal, el)) {
      return true;
    }
    if (typeof document.elementsFromPoint !== 'function') return false;

    const clampX = (px) => Math.min(vw - 1, Math.max(0, px));
    const clampY = (py) => Math.min(vh - 1, Math.max(0, py));

    // Fast path: center point of visible clipped rect.
    const cx = clampX(visLeft + visW / 2);
    const cy = clampY(visTop + visH / 2);
    if (isHitMatchingElement(el, cx, cy)) {
      return false;
    }

    // Multi-point fallback inside visible clipped rect for partially decorated elements.
    if (visW >= 8 && visH >= 8) {
      const dx = Math.max(2, Math.min(visW * 0.2, 8));
      const dy = Math.max(2, Math.min(visH * 0.2, 8));
      const samplePoints = [
        [clampX(visLeft + dx), clampY(visTop + dy)],
        [clampX(visLeft + visW - dx), clampY(visTop + dy)],
        [clampX(visLeft + dx), clampY(visTop + visH - dy)],
        [clampX(visLeft + visW - dx), clampY(visTop + visH - dy)],
      ];
      for (const [sx, sy] of samplePoints) {
        if (isHitMatchingElement(el, sx, sy)) {
          return false;
        }
      }
    }

    return true;
  };

  const hasExplicitClickSignal = (el) => {
    if (typeof el.onclick === 'function') return true;
    if (
      el.hasAttribute('ng-click') ||
      el.hasAttribute('v-on:click') ||
      el.hasAttribute('@click')
    ) {
      return true;
    }
    try {
      const keys = Object.keys(el);
      for (const k of keys) {
        if (k.startsWith('__reactProps$')) {
          const props = el[k];
          if (props && typeof props.onClick === 'function') return true;
        }
      }
    } catch (e) {}
    return false;
  };

  const hasFocusableTabIndex = (el) => {
    if (!el.hasAttribute('tabindex')) return false;
    const raw = el.getAttribute('tabindex');
    if (raw === null || raw.trim() === '') return false;
    const val = parseInt(raw, 10);
    if (Number.isNaN(val) || val < 0) return false;
    if (LANDMARK_TAGS.has(el.tagName)) return false;
    const role = (el.getAttribute('role') || '').toLowerCase();
    if (LANDMARK_ROLES.has(role)) return false;
    return true;
  };

  const seen = new Set();
  const primarySet = new Set();
  const candidates = [];
  const allVisitedNodes = [];

  const collectFromRoot = (root, inShadow) => {
    if (!root || typeof root.querySelectorAll !== 'function') return;
    for (const el of root.querySelectorAll(INTERACTIVE_SELECTOR)) {
      if (!seen.has(el)) {
        seen.add(el);
        primarySet.add(el);
        candidates.push({ el, inShadow, isHeuristic: false });
      }
    }
    for (const node of root.querySelectorAll('*')) {
      allVisitedNodes.push({ el: node, inShadow });
      if (pierceShadowDom && node.shadowRoot) {
        collectFromRoot(node.shadowRoot, true);
      }
    }
  };
  collectFromRoot(document, false);

  // Track visible primary interactive elements and all of their composed ancestors
  // so heuristic pointer detection never spams containers wrapping real controls.
  const visiblePrimarySet = new Set();
  const ancestorsOfPrimary = new Set();
  for (const el of primarySet) {
    const st = window.getComputedStyle(el);
    if (
      !st ||
      st.display === 'none' ||
      st.visibility === 'hidden' ||
      parseFloat(st.opacity || '1') === 0 ||
      st.pointerEvents === 'none'
    ) {
      continue;
    }
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) continue;
    visiblePrimarySet.add(el);
    let anc = getComposedParent(el);
    let guard = 0;
    while (anc && guard < 48) {
      ancestorsOfPrimary.add(anc);
      anc = getComposedParent(anc);
      guard += 1;
    }
  }

  const hasVisiblePrimaryAncestor = (el) => {
    let anc = getComposedParent(el);
    let guard = 0;
    while (anc && guard < 48) {
      if (visiblePrimarySet.has(anc)) return true;
      anc = getComposedParent(anc);
      guard += 1;
    }
    return false;
  };

  const hasDisqualifiedPointerAncestor = (el) => {
    let anc = getComposedParent(el);
    let guard = 0;
    while (anc && anc !== document.body && anc !== document.documentElement && guard < 24) {
      if (ancestorsOfPrimary.has(anc)) {
        const aStyle = window.getComputedStyle(anc);
        if (aStyle && aStyle.cursor === 'pointer') {
          return true;
        }
      }
      anc = getComposedParent(anc);
      guard += 1;
    }
    return false;
  };

  // Non-ARIA clickable heuristic pass: detect clickable <div>/<span>/<label>/custom elements
  // with cursor:pointer, explicit click handlers, or tabindex>=0 without spamming wrappers.
  const heuristicCandidates = [];
  const heuristicSet = new Set();

  for (const nodeEntry of allVisitedNodes) {
    const el = nodeEntry.el;
    if (seen.has(el)) continue;
    if (NON_CLICKABLE_TAGS.has(el.tagName)) continue;
    if (typeof el.matches === 'function' && el.matches(DIALOG_SELECTOR)) continue;
    if (ancestorsOfPrimary.has(el)) continue;
    if (hasVisiblePrimaryAncestor(el)) continue;

    const st = window.getComputedStyle(el);
    if (
      !st ||
      st.display === 'none' ||
      st.visibility === 'hidden' ||
      parseFloat(st.opacity || '1') === 0 ||
      st.pointerEvents === 'none'
    ) {
      continue;
    }

    const explicitClick = hasExplicitClickSignal(el);
    const focusableTab = hasFocusableTabIndex(el);
    const pointerCursor = st.cursor === 'pointer';

    if (!explicitClick && !focusableTab && !pointerCursor) continue;

    // Skip <label> when its associated control is already a visible primary mark.
    if (el.tagName === 'LABEL') {
      let associatedCtrl = el.control || null;
      if (!associatedCtrl) {
        const forId = (el.getAttribute('for') || '').trim();
        if (forId) {
          const rootNode = queryRoot(el);
          try {
            associatedCtrl = (rootNode.querySelector && rootNode.querySelector(`#${escapeCss(forId)}`))
              || document.getElementById(forId);
          } catch (e) {}
        }
      }
      if (associatedCtrl && visiblePrimarySet.has(associatedCtrl)) {
        continue;
      }
    }

    // For cursor:pointer-only elements, skip headings/paragraphs inheriting pointer from
    // containers or elements inheriting pointer from a container that wraps real controls.
    if (!explicitClick && !focusableTab) {
      if (hasDisqualifiedPointerAncestor(el)) continue;
      if (/^H[1-6]$/.test(el.tagName)) {
        const p = getComposedParent(el);
        const pStyle = p && p.nodeType === 1 ? window.getComputedStyle(p) : null;
        if (pStyle && pStyle.cursor === 'pointer') continue;
      }
    }

    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) continue;

    // Skip oversized page-level layout containers for pointer-only heuristic.
    if (!explicitClick && !focusableTab && r.width > vw * 0.85 && r.height > vh * 0.5) {
      continue;
    }

    // Require meaningful label/text/identifier so empty decorative pointer divs are skipped.
    const txt = (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim();
    const ariaLbl = (el.getAttribute('aria-label') || '').trim();
    const titleAttr = (el.getAttribute('title') || '').trim();
    const hasStableAttr = Boolean(
      (el.id && !isEphemeralId(el.id)) ||
      el.getAttribute('data-testid') ||
      el.getAttribute('data-test-id') ||
      el.getAttribute('data-test')
    );
    const hasIconAlt = Boolean(el.querySelector && el.querySelector('img[alt], svg[aria-label]'));
    if (!txt && !ariaLbl && !titleAttr && !hasIconAlt && !hasStableAttr) continue;
    if (!explicitClick && !focusableTab && txt.length > 160) continue;

    heuristicCandidates.push({
      el,
      inShadow: nodeEntry.inShadow,
      explicitClick,
      focusableTab,
      pointerCursor,
      rect: r,
      txt,
      hasStableAttr,
    });
    heuristicSet.add(el);
  }

  // Deduplicate nested heuristic clickable elements:
  // - If a container wraps explicit clickable children or multiple distinct block children,
  //   drop the container and prefer the leaf/meaningful clickable items.
  // - If a compact clickable control wraps purely decorative/inline child spans that merely
  //   inherit cursor:pointer, keep the control and drop its inherited children.
  const heuristicByEl = new Map();
  for (const h of heuristicCandidates) {
    heuristicByEl.set(h.el, h);
  }
  const heuristicChildrenMap = new Map();
  for (const h of heuristicCandidates) {
    let anc = getComposedParent(h.el);
    let guard = 0;
    while (anc && guard < 32) {
      if (heuristicSet.has(anc)) {
        let list = heuristicChildrenMap.get(anc);
        if (!list) {
          list = [];
          heuristicChildrenMap.set(anc, list);
        }
        list.push(h);
        break;
      }
      anc = getComposedParent(anc);
      guard += 1;
    }
  }

  // Walk a single-child chain of same-text heuristic descendants and report whether its
  // deepest element is materially smaller than `h` (the real visual click target).
  const hasTighterSameTextLeaf = (h) => {
    const area = Math.max(1, h.rect.width * h.rect.height);
    let cur = h;
    let guard = 0;
    while (guard < 16) {
      const kids = heuristicChildrenMap.get(cur.el) || [];
      if (kids.length !== 1 || !kids[0].txt || kids[0].txt !== h.txt) break;
      cur = kids[0];
      guard += 1;
    }
    if (cur === h) return false;
    // Plain inline children (e.g. `<span>` text inside a compact pointer control) merely
    // inherit cursor:pointer; keep the control in that case.
    const leafStyle = window.getComputedStyle(cur.el);
    if (!leafStyle || leafStyle.display === 'inline' || leafStyle.display === 'contents') {
      return false;
    }
    const leafArea = cur.rect.width * cur.rect.height;
    return leafArea >= 4 && leafArea < area * 0.7;
  };

  const droppedHeuristic = new Set();
  for (const h of heuristicCandidates) {
    const childList = heuristicChildrenMap.get(h.el) || [];
    if (childList.length === 0) continue;

    const hasExplicitChild = childList.some((c) => c.explicitClick || c.focusableTab);
    const distinctTextChildren = childList.filter((c) => c.txt && c.txt !== h.txt);
    const isMultiItemContainer = (
      childList.length > 1 &&
      distinctTextChildren.length > 1 &&
      (!h.explicitClick && !h.focusableTab) &&
      (
        h.rect.height > 80 ||
        childList.some((c) => {
          const cst = window.getComputedStyle(c.el);
          return cst && (cst.display === 'block' || cst.display === 'flex' || cst.display === 'grid' || cst.display === 'list-item');
        })
      )
    );
    const isOversizedWrapper = (
      !h.explicitClick && !h.focusableTab && !h.hasStableAttr &&
      (h.rect.width > 500 || h.rect.height > 140)
    );

    if (hasExplicitChild && !h.explicitClick && !h.focusableTab) {
      droppedHeuristic.add(h.el);
    } else if (isMultiItemContainer || isOversizedWrapper) {
      droppedHeuristic.add(h.el);
    } else if (!h.explicitClick && !h.focusableTab && hasTighterSameTextLeaf(h)) {
      // Padded pointer wrapper around a single, visually tighter same-text clickable leaf
      // (e.g. `div#wrapper[cursor:pointer] > div > div#tile[cursor:pointer]`): prefer the leaf.
      droppedHeuristic.add(h.el);
    }
  }

  // Now drop any descendant whose nearest kept heuristic ancestor is already kept
  // (unless the descendant itself has an explicit click handler/tabindex).
  for (const h of heuristicCandidates) {
    if (droppedHeuristic.has(h.el)) continue;
    if (h.explicitClick || h.focusableTab) continue;
    let anc = getComposedParent(h.el);
    let guard = 0;
    while (anc && guard < 32) {
      if (heuristicSet.has(anc) && !droppedHeuristic.has(anc)) {
        droppedHeuristic.add(h.el);
        break;
      }
      anc = getComposedParent(anc);
      guard += 1;
    }
  }

  for (const h of heuristicCandidates) {
    if (!droppedHeuristic.has(h.el) && !seen.has(h.el)) {
      seen.add(h.el);
      candidates.push({ el: h.el, inShadow: h.inShadow, isHeuristic: true });
    }
  }

  // Prioritize interactive elements inside open modals/dialogs (tier 0) and fixed
  // portal overlays (tier 1) before standard page elements (tier 2).
  const tier0 = [];
  const tier1 = [];
  const tier2 = [];
  for (const entry of candidates) {
    const tier = getOverlayPriorityTier(entry.el);
    if (tier === 0) {
      tier0.push(entry);
    } else if (tier === 1) {
      tier1.push(entry);
    } else {
      tier2.push(entry);
    }
  }
  const orderedCandidates = tier0.concat(tier1, tier2);

  const elements = [];
  const offscreenItems = [];
  const MAX_OFFSCREEN_SCAN = 250;

  for (const entry of orderedCandidates) {
    const needVisible = elements.length < maxElements;
    const needOffscreen = offscreenItems.length < MAX_OFFSCREEN_SCAN;
    if (!needVisible && !needOffscreen) break;
    const el = entry.el;
    const inShadow = entry.inShadow;

    const style = window.getComputedStyle(el);
    if (
      !style ||
      style.display === 'none' ||
      style.visibility === 'hidden' ||
      parseFloat(style.opacity || '1') === 0 ||
      style.pointerEvents === 'none'
    ) {
      continue;
    }

    const rect = el.getBoundingClientRect();
    if (rect.width < 2 || rect.height < 2) continue;

    const isBelow = rect.top >= vh;
    const isAbove = rect.bottom <= 0;
    const isHorizInView = rect.right > 0 && rect.left < vw;

    if (isBelow || isAbove) {
      if (isHorizInView && needOffscreen) {
        const disabled = Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true');
        if (!disabled) {
          const tag = el.tagName.toLowerCase();
          const role = (el.getAttribute('role') || '').toLowerCase();
          const inputType = (tag === 'input' || tag === 'button')
            ? (el.getAttribute('type') || el.type || '').toLowerCase()
            : '';
          const isCtaButton = (
            tag === 'button' ||
            (tag === 'input' && (inputType === 'submit' || inputType === 'button')) ||
            role === 'button'
          );
          const isSelect = tag === 'select';
          const isLink = (tag === 'a' && Boolean(el.getAttribute('href'))) || role === 'link';

          if (isCtaButton || isSelect || isLink) {
            const ariaLabel = (el.getAttribute('aria-label') || '').trim();
            const rawText = tag === 'select'
              ? ''
              : (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 120);
            const labelText = getLabelText(el).replace(/\s+/g, ' ').trim().slice(0, 120);
            const placeholder = (el.getAttribute('placeholder') || '').trim();
            const titleAttr = (el.getAttribute('title') || '').trim();
            const altAttr = (el.getAttribute('alt') || '').trim();
            const nameAttr = (el.getAttribute('name') || '').trim();
            let inputVal = '';
            if (tag === 'input' && (inputType === 'submit' || inputType === 'button')) {
              inputVal = String(el.value || '').replace(/\s+/g, ' ').trim().slice(0, 120);
            }
            let selectVal = '';
            if (tag === 'select') {
              const selOpt = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
              selectVal = selOpt
                ? String(selOpt.text || selOpt.value || '').replace(/\s+/g, ' ').trim().slice(0, 120)
                : '';
            }
            const label = (
              ariaLabel ||
              labelText ||
              rawText ||
              inputVal ||
              placeholder ||
              titleAttr ||
              altAttr ||
              nameAttr ||
              selectVal
            ).slice(0, 80);

            if (label) {
              const ctx = getContainerContext(el, rawText || label);
              offscreenItems.push({
                direction: isBelow ? 'BELOW VIEWPORT' : 'ABOVE VIEWPORT',
                tag,
                badge: isCtaButton ? '[CTA]' : (isLink ? '[LINK]' : ''),
                label,
                context: ctx,
                priority: isCtaButton ? 0 : (isSelect ? 1 : 2),
                distance: isBelow ? (rect.top - vh) : (0 - rect.bottom),
                order: offscreenItems.length,
              });
            }
          }
        }
      }
      continue;
    }

    if (!isHorizInView || !needVisible) {
      continue;
    }

    const clipped = computeClippedVisibleRect(el, style, rect);
    if (!clipped) continue;

    if (isOccluded(el, clipped.left, clipped.top, clipped.width, clipped.height)) continue;

    const tag = el.tagName.toLowerCase();
    const role = el.getAttribute('role') || '';
    const ariaLabel = (el.getAttribute('aria-label') || '').trim();
    const placeholder = (el.getAttribute('placeholder') || '').trim();
    const inputType = tag === 'input' || tag === 'button' ? (el.getAttribute('type') || el.type || '') : '';
    const href = tag === 'a' ? (el.getAttribute('href') || '') : '';
    const rawText = tag === 'select'
      ? ''
      : (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 120);
    const labelText = getLabelText(el).replace(/\s+/g, ' ').trim().slice(0, 120);
    const titleAttr = (el.getAttribute('title') || '').trim();
    const altAttr = (el.getAttribute('alt') || '').trim();
    const nameAttr = (el.getAttribute('name') || '').trim();

    let value = '';
    let options = [];
    if (tag === 'input' || tag === 'textarea') {
      value = inputType.toLowerCase() === 'password' ? '' : String(el.value || '').slice(0, 120);
    } else if (tag === 'select') {
      const selected = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
      value = selected ? String(selected.text || selected.value || '').slice(0, 120) : '';
      if (el.options) {
        const optLimit = Math.min(el.options.length, 50);
        for (let oi = 0; oi < optLimit; oi += 1) {
          const opt = el.options[oi];
          options.push({
            value: String(opt.value || '').slice(0, 120),
            text: String(opt.text || '').replace(/\s+/g, ' ').trim().slice(0, 120),
            selected: Boolean(opt.selected),
          });
        }
      }
    }

    const inputBtnVal = (
      tag === 'input' &&
      (inputType.toLowerCase() === 'submit' || inputType.toLowerCase() === 'button' || inputType.toLowerCase() === 'reset')
    )
      ? String(el.value || '').replace(/\s+/g, ' ').trim().slice(0, 120)
      : '';

    // True accessible name only (aria-label, <label>/aria-labelledby, visible text,
    // submit/button input value, title, alt) — intentionally excludes HTML `name="..."`,
    // `placeholder`, and `<select>` option value so Playwright get_by_role / get_by_label
    // never emit broken locators from non-accessible attributes.
    const accessibleName = (
      ariaLabel ||
      labelText ||
      rawText ||
      inputBtnVal ||
      titleAttr ||
      altAttr
    ).slice(0, 120);

    const disabled = Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true');
    const context = getContainerContext(el, rawText || accessibleName || placeholder);

    elements.push({
      tag,
      role,
      name: accessibleName,
      html_name: nameAttr,
      label: labelText,
      text: rawText,
      placeholder,
      aria_label: ariaLabel,
      input_type: inputType,
      href,
      value,
      options,
      context,
      selector: buildSelector(el),
      bbox: {
        x: clipped.left,
        y: clipped.top,
        width: clipped.width,
        height: clipped.height,
      },
      disabled,
      visible: true,
      in_shadow_dom: inShadow,
    });
  }

  const offscreenGroups = new Map();
  for (const item of offscreenItems) {
    const key = `${item.direction}\u0000${item.tag}\u0000${item.label}`;
    let group = offscreenGroups.get(key);
    if (!group) {
      group = {
        direction: item.direction,
        tag: item.tag,
        badge: item.badge,
        label: item.label,
        priority: item.priority,
        minDistance: item.distance,
        firstOrder: item.order,
        count: 0,
        contexts: [],
      };
      offscreenGroups.set(key, group);
    }
    group.count += 1;
    if (item.priority < group.priority) {
      group.priority = item.priority;
      group.badge = item.badge;
    }
    if (item.distance < group.minDistance) {
      group.minDistance = item.distance;
    }
    if (
      item.context &&
      !item.label.toLowerCase().includes(item.context.toLowerCase()) &&
      group.contexts.length < 3 &&
      !group.contexts.includes(item.context)
    ) {
      group.contexts.push(item.context);
    }
  }

  const sortedOffscreen = Array.from(offscreenGroups.values()).sort((a, b) => {
    if (a.priority !== b.priority) return a.priority - b.priority;
    if (a.minDistance !== b.minDistance) return a.minDistance - b.minDistance;
    return a.firstOrder - b.firstOrder;
  });

  const offscreenSummary = sortedOffscreen.slice(0, 6).map((g) => {
    const tagPart = g.badge ? `<${g.tag}> ${g.badge}` : `<${g.tag}>`;
    let line = `OFF-SCREEN ${g.direction}: ${tagPart} "${g.label}"`;
    const ctxList = g.contexts.map((c) => `"${c}"`).join(', ');
    if (g.count > 1) {
      line += ctxList ? ` (x${g.count}; in: ${ctxList})` : ` (x${g.count})`;
    } else if (ctxList) {
      line += ` (in: ${ctxList})`;
    }
    return line;
  });

  const bodyTextParts = [];
  const mainBodyText = document.body && document.body.innerText
    ? document.body.innerText.replace(/\n{3,}/g, '\n\n').trim().slice(0, 4000)
    : '';
  if (mainBodyText) {
    bodyTextParts.push(mainBodyText);
  }
  if (includeIframeText) {
    try {
      const iframes = document.querySelectorAll('iframe');
      let iframeChars = 0;
      for (const iframe of iframes) {
        if (iframeChars >= 2000) break;
        try {
          const doc = iframe.contentDocument;
          if (!doc || !doc.body || !doc.body.innerText) continue;
          const ft = doc.body.innerText.replace(/\n{3,}/g, '\n\n').trim();
          if (!ft) continue;
          if (mainBodyText && mainBodyText.includes(ft)) continue;
          const remaining = 2000 - iframeChars;
          const clipped = ft.slice(0, remaining);
          bodyTextParts.push(clipped);
          iframeChars += clipped.length;
        } catch (e) {}
      }
    } catch (e) {}
  }
  const bodyText = bodyTextParts.join('\n\n').slice(0, 6000);

  return {
    viewportWidth: vw,
    viewportHeight: vh,
    textExcerpt: bodyText,
    elements,
    offscreenSummary,
  };
}
