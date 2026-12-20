(arg) => {
  const maxElements = typeof arg === 'number'
    ? Math.max(0, arg)
    : ((arg && typeof arg === 'object' && 'maxElements' in arg && arg.maxElements !== null && arg.maxElements !== undefined)
      ? Math.max(0, Number(arg.maxElements))
      : 120);
  const pierceShadowDom = (arg && typeof arg === 'object' && 'pierceShadowDom' in arg)
    ? Boolean(arg.pierceShadowDom)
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

    let cur = el.parentElement;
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
      cur = cur.parentElement;
      depth += 1;
    }
    return '';
  };

  const DIALOG_SELECTOR = 'dialog[open], [role="dialog"], [role="alertdialog"], [aria-modal="true"]';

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
    while (cur && guard < 32) {
      if (cur === ancestor) return true;
      if (cur.parentElement) {
        cur = cur.parentElement;
      } else {
        const root = cur.getRootNode ? cur.getRootNode() : null;
        cur = (root && root.host) ? root.host : null;
      }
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

  const isInsideOpenDialog = (el) => {
    let cur = el;
    let guard = 0;
    while (cur && guard < 32) {
      if (cur.nodeType === 1 && typeof cur.matches === 'function' && cur.matches(DIALOG_SELECTOR)) {
        if (isVisibleDialog(cur)) return true;
      }
      if (cur.parentElement) {
        cur = cur.parentElement;
      } else {
        const root = cur.getRootNode ? cur.getRootNode() : null;
        cur = (root && root.host) ? root.host : null;
      }
      guard += 1;
    }
    return false;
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

  const isOccluded = (el, visLeft, visTop, visW, visH, inShadow) => {
    if (activeTopLayerModal && !isSameOrDescendant(activeTopLayerModal, el)) {
      return true;
    }
    if (typeof document.elementsFromPoint !== 'function') return false;
    const cx = Math.min(vw - 1, Math.max(0, visLeft + visW / 2));
    const cy = Math.min(vh - 1, Math.max(0, visTop + visH / 2));
    let stack;
    try {
      stack = document.elementsFromPoint(cx, cy);
    } catch (e) {
      return false;
    }
    if (!Array.isArray(stack) || stack.length === 0) return false;

    const topHit = stack[0];
    if (!topHit) return false;

    if (isSameOrDescendant(el, topHit) || isLabelForControl(topHit, el)) {
      return false;
    }

    if (inShadow && isSameOrDescendant(topHit, el)) {
      const root = el.getRootNode ? el.getRootNode() : null;
      if (root && typeof root.elementsFromPoint === 'function') {
        try {
          const shadowStack = root.elementsFromPoint(cx, cy);
          if (Array.isArray(shadowStack) && shadowStack.length > 0) {
            const sTop = shadowStack[0];
            if (isSameOrDescendant(el, sTop) || isLabelForControl(sTop, el)) {
              return false;
            }
            return true;
          }
        } catch (e) {}
      }
      return false;
    }

    return true;
  };

  const seen = new Set();
  const candidates = [];
  const collectFromRoot = (root, inShadow) => {
    if (!root || typeof root.querySelectorAll !== 'function') return;
    for (const el of root.querySelectorAll(INTERACTIVE_SELECTOR)) {
      if (!seen.has(el)) {
        seen.add(el);
        candidates.push({ el, inShadow });
      }
    }
    if (pierceShadowDom) {
      for (const node of root.querySelectorAll('*')) {
        if (node.shadowRoot) {
          collectFromRoot(node.shadowRoot, true);
        }
      }
    }
  };
  collectFromRoot(document, false);

  // Prioritize interactive elements inside open modals/dialogs before enforcing maxElements.
  const modalCandidates = [];
  const pageCandidates = [];
  for (const entry of candidates) {
    if (isInsideOpenDialog(entry.el)) {
      modalCandidates.push(entry);
    } else {
      pageCandidates.push(entry);
    }
  }
  const orderedCandidates = modalCandidates.length > 0
    ? modalCandidates.concat(pageCandidates)
    : candidates;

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
    const visLeft = Math.max(0, rect.left);
    const visTop = Math.max(0, rect.top);
    const visRight = Math.min(vw, rect.right);
    const visBottom = Math.min(vh, rect.bottom);
    const visW = visRight - visLeft;
    const visH = visBottom - visTop;
    if (visW < 2 || visH < 2) continue;
    if (isOccluded(el, visLeft, visTop, visW, visH, inShadow)) continue;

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
        x: visLeft,
        y: visTop,
        width: visW,
        height: visH,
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
  const bodyText = bodyTextParts.join('\n\n').slice(0, 6000);

  return {
    viewportWidth: vw,
    viewportHeight: vh,
    textExcerpt: bodyText,
    elements,
    offscreenSummary,
  };
}
