(params) => {
  /* __DOM_HELPERS__ */
  const action = params && params.action;

  const isVisible = (el) => {
    if (!el || el.nodeType !== 1) return false;
    if (el.hidden) return false;
    if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
      let cur = el;
      while (cur && cur.nodeType === 1) {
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
        cur = cur.parentElement;
      }
    }
    return true;
  };

  const getVisibleText = (el) => {
    if (!isVisible(el)) return '';
    if (typeof el.innerText === 'string') {
      return el.innerText;
    }
    return el.textContent || '';
  };

  if (action === 'query') {
    const sel = params.selector;
    if (!document || typeof document.querySelector !== 'function') {
      return { found: false, text: '' };
    }
    if (typeof document.querySelectorAll === 'function') {
      let matched = [];
      try {
        matched = Array.from(document.querySelectorAll(sel)).filter(isVisible);
      } catch (e) {
        return { found: false, text: '' };
      }
      if (matched.length !== 1) return { found: false, text: '' };
      return { found: true, text: getVisibleText(matched[0]) };
    }
    const el = document.querySelector(sel);
    if (!el || !isVisible(el)) return { found: false, text: '' };
    return { found: true, text: getVisibleText(el) };
  }

  const needles = Array.isArray(params && params.needles) ? params.needles : [];
  if (!document || !document.body || needles.length === 0) return null;

  const kind = (params && typeof params.kind === 'string') ? params.kind : '';
  const anchor = (params && typeof params.anchor === 'string') ? params.anchor.trim().toLowerCase() : '';
  const containerSel = (params && typeof params.container === 'string') ? params.container.trim() : '';

  const SKIP = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'META', 'LINK']);
  const normText = (el) => getVisibleText(el).replace(/[ \t]+/g, ' ').trim();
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

  let searchNodes = null;
  if (containerSel) {
    if (typeof document.querySelectorAll !== 'function') return null;
    let containers = [];
    try {
      containers = Array.from(document.querySelectorAll(containerSel)).filter(isVisible);
    } catch (e) {
      return null;
    }
    if (containers.length !== 1) return null;
    searchNodes = [containers[0], ...Array.from(containers[0].querySelectorAll('*'))];
  } else {
    searchNodes = Array.from(document.body.querySelectorAll('*'));
  }

  const matches = [];
  for (const el of searchNodes) {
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
    let childHas = false;
    for (const child of el.children) {
      if (SKIP.has(child.tagName)) continue;
      if (!isVisible(child)) continue;
      if (hasBoundedMatch(normText(child), matchedNeedle)) {
        childHas = true;
        break;
      }
    }
    if (childHas) continue;
    matches.push({ el, txt, needle: matchedNeedle });
  }

  if (matches.length === 0) return null;

  let resolved = matches;
  if (resolved.length > 1) {
    if (!anchor) {
      // Fail-closed: multiple visible DOM nodes match without an unambiguous anchor/container.
      return null;
    }
    const matchesAnchor = (entry) => {
      if (entry.txt.toLowerCase().includes(anchor)) return true;
      let cur = entry.el.parentElement;
      let depth = 0;
      while (cur && cur !== document.body && cur !== document.documentElement && depth < 4) {
        const ctxt = normText(cur).toLowerCase();
        if (ctxt.length <= 500 && ctxt.includes(anchor)) return true;
        cur = cur.parentElement;
        depth += 1;
      }
      return false;
    };
    resolved = resolved.filter(matchesAnchor);
    if (resolved.length !== 1) {
      return null;
    }
  }

  const winner = resolved[0];
  const sel = buildSelector(winner.el, {
    useDocument: true,
    includeName: false,
    maxDepth: 6,
    stopAtBody: true,
    requireUnique: true,
  });
  if (!sel) return null;
  return { selector: sel, txt: winner.txt, needle: winner.needle };
}
