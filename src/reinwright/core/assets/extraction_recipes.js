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
    const el = document.querySelector(sel);
    if (!el || !isVisible(el)) return { found: false, text: '' };
    return { found: true, text: getVisibleText(el) };
  }

  const needles = Array.isArray(params && params.needles) ? params.needles : [];
  if (!document || !document.body || needles.length === 0) return null;

  const SKIP = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'META', 'LINK']);
  const normText = (el) => getVisibleText(el).replace(/[ \t]+/g, ' ').trim();

  let best = null;
  const all = document.body.querySelectorAll('*');
  for (const el of all) {
    if (SKIP.has(el.tagName)) continue;
    if (!isVisible(el)) continue;
    const txt = normText(el);
    if (!txt || txt.length > 500) continue;
    let matchedNeedle = null;
    for (const n of needles) {
      if (n && txt.includes(n)) {
        matchedNeedle = n;
        break;
      }
    }
    if (!matchedNeedle) continue;
    let childHas = false;
    for (const child of el.children) {
      if (SKIP.has(child.tagName)) continue;
      if (!isVisible(child)) continue;
      if (normText(child).includes(matchedNeedle)) {
        childHas = true;
        break;
      }
    }
    if (childHas) continue;
    if (!best || txt.length < best.txt.length) {
      const sel = buildSelector(el, {
        useDocument: true,
        includeName: false,
        maxDepth: 6,
        stopAtBody: true,
        requireUnique: true,
      });
      if (sel) {
        best = { selector: sel, txt, needle: matchedNeedle };
      }
    }
  }
  return best;
}
