(params) => {
  /* __DOM_HELPERS__ */
  const action = params && params.action;

  if (action === 'query') {
    const sel = params.selector;
    if (!document || typeof document.querySelector !== 'function') {
      return { found: false, text: '' };
    }
    const el = document.querySelector(sel);
    if (!el) return { found: false, text: '' };
    const txt = (el.innerText || el.textContent || '');
    return { found: true, text: txt };
  }

  const needles = Array.isArray(params && params.needles) ? params.needles : [];
  if (!document || !document.body || needles.length === 0) return null;

  const SKIP = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'META', 'LINK']);
  const normText = (el) => (el.innerText || el.textContent || '').replace(/[ \t]+/g, ' ').trim();

  let best = null;
  const all = document.body.querySelectorAll('*');
  for (const el of all) {
    if (SKIP.has(el.tagName)) continue;
    const style = window.getComputedStyle(el);
    if (
      !style ||
      style.display === 'none' ||
      style.visibility === 'hidden' ||
      parseFloat(style.opacity || '1') === 0
    ) {
      continue;
    }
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
