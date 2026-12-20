const escapeCss = (val) => {
  if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
    return CSS.escape(val);
  }
  return String(val).replace(/([^a-zA-Z0-9_-])/g, '\\$1');
};

const queryRoot = (el) => {
  const root = el && el.getRootNode ? el.getRootNode() : document;
  return (root && typeof root.querySelectorAll === 'function') ? root : document;
};

const isEphemeralId = (id) => {
  if (!id || typeof id !== 'string') return false;
  const trimmed = id.trim();
  if (!trimmed) return true;
  if (/^:r[0-9a-zA-Z_-]+:/.test(trimmed)) return true;
  if (/^mui-\d+/i.test(trimmed)) return true;
  if (/^radix-/i.test(trimmed)) return true;
  if (/(?:^|[-_])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:$|[-_])/i.test(trimmed)) {
    return true;
  }
  return false;
};

const buildSelector = (el, options) => {
  const opts = options || {};
  const rootNode = opts.useDocument ? document : queryRoot(el);
  const testAttrs = Array.isArray(opts.testAttrs)
    ? opts.testAttrs
    : ['data-testid', 'data-test-id', 'data-test'];
  const includeName = opts.includeName !== false;
  const maxDepth = typeof opts.maxDepth === 'number' ? opts.maxDepth : 5;
  const stopAtBody = Boolean(opts.stopAtBody);
  const requireUnique = Boolean(opts.requireUnique);

  if (el.id && !isEphemeralId(el.id)) {
    const sel = '#' + escapeCss(el.id);
    try {
      if (rootNode.querySelectorAll(sel).length === 1) return sel;
    } catch (e) {}
  }
  for (const attr of testAttrs) {
    const v = el.getAttribute(attr);
    if (v) {
      const sel = `[${attr}="${escapeCss(v)}"]`;
      try {
        if (rootNode.querySelectorAll(sel).length === 1) return sel;
      } catch (e) {}
    }
  }
  if (includeName) {
    const nameAttr = el.getAttribute('name');
    if (nameAttr) {
      const sel = `${el.tagName.toLowerCase()}[name="${escapeCss(nameAttr)}"]`;
      try {
        if (rootNode.querySelectorAll(sel).length === 1) return sel;
      } catch (e) {}
    }
  }
  const parts = [];
  let cur = el;
  let depth = 0;
  while (cur && cur.nodeType === 1 && (!stopAtBody || cur !== document.body) && depth < maxDepth) {
    const tag = cur.tagName.toLowerCase();
    if (cur.id && !isEphemeralId(cur.id)) {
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
  const sel = parts.join(' > ');
  if (requireUnique) {
    try {
      if (sel && rootNode.querySelectorAll(sel).length === 1) return sel;
    } catch (e) {}
    return null;
  }
  return sel;
};
