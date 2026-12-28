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

const EPHEMERAL_ID_RES = [
  /^(?::r[0-9a-z_-]+:?|«r[0-9a-z_-]+»|_r_[0-9a-z_-]+_)$/i,
  /:r[0-9a-z]+:/i,
  /«r[0-9a-z]+»/i,
  /^mui-(?:p-)?\d+(?:-[a-z0-9_-]+)?$/i,
  /^radix-(?:[:«]|[a-z0-9_-]*\d+[a-z0-9_-]*)$/i,
  /^chakra-[a-z0-9_-]*\d+[a-z0-9_-]*$/i,
  /^headlessui-[a-z0-9_-]+-\d+$/i,
  /^(?:field|menu-button|menu-list|accordion-button|popover-trigger|popover-content|tabs|tooltip|dialog|modal|drawer)-\d{2,}(?:[-_][a-z0-9_-]+)?$/i,
  /^react-aria-?\d+(?:-[a-z0-9_-]+)?$/i,
  /^react-select-\d+-[a-z0-9_-]+$/i,
  /^downshift-\d+-[a-z0-9_-]+$/i,
  /^mantine-(?=[a-z0-9]*\d)[a-z0-9]{6,}$/i,
  /^(?:ember\d+|ng-c\d+|mat-input-\d+|mat-mdc-[a-z0-9-]+-\d+|cdk-overlay-\d+|rc_select_\d+|rc-tabs-\d+-[a-z0-9-]+|el-id-\d+-\d+)$/i,
  /^\d+$/,
  /[-_]\d{4,}$/,
  /^(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{6,}$/i,
  /^[0-9a-f]{16,}$/i,
  /[-_](?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{6,}$/i,
  /(?:^|[-_])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:$|[-_])/i,
];

const isEphemeralId = (id) => {
  if (!id || typeof id !== 'string') return false;
  const trimmed = id.trim();
  if (!trimmed) return true;
  return EPHEMERAL_ID_RES.some((re) => re.test(trimmed));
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

const getComposedParent = (node) => {
  if (!node) return null;
  if (node.assignedSlot) return node.assignedSlot;
  if (node.parentElement) return node.parentElement;
  const root = node.getRootNode ? node.getRootNode() : null;
  if (root && root.host) return root.host;
  return null;
};

const isInShadowDom = (el) => {
  if (!el || typeof el.getRootNode !== 'function') return false;
  const root = el.getRootNode();
  return Boolean(root && root.host);
};

const buildPiercingSelector = (el, options) => {
  const opts = options || {};
  const segments = [];
  let cur = el;
  let guard = 0;
  while (cur && cur.nodeType === 1 && guard < 16) {
    const root = queryRoot(cur);
    const inDoc = root === document;
    const segOpts = {
      useDocument: false,
      testAttrs: opts.testAttrs,
      includeName: opts.includeName,
      maxDepth: opts.maxDepth,
      stopAtBody: Boolean(opts.stopAtBody) && inDoc,
      requireUnique: Boolean(opts.requireUnique),
    };
    const seg = buildSelector(cur, segOpts);
    if (!seg) return null;
    segments.unshift(seg);
    if (inDoc || !root || !root.host) break;
    cur = root.host;
    guard += 1;
  }
  return segments.length > 0 ? segments.join(' >>> ') : null;
};

const queryAllPiercing = (selector, startRoot) => {
  const baseRoot = startRoot || document;
  if (!selector || typeof selector !== 'string' || !baseRoot) return [];
  const rawParts = selector.split(' >>> ').map((s) => s.trim()).filter(Boolean);
  if (rawParts.length === 0) return [];
  if (rawParts.length === 1) {
    if (typeof baseRoot.querySelectorAll !== 'function') {
      const single = typeof baseRoot.querySelector === 'function' ? baseRoot.querySelector(rawParts[0]) : null;
      return single ? [single] : [];
    }
    try {
      return Array.from(baseRoot.querySelectorAll(rawParts[0]));
    } catch (e) {
      return [];
    }
  }
  let roots = [baseRoot];
  for (let i = 0; i < rawParts.length - 1; i += 1) {
    const nextRoots = [];
    const seenRoots = new Set();
    for (const r of roots) {
      if (!r || typeof r.querySelectorAll !== 'function') continue;
      let hosts = [];
      try {
        hosts = Array.from(r.querySelectorAll(rawParts[i]));
      } catch (e) {
        continue;
      }
      for (const host of hosts) {
        if (host && host.shadowRoot && !seenRoots.has(host.shadowRoot)) {
          seenRoots.add(host.shadowRoot);
          nextRoots.push(host.shadowRoot);
        }
      }
    }
    roots = nextRoots;
    if (roots.length === 0) return [];
  }
  const finalSel = rawParts[rawParts.length - 1];
  const out = [];
  const seenEls = new Set();
  for (const r of roots) {
    if (!r || typeof r.querySelectorAll !== 'function') continue;
    let found = [];
    try {
      found = Array.from(r.querySelectorAll(finalSel));
    } catch (e) {
      continue;
    }
    for (const el of found) {
      if (!seenEls.has(el)) {
        seenEls.add(el);
        out.push(el);
      }
    }
  }
  return out;
};

const collectElementsDeep = (startRoot, pierceShadow) => {
  const results = [];
  const visited = new Set();
  const walk = (root, inShadow) => {
    if (!root || typeof root.querySelectorAll !== 'function') return;
    let nodes = [];
    try {
      nodes = Array.from(root.querySelectorAll('*'));
    } catch (e) {
      return;
    }
    for (const node of nodes) {
      if (visited.has(node)) continue;
      visited.add(node);
      results.push({ el: node, inShadow });
      if (pierceShadow !== false && node.shadowRoot) {
        walk(node.shadowRoot, true);
      }
    }
  };
  const rootToWalk = startRoot || document;
  walk(rootToWalk, Boolean(rootToWalk && rootToWalk.host));
  if (pierceShadow !== false && rootToWalk && rootToWalk.shadowRoot) {
    walk(rootToWalk.shadowRoot, true);
  }
  return results;
};
