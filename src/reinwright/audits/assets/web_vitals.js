async () => {
  const result = {
    url: (typeof window !== 'undefined' && window.location) ? window.location.href : '',
    lcp_ms: null,
    cls: null,
    inp_ms: null,
    fcp_ms: null,
    ttfb_ms: null,
    dom_nodes: null,
    js_heap_mb: null,
    transfer_kb: null,
  };

  if (typeof document !== 'undefined' && document.getElementsByTagName) {
    result.dom_nodes = document.getElementsByTagName('*').length;
  }

  if (typeof performance === 'undefined') {
    return result;
  }

  if (performance.memory && typeof performance.memory.usedJSHeapSize === 'number') {
    result.js_heap_mb = performance.memory.usedJSHeapSize / (1024 * 1024);
  }

  const getEntriesFallback = (entryType) => {
    try {
      return typeof performance.getEntriesByType === 'function'
        ? (performance.getEntriesByType(entryType) || [])
        : [];
    } catch (_) {
      return [];
    }
  };

  const collectBuffered = (entryType, extraOpts) => new Promise((resolve) => {
    const collected = [];
    if (typeof PerformanceObserver === 'function') {
      let observer = null;
      let settled = false;
      let observed = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        try {
          if (observer && typeof observer.takeRecords === 'function') {
            for (const entry of observer.takeRecords()) {
              collected.push(entry);
            }
          }
          if (observer) observer.disconnect();
        } catch (_) {}
        if (collected.length > 0) {
          resolve({ entries: collected, observed });
          return;
        }
        resolve({ entries: getEntriesFallback(entryType), observed });
      };
      try {
        observer = new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            collected.push(entry);
          }
        });
        const baseOpts = { type: entryType, buffered: true };
        const observeOpts = extraOpts ? Object.assign({}, baseOpts, extraOpts) : baseOpts;
        try {
          observer.observe(observeOpts);
          observed = true;
        } catch (_) {
          if (extraOpts) {
            observer.observe(baseOpts);
            observed = true;
          } else {
            throw _;
          }
        }
        setTimeout(finish, 50);
        return;
      } catch (_) {
        finish();
        return;
      }
    }
    const entries = getEntriesFallback(entryType);
    resolve({ entries, observed: entries.length > 0 });
  });

  if (typeof performance.getEntriesByType === 'function') {
    const navEntries = performance.getEntriesByType('navigation') || [];
    if (navEntries.length > 0) {
      const nav = navEntries[0];
      if (typeof nav.responseStart === 'number') {
        const activationStart =
          typeof nav.activationStart === 'number' && nav.activationStart > 0
            ? nav.activationStart
            : 0;
        result.ttfb_ms = Math.max(0, nav.responseStart - activationStart);
      }
    }

    const paintEntries = performance.getEntriesByType('paint') || [];
    for (const entry of paintEntries) {
      if (entry.name === 'first-contentful-paint' && typeof entry.startTime === 'number') {
        result.fcp_ms = entry.startTime;
      }
    }

    const resources = performance.getEntriesByType('resource') || [];
    let totalBytes = 0;
    let hasTransfer = false;
    for (const nav of navEntries) {
      if (typeof nav.transferSize === 'number') {
        totalBytes += nav.transferSize;
        hasTransfer = true;
      }
    }
    for (const res of resources) {
      if (typeof res.transferSize === 'number') {
        totalBytes += res.transferSize;
        hasTransfer = true;
      }
    }
    if (hasTransfer) {
      result.transfer_kb = totalBytes / 1024;
    }
  }

  const [lcpRes, lsRes, eventRes, firstInputRes] = await Promise.all([
    collectBuffered('largest-contentful-paint'),
    collectBuffered('layout-shift'),
    collectBuffered('event', { durationThreshold: 16 }),
    collectBuffered('first-input'),
  ]);

  const lcpEntries = lcpRes.entries;
  const lsEntries = lsRes.entries;
  const eventEntries = eventRes.entries;
  const firstInputEntries = firstInputRes.entries;

  if (lcpEntries.length > 0) {
    const last = lcpEntries[lcpEntries.length - 1];
    if (typeof last.startTime === 'number') {
      result.lcp_ms = last.startTime;
    }
  }

  // W3C CLS session window algorithm (max 5s window, max 1s gap between entries).
  if (lsRes.observed || lsEntries.length > 0) {
    const qualifying = lsEntries
      .filter((e) => e && !e.hadRecentInput && typeof e.value === 'number' && e.value > 0)
      .slice()
      .sort((a, b) => (typeof a.startTime === 'number' ? a.startTime : 0) - (typeof b.startTime === 'number' ? b.startTime : 0));

    let maxSessionValue = 0;
    let sessionValue = 0;
    let firstEntryTime = 0;
    let lastEntryTime = 0;

    for (const entry of qualifying) {
      const ts = typeof entry.startTime === 'number' ? entry.startTime : 0;
      if (
        sessionValue > 0 &&
        ts - lastEntryTime <= 1000 &&
        ts - firstEntryTime <= 5000
      ) {
        sessionValue += entry.value;
        lastEntryTime = ts;
      } else {
        sessionValue = entry.value;
        firstEntryTime = ts;
        lastEntryTime = ts;
      }
      if (sessionValue > maxSessionValue) {
        maxSessionValue = sessionValue;
      }
    }
    result.cls = maxSessionValue;
  }

  // W3C INP: group Event Timing entries by interactionId (max duration per interaction),
  // then select the p98 high-percentile interaction (ignoring 1 outlier per 50 interactions).
  const interactionsById = new Map();
  for (const entry of eventEntries) {
    if (entry && entry.interactionId && typeof entry.duration === 'number' && entry.duration >= 0) {
      const prev = interactionsById.get(entry.interactionId);
      if (prev === undefined || entry.duration > prev) {
        interactionsById.set(entry.interactionId, entry.duration);
      }
    }
  }

  let inpMs = null;
  if (interactionsById.size > 0) {
    const durationsDesc = Array.from(interactionsById.values()).sort((a, b) => b - a);
    const p98Idx = Math.min(durationsDesc.length - 1, Math.floor(durationsDesc.length / 50));
    inpMs = durationsDesc[p98Idx];
  } else if (firstInputEntries.length > 0) {
    const first = firstInputEntries[0];
    if (typeof first.duration === 'number' && first.duration >= 0) {
      inpMs = first.duration;
    } else if (typeof first.processingStart === 'number') {
      inpMs = Math.max(0, first.processingStart - first.startTime);
    }
  }
  result.inp_ms = inpMs;

  return result;
}
