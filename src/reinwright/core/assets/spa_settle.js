() => {
  if (window.__rwSpaTrackerInstalled) return true;
  window.__rwSpaTrackerInstalled = true;
  window.__rwInflightCount = 0;

  const MAX_INFLIGHT_TRACK_MS = 1500;

  const hasEventStreamAccept = (headers) => {
    if (!headers) return false;
    try {
      if (typeof headers.get === 'function') {
        return String(headers.get('accept') || '').toLowerCase().includes('text/event-stream');
      }
      if (Array.isArray(headers)) {
        for (const pair of headers) {
          if (
            Array.isArray(pair) &&
            pair.length >= 2 &&
            String(pair[0] || '').toLowerCase() === 'accept' &&
            String(pair[1] || '').toLowerCase().includes('text/event-stream')
          ) {
            return true;
          }
        }
        return false;
      }
      if (typeof headers === 'object') {
        for (const [k, v] of Object.entries(headers)) {
          if (
            String(k).toLowerCase() === 'accept' &&
            String(v || '').toLowerCase().includes('text/event-stream')
          ) {
            return true;
          }
        }
      }
    } catch (e) {}
    return false;
  };

  const trackInflight = () => {
    window.__rwInflightCount += 1;
    let released = false;
    let expireTimer = null;
    const done = () => {
      if (released) return;
      released = true;
      if (expireTimer !== null) {
        clearTimeout(expireTimer);
        expireTimer = null;
      }
      window.__rwInflightCount = Math.max(0, Number(window.__rwInflightCount || 0) - 1);
    };
    expireTimer = setTimeout(done, MAX_INFLIGHT_TRACK_MS);
    return done;
  };

  const origFetch = typeof window.fetch === 'function' ? window.fetch.bind(window) : null;
  if (origFetch) {
    window.fetch = function (...args) {
      const input = args[0];
      const init = args[1];
      const isSse =
        (init && hasEventStreamAccept(init.headers)) ||
        (input && typeof input === 'object' && hasEventStreamAccept(input.headers));
      if (isSse) return origFetch(...args);
      const done = trackInflight();
      try {
        const p = origFetch(...args);
        if (p && typeof p.then === 'function') {
          p.then(done, done);
          return p;
        }
        done();
        return p;
      } catch (err) {
        done();
        throw err;
      }
    };
  }

  if (typeof XMLHttpRequest !== 'undefined' && XMLHttpRequest.prototype) {
    const origSetHeader = XMLHttpRequest.prototype.setRequestHeader;
    if (typeof origSetHeader === 'function') {
      XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
        try {
          if (
            String(name || '').toLowerCase() === 'accept' &&
            String(value || '').toLowerCase().includes('text/event-stream')
          ) {
            this.__rwIsSseXhr = true;
          }
        } catch (e) {}
        return origSetHeader.apply(this, arguments);
      };
    }
    const origSend = XMLHttpRequest.prototype.send;
    if (typeof origSend === 'function') {
      XMLHttpRequest.prototype.send = function (...args) {
        if (this.__rwIsSseXhr) {
          return origSend.apply(this, args);
        }
        const done = trackInflight();
        try {
          this.addEventListener('loadend', done, { once: true });
          return origSend.apply(this, args);
        } catch (err) {
          done();
          throw err;
        }
      };
    }
  }
  return true;
}
/* __SPA_SETTLE_SPLIT__ */
(opts) => new Promise((resolve) => {
  const quietMs = Math.max(10, Number((opts && opts.quietMs) || 40));
  const maxWaitMs = Math.max(quietMs, Math.min(1500, Number((opts && opts.maxWaitMs) || 1200)));
  const start = Date.now();
  let settled = false;
  let observer = null;
  let quietTimer = null;
  let hardTimer = null;
  let pollTimer = null;
  let rafCount = 0;

  const finish = (reason) => {
    if (settled) return;
    settled = true;
    if (quietTimer) clearTimeout(quietTimer);
    if (hardTimer) clearTimeout(hardTimer);
    if (pollTimer) clearTimeout(pollTimer);
    if (observer) {
      try { observer.disconnect(); } catch (e) {}
    }
    resolve({ settled: true, reason, elapsedMs: Date.now() - start });
  };

  const isBusy = () => {
    if (document.readyState === 'loading') return true;
    return Number(window.__rwInflightCount || 0) > 0;
  };

  const scheduleQuietCheck = () => {
    if (settled) return;
    if (quietTimer) clearTimeout(quietTimer);
    quietTimer = setTimeout(() => {
      quietTimer = null;
      if (settled) return;
      if (isBusy() || rafCount < 2) {
        scheduleQuietCheck();
        return;
      }
      finish('quiet');
    }, quietMs);
  };

  hardTimer = setTimeout(() => finish('timeout'), maxWaitMs);

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      if (!settled) scheduleQuietCheck();
    }, { once: true });
  }

  const root = document.documentElement || document.body;
  if (root && typeof MutationObserver !== 'undefined') {
    try {
      observer = new MutationObserver(() => {
        if (!settled) scheduleQuietCheck();
      });
      observer.observe(root, {
        childList: true,
        subtree: true,
        attributes: true,
        characterData: true,
      });
    } catch (e) {}
  }

  const stepRaf = () => {
    if (settled) return;
    rafCount += 1;
    if (rafCount < 2 && typeof requestAnimationFrame === 'function') {
      requestAnimationFrame(stepRaf);
    } else {
      rafCount = Math.max(rafCount, 2);
      if (!quietTimer) scheduleQuietCheck();
    }
  };
  if (typeof requestAnimationFrame === 'function') {
    requestAnimationFrame(stepRaf);
  } else {
    rafCount = 2;
  }

  const pollBusy = () => {
    if (settled) return;
    if (isBusy()) {
      pollTimer = setTimeout(pollBusy, 25);
    } else if (rafCount >= 2 && !quietTimer) {
      scheduleQuietCheck();
    }
  };
  if (isBusy()) {
    pollTimer = setTimeout(pollBusy, 25);
  } else {
    scheduleQuietCheck();
  }
})
