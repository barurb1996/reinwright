"""100% local deterministic SPA Torture Test app for real Chromium E2E tests.

Serves self-contained HTML/CSS/JS views and API/SSE endpoints over a local
`ThreadingHTTPServer` bound to `127.0.0.1:0` (ephemeral port) covering:
- Portal modal over dense background DOM (>150 interactive elements) with backdrop occlusion.
- Scrollable `overflow: auto` and `overflow: hidden` containers (light + Shadow DOM)
  with clipped and offscreen controls.
- Open Shadow DOM controls (`<button>`, `<input>`, `<select>`), nested shadow hosts,
  and non-ARIA clickable `<div style="cursor: pointer">` elements without ancestor spam.
- Unnamed and nested `<iframe>`s (multiple unnamed `srcdoc` and URL iframes,
  plus an unnamed iframe nested inside another unnamed iframe) and same-origin
  iframe text deduplication.
- Repeatable rows/cards with identical "Edit" and "Delete" buttons both WITH
  `data-testid` and WITHOUT `data-testid` (distinguished only by row container/text).
- Ephemeral IDs (`:r1:`, `mui-98431`), dynamic badges/counters/timestamps rotating
  on every reload, `<input type="date">`, `<input type="number">`, disabled controls,
  hover/double-click/right-click targets, and HTML5/pointer drag-and-drop zone.
- Delayed SPA History API navigation (~300ms async `fetch` before rendering final DOM),
  real non-blocking SSE endpoint (`Content-Type: text/event-stream`), multi-tab popup
  link, deliberate silent HTTP 500 API endpoint, uncaught `pageerror` trigger, and
  mockable pricing API.
- Structured data page (labeled key-value cards, HTML table, Open Shadow DOM price card,
  complex line-item list/nested block, and unanchored ambiguous values) with optional
  query-parameter overrides to prove live DOM extraction never returns stale values.
"""

from __future__ import annotations

import html
import http.server
import json
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit


def _build_portal_modal_html(*, modal_open: bool = True) -> bytes:
    """Render >160 interactive background controls occluded by an end-of-body portal modal."""
    bg_buttons = "\n".join(
        f'    <button id="bg-item-{i:03d}" class="bg-btn" type="button" '
        f'onclick="window.__bgClicks.push(\'bg-item-{i:03d}\')">Background Action {i:03d}</button>'
        for i in range(1, 166)
    )
    modal_display = "flex" if modal_open else "none"
    backdrop_display = "block" if modal_open else "none"
    doc = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SPA Torture - Portal Modal</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: sans-serif; background: #f8fafc; color: #0f172a; }}
    #dense-grid {{
      display: grid;
      grid-template-columns: repeat(8, 1fr);
      gap: 4px;
      padding: 8px;
      width: 1280px;
    }}
    .bg-btn {{
      font-size: 11px;
      padding: 4px 6px;
      height: 28px;
      border: 1px solid #cbd5e1;
      background: #ffffff;
      color: #0f172a;
      cursor: pointer;
    }}
    #modal-backdrop {{
      display: {backdrop_display};
      position: fixed;
      inset: 0;
      z-index: 900;
      background: rgba(15, 23, 42, 0.72);
    }}
    #portal-modal {{
      display: {modal_display};
      position: fixed;
      inset: 0;
      z-index: 1000;
      align-items: center;
      justify-content: center;
      pointer-events: auto;
    }}
    .modal-card {{
      width: 460px;
      padding: 24px;
      border-radius: 10px;
      background: #ffffff;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35);
      display: flex;
      flex-direction: column;
      gap: 12px;
    }}
    .modal-actions {{ display: flex; gap: 10px; }}
  </style>
</head>
<body>
  <main id="dense-app">
    <div id="dense-grid">
{bg_buttons}
    </div>
  </main>

  <div id="modal-backdrop" aria-hidden="true"></div>
  <div id="portal-modal" role="dialog" aria-modal="true" aria-labelledby="portal-modal-title">
    <div class="modal-card">
      <h2 id="portal-modal-title">Confirm Deployment</h2>
      <p id="portal-status">pending</p>
      <label for="modal-note-input">Release Note</label>
      <input id="modal-note-input" type="text" placeholder="Enter release note">
      <div class="modal-actions">
        <button id="modal-confirm-btn" type="button">Confirm Portal Action</button>
        <button id="modal-close-btn" type="button">Close Modal</button>
      </div>
    </div>
  </div>

  <script>
    window.__bgClicks = [];
    window.__modalConfirmed = false;
    document.getElementById('modal-confirm-btn').addEventListener('click', () => {{
      window.__modalConfirmed = true;
      const note = document.getElementById('modal-note-input').value;
      document.getElementById('portal-status').textContent = 'confirmed:' + note;
    }});
    document.getElementById('modal-close-btn').addEventListener('click', () => {{
      document.getElementById('portal-modal').style.display = 'none';
      document.getElementById('modal-backdrop').style.display = 'none';
      document.getElementById('portal-status').textContent = 'closed';
    }});
  </script>
</body>
</html>
"""
    return doc.encode("utf-8")


_OVERFLOW_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SPA Torture - Overflow Clipping</title>
  <style>
    body { margin: 16px; font-family: sans-serif; background: #ffffff; color: #0f172a; }
    .container-row { display: flex; gap: 24px; align-items: flex-start; }
    #clipped-hidden-box {
      width: 280px;
      height: 80px;
      overflow: hidden;
      border: 2px solid #334155;
      padding: 8px;
      position: relative;
    }
    .hidden-spacer { height: 140px; }
    #scroll-auto-box {
      width: 280px;
      height: 120px;
      overflow: auto;
      border: 2px solid #2563eb;
      padding: 8px;
    }
    .scroll-row { margin-bottom: 10px; }
    button { padding: 6px 10px; }
  </style>
</head>
<body>
  <h1>Overflow Container Clipping</h1>
  <div class="container-row">
    <section>
      <h2>Overflow Hidden</h2>
      <div id="clipped-hidden-box">
        <button id="visible-in-hidden-box" type="button">Visible Hidden-Box Button</button>
        <div class="hidden-spacer"></div>
        <button id="clipped-hidden-btn" type="button">Clipped Hidden-Box Button</button>
      </div>
    </section>

    <section>
      <h2>Overflow Auto</h2>
      <div id="scroll-auto-box">
        <div class="scroll-row"><button id="scroll-item-1" type="button">Scroll Item 1</button></div>
        <div class="scroll-row"><button id="scroll-item-2" type="button">Scroll Item 2</button></div>
        <div class="scroll-row"><button id="scroll-item-3" type="button">Scroll Item 3</button></div>
        <div style="height: 360px;"></div>
        <div class="scroll-row"><button id="scroll-item-15" type="button">Scroll Item 15 Offscreen</button></div>
        <div class="scroll-row"><button id="scroll-item-20" type="button">Scroll Item 20 Offscreen</button></div>
      </div>
    </section>

    <section>
      <h2>Shadow Overflow Hidden</h2>
      <div id="shadow-overflow-host"></div>
    </section>
  </div>

  <script>
    const host = document.getElementById('shadow-overflow-host');
    const root = host.attachShadow({ mode: 'open' });
    root.innerHTML = `
      <style>
        .clip-wrap {
          width: 240px;
          height: 70px;
          overflow: hidden;
          border: 2px solid #7c3aed;
          padding: 8px;
        }
        .gap { height: 130px; }
      </style>
      <div class="clip-wrap">
        <button id="shadow-visible-btn" type="button">Shadow Visible Control</button>
        <div class="gap"></div>
        <button id="shadow-clipped-btn" type="button">Shadow Clipped Control</button>
      </div>
    `;
  </script>
</body>
</html>
"""


_SHADOW_DOM_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SPA Torture - Shadow DOM &amp; Non-ARIA Clickables</title>
  <style>
    body { margin: 20px; font-family: sans-serif; background: #ffffff; color: #0f172a; }
    section { margin-bottom: 20px; padding: 12px; border: 1px solid #cbd5e1; border-radius: 6px; }
    #cursor-wrapper {
      cursor: pointer;
      padding: 12px;
      border: 1px dashed #94a3b8;
      width: 320px;
    }
    .wrapper-inner { padding: 8px; }
    #clickable-tile {
      cursor: pointer;
      padding: 10px 14px;
      background: #dbeafe;
      border: 1px solid #2563eb;
      border-radius: 6px;
      display: inline-block;
    }
    #cursor-parent-with-button {
      cursor: pointer;
      padding: 12px;
      margin-top: 12px;
      border: 1px dashed #64748b;
      width: 320px;
    }
  </style>
</head>
<body>
  <h1>Shadow DOM &amp; Non-ARIA Clickables</h1>

  <section>
    <h2>Open Shadow Controls</h2>
    <div id="shadow-controls-host"></div>
  </section>

  <section>
    <h2>Nested Shadow Host</h2>
    <div id="outer-shadow-host"></div>
  </section>

  <section>
    <h2>Non-ARIA Clickables</h2>
    <p id="tile-status">tile:idle</p>
    <div id="cursor-wrapper">
      <div class="wrapper-inner">
        <div id="clickable-tile">Open Quick Tile</div>
      </div>
    </div>
    <div id="cursor-parent-with-button">
      <button id="real-child-btn" type="button">Real Child Button</button>
    </div>
  </section>

  <script>
    window.__shadowLog = [];

    const controlsHost = document.getElementById('shadow-controls-host');
    const controlsRoot = controlsHost.attachShadow({ mode: 'open' });
    controlsRoot.innerHTML = `
      <style>
        .row { display: flex; gap: 10px; align-items: center; margin-bottom: 8px; }
        button, input, select { padding: 6px 10px; font-size: 14px; }
      </style>
      <div class="row">
        <label for="shadow-input">Shadow Alias</label>
        <input id="shadow-input" type="text" placeholder="Shadow alias">
      </div>
      <div class="row">
        <label for="shadow-select">Shadow Plan</label>
        <select id="shadow-select">
          <option value="alpha">Alpha Plan</option>
          <option value="beta">Beta Plan</option>
          <option value="gamma">Gamma Plan</option>
        </select>
      </div>
      <div class="row">
        <button id="shadow-btn" type="button">Shadow Submit</button>
        <span id="shadow-status">shadow:idle</span>
      </div>
    `;
    const shadowInput = controlsRoot.getElementById('shadow-input');
    const shadowSelect = controlsRoot.getElementById('shadow-select');
    const shadowStatus = controlsRoot.getElementById('shadow-status');
    controlsRoot.getElementById('shadow-btn').addEventListener('click', () => {
      const msg = 'submitted:' + shadowInput.value + ':' + shadowSelect.value;
      shadowStatus.textContent = msg;
      window.__shadowLog.push(msg);
    });
    shadowSelect.addEventListener('change', () => {
      const msg = 'selected:' + shadowSelect.value;
      shadowStatus.textContent = msg;
      window.__shadowLog.push(msg);
    });

    const outerHost = document.getElementById('outer-shadow-host');
    const outerRoot = outerHost.attachShadow({ mode: 'open' });
    outerRoot.innerHTML = `
      <div id="inner-shadow-host"></div>
    `;
    const innerHost = outerRoot.getElementById('inner-shadow-host');
    const innerRoot = innerHost.attachShadow({ mode: 'open' });
    innerRoot.innerHTML = `
      <style>
        .nested-row { display: flex; gap: 10px; align-items: center; }
        button, select { padding: 6px 10px; font-size: 14px; }
      </style>
      <div class="nested-row">
        <button id="nested-shadow-btn" type="button">Nested Shadow Action</button>
        <select id="nested-shadow-select">
          <option value="tier1">Tier 1</option>
          <option value="tier2">Tier 2</option>
        </select>
        <span id="nested-shadow-status">nested:idle</span>
      </div>
    `;
    const nestedStatus = innerRoot.getElementById('nested-shadow-status');
    const nestedSelect = innerRoot.getElementById('nested-shadow-select');
    innerRoot.getElementById('nested-shadow-btn').addEventListener('click', () => {
      nestedStatus.textContent = 'nested:clicked:' + nestedSelect.value;
      window.__shadowLog.push('nested:clicked');
    });
    nestedSelect.addEventListener('change', () => {
      nestedStatus.textContent = 'nested:selected:' + nestedSelect.value;
      window.__shadowLog.push('nested:selected:' + nestedSelect.value);
    });

    document.getElementById('clickable-tile').addEventListener('click', (evt) => {
      evt.stopPropagation();
      document.getElementById('tile-status').textContent = 'tile:opened';
    });
    document.getElementById('real-child-btn').addEventListener('click', (evt) => {
      evt.stopPropagation();
      document.getElementById('tile-status').textContent = 'child-btn:clicked';
    });
  </script>
</body>
</html>
"""


_IFRAMES_HOST_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SPA Torture - Nested &amp; Unnamed Iframes</title>
  <style>
    body { margin: 16px; font-family: sans-serif; background: #ffffff; color: #0f172a; }
    .frame-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    iframe { border: 2px solid #475569; width: 100%; height: 150px; background: #f8fafc; }
  </style>
</head>
<body>
  <h1>Nested &amp; Unnamed Iframes</h1>
  <p id="iframe-event-log">events:none</p>
  <script>
    window.__iframeEvents = [];
    window.__recordIframeEvent = (msg) => {
      window.__iframeEvents.push(msg);
      document.getElementById('iframe-event-log').textContent = 'events:' + window.__iframeEvents.join(',');
    };
  </script>

  <div class="frame-grid">
    <!-- Unnamed srcdoc iframe #1 (no name, no id) -->
    <iframe
      title="Unnamed Srcdoc Alpha"
      srcdoc="<!doctype html><html><body style='margin:8px;font-family:sans-serif'><p>SRCDOC_ALPHA_UNIQUE_TEXT</p><button data-testid='srcdoc-a-btn' type='button' onclick='window.top.__recordIframeEvent(&quot;srcdoc-a&quot;)'>Srcdoc Alpha Action</button></body></html>"
    ></iframe>

    <!-- Unnamed srcdoc iframe #2 (no name, no id) -->
    <iframe
      title="Unnamed Srcdoc Beta"
      srcdoc="<!doctype html><html><body style='margin:8px;font-family:sans-serif'><p>SRCDOC_BETA_UNIQUE_TEXT</p><button data-testid='srcdoc-b-btn' type='button' onclick='window.top.__recordIframeEvent(&quot;srcdoc-b&quot;)'>Srcdoc Beta Action</button><select data-testid='srcdoc-b-select' onchange='window.top.__recordIframeEvent(&quot;select:&quot;+this.value)'><option value='s1'>Slot One</option><option value='s2'>Slot Two</option></select></body></html>"
    ></iframe>

    <!-- Unnamed outer iframe embedding an unnamed inner iframe -->
    <iframe title="Unnamed Outer Frame" src="/iframes/outer"></iframe>

    <!-- Same-origin iframe for text deduplication verification -->
    <iframe title="Dedup Frame" name="dedup-frame" src="/iframes/dedup"></iframe>
  </div>
</body>
</html>
"""

_IFRAME_OUTER_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Outer Unnamed Frame</title>
  <style>
    body { margin: 6px; font-family: sans-serif; }
    iframe { width: 100%; height: 95px; border: 1px solid #2563eb; }
  </style>
</head>
<body>
  <div>Outer Frame Wrapper</div>
  <iframe title="Unnamed Inner Frame" src="/iframes/inner"></iframe>
</body>
</html>
"""

_IFRAME_INNER_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Inner Unnamed Frame</title>
</head>
<body style="margin: 6px; font-family: sans-serif;">
  <div>DEEP_NESTED_FRAME_TEXT</div>
  <input
    data-testid="deep-nested-input"
    type="text"
    placeholder="Deep note"
    oninput="window.top.__recordIframeEvent('deep-input:' + this.value)"
  >
  <button
    data-testid="deep-nested-btn"
    type="button"
    onclick="window.top.__recordIframeEvent('deep-btn')"
  >Deep Nested Trigger</button>
</body>
</html>
"""

_IFRAME_DEDUP_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Dedup Frame</title>
</head>
<body style="margin: 8px; font-family: sans-serif;">
  <p>UNIQUE_SAME_ORIGIN_IFRAME_MARKER_7742</p>
  <button id="dedup-btn" type="button" onclick="window.top.__recordIframeEvent('dedup-btn')">
    Dedup Frame Button
  </button>
</body>
</html>
"""

_SCROLL_INNER_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SPA Torture - Inner Scroll Container</title>
  <style>
    html, body { margin: 0; padding: 0; width: 100%; height: 100%; overflow: hidden; font-family: sans-serif; }
    #inner-scroll {
      margin: 20px;
      width: 420px;
      height: 220px;
      overflow: auto;
      border: 2px solid #2563eb;
      padding: 12px;
    }
    .tall-spacer { height: 700px; }
  </style>
</head>
<body>
  <div id="inner-scroll">
    <p id="top-marker">Top Inner Item</p>
    <div class="tall-spacer"></div>
    <button id="bottom-inner-btn" type="button">Bottom Inner Button</button>
  </div>
</body>
</html>
"""

_WIDGET_STATES_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SPA Torture - Widget States &amp; Offscreen Input</title>
  <style>
    body { margin: 20px; font-family: sans-serif; }
    .row { margin: 10px 0; display: flex; gap: 10px; align-items: center; }
    .fold-spacer { height: 1100px; }
  </style>
</head>
<body>
  <h1>Widget States</h1>
  <div class="row">
    <label for="tos-unchecked">Accept Terms</label>
    <input id="tos-unchecked" type="checkbox">
  </div>
  <div class="row">
    <label for="news-checked">Newsletter</label>
    <input id="news-checked" type="checkbox" checked>
  </div>
  <div class="row">
    <button id="dark-switch" type="button" role="switch" aria-checked="true">Dark Mode</button>
    <button id="accordion-btn" type="button" aria-expanded="false">More Options</button>
    <button id="tab-selected" type="button" role="tab" aria-selected="true">Overview Tab</button>
    <button id="bold-toggle" type="button" aria-pressed="true">Bold Toggle</button>
  </div>
  <div class="row">
    <label for="req-email">Work Email</label>
    <input id="req-email" type="email" required placeholder="name@example.com">
    <label for="ro-code">Account Code</label>
    <input id="ro-code" type="text" readonly value="ACCT-42">
  </div>
  <div class="fold-spacer"></div>
  <div class="row">
    <label for="offscreen-coupon">Coupon Code</label>
    <input id="offscreen-coupon" type="text" placeholder="Enter coupon">
  </div>
</body>
</html>
"""


def _build_dense_with_iframe_html() -> bytes:
    btns = "\n".join(
        f'    <button id="main-dense-{i:03d}" type="button">Main {i:03d}</button>'
        for i in range(1, 131)
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SPA Torture - Dense Main + Visible Child Iframe</title>
  <style>
    body {{ margin: 8px; font-family: sans-serif; }}
    .grid {{ display: grid; grid-template-columns: repeat(10, 1fr); gap: 3px; width: 1240px; }}
    button {{ font-size: 10px; height: 22px; padding: 2px 4px; }}
    #visible-child-frame {{ width: 1240px; height: 220px; border: 2px solid #2563eb; margin-top: 6px; }}
  </style>
</head>
<body>
  <div class="grid">
{btns}
  </div>
  <iframe id="visible-child-frame" name="dense-child" src="/dense-with-iframe/child"></iframe>
</body>
</html>
""".encode()


def _build_dense_child_iframe_html() -> bytes:
    btns = "\n".join(
        f'    <button id="child-dense-{i:03d}" type="button">Child {i:03d}</button>'
        for i in range(1, 36)
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Dense Child Iframe</title>
  <style>
    body {{ margin: 6px; font-family: sans-serif; }}
    .grid {{ display: grid; grid-template-columns: repeat(7, 1fr); gap: 4px; }}
    button {{ font-size: 11px; height: 28px; }}
  </style>
</head>
<body>
  <div class="grid">
{btns}
  </div>
</body>
</html>
""".encode()


_REPEATABLE_ROWS_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SPA Torture - Repeatable Rows</title>
  <style>
    body { margin: 20px; font-family: sans-serif; background: #ffffff; color: #0f172a; }
    .columns { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; }
    ul { list-style: none; padding: 0; margin: 0; }
    li {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 10px 12px;
      margin-bottom: 8px;
      border: 1px solid #cbd5e1;
      border-radius: 6px;
    }
    .actions { display: flex; gap: 8px; }
    button { padding: 6px 10px; cursor: pointer; }
    #summary-panel { margin-top: 20px; padding: 12px; border: 1px solid #2563eb; border-radius: 6px; }
  </style>
</head>
<body>
  <h1>Repeatable Rows &amp; Cards</h1>
  <p id="row-action-log">action:none</p>

  <div class="columns">
    <section>
      <h2>Services (with data-testid)</h2>
      <ul id="testid-rows">
        <li data-testid="row-alpha">
          <span>Alpha Service</span>
          <span class="actions">
            <button type="button" data-testid="edit-alpha" onclick="recordRowAction('edited:Alpha Service')">Edit</button>
            <button type="button" data-testid="delete-alpha" onclick="recordRowAction('deleted:Alpha Service')">Delete</button>
          </span>
        </li>
        <li data-testid="row-beta">
          <span>Beta Service</span>
          <span class="actions">
            <button type="button" data-testid="edit-beta" onclick="recordRowAction('edited:Beta Service')">Edit</button>
            <button type="button" data-testid="delete-beta" onclick="recordRowAction('deleted:Beta Service')">Delete</button>
          </span>
        </li>
        <li data-testid="row-gamma">
          <span>Gamma Service</span>
          <span class="actions">
            <button type="button" data-testid="edit-gamma" onclick="recordRowAction('edited:Gamma Service')">Edit</button>
            <button type="button" data-testid="delete-gamma" onclick="recordRowAction('deleted:Gamma Service')">Delete</button>
          </span>
        </li>
      </ul>
    </section>

    <section>
      <h2>Invoices (without data-testid)</h2>
      <ul id="plain-rows">
        <li>
          <strong class="row-title">Invoice Alpha</strong>
          <span class="actions">
            <button type="button" onclick="recordRowAction('edited:Invoice Alpha')">Edit</button>
            <button type="button" onclick="recordRowAction('deleted:Invoice Alpha')">Delete</button>
          </span>
        </li>
        <li>
          <strong class="row-title">Invoice Beta</strong>
          <span class="actions">
            <button type="button" onclick="recordRowAction('edited:Invoice Beta')">Edit</button>
            <button type="button" onclick="recordRowAction('deleted:Invoice Beta')">Delete</button>
          </span>
        </li>
        <li>
          <strong class="row-title">Invoice Gamma</strong>
          <span class="actions">
            <button type="button" onclick="recordRowAction('edited:Invoice Gamma')">Edit</button>
            <button type="button" onclick="recordRowAction('deleted:Invoice Gamma')">Delete</button>
          </span>
        </li>
      </ul>
    </section>
  </div>

  <div id="ambiguous-actions" style="margin-top: 14px; display: flex; gap: 8px;">
    <button type="button" onclick="recordRowAction('removed:1')">Remove Item</button>
    <button type="button" onclick="recordRowAction('removed:2')">Remove Item</button>
    <button type="button" onclick="recordRowAction('removed:3')">Remove Item</button>
  </div>

  <div id="summary-panel">
    <button id="continue-summary-btn" data-testid="continue-summary" type="button">
      Continue to Summary
    </button>
  </div>

  <script>
    window.__rowActions = [];
    function recordRowAction(label) {
      window.__rowActions.push(label);
      document.getElementById('row-action-log').textContent = 'action:' + label;
    }
    document.getElementById('continue-summary-btn').addEventListener('click', () => {
      history.pushState({ done: true }, '', '/repeatable-rows/done');
      document.getElementById('summary-panel').innerHTML =
        '<h2 id="rows-done-heading">Rows Summary Complete</h2>' +
        '<p id="rows-final-action">' + document.getElementById('row-action-log').textContent + '</p>';
    });
  </script>
</body>
</html>
"""


def _build_forms_and_actions_html(reload_seq: int) -> bytes:
    """Render forms with rotating ephemeral IDs, dynamic badges, disabled controls, and DnD."""
    r_name_id = f":r{reload_seq * 10 + 1}:"
    r_save_id = f":r{reload_seq * 10 + 9}:"
    mui_date_id = f"mui-{98400 + reload_seq * 7}"
    mui_num_id = f"mui-{77100 + reload_seq * 11}"
    mui_sel_id = f"mui-{55200 + reload_seq * 13}"
    badge_count = 10 + reload_seq * 3
    dynamic_ts = f"2026-12-20T12:{reload_seq % 60:02d}:{(reload_seq * 7) % 60:02d}Z"

    doc = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SPA Torture - Forms, Ephemeral IDs &amp; Actions</title>
  <style>
    body {{ margin: 16px; font-family: sans-serif; background: #ffffff; color: #0f172a; }}
    .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }}
    section {{ padding: 12px; border: 1px solid #cbd5e1; border-radius: 6px; }}
    .field {{ margin-bottom: 10px; display: flex; gap: 8px; align-items: center; }}
    .field label {{ width: 130px; font-weight: 600; }}
    .interact-box {{
      display: inline-block;
      padding: 8px 14px;
      margin: 4px;
      border: 1px solid #334155;
      border-radius: 6px;
      background: #f1f5f9;
      cursor: pointer;
    }}
    .dnd-wrap {{ display: flex; gap: 24px; margin-top: 10px; align-items: center; }}
    #drag-source {{
      width: 140px;
      height: 54px;
      background: #2563eb;
      color: #ffffff;
      display: flex;
      align-items: center;
      justify-content: center;
      border-radius: 6px;
      cursor: grab;
      user-select: none;
    }}
    #drop-target {{
      width: 200px;
      height: 80px;
      border: 2px dashed #475569;
      display: flex;
      align-items: center;
      justify-content: center;
      border-radius: 6px;
      background: #f8fafc;
    }}
  </style>
</head>
<body>
  <header style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
    <h1>Forms &amp; Rich Interactions</h1>
    <div>
      <button id="alerts-badge-btn" type="button">Alerts ({badge_count})</button>
      <span id="live-timestamp">Updated {dynamic_ts}</span>
    </div>
  </header>

  <div class="grid">
    <section>
      <h2>Order Form (Ephemeral IDs)</h2>
      <p id="form-result">order:idle</p>
      <form id="order-form" onsubmit="event.preventDefault();">
        <div class="field">
          <label for="{r_name_id}">Customer Name</label>
          <input id="{r_name_id}" name="customer_name" type="text" placeholder="Customer Name">
        </div>
        <div class="field">
          <label for="{mui_date_id}">Start Date</label>
          <input id="{mui_date_id}" name="start_date" type="date">
        </div>
        <div class="field">
          <label for="{mui_num_id}">Quantity</label>
          <input id="{mui_num_id}" name="quantity" type="number" min="1" max="99" value="1">
        </div>
        <div class="field">
          <label for="{mui_sel_id}">Priority</label>
          <select id="{mui_sel_id}" name="priority">
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
          </select>
        </div>
        <div class="field">
          <button id="{r_save_id}" type="button" data-action="save-order">Save Order</button>
        </div>
      </form>

      <h3>Disabled Controls</h3>
      <div class="field">
        <button id="disabled-submit-btn" type="button" disabled>Locked Submit</button>
        <input id="disabled-input" type="text" value="readonly-seed" disabled aria-label="Locked Input">
        <select id="disabled-select" disabled aria-label="Locked Select">
          <option value="a">Option A</option>
          <option value="b">Option B</option>
        </select>
      </div>
    </section>

    <section>
      <h2>Pointer, Mouse &amp; Drag-and-Drop</h2>
      <div>
        <button id="hover-target" class="interact-box" type="button">Hover Zone</button>
        <span id="hover-state">hover:idle</span>
      </div>
      <div>
        <button id="dblclick-target" class="interact-box" type="button">Double Click Zone</button>
        <span id="dblclick-state">dblclick:idle</span>
      </div>
      <div>
        <button id="rightclick-target" class="interact-box" type="button">Right Click Zone</button>
        <span id="rightclick-state">rightclick:idle</span>
      </div>

      <h3>HTML5 / Pointer Drag-and-Drop</h3>
      <p id="dnd-state">dnd:idle</p>
      <div class="dnd-wrap">
        <div id="drag-source" draggable="true" role="button" tabindex="0">Drag Card</div>
        <div id="drop-target" role="button" tabindex="0" aria-label="Drop Target Zone">Drop Target</div>
      </div>
    </section>
  </div>

  <script>
    window.__dndMoveCount = 0;
    window.__dndDropped = false;
    window.__disabledClicked = false;

    document.getElementById('disabled-submit-btn').addEventListener('click', () => {{
      window.__disabledClicked = true;
    }});

    document.querySelector('[data-action="save-order"]').addEventListener('click', () => {{
      const nameVal = document.querySelector('input[name="customer_name"]').value;
      const dateVal = document.querySelector('input[name="start_date"]').value;
      const qtyVal = document.querySelector('input[name="quantity"]').value;
      const prioVal = document.querySelector('select[name="priority"]').value;
      document.getElementById('form-result').textContent =
        'order:' + nameVal + '|' + dateVal + '|' + qtyVal + '|' + prioVal;
      history.pushState({{ submitted: true }}, '', '/forms-and-actions/submitted');
    }});

    document.getElementById('hover-target').addEventListener('mouseenter', () => {{
      document.getElementById('hover-state').textContent = 'hover:active';
    }});
    document.getElementById('dblclick-target').addEventListener('dblclick', () => {{
      document.getElementById('dblclick-state').textContent = 'dblclick:active';
    }});
    document.getElementById('rightclick-target').addEventListener('contextmenu', (evt) => {{
      evt.preventDefault();
      document.getElementById('rightclick-state').textContent = 'rightclick:active';
    }});

    let dragging = false;
    const src = document.getElementById('drag-source');
    const dst = document.getElementById('drop-target');

    src.addEventListener('mousedown', () => {{
      dragging = true;
      window.__dndMoveCount = 0;
    }});
    src.addEventListener('dragstart', (evt) => {{
      dragging = true;
      if (evt.dataTransfer) {{
        evt.dataTransfer.setData('text/plain', 'drag-card');
      }}
    }});
    document.addEventListener('mousemove', () => {{
      if (dragging) {{
        window.__dndMoveCount += 1;
      }}
    }});
    dst.addEventListener('dragover', (evt) => {{
      evt.preventDefault();
      window.__dndMoveCount += 1;
    }});
    dst.addEventListener('drop', (evt) => {{
      evt.preventDefault();
      dragging = false;
      window.__dndDropped = true;
      document.getElementById('dnd-state').textContent = 'dnd:dropped';
    }});
  </script>
</body>
</html>
"""
    return doc.encode("utf-8")


_SPA_ROUTER_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SPA Torture - Delayed Router</title>
  <style>
    body { margin: 20px; font-family: sans-serif; background: #ffffff; color: #0f172a; }
    nav { display: flex; gap: 10px; margin-bottom: 16px; }
    button { padding: 8px 14px; cursor: pointer; }
    #spa-view { padding: 16px; border: 1px solid #cbd5e1; border-radius: 8px; min-height: 180px; }
  </style>
</head>
<body>
  <h1>Delayed History API SPA</h1>
  <nav>
    <button id="nav-home-btn" data-testid="nav-home" type="button">Home View</button>
    <button id="nav-tasks-btn" data-testid="nav-tasks" type="button">Tasks View</button>
    <button id="nav-review-btn" data-testid="nav-review" type="button">Review View</button>
  </nav>

  <main id="spa-view">
    <h2 id="view-heading">SPA Home</h2>
    <p id="view-body">Initial synchronous landing view.</p>
    <button id="start-tasks-btn" data-testid="start-tasks" type="button">Open Async Tasks</button>
  </main>

  <script>
    window.__spaLoading = false;
    window.__spaCurrentView = 'home';

    async function navigateSpa(viewName) {
      window.__spaLoading = true;
      const path = viewName === 'home' ? '/spa' : '/spa/' + viewName;
      history.pushState({ view: viewName }, '', path);
      const container = document.getElementById('spa-view');
      container.innerHTML = '<p id="spa-spinner">Loading ' + viewName + '...</p>';

      const res = await fetch('/api/spa-view/' + viewName, { cache: 'no-store' });
      const data = await res.json();
      window.__spaCurrentView = viewName;
      window.__spaLoading = false;

      if (viewName === 'tasks') {
        container.innerHTML =
          '<h2 id="view-heading">' + data.heading + '</h2>' +
          '<p id="view-body">' + data.body + '</p>' +
          '<input id="spa-task-input" data-testid="spa-task-input" type="text" placeholder="Task title">' +
          '<button id="proceed-review-btn" data-testid="proceed-review" type="button">Proceed to Review</button>';
        document.getElementById('proceed-review-btn').addEventListener('click', () => {
          window.__savedTask = document.getElementById('spa-task-input').value;
          navigateSpa('review');
        });
      } else if (viewName === 'review') {
        const task = window.__savedTask || 'none';
        container.innerHTML =
          '<h2 id="view-heading">' + data.heading + '</h2>' +
          '<p id="view-body">' + data.body + ' (task=' + task + ')</p>' +
          '<button id="confirm-spa-btn" data-testid="confirm-spa" type="button">Finalize SPA Flow</button>';
        document.getElementById('confirm-spa-btn').addEventListener('click', () => {
          history.pushState({ view: 'confirmed' }, '', '/spa/confirmed');
          container.innerHTML = '<h2 id="view-heading">SPA Confirmed</h2><p id="view-body">All done.</p>';
        });
      } else {
        container.innerHTML =
          '<h2 id="view-heading">' + data.heading + '</h2>' +
          '<p id="view-body">' + data.body + '</p>' +
          '<button id="start-tasks-btn" data-testid="start-tasks" type="button">Open Async Tasks</button>';
        document.getElementById('start-tasks-btn').addEventListener('click', () => navigateSpa('tasks'));
      }
    }

    document.getElementById('nav-home-btn').addEventListener('click', () => navigateSpa('home'));
    document.getElementById('nav-tasks-btn').addEventListener('click', () => navigateSpa('tasks'));
    document.getElementById('nav-review-btn').addEventListener('click', () => navigateSpa('review'));
    document.getElementById('start-tasks-btn').addEventListener('click', () => navigateSpa('tasks'));
  </script>
</body>
</html>
"""


_REALTIME_AND_ERRORS_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SPA Torture - SSE, Multi-Tab &amp; Silent Errors</title>
  <style>
    body { margin: 20px; font-family: sans-serif; background: #ffffff; color: #0f172a; }
    section { margin-bottom: 16px; padding: 12px; border: 1px solid #cbd5e1; border-radius: 6px; }
    button, a { padding: 8px 12px; margin-right: 10px; }
  </style>
</head>
<body>
  <h1>Realtime SSE, Multi-Tab &amp; Silent Failure Probes</h1>

  <section>
    <h2>Live SSE Stream</h2>
    <p id="sse-count">sse:0</p>
    <p id="ping-status">ping:idle</p>
    <button id="sse-ping-btn" data-testid="sse-ping" type="button">Ping Server While SSE Open</button>
  </section>

  <section>
    <h2>Multi-Tab Popup</h2>
    <a id="open-popup-link" data-testid="open-popup-link" href="/popup-target" target="_blank" rel="noopener">
      Open Detail Tab
    </a>
  </section>

  <section>
    <h2>Silent Failure &amp; Mockable APIs</h2>
    <p id="silent-ui-status">ready</p>
    <p id="pricing-status">pricing:idle</p>
    <button id="trigger-500-btn" type="button">Trigger Silent HTTP 500</button>
    <button id="trigger-pageerror-btn" type="button">Trigger Uncaught PageError</button>
    <button id="fetch-pricing-btn" type="button">Load Pricing</button>
  </section>

  <script>
    window.__sseEvents = [];
    window.__sseSource = new EventSource('/api/sse');
    window.__sseSource.addEventListener('tick', (evt) => {
      const payload = JSON.parse(evt.data);
      window.__sseEvents.push(payload);
      document.getElementById('sse-count').textContent = 'sse:' + window.__sseEvents.length;
    });

    document.getElementById('sse-ping-btn').addEventListener('click', async () => {
      const res = await fetch('/api/ping', { cache: 'no-store' });
      const data = await res.json();
      document.getElementById('ping-status').textContent = 'ping:' + data.pong;
    });

    window.__silent500Done = false;
    document.getElementById('trigger-500-btn').addEventListener('click', async () => {
      const res = await fetch('/api/silent-500', { cache: 'no-store' });
      await res.text();
      // Optimistically render green UI despite HTTP 500 to test Zero-Trust bridge detection!
      document.getElementById('silent-ui-status').textContent = 'Saved (optimistic)';
      window.__silent500Done = true;
    });

    window.__pageErrorFired = false;
    document.getElementById('trigger-pageerror-btn').addEventListener('click', () => {
      setTimeout(() => {
        window.__pageErrorFired = true;
        throw new Error('Torture SPA uncaught runtime exception');
      }, 15);
    });

    document.getElementById('fetch-pricing-btn').addEventListener('click', async () => {
      const res = await fetch('/api/pricing', { cache: 'no-store' });
      const data = await res.json();
      document.getElementById('pricing-status').textContent =
        'pricing:' + res.status + ':' + (data.plan || data.error || 'unknown') + ':' + (data.price ?? '');
    });
  </script>
</body>
</html>
"""

_POPUP_TARGET_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SPA Torture - Secondary Tab</title>
</head>
<body style="margin: 20px; font-family: sans-serif;">
  <h1 id="popup-heading">Secondary Tab Workspace</h1>
  <p id="popup-status">tab:ready</p>
  <button id="popup-confirm-btn" data-testid="popup-confirm" type="button">Confirm In Tab</button>
  <script>
    document.getElementById('popup-confirm-btn').addEventListener('click', () => {
      document.getElementById('popup-status').textContent = 'tab:confirmed';
    });
  </script>
</body>
</html>
"""


def _build_structured_data_html(
    query: dict[str, list[str]],
    defaults: dict[str, str] | None = None,
) -> bytes:
    """Render structured key-value cards, table, Shadow DOM price card, and complex block."""
    base = defaults or {}
    order_id = html.escape((query.get("order") or [base.get("order", "ORD-9042")])[0])
    customer = html.escape((query.get("customer") or [base.get("customer", "Ada Lovelace")])[0])
    status = html.escape((query.get("status") or [base.get("status", "Processing")])[0])
    total = html.escape((query.get("total") or [base.get("total", "49.99")])[0])
    active_users = html.escape((query.get("users") or [base.get("users", "1,250")])[0])
    shadow_price = html.escape((query.get("shadow_price") or [base.get("shadow_price", "79.00")])[0])

    doc = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SPA Torture - Structured Data</title>
  <style>
    body {{ margin: 20px; font-family: sans-serif; background: #ffffff; color: #0f172a; }}
    .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }}
    section {{ padding: 14px; border: 1px solid #cbd5e1; border-radius: 8px; }}
    dl {{ display: grid; grid-template-columns: 150px 1fr; row-gap: 6px; margin: 0; }}
    dt {{ font-weight: 700; color: #334155; }}
    dd {{ margin: 0; }}
    table {{ border-collapse: collapse; width: 100%; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 6px 10px; text-align: left; }}
  </style>
</head>
<body>
  <h1>Structured Data Extraction Fixture</h1>
  <div class="grid">
    <section id="order-summary-card">
      <h2>Order Summary</h2>
      <dl>
        <dt>Order ID</dt>
        <dd data-testid="order-id">{order_id}</dd>
        <dt>Customer Name</dt>
        <dd data-testid="customer-name">{customer}</dd>
        <dt>Order Status</dt>
        <dd data-testid="order-status">{status}</dd>
        <dt>Total Amount</dt>
        <dd data-testid="order-total">${total}</dd>
      </dl>
    </section>

    <section id="metrics-card">
      <h2>Service Metrics</h2>
      <table id="metrics-table">
        <thead>
          <tr><th>Metric</th><th>Value</th></tr>
        </thead>
        <tbody>
          <tr><th>Active Users</th><td data-testid="metric-users">{active_users}</td></tr>
          <tr><th>Uptime</th><td data-testid="metric-uptime">99.95%</td></tr>
        </tbody>
      </table>
    </section>

    <section id="shadow-price-section">
      <h2>Shadow DOM Price Card</h2>
      <div id="shadow-price-host"></div>
    </section>

    <section id="complex-block">
      <h2>Line Items &amp; Ambiguous Values</h2>
      <div id="line-items-list">
        <article class="line-item"><h3>Widget Alpha</h3><p>Qty: 2 — $19.99</p></article>
        <article class="line-item"><h3>Widget Beta</h3><p>Qty: 1 — $10.01</p></article>
      </div>
      <div id="unanchored-values">
        <span>42</span>
        <span>42</span>
        <span>42</span>
      </div>
    </section>
  </div>

  <script>
    const host = document.getElementById('shadow-price-host');
    const root = host.attachShadow({{ mode: 'open' }});
    root.innerHTML = `
      <div class="price-card">
        <div class="price-label">Pro Plan Price</div>
        <div class="price-value" data-testid="shadow-price">${shadow_price}</div>
      </div>
    `;
  </script>
</body>
</html>
"""
    return doc.encode("utf-8")


class SPATortureServer(http.server.ThreadingHTTPServer):
    """Local threaded HTTP server for the SPA Torture Test app."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int] = ("127.0.0.1", 0)) -> None:
        self.shutdown_event = threading.Event()
        self._counter_lock = threading.Lock()
        self._forms_reload_seq = 0
        self._structured_data_state: dict[str, str] = {}
        super().__init__(server_address, _SPATortureHandler)

    def next_forms_reload_seq(self) -> int:
        with self._counter_lock:
            self._forms_reload_seq += 1
            return self._forms_reload_seq

    def update_structured_data_state(self, updates: dict[str, str]) -> dict[str, str]:
        with self._counter_lock:
            if updates.get("reset") == "1":
                self._structured_data_state.clear()
            else:
                for key, val in updates.items():
                    self._structured_data_state[key] = val
            return dict(self._structured_data_state)

    def get_structured_data_state(self) -> dict[str, str]:
        with self._counter_lock:
            return dict(self._structured_data_state)


class _SPATortureHandler(http.server.BaseHTTPRequestHandler):
    """Deterministic HTTP handler serving all SPA Torture Test routes and APIs."""

    protocol_version = "HTTP/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", body)

    def _serve_sse(self) -> None:
        server = self.server
        assert isinstance(server, SPATortureServer)

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()

        seq = 1
        try:
            while not server.shutdown_event.is_set():
                frame = (
                    f'id: {seq}\nevent: tick\ndata: {{"seq":{seq},"status":"live"}}\n\n'
                ).encode()
                self.wfile.write(frame)
                self.wfile.flush()
                seq += 1
                if server.shutdown_event.wait(timeout=0.15):
                    break
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return

    def do_GET(self) -> None:
        server = self.server
        assert isinstance(server, SPATortureServer)

        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return

        if path in ("/", "/spa", "/spa/tasks", "/spa/review", "/spa/confirmed"):
            self._send_bytes(200, "text/html; charset=utf-8", _SPA_ROUTER_HTML)
            return

        if path == "/portal-modal":
            modal_closed = (query.get("modal") or ["open"])[0] == "closed"
            self._send_bytes(
                200,
                "text/html; charset=utf-8",
                _build_portal_modal_html(modal_open=not modal_closed),
            )
            return

        if path == "/overflow":
            self._send_bytes(200, "text/html; charset=utf-8", _OVERFLOW_HTML)
            return

        if path == "/shadow-dom":
            self._send_bytes(200, "text/html; charset=utf-8", _SHADOW_DOM_HTML)
            return

        if path == "/iframes":
            self._send_bytes(200, "text/html; charset=utf-8", _IFRAMES_HOST_HTML)
            return

        if path == "/iframes/outer":
            self._send_bytes(200, "text/html; charset=utf-8", _IFRAME_OUTER_HTML)
            return

        if path == "/iframes/inner":
            self._send_bytes(200, "text/html; charset=utf-8", _IFRAME_INNER_HTML)
            return

        if path == "/iframes/dedup":
            self._send_bytes(200, "text/html; charset=utf-8", _IFRAME_DEDUP_HTML)
            return

        if path in ("/repeatable-rows", "/repeatable-rows/done"):
            self._send_bytes(200, "text/html; charset=utf-8", _REPEATABLE_ROWS_HTML)
            return

        if path in ("/forms-and-actions", "/forms-and-actions/submitted"):
            seq = server.next_forms_reload_seq()
            self._send_bytes(
                200,
                "text/html; charset=utf-8",
                _build_forms_and_actions_html(seq),
            )
            return

        if path == "/realtime-and-errors":
            self._send_bytes(200, "text/html; charset=utf-8", _REALTIME_AND_ERRORS_HTML)
            return

        if path == "/popup-target":
            self._send_bytes(200, "text/html; charset=utf-8", _POPUP_TARGET_HTML)
            return

        if path == "/structured-data":
            self._send_bytes(
                200,
                "text/html; charset=utf-8",
                _build_structured_data_html(query, server.get_structured_data_state()),
            )
            return

        if path == "/api/set-structured-data":
            updates = {k: v[0] for k, v in query.items() if v}
            state = server.update_structured_data_state(updates)
            self._send_json(200, {"ok": True, "state": state})
            return

        if path.startswith("/api/spa-view/"):
            view_name = path.rsplit("/", 1)[-1]
            # Deterministic ~300ms async server delay to test SPA settling.
            time.sleep(0.30)
            views = {
                "home": {"heading": "SPA Home", "body": "Async home payload loaded."},
                "tasks": {"heading": "Async Tasks Loaded", "body": "Ready to create task."},
                "review": {"heading": "Async Review Ready", "body": "Final review payload."},
            }
            payload = views.get(view_name, {"heading": "Unknown View", "body": view_name})
            self._send_json(200, payload)
            return

        if path == "/api/sse":
            self._serve_sse()
            return

        if path == "/api/ping":
            self._send_json(200, {"pong": "ok"})
            return

        if path == "/api/silent-500":
            self._send_json(500, {"error": "silent backend failure", "code": "E_DB_500"})
            return

        if path == "/api/pricing":
            self._send_json(200, {"plan": "Starter", "price": 19})
            return

        if path == "/scroll-inner":
            self._send_bytes(200, "text/html; charset=utf-8", _SCROLL_INNER_HTML)
            return

        if path == "/widget-states":
            self._send_bytes(200, "text/html; charset=utf-8", _WIDGET_STATES_HTML)
            return

        if path == "/dense-with-iframe":
            self._send_bytes(200, "text/html; charset=utf-8", _build_dense_with_iframe_html())
            return

        if path == "/dense-with-iframe/child":
            self._send_bytes(200, "text/html; charset=utf-8", _build_dense_child_iframe_html())
            return

        self._send_bytes(404, "text/plain; charset=utf-8", b"Not Found")


def start_spa_torture_server() -> tuple[SPATortureServer, threading.Thread, str]:
    """Start the local SPA Torture Test server on `127.0.0.1:0` and return `(server, thread, base_url)`."""
    server = SPATortureServer(("127.0.0.1", 0))
    host, port = server.server_address[:2]
    host_str = host.decode("ascii") if isinstance(host, bytes) else str(host)
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.05},
        name="reinwright-spa-torture-http",
        daemon=True,
    )
    thread.start()
    return server, thread, f"http://{host_str}:{port}"


def stop_spa_torture_server(server: SPATortureServer, thread: threading.Thread) -> None:
    """Cleanly shut down the SPA Torture Test server, unblocking any open SSE handlers."""
    server.shutdown_event.set()
    server.shutdown()
    server.server_close()
    thread.join(timeout=3.0)
