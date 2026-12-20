"""Deterministic local HTTP server and headless Chromium fixtures for browser E2E tests."""

from __future__ import annotations

import base64
import http.server
import json
import threading
import time
from collections.abc import Generator
from typing import Any
from urllib.parse import urlsplit

import pytest
from playwright.sync_api import Browser, BrowserContext, Page, sync_playwright

from tests.browser_e2e.spa_torture_app import (
    start_spa_torture_server,
    stop_spa_torture_server,
)

# 1x1 opaque dark-blue PNG so <img> elements load cleanly with zero 404 errors.
_TINY_PNG_BYTES: bytes = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)

_HERO_SVG_BYTES: bytes = (
    b'<svg xmlns="http://www.w3.org/2000/svg" width="640" height="320" viewBox="0 0 640 320">'
    b'<rect width="640" height="320" fill="#1d4ed8"/>'
    b'<text x="320" y="170" font-size="36" fill="#ffffff" text-anchor="middle">'
    b"Reinwright Vitals Hero"
    b"</text></svg>"
)


def pytest_configure(config: pytest.Config) -> None:
    """Register the `browser` marker so pytest runs without unknown-marker warnings."""
    config.addinivalue_line(
        "markers",
        "browser: real headless Chromium browser integration tests",
    )


_A11Y_DEFECTS_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>A11y Defect Fixture</title>
  <style>
    body {
      background-color: #ffffff;
      color: #111827;
      font-family: sans-serif;
      margin: 16px;
    }
    #low-contrast-text {
      color: #cccccc;
      background-color: #ffffff;
      font-size: 16px;
    }
  </style>
</head>
<body>
  <h1>Accessibility Defect Fixture</h1>

  <!-- 1. img-alt violation in light DOM -->
  <img id="missing-alt-img" src="/pixel.png" width="64" height="64">

  <!-- 2. color-contrast violation in light DOM -->
  <p id="low-contrast-text">Extremely faint low contrast paragraph text.</p>

  <!-- 3. aria-hidden-focus violation -->
  <div id="hidden-wrapper" aria-hidden="true">
    <button id="hidden-focus-btn" type="button">Focusable Inside Aria Hidden</button>
  </div>

  <!-- 4. Open Shadow DOM containing accessibility defects -->
  <div id="shadow-host"></div>

  <!-- 5. Same-origin iframe containing accessibility defects -->
  <iframe
    id="child-a11y-frame"
    name="child-a11y-frame"
    title="Embedded Accessibility Frame"
    src="/a11y-iframe-child"
    width="420"
    height="180"
  ></iframe>

  <script>
    const host = document.getElementById('shadow-host');
    const root = host.attachShadow({ mode: 'open' });
    root.innerHTML = `
      <style>
        .shadow-faint {
          color: #d4d4d4;
          background-color: #ffffff;
          font-size: 15px;
        }
        #shadow-empty-btn {
          width: 48px;
          height: 28px;
        }
      </style>
      <img id="shadow-missing-alt" src="/pixel.png" width="40" height="40">
      <button id="shadow-empty-btn" type="button"></button>
      <p id="shadow-low-contrast" class="shadow-faint">Faint shadow text</p>
    `;
  </script>
</body>
</html>
"""

_A11Y_IFRAME_CHILD_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Child Frame Defects</title>
  <style>
    body {
      background-color: #ffffff;
      color: #111827;
      margin: 8px;
    }
    #iframe-low-contrast {
      color: #d1d5db;
      background-color: #ffffff;
      font-size: 14px;
    }
    #iframe-empty-btn {
      width: 44px;
      height: 24px;
    }
  </style>
</head>
<body>
  <img id="iframe-missing-alt" src="/pixel.png" width="40" height="40">
  <button id="iframe-empty-btn" type="button"></button>
  <p id="iframe-low-contrast">Low contrast iframe text</p>
</body>
</html>
"""

_A11Y_CLEAN_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Clean Accessible Fixture</title>
  <style>
    body {
      background-color: #ffffff;
      color: #111827;
      font-family: sans-serif;
      margin: 16px;
    }
    button {
      background-color: #111827;
      color: #ffffff;
      padding: 8px 16px;
    }
  </style>
</head>
<body>
  <main>
    <h1>Accessible Page</h1>
    <h2>Summary</h2>
    <img id="hero-img" src="/pixel.png" width="64" height="64" alt="Company logo">
    <p>High contrast readable text on a white background.</p>
    <label for="clean-name">Full Name</label>
    <input id="clean-name" type="text" name="full_name">
    <button type="button">Continue</button>
    <a href="/a11y-clean">Reload clean page</a>
  </main>
</body>
</html>
"""

_VITALS_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Deterministic Web Vitals Fixture</title>
  <style>
    body {
      margin: 0;
      font-family: sans-serif;
      background: #ffffff;
      color: #0f172a;
    }
    #hero-section {
      padding: 24px;
      background: #f8fafc;
    }
    #hero-image {
      display: block;
      width: 640px;
      height: 320px;
    }
    #shifted-block {
      width: 100%;
      height: 260px;
      background: #0f172a;
      color: #ffffff;
      font-size: 28px;
      padding: 20px;
      box-sizing: border-box;
    }
  </style>
</head>
<body>
  <div id="banner-slot"></div>
  <section id="hero-section">
    <img id="hero-image" src="/hero.svg" width="640" height="320" alt="Web Vitals Hero">
    <h1>Deterministic Core Web Vitals Fixture</h1>
  </section>
  <main id="shifted-block">
    Primary content block that will shift vertically after initial paint.
  </main>
  <script>
    window.__clsShiftDone = false;
    window.addEventListener('load', () => {
      // Wait for at least two painted frames before injecting a late banner so
      // Chromium records a genuine W3C layout-shift entry with hadRecentInput=false.
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          setTimeout(() => {
            const banner = document.createElement('div');
            banner.id = 'late-banner';
            banner.style.height = '220px';
            banner.style.width = '100%';
            banner.style.background = '#f59e0b';
            banner.textContent = 'Dynamically injected late banner causing layout shift';
            document.getElementById('banner-slot').appendChild(banner);
            requestAnimationFrame(() => {
              requestAnimationFrame(() => {
                window.__clsShiftDone = true;
              });
            });
          }, 80);
        });
      });
    });
  </script>
</body>
</html>
"""

_FORM_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Interactive Grounding Form</title>
  <style>
    body {
      font-family: sans-serif;
      margin: 20px;
      background: #ffffff;
      color: #111827;
    }
    .row {
      margin-bottom: 12px;
    }
    .below-fold {
      margin-top: 1400px;
      padding: 16px;
    }
  </style>
</head>
<body>
  <h1>Account Setup</h1>
  <form id="signup-form" onsubmit="event.preventDefault();">
    <input id="csrf-hidden" type="hidden" name="csrf" value="token-123">

    <div class="row">
      <label for="email-input">Email Address</label>
      <input
        id="email-input"
        name="email"
        type="email"
        placeholder="you@example.com"
        value="alice@example.com"
      >
    </div>

    <div class="row">
      <label for="password-input">Password</label>
      <input
        id="password-input"
        name="password"
        type="password"
        placeholder="Enter password"
        value="super-secret-value"
      >
    </div>

    <div class="row">
      <label for="role-select">Team Role</label>
      <select id="role-select" name="role">
        <option value="qa">QA Engineer</option>
        <option value="dev" selected>Developer</option>
        <option value="pm">Product Manager</option>
      </select>
    </div>

    <div class="row">
      <button id="submit-btn" type="submit">Create Account</button>
      <a id="docs-link" href="/a11y-clean">Read Documentation</a>
      <button id="hidden-btn" type="button" style="display: none;">Hidden Action</button>
      <button id="invisible-btn" type="button" style="visibility: hidden;">Invisible Action</button>
    </div>
  </form>

  <div id="form-shadow-host" class="row"></div>

  <iframe
    id="form-iframe"
    name="embedded-form"
    title="Embedded Form Frame"
    src="/form-iframe-child"
    width="360"
    height="90"
  ></iframe>

  <div class="below-fold">
    <button id="below-fold-btn" type="button">Load More Results</button>
  </div>

  <script>
    const host = document.getElementById('form-shadow-host');
    const shadow = host.attachShadow({ mode: 'open' });
    shadow.innerHTML = '<button id="shadow-apply-btn" type="button">Shadow Apply</button>';
  </script>
</body>
</html>
"""

_FORM_IFRAME_CHILD_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Embedded Form Child</title>
</head>
<body style="margin: 8px; font-family: sans-serif;">
  <button id="iframe-action-btn" type="button">Confirm Inside Iframe</button>
</body>
</html>
"""

_BRIDGE_500_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Bridge HTTP 500 Fixture</title>
</head>
<body>
  <h1>Bridge HTTP 500 Test</h1>
  <p id="status">loading</p>
  <script>
    window.__fetch500Done = false;
    fetch('/api/fail-500')
      .then(async (res) => {
        await res.text();
        document.getElementById('status').textContent = 'status:' + res.status;
        window.__fetch500Done = true;
      })
      .catch(() => {
        document.getElementById('status').textContent = 'error';
        window.__fetch500Done = true;
      });
  </script>
</body>
</html>
"""

_BRIDGE_PAGEERROR_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Bridge PageError Fixture</title>
</head>
<body>
  <h1>Bridge Uncaught JS Error Test</h1>
  <script>
    window.__pageErrorTriggered = false;
    setTimeout(() => {
      window.__pageErrorTriggered = true;
      throw new Error('Reinwright deterministic uncaught pageerror');
    }, 25);
  </script>
</body>
</html>
"""

_BRIDGE_SSE_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Bridge Open SSE Fixture</title>
</head>
<body>
  <h1>Bridge Open SSE Test</h1>
  <p id="sse-state">connecting</p>
  <script>
    window.__sseMessages = [];
    window.__sseOpened = false;
    const es = new EventSource('/events');
    window.__sseSource = es;
    es.addEventListener('heartbeat', (evt) => {
      window.__sseMessages.push(JSON.parse(evt.data));
      window.__sseOpened = true;
      document.getElementById('sse-state').textContent = 'open:' + window.__sseMessages.length;
    });
  </script>
</body>
</html>
"""

_CHAOS_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Network Chaos Fixture</title>
</head>
<body>
  <h1>Network Chaos Fixture</h1>
  <p id="chaos-ready">ready</p>
</body>
</html>
"""


class _DeterministicTestServer(http.server.ThreadingHTTPServer):
    """ThreadingHTTPServer with a shared shutdown event so SSE streams exit cleanly."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int]) -> None:
        self.shutdown_event = threading.Event()
        super().__init__(server_address, _DeterministicHandler)


class _DeterministicHandler(http.server.BaseHTTPRequestHandler):
    """Serves deterministic HTML pages, API endpoints, and an open SSE stream."""

    protocol_version = "HTTP/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _serve_sse(self) -> None:
        server = self.server
        assert isinstance(server, _DeterministicTestServer)

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()

        initial_frame = b'id: 1\nevent: heartbeat\ndata: {"stream":"open","seq":1}\n\n'
        try:
            self.wfile.write(initial_frame)
            self.wfile.flush()
            # Keep the stream open cleanly until client disconnects or server shuts down.
            ticks = 0
            while not server.shutdown_event.wait(timeout=0.05):
                ticks += 1
                if ticks % 20 == 0:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return

    def do_GET(self) -> None:
        path = urlsplit(self.path).path

        if path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return

        if path == "/pixel.png":
            self._send_bytes(200, "image/png", _TINY_PNG_BYTES)
            return

        if path == "/hero.svg":
            self._send_bytes(200, "image/svg+xml; charset=utf-8", _HERO_SVG_BYTES)
            return

        if path == "/a11y-defects":
            self._send_bytes(200, "text/html; charset=utf-8", _A11Y_DEFECTS_HTML)
            return

        if path == "/a11y-iframe-child":
            self._send_bytes(200, "text/html; charset=utf-8", _A11Y_IFRAME_CHILD_HTML)
            return

        if path == "/a11y-clean":
            self._send_bytes(200, "text/html; charset=utf-8", _A11Y_CLEAN_HTML)
            return

        if path == "/vitals":
            # Small deterministic server think time so TTFB is measurably > 0 ms.
            time.sleep(0.025)
            self._send_bytes(200, "text/html; charset=utf-8", _VITALS_HTML)
            return

        if path == "/form":
            self._send_bytes(200, "text/html; charset=utf-8", _FORM_HTML)
            return

        if path == "/form-iframe-child":
            self._send_bytes(200, "text/html; charset=utf-8", _FORM_IFRAME_CHILD_HTML)
            return

        if path == "/bridge-500":
            self._send_bytes(200, "text/html; charset=utf-8", _BRIDGE_500_HTML)
            return

        if path == "/bridge-pageerror":
            self._send_bytes(200, "text/html; charset=utf-8", _BRIDGE_PAGEERROR_HTML)
            return

        if path == "/bridge-sse":
            self._send_bytes(200, "text/html; charset=utf-8", _BRIDGE_SSE_HTML)
            return

        if path == "/chaos":
            self._send_bytes(200, "text/html; charset=utf-8", _CHAOS_HTML)
            return

        if path == "/api/fail-500":
            payload = json.dumps({"error": "upstream database unavailable"}).encode("utf-8")
            self._send_bytes(500, "application/json", payload)
            return

        if path == "/api/data":
            payload = json.dumps({"ok": True, "items": [1, 2, 3]}).encode("utf-8")
            self._send_bytes(200, "application/json", payload)
            return

        if path == "/events":
            self._serve_sse()
            return

        self._send_bytes(404, "text/plain; charset=utf-8", b"Not Found")


@pytest.fixture(scope="package")
def local_test_server() -> Generator[str, None, None]:
    """Start a deterministic local ThreadingHTTPServer on an ephemeral port."""
    server = _DeterministicTestServer(("127.0.0.1", 0))
    host, port = server.server_address[:2]
    host_str = host.decode("ascii") if isinstance(host, bytes) else str(host)
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.05},
        name="reinwright-browser-e2e-http",
        daemon=True,
    )
    thread.start()
    try:
        yield f"http://{host_str}:{port}"
    finally:
        # Unblock any open SSE stream handlers before shutting down the server.
        server.shutdown_event.set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3.0)


@pytest.fixture(scope="package")
def spa_torture_server() -> Generator[str, None, None]:
    """Start the local deterministic SPA Torture Test HTTP server on an ephemeral port."""
    server, thread, base_url = start_spa_torture_server()
    try:
        yield base_url
    finally:
        stop_spa_torture_server(server, thread)


@pytest.fixture(scope="package")
def chromium_browser() -> Generator[Browser, None, None]:
    """Launch a real headless Chromium browser shared across the browser_e2e package.

    Package scope ensures ``pw.stop()`` tears down Playwright's internal asyncio
    event loop as soon as ``tests/browser_e2e`` finishes, preventing collisions
    with ``asyncio.run()`` or ``sync_playwright()`` in subsequent test modules.
    """
    pw = sync_playwright().start()
    browser: Browser | None = None
    try:
        browser = pw.chromium.launch(headless=True)
        yield browser
    finally:
        if browser is not None:
            browser.close()
        pw.stop()


@pytest.fixture
def browser_context(chromium_browser: Browser) -> Generator[BrowserContext, None, None]:
    """Provide a fresh isolated Playwright BrowserContext per test."""
    context = chromium_browser.new_context(viewport={"width": 1280, "height": 720})
    try:
        yield context
    finally:
        context.close()


@pytest.fixture
def browser_page(browser_context: BrowserContext) -> Generator[Page, None, None]:
    """Provide a fresh Playwright Page per test."""
    page = browser_context.new_page()
    page.set_default_timeout(10_000)
    try:
        yield page
    finally:
        if not page.is_closed():
            page.close()
