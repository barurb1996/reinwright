"""Pytest fixtures for the Playwright benchmark suite.

Provides standard headless Chromium browser/context/page fixtures matching the
shared benchmark specification (1280x720 viewport, 15s action timeout).
Intentionally does NOT attach global Zero-Trust pageerror/console/5xx listeners
so S2 reflects standard idiomatic Playwright test suites.
"""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest
from playwright.sync_api import Browser, BrowserContext, Page, Playwright, sync_playwright

VIEWPORT = {"width": 1280, "height": 720}
ACTION_TIMEOUT_MS = 15_000
DOM_MUTATION_SCRIPT = Path(__file__).resolve().parent.parent / "common" / "dom_mutation.js"


@pytest.fixture(scope="function")
def pw() -> Generator[Playwright, None, None]:
    """Function-scoped Playwright driver instance."""
    with sync_playwright() as playwright:
        yield playwright


@pytest.fixture(scope="function")
def browser(pw: Playwright) -> Generator[Browser, None, None]:
    """Launch a fresh headless Chromium browser per test."""
    instance = pw.chromium.launch(headless=True)
    try:
        yield instance
    finally:
        instance.close()


@pytest.fixture(scope="function")
def context(browser: Browser) -> Generator[BrowserContext, None, None]:
    """Create a clean browser context with benchmark viewport and timeouts."""
    ctx = browser.new_context(viewport=VIEWPORT)
    ctx.set_default_timeout(ACTION_TIMEOUT_MS)
    ctx.set_default_navigation_timeout(ACTION_TIMEOUT_MS)
    try:
        yield ctx
    finally:
        ctx.close()


@pytest.fixture(scope="function")
def page(context: BrowserContext) -> Generator[Page, None, None]:
    """Create a standard Playwright page."""
    pg = context.new_page()
    try:
        yield pg
    finally:
        pg.close()


@pytest.fixture(scope="function")
def mutated_page(browser: Browser) -> Generator[Page, None, None]:
    """Create a browser context with `dom_mutation.js` injected before navigation (S3)."""
    ctx = browser.new_context(viewport=VIEWPORT)
    ctx.set_default_timeout(ACTION_TIMEOUT_MS)
    ctx.set_default_navigation_timeout(ACTION_TIMEOUT_MS)
    ctx.add_init_script(path=str(DOM_MUTATION_SCRIPT))
    pg = ctx.new_page()
    try:
        yield pg
    finally:
        pg.close()
        ctx.close()
