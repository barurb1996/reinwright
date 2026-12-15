"""Pytest configuration and shared browser fixtures for Pure-AI benchmark suite.

Intentionally installs ZERO deterministic telemetry invariants (`page.on("pageerror")`,
HTTP 5xx response interceptors, or console-error hooks) to faithfully represent
the Pure-AI ("prompt + vision LLM-as-a-judge") testing paradigm.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from playwright.sync_api import Page, sync_playwright

from benchmarks.common import load_benchmark_env


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--ai-run-idx",
        action="store",
        default="1",
        help="Run index (1..N) used for artifact filenames during spot-checks.",
    )


@pytest.fixture(scope="session", autouse=True)
def _load_env() -> None:
    load_benchmark_env(["ANTHROPIC_API_KEY"])


@pytest.fixture()
def ai_run_idx(request: pytest.FixtureRequest) -> int:
    return max(1, int(request.config.getoption("--ai-run-idx")))


@pytest.fixture()
def browser_page() -> Iterator[Page]:
    """Launch headless Chromium (1280x720, 15s action timeout) with zero telemetry traps."""
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1280, "height": 720})
        page = context.new_page()
        page.set_default_timeout(15_000)
        try:
            yield page
        finally:
            context.close()
            browser.close()
