"""Shared pytest fixtures for the Reinwright v1.2.0 benchmark suite.

- Safely loads ANTHROPIC_API_KEY from `.env` / Windows env without logging secrets.
- Delegates all AgentConfig options (`--reinwright-cache`, `--reinwright-cache-dir`,
  `--reinwright-max-steps`, `--reinwright-timeout`, `--reinwright-screenshots`,
  `turbo_replay`, `enable_action_batching`) natively to Reinwright's pytest plugin.
- Supports optional DOM mutation injection (`--bench-mutate-dom` or
  `REINWRIGHT_BENCH_MUTATE_DOM=1`) so S3 executes the exact unmodified S1 test code.
"""

from __future__ import annotations

import os
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest

from benchmarks.common import load_benchmark_env
from reinwright.types import AgentConfig

SUITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SUITE_DIR.parent.parent
DOM_MUTATION_JS = REPO_ROOT / "benchmarks" / "common" / "dom_mutation.js"

# Load ANTHROPIC_API_KEY once at suite import time (never prints secret values).
load_benchmark_env(["ANTHROPIC_API_KEY"])


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--bench-mutate-dom",
        action="store_true",
        default=False,
        help="Inject benchmarks/common/dom_mutation.js before navigation (Scenario S3).",
    )


def _should_mutate_dom(config: pytest.Config) -> bool:
    if bool(config.getoption("--bench-mutate-dom")):
        return True
    return os.environ.get("REINWRIGHT_BENCH_MUTATE_DOM", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


@pytest.fixture
def reinwright_driver(
    request: pytest.FixtureRequest,
    reinwright_agent_config: AgentConfig,
) -> Generator[Any, None, None]:
    """Launch PlaywrightDriver with shared 1280x720 viewport, 15s action timeout, and S3 hook."""
    from reinwright.core.driver import PlaywrightDriver

    browser_name = request.config.getoption("--reinwright-browser") or "chromium"
    headed = bool(request.config.getoption("--reinwright-headed"))

    driver = PlaywrightDriver.launch(
        browser_type=str(browser_name).strip().lower(),
        headless=not headed,
        viewport={"width": 1280, "height": 720},
        timeout_ms=15_000,
        annotate_som=reinwright_agent_config.annotate_som,
        max_elements=reinwright_agent_config.max_dom_elements,
        include_screenshots=reinwright_agent_config.include_screenshots,
    )
    if _should_mutate_dom(request.config):
        driver.page.add_init_script(path=str(DOM_MUTATION_JS))
    try:
        yield driver
    finally:
        driver.close()
