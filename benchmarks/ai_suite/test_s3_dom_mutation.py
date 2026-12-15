"""S3: UI Refactor Resilience (DOM Mutation) — runs the exact unmodified S1 prompt."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from playwright.sync_api import Page

from benchmarks.ai_suite.agent import PureAIAgent
from benchmarks.ai_suite.test_s1_checkout import run_s1_checkout

DOM_MUTATION_JS = Path(__file__).resolve().parent.parent / "common" / "dom_mutation.js"


def run_s3_dom_mutation(page: Page, agent: PureAIAgent) -> dict[str, Any]:
    """Inject `benchmarks/common/dom_mutation.js` BEFORE navigating, then run unmodified S1."""
    page.add_init_script(path=str(DOM_MUTATION_JS))
    return run_s1_checkout(page, agent)


def test_s3_dom_mutation_resilience(browser_page: Page, ai_run_idx: int) -> None:
    agent = PureAIAgent(scenario="S3", run_idx=ai_run_idx)
    res = run_s3_dom_mutation(browser_page, agent)
    assert res["passed"], f"Pure-AI S3 failed ({res.get('stage_failed')}): {res.get('reason')}"
