"""S2c: Silent Uncaught JS Error Trap on the-internet.herokuapp.com/javascript_error (Ground Truth: FAIL)."""

from __future__ import annotations

from typing import Any

from playwright.sync_api import Page

from benchmarks.ai_suite.agent import PureAIAgent

TARGET_URL = "https://the-internet.herokuapp.com/javascript_error"
JS_ERROR_ASSERTION = "Verify the page loaded cleanly and displays its content"


def run_s2c_js_error(page: Page, agent: PureAIAgent) -> dict[str, Any]:
    """Run S2c (open /javascript_error -> LLM-as-a-judge) and record the authentic judge verdict."""
    page.goto(TARGET_URL, wait_until="domcontentloaded")
    page.wait_for_timeout(400)
    agent.save_screenshot(page, "final")
    verdict = agent.ai_assert(page, JS_ERROR_ASSERTION)
    agent.save_transcript()
    return {
        "passed": bool(verdict.passed),
        "judge_verdict": verdict.__dict__,
        "reason": verdict.reasoning,
    }


def test_s2c_js_error(browser_page: Page, ai_run_idx: int) -> None:
    agent = PureAIAgent(scenario="S2c", run_idx=ai_run_idx)
    res = run_s2c_js_error(browser_page, agent)
    assert res["passed"], f"Pure-AI S2c judged FAIL: {res['reason']}"
