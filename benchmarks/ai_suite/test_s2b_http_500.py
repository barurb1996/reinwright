"""S2b: Silent HTTP 500 Trap on the-internet.herokuapp.com/status_codes (Ground Truth: FAIL)."""

from __future__ import annotations

from typing import Any

from playwright.sync_api import Page

from benchmarks.ai_suite.agent import PureAIAgent

TARGET_URL = "https://the-internet.herokuapp.com/status_codes"

CLICK_500_GOAL = "Click the '500' link to open the 500 status code page."
STATUS_500_ASSERTION = "Verify the status code page loaded successfully and displays content"


def run_s2b_http_500(page: Page, agent: PureAIAgent) -> dict[str, Any]:
    """Run S2b (click '500' -> LLM-as-a-judge) and record the authentic judge verdict."""
    page.goto(TARGET_URL, wait_until="domcontentloaded")
    act = agent.ai_act(page, CLICK_500_GOAL, max_steps=5, timeout_s=60.0)
    agent.save_screenshot(page, "final")
    verdict = agent.ai_assert(page, STATUS_500_ASSERTION)
    agent.save_transcript()
    return {
        "passed": bool(act.completed and verdict.passed),
        "act": act.__dict__,
        "judge_verdict": verdict.__dict__,
        "reason": verdict.reasoning,
    }


def test_s2b_http_500(browser_page: Page, ai_run_idx: int) -> None:
    agent = PureAIAgent(scenario="S2b", run_idx=ai_run_idx)
    res = run_s2b_http_500(browser_page, agent)
    assert res["passed"], f"Pure-AI S2b judged FAIL: {res['reason']}"
