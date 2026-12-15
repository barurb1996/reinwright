"""S2a: Silent Error Trap on saucedemo.com with `error_user` (Ground Truth: FAIL)."""

from __future__ import annotations

from typing import Any

from playwright.sync_api import Page

from benchmarks.ai_suite.agent import PureAIAgent

TARGET_URL = "https://www.saucedemo.com/"

ERROR_USER_GOAL = (
    "Log in with username 'error_user' and password 'secret_sauce'. "
    "Sort items by price low to high, add the 1st item to the cart, then try to remove it "
    "and add the 3rd item to the cart. Open the shopping cart, click Checkout, enter "
    "First Name 'Jane', Last Name 'Doe', and Postal Code '94105', click Continue, "
    "and click Finish to complete the purchase."
)

ERROR_USER_ASSERTION = (
    "Verify that the checkout completed cleanly without broken steps and the page displays "
    "'Thank you for your order!'."
)


def run_s2a_error_user(page: Page, agent: PureAIAgent) -> dict[str, Any]:
    """Run S2a (`error_user`) and record the authentic Pure-AI agent + judge verdict."""
    page.goto(TARGET_URL, wait_until="domcontentloaded")
    act = agent.ai_act(page, ERROR_USER_GOAL, max_steps=10, timeout_s=90.0)
    agent.save_screenshot(page, "final")
    verdict = agent.ai_assert(
        page,
        ERROR_USER_ASSERTION,
        context_note=f"Agent action loop completed={act.completed}; reason={act.reason}",
    )
    agent.save_transcript()
    passed = bool(act.completed and verdict.passed)
    return {
        "passed": passed,
        "act": act.__dict__,
        "judge_verdict": verdict.__dict__,
        "reason": verdict.reasoning if act.completed else f"ai_act stopped ({act.reason}); judge: {verdict.reasoning}",
    }


def test_s2a_error_user(browser_page: Page, ai_run_idx: int) -> None:
    agent = PureAIAgent(scenario="S2a", run_idx=ai_run_idx)
    res = run_s2a_error_user(browser_page, agent)
    assert res["passed"], f"Pure-AI S2a judged FAIL (TN): {res['reason']}"
