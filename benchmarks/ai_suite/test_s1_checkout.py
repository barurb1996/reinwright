"""S1: Happy Path E2E Checkout on saucedemo.com (Pure-AI: ai_act + ai_assert).

Reused verbatim without modification by S3 (`test_s3_dom_mutation.py`) after
injecting `benchmarks/common/dom_mutation.js`.
"""

from __future__ import annotations

from typing import Any

from playwright.sync_api import Page

from benchmarks.ai_suite.agent import PureAIAgent

TARGET_URL = "https://www.saucedemo.com/"

CHECKOUT_GOAL = (
    "Log in with username 'standard_user' and password 'secret_sauce'. "
    "On the products page, sort the items by price from low to high. "
    "Add the 2 cheapest items to the cart. Open the shopping cart and start checkout. "
    "Fill in First Name 'Jane', Last Name 'Doe', and Zip/Postal Code '94105', then "
    "continue to the Checkout Overview page showing the item list, Item total (subtotal), "
    "Tax, and Total. Stop on the Checkout Overview page and do NOT finish the order yet."
)

MATH_ASSERTION = (
    "Verify the Checkout Overview page lists the 2 cheapest items ($7.99 and $9.99), "
    "displays an Item total (subtotal), Tax, and Total, and that subtotal + tax equals "
    "total within $0.01 (expected $17.98 + $1.44 = $19.42)."
)

FINISH_GOAL = "Click the Finish button to complete the order and wait for the confirmation page."

CONFIRM_ASSERTION = (
    "Verify the order completed successfully and the page displays 'Thank you for your order!'."
)


def run_s1_checkout(page: Page, agent: PureAIAgent) -> dict[str, Any]:
    """Execute the complete S1 checkout flow using Pure-AI (`ai_act` + `ai_assert`)."""
    page.goto(TARGET_URL, wait_until="domcontentloaded")

    act1 = agent.ai_act(page, CHECKOUT_GOAL, max_steps=15, timeout_s=90.0)
    agent.save_screenshot(page, "overview")
    if not act1.completed:
        agent.save_transcript()
        return {
            "passed": False,
            "stage_failed": "checkout_overview_act",
            "act1": act1.__dict__,
            "reason": act1.reason,
        }

    math_verdict = agent.ai_assert(page, MATH_ASSERTION)
    if not math_verdict.passed:
        agent.save_transcript()
        return {
            "passed": False,
            "stage_failed": "math_assert",
            "act1": act1.__dict__,
            "math_verdict": math_verdict.__dict__,
            "reason": math_verdict.reasoning,
        }

    act2 = agent.ai_act(page, FINISH_GOAL, max_steps=5, timeout_s=45.0)
    agent.save_screenshot(page, "final")
    if not act2.completed:
        agent.save_transcript()
        return {
            "passed": False,
            "stage_failed": "finish_act",
            "act1": act1.__dict__,
            "math_verdict": math_verdict.__dict__,
            "act2": act2.__dict__,
            "reason": act2.reason,
        }

    confirm_verdict = agent.ai_assert(page, CONFIRM_ASSERTION)
    agent.save_transcript()
    return {
        "passed": confirm_verdict.passed,
        "stage_failed": None if confirm_verdict.passed else "confirm_assert",
        "act1": act1.__dict__,
        "math_verdict": math_verdict.__dict__,
        "act2": act2.__dict__,
        "confirm_verdict": confirm_verdict.__dict__,
        "reason": confirm_verdict.reasoning,
    }


def test_s1_saucedemo_checkout(browser_page: Page, ai_run_idx: int) -> None:
    agent = PureAIAgent(scenario="S1", run_idx=ai_run_idx)
    res = run_s1_checkout(browser_page, agent)
    assert res["passed"], f"Pure-AI S1 failed ({res.get('stage_failed')}): {res.get('reason')}"
