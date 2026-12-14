"""Live E2E Example: TodoMVC with Typed Extraction & LocalStorage Verification.

Target: https://demo.playwright.dev/todomvc/

Demonstrates:
- Driving add/complete/filter interactions with natural-language goals (zero selectors).
- Reading typed state via `ai.read(..., TodoState)`.
- Deterministic verification of persisted `window.localStorage` state and URL hash
  through `AssertionHarness`.

Run with:
    pytest examples/test_todomvc.py --reinwright-provider=openai --reinwright-headed
"""

from __future__ import annotations

import json

from pydantic import BaseModel, Field

from reinwright import AIDriver, AssertionHarness


class TodoState(BaseModel):
    """Structured view of the visible TodoMVC list extracted by `ai.read`."""

    visible_items: list[str]
    items_left: int = Field(ge=0)


def test_todomvc_add_complete_filter_and_verify_persistence(
    ai: AIDriver, harness: AssertionHarness
) -> None:
    """Add 3 todos, complete 1, filter Active, and verify localStorage persistence."""
    harness.invariants(
        no_console_errors=True,
        no_page_errors=True,
        no_5xx=True,
        allowed_domains=["demo.playwright.dev"],
    )

    # 1. AI adds three todos
    add_result = ai.achieve(
        "Navigate to https://demo.playwright.dev/todomvc/ and add three todo items "
        "one by one: 'Write Zero-Trust tests', 'Ship Reinwright', and 'Review evidence report'."
    )
    assert add_result.completed

    # 2. AI completes one todo and filters to Active items
    filter_result = ai.achieve(
        "Mark 'Ship Reinwright' as completed, then click the 'Active' filter."
    )
    assert filter_result.completed
    assert harness.expect_url("#/active").passed

    # 3. Typed sensor reads the visible list and remaining counter
    state = ai.read(
        "Read the visible todo item titles currently shown and the integer number of "
        "items left shown in the footer.",
        TodoState,
    )
    assert state.items_left == 2
    assert "Write Zero-Trust tests" in state.visible_items
    assert "Review evidence report" in state.visible_items
    assert "Ship Reinwright" not in state.visible_items

    # 4. Deterministic human verification of persisted `localStorage` JSON state
    storage_check = harness.expect_local_storage("react-todos", exists=True)
    assert storage_check.passed

    if isinstance(storage_check.actual, str):
        persisted = json.loads(storage_check.actual)
        titles = {item["title"]: item["completed"] for item in persisted}
        persisted_ok = (
            titles.get("Write Zero-Trust tests") is False
            and titles.get("Ship Reinwright") is True
            and titles.get("Review evidence report") is False
        )
        harness.record_assertion(
            name="local_storage_todos_match",
            passed=persisted_ok,
            expected={
                "Write Zero-Trust tests": False,
                "Ship Reinwright": True,
                "Review evidence report": False,
            },
            actual=titles,
        )
        assert persisted_ok

    harness.verify()
