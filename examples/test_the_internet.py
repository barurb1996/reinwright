"""Live E2E Example: The Internet (Form Auth, Dynamic Loading & Zero-Trust Demo).

Target: https://the-internet.herokuapp.com/

Demonstrates:
1. Clean selector-free login & dynamic content loading with deterministic state checks.
2. Zero-Trust runtime enforcement: even when the AI actuator successfully navigates
   and reports `completed=True`, the Human Assertion Harness catches HTTP 500 server
   errors and uncaught JavaScript `pageerror` exceptions deterministically.

Run with:
    pytest examples/test_the_internet.py --reinwright-provider=openai --reinwright-headed
"""

from __future__ import annotations

import pytest

from reinwright import AIDriver, AssertionHarness
from reinwright.exceptions import InvariantViolationError


def test_form_authentication_and_secure_area(ai: AIDriver, harness: AssertionHarness) -> None:
    """Authenticate on /login and verify URL, text, and runtime invariants."""
    harness.invariants(
        no_console_errors=True,
        no_page_errors=True,
        no_5xx=True,
        no_4xx=True,
        allowed_domains=["the-internet.herokuapp.com"],
    )

    result = ai.achieve(
        "Navigate to https://the-internet.herokuapp.com/login, enter username "
        "'tomsmith' and password 'SuperSecretPassword!', and click Login."
    )
    assert result.completed

    # Deterministic human assertions on actual browser state
    assert harness.expect_url("/secure").passed
    assert harness.expect_text("You logged into a secure area!").passed
    assert harness.expect_title("The Internet").passed

    harness.verify()


def test_dynamic_loading_extracts_loaded_message(ai: AIDriver, harness: AssertionHarness) -> None:
    """Trigger dynamic loading and extract the revealed text via typed `ai.read`."""
    harness.invariants(
        no_console_errors=True,
        no_page_errors=True,
        no_5xx=True,
    )

    result = ai.achieve(
        "Navigate to https://the-internet.herokuapp.com/dynamic_loading/2, click the "
        "Start button, and wait until the loading spinner finishes and a message appears."
    )
    assert result.completed

    revealed_text = ai.read(
        "Read the dynamically loaded heading/message text that appeared after clicking Start.",
        str,
    )
    harness.record_assertion(
        name="dynamic_message_matches",
        passed="Hello World!" in revealed_text,
        expected="Hello World!",
        actual=revealed_text,
    )
    assert "Hello World!" in revealed_text
    assert harness.expect_text("Hello World!").passed

    harness.verify()


def test_zero_trust_catches_http_500_even_when_ai_completes(
    ai: AIDriver, harness: AssertionHarness
) -> None:
    """Prove Zero-Trust: AI clicks the '500' status link and succeeds, but harness fails."""
    harness.invariants(
        no_5xx=True,
        no_console_errors=False,
        no_page_errors=False,
    )

    result = ai.achieve(
        "Navigate to https://the-internet.herokuapp.com/status_codes and click the "
        "'500' link to view the 500 status code page."
    )
    # The AI actuator did its job and believes it succeeded:
    assert result.completed

    # Under Zero-Trust, the Human Assertion Harness STILL rejects the run because
    # an HTTP 500 response was observed directly from the browser runtime!
    with pytest.raises(InvariantViolationError) as exc_info:
        harness.verify()

    assert exc_info.value.report is not None
    assert any(v.rule == "no_5xx" for v in exc_info.value.report.invariant_violations)

    # Relax `no_5xx` before teardown auto-verify so this demonstration test itself passes
    harness.invariants(no_5xx=False)


def test_zero_trust_catches_uncaught_js_pageerror(ai: AIDriver, harness: AssertionHarness) -> None:
    """Prove Zero-Trust catches uncaught JavaScript errors on broken pages."""
    harness.invariants(no_page_errors=True, no_console_errors=False)

    result = ai.achieve(
        "Navigate to https://the-internet.herokuapp.com/javascript_error and stop once loaded."
    )
    assert result.completed

    with pytest.raises(InvariantViolationError) as exc_info:
        harness.verify()

    assert exc_info.value.report is not None
    assert any(v.rule == "no_page_errors" for v in exc_info.value.report.invariant_violations)

    # Relax `no_page_errors` before teardown auto-verify so this demonstration test passes
    harness.invariants(no_page_errors=False)
