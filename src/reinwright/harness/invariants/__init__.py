"""Domain-focused invariant evaluators for :mod:`reinwright.harness.evaluator`."""

from __future__ import annotations

from reinwright.harness.invariants._common import matches_pattern
from reinwright.harness.invariants.llm_budget import check_llm_and_step_budget_invariants
from reinwright.harness.invariants.mobile import check_mobile_invariants
from reinwright.harness.invariants.network import (
    check_console_and_page_errors,
    check_graphql_invariants,
    check_network_invariants,
)
from reinwright.harness.invariants.security_a11y import (
    check_a11y_invariants,
    check_security_invariants,
)
from reinwright.harness.invariants.web_vitals import check_web_vitals_invariants

__all__ = [
    "check_a11y_invariants",
    "check_console_and_page_errors",
    "check_graphql_invariants",
    "check_llm_and_step_budget_invariants",
    "check_mobile_invariants",
    "check_network_invariants",
    "check_security_invariants",
    "check_web_vitals_invariants",
    "matches_pattern",
]
