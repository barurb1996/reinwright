"""Exception hierarchy for Reinwright.

Every failure mode distinguishes between:
- Deterministic human verification failures (`ZeroTrustViolationError` & subclasses)
- AI actuator operational limits (`MaxStepsExceededError`, `GoalTimeoutError`, `ActionExecutionError`)
- AI sensor schema violations (`SensorValidationError`)
- External LLM provider/transport failures (`ProviderError`)
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from reinwright.types import AssertionResult, InvariantViolation, VerificationReport


class ReinwrightError(Exception):
    """Base exception for all Reinwright errors."""


class ZeroTrustViolationError(ReinwrightError):
    """Raised when the Human Assertion Harness rejects a test run."""

    def __init__(
        self,
        message: str,
        *,
        report: VerificationReport | None = None,
    ) -> None:
        super().__init__(message)
        self.report = report


class InvariantViolationError(ZeroTrustViolationError):
    """Raised when one or more runtime invariants are violated."""

    def __init__(
        self,
        message: str,
        *,
        violations: list[InvariantViolation] | None = None,
        report: VerificationReport | None = None,
    ) -> None:
        super().__init__(message, report=report)
        self.violations = violations or []


class NetworkContractError(ZeroTrustViolationError):
    """Raised when a deterministic network expectation or Pydantic schema check fails."""

    def __init__(
        self,
        message: str,
        *,
        failed_results: list[AssertionResult] | None = None,
        report: VerificationReport | None = None,
    ) -> None:
        super().__init__(message, report=report)
        self.failed_results = failed_results or []


class MaxStepsExceededError(ReinwrightError):
    """Raised when `ai.achieve()` exhausts its step budget without completing."""

    def __init__(self, goal: str, max_steps: int) -> None:
        super().__init__(
            f"AI driver exceeded max_steps={max_steps} while attempting goal: {goal!r}"
        )
        self.goal = goal
        self.max_steps = max_steps


class GoalTimeoutError(ReinwrightError):
    """Raised when `ai.achieve()` exceeds its wall-clock timeout budget."""

    def __init__(self, goal: str, timeout_s: float) -> None:
        super().__init__(
            f"AI driver exceeded timeout_s={timeout_s:.1f}s while attempting goal: {goal!r}"
        )
        self.goal = goal
        self.timeout_s = timeout_s


class ActionExecutionError(ReinwrightError):
    """Raised when the AI proposes an invalid/unexecutable action or marks itself failed."""


class SensorValidationError(ReinwrightError):
    """Raised when `ai.read()` output fails Pydantic/primitive schema validation."""

    def __init__(self, message: str, *, raw_output: object = None) -> None:
        super().__init__(message)
        self.raw_output = raw_output


class ProviderError(ReinwrightError):
    """Raised when an LLM provider adapter fails (auth, HTTP, malformed JSON, etc.)."""

    def __init__(
        self,
        message: str,
        *,
        provider: str | None = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.provider = provider
        self.status_code = status_code
