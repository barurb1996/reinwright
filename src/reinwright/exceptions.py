"""Exception hierarchy for Reinwright.

Every failure mode distinguishes between:
- Deterministic human verification failures (`ZeroTrustViolationError` & subclasses)
- AI actuator operational limits (`MaxStepsExceededError`, `GoalTimeoutError`, `ActionExecutionError`)
- AI sensor schema violations (`SensorValidationError`)
- External LLM provider/transport failures (`ProviderError`)
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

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


class AIOracleForbiddenError(ZeroTrustViolationError):
    """Raised when an AI actuator/sensor entrypoint is misused as a pass/fail test oracle.

    Enforces Reinwright's Zero-Trust Separation of Powers ("AI Drives & Probes, Human Judges")
    before any LLM call is dispatched.
    """

    def __init__(
        self,
        message: str | None = None,
        *,
        entrypoint: str,
        matched_rule: str,
        prompt_excerpt: str = "",
        suggestion: str = "",
        report: VerificationReport | None = None,
    ) -> None:
        self.entrypoint = entrypoint
        self.matched_rule = matched_rule
        self.prompt_excerpt = prompt_excerpt
        self.suggestion = suggestion or (
            "Extract typed factual fields with ai.read(..., Schema) and assert deterministically "
            "using Python `assert` or `harness.expect_*()`."
        )
        if message is None:
            parts = [
                f"Zero-Trust Oracle Guard blocked `{entrypoint}` (rule={matched_rule}).",
            ]
            if prompt_excerpt:
                parts.append(f"Prompt excerpt: {prompt_excerpt!r}.")
            parts.append(f"Suggestion: {self.suggestion}")
            formatted = " ".join(parts)
        else:
            formatted = message
        super().__init__(formatted, report=report)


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
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.provider = provider
        self.status_code = status_code
        self.retryable = retryable


class ContractViolationError(ZeroTrustViolationError):
    """Raised when deterministic OpenAPI, CDC, or realtime contract checks fail."""

    def __init__(
        self,
        message: str,
        *,
        violations: list[Any] | None = None,
        report: VerificationReport | None = None,
    ) -> None:
        super().__init__(message, report=report)
        self.violations = violations or []


class SLABudgetError(ZeroTrustViolationError):
    """Raised when a load test or Web Vitals budget breaches its deterministic SLA."""

    def __init__(
        self,
        message: str,
        *,
        violations: list[str] | None = None,
        report: VerificationReport | None = None,
    ) -> None:
        super().__init__(message, report=report)
        self.violations = violations or []


class AccessibilityViolationError(ZeroTrustViolationError):
    """Raised when deterministic WCAG accessibility checks detect violations."""

    def __init__(
        self,
        message: str,
        *,
        violations: list[Any] | None = None,
        report: VerificationReport | None = None,
    ) -> None:
        super().__init__(message, report=report)
        self.violations = violations or []


class SecurityViolationError(ZeroTrustViolationError):
    """Raised when deterministic security audits detect headers, cookies, or secret leaks."""

    def __init__(
        self,
        message: str,
        *,
        findings: list[Any] | None = None,
        report: VerificationReport | None = None,
    ) -> None:
        super().__init__(message, report=report)
        self.findings = findings or []


class VisualRegressionError(ZeroTrustViolationError):
    """Raised when deterministic screenshot comparison exceeds the mismatch threshold."""

    def __init__(
        self,
        message: str,
        *,
        diffs: list[Any] | None = None,
        report: VerificationReport | None = None,
    ) -> None:
        super().__init__(message, report=report)
        self.diffs = diffs or []


class ReplayCacheError(ReinwrightError):
    """Raised when the deterministic replay cache is missing or corrupt in strict mode."""


class ContractSchemaError(ReinwrightError):
    """Raised when an OpenAPI or CDC contract file is missing, invalid, or unparseable."""
