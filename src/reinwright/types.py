"""Shared Pydantic v2 models, enums, and configuration types for Reinwright.

All subsystems (`core`, `harness`, `reporter`) exchange data exclusively through
the contracts defined in this module to preserve strict separation of powers
("AI Drives, Human Judges") and avoid circular dependencies.
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class ProviderName(StrEnum):
    """Supported LLM provider backends."""

    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    GEMINI = "gemini"
    MOCK = "mock"


class ActionType(StrEnum):
    """Primitive browser actions that the untrusted AI actuator may propose."""

    CLICK = "click"
    FILL = "fill"
    TYPE = "type"
    SELECT = "select"
    PRESS = "press"
    SCROLL = "scroll"
    NAVIGATE = "navigate"
    WAIT = "wait"
    DONE = "done"
    FAIL = "fail"


class TestStatus(StrEnum):
    """Deterministic final verdict for a test run."""

    __test__ = False

    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"


class ProviderConfig(BaseModel):
    """Configuration for instantiating an LLMProvider adapter."""

    model_config = ConfigDict(extra="forbid")

    provider: ProviderName = ProviderName.OPENAI
    model: str | None = None
    api_key: str | None = None
    base_url: str | None = None
    timeout_s: float = Field(default=60.0, gt=0)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    max_tokens: int = Field(default=1024, gt=0)


class AgentConfig(BaseModel):
    """Execution guardrails for the AI Clicker loop."""

    model_config = ConfigDict(extra="forbid")

    max_steps: int = Field(default=15, ge=1)
    timeout_s: float = Field(default=90.0, gt=0)
    step_delay_ms: int = Field(default=150, ge=0)
    include_screenshots: bool = True
    annotate_som: bool = True
    max_dom_elements: int = Field(default=120, ge=1)


class BoundingBox(BaseModel):
    """Pixel bounding box in viewport coordinates."""

    model_config = ConfigDict(extra="forbid")

    x: float
    y: float
    width: float
    height: float

    @property
    def center_x(self) -> float:
        return self.x + self.width / 2.0

    @property
    def center_y(self) -> float:
        return self.y + self.height / 2.0


class ElementMark(BaseModel):
    """An interactive DOM/Accessibility element tagged for Set-of-Mark grounding."""

    model_config = ConfigDict(extra="forbid")

    mark_id: int = Field(ge=1)
    tag: str
    role: str = ""
    name: str = ""
    text: str = ""
    placeholder: str = ""
    aria_label: str = ""
    input_type: str = ""
    href: str = ""
    value: str = ""
    selector: str = ""
    bbox: BoundingBox
    disabled: bool = False
    visible: bool = True


class PageSnapshot(BaseModel):
    """Point-in-time observation of a browser page used by the AI actuator."""

    model_config = ConfigDict(extra="forbid")

    url: str
    title: str = ""
    viewport_width: int = 1280
    viewport_height: int = 720
    marks: list[ElementMark] = Field(default_factory=list)
    text_excerpt: str = ""
    screenshot_b64: str | None = None
    annotated_screenshot_b64: str | None = None
    captured_at: datetime = Field(default_factory=utc_now)

    @classmethod
    def encode_png(cls, raw: bytes | None) -> str | None:
        """Encode raw PNG bytes into a base64 ASCII string."""
        if raw is None:
            return None
        return base64.b64encode(raw).decode("ascii")

    def decode_screenshot(self, *, annotated: bool = False) -> bytes | None:
        """Decode the stored base64 screenshot back to raw PNG bytes."""
        data = self.annotated_screenshot_b64 if annotated else self.screenshot_b64
        if not data:
            return None
        return base64.b64decode(data)


class AgentAction(BaseModel):
    """Single action proposed by the LLM during an `ai.achieve()` step."""

    model_config = ConfigDict(extra="forbid")

    action: ActionType
    mark_id: int | None = None
    x: float | None = None
    y: float | None = None
    text: str | None = None
    key: str | None = None
    url: str | None = None
    direction: str | None = None
    amount: int | None = None
    duration_ms: int | None = None
    reason: str = ""


class ActionOutcome(BaseModel):
    """Result of executing a single AgentAction on the BrowserDriver."""

    model_config = ConfigDict(extra="forbid")

    success: bool = True
    error: str | None = None
    target_x: float | None = None
    target_y: float | None = None
    target_description: str = ""
    url_after: str = ""
    duration_ms: float = 0.0
    screenshot_b64: str | None = None


class StepRecord(BaseModel):
    """Immutable audit record of one AI driving step for the Evidence Report."""

    model_config = ConfigDict(extra="forbid")

    step_index: int = Field(ge=1)
    goal: str
    url_before: str
    url_after: str = ""
    action: AgentAction
    outcome: ActionOutcome
    duration_ms: float = 0.0
    screenshot_b64: str | None = None
    annotated_screenshot_b64: str | None = None
    timestamp: datetime = Field(default_factory=utc_now)


class GoalResult(BaseModel):
    """Return value of `ai.achieve(...)`.

    NOTE: `completed=True` only indicates the AI actuator stopped and believes
    it finished driving. Under Zero-Trust, it NEVER implies a test passed.
    """

    model_config = ConfigDict(extra="forbid")

    goal: str
    completed: bool
    steps_taken: int
    final_url: str
    duration_ms: float
    final_reason: str = ""
    steps: list[StepRecord] = Field(default_factory=list)


class ExtractionRecord(BaseModel):
    """Audit record of a typed `ai.read(...)` sensor invocation."""

    model_config = ConfigDict(extra="forbid")

    prompt: str
    schema_name: str
    url: str
    raw_output: Any = None
    validated_output: Any = None
    succeeded: bool = True
    error: str | None = None
    duration_ms: float = 0.0
    timestamp: datetime = Field(default_factory=utc_now)


class NetworkRecord(BaseModel):
    """Captured HTTP request/response observed directly from the browser runtime."""

    model_config = ConfigDict(extra="forbid")

    method: str
    url: str
    status: int | None = None
    resource_type: str = ""
    request_headers: dict[str, str] = Field(default_factory=dict)
    response_headers: dict[str, str] = Field(default_factory=dict)
    request_body: Any = None
    response_body: Any = None
    failed: bool = False
    failure_text: str | None = None
    duration_ms: float = 0.0
    timestamp: datetime = Field(default_factory=utc_now)


class NetworkExpectation(BaseModel):
    """Serializable summary of a deterministic human network contract."""

    model_config = ConfigDict(extra="forbid")

    description: str = ""
    url_pattern: str
    method: str | None = None
    status: int | None = None
    status_range: tuple[int, int] | None = None
    request_schema_name: str | None = None
    response_schema_name: str | None = None
    min_calls: int = Field(default=1, ge=0)
    max_calls: int | None = Field(default=None, ge=0)


class InvariantConfig(BaseModel):
    """Deterministic runtime invariants enforced by the Human Assertion Harness."""

    model_config = ConfigDict(extra="forbid")

    no_console_errors: bool = True
    no_page_errors: bool = True
    no_5xx: bool = True
    no_4xx: bool = False
    max_failed_requests: int | None = 0
    allowed_domains: list[str] | None = None
    forbidden_url_patterns: list[str] = Field(default_factory=list)
    max_step_duration_ms: float | None = None


class InvariantViolation(BaseModel):
    """A single deterministic violation of an active runtime invariant."""

    model_config = ConfigDict(extra="forbid")

    rule: str
    message: str
    details: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=utc_now)


class AssertionResult(BaseModel):
    """Outcome of a single deterministic human assertion or contract check."""

    model_config = ConfigDict(extra="forbid")

    name: str
    category: str = "assertion"  # "invariant", "network", "state", "custom"
    passed: bool
    message: str = ""
    expected: Any = None
    actual: Any = None
    timestamp: datetime = Field(default_factory=utc_now)


class VerificationReport(BaseModel):
    """Deterministic judgment returned by `AssertionHarness.evaluate()` / `verify()`."""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    invariant_violations: list[InvariantViolation] = Field(default_factory=list)
    network_results: list[AssertionResult] = Field(default_factory=list)
    assertion_results: list[AssertionResult] = Field(default_factory=list)

    @property
    def all_failures(self) -> list[str]:
        failures: list[str] = []
        for v in self.invariant_violations:
            failures.append(f"[invariant:{v.rule}] {v.message}")
        for r in self.network_results:
            if not r.passed:
                failures.append(f"[network:{r.name}] {r.message}")
        for r in self.assertion_results:
            if not r.passed:
                failures.append(f"[{r.category}:{r.name}] {r.message}")
        return failures


class TestEvidence(BaseModel):
    """Complete deterministic evidence bundle for a single test execution."""

    __test__: ClassVar[bool] = False
    model_config = ConfigDict(extra="forbid")

    test_name: str
    status: TestStatus = TestStatus.PASSED
    started_at: datetime = Field(default_factory=utc_now)
    finished_at: datetime | None = None
    duration_ms: float = 0.0
    goals: list[str] = Field(default_factory=list)
    steps: list[StepRecord] = Field(default_factory=list)
    extractions: list[ExtractionRecord] = Field(default_factory=list)
    network: list[NetworkRecord] = Field(default_factory=list)
    console_errors: list[str] = Field(default_factory=list)
    page_errors: list[str] = Field(default_factory=list)
    invariants: InvariantConfig = Field(default_factory=InvariantConfig)
    network_expectations: list[NetworkExpectation] = Field(default_factory=list)
    verification: VerificationReport | None = None
    error_message: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
