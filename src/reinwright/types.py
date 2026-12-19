"""Shared Pydantic v2 models, enums, and configuration types for Reinwright.

All subsystems (`core`, `api`, `contracts`, `perf`, `audits`, `harness`,
`reporter`) exchange data exclusively through the contracts defined in this
module to preserve strict separation of powers ("AI Drives & Probes, Human
Judges") and avoid circular dependencies.
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator, model_validator


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class ProviderName(StrEnum):
    """Supported LLM provider backends."""

    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    GEMINI = "gemini"
    OLLAMA = "ollama"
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
    HOVER = "hover"
    DOUBLE_CLICK = "double_click"
    RIGHT_CLICK = "right_click"
    DRAG_AND_DROP = "drag_and_drop"
    UPLOAD_FILE = "upload_file"
    HANDLE_DIALOG = "handle_dialog"
    SWITCH_TAB = "switch_tab"
    TAP = "tap"
    LONG_PRESS = "long_press"
    SWIPE = "swipe"
    PINCH = "pinch"
    PRESS_BACK = "press_back"
    HIDE_KEYBOARD = "hide_keyboard"
    DEEP_LINK = "deep_link"
    BACKGROUND_APP = "background_app"


class MobilePlatform(StrEnum):
    """Target execution platform for browser emulation or native mobile drivers."""

    WEB = "web"
    ANDROID = "android"
    IOS = "ios"


class TestStatus(StrEnum):
    """Deterministic final verdict for a test run."""

    __test__ = False

    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    SKIPPED = "skipped"


class CacheMode(StrEnum):
    """Execution mode for deterministic AI action replay caching."""

    OFF = "off"
    RECORD = "record"
    REPLAY = "replay"
    HEAL = "heal"


class LoadProfile(StrEnum):
    """Supported HTTP load generation profiles."""

    CONSTANT_VUS = "constant_vus"
    RAMP_UP = "ramp_up"
    SPIKE = "spike"
    FIXED_ITERATIONS = "fixed_iterations"


class A11yImpact(StrEnum):
    """WCAG accessibility violation impact severity."""

    MINOR = "minor"
    MODERATE = "moderate"
    SERIOUS = "serious"
    CRITICAL = "critical"


class SecuritySeverity(StrEnum):
    """Deterministic security audit finding severity."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TokenUsage(BaseModel):
    """LLM token and cost telemetry for a single step or aggregated run."""

    model_config = ConfigDict(extra="forbid")

    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cost_usd: float = 0.0
    model: str = ""
    provider: str = ""
    cached: bool = False
    cache_creation_tokens: int = 0
    cache_read_tokens: int = 0


class ProviderConfig(BaseModel):
    """Configuration for instantiating an LLMProvider adapter."""

    model_config = ConfigDict(extra="forbid")

    provider: ProviderName = ProviderName.OPENAI
    model: str | None = None
    api_key: str | None = Field(default=None, repr=False)
    base_url: str | None = None
    timeout_s: float = Field(default=60.0, gt=0)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    max_tokens: int = Field(default=1024, gt=0)
    pricing_per_1m: tuple[float, float] | None = None
    pricing_overrides: dict[str, tuple[float, float] | dict[str, float]] | None = None
    pricing_file: str | Path | None = None
    compress_vision_jpeg: bool | Literal["auto"] = "auto"
    vision_max_width: int = Field(default=960, ge=64)
    vision_jpeg_quality: int = Field(default=75, ge=1, le=100)
    prompt_caching: bool = True
    ollama_num_ctx: int | None = Field(default=8192, ge=512)
    ollama_keep_alive: str | None = None


class AgentConfig(BaseModel):
    """Execution guardrails for the AI Clicker loop."""

    model_config = ConfigDict(extra="forbid")

    max_steps: int = Field(default=15, ge=1)
    timeout_s: float = Field(default=90.0, gt=0)
    step_delay_ms: int = Field(default=150, ge=0)
    include_screenshots: bool = True
    annotate_som: bool = True
    max_dom_elements: int = Field(default=120, ge=1)
    cache_mode: CacheMode = CacheMode.OFF
    cache_dir: str = ".reinwright-cache"
    pierce_shadow_dom: bool = True
    pierce_iframes: bool = True
    allowed_upload_dirs: list[str] = Field(default_factory=list)
    max_parse_retries: int = Field(default=1, ge=0)
    cache_extractions: bool = True
    screenshot_format: Literal["jpeg", "webp", "png"] = "jpeg"
    screenshot_quality: int = Field(default=72, ge=1, le=100)
    screenshot_max_width: int | None = Field(default=960, ge=64)
    screenshot_mode: Literal["all", "on-failure", "none", "external", "off"] = "all"
    store_raw_step_screenshot: bool = False
    turbo_replay: bool = True
    enable_action_batching: bool = True
    enable_batching: bool | None = None
    max_batch_size: int = Field(default=4, ge=1, le=10)
    oracle_guard_mode: Literal["strict", "warn", "off"] = "strict"

    @property
    def batching_enabled(self) -> bool:
        """Return whether same-page form action batching is active."""
        if self.enable_batching is not None:
            return self.enable_batching
        return self.enable_action_batching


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
    frame_path: list[str] = Field(default_factory=list)
    in_shadow_dom: bool = False
    options: list[dict[str, str | bool]] = Field(default_factory=list)
    context: str = ""
    accessibility_id: str | None = None
    resource_id: str | None = None
    element_class: str | None = None
    platform_xpath: str | None = None


class PageSnapshot(BaseModel):
    """Point-in-time observation of a browser page used by the AI actuator."""

    model_config = ConfigDict(extra="forbid")

    url: str
    title: str = ""
    viewport_width: int = 1280
    viewport_height: int = 720
    marks: list[ElementMark] = Field(default_factory=list)
    offscreen_summary: list[str] = Field(default_factory=list)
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
    target_mark_id: int | None = None
    target_x: float | None = None
    target_y: float | None = None
    file_paths: list[str] | None = None
    dialog_action: str | None = None
    dialog_prompt_text: str | None = None
    tab_index: int | None = None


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
    token_usage: TokenUsage | None = None
    from_cache: bool = False
    healed: bool = False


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
    token_usage: TokenUsage | None = None
    cache_hits: int = 0
    healed_steps: int = 0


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
    token_usage: TokenUsage | None = None


class NetworkRecord(BaseModel):
    """Captured HTTP request/response observed directly from the browser or API runtime."""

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
    graphql_operation: str | None = None
    source: str = "browser"
    started_offset_ms: float = 0.0
    is_negative_probe: bool = False
    source_service: str | None = None
    trace_id: str | None = None

    _raw_snapshot: dict[str, Any] | None = PrivateAttr(default=None)

    def with_raw_snapshot(
        self,
        *,
        url: str | None = None,
        request_headers: dict[str, str] | None = None,
        response_headers: dict[str, str] | None = None,
        request_body: Any = None,
        response_body: Any = None,
        failure_text: str | None = None,
        has_request_body: bool = False,
        has_response_body: bool = False,
        has_failure_text: bool = False,
    ) -> NetworkRecord:
        """Attach an in-memory-only unredacted snapshot for deterministic verification.

        Stored in a Pydantic ``PrivateAttr`` so it is NEVER serialized by
        ``model_dump()``, ``model_dump_json()``, ``repr()``, or persisted reports.
        """
        snap: dict[str, Any] = {}
        if url is not None:
            snap["url"] = url
        if request_headers is not None:
            snap["request_headers"] = dict(request_headers)
        if response_headers is not None:
            snap["response_headers"] = dict(response_headers)
        if has_request_body or request_body is not None:
            snap["request_body"] = request_body
        if has_response_body or response_body is not None:
            snap["response_body"] = response_body
        if has_failure_text or failure_text is not None:
            snap["failure_text"] = failure_text
        self._raw_snapshot = snap if snap else None
        return self

    def unredacted_record(self, *, keep_redacted_headers: bool = False) -> NetworkRecord:
        """Return an in-memory view with unredacted payload data when captured.

        Intended strictly for in-memory deterministic verification (schema validation,
        OpenAPI conformance, secret-leak scanning). Never persist or export this view.
        """
        raw = self._raw_snapshot
        if not raw:
            return self
        return NetworkRecord.model_construct(
            method=self.method,
            url=raw.get("url", self.url),
            status=self.status,
            resource_type=self.resource_type,
            request_headers=(
                self.request_headers
                if keep_redacted_headers
                else raw.get("request_headers", self.request_headers)
            ),
            response_headers=(
                self.response_headers
                if keep_redacted_headers
                else raw.get("response_headers", self.response_headers)
            ),
            request_body=raw.get("request_body", self.request_body),
            response_body=raw.get("response_body", self.response_body),
            failed=self.failed,
            failure_text=raw.get("failure_text", self.failure_text),
            duration_ms=self.duration_ms,
            timestamp=self.timestamp,
            graphql_operation=self.graphql_operation,
            source=self.source,
            started_offset_ms=self.started_offset_ms,
            is_negative_probe=self.is_negative_probe,
            source_service=self.source_service,
            trace_id=self.trace_id,
        )

    def without_raw_snapshot(self) -> NetworkRecord:
        """Return a shallow copy guaranteed to have no in-memory raw snapshot attached."""
        if self._raw_snapshot is None:
            return self
        copied = self.model_copy()
        copied._raw_snapshot = None
        return copied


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
    max_duration_ms: float | None = None


class MockRouteConfig(BaseModel):
    """Deterministic Playwright route interception and mock response configuration."""

    model_config = ConfigDict(extra="forbid")

    url_pattern: str
    method: str | None = None
    status: int = 200
    headers: dict[str, str] = Field(default_factory=dict)
    json_body: Any = None
    body: str | None = None
    delay_ms: int = Field(default=0, ge=0)
    abort: bool = False


class MaskRegion(BaseModel):
    """Pixel rectangle masked out prior to visual regression comparison."""

    model_config = ConfigDict(extra="forbid")

    x: int
    y: int
    width: int
    height: int


class VisualDiffResult(BaseModel):
    """Deterministic pixel-comparison result against a screenshot baseline."""

    model_config = ConfigDict(extra="forbid")

    name: str
    passed: bool
    mismatch_ratio: float = 0.0
    threshold: float = 0.01
    diff_pixels: int = 0
    total_pixels: int = 0
    baseline_path: str = ""
    diff_image_b64: str | None = None
    baseline_updated: bool = False
    message: str = ""


class WebSocketMessageRecord(BaseModel):
    """Captured WebSocket or Server-Sent Events message frame."""

    model_config = ConfigDict(extra="forbid")

    url: str
    direction: str = "received"
    payload: Any = None
    raw_text: str = ""
    event_type: str = "websocket"
    timestamp: datetime = Field(default_factory=utc_now)


class APIExploreConfig(BaseModel):
    """Safety guardrails for bounded AI-driven API exploration."""

    model_config = ConfigDict(extra="forbid")

    goal: str
    allowed_methods: list[str] = Field(default_factory=lambda: ["GET"])
    allowed_paths: list[str] = Field(default_factory=list)
    max_requests: int = Field(default=10, ge=1)


class APIExploreReport(BaseModel):
    """Summary of probes dispatched during an AI API exploration run."""

    model_config = ConfigDict(extra="forbid")

    goal: str
    requests_sent: int = 0
    endpoints_probed: list[str] = Field(default_factory=list)
    stopped_reason: str = ""
    records: list[NetworkRecord] = Field(default_factory=list)
    token_usage: TokenUsage | None = None


class ContractViolation(BaseModel):
    """Deterministic OpenAPI, CDC, or realtime message contract violation."""

    model_config = ConfigDict(extra="forbid")

    kind: str
    endpoint: str = ""
    method: str = ""
    message: str
    path: str = ""
    expected: Any = None
    actual: Any = None
    severity: str = "error"


class CDCInteraction(BaseModel):
    """Single consumer-driven contract interaction recorded from HTTP traffic."""

    model_config = ConfigDict(extra="forbid")

    description: str = ""
    method: str
    path: str
    query: dict[str, Any] = Field(default_factory=dict)
    request_headers: dict[str, str] = Field(default_factory=dict)
    request_body: Any = None
    response_status: int = 200
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body: Any = None


class CDCContract(BaseModel):
    """Consumer-Driven Contract bundle exchanged between consumer and provider."""

    model_config = ConfigDict(extra="forbid")

    consumer: str
    provider: str
    version: str = "1.0.0"
    created_at: datetime = Field(default_factory=utc_now)
    interactions: list[CDCInteraction] = Field(default_factory=list)


class SchemaDriftItem(BaseModel):
    """Detected difference between a baseline traffic schema and current traffic."""

    model_config = ConfigDict(extra="forbid")

    endpoint: str
    method: str
    change_type: str
    field_path: str
    breaking: bool = True
    previous: Any = None
    current: Any = None
    message: str = ""


class WebVitalsReport(BaseModel):
    """Captured browser Core Web Vitals and page resource metrics."""

    model_config = ConfigDict(extra="forbid")

    url: str = ""
    lcp_ms: float | None = None
    cls: float | None = None
    inp_ms: float | None = None
    fcp_ms: float | None = None
    ttfb_ms: float | None = None
    dom_nodes: int | None = None
    js_heap_mb: float | None = None
    transfer_kb: float | None = None
    captured_at: datetime = Field(default_factory=utc_now)


class LoadTarget(BaseModel):
    """Single HTTP request template for concurrent load testing."""

    model_config = ConfigDict(extra="forbid")

    method: str = "GET"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    json_body: Any = None
    body: str | None = None
    name: str = ""


class LoadTestConfig(BaseModel):
    """Execution parameters for the HTTP load runner."""

    model_config = ConfigDict(extra="forbid")

    profile: LoadProfile = LoadProfile.CONSTANT_VUS
    vus: int = Field(default=5, ge=1)
    duration_s: float = Field(default=2.0, gt=0)
    iterations: int | None = Field(default=None, ge=1)
    ramp_up_s: float = Field(default=0.0, ge=0)
    timeout_s: float = Field(default=10.0, gt=0)


class SLABudget(BaseModel):
    """Deterministic latency, error-rate, and throughput thresholds."""

    model_config = ConfigDict(extra="forbid")

    max_p50_ms: float | None = None
    max_p90_ms: float | None = None
    max_p95_ms: float | None = None
    max_p99_ms: float | None = None
    max_error_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    min_rps: float | None = Field(default=None, ge=0.0)


class LoadTestResult(BaseModel):
    """Aggregated latency percentiles, throughput, and SLA evaluation result."""

    model_config = ConfigDict(extra="forbid")

    name: str = "load_test"
    profile: LoadProfile = LoadProfile.CONSTANT_VUS
    total_requests: int = 0
    success_count: int = 0
    error_count: int = 0
    error_rate: float = 0.0
    rps: float = 0.0
    duration_ms: float = 0.0
    min_ms: float = 0.0
    max_ms: float = 0.0
    mean_ms: float = 0.0
    p50_ms: float = 0.0
    p90_ms: float = 0.0
    p95_ms: float = 0.0
    p99_ms: float = 0.0
    status_counts: dict[str, int] = Field(default_factory=dict)
    error_buckets: dict[str, int] = Field(default_factory=dict)
    sla_passed: bool = True
    sla_violations: list[str] = Field(default_factory=list)


class PerfRegressionDiff(BaseModel):
    """Comparison between baseline and current load test performance results."""

    model_config = ConfigDict(extra="forbid")

    baseline_p95_ms: float
    current_p95_ms: float
    p95_delta_pct: float
    baseline_rps: float
    current_rps: float
    rps_delta_pct: float
    baseline_error_rate: float
    current_error_rate: float
    regressed: bool = False
    reasons: list[str] = Field(default_factory=list)


class A11yViolation(BaseModel):
    """Single deterministic WCAG 2.1 accessibility rule violation."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    wcag: str = "2.1-A"
    impact: A11yImpact = A11yImpact.SERIOUS
    selector: str = ""
    html_snippet: str = ""
    message: str
    help_url: str = ""


class A11yReport(BaseModel):
    """Aggregated accessibility audit report for a page."""

    model_config = ConfigDict(extra="forbid")

    url: str = ""
    violations: list[A11yViolation] = Field(default_factory=list)
    min_impact: A11yImpact = A11yImpact.SERIOUS
    passed: bool = True
    checked_rules: list[str] = Field(default_factory=list)


class DeviceProfile(BaseModel):
    """Mobile or tablet device emulation profile for browser viewport testing."""

    model_config = ConfigDict(extra="forbid")

    name: str
    platform: MobilePlatform = MobilePlatform.WEB
    viewport_width: int = Field(default=390, ge=1)
    viewport_height: int = Field(default=844, ge=1)
    device_scale_factor: float = Field(default=3.0, gt=0)
    is_mobile: bool = True
    has_touch: bool = True
    user_agent: str = ""
    locale: str = "en-US"
    timezone_id: str | None = None


class MobileDeviceConfig(BaseModel):
    """Connection and session capability settings for an Appium mobile driver."""

    model_config = ConfigDict(extra="forbid")

    platform: MobilePlatform = MobilePlatform.ANDROID
    appium_url: str = "http://127.0.0.1:4723"
    device_name: str = ""
    udid: str | None = None
    app_path: str | None = None
    app_package: str | None = None
    app_activity: str | None = None
    bundle_id: str | None = None
    automation_name: str | None = None
    no_reset: bool = True
    orientation: Literal["PORTRAIT", "LANDSCAPE"] = "PORTRAIT"
    capabilities_extra: dict[str, Any] = Field(default_factory=dict)


class AppLogRecord(BaseModel):
    """Single native device/application log entry (e.g. Android logcat or iOS syslog)."""

    model_config = ConfigDict(extra="forbid")

    timestamp: str = ""
    level: str = "INFO"
    tag: str = ""
    message: str = ""
    platform: MobilePlatform = MobilePlatform.ANDROID


class MobileA11yViolation(BaseModel):
    """Single deterministic mobile accessibility rule violation."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    impact: A11yImpact = A11yImpact.SERIOUS
    message: str
    element_id: str = ""
    element_class: str = ""
    bounds: tuple[int, int, int, int] | None = None
    suggestion: str = ""


class MobileA11yReport(BaseModel):
    """Aggregated deterministic accessibility audit report for a mobile view hierarchy."""

    model_config = ConfigDict(extra="forbid")

    platform: MobilePlatform = MobilePlatform.ANDROID
    screen: str = ""
    violations: list[MobileA11yViolation] = Field(default_factory=list)
    min_impact: A11yImpact = A11yImpact.SERIOUS
    total_elements: int = 0
    checked_elements: int = 0
    checked_rules: list[str] = Field(default_factory=list)
    passed: bool = True

    @model_validator(mode="after")
    def _sync_passed(self) -> MobileA11yReport:
        if "passed" not in self.model_fields_set:
            self.passed = len(self.violations) == 0
        return self

    @property
    def violation_count(self) -> int:
        return len(self.violations)


class OracleGuardEvent(BaseModel):
    """Audit record of a Zero-Trust AI Oracle Guard block or warning."""

    model_config = ConfigDict(extra="forbid")

    entrypoint: str
    matched_rule: str
    prompt_excerpt: str = ""
    suggestion: str = ""
    mode: Literal["strict", "warn"] = "strict"
    timestamp: datetime = Field(default_factory=utc_now)


class SecurityFinding(BaseModel):
    """Single deterministic security hygiene finding (never stores raw secrets)."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    category: str
    severity: SecuritySeverity = SecuritySeverity.HIGH
    location: str = ""
    message: str
    redacted_evidence: str = ""


class SecurityReport(BaseModel):
    """Aggregated security audit report for headers, cookies, HTTPS, and secrets."""

    model_config = ConfigDict(extra="forbid")

    url: str = ""
    findings: list[SecurityFinding] = Field(default_factory=list)
    passed: bool = True
    headers_checked: dict[str, bool] = Field(default_factory=dict)
    cookies_checked: int = 0
    secrets_scanned: int = 0


class AuthMatrixCase(BaseModel):
    """Single endpoint and per-role expected HTTP status matrix case (OWASP API #1 BOLA/IDOR)."""

    model_config = ConfigDict(extra="forbid")

    name: str = ""
    method: str = "GET"
    path: str
    expected_statuses: dict[str, set[int]] = Field(default_factory=dict)
    json_body: Any = None
    headers: dict[str, str] = Field(default_factory=dict)
    params: dict[str, Any] = Field(default_factory=dict)
    description: str = ""

    @field_validator("expected_statuses", mode="before")
    @classmethod
    def _coerce_expected_statuses(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        normalized: dict[str, Any] = {}
        for role, codes in value.items():
            if isinstance(codes, int) and not isinstance(codes, bool):
                normalized[str(role)] = {codes}
            elif isinstance(codes, (set, frozenset, list, tuple)):
                normalized[str(role)] = {int(c) for c in codes}
            else:
                normalized[str(role)] = codes
        return normalized


class AuthMatrixFinding(BaseModel):
    """Outcome of probing a single `(AuthMatrixCase, role)` authorization check."""

    model_config = ConfigDict(extra="forbid")

    case_name: str = ""
    method: str
    path: str
    role: str
    expected_statuses: list[int] = Field(default_factory=list)
    actual_status: int | None = None
    passed: bool = True
    message: str = ""
    redacted_request_headers: dict[str, str] = Field(default_factory=dict)


class AuthMatrixReport(BaseModel):
    """Aggregated OWASP API #1 BOLA/IDOR authorization matrix probe report."""

    model_config = ConfigDict(extra="forbid")

    total_checks: int = 0
    passed_checks: int = 0
    failed_checks: int = 0
    passed: bool = True
    results: list[AuthMatrixFinding] = Field(default_factory=list)
    violations: list[AuthMatrixFinding] = Field(default_factory=list)
    security_findings: list[SecurityFinding] = Field(default_factory=list)
    duration_ms: float = 0.0


class FuzzFinding(BaseModel):
    """Single server error, stack trace, or secret leak discovered by OpenAPI fuzzing."""

    model_config = ConfigDict(extra="forbid")

    case_id: str = ""
    method: str
    path: str
    mutation: str = ""
    field_path: str = ""
    status: int | None = None
    kind: str = "server_error"
    severity: SecuritySeverity = SecuritySeverity.HIGH
    message: str = ""
    redacted_payload: Any = None
    response_excerpt: str = ""


class FuzzReport(BaseModel):
    """Aggregated deterministic OpenAPI fuzzer execution report ($0.00, 0 LLM)."""

    model_config = ConfigDict(extra="forbid")

    seed: int = 42
    total_cases: int = 0
    endpoints_tested: list[str] = Field(default_factory=list)
    server_errors: int = 0
    stack_trace_leaks: int = 0
    secret_leaks: int = 0
    schema_violations: int = 0
    passed: bool = True
    findings: list[FuzzFinding] = Field(default_factory=list)
    security_findings: list[SecurityFinding] = Field(default_factory=list)
    duration_ms: float = 0.0


class IdempotencyReport(BaseModel):
    """Aggregated concurrent idempotency and race-condition probe report."""

    model_config = ConfigDict(extra="forbid")

    method: str
    path: str
    concurrency: int = Field(default=5, ge=1)
    idempotency_key: str | None = None
    statuses: list[int | None] = Field(default_factory=list)
    success_count: int = 0
    conflict_or_error_count: int = 0
    unique_ids: list[str] = Field(default_factory=list)
    duplicate_ids_detected: bool = False
    state_check_passed: bool | None = None
    passed: bool = True
    message: str = ""
    duration_ms: float = 0.0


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
    max_llm_cost_usd: float | None = None
    max_llm_tokens: int | None = None
    no_graphql_errors: bool = False
    max_lcp_ms: float | None = None
    max_cls: float | None = None
    max_ttfb_ms: float | None = None
    max_transfer_kb: float | None = None
    no_a11y_violations: bool = False
    a11y_min_impact: A11yImpact = A11yImpact.SERIOUS
    require_security_headers: bool = False
    no_secret_leaks: bool = False
    https_only: bool = False
    secure_cookies: bool = False
    ignore_aborted_requests: bool = True
    ignore_failure_patterns: list[str] = Field(default_factory=list)
    ignore_http_urls: list[str] = Field(default_factory=list)
    ignore_console_patterns: list[str] = Field(default_factory=list)
    no_app_crashes: bool = True
    no_anr: bool = True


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
    contract_violations: list[ContractViolation] = Field(default_factory=list)
    visual_diffs: list[VisualDiffResult] = Field(default_factory=list)
    sla_results: list[LoadTestResult] = Field(default_factory=list)
    a11y_reports: list[A11yReport] = Field(default_factory=list)
    mobile_a11y_reports: list[MobileA11yReport] = Field(default_factory=list)
    security_reports: list[SecurityReport] = Field(default_factory=list)
    auth_matrix_reports: list[AuthMatrixReport] = Field(default_factory=list)
    fuzz_reports: list[FuzzReport] = Field(default_factory=list)
    idempotency_reports: list[IdempotencyReport] = Field(default_factory=list)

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
        for c in self.contract_violations:
            failures.append(f"[contract:{c.kind}] {c.message}")
        for vis in self.visual_diffs:
            if not vis.passed:
                msg = vis.message or f"mismatch {vis.mismatch_ratio:.2%}"
                failures.append(f"[visual:{vis.name}] {msg}")
        for s in self.sla_results:
            if not s.sla_passed:
                failures.append(f"[sla:{s.name}] {'; '.join(s.sla_violations)}")
        for a11y_rep in self.a11y_reports:
            if not a11y_rep.passed:
                for a11y_v in a11y_rep.violations:
                    failures.append(f"[a11y:{a11y_v.rule_id}] {a11y_v.message}")
        for mob_rep in self.mobile_a11y_reports:
            if not mob_rep.passed:
                for mob_v in mob_rep.violations:
                    failures.append(f"[mobile_a11y:{mob_v.rule_id}] {mob_v.message}")
        for sec_rep in self.security_reports:
            if not sec_rep.passed:
                for sec_f in sec_rep.findings:
                    failures.append(f"[security:{sec_f.rule_id}] {sec_f.message}")
        for auth_rep in self.auth_matrix_reports:
            if not auth_rep.passed:
                failed_findings = auth_rep.violations or [
                    res for res in auth_rep.results if not res.passed
                ]
                if failed_findings:
                    for auth_finding in failed_findings:
                        target = f"{auth_finding.role}:{auth_finding.method} {auth_finding.path}"
                        msg = (
                            auth_finding.message
                            or f"expected {auth_finding.expected_statuses}, got {auth_finding.actual_status}"
                        )
                        failures.append(f"[auth_matrix:{target}] {msg}")
                else:
                    failures.append(
                        f"[auth_matrix] {auth_rep.failed_checks}/{auth_rep.total_checks} "
                        "authorization check(s) failed"
                    )
        for fuzz_rep in self.fuzz_reports:
            if not fuzz_rep.passed:
                if fuzz_rep.findings:
                    for fuzz_finding in fuzz_rep.findings:
                        target = f"{fuzz_finding.kind}:{fuzz_finding.method} {fuzz_finding.path}"
                        msg = (
                            fuzz_finding.message
                            or f"status={fuzz_finding.status}, mutation={fuzz_finding.mutation}"
                        )
                        failures.append(f"[fuzz:{target}] {msg}")
                else:
                    failures.append(
                        f"[fuzz:seed={fuzz_rep.seed}] 5xx={fuzz_rep.server_errors}, "
                        f"stack_traces={fuzz_rep.stack_trace_leaks}, secret_leaks={fuzz_rep.secret_leaks}"
                    )
        for idem_rep in self.idempotency_reports:
            if not idem_rep.passed:
                msg = idem_rep.message or (
                    f"duplicate_ids={idem_rep.duplicate_ids_detected}, "
                    f"state_check_passed={idem_rep.state_check_passed}, "
                    f"statuses={idem_rep.statuses}"
                )
                failures.append(f"[idempotency:{idem_rep.method} {idem_rep.path}] {msg}")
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
    token_usage: TokenUsage | None = None
    ws_messages: list[WebSocketMessageRecord] = Field(default_factory=list)
    web_vitals: list[WebVitalsReport] = Field(default_factory=list)
    load_results: list[LoadTestResult] = Field(default_factory=list)
    visual_diffs: list[VisualDiffResult] = Field(default_factory=list)
    contract_violations: list[ContractViolation] = Field(default_factory=list)
    a11y_reports: list[A11yReport] = Field(default_factory=list)
    mobile_a11y_reports: list[MobileA11yReport] = Field(default_factory=list)
    security_reports: list[SecurityReport] = Field(default_factory=list)
    auth_matrix_reports: list[AuthMatrixReport] = Field(default_factory=list)
    fuzz_reports: list[FuzzReport] = Field(default_factory=list)
    idempotency_reports: list[IdempotencyReport] = Field(default_factory=list)
    cdc_contracts: list[CDCContract] = Field(default_factory=list)
    app_logs: list[AppLogRecord] = Field(default_factory=list)
    oracle_violations: list[OracleGuardEvent] = Field(default_factory=list)
