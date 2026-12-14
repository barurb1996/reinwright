# Reinwright Architecture Specification

> **Philosophy: "AI Drives, Human Judges" (Zero-Trust Toward AI)**
>
> AI is a probabilistic browser actuator and typed data sensor—never a test oracle.
> Every pass/fail verdict in Reinwright is rendered exclusively by deterministic human code,
> runtime browser invariants, and strict Pydantic v2 network/data contracts.

---

## 1. Architectural Principles

1. **Strict Separation of Powers**
   - **`ai` (`AIDriver`)** can only **drive** (`ai.achieve(goal)`) and **sense** (`ai.read(prompt, schema)`).
   - There is **deliberately NO `ai.assert_that()` or `ai.verify()` API**.
   - `ai.achieve()` returning `GoalResult(completed=True)` **never** implies a test passed; it only means the actuator stopped clicking.
2. **Deterministic Human Oracle (`AssertionHarness`)**
   - Observes the real browser runtime directly via `BrowserDriver.attach_observer(...)` (HTTP traffic, console errors, uncaught page errors) and queries real DOM/browser state (`current_url`, `title`, `cookies`, `local_storage`, `page_text`).
   - Enforces runtime invariants (`no_console_errors`, `no_page_errors`, `no_5xx`, `no_4xx`, `max_failed_requests`, `allowed_domains`, `forbidden_url_patterns`, `max_step_duration_ms`).
   - Enforces declarative network contracts (`expect_network`) with real Pydantic v2 `request_schema` / `response_schema` validation and custom validators.
   - Automatically verifies at `pytest` teardown—so forgetting `harness.verify()` never creates a silent false positive.
3. **Synchronous-First Pytest Ergonomics**
   - All public APIs (`PlaywrightDriver`, `AIDriver`, `AssertionHarness`, `LLMProvider`) are synchronous, matching `pytest` and `playwright.sync_api` without `async`/`await` boilerplate.
4. **Zero-Bloat Native LLM Adapters**
   - OpenAI, Anthropic Claude, and Google Gemini adapters talk directly to official REST APIs via `httpx.Client` (no heavy, conflicting multi-SDK dependency trees), and accept an optional `transport: httpx.BaseTransport | None = None` for 100% deterministic offline testing.
5. **Acyclic Dependency Graph**
   - `types.py`, `protocols.py`, `exceptions.py` ← foundation (depends only on stdlib + `pydantic`).
   - `core/` ← depends ONLY on foundation + `playwright`/`httpx`/`pillow`.
   - `reporter/` ← depends ONLY on foundation + stdlib.
   - `harness/` ← depends on foundation; `harness/plugin.py` and `harness/cli.py` wire `core` and `reporter` together.

---

## 2. Data Flow

```
                     ┌─────────────────────────────────────────┐
                     │           Pytest Test Function          │
                     │   def test_checkout(ai, harness): ...   │
                     └───────────────┬──────────┬──────────────┘
                                     │          │
             ai.achieve(goal) /      │          │  harness.invariants(...)
             ai.read(prompt, schema) │          │  harness.expect_network(...)
                                     ▼          │  harness.expect_url(...)
                     ┌───────────────────────┐  │
                     │   core.AIDriver       │  │  HarnessHook events
                     │  (Bounded Clicker +   │──┼──────────────────────┐
                     │   Typed Sensor)       │  │                      │
                     └─────┬───────────┬─────┘  ▼                      ▼
                           │           │   ┌──────────────────────────────────┐
       decide_action() /   │           │   │     harness.AssertionHarness     │
       extract()           │           │   │  + harness.ZeroTrustEvaluator    │
                           ▼           │   └────────────────▲─────────────────┘
           ┌───────────────────────┐   │                    │
           │  core.providers.*     │   │  snapshot() /      │ real-time events:
           │ OpenAI/Anthropic/     │   │  execute_action()  │ network, console,
           │ Gemini/MockProvider   │   │                    │ pageerror
           └───────────────────────┘   ▼                    │
                           ┌────────────────────────────────┴──┐
                           │     core.PlaywrightDriver         │
                           │  + core.grounding (Set-of-Mark)   │
                           └───────────────────────────────────┘
                                                │
                                  teardown / CLI `reinwright report`
                                                ▼
                           ┌───────────────────────────────────┐
                           │   TestEvidence (JSON)             │
                           │        ▼                          │
                           │   reporter.html_report            │
                           │   (Self-Contained HTML Report)    │
                           └───────────────────────────────────┘
```

---

## 3. Repository Layout & Strict Disjoint File Ownership

Every Phase 2 worker owns a **strictly disjoint** set of files. No worker may edit files owned by `architect` or another worker.

| Owner | Owned Files / Directories | Responsibilities |
| :--- | :--- | :--- |
| **`architect`** (Phase 1 — DONE) | `ARCHITECTURE.md`, `pyproject.toml`, `src/reinwright/__init__.py`, `src/reinwright/types.py`, `src/reinwright/protocols.py`, `src/reinwright/exceptions.py` | Shared Pydantic contracts, Protocols, exceptions, packaging, architecture spec. |
| **`core`** (Phase 2) | `src/reinwright/core/__init__.py`<br>`src/reinwright/core/driver.py`<br>`src/reinwright/core/grounding.py`<br>`src/reinwright/core/agent.py`<br>`src/reinwright/core/providers/__init__.py`<br>`src/reinwright/core/providers/base.py`<br>`src/reinwright/core/providers/openai.py`<br>`src/reinwright/core/providers/anthropic.py`<br>`src/reinwright/core/providers/gemini.py`<br>`src/reinwright/core/providers/mock.py` | Playwright driver, Set-of-Mark grounding + Pillow screenshot annotation, bounded AI Clicker (`achieve`), typed sensor (`read`), 3 native `httpx` LLM providers, provider factory, `MockProvider`. |
| **`harness`** (Phase 2) | `src/reinwright/harness/__init__.py`<br>`src/reinwright/harness/assertions.py`<br>`src/reinwright/harness/evaluator.py`<br>`src/reinwright/harness/plugin.py`<br>`src/reinwright/harness/cli.py` | `AssertionHarness`, `ZeroTrustEvaluator`, native `pytest` plugin (`ai` & `harness` fixtures + CLI options + automatic teardown verification + report generation), CLI (`reinwright init`, `reinwright report`). |
| **`reporter`** (Phase 2) | `src/reinwright/reporter/__init__.py`<br>`src/reinwright/reporter/html_report.py`<br>`src/reinwright/reporter/summary.py`<br>`README.md`<br>`LICENSE`<br>`CONTRIBUTING.md`<br>`CHANGELOG.md`<br>`.gitignore`<br>`.github/workflows/ci.yml` | Self-contained HTML Evidence Report generator (embedded base64 screenshots with markers, network table, invariants & assertions PASS/FAIL table), JSON evidence save/load & terminal summary, full OSS docs & CI. |
| **`qa`** (Phase 2 / Verification) | `tests/**` (all test files & `tests/conftest.py`)<br>`examples/**` (`examples/README.md`, `examples/test_saucedemo.py`, `examples/test_the_internet.py`, `examples/test_todomvc.py`) | Comprehensive offline unit & integration test suite, live E2E example suite, running `ruff check`, offline `pytest`, verifying generated HTML report, and live E2E if an API key is present. |

---

## 4. Exact Public Interfaces & Contracts for Phase 2 Workers

### 4.1 `core` (`src/reinwright/core/`)

#### `reinwright.core.grounding`
- `extract_page_snapshot(page: Any, *, annotate_som: bool = True, max_elements: int = 120, include_screenshot: bool = True) -> PageSnapshot`
  - Extracts interactive visible elements (`a`, `button`, `input`, `textarea`, `select`, `[role="button"]`, `[role="link"]`, `[role="checkbox"]`, `[role="tab"]`, `[onclick]`, `[contenteditable="true"]`) with bounding boxes, ARIA roles/labels, visible text, placeholder, input type, href, value, and a stable selector.
  - Assigns sequential `mark_id` starting at `1`.
  - Captures PNG screenshot (`screenshot_b64`) and, when `annotate_som=True`, draws numbered Set-of-Mark bounding boxes with Pillow into `annotated_screenshot_b64` (never mutating the page DOM permanently).
- `draw_action_marker(screenshot_png: bytes, x: float, y: float, label: str = "") -> bytes`
  - Uses Pillow (`PIL.Image`, `PIL.ImageDraw`) to draw a high-visibility concentric target ring + optional pill label at `(x, y)` on a copy of the screenshot for the Evidence Report.

#### `reinwright.core.driver`
- `class PlaywrightDriver` (implements `reinwright.protocols.BrowserDriver`):
  - `__init__(self, page: Any, *, annotate_som: bool = True, max_elements: int = 120, include_screenshots: bool = True)`
  - `goto(self, url: str) -> None`
  - `snapshot(self) -> PageSnapshot`
  - `execute_action(self, action: AgentAction, marks: Sequence[ElementMark]) -> ActionOutcome`
    - Resolves `action.mark_id` via `marks` (falling back to `(action.x, action.y)` when provided); raises or returns failed `ActionOutcome` if target is missing.
    - Supports all `ActionType` values (`click`, `fill`, `type`, `select`, `press`, `scroll`, `navigate`, `wait`, `done`, `fail`).
    - Records `target_x`, `target_y`, `target_description`, `url_after`, `duration_ms`, and post-action `screenshot_b64` (with action marker drawn when coordinates exist).
  - `current_url(self) -> str`, `title(self) -> str`, `page_text(self) -> str`, `cookies(self) -> list[dict[str, Any]]`, `local_storage(self) -> dict[str, str]`
  - `attach_observer(self, *, on_network=None, on_console_error=None, on_page_error=None) -> None`
    - Hooks Playwright `page.on("response")`, `page.on("requestfailed")`, `page.on("console")` (filtering `msg.type == "error"`), and `page.on("pageerror")`.
    - Safely parses JSON request/response bodies when `content-type` indicates JSON (never crashing on binary/unreadable bodies).
  - `close(self) -> None`

#### `reinwright.core.agent`
- `class AIDriver`:
  - `__init__(self, driver: BrowserDriver, provider: LLMProvider, *, config: AgentConfig | None = None, hooks: Sequence[HarnessHook] | None = None)`
  - `achieve(self, goal: str, *, max_steps: int | None = None, timeout_s: float | None = None, context: str | None = None) -> GoalResult`
    - Bounded loop:
      1. Notify hooks `on_goal_start(goal)`.
      2. Before each step, check wall-clock `timeout_s` → raise `GoalTimeoutError`.
      3. Capture `snapshot = driver.snapshot()`.
      4. Call `action = provider.decide_action(goal=goal, snapshot=snapshot, history=steps, context=context)`.
      5. If `action.action == ActionType.DONE`: record final step, notify hooks, return `GoalResult(completed=True, ...)`.
      6. If `action.action == ActionType.FAIL`: record final step, notify hooks, raise `ActionExecutionError(action.reason or "AI reported failure")`.
      7. Execute `outcome = driver.execute_action(action, snapshot.marks)`. Annotate screenshot with click/action marker if `target_x`/`target_y` present and raw screenshot available.
      8. Append `StepRecord`, notify hooks `on_step_complete(step)`.
      9. If step budget exhausted without `DONE` → raise `MaxStepsExceededError(goal, limit)`.
  - `read(self, prompt: str, schema: type[T], *, include_screenshot: bool = True) -> T`
    - Uses Pydantic `TypeAdapter(schema)` so `schema` can be ANY Pydantic `BaseModel` subclass **or** Python primitive/generic (`int`, `float`, `str`, `bool`, `list[str]`, `dict[str, Any]`, etc.)!
    - Generates JSON schema via `TypeAdapter(schema).json_schema()` (wrapping primitive schemas cleanly in `{"type": "object", "properties": {"value": <inner>}, "required": ["value"]}` when talking to LLMs that require top-level object JSON, then unwrapping `"value"`).
    - Calls `provider.extract(...)` and validates strictly with `TypeAdapter(schema).validate_python(...)`.
    - On validation failure, records failed `ExtractionRecord` to hooks and raises `SensorValidationError`.
    - On success, records `ExtractionRecord` to hooks and returns the strongly typed `T`.

#### `reinwright.core.providers`
- `create_provider(config: ProviderConfig) -> LLMProvider`
  - Reads default API keys from env if `config.api_key` is None:
    - `openai` → `OPENAI_API_KEY` (default model: `"gpt-4o-mini"`)
    - `anthropic` → `ANTHROPIC_API_KEY` (default model: `"claude-3-5-sonnet-latest"`)
    - `gemini` → `GEMINI_API_KEY` (default model: `"gemini-2.5-flash"`)
    - `mock` → returns `MockProvider()`
  - Raises `ProviderError` if an API key is missing for non-mock providers or provider is unknown.
- `OpenAIProvider(config: ProviderConfig, *, transport: httpx.BaseTransport | None = None)`
  - POST `{base_url or "https://api.openai.com/v1"}/chat/completions` with `response_format={"type": "json_object"}` and multimodal `image_url` (base64 data URI) when screenshot is available.
- `AnthropicProvider(config: ProviderConfig, *, transport: httpx.BaseTransport | None = None)`
  - POST `{base_url or "https://api.anthropic.com/v1"}/messages` with `anthropic-version: 2023-06-01`, `x-api-key`, multimodal base64 image block, and JSON-only structured output (or tool-use schema enforcement).
- `GeminiProvider(config: ProviderConfig, *, transport: httpx.BaseTransport | None = None)`
  - POST `{base_url or "https://generativelanguage.googleapis.com/v1beta"}/models/{model}:generateContent` with `x-goog-api-key` header, `inlineData` image part, and `generationConfig.responseMimeType = "application/json"`.
- `MockProvider(actions: Sequence[AgentAction | dict[str, Any]] = (), extractions: Sequence[Any] = ())`
  - Deterministic scripted provider for offline tests and demos. Records every call (`action_calls`, `extract_calls`) for test assertions.

---

### 4.2 `harness` (`src/reinwright/harness/`)

#### `reinwright.harness.evaluator`
- `class ZeroTrustEvaluator`:
  - `evaluate(*, invariants: InvariantConfig, network_records: Sequence[NetworkRecord], network_rules: Sequence[RegisteredNetworkRule], console_errors: Sequence[str], page_errors: Sequence[str], steps: Sequence[StepRecord], assertions: Sequence[AssertionResult]) -> VerificationReport`
  - Deterministically evaluates:
    1. All active `InvariantConfig` rules:
       - `no_console_errors`: fails if `len(console_errors) > 0`
       - `no_page_errors`: fails if `len(page_errors) > 0`
       - `no_5xx`: fails if any `NetworkRecord.status` is in `500..599`
       - `no_4xx`: fails if any `NetworkRecord.status` is in `400..499`
       - `max_failed_requests`: fails if count of `NetworkRecord.failed == True` exceeds threshold
       - `allowed_domains`: fails if any visited step URL (`url_before`/`url_after`) has a hostname outside `allowed_domains` (matching exact domain or subdomain)
       - `forbidden_url_patterns`: fails if any visited URL or network URL matches any regex/substring pattern
       - `max_step_duration_ms`: fails if any `StepRecord.duration_ms > max_step_duration_ms`
    2. All registered network expectations (`url_pattern` regex or substring match, `method` case-insensitive, `status` exact, `status_range` inclusive `(low, high)`, `min_calls`, `max_calls`, Pydantic `request_schema` validation on matching records, Pydantic `response_schema` validation on matching records, custom `request_validator` / `response_validator` callables).
    3. All recorded `AssertionResult` entries (any `passed == False` fails the report).
  - Returns `VerificationReport(passed=..., invariant_violations=..., network_results=..., assertion_results=...)`.

#### `reinwright.harness.assertions`
- `class AssertionHarness` (implements `reinwright.protocols.HarnessHook`):
  - `__init__(self, driver: BrowserDriver | None = None, *, test_name: str = "unnamed_test", invariants: InvariantConfig | None = None)`
    - Automatically calls `driver.attach_observer(...)` if `driver` is provided.
  - Fluent configuration:
    - `invariants(self, *, no_console_errors=None, no_page_errors=None, no_5xx=None, no_4xx=None, max_failed_requests=None, allowed_domains=None, forbidden_url_patterns=None, max_step_duration_ms=None) -> AssertionHarness`
    - `expect_network(self, url_pattern: str, *, method=None, status=None, status_range=None, request_schema=None, response_schema=None, request_validator=None, response_validator=None, min_calls=1, max_calls=None, description=None) -> AssertionHarness`
  - Deterministic browser state assertions (query `driver` directly, append & return `AssertionResult`):
    - `expect_url(self, pattern: str, *, regex: bool = False, name: str | None = None) -> AssertionResult`
    - `expect_title(self, expected: str, *, exact: bool = False, name: str | None = None) -> AssertionResult`
    - `expect_cookie(self, name: str, *, value: str | None = None, exists: bool = True) -> AssertionResult`
    - `expect_local_storage(self, key: str, *, value: str | None = None, exists: bool = True) -> AssertionResult`
    - `expect_text(self, text: str, *, present: bool = True, name: str | None = None) -> AssertionResult`
    - `record_assertion(self, name: str, passed: bool, message: str = "", expected: Any = None, actual: Any = None, category: str = "custom") -> AssertionResult`
  - Event recording & `HarnessHook` methods:
    - `record_network(self, record: NetworkRecord) -> None`
    - `record_console_error(self, message: str) -> None`
    - `record_page_error(self, message: str) -> None`
    - `on_goal_start(self, goal: str) -> None`
    - `on_step_complete(self, step: StepRecord) -> None`
    - `on_goal_end(self, result: GoalResult) -> None`
    - `on_extraction(self, record: ExtractionRecord) -> None`
  - Verdict & Evidence:
    - `evaluate(self) -> VerificationReport`
    - `verify(self) -> VerificationReport`
      - Raises `InvariantViolationError` if invariants failed (and no network/other override, or attaches full `VerificationReport`), `NetworkContractError` if network contracts failed (when invariants passed), or `ZeroTrustViolationError` for combined/state/custom assertion failures. All inherit from `ZeroTrustViolationError`!
    - `build_evidence(self, *, status: TestStatus | None = None, error_message: str | None = None, metadata: dict[str, Any] | None = None) -> TestEvidence`

#### `reinwright.harness.plugin`
- Native `pytest11` plugin registered as `reinwright = "reinwright.harness.plugin"`.
- Pytest CLI options (`pytest_addoption`):
  - `--reinwright-provider` (default env `REINWRIGHT_PROVIDER` or `"openai"`)
  - `--reinwright-model` (default env `REINWRIGHT_MODEL` or `None`)
  - `--reinwright-api-key` (default `None`)
  - `--reinwright-base-url` (default `None`)
  - `--reinwright-browser` (default `"chromium"`, choices: `chromium`, `firefox`, `webkit`)
  - `--reinwright-headed` (`action="store_true"`)
  - `--reinwright-max-steps` (int, default `15`)
  - `--reinwright-timeout` (float, default `90.0`)
  - `--reinwright-report-dir` (default `".reinwright-report"`)
  - `--reinwright-no-auto-verify` (`action="store_true"`)
- Fixtures:
  - `reinwright_provider_config -> ProviderConfig`
  - `reinwright_agent_config -> AgentConfig`
  - `reinwright_driver -> BrowserDriver` (launches Playwright browser/page lazily ONLY when a test actually requests `reinwright_driver`, `ai`, or `harness`! Never launches Playwright for plain unit tests that don't use these fixtures.)
  - `harness -> AssertionHarness` (wired to `reinwright_driver` when available; automatically evaluates/verifies on teardown unless `--reinwright-no-auto-verify` is set or test already failed; always saves `TestEvidence` into the session collector).
  - `ai -> AIDriver` (wired to `reinwright_driver`, provider from `create_provider(...)`, and `hooks=[harness]`).
- Session finish (`pytest_sessionfinish`):
  - If any `TestEvidence` objects were collected during the session, writes `evidence.json` (via `save_evidence`) and `report.html` (via `generate_html_report`) into `--reinwright-report-dir`.

#### `reinwright.harness.cli`
- `main(argv: list[str] | None = None) -> int` using stdlib `argparse` (zero extra CLI dependencies):
  - `reinwright init [directory]` — creates a starter `tests/test_reinwright_example.py` and `.env.example` (respecting existing files unless `--force` is passed).
  - `reinwright report <evidence_path> [--output <html_path>] [--title <title>]` — loads JSON evidence via `load_evidence(...)`, writes standalone HTML report via `generate_html_report(...)`, prints colored/clean terminal summary via `format_terminal_summary(...)`, and returns exit code `0` if all tests passed or `1` if any test failed.

---

### 4.3 `reporter` (`src/reinwright/reporter/`)

#### `reinwright.reporter.html_report`
- `render_html_report(evidences: Sequence[TestEvidence] | TestEvidence, *, title: str = "Reinwright Evidence Report") -> str`
  - Produces a **100% self-contained single-file HTML5 document** (inline CSS + minimal vanilla JS, zero external CDNs or network fonts, all screenshots embedded as `data:image/png;base64,...`).
  - Displays:
    - Executive summary header (total tests, passed, failed, error, pass rate, total steps, total duration, Zero-Trust badge).
    - Per-test collapsible/tabbed Evidence Card with:
      - Status badge (`PASSED` / `FAILED` / `ERROR`), test name, duration, error banner (if any).
      - Goals list (`ai.achieve` objectives).
      - **Step-by-step Action Timeline**: step number, action badge (`CLICK`, `FILL`, etc.), target mark/coordinates, AI reason, URL before→after, duration, and interactive/clickable screenshot viewer (toggle between annotated Set-of-Mark/click-marker view and raw screenshot when both exist).
      - **Invariants & Assertions PASS/FAIL Table**: every invariant violation, network contract result, state assertion, and custom assertion with expected vs actual values and clear green/red badges.
      - **Captured Network Table**: method, URL, status code badge (2xx green, 4xx amber, 5xx/failed red), duration, expandable request/response JSON payload preview.
      - **Typed Extractions (`ai.read`) Table**: prompt, schema name, validated output / error.
      - **Runtime Console & Page Errors** section (highlighted if non-empty).
  - Escapes all user/page strings safely (`html.escape`) to prevent XSS in generated reports!
- `generate_html_report(evidences: Sequence[TestEvidence] | TestEvidence, output_path: str | Path, *, title: str = "Reinwright Evidence Report") -> Path`
  - Creates parent directories if needed, writes UTF-8 HTML, returns resolved `Path`.
- `class HTMLReportSink` (implements `reinwright.protocols.EvidenceSink`):
  - `write(self, evidences: Sequence[TestEvidence], output_path: str | Path) -> Path`

#### `reinwright.reporter.summary`
- `save_evidence(evidence: TestEvidence | Sequence[TestEvidence], path: str | Path) -> Path`
  - Serializes `list[TestEvidence]` as indented JSON using Pydantic v2 (`TypeAdapter(list[TestEvidence]).dump_json(...)`).
- `load_evidence(path: str | Path) -> list[TestEvidence]`
  - Loads either a single `TestEvidence` JSON object, a JSON array of `TestEvidence`, or a directory containing `*.json` evidence files.
- `format_terminal_summary(evidences: Sequence[TestEvidence]) -> str`
  - Formats a concise, readable plain-text summary table for CLI output showing each test's status, steps, assertions, network calls, invariants, and failures.

---

### 4.4 `qa` (`tests/` and `examples/`)
- Offline test suite must run completely without internet access or real LLM API keys (using `FakeBrowserDriver`, `MockProvider`, and `httpx.MockTransport`).
- Must verify all Zero-Trust failure paths:
  - Broken invariants (`no_console_errors`, `no_page_errors`, `no_5xx`, `no_4xx`, `max_failed_requests`, `allowed_domains`, `forbidden_url_patterns`, `max_step_duration_ms`).
  - Missing or invalid network contracts (wrong status, missing call, exceeded `max_calls`, Pydantic `request_schema` or `response_schema` mismatch, custom validator failure).
  - Actuator limits (`MaxStepsExceededError`, `GoalTimeoutError`, `ActionExecutionError` on `ActionType.FAIL`).
  - Sensor schema failures (`SensorValidationError` on invalid Pydantic model or primitive output from `ai.read`).
  - All 3 native provider adapters (`OpenAIProvider`, `AnthropicProvider`, `GeminiProvider`) via `httpx.MockTransport` + `create_provider` factory + `MockProvider`.
  - Pytest plugin lifecycle & automatic Zero-Trust teardown verification.
  - CLI (`reinwright init`, `reinwright report`) and self-contained HTML Evidence Report generation (including XSS escaping and embedded base64 screenshots).
- Ready-to-run live E2E examples in `examples/`:
  - `examples/test_saucedemo.py` (`https://www.saucedemo.com/`)
  - `examples/test_the_internet.py` (`https://the-internet.herokuapp.com/`)
  - `examples/test_todomvc.py` (`https://demo.playwright.dev/todomvc/`)
  - `examples/README.md` with exact setup & run instructions.
