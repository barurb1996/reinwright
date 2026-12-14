# Reinwright Architecture Specification (v1.0.0)

> **Philosophy: "AI Drives & Probes, Human Judges" (Zero-Trust Toward AI)**
>
> AI is a probabilistic browser actuator, API probe generator, and typed data sensor—never a test oracle.
> Every PASS/FAIL verdict in Reinwright is rendered exclusively by deterministic human code,
> runtime invariants, strict Pydantic v2 / OpenAPI / CDC contracts, SLA speed budgets, and security/accessibility rules.

---

## 1. Architectural Principles

1. **Strict Separation of Powers (Zero-Trust)**
   - **`ai` (`AIDriver`)** can only **drive** (`ai.achieve(goal)`) and **sense** (`ai.read(prompt, schema)`).
   - **`ai_api` (`AIAPIExplorer`)** can only **propose bounded API probes** within explicit `allowed_methods`, `allowed_paths`, and `max_requests` limits enforced deterministically before any HTTP call is sent.
   - **There is deliberately NO `assert_that()`, `verify()`, `ai_assert()`, or `judge()` method or function anywhere in `core/` or `api/`.**
   - `ai.achieve()` returning `GoalResult(completed=True)` **never** implies a test passed; it only means the actuator stopped clicking.
2. **Deterministic Human Oracle (`AssertionHarness` & `ZeroTrustEvaluator`)**
   - Observes the real browser and API runtime directly (HTTP traffic, GraphQL errors, WebSocket frames, console errors, uncaught page errors, cookies, `localStorage`, URL, title, DOM text).
   - Enforces runtime invariants, Pydantic v2 `expect_network()` contracts, OpenAPI 3.0/3.1 conformance, Consumer-Driven Contracts, WebSocket stream rules, Visual Regression Diffs, Core Web Vitals & Load SLA budgets, WCAG 2.1 A/AA accessibility checks, and Security/Secret-Leak hygiene.
   - Automatically verifies at `pytest` teardown—so forgetting `harness.verify()` never creates a silent false positive.
3. **Synchronous-First Pytest Ergonomics**
   - All public APIs (`PlaywrightDriver`, `AIDriver`, `ReinwrightAPIClient`, `AIAPIExplorer`, `AssertionHarness`, `LoadRunner`, `LLMProvider`) are synchronous, matching `pytest` and `playwright.sync_api` without `async`/`await` boilerplate.
4. **Zero-Bloat Packaging & Native Adapters**
   - `[project].dependencies` in `pyproject.toml` contains strictly 4 packages: `playwright`, `pydantic`, `httpx`, and `pillow`.
   - Optional dependencies (such as `pyyaml` for YAML OpenAPI specs) live strictly in `[project.optional-dependencies]`.
   - OpenAI, Anthropic Claude, Google Gemini, and local Ollama adapters communicate directly over REST via `httpx.Client`, accepting `transport: httpx.BaseTransport | None = None` for 100% offline testability.
5. **Strict Acyclic Dependency Graph (Enforced by AST Guard)**
   - **Foundation** (`types.py`, `protocols.py`, `exceptions.py`): depends ONLY on Python stdlib + `pydantic` + foundation modules. `__init__.py` top-level runtime imports never eagerly load pillar or harness modules (using `TYPE_CHECKING` + `_LAZY_EXPORTS`).
   - **Independent Pillars** (`core/`, `api/`, `contracts/`, `perf/`, `audits/`, `reporter/`): NEVER import each other and NEVER import `harness/` (even inside functions or `if TYPE_CHECKING:`). All cross-pillar data flows exclusively through `reinwright.types`, `reinwright.protocols`, and `reinwright.exceptions`.
   - **Wiring Layer** (`harness/`): the ONLY subsystem permitted to import across the 6 pillars (`AssertionHarness`, `ZeroTrustEvaluator`, `plugin.py`, `cli.py`).
   - Verified automatically on every run by `tests/test_architecture_imports.py`.

---

## 2. Dependency & Data Flow Diagram

```text
Foundation Layer (stdlib + pydantic ONLY):
  reinwright.types  |  reinwright.protocols  |  reinwright.exceptions
       │
       ├──► reinwright.core       (PlaywrightDriver, Grounding, AIDriver, ReplayCache, Visual, Providers)
       ├──► reinwright.api        (ReinwrightAPIClient, APIResponse, AIAPIExplorer)
       ├──► reinwright.contracts  (OpenAPIValidator, Schema Drift, CDC Pact-lite, Realtime WS)
       ├──► reinwright.perf       (Web Vitals, LoadRunner, SLAGate, Journey Bridge)
       ├──► reinwright.audits     (WCAG 2.1 A/AA Auditor, Security Headers/Cookies/Secrets)
       ├──► reinwright.reporter   (HTML5 v2 + Inline SVG, JUnit XML, SARIF 2.1.0, xdist merge)
       │
       └──► reinwright.harness    (ONLY cross-pillar wiring layer)
              ├── AssertionHarness   (implements HarnessHook, wires observers + all 6 pillars)
              ├── ZeroTrustEvaluator (renders deterministic VerificationReport + typed exceptions)
              ├── plugin.py          (lazy Playwright launch, decoupled api/harness fixtures, xdist)
              └── cli.py             (init, report, verify-contract, perf-compare, doctor)
```

```text
                     ┌─────────────────────────────────────────┐
                     │           Pytest Test Function          │
                     │  def test_flow(api, ai, harness): ...   │
                     └──────┬─────────────────────┬────────────┘
                            │                     │
      api.get/post() /      │                     │  harness.invariants(...)
      ai.achieve(goal) /    │                     │  harness.expect_network / openapi / visual
      ai.read(prompt, cls)  │                     │  harness.collect_web_vitals / run_load_test
                            ▼                     │  harness.audit_a11y / audit_security
         ┌──────────────────────────────┐         │
         │  core.AIDriver / api.Client  │─────────┼────────────────────┐
         │  (Actuators, Sensors, Probes)│         │  HarnessHook /     │
         └──────┬────────────────┬──────┘         ▼  on_record events  ▼
                │                │      ┌────────────────────────────────────┐
                │                │      │      harness.AssertionHarness      │
                ▼                │      │   + harness.ZeroTrustEvaluator     │
     ┌──────────────────┐        │      └─────────────────▲──────────────────┘
     │ core.providers.* │        │                        │
     │ OpenAI/Anthropic/│        ▼                        │ real-time events:
     │ Gemini/Ollama/   │   ┌───────────────────────┐     │ network, ws, console,
     │ MockProvider +   │   │ core.PlaywrightDriver │─────┘ pageerror
     │ ReplayCacheStore │   │ + ShadowDOM/iframe    │
     └──────────────────┘   └───────────────────────┘
                                        │
                        teardown / xdist merge / CLI
                                        ▼
                       ┌─────────────────────────────────┐
                       │         TestEvidence            │
                       │    ▼          ▼           ▼     │
                       │ HTML5 v2   JUnit XML  SARIF 2.1 │
                       └─────────────────────────────────┘
```

---

## 3. Subsystem Responsibilities & Layout

### Foundation (`src/reinwright/`)
- `types.py`: Strict Pydantic v2 contracts (`ConfigDict(extra="forbid")`) for steps, network, WebSockets, OpenAPI/CDC contracts, Web Vitals, load tests, SLA budgets, visual diffs, accessibility reports, security findings, token usage, and `TestEvidence`. All v1.0.0 additions provide safe defaults preserving 100% `v0.1.0` backward compatibility.
- `protocols.py`: `@runtime_checkable` structural Protocols (`LLMProvider`, `BrowserDriver`, `HarnessHook`, `EvidenceSink`, `TokenAwareProvider`, `RouteMockableDriver`, `APIClientProtocol`).
- `exceptions.py`: `ZeroTrustViolationError` hierarchy (`InvariantViolationError`, `NetworkContractError`, `ContractViolationError`, `SLABudgetError`, `AccessibilityViolationError`, `SecurityViolationError`, `VisualRegressionError`) plus operational errors (`MaxStepsExceededError`, `GoalTimeoutError`, `ActionExecutionError`, `SensorValidationError`, `ProviderError`, `ReplayCacheError`, `ContractSchemaError`).
- `__init__.py`: Eager exports for foundation contracts + `_LAZY_EXPORTS` / `TYPE_CHECKING` for subsystem entrypoints.

### Independent Pillars (`src/reinwright/<pillar>/`)
1. **`core/`** (`agent.py`, `driver.py`, `grounding.py`, `replay_cache.py`, `visual.py`, `providers/`):
   - Set-of-Mark DOM extraction with open `shadowRoot` and `<iframe>` traversal + DOM-only mode (`include_screenshot=False`).
   - `PlaywrightDriver`: 17 `ActionType`s (`click`, `fill`, `type`, `select`, `press`, `scroll`, `navigate`, `wait`, `done`, `fail`, `hover`, `double_click`, `right_click`, `drag_and_drop`, `upload_file`, `handle_dialog`, `switch_tab`), `mock_route`/`clear_routes`, and WebSocket frame observer.
   - `ReplayCacheStore`: atomic SHA-256 `(goal, path, step_index, marks) -> AgentAction` persistence supporting `off`, `record`, `replay` (0 LLM calls), and `heal` (recovers broken steps only).
   - `visual.py`: Pillow pixel comparison (`compare_screenshots`) with `MaskRegion`, mismatch ratio threshold, and base64 diff PNG generation.
   - `providers/`: Native `httpx` adapters for OpenAI, Anthropic, Gemini, local `OllamaProvider`, token/cost telemetry (`MODEL_PRICING_PER_1M`), and scripted `MockProvider`.
2. **`api/`** (`client.py`, `assertions.py`, `explorer.py`):
   - `ReinwrightAPIClient`: synchronous `httpx.Client` wrapper for REST & `graphql()`, auth helpers (`bearer_auth`, `basic_auth`, `api_key_auth`), and automatic `redact_headers` masking sensitive headers before emitting `NetworkRecord`.
   - `APIResponse`: fluent deterministic assertions (`expect_status`, `expect_schema`, `expect_json_path`, `expect_header`, `expect_latency_under`, `expect_no_graphql_errors`).
   - `AIAPIExplorer`: bounded AI probe explorer enforcing `allowed_methods`, `allowed_paths`, host isolation, and `max_requests` prior to dispatch.
3. **`contracts/`** (`openapi.py`, `drift.py`, `cdc.py`, `realtime.py`):
   - `OpenAPIValidator`: OpenAPI 3.0 & 3.1 schema/path/status validator (`$ref`, `allOf`/`oneOf`/`anyOf`, nullable types, optional YAML loading via `pyyaml`).
   - `drift.py`: schema inference from traffic (`snapshot_traffic_schemas`) and breaking-change detection (`detect_schema_drift`).
   - `cdc.py`: `anonymize_value`, `ContractRecorder`, and deterministic `ContractVerifier` (0 LLM calls).
   - `realtime.py`: `RealtimeContractRule` and `RealtimeContractMatcher` for WebSocket/SSE traffic.
4. **`perf/`** (`web_vitals.py`, `load_runner.py`, `sla.py`, `journey_bridge.py`):
   - `collect_web_vitals`: captures LCP, CLS, INP, FCP, TTFB, DOM nodes, JS heap, and transfer KB.
   - `LoadRunner`: concurrent `ThreadPoolExecutor` + `httpx.Client` load generator supporting `constant_vus`, `ramp_up`, `spike`, `fixed_iterations` and exact percentiles (`p50`, `p90`, `p95`, `p99`).
   - `SLAGate` & `compare_perf_baselines`: deterministic SLA enforcement and regression detection.
   - `records_to_load_targets`: converts captured UI/API `NetworkRecord`s into load test targets.
5. **`audits/`** (`a11y.py`, `security.py`):
   - `a11y.py`: deterministic WCAG 2.1 Level A/AA JS auditor (`img-alt`, `form-label`, `button-name`, `link-name`, `html-has-lang`, `duplicate-id`, `heading-order`, `color-contrast`) filtered by `A11yImpact`.
   - `security.py`: security header checks, cookie flag audits, mixed-content detection, and `scan_secrets` (AWS, OpenAI, Anthropic, GitHub, PEM keys, hardcoded passwords, stack traces) with mandatory `mask_secret_match` redaction so raw secrets never enter `redacted_evidence`.
6. **`reporter/`** (`html_report.py`, `styles.py`, `scripts.py`, `sections.py`, `svg_charts.py`, `junit.py`, `sarif.py`, `merge.py`, `summary.py`):
   - Modular self-contained HTML5 v2 report (7 interactive tabs, inline SVG Network Waterfall & Percentile SLA charts, zero external CDNs, strict `html.escape(..., quote=True)`).
   - `JUnitXMLSink`, `SARIFSink` (SARIF 2.1.0), `save_worker_evidence` / `merge_evidences` for `pytest-xdist`, and terminal summary formatting.

### Wiring Layer (`src/reinwright/harness/`)
- `assertions.py`: `AssertionHarness` connecting all 6 pillars into a single deterministic test lifecycle.
- `evaluator.py`: `ZeroTrustEvaluator` evaluating all invariants, network contracts, pillar results, and state assertions.
- `plugin.py`: `pytest11` plugin with lazy `reinwright_driver`, browserless `api`/`ai_api` fixtures, CLI flags (`--reinwright-cache`, `--reinwright-update-baselines`, `--reinwright-no-screenshots`, `--reinwright-junit`, `--reinwright-sarif`), automatic teardown verification, and `pytest-xdist` worker collection & controller merge.
- `cli.py`: `reinwright init`, `reinwright report`, `reinwright verify-contract`, `reinwright perf-compare`, and `reinwright doctor`.

---

## 4. Compatibility & Security Guarantees

1. **Backward Compatibility**: All `v0.1.0` `TestEvidence` payloads, `FakeBrowserDriver`/`MockProvider` test doubles, and `HarnessHook` implementations remain 100% compatible.
2. **Secret Redaction**: Raw API keys, bearer tokens, and detected secrets are masked prior to recording (`redact_headers`, `anonymize_value`, `mask_secret_match`) and never appear in `VerificationReport`, HTML5 v2, JUnit XML, SARIF 2.1.0, or `reinwright doctor`.
3. **100% Offline Verification**: Every unit and cross-pillar integration test runs offline via `FakeBrowserDriver`, `MockProvider`, and `httpx.MockTransport`.
