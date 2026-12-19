# Reinwright Architecture Specification (v1.8.1)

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
2. **Deterministic Human Oracle (`AssertionHarness`, `AsyncAssertionHarness` & `ZeroTrustEvaluator`)**
   - Observes the real browser and API runtime directly (HTTP traffic, GraphQL errors, WebSocket frames, console errors, uncaught page errors, cookies, `localStorage`, URL, title, DOM text).
   - Enforces runtime invariants, Pydantic v2 `expect_network()` contracts, `jsonschema` (Draft 2020-12) OpenAPI 3.0/3.1 conformance, Consumer-Driven Contracts, WebSocket stream rules, Visual Regression Diffs, Core Web Vitals & Load SLA budgets, `axe-core` WCAG 2.0/2.1/2.2 accessibility audits (`[a11y]` + `engine="minimal"` fallback), and Security/Secret-Leak hygiene.
   - Automatically verifies at `pytest` teardown—so forgetting `harness.verify()` never creates a silent false positive.
3. **Sync-First with Native Async Parity**
   - Synchronous APIs (`PlaywrightDriver`, `AIDriver`, `ReinwrightAPIClient`, `AIAPIExplorer`, `AssertionHarness`, `LoadRunner`, `LLMProvider`) match standard `pytest` without boilerplate, while native async counterparts (`AsyncReinwrightAPIClient`, `AsyncAssertionHarness`, `AsyncPlaywrightZeroTrustBridge`, `async_harness`/`async_api_client` fixtures) support `pytest-asyncio` and `playwright.async_api` directly.
4. **Zero-Bloat Core + Optional Extras & Native Adapters**
   - `[project].dependencies` in `pyproject.toml` declares strictly **2 core direct Python runtime dependencies**: `pydantic>=2.7.0` and `httpx>=0.27.0` (**11** transitive runtime distributions on Python 3.11+ POSIX, **16** with `pytest`, **0 Node.js driver / 0 browser binaries**).
   - Optional runtime packages live strictly in `[project.optional-dependencies]` and are imported lazily (enforced by AST tests):
     - `web`: `playwright>=1.45.0`, `pillow>=10.3.0` (Browser E2E, Drop-In Playwright, Visual Diff)
     - `a11y`: `axe-playwright-python>=0.1.5` (full `axe-core` WCAG 2.0/2.1/2.2 audits)
     - `openapi` (alias `contracts`): `jsonschema>=4.23.0`, `pyyaml>=6.0` (Draft 2020-12 OpenAPI 3.0/3.1 validation & YAML loading)
     - `mcp`: `mcp>=1.0.0` (official Python MCP SDK transport; stdlib JSON-RPC 2.0 fallback requires zero extras)
     - `all`: all 6 optional runtime packages above
   - **Non-Python Binary Footprint Disclosure:** Installing `reinwright[web]` brings Playwright's bundled Node.js driver onto disk (`~52–155 MB` depending on OS), and running browser E2E requires `playwright install chromium` (`~210–630 MB`). Core `pip install reinwright` installs neither.
   - OpenAI, Anthropic Claude, Google Gemini, and local Ollama adapters communicate directly over REST via `httpx.Client`, accepting `transport: httpx.BaseTransport | None = None` for 100% offline testability.
5. **Strict Acyclic Dependency Graph (Enforced by AST Guard)**
   - **Foundation** (`types.py`, `protocols.py`, `exceptions.py`, `oracle_guard.py`, `redaction.py`, `xml_safe.py`): depends ONLY on Python stdlib + `pydantic` + foundation modules. `__init__.py` top-level runtime imports never eagerly load pillar or harness modules (using `TYPE_CHECKING` + `_LAZY_EXPORTS`). Ships PEP 561 `py.typed` with 0 `mypy` errors across `src/reinwright`.
   - **Independent Pillars** (`core/`, `api/`, `contracts/`, `perf/`, `audits/`, `reporter/`): NEVER import each other and NEVER import `harness/` (even inside functions or `if TYPE_CHECKING:`). All cross-pillar data flows exclusively through `reinwright.types`, `reinwright.protocols`, and `reinwright.exceptions`.
   - **Wiring Layer** (`harness/`): the ONLY subsystem permitted to import across the 6 pillars (`AssertionHarness`, `ZeroTrustEvaluator`, `plugin.py`, `cli.py`).
   - Verified automatically on every run by `tests/test_architecture_imports.py`.

---

## 2. Dependency & Data Flow Diagram

```text
Foundation Layer (stdlib + pydantic ONLY):
  reinwright.types | protocols | exceptions | oracle_guard | redaction | xml_safe
       │
       ├──► reinwright.core       (PlaywrightDriver, core/mobile/ AppiumW3CDriver, Compiler/eject, Grounding, Chaos, AIDriver, ReplayCache, Visual, Providers)
       ├──► reinwright.api        (ReinwrightAPIClient, AsyncReinwrightAPIClient, APIResponse, AIAPIExplorer, ASGI/WSGI Transports, OWASP Probes)
       ├──► reinwright.contracts  (OpenAPIValidator [jsonschema Draft 2020-12], Fuzzer, Traffic Snapshots, Schema Drift, CDC Pact-lite, Realtime WS/SSE)
       ├──► reinwright.perf       (Web Vitals, LoadRunner, SLAGate, Journey Bridge)
       ├──► reinwright.audits     (axe-core WCAG 2.0/2.1/2.2 Auditor + minimal fallback, Mobile A11y Auditor, Security Headers/CORS/Cookies/Secrets)
       ├──► reinwright.reporter   (HTML5 v2 + Inline SVG, Trends, JUnit XML, SARIF 2.1.0, xdist merge)
       │
       └──► reinwright.harness    (ONLY cross-pillar wiring layer)
              ├── AssertionHarness / AsyncAssertionHarness (lazy subsystems + HarnessHook)
              ├── ZeroTrustEvaluator (renders deterministic VerificationReport + typed exceptions)
              ├── oracles.py / upstream_mock.py / playwright_bridge.py / async_playwright_bridge.py / dotenv.py / xdist_merge.py / mcp_server.py
              ├── plugin.py          (lazy Playwright & MobileDriver, --reinwright-zero-trust, async fixtures, .env, xdist)
              └── cli.py             (init, report, summary, trends, eject, verify-contract, api-diff, perf-compare, doctor, mcp)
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
- `types.py`: Strict Pydantic v2 contracts (`ConfigDict(extra="forbid")`) for steps, network, WebSockets, OpenAPI/CDC contracts, Web Vitals, load tests, SLA budgets, visual diffs, web & mobile accessibility reports, security findings, mobile device profiles/configs/app logs, `OracleGuardEvent`, token usage, and `TestEvidence`. All additions provide safe defaults preserving 100% backward compatibility.
- `protocols.py`: `@runtime_checkable` structural Protocols (`LLMProvider`, `BrowserDriver`, `MobileDriver`, `HarnessHook`, `EvidenceSink`, `TokenAwareProvider`, `RouteMockableDriver`, `APIClientProtocol`).
- `exceptions.py`: `ZeroTrustViolationError` hierarchy (`AIOracleForbiddenError`, `InvariantViolationError`, `NetworkContractError`, `ContractViolationError`, `SLABudgetError`, `AccessibilityViolationError`, `SecurityViolationError`, `VisualRegressionError`) plus operational errors (`MaxStepsExceededError`, `GoalTimeoutError`, `ActionExecutionError`, `SensorValidationError`, `ProviderError`, `ReplayCacheError`, `ContractSchemaError`).
- `oracle_guard.py`: Foundation-only active Zero-Trust AI Oracle Guard (`validate_no_ai_oracle`, `OracleGuardMode`) enforcing Separation of Powers across `AIDriver` and `AIAPIExplorer` before any LLM call.
- `redaction.py`: Stdlib-only canonical secret redaction & evidence masking (`redact_headers`, `redact_url`, `redact_body`, `redact_inline_secrets`, `mask_inline_secrets`, `mask_secret_match`, `redact_secret`, `scrub_secret_values`) shared across all 6 pillars and `harness/`.
- `xml_safe.py`: Stdlib-only hardened XML parser (`safe_parse_xml`) rejecting `<!DOCTYPE`, `<!ENTITY`, null bytes, and >10 MiB payloads before `ET.fromstring` (XXE / Billion Laughs protection for mobile view hierarchies).
- `py.typed`: PEP 561 type marker verified with `mypy src/reinwright` in CI & Release gates.
- `__init__.py`: Slim curated `__all__` (~27 entrypoints) + `_LAZY_EXPORTS` / `_COMPAT_LAZY_EXPORTS` via `__getattr__` so optional extras and heavy pillars are never eagerly imported.

### Independent Pillars (`src/reinwright/<pillar>/`)
1. **`core/`** (`agent.py`, `compiler.py`, `extraction_recipes.py`, `loop_guard.py`, `cache.py`, `chaos.py`, `driver.py`, `grounding.py`, `mobile/`, `replay_cache.py`, `visual.py`, `providers/`):
   - Set-of-Mark DOM extraction with open `shadowRoot` and same-origin `<iframe>` text & element traversal + DOM-only mode (`include_screenshot=False`).
   - `compiler.py`: Eject-to-Playwright compiler (`compile_cache_to_playwright`, `compile_steps_to_playwright`) generating standalone sync or async Playwright tests (`--no-harness` for zero lock-in, secret redaction to `os.environ.get(...)`, AST validation).
   - `PlaywrightDriver` (lazy `reinwright[web]`): Web + mobile touch `ActionType`s (`click`, `fill`, `type`, `select`, `press`, `scroll`, `navigate`, `wait`, `done`, `fail`, `hover`, `double_click`, `right_click`, `drag_and_drop`, `upload_file` with `allowed_upload_dirs` confinement, `handle_dialog`, `switch_tab`, `tap`, `long_press`, `swipe`, `pinch`, `press_back`, `hide_keyboard`, `deep_link`, `background_app`), mobile web `DEVICE_PROFILES`, `mock_route`/`clear_routes`, RFC 8895 SSE & WebSocket frame observation, and `WeakKeyDictionary`/`WeakSet` lifecycle tracking.
   - `chaos.py`: Seeded deterministic `NetworkChaosController` / `simulate_network()` (`slow_3g`, `offline`, `flaky_503`, `jitter`).
   - `core/mobile/` (`grounding.py`, `appium_driver.py`): Zero-bloat stdlib XML Android UIAutomator2 & iOS XCUITest grounding (`MobileGrounding`), `WEBVIEW_*` JS DOM extraction & `local_storage()`, synchronous `AppiumW3CDriver` over `httpx.Client`, buffered `device_logs(clear=True)`, and 100% offline `FakeMobileDriver`.
   - `replay_cache.py` & `cache.py`: Cross-process `FileLock` (`WeakValueDictionary`) + atomic SHA-256 `(goal, path+query+hash, context_hash, step_index, marks) -> AgentAction` persistence with fuzzy element-fingerprint replay/healing (`find_fuzzy_action()`) and Live-DOM `ai.read()` extraction recipes supporting `off`, `record`, `replay` (0 LLM calls), and `heal`.
   - `visual.py` (lazy `reinwright[web]`): Pillow pixel comparison (`compare_screenshots`) with `MaskRegion`, `default_mobile_mask_regions`, mismatch ratio threshold, and base64 diff PNG generation.
   - `providers/`: Native `httpx` adapters for OpenAI, Anthropic, Gemini (including Gemini 2.5 `thinkingConfig` & `responseSchema`), local `OllamaProvider` (JSON Schema `format` + batching), thread-safe token/cost telemetry (`MODEL_PRICING_PER_1M`), bounded retry backoff, and scripted `MockProvider`.
2. **`api/`** (`client.py`, `async_client.py`, `assertions.py`, `explorer.py`, `transports.py`, `security_probes.py`):
   - `ReinwrightAPIClient` & `AsyncReinwrightAPIClient`: synchronous and native `async`/`await` `httpx` wrappers for REST, `graphql()`, and SSE streaming (`AsyncStreamingResponse`), thread-safe `RLock`, `from_asgi()`/`from_wsgi()` in-process clients (`SyncASGITransport` with ASGI 3.0 `lifespan` & timeout cancellation), auth helpers (`bearer_auth`, `basic_auth`, `api_key_auth`), and automatic URL/header/body redaction before emitting `NetworkRecord`.
   - `APIResponse`: raw `content: bytes` preservation and fluent deterministic assertions (`expect_status`, `expect_schema`, `expect_json_path`, `expect_header`, `expect_latency_under`, `expect_no_graphql_errors`).
   - `AIAPIExplorer`: bounded AI probe explorer enforcing `allowed_methods`, `allowed_paths`, multi-encoded path traversal blocking, host isolation, history secret redaction, `token_usage` telemetry, guardrail self-correction retries, and `max_requests` prior to dispatch.
   - `security_probes.py`: OWASP API #1 BOLA/IDOR `run_auth_matrix()` and concurrent barrier `run_idempotency_probe()`.
3. **`contracts/`** (`openapi.py`, `openapi_loader.py`, `openapi_params.py`, `openapi_schema.py`, `fuzzer.py`, `snapshot.py`, `drift.py`, `cdc.py`, `realtime.py`):
   - `OpenAPIValidator`: OpenAPI 3.0 & 3.1 schema/path/status/query/header/format/`Content-Type` validator backed by `jsonschema` (Draft 2020-12) and `pyyaml` (lazy `reinwright[openapi]` / `reinwright[contracts]`), supporting `$ref`, confined external refs, `allOf`/`oneOf`/`anyOf`, and nullable types.
   - `fuzzer.py`: Deterministic `$0.00` OpenAPI negative/boundary fuzzer (`generate_fuzz_cases`, `run_openapi_fuzz`) with query/header fuzzing and `servers` prefix handling.
   - `snapshot.py` & `drift.py`: Traffic schema snapshot baselines (`build_traffic_snapshot`, `compare_traffic_against_snapshot`, `diff_traffic_snapshots`) and directional breaking-change detection (`detect_schema_drift`).
   - `cdc.py`: `anonymize_value`, `ContractRecorder`, and deterministic `ContractVerifier` (0 LLM calls, response header verification & `[REDACTED]` placeholder handling).
   - `realtime.py`: `RealtimeContractRule`, `parse_sse_stream`, and `RealtimeContractMatcher` for WebSocket/SSE traffic.
4. **`perf/`** (`web_vitals.py`, `load_runner.py`, `sla.py`, `journey_bridge.py`):
   - `collect_web_vitals`: W3C CLS session window, W3C INP p98, `activationStart`-adjusted TTFB, LCP, FCP, DOM nodes, JS heap, and transfer KB.
   - `LoadRunner`: thread-safe concurrent `ThreadPoolExecutor` + `httpx.Client` load generator supporting `constant_vus`, `ramp_up`, `spike`, `fixed_iterations`, configurable `expected_statuses`, `error_buckets`, and exact percentiles (`p50`, `p90`, `p95`, `p99`).
   - `SLAGate`, `evaluate_web_vitals`, & `compare_perf_baselines`: deterministic SLA enforcement (rejecting empty runs by default) and regression detection with `absolute_floor_ms`.
   - `records_to_load_targets`: converts captured UI/API `NetworkRecord`s into load test targets with `same_origin_only`, error skipping, and `auth_headers` injection.
5. **`audits/`** (`a11y.py`, `mobile_a11y.py`, `security.py`):
   - `a11y.py`: deterministic `axe-core` WCAG 2.0/2.1/2.2 auditor via `axe-playwright-python` (lazy `reinwright[a11y]`, 90+ rules, modern CSS colors, Shadow DOM & same-origin `<iframe>` traversal) with explicit `engine="minimal"` 13-rule JS fallback, filtered by `A11yImpact`.
   - `mobile_a11y.py`: deterministic stdlib XML Android (`clickable`/`checkable`/`focusable`) & iOS accessibility auditor (`MobileA11yAuditor`, `audit_mobile_xml`) checking `mobile-a11y/missing-label`, `mobile-a11y/touch-target-size`, and list-scoped `mobile-a11y/duplicate-id`.
   - `security.py`: strict security header/CSP/HSTS/`nosniff` checks, CORS misconfiguration auditing (`audit_cors_headers`), cookie flag audits, mixed-content detection, and `scan_secrets` (AWS, OpenAI, Anthropic, GitHub, JWT, Bearer/Basic, URL userinfo/query params, PEM keys, hardcoded passwords, stack traces) with mandatory `mask_secret_match` redaction.
6. **`reporter/`** (`html_report.py`, `styles.py`, `scripts.py`, `sections/`, `svg_charts.py`, `junit.py`, `sarif.py`, `merge.py`, `summary.py`, `trends.py`):
   - Modular self-contained HTML5 v2 report (monotonic screenshot indexing, zero base64 duplication, v1.5 auth-matrix/fuzz/idempotency tabs, Oracle Guard, Mobile Device Logs & Mobile A11y, active vs ignored console/HTTP counts, inline SVG Network Waterfall & Percentile SLA charts, zero external CDNs, strict XSS escaping & full secret redaction).
   - `JUnitXMLSink` (pytest `classname` + `<testsuites>` aggregates), `SARIFSink` (SARIF 2.1.0 with `schemastore.org` schema URI, deterministic SHA-256 `partialFingerprints`, repo-relative POSIX URIs, and security invariant export), `trends.py` (oscillation-based flakiness, chronological `started_at` discovery, zero-baseline cost floor), `merge.py`, and `summary.py`.

### Wiring Layer (`src/reinwright/harness/`)
- `assertions.py`, `async_harness.py` & `subsystems.py`: `AssertionHarness` and `AsyncAssertionHarness` connecting all 6 pillars via lazy subsystems (`net`, `audits`, `oracles`, `chaos`, `contracts`), tagging negative probes with `is_negative_probe=True`, plus mobile a11y, device logs, and Oracle Guard hooks.
- `evaluator.py` + `invariants/` (`network.py`, `web_vitals.py`, `mobile.py`, `security_a11y.py`, `llm_budget.py`): unified `ZeroTrustEvaluator` evaluating all invariants (`allowed_domains`, `no_4xx`/`no_5xx`, `no_a11y_violations`, `no_app_crashes`/`no_anr`, `auth_matrix_reports`, `fuzz_reports`, `idempotency_reports`), network contracts (two-phase unredacted in-memory views with redacted violation output), pillar results, and state assertions.
- `dotenv.py`: Zero-dependency stdlib `.env` parser & `setdefault` auto-loader.
- `oracles.py`: Deterministic `SQLOracle` (URL-quoted read-only SQLite URIs, DB-API polling `rollback()`, parameterless query safety, non-transient fail-fast) and `WebhookCaptureServer` (`Transfer-Encoding: chunked` with `max_body_bytes` cap, constant-time `WebhookCall.verify_hmac()` with redacted persisted headers).
- `upstream_mock.py`: Zero-dependency stdlib `UpstreamMockServer` with 6 seeded chaos profiles.
- `playwright_bridge.py` & `async_playwright_bridge.py`: Drop-in `PlaywrightZeroTrustBridge` / `AsyncPlaywrightZeroTrustBridge` (`$0.00`, zero browser ownership, public protocol detachment).
- `xdist_merge.py`: Atomic `evidence.<worker_id>.json` shard persistence (respecting `screenshot_mode`), rerun deduplication keeping final attempt, and controller merge.
- `mcp_server.py`: Dual-transport stdio MCP server supporting the official Python `mcp` SDK (`reinwright[mcp]`, lazily imported) and a zero-dependency stdlib JSON-RPC 2.0 fallback with protocol negotiation (`2024-11-05`, `2025-03-26`, `2025-06-18`), DNS/redirect SSRF guard, `REINWRIGHT_MCP_ROOT` confinement, and 8 tools: 4 Coding-Agent Verification Gate tools (`verify_url`, `verify_flow`, `diff_api_contract`, `inspect_failure`) + 4 compatibility tools (`probe_url_zero_trust`, `run_zero_trust_tests`, `inspect_evidence`, `summarize_evidence`).
- `plugin.py`: `pytest11` plugin with `.env` auto-loading (`--reinwright-no-dotenv`), lazy polymorphic `reinwright_driver` & `mobile_driver`, zero-config `--reinwright-zero-trust` auto-attachment for sync/async `page` fixtures, `async_harness` & `async_api_client` fixtures, browserless `api`/`ai_api` fixtures, automatic teardown verification, and `pytest-xdist` controller merge.
- `cli.py`: `reinwright init` (`--template ui|api|mobile|full`), `reinwright report`, `reinwright summary`, `reinwright trends`, `reinwright eject`, `reinwright verify-contract`, `reinwright api-diff`, `reinwright perf-compare`, `reinwright doctor`, `reinwright mcp`, and `--no-dotenv`.

---

## 4. Compatibility & Security Guarantees

1. **Backward Compatibility**: All `v0.1.0` `TestEvidence` payloads, `FakeBrowserDriver`/`MockProvider` test doubles, and `HarnessHook` implementations remain 100% compatible.
2. **Secret Redaction**: Raw API keys, bearer tokens, and detected secrets are masked prior to recording (`redact_headers`, `anonymize_value`, `mask_secret_match`) and never appear in `VerificationReport`, HTML5 v2, JUnit XML, SARIF 2.1.0, or `reinwright doctor`.
3. **100% Offline Verification**: Every unit and cross-pillar integration test runs offline via `FakeBrowserDriver`, `MockProvider`, and `httpx.MockTransport`.
