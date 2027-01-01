# Changelog

All notable changes to **Reinwright** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [4.0.0] - 2027-01-01

### Focused 4-Pillar Reset, Drop-In Sync/Async Tracing, Security Hardening & Core-Only CI

#### Breaking Changes
- **Removed Native Mobile & Plugin Surface**: Removed `packages/reinwright-mobile/`, `src/reinwright/plugins.py`, mobile `ActionType`s, Appium `ElementMark` fields, `TestEvidence.extensions`, `InvariantConfig.plugin_options`, and `--reinwright-platform`. Playwright Mobile Web emulation (`DEVICE_PROFILES`, `--reinwright-device`) is preserved.
- **Removed `contracts/` Pillar**: Removed `src/reinwright/contracts/`, `[openapi]`/`[contracts]` extras, `diff_api_contract` MCP tool (now **3 MCP tools**: `verify_url`, `verify_flow`, `inspect_failure`), and CLI `verify-contract`/`api-diff`. Pydantic v2 validation (`expect_network`, `expect_api`, `expect_webhook`, `ai.read`) is preserved.
- **Removed `perf/` Load Tooling & Relocated `web_vitals`**: Removed `LoadRunner`, `SLAGate`, k6/Locust exporters, and CLI `perf-compare`. Moved `evaluate_web_vitals` and `WebVitalsSLAResult` to `reinwright.audits`.
- **Removed Legacy Shims & Aliases**: Removed 150 `_COMPAT_LAZY_EXPORTS` from `reinwright.__init__` (`__all__` = 27 curated symbols), 12 deprecated `assert_*` aliases on `AsyncAssertionHarness`, the `reinwright.harness.mcp_server` compatibility facade (use canonical `reinwright.harness.mcp` / `python -m reinwright.harness.mcp`), `AgentConfig.enable_batching`, and `TestEvidence._drop_legacy_fields`.
- **Unified Sync ↔ Async Harness Contract**: Shared `expect_*` methods default to `fail_fast=False` (deferred to `verify()`/`averify()`; `afinalize()` is a thin alias). `audit_security` defaults to `check_storage=True` (consistent with `invariants(no_secret_leaks=True)`), `min_severity=SecuritySeverity.MEDIUM`, `require_httponly_all=False`. `expect_auth_matrix(client, cases=None, *, roles, body_predicate=None, name=None, fail_fast=False)`. Async fixtures (`async_driver`, `async_ai`, `async_api_client`, `async_harness`) require native `pytest-asyncio`.

#### Added & Fixed
- **Drop-In Sync & Async Tracing (`harness/plugin/dropin.py`, `lifecycle.py`)**: Wired `pytest --reinwright-zero-trust --reinwright-trace=on-failure|all` for unmodified sync and async `page` fixtures, saving `.zip` traces on failure (or always for `all`) and linking `trace_path` in `evidence.jsonl` and `report.html`. Verified with real Chromium E2E tests (`tests/browser_e2e/test_dropin_zero_trust_trace_e2e.py`).
- **Core-Only `reinwright doctor` (`harness/cli/cmd_doctor.py`)**: Marks only `pydantic` and `httpx` as required; reports `playwright`, `pillow`, `axe-playwright-python`, `mcp`, and `pytest` as optional extras so `reinwright doctor` exits `0` on core-only installs.
- **All-Sinks Redaction, SSRF, Browser Pool & Fail-Closed Realism**: Closed residual secret redaction leaks, MCP WebSocket/post-connect/localhost SSRF & browser pool TOCTOU races, fail-closed `require_security_headers`, `invariants()` `_skip`/None clearing, SPA grounding/iframe/shadow/replay fixes, and moved `_sans_io.py` to Foundation.
- **GitHub Action, `report --no-fail`, Eject `--async` & Full Core-Only CI**: Added `reinwright report --no-fail` and wired it into `action/action.yml` (so `fail-on-error: "false"` still generates HTML/SARIF/summary artifacts cleanly, while `install-command` runs before `playwright install --with-deps chromium`), added `token: ${{ inputs.github-token }}` to `upload-sarif@v4`, updated `reinwright eject --async` to use the built-in `async_driver` fixture (`await async_driver.start(); page = async_driver.page`) with `await async_harness.averify()` inside `async with`, added floating `v4` tag updates for stable `v4.*` releases in `.github/workflows/release.yml` (never pre-releases), and expanded CI's `core-only-install` job to run `pytest -m "not browser"` across the entire offline suite.
- **Honest Benchmarks, Docs & Expanded Site Verifier**: Removed S10 `#api-benchmark` and `mobile` snippets from `site/`, fixed E2E replay to wall-clock `6.51s` vs `2.74s` (`1.54s in-test`), set `browser-use` `s3_heal: null`, disclosed S8 variance (`+1.5 ms ± 42.6 ms SD, N=9`), labeled `EQ1–EQ5` as synthetic compiler conformance on mocked `Page`, scrubbed personal paths, replaced `perf-and-sla.md` with `docs/web-vitals.md`, and expanded `scripts/verify_site_and_benchmarks.py` to validate all git-tracked `.md` links and zero leaked personal paths.

## [3.1.0] - 2026-12-27

### Stabilization, Security Hardening, Real Async Parity & Zero-Bloat CI Ratchet

A strict **feature-freeze stabilization release**: zero new features, CLI flags, exporters, or MCP tools — focused entirely on eliminating sync/async drift, closing P0/P1 security and oracle bugs, proving async flows under real `pytest-asyncio` and real Chromium, and enforcing an automated downward-only `ruff`-formatted LOC + AST-statement ratchet (`src/reinwright/`: `31,869 → 28,107` AST statements [**`-11.8%`**], `68,328 → 61,959` `ruff`-formatted LOC [**`-9.3%` / `-6,369 LOC`**]).

#### Security & Reliability Fixes
- **Unified Binary Redaction & 2+2 Masking (`reinwright.redaction`, `audits/security.py`)**:
  - `redact_body()` now strips secrets from `bytes` / `bytearray` payloads cleanly (including boundary-aware multipart payloads without truncating PEM keys or multiline passwords), and `mask_secret_match()` uses safe 2+2 masking (`<= 4` revealed chars total, never leaking full short tokens).
  - `scan_secrets()` scans payloads up to 2 MB in 4 KB overlapping chunks and emits an explicit fail-closed truncation finding if an input exceeds the scan ceiling instead of silently skipping the tail.
- **MCP SSRF Defense-in-Depth (`harness/mcp/ssrf.py`)**:
  - Strips origin-bound and credential headers (`Authorization`, `Cookie`, `Proxy-Authorization`, `Host`, etc.) across cross-origin redirects, blocks IPv4-translated IPv6 (`::ffff:0:0:0/96`), and fails closed whenever the post-connect peer `server_addr()` IP is blocked or unresolvable.
- **Fail-Closed `SQLOracle` Transaction & Thread Safety (`harness/oracles.py`)**:
  - `SQLOracle.expect_row()` / `aexpect_row()` now default to `rollback_on_retry: bool | None = False` (opt-in `True`) so polling never silently rolls back a caller's uncommitted transaction, and sync DB-API cursors are executed safely inside worker threads when invoked asynchronously.
- **Contextual AI Oracle Guard (`oracle_guard.py`)**:
  - Replaced broad single-word false positives with contextual verdict matching so legitimate UI prompts (e.g. `"Enter the 2FA verification code"`, `"Dismiss the alert popup"`) pass while pass/fail verdict prompts remain strictly blocked at `$0.00`.
- **Hardened Composite GitHub Action (`action/action.yml`)**:
  - `install-playwright` defaults to `auto` (skipping Chromium downloads on browserless API runs), exits fail-closed on pytest/evidence errors, and paginates PR comments to deduplicate across >30 comments.
- **Executable k6 / Locust Exports (`perf/journey_bridge.py`)**:
  - Replaced literal `"[REDACTED]"` strings in generated k6/Locust URLs and JSON/form/raw bodies with environment variable placeholders (`__ENV.API_TOKEN` / `os.environ.get("LOCUST_AUTH_TOKEN", "")`, or `""` when `auth_env_var=None`) and added correlation `TODO` comments on mutating requests (`POST`/`PUT`/`PATCH`/`DELETE`).

#### True Async Parity & Real Chromium Verification
- **Real `pytest-asyncio` & Chromium E2E Coverage**:
  - Added `pytest-asyncio>=0.24.0` to `[project.optional-dependencies].dev`, added native `async def test_*` integration tests (`tests/async/test_pytest_asyncio_integration.py`), real headless Chromium async E2E tests (`tests/browser_e2e/test_async_chromium_e2e.py`), and real Chromium execution of `reinwright eject --async` output under `pytest-asyncio` (`tests/browser_e2e/test_spa_torture_eject_e2e.py`).
- **Async Body Capture, Fixture Auto-Attach & Resource Hygiene**:
  - `AsyncPlaywrightZeroTrustBridge` and `AsyncPlaywrightDriver` now capture `text/html`, `xml`, and `javascript` response bodies on 4xx/5xx responses and when an attached harness enables `no_secret_leaks`.
  - `async_harness` fixture auto-attaches `async_driver` when present; `AsyncPlaywrightDriver._close_sync_fallback` removed its `_impl_obj` internal Playwright hack; `AsyncBaseHTTPProvider` closes replaced `httpx.AsyncClient` instances across event-loop switches; `AsyncAIDriver` offloads `ReplayCacheStore` disk I/O via `asyncio.to_thread()`.
- **Aligned `AsyncAssertionHarness` Semantics & Typed Signatures**:
  - `AsyncAssertionHarness.expect_url()` and `expect_title()` now default to substring match (matching `AssertionHarness`), while deprecated `assert_url()` / `assert_title()` retain exact-match backward compatibility.
  - Drained `_KNOWN_HARNESS_PARITY_DRIFT` to empty (`0` drifted methods); moved `AsyncNetworkChaosController` to `core/chaos.py`.

#### Architecture, Zero-Bloat Ratchet & Benchmark Truthfulness
- **Sans-I/O Sync/Async Unification (`-11.8%` AST statements / `-9.3%` formatted LOC in `src/reinwright/`)**:
  - Unified sync/async twins through shared Sans-I/O effect generators (`core/_sans_io.py`) across `AIDriver`/`AsyncAIDriver`, `PlaywrightDriver`/`AsyncPlaywrightDriver`/`AsyncPlaywrightZeroTrustBridge`, `core/grounding.py`, `core/providers/` (`_gen_post_json` + `_StructuredHTTPProvider`), `api/` (`_client_base.py`, `_asgi_lifespan.py` shared by `AsyncReinwrightAPIClient` and `SyncASGITransport`, `explorer.py`, `security_probes.py`), `contracts/fuzzer.py`, `harness/oracles.py`, and `reporter/` (`_sanitize.py`, `sarif.py`).
  - Reduced `>1,000`-LOC `ruff`-formatted monoliths from **20 → 11** (`31,869 → 28,107` AST statements; `68,328 → 61,959` `ruff`-formatted LOC); eliminated `lifecycle.py`'s `active_harness.evaluate` monkey-patch and deferred synthetic `TestEvidence` construction in `evaluator.py` when no plugins or plugin errors are present.
- **CI Guardrails (`tests/test_architecture_imports.py`, `.github/workflows/ci.yml`, `.github/workflows/pages.yml`, `.github/workflows/release.yml`)**:
  - Added downward-only `ruff`-formatted LOC (`_MAX_TOTAL_SRC_LOC = 62_050`) and AST-statement (`_MAX_TOTAL_AST_STMTS = 28_200`) ratchets, per-file ceilings (`_NEW_FILE_MAX_LOC = 600`), JS/CSS asset ceiling (`_MAX_ASSETS_LOC = 3_750`), `_COMPAT_LAZY_EXPORTS <= 150` freeze, `ruff format --check src/reinwright` in CI & Release workflows, `test_sync_async_harness_api_parity`, `test_no_blocking_calls_in_async_functions`, and expanded `core-only-install` CI matrix to 25 test modules.
  - Synchronized `site/` dashboard & `CODE_SNIPPETS` with `v3.1.0`, fixed `browser_use_v1_0_12.json` `S2c_live` classification and broken report links, and gated `pages.yml` on `scripts/verify_site_and_benchmarks.py`.

## [3.0.0] - 2026-12-27

### True Async Parity, Focused Core & Open-Source Ecosystem

#### Breaking Changes
- **Removed 4 Deprecated v1 Legacy MCP Tools (`src/reinwright/harness/mcp/`)**: Permanently removed `probe_url_zero_trust`, `run_zero_trust_tests`, `inspect_evidence`, `summarize_evidence`, `LEGACY_TOOL_DEFINITIONS`, `ALL_TOOL_DEFINITIONS`, `--legacy-tools`, and `include_legacy_tools`. `reinwright mcp` now exposes exclusively the **4 Verification Gate tools** (`verify_url`, `verify_flow`, `diff_api_contract`, `inspect_failure`).
- **Official `mcp` SDK Required for Stdio MCP Server**: Removed the hand-rolled stdlib JSON-RPC framing parser (`handle_message`, `negotiate_protocol_version`, `MCP_PROTOCOL_VERSION`, `SUPPORTED_MCP_PROTOCOL_VERSIONS`, `JSONRPC_*`, `MAX_CONTENT_LENGTH_BYTES`, `MAX_HEADER_LINES`) and `--transport stdlib` / `--transport auto` (only `--transport sdk`, the default, is accepted). Running `reinwright mcp` / `run_stdio_server()` / `serve_stdio()` now requires `pip install "reinwright[mcp]"` (raising a clear `ImportError` if omitted) while keeping `import reinwright`, `import reinwright.harness.mcp`, and in-process `ReinwrightMCPServer()` 100% `core-only-install` safe.

#### Deprecated
- **Legacy `assert_*` Methods on `AsyncAssertionHarness`**: `assert_url`, `assert_title`, `assert_text_visible`, `assert_selector_visible`, `assert_cookie`, `assert_local_storage`, `assert_session_storage`, `assert_no_5xx`, `assert_no_console_errors`, `assert_no_page_errors`, `assert_network_called`, and `assert_api` are now thin wrappers emitting `DeprecationWarning` in favor of the unified `expect_*` API (scheduled for removal in `v4.0.0`). `assert_that(...)` remains non-deprecated.

#### Added
- **Native Async Core & Providers (`reinwright.core.async_driver`, `async_agent`, `providers/async_base`, `protocols.py`)**:
  - Added `AsyncBrowserDriver`, `AsyncLLMProvider`, and `AsyncRouteMockableDriver` runtime-checkable protocols.
  - Added native `AsyncPlaywrightDriver` on `playwright.async_api` (supporting both `await AsyncPlaywrightDriver.launch(...)` and `AsyncPlaywrightDriver.lazy(...)`) sharing locator-first resolution, `extract_page_snapshot_async`, redaction, upload confinement, and network/WS/GraphQL/SSE parsers with `PlaywrightDriver`.
  - Added `AsyncBaseHTTPProvider` (`httpx.AsyncClient` + async equal-jitter retries + `Retry-After` + timeout budget) and native async methods (`adecide_action`, `aextract`, `aclose`, `async with`, `async_transport`) across OpenAI, Anthropic, Gemini, Ollama, and Mock providers.
  - Added `AsyncAIDriver` (`await ai.goto(...)`, `await ai.achieve(...)`, `await ai.read(...)`) with full Active AI Oracle Guard enforcement, `ReplayCacheStore` (`off`/`record`/`replay`/`heal`), loop guard, and `HarnessHook` callbacks, plus pytest fixtures `async_driver` and `async_ai`.
- **Unified `AsyncAssertionHarness`, Async API Probes & Modern `SQLOracle` (`harness/async_harness.py`, `api/`, `contracts/fuzzer.py`, `harness/oracles.py`)**:
  - Standardized `AsyncAssertionHarness` onto `expect_*` methods (`expect_url`, `expect_title`, `expect_text`, `expect_selector_visible`, `expect_cookie`, `expect_local_storage`, `expect_session_storage`, `expect_no_5xx`, `expect_no_console_errors`, `expect_no_page_errors`, `expect_network_called`, `expect_api`) and wired full cross-pillar parity: `audit_security`, `collect_web_vitals`, `expect_auth_matrix`, `expect_idempotent`, `fuzz_openapi`, `expect_openapi_conformance`, `expect_schema_snapshot`, `expect_sql_row`, `capture_webhooks`, `mock_upstream`, `simulate_network`, `attach_async_driver`, and full `HarnessHook` protocol.
  - Aligned `ReinwrightAPIClient` and `AsyncReinwrightAPIClient` options (`follow_redirects`, `openapi_validator`, `attach_observer`/`detach_observer`, and post-core `redactor`).
  - Added native async `arun_auth_matrix`, `arun_idempotency_probe` (`asyncio.gather` + `asyncio.Barrier`), `arun_openapi_fuzz`, and `AsyncAIAPIExplorer` (with Oracle Guard enforcement).
  - Extended `SQLOracle` (`query_rows`/`expect_row` + async `aquery_rows`/`aexpect_row`/`aexpect_sql_row`) via duck-typing with **zero new core dependencies** to support SQLAlchemy (`Engine`/`Connection`/`Session` + `AsyncEngine`/`AsyncConnection`/`AsyncSession`), `asyncpg` (`Connection`/`Pool`), and `psycopg` v3 (sync & async) alongside SQLite and DB-API 2.0.
- **Locust Load Script Export (`reinwright.perf.journey_bridge`)**:
  - Added `records_to_locust_file(..., output_path=...)` alongside `records_to_k6_script(..., output_path=...)` with matching journey filtering, deduplication, `catch_response=True` status checks, AST validity, and strict secret redaction (`LOCUST_AUTH_TOKEN` / `LOCUST_BASIC_AUTH`) via `reinwright.redaction`.
- **Open-Source Ecosystem (Docs, Composite GitHub Action, Starters & `eject` Benchmark)**:
  - Added MkDocs Material documentation site (`mkdocs.yml`, `docs/`) published via `.github/workflows/pages.yml` while preserving the interactive benchmark dashboard at `/benchmarks/`.
  - Added reusable composite GitHub Action (`action/action.yml`, `action/README.md`) with injection-safe `env:` input passing, `$GITHUB_STEP_SUMMARY`, deduplicated PR comments, and SARIF 2.1.0 upload.
  - Added 3 runnable, offline-verifiable production starters under `examples/starters/` (`fastapi_async_zero_trust`, `playwright_dropin_zero_trust`, `mcp_coding_agent`).
  - Added deterministic offline `reinwright eject` quality & pass-rate benchmark suite (`benchmarks/eject_quality/`, measured results in `benchmarks/results/eject_quality_v3_0_0.json`: `10/10` AST valid, `10/10` Ruff clean, `10/10` zero secret leaks, `93.9%` semantic `get_by_*` locators, `10/10` sync+async offline pass-rate).
  - Rewrote `README.md` into a concise landing page (<180 lines) and updated `MIGRATION.md`, `benchmarks/BENCHMARK_REPORT.md`, `benchmarks/scenarios.md`, and `site/data/benchmarks.json`.

#### Changed
- **Scoped `LoadRunner` as Lightweight Smoke-SLA Gate (`reinwright.perf.load_runner`)**: Documented `LoadRunner` explicitly as an in-pytest smoke-SLA gate and added soft threshold constants (`SMOKE_SLA_MAX_RECOMMENDED_VUS = 50`, `SMOKE_SLA_MAX_RECOMMENDED_DURATION_S = 60.0`) emitting a `UserWarning` pointing to k6 (`records_to_k6_script`) and Locust (`records_to_locust_file`) delegation.
- **Post-Core `redactor` Ordering & Fail-Closed Sync `SQLOracle`**: Custom `redactor` callbacks on `ReinwrightAPIClient` / `AsyncReinwrightAPIClient` now run strictly *after* built-in `reinwright.redaction`, and synchronous `SQLOracle.query_rows()` fails closed with `TypeError` when passed an async DB handle (`AsyncEngine`/`AsyncConnection`/`AsyncSession`/`asyncpg`/`psycopg.AsyncConnection`).
- **Workspace Plugin Compatibility**: Expanded `packages/reinwright-mobile` dependency bound to `reinwright>=2.3.0,<4.0.0` and added `AsyncAIDriver` & `AsyncPlaywrightDriver` to curated `reinwright.__all__` alongside lazy top-level re-exports for all new v3.0.0 async APIs.

## [2.3.0] - 2026-12-27

### Plugin API + Extract Mobile, MCP v2 Warm Pool, Streaming Evidence & De-Monolithing

#### Breaking Changes & Mobile Extraction (`packages/reinwright-mobile/`)
- **Clean Extraction of Native Mobile (`reinwright-mobile`)**: Moved Appium driver, mobile grounding, `xml_safe`, `mobile_a11y`, `no_app_crashes` / `no_anr` invariants, mobile HTML/SARIF renderers, Appium CLI flags (`--reinwright-appium-url`, `--reinwright-app`, `--reinwright-udid`), `mobile_driver` / `reinwright_mobile_transport` fixtures, mobile doctor checks (`adb`/`simctl`/`appium`), and mobile tests out of core into the standalone workspace package `packages/reinwright-mobile` (`reinwright>=2.3.0,<3.0.0`).
- **Zero Mobile References in Core**: Core retains **only** Playwright Mobile Web emulation (`DEVICE_PROFILES`, `DeviceProfile`, `--reinwright-device`) with `DeviceProfile.platform = "web"`. Enforced automatically by `tests/test_architecture_imports.py::test_core_has_zero_mobile_or_xml_safe_references`.
- **Removed from Core Foundation/Harness**: `MobileDriver`, `MobilePlatform`, `MobileDeviceConfig`, `AppLogRecord`, `MobileA11yViolation`, `MobileA11yReport`, `xml_safe`, `default_mobile_mask_regions`, `no_app_crashes`, `no_anr`, `harness.audit_mobile_a11y`, `harness.record_app_log`, `harness.collect_device_logs`, and `mask_mobile_bars`. Pre-v2.3 `evidence.json` files containing legacy `app_logs`, `mobile_a11y_reports`, or `cdc_contracts` keys (or legacy nested `invariants`/`verification` keys) still deserialize cleanly via `TestEvidence`'s pre-validator.

#### Minimal, Stable Plugin API (`src/reinwright/plugins.py`, `types.py`)
- **Entry-Point Discovery (`reinwright.plugins`)**: Added `ReinwrightPlugin` Protocol, `BaseReinwrightPlugin`, `PluginHTMLSection`, `PluginSARIFEntry`, and registry/hook runners (`discover_plugins`, `register_plugin`, `unregister_plugin`, `get_plugins`, `list_registered_platforms`, `get_platform_driver_factory`, `get_plugin_prompt_addenda`, `collect_plugin_extensions`, `evaluate_plugin_invariants`, `render_plugin_html_sections`, `collect_plugin_sarif_entries`).
- **Generic Extensions**: Added `TestEvidence.extensions: dict[str, Any]` and `InvariantConfig.plugin_options: dict[str, Any]`, plus `harness.set_extension` / `get_extension` / `extensions` (mirrored on `AsyncAssertionHarness`).

#### MCP v2 Warm Pool & Progress Notifications (`src/reinwright/harness/mcp/`)
- **4 Default Verification Gate Tools + `--legacy-tools`**: Default `tools/list` exposes only `verify_url`, `verify_flow`, `diff_api_contract`, and `inspect_failure` with consistent `timeout_s` units. The 4 deprecated v1 tools (`probe_url_zero_trust`, `run_zero_trust_tests`, `inspect_evidence`, `summarize_evidence`) are gated behind `--legacy-tools` with deprecation notices.
- **Warm Chromium Browser Pool (`MCPBrowserPool`)**: Lazily launches a single shared Chromium process pinned to a dedicated single-thread executor (Playwright Sync API thread-safe), isolates each request in a fresh `BrowserContext`, recovers automatically from crashes/disconnects, and cleans up gracefully on shutdown (~3.5x faster warm calls).
- **Progress Notifications**: `verify_flow` streams `notifications/progress` updates over both stdlib JSON-RPC and official `mcp` SDK transports using `Popen` line streaming with timeout process-group kill and ~2s heartbeats.
- **Zero Inverted Dependency**: Removed all `mcp -> cli` imports; MCP now imports summary helpers strictly from `reinwright.reporter.summary`.

#### Streaming Evidence & Scalable HTML5 Reporter (`src/reinwright/reporter/`, `harness/xdist_merge.py`)
- **Incremental JSONL Persistence (`evidence.jsonl`)**: Added `append_evidence_jsonl`, `save_evidence_jsonl`, `iter_evidence_jsonl`, `load_evidence_jsonl`, `EvidenceJSONLWriter`, `flush_test_evidence`, and `StreamingEvidenceSession`. Wired into pytest teardown (`harness/plugin/lifecycle.py`) to flush every test immediately to `evidence.jsonl` / `evidence.<worker_id>.jsonl` and drop base64 screenshots from RAM.
- **External Assets Mode & Single-File Control**: Added `StepRecord.screenshot_path`, WebP/JPEG external asset writing under `assets/` with zero base64 duplication in `evidence.json`/`evidence.jsonl` when `screenshot_mode="external"`, `single_file: bool | None` auto-switching on large suites (`>=25` tests or `>=10 MiB`), and elimination of triple screenshot storage in `StepRecord`.
- **Summary Logic Consolidated**: Moved `build_summary_payload`, `_collect_test_violations`, `format_markdown_summary`, and `load_summary_evidences` from `harness/cli.py` into `reporter/summary.py`.

#### De-Monolithing & Test Organization (`harness/plugin/`, `harness/cli/`, `tests/`)
- Split `harness/plugin.py` (2,387 LOC) into `harness/plugin/` (`__init__.py`, `options.py`, `fixtures.py`, `lifecycle.py`, `dropin.py`).
- Split `harness/cli.py` (1,899 LOC) into `harness/cli/` (`__init__.py`, `__main__.py`, `app.py`, `cmd_init.py`, `cmd_report.py`, `cmd_contracts.py`, `cmd_doctor.py`, `cmd_eject.py`, `cmd_trends.py`, `templates.py`), adding `--single-file/--no-single-file` and `--legacy-tools`.
- Organized flat and sprint-named test files into domain directories (`tests/{core,api,contracts,perf,audits,reporter,harness,async,browser_e2e}/`).
- Updated `README.md`, `ARCHITECTURE.md`, `docs/MCP_SERVER.md`, `MIGRATION.md`, and `.github/workflows/ci.yml`.

## [2.2.0] - 2026-12-21

### Production-Grade Web Core, Grounding v2, Reliable Replay/Eject & Real SPA E2E Suite

#### Locator-First `PlaywrightDriver` & Real SPA Settling (`core/driver.py`, `core/chaos.py`, `core/assets/spa_settle.js`)
- **Locator-First Action Execution**: Refactored `_action_click`, `_action_fill`, `_action_type`, `_action_hover`, `_action_double_click`, `_action_right_click`, and `_action_select` to execute via native Playwright locators (`click`, `fill`, `press_sequentially`/`type`, `hover`, `dblclick`, `click(button="right")`, `select_option`) with full actionability checks and bounding-box disambiguation on multi-match locators. Raw `page.mouse.*`/`keyboard.*` is now strictly a logged fallback when no usable locator exists; actionability errors and zero-match detached locators never silently degrade to fake-success coordinate clicks.
- **Fail-Closed Disabled Pre-Check & Smooth DnD**: `execute_action` fails closed with an explicit error whenever `mark.disabled` is `True` across interactive actions (`CLICK`, `FILL`, `TYPE`, `DOUBLE_CLICK`, `RIGHT_CLICK`, `SELECT`, `DRAG_AND_DROP`, `TAP`, `LONG_PRESS`, `PRESS` on a mark, and `UPLOAD_FILE`). `_action_drag_and_drop` performs intermediate movement steps (`steps=10`) for reliable HTML5/React DnD delivery.
- **Lightweight SPA Settling (`core/assets/spa_settle.js`)**: Replaced the near-no-op `wait_for_load_state("domcontentloaded")` in `_settle_after_navigation` with bounded `document.readyState` + `requestAnimationFrame` + `MutationObserver` quiescence + in-flight `fetch`/`XHR` tracking (excluding `EventSource` and `text/event-stream` requests, auto-expiring long-lived requests, skipping evaluate while a dialog listener is pending, and capping total settle latency so static pages stay fast).
- **Shadow DOM, Nested/Unnamed Iframes, SSE & Non-Blocking Route Delays**:
  - Updated `_SELECT_BY_POINT_JS` to recursively pierce open `shadowRoot`s and dispatch `composed: true` events.
  - Rebuilt `_resolve_frame_scope` / `_resolve_locator` to walk `frame_path` segment-by-segment across named frames, URLs, `frame_<N>`, raw CSS/Playwright iframe selectors (`iframe >> nth=<k>`, `iframe[data-testid="..."]`, `iframe#id`), and `about:srcdoc`/`about:blank`, failing closed on duplicate sibling names/URLs and never silently falling back to top-level `page.locator`.
  - Removed dependency on Playwright private internals (`response._impl_obj._finished_promise`) in `_is_open_sse_response` in favor of public `Content-Type: text/event-stream` and lifecycle detection.
  - Replaced blocking `time.sleep` in `driver.py` and `chaos.py` route handlers with bounded `page.wait_for_timeout` (`<= 30s`), keeping concurrent routes responsive, and replaced silent `except Exception: return` handlers with `_LOGGER.debug` logging.

#### Grounding v2 & Structural Extraction Recipes (`core/grounding.py`, `core/extraction_recipes.py`, `core/agent.py`, `core/assets/*.js`)
- **Scrollable Container Clipping & Shadow-Piercing Occlusion (`grounding.js`, `dom_helpers.js`)**: Added ancestor `overflow: hidden`/`clip`/`auto`/`scroll` clipping across composed trees (`assignedSlot` / `shadowRoot.host`) and shadow-piercing `elementsFromPoint` multi-point occlusion filtering, prioritizing open dialogs and high-z-index portal overlays over dense background DOMs (`>150` elements).
- **Non-ARIA Clickable Heuristic**: Discovers clickable `<div>`/`<span>`/`<label>` and custom elements via `cursor: pointer`, click handlers, or `tabindex >= 0` while dropping ancestor wrappers and preferring visually tighter leaf targets without DOM spam.
- **Accurate Nested/Unnamed `frame_path`, Iframe Text Deduplication & Single-Pass Screenshots**: Eliminated duplicate same-origin iframe text extraction between `grounding.js` and `grounding.py`; updated `_compute_frame_path` to check sibling name uniqueness and emit Playwright-consistent shadow-piercing `iframe >> nth=<k>` indices; consolidated PIL annotation/resize/JPEG/WebP compression between `grounding.py` and `agent.py` to a single encode pass per step.
- **Structural Extraction Recipes (`extraction_recipes.py`, `extraction_recipes.js`)**: Replaced substring body scanning with structural anchoring (`data-testid`, `<dt>`/`<dd>`, `<th>`/`<td>`, `<label>`, `aria-label`/`aria-labelledby`, heading/sibling + container selector, and open Shadow DOM `>>>` piercing selectors), strict container-scoped replay (no document-wide fallback when a container was recorded), exact normalized label verification, and explicit fail-closed diagnostics rejecting complex schema types (`list`, nested models, `dict`, complex unions) and unanchored fields.

#### Replay Cache v2 & Eject-to-Playwright Polish (`core/replay_cache.py`, `core/compiler.py`, `core/loop_guard.py`, `core/agent.py`)
- **Stable Structural Keys, In-Memory Cache & Fail-Closed Ambiguity**: Normalized dynamic badges, counters, dates/timestamps, UUIDs, hex hashes, and ephemeral framework IDs (`:r1:`, `mui-*`, `radix-*`, etc.) in structural keys/fingerprints while keeping v1 cache compatibility; added per-instance `(mtime_ns, size, ino, dev)`-validated in-memory document caching; hardened `find_matching_mark` with fail-closed ambiguity detection and identity-gated partial credit (conflicting `data-testid` or conflicting row `context` without a strong identity match fails closed).
- **PID-Aware `FileLock`, URL/Frame Secret Hygiene & `url_after` Persistence**: Added PID/TID/host metadata and `os.kill(pid, 0)` liveness + `max_stale_after_s` age-reclaim fallback in `FileLock`; sanitized URL userinfo, sensitive query parameters (`code`, `otp`, `client_secret`, `api_key`, etc.), and `frame_path` URLs before writing cache JSON; wired `url_after` recording from `AIDriver` into `ReplayCacheStore.put_action()`.
- **Eject Compiler Polish (`compiler.py`, `loop_guard.py`)**: Added container scoping (`filter(has_text=...)` / row/card `:nth-of-type(...)`) for repeatable elements without `data-testid`, fixed `_format_frame_selector` for nested/unnamed iframes, implemented executable `ActionType.SWITCH_TAB` code generation (sync & async), emitted portable path-only regex `expect(page).to_have_url(...)` assertions with secret redaction for cache-derived `url_after`, and aligned `loop_guard.py` URL/target normalization.

#### Real SPA Torture E2E Suite (`tests/browser_e2e/`)
- Added a 100% local, deterministic **SPA Torture Test** server fixture (`tests/browser_e2e/spa_torture_app.py`) covering end-of-body portal modals over >165 background controls, `overflow: hidden`/`auto` & Shadow DOM clipping, open & nested Shadow DOM controls, non-ARIA `cursor: pointer` tiles, multiple unnamed & nested `srcdoc` iframes, repeatable rows with/without `data-testid`, rotating ephemeral IDs & badges, `date`/`number`/disabled inputs, HTML5 DnD, 300ms async SPA router transitions, real non-blocking SSE, popup tabs, silent HTTP 500 + uncaught `pageerror`, and structured data pages.
- Expanded `tests/browser_e2e/` from 8 to 41 real headless Chromium tests (**66 `@pytest.mark.browser` tests total across the repo**), including end-to-end `CacheMode.RECORD` → `reinwright eject` → subprocess `pytest` execution on live Chromium.

## [2.1.0] - 2026-12-20

### Breaking Changes & Scope Pruning
- **Removed Consumer-Driven Contracts (`reinwright.contracts.cdc`, ~950 LOC)**: Removed `ContractRecorder`, `ContractVerifier`, `anonymize_value`, `CDCContract`, `CDCInteraction`, `harness.record_contract(...)`, CDC HTML report sections, and the CDC branch in `reinwright verify-contract` (OpenAPI 3.0/3.1 contract verification, traffic schema snapshots, and `api-diff` remain fully supported). Pre-v2.1 `evidence.json` files containing a legacy `"cdc_contracts"` key continue to load cleanly via a `TestEvidence` pre-validator so `reinwright trends --history` stays backward-compatible.
- **Removed `engine="minimal"` Accessibility Fallback (`a11y_audit.js`, ~1,060 LOC)**: Accessibility audits now run exclusively through `axe-core` (`axe-playwright-python`, now included in both `reinwright[a11y]` and `reinwright[web]`). Passing `engine="minimal"` raises `ValueError`, and missing `axe-playwright-python` fails closed with an actionable `ImportError` (and explicit MCP failure guidance in `verify_url` / `probe_url_zero_trust`).
- **Fail-Closed File Uploads in `PlaywrightDriver`**: Unified upload validation between `AIDriver` and `PlaywrightDriver` into a single fail-closed `validate_upload_paths()` helper; direct `PlaywrightDriver.execute_action(UPLOAD_FILE)` now requires configured `allowed_upload_dirs`.
- **No Plaintext Secrets in `.reinwright-cache/*.json`**: Sensitive `FILL`/`TYPE` targets (`type="password"`, sensitive field names/labels such as `password`, `token`, `secret`, `api_key`, `cvv`, `otp`, and inline secret patterns) are never persisted in plaintext on disk. Cache entries store `${ENV:...}` / `${DATA:...}` references or `[REDACTED]`; strict `CacheMode.REPLAY` fails closed with `ReplayCacheError` unless resolved via runtime `data` or environment references (while `CacheMode.HEAL` re-plans via LLM).
- **Strict Directory Loading in `load_evidence(dir)`**: Directory loading now reads only `evidence.json`, xdist shards (`evidence.*.json`), or legacy `workers/*.json`, ignoring unrelated `*.json` artifacts such as `results.sarif.json` or `trends.json`.
- **External `Page` Ownership in `PlaywrightDriver.close()`**: `PlaywrightDriver.close()` no longer closes an externally supplied Playwright `page` when the driver does not own the browser or context.
- **ASGI Lifespan Failure Propagation in `SyncASGITransport`**: `lifespan.startup.failed` and `lifespan.shutdown.failed` errors are now propagated consistently with `AsyncReinwrightAPIClient` instead of being silently swallowed.
- **Auto-Rollback Polling Default in `SQLOracle.expect_row`**: Changed `rollback_on_retry` default to `None` (automatically enabling rollback on retry for non-`sqlite3` DB-API connections to avoid stale `REPEATABLE READ` snapshots, while defaulting to `False` for `sqlite3` and honoring explicit `True`/`False` overrides).

### Security (P0)
- **Replay Cache Secret Guard (`core/replay_cache.py`, `core/agent.py`)**: Prevented raw passwords, tokens, and inline secrets from ever reaching `.reinwright-cache/*.json` across entries, metadata, reasons, and normalized goals.
- **Navigation Allowlist & Untrusted DOM Isolation (`core/agent.py`, `core/driver.py`, `core/providers/base.py`, `types.py`)**: Added optional `allowed_navigate_origins` and `allowed_navigate_domains` pre-execution guardrails for `NAVIGATE` actions and wrapped untrusted page titles, URLs, SoM marks, and DOM text in `<<<UNTRUSTED_PAGE_DATA>>>` delimiters with prompt-injection defenses.
- **API Assertion & Webhook Redaction (`api/assertions.py`, `harness/oracles.py`)**: Redacted sensitive headers, sensitive JSON path values (`is_sensitive_key`), URLs, and inline secrets before constructing `AssertionResult` or raising `AssertionError` in `APIResponse.expect_*`, and redacted stored `WebhookCall.body` / `raw_body` while preserving raw `_raw_body_bytes` strictly for `verify_hmac()`.
- **Closed Live Chromium CI Blind Spot (`.github/workflows/ci.yml`, `.github/workflows/release.yml`, `tests/conftest.py`)**: Marked all previously unmarked live Chromium tests with `@pytest.mark.browser` and enforced `REINWRIGHT_REQUIRE_BROWSER=1` in CI/release browser jobs so missing browsers or skipped browser tests fail fast instead of silently skipping.

### Fixed & Improved (P1)
- **`AIDriver` Reliability (`core/agent.py`, `core/driver.py`)**: Forwarded all 6 `AgentConfig` snapshot options in `AIDriver._take_snapshot`; recorded failed cached mutation attempts in `HEAL` mode into `state.steps` and `hook.on_step_complete`; removed duplicate target marker rendering in `_annotate_step_screenshot`; propagated remaining `timeout_s` budget into provider HTTP requests and driver action timeouts.
- **LLM Provider Hardening (`core/providers/{base,openai,gemini}.py`, `pricing.json`)**: Raised effective `max_completion_tokens` floor to `4096` for OpenAI reasoning/`gpt-5*` models and Gemini `thinking_budget > 0` runs; added equal random jitter to retry backoff and added `httpx.ReadError`, `WriteError`, `PoolTimeout`, and `NetworkError` to `_TRANSIENT_HTTPX_ERRORS`; updated `gemini-2.5-flash` pricing to official GA rates (`$0.30` input / `$2.50` output per 1M tokens).
- **`AIAPIExplorer` & k6 Export (`api/explorer.py`, `perf/journey_bridge.py`)**: Merged URL query strings with `proposal.query` before calling `httpx`; hardened `_is_path_allowed` and added a hard `max_llm_calls` cap; fixed `Basic` vs `Bearer` auth scheme detection in `records_to_k6_script()` using `unredacted_record().request_headers` (`API_BASIC_AUTH` vs `API_TOKEN`) and added `deduplicate: bool = True` to preserve repeated stateful flow steps when `deduplicate=False`.
- **Eject-to-Playwright Compiler, Grounding v2 & Extraction Recipes (`core/{compiler,grounding,extraction_recipes}.py`, `core/assets/*.js`)**: Prioritized `data-testid`/`data-test-id`/`data-test` ahead of `get_by_role`, added container scoping and `.nth()` disambiguation, separated true accessible names from HTML `name="..."`, fixed `_order_cache_steps` interleaving on repeated goals, removed dead regexes, filtered ephemeral `#id`s (`:r...:`, `mui-*`, `radix-*`, UUID), prioritized open modals/dialogs with `elementsFromPoint` occlusion filtering, fixed comma-grouped integer extraction (`1,200`), and rejected ambiguous unanchored scalar matches fail-closed.
- **Async Harness, MCP & Docs (`harness/async_harness.py`, `harness/mcp/`, `harness/cli.py`, docs)**: Forwarded `include_frames` in `AsyncAssertionHarness.audit_a11y`; purged stale `evidence.json` before running pytest in MCP `run_zero_trust_tests`; updated default Anthropic CLI template model to `claude-sonnet-4-6`; refreshed `CONTRIBUTING.md`, `README.md`, `ARCHITECTURE.md`, `MIGRATION.md`, and `examples/`.

## [2.0.0] - 2026-12-20

### Breaking Changes — Modular Core + Optional Extras (See `MIGRATION.md`)
- **2-Dependency Core (`pydantic`, `httpx`)**: Moved heavy runtime packages out of `[project].dependencies` into lazy `[project.optional-dependencies]`:
  - `reinwright[web]` (`playwright`, `pillow`)
  - `reinwright[a11y]` (`axe-playwright-python`)
  - `reinwright[openapi]` / `reinwright[contracts]` (`jsonschema`, `pyyaml`)
  - `reinwright[mcp]` (`mcp`)
  - `reinwright[all]` (installs all extras)
- **Slimmed Public Surface (`reinwright.__all__`)**: Reduced top-level `__all__` from 154 symbols to 30 primary entrypoints while preserving cached lazy `__getattr__` access for full backward compatibility.
- **Default A11y Engine (`axe-core`)**: `run_a11y_audit()` / `harness.audit_a11y()` now default to `engine="axe"` via `reinwright[a11y]` (90+ WCAG 2.1/2.2 rules) and fail closed instead of silently passing when invoked without a live page; pass `engine="minimal"` for the legacy lightweight JS fallback.
- **OpenAPI 3.0 / 3.1 Validation (`jsonschema`)**: `OpenAPIValidator` now delegates schema validation to Draft 2020-12 `jsonschema` via `reinwright[openapi]` / `reinwright[contracts]`.

### Added
- **Native Async Support & Zero-Config Drop-In (`reinwright.api.async_client`, `reinwright.harness.async_harness`, `async_playwright_bridge`)**:
  - Added `AsyncReinwrightAPIClient` (direct `httpx.AsyncClient` + `httpx.ASGITransport` with ASGI 3.0 lifespan management and streaming SSE), `AsyncAssertionHarness` (with `aevaluate()`/`afinalize()`, `attach_async_page()`, and preserved async verification reports in `evidence`/`build_evidence()`), and `AsyncPlaywrightZeroTrustBridge`.
  - Added zero-config CLI flag `pytest --reinwright-zero-trust` to automatically attach Zero-Trust runtime invariants (`no_5xx`, `no_page_errors`, `no_console_errors`, secret redaction, HTML/SARIF reporting) to existing `pytest-playwright` `page` fixtures (sync or async).
- **Eject-to-Playwright Compiler (`reinwright.core.compiler`, `reinwright eject`)**:
  - Added `compile_cache_to_playwright()` / `compile_steps_to_playwright()` and CLI command `reinwright eject <cache_or_dir> -o tests/test_ejected.py` compiling recorded/healed AI steps into clean, reviewable, AST-validated Playwright Python code (`get_by_role(..., exact=True)`, `get_by_placeholder`, `get_by_test_id`, `frame_locator`, and `harness` assertions).
- **Official MCP SDK & Coding-Agent Verification Gate (`reinwright.harness.mcp`)**:
  - Decomposed `mcp_server.py` (4,318 LOC) into a modular `reinwright.harness.mcp` package (`server.py`, `ssrf.py`, `framing.py`, `tools_verify.py`, `tools_diff.py`, `tools_diagnose.py`) with a thin backward-compatible `mcp_server.py` facade.
  - Added official `mcp` SDK stdio transport (`asyncio.to_thread` dispatch + per-thread stdout isolation) and 4 coding-agent verification gate tools: `verify_url`, `verify_flow`, `diff_api_contract` (including `requestBody` and `parameters` breaking-change detection), and `inspect_failure`.
- **k6 Load Script Export & Hardened Real-Browser CI**:
  - Added `records_to_k6_script()` (with full header, query, and request-body secret redaction) in `reinwright.perf.journey_bridge`.
  - Added real headless Chromium integration suites (`tests/browser_e2e/`, `tests/async/`, `tests/audits/test_a11y_axe.py`, `tests/core/test_eject_to_playwright.py`, `tests/harness/test_mcp_verification_gate.py`) and wired `browser-integration` + `core-only-install` jobs into `.github/workflows/ci.yml` and `.github/workflows/release.yml`.
- **Migration Guide**: Added `MIGRATION.md` covering upgrades from `v1.x` to `v2.0.0`.

### Changed & Refactored
- **Modular Subsystems & Asset Extraction**:
  - Decomposed `AssertionHarness` into lazy subsystems (`harness/subsystems/`: `network.py`, `audits.py`, `oracles.py`, `chaos.py`, `contracts.py`) and passed all Stage 4/5 options through cleanly.
  - Extracted ~2,900 lines of embedded JS/CSS/pricing blobs into real package asset files (`core/assets/*.js`, `audits/assets/a11y_audit.js`, `perf/assets/web_vitals.js`, `reporter/assets/*.css|js`, `core/providers/pricing.json`).
  - Slimmed `contracts/openapi_schema.py` (-43% to 732 LOC) and `oracle_guard.py` (-45% to 639 LOC), refactored `PlaywrightDriver`/`AppiumW3CDriver` action dispatch tables, moved `FakeMobileDriver` to `core/mobile/fakes.py`, and consolidated test doubles into `tests/fakes.py`.
- **Honest Benchmarks & Footprint Disclosure**: Updated `README.md`, `site/`, and `benchmarks/API_FRAMEWORKS_BENCHMARK.md` with apples-to-apples direct/transitive/binary footprint disclosures and honest out-of-the-box vs boilerplate framing.

### Fixed & Security Hardening
- **Zero-Trust Fail-Closed & Concurrency**: Eliminated silent false passes in `AssertionHarness.evaluate()` (including `audit_a11y`, `current_url`, `cookies`, `local_storage`, `session_storage`, and `device_logs`), fixed `verify()` exception routing (`SecurityViolationError`, `ContractViolationError`), scoped `_negative_probe` per thread & URL pattern, and fixed `pytest-xdist` controller shard merging without explicit CLI flags.
- **End-to-End Redaction & SSRF / XXE Protection**: Closed secret redaction gaps (`access_tokens`/`refresh_tokens`, JSON apostrophes, quoted `k=v`, 3-digit `cvv`/`cvc`, `Authorization: Token`/`ApiKey`, DB URIs, PEM blocks >8 KB, double-masking prevention, and `records_to_k6_script` bodies); upgraded `xml_safe.py` to single-pass Expat with nesting depth cap (256); hardened MCP SSRF with `context.route`, RFC 1918 / CGNAT blocking, HTTP 301/302/303/307/308 `max_redirects=0` validation, cross-origin header/body stripping, and redacted `stderr` logging; fixed GitHub Actions `inputs.test_path` shell injection in `examples/ci/github-actions-reinwright.yml`.
- **Core Engine, Replay Cache, OpenAPI & Mobile**: Made `ReplayCacheStore` reads lockless (read-only CI safe) with legacy cache migration and `replace_stale` pruning on heal; fixed `extraction_recipes` anchor/fallback/visibility bugs; fixed `openapi_schema` Draft 2020-12 `$anchor`, `const`/`enum` normalization, `nullable` + `readOnly`/`writeOnly` hoisting, `allOf` + `readOnly`, and invalid `patternProperties` regex crashes; fixed Android landscape rotation & iOS Turbo Replay viewport scaling and single-pass XML parsing in `core/mobile/`.

## [1.8.1] - 2026-12-19

### Fixed — Live Mobile (Android / Appium 2 / UIAutomator2), Replay Cache, Web & Contracts (20 Fixes)
- **Native Mobile & Appium W3C Driver (`reinwright.core.mobile`, `audits.mobile_a11y`, `harness.invariants.mobile`)**:
  - Exposed `viewport_size` on `AppiumW3CDriver` and `FakeMobileDriver` (and wired `plugin.py` to read it) so portrait mobile screens (`1080x2400`) render accurate vertical SVG overlays in `report.html` instead of hardcoded `1280x720`.
  - Auto-probed device `display_density` via Appium (`/appium/device/display_density` and `mobile: deviceInfo`) in `audit_mobile_a11y(density=None)` so high-DPI screens (e.g. Pixel 7 `420dpi = 2.625`) accurately catch `touch-target-size` violations without false negatives.
  - Added `_raise_for_w3c_status()` to surface W3C JSON `value.error` and `value.message` on Appium HTTP 4xx/5xx errors.
  - Captured returned `appPackage`, `appActivity`, `bundleId`, and `deviceScreenSize` from `POST /session` capabilities so `launch_app()`, `terminate_app()`, and `current_url()` work cleanly with `--reinwright-app`.
  - Restored `_default_app_url()` when switching from `WEBVIEW_*` back to `NATIVE_APP`, raised default Appium timeout from `30s` to `60s`, added `"Pixel 7"` to `DEVICE_PROFILES`, and clarified finger swipe direction in `MOBILE_ACTION_PROMPT_ADDENDUM`.
  - Fixed Android `EditText` placeholder detection using authoritative `showing-hint` (API 26+) with legacy fallback so empty inputs report `placeholder` + `value=""` while user-entered values matching placeholder text preserve `value`.
  - Added `ActionType.SELECT` support on `AppiumW3CDriver` for native `EditText`/`TextField` inputs (clear+fill), native pickers (tap), and `WEBVIEW_*` `<select>` elements (`execute/sync` JS).
  - Filtered benign Android `ActivityManager` LMKD cached-process evictions (`has died: cch+N CEM`, `prev`, `svcb`, `prcp`, `btop`) from `no_app_crashes` and HTML crash badges while continuing to flag real foreground crashes, `FATAL EXCEPTION`, `SIGSEGV`/`SIGABRT`, and ANRs.
- **AI Grounding, Loop Guard & `$0.00` Replay Cache (`reinwright.core`, `harness.plugin`)**:
  - Capped portrait vision screenshots on the longest edge (`max_height` defaulting to `max_width` in `compress_vision_screenshot_b64`, scaling `1080x2400` → `432x960` for 4–5× faster local/cloud vision inference without affecting desktop `1280x720`).
  - Normalized spurious `text` on non-text actions (`CLICK`/`TAP`) in `LoopGuard` and cleared `pending_batch` after `CLICK`/`TAP` on single-Activity native mobile snapshots.
  - Extended `anchor_in_text()` in `core/extraction_recipes.py` with multi-line preceding-label context (1–2 lines) so stacked native Android/iOS `TextView`/`StaticText` layouts synthesize deterministic `$0.00` live extraction recipes for `ai.read()`.
  - Refreshed `page.url` and `page.title()` after `page.evaluate()` and `page.screenshot()` in `extract_page_snapshot()` to eliminate torn snapshots during slow HTTP 302 redirects (e.g. `until_url` form submissions).
  - Allowed `--reinwright-cache=replay` to run on zero-secret PR CI runners with no LLM API keys configured via a strict `_ReplayOnlyProvider` fallback (which still raises `ReplayCacheError` on any cache miss).
- **Contracts, `.env` & HTML Reporting (`reinwright.contracts.cdc`, `harness.dotenv`, `reporter.sections.mobile`)**:
  - Deduplicated versioned `base_url` path prefixes (e.g. `/api/v3`) in `ContractVerifier.verify()` so CDC replay against versioned APIs (such as Swagger Petstore v3) no longer produces doubled `/api/v3/api/v3/...` 404 paths.
  - Stripped UTF-8 BOM (`\ufeff`) when parsing `.env` files in `harness/dotenv.py` and `reinwright doctor`.
  - Capped rendered routine Android `logcat` rows in `report.html` to 250 with an omitted-count badge while always retaining 100% of crash and ANR rows.

### Added
- Added offline regression suite `tests/test_v180_live_mobile_regressions.py` (19 deterministic tests covering all v1.8.1 fixes) and live S11 Android + Mobile Web benchmark suite in `benchmarks/mobile_suite/`.

## [1.8.0] - 2026-12-17

### Security & P0 Fixes
- **Unified Foundation Redaction (`reinwright.redaction`)**:
  - Created stdlib-only Foundation module `src/reinwright/redaction.py` (enforced by `tests/test_architecture_imports.py` `FOUNDATION_MODULES`) consolidating canonical header, URL, query/fragment, recursive JSON/form body, inline secret pattern (AWS, OpenAI, Anthropic, GitHub, Stripe, Google, Slack, JWT, Bearer/Basic, PEM, passwords), and `mask_secret_match` logic across ~16 modules (`api/`, `core/`, `contracts/`, `audits/`, `harness/`, `reporter/`) with 100% backward-compatible aliases.
- **Two-Phase Verification Model for `ReinwrightAPIClient` + `AssertionHarness` (Fixes P0 Silent False Positive & False Failure)**:
  - Fixed a P0 defect where eager redaction in `ReinwrightAPIClient.request()` simultaneously silenced `harness.invariants(no_secret_leaks=True)` on real secrets returned under sensitive JSON keys (`{"password": "...", "api_key": "AKIA..."}`) or query params (`?api_key=AKIA...`) AND caused false failures in `harness.expect_network(..., response_schema=...)` and `OpenAPIValidator` (e.g. `min_length=20` or numeric fields replaced by 10-char `"[REDACTED]"`).
  - Implemented non-serialized Pydantic `PrivateAttr` in-memory snapshots on `NetworkRecord` (`with_raw_snapshot()` / `unredacted_record()` / `without_raw_snapshot()`): in-memory schema validation (`expect_network`, `OpenAPIValidator`), `fuzz_openapi`, and `scan_secrets()` / `no_secret_leaks=True` inspect full payloads in memory while public `NetworkRecord` fields, `build_evidence()`, `evidence.json`, HTML5 v2, JUnit XML, SARIF 2.1.0, terminal summary, and MCP outputs NEVER contain raw secrets.
- **MCP SSRF DNS Rebinding & Redirect Guard (`reinwright.harness.mcp_server`)**:
  - Extended `_validate_http_url()` with `socket.getaddrinfo` DNS resolution checks against `_is_blocked_ssrf_ip()` plus wildcard metadata DNS hostname blocking (e.g. `169.254.169.254.nip.io`, `169-254-169-254.sslip.io`) while preserving `localhost`/`127.0.0.1`/`::1` for local dev.
  - Added Playwright route/redirect SSRF guard (`_install_ssrf_route_guard`) and post-navigation final-URL validation inside `probe_url_zero_trust()` to abort 3xx redirects and subrequests targeting restricted metadata/link-local hosts or non-HTTP schemes (`file://`).
- **Stdlib Hardened Mobile XML Parser (`reinwright.xml_safe`)**:
  - Added Foundation `safe_parse_xml()` rejecting `<!DOCTYPE`, `<!ENTITY`, null bytes, and payloads >10 MiB before calling `ET.fromstring`, wired into `core/mobile/grounding.py` and `audits/mobile_a11y.py` to block XXE and Billion Laughs attacks without adding third-party dependencies.

### Added
- **OpenAI Structured Outputs & Prompt Cache Pricing (`reinwright.core.providers.openai`, `base.py`)**:
  - Added strict `response_format: {"type": "json_schema", "json_schema": {..., "strict": True}}` support (`to_openai_json_schema()`) with automatic fallback to `{"type": "json_object"}` on HTTP 400/422 for older or OpenAI-compatible endpoints.
  - Parsed `usage.prompt_tokens_details.cached_tokens` into `TokenUsage.cache_read_tokens` and applied OpenAI's discounted cache-read rate in `estimate_cost_usd()` and `BaseHTTPProvider._record_usage()`.
- **PEP 561 Typing, Mypy & Expanded CI/Ruff Gates**:
  - Added `src/reinwright/py.typed` marker and `mypy>=1.11.0` in `[project.optional-dependencies].dev` with `[tool.mypy]` achieving **0 errors across all 89 source files**.
  - Added `mypy src/reinwright` and `benchmarks` Ruff linting to `.github/workflows/ci.yml` and `.github/workflows/release.yml`, and expanded Ruff rules in `pyproject.toml` with `RUF100`, `S101`, and `S314` for `src/`.
  - Added `.env.example` at repository root and updated GitHub Pages (`site/index.html`, `site/app.js`, `site/data/benchmarks.json`) to `v1.8.0`.

### Changed & Refactored
- **Modular Monolith Decomposition (100% backward-compatible facades & re-exports)**:
  - Split `src/reinwright/reporter/sections.py` (2,817 LOC) into `src/reinwright/reporter/sections/` (`common.py`, `invariants.py`, `timeline.py`, `api_waterfall.py`, `contracts.py`, `security_a11y.py`, `mobile.py`, `card.py`, `__init__.py`) and deduplicated `_normalize_evidences` across `reporter/`.
  - Extracted `src/reinwright/core/extraction_recipes.py` and `src/reinwright/core/loop_guard.py` from `core/agent.py` and decomposed `AIDriver.achieve()` (700 LOC → 152 LOC) into `_try_replay_step`, `_execute_batch`, `_plan_llm_step`, `_record_step`, `_check_stop_conditions`, and `_handle_terminal_action`.
  - Split `src/reinwright/harness/evaluator.py` invariant logic into `src/reinwright/harness/invariants/` (`network.py`, `web_vitals.py`, `mobile.py`, `security_a11y.py`, `llm_budget.py`, `_common.py`) and deduplicated `_sanitize_worker_id` between `harness/xdist_merge.py` and `reporter/merge.py`.
  - Split `src/reinwright/contracts/openapi.py` (1,731 LOC) into `openapi_loader.py`, `openapi_params.py`, `openapi_schema.py`, and facade `openapi.py`.
- **Production Reliability Cleanup**:
  - Replaced production `assert` statements in `core/providers/base.py` and `core/providers/gemini.py` with explicit `ProviderError`/`RuntimeError`.
  - Replaced all 17 silent `except Exception: pass/continue` blocks (`S110`/`S112`) in `src/` with `logging.getLogger(__name__).debug(...)` or explicit `contextlib.suppress(...)`.
  - Cleaned all unused `# noqa` directives (`RUF100`) across `src/`, `tests/`, `examples/`, and `benchmarks/` and fixed all 18 Ruff errors in `benchmarks/`.

## [1.7.0] - 2026-12-17

### Added
- **Zero-Dependency `.env` Auto-Loading (`reinwright.harness.dotenv`)**:
  - Added stdlib-only `.env` parser and loader (`KEY=VALUE`, single/double quotes with escape handling, `export KEY=...`, `#` comments, blank lines) using `setdefault` semantics so real environment variables ALWAYS win.
  - Auto-loaded `.env` in both the pytest plugin (disableable via `--reinwright-no-dotenv` or `REINWRIGHT_NO_DOTENV=1`) and CLI (disableable via `--no-dotenv` or `REINWRIGHT_NO_DOTENV=1`).
- **Webhook Raw HMAC Verification & Chunked Transfer Encoding (`reinwright.harness.oracles`)**:
  - Added `WebhookCall.verify_hmac(secret, header="x-hub-signature-256", algorithm="sha256", prefix=None)` using constant-time `hmac.compare_digest` over internal unredacted headers and raw payload bytes while keeping persisted `call.headers` strictly `[REDACTED]`.
  - Added `Transfer-Encoding: chunked` request body decoding with configurable `max_body_bytes` cap (HTTP 413 on overflow) in `WebhookCaptureServer`.
- **Schema & Foundation Extensions (`reinwright.types`)**:
  - Added `InvariantConfig.ignore_http_urls` & `ignore_console_patterns`, `NetworkRecord.is_negative_probe` / `source_service` / `trace_id`, `APIExploreReport.token_usage`, and `LoadTestResult.error_buckets` (100% backward compatible with v1.0–v1.6 JSON payloads).

### Fixed
- **Harness & Evaluator Hardening (`reinwright.harness.evaluator`, `reinwright.harness.assertions`)**:
  - Fixed `allowed_domains` to inspect `current_url` AND `network_records` (in addition to `steps`) so it enforces cleanly on `zero_trust_page` and browserless `(api, harness)` tests.
  - Tagged network records captured during `expect_auth_matrix()`, `fuzz_openapi()`, and `simulate_network()` with `is_negative_probe=True`, excluding negative probes and records explicitly matched by `expect_network(..., status=4xx|5xx)` from tripping `no_4xx`/`no_5xx` (and excluding negative probes from `max_failed_requests`).
  - Synced `ignore_http_urls` and `ignore_console_patterns` into `InvariantConfig` (with `merge_ignores: bool = True` option) so persisted `TestEvidence.invariants` always carries effective ignore patterns for HTML5 reporters.
  - Wired `mobile_a11y_reports` into `no_a11y_violations` invariant evaluation.
- **SQL Oracle Hardening (`reinwright.harness.oracles`)**:
  - URL-quoted SQLite paths (`urllib.parse.quote`) in `file:...?mode=ro` URIs so paths containing `#`, `?`, `%`, or spaces open reliably.
  - Added `conn.rollback()` between polling retries on non-SQLite DB-API 2.0 connections (preventing Postgres `InFailedSqlTransaction` and MySQL `REPEATABLE READ` stale snapshots), omitted empty `params=()` on parameterless queries (preventing literal `%` substitution errors), and failed fast on non-transient `ProgrammingError` / SQL syntax `OperationalError` while preserving async table/file polling.
- **Pytest Plugin, xdist & MCP Stdio Framing (`reinwright.harness.plugin`, `xdist_merge.py`, `mcp_server.py`)**:
  - Prevented `(ai, zero_trust_page, harness)` from launching two browsers by reusing the active `reinwright_driver` page when present, and respected `--reinwright-device` in standalone `zero_trust_page`.
  - Passed `screenshot_mode` into `save_worker_shard()`, stopped double-writing legacy `workers/*.json` shards by default (`also_write_legacy_workers_dir=False`), and deduplicated reruns by `test_name` keeping the final attempt in `merge_worker_shards()`.
  - Upgraded MCP stdio transport to binary `sys.stdin.buffer` / `sys.stdout.buffer` (with clean `StringIO` text fallback for tests) so multi-byte UTF-8 and Windows `\r\n` frames never hang or corrupt, mirrored incoming framing style (`Content-Length` vs NDJSON) on responses, and strictly enforced `"jsonrpc": "2.0"`.
- **CLI Hardening (`reinwright.harness.cli`)**:
  - Fixed `reinwright report <dir>` to use `discover_worker_shards()` (preventing 2x shard + `evidence.json` duplication) and exit non-zero on Zero-Trust failures.
  - Fixed `reinwright perf-compare` to scan all entries in a `TestEvidence` list for `load_results` instead of only `data[0]`.
  - Updated `reinwright doctor` to exit non-zero when required core packages are missing and to report Playwright Chromium binary and `.env` status.
- **Core Drivers, Mobile & Grounding (`reinwright.core.driver`, `grounding.py`, `core/mobile/appium_driver.py`)**:
  - Exposed `allowed_upload_dirs` on `PlaywrightDriver.launch()` and hardened `_validate_upload_paths()` against path escapes, symlinks, and directories; narrowed `clear_routes()` to unroute only mock routes without clobbering active `NetworkChaosController` routes; replaced `id(request)` tracking with `WeakKeyDictionary`/`WeakSet`.
  - Merged accessible same-origin child `<iframe>` text into `PageSnapshot.text_excerpt`.
  - Added Appium `WEBVIEW_*` JS DOM extraction & `local_storage()`, buffered/deduplicated `device_logs(clear=True)`, guarded `open_deep_link()` `_last_url` updates, and cleared focused inputs before coordinate-fallback `FILL`.
- **Replay Cache, Live-DOM Extraction & Providers (`reinwright.core.agent`, `replay_cache.py`, `providers/`)**:
  - Hardened Live-DOM `ai.read()` float extraction for US/EU/space-grouped thousands separators and currency values (`$1,234.56`, `1.234,56 €`, etc.).
  - Replaced `_PATH_LOCKS` eviction race with `WeakValueDictionary`, preserved non-volatile query params & SPA `#hash` routes and context hashes in cache keys, and wired fuzzy element-fingerprint replay/healing (`find_fuzzy_action()`).
  - Added all 8 mobile actions + mobile prompt addendum across OpenAI/Anthropic/Gemini/Ollama, thread-safe provider token telemetry locks, and Gemini 2.5 `thinkingConfig` + `responseSchema` conversion with HTTP 400 fallback.
- **API, ASGI Lifespan & Contracts (`reinwright.api`, `reinwright.contracts`)**:
  - Added ASGI 3.0 `lifespan` startup/shutdown support and `asyncio.wait_for` timeout cancellation in `SyncASGITransport`; added raw binary `APIResponse.content`, multi-encoded path traversal blocking, LLM history secret redaction, `APIExploreReport.token_usage`, and guardrail self-correction retries in `AIAPIExplorer`.
  - Added OpenAPI query/header param validation, JSON Schema `format` checks, and `Content-Type` media-type matching; hardened `run_openapi_fuzz()` to always record redacted secret findings, catch per-case request exceptions, fuzz query/header params, and apply `servers` prefixes; added `response_headers` verification and `[REDACTED]` placeholder handling in `ContractVerifier`.
- **Performance & Audits (`reinwright.perf`, `reinwright.audits`)**:
  - Implemented W3C CLS session windows, W3C INP p98, and `activationStart`-adjusted TTFB in `web_vitals.py`; added configurable `expected_statuses`, `error_buckets`, and thread-safe transport access in `LoadRunner`; added empty-run rejection, `absolute_floor_ms`, and `evaluate_web_vitals()` in `sla.py`; added failed/error skipping, `same_origin_only`, and `auth_headers` injection in `journey_bridge.py`.
  - Added CORS misconfiguration auditing (`audit_cors_headers`), real CSP directive validation, strict HSTS/`nosniff` checks, and final-document header selection in `audits/security.py`; improved WCAG `getAccessibleName`, `img-alt` visibility, `<label><select>` text, and CSS `opacity` Porter-Duff contrast compositing in `audits/a11y.py`; improved Android `checkable`/`focusable` and list-scoped `duplicate-id` checks in `audits/mobile_a11y.py`.
- **Reporters & Trends (`reinwright.reporter`)**:
  - Fixed HTML5 v2 monotonic screenshot indices, eliminated 2x base64 duplication, rendered v1.5 security/fuzz/idempotency sections, fixed network contract glob matching, and surfaced active vs ignored console/HTTP counts via `TestEvidence.invariants`.
  - Updated SARIF 2.1.0 `$schema` URI to `https://json.schemastore.org/sarif-2.1.0.json`, exported security invariant violations without requiring `audit_security()`, and added deterministic SHA-256 `partialFingerprints` + repo-relative POSIX URIs.
  - Required true oscillation (`transitions >= 2`) for flakiness, excluded worker shards & sorted chronologically by `started_at` in `discover_evidence_files()`, added zero-baseline cost floor (`min_cost_delta_usd`), improved JUnit `classname` & `<testsuites>` aggregates, and excluded Zero-Trust failures from terminal summary `passed`.

## [1.6.1] - 2026-12-17

### Security
- **MCP Server SSRF & Workspace Root Confinement (`reinwright.harness.mcp_server`)**:
  - Hardened `_validate_http_url()` against cloud metadata SSRF targets (`169.254.0.0/16`, `169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, `fe80::/10`, IPv4-mapped IPv6, integer/octal/hex IP encodings, `metadata.google.internal`, `metadata.goog`, and `metadata` host variants) while preserving `localhost` / `127.0.0.1` / `::1` for local dev targets.
  - Added configurable `REINWRIGHT_MCP_ROOT` workspace root confinement (defaulting to `Path.cwd().resolve()`) across `_validate_target` (preserving pytest `::nodeid` syntax), `_validate_report_dir`, `_validate_evidence_path`, and path-valued pytest flags — blocking `..` traversal, out-of-root absolute paths, and escaping symlinks.
- **End-to-End Secret Redaction Across API Client & All Reporters (`reinwright.api.client`, `reinwright.reporter`)**:
  - Added `redact_url()`, `redact_body()`, and `redact_text()` plus expanded header keywords and multi-`Set-Cookie` preservation in `ReinwrightAPIClient` without mutating live `APIResponse` payloads.
  - Closed all disk/report secret-redaction gaps across `reporter/summary.py` (`evidence.json` & terminal summary), `reporter/sections.py` (HTML5 sections & SVG charts), `reporter/sarif.py` (SARIF 2.1.0), and `reporter/junit.py` (JUnit XML) covering URL userinfo, sensitive query/fragment params, recursive JSON/form keys, Bearer/Basic tokens, JWTs, PEM keys, and provider API key prefixes without mutating caller `TestEvidence` instances.
- **Secret Leak Scanner Upgrades (`reinwright.audits.security`)**:
  - Wired JWT (`secret-jwt`), Bearer/Basic (`secret-bearer-token` / `secret-basic-auth`), URL userinfo (`secret-url-userinfo`), and query-param (`secret-query-param`) detectors into `scan_secrets()`, tightened OpenAI key matching to eliminate hyphenated-slug false positives, and added outbound auth-endpoint request-body filtering plus `sessionStorage`/URL/DOM scanning.

### Fixed
- **Active Zero-Trust AI Oracle Guard Hardening (`reinwright.oracle_guard`, `reinwright.core.agent`)**:
  - Restricted `_sanitize_prompt()` quote stripping to short UI labels preceded by explicit UI verbs/nouns, expanded recursive schema inspection (`TypedDict`, `@dataclass`, `NamedTuple`, `Literal`, `Enum`, `Union`/`Optional`, `Annotated`, JSON Schema dicts) and EN/PL verdict patterns, made `validate_no_ai_oracle()` single-pass, and added recursive `AIDriver.achieve(..., data=...)` validation before any LLM call.
- **v1.5 Probe Failures & Evidence Persistence (`reinwright.types`, `reinwright.harness.assertions`)**:
  - Wired failed `auth_matrix_reports`, `fuzz_reports`, and `idempotency_reports` into `VerificationReport.all_failures` and persisted all three report collections into `TestEvidence` inside `AssertionHarness.build_evidence()`.
- **LLM Provider Modernization & Transient Retries (`reinwright.core.providers`)**:
  - Updated `DEFAULT_ANTHROPIC_MODEL` to `"claude-sonnet-4-6"`, added `o1*`/`o3*`/`o4*`/`gpt-5*` handling in `OpenAIProvider` (`max_completion_tokens`, omitting `temperature`), expanded `MODEL_PRICING_PER_1M`, and implemented bounded exponential backoff retries with `Retry-After` support in `BaseHTTPProvider._post_json()` for HTTP 429/5xx and transient network errors.
- **API Concurrency & Role Isolation (`reinwright.api.client`, `reinwright.api.security_probes`)**:
  - Added `threading.RLock` protection and per-thread isolated client clones (`_clone_isolated_client()`), isolated per-role cookies and guaranteed `client_factory` cleanup in `run_auth_matrix()`, and isolated concurrent workers in `run_idempotency_probe()`.
- **Schema Drift, OpenAPI `$ref` & RFC 8895 SSE Parity (`reinwright.contracts`, `reinwright.core.driver`)**:
  - Fixed response vs. request breaking-change polarity (`direction="response"|"request"`), deterministic endpoint path parameterization (`normalize_endpoint_path()`), and empty array `[]` diffing in `contracts/drift.py` & `contracts/snapshot.py`.
  - Fixed recursive OpenAPI `$ref` validation, confined local JSON/YAML external `$ref` resolution with explicit `openapi_unresolved_ref` violations, and RFC 6901 percent-decoding in `contracts/openapi.py`.
  - Added RFC 8895 `text/event-stream` SSE capture in `PlaywrightDriver` and `parse_sse_stream()` + `RealtimeContractMatcher.evaluate_sse()` in `contracts/realtime.py`.
- **MCP Trace Flag Parity & v1.5/v1.6 Flag Allowlist (`reinwright.harness.mcp_server`)**:
  - Aligned `_ALLOWED_TRACE_MODES` with `plugin.py` (`{"off", "on-failure", "all"}`) and added missing v1.5/v1.6 flags (`--reinwright-oracle-guard`, `--reinwright-platform`, `--reinwright-device`, `--reinwright-api-base-url`, `--reinwright-cache-dir`, `--reinwright-junit`, `--reinwright-sarif`, `--reinwright-provider`, `--reinwright-model`, `-n`) to `_VALUE_PYTEST_FLAGS`.
- **SARIF Dynamic Tool Version (`reinwright.reporter.sarif`)**:
  - Replaced hardcoded `"1.0.1"` `semanticVersion` default with dynamic package version resolution (`1.6.1`) while preserving strict acyclic pillar boundaries.
- **WCAG 2.1 A/AA Auditor Expansion (`reinwright.audits.a11y`)**:
  - Upgraded `A11Y_AUDIT_JS` for recursive open Shadow DOM and accessible same-origin `<iframe>` traversal, added 5 new WCAG rules (`document-title`, `frame-title`, `meta-viewport`, `aria-hidden-focus`, `aria-valid-attr-value`; 13 rules total), and added multi-frame merging (`merge_frame_a11y_results()`).

## [1.6.0] - 2026-12-17

### Added
- **Active Zero-Trust AI Oracle Guard (`reinwright.oracle_guard`, `AIOracleForbiddenError`)**:
  - Added Foundation-only `validate_no_ai_oracle()` and `OracleGuardMode = Literal["strict", "warn", "off"]` blocking EN & PL verdict prompts, bare/Optional/Annotated `bool` schemas, and recursive Pydantic verdict boolean fields in `AIDriver.read()`, `AIDriver.achieve()`, and `AIAPIExplorer.explore()` **before any LLM call (`$0.00`)**.
  - Added `--reinwright-oracle-guard=strict|warn|off` (`REINWRIGHT_ORACLE_GUARD` / `reinwright_oracle_guard`, default `strict`), `AssertionHarness.record_oracle_violation()` / `on_oracle_violation()` hook, `TestEvidence.oracle_violations`, SARIF 2.1.0 rule `zero-trust/prohibited-ai-oracle`, and XSS-escaped, secret-redacted HTML5 Oracle Guard reporting.
- **Zero-Bloat Mobile Support — Android, iOS & Mobile Web Emulation (0 New Core Dependencies)**:
  - **Mobile Web Emulation (`reinwright.core.driver`)**: Added `DEVICE_PROFILES` (`iPhone 15`, `iPhone 15 Pro`, `Pixel 8`, `Galaxy S24`, `iPad Air`), `PlaywrightDriver.launch(..., device=...)`, `--reinwright-device`, and mobile gesture `ActionType`s (`TAP`, `LONG_PRESS`, `SWIPE`, `PINCH`, `PRESS_BACK`, `HIDE_KEYBOARD`, `DEEP_LINK`, `BACKGROUND_APP`).
  - **Native Appium W3C Driver & XML Grounding (`reinwright.core.mobile`)**: Added `MobileDriver` protocol, stdlib XML Android UIAutomator2 & iOS XCUITest grounding (`MobileGrounding`), pure `httpx.Client` `AppiumW3CDriver`, 100% offline `FakeMobileDriver`, mobile replay cache fingerprinting (`accessibility_id`, `resource_id`, `element_class`), and `default_mobile_mask_regions()` (`expect_visual_match(..., mask_mobile_bars=True)`).
  - **Polymorphic Pytest Plugin Wiring (`reinwright.harness.plugin`)**: Added `--reinwright-platform=web|android|ios`, `--reinwright-device`, `--reinwright-appium-url`, `--reinwright-app`, `--reinwright-udid` (plus env/ini fallbacks), `mobile_driver` & `reinwright_mobile_transport` fixtures, polymorphic `(ai, harness)` driver selection, and automatic device log draining.
  - **Deterministic Mobile Crash/ANR Oracles & Mobile A11y (`reinwright.harness`, `reinwright.audits.mobile_a11y`)**: Added deterministic `no_app_crashes` (Android logcat & iOS syslog crash markers) and `no_anr` (Android ANR markers) invariants with inline secret redaction, `MobileA11yAuditor` / `harness.audit_mobile_a11y()` (`mobile-a11y/missing-label`, `mobile-a11y/touch-target-size`, `mobile-a11y/duplicate-id`), and full SARIF 2.1.0 (`zero-trust/app-crash`, `zero-trust/app-anr`, `mobile-a11y/*`) + HTML5 reporting.
  - **Mobile CLI Extensions (`reinwright.harness.cli`)**: Added `reinwright init --template mobile` scaffolding a starter Zero-Trust mobile test + `pytest.ini` + `.env.example`, and non-blocking optional `adb` / `xcrun simctl` / Appium `/status` checks in `reinwright doctor`.

## [1.5.0] - 2026-12-15

### Added
- **In-Process ASGI & WSGI Testing (`reinwright.api.transports`, `ReinwrightAPIClient.from_asgi` / `from_wsgi`)**:
  - Added dependency-free `SyncASGITransport(httpx.BaseTransport)` (dedicated daemon `asyncio` loop bridging `httpx.ASGITransport` safely inside active `pytest-asyncio` loops and concurrent threads) and `build_wsgi_transport()` (`httpx.WSGITransport`).
  - Added `ReinwrightAPIClient.from_asgi(app, ...)` and `ReinwrightAPIClient.from_wsgi(app, ...)` plus optional `reinwright_asgi_app` and `reinwright_wsgi_app` pytest fixtures with full `on_record`/`on_assertion` wiring, header redaction, and **0 Playwright browser startups**.
- **OWASP API #1 BOLA / IDOR Auth Matrix & Concurrent Idempotency Probes (`reinwright.api.security_probes`)**:
  - Added `AuthMatrixCase`, `AuthMatrixFinding`, `AuthMatrixReport`, `run_auth_matrix()`, and `harness.expect_auth_matrix(client, roles=..., cases=...)` — deterministically probing multi-role access matrices (`anonymous`, `user_a`, `user_b`, `admin`), redacting all auth tokens, and emitting `SecurityFinding(rule_id="bola-idor-access-violation", severity=CRITICAL)` directly into SARIF 2.1.0 reports.
  - Added `IdempotencyReport`, `extract_id_by_path()`, `run_idempotency_probe()`, and `harness.expect_idempotent(...)` — synchronizing `concurrency` identical requests via `ThreadPoolExecutor` + `threading.Barrier` to detect race conditions, duplicate resource IDs, 5xx errors, and violated `state_check` invariants.
- **Deterministic OpenAPI 3.0/3.1 Fuzzer & Traffic Schema Snapshot Gate (`reinwright.contracts.fuzzer`, `reinwright.contracts.snapshot`)**:
  - Added `FuzzCase`, `FuzzFinding`, `FuzzReport`, `generate_fuzz_cases()`, `run_openapi_fuzz()`, and `harness.fuzz_openapi(client, spec, seed=42, ...)` — `$0.00` (0 LLM) seeded negative/boundary fuzzing (missing required fields, nulls, wrong types, negative/zero/extreme numbers, empty & 10k strings, invalid enums, SQLi/XSS canaries) detecting HTTP 5xx, unhandled Python/JVM/JS/SQL stack traces, and secret leaks (redacted for SARIF 2.1.0).
  - Added `build_traffic_snapshot()`, `save_traffic_schema_snapshot()`, `load_traffic_schema_snapshot()`, `diff_traffic_snapshots()`, `compare_traffic_against_snapshot()`, `harness.expect_schema_snapshot(...)`, `--reinwright-update-contracts` pytest flag, and **`reinwright api-diff <baseline> <current> [--fail-on-breaking] [--format text|json]`** CLI subcommand.
- **First-Class Local LLM Parity in `OllamaProvider` (`reinwright.core.providers.ollama`)**:
  - Added grammar-constrained JSON Schema structured outputs in `/api/chat` `"format"` (`AgentAction`, batched actions with hoisted `$defs`, and `extract` `json_schema`) with automatic single retry fallback to `"format": "json"` on HTTP 400 from older Ollama servers.
  - Added `decide_actions(...)` multi-action form batching, wired `compress_vision_jpeg` (`"auto"`), `vision_max_width`, and `vision_jpeg_quality` across all 3 methods, and added `ProviderConfig.ollama_num_ctx` (default `8192`) and `ProviderConfig.ollama_keep_alive`.
- **Eventual Consistency Polling & Backend Upstream Chaos Server (`reinwright.harness.oracles`, `reinwright.harness.upstream_mock`)**:
  - Extended `SQLOracle.expect_row()`, `expect_sql_row()`, `harness.expect_sql_row()`, and `WebhookCaptureServer.expect_webhook()` with backwards-compatible `timeout_s: float = 0.0` and `poll_interval_ms: int = 50` deterministic polling with attempt/elapsed telemetry.
  - Added zero-dependency stdlib `UpstreamMockServer` / `harness.mock_upstream(...)` (`ThreadingHTTPServer`) supporting 6 seeded chaos profiles (`ok`, `flaky_503`, `timeout`, `jitter`, `malformed_json`, `rate_limit_429` with `Retry-After`), fluent `.route(...)`, automatic sensitive-header redaction, and request/fault counters.
- **Benchmark S9 — Backend & API Zero-Trust Showdown (`$0.00`, `N=3`)**:
  - Added 1:1 head-to-head benchmark (`benchmarks/results/backend_v150_h2h.json`): standard `pytest + httpx` (`87 LOC`, `2,926 ms` wall) missed **`4/4` real backend bugs (`100%` Silent FP)**, whereas **Reinwright `v1.5.0`** (`186 LOC`, `580.5 ms` in-test evidence / `4,493 ms` wall, **`0` browser launches**, **`$0.00`**) deterministically caught **`4/4` bugs (`0%` Silent FP)** and emitted **`6` SARIF 2.1.0 findings** with zero leaked tokens.

## [1.4.0] - 2026-12-15

### Added
- **Deterministic Backend State Oracles (`reinwright.harness.oracles`)**:
  - Added `SQLOracle` and `expect_sql_row()` / `harness.expect_sql_row(...)` for zero-LLM, parameterized SQL persistence verification over `sqlite3.Connection`, read-only SQLite file paths, or any DB-API 2.0 connection (with `expected`, `min_rows`, `max_rows`, and custom `predicate` checks).
  - Added `WebhookCaptureServer`, `WebhookCall`, `expect_webhook()`, `harness.capture_webhooks()`, and `harness.expect_webhook(...)` — spinning up an ephemeral local HTTP capture server with automatic sensitive-header redaction (`Authorization`, `X-Webhook-Secret`, `Stripe-Signature`, etc.) and Pydantic v2 payload schema validation.
- **Deterministic Network Chaos & Resilience (`reinwright.core.chaos`)**:
  - Added `ChaosProfile` (`"slow_3g"`, `"offline"`, `"flaky_503"`, `"jitter"`), `ChaosConfig`, `NetworkChaosController`, `simulate_network()`, and `harness.simulate_network(...)` for seeded, reproducible Playwright route fault injection and optional Chromium CDP Slow 3G throttling without modifying production code.
- **Historical Trends & Flakiness Tracker (`reinwright.reporter.trends`, `reinwright trends`)**:
  - Added `RunSnapshot`, `TestTrendSummary`, `TrendReport`, `discover_evidence_files()`, `compute_trends()`, `evaluate_trend_gates()`, `format_trends_markdown()`, `format_trends_json()`, and `render_trends_html()` (offline HTML5 + inline SVG dashboard, zero CDNs).
  - Added `reinwright trends [--history ...] [--format markdown|json|html] [--fail-on-flaky] [--max-cost-increase-pct N]` CLI command with CI failure gates for flaky tests and LLM cost regressions.
- **Public API Exports (`reinwright`)**:
  - Added lazy top-level exports in `reinwright` (enforced by AST Architecture Guard) for MCP Server, State Oracles, Network Chaos, and Historical Trends symbols.

### Verified (Live Wave 4 Benchmark — `anthropic/claude-haiku-4-5-20251001`)
- **Overall Ground Truth Accuracy:** **`100.0%` (`19/19`: `13 TP + 6 TN`, `0 FP`, `0 FN`)** — up from `89.5%` (`17/19`) in `v1.2.0`.
- **S3 Self-Healing (`RW-11` verified):** **`2/2 PASS` (`100%`)** on unmodified S1 checkout code against mutated DOM (`dom_mutation.js`): `18/18` healed steps, `14.0` LLM calls (`13` achieve + `1` read), mean `34.13s` wall (`29.10s` ev.), `$0.06729`/run, `0%` flakiness.
- **S1 Cold `record` (auto-JPEG):** **`2/2 PASS`** at `8.0` LLM calls, `31,743` prompt tokens (`-8.6%` vs `v1.2.0`'s `34,735`) + `997` completion tokens, **`$0.03673`/run (`-7.6%` vs `v1.2.0`'s `$0.03973`)**.
- **S1 Warm `replay`:** **`3/3 PASS`** at **`0` LLM calls / `$0.00000`** (`14/14` cache hits + Live-DOM `ai.read()` recipe, mean `1.54s` in-browser / `6.51s` wall).

## [1.3.0] - 2026-12-15

### Added
- **Zero-Dependency MCP Server (`reinwright.harness.mcp_server`, `reinwright mcp`)**:
  - Added stdlib-only stdio JSON-RPC 2.0 MCP Server (`ReinwrightMCPServer`, `run_stdio_server`, protocol `2024-11-05`) with 4 deterministic tools: `probe_url_zero_trust` (`$0.00` live Chromium probe), `run_zero_trust_tests`, `inspect_evidence`, and `summarize_evidence`.
  - Enforced strict input validation, secret redaction, stderr-only diagnostics, and published client integration guide in [`docs/MCP_SERVER.md`](docs/MCP_SERVER.md) (Claude Code, Cursor, Antigravity).
- **Playwright Trace on Failure (`--reinwright-trace`)**:
  - Added `--reinwright-trace=off|on-failure|all` (`REINWRIGHT_TRACE` env var / `reinwright_trace` pytest ini) recording Playwright traces (`screenshots`, `snapshots`, `sources`) and saving `traces/<test>.zip` cleanly on failure or for all runs.
  - Wired `evidence.metadata["trace_path"]` into the HTML5 v2 Evidence Report with a direct trace link and ready-to-copy `playwright show-trace` command.

## [1.2.1] - 2026-12-15

### Fixed
- **Off-Screen CTA Grounding (`RW-11`)**:
  - Added `PageSnapshot.offscreen_summary` in `core/grounding.py` to detect interactive CTAs positioned below/above the current viewport (`y > viewport_height` / `y < 0`) and surface them concisely in `build_action_user_prompt()`.
  - Updated `ACTION_SYSTEM_PROMPT` and `BATCH_ACTION_SYSTEM_PROMPT` with an immediate scroll rule so the AI scrolls directly to off-screen target buttons instead of clicking visible product card links that reset sort state.
- **Auto-JPEG Vision Compression & Multi-Provider Parity**:
  - Added `ProviderConfig.compress_vision_jpeg="auto"` (`min_bytes=16_384`) to compress large screenshots cleanly while leaving small images untouched, reducing S1 prompt tokens by **8.6%** and USD cost by **7.6%**.
  - Unified `decide_actions` multi-action batching and auto-JPEG screenshot wiring consistently across `AnthropicProvider`, `OpenAIProvider`, and `GeminiProvider`.

## [1.2.0] - 2026-12-15

### Added
- **Drop-In Playwright Zero-Trust (`reinwright.harness.playwright_bridge`)**:
  - Added `harness.attach(page)` fluent method and `PlaywrightZeroTrustBridge` / `attach_playwright_page` for existing Playwright tests with **0 LLM calls / `$0.00` cost** (never initializes `AIDriver` or `LLMProvider`, never closes the user's `Page`/`Context`/`Browser` on detach).
  - Added `zero_trust_page` pytest fixture (reusing an existing `page` fixture if present, or lazily launching Playwright) providing automatic HTTP 5xx, `pageerror`, `console.error`, Web Vitals, WCAG 2.1 A/AA, Security, and HTML5/JUnit/SARIF reporting in 1–3 lines.
  - Added runnable example [`examples/dropin_playwright_zero_trust.py`](examples/dropin_playwright_zero_trust.py).
- **Turbo Replay Fast-Path & Stop Conditions (`AIDriver`, `PlaywrightDriver`)**:
  - Added `AgentConfig.turbo_replay=True` fast-path in `CacheMode.REPLAY`: skips heavy PNG + Set-of-Mark overlays and `step_delay_ms` on cache hits (capturing screenshots on demand on miss/error or when `--reinwright-screenshots=all` is explicitly forced), reducing SauceDemo S1 replay to **`1.24s` in-browser (`4.94s` subprocess wall) at `0` LLM calls / `$0.00000`** (5.4x faster than v1.0.0).
  - Added SPA settle polling and paint flush in `turbo_replay` for reliable React/SPA navigation transitions.
  - Added `until_url: str | None = None` stop condition on `AIDriver.achieve()` to prevent post-navigation overshoot, plus escalated 3-repeat anti-loop corrective strategy warnings.
- **Form Action Batching (`enable_action_batching=True`)**:
  - Enabled safe multi-action batching (`2–4` same-page form actions per LLM turn) by default when supported by the provider, persisting each action as its own deterministic step in `ReplayCacheStore` for full `replay`/`heal` compatibility, with automatic batch invalidation on URL transitions, `<select>` reorders, or stale `mark_id` shifts. Cuts S1 cold `record` LLM calls by **55.6%** (`18 -> 8`).
- **Anthropic Prompt Caching & Optional Vision JPEG Compression**:
  - Added `cache_control: {"type": "ephemeral"}` for static system prompts and tool definitions in `AnthropicProvider` (`ProviderConfig.prompt_caching=True`), reporting `cache_creation_tokens` and `cache_read_tokens` in `TokenUsage` with exact Anthropic cache write (`1.25x`) and cache read (`0.10x`) pricing.
  - Added `compress_vision_screenshot_b64()` and optional `ProviderConfig.compress_vision_jpeg` (`vision_max_width=960`, `vision_jpeg_quality=75`) for vision token reduction.
- **First-Class `pytest-xdist` Parallelism & Atomic Cross-Process Cache (`xdist_merge`, `core.cache`)**:
  - Added stdlib-only cross-process `FileLock` and `atomic_write_json` in `src/reinwright/core/replay_cache.py` (re-exported via `src/reinwright/core/cache.py`) to prevent race conditions under `pytest -n auto`.
  - Added `src/reinwright/harness/xdist_merge.py` writing atomic `evidence.<worker_id>.json` shards and merging all worker shards in the controller into unified `evidence.json`, `report.html`, `junit.xml`, and `results.sarif`.
- **PR-Ready CI Summary CLI & GitHub Actions Template**:
  - Added `reinwright summary [--evidence PATH] --format markdown|text|json [--output FILE] [--no-fail]` rendering PASS/FAIL KPI tables, self-healed steps (`heal`), LLM token/USD spend, and Zero-Trust/A11y/Security violations for `$GITHUB_STEP_SUMMARY` and PR comments.
  - Added turnkey workflow [`examples/ci/github-actions-reinwright.yml`](examples/ci/github-actions-reinwright.yml) and engineering guide [`docs/CI_SELF_HEALING.md`](docs/CI_SELF_HEALING.md).
- **Live Benchmarks (`v1.0.0 -> v1.2.0`)**:
  - Published verified head-to-head benchmark suite and audit report in [`benchmarks/BENCHMARK_REPORT.md`](benchmarks/BENCHMARK_REPORT.md) and [`benchmarks/V1_BUGS_AND_FINDINGS.md`](benchmarks/V1_BUGS_AND_FINDINGS.md).

### Changed
- **Lean Reports (`RW-07`)**: Added automatic JPEG compression (`quality=72`, `max_width=960`, graceful PNG fallback without Pillow) and raw-screenshot deduplication directly in `html_report.py`, `sections.py`, and `summary.py`, plus `--reinwright-screenshots=all|on-failure|none|external|off` — cutting unified 8-test `report.html` size by **91.8%** (`28.98 MiB -> 2.38 MiB`) and `evidence.json` by **89.7%** (`21.16 MiB -> 2.18 MiB`).
- **Grounding & Evaluator Polish (`RW-06`, `RW-08`, `RW-10`, `RW-11`)**: Improved product card context extraction with title + price while skipping `.pricebar` wrappers enclosing CTA buttons (`RW-11`), broadened `ignore_aborted_requests` to cover Chromium `net::ERR_ABORTED`, Firefox `NS_BINDING_ABORTED`, and WebKit `cancelled`, and removed artificial keystroke delay (`delay=0`) in `PlaywrightDriver` `FILL`/`TYPE`.

## [1.0.1] - 2026-12-15

### Fixed
- **Anthropic Structured Outputs & JSON Parsing (`RW-01`)**: Switched `AnthropicProvider` to native `tools`/`tool_choice` (`reinwright_action`, `reinwright_actions`, `reinwright_extract` with non-object schema wrapping and flattened `AgentAction`), added unanchored fenced-block + balanced JSON extraction (`retryable=True`), cleared stale usage on failed HTTP calls, emitted token usage in `finally`, and added `max_parse_retries=1` in `AIDriver.achieve()`/`read()`.
- **Playwright Navigation Stability (`RW-02`)**: Changed `PlaywrightDriver.goto()` default `wait_until` to `"load"` with an explicit `wait_until` parameter and optional `wait_until=None` passthrough in `AIDriver.goto()` while maintaining 1-arg `BrowserDriver` compatibility.
- **Zero-LLM `ai.read()` Replay Cache (`RW-03`)**: Added `CacheMode.RECORD`/`REPLAY`/`HEAL` support to `AIDriver.read()` via live-DOM `ExtractionRecipe` entries under `"extractions"` in `ReplayCacheStore` — `replay` mode now reads and validates live DOM content with 0 LLM calls (`$0.00000`), backed by thread-safe canonical locking (`RLock` + `PermissionError` retry) and stricter `bool`/`int` parsing boundaries.
- **Pytest `SKIPPED` Reporting (`RW-04`)**: Added `TestStatus.SKIPPED = "skipped"` across `types.py`, `plugin.py`, `cli.py`, `junit.py` (`<skipped/>`), `summary.py` (`[SKIP]`), and the HTML5 Evidence Report (`data-filter="skipped"`).
- **Claude 4.5 / 4.x Cost Telemetry (`RW-05`)**: Added Claude 4.5 / 4.x model pricing entries (`claude-haiku-4-5`, `claude-sonnet-4-5`, `claude-opus-4-5`, etc.) to `MODEL_PRICING_PER_1M`, provider prefix stripping, deduplicated unknown-model warnings, and custom `ProviderConfig.pricing_per_1m` overrides.
- **`<select>` Grounding & Action Loop Prevention (`RW-06`)**: Extracted `<option>` items into `ElementMark.options`, instructed the action prompt not to click `<select>` elements directly, and added `LOOP WARNING` detection in `AIDriver.achieve()`.
- **HTML & Evidence Size Optimization (`RW-07`)**: Enabled JPEG screenshot compression (`quality=72`, `max_width=960`), deduplicated raw step PNG payloads (`store_raw_step_screenshot=False`), added dynamic PNG/JPEG/WebP MIME & dimension detection, aligned SVG `viewBox` to viewport metadata, and added `--reinwright-screenshots={all,on-failure,external,off}` (~85-89% smaller reports).
- **Grounding Context, Prompt Clarity & Fail-Fast URL Assertions (`RW-08`)**: Added card/container context (`ElementMark.context`) and `[LINK]`/`[CTA]` distinctions, clarified action schema descriptions and history, added opt-in multi-action batching (`enable_batching=False`, `decide_actions`), and added `expect_url(..., fail_fast=False)` + `require_url(...)`.
- **Configurable Replay Cache Directory (`RW-09`)**: Added `--reinwright-cache-dir`, `REINWRIGHT_CACHE_DIR` env var, `reinwright_cache_dir` ini option, and `reinwright doctor` diagnostics support.
- **Transient Navigation Abort Noise (`RW-10`)**: Added `ignore_aborted_requests=True` and `ignore_failure_patterns` to `InvariantConfig`, `AssertionHarness.invariants()`, `ZeroTrustEvaluator` (ignoring browser `net::ERR_ABORTED` without masking mocked failures), and aligned failed-request counting in `reporter/sections.py`.

## [1.0.0] - 2026-12-14

### Added
- **Zero-Trust AI Testing Platform ("AI Drives & Probes, Human Judges")**:
  - Expanded from a UI-only prototype (`v0.1.0`) into a 6-pillar production testing platform while preserving strict Zero-Trust separation of powers, 100% backward compatibility with `v0.1.0` payloads/tests, and a 4-package core (`playwright`, `pydantic`, `httpx`, `pillow`).
- **UI Pro, Replay Cache, Visual Regression & Local Ollama (`reinwright.core`)**:
  - Open `shadowRoot` and child `<iframe>` traversal in `extract_page_snapshot`, plus DOM-only grounding (`include_screenshots=False` / `--reinwright-no-screenshots`).
  - 7 new `PlaywrightDriver` actions (`hover`, `double_click`, `right_click`, `drag_and_drop`, `upload_file`, `handle_dialog`, `switch_tab`), deterministic route mocking (`mock_route` / `clear_routes` / `harness.mock_network`), and WebSocket frame observation.
  - Deterministic file-backed `ReplayCacheStore` (`--reinwright-cache=off|record|replay|heal`): 0 LLM calls in `replay` mode and single-step recovery in `heal` mode.
  - Pillow pixel-level Visual Regression (`compare_screenshots` / `harness.expect_visual_match`) with `MaskRegion`, mismatch threshold, base64 diff output, and `--reinwright-update-baselines`.
  - Native `OllamaProvider` (`llama3.2-vision`, zero API key) plus `TokenUsage` & USD cost telemetry across all providers and `max_llm_cost_usd` / `max_llm_tokens` invariants.
- **Zero-Trust API & GraphQL Testing (`reinwright.api`)**:
  - Synchronous `ReinwrightAPIClient` (`httpx.Client`) with `bearer_auth`, `basic_auth`, `api_key_auth`, `graphql()`, and automatic `redact_headers` masking (`Authorization`, `X-API-Key`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`) before `NetworkRecord` creation.
  - Fluent `APIResponse` deterministic assertions (`expect_status`, `expect_schema`, `expect_json_path`, `expect_header`, `expect_latency_under`, `expect_no_graphql_errors`) and `no_graphql_errors` invariant.
  - Bounded `AIAPIExplorer` (`ai_api` fixture) proposing probes strictly inside deterministic `allowed_methods`, `allowed_paths`, host isolation, and `max_requests` guardrails.
- **Contract Testing (`reinwright.contracts`)**:
  - Dependency-free `OpenAPIValidator` supporting OpenAPI 3.0 & 3.1 (`$ref`, path templates, `allOf`/`oneOf`/`anyOf`, nullable types; optional YAML support via `reinwright[contracts]`).
  - Schema Drift & Breaking-Change detector (`infer_json_schema`, `snapshot_traffic_schemas`, `detect_schema_drift`).
  - Consumer-Driven Contracts (`anonymize_value`, `ContractRecorder`, deterministic `ContractVerifier` with 0 LLM calls, `harness.record_contract`).
  - WebSocket / SSE contract matcher (`RealtimeContractRule`, `RealtimeContractMatcher`, `harness.expect_ws_message`).
- **Performance & SLA Testing (`reinwright.perf`)**:
  - Core Web Vitals collector (`collect_web_vitals` for LCP, CLS, INP, FCP, TTFB, DOM nodes, JS heap, transfer KB) and invariants (`max_lcp_ms`, `max_cls`, `max_ttfb_ms`, `max_transfer_kb`, per-endpoint `max_duration_ms`).
  - Concurrent `LoadRunner` (`constant_vus`, `ramp_up`, `spike`, `fixed_iterations`, `p50/p90/p95/p99`, RPS, error rate), `SLAGate` (`SLABudgetError`), baseline regression diff (`compare_perf_baselines`), and AI-to-Load Journey Bridge (`records_to_load_targets`).
- **Accessibility & Security Guardrails (`reinwright.audits`)**:
  - Deterministic WCAG 2.1 Level A/AA JS auditor (`img-alt`, `form-label`, `button-name`, `link-name`, `html-has-lang`, `duplicate-id`, `heading-order`, `color-contrast`), `harness.audit_a11y()`, `no_a11y_violations`, and `AccessibilityViolationError`.
  - Security hygiene auditor (`audit_security_headers`, `audit_cookies`, `audit_mixed_content`, `scan_secrets` for AWS/OpenAI/Anthropic/GitHub keys, PEM private keys, hardcoded passwords, and stack traces) with mandatory `mask_secret_match` redaction in `redacted_evidence` and `SecurityViolationError`.
- **Reporting v2, Pytest-xdist & CLI v2 (`reinwright.reporter`, `reinwright.harness`)**:
  - Modular HTML5 v2 Evidence Report (`styles.py`, `scripts.py`, `sections.py`, `svg_charts.py`, `html_report.py`) with 7 dynamic tabs, inline SVG Network Waterfall & Latency Percentile charts, Replay Cache badges, zero external CDNs, and strict XSS escaping.
  - `JUnitXMLSink`, `SARIFSink` (SARIF 2.1.0), and `save_worker_evidence` / `merge_evidences` for `pytest-xdist`.
  - Decoupled `harness` & `api` fixtures (Playwright never starts for browserless API tests), xdist controller/worker lifecycle, and CLI v2 (`init --template ui|api|full`, `report --junit --sarif`, `verify-contract`, `perf-compare`, `doctor`).
- **Release Readiness, Guardrails, Examples & CI/CD**:
  - AST Architecture Guard (`tests/test_architecture_imports.py`) enforcing foundation isolation, acyclic pillar boundaries, Zero-Trust absence of oracle methods in `core/`/`api/`, and 4-package core Zero-Bloat packaging.
  - Full offline cross-pillar E2E integration test (`tests/test_e2e_integration.py`).
  - New examples (`examples/test_api_and_contracts.py`, `examples/test_hybrid_ui_api_perf.py`) and updated `examples/README.md`.
  - GitHub Actions CI matrix across Python 3.11 / 3.12 / 3.13 (`ci.yml`) and PyPI Trusted Publishing workflow (`release.yml`).

### Changed
- Updated repository URLs across `pyproject.toml`, `README.md`, and `CONTRIBUTING.md` to `https://github.com/barurb1996/reinwright`.
- Promoted package classifier in `pyproject.toml` from `3 - Alpha` to `5 - Production/Stable`.

## [0.1.0] - 2026-12-14

### Added
- **Zero-Trust Architecture ("AI Drives, Human Judges")**:
  - Strict separation between untrusted AI browser actuation (`AIDriver`) and deterministic human verification (`AssertionHarness` + `ZeroTrustEvaluator`), deliberately omitting LLM-as-a-judge assertion APIs.
  - Shared Pydantic v2 contract models (`types.py`), structural Protocols (`protocols.py`), and typed exception hierarchy (`exceptions.py`).
- **Core AI Actuator, Grounding & Native Providers (`reinwright.core`)**:
  - Synchronous `PlaywrightDriver` with real-time network, console error, and uncaught page error observation.
  - Set-of-Mark DOM + Accessibility element grounding and Pillow screenshot annotation (`draw_action_marker`).
  - Bounded `AIDriver.achieve()` driving loop with `max_steps` and wall-clock timeout enforcement.
  - Typed `AIDriver.read(prompt, schema)` sensor powered by Pydantic v2 `TypeAdapter` supporting both `BaseModel` subclasses and Python primitives/generics.
  - Zero-bloat native `httpx` LLM provider adapters for OpenAI, Anthropic Claude, and Google Gemini, plus deterministic `MockProvider` for offline testing.
- **Human Assertion Harness, Pytest Plugin & CLI (`reinwright.harness`)**:
  - `AssertionHarness` with runtime invariants (`no_console_errors`, `no_page_errors`, `no_5xx`, `no_4xx`, `max_failed_requests`, `allowed_domains`, `forbidden_url_patterns`, `max_step_duration_ms`).
  - Declarative `expect_network()` contracts with Pydantic v2 `request_schema` / `response_schema` validation and custom validators.
  - Deterministic browser state assertions (`expect_url`, `expect_title`, `expect_cookie`, `expect_local_storage`, `expect_text`, `record_assertion`).
  - Native `pytest11` plugin (`ai` and `harness` fixtures, lazy browser startup, CLI options, automatic teardown Zero-Trust verification, session report export).
  - `reinwright init` and `reinwright report` CLI commands built on Python stdlib `argparse`.
- **Standalone HTML5 Evidence Report & Summary (`reinwright.reporter`)**:
  - Single-file self-contained HTML5 Evidence Report (inline CSS + minimal vanilla JS, light/dark toggle, test filtering, click-to-zoom screenshot modal, pixel-accurate SVG action overlays, sensitive input masking, network payload inspection, Zero-Trust oracle table, full XSS escaping).
  - JSON evidence persistence (`save_evidence`, `load_evidence`) and plain-text terminal summary (`format_terminal_summary`).
- **Testing, Examples & CI**:
  - 100% offline unit & integration test suite and ready-to-run live E2E examples (`saucedemo`, `the-internet`, `todomvc`).
  - GitHub Actions CI workflow covering Python 3.11 and 3.12 (`ruff check`, offline `pytest`, and HTML report verification).
