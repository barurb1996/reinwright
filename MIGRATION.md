# Migrating to Reinwright v4.0.0 (and Historical v3.x / v2.x Migrations)

---

## Migrating from v3.x to v4.0.0

Reinwright **`v4.0.0`** is a focused major release that trims non-core scope down to **4 acyclic pillars** (`core/`, `api/`, `audits/`, `reporter/`), removes legacy shims, unifies Sync ↔ Async harness semantics, and wires drop-in tracing for unmodified sync & async `page` fixtures.

### Breaking Changes

1. **Native mobile removed (Playwright Mobile Web kept):**
   - Removed `packages/reinwright-mobile/`, `src/reinwright/plugins.py`, mobile `ActionType`s (`tap`, `long_press`, `swipe`, `pinch`, `press_back`, `hide_keyboard`, `deep_link`, `background_app`), Appium `ElementMark` fields, `TestEvidence.extensions`, `InvariantConfig.plugin_options`, and `--reinwright-platform`.
   - **Kept:** Playwright Mobile Web emulation (`DEVICE_PROFILES`, `--reinwright-device="iPhone 15"`).
2. **`contracts/` pillar removed (Pydantic v2 validation kept):**
   - Removed `src/reinwright/contracts/`, `[openapi]` / `[contracts]` extras, `diff_api_contract` MCP tool (`reinwright mcp` now exposes **3 tools**: `verify_url`, `verify_flow`, `inspect_failure`), and CLI `verify-contract` / `api-diff`.
   - **Kept:** Strict Pydantic v2 schema validation (`expect_network`, `expect_api`, `expect_webhook`, `ai.read`).
3. **`perf/` load runner removed (`web_vitals` relocated):**
   - Removed `src/reinwright/perf/` (load/k6/Locust tooling) and CLI `perf-compare`.
   - **Relocated:** `web_vitals` (`evaluate_web_vitals`, `WebVitalsSLAResult`) moved to **`reinwright.audits`** (`reinwright.audits.web_vitals`). Use dedicated tools like k6 or Locust for sustained load testing.
4. **Slim `__all__` and removed shims:**
   - Removed 150 `_COMPAT_LAZY_EXPORTS` from `reinwright.__init__` (`__all__` has **27** curated symbols). Import specialized types/helpers from their canonical submodules (e.g. `from reinwright.types import AuthMatrixCase`, `from reinwright.core.providers.ollama import OllamaProvider`).
   - Removed the 12 deprecated `assert_*` aliases on `AsyncAssertionHarness` (`expect_*` is canonical), the `reinwright.harness.mcp_server` compatibility shim (use `reinwright.harness.mcp` / `python -m reinwright.harness.mcp`), `AgentConfig.enable_batching`, and `TestEvidence._drop_legacy_fields`.
5. **Unified Sync ↔ Async Harness & Security Audit Defaults:**
   - All shared `expect_*` methods on both `AssertionHarness` and `AsyncAssertionHarness` default to **`fail_fast=False`** (deferred to `verify()` / `averify()`; `afinalize()` is a thin alias).
   - `audit_security(...)` defaults to `check_storage=True` (consistent with `invariants(no_secret_leaks=True)`), `min_severity=SecuritySeverity.MEDIUM`, `require_httponly_all=False`.
   - `reinwright eject --async` now uses Reinwright's built-in `async_driver` fixture (`await async_driver.start(); page = async_driver.page`) with `await async_harness.averify()` inside `async with`.
   - `reinwright report --no-fail` exits `0` while still writing HTML5/SARIF/JUnit artifacts when tests fail (used by `action/action.yml` so `fail-on-error: "false"` works cleanly).
   - `expect_auth_matrix(client, cases=None, *, roles, body_predicate=None, name=None, fail_fast=False)` accepts `cases` positionally or by keyword and requires `roles=...`.
   - `require_security_headers=True` now fails closed when no HTTP responses were received.
6. **Native `pytest-asyncio` required for async fixtures:**
   - `async_driver`, `async_ai`, `async_api_client`, and `async_harness` require `pytest-asyncio` and an `async def test_*` function (providing call-phase Zero-Trust verification and zero leaked Chromium processes).
7. **GitHub Action `@v4`:**
   - Pin reusable action workflows to `uses: barurb1996/reinwright/action@v4` (floating major tag updated on stable `v4.*` releases only; never pre-releases).

---

## Migrating from v3.0.x to v3.1.0

Reinwright `v3.1.0` is a drop-in stabilization release with **zero removed public APIs** and **three targeted behavioral alignments** that close sync/async drift and fail-closed safety bugs:

1. **`AsyncAssertionHarness.expect_url()` and `expect_title()` default to substring match (matching `AssertionHarness`):**
   - In `v3.0.0`, `AssertionHarness.expect_url("/dashboard")` matched by substring while `AsyncAssertionHarness.expect_url("/dashboard")` defaulted to exact equality.
   - In `v3.1.0`, `await async_harness.expect_url("/dashboard")` and `await async_harness.expect_title("Checkout")` default to substring match (`exact=False`) just like sync `AssertionHarness`. Pass `exact=True` when you want exact full-string matching.
   - Deprecated aliases `await async_harness.assert_url(...)` and `await async_harness.assert_title(...)` retain their legacy exact-match default (`contains=False`) for backward compatibility until `v4.0.0`.
2. **`SQLOracle.expect_row()` / `aexpect_row()` opt-in rollback on retry (`rollback_on_retry=False` default):**
   - Polling retries no longer call `conn.rollback()` automatically by default (preventing silent rollback of uncommitted test transactions). Pass `rollback_on_retry=True` explicitly if your DB driver requires an explicit rollback between polling attempts (e.g. PostgreSQL after a transient query error).
3. **k6 / Locust exports replace literal `"[REDACTED]"` with env-var placeholders (`records_to_k6_script` / `records_to_locust_file`):**
   - Sensitive URL parameters and JSON/form/raw body values are now emitted as `__ENV.API_TOKEN` (k6) or `os.environ.get("LOCUST_AUTH_TOKEN", "")` (Locust) — or `""` when `auth_env_var=None` — instead of broken literal `"[REDACTED]"` strings.

---

## Migrating from v2.x to v3.0.0

Reinwright `v3.0.0` ("True Async Parity, Focused Core & Open-Source Ecosystem") delivers full native async parity across browser drivers, LLM providers, AI actuation, harnesses, API probes, and modern SQL state oracles while focusing MCP on the official `mcp` SDK and scoping `LoadRunner` as a lightweight in-pytest smoke-SLA gate.

### 1. MCP Server: Official `mcp` SDK Exclusively & Legacy v1 Tools Removed

#### Breaking Change A: Install `reinwright[mcp]` for `reinwright mcp`

The hand-rolled stdlib JSON-RPC 2.0 framing transport (`--transport stdlib`) has been removed. `reinwright mcp` now relies exclusively on the official Python `mcp` SDK:

```bash
# Before (v2.x — stdlib fallback without optional extra)
pip install reinwright
reinwright mcp --transport stdlib

# After (v3.0.0 — official mcp SDK)
pip install "reinwright[mcp]"
reinwright mcp
```

- **Removed built-in `stdlib` transport & `--transport auto`**: Removed `--transport stdlib` and `--transport auto` (only `--transport sdk`, the default, is accepted), plus `ReinwrightMCPServer.handle_message()`, `negotiate_protocol_version()`, `MCP_PROTOCOL_VERSION`, `SUPPORTED_MCP_PROTOCOL_VERSIONS`, `JSONRPC_*` constants, `MAX_CONTENT_LENGTH_BYTES`, and `MAX_HEADER_LINES`.
- Core `reinwright` still imports cleanly without `mcp` installed (`core-only-install` safe), and in-process `ReinwrightMCPServer().list_tools()` / `call_tool(...)` continue to work offline without the SDK.
- Invoking `reinwright mcp` or `run_stdio_server()` / `serve_stdio()` without `mcp` installed raises a clear `ImportError`: `Official MCP SDK is required for 'reinwright mcp'. Install it with: pip install "reinwright[mcp]"`.

#### Breaking Change B: Removed 4 Deprecated v1 Legacy MCP Tools & `--legacy-tools`

The 4 deprecated v1 MCP tools and `--legacy-tools` / `include_legacy_tools` have been permanently removed. Only the 4 Verification Gate tools remain:

| Removed v1 Tool (`v2.x`) | Replacement (`v3.0.0`) |
| :--- | :--- |
| `probe_url_zero_trust` | `verify_url` |
| `run_zero_trust_tests` | `verify_flow` |
| `inspect_evidence` | `inspect_failure` |
| `summarize_evidence` | `inspect_failure` |

Update any `.mcp.json`, `.cursor/mcp.json`, or automation scripts to remove `--legacy-tools` and `--transport stdlib`.

---

### 2. `AsyncAssertionHarness`: Standardized `expect_*` Methods (`DeprecationWarning` Aliases)

`AsyncAssertionHarness` now matches `AssertionHarness` with standardized `expect_*` method names and full capability parity (`audit_security`, `collect_web_vitals`, `expect_auth_matrix`, `expect_idempotent`, `fuzz_openapi`, `expect_openapi_conformance`, `expect_schema_snapshot`, `expect_sql_row`, `capture_webhooks`, `mock_upstream`, `simulate_network`, and `HarnessHook`).

All legacy `assert_*` methods on `AsyncAssertionHarness` remain available in `v3.0.0` as thin wrappers emitting `DeprecationWarning` (except `assert_that(...)`, which remains non-deprecated on both harnesses):

| Deprecated (`v2.x`) | Recommended (`v3.0.0`) |
| :--- | :--- |
| `await async_harness.assert_url(...)` | `await async_harness.expect_url(...)` |
| `await async_harness.assert_title(...)` | `await async_harness.expect_title(...)` |
| `await async_harness.assert_text_visible(...)` | `await async_harness.expect_text(...)` |
| `await async_harness.assert_selector_visible(...)` | `await async_harness.expect_selector_visible(...)` |
| `await async_harness.assert_cookie(...)` | `await async_harness.expect_cookie(...)` |
| `await async_harness.assert_local_storage(...)` | `await async_harness.expect_local_storage(...)` |
| `await async_harness.assert_session_storage(...)` | `await async_harness.expect_session_storage(...)` |
| `async_harness.assert_no_5xx()` | `async_harness.expect_no_5xx()` |
| `async_harness.assert_no_console_errors()` | `async_harness.expect_no_console_errors()` |
| `async_harness.assert_no_page_errors()` | `async_harness.expect_no_page_errors()` |
| `async_harness.assert_network_called(...)` | `async_harness.expect_network_called(...)` |
| `async_harness.assert_api(...)` | `async_harness.expect_api(...)` |

```python
# Before (v2.x)
await async_harness.assert_url("/dashboard", contains=True, timeout_s=5.0)
await async_harness.assert_text_visible("Welcome back")
async_harness.assert_no_5xx()

# After (v3.0.0)
await async_harness.expect_url("/dashboard", contains=True, timeout_s=5.0)
await async_harness.expect_text("Welcome back")
async_harness.expect_no_5xx()
```

---

### 3. Performance: Smoke-SLA Scope & Locust Delegation

- `LoadRunner` is explicitly scoped as a **lightweight in-pytest smoke-SLA gate** and emits a `UserWarning` when configured above recommended smoke thresholds (`vus > 50` via `SMOKE_SLA_MAX_RECOMMENDED_VUS` or `duration_s > 60.0` via `SMOKE_SLA_MAX_RECOMMENDED_DURATION_S`), pointing to k6/Locust delegation while continuing to run deterministically.
- Export captured journeys to **Grafana k6** (`records_to_k6_script(..., output_path=...)`) or **Locust** (`records_to_locust_file(..., output_path=...)`, new in `v3.0.0`) for sustained or distributed load testing:

```python
from reinwright.perf.journey_bridge import records_to_k6_script, records_to_locust_file

k6_script = records_to_k6_script(harness.network_records, vus=50, duration="2m")
locust_py = records_to_locust_file(harness.network_records)
```

---

### 4. Behavioral Hardening (API Redactor & Async SQL Handles)

- **Post-Core `redactor` Hook Ordering (`ReinwrightAPIClient` & `AsyncReinwrightAPIClient`)**: Passing a custom `redactor` callable/object now executes strictly *after* Reinwright's built-in `reinwright.redaction` pipeline rather than replacing it, ensuring built-in secret masking can never be bypassed.
- **Sync `SQLOracle.query_rows` Rejects Async DB Handles**: Passing an async handle (`AsyncEngine`, `AsyncConnection`, `AsyncSession`, `asyncpg`, `psycopg.AsyncConnection`) to synchronous `SQLOracle.query_rows()` now fails closed with `TypeError` guiding callers to `await SQLOracle.aquery_rows(...)` or `await aexpect_sql_row(...)`.

---

### 5. New v3.0.0 Capabilities (Non-Breaking Upgrades)

- **Native Async Core:** Use `AsyncPlaywrightDriver`, `AsyncAIDriver`, `AsyncBaseHTTPProvider`, async provider methods (`adecide_action`, `aextract`, `aclose`), and pytest fixtures `async_driver` & `async_ai`.
- **Native Async API Probes & Explorer:** Use `arun_auth_matrix`, `arun_idempotency_probe` (`asyncio.gather` + `asyncio.Barrier`), `arun_openapi_fuzz`, and `AsyncAIAPIExplorer`, plus unified client options (`follow_redirects`, `openapi_validator`, `attach_observer`, `redactor`) across `ReinwrightAPIClient` and `AsyncReinwrightAPIClient`.
- **Modern Duck-Typed `SQLOracle`:** Pass SQLAlchemy (`Engine`/`Connection`/`Session` + `AsyncEngine`/`AsyncSession`), `asyncpg` connections/pools, or `psycopg` sync/async connections directly to `expect_sql_row` / `await async_harness.expect_sql_row` with zero extra core dependencies.
- **Reusable Composite GitHub Action:** Adopt `barurb1996/reinwright/action@v3` (`action/action.yml`) for turnkey CI verification, PR summary comments, and SARIF 2.1.0 uploads.

---

## Migrating from v2.2.x to v2.3.0

### 1. Native Mobile Extracted to `reinwright-mobile`

Native Android/iOS (Appium) support moved into the standalone package `packages/reinwright-mobile`, connected to core exclusively via the public `reinwright.plugins` entry-point API:

```bash
pip install "reinwright-mobile>=2.3.0"
```

- Mobile types & drivers live in `reinwright_mobile` (`MobileDriver`, `MobilePlatform`, `MobileDeviceConfig`, `AppLogRecord`, `MobileA11yReport`, `AppiumW3CDriver`, `FakeMobileDriver`, `safe_parse_xml`, `audit_mobile_a11y`).
- Playwright Mobile Web emulation (`DEVICE_PROFILES`, `DeviceProfile`, `--reinwright-device`) stays in core `reinwright`.
- Legacy `evidence.json` files containing `app_logs`, `mobile_a11y_reports`, or `cdc_contracts` continue to load cleanly in `TestEvidence`.

### 2. MCP v2 Default Tools (`--legacy-tools` in v2.3.0; Removed in v3.0.0)

- In v2.3.0, default `reinwright mcp` exposed the 4 Verification Gate tools (`verify_url`, `verify_flow`, `diff_api_contract`, `inspect_failure`) and gated legacy v1 tools behind `--legacy-tools`. In **v3.0.0**, those legacy tools and `--legacy-tools` were permanently removed (see above).

### 3. Plugin API & Summary Helper Location

- Summary helpers (`build_summary_payload`, `format_markdown_summary`, `load_summary_evidences`) live in `reinwright.reporter.summary` (re-exported from `reinwright.harness.cli` for compatibility).
- External extensions implement `ReinwrightPlugin` (`reinwright.plugins` entry-point group) and store structured payloads in `TestEvidence.extensions`.

---

## Migrating from v1.x to v2.0.0

Reinwright `v2.0.0` moved from a monolithic package to a **lightweight 2-dependency core (`pydantic`, `httpx`) + modular optional extras** while adding native async support, Eject-to-Playwright compilation, `axe-core` WCAG auditing, Draft 2020-12 `jsonschema` OpenAPI validation, and official `mcp` SDK Verification Gate tools.

### 1. Installation & Optional Extras

In `v1.x`, `pip install reinwright` unconditionally installed `playwright` and `pillow`.
Since `v2.0.0`, core `reinwright` installs **only `pydantic` and `httpx`** (ideal for zero-browser API/ASGI/WSGI testing). Opt into additional capabilities via extras:

| Use Case | v1.x Command | v2.0.0+ Command |
| :--- | :--- | :--- |
| Browserless API / ASGI / WSGI | `uv add --dev reinwright` | `uv add --dev reinwright` *(2 direct deps, 0 browser binaries)* |
| Web E2E / Playwright / Visual Diff / A11y | `uv add --dev reinwright` | `uv add --dev "reinwright[web]"` *(includes `playwright`, `pillow`, `axe-playwright-python`)* |
| Accessibility Only (`axe-core`, 90+ WCAG rules) | Built-in 13-rule JS | `uv add --dev "reinwright[a11y]"` *(also included in `[web]`)* |
| OpenAPI 3.0/3.1 Validation & Fuzzing | `uv add --dev "reinwright[contracts]"` | `uv add --dev "reinwright[openapi]"` *(alias: `[contracts]`)* |
| Official MCP SDK Server | Stdlib JSON-RPC only | `uv add --dev "reinwright[mcp]"` |
| Full Platform (everything) | `uv add --dev "reinwright[contracts]"` | `uv add --dev "reinwright[all]"` |

If your CI workflow previously ran `pip install -e ".[dev,contracts]"` followed by `playwright install chromium`, update it to:

```bash
pip install -e ".[dev,all]"
playwright install --with-deps chromium
```

### 2. Accessibility Auditing (`axe-core` Only)

- `harness.audit_a11y()` and `run_a11y_audit()` execute real `axe-core` via `axe-playwright-python` (included in both `reinwright[a11y]` and `reinwright[web]`).
- The legacy bundled `a11y_audit.js` (`engine="minimal"`) subset was removed; install `reinwright[a11y]` (or `reinwright[web]`) for full 90+ rule WCAG 2.0/2.1/2.2 coverage.
- Calling `run_a11y_audit()` on a mock/driver without a live `page.evaluate` **fails closed** (raises `ReinwrightError` instead of silently returning `passed=True`).

### 3. Contract Testing (OpenAPI 3.0/3.1 & Schema Snapshots)

- Legacy Consumer-Driven Contracts (`reinwright.contracts.cdc`, `ContractRecorder`, `ContractVerifier`, `harness.record_contract`, `CDCContract`, `CDCInteraction`) were removed in favor of OpenAPI 3.0/3.1 conformance (`OpenAPIValidator`, `reinwright verify-contract`), deterministic OpenAPI fuzzing (`harness.fuzz_openapi`), and traffic schema snapshots (`harness.expect_schema_snapshot`, `reinwright api-diff`).
- Existing `evidence.json` files produced by earlier versions that contain a `"cdc_contracts"` key continue to load cleanly so `reinwright trends --history` stays backwards compatible.

### 4. Public Imports (`reinwright.__all__`)

Top-level `reinwright.__all__` was slimmed from 154 symbols to primary entrypoints while keeping lazy `__getattr__` backward compatibility. Submodule imports (e.g. `from reinwright.api import bearer_auth`, `from reinwright.harness.mcp import verify_url`) are recommended for advanced symbols.
