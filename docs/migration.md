# Migration Guide (`v2.x -> v3.0.0 -> v3.1.0`)

## Upgrading from `v3.0.x` to `v3.1.0`

Reinwright `v3.1.0` is a drop-in stabilization release with **zero removed public APIs** and three targeted safety/parity alignments:

1. **`AsyncAssertionHarness.expect_url()` / `expect_title()` default to substring match (`exact=False`):** matches synchronous `AssertionHarness`. Pass `exact=True` for full-string equality. Deprecated `assert_url()` / `assert_title()` retain legacy `contains=False` behavior until `v4.0.0`.
2. **`SQLOracle.expect_row()` / `aexpect_row()` default `rollback_on_retry=False`:** polling retries no longer roll back a caller's uncommitted transaction unless `rollback_on_retry=True` is passed explicitly.
3. **k6 / Locust journey exports (`records_to_k6_script`, `records_to_locust_file`):** redacted secrets in URLs and request bodies now emit environment variable placeholders (`__ENV.API_TOKEN` / `os.environ.get("LOCUST_AUTH_TOKEN", "")`, or `""` when `auth_env_var=None`) instead of literal `"[REDACTED]"` strings, and mutating requests include dynamic-correlation `TODO` comments.

---

## Upgrading from `v2.x` to `v3.0.0`

Reinwright `v3.0.0` ("True Async Parity, Focused Core & Open-Source Ecosystem") delivers full native async parity across drivers, providers, AI actuation, harnesses, API probes, and modern SQL oracles while focusing MCP on the official `mcp` SDK and scoping `LoadRunner` as a lightweight smoke-SLA gate.

---

## 1. MCP Server: Official `mcp` SDK Required & Legacy v1 Tools Removed

### Breaking Change A: Install `reinwright[mcp]` for `reinwright mcp`

In `v2.x`, `reinwright mcp` included a hand-rolled stdlib JSON-RPC 2.0 fallback (`--transport stdlib`). In **`v3.0.0`**, that hand-rolled framing loop has been removed and `reinwright mcp` relies exclusively on the official Python `mcp` SDK:

```bash
# Before (v2.x — stdlib fallback without installing extra)
pip install reinwright
reinwright mcp --transport stdlib

# After (v3.0.0 — official mcp SDK)
pip install "reinwright[mcp]"
reinwright mcp
```

- **Removed built-in `stdlib` transport & `--transport auto`**: Only `--transport sdk` (the default) is accepted; removed `ReinwrightMCPServer.handle_message()`, `negotiate_protocol_version()`, `MCP_PROTOCOL_VERSION`, `SUPPORTED_MCP_PROTOCOL_VERSIONS`, `JSONRPC_*` constants, `MAX_CONTENT_LENGTH_BYTES`, and `MAX_HEADER_LINES`.
- Importing `reinwright` and `reinwright.harness.mcp` (including programmatic `ReinwrightMCPServer().list_tools()` / `call_tool(...)` unit tests) still works with zero `mcp` package installed (`core-only-install` safe).
- Invoking `reinwright mcp` or `run_stdio_server()` / `serve_stdio()` without `mcp` installed now raises a clear `ImportError` instructing you to run `pip install "reinwright[mcp]"`.

### Breaking Change B: Removed 4 Deprecated v1 Legacy MCP Tools & `--legacy-tools`

The 4 legacy v1 tools and `--legacy-tools` flag have been permanently removed. Only the 4 Verification Gate tools remain:

| Removed v1 Tool (`v2.x`) | Replacement (`v3.0.0`) |
| :--- | :--- |
| `probe_url_zero_trust` | `verify_url` |
| `run_zero_trust_tests` | `verify_flow` |
| `inspect_evidence` | `inspect_failure` |
| `summarize_evidence` | `inspect_failure` |

Remove `--legacy-tools` and `--transport stdlib` from any `.mcp.json`, `.cursor/mcp.json`, or CI scripts.

---

## 2. `AsyncAssertionHarness`: Standardized `expect_*` Methods (`DeprecationWarning` Aliases)

In `v3.0.0`, `AsyncAssertionHarness` aligns its assertion method names with `AssertionHarness` (`expect_*`) and adds full parity (`audit_security`, `collect_web_vitals`, `expect_auth_matrix`, `expect_idempotent`, `fuzz_openapi`, `expect_openapi_conformance`, `expect_schema_snapshot`, `expect_sql_row`, `capture_webhooks`, `mock_upstream`, `simulate_network`, and `HarnessHook`).

The legacy `assert_*` methods on `AsyncAssertionHarness` continue to work in `v3.0.0` as thin wrappers emitting `DeprecationWarning` (scheduled for removal in `v4.0.0`). `assert_that(...)` remains **non-deprecated** on both harnesses.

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

## 3. Performance: `LoadRunner` Smoke-SLA Scope & Locust Export

- `LoadRunner` is now explicitly scoped as a **lightweight in-pytest smoke-SLA gate** and emits a `UserWarning` when configured above recommended smoke thresholds (`vus > 50` via `SMOKE_SLA_MAX_RECOMMENDED_VUS` or `duration_s > 60.0` via `SMOKE_SLA_MAX_RECOMMENDED_DURATION_S`), while still executing deterministically.
- For sustained or high-concurrency load tests, export captured traffic to **Grafana k6** (`output_path` supported) or **Locust** (`output_path` supported):

```python
from reinwright.perf.journey_bridge import records_to_k6_script, records_to_locust_file

k6_script = records_to_k6_script(harness.network_records, vus=50, duration="2m")
locust_script = records_to_locust_file(harness.network_records)
```

---

## 4. Behavioral Hardening (API Redactor & Async SQL Handles)

- **Post-Core `redactor` Hook Ordering (`ReinwrightAPIClient` & `AsyncReinwrightAPIClient`)**: Custom `redactor` callables/objects run strictly *after* built-in `reinwright.redaction`, preventing accidental secret-masking bypasses.
- **Sync `SQLOracle.query_rows` Rejects Async DB Handles**: Passing an async handle (`AsyncEngine`, `AsyncConnection`, `AsyncSession`, `asyncpg`, `psycopg.AsyncConnection`) to synchronous `SQLOracle.query_rows()` fails closed with `TypeError` pointing to `await SQLOracle.aquery_rows(...)` / `await aexpect_sql_row(...)`.

---

## 5. Recommended New v3.0.0 Upgrades (Non-Breaking)

- **Native Async Browser & AI Driving:** Replace sync workarounds in async suites with `async_driver` (`AsyncPlaywrightDriver`), `async_ai` (`AsyncAIDriver`), and native async provider methods (`await provider.adecide_action(...)`, `await provider.aextract(...)`).
- **Native Async API Probes & Explorer:** Use `await async_harness.expect_auth_matrix(...)`, `await async_harness.expect_idempotent(...)`, `await async_harness.fuzz_openapi(...)`, `arun_auth_matrix`, `arun_idempotency_probe`, `arun_openapi_fuzz`, and `AsyncAIAPIExplorer`.
- **Modern `SQLOracle` Without Extra Core Deps:** Pass SQLAlchemy `Engine`/`Connection`/`Session`/`AsyncEngine`/`AsyncSession`, `asyncpg` connections/pools, or `psycopg` sync/async connections directly to `expect_sql_row` / `await async_harness.expect_sql_row`.
- **Reusable GitHub Action:** Replace custom CI boilerplate with [`barurb1996/reinwright/action@v3`](github-action.md).

---

## Historical Migrations (`v2.2 -> v2.3` & `v1.x -> v2.0`)

For earlier upgrade notes (including native mobile extraction to `reinwright-mobile`, the move to 2 core dependencies + optional extras, `axe-core`-only A11y auditing, and CDC removal), see the full root [`MIGRATION.md`](https://github.com/barurb1996/reinwright/blob/main/MIGRATION.md) in the repository.
