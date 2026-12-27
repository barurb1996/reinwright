# Reinwright v3.1.0

**Zero-Trust AI Testing Platform for Python — *"AI Drives & Probes, Human Judges."***

Reinwright separates **untrusted AI actuation** from **deterministic human verification**. AI drives browsers and proposes bounded API probes so you avoid brittle selectors and boilerplate; deterministic Python code, runtime invariants, contracts, SLAs, and security/accessibility gates render every **PASS / FAIL** verdict.

---

## Why Zero-Trust Separation of Powers?

| Problem in Traditional Suites | Problem in "AI-Everything" Tools | Reinwright v3.1.0 Solution |
| :--- | :--- | :--- |
| Brittle CSS/XPath selectors break whenever markup or class names shift. | LLM-as-a-judge (`aiAssert`, `aiVerify`) produces **silent false positives** when an HTTP `500`, uncaught `TypeError`, or schema break happens behind a clean UI. | **AI Actuators (`AIDriver` / `AsyncAIDriver`, `AIAPIExplorer` / `AsyncAIAPIExplorer`)** drive & probe inside hard bounds. **Human Oracles (`AssertionHarness` / `AsyncAssertionHarness`)** render every verdict deterministically. |
| Writing global telemetry, contract, BOLA, race-condition, and SARIF boilerplate takes hundreds of lines. | Unbounded LLM loops burn CI budget on every pull request and leak secrets into prompts or caches. | **Active AI Oracle Guard** blocks pass/fail LLM prompts at `$0.00` before any call. **Replay Cache** replays CI at `$0.00`, and **`reinwright eject`** compiles flows into standalone Playwright tests. |

---

## What's New in v3.1.0 & v3.0.0

- **`v3.1.0` Stabilization, Security Hardening & Zero-Bloat Ratchet:** Unified sync/async twins via Sans-I/O generators (`-11.8%` AST statements: `31,869 → 28,107`; `-9.3%` `ruff`-formatted LOC: `68,328 → 61,959`; `>1,000`-LOC monoliths `20 → 11`), closed binary/chunked secret-redaction and MCP SSRF redirect/peer-IP gaps, aligned `AsyncAssertionHarness.expect_url`/`expect_title` with sync, made `SQLOracle` `rollback_on_retry=False` opt-in, added real `pytest-asyncio` + headless Chromium async & `eject --async` E2E tests, and enforced an automated CI formatting/LOC/AST/parity/async-blocking ratchet.

1. **True Async Parity Across the Entire Stack:**
   - Native `AsyncPlaywrightDriver` (`playwright.async_api`), `AsyncBaseHTTPProvider` (`httpx.AsyncClient` with async equal-jitter retries), and `AsyncAIDriver` (`await ai.achieve(...)`, `await ai.read(...)`) plus `async_driver` and `async_ai` pytest fixtures.
   - Unified `AsyncAssertionHarness` with standardized `expect_*` methods (`expect_url`, `expect_title`, `expect_text`, `expect_selector_visible`, `expect_cookie`, `expect_local_storage`, `expect_session_storage`, `expect_no_5xx`, `expect_no_console_errors`, `expect_no_page_errors`, `expect_network_called`, `expect_api`) and full capability parity (`audit_security`, `collect_web_vitals`, `expect_auth_matrix`, `expect_idempotent`, `fuzz_openapi`, `expect_openapi_conformance`, `expect_schema_snapshot`, `expect_sql_row`, `capture_webhooks`, `mock_upstream`, `simulate_network`, and `HarnessHook`).
   - Full `ReinwrightAPIClient` / `AsyncReinwrightAPIClient` option parity plus native async `arun_auth_matrix`, `arun_idempotency_probe` (`asyncio.gather` + `asyncio.Barrier`), `arun_openapi_fuzz`, and `AsyncAIAPIExplorer`.
   - Modern duck-typed `SQLOracle` supporting SQLite, DB-API 2.0, SQLAlchemy (`Engine`/`Connection`/`Session` + `AsyncEngine`/`AsyncSession`), `asyncpg`, and `psycopg` with **zero new core dependencies**.
2. **Focused Core (2 Core Deps, Official MCP SDK, Perf Delegation):**
   - Strictly **2 core dependencies** (`pydantic`, `httpx`) with lazy optional extras (`[web]`, `[a11y]`, `[openapi]`, `[contracts]`, `[mcp]`, `[all]`).
   - `reinwright mcp` relies exclusively on the official `mcp` SDK (`pip install "reinwright[mcp]"`) and exposes only the **4 Verification Gate tools** (`verify_url`, `verify_flow`, `diff_api_contract`, `inspect_failure`).
   - Added `records_to_locust_file()` alongside `records_to_k6_script()` and explicitly scoped `LoadRunner` as a lightweight in-pytest smoke-SLA gate.
3. **Open-Source Ecosystem:**
   - MkDocs Material documentation + preserved interactive [Benchmark Dashboard](https://barurb1996.github.io/reinwright/benchmarks/).
   - Reusable composite [GitHub Action](github-action.md) (`action/action.yml`), 3 offline-verifiable production starters, and a deterministic `reinwright eject` quality benchmark.

---

## Architecture: 6 Independent Acyclic Pillars

```mermaid
flowchart TD
    F["Foundation Layer (stdlib + pydantic only): types · protocols · exceptions · oracle_guard · redaction · plugins"]
    F --> C["core/ (AIDriver, AsyncAIDriver, PlaywrightDriver, AsyncPlaywrightDriver, Eject, Chaos, ReplayCache, Providers)"]
    F --> A["api/ (ReinwrightAPIClient, AsyncReinwrightAPIClient, ASGI/WSGI, Auth Matrix, Idempotency, AIAPIExplorer, AsyncAIAPIExplorer)"]
    F --> K["contracts/ (OpenAPI 3.0/3.1 jsonschema, Sync & Async Fuzzer, Traffic Snapshots, WS/SSE)"]
    F --> P["perf/ (Core Web Vitals, Smoke-SLA LoadRunner, SLAGate, k6 & Locust Journey Export)"]
    F --> U["audits/ (axe-core WCAG 2.0/2.1/2.2, Security Headers, Cookies, Secret Scanner)"]
    F --> R["reporter/ (Streaming evidence.jsonl, HTML5 v2 + external assets/, JUnit XML, SARIF 2.1.0, Trends)"]
    C --> H["harness/ (AssertionHarness, AsyncAssertionHarness, SQLOracle, Webhooks, UpstreamMock, MCP SDK, Pytest Plugin, CLI)"]
    A --> H
    K --> H
    P --> H
    U --> H
    R --> H
```

None of the 6 pillars ever import each other or `harness/` (guarded by AST tests on every commit).

---

## Where to Start

- **New to Reinwright?** Follow the [30-Second Quickstart](quickstart.md).
- **Already using Playwright?** Enable Zero-Trust in 1 flag with [Drop-In Playwright](drop-in-playwright.md).
- **Testing FastAPI / ASGI / REST APIs?** Jump to [Zero-Trust API & Oracles](api-zero-trust.md) or [True Async Parity](async-parity.md).
- **Wiring Claude Code, Cursor, or Antigravity?** Set up the [MCP Verification Gate](mcp-verification-gate.md).
- **Upgrading from v2.x?** Read the [v2 to v3 Migration Guide](migration.md).
