# Reinwright v4.0.0

**Zero-Trust AI Testing Platform for Python — *"AI Drives & Probes, Human Judges."***

Reinwright separates **untrusted AI actuation** from **deterministic human verification**. AI drives browsers and proposes bounded API probes so you avoid brittle selectors and boilerplate; deterministic Python code, runtime invariants, Pydantic v2 schemas, and security/accessibility/Web Vitals gates render every **PASS / FAIL** verdict.

---

## What's New in v4.0.0

1. **Focused 4-Pillar Core (`core/`, `api/`, `audits/`, `reporter/`):**
   - Removed native mobile (`packages/reinwright-mobile/`, `plugins.py`), `contracts/` (`[openapi]`/`[contracts]`, `diff_api_contract`), and `perf/` load/k6/Locust tooling; relocated `web_vitals` into `reinwright.audits` and `_sans_io.py` into Foundation.
   - Strictly **2 core dependencies** (`pydantic`, `httpx`) with lazy optional extras (`[web]`, `[a11y]`, `[mcp]`, `[all]`).
   - `reinwright mcp` relies exclusively on the official `mcp` SDK (`pip install "reinwright[mcp]"`) and exposes **3 Verification Gate tools** (`verify_url`, `verify_flow`, `inspect_failure`).
2. **Drop-In Sync & Async Tracing + Core-Only `reinwright doctor`:**
   - `pytest --reinwright-zero-trust --reinwright-trace=on-failure|all` records `.zip` traces linked in `evidence.jsonl` and `report.html` for unmodified sync & async `page` fixtures.
   - `reinwright doctor` exits `0` on core-only installs (`pydantic` + `httpx` only), and CI runs the entire offline suite (`pytest -m "not browser"`) in `core-only-install`.
3. **Unified Sync ↔ Async Harness & Native `pytest-asyncio`:**
   - Shared `expect_*` methods default to `fail_fast=False` (deferred to `verify()` / `averify()`; `afinalize()` is a thin alias); removed 12 deprecated `assert_*` aliases and 150 `_COMPAT_LAZY_EXPORTS` shims (`__all__` = 27 curated symbols).

---

## Architecture: 4 Independent Acyclic Pillars

```mermaid
flowchart TD
    F["Foundation Layer (stdlib + pydantic only): types · protocols · exceptions · oracle_guard · redaction · _sans_io"]
    F --> C["core/ (AIDriver, AsyncAIDriver, PlaywrightDriver, AsyncPlaywrightDriver, Eject, Chaos, ReplayCache, Providers)"]
    F --> A["api/ (ReinwrightAPIClient, AsyncReinwrightAPIClient, ASGI/WSGI, Auth Matrix, Idempotency, AIAPIExplorer, AsyncAIAPIExplorer)"]
    F --> U["audits/ (axe-core WCAG 2.0/2.1/2.2, Core Web Vitals, Security Headers, Cookies, Secret Scanner)"]
    F --> R["reporter/ (Streaming evidence.jsonl, HTML5 v2 + external assets/, JUnit XML, SARIF 2.1.0, Trends)"]
    C --> H["harness/ (AssertionHarness, AsyncAssertionHarness, SQLOracle, Webhooks, UpstreamMock, MCP SDK, Pytest Plugin, CLI)"]
    A --> H
    U --> H
    R --> H
```

None of the 4 pillars ever import each other or `harness/` (guarded by AST tests on every commit).

---

## Where to Start

- **New to Reinwright?** Follow the [30-Second Quickstart](quickstart.md).
- **Already using Playwright?** Enable Zero-Trust in 1 flag with [Drop-In Playwright](drop-in-playwright.md).
- **Testing FastAPI / ASGI / REST APIs?** Jump to [Zero-Trust API & Oracles](api-zero-trust.md), [True Async Parity](async-parity.md), or [Core Web Vitals](web-vitals.md).
- **Wiring Claude Code, Cursor, or Antigravity?** Set up the [MCP Verification Gate](mcp-verification-gate.md).
- **Upgrading from v3.x?** Read the [v3 to v4 Migration Guide](migration.md).
