# Reinwright Architecture Specification (v4.0.0)

> **Philosophy: "AI Drives & Probes, Human Judges" (Zero-Trust Toward AI)**
>
> AI is a probabilistic browser actuator, API probe generator, and typed data sensor—never a test oracle.
> Every PASS/FAIL verdict in Reinwright is rendered exclusively by deterministic human code,
> runtime invariants, strict Pydantic v2 schemas, and security/accessibility/Web Vitals rules.

---

## 1. Architectural Principles

1. **Strict Separation of Powers (Zero-Trust)**
   - **`ai` (`AIDriver` / `AsyncAIDriver`)** can only **drive** (`achieve(goal)`) and **sense** (`read(prompt, schema)`).
   - **`ai_api` (`AIAPIExplorer` / `AsyncAIAPIExplorer`)** can only **propose bounded API probes** within explicit `allowed_methods`, `allowed_paths`, and `max_requests` limits enforced deterministically before any HTTP call is sent.
   - **There is deliberately NO `assert_that()`, `verify()`, `ai_assert()`, or `judge()` method or function anywhere in `core/` or `api/`.**
2. **Deterministic Human Oracle (`AssertionHarness`, `AsyncAssertionHarness` & `ZeroTrustEvaluator`)**
   - Unified Sync ↔ Async contract: all shared `expect_*` methods default to `fail_fast=False` (deferred to `verify()` / `averify()`; `afinalize()` is a thin alias).
   - Automatically verifies at `pytest` call/teardown phase so forgetting `verify()` never creates a silent false positive.
3. **True Sync & Native Async Parity**
   - Shared Foundation Sans-I/O effect helpers (`reinwright._sans_io`) power lockstep sync (`PlaywrightDriver`, `AIDriver`, `ReinwrightAPIClient`, `AssertionHarness`) and native `pytest-asyncio` (`AsyncPlaywrightDriver`, `AsyncAIDriver`, `AsyncReinwrightAPIClient`, `AsyncAssertionHarness`, `arun_a11y_audit`) flows.
4. **Zero-Bloat Core + Optional Extras**
   - `[project].dependencies` in `pyproject.toml` declares strictly **2 direct packages**: `pydantic>=2.7.0` and `httpx>=0.27.0` (0 Node.js / browser binaries).
   - Optional runtime packages live strictly in `[project.optional-dependencies]` and are lazy-only:
     - `web`: `playwright>=1.45.0`, `pillow>=10.3.0`, `axe-playwright-python>=0.1.5`
     - `a11y`: `axe-playwright-python>=0.1.5`
     - `mcp`: `mcp>=1.0.0`
     - `all`: all 4 optional runtime packages above
     - `dev`: `pytest>=8.0.0`, `pytest-asyncio>=0.24.0`, `ruff>=0.6.0`, `mypy>=1.11.0`
5. **Strict Acyclic Dependency Graph (4 Pillars, Enforced by AST Guard)**
   - **Foundation** (`types.py`, `protocols.py`, `exceptions.py`, `oracle_guard.py`, `redaction.py`, `_sans_io.py`): depends ONLY on Python stdlib + `pydantic` + foundation modules.
   - **Independent Pillars** (`core/`, `api/`, `audits/`, `reporter/`): NEVER import each other, `harness/`, or top-level `reinwright`.
   - **Wiring Layer** (`harness/`): the ONLY subsystem permitted to import across the 4 pillars.
   - Verified on every run by `tests/test_architecture_imports.py` (including strict downward-only LOC/AST ratchets, parity checks, and blocking-call detection inside `async def`).

---

## 2. Dependency Diagram

```text
Foundation Layer (stdlib + pydantic ONLY):
  reinwright.types | protocols | exceptions | oracle_guard | redaction | _sans_io
       │
       ├──► reinwright.core       (PlaywrightDriver, AsyncPlaywrightDriver, Compiler/eject, Grounding, Chaos, AIDriver, AsyncAIDriver, ReplayCache, Visual, Sync+Async Providers)
       ├──► reinwright.api        (ReinwrightAPIClient, AsyncReinwrightAPIClient, APIResponse, AIAPIExplorer, AsyncAIAPIExplorer, ASGI/WSGI Transports, Sync+Async OWASP Probes)
       ├──► reinwright.audits     (axe-core WCAG 2.0/2.1/2.2 Auditor [sync + arun_a11y_audit], Core Web Vitals, Security Headers/CORS/Cookies/Secrets)
       ├──► reinwright.reporter   (Streaming evidence.jsonl, HTML5 v2 + external assets/ / --single-file, Inline SVG, Trends, JUnit XML, SARIF 2.1.0, summary)
       │
       └──► reinwright.harness    (ONLY cross-pillar wiring layer)
              ├── AssertionHarness / AsyncAssertionHarness (unified fail_fast=False contract + HarnessHook)
              ├── ZeroTrustEvaluator (deterministic VerificationReport + typed exceptions)
              ├── oracles.py / _webhook_oracle.py / upstream_mock.py / playwright_bridge.py / async_playwright_bridge.py / dotenv.py / xdist_merge.py
              ├── mcp/               (Official mcp SDK server: 3 tools — verify_url, verify_flow, inspect_failure; SSRF & warm browser pool)
              ├── plugin/            (pytest11 plugin: --reinwright-zero-trust + --reinwright-trace=on-failure|all for sync & async `page`, native pytest-asyncio fixtures, streaming flush)
              └── cli/               (init, report, summary, trends, eject, doctor, mcp)
```

---

## 3. Compatibility & Security Guarantees

1. **Slim Curated Public API**: `reinwright.__all__` exposes 27 curated symbols with zero `_COMPAT_LAZY_EXPORTS` shims. Legacy submodules remain accessible directly (`reinwright.types`, `reinwright.api`, `reinwright.audits`, `reinwright.core`, `reinwright.harness`, `reinwright.reporter`).
2. **All-Sinks Secret Redaction**: Raw API keys, bearer tokens, cookies, and detected secrets are masked through `reinwright.redaction` before reaching exceptions, `NetworkRecord`, console/pageerror buffers, evidence JSON/JSONL, HTML5 v2, JUnit XML, SARIF 2.1.0, compiled Playwright output, MCP tool responses, or `reinwright doctor`.
3. **100% Offline Verification & Core-Only CI**: All unit/integration tests run offline via `FakeBrowserDriver`, `MockProvider`, and `httpx.MockTransport`. CI's `core-only-install` job runs the entire offline test suite (`pytest -m "not browser"`) with only `pydantic`, `httpx`, and dev tools installed.
