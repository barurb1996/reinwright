# Contributing to Reinwright

Thank you for your interest in contributing to **Reinwright**! Every contribution—bug reports, documentation improvements, new invariants, pillar enhancements, or tests—helps make Zero-Trust AI testing stronger.

## Core Design Principles

Before opening a PR, please keep Reinwright's non-negotiable architectural rules in mind (enforced automatically by `tests/test_architecture_imports.py`):

1. **AI Drives & Probes, Human Judges (Zero-Trust):** Never introduce LLM-based pass/fail oracle APIs (such as `assert_that`, `verify`, `ai_assert`, or `judge`) anywhere in `core/` or `api/`. Every PASS/FAIL verdict must remain 100% deterministic.
2. **Strict Acyclic Subsystem Boundaries:**
   - **Foundation** (`types.py`, `protocols.py`, `exceptions.py`, `oracle_guard.py`, `redaction.py`, `xml_safe.py`) — depends ONLY on Python stdlib, `pydantic`, and foundation modules. Ships PEP 561 `py.typed` and must pass `mypy src/reinwright` with zero errors.
   - **Independent Pillars** (`core/`, `api/`, `contracts/`, `perf/`, `audits/`, `reporter/`) — MUST NEVER import each other or `harness/` (not even inside functions or `if TYPE_CHECKING:`). Cross-pillar data flows strictly through foundation modules.
   - **Wiring Layer** (`harness/`) — the ONLY subsystem allowed to wire the 6 pillars together.
3. **Minimal Direct Dependencies:** Core `[project].dependencies` in `pyproject.toml` MUST remain strictly **2 direct Python runtime packages**: `pydantic` and `httpx` (zero browser/Node.js binaries). All optional runtime libraries (`playwright`, `pillow`, `axe-playwright-python`, `jsonschema`, `pyyaml`, `mcp`) belong in `[project.optional-dependencies]` (`[web]`, `[a11y]`, `[openapi]`/`[contracts]`, `[mcp]`, `[all]`) and MUST be imported lazily.
4. **Synchronous-First Pytest Ergonomics:** Public APIs stay synchronous to integrate cleanly with `pytest` and `playwright.sync_api`.
5. **Security & Privacy:** Never log, raise, or serialize raw API keys or detected secrets into exceptions, `NetworkRecord`, `evidence.json`, HTML reports, JUnit XML, or SARIF. Always route redaction through `reinwright.redaction`, HTML-escape untrusted DOM/network content via `html.escape(..., quote=True)`, parse untrusted XML through `reinwright.xml_safe.safe_parse_xml`, and use zero external CDNs in HTML reports.

---

## Local Development Setup

Reinwright requires **Python 3.11+** (`3.11`, `3.12`, and `3.13` are tested in CI) and recommends [`uv`](https://docs.astral.sh/uv/) for fast, reproducible environments.

```bash
# Clone the repository
git clone https://github.com/barurb1996/reinwright.git
cd reinwright

# Create virtual environment and install package + dev & all optional extras
uv venv
uv pip install -e ".[dev,all]"

# Optional: install Chromium if you plan to run real browser E2E tests (`pytest -m browser`) or examples
uv run playwright install chromium
```

Using standard `pip`:

```bash
python -m venv .venv
# Activate .venv (Linux/macOS: source .venv/bin/activate | Windows: .venv\Scripts\Activate.ps1)
pip install -e ".[dev,all]"
```

---

## Running Checks & Tests

All unit, AST architecture guard, and cross-pillar integration tests run **100% offline** without network access or live LLM API keys (using `MockProvider`, `FakeBrowserDriver`, `FakeMobileDriver`, and `httpx.MockTransport`). Real Chromium integration tests live under `tests/browser_e2e/` and require `uv run playwright install chromium`.

```bash
# 1. Lint and check formatting / import order across src, tests, examples, and benchmarks
uv run ruff check src tests examples benchmarks

# 2. Type-check the package (PEP 561)
uv run mypy src/reinwright

# 3. Run the full offline test suite (includes AST Architecture Guard & cross-pillar E2E)
uv run pytest -m "not browser"

# 4. Run real Chromium browser E2E tests (requires `uv run playwright install chromium`)
uv run pytest -m browser -v

# Or run everything (offline + real Chromium browser E2E) together
uv run pytest

# 5. Verify environment diagnostics (Python, required deps, Chromium binary, .env, optional mobile tools)
uv run reinwright doctor
```

On Windows against a WSL-mounted repository, point `UV_PROJECT_ENVIRONMENT` at a Windows temp directory so `uv` does not collide with a Linux `.venv`:

```powershell
$env:UV_PROJECT_ENVIRONMENT = "$env:TEMP\reinwright-venv"
uv run --extra dev --offline ruff check src tests examples benchmarks
uv run --extra dev --offline mypy src/reinwright
uv run --extra dev --offline pytest
```

---

## Architecture Overview

- **`src/reinwright/types.py`, `protocols.py`, `exceptions.py`, `oracle_guard.py`, `redaction.py`, `xml_safe.py`**: Shared Pydantic v2 contracts, `@runtime_checkable` Protocols, typed `ZeroTrustViolationError` hierarchy, active AI Oracle Guard, unified secret redaction, hardened XML parsing, and PEP 561 `py.typed`.
- **`src/reinwright/core/`**: `PlaywrightDriver` (Shadow DOM / iframe piercing, web & mobile touch actions, mobile web device profiles, route mocking, WS/SSE observer), `core/mobile/` (`AppiumW3CDriver`, `MobileGrounding`, `FakeMobileDriver`), Set-of-Mark grounding, `NetworkChaosController`, `AIDriver`, `ReplayCacheStore` + Live-DOM extraction recipes, `visual.py`, and native `httpx` LLM adapters (OpenAI, Anthropic, Gemini, Ollama, Mock) with token/cost telemetry.
- **`src/reinwright/api/`**: `ReinwrightAPIClient` (REST/GraphQL, in-process `from_asgi()` / `from_wsgi()`, header/URL/body redaction), fluent `APIResponse` assertions, OWASP BOLA/IDOR auth matrix & concurrent idempotency race probes, and bounded `AIAPIExplorer`.
- **`src/reinwright/contracts/`**: OpenAPI 3.0/3.1 validator (`jsonschema` Draft 2020-12), deterministic `$0.00` OpenAPI fuzzer, traffic schema snapshots & breaking-change drift detector, and WebSocket/SSE stream matcher.
- **`src/reinwright/perf/`**: Core Web Vitals collector, concurrent `LoadRunner`, `SLAGate`, `compare_perf_baselines`, and AI-to-Load Journey Bridge (`records_to_load_targets`, `records_to_k6_script`).
- **`src/reinwright/audits/`**: Deterministic `axe-core` WCAG 2.0/2.1/2.2 web accessibility auditor (`reinwright[a11y]` / `reinwright[web]`), mobile Android/iOS XML accessibility auditor, and Security Hygiene / CORS / Secret-Leak scanner.
- **`src/reinwright/reporter/`**: Modular HTML5 v2 report (inline SVG charts, Playwright Trace links, Mobile & Oracle Guard panels), `JUnitXMLSink`, `SARIFSink` (SARIF 2.1.0), `trends.py`, `pytest-xdist` evidence merge, and terminal summary.
- **`src/reinwright/harness/`**: `AssertionHarness`, `ZeroTrustEvaluator`, polling `SQLOracle` & `WebhookCaptureServer`, `UpstreamMockServer`, `PlaywrightZeroTrustBridge`, `.env` auto-loader, stdio JSON-RPC 2.0 MCP server (`reinwright mcp`), native `pytest11` plugin (lazy Playwright & polymorphic mobile launch, browserless `api` fixture, xdist support), and CLI v2.

---

## Pull Request Guidelines

1. Branch from `main` using a descriptive branch name (e.g. `feat/graphql-cursor-check` or `fix/openapi-oneof`).
2. Add or update unit tests in `tests/` covering every behavior change, especially failure paths and edge cases (and add real Chromium tests under `tests/browser_e2e/` when changing Playwright driver or grounding behavior).
3. Ensure `uv run ruff check src tests examples benchmarks`, `uv run mypy src/reinwright`, and `uv run pytest` (including `tests/test_architecture_imports.py` and `tests/test_e2e_integration.py`) pass with zero errors.
4. Keep commits focused, written in English, and explain the *why* in your PR description.
5. Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
