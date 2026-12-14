# Contributing to Reinwright

Thank you for your interest in contributing to **Reinwright**! Every contribution—bug reports, documentation improvements, new invariants, pillar enhancements, or tests—helps make Zero-Trust AI testing stronger.

## Core Design Principles

Before opening a PR, please keep Reinwright's non-negotiable architectural rules in mind (enforced automatically by `tests/test_architecture_imports.py`):

1. **AI Drives & Probes, Human Judges (Zero-Trust):** Never introduce LLM-based pass/fail oracle APIs (such as `assert_that`, `verify`, `ai_assert`, or `judge`) anywhere in `core/` or `api/`. Every PASS/FAIL verdict must remain 100% deterministic.
2. **Strict Acyclic Subsystem Boundaries:**
   - **Foundation** (`types.py`, `protocols.py`, `exceptions.py`) — depends ONLY on Python stdlib, `pydantic`, and foundation modules.
   - **Independent Pillars** (`core/`, `api/`, `contracts/`, `perf/`, `audits/`, `reporter/`) — MUST NEVER import each other or `harness/` (not even inside functions or `if TYPE_CHECKING:`). Cross-pillar data flows strictly through `types.py`, `protocols.py`, and `exceptions.py`.
   - **Wiring Layer** (`harness/`) — the ONLY subsystem allowed to wire the 6 pillars together.
3. **Zero-Bloat Dependencies:** Core `[project].dependencies` in `pyproject.toml` MUST remain strictly `playwright`, `pydantic`, `httpx`, and `pillow`. Any optional library (like `pyyaml`) belongs in `[project.optional-dependencies]`.
4. **Synchronous-First Pytest Ergonomics:** Public APIs stay synchronous to integrate cleanly with `pytest` and `playwright.sync_api`.
5. **Security & Privacy:** Never log, raise, or serialize raw API keys or detected secrets into exceptions, `NetworkRecord`, `evidence.json`, HTML reports, JUnit XML, or SARIF. Always HTML-escape untrusted DOM/network content via `html.escape(..., quote=True)` and use zero external CDNs in HTML reports.

---

## Local Development Setup

Reinwright requires **Python 3.11+** and recommends [`uv`](https://docs.astral.sh/uv/) for fast, reproducible environments.

```bash
# Clone the repository
git clone https://github.com/barurb1996/reinwright.git
cd reinwright

# Create virtual environment and install package + dev & contracts extras
uv venv
uv pip install -e ".[dev,contracts]"

# Optional: install Chromium if you plan to run live Playwright tests/examples
uv run playwright install chromium
```

Using standard `pip`:

```bash
python -m venv .venv
# Activate .venv (Linux/macOS: source .venv/bin/activate | Windows: .venv\Scripts\Activate.ps1)
pip install -e ".[dev,contracts]"
```

---

## Running Checks & Tests

All unit, AST architecture guard, and cross-pillar integration tests run **100% offline** without network access or live LLM API keys (using `MockProvider`, `FakeBrowserDriver`, and `httpx.MockTransport`).

```bash
# 1. Lint and check formatting / import order across src, tests, and examples
uv run ruff check src tests examples

# 2. Run the full offline test suite (includes AST Architecture Guard & cross-pillar E2E)
uv run pytest

# 3. Verify environment diagnostics
uv run reinwright doctor
```

On Windows against a WSL-mounted repository, point `UV_PROJECT_ENVIRONMENT` at a Windows temp directory so `uv` does not collide with a Linux `.venv`:

```powershell
$env:UV_PROJECT_ENVIRONMENT = "$env:TEMP\reinwright-venv"
uv run --extra dev --offline ruff check src tests examples
uv run --extra dev --offline pytest
```

---

## Architecture Overview

- **`src/reinwright/types.py`, `protocols.py`, `exceptions.py`**: Shared Pydantic v2 contracts, `@runtime_checkable` Protocols, and typed `ZeroTrustViolationError` hierarchy.
- **`src/reinwright/core/`**: `PlaywrightDriver` (Shadow DOM / iframe piercing, 17 actions, route mocking, WS observer), Set-of-Mark grounding, `AIDriver`, `ReplayCacheStore`, `visual.py`, and native `httpx` LLM adapters (OpenAI, Anthropic, Gemini, Ollama, Mock) with token/cost telemetry.
- **`src/reinwright/api/`**: `ReinwrightAPIClient` (REST/GraphQL + header redaction), fluent `APIResponse` assertions, and bounded `AIAPIExplorer`.
- **`src/reinwright/contracts/`**: OpenAPI 3.0/3.1 validator, Schema Drift detector, Consumer-Driven Contracts (`ContractRecorder` + `ContractVerifier`), and WebSocket/SSE stream matcher.
- **`src/reinwright/perf/`**: Core Web Vitals collector, concurrent `LoadRunner`, `SLAGate`, `compare_perf_baselines`, and AI-to-Load Journey Bridge.
- **`src/reinwright/audits/`**: Deterministic WCAG 2.1 Level A/AA accessibility auditor and Security Hygiene / Secret-Leak scanner.
- **`src/reinwright/reporter/`**: Modular HTML5 v2 report (7 tabs + inline SVG charts), `JUnitXMLSink`, `SARIFSink`, `pytest-xdist` evidence merge, and terminal summary.
- **`src/reinwright/harness/`**: `AssertionHarness`, `ZeroTrustEvaluator`, native `pytest11` plugin (lazy Playwright launch, browserless `api` fixture, xdist controller/worker support), and CLI v2.

---

## Pull Request Guidelines

1. Branch from `main` using a descriptive branch name (e.g. `feat/graphql-cursor-check` or `fix/openapi-oneof`).
2. Add or update unit tests in `tests/` covering every behavior change, especially failure paths and edge cases.
3. Ensure `ruff check src tests examples` and `pytest` (including `tests/test_architecture_imports.py` and `tests/test_e2e_integration.py`) pass with zero errors.
4. Keep commits focused, written in English, and explain the *why* in your PR description.
5. Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
