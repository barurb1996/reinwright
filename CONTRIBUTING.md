# Contributing to Reinwright

Thank you for your interest in contributing to **Reinwright**! Every contribution—bug reports, documentation improvements, new invariants, pillar enhancements, or tests—helps make Zero-Trust AI testing stronger.

## Core Design Principles

Before opening a PR, please keep Reinwright's non-negotiable architectural rules in mind (enforced automatically by `tests/test_architecture_imports.py`):

1. **AI Drives & Probes, Human Judges (Zero-Trust):** Never introduce LLM-based pass/fail oracle APIs (such as `assert_that`, `verify`, `ai_assert`, or `judge`) anywhere in `core/` or `api/`. Every PASS/FAIL verdict must remain 100% deterministic.
2. **Strict Acyclic Subsystem Boundaries (4 Pillars):**
   - **Foundation** (`types.py`, `protocols.py`, `exceptions.py`, `oracle_guard.py`, `redaction.py`, `_sans_io.py`) — depends ONLY on Python stdlib, `pydantic`, and foundation modules. Ships PEP 561 `py.typed` and must pass `mypy src/reinwright` with zero errors.
   - **Independent Pillars** (`core/`, `api/`, `audits/`, `reporter/`) — MUST NEVER import each other or `harness/` (not even inside functions or `if TYPE_CHECKING:`). Cross-pillar data flows strictly through foundation modules.
   - **Wiring Layer** (`harness/`) — the ONLY subsystem allowed to wire the 4 pillars together.
   - **Zero-Mobile / Zero-Contracts / Zero-Load Core**: Core `src/reinwright/` contains zero native mobile/Appium/XML code (only Playwright mobile web `DEVICE_PROFILES`), zero `contracts/` OpenAPI pillar, and zero `perf/` load runner (`web_vitals` lives in `reinwright.audits`).
3. **Minimal Direct Dependencies:** Core `[project].dependencies` in `pyproject.toml` MUST remain strictly **2 direct Python runtime packages**: `pydantic` and `httpx` (zero browser/Node.js binaries). All optional runtime libraries (`playwright`, `pillow`, `axe-playwright-python`, `mcp`) belong in `[project.optional-dependencies]` (`[web]`, `[a11y]`, `[mcp]`, `[all]`) and MUST be imported lazily.
4. **True Sync & Native Async Parity:** Public APIs maintain full lockstep parity across synchronous (`PlaywrightDriver`, `AIDriver`, `ReinwrightAPIClient`, `AssertionHarness`) and native async (`AsyncPlaywrightDriver`, `AsyncAIDriver`, `AsyncReinwrightAPIClient`, `AsyncAssertionHarness`) workflows via shared Foundation Sans-I/O logic (`reinwright._sans_io`).
5. **Security & Privacy:** Never log, raise, or serialize raw API keys or detected secrets into exceptions, `NetworkRecord`, `evidence.json(l)`, HTML reports, JUnit XML, or SARIF. Always route redaction through `reinwright.redaction`, HTML-escape untrusted DOM/network content via `html.escape(..., quote=True)`, and use zero external CDNs in HTML reports.

---

## Local Development Setup

Reinwright requires **Python 3.11+** (`3.11`, `3.12`, and `3.13` are tested in CI) and recommends [`uv`](https://docs.astral.sh/uv/) for fast, reproducible environments.

```bash
git clone https://github.com/barurb1996/reinwright.git
cd reinwright

uv venv
uv pip install -e ".[dev,all]"
uv run playwright install chromium  # optional, for real Chromium tests (`pytest -m browser`)
```

---

## Running Checks & Tests

All unit, AST architecture guard, and cross-pillar integration tests run **100% offline** without network access or live LLM API keys (using `MockProvider`, `FakeBrowserDriver`, and `httpx.MockTransport`). Real Chromium integration tests live under `tests/browser_e2e/` and require `uv run playwright install chromium`.

```bash
uv run ruff check src tests examples benchmarks scripts
uv run ruff format --check src/reinwright
uv run mypy src/reinwright
uv run pytest -m "not browser"
REINWRIGHT_REQUIRE_BROWSER=1 uv run pytest -m browser -v
uv run python scripts/verify_site_and_benchmarks.py
uv run reinwright doctor
```

---

## Architecture Overview

- **`src/reinwright/` (Foundation)**: `types.py`, `protocols.py`, `exceptions.py`, `oracle_guard.py`, `redaction.py`, `_sans_io.py`, `py.typed`, and slim `__init__.py` (`__all__` = 27 symbols).
- **`src/reinwright/core/`**: `PlaywrightDriver` & `AsyncPlaywrightDriver`, Set-of-Mark grounding (Shadow DOM & nested iframes), `NetworkChaosController`, `AIDriver` & `AsyncAIDriver`, `ReplayCacheStore` + extraction recipes, `compiler.py` (`reinwright eject`), `visual.py`, and sync+async `httpx` LLM providers.
- **`src/reinwright/api/`**: `ReinwrightAPIClient` & `AsyncReinwrightAPIClient` (REST/GraphQL/SSE, `from_asgi()` / `from_wsgi()`), Pydantic v2 assertions, sync+async BOLA/IDOR auth matrix & idempotency race probes, and bounded `AIAPIExplorer` / `AsyncAIAPIExplorer`.
- **`src/reinwright/audits/`**: Deterministic `axe-core` WCAG 2.0/2.1/2.2 auditor (sync & `arun_a11y_audit`), Core Web Vitals (`web_vitals.py`, `evaluate_web_vitals`), and Security Hygiene / CORS / Secret-Leak scanner.
- **`src/reinwright/reporter/`**: Streaming `evidence.jsonl` persistence, modular HTML5 v2 report, `JUnitXMLSink`, `SARIFSink` (SARIF 2.1.0), `trends.py`, and terminal summary.
- **`src/reinwright/harness/`**: Unified `AssertionHarness` & `AsyncAssertionHarness` (`fail_fast=False` default), `ZeroTrustEvaluator`, duck-typed `SQLOracle` & `WebhookCaptureServer`, `UpstreamMockServer`, sync/async drop-in Playwright bridges, `.env` auto-loader, official `mcp` SDK server (`reinwright mcp`, 3 tools), native `pytest11` plugin with drop-in tracing, and CLI.

---

## Pull Request Guidelines

1. Branch from `main` using a descriptive branch name.
2. Add or update unit tests in `tests/` covering every behavior change, especially failure paths and edge cases (and add real Chromium tests under `tests/browser_e2e/` when changing Playwright driver, tracing, or grounding behavior).
3. Ensure `ruff check`, `ruff format --check src/reinwright`, `mypy`, `pytest -m "not browser"`, and `scripts/verify_site_and_benchmarks.py` pass with zero errors.
4. Keep commits focused, written in English, and update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
