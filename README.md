# Reinwright

**Zero-Trust AI Testing Platform for Python — *"AI Drives & Probes, Human Judges."***

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![Version 4.0.0](https://img.shields.io/badge/version-4.0.0-0A9EDC)](https://github.com/barurb1996/reinwright)
[![Docs & Benchmarks](https://img.shields.io/badge/docs%20%26%20benchmarks-GitHub%20Pages-10B981)](https://barurb1996.github.io/reinwright/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![CI](https://github.com/barurb1996/reinwright/actions/workflows/ci.yml/badge.svg)](https://github.com/barurb1996/reinwright/actions/workflows/ci.yml)
[![Pytest Plugin](https://img.shields.io/badge/pytest-plugin-0A9EDC?logo=pytest&logoColor=white)](https://docs.pytest.org/)

> **AI drives the UI and probes APIs so you skip brittle selectors and boilerplate.**
> **Deterministic Python code, runtime invariants, Pydantic v2 schemas, and security/a11y/Web Vitals gates render every PASS/FAIL verdict.**

Reinwright enforces a strict **Zero-Trust separation of powers** (guarded by the active **AI Oracle Guard** at `$0.00` before any LLM call — there is deliberately no `ai.verify()` or LLM-as-a-judge anywhere in core).

---

## 30-Second Quickstart

```bash
# Browserless API / ASGI / Oracles core (strictly 2 direct deps: pydantic + httpx, 0 browsers)
uv add --dev reinwright

# Browser E2E, Drop-In Playwright, Visual Diff & axe-core A11y
uv add --dev "reinwright[web]" && uv run playwright install chromium

# Coding-Agent MCP Verification Gate (official mcp SDK) or Full Platform
uv add --dev "reinwright[mcp]"   # or "reinwright[all]"
```

### 1. Drop-In Playwright Zero-Trust (`$0.00` LLM, 0 Test Changes)

```bash
# Auto-attaches no_5xx, no_page_errors, no_console_errors + failure traces to sync & async `page` fixtures
pytest --reinwright-zero-trust --reinwright-trace=on-failure --reinwright-sarif=.reinwright-report/results.sarif
```

### 2. Native Async FastAPI / ASGI Zero-Trust (`$0.00`, 0 Browser Launches)

```python
import pytest
from reinwright import AsyncAssertionHarness, AsyncReinwrightAPIClient
from reinwright.api import bearer_auth

@pytest.mark.asyncio
async def test_orders_asgi_zero_trust(fastapi_app):
    async with (
        AsyncAssertionHarness(test_name="test_orders") as harness,
        AsyncReinwrightAPIClient.from_asgi(fastapi_app) as api,
    ):
        harness.attach_async_api(api)
        harness.invariants(no_5xx=True, no_secret_leaks=True)
        resp = await api.post("/orders", headers=bearer_auth("tok-alice"), json={"item": "pro", "amount_cents": 4900})
        harness.expect_api(resp, status=201, json_path=("status", "created"))
```

### 3. Coding-Agent MCP Verification Gate (`reinwright mcp`)

```json
{
  "mcpServers": {
    "reinwright": { "command": "reinwright", "args": ["mcp"], "env": { "REINWRIGHT_CACHE": "replay" } }
  }
}
```

Exposes 3 focused Verification Gate tools over the official `mcp` SDK: `verify_url` (warm Chromium pool), `verify_flow` (streaming progress + failure traces), and `inspect_failure`.

---

## What's New in v4.0.0

- **Focused 4-Pillar Core (`core/`, `api/`, `audits/`, `reporter/`):** Removed native mobile (`packages/reinwright-mobile/`, `plugins.py`), `contracts/` (`[openapi]`/`[contracts]`, `diff_api_contract`), and `perf/` load/k6/Locust tooling; relocated `web_vitals` into `reinwright.audits` and `_sans_io.py` into Foundation. Playwright Mobile Web device presets (`DEVICE_PROFILES`, `--reinwright-device`) and Pydantic v2 schema validation remain in core.
- **Slim Curated Public API:** Removed 150 `_COMPAT_LAZY_EXPORTS` shims (`reinwright.__all__` has 27 curated symbols), 12 deprecated `assert_*` aliases on `AsyncAssertionHarness`, `AgentConfig.enable_batching`, and `TestEvidence._drop_legacy_fields`.
- **Drop-In Sync & Async Tracing + Core-Only `reinwright doctor`:** `pytest --reinwright-zero-trust --reinwright-trace=on-failure|all` records `.zip` traces linked in `evidence.jsonl` and `report.html` for unmodified sync & async `page` fixtures. `reinwright doctor` exits `0` on core-only installs (`pydantic` + `httpx` only), and CI's `core-only-install` job runs the full offline suite (`pytest -m "not browser"`).
- **Security, Realism & Unified Async Harness:** All-sinks secret redaction, SSRF/browser-pool/oracle-guard hardening, fail-closed `require_security_headers` and security audit defaults (`check_storage=True`, `min_severity=SecuritySeverity.MEDIUM`, `require_httponly_all=False`), unified Sync↔Async `fail_fast=False` contract (`averify()` / `afinalize()`), native `pytest-asyncio` fixtures, `reinwright report --no-fail`, `reinwright eject --async` on `async_driver`, canonical `reinwright.harness.mcp` (removed `mcp_server` shim), and SPA grounding/replay fixes.
- **Zero Lock-In (`reinwright eject`) Synthetic Compiler Conformance (`v3.0.0`):** Offline compiler suite across 5 recorded fixtures × sync/`--async` (`10` modules, `$0.00` LLM, executed against a **mocked/fake Playwright `Page`**, not live Chromium DOM): **`10/10` AST valid**, **`10/10` Ruff clean**, **`10/10` zero secret leaks**, **`93.9%` semantic `get_by_*` locators**, **`10/10` mock pass-rate** ([results](benchmarks/results/eject_quality_v3_0_0.json)).

---

## Reusable GitHub Action

```yaml
- name: Run Reinwright Zero-Trust Suite
  uses: barurb1996/reinwright/action@v4
  with:
    target: tests/
    extras: web
    # Runs before `playwright install --with-deps chromium` so custom Playwright versions stay aligned:
    install-command: "pip install -e . pytest-playwright pytest-asyncio"
    zero-trust: "true"
    trace: on-failure
    pytest-args: "--reinwright-cache=replay -q"
```

Automatically runs pytest, renders HTML5 + SARIF 2.1.0 + Markdown summaries, appends `$GITHUB_STEP_SUMMARY`, updates a deduplicated PR comment, and uploads SARIF to GitHub Code Scanning. See [`action/README.md`](action/README.md).

---

## Architecture & Optional Extras

Core `reinwright` declares strictly **2 direct dependencies** (`pydantic`, `httpx`) across **4 acyclic pillars** (`core/`, `api/`, `audits/`, `reporter/`) wired by `harness/` and guarded by AST import checks:

| Extra | Packages | Unlocks |
| :--- | :--- | :--- |
| *(core)* | `pydantic`, `httpx` | Sync/async API, ASGI/WSGI, Pydantic v2 validation, BOLA/idempotency probes, `SQLOracle`, webhooks, upstream chaos, streaming `evidence.jsonl`, HTML5/JUnit/SARIF |
| `[web]` | `playwright`, `pillow`, `axe-playwright-python` | Sync/async Playwright drivers, `--reinwright-zero-trust` drop-in tracing, Visual Diff, `axe-core` A11y, Web Vitals |
| `[a11y]` | `axe-playwright-python` | Standalone `axe-core` WCAG 2.0/2.1/2.2 audits |
| `[mcp]` | `mcp` | Official Python MCP SDK stdio server (`reinwright mcp`, 3 tools) |
| `[all]` | All 4 optional packages | Full 4-pillar platform |

---

## Documentation, Starters & Benchmarks

- **Documentation Site (MkDocs Material):** [barurb1996.github.io/reinwright](https://barurb1996.github.io/reinwright/) · [Quickstart](docs/quickstart.md) · [Drop-In Playwright](docs/drop-in-playwright.md) · [Zero-Trust API & Oracles](docs/api-zero-trust.md) · [True Async Parity](docs/async-parity.md) · [Core Web Vitals](docs/web-vitals.md) · [AI Actuator & Eject](docs/ai-actuator-eject.md) · [MCP Verification Gate](docs/mcp-verification-gate.md) · [GitHub Action](docs/github-action.md)
- **Production Starters (`examples/starters/`):** [FastAPI / Async ASGI](examples/starters/fastapi_async_zero_trust/README.md) · [Drop-In Playwright](examples/starters/playwright_dropin_zero_trust/README.md) · [MCP Coding Agent](examples/starters/mcp_coding_agent/README.md)
- **Benchmarks & Releases:** [Interactive Benchmark Dashboard](https://barurb1996.github.io/reinwright/benchmarks/) · [Benchmark Report](benchmarks/BENCHMARK_REPORT.md) (`v3.0.0` synthetic mocked-`Page` `eject` suite + historical `v1.4.0` live runs) · [Migration Guide (`v3 -> v4`)](MIGRATION.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)
