# Reinwright

**Zero-Trust AI Testing Platform for Python — *"AI Drives & Probes, Human Judges."***

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![Version 3.1.0](https://img.shields.io/badge/version-3.1.0-0A9EDC)](https://github.com/barurb1996/reinwright)
[![Docs & Benchmarks](https://img.shields.io/badge/docs%20%26%20benchmarks-GitHub%20Pages-10B981)](https://barurb1996.github.io/reinwright/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![CI](https://github.com/barurb1996/reinwright/actions/workflows/ci.yml/badge.svg)](https://github.com/barurb1996/reinwright/actions/workflows/ci.yml)
[![Pytest Plugin](https://img.shields.io/badge/pytest-plugin-0A9EDC?logo=pytest&logoColor=white)](https://docs.pytest.org/)

> **AI drives the UI and probes APIs so you skip brittle selectors and boilerplate.**
> **Deterministic Python code, runtime invariants, contracts, SLAs, and security/a11y gates render every PASS/FAIL verdict.**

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
# Auto-attaches no_5xx, no_page_errors, no_console_errors to sync & async Playwright `page` fixtures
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

Exposes 4 focused Verification Gate tools over the official `mcp` SDK: `verify_url` (warm Chromium pool), `verify_flow` (streaming progress + failure traces), `diff_api_contract`, and `inspect_failure`.

---

## What's New in v3.1.0 & v3.0.0

- **`v3.1.0` Stabilization & Zero-Bloat Ratchet:** Sans-I/O sync/async unification cutting core source by `-11.8%` AST statements (`31,869 → 28,107`) and `-9.3%` `ruff`-formatted LOC (`68,328 → 61,959`, `>1,000`-LOC monoliths `20 → 11`), CI-enforced formatting/LOC/AST/parity/async-blocking guards, binary & 2 MB chunked secret redaction, MCP redirect/peer-IP SSRF hardening, opt-in `SQLOracle` retry rollback, contextual Oracle Guard, env-var k6/Locust exports, and real `pytest-asyncio` + Chromium E2E tests (including `reinwright eject --async`).

- **True Async Parity:** Native `AsyncPlaywrightDriver`, `AsyncBaseHTTPProvider` (`httpx.AsyncClient` + async equal-jitter retries), async provider methods (`adecide_action`, `aextract`, `aclose`), `AsyncAIDriver`, and pytest fixtures `async_driver` & `async_ai`.
- **Unified `AsyncAssertionHarness` & API Parity:** Standardized `expect_*` methods (`expect_url`, `expect_text`, `expect_api`, etc.; legacy `assert_*` kept as `DeprecationWarning` aliases) + full parity for `audit_security`, `collect_web_vitals`, `expect_auth_matrix`, `expect_idempotent`, `fuzz_openapi`, `expect_sql_row`, `capture_webhooks`, `mock_upstream`, `simulate_network`, `HarnessHook`, `arun_auth_matrix`, `arun_idempotency_probe`, `arun_openapi_fuzz`, and `AsyncAIAPIExplorer`.
- **Modern Duck-Typed `SQLOracle`:** Supports SQLite, DB-API 2.0, SQLAlchemy (`Engine`/`Connection`/`Session` + `AsyncEngine`/`AsyncSession`), `asyncpg`, and `psycopg` with **zero new core dependencies**.
- **Focused Core:** `reinwright mcp` uses the official `mcp` SDK exclusively (4 tools only); `records_to_locust_file()` joins `records_to_k6_script()` while `LoadRunner` is scoped as a lightweight in-pytest smoke-SLA gate.
- **Zero Lock-In (`reinwright eject`) Offline Compiler Benchmark (`v3.0.0`):** Deterministic offline compiler suite across 5 recorded fixtures × sync/`--async` (`10` modules, `$0.00` LLM, executed against an offline mocked Playwright `Page` to verify AST/lint/redaction/locator hygiene rather than live Chromium DOM): **`10/10` AST valid**, **`10/10` Ruff clean**, **`10/10` zero secret leaks**, **`93.9%` semantic `get_by_*` locators** (`100%` on standard web flows EQ1–EQ4), **`10/10` offline mock pass-rate** ([results](benchmarks/results/eject_quality_v3_0_0.json)).

---

## Reusable GitHub Action

```yaml
- name: Run Reinwright Zero-Trust Suite
  uses: barurb1996/reinwright/action@v3
  with:
    target: tests/
    extras: web
    zero-trust: "true"
    trace: on-failure
    pytest-args: "--reinwright-cache=replay -q"
```

Automatically runs pytest, renders HTML5 + SARIF 2.1.0 + Markdown summaries, appends `$GITHUB_STEP_SUMMARY`, updates a deduplicated PR comment, and uploads SARIF to GitHub Code Scanning. See [`action/README.md`](action/README.md).

---

## Architecture & Optional Extras

Core `reinwright` declares strictly **2 direct dependencies** (`pydantic`, `httpx`) across 6 acyclic pillars (`core/`, `api/`, `contracts/`, `perf/`, `audits/`, `reporter/`) wired by `harness/` and guarded by AST import checks:

| Extra | Packages | Unlocks |
| :--- | :--- | :--- |
| *(core)* | `pydantic`, `httpx` | Sync/async API, ASGI/WSGI, BOLA/idempotency probes, `SQLOracle`, webhooks, upstream chaos, smoke-SLA + k6/Locust export, streaming `evidence.jsonl`, HTML5/JUnit/SARIF |
| `[web]` | `playwright`, `pillow`, `axe-playwright-python` | Sync/async Playwright drivers, `--reinwright-zero-trust`, Visual Diff, `axe-core` A11y |
| `[a11y]` | `axe-playwright-python` | Standalone `axe-core` WCAG 2.0/2.1/2.2 audits |
| `[openapi]` / `[contracts]` | `jsonschema`, `pyyaml` | OpenAPI 3.0/3.1 Draft 2020-12 validation & sync/async fuzzing |
| `[mcp]` | `mcp` | Official Python MCP SDK stdio server (`reinwright mcp`) |
| `[all]` | All 6 optional packages | Full 6-pillar platform |
| `reinwright-mobile` | Separate plugin pkg | Native Android/iOS via Appium 2 W3C (`reinwright.plugins` entry point) |

---

## Documentation, Starters & Benchmarks

- **Documentation Site (MkDocs Material):** [barurb1996.github.io/reinwright](https://barurb1996.github.io/reinwright/) · [Quickstart](docs/quickstart.md) · [Drop-In Playwright](docs/drop-in-playwright.md) · [Zero-Trust API & Oracles](docs/api-zero-trust.md) · [True Async Parity](docs/async-parity.md) · [AI Actuator & Eject](docs/ai-actuator-eject.md) · [MCP Verification Gate](docs/mcp-verification-gate.md) · [Perf, SLA & k6/Locust](docs/perf-and-sla.md) · [Plugins & Mobile](docs/plugins-and-mobile.md) · [GitHub Action](docs/github-action.md)
- **Production Starters (`examples/starters/`):** [FastAPI / Async ASGI](examples/starters/fastapi_async_zero_trust/README.md) · [Drop-In Playwright](examples/starters/playwright_dropin_zero_trust/README.md) · [MCP Coding Agent](examples/starters/mcp_coding_agent/README.md)
- **Benchmarks & Releases:** [Interactive Benchmark Dashboard](https://barurb1996.github.io/reinwright/benchmarks/) · [Benchmark Report](benchmarks/BENCHMARK_REPORT.md) (`v3.0.0` offline `eject` suite + historical `v1.4.0`/`v1.5.0` live runs) · [Migration Guide (`v2 -> v3`)](MIGRATION.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

Released under the [MIT License](LICENSE).
