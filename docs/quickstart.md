# 30-Second Quickstart & Installation Matrix

Reinwright v4.0.0 keeps a **2-dependency core** (`pydantic`, `httpx`) with **lazy optional extras** so browserless API suites never install or launch Playwright or browser binaries.

---

## Installation Matrix

=== "Browserless API Core"

    ```bash
    # Strictly 2 direct dependencies: pydantic + httpx (0 Playwright, 0 Node, 0 Chromium)
    uv add --dev reinwright
    # or: pip install reinwright
    ```

=== "Web E2E & Drop-In Playwright"

    ```bash
    uv add --dev "reinwright[web]"
    uv run playwright install chromium
    # or: pip install "reinwright[web]" && playwright install chromium
    ```

=== "Coding-Agent MCP Server"

    ```bash
    uv add --dev "reinwright[mcp]"
    # Add [web] as well for live browser checks in verify_url:
    uv add --dev "reinwright[mcp,web]" && uv run playwright install chromium
    ```

=== "Full Platform"

    ```bash
    uv add --dev "reinwright[all]"
    uv run playwright install chromium
    ```

| Extra | Packages Added | Capabilities Unlocked |
| :--- | :--- | :--- |
| *(core)* | `pydantic>=2.7`, `httpx>=0.27` | Sync & async API clients, in-process ASGI/WSGI, Pydantic v2 validation, auth matrix, idempotency race probe, `SQLOracle` (duck-typed), webhooks, upstream chaos, streaming `evidence.jsonl`, HTML5/JUnit/SARIF, Trends |
| `reinwright[web]` | `playwright`, `pillow`, `axe-playwright-python` | Sync & async Playwright drivers, `--reinwright-zero-trust` drop-in tracing, Visual Diff, `axe-core` WCAG A11y, Web Vitals, `reinwright eject` execution |
| `reinwright[a11y]` | `axe-playwright-python` | Standalone `axe-core` WCAG 2.0/2.1/2.2 accessibility audits (`90+` rules) |
| `reinwright[mcp]` | `mcp>=1.0.0` | Official Python MCP SDK stdio server (`reinwright mcp`) with 3 Verification Gate tools |
| `reinwright[all]` | All 4 optional packages above | Complete 4-pillar platform |

---

## 3 Ways to Run in 30 Seconds

### 1. Drop-In Playwright Zero-Trust (`$0.00`, 0 Test Changes)

```bash
pytest --reinwright-zero-trust --reinwright-trace=on-failure
```

Automatically attaches `no_5xx`, `no_page_errors`, `no_console_errors`, and failure `.zip` traces to existing sync or async Playwright `page` fixtures and writes `.reinwright-report/report.html`. See [Drop-In Playwright](drop-in-playwright.md).

### 2. Async In-Process FastAPI / ASGI Zero-Trust (`$0.00`, 0 Browsers)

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

### 3. AI-Driven Browser Flow + `$0.00` Replay + `reinwright eject`

Configure an LLM provider (or local Ollama with no API key):

```bash
export OPENAI_API_KEY="sk-..."            # default provider: openai (gpt-4o-mini)
# Or: REINWRIGHT_PROVIDER=anthropic ANTHROPIC_API_KEY="sk-ant-..."
# Or: REINWRIGHT_PROVIDER=gemini GEMINI_API_KEY="..."
# Or: REINWRIGHT_PROVIDER=ollama OLLAMA_HOST="http://localhost:11434"
```

```bash
reinwright init --template full
reinwright doctor

pytest --reinwright-cache=record
pytest --reinwright-cache=replay --reinwright-sarif=.reinwright-report/results.sarif
reinwright eject .reinwright-cache/ -o tests/test_ejected.py
```

---

## Production Starters

Explore all 3 offline-verifiable production starters on GitHub under [`examples/starters/`](https://github.com/barurb1996/reinwright/tree/main/examples/starters):

1. [`fastapi_async_zero_trust`](https://github.com/barurb1996/reinwright/tree/main/examples/starters/fastapi_async_zero_trust) — In-process async ASGI app + `AsyncReinwrightAPIClient` + `AsyncAssertionHarness` + SSE.
2. [`playwright_dropin_zero_trust`](https://github.com/barurb1996/reinwright/tree/main/examples/starters/playwright_dropin_zero_trust) — Unmodified Playwright test + `--reinwright-zero-trust` + explicit `harness.attach(page)`.
3. [`mcp_coding_agent`](https://github.com/barurb1996/reinwright/tree/main/examples/starters/mcp_coding_agent) — Ready-to-paste Claude Code & Cursor MCP JSON configs + sample `verify_flow` checkout test.
