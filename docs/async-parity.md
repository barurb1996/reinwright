# True Async Parity (v4.0.0)

Reinwright ships **first-class native async parity** across browser driving, LLM providers, AI actuation, Zero-Trust assertion harnesses, API security probes, and modern SQL state oracles — with zero blocking calls on the event loop.

---

## Sync vs Async Component Map

| Layer | Sync API | Native Async API (v3.0.0+) |
| :--- | :--- | :--- |
| **Browser Driver** | `PlaywrightDriver` (`playwright.sync_api`) | `AsyncPlaywrightDriver` (`reinwright.core.async_driver`, `playwright.async_api`) |
| **HTTP Provider Base** | `BaseHTTPProvider` (`httpx.Client`) | `AsyncBaseHTTPProvider` (`httpx.AsyncClient` + async equal-jitter retries) |
| **LLM Providers** | `decide_action`, `extract`, `close` | `await adecide_action`, `await aextract`, `await aclose`, `async with` on OpenAI, Anthropic, Gemini, Ollama, Mock |
| **AI Actuator & Sensor** | `AIDriver` (`ai.achieve`, `ai.read`) | `AsyncAIDriver` (`await ai.achieve`, `await ai.read`, Oracle Guard + ReplayCache) |
| **Assertion Harness** | `AssertionHarness` (`harness`) | `AsyncAssertionHarness` (`async_harness`) — unified `expect_*` + full audit/probe/oracle parity + `HarnessHook` |
| **HTTP / ASGI Client** | `ReinwrightAPIClient` (`api`) | `AsyncReinwrightAPIClient` (`async_api_client`, SSE streaming, `from_asgi`) |
| **API Security Probes** | `run_auth_matrix`, `run_idempotency_probe` | `arun_auth_matrix`, `arun_idempotency_probe` (`asyncio.gather` + `asyncio.Barrier`) |
| **Bounded AI API Explorer** | `AIAPIExplorer` (`ai_api`) | `AsyncAIAPIExplorer` (`await explorer.explore(...)`, Oracle Guard enforced) |
| **SQL State Oracle** | `SQLOracle.expect_row` / `expect_sql_row` | `SQLOracle.aexpect_row` / `aexpect_sql_row` (SQLAlchemy Async, `asyncpg`, `psycopg`, SQLite) |
| **Pytest Fixtures** | `reinwright_driver`, `ai`, `harness`, `api` | `async_driver`, `async_ai`, `async_harness`, `async_api_client` |

---

## Native Async Browser + AI Driving (`async_driver` & `async_ai`)

`AsyncPlaywrightDriver` shares locator-first action resolution, Set-of-Mark grounding (`extract_page_snapshot_async`), secret redaction, and network/WebSocket/GraphQL/SSE parsers with `PlaywrightDriver`.

The `async_driver` and `async_ai` pytest fixtures use lazy startup (`AsyncPlaywrightDriver.lazy(...)`) and require `pytest-asyncio` (while standalone `async with await AsyncPlaywrightDriver.launch(...)` and `AsyncReinwrightAPIClient(...)` work under `anyio` or `asyncio.run`).

```python
import pytest
from pydantic import BaseModel
from reinwright import AsyncAIDriver, AsyncAssertionHarness

class CartSummary(BaseModel):
    item_count: int
    total: float

@pytest.mark.asyncio
async def test_async_checkout(async_ai: AsyncAIDriver, async_harness: AsyncAssertionHarness):
    async_harness.invariants(
        no_5xx=True,
        no_page_errors=True,
        no_console_errors=True,
        no_secret_leaks=True,
    )

    await async_ai.goto("https://shop.example.com/cart")
    await async_ai.achieve("Proceed to checkout and fill shipping details")

    summary = await async_ai.read("Extract item count and order total", schema=CartSummary)
    assert summary.item_count >= 1
    assert summary.total > 0

    await async_harness.expect_url("checkout", timeout_s=5.0)
    await async_harness.expect_text("Order Summary", timeout_s=5.0)
    await async_harness.collect_web_vitals()
    assert (await async_harness.audit_security()).passed
    await async_harness.averify()
```

### Standalone `AsyncPlaywrightDriver` Lifecycle

```python
from reinwright.core import AsyncAIDriver, AsyncPlaywrightDriver
from reinwright.core.providers import create_provider
from reinwright.types import ProviderConfig, ProviderName

async def run_flow():
    async with (
        await AsyncPlaywrightDriver.launch(browser_type="chromium", headless=True) as driver,
        create_provider(ProviderConfig(provider=ProviderName.OPENAI)) as provider,
    ):
        ai = AsyncAIDriver(driver, provider)
        await ai.goto("https://app.example.com")
        await ai.achieve("Open billing settings")
```

---

## Standardized `expect_*` API on `AsyncAssertionHarness`

In v3.0.0, `AsyncAssertionHarness` aligns with `AssertionHarness` using standardized `expect_*` method names across both DOM/page checks and runtime/API checks:

- **Async page assertions (with deterministic polling `timeout_s`):**
  - `await async_harness.expect_url(pattern, *, regex=False, exact=False, contains=None, name=None, fail_fast=False, timeout_s=0.0)` *(substring match by default as of v3.1.0, matching `AssertionHarness`; pass `exact=True` for full-string equality)*
  - `await async_harness.expect_title(expected, *, exact=False, contains=None, name=None, timeout_s=0.0)` *(substring match by default as of v3.1.0; pass `exact=True` for exact title match)*
  - `await async_harness.expect_text(text, *, timeout_s=0.0)`
  - `await async_harness.expect_selector_visible(selector, *, timeout_s=0.0)`
  - `await async_harness.expect_cookie(name, *, value=None, timeout_s=0.0)`
  - `await async_harness.expect_local_storage(key, *, value=None, timeout_s=0.0)`
  - `await async_harness.expect_session_storage(key, *, value=None, timeout_s=0.0)`
- **Synchronous runtime & API checks:**
  - `async_harness.expect_no_5xx()`
  - `async_harness.expect_no_console_errors()`
  - `async_harness.expect_no_page_errors()`
  - `async_harness.expect_network_called(url_pattern, ...)`
  - `async_harness.expect_api(response, ...)`
- **Full cross-pillar parity:**
  - `await async_harness.audit_a11y(...)`, `await async_harness.audit_security(...)`, `await async_harness.collect_web_vitals(...)`
  - `await async_harness.expect_auth_matrix(...)`, `await async_harness.expect_idempotent(...)`
  - `await async_harness.expect_sql_row(...)`, `async_harness.capture_webhooks(...)`, `async_harness.mock_upstream(...)`, `async_harness.simulate_network(...)`
  - Full `HarnessHook` protocol (`on_goal_start`, `on_step_complete`, `on_goal_end`, `on_extraction`, `on_token_usage`, `record_oracle_violation`).

!!! note "Unified `fail_fast=False` & Removed `assert_*` Aliases in v4.0.0"
    In `v4.0.0`, all shared `expect_*` methods default to `fail_fast=False` (deferred to `verify()` / `averify()`; `afinalize()` is a thin alias), and the 12 deprecated `assert_*` aliases on `AsyncAssertionHarness` were removed. `assert_that(...)` remains available on both `AssertionHarness` and `AsyncAssertionHarness`. See [Migration Guide](migration.md).

---

## Native Async Bounded API Exploration (`AsyncAIAPIExplorer`)

```python
import pytest
from reinwright.api import AsyncAIAPIExplorer, AsyncReinwrightAPIClient

@pytest.mark.asyncio
async def test_bounded_async_explore(fastapi_app, reinwright_provider, async_harness):
    async with AsyncReinwrightAPIClient.from_asgi(fastapi_app) as api:
        async_harness.attach_async_api(api)
        async_harness.invariants(no_5xx=True, no_secret_leaks=True)

        explorer = AsyncAIAPIExplorer(api, reinwright_provider)
        report = await explorer.explore(
            "Probe edge cases on /orders pagination parameters",
            allowed_methods=["GET"],
            allowed_paths=["/orders*"],
            max_requests=5,
        )
        assert report.requests_sent <= 5
        await async_harness.averify()
```

Like `AsyncAIDriver`, `AsyncAIAPIExplorer` runs `validate_no_ai_oracle` before every LLM call and supports both native async providers (`aextract` / `adecide_action`) and custom sync-only `LLMProvider`s via `asyncio.to_thread`.
