# Starter: FastAPI / Async ASGI Zero-Trust Testing

Test any FastAPI, Starlette, or raw ASGI 3.0 backend in-process with **native async parity**, **0 browser launches**, **2 core dependencies** (`pydantic`, `httpx`), and **`$0.00` LLM cost**.

## What This Starter Demonstrates

- `AsyncReinwrightAPIClient.from_asgi(app)` with full ASGI 3.0 `lifespan.startup` / `lifespan.shutdown`.
- `AsyncAssertionHarness` wired via `harness.attach_async_api(api)` enforcing `no_5xx=True` and `no_secret_leaks=True`.
- Declarative network expectations (`harness.expect_network(...)`), fluent Pydantic schema checks (`expect_schema(OrderResponse)`), cross-tenant authorization verification, automatic `Authorization` header redaction, and native async SSE streaming (`api.stream_sse(...)`).

## Run Offline

```bash
pip install reinwright pytest
pytest examples/starters/fastapi_async_zero_trust/test_api_zero_trust.py -v
```

> **Using FastAPI or `pytest-asyncio`?** Replace `create_app()` with your own `FastAPI()` instance (`AsyncReinwrightAPIClient.from_asgi(fastapi_app)`), and mark `async def test_*` with `@pytest.mark.asyncio` if you have `pytest-asyncio` installed. In Reinwright v3.0.0, `AsyncAssertionHarness` also provides full `await harness.expect_auth_matrix(...)`, `await harness.expect_idempotent(...)`, `await harness.fuzz_openapi(...)`, and `await harness.expect_sql_row(...)` (SQLAlchemy async / `asyncpg` / `psycopg`).
