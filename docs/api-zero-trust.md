# Zero-Trust API, Chaos & Backend State Oracles

Reinwright's API pillar runs with **zero Playwright and zero browser binaries** using only the 2 core dependencies (`pydantic`, `httpx`). Both `ReinwrightAPIClient` (sync) and `AsyncReinwrightAPIClient` (async) share a unified option model (`follow_redirects`, `attach_observer`, `detach_observer`, and post-core `redactor`) with strict **Pydantic v2** schema validation.

---

## In-Process ASGI / WSGI & Live HTTP

Test FastAPI, Starlette, Flask, Django, or raw ASGI/WSGI services in-process with full ASGI 3.0 lifespan support — or point at any live HTTP/GraphQL endpoint:

=== "Async ASGI (`AsyncReinwrightAPIClient.from_asgi`)"

    ```python
    import pytest
    from reinwright import AsyncAssertionHarness, AsyncReinwrightAPIClient
    from reinwright.api import bearer_auth

    @pytest.mark.asyncio
    async def test_orders_asgi(fastapi_app):
        async with (
            AsyncAssertionHarness(test_name="test_orders_asgi") as harness,
            AsyncReinwrightAPIClient.from_asgi(fastapi_app) as api,
        ):
            harness.attach_async_api(api)
            harness.invariants(no_5xx=True, no_secret_leaks=True)

            resp = await api.post(
                "/orders",
                headers=bearer_auth("tok-alice"),
                json={"item": "pro", "amount_cents": 4900, "currency": "USD"},
            )
            harness.expect_api(resp, status=201, json_path=("status", "paid"))
    ```

=== "Sync ASGI / WSGI (`ReinwrightAPIClient.from_asgi` / `from_wsgi`)"

    ```python
    from reinwright import AssertionHarness, ReinwrightAPIClient
    from reinwright.api import bearer_auth

    def test_orders_sync(harness: AssertionHarness, asgi_app):
        harness.invariants(no_5xx=True, no_secret_leaks=True)
        with ReinwrightAPIClient.from_asgi(asgi_app) as api:
            api.attach_observer(
                on_network=harness.record_network,
                on_assertion=harness.record_assertion_result,
            )
            api.post(
                "/orders",
                headers=bearer_auth("tok-alice"),
                json={"item": "pro", "amount_cents": 4900, "currency": "USD"},
            ).expect_status(201)
    ```

!!! info "Two-Phase Unified Redaction"
    All secrets (`Authorization`, cookies, API keys, JWTs, query tokens, sensitive JSON fields) are automatically redacted by `reinwright.redaction` on every recorded `NetworkRecord`, report, and SARIF output, while in-memory schema validation and `no_secret_leaks=True` inspect the unredacted snapshot safely without leaking raw credentials to disk.

---

## Built-In Zero-Trust API Gates (`$0.00`, Sync & Async)

### 1. OWASP API #1 BOLA / IDOR Auth Matrix

Verify multi-role access control (`anonymous`, `user_a`, `user_b`, `admin`) and emit `CRITICAL` SARIF 2.1.0 findings (`security/bola-idor-access-violation`) without persisting tokens:

```python
from reinwright.types import AuthMatrixCase
from reinwright.api import bearer_auth

# Sync: harness.expect_auth_matrix(...)
# Async: await async_harness.expect_auth_matrix(...)
await async_harness.expect_auth_matrix(
    api,
    [
        AuthMatrixCase(
            method="GET",
            path="/orders/ord-100",
            expected_statuses={"anonymous": {401}, "user_a": {200}, "user_b": {403, 404}},
        )
    ],
    roles={
        "anonymous": {},
        "user_a": bearer_auth("tok-alice"),
        "user_b": bearer_auth("tok-bob"),
    },
)
```

### 2. Concurrent Idempotency & Race-Condition Probe

Synchronize `N` concurrent identical requests using a barrier (`threading.Barrier` in sync, `asyncio.gather` + `asyncio.Barrier` in async) to catch unlocked double-charges and duplicate resource IDs:

```python
# Sync: harness.expect_idempotent(...)
# Async: await async_harness.expect_idempotent(...)
await async_harness.expect_idempotent(
    api,
    "POST",
    "/payments",
    concurrency=5,
    json_body={"amount_cents": 4900},
    idempotency_key="idem-ord-100",
)
```

### 3. Strict Pydantic v2 Schema Validation

In `v4.0.0`, the separate `contracts/` OpenAPI pillar (`[openapi]`/`[contracts]` extras, `fuzz_openapi`, `expect_openapi_conformance`, `verify-contract`, `api-diff`) was removed in favor of deterministic **Pydantic v2** response & webhook validation (`expect_network`, `expect_api`, `expect_webhook`, `ai.read`).

---

## Modern `SQLOracle` (v3.0.0+ — Zero New Core Deps)

Reinwright's `SQLOracle` supports modern Python database libraries purely via **duck-typing / structural protocols** (zero `sqlalchemy`, `asyncpg`, or `psycopg` dependencies added to core). As of `v3.1.0`, polling retries never silently roll back a caller's uncommitted transaction by default (`rollback_on_retry=False`; pass `rollback_on_retry=True` to opt in):

| Handle Type | Sync (`harness.expect_sql_row` / `SQLOracle.expect_row`) | Async (`await async_harness.expect_sql_row` / `SQLOracle.aexpect_row`) |
| :--- | :---: | :---: |
| SQLite file path (`Path` / `str`, read-only URI) | Supported | Supported (offloaded cleanly via `asyncio.to_thread`) |
| `sqlite3.Connection` & DB-API 2.0 connections | Supported | Supported |
| **SQLAlchemy Sync** (`Engine`, `Connection`, `Session`) | Supported | Supported |
| **SQLAlchemy Async** (`AsyncEngine`, `AsyncConnection`, `AsyncSession`) | — | Native `await` (`async with engine.connect()`, `exec_driver_sql`/`execute`, opt-in `rollback_on_retry=True`) |
| **`asyncpg`** (`Connection` & `Pool`) | — | Native `await` (`pool.acquire()` + `conn.fetch(...)`) |
| **`psycopg` v3** (sync `Connection` & `AsyncConnection`) | Supported | Native `await` (`async with conn.cursor()`, opt-in `rollback_on_retry=True`) |

```python
# Works with SQLite path, SQLAlchemy AsyncSession/AsyncEngine, asyncpg pool, or psycopg AsyncConnection
await async_harness.expect_sql_row(
    async_session,
    "SELECT status, amount_cents FROM orders WHERE id = :id",
    {"id": order_id},
    expected={"status": "paid", "amount_cents": 4900},
    timeout_s=2.0,
    poll_interval_ms=50,
)
```

---

## Outbound Webhooks & Upstream Chaos

Verify real outbound webhooks (with constant-time HMAC validation via `WebhookCall.verify_hmac()` and automatic secret-header redaction) and simulate flaky downstream HTTP dependencies using stdlib `UpstreamMockServer`:

```python
import pytest
from pydantic import BaseModel

class OrderWebhook(BaseModel):
    event: str
    order_id: str

@pytest.mark.asyncio
async def test_upstream_chaos_and_webhooks(async_harness):
    async with (
        async_harness.mock_upstream(profile="flaky_503", seed=7, failure_rate=0.5) as up,
        async_harness.capture_webhooks() as wh,
    ):
        up.route("POST", "/charges", status=200, json_body={"id": "chg_1"})
        # Drive your service pointed at up.url and wh.url...
        await wh.aexpect_webhook("/hooks/orders", method="POST", schema=OrderWebhook, timeout_s=2.0)
```
