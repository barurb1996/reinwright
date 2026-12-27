# Performance, Smoke-SLA Gate & Load Delegation (`k6` & `Locust`)

Reinwright v3.0.0 draws a clean, pragmatic boundary in its performance pillar:

1. **In-Pytest Core Web Vitals & Smoke-SLA Gate (`LoadRunner` + `SLAGate`)**: Fast, deterministic regression checks inside your CI test suite (`LCP`, `CLS`, `INP`, `FCP`, `TTFB`, and lightweight concurrent HTTP smoke bursts).
2. **Full & Distributed Load Testing Delegated to `k6` and `Locust`**: Convert any captured browser or API journey directly into a secret-redacted **Grafana k6** script (`records_to_k6_script`) or **Locust** Python load file (`records_to_locust_file`).

---

## Core Web Vitals (Sync & Async)

Collect real browser Core Web Vitals and enforce deterministic budgets through `harness.invariants(...)`:

```python
# Sync
harness.invariants(max_lcp_ms=2500.0, max_cls=0.10)
vitals = harness.collect_web_vitals()

# Async (v3.0.0)
async_harness.invariants(max_lcp_ms=2500.0, max_cls=0.10)
vitals = await async_harness.collect_web_vitals()
```

---

## Lightweight In-Pytest Smoke-SLA Gate (`LoadRunner` + `SLAGate`)

`LoadRunner` is explicitly scoped in v3.0.0 as a **lightweight in-pytest smoke-SLA gate** (backed by `ThreadPoolExecutor` + `httpx.Client`) for catching latency and error-rate regressions on every pull request — **not** a distributed high-concurrency load generator.

```python
from reinwright import LoadProfile, LoadTestConfig, SLABudget

load_res = harness.run_load_test(
    config=LoadTestConfig(
        profile=LoadProfile.FIXED_ITERATIONS,
        vus=8,
        iterations=40,
    ),
    sla=SLABudget(max_p95_ms=400.0, max_error_rate=0.01),
)
assert load_res.sla_passed
```

!!! warning "Smoke-SLA Threshold Guardrail"
    Configuring `LoadTestConfig` above the recommended smoke-SLA thresholds (`SMOKE_SLA_MAX_RECOMMENDED_VUS = 50` or `SMOKE_SLA_MAX_RECOMMENDED_DURATION_S = 60.0`) emits an explicit `UserWarning` advising you to delegate sustained or high-concurrency load testing to **k6** (`records_to_k6_script(..., output_path=...)`) or **Locust** (`records_to_locust_file(..., output_path=...)`).

Compare saved `LoadTestResult` baselines in CI:

```bash
reinwright perf-compare baseline_load.json current_load.json \
  --max-p95-pct 20 --max-rps-drop-pct 20
```

---

## Delegating Full Load Tests to Grafana `k6` and `Locust`

Reuse the exact HTTP traffic captured during your browser or API tests to generate ready-to-run **k6** or **Locust** scripts — automatically skipping static assets, failed/error requests, and cross-origin third-party calls, while strictly redacting all auth headers, query secrets, and sensitive request bodies via `reinwright.redaction`.

=== "Export to Grafana k6 (`records_to_k6_script`)"

    ```python
    from pathlib import Path
    from reinwright.perf.journey_bridge import records_to_k6_script

    k6_js = records_to_k6_script(
        harness.network_records,
        vus=50,
        duration="2m",
        thresholds={
            "http_req_failed": ["rate<0.01"],
            "http_req_duration": ["p(95)<500"],
        },
        deduplicate=False,  # preserve stateful multi-step request order
    )
    Path("load/checkout_k6.js").write_text(k6_js, encoding="utf-8")
    ```

    Run with k6:
    ```bash
    API_TOKEN="$STAGING_TOKEN" k6 run load/checkout_k6.js
    ```

=== "Export to Locust (`records_to_locust_file` — New in v3.0.0)"

    ```python
    from pathlib import Path
    from reinwright.perf.journey_bridge import records_to_locust_file

    locust_py = records_to_locust_file(
        harness.network_records,
        deduplicate=False,
    )
    Path("load/locustfile.py").write_text(locust_py, encoding="utf-8")
    ```

    Run with Locust:
    ```bash
    LOCUST_AUTH_TOKEN="$STAGING_TOKEN" locust -f load/locustfile.py --headless -u 100 -r 10 -t 5m
    ```

Both exporters replace sensitive `Authorization` / `X-API-Key` headers with environment-variable lookups (`__ENV.API_TOKEN` / `__ENV.API_BASIC_AUTH` in k6; `os.environ.get(...)` in Locust) so exported load scripts can be committed safely to Git.
