# API Testing Frameworks Benchmark (S10): Reinwright `v1.5.0` vs REST Assured vs Karate DSL vs Playwright API vs Schemathesis vs `pytest + httpx`

> **Live Head-to-Head Benchmark (`N=3` repetitions, `$0.00` LLM cost, `0` browser launches)**  
> **Measured On:** Reinwright `v1.5.0` *(current release: `v3.1.0`; API benchmark data preserved from `v1.5.0` live runs)*  
> **Date:** 2026-12-15 | **Identical Environment Across All 7 Contenders:** Linux WSL2 (`x86_64`), Python `3.12.3`, OpenJDK `21.0.13.1 LTS` (Eclipse Temurin), Apache Maven `3.9.9` (offline `-o` mode after cache warm-up), Playwright `APIRequestContext`, Schemathesis `4.36.1`, REST Assured `5.5.0`, Karate DSL `1.5.1`, Reinwright `1.5.0`  
> **Interactive Dashboard:** [https://barurb1996.github.io/reinwright/benchmarks/](https://barurb1996.github.io/reinwright/benchmarks/)  
> **Raw Measurements:** [benchmarks/results/api_frameworks_h2h.json](results/api_frameworks_h2h.json)  
> **Shared Target Service:** [benchmarks/api_frameworks/target_server.py](api_frameworks/target_server.py)

---

## 1. Methodology & Scope: Out-of-the-Box Zero-Trust Gates vs Manual Boilerplate

All 7 configurations were executed live against the **exact same Orders & Payments backend** (live HTTP loopback server + identical ASGI domain class, SQLite database with asynchronous background persistence, and a live OpenAPI 3.0.3 schema served at `GET /openapi.json`) in two modes:

- **`clean` mode (Ground Truth: `PASS`):** All 7 configurations passed **100% (`3/3`, `0%` flakiness, exit code `0`)**.
- **`buggy` mode (Ground Truth: `FAIL`):** Injects **5 subtle, realistic production defects simultaneously** — classes of regressions that routinely slip past standard happy-path API tests:
  1. **`bola_idor` (OWASP API #1):** `GET /orders/ord-100` returns `200 OK` (Alice's order) to `user_b` instead of `403 Forbidden`.
  2. **`fuzz_5xx_traceback`:** `POST /orders` with negative or `null` `amount_cents` crashes with `HTTP 500` and leaks a full Python `Traceback (most recent call last)`.
  3. **`idempotency_race`:** Missing concurrency locking in `POST /payments` allows 5 concurrent requests with the same `Idempotency-Key` to create **5 duplicate payment IDs (`pay-1..pay-5`)** — while two sequential retries still pass.
  4. **`breaking_schema_drift`:** `GET /orders/ord-100` silently drops the required `currency` field from the JSON response.
  5. **`async_db_corruption`:** `POST /orders` optimistically returns `201 {"status": "paid"}`, while the asynchronous background worker persists `status = "failed_settlement"` into SQLite.

> **Fairness & Transparent Scope Disclosure:**
> - **What is actually being compared:** This benchmark compares **built-in, out-of-the-box Zero-Trust gates** (Reinwright's `expect_auth_matrix`, `fuzz_openapi`, `expect_idempotent`, `expect_schema_snapshot`, `expect_sql_row`, Schemathesis's automatic OpenAPI fuzzer, and Karate's idiomatic inline `match response ==`) against **minimal happy-path baseline suites** (`status == 200`, basic `401` unauthenticated check, and sequential idempotency retry — 57–88 LOC) in general-purpose HTTP clients (`REST Assured`, `Playwright APIRequestContext`, and `pytest + httpx`).
> - **Every HTTP client CAN catch all 5 defects with custom code:** Standard HTTP clients only enforce assertions you explicitly write. Catching all 5 defect classes in `pytest + httpx`, `Playwright API`, `REST Assured`, or `Karate DSL` is completely achievable by writing manual multi-role authorization fixtures, negative/boundary test generators or JSON-Schema/OpenAPI validators, `ThreadPoolExecutor`/`ExecutorService` concurrency barriers, and SQLite/JDBC polling helpers. The value measured here is **built-in Zero-Trust coverage without assembling external libraries or custom boilerplate**, alongside wall-clock execution speed and a 1:1 runtime footprint breakdown.
> - **Build warm-up:** Both Maven suites (`REST Assured` and `Karate`) were pre-compiled and warmed (`test-compile` + `surefire-junit-platform`) before timing and executed strictly offline (`mvn -o surefire:test`) so timings reflect real execution rather than Maven Central downloads.

---

## 2. Master Live Benchmark Results (`N=3`, Linux/WSL2)

| Contender | LOC (test / config) | Clean Duration (wall / inner) | Built-In Gates vs Manual Boilerplate (5 Defects) | Native SARIF 2.1.0 / Secret Redaction |
| :--- | :---: | :---: | :--- | :---: |
| **Reinwright `v1.5.0` (In-Process ASGI)** | `186` / `0` *(all 5 gates)* | **`840.3 ms`** wall · **`112.5 ms` in-test** | **`5/5` built-in Zero-Trust gates** | **`6` findings / `4` rules**, `0` leaked tokens ✅ |
| **Reinwright `v1.5.0` (Live HTTP)** | `186` / `0` *(all 5 gates)* | **`874.1 ms`** wall · **`131.4 ms` in-test** | **`5/5` built-in Zero-Trust gates** | **`6` findings / `4` rules**, `0` leaked tokens ✅ |
| **Schemathesis `4.36.1`** | `1` CLI / `0` | `2,251.2 ms` wall (`248` cases) | **`2/5` built-in** (Fuzz 500 + Schema Drift); 3 require separate tests | CLI output (no native SARIF) |
| **Karate DSL `1.5.1`** | `68` (`58` `.feature` + `10` Java) / `42` `pom.xml` | `5,331.7 ms` wall · `2,678.0 ms` JUnit | **`1/5` built-in** (inline `match` caught Schema Drift); 4 require custom code | HTML / Cucumber JSON (no native SARIF) |
| **REST Assured `5.5.0`** | `88` Java / `46` `pom.xml` | `4,180.2 ms` wall · `2,011.0 ms` JUnit | **Manual boilerplate required** *(happy-path baseline suite)* | JUnit XML (custom plugins/code for SARIF) |
| **Playwright `APIRequestContext`** | `61` / `0` | `816.3 ms` wall | **Manual boilerplate required** *(happy-path baseline suite)* | Custom code required |
| **`pytest + httpx`** | `57` / `0` | **`470.7 ms`** wall | **Manual boilerplate required** *(happy-path baseline suite)* | Custom code / plugins required |

---

## 3. Honest 1:1 Dependency & Binary Runtime Footprint

To avoid apples-to-oranges comparisons (such as comparing direct dependencies of one tool against transitive packages of another, or omitting bundled non-Python binaries), every contender is listed below across all three footprint dimensions:

| Contender | Direct Runtime Deps | Total Transitive Packages / JARs (1:1 w/ Test Runner) | Non-Python / Binary Runtime Footprint |
| :--- | :---: | :---: | :--- |
| **Reinwright `v3.1.0` Core** *(current)* | **2** (`pydantic`, `httpx`; optional `[web]`, `[a11y]`, `[openapi]`/`[contracts]`, `[mcp]`) | **11** transitive runtime Python dists (**16** w/ `pytest`) | **`0` binary runtimes in core** — Playwright & Pillow moved to optional `reinwright[web]` (`~52–155 MB` Node driver + optional Chromium only if `[web]` is installed). |
| **Reinwright `v1.5.0`** *(measured above)* | **4** (`playwright`, `pydantic`, `httpx`, `pillow`; optional `pyyaml`) | **14** transitive runtime Python dists (**19** w/ `pytest`) | **Playwright Node.js driver on disk** (`~52–155 MB` depending on OS; **`0` Node / `0` browser processes launched in API mode** via lazy imports). |
| **`pytest + httpx`** | **2** (`pytest`, `httpx`) | **12** transitive Python dists | **`0` binary runtimes** — pure Python + stdlib (`~2–3 MB` total on disk). Lightest overall API stack. |
| **Playwright `APIRequestContext`** | **2** (`playwright`, `pytest`) | **7** transitive Python dists (`2` without `pytest`) | **Playwright Node.js driver** (`~52–155 MB`, **spawned** for API requests; requires `libatomic.so.1` on Linux). Optional Chromium (`~210–630 MB`) for UI tests. |
| **Schemathesis `4.36.1`** | **1** CLI package | **28** transitive Python dists (Hypothesis + Rust `jsonschema-rs`) | **`0` JVM / `0` Node / `0` Browser** (includes compiled Rust `jsonschema-rs` wheel). |
| **REST Assured `5.5.0`** | **2** Maven coords (REST Assured + JUnit 5) | **23** transitive Maven JARs | **OpenJDK 21 JVM** (`~200–350 MB`) + Maven/Gradle. |
| **Karate DSL `1.5.1`** | **1** Maven coord (`karate-junit5`) | **89** transitive Maven JARs | **OpenJDK 21 JVM** (`~200–350 MB`) + Maven/Gradle. |

### Key Measured Takeaways
1. **Speed vs JVM Stacks (REST Assured & Karate):** Reinwright `v1.5.0` runs all 5 built-in Zero-Trust gates (4-role BOLA matrix + OpenAPI fuzzer + 5-way synchronized race barrier + schema snapshot diff + SQLite eventual-consistency polling + SARIF 2.1.0 & HTML5 generation) in **`112.5 ms` in-test (`840 ms` wall)** via In-Process ASGI and **`131.4 ms` in-test (`874 ms` wall)** over live HTTP — **`4.8x` faster wall-clock than REST Assured (`4,180 ms`)** and **`6.1x` faster than Karate DSL (`5,332 ms`)**, with **`15x`–`24x` faster inner test execution** (`112–131 ms` vs `2,011–2,678 ms` in JUnit/JVM). Plain `pytest + httpx` (`471 ms` wall, `~2–3 MB` disk) remains the fastest and lightest minimal HTTP baseline.
2. **Built-In Coverage vs Boilerplate:**
   - Standard happy-path suites in `pytest + httpx`, `Playwright APIRequestContext`, and `REST Assured` only assert the checks explicitly written by the author — catching these 5 defect classes requires adding custom multi-role authorization checks, schema validators/fuzzers, concurrency barriers, and DB polling code.
   - **Karate DSL** natively caught **Bug #4 (Breaking Schema Drift: missing `currency`)** via its idiomatic `match response == { ... }` assertion (`1/5` built-in); the other 4 require extra `.feature` scenarios or Java interop.
   - **Schemathesis `4.36.1`** natively caught **Bug #2 (`ST101` HTTP 500 + Traceback)** and **Bug #4 (`ST108` Response violates schema)** across 194 generated test cases (`2/5` built-in); BOLA matrices, concurrency races, and DB state polling are outside OpenAPI fuzzing scope.
   - **Reinwright `v1.5.0`** caught all **`5/5` defects** deterministically across `3/3` runs (`0%` flakiness) using built-in gates and emitted **6 SARIF 2.1.0 findings** across 4 rule IDs (`security/bola-idor-access-violation`, `security/openapi-fuzz-5xx`, `security/openapi-fuzz-stack-trace`, `contract/schema_drift`) with **zero leaked Bearer tokens**.
3. **Runtime Process Isolation in API Tests:** On a minimal Linux/WSL2 environment, `Playwright APIRequestContext` failed on startup with `libatomic.so.1: cannot open shared object file` because Playwright launches its bundled Node.js driver subprocess even for API-only calls. In `v1.5.0` (measured), Reinwright kept `playwright` lazy so API tests never spawned it (`PLAYWRIGHT_BROWSERS_PATH=/nonexistent`); as of `v2.0.0` (and in current `v3.1.0`), `playwright` and `pillow` live in the optional `reinwright[web]` extra so core `pip install reinwright` installs zero Node.js or browser binaries.

---

## 4. Defect-by-Defect Out-of-the-Box Gate Matrix (`buggy` mode)

*Legend: **Built-in** = caught automatically by a native gate/feature in the benchmark suite; **Manual code** = achievable in that tool, but requires writing custom test logic, fixtures, or integrating external libraries.*

| Injected Production Defect | Reinwright `v1.5.0` | Schemathesis `4.36.1` | Karate DSL `1.5.1` | REST Assured `5.5.0` | Playwright API | `pytest + httpx` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **#1 BOLA / IDOR (`user_b` reads `user_a`'s order)** | ✅ Built-in (`expect_auth_matrix` + SARIF) | Manual code / other tool | Manual code | Manual code | Manual code | Manual code |
| **#2 Fuzz HTTP 500 + Python Traceback (`POST /orders`)** | ✅ Built-in (`fuzz_openapi` + SARIF) | ✅ Built-in (`ST101`) | Manual code | Manual code | Manual code | Manual code |
| **#3 5-Way Concurrency / Idempotency Race (`POST /payments`)** | ✅ Built-in (`expect_idempotent` + `Barrier`) | Manual code / other tool | Manual code | Manual code (`ExecutorService`) | Manual code | Manual code (`ThreadPoolExecutor`) |
| **#4 Breaking Schema Drift (dropped `currency` field)** | ✅ Built-in (`expect_schema_snapshot` + SARIF) | ✅ Built-in (`ST108`) | ✅ Built-in (`match response ==`) | Manual code (JSON Schema / OpenAPI plugin) | Manual code (Zod / Pydantic) | Manual code (Pydantic / JSON Schema) |
| **#5 Async Silent DB Corruption (`SQLite` after `50 ms`)** | ✅ Built-in (`expect_sql_row(timeout_s=2.0)`) | Manual code / other tool | Manual code (Java interop) | Manual code (JDBC + Awaitility) | Manual code | Manual code (`sqlite3` polling) |
| **Built-In Gates vs Manual Boilerplate** | **`5 / 5` built-in** | **`2 / 5` built-in** | **`1 / 5` built-in** | *Manual boilerplate* | *Manual boilerplate* | *Manual boilerplate* |

---

## 5. Full Capability & Architecture Matrix

| Capability / Dimension | Reinwright `v1.5.0` | REST Assured `5.5.0` | Karate DSL `1.5.1` | Playwright API | `pytest + httpx` | Schemathesis `4.36.1` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Language / Ecosystem** | Python (`pytest`) | Java / Kotlin / Groovy (JVM) | Gherkin DSL + JS/Java (JVM) | TS / JS / Python / .NET / Java | Python (`pytest`) | Python CLI / `pytest` |
| **Packages / Binary Runtime** | `v3.1.0` core: `2` direct / `11` runtime (`16` w/ `pytest`, `0` Node/browser); `v1.5.0` measured: `4` direct / `14` runtime | OpenJDK 21 JVM + `23` JARs | OpenJDK 21 JVM + `89` JARs | `2` direct / `7` transitive + Node.js driver (launched) | `2` direct / `12` transitive (`0` binary drivers) | `28` transitive Python pkgs (+ Rust `jsonschema`) |
| **In-Process Testing (No TCP Port)** | ✅ **ASGI & WSGI** (`from_asgi`/`from_wsgi`) | ✅ (Spring `MockMvc` only) | ❌ (HTTP required) | ❌ (HTTP required) | ✅ (`ASGITransport`/`WSGITransport`) | ✅ (`--app` ASGI/WSGI) |
| **OWASP API #1 BOLA / IDOR Matrix** | ✅ **Built-in** (`expect_auth_matrix`) | Manual code | Manual code | Manual code | Manual code | Out of scope |
| **Deterministic OpenAPI Fuzzer (`$0.00`)** | ✅ **Built-in** (`fuzz_openapi`, seeded) | Manual / external | Manual / external | Manual / external | Manual / external | ✅ **Deepest** (Hypothesis + Stateful) |
| **Concurrency / Idempotency Race Probe** | ✅ **Built-in** (`expect_idempotent` + `Barrier`) | Manual (`ExecutorService`) | ⚠️ (Gatling perf, no 1-line race probe) | Manual code | Manual (`ThreadPoolExecutor`) | Out of scope |
| **Traffic Schema Snapshot & CLI `api-diff`** | ✅ **Built-in** (`--reinwright-update-contracts`, `api-diff`) | Manual / external | ⚠️ (inline `match`, no snapshot diff CLI) | Manual / external | Manual / external | Out of scope |
| **OpenAPI 3.0/3.1 Contracts** | ✅ **Built-in** (`jsonschema` Draft 2020-12 via `[openapi]`, `verify-contract`) | ⚠️ (external Atlassian validator) | ⚠️ (OpenAPI in Enterprise/plugin) | Manual / external | Manual / external | ✅ (OpenAPI + GraphQL + gRPC) |
| **SQL / Webhook Polling Oracles** | ✅ **Built-in** (`expect_sql_row` + `capture_webhooks` w/ `timeout_s`) | Manual (JDBC + Awaitility + WireMock) | ⚠️ (Java interop) | Manual code | Manual (`sqlite3` + local server) | Out of scope |
| **Upstream Chaos Mock Server** | ✅ **Built-in stdlib** (`UpstreamMockServer`: 503/timeout/jitter/429/malformed) | External (WireMock / Toxiproxy) | ✅ **Built-in** (Karate Mock Server) | ⚠️ (browser `page.route` only) | Manual / `respx` | Out of scope |
| **Load Testing + SLA Budgets** | ✅ **Built-in** (`LoadRunner` + `SLAGate` + `perf-compare`) | External (JMeter/Gatling) | ✅ (Gatling integration) | External | External (`locust`/`k6`) | Out of scope |
| **Automatic Secret Redaction** | ✅ **On by default** (headers, reports, SARIF) | ⚠️ (manual `BlacklistHeader`) | Manual config | Manual code | Manual code | ✅ (masks `Authorization` in CLI) |
| **Native SARIF 2.1.0 (GitHub Security)** | ✅ **Built-in** (`--reinwright-sarif`) | External / custom | External / custom | External / custom | External / custom | External / custom |
| **Unified API + UI E2E + A11y + CWV** | ✅ **Full 6-pillar platform** (+ AI Self-Healing) | API only | ⚠️ (limited UI) | ✅ (UI + basic API) | API only | OpenAPI/GraphQL/gRPC only |

---

## 6. Honest Guidance: When to Choose Each Framework

No single tool is optimal for every organization. Based on our live benchmark runs:

- **Choose REST Assured (`5.5.0`)** if you are a pure Java / Spring Boot shop that values fluent `given/when/then` syntax, tight Spring `MockMvc` integration, and XML/SOAP/XPath assertions — accepting JVM startup overhead (`4.18s` wall / `2.01s` JUnit) and pairing it with libraries like WireMock, Awaitility, Pact, or Gatling for Zero-Trust coverage.
- **Choose Karate DSL (`1.5.1`)** if your QA/BDD team prefers readable Gherkin `.feature` files, concise inline `match response ==` JSON schema validation (catching Breaking Schema Drift out of the box), built-in mock servers, and Gatling integration — accepting its larger JVM footprint (`89` JARs, `5.33s` wall).
- **Choose Schemathesis (`4.36.1`)** when you want the deepest specialist property-based OpenAPI / GraphQL / gRPC fuzzer powered by Hypothesis shrinking and stateful API link generation (`248` cases in `0.27s` inner / `2.25s` wall), paired with another suite for business logic, authorization matrices, concurrency races, and backend state oracles.
- **Choose Playwright `APIRequestContext`** for quick test-data seeding inside an existing Playwright UI suite, rather than as a standalone Zero-Trust API platform (note its Node.js driver + OS library dependency even for API-only runs).
- **Choose `pytest + httpx`** for the fastest, smallest pure-Python API suite (`471 ms` wall, 2 direct / 12 transitive packages, `~2–3 MB` total, zero binary drivers) when you prefer writing your own custom fixtures and validators rather than installing a full testing platform.
- **Choose Reinwright (`v1.5.0` measured / `v3.1.0` current)** when you want **built-in Zero-Trust API gates** (BOLA matrix, seeded OpenAPI fuzzing, synchronized concurrency barrier, traffic schema snapshot diff, SQL/webhook polling, upstream chaos, and native SARIF 2.1.0 / HTML5 reports) running sub-second in-process ASGI/WSGI or live HTTP at `$0.00` with just **2 core dependencies (`pydantic`, `httpx`) and zero Playwright/Node binaries** in `v3.1.0` core — plus opt-in `reinwright[web]` / `[a11y]` / `[openapi]` / `[mcp]` extras when you need Drop-In Playwright, self-healing UI/Mobile E2E, `axe-core`, or MCP verification gates.

---

## 7. Reproducing This Benchmark

```bash
# Run all 7 contenders live (N=3, $0.00 LLM, 0 browsers) on Linux/WSL2:
uv run --no-project --with-editable . --with pytest --with pyyaml \
  python benchmarks/api_frameworks/run_benchmark.py
```

All contender suites live under [benchmarks/api_frameworks/](api_frameworks/), and raw measured results are committed in [benchmarks/results/api_frameworks_h2h.json](results/api_frameworks_h2h.json).
