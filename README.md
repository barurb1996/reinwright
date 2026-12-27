# Reinwright

**Zero-Trust AI Testing Platform for Python — *"AI Drives & Probes, Human Judges."***

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![Version 2.3.0](https://img.shields.io/badge/version-2.3.0-0A9EDC)](https://github.com/barurb1996/reinwright)
[![Docs & Benchmarks](https://img.shields.io/badge/docs%20%26%20benchmarks-GitHub%20Pages-10B981)](https://barurb1996.github.io/reinwright/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![CI](https://github.com/barurb1996/reinwright/actions/workflows/ci.yml/badge.svg)](https://github.com/barurb1996/reinwright/actions/workflows/ci.yml)
[![Pytest Plugin](https://img.shields.io/badge/pytest-plugin-0A9EDC?logo=pytest&logoColor=white)](https://docs.pytest.org/)

> **AI drives the UI and probes APIs so you never write brittle selectors or boilerplate.**
> **Deterministic Python code, runtime invariants, contracts, SLAs, and security/a11y guardrails render every PASS/FAIL verdict.**

---

## The Manifesto: "AI Drives & Probes, Human Judges"

Automated testing is trapped between two bad options:

1. **Traditional selector-driven tests (CSS / XPath / brittle locators)** break whenever a class name changes or a component wrapper shifts, forcing teams to maintain test plumbing instead of shipping features.
2. **"AI-everything" tools (`aiAssert`, `aiVerify`, LLM-as-a-judge)** invite **silent false positives**: an LLM happily reports *"Checkout looks successful!"* while a `500 Internal Server Error` fired in the background, an uncaught `TypeError` crashed analytics, an API response broke its schema, or a secret key leaked into `localStorage`.

**Reinwright v2.3.0 enforces a strict Zero-Trust separation of powers across 6 modular pillars — lightweight 2-dep core (`pydantic`, `httpx`) + optional extras, a stable `ReinwrightPlugin` extension API (with native Android/iOS extracted to standalone `reinwright-mobile`), MCP v2 (4 core tools + warm Chromium pool + `verify_flow` progress notifications), streaming `evidence.jsonl` & external `assets/` HTML5 reporting (`--single-file`), modular `harness/plugin/` and `harness/cli/`, locator-first Playwright execution & Grounding v2, fail-closed zero-plaintext replay cache & unified redaction, native async + `--reinwright-zero-trust`, `reinwright eject`, `axe-core` WCAG, Draft 2020-12 `jsonschema` OpenAPI, and PEP 561 typing ([v1 → v2 Migration Guide](MIGRATION.md)):**

- **Untrusted AI Actuators & Probes (`ai`, `ai_api`)**:
  - `ai.achieve(goal)` drives the browser via Set-of-Mark visual + DOM grounding (Shadow DOM, iframes, Replay Cache, Self-Healing).
  - `ai.read(prompt, schema)` acts strictly as a typed data sensor validated by Pydantic v2 `TypeAdapter`.
  - `ai_api.explore(goal, ...)` proposes API probes strictly inside deterministic `allowed_methods`, `allowed_paths`, and `max_requests` bounds.
  - **Zero-Trust AI Oracle Guard (`oracle_guard.py`)**: Actively blocks prohibited pass/fail verdict prompts (English & Polish) and bare `bool` / verdict-bool Pydantic schemas across `ai.read()`, `ai.achieve()`, and `ai_api.explore()` **before any LLM call (`$0.00`)** via `--reinwright-oracle-guard=strict|warn|off` (default: `strict`), recording `OracleGuardEvent`s to SARIF (`zero-trust/prohibited-ai-oracle`) and HTML5 reports.
  - **There is deliberately NO `ai.assert_that()`, `ai.verify()`, `ai.ai_assert()`, or `judge()` anywhere in `core/` or `api/`.**
- **Deterministic Human Oracle (`harness`)**:
  - Observes browser and API runtime directly (HTTP traffic, GraphQL errors, WebSocket frames, `console.error`, uncaught `pageerror`, URL, cookies, `localStorage`, DOM text).
  - Enforces `jsonschema` (Draft 2020-12) OpenAPI 3.0/3.1 conformance, traffic schema snapshots & drift detection, pixel-level Visual Regression Diffs, Core Web Vitals, concurrent HTTP Load SLA budgets & k6 export (`records_to_k6_script()`), `axe-core` WCAG 2.0/2.1/2.2 accessibility audits (`reinwright[a11y]` / `reinwright[web]`), and Security/Secret-Leak hygiene.
  - Automatically runs Zero-Trust verification at `pytest` teardown so forgetting `harness.verify()` can never create a silent pass.
- **Audit-Grade Offline Reporting & Streaming Persistence**:
  - Incremental per-test **`evidence.jsonl`** (and per-worker JSONL shards) flushed immediately on teardown to keep RAM flat on large suites, alongside full backward compatibility with `evidence.json`.
  - **HTML5 v2 Evidence Report** with scalable external `assets/` directory mode (`.webp`/`.jpg`, auto-enabled for large suites, zero base64 duplication) plus **`--single-file`** for self-contained single-file output, 7 dynamic tabs, inline SVG Network Waterfall & Latency Percentile charts, zero external CDNs, full XSS escaping, and redacted secret evidence.
  - Native **JUnit XML**, **SARIF 2.1.0** (for GitHub Security / Code Scanning), **`pytest-xdist`** parallel worker evidence merging, and plugin-contributed HTML/SARIF sections.

---

## Benchmarks: Out-of-the-Box Zero-Trust Gates vs Standard Baselines

### E2E & AI Benchmarks (`S1–S8`, Measured on Reinwright `v1.4.0`)

Live benchmark against public web apps (`saucedemo.com`, `the-internet.herokuapp.com`, `jsonplaceholder.typicode.com`) with locked model `anthropic/claude-haiku-4-5-20251001` (`temperature=0.0`, identical viewport/timeouts). Full methodology, artifacts, and `v1.0.0 -> v1.2.0 -> v1.4.0` deltas are published in [`benchmarks/BENCHMARK_REPORT.md`](benchmarks/BENCHMARK_REPORT.md).

> **Methodology Note:** The `Playwright (Standard baseline)` column reflects standard happy-path UI scripts *without* custom global `page.on("response" / "pageerror" / "console")` hooks. You can catch silent HTTP 500s and uncaught JS errors in plain Playwright by writing your own listener fixtures (~33 LOC in S8), or by dropping in `harness.attach(page)` in 1 line (`+1.5 ms` overhead, `$0.00`).

| Metric | Playwright *(baseline w/o custom hooks)* | Pure-AI (LLM-as-Judge) | Reinwright `v1.2.0` | **Reinwright `v1.4.0`** |
| :--- | :---: | :---: | :---: | :---: |
| **Overall Ground Truth Accuracy** | `57.1%` (`12/21`) | `57.1%` (`8/14`) | `89.5%` (`17/19`) | **`100.0%` (`19/19`: `13 TP + 6 TN`)** |
| **Silent False Positives in S2 (HTTP 500, JS `pageerror`, `error_user`)** | `66.7%` (`6/9` missed w/o custom listeners) | `33.3%` (`2/6 FP`) | `0.0%` (`0/6 FP`) | **`0.0%` (`0/6 FP`, built-in invariants)** |
| **S3 Self-Healing (DOM Mutation, unmodified S1 code)** | `0/3` (`0%`) | `2/2` (`100%`, `45.68s`) | `0/2` (`0%`, `RW-11`) | **`2/2` (`100%`, `34.13s` / `29.10s` ev., `14` LLM)** |
| **S1 Checkout — Cold (`record`)** | `2.74s` / `0` LLM / `18` sel. | `33.44s` / `11` LLM / `$0.0349` | `22.53s` / `8` LLM / `$0.0397` | **`25.45s` (`19.48s` ev.) / `8` LLM / `$0.0367` (`-7.6%`) / `0` sel.** |
| **S1 Checkout — Warm (`replay`)** | `2.74s` / `$0.00` | n/a | `4.94s` (`1.24s` ev.) / `0` LLM / `$0.0000` | **`6.51s` (`1.54s` ev.) / `0` LLM / `$0.0000`** |
| **S4 Shift-Left Audits (CWV + WCAG + Security)** | `3/3 PASS` (`381 LOC` manual) | `0/2 PASS` | `3/3 PASS` (`96 LOC`) | **`3/3 PASS` (`96 LOC`, 11 SARIF findings, `$0.00`)** |
| **S5 Browserless API + OpenAPI 3.0 + Load SLA** | `3/3 PASS` (`2.75s`, `204 LOC`) | `0/2 PASS` | `3/3 PASS` (`3.32s` / `0.63s` ev.) | **`3/3 PASS` (`3.32s` / `0.63s` ev., `$0.00`)** |
| **Unified 8-Test Report Size (`report.html` / `evidence.json`)** | n/a | n/a | `2.38 MiB` / `2.18 MiB` | **`2.51 MiB` (`-91.3%` vs v1.0) / `2.31 MiB` (`-89.1%`)** |

#### Extended `v1.4.0` Live Suite (`S6–S8`, `9/9 PASS`, `0` LLM Calls / `$0.00000`)

| Extended Scenario (`N=3` each) | Pass Rate | Mean Duration (wall / ev.) | LLM Cost | Verified Live Measurements |
| :--- | :---: | :---: | :---: | :--- |
| **S6 — Backend Oracles & Network Chaos** (`SQLOracle` + `WebhookCaptureServer` + `flaky_503`) | **`3/3` (`100%`)** | `4.75s` / **`918 ms`** | **`$0.00000`** | Seeded `flaky_503` injected `2/3` 503s -> retry succeeded + clean `unroute`; read-only SQLite + Pydantic webhook passed (`Authorization`/`X-Webhook-Secret` redacted); negative SQL check caught corrupted state. |
| **S7 — MCP Probe, Trace on Failure & Trends** (`reinwright mcp`, `--reinwright-trace=on-failure`, `reinwright trends`) | **`3/3` (`100%`)** | `10.55s` / **`6.76s`** | **`$0.00000`** | Live MCP `probe_url_zero_trust` on SauceDemo in **`989 ms`** (`5/5` missing headers, `8` WCAG rules, CWV); failing test saved valid **`5.7 KB` `.zip` trace** (`0` zips on pass); offline SVG [`trends_v140.html`](benchmarks/reports/reinwright/trends_v140.html) (`15.8 KB`, S1 cost `-34.2%`, S3 flakiness flagged). |
| **S8 — Drop-In Zero-Trust Overhead & Silent Bugs** (`harness.attach(page)` vs Raw Playwright) | **`3/3` (`100%`)** | `8.99s` / **`5.17s`** | **`$0.00000`** | **9 paired live runs** on SauceDemo: Raw `434.7 ms` vs Drop-In `436.1 ms` = **`+1.5 ms` (`+0.33%`) overhead**; caught `3/3` live JS `pageerror` + `3/3` silent HTTP `500` out-of-the-box (vs writing ~33 LOC of manual `page.on(...)` listeners in raw Playwright). |

#### External AI Tool Head-to-Head (`browser-use 1.0.12` vs Reinwright `v1.4.0`, `claude-haiku-4-5`)

| Scenario / Metric | **`browser-use 1.0.12`** *(65 transitive Python pkgs + Chromium via CDP, `judge=True`)* | **Reinwright `v1.4.0`** *(measured w/ 4 direct / 14 transitive; `v2.0.0` core is 2 direct / 11 transitive, Playwright in `[web]`)* |
| :--- | :---: | :---: |
| **S2b — Silent HTTP `500`** (`GT: FAIL`) | `2/2` **Silent FP** (`judge.success=True`, `25.4s`, `$0.0298`/run) | **`2/2 TN` (`0% FP`)**, deterministic `no_5xx` (`$0.00` Drop-In) |
| **S2c Stealth — Uncaught `onload` `TypeError`** (`GT: FAIL`) | `2/2` **Silent FP** (`judge.success=True`, `25.8s`, `$0.0330`/run) | **`100% TN` (`0% FP`)**, pre-load `no_page_errors` (`$0.00000`) |
| **S1 Checkout** (`max_steps=20`, `GT: PASS`) | `0/1 FN` (`97.98s`, `22` LLM, `365.8k` in tok, **`$0.1789`/run**, no replay) | **Cold:** `2/2 PASS` (`25.45s`, `8` LLM, `31.7k` in, **`$0.0367`** — **4.9x cheaper**) · **Replay:** `3/3 PASS` (**`1.54s` ev., `0` LLM, `$0.0000`**) |
| **S6–S8 Boilerplate vs Raw Playwright** (`N=3`, `$0.00`) | n/a (no SQL/Webhook/Chaos/MCP/Trends oracles) | Saves **`+177 LOC`** in S6, **`+236 LOC`** in S7 (plus native MCP/Trends/HTML-Trace), and **`+33 LOC`** for Zero-Trust hooks in S8 |

#### Backend & API Zero-Trust Comparison (`S9` & `S10`, Measured on Reinwright `v1.5.0`, `N=3`, `$0.00`, `0` Browsers Launched)

Measured live on identical Linux/WSL2 hardware against the exact same Orders & Payments HTTP/ASGI backend with 5 simultaneous production defects (`bola_idor`, `fuzz_5xx_traceback`, `idempotency_race`, `breaking_schema_drift`, `async_db_corruption`). Explore the interactive charts on **[GitHub Pages](https://barurb1996.github.io/reinwright/#api-benchmark)** or read the full report in [`benchmarks/API_FRAMEWORKS_BENCHMARK.md`](benchmarks/API_FRAMEWORKS_BENCHMARK.md) ([raw JSON](benchmarks/results/api_frameworks_h2h.json)).

> **Honest Scope — Out-of-the-Box Zero-Trust Gates vs Manual Boilerplate Required:**
> Standard HTTP testing libraries (`pytest + httpx`, `Playwright APIRequestContext`, `REST Assured`) only assert what you explicitly write. In the S9/S10 baseline suites, those contenders ran minimal happy-path checks (`status_code == 200`, basic `401` auth, sequential idempotency retry). **Catching all 5 defect classes is completely possible in `pytest + httpx`, `Playwright API`, `REST Assured`, or `Karate DSL`** by writing custom multi-role fixtures, OpenAPI/JSON-Schema validators, `ThreadPoolExecutor`/`ExecutorService` concurrency barriers, and SQLite/JDBC polling helpers. The table below compares **built-in out-of-the-box Zero-Trust gates** against what requires manual boilerplate, alongside measured execution speed and an apples-to-apples 1:1 footprint breakdown.

| Contender (`N=3`, `0` Browsers Launched, `$0.00`) | Direct / Transitive Packages (1:1 w/ Runner) | Non-Python / Binary Runtime Footprint | Clean Duration (wall / inner) | Built-In Zero-Trust Gates vs Manual Boilerplate (5 Defects) |
| :--- | :--- | :--- | :---: | :--- |
| **Reinwright `v1.5.0` (In-Process ASGI)** | `4` direct / **`14` transitive runtime** (`19` w/ `pytest`) | Playwright Node driver on disk (`~52–155 MB`, **`0` started in API mode**); Chromium optional for UI only | **`840 ms`** / **`112.5 ms` in-test** | **`5/5` built-in** (`expect_auth_matrix`, `fuzz_openapi`, `expect_idempotent`, `expect_schema_snapshot`, `expect_sql_row`) + `6` SARIF 2.1.0 |
| **Reinwright `v1.5.0` (Live HTTP)** | `4` direct / **`14` transitive runtime** (`19` w/ `pytest`) | Playwright Node driver on disk (`~52–155 MB`, **`0` started in API mode**); Chromium optional for UI only | **`874 ms`** / **`131.4 ms` in-test** | **`5/5` built-in** + `6` SARIF 2.1.0 (`0` leaked tokens) |
| **Schemathesis `4.36.1`** | `1` CLI / **`28` transitive Python pkgs** | `0` JVM / `0` Node / `0` Browser (Rust `jsonschema-rs` wheel) | `2,251 ms` (`248` cases) | **`2/5` built-in** (Fuzz 500 + Schema Drift); BOLA, race & DB polling require separate tests |
| **Karate DSL `1.5.1`** | Maven / **`89` transitive JARs** | **OpenJDK 21 JVM** (`~200–350 MB`) + Maven | `5,332 ms` / `2,678 ms` JUnit | **`1/5` built-in** (inline `match` caught Schema Drift); other 4 require custom `.feature`/Java boilerplate |
| **REST Assured `5.5.0`** | Maven / **`23` transitive JARs** | **OpenJDK 21 JVM** (`~200–350 MB`) + Maven | `4,180 ms` / `2,011 ms` JUnit | **Manual boilerplate required** (baseline happy-path suite had no built-in BOLA/fuzz/race/schema/DB gates) |
| **Playwright `APIRequestContext`** | `2` direct / **`7` transitive Python pkgs** (w/ `pytest`) | **Playwright Node.js driver** (`~52–155 MB`, **started** for API requests; needs `libatomic.so.1`) | `816 ms` | **Manual boilerplate required** (raw HTTP client; no built-in Zero-Trust gates) |
| **`pytest + httpx`** | `2` direct / **`12` transitive Python pkgs** | **`0` binary runtimes** (pure Python + stdlib, `~2–3 MB` total) | **`471 ms`** | **Manual boilerplate required** (raw HTTP client; fastest & lightest when writing your own checks) |

> **Speed & Footprint Summary:**
> - **Execution speed:** Reinwright executes all 5 built-in Zero-Trust API gates (4-role BOLA matrix, seeded OpenAPI fuzzer, 5-way concurrency barrier, schema snapshot diff, SQLite polling, and SARIF 2.1.0 export) **`4.8x` faster wall-clock than REST Assured** (`874 ms` vs `4,180 ms`) and **`6.1x` faster than Karate DSL** (`5,332 ms`) with **`0` JVM and `0` Node driver startup**. Plain `pytest + httpx` (`471 ms` wall, `~2–3 MB` disk) remains the fastest and lightest minimal HTTP baseline.
> - **Honest Footprint Disclosure:** The `v1.5.0` S10 benchmark rows above were measured when `playwright` and `pillow` were core dependencies (`4` direct / `14` transitive runtime dists; `19` with `pytest`). In `v2.x`, `pyproject.toml` declares strictly **2 core direct Python dependencies** (`pydantic`, `httpx`; **11** transitive runtime dists on Python 3.11+ POSIX, **16** with `pytest`, **0 Node.js driver / 0 Chromium binaries** for browserless API runs). Heavy runtime packages live in lazy optional extras: `[web]` (`playwright`, `pillow`, `axe-playwright-python`), `[a11y]` (`axe-playwright-python`), `[openapi]`/`[contracts]` (`jsonschema`, `pyyaml`), `[mcp]` (`mcp`), and `[all]`. Browser E2E with `[web]` adds Playwright's bundled Node.js driver (`~52–155 MB`) and Chromium (`~210–630 MB`).
> - **Honest Tool Guidance:** Pick **REST Assured** for pure Java/Spring `MockMvc` + XML/SOAP shops; **Karate DSL** for Gherkin `.feature` QA teams; **Schemathesis** for deep Hypothesis property-based OpenAPI/GraphQL/gRPC fuzzing; **Playwright API** for light data seeding inside Playwright UI suites; **`pytest + httpx`** for ultra-minimal pure-Python API suites with custom checks; and **Reinwright** when you want built-in Zero-Trust API gates, SARIF 2.1.0 reporting, and optional UI/Mobile E2E in one pytest platform.

```python
# All 5 Zero-Trust Backend & API gates in one browserless test ($0.00, 0 Chromium)
from reinwright import AssertionHarness, AuthMatrixCase, ReinwrightAPIClient
from reinwright.api.client import bearer_auth

def test_orders_api_zero_trust(harness: AssertionHarness, tmp_path):
    with harness.mock_upstream(profile="flaky_503", seed=7, failure_rate=0.5) as up:
        up.route("POST", "/charges", status=200, json_body={"id": "chg_1"})
        with ReinwrightAPIClient.from_asgi(
            build_asgi_app(db_path=tmp_path / "app.db", upstream_url=up.url),
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        ) as api:
            harness.expect_auth_matrix(api, roles={"anonymous": {}, "user_a": bearer_auth("tok-a"), "user_b": bearer_auth("tok-b")},
                                       cases=[AuthMatrixCase(method="GET", path="/orders/ord-100",
                                                             expected_statuses={"anonymous": {401}, "user_a": {200}, "user_b": {403, 404}})])
            harness.fuzz_openapi(api, "openapi.json", seed=42, headers=bearer_auth("tok-a"))
            harness.expect_idempotent(api, "POST", "/payments", concurrency=5, json_body={"amount_cents": 4900}, idempotency_key="idem-1")
            resp = api.post("/orders", json={"item": "pro", "amount_cents": 4900, "currency": "USD"}, headers=bearer_auth("tok-a")).expect_status(201)
            harness.expect_sql_row(tmp_path / "app.db", "SELECT status FROM orders WHERE id = ?", (resp.body["id"],), expected={"status": "paid"}, timeout_s=2.0)
            harness.expect_schema_snapshot("contracts/orders_snapshot.json")
```

---

## Zero-Trust AI Oracle Guard, Core vs `reinwright-mobile` Plugin Architecture

- **Active Zero-Trust AI Oracle Guard (`--reinwright-oracle-guard=strict|warn|off`, default `strict`):** Blocks pass/fail verdict prompts (EN & PL) and bare `bool` / verdict-boolean Pydantic fields in `ai.read()`, `ai.achieve()`, and `ai_api.explore()` before any snapshot, HTTP request, or LLM token is spent (`$0.00`), raising `AIOracleForbiddenError` and emitting `zero-trust/prohibited-ai-oracle` findings in SARIF 2.1.0 & HTML5 reports.
- **Lightweight Core (`reinwright`) vs Standalone Optional Plugin (`reinwright-mobile`):**
  - Core **`reinwright`** focuses strictly on Web, API, Contracts, Performance, Audits, Reporting, and MCP v2 — zero native mobile, Appium, or XML hierarchy code lives in `src/reinwright/`. **Mobile Web emulation** in Playwright (`DEVICE_PROFILES`, `PlaywrightDriver.launch(..., device="iPhone 15")`, `--reinwright-device`) stays in core.
  - Native **Android & iOS testing via Appium W3C** ships in the standalone optional package **`reinwright-mobile`** (`packages/reinwright-mobile`), integrated strictly through the public **`reinwright.plugins`** entry point group and **`ReinwrightPlugin`** protocol.
- **Extending Reinwright with `ReinwrightPlugin` (`reinwright.plugins`):**
  - Register plugins via `[project.entry-points."reinwright.plugins"]` (or programmatically via `register_plugin()` / `discover_plugins()`).
  - Extension points cover **platform drivers** (`get_driver_factories()` / `platforms`), **evidence extensions** (`collect_evidence_extensions()` stored under `TestEvidence.extensions`), **deterministic invariants** (`evaluate_invariants()`), **HTML report sections** (`render_html_sections()` via `PluginHTMLSection`), **SARIF 2.1.0 findings** (`map_sarif_results()` via `PluginSARIFEntry`), and **prompt addenda** (`prompt_addendum()`).
  - `reinwright-mobile` plugs in `"android"` and `"ios"` Appium W3C drivers, crash/ANR & mobile A11y invariants, mobile HTML/SARIF sections, and mobile action prompt addenda without touching core.

---

## New in v1.5.0: Backend & API Zero-Trust Powerhouse + First-Class Local LLM

- **In-Process ASGI & WSGI Clients (`ReinwrightAPIClient.from_asgi` / `from_wsgi`):** Test FastAPI, Starlette, Flask, Django, or raw ASGI/WSGI apps in-process with zero new core dependencies, safe nested `pytest-asyncio` execution, automatic secret redaction, optional `reinwright_asgi_app` / `reinwright_wsgi_app` fixtures, and **0 browser startups**.
- **OWASP API #1 BOLA / IDOR Auth Matrix (`harness.expect_auth_matrix`):** Deterministically probe multi-role endpoint authorization (`anonymous`, `user_a`, `user_b`, `admin`) and emit `CRITICAL` SARIF 2.1.0 findings (`security/bola-idor-access-violation`) without ever persisting raw tokens.
- **Concurrent Idempotency & Race Probe (`harness.expect_idempotent`):** Synchronize `N` concurrent identical requests with `ThreadPoolExecutor` + `threading.Barrier` to catch unlocked double-charges and duplicate resource IDs.
- **Deterministic OpenAPI 3.0/3.1 Fuzzer (`harness.fuzz_openapi`, `$0.00`):** Seeded negative & boundary fuzzing (missing required fields, nulls, type mismatches, negative/extreme numbers, 10k strings, invalid enums, SQLi/XSS canaries) catching HTTP `5xx`, stack traces, and secret leaks directly in SARIF 2.1.0.
- **Traffic Schema Snapshot Gate & `reinwright api-diff`:** Commit inferred API traffic snapshots (`--reinwright-update-contracts`), block breaking field/type/status regressions in CI via `harness.expect_schema_snapshot(...)` and `reinwright api-diff <baseline> <current> --fail-on-breaking`.
- **Eventual Consistency Polling & Backend Upstream Chaos:** Poll async SQLite/DB writes and webhooks via `timeout_s` + `poll_interval_ms`, and simulate flaky upstreams (`flaky_503`, `timeout`, `jitter`, `malformed_json`, `rate_limit_429`) in pure stdlib via `with harness.mock_upstream(...) as up:`.
- **First-Class Local LLM (`OllamaProvider` Pro):** Grammar-constrained JSON Schema `"format"` (with HTTP 400 fallback to `"json"`), multi-action `decide_actions()` form batching, Auto-JPEG vision compression, and `ollama_num_ctx=8192` / `ollama_keep_alive`.

---

## New in v1.3.0 – v1.4.0: Agent-Native Zero-Trust, State Oracles, Chaos & Trends

- **100% Self-Healing & Auto-JPEG Vision (`v1.2.1`):** Off-screen CTA grounding (`PageSnapshot.offscreen_summary`) resolved `RW-11` (`S3` jumped from `0/2` to **`2/2 PASS`**, `19/19 = 100.0%` overall accuracy), while `compress_vision_jpeg="auto"` reduced S1 prompt tokens by **8.6%** and USD cost by **7.6%** (`$0.03973 -> $0.03673`).
- **Coding-Agent MCP Server v2 (`reinwright mcp`):** Supports both the official Python `mcp` SDK (`reinwright[mcp]`) and a zero-dependency stdlib JSON-RPC 2.0 fallback transport with protocol negotiation (`2024-11-05` / `2025-03-26` / `2025-06-18`). Defaults to **4 Verification Gate tools** (`verify_url`, `verify_flow`, `diff_api_contract`, `inspect_failure`) with deprecated v1 tools behind **`--legacy-tools`**, a thread-safe **warm Chromium browser pool** with isolated per-request `BrowserContext` + crash recovery, and **`verify_flow` MCP `notifications/progress` streaming** — see [`docs/MCP_SERVER.md`](docs/MCP_SERVER.md).
- **Playwright Trace on Failure (`--reinwright-trace=on-failure`):** Automatically capture interactive `traces/<test>.zip` bundles on failing tests and surface direct links + `playwright show-trace` commands in the HTML5 Evidence Report.
- **Deterministic Backend State Oracles:** Verify real database writes via `harness.expect_sql_row(...)` (`SQLOracle`) and outbound webhooks via `with harness.capture_webhooks() as wh:` (`WebhookCaptureServer`, with automatic secret-header redaction).
- **Deterministic Network Chaos:** Inject seeded, reproducible network faults (`slow_3g`, `offline`, `flaky_503`, `jitter`) via `with harness.simulate_network(...)` without touching production code.
- **Historical Trends & Flakiness Tracker (`reinwright trends`):** Aggregate multi-run `evidence.json` histories into Markdown, JSON, or an offline HTML5/SVG dashboard with CI gates (`--fail-on-flaky`, `--max-cost-increase-pct`).

---

## The 6 Pillars of Reinwright v2.3.0

| Pillar | Package | Key Capabilities |
| :--- | :--- | :--- |
| **1. UI Pro, Grounding, Local LLM, Eject & Chaos** | `reinwright.core` | Set-of-Mark + Shadow DOM & `<iframe>` piercing, off-screen CTA grounding (`offscreen_summary`), `<select>` option grounding, **Form Action Batching** across OpenAI/Anthropic/Gemini/**Ollama**, **Auto-JPEG Vision**, **Ollama Pro**, **Turbo Replay** (`0` LLM / `$0.00` including Live-DOM `ai.read()`), **Self-Healing** (`off\|record\|replay\|heal`), **Eject-to-Playwright Compiler** (`reinwright eject`), **Network Chaos**, **Pillow Visual Diff** (`[web]`), and LLM token/cost telemetry. |
| **2. Zero-Trust API (Sync & Async), ASGI/WSGI & OWASP Probes** | `reinwright.api` | Browserless `(api, harness)` and `(async_api_client, async_harness)` fixtures (Playwright never installed/started in core), native **`AsyncReinwrightAPIClient`** (with SSE streaming), in-process **`from_asgi()` / `from_wsgi()`**, **`run_auth_matrix()` (OWASP API #1 BOLA/IDOR)**, **`run_idempotency_probe()` (concurrent race detector)**, auth redaction, fluent `APIResponse`, and bounded `AIAPIExplorer`. |
| **3. Contract Testing, Fuzzing & Snapshot Gate** | `reinwright.contracts` | **`jsonschema` (Draft 2020-12) OpenAPI 3.0 / 3.1** validator (`[openapi]` / `[contracts]`, `reinwright verify-contract`), **Deterministic OpenAPI Fuzzer (`$0.00`, 0 LLM)** catching 5xx/stack traces/secret leaks, **Traffic Schema Snapshot Gate** (`--reinwright-update-contracts`, **`reinwright api-diff --fail-on-breaking`**), **Schema Drift**, and **WebSocket / SSE** validation. |
| **4. Performance & SLA** | `reinwright.perf` | **Core Web Vitals** (`LCP`, `CLS`, `INP`, `FCP`, `TTFB`, DOM nodes, JS heap, transfer KB), native `ThreadPoolExecutor` + `httpx` **LoadRunner** (`constant_vus`, `ramp_up`, `spike`, `fixed_iterations`, `p50/p90/p95/p99`, RPS, error rate), **`SLAGate`** (`SLABudgetError`), baseline comparison (`compare_perf_baselines` + `reinwright perf-compare`), and **AI-to-Load Journey Bridge** (`records_to_load_targets` + secret-redacted **Grafana k6** export via **`records_to_k6_script()`**). |
| **5. Accessibility & Security** | `reinwright.audits` | Deterministic **`axe-core` WCAG 2.0/2.1/2.2** auditor via `axe-playwright-python` (`[a11y]` / `[web]`, 90+ rules), Security Headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, CORS), Cookie flags (`Secure`, `HttpOnly`, `SameSite`), Mixed Content (`https_only`), and **Secret / Stack-Trace Leak Scanner** (`no_secret_leaks`, always masked in `redacted_evidence`). *(Native mobile A11y lives in `reinwright-mobile`.)* |
| **6. Reporting v2, Streaming JSONL, Modular Harness & MCP v2** | `reinwright.reporter`, `reinwright.harness` | **Streaming `evidence.jsonl`** + external **`assets/`** HTML5 v2 (`.webp`/`.jpg`, `--single-file`), single-canonical-screenshot deduplication, inline SVG charts & **Playwright Trace on Failure** links, **JUnit XML**, **SARIF 2.1.0**, **`AsyncAssertionHarness`**, **Zero-Config `--reinwright-zero-trust`**, **Oracles** (`SQLOracle`, `WebhookCaptureServer`), **Stdlib `UpstreamMockServer`**, **Trends** (`reinwright trends`), **MCP v2** (`harness/mcp/` + warm Chromium pool + progress notifications), modular **`harness/plugin/`** & **`harness/cli/`**, and **`pytest-xdist` shard merging**. |

---

## Quickstart

### 1. Install Reinwright & Optional Extras

Using [`uv`](https://docs.astral.sh/uv/) (recommended):

```bash
# Browser E2E, Drop-In Playwright & Visual Diff (install [web] or [all] BEFORE playwright install!)
uv add --dev "reinwright[web]"
uv run playwright install chromium

# Or install everything (web + axe-core a11y + OpenAPI jsonschema/PyYAML + official MCP SDK)
uv add --dev "reinwright[all]"
uv run playwright install chromium

# Browserless API / ASGI / Load / Oracles core only (2 direct deps: pydantic + httpx, 0 Playwright)
uv add --dev reinwright
```

Or with `pip`:

```bash
pip install "reinwright[web]"   # or "reinwright[all]"
playwright install chromium
```

| Extra | Packages | Enables |
| :--- | :--- | :--- |
| *(core)* | `pydantic`, `httpx` | Browserless API (sync & async), ASGI/WSGI, Load/SLA, Oracles, Upstream Chaos, Trends, HTML5/JUnit/SARIF, stdlib MCP |
| `reinwright[web]` | `playwright`, `pillow`, `axe-playwright-python` | Browser E2E, Drop-In Playwright (`--reinwright-zero-trust`), Visual Diff, `axe-core` A11y, `playwright install chromium` |
| `reinwright[a11y]` | `axe-playwright-python` | Standalone `axe-core` WCAG 2.0/2.1/2.2 `audit_a11y()` (90+ rules; also included in `[web]`) |
| `reinwright[openapi]` / `reinwright[contracts]` | `jsonschema`, `pyyaml` | JSON Schema Draft 2020-12 OpenAPI 3.0/3.1 contract validation & YAML spec loading |
| `reinwright[mcp]` | `mcp` | Official Python MCP SDK transport (stdlib JSON-RPC 2.0 fallback works without it) |
| `reinwright[all]` | All 6 optional packages above | Complete 6-pillar platform |
| `reinwright-mobile` *(separate pkg)* | `reinwright>=2.3.0,<3.0.0` | Standalone optional plugin for native Android & iOS via Appium W3C (`reinwright.plugins` entry point; lives in `packages/reinwright-mobile`) |

> **Zero-Bloat Core Footprint:** Core `reinwright` declares strictly **2 direct Python dependencies** (`pydantic`, `httpx` — **11** transitive runtime dists on Python 3.11+ POSIX, **0 Node.js driver / 0 browser binaries**). All optional extras are imported lazily so browserless API runs never touch Playwright.

### 2. Configure an LLM Provider (or Local Ollama)

```bash
# OpenAI (default provider, default model: gpt-4o-mini)
export OPENAI_API_KEY="sk-..."

# Or Anthropic Claude (default model: claude-sonnet-4-6)
export REINWRIGHT_PROVIDER="anthropic"
export ANTHROPIC_API_KEY="sk-ant-..."

# Or Google Gemini (default model: gemini-2.5-flash)
export REINWRIGHT_PROVIDER="gemini"
export GEMINI_API_KEY="..."

# Or Local Ollama (default model: llama3.2-vision, zero API key required!)
export REINWRIGHT_PROVIDER="ollama"
export OLLAMA_HOST="http://localhost:11434"
```

> **Automatic `.env` Loading (v1.7.0):** Both `pytest` and the `reinwright` CLI automatically load a local `.env` file using Python stdlib only (real process environment variables always win). Disable with `--reinwright-no-dotenv` / `--no-dotenv` or `REINWRIGHT_NO_DOTENV=1`.

### 3. Scaffold & Run

```bash
reinwright init --template full
reinwright doctor
pytest --reinwright-provider openai --reinwright-cache=record
```

Re-run in CI with **zero LLM calls** using the recorded cache:

```bash
pytest --reinwright-cache=replay --reinwright-junit=.reinwright-report/junit.xml --reinwright-sarif=.reinwright-report/results.sarif
```

Open `.reinwright-report/report.html` in any browser to inspect all 7 interactive Zero-Trust Evidence tabs.

---

## Examples

### Drop-In Playwright Zero-Trust (`$0.00` / 0 LLM Calls)

Upgrade any existing Playwright test suite with zero code changes via `--reinwright-zero-trust` (auto-attaches `no_5xx`, `no_page_errors`, `no_console_errors` to sync or async Playwright `page` fixtures), or add Web Vitals, `axe-core` WCAG (`reinwright[a11y]`), and Security guardrails in **1–3 lines** (requires `reinwright[web]`):

```bash
# Zero-config drop-in on any existing pytest-playwright test suite (sync or async)
pytest --reinwright-zero-trust
```

```python
def test_existing_playwright_flow_with_zero_trust(zero_trust_page, harness):
    harness.invariants(no_5xx=True, no_page_errors=True, no_console_errors=True)

    zero_trust_page.goto("https://shop.example.com/checkout")
    zero_trust_page.get_by_role("button", name="Continue").click()

    harness.collect_web_vitals()
    assert harness.audit_a11y().passed      # axe-core via reinwright[a11y] / reinwright[web]
    assert harness.audit_security().passed
```

Or attach manually via `harness.attach(page)` (sync) / `async_harness.attach_async_page(page)` (async `AsyncAssertionHarness`). See [`examples/dropin_playwright_zero_trust.py`](examples/dropin_playwright_zero_trust.py) and [`docs/CI_SELF_HEALING.md`](docs/CI_SELF_HEALING.md).

### Hybrid UI + API + Contracts + Performance + A11y/Security

```python
from pydantic import BaseModel, Field
from reinwright import A11yImpact, LoadProfile, LoadTestConfig, SLABudget
from reinwright.api import bearer_auth


class CartSummary(BaseModel):
    item_count: int = Field(ge=1)
    total: float = Field(gt=0)


def test_checkout_all_pillars(api, ai, harness):
    # 1. Deterministic runtime & cross-pillar invariants
    harness.invariants(
        no_console_errors=True,
        no_page_errors=True,
        no_5xx=True,
        no_graphql_errors=True,
        max_llm_cost_usd=0.05,
        max_lcp_ms=2500.0,
        max_cls=0.10,
        no_a11y_violations=True,
        a11y_min_impact=A11yImpact.SERIOUS,
        require_security_headers=True,
        no_secret_leaks=True,
        https_only=True,
        secure_cookies=True,
    )
    harness.expect_openapi_conformance("openapi.json")

    # 2. Seed test data via API (Authorization header automatically redacted)
    seed = api.post("/api/sessions", headers=bearer_auth("demo-token"), json={"item": "keyboard"})
    seed.expect_status(201).expect_json_path("session_id", exists=True)

    # 3. Untrusted AI drives UI without selectors & reads typed state
    ai.achieve("Open https://shop.example.com/cart and proceed to checkout")
    summary = ai.read("Extract item count and total", schema=CartSummary)
    assert summary.item_count == 1

    # 4. Deterministic Visual Diff, Web Vitals, Load SLA, A11y & Security
    assert harness.expect_visual_match("checkout_summary", threshold=0.01).passed
    harness.collect_web_vitals()
    load_res = harness.run_load_test(
        config=LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=4, iterations=20),
        sla=SLABudget(max_p95_ms=400.0, max_error_rate=0.01),
    )
    assert load_res.sla_passed
    assert harness.audit_a11y().passed
    assert harness.audit_security(check_https=True).passed

    # 5. Deterministic verification (also runs automatically at pytest teardown)
    harness.verify()
```

### Browserless API & Bounded AI Exploration (`Playwright` Never Starts)

```python
def test_api_only(api, ai_api, harness):
    harness.invariants(no_5xx=True, no_graphql_errors=True, no_secret_leaks=True)
    api.get("/health").expect_status(200).expect_json_path("status", "ok")

    # AI proposes probes strictly within allowlisted methods/paths/budget
    ai_api.explore("Probe /api/orders edge cases", allowed_methods=["GET"], allowed_paths=["/api/orders*"], max_requests=5)
```

### Coding-Agent MCP Server v2 (`reinwright mcp`)

Connect Reinwright directly to **Claude Code**, **Cursor**, or **Antigravity** over stdio using the official Python `mcp` SDK (`pip install "reinwright[mcp]"`) or the built-in zero-dependency stdlib JSON-RPC 2.0 fallback transport (protocol negotiation across `2024-11-05`, `2025-03-26`, and `2025-06-18`):

```json
{
  "mcpServers": {
    "reinwright": {
      "command": "reinwright",
      "args": ["mcp"]
    }
  }
}
```

Exposes **4 core Verification Gate tools** by default (`verify_url`, `verify_flow`, `diff_api_contract`, `inspect_failure`), backed by a lazy **warm Chromium browser pool** (isolated `BrowserContext` per request, crash recovery, clean shutdown) and **`verify_flow` progress notifications**. Pass `--legacy-tools` to expose the 4 deprecated v1 compatibility tools (`probe_url_zero_trust`, `run_zero_trust_tests`, `inspect_evidence`, `summarize_evidence`). See [`docs/MCP_SERVER.md`](docs/MCP_SERVER.md) for schemas and client configurations.

### Playwright Trace on Failure (`--reinwright-trace`)

Capture interactive Playwright Trace Viewer archives (`traces/<test>.zip`) automatically on failures (or for every test with `all`), linked directly inside the HTML5 Evidence Report with a copyable `playwright show-trace` command:

```bash
pytest --reinwright-cache=replay --reinwright-trace=on-failure
playwright show-trace .reinwright-report/traces/<test>.zip
```

### Backend State Oracles (`SQLOracle` & `WebhookCaptureServer`)

Verify that a UI or API flow actually persisted the expected database row and emitted valid outbound webhooks (with automatic secret-header redaction) — strictly deterministic, `$0.00` LLM cost:

```python
from pydantic import BaseModel


class OrderWebhook(BaseModel):
    event: str
    order_id: str


def test_checkout_backend_oracles(ai, harness, sqlite_db_path):
    with harness.capture_webhooks() as wh:
        ai.achieve(f"Complete checkout sending notifications to {wh.url}/hooks/orders")

        harness.expect_sql_row(
            sqlite_db_path,
            "SELECT status, total_cents FROM orders WHERE id = ?",
            ("ord-1001",),
            expected={"status": "paid", "total_cents": 1942},
        )
        wh.expect_webhook("/hooks/orders", method="POST", schema=OrderWebhook)
```

### Deterministic Network Chaos Resilience (`harness.simulate_network`)

Stress-test retry logic, offline banners, and slow mobile networks with seeded, reproducible Playwright route fault injection (`slow_3g`, `offline`, `flaky_503`, `jitter`):

```python
def test_checkout_recovers_from_flaky_api(ai, harness):
    with harness.simulate_network(
        profile="flaky_503",
        url_pattern="**/api/cart**",
        failure_rate=0.5,
        seed=42,
    ) as chaos:
        ai.achieve("Add item to cart and retry if a transient banner appears")
    assert chaos.failed_count >= 1
    harness.expect_text("Added to cart")
```

### Historical Trends & Flakiness Tracker (`reinwright trends`)

Track pass-rate drift, flakiness scores, latency, Web Vitals, and LLM cost across chronological CI runs — with built-in CI failure gates and an offline HTML5/SVG dashboard:

```bash
# Generate offline HTML dashboard + enforce CI gates on flakiness & LLM cost spikes
reinwright trends --history ci-history/ --format html -o .reinwright-report/trends.html \
  --fail-on-flaky --max-cost-increase-pct 25
```

See [`examples/`](examples/README.md) for runnable UI, Drop-In Playwright, API/Contracts, Hybrid, and GitHub Actions CI examples, [`docs/MCP_SERVER.md`](docs/MCP_SERVER.md) for MCP setup, and [`docs/CI_SELF_HEALING.md`](docs/CI_SELF_HEALING.md) for the CI self-healing guide.

---

## CLI & Pytest Options Reference

### CLI v2 Commands

```bash
# Scaffold starter UI, API, or full tests + .env.example (native mobile: install `reinwright-mobile`)
reinwright init [--dir PATH] [--template ui|api|full] [--force]

# Render HTML5 v2 (external assets/ auto for large suites, or --single-file / --no-single-file), JUnit XML, and SARIF 2.1.0 from evidence.json(l) or xdist shards
reinwright report [EVIDENCE_PATH_OR_DIR] [-o report.html] [--title "..."] [--single-file | --no-single-file] [--junit out.xml] [--sarif out.sarif]

# Format a PR-ready Markdown, text, or JSON summary (e.g. for $GITHUB_STEP_SUMMARY)
reinwright summary [EVIDENCE_PATH_OR_DIR] --format markdown [--output $GITHUB_STEP_SUMMARY]

# Track multi-run flakiness, latency, Web Vitals, and LLM cost trends (+ CI gates)
reinwright trends --history ci-history/ [--format markdown|json|html] [-o trends.html] [--fail-on-flaky] [--max-cost-increase-pct 25]

# Compile recorded replay caches or TestEvidence into standalone Playwright tests (sync or --async)
reinwright eject <CACHE_OR_EVIDENCE> [-o test_ejected.py] [--async] [--no-harness] [--base-url URL] [--no-redact] [--check]

# Start the stdio MCP v2 server (4 core tools by default; --legacy-tools for deprecated v1 tools)
reinwright mcp [--transport auto|sdk|stdlib] [--allow-private-network] [--legacy-tools]

# Verify an OpenAPI 3.0/3.1 spec deterministically against a live API (0 LLM calls)
reinwright verify-contract <OPENAPI_SPEC> --base-url https://api.example.com [--header "X-Env: ci"]

# Diff API traffic schema snapshots (or evidence.json) and gate CI on breaking changes
reinwright api-diff <BASELINE_SNAPSHOT> <CURRENT_SNAPSHOT_OR_EVIDENCE> [--fail-on-breaking] [--format text|json]

# Compare baseline vs. current load test results against regression thresholds
reinwright perf-compare baseline.json current.json --max-p95-pct 20 --max-rps-drop-pct 20

# Inspect Python, dependencies (exits non-zero if missing), Chromium binary, .env, and env vars
reinwright doctor [--no-dotenv]
```

### Pytest Plugin Options

Reinwright registers automatically as a `pytest11` plugin. Both Playwright (`reinwright_driver`) and HTTP clients are lazy—plain unit tests and browserless `(api, harness)` tests incur **zero browser startup cost**.

| Flag | Default / Env Var | Description |
| :--- | :--- | :--- |
| `--reinwright-provider` | `REINWRIGHT_PROVIDER` or `openai` | LLM backend: `openai`, `anthropic`, `gemini`, `ollama`, or `mock` |
| `--reinwright-model` | `REINWRIGHT_MODEL` or provider default | Model override (e.g. `gpt-4o`, `claude-sonnet-4-6`, `gemini-2.5-flash`, `llama3.2-vision`) |
| `--reinwright-api-key` | Provider env var | Explicit API key override (never logged or written to reports) |
| `--reinwright-base-url` | Provider default | Custom REST base URL for LLM provider |
| `--reinwright-api-base-url` | `REINWRIGHT_API_BASE_URL` | Base URL for `api` (`ReinwrightAPIClient`) fixture |
| `--reinwright-browser` | `chromium` | Playwright browser engine: `chromium`, `firefox`, or `webkit` |
| `--reinwright-headed` | `False` | Run browser in visible headed mode |
| `--reinwright-max-steps` | `15` | Default max AI actions per `ai.achieve()` call |
| `--reinwright-timeout` | `90.0` | Default wall-clock timeout (seconds) per `ai.achieve()` call |
| `--reinwright-cache` | `REINWRIGHT_CACHE` or `off` | Replay cache mode: `off`, `record`, `replay`, or `heal` |
| `--reinwright-cache-dir` | `REINWRIGHT_CACHE_DIR` or `.reinwright-cache` | Directory for AI replay & Live-DOM extraction cache files |
| `--reinwright-screenshots` | `REINWRIGHT_SCREENSHOTS` or `all` | Screenshot retention mode: `all`, `on-failure`, `none`, `external`, `off` |
| `--reinwright-trace` | `REINWRIGHT_TRACE` or `off` | Playwright trace recording mode: `off`, `on-failure`, `all` (`traces/<test>.zip`) |
| `--reinwright-update-baselines` | `False` | Update Visual Diff baseline PNGs instead of failing on mismatch |
| `--reinwright-update-contracts` | `False` | Update API traffic schema snapshot baselines instead of failing on breaking drift |
| `--reinwright-no-screenshots` | `False` | Disable screenshots for DOM-only grounding mode |
| `--reinwright-report-dir` | `.reinwright-report` | Output directory for `evidence.json`, `evidence.<worker_id>.json`, and `report.html` |
| `--reinwright-junit` | `None` | Optional output path for JUnit XML report |
| `--reinwright-sarif` | `None` | Optional output path for SARIF 2.1.0 report |
| `--reinwright-zero-trust` | `REINWRIGHT_ZERO_TRUST=1` or `False` | Auto-attach Zero-Trust invariants (`no_5xx`, `no_page_errors`, `no_console_errors`) to sync/async Playwright `page` fixtures |
| `--reinwright-no-auto-verify` | `False` | Disable automatic `harness.verify()` at test teardown |
| `--reinwright-no-dotenv` | `REINWRIGHT_NO_DOTENV=1` or `False` | Disable automatic loading of local `.env` file |
| `--reinwright-oracle-guard` | `REINWRIGHT_ORACLE_GUARD` or `strict` | Zero-Trust AI Oracle Guard mode: `strict`, `warn`, or `off` |
| `--reinwright-platform` | `REINWRIGHT_PLATFORM` or `web` | Execution platform: `web` by default, or any platform registered by an installed `reinwright.plugins` plugin (e.g. `android`/`ios` via `reinwright-mobile`) |
| `--reinwright-device` | `REINWRIGHT_DEVICE` or `None` | Device preset for Playwright mobile web emulation (e.g. `iPhone 15`, `Pixel 8`) |

---

## Architecture

Reinwright enforces a strict, acyclic dependency graph guarded by AST tests (`tests/test_architecture_imports.py`):

```text
Foundation Layer (stdlib + pydantic ONLY):
  types.py  |  protocols.py  |  exceptions.py  |  oracle_guard.py  |  redaction.py  |  plugins.py
       │
       ├──► core/       (AIDriver, PlaywrightDriver, Compiler/eject, Grounding, Chaos, ReplayCache, Visual, Providers)
       ├──► api/        (ReinwrightAPIClient, AsyncReinwrightAPIClient, APIResponse, AIAPIExplorer, ASGI/WSGI Transports, OWASP Security Probes)
       ├──► contracts/  (OpenAPIValidator [jsonschema Draft 2020-12], Fuzzer, Traffic Snapshots, Schema Drift, Realtime WS/SSE)
       ├──► perf/       (Web Vitals, LoadRunner, SLAGate, Journey Bridge + k6 Export)
       ├──► audits/     (axe-core WCAG 2.0/2.1/2.2 Auditor, Security Headers/CORS/Cookies/Secrets)
       ├──► reporter/   (Streaming evidence.jsonl, HTML5 v2 + external assets/ / --single-file, Inline SVG, Trends, JUnit XML, SARIF 2.1.0, xdist merge)
       │
       └──► harness/    (Wiring Layer: AssertionHarness, AsyncAssertionHarness, Evaluator, Oracles, UpstreamMock, Dotenv, Sync/Async Bridge, xdist, mcp/, plugin/, cli/)

Optional External Plugins (via `reinwright.plugins` entry points):
  packages/reinwright-mobile  (Android/iOS Appium W3C driver, crash/ANR & mobile A11y invariants, HTML/SARIF sections, prompt addenda)
```

None of the 6 independent pillars (`core/`, `api/`, `contracts/`, `perf/`, `audits/`, `reporter/`) ever import each other or `harness/`. See [ARCHITECTURE.md](ARCHITECTURE.md) for the complete specification.

---

## Contributing & License

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for local development setup with `uv`, the AST Architecture Guard, linting with `ruff`, and running the 100% offline test suite.

Released under the [MIT License](LICENSE).
