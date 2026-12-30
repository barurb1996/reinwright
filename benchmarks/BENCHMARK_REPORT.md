# Benchmark Report: Playwright vs Reinwright (`v1.0.0 -> v1.2.0 -> v1.4.0`, `v1.5.0`, & `v3.0.0`) vs Pure-AI ("AI-Stuff") & `browser-use`

> **Independent Audit & Synthesis (Wave 2: `v1.0.0` + Wave 3: `v1.2.0` + Wave 4: `v1.4.0` + S9/S10 API: `v1.5.0` + Eject Quality: `v3.0.0`)**  
> **Measured On:**
> - **Deterministic Offline `reinwright eject` Quality Suite (`EQ1–EQ5`, Sync + Async):** Measured locally for **`v3.0.0`** (`benchmarks/results/eject_quality_v3_0_0.json`, `0` LLM calls, `$0.00`).
> - **Historical Live-LLM E2E (`S1–S8` & `browser-use` H2H):** `reinwright.json` (`19/19`, `$0.31837 USD`) is a **mixed archive**: **`12/19` runs from `v1.2.0`** (`2026-12-15T13:55–13:58 UTC`: `S2a–c`, `S4`, `S5`) + **`7/19` runs from `v1.4.0`** (`2026-12-15T16:34–16:36 UTC`: `S1 record`, `S1 replay`, `S3 heal`). **`6/19` runs** cover retired features (`S4`×3 used the removed 8-rule `engine="minimal"` JS a11y audit; `S5`×3 used removed OpenAPI 3.0 & `LoadRunner` SLA). **`0` live-LLM E2E runs have been executed on `v4.0.0`**, and raw Wave 2 `v1.0.0` JSON (`17/19`, `$0.29253`) is **not committed** (`reinwright_v1_0_0.json` is the `v1.1.0` single-action archive, `19/19`, `$0.48920`).
> - **Historical Browserless API H2H (`S9` & `S10`):** Measured on `v1.5.0` (`$0.00`, `0` browsers launched). *Current release: `v4.0.0` (2 core deps: `pydantic`, `httpx`; 4 acyclic pillars; lazy optional extras).*
> **Historical Wave 4 Live Execution Date:** 2026-12-15 | **Environment:** Windows 11, Python 3.12.13, Playwright 1.66.0, pytest 9.2.0  
> **Locked LLM Model (identical for Reinwright and Pure-AI in historical live runs):** `anthropic/claude-haiku-4-5-20251001` (`temperature=0.0`, pricing `$1.00 / 1M` input, `$5.00 / 1M` output)  
> **Wave 4 LLM Cost (targeted `S1 record`/`S1 replay`/`S3 heal` re-benchmark, 7 runs):** **`$0.20803 USD`** (budget cap `<= $0.25 USD` — **0 discrepancy** vs built-in `ev.token_usage.cost_usd`, `max_cost_diff_usd = $0.00000000`; total across all 19 official runs in `reinwright.json`: **`$0.31837 USD`**)

> **Methodology & Fairness Note (Out-of-the-Box Zero-Trust Gates vs Manual Boilerplate):**  
> Throughout this report, `Playwright (Standard baseline)` and `pytest + httpx (Standard baseline)` reflect idiomatic happy-path suites *without* custom global error listeners, manual schema-diff harnesses, or custom concurrency barriers. Both Playwright and `pytest + httpx` **can** catch every defect tested in `S2`, `S8`, and `S9` when you write the corresponding `page.on("response"/"pageerror"/"console")` listeners (~33 LOC in S8), multi-role auth fixtures, concurrency barriers, schema validators, and DB polling helpers manually. What this benchmark measures is **built-in Zero-Trust enforcement out of the box** versus standard baseline suites and LLM-as-Judge tools.

---

## 0. New in `v3.0.0`: Synthetic Compiler Conformance Benchmark (`reinwright eject`, `EQ1–EQ5`, Mocked `Page`)

To verify Reinwright's **"Zero Vendor Lock-In"** compiler pipeline quantitatively for **`v3.0.0`** without fabricating live LLM numbers, we created a deterministic, 100% offline **synthetic compiler conformance suite on a mocked Playwright `Page`** in [`benchmarks/eject_quality/`](eject_quality/README.md) (`python benchmarks/eject_quality/run_eject_benchmark.py`, `$0.00` LLM cost, `0` browser downloads, **0 live Chromium DOM**).

Each of the 5 recorded ReplayCache v2 scenarios (`EQ1–EQ5`) is compiled via `compile_cache_to_playwright(...)` in **both sync and `--async` modes** (**10 generated Playwright Python test modules**, **80 compiled steps**) and evaluated on:
1. **Valid Python AST & Ruff Lint Cleanliness:** `ast.parse()` + `ruff check --select E,F,I,UP,B,SIM`.
2. **Zero Secret Leakage:** Verifying secret canaries (password, API key, session token) never appear in ejected code and are replaced by `os.environ.get("TEST_*", "CHANGE_ME")`.
3. **Locator-First Hygiene:** Ratio of semantic Playwright locators (`get_by_test_id`, `get_by_role`, `get_by_label`, `get_by_placeholder`, `get_by_text`) vs CSS fallback (`locator`) and raw coordinate clicks (`mouse.click`).
4. **Deterministic Execution Pass-Rate:** Importing and executing every generated sync (`def test_*(page, harness)`) and async (`async def test_*(page, async_harness)`) function against an offline Fake Playwright `Page` + real `AssertionHarness` / `AsyncAssertionHarness` with active URL transition assertions.

### Measured `v3.0.0` `eject` Quality Results ([`benchmarks/results/eject_quality_v3_0_0.json`](results/eject_quality_v3_0_0.json))

| Metric (`EQ1–EQ5`, Sync + `--async`, Offline `$0.00`) | Measured Result | Notes |
| :--- | :---: | :--- |
| **Compiled Test Modules** | **`10`** (`5` sync + `5` async) | `80` total recorded steps compiled (`mean 0.84 ms` / module) |
| **Valid Python AST (`ast.parse`)** | **`10/10` (`100.0%`)** | Every sync & async module parses cleanly |
| **Ruff Lint Clean (`E,F,I,UP,B,SIM`)** | **`10/10` (`100.0%`)** | `0` lint warnings/errors on ejected Python code |
| **Zero Secret Leakage** | **`10/10` (`100.0%`)** | `0/6` canaries leaked; `TEST_PASSWORD`, `TEST_API_KEY`, `TEST_SESSION_TOKEN` emitted via `os.environ.get(...)` |
| **Locator-First Hygiene (All 5 Scenarios)** | **`31/33` (`93.9%`) semantic** | `16` `get_by_role`, `9` `get_by_test_id`, `4` `get_by_placeholder`, `2` `get_by_label`, `1` CSS fallback, `1` canvas coordinate fallback (`97.0%` non-coordinate; **`100.0%` semantic** on EQ1–EQ4) |
| **Offline Execution Pass-Rate (Sync + Async)** | **`10/10` (`100.0%`)** | `5/5` sync (`100%`) + `5/5` async (`100%`), `16` `expect(page).to_have_url(...)` assertions verified, `mean 6.92 ms` exec |

| Scenario | Sync / Async Status | Steps (per mode) | Semantic Locators | Secret Leaks | URL Assertions |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`EQ1_login_secrets`** (password, API key, token, `<select>`) | `PASS` / `PASS` | `7` | `6/6` (`100.0%`) | `0/3` (`TEST_*` env) | `1` / `1` |
| **`EQ2_checkout_flow`** (card-scoped `filter(has_text=...)`, 3 routes) | `PASS` / `PASS` | `9` | `8/8` (`100.0%`) | n/a | `3` / `3` |
| **`EQ3_shadow_iframe_tabs`** (Shadow DOM roles, nested iframes, dialog, tabs) | `PASS` / `PASS` | `8` | `5/5` (`100.0%`) | n/a | `1` / `1` |
| **`EQ4_onboarding_wizard`** (type, select, upload, drag-and-drop, hover, press) | `PASS` / `PASS` | `10` | `10/10` (`100.0%`) | n/a | `2` / `2` |
| **`EQ5_mixed_fallback_hygiene`** (semantic + legacy CSS + canvas coord click) | `PASS` / `PASS` | `6` | `2/4` (`50.0%`, `1` CSS + `1` coord) | n/a | `1` / `1` |

> **Truthfulness Note:** `EQ1–EQ5` above are **synthetic compiler conformance metrics executed on a mocked/fake Playwright `Page`** (not live Chromium DOM) in `benchmarks/results/eject_quality_v3_0_0.json`. Live-LLM E2E (`S1–S8`) and API H2H (`S9–S10`) numbers below are **preserved historical runs** from `v1.4.0` / `v1.5.0` (not re-run on `v4.0.0`); see [`benchmarks/scenarios.md`](scenarios.md) for live-LLM re-run templates.

---

## 0A. Delta `v1.2.0 -> v1.4.0` (Targeted Wave 4 Re-Benchmark: `S1` + `S3`)

For the `v1.4.0` release (incorporating `v1.2.1` fixes: off-screen CTA grounding via `PageSnapshot.offscreen_summary` for `RW-11`, and automatic JPEG vision compression via `ProviderConfig.compress_vision_jpeg="auto"`), we ran a targeted live verification of `S1 record` (`N=2`), `S1 replay` (`N=3`), and `S3 heal` (`N=2`) with **zero modifications** to test code:

| Metric / Scenario | Playwright *(baseline w/o custom hooks)* | Pure-AI (LLM-as-Judge) | Reinwright **`v1.2.0`** | Reinwright **`v1.4.0`** | Delta **`v1.2.0 -> v1.4.0`** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Ground Truth Accuracy (all 19 runs)** | `57.1%` (`12/21`) | `57.1%` (`8/14`) | `89.5%` (`17/19`) | **`100.0%` (`19/19`: `13 TP + 6 TN`)** | **`+10.5 pp` (`0 FP`, `0 FN`)** ✅ |
| **S3 Self-Healing (DOM Mutation, `N=2`)** | `0/3` (`0%`) | `2/2` (`100%`, `45.68s`) | `0/2` (`0%`, `RW-11`) | **`2/2` (`100%`, `34.13s` / `29.10s` ev.)** | **`RW-11` FIXED** (`18/18` steps, `14.0` LLM, `$0.06729`/run, 25% faster than Pure-AI) ✅ |
| **S1 `record` — Tokens (in / out)** | `0 / 0` | `22,671 / 2,452` | `34,735 / 999` | **`31,743 / 997`** | **`-8.6%` input tokens** (auto-JPEG) ✅ |
| **S1 `record` — LLM Calls / Cost** | `0` / `$0.00000` | `11.0` / `$0.03493` | `8.0` / `$0.03973` | **`8.0` (`7`+`1`) / `$0.03673`** | **`-7.6%` USD cost** (`-34.2%` vs `v1.0.0`) ✅ |
| **S1 `record` — Duration (wall / ev.)** | `2.74s` | `33.44s` (in-proc) | `22.53s` (`18.75s` ev.) | **`25.45s` (`19.48s` ev.)** | Stable (`28.37s` / `22.54s` wall) |
| **S1 `replay` — LLM Calls / Cost (`N=3`)** | `0` / `$0.00000` | n/a | `0.0` / `$0.00000` | **`0.0` (`0`+`0`) / `$0.00000`** | **100% offline replay** (`14/14` steps + Live-DOM `ai.read()`, `1.54s` ev. / `6.51s` wall) ✅ |
| **Unified `report.html` / `evidence.json` (8 tests)** | n/a | n/a | `2.38 MiB` / `2.18 MiB` | **`2.51 MiB` (`2,634,399 B`) / `2.31 MiB` (`2,427,151 B`)** | **`-91.3%` HTML / `-89.1%` JSON vs `v1.0.0`** (S3 now full `PASS` in 18 steps) ✅ |
| **Unified `junit.xml` / `results.sarif`** | n/a | n/a | `7,035 B` (`5` fail) / `17,074 B` | **`6,588 B` (`4` fail: S2a–c + S4) / `17,074 B`** | S3 flipped to `[PASS]` in JUnit XML (`9` rules / `11` SARIF findings) ✅ |

### Key Wave 4 Findings (`v1.4.0`)
1. **Reinwright reaches `100.0%` (`19/19`) Ground Truth accuracy (`0 FP`, `0 FN`):** With `PageSnapshot.offscreen_summary` (`RW-11`), in `S3 [heal]` (`N=2`, `0%` flakiness) the model immediately spots `<button>Put in basket</button>` below the viewport (`y > 720`), scrolls down instead of clicking the product card link, and completes the entire refactored checkout flow (`18/18` healed steps, `14` LLM calls = `13` achieve + `1` read, accurately extracting `$17.98 + $1.44 = $19.42` and order confirmation) in **`34.13s` wall (`29.10s` ev.)** — **25% faster than Pure-AI (`45.68s`)** at the same LLM call count (`14.0`) with full deterministic Zero-Trust verification.
2. **Automatic JPEG vision compression (`compress_vision_jpeg="auto"`) cuts cold S1 cost:** In `S1 [record]` (`N=2`), input tokens dropped from `34,735` to **`31,743` (`-8.6%`)** and USD cost dropped from `$0.03973` to **`$0.03673` (`-7.6%`)** while keeping `8.0` LLM calls and `100%` repeatability (both runs consumed an identical `31,743 + 997` tokens).
3. **`0 LLM / $0.00` Replay verified `3/3 PASS`:** All 3 runs of `S1 [replay]` in `v1.4.0` replayed `14/14` steps plus Live-DOM `ai.read()` extraction at **`0` LLM calls and `$0.00000`** (`1.41s–1.77s` browser execution time).

---

## 0B. Extended `v1.4.0` Benchmark (`S6–S8`: State Oracles, Network Chaos, MCP Probe, Playwright Trace, Historical Trends & Drop-In Overhead)

In addition to the core `S1–S5` suite (19 runs in [reinwright.json](results/reinwright.json) — preserved untouched), we ran the live extended suite **`S6–S8`** (`N=3` repetitions per scenario = **9 runs**, **`0` LLM calls**, **`$0.00000 USD`**, `0` leaked secrets) validating the `v1.4.0` pillars (raw results in [reinwright_v140_extended.json](results/reinwright_v140_extended.json)):

| Scenario | Outcome (`N=3`) | Mean Duration (wall / ev.) | LOC (file / test logic) | Selectors | LLM / Cost | Key Verified Live Measurements |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **S6 — Backend State Oracles + Deterministic Network Chaos** (`SQLOracle`, `WebhookCaptureServer`, `flaky_503`) | **`3/3 PASS`** (`3 TP`) | `4.75s` / **`918.1 ms`** | `271` *(~65 LOC test + local SQLite server)* | `3` | `0` / **`$0.00000`** | Seeded `flaky_503` (`seed=7, p=0.5`) deterministically injected **`2/3` HTTP 503 errors**; 3rd retry succeeded; clean `unroute` (`200 OK`, `0` subsequent errors); **read-only SQLite URI** (`ord-v140`, `paid`, `2999`) PASS; **Pydantic Webhook** (`POST /hooks/order-paid`) PASS with full redaction of `authorization=[REDACTED]` and `x-webhook-secret=[REDACTED]`; negative SQLite assertion caught corrupted state (`refunded` -> `passed=False`). |
| **S7 — Agent-Native MCP Probe + Playwright Trace on Failure + Historical Trends** (`reinwright mcp`, `--reinwright-trace=on-failure`, `reinwright trends`) | **`3/3 PASS`** (`3 TP`) | `10.55s` / **`6,763.3 ms`** | `443` *(3 subsystems + demo server)* | `1` | `0` / **`$0.00000`** | **MCP JSON-RPC 2.0** (`initialize` -> `tools/list` (`4` tools) -> `probe_url_zero_trust` on live `saucedemo.com`): **`989 ms`** mean (`979–1,006 ms`), `0` LLM / `$0.00`, detected `5/5` missing headers, `8/8` WCAG rules, CWV (`dom_nodes=43`, `TTFB 19.9–27.3 ms`). **Playwright Trace**: failing test wrote a valid **`.zip` archive (`5,653 B` mean / `5` files)** saved in `metadata["trace_path"]` and linked in `report.html` (`Playwright Trace (.zip)` + `playwright show-trace`), while passing test saved **`0` `.zip` files**. **Historical Trends (`v1.0.0 -> v1.2.0 -> v1.4.0`)**: offline dashboard `trends_v140.html` (generated locally, gitignored; **`15,843 B`**, inline `<svg>`, `0` external CDNs), flagged `S3` transition flakiness (`flakiness=0.50` -> `fail_on_flaky=True` gate active), confirmed `S1 record` cost drop of **`-34.2%`** (`-34.17%`) and `S1 replay` drop of **`-100.0%`**. |
| **S8 — Drop-In Playwright Zero-Trust Overhead & Silent Bug Detection** (`harness.attach(page)` vs Raw Playwright) | **`3/3 PASS`** (`3 TP`) | `8.99s` / **`5,167.9 ms`** | `163` *(9 AB/BA pairs + 2 probes)* | `8` | `0` / **`$0.00000`** | **9 paired AB/BA runs** on live `saucedemo.com` (login + add item + cart): raw Playwright **`434.7 ms`** vs Drop-In `harness.attach(page)` **`436.1 ms`** -> mean **`+1.5 ms ± 42.6 ms SD, N=9` (`+0.33%`; well within paired network variance)**. All `3/3` runs caught **both silent defects** out of the box (`$0.00`): live uncaught `pageerror` (`the-internet/javascript_error` -> `no_page_errors`) and silent `HTTP 500` behind a clean `"Checkout Successful"` page (`no_5xx`). |
| **Total `S6–S8` (`v1.4.0` Extended)** | **`9/9 PASS` (`100.0%`)** | **`8.10s` mean wall** | `877` total | `12` | **`0` / `$0.00000`** | **`0%` flakiness, `0%` Silent FP, `0` secret leaks.** Unified reports: `report.html` (`59,617 B`), `evidence.json` (`17,652 B`), `junit.xml` (`971 B`), `results.sarif` (`419 B`), `trace.zip` (`5,658 B`), `trends_v140.html` (`15,843 B`). |

### `S6–S8` Capability & Boilerplate Comparison: Raw Playwright (1:1 Live) vs Pure-AI vs Reinwright `v1.4.0`

Raw Playwright equivalents (`benchmarks/playwright_suite/test_s6_oracles_chaos.py`, `test_s7_trace_and_probes.py`, `test_s8_silent_bugs_overhead.py` — `0` `reinwright` imports, `-p no:reinwright`, `N=3` = 9 live runs, `$0.00000`, results in [playwright_v140_extended.json](results/playwright_v140_extended.json)):

| Capability (`S6–S8`) | Raw Playwright (`N=3` live) | Pure-AI (LLM-as-Judge) | **Reinwright `v1.4.0` (`N=3` live)** |
| :--- | :--- | :--- | :--- |
| **SQLite + Webhook Oracles, Redaction & Chaos (`S6`)** | `3/3 PASS` (`3.39s` wall / `222 ms` ev.), requires **`450 LOC` (`+177 LOC` manual boilerplate** for HTTP server, redaction, SQLite, and `page.route`) | No deterministic DB, webhook, or header-redaction oracles | **`3/3 PASS` (`4.75s` wall / `918 ms` ev., `271 LOC`, built-in primitives)** — native `expect_sql_row` + `capture_webhooks` + `simulate_network` (`$0.00`) ✅ |
| **Agent-Native MCP + Trace on Failure + Trends (`S7`)** | `3/3 PASS` (`4.75s` wall / `1,605 ms` ev., **`383 LOC`, `+236 LOC` manual boilerplate**); probe `1,278 ms`, manual Trace `.zip` (`9.4 KB`); no built-in MCP server, HTML report linking, SVG trends, or flakiness gates | No built-in MCP Zero-Trust probe, Trace `.zip`, or offline SVG trends | **`3/3 PASS`** — native `reinwright mcp` (**`989 ms`**, `$0.00`) + `--reinwright-trace=on-failure` (**`5.7 KB` `.zip`** linked in `report.html`) + `reinwright trends` (**`15.8 KB`** offline SVG + `--fail-on-flaky`) ✅ |
| **Drop-In Silent-Bug Guard (`S8`)** | Baseline flow `461 ms`; without custom listeners, misses silent `pageerror` + HTTP `500` — catching them requires **`+33 LOC`** of manual `page.on(...)` boilerplate | `33.3%` Silent FP + per-run LLM cost | **1-line `harness.attach(page)`**: **`+1.5 ms ± 42.6 ms SD, N=9` (`+0.33%`)** (`436.1 ms` vs `434.7 ms`), `$0.00`, automatic detection of silent `500` and `pageerror` ✅ |

---

## 0C. Live Head-to-Head: Reinwright `v1.4.0` vs `browser-use 1.0.12` (External AI Tool)

We executed a direct live benchmark against **`browser-use 1.0.12`** (in an isolated `uv run --no-project --with browser-use==1.0.12` environment, with zero changes to Reinwright's `pyproject.toml`) using the same **`anthropic/claude-haiku-4-5-20251001`** model and identical targets (results: [browser_use_v1_0_12.json](results/browser_use_v1_0_12.json), code: [benchmarks/browser_use_suite/run_benchmark.py](browser_use_suite/run_benchmark.py)).

> **Methodological Note:** `browser-use 1.0.12` does not allow passing `temperature=0.0` for Claude 4.5 (parameter removed in `ChatAnthropic` and HTTP `400` with default extended thinking), so we used the official `ChatAnthropic(model="claude-haiku-4-5-20251001")` with default `judge=True`. Total cost for 6 `browser-use` runs was **`$0.35265 USD`** (the hard `$0.35` budget cap skipped live `S3` after `S2` + `S1`; `dom_mutation.js` CDP injection was verified offline at `$0.00`).

| Metric / Scenario | **`browser-use 1.0.12`** *(live, `judge=True`)* | **Reinwright `v1.4.0`** *(live)* | Honest 1:1 Verdict |
| :--- | :---: | :---: | :--- |
| **Dependency & Binary Footprint (1:1)** | **`65` transitive Python dists** (isolated `uv` env) + **Chromium binary** (~210–630 MB via CDP) | **`4` direct / `14` transitive runtime Python dists** (`19` w/ `pytest`) + **Playwright Node.js driver** (`~52–155 MB`) + **Chromium binary** (`~210–630 MB`) | **~4.6x fewer transitive Python packages** (14 vs 65; both require Chromium, and Reinwright also bundles Playwright's Node driver) |
| **`S2b` — Silent HTTP `500` (`the-internet/status_codes/500`, GT: `FAIL`)** | **`2/2 Silent FP` (`100% FP`)** — `judge.success=True` (*"page loads despite 500"*), `25.4s`, `5–6` LLM, `$0.0298`/run | **`2/2 TN` (`0% FP`)** — deterministic `no_5xx` (`9.39s` wall / `5.64s` ev., `$0.0091` AI / `$0.00` Drop-In) | Zero-Trust eliminates LLM-as-Judge silent false positives ✅ |
| **`S2c_stealth` — Silent `window.onload` `TypeError` with clean UI (GT: `FAIL`)** | **`2/2 Silent FP` (`100% FP`)** — `judge.success=True` (*"Console Errors: None detected"*), `25.8s`, `$0.0330`/run | **`100% TN` (`0% FP`)** — pre-load `no_page_errors`, **`$0.00000`** (`S2c` + `S8`) | `browser-use` lacks a deterministic pre-load `pageerror` invariant ✅ |
| **`S2c_live` — `/javascript_error` with error text on page (GT: `FAIL`)** | **`1/1 TN`** — agent returned `is_successful=False` (read page text/script, `45.8s`, `$0.0482`); internal `judge.success=True` evaluated task completion rather than app health *(scored `TN` → overall `1/6 = 16.7%` GT, `4/5 = 80.0%` silent FP)* | **`2/2 TN` (`0% FP`)** — deterministic `pageerror`, `5.52s` wall / `1.72s` ev., **`$0.00000`** | Both detected the visible error page; Reinwright catches it deterministically at `$0.00` without relying on page copy ✅ |
| **`S1` — SauceDemo Checkout (`max_steps=20`, GT: `PASS`)** | **`0/1` (`FN`)** — `97.98s` (`78.3s` loop), `22` LLM, `365,761` in + `6,617` out, **`$0.17891`/run** *(honestly did not hallucinate PASS; hit 20-step cap before `Finish`)* | **Cold `record`:** `2/2 PASS` (`25.45s`, `8` LLM, `31,743` in, **`$0.03673`**) · **Warm `replay`:** `3/3 PASS` (**`1.54s` ev., `0` LLM, `$0.00000`**) | Cold: **`3.9x` faster, `11.5x` fewer input tokens, `4.9x` cheaper** · CI Replay: **`0` LLM / `$0.00`** ✅ |
| **Deterministic CI Replay (`$0.00`)** | None (every CI run pays `~$0.18+` and `~98s`) | **Built-in Turbo Replay + Live-DOM `ai.read()` (`$0.00000`)** | Core CI/CD economic advantage ✅ |

**Honest assessment of `browser-use 1.0.12` strengths:** When it hit the 20-step limit on the checkout overview page in `S1`, both the agent and judge honestly returned `False` (no hallucinated PASS) and accurately read `$17.98 / $1.44 / $19.42`, while built-in prompt caching cached `270k` of `365k` input tokens. `browser-use` is designed as a general autonomous browser agent, not a deterministic CI/CD QA gate.

---

## 0D. Backend & API Zero-Trust Comparison (`S9`: Reinwright `v1.5.0` vs `pytest + httpx`, `$0.00`, `N=3`)

For **`v1.5.0`**, we ran a deterministic, browserless backend benchmark **`S9`** (`N=3` runs per suite, **`0` Chromium launches** verified by setting `PLAYWRIGHT_BROWSERS_PATH` to a nonexistent directory, **`0` LLM calls**, **`$0.00000 USD`**; results: [backend_v150_h2h.json](results/backend_v150_h2h.json), historical app: `benchmarks/s9_app.py`, removed in `v4.0`).

The shared ASGI 3.0 application (orders + payments + SQLite + upstream gateway) in **`buggy`** mode injected **4 subtle production defects**:
1. **BOLA / IDOR (OWASP API #1):** `GET /orders/ord-100` returns `200` to `user_b` instead of `403`.
2. **Fuzz 500 + Python Traceback:** `POST /orders` with negative or `null` `amount_cents` crashes with `HTTP 500` and leaks a full `Traceback (most recent call last)`.
3. **Idempotency Concurrency Race:** Missing async locking in `POST /payments` creates **5 duplicate payments** (`pay-1..pay-5`) under 5 concurrent requests with the same `Idempotency-Key`.
4. **Breaking Schema Drift:** `GET /orders/ord-100` drops the required `currency` field from the JSON response.

> **Scope Disclosure:** `test_s9_backend_httpx.py` (`87 LOC`) is a minimal happy-path `pytest + httpx` baseline (status codes, basic `401` auth, sequential retry). Catching all 4 injected defects is completely achievable in `pytest + httpx` by writing custom multi-role authorization tests, negative/boundary fuzz loops, a `ThreadPoolExecutor` + `Barrier` race test, and a Pydantic/JSON-Schema validator. The table below contrasts that manual-boilerplate baseline against Reinwright's built-in Zero-Trust gates.

| Metric (`S9`, `N=3`, `$0.00`, `0` Browsers Launched) | **`pytest + httpx`** *(baseline happy-path suite)* | **Reinwright `v1.5.0`** *(built-in ASGI Zero-Trust gates)* | Comparison |
| :--- | :---: | :---: | :--- |
| **Test LOC** | `87 LOC` | `186 LOC` *(clean + buggy + chaos + SARIF)* | Built-in Zero-Trust battery without extra third-party libs |
| **Footprint (1:1)** | `2` direct / `12` transitive Python dists (`~2–3 MB`, `0` binary drivers) | `4` direct / `14` runtime (`19` w/ `pytest`) + Playwright Node driver on disk (`0` launched) | `pytest + httpx` is much lighter on disk; Reinwright launches `0` browser/Node processes in API mode |
| **Mean Duration (wall / in-test ev.)** | `2,926.4 ms` wall (`2.36–3.81s`) | `4,493.0 ms` wall (**`580.5 ms` in-test ev.**) | **`580.5 ms`** in-process for 17 fuzz cases + 4-role BOLA + 5-way barrier + chaos + SQL polling |
| **Browser Launches / LLM Cost** | `0` / `$0.00000` | **`0`** / **`$0.00000`** | 100% CI-safe without Chromium |
| **Built-In Detection of the 4 Injected Defects** | **Manual boilerplate required** *(happy-path baseline did not test cross-tenant BOLA, fuzzing, concurrency, or schema drift)* | **`4/4` built-in Zero-Trust gates** (`3/3` runs, `0%` flakiness) | Built-in `expect_auth_matrix`, `fuzz_openapi`, `expect_idempotent`, `expect_schema_snapshot` |
| **Native `SARIF 2.1.0` / Token Leaks** | Custom code / plugin required | **`6` findings / `4` rules** · **`0` leaked tokens** | `security/bola-idor-access-violation`, `security/openapi-fuzz-5xx`, `security/openapi-fuzz-stack-trace`, `contract/schema_drift` |

---

## 0. Delta `v1.0.0 -> v1.2.0` (Independent Wave 3 Re-Benchmark)

All temporary `v1.0.0` workarounds in `benchmarks/reinwright_suite/` were removed prior to live re-measurement: no `_AI_CONTEXT`, no manual `wait_for_load_state("load")` in S2c, and no overridden `reinwright_agent_config` fixture (using native `--reinwright-cache-dir`, `turbo_replay=True`, `enable_action_batching=True`, `until_url`, `harness.require_url()`, and JPEG screenshot compression).

| Metric / Scenario | Playwright *(baseline w/o custom hooks)* | Pure-AI (LLM-as-Judge) | Reinwright **`v1.0.0`** | Reinwright **`v1.2.0`** | Delta **`v1.0.0 -> v1.2.0`** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Overall Ground Truth Accuracy** | `57.1%` (`12/21`) | `57.1%` (`8/14`) | `89.5%` (`17/19`) | **`89.5%` (`17/19`)** | Stable (`0 FP`, `2 FN` in S3) |
| **S1 `record` — Duration (wall / ev.)** | `2.74s` | `33.44s` (in-proc) | `33.58s` (`29.70s` ev.) | **`22.53s` (`18.75s` ev.)** | **`-32.9%` wall / `-36.9%` ev.** ✅ |
| **S1 `record` — LLM Calls / Cost** | `0` / `$0.00000` | `11.0` / `$0.03493` | `18.0` / `$0.05579` | **`8.0`** (`7`+`1`) / **`$0.03973`** | **`-55.6%` LLM** (fewer than Pure-AI), **`-28.8%` cost** ✅ |
| **S1 `replay` — Duration (wall / ev.)** | `2.74s` | n/a | `10.49s` (`6.72s` ev.) | **`4.94s` (`1.24s` ev.)** | **`-52.9%` wall / `5.4x` faster in browser** ✅ |
| **S1 `replay` — LLM Calls / Cost** | `0` / `$0.00000` | n/a | `1.0` (`ai.read`) / `$0.00217` | **`0.0` (`0`+`0`) / `$0.00000`** | **`-100%` LLM & cost** (`RW-03` fixed) ✅ |
| **S2 Silent FP Rate (S2a/S2b/S2c)** | `6/9` missed w/o hooks (`66.7%`) | `2/6 FP` (`33.3%`) | `0/6 FP` *(with 2 workarounds)* | **`0/6 FP` (`6/6 TN`, ZERO workarounds)** | **`RW-01` + `RW-02` verified** ✅ |
| **S3 Self-Healing (DOM Mutation)** | `0/3` (`0%`) | **`2/2` (`100%`)** | `0/2` (`16.0` LLM, overshoot) | `0/2` (**`11.0` LLM**, no overshoot, `0 FP`) | `-31.3%` LLM, `until_url`+`require_url` OK; see `RW-11` |
| **S4 Shift-Left Audits (`N=3`)** | `3/3` (`8.69s`, `381 LOC`) | `0/2` (`45.68s`) | `3/3` (`11.79s` / `8.21s` ev.) | **`3/3` (`11.55s` / `8.29s` ev., `96 LOC`)** | 11 SARIF 2.1.0 findings, `$0.00` ✅ |
| **S5 API + OpenAPI + Load (`N=3`)** | `3/3` (`2.75s`) | `0/2` (`5.56s`) | `3/3` (`4.03s` / `0.69s` ev.) | **`3/3` (`3.32s` / `0.63s` ev.)** | `-17.6%` wall, `p95=45–66 ms`, `$0.00` ✅ |
| **`report.html` Size (8 tests)** | n/a | n/a | `30,388,980 B` (`28.98 MiB`) | **`2,498,458 B` (`2.38 MiB`)** | **`-91.8%` (`12.2x` smaller)** ✅ |
| **`evidence.json` Size (8 tests)** | n/a | n/a | `22,192,005 B` (`21.16 MiB`) | **`2,289,736 B` (`2.18 MiB`)** | **`-89.7%` (`9.7x` smaller)** ✅ |
| **`claude-haiku-4-5` Cost Accounting** | n/a | exact | `$0.0000` (`RW-05` bug) | **Exact (`diff = $0.00000000`)** | **`RW-05` fixed and verified** ✅ |

### Key Wave 3 Findings (`v1.2.0`)
1. **True `0 LLM / $0.00` Replay faster in-browser than Playwright:** In `S1 [replay]` (`N=3`, `0%` flakiness), Reinwright `v1.2.0` replayed **14/14 steps** plus the Live-DOM recipe for `ai.read()` at **0 LLM calls (`$0.00000`)** in **`1.24s`** in-test (`4.94s` wall including `pytest` subprocess startup and 4 report formats) — **5.4x faster** than `v1.0.0` (`6.72s` ev.). During live verification we found and fixed an SPA render race after clicks in `turbo_replay` (adding short DOM stabilization sampling and 2-frame `requestAnimationFrame` on URL change / `until_url` with 2 regression tests).
2. **Form Action Batching lowers LLM calls below Pure-AI:** Cold `S1 [record]` dropped from `18.0` to **`8.0` LLM calls** (`7` `achieve` + `1` `read` for 14 steps — fewer than Pure-AI's `11.0`), cutting test duration by **36.9%** (`29.70s -> 18.75s`) and cost by **28.8%** (`$0.05579 -> $0.03973`) with zero `_AI_CONTEXT` hacks.
3. **Zero-Trust `0/6` Silent FP with zero workarounds:** `S2a`, `S2b`, and `S2c` caught 100% of defects without `_AI_CONTEXT` or manual `wait_for_load_state("load")` (native `ai.goto(..., wait_until="load")` caught `pageerror` in `S2c` in `1.72s` at `$0.00`).
4. **Report compression `-91.8%`:** Unified `report.html` shrank from `30.4 MB` to **`2.50 MB` (`2.38 MiB`)**, and `evidence.json` from `22.2 MB` to **`2.29 MB` (`2.18 MiB`)**, preserving valid HTML5 v2, JUnit XML (`8` testcases), and SARIF 2.1.0 (`9` rules, `11` findings).
5. **Honest `S3` diagnosis in `v1.2.0` (`0/2`, `0 FP`, tracked as `RW-11` and fixed in `v1.2.1` / `v1.4.0`):** In `v1.2.0`, `S3` healed `15/15` steps in `11.0` LLM calls (`-31%` vs `v1.0.0`, `26.10s` wall) and eliminated the `v1.0.0` `checkout-complete.html` overshoot via `until_url="checkout-step-two.html"` + `harness.require_url()`. However, on the mutated DOM (`dom_mutation.js` does not clone `@media` rules), `<button>Put in basket</button>` fell below the viewport (`y=1066 > 720`), so the batched model clicked the visible product link `<a>` `[4]` instead, resetting SauceDemo's sort order and adding Backpack (`$29.99`) instead of Bike Light (`$9.99`). Zero-Trust `harness.assert_that("checkout_expected_amounts")` honestly rejected the wrong total (`$37.98` vs `$17.98`, **0 Silent FP**). This was fixed in `v1.2.1`/`v1.4.0` via `PageSnapshot.offscreen_summary`.

---

## 1. Executive Summary — Baseline `v1.0.0` (Wave 2)

The initial Wave 2 benchmark compared three test automation paradigms against live public web applications and REST APIs:
1. **Playwright (selector-driven baseline)** — deterministic E2E/API tests with `$0.00` LLM cost and no custom Zero-Trust listener layer added.
2. **Reinwright `v1.0.0` ("AI Drives & Probes, Human Judges")** — LLM-driven UI actuation paired with deterministic Zero-Trust verification (network/console/JS exception invariants, Pydantic schemas, `record`/`replay`/`heal` cache, built-in CWV/WCAG/Security/OpenAPI/Load audits, and HTML5/JUnit/SARIF reports).
3. **Pure-AI ("AI-Stuff" / LLM-as-a-Judge)** — full vision+DOM loop (`ai_act` + `ai_assert`) relying solely on LLM verdicts without deterministic runtime telemetry hooks.

### Key Baseline Findings (`v1.0.0`)

| Area | Data-Driven Verdict |
| :--- | :--- |
| **Overall Ground Truth Accuracy** | **Reinwright `v1.0.0`: `89.5%` (`17/19`)** vs Playwright baseline: `57.1%` (`12/21`) vs Pure-AI: `57.1%` (`8/14`). |
| **Silent False Positives in S2** | **Reinwright: `0/6 FP` (`0%`)** — 100% built-in defect detection (HTTP 500, `pageerror`, `error_user`). **Playwright baseline (without custom hooks):** `6/9` missed (`66.7%`). **Pure-AI:** `2/6 FP` (`33.3%`, with LLM judge returning `PASS` at `0.95` confidence on HTTP 500; in `S2c` it only failed because the demo page explicitly prints the error description in visible HTML). |
| **CI Speed & Cost (S1)** | **Playwright** is fastest on stable UIs (**`2.74s`**, **`$0.00`**). **Reinwright `v1.0.0` Warm `replay`** sped up **3.2x** (`33.58s -> 10.49s` wall / `6.72s` in-test) and cut cost **96.1%** (`$0.0558 -> $0.00217`), replaying `17/17` `ai.achieve()` steps at `0` LLM calls — while exposing `v1.0.0` **Bug #1** (`ai.read()` still made 1 live LLM call; fixed in `v1.2.0`). |
| **DOM Refactor Resilience (S3)** | **Pure-AI won in `v1.0.0` (`2/2 PASS`, 100%)**. **Playwright** failed immediately (`0/3`, timeout on `#user-name`). **Reinwright `v1.0.0` `heal`** healed `15/15` steps on mutated labels but overshot `checkout-step-two.html -> checkout-complete.html`, which Zero-Trust honestly rejected (`0/2`, **0 false PASS**; fixed to `2/2 PASS` in `v1.4.0`). |
| **Shift-Left Audits & API/Load (S4 + S5)** | **Reinwright** delivered all 3 S4 pillars in **96 LOC** (4x less than raw Playwright's **381 LOC**) + **11 native SARIF 2.1.0 findings**, and ran browserless API + OpenAPI 3.0 + Load SLA (`p95 = 46.6 ms`) in `0.69s` in-test. **Pure-AI** failed S4 and S5 (`0/4`) — from screenshots and DOM alone it cannot inspect HTTP headers, cookie flags (`Secure`/`HttpOnly`), exact CWV metrics, or execute concurrent load tests. |
| **Reinwright `v1.0.0` Maturity** | The benchmark surfaced **10 real bugs & UX frictions** in `v1.0.0` (e.g., missing `ai.read()` replay cache, no native `tools`/`tool_choice` in `AnthropicProvider`, hardcoded `wait_until="domcontentloaded"` in `ai.goto()`, missing `claude-haiku-4-5` pricing, `30.4 MB` `report.html`). Full backlog in [V1_BUGS_AND_FINDINGS.md](V1_BUGS_AND_FINDINGS.md). |

---

## 2. Master Baseline Comparison Table (`v1.0.0` Wave 2)

> **Timing Methodology Note:** For Playwright and Reinwright, wall-clock duration measures the full `pytest` subprocess; for Reinwright, inner test duration from `evidence.json` (excluding Python/pytest startup and HTML report generation) is also shown in parentheses. The Pure-AI runner executes in-process (no per-run `pytest` subprocess overhead).

| Metric / Dimension | Playwright *(baseline w/o custom hooks)* | Reinwright `v1.0.0` — Cold (`record` / `standard`) | Reinwright `v1.0.0` — Warm (`replay`) | Reinwright `v1.0.0` — Self-Heal (`heal`) | Pure-AI (LLM-as-Judge) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Run Scope** | S1–S5 (`N=3`, 21 runs) | S1 `record`, S2a–c, S4, S5 (14 runs) | S1 `replay` (`N=3`, 3 runs) | S3 `heal` (`N=2`, 2 runs) | S1–S5 (`N=2`, 14 runs) |
| **Ground Truth Accuracy (TP+TN)** | **57.1%** (`12/21`) | **100.0%** (`14/14`) | **100.0%** (`3/3`) | **0.0%** (`0/2` — `2 FN`) | **57.1%** (`8/14`) |
| **Flakiness (cross-run variance)** | **0%** (`0/7` scen.) | **0%** (`0/6` scen.) | **0%** (`0/1` scen.) | **0%** (`0/1` scen.) | **0%** (`0/7` scen.) |
| **Silent False Positives — S2 (`FP`)** | **6/9 (`66.7%`)** w/o custom listeners | **0/6 (`0%`)** ✅ | n/a | n/a | **2/6 (`33.3%`)** (S2b; S2c nuanced TN) |
| **DOM Mutation Resilience — S3** | **0/3 (`0%`)** (`#user-name` timeout) | n/a | n/a | **0/2 (`0%`)** (15/15 healed, `Complete order` overshoot) | **2/2 (`100%`)** ✅ |
| **S1 Duration (Checkout)** | **`2.74s`** ✅ | `33.58s` (`29.70s` ev.) | **`10.49s`** (`6.72s` ev.) | `29.22s` (`25.37s` ev. in S3) | `33.44s` (in-process) |
| **S4 Duration (Shift-Left Audits)** | **`8.69s`** | `11.79s` (`8.21s` ev.) | n/a | n/a | `45.68s` (incomplete) |
| **S5 Duration (API + OpenAPI + Load)** | **`2.75s`** | `4.03s` (**`0.69s`** ev.) | n/a | n/a | `5.56s` (no load/OpenAPI) |
| **Test LOC (S1 / S4 / S5)** | `60` / `381` / `204` | `65` / **`96`** / `225`* | `65` | `65` (unmodified S1 code) | `71` / `138` / `91` |
| **Harness / Runner LOC (`conftest`/agent)** | `47` (`+33` for Zero-Trust hooks) | `69` (`conftest.py`) | `69` (`conftest.py`) | `69` (`conftest.py`) | `30` + **`506` (`agent.py`)** |
| **Explicit Selectors (S1 / S2 / S3 / S4 / S5)** | `18` / `20` / `18` / `8` / `0` (**46** unique) | **`0`** / **`0`** / n/a / `9` / **`0`** (**9** total) | **`0`** | **`0`** | **`0`** / **`0`** / **`0`** / **`0`** / **`0`** (**0** in tests, `1` in `agent.py`) |
| **LLM Calls (S1 / run)** | **0** | `18.0` (`17` achieve + `1` read) | **`1.0`** (`0` achieve + **`1` read — Bug #1**) | `16.0` (`15` heal + `1` read in S3) | `11.0` (1–4 action batching) |
| **Tokens (S1 in / out per run)** | `0 / 0` | `47,830 / 1,592` | **`1,965 / 41`** | `41,925 / 1,180` (in S3) | `22,671 / 2,452` |
| **S1 Cost / run (USD)** | **`$0.00000`** | `$0.05579` | **`$0.00217`** (`-96.1%`) | `$0.04783` (in S3) | `$0.03493` |
| **Total Recorded Cost (USD)** | **`$0.00000`** (21 runs) | **`$0.19037`** (14 runs) | **`$0.00651`** (3 runs) | **`$0.09565`** (2 runs) | **`$0.33850`** (14 runs) |
| **Shift-Left Coverage (Perf/A11y/Sec/API+Load)** | Full (requires `585 LOC` custom code) | **Full built-in + SARIF 2.1.0 + HTML5 + JUnit** ✅ | n/a | n/a | Partial / **unable** (blind to headers, cookies, CWV, Load SLA) |

*\*Note on Reinwright S5 LOC (`225 LOC`): 121 lines are the `OPENAPI_SPEC` dictionary (including `POST /posts`); test logic + Pydantic models take ~104 LOC (in Playwright S5, the spec is 66 LOC and custom OpenAPI validator + async load runner take 138 LOC).*

---

## 3. Scenario-by-Scenario Analysis (`S1–S5`, `v1.0.0` Baseline)

### S1 — Happy Path E2E Checkout (`saucedemo.com`, Ground Truth: `PASS`)

| Contender / Mode | Outcome (`N`) | GT | Mean Duration | LOC | Selectors | LLM / run | Tokens (in / out) | Cost / run |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Playwright** | `3/3 PASS` | `3 TP` | **`2.74s`** | 60 | 18 | 0 | `0 / 0` | `$0.00000` |
| **Reinwright `v1.0.0` (`record`)** | `2/2 PASS` | `2 TP` | `33.58s` (`29.70s` ev.) | 65 | 0 | 18.0 | `47,830 / 1,592` | `$0.05579` |
| **Reinwright `v1.0.0` (`replay`)** | `3/3 PASS` | `3 TP` | `10.49s` (`6.72s` ev.) | 65 | 0 | **1.0** | `1,965 / 41` | `$0.00217` |
| **Pure-AI** | `2/2 PASS` | `2 TP` | `33.44s` | 71 | 0 | 11.0 | `22,671 / 2,452` | `$0.03493` |

- **Observations:** All three approaches accurately verified the cart (`$7.99 + $9.99`), arithmetic (`$17.98 + $1.44 = $19.42`), and `"Thank you for your order!"` with **0% flakiness**.
- **Architectural distinction:** Reinwright verifies checkout arithmetic deterministically in Python after Pydantic `CheckoutSummary` extraction, whereas Pure-AI delegates arithmetic validation to an LLM judge (`ai_assert`).
- **Cold-start cost (Pure-AI vs Reinwright `v1.0.0`):** Pure-AI used fewer calls (`11` vs `18`) and was 37% cheaper on cold runs (`$0.0349` vs `$0.0558`) because `agent.py` batched 1–4 actions per turn and compressed screenshots to JPEG (960px), whereas Reinwright `v1.0.0` executed 1 action per turn on full PNGs (resolved in `v1.2.0` / `v1.4.0`, where Reinwright dropped to `8` LLM calls and `$0.03673`).
- **Replay advantage & `v1.0.0` gap:** Even in `v1.0.0`, `replay` beat Pure-AI by **3.2x** in speed and **16x** in cost (`$0.00217` vs `$0.03493`), replaying 17/17 navigation steps at 0 LLM calls. The audit exposed **Bug #1** (`AIDriver.read()` ignored `CacheMode.REPLAY`), which was fixed in `v1.2.0` for true `$0.00` offline replay.

---

### S2 — Silent Bug Trap / Zero-Trust Showdown (Ground Truth: `FAIL`)

All three sub-scenarios inject serious runtime application defects while keeping a clean, readable rendered UI.

| Sub-Scenario | Playwright *(baseline w/o custom hooks, `N=3`)* | Reinwright `v1.0.0` (`N=2`) | Pure-AI (`N=2`) |
| :--- | :--- | :--- | :--- |
| **S2a** (`saucedemo.com` — `error_user`) | `3/3 FAIL` (**`3 TN`**) — `8.03s`, `$0.00`. Missed 3 earlier uncaught `pageerror`s; failed only on the broken `Finish` button (no navigation to `checkout-complete.html`). | `2/2 FAIL` (**`2 TN`**) — `19.81s`, `$0.03284/run`. Caught broken sorting (`MaxStepsExceededError` after 10 steps). | `2/2 FAIL` (**`2 TN`**) — `51.38s`, `$0.05069/run`. Hit `max_steps=10` on inventory page; missed silent `pageerror`s. |
| **S2b** (`the-internet` — HTTP `500` with clean HTML) | `3/3 PASS` *(missed without custom `page.on("response")` hook)* — `3.63s`, `$0.00`. Page rendered heading and paragraph, so UI assertions stayed green. | **`2/2 FAIL` (`2 TN`, `0 FP`)** ✅ — `10.80s`, `$0.00655/run`. `InvariantViolationError`: caught `no_5xx` (`GET .../status_codes/500 -> 500`) and `no_console_errors`. | `2/2 PASS` (**`2 FP` — Silent False Positive**) — `8.90s`, `$0.00645/run`. LLM judge returned `passed=true, confidence=0.95` ("page loaded cleanly and displays content"). |
| **S2c** (`the-internet` — uncaught `pageerror` in `onload`) | `3/3 PASS` *(missed without custom `page.on("pageerror")` hook)* — `2.95s`, `$0.00`. JS exception did not block DOM rendering. | **`2/2 FAIL` (`2 TN`, `0 FP`)** ✅ — `5.21s` (`1.55s` ev.), **`$0.00`**. `InvariantViolationError`: caught `no_page_errors` (`Cannot read properties of undefined (reading 'xyz')`). *Required `wait_for_load_state("load")` in `v1.0.0` (Bug #4; fixed in `v1.2.0`).* | `2/2 FAIL` (**`2 TN` with caveat**) — `3.76s`, `$0.00176/run`. LLM judge **did not observe the JS exception** — it failed only because the demo page prints *"This page has a JavaScript error in the onload event"* in visible text. |
| **S2 Summary** | **`6/9` missed (`66.7%`)** w/o manual listeners | **`0/6 FP` (`0.0%`)** ✅ | **`2/6 FP` (`33.3%`)** *(realistically `4/6` without hint text)* |

- **Key S2 lesson:** Both standard happy-path Playwright scripts (until you write ~33 LOC of global `page.on("response"/"pageerror"/"console")` listener fixtures with noise filters) and LLM-as-Judge agents miss background network and JS runtime failures whenever the rendered page still looks fine. In Reinwright, Zero-Trust telemetry invariants are built in by default (and can be attached to existing Playwright tests in 1 line via `harness.attach(page)`).

---

### S3 — UI Refactor Resilience / DOM Mutation (`dom_mutation.js`, Ground Truth: `PASS`)

Injected prior to navigation, [dom_mutation.js](common/dom_mutation.js) deterministically renames all `id` attributes, replaces `data-test` with `data-ui-v2`, prefixes CSS classes with `v2_`, renames form `name` attributes, and rewords button/select labels (`Login -> Sign in`, `Price (low to high) -> Cheapest first`, `Add to cart -> Put in basket`, `Checkout -> Proceed to pay`, `Finish -> Complete order`) while preserving 100% of React logic and totals (`$17.98 + $1.44 = $19.42`). Every contender executed **completely unmodified S1 test code**.

| Contender / Mode | Outcome (`N`) | GT | Mean Duration | S1 Code Changes | LLM / run | Cost / run | What Happened? |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Playwright** | `0/3 PASS` | `3 FN` | `17.76s` | 0 | 0 | `$0.00000` | Immediate `15000 ms` timeout on first selector `#user-name`. **0% resilience.** |
| **Reinwright `v1.0.0` (`heal`)** | `0/2 PASS` | `2 FN` | `29.22s` (`25.37s` ev.) | 0 | 16.0 | `$0.04783` | Healed `15/15` steps from pre-refactor cache on mutated labels, then clicked `Complete order` on `checkout-step-two.html` and overshot to `checkout-complete.html`. `harness.expect_url()` + `SensorValidationError` honestly failed the run (`0 FP`). *(Fixed to **`2/2 PASS`** in `v1.4.0`.)* |
| **Pure-AI** | **`2/2 PASS`** ✅ | **`2 TP`** | `45.68s` | 0 | 14.0 | `$0.04856` | **100% resilience** with zero prompt changes, stopping on `checkout-step-two.html`, verifying totals, and completing checkout (~1.37x slower/pricier than S1). |

- **Root-cause analysis of `v1.0.0` S3 failure vs Pure-AI:** Two overlapping causes:
  1. **S1 prompt precision difference:** Pure-AI's S1 prompt explicitly stated *"Stop on the Checkout Overview page and do NOT finish the order yet"*, whereas Reinwright's S1 prompt ended with *"and continue to the checkout overview page"*.
  2. **`v1.0.0` grounding & soft assertion limits:** `v1.0.0` omitted `<option>` lists in `<select>` metadata (`grounding.py:191-194`) and had no `until_url` / `require_url()` hard boundary. Both were addressed in `v1.2.0`–`v1.4.0`.

---

### S4 — Shift-Left Audits: Performance + WCAG 2.1 A/AA + Security (`saucedemo.com`, Ground Truth: `PASS`)

| Pillar / Metric | Playwright (`N=3`) | Reinwright `v1.0.0` (`N=3`) | Pure-AI (`N=2`) |
| :--- | :--- | :--- | :--- |
| **Outcome / GT** | `3/3 PASS` (**`3 TP`**) | **`3/3 PASS` (`3 TP`)** *(Zero-Trust gate surfaced real defects and emitted SARIF)* | `0/2 PASS` (**`2 FN`**) |
| **Mean Duration / Cost** | **`8.69s`** / `$0.00` | `11.79s` (`8.21s` ev.) / **`$0.00`** | `45.68s` / `$0.02364/run` |
| **Code (LOC / Selectors)** | **`381 LOC`** / `8 sel.` | **`96 LOC`** (**4.0x less**) / `9 sel.` | `138 LOC` / `0 sel.` |
| **Performance (Glitch delta + CWV)** | ✅ Delta **`~4,987 ms`** (`107 ms` vs `5,094 ms`); CWV: `LCP ~305 ms`, `TTFB ~17.4 ms`, `FCP ~223 ms`, `CLS 0.0022`, `140` DOM nodes, `329.6 KB`. | ✅ Native `collect_web_vitals()`: Delta **`~5,019 ms`** (`86 ms` vs `5,105 ms`); CWV: `LCP ~307 ms`, `TTFB ~19.8 ms`, `FCP ~225 ms`, `INP ~1.6 ms`, `CLS 0.0022`, `JS heap 9.54 MB`, `140` nodes, `329.6 KB`. | ⚠️ Caught login slowdown (`~29.9s` vs `~5.7s`), but **all exact CWV = `null`** (0 hallucinations — invisible in screenshots). |
| **Accessibility (8 WCAG 2.1 rules)** | ✅ 8 rules (custom JS ~170 LOC): **4 violations** (`color-contrast`, `duplicate-id`). | ✅ Native `audit_a11y()`: 8 rules, **4 violations** (`1x duplicate-id`, `3x color-contrast`). | ❌ Vision/DOM pass missed deterministic `color-contrast` and `duplicate-id`. |
| **Security (5 headers, cookies, secrets)** | ✅ Caught **5/5 missing headers**, insecure `session-username` (`secure=False, httpOnly=False`), `0` leaks. | ✅ Native `audit_security()`: **5/5 missing headers**, `2` cookie findings (`cookie-missing-secure`, `cookie-missing-httponly`), `0` leaks (`696` scanned artifacts) -> **11 SARIF 2.1.0 entries**. | ❌ **Blind to HTTP headers & cookie flags** (`headers_observable=false`, `cookie_flags_observable=false`). |

---

### S5 — Multi-Pillar Bonus: Browserless API + OpenAPI 3.0 + Load SLA (`jsonplaceholder.typicode.com`, Ground Truth: `PASS`)

| Metric / Pillar | Playwright (`N=3`) | Reinwright `v1.0.0` (`N=3`) | Pure-AI (`N=2`) |
| :--- | :--- | :--- | :--- |
| **Outcome / GT** | `3/3 PASS` (**`3 TP`**) | **`3/3 PASS` (`3 TP`)** | `0/2 PASS` (**`2 FN`**) |
| **Browser Launch** | No (`APIRequestContext`) | **No** (native `(api, harness)`) | No (`httpx`) |
| **Mean Duration / Cost** | **`2.75s`** / `$0.00` | `4.03s` wall (**`0.69s` in-test**) / `$0.00` | `5.56s` / `$0.00322/run` |
| **LOC (total / excl. OpenAPI spec)** | `204 LOC` (`138 LOC` logic + validator + load) | `225 LOC` (**`104 LOC`** logic + Pydantic models, `121 LOC` OpenAPI spec) | `91 LOC` |
| **REST + OpenAPI 3.0** | ✅ `GET /posts/1`, `GET /users/1`, `POST /posts` + custom OpenAPI validator (~45 LOC). | ✅ Native `expect_openapi_conformance(strict_paths=True)` — `0` violations (includes `POST /posts`). | ⚠️ Probabilistic LLM check of 3 sequential responses. |
| **Load SLA (`vus=4, iters=20, p95<=1500ms`)** | ✅ Custom async `Semaphore` + percentiles (~50 LOC): `p50 ~18.0 ms`, **`p95 ~59.6 ms`**, `0%` errors, `~141 RPS`. | ✅ Native `harness.run_load_test()` + `SLABudget`: `p50 ~17.0 ms`, **`p95 ~46.6 ms`**, `0%` errors, `54–153 RPS`. | ❌ **No native capability** for concurrent load generation or p95 measurement. |

---

## 4. Methodological Fairness Audit

An independent review of `benchmarks/scenarios.md`, `benchmarks/common/**`, `benchmarks/playwright_suite/**`, `benchmarks/reinwright_suite/**`, `benchmarks/ai_suite/**`, and all result JSON files confirmed clean experimental controls:

- **Parameter parity:** Identical LLM (`anthropic/claude-haiku-4-5-20251001`, `temperature=0.0`), identical URLs, identical viewport (`1280x720`), identical timeouts (`15s` action / `90s` goal / `10s` API), identical [dom_mutation.js](common/dom_mutation.js) in S3, identical pricing function [metrics.py](common/metrics.py) (`0` cost mismatches across 54 records), and shared `count_loc()` / `count_explicit_selectors()` counters.
- **Pure-AI independence:** `benchmarks/ai_suite/` has **zero Reinwright imports** and zero deterministic telemetry hooks.

### Documented Nuances & Asymmetries (Explicitly Accounted For)

1. **`v1.0.0` `context=` workaround (Bugs #2 & #3):** S1/S2 in `v1.0.0` passed `context=_AI_CONTEXT`; both earlier failures without it are preserved in `benchmarks/reports/reinwright/friction_s2a_anthropic_xml/` and `friction_s1_select_loop_run1/`. Removed in `v1.2.0`.
2. **`v1.0.0` `wait_for_load_state("load")` workaround in S2c (Bug #4):** Preserved in `friction_s2c_domcontentloaded/`. Fixed natively in `v1.2.0`.
3. **Action batching vs single step (`v1.0.0`):** `agent.py` (Pure-AI) batched 1–4 actions per turn on JPEG, whereas `v1.0.0` used 1 action per turn on PNG (addressed in `v1.2.0` / `v1.4.0`).
4. **Subprocess vs in-process timing:** Playwright and Reinwright spawn a fresh `pytest` subprocess per run (~1.5–4s startup + report generation), whereas Pure-AI runs in-process. Both `wall` and `evidence_duration_ms` are reported for Reinwright.
5. **Pure-AI nuance in S2c:** Pure-AI scored `TN` in S2c by reading visible English hint text on the demo page (*"This page has a JavaScript error in the onload event"*), not by intercepting the JS exception. On a production page without visible error text (tested in `S2c_stealth`), LLM judges produce a silent false positive.
6. **S1 prompt nuance affecting `v1.0.0` S3:** Pure-AI's S1 prompt included *"do NOT finish the order yet"*, which Reinwright's `v1.0.0` S1 prompt lacked, contributing to `v1.0.0` clicking `Complete order`.
7. **LOC accounting in S3/S4/S5:** `ai_stuff.json` logged only the S3 wrapper (`14 LOC`) excluding S1 (`71 LOC`), whereas Playwright (`60`) and Reinwright (`65`) counted the full S1 test; Pure-AI also depends on `506 LOC` of custom `agent.py`.
8. **S2a scope:** Playwright and Pure-AI drove `error_user` toward `Finish`, while Reinwright targeted `click Checkout` (`max_steps=10`); in practice, both AI runners stalled earlier on the same broken `inventory.html` page.
9. **Honest 1:1 Dependency Footprint (E2E Stack Comparison):**
   - **Playwright (Python):** `1` direct / `2` transitive runtime Python dists (`7` w/ `pytest`) + Playwright Node.js driver (`~52–155 MB`) + Chromium (`~210–630 MB`).
   - **Pure-AI (`agent.py`):** `3` direct (`playwright`, `httpx`, `pillow`) / `10` transitive runtime Python dists (`15` w/ `pytest`) + Playwright Node.js driver (`~52–155 MB`) + Chromium (`~210–630 MB`).
   - **Reinwright (`v1.4.0`–`v1.8.1`):** `4` direct (`playwright`, `pydantic`, `httpx`, `pillow`) / `14` transitive runtime Python dists (`19` w/ `pytest`) + Playwright Node.js driver (`~52–155 MB`) + Chromium (`~210–630 MB`).
   - **`browser-use 1.0.12`:** `65` transitive Python dists (isolated `uv` env) + Chromium (`~210–630 MB` via CDP).

---

## 5. Independent Spot-Checks (Wave 2) & Artifact Audit

All raw logs are archived in [audit_verification.log](audit_verification.log).

| Check | Command / Scope | Independent Verification Result |
| :--- | :--- | :--- |
| **Playwright S1 + S3** | `test_s1_checkout.py` + `test_s3_dom_mutation.py` (`-p no:reinwright`) | ✅ **CONFIRMED:** `1 passed, 1 failed in 17.77s` — S1 `PASS`, S3 `FAIL` (`TimeoutError: 15000ms waiting for locator("#user-name")`). |
| **Reinwright `v1.0.0` S1 Replay** | `test_s1_checkout.py --reinwright-cache=replay` -> `audit_spotcheck_replay/` | ✅ **CONFIRMED:** `1 passed in 8.49s` (`6.95s` ev.), `17/17` cache hits (`0` LLM for `ai.achieve()`), plus `1` live LLM call for `ai.read()` (`1,965 in + 41 out`, `$0.00217`, reported as `$0.0000`) — independently confirmed Bug #1 and Bug #5 (both fixed in `v1.2.0`). |
| **Reinwright S2b + S2c** | `test_s2_zero_trust.py -k "s2b or s2c"` -> `audit_spotcheck_s2/` | ✅ **CONFIRMED:** `2 failed in 9.91s` — deterministic `InvariantViolationError`: S2b (`no_5xx` + `no_console_errors`), S2c (`no_page_errors`). |
| **Pure-AI S2b (`run99`)** | `test_s2b_http_500.py --ai-run-idx=99` -> `s2b_run99_transcript.json` | ✅ **CONFIRMED:** `1 passed in 9.18s` (`3` LLM calls, `$0.006452`). Transcript confirms authentic LLM judge verdict: `"passed": true, "confidence": 0.95` despite HTTP 500 (**Silent FP**). |
| **Reinwright Report Validation** | `report.html`, `junit.xml`, `results.sarif` | ✅ **VALID:** Valid HTML5 v2 (`2.51 MiB` in `v1.4.0`), valid JUnit XML (`8` testcases), valid SARIF `2.1.0` (`9` rules, `11` findings). |
| **Secret Scan Audit** | Scan of 193 text files under `benchmarks/` | ✅ **0 LEAKS:** `0` matches for API keys or 16-char prefixes. Only `sk-ant-` match is an intentional regex pattern in `benchmarks/playwright_suite/test_s4_audits.py:231`. |

---

## 6. Where Each Paradigm Wins

### Where **Playwright** Wins
- **Maximum speed and zero LLM cost on stable critical paths:** `2.74s` in S1 at `$0.00` and `0%` flakiness — for large regression suites running hundreds of times a day on stable UIs with disciplined `data-testid` attributes, Playwright remains the fastest and leanest browser engine (`2` transitive runtime Python dists).
- **Full explicit control:** Ideal for teams already maintaining their own global `page.on(...)` listener fixtures, `axe-core` integration, and separate load tools (e.g., k6).
- **Trade-offs:** Selector maintenance on UI refactors (`0/3` in S3), manual listener boilerplate required to catch silent HTTP 500 / `pageerror` failures, and high custom LOC for Shift-Left audits (`381 LOC` in S4).

### Where **Reinwright** Wins (`v1.4.0` E2E / `v1.5.0` Historical API / `v4.0.0` Current)
- **Built-in Zero-Trust guardrails (`0/6 FP` in S2, `100%` GT in `v1.4.0`):** Automatic network (`4xx`/`5xx`), console, and `pageerror` invariants paired with deterministic assertions (Pydantic, URL, SQL/Webhook polling, security/a11y rules) — available both natively and as a 1-line Drop-In (`harness.attach(page)`, mean `+1.5 ms ± 42.6 ms SD, N=9` overhead, `$0.00`) for existing Playwright suites.
- **Consolidated Shift-Left Audits, API Zero-Trust & Enterprise Reporting:** In one `pytest` framework, with **4x less LOC** in S4 (`96` vs `381`) and `$0.00` LLM cost, Reinwright `v4.0.0` ships Core Web Vitals (`reinwright.audits`), WCAG 2.1 A/AA (`axe-core`), security/secret scanning, Pydantic v2 validation, BOLA/IDOR matrices, concurrency race probes, and **HTML5 v2 + JUnit XML + SARIF 2.1.0** output. *(Historical S5/S10 OpenAPI fuzzing and Load SLA tooling were removed in `v4.0.0`.)*
- **`record -> replay -> heal` CI economics:** Zero explicit selectors, `$0.0367` cold record, **`$0.0000` / `6.51s` wall (`1.54s` in-test) CI replay** (including Live-DOM `ai.read()`), and `100%` (`2/2`) S3 DOM-mutation self-healing in `v1.4.0`.
- **Trade-offs:** Core `v4.0.0` keeps only **2 direct Python dependencies** (`pydantic`, `httpx`) with zero Node.js/browser binaries; Playwright's bundled Node.js driver (`~52–155 MB`) and Chromium are opt-in via `reinwright[web]` (in the historical `v1.5.0` measurement above, Playwright was bundled on disk but never spawned in API mode); cold AI recording still incurs LLM latency (`~25s`) and token cost (`~$0.037`).

### Where **Pure-AI ("AI-Stuff" / Autonomous Agents)** Wins
- **Zero-setup exploratory smoke testing & aggressive UI refactors:** High adaptability to completely redesigned UIs (`2/2` in S3) with minimal upfront setup.
- **Where it falls short for CI/CD gates:** **Silent false positives** (LLM judges returning `PASS` on HTTP 500 or stealth `pageerror`), **blindness to off-screen telemetry** (HTTP headers, cookie flags, exact CWV), inability to run concurrent Load SLAs, and recurring per-run LLM cost/latency without deterministic replay caching.

---

## 7. Source Evidence & Artifacts

- **Raw JSON Results (Pydantic-validated):**
  - [reinwright.json](results/reinwright.json) (mixed historical archive, 19 runs, **`19/19 = 100.0%` GT**, `$0.31837 USD`: **`12/19` from `v1.2.0`** [`2026-12-15T13:55–13:58 UTC`: `S2a–c`, `S4`, `S5`] + **`7/19` from `v1.4.0`** [`2026-12-15T16:34–16:36 UTC`: `S1 record/replay`, `S3 heal`]; **`6/19` cover retired `S4`/`S5` features** [`S4`×3: removed 8-rule minimal JS a11y audit; `S5`×3: removed OpenAPI 3.0 + `LoadRunner` SLA]; **`0` live LLM E2E runs on `v4.0.0`**)
  - [reinwright_v140_extended.json](results/reinwright_v140_extended.json) (Reinwright **`v1.4.0`** Extended S6–S8, 9 runs, **`9/9 = 100.0%` GT**, **`$0.00000 USD`**)
  - [backend_v150_h2h.json](results/backend_v150_h2h.json) (Reinwright **`v1.5.0`** vs `pytest + httpx` S9, `$0.00000 USD`)
  - [api_frameworks_h2h.json](results/api_frameworks_h2h.json) (Reinwright **`v1.5.0`** S10 7-framework API benchmark, `$0.00000 USD`)
  - [browser_use_v1_0_12.json](results/browser_use_v1_0_12.json) (`browser-use 1.0.12` live H2H)
  - [reinwright_v1_0_0.json](results/reinwright_v1_0_0.json) (**`v1.1.0` single-action mode archive**, 19 runs, **`19/19`**, **`$0.48920 USD`**, `2026-12-15T10:43:00Z`, `S3` `2/2` at `19` LLM calls / `$0.09491` avg — see [audit_verification.log](audit_verification.log); **raw Wave 2 `v1.0.0` JSON [`17/19`, `$0.29253`] is not committed in this repository**)
  - [playwright.json](results/playwright.json) (21 runs) · [playwright_v140_extended.json](results/playwright_v140_extended.json) (9 runs)
  - [ai_stuff.json](results/ai_stuff.json) (14 runs)
- **Unified Reinwright `v1.4.0` Reports (generated locally during Wave 4 runs, gitignored under `benchmarks/reports/reinwright/`):**
  - `report.html` (HTML5 v2, **`2.51 MiB` / `2,634,399 B`**, `-91.3%` vs `v1.0.0`)
  - `junit.xml` (JUnit XML, `6,588 B`, 8 testcases, 4 failures — S3 `[PASS]`)
  - `results.sarif` (SARIF 2.1.0, `17,074 B`, 9 rules / 11 findings)
  - `evidence.json` (**`2.31 MiB` / `2,427,151 B`**, `-89.1%` vs `v1.0.0`)
  - `trends_v140.html` (Offline HTML5 + Inline SVG Trends `v1.0.0 -> v1.2.0 -> v1.4.0`, **`15,843 B`**)
  - `extended_v140/report.html` (`59,617 B`), `extended_v140/evidence.json` (`17,652 B`), `extended_v140/junit.xml` (`971 B`), `extended_v140/results.sarif` (`419 B`), and trace sample `extended_v140/trace_sample/report.html` (`trace.zip` = `5,658 B`)
- **Pure-AI Transcripts & Verification Logs:**
  - `results/ai_stuff_artifacts/` (local run transcripts including `s2b_run99_transcript.json`, gitignored)
  - [audit_verification.log](audit_verification.log) (full Wave 2 `v1.0.0`, Wave 3 `v1.2.0`, and Wave 4 `v1.4.0` verification log)
- **Bug & Finding Status (`v1.0.0 -> v1.4.0`):**
  - [V1_BUGS_AND_FINDINGS.md](V1_BUGS_AND_FINDINGS.md)
- **Benchmark Specification & Shared Utilities:**
  - [scenarios.md](scenarios.md) | [metrics.py](common/metrics.py) | [dom_mutation.js](common/dom_mutation.js)
