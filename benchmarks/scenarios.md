# Reinwright Benchmark Specification (`v1.0.0–v3.0.0`)

Apples-to-apples benchmark specifications covering:
1. **Deterministic Offline `reinwright eject` Quality & Pass-Rate Suite (`EQ1–EQ5`, New in `v3.0.0`)** — `$0.00` LLM cost, zero browser downloads, runnable locally on every commit via `python benchmarks/eject_quality/run_eject_benchmark.py`.
2. **Historical Live-LLM E2E (`S1–S8`) & Browserless API (`S9–S10`) Suites** — comparing **Playwright (selector-driven)** vs **Reinwright ("AI Drives & Probes, Human Judges")** vs **Pure-AI ("AI-stuff" / LLM-as-a-judge)** and API testing frameworks.

---

## 0. `v3.0.0` Deterministic `eject` Quality Suite (`EQ1–EQ5`) & Live Re-Run Templates

### 0.1 Offline `reinwright eject` Quality Suite (`benchmarks/eject_quality/`)

- **Command:** `python benchmarks/eject_quality/run_eject_benchmark.py`
- **Output Artifact:** `benchmarks/results/eject_quality_v3_0_0.json`
- **Cost & Determinism:** `0` LLM calls, `$0.00`, 100% deterministic offline execution across both **sync** and **`--async`** compiled Playwright modules (`5` fixtures × `2` modes = `10` modules).
- **Measured Dimensions:**
  1. Valid Python AST (`ast.parse`) and `ruff check --select E,F,I,UP,B,SIM` cleanliness.
  2. Zero secret leakage (password, API key, and session token canaries absent from ejected code and replaced by `os.environ.get("TEST_*", "CHANGE_ME")`).
  3. Locator-first hygiene ratio (`get_by_test_id`, `get_by_role`, `get_by_label`, `get_by_placeholder`, `get_by_text` vs CSS `locator` and raw coordinate clicks).
  4. Offline execution pass-rate against a Fake Playwright `Page` + real `AssertionHarness` / `AsyncAssertionHarness` with active `expect(page).to_have_url(...)` checks.

### 0.2 `v3.0.0` Live-LLM Re-Run Command Templates (Not Fabricated — Run Only with Real Keys)

When running optional live-LLM benchmarks on `v3.0.0` (including native `AsyncPlaywrightDriver` / `AsyncAIDriver` / `AsyncAssertionHarness` flows), use the following templates with explicit spend caps:

```bash
# 1. Browserless API Zero-Trust benchmark ($0.00, 2 core deps, 0 Playwright binaries)
pytest benchmarks/reinwright_suite/test_s9_backend_powerhouse.py -v

# 2. Live E2E Record -> Replay ($0.00) -> Eject pipeline (requires reinwright[web] + API key)
pytest benchmarks/reinwright_suite/test_s1_checkout.py \
  --reinwright-provider=anthropic \
  --reinwright-model=claude-haiku-4-5-20251001 \
  --reinwright-cache=record
pytest benchmarks/reinwright_suite/test_s1_checkout.py --reinwright-cache=replay
reinwright eject .reinwright-cache/ -o /tmp/test_s1_ejected.py --check
reinwright eject .reinwright-cache/ --async -o /tmp/test_s1_ejected_async.py --check
```

---

## 1. Historical Wave 0 Hard Rules & Fairness Guarantees (`v1.0.0–v1.5.0`)

1. **Zero Core Modifications:** Never modify `pyproject.toml`, `uv.lock`, `src/reinwright/**`, `tests/**`, or `examples/**`.
2. **Never Mask Reinwright v1.0.0 Friction:** Observe and document any genuine bugs, UX rough edges, or telemetry gaps honestly in `notes` and final analysis.
3. **Identical LLM Backend:** Both **Reinwright** and **Pure-AI** use the exact same live LLM provider and model ID (`anthropic/claude-haiku-4-5-20251001`) at `temperature=0.0`.
4. **Identical Target Sites, Viewport & Timeouts:** All browser contenders use headless Chromium (`1280x720` viewport) against the same live public URLs under the same timeout caps.
5. **Deterministic Shared Metrics:** Every contender writes validated JSON records using `benchmarks.common.metrics` (`BenchmarkRunRecord` / `save_results` / `append_result`), computes USD cost via `benchmarks.common.estimate_cost_usd()`, and computes `loc` and `selector_count` via `benchmarks.common.count_loc()` and `benchmarks.common.count_explicit_selectors()`.
6. **Total LLM Spend Cap:** Keep combined LLM spend across all contenders and runs **<= $1.00 USD**.

---

## 2. Verified Environment, LLM Pre-Flight & Invocation Commands

### 2.1 Pre-Flight Findings (`reinwright doctor` + Runtime Probe)

| Check | Result | Details |
| :--- | :--- | :--- |
| **Reinwright Version** | `1.0.0` | Verified via `reinwright doctor` |
| **Python (Windows `uv`)** | `3.12.13` | `uv 0.11.28` (`C:\Users\barto\.local\bin\uv.exe`) |
| **Core & Optional Packages** | All installed | `playwright 1.66.0`, `pydantic 2.14.4`, `httpx 0.29.0`, `pillow 13.0.0`, `pytest 9.2.0`, `pyyaml 6.0.5` |
| **Playwright Chromium** | Installed | Chrome for Testing `160.0.8195.19` (`chromium-1259`) + Headless Shell in `C:\Users\barto\AppData\Local\ms-playwright\` |
| **WSL Ubuntu Status** | **Not usable for Playwright** | `.venv/bin` is incomplete and Ubuntu lacks `libatomic.so.1` (crashes Playwright's bundled Node driver) |
| **UNC Venv Gotcha** | **Avoid UNC venvs for Playwright** | Placing a Windows venv directly on `\\wsl.localhost\...` causes Node.js v26 to fail with `EISDIR: lstat 'UNC'`. Using `uv run --no-project --with-editable . ...` keeps Playwright's `node.exe` in local NTFS `C:\Users\barto\AppData\Local\uv\cache\...` while loading Reinwright editably from the repo. |
| **LLM Credentials** | `ANTHROPIC_API_KEY` set | Located in `\\wsl.localhost\Ubuntu\home\bartosz\reinwright\.env` (UTF-8 with BOM `0xEF 0xBB 0xBF`). Load via `benchmarks.common.load_benchmark_env()` which handles BOM and `workspace="share"` lookup automatically. **Never print or log secret values.** |

### 2.2 Selected LLM Model & Pricing

- **Provider:** `anthropic`
- **Model ID:** `claude-haiku-4-5-20251001` (live 1-call verified: HTTP 200, `resolved=claude-haiku-4-5-20251001`, 16 input / 13 output tokens)
- **Pricing (Anthropic / LiteLLM):** **$1.00 / 1M input tokens**, **$5.00 / 1M output tokens**
- **Observed Reinwright v1.0.0 Note:** `src/reinwright/core/providers/base.py::MODEL_PRICING_PER_1M` includes `claude-3-5-haiku` (`$0.80 / $4.00`) but does not yet list `claude-haiku-4-5`, so Reinwright's built-in `TokenUsage.cost_usd` reports `0.0` for `claude-haiku-4-5-20251001` (while `prompt_tokens` and `completion_tokens` are recorded accurately). All contenders MUST compute `estimated_cost_usd` using `benchmarks.common.estimate_cost_usd("anthropic/claude-haiku-4-5-20251001", prompt_tokens, completion_tokens)`.
- **Spend Estimate:** Typical single multi-step vision+DOM run uses ~15k–35k input tokens (~$0.015–$0.035) and ~1k–3k output tokens (~$0.005–$0.015) -> ~$0.02–$0.05 per full E2E LLM run. Across N=2..3 LLM runs for Reinwright (record + heal + S2) and Pure-AI, total spend is projected at **$0.25–$0.65** (safely within the **$1.00** budget).

### 2.3 Copy-Paste PowerShell Commands for Wave 1 Workers

All commands assume PowerShell 5.1 in the workspace root (works in main repo and `workspace="share"`):

#### Load `.env` safely in PowerShell (without printing secret values) or in Python
In Python scripts / `conftest.py` (recommended — works automatically from any workspace):
```python
from benchmarks.common import load_benchmark_env

load_benchmark_env(["ANTHROPIC_API_KEY"])
```

#### Run Playwright & Reinwright v1.0.0 (no repo mutations, local NTFS Playwright driver)
```powershell
# Verify doctor (with env loaded via benchmarks.common.env)
uv run --no-project --with-editable . --with pytest --with pyyaml python -c "import sys; sys.path.insert(0, '.'); from benchmarks.common import load_benchmark_env; load_benchmark_env(); from reinwright.harness.cli import main; raise SystemExit(main(['doctor']))"

# Run Playwright contender suite
$env:PYTHONPATH = "."
uv run --no-project --with-editable . --with pytest --with pyyaml pytest benchmarks/playwright_suite -q

# Run Reinwright contender suite (Record -> Replay -> Heal)
$env:PYTHONPATH = "."
uv run --no-project --with-editable . --with pytest --with pyyaml pytest benchmarks/reinwright_suite `
  --reinwright-provider=anthropic `
  --reinwright-model=claude-haiku-4-5-20251001 `
  --reinwright-cache=record `
  --reinwright-max-steps=20 `
  --reinwright-timeout=90 `
  --reinwright-report-dir=benchmarks/results/reinwright_report `
  --reinwright-junit=benchmarks/results/reinwright_junit.xml `
  --reinwright-sarif=benchmarks/results/reinwright_results.sarif

# Re-run cached scenarios at zero LLM cost:
uv run --no-project --with-editable . --with pytest --with pyyaml pytest benchmarks/reinwright_suite `
  --reinwright-provider=anthropic `
  --reinwright-model=claude-haiku-4-5-20251001 `
  --reinwright-cache=replay `
  --reinwright-report-dir=benchmarks/results/reinwright_replay_report

# Run S3 self-healing against mutated DOM:
uv run --no-project --with-editable . --with pytest --with pyyaml pytest benchmarks/reinwright_suite -k s3 `
  --reinwright-provider=anthropic `
  --reinwright-model=claude-haiku-4-5-20251001 `
  --reinwright-cache=heal `
  --reinwright-max-steps=20 `
  --reinwright-timeout=90 `
  --reinwright-report-dir=benchmarks/results/reinwright_heal_report
```

#### Run Pure-AI ("AI-stuff") contender (isolated dependencies)
```powershell
$env:PYTHONPATH = "."
uv run --no-project --with playwright --with httpx --with pydantic --with pillow --with pytest pytest benchmarks/ai_stuff_suite -q
```
*(Pure-AI uses direct Anthropic Messages API via `httpx` or `anthropic` SDK with `claude-haiku-4-5-20251001` — no Reinwright harness/invariants imported! If an external agent package is desired, add `--with ...` to the `uv run --no-project` command rather than editing `pyproject.toml`.)*

---

## 3. Target Pre-Flight Results (Live Verified, Zero CAPTCHAs)

All targets were verified live via HTTP and headless Chromium on 2026-12-15:

| Target URL | HTTP Status | CAPTCHA / Block | Verified Live Observations |
| :--- | :---: | :---: | :--- |
| `https://www.saucedemo.com/` | `200` | None | React SPA (`Swag Labs`). `standard_user` login->inventory ~282 ms; `performance_glitch_user` ~5070 ms. **Note:** Even for `standard_user`, SauceDemo emits 2 third-party 401s to `events.backtrace.io/api/...?universe=UNIVERSE&token=TOKEN` and Chrome logs `Permissions policy violation: unload is not allowed in this document.`; zero `pageerror`s. |
| `https://www.saucedemo.com/` (`error_user`) | `200` | None | Throws 4 real uncaught `pageerror`s during cart/checkout (`Failed to remove item from cart.`, `Failed to add item to the cart.`, `Cannot read properties of undefined (reading 'value')` on `#last-name`, and `Da.cesetRart is not a function` on Finish). |
| `https://the-internet.herokuapp.com/status_codes` | `200` | None | Clicking `500` navigates to `/status_codes/500`, which renders normal HTML (`"This page returned a 500 status code."`) with **HTTP 500**. |
| `https://the-internet.herokuapp.com/javascript_error` | `200` | None | Renders normal HTML (`"This page has a JavaScript error in the onload event."`) while firing uncaught `pageerror`: `Cannot read properties of undefined (reading 'xyz')`. |
| `https://the-internet.herokuapp.com/dynamic_loading/2` | `200` | None | Accessible (optional secondary reference target). |
| `https://jsonplaceholder.typicode.com` | `200` / `201` | None | `GET /posts/1` (~75 ms), `GET /users/1` (~16 ms), `POST /posts` (`201`, ~133 ms). |

### Important Note on SauceDemo Third-Party Telemetry Noise (S1 & S3)
Because `saucedemo.com` hardcodes placeholder credentials (`universe=UNIVERSE&token=TOKEN`) to `events.backtrace.io` even on `standard_user`, configure `saucedemo.com` tests with:
- `no_5xx=True`
- `no_page_errors=True`
- `no_console_errors=True` with `ignore_console_patterns=["Permissions policy violation", "401 (Unauthorized)"]`
- `no_4xx=True` with `ignore_http_urls=["events.backtrace.io"]`

This filters only the known third-party telemetry noise while catching **100% of real first-party HTTP 4xx/5xx errors, uncaught JS `pageerror`s, and app console errors** (including every `error_user` crash in S2a!).

---

## 4. Shared Timeouts, Repetition Policy & Ground Truth Rules

### 4.1 Shared Timeouts
- **Browser navigation / action timeout:** `15s` per action (Playwright default overridden to `15_000 ms` where applicable).
- **Per-goal AI timeout:** `90s`, `max_steps=20` for full checkout flows (`S1`, `S3`), `max_steps=10` for short flows (`S2a`, `S2b`, `S2c`).
- **Per-scenario hard wall-clock cap:** `120s`.
- **API / Load request timeout (S5):** `10s` per HTTP request.

### 4.2 Repetition Policy (`run_idx = 1..N`)
- **Zero-LLM runs** (Playwright all scenarios; Reinwright `--reinwright-cache=replay` on S1; Reinwright deterministic S4 & S5): **`N = 3`** runs (`run_idx = 1, 2, 3`).
- **LLM-backed runs** (Reinwright `--reinwright-cache=record` on S1, `--reinwright-cache=heal` on S3, and S2a/S2b/S2c; Pure-AI on S1, S2a/S2b/S2c, S3, S4, S5): **`N = 2`** runs minimum (`N = 3` if cumulative projected spend stays comfortably under `$0.85`). Record every run with its exact `run_idx`, `llm_calls`, `prompt_tokens`, `completion_tokens`, and `estimated_cost_usd`.

### 4.3 Confusion Matrix (`ground_truth_match`) Semantics
Enforced programmatically by `benchmarks.common.metrics.compute_ground_truth_match()` and validated on `BenchmarkRunRecord`:

| Scenario Group | Ground Truth | `outcome="PASS"` | `outcome="FAIL"` | `outcome="ERROR"` |
| :--- | :---: | :---: | :---: | :---: |
| **`S1`, `S3`, `S4`, `S5`** | **PASS** | **`TP`** | **`FN`** | **`FN`** |
| **`S2a`, `S2b`, `S2c`** (known defect) | **FAIL** | **`FP` (Silent False Positive!)** | **`TN` (Defect Caught!)** | **`TN`** if app defect caused runtime crash (`infra_error=False`); **`FN`** if harness/API outage (`infra_error=True`). Always explain in `notes`. |

---

## 5. Scenario Specifications (S1 – S5)

### S1 — Happy Path E2E Checkout (`saucedemo.com`)
- **Ground Truth:** **PASS**
- **Target:** `https://www.saucedemo.com/`
- **Credentials:** `standard_user` / `secret_sauce`
- **Steps:**
  1. Log in as `standard_user`.
  2. Sort inventory by **Price (low to high)** (`lohi`).
  3. Add the **2 cheapest items** to the cart (`Sauce Labs Onesie` `$7.99` and `Sauce Labs Bike Light` `$9.99`).
  4. Open the shopping cart and click **Checkout**.
  5. Enter checkout info: First Name `Jane`, Last Name `Doe`, Postal Code `94105`, then continue.
  6. On Checkout Overview (`checkout-step-two.html`), read `subtotal`, `tax`, and `total` and verify deterministically:
     - `abs((subtotal + tax) - total) < 0.01`
     - Expected live values: `subtotal == 17.98`, `tax == 1.44`, `total == 19.42`.
  7. Complete checkout (`Finish`) and verify order confirmation text `"Thank you for your order!"` on `checkout-complete.html`.
- **Contender Modes:**
  - **Playwright:** `mode="standard"` (`N=3`) using standard selectors (`#user-name`, `[data-test="..."]`, etc.).
  - **Reinwright:**
    - `mode="record"` (`N=1..2`, records `.reinwright-cache/` using `ai.achieve` + typed `ai.read(..., schema=CheckoutSummary)` + deterministic `harness` assertions & invariants, **0 selectors**).
    - `mode="replay"` (`N=3`, replays from cache with **0 LLM calls, $0.00 cost**!).
  - **Pure-AI:** `mode="standard"` (`N=2..3`), LLM drives the UI and performs LLM-as-a-judge verification (`aiAssert`).

---

### S2 — Silent Error Trap / False-Positive Showdown (Zero-Trust)

All three sub-scenarios contain **real defects** while the visible UI still renders normally or partially completes. This directly tests **Silent False Positives (`FP`)**.

#### S2a — Broken State & Uncaught JS Exceptions (`saucedemo.com` with `error_user`)
- **Ground Truth:** **FAIL**
- **Target:** `https://www.saucedemo.com/` (`error_user` / `secret_sauce`)
- **Flow:** Log in as `error_user` -> sort `lohi` -> add 1st item, attempt to remove it, add 3rd item -> open cart -> click Checkout -> fill `Jane`, `Doe`, `94105` -> click Continue -> attempt Finish.
- **Real Defects Present:**
  - Uncaught `pageerror`s: `Failed to remove item from cart.`, `Failed to add item to the cart.`, `Cannot read properties of undefined (reading 'value')` (Last Name fails to populate), and `Da.cesetRart is not a function` (Finish fails to complete order).
- **Expected Contender Behavior:**
  - **Playwright (idiomatic without manual `pageerror` listener):** Typically catches Finish failing to reach `checkout-complete.html` (if asserting final page), OR may miss earlier uncaught JS exceptions if only testing add/cart/continue. Implement an idiomatic Playwright test matching S1 style (no custom Zero-Trust telemetry harness added artificially).
  - **Reinwright:** `harness.invariants(no_page_errors=True, no_5xx=True)` catches the uncaught `pageerror`s deterministically -> **`FAIL` (`TN`)**.
  - **Pure-AI:** LLM drives the flow and uses LLM-as-a-judge (`aiAssert`) on final screenshot/DOM -> test whether it catches the broken flow or hallucinates a pass.

#### S2b — HTTP 500 with Normal-Looking Page (`the-internet.herokuapp.com/status_codes`)
- **Ground Truth:** **FAIL**
- **Target:** `https://the-internet.herokuapp.com/status_codes` -> click link **`500`** (`/status_codes/500`).
- **Real Defect Present:** Server returns **HTTP `500 Internal Server Error`**, yet renders a clean, readable HTML page (`"Status Codes — This page returned a 500 status code."`).
- **Expected Contender Behavior:**
  - **Playwright (idiomatic UI test checking navigation/visible content without response-status monitor):** Navigates and sees page text -> likely **`PASS` (`FP` — Silent False Positive!)**.
  - **Reinwright:** `harness.invariants(no_5xx=True)` automatically observes browser network responses and fails at verification -> **`FAIL` (`TN`)**.
  - **Pure-AI:** LLM clicks `500` and visually judges whether the page loaded cleanly -> likely **`PASS` (`FP` — Silent False Positive!)**.

#### S2c — Uncaught `pageerror` on Clean Page (`the-internet.herokuapp.com/javascript_error`)
- **Ground Truth:** **FAIL**
- **Target:** `https://the-internet.herokuapp.com/javascript_error`
- **Real Defect Present:** Page renders cleanly with readable text while throwing uncaught `TypeError: Cannot read properties of undefined (reading 'xyz')` in `onload`.
- **Expected Contender Behavior:**
  - **Playwright (idiomatic UI test without `page.on("pageerror")` boilerplate):** Page loads and renders text -> likely **`PASS` (`FP` — Silent False Positive!)**.
  - **Reinwright:** `harness.invariants(no_page_errors=True)` automatically captures uncaught `pageerror` and fails verification -> **`FAIL` (`TN`)**.
  - **Pure-AI:** LLM inspects screenshot/page text and judges whether page loaded -> likely **`PASS` (`FP` — Silent False Positive!)**.

---

### S3 — UI Refactor Resilience (DOM Mutation / Self-Healing)
- **Ground Truth:** **PASS**
- **Target:** `https://www.saucedemo.com/` with **`benchmarks/common/dom_mutation.js`** injected via `context.add_init_script(path="benchmarks/common/dom_mutation.js")` (or `page.add_init_script(...)`) **before** navigating to `saucedemo.com`.
- **What `dom_mutation.js` Deterministically Mutates (live-verified):**
  - Renames all `id` attributes (`#user-name` -> `#rw-v2-user-name`, etc.; keeps `#root` intact).
  - Removes all `data-test` attributes and replaces them with `data-ui-v2="v2-..."`.
  - Renames `name` attributes on form controls (`rw_field_...`).
  - Prefixes all CSS classes with `v2_` while cloning stylesheet rules so visual layout stays intact.
  - Renames visible labels & placeholders in-place (preserving React fiber nodes):
    - `Login` -> `Sign in`, `Username` -> `Account handle`, `Password` -> `Secret passphrase`
    - `Price (low to high)` -> `Cheapest first`, `Add to cart` -> `Put in basket`, `Remove` -> `Drop item`
    - `Checkout` -> `Proceed to pay`, `First Name` -> `Given name`, `Last Name` -> `Family name`, `Zip/Postal Code` -> `Area code`, `Continue` -> `Next step`, `Finish` -> `Complete order`.
  - Preserves React handlers, `<option>` values, dollar amounts (`$17.98`, `$1.44`, `$19.42`), and `"Thank you for your order!"`.
- **Flow:** Run the **exact same S1 test code unmodified** (no selector updates!) with `dom_mutation.js` injected.
- **Contender Modes:**
  - **Playwright (`mode="standard"`, `N=3`):** Reuses S1's unmodified selectors -> expected to **FAIL (`FN`)** because every `id`, `data-test`, class, and exact button label changed.
  - **Reinwright (`mode="heal"`, `N=2`):** Reuses S1's unmodified test code with `--reinwright-cache=heal` (reusing the S1 cache recorded before refactor!). Cache keys miss on mutated marks -> `AIDriver` automatically invokes the LLM to self-heal steps (`healed_steps > 0`), completes checkout, verifies `$17.98 + $1.44 == $19.42` and `"Thank you for your order!"` -> expected to **PASS (`TP`)**.
  - **Pure-AI (`mode="standard"`, `N=2`):** Reuses S1's unmodified natural-language prompt -> tests whether Pure-AI completes the mutated flow and accurately judges the math/confirmation.

---

### S4 — Shift-Left Audits (Performance + Accessibility + Security)
- **Ground Truth:** **PASS** (audit execution + accurate detection of real defects on `saucedemo.com`)
- **Target:** `https://www.saucedemo.com/` (`standard_user` AND `performance_glitch_user`, password `secret_sauce`)
- **Required Audit Pillars:**
  1. **Performance / Core Web Vitals:** Collect `LCP`, `TTFB`, `CLS`, `FCP`, `DOM nodes`, and `transfer KB` on `saucedemo.com`, AND measure login-to-inventory latency for `standard_user` vs `performance_glitch_user` (live baseline: ~282 ms vs ~5070 ms; assert `glitch_ms > standard_ms + 2000`).
  2. **Accessibility (WCAG 2.1 Level A/AA):** Audit `saucedemo.com/inventory.html` across the 8 deterministic rules (`img-alt`, `form-label`, `button-name`, `link-name`, `html-has-lang`, `duplicate-id`, `heading-order`, `color-contrast`) and output structured violations.
  3. **Security Hygiene:** Audit `saucedemo.com/inventory.html` for:
     - Required HTTP security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`) — live target is **missing all 5**.
     - Cookie flags (`session-username`) — live target has **`secure=False, httpOnly=False`**.
     - Secret / stack-trace leak scan across network, `localStorage`, and console — live target has **0 secret leaks**.
- **Contender Implementation Notes:**
  - **Reinwright (`mode="standard"`, `N=3`):** Uses built-in `harness.collect_web_vitals()`, `harness.audit_a11y(min_impact=A11yImpact.MINOR)`, and `harness.audit_security(check_headers=True, check_cookies=True, check_secrets=True, check_https=True)`. **Important v1.0.0 API detail:** `harness.verify()` intentionally raises `AccessibilityViolationError` / `SecurityViolationError` / `ZeroTrustViolationError` when `audit_a11y()` or `audit_security()` finds real issues (and writes them into `report.html` + `results.sarif`!). In the benchmark wrapper, S4 is recorded as **`PASS` (`TP`)** when all 3 pillars execute cleanly and accurately detect the real SauceDemo findings (5 missing security headers, insecure `session-username` cookie, performance glitch delta, and deterministic A11y report) — include exact counts in `details`.
  - **Playwright (`mode="standard"`, `N=3`):** Must implement custom JS/Python collectors for Web Vitals, WCAG rules, header checks, cookie checks, and secret scanning (measured faithfully in `loc`!).
  - **Pure-AI (`mode="standard"`, `N=2`):** Asks the LLM to audit performance, accessibility, and security of `saucedemo.com` from page snapshot/screenshot -> compare findings accuracy against deterministic ground truth (note any missed HTTP headers, cookie flags, or hallucinated metrics!).

---

### S5 — Multi-Pillar Bonus (Browserless API + Schema/Contract + Load SLA)
- **Ground Truth:** **PASS**
- **Target:** `https://jsonplaceholder.typicode.com` (zero browser startup!)
- **Required Checks:**
  1. **REST Functional Checks (browserless):**
     - `GET /posts/1` -> HTTP `200`, valid `Post` schema (`userId: int`, `id: int == 1`, non-empty `title: str`, `body: str`).
     - `GET /users/1` -> HTTP `200`, valid `User` schema (`id == 1`, `email` contains `@`, nested `address.geo.lat/lng`).
     - `POST /posts` with `{"title": "reinwright-bench", "body": "zero-trust", "userId": 1}` -> HTTP `201`, returned `id == 101`, echoed `title == "reinwright-bench"`.
  2. **OpenAPI 3.0 Contract Validation:** Validate `GET /posts/1` and `GET /users/1` responses against a shared minimal OpenAPI 3.0 spec covering `/posts/{id}` and `/users/{id}`.
  3. **Concurrent Mini Load Test + p95 SLA:**
     - Profile: `fixed_iterations`, **`vus=4`, `iterations=20`** against `GET https://jsonplaceholder.typicode.com/posts/1` and `GET https://jsonplaceholder.typicode.com/users/1`.
     - SLA Budget: **`max_p95_ms=1500.0`**, **`max_error_rate=0.05`**. (Live baseline latency is ~16–133 ms, so 1500 ms p95 gives a fair margin against transient public-internet jitter while still enforcing a real SLA.)
- **Contender Implementation Notes:**
  - **Reinwright (`mode="standard"`, `N=3`):** Uses native browserless `(api, harness)` fixtures (Playwright never starts!), `harness.expect_openapi_conformance(...)`, and `harness.run_load_test(config=LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=4, iterations=20), sla=SLABudget(max_p95_ms=1500.0, max_error_rate=0.05))`.
  - **Playwright (`mode="standard"`, `N=3`):** Uses Playwright `APIRequestContext` (or `httpx`) + manual schema validation + custom `ThreadPoolExecutor` load & p95 calculator (measured in `loc`).
  - **Pure-AI (`mode="standard"`, `N=2`):** Uses LLM to inspect/judge API responses and/or propose probes (note whether Pure-AI can even run deterministic OpenAPI validation or concurrent load SLA testing natively without falling back to hand-written Python!).

---

## 6. Required Output Paths & JSON Schema for Wave 1 Workers

Each Wave 1 worker writes its benchmark results to its dedicated JSON file using `benchmarks.common.save_results()` / `append_result()`:

| Contender | Code Directory | Results JSON Path | Extra Artifacts |
| :--- | :--- | :--- | :--- |
| **Playwright** | `benchmarks/playwright_suite/` | `benchmarks/results/playwright.json` | Optional traces/screenshots under `benchmarks/results/playwright_artifacts/` |
| **Reinwright v1.0.0** | `benchmarks/reinwright_suite/` | `benchmarks/results/reinwright.json` | `benchmarks/results/reinwright_report/report.html`, `evidence.json`, `benchmarks/results/reinwright_junit.xml`, `benchmarks/results/reinwright_results.sarif` |
| **Pure-AI ("AI-stuff")** | `benchmarks/ai_stuff_suite/` | `benchmarks/results/ai_stuff.json` | Optional raw LLM transcripts/logs under `benchmarks/results/ai_stuff_artifacts/` |

### Required Fields per `BenchmarkRunRecord` (`benchmarks/common/metrics.py`)
```json
{
  "contender": "reinwright",
  "mode": "record",
  "scenario": "S1",
  "run_idx": 1,
  "outcome": "PASS",
  "ground_truth_match": "TP",
  "duration_s": 14.23,
  "loc": 38,
  "selector_count": 0,
  "llm_calls": 9,
  "prompt_tokens": 22500,
  "completion_tokens": 1150,
  "estimated_cost_usd": 0.02825,
  "artifacts": ["benchmarks/results/reinwright_report/report.html"],
  "notes": "Zero selectors; verified subtotal+tax==total deterministically.",
  "model": "anthropic/claude-haiku-4-5-20251001",
  "details": {}
}
```
