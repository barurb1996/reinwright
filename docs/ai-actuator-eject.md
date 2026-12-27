# AI Actuator, Replay Cache, Self-Healing & `reinwright eject`

Reinwright treats every LLM strictly as an **untrusted actuator and typed sensor** — never as a judge.

---

## Bounded AI Actuator & Typed Sensor (`AIDriver` / `AsyncAIDriver`)

- **`ai.achieve(goal)` / `await async_ai.achieve(goal)`**: Drives the browser using Set-of-Mark visual + DOM grounding (Shadow DOM, nested/unnamed iframes, off-screen CTA summaries, `<select>` options, form action batching, and Auto-JPEG vision compression) inside hard `max_steps` and `timeout_s` budgets.
- **`ai.read(prompt, schema)` / `await async_ai.read(prompt, schema)`**: Extracts structured data validated strictly by Pydantic v2 `TypeAdapter`.
- **Active Zero-Trust AI Oracle Guard (`--reinwright-oracle-guard=strict|warn|off`, default `strict`)**: Blocks prohibited pass/fail verdict prompts and bare `bool` / verdict-boolean Pydantic schemas across `ai.read()`, `ai.achieve()`, `async_ai`, `ai_api.explore()`, and `AsyncAIAPIExplorer` **before any LLM call (`$0.00`)**, raising `AIOracleForbiddenError` and emitting `zero-trust/prohibited-ai-oracle` findings in SARIF 2.1.0 & HTML5 reports.

```python
from pydantic import BaseModel, Field

class CheckoutTotals(BaseModel):
    subtotal: float = Field(ge=0)
    tax: float = Field(ge=0)
    total: float = Field(gt=0)

def test_checkout_ai_drives_human_judges(ai, harness):
    harness.invariants(no_5xx=True, no_page_errors=True, no_console_errors=True)

    ai.achieve("Log in, sort cheapest first, add 2 items, and go to checkout overview", until_url="checkout-step-two.html")
    totals = ai.read("Extract subtotal, tax, and total", schema=CheckoutTotals)

    # Deterministic human code judges pass/fail — NEVER the LLM!
    harness.require_url("checkout-step-two.html")
    assert round(totals.subtotal + totals.tax, 2) == totals.total
```

---

## Record -> Replay (`$0.00` CI) -> Self-Heal Lifecycle

| Mode | CLI Flag | LLM Calls | When to Use |
| :--- | :--- | :---: | :--- |
| **`off`** | `--reinwright-cache=off` | Full | Ad-hoc exploration without persisting cache files. |
| **`record`** | `--reinwright-cache=record` | Full | Locally when authoring a test; commit `.reinwright-cache/*.json` to Git. |
| **`replay`** | `--reinwright-cache=replay` | **0 (`$0.00`)** | Default in CI on every PR (no LLM API key required). Replays steps + Live-DOM `ai.read()` extraction recipes deterministically and fails closed on cache miss. |
| **`heal`** | `--reinwright-cache=heal` | Broken steps only | Triggered after an intentional UI redesign (e.g. PR label `reinwright:heal`). Replays intact steps at `$0.00`, repairs broken steps via LLM, and updates `.reinwright-cache/` atomically under a PID-aware `FileLock`. |

!!! tip "Zero Plaintext Secrets on Disk"
    `ReplayCacheStore` never writes raw passwords, API keys, OTP codes, or inline secrets into `.reinwright-cache/*.json`. Sensitive fills are stored as `${ENV:...}` / `${DATA:...}` references or `[REDACTED]`.

See the full [CI & Self-Healing Playbook](CI_SELF_HEALING.md) for `pytest-xdist` shard merging and self-healing workflow patterns.

---

## Zero Vendor Lock-In: `reinwright eject`

Compile recorded `.reinwright-cache/*.json` sessions (or `TestEvidence` files) into clean, PR-reviewable, standalone Playwright Python tests — **sync or `--async`**, with or without `AssertionHarness`:

```bash
# Sync Playwright tests with Zero-Trust AssertionHarness guards
reinwright eject .reinwright-cache/ -o tests/test_ejected.py

# Native async Playwright tests (`async def` + `await` + AsyncAssertionHarness)
reinwright eject .reinwright-cache/ --async -o tests/test_ejected_async.py

# Pure Playwright tests with zero Reinwright imports at runtime
reinwright eject .reinwright-cache/ --no-harness -o tests/test_pure_playwright.py

# Validate compilation & AST in CI without writing files
reinwright eject .reinwright-cache/ --check
```

### Measured `v3.0.0` `eject` Quality & Pass-Rate Benchmark (Deterministic Offline, `$0.00`)

Executed locally via `python benchmarks/eject_quality/run_eject_benchmark.py` across 5 recorded ReplayCache v2 scenarios (`EQ1–EQ5`: secret-redacted login, card-scoped checkout, Shadow DOM + nested iframes + tabs, multi-step uploads/DnD, and mixed legacy fallback) compiled in **both sync and `--async` modes** (10 generated test modules, 80 steps). Full artifact: [`benchmarks/results/eject_quality_v3_0_0.json`](https://github.com/barurb1996/reinwright/blob/main/benchmarks/results/eject_quality_v3_0_0.json).

| Quality Dimension | Measured Result (`v3.0.0`) |
| :--- | :---: |
| **AST Validity (`ast.parse`)** | **`10/10` (`100.0%`)** |
| **Ruff Lint Clean (`E,F,I,UP,B,SIM`)** | **`10/10` (`100.0%`)** |
| **Zero Secret Leakage (`TEST_*` env placeholders)** | **`10/10` (`100.0%`, `0/6` canaries leaked)** |
| **Locator-First Hygiene** | **`31/33` (`93.9%`) semantic `get_by_*`** (`97.0%` non-coordinate; `100.0%` semantic on EQ1–EQ4) |
| **Offline Execution Pass-Rate (Sync + Async)** | **`10/10` (`100.0%`, `16` URL assertions verified)** |
| **Mean Compile Time** | **`0.98 ms` / module** |
