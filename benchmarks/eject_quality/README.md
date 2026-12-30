# Reinwright v3.0.0 `eject` Quality & Pass-Rate Benchmark

Deterministic, 100% offline (`$0.00` LLM cost, zero browser downloads required) benchmark suite measuring the code quality, security hygiene, locator resilience, and runtime pass-rate of Playwright Python tests compiled by `reinwright eject` (`compile_cache_to_playwright`).

## Scenarios (`fixtures/`)

| Scenario | Fixture | What It Tests |
| :--- | :--- | :--- |
| `EQ1_login_secrets` | `01_login_with_secrets.json` | Password, API key, and session token secret redaction into `os.environ.get(...)`, `<select>`, and submit URL assertion |
| `EQ2_checkout_flow` | `02_checkout_flow.json` | Multi-page checkout with container-scoped card buttons (`filter(has_text=...)`) and 3 route transitions |
| `EQ3_shadow_iframe_tabs` | `03_shadow_dom_and_iframe_roles.json` | Shadow DOM ARIA roles (`tab`, `switch`), nested `frame_locator` chains, `handle_dialog`, and `switch_tab` |
| `EQ4_onboarding_wizard` | `04_multi_step_form_and_uploads.json` | Multi-step form: `fill`, `press_sequentially`, `select_option`, `set_input_files`, `drag_to`, `hover`, `press` |
| `EQ5_mixed_fallback_hygiene` | `05_mixed_fallback_hygiene.json` | Mixed semantic locators, legacy CSS selector fallback, `mouse.wheel` scroll, and 1 canvas coordinate fallback |

Each scenario is compiled in **both sync and `--async` modes** (10 generated test modules total) with `EjectOptions(include_harness=True, redact_sensitive_fills=True, emit_expect_assertions=True)`.

## Run Locally

```bash
python benchmarks/eject_quality/run_eject_benchmark.py
```

Writes the measured JSON artifact to `benchmarks/results/eject_quality_v<version>.json` (derived dynamically from `reinwright.__version__`; historical v3.0.0 archive: [`benchmarks/results/eject_quality_v3_0_0.json`](../results/eject_quality_v3_0_0.json)).
