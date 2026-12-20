# Reinwright Examples

These examples showcase Reinwright v2.0.0's **"AI Drives & Probes, Human Judges"** Zero-Trust architecture across all 6 platform pillars:

- `ai.achieve(...)` drives the browser via Set-of-Mark vision + DOM grounding (zero CSS/XPath selectors).
- `ai.read(..., schema)` extracts typed data validated strictly by Pydantic v2.
- `api` (`ReinwrightAPIClient`) & `ai_api` (`AIAPIExplorer`) probe REST & GraphQL APIs without launching Playwright.
- `harness` (`AssertionHarness`) deterministically enforces runtime invariants, OpenAPI/CDC/WebSocket contracts, Visual Diff, Web Vitals & Load SLA budgets, WCAG 2.1 A/AA Accessibility, and Security/Secret-Leak guardrails.

## Included Examples

| File | Pillar Focus | What It Demonstrates |
| :--- | :--- | :--- |
| `dropin_playwright_zero_trust.py` | Drop-In Playwright (`$0.00`) | Add Zero-Trust invariants, Web Vitals, WCAG 2.1 A/AA, Security audits, and HTML/JUnit/SARIF reports to existing Playwright tests via `harness.attach(page)` or `zero_trust_page` with **0 LLM calls**. |
| `ci/github-actions-reinwright.yml` | CI/CD & Self-Healing | Turnkey GitHub Actions workflow running `pytest -n auto --reinwright-cache=replay` on PRs, posting `reinwright summary --format markdown` PR comments, uploading SARIF 2.1.0, plus an optional `self-heal` job. |
| `test_saucedemo.py` | UI Pro + Typed Sensing | Login, add to cart, checkout form, typed `CheckoutSummary` extraction + deterministic subtotal/tax/total math assertions. |
| `test_the_internet.py` | UI + Zero-Trust Proof | Form auth, dynamic loading, and **Zero-Trust proof**: catching HTTP 500 and uncaught JS `pageerror` even when AI reports `completed=True`. |
| `test_todomvc.py` | UI + State Persistence | Adding, completing, and filtering todos + deterministic `localStorage` JSON persistence verification. |
| `test_api_and_contracts.py` | API, GraphQL & Contracts | Browserless `(api, harness)` testing, Bearer header redaction, Pydantic & OpenAPI 3.0 conformance, CDC `record_contract` + `ContractVerifier`, and bounded `AIAPIExplorer`. |
| `test_hybrid_ui_api_perf.py` | All 6 Pillars Hybrid | API seed -> UI driving with Replay Cache -> Visual Diff -> Web Vitals & bridged Load SLA -> WCAG 2.1 A11y & Security audits. |

## Prerequisites

1. Install Reinwright (with `[all]` extras for Web/Playwright, `axe-core`, OpenAPI/YAML, and MCP) and Chromium:

```bash
uv pip install -e ".[dev,all]"
playwright install chromium
```

2. Export an API key for your preferred LLM provider (or place them in a local `.env` file, which Reinwright auto-loads via stdlib unless `--reinwright-no-dotenv` / `REINWRIGHT_NO_DOTENV=1` is set — or run local Ollama with zero API keys):

```bash
# OpenAI (default: gpt-4o-mini)
export OPENAI_API_KEY="sk-..."

# Anthropic Claude (default: claude-sonnet-4-6)
export REINWRIGHT_PROVIDER="anthropic"
export ANTHROPIC_API_KEY="sk-ant-..."

# Google Gemini (default: gemini-2.5-flash)
export REINWRIGHT_PROVIDER="gemini"
export GEMINI_API_KEY="AIza..."

# Local Ollama (default: llama3.2-vision, no API key required)
export REINWRIGHT_PROVIDER="ollama"
export OLLAMA_HOST="http://localhost:11434"
```

## Running Examples

### Live UI E2E Examples

```bash
pytest examples/test_saucedemo.py --reinwright-provider=openai --reinwright-headed
pytest examples/test_the_internet.py --reinwright-provider=anthropic --reinwright-headed
pytest examples/test_todomvc.py --reinwright-provider=gemini --reinwright-headed
```

### Zero-Cost Replay Cache (`record` -> `replay` / `heal`)

Record deterministic AI actions once, then replay in CI with **0 LLM calls** (or heal only broken steps):

```bash
# 1. Record actions into .reinwright-cache/
pytest examples/test_saucedemo.py --reinwright-provider=openai --reinwright-cache=record

# 2. Replay deterministically with zero LLM calls
pytest examples/test_saucedemo.py --reinwright-cache=replay

# 3. Heal only broken steps when UI changes
pytest examples/test_saucedemo.py --reinwright-provider=openai --reinwright-cache=heal
```

### API, Contracts & Hybrid Runs with CI Outputs

```bash
pytest examples/test_api_and_contracts.py \
  --reinwright-api-base-url=https://api.example.com \
  --reinwright-provider=openai

pytest examples/test_hybrid_ui_api_perf.py \
  --reinwright-api-base-url=https://shop.example.com \
  --reinwright-provider=openai \
  --reinwright-cache=record \
  --reinwright-oracle-guard=strict \
  --reinwright-update-baselines \
  --reinwright-update-contracts \
  --reinwright-no-screenshots \
  --reinwright-junit=.reinwright-report/junit.xml \
  --reinwright-sarif=.reinwright-report/results.sarif
```

### Mobile Web Emulation & Native Android/iOS

```bash
# Mobile Web emulation in Playwright (no Appium required)
pytest examples/test_saucedemo.py --reinwright-platform=web --reinwright-device="iPhone 15"

# Native Android / iOS via Appium W3C
pytest tests/ --reinwright-platform=android --reinwright-app=./app-debug.apk --reinwright-udid=emulator-5554
```

## CLI Commands (v2.0.0)

```bash
# Scaffold starter UI, API, mobile, or full Zero-Trust tests
reinwright init --template full

# Render HTML5 v2, JUnit XML, and SARIF 2.1.0 from saved evidence JSON or xdist shard dirs
reinwright report .reinwright-report/ \
  --output .reinwright-report/report.html \
  --junit .reinwright-report/junit.xml \
  --sarif .reinwright-report/results.sarif

# Format a PR-ready Markdown, text, or JSON summary (great for $GITHUB_STEP_SUMMARY)
reinwright summary --evidence .reinwright-report/evidence.json --format markdown

# Track multi-run flakiness, latency, Web Vitals, and LLM cost trends (+ CI gates)
reinwright trends --history ci-history/ --format html -o .reinwright-report/trends.html --fail-on-flaky

# Verify a recorded CDC contract or OpenAPI spec deterministically against a provider
reinwright verify-contract web-to-orders.cdc.json --base-url https://api.example.com

# Diff API traffic schema snapshots (or evidence.json) and fail CI on breaking changes
reinwright api-diff baseline_snapshot.json .reinwright-report/evidence.json --fail-on-breaking

# Check for p95 latency / RPS / error-rate regressions between runs
reinwright perf-compare baseline.json current.json --max-p95-pct 20 --max-rps-drop-pct 20

# Start the zero-dependency MCP server over stdio (JSON-RPC 2.0)
reinwright mcp

# Check Python, core deps, Chromium binary, .env, env vars, and mobile tools (values never printed)
reinwright doctor [--no-dotenv]
```
