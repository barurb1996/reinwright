# Reinwright Examples

These examples showcase Reinwright v4.0.0's **"AI Drives & Probes, Human Judges"** Zero-Trust architecture across the 4 acyclic platform pillars (`core/`, `api/`, `audits/`, `reporter/`):

- `ai.achieve(...)` drives the browser via Set-of-Mark vision + DOM grounding (zero CSS/XPath selectors).
- `ai.read(..., schema)` extracts typed data validated strictly by Pydantic v2.
- `api` (`ReinwrightAPIClient`) & `ai_api` (`AIAPIExplorer`) probe REST & GraphQL APIs without launching Playwright.
- `harness` (`AssertionHarness`) & `async_harness` (`AsyncAssertionHarness`) deterministically enforce runtime invariants, Visual Diff, Core Web Vitals (`reinwright.audits`), WCAG 2.1 A/AA Accessibility (`axe-core`), and Security/Secret-Leak guardrails.

## Included Examples

| File | Pillar Focus | What It Demonstrates |
| :--- | :--- | :--- |
| `dropin_playwright_zero_trust.py` | Drop-In Playwright (`$0.00`) | Add Zero-Trust invariants, Web Vitals, WCAG 2.1 A/AA, Security audits, and HTML/JUnit/SARIF reports to existing Playwright tests via `harness.attach(page)` or `zero_trust_page` with **0 LLM calls**. |
| `ci/github-actions-reinwright.yml` | CI/CD & Self-Healing | Turnkey GitHub Actions workflow running `pytest -n auto --reinwright-cache=replay` on PRs, posting `reinwright summary --format markdown` PR comments, uploading SARIF 2.1.0, plus an optional `self-heal` job. |
| `test_saucedemo.py` | UI Pro + Typed Sensing | Login, add to cart, checkout form, typed `CheckoutSummary` extraction + deterministic subtotal/tax/total math assertions. |
| `test_the_internet.py` | UI + Zero-Trust Proof | Form auth, dynamic loading, and **Zero-Trust proof**: catching HTTP 500 and uncaught JS `pageerror` even when AI reports `completed=True`. |
| `test_todomvc.py` | UI + State Persistence | Adding, completing, and filtering todos + deterministic `localStorage` JSON persistence verification. |

## Prerequisites

1. Install Reinwright (with `[all]` extras for Web/Playwright, `axe-core`, and MCP) and Chromium:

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

### CI Outputs & Mobile Web Emulation

```bash
pytest examples/test_saucedemo.py \
  --reinwright-provider=openai \
  --reinwright-cache=record \
  --reinwright-oracle-guard=strict \
  --reinwright-update-baselines \
  --reinwright-no-screenshots \
  --reinwright-junit=.reinwright-report/junit.xml \
  --reinwright-sarif=.reinwright-report/results.sarif

# Playwright mobile web device preset emulation
pytest examples/test_saucedemo.py --reinwright-device="iPhone 15"
```

## CLI Commands (v4.0.0)

```bash
# Scaffold starter UI, API, or full Zero-Trust tests
reinwright init --template full

# Eject recorded replay caches into standalone Playwright tests (sync or --async, --no-harness)
reinwright eject .reinwright-cache/ -o tests/test_ejected.py --check

# Render HTML5 v2, JUnit XML, and SARIF 2.1.0 from saved evidence JSON or xdist shard dirs
reinwright report .reinwright-report/ \
  --output .reinwright-report/report.html \
  --junit .reinwright-report/junit.xml \
  --sarif .reinwright-report/results.sarif

# Format a PR-ready Markdown, text, or JSON summary (great for $GITHUB_STEP_SUMMARY)
reinwright summary --evidence .reinwright-report/evidence.json --format markdown

# Track multi-run flakiness, latency, Web Vitals, and LLM cost trends (+ CI gates)
reinwright trends --history ci-history/ --format html -o .reinwright-report/trends.html --fail-on-flaky

# Start the MCP Verification Gate server over stdio (requires reinwright[mcp]; 3 tools)
reinwright mcp

# Check Python, core deps (pydantic + httpx), optional extras, Chromium binary, and .env (values never printed)
reinwright doctor [--no-dotenv]
```
