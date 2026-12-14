# Reinwright Live E2E Examples

These examples run against real public demo web applications using **zero CSS or XPath selectors**.
Every test follows Reinwright's **"AI Drives, Human Judges"** architecture:

- `ai.achieve(...)` drives the browser through Set-of-Mark vision grounding.
- `ai.read(..., schema)` extracts typed data validated strictly by Pydantic v2.
- `harness` (`AssertionHarness`) enforces deterministic invariants (console errors, uncaught JS `pageerror`s, HTTP 5xx/4xx, domain allowlists), network contracts, and browser state checks (`url`, `title`, `cookies`, `local_storage`, `text`).

## Included Examples

| File | Target Site | What It Demonstrates |
| :--- | :--- | :--- |
| `test_saucedemo.py` | https://www.saucedemo.com/ | Login, add to cart, checkout form, typed `CheckoutSummary` extraction + deterministic subtotal/tax/total math assertions. |
| `test_the_internet.py` | https://the-internet.herokuapp.com/ | Form auth, dynamic loading, and **Zero-Trust proof**: catching HTTP 500 and uncaught JS `pageerror` even when AI reports `completed=True`. |
| `test_todomvc.py` | https://demo.playwright.dev/todomvc/ | Adding, completing, and filtering todos + deterministic `localStorage` JSON persistence verification. |

## Prerequisites

1. Install Reinwright and Playwright's Chromium browser:

```bash
uv pip install -e ".[dev]"
playwright install chromium
```

2. Export an API key for your preferred LLM provider (never commit real keys).

## Running Against OpenAI

```bash
# Bash / macOS / Linux
export OPENAI_API_KEY="sk-..."
pytest examples/test_saucedemo.py --reinwright-provider=openai --reinwright-headed

# PowerShell (Windows)
$env:OPENAI_API_KEY = "sk-..."
pytest examples/test_saucedemo.py --reinwright-provider=openai --reinwright-headed
```

Default model: `gpt-4o-mini` (override with `--reinwright-model=gpt-4o`).

## Running Against Anthropic Claude

```bash
# Bash / macOS / Linux
export ANTHROPIC_API_KEY="sk-ant-..."
pytest examples/test_the_internet.py --reinwright-provider=anthropic --reinwright-headed

# PowerShell (Windows)
$env:ANTHROPIC_API_KEY = "sk-ant-..."
pytest examples/test_the_internet.py --reinwright-provider=anthropic --reinwright-headed
```

Default model: `claude-3-5-sonnet-latest` (override with `--reinwright-model=...`).

## Running Against Google Gemini

```bash
# Bash / macOS / Linux
export GEMINI_API_KEY="AIza..."
pytest examples/test_todomvc.py --reinwright-provider=gemini --reinwright-headed

# PowerShell (Windows)
$env:GEMINI_API_KEY = "AIza..."
pytest examples/test_todomvc.py --reinwright-provider=gemini --reinwright-headed
```

Default model: `gemini-2.5-flash` (override with `--reinwright-model=gemini-2.5-pro`).

## Viewing the HTML Evidence Report

Every `pytest` run automatically writes `evidence.json` and a self-contained `report.html` into `.reinwright-report/` (configurable via `--reinwright-report-dir`):

```bash
pytest examples/ --reinwright-provider=openai --reinwright-report-dir=.reinwright-report
reinwright report .reinwright-report/evidence.json --output .reinwright-report/report.html
```

Open `.reinwright-report/report.html` in any browser to inspect step-by-step annotated screenshots, network traffic, typed `ai.read()` outputs, and the deterministic Zero-Trust invariants & assertions table.
