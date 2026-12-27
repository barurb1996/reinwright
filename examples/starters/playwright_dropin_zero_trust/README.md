# Starter: Drop-In Playwright Zero-Trust (`$0.00` LLM Cost)

Add deterministic HTTP `5xx`, uncaught JS `pageerror`, `console.error`, network contract, and HTML5/JUnit/SARIF reporting to any existing Playwright test suite — **zero selectors rewritten, zero LLM API keys**.

## Option 1: Zero-Config CLI Flag (Zero Test Changes)

If your repository already uses `pytest-playwright` (`page` fixture, sync or async):

```bash
pip install "reinwright[web]"
playwright install chromium

pytest --reinwright-zero-trust --reinwright-trace=on-failure --reinwright-sarif=.reinwright-report/results.sarif
```

## Option 2: Explicit `harness.attach(page)` + Custom Invariants

Run the self-contained offline starter included here:

```bash
pytest examples/starters/playwright_dropin_zero_trust/test_dropin_playwright.py \
  --reinwright-zero-trust -v
```

Open `.reinwright-report/report.html` afterward to inspect the interactive network waterfall, console logs, and Zero-Trust invariant verdicts.
