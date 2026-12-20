# Migrating from Reinwright v1.x to v2.0.0

Reinwright `v2.0.0` moves from a monolithic package to a **lightweight 2-dependency core (`pydantic`, `httpx`) + modular optional extras** while adding native async support, Eject-to-Playwright compilation, `axe-core` WCAG auditing, Draft 2020-12 `jsonschema` OpenAPI validation, and official `mcp` SDK Verification Gate tools.

---

## 1. Installation & Optional Extras

In `v1.x`, `pip install reinwright` unconditionally installed `playwright` and `pillow`.
In `v2.0.0`, core `reinwright` installs **only `pydantic` and `httpx`** (ideal for zero-browser API/ASGI/WSGI testing). Opt into additional capabilities via extras:

| Use Case | v1.x Command | v2.0.0 Command |
| :--- | :--- | :--- |
| Browserless API / ASGI / WSGI | `uv add --dev reinwright` | `uv add --dev reinwright` *(2 direct deps, 0 browser binaries)* |
| Web E2E / Playwright / Visual Diff | `uv add --dev reinwright` | `uv add --dev "reinwright[web]"` |
| Accessibility (`axe-core`, 90+ WCAG rules) | Built-in 13-rule JS | `uv add --dev "reinwright[a11y]"` |
| OpenAPI 3.0/3.1 Validation & Fuzzing | `uv add --dev "reinwright[contracts]"` | `uv add --dev "reinwright[openapi]"` *(alias: `[contracts]`)* |
| Official MCP SDK Server | Stdlib JSON-RPC only | `uv add --dev "reinwright[mcp]"` |
| Full Platform (everything) | `uv add --dev "reinwright[contracts]"` | `uv add --dev "reinwright[all]"` |

If your CI workflow previously ran `pip install -e ".[dev,contracts]"` followed by `playwright install chromium`, update it to:

```bash
pip install -e ".[dev,all]"
playwright install --with-deps chromium
```

---

## 2. Accessibility Auditing (`axe-core` Default)

- `harness.audit_a11y()` and `run_a11y_audit()` now default to `engine="axe"` (`axe-playwright-python` via `reinwright[a11y]`).
- If you want the lightweight built-in 13-rule JS engine without installing `reinwright[a11y]`, pass `engine="minimal"`:

```python
report = harness.audit_a11y(engine="minimal")
```

- Calling `run_a11y_audit()` on a mock/driver without a live `page.evaluate` now **fails closed** (raises/reports failure instead of silently returning `passed=True`).

---

## 3. Public Imports (`reinwright.__all__`)

Top-level `reinwright.__all__` was slimmed from 154 symbols to 30 primary entrypoints. Existing `from reinwright import ...` imports continue to work via cached lazy `__getattr__`, and submodule imports (e.g. `from reinwright.api import bearer_auth`, `from reinwright.harness.mcp import verify_url`) are recommended for internal/advanced symbols.

---

## 4. New in v2.0.0 (Recommended Upgrades)

- **Zero-Config Playwright Drop-In:** Run `pytest --reinwright-zero-trust` on any existing `pytest-playwright` suite (sync or async) without changing test code.
- **Native Async Harness & API Client:** Use `async_harness` (`AsyncAssertionHarness` with `async_harness.attach_async_page(page)` and `await async_harness.afinalize()`) and `async_api_client` (`AsyncReinwrightAPIClient.from_asgi(...)`).
- **Eject-to-Playwright:** Compile recorded `.reinwright-cache/*.json` sessions into reviewable Python/Playwright tests via:
  ```bash
  reinwright eject .reinwright-cache/ -o tests/test_ejected.py
  ```
- **MCP Verification Gate for Coding Agents:** Connect `reinwright mcp` to Claude Code, Cursor, or Antigravity to use `verify_url`, `verify_flow`, `diff_api_contract`, and `inspect_failure`.
