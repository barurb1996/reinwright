# Migrating to Reinwright v2.3.0 (and from v1.x to v2.x)

---

## Migrating from v2.2.x to v2.3.0

### 1. Native Mobile Extracted to `reinwright-mobile`

Native Android/iOS (Appium) support has moved into the standalone package `packages/reinwright-mobile`, connected to core exclusively via the public `reinwright.plugins` entry-point API:

```bash
pip install "reinwright-mobile>=2.3.0"
```

- Mobile types & drivers now live in `reinwright_mobile` (`MobileDriver`, `MobilePlatform`, `MobileDeviceConfig`, `AppLogRecord`, `MobileA11yReport`, `AppiumW3CDriver`, `FakeMobileDriver`, `safe_parse_xml`, `audit_mobile_a11y`).
- Playwright Mobile Web emulation (`DEVICE_PROFILES`, `DeviceProfile`, `--reinwright-device`) stays in core `reinwright`.
- Legacy `evidence.json` files containing `app_logs`, `mobile_a11y_reports`, or `cdc_contracts` continue to load cleanly in `TestEvidence`.

### 2. MCP v2 Default Tools (`--legacy-tools`)

- Default `reinwright mcp` exposes 4 Verification Gate tools: `verify_url`, `verify_flow`, `diff_api_contract`, `inspect_failure`.
- Legacy v1 tools (`probe_url_zero_trust`, `run_zero_trust_tests`, `inspect_evidence`, `summarize_evidence`) require `--legacy-tools`.

### 3. Plugin API & Summary Helper Location

- Summary helpers (`build_summary_payload`, `format_markdown_summary`, `load_summary_evidences`) now live in `reinwright.reporter.summary` (re-exported from `reinwright.harness.cli` for compatibility).
- External extensions implement `ReinwrightPlugin` (`reinwright.plugins` entry-point group) and store structured payloads in `TestEvidence.extensions`.

---

## Migrating from v1.x to v2.0.0

Reinwright `v2.0.0` moves from a monolithic package to a **lightweight 2-dependency core (`pydantic`, `httpx`) + modular optional extras** while adding native async support, Eject-to-Playwright compilation, `axe-core` WCAG auditing, Draft 2020-12 `jsonschema` OpenAPI validation, and official `mcp` SDK Verification Gate tools.

---

## 1. Installation & Optional Extras

In `v1.x`, `pip install reinwright` unconditionally installed `playwright` and `pillow`.
In `v2.0.0`, core `reinwright` installs **only `pydantic` and `httpx`** (ideal for zero-browser API/ASGI/WSGI testing). Opt into additional capabilities via extras:

| Use Case | v1.x Command | v2.0.0 Command |
| :--- | :--- | :--- |
| Browserless API / ASGI / WSGI | `uv add --dev reinwright` | `uv add --dev reinwright` *(2 direct deps, 0 browser binaries)* |
| Web E2E / Playwright / Visual Diff / A11y | `uv add --dev reinwright` | `uv add --dev "reinwright[web]"` *(includes `playwright`, `pillow`, `axe-playwright-python`)* |
| Accessibility Only (`axe-core`, 90+ WCAG rules) | Built-in 13-rule JS | `uv add --dev "reinwright[a11y]"` *(also included in `[web]`)* |
| OpenAPI 3.0/3.1 Validation & Fuzzing | `uv add --dev "reinwright[contracts]"` | `uv add --dev "reinwright[openapi]"` *(alias: `[contracts]`)* |
| Official MCP SDK Server | Stdlib JSON-RPC only | `uv add --dev "reinwright[mcp]"` |
| Full Platform (everything) | `uv add --dev "reinwright[contracts]"` | `uv add --dev "reinwright[all]"` |

If your CI workflow previously ran `pip install -e ".[dev,contracts]"` followed by `playwright install chromium`, update it to:

```bash
pip install -e ".[dev,all]"
playwright install --with-deps chromium
```

---

## 2. Accessibility Auditing (`axe-core` Only)

- `harness.audit_a11y()` and `run_a11y_audit()` execute real `axe-core` via `axe-playwright-python` (included in both `reinwright[a11y]` and `reinwright[web]`).
- The legacy bundled `a11y_audit.js` (`engine="minimal"`) subset has been removed; install `reinwright[a11y]` (or `reinwright[web]`) for full 90+ rule WCAG 2.0/2.1/2.2 coverage.
- Calling `run_a11y_audit()` on a mock/driver without a live `page.evaluate` **fails closed** (raises `ReinwrightError` instead of silently returning `passed=True`).

---

## 3. Contract Testing (OpenAPI 3.0/3.1 & Schema Snapshots)

- Legacy Consumer-Driven Contracts (`reinwright.contracts.cdc`, `ContractRecorder`, `ContractVerifier`, `harness.record_contract`, `CDCContract`, `CDCInteraction`) have been removed in favor of OpenAPI 3.0/3.1 conformance (`OpenAPIValidator`, `reinwright verify-contract`), deterministic OpenAPI fuzzing (`harness.fuzz_openapi`), and traffic schema snapshots (`harness.expect_schema_snapshot`, `reinwright api-diff`).
- Existing `evidence.json` files produced by earlier versions that contain a `"cdc_contracts"` key continue to load cleanly (the legacy field is dropped automatically during deserialization so `reinwright trends --history` stays backwards compatible).

---

## 4. Public Imports (`reinwright.__all__`)

Top-level `reinwright.__all__` was slimmed from 154 symbols to ~29 primary entrypoints. Existing `from reinwright import ...` imports continue to work via cached lazy `__getattr__`, and submodule imports (e.g. `from reinwright.api import bearer_auth`, `from reinwright.harness.mcp import verify_url`) are recommended for internal/advanced symbols.

---

## 5. New in v2.x (Recommended Upgrades)

- **Zero-Config Playwright Drop-In:** Run `pytest --reinwright-zero-trust` on any existing `pytest-playwright` suite (sync or async) without changing test code.
- **Native Async Harness & API Client:** Use `async_harness` (`AsyncAssertionHarness` with `async_harness.attach_async_page(page)` and `await async_harness.afinalize()`) and `async_api_client` (`AsyncReinwrightAPIClient.from_asgi(...)`).
- **Eject-to-Playwright:** Compile recorded `.reinwright-cache/*.json` sessions into reviewable Python/Playwright tests via:
  ```bash
  reinwright eject .reinwright-cache/ -o tests/test_ejected.py
  ```
- **MCP Verification Gate for Coding Agents:** Connect `reinwright mcp` to Claude Code, Cursor, or Antigravity to use `verify_url`, `verify_flow`, `diff_api_contract`, and `inspect_failure`.
