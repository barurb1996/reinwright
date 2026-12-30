# Migration Guide (`v3.x -> v4.0.0`)

Reinwright **`v4.0.0`** focuses the platform on **4 acyclic pillars** (`core/`, `api/`, `audits/`, `reporter/`), removes legacy shims, unifies Sync ↔ Async harness semantics, and adds drop-in tracing for unmodified sync & async `page` fixtures.

## Breaking Changes

1. **Native mobile removed (Playwright Mobile Web kept):**
   - Removed `packages/reinwright-mobile/`, `src/reinwright/plugins.py`, mobile `ActionType`s, Appium `ElementMark` fields, `TestEvidence.extensions`, `InvariantConfig.plugin_options`, and `--reinwright-platform`.
   - Kept: Playwright Mobile Web `DEVICE_PROFILES` and `--reinwright-device`.
2. **`contracts/` pillar removed (Pydantic v2 validation kept):**
   - Removed `src/reinwright/contracts/`, `[openapi]`/`[contracts]` extras, `diff_api_contract` MCP tool (now **3 tools**: `verify_url`, `verify_flow`, `inspect_failure`), and CLI `verify-contract`/`api-diff`.
   - Kept: Pydantic v2 schema validation (`expect_network`, `expect_api`, `expect_webhook`, `ai.read`).
3. **`perf/` load runner removed (`web_vitals` relocated):**
   - Removed `src/reinwright/perf/` (load/k6/Locust tooling) and CLI `perf-compare`.
   - Relocated `evaluate_web_vitals` and `WebVitalsSLAResult` to `reinwright.audits` — see [Core Web Vitals Audits](web-vitals.md).
4. **Slim public API & removed shims:**
   - Removed 150 `_COMPAT_LAZY_EXPORTS` (`reinwright.__all__` has **27** curated symbols), 12 deprecated `assert_*` aliases on `AsyncAssertionHarness`, the `reinwright.harness.mcp_server` shim (use `reinwright.harness.mcp` / `python -m reinwright.harness.mcp`), `AgentConfig.enable_batching`, and `TestEvidence._drop_legacy_fields`.
5. **Unified Sync ↔ Async Harness, CLI & native `pytest-asyncio`:**
   - Shared `expect_*` methods default to `fail_fast=False` (deferred to `verify()`/`averify()`; `afinalize()` is a thin alias).
   - `audit_security` defaults to `check_storage=True` (consistent with `invariants(no_secret_leaks=True)`), `min_severity=SecuritySeverity.MEDIUM`, `require_httponly_all=False`.
   - `reinwright eject --async` uses Reinwright's built-in `async_driver` fixture (`await async_driver.start(); page = async_driver.page`) with `await async_harness.averify()` inside `async with`.
   - `reinwright report --no-fail` exits `0` while writing artifacts (wired into `action/action.yml` for `fail-on-error: "false"`).
   - `expect_auth_matrix(client, cases=None, *, roles, body_predicate=None, name=None, fail_fast=False)`.
   - `async_driver`, `async_ai`, `async_api_client`, and `async_harness` require native `pytest-asyncio`.
6. **GitHub Action `@v4`:** Update workflows to `uses: barurb1996/reinwright/action@v4`.

For full historical migration notes (`v3.0 -> v3.1`, `v2.x -> v3.0`, `v1.x -> v2.0`), see the root [`MIGRATION.md`](https://github.com/barurb1996/reinwright/blob/main/MIGRATION.md).
