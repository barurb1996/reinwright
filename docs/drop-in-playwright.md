# Drop-In Playwright Zero-Trust

Adopt Reinwright incrementally on any existing `pytest-playwright` suite — **zero LLM API keys, `$0.00` token cost, and zero rewritten selectors**.

In paired live benchmarks (S8), attaching Reinwright to an existing Playwright page added **`+1.5 ms` (`+0.33%`, `± 42.6 ms SD, N=9`) overhead** while catching 100% of silent HTTP `500` responses and uncaught JavaScript `pageerror` exceptions out of the box.

---

## Option 1: Zero-Config CLI Flag (`--reinwright-zero-trust`)

Add a single flag to your existing pytest command (works on both sync and async Playwright `page` fixtures):

```bash
pytest --reinwright-zero-trust \
  --reinwright-trace=on-failure \
  --reinwright-report-dir=.reinwright-report \
  --reinwright-junit=.reinwright-report/junit.xml \
  --reinwright-sarif=.reinwright-report/results.sarif
```

You can also enable it via environment variable (`REINWRIGHT_ZERO_TRUST=1`) or `pyproject.toml`:

```toml
[tool.pytest.ini_options]
reinwright_zero_trust = "true"
reinwright_trace = "on-failure"
```

When active, Reinwright automatically attaches `PlaywrightZeroTrustBridge` (sync) or `AsyncPlaywrightZeroTrustBridge` (async) to every test using the `page` fixture, enforces `no_5xx=True`, `no_page_errors=True`, and `no_console_errors=True` at teardown, and emits full HTML5/JUnit/SARIF evidence.

---

## Option 2: Explicit Attachment (Sync & Async)

=== "Sync (`harness.attach(page)`)"

    ```python
    from reinwright import AssertionHarness
    from reinwright.types import A11yImpact

    def test_checkout_dropin(page, harness: AssertionHarness):
        harness.attach(page).invariants(
            no_5xx=True,
            no_page_errors=True,
            no_console_errors=True,
            no_secret_leaks=True,
            max_lcp_ms=2500.0,
        )
        harness.expect_network("/api/orders", method="POST", status=201)

        page.goto("https://shop.example.com/checkout")
        page.get_by_role("button", name="Pay Now").click()

        assert harness.expect_text("Order confirmed").passed
        harness.collect_web_vitals()
        assert harness.audit_a11y(min_impact=A11yImpact.SERIOUS).passed
        assert harness.audit_security().passed
    ```

=== "Sync (`zero_trust_page` fixture)"

    ```python
    def test_checkout_with_fixture(zero_trust_page, harness):
        harness.invariants(no_5xx=True, no_page_errors=True, no_console_errors=True)
        zero_trust_page.goto("https://shop.example.com/checkout")
        zero_trust_page.get_by_role("button", name="Pay Now").click()
        harness.expect_text("Order confirmed")
    ```

=== "Async (`async_harness.attach_async_page(page)`)"

    ```python
    import pytest
    from reinwright import AsyncAssertionHarness
    from reinwright.types import A11yImpact

    @pytest.mark.asyncio
    async def test_async_checkout_dropin(async_page, async_harness: AsyncAssertionHarness):
        async_harness.attach_async_page(async_page)
        async_harness.invariants(
            no_5xx=True,
            no_page_errors=True,
            no_console_errors=True,
            no_secret_leaks=True,
        )

        await async_page.goto("https://shop.example.com/checkout")
        await async_page.get_by_role("button", name="Pay Now").click()

        await async_harness.expect_text("Order confirmed", timeout_s=5.0)
        await async_harness.collect_web_vitals()
        assert (await async_harness.audit_a11y(min_impact=A11yImpact.SERIOUS)).passed
        assert (await async_harness.audit_security()).passed
        await async_harness.averify()
    ```

!!! note "Ownership Guarantee"
    Neither `harness.attach(page)` nor `async_harness.attach_async_page(page)` ever closes your Playwright `page`, `context`, or `browser`. Detaching removes only Reinwright's event listeners.

---

## Playwright Trace on Failure & Audit-Grade Reports

### Capture Interactive Traces (`--reinwright-trace`)

Pass `--reinwright-trace=on-failure` (or `all`) to save interactive Playwright Trace Viewer archives under `.reinwright-report/traces/<test>.zip`. Passing tests save zero `.zip` files in `on-failure` mode.

```bash
playwright show-trace .reinwright-report/traces/<test>.zip
```

Every failing test card in `report.html` links directly to its `.zip` trace with a copyable `playwright show-trace` command.

### Streaming `evidence.jsonl`, HTML5 v2, JUnit XML & SARIF 2.1.0

- **Streaming Persistence:** Each test flushes immediately on teardown to `evidence.jsonl` (or `evidence.<worker_id>.jsonl` under `pytest -n auto`), keeping memory flat on large suites.
- **HTML5 v2 Report:** Supports scalable external `assets/` (`.webp`/`.jpg`, auto-enabled on large suites) or self-contained single-file mode via `reinwright report --single-file`.
- **CI Native Artifacts:** Emit `--reinwright-junit=junit.xml` and `--reinwright-sarif=results.sarif` for GitHub Code Scanning, plus `reinwright summary --format markdown` for PR comments and `$GITHUB_STEP_SUMMARY`.

See the runnable offline starter in [`examples/starters/playwright_dropin_zero_trust/`](https://github.com/barurb1996/reinwright/tree/main/examples/starters/playwright_dropin_zero_trust).
