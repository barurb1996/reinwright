# Core Web Vitals Audits (`reinwright.audits.web_vitals`)

In Reinwright **v4.0.0**, Core Web Vitals moved from the removed `perf/` pillar into `reinwright.audits`. Reinwright intentionally focuses on deterministic browser performance telemetry (`LCP`, `CLS`, `INP`, `FCP`, `TTFB`) rather than synthetic load generators — use dedicated tools like **k6** or **Locust** for load/stress testing.

## Collect & Gate Web Vitals in Pytest

```python
from reinwright.audits.web_vitals import evaluate_web_vitals

def test_checkout_web_vitals(page, harness):
    harness.attach(page).invariants(
        max_lcp_ms=2500.0,
        max_cls=0.1,
        max_ttfb_ms=800.0,
    )
    page.goto("https://your-app.example.com/checkout")
    vitals = harness.collect_web_vitals()
    assert evaluate_web_vitals(vitals, max_lcp_ms=2500.0, max_cls=0.1, max_ttfb_ms=800.0).passed
```

## Async Parity (`AsyncAssertionHarness`)

```python
import pytest
from reinwright.audits.web_vitals import evaluate_web_vitals

@pytest.mark.asyncio
async def test_async_web_vitals(async_driver, async_harness):
    async_harness.attach_async_driver(async_driver).invariants(max_lcp_ms=2500.0, max_cls=0.1)
    await async_driver.goto("https://your-app.example.com/checkout")
    vitals = await async_harness.collect_web_vitals()
    assert evaluate_web_vitals(vitals, max_lcp_ms=2500.0, max_cls=0.1).passed
```

## Standalone Evaluation

```python
from reinwright.audits import WebVitalsSLAResult, evaluate_web_vitals
from reinwright.types import WebVitalsReport

report = WebVitalsReport(url="https://example.test", lcp_ms=1200.0, cls=0.02, ttfb_ms=150.0)
result: WebVitalsSLAResult = evaluate_web_vitals(report, max_lcp_ms=2500.0, max_cls=0.1)
assert result.passed is True
```

All Web Vitals measurements are stored in `TestEvidence.web_vitals` and visualized in the offline HTML5 report's **Performance** tab.
