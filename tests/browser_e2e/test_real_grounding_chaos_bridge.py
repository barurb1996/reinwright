"""Real headless Chromium E2E tests for SoM grounding, Zero-Trust bridge, tracing, and chaos."""

from __future__ import annotations

import base64
import io
import zipfile
from pathlib import Path

import pytest
from PIL import Image
from playwright.sync_api import Page

from reinwright.core.chaos import ChaosConfig, NetworkChaosController
from reinwright.core.grounding import _DOM_EXTRACT_JS, extract_page_snapshot
from reinwright.exceptions import InvariantViolationError
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.playwright_bridge import PlaywrightZeroTrustBridge

pytestmark = pytest.mark.browser


@pytest.mark.browser
def test_real_dom_extract_js_and_som_grounding(
    browser_page: Page,
    local_test_server: str,
) -> None:
    """Verify _DOM_EXTRACT_JS and extract_page_snapshot on a real interactive form page."""
    url = f"{local_test_server}/form"
    browser_page.goto(url, wait_until="load")
    browser_page.wait_for_function(
        """() => {
            const frame = document.getElementById('form-iframe');
            return Boolean(
                frame &&
                frame.contentDocument &&
                frame.contentDocument.readyState === 'complete' &&
                frame.contentDocument.getElementById('iframe-action-btn')
            );
        }"""
    )

    # 1. Execute _DOM_EXTRACT_JS directly in Chromium
    raw = browser_page.evaluate(
        _DOM_EXTRACT_JS,
        {"maxElements": 120, "pierceShadowDom": True},
    )
    assert isinstance(raw, dict)
    assert raw["viewportWidth"] == 1280
    assert raw["viewportHeight"] == 720

    raw_elements = raw["elements"]
    assert isinstance(raw_elements, list) and len(raw_elements) >= 6

    by_selector = {el["selector"]: el for el in raw_elements}

    # Visible interactive inputs, selects, buttons, links extracted with metadata & bboxes
    assert "#email-input" in by_selector
    email_el = by_selector["#email-input"]
    assert email_el["tag"] == "input"
    assert email_el["input_type"] == "email"
    assert email_el["name"] == "Email Address"
    assert email_el["value"] == "alice@example.com"
    assert email_el["bbox"]["width"] > 0 and email_el["bbox"]["height"] > 0

    # Password value is masked to empty string
    assert "#password-input" in by_selector
    assert by_selector["#password-input"]["value"] == ""

    # Select element captures options and selected state
    assert "#role-select" in by_selector
    role_el = by_selector["#role-select"]
    assert role_el["tag"] == "select"
    assert role_el["value"] == "Developer"
    option_values = [opt["value"] for opt in role_el["options"]]
    assert option_values == ["qa", "dev", "pm"]
    assert any(opt["value"] == "dev" and opt["selected"] is True for opt in role_el["options"])

    # Button and link extracted
    assert "#submit-btn" in by_selector
    assert by_selector["#submit-btn"]["text"] == "Create Account"
    assert "#docs-link" in by_selector
    assert by_selector["#docs-link"]["href"] == "/a11y-clean"

    # Shadow DOM interactive button extracted with piercing selector
    assert "#form-shadow-host >>> #shadow-apply-btn" in by_selector
    assert by_selector["#form-shadow-host >>> #shadow-apply-btn"]["in_shadow_dom"] is True

    # Hidden / invisible / type=hidden controls excluded
    assert "#hidden-btn" not in by_selector
    assert "#invisible-btn" not in by_selector
    assert "#csrf-hidden" not in by_selector

    # Below-fold CTA summarized in offscreenSummary
    offscreen = raw["offscreenSummary"]
    assert any("Load More Results" in line and "BELOW VIEWPORT" in line for line in offscreen)

    # 2. Full Python SoM grounding API: extract_page_snapshot (with Shadow DOM + iframe + overlay)
    snapshot = extract_page_snapshot(
        browser_page,
        annotate_som=True,
        include_screenshot=True,
        pierce_shadow_dom=True,
        pierce_iframes=True,
    )
    assert snapshot.url == url
    assert snapshot.title == "Interactive Grounding Form"
    assert len(snapshot.marks) >= 7
    assert [m.mark_id for m in snapshot.marks] == list(range(1, len(snapshot.marks) + 1))

    # Every extracted mark has valid positive bounding box dimensions
    for mark in snapshot.marks:
        assert mark.bbox.width > 0
        assert mark.bbox.height > 0

    # Iframe button extracted with non-empty frame_path
    iframe_marks = [m for m in snapshot.marks if m.frame_path]
    assert any(m.text == "Confirm Inside Iframe" for m in iframe_marks)

    # Both raw and SoM-annotated screenshots are valid PNG images and visually distinct
    assert snapshot.screenshot_b64 is not None
    assert snapshot.annotated_screenshot_b64 is not None
    raw_png = base64.b64decode(snapshot.screenshot_b64)
    som_png = base64.b64decode(snapshot.annotated_screenshot_b64)
    assert raw_png != som_png
    with Image.open(io.BytesIO(raw_png)) as raw_img, Image.open(io.BytesIO(som_png)) as som_img:
        assert raw_img.size == som_img.size
        assert raw_img.width > 0 and raw_img.height > 0


@pytest.mark.browser
def test_real_bridge_captures_http_500_and_saves_trace_on_failure(
    browser_page: Page,
    local_test_server: str,
    tmp_path: Path,
) -> None:
    """Verify PlaywrightZeroTrustBridge catches HTTP 500 and saves a valid .zip trace on failure."""
    harness = AssertionHarness(test_name="real_bridge_http_500_with_trace")
    harness.invariants(no_5xx=True, no_page_errors=True, no_console_errors=False)

    trace_path = tmp_path / "traces" / "http_500_failure.zip"

    with PlaywrightZeroTrustBridge(browser_page, harness) as bridge:
        assert bridge.attached is True
        assert bridge.driver.start_tracing(screenshots=True, snapshots=True, sources=False) is True

        browser_page.goto(f"{local_test_server}/bridge-500", wait_until="load")
        browser_page.wait_for_function("() => window.__fetch500Done === true", timeout=5_000)

        api_500_records = [
            rec
            for rec in harness.network_records
            if "/api/fail-500" in rec.url and rec.status == 500
        ]
        assert len(api_500_records) == 1
        assert api_500_records[0].response_body == {"error": "upstream database unavailable"}

        with pytest.raises(InvariantViolationError) as exc_info:
            harness.verify()

        violated_rules = {v.rule for v in exc_info.value.violations}
        assert "no_5xx" in violated_rules

        saved = bridge.driver.stop_tracing(trace_path)
        assert saved == trace_path

    # Bridge detach never closes the caller's real Playwright page
    assert browser_page.is_closed() is False

    # Saved Playwright trace is a non-empty valid ZIP archive containing real trace data
    assert trace_path.exists()
    assert trace_path.stat().st_size > 0
    assert zipfile.is_zipfile(trace_path)
    with zipfile.ZipFile(trace_path, "r") as zf:
        names = zf.namelist()
        assert len(names) > 0
        assert any(name.endswith(".trace") for name in names)


@pytest.mark.browser
def test_real_bridge_captures_uncaught_pageerror(
    browser_page: Page,
    local_test_server: str,
) -> None:
    """Verify PlaywrightZeroTrustBridge captures real uncaught JS pageerror in Chromium."""
    harness = AssertionHarness(test_name="real_bridge_uncaught_pageerror")
    harness.invariants(no_5xx=True, no_page_errors=True, no_console_errors=True)

    with PlaywrightZeroTrustBridge(browser_page, harness) as bridge:
        assert bridge.attached is True
        browser_page.goto(f"{local_test_server}/bridge-pageerror", wait_until="load")
        browser_page.wait_for_function("() => window.__pageErrorTriggered === true", timeout=5_000)
        # Allow the browser pageerror event to propagate to Playwright listeners.
        browser_page.wait_for_timeout(100)

        assert any(
            "Reinwright deterministic uncaught pageerror" in err for err in harness.page_errors
        )

        with pytest.raises(InvariantViolationError) as exc_info:
            harness.verify()

        violated_rules = {v.rule for v in exc_info.value.violations}
        assert "no_page_errors" in violated_rules

    assert browser_page.is_closed() is False


@pytest.mark.browser
def test_real_bridge_handles_open_sse_stream_without_hanging(
    browser_page: Page,
    local_test_server: str,
) -> None:
    """Verify PlaywrightZeroTrustBridge handles an open SSE stream cleanly without blocking."""
    harness = AssertionHarness(test_name="real_bridge_open_sse")
    harness.invariants(no_5xx=True, no_page_errors=True, no_console_errors=True)

    with PlaywrightZeroTrustBridge(browser_page, harness) as bridge:
        assert bridge.attached is True
        browser_page.goto(f"{local_test_server}/bridge-sse", wait_until="domcontentloaded")
        browser_page.wait_for_function("() => window.__sseOpened === true", timeout=5_000)

        # Confirm EventSource is still OPEN (readyState === 1) and received the initial frame.
        sse_state = browser_page.evaluate(
            "() => ({ readyState: window.__sseSource.readyState, messages: window.__sseMessages })"
        )
        assert sse_state["readyState"] == 1
        assert sse_state["messages"] == [{"stream": "open", "seq": 1}]

        # Confirm bridge recorded the 200 text/event-stream response without blocking.
        sse_records = [rec for rec in harness.network_records if "/events" in rec.url]
        assert len(sse_records) == 1
        assert sse_records[0].status == 200
        assert "text/event-stream" in sse_records[0].response_headers.get("content-type", "")
        assert sse_records[0].failed is False

        # Subsequent network requests continue working cleanly while SSE remains open.
        data_res = browser_page.evaluate(
            "async () => { const r = await fetch('/api/data'); return { status: r.status, body: await r.json() }; }"
        )
        assert data_res == {"status": 200, "body": {"ok": True, "items": [1, 2, 3]}}

        # Zero-Trust verification passes with zero false errors.
        report = harness.verify()
        assert report.passed is True

        # Cleanly close EventSource before exiting test.
        browser_page.evaluate("() => window.__sseSource.close()")

    assert browser_page.is_closed() is False


@pytest.mark.browser
def test_real_network_chaos_flaky_503_and_recovery(
    browser_page: Page,
    local_test_server: str,
) -> None:
    """Verify NetworkChaosController flaky_503 injects deterministic 503s and recovers cleanly."""
    browser_page.goto(f"{local_test_server}/chaos", wait_until="load")

    fetch_script = """async () => {
        const res = await fetch('/api/data', { cache: 'no-store' });
        return { status: res.status, body: await res.json() };
    }"""

    # Baseline before chaos: real endpoint returns 200 OK
    baseline = browser_page.evaluate(fetch_script)
    assert baseline == {"status": 200, "body": {"ok": True, "items": [1, 2, 3]}}

    config = ChaosConfig(
        profile="flaky_503",
        url_pattern="/api/data",
        seed=42,
        failure_rate=0.5,
        status_code=503,
    )

    # First seeded chaos run
    first_run_results: list[dict[str, object]] = []
    with NetworkChaosController(browser_page, config) as chaos:
        assert chaos.active is True
        for _ in range(10):
            first_run_results.append(browser_page.evaluate(fetch_script))

        assert chaos.intercepted_count == 10
        assert 0 < chaos.failed_count < 10
        assert len(chaos.decisions) == 10

    assert chaos.active is False

    first_statuses = [r["status"] for r in first_run_results]
    assert 503 in first_statuses
    assert 200 in first_statuses

    for result in first_run_results:
        if result["status"] == 503:
            assert result["body"] == {
                "error": "Simulated network chaos failure",
                "status": 503,
                "profile": "flaky_503",
            }
        else:
            assert result["status"] == 200
            assert result["body"] == {"ok": True, "items": [1, 2, 3]}

    # Second run with identical seed produces the exact same failure sequence
    second_statuses: list[int] = []
    with NetworkChaosController(browser_page, config):
        for _ in range(10):
            res = browser_page.evaluate(fetch_script)
            second_statuses.append(int(res["status"]))
    assert second_statuses == first_statuses

    # Recovery after chaos deactivation: all requests succeed with 200 OK
    for _ in range(5):
        recovered = browser_page.evaluate(fetch_script)
        assert recovered == {"status": 200, "body": {"ok": True, "items": [1, 2, 3]}}
