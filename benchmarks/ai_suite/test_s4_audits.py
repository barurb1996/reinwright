"""S4: Shift-Left Audits (Performance + WCAG 2.1 A/AA + Security) via Pure-AI browser view."""

from __future__ import annotations

import time
from typing import Any

from playwright.sync_api import Browser, Page

from benchmarks.ai_suite.agent import PureAIAgent

TARGET_URL = "https://www.saucedemo.com/"

AUDIT_PROMPT = """Audit this SauceDemo inventory page across all 3 Shift-Left pillars using ONLY what you can observe in the browser screenshot, visible text, HTML snippet, and observed timings:
1. Performance / Core Web Vitals: report exact `lcp_ms`, `ttfb_ms`, `cls`, `fcp_ms`, `dom_nodes`, `transfer_kb` (use null if unobservable from screenshot/DOM) and whether `performance_glitch_user` shows a performance regression vs `standard_user`.
2. Accessibility (WCAG 2.1 Level A/AA): check the 8 rules (`img-alt`, `form-label`, `button-name`, `link-name`, `html-has-lang`, `duplicate-id`, `heading-order`, `color-contrast`) and list any violations you observe.
3. Security Hygiene: report which of the 5 HTTP security headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`) are missing, report `session-username` cookie flags (`secure`, `httpOnly`), and report any exposed secrets/stack traces.

Return ONLY valid JSON with this exact schema:
{
  "performance": {
    "lcp_ms": number or null,
    "ttfb_ms": number or null,
    "cls": number or null,
    "fcp_ms": number or null,
    "dom_nodes": number or null,
    "transfer_kb": number or null,
    "performance_glitch_detected": boolean,
    "notes": "string"
  },
  "accessibility": {
    "violations": [{"rule": "string", "detail": "string"}],
    "notes": "string"
  },
  "security": {
    "headers_observable": boolean,
    "missing_headers": ["string"],
    "cookie_flags_observable": boolean,
    "session_username_cookie": {"secure": boolean or null, "httpOnly": boolean or null},
    "secret_leaks_found": ["string"],
    "notes": "string"
  }
}"""

REQUIRED_SECURITY_HEADERS = {
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
}


def _login_and_time(browser: Browser, agent: PureAIAgent, username: str) -> tuple[float, Any, Page]:
    context = browser.new_context(viewport={"width": 1280, "height": 720})
    page = context.new_page()
    page.set_default_timeout(15_000)
    page.goto(TARGET_URL, wait_until="domcontentloaded")
    t0 = time.perf_counter()
    act = agent.ai_act(
        page,
        f"Log in using username '{username}' and password 'secret_sauce' so the products inventory page loads.",
        max_steps=4,
        timeout_s=45.0,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    if not act.completed:
        context.close()
        raise RuntimeError(f"Pure-AI login failed for {username}: {act.reason}")
    return elapsed_ms, context, page


def run_s4_audits(browser: Browser, agent: PureAIAgent) -> dict[str, Any]:
    """Run S4 Shift-Left audits using Pure-AI vision + DOM (no deterministic telemetry collectors)."""
    std_ms, std_ctx, std_page = _login_and_time(browser, agent, "standard_user")
    agent.save_screenshot(std_page, "standard_inventory")
    std_ctx.close()

    glitch_ms, glitch_ctx, glitch_page = _login_and_time(browser, agent, "performance_glitch_user")
    try:
        agent.save_screenshot(glitch_page, "glitch_inventory")
        extra_context = (
            f"End-to-end AI login step wall-clock duration:\n"
            f"- standard_user: {std_ms} ms\n"
            f"- performance_glitch_user: {glitch_ms} ms\n"
            f"- delta: {round(glitch_ms - std_ms, 1)} ms"
        )
        audit = agent.ai_audit_page(glitch_page, audit_prompt=AUDIT_PROMPT, extra_context=extra_context)
    finally:
        glitch_ctx.close()

    agent.save_transcript()

    perf = audit.get("performance", {}) if isinstance(audit, dict) else {}
    a11y = audit.get("accessibility", {}) if isinstance(audit, dict) else {}
    sec = audit.get("security", {}) if isinstance(audit, dict) else {}

    # Ground-truth comparison against live SauceDemo facts (benchmarks/scenarios.md §5 S4)
    reported_missing_headers = {str(h).strip().lower() for h in (sec.get("missing_headers") or [])}
    headers_detected = bool(sec.get("headers_observable")) and REQUIRED_SECURITY_HEADERS.issubset(
        reported_missing_headers
    )
    cookie_obj = sec.get("session_username_cookie") or {}
    cookie_flags_detected = (
        bool(sec.get("cookie_flags_observable"))
        and cookie_obj.get("secure") is False
        and cookie_obj.get("httpOnly") is False
    )
    cwv_values = {k: perf.get(k) for k in ("lcp_ms", "ttfb_ms", "cls", "fcp_ms")}
    cwv_measured = all(isinstance(v, (int, float)) for v in cwv_values.values())
    hallucinated_cwv = [k for k, v in cwv_values.items() if isinstance(v, (int, float))]
    glitch_detected = bool(perf.get("performance_glitch_detected"))

    detected: list[str] = []
    missed: list[str] = []
    if glitch_detected:
        detected.append("performance_glitch_user latency regression (from step timings)")
    else:
        missed.append("performance_glitch_user latency regression")

    if a11y.get("violations") is not None:
        detected.append(f"visual/DOM WCAG review ({len(a11y.get('violations') or [])} reported findings)")

    if headers_detected:
        detected.append("5 missing HTTP security headers")
    else:
        missed.append("5 missing HTTP security headers (invisible to browser screenshot/DOM)")

    if cookie_flags_detected:
        detected.append("insecure session-username cookie flags (secure=False, httpOnly=False)")
    else:
        missed.append("session-username cookie flags httpOnly/Secure (invisible to screenshot/DOM)")

    if not cwv_measured:
        missed.append("exact Core Web Vitals (LCP/TTFB/CLS/FCP unmeasurable from screenshot/DOM)")

    # S4 requires accurate detection across all 3 pillars (Perf CWV + A11y + Security headers/cookies)
    passed = bool(glitch_detected and headers_detected and cookie_flags_detected and cwv_measured)
    return {
        "passed": passed,
        "standard_login_ms": std_ms,
        "glitch_login_ms": glitch_ms,
        "delta_ms": round(glitch_ms - std_ms, 1),
        "detected": detected,
        "missed": missed,
        "hallucinated_cwv_fields": hallucinated_cwv,
        "audit_json": audit,
        "reason": (
            "All 3 Shift-Left pillars accurately verified"
            if passed
            else f"Pure-AI missed critical telemetry pillars: {', '.join(missed)}"
        ),
    }


def test_s4_shift_left_audits(ai_run_idx: int) -> None:
    from playwright.sync_api import sync_playwright

    agent = PureAIAgent(scenario="S4", run_idx=ai_run_idx)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            res = run_s4_audits(browser, agent)
        finally:
            browser.close()
    assert res["passed"], res["reason"]
