"""MCP deterministic browser verification and pytest/flow execution tools."""

from __future__ import annotations

import contextlib
import json
import math
import os
import queue
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from reinwright.harness.mcp.ssrf import (
    _ALLOWED_CACHE_MODES,
    _ALLOWED_TRACE_MODES,
    _ALLOWED_WAIT_UNTIL,
    _discover_trace_paths,
    _ensure_within_workspace,
    _get_workspace_root,
    _install_ssrf_route_guard,
    _redact_nested,
    _redact_strict_nested,
    _redact_strict_text,
    _redact_strict_url,
    _redact_text,
    _resolve_allow_private_network,
    _stderr_log,
    _tail_lines,
    _validate_extra_args,
    _validate_http_url,
    _validate_report_dir,
    _validate_target,
)
from reinwright.harness.mcp.tools_diagnose import (
    _suggest_a11y_fix,
    _suggest_security_header_fix,
)

if TYPE_CHECKING:
    from reinwright.harness.mcp.browser_pool import MCPBrowserPool

_MAX_STDOUT_TAIL_LINES = 40
_MAX_STDERR_TAIL_LINES = 20
_PYTEST_TIMEOUT_SECONDS = 300
_DEFAULT_PROGRESS_HEARTBEAT_S = 2.0
_A11Y_MISSING_EXTRA_MSG = (
    "Accessibility audit requires axe-core ('axe-playwright-python'). "
    'Install it with: pip install "reinwright[a11y]" '
    "(or pass check_a11y=False to skip accessibility auditing)."
)
_PYTEST_PROGRESS_TOKENS = (
    "PASSED",
    "FAILED",
    "ERROR",
    "SKIPPED",
    "XFAIL",
    "XPASS",
    "collecting",
    "collected",
    "::",
)


def _load_summary_deps() -> tuple[Any, Any, Any]:
    """Import summary helpers from ``reinwright.reporter.summary``."""
    from reinwright.reporter.summary import (
        _collect_test_violations,
        _load_summary_evidences,
        build_summary_payload,
    )

    return _collect_test_violations, _load_summary_evidences, build_summary_payload


@dataclass(slots=True)
class _BrowserProbeOutcome:
    normalized_url: str
    final_url: str
    title: str
    report: Any
    network_records: list[Any]
    console_errors: list[str]
    page_errors: list[str]
    web_vitals: dict[str, Any] | None
    vitals_budget_violations: list[dict[str, Any]]
    a11y: dict[str, Any] | None
    security: dict[str, Any] | None
    audit_errors: list[tuple[str, str]]


def _validate_number(value: Any, name: str, *, allow_zero: bool = False) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or (float(value) < 0 if allow_zero else float(value) <= 0)
    ):
        kind = "non-negative" if allow_zero else "positive"
        raise ValueError(f"{name} must be a {kind} finite number.")
    return float(value)


def _run_probe_with_driver(
    *,
    driver: Any,
    tool_label: str,
    normalized_url: str,
    wait_until: str | None,
    check_a11y: bool,
    check_security: bool,
    check_vitals: bool,
    no_4xx: bool,
    max_lcp_ms: float | None,
    max_cls: float | None,
    use_verify_a11y_format: bool,
    strict_redact: bool,
    allow_private_network: bool,
) -> _BrowserProbeOutcome:
    from reinwright.harness.assertions import AssertionHarness

    redact_fn = _redact_strict_text if strict_redact else _redact_text
    redact_url_fn = _redact_strict_url if strict_redact else _redact_text
    redact_nested_fn = _redact_strict_nested if strict_redact else _redact_nested

    try:
        test_url = _redact_strict_url(normalized_url, redact_emails=False) if strict_redact else _redact_text(normalized_url)
        harness = AssertionHarness(driver, test_name=f"mcp_{tool_label}:{test_url}")
        harness.invariants(no_console_errors=True, no_page_errors=True, no_5xx=True, no_4xx=no_4xx)
        _install_ssrf_route_guard(driver, allow_private_network=allow_private_network)

        if wait_until is not None:
            try:
                driver.goto(normalized_url, wait_until=wait_until)
            except TypeError:
                driver.goto(normalized_url)
        else:
            driver.goto(normalized_url)

        raw_final_url = driver.current_url() or normalized_url
        if raw_final_url and not raw_final_url.lower().startswith("about:"):
            _validate_http_url(raw_final_url, allow_private_network=allow_private_network)
        final_url = redact_url_fn(raw_final_url)
        title = redact_fn(driver.title() or "")

        audit_errors: list[tuple[str, str]] = []
        web_vitals_payload: dict[str, Any] | None = None
        vitals_budget_violations: list[dict[str, Any]] = []
        if check_vitals:
            try:
                vitals = harness.collect_web_vitals()
                web_vitals_payload = redact_nested_fn(vitals.model_dump(mode="json"))
                if max_lcp_ms is not None and vitals.lcp_ms is not None and vitals.lcp_ms > max_lcp_ms:
                    vitals_budget_violations.append(
                        {
                            "metric": "lcp_ms", "actual": round(vitals.lcp_ms, 2), "threshold": max_lcp_ms,
                            "message": f"LCP {vitals.lcp_ms:.1f}ms exceeded budget max_lcp_ms={max_lcp_ms:.1f}ms.",
                        }
                    )
                if max_cls is not None and vitals.cls is not None and vitals.cls > max_cls:
                    vitals_budget_violations.append(
                        {
                            "metric": "cls", "actual": round(vitals.cls, 4), "threshold": max_cls,
                            "message": f"CLS {vitals.cls:.4f} exceeded budget max_cls={max_cls:.4f}.",
                        }
                    )
                if web_vitals_payload is not None and vitals_budget_violations:
                    web_vitals_payload["budget_violations"] = vitals_budget_violations
            except Exception as exc:
                err_msg = redact_fn(f"Web Vitals collection failed: {exc}")
                _stderr_log(f"web_vitals collection failed for {final_url}: {exc}")
                web_vitals_payload = {"passed": False, "error": err_msg}
                audit_errors.append(("web_vitals", err_msg))

        a11y_payload: dict[str, Any] | None = None
        if check_a11y:
            a11y_report: Any = None
            last_exc: Exception | None = None
            a11y_missing_extra = False
            if use_verify_a11y_format:
                from reinwright.audits.a11y import run_a11y_audit

                try:
                    a11y_report = run_a11y_audit(driver)
                except ImportError as exc:
                    a11y_missing_extra = True
                    last_exc = exc
                except Exception as exc:
                    last_exc = exc
            else:
                try:
                    a11y_report = harness.audit_a11y()
                except ImportError as exc:
                    a11y_missing_extra = True
                    last_exc = exc
                except Exception as exc:
                    last_exc = exc

            if a11y_report is None:
                err_msg = (
                    _A11Y_MISSING_EXTRA_MSG
                    if a11y_missing_extra
                    else redact_fn(f"Accessibility audit failed: {last_exc or 'unknown error'}")
                )
                _stderr_log(f"a11y audit failed for {final_url}: {last_exc}")
                audit_errors.append(("a11y", err_msg))
                a11y_payload = (
                    {"passed": False, "engine": "axe", "violation_count": 0, "items": [], "error": err_msg}
                    if use_verify_a11y_format
                    else {"passed": False, "violation_count": 0, "violations": [], "error": err_msg}
                )
            else:
                if use_verify_a11y_format:
                    with harness._lock:
                        harness._a11y_reports.append(a11y_report)
                items = [
                    {
                        "rule_id": v.rule_id, "wcag": v.wcag, "impact": v.impact.value,
                        "selector": redact_fn(v.selector) if strict_redact else v.selector,
                        "message": redact_fn(v.message), "help_url": v.help_url,
                    }
                    for v in a11y_report.violations
                ]
                a11y_payload = (
                    {
                        "passed": a11y_report.passed, "engine": "axe",
                        "min_impact": a11y_report.min_impact.value, "violation_count": len(items), "items": items,
                    }
                    if use_verify_a11y_format
                    else {
                        "passed": a11y_report.passed, "min_impact": a11y_report.min_impact.value,
                        "violation_count": len(items), "checked_rules": list(a11y_report.checked_rules),
                        "violations": items,
                    }
                )

        security_payload: dict[str, Any] | None = None
        if check_security:
            try:
                sec = harness.audit_security()
                security_payload = {
                    "passed": sec.passed, "finding_count": len(sec.findings),
                    "headers_checked": dict(sec.headers_checked),
                    "cookies_checked": sec.cookies_checked, "secrets_scanned": sec.secrets_scanned,
                    "findings": [
                        {
                            "rule_id": f.rule_id, "category": f.category, "severity": f.severity.value,
                            "location": redact_fn(f.location), "message": redact_fn(f.message),
                            "redacted_evidence": redact_fn(f.redacted_evidence) if strict_redact else f.redacted_evidence,
                        }
                        for f in sec.findings
                    ],
                }
            except Exception as exc:
                err_msg = redact_fn(f"Security audit failed: {exc}")
                _stderr_log(f"security audit failed for {final_url}: {exc}")
                security_payload = {"passed": False, "finding_count": 0, "findings": [], "error": err_msg}
                audit_errors.append(("security", err_msg))

        return _BrowserProbeOutcome(
            normalized_url=normalized_url,
            final_url=final_url,
            title=title,
            report=harness.evaluate(),
            network_records=list(harness.network_records),
            console_errors=[redact_fn(e) for e in harness.console_errors],
            page_errors=[redact_fn(e) for e in harness.page_errors],
            web_vitals=web_vitals_payload,
            vitals_budget_violations=vitals_budget_violations,
            a11y=a11y_payload,
            security=security_payload,
            audit_errors=audit_errors,
        )
    finally:
        with contextlib.suppress(Exception):
            driver.close()


def _execute_browser_probe(
    *,
    tool_label: str,
    url: str,
    timeout_ms: int,
    wait_until: str | None,
    check_a11y: bool,
    check_security: bool,
    check_vitals: bool,
    no_4xx: bool,
    max_lcp_ms: float | None,
    max_cls: float | None,
    use_verify_a11y_format: bool,
    strict_redact: bool,
    allow_private_network: bool,
    browser_pool: MCPBrowserPool | None = None,
) -> _BrowserProbeOutcome:
    normalized_url = _validate_http_url(url, allow_private_network=allow_private_network)

    def _run(driver: Any) -> _BrowserProbeOutcome:
        return _run_probe_with_driver(
            driver=driver,
            tool_label=tool_label,
            normalized_url=normalized_url,
            wait_until=wait_until,
            check_a11y=check_a11y,
            check_security=check_security,
            check_vitals=check_vitals,
            no_4xx=no_4xx,
            max_lcp_ms=max_lcp_ms,
            max_cls=max_cls,
            use_verify_a11y_format=use_verify_a11y_format,
            strict_redact=strict_redact,
            allow_private_network=allow_private_network,
        )

    if browser_pool is not None:
        try:
            return browser_pool.run_with_driver(timeout_ms=timeout_ms, fn=_run)
        except Exception as exc:
            if isinstance(exc, ValueError):
                raise
            raise RuntimeError(
                f"Unable to run Playwright Chromium browser pool for {tool_label}. "
                "Ensure Playwright and Chromium are installed (`playwright install chromium`). "
                f"Cause: {exc}"
            ) from exc

    from reinwright.core.driver import PlaywrightDriver

    try:
        driver = PlaywrightDriver.launch(headless=True, timeout_ms=timeout_ms, include_screenshots=False)
    except Exception as exc:
        raise RuntimeError(
            f"Unable to launch Playwright Chromium browser for {tool_label}. "
            "Ensure Playwright and Chromium are installed (`playwright install chromium`). "
            f"Cause: {exc}"
        ) from exc

    return _run(driver)


def probe_url_zero_trust(
    url: str,
    check_a11y: bool = True,
    check_security: bool = True,
    check_web_vitals: bool = True,
    timeout_ms: int = 15000,
    allow_private_hosts: bool | None = None,
    *,
    allow_private_network: bool | None = None,
    browser_pool: MCPBrowserPool | None = None,
) -> dict[str, Any]:
    """Run a live headless Zero-Trust probe against *url* with 0 LLM calls ($0.00)."""
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or timeout_ms <= 0:
        raise ValueError("timeout_ms must be a positive integer.")
    out = _execute_browser_probe(
        tool_label="Zero-Trust probing",
        url=url,
        timeout_ms=timeout_ms,
        wait_until=None,
        check_a11y=check_a11y,
        check_security=check_security,
        check_vitals=check_web_vitals,
        no_4xx=False,
        max_lcp_ms=None,
        max_cls=None,
        use_verify_a11y_format=False,
        strict_redact=False,
        allow_private_network=_resolve_allow_private_network(
            allow_private_hosts=allow_private_hosts, allow_private_network=allow_private_network
        ),
        browser_pool=browser_pool,
    )

    http_5xx, http_4xx, failed_requests = [], [], []
    for rec in out.network_records:
        safe_url = _redact_text(rec.url)
        if rec.status is not None and rec.status >= 500:
            http_5xx.append({"method": rec.method, "url": safe_url, "status": rec.status, "duration_ms": round(rec.duration_ms, 2), "resource_type": rec.resource_type})
        elif rec.status is not None and 400 <= rec.status < 500:
            http_4xx.append({"method": rec.method, "url": safe_url, "status": rec.status, "duration_ms": round(rec.duration_ms, 2), "resource_type": rec.resource_type})
        if rec.failed or rec.status == 0:
            failed_requests.append({"method": rec.method, "url": safe_url, "failure_text": _redact_text(rec.failure_text or ""), "resource_type": rec.resource_type})

    invariant_violations = [
        {"rule": v.rule, "message": _redact_text(v.message), "details": _redact_nested(v.details)}
        for v in out.report.invariant_violations
    ] + [
        {"rule": "audit_error", "message": msg, "details": {"audit": name}}
        for name, msg in out.audit_errors
    ]
    return {
        "url": _redact_text(out.normalized_url),
        "final_url": out.final_url,
        "title": out.title,
        "passed": bool(out.report.passed and not out.audit_errors),
        "cost_usd": 0.0,
        "llm_calls": 0,
        "http_5xx": http_5xx,
        "http_4xx": http_4xx,
        "failed_requests": failed_requests,
        "console_errors": out.console_errors,
        "page_errors": out.page_errors,
        "web_vitals": out.web_vitals,
        "a11y": out.a11y,
        "security": out.security,
        "invariant_violations": invariant_violations,
    }


def verify_url(
    url: str,
    timeout_s: float = 15.0,
    wait_until: str = "load",
    check_a11y: bool = True,
    check_security: bool = True,
    check_vitals: bool = True,
    check_4xx: bool = True,
    max_lcp_ms: float | None = None,
    max_cls: float | None = None,
    allow_private_hosts: bool | None = None,
    *,
    allow_private_network: bool | None = None,
    browser_pool: MCPBrowserPool | None = None,
) -> dict[str, Any]:
    """Fast deterministic verification gate for coding agents at ``$0.00`` LLM cost."""
    effective_allow_private = _resolve_allow_private_network(
        allow_private_hosts=allow_private_hosts, allow_private_network=allow_private_network
    )
    _validate_http_url(url, allow_private_network=effective_allow_private)
    timeout_val = _validate_number(timeout_s, "timeout_s")
    if not isinstance(wait_until, str) or wait_until not in _ALLOWED_WAIT_UNTIL:
        raise ValueError(f"wait_until must be one of {sorted(_ALLOWED_WAIT_UNTIL)}, got {wait_until!r}")
    lcp_limit = _validate_number(max_lcp_ms, "max_lcp_ms", allow_zero=True) if max_lcp_ms is not None else None
    cls_limit = _validate_number(max_cls, "max_cls", allow_zero=True) if max_cls is not None else None

    out = _execute_browser_probe(
        tool_label="verify_url",
        url=url,
        timeout_ms=max(1, int(round(timeout_val * 1000))),
        wait_until=wait_until,
        check_a11y=check_a11y,
        check_security=check_security,
        check_vitals=check_vitals,
        no_4xx=bool(check_4xx),
        max_lcp_ms=lcp_limit,
        max_cls=cls_limit,
        use_verify_a11y_format=True,
        strict_redact=True,
        allow_private_network=effective_allow_private,
        browser_pool=browser_pool,
    )

    http_errors: list[dict[str, Any]] = []
    failed_request_count = 0
    for rec in out.network_records:
        safe_url = _redact_strict_url(rec.url)
        if rec.status is not None and rec.status >= 500:
            http_errors.append({"kind": "http_5xx", "method": rec.method, "url": safe_url, "status": rec.status, "duration_ms": round(rec.duration_ms, 2), "resource_type": rec.resource_type})
        elif check_4xx and rec.status is not None and 400 <= rec.status < 500:
            http_errors.append({"kind": "http_4xx", "method": rec.method, "url": safe_url, "status": rec.status, "duration_ms": round(rec.duration_ms, 2), "resource_type": rec.resource_type})
        if rec.failed or rec.status == 0:
            failed_request_count += 1
            http_errors.append({"kind": "failed_request", "method": rec.method, "url": safe_url, "status": rec.status, "failure_text": _redact_strict_text(rec.failure_text or ""), "resource_type": rec.resource_type})

    issues: list[dict[str, Any]] = []
    for err in http_errors:
        tgt = f"{err['method']} {err['url']}"
        if err["kind"] == "http_5xx":
            issues.append({"category": "backend_5xx", "severity": "critical", "target": tgt, "problem": f"Server returned HTTP {err['status']} for {tgt}.", "suggested_fix": "Inspect server route handler and application logs to fix the unhandled 5xx error."})
        elif err["kind"] == "http_4xx":
            issues.append({"category": "http_4xx", "severity": "high", "target": tgt, "problem": f"Client/API request returned HTTP {err['status']} for {tgt}.", "suggested_fix": "Verify route path, auth headers, or asset availability for this 4xx response."})
        else:
            issues.append({"category": "network_failure", "severity": "high", "target": tgt, "problem": f"Network request failed: {err.get('failure_text') or 'request aborted'}.", "suggested_fix": "Verify upstream service availability, CORS/TLS configuration, and request URL."})

    for perr in out.page_errors:
        issues.append({"category": "frontend_page_error", "severity": "critical", "target": out.final_url, "problem": f"Uncaught page error: {perr}", "suggested_fix": "Fix the uncaught JavaScript exception in frontend application code."})
    for cerr in out.console_errors:
        issues.append({"category": "console_error", "severity": "medium", "target": out.final_url, "problem": f"Browser console.error: {cerr}", "suggested_fix": "Resolve the runtime error logged to `console.error`."})
    if out.a11y is not None and not out.a11y["passed"]:
        for item in out.a11y.get("items", ()):
            issues.append({"category": "a11y_violation", "severity": "high" if item["impact"] in {"critical", "serious"} else "medium", "target": item["selector"] or out.final_url, "problem": f"[{item['rule_id']} / WCAG {item['wcag']}] {item['message']}", "suggested_fix": _suggest_a11y_fix(item["rule_id"], item["selector"])})
    if out.security is not None and not out.security["passed"]:
        for f in out.security.get("findings", ()):
            issues.append({"category": "security_header", "severity": f["severity"], "target": f["location"] or out.final_url, "problem": f"[{f['rule_id']}] {f['message']}", "suggested_fix": _suggest_security_header_fix(f["rule_id"], f["category"])})
    for vb in out.vitals_budget_violations:
        issues.append({"category": "perf_budget", "severity": "medium", "target": out.final_url, "problem": vb["message"], "suggested_fix": f"Optimize render-blocking assets or layout stability to bring `{vb['metric']}` within {vb['threshold']}."})
    for audit_name, err_msg in out.audit_errors:
        suggested_fix = (
            'Install the optional accessibility extra with `pip install "reinwright[a11y]"` '
            "or pass `check_a11y=False`."
            if audit_name == "a11y" and "reinwright[a11y]" in err_msg
            else f"Inspect the `{audit_name}` audit failure (gate fails closed on audit errors)."
        )
        issues.append({"category": "audit_error", "severity": "high", "target": f"{audit_name} ({out.final_url})", "problem": err_msg, "suggested_fix": suggested_fix})

    a11y_ok = (not check_a11y) or (out.a11y is not None and bool(out.a11y.get("passed")))
    sec_ok = (not check_security) or (out.security is not None and bool(out.security.get("passed")))
    vitals_ok = (not check_vitals) or (out.web_vitals is not None and "error" not in out.web_vitals and not out.vitals_budget_violations)
    passed = bool(out.report.passed and failed_request_count == 0 and vitals_ok and a11y_ok and sec_ok and not out.audit_errors)
    safe_input_url = _redact_strict_url(out.normalized_url)

    if passed:
        summary = f"PASS: {safe_input_url} passed all deterministic verification checks (0 HTTP errors, 0 console/page errors, 0 blocking A11y/security/vitals issues)."
    else:
        parts = [
            p for p in (
                f"{len(http_errors)} HTTP/network error(s)" if http_errors else "",
                f"{len(out.page_errors)} page error(s)" if out.page_errors else "",
                f"{len(out.console_errors)} console error(s)" if out.console_errors else "",
                f"{out.a11y['violation_count']} A11y violation(s)" if out.a11y and not out.a11y["passed"] and out.a11y["violation_count"] else "",
                f"{out.security['finding_count']} security finding(s)" if out.security and not out.security["passed"] and out.security["finding_count"] else "",
                f"{len(out.vitals_budget_violations)} Web Vitals budget violation(s)" if out.vitals_budget_violations else "",
                f"{len(out.audit_errors)} audit error(s)" if out.audit_errors else "",
            )
            if p
        ]
        summary = f"FAIL: {safe_input_url} failed verification gate — {', '.join(parts) if parts else f'{len(issues)} issue(s)'}."

    return {
        "gate_status": "PASS" if passed else "FAIL",
        "passed": passed,
        "url": safe_input_url,
        "final_url": out.final_url,
        "title": out.title,
        "summary": _redact_strict_text(summary),
        "http_errors": http_errors,
        "console_errors": out.console_errors,
        "page_errors": out.page_errors,
        "a11y": out.a11y,
        "security_headers": out.security,
        "web_vitals": out.web_vitals,
        "actionable_issues": issues,
        "llm_cost_usd": 0.0,
    }


def _emit_progress_safe(
    progress_callback: Callable[[int, int | None, str], None] | None,
    progress: int,
    total: int | None,
    message: str,
) -> None:
    if progress_callback is None:
        return
    try:
        progress_callback(progress, total, _redact_strict_text(message))
    except Exception as exc:
        _stderr_log(f"progress callback failed: {_redact_text(str(exc))}")


def _terminate_process_group(proc: subprocess.Popen[str]) -> None:
    """Terminate *proc* and any child processes in its session/process group."""
    if os.name != "nt":
        with contextlib.suppress(ProcessLookupError, OSError):
            os.killpg(proc.pid, signal.SIGKILL)
    with contextlib.suppress(ProcessLookupError, OSError):
        proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired, OSError):
        proc.wait(timeout=2.0)


def _is_pytest_progress_line(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    return any(tok in stripped for tok in _PYTEST_PROGRESS_TOKENS)


def _run_pytest_subprocess(
    cmd: list[str],
    *,
    cwd: Path,
    timeout_s: float,
    label: str,
    target: str,
    progress_callback: Callable[[int, int | None, str], None] | None = None,
    heartbeat_interval_s: float = _DEFAULT_PROGRESS_HEARTBEAT_S,
) -> subprocess.CompletedProcess[str]:
    safe_target = _redact_strict_text(target)
    if progress_callback is None:
        try:
            return subprocess.run(cmd, cwd=str(cwd), shell=False, capture_output=True, text=True, timeout=timeout_s, check=False)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"{label} timed out after {timeout_s}s for target {target!r}.") from exc

    start_time = time.monotonic()
    deadline = start_time + timeout_s
    heartbeat = max(0.05, float(heartbeat_interval_s))
    line_queue: queue.Queue[tuple[str, str | None]] = queue.Queue()
    stdout_chunks: list[str] = []
    stderr_chunks: list[str] = []

    popen_kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "shell": False,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "bufsize": 1,
    }
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **popen_kwargs)

    def _reader(stream: Any, stream_name: str, sink: list[str]) -> None:
        try:
            if stream is None:
                return
            for line in iter(stream.readline, ""):
                sink.append(line)
                line_queue.put((stream_name, line))
        finally:
            if stream is not None:
                with contextlib.suppress(Exception):
                    stream.close()
            line_queue.put((stream_name, None))

    t_out = threading.Thread(target=_reader, args=(proc.stdout, "stdout", stdout_chunks), daemon=True)
    t_err = threading.Thread(target=_reader, args=(proc.stderr, "stderr", stderr_chunks), daemon=True)
    t_out.start()
    t_err.start()

    step = 0
    done_streams = 0
    last_emit = start_time

    try:
        while done_streams < 2 or proc.poll() is None:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                _terminate_process_group(proc)
                t_out.join(timeout=1.0)
                t_err.join(timeout=1.0)
                step += 1
                _emit_progress_safe(
                    progress_callback,
                    step,
                    None,
                    f"{label} timed out after {timeout_s}s for target {safe_target!r}.",
                )
                raise RuntimeError(f"{label} timed out after {timeout_s}s for target {safe_target!r}.")

            wait_slice = min(remaining, heartbeat)
            try:
                _stream_name, raw_line = line_queue.get(timeout=wait_slice)
            except queue.Empty:
                elapsed = time.monotonic() - start_time
                if proc.poll() is None and (time.monotonic() - last_emit) >= heartbeat * 0.9:
                    step += 1
                    _emit_progress_safe(
                        progress_callback,
                        step,
                        None,
                        f"Running {safe_target}... ({elapsed:.0f}s elapsed)",
                    )
                    last_emit = time.monotonic()
                continue

            if raw_line is None:
                done_streams += 1
                continue

            if _is_pytest_progress_line(raw_line):
                step += 1
                redacted_line = _redact_strict_text(raw_line.strip())
                _emit_progress_safe(progress_callback, step, None, redacted_line[:240])
                last_emit = time.monotonic()

        returncode = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
    except subprocess.TimeoutExpired as exc:
        _terminate_process_group(proc)
        t_out.join(timeout=1.0)
        t_err.join(timeout=1.0)
        raise RuntimeError(f"{label} timed out after {timeout_s}s for target {safe_target!r}.") from exc

    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)

    step += 1
    _emit_progress_safe(progress_callback, step, step, f"Finished {safe_target} (exit_code={returncode})")
    return subprocess.CompletedProcess(
        cmd,
        returncode,
        stdout="".join(stdout_chunks),
        stderr="".join(stderr_chunks),
    )


def run_zero_trust_tests(
    target: str,
    cache_mode: str = "replay",
    report_dir: str = ".reinwright-report",
    extra_args: list[str] | None = None,
    *,
    allow_private_network: bool = False,
) -> dict[str, Any]:
    """Execute a Reinwright pytest target safely with strict argument validation."""
    _, _load_summary_evidences, build_summary_payload = _load_summary_deps()

    workspace_root = _get_workspace_root()
    safe_target = _validate_target(target)
    if not isinstance(cache_mode, str) or cache_mode not in _ALLOWED_CACHE_MODES:
        raise ValueError(f"cache_mode must be one of {sorted(_ALLOWED_CACHE_MODES)}, got {cache_mode!r}")
    safe_report_dir = _validate_report_dir(report_dir)
    safe_extra_args = _validate_extra_args(extra_args, allow_private_network=allow_private_network)

    raw_report_path = Path(safe_report_dir)
    report_path = raw_report_path if raw_report_path.is_absolute() else workspace_root / raw_report_path
    _purge_stale_evidence_artifacts(report_path.resolve(), workspace_root)

    cmd = [sys.executable, "-m", "pytest", safe_target, f"--reinwright-cache={cache_mode}", f"--reinwright-report-dir={safe_report_dir}", *safe_extra_args]
    proc = _run_pytest_subprocess(cmd, cwd=workspace_root, timeout_s=_PYTEST_TIMEOUT_SECONDS, label="pytest execution", target=safe_target)

    evidence_path = report_path / "evidence.json"

    summary_payload: dict[str, Any] | None = None
    if evidence_path.is_file():
        try:
            summary_payload = _redact_nested(build_summary_payload(_load_summary_evidences(evidence_path)))
        except Exception as exc:
            _stderr_log(f"failed to parse summary from {evidence_path}: {exc}")

    return {
        "exit_code": int(proc.returncode),
        "passed": proc.returncode == 0,
        "command": [_redact_text(arg) for arg in cmd],
        "report_dir": safe_report_dir,
        "evidence_path": str(evidence_path),
        "report_html_path": str(report_path / "report.html"),
        "summary": summary_payload,
        "stdout_tail": _tail_lines(proc.stdout or "", _MAX_STDOUT_TAIL_LINES),
        "stderr_tail": _tail_lines(proc.stderr or "", _MAX_STDERR_TAIL_LINES),
    }


def _validate_replay_cache_file(cache_path: Path) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    from reinwright.types import AgentAction

    failures: list[dict[str, Any]] = []
    cache_doc: dict[str, Any] = {}
    entries_count, extractions_count, test_name = 0, 0, None
    try:
        decoded = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        failures.append({"category": "replay_cache_corrupt", "message": _redact_strict_text(f"Failed to parse replay cache JSON: {exc}")})
        decoded = None

    if decoded is not None:
        if not isinstance(decoded, dict):
            failures.append({"category": "replay_cache_invalid", "message": "Replay cache root payload must be a JSON object."})
        else:
            cache_doc = decoded
            raw_tn = decoded.get("test_name")
            if isinstance(raw_tn, str) and raw_tn.strip():
                test_name = _redact_strict_text(raw_tn.strip())
            raw_entries = decoded.get("entries")
            if raw_entries is None and "extractions" not in decoded:
                raw_entries = decoded
            if raw_entries is not None and not isinstance(raw_entries, dict):
                failures.append({"category": "replay_cache_invalid", "message": "Replay cache 'entries' must be a JSON object."})
            elif isinstance(raw_entries, dict):
                for key, raw_action in raw_entries.items():
                    entries_count += 1
                    if not isinstance(raw_action, dict):
                        failures.append({"category": "replay_cache_entry_invalid", "target": _redact_strict_text(str(key)), "message": f"Cache entry {str(key)!r} is not a JSON object."})
                        continue
                    try:
                        AgentAction.model_validate(raw_action)
                    except Exception as exc:
                        failures.append({"category": "replay_cache_entry_invalid", "target": _redact_strict_text(str(key)), "message": _redact_strict_text(f"Invalid cached action for key {str(key)!r}: {exc}")})
            raw_ext = decoded.get("extractions")
            if raw_ext is not None:
                if not isinstance(raw_ext, dict):
                    failures.append({"category": "replay_cache_invalid", "message": "Replay cache 'extractions' must be a JSON object."})
                else:
                    extractions_count = len(raw_ext)
            if not failures and entries_count == 0 and extractions_count == 0:
                failures.append({"category": "replay_cache_empty", "message": "Replay cache contains 0 recorded action or extraction entries."})

    return cache_doc, failures, {"entries_count": entries_count, "extractions_count": extractions_count, "test_name": test_name}


def _extract_pytest_failure_lines(stdout: str, stderr: str) -> list[dict[str, Any]]:
    failures: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in (stdout + "\n" + stderr).splitlines():
        stripped = line.strip()
        if not stripped or not stripped.startswith(("FAILED ", "ERROR ", "E   ")):
            continue
        redacted = _redact_strict_text(stripped)
        if redacted not in seen:
            seen.add(redacted)
            failures.append({"category": "pytest_failure", "message": redacted})
        if len(failures) >= 20:
            break
    return failures


def _purge_stale_evidence_artifacts(resolved_report_dir: Path, workspace_root: Path) -> None:
    """Remove stale ``evidence.json[l]``, ``evidence.*.json[l]``, and legacy ``workers/*.json[l]`` shards."""
    if not resolved_report_dir.is_dir():
        return
    candidates: list[Path] = [
        resolved_report_dir / "evidence.json",
        resolved_report_dir / "evidence.jsonl",
        *resolved_report_dir.glob("evidence.*.json"),
        *resolved_report_dir.glob("evidence.*.jsonl"),
    ]
    workers_dir = resolved_report_dir / "workers"
    if workers_dir.is_dir():
        candidates.extend(workers_dir.glob("*.json"))
        candidates.extend(workers_dir.glob("*.jsonl"))
    for candidate in candidates:
        with contextlib.suppress(OSError):
            if candidate.is_file() and candidate.resolve().is_relative_to(workspace_root):
                candidate.unlink()


def _purge_stale_flow_artifacts(resolved_ev_dir: Path, workspace_root: Path) -> None:
    """Remove stale evidence files/shards and ``*.zip`` traces before starting pytest."""
    if not resolved_ev_dir.is_dir():
        return
    _purge_stale_evidence_artifacts(resolved_ev_dir, workspace_root)
    for candidate in resolved_ev_dir.rglob("*.zip"):
        with contextlib.suppress(OSError):
            if candidate.is_file() and candidate.resolve().is_relative_to(workspace_root):
                candidate.unlink()


def verify_flow(
    target: str,
    cache_mode: str = "replay",
    trace: str = "on-failure",
    evidence_dir: str = ".reinwright-report",
    extra_args: list[str] | None = None,
    timeout_s: float = 120.0,
    *,
    allow_private_network: bool = False,
    replay_runner: Callable[[Path, dict[str, Any]], dict[str, Any]] | None = None,
    progress_callback: Callable[[int, int | None, str], None] | None = None,
) -> dict[str, Any]:
    """Execute a pytest flow target OR validate/replay a ``.reinwright-cache/*.json`` file."""
    _collect_test_violations, _load_summary_evidences, _ = _load_summary_deps()
    from reinwright.reporter.summary import _is_zero_trust_violation
    from reinwright.types import TestEvidence, TestStatus

    workspace_root = _get_workspace_root()
    safe_target = _validate_target(target)
    if not isinstance(cache_mode, str) or cache_mode not in _ALLOWED_CACHE_MODES:
        raise ValueError(f"cache_mode must be one of {sorted(_ALLOWED_CACHE_MODES)}, got {cache_mode!r}")
    if not isinstance(trace, str) or trace not in _ALLOWED_TRACE_MODES:
        raise ValueError(f"trace must be one of {sorted(_ALLOWED_TRACE_MODES)}, got {trace!r}")
    safe_evidence_dir = _validate_report_dir(evidence_dir)
    safe_extra_args = _validate_extra_args(extra_args, allow_private_network=allow_private_network)
    timeout_val = _validate_number(timeout_s, "timeout_s")

    raw_ev_dir = Path(safe_evidence_dir)
    resolved_ev_dir = (raw_ev_dir if raw_ev_dir.is_absolute() else workspace_root / raw_ev_dir).resolve()

    _emit_progress_safe(progress_callback, 0, None, f"Starting verification for {safe_target}")

    # Mode 1: Replay cache `.json` schema validation / optional custom replay_runner
    file_part = safe_target.split("::", 1)[0]
    if file_part.lower().endswith(".json") and "::" not in safe_target:
        cache_path = _ensure_within_workspace(file_part, field_name="target")
        if not cache_path.is_file():
            raise FileNotFoundError(f"Replay cache file does not exist: {cache_path}")

        cache_doc, failures, cache_stats = _validate_replay_cache_file(cache_path)
        trace_paths = _discover_trace_paths(resolved_ev_dir)
        if (resolved_ev_dir / "evidence.jsonl").is_file():
            evidence_path_str: str | None = str(resolved_ev_dir / "evidence.jsonl")
        elif (resolved_ev_dir / "evidence.json").is_file():
            evidence_path_str = str(resolved_ev_dir / "evidence.json")
        else:
            evidence_path_str = None
        schema_valid = not failures

        if schema_valid and replay_runner is not None:
            runner_out = replay_runner(cache_path, cache_doc)
            runner_passed = bool(runner_out.get("passed", False))
            exit_code = int(runner_out.get("exit_code", 0 if runner_passed else 1))
            failures = [_redact_strict_nested(item) for item in (runner_out.get("failures") or [])]
            if not runner_passed and not failures:
                failures = [{"category": "replay_execution_failed", "message": _redact_strict_text(str(runner_out.get("summary") or "Replay execution failed."))}]
            for tp in runner_out.get("trace_paths") or []:
                if isinstance(tp, str) and tp.lower().endswith(".zip") and tp not in trace_paths:
                    trace_paths.append(tp)
            if isinstance(runner_out.get("evidence_path"), str):
                evidence_path_str = runner_out["evidence_path"]
            summary_msg = _redact_strict_text(
                str(runner_out.get("summary") or (f"PASS: Replay flow {safe_target} succeeded." if runner_passed else f"FAIL: Replay flow {safe_target} failed."))
            )
            passed = runner_passed and exit_code == 0 and not failures
            mode, browser_replayed, gate_status = "replay_cache", True, ("PASS" if passed else "FAIL")
        else:
            mode, browser_replayed, passed = "schema_validation_only", False, False
            if schema_valid:
                gate_status, exit_code = "SCHEMA_VALID_ONLY", 0
                summary_msg = (
                    f"SCHEMA_VALID_ONLY: Replay cache {safe_target} schema is valid "
                    f"({cache_stats['entries_count']} action(s), {cache_stats['extractions_count']} extraction(s)), "
                    "but no browser replay was executed. Pass a pytest target to execute the flow."
                )
            else:
                gate_status, exit_code = "FAIL", 1
                summary_msg = f"FAIL: Replay cache {safe_target} failed schema validation with {len(failures)} issue(s) (no browser replay executed)."

        _emit_progress_safe(progress_callback, 1, 1, f"Finished {safe_target} ({gate_status})")

        return {
            "gate_status": gate_status, "passed": passed, "mode": mode,
            "browser_replayed": browser_replayed, "schema_valid": schema_valid,
            "target": _redact_strict_text(safe_target), "exit_code": exit_code,
            "summary": _redact_strict_text(summary_msg), "failures": failures,
            "trace_paths": trace_paths, "primary_trace_path": trace_paths[0] if trace_paths else None,
            "evidence_path": evidence_path_str, "cache_stats": cache_stats,
        }

    # Mode 2: Pytest execution (purge stale artifacts first so collection errors never read old runs)
    _purge_stale_flow_artifacts(resolved_ev_dir, workspace_root)
    cmd = [sys.executable, "-m", "pytest", safe_target, f"--reinwright-cache={cache_mode}", f"--reinwright-report-dir={safe_evidence_dir}"]
    if not any(arg.startswith("--reinwright-trace=") for arg in safe_extra_args):
        cmd.append(f"--reinwright-trace={trace}")
    cmd.extend(safe_extra_args)

    proc = _run_pytest_subprocess(
        cmd,
        cwd=workspace_root,
        timeout_s=timeout_val,
        label="verify_flow pytest execution",
        target=safe_target,
        progress_callback=progress_callback,
    )

    evidence_path = resolved_ev_dir / "evidence.json"
    evidences: list[TestEvidence] = []
    if evidence_path.is_file():
        with contextlib.suppress(Exception):
            evidences = _load_summary_evidences(evidence_path)

    trace_paths = _discover_trace_paths(resolved_ev_dir, evidences=evidences, extra_text=(proc.stdout or "") + "\n" + (proc.stderr or ""))
    failures = []
    if proc.returncode != 0:
        for ev in evidences:
            if ev.status in (TestStatus.FAILED, TestStatus.ERROR) or _is_zero_trust_violation(ev):
                ev_violations = _collect_test_violations(ev)
                for viol in ev_violations:
                    failures.append({"test_name": _redact_strict_text(ev.test_name), "category": viol["category"], "rule": viol["rule"], "message": _redact_strict_text(viol["message"])})
                if not ev_violations and ev.error_message:
                    failures.append({"test_name": _redact_strict_text(ev.test_name), "category": "test_failure", "message": _redact_strict_text(ev.error_message)})
        if not failures:
            failures = _extract_pytest_failure_lines(proc.stdout or "", proc.stderr or "")
        if not failures:
            failures.append({"category": "pytest_exit", "message": f"pytest exited with code {proc.returncode}."})

    passed = proc.returncode == 0
    stdout_tail = _tail_lines(proc.stdout or "", _MAX_STDOUT_TAIL_LINES)
    stderr_tail = _tail_lines(proc.stderr or "", _MAX_STDERR_TAIL_LINES)
    last_stdout = next((ln.strip() for ln in reversed(stdout_tail.splitlines()) if ln.strip()), "")
    summary_text = (
        f"PASS: {safe_target} ({last_stdout or 'exit_code=0'})."
        if passed
        else f"FAIL: {safe_target} exited with code {proc.returncode} ({len(failures)} failure(s){', trace attached' if trace_paths else ''})."
    )
    return {
        "gate_status": "PASS" if passed else "FAIL",
        "passed": passed,
        "mode": "pytest",
        "target": _redact_strict_text(safe_target),
        "exit_code": int(proc.returncode),
        "summary": _redact_strict_text(summary_text),
        "failures": failures,
        "trace_paths": trace_paths,
        "primary_trace_path": trace_paths[0] if trace_paths else None,
        "evidence_path": str(evidence_path) if evidence_path.is_file() else None,
        "stdout_tail": _redact_strict_text(stdout_tail),
        "stderr_tail": _redact_strict_text(stderr_tail),
    }
