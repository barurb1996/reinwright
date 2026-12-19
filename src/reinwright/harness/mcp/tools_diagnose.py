"""MCP evidence inspection, summarization, and failure diagnosis tools."""

from __future__ import annotations

import contextlib
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from reinwright.harness.mcp.ssrf import (
    _ALLOWED_SUMMARY_FORMATS,
    _discover_trace_paths,
    _ensure_within_workspace,
    _get_workspace_root,
    _redact_header_map,
    _redact_nested,
    _redact_strict_nested,
    _redact_strict_text,
    _redact_strict_url,
    _redact_text,
    _validate_evidence_path,
)

if TYPE_CHECKING:
    from reinwright.types import NetworkRecord, TestEvidence

_CATEGORY_PRIORITY_ORDER: tuple[str, ...] = (
    "backend_5xx",
    "auth_matrix_violation",
    "frontend_page_error",
    "fuzz_finding",
    "idempotency_violation",
    "contract_violation",
    "security_header",
    "network_failure",
    "network_assertion",
    "http_4xx",
    "console_error",
    "a11y_violation",
    "mobile_a11y_violation",
    "visual_regression",
    "perf_budget",
    "assertion_failure",
    "unknown",
)
_FIX_PRIORITY_RANK: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}

_SEC_FIX_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("hsts", "strict-transport-security"), "Add header `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses."),
    (("csp", "content-security-policy"), "Add a strict `Content-Security-Policy` response header (e.g. `default-src 'self'`)."),
    (("x-content-type-options", "nosniff"), "Add response header `X-Content-Type-Options: nosniff`."),
    (("x-frame-options", "frame"), "Add response header `X-Frame-Options: DENY` (or `frame-ancestors 'none'` in CSP)."),
    (("referrer-policy", "referrer"), "Add response header `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`."),
)


def _suggest_security_header_fix(rule_id: str, category: str) -> str:
    low, cat_low = rule_id.lower(), category.lower()
    for tokens, msg in _SEC_FIX_RULES:
        if any(tok in low for tok in tokens):
            return msg
    if "cookie" in cat_low or "cookie" in low:
        return "Set `Secure`, `HttpOnly`, and `SameSite=Lax` (or `Strict`) flags on session cookies."
    if "secret" in cat_low or "secret" in low:
        return "Remove exposed credentials/API keys from client-facing responses, storage, or logs and rotate the leaked secret."
    return "Configure the missing security header or harden the flagged security control on the server response."


def _suggest_a11y_fix(rule_id: str, selector: str) -> str:
    low = rule_id.lower()
    if "alt" in low:
        return f"Add a descriptive `alt` attribute (or `alt=\"\"` if decorative) to `{selector or '<img>'}`."
    if "label" in low:
        return f"Associate a visible `<label for=...>` or `aria-label` with `{selector or 'the form control'}`."
    if "button-name" in low:
        return f"Provide accessible text or `aria-label` for button `{selector or '<button>'}`."
    if "link-name" in low:
        return f"Add descriptive link text or `aria-label` for `{selector or '<a>'}`."
    if "html-has-lang" in low:
        return "Add a valid `lang` attribute to the root `<html>` element (e.g. `<html lang=\"en\">`)."
    if "contrast" in low:
        return f"Increase foreground/background color contrast on `{selector or 'the element'}` to meet WCAG 2.1 AA (>= 4.5:1 normal text, >= 3:1 large text)."
    if "heading" in low:
        return f"Fix heading hierarchy around `{selector or 'headings'}` so heading levels do not skip."
    if "duplicate-id" in low:
        return f"Ensure `id` attributes are unique across the DOM (conflict on `{selector or 'duplicate id'}`)."
    return f"Resolve WCAG violation `{rule_id}` on `{selector or 'the target element'}`."


def _effective_status(ev: TestEvidence) -> tuple[str, bool]:
    from reinwright.reporter.summary import _is_zero_trust_violation
    from reinwright.types import TestStatus

    zt_failed = _is_zero_trust_violation(ev)
    if ev.status == TestStatus.PASSED and not zt_failed:
        return "passed", False
    return ("zero_trust_failed", True) if zt_failed else (ev.status.value, False)


def _iter_unique_models(items: Sequence[Any]) -> list[Any]:
    seen: set[str] = set()
    unique: list[Any] = []
    for item in items:
        key = item.model_dump_json()
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def _discover_screenshot_paths(evidence_dir: Path, ev: TestEvidence) -> list[str]:
    workspace_root = _get_workspace_root()
    discovered: list[str] = []
    seen: set[str] = set()

    def _add(raw: str) -> None:
        cleaned = raw.strip()
        if not cleaned:
            return
        with contextlib.suppress(ValueError):
            key = str(_ensure_within_workspace(cleaned, field_name="screenshot_path"))
            if key not in seen:
                seen.add(key)
                discovered.append(key)

    if isinstance(ev.metadata, Mapping):
        for meta_key in ("screenshot_paths", "screenshots"):
            val = ev.metadata.get(meta_key)
            if isinstance(val, list):
                for item in val:
                    if isinstance(item, str):
                        _add(item)
        if isinstance(ev.metadata.get("screenshot_path"), str):
            _add(ev.metadata["screenshot_path"])

    for step in ev.steps:
        sp = getattr(getattr(step, "outcome", None), "screenshot_path", None)
        if isinstance(sp, str) and sp.strip():
            _add(sp)

    screenshots_dir = evidence_dir / "screenshots"
    if screenshots_dir.is_dir():
        stem_hint = re.sub(r"[^A-Za-z0-9_.-]+", "_", ev.test_name.split("::")[-1]).strip("_")
        for img_file in sorted(screenshots_dir.rglob("*.png")):
            with contextlib.suppress(OSError):
                resolved = img_file.resolve()
                if resolved.is_relative_to(workspace_root) and (
                    not stem_hint or stem_hint.lower() in resolved.name.lower()
                ):
                    key = str(resolved)
                    if key not in seen:
                        seen.add(key)
                        discovered.append(key)
    return discovered


def _inspect_single_evidence(ev: TestEvidence) -> dict[str, Any]:
    """Build an anonymized, redacted diagnostic view of one ``TestEvidence`` record."""
    from reinwright.harness.cli import _collect_test_violations
    from reinwright.reporter.summary import _dedup_items, _ev_token_usage

    effective_status, zt_failed = _effective_status(ev)
    violations = [
        {"category": item["category"], "rule": item["rule"], "message": _redact_text(item["message"])}
        for item in _collect_test_violations(ev)
    ]

    failed_requests = [
        {
            "method": rec.method,
            "url": _redact_text(rec.url),
            "status": rec.status,
            "failed": rec.failed,
            "failure_text": _redact_text(rec.failure_text or "") if rec.failure_text else None,
            "duration_ms": round(rec.duration_ms, 2),
            "resource_type": rec.resource_type,
            "request_headers": {k: _redact_text(v) for k, v in _redact_header_map(rec.request_headers).items()},
            "response_headers": {k: _redact_text(v) for k, v in _redact_header_map(rec.response_headers).items()},
        }
        for rec in ev.network
        if rec.failed or (rec.status is not None and rec.status >= 400)
    ]

    ver = ev.verification
    a11y_violations = [
        {
            "rule_id": v.rule_id, "wcag": v.wcag, "impact": v.impact.value,
            "selector": v.selector, "message": _redact_text(v.message), "help_url": v.help_url,
        }
        for v in _iter_unique_models(
            [v for r in _dedup_items(ev.a11y_reports, ver.a11y_reports if ver else ()) for v in r.violations]
        )
    ]
    security_findings = [
        {
            "rule_id": f.rule_id, "category": f.category, "severity": f.severity.value,
            "location": _redact_text(f.location), "message": _redact_text(f.message),
            "redacted_evidence": f.redacted_evidence,
        }
        for f in _iter_unique_models(
            [f for r in _dedup_items(ev.security_reports, ver.security_reports if ver else ()) for f in r.findings]
        )
    ]

    tu = _ev_token_usage(ev)
    healed_steps = [
        {
            "step_index": s.step_index,
            "action": f"{s.action.action.value} (mark #{s.action.mark_id})" if s.action.mark_id is not None else s.action.action.value,
            "url": _redact_text(s.url_after or s.url_before),
            "reason": _redact_text(s.action.reason),
        }
        for s in ev.steps
        if s.healed
    ]

    trace_path = ev.metadata.get("trace_path") if isinstance(ev.metadata, Mapping) else None
    entry: dict[str, Any] = {
        "test_name": ev.test_name,
        "status": effective_status,
        "zero_trust_violation": zt_failed,
        "duration_ms": round(ev.duration_ms, 2),
        "steps_count": len(ev.steps),
        "cache_hits": sum(1 for s in ev.steps if s.from_cache),
        "healed_steps": healed_steps,
        "token_usage": {
            "prompt_tokens": tu.prompt_tokens,
            "completion_tokens": tu.completion_tokens,
            "total_tokens": tu.total_tokens,
            "cost_usd": round(tu.cost_usd, 6),
            "model": tu.model,
            "provider": tu.provider,
            "cache_creation_tokens": tu.cache_creation_tokens,
            "cache_read_tokens": tu.cache_read_tokens,
        },
        "violations": violations,
        "failed_requests": failed_requests,
        "console_errors": [_redact_text(e) for e in ev.console_errors],
        "page_errors": [_redact_text(e) for e in ev.page_errors],
        "a11y_violations": a11y_violations,
        "security_findings": security_findings,
        "error_message": _redact_text(ev.error_message) if ev.error_message else None,
    }
    if isinstance(trace_path, str) and trace_path.strip():
        entry["trace_path"] = trace_path
    return entry


def inspect_evidence(
    path: str = ".reinwright-report/evidence.json",
    only_failed: bool = False,
) -> dict[str, Any]:
    """Inspect anonymized/redacted Reinwright ``evidence.json`` records."""
    from reinwright.harness.cli import _load_summary_evidences, build_summary_payload
    from reinwright.reporter.summary import _is_zero_trust_violation
    from reinwright.types import TestStatus

    target = _validate_evidence_path(path)
    evidences = _load_summary_evidences(target)
    summary_payload = _redact_nested(build_summary_payload(evidences))
    inspected_tests = [
        _inspect_single_evidence(ev)
        for ev in evidences
        if not only_failed or ev.status in (TestStatus.FAILED, TestStatus.ERROR) or _is_zero_trust_violation(ev)
    ]
    return {
        "path": str(target),
        "status": summary_payload["status"],
        "only_failed": bool(only_failed),
        "total_tests": len(evidences),
        "returned_tests": len(inspected_tests),
        "summary": summary_payload["summary"],
        "tests": inspected_tests,
    }


def summarize_evidence(
    path: str = ".reinwright-report/evidence.json",
    format: str = "markdown",
) -> dict[str, Any] | str:
    """Render a PR-ready Markdown, JSON, or text summary from Reinwright evidence."""
    from reinwright.harness.cli import (
        _load_summary_evidences,
        build_summary_payload,
        format_markdown_summary,
    )
    from reinwright.reporter.summary import format_terminal_summary

    if not isinstance(format, str) or format not in _ALLOWED_SUMMARY_FORMATS:
        raise ValueError(f"format must be one of {sorted(_ALLOWED_SUMMARY_FORMATS)}, got {format!r}")
    evidences = _load_summary_evidences(_validate_evidence_path(path))
    if format == "markdown":
        return _redact_text(format_markdown_summary(evidences))
    if format == "json":
        return _redact_nested(build_summary_payload(evidences))
    return _redact_text(format_terminal_summary(evidences))


def _is_url_ignored(rec: NetworkRecord, ignore_http_urls: list[str]) -> bool:
    if not ignore_http_urls:
        return False
    from reinwright.harness.invariants._common import matches_pattern

    raw_url = rec.unredacted_record().url
    return any(matches_pattern(rec.url, pat) or matches_pattern(raw_url, pat) for pat in ignore_http_urls)


def _diagnose_single_failure(
    ev: TestEvidence, *, evidence_target: Path, total_tests: int
) -> dict[str, Any]:
    """Produce compact, coding-agent-ready diagnostics for one ``TestEvidence``."""
    from reinwright.reporter.summary import _dedup_items

    effective_status, _ = _effective_status(ev)
    root_causes: list[str] = []
    seen_causes: set[str] = set()
    fixes: list[dict[str, Any]] = []
    categories_seen: set[str] = set()

    def _record(
        cause: str,
        *,
        priority: str,
        category: str,
        target: str,
        problem: str,
        suggested_fix: str,
        evidence_excerpt: str,
    ) -> None:
        cleaned = _redact_strict_text(cause).strip()
        if cleaned and cleaned not in seen_causes:
            seen_causes.add(cleaned)
            root_causes.append(cleaned)
        categories_seen.add(category)
        fixes.append(
            {
                "priority": priority,
                "category": category,
                "target": _redact_strict_text(target),
                "problem": _redact_strict_text(problem),
                "suggested_fix": _redact_strict_text(suggested_fix),
                "evidence_excerpt": _redact_strict_text(evidence_excerpt)[:280],
            }
        )

    ver = ev.verification
    ignore_urls = list(ev.invariants.ignore_http_urls)
    flag_4xx = bool(
        ev.invariants.no_4xx
        or (ver is not None and any(inv.rule == "no_4xx" for inv in ver.invariant_violations))
    )

    # 1. Network 5xx / 4xx / failed requests (respecting negative probes, no_4xx, ignore_http_urls)
    for rec in ev.network:
        if rec.is_negative_probe or _is_url_ignored(rec, ignore_urls):
            continue
        safe_url = _redact_strict_url(rec.url)
        ep = f"{rec.method.upper()} {safe_url}"
        if rec.status is not None and rec.status >= 500:
            _record(
                f"HTTP {rec.status} on {ep}", priority="critical", category="backend_5xx", target=ep,
                problem=f"Backend returned HTTP {rec.status} for {ep}.",
                suggested_fix="Inspect the server route handler and stack trace for this endpoint to resolve the 5xx error.",
                evidence_excerpt=f"{ep} -> {rec.status} ({rec.duration_ms:.1f}ms)",
            )
        elif flag_4xx and rec.status is not None and 400 <= rec.status < 500:
            _record(
                f"HTTP {rec.status} on {ep}", priority="high", category="http_4xx", target=ep,
                problem=f"Request returned HTTP {rec.status} for {ep}.",
                suggested_fix="Check request path, payload validation, permissions/auth tokens, or route wiring for this 4xx response.",
                evidence_excerpt=f"{ep} -> {rec.status}",
            )
        elif rec.failed or rec.status == 0:
            reason = _redact_strict_text(rec.failure_text or "request failed")
            _record(
                f"Network request failed on {ep}: {reason}", priority="high", category="network_failure", target=ep,
                problem=f"Network request failed ({reason}) for {ep}.",
                suggested_fix="Verify endpoint reachability, CORS/TLS configuration, or timeout handling.",
                evidence_excerpt=f"{ep}: {reason}",
            )

    # 2. Frontend page & console errors
    page_target = ev.steps[-1].url_after if ev.steps else ev.test_name
    for perr in ev.page_errors:
        safe_perr = _redact_strict_text(perr)
        _record(
            f"Uncaught page error: {safe_perr}", priority="critical", category="frontend_page_error",
            target=page_target, problem=f"Uncaught JavaScript exception: {safe_perr}",
            suggested_fix="Guard null/undefined references or fix the throwing client-side script.",
            evidence_excerpt=safe_perr,
        )
    for cerr in ev.console_errors:
        safe_cerr = _redact_strict_text(cerr)
        _record(
            f"Browser console error: {safe_cerr}", priority="medium", category="console_error",
            target=page_target, problem=f"Browser logged console.error: {safe_cerr}",
            suggested_fix="Fix the client-side error condition emitting `console.error`.",
            evidence_excerpt=safe_cerr,
        )

    # 3. Contract violations
    for cv in _dedup_items(ev.contract_violations, ver.contract_violations if ver else ()):
        _record(
            f"Contract violation [{cv.kind}]: {cv.message}", priority="high", category="contract_violation",
            target=f"{cv.method} {_redact_strict_url(cv.endpoint)} ({cv.path})".strip(),
            problem=f"[{cv.kind}] {cv.message}",
            suggested_fix=f"Update the API serializer/handler at `{cv.endpoint}` so `{cv.path}` matches the baseline contract.",
            evidence_excerpt=f"expected={_redact_strict_nested(cv.expected)} actual={_redact_strict_nested(cv.actual)}",
        )

    # 4. Security, Web A11y, Mobile A11y
    for finding, rep_url in _iter_unique_finding_pairs(
        _dedup_items(ev.security_reports, ver.security_reports if ver else ()), "findings", "url"
    ):
        _record(
            f"Security finding [{finding.rule_id}]: {finding.message}",
            priority="critical" if finding.severity.value in {"critical", "high"} else "medium",
            category="security_header", target=finding.location or rep_url or ev.test_name,
            problem=f"[{finding.rule_id}] {finding.message}",
            suggested_fix=_suggest_security_header_fix(finding.rule_id, finding.category),
            evidence_excerpt=finding.redacted_evidence or finding.message,
        )

    for viol, rep_url in _iter_unique_finding_pairs(
        _dedup_items(ev.a11y_reports, ver.a11y_reports if ver else ()), "violations", "url"
    ):
        _record(
            f"A11y violation [{viol.rule_id}]: {viol.message}",
            priority="high" if viol.impact.value in {"critical", "serious"} else "medium",
            category="a11y_violation", target=viol.selector or rep_url or ev.test_name,
            problem=f"[{viol.rule_id} / WCAG {viol.wcag}] {viol.message}",
            suggested_fix=_suggest_a11y_fix(viol.rule_id, viol.selector),
            evidence_excerpt=f"selector={viol.selector} impact={viol.impact.value}",
        )

    seen_mob: set[str] = set()
    for mrep in _dedup_items(ev.mobile_a11y_reports, ver.mobile_a11y_reports if ver else ()):
        for mv in mrep.violations:
            key = mv.model_dump_json()
            if key in seen_mob:
                continue
            seen_mob.add(key)
            el = mv.element_id or mv.element_class or mrep.screen or ev.test_name
            _record(
                f"Mobile A11y violation [{mv.rule_id}]: {mv.message}",
                priority="high" if mv.impact.value in {"critical", "serious"} else "medium",
                category="mobile_a11y_violation", target=el,
                problem=f"[{mv.rule_id} / {mrep.platform.value}] {mv.message}",
                suggested_fix=mv.suggestion or f"Fix mobile accessibility rule `{mv.rule_id}` on `{el}`.",
                evidence_excerpt=f"platform={mrep.platform.value} element={el} impact={mv.impact.value}",
            )

    # 5. Deduplicated Perf/SLA violations
    seen_sla: set[tuple[str, str]] = set()
    for lr in _dedup_items(ev.load_results, ver.sla_results if ver else ()):
        if not lr.sla_passed:
            for sv in lr.sla_violations:
                if (lr.name or ev.test_name, sv) in seen_sla:
                    continue
                seen_sla.add((lr.name or ev.test_name, sv))
                _record(
                    f"Performance SLA violation: {sv}", priority="medium", category="perf_budget",
                    target=lr.name or ev.test_name, problem=sv,
                    suggested_fix="Optimize slow endpoint/query latency or reduce error rate to meet the SLA budget.",
                    evidence_excerpt=sv,
                )

    # 6. Visual diffs, Auth Matrix, Fuzz, Idempotency
    for vd in _dedup_items(ev.visual_diffs, ver.visual_diffs if ver else ()):
        if not vd.passed:
            msg = vd.message or f"Visual mismatch {vd.mismatch_ratio:.2%} > {vd.threshold:.2%} ({vd.diff_pixels}/{vd.total_pixels} px)."
            _record(
                f"Visual regression [{vd.name}]: {msg}", priority="medium", category="visual_regression",
                target=vd.name or ev.test_name, problem=msg,
                suggested_fix="Inspect the visual diff against the baseline screenshot and fix unintended UI/CSS changes (or update baseline).",
                evidence_excerpt=f"mismatch={vd.mismatch_ratio:.4f} threshold={vd.threshold:.4f} baseline={vd.baseline_path}",
            )

    seen_auth: set[str] = set()
    for arep in _dedup_items(ev.auth_matrix_reports, ver.auth_matrix_reports if ver else ()):
        if arep.passed:
            continue
        failed_af = arep.violations or [r for r in arep.results if not r.passed]
        for af in failed_af:
            key = af.model_dump_json()
            if key in seen_auth:
                continue
            seen_auth.add(key)
            tgt = f"{af.role}: {af.method} {_redact_strict_url(af.path)}"
            msg = af.message or f"Expected status {af.expected_statuses}, got {af.actual_status}."
            _record(
                f"Auth matrix violation [{tgt}]: {msg}", priority="critical", category="auth_matrix_violation",
                target=tgt, problem=msg,
                suggested_fix="Enforce server-side RBAC and object-level ownership checks (OWASP API1 BOLA/IDOR).",
                evidence_excerpt=f"role={af.role} expected={af.expected_statuses} actual={af.actual_status}",
            )
        if not failed_af:
            msg = f"{arep.failed_checks}/{arep.total_checks} authorization matrix check(s) failed."
            _record(
                f"Auth matrix violation: {msg}", priority="critical", category="auth_matrix_violation",
                target=ev.test_name, problem=msg,
                suggested_fix="Enforce server-side role and object-level authorization checks across failing endpoints.",
                evidence_excerpt=msg,
            )

    seen_fuzz: set[str] = set()
    for frep in _dedup_items(ev.fuzz_reports, ver.fuzz_reports if ver else ()):
        if frep.passed:
            continue
        for ff in frep.findings:
            key = ff.model_dump_json()
            if key in seen_fuzz:
                continue
            seen_fuzz.add(key)
            tgt = f"{ff.method} {_redact_strict_url(ff.path)}" + (f" ({ff.field_path})" if ff.field_path else "")
            msg = ff.message or f"kind={ff.kind} status={ff.status} mutation={ff.mutation}"
            prio = "critical" if ff.severity.value in {"critical", "high"} or ff.kind == "secret_leak" else "medium"
            _record(
                f"Fuzz finding [{ff.kind}] on {tgt}: {msg}", priority=prio, category="fuzz_finding",
                target=tgt, problem=f"[{ff.kind}] {msg}",
                suggested_fix="Add strict input validation and safe 4xx error handling so malformed inputs never cause 5xx/stack traces/secret leaks.",
                evidence_excerpt=f"mutation={ff.mutation} status={ff.status} {ff.response_excerpt}".strip(),
            )
        if not frep.findings:
            msg = f"Fuzzing failed (seed={frep.seed}): 5xx={frep.server_errors}, stack_traces={frep.stack_trace_leaks}, secret_leaks={frep.secret_leaks}."
            _record(msg, priority="high", category="fuzz_finding", target=ev.test_name, problem=msg, suggested_fix="Harden API input validation and error responses against malformed payloads.", evidence_excerpt=msg)

    for irep in _dedup_items(ev.idempotency_reports, ver.idempotency_reports if ver else ()):
        if not irep.passed:
            tgt = f"{irep.method} {_redact_strict_url(irep.path)}"
            msg = irep.message or f"Concurrent idempotency failure (duplicate_ids={irep.duplicate_ids_detected}, statuses={irep.statuses})."
            _record(
                f"Idempotency violation on {tgt}: {msg}", priority="high", category="idempotency_violation",
                target=tgt, problem=msg,
                suggested_fix="Enforce atomic idempotency-key deduplication (unique constraint or distributed lock) so retries do not duplicate side effects.",
                evidence_excerpt=f"concurrency={irep.concurrency} unique_ids={irep.unique_ids} statuses={irep.statuses}",
            )

    # 7. Invariants, network_results, and explicit assertions
    if ver is not None:
        for inv in ver.invariant_violations:
            rule_low = inv.rule.lower()
            if "5xx" in rule_low:
                categories_seen.add("backend_5xx")
            elif "4xx" in rule_low:
                categories_seen.add("http_4xx")
            elif "page_error" in rule_low:
                categories_seen.add("frontend_page_error")
            elif "console" in rule_low:
                categories_seen.add("console_error")
            elif any(tok in rule_low for tok in ("lcp", "cls", "sla", "vitals")):
                _record(
                    f"Performance invariant [{inv.rule}]: {inv.message}", priority="medium",
                    category="perf_budget", target=ev.test_name, problem=f"[{inv.rule}] {inv.message}",
                    suggested_fix="Optimize page/API latency or layout stability to satisfy the performance invariant.",
                    evidence_excerpt=inv.message,
                )
            else:
                _record(
                    f"Invariant violation [{inv.rule}]: {inv.message}", priority="high",
                    category="assertion_failure", target=ev.test_name, problem=f"[{inv.rule}] {inv.message}",
                    suggested_fix=f"Fix application behavior causing invariant `{inv.rule}` to fail.",
                    evidence_excerpt=inv.message,
                )

        for nr in ver.network_results:
            if not nr.passed:
                _record(
                    f"Network assertion failed [{nr.name}]: {nr.message}", priority="high",
                    category="network_assertion", target=nr.name or ev.test_name,
                    problem=nr.message or f"Network assertion {nr.name!r} failed.",
                    suggested_fix="Verify the expected API request/response status, schema, or latency matches the network contract.",
                    evidence_excerpt=f"expected={_redact_strict_nested(nr.expected)} actual={_redact_strict_nested(nr.actual)}",
                )

        for assertion in ver.assertion_results:
            if not assertion.passed:
                _record(
                    f"Assertion failed [{assertion.name}]: {assertion.message}", priority="high",
                    category="assertion_failure", target=assertion.name or ev.test_name,
                    problem=assertion.message or f"Assertion {assertion.name!r} failed.",
                    suggested_fix="Update application logic so the expected state matches the deterministic assertion.",
                    evidence_excerpt=f"expected={_redact_strict_nested(assertion.expected)} actual={_redact_strict_nested(assertion.actual)}",
                )

    if ev.error_message and not fixes:
        _record(
            ev.error_message, priority="high", category="assertion_failure", target=ev.test_name,
            problem=ev.error_message,
            suggested_fix="Inspect the failing test traceback and fix the underlying application bug.",
            evidence_excerpt=ev.error_message,
        )

    cat_rank = {cat: idx for idx, cat in enumerate(_CATEGORY_PRIORITY_ORDER)}
    fixes.sort(key=lambda item: (_FIX_PRIORITY_RANK.get(item["priority"], 9), cat_rank.get(item["category"], 99)))
    primary_category = next((cat for cat in _CATEGORY_PRIORITY_ORDER if cat in categories_seen), "unknown")

    ev_dir = evidence_target.parent if evidence_target.is_file() else evidence_target
    trace_path: str | None = None
    if isinstance(ev.metadata, Mapping) and isinstance(ev.metadata.get("trace_path"), str) and ev.metadata["trace_path"].strip():
        trace_path = _redact_strict_text(ev.metadata["trace_path"].strip())
    if trace_path is None:
        discovered_traces = _discover_trace_paths(ev_dir, evidences=[ev])
        if discovered_traces:
            stem_hint = re.sub(r"[^A-Za-z0-9_.-]+", "_", ev.test_name.split("::")[-1]).strip("_")
            trace_path = next(
                (t for t in discovered_traces if stem_hint and stem_hint.lower() in Path(t).name.lower()),
                discovered_traces[0] if total_tests == 1 else None,
            )

    return {
        "test_name": _redact_strict_text(ev.test_name),
        "status": effective_status,
        "primary_category": primary_category,
        "root_causes": root_causes,
        "actionable_fixes": fixes,
        "artifacts": {
            "trace_path": trace_path,
            "screenshot_paths": _discover_screenshot_paths(ev_dir, ev),
            "evidence_path": str(evidence_target),
        },
    }


def _iter_unique_finding_pairs(reports: Sequence[Any], attr: str, url_attr: str) -> list[tuple[Any, str]]:
    seen: set[str] = set()
    out: list[tuple[Any, str]] = []
    for rep in reports:
        rep_url = str(getattr(rep, url_attr, "") or "")
        for item in getattr(rep, attr, ()):
            key = item.model_dump_json()
            if key not in seen:
                seen.add(key)
                out.append((item, rep_url))
    return out


def inspect_failure(
    evidence_path: str = ".reinwright-report/evidence.json",
    test_name: str | None = None,
) -> dict[str, Any]:
    """Produce compact, coding-agent-ready failure diagnostics with actionable fixes."""
    from reinwright.harness.cli import _load_summary_evidences
    from reinwright.reporter.summary import _is_zero_trust_violation
    from reinwright.types import TestStatus

    target = _validate_evidence_path(evidence_path)
    evidences = _load_summary_evidences(target)
    if test_name is not None:
        if not isinstance(test_name, str) or not test_name.strip():
            raise ValueError("test_name must be a non-empty string when provided.")
        needle = test_name.strip()
        exact = [ev for ev in evidences if ev.test_name == needle]
        selected = exact if exact else [ev for ev in evidences if needle in ev.test_name]
    else:
        selected = [
            ev for ev in evidences
            if ev.status in (TestStatus.FAILED, TestStatus.ERROR) or _is_zero_trust_violation(ev)
        ]

    failed_count = sum(
        1 for ev in evidences
        if ev.status in (TestStatus.FAILED, TestStatus.ERROR) or _is_zero_trust_violation(ev)
    )
    return {
        "status": "failed" if failed_count > 0 else "passed",
        "failed_tests_count": failed_count,
        "total_tests": len(evidences),
        "evidence_path": str(target),
        "tests": [_diagnose_single_failure(ev, evidence_target=target, total_tests=len(evidences)) for ev in selected],
    }
