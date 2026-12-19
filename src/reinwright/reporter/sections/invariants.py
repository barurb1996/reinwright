"""Invariants matrix, zero-trust oracle, runtime errors, oracle guard, and extractions sections."""

from __future__ import annotations

from reinwright.reporter.sections.common import (
    _aggregate_token_usage,
    _format_compact_value,
    _format_duration,
    _format_json_pretty,
    _is_ignored_failed_request,
    _is_ignored_text,
    _redact_body,
    _redact_inline_secrets,
    _redact_url,
    esc,
)
from reinwright.types import (
    InvariantConfig,
    InvariantViolation,
    TestEvidence,
)


def _build_invariant_rows(ev: TestEvidence) -> list[dict[str, str]]:
    """Build deterministic PASS/FAIL table rows for every active invariant & violation."""
    cfg: InvariantConfig = ev.invariants
    violations: list[InvariantViolation] = (
        list(ev.verification.invariant_violations) if ev.verification is not None else []
    )
    by_rule: dict[str, list[InvariantViolation]] = {}
    for v in violations:
        by_rule.setdefault(v.rule, []).append(v)

    rows: list[dict[str, str]] = []
    covered_rules: set[str] = set()

    def _add_rule(rule: str, enabled: bool, expected: str, actual_ok: str) -> None:
        if not enabled and rule not in by_rule:
            return
        covered_rules.add(rule)
        rule_violations = by_rule.get(rule, [])
        if rule_violations:
            msg = "; ".join(_redact_inline_secrets(v.message) for v in rule_violations)
            rows.append(
                {
                    "status": "FAIL",
                    "category": "invariant",
                    "name": rule,
                    "expected": expected,
                    "actual": f"{len(rule_violations)} violation(s)",
                    "message": msg,
                }
            )
        else:
            rows.append(
                {
                    "status": "PASS",
                    "category": "invariant",
                    "name": rule,
                    "expected": expected,
                    "actual": actual_ok,
                    "message": "Invariant held throughout test execution.",
                }
            )

    active_console_errors = [
        err for err in ev.console_errors if not _is_ignored_text(err, cfg.ignore_console_patterns)
    ]
    ignored_console_count = len(ev.console_errors) - len(active_console_errors)
    console_actual = (
        f"{len(active_console_errors)} active ({ignored_console_count} ignored)"
        if ignored_console_count > 0
        else f"{len(active_console_errors)} console error(s)"
    )
    _add_rule(
        "no_console_errors",
        cfg.no_console_errors,
        "0 console errors",
        console_actual,
    )
    _add_rule(
        "no_page_errors",
        cfg.no_page_errors,
        "0 uncaught page errors",
        f"{len(ev.page_errors)} page error(s)",
    )
    non_probe_network = [n for n in ev.network if not n.is_negative_probe]
    checked_network = [
        n for n in non_probe_network if not _is_ignored_text(n.url, cfg.ignore_http_urls)
    ]
    ignored_url_network = [
        n for n in non_probe_network if _is_ignored_text(n.url, cfg.ignore_http_urls)
    ]

    status_5xx = sum(
        1 for n in checked_network if n.status is not None and 500 <= n.status <= 599
    )
    ignored_5xx = sum(
        1 for n in ignored_url_network if n.status is not None and 500 <= n.status <= 599
    )
    actual_5xx = (
        f"{status_5xx} HTTP 5xx ({ignored_5xx} ignored)"
        if ignored_5xx > 0
        else f"{status_5xx} HTTP 5xx"
    )
    _add_rule(
        "no_5xx",
        cfg.no_5xx,
        "0 HTTP 5xx responses",
        actual_5xx,
    )
    status_4xx = sum(
        1 for n in checked_network if n.status is not None and 400 <= n.status <= 499
    )
    ignored_4xx = sum(
        1 for n in ignored_url_network if n.status is not None and 400 <= n.status <= 499
    )
    actual_4xx = (
        f"{status_4xx} HTTP 4xx ({ignored_4xx} ignored)"
        if ignored_4xx > 0
        else f"{status_4xx} HTTP 4xx"
    )
    _add_rule(
        "no_4xx",
        cfg.no_4xx,
        "0 HTTP 4xx responses",
        actual_4xx,
    )
    total_failed_reqs = sum(1 for n in non_probe_network if n.failed)
    failed_reqs = sum(
        1 for n in checked_network if n.failed and not _is_ignored_failed_request(n, cfg)
    )
    ignored_failed_reqs = total_failed_reqs - failed_reqs
    actual_failed = (
        f"{failed_reqs} failed request(s) ({ignored_failed_reqs} ignored)"
        if ignored_failed_reqs > 0
        else f"{failed_reqs} failed request(s)"
    )
    _add_rule(
        "max_failed_requests",
        cfg.max_failed_requests is not None,
        f"<= {cfg.max_failed_requests} failed requests",
        actual_failed,
    )
    _add_rule(
        "allowed_domains",
        cfg.allowed_domains is not None,
        f"domains in {cfg.allowed_domains}",
        "all visited domains allowed",
    )
    _add_rule(
        "forbidden_url_patterns",
        bool(cfg.forbidden_url_patterns),
        f"no URL matching {cfg.forbidden_url_patterns}",
        "0 forbidden URLs matched",
    )
    max_observed_step = max((s.duration_ms for s in ev.steps), default=0.0)
    _add_rule(
        "max_step_duration_ms",
        cfg.max_step_duration_ms is not None,
        f"<= {cfg.max_step_duration_ms:.0f} ms per step"
        if cfg.max_step_duration_ms is not None
        else "",
        f"max {max_observed_step:.0f} ms",
    )
    agg_tokens = _aggregate_token_usage(ev)
    _add_rule(
        "max_llm_cost_usd",
        cfg.max_llm_cost_usd is not None,
        f"<= ${cfg.max_llm_cost_usd:.4f}" if cfg.max_llm_cost_usd is not None else "",
        f"${agg_tokens.cost_usd:.4f}",
    )
    _add_rule(
        "max_llm_tokens",
        cfg.max_llm_tokens is not None,
        f"<= {cfg.max_llm_tokens} tokens" if cfg.max_llm_tokens is not None else "",
        f"{agg_tokens.total_tokens} tokens",
    )
    _add_rule(
        "no_graphql_errors",
        cfg.no_graphql_errors,
        "0 GraphQL errors",
        "0 GraphQL errors",
    )
    _add_rule(
        "max_lcp_ms",
        cfg.max_lcp_ms is not None,
        f"<= {cfg.max_lcp_ms:.0f} ms" if cfg.max_lcp_ms is not None else "",
        "within LCP budget",
    )
    _add_rule(
        "max_cls",
        cfg.max_cls is not None,
        f"<= {cfg.max_cls:.3f}" if cfg.max_cls is not None else "",
        "within CLS budget",
    )
    _add_rule(
        "max_ttfb_ms",
        cfg.max_ttfb_ms is not None,
        f"<= {cfg.max_ttfb_ms:.0f} ms" if cfg.max_ttfb_ms is not None else "",
        "within TTFB budget",
    )
    _add_rule(
        "max_transfer_kb",
        cfg.max_transfer_kb is not None,
        f"<= {cfg.max_transfer_kb:.1f} KB" if cfg.max_transfer_kb is not None else "",
        "within transfer budget",
    )
    _add_rule(
        "no_a11y_violations",
        cfg.no_a11y_violations,
        f"0 violations (>= {cfg.a11y_min_impact.value})",
        "0 violations",
    )
    _add_rule(
        "require_security_headers",
        cfg.require_security_headers,
        "required security headers present",
        "all checked headers present",
    )
    _add_rule(
        "no_secret_leaks",
        cfg.no_secret_leaks,
        "0 leaked secrets/stack traces",
        "0 secret leaks",
    )
    _add_rule(
        "https_only",
        cfg.https_only,
        "HTTPS only (no mixed content)",
        "HTTPS enforced",
    )
    _add_rule(
        "secure_cookies",
        cfg.secure_cookies,
        "secure/httponly cookie flags",
        "cookies compliant",
    )
    if ev.app_logs or "no_app_crashes" in by_rule:
        _add_rule(
            "no_app_crashes",
            cfg.no_app_crashes,
            "0 native app crashes",
            f"0 crashes across {len(ev.app_logs)} log(s)",
        )
    if ev.app_logs or "no_anr" in by_rule:
        _add_rule(
            "no_anr",
            cfg.no_anr,
            "0 Android ANR events",
            f"0 ANRs across {len(ev.app_logs)} log(s)",
        )

    # Include any additional invariant violations (e.g., max_steps, timeout, custom rules)
    for rule, rule_violations in by_rule.items():
        if rule in covered_rules:
            continue
        for v in rule_violations:
            red_details = _redact_body(v.details) if v.details else None
            rows.append(
                {
                    "status": "FAIL",
                    "category": "invariant",
                    "name": v.rule,
                    "expected": "invariant satisfied",
                    "actual": _format_compact_value(red_details) if red_details else "violated",
                    "message": _redact_inline_secrets(v.message),
                }
            )

    return rows


def _render_oracle_section(ev: TestEvidence) -> str:
    rows: list[dict[str, str]] = _build_invariant_rows(ev)

    if ev.verification is not None:
        for net_res in ev.verification.network_results:
            rows.append(
                {
                    "status": "PASS" if net_res.passed else "FAIL",
                    "category": net_res.category or "network",
                    "name": _redact_inline_secrets(net_res.name),
                    "expected": _format_compact_value(_redact_body(net_res.expected)),
                    "actual": _format_compact_value(_redact_body(net_res.actual)),
                    "message": _redact_inline_secrets(net_res.message),
                }
            )
        for assert_res in ev.verification.assertion_results:
            rows.append(
                {
                    "status": "PASS" if assert_res.passed else "FAIL",
                    "category": assert_res.category or "assertion",
                    "name": _redact_inline_secrets(assert_res.name),
                    "expected": _format_compact_value(_redact_body(assert_res.expected)),
                    "actual": _format_compact_value(_redact_body(assert_res.actual)),
                    "message": _redact_inline_secrets(assert_res.message),
                }
            )
    elif ev.network_expectations:
        for exp in ev.network_expectations:
            status_desc = (
                str(exp.status)
                if exp.status is not None
                else (
                    f"{exp.status_range[0]}..{exp.status_range[1]}"
                    if exp.status_range is not None
                    else "any"
                )
            )
            rows.append(
                {
                    "status": "PENDING",
                    "category": "network",
                    "name": exp.description or f"{exp.method or 'ANY'} {exp.url_pattern}",
                    "expected": f"calls >= {exp.min_calls}, status={status_desc}",
                    "actual": "not evaluated",
                    "message": "Verification report was not attached.",
                }
            )

    passed_count = sum(1 for r in rows if r["status"] == "PASS")
    failed_count = sum(1 for r in rows if r["status"] == "FAIL")

    if not rows:
        body = '<p class="empty-state">No invariants or human assertions recorded.</p>'
    else:
        tr_html: list[str] = []
        for row in rows:
            status = row["status"]
            if status == "PASS":
                badge_cls = "badge-pass"
                row_cls = "row-pass"
            elif status == "FAIL":
                badge_cls = "badge-fail"
                row_cls = "row-fail"
            else:
                badge_cls = "badge-warn"
                row_cls = ""
            tr_html.append(
                f'<tr class="{row_cls}">'
                f'<td><span class="badge {badge_cls}">{esc(status)}</span></td>'
                f'<td><span class="cat-pill">{esc(row["category"])}</span></td>'
                f'<td class="mono">{esc(row["name"])}</td>'
                f'<td class="mono cell-wrap">{esc(row["expected"])}</td>'
                f'<td class="mono cell-wrap">{esc(row["actual"])}</td>'
                f'<td class="cell-wrap">{esc(row["message"])}</td>'
                f"</tr>"
            )
        body = (
            '<div class="table-wrap">'
            '<table class="data-table oracle-table">'
            "<thead><tr>"
            "<th>Verdict</th><th>Category</th><th>Rule / Assertion</th>"
            "<th>Expected</th><th>Actual</th><th>Details</th>"
            "</tr></thead>"
            f"<tbody>{''.join(tr_html)}</tbody>"
            "</table></div>"
        )

    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Human Assertions &amp; Invariants (Zero-Trust Oracle)</h3>"
        f'<span class="section-meta">{passed_count} passed · {failed_count} failed</span>'
        "</div>"
        f"{body}"
        "</section>"
    )


def _render_runtime_errors_section(ev: TestEvidence) -> str:
    if not ev.console_errors and not ev.page_errors:
        return ""
    cfg = ev.invariants
    active_console: list[str] = []
    ignored_console: list[str] = []
    for err in ev.console_errors:
        if _is_ignored_text(err, cfg.ignore_console_patterns):
            ignored_console.append(err)
        else:
            active_console.append(err)

    blocks: list[str] = []
    if ev.console_errors:
        item_parts: list[str] = [
            f"<li class='mono'>{esc(_redact_inline_secrets(err))}</li>" for err in active_console
        ]
        item_parts.extend(
            f"<li class='mono muted'><span class='badge badge-neutral'>IGNORED</span> "
            f"{esc(_redact_inline_secrets(err))}</li>"
            for err in ignored_console
        )
        console_heading = (
            f"Console Errors ({len(active_console)} active, {len(ignored_console)} ignored)"
            if ignored_console
            else f"Console Errors ({len(active_console)})"
        )
        blocks.append(
            f'<div class="error-box">'
            f"<strong>{esc(console_heading)}</strong>"
            f"<ul>{''.join(item_parts)}</ul></div>"
        )
    if ev.page_errors:
        items = "".join(
            f"<li class='mono'>{esc(_redact_inline_secrets(err))}</li>" for err in ev.page_errors
        )
        blocks.append(
            f'<div class="error-box">'
            f"<strong>Uncaught Page Errors ({len(ev.page_errors)})</strong>"
            f"<ul>{items}</ul></div>"
        )

    active_total = len(active_console) + len(ev.page_errors)
    badge_cls = "badge-fail" if active_total > 0 else "badge-neutral"
    meta_text = (
        f"{active_total} active error(s) · {len(ignored_console)} ignored"
        if ignored_console
        else f"{active_total} error(s)"
    )
    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Runtime Console &amp; Page Errors</h3>"
        f'<span class="section-meta badge {badge_cls}">{esc(meta_text)}</span>'
        "</div>"
        f"{''.join(blocks)}"
        "</section>"
    )


def _render_oracle_guard_section(ev: TestEvidence) -> str:
    if not ev.oracle_violations:
        return ""
    rows: list[str] = []
    strict_count = 0
    for event in ev.oracle_violations:
        is_strict = event.mode == "strict"
        if is_strict:
            strict_count += 1
        badge_cls = "badge-fail" if is_strict else "badge-warn"
        row_cls = "row-fail" if is_strict else "row-warn"
        redacted_excerpt = _redact_inline_secrets(event.prompt_excerpt)
        rows.append(
            f'<tr class="{row_cls}">'
            f'<td><span class="badge {badge_cls}">{esc(event.mode.upper())}</span></td>'
            f'<td class="mono">{esc(event.entrypoint)}</td>'
            f'<td class="mono">{esc(event.matched_rule)}</td>'
            f'<td class="mono cell-wrap"><code>{esc(redacted_excerpt or "—")}</code></td>'
            f'<td class="cell-wrap">{esc(event.suggestion or "—")}</td>'
            "</tr>"
        )
    meta_cls = "badge-fail" if strict_count else "badge-warn"
    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Zero-Trust AI Oracle Guard (<code>zero-trust/prohibited-ai-oracle</code>)</h3>"
        f'<span class="section-meta badge {meta_cls}">'
        f"{len(ev.oracle_violations)} event(s)</span>"
        "</div>"
        '<div class="table-wrap"><table class="data-table">'
        "<thead><tr>"
        "<th>Mode</th><th>Entrypoint</th><th>Matched Rule</th>"
        "<th>Prompt Excerpt</th><th>Remediation</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
        "</section>"
    )


def _render_extractions_section(ev: TestEvidence) -> str:
    if not ev.extractions:
        return ""

    rows: list[str] = []
    for ext in ev.extractions:
        status_badge = (
            '<span class="badge badge-pass">VALID</span>'
            if ext.succeeded
            else '<span class="badge badge-fail">SCHEMA ERROR</span>'
        )
        payload = _redact_body(ext.validated_output if ext.succeeded else ext.raw_output)
        payload_pretty = _format_json_pretty(payload)
        err_html = (
            f'<div class="inline-error">{esc(_redact_inline_secrets(ext.error))}</div>'
            if ext.error
            else ""
        )
        rows.append(
            "<tr>"
            f"<td>{status_badge}</td>"
            f'<td><span class="cat-pill mono">{esc(ext.schema_name)}</span></td>'
            f'<td class="cell-wrap">{esc(_redact_inline_secrets(ext.prompt))}'
            f'<div class="muted mono small">{esc(_redact_url(ext.url))}</div></td>'
            f'<td class="mono">{_format_duration(ext.duration_ms)}</td>'
            f'<td><pre class="json-pre">{esc(payload_pretty)}</pre>{err_html}</td>'
            "</tr>"
        )

    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Typed Sensor Extractions (<code>ai.read</code>)</h3>"
        f'<span class="section-meta">{len(ev.extractions)} extraction(s)</span>'
        "</div>"
        '<div class="table-wrap">'
        '<table class="data-table">'
        "<thead><tr>"
        "<th>Status</th><th>Schema</th><th>Prompt &amp; URL</th>"
        "<th>Duration</th><th>Validated Payload</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
        "</section>"
    )


__all__ = [
    "_build_invariant_rows",
    "_render_extractions_section",
    "_render_oracle_guard_section",
    "_render_oracle_section",
    "_render_runtime_errors_section",
]
