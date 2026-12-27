"""Accessibility, security audit, auth matrix, OpenAPI fuzzing, and idempotency renderers."""

from __future__ import annotations

from reinwright.reporter.sections.common import (
    _dedup_models,
    _format_duration,
    _format_json_pretty,
    _redact_body,
    _redact_inline_secrets,
    _redact_url,
    esc,
)
from reinwright.types import (
    A11yReport,
    AuthMatrixReport,
    FuzzReport,
    IdempotencyReport,
    SecurityReport,
    TestEvidence,
)


def _collect_a11y_reports(ev: TestEvidence) -> list[A11yReport]:
    extra = ev.verification.a11y_reports if ev.verification is not None else ()
    return _dedup_models(ev.a11y_reports, extra)


def _collect_security_reports(ev: TestEvidence) -> list[SecurityReport]:
    extra = ev.verification.security_reports if ev.verification is not None else ()
    return _dedup_models(ev.security_reports, extra)


def _collect_auth_matrix_reports(ev: TestEvidence) -> list[AuthMatrixReport]:
    extra = ev.verification.auth_matrix_reports if ev.verification is not None else ()
    return _dedup_models(ev.auth_matrix_reports, extra)


def _collect_fuzz_reports(ev: TestEvidence) -> list[FuzzReport]:
    extra = ev.verification.fuzz_reports if ev.verification is not None else ()
    return _dedup_models(ev.fuzz_reports, extra)


def _collect_idempotency_reports(ev: TestEvidence) -> list[IdempotencyReport]:
    extra = ev.verification.idempotency_reports if ev.verification is not None else ()
    return _dedup_models(ev.idempotency_reports, extra)


def _status_badge(passed: bool, pass_label: str, fail_label: str) -> str:
    cls = "badge-pass" if passed else "badge-fail"
    return f'<span class="badge {cls}">{pass_label if passed else fail_label}</span>'


def _render_table(headers: tuple[str, ...], rows_html: str) -> str:
    th = "".join(f"<th>{h}</th>" for h in headers)
    return f'<div class="table-wrap"><table class="data-table"><thead><tr>{th}</tr></thead><tbody>{rows_html}</tbody></table></div>'


def _render_audit_card(
    left_html: str, right_html: str, body_html: str, *, extra_html: str = ""
) -> str:
    return f'<div class="audit-card"><div class="audit-header">{left_html}<div>{right_html}</div></div>{extra_html}{body_html}</div>'


def _append_section(
    parts: list[str], title: str, meta: str, content: str, *, force_margin: bool = False
) -> None:
    margin = ' style="margin-top:16px;"' if (force_margin or parts) else ""
    parts.append(
        f'<div class="section-header"{margin}><h3>{title}</h3><span class="section-meta">{meta}</span></div>{content}'
    )


def _render_a11y_security_section(ev: TestEvidence) -> str:
    a11y_reports = _collect_a11y_reports(ev)
    sec_reports = _collect_security_reports(ev)
    auth_matrix_reports = _collect_auth_matrix_reports(ev)
    fuzz_reports = _collect_fuzz_reports(ev)
    idempotency_reports = _collect_idempotency_reports(ev)
    if not (
        a11y_reports or sec_reports or auth_matrix_reports or fuzz_reports or idempotency_reports
    ):
        return (
            '<section class="evidence-section">'
            '<div class="section-header"><h3>Accessibility &amp; Security Audits</h3></div>'
            '<p class="empty-state">No Accessibility or Security audits recorded.</p>'
            "</section>"
        )

    parts: list[str] = []
    if a11y_reports:
        a11y_cards = []
        for rep in a11y_reports:
            if rep.violations:
                rows = "".join(
                    '<tr class="row-fail">'
                    f'<td><span class="badge badge-fail">{esc(v.impact.value.upper())}</span></td>'
                    f'<td class="mono">{esc(v.rule_id)}</td><td class="mono">{esc(v.wcag)}</td>'
                    f'<td class="mono small cell-wrap">{esc(_redact_inline_secrets(v.selector) if v.selector else "—")}</td>'
                    f'<td class="cell-wrap">{esc(_redact_inline_secrets(v.message))}'
                    + (
                        f'<pre class="json-pre" style="margin-top:4px;">{esc(_redact_inline_secrets(v.html_snippet))}</pre>'
                        if v.html_snippet
                        else ""
                    )
                    + "</td></tr>"
                    for v in rep.violations
                )
                body = _render_table(("Impact", "Rule", "WCAG", "Selector", "Details"), rows)
            else:
                body = '<p class="empty-state">0 accessibility violations detected.</p>'
            a11y_cards.append(
                _render_audit_card(
                    f'<span class="mono small">{esc(_redact_url(rep.url) if rep.url else "Current Page")}</span>',
                    f'{_status_badge(rep.passed, "A11Y PASS", "A11Y FAIL")} <span class="chip">min: {esc(rep.min_impact.value)}</span>',
                    body,
                )
            )
        _append_section(
            parts,
            "WCAG 2.1 Accessibility Audits",
            f"{len(a11y_reports)} audit(s)",
            "".join(a11y_cards),
        )

    if sec_reports:
        sec_cards = []
        for sec_rep in sec_reports:
            header_pills = (
                '<div class="pill-row">'
                + "".join(
                    f'<span class="badge {"badge-pass" if ok else "badge-fail"}">{esc(hdr)}: {"OK" if ok else "MISSING"}</span>'
                    for hdr, ok in sec_rep.headers_checked.items()
                )
                + "</div>"
                if sec_rep.headers_checked
                else ""
            )
            if sec_rep.findings:
                rows = "".join(
                    '<tr class="row-fail">'
                    f'<td><span class="badge badge-fail">{esc(f.severity.value.upper())}</span></td>'
                    f'<td class="mono">{esc(f.rule_id)}</td><td><span class="cat-pill">{esc(f.category)}</span></td>'
                    f'<td class="mono small cell-wrap">{esc(_redact_inline_secrets(f.location) if f.location else "—")}</td>'
                    f'<td class="cell-wrap">{esc(_redact_inline_secrets(f.message))}</td>'
                    f'<td class="mono small cell-wrap"><code>{esc(_redact_inline_secrets(f.redacted_evidence) if f.redacted_evidence else "—")}</code></td></tr>'
                    for f in sec_rep.findings
                )
                body = _render_table(
                    ("Severity", "Rule", "Category", "Location", "Message", "Redacted Evidence"),
                    rows,
                )
            else:
                body = '<p class="empty-state">0 security findings detected.</p>'
            sec_cards.append(
                _render_audit_card(
                    f'<span class="mono small">{esc(_redact_url(sec_rep.url) if sec_rep.url else "Audited Target")}</span>',
                    f"{_status_badge(sec_rep.passed, 'SECURITY PASS', 'SECURITY FAIL')} "
                    f'<span class="chip">cookies: {sec_rep.cookies_checked}</span> <span class="chip">scans: {sec_rep.secrets_scanned}</span>',
                    body,
                    extra_html=header_pills,
                )
            )
        _append_section(
            parts,
            "Security &amp; Secret Leak Audits",
            f"{len(sec_reports)} audit(s)",
            "".join(sec_cards),
            force_margin=True,
        )

    if auth_matrix_reports:
        am_cards = []
        for auth_rep in auth_matrix_reports:
            findings = _dedup_models(auth_rep.results, auth_rep.violations)
            if findings:
                rows = "".join(
                    f'<tr class="{"" if item.passed else "row-fail"}">'
                    f"<td>{_status_badge(item.passed, 'PASS', 'FAIL')}</td>"
                    f'<td class="mono">{esc(_redact_inline_secrets(item.role))}</td>'
                    f'<td class="mono small">{esc(_redact_inline_secrets(item.case_name) if item.case_name else "—")}</td>'
                    f'<td class="mono cell-wrap"><span class="method-pill">{esc(item.method.upper())}</span> {esc(_redact_url(item.path))}</td>'
                    f'<td class="mono">{esc(", ".join(str(s) for s in item.expected_statuses) or "—")}</td>'
                    f'<td class="mono">{esc(str(item.actual_status) if item.actual_status is not None else "—")}</td>'
                    f'<td class="cell-wrap">{esc(_redact_inline_secrets(item.message) if item.message else "—")}</td></tr>'
                    for item in findings
                )
                body = _render_table(
                    ("Status", "Role", "Case", "Endpoint", "Expected", "Actual", "Details"), rows
                )
            else:
                body = '<p class="empty-state">0 authorization matrix findings recorded.</p>'
            am_cards.append(
                _render_audit_card(
                    "<div><strong>OWASP API #1 BOLA / IDOR Matrix</strong></div>",
                    f"{_status_badge(auth_rep.passed, 'AUTH MATRIX PASS', 'AUTH MATRIX FAIL')} "
                    f'<span class="chip mono">{auth_rep.passed_checks}/{auth_rep.total_checks} passed</span> '
                    f'<span class="chip mono">{auth_rep.failed_checks} failed</span> '
                    f'<span class="chip mono">{_format_duration(auth_rep.duration_ms)}</span>',
                    body,
                )
            )
        _append_section(
            parts,
            "Authorization Matrix Audits (BOLA / IDOR)",
            f"{len(auth_matrix_reports)} report(s)",
            "".join(am_cards),
        )

    if fuzz_reports:
        fuzz_cards = []
        for fuzz_rep in fuzz_reports:
            endpoints_html = (
                '<div class="pill-row">'
                + "".join(
                    f'<span class="chip mono">{esc(_redact_url(ep))}</span>'
                    for ep in fuzz_rep.endpoints_tested
                )
                + "</div>"
                if fuzz_rep.endpoints_tested
                else ""
            )
            if fuzz_rep.findings:
                rows_list: list[str] = []
                for f in fuzz_rep.findings:
                    detail_parts = [esc(_redact_inline_secrets(f.message))] if f.message else []
                    if f.redacted_payload is not None:
                        detail_parts.append(
                            f'<pre class="json-pre" style="margin-top:4px;">{esc(_format_json_pretty(_redact_body(f.redacted_payload)))}</pre>'
                        )
                    if f.response_excerpt:
                        detail_parts.append(
                            f'<pre class="json-pre" style="margin-top:4px;">{esc(_redact_inline_secrets(f.response_excerpt))}</pre>'
                        )
                    rows_list.append(
                        '<tr class="row-fail">'
                        f'<td><span class="badge badge-fail">{esc(f.severity.value.upper())}</span></td>'
                        f'<td><span class="cat-pill mono">{esc(f.kind)}</span></td>'
                        f'<td class="mono small">{esc(_redact_inline_secrets(f.case_id) if f.case_id else "—")}'
                        + (
                            f'<div class="muted">{esc(_redact_inline_secrets(f.mutation))}</div>'
                            if f.mutation
                            else ""
                        )
                        + f'</td><td class="mono cell-wrap"><span class="method-pill">{esc(f.method.upper())}</span> {esc(_redact_url(f.path))}</td>'
                        f'<td class="mono">{esc(str(f.status) if f.status is not None else "—")}</td>'
                        f'<td class="mono small">{esc(_redact_inline_secrets(f.field_path) if f.field_path else "—")}</td>'
                        f'<td class="cell-wrap">{"".join(detail_parts) or "—"}</td></tr>'
                    )
                body = _render_table(
                    (
                        "Severity",
                        "Kind",
                        "Case / Mutation",
                        "Endpoint",
                        "Status",
                        "Field",
                        "Details",
                    ),
                    "".join(rows_list),
                )
            else:
                body = '<p class="empty-state">0 OpenAPI fuzz findings detected.</p>'
            fuzz_cards.append(
                _render_audit_card(
                    f'<div><strong>OpenAPI Fuzzer</strong> <span class="chip mono">seed={fuzz_rep.seed}</span></div>',
                    f"{_status_badge(fuzz_rep.passed, 'FUZZ PASS', 'FUZZ FAIL')} "
                    f'<span class="chip mono">{fuzz_rep.total_cases} case(s)</span> '
                    f'<span class="chip mono">5xx: {fuzz_rep.server_errors}</span> '
                    f'<span class="chip mono">traces: {fuzz_rep.stack_trace_leaks}</span> '
                    f'<span class="chip mono">leaks: {fuzz_rep.secret_leaks}</span> '
                    f'<span class="chip mono">{_format_duration(fuzz_rep.duration_ms)}</span>',
                    body,
                    extra_html=endpoints_html,
                )
            )
        _append_section(
            parts, "OpenAPI Fuzzing Audits", f"{len(fuzz_reports)} report(s)", "".join(fuzz_cards)
        )

    if idempotency_reports:
        idem_rows = []
        for r in idempotency_reports:
            statuses_str = ", ".join(str(s) if s is not None else "ERR" for s in r.statuses) or "—"
            unique_ids_str = ", ".join(_redact_inline_secrets(uid) for uid in r.unique_ids) or "—"
            state_str = (
                "—"
                if r.state_check_passed is None
                else ("PASS" if r.state_check_passed else "FAIL")
            )
            key_html = (
                f'<div class="muted small">key: {esc(_redact_inline_secrets(r.idempotency_key))}</div>'
                if r.idempotency_key
                else ""
            )
            idem_rows.append(
                f'<tr class="{"" if r.passed else "row-fail"}">'
                f"<td>{_status_badge(r.passed, 'PASS', 'FAIL')}</td>"
                f'<td class="mono cell-wrap"><span class="method-pill">{esc(r.method.upper())}</span> {esc(_redact_url(r.path))}{key_html}</td>'
                f'<td class="mono">{r.concurrency}</td><td class="mono small">{esc(statuses_str)}</td>'
                f'<td class="mono">{r.success_count} ok / {r.conflict_or_error_count} err</td>'
                f'<td class="mono small cell-wrap">{esc(unique_ids_str)}'
                + (
                    ' <span class="badge badge-fail">DUPLICATE</span>'
                    if r.duplicate_ids_detected
                    else ""
                )
                + f'</td><td class="mono">{esc(state_str)}</td>'
                f'<td class="cell-wrap">{esc(_redact_inline_secrets(r.message) if r.message else "—")}</td></tr>'
            )
        _append_section(
            parts,
            "Concurrency &amp; Idempotency Audits",
            f"{len(idempotency_reports)} probe(s)",
            _render_table(
                (
                    "Status",
                    "Endpoint",
                    "Concurrency",
                    "Statuses",
                    "Counts",
                    "Unique IDs",
                    "State",
                    "Details",
                ),
                "".join(idem_rows),
            ),
        )

    return '<section class="evidence-section">' + "".join(parts) + "</section>"


__all__ = [
    "_collect_a11y_reports",
    "_collect_auth_matrix_reports",
    "_collect_fuzz_reports",
    "_collect_idempotency_reports",
    "_collect_security_reports",
    "_render_a11y_security_section",
]
