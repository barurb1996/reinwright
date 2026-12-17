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
from reinwright.reporter.sections.mobile import (
    _collect_mobile_a11y_reports,
    _render_mobile_a11y_block,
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


def _render_a11y_security_section(ev: TestEvidence) -> str:
    a11y_reports = _collect_a11y_reports(ev)
    mobile_a11y_reports = _collect_mobile_a11y_reports(ev)
    sec_reports = _collect_security_reports(ev)
    auth_matrix_reports = _collect_auth_matrix_reports(ev)
    fuzz_reports = _collect_fuzz_reports(ev)
    idempotency_reports = _collect_idempotency_reports(ev)
    if (
        not a11y_reports
        and not mobile_a11y_reports
        and not sec_reports
        and not auth_matrix_reports
        and not fuzz_reports
        and not idempotency_reports
    ):
        return (
            '<section class="evidence-section">'
            '<div class="section-header"><h3>Accessibility &amp; Security Audits</h3></div>'
            '<p class="empty-state">No Accessibility or Security audits recorded.</p>'
            "</section>"
        )

    parts: list[str] = []
    if a11y_reports:
        a11y_cards: list[str] = []
        for rep in a11y_reports:
            badge = (
                '<span class="badge badge-pass">A11Y PASS</span>'
                if rep.passed
                else '<span class="badge badge-fail">A11Y FAIL</span>'
            )
            if rep.violations:
                rows = "".join(
                    '<tr class="row-fail">'
                    f'<td><span class="badge badge-fail">{esc(v.impact.value.upper())}</span></td>'
                    f'<td class="mono">{esc(v.rule_id)}</td>'
                    f'<td class="mono">{esc(v.wcag)}</td>'
                    f'<td class="mono small cell-wrap">{esc(_redact_inline_secrets(v.selector) if v.selector else "—")}</td>'
                    f'<td class="cell-wrap">{esc(_redact_inline_secrets(v.message))}'
                    + (
                        f'<pre class="json-pre" style="margin-top:4px;">{esc(_redact_inline_secrets(v.html_snippet))}</pre>'
                        if v.html_snippet
                        else ""
                    )
                    + "</td>"
                    "</tr>"
                    for v in rep.violations
                )
                body = (
                    '<div class="table-wrap"><table class="data-table">'
                    "<thead><tr><th>Impact</th><th>Rule</th><th>WCAG</th><th>Selector</th><th>Details</th></tr></thead>"
                    f"<tbody>{rows}</tbody></table></div>"
                )
            else:
                body = '<p class="empty-state">0 accessibility violations detected.</p>'
            a11y_cards.append(
                '<div class="audit-card">'
                '<div class="audit-header">'
                f'<span class="mono small">{esc(_redact_url(rep.url) if rep.url else "Current Page")}</span>'
                f'<div>{badge} <span class="chip">min: {esc(rep.min_impact.value)}</span></div>'
                "</div>"
                f"{body}"
                "</div>"
            )
        parts.append(
            '<div class="section-header">'
            "<h3>WCAG 2.1 Accessibility Audits</h3>"
            f'<span class="section-meta">{len(a11y_reports)} audit(s)</span>'
            "</div>"
            f"{''.join(a11y_cards)}"
        )

    if mobile_a11y_reports:
        parts.append(
            _render_mobile_a11y_block(mobile_a11y_reports, has_preceding=bool(a11y_reports))
        )

    if sec_reports:
        sec_cards: list[str] = []
        for sec_rep in sec_reports:
            badge = (
                '<span class="badge badge-pass">SECURITY PASS</span>'
                if sec_rep.passed
                else '<span class="badge badge-fail">SECURITY FAIL</span>'
            )
            header_pills = ""
            if sec_rep.headers_checked:
                pills = "".join(
                    f'<span class="badge {"badge-pass" if ok else "badge-fail"}">'
                    f"{esc(hdr)}: {'OK' if ok else 'MISSING'}</span>"
                    for hdr, ok in sec_rep.headers_checked.items()
                )
                header_pills = f'<div class="pill-row">{pills}</div>'
            if sec_rep.findings:
                rows = "".join(
                    '<tr class="row-fail">'
                    f'<td><span class="badge badge-fail">{esc(f.severity.value.upper())}</span></td>'
                    f'<td class="mono">{esc(f.rule_id)}</td>'
                    f'<td><span class="cat-pill">{esc(f.category)}</span></td>'
                    f'<td class="mono small cell-wrap">{esc(_redact_inline_secrets(f.location) if f.location else "—")}</td>'
                    f'<td class="cell-wrap">{esc(_redact_inline_secrets(f.message))}</td>'
                    f'<td class="mono small cell-wrap"><code>{esc(_redact_inline_secrets(f.redacted_evidence) if f.redacted_evidence else "—")}</code></td>'
                    "</tr>"
                    for f in sec_rep.findings
                )
                body = (
                    '<div class="table-wrap"><table class="data-table">'
                    "<thead><tr><th>Severity</th><th>Rule</th><th>Category</th>"
                    "<th>Location</th><th>Message</th><th>Redacted Evidence</th></tr></thead>"
                    f"<tbody>{rows}</tbody></table></div>"
                )
            else:
                body = '<p class="empty-state">0 security findings detected.</p>'
            sec_cards.append(
                '<div class="audit-card">'
                '<div class="audit-header">'
                f'<span class="mono small">{esc(_redact_url(sec_rep.url) if sec_rep.url else "Audited Target")}</span>'
                f'<div>{badge} <span class="chip">cookies: {sec_rep.cookies_checked}</span> '
                f'<span class="chip">scans: {sec_rep.secrets_scanned}</span></div>'
                "</div>"
                f"{header_pills}"
                f"{body}"
                "</div>"
            )
        parts.append(
            '<div class="section-header" style="margin-top:16px;">'
            "<h3>Security &amp; Secret Leak Audits</h3>"
            f'<span class="section-meta">{len(sec_reports)} audit(s)</span>'
            "</div>"
            f"{''.join(sec_cards)}"
        )

    if auth_matrix_reports:
        am_cards: list[str] = []
        for auth_rep in auth_matrix_reports:
            badge = (
                '<span class="badge badge-pass">AUTH MATRIX PASS</span>'
                if auth_rep.passed
                else '<span class="badge badge-fail">AUTH MATRIX FAIL</span>'
            )
            findings = _dedup_models(auth_rep.results, auth_rep.violations)
            if findings:
                rows = "".join(
                    f'<tr class="{"" if item.passed else "row-fail"}">'
                    f'<td><span class="badge {"badge-pass" if item.passed else "badge-fail"}">'
                    f'{"PASS" if item.passed else "FAIL"}</span></td>'
                    f'<td class="mono">{esc(_redact_inline_secrets(item.role))}</td>'
                    f'<td class="mono small">{esc(_redact_inline_secrets(item.case_name) if item.case_name else "—")}</td>'
                    f'<td class="mono cell-wrap"><span class="method-pill">{esc(item.method.upper())}</span> '
                    f"{esc(_redact_url(item.path))}</td>"
                    f'<td class="mono">{esc(", ".join(str(s) for s in item.expected_statuses) or "—")}</td>'
                    f'<td class="mono">{esc(str(item.actual_status) if item.actual_status is not None else "—")}</td>'
                    f'<td class="cell-wrap">{esc(_redact_inline_secrets(item.message) if item.message else "—")}</td>'
                    "</tr>"
                    for item in findings
                )
                body = (
                    '<div class="table-wrap"><table class="data-table">'
                    "<thead><tr><th>Status</th><th>Role</th><th>Case</th><th>Endpoint</th>"
                    "<th>Expected</th><th>Actual</th><th>Details</th></tr></thead>"
                    f"<tbody>{rows}</tbody></table></div>"
                )
            else:
                body = '<p class="empty-state">0 authorization matrix findings recorded.</p>'
            am_cards.append(
                '<div class="audit-card">'
                '<div class="audit-header">'
                f'<div><strong>OWASP API #1 BOLA / IDOR Matrix</strong></div>'
                f'<div>{badge} <span class="chip mono">{auth_rep.passed_checks}/{auth_rep.total_checks} passed</span> '
                f'<span class="chip mono">{auth_rep.failed_checks} failed</span> '
                f'<span class="chip mono">{_format_duration(auth_rep.duration_ms)}</span></div>'
                "</div>"
                f"{body}"
                "</div>"
            )
        margin_style = ' style="margin-top:16px;"' if parts else ""
        parts.append(
            f'<div class="section-header"{margin_style}>'
            "<h3>Authorization Matrix Audits (BOLA / IDOR)</h3>"
            f'<span class="section-meta">{len(auth_matrix_reports)} report(s)</span>'
            "</div>"
            f"{''.join(am_cards)}"
        )

    if fuzz_reports:
        fuzz_cards: list[str] = []
        for fuzz_rep in fuzz_reports:
            badge = (
                '<span class="badge badge-pass">FUZZ PASS</span>'
                if fuzz_rep.passed
                else '<span class="badge badge-fail">FUZZ FAIL</span>'
            )
            endpoints_html = ""
            if fuzz_rep.endpoints_tested:
                ep_pills = "".join(
                    f'<span class="chip mono">{esc(_redact_url(ep))}</span>'
                    for ep in fuzz_rep.endpoints_tested
                )
                endpoints_html = f'<div class="pill-row">{ep_pills}</div>'
            if fuzz_rep.findings:
                rows_list: list[str] = []
                for f in fuzz_rep.findings:
                    detail_parts: list[str] = []
                    if f.message:
                        detail_parts.append(esc(_redact_inline_secrets(f.message)))
                    if f.redacted_payload is not None:
                        safe_payload = _format_json_pretty(_redact_body(f.redacted_payload))
                        detail_parts.append(
                            f'<pre class="json-pre" style="margin-top:4px;">{esc(safe_payload)}</pre>'
                        )
                    if f.response_excerpt:
                        safe_excerpt = _redact_inline_secrets(f.response_excerpt)
                        detail_parts.append(
                            f'<pre class="json-pre" style="margin-top:4px;">{esc(safe_excerpt)}</pre>'
                        )
                    detail_html = "".join(detail_parts) or "—"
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
                        + "</td>"
                        f'<td class="mono cell-wrap"><span class="method-pill">{esc(f.method.upper())}</span> '
                        f"{esc(_redact_url(f.path))}</td>"
                        f'<td class="mono">{esc(str(f.status) if f.status is not None else "—")}</td>'
                        f'<td class="mono small">{esc(_redact_inline_secrets(f.field_path) if f.field_path else "—")}</td>'
                        f'<td class="cell-wrap">{detail_html}</td>'
                        "</tr>"
                    )
                body = (
                    '<div class="table-wrap"><table class="data-table">'
                    "<thead><tr><th>Severity</th><th>Kind</th><th>Case / Mutation</th>"
                    "<th>Endpoint</th><th>Status</th><th>Field</th><th>Details</th></tr></thead>"
                    f"<tbody>{''.join(rows_list)}</tbody></table></div>"
                )
            else:
                body = '<p class="empty-state">0 OpenAPI fuzz findings detected.</p>'
            fuzz_cards.append(
                '<div class="audit-card">'
                '<div class="audit-header">'
                f'<div><strong>OpenAPI Fuzzer</strong> <span class="chip mono">seed={fuzz_rep.seed}</span></div>'
                f'<div>{badge} <span class="chip mono">{fuzz_rep.total_cases} case(s)</span> '
                f'<span class="chip mono">5xx: {fuzz_rep.server_errors}</span> '
                f'<span class="chip mono">traces: {fuzz_rep.stack_trace_leaks}</span> '
                f'<span class="chip mono">leaks: {fuzz_rep.secret_leaks}</span> '
                f'<span class="chip mono">{_format_duration(fuzz_rep.duration_ms)}</span></div>'
                "</div>"
                f"{endpoints_html}"
                f"{body}"
                "</div>"
            )
        margin_style = ' style="margin-top:16px;"' if parts else ""
        parts.append(
            f'<div class="section-header"{margin_style}>'
            "<h3>OpenAPI Fuzzing Audits</h3>"
            f'<span class="section-meta">{len(fuzz_reports)} report(s)</span>'
            "</div>"
            f"{''.join(fuzz_cards)}"
        )

    if idempotency_reports:
        idem_rows: list[str] = []
        for idem_rep in idempotency_reports:
            badge = (
                '<span class="badge badge-pass">PASS</span>'
                if idem_rep.passed
                else '<span class="badge badge-fail">FAIL</span>'
            )
            row_cls = "" if idem_rep.passed else "row-fail"
            statuses_str = (
                ", ".join(str(s) if s is not None else "ERR" for s in idem_rep.statuses) or "—"
            )
            unique_ids_str = (
                ", ".join(_redact_inline_secrets(uid) for uid in idem_rep.unique_ids) or "—"
            )
            state_str = (
                "—"
                if idem_rep.state_check_passed is None
                else ("PASS" if idem_rep.state_check_passed else "FAIL")
            )
            key_html = (
                f'<div class="muted small">key: {esc(_redact_inline_secrets(idem_rep.idempotency_key))}</div>'
                if idem_rep.idempotency_key
                else ""
            )
            idem_rows.append(
                f'<tr class="{row_cls}">'
                f"<td>{badge}</td>"
                f'<td class="mono cell-wrap"><span class="method-pill">{esc(idem_rep.method.upper())}</span> '
                f"{esc(_redact_url(idem_rep.path))}{key_html}</td>"
                f'<td class="mono">{idem_rep.concurrency}</td>'
                f'<td class="mono small">{esc(statuses_str)}</td>'
                f'<td class="mono">{idem_rep.success_count} ok / {idem_rep.conflict_or_error_count} err</td>'
                f'<td class="mono small cell-wrap">{esc(unique_ids_str)}'
                + (
                    ' <span class="badge badge-fail">DUPLICATE</span>'
                    if idem_rep.duplicate_ids_detected
                    else ""
                )
                + "</td>"
                f'<td class="mono">{esc(state_str)}</td>'
                f'<td class="cell-wrap">{esc(_redact_inline_secrets(idem_rep.message) if idem_rep.message else "—")}</td>'
                "</tr>"
            )
        margin_style = ' style="margin-top:16px;"' if parts else ""
        parts.append(
            f'<div class="section-header"{margin_style}>'
            "<h3>Concurrency &amp; Idempotency Audits</h3>"
            f'<span class="section-meta">{len(idempotency_reports)} probe(s)</span>'
            "</div>"
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr><th>Status</th><th>Endpoint</th><th>Concurrency</th>"
            "<th>Statuses</th><th>Counts</th><th>Unique IDs</th><th>State</th><th>Details</th></tr></thead>"
            f"<tbody>{''.join(idem_rows)}</tbody></table></div>"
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
