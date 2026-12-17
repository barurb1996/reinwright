"""Network traffic, waterfall, WebSocket/SSE, Web Vitals, and load SLA renderers."""

from __future__ import annotations

from collections.abc import Sequence

from reinwright.reporter.sections.common import (
    _dedup_models,
    _format_duration,
    _format_json_pretty,
    _is_ignored_network_error,
    _matches_pattern,
    _redact_body,
    _redact_headers,
    _redact_inline_secrets,
    _redact_url,
    esc,
)
from reinwright.reporter.svg_charts import (
    render_network_waterfall_svg,
    render_percentile_bar_svg,
    render_web_vitals_cards_html,
)
from reinwright.types import (
    LoadTestResult,
    NetworkExpectation,
    NetworkRecord,
    TestEvidence,
)


def _content_type_from_headers(headers: dict[str, str]) -> str:
    for key, value in headers.items():
        if key.lower() == "content-type":
            return value.split(";", 1)[0].strip()
    return "—"


def _match_network_contracts(
    record: NetworkRecord,
    expectations: Sequence[NetworkExpectation],
) -> list[str]:
    matched: list[str] = []
    for idx, exp in enumerate(expectations, start=1):
        if exp.method and exp.method.upper() != record.method.upper():
            continue
        if _matches_pattern(record.url, exp.url_pattern):
            label = exp.description or f"{exp.method or 'ANY'} {exp.url_pattern}"
            matched.append(f"#{idx} {label}")
    return matched


def _collect_load_results(ev: TestEvidence) -> list[LoadTestResult]:
    extra = ev.verification.sla_results if ev.verification is not None else ()
    return _dedup_models(ev.load_results, extra)


def _render_network_section(ev: TestEvidence) -> str:
    safe_waterfall_records = [
        rec.model_copy(update={"url": _redact_url(rec.url)}) for rec in ev.network
    ]
    waterfall_html = (
        render_network_waterfall_svg(safe_waterfall_records) if safe_waterfall_records else ""
    )
    if not ev.network:
        body = '<p class="empty-state">No network traffic captured.</p>'
    else:
        rows: list[str] = []
        for rec in ev.network:
            status_val = rec.status
            is_err_rec = rec.failed or (status_val is not None and status_val >= 400)
            is_ignored_err = is_err_rec and _is_ignored_network_error(rec, ev.invariants)
            if is_ignored_err:
                status_cls = "badge-neutral"
                row_cls = ""
            elif rec.failed or (status_val is not None and status_val >= 500):
                status_cls = "badge-fail"
                row_cls = "row-fail"
            elif status_val is not None and status_val >= 400:
                status_cls = "badge-warn"
                row_cls = "row-warn"
            elif status_val is not None and 200 <= status_val < 300:
                status_cls = "badge-pass"
                row_cls = ""
            else:
                status_cls = "badge-neutral"
                row_cls = ""

            safe_failure_text = _redact_inline_secrets(rec.failure_text) if rec.failure_text else ""
            status_text = (
                f"FAILED ({safe_failure_text})"
                if rec.failed and safe_failure_text
                else (
                    "FAILED" if rec.failed else (str(status_val) if status_val is not None else "—")
                )
            )
            content_type = _content_type_from_headers(rec.response_headers)
            matched = _match_network_contracts(rec, ev.network_expectations)
            contract_pills = [
                f'<span class="contract-pill">{esc(_redact_inline_secrets(m))}</span>'
                for m in matched
            ]
            if is_ignored_err:
                contract_pills.append('<span class="badge badge-neutral">IGNORED</span>')
            if rec.graphql_operation:
                contract_pills.append(
                    f'<span class="cat-pill mono">gql:{esc(rec.graphql_operation)}</span>'
                )
            if rec.source and rec.source != "browser":
                contract_pills.append(f'<span class="cat-pill">{esc(rec.source)}</span>')
            contract_html = (
                "".join(contract_pills) if contract_pills else '<span class="muted">—</span>'
            )

            has_detail = bool(
                rec.request_headers
                or rec.response_headers
                or rec.request_body is not None
                or rec.response_body is not None
            )
            if has_detail:
                detail_parts: list[str] = []
                if rec.request_body is not None:
                    safe_req_body = _redact_body(rec.request_body)
                    detail_parts.append(
                        f'<div class="payload-block"><strong>Request Body</strong>'
                        f'<pre class="json-pre">{esc(_format_json_pretty(safe_req_body))}</pre></div>'
                    )
                if rec.response_body is not None:
                    safe_resp_body = _redact_body(rec.response_body)
                    detail_parts.append(
                        f'<div class="payload-block"><strong>Response Body</strong>'
                        f'<pre class="json-pre">{esc(_format_json_pretty(safe_resp_body))}</pre></div>'
                    )
                if rec.request_headers:
                    safe_req_headers = _redact_headers(rec.request_headers)
                    detail_parts.append(
                        f'<div class="payload-block"><strong>Request Headers</strong>'
                        f'<pre class="json-pre">{esc(_format_json_pretty(safe_req_headers))}</pre></div>'
                    )
                if rec.response_headers:
                    safe_resp_headers = _redact_headers(rec.response_headers)
                    detail_parts.append(
                        f'<div class="payload-block"><strong>Response Headers</strong>'
                        f'<pre class="json-pre">{esc(_format_json_pretty(safe_resp_headers))}</pre></div>'
                    )
                payload_cell = (
                    '<details class="payload-details">'
                    "<summary>Inspect</summary>"
                    f'<div class="payload-grid">{"".join(detail_parts)}</div>'
                    "</details>"
                )
            else:
                payload_cell = '<span class="muted">—</span>'

            rows.append(
                f'<tr class="{row_cls}">'
                f'<td><span class="method-pill">{esc(rec.method.upper())}</span></td>'
                f'<td><span class="badge {status_cls}">{esc(status_text)}</span></td>'
                f'<td class="mono cell-wrap">{esc(_redact_url(rec.url))}</td>'
                f'<td class="mono small">{esc(content_type)}</td>'
                f'<td class="mono">{_format_duration(rec.duration_ms)}</td>'
                f"<td>{contract_html}</td>"
                f"<td>{payload_cell}</td>"
                "</tr>"
            )
        body = (
            f"{waterfall_html}"
            '<div class="table-wrap">'
            '<table class="data-table network-table">'
            "<thead><tr>"
            "<th>Method</th><th>Status</th><th>URL</th>"
            "<th>Content-Type</th><th>Duration</th><th>Contract</th><th>Payload</th>"
            "</tr></thead>"
            f"<tbody>{''.join(rows)}</tbody>"
            "</table></div>"
        )

    ws_html = ""
    if ev.ws_messages:
        ws_rows = "".join(
            "<tr>"
            f'<td><span class="cat-pill">{esc(msg.event_type)}</span></td>'
            f'<td><span class="method-pill">{esc(msg.direction)}</span></td>'
            f'<td class="mono cell-wrap">{esc(_redact_url(msg.url))}</td>'
            f'<td><pre class="json-pre">{esc(_format_json_pretty(_redact_body(msg.payload if msg.payload is not None else msg.raw_text)))}</pre></td>'
            "</tr>"
            for msg in ev.ws_messages
        )
        ws_html = (
            '<div class="section-header" style="margin-top:16px;">'
            "<h3>WebSocket / SSE Messages</h3>"
            f'<span class="section-meta">{len(ev.ws_messages)} frame(s)</span>'
            "</div>"
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr><th>Type</th><th>Direction</th><th>URL</th><th>Payload</th></tr></thead>"
            f"<tbody>{ws_rows}</tbody></table></div>"
        )

    err_records = [
        n for n in ev.network if n.failed or (n.status is not None and n.status >= 400)
    ]
    ignored_err_count = sum(1 for n in err_records if _is_ignored_network_error(n, ev.invariants))
    active_err_count = len(err_records) - ignored_err_count
    if active_err_count and ignored_err_count:
        meta_suffix = f" · {active_err_count} error(s) · {ignored_err_count} ignored"
    elif active_err_count:
        meta_suffix = f" · {active_err_count} error(s)"
    elif ignored_err_count:
        meta_suffix = f" · 0 active error(s) · {ignored_err_count} ignored"
    else:
        meta_suffix = ""

    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Captured Network Traffic &amp; Waterfall</h3>"
        f'<span class="section-meta">{len(ev.network)} request(s){meta_suffix}</span>'
        "</div>"
        f"{body}"
        f"{ws_html}"
        "</section>"
    )


def _render_performance_section(ev: TestEvidence) -> str:
    load_results = _collect_load_results(ev)
    if not ev.web_vitals and not load_results:
        return (
            '<section class="evidence-section">'
            '<div class="section-header"><h3>Performance, Web Vitals &amp; SLA</h3></div>'
            '<p class="empty-state">No Web Vitals or load test SLA results recorded.</p>'
            "</section>"
        )

    parts: list[str] = []
    if ev.web_vitals:
        safe_vitals = [v.model_copy(update={"url": _redact_url(v.url)}) for v in ev.web_vitals]
        parts.append(
            '<div class="section-header">'
            "<h3>Core Web Vitals</h3>"
            f'<span class="section-meta">{len(safe_vitals)} capture(s)</span>'
            "</div>"
            f"{render_web_vitals_cards_html(safe_vitals)}"
        )

    if load_results:
        load_blocks: list[str] = []
        for res in load_results:
            sla_badge = (
                '<span class="badge badge-pass">SLA PASS</span>'
                if res.sla_passed
                else '<span class="badge badge-fail">SLA FAIL</span>'
            )
            viol_html = ""
            if res.sla_violations:
                v_items = "".join(
                    f"<li>{esc(_redact_inline_secrets(v))}</li>" for v in res.sla_violations
                )
                viol_html = f'<div class="error-box"><strong>SLA Violations</strong><ul>{v_items}</ul></div>'
            load_blocks.append(
                '<div class="audit-card">'
                '<div class="audit-header">'
                f'<div><strong>{esc(res.name)}</strong> <span class="cat-pill">{esc(res.profile.value)}</span></div>'
                f'<div>{sla_badge} <span class="chip mono">{res.total_requests} reqs · '
                f"{res.rps:.1f} RPS · err {res.error_rate:.2%}</span></div>"
                "</div>"
                f"{viol_html}"
                f"{render_percentile_bar_svg(res)}"
                "</div>"
            )
        parts.append(
            '<div class="section-header" style="margin-top:16px;">'
            "<h3>HTTP Load &amp; SLA Results</h3>"
            f'<span class="section-meta">{len(load_results)} run(s)</span>'
            "</div>"
            f"{''.join(load_blocks)}"
        )

    return f'<section class="evidence-section">{"".join(parts)}</section>'


__all__ = [
    "_collect_load_results",
    "_content_type_from_headers",
    "_match_network_contracts",
    "_render_network_section",
    "_render_performance_section",
]
