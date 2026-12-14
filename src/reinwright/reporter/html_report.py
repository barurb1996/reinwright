"""Self-contained HTML5 Evidence Report generator for Reinwright.

Produces a single-file, audit-grade HTML report with inline CSS and minimal
vanilla JavaScript (zero external CDNs or network requests). All screenshots
are embedded as base64 PNG data URIs with pixel-accurate SVG action overlays
and click-to-zoom inspection.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from reinwright.protocols import EvidenceSink
from reinwright.reporter.scripts import REPORT_JS
from reinwright.reporter.sections import (
    _aggregate_token_usage,
    _extract_provider_info,
    _format_duration,
    _is_zero_trust_violation,
    _normalize_evidences,
    _render_test_card,
    esc,
)
from reinwright.reporter.sections import (
    _build_invariant_rows as _build_invariant_rows,
)
from reinwright.reporter.sections import (
    _content_type_from_headers as _content_type_from_headers,
)
from reinwright.reporter.sections import (
    _esc as _esc,
)
from reinwright.reporter.sections import (
    _format_compact_value as _format_compact_value,
)
from reinwright.reporter.sections import (
    _format_json_pretty as _format_json_pretty,
)
from reinwright.reporter.sections import (
    _is_sensitive_input as _is_sensitive_input,
)
from reinwright.reporter.sections import (
    _match_network_contracts as _match_network_contracts,
)
from reinwright.reporter.sections import (
    _png_dimensions as _png_dimensions,
)
from reinwright.reporter.sections import (
    _render_extractions_section as _render_extractions_section,
)
from reinwright.reporter.sections import (
    _render_network_section as _render_network_section,
)
from reinwright.reporter.sections import (
    _render_oracle_section as _render_oracle_section,
)
from reinwright.reporter.sections import (
    _render_runtime_errors_section as _render_runtime_errors_section,
)
from reinwright.reporter.sections import (
    _render_step_card as _render_step_card,
)
from reinwright.reporter.sections import (
    _render_svg_overlay as _render_svg_overlay,
)
from reinwright.reporter.sections import (
    _render_timeline_section as _render_timeline_section,
)
from reinwright.reporter.sections import (
    _sanitize_b64 as _sanitize_b64,
)
from reinwright.reporter.styles import REPORT_CSS
from reinwright.types import TestEvidence, TestStatus

_CSS = REPORT_CSS
_JS = REPORT_JS


def render_html_report(
    evidences: Sequence[TestEvidence] | TestEvidence,
    *,
    title: str = "Reinwright Evidence Report",
) -> str:
    """Render a 100% self-contained single-file HTML5 Evidence Report."""
    items = _normalize_evidences(evidences)
    total = len(items)
    passed = sum(
        1 for ev in items if ev.status == TestStatus.PASSED and not _is_zero_trust_violation(ev)
    )
    zt_violations = sum(1 for ev in items if _is_zero_trust_violation(ev))
    failed_or_error = total - passed
    pass_rate = (passed / total * 100.0) if total else 0.0
    total_steps = sum(len(ev.steps) for ev in items)
    total_network = sum(len(ev.network) for ev in items)
    total_duration_ms = sum(ev.duration_ms for ev in items)
    agg_usages = [_aggregate_token_usage(ev) for ev in items]
    total_tokens = sum(u.total_tokens for u in agg_usages)
    total_cost_usd = sum(u.cost_usd for u in agg_usages)
    llm_meta_html = (
        f"        <span><strong>LLM Usage:</strong> {total_tokens} tokens (${total_cost_usd:.4f})</span>\n"
        if total_tokens > 0 or total_cost_usd > 0
        else ""
    )
    provider_info = _extract_provider_info(items)
    generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

    cards_html = (
        "".join(_render_test_card(ev, idx, total) for idx, ev in enumerate(items, start=1))
        if items
        else '<div class="kpi-card"><p class="empty-state">No test evidence records provided.</p></div>'
    )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en" data-theme="light">\n'
        "<head>\n"
        '  <meta charset="utf-8" />\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1" />\n'
        f"  <title>{esc(title)}</title>\n"
        f"  <style>{REPORT_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '  <header class="report-header">\n'
        '    <div class="header-inner">\n'
        '      <div class="header-top">\n'
        '        <div class="brand-row">\n'
        f'          <h1 class="brand-title">{esc(title)}</h1>\n'
        '          <span class="zt-pill">Zero-Trust · AI Drives, Human Judges</span>\n'
        "        </div>\n"
        '        <button type="button" id="theme-toggle" class="theme-btn">Dark Mode</button>\n'
        "      </div>\n"
        '      <div class="header-meta">\n'
        f"        <span><strong>Generated:</strong> {esc(generated_at)}</span>\n"
        f"        <span><strong>Provider / Model:</strong> {esc(provider_info)}</span>\n"
        f"        <span><strong>Total Duration:</strong> {_format_duration(total_duration_ms)}</span>\n"
        f"{llm_meta_html}"
        "      </div>\n"
        "    </div>\n"
        "  </header>\n"
        '  <main class="container">\n'
        '    <section class="kpi-grid" aria-label="Suite Summary">\n'
        f'      <div class="kpi-card"><div class="kpi-label">Total Tests</div><div class="kpi-value">{total}</div></div>\n'
        f'      <div class="kpi-card kpi-pass"><div class="kpi-label">Passed</div><div class="kpi-value">{passed}</div></div>\n'
        f'      <div class="kpi-card kpi-fail"><div class="kpi-label">Failed / Error</div><div class="kpi-value">{failed_or_error}</div></div>\n'
        f'      <div class="kpi-card kpi-zt"><div class="kpi-label">Zero-Trust Violations</div><div class="kpi-value">{zt_violations}</div></div>\n'
        f'      <div class="kpi-card"><div class="kpi-label">Pass Rate</div><div class="kpi-value">{pass_rate:.0f}%</div></div>\n'
        f'      <div class="kpi-card"><div class="kpi-label">AI Steps / Net Reqs</div><div class="kpi-value">{total_steps} / {total_network}</div></div>\n'
        "    </section>\n"
        '    <div class="toolbar">\n'
        '      <div class="filter-group" role="group" aria-label="Filter tests">\n'
        f'        <button type="button" class="filter-btn active" data-filter="all">All ({total})</button>\n'
        f'        <button type="button" class="filter-btn" data-filter="passed">Passed ({passed})</button>\n'
        f'        <button type="button" class="filter-btn" data-filter="failed">Failed ({failed_or_error})</button>\n'
        f'        <button type="button" class="filter-btn" data-filter="zt">Zero-Trust Violations ({zt_violations})</button>\n'
        "      </div>\n"
        '      <input type="search" id="test-search" class="search-input" placeholder="Filter by test name..." aria-label="Filter by test name" />\n'
        "    </div>\n"
        f'    <section class="test-list">{cards_html}</section>\n'
        '    <footer class="footer">Generated by Reinwright · Deterministic Zero-Trust Evidence Report · Self-contained HTML5</footer>\n'
        "  </main>\n"
        '  <div class="modal-backdrop" id="zoom-modal" role="dialog" aria-modal="true" aria-label="Zoomed Screenshot">\n'
        '    <div class="modal-content">\n'
        '      <div class="modal-header">\n'
        '        <span class="modal-caption" id="zoom-caption">Screenshot</span>\n'
        '        <button type="button" class="modal-close" id="zoom-close">Close (Esc)</button>\n'
        "      </div>\n"
        '      <div class="modal-stage" id="zoom-stage"></div>\n'
        "    </div>\n"
        "  </div>\n"
        f"  <script>{REPORT_JS}</script>\n"
        "</body>\n"
        "</html>\n"
    )


def generate_html_report(
    evidences: Sequence[TestEvidence] | TestEvidence,
    output_path: str | Path,
    *,
    title: str = "Reinwright Evidence Report",
) -> Path:
    """Render and write a standalone HTML5 Evidence Report to `output_path`."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    html_doc = render_html_report(evidences, title=title)
    out.write_text(html_doc, encoding="utf-8")
    return out.resolve()


class HTMLReportSink(EvidenceSink):
    """`EvidenceSink` implementation that writes a self-contained HTML Evidence Report."""

    def __init__(self, *, title: str = "Reinwright Evidence Report") -> None:
        self.title = title

    def write(
        self,
        evidences: Sequence[TestEvidence] | TestEvidence,
        output_path: str | Path,
    ) -> Path:
        return generate_html_report(evidences, output_path, title=self.title)


__all__ = [
    "HTMLReportSink",
    "generate_html_report",
    "render_html_report",
]
