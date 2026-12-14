"""Pure inline SVG charts and Web Vitals KPI cards for Reinwright HTML5 reports.

Zero external CDNs or third-party JavaScript charting libraries are used.
All dynamic strings are escaped via `html.escape(..., quote=True)`.
"""

from __future__ import annotations

import html
from collections.abc import Sequence
from typing import Any

from reinwright.types import LoadTestResult, NetworkRecord, WebVitalsReport


def _esc(value: Any) -> str:
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _truncate(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


def _record_bar_color(rec: NetworkRecord) -> str:
    if rec.failed or (rec.status is not None and rec.status >= 500):
        return "#dc2626"
    if rec.status is not None and rec.status >= 400:
        return "#d97706"
    if rec.status is not None and 200 <= rec.status < 300:
        return "#16a34a"
    return "#2563eb"


def render_network_waterfall_svg(records: Sequence[NetworkRecord]) -> str:
    """Render an inline SVG network waterfall timeline from `NetworkRecord` items."""
    if not records:
        return '<p class="empty-state">No network records available for waterfall chart.</p>'

    row_height = 28
    top_pad = 32
    bottom_pad = 24
    left_label_w = 270
    chart_w = 560
    right_pad = 70
    total_w = left_label_w + chart_w + right_pad
    total_h = top_pad + len(records) * row_height + bottom_pad

    # Determine timeline span in ms
    spans: list[tuple[float, float]] = []
    max_end = 0.0
    for rec in records:
        start = max(0.0, float(rec.started_offset_ms))
        dur = max(0.0, float(rec.duration_ms))
        end = start + dur
        spans.append((start, dur))
        if end > max_end:
            max_end = end

    if max_end <= 0.0:
        max_end = 1.0

    elements: list[str] = [
        f'<svg class="rw-svg-chart rw-waterfall-svg" viewBox="0 0 {total_w} {total_h}" '
        'role="img" aria-label="Network Waterfall Chart">',
        f'<rect x="0" y="0" width="{total_w}" height="{total_h}" rx="8" fill="var(--surface-alt)" />',
    ]

    # Gridlines & axis ticks (0%, 25%, 50%, 75%, 100%)
    for frac in (0.0, 0.25, 0.5, 0.75, 1.0):
        gx = left_label_w + frac * chart_w
        tick_ms = max_end * frac
        elements.append(
            f'<line x1="{gx:.1f}" y1="{top_pad - 8}" x2="{gx:.1f}" '
            f'y2="{total_h - bottom_pad}" stroke="var(--border)" stroke-dasharray="3,3" />'
        )
        anchor = "start" if frac == 0.0 else ("end" if frac == 1.0 else "middle")
        elements.append(
            f'<text x="{gx:.1f}" y="{top_pad - 12}" text-anchor="{anchor}" '
            'fill="var(--text-muted)" font-size="10.5" font-family="monospace">'
            f"{tick_ms:.0f} ms</text>"
        )

    for idx, (rec, (start, dur)) in enumerate(zip(records, spans, strict=True)):
        y = top_pad + idx * row_height
        row_bg = "rgba(148,163,184,0.08)" if idx % 2 == 1 else "transparent"
        elements.append(
            f'<rect x="4" y="{y + 2}" width="{total_w - 8}" height="{row_height - 4}" '
            f'rx="4" fill="{row_bg}" />'
        )

        label_text = _truncate(f"{rec.method.upper()} {rec.url}", 38)
        elements.append(
            f'<text x="12" y="{y + 18}" fill="var(--text)" font-size="11" font-family="monospace">'
            f"{_esc(label_text)}</text>"
        )

        bar_x = left_label_w + (start / max_end) * chart_w
        bar_w = max(4.0, (dur / max_end) * chart_w)
        if bar_x + bar_w > left_label_w + chart_w:
            bar_w = max(4.0, left_label_w + chart_w - bar_x)
        color = _record_bar_color(rec)
        status_str = "ERR" if rec.failed else (str(rec.status) if rec.status is not None else "—")
        title_str = f"{rec.method.upper()} {rec.url} ({status_str}, {dur:.1f} ms)"

        elements.append(
            f'<rect x="{bar_x:.1f}" y="{y + 7}" width="{bar_w:.1f}" height="14" rx="3" '
            f'fill="{color}"><title>{_esc(title_str)}</title></rect>'
        )
        elements.append(
            f'<text x="{left_label_w + chart_w + 8}" y="{y + 18}" fill="var(--text-muted)" '
            f'font-size="10.5" font-family="monospace">{dur:.0f} ms</text>'
        )

    elements.append("</svg>")
    return "".join(elements)


def render_percentile_bar_svg(result: LoadTestResult) -> str:
    """Render an inline SVG horizontal latency percentile chart for a `LoadTestResult`."""
    metrics: list[tuple[str, float, str]] = [
        ("Min", float(result.min_ms), "#64748b"),
        ("Mean", float(result.mean_ms), "#3b82f6"),
        ("p50", float(result.p50_ms), "#16a34a"),
        ("p90", float(result.p90_ms), "#0ea5e9"),
        ("p95", float(result.p95_ms), "#d97706" if not result.sla_passed else "#2563eb"),
        ("p99", float(result.p99_ms), "#dc2626" if not result.sla_passed else "#7c3aed"),
        ("Max", float(result.max_ms), "#475569"),
    ]
    max_val = max((val for _, val, _ in metrics), default=0.0)
    if max_val <= 0.0:
        max_val = 1.0

    row_h = 26
    top_pad = 34
    bottom_pad = 16
    label_w = 72
    chart_w = 480
    value_w = 90
    total_w = label_w + chart_w + value_w
    total_h = top_pad + len(metrics) * row_h + bottom_pad

    sla_status = "SLA PASS" if result.sla_passed else "SLA FAIL"
    header_label = f"{result.name} ({sla_status} · {result.rps:.1f} RPS)"

    parts: list[str] = [
        f'<svg class="rw-svg-chart rw-percentile-svg" viewBox="0 0 {total_w} {total_h}" '
        f'role="img" aria-label="{_esc(header_label)}">',
        f'<rect x="0" y="0" width="{total_w}" height="{total_h}" rx="8" fill="var(--surface-alt)" />',
        f'<text x="12" y="21" fill="var(--text)" font-size="12" font-weight="700">'
        f"{_esc(header_label)}</text>",
    ]

    for idx, (label, val, color) in enumerate(metrics):
        y = top_pad + idx * row_h
        bar_w = max(3.0, (max(0.0, val) / max_val) * chart_w)
        parts.append(
            f'<text x="14" y="{y + 16}" fill="var(--text)" font-size="11.5" '
            f'font-family="monospace" font-weight="600">{_esc(label)}</text>'
        )
        parts.append(
            f'<rect x="{label_w}" y="{y + 5}" width="{chart_w}" height="14" rx="3" '
            'fill="rgba(148,163,184,0.18)" />'
        )
        parts.append(
            f'<rect x="{label_w}" y="{y + 5}" width="{bar_w:.1f}" height="14" rx="3" '
            f'fill="{color}"><title>{_esc(label)}: {val:.2f} ms</title></rect>'
        )
        parts.append(
            f'<text x="{label_w + chart_w + 10}" y="{y + 16}" fill="var(--text-muted)" '
            f'font-size="11" font-family="monospace">{val:.1f} ms</text>'
        )

    parts.append("</svg>")
    return "".join(parts)


def _vital_rating_cls(value: float | None, good_max: float, warn_max: float) -> str:
    if value is None:
        return "badge-neutral"
    if value <= good_max:
        return "badge-pass"
    if value <= warn_max:
        return "badge-warn"
    return "badge-fail"


def render_web_vitals_cards_html(vitals: Sequence[WebVitalsReport]) -> str:
    """Render deterministic Core Web Vitals KPI cards as self-contained HTML."""
    if not vitals:
        return '<p class="empty-state">No Web Vitals captured.</p>'

    cards: list[str] = []
    for report in vitals:
        url_label = report.url or "Captured Page"
        metric_items: list[tuple[str, str, str]] = [
            (
                "LCP",
                f"{report.lcp_ms:.0f} ms" if report.lcp_ms is not None else "—",
                _vital_rating_cls(report.lcp_ms, 2500.0, 4000.0),
            ),
            (
                "CLS",
                f"{report.cls:.3f}" if report.cls is not None else "—",
                _vital_rating_cls(report.cls, 0.1, 0.25),
            ),
            (
                "INP",
                f"{report.inp_ms:.0f} ms" if report.inp_ms is not None else "—",
                _vital_rating_cls(report.inp_ms, 200.0, 500.0),
            ),
            (
                "FCP",
                f"{report.fcp_ms:.0f} ms" if report.fcp_ms is not None else "—",
                _vital_rating_cls(report.fcp_ms, 1800.0, 3000.0),
            ),
            (
                "TTFB",
                f"{report.ttfb_ms:.0f} ms" if report.ttfb_ms is not None else "—",
                _vital_rating_cls(report.ttfb_ms, 800.0, 1800.0),
            ),
            (
                "Transfer",
                f"{report.transfer_kb:.1f} KB" if report.transfer_kb is not None else "—",
                "badge-neutral",
            ),
            (
                "DOM Nodes",
                str(report.dom_nodes) if report.dom_nodes is not None else "—",
                "badge-neutral",
            ),
            (
                "JS Heap",
                f"{report.js_heap_mb:.1f} MB" if report.js_heap_mb is not None else "—",
                "badge-neutral",
            ),
        ]
        tiles = "".join(
            f'<div class="vital-tile">'
            f'<div class="vital-label">{_esc(label)}</div>'
            f'<div class="vital-val"><span class="badge {cls}">{_esc(val)}</span></div>'
            f"</div>"
            for label, val, cls in metric_items
        )
        cards.append(
            '<div class="vital-report-card">'
            f'<div class="vital-url mono">{_esc(url_label)}</div>'
            f'<div class="vitals-grid">{tiles}</div>'
            "</div>"
        )

    return "".join(cards)


__all__ = [
    "render_network_waterfall_svg",
    "render_percentile_bar_svg",
    "render_web_vitals_cards_html",
]
