"""Test card assembly, LLM token/cost telemetry, and Playwright trace bar renderers."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit

from reinwright.redaction import redact_url
from reinwright.reporter.sections.api_waterfall import (
    _render_network_section,
    _render_performance_section,
)
from reinwright.reporter.sections.common import (
    _DEFAULT_JPEG_QUALITY,
    _DEFAULT_MAX_WIDTH,
    CompressMode,
    _aggregate_token_usage,
    _format_duration,
    _is_zero_trust_violation,
    _redact_inline_secrets,
    esc,
)
from reinwright.reporter.sections.invariants import (
    _render_extractions_section,
    _render_oracle_guard_section,
    _render_oracle_section,
    _render_runtime_errors_section,
)
from reinwright.reporter.sections.security_a11y import (
    _collect_reports,
    _render_a11y_security_section,
)
from reinwright.reporter.sections.timeline import _render_timeline_section
from reinwright.reporter.sections.visual import (
    _collect_visual_diffs,
    _render_visual_diff_section,
)
from reinwright.types import TestEvidence, TestStatus


def _render_llm_cost_section(ev: TestEvidence) -> str:
    agg = _aggregate_token_usage(ev)
    cache_hits = sum(1 for s in ev.steps if s.from_cache)
    healed_steps = sum(1 for s in ev.steps if s.healed)

    kpis = (
        '<div class="cost-kpi-row">'
        f'<div class="vital-tile"><div class="vital-label">Total Cost</div><div class="vital-val mono">${agg.cost_usd:.4f}</div></div>'
        f'<div class="vital-tile"><div class="vital-label">Total Tokens</div><div class="vital-val mono">{agg.total_tokens}</div></div>'
        f'<div class="vital-tile"><div class="vital-label">Prompt / Completion</div><div class="vital-val mono">{agg.prompt_tokens} / {agg.completion_tokens}</div></div>'
        f'<div class="vital-tile"><div class="vital-label">Cache Hits / Healed</div><div class="vital-val mono">{cache_hits} / {healed_steps}</div></div>'
        f'<div class="vital-tile"><div class="vital-label">Provider / Model</div><div class="vital-val mono small">{esc(_redact_inline_secrets(agg.provider or "—"))} / {esc(_redact_inline_secrets(agg.model or "—"))}</div></div>'
        "</div>"
    )

    rows: list[str] = []
    for step in ev.steps:
        if step.token_usage is None and not step.from_cache and not step.healed:
            continue
        tu = step.token_usage
        mode = "CACHE HIT" if step.from_cache else ("HEALED" if step.healed else "LLM")
        rows.append(
            "<tr>"
            f'<td class="mono">Step #{step.step_index}</td>'
            f'<td><span class="cat-pill">{mode}</span></td>'
            f'<td class="mono">{esc(_redact_inline_secrets(tu.model) if tu else "—")}</td>'
            f'<td class="mono">{tu.prompt_tokens if tu else 0}</td>'
            f'<td class="mono">{tu.completion_tokens if tu else 0}</td>'
            f'<td class="mono">{tu.total_tokens if tu else 0}</td>'
            f'<td class="mono">${tu.cost_usd if tu else 0.0:.4f}</td>'
            "</tr>"
        )
    for idx, ext in enumerate(ev.extractions, start=1):
        if ext.token_usage is None:
            continue
        tu = ext.token_usage
        rows.append(
            "<tr>"
            f'<td class="mono">ai.read #{idx} ({esc(ext.schema_name)})</td>'
            '<td><span class="cat-pill">SENSOR</span></td>'
            f'<td class="mono">{esc(_redact_inline_secrets(tu.model or "—"))}</td>'
            f'<td class="mono">{tu.prompt_tokens}</td>'
            f'<td class="mono">{tu.completion_tokens}</td>'
            f'<td class="mono">{tu.total_tokens}</td>'
            f'<td class="mono">${tu.cost_usd:.4f}</td>'
            "</tr>"
        )

    table_html = (
        '<div class="table-wrap"><table class="data-table">'
        "<thead><tr><th>Operation</th><th>Mode</th><th>Model</th><th>Prompt</th><th>Completion</th><th>Total</th><th>Cost (USD)</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
        if rows
        else '<p class="empty-state">No per-step LLM token telemetry recorded.</p>'
    )

    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>LLM Token &amp; Cost Telemetry</h3>"
        f'<span class="section-meta">${agg.cost_usd:.4f} · {agg.total_tokens} tokens</span>'
        "</div>"
        f"{kpis}"
        f"{table_html}"
        "</section>"
    )


def _safe_trace_href(trace_path: str) -> str | None:
    """Return a confined, query-redacted relative href for *trace_path*, or ``None`` if unsafe."""
    cleaned = trace_path.strip()
    if not cleaned:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return None
    lowered_compact = re.sub(r"\s+", "", cleaned).lower()
    if (
        ":" in cleaned
        or lowered_compact.startswith(("javascript:", "data:", "vbscript:", "//", "/"))
        or "\\" in cleaned
    ):
        return None
    parsed = urlsplit(cleaned)
    decoded_path = parsed.path
    for _ in range(5):
        nxt = unquote(decoded_path)
        if nxt == decoded_path:
            break
        decoded_path = nxt
    if (
        unquote(decoded_path) != decoded_path
        or decoded_path.startswith("/")
        or "\\" in decoded_path
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in decoded_path)
        or any(seg == ".." for seg in parsed.path.split("/"))
        or any(seg == ".." for seg in decoded_path.split("/"))
    ):
        return None
    if not parsed.query and not parsed.fragment:
        return cleaned
    red_parsed = urlsplit(_redact_inline_secrets(redact_url(cleaned)))
    return urlunsplit(("", "", parsed.path, red_parsed.query, red_parsed.fragment))


def _render_trace_bar(trace_path: str) -> str:
    """Render an XSS-safe Playwright trace download bar with CLI inspection hint."""
    safe_href = _safe_trace_href(trace_path)
    safe_display = _redact_inline_secrets(redact_url(trace_path))
    if safe_href is not None:
        link_html = (
            f'<a class="trace-link" href="{esc(safe_href)}" download '
            'style="color:var(--accent);font-weight:600;text-decoration:none">'
            "Playwright Trace (.zip)</a>"
        )
    else:
        link_html = (
            '<span class="trace-link" style="font-weight:600">Playwright Trace (.zip)</span>'
        )
    return (
        '<div class="trace-bar" style="display:flex;flex-wrap:wrap;align-items:center;'
        "justify-content:space-between;gap:10px;padding:10px 14px;margin-bottom:14px;"
        'border:1px solid var(--border);border-radius:8px;background:var(--surface-alt)">'
        f"{link_html}"
        f'<span class="small muted">Inspect: <code>playwright show-trace {esc(safe_display)}</code></span>'
        "</div>"
    )


def _render_test_card(
    ev: TestEvidence,
    test_idx: int,
    total_tests: int,
    *,
    assets_dir: Path | None = None,
    compress_screenshots: CompressMode = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
) -> str:
    zt_violation = _is_zero_trust_violation(ev)
    if ev.status == TestStatus.PASSED and not zt_violation:
        badge_text = "PASSED"
        badge_cls = "badge-pass"
        filter_status = "passed"
    elif zt_violation:
        badge_text = "ZERO-TRUST VIOLATION"
        badge_cls = "badge-zt"
        filter_status = "failed"
    elif ev.status == TestStatus.SKIPPED:
        badge_text = "SKIPPED"
        badge_cls = "badge-warn"
        filter_status = "skipped"
    elif ev.status == TestStatus.ERROR:
        badge_text = "ERROR"
        badge_cls = "badge-fail"
        filter_status = "failed"
    else:
        badge_text = "FAILED"
        badge_cls = "badge-fail"
        filter_status = "failed"

    open_attr = " open" if (filter_status == "failed" or total_tests <= 5) else ""

    raw_trace_path = ev.metadata.get("trace_path")
    trace_path = raw_trace_path.strip() if isinstance(raw_trace_path, str) else ""
    trace_pill_html = '<span class="chip mono">Trace</span>' if trace_path else ""
    trace_bar_html = _render_trace_bar(trace_path) if trace_path else ""

    # Error / Failure banner
    banner_lines: list[str] = []
    if ev.error_message:
        banner_lines.append(_redact_inline_secrets(ev.error_message))
    if ev.verification is not None:
        for failure in ev.verification.all_failures:
            safe_failure = _redact_inline_secrets(failure)
            if safe_failure not in banner_lines:
                banner_lines.append(safe_failure)

    error_banner = ""
    if banner_lines:
        items = "".join(f"<li>{esc(line)}</li>" for line in banner_lines)
        banner_title = "Zero-Trust Oracle Rejected Test" if zt_violation else "Test Failure Details"
        error_banner = (
            '<div class="error-banner">'
            f'<div class="error-banner-title">{esc(banner_title)}</div>'
            f"<ul>{items}</ul>"
            "</div>"
        )
    elif ev.status == TestStatus.SKIPPED and ev.metadata.get("skip_reason"):
        error_banner = (
            '<div class="skip-banner">'
            f"<strong>Skipped:</strong> {esc(_redact_inline_secrets(str(ev.metadata['skip_reason'])))}"
            "</div>"
        )

    # Goals block
    goals_html = ""
    if ev.goals:
        goal_items = "".join(
            f'<li><span class="goal-idx">{idx}</span><span>{esc(_redact_inline_secrets(g))}</span></li>'
            for idx, g in enumerate(ev.goals, start=1)
        )
        goals_html = (
            '<section class="evidence-section">'
            '<div class="section-header">'
            "<h3>AI Driving Goals (<code>ai.achieve</code>)</h3>"
            f'<span class="section-meta">{len(ev.goals)} goal(s)</span>'
            "</div>"
            f'<ol class="goals-list">{goal_items}</ol>'
            "</section>"
        )

    oracle_html = _render_oracle_section(ev)
    oracle_guard_html = _render_oracle_guard_section(ev)
    runtime_err_html = _render_runtime_errors_section(ev)
    timeline_html = _render_timeline_section(
        ev,
        test_idx,
        assets_dir=assets_dir,
        compress_screenshots=compress_screenshots,
        jpeg_quality=jpeg_quality,
        max_width=max_width,
    )
    extractions_html = _render_extractions_section(ev)
    network_html = _render_network_section(ev)
    perf_html = _render_performance_section(ev)
    a11y_sec_html = _render_a11y_security_section(ev)
    visual_html = _render_visual_diff_section(
        ev,
        test_idx=test_idx,
        assets_dir=assets_dir,
        compress_screenshots=compress_screenshots,
        jpeg_quality=jpeg_quality,
        max_width=max_width,
    )
    llm_cost_html = _render_llm_cost_section(ev)

    perf_count = len(ev.web_vitals)
    a11y_sec_count = (
        sum(len(r.violations) for r in _collect_reports(ev, "a11y_reports"))
        + sum(len(r.findings) for r in _collect_reports(ev, "security_reports"))
        + sum(
            r.failed_checks or len(r.violations)
            for r in _collect_reports(ev, "auth_matrix_reports")
        )
        + sum(0 if r.passed else 1 for r in _collect_reports(ev, "idempotency_reports"))
    )
    visual_count = len(_collect_visual_diffs(ev))
    agg_tokens = _aggregate_token_usage(ev)
    raw_platform = ev.metadata.get("platform")
    platform_pill_html = (
        f'<span class="chip mono">{esc(_redact_inline_secrets(raw_platform))}</span>'
        if isinstance(raw_platform, str)
        and raw_platform.strip()
        and raw_platform.strip().lower() != "web"
        else ""
    )

    tabs: list[tuple[str, str, str, str]] = [
        (
            "timeline",
            "UI Timeline",
            str(len(ev.steps) + len(ev.extractions)),
            timeline_html + extractions_html,
        ),
        ("network", "API & Waterfall", str(len(ev.network)), network_html),
        ("performance", "Performance", str(perf_count), perf_html),
        ("a11y-security", "A11y & Security", str(a11y_sec_count), a11y_sec_html),
        ("visual", "Visual Diff", str(visual_count), visual_html),
        ("llm-cost", "LLM Cost", f"${agg_tokens.cost_usd:.4f}", llm_cost_html),
    ]

    tab_buttons: list[str] = []
    tab_panels: list[str] = []
    for idx, (tab_id, tab_label, count_label, panel_content) in enumerate(tabs):
        is_active = idx == 0
        active_cls = " active" if is_active else ""
        aria_sel = "true" if is_active else "false"
        hidden_attr = "" if is_active else ' hidden="hidden"'
        safe_tab_id = esc(tab_id)
        tab_buttons.append(
            f'<button type="button" role="tab" aria-selected="{aria_sel}" '
            f'class="card-tab-btn{active_cls}" data-tab-target="{safe_tab_id}">'
            f'{esc(tab_label)}<span class="tab-count">{esc(count_label)}</span></button>'
        )
        tab_panels.append(
            f'<div role="tabpanel" class="card-tab-panel{active_cls}" '
            f'data-tab-panel="{safe_tab_id}"{hidden_attr}>{panel_content}</div>'
        )

    tabs_html = (
        f'<div class="card-tabs" role="tablist">{"".join(tab_buttons)}</div>'
        f'<div class="card-tab-panels">{"".join(tab_panels)}</div>'
    )

    safe_test_name = _redact_inline_secrets(ev.test_name)
    return (
        f'<details class="test-card status-{filter_status}" '
        f'data-status="{filter_status}" '
        f'data-zt="{"true" if zt_violation else "false"}" '
        f'data-name="{esc(safe_test_name.lower())}"{open_attr}>'
        '<summary class="test-card-summary">'
        '<div class="test-title-group">'
        f'<span class="badge {badge_cls}">{esc(badge_text)}</span>'
        f'<span class="test-name mono">{esc(safe_test_name)}</span>'
        "</div>"
        '<div class="test-kpis">'
        f"{platform_pill_html}"
        f"{trace_pill_html}"
        f"<span>{len(ev.goals)} goals</span>"
        f"<span>{len(ev.steps)} steps</span>"
        f"<span>{len(ev.network)} reqs</span>"
        f'<span class="mono">{_format_duration(ev.duration_ms)}</span>'
        "</div>"
        "</summary>"
        '<div class="test-card-body">'
        f"{trace_bar_html}"
        f"{error_banner}"
        f"{goals_html}"
        f"{oracle_html}"
        f"{oracle_guard_html}"
        f"{runtime_err_html}"
        f"{tabs_html}"
        "</div>"
        "</details>"
    )


__all__ = [
    "_render_llm_cost_section",
    "_render_test_card",
    "_render_trace_bar",
    "_safe_trace_href",
]
