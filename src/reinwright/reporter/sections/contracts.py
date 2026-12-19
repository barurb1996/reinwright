"""OpenAPI/schema contract violations, CDC contracts, and visual regression diff renderers."""

from __future__ import annotations

import re
from pathlib import Path

from reinwright.reporter.sections.common import (
    _DEFAULT_JPEG_QUALITY,
    _DEFAULT_MAX_WIDTH,
    CompressMode,
    _dedup_models,
    _format_compact_value,
    _redact_body,
    _redact_inline_secrets,
    _redact_url,
    _resolve_image_src,
    _sanitize_b64,
    esc,
)
from reinwright.types import (
    ContractViolation,
    TestEvidence,
    VisualDiffResult,
)

_WINDOWS_ABS_PATH_RE = re.compile(r"^(?:[A-Za-z]:[/\\]|\\\\)")


def _safe_baseline_path(raw_path: str) -> str:
    """Return a workspace-relative or basename-only, secret-redacted baseline path."""
    if not raw_path:
        return ""
    display = raw_path
    if _WINDOWS_ABS_PATH_RE.match(raw_path):
        parts = re.split(r"[/\\]+", raw_path.rstrip("/\\"))
        display = parts[-1] if parts and parts[-1] else raw_path
    else:
        p = Path(raw_path)
        if p.is_absolute():
            try:
                cwd = Path.cwd().resolve()
                display = p.resolve().relative_to(cwd).as_posix()
            except (OSError, ValueError):
                display = p.name or raw_path
    return _redact_inline_secrets(display)


def _collect_contracts(ev: TestEvidence) -> list[ContractViolation]:
    extra = ev.verification.contract_violations if ev.verification is not None else ()
    return _dedup_models(ev.contract_violations, extra)


def _collect_visual_diffs(ev: TestEvidence) -> list[VisualDiffResult]:
    extra = ev.verification.visual_diffs if ev.verification is not None else ()
    return _dedup_models(ev.visual_diffs, extra)


def _render_contracts_section(ev: TestEvidence) -> str:
    violations = _collect_contracts(ev)
    cdc_contracts = ev.cdc_contracts
    if not violations and not cdc_contracts:
        return (
            '<section class="evidence-section">'
            '<div class="section-header"><h3>API &amp; Realtime Contracts</h3></div>'
            '<p class="empty-state">No contract violations or CDC contracts recorded.</p>'
            "</section>"
        )

    parts: list[str] = []
    if violations:
        rows: list[str] = []
        for cv in violations:
            sev = (cv.severity or "error").lower()
            sev_cls = "badge-fail" if sev == "error" else "badge-warn"
            rows.append(
                '<tr class="row-fail">'
                f'<td><span class="badge {sev_cls}">{esc(sev.upper())}</span></td>'
                f'<td><span class="cat-pill mono">{esc(_redact_inline_secrets(cv.kind))}</span></td>'
                f'<td class="mono">{esc(cv.method.upper() if cv.method else "—")} {esc(_redact_url(cv.endpoint) if cv.endpoint else "—")}</td>'
                f'<td class="mono small">{esc(_redact_inline_secrets(cv.path) if cv.path else "—")}</td>'
                f'<td class="mono cell-wrap">{esc(_format_compact_value(_redact_body(cv.expected)))}</td>'
                f'<td class="mono cell-wrap">{esc(_format_compact_value(_redact_body(cv.actual)))}</td>'
                f'<td class="cell-wrap">{esc(_redact_inline_secrets(cv.message))}</td>'
                "</tr>"
            )
        parts.append(
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr><th>Severity</th><th>Kind</th><th>Endpoint</th>"
            "<th>Path</th><th>Expected</th><th>Actual</th><th>Message</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></div>"
        )
    else:
        parts.append('<p class="empty-state">0 contract violations detected.</p>')

    if cdc_contracts:
        cdc_rows = "".join(
            "<tr>"
            f'<td class="mono">{esc(_redact_inline_secrets(c.consumer))}</td>'
            f'<td class="mono">{esc(_redact_inline_secrets(c.provider))}</td>'
            f'<td class="mono">{esc(_redact_inline_secrets(c.version))}</td>'
            f'<td class="mono">{len(c.interactions)}</td>'
            "</tr>"
            for c in cdc_contracts
        )
        parts.append(
            '<div class="section-header" style="margin-top:16px;">'
            "<h3>Consumer-Driven Contracts (CDC)</h3>"
            f'<span class="section-meta">{len(cdc_contracts)} contract(s)</span>'
            "</div>"
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr><th>Consumer</th><th>Provider</th><th>Version</th><th>Interactions</th></tr></thead>"
            f"<tbody>{cdc_rows}</tbody></table></div>"
        )

    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>API &amp; Realtime Contracts</h3>"
        f'<span class="section-meta">{len(violations)} violation(s) · {len(cdc_contracts)} CDC</span>'
        "</div>"
        f"{''.join(parts)}"
        "</section>"
    )


def _render_visual_diff_section(
    ev: TestEvidence,
    *,
    test_idx: int = 1,
    assets_dir: Path | None = None,
    compress_screenshots: CompressMode = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
) -> str:
    diffs = _collect_visual_diffs(ev)
    if not diffs:
        return (
            '<section class="evidence-section">'
            '<div class="section-header"><h3>Visual Regression Diffs</h3></div>'
            '<p class="empty-state">No visual regression checks recorded.</p>'
            "</section>"
        )

    cards: list[str] = []
    for diff_idx, diff in enumerate(diffs, start=1):
        if diff.baseline_updated:
            badge = '<span class="badge cache-badge">BASELINE UPDATED</span>'
        elif diff.passed:
            badge = '<span class="badge badge-pass">MATCH</span>'
        else:
            badge = '<span class="badge badge-fail">DIFF DETECTED</span>'

        safe_name = _redact_inline_secrets(diff.name)
        img_b64 = _sanitize_b64(diff.diff_image_b64)
        img_html = ""
        if img_b64:
            img_src = _resolve_image_src(
                img_b64,
                f"test_{test_idx}_diff_{diff_idx}",
                assets_dir,
                compress_screenshots=compress_screenshots,
                jpeg_quality=jpeg_quality,
                max_width=max_width,
            )
            img_html = (
                f'<div class="shot-stage" data-zoom-caption="{esc(safe_name)}" title="Click to zoom">'
                f'<img class="step-shot" src="{esc(img_src)}" '
                f'alt="Visual diff for {esc(safe_name)}" loading="lazy" />'
                '<span class="zoom-hint">Click to zoom</span>'
                "</div>"
            )

        msg_html = (
            f'<p class="small muted">{esc(_redact_inline_secrets(diff.message))}</p>'
            if diff.message
            else ""
        )
        safe_baseline = _safe_baseline_path(diff.baseline_path) if diff.baseline_path else ""
        base_html = (
            f'<div class="mono small muted">Baseline: {esc(safe_baseline)}</div>'
            if safe_baseline
            else ""
        )
        cards.append(
            '<div class="visual-diff-card">'
            '<div class="visual-diff-header">'
            f'<strong class="mono">{esc(safe_name)}</strong>'
            f"{badge}"
            "</div>"
            f'<div class="pill-row"><span class="chip mono">mismatch: {diff.mismatch_ratio:.2%} '
            f"(limit {diff.threshold:.2%})</span>"
            f'<span class="chip mono">{diff.diff_pixels}/{diff.total_pixels} px</span></div>'
            f"{base_html}{msg_html}{img_html}"
            "</div>"
        )

    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Visual Regression Diffs</h3>"
        f'<span class="section-meta">{len(diffs)} comparison(s)</span>'
        "</div>"
        f'<div class="visual-diff-grid">{"".join(cards)}</div>'
        "</section>"
    )


__all__ = [
    "_collect_contracts",
    "_collect_visual_diffs",
    "_render_contracts_section",
    "_render_visual_diff_section",
]
