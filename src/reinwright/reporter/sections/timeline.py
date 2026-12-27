"""AI driving timeline, step cards, and SVG action overlay renderers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from reinwright.redaction import (
    SENSITIVE_FIELD_RE as _SENSITIVE_FIELD_RE,
)
from reinwright.redaction import (
    is_sensitive_field as _is_sensitive_field,
)
from reinwright.reporter.sections.common import (
    _DEFAULT_JPEG_QUALITY,
    _DEFAULT_MAX_WIDTH,
    CompressMode,
    _format_duration,
    _image_dimensions,
    _redact_inline_secrets,
    _redact_url,
    _resolve_image_src,
    _sanitize_asset_rel_path,
    _sanitize_b64,
    esc,
)
from reinwright.types import (
    ActionType,
    StepRecord,
    TestEvidence,
)


def _is_sensitive_input(step: StepRecord, metadata: dict[str, Any]) -> bool:
    if metadata.get("mask_sensitive") is False:
        return False
    haystack = " ".join(
        part
        for part in (
            step.outcome.target_description,
            step.action.reason,
            step.goal,
        )
        if part
    )
    return _is_sensitive_field(haystack)


def _render_svg_overlay(
    x: float | None,
    y: float | None,
    width: int,
    height: int,
    label: str,
) -> str:
    if x is None or y is None:
        return ""
    r_outer = max(14.0, min(width, height) * 0.025)
    r_inner = max(5.0, r_outer * 0.35)
    cross = r_outer * 1.45
    # Position coordinate pill safely inside viewport bounds
    pill_x = min(max(x + r_outer + 8.0, 8.0), max(8.0, width - 170.0))
    pill_y = min(max(y - 12.0, 20.0), max(20.0, height - 12.0))
    return (
        f'<svg class="action-overlay" viewBox="0 0 {width} {height}" '
        f'preserveAspectRatio="xMidYMid meet" aria-hidden="true">'
        f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r_outer:.1f}" '
        f'fill="rgba(239,68,68,0.18)" stroke="#ef4444" stroke-width="3" />'
        f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r_inner:.1f}" '
        f'fill="#ef4444" stroke="#ffffff" stroke-width="2" />'
        f'<line x1="{x - cross:.1f}" y1="{y:.1f}" x2="{x - r_inner - 2:.1f}" y2="{y:.1f}" '
        f'stroke="#ef4444" stroke-width="2" />'
        f'<line x1="{x + r_inner + 2:.1f}" y1="{y:.1f}" x2="{x + cross:.1f}" y2="{y:.1f}" '
        f'stroke="#ef4444" stroke-width="2" />'
        f'<line x1="{x:.1f}" y1="{y - cross:.1f}" x2="{x:.1f}" y2="{y - r_inner - 2:.1f}" '
        f'stroke="#ef4444" stroke-width="2" />'
        f'<line x1="{x:.1f}" y1="{y + r_inner + 2:.1f}" x2="{x:.1f}" y2="{y + cross:.1f}" '
        f'stroke="#ef4444" stroke-width="2" />'
        f'<rect x="{pill_x - 6:.1f}" y="{pill_y - 14:.1f}" rx="5" ry="5" '
        f'width="156" height="22" fill="rgba(15,23,42,0.88)" stroke="#ef4444" stroke-width="1.2" />'
        f'<text x="{pill_x:.1f}" y="{pill_y + 1:.1f}" fill="#f8fafc" '
        f'font-family="monospace" font-size="12" font-weight="700">{esc(label)}</text>'
        f"</svg>"
    )


def _render_step_card(
    step: StepRecord,
    metadata: dict[str, Any],
    test_idx: int,
    *,
    step_seq: int | None = None,
    assets_dir: Path | None = None,
    compress_screenshots: CompressMode = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
) -> str:
    effective_seq = step_seq if step_seq is not None else step.step_index
    action_type = (
        step.action.action.value
        if isinstance(step.action.action, ActionType)
        else str(step.action.action)
    )
    action_upper = action_type.upper()

    target_x = step.outcome.target_x if step.outcome.target_x is not None else step.action.x
    target_y = step.outcome.target_y if step.outcome.target_y is not None else step.action.y

    # Build concise detail chips
    meta_chips: list[str] = []
    if step.from_cache:
        meta_chips.append('<span class="badge cache-badge">CACHE HIT</span>')
    if step.healed:
        meta_chips.append('<span class="badge healed-badge">HEALED</span>')
    if step.action.mark_id is not None:
        meta_chips.append(f'<span class="chip">Mark #{step.action.mark_id}</span>')
    if target_x is not None and target_y is not None:
        meta_chips.append(f'<span class="chip mono">({target_x:.0f}, {target_y:.0f})</span>')
    if step.outcome.target_description:
        meta_chips.append(
            f'<span class="chip" title="Target element">{esc(_redact_inline_secrets(step.outcome.target_description))}</span>'
        )
    if step.token_usage is not None and (
        step.token_usage.total_tokens > 0 or step.token_usage.cost_usd > 0
    ):
        meta_chips.append(
            f'<span class="chip mono">{step.token_usage.total_tokens} tok · '
            f"${step.token_usage.cost_usd:.4f}</span>"
        )

    # Input value / parameters
    param_parts: list[str] = []
    if step.action.text is not None:
        if _is_sensitive_input(step, metadata):
            param_parts.append(
                '<span class="param-label">Input:</span> '
                '<code class="masked-val">••••••••</code> <span class="muted">(masked)</span>'
            )
        else:
            param_parts.append(
                f'<span class="param-label">Input:</span> <code>{esc(_redact_inline_secrets(step.action.text))}</code>'
            )
    if step.action.key is not None:
        param_parts.append(
            f'<span class="param-label">Key:</span> <code>{esc(_redact_inline_secrets(step.action.key))}</code>'
        )
    if step.action.url is not None:
        param_parts.append(
            f'<span class="param-label">Navigate:</span> <code>{esc(_redact_url(step.action.url))}</code>'
        )
    if step.action.direction is not None:
        amt = f" ({step.action.amount}px)" if step.action.amount is not None else ""
        param_parts.append(
            f'<span class="param-label">Scroll:</span> <code>{esc(step.action.direction)}{esc(amt)}</code>'
        )
    if step.action.duration_ms is not None:
        param_parts.append(
            f'<span class="param-label">Wait:</span> <code>{step.action.duration_ms} ms</code>'
        )
    if step.action.target_mark_id is not None:
        param_parts.append(
            f'<span class="param-label">Drop Mark:</span> <code>#{step.action.target_mark_id}</code>'
        )
    if step.action.file_paths:
        files_str = ", ".join(
            _redact_url(fp) if "://" in fp else _redact_inline_secrets(fp)
            for fp in step.action.file_paths
        )
        param_parts.append(f'<span class="param-label">Files:</span> <code>{esc(files_str)}</code>')
    if step.action.dialog_action is not None:
        param_parts.append(
            f'<span class="param-label">Dialog:</span> <code>{esc(_redact_inline_secrets(step.action.dialog_action))}</code>'
        )
    if step.action.tab_index is not None:
        param_parts.append(
            f'<span class="param-label">Tab:</span> <code>#{step.action.tab_index}</code>'
        )

    params_html = (
        f'<div class="step-params">{" &nbsp;·&nbsp; ".join(param_parts)}</div>'
        if param_parts
        else ""
    )

    # URL transition
    url_before_safe = _redact_url(step.url_before)
    url_after_raw = step.url_after or step.outcome.url_after or step.url_before
    url_after_safe = _redact_url(url_after_raw)
    if url_after_safe and url_after_safe != url_before_safe:
        url_html = (
            f'<div class="step-url mono">'
            f"<span>{esc(url_before_safe)}</span>"
            f' <span class="arrow">→</span> '
            f"<span>{esc(url_after_safe)}</span>"
            f"</div>"
        )
    else:
        url_html = f'<div class="step-url mono">{esc(url_before_safe)}</div>'

    rationale_html = (
        f'<div class="step-reason"><span class="param-label">Rationale:</span> {esc(_redact_inline_secrets(step.action.reason))}</div>'
        if step.action.reason
        else ""
    )

    error_html = (
        f'<div class="step-error"><strong>Action Error:</strong> {esc(_redact_inline_secrets(step.outcome.error))}</div>'
        if step.outcome.error
        else ""
    )

    # Collect screenshots (external path, annotated, post-action, raw)
    external_path = _sanitize_asset_rel_path(step.screenshot_path)
    views: list[tuple[str, str]] = []
    annotated_b64 = _sanitize_b64(step.annotated_screenshot_b64)
    outcome_b64 = _sanitize_b64(step.outcome.screenshot_b64)
    raw_b64 = _sanitize_b64(step.screenshot_b64)

    if annotated_b64:
        views.append(("Annotated", annotated_b64))
    if outcome_b64 and outcome_b64 != annotated_b64:
        views.append(("After", outcome_b64))
    if raw_b64 and raw_b64 != annotated_b64 and raw_b64 != outcome_b64:
        views.append(("Raw", raw_b64))

    screenshot_html = ""
    if external_path or views:
        default_vw = int(metadata.get("viewport_width", 1280) or 1280)
        default_vh = int(metadata.get("viewport_height", 720) or 720)
        raw_vw = metadata.get("viewport_width")
        raw_vh = metadata.get("viewport_height")
        if views:
            primary_label = views[0][0]
            img_w, img_h = _image_dimensions(views[0][1], default=(default_vw, default_vh))
        else:
            primary_label = "Annotated"
            img_w, img_h = default_vw, default_vh
        if raw_vw is not None and raw_vh is not None:
            vw_int = int(raw_vw)
            vh_int = int(raw_vh)
            svg_w, svg_h = (vw_int, vh_int) if (vw_int > 0 and vh_int > 0) else (img_w, img_h)
        else:
            svg_w, svg_h = img_w, img_h

        overlay_label = (
            f"{action_upper} ({target_x:.0f},{target_y:.0f})"
            if target_x is not None and target_y is not None
            else action_upper
        )
        svg_overlay = _render_svg_overlay(target_x, target_y, svg_w, svg_h, overlay_label)

        view_srcs: list[tuple[str, str]] = []
        seen_srcs: set[str] = set()
        if external_path:
            seen_srcs.add(external_path)
            view_srcs.append((primary_label, external_path))
        for v_idx, (v_label, v_b64) in enumerate(views):
            stem = f"test_{test_idx}_step_{effective_seq}_{v_idx}_{v_label.lower()}"
            resolved_src = _resolve_image_src(
                v_b64,
                stem,
                assets_dir,
                compress_screenshots=compress_screenshots,
                jpeg_quality=jpeg_quality,
                max_width=max_width,
            )
            if resolved_src in seen_srcs:
                continue
            seen_srcs.add(resolved_src)
            view_srcs.append((v_label, resolved_src))
        primary_label, primary_src = view_srcs[0]

        switcher_html = ""
        if len(view_srcs) > 1:
            buttons: list[str] = []
            for idx, (v_label, v_src) in enumerate(view_srcs):
                if idx == 0:
                    buttons.append(
                        f'<button type="button" class="shot-tab active" '
                        f'data-primary="true">{esc(v_label)}</button>'
                    )
                else:
                    buttons.append(
                        f'<button type="button" class="shot-tab" '
                        f'data-src="{esc(v_src)}">{esc(v_label)}</button>'
                    )
            switcher_html = f'<div class="shot-tabs">{"".join(buttons)}</div>'

        raw_caption_target = step.outcome.target_description or step.goal
        caption = (
            f"Step #{effective_seq} — {action_upper}: "
            f"{_redact_inline_secrets(raw_caption_target)}"
        )
        step_dom_id = f"shot-{test_idx}-{effective_seq}"
        screenshot_html = (
            f'<div class="step-shot-wrap" id="{step_dom_id}">'
            f"{switcher_html}"
            f'<div class="shot-stage" data-zoom-caption="{esc(caption)}" title="Click to zoom">'
            f'<img class="step-shot" src="{esc(primary_src)}" '
            f'alt="Screenshot for step {effective_seq} ({esc(primary_label)})" loading="lazy" />'
            f"{svg_overlay}"
            f'<span class="zoom-hint">Click to zoom</span>'
            f"</div>"
            f"</div>"
        )

    outcome_badge = (
        '<span class="badge badge-pass">OK</span>'
        if step.outcome.success
        else '<span class="badge badge-fail">FAILED</span>'
    )
    action_cls = f"action-{action_type.lower()}"

    return (
        '<div class="step-card">'
        '<div class="step-header">'
        '<div class="step-header-left">'
        f'<span class="step-num">#{step.step_index}</span>'
        f'<span class="action-badge {action_cls}">{esc(action_upper)}</span>'
        f"{outcome_badge}"
        f"{''.join(meta_chips)}"
        "</div>"
        f'<span class="step-duration mono">{_format_duration(step.duration_ms)}</span>'
        "</div>"
        '<div class="step-body">'
        '<div class="step-info">'
        f"{url_html}"
        f"{params_html}"
        f"{rationale_html}"
        f"{error_html}"
        "</div>"
        f"{screenshot_html}"
        "</div>"
        "</div>"
    )


def _render_timeline_section(
    ev: TestEvidence,
    test_idx: int,
    *,
    assets_dir: Path | None = None,
    compress_screenshots: CompressMode = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
) -> str:
    if not ev.steps:
        body = '<p class="empty-state">No AI driving steps recorded.</p>'
    else:
        cards = [
            _render_step_card(
                step,
                ev.metadata,
                test_idx,
                step_seq=seq_idx,
                assets_dir=assets_dir,
                compress_screenshots=compress_screenshots,
                jpeg_quality=jpeg_quality,
                max_width=max_width,
            )
            for seq_idx, step in enumerate(ev.steps, start=1)
        ]
        body = f'<div class="timeline">{"".join(cards)}</div>'

    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>AI Action Timeline</h3>"
        f'<span class="section-meta">{len(ev.steps)} step(s)</span>'
        "</div>"
        f"{body}"
        "</section>"
    )


__all__ = [
    "_SENSITIVE_FIELD_RE",
    "_is_sensitive_input",
    "_render_step_card",
    "_render_svg_overlay",
    "_render_timeline_section",
]
