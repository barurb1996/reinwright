"""Self-contained HTML5 Evidence Report generator for Reinwright.

Produces a single-file, audit-grade HTML report with inline CSS and minimal
vanilla JavaScript (zero external CDNs or network requests). All screenshots
are embedded as base64 PNG data URIs with pixel-accurate SVG action overlays
and click-to-zoom inspection.
"""

from __future__ import annotations

import base64
import html
import json
import re
import struct
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from reinwright.protocols import EvidenceSink
from reinwright.types import (
    ActionType,
    InvariantConfig,
    InvariantViolation,
    NetworkExpectation,
    NetworkRecord,
    StepRecord,
    TestEvidence,
    TestStatus,
)

_BASE64_CLEAN_RE = re.compile(r"[^A-Za-z0-9+/=]")
_SENSITIVE_FIELD_RE = re.compile(
    r"\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|cvv|cvc|ssn|pin|passcode)\b",
    re.IGNORECASE,
)


def _esc(value: Any) -> str:
    """Escape any value safely for HTML text and attribute contexts."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _sanitize_b64(data: str | None) -> str | None:
    """Return a strictly safe base64 string for embedding in data URIs."""
    if not data:
        return None
    cleaned = _BASE64_CLEAN_RE.sub("", data)
    return cleaned or None


def _png_dimensions(b64_data: str | None, default: tuple[int, int] = (1280, 720)) -> tuple[int, int]:
    """Extract (width, height) from a base64-encoded PNG IHDR chunk without Pillow."""
    if not b64_data:
        return default
    try:
        # First 32 base64 chars decode to 24 bytes — enough for PNG signature (8)
        # + IHDR length (4) + "IHDR" (4) + width (4) + height (4).
        prefix = b64_data[:40]
        pad = (-len(prefix)) % 4
        raw = base64.b64decode(prefix + ("=" * pad), validate=False)
        if len(raw) >= 24 and raw[:8] == b"\x89PNG\r\n\x1a\n" and raw[12:16] == b"IHDR":
            width, height = struct.unpack(">II", raw[16:24])
            if width > 0 and height > 0:
                return int(width), int(height)
    except Exception:
        pass
    return default


def _format_duration(duration_ms: float) -> str:
    if duration_ms < 1000.0:
        return f"{duration_ms:.0f} ms"
    seconds = duration_ms / 1000.0
    if seconds < 60.0:
        return f"{seconds:.2f} s"
    minutes, rem = divmod(seconds, 60.0)
    return f"{int(minutes)}m {rem:.1f}s"


def _format_json_pretty(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return json.dumps(parsed, indent=2, ensure_ascii=False, sort_keys=True)
        except Exception:
            return value
    try:
        return json.dumps(value, indent=2, ensure_ascii=False, default=str)
    except Exception:
        return str(value)


def _format_compact_value(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, (dict, list)):
        try:
            text = json.dumps(value, ensure_ascii=False, default=str)
        except Exception:
            text = str(value)
    else:
        text = str(value)
    if len(text) > 160:
        return text[:157] + "..."
    return text


def _is_zero_trust_violation(ev: TestEvidence) -> bool:
    if ev.verification is None:
        return False
    return not ev.verification.passed


def _is_sensitive_input(step: StepRecord, metadata: dict[str, Any]) -> bool:
    if metadata.get("mask_sensitive") is False:
        return False
    haystack = " ".join(
        part
        for part in (
            step.outcome.target_description,
            step.action.reason,
        )
        if part
    )
    return bool(_SENSITIVE_FIELD_RE.search(haystack))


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
        url_hit = False
        try:
            url_hit = bool(re.search(exp.url_pattern, record.url))
        except re.error:
            url_hit = exp.url_pattern in record.url
        if not url_hit:
            url_hit = exp.url_pattern in record.url
        if url_hit:
            label = exp.description or f"{exp.method or 'ANY'} {exp.url_pattern}"
            matched.append(f"#{idx} {label}")
    return matched


def _extract_provider_info(evidences: Sequence[TestEvidence]) -> str:
    found: list[str] = []
    for ev in evidences:
        provider = ev.metadata.get("provider")
        model = ev.metadata.get("model")
        if provider and model:
            entry = f"{provider} / {model}"
        elif provider:
            entry = str(provider)
        elif model:
            entry = str(model)
        else:
            continue
        if entry not in found:
            found.append(entry)
    return ", ".join(found) if found else "—"


def _normalize_evidences(
    evidences: Sequence[TestEvidence] | TestEvidence,
) -> list[TestEvidence]:
    if isinstance(evidences, TestEvidence):
        return [evidences]
    return list(evidences)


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
            msg = "; ".join(v.message for v in rule_violations)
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

    _add_rule(
        "no_console_errors",
        cfg.no_console_errors,
        "0 console errors",
        f"{len(ev.console_errors)} console error(s)",
    )
    _add_rule(
        "no_page_errors",
        cfg.no_page_errors,
        "0 uncaught page errors",
        f"{len(ev.page_errors)} page error(s)",
    )
    status_5xx = sum(1 for n in ev.network if n.status is not None and 500 <= n.status <= 599)
    _add_rule(
        "no_5xx",
        cfg.no_5xx,
        "0 HTTP 5xx responses",
        f"{status_5xx} HTTP 5xx",
    )
    status_4xx = sum(1 for n in ev.network if n.status is not None and 400 <= n.status <= 499)
    _add_rule(
        "no_4xx",
        cfg.no_4xx,
        "0 HTTP 4xx responses",
        f"{status_4xx} HTTP 4xx",
    )
    failed_reqs = sum(1 for n in ev.network if n.failed)
    _add_rule(
        "max_failed_requests",
        cfg.max_failed_requests is not None,
        f"<= {cfg.max_failed_requests} failed requests",
        f"{failed_reqs} failed request(s)",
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

    # Include any additional invariant violations (e.g., max_steps, timeout, custom rules)
    for rule, rule_violations in by_rule.items():
        if rule in covered_rules:
            continue
        for v in rule_violations:
            rows.append(
                {
                    "status": "FAIL",
                    "category": "invariant",
                    "name": v.rule,
                    "expected": "invariant satisfied",
                    "actual": _format_compact_value(v.details) if v.details else "violated",
                    "message": v.message,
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
                    "name": net_res.name,
                    "expected": _format_compact_value(net_res.expected),
                    "actual": _format_compact_value(net_res.actual),
                    "message": net_res.message,
                }
            )
        for assert_res in ev.verification.assertion_results:
            rows.append(
                {
                    "status": "PASS" if assert_res.passed else "FAIL",
                    "category": assert_res.category or "assertion",
                    "name": assert_res.name,
                    "expected": _format_compact_value(assert_res.expected),
                    "actual": _format_compact_value(assert_res.actual),
                    "message": assert_res.message,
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
                f'<td><span class="badge {badge_cls}">{_esc(status)}</span></td>'
                f'<td><span class="cat-pill">{_esc(row["category"])}</span></td>'
                f'<td class="mono">{_esc(row["name"])}</td>'
                f'<td class="mono cell-wrap">{_esc(row["expected"])}</td>'
                f'<td class="mono cell-wrap">{_esc(row["actual"])}</td>'
                f'<td class="cell-wrap">{_esc(row["message"])}</td>'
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
        '<h3>Human Assertions &amp; Invariants (Zero-Trust Oracle)</h3>'
        f'<span class="section-meta">{passed_count} passed · {failed_count} failed</span>'
        "</div>"
        f"{body}"
        "</section>"
    )


def _render_runtime_errors_section(ev: TestEvidence) -> str:
    if not ev.console_errors and not ev.page_errors:
        return ""
    blocks: list[str] = []
    if ev.console_errors:
        items = "".join(f"<li class='mono'>{_esc(err)}</li>" for err in ev.console_errors)
        blocks.append(
            f'<div class="error-box">'
            f"<strong>Console Errors ({len(ev.console_errors)})</strong>"
            f"<ul>{items}</ul></div>"
        )
    if ev.page_errors:
        items = "".join(f"<li class='mono'>{_esc(err)}</li>" for err in ev.page_errors)
        blocks.append(
            f'<div class="error-box">'
            f"<strong>Uncaught Page Errors ({len(ev.page_errors)})</strong>"
            f"<ul>{items}</ul></div>"
        )
    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Runtime Console &amp; Page Errors</h3>"
        f'<span class="section-meta badge badge-fail">'
        f"{len(ev.console_errors) + len(ev.page_errors)} error(s)</span>"
        "</div>"
        f"{''.join(blocks)}"
        "</section>"
    )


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
        f'font-family="monospace" font-size="12" font-weight="700">{_esc(label)}</text>'
        f"</svg>"
    )


def _render_step_card(step: StepRecord, metadata: dict[str, Any], test_idx: int) -> str:
    action_type = step.action.action.value if isinstance(step.action.action, ActionType) else str(step.action.action)
    action_upper = action_type.upper()

    target_x = step.outcome.target_x if step.outcome.target_x is not None else step.action.x
    target_y = step.outcome.target_y if step.outcome.target_y is not None else step.action.y

    # Build concise detail chips
    meta_chips: list[str] = []
    if step.action.mark_id is not None:
        meta_chips.append(f'<span class="chip">Mark #{step.action.mark_id}</span>')
    if target_x is not None and target_y is not None:
        meta_chips.append(f'<span class="chip mono">({target_x:.0f}, {target_y:.0f})</span>')
    if step.outcome.target_description:
        meta_chips.append(
            f'<span class="chip" title="Target element">{_esc(step.outcome.target_description)}</span>'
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
                f'<span class="param-label">Input:</span> <code>{_esc(step.action.text)}</code>'
            )
    if step.action.key is not None:
        param_parts.append(
            f'<span class="param-label">Key:</span> <code>{_esc(step.action.key)}</code>'
        )
    if step.action.url is not None:
        param_parts.append(
            f'<span class="param-label">Navigate:</span> <code>{_esc(step.action.url)}</code>'
        )
    if step.action.direction is not None:
        amt = f" ({step.action.amount}px)" if step.action.amount is not None else ""
        param_parts.append(
            f'<span class="param-label">Scroll:</span> <code>{_esc(step.action.direction)}{_esc(amt)}</code>'
        )
    if step.action.duration_ms is not None:
        param_parts.append(
            f'<span class="param-label">Wait:</span> <code>{step.action.duration_ms} ms</code>'
        )

    params_html = (
        f'<div class="step-params">{" &nbsp;·&nbsp; ".join(param_parts)}</div>'
        if param_parts
        else ""
    )

    # URL transition
    url_after = step.url_after or step.outcome.url_after or step.url_before
    if url_after and url_after != step.url_before:
        url_html = (
            f'<div class="step-url mono">'
            f'<span>{_esc(step.url_before)}</span>'
            f' <span class="arrow">→</span> '
            f'<span>{_esc(url_after)}</span>'
            f"</div>"
        )
    else:
        url_html = f'<div class="step-url mono">{_esc(step.url_before)}</div>'

    rationale_html = (
        f'<div class="step-reason"><span class="param-label">Rationale:</span> {_esc(step.action.reason)}</div>'
        if step.action.reason
        else ""
    )

    error_html = (
        f'<div class="step-error"><strong>Action Error:</strong> {_esc(step.outcome.error)}</div>'
        if step.outcome.error
        else ""
    )

    # Collect screenshots (annotated, post-action, raw)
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
    if views:
        default_vw = int(metadata.get("viewport_width", 1280) or 1280)
        default_vh = int(metadata.get("viewport_height", 720) or 720)
        primary_label, primary_b64 = views[0]
        img_w, img_h = _png_dimensions(primary_b64, default=(default_vw, default_vh))
        overlay_label = (
            f"{action_upper} ({target_x:.0f},{target_y:.0f})"
            if target_x is not None and target_y is not None
            else action_upper
        )
        svg_overlay = _render_svg_overlay(target_x, target_y, img_w, img_h, overlay_label)

        switcher_html = ""
        if len(views) > 1:
            buttons: list[str] = []
            for idx, (v_label, v_b64) in enumerate(views):
                active_cls = " active" if idx == 0 else ""
                buttons.append(
                    f'<button type="button" class="shot-tab{active_cls}" '
                    f'data-src="data:image/png;base64,{v_b64}">{_esc(v_label)}</button>'
                )
            switcher_html = f'<div class="shot-tabs">{"".join(buttons)}</div>'

        caption = f"Step #{step.step_index} — {action_upper}: {step.outcome.target_description or step.goal}"
        step_dom_id = f"shot-{test_idx}-{step.step_index}"
        screenshot_html = (
            f'<div class="step-shot-wrap" id="{step_dom_id}">'
            f"{switcher_html}"
            f'<div class="shot-stage" data-zoom-caption="{_esc(caption)}" title="Click to zoom">'
            f'<img class="step-shot" src="data:image/png;base64,{primary_b64}" '
            f'alt="Screenshot for step {step.step_index} ({_esc(primary_label)})" loading="lazy" />'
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
        f'<span class="action-badge {action_cls}">{_esc(action_upper)}</span>'
        f"{outcome_badge}"
        f'{"".join(meta_chips)}'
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


def _render_timeline_section(ev: TestEvidence, test_idx: int) -> str:
    if not ev.steps:
        body = '<p class="empty-state">No AI driving steps recorded.</p>'
    else:
        cards = [
            _render_step_card(step, ev.metadata, test_idx)
            for step in ev.steps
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
        payload = ext.validated_output if ext.succeeded else ext.raw_output
        payload_pretty = _format_json_pretty(payload)
        err_html = (
            f'<div class="inline-error">{_esc(ext.error)}</div>' if ext.error else ""
        )
        rows.append(
            "<tr>"
            f"<td>{status_badge}</td>"
            f'<td><span class="cat-pill mono">{_esc(ext.schema_name)}</span></td>'
            f'<td class="cell-wrap">{_esc(ext.prompt)}'
            f'<div class="muted mono small">{_esc(ext.url)}</div></td>'
            f'<td class="mono">{_format_duration(ext.duration_ms)}</td>'
            f'<td><pre class="json-pre">{_esc(payload_pretty)}</pre>{err_html}</td>'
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


def _render_network_section(ev: TestEvidence) -> str:
    if not ev.network:
        body = '<p class="empty-state">No network traffic captured.</p>'
    else:
        rows: list[str] = []
        for rec in ev.network:
            status_val = rec.status
            if rec.failed or (status_val is not None and status_val >= 500):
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

            status_text = (
                f"FAILED ({rec.failure_text})"
                if rec.failed and rec.failure_text
                else ("FAILED" if rec.failed else (str(status_val) if status_val is not None else "—"))
            )
            content_type = _content_type_from_headers(rec.response_headers)
            matched = _match_network_contracts(rec, ev.network_expectations)
            contract_html = (
                "".join(f'<span class="contract-pill">{_esc(m)}</span>' for m in matched)
                if matched
                else '<span class="muted">—</span>'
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
                    detail_parts.append(
                        f'<div class="payload-block"><strong>Request Body</strong>'
                        f'<pre class="json-pre">{_esc(_format_json_pretty(rec.request_body))}</pre></div>'
                    )
                if rec.response_body is not None:
                    detail_parts.append(
                        f'<div class="payload-block"><strong>Response Body</strong>'
                        f'<pre class="json-pre">{_esc(_format_json_pretty(rec.response_body))}</pre></div>'
                    )
                if rec.request_headers:
                    detail_parts.append(
                        f'<div class="payload-block"><strong>Request Headers</strong>'
                        f'<pre class="json-pre">{_esc(_format_json_pretty(rec.request_headers))}</pre></div>'
                    )
                if rec.response_headers:
                    detail_parts.append(
                        f'<div class="payload-block"><strong>Response Headers</strong>'
                        f'<pre class="json-pre">{_esc(_format_json_pretty(rec.response_headers))}</pre></div>'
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
                f'<td><span class="method-pill">{_esc(rec.method.upper())}</span></td>'
                f'<td><span class="badge {status_cls}">{_esc(status_text)}</span></td>'
                f'<td class="mono cell-wrap">{_esc(rec.url)}</td>'
                f'<td class="mono small">{_esc(content_type)}</td>'
                f'<td class="mono">{_format_duration(rec.duration_ms)}</td>'
                f"<td>{contract_html}</td>"
                f"<td>{payload_cell}</td>"
                "</tr>"
            )
        body = (
            '<div class="table-wrap">'
            '<table class="data-table network-table">'
            "<thead><tr>"
            "<th>Method</th><th>Status</th><th>URL</th>"
            "<th>Content-Type</th><th>Duration</th><th>Contract</th><th>Payload</th>"
            "</tr></thead>"
            f"<tbody>{''.join(rows)}</tbody>"
            "</table></div>"
        )

    err_count = sum(
        1 for n in ev.network if n.failed or (n.status is not None and n.status >= 400)
    )
    meta_suffix = f" · {err_count} error(s)" if err_count else ""

    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Captured Network Traffic</h3>"
        f'<span class="section-meta">{len(ev.network)} request(s){meta_suffix}</span>'
        "</div>"
        f"{body}"
        "</section>"
    )


def _render_test_card(ev: TestEvidence, test_idx: int, total_tests: int) -> str:
    zt_violation = _is_zero_trust_violation(ev)
    if ev.status == TestStatus.PASSED and not zt_violation:
        badge_text = "PASSED"
        badge_cls = "badge-pass"
        filter_status = "passed"
    elif zt_violation:
        badge_text = "ZERO-TRUST VIOLATION"
        badge_cls = "badge-zt"
        filter_status = "failed"
    elif ev.status == TestStatus.ERROR:
        badge_text = "ERROR"
        badge_cls = "badge-fail"
        filter_status = "failed"
    else:
        badge_text = "FAILED"
        badge_cls = "badge-fail"
        filter_status = "failed"

    open_attr = " open" if (filter_status == "failed" or total_tests <= 5) else ""

    # Error / Failure banner
    banner_lines: list[str] = []
    if ev.error_message:
        banner_lines.append(ev.error_message)
    if ev.verification is not None:
        for failure in ev.verification.all_failures:
            if failure not in banner_lines:
                banner_lines.append(failure)

    error_banner = ""
    if banner_lines:
        items = "".join(f"<li>{_esc(line)}</li>" for line in banner_lines)
        banner_title = (
            "Zero-Trust Oracle Rejected Test"
            if zt_violation
            else "Test Failure Details"
        )
        error_banner = (
            '<div class="error-banner">'
            f'<div class="error-banner-title">{_esc(banner_title)}</div>'
            f"<ul>{items}</ul>"
            "</div>"
        )

    # Goals block
    goals_html = ""
    if ev.goals:
        goal_items = "".join(
            f'<li><span class="goal-idx">{idx}</span><span>{_esc(g)}</span></li>'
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
    runtime_err_html = _render_runtime_errors_section(ev)
    timeline_html = _render_timeline_section(ev, test_idx)
    extractions_html = _render_extractions_section(ev)
    network_html = _render_network_section(ev)

    return (
        f'<details class="test-card status-{filter_status}" '
        f'data-status="{filter_status}" '
        f'data-zt="{"true" if zt_violation else "false"}" '
        f'data-name="{_esc(ev.test_name.lower())}"{open_attr}>'
        '<summary class="test-card-summary">'
        '<div class="test-title-group">'
        f'<span class="badge {badge_cls}">{_esc(badge_text)}</span>'
        f'<span class="test-name mono">{_esc(ev.test_name)}</span>'
        "</div>"
        '<div class="test-kpis">'
        f'<span>{len(ev.goals)} goals</span>'
        f'<span>{len(ev.steps)} steps</span>'
        f'<span>{len(ev.network)} reqs</span>'
        f'<span class="mono">{_format_duration(ev.duration_ms)}</span>'
        "</div>"
        "</summary>"
        '<div class="test-card-body">'
        f"{error_banner}"
        f"{goals_html}"
        f"{oracle_html}"
        f"{runtime_err_html}"
        f"{timeline_html}"
        f"{extractions_html}"
        f"{network_html}"
        "</div>"
        "</details>"
    )


_CSS = """
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-alt: #f1f5f9;
  --border: #e2e8f0;
  --text: #0f172a;
  --text-muted: #475569;
  --header-bg: #0f172a;
  --header-text: #f8fafc;
  --accent: #2563eb;
  --pass-bg: #dcfce7;
  --pass-fg: #166534;
  --pass-border: #86efac;
  --fail-bg: #fee2e2;
  --fail-fg: #991b1b;
  --fail-border: #fca5a5;
  --zt-bg: #7f1d1d;
  --zt-fg: #fef2f2;
  --warn-bg: #fef3c7;
  --warn-fg: #92400e;
  --warn-border: #fcd34d;
  --neutral-bg: #e2e8f0;
  --neutral-fg: #334155;
  --code-bg: #f1f5f9;
  --shadow: 0 1px 3px rgba(15, 23, 42, 0.08);
}
[data-theme="dark"] {
  --bg: #0b1120;
  --surface: #111827;
  --surface-alt: #1e293b;
  --border: #273449;
  --text: #f1f5f9;
  --text-muted: #94a3b8;
  --header-bg: #020617;
  --header-text: #f8fafc;
  --accent: #60a5fa;
  --pass-bg: rgba(22, 163, 74, 0.2);
  --pass-fg: #86efac;
  --pass-border: rgba(34, 197, 94, 0.35);
  --fail-bg: rgba(220, 38, 38, 0.22);
  --fail-fg: #fca5a5;
  --fail-border: rgba(248, 113, 113, 0.35);
  --zt-bg: #dc2626;
  --zt-fg: #ffffff;
  --warn-bg: rgba(217, 119, 6, 0.22);
  --warn-fg: #fcd34d;
  --warn-border: rgba(251, 191, 36, 0.35);
  --neutral-bg: #1e293b;
  --neutral-fg: #cbd5e1;
  --code-bg: #0f172a;
  --shadow: 0 2px 6px rgba(0, 0, 0, 0.35);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
  font-size: 14px;
}
.mono, code, pre {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
}
code {
  background: var(--code-bg);
  padding: 1px 5px;
  border-radius: 4px;
  font-size: 12.5px;
}
.report-header {
  background: var(--header-bg);
  color: var(--header-text);
  padding: 24px 32px;
  border-bottom: 1px solid var(--border);
}
.header-inner {
  max-width: 1360px;
  margin: 0 auto;
}
.header-top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
}
.brand-row {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.brand-title {
  margin: 0;
  font-size: 22px;
  font-weight: 700;
  letter-spacing: -0.02em;
}
.zt-pill {
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  padding: 4px 10px;
  border-radius: 999px;
  background: rgba(59, 130, 246, 0.22);
  color: #93c5fd;
  border: 1px solid rgba(147, 197, 253, 0.35);
}
.header-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 18px;
  margin-top: 10px;
  font-size: 12.5px;
  color: #cbd5e1;
}
.theme-btn {
  background: rgba(255, 255, 255, 0.1);
  color: #f8fafc;
  border: 1px solid rgba(255, 255, 255, 0.22);
  border-radius: 6px;
  padding: 6px 12px;
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
}
.theme-btn:hover { background: rgba(255, 255, 255, 0.18); }
.container {
  max-width: 1360px;
  margin: 0 auto;
  padding: 24px 32px 64px;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-bottom: 20px;
}
.kpi-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px 16px;
  box-shadow: var(--shadow);
}
.kpi-label {
  font-size: 11.5px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
  font-weight: 600;
}
.kpi-value {
  font-size: 24px;
  font-weight: 700;
  margin-top: 4px;
}
.kpi-pass .kpi-value { color: var(--pass-fg); }
.kpi-fail .kpi-value { color: var(--fail-fg); }
.kpi-zt .kpi-value { color: #dc2626; }
.toolbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 18px;
}
.filter-group {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.filter-btn {
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 6px 14px;
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
}
.filter-btn.active {
  background: var(--accent);
  color: #ffffff;
  border-color: var(--accent);
}
.search-input {
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 7px 12px;
  min-width: 240px;
  font-size: 13px;
}
.test-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  margin-bottom: 16px;
  box-shadow: var(--shadow);
  overflow: hidden;
}
.test-card.status-failed {
  border-left: 4px solid #dc2626;
}
.test-card.status-passed {
  border-left: 4px solid #16a34a;
}
.test-card-summary {
  list-style: none;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 16px 20px;
  cursor: pointer;
  background: var(--surface);
  user-select: none;
}
.test-card-summary::-webkit-details-marker { display: none; }
.test-card[open] .test-card-summary {
  border-bottom: 1px solid var(--border);
  background: var(--surface-alt);
}
.test-title-group {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.test-name {
  font-size: 15px;
  font-weight: 700;
}
.test-kpis {
  display: flex;
  gap: 14px;
  font-size: 12.5px;
  color: var(--text-muted);
}
.test-card-body {
  padding: 20px;
}
.badge {
  display: inline-block;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.04em;
  padding: 3px 9px;
  border-radius: 999px;
  text-transform: uppercase;
  white-space: nowrap;
}
.badge-pass { background: var(--pass-bg); color: var(--pass-fg); border: 1px solid var(--pass-border); }
.badge-fail { background: var(--fail-bg); color: var(--fail-fg); border: 1px solid var(--fail-border); }
.badge-zt { background: var(--zt-bg); color: var(--zt-fg); border: 1px solid #ef4444; }
.badge-warn { background: var(--warn-bg); color: var(--warn-fg); border: 1px solid var(--warn-border); }
.badge-neutral { background: var(--neutral-bg); color: var(--neutral-fg); }
.error-banner {
  background: var(--fail-bg);
  color: var(--fail-fg);
  border: 1px solid var(--fail-border);
  border-radius: 8px;
  padding: 12px 16px;
  margin-bottom: 18px;
}
.error-banner-title {
  font-weight: 700;
  margin-bottom: 6px;
}
.error-banner ul {
  margin: 0;
  padding-left: 18px;
}
.evidence-section {
  margin-bottom: 24px;
}
.evidence-section:last-child { margin-bottom: 0; }
.section-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  margin-bottom: 10px;
  padding-bottom: 6px;
  border-bottom: 1px solid var(--border);
}
.section-header h3 {
  margin: 0;
  font-size: 14.5px;
  font-weight: 700;
}
.section-meta {
  font-size: 12px;
  color: var(--text-muted);
}
.goals-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.goals-list li {
  display: flex;
  align-items: baseline;
  gap: 10px;
  background: var(--surface-alt);
  padding: 8px 12px;
  border-radius: 8px;
  border: 1px solid var(--border);
}
.goal-idx {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 20px;
  height: 20px;
  border-radius: 999px;
  background: var(--accent);
  color: #ffffff;
  font-size: 11px;
  font-weight: 700;
  flex-shrink: 0;
}
.table-wrap {
  overflow-x: auto;
  border: 1px solid var(--border);
  border-radius: 8px;
}
.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
.data-table th {
  text-align: left;
  background: var(--surface-alt);
  color: var(--text-muted);
  font-size: 11.5px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  padding: 9px 12px;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}
.data-table td {
  padding: 9px 12px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
.data-table tr:last-child td { border-bottom: none; }
.row-fail { background: rgba(220, 38, 38, 0.06); }
.row-warn { background: rgba(217, 119, 6, 0.06); }
.cell-wrap {
  word-break: break-word;
  max-width: 420px;
}
.cat-pill, .method-pill, .contract-pill, .chip {
  display: inline-block;
  font-size: 11.5px;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 6px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  color: var(--text);
}
.contract-pill {
  background: rgba(37, 99, 235, 0.12);
  border-color: rgba(37, 99, 235, 0.35);
  color: var(--accent);
  margin: 1px 2px;
}
.error-box {
  background: var(--fail-bg);
  color: var(--fail-fg);
  border: 1px solid var(--fail-border);
  border-radius: 8px;
  padding: 10px 14px;
  margin-bottom: 8px;
}
.error-box ul { margin: 6px 0 0; padding-left: 18px; }
.timeline {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.step-card {
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow: hidden;
  background: var(--surface);
}
.step-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  padding: 10px 14px;
  background: var(--surface-alt);
  border-bottom: 1px solid var(--border);
}
.step-header-left {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.step-num {
  font-weight: 800;
  font-size: 13px;
  color: var(--text-muted);
}
.action-badge {
  font-size: 11px;
  font-weight: 800;
  padding: 2px 8px;
  border-radius: 6px;
  background: #1d4ed8;
  color: #ffffff;
  letter-spacing: 0.04em;
}
.action-done { background: #15803d; }
.action-fail { background: #b91c1c; }
.action-fill, .action-type { background: #6d28d9; }
.action-navigate { background: #0f766e; }
.action-wait, .action-scroll { background: #475569; }
.step-duration { font-size: 12px; color: var(--text-muted); }
.step-body {
  display: grid;
  grid-template-columns: 1fr minmax(260px, 420px);
  gap: 16px;
  padding: 14px;
  align-items: start;
}
@media (max-width: 860px) {
  .step-body { grid-template-columns: 1fr; }
}
.step-url {
  font-size: 12px;
  color: var(--text-muted);
  word-break: break-all;
  margin-bottom: 8px;
}
.arrow { color: var(--accent); font-weight: 700; }
.step-params, .step-reason {
  margin-bottom: 6px;
  font-size: 13px;
}
.param-label {
  font-weight: 600;
  color: var(--text-muted);
}
.masked-val {
  letter-spacing: 0.12em;
  font-weight: 700;
}
.step-error, .inline-error {
  margin-top: 6px;
  padding: 6px 10px;
  border-radius: 6px;
  background: var(--fail-bg);
  color: var(--fail-fg);
  border: 1px solid var(--fail-border);
  font-size: 12.5px;
}
.step-shot-wrap {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.shot-tabs {
  display: flex;
  gap: 6px;
}
.shot-tab {
  font-size: 11.5px;
  font-weight: 600;
  padding: 3px 9px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--text);
  cursor: pointer;
}
.shot-tab.active {
  background: var(--accent);
  border-color: var(--accent);
  color: #ffffff;
}
.shot-stage {
  position: relative;
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: hidden;
  background: #020617;
  cursor: zoom-in;
}
.step-shot {
  display: block;
  width: 100%;
  height: auto;
}
.action-overlay {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  pointer-events: none;
}
.zoom-hint {
  position: absolute;
  right: 8px;
  bottom: 8px;
  font-size: 11px;
  font-weight: 600;
  background: rgba(15, 23, 42, 0.78);
  color: #f8fafc;
  padding: 2px 7px;
  border-radius: 4px;
  opacity: 0.85;
}
.json-pre {
  margin: 0;
  padding: 8px 10px;
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: 6px;
  font-size: 12px;
  max-height: 240px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
.payload-details summary {
  cursor: pointer;
  color: var(--accent);
  font-weight: 600;
  font-size: 12.5px;
}
.payload-grid {
  margin-top: 8px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 260px;
}
.payload-block strong {
  display: block;
  font-size: 11.5px;
  margin-bottom: 4px;
  color: var(--text-muted);
}
.muted { color: var(--text-muted); }
.small { font-size: 11.5px; }
.empty-state {
  color: var(--text-muted);
  font-style: italic;
  margin: 8px 0;
}
.modal-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(2, 6, 23, 0.86);
  display: none;
  align-items: center;
  justify-content: center;
  padding: 24px;
  z-index: 9999;
}
.modal-backdrop.open { display: flex; }
.modal-content {
  max-width: 94vw;
  max-height: 92vh;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.modal-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
}
.modal-caption { font-weight: 700; font-size: 13.5px; }
.modal-close {
  background: var(--surface-alt);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 4px 10px;
  font-weight: 700;
  cursor: pointer;
}
.modal-stage {
  position: relative;
  overflow: auto;
  max-height: calc(90vh - 70px);
  border-radius: 8px;
  background: #020617;
}
.modal-stage img {
  display: block;
  max-width: 100%;
  height: auto;
}
.footer {
  margin-top: 32px;
  text-align: center;
  font-size: 12px;
  color: var(--text-muted);
}
"""

_JS = """
(function () {
  var root = document.documentElement;
  var themeBtn = document.getElementById("theme-toggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      themeBtn.textContent = next === "dark" ? "Light Mode" : "Dark Mode";
    });
  }

  var filterBtns = document.querySelectorAll(".filter-btn");
  var searchInput = document.getElementById("test-search");
  var activeFilter = "all";

  function applyFilters() {
    var q = searchInput ? searchInput.value.trim().toLowerCase() : "";
    var cards = document.querySelectorAll(".test-card");
    cards.forEach(function (card) {
      var status = card.getAttribute("data-status");
      var isZt = card.getAttribute("data-zt") === "true";
      var name = card.getAttribute("data-name") || "";
      var statusOk =
        activeFilter === "all" ||
        (activeFilter === "passed" && status === "passed") ||
        (activeFilter === "failed" && status === "failed") ||
        (activeFilter === "zt" && isZt);
      var queryOk = !q || name.indexOf(q) !== -1;
      card.style.display = statusOk && queryOk ? "" : "none";
    });
  }

  filterBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      filterBtns.forEach(function (b) { b.classList.remove("active"); });
      btn.classList.add("active");
      activeFilter = btn.getAttribute("data-filter") || "all";
      applyFilters();
    });
  });

  if (searchInput) {
    searchInput.addEventListener("input", applyFilters);
  }

  document.querySelectorAll(".shot-tab").forEach(function (tab) {
    tab.addEventListener("click", function () {
      var wrap = tab.closest(".step-shot-wrap");
      if (!wrap) return;
      wrap.querySelectorAll(".shot-tab").forEach(function (t) {
        t.classList.remove("active");
      });
      tab.classList.add("active");
      var img = wrap.querySelector(".step-shot");
      var src = tab.getAttribute("data-src");
      if (img && src) img.setAttribute("src", src);
    });
  });

  var modal = document.getElementById("zoom-modal");
  var modalStage = document.getElementById("zoom-stage");
  var modalCaption = document.getElementById("zoom-caption");
  var modalClose = document.getElementById("zoom-close");

  function closeModal() {
    if (!modal) return;
    modal.classList.remove("open");
    if (modalStage) {
      while (modalStage.firstChild) modalStage.removeChild(modalStage.firstChild);
    }
  }

  document.querySelectorAll(".shot-stage").forEach(function (stage) {
    stage.addEventListener("click", function () {
      if (!modal || !modalStage) return;
      while (modalStage.firstChild) modalStage.removeChild(modalStage.firstChild);
      var img = stage.querySelector("img");
      if (img) {
        var clonedImg = img.cloneNode(false);
        clonedImg.removeAttribute("loading");
        modalStage.appendChild(clonedImg);
      }
      var overlay = stage.querySelector("svg.action-overlay");
      if (overlay) {
        modalStage.appendChild(overlay.cloneNode(true));
      }
      if (modalCaption) {
        modalCaption.textContent = stage.getAttribute("data-zoom-caption") || "Screenshot";
      }
      modal.classList.add("open");
    });
  });

  if (modalClose) modalClose.addEventListener("click", closeModal);
  if (modal) {
    modal.addEventListener("click", function (e) {
      if (e.target === modal) closeModal();
    });
  }
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") closeModal();
  });
})();
"""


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
        f"  <title>{_esc(title)}</title>\n"
        f"  <style>{_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '  <header class="report-header">\n'
        '    <div class="header-inner">\n'
        '      <div class="header-top">\n'
        '        <div class="brand-row">\n'
        f'          <h1 class="brand-title">{_esc(title)}</h1>\n'
        '          <span class="zt-pill">Zero-Trust · AI Drives, Human Judges</span>\n'
        "        </div>\n"
        '        <button type="button" id="theme-toggle" class="theme-btn">Dark Mode</button>\n'
        "      </div>\n"
        '      <div class="header-meta">\n'
        f"        <span><strong>Generated:</strong> {_esc(generated_at)}</span>\n"
        f"        <span><strong>Provider / Model:</strong> {_esc(provider_info)}</span>\n"
        f"        <span><strong>Total Duration:</strong> {_format_duration(total_duration_ms)}</span>\n"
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
        f"    <section class=\"test-list\">{cards_html}</section>\n"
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
        f"  <script>{_JS}</script>\n"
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
