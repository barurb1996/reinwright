"""Mobile device/app logs, crash/ANR classification, and mobile accessibility renderers."""

from __future__ import annotations

import html
from collections.abc import Sequence
from typing import Any, TypeVar

from reinwright.redaction import (
    redact_inline_secrets as _redact_inline_secrets,
)
from reinwright.redaction import (
    redact_url as _redact_url,
)
from reinwright.types import TestEvidence
from reinwright_mobile.invariants import (
    _ANDROID_ANR_MARKERS,
    _ANDROID_BENIGN_EVICTION_RE,
    _ANDROID_CRASH_MARKERS,
    _IOS_CRASH_MARKERS,
)
from reinwright_mobile.types import (
    AppLogRecord,
    MobileA11yReport,
)

_T = TypeVar("_T")


def esc(value: Any) -> str:
    """HTML-escape untrusted values strictly with ``quote=True``."""
    return html.escape("" if value is None else str(value), quote=True)


def _dedup_models(*groups: Sequence[_T]) -> list[_T]:
    """Deduplicate Pydantic model lists while preserving first-seen order."""
    seen: set[str] = set()
    result: list[_T] = []
    for group in groups:
        for item in group:
            key = item.model_dump_json() if hasattr(item, "model_dump_json") else repr(item)
            if key not in seen:
                seen.add(key)
                result.append(item)
    return result

_MOBILE_CRASH_MARKERS_LOWER: tuple[str, ...] = tuple(
    dict.fromkeys(
        marker.lower() for marker in (*_ANDROID_CRASH_MARKERS, *_IOS_CRASH_MARKERS)
    )
)
_MOBILE_ANR_MARKERS_LOWER: tuple[str, ...] = tuple(
    marker.lower() for marker in _ANDROID_ANR_MARKERS
)


def _classify_mobile_log(log: AppLogRecord) -> str | None:
    haystack = f"{log.tag} {log.message}".lower()
    for marker in _MOBILE_CRASH_MARKERS_LOWER:
        if marker in haystack:
            if marker == "has died" and _ANDROID_BENIGN_EVICTION_RE.search(haystack):
                continue
            return "CRASH"
    if any(marker in haystack for marker in _MOBILE_ANR_MARKERS_LOWER):
        return "ANR"
    return None


def _extract_app_logs(ev: TestEvidence) -> list[AppLogRecord]:
    ext = ev.extensions.get("mobile")
    if not isinstance(ext, dict):
        return []
    raw_logs = ext.get("app_logs") or ()
    out: list[AppLogRecord] = []
    for item in raw_logs:
        if isinstance(item, AppLogRecord):
            out.append(item)
        else:
            out.append(AppLogRecord.model_validate(item))
    return out


def _collect_mobile_a11y_reports(ev: TestEvidence) -> list[MobileA11yReport]:
    ext = ev.extensions.get("mobile")
    if not isinstance(ext, dict):
        return []
    raw_reports = ext.get("mobile_a11y_reports") or ()
    parsed: list[MobileA11yReport] = []
    for item in raw_reports:
        if isinstance(item, MobileA11yReport):
            parsed.append(item)
        else:
            parsed.append(MobileA11yReport.model_validate(item))
    return _dedup_models(parsed, ())


_MAX_RENDERED_MOBILE_LOG_ROWS = 250


def _render_mobile_logs_section(ev: TestEvidence) -> str:
    app_logs = _extract_app_logs(ev)
    if not app_logs:
        return ""
    incident_logs: list[tuple[AppLogRecord, str]] = []
    routine_logs: list[AppLogRecord] = []
    for log in app_logs:
        kind = _classify_mobile_log(log)
        if kind is not None:
            incident_logs.append((log, kind))
        else:
            routine_logs.append(log)

    incident_count = len(incident_logs)
    routine_budget = max(0, _MAX_RENDERED_MOBILE_LOG_ROWS - incident_count)
    omitted_routine = max(0, len(routine_logs) - routine_budget)
    displayed: list[tuple[AppLogRecord, str | None]] = [
        *incident_logs,
        *((log, None) for log in (routine_logs[-routine_budget:] if routine_budget > 0 else [])),
    ]

    rows: list[str] = []
    for log, kind in displayed:
        if kind is not None:
            row_cls = "row-fail"
            status_badge = f'<span class="badge badge-fail">{esc(kind)}</span>'
        else:
            row_cls = ""
            status_badge = '<span class="badge badge-neutral">OK</span>'
        safe_level = _redact_inline_secrets(log.level)
        safe_tag = _redact_inline_secrets(log.tag)
        safe_msg = _redact_inline_secrets(log.message)
        safe_ts = _redact_inline_secrets(log.timestamp) if log.timestamp else ""
        rows.append(
            f'<tr class="{row_cls}">'
            f"<td>{status_badge}</td>"
            f'<td><span class="cat-pill">{esc(log.platform.value)}</span></td>'
            f'<td class="mono">{esc(safe_level)}</td>'
            f'<td class="mono small">{esc(safe_tag or "—")}</td>'
            f'<td class="mono cell-wrap">{esc(safe_msg)}</td>'
            f'<td class="mono small">{esc(safe_ts or "—")}</td>'
            "</tr>"
        )
    omitted_note = (
        f" (showing {len(displayed)} of {len(app_logs)}; {omitted_routine} older routine log(s) omitted)"
        if omitted_routine > 0
        else ""
    )
    meta_html = (
        f'<span class="section-meta badge badge-fail">{incident_count} crash/ANR · '
        f"{len(app_logs)} log(s){esc(omitted_note)}</span>"
        if incident_count
        else f'<span class="section-meta">{len(app_logs)} log(s){esc(omitted_note)}</span>'
    )
    return (
        '<section class="evidence-section">'
        '<div class="section-header">'
        "<h3>Mobile Device &amp; App Logs (Crash / ANR Oracle)</h3>"
        f"{meta_html}"
        "</div>"
        '<div class="table-wrap"><table class="data-table">'
        "<thead><tr>"
        "<th>Status</th><th>Platform</th><th>Level</th>"
        "<th>Tag</th><th>Message</th><th>Timestamp</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
        "</section>"
    )


def _render_mobile_a11y_block(
    mobile_a11y_reports: Sequence[MobileA11yReport],
    *,
    has_preceding: bool,
) -> str:
    """Render the Mobile Accessibility Audits block for the A11y & Security panel."""
    if not mobile_a11y_reports:
        return ""
    mobile_cards: list[str] = []
    for rep in mobile_a11y_reports:
        badge = (
            '<span class="badge badge-pass">MOBILE A11Y PASS</span>'
            if rep.passed
            else '<span class="badge badge-fail">MOBILE A11Y FAIL</span>'
        )
        if rep.violations:
            rows = "".join(
                '<tr class="row-fail">'
                f'<td><span class="badge badge-fail">{esc(v.impact.value.upper())}</span></td>'
                f'<td class="mono">{esc(_redact_inline_secrets(v.rule_id))}</td>'
                f'<td class="mono small cell-wrap">{esc(_redact_inline_secrets(v.element_id or v.element_class) or "—")}</td>'
                f'<td class="mono small">{esc(str(v.bounds) if v.bounds is not None else "—")}</td>'
                f'<td class="cell-wrap">{esc(_redact_inline_secrets(v.message))}'
                + (
                    f'<div class="muted small" style="margin-top:4px;">{esc(_redact_inline_secrets(v.suggestion))}</div>'
                    if v.suggestion
                    else ""
                )
                + "</td>"
                "</tr>"
                for v in rep.violations
            )
            body = (
                '<div class="table-wrap"><table class="data-table">'
                "<thead><tr><th>Impact</th><th>Rule</th><th>Element</th><th>Bounds</th><th>Details</th></tr></thead>"
                f"<tbody>{rows}</tbody></table></div>"
            )
        else:
            body = '<p class="empty-state">0 mobile accessibility violations detected.</p>'
        safe_screen = (
            _redact_inline_secrets(_redact_url(rep.screen)) if rep.screen else "Mobile Screen"
        )
        mobile_cards.append(
            '<div class="audit-card">'
            '<div class="audit-header">'
            f'<div><span class="cat-pill">{esc(rep.platform.value)}</span> '
            f'<span class="mono small">{esc(safe_screen)}</span></div>'
            f'<div>{badge} <span class="chip">checked: {rep.checked_elements}/{rep.total_elements}</span> '
            f'<span class="chip">min: {esc(rep.min_impact.value)}</span></div>'
            "</div>"
            f"{body}"
            "</div>"
        )
    margin_style = ' style="margin-top:16px;"' if has_preceding else ""
    return (
        f'<div class="section-header"{margin_style}>'
        "<h3>Mobile Accessibility Audits</h3>"
        f'<span class="section-meta">{len(mobile_a11y_reports)} audit(s)</span>'
        "</div>"
        f"{''.join(mobile_cards)}"
    )


__all__ = [
    "_MOBILE_ANR_MARKERS_LOWER",
    "_MOBILE_CRASH_MARKERS_LOWER",
    "_classify_mobile_log",
    "_collect_mobile_a11y_reports",
    "_render_mobile_a11y_block",
    "_render_mobile_logs_section",
]
