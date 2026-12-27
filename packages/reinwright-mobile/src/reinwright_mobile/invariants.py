"""Mobile native app crash, ANR, and app log redaction/formatting invariant checks."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from reinwright.redaction import redact_inline_secrets
from reinwright.types import (
    InvariantConfig,
    InvariantViolation,
)
from reinwright_mobile.types import (
    AppLogRecord,
    MobilePlatform,
)

_ANDROID_CRASH_MARKERS: tuple[str, ...] = (
    "FATAL EXCEPTION",
    "SIGSEGV",
    "SIGABRT",
    "Abort message:",
    "has died",
    "Native crash",
)
_ANDROID_ANR_MARKERS: tuple[str, ...] = (
    "ANR in",
    "Application Not Responding",
    "Input dispatching timed out",
)
_IOS_CRASH_MARKERS: tuple[str, ...] = (
    "EXC_BAD_ACCESS",
    "EXC_CRASH",
    "EXC_BREAKPOINT",
    "0x8badf00d",
    "Watchdog",
    "Terminating app due to uncaught exception",
    "Fatal error:",
    "SIGABRT",
    "SIGSEGV",
)


def _redact_mobile_log_text(text: str) -> str:
    """Redact inline tokens, API keys, Bearer headers, and key=value secrets in app logs."""
    if not text:
        return text
    return redact_inline_secrets(text)


_ANDROID_BENIGN_EVICTION_RE = re.compile(
    r"has died\s*:\s*(?:cch(?:\+\d+)?|prev|svcb|prcp|btop)\b",
    re.IGNORECASE,
)


def _match_app_log_marker(record: AppLogRecord, markers: Sequence[str]) -> str | None:
    haystack = f"{record.tag} {record.message}".lower()
    for marker in markers:
        if marker.lower() in haystack:
            # Android ActivityManager routinely logs LMKD cached/background process eviction
            # (e.g. `Process com.google.android.gms (pid 5479) has died: cch+5 CEM`).
            # That is normal OS memory reclamation, NOT an application crash.
            if marker.lower() == "has died" and _ANDROID_BENIGN_EVICTION_RE.search(haystack):
                continue
            return marker
    return None


def _format_app_log_excerpt(record: AppLogRecord, *, redact: bool, max_len: int = 180) -> str:
    msg = (_redact_mobile_log_text(record.message) if redact else record.message).strip()
    if len(msg) > max_len:
        msg = msg[: max_len - 3] + "..."
    tag = (_redact_mobile_log_text(record.tag) if redact else record.tag).strip()
    prefix = f"[{record.platform.value}" + (f"/{tag}" if tag else "") + "]"
    return f"{prefix} {msg}" if msg else prefix


def check_mobile_invariants(
    *,
    invariants: InvariantConfig,
    app_logs: Sequence[AppLogRecord],
    violations: list[InvariantViolation],
) -> None:
    """Check mobile native app crashes and Android ANR events from captured app logs."""
    if not app_logs:
        return

    # 14. Mobile native app crashes (Android logcat / iOS syslog)
    mobile_opts = invariants.plugin_options.get("mobile", {})
    no_app_crashes = (
        bool(mobile_opts.get("no_app_crashes", True))
        if isinstance(mobile_opts, Mapping)
        else True
    )
    no_anr = (
        bool(mobile_opts.get("no_anr", True))
        if isinstance(mobile_opts, Mapping)
        else True
    )
    if no_app_crashes:
        crash_hits: list[dict[str, str]] = []
        crash_excerpts: list[str] = []
        for log in app_logs:
            if log.platform == MobilePlatform.IOS:
                markers: Sequence[str] = _IOS_CRASH_MARKERS
            elif log.platform == MobilePlatform.ANDROID:
                markers = _ANDROID_CRASH_MARKERS
            else:
                markers = (*_ANDROID_CRASH_MARKERS, *_IOS_CRASH_MARKERS)
            matched_marker = _match_app_log_marker(log, markers)
            if matched_marker is not None:
                excerpt = _format_app_log_excerpt(log, redact=True)
                crash_excerpts.append(excerpt)
                crash_hits.append(
                    {
                        "platform": log.platform.value,
                        "level": _redact_mobile_log_text(log.level),
                        "tag": _redact_mobile_log_text(log.tag),
                        "marker": matched_marker,
                        "message": _redact_mobile_log_text(log.message),
                        "timestamp": _redact_mobile_log_text(log.timestamp),
                    }
                )
        if crash_hits:
            preview = "; ".join(crash_excerpts[:3])
            suffix = f" (+{len(crash_excerpts) - 3} more)" if len(crash_excerpts) > 3 else ""
            violations.append(
                InvariantViolation(
                    rule="no_app_crashes",
                    message=(
                        f"Detected {len(crash_hits)} mobile app crash(es): {preview}{suffix}"
                    ),
                    details={
                        "count": len(crash_hits),
                        "logs": crash_hits,
                    },
                )
            )

    # 15. Mobile Android ANR (Application Not Responding)
    if no_anr:
        anr_hits: list[dict[str, str]] = []
        anr_excerpts: list[str] = []
        for log in app_logs:
            if log.platform == MobilePlatform.IOS:
                continue
            matched_marker = _match_app_log_marker(log, _ANDROID_ANR_MARKERS)
            if matched_marker is not None:
                excerpt = _format_app_log_excerpt(log, redact=True)
                anr_excerpts.append(excerpt)
                anr_hits.append(
                    {
                        "platform": log.platform.value,
                        "level": _redact_mobile_log_text(log.level),
                        "tag": _redact_mobile_log_text(log.tag),
                        "marker": matched_marker,
                        "message": _redact_mobile_log_text(log.message),
                        "timestamp": _redact_mobile_log_text(log.timestamp),
                    }
                )
        if anr_hits:
            preview = "; ".join(anr_excerpts[:3])
            suffix = f" (+{len(anr_excerpts) - 3} more)" if len(anr_excerpts) > 3 else ""
            violations.append(
                InvariantViolation(
                    rule="no_anr",
                    message=(
                        f"Detected {len(anr_hits)} mobile ANR event(s): {preview}{suffix}"
                    ),
                    details={
                        "count": len(anr_hits),
                        "logs": anr_hits,
                    },
                )
            )
