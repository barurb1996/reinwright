"""Web Vitals performance budget invariant checks."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from reinwright.harness.invariants._common import _maybe_redact
from reinwright.types import (
    InvariantConfig,
    InvariantViolation,
    WebVitalsReport,
)


def check_web_vitals_invariants(
    invariants: InvariantConfig,
    web_vitals: Sequence[WebVitalsReport],
    violations: list[InvariantViolation],
) -> None:
    """Evaluate Web Vitals threshold budgets (LCP, CLS, TTFB, transfer size)."""
    checks = (
        ("max_lcp_ms", "lcp_ms", invariants.max_lcp_ms, "ms"),
        ("max_cls", "cls", invariants.max_cls, ""),
        ("max_ttfb_ms", "ttfb_ms", invariants.max_ttfb_ms, "ms"),
        ("max_transfer_kb", "transfer_kb", invariants.max_transfer_kb, "KB"),
    )
    active_checks = [(r, f, t, u) for r, f, t, u in checks if t is not None]
    if not active_checks:
        return
    if not web_vitals:
        names = ", ".join(rule_name for rule_name, _, _, _ in active_checks)
        violations.append(
            InvariantViolation(
                rule="missing_telemetry:web_vitals",
                message=(
                    f"Web Vitals budget(s) configured ({names}) but zero WebVitalsReport "
                    "entries were collected (fail-closed)."
                ),
                details={"budgets": [rule_name for rule_name, _, _, _ in active_checks]},
            )
        )
        return
    for rule_name, field_name, threshold, unit in active_checks:
        breaches: list[dict[str, Any]] = []
        for report in web_vitals:
            val = getattr(report, field_name, None)
            if val is not None and val > threshold:
                breaches.append(
                    {
                        "url": _maybe_redact(
                            report.url,
                            redact=bool(invariants.no_secret_leaks),
                        ),
                        field_name: val,
                    }
                )
        if breaches:
            first_val = breaches[0][field_name]
            violations.append(
                InvariantViolation(
                    rule=rule_name,
                    message=(
                        f"Web Vitals {field_name}={first_val:.3f}{unit} exceeded "
                        f"{rule_name}={threshold}{unit}"
                    ),
                    details={"threshold": threshold, "breaches": breaches},
                )
            )
