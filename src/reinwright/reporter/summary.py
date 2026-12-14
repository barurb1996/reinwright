"""JSON evidence persistence and CLI terminal summary formatting for Reinwright."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

from pydantic import TypeAdapter

from reinwright.types import TestEvidence, TestStatus

_EVIDENCE_LIST_ADAPTER: TypeAdapter[list[TestEvidence]] = TypeAdapter(list[TestEvidence])


def _normalize_evidences(
    evidences: TestEvidence | Sequence[TestEvidence],
) -> list[TestEvidence]:
    if isinstance(evidences, TestEvidence):
        return [evidences]
    return list(evidences)


def _format_duration(duration_ms: float) -> str:
    if duration_ms < 1000.0:
        return f"{duration_ms:.0f}ms"
    seconds = duration_ms / 1000.0
    if seconds < 60.0:
        return f"{seconds:.2f}s"
    minutes, rem = divmod(seconds, 60.0)
    return f"{int(minutes)}m {rem:.1f}s"


def _is_zero_trust_violation(ev: TestEvidence) -> bool:
    if ev.verification is None:
        return False
    return not ev.verification.passed


def save_evidence(
    evidence: TestEvidence | Sequence[TestEvidence],
    path: str | Path,
) -> Path:
    """Serialize one or more `TestEvidence` records to indented JSON.

    Creates parent directories if they do not exist and returns the resolved path.
    """
    items = _normalize_evidences(evidence)
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = _EVIDENCE_LIST_ADAPTER.dump_json(items, indent=2)
    out_path.write_bytes(payload)
    return out_path.resolve()


def _load_single_json_file(file_path: Path) -> list[TestEvidence]:
    raw_text = file_path.read_text(encoding="utf-8")
    data = json.loads(raw_text)
    if isinstance(data, list):
        return _EVIDENCE_LIST_ADAPTER.validate_python(data)
    if isinstance(data, dict):
        if "evidences" in data and isinstance(data["evidences"], list):
            return _EVIDENCE_LIST_ADAPTER.validate_python(data["evidences"])
        if "tests" in data and isinstance(data["tests"], list):
            return _EVIDENCE_LIST_ADAPTER.validate_python(data["tests"])
        return [TestEvidence.model_validate(data)]
    raise ValueError(
        f"Unsupported evidence JSON root in {file_path}: expected object or array."
    )


def load_evidence(path: str | Path) -> list[TestEvidence]:
    """Load `TestEvidence` records from a JSON file or directory of JSON files.

    Accepts:
    - A single `TestEvidence` JSON object file
    - A JSON array of `TestEvidence` objects
    - A directory containing `*.json` evidence files
    """
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Evidence path does not exist: {target}")

    if target.is_dir():
        collected: list[TestEvidence] = []
        for json_file in sorted(target.glob("*.json")):
            collected.extend(_load_single_json_file(json_file))
        return collected

    return _load_single_json_file(target)


def format_terminal_summary(
    evidences: TestEvidence | Sequence[TestEvidence],
    *,
    report_path: str | Path | None = None,
) -> str:
    """Format a concise, readable terminal summary for pytest and CLI output."""
    items = _normalize_evidences(evidences)
    if not items:
        lines = [
            "Reinwright Evidence Summary (AI Drives, Human Judges)",
            "  No test evidence recorded.",
        ]
        if report_path is not None:
            lines.append(f"  HTML Report: {Path(report_path).resolve()}")
        return "\n".join(lines)

    total = len(items)
    passed = sum(1 for ev in items if ev.status == TestStatus.PASSED)
    failed = sum(1 for ev in items if ev.status == TestStatus.FAILED)
    errors = sum(1 for ev in items if ev.status == TestStatus.ERROR)
    zt_violations = sum(1 for ev in items if _is_zero_trust_violation(ev))
    total_steps = sum(len(ev.steps) for ev in items)
    total_network = sum(len(ev.network) for ev in items)
    total_duration_ms = sum(ev.duration_ms for ev in items)

    lines: list[str] = [
        "=" * 72,
        "Reinwright Zero-Trust Evidence Summary (AI Drives, Human Judges)",
        "=" * 72,
        (
            f"Tests: {total} total | {passed} passed | {failed} failed | {errors} error"
            f" | Zero-Trust violations: {zt_violations}"
        ),
        (
            f"Activity: {total_steps} AI steps | {total_network} network calls"
            f" | Duration: {_format_duration(total_duration_ms)}"
        ),
        "-" * 72,
    ]

    for ev in items:
        zt_failed = _is_zero_trust_violation(ev)
        if ev.status == TestStatus.PASSED and not zt_failed:
            badge = "PASS"
        elif zt_failed:
            badge = "ZERO-TRUST FAIL"
        elif ev.status == TestStatus.ERROR:
            badge = "ERROR"
        else:
            badge = "FAIL"

        inv_count = (
            len(ev.verification.invariant_violations) if ev.verification is not None else 0
        )
        checks_total = 0
        checks_passed = 0
        if ev.verification is not None:
            all_checks = [
                *ev.verification.network_results,
                *ev.verification.assertion_results,
            ]
            checks_total = len(all_checks)
            checks_passed = sum(1 for c in all_checks if c.passed)

        lines.append(
            f"[{badge}] {ev.test_name}"
            f"  (steps={len(ev.steps)}, checks={checks_passed}/{checks_total},"
            f" net={len(ev.network)}, invariants_broken={inv_count},"
            f" {_format_duration(ev.duration_ms)})"
        )

        failure_lines: list[str] = []
        if ev.verification is not None:
            failure_lines.extend(ev.verification.all_failures)
        if ev.error_message and ev.error_message not in failure_lines:
            failure_lines.append(ev.error_message)

        for failure in failure_lines:
            first_line = failure.splitlines()[0] if failure.splitlines() else failure
            lines.append(f"    -> {first_line}")

    lines.append("-" * 72)
    if report_path is not None:
        resolved = Path(report_path).resolve()
        lines.append(f"HTML Evidence Report: {resolved}")
        lines.append(f"Open in browser:      {resolved.as_uri()}")

    return "\n".join(lines)
