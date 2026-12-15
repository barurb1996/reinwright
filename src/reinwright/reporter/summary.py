"""JSON evidence persistence and CLI terminal summary formatting for Reinwright."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pydantic import TypeAdapter

from reinwright.types import (
    A11yReport,
    LoadTestResult,
    SecurityReport,
    TestEvidence,
    TestStatus,
    TokenUsage,
)

_EVIDENCE_LIST_ADAPTER: TypeAdapter[list[TestEvidence]] = TypeAdapter(list[TestEvidence])
_SENSITIVE_HEADER_KEYWORDS: tuple[str, ...] = (
    "auth",
    "token",
    "secret",
    "api-key",
    "apikey",
    "cookie",
)
_SENSITIVE_STEP_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|credit|card|cvv|ssn)",
    re.IGNORECASE,
)


def _redact_header_map(headers: dict[str, str]) -> dict[str, str]:
    redacted: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.lower()
        if any(kw in lk for kw in _SENSITIVE_HEADER_KEYWORDS):
            redacted[k] = "[REDACTED]"
        else:
            redacted[k] = v
    return redacted


def _sanitize_evidence_for_disk(ev: TestEvidence) -> TestEvidence:
    """Defensively redact sensitive headers and typed credentials before writing JSON."""
    mask_sensitive = ev.metadata.get("mask_sensitive") is not False
    changed = False

    new_network = []
    for rec in ev.network:
        req_h = _redact_header_map(rec.request_headers)
        resp_h = _redact_header_map(rec.response_headers)
        if req_h != rec.request_headers or resp_h != rec.response_headers:
            changed = True
            new_network.append(
                rec.model_copy(update={"request_headers": req_h, "response_headers": resp_h})
            )
        else:
            new_network.append(rec)

    new_steps = []
    for step in ev.steps:
        if (
            mask_sensitive
            and step.action.text
            and step.action.text != "[REDACTED]"
            and _SENSITIVE_STEP_RE.search(
                f"{step.outcome.target_description} {step.action.reason} {step.goal}"
            )
        ):
            changed = True
            new_steps.append(
                step.model_copy(
                    update={"action": step.action.model_copy(update={"text": "[REDACTED]"})}
                )
            )
        else:
            new_steps.append(step)

    if not changed:
        return ev
    return ev.model_copy(update={"network": new_network, "steps": new_steps})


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


def _dedup_items(primary: Sequence[Any], secondary: Sequence[Any]) -> list[Any]:
    seen: set[str] = set()
    merged: list[Any] = []
    for item in (*primary, *secondary):
        key = item.model_dump_json() if hasattr(item, "model_dump_json") else repr(item)
        if key not in seen:
            seen.add(key)
            merged.append(item)
    return merged


def _ev_token_usage(ev: TestEvidence) -> TokenUsage:
    if ev.token_usage is not None:
        return ev.token_usage
    prompt = 0
    completion = 0
    total = 0
    cost = 0.0
    for item in (*ev.steps, *ev.extractions):
        tu = item.token_usage
        if tu is None:
            continue
        prompt += tu.prompt_tokens
        completion += tu.completion_tokens
        total += tu.total_tokens or (tu.prompt_tokens + tu.completion_tokens)
        cost += tu.cost_usd
    return TokenUsage(
        prompt_tokens=prompt,
        completion_tokens=completion,
        total_tokens=total,
        cost_usd=cost,
    )


def save_evidence(
    evidence: TestEvidence | Sequence[TestEvidence],
    path: str | Path,
) -> Path:
    """Serialize one or more `TestEvidence` records to indented JSON.

    Creates parent directories if they do not exist and returns the resolved path.
    """
    items = [_sanitize_evidence_for_disk(ev) for ev in _normalize_evidences(evidence)]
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
    raise ValueError(f"Unsupported evidence JSON root in {file_path}: expected object or array.")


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
    skipped = sum(1 for ev in items if ev.status == TestStatus.SKIPPED)
    zt_violations = sum(1 for ev in items if _is_zero_trust_violation(ev))
    total_steps = sum(len(ev.steps) for ev in items)
    total_network = sum(len(ev.network) for ev in items)
    total_duration_ms = sum(ev.duration_ms for ev in items)

    usages = [_ev_token_usage(ev) for ev in items]
    total_tokens = sum(u.total_tokens for u in usages)
    total_cost_usd = sum(u.cost_usd for u in usages)
    cache_hits = sum(1 for ev in items for s in ev.steps if s.from_cache)
    healed_steps = sum(1 for ev in items for s in ev.steps if s.healed)

    a11y_reports: list[A11yReport] = []
    sec_reports: list[SecurityReport] = []
    sla_results: list[LoadTestResult] = []
    for ev in items:
        a11y_reports.extend(
            _dedup_items(
                ev.a11y_reports,
                ev.verification.a11y_reports if ev.verification is not None else (),
            )
        )
        sec_reports.extend(
            _dedup_items(
                ev.security_reports,
                ev.verification.security_reports if ev.verification is not None else (),
            )
        )
        sla_results.extend(
            _dedup_items(
                ev.load_results,
                ev.verification.sla_results if ev.verification is not None else (),
            )
        )

    skipped_part = f" | {skipped} skipped" if skipped > 0 else ""
    lines: list[str] = [
        "=" * 72,
        "Reinwright Zero-Trust Evidence Summary (AI Drives, Human Judges)",
        "=" * 72,
        (
            f"Tests: {total} total | {passed} passed | {failed} failed | {errors} error"
            f"{skipped_part} | Zero-Trust violations: {zt_violations}"
        ),
        (
            f"Activity: {total_steps} AI steps | {total_network} network calls"
            f" | Duration: {_format_duration(total_duration_ms)}"
        ),
    ]

    if total_tokens > 0 or total_cost_usd > 0 or cache_hits > 0 or healed_steps > 0:
        lines.append(
            f"LLM Cost: {total_tokens} tokens (${total_cost_usd:.4f})"
            f" | Cache hits: {cache_hits} | Healed: {healed_steps}"
        )

    if a11y_reports or sec_reports:
        a11y_violations = sum(len(r.violations) for r in a11y_reports)
        sec_findings = sum(len(r.findings) for r in sec_reports)
        lines.append(
            f"Audits: A11y {len(a11y_reports)} audit(s) ({a11y_violations} violation(s))"
            f" | Security {len(sec_reports)} audit(s) ({sec_findings} finding(s))"
        )

    if sla_results:
        sla_passed = sum(1 for r in sla_results if r.sla_passed)
        max_p95 = max((r.p95_ms for r in sla_results), default=0.0)
        lines.append(
            f"SLA / Load: {sla_passed}/{len(sla_results)} passed | Peak p95: {max_p95:.1f}ms"
        )

    lines.append("-" * 72)

    for ev in items:
        zt_failed = _is_zero_trust_violation(ev)
        if ev.status == TestStatus.PASSED and not zt_failed:
            badge = "PASS"
        elif zt_failed:
            badge = "ZERO-TRUST FAIL"
        elif ev.status == TestStatus.SKIPPED:
            badge = "SKIP"
        elif ev.status == TestStatus.ERROR:
            badge = "ERROR"
        else:
            badge = "FAIL"

        inv_count = len(ev.verification.invariant_violations) if ev.verification is not None else 0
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
