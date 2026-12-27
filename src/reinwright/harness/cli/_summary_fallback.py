"""Temporary fallback summary helpers used before ``reinwright.reporter.summary`` exports them."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from reinwright.types import TestEvidence, TestStatus


def _md_escape(text: str) -> str:
    """Escape Markdown control characters (pipes, backticks, HTML brackets, newlines)."""
    cleaned = " ".join(str(text).splitlines()).strip()
    return (
        cleaned.replace("|", "\\|")
        .replace("`", "\\`")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _md_code(text: str) -> str:
    """Render *text* safely as a table-safe Markdown inline code span."""
    cleaned = " ".join(str(text).splitlines()).strip().replace("|", "\\|")
    max_run = 0
    cur_run = 0
    for ch in cleaned:
        if ch == "`":
            cur_run += 1
            if cur_run > max_run:
                max_run = cur_run
        else:
            cur_run = 0
    fence = "`" * (max_run + 1)
    if (
        cleaned.startswith("`")
        or cleaned.endswith("`")
        or (cleaned.startswith(" ") and cleaned.endswith(" ") and cleaned.strip())
    ):
        return f"{fence} {cleaned} {fence}"
    return f"{fence}{cleaned}{fence}"


def _collect_test_violations(ev: TestEvidence) -> list[dict[str, str]]:
    """Collect structured Zero-Trust, A11y, Security, Contract, and error findings for one test."""
    from reinwright.reporter.summary import _dedup_items

    findings: list[dict[str, str]] = []
    ver = ev.verification

    if ver is not None:
        for inv in ver.invariant_violations:
            findings.append(
                {
                    "category": "invariant",
                    "rule": inv.rule,
                    "message": inv.message,
                }
            )
        for res in ver.network_results:
            if not res.passed:
                findings.append(
                    {
                        "category": "network",
                        "rule": res.name,
                        "message": res.message or "Network contract failed",
                    }
                )
        for res in ver.assertion_results:
            if not res.passed:
                findings.append(
                    {
                        "category": res.category or "assertion",
                        "rule": res.name,
                        "message": res.message or "Assertion failed",
                    }
                )

    contracts = _dedup_items(
        ev.contract_violations,
        ver.contract_violations if ver is not None else (),
    )
    for c in contracts:
        prefix = " ".join(p for p in (c.method, c.endpoint) if p).strip()
        msg = f"{prefix}: {c.message}" if prefix else c.message
        findings.append(
            {
                "category": "contract",
                "rule": c.kind,
                "message": msg,
            }
        )

    visuals = _dedup_items(
        ev.visual_diffs,
        ver.visual_diffs if ver is not None else (),
    )
    for v in visuals:
        if not v.passed:
            msg = v.message or f"mismatch {v.mismatch_ratio:.2%} > {v.threshold:.2%}"
            findings.append(
                {
                    "category": "visual",
                    "rule": v.name,
                    "message": msg,
                }
            )

    slas = _dedup_items(
        ev.load_results,
        ver.sla_results if ver is not None else (),
    )
    for s in slas:
        if not s.sla_passed:
            findings.append(
                {
                    "category": "sla",
                    "rule": s.name,
                    "message": "; ".join(s.sla_violations) or "SLA threshold exceeded",
                }
            )

    a11y_reports = _dedup_items(
        ev.a11y_reports,
        ver.a11y_reports if ver is not None else (),
    )
    seen_a11y: set[str] = set()
    for report in a11y_reports:
        for viol in report.violations:
            dedup_key = viol.model_dump_json()
            if dedup_key in seen_a11y:
                continue
            seen_a11y.add(dedup_key)
            loc = f" (`{viol.selector}`)" if viol.selector else ""
            findings.append(
                {
                    "category": "a11y",
                    "rule": viol.rule_id,
                    "message": f"({viol.impact.value}, WCAG {viol.wcag}) {viol.message}{loc}",
                }
            )

    for event in ev.oracle_violations:
        findings.append(
            {
                "category": "oracle_guard",
                "rule": "zero-trust/prohibited-ai-oracle",
                "message": (
                    f"({event.mode}) `{event.entrypoint}` matched `{event.matched_rule}`"
                    + (f" — {event.suggestion}" if event.suggestion else "")
                ),
            }
        )

    sec_reports = _dedup_items(
        ev.security_reports,
        ver.security_reports if ver is not None else (),
    )
    seen_sec: set[str] = set()
    for report in sec_reports:
        for sec in report.findings:
            dedup_key = sec.model_dump_json()
            if dedup_key in seen_sec:
                continue
            seen_sec.add(dedup_key)
            ev_suffix = f" — evidence: `{sec.redacted_evidence}`" if sec.redacted_evidence else ""
            loc_suffix = f" at `{sec.location}`" if sec.location else ""
            findings.append(
                {
                    "category": "security",
                    "rule": sec.rule_id,
                    "message": (
                        f"({sec.severity.value}, {sec.category}) {sec.message}"
                        f"{loc_suffix}{ev_suffix}"
                    ),
                }
            )

    if ev.error_message and (ev.status in (TestStatus.FAILED, TestStatus.ERROR) or not findings):
        first_line = (
            ev.error_message.splitlines()[0] if ev.error_message.splitlines() else ev.error_message
        )
        if not any(first_line in f["message"] for f in findings):
            findings.append(
                {
                    "category": "error",
                    "rule": ev.status.value,
                    "message": first_line,
                }
            )

    return findings


def build_summary_payload(
    evidences: TestEvidence | Sequence[TestEvidence],
    *,
    title: str = "Reinwright Zero-Trust Test Summary",
) -> dict[str, Any]:
    """Build a structured JSON-serializable summary dictionary for *evidences*."""
    from reinwright.reporter.summary import (
        _ev_token_usage,
        _is_zero_trust_violation,
        _normalize_evidences,
    )

    items = _normalize_evidences(evidences)
    total = len(items)
    passed = sum(
        1 for ev in items if ev.status == TestStatus.PASSED and not _is_zero_trust_violation(ev)
    )
    skipped = sum(
        1 for ev in items if ev.status == TestStatus.SKIPPED and not _is_zero_trust_violation(ev)
    )
    errors = sum(1 for ev in items if ev.status == TestStatus.ERROR)
    failed = total - passed - skipped - errors
    zt_violations = sum(1 for ev in items if _is_zero_trust_violation(ev))
    total_duration_ms = sum(max(0.0, ev.duration_ms) for ev in items)
    total_steps = sum(len(ev.steps) for ev in items)
    cache_hits = sum(1 for ev in items for s in ev.steps if s.from_cache)
    healed_steps_list: list[dict[str, Any]] = []
    violations_list: list[dict[str, Any]] = []
    tests_payload: list[dict[str, Any]] = []

    total_tokens = 0
    total_cost_usd = 0.0
    total_a11y_violations = 0
    total_security_findings = 0

    for ev in items:
        tu = _ev_token_usage(ev)
        total_tokens += tu.total_tokens
        total_cost_usd += tu.cost_usd
        ev_cache_hits = sum(1 for s in ev.steps if s.from_cache)
        ev_healed = sum(1 for s in ev.steps if s.healed)
        zt_failed = _is_zero_trust_violation(ev)

        for step in ev.steps:
            if step.healed:
                action_label = step.action.action.value
                if step.action.mark_id is not None:
                    action_label = f"{action_label} (mark #{step.action.mark_id})"
                healed_steps_list.append(
                    {
                        "test_name": ev.test_name,
                        "step_index": step.step_index,
                        "action": action_label,
                        "url": step.url_after or step.url_before,
                        "reason": step.action.reason,
                    }
                )

        ev_findings = _collect_test_violations(ev)
        total_a11y_violations += sum(1 for f in ev_findings if f["category"] == "a11y")
        total_security_findings += sum(1 for f in ev_findings if f["category"] == "security")
        if ev_findings:
            violations_list.append(
                {
                    "test_name": ev.test_name,
                    "findings": ev_findings,
                }
            )

        if ev.status == TestStatus.PASSED and not zt_failed:
            effective_status = "passed"
        elif zt_failed:
            effective_status = "zero_trust_failed"
        else:
            effective_status = ev.status.value

        tests_payload.append(
            {
                "test_name": ev.test_name,
                "status": effective_status,
                "steps": len(ev.steps),
                "cache_hits": ev_cache_hits,
                "healed_steps": ev_healed,
                "total_tokens": tu.total_tokens,
                "cost_usd": round(tu.cost_usd, 6),
                "duration_ms": round(ev.duration_ms, 2),
                "zero_trust_violation": zt_failed,
                "violations": ev_findings,
            }
        )

    all_ok = failed == 0 and errors == 0 and zt_violations == 0
    return {
        "title": title,
        "status": "passed" if all_ok else "failed",
        "summary": {
            "total": total,
            "passed": passed,
            "failed": failed,
            "error": errors,
            "skipped": skipped,
            "duration_ms": round(total_duration_ms, 2),
            "steps": total_steps,
            "cache_hits": cache_hits,
            "healed_steps": len(healed_steps_list),
            "total_tokens": total_tokens,
            "cost_usd": round(total_cost_usd, 6),
            "zero_trust_violations": zt_violations,
            "a11y_violations": total_a11y_violations,
            "security_findings": total_security_findings,
        },
        "healed_steps": healed_steps_list,
        "violations": violations_list,
        "tests": tests_payload,
    }


def format_markdown_summary(
    evidences: TestEvidence | Sequence[TestEvidence],
    *,
    title: str = "Reinwright Zero-Trust Test Summary",
) -> str:
    """Format a PR-comment-ready Markdown summary for Reinwright `TestEvidence` records."""
    from reinwright.reporter.summary import _format_duration

    payload = build_summary_payload(evidences, title=title)
    summary = payload["summary"]
    overall_pass = payload["status"] == "passed"
    status_emoji = "✅" if overall_pass else "❌"
    status_label = "PASS" if overall_pass else "FAIL"

    lines: list[str] = [
        f"## {status_emoji} {_md_escape(title)} — {status_label}",
        "",
    ]

    if summary["total"] == 0:
        lines.append("No test evidence recorded.")
        return "\n".join(lines) + "\n"

    lines.append(
        f"**Status:** `{status_label}` | "
        f"**Tests:** {summary['total']} total "
        f"({summary['passed']} passed, {summary['failed']} failed, "
        f"{summary['error']} error, {summary['skipped']} skipped) | "
        f"**Duration:** {_format_duration(summary['duration_ms'])}"
    )
    lines.append(
        f"**Cache Hits:** {summary['cache_hits']} | "
        f"**Healed Steps (`heal`):** {summary['healed_steps']} | "
        f"**LLM Cost:** {summary['total_tokens']:,} tokens (${summary['cost_usd']:.4f}) | "
        f"**Zero-Trust Violations:** {summary['zero_trust_violations']}"
    )
    lines.extend(
        [
            "",
            "| Test | Status | Steps | Cache / Heal | LLM Cost | Duration | Issues / Violations |",
            "| --- | --- | ---: | --- | --- | ---: | --- |",
        ]
    )

    badge_map = {
        "passed": "✅ PASS",
        "zero_trust_failed": "❌ ZERO-TRUST FAIL",
        "failed": "❌ FAIL",
        "error": "💥 ERROR",
        "skipped": "⏭️ SKIP",
    }

    for test_row in payload["tests"]:
        badge = badge_map.get(test_row["status"], _md_escape(str(test_row["status"]).upper()))
        cache_heal = f"{test_row['cache_hits']} cached / {test_row['healed_steps']} healed"
        cost_cell = f"{test_row['total_tokens']:,} tok (${test_row['cost_usd']:.4f})"
        dur_cell = _format_duration(test_row["duration_ms"])
        test_violations = test_row["violations"]
        if not test_violations:
            issues_cell = "—"
        else:
            labels = [_md_code(f"{v['category']}:{v['rule']}") for v in test_violations[:3]]
            extra = f" (+{len(test_violations) - 3} more)" if len(test_violations) > 3 else ""
            issues_cell = f"{len(test_violations)}: {', '.join(labels)}{extra}"

        lines.append(
            f"| {_md_code(test_row['test_name'])} | {badge} | {test_row['steps']} | "
            f"{cache_heal} | {cost_cell} | {dur_cell} | {issues_cell} |"
        )

    healed_rows = payload["healed_steps"]
    if healed_rows:
        lines.extend(
            [
                "",
                "### Self-Healed Steps",
                "",
                "| Test | Step | Action | URL | Reason |",
                "| --- | ---: | --- | --- | --- |",
            ]
        )
        for h in healed_rows:
            url_cell = _md_code(h["url"]) if h["url"] else "—"
            reason_cell = _md_escape(h["reason"]) if h["reason"] else "—"
            lines.append(
                f"| {_md_code(h['test_name'])} | #{h['step_index']} | "
                f"{_md_code(h['action'])} | {url_cell} | {reason_cell} |"
            )

    violation_groups = payload["violations"]
    if violation_groups:
        lines.extend(
            [
                "",
                "### Zero-Trust, A11y & Security Violations",
                "",
            ]
        )
        for group in violation_groups:
            lines.append(f"- **{_md_code(group['test_name'])}**:")
            for finding in group["findings"]:
                tag = _md_code(f"[{finding['category']}:{finding['rule']}]")
                lines.append(f"  - {tag} {_md_escape(finding['message'])}")

    return "\n".join(lines) + "\n"


def _load_summary_evidences(target: Path) -> list[TestEvidence]:
    from reinwright.harness.xdist_merge import discover_worker_shards, merge_worker_shards
    from reinwright.reporter.merge import merge_evidences
    from reinwright.reporter.summary import load_evidence

    if target.is_dir():
        if discover_worker_shards(target):
            return merge_worker_shards(target)
        if target.name == "workers" and any(target.glob("*.json")):
            return merge_evidences(target)
        unified = target / "evidence.json"
        if unified.is_file():
            return load_evidence(unified)
        return load_evidence(target)
    return load_evidence(target)
