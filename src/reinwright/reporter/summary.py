"""JSON evidence persistence and CLI terminal summary formatting for Reinwright."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

from pydantic import TypeAdapter

from reinwright.reporter.sections import (
    _DEFAULT_JPEG_QUALITY,
    _DEFAULT_MAX_WIDTH,
    _apply_screenshot_mode,
    _maybe_compress_b64,
    _redact_inline_secrets,
)
from reinwright.types import (
    A11yReport,
    LoadTestResult,
    MobileA11yReport,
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


def _redact_nested_strings(value: Any) -> Any:
    """Recursively redact inline secrets in nested string/list/dict values."""
    if isinstance(value, str):
        return _redact_inline_secrets(value)
    if isinstance(value, list):
        return [_redact_nested_strings(item) for item in value]
    if isinstance(value, tuple):
        return [_redact_nested_strings(item) for item in value]
    if isinstance(value, dict):
        return {k: _redact_nested_strings(v) for k, v in value.items()}
    return value


def _redact_header_map(headers: dict[str, str]) -> dict[str, str]:
    redacted: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.lower()
        if any(kw in lk for kw in _SENSITIVE_HEADER_KEYWORDS):
            redacted[k] = "[REDACTED]"
        else:
            redacted[k] = v
    return redacted


def _sanitize_evidence_for_disk(
    ev: TestEvidence,
    *,
    compress_screenshots: bool | Literal["auto"] = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
    screenshot_mode: Literal["all", "on-failure", "none", "off", "external"] = "all",
) -> TestEvidence:
    """Redact sensitive data, deduplicate & compress screenshots before writing JSON."""
    working = _apply_screenshot_mode(ev, screenshot_mode)
    mask_sensitive = working.metadata.get("mask_sensitive") is not False
    keep_raw_screenshots = working.metadata.get("keep_raw_screenshots") is True
    changed = working is not ev

    new_network = []
    for rec in working.network:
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
    for step in working.steps:
        step_updates: dict[str, Any] = {}
        if (
            mask_sensitive
            and step.action.text
            and step.action.text != "[REDACTED]"
            and _SENSITIVE_STEP_RE.search(
                f"{step.outcome.target_description} {step.action.reason} {step.goal}"
            )
        ):
            step_updates["action"] = step.action.model_copy(update={"text": "[REDACTED]"})

        ann_b64 = step.annotated_screenshot_b64
        raw_b64 = step.screenshot_b64
        outcome_b64 = step.outcome.screenshot_b64

        # Deduplicate screenshots: drop raw & outcome duplicates when annotated exists
        if ann_b64 and not keep_raw_screenshots:
            raw_b64 = None
            outcome_b64 = None

        if ann_b64:
            ann_b64 = _maybe_compress_b64(
                ann_b64,
                compress_screenshots=compress_screenshots,
                jpeg_quality=jpeg_quality,
                max_width=max_width,
            )
        if raw_b64:
            raw_b64 = _maybe_compress_b64(
                raw_b64,
                compress_screenshots=compress_screenshots,
                jpeg_quality=jpeg_quality,
                max_width=max_width,
            )
        if outcome_b64:
            outcome_b64 = _maybe_compress_b64(
                outcome_b64,
                compress_screenshots=compress_screenshots,
                jpeg_quality=jpeg_quality,
                max_width=max_width,
            )

        if ann_b64 != step.annotated_screenshot_b64:
            step_updates["annotated_screenshot_b64"] = ann_b64
        if raw_b64 != step.screenshot_b64:
            step_updates["screenshot_b64"] = raw_b64
        if outcome_b64 != step.outcome.screenshot_b64:
            step_updates["outcome"] = step.outcome.model_copy(
                update={"screenshot_b64": outcome_b64}
            )

        if step_updates:
            changed = True
            new_steps.append(step.model_copy(update=step_updates))
        else:
            new_steps.append(step)

    new_visual_diffs = []
    diffs_changed = False
    for diff in working.visual_diffs:
        if diff.diff_image_b64:
            comp_diff = _maybe_compress_b64(
                diff.diff_image_b64,
                compress_screenshots=compress_screenshots,
                jpeg_quality=jpeg_quality,
                max_width=max_width,
            )
            if comp_diff != diff.diff_image_b64:
                diffs_changed = True
                new_visual_diffs.append(diff.model_copy(update={"diff_image_b64": comp_diff}))
                continue
        new_visual_diffs.append(diff)

    new_verification = working.verification
    if working.verification is not None:
        ver_updates: dict[str, Any] = {}
        if working.verification.visual_diffs:
            ver_diffs = []
            ver_diffs_changed = False
            for diff in working.verification.visual_diffs:
                if diff.diff_image_b64:
                    comp_diff = _maybe_compress_b64(
                        diff.diff_image_b64,
                        compress_screenshots=compress_screenshots,
                        jpeg_quality=jpeg_quality,
                        max_width=max_width,
                    )
                    if comp_diff != diff.diff_image_b64:
                        ver_diffs_changed = True
                        ver_diffs.append(diff.model_copy(update={"diff_image_b64": comp_diff}))
                        continue
                ver_diffs.append(diff)
            if ver_diffs_changed:
                ver_updates["visual_diffs"] = ver_diffs

        if mask_sensitive and working.verification.invariant_violations:
            ver_invs = []
            ver_invs_changed = False
            for inv in working.verification.invariant_violations:
                red_msg = _redact_inline_secrets(inv.message)
                red_details = _redact_nested_strings(inv.details) if inv.details else inv.details
                if red_msg != inv.message or red_details != inv.details:
                    ver_invs_changed = True
                    ver_invs.append(
                        inv.model_copy(update={"message": red_msg, "details": red_details})
                    )
                else:
                    ver_invs.append(inv)
            if ver_invs_changed:
                ver_updates["invariant_violations"] = ver_invs

        if ver_updates:
            changed = True
            new_verification = working.verification.model_copy(update=ver_updates)

    if diffs_changed:
        changed = True

    new_error_message = working.error_message
    if mask_sensitive and working.error_message:
        red_err = _redact_inline_secrets(working.error_message)
        if red_err != working.error_message:
            changed = True
            new_error_message = red_err

    new_app_logs = []
    app_logs_changed = False
    for log in working.app_logs:
        red_msg = _redact_inline_secrets(log.message) if mask_sensitive else log.message
        red_tag = _redact_inline_secrets(log.tag) if mask_sensitive else log.tag
        if red_msg != log.message or red_tag != log.tag:
            app_logs_changed = True
            new_app_logs.append(log.model_copy(update={"message": red_msg, "tag": red_tag}))
        else:
            new_app_logs.append(log)

    new_oracle_violations = []
    oracle_changed = False
    for event in working.oracle_violations:
        red_excerpt = (
            _redact_inline_secrets(event.prompt_excerpt) if mask_sensitive else event.prompt_excerpt
        )
        if red_excerpt != event.prompt_excerpt:
            oracle_changed = True
            new_oracle_violations.append(event.model_copy(update={"prompt_excerpt": red_excerpt}))
        else:
            new_oracle_violations.append(event)

    if app_logs_changed or oracle_changed:
        changed = True

    if not changed:
        return working
    ev_updates: dict[str, Any] = {
        "network": new_network,
        "steps": new_steps,
    }
    if diffs_changed:
        ev_updates["visual_diffs"] = new_visual_diffs
    if new_verification is not working.verification:
        ev_updates["verification"] = new_verification
    if new_error_message != working.error_message:
        ev_updates["error_message"] = new_error_message
    if app_logs_changed:
        ev_updates["app_logs"] = new_app_logs
    if oracle_changed:
        ev_updates["oracle_violations"] = new_oracle_violations
    return working.model_copy(update=ev_updates)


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
    cache_creation = 0
    cache_read = 0
    for item in (*ev.steps, *ev.extractions):
        tu = item.token_usage
        if tu is None:
            continue
        prompt += tu.prompt_tokens
        completion += tu.completion_tokens
        total += tu.total_tokens or (tu.prompt_tokens + tu.completion_tokens)
        cost += tu.cost_usd
        cache_creation += tu.cache_creation_tokens
        cache_read += tu.cache_read_tokens
    return TokenUsage(
        prompt_tokens=prompt,
        completion_tokens=completion,
        total_tokens=total,
        cost_usd=cost,
        cache_creation_tokens=cache_creation,
        cache_read_tokens=cache_read,
    )


def save_evidence(
    evidence: TestEvidence | Sequence[TestEvidence],
    path: str | Path,
    *,
    compress_screenshots: bool | Literal["auto"] = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
    screenshot_mode: Literal["all", "on-failure", "none", "off", "external"] = "all",
) -> Path:
    """Serialize one or more `TestEvidence` records to indented JSON.

    Creates parent directories if they do not exist and returns the resolved path.
    """
    items = [
        _sanitize_evidence_for_disk(
            ev,
            compress_screenshots=compress_screenshots,
            jpeg_quality=jpeg_quality,
            max_width=max_width,
            screenshot_mode=screenshot_mode,
        )
        for ev in _normalize_evidences(evidence)
    ]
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
    total_cache_creation = sum(u.cache_creation_tokens for u in usages)
    total_cache_read = sum(u.cache_read_tokens for u in usages)
    cache_hits = sum(1 for ev in items for s in ev.steps if s.from_cache)
    healed_steps = sum(1 for ev in items for s in ev.steps if s.healed)

    a11y_reports: list[A11yReport] = []
    mobile_a11y_reports: list[MobileA11yReport] = []
    sec_reports: list[SecurityReport] = []
    sla_results: list[LoadTestResult] = []
    for ev in items:
        a11y_reports.extend(
            _dedup_items(
                ev.a11y_reports,
                ev.verification.a11y_reports if ev.verification is not None else (),
            )
        )
        mobile_a11y_reports.extend(
            _dedup_items(
                ev.mobile_a11y_reports,
                ev.verification.mobile_a11y_reports if ev.verification is not None else (),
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

    if (
        total_tokens > 0
        or total_cost_usd > 0
        or total_cache_creation > 0
        or total_cache_read > 0
        or cache_hits > 0
        or healed_steps > 0
    ):
        prompt_cache_part = ""
        if total_cache_creation > 0 or total_cache_read > 0:
            prompt_cache_part = (
                f" | Prompt cache: {total_cache_read} read / {total_cache_creation} created"
            )
        lines.append(
            f"LLM Cost: {total_tokens} tokens (${total_cost_usd:.4f})"
            f"{prompt_cache_part}"
            f" | Cache hits: {cache_hits} | Healed: {healed_steps}"
        )

    if a11y_reports or mobile_a11y_reports or sec_reports:
        a11y_violations = sum(len(r.violations) for r in a11y_reports)
        mobile_a11y_violations = sum(len(r.violations) for r in mobile_a11y_reports)
        sec_findings = sum(len(r.findings) for r in sec_reports)
        mobile_part = (
            f" | Mobile A11y {len(mobile_a11y_reports)} audit(s) ({mobile_a11y_violations} violation(s))"
            if mobile_a11y_reports
            else ""
        )
        lines.append(
            f"Audits: A11y {len(a11y_reports)} audit(s) ({a11y_violations} violation(s))"
            f"{mobile_part}"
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
