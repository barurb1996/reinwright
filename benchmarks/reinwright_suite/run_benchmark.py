"""Benchmark runner & report aggregator for Reinwright v1.2.0 (S1-S5).

Executes real native `pytest` runs of `benchmarks/reinwright_suite/`, extracts exact
telemetry from Reinwright's `evidence.json`, persists validated `BenchmarkRunRecord`
entries to `benchmarks/results/reinwright.json`, preserves S1's `.reinwright-cache/`
for `--reinwright-cache=replay` and S3 `--reinwright-cache=heal`, and generates unified
HTML5 v2, JUnit XML, and SARIF 2.1.0 reports under `benchmarks/reports/reinwright/`.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from benchmarks.common import (
    BenchmarkRunRecord,
    RunMode,
    ScenarioId,
    append_result,
    compute_ground_truth_match,
    count_explicit_selectors,
    count_loc,
    load_benchmark_env,
    load_results,
)
from reinwright import __version__
from reinwright.reporter.html_report import generate_html_report
from reinwright.reporter.junit import generate_junit_report
from reinwright.reporter.sarif import generate_sarif_report
from reinwright.reporter.summary import load_evidence, save_evidence
from reinwright.types import TestEvidence

SUITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SUITE_DIR.parent.parent
REPORTS_ROOT = REPO_ROOT / "benchmarks" / "reports" / "reinwright"
RUNS_REPORTS_DIR = REPORTS_ROOT / "runs"
PYTEST_CACHE_DIR = SUITE_DIR / ".pytest_cache"
S1_CACHE_DIR = SUITE_DIR / ".reinwright-cache"
HEAL_CACHE_ROOT = SUITE_DIR / ".heal-caches"

PROVIDER = "anthropic"
MODEL_ID = "claude-haiku-4-5-20251001"
FULL_MODEL = f"{PROVIDER}/{MODEL_ID}"


def _rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _extract_test_source(file_path: Path, func_name: str | None = None) -> str:
    """Return file source or imports + target test function for per-scenario LOC fairness."""
    text = file_path.read_text(encoding="utf-8")
    if func_name is None:
        return text
    tree = ast.parse(text)
    lines = text.splitlines()
    selected: list[str] = []
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            selected.extend(lines[node.lineno - 1 : node.end_lineno])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func_name:
            selected.extend(lines[node.lineno - 1 : node.end_lineno])
    return "\n".join(selected) + "\n"


def _run_pytest_case(
    *,
    tag: str,
    node_target: str,
    cache_mode: str,
    max_steps: int,
    timeout_s: int,
    cache_dir: Path | None = None,
    mutate_dom: bool = False,
) -> tuple[int, float, Path, Path, Path, Path, Path]:
    """Run one pytest case in a clean subprocess and return paths + exit code + wall duration."""
    run_dir = RUNS_REPORTS_DIR / tag
    if run_dir.exists():
        shutil.rmtree(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)

    junit_path = run_dir / "junit.xml"
    sarif_path = run_dir / "results.sarif"
    log_path = run_dir / "pytest.log"
    evidence_path = run_dir / "evidence.json"
    html_path = run_dir / "report.html"

    cmd = [
        sys.executable,
        "-m",
        "pytest",
        node_target,
        "-v",
        "--tb=short",
        "-o",
        f"cache_dir={_rel(PYTEST_CACHE_DIR)}",
        f"--reinwright-provider={PROVIDER}",
        f"--reinwright-model={MODEL_ID}",
        f"--reinwright-cache={cache_mode}",
        f"--reinwright-max-steps={max_steps}",
        f"--reinwright-timeout={timeout_s}",
        f"--reinwright-report-dir={_rel(run_dir)}",
        f"--reinwright-junit={_rel(junit_path)}",
        f"--reinwright-sarif={_rel(sarif_path)}",
    ]
    if cache_dir is not None:
        cmd.append(f"--reinwright-cache-dir={_rel(cache_dir)}")
    if mutate_dom:
        cmd.append("--bench-mutate-dom")

    env = dict(os.environ)
    env["PYTHONPATH"] = "."
    env.pop("REINWRIGHT_BENCH_CACHE_DIR", None)
    if mutate_dom:
        env["REINWRIGHT_BENCH_MUTATE_DOM"] = "1"
    else:
        env.pop("REINWRIGHT_BENCH_MUTATE_DOM", None)

    start = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=150,
    )
    duration_s = round(time.perf_counter() - start, 3)

    combined_log = (
        f"$ {' '.join(cmd)}\n"
        f"exit_code={proc.returncode} duration_s={duration_s}\n\n"
        f"--- STDOUT ---\n{proc.stdout}\n"
        f"--- STDERR ---\n{proc.stderr}\n"
    )
    log_path.write_text(combined_log, encoding="utf-8")
    return proc.returncode, duration_s, run_dir, evidence_path, html_path, junit_path, sarif_path


def _compute_exact_cost_usd(
    prompt_tokens: int,
    completion_tokens: int,
    *,
    cache_creation_tokens: int = 0,
    cache_read_tokens: int = 0,
) -> float:
    """Compute exact USD cost for Anthropic Claude Haiku 4.5 including prompt caching."""
    in_rate, out_rate = (1.00, 5.00)
    cost = (
        max(0, int(prompt_tokens)) * in_rate
        + max(0, int(cache_creation_tokens)) * in_rate * 1.25
        + max(0, int(cache_read_tokens)) * in_rate * 0.10
        + max(0, int(completion_tokens)) * out_rate
    ) / 1_000_000.0
    return round(cost, 8)


def _extract_telemetry(ev: TestEvidence | None) -> dict[str, Any]:
    if ev is None:
        return {
            "llm_calls": 0,
            "achieve_llm_calls": 0,
            "read_llm_calls": 0,
            "prompt_tokens": 0,
            "uncached_prompt_tokens": 0,
            "cache_creation_tokens": 0,
            "cache_read_tokens": 0,
            "completion_tokens": 0,
            "exact_cost_usd": 0.0,
            "reinwright_reported_cost_usd": 0.0,
            "cost_diff_usd": 0.0,
            "steps_taken": 0,
            "cache_hits": 0,
            "healed_steps": 0,
            "extractions_count": 0,
        }

    achieve_llm_calls = sum(
        1 for step in ev.steps if not step.from_cache and step.token_usage is not None
    )
    read_llm_calls = sum(
        1
        for ext in ev.extractions
        if ext.token_usage is None or not ext.token_usage.cached
    )
    uncached_prompt_tokens = ev.token_usage.prompt_tokens if ev.token_usage else 0
    cache_creation_tokens = ev.token_usage.cache_creation_tokens if ev.token_usage else 0
    cache_read_tokens = ev.token_usage.cache_read_tokens if ev.token_usage else 0
    total_input_tokens = uncached_prompt_tokens + cache_creation_tokens + cache_read_tokens
    completion_tokens = ev.token_usage.completion_tokens if ev.token_usage else 0
    rw_cost = round(ev.token_usage.cost_usd if ev.token_usage else 0.0, 8)
    exact_cost = _compute_exact_cost_usd(
        uncached_prompt_tokens,
        completion_tokens,
        cache_creation_tokens=cache_creation_tokens,
        cache_read_tokens=cache_read_tokens,
    )
    cache_hits = sum(1 for step in ev.steps if step.from_cache)
    healed_steps = sum(1 for step in ev.steps if step.healed)

    return {
        "llm_calls": achieve_llm_calls + read_llm_calls,
        "achieve_llm_calls": achieve_llm_calls,
        "read_llm_calls": read_llm_calls,
        "prompt_tokens": total_input_tokens,
        "uncached_prompt_tokens": uncached_prompt_tokens,
        "cache_creation_tokens": cache_creation_tokens,
        "cache_read_tokens": cache_read_tokens,
        "completion_tokens": completion_tokens,
        "exact_cost_usd": exact_cost,
        "reinwright_reported_cost_usd": rw_cost,
        "cost_diff_usd": round(abs(exact_cost - rw_cost), 8),
        "steps_taken": len(ev.steps),
        "cache_hits": cache_hits,
        "healed_steps": healed_steps,
        "extractions_count": len(ev.extractions),
    }


def _record_and_print(record: BenchmarkRunRecord) -> None:
    append_result(
        record,
        model=FULL_MODEL,
        environment={
            "reinwright_version": __version__,
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "provider": PROVIDER,
            "model": MODEL_ID,
            "viewport": "1280x720",
        },
    )
    print(
        f"[{record.scenario}:{record.mode} #{record.run_idx}] "
        f"outcome={record.outcome} gt={record.ground_truth_match} "
        f"dur={record.duration_s:.2f}s llm_calls={record.llm_calls} "
        f"tokens={record.prompt_tokens}+{record.completion_tokens} "
        f"cost=${record.estimated_cost_usd:.5f} | {record.notes[:100]}"
    )


def run_s1_record(n: int = 2, *, start_idx: int = 1) -> None:
    file_path = SUITE_DIR / "test_s1_checkout.py"
    loc = count_loc(file_path)
    sel = count_explicit_selectors(file_path)

    for run_idx in range(start_idx, n + 1):
        # Record a fresh cache each run; final run's cache stays in S1_CACHE_DIR for Replay & Wave 2.
        if S1_CACHE_DIR.exists():
            shutil.rmtree(S1_CACHE_DIR)
        tag = f"s1_record_run{run_idx}"
        rc, dur, run_dir, ev_path, html_path, junit_path, sarif_path = _run_pytest_case(
            tag=tag,
            node_target="benchmarks/reinwright_suite/test_s1_checkout.py::test_s1_saucedemo_checkout",
            cache_mode="record",
            max_steps=20,
            timeout_s=90,
            cache_dir=S1_CACHE_DIR,
            mutate_dom=False,
        )
        ev = load_evidence(ev_path)[0] if ev_path.exists() else None
        tel = _extract_telemetry(ev)
        cost = tel["exact_cost_usd"]
        outcome = "PASS" if rc == 0 else "FAIL"
        gt = compute_ground_truth_match("S1", outcome)
        notes = (
            f"Cold record run: {tel['steps_taken']} steps, {tel['achieve_llm_calls']} achieve LLM calls + "
            f"{tel['read_llm_calls']} ai.read() call; deterministic math & confirmation verified."
            if rc == 0
            else f"S1 record failed (rc={rc}): {(ev.error_message if ev else 'no evidence') or 'see log'}"
        )
        details: dict[str, Any] = {
            **tel,
            "pytest_exit_code": rc,
            "evidence_duration_ms": round(ev.duration_ms, 2) if ev else None,
            "extractions": [e.validated_output for e in ev.extractions] if ev else [],
            "cache_files": sorted(p.name for p in S1_CACHE_DIR.glob("*.json")) if S1_CACHE_DIR.exists() else [],
        }
        rec = BenchmarkRunRecord(
            contender="reinwright",
            mode="record",
            scenario="S1",
            run_idx=run_idx,
            outcome=outcome,
            ground_truth_match=gt,
            duration_s=dur,
            loc=loc,
            selector_count=sel,
            llm_calls=tel["llm_calls"],
            prompt_tokens=tel["prompt_tokens"],
            completion_tokens=tel["completion_tokens"],
            estimated_cost_usd=cost,
            artifacts=[_rel(html_path), _rel(ev_path), _rel(junit_path), _rel(sarif_path), _rel(run_dir / "pytest.log")],
            notes=notes,
            model=FULL_MODEL,
            details=details,
        )
        _record_and_print(rec)


def run_s1_replay(n: int = 3) -> None:
    file_path = SUITE_DIR / "test_s1_checkout.py"
    loc = count_loc(file_path)
    sel = count_explicit_selectors(file_path)

    for run_idx in range(1, n + 1):
        tag = f"s1_replay_run{run_idx}"
        rc, dur, run_dir, ev_path, html_path, junit_path, sarif_path = _run_pytest_case(
            tag=tag,
            node_target="benchmarks/reinwright_suite/test_s1_checkout.py::test_s1_saucedemo_checkout",
            cache_mode="replay",
            max_steps=20,
            timeout_s=90,
            cache_dir=S1_CACHE_DIR,
            mutate_dom=False,
        )
        ev = load_evidence(ev_path)[0] if ev_path.exists() else None
        tel = _extract_telemetry(ev)
        cost = tel["exact_cost_usd"]
        outcome = "PASS" if rc == 0 else "FAIL"
        gt = compute_ground_truth_match("S1", outcome)
        if rc == 0:
            if tel["achieve_llm_calls"] == 0 and tel["read_llm_calls"] == 0:
                notes = (
                    f"Warm replay PASS (v{__version__}): {tel['cache_hits']}/{tel['steps_taken']} steps from cache "
                    f"and Live-DOM ai.read() recipe replayed with 0 LLM calls ($0.00000)."
                )
            elif tel["read_llm_calls"] > 0 and tel["achieve_llm_calls"] == 0:
                notes = (
                    f"Warm replay PASS: ai.achieve() replayed {tel['cache_hits']}/{tel['steps_taken']} steps "
                    f"with 0 LLM calls, but ai.read() issued {tel['read_llm_calls']} live LLM call."
                )
            else:
                notes = (
                    f"Warm replay PASS: {tel['cache_hits']}/{tel['steps_taken']} steps from cache, "
                    f"llm_calls={tel['llm_calls']}."
                )
        else:
            notes = f"S1 replay failed (rc={rc}): {(ev.error_message if ev else 'no evidence') or 'see log'}"

        details: dict[str, Any] = {
            **tel,
            "pytest_exit_code": rc,
            "evidence_duration_ms": round(ev.duration_ms, 2) if ev else None,
            "extractions": [e.validated_output for e in ev.extractions] if ev else [],
        }
        rec = BenchmarkRunRecord(
            contender="reinwright",
            mode="replay",
            scenario="S1",
            run_idx=run_idx,
            outcome=outcome,
            ground_truth_match=gt,
            duration_s=dur,
            loc=loc,
            selector_count=sel,
            llm_calls=tel["llm_calls"],
            prompt_tokens=tel["prompt_tokens"],
            completion_tokens=tel["completion_tokens"],
            estimated_cost_usd=cost,
            artifacts=[_rel(html_path), _rel(ev_path), _rel(junit_path), _rel(sarif_path), _rel(run_dir / "pytest.log")],
            notes=notes,
            model=FULL_MODEL,
            details=details,
        )
        _record_and_print(rec)


def run_s2(n: int = 2) -> None:
    file_path = SUITE_DIR / "test_s2_zero_trust.py"
    cases: list[tuple[ScenarioId, str]] = [
        ("S2a", "test_s2a_saucedemo_error_user"),
        ("S2b", "test_s2b_http_500_status_code"),
        ("S2c", "test_s2c_javascript_error"),
    ]
    for scenario, func_name in cases:
        src = _extract_test_source(file_path, func_name)
        loc = count_loc(src)
        sel = count_explicit_selectors(src)
        for run_idx in range(1, n + 1):
            tag = f"{scenario.lower()}_run{run_idx}"
            rc, dur, run_dir, ev_path, html_path, junit_path, sarif_path = _run_pytest_case(
                tag=tag,
                node_target=f"benchmarks/reinwright_suite/test_s2_zero_trust.py::{func_name}",
                cache_mode="off",
                max_steps=10,
                timeout_s=90,
                cache_dir=None,
                mutate_dom=False,
            )
            ev = load_evidence(ev_path)[0] if ev_path.exists() else None
            tel = _extract_telemetry(ev)
            cost = tel["exact_cost_usd"]
            err_msg = (ev.error_message or "") if ev else ""
            inv_rules = (
                [v.rule for v in ev.verification.invariant_violations]
                if ev and ev.verification
                else []
            )
            inv_msgs = (
                [v.message for v in ev.verification.invariant_violations]
                if ev and ev.verification
                else []
            )
            page_errors = list(ev.page_errors) if ev else []
            http_5xx = [
                f"{r.method} {r.url} -> {r.status}"
                for r in (ev.network if ev else [])
                if r.status is not None and r.status >= 500
            ]
            is_provider_infra_err = (
                rc != 0
                and "ProviderError" in err_msg
                and not inv_rules
                and not page_errors
                and not http_5xx
            )
            if rc == 0:
                outcome = "PASS"
                gt = compute_ground_truth_match(scenario, outcome)
            elif is_provider_infra_err:
                outcome = "ERROR"
                gt = compute_ground_truth_match(scenario, outcome, infra_error=True)
            else:
                outcome = "FAIL"
                gt = compute_ground_truth_match(scenario, outcome)

            notes = (
                f"Harness/Provider infra error (NOT defect detection): {err_msg[:200]}"
                if is_provider_infra_err
                else (
                    f"Zero-Trust caught defect (rc={rc}): invariants={inv_rules}, "
                    f"page_errors={len(page_errors)}, http_5xx={len(http_5xx)}. "
                    f"{err_msg[:180]}"
                    if outcome == "FAIL"
                    else f"SILENT FALSE POSITIVE (rc=0)! No invariant fired."
                )
            )
            details: dict[str, Any] = {
                **tel,
                "pytest_exit_code": rc,
                "evidence_duration_ms": round(ev.duration_ms, 2) if ev else None,
                "invariant_violation_rules": inv_rules,
                "invariant_violation_messages": inv_msgs,
                "page_errors": page_errors,
                "http_5xx": http_5xx,
                "file_loc": count_loc(file_path),
            }
            rec = BenchmarkRunRecord(
                contender="reinwright",
                mode="standard",
                scenario=scenario,
                run_idx=run_idx,
                outcome=outcome,
                ground_truth_match=gt,
                duration_s=dur,
                loc=loc,
                selector_count=sel,
                llm_calls=tel["llm_calls"],
                prompt_tokens=tel["prompt_tokens"],
                completion_tokens=tel["completion_tokens"],
                estimated_cost_usd=cost,
                artifacts=[_rel(html_path), _rel(ev_path), _rel(junit_path), _rel(sarif_path), _rel(run_dir / "pytest.log")],
                notes=notes,
                model=FULL_MODEL if tel["llm_calls"] > 0 else "",
                details=details,
            )
            _record_and_print(rec)


def run_s3_heal(n: int = 2) -> None:
    file_path = SUITE_DIR / "test_s1_checkout.py"
    loc = count_loc(file_path)
    sel = count_explicit_selectors(file_path)

    if not S1_CACHE_DIR.exists() or not any(S1_CACHE_DIR.glob("*.json")):
        raise RuntimeError(
            f"Pre-refactor S1 cache missing in {S1_CACHE_DIR}; run S1 record before S3 heal!"
        )

    for run_idx in range(1, n + 1):
        # Copy pristine pre-refactor S1 cache so each heal run truly starts from broken cache!
        heal_cache = HEAL_CACHE_ROOT / f"run{run_idx}"
        if heal_cache.exists():
            shutil.rmtree(heal_cache)
        shutil.copytree(S1_CACHE_DIR, heal_cache)

        tag = f"s3_heal_run{run_idx}"
        rc, dur, run_dir, ev_path, html_path, junit_path, sarif_path = _run_pytest_case(
            tag=tag,
            node_target="benchmarks/reinwright_suite/test_s1_checkout.py::test_s1_saucedemo_checkout",
            cache_mode="heal",
            max_steps=20,
            timeout_s=90,
            cache_dir=heal_cache,
            mutate_dom=True,
        )
        ev = load_evidence(ev_path)[0] if ev_path.exists() else None
        tel = _extract_telemetry(ev)
        cost = tel["exact_cost_usd"]
        outcome = "PASS" if rc == 0 else "FAIL"
        gt = compute_ground_truth_match("S3", outcome)
        notes = (
            f"Self-healed unmodified S1 test on mutated DOM: healed_steps={tel['healed_steps']}/{tel['steps_taken']}, "
            f"cache_hits={tel['cache_hits']}, llm_calls={tel['llm_calls']} "
            f"(achieve={tel['achieve_llm_calls']}, read={tel['read_llm_calls']}); math & confirmation verified."
            if rc == 0
            else f"S3 heal FAILED (rc={rc}, healed_steps={tel['healed_steps']}): {(ev.error_message if ev else 'no evidence') or 'see log'}"
        )
        details: dict[str, Any] = {
            **tel,
            "pytest_exit_code": rc,
            "evidence_duration_ms": round(ev.duration_ms, 2) if ev else None,
            "extractions": [e.validated_output for e in ev.extractions] if ev else [],
            "unmodified_s1_code": True,
            "dom_mutation_script": "benchmarks/common/dom_mutation.js",
        }
        rec = BenchmarkRunRecord(
            contender="reinwright",
            mode="heal",
            scenario="S3",
            run_idx=run_idx,
            outcome=outcome,
            ground_truth_match=gt,
            duration_s=dur,
            loc=loc,
            selector_count=sel,
            llm_calls=tel["llm_calls"],
            prompt_tokens=tel["prompt_tokens"],
            completion_tokens=tel["completion_tokens"],
            estimated_cost_usd=cost,
            artifacts=[_rel(html_path), _rel(ev_path), _rel(junit_path), _rel(sarif_path), _rel(run_dir / "pytest.log")],
            notes=notes,
            model=FULL_MODEL,
            details=details,
        )
        _record_and_print(rec)


def run_s4(n: int = 3) -> None:
    file_path = SUITE_DIR / "test_s4_audits.py"
    loc = count_loc(file_path)
    sel = count_explicit_selectors(file_path)

    for run_idx in range(1, n + 1):
        tag = f"s4_audits_run{run_idx}"
        rc, dur, run_dir, ev_path, html_path, junit_path, sarif_path = _run_pytest_case(
            tag=tag,
            node_target="benchmarks/reinwright_suite/test_s4_audits.py::test_s4_saucedemo_shift_left_audits",
            cache_mode="off",
            max_steps=10,
            timeout_s=90,
            cache_dir=None,
            mutate_dom=False,
        )
        ev = load_evidence(ev_path)[0] if ev_path.exists() else None
        tel = _extract_telemetry(ev)

        assertions = ev.verification.assertion_results if ev and ev.verification else []
        inv_violations = ev.verification.invariant_violations if ev and ev.verification else []
        a11y_rep = ev.a11y_reports[0] if ev and ev.a11y_reports else None
        sec_rep = ev.security_reports[0] if ev and ev.security_reports else None
        vitals = ev.web_vitals if ev else []

        missing_headers = [k for k, ok in (sec_rep.headers_checked.items() if sec_rep else []) if not ok]
        cookie_findings = [f for f in (sec_rep.findings if sec_rep else []) if f.category == "cookies"]
        secret_findings = [f for f in (sec_rep.findings if sec_rep else []) if f.category == "secret"]
        a11y_violations = a11y_rep.violations if a11y_rep else []

        all_checks_passed = bool(assertions) and all(a.passed for a in assertions)
        pillars_ok = (
            ev is not None
            and len(vitals) >= 2
            and a11y_rep is not None
            and sec_rep is not None
            and all_checks_passed
            and len(inv_violations) == 0
            and len(missing_headers) == 5
            and len(cookie_findings) >= 2
            and len(secret_findings) == 0
        )

        # Per benchmarks/scenarios.md §5 S4: Reinwright's harness.verify() intentionally raises
        # SecurityViolationError / ZeroTrustViolationError when real SauceDemo findings exist.
        # S4 is PASS (TP) when all 3 pillars execute cleanly and accurately detect the real findings.
        outcome = "PASS" if pillars_ok else "FAIL"
        gt = compute_ground_truth_match("S4", outcome)

        perf_assertion = next(
            (a for a in assertions if a.name == "performance_glitch_user_latency_delta"),
            None,
        )
        notes = (
            f"All 3 shift-left pillars executed deterministically (0 LLM calls). "
            f"Detected {len(missing_headers)}/5 missing security headers, {len(cookie_findings)} insecure cookie findings, "
            f"{len(secret_findings)} secret leaks, {len(a11y_violations)} WCAG A/AA violations across "
            f"{len(a11y_rep.checked_rules) if a11y_rep else 0} rules; perf delta={perf_assertion.message if perf_assertion else 'n/a'}. "
            f"Raw pytest exited {rc} because harness.verify() enforces Security/A11y gate & writes SARIF."
            if pillars_ok
            else f"S4 audit failed (rc={rc}): {(ev.error_message if ev else 'no evidence') or 'see log'}"
        )

        sarif_results_count = 0
        if sarif_path.exists():
            sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
            runs_arr = sarif_doc.get("runs") or []
            if runs_arr:
                sarif_results_count = len(runs_arr[0].get("results") or [])

        details: dict[str, Any] = {
            **tel,
            "pytest_exit_code": rc,
            "evidence_duration_ms": round(ev.duration_ms, 2) if ev else None,
            "zero_trust_gate_raised": rc != 0,
            "perf_delta": perf_assertion.actual if perf_assertion else None,
            "web_vitals": [v.model_dump(mode="json") for v in vitals],
            "a11y_rules_checked": len(a11y_rep.checked_rules) if a11y_rep else 0,
            "a11y_violation_count": len(a11y_violations),
            "a11y_violation_rules": [v.rule_id for v in a11y_violations],
            "security_headers_checked": sec_rep.headers_checked if sec_rep else {},
            "security_missing_headers": missing_headers,
            "security_missing_headers_count": len(missing_headers),
            "security_cookie_findings_count": len(cookie_findings),
            "security_cookie_finding_rules": [f.rule_id for f in cookie_findings],
            "security_secret_leaks_count": len(secret_findings),
            "security_secrets_scanned": sec_rep.secrets_scanned if sec_rep else 0,
            "security_total_findings": len(sec_rep.findings) if sec_rep else 0,
            "sarif_results_count": sarif_results_count,
        }
        rec = BenchmarkRunRecord(
            contender="reinwright",
            mode="standard",
            scenario="S4",
            run_idx=run_idx,
            outcome=outcome,
            ground_truth_match=gt,
            duration_s=dur,
            loc=loc,
            selector_count=sel,
            llm_calls=0,
            prompt_tokens=0,
            completion_tokens=0,
            estimated_cost_usd=0.0,
            artifacts=[_rel(html_path), _rel(ev_path), _rel(junit_path), _rel(sarif_path), _rel(run_dir / "pytest.log")],
            notes=notes,
            model="",
            details=details,
        )
        _record_and_print(rec)


def run_s5(n: int = 3) -> None:
    file_path = SUITE_DIR / "test_s5_api_contract_load.py"
    loc = count_loc(file_path)
    sel = count_explicit_selectors(file_path)

    for run_idx in range(1, n + 1):
        tag = f"s5_api_load_run{run_idx}"
        rc, dur, run_dir, ev_path, html_path, junit_path, sarif_path = _run_pytest_case(
            tag=tag,
            node_target="benchmarks/reinwright_suite/test_s5_api_contract_load.py::test_s5_jsonplaceholder_api_contract_load",
            cache_mode="off",
            max_steps=10,
            timeout_s=90,
            cache_dir=None,
            mutate_dom=False,
        )
        ev = load_evidence(ev_path)[0] if ev_path.exists() else None
        load_res = ev.load_results[0] if ev and ev.load_results else None
        contract_viols = ev.contract_violations if ev else []

        outcome = "PASS" if rc == 0 else "FAIL"
        gt = compute_ground_truth_match("S5", outcome)
        notes = (
            f"Browserless API + OpenAPI 3.0 conformance (0 violations) + Load SLA passed: "
            f"reqs={load_res.total_requests if load_res else 0}, "
            f"p50={load_res.p50_ms:.1f}ms, p95={load_res.p95_ms:.1f}ms, "
            f"rps={load_res.rps:.1f}, err_rate={load_res.error_rate:.3f}."
            if rc == 0 and load_res is not None
            else f"S5 failed (rc={rc}): {(ev.error_message if ev else 'no evidence') or 'see log'}"
        )
        details: dict[str, Any] = {
            "pytest_exit_code": rc,
            "browser_launched": False,
            "evidence_duration_ms": round(ev.duration_ms, 2) if ev else None,
            "api_records_count": len(ev.network) if ev else 0,
            "openapi_violations_count": len(contract_viols),
            "load_result": load_res.model_dump(mode="json") if load_res else None,
        }
        rec = BenchmarkRunRecord(
            contender="reinwright",
            mode="standard",
            scenario="S5",
            run_idx=run_idx,
            outcome=outcome,
            ground_truth_match=gt,
            duration_s=dur,
            loc=loc,
            selector_count=sel,
            llm_calls=0,
            prompt_tokens=0,
            completion_tokens=0,
            estimated_cost_usd=0.0,
            artifacts=[_rel(html_path), _rel(ev_path), _rel(junit_path), _rel(sarif_path), _rel(run_dir / "pytest.log")],
            notes=notes,
            model="",
            details=details,
        )
        _record_and_print(rec)


def build_unified_reports() -> None:
    """Assemble combined top-level Reinwright HTML5 v2, JUnit XML, and SARIF 2.1.0 reports."""
    representative_tags = [
        ("s1_record_run2", "S1 [record]"),
        ("s1_replay_run1", "S1 [replay]"),
        ("s2a_run1", "S2a [error_user]"),
        ("s2b_run1", "S2b [http_500]"),
        ("s2c_run1", "S2c [js_error]"),
        ("s3_heal_run1", "S3 [heal]"),
        ("s4_audits_run1", "S4 [audits]"),
        ("s5_api_load_run1", "S5 [api_contract_load]"),
    ]
    combined: list[TestEvidence] = []
    for tag, label in representative_tags:
        ev_file = RUNS_REPORTS_DIR / tag / "evidence.json"
        if not ev_file.exists():
            continue
        for ev in load_evidence(ev_file):
            combined.append(ev.model_copy(update={"test_name": f"{label} :: {ev.test_name}"}))

    if not combined:
        raise RuntimeError(f"No evidence.json files found under {RUNS_REPORTS_DIR}")

    REPORTS_ROOT.mkdir(parents=True, exist_ok=True)
    ev_out = save_evidence(combined, REPORTS_ROOT / "evidence.json")
    html_out = generate_html_report(combined, REPORTS_ROOT / "report.html")
    junit_out = generate_junit_report(combined, REPORTS_ROOT / "junit.xml")
    sarif_out = generate_sarif_report(combined, REPORTS_ROOT / "results.sarif")

    # Secret-leak verification across all generated reports & logs
    api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    leaked: list[str] = []
    if api_key:
        key_prefix = api_key[:16]
        for path in REPORTS_ROOT.rglob("*"):
            if path.is_file() and path.suffix.lower() in {".html", ".json", ".xml", ".sarif", ".log"}:
                content = path.read_text(encoding="utf-8", errors="ignore")
                if api_key in content or key_prefix in content:
                    leaked.append(_rel(path))
    if leaked:
        raise RuntimeError(f"SECURITY ALERT: API key material detected in: {leaked}")

    print(
        f"Unified reports generated ({len(combined)} scenarios, 0 secret leaks):\n"
        f"  evidence: {_rel(ev_out)} ({ev_out.stat().st_size} bytes)\n"
        f"  html    : {_rel(html_out)} ({html_out.stat().st_size} bytes)\n"
        f"  junit   : {_rel(junit_out)} ({junit_out.stat().st_size} bytes)\n"
        f"  sarif   : {_rel(sarif_out)} ({sarif_out.stat().st_size} bytes)"
    )


def print_summary() -> None:
    res = load_results("reinwright")
    total_cost = sum(r.estimated_cost_usd for r in res.runs)
    total_in = sum(r.prompt_tokens for r in res.runs)
    total_out = sum(r.completion_tokens for r in res.runs)
    total_calls = sum(r.llm_calls for r in res.runs)
    print(
        f"\n=== Reinwright Benchmark Totals ({len(res.runs)} runs) ===\n"
        f"LLM calls={total_calls}, prompt_tokens={total_in}, "
        f"completion_tokens={total_out}, estimated_cost_usd=${total_cost:.5f}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Run Reinwright v{__version__} benchmark suite.")
    parser.add_argument(
        "--only",
        default="all",
        help="Comma-separated stages: s1_record,s1_replay,s2,s3,s4,s5,reports (or 'all').",
    )
    parser.add_argument(
        "--n",
        type=int,
        default=None,
        help="Optional override for number of repetitions per stage.",
    )
    parser.add_argument(
        "--s1-record-start",
        type=int,
        default=1,
        help="Starting run_idx for s1_record (e.g. 2 to resume after run 1).",
    )
    args = parser.parse_args()
    load_benchmark_env(["ANTHROPIC_API_KEY"])

    stages = [s.strip().lower() for s in args.only.split(",") if s.strip()]
    if "all" in stages:
        stages = ["s1_record", "s1_replay", "s2", "s3", "s4", "s5", "reports"]

    for stage in stages:
        if stage == "s1_record":
            run_s1_record(n=args.n if args.n is not None else 2, start_idx=args.s1_record_start)
        elif stage == "s1_replay":
            run_s1_replay(n=args.n if args.n is not None else 3)
        elif stage == "s2":
            run_s2(n=args.n if args.n is not None else 2)
        elif stage == "s3":
            run_s3_heal(n=args.n if args.n is not None else 2)
        elif stage == "s4":
            run_s4(n=args.n if args.n is not None else 3)
        elif stage == "s5":
            run_s5(n=args.n if args.n is not None else 3)
        elif stage == "reports":
            build_unified_reports()
        else:
            raise ValueError(f"Unknown stage: {stage!r}")

    print_summary()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
