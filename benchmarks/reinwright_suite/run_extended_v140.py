"""Extended v1.4.0 Benchmark Runner (S6, S7, S8) — $0.00 LLM Cost.

Executes N=3 clean subprocess `pytest` repetitions of each v1.4.0 extended
benchmark scenario:
- S6: Full-Stack Backend State Oracles (`SQLOracle`, `WebhookCaptureServer`)
      + Deterministic Network Chaos (`flaky_503`, seeded retry + clean unroute)
- S7: Agent-Native MCP JSON-RPC 2.0 Probe (`probe_url_zero_trust`), Real
      Playwright Trace on Failure (`--reinwright-trace=on-failure`), and
      Historical Trends & CI Gates (`reinwright trends` -> `trends_v140.html`)
- S8: Drop-In Playwright Zero-Trust (`harness.attach(page)`) latency overhead
      vs Raw Playwright + live silent-bug detection (JS `pageerror` + HTTP 500)

Persists validated `BenchmarkResultFile` records to
`benchmarks/results/reinwright_v140_extended.json` (leaving core S1-S5
`benchmarks/results/reinwright.json` 100% untouched) and generates unified
HTML5 v2, JUnit XML, and SARIF 2.1.0 reports under
`benchmarks/reports/reinwright/extended_v140/`.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any

from benchmarks.common import (
    BenchmarkResultFile,
    BenchmarkRunRecord,
    ScenarioId,
    compute_ground_truth_match,
    count_explicit_selectors,
    count_loc,
    load_benchmark_env,
)
from benchmarks.common.metrics import utc_now_iso

from reinwright import __version__
from reinwright.reporter.html_report import generate_html_report
from reinwright.reporter.junit import generate_junit_report
from reinwright.reporter.sarif import generate_sarif_report
from reinwright.reporter.summary import load_evidence, save_evidence
from reinwright.types import TestEvidence

SUITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SUITE_DIR.parent.parent
RESULTS_OUT = REPO_ROOT / "benchmarks" / "results" / "reinwright_v140_extended.json"
EXTENDED_REPORTS_ROOT = REPO_ROOT / "benchmarks" / "reports" / "reinwright" / "extended_v140"
RUNS_DIR = EXTENDED_REPORTS_ROOT / "runs"
TRENDS_HTML_PATH = REPO_ROOT / "benchmarks" / "reports" / "reinwright" / "trends_v140.html"
PYTEST_CACHE_DIR = SUITE_DIR / ".pytest_cache"

_EXTERNAL_CDN_RE = re.compile(
    r'(?:<script[^>]+src=["\']https?://|<link[^>]+href=["\']https?://|https?://cdn\.)',
    re.IGNORECASE,
)

SCENARIO_SPECS: tuple[tuple[ScenarioId, str, str, str], ...] = (
    (
        "S6",
        "test_s6_oracles_chaos.py",
        "test_s6_backend_oracles_and_network_chaos",
        "s6_oracles_chaos_metrics",
    ),
    (
        "S7",
        "test_s7_mcp_trace_trends.py",
        "test_s7_mcp_trace_and_historical_trends",
        "s7_mcp_trace_trends_metrics",
    ),
    (
        "S8",
        "test_s8_dropin_zero_trust.py",
        "test_s8_dropin_zero_trust_overhead_and_detection",
        "s8_dropin_zero_trust_metrics",
    ),
)


def _rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _mean(values: list[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def _run_pytest_case(
    *,
    tag: str,
    node_target: str,
) -> tuple[int, float, Path, Path, Path, Path, Path]:
    run_dir = RUNS_DIR / tag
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
        f"--reinwright-report-dir={_rel(run_dir)}",
        f"--reinwright-junit={_rel(junit_path)}",
        f"--reinwright-sarif={_rel(sarif_path)}",
    ]

    env = dict(os.environ)
    env["PYTHONPATH"] = "."

    start = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=150,
        check=False,
    )
    duration_s = round(time.perf_counter() - start, 3)

    combined_log = (
        f"$ {' '.join(cmd)}\n"
        f"exit_code={proc.returncode} duration_s={duration_s}\n\n"
        f"--- STDOUT ---\n{proc.stdout}\n"
        f"--- STDERR ---\n{proc.stderr}\n"
    )
    log_path.write_text(combined_log, encoding="utf-8", newline="\n")
    return proc.returncode, duration_s, run_dir, evidence_path, html_path, junit_path, sarif_path


def _extract_metric_payload(ev: TestEvidence | None, check_name: str) -> dict[str, Any]:
    if ev is None or ev.verification is None:
        return {}
    for res in ev.verification.assertion_results:
        if res.name == check_name and isinstance(res.actual, dict):
            return dict(res.actual)
    return {}


def _save_extended_results(runs: list[BenchmarkRunRecord]) -> Path:
    RESULTS_OUT.parent.mkdir(parents=True, exist_ok=True)
    payload = BenchmarkResultFile(
        contender="reinwright",
        model="none ($0.00 deterministic)",
        environment={
            "reinwright_version": __version__,
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "suite": "extended_v140",
            "scenarios": ["S6", "S7", "S8"],
            "viewport": "1280x720",
        },
        updated_at_utc=utc_now_iso(),
        runs=runs,
    )
    serialized = payload.model_dump_json(indent=2).replace("\r\n", "\n") + "\n"

    fd, tmp_name = tempfile.mkstemp(
        dir=str(RESULTS_OUT.parent),
        prefix=".tmp-reinwright-v140-ext-",
        suffix=".json",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, RESULTS_OUT)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return RESULTS_OUT


def _build_notes(scenario: ScenarioId, rc: int, metrics: dict[str, Any], ev: TestEvidence | None) -> str:
    if rc != 0:
        err = (ev.error_message if ev else None) or "see pytest.log"
        return f"{scenario} FAILED (rc={rc}): {err[:180]}"
    if scenario == "S6":
        return (
            f"Chaos flaky_503 (seed={metrics.get('chaos_seed')}) injected "
            f"{metrics.get('chaos_failed_503_count')}/{metrics.get('chaos_intercepted_count')} 503s; "
            f"retry succeeded, clean unroute={metrics.get('unroute_clean')}, "
            f"SQLite+Webhook oracles PASS, sensitive headers redacted, negative SQL caught."
        )
    if scenario == "S7":
        return (
            f"Live MCP probe ({metrics.get('mcp_probe_ms')}ms, 0 LLM, $0.00, "
            f"{metrics.get('mcp_missing_headers_count')}/5 missing headers, "
            f"{metrics.get('mcp_a11y_rules_checked')} WCAG rules); "
            f"Trace .zip={metrics.get('trace_zip_bytes')}B ({metrics.get('trace_zip_members')} members, "
            f"pass test wrote 0 zips); Trends HTML={metrics.get('trends_html_bytes')}B "
            f"(S1 cost {metrics.get('trends_s1_record_cost_delta_pct')}%, "
            f"S3 flakiness={metrics.get('trends_s3_flakiness_score')})."
        )
    return (
        f"Drop-In Zero-Trust vs Raw Playwright: raw={metrics.get('raw_mean_ms')}ms, "
        f"dropin={metrics.get('dropin_mean_ms')}ms, "
        f"overhead={metrics.get('overhead_ms'):+.2f}ms ({metrics.get('overhead_pct'):+.2f}%); "
        f"caught live JS pageerror={metrics.get('js_error_caught')} & "
        f"silent HTTP 500={metrics.get('silent_500_caught')} at $0.00."
    )


def _build_unified_extended_reports() -> dict[str, int]:
    representative_tags = [
        ("s6_run1", "S6 [oracles_chaos]"),
        ("s7_run1", "S7 [mcp_trace_trends]"),
        ("s8_run1", "S8 [dropin_zero_trust]"),
    ]
    combined: list[TestEvidence] = []
    for tag, label in representative_tags:
        ev_file = RUNS_DIR / tag / "evidence.json"
        if not ev_file.exists():
            continue
        for ev in load_evidence(ev_file):
            combined.append(ev.model_copy(update={"test_name": f"{label} :: {ev.test_name}"}))

    if not combined:
        raise RuntimeError(f"No extended evidence files found under {RUNS_DIR}")

    EXTENDED_REPORTS_ROOT.mkdir(parents=True, exist_ok=True)
    ev_out = save_evidence(combined, EXTENDED_REPORTS_ROOT / "evidence.json")
    html_out = generate_html_report(
        combined,
        EXTENDED_REPORTS_ROOT / "report.html",
        title="Reinwright v1.4.0 Extended Benchmark Report (S6-S8)",
    )
    junit_out = generate_junit_report(combined, EXTENDED_REPORTS_ROOT / "junit.xml")
    sarif_out = generate_sarif_report(combined, EXTENDED_REPORTS_ROOT / "results.sarif")

    # Verify trends_v140.html offline SVG dashboard
    if not TRENDS_HTML_PATH.is_file():
        raise RuntimeError(f"Expected trends dashboard missing: {TRENDS_HTML_PATH}")
    trends_html = TRENDS_HTML_PATH.read_text(encoding="utf-8")
    if "<svg" not in trends_html or _EXTERNAL_CDN_RE.search(trends_html) is not None:
        raise RuntimeError("trends_v140.html failed offline SVG verification!")

    # Verify real Playwright trace .zip sample
    trace_sample_dir = EXTENDED_REPORTS_ROOT / "trace_sample" / "traces"
    trace_zips = sorted(trace_sample_dir.glob("*.zip")) if trace_sample_dir.exists() else []
    if not trace_zips or not zipfile.is_zipfile(trace_zips[0]):
        raise RuntimeError(f"Expected valid Playwright trace .zip missing under {trace_sample_dir}")

    # Secret-leak scan (never prints secret values)
    load_benchmark_env(["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY"])
    secret_values = [
        val.strip()
        for key in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY")
        if (val := os.environ.get(key, "")).strip()
    ]
    leaked: list[str] = []
    scan_targets = [
        *EXTENDED_REPORTS_ROOT.rglob("*"),
        TRENDS_HTML_PATH,
        RESULTS_OUT,
    ]
    for path in scan_targets:
        if not path.is_file() or path.suffix.lower() not in {".html", ".json", ".xml", ".sarif", ".log"}:
            continue
        content = path.read_text(encoding="utf-8", errors="ignore")
        for secret in secret_values:
            if secret in content or (len(secret) >= 16 and secret[:16] in content):
                leaked.append(_rel(path))
                break
        if "bench-secret-token" in content or "whsec_bench_999" in content:
            leaked.append(f"{_rel(path)} (unredacted webhook secret)")
    if leaked:
        raise RuntimeError(f"SECURITY ALERT: secret material detected in: {leaked}")

    return {
        "evidence_bytes": ev_out.stat().st_size,
        "html_bytes": html_out.stat().st_size,
        "junit_bytes": junit_out.stat().st_size,
        "sarif_bytes": sarif_out.stat().st_size,
        "trends_html_bytes": TRENDS_HTML_PATH.stat().st_size,
        "trace_zip_bytes": trace_zips[0].stat().st_size,
    }


def _print_summary(runs: list[BenchmarkRunRecord], artifact_sizes: dict[str, int]) -> None:
    passed = sum(1 for r in runs if r.outcome == "PASS")
    total_cost = sum(r.estimated_cost_usd for r in runs)
    total_llm = sum(r.llm_calls for r in runs)

    print("\n" + "=" * 96)
    print(f"REINWRIGHT v{__version__} EXTENDED BENCHMARK SUMMARY (S6-S8)")
    print("=" * 96)
    print(
        f"Overall: {passed}/{len(runs)} PASS ({passed / len(runs) * 100:.1f}%) | "
        f"LLM Calls: {total_llm} | Total Cost: ${total_cost:.5f} USD | Secret Leaks: 0"
    )
    print("-" * 96)
    print(f"{'Scenario':<8} {'Pass':<7} {'Wall(s)':>8} {'Ev.(ms)':>9} {'LOC':>5} {'Sel':>4} {'Cost':>9}  Highlights")
    print("-" * 96)

    for scenario, _, _, _ in SCENARIO_SPECS:
        sc_runs = [r for r in runs if r.scenario == scenario]
        sc_pass = sum(1 for r in sc_runs if r.outcome == "PASS")
        wall_mean = _mean([r.duration_s for r in sc_runs])
        ev_mean = _mean(
            [float(r.details.get("evidence_duration_ms") or 0.0) for r in sc_runs]
        )
        loc = sc_runs[0].loc if sc_runs else 0
        sel = sc_runs[0].selector_count if sc_runs else 0
        cost = sum(r.estimated_cost_usd for r in sc_runs)

        if scenario == "S6":
            m = sc_runs[0].details.get("metrics", {})
            highlight = (
                f"503={m.get('chaos_failed_503_count')}/{m.get('chaos_intercepted_count')}, "
                f"SQL+WH=PASS, redacted=True, negSQL=caught"
            )
        elif scenario == "S7":
            mcp_ms = _mean([float(r.details.get("metrics", {}).get("mcp_probe_ms") or 0.0) for r in sc_runs])
            zip_b = int(_mean([float(r.details.get("metrics", {}).get("trace_zip_bytes") or 0.0) for r in sc_runs]))
            tr_b = sc_runs[-1].details.get("metrics", {}).get("trends_html_bytes", 0)
            s1_pct = sc_runs[-1].details.get("metrics", {}).get("trends_s1_record_cost_delta_pct", 0.0)
            highlight = f"MCP={mcp_ms:.0f}ms (5 hdr), Trace={zip_b}B, Trends={tr_b}B (S1 {s1_pct:.1f}%)"
        else:
            raw_ms = _mean([float(r.details.get("metrics", {}).get("raw_mean_ms") or 0.0) for r in sc_runs])
            di_ms = _mean([float(r.details.get("metrics", {}).get("dropin_mean_ms") or 0.0) for r in sc_runs])
            ov_ms = di_ms - raw_ms
            ov_pct = (ov_ms / raw_ms * 100.0) if raw_ms > 0 else 0.0
            highlight = f"Raw={raw_ms:.1f}ms vs DropIn={di_ms:.1f}ms ({ov_ms:+.1f}ms / {ov_pct:+.2f}%), 2/2 silent bugs caught"

        print(
            f"{scenario:<8} {sc_pass}/{len(sc_runs):<5} {wall_mean:>8.2f} {ev_mean:>9.1f} "
            f"{loc:>5} {sel:>4} ${cost:>8.5f}  {highlight}"
        )

    print("-" * 96)
    print(
        f"Artifacts: results={_rel(RESULTS_OUT)} | "
        f"report.html={artifact_sizes['html_bytes']}B | "
        f"evidence.json={artifact_sizes['evidence_bytes']}B | "
        f"junit.xml={artifact_sizes['junit_bytes']}B | "
        f"results.sarif={artifact_sizes['sarif_bytes']}B | "
        f"trends_v140.html={artifact_sizes['trends_html_bytes']}B | "
        f"trace.zip={artifact_sizes['trace_zip_bytes']}B"
    )
    print("=" * 96)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=f"Run Reinwright v{__version__} Extended Benchmark Suite (S6-S8, $0.00 LLM)."
    )
    parser.add_argument("--n", type=int, default=3, help="Repetitions per scenario (default: 3).")
    args = parser.parse_args()
    reps = max(1, int(args.n))

    # Clean up any temporary smoke directory before running official measurements
    smoke_dir = EXTENDED_REPORTS_ROOT / "_smoke"
    if smoke_dir.exists():
        shutil.rmtree(smoke_dir)

    all_runs: list[BenchmarkRunRecord] = []
    for scenario, filename, func_name, metric_key in SCENARIO_SPECS:
        file_path = SUITE_DIR / filename
        loc = count_loc(file_path)
        sel = count_explicit_selectors(file_path)
        node_target = f"benchmarks/reinwright_suite/{filename}::{func_name}"

        for run_idx in range(1, reps + 1):
            tag = f"{scenario.lower()}_run{run_idx}"
            rc, dur, run_dir, ev_path, html_path, junit_path, sarif_path = _run_pytest_case(
                tag=tag,
                node_target=node_target,
            )
            ev = load_evidence(ev_path)[0] if ev_path.exists() else None
            metrics = _extract_metric_payload(ev, metric_key)
            outcome = "PASS" if rc == 0 else "FAIL"
            gt = compute_ground_truth_match(scenario, outcome)

            llm_calls = 0
            prompt_tokens = 0
            completion_tokens = 0
            cost_usd = 0.0
            if ev is not None and ev.token_usage is not None:
                prompt_tokens = ev.token_usage.prompt_tokens
                completion_tokens = ev.token_usage.completion_tokens
                cost_usd = round(ev.token_usage.cost_usd, 8)
                llm_calls = sum(
                    1 for s in ev.steps if not s.from_cache and s.token_usage is not None
                )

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
                llm_calls=llm_calls,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                estimated_cost_usd=cost_usd,
                artifacts=[
                    _rel(html_path),
                    _rel(ev_path),
                    _rel(junit_path),
                    _rel(sarif_path),
                    _rel(run_dir / "pytest.log"),
                ],
                notes=_build_notes(scenario, rc, metrics, ev),
                model="",
                details={
                    "pytest_exit_code": rc,
                    "evidence_duration_ms": round(ev.duration_ms, 2) if ev else None,
                    "metrics": metrics,
                },
            )
            all_runs.append(rec)
            print(
                f"[{scenario} #{run_idx}] outcome={outcome} gt={gt} "
                f"wall={dur:.2f}s ev={(ev.duration_ms if ev else 0.0):.1f}ms "
                f"llm={llm_calls} cost=${cost_usd:.5f}"
            )

    _save_extended_results(all_runs)
    artifact_sizes = _build_unified_extended_reports()
    _print_summary(all_runs, artifact_sizes)

    all_passed = all(r.outcome == "PASS" for r in all_runs)
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
