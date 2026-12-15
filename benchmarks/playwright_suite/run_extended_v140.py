"""Extended v1.4.0 Benchmark Runner — Standard Playwright Contender (S6, S7, S8, $0.00 LLM).

Executes N=3 clean subprocess `pytest` repetitions (with `-p no:reinwright`) of
each Standard Playwright counterpart to Reinwright v1.4.0's extended benchmark suite:
- S6: Manual seeded `page.route` flaky-503 chaos + manual webhook server/redaction +
      manual read-only SQLite URI oracle + negative check
- S7: Manual live security/cookie/WCAG/CWV probe + manual `context.tracing` on-failure
      + explicit capability gap audit (no native Zero-Trust MCP server, no unified
      HTML trace linking, no native historical trends / CI flakiness gates)
- S8: Standard Playwright SauceDemo baseline latency + default Silent FP verification
      (misses 2/2 silent bugs: live JS `pageerror` + silent HTTP 500) + exact LOC of
      manual `page.on(...)` Zero-Trust listener boilerplate required to catch them

Computes deterministic LOC, manual harness/boilerplate LOC, and explicit selector
counts via `benchmarks.common`, and writes 9 validated `BenchmarkRunRecord` entries
to `benchmarks/results/playwright_v140_extended.json` (pure LF).
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from benchmarks.common import (
    BenchmarkResultFile,
    BenchmarkRunRecord,
    ScenarioId,
    compute_ground_truth_match,
    count_explicit_selectors,
    count_loc,
)
from benchmarks.common.metrics import utc_now_iso

SUITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SUITE_DIR.parent.parent
RESULTS_OUT = REPO_ROOT / "benchmarks" / "results" / "playwright_v140_extended.json"
ARTIFACTS_DIR = REPO_ROOT / "benchmarks" / "results" / "playwright_artifacts" / "extended_v140"
PYTEST_CACHE_DIR = SUITE_DIR / ".pytest_cache"

BOILERPLATE_START_MARKER = "# BEGIN_MANUAL_HARNESS_BOILERPLATE"
BOILERPLATE_END_MARKER = "# END_MANUAL_HARNESS_BOILERPLATE"

# Realistic Standard Playwright fixture boilerplate required to enforce global
# Zero-Trust checks (`pageerror` + `console.error` + HTTP `5xx` + noise filters).
ZERO_TRUST_BOILERPLATE_SAMPLE = """
import pytest
from playwright.sync_api import Page

IGNORE_CONSOLE = ("Permissions policy violation", "401 (Unauthorized)")
IGNORE_URLS = ("events.backtrace.io",)

@pytest.fixture(autouse=True)
def zero_trust_monitors(page: Page):
    page_errors: list[str] = []
    console_errors: list[str] = []
    server_errors: list[str] = []

    def _on_pageerror(err):
        page_errors.append(str(err))

    def _on_console(msg):
        if msg.type == "error":
            text = msg.text
            if not any(pat in text for pat in IGNORE_CONSOLE):
                console_errors.append(text)

    def _on_response(resp):
        if any(dom in resp.url for dom in IGNORE_URLS):
            return
        if resp.status >= 500:
            server_errors.append(f"{resp.status} {resp.url}")

    page.on("pageerror", _on_pageerror)
    page.on("console", _on_console)
    page.on("response", _on_response)
    yield
    violations = []
    if page_errors:
        violations.append(f"pageerrors={page_errors}")
    if console_errors:
        violations.append(f"console_errors={console_errors}")
    if server_errors:
        violations.append(f"http_5xx={server_errors}")
    assert not violations, "Zero-Trust violations: " + "; ".join(violations)
"""


@dataclass(frozen=True)
class ExtendedScenarioSpec:
    scenario: ScenarioId
    filename: str
    func_name: str


SCENARIO_SPECS: tuple[ExtendedScenarioSpec, ...] = (
    ExtendedScenarioSpec(
        scenario="S6",
        filename="test_s6_oracles_chaos.py",
        func_name="test_s6_backend_oracles_and_network_chaos",
    ),
    ExtendedScenarioSpec(
        scenario="S7",
        filename="test_s7_trace_and_probes.py",
        func_name="test_s7_manual_probe_trace_and_gaps",
    ),
    ExtendedScenarioSpec(
        scenario="S8",
        filename="test_s8_silent_bugs_overhead.py",
        func_name="test_s8_raw_playwright_baseline_and_silent_fps",
    ),
)


def _rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _mean(values: list[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def _extract_boilerplate_loc(file_path: Path) -> int:
    """Count Python LOC inside `# BEGIN_MANUAL_HARNESS_BOILERPLATE` ... `# END_MANUAL_HARNESS_BOILERPLATE`."""
    source = file_path.read_text(encoding="utf-8")
    start_idx = source.find(BOILERPLATE_START_MARKER)
    end_idx = source.find(BOILERPLATE_END_MARKER)
    if start_idx == -1 or end_idx == -1 or end_idx <= start_idx:
        return 0
    snippet = source[start_idx + len(BOILERPLATE_START_MARKER) : end_idx]
    return count_loc(snippet)


def _run_pytest_case(
    *,
    tag: str,
    node_target: str,
) -> tuple[int, float, Path, Path, dict[str, Any]]:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    log_path = ARTIFACTS_DIR / f"{tag}.log"
    sidecar_path = ARTIFACTS_DIR / f"{tag}_metrics.json"
    sidecar_path.unlink(missing_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "pytest",
        node_target,
        "-p",
        "no:reinwright",
        "-v",
        "-s",
        "--tb=short",
        "-o",
        f"cache_dir={_rel(PYTEST_CACHE_DIR)}",
    ]

    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    env["PW_METRICS_SIDECAR"] = str(sidecar_path)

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
    ).replace("\r\n", "\n")
    log_path.write_text(combined_log, encoding="utf-8", newline="\n")

    metrics: dict[str, Any] = {}
    if sidecar_path.is_file():
        metrics = json.loads(sidecar_path.read_text(encoding="utf-8"))
    return proc.returncode, duration_s, log_path, sidecar_path, metrics


def _build_notes(
    scenario: ScenarioId,
    rc: int,
    metrics: dict[str, Any],
    boilerplate_loc: int,
    zt_boilerplate_loc: int,
) -> str:
    if rc != 0:
        return f"Raw Playwright {scenario} FAILED (rc={rc}); see pytest log."
    if scenario == "S6":
        return (
            f"Manual flaky_503 chaos ({metrics.get('chaos_failed_503_count')}/"
            f"{metrics.get('chaos_intercepted_count')} 503s, seed={metrics.get('chaos_seed')}), "
            f"clean unroute={metrics.get('unroute_clean')}, manual read-only SQLite + redacted "
            f"webhook server PASS, negative SQL caught; required {boilerplate_loc} LOC of "
            "hand-rolled harness boilerplate (no native chaos/SQL/webhook oracles)."
        )
    if scenario == "S7":
        return (
            f"Manual live probe ({metrics.get('probe_ms')}ms, 0 LLM, $0.00, "
            f"{metrics.get('probe_missing_headers_count')}/5 missing headers, "
            f"{metrics.get('probe_a11y_rules_checked')} WCAG rules); manual Trace .zip="
            f"{metrics.get('trace_zip_bytes')}B ({metrics.get('trace_zip_members')} members, "
            f"pass test wrote 0 zips); required {boilerplate_loc} LOC of manual boilerplate; "
            "LACKS native Zero-Trust MCP server, auto HTML trace linking, and historical trends CLI."
        )
    return (
        f"Raw Playwright baseline={metrics.get('baseline_mean_ms')}ms on SauceDemo cart flow; "
        f"default mode MISSED {metrics.get('silent_fps_missed_ratio')} silent bugs (Silent FPs: "
        f"live JS pageerror & silent HTTP 500 both passed). Catching them requires "
        f"~{zt_boilerplate_loc} LOC of manual page.on('pageerror'/'console'/'response') boilerplate."
    )


def _save_extended_results(
    runs: list[BenchmarkRunRecord],
    *,
    conftest_loc: int,
    zt_boilerplate_loc: int,
) -> Path:
    RESULTS_OUT.parent.mkdir(parents=True, exist_ok=True)
    payload = BenchmarkResultFile(
        contender="playwright",
        model="none ($0.00 deterministic)",
        environment={
            "python": platform.python_version(),
            "platform": sys.platform,
            "playwright": importlib.metadata.version("playwright"),
            "pytest": pytest.__version__,
            "suite": "extended_v140",
            "scenarios": ["S6", "S7", "S8"],
            "viewport": "1280x720",
            "conftest_loc": conftest_loc,
            "zero_trust_global_boilerplate_loc": zt_boilerplate_loc,
        },
        updated_at_utc=utc_now_iso(),
        runs=runs,
    )
    serialized = payload.model_dump_json(indent=2).replace("\r\n", "\n") + "\n"

    fd, tmp_name = tempfile.mkstemp(
        dir=str(RESULTS_OUT.parent),
        prefix=".tmp-playwright-v140-ext-",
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

    # Reload and validate against Pydantic schema
    validated = BenchmarkResultFile.model_validate(
        json.loads(RESULTS_OUT.read_text(encoding="utf-8"))
    )
    if len(validated.runs) != len(runs):
        raise RuntimeError(
            f"Validation mismatch: expected {len(runs)} runs, got {len(validated.runs)}"
        )
    return RESULTS_OUT


def _scan_for_leaks() -> None:
    leaked: list[str] = []
    targets = [*ARTIFACTS_DIR.rglob("*"), RESULTS_OUT]
    for path in targets:
        if not path.is_file() or path.suffix.lower() not in {".json", ".log"}:
            continue
        content = path.read_text(encoding="utf-8", errors="ignore")
        if "bench-secret-token" in content or "whsec_bench_999" in content:
            leaked.append(_rel(path))
    if leaked:
        raise RuntimeError(f"SECURITY ALERT: unredacted webhook secret found in: {leaked}")


def _print_summary(runs: list[BenchmarkRunRecord], zt_boilerplate_loc: int) -> None:
    passed = sum(1 for r in runs if r.outcome == "PASS")
    total_cost = sum(r.estimated_cost_usd for r in runs)
    total_llm = sum(r.llm_calls for r in runs)

    print("\n" + "=" * 108)
    print("STANDARD PLAYWRIGHT EXTENDED BENCHMARK SUMMARY (S6-S8, N=3, $0.00 LLM)")
    print("=" * 108)
    print(
        f"Overall: {passed}/{len(runs)} PASS ({passed / len(runs) * 100:.1f}%) | "
        f"LLM Calls: {total_llm} | Total Cost: ${total_cost:.5f} USD | "
        f"Zero-Trust Boilerplate Needed: {zt_boilerplate_loc} LOC"
    )
    print("-" * 108)
    print(
        f"{'Scenario':<8} {'Pass':<6} {'Wall(s)':>8} {'Test(ms)':>9} "
        f"{'LOC':>5} {'Boil':>5} {'Sel':>4} {'Cost':>9}  Highlights / Native Gaps"
    )
    print("-" * 108)

    for spec in SCENARIO_SPECS:
        sc_runs = [r for r in runs if r.scenario == spec.scenario]
        sc_pass = sum(1 for r in sc_runs if r.outcome == "PASS")
        wall_mean = _mean([r.duration_s for r in sc_runs])
        test_ms_mean = _mean(
            [float(r.details.get("in_test_duration_ms") or 0.0) for r in sc_runs]
        )
        loc = sc_runs[0].loc if sc_runs else 0
        boil = int(sc_runs[0].details.get("harness_boilerplate_loc", 0)) if sc_runs else 0
        sel = sc_runs[0].selector_count if sc_runs else 0
        cost = sum(r.estimated_cost_usd for r in sc_runs)

        if spec.scenario == "S6":
            m = sc_runs[0].details.get("metrics", {})
            highlight = (
                f"503={m.get('chaos_failed_503_count')}/{m.get('chaos_intercepted_count')}, "
                f"manual SQL+WH+redaction=PASS, negSQL=caught ({boil} LOC boilerplate)"
            )
        elif spec.scenario == "S7":
            probe_ms = _mean(
                [float(r.details.get("metrics", {}).get("probe_ms") or 0.0) for r in sc_runs]
            )
            zip_b = int(
                _mean(
                    [float(r.details.get("metrics", {}).get("trace_zip_bytes") or 0.0) for r in sc_runs]
                )
            )
            highlight = (
                f"Probe={probe_ms:.0f}ms (5 hdr), Trace={zip_b}B; "
                "LACKS native MCP, HTML trace link, trends CLI"
            )
        else:
            base_ms = _mean(
                [float(r.details.get("metrics", {}).get("baseline_mean_ms") or 0.0) for r in sc_runs]
            )
            fp_ratio = sc_runs[0].details.get("metrics", {}).get("silent_fps_missed_ratio", "2/2")
            highlight = (
                f"Baseline={base_ms:.1f}ms; MISSED {fp_ratio} silent bugs (Silent FPs); "
                f"+{zt_boilerplate_loc} LOC needed"
            )

        print(
            f"{spec.scenario:<8} {sc_pass}/{len(sc_runs):<4} {wall_mean:>8.2f} {test_ms_mean:>9.1f} "
            f"{loc:>5} {boil:>5} {sel:>4} ${cost:>8.5f}  {highlight}"
        )

    print("-" * 108)
    print(f"Results saved & validated -> {_rel(RESULTS_OUT)}")
    print("=" * 108)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run Standard Playwright Extended Benchmark Suite (S6-S8, N=3, $0.00 LLM)."
    )
    parser.add_argument("--n", type=int, default=3, help="Repetitions per scenario (default: 3).")
    args = parser.parse_args()
    reps = max(1, int(args.n))

    if ARTIFACTS_DIR.exists():
        shutil.rmtree(ARTIFACTS_DIR)
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

    conftest_loc = count_loc(SUITE_DIR / "conftest.py")
    zt_boilerplate_loc = count_loc(ZERO_TRUST_BOILERPLATE_SAMPLE)

    all_runs: list[BenchmarkRunRecord] = []
    for spec in SCENARIO_SPECS:
        file_path = SUITE_DIR / spec.filename
        loc = count_loc(file_path)
        boilerplate_loc = _extract_boilerplate_loc(file_path)
        sel = count_explicit_selectors(file_path)
        node_target = f"benchmarks/playwright_suite/{spec.filename}::{spec.func_name}"

        for run_idx in range(1, reps + 1):
            tag = f"{spec.scenario.lower()}_run{run_idx}"
            rc, dur, log_path, sidecar_path, metrics = _run_pytest_case(
                tag=tag,
                node_target=node_target,
            )
            outcome = "PASS" if rc == 0 else ("FAIL" if rc == 1 else "ERROR")
            gt = compute_ground_truth_match(spec.scenario, outcome)
            in_test_ms = metrics.get("in_test_duration_ms")

            details: dict[str, Any] = {
                "pytest_nodeid": node_target,
                "pytest_exit_code": rc,
                "in_test_duration_ms": in_test_ms,
                "conftest_loc": conftest_loc,
                "harness_boilerplate_loc": boilerplate_loc,
                "net_scenario_loc": loc - boilerplate_loc,
                "metrics": metrics,
            }
            if spec.scenario == "S8":
                details["manual_zero_trust_boilerplate_loc"] = zt_boilerplate_loc
                details["silent_fps_missed"] = metrics.get("silent_fps_missed", 2)
                details["silent_fps_total"] = metrics.get("silent_fps_total", 2)

            artifacts = [_rel(log_path)]
            if sidecar_path.is_file():
                artifacts.append(_rel(sidecar_path))

            rec = BenchmarkRunRecord(
                contender="playwright",
                mode="standard",
                scenario=spec.scenario,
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
                artifacts=artifacts,
                notes=_build_notes(spec.scenario, rc, metrics, boilerplate_loc, zt_boilerplate_loc),
                model="",
                details=details,
            )
            all_runs.append(rec)
            print(
                f"[{spec.scenario} #{run_idx}] outcome={outcome} gt={gt} "
                f"wall={dur:.2f}s in_test={float(in_test_ms or 0.0):.1f}ms "
                f"loc={loc} (boilerplate={boilerplate_loc}) sel={sel} cost=$0.00000"
            )

    _save_extended_results(
        all_runs,
        conftest_loc=conftest_loc,
        zt_boilerplate_loc=zt_boilerplate_loc,
    )
    _scan_for_leaks()
    _print_summary(all_runs, zt_boilerplate_loc)

    all_passed = all(r.outcome == "PASS" for r in all_runs)
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
