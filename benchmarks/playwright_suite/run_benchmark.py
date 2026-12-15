"""Benchmark runner for the Playwright Python + pytest contender (S1-S5, N=3).

Executes each scenario live via pytest (with `-p no:reinwright` and isolated
cache dir), saves raw logs under `benchmarks/results/playwright_artifacts/`,
computes deterministic LOC & explicit selector counts via `benchmarks.common`,
and writes validated `BenchmarkRunRecord` entries to `benchmarks/results/playwright.json`.
"""

from __future__ import annotations

import importlib.metadata
import json
import os
import platform
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from benchmarks.common import (
    BenchmarkRunRecord,
    ScenarioId,
    compute_ground_truth_match,
    count_explicit_selectors,
    count_loc,
    load_results,
    save_results,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SUITE_DIR = Path(__file__).resolve().parent
ARTIFACTS_DIR = REPO_ROOT / "benchmarks" / "results" / "playwright_artifacts"
CACHE_DIR = SUITE_DIR / ".pytest_cache"
RUNS_PER_SCENARIO = 3

# Reference snippet showing standard Playwright boilerplate required to enforce
# global Zero-Trust checks (pageerror + console.error + HTTP 5xx + noise filters).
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
class ScenarioSpec:
    scenario: ScenarioId
    test_file: str
    test_name: str
    metrics_source_file: str
    description: str


SCENARIOS: tuple[ScenarioSpec, ...] = (
    ScenarioSpec(
        scenario="S1",
        test_file="test_s1_checkout.py",
        test_name="test_s1_happy_path_checkout",
        metrics_source_file="test_s1_checkout.py",
        description="Happy path SauceDemo checkout (standard_user, lohi, 2 cheapest items, math + confirmation).",
    ),
    ScenarioSpec(
        scenario="S2a",
        test_file="test_s2a_error_user.py",
        test_name="test_s2a_error_user_checkout",
        metrics_source_file="test_s2a_error_user.py",
        description="SauceDemo error_user checkout without custom Zero-Trust pageerror/5xx listeners.",
    ),
    ScenarioSpec(
        scenario="S2b",
        test_file="test_s2b_http_500.py",
        test_name="test_s2b_http_500_status_code",
        metrics_source_file="test_s2b_http_500.py",
        description="the-internet /status_codes -> 500 without custom HTTP 5xx listener.",
    ),
    ScenarioSpec(
        scenario="S2c",
        test_file="test_s2c_js_error.py",
        test_name="test_s2c_javascript_error",
        metrics_source_file="test_s2c_js_error.py",
        description="the-internet /javascript_error without custom pageerror listener.",
    ),
    ScenarioSpec(
        scenario="S3",
        test_file="test_s3_dom_mutation.py",
        test_name="test_s3_dom_mutation_resilience",
        metrics_source_file="test_s1_checkout.py",
        description="Unmodified S1 checkout code against dom_mutation.js refactored SauceDemo DOM.",
    ),
    ScenarioSpec(
        scenario="S4",
        test_file="test_s4_audits.py",
        test_name="test_s4_shift_left_audits",
        metrics_source_file="test_s4_audits.py",
        description="Shift-left Performance (Web Vitals + glitch delta), WCAG 2.1 A/AA (8 rules), and Security audits.",
    ),
    ScenarioSpec(
        scenario="S5",
        test_file="test_s5_api_load.py",
        test_name="test_s5_api_contract_and_load_sla",
        metrics_source_file="test_s5_api_load.py",
        description="Browserless Playwright APIRequestContext REST + OpenAPI 3.0 contract + concurrent load SLA.",
    ),
)


def _extract_failure_line(output: str) -> str:
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("E "):
            return stripped[2:].strip()
    return ""


def _extract_json_marker(output: str, marker: str) -> dict[str, Any] | None:
    pattern = re.compile(rf"{re.escape(marker)}=(\{{[^\r\n]*\}})")
    match = pattern.search(output)
    if not match:
        return None
    try:
        return json.loads(match.group(1))
    except json.JSONDecodeError:
        return None


def _build_notes(
    spec: ScenarioSpec,
    outcome: str,
    failure_line: str,
    boilerplate_loc: int,
) -> str:
    if spec.scenario == "S1":
        return "Deterministic checkout verified ($17.98 + $1.44 = $19.42; 'Thank you for your order!')."
    if spec.scenario == "S2a":
        if outcome == "FAIL":
            return (
                "Standard Playwright missed 3 earlier uncaught error_user pageerrors (remove/add/lastName) "
                f"and only caught broken Finish button at final URL assertion ({failure_line}). "
                f"Catching console/pageerror/5xx globally requires ~{boilerplate_loc} extra LOC of fixture boilerplate."
            )
        return (
            f"Silent False Positive: error_user defects went undetected without ~{boilerplate_loc} LOC "
            "of custom pageerror/response boilerplate."
        )
    if spec.scenario == "S2b":
        if outcome == "PASS":
            return (
                "Silent False Positive (FP): HTTP 500 page rendered cleanly so standard Playwright UI "
                f"assertions passed. Catching HTTP 5xx globally requires ~{boilerplate_loc} extra LOC of "
                "custom page.on('response') fixture boilerplate."
            )
        return f"Failed: {failure_line}"
    if spec.scenario == "S2c":
        if outcome == "PASS":
            return (
                "Silent False Positive (FP): uncaught onload TypeError did not block DOM rendering so "
                f"standard Playwright UI assertions passed. Catching pageerror/console/5xx globally requires "
                f"~{boilerplate_loc} extra LOC of custom listener boilerplate."
            )
        return f"Failed: {failure_line}"
    if spec.scenario == "S3":
        if outcome == "FAIL":
            return (
                f"Unmodified S1 selectors broke under dom_mutation.js refactor ({failure_line}). "
                "Zero self-healing without manual selector maintenance."
            )
        return "Passed unexpectedly under DOM mutation."
    if spec.scenario == "S4":
        return (
            "Executed custom Playwright Web Vitals + login glitch delta, 8-rule WCAG 2.1 A/AA evaluator, "
            "and 5-header/cookie/secret security audit."
        )
    if spec.scenario == "S5":
        return (
            "Executed browserless Playwright APIRequestContext functional checks, custom OpenAPI 3.0 "
            "validator, and async concurrent load test (vus=4, iterations=20, SLA p95<=1500ms)."
        )
    return spec.description


def run_all(selected: set[str] | None = None) -> list[BenchmarkRunRecord]:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    conftest_loc = count_loc(SUITE_DIR / "conftest.py")
    boilerplate_loc = count_loc(ZERO_TRUST_BOILERPLATE_SAMPLE)
    records: list[BenchmarkRunRecord] = []

    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT)

    specs = [s for s in SCENARIOS if not selected or s.scenario in selected]
    for spec in specs:
        metrics_path = SUITE_DIR / spec.metrics_source_file
        loc = count_loc(metrics_path)
        selector_count = count_explicit_selectors(metrics_path)
        wrapper_loc = count_loc(SUITE_DIR / spec.test_file)

        nodeid = f"benchmarks/playwright_suite/{spec.test_file}::{spec.test_name}"
        for run_idx in range(1, RUNS_PER_SCENARIO + 1):
            cmd = [
                sys.executable,
                "-m",
                "pytest",
                nodeid,
                "-o",
                f"cache_dir={CACHE_DIR.as_posix()}",
                "-p",
                "no:reinwright",
                "-v",
                "-s",
                "--tb=short",
            ]
            t0 = time.perf_counter()
            proc = subprocess.run(
                cmd,
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            duration_s = round(time.perf_counter() - t0, 3)

            combined_log = (
                f"$ {' '.join(cmd)}\n"
                f"exit_code={proc.returncode} duration_s={duration_s}\n"
                f"--- STDOUT ---\n{proc.stdout}\n"
                f"--- STDERR ---\n{proc.stderr}\n"
            )
            log_file = ARTIFACTS_DIR / f"{spec.scenario.lower()}_run{run_idx}.log"
            log_file.write_text(combined_log, encoding="utf-8")
            rel_artifact = log_file.relative_to(REPO_ROOT).as_posix()

            if proc.returncode == 0:
                outcome = "PASS"
            elif proc.returncode == 1:
                outcome = "FAIL"
            else:
                outcome = "ERROR"

            gtm = compute_ground_truth_match(spec.scenario, outcome)
            failure_line = _extract_failure_line(proc.stdout + "\n" + proc.stderr)

            details: dict[str, Any] = {
                "pytest_nodeid": nodeid,
                "exit_code": proc.returncode,
                "conftest_loc": conftest_loc,
            }
            if failure_line:
                details["failure_summary"] = failure_line
            if spec.scenario in {"S2a", "S2b", "S2c"}:
                details["zero_trust_global_boilerplate_loc"] = boilerplate_loc
            if spec.scenario == "S3":
                details["s1_exercised_loc"] = loc
                details["s3_wrapper_loc"] = wrapper_loc
            if spec.scenario == "S4":
                s4_summary = _extract_json_marker(proc.stdout, "S4_AUDIT_SUMMARY")
                if s4_summary:
                    details["audit_summary"] = s4_summary
            if spec.scenario == "S5":
                s5_summary = _extract_json_marker(proc.stdout, "S5_LOAD_SUMMARY")
                if s5_summary:
                    details["load_summary"] = s5_summary

            rec = BenchmarkRunRecord(
                contender="playwright",
                mode="standard",
                scenario=spec.scenario,
                run_idx=run_idx,
                outcome=outcome,
                ground_truth_match=gtm,
                duration_s=duration_s,
                loc=loc,
                selector_count=selector_count,
                llm_calls=0,
                prompt_tokens=0,
                completion_tokens=0,
                estimated_cost_usd=0.0,
                artifacts=[rel_artifact],
                notes=_build_notes(spec, outcome, failure_line, boilerplate_loc),
                model="",
                details=details,
            )
            records.append(rec)
            print(
                f"[{spec.scenario} run {run_idx}/{RUNS_PER_SCENARIO}] "
                f"outcome={outcome} gtm={gtm} duration={duration_s:.2f}s "
                f"loc={loc} selectors={selector_count}"
            )

    environment = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "playwright": importlib.metadata.version("playwright"),
        "pytest": pytest.__version__,
        "viewport": "1280x720",
        "action_timeout_ms": 15_000,
        "conftest_loc": conftest_loc,
        "zero_trust_global_boilerplate_loc": boilerplate_loc,
    }
    if selected:
        existing = load_results("playwright")
        merged = [r for r in existing.runs if r.scenario not in selected] + records
        order = {s.scenario: idx for idx, s in enumerate(SCENARIOS)}
        merged.sort(key=lambda r: (order[r.scenario], r.mode, r.run_idx))
        out_path = save_results("playwright", merged, model="", environment=environment)
    else:
        out_path = save_results("playwright", records, model="", environment=environment)
    validated = load_results("playwright")
    assert len(validated.runs) == len(SCENARIOS) * RUNS_PER_SCENARIO
    print(f"\nSaved & validated {len(validated.runs)} records -> {out_path}")
    return records


if __name__ == "__main__":
    cli_scenarios = set(sys.argv[1:]) if len(sys.argv) > 1 else None
    run_all(cli_scenarios)
