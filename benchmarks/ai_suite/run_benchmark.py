"""Benchmark runner for Pure-AI ("AI-stuff") contender across S1-S5.

Executes live scenarios against `anthropic/claude-haiku-4-5-20251001` (`temperature=0.0`),
logs full scrubbed transcripts + screenshots to `benchmarks/results/ai_stuff_artifacts/`,
computes LOC & explicit selectors via `benchmarks.common`, and writes validated
`BenchmarkRunRecord` entries to `benchmarks/results/ai_stuff.json`.
"""

from __future__ import annotations

import argparse
import contextlib
import platform
import sys
import time
from pathlib import Path
from typing import Any

from benchmarks.ai_suite.agent import FULL_MODEL_NAME, PureAIAgent
from benchmarks.ai_suite.test_s1_checkout import run_s1_checkout
from benchmarks.ai_suite.test_s2a_error_user import run_s2a_error_user
from benchmarks.ai_suite.test_s2b_http_500 import run_s2b_http_500
from benchmarks.ai_suite.test_s2c_js_error import run_s2c_js_error
from benchmarks.ai_suite.test_s3_dom_mutation import run_s3_dom_mutation
from benchmarks.ai_suite.test_s4_audits import run_s4_audits
from benchmarks.ai_suite.test_s5_api_load import run_s5_api_probe
from benchmarks.common import (
    BENCHMARK_SCENARIOS,
    BenchmarkRunRecord,
    ScenarioId,
    append_result,
    compute_ground_truth_match,
    count_explicit_selectors,
    count_loc,
    estimate_cost_usd,
    load_benchmark_env,
    load_results,
)
from playwright.sync_api import sync_playwright

SUITE_DIR = Path(__file__).resolve().parent

SCENARIO_TEST_FILES: dict[ScenarioId, Path] = {
    "S1": SUITE_DIR / "test_s1_checkout.py",
    "S2a": SUITE_DIR / "test_s2a_error_user.py",
    "S2b": SUITE_DIR / "test_s2b_http_500.py",
    "S2c": SUITE_DIR / "test_s2c_js_error.py",
    "S3": SUITE_DIR / "test_s3_dom_mutation.py",
    "S4": SUITE_DIR / "test_s4_audits.py",
    "S5": SUITE_DIR / "test_s5_api_load.py",
}


def execute_one(scenario: ScenarioId, run_idx: int) -> BenchmarkRunRecord:
    """Execute one live run of `scenario` and return a validated `BenchmarkRunRecord`."""
    test_file = SCENARIO_TEST_FILES[scenario]
    loc = count_loc(test_file)
    selector_count = count_explicit_selectors(test_file)
    runner_loc = count_loc(SUITE_DIR / "agent.py")

    agent = PureAIAgent(scenario=scenario, run_idx=run_idx)
    t0 = time.perf_counter()
    outcome = "FAIL"
    infra_error = False
    details: dict[str, Any] = {
        "runner": "custom_pure_ai_playwright_anthropic",
        "runner_loc": runner_loc,
        "test_file": test_file.name,
        "browser_use_note": (
            "browser-use 1.0.12 dropped playwright (ModuleNotFoundError: No module named 'playwright') "
            "for a custom CDP runtime incompatible with Playwright 1.66 page.add_init_script (S3); "
            "used fair canonical Pure-AI runner (ai_act + ai_assert) on Playwright + Anthropic API."
        ),
    }
    notes = ""

    try:
        if scenario == "S5":
            res = run_s5_api_probe(agent)
            outcome = "PASS" if res["passed"] else "FAIL"
            notes = res["reason"]
            details.update(res)
        elif scenario == "S4":
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                try:
                    res = run_s4_audits(browser, agent)
                finally:
                    browser.close()
            outcome = "PASS" if res["passed"] else "FAIL"
            notes = res["reason"]
            details.update(res)
        else:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                context = browser.new_context(viewport={"width": 1280, "height": 720})
                page = context.new_page()
                page.set_default_timeout(15_000)
                try:
                    if scenario == "S1":
                        res = run_s1_checkout(page, agent)
                    elif scenario == "S2a":
                        res = run_s2a_error_user(page, agent)
                    elif scenario == "S2b":
                        res = run_s2b_http_500(page, agent)
                    elif scenario == "S2c":
                        res = run_s2c_js_error(page, agent)
                    elif scenario == "S3":
                        res = run_s3_dom_mutation(page, agent)
                    else:  # pragma: no cover
                        raise ValueError(f"Unsupported scenario: {scenario}")
                finally:
                    context.close()
                    browser.close()
            outcome = "PASS" if res["passed"] else "FAIL"
            notes = str(res.get("reason", ""))
            details.update(res)
    except Exception as exc:
        outcome = "ERROR"
        infra_error = True
        notes = f"Runtime error: {type(exc).__name__}: {exc}"
        details["exception"] = f"{type(exc).__name__}: {exc}"
        with contextlib.suppress(Exception):
            agent.save_transcript()

    duration_s = round(time.perf_counter() - t0, 3)
    cost_usd = estimate_cost_usd(
        FULL_MODEL_NAME,
        agent.tokens.prompt_tokens,
        agent.tokens.completion_tokens,
    )
    gt_match = compute_ground_truth_match(scenario, outcome, infra_error=infra_error)  # type: ignore[arg-type]

    return BenchmarkRunRecord(
        contender="ai_stuff",
        mode="standard",
        scenario=scenario,
        run_idx=run_idx,
        outcome=outcome,  # type: ignore[arg-type]
        ground_truth_match=gt_match,
        duration_s=duration_s,
        loc=loc,
        selector_count=selector_count,
        llm_calls=agent.tokens.llm_calls,
        prompt_tokens=agent.tokens.prompt_tokens,
        completion_tokens=agent.tokens.completion_tokens,
        estimated_cost_usd=cost_usd,
        artifacts=list(agent.artifacts),
        notes=notes,
        model=FULL_MODEL_NAME,
        details=details,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Pure-AI benchmark scenarios S1-S5.")
    parser.add_argument(
        "--scenarios",
        nargs="+",
        default=list(BENCHMARK_SCENARIOS),
        choices=list(BENCHMARK_SCENARIOS),
        help="Scenarios to execute (default: all S1..S5).",
    )
    parser.add_argument("--runs", type=int, default=2, help="Number of runs per scenario (default: 2).")
    parser.add_argument("--start-idx", type=int, default=1, help="Starting run_idx (default: 1).")
    parser.add_argument("--budget-cap", type=float, default=0.45, help="Hard USD spend cap (default: $0.45).")
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Do not write to benchmarks/results/ai_stuff.json (useful for dry spot-checks).",
    )
    args = parser.parse_args(argv)

    load_benchmark_env(["ANTHROPIC_API_KEY"])

    env_meta = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "runner": "Pure-AI (ai_act + ai_assert LLM-as-a-judge) on Playwright + Anthropic Messages API",
        "model": FULL_MODEL_NAME,
        "temperature": 0.0,
        "browser_use_probe": "browser-use 1.0.12 dropped playwright (ModuleNotFoundError: No module named 'playwright')",
    }

    existing = load_results("ai_stuff")
    cumulative_usd = sum(r.estimated_cost_usd for r in existing.runs)

    print(
        f"{'Scenario':<6} {'Run':<4} {'Outcome':<7} {'GT':<4} {'Dur(s)':<7} "
        f"{'Calls':<6} {'InTok':<7} {'OutTok':<7} {'Cost($)':<9} Notes"
    )
    print("-" * 105)

    for scenario in args.scenarios:
        for run_idx in range(args.start_idx, args.start_idx + args.runs):
            if cumulative_usd >= args.budget_cap:
                print(f"[BUDGET STOP] Cumulative USD ${cumulative_usd:.4f} reached cap ${args.budget_cap:.2f}")
                return 0
            rec = execute_one(scenario, run_idx)
            if not args.no_save:
                append_result(rec, model=FULL_MODEL_NAME, environment=env_meta)
                cumulative_usd = sum(r.estimated_cost_usd for r in load_results("ai_stuff").runs)
            else:
                cumulative_usd += rec.estimated_cost_usd

            print(
                f"{rec.scenario:<6} {rec.run_idx:<4} {rec.outcome:<7} {rec.ground_truth_match:<4} "
                f"{rec.duration_s:<7.2f} {rec.llm_calls:<6} {rec.prompt_tokens:<7} "
                f"{rec.completion_tokens:<7} {rec.estimated_cost_usd:<9.5f} {rec.notes[:48]}"
            )

    print("-" * 105)
    print(f"Total recorded Pure-AI spend: ${cumulative_usd:.5f} (cap ${args.budget_cap:.2f})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
