"""``perf-compare`` CLI command handler and LoadTestResult JSON loader."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from reinwright.types import LoadTestResult, TestEvidence


def _load_load_test_result(path: Path) -> LoadTestResult:
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Performance JSON file does not exist: {path}")
    data: Any = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        if not data:
            raise ValueError(f"No records found in {path}")
        has_evidence_entries = any(
            isinstance(item, dict) and ("load_results" in item or "test_name" in item)
            for item in data
        )
        if has_evidence_entries:
            for item in data:
                if isinstance(item, dict) and ("load_results" in item or "test_name" in item):
                    ev = TestEvidence.model_validate(item)
                    if ev.load_results:
                        return ev.load_results[0]
            raise ValueError(f"TestEvidence in {path} contains no load_results")
        return LoadTestResult.model_validate(data[0])
    if isinstance(data, dict):
        if "load_results" in data and isinstance(data["load_results"], list):
            ev = TestEvidence.model_validate(data)
            if not ev.load_results:
                raise ValueError(f"TestEvidence in {path} contains no load_results")
            return ev.load_results[0]
        return LoadTestResult.model_validate(data)
    raise ValueError(f"Unsupported JSON structure in {path}")


def _cmd_perf_compare(args: argparse.Namespace) -> int:
    from reinwright.perf.sla import compare_perf_baselines

    try:
        baseline = _load_load_test_result(Path(args.baseline_json))
        current = _load_load_test_result(Path(args.current_json))
    except (FileNotFoundError, ValueError, json.JSONDecodeError, ValidationError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    diff = compare_perf_baselines(
        baseline,
        current,
        max_p95_regression_pct=float(args.max_p95_pct),
        max_rps_drop_pct=float(args.max_rps_drop_pct),
        max_error_rate_increase=float(args.max_error_rate_increase),
    )
    print(f"Performance Comparison ({baseline.name} -> {current.name}):")
    print(
        f"  p95_ms     : {diff.baseline_p95_ms:.2f}ms -> {diff.current_p95_ms:.2f}ms "
        f"({diff.p95_delta_pct:+.2f}%)"
    )
    print(
        f"  rps        : {diff.baseline_rps:.2f} -> {diff.current_rps:.2f} "
        f"({diff.rps_delta_pct:+.2f}%)"
    )
    print(f"  error_rate : {diff.baseline_error_rate:.4f} -> {diff.current_error_rate:.4f}")
    if diff.regressed:
        print("  Verdict    : REGRESSED")
        for reason in diff.reasons:
            print(f"    - {reason}")
        return 1
    print("  Verdict    : OK (no regression)")
    return 0
