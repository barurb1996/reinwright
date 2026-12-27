"""``verify-contract``, ``perf-compare``, and ``api-diff`` CLI command handlers."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import ValidationError

from reinwright.exceptions import ContractSchemaError
from reinwright.types import LoadTestResult, TestEvidence


def _parse_header_args(raw_headers: Sequence[str] | None) -> dict[str, str] | None:
    if not raw_headers:
        return None
    parsed: dict[str, str] = {}
    for entry in raw_headers:
        if ":" not in entry:
            continue
        key, value = entry.split(":", 1)
        if key.strip():
            parsed[key.strip()] = value.strip()
    return parsed or None


def _cmd_verify_contract(args: argparse.Namespace) -> int:
    from reinwright.api.client import ReinwrightAPIClient
    from reinwright.contracts.openapi import OpenAPIValidator, load_openapi_spec

    contract_path = Path(args.contract_path)
    if not contract_path.exists() or not contract_path.is_file():
        print(f"Error: contract file does not exist: {contract_path}", file=sys.stderr)
        return 2

    headers = _parse_header_args(getattr(args, "header", None))

    try:
        spec = load_openapi_spec(contract_path)
    except ContractSchemaError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    validator = OpenAPIValidator(spec, strict_paths=bool(getattr(args, "strict_paths", False)))
    paths_obj = spec.get("paths") or {}
    probed = 0
    violations = []
    with ReinwrightAPIClient(base_url=args.base_url, headers=headers) as client:
        for template, path_item in paths_obj.items():
            if not isinstance(template, str) or "{" in template or not isinstance(path_item, dict):
                continue
            parsed_tpl = urlsplit(template.strip())
            if (
                parsed_tpl.scheme
                or parsed_tpl.netloc
                or not template.startswith("/")
                or template.startswith("//")
            ):
                print(
                    f"Error: OpenAPI path template must be a relative path starting with '/', "
                    f"got {template!r}",
                    file=sys.stderr,
                )
                return 2
            if "get" not in path_item:
                continue
            probed += 1
            try:
                resp = client.get(template)
                violations.extend(validator.validate_record(resp.record))
            except Exception as exc:
                print(f"  [request_error] GET {template}: {exc}")
                return 1

    print(
        f"Verified OpenAPI spec {contract_path.name} against {args.base_url} "
        f"({probed} parameterless GET endpoint(s) probed): {len(violations)} violation(s)."
    )
    if probed == 0:
        allow_empty = bool(getattr(args, "allow_empty", False))
        print(
            f"Warning: 0 endpoints were tested for OpenAPI spec {contract_path.name} "
            "(no parameterless GET paths found). Pass --allow-empty to allow an empty run.",
            file=sys.stderr,
        )
        if not allow_empty:
            return 1
    for v in violations:
        print(f"  [{v.kind}] {v.method} {v.endpoint} ({v.path}): {v.message}")
    return 0 if not violations else 1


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


def _cmd_api_diff(args: argparse.Namespace) -> int:
    from reinwright.contracts.snapshot import diff_traffic_snapshots, load_traffic_schema_snapshot

    baseline_path = Path(args.baseline_json)
    current_path = Path(args.current_path)
    for label, path in (("baseline", baseline_path), ("current", current_path)):
        if not path.exists():
            print(f"Error: {label} file does not exist: {path}", file=sys.stderr)
            return 2

    try:
        baseline = load_traffic_schema_snapshot(baseline_path)
        current = load_traffic_schema_snapshot(current_path)
    except (ValueError, json.JSONDecodeError, FileNotFoundError, ValidationError) as exc:
        print(f"Error: failed to load API snapshot/evidence: {exc}", file=sys.stderr)
        return 2

    drift = diff_traffic_snapshots(baseline, current)
    breaking = [item for item in drift if item.breaking]
    fmt = getattr(args, "output_format", "text") or "text"

    if fmt == "json":
        payload = {
            "baseline": str(baseline_path),
            "current": str(current_path),
            "total_changes": len(drift),
            "breaking_changes": len(breaking),
            "items": [item.model_dump(mode="json") for item in drift],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif not drift:
        print("No API schema drift detected (0 changes, 0 breaking).")
    else:
        headers = ("METHOD", "ENDPOINT", "CHANGE", "FIELD", "BREAKING", "MESSAGE")
        rows = [
            (
                item.method or "-",
                item.endpoint or "-",
                item.change_type,
                item.field_path,
                "YES" if item.breaking else "no",
                item.message,
            )
            for item in drift
        ]
        widths = [
            max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers) - 1)
        ]
        header_line = (
            "  ".join(headers[i].ljust(widths[i]) for i in range(len(headers) - 1))
            + f"  {headers[-1]}"
        )
        print(header_line)
        print("-" * max(len(header_line), 64))
        for row in rows:
            prefix = "  ".join(row[i].ljust(widths[i]) for i in range(len(headers) - 1))
            print(f"{prefix}  {row[-1]}")
        print(f"\nAPI Drift Summary: {len(drift)} change(s) detected, {len(breaking)} breaking.")

    if getattr(args, "fail_on_breaking", False) and breaking:
        return 1
    return 0
