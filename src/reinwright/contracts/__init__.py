"""Deterministic Contract Testing pillar for Reinwright (OpenAPI, Drift, Realtime)."""

from __future__ import annotations

from reinwright.contracts.drift import (
    detect_schema_drift,
    infer_json_schema,
    snapshot_traffic_schemas,
)
from reinwright.contracts.fuzzer import (
    FuzzCase,
    arun_openapi_fuzz,
    generate_fuzz_cases,
    run_openapi_fuzz,
)
from reinwright.contracts.openapi import OpenAPIValidator, load_openapi_spec
from reinwright.contracts.realtime import RealtimeContractMatcher, RealtimeContractRule
from reinwright.contracts.snapshot import (
    build_traffic_snapshot,
    compare_traffic_against_snapshot,
    diff_traffic_snapshots,
    load_traffic_schema_snapshot,
    save_traffic_schema_snapshot,
)

__all__ = [
    "OpenAPIValidator",
    "load_openapi_spec",
    "detect_schema_drift",
    "infer_json_schema",
    "snapshot_traffic_schemas",
    "FuzzCase",
    "arun_openapi_fuzz",
    "generate_fuzz_cases",
    "run_openapi_fuzz",
    "build_traffic_snapshot",
    "save_traffic_schema_snapshot",
    "load_traffic_schema_snapshot",
    "diff_traffic_snapshots",
    "compare_traffic_against_snapshot",
    "RealtimeContractRule",
    "RealtimeContractMatcher",
]
