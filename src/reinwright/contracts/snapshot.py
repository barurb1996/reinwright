"""Deterministic traffic schema snapshot persistence and breaking-change gate.

Builds, saves, loads, and compares inferred HTTP response JSON schemas and
observed response status codes against committed baseline snapshots.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from reinwright.contracts.drift import detect_schema_drift, snapshot_traffic_schemas
from reinwright.types import NetworkRecord, SchemaDriftItem

_STATUS_CODES_KEY = "x-status-codes"


def _split_endpoint_key(key: str) -> tuple[str, str]:
    parts = key.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].isalpha():
        return parts[0].upper(), parts[1]
    return "", key


def build_traffic_snapshot(records: Sequence[NetworkRecord]) -> dict[str, dict[str, Any]]:
    """Infer merged response schemas plus observed status codes per `METHOD /path`.

    The returned mapping uses `METHOD /path` keys directly compatible with
    `detect_schema_drift(baseline, current)` and attaches sorted observed
    successful HTTP status codes under `"x-status-codes"`.
    """
    inferred = snapshot_traffic_schemas(records)
    observed_statuses: dict[str, set[int]] = {}
    for record in records:
        if record.failed:
            continue
        if record.status is not None and record.status >= 400:
            continue
        path = urlsplit(record.url).path or "/"
        key = f"{record.method.upper()} {path}"
        if record.status is not None:
            observed_statuses.setdefault(key, set()).add(int(record.status))

    snapshot: dict[str, dict[str, Any]] = {}
    for key in sorted(inferred.keys()):
        entry = dict(inferred[key])
        codes = sorted(observed_statuses.get(key, set()))
        if codes:
            entry[_STATUS_CODES_KEY] = codes
        snapshot[key] = entry
    return snapshot


def save_traffic_schema_snapshot(
    records: Sequence[NetworkRecord],
    path: str | Path,
) -> Path:
    """Persist a deterministic traffic schema snapshot JSON file (UTF-8, LF)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    snapshot = build_traffic_snapshot(records)
    payload = json.dumps(snapshot, indent=2, sort_keys=True) + "\n"
    target.write_bytes(payload.encode("utf-8"))
    return target


def load_traffic_schema_snapshot(path: str | Path) -> dict[str, dict[str, Any]]:
    """Load a traffic schema snapshot JSON or derive one from a `TestEvidence` JSON file."""
    target = Path(path)
    if not target.exists() or not target.is_file():
        raise FileNotFoundError(f"Traffic schema snapshot file not found: {target}")

    raw_text = target.read_text(encoding="utf-8")
    loaded = json.loads(raw_text)

    # Auto-detect session evidence.json (a list of serialized `TestEvidence` dicts).
    if isinstance(loaded, list):
        records: list[NetworkRecord] = []
        for entry in loaded:
            if isinstance(entry, dict) and isinstance(entry.get("network"), list):
                records.extend(NetworkRecord.model_validate(item) for item in entry["network"])
        return build_traffic_snapshot(records)

    if not isinstance(loaded, dict):
        raise ValueError(f"Traffic schema snapshot in {target} must be a JSON object.")

    # Auto-detect serialized `TestEvidence` (contains a top-level `"network"` list).
    raw_network = loaded.get("network")
    if isinstance(raw_network, list):
        records = [NetworkRecord.model_validate(item) for item in raw_network]
        return build_traffic_snapshot(records)

    snapshot: dict[str, dict[str, Any]] = {}
    for key, value in loaded.items():
        if isinstance(value, dict):
            snapshot[str(key)] = dict(value)
    return snapshot


def diff_traffic_snapshots(
    baseline: dict[str, dict[str, Any]],
    current: dict[str, dict[str, Any]],
) -> list[SchemaDriftItem]:
    """Compare two traffic snapshots for schema drift and removed response status codes."""
    drift = detect_schema_drift(baseline, current)

    for key in sorted(baseline.keys()):
        if key not in current:
            continue
        base_entry = baseline[key]
        curr_entry = current[key]
        if not isinstance(base_entry, dict) or not isinstance(curr_entry, dict):
            continue
        base_codes_raw = base_entry.get(_STATUS_CODES_KEY)
        if not isinstance(base_codes_raw, list) or not base_codes_raw:
            continue
        base_codes = {int(c) for c in base_codes_raw if isinstance(c, int) and not isinstance(c, bool)}
        curr_codes_raw = curr_entry.get(_STATUS_CODES_KEY)
        curr_codes = (
            {int(c) for c in curr_codes_raw if isinstance(c, int) and not isinstance(c, bool)}
            if isinstance(curr_codes_raw, list)
            else set()
        )
        removed_codes = sorted(base_codes - curr_codes)
        if removed_codes:
            method, endpoint = _split_endpoint_key(key)
            sorted_curr = sorted(curr_codes)
            for code in removed_codes:
                drift.append(
                    SchemaDriftItem(
                        endpoint=endpoint,
                        method=method,
                        change_type="status_code_removed",
                        field_path="$status",
                        breaking=True,
                        previous=code,
                        current=sorted_curr,
                        message=(
                            f"Response status code {code} for {key} was removed from current "
                            f"traffic (observed: {sorted_curr})."
                        ),
                    )
                )

    return drift


def compare_traffic_against_snapshot(
    records: Sequence[NetworkRecord],
    baseline_path: str | Path,
    *,
    update_baseline: bool = False,
) -> list[SchemaDriftItem]:
    """Compare captured traffic against a saved schema snapshot baseline.

    When `update_baseline=True`, writes/overwrites *baseline_path* and returns `[]`.
    When `update_baseline=False` and *baseline_path* does not exist, raises
    `FileNotFoundError` with instructions to update contracts.
    """
    target = Path(baseline_path)
    if update_baseline:
        save_traffic_schema_snapshot(records, target)
        return []

    if not target.exists():
        raise FileNotFoundError(
            f"Traffic schema snapshot baseline not found: {target}. "
            "Pass update_baseline=True or run pytest with --reinwright-update-contracts to create it."
        )

    baseline = load_traffic_schema_snapshot(target)
    current = build_traffic_snapshot(records)
    return diff_traffic_snapshots(baseline, current)
