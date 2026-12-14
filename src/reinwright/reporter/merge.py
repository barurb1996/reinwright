"""Parallel pytest-xdist worker evidence persistence and deterministic merging."""

from __future__ import annotations

import os
import re
from collections.abc import Sequence
from pathlib import Path

from reinwright.reporter.summary import _load_single_json_file, _normalize_evidences, save_evidence
from reinwright.types import TestEvidence

_SAFE_WORKER_RE = re.compile(r"[^A-Za-z0-9_.-]+")


def _sanitize_worker_id(worker_id: str) -> str:
    cleaned = _SAFE_WORKER_RE.sub("_", worker_id.strip()).strip("._")
    return cleaned or "worker"


def save_worker_evidence(
    evidences: Sequence[TestEvidence] | TestEvidence,
    report_dir: str | Path,
    worker_id: str,
) -> Path:
    """Persist a single xdist worker's `TestEvidence` items atomically.

    Writes JSON to ``Path(report_dir) / "workers" / f"{worker_id}.json"``.
    """
    workers_dir = Path(report_dir) / "workers"
    workers_dir.mkdir(parents=True, exist_ok=True)
    safe_id = _sanitize_worker_id(worker_id)
    target = workers_dir / f"{safe_id}.json"
    tmp_target = workers_dir / f".{safe_id}.{os.getpid()}.tmp"
    save_evidence(_normalize_evidences(evidences), tmp_target)
    os.replace(tmp_target, target)
    return target.resolve()


def _collect_from_path(path: Path) -> list[TestEvidence]:
    if not path.exists():
        raise FileNotFoundError(f"Evidence path does not exist: {path}")
    if path.is_dir():
        workers_subdir = path / "workers"
        search_dir = workers_subdir if workers_subdir.is_dir() else path
        collected: list[TestEvidence] = []
        for json_file in sorted(search_dir.glob("*.json")):
            collected.extend(_load_single_json_file(json_file))
        return collected
    return _load_single_json_file(path)


def merge_evidences(
    paths_or_dir: str | Path | Sequence[str | Path],
) -> list[TestEvidence]:
    """Load, deduplicate, and deterministically sort `TestEvidence` across workers/files.

    Accepts:
    - A report directory (reads ``report_dir / "workers" / "*.json"`` if ``workers/``
      exists, otherwise globs ``*.json`` in that directory).
    - A ``workers`` directory or a single JSON file path.
    - A sequence of file or directory paths.
    """
    raw_items: list[TestEvidence] = []
    if isinstance(paths_or_dir, (str, Path)):
        raw_items.extend(_collect_from_path(Path(paths_or_dir)))
    else:
        for entry in paths_or_dir:
            raw_items.extend(_collect_from_path(Path(entry)))

    deduped: dict[tuple[str, str], TestEvidence] = {}
    for ev in raw_items:
        key = (ev.test_name, ev.started_at.isoformat())
        deduped[key] = ev

    return sorted(deduped.values(), key=lambda ev: (ev.started_at, ev.test_name))


__all__ = [
    "merge_evidences",
    "save_worker_evidence",
]
