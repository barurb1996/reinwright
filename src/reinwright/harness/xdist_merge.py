"""pytest-xdist (`-n auto`) shard persistence, discovery, cleanup, and controller merge.

Workers write atomic shard files ``<report_dir>/evidence.<worker_id>.json`` (and
optionally legacy ``<report_dir>/workers/<worker_id>.json`` for backwards
compatibility). The controller merges all discovered shards plus any local
evidences into unified ``evidence.json``, ``report.html``, optional JUnit XML,
and optional SARIF 2.1.0 reports.
"""

from __future__ import annotations

import logging
import os
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Literal, cast

from pydantic import ValidationError

from reinwright.reporter.html_report import generate_html_report
from reinwright.reporter.junit import generate_junit_report
from reinwright.reporter.merge import _sanitize_worker_id, save_worker_evidence
from reinwright.reporter.sarif import generate_sarif_report
from reinwright.reporter.summary import _normalize_evidences, load_evidence, save_evidence
from reinwright.types import TestEvidence

_LOGGER = logging.getLogger(__name__)

_ScreenshotMode = Literal["all", "on-failure", "none", "off", "external"]
_VALID_SCREENSHOT_MODES = frozenset({"all", "on-failure", "none", "off", "external"})


def _normalize_screenshot_mode(mode: str) -> _ScreenshotMode:
    normalized = mode.strip().lower()
    if normalized not in _VALID_SCREENSHOT_MODES:
        raise ValueError(
            f"Invalid screenshot_mode {mode!r}; expected one of: all, on-failure, none, off, external."
        )
    return cast(_ScreenshotMode, normalized)


def _atomic_save_evidence(
    evidences: Sequence[TestEvidence],
    target: Path,
    *,
    screenshot_mode: _ScreenshotMode = "all",
) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=".tmp-evidence-",
        suffix=".json",
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        save_evidence(evidences, tmp_path, screenshot_mode=screenshot_mode)
        for attempt in range(10):
            try:
                os.replace(tmp_path, target)
                break
            except PermissionError:
                if attempt == 9:
                    raise
                time.sleep(0.005 * (attempt + 1))
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return target.resolve()


def current_worker_id() -> str | None:
    """Return the active pytest-xdist worker ID (`PYTEST_XDIST_WORKER`), or `None`."""
    raw = os.environ.get("PYTEST_XDIST_WORKER", "").strip()
    return raw or None


def is_xdist_worker() -> bool:
    """Return `True` when running inside a `pytest-xdist` worker process."""
    return current_worker_id() is not None


def shard_path_for_worker(report_dir: str | Path, worker_id: str) -> Path:
    """Return the canonical shard path ``<report_dir>/evidence.<safe_worker_id>.json``."""
    safe_id = _sanitize_worker_id(worker_id)
    return Path(report_dir) / f"evidence.{safe_id}.json"


def save_worker_shard(
    evidences: Sequence[TestEvidence] | TestEvidence,
    report_dir: str | Path,
    worker_id: str,
    *,
    also_write_legacy_workers_dir: bool = False,
    screenshot_mode: str = "all",
) -> Path:
    """Atomically write a worker's `TestEvidence` shard to ``evidence.<worker_id>.json``.

    When *also_write_legacy_workers_dir* is ``True``, also persists the legacy
    ``<report_dir>/workers/<worker_id>.json`` file for backwards compatibility.
    """
    items = _normalize_evidences(evidences)
    mode = _normalize_screenshot_mode(screenshot_mode)
    target = shard_path_for_worker(report_dir, worker_id)
    written = _atomic_save_evidence(items, target, screenshot_mode=mode)

    if also_write_legacy_workers_dir:
        save_worker_evidence(items, report_dir, worker_id)

    return written


def discover_worker_shards(report_dir: str | Path) -> list[Path]:
    """Discover all ``evidence.*.json`` shards and ``workers/*.json`` files in *report_dir*.

    Never includes the unified ``evidence.json`` file or hidden temporary files.
    """
    base = Path(report_dir)
    if not base.exists() or not base.is_dir():
        return []

    shards: list[Path] = []
    seen: set[Path] = set()

    workers_dir = base / "workers"
    if workers_dir.is_dir():
        for candidate in sorted(workers_dir.glob("*.json")):
            if candidate.is_file() and not candidate.name.startswith("."):
                resolved = candidate.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    shards.append(candidate)

    for candidate in sorted(base.glob("evidence.*.json")):
        if (
            candidate.is_file()
            and candidate.name != "evidence.json"
            and not candidate.name.startswith(".")
        ):
            resolved = candidate.resolve()
            if resolved not in seen:
                seen.add(resolved)
                shards.append(candidate)

    return shards


def cleanup_stale_shards(report_dir: str | Path) -> int:
    """Remove stale ``evidence.*.json`` and ``workers/*.json`` shards before a run."""
    removed = 0
    for shard in discover_worker_shards(report_dir):
        try:
            shard.unlink()
            removed += 1
        except FileNotFoundError:
            continue
    return removed


def merge_worker_shards(
    report_dir: str | Path,
    local_evidences: Sequence[TestEvidence] = (),
) -> list[TestEvidence]:
    """Load all discovered shards + *local_evidences*, deduplicate reruns, and sort deterministically.

    Deduplicates by ``ev.test_name``, keeping the final attempt (latest
    ``(ev.finished_at, ev.started_at)``), and sorts by ``(ev.started_at, ev.test_name)``.
    """
    raw_items: list[TestEvidence] = []
    for shard_path in discover_worker_shards(report_dir):
        try:
            raw_items.extend(load_evidence(shard_path))
        except (OSError, ValueError, ValidationError) as exc:
            _LOGGER.warning(
                "Skipping corrupted or unreadable xdist worker shard %s: %s",
                shard_path,
                exc,
            )
            continue
    raw_items.extend(local_evidences)

    deduped: dict[str, TestEvidence] = {}
    for ev in raw_items:
        existing = deduped.get(ev.test_name)
        if existing is None or (ev.finished_at, ev.started_at) >= (
            existing.finished_at,
            existing.started_at,
        ):
            deduped[ev.test_name] = ev

    return sorted(deduped.values(), key=lambda ev: (ev.started_at, ev.test_name))


def generate_merged_reports(
    report_dir: str | Path,
    local_evidences: Sequence[TestEvidence] = (),
    *,
    junit_path: Path | str | None = None,
    sarif_path: Path | str | None = None,
    screenshot_mode: str = "all",
    title: str = "Reinwright Evidence Report",
) -> tuple[list[TestEvidence], tuple[Path, Path, Path | None, Path | None]]:
    """Merge worker shards and write unified ``evidence.json``, ``report.html``, JUnit, and SARIF."""
    mode = _normalize_screenshot_mode(screenshot_mode)
    out_dir = Path(report_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    merged = merge_worker_shards(out_dir, local_evidences)

    evidence_path = _atomic_save_evidence(
        merged,
        out_dir / "evidence.json",
        screenshot_mode=mode,
    )
    html_path = generate_html_report(
        merged,
        out_dir / "report.html",
        title=title,
        external_assets=(mode == "external"),
        screenshot_mode=mode,
    )

    junit_written: Path | None = None
    if junit_path is not None:
        junit_written = generate_junit_report(merged, Path(junit_path))

    sarif_written: Path | None = None
    if sarif_path is not None:
        sarif_written = generate_sarif_report(merged, Path(sarif_path))

    return merged, (evidence_path, html_path, junit_written, sarif_written)


__all__ = [
    "cleanup_stale_shards",
    "current_worker_id",
    "discover_worker_shards",
    "generate_merged_reports",
    "is_xdist_worker",
    "merge_worker_shards",
    "save_worker_shard",
    "shard_path_for_worker",
]
