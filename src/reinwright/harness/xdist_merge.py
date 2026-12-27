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
from reinwright.reporter.sections import _DEFAULT_JPEG_QUALITY, _DEFAULT_MAX_WIDTH
from reinwright.reporter.summary import (
    EvidenceJSONLWriter,
    _discover_shard_files,
    _normalize_evidences,
    _prepare_evidence_for_storage,
    load_evidence,
    save_evidence,
)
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
    assets_dir: Path | None = None,
    screenshot_mode: _ScreenshotMode = "all",
    compress_screenshots: bool | Literal["auto"] = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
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
        save_evidence(
            evidences,
            tmp_path,
            assets_dir=assets_dir,
            compress_screenshots=compress_screenshots,
            jpeg_quality=jpeg_quality,
            max_width=max_width,
            screenshot_mode=screenshot_mode,
        )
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


def shard_path_for_worker(
    report_dir: str | Path,
    worker_id: str,
    *,
    jsonl: bool = False,
) -> Path:
    """Return the canonical shard path ``<report_dir>/evidence.<safe_worker_id>.json[l]``."""
    safe_id = _sanitize_worker_id(worker_id)
    ext = "jsonl" if jsonl else "json"
    return Path(report_dir) / f"evidence.{safe_id}.{ext}"


def flush_test_evidence(
    report_dir: str | Path,
    evidence: TestEvidence,
    *,
    worker_id: str | None = None,
    screenshot_mode: str = "all",
    compress_screenshots: bool | Literal["auto"] = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
) -> TestEvidence:
    """Flush a single test's evidence immediately to JSONL and drop RAM screenshots.

    Writes to ``<report_dir>/evidence.<worker_id>.jsonl`` when running under xdist
    (or when *worker_id* is passed), else ``<report_dir>/evidence.jsonl``.
    Returns a lightweight copy with step base64 screenshots cleared so callers
    can release heavy image buffers from memory immediately on test teardown.
    """
    mode = _normalize_screenshot_mode(screenshot_mode)
    base = Path(report_dir)
    effective_worker = worker_id if worker_id is not None else current_worker_id()
    target = (
        shard_path_for_worker(base, effective_worker, jsonl=True)
        if effective_worker
        else base / "evidence.jsonl"
    )
    assets_dir = base / "assets" if mode == "external" else None
    with EvidenceJSONLWriter(
        target,
        assets_dir=assets_dir,
        compress_screenshots=compress_screenshots,
        jpeg_quality=jpeg_quality,
        max_width=max_width,
        screenshot_mode=mode,
        append=True,
    ) as writer:
        return writer.write(evidence)


class StreamingEvidenceSession:
    """Per-session streaming JSONL evidence recorder that flushes tests and drops RAM images."""

    def __init__(
        self,
        report_dir: str | Path,
        *,
        worker_id: str | None = None,
        screenshot_mode: str = "all",
        compress_screenshots: bool | Literal["auto"] = "auto",
        jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
        max_width: int = _DEFAULT_MAX_WIDTH,
        append: bool = False,
    ) -> None:
        self.report_dir = Path(report_dir)
        self.worker_id = worker_id if worker_id is not None else current_worker_id()
        self.screenshot_mode: _ScreenshotMode = _normalize_screenshot_mode(screenshot_mode)
        self.assets_dir: Path | None = (
            self.report_dir / "assets" if self.screenshot_mode == "external" else None
        )
        self.path: Path = (
            shard_path_for_worker(self.report_dir, self.worker_id, jsonl=True)
            if self.worker_id
            else self.report_dir / "evidence.jsonl"
        )
        self.evidences: list[TestEvidence] = []
        self._writer = EvidenceJSONLWriter(
            self.path,
            assets_dir=self.assets_dir,
            compress_screenshots=compress_screenshots,
            jpeg_quality=jpeg_quality,
            max_width=max_width,
            screenshot_mode=self.screenshot_mode,
            append=append,
        )

    @property
    def count(self) -> int:
        return self._writer.count

    def record(self, evidence: TestEvidence) -> TestEvidence:
        """Flush *evidence* to JSONL immediately and keep only a base64-stripped copy in RAM."""
        stripped = self._writer.write(evidence)
        self.evidences.append(stripped)
        return stripped

    def flush(self) -> None:
        self._writer.flush()

    def close(self) -> None:
        self._writer.close()

    def __enter__(self) -> StreamingEvidenceSession:
        self._writer.__enter__()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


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
    """Discover all ``evidence.*.jsonl``, ``evidence.*.json``, and ``workers/*.json[l]`` shards.

    Never includes the unified ``evidence.json`` / ``evidence.jsonl`` files or
    hidden temporary files.
    """
    base = Path(report_dir)
    if not base.exists() or not base.is_dir():
        return []
    return _discover_shard_files(base)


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
    single_file: bool | None = None,
    title: str = "Reinwright Evidence Report",
) -> tuple[list[TestEvidence], tuple[Path, Path, Path | None, Path | None]]:
    """Merge worker shards and write unified ``evidence.json``, ``report.html``, JUnit, and SARIF."""
    mode = _normalize_screenshot_mode(screenshot_mode)
    out_dir = Path(report_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    assets_dir = out_dir / "assets" if mode == "external" else None

    merged = merge_worker_shards(out_dir, local_evidences)
    prepared = [
        _prepare_evidence_for_storage(
            ev,
            assets_dir=assets_dir,
            screenshot_mode=mode,
        )
        for ev in merged
    ]

    evidence_path = _atomic_save_evidence(
        prepared,
        out_dir / "evidence.json",
        assets_dir=None,  # already externalized into assets_dir above
        screenshot_mode=mode,
    )
    html_path = generate_html_report(
        prepared,
        out_dir / "report.html",
        title=title,
        external_assets=(mode == "external"),
        single_file=single_file,
        screenshot_mode=mode,
    )

    junit_written: Path | None = None
    if junit_path is not None:
        junit_written = generate_junit_report(prepared, Path(junit_path))

    sarif_written: Path | None = None
    if sarif_path is not None:
        sarif_written = generate_sarif_report(prepared, Path(sarif_path))

    return prepared, (evidence_path, html_path, junit_written, sarif_written)


__all__ = [
    "StreamingEvidenceSession",
    "cleanup_stale_shards",
    "current_worker_id",
    "discover_worker_shards",
    "flush_test_evidence",
    "generate_merged_reports",
    "is_xdist_worker",
    "merge_worker_shards",
    "save_worker_shard",
    "shard_path_for_worker",
]
