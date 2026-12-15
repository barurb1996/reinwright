"""Deterministic file-backed AI action replay cache ("Record Once, Replay at Zero Cost").

Stores `(key -> AgentAction)` mappings per test in atomic JSON files under
`cache_dir / "<sanitized_test_name>.json"` so subsequent CI runs replay without
LLM calls (`CacheMode.REPLAY`) or heal only broken steps (`CacheMode.HEAL`).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from pydantic import ValidationError

from reinwright.exceptions import ReplayCacheError
from reinwright.types import AgentAction, ElementMark

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.RLock] = {}


def _canonical_lock_key(path: Path) -> str:
    """Return a stable canonical path key without transient Windows ``\\\\?\\`` prefixes."""
    raw = os.path.abspath(str(path))
    if raw.startswith("\\\\?\\UNC\\"):
        raw = "\\\\" + raw[8:]
    elif raw.startswith("\\\\?\\"):
        raw = raw[4:]
    return os.path.normcase(raw)


def _lock_for_path(path: Path) -> threading.RLock:
    """Return a per-canonical-path reentrant lock synchronizing cache file updates."""
    key = _canonical_lock_key(path)
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            if len(_PATH_LOCKS) >= 1024:
                _PATH_LOCKS.clear()
            lock = threading.RLock()
            _PATH_LOCKS[key] = lock
        return lock


def sanitize_test_name(test_name: str) -> str:
    """Convert an arbitrary pytest nodeid or test name into a safe filename stem."""
    raw = test_name.strip() or "default"
    cleaned = _SAFE_NAME_RE.sub("_", raw).strip("_.") or "default"
    if len(cleaned) > 120:
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
        cleaned = f"{cleaned[:100]}_{digest}"
    return cleaned


def _normalize_goal(goal: str) -> str:
    return " ".join(goal.strip().lower().split())


def compute_extraction_key(
    *,
    prompt: str,
    url: str,
    schema_json: dict[str, Any],
) -> str:
    """Compute a deterministic SHA-256 key from normalized prompt, URL path, and schema."""
    canonical = {
        "prompt": _normalize_goal(prompt),
        "path": _normalize_url_path(url),
        "schema": schema_json,
    }
    payload = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _normalize_url_path(url: str) -> str:
    if not url:
        return "/"
    parsed = urlparse(url)
    path = parsed.path or "/"
    return path


def _mark_signature(mark: ElementMark) -> tuple[Any, ...]:
    return (
        mark.mark_id,
        mark.tag,
        mark.role,
        mark.name,
        mark.text,
        mark.placeholder,
        mark.aria_label,
        mark.input_type,
        mark.selector,
        mark.in_shadow_dom,
        tuple(mark.frame_path),
    )


class ReplayCacheStore:
    """Atomic JSON file store mapping deterministic page-state keys to `AgentAction`s."""

    def __init__(self, cache_dir: str | Path = ".reinwright-cache") -> None:
        self.cache_dir = Path(cache_dir)

    def path_for(self, test_name: str) -> Path:
        """Return the cache file path for `test_name`."""
        return self.cache_dir / f"{sanitize_test_name(test_name)}.json"

    def compute_key(
        self,
        *,
        goal: str,
        url: str,
        step_index: int,
        marks: Sequence[ElementMark],
    ) -> str:
        """Compute a deterministic SHA-256 cache key from goal, URL path, step, and marks."""
        signatures = sorted(_mark_signature(m) for m in marks)
        canonical = {
            "goal": _normalize_goal(goal),
            "path": _normalize_url_path(url),
            "step_index": int(step_index),
            "marks": signatures,
        }
        payload = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def compute_extraction_key(
        self,
        *,
        prompt: str,
        url: str,
        schema_json: dict[str, Any],
    ) -> str:
        """Compute a deterministic SHA-256 extraction cache key."""
        return compute_extraction_key(prompt=prompt, url=url, schema_json=schema_json)

    def _read_document(self, path: Path) -> dict[str, Any]:
        if not path.exists():
            return {"version": 1, "entries": {}, "extractions": {}}
        try:
            raw = path.read_text(encoding="utf-8")
            decoded = json.loads(raw)
        except (OSError, ValueError) as exc:
            raise ReplayCacheError(f"Corrupt replay cache file {path}: {exc}") from exc

        if not isinstance(decoded, dict):
            raise ReplayCacheError(
                f"Invalid replay cache structure in {path}: expected JSON object"
            )

        if "entries" not in decoded and "extractions" not in decoded:
            return {"version": 1, "entries": dict(decoded), "extractions": {}}

        doc = dict(decoded)
        entries = doc.get("entries")
        if entries is None:
            doc["entries"] = {}
        elif not isinstance(entries, dict):
            raise ReplayCacheError(
                f"Invalid replay cache 'entries' in {path}: expected JSON object"
            )
        else:
            doc["entries"] = dict(entries)

        extractions = doc.get("extractions")
        if extractions is None:
            doc["extractions"] = {}
        elif not isinstance(extractions, dict):
            raise ReplayCacheError(
                f"Invalid replay cache 'extractions' in {path}: expected JSON object"
            )
        else:
            doc["extractions"] = dict(extractions)

        return doc

    def _read_entries(self, path: Path) -> dict[str, Any]:
        return dict(self._read_document(path)["entries"])

    def _write_document(self, path: Path, document: dict[str, Any]) -> Path:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(document, indent=2, sort_keys=True)

        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.cache_dir),
            prefix=".tmp-replay-",
            suffix=".json",
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(serialized)
                handle.flush()
                os.fsync(handle.fileno())
            for attempt in range(5):
                try:
                    os.replace(tmp_path, path)
                    break
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.005)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

        return path

    def get_action(self, test_name: str, key: str) -> AgentAction | None:
        """Look up a cached `AgentAction` by `test_name` and `key`, or `None` on miss."""
        path = self.path_for(test_name)
        with _lock_for_path(path):
            entries = self._read_entries(path)
        raw_action = entries.get(key)
        if raw_action is None:
            return None
        try:
            return AgentAction.model_validate(raw_action)
        except ValidationError as exc:
            raise ReplayCacheError(
                f"Corrupt cached AgentAction for key={key!r} in {path}: {exc}"
            ) from exc

    def put_action(self, test_name: str, key: str, action: AgentAction) -> Path:
        """Atomically persist `(key -> action)` into the JSON cache file for `test_name`."""
        path = self.path_for(test_name)
        with _lock_for_path(path):
            doc = self._read_document(path)
            entries = dict(doc.get("entries") or {})
            entries[key] = action.model_dump(mode="json")

            doc["version"] = doc.get("version", 1)
            doc["test_name"] = test_name
            doc["entries"] = entries
            if not doc.get("extractions"):
                doc.pop("extractions", None)
            return self._write_document(path, doc)

    def get_extraction(self, test_name: str, key: str) -> dict[str, Any] | None:
        """Look up a cached live-DOM extraction recipe by `test_name` and `key`."""
        path = self.path_for(test_name)
        with _lock_for_path(path):
            doc = self._read_document(path)
        extractions = doc.get("extractions") or {}
        raw_recipe = extractions.get(key)
        if raw_recipe is None:
            return None
        if not isinstance(raw_recipe, dict):
            raise ReplayCacheError(
                f"Corrupt cached extraction recipe for key={key!r} in {path}: expected JSON object"
            )
        return dict(raw_recipe)

    def put_extraction(self, test_name: str, key: str, recipe: dict[str, Any]) -> Path:
        """Atomically persist `(key -> recipe)` under `'extractions'` while preserving `'entries'`."""
        path = self.path_for(test_name)
        with _lock_for_path(path):
            doc = self._read_document(path)
            extractions = dict(doc.get("extractions") or {})
            extractions[key] = dict(recipe)

            doc["version"] = doc.get("version", 1)
            doc["test_name"] = test_name
            doc["entries"] = dict(doc.get("entries") or {})
            doc["extractions"] = extractions
            return self._write_document(path, doc)

    def invalidate(self, test_name: str) -> None:
        """Delete the replay cache file for `test_name` if it exists."""
        path = self.path_for(test_name)
        with _lock_for_path(path):
            path.unlink(missing_ok=True)
