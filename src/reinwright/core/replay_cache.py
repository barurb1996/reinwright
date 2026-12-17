"""Deterministic file-backed AI action replay cache ("Record Once, Replay at Zero Cost").

Stores `(key -> AgentAction)` mappings per test in atomic JSON files under
`cache_dir / "<sanitized_test_name>.json"` so subsequent CI runs replay without
LLM calls (`CacheMode.REPLAY`) or heal only broken steps (`CacheMode.HEAL`).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from pydantic import ValidationError

from reinwright.exceptions import ReplayCacheError
from reinwright.types import AgentAction, ElementMark

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.RLock] = {}
_HELD_LOCK_DEPTHS: dict[tuple[str, int], int] = {}
_HELD_LOCK_TOKENS: dict[tuple[str, int], str] = {}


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


class FileLock:
    """Cross-process and cross-thread atomic lockfile using stdlib ``O_CREAT | O_EXCL``.

    Combines an in-process per-path :class:`threading.RLock` with an atomic lockfile
    created via ``os.open(..., os.O_CREAT | os.O_EXCL | os.O_WRONLY)``, stale-lock
    recovery, and safe owner-checked cleanup on exit. Works reliably across Linux,
    macOS, Windows, and WSL/UNC filesystems with zero third-party dependencies.
    """

    def __init__(
        self,
        target_path: str | Path,
        *,
        timeout_s: float = 10.0,
        stale_after_s: float = 30.0,
        poll_interval_s: float = 0.005,
        max_poll_interval_s: float = 0.05,
    ) -> None:
        raw = Path(target_path)
        self.lock_path: Path = raw if raw.name.endswith(".lock") else Path(f"{raw}.lock")
        self.timeout_s = max(0.0, float(timeout_s))
        self.stale_after_s = max(0.0, float(stale_after_s))
        self.poll_interval_s = max(0.001, float(poll_interval_s))
        self.max_poll_interval_s = max(self.poll_interval_s, float(max_poll_interval_s))
        self._canonical_key = _canonical_lock_key(self.lock_path)
        self._thread_lock: threading.RLock = _lock_for_path(self.lock_path)
        self._acquired = False

    def acquire(self) -> FileLock:
        """Acquire both the in-process lock and cross-process atomic lockfile."""
        self._thread_lock.acquire()
        tid = threading.get_ident()
        owner_key = (self._canonical_key, tid)

        with _PATH_LOCKS_GUARD:
            depth = _HELD_LOCK_DEPTHS.get(owner_key, 0)
            if depth > 0:
                _HELD_LOCK_DEPTHS[owner_key] = depth + 1
                self._acquired = True
                return self

        deadline = time.monotonic() + self.timeout_s
        sleep_s = self.poll_interval_s
        token = f"{os.getpid()}:{tid}:{time.monotonic_ns()}"

        try:
            self.lock_path.parent.mkdir(parents=True, exist_ok=True)
            while True:
                try:
                    fd = os.open(
                        str(self.lock_path),
                        os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                        0o600,
                    )
                except FileExistsError:
                    if self._try_clear_stale_lock():
                        continue
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError(
                            f"Timed out after {self.timeout_s:.2f}s waiting for lock "
                            f"{self.lock_path}"
                        ) from None
                    time.sleep(min(sleep_s, remaining))
                    sleep_s = min(sleep_s * 1.5, self.max_poll_interval_s)
                    continue
                except FileNotFoundError:
                    self.lock_path.parent.mkdir(parents=True, exist_ok=True)
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError(
                            f"Timed out after {self.timeout_s:.2f}s waiting for lock "
                            f"{self.lock_path}"
                        ) from None
                    time.sleep(min(sleep_s, remaining))
                    continue
                except PermissionError:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError(
                            f"Permission denied while acquiring lock {self.lock_path}"
                        ) from None
                    time.sleep(min(sleep_s, remaining))
                    sleep_s = min(sleep_s * 1.5, self.max_poll_interval_s)
                    continue

                try:
                    with contextlib.suppress(OSError):
                        os.write(fd, f"{token}\n".encode("ascii"))
                finally:
                    os.close(fd)

                with _PATH_LOCKS_GUARD:
                    _HELD_LOCK_DEPTHS[owner_key] = 1
                    _HELD_LOCK_TOKENS[owner_key] = token
                self._acquired = True
                return self
        except BaseException:
            self._thread_lock.release()
            raise

    def _try_clear_stale_lock(self) -> bool:
        try:
            stat_result = self.lock_path.stat()
        except FileNotFoundError:
            return True
        except OSError:
            return False

        age_s = time.time() - stat_result.st_mtime
        if age_s < self.stale_after_s:
            return False

        with contextlib.suppress(OSError):
            self.lock_path.unlink(missing_ok=True)
            return True
        return False

    def release(self) -> None:
        """Release the cross-process lockfile (if outermost) and in-process lock."""
        if not self._acquired:
            return
        self._acquired = False
        tid = threading.get_ident()
        owner_key = (self._canonical_key, tid)
        should_unlink = False
        expected_token: str | None = None

        try:
            with _PATH_LOCKS_GUARD:
                depth = _HELD_LOCK_DEPTHS.get(owner_key, 0)
                if depth <= 1:
                    _HELD_LOCK_DEPTHS.pop(owner_key, None)
                    expected_token = _HELD_LOCK_TOKENS.pop(owner_key, None)
                    should_unlink = True
                else:
                    _HELD_LOCK_DEPTHS[owner_key] = depth - 1

            if should_unlink:
                self._unlink_if_owned(expected_token)
        finally:
            self._thread_lock.release()

    def _unlink_if_owned(self, expected_token: str | None) -> None:
        if expected_token is not None:
            try:
                content = self.lock_path.read_text(encoding="ascii").strip()
                if content and content != expected_token:
                    return
            except OSError:
                return
        with contextlib.suppress(OSError):
            self.lock_path.unlink(missing_ok=True)

    def __enter__(self) -> FileLock:
        return self.acquire()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


def atomic_write_json(
    path: str | Path,
    payload: Any,
    *,
    indent: int = 2,
    sort_keys: bool = True,
) -> Path:
    """Atomically write JSON to *path* using a same-dir temp file, fsync, and replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=indent, sort_keys=sort_keys)

    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=".tmp-json-",
        suffix=".json",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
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

    return target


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
    scheme = parsed.scheme.lower()
    if scheme and scheme not in ("http", "https"):
        path = parsed.path or ""
        return f"{scheme}://{parsed.netloc}{path}"
    path = parsed.path or "/"
    return path


def element_fingerprint(mark: ElementMark) -> dict[str, Any]:
    """Build a deterministic attribute fingerprint for a web or mobile `ElementMark`."""
    return {
        "tag": mark.tag,
        "role": mark.role,
        "name": mark.name,
        "text": mark.text,
        "placeholder": mark.placeholder,
        "aria_label": mark.aria_label,
        "input_type": mark.input_type,
        "selector": mark.selector,
        "accessibility_id": mark.accessibility_id or "",
        "resource_id": mark.resource_id or "",
        "element_class": mark.element_class or "",
        "platform_xpath": mark.platform_xpath or "",
    }


def _as_fingerprint_dict(item: ElementMark | Mapping[str, Any]) -> dict[str, str]:
    raw = element_fingerprint(item) if isinstance(item, ElementMark) else dict(item)
    return {
        "tag": str(raw.get("tag") or "").strip().lower(),
        "role": str(raw.get("role") or "").strip().lower(),
        "name": str(raw.get("name") or "").strip().lower(),
        "text": str(raw.get("text") or "").strip().lower(),
        "placeholder": str(raw.get("placeholder") or "").strip().lower(),
        "aria_label": str(raw.get("aria_label") or "").strip().lower(),
        "input_type": str(raw.get("input_type") or "").strip().lower(),
        "selector": str(raw.get("selector") or "").strip(),
        "accessibility_id": str(raw.get("accessibility_id") or "").strip(),
        "resource_id": str(raw.get("resource_id") or "").strip(),
        "element_class": str(raw.get("element_class") or "").strip(),
        "platform_xpath": str(raw.get("platform_xpath") or "").strip(),
    }


def compute_mark_similarity(
    reference: ElementMark | Mapping[str, Any],
    candidate: ElementMark | Mapping[str, Any],
) -> float:
    """Compute a deterministic `[0.0, 1.0]` similarity score between two marks.

    Strong weight is given to exact mobile `accessibility_id` and `resource_id`
    matches as well as `element_class`, while still supporting web selectors
    and accessible names/text.
    """
    a = _as_fingerprint_dict(reference)
    b = _as_fingerprint_dict(candidate)

    weighted_fields: tuple[tuple[str, float], ...] = (
        ("accessibility_id", 0.45),
        ("resource_id", 0.40),
        ("selector", 0.25),
        ("element_class", 0.15),
        ("name", 0.15),
        ("text", 0.15),
        ("aria_label", 0.12),
        ("placeholder", 0.08),
        ("tag", 0.08),
        ("role", 0.06),
        ("input_type", 0.05),
    )

    matched_weight = 0.0
    total_weight = 0.0
    for field, weight in weighted_fields:
        va = a[field]
        vb = b[field]
        if not va and not vb:
            continue
        total_weight += weight
        if va and vb and va == vb:
            matched_weight += weight

    if total_weight <= 0.0:
        return 0.0
    return min(1.0, matched_weight / total_weight)


def find_matching_mark(
    reference: ElementMark | Mapping[str, Any],
    candidates: Sequence[ElementMark],
    *,
    min_score: float = 0.5,
) -> ElementMark | None:
    """Return the best matching candidate mark above `min_score`, or `None`."""
    if not candidates:
        return None
    ref = _as_fingerprint_dict(reference)
    ref_a11y = ref["accessibility_id"]
    ref_res = ref["resource_id"]

    # Immediate exact match on strong mobile identifiers when unambiguous.
    if ref_a11y:
        a11y_matches = [c for c in candidates if (c.accessibility_id or "").strip() == ref_a11y]
        if len(a11y_matches) == 1:
            return a11y_matches[0]
        if len(a11y_matches) > 1:
            candidates = a11y_matches

    if ref_res:
        res_matches = [c for c in candidates if (c.resource_id or "").strip() == ref_res]
        if len(res_matches) == 1:
            return res_matches[0]
        if len(res_matches) > 1:
            candidates = res_matches

    best_mark: ElementMark | None = None
    best_score = -1.0
    for candidate in candidates:
        score = compute_mark_similarity(ref, candidate)
        if score > best_score:
            best_score = score
            best_mark = candidate

    if best_mark is not None and best_score >= min_score:
        return best_mark
    return None


def _mark_signature(mark: ElementMark) -> tuple[Any, ...]:
    base: tuple[Any, ...] = (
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
    if (
        mark.accessibility_id is not None
        or mark.resource_id is not None
        or mark.element_class is not None
    ):
        return (
            *base,
            mark.accessibility_id or "",
            mark.resource_id or "",
            mark.element_class or "",
        )
    return base


class ReplayCacheStore:
    """Atomic JSON file store mapping deterministic page-state keys to `AgentAction`s."""

    def __init__(
        self,
        cache_dir: str | Path = ".reinwright-cache",
        *,
        lock_timeout_s: float = 10.0,
        stale_lock_s: float = 30.0,
    ) -> None:
        self.cache_dir = Path(cache_dir)
        self.lock_timeout_s = float(lock_timeout_s)
        self.stale_lock_s = float(stale_lock_s)

    def _file_lock(self, path: Path) -> FileLock:
        return FileLock(
            path,
            timeout_s=self.lock_timeout_s,
            stale_after_s=self.stale_lock_s,
        )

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
        return atomic_write_json(path, document, indent=2, sort_keys=True)

    def get_action(self, test_name: str, key: str) -> AgentAction | None:
        """Look up a cached `AgentAction` by `test_name` and `key`, or `None` on miss."""
        path = self.path_for(test_name)
        if not path.parent.exists():
            return None
        with self._file_lock(path):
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
        with self._file_lock(path):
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
        if not path.parent.exists():
            return None
        with self._file_lock(path):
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
        with self._file_lock(path):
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
        if not path.parent.exists():
            return
        with self._file_lock(path):
            path.unlink(missing_ok=True)


__all__ = [
    "FileLock",
    "ReplayCacheStore",
    "atomic_write_json",
    "compute_extraction_key",
    "compute_mark_similarity",
    "element_fingerprint",
    "find_matching_mark",
    "sanitize_test_name",
]
