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
import weakref
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse

from pydantic import ValidationError

from reinwright.exceptions import ReplayCacheError
from reinwright.types import ActionType, AgentAction, ElementMark

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_DIGITS_RE = re.compile(r"\d+")
_VOLATILE_QUERY_PARAMS: frozenset[str] = frozenset(
    {
        "token",
        "access_token",
        "id_token",
        "csrf",
        "csrf_token",
        "nonce",
        "state",
        "session",
        "session_id",
        "sid",
        "utm",
        "fbclid",
        "gclid",
        "msclkid",
        "_t",
        "ts",
        "timestamp",
        "cb",
        "cachebust",
        "cache_bust",
        "sig",
        "signature",
        "expires",
    }
)
_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: weakref.WeakValueDictionary[str, threading.RLock] = weakref.WeakValueDictionary()
_HELD_LOCK_DEPTHS: dict[tuple[str, int], int] = {}
_HELD_LOCK_TOKENS: dict[tuple[str, int], str] = {}
_HELD_LOCK_IDENTITIES: dict[tuple[str, int], tuple[int, int] | None] = {}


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

                lock_identity: tuple[int, int] | None = None
                token_written = False
                try:
                    with contextlib.suppress(OSError):
                        os.write(fd, f"{token}\n".encode("ascii"))
                        token_written = True
                    with contextlib.suppress(OSError):
                        st = os.fstat(fd)
                        if st.st_ino:
                            lock_identity = (st.st_dev, st.st_ino)
                finally:
                    os.close(fd)

                with _PATH_LOCKS_GUARD:
                    _HELD_LOCK_DEPTHS[owner_key] = 1
                    if token_written:
                        _HELD_LOCK_TOKENS[owner_key] = token
                    else:
                        _HELD_LOCK_TOKENS.pop(owner_key, None)
                    _HELD_LOCK_IDENTITIES[owner_key] = lock_identity
                self._acquired = True
                return self
        except BaseException:
            self._thread_lock.release()
            raise

    def _try_clear_stale_lock(self) -> bool:
        try:
            stat1 = os.lstat(self.lock_path)
        except FileNotFoundError:
            return True
        except OSError:
            return False

        age_s = time.time() - stat1.st_mtime
        if age_s < self.stale_after_s:
            return False

        reaper_path = Path(f"{self.lock_path}.reaping")
        try:
            reaper_fd = os.open(
                str(reaper_path),
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
        except FileExistsError:
            with contextlib.suppress(OSError):
                reaper_stat = os.lstat(reaper_path)
                if (time.time() - reaper_stat.st_mtime) >= max(self.stale_after_s, 5.0):
                    reaper_path.unlink(missing_ok=True)
            return False
        except OSError:
            return False

        os.close(reaper_fd)
        try:
            try:
                stat2 = os.lstat(self.lock_path)
            except FileNotFoundError:
                return True
            except OSError:
                return False

            if (
                stat1.st_ino
                and stat2.st_ino
                and (stat2.st_dev, stat2.st_ino) != (stat1.st_dev, stat1.st_ino)
            ):
                return False
            if stat2.st_mtime_ns != stat1.st_mtime_ns:
                return False
            if (time.time() - stat2.st_mtime) < self.stale_after_s:
                return False

            with contextlib.suppress(OSError):
                self.lock_path.unlink(missing_ok=True)
                return True
            return False
        finally:
            with contextlib.suppress(OSError):
                reaper_path.unlink(missing_ok=True)

    def release(self) -> None:
        """Release the cross-process lockfile (if outermost) and in-process lock."""
        if not self._acquired:
            return
        self._acquired = False
        tid = threading.get_ident()
        owner_key = (self._canonical_key, tid)
        should_unlink = False
        expected_token: str | None = None
        expected_identity: tuple[int, int] | None = None

        try:
            with _PATH_LOCKS_GUARD:
                depth = _HELD_LOCK_DEPTHS.get(owner_key, 0)
                if depth <= 1:
                    _HELD_LOCK_DEPTHS.pop(owner_key, None)
                    expected_token = _HELD_LOCK_TOKENS.pop(owner_key, None)
                    expected_identity = _HELD_LOCK_IDENTITIES.pop(owner_key, None)
                    should_unlink = True
                else:
                    _HELD_LOCK_DEPTHS[owner_key] = depth - 1

            if should_unlink:
                self._unlink_if_owned(expected_token, expected_identity)
        finally:
            self._thread_lock.release()

    def _unlink_if_owned(
        self,
        expected_token: str | None,
        expected_identity: tuple[int, int] | None = None,
    ) -> None:
        try:
            st = os.lstat(self.lock_path)
        except OSError:
            return

        if (
            expected_identity is not None
            and st.st_ino
            and (st.st_dev, st.st_ino) != expected_identity
        ):
            return

        if expected_token is not None:
            try:
                fd = os.open(str(self.lock_path), os.O_RDONLY)
            except OSError:
                return
            try:
                fst = os.fstat(fd)
                if st.st_ino and fst.st_ino and (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                    return
                if (
                    expected_identity is not None
                    and fst.st_ino
                    and (fst.st_dev, fst.st_ino) != expected_identity
                ):
                    return
                content = os.read(fd, 256).decode("ascii", errors="replace").strip()
            except OSError:
                return
            finally:
                os.close(fd)
            if content != expected_token:
                return

        if expected_identity is not None:
            try:
                st_after = os.lstat(self.lock_path)
            except OSError:
                return
            if st_after.st_ino and (st_after.st_dev, st_after.st_ino) != expected_identity:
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


def sanitize_test_name(test_name: str, *, include_hash: bool = False) -> str:
    """Convert an arbitrary pytest nodeid or test name into a safe filename stem.

    When ``include_hash=True`` (used by :meth:`ReplayCacheStore.path_for`) or when
    the sanitized stem exceeds 120 characters, a deterministic 12-char SHA-256
    suffix is appended so distinct test names can never collide on disk.
    """
    raw = test_name.strip() or "default"
    cleaned = _SAFE_NAME_RE.sub("_", raw).strip("_.") or "default"
    if include_hash or len(cleaned) > 120:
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


def _normalize_query_string(query: str) -> str:
    """Return a sorted, deterministic query string with volatile tracking/token params stripped."""
    if not query:
        return ""
    kept: list[tuple[str, str]] = []
    for key, value in parse_qsl(query, keep_blank_values=True):
        low = key.strip().lower()
        if not low or low in _VOLATILE_QUERY_PARAMS or low.startswith("utm_"):
            continue
        kept.append((key, value))
    if not kept:
        return ""
    kept.sort()
    return urlencode(kept, doseq=False)


def _normalize_fragment(fragment: str) -> str:
    """Preserve SPA `#hash` routes while normalizing any embedded query string."""
    frag = fragment.strip()
    if not frag:
        return ""
    if "?" in frag:
        frag_route, frag_query = frag.split("?", 1)
        norm_fq = _normalize_query_string(frag_query)
        return f"{frag_route}?{norm_fq}" if norm_fq else frag_route
    return frag


def _normalize_url_path(url: str) -> str:
    if not url:
        return "/"
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme and scheme not in ("http", "https"):
        base = f"{scheme}://{parsed.netloc}{parsed.path or ''}"
    else:
        base = parsed.path or "/"
    norm_query = _normalize_query_string(parsed.query)
    norm_frag = _normalize_fragment(parsed.fragment)
    if norm_query:
        base = f"{base}?{norm_query}"
    if norm_frag:
        base = f"{base}#{norm_frag}"
    return base


def _compute_context_hash(
    *,
    context: str | None = None,
    data: Mapping[str, Any] | None = None,
) -> str | None:
    """Return a stable SHA-256 digest of optional `context` and `data`, or `None` if empty."""
    norm_ctx = (
        " ".join(context.strip().split())
        if isinstance(context, str) and context.strip()
        else None
    )
    has_data = data is not None and (not isinstance(data, Mapping) or len(data) > 0)
    if norm_ctx is None and not has_data:
        return None
    payload_obj: dict[str, Any] = {}
    if norm_ctx is not None:
        payload_obj["context"] = norm_ctx
    if has_data:
        payload_obj["data"] = data
    serialized = json.dumps(
        payload_obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _extract_native_ids(marks: Sequence[ElementMark]) -> list[str]:
    """Return sorted unique non-empty native mobile identifiers across `marks`."""
    found: set[str] = set()
    for m in marks:
        if m.accessibility_id and m.accessibility_id.strip():
            found.add(f"a11y:{m.accessibility_id.strip()}")
        if m.resource_id and m.resource_id.strip():
            found.add(f"res:{m.resource_id.strip()}")
    return sorted(found)


def _norm_counter_text(value: str) -> str:
    return _DIGITS_RE.sub("#", " ".join(value.strip().lower().split()))


def _fingerprint_matches_page_structure(
    recorded_fp: Mapping[str, Any],
    candidates: Sequence[ElementMark],
) -> bool:
    """Return True if a recorded page mark still resembles an element in `candidates`."""
    if find_matching_mark(recorded_fp, candidates, min_score=0.5) is not None:
        return True
    ref = _as_fingerprint_dict(recorded_fp)
    ref_tag = ref["tag"]
    ref_role = ref["role"]
    ref_name_norm = _norm_counter_text(ref["name"]) if ref["name"] else ""
    ref_text_norm = _norm_counter_text(ref["text"]) if ref["text"] else ""
    if not ref_name_norm and not ref_text_norm:
        return False
    for cand in candidates:
        if ref_tag and cand.tag.strip().lower() != ref_tag:
            continue
        if ref_role and cand.role.strip().lower() != ref_role:
            continue
        cand_name_norm = _norm_counter_text(cand.name) if cand.name else ""
        cand_text_norm = _norm_counter_text(cand.text) if cand.text else ""
        if (ref_name_norm and cand_name_norm == ref_name_norm) or (
            ref_text_norm and cand_text_norm == ref_text_norm
        ):
            return True
    return False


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
        "context": mark.context,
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
        "context": str(raw.get("context") or "").strip().lower(),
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
    matches as well as `element_class`, while still supporting web selectors,
    container `context`, and accessible names/text.
    """
    a = _as_fingerprint_dict(reference)
    b = _as_fingerprint_dict(candidate)

    weighted_fields: tuple[tuple[str, float], ...] = (
        ("accessibility_id", 0.45),
        ("resource_id", 0.40),
        ("selector", 0.25),
        ("context", 0.20),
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
        """Return the collision-resistant cache file path for `test_name`."""
        return self.cache_dir / f"{sanitize_test_name(test_name, include_hash=True)}.json"

    def _legacy_path_for(self, test_name: str) -> Path:
        """Return the legacy unhashed cache file path for backward-compatible reads."""
        return self.cache_dir / f"{sanitize_test_name(test_name, include_hash=False)}.json"

    def compute_key(
        self,
        *,
        goal: str,
        url: str,
        step_index: int,
        marks: Sequence[ElementMark],
        context: str | None = None,
        data: Mapping[str, Any] | None = None,
    ) -> str:
        """Compute a deterministic SHA-256 cache key from goal, URL, step, marks, and inputs."""
        signatures = sorted(_mark_signature(m) for m in marks)
        canonical: dict[str, Any] = {
            "goal": _normalize_goal(goal),
            "path": _normalize_url_path(url),
            "step_index": int(step_index),
            "marks": signatures,
        }
        ctx_hash = _compute_context_hash(context=context, data=data)
        if ctx_hash is not None:
            canonical["context_hash"] = ctx_hash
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
            return {"version": 1, "entries": {}, "extractions": {}, "entry_meta": {}}
        try:
            raw = path.read_text(encoding="utf-8")
            decoded = json.loads(raw)
        except FileNotFoundError:
            return {"version": 1, "entries": {}, "extractions": {}, "entry_meta": {}}
        except (OSError, ValueError) as exc:
            raise ReplayCacheError(f"Corrupt replay cache file {path}: {exc}") from exc

        if not isinstance(decoded, dict):
            raise ReplayCacheError(
                f"Invalid replay cache structure in {path}: expected JSON object"
            )

        if (
            "entries" not in decoded
            and "extractions" not in decoded
            and "entry_meta" not in decoded
        ):
            return {"version": 1, "entries": dict(decoded), "extractions": {}, "entry_meta": {}}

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

        entry_meta = doc.get("entry_meta")
        if entry_meta is None:
            doc["entry_meta"] = {}
        elif not isinstance(entry_meta, dict):
            raise ReplayCacheError(
                f"Invalid replay cache 'entry_meta' in {path}: expected JSON object"
            )
        else:
            doc["entry_meta"] = dict(entry_meta)

        return doc

    def _read_entries(self, path: Path) -> dict[str, Any]:
        return dict(self._read_document(path)["entries"])

    def _write_document(self, path: Path, document: dict[str, Any]) -> Path:
        return atomic_write_json(path, document, indent=2, sort_keys=True)

    def _read_document_for_test(self, test_name: str) -> tuple[Path, dict[str, Any]] | None:
        """Lock-free atomic read of a test's cache document with legacy filename fallback."""
        primary = self.path_for(test_name)
        if not primary.parent.exists():
            return None
        if primary.exists():
            return primary, self._read_document(primary)
        legacy = self._legacy_path_for(test_name)
        if legacy != primary and legacy.exists():
            doc = self._read_document(legacy)
            stored_name = doc.get("test_name")
            if stored_name is None or stored_name == test_name:
                return legacy, doc
        return None

    def get_action(self, test_name: str, key: str) -> AgentAction | None:
        """Look up a cached `AgentAction` by `test_name` and `key`, or `None` on miss."""
        loaded = self._read_document_for_test(test_name)
        if loaded is None:
            return None
        path, doc = loaded
        entries = doc.get("entries") or {}
        raw_action = entries.get(key)
        if raw_action is None:
            return None
        try:
            return AgentAction.model_validate(raw_action)
        except ValidationError as exc:
            raise ReplayCacheError(
                f"Corrupt cached AgentAction for key={key!r} in {path}: {exc}"
            ) from exc

    def get_entry_meta(self, test_name: str, key: str) -> dict[str, Any] | None:
        """Look up stored metadata (including `target_fingerprint`) for a cached entry."""
        loaded = self._read_document_for_test(test_name)
        if loaded is None:
            return None
        _, doc = loaded
        entry_meta = doc.get("entry_meta") or {}
        raw_meta = entry_meta.get(key)
        if raw_meta is None:
            return None
        return dict(raw_meta) if isinstance(raw_meta, dict) else None

    def _read_document_for_write(self, test_name: str, primary: Path) -> dict[str, Any]:
        """Read the primary cache file, migrating legacy unhashed entries on first write."""
        if primary.exists():
            return self._read_document(primary)
        legacy = self._legacy_path_for(test_name)
        if legacy != primary and legacy.exists():
            legacy_doc = self._read_document(legacy)
            stored_name = legacy_doc.get("test_name")
            if stored_name is None or stored_name == test_name:
                return legacy_doc
        return self._read_document(primary)

    def put_action(
        self,
        test_name: str,
        key: str,
        action: AgentAction,
        *,
        marks: Sequence[ElementMark] | None = None,
        target_mark: ElementMark | None = None,
        target_fingerprint: Mapping[str, Any] | None = None,
        destination_mark: ElementMark | None = None,
        destination_fingerprint: Mapping[str, Any] | None = None,
        goal: str | None = None,
        url: str | None = None,
        step_index: int | None = None,
        context: str | None = None,
        data: Mapping[str, Any] | None = None,
        replace_stale: bool = False,
    ) -> Path:
        """Atomically persist `(key -> action)` and optional target fingerprint metadata."""
        resolved_target_fp: dict[str, Any] | None = None
        if target_fingerprint is not None:
            resolved_target_fp = dict(target_fingerprint)
        elif target_mark is not None:
            resolved_target_fp = element_fingerprint(target_mark)
        elif marks is not None and action.mark_id is not None:
            found_mark = next((m for m in marks if m.mark_id == action.mark_id), None)
            if found_mark is not None:
                resolved_target_fp = element_fingerprint(found_mark)

        resolved_dest_fp: dict[str, Any] | None = None
        if destination_fingerprint is not None:
            resolved_dest_fp = dict(destination_fingerprint)
        elif destination_mark is not None:
            resolved_dest_fp = element_fingerprint(destination_mark)
        elif marks is not None and action.target_mark_id is not None:
            found_dest = next((m for m in marks if m.mark_id == action.target_mark_id), None)
            if found_dest is not None:
                resolved_dest_fp = element_fingerprint(found_dest)

        meta: dict[str, Any] = {}
        if resolved_target_fp is not None:
            meta["target_fingerprint"] = resolved_target_fp
        if resolved_dest_fp is not None:
            meta["destination_fingerprint"] = resolved_dest_fp
        if goal is not None:
            meta["goal"] = _normalize_goal(goal)
        if url is not None:
            meta["path"] = _normalize_url_path(url)
        if step_index is not None:
            meta["step_index"] = int(step_index)
        ctx_hash = _compute_context_hash(context=context, data=data)
        if ctx_hash is not None:
            meta["context_hash"] = ctx_hash
        if marks is not None:
            native_ids = _extract_native_ids(marks)
            if native_ids:
                meta["native_ids"] = native_ids
            if action.mark_id is None:
                meta["page_fingerprints"] = [element_fingerprint(m) for m in marks[:60]]
        if meta:
            meta["recorded_at"] = time.time()

        path = self.path_for(test_name)
        with self._file_lock(path):
            doc = self._read_document_for_write(test_name, path)
            entries = dict(doc.get("entries") or {})
            entry_meta = dict(doc.get("entry_meta") or {})

            if replace_stale and goal is not None and url is not None and step_index is not None:
                norm_goal = meta["goal"]
                norm_path = meta["path"]
                target_step = meta["step_index"]
                target_ctx_hash = meta.get("context_hash")
                stale_keys = [
                    existing_key
                    for existing_key, existing_meta in entry_meta.items()
                    if existing_key != key
                    and isinstance(existing_meta, Mapping)
                    and existing_meta.get("goal") == norm_goal
                    and existing_meta.get("path") == norm_path
                    and existing_meta.get("step_index") == target_step
                    and existing_meta.get("context_hash") == target_ctx_hash
                ]
                for stale_key in stale_keys:
                    entries.pop(stale_key, None)
                    entry_meta.pop(stale_key, None)

            entries[key] = action.model_dump(mode="json")
            if meta:
                entry_meta[key] = meta

            doc["version"] = doc.get("version", 1)
            doc["test_name"] = test_name
            doc["entries"] = entries
            if entry_meta:
                doc["entry_meta"] = entry_meta
            else:
                doc.pop("entry_meta", None)
            if not doc.get("extractions"):
                doc.pop("extractions", None)
            return self._write_document(path, doc)

    def find_fuzzy_action(
        self,
        test_name: str,
        *,
        goal: str,
        url: str,
        step_index: int,
        marks: Sequence[ElementMark],
        context: str | None = None,
        data: Mapping[str, Any] | None = None,
        min_score: float = 0.5,
    ) -> AgentAction | None:
        """Resolve a cached action via `target_fingerprint` + `find_matching_mark` on minor drift.

        Handles minor `mark_id` shifts and unrelated page counter changes (e.g.
        `"Inbox (3)" -> "Inbox (4)"`) while rejecting redesigned native screens or
        dissimilar pages.
        """
        loaded = self._read_document_for_test(test_name)
        if loaded is None:
            return None
        _, doc = loaded

        entries = doc.get("entries") or {}
        entry_meta = doc.get("entry_meta") or {}
        if not entries or not entry_meta:
            return None

        norm_goal = _normalize_goal(goal)
        norm_path = _normalize_url_path(url)
        target_step = int(step_index)
        ctx_hash = _compute_context_hash(context=context, data=data)

        candidates: list[tuple[float, str, dict[str, Any]]] = []
        for entry_key, meta in entry_meta.items():
            if not isinstance(meta, dict) or entry_key not in entries:
                continue
            if (
                meta.get("goal") == norm_goal
                and meta.get("path") == norm_path
                and meta.get("step_index") == target_step
                and meta.get("context_hash") == ctx_hash
            ):
                recorded_at = float(meta.get("recorded_at") or 0.0)
                candidates.append((recorded_at, entry_key, meta))

        if not candidates:
            return None

        candidates.sort(key=lambda item: item[0], reverse=True)
        current_native_ids = set(_extract_native_ids(marks))

        for _, entry_key, meta in candidates:
            raw_action = entries.get(entry_key)
            if raw_action is None:
                continue
            try:
                cached_action = AgentAction.model_validate(raw_action)
            except ValidationError:
                continue
            if cached_action.action == ActionType.FAIL:
                continue

            rec_native_ids = set(meta.get("native_ids") or ())
            if rec_native_ids and current_native_ids:
                missing_ids = rec_native_ids - current_native_ids
                added_ids = current_native_ids - rec_native_ids
                if missing_ids and added_ids:
                    continue

            if cached_action.mark_id is not None:
                target_fp = meta.get("target_fingerprint")
                if not isinstance(target_fp, Mapping) or not target_fp:
                    continue
                matched = find_matching_mark(target_fp, marks, min_score=min_score)
                if matched is None:
                    continue
                updates: dict[str, Any] = {"mark_id": matched.mark_id}
                if cached_action.target_mark_id is not None:
                    dest_fp = meta.get("destination_fingerprint")
                    if not isinstance(dest_fp, Mapping) or not dest_fp:
                        continue
                    matched_dest = find_matching_mark(dest_fp, marks, min_score=min_score)
                    if matched_dest is None:
                        continue
                    updates["target_mark_id"] = matched_dest.mark_id
                return cached_action.model_copy(update=updates)

            # Actions without a mark_id (e.g. DONE, SCROLL, SWIPE, HIDE_KEYBOARD)
            rec_fps = meta.get("page_fingerprints")
            if isinstance(rec_fps, list) and rec_fps:
                if not marks:
                    continue
                matched_count = sum(
                    1
                    for fp in rec_fps
                    if isinstance(fp, Mapping) and _fingerprint_matches_page_structure(fp, marks)
                )
                if (matched_count / len(rec_fps)) < 0.5:
                    continue
            return cached_action

        return None

    def get_extraction(self, test_name: str, key: str) -> dict[str, Any] | None:
        """Look up a cached live-DOM extraction recipe by `test_name` and `key`."""
        loaded = self._read_document_for_test(test_name)
        if loaded is None:
            return None
        path, doc = loaded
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
            doc = self._read_document_for_write(test_name, path)
            extractions = dict(doc.get("extractions") or {})
            extractions[key] = dict(recipe)

            doc["version"] = doc.get("version", 1)
            doc["test_name"] = test_name
            doc["entries"] = dict(doc.get("entries") or {})
            doc["extractions"] = extractions
            if not doc.get("entry_meta"):
                doc.pop("entry_meta", None)
            return self._write_document(path, doc)

    def invalidate(self, test_name: str) -> None:
        """Delete the replay cache file for `test_name` if it exists."""
        path = self.path_for(test_name)
        if not path.parent.exists():
            return
        with self._file_lock(path):
            path.unlink(missing_ok=True)
        legacy = self._legacy_path_for(test_name)
        if legacy != path and legacy.exists():
            with self._file_lock(legacy):
                if legacy.exists():
                    try:
                        doc = self._read_document(legacy)
                    except ReplayCacheError:
                        doc = {}
                    stored_name = doc.get("test_name")
                    if stored_name is None or stored_name == test_name:
                        legacy.unlink(missing_ok=True)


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
