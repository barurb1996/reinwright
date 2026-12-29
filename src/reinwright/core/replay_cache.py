"""Deterministic file-backed AI action replay cache ("Record Once, Replay at Zero Cost").

Stores `(key -> AgentAction)` mappings per test in atomic JSON files under
`cache_dir / "<sanitized_test_name>.json"` so subsequent CI runs replay without
LLM calls (`CacheMode.REPLAY`) or heal only broken steps (`CacheMode.HEAL`).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import socket
import tempfile
import threading
import time
import weakref
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import ValidationError

from reinwright.exceptions import ReplayCacheError
from reinwright.redaction import (
    REDACTED,
    is_sensitive_field,
    is_sensitive_key,
    is_sensitive_query_param,
    redact_inline_secrets,
    redact_url,
    scrub_secret_values,
)
from reinwright.types import ActionType, AgentAction, ElementMark

logger = logging.getLogger(__name__)

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_DIGITS_RE = re.compile(r"\d+")
_CSS_SINGLE_PASS_ESCAPE_RE = re.compile(r"\\(?:([0-9a-fA-F]{1,6})[ \t\r\n\f]?|([^\r\n\f]))")
_SELECTOR_ID_RE = re.compile(
    r"#((?:\\[0-9a-fA-F]{1,6}[ \t]?|\\.|:[rR][0-9a-zA-Z_-]+:|«[rR][0-9a-zA-Z_-]+»|[A-Za-z0-9_-])+)"
)
_SELECTOR_ID_ATTR_RE = re.compile(
    r"""\[\s*id\s*=\s*(?:"((?:\\.|[^"\\])+)"|'((?:\\.|[^'\\])+)'|([^\]\s]+))\s*\]"""
)
_CSS_IN_JS_CLASS_RE = re.compile(
    r"\.(?:css|sc|emotion|styled)-(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{5,}\b"
)
_UUID_RE = re.compile(
    r"(?i)(?:^|[-_])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:$|[-_])"
)
_INLINE_UUID_RE = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
)
_INLINE_HEX_HASH_RE = re.compile(r"(?i)\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,}\b")
_ISO_DATETIME_RE = re.compile(
    r"(?i)\b\d{4}-\d{2}-\d{2}(?:[t ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:z|[+-]\d{2}:?\d{2})?)?\b"
)
_SLASH_DATE_RE = re.compile(r"\b\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b")
_MONTH_NAME = (
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|"
    r"jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
)
_NAMED_DATE_MDY_RE = re.compile(
    rf"(?i)\b{_MONTH_NAME}\.?\s+\d{{1,2}}(?:st|nd|rd|th)?(?:,?\s+\d{{4}})?\b"
)
_NAMED_DATE_DMY_RE = re.compile(
    rf"(?i)\b\d{{1,2}}(?:st|nd|rd|th)?\s+{_MONTH_NAME}\.?(?:,?\s+\d{{4}})?\b"
)
_CLOCK_TIME_RE = re.compile(r"(?i)\b\d{1,2}:\d{2}(?::\d{2})?(?:\s*[ap]\.?m\.?)?\b")
_REL_TIME_RE = re.compile(
    r"(?i)\b(?:"
    r"just\s+now|a\s+moment\s+ago|moments\s+ago|a\s+few\s+seconds\s+ago|"
    r"less\s+than\s+a\s+minute\s+ago|"
    r"(?:about\s+|~\s*)?(?:\d+|a|an)\s+"
    r"(?:sec(?:ond)?s?|min(?:ute)?s?|hrs?|hours?|days?|wks?|weeks?|mos?|months?|yrs?|years?)\s+ago|"
    r"\d+\s*[smhdw]\s+ago|"
    r"in\s+(?:\d+|a|an)\s+"
    r"(?:sec(?:ond)?s?|min(?:ute)?s?|hrs?|hours?|days?|wks?|weeks?|mos?|months?|yrs?|years?)"
    r")\b"
)
_CURRENCY_NUM_RE = re.compile(r"[$€£¥₹₩₽₺₴₫₿¢]\s*\d[\d,]*(?:\.\d+)?")
_BADGE_COUNTER_RE = re.compile(r"[\(\[]\s*\d[\d,]*\+?\s*[\)\]]")
_STANDALONE_NUM_RE = re.compile(r"\b\d[\d,]*(?:\.\d+)?\+?")

_EPHEMERAL_ID_PATTERNS: tuple[re.Pattern[str], ...] = (
    # React useId() (:r1:, :R1a:, «r1», _r_1_) standalone or embedded
    re.compile(r"(?i)^(?::[r][0-9a-z_-]+:?|«[r][0-9a-z_-]+»|_r_[0-9a-z_-]+_)$"),
    re.compile(r"(?i):[r][0-9a-z]+:"),
    re.compile(r"(?i)«[r][0-9a-z]+»"),
    # MUI generated IDs (e.g. mui-98431, mui-p-12345-T-1; preserves semantic mui-theme-toggle)
    re.compile(r"(?i)^mui-(?:p-)?\d+(?:-[a-z0-9_-]+)?$"),
    # Radix UI generated IDs (e.g. radix-:r1:, radix-123, radix-wrapper-9)
    re.compile(r"(?i)^radix-(?:[:«]|[a-z0-9_-]*\d+[a-z0-9_-]*)$"),
    # Chakra UI / Ark / Zag / Headless UI / Downshift / React-Aria / React-Select / Mantine / Ember / Material
    re.compile(r"(?i)^chakra-[a-z0-9_-]*\d+[a-z0-9_-]*$"),
    re.compile(r"(?i)^headlessui-[a-z0-9_-]+-\d+$"),
    re.compile(
        r"(?i)^(?:field|menu-button|menu-list|accordion-button|popover-trigger|"
        r"popover-content|tabs|tooltip|dialog|modal|drawer)-\d{2,}(?:[-_][a-z0-9_-]+)?$"
    ),
    re.compile(r"(?i)^react-aria-?\d+(?:-[a-z0-9_-]+)?$"),
    re.compile(r"(?i)^react-select-\d+-[a-z0-9_-]+$"),
    re.compile(r"(?i)^downshift-\d+-[a-z0-9_-]+$"),
    re.compile(r"(?i)^mantine-(?=[a-z0-9]*\d)[a-z0-9]{6,}$"),
    re.compile(
        r"(?i)^(?:ember\d+|ng-c\d+|mat-input-\d+|mat-mdc-[a-z0-9-]+-\d+|"
        r"cdk-overlay-\d+|rc_select_\d+|rc-tabs-\d+-[a-z0-9-]+|el-id-\d+-\d+)$"
    ),
    # Pure numeric IDs or long numeric suffixes (>= 4 digits, e.g. comp-98431, item_1712345678)
    re.compile(r"^\d+$"),
    re.compile(r"[-_]\d{4,}$"),
    # Pure hex hash (>= 6 chars with both digit and hex letter, or >= 16 hex chars)
    re.compile(r"(?i)^(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{6,}$"),
    re.compile(r"(?i)^[0-9a-f]{16,}$"),
    # Suffixed hex hash (e.g. btn-9f8e7d6c, item_a1b2c3)
    re.compile(r"(?i)[-_](?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{6,}$"),
)

_LOCK_KV_RE = re.compile(r"\b(pid|tid|ns|host)=([^\s;]+)")
_LOCK_LEGACY_PID_RE = re.compile(r"^(\d+):\d+:\d+$")

ENV_SECRET_REF_RE = re.compile(r"^\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}$")
DATA_SECRET_REF_RE = re.compile(r"^\$\{DATA:([A-Za-z0-9_.-]+)\}$")
_EXTRA_SENSITIVE_FIELD_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])"
    r"(?:otp|totp|mfa|2fa|passphrase|security[\s_-]?code|verification[\s_-]?code|"
    r"recovery[\s_-]?code|auth[\s_-]?code|one[\s_-]?time)"
    r"(?![A-Za-z0-9])"
)
_TEST_ID_SELECTOR_RE = re.compile(
    r"""\[\s*(data-test(?:-id|id)?)\s*=\s*(?:"((?:\\.|[^"\\])+)"|'((?:\\.|[^'\\])+)'|([^\]\s]+))\s*\]"""
)
_DESCENDANT_COMBINATOR_RE = re.compile(r"[\s>+~]")
_HTML_NAME_ATTR_RE = re.compile(
    r"""\[\s*name\s*=\s*(?:"((?:\\.|[^"\\])+)"|'((?:\\.|[^'\\])+)'|([^\]\s]+))\s*\]"""
)
_VOLATILE_QUERY_PARAMS: frozenset[str] = frozenset(
    [
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "oauth_token",
        "oauth_verifier",
        "request_token",
        "csrf",
        "csrf_token",
        "xsrf",
        "xsrf_token",
        "nonce",
        "state",
        "session",
        "session_id",
        "sid",
        "code",
        "otp",
        "totp",
        "mfa",
        "2fa",
        "auth",
        "authorization",
        "key",
        "api_key",
        "apikey",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "passcode",
        "pin",
        "private_key",
        "credential",
        "assertion",
        "samlresponse",
        "saml_response",
        "samlrequest",
        "saml_request",
        "jwt",
        "bearer",
        "ticket",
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
    ]
)
_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: weakref.WeakValueDictionary[str, threading.RLock] = weakref.WeakValueDictionary()
_HELD_LOCK_DEPTHS: dict[tuple[str, int], int] = {}
_HELD_LOCK_TOKENS: dict[tuple[str, int], str] = {}
_HELD_LOCK_IDENTITIES: dict[tuple[str, int], tuple[int, int] | None] = {}
_LOCAL_HOST_ID: str = re.sub(r"[^A-Za-z0-9_.-]+", "_", socket.gethostname() or "localhost")[:64]


def _reset_process_lock_state() -> None:
    """Clear per-process lock tracking structures cleanly after ``os.fork()``."""
    global _PATH_LOCKS_GUARD
    _PATH_LOCKS_GUARD = threading.Lock()
    _PATH_LOCKS.clear()
    _HELD_LOCK_DEPTHS.clear()
    _HELD_LOCK_TOKENS.clear()
    _HELD_LOCK_IDENTITIES.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_process_lock_state)


def _cleanup_dead_thread_lock_entries() -> None:
    """Prune lock-tracking entries owned by dead threads (hold ``_PATH_LOCKS_GUARD``)."""
    if not (_HELD_LOCK_DEPTHS or _HELD_LOCK_TOKENS or _HELD_LOCK_IDENTITIES):
        return
    live_tids = {t.ident for t in threading.enumerate() if t.ident is not None}
    all_keys = set(_HELD_LOCK_DEPTHS) | set(_HELD_LOCK_TOKENS) | set(_HELD_LOCK_IDENTITIES)
    for owner_key in (k for k in all_keys if k[1] not in live_tids):
        _HELD_LOCK_DEPTHS.pop(owner_key, None)
        _HELD_LOCK_TOKENS.pop(owner_key, None)
        _HELD_LOCK_IDENTITIES.pop(owner_key, None)


def _is_pid_alive(pid: int) -> bool:
    """Return True if process *pid* exists on the local host (fail-safe True on unknown OSError)."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def _parse_lock_metadata(raw: str) -> tuple[int | None, str | None]:
    """Parse ``(pid, host)`` from a lockfile payload (v2 KV, JSON, or v1 ``pid:tid:ns``)."""
    if not (text := raw.strip()):
        return None, None
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except ValueError:
            return None, None
        if not isinstance(parsed, Mapping):
            return None, None
        raw_pid, raw_host = parsed.get("pid"), parsed.get("host")
        pid = raw_pid if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) else None
        host = raw_host.strip() if isinstance(raw_host, str) and raw_host.strip() else None
        return pid, host
    if "pid" in (kv := dict(_LOCK_KV_RE.findall(text))):
        try:
            return int(kv["pid"]), kv.get("host") or None
        except ValueError:
            return None, kv.get("host") or None
    legacy = _LOCK_LEGACY_PID_RE.match(text)
    return (int(legacy.group(1)), None) if legacy is not None else (None, None)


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
        max_stale_after_s: float | None = None,
        poll_interval_s: float = 0.005,
        max_poll_interval_s: float = 0.05,
    ) -> None:
        raw = Path(target_path)
        self.lock_path: Path = raw if raw.name.endswith(".lock") else Path(f"{raw}.lock")
        self.timeout_s = max(0.0, float(timeout_s))
        self.stale_after_s = max(0.0, float(stale_after_s))
        self.max_stale_after_s = (
            max(self.stale_after_s, float(max_stale_after_s))
            if max_stale_after_s is not None
            else max(self.stale_after_s * 5.0, 120.0)
        )
        self.poll_interval_s = max(0.001, float(poll_interval_s))
        self.max_poll_interval_s = max(self.poll_interval_s, float(max_poll_interval_s))
        self._canonical_key = _canonical_lock_key(self.lock_path)
        self._thread_lock: threading.RLock = _lock_for_path(self.lock_path)
        self._acquired = False
        self._owner_tid: int | None = None

    def touch(self) -> bool:
        """Refresh the lockfile ``mtime`` heartbeat while held by this owner."""
        if not self._acquired:
            return False
        try:
            os.utime(self.lock_path, None)
        except OSError:
            return False
        return True

    def acquire(self) -> FileLock:
        """Acquire both the in-process lock and cross-process atomic lockfile."""
        self._thread_lock.acquire()
        tid = threading.get_ident()
        owner_key = (self._canonical_key, tid)

        with _PATH_LOCKS_GUARD:
            _cleanup_dead_thread_lock_entries()
            depth = _HELD_LOCK_DEPTHS.get(owner_key, 0)
            if depth > 0:
                _HELD_LOCK_DEPTHS[owner_key] = depth + 1
                self._acquired = True
                self._owner_tid = tid
                return self

        deadline = time.monotonic() + self.timeout_s
        sleep_s = self.poll_interval_s
        token = f"pid={os.getpid()};tid={tid};ns={time.monotonic_ns()};host={_LOCAL_HOST_ID}"

        try:
            self.lock_path.parent.mkdir(parents=True, exist_ok=True)
            while True:
                try:
                    fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                except (FileExistsError, FileNotFoundError, PermissionError) as exc:
                    if isinstance(exc, FileExistsError) and self._try_clear_stale_lock():
                        continue
                    if isinstance(exc, FileNotFoundError):
                        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
                    if (remaining := deadline - time.monotonic()) <= 0:
                        msg = (
                            f"Permission denied while acquiring lock {self.lock_path}"
                            if isinstance(exc, PermissionError)
                            else f"Timed out after {self.timeout_s:.2f}s waiting for lock {self.lock_path}"
                        )
                        raise TimeoutError(msg) from None
                    time.sleep(min(sleep_s, remaining))
                    if not isinstance(exc, FileNotFoundError):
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
                self._owner_tid = tid
                return self
        except BaseException:
            self._thread_lock.release()
            raise

    def _read_lock_metadata_safe(self) -> tuple[int | None, str | None]:
        """Best-effort lockfile metadata read without raising if lock vanished."""
        try:
            fd = os.open(str(self.lock_path), os.O_RDONLY)
        except OSError:
            return None, None
        try:
            raw = os.read(fd, 512).decode("ascii", errors="replace")
        except OSError:
            return None, None
        finally:
            os.close(fd)
        return _parse_lock_metadata(raw)

    def _try_clear_stale_lock(self) -> bool:
        try:
            stat1 = os.lstat(self.lock_path)
        except FileNotFoundError:
            return True
        except OSError:
            return False

        owner_pid, owner_host = self._read_lock_metadata_safe()
        same_host = owner_host is not None and owner_host == _LOCAL_HOST_ID
        pid_alive: bool | None = None
        if owner_pid is not None and (same_host or owner_host is None):
            pid_alive = _is_pid_alive(owner_pid)

        age_s = time.time() - stat1.st_mtime
        dead_same_host_owner = same_host and pid_alive is False
        hard_age_expired = age_s >= self.max_stale_after_s
        if not dead_same_host_owner:
            if age_s < self.stale_after_s:
                return False
            # Protect live same-host owners until the hard max-age cap (handles PID reuse /
            # cross-PID-namespace collisions when no heartbeat has refreshed mtime).
            if pid_alive is True and not hard_age_expired:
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
            if not dead_same_host_owner and (time.time() - stat2.st_mtime) < self.stale_after_s:
                return False
            if pid_alive is True and (time.time() - stat2.st_mtime) < self.max_stale_after_s:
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
        tid = self._owner_tid if self._owner_tid is not None else threading.get_ident()
        self._owner_tid = None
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
                _cleanup_dead_thread_lock_entries()

            if should_unlink:
                self._unlink_if_owned(expected_token, expected_identity)
        finally:
            self._thread_lock.release()

    def _unlink_if_owned(
        self, expected_token: str | None, expected_identity: tuple[int, int] | None = None
    ) -> None:
        def _matches_id(st_obj: os.stat_result) -> bool:
            return (
                expected_identity is None
                or not st_obj.st_ino
                or (st_obj.st_dev, st_obj.st_ino) == expected_identity
            )

        try:
            st = os.lstat(self.lock_path)
        except OSError:
            return
        if not _matches_id(st):
            return
        if expected_token is not None:
            try:
                fd = os.open(str(self.lock_path), os.O_RDONLY)
            except OSError:
                return
            try:
                fst = os.fstat(fd)
                if (
                    st.st_ino and fst.st_ino and (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino)
                ) or not _matches_id(fst):
                    return
                if os.read(fd, 256).decode("ascii", errors="replace").strip() != expected_token:
                    return
            except OSError:
                return
            finally:
                os.close(fd)
        if expected_identity is not None:
            try:
                if not _matches_id(os.lstat(self.lock_path)):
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
    return " ".join(redact_inline_secrets(goal).strip().lower().split())


def _text_indicates_sensitive_field(value: str) -> bool:
    """Return True if *value* describes a sensitive credential/OTP/token input."""
    cleaned = value.strip()
    if not cleaned:
        return False
    return bool(
        is_sensitive_key(cleaned)
        or is_sensitive_field(cleaned)
        or _EXTRA_SENSITIVE_FIELD_RE.search(cleaned)
    )


def is_sensitive_fill_target(
    target_fp: Mapping[str, Any] | None = None,
    *,
    target_mark: ElementMark | None = None,
) -> bool:
    """Return True if target element metadata indicates a password/secret/OTP/token field."""
    fp: dict[str, Any] = {}
    if target_fp is not None:
        fp.update(target_fp)
    if target_mark is not None:
        for k, v in element_fingerprint(target_mark).items():
            if not fp.get(k) and v:
                fp[k] = v

    if str(fp.get("input_type") or "").strip().lower() == "password":
        return True
    return any(
        isinstance((val := fp.get(f)), str) and val.strip() and _text_indicates_sensitive_field(val)
        for f in ("name", "aria_label", "label", "placeholder", "selector", "text", "context")
    )


def is_sensitive_action_text(
    text: str | None,
    *,
    target_fp: Mapping[str, Any] | None = None,
    target_mark: ElementMark | None = None,
) -> bool:
    """Return True if a FILL/TYPE text value is sensitive by target metadata or inline secret pattern."""
    if not text:
        return False
    if is_sensitive_fill_target(target_fp, target_mark=target_mark):
        return True
    return redact_inline_secrets(text) != text


def _iter_data_string_items(data: Mapping[str, Any], *, prefix: str = "") -> list[tuple[str, str]]:
    """Flatten string leaves of *data* into ``(dot_key_path, value)`` pairs."""
    items: list[tuple[str, str]] = []
    for raw_k, raw_v in data.items():
        if isinstance(raw_k, str) and raw_k:
            key_path = f"{prefix}.{raw_k}" if prefix else raw_k
            if isinstance(raw_v, str) and raw_v:
                items.append((key_path, raw_v))
            elif isinstance(raw_v, Mapping):
                items.extend(_iter_data_string_items(raw_v, prefix=key_path))
    return items


def _find_data_secret_key(raw_secret: str, data: Mapping[str, Any] | None) -> str | None:
    """Find a key path in *data* whose string value equals *raw_secret*."""
    if not raw_secret or not isinstance(data, Mapping):
        return None
    matches = [k for k, v in _iter_data_string_items(data) if v == raw_secret]
    return (
        next((k for k in matches if _text_indicates_sensitive_field(k)), matches[0])
        if matches
        else None
    )


def _lookup_data_secret_key(key_path: str, data: Mapping[str, Any] | None) -> str | None:
    """Resolve a dot-separated *key_path* from runtime *data*, returning a non-empty string."""
    if not key_path or not isinstance(data, Mapping):
        return None
    direct = data.get(key_path)
    if isinstance(direct, str) and direct:
        return direct
    cur: Any = data
    for segment in key_path.split("."):
        if not isinstance(cur, Mapping) or segment not in cur:
            return None
        cur = cur[segment]
    return cur if isinstance(cur, str) and cur else None


def _find_prefixed_env_secret_var(raw_secret: str) -> str | None:
    """Return a ``REINWRIGHT_SECRET_*`` environment variable name whose value equals *raw_secret*."""
    if not raw_secret or len(raw_secret) < 4:
        return None
    for env_key, env_val in os.environ.items():
        if env_key.startswith("REINWRIGHT_SECRET_") and env_val == raw_secret:
            return env_key
    return None


def sanitize_action_for_cache(
    action: AgentAction,
    *,
    target_fp: Mapping[str, Any] | None = None,
    target_mark: ElementMark | None = None,
    data: Mapping[str, Any] | None = None,
    secret_env_var: str | None = None,
) -> tuple[AgentAction, dict[str, Any]]:
    """Return a cache-safe copy of *action* with plaintext secrets replaced and metadata recorded."""
    updates: dict[str, Any] = {}
    secret_meta: dict[str, Any] = {}
    raw_secrets: list[str] = []

    if action.action in (ActionType.FILL, ActionType.TYPE) and action.text:
        if (
            m := ENV_SECRET_REF_RE.match(action.text) or DATA_SECRET_REF_RE.match(action.text)
        ) is not None:
            meta_key = "secret_env_var" if m.re is ENV_SECRET_REF_RE else "secret_data_key"
            secret_meta.update(secret_redacted=True, **{meta_key: m.group(1)})
        elif action.text == REDACTED:
            secret_meta["secret_redacted"] = True
        elif is_sensitive_action_text(action.text, target_fp=target_fp, target_mark=target_mark):
            raw_secrets.append(action.text)
            secret_meta["secret_redacted"] = True
            if env_name := (
                secret_env_var.strip() if secret_env_var else ""
            ) or _find_prefixed_env_secret_var(action.text):
                updates["text"], secret_meta["secret_env_var"] = f"${{ENV:{env_name}}}", env_name
            elif (data_key := _find_data_secret_key(action.text, data)) is not None:
                updates["text"], secret_meta["secret_data_key"] = f"${{DATA:{data_key}}}", data_key
            else:
                updates["text"] = REDACTED
    elif action.text and (safe_text := redact_inline_secrets(action.text)) != action.text:
        updates["text"] = safe_text

    if action.url and (safe_url := redact_inline_secrets(redact_url(action.url))) != action.url:
        updates["url"] = safe_url
    if action.dialog_prompt_text:
        sens = is_sensitive_action_text(
            action.dialog_prompt_text, target_fp=target_fp, target_mark=target_mark
        ) or is_sensitive_field(action.reason)
        if sens:
            raw_secrets.append(action.dialog_prompt_text)
        if (
            sp := REDACTED if sens else redact_inline_secrets(action.dialog_prompt_text)
        ) != action.dialog_prompt_text:
            updates["dialog_prompt_text"] = sp
    if action.reason:
        sr = scrub_secret_values(redact_inline_secrets(action.reason), raw_secrets)
        if sr != action.reason:
            updates["reason"] = sr

    sanitized = action.model_copy(update=updates) if updates else action
    return sanitized, secret_meta


def resolve_cached_action_secrets(
    action: AgentAction,
    entry_meta: Mapping[str, Any] | None = None,
    *,
    data: Mapping[str, Any] | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[AgentAction | None, str | None]:
    """Resolve redacted/env/data secret references on a cached action.

    Returns ``(resolved_action, None)`` when safe to execute, or ``(None, reason)``
    when the cached secret cannot be resolved (fail-closed: never type placeholders).
    """
    if action.action not in (ActionType.FILL, ActionType.TYPE):
        return action, None

    meta_redacted = (
        bool(entry_meta.get("secret_redacted")) if isinstance(entry_meta, Mapping) else False
    )
    env_var = (
        str(entry_meta.get("secret_env_var") or "").strip()
        if isinstance(entry_meta, Mapping)
        else ""
    )
    data_key = (
        str(entry_meta.get("secret_data_key") or "").strip()
        if isinstance(entry_meta, Mapping)
        else ""
    )
    text_val = action.text or ""
    if not env_var:
        env_match = ENV_SECRET_REF_RE.match(text_val)
        if env_match is not None:
            env_var = env_match.group(1)
    if not data_key:
        data_match = DATA_SECRET_REF_RE.match(text_val)
        if data_match is not None:
            data_key = data_match.group(1)

    if env_var:
        source_env = env if env is not None else os.environ
        resolved_env = source_env.get(env_var)
        if resolved_env:
            return action.model_copy(update={"text": resolved_env}), None
        return None, f"Cached secret action requires environment variable {env_var!r}"

    if data_key:
        resolved_data = _lookup_data_secret_key(data_key, data)
        if resolved_data:
            return action.model_copy(update={"text": resolved_data}), None
        return None, f"Cached secret action requires runtime data key {data_key!r}"

    target_fp = (
        entry_meta.get("target_fingerprint")
        if isinstance(entry_meta, Mapping)
        and isinstance(entry_meta.get("target_fingerprint"), Mapping)
        else None
    )
    if meta_redacted or (text_val == REDACTED and is_sensitive_fill_target(target_fp)):
        return (
            None,
            "Cached secret action was redacted on disk and cannot be replayed without an "
            "environment (${ENV:VAR}) or runtime data (${DATA:key}) reference",
        )

    return action, None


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


def _is_volatile_or_sensitive_query_param(key: str, value: str) -> bool:
    """Return True if a query parameter should be stripped for stability or secret hygiene."""
    low = key.strip().lower()
    if not low or low in _VOLATILE_QUERY_PARAMS or low.startswith("utm_"):
        return True
    if (
        is_sensitive_query_param(key)
        or is_sensitive_key(key)
        or _EXTRA_SENSITIVE_FIELD_RE.search(key) is not None
    ):
        return True
    return bool(value and redact_inline_secrets(value) != value)


def _normalize_query_string(query: str) -> str:
    """Return a sorted, deterministic query string with volatile and sensitive params stripped."""
    if not query:
        return ""
    kept: list[tuple[str, str]] = []
    for key, value in parse_qsl(query, keep_blank_values=True):
        if _is_volatile_or_sensitive_query_param(key, value):
            continue
        kept.append((key, value))
    if not kept:
        return ""
    kept.sort()
    return urlencode(kept, doseq=False)


_PATH_NUMERIC_SEG_RE = re.compile(r"^\d+$")
_PATH_UUID_SEG_RE = re.compile(
    r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)


def _normalize_path_segments(path: str) -> str:
    """Replace dynamic numeric IDs, UUIDs, and hex hashes in URL path segments with `{id}`."""
    if not path:
        return ""
    return "/".join(
        "{id}"
        if seg
        and (
            _PATH_NUMERIC_SEG_RE.fullmatch(seg)
            or _PATH_UUID_SEG_RE.fullmatch(seg)
            or _INLINE_HEX_HASH_RE.fullmatch(seg)
        )
        else seg
        for seg in path.split("/")
    )


def _normalize_fragment(fragment: str) -> str:
    """Preserve SPA `#hash` routes while normalizing dynamic IDs and query strings."""
    frag = fragment.strip()
    if not frag:
        return ""
    if "?" in frag:
        frag_route, frag_query = frag.split("?", 1)
        safe_route = _normalize_path_segments(redact_inline_secrets(frag_route))
        norm_fq = _normalize_query_string(frag_query)
        return f"{safe_route}?{norm_fq}" if norm_fq else safe_route
    return _normalize_path_segments(redact_inline_secrets(frag))


def _strip_netloc_userinfo(netloc: str) -> str:
    """Drop any ``user:password@`` credentials from a URL authority string."""
    return netloc.rsplit("@", 1)[1] if "@" in netloc else netloc


def _normalize_url_path(url: str) -> str:
    if not url:
        return "/"
    raw = str(url).strip()
    if not raw:
        return "/"
    try:
        parsed = urlsplit(raw)
    except ValueError:
        cleaned = redact_inline_secrets(raw)
        path_only = cleaned.split("?", 1)[0].split("#", 1)[0]
        return _normalize_path_segments(path_only) if path_only.startswith("/") else "/"
    scheme = parsed.scheme.lower()
    safe_path = _normalize_path_segments(redact_inline_secrets(parsed.path or ""))
    if scheme and scheme not in ("http", "https"):
        base = f"{scheme}://{_strip_netloc_userinfo(parsed.netloc)}{safe_path}"
    else:
        base = safe_path or "/"
    norm_query = _normalize_query_string(parsed.query)
    norm_frag = _normalize_fragment(parsed.fragment)
    if norm_query:
        base = f"{base}?{norm_query}"
    if norm_frag:
        base = f"{base}#{norm_frag}"
    return base


def _data_shape(value: Any) -> Any:
    """Return a value-independent recursive key/type shape for stable `context_hash`."""
    if isinstance(value, Mapping):
        return {str(k): _data_shape(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, list):
        return [_data_shape(value[0])] if value else []
    if isinstance(value, tuple):
        return [_data_shape(v) for v in value]
    return type(value).__name__


def _compute_context_hash(
    *,
    context: str | None = None,
    data: Mapping[str, Any] | None = None,
    include_data_values: bool = False,
) -> str | None:
    """Return a SHA-256 digest of `context` and `data` shape (or values for exact keys)."""
    norm_ctx = (
        " ".join(context.strip().split()) if isinstance(context, str) and context.strip() else None
    )
    has_data = data is not None and (not isinstance(data, Mapping) or len(data) > 0)
    if norm_ctx is None and not has_data:
        return None
    payload_obj: dict[str, Any] = {}
    if norm_ctx is not None:
        payload_obj["context"] = norm_ctx
    if has_data:
        key = "data" if include_data_values else "data_shape"
        payload_obj[key] = data if include_data_values else _data_shape(data)
    serialized = json.dumps(
        payload_obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _sanitize_url_for_meta(url: str) -> str:
    """Return a cache-safe URL string with userinfo, sensitive/volatile query params, and inline secrets stripped."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
        safe_netloc = _strip_netloc_userinfo(parsed.netloc)
        safe_path = redact_inline_secrets(
            parsed.path or ("/" if parsed.scheme and safe_netloc else "")
        )
        norm_query = _normalize_query_string(parsed.query)
        norm_frag = _normalize_fragment(parsed.fragment)
        if parsed.scheme and safe_netloc:
            return urlunsplit(
                (
                    parsed.scheme,
                    safe_netloc,
                    safe_path or "/",
                    norm_query,
                    norm_frag,
                )
            )
    except ValueError:
        return _normalize_url_path(raw)
    return _normalize_url_path(raw)


def _unescape_css_ident(value: str) -> str:
    """Reverse CSS escape sequences (e.g. ``\\:r1\\:`` -> ``:r1:``) in a single pass."""
    if "\\" not in value:
        return value

    def _replace_escape(match: re.Match[str]) -> str:
        hex_digits = match.group(1)
        if hex_digits is not None:
            code = int(hex_digits, 16)
            if code == 0 or code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
                return "\ufffd"
            return chr(code)
        return match.group(2)

    return _CSS_SINGLE_PASS_ESCAPE_RE.sub(_replace_escape, value)


def is_ephemeral_id(raw_id: str) -> bool:
    """Return True if *raw_id* looks like a framework-generated or ephemeral DOM ``id``.

    Detects React ``useId()`` (``:r1:``, ``:R1a:``), MUI (``mui-98431``), Radix
    (``radix-:r1:``, ``radix-123``), Chakra/Headless UI/Mantine/Downshift/React-Aria
    IDs, UUIDs, hex hashes, and long monotonic numeric suffixes while preserving
    developer-authored semantic IDs like ``#login-btn``, ``#mui-theme-toggle``,
    or ``#row-1``.
    """
    cleaned = _unescape_css_ident(str(raw_id or "").strip())
    if not cleaned:
        return False
    if _UUID_RE.search(cleaned):
        return True
    return any(pattern.search(cleaned) is not None for pattern in _EPHEMERAL_ID_PATTERNS)


def normalize_selector_for_fingerprint(selector: str) -> str:
    """Normalize ephemeral ``#id`` attributes and CSS-in-JS hashes in *selector*."""
    cleaned = str(selector or "").strip()
    if not cleaned:
        return ""

    def _replace_hash_id(match: re.Match[str]) -> str:
        raw_ident = match.group(1)
        if is_ephemeral_id(raw_ident):
            return "#<ephemeral>"
        return match.group(0)

    def _replace_attr_id(match: re.Match[str]) -> str:
        raw_val = (match.group(1) or match.group(2) or match.group(3) or "").strip()
        if raw_val and is_ephemeral_id(raw_val):
            return '[id="<ephemeral>"]'
        return match.group(0)

    normalized = _SELECTOR_ID_RE.sub(_replace_hash_id, cleaned)
    normalized = _SELECTOR_ID_ATTR_RE.sub(_replace_attr_id, normalized)
    normalized = _CSS_IN_JS_CLASS_RE.sub(".css-<hash>", normalized)
    return normalized


def normalize_text_for_fingerprint(value: str) -> str:
    """Normalize dynamic badges, counters, timestamps, relative times, UUIDs, and hashes."""
    cleaned = " ".join(str(value or "").strip().lower().split())
    if not cleaned:
        return ""
    cleaned = _ISO_DATETIME_RE.sub("<ts>", cleaned)
    cleaned = _SLASH_DATE_RE.sub("<date>", cleaned)
    cleaned = _NAMED_DATE_MDY_RE.sub("<date>", cleaned)
    cleaned = _NAMED_DATE_DMY_RE.sub("<date>", cleaned)
    cleaned = _CLOCK_TIME_RE.sub("<time>", cleaned)
    cleaned = _REL_TIME_RE.sub("<reltime>", cleaned)
    cleaned = _INLINE_UUID_RE.sub("<uuid>", cleaned)
    cleaned = _INLINE_HEX_HASH_RE.sub("<hex>", cleaned)
    cleaned = _CURRENCY_NUM_RE.sub("<num>", cleaned)
    cleaned = _BADGE_COUNTER_RE.sub("(<num>)", cleaned)
    cleaned = _STANDALONE_NUM_RE.sub("<num>", cleaned)
    return " ".join(cleaned.split())


def _norm_counter_text(value: str) -> str:
    return normalize_text_for_fingerprint(value)


def _fingerprint_matches_page_structure(
    recorded_fp: Mapping[str, Any],
    candidates: Sequence[ElementMark],
) -> bool:
    """Return True if a recorded page mark still resembles an element in `candidates`."""
    if any(compute_mark_similarity(recorded_fp, cand) >= 0.5 for cand in candidates):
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


def _sanitize_frame_path_segment(segment: str) -> str:
    """Sanitize a ``frame_path`` segment before persisting it to cache metadata."""
    cleaned = str(segment or "").strip()
    if not cleaned:
        return ""
    low = cleaned.lower()
    if low.startswith(("about:",)):
        return cleaned
    if "://" in cleaned or cleaned.startswith("//"):
        return _sanitize_url_for_meta(cleaned)
    if cleaned.startswith("/") and ("?" in cleaned or "#" in cleaned or "@" in cleaned):
        return _sanitize_url_for_meta(cleaned)
    return redact_inline_secrets(cleaned)


def element_fingerprint(mark: ElementMark) -> dict[str, Any]:
    """Build a deterministic attribute fingerprint for a web `ElementMark`."""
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
        "frame_path": [_sanitize_frame_path_segment(seg) for seg in mark.frame_path],
    }


def _normalize_frame_path_segment(segment: str) -> str:
    """Normalize volatile query tokens inside URL frame_path segments."""
    cleaned = str(segment or "").strip()
    if not cleaned:
        return ""
    if "://" in cleaned:
        return _normalize_url_path(cleaned)
    return normalize_selector_for_fingerprint(cleaned)


def _as_fingerprint_dict(item: ElementMark | Mapping[str, Any]) -> dict[str, str]:
    raw = element_fingerprint(item) if isinstance(item, ElementMark) else dict(item)
    raw_frame_path = raw.get("frame_path")
    if isinstance(raw_frame_path, Sequence) and not isinstance(raw_frame_path, (str, bytes)):
        frame_path_str = "|".join(
            _normalize_frame_path_segment(str(seg)) for seg in raw_frame_path if str(seg).strip()
        )
    elif isinstance(raw_frame_path, str):
        frame_path_str = _normalize_frame_path_segment(raw_frame_path)
    else:
        frame_path_str = ""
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
        "frame_path": frame_path_str,
    }


_DYNAMIC_TEXT_FIELDS: frozenset[str] = frozenset(
    {"name", "text", "aria_label", "placeholder", "context"}
)


def _extract_selector_test_id(selector: str) -> tuple[str, str] | None:
    """Extract ``(attr_name, value)`` when *selector* directly targets an element's ``data-test*`` attribute."""
    cleaned = str(selector or "").strip()
    if not cleaned:
        return None
    matches = list(_TEST_ID_SELECTOR_RE.finditer(cleaned))
    if not matches:
        return None
    last = matches[-1]
    if _DESCENDANT_COMBINATOR_RE.search(cleaned[last.end() :]):
        return None
    attr_name = last.group(1).lower()
    raw_val = (last.group(2) or last.group(3) or last.group(4) or "").strip()
    if not raw_val:
        return None
    return attr_name, _unescape_css_ident(raw_val)


def _is_specific_selector(selector: str) -> bool:
    """Return True if *selector* encodes a strong element identity (test-id, stable #id, name, or structural path)."""
    cleaned = str(selector or "").strip()
    if not cleaned:
        return False
    if _extract_selector_test_id(cleaned) is not None:
        return True
    if _HTML_NAME_ATTR_RE.search(cleaned) is not None:
        return True
    for id_match in _SELECTOR_ID_RE.finditer(cleaned):
        if not is_ephemeral_id(id_match.group(1)):
            return True
    for attr_match in _SELECTOR_ID_ATTR_RE.finditer(cleaned):
        raw_val = (attr_match.group(1) or attr_match.group(2) or attr_match.group(3) or "").strip()
        if raw_val and not is_ephemeral_id(raw_val):
            return True
    return ":nth-of-type(" in cleaned or ":nth-child(" in cleaned


def compute_mark_similarity(
    reference: ElementMark | Mapping[str, Any],
    candidate: ElementMark | Mapping[str, Any],
) -> float:
    """Compute a deterministic `[0.0, 1.0]` similarity score between two marks.

    Scores web selectors (normalized for ephemeral IDs), container `context`,
    `frame_path`, and accessible names/text.

    Safety invariants (fail-closed):
    - Conflicting ``data-testid`` / ``data-test-id`` / ``data-test`` attributes
      immediately disqualify the candidate (returns ``0.0``).
    - Normalized/partial credit for dynamic text fields (e.g. counter/price
      changes in ``context`` or ``text``) is granted ONLY when a strong identity
      field (``data-test*`` or an exact specific selector) also matches.
    - Conflicting non-empty ``context`` values without a strong identity match
      disqualify the candidate so a single remaining row never silently absorbs
      a click recorded for a deleted/missing sibling row.
    """
    a = _as_fingerprint_dict(reference)
    b = _as_fingerprint_dict(candidate)

    tid_a = _extract_selector_test_id(a["selector"])
    tid_b = _extract_selector_test_id(b["selector"])
    if tid_a is not None and tid_b is not None and tid_a != tid_b:
        return 0.0

    strong_identity_match = bool(
        (tid_a is not None and tid_a == tid_b)
        or (
            a["selector"]
            and a["selector"] == b["selector"]
            and _is_specific_selector(a["selector"])
        )
    )

    if a["context"] and b["context"] and a["context"] != b["context"] and not strong_identity_match:
        return 0.0

    weighted_fields: tuple[tuple[str, float], ...] = (
        ("selector", 0.25),
        ("context", 0.20),
        ("frame_path", 0.15),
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
        if not va or not vb:
            continue
        if va == vb:
            matched_weight += weight
        elif field == "selector":
            na = normalize_selector_for_fingerprint(va)
            nb = normalize_selector_for_fingerprint(vb)
            if na and na == nb:
                matched_weight += weight * 0.85
        elif field in _DYNAMIC_TEXT_FIELDS and strong_identity_match:
            na = normalize_text_for_fingerprint(va)
            nb = normalize_text_for_fingerprint(vb)
            if na and na == nb:
                matched_weight += weight * 0.50

    if total_weight <= 0.0:
        return 0.0
    return min(1.0, matched_weight / total_weight)


def find_matching_mark(
    reference: ElementMark | Mapping[str, Any],
    candidates: Sequence[ElementMark],
    *,
    min_score: float = 0.5,
    ambiguity_margin: float = 0.05,
) -> ElementMark | None:
    """Return the unambiguous best matching candidate mark above ``min_score``, or ``None``.

    Fails closed when two or more candidates score within ``ambiguity_margin`` of
    the top match (e.g. repeated identical ``"Add to Cart"`` or ``"Delete"``
    buttons lacking distinguishing context/selector/frame metadata) so replay
    never silently clicks the wrong row.
    """
    if not candidates:
        return None
    ref = _as_fingerprint_dict(reference)

    scored: list[tuple[float, ElementMark]] = [
        (compute_mark_similarity(ref, candidate), candidate) for candidate in candidates
    ]
    scored.sort(key=lambda item: item[0], reverse=True)

    best_score, best_mark = scored[0]
    if best_score < min_score:
        return None

    if len(scored) >= 2 and ambiguity_margin > 0.0:
        second_score = scored[1][0]
        if (best_score - second_score) < ambiguity_margin:
            close_marks = [
                m.mark_id for score, m in scored if (best_score - score) < ambiguity_margin
            ]
            logger.warning(
                "Ambiguous replay mark match (failing closed): %d candidates scored within %.3f "
                "of best=%.3f (second=%.3f, mark_ids=%s, tag=%r, name=%r, text=%r)",
                len(close_marks),
                ambiguity_margin,
                best_score,
                second_score,
                close_marks[:10],
                ref["tag"],
                ref["name"],
                ref["text"],
            )
            return None

    return best_mark


def _legacy_mark_signature(mark: ElementMark) -> tuple[Any, ...]:
    """Legacy v1 raw mark signature kept for backward-compatible key calculation."""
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


def _mark_signature(mark: ElementMark) -> tuple[Any, ...]:
    """Stable v2 structural mark signature tolerant of dynamic badges, timestamps, and ephemeral IDs."""
    return (
        mark.mark_id,
        mark.tag.strip().lower(),
        mark.role.strip().lower(),
        normalize_text_for_fingerprint(mark.name),
        normalize_text_for_fingerprint(mark.text),
        normalize_text_for_fingerprint(mark.placeholder),
        normalize_text_for_fingerprint(mark.aria_label),
        mark.input_type.strip().lower(),
        normalize_selector_for_fingerprint(mark.selector),
        mark.in_shadow_dom,
        tuple(_normalize_frame_path_segment(seg) for seg in mark.frame_path),
    )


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
        self._mem_cache_lock = threading.RLock()
        self._doc_cache: dict[str, tuple[tuple[int, int, int, int], dict[str, Any]]] = {}

    def _invalidate_mem_cache(self, path: Path) -> None:
        key = _canonical_lock_key(path)
        with self._mem_cache_lock:
            self._doc_cache.pop(key, None)

    def clear_memory_cache(self) -> None:
        """Clear all in-memory cached JSON documents for this store instance."""
        with self._mem_cache_lock:
            self._doc_cache.clear()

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

    def _compute_key_impl(
        self,
        sig_fn: Any,
        *,
        goal: str,
        url: str,
        step_index: int,
        marks: Sequence[ElementMark],
        context: str | None = None,
        data: Mapping[str, Any] | None = None,
    ) -> str:
        canonical: dict[str, Any] = {
            "goal": _normalize_goal(goal),
            "path": _normalize_url_path(url),
            "step_index": int(step_index),
            "marks": sorted(sig_fn(m) for m in marks),
        }
        if (
            ctx_hash := _compute_context_hash(context=context, data=data, include_data_values=True)
        ) is not None:
            canonical["context_hash"] = ctx_hash
        return hashlib.sha256(
            json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
                "utf-8"
            )
        ).hexdigest()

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
        return self._compute_key_impl(
            _mark_signature,
            goal=goal,
            url=url,
            step_index=step_index,
            marks=marks,
            context=context,
            data=data,
        )

    def compute_legacy_key(
        self,
        *,
        goal: str,
        url: str,
        step_index: int,
        marks: Sequence[ElementMark],
        context: str | None = None,
        data: Mapping[str, Any] | None = None,
    ) -> str:
        """Compute a legacy v1 SHA-256 key (unnormalized mark strings) for backward compatibility."""
        return self._compute_key_impl(
            _legacy_mark_signature,
            goal=goal,
            url=url,
            step_index=step_index,
            marks=marks,
            context=context,
            data=data,
        )

    def compute_extraction_key(
        self,
        *,
        prompt: str,
        url: str,
        schema_json: dict[str, Any],
    ) -> str:
        """Compute a deterministic SHA-256 extraction cache key."""
        return compute_extraction_key(prompt=prompt, url=url, schema_json=schema_json)

    def _read_document(self, path: Path, *, use_cache: bool = True) -> dict[str, Any]:
        cache_key = _canonical_lock_key(path)
        try:
            st = os.stat(path)
        except FileNotFoundError:
            self._invalidate_mem_cache(path)
            return {"version": 2, "entries": {}, "extractions": {}, "entry_meta": {}}
        except OSError as exc:
            raise ReplayCacheError(f"Corrupt replay cache file {path}: {exc}") from exc

        stat_sig = (st.st_mtime_ns, st.st_size, st.st_ino, st.st_dev)
        if use_cache:
            with self._mem_cache_lock:
                cached = self._doc_cache.get(cache_key)
                if cached is not None and cached[0] == stat_sig:
                    return cached[1]

        try:
            raw = path.read_text(encoding="utf-8")
            decoded = json.loads(raw)
        except FileNotFoundError:
            self._invalidate_mem_cache(path)
            return {"version": 2, "entries": {}, "extractions": {}, "entry_meta": {}}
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
            doc: dict[str, Any] = {
                "version": 1,
                "entries": dict(decoded),
                "extractions": {},
                "entry_meta": {},
            }
            if use_cache:
                with self._mem_cache_lock:
                    self._doc_cache[cache_key] = (stat_sig, doc)
            return doc

        doc = dict(decoded)
        for section in ("entries", "extractions", "entry_meta"):
            raw_sec = doc.get(section)
            if raw_sec is None:
                doc[section] = {}
            elif not isinstance(raw_sec, dict):
                raise ReplayCacheError(
                    f"Invalid replay cache {section!r} in {path}: expected JSON object"
                )
            else:
                doc[section] = dict(raw_sec)

        if use_cache:
            with self._mem_cache_lock:
                self._doc_cache[cache_key] = (stat_sig, doc)
        return doc

    def _read_entries(self, path: Path) -> dict[str, Any]:
        return dict(self._read_document(path)["entries"])

    def _write_document(self, path: Path, document: dict[str, Any]) -> Path:
        written = atomic_write_json(path, document, indent=2, sort_keys=True)
        self._invalidate_mem_cache(path)
        return written

    def _resolve_legacy_doc(
        self, test_name: str, primary: Path, *, use_cache: bool
    ) -> tuple[Path, dict[str, Any]] | None:
        legacy = self._legacy_path_for(test_name)
        if legacy != primary and legacy.exists():
            doc = self._read_document(legacy, use_cache=use_cache)
            if doc.get("test_name") in (None, test_name):
                return legacy, doc
        return None

    def _read_document_for_test(self, test_name: str) -> tuple[Path, dict[str, Any]] | None:
        """Lock-free atomic read of a test's cache document with legacy filename fallback."""
        primary = self.path_for(test_name)
        if not primary.parent.exists():
            return None
        return (
            (primary, self._read_document(primary))
            if primary.exists()
            else self._resolve_legacy_doc(test_name, primary, use_cache=True)
        )

    def get_action_with_meta(
        self, test_name: str, key: str
    ) -> tuple[AgentAction, dict[str, Any] | None] | None:
        """Look up a cached `(AgentAction, entry_meta)` pair by `test_name` and `key`."""
        loaded = self._read_document_for_test(test_name)
        if loaded is None:
            return None
        path, doc = loaded
        entries = doc.get("entries") or {}
        raw_action = entries.get(key)
        if raw_action is None:
            return None
        try:
            action = AgentAction.model_validate(raw_action)
        except ValidationError as exc:
            raise ReplayCacheError(
                f"Corrupt cached AgentAction for key={key!r} in {path}: {exc}"
            ) from exc
        entry_meta = doc.get("entry_meta") or {}
        raw_meta = entry_meta.get(key)
        meta = dict(raw_meta) if isinstance(raw_meta, dict) else None
        return action, meta

    def get_action(self, test_name: str, key: str) -> AgentAction | None:
        """Look up a cached `AgentAction` by `test_name` and `key`, or `None` on miss."""
        found = self.get_action_with_meta(test_name, key)
        return found[0] if found is not None else None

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
        """Read the primary cache file fresh from disk, migrating legacy entries on first write."""
        if primary.exists():
            return self._read_document(primary, use_cache=False)
        legacy = self._resolve_legacy_doc(test_name, primary, use_cache=False)
        return legacy[1] if legacy is not None else self._read_document(primary, use_cache=False)

    @staticmethod
    def _resolve_action_fp(
        explicit_fp: Mapping[str, Any] | None,
        explicit_mark: ElementMark | None,
        marks: Sequence[ElementMark] | None,
        mark_id: int | None,
    ) -> dict[str, Any] | None:
        if explicit_fp is not None:
            return dict(explicit_fp)
        if explicit_mark is not None:
            return element_fingerprint(explicit_mark)
        if marks is not None and mark_id is not None:
            found = next((m for m in marks if m.mark_id == mark_id), None)
            return element_fingerprint(found) if found is not None else None
        return None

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
        url_after: str | None = None,
        step_index: int | None = None,
        context: str | None = None,
        data: Mapping[str, Any] | None = None,
        replace_stale: bool = False,
        secret_env_var: str | None = None,
    ) -> Path:
        """Atomically persist `(key -> action)` and optional target fingerprint metadata."""
        resolved_target_fp = self._resolve_action_fp(
            target_fingerprint, target_mark, marks, action.mark_id
        )
        sanitized_action, secret_meta = sanitize_action_for_cache(
            action,
            target_fp=resolved_target_fp,
            target_mark=target_mark,
            data=data,
            secret_env_var=secret_env_var,
        )
        resolved_dest_fp = self._resolve_action_fp(
            destination_fingerprint, destination_mark, marks, action.target_mark_id
        )

        meta: dict[str, Any] = {}
        if resolved_target_fp is not None:
            meta["target_fingerprint"] = resolved_target_fp
        if resolved_dest_fp is not None:
            meta["destination_fingerprint"] = resolved_dest_fp
        if goal is not None:
            meta["goal"] = _normalize_goal(goal)
        if url is not None:
            meta["path"] = _normalize_url_path(url)
        if url_after is not None and str(url_after).strip():
            sanitized_url_after = _sanitize_url_for_meta(url_after)
            if sanitized_url_after:
                meta["url_after"] = sanitized_url_after
        if step_index is not None:
            meta["step_index"] = int(step_index)
        ctx_hash = _compute_context_hash(context=context, data=data)
        if ctx_hash is not None:
            meta["context_hash"] = ctx_hash
        ctx_vals_hash = _compute_context_hash(context=context, data=data, include_data_values=True)
        if ctx_vals_hash is not None:
            meta["context_values_hash"] = ctx_vals_hash
        if marks is not None and action.mark_id is None:
            meta["page_fingerprints"] = [element_fingerprint(m) for m in marks[:60]]
        if secret_meta:
            meta.update(secret_meta)
        if meta:
            meta["recorded_at"] = time.time()

        path = self.path_for(test_name)
        with self._file_lock(path):
            doc = self._read_document_for_write(test_name, path)
            entries = dict(doc.get("entries") or {})
            entry_meta = dict(doc.get("entry_meta") or {})

            if replace_stale and goal is not None and url is not None and step_index is not None:
                norm_goal, norm_path, target_step = meta["goal"], meta["path"], meta["step_index"]
                target_ctx_vals = meta.get("context_values_hash", meta.get("context_hash"))
                stale_keys = [
                    k
                    for k, em in entry_meta.items()
                    if k != key
                    and isinstance(em, Mapping)
                    and em.get("goal") == norm_goal
                    and em.get("path") == norm_path
                    and em.get("step_index") == target_step
                    and em.get("context_values_hash", em.get("context_hash")) == target_ctx_vals
                ]
                for stale_key in stale_keys:
                    entries.pop(stale_key, None)
                    entry_meta.pop(stale_key, None)

            entries[key] = sanitized_action.model_dump(mode="json")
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

    def find_fuzzy_action_with_meta(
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
        allow_step_shift: bool = True,
    ) -> tuple[AgentAction, dict[str, Any]] | None:
        """Resolve a cached `(AgentAction, meta)` via `target_fingerprint` + `find_matching_mark`."""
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
        ctx_vals_hash = _compute_context_hash(context=context, data=data, include_data_values=True)
        max_delta = 2 if allow_step_shift else 0

        candidates: list[tuple[int, float, str, dict[str, Any]]] = []
        for entry_key, meta in entry_meta.items():
            if not isinstance(meta, dict) or entry_key not in entries:
                continue
            raw_step = meta.get("step_index")
            if not isinstance(raw_step, int) or isinstance(raw_step, bool):
                continue
            step_delta = abs(raw_step - target_step)
            if (
                step_delta <= max_delta
                and meta.get("goal") == norm_goal
                and meta.get("path") == norm_path
                and meta.get("context_hash") == ctx_hash
            ):
                candidates.append(
                    (step_delta, -float(meta.get("recorded_at") or 0.0), entry_key, meta)
                )

        if not candidates:
            return None

        candidates.sort(key=lambda item: (item[0], item[1]))
        matched_exact_or_shifted: list[tuple[int, AgentAction, dict[str, Any]]] = []
        best_shifted_delta: int | None = None

        for step_delta, _, entry_key, meta in candidates:
            if best_shifted_delta is not None and step_delta > best_shifted_delta:
                break
            raw_action = entries.get(entry_key)
            if raw_action is None:
                continue
            try:
                cached_action = AgentAction.model_validate(raw_action)
            except ValidationError:
                continue
            if cached_action.action == ActionType.FAIL:
                continue
            if step_delta > 0 and (
                cached_action.mark_id is None or cached_action.action == ActionType.DONE
            ):
                continue
            if (
                cached_action.action in (ActionType.FILL, ActionType.TYPE, ActionType.SELECT)
                and (txt := (cached_action.text or ""))
                and txt != REDACTED
                and not (ENV_SECRET_REF_RE.match(txt) or DATA_SECRET_REF_RE.match(txt))
                and meta.get("context_values_hash") not in (None, ctx_vals_hash)
            ):
                continue

            resolved_action: AgentAction | None = None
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
                resolved_action = cached_action.model_copy(update=updates)
            else:
                # Actions without a mark_id (e.g. DONE, SCROLL)
                rec_fps = meta.get("page_fingerprints")
                if isinstance(rec_fps, list) and rec_fps:
                    if not marks:
                        continue
                    matched_count = sum(
                        1
                        for fp in rec_fps
                        if isinstance(fp, Mapping)
                        and _fingerprint_matches_page_structure(fp, marks)
                    )
                    if (matched_count / len(rec_fps)) < 0.5:
                        continue
                resolved_action = cached_action

            if step_delta == 0:
                return resolved_action, dict(meta)
            best_shifted_delta = step_delta
            matched_exact_or_shifted.append((step_delta, resolved_action, dict(meta)))

        if not matched_exact_or_shifted:
            return None
        # Fail closed if multiple distinct actions tie at the best shifted step delta.
        distinct_actions = {
            json.dumps(act.model_dump(mode="json", exclude={"reason"}), sort_keys=True)
            for _, act, _ in matched_exact_or_shifted
        }
        if len(distinct_actions) > 1:
            return None
        return matched_exact_or_shifted[0][1], matched_exact_or_shifted[0][2]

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

        Handles minor `mark_id` shifts, `±2` `step_index` shifts (when unambiguous),
        and unrelated page counter changes while rejecting dissimilar pages.
        """
        found = self.find_fuzzy_action_with_meta(
            test_name,
            goal=goal,
            url=url,
            step_index=step_index,
            marks=marks,
            context=context,
            data=data,
            min_score=min_score,
        )
        return found[0] if found is not None else None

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
        legacy = self._legacy_path_for(test_name)
        self._invalidate_mem_cache(path)
        self._invalidate_mem_cache(legacy)
        if not path.parent.exists():
            return
        with self._file_lock(path):
            path.unlink(missing_ok=True)
        if legacy != path and legacy.exists():
            with self._file_lock(legacy):
                if legacy.exists():
                    try:
                        doc = self._read_document(legacy, use_cache=False)
                    except ReplayCacheError:
                        doc = {}
                    stored_name = doc.get("test_name")
                    if stored_name is None or stored_name == test_name:
                        legacy.unlink(missing_ok=True)


__all__ = [
    "DATA_SECRET_REF_RE",
    "ENV_SECRET_REF_RE",
    "FileLock",
    "ReplayCacheStore",
    "atomic_write_json",
    "compute_extraction_key",
    "compute_mark_similarity",
    "element_fingerprint",
    "find_matching_mark",
    "is_ephemeral_id",
    "is_sensitive_action_text",
    "is_sensitive_fill_target",
    "normalize_selector_for_fingerprint",
    "normalize_text_for_fingerprint",
    "resolve_cached_action_secrets",
    "sanitize_action_for_cache",
    "sanitize_test_name",
]
