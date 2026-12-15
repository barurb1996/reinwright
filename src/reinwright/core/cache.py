"""Cross-process atomic replay cache facade.

Re-exports :class:`ReplayCacheStore`, :class:`FileLock`, :func:`atomic_write_json`,
:func:`sanitize_test_name`, and :func:`compute_extraction_key` from
:mod:`reinwright.core.replay_cache` so callers importing either module share the
exact same atomic locking and serialization implementation.
"""

from __future__ import annotations

from reinwright.core.replay_cache import (
    FileLock,
    ReplayCacheStore,
    atomic_write_json,
    compute_extraction_key,
    sanitize_test_name,
)

__all__ = [
    "FileLock",
    "ReplayCacheStore",
    "atomic_write_json",
    "compute_extraction_key",
    "sanitize_test_name",
]
