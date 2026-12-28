"""Thread-safe per-thread stdout-to-stderr redirection shared by MCP server and browser pool."""

from __future__ import annotations

import contextlib
import sys
import threading
from collections.abc import Iterator
from typing import Any

_stdout_proxy_lock = threading.Lock()
_stdout_proxy_depth = 0
_stdout_original: Any = None
_thread_stdout_state = threading.local()


class _ThreadLocalStdoutProxy:
    """Routes ``sys.stdout`` writes to a thread-local target when set, else default stdout."""

    def __init__(self, default_stream: Any) -> None:
        self._default_stream = default_stream

    def _active(self) -> Any:
        target = getattr(_thread_stdout_state, "target", None)
        return target if target is not None else self._default_stream

    def write(self, data: str) -> int:
        return int(self._active().write(data))

    def writelines(self, lines: Any) -> None:
        self._active().writelines(lines)

    def flush(self) -> None:
        self._active().flush()

    def isatty(self) -> bool:
        return bool(self._active().isatty())

    def __getattr__(self, name: str) -> Any:
        return getattr(self._active(), name)


@contextlib.contextmanager
def _redirect_thread_stdout_to_stderr() -> Iterator[None]:
    """Redirect ``sys.stdout`` to ``sys.stderr`` ONLY for the current thread."""
    global _stdout_proxy_depth, _stdout_original

    prev_target = getattr(_thread_stdout_state, "target", None)
    stderr_stream = sys.stderr
    with _stdout_proxy_lock:
        if _stdout_proxy_depth == 0:
            _stdout_original = sys.stdout
            sys.stdout = _ThreadLocalStdoutProxy(_stdout_original)
        _stdout_proxy_depth += 1
        _thread_stdout_state.target = stderr_stream
    try:
        yield
    finally:
        with _stdout_proxy_lock:
            _thread_stdout_state.target = prev_target
            _stdout_proxy_depth -= 1
            if _stdout_proxy_depth == 0 and _stdout_original is not None:
                sys.stdout = _stdout_original
                _stdout_original = None
