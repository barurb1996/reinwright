"""Zero-dependency stdlib `.env` loader for Reinwright.

Supports ``KEY=VALUE``, single/double quoted values (with standard escape
sequences inside double quotes), ``export KEY=VALUE`` prefixes, full-line and
inline ``#`` comments, and blank lines. Uses ``setdefault`` semantics so real
process environment variables ALWAYS take precedence over `.env` entries.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, MutableMapping, Sequence
from pathlib import Path

_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_EXPORT_PREFIX_RE = re.compile(r"^export\s+(?=[A-Za-z_][A-Za-z0-9_]*\s*=)")
_TRUTHY_DISABLE_VALUES = frozenset({"1", "true", "yes", "on"})

_DOUBLE_QUOTE_ESCAPES: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    '"': '"',
    "\\": "\\",
    "$": "$",
}


def is_dotenv_disabled(environ: Mapping[str, str] | None = None) -> bool:
    """Return ``True`` when ``REINWRIGHT_NO_DOTENV`` disables `.env` auto-loading."""
    env = os.environ if environ is None else environ
    raw = str(env.get("REINWRIGHT_NO_DOTENV", "")).strip().lower()
    return raw in _TRUTHY_DISABLE_VALUES


def _parse_double_quoted(raw: str) -> str:
    """Parse a double-quoted value, handling escapes and ignoring trailing comments."""
    chars: list[str] = []
    idx = 1  # skip opening '"'
    length = len(raw)
    while idx < length:
        ch = raw[idx]
        if ch == "\\":
            if idx + 1 < length:
                nxt = raw[idx + 1]
                chars.append(_DOUBLE_QUOTE_ESCAPES.get(nxt, f"\\{nxt}"))
                idx += 2
                continue
            chars.append("\\")
            idx += 1
            continue
        if ch == '"':
            break
        chars.append(ch)
        idx += 1
    return "".join(chars)


def _parse_single_quoted(raw: str) -> str:
    """Parse a single-quoted literal value, ignoring trailing comments."""
    end_idx = raw.find("'", 1)
    if end_idx == -1:
        return raw[1:]
    return raw[1:end_idx]


def _parse_unquoted(raw: str) -> str:
    """Parse an unquoted value, stripping whitespace-preceded inline ``#`` comments."""
    for idx, ch in enumerate(raw):
        if ch == "#" and (idx == 0 or raw[idx - 1].isspace()):
            return raw[:idx].strip()
    return raw.strip()


def parse_dotenv(text: str) -> dict[str, str]:
    """Parse `.env` file text into an ordered ``dict[str, str]``."""
    parsed: dict[str, str] = {}
    cleaned_text = text.removeprefix("\ufeff")
    for raw_line in cleaned_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        line = _EXPORT_PREFIX_RE.sub("", line, count=1)
        if "=" not in line:
            continue
        raw_key, raw_val = line.split("=", 1)
        key = raw_key.strip()
        if not _KEY_RE.match(key):
            continue
        val_stripped = raw_val.lstrip()
        if val_stripped.startswith('"'):
            value = _parse_double_quoted(val_stripped)
        elif val_stripped.startswith("'"):
            value = _parse_single_quoted(val_stripped)
        else:
            value = _parse_unquoted(val_stripped)
        parsed[key] = value
    return parsed


def load_dotenv(
    path: str | Path | None = None,
    *,
    override: bool = False,
    environ: MutableMapping[str, str] | None = None,
) -> Path | None:
    """Load key/value pairs from *path* (default ``./.env``) into *environ*.

    By default ``override=False`` uses ``setdefault`` so existing environment
    variables ALWAYS win. Returns the resolved ``Path`` if a file was loaded,
    or ``None`` if the file does not exist or cannot be read.
    """
    target = Path(path) if path is not None else Path.cwd() / ".env"
    if not target.is_file():
        return None
    try:
        text = target.read_text(encoding="utf-8-sig")
    except OSError:
        return None

    env = os.environ if environ is None else environ
    values = parse_dotenv(text)
    for key, value in values.items():
        if override:
            env[key] = value
        else:
            env.setdefault(key, value)
    return target.resolve()


def auto_load_dotenv(
    *,
    search_dirs: Sequence[Path] | None = None,
    disabled: bool = False,
    environ: MutableMapping[str, str] | None = None,
) -> Path | None:
    """Auto-load the first `.env` file found in *search_dirs* (default ``[cwd]``).

    Returns ``None`` immediately when *disabled* is ``True`` or
    ``REINWRIGHT_NO_DOTENV`` is truthy. Real environment variables ALWAYS win.
    """
    env = os.environ if environ is None else environ
    if disabled or is_dotenv_disabled(env):
        return None

    dirs = list(search_dirs) if search_dirs is not None else [Path.cwd()]
    seen: set[Path] = set()
    for base in dirs:
        try:
            candidate = (Path(base) / ".env").resolve()
        except OSError:
            continue
        if candidate in seen:
            continue
        seen.add(candidate)
        loaded = load_dotenv(candidate, override=False, environ=env)
        if loaded is not None:
            return loaded
    return None


__all__ = [
    "auto_load_dotenv",
    "is_dotenv_disabled",
    "load_dotenv",
    "parse_dotenv",
]
