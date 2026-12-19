"""Zero-dependency stdlib `.env` loader for Reinwright.

Supports ``KEY=VALUE``, single/double quoted values (with standard escape
sequences inside double quotes), ``export KEY=VALUE`` prefixes, full-line and
inline ``#`` comments, and blank lines. Uses ``setdefault`` semantics so real
process environment variables ALWAYS take precedence over `.env` entries.
"""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Mapping, MutableMapping, Sequence
from pathlib import Path

_LOGGER = logging.getLogger(__name__)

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


def _parse_double_quoted_at(text: str, start_idx: int) -> tuple[str, int]:
    """Parse a (possibly multiline) double-quoted value starting at opening ``"``.

    Returns ``(decoded_value, next_index)`` where ``next_index`` is immediately
    after the closing ``"`` (or ``len(text)`` if unterminated).
    """
    chars: list[str] = []
    idx = start_idx + 1  # skip opening '"'
    length = len(text)
    while idx < length:
        ch = text[idx]
        if ch == "\\":
            if idx + 1 < length:
                nxt = text[idx + 1]
                chars.append(_DOUBLE_QUOTE_ESCAPES.get(nxt, f"\\{nxt}"))
                idx += 2
                continue
            chars.append("\\")
            idx += 1
            continue
        if ch == '"':
            return "".join(chars), idx + 1
        chars.append(ch)
        idx += 1
    return "".join(chars), length


def _parse_double_quoted(raw: str) -> str:
    """Parse a double-quoted value, handling escapes and ignoring trailing comments."""
    value, _ = _parse_double_quoted_at(raw, 0)
    return value


def _parse_single_quoted_at(text: str, start_idx: int) -> tuple[str, int]:
    """Parse a (possibly multiline) single-quoted literal value starting at ``'``.

    Returns ``(literal_value, next_index)`` where ``next_index`` is immediately
    after the closing ``'`` (or ``len(text)`` if unterminated).
    """
    end_idx = text.find("'", start_idx + 1)
    if end_idx == -1:
        return text[start_idx + 1 :], len(text)
    return text[start_idx + 1 : end_idx], end_idx + 1


def _parse_single_quoted(raw: str) -> str:
    """Parse a single-quoted literal value, ignoring trailing comments."""
    value, _ = _parse_single_quoted_at(raw, 0)
    return value


def _parse_unquoted(raw: str) -> str:
    """Parse an unquoted value, stripping whitespace-preceded inline ``#`` comments."""
    for idx, ch in enumerate(raw):
        if ch == "#" and (idx == 0 or raw[idx - 1].isspace()):
            return raw[:idx].strip()
    return raw.strip()


def parse_dotenv(text: str) -> dict[str, str]:
    """Parse `.env` file text into an ordered ``dict[str, str]``.

    Supports single-line and multiline single/double quoted values, ``export``
    prefixes, comments, blank lines, UTF-8 BOM, and CRLF/LF line endings.
    """
    parsed: dict[str, str] = {}
    cleaned_text = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    length = len(cleaned_text)
    pos = 0

    while pos < length:
        line_end = cleaned_text.find("\n", pos)
        if line_end == -1:
            line_end = length
        raw_line = cleaned_text[pos:line_end]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            pos = line_end + 1
            continue

        work = raw_line.lstrip()
        work = _EXPORT_PREFIX_RE.sub("", work, count=1)
        if "=" not in work:
            pos = line_end + 1
            continue

        raw_key, _, _ = work.partition("=")
        key = raw_key.strip()
        if not _KEY_RE.match(key):
            pos = line_end + 1
            continue

        eq_pos = pos + raw_line.index("=")
        val_pos = eq_pos + 1
        while val_pos < line_end and cleaned_text[val_pos] in (" ", "\t"):
            val_pos += 1

        if val_pos >= line_end:
            value = ""
            pos = line_end + 1
        elif cleaned_text[val_pos] == '"':
            value, next_pos = _parse_double_quoted_at(cleaned_text, val_pos)
            eol = cleaned_text.find("\n", next_pos)
            pos = length if eol == -1 else eol + 1
        elif cleaned_text[val_pos] == "'":
            value, next_pos = _parse_single_quoted_at(cleaned_text, val_pos)
            eol = cleaned_text.find("\n", next_pos)
            pos = length if eol == -1 else eol + 1
        else:
            value = _parse_unquoted(cleaned_text[val_pos:line_end])
            pos = line_end + 1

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
    except (OSError, UnicodeDecodeError) as exc:
        _LOGGER.warning("Skipping unreadable .env file %s: %s", target, exc)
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
