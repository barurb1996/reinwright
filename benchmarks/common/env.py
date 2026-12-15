"""Shared environment & API key loader for benchmark contenders.

Loads credentials without ever printing or logging secret values. Search order:
1. Already-set process environment variables (`os.environ`).
2. Local workspace `.env` (resolved from current repo root).
3. Main WSL workspace `.env` (`\\\\wsl.localhost\\Ubuntu\\home\\bartosz\\reinwright\\.env`)
   so isolated `workspace="share"` workers find the user's `.env` automatically.
4. Windows User / Machine environment variables via PowerShell (when on Windows).

Handles UTF-8 BOM (`utf-8-sig`), optional `export ` prefixes, and quoted values.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

MAIN_REPO_DOTENV_PATHS: tuple[Path, ...] = (
    Path(__file__).resolve().parent.parent.parent / ".env",
    Path(r"\\wsl.localhost\Ubuntu\home\bartosz\reinwright\.env"),
    Path("/home/bartosz/reinwright/.env"),
)

DEFAULT_ENV_KEYS: tuple[str, ...] = (
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "OLLAMA_HOST",
    "REINWRIGHT_PROVIDER",
    "REINWRIGHT_MODEL",
    "REINWRIGHT_CACHE",
)


def _parse_dotenv_file(path: Path) -> dict[str, str]:
    """Parse a `.env` file (UTF-8 with optional BOM) into a key-value dict."""
    parsed: dict[str, str] = {}
    if not path.exists() or not path.is_file():
        return parsed
    text = path.read_text(encoding="utf-8-sig", errors="ignore")
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        if key and val:
            parsed[key] = val
    return parsed


def _get_windows_env_var(name: str) -> str | None:
    """Read a Windows User or Machine environment variable if running on Windows."""
    if sys.platform != "win32":
        return None
    for scope in ("User", "Machine"):
        try:
            out = subprocess.check_output(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    f'[Environment]::GetEnvironmentVariable("{name}", "{scope}")',
                ],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=5,
            ).strip()
            if out:
                return out
        except Exception:
            continue
    return None


def load_benchmark_env(
    keys: Iterable[str] = DEFAULT_ENV_KEYS,
    *,
    extra_dotenv_paths: Iterable[Path | str] = (),
    override: bool = False,
) -> dict[str, str]:
    """Populate `os.environ` from `.env` files and Windows User/Machine env.

    Returns a safe status mapping `{key: source_label}` (NEVER contains secret values).
    """
    sources: dict[str, str] = {}
    candidate_paths: list[Path] = []
    seen_paths: set[str] = set()
    for p in (*extra_dotenv_paths, *MAIN_REPO_DOTENV_PATHS):
        path = Path(p)
        key_str = str(path)
        if key_str not in seen_paths:
            seen_paths.add(key_str)
            candidate_paths.append(path)

    loaded_files: list[tuple[Path, dict[str, str]]] = []
    for path in candidate_paths:
        if path.exists() and path.is_file():
            loaded_files.append((path, _parse_dotenv_file(path)))

    for key in keys:
        if not override and os.environ.get(key):
            sources[key] = "process_env"
            continue

        found_val: str | None = None
        found_src = "unset"
        for path, kv in loaded_files:
            if key in kv and kv[key]:
                found_val = kv[key]
                found_src = f"dotenv:{path.name}"
                break

        if found_val is None:
            win_val = _get_windows_env_var(key)
            if win_val:
                found_val = win_val
                found_src = "windows_env"

        if found_val is not None:
            os.environ[key] = found_val
        sources[key] = found_src

    return sources


def require_env_var(name: str) -> str:
    """Ensure `name` is loaded into `os.environ` and return its value (raises if missing)."""
    load_benchmark_env([name])
    val = os.environ.get(name, "").strip()
    if not val:
        raise RuntimeError(
            f"Required environment variable {name!r} is not set in process env, "
            f".env, or Windows User/Machine env."
        )
    return val
