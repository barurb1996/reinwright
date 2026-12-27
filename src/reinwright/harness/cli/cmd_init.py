"""``reinwright init`` command handler (web & API templates)."""

from __future__ import annotations

import argparse
from pathlib import Path

from reinwright.harness.cli.templates import (
    _ENV_EXAMPLE_CONTENT,
    _EXAMPLE_API_TEST_CONTENT,
    _EXAMPLE_TEST_CONTENT,
    _PYTEST_SNIPPET,
)


def _write_scaffold_file(path: Path, content: str, *, force: bool) -> str:
    if path.exists() and not force:
        return f"skipped (already exists): {path}"
    existed = path.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    action = "overwritten" if existed else "created"
    return f"{action}: {path}"


def _cmd_init(args: argparse.Namespace) -> int:
    target_dir = Path(args.dir_opt or args.directory or ".").resolve()
    template = getattr(args, "template", "ui") or "ui"
    env_file = target_dir / ".env.example"

    print(f"Initializing Reinwright project ({template}) in {target_dir}")
    if template in ("ui", "full"):
        ui_file = target_dir / "tests" / "test_reinwright_example.py"
        print(f"  {_write_scaffold_file(ui_file, _EXAMPLE_TEST_CONTENT, force=args.force)}")
    if template in ("api", "full"):
        api_file = target_dir / "tests" / "test_reinwright_api_example.py"
        print(f"  {_write_scaffold_file(api_file, _EXAMPLE_API_TEST_CONTENT, force=args.force)}")
    print(f"  {_write_scaffold_file(env_file, _ENV_EXAMPLE_CONTENT, force=args.force)}")
    print(_PYTEST_SNIPPET.strip())
    return 0
