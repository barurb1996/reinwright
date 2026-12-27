"""``reinwright eject`` command handler."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pydantic import ValidationError


def _cmd_eject(args: argparse.Namespace) -> int:
    from reinwright.core.compiler import (
        EjectOptions,
        _atomic_write_text,
        compile_cache_to_playwright,
    )
    from reinwright.exceptions import ReplayCacheError

    source_path = Path(args.source)
    if not source_path.exists():
        print(f"Error: cache source path does not exist: {source_path}", file=sys.stderr)
        return 2

    options = EjectOptions(
        include_harness=not bool(getattr(args, "no_harness", False)),
        async_mode=bool(getattr(args, "async_mode", False)),
        base_url=getattr(args, "base_url", None),
        redact_sensitive_fills=not bool(getattr(args, "no_redact", False)),
    )

    output_opt: str | None = getattr(args, "output", None)
    check_only = bool(getattr(args, "check", False))
    write_to_disk = bool(output_opt and output_opt != "-" and not check_only)

    try:
        result = compile_cache_to_playwright(
            source_path,
            output_path=None,
            options=options,
        )
    except (
        FileNotFoundError,
        OSError,
        ValueError,
        TypeError,
        json.JSONDecodeError,
        ValidationError,
        ReplayCacheError,
    ) as exc:
        print(f"Error: failed to eject Playwright tests from {source_path}: {exc}", file=sys.stderr)
        return 2

    if not result.test_names or result.step_count == 0:
        print(f"Error: no recorded steps found in {source_path}.", file=sys.stderr)
        return 2

    if write_to_disk and output_opt is not None:
        try:
            written = _atomic_write_text(Path(output_opt), result.code)
            result.output_path = str(written)
        except OSError as exc:
            print(
                f"Error: failed to write ejected Playwright tests to {output_opt}: {exc}",
                file=sys.stderr,
            )
            return 2

    locator_summary = (
        ", ".join(f"{strategy}={count}" for strategy, count in sorted(result.locator_stats.items()))
        if result.locator_stats
        else "none"
    )
    ast_status = "OK" if result.ast_valid else "FAILED"

    if check_only:
        print("Eject Check Summary:")
        print(f"  Tests      : {len(result.test_names)} ({', '.join(result.test_names)})")
        print(f"  Steps      : {result.step_count}")
        print(f"  Locators   : {locator_summary}")
        print(f"  AST Check  : {ast_status}")
        for warning in result.warnings:
            print(f"  Warning    : {warning}")
        return 0 if result.ast_valid else 1

    if not output_opt or output_opt == "-":
        sys.stdout.write(result.code)
        for warning in result.warnings:
            print(f"Warning: {warning}", file=sys.stderr)
        return 0

    print("Ejected Playwright Tests:")
    print(f"  Tests      : {len(result.test_names)} ({', '.join(result.test_names)})")
    print(f"  Steps      : {result.step_count}")
    print(f"  Locators   : {locator_summary}")
    print(f"  AST Check  : {ast_status}")
    print(f"  Output     : {result.output_path or output_opt}")
    for warning in result.warnings:
        print(f"  Warning    : {warning}")
    return 0
