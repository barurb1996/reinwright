"""``reinwright trends`` command handler."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pydantic import ValidationError


def _cmd_trends(args: argparse.Namespace) -> int:
    from reinwright.reporter.trends import (
        compute_trends,
        discover_evidence_files,
        evaluate_trend_gates,
        format_trends_json,
        format_trends_markdown,
        render_trends_html,
    )

    raw_sources: list[str] = []
    if getattr(args, "history", None):
        raw_sources.extend(args.history)
    if getattr(args, "history_paths", None):
        raw_sources.extend(args.history_paths)

    if not raw_sources:
        print(
            "Error: specify one or more evidence JSON files or directories via --history <path...>.",
            file=sys.stderr,
        )
        return 2

    try:
        evidence_files = discover_evidence_files(raw_sources)
        if not evidence_files:
            print(
                "Error: no evidence JSON files found in the specified history paths.",
                file=sys.stderr,
            )
            return 2
        report = compute_trends(evidence_files, title=args.title)
    except (FileNotFoundError, OSError, ValueError, json.JSONDecodeError, ValidationError) as exc:
        print(f"Error: failed to compute trends: {exc}", file=sys.stderr)
        return 2

    fmt = getattr(args, "output_format", "markdown") or "markdown"
    if fmt == "markdown":
        rendered = format_trends_markdown(report)
    elif fmt == "json":
        rendered = format_trends_json(report)
    elif fmt == "html":
        rendered = render_trends_html(report)
    else:
        print(f"Error: unsupported trends format: {fmt}", file=sys.stderr)
        return 2

    output_opt = getattr(args, "output", None)
    if output_opt:
        out_path = Path(output_opt)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        if fmt == "html":
            print(f"Trends HTML Report: {out_path.resolve()}")
        else:
            sys.stdout.write(rendered)
    else:
        sys.stdout.write(rendered)

    gate_failures = evaluate_trend_gates(
        report,
        fail_on_flaky=bool(getattr(args, "fail_on_flaky", False)),
        max_cost_increase_pct=getattr(args, "max_cost_increase_pct", None),
    )
    if gate_failures:
        for msg in gate_failures:
            print(f"Trend gate failed: {msg}", file=sys.stderr)
        return 1
    return 0
