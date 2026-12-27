"""``reinwright report`` and ``reinwright summary`` command handlers."""

from __future__ import annotations

import argparse
import inspect
import json
import sys
import webbrowser
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from reinwright.harness.cli import _summary_fallback
from reinwright.types import TestEvidence, TestStatus


def _resolve_summary_helper(name: str, fallback: Any, *, alt_name: str | None = None) -> Any:
    try:
        from reinwright.reporter import summary as summary_mod
    except ImportError:
        return fallback
    if hasattr(summary_mod, name):
        return getattr(summary_mod, name)
    if alt_name is not None and hasattr(summary_mod, alt_name):
        return getattr(summary_mod, alt_name)
    return fallback


def _md_escape(text: str) -> str:
    """Escape Markdown control characters (delegates to ``reporter.summary`` when available)."""
    fn = _resolve_summary_helper("_md_escape", _summary_fallback._md_escape)
    return str(fn(text))


def _md_code(text: str) -> str:
    """Render *text* safely as a table-safe Markdown inline code span."""
    fn = _resolve_summary_helper("_md_code", _summary_fallback._md_code)
    return str(fn(text))


def _collect_test_violations(ev: TestEvidence) -> list[dict[str, str]]:
    """Collect structured Zero-Trust, A11y, Security, Contract, and error findings for one test."""
    fn = _resolve_summary_helper(
        "_collect_test_violations", _summary_fallback._collect_test_violations
    )
    return list(fn(ev))


def build_summary_payload(
    evidences: TestEvidence | Sequence[TestEvidence],
    *,
    title: str = "Reinwright Zero-Trust Test Summary",
) -> dict[str, Any]:
    """Build a structured JSON-serializable summary dictionary for *evidences*."""
    fn = _resolve_summary_helper("build_summary_payload", _summary_fallback.build_summary_payload)
    return dict(fn(evidences, title=title))


def format_markdown_summary(
    evidences: TestEvidence | Sequence[TestEvidence],
    *,
    title: str = "Reinwright Zero-Trust Test Summary",
) -> str:
    """Format a PR-comment-ready Markdown summary for Reinwright ``TestEvidence`` records."""
    fn = _resolve_summary_helper(
        "format_markdown_summary", _summary_fallback.format_markdown_summary
    )
    return str(fn(evidences, title=title))


def _load_summary_evidences(target: Path) -> list[TestEvidence]:
    fn = _resolve_summary_helper(
        "load_summary_evidences",
        _summary_fallback._load_summary_evidences,
        alt_name="_load_summary_evidences",
    )
    return list(fn(target))


def _locate_default_evidence() -> Path | None:
    candidates = [
        Path(".reinwright-report") / "evidence.jsonl",
        Path(".reinwright-report") / "evidence.json",
        Path(".reinwright-report"),
        Path("reinwright-report.html"),
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return None


def _locate_default_summary_evidence() -> Path | None:
    candidates = [
        Path(".reinwright-report") / "evidence.jsonl",
        Path(".reinwright-report") / "evidence.json",
        Path(".reinwright-report"),
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return None


def _cmd_report(args: argparse.Namespace) -> int:
    from reinwright.reporter.html_report import generate_html_report
    from reinwright.reporter.summary import (
        _is_zero_trust_violation,
        format_terminal_summary,
        load_evidence,
    )

    if args.evidence_path:
        target = Path(args.evidence_path)
    else:
        located = _locate_default_evidence()
        if located is None:
            print(
                "Error: could not find Reinwright evidence or report. "
                "Pass a path to evidence.json or run pytest first.",
                file=sys.stderr,
            )
            return 2
        target = located

    if not target.exists():
        print(f"Error: path does not exist: {target}", file=sys.stderr)
        return 2

    should_open = bool(args.open) and not bool(args.no_open)

    if target.is_file() and target.suffix.lower() in {".html", ".htm"}:
        sibling_jsonl = target.parent / "evidence.jsonl"
        sibling_json = target.parent / "evidence.json"
        sibling = sibling_jsonl if sibling_jsonl.exists() else sibling_json
        exit_code = 0
        if sibling.exists():
            evidences = load_evidence(sibling)
            print(format_terminal_summary(evidences))
            if getattr(args, "junit", None):
                from reinwright.reporter.junit import generate_junit_report

                junit_written = generate_junit_report(evidences, args.junit)
                print(f"JUnit XML   : {junit_written}")
            if getattr(args, "sarif", None):
                from reinwright.reporter.sarif import generate_sarif_report

                sarif_written = generate_sarif_report(evidences, args.sarif)
                print(f"SARIF Report: {sarif_written}")
            exit_code = (
                0
                if all(
                    ev.status in (TestStatus.PASSED, TestStatus.SKIPPED)
                    and not _is_zero_trust_violation(ev)
                    for ev in evidences
                )
                else 1
            )
        print(f"HTML Report: {target.resolve()}")
        if should_open:
            webbrowser.open(target.resolve().as_uri())
        return exit_code

    if target.is_dir():
        from reinwright.harness.xdist_merge import discover_worker_shards, merge_worker_shards

        if discover_worker_shards(target):
            evidences = merge_worker_shards(target)
        elif target.name == "workers" and (
            any(target.glob("*.json")) or any(target.glob("*.jsonl"))
        ):
            from reinwright.reporter.merge import merge_evidences

            evidences = merge_evidences(target)
        elif (target / "evidence.jsonl").is_file():
            evidences = load_evidence(target / "evidence.jsonl")
        elif (target / "evidence.json").is_file():
            evidences = load_evidence(target / "evidence.json")
        else:
            evidences = load_evidence(target)
    else:
        evidences = load_evidence(target)

    if args.output:
        output_path = Path(args.output)
    elif target.is_dir():
        output_path = target / "report.html"
    elif target.name in {"evidence.json", "evidence.jsonl"}:
        output_path = target.parent / "report.html"
    else:
        output_path = target.with_suffix(".html")

    report_kwargs: dict[str, Any] = {"title": args.title}
    single_file = getattr(args, "single_file", None)
    if single_file is not None:
        sig = inspect.signature(generate_html_report)
        has_var_kw = any(
            param.kind is inspect.Parameter.VAR_KEYWORD for param in sig.parameters.values()
        )
        if has_var_kw or "single_file" in sig.parameters:
            report_kwargs["single_file"] = bool(single_file)
        elif not bool(single_file) and "external_assets" in sig.parameters:
            report_kwargs["external_assets"] = True

    written = generate_html_report(evidences, output_path, **report_kwargs)
    print(format_terminal_summary(evidences))
    print(f"HTML Report : {written}")

    if getattr(args, "junit", None):
        from reinwright.reporter.junit import generate_junit_report

        junit_written = generate_junit_report(evidences, args.junit)
        print(f"JUnit XML   : {junit_written}")

    if getattr(args, "sarif", None):
        from reinwright.reporter.sarif import generate_sarif_report

        sarif_written = generate_sarif_report(evidences, args.sarif)
        print(f"SARIF Report: {sarif_written}")

    if should_open:
        webbrowser.open(written.resolve().as_uri())

    all_passed = all(
        ev.status in (TestStatus.PASSED, TestStatus.SKIPPED) and not _is_zero_trust_violation(ev)
        for ev in evidences
    )
    return 0 if all_passed else 1


def _cmd_summary(args: argparse.Namespace) -> int:
    from reinwright.reporter.summary import _is_zero_trust_violation, format_terminal_summary

    raw_path = getattr(args, "evidence_opt", None) or getattr(args, "evidence_path", None)
    if raw_path:
        target = Path(raw_path)
    else:
        located = _locate_default_summary_evidence()
        if located is None:
            print(
                "Error: could not find Reinwright evidence. "
                "Pass --evidence <path> or run pytest first.",
                file=sys.stderr,
            )
            return 2
        target = located

    if not target.exists():
        print(f"Error: evidence path does not exist: {target}", file=sys.stderr)
        return 2

    try:
        evidences = _load_summary_evidences(target)
    except (OSError, ValueError, json.JSONDecodeError, ValidationError) as exc:
        print(f"Error: failed to load evidence from {target}: {exc}", file=sys.stderr)
        return 2

    fmt = getattr(args, "output_format", "markdown") or "markdown"
    title = getattr(args, "title", "Reinwright Zero-Trust Test Summary")

    if fmt == "markdown":
        rendered = format_markdown_summary(evidences, title=title)
    elif fmt == "text":
        rendered = format_terminal_summary(evidences) + "\n"
    elif fmt == "json":
        rendered = json.dumps(build_summary_payload(evidences, title=title), indent=2) + "\n"
    else:
        print(f"Error: unsupported summary format: {fmt}", file=sys.stderr)
        return 2

    output_opt = getattr(args, "output", None)
    if output_opt:
        out_path = Path(output_opt)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")

    sys.stdout.write(rendered)

    if getattr(args, "no_fail", False):
        return 0

    all_ok = all(
        ev.status in (TestStatus.PASSED, TestStatus.SKIPPED) and not _is_zero_trust_violation(ev)
        for ev in evidences
    )
    return 0 if all_ok else 1
