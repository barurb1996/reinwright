"""CLI argument parser, ``mcp`` handler, and main entrypoint for Reinwright."""

from __future__ import annotations

import argparse
import inspect
from collections.abc import Sequence
from typing import Any

from reinwright import __version__
from reinwright.harness.cli.cmd_contracts import (
    _cmd_api_diff,
    _cmd_perf_compare,
    _cmd_verify_contract,
)
from reinwright.harness.cli.cmd_doctor import _cmd_doctor
from reinwright.harness.cli.cmd_eject import _cmd_eject
from reinwright.harness.cli.cmd_init import _cmd_init
from reinwright.harness.cli.cmd_report import _cmd_report, _cmd_summary
from reinwright.harness.cli.cmd_trends import _cmd_trends


def _cmd_mcp(args: argparse.Namespace) -> int:
    from reinwright.harness.mcp_server import run_stdio_server

    kwargs: dict[str, Any] = {
        "allow_private_network": bool(getattr(args, "allow_private_network", False)),
    }
    sig = inspect.signature(run_stdio_server)
    has_var_kw = any(
        param.kind is inspect.Parameter.VAR_KEYWORD for param in sig.parameters.values()
    )
    if has_var_kw or "transport" in sig.parameters:
        transport = getattr(args, "transport", None)
        if transport is not None:
            kwargs["transport"] = transport
    if has_var_kw or "include_legacy_tools" in sig.parameters:
        kwargs["include_legacy_tools"] = bool(getattr(args, "legacy_tools", False))
    run_stdio_server(**kwargs)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level Reinwright CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="reinwright",
        description="Reinwright — Zero-Trust AI Testing Platform ('AI Drives & Probes, Human Judges').",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--no-dotenv",
        dest="no_dotenv",
        action="store_true",
        default=False,
        help="Disable automatic loading of local .env file (env: REINWRIGHT_NO_DOTENV=1).",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # reinwright init
    init_parser = subparsers.add_parser(
        "init",
        help="Scaffold starter Zero-Trust test(s) and .env.example template.",
    )
    init_parser.add_argument(
        "directory",
        nargs="?",
        default=None,
        help="Target project directory (default: current directory).",
    )
    init_parser.add_argument(
        "--dir",
        dest="dir_opt",
        default=None,
        help="Target project directory (alternative flag to positional directory).",
    )
    init_parser.add_argument(
        "--template",
        choices=["ui", "api", "full"],
        default="ui",
        help="Starter template to scaffold: ui, api, or full (default: ui).",
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        default=False,
        help="Overwrite existing starter files if they already exist.",
    )
    init_parser.set_defaults(handler=_cmd_init)

    # reinwright report
    report_parser = subparsers.add_parser(
        "report",
        help="Generate HTML, JUnit XML, and SARIF reports and print terminal summary.",
    )
    report_parser.add_argument(
        "evidence_path",
        nargs="?",
        default=None,
        help="Path to evidence.json(l), directory of evidence files, or existing HTML report.",
    )
    report_parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Destination path for the generated HTML report.",
    )
    report_parser.add_argument(
        "--title",
        default="Reinwright Evidence Report",
        help="Title rendered in the HTML report header.",
    )
    report_parser.add_argument(
        "--single-file",
        dest="single_file",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "Force single-file embedded HTML (--single-file) or external assets/ "
            "directory mode (--no-single-file). Default: auto."
        ),
    )
    report_parser.add_argument(
        "--junit",
        default=None,
        help="Optional output path for JUnit XML report.",
    )
    report_parser.add_argument(
        "--sarif",
        default=None,
        help="Optional output path for SARIF 2.1.0 report.",
    )
    report_parser.add_argument(
        "--open",
        action="store_true",
        default=False,
        help="Open the generated HTML report in the default web browser.",
    )
    report_parser.add_argument(
        "--no-open",
        action="store_true",
        default=False,
        help="Do not open the report in a web browser.",
    )
    report_parser.set_defaults(handler=_cmd_report)

    # reinwright summary
    summary_parser = subparsers.add_parser(
        "summary",
        help="Format a PR-ready Markdown, text, or JSON summary from Reinwright evidence.",
    )
    summary_parser.add_argument(
        "evidence_path",
        nargs="?",
        default=None,
        help="Path to evidence.json(l) or report directory (default: .reinwright-report/evidence.json).",
    )
    summary_parser.add_argument(
        "--evidence",
        dest="evidence_opt",
        default=None,
        help="Path to evidence.json(l) or report directory containing xdist shards.",
    )
    summary_parser.add_argument(
        "--format",
        dest="output_format",
        choices=["markdown", "text", "json"],
        default="markdown",
        help="Output format: markdown, text, or json (default: markdown).",
    )
    summary_parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Optional file path to write the rendered summary (e.g. $GITHUB_STEP_SUMMARY).",
    )
    summary_parser.add_argument(
        "--title",
        default="Reinwright Zero-Trust Test Summary",
        help="Headline title rendered in the summary output.",
    )
    summary_parser.add_argument(
        "--no-fail",
        action="store_true",
        default=False,
        help="Exit 0 even when tests failed or violated Zero-Trust invariants.",
    )
    summary_parser.set_defaults(handler=_cmd_summary)

    # reinwright verify-contract
    verify_parser = subparsers.add_parser(
        "verify-contract",
        help="Verify an OpenAPI 3.0/3.1 spec against a live HTTP base URL.",
    )
    verify_parser.add_argument(
        "contract_path",
        help="Path to an OpenAPI 3.0/3.1 JSON/YAML file.",
    )
    verify_parser.add_argument(
        "--base-url",
        required=True,
        help="Base URL of the provider service to verify against.",
    )
    verify_parser.add_argument(
        "--header",
        action="append",
        default=None,
        help="Optional HTTP header ('Name: Value') sent with verification requests.",
    )
    verify_parser.add_argument(
        "--strict-paths",
        action="store_true",
        default=False,
        help="Fail if undocumented paths are encountered (OpenAPI mode).",
    )
    verify_parser.add_argument(
        "--allow-empty",
        action="store_true",
        default=False,
        help="Exit 0 even if 0 parameterless GET endpoints were tested (OpenAPI mode).",
    )
    verify_parser.set_defaults(handler=_cmd_verify_contract)

    # reinwright api-diff
    api_diff_parser = subparsers.add_parser(
        "api-diff",
        help="Compare a baseline API schema snapshot against current snapshot or evidence JSON.",
    )
    api_diff_parser.add_argument(
        "baseline_json",
        help="Path to baseline API traffic schema snapshot (or evidence.json).",
    )
    api_diff_parser.add_argument(
        "current_path",
        help="Path to current API snapshot JSON or Reinwright evidence.json.",
    )
    api_diff_parser.add_argument(
        "--fail-on-breaking",
        action="store_true",
        default=False,
        help="Exit non-zero (1) if any breaking API schema changes are detected.",
    )
    api_diff_parser.add_argument(
        "--format",
        dest="output_format",
        choices=["text", "json"],
        default="text",
        help="Output format: text table or json (default: text).",
    )
    api_diff_parser.set_defaults(handler=_cmd_api_diff)

    # reinwright perf-compare
    perf_parser = subparsers.add_parser(
        "perf-compare",
        help="Compare baseline and current load test JSON results for regressions.",
    )
    perf_parser.add_argument("baseline_json", help="Path to baseline LoadTestResult JSON.")
    perf_parser.add_argument("current_json", help="Path to current LoadTestResult JSON.")
    perf_parser.add_argument(
        "--max-p95-pct",
        type=float,
        default=20.0,
        help="Maximum allowed p95 latency regression percentage (default: 20.0).",
    )
    perf_parser.add_argument(
        "--max-rps-drop-pct",
        type=float,
        default=20.0,
        help="Maximum allowed throughput (RPS) drop percentage (default: 20.0).",
    )
    perf_parser.add_argument(
        "--max-error-rate-increase",
        type=float,
        default=0.02,
        help="Maximum allowed absolute error-rate increase (default: 0.02).",
    )
    perf_parser.set_defaults(handler=_cmd_perf_compare)

    # reinwright doctor
    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Check Python runtime, dependencies, browser binary, .env, and environment variables.",
    )
    doctor_parser.set_defaults(handler=_cmd_doctor)

    # reinwright mcp
    mcp_parser = subparsers.add_parser(
        "mcp",
        help="Start Reinwright's MCP server over stdio (JSON-RPC 2.0).",
    )
    mcp_parser.add_argument(
        "--allow-private-network",
        action="store_true",
        default=False,
        help=(
            "Opt in to allow probing RFC 1918 / private network targets "
            "(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 0.0.0.0/8, fc00::/7). "
            "Cloud metadata and link-local addresses remain blocked."
        ),
    )
    mcp_parser.add_argument(
        "--transport",
        choices=["auto", "sdk", "stdlib"],
        default="auto",
        help="MCP stdio transport backend: auto, sdk, or stdlib (default: auto).",
    )
    mcp_parser.add_argument(
        "--legacy-tools",
        action="store_true",
        default=False,
        help="Expose deprecated v1 compatibility MCP tools alongside the 4 core v2 tools.",
    )
    mcp_parser.set_defaults(handler=_cmd_mcp)

    # reinwright trends
    trends_parser = subparsers.add_parser(
        "trends",
        help="Analyze multi-run evidence history for flakiness, latency, Web Vitals, and LLM cost trends.",
    )
    trends_parser.add_argument(
        "history_paths",
        nargs="*",
        default=None,
        help="Evidence JSON files or directories containing chronological evidence runs.",
    )
    trends_parser.add_argument(
        "--history",
        nargs="+",
        default=None,
        help="Evidence JSON files or directories containing chronological evidence runs.",
    )
    trends_parser.add_argument(
        "--format",
        dest="output_format",
        choices=["markdown", "json", "html"],
        default="markdown",
        help="Output format: markdown, json, or html (default: markdown).",
    )
    trends_parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Optional output file path for the rendered trends report.",
    )
    trends_parser.add_argument(
        "--title",
        default="Reinwright Historical Trends",
        help="Report title rendered in Markdown/HTML output.",
    )
    trends_parser.add_argument(
        "--fail-on-flaky",
        action="store_true",
        default=False,
        help="Exit non-zero (1) if any flaky test is detected in the history.",
    )
    trends_parser.add_argument(
        "--max-cost-increase-pct",
        type=float,
        default=None,
        help="Exit non-zero (1) if total LLM cost increased by more than this percentage.",
    )
    trends_parser.set_defaults(handler=_cmd_trends)

    # reinwright eject
    eject_parser = subparsers.add_parser(
        "eject",
        help="Compile recorded Reinwright replay cache(s) into standalone idiomatic Playwright tests.",
    )
    eject_parser.add_argument(
        "source",
        help="Path to a .json replay cache / TestEvidence file or a directory of .json cache files.",
    )
    eject_parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Destination Python file path (omit or pass '-' to print generated code to stdout).",
    )
    eject_parser.add_argument(
        "--async",
        "--async-mode",
        dest="async_mode",
        action="store_true",
        default=False,
        help="Generate async Playwright tests (`async def` + `await` with `playwright.async_api`).",
    )
    eject_parser.add_argument(
        "--no-harness",
        dest="no_harness",
        action="store_true",
        default=False,
        help="Omit Reinwright Zero-Trust `AssertionHarness` guards and emit pure Playwright code.",
    )
    eject_parser.add_argument(
        "--base-url",
        dest="base_url",
        default=None,
        help="Optional base URL prefix to resolve relative paths or rewrite recorded hosts.",
    )
    eject_parser.add_argument(
        "--no-redact",
        dest="no_redact",
        action="store_true",
        default=False,
        help="Disable automatic replacement of sensitive fill values with `os.environ.get(...)` placeholders.",
    )
    eject_parser.add_argument(
        "--check",
        action="store_true",
        default=False,
        help="Validate compilation and AST without writing any files to disk.",
    )
    eject_parser.set_defaults(handler=_cmd_eject)

    for subparser in (
        init_parser,
        report_parser,
        summary_parser,
        verify_parser,
        api_diff_parser,
        perf_parser,
        doctor_parser,
        mcp_parser,
        trends_parser,
        eject_parser,
    ):
        subparser.add_argument(
            "--no-dotenv",
            dest="no_dotenv",
            action="store_true",
            default=argparse.SUPPRESS,
            help="Disable automatic loading of local .env file (env: REINWRIGHT_NO_DOTENV=1).",
        )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for the `reinwright` console script."""
    from reinwright.harness.dotenv import auto_load_dotenv

    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    loaded_dotenv = auto_load_dotenv(disabled=bool(getattr(args, "no_dotenv", False)))
    args._loaded_dotenv = loaded_dotenv
    handler = args.handler
    return int(handler(args))
