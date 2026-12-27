"""CLI argument parser, ``mcp`` handler, and main entrypoint for Reinwright."""

from __future__ import annotations

import argparse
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


def _parse_mcp_transport(value: str) -> str:
    if value == "stdlib":
        raise argparse.ArgumentTypeError(
            "The built-in 'stdlib' MCP transport was removed in v3.0.0. "
            "Reinwright now uses the official 'mcp' SDK exclusively (--transport sdk). "
            'Install it with: pip install "reinwright[mcp]"'
        )
    if value != "sdk":
        raise argparse.ArgumentTypeError(
            f"invalid transport {value!r}: only 'sdk' is supported in v3.0.0."
        )
    return value


def _cmd_mcp(args: argparse.Namespace) -> int:
    from reinwright.harness.mcp_server import run_stdio_server

    run_stdio_server(
        allow_private_network=bool(getattr(args, "allow_private_network", False)),
        transport=getattr(args, "transport", "sdk") or "sdk",
    )
    return 0


def _add_subcommand(
    subparsers: Any,
    name: str,
    help_text: str,
    handler: Any,
    args: Sequence[tuple[tuple[str, ...], dict[str, Any]]],
) -> argparse.ArgumentParser:
    sub: argparse.ArgumentParser = subparsers.add_parser(name, help=help_text)
    for flags, kwargs in args:
        sub.add_argument(*flags, **kwargs)
    sub.add_argument(
        "--no-dotenv",
        dest="no_dotenv",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Disable automatic loading of local .env file (env: REINWRIGHT_NO_DOTENV=1).",
    )
    sub.set_defaults(handler=handler)
    return sub


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level Reinwright CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="reinwright",
        description="Reinwright — Zero-Trust AI Testing Platform ('AI Drives & Probes, Human Judges').",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--no-dotenv",
        dest="no_dotenv",
        action="store_true",
        default=False,
        help="Disable automatic loading of local .env file (env: REINWRIGHT_NO_DOTENV=1).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    commands: tuple[
        tuple[str, str, Any, tuple[tuple[tuple[str, ...], dict[str, Any]], ...]], ...
    ] = (
        (
            "init",
            "Scaffold starter Zero-Trust test(s) and .env.example template.",
            _cmd_init,
            (
                (
                    ("directory",),
                    {
                        "nargs": "?",
                        "default": None,
                        "help": "Target project directory (default: current directory).",
                    },
                ),
                (
                    ("--dir",),
                    {
                        "dest": "dir_opt",
                        "default": None,
                        "help": "Target project directory (alternative flag to positional directory).",
                    },
                ),
                (
                    ("--template",),
                    {
                        "choices": ["ui", "api", "full"],
                        "default": "ui",
                        "help": "Starter template to scaffold: ui, api, or full (default: ui).",
                    },
                ),
                (
                    ("--force",),
                    {
                        "action": "store_true",
                        "default": False,
                        "help": "Overwrite existing starter files if they already exist.",
                    },
                ),
            ),
        ),
        (
            "report",
            "Generate HTML, JUnit XML, and SARIF reports and print terminal summary.",
            _cmd_report,
            (
                (
                    ("evidence_path",),
                    {
                        "nargs": "?",
                        "default": None,
                        "help": "Path to evidence.json(l), directory of evidence files, or existing HTML report.",
                    },
                ),
                (
                    ("-o", "--output"),
                    {"default": None, "help": "Destination path for the generated HTML report."},
                ),
                (
                    ("--title",),
                    {
                        "default": "Reinwright Evidence Report",
                        "help": "Title rendered in the HTML report header.",
                    },
                ),
                (
                    ("--single-file",),
                    {
                        "dest": "single_file",
                        "action": argparse.BooleanOptionalAction,
                        "default": None,
                        "help": "Force single-file embedded HTML (--single-file) or external assets/ directory mode (--no-single-file). Default: auto.",
                    },
                ),
                (
                    ("--junit",),
                    {"default": None, "help": "Optional output path for JUnit XML report."},
                ),
                (
                    ("--sarif",),
                    {"default": None, "help": "Optional output path for SARIF 2.1.0 report."},
                ),
                (
                    ("--open",),
                    {
                        "action": "store_true",
                        "default": False,
                        "help": "Open the generated HTML report in the default web browser.",
                    },
                ),
                (
                    ("--no-open",),
                    {
                        "action": "store_true",
                        "default": False,
                        "help": "Do not open the report in a web browser.",
                    },
                ),
            ),
        ),
        (
            "summary",
            "Format a PR-ready Markdown, text, or JSON summary from Reinwright evidence.",
            _cmd_summary,
            (
                (
                    ("evidence_path",),
                    {
                        "nargs": "?",
                        "default": None,
                        "help": "Path to evidence.json(l) or report directory (default: .reinwright-report/evidence.json).",
                    },
                ),
                (
                    ("--evidence",),
                    {
                        "dest": "evidence_opt",
                        "default": None,
                        "help": "Path to evidence.json(l) or report directory containing xdist shards.",
                    },
                ),
                (
                    ("--format",),
                    {
                        "dest": "output_format",
                        "choices": ["markdown", "text", "json"],
                        "default": "markdown",
                        "help": "Output format: markdown, text, or json (default: markdown).",
                    },
                ),
                (
                    ("-o", "--output"),
                    {
                        "default": None,
                        "help": "Optional file path to write the rendered summary (e.g. $GITHUB_STEP_SUMMARY).",
                    },
                ),
                (
                    ("--title",),
                    {
                        "default": "Reinwright Zero-Trust Test Summary",
                        "help": "Headline title rendered in the summary output.",
                    },
                ),
                (
                    ("--no-fail",),
                    {
                        "action": "store_true",
                        "default": False,
                        "help": "Exit 0 even when tests failed or violated Zero-Trust invariants.",
                    },
                ),
            ),
        ),
        (
            "verify-contract",
            "Verify an OpenAPI 3.0/3.1 spec against a live HTTP base URL.",
            _cmd_verify_contract,
            (
                (("contract_path",), {"help": "Path to an OpenAPI 3.0/3.1 JSON/YAML file."}),
                (
                    ("--base-url",),
                    {
                        "required": True,
                        "help": "Base URL of the provider service to verify against.",
                    },
                ),
                (
                    ("--header",),
                    {
                        "action": "append",
                        "default": None,
                        "help": "Optional HTTP header ('Name: Value') sent with verification requests.",
                    },
                ),
                (
                    ("--strict-paths",),
                    {
                        "action": "store_true",
                        "default": False,
                        "help": "Fail if undocumented paths are encountered (OpenAPI mode).",
                    },
                ),
                (
                    ("--allow-empty",),
                    {
                        "action": "store_true",
                        "default": False,
                        "help": "Exit 0 even if 0 parameterless GET endpoints were tested (OpenAPI mode).",
                    },
                ),
            ),
        ),
        (
            "api-diff",
            "Compare a baseline API schema snapshot against current snapshot or evidence JSON.",
            _cmd_api_diff,
            (
                (
                    ("baseline_json",),
                    {"help": "Path to baseline API traffic schema snapshot (or evidence.json)."},
                ),
                (
                    ("current_path",),
                    {"help": "Path to current API snapshot JSON or Reinwright evidence.json."},
                ),
                (
                    ("--fail-on-breaking",),
                    {
                        "action": "store_true",
                        "default": False,
                        "help": "Exit non-zero (1) if any breaking API schema changes are detected.",
                    },
                ),
                (
                    ("--format",),
                    {
                        "dest": "output_format",
                        "choices": ["text", "json"],
                        "default": "text",
                        "help": "Output format: text table or json (default: text).",
                    },
                ),
            ),
        ),
        (
            "perf-compare",
            "Compare baseline and current load test JSON results for regressions.",
            _cmd_perf_compare,
            (
                (("baseline_json",), {"help": "Path to baseline LoadTestResult JSON."}),
                (("current_json",), {"help": "Path to current LoadTestResult JSON."}),
                (
                    ("--max-p95-pct",),
                    {
                        "type": float,
                        "default": 20.0,
                        "help": "Maximum allowed p95 latency regression percentage (default: 20.0).",
                    },
                ),
                (
                    ("--max-rps-drop-pct",),
                    {
                        "type": float,
                        "default": 20.0,
                        "help": "Maximum allowed throughput (RPS) drop percentage (default: 20.0).",
                    },
                ),
                (
                    ("--max-error-rate-increase",),
                    {
                        "type": float,
                        "default": 0.02,
                        "help": "Maximum allowed absolute error-rate increase (default: 0.02).",
                    },
                ),
            ),
        ),
        (
            "doctor",
            "Check Python runtime, dependencies, browser binary, .env, and environment variables.",
            _cmd_doctor,
            (),
        ),
        (
            "mcp",
            'Start Reinwright\'s MCP Verification Gate server over stdio (requires pip install "reinwright[mcp]").',
            _cmd_mcp,
            (
                (
                    ("--allow-private-network",),
                    {
                        "action": "store_true",
                        "default": False,
                        "help": "Opt in to allow probing RFC 1918 / private network targets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 0.0.0.0/8, fc00::/7). Cloud metadata and link-local addresses remain blocked.",
                    },
                ),
                (
                    ("--transport",),
                    {
                        "type": _parse_mcp_transport,
                        "default": "sdk",
                        "help": "MCP stdio transport backend: 'sdk' (official mcp SDK, default).",
                    },
                ),
            ),
        ),
        (
            "trends",
            "Analyze multi-run evidence history for flakiness, latency, Web Vitals, and LLM cost trends.",
            _cmd_trends,
            (
                (
                    ("history_paths",),
                    {
                        "nargs": "*",
                        "default": None,
                        "help": "Evidence JSON files or directories containing chronological evidence runs.",
                    },
                ),
                (
                    ("--history",),
                    {
                        "nargs": "+",
                        "default": None,
                        "help": "Evidence JSON files or directories containing chronological evidence runs.",
                    },
                ),
                (
                    ("--format",),
                    {
                        "dest": "output_format",
                        "choices": ["markdown", "json", "html"],
                        "default": "markdown",
                        "help": "Output format: markdown, json, or html (default: markdown).",
                    },
                ),
                (
                    ("-o", "--output"),
                    {
                        "default": None,
                        "help": "Optional output file path for the rendered trends report.",
                    },
                ),
                (
                    ("--title",),
                    {
                        "default": "Reinwright Historical Trends",
                        "help": "Report title rendered in Markdown/HTML output.",
                    },
                ),
                (
                    ("--fail-on-flaky",),
                    {
                        "action": "store_true",
                        "default": False,
                        "help": "Exit non-zero (1) if any flaky test is detected in the history.",
                    },
                ),
                (
                    ("--max-cost-increase-pct",),
                    {
                        "type": float,
                        "default": None,
                        "help": "Exit non-zero (1) if total LLM cost increased by more than this percentage.",
                    },
                ),
            ),
        ),
        (
            "eject",
            "Compile recorded Reinwright replay cache(s) into standalone idiomatic Playwright tests.",
            _cmd_eject,
            (
                (
                    ("source",),
                    {
                        "help": "Path to a .json replay cache / TestEvidence file or a directory of .json cache files."
                    },
                ),
                (
                    ("-o", "--output"),
                    {
                        "default": None,
                        "help": "Destination Python file path (omit or pass '-' to print generated code to stdout).",
                    },
                ),
                (
                    ("--async", "--async-mode"),
                    {
                        "dest": "async_mode",
                        "action": "store_true",
                        "default": False,
                        "help": "Generate async Playwright tests (`async def` + `await` with `playwright.async_api`).",
                    },
                ),
                (
                    ("--no-harness",),
                    {
                        "dest": "no_harness",
                        "action": "store_true",
                        "default": False,
                        "help": "Omit Reinwright Zero-Trust `AssertionHarness` guards and emit pure Playwright code.",
                    },
                ),
                (
                    ("--base-url",),
                    {
                        "dest": "base_url",
                        "default": None,
                        "help": "Optional base URL prefix to resolve relative paths or rewrite recorded hosts.",
                    },
                ),
                (
                    ("--no-redact",),
                    {
                        "dest": "no_redact",
                        "action": "store_true",
                        "default": False,
                        "help": "Disable automatic replacement of sensitive fill values with `os.environ.get(...)` placeholders.",
                    },
                ),
                (
                    ("--check",),
                    {
                        "action": "store_true",
                        "default": False,
                        "help": "Validate compilation and AST without writing any files to disk.",
                    },
                ),
            ),
        ),
    )
    for name, help_text, handler, arg_specs in commands:
        _add_subcommand(subparsers, name, help_text, handler, arg_specs)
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
