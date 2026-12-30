"""CLI argument parser, ``mcp`` handler, and main entrypoint for Reinwright."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from typing import Any

from reinwright import __version__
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
        raise argparse.ArgumentTypeError(f"invalid transport {value!r}: only 'sdk' is supported.")
    return value


def _cmd_mcp(args: argparse.Namespace) -> int:
    from reinwright.harness.mcp.server import run_stdio_server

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


def _opt(*flags: str, help_text: str, **kw: Any) -> tuple[tuple[str, ...], dict[str, Any]]:
    return flags, {**kw, "help": help_text}


def _flag(*flags: str, help_text: str, **kw: Any) -> tuple[tuple[str, ...], dict[str, Any]]:
    return flags, {"action": "store_true", "default": False, **kw, "help": help_text}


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
    commands: tuple[tuple[str, str, Any, tuple[Any, ...]], ...] = (
        (
            "init",
            "Scaffold starter Zero-Trust test(s) and .env.example template.",
            _cmd_init,
            (
                _opt(
                    "directory",
                    nargs="?",
                    default=None,
                    help_text="Target project directory (default: current directory).",
                ),
                _opt(
                    "--dir",
                    dest="dir_opt",
                    default=None,
                    help_text="Target project directory (alternative flag to positional directory).",
                ),
                _opt(
                    "--template",
                    choices=["ui", "api", "full"],
                    default="ui",
                    help_text="Starter template to scaffold: ui, api, or full (default: ui).",
                ),
                _flag(
                    "--force", help_text="Overwrite existing starter files if they already exist."
                ),
            ),
        ),
        (
            "report",
            "Generate HTML, JUnit XML, and SARIF reports and print terminal summary.",
            _cmd_report,
            (
                _opt(
                    "evidence_path",
                    nargs="?",
                    default=None,
                    help_text="Path to evidence.json(l), directory of evidence files, or existing HTML report.",
                ),
                _opt(
                    "-o",
                    "--output",
                    default=None,
                    help_text="Destination path for the generated HTML report.",
                ),
                _opt(
                    "--title",
                    default="Reinwright Evidence Report",
                    help_text="Title rendered in the HTML report header.",
                ),
                _opt(
                    "--single-file",
                    dest="single_file",
                    action=argparse.BooleanOptionalAction,
                    default=None,
                    help_text="Force single-file embedded HTML (--single-file) or external assets/ directory mode (--no-single-file). Default: auto.",
                ),
                _opt(
                    "--junit", default=None, help_text="Optional output path for JUnit XML report."
                ),
                _opt(
                    "--sarif",
                    default=None,
                    help_text="Optional output path for SARIF 2.1.0 report.",
                ),
                _flag(
                    "--open", help_text="Open the generated HTML report in the default web browser."
                ),
                _flag("--no-open", help_text="Do not open the report in a web browser."),
                _flag(
                    "--no-fail",
                    help_text="Exit 0 even when tests failed or violated Zero-Trust invariants.",
                ),
            ),
        ),
        (
            "summary",
            "Format a PR-ready Markdown, text, or JSON summary from Reinwright evidence.",
            _cmd_summary,
            (
                _opt(
                    "evidence_path",
                    nargs="?",
                    default=None,
                    help_text="Path to evidence.json(l) or report directory (default: .reinwright-report/evidence.json).",
                ),
                _opt(
                    "--evidence",
                    dest="evidence_opt",
                    default=None,
                    help_text="Path to evidence.json(l) or report directory containing xdist shards.",
                ),
                _opt(
                    "--format",
                    dest="output_format",
                    choices=["markdown", "text", "json"],
                    default="markdown",
                    help_text="Output format: markdown, text, or json (default: markdown).",
                ),
                _opt(
                    "-o",
                    "--output",
                    default=None,
                    help_text="Optional file path to write the rendered summary (e.g. $GITHUB_STEP_SUMMARY).",
                ),
                _opt(
                    "--title",
                    default="Reinwright Zero-Trust Test Summary",
                    help_text="Headline title rendered in the summary output.",
                ),
                _flag(
                    "--no-fail",
                    help_text="Exit 0 even when tests failed or violated Zero-Trust invariants.",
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
                _flag(
                    "--allow-private-network",
                    help_text="Opt in to allow probing RFC 1918 / private network targets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 0.0.0.0/8, fc00::/7). Cloud metadata and link-local addresses remain blocked.",
                ),
                _opt(
                    "--transport",
                    type=_parse_mcp_transport,
                    default="sdk",
                    help_text="MCP stdio transport backend: 'sdk' (official mcp SDK, default).",
                ),
            ),
        ),
        (
            "trends",
            "Analyze multi-run evidence history for flakiness, latency, Web Vitals, and LLM cost trends.",
            _cmd_trends,
            (
                _opt(
                    "history_paths",
                    nargs="*",
                    default=None,
                    help_text="Evidence JSON files or directories containing chronological evidence runs.",
                ),
                _opt(
                    "--history",
                    nargs="+",
                    default=None,
                    help_text="Evidence JSON files or directories containing chronological evidence runs.",
                ),
                _opt(
                    "--format",
                    dest="output_format",
                    choices=["markdown", "json", "html"],
                    default="markdown",
                    help_text="Output format: markdown, json, or html (default: markdown).",
                ),
                _opt(
                    "-o",
                    "--output",
                    default=None,
                    help_text="Optional output file path for the rendered trends report.",
                ),
                _opt(
                    "--title",
                    default="Reinwright Historical Trends",
                    help_text="Report title rendered in Markdown/HTML output.",
                ),
                _flag(
                    "--fail-on-flaky",
                    help_text="Exit non-zero (1) if any flaky test is detected in the history.",
                ),
                _opt(
                    "--max-cost-increase-pct",
                    type=float,
                    default=None,
                    help_text="Exit non-zero (1) if total LLM cost increased by more than this percentage.",
                ),
            ),
        ),
        (
            "eject",
            "Compile recorded Reinwright replay cache(s) into standalone idiomatic Playwright tests.",
            _cmd_eject,
            (
                _opt(
                    "source",
                    help_text="Path to a .json replay cache / TestEvidence file or a directory of .json cache files.",
                ),
                _opt(
                    "-o",
                    "--output",
                    default=None,
                    help_text="Destination Python file path (omit or pass '-' to print generated code to stdout).",
                ),
                _flag(
                    "--async",
                    "--async-mode",
                    dest="async_mode",
                    help_text="Generate async Playwright tests (`async def` + `await` with `playwright.async_api`).",
                ),
                _flag(
                    "--no-harness",
                    dest="no_harness",
                    help_text="Omit Reinwright Zero-Trust `AssertionHarness` guards and emit pure Playwright code.",
                ),
                _opt(
                    "--base-url",
                    dest="base_url",
                    default=None,
                    help_text="Optional base URL prefix to resolve relative paths or rewrite recorded hosts.",
                ),
                _flag(
                    "--no-redact",
                    dest="no_redact",
                    help_text="Disable automatic replacement of sensitive fill values with `os.environ.get(...)` placeholders.",
                ),
                _flag(
                    "--check",
                    help_text="Validate compilation and AST without writing any files to disk.",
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
