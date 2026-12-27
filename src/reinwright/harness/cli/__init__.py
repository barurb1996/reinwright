"""CLI for Reinwright (`init`, `report`, `summary`, `trends`, `eject`, `verify-contract`, `api-diff`, `perf-compare`, `doctor`, `mcp`)."""

from __future__ import annotations

import os as os

from reinwright.harness.cli.app import _cmd_mcp, build_parser, main
from reinwright.harness.cli.cmd_contracts import (
    _cmd_api_diff,
    _cmd_perf_compare,
    _cmd_verify_contract,
    _load_load_test_result,
    _parse_header_args,
)
from reinwright.harness.cli.cmd_doctor import (
    _check_chromium_status,
    _check_dotenv_status,
    _cmd_doctor,
    _default_playwright_browsers_dir,
)
from reinwright.harness.cli.cmd_eject import _cmd_eject
from reinwright.harness.cli.cmd_init import _cmd_init, _write_scaffold_file
from reinwright.harness.cli.cmd_report import (
    _cmd_report,
    _cmd_summary,
    _collect_test_violations,
    _load_summary_evidences,
    _locate_default_evidence,
    _locate_default_summary_evidence,
    _md_code,
    _md_escape,
    build_summary_payload,
    format_markdown_summary,
)
from reinwright.harness.cli.cmd_trends import _cmd_trends

__all__ = [
    "_check_chromium_status",
    "_check_dotenv_status",
    "_cmd_api_diff",
    "_cmd_doctor",
    "_cmd_eject",
    "_cmd_init",
    "_cmd_mcp",
    "_cmd_perf_compare",
    "_cmd_report",
    "_cmd_summary",
    "_cmd_trends",
    "_cmd_verify_contract",
    "_collect_test_violations",
    "_default_playwright_browsers_dir",
    "_load_load_test_result",
    "_load_summary_evidences",
    "_locate_default_evidence",
    "_locate_default_summary_evidence",
    "_md_code",
    "_md_escape",
    "_parse_header_args",
    "_write_scaffold_file",
    "build_parser",
    "build_summary_payload",
    "format_markdown_summary",
    "main",
    "os",
]
