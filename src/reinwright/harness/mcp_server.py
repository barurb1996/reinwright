"""Backward-compatible facade for ``reinwright.harness.mcp``.

Re-exports all public MCP server APIs and internal helpers previously defined in
the monolithic ``mcp_server.py`` so existing imports and ``python -m
reinwright.harness.mcp_server`` continue to work seamlessly.
"""

from __future__ import annotations

import subprocess as subprocess
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, Literal

from reinwright.harness.mcp import server as _server
from reinwright.harness.mcp.browser_pool import MCPBrowserPool
from reinwright.harness.mcp.framing import (
    ALL_TOOL_DEFINITIONS,
    CORE_TOOL_DEFINITIONS,
    JSONRPC_INTERNAL_ERROR,
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR,
    JSONRPC_SERVER_NOT_INITIALIZED,
    LEGACY_TOOL_DEFINITIONS,
    MAX_CONTENT_LENGTH_BYTES,
    MAX_HEADER_LINES,
    MCP_PROTOCOL_VERSION,
    SERVER_NAME,
    SUPPORTED_MCP_PROTOCOL_VERSIONS,
    TOOL_DEFINITIONS,
    _read_exact_utf8_bytes,
    _read_next_message,
    _validate_tool_arguments,
    negotiate_protocol_version,
)
from reinwright.harness.mcp.server import (
    ReinwrightMCPServer,
    build_mcp_parser,
    build_mcp_sdk_server,
    is_mcp_sdk_available,
    run_mcp_sdk_stdio,
)
from reinwright.harness.mcp.ssrf import (
    _ALLOWED_TRACE_MODES,
    _VALUE_PYTEST_FLAGS,
    _install_ssrf_route_guard,
    _validate_evidence_path,
    _validate_extra_args,
    _validate_http_url,
    _validate_report_dir,
    _validate_target,
)
from reinwright.harness.mcp.tools_diagnose import (
    inspect_evidence,
    inspect_failure,
    summarize_evidence,
)
from reinwright.harness.mcp.tools_diff import diff_api_contract
from reinwright.harness.mcp.tools_verify import (
    probe_url_zero_trust,
    run_zero_trust_tests,
    verify_flow,
    verify_url,
)

if TYPE_CHECKING:
    from reinwright.core.driver import PlaywrightDriver as PlaywrightDriver


def __getattr__(name: str) -> Any:
    if name == "PlaywrightDriver":
        from reinwright.core.driver import PlaywrightDriver

        globals()["PlaywrightDriver"] = PlaywrightDriver
        return PlaywrightDriver
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def run_stdio_server(
    stdin: Any | None = None,
    stdout: Any | None = None,
    *,
    server: ReinwrightMCPServer | None = None,
    allow_private_network: bool = False,
    include_legacy_tools: bool = False,
    max_content_length: int = MAX_CONTENT_LENGTH_BYTES,
    max_header_lines: int = MAX_HEADER_LINES,
    transport: Literal["auto", "sdk", "stdlib"] = "auto",
) -> None:
    """Run the Reinwright MCP server loop over stdio until EOF."""
    _server.run_stdio_server(
        stdin=stdin,
        stdout=stdout,
        server=server,
        allow_private_network=allow_private_network,
        include_legacy_tools=include_legacy_tools,
        max_content_length=max_content_length,
        max_header_lines=max_header_lines,
        transport=transport,
        _sdk_runner=run_mcp_sdk_stdio,
        _sdk_available=is_mcp_sdk_available,
    )


def serve_stdio(
    stdin: Any | None = None,
    stdout: Any | None = None,
    *,
    server: ReinwrightMCPServer | None = None,
    allow_private_network: bool = False,
    include_legacy_tools: bool = False,
    max_content_length: int = MAX_CONTENT_LENGTH_BYTES,
    transport: Literal["auto", "sdk", "stdlib"] = "auto",
) -> None:
    """Alias for :func:`run_stdio_server` supporting ``transport='auto'|'sdk'|'stdlib'``."""
    run_stdio_server(
        stdin=stdin,
        stdout=stdout,
        server=server,
        allow_private_network=allow_private_network,
        include_legacy_tools=include_legacy_tools,
        max_content_length=max_content_length,
        transport=transport,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for ``python -m reinwright.harness.mcp_server``."""
    args = build_mcp_parser().parse_args(list(argv) if argv is not None else None)
    run_stdio_server(
        allow_private_network=bool(args.allow_private_network),
        include_legacy_tools=bool(args.legacy_tools),
        transport=args.transport,
    )
    return 0


__all__ = [
    "ALL_TOOL_DEFINITIONS",
    "CORE_TOOL_DEFINITIONS",
    "JSONRPC_INTERNAL_ERROR",
    "JSONRPC_INVALID_PARAMS",
    "JSONRPC_INVALID_REQUEST",
    "JSONRPC_METHOD_NOT_FOUND",
    "JSONRPC_PARSE_ERROR",
    "JSONRPC_SERVER_NOT_INITIALIZED",
    "LEGACY_TOOL_DEFINITIONS",
    "MAX_CONTENT_LENGTH_BYTES",
    "MAX_HEADER_LINES",
    "MCP_PROTOCOL_VERSION",
    "SERVER_NAME",
    "SUPPORTED_MCP_PROTOCOL_VERSIONS",
    "TOOL_DEFINITIONS",
    "MCPBrowserPool",
    "ReinwrightMCPServer",
    "_ALLOWED_TRACE_MODES",
    "_VALUE_PYTEST_FLAGS",
    "_install_ssrf_route_guard",
    "_read_exact_utf8_bytes",
    "_read_next_message",
    "_validate_evidence_path",
    "_validate_extra_args",
    "_validate_http_url",
    "_validate_report_dir",
    "_validate_target",
    "_validate_tool_arguments",
    "build_mcp_parser",
    "build_mcp_sdk_server",
    "diff_api_contract",
    "inspect_evidence",
    "inspect_failure",
    "is_mcp_sdk_available",
    "main",
    "negotiate_protocol_version",
    "probe_url_zero_trust",
    "run_mcp_sdk_stdio",
    "run_stdio_server",
    "run_zero_trust_tests",
    "serve_stdio",
    "summarize_evidence",
    "verify_flow",
    "verify_url",
]


if __name__ == "__main__":
    raise SystemExit(main())
