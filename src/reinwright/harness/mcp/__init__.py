"""Modular Model Context Protocol (MCP) server package for Reinwright."""

from __future__ import annotations

from reinwright.harness.mcp.browser_pool import MCPBrowserPool
from reinwright.harness.mcp.framing import (
    CORE_TOOL_DEFINITIONS,
    SERVER_NAME,
    TOOL_DEFINITIONS,
    _InvalidParamsError,
    _validate_tool_arguments,
)
from reinwright.harness.mcp.server import (
    ReinwrightMCPServer,
    build_mcp_parser,
    build_mcp_sdk_server,
    is_mcp_sdk_available,
    main,
    run_mcp_sdk_stdio,
    run_stdio_server,
    serve_stdio,
)
from reinwright.harness.mcp.tools_diagnose import inspect_failure
from reinwright.harness.mcp.tools_diff import diff_api_contract
from reinwright.harness.mcp.tools_verify import verify_flow, verify_url

__all__ = [
    "CORE_TOOL_DEFINITIONS",
    "SERVER_NAME",
    "TOOL_DEFINITIONS",
    "MCPBrowserPool",
    "ReinwrightMCPServer",
    "_InvalidParamsError",
    "_validate_tool_arguments",
    "build_mcp_parser",
    "build_mcp_sdk_server",
    "diff_api_contract",
    "inspect_failure",
    "is_mcp_sdk_available",
    "main",
    "run_mcp_sdk_stdio",
    "run_stdio_server",
    "serve_stdio",
    "verify_flow",
    "verify_url",
]
