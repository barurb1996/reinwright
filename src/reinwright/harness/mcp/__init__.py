"""Modular Model Context Protocol (MCP) server package for Reinwright."""

from __future__ import annotations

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
    negotiate_protocol_version,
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
