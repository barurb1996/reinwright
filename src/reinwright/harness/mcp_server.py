"""Public facade for ``reinwright.harness.mcp``.

Re-exports Reinwright's clean v3 4-tool MCP Verification Gate APIs and
official ``mcp`` SDK stdio runner so ``from reinwright.harness.mcp_server import ...``
and ``python -m reinwright.harness.mcp_server`` work seamlessly.
"""

from __future__ import annotations

import subprocess as subprocess
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, Literal

from reinwright.harness.mcp import server as _server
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
from reinwright.harness.mcp.tools_diagnose import inspect_failure
from reinwright.harness.mcp.tools_diff import diff_api_contract
from reinwright.harness.mcp.tools_verify import verify_flow, verify_url

if TYPE_CHECKING:
    from reinwright.core.driver import PlaywrightDriver as PlaywrightDriver


def __getattr__(name: str) -> Any:
    if name == "PlaywrightDriver":
        from reinwright.core.driver import PlaywrightDriver

        globals()["PlaywrightDriver"] = PlaywrightDriver
        return PlaywrightDriver
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def run_stdio_server(
    *,
    server: ReinwrightMCPServer | None = None,
    allow_private_network: bool = False,
    transport: Literal["sdk"] = "sdk",
) -> None:
    """Run the Reinwright MCP server over stdio using the official ``mcp`` SDK."""
    _server.run_stdio_server(
        server=server,
        allow_private_network=allow_private_network,
        transport=transport,
        _sdk_runner=run_mcp_sdk_stdio,
    )


def serve_stdio(
    *,
    server: ReinwrightMCPServer | None = None,
    allow_private_network: bool = False,
    transport: Literal["sdk"] = "sdk",
) -> None:
    """Alias for :func:`run_stdio_server` using the official ``mcp`` SDK transport."""
    run_stdio_server(
        server=server,
        allow_private_network=allow_private_network,
        transport=transport,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for ``python -m reinwright.harness.mcp_server``."""
    args = build_mcp_parser().parse_args(list(argv) if argv is not None else None)
    run_stdio_server(
        allow_private_network=bool(args.allow_private_network),
        transport=args.transport,
    )
    return 0


__all__ = [
    "CORE_TOOL_DEFINITIONS",
    "SERVER_NAME",
    "TOOL_DEFINITIONS",
    "MCPBrowserPool",
    "ReinwrightMCPServer",
    "_ALLOWED_TRACE_MODES",
    "_InvalidParamsError",
    "_VALUE_PYTEST_FLAGS",
    "_install_ssrf_route_guard",
    "_validate_evidence_path",
    "_validate_extra_args",
    "_validate_http_url",
    "_validate_report_dir",
    "_validate_target",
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


if __name__ == "__main__":
    raise SystemExit(main())
