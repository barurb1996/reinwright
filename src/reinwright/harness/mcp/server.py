"""MCP JSON-RPC 2.0 server, official ``mcp`` SDK transport (async-safe), and CLI entrypoint."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import inspect
import json
import sys
import threading
from collections.abc import Callable, Iterator, Sequence
from typing import Any, Literal

from reinwright import __version__
from reinwright.harness.mcp.framing import (
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR,
    JSONRPC_SERVER_NOT_INITIALIZED,
    MAX_CONTENT_LENGTH_BYTES,
    MAX_HEADER_LINES,
    MCP_PROTOCOL_VERSION,
    SERVER_NAME,
    TOOL_DEFINITIONS,
    _InvalidParamsError,
    _jsonrpc_error,
    _jsonrpc_result,
    _loads_strict_json,
    _MessageTooLargeError,
    _read_next_message_with_framing,
    _resolve_io_stream,
    _validate_tool_arguments,
    _write_framed_response,
    negotiate_protocol_version,
)
from reinwright.harness.mcp.ssrf import (
    _ALLOWED_TRANSPORTS,
    _redact_text,
    _stderr_log,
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

# ---------------------------------------------------------------------------
# Thread-safe per-thread stdout -> stderr redirection (no global sys.stdout race)
# ---------------------------------------------------------------------------

_stdout_proxy_lock = threading.Lock()
_stdout_proxy_depth = 0
_stdout_original: Any = None
_thread_stdout_state = threading.local()


class _ThreadLocalStdoutProxy:
    """Routes ``sys.stdout`` writes to a thread-local target when set, else default stdout."""

    def __init__(self, default_stream: Any) -> None:
        self._default_stream = default_stream

    def _active(self) -> Any:
        target = getattr(_thread_stdout_state, "target", None)
        return target if target is not None else self._default_stream

    def write(self, data: str) -> int:
        return int(self._active().write(data))

    def writelines(self, lines: Any) -> None:
        self._active().writelines(lines)

    def flush(self) -> None:
        self._active().flush()

    def isatty(self) -> bool:
        return bool(self._active().isatty())

    def __getattr__(self, name: str) -> Any:
        return getattr(self._active(), name)


@contextlib.contextmanager
def _redirect_thread_stdout_to_stderr() -> Iterator[None]:
    """Redirect ``sys.stdout`` to ``sys.stderr`` ONLY for the current thread."""
    global _stdout_proxy_depth, _stdout_original

    prev_target = getattr(_thread_stdout_state, "target", None)
    stderr_stream = sys.stderr
    with _stdout_proxy_lock:
        if _stdout_proxy_depth == 0:
            _stdout_original = sys.stdout
            sys.stdout = _ThreadLocalStdoutProxy(_stdout_original)
        _stdout_proxy_depth += 1
        _thread_stdout_state.target = stderr_stream
    try:
        yield
    finally:
        with _stdout_proxy_lock:
            _thread_stdout_state.target = prev_target
            _stdout_proxy_depth -= 1
            if _stdout_proxy_depth == 0 and _stdout_original is not None:
                sys.stdout = _stdout_original
                _stdout_original = None


class ReinwrightMCPServer:
    """Canonical MCP server registry & JSON-RPC 2.0 dispatcher for Reinwright."""

    def __init__(self, *, allow_private_network: bool = False) -> None:
        self._initialized = False
        self._allow_private_network = bool(allow_private_network)
        self._protocol_version: str = MCP_PROTOCOL_VERSION
        self._tool_handlers: dict[str, Callable[..., Any]] = {
            "probe_url_zero_trust": self._handle_probe_url_zero_trust,
            "run_zero_trust_tests": self._handle_run_zero_trust_tests,
            "inspect_evidence": inspect_evidence,
            "summarize_evidence": summarize_evidence,
            "verify_url": self._handle_verify_url,
            "verify_flow": self._handle_verify_flow,
            "diff_api_contract": diff_api_contract,
            "inspect_failure": inspect_failure,
        }

    @property
    def allow_private_network(self) -> bool:
        """Whether RFC 1918 / loopback private network SSRF targets are permitted."""
        return self._allow_private_network

    @property
    def protocol_version(self) -> str:
        """The negotiated MCP protocol version for the active session."""
        return self._protocol_version

    def _guard_private_host_escalation(self, kwargs: dict[str, Any]) -> None:
        if kwargs.get("allow_private_hosts") is True and not self._allow_private_network:
            raise ValueError(
                "allow_private_hosts=True requires starting the MCP server with "
                "--allow-private-network (SSRF protection)."
            )

    def _handle_probe_url_zero_trust(self, **kwargs: Any) -> dict[str, Any]:
        self._guard_private_host_escalation(kwargs)
        return probe_url_zero_trust(
            **kwargs, allow_private_network=self._allow_private_network
        )

    def _handle_run_zero_trust_tests(self, **kwargs: Any) -> dict[str, Any]:
        return run_zero_trust_tests(
            **kwargs, allow_private_network=self._allow_private_network
        )

    def _handle_verify_url(self, **kwargs: Any) -> dict[str, Any]:
        self._guard_private_host_escalation(kwargs)
        return verify_url(**kwargs, allow_private_network=self._allow_private_network)

    def _handle_verify_flow(self, **kwargs: Any) -> dict[str, Any]:
        return verify_flow(**kwargs, allow_private_network=self._allow_private_network)

    def list_tools(self) -> list[dict[str, Any]]:
        """Return MCP tool descriptors with JSON Schemas."""
        return [dict(tool) for tool in TOOL_DEFINITIONS]

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        """Validate and dispatch a tool call, returning an MCP tool result payload."""
        if not isinstance(name, str) or not name.strip():
            raise _InvalidParamsError("Tool 'name' must be a non-empty string.")
        if arguments is None:
            resolved_args: dict[str, Any] = {}
        elif isinstance(arguments, dict):
            resolved_args = arguments
        else:
            raise _InvalidParamsError("Tool 'arguments' must be an object.")

        validated_args = _validate_tool_arguments(name, resolved_args)
        handler = self._tool_handlers[name]

        try:
            with _redirect_thread_stdout_to_stderr():
                output = handler(**validated_args)
        except Exception as exc:
            _stderr_log(f"tool {name!r} failed: {_redact_text(str(exc))}")
            error_text = json.dumps({"error": _redact_text(str(exc))}, indent=2)
            return {
                "content": [{"type": "text", "text": error_text}],
                "isError": True,
            }

        text = output if isinstance(output, str) else json.dumps(output, indent=2, default=str)
        return {"content": [{"type": "text", "text": text}], "isError": False}

    def handle_message(
        self, raw_message: str | bytes | bytearray | dict[str, Any]
    ) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 request or notification."""
        if isinstance(raw_message, (str, bytes, bytearray)):
            try:
                message: Any = _loads_strict_json(raw_message)
            except (json.JSONDecodeError, ValueError) as exc:
                msg = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
                return _jsonrpc_error(None, JSONRPC_PARSE_ERROR, f"Parse error: {msg}")
        else:
            message = raw_message

        if not isinstance(message, dict):
            return _jsonrpc_error(
                None, JSONRPC_INVALID_REQUEST, "Invalid Request: expected JSON object."
            )

        has_id = "id" in message
        msg_id = message.get("id")

        if message.get("jsonrpc") != "2.0":
            return _jsonrpc_error(
                msg_id if has_id else None,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: 'jsonrpc' must be '2.0'.",
            )

        method = message.get("method")
        if not isinstance(method, str) or not method:
            return _jsonrpc_error(
                msg_id if has_id else None,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: 'method' must be a non-empty string.",
            )

        params = message.get("params")

        if method == "notifications/initialized":
            self._initialized = True
            return _jsonrpc_result(msg_id, {}) if has_id else None

        if method == "initialize":
            if params is not None and not isinstance(params, dict):
                return _jsonrpc_error(
                    msg_id, JSONRPC_INVALID_PARAMS, "Invalid params: expected object."
                )
            requested_version = params.get("protocolVersion") if isinstance(params, dict) else None
            negotiated = negotiate_protocol_version(requested_version)
            self._protocol_version = negotiated
            self._initialized = True
            if not has_id:
                return None
            return _jsonrpc_result(
                msg_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": __version__},
                },
            )

        if method == "ping":
            return _jsonrpc_result(msg_id, {}) if has_id else None

        if method == "tools/list":
            if params is not None and not isinstance(params, dict):
                return _jsonrpc_error(
                    msg_id, JSONRPC_INVALID_PARAMS, "Invalid params: expected object."
                )
            return _jsonrpc_result(msg_id, {"tools": self.list_tools()}) if has_id else None

        if method == "tools/call":
            if not self._initialized:
                if not has_id:
                    return None
                return _jsonrpc_error(
                    msg_id,
                    JSONRPC_SERVER_NOT_INITIALIZED,
                    "Server not initialized: call 'initialize' before 'tools/call'.",
                )
            if not isinstance(params, dict):
                if not has_id:
                    return None
                return _jsonrpc_error(
                    msg_id,
                    JSONRPC_INVALID_PARAMS,
                    "Invalid params: 'tools/call' requires a params object with 'name'.",
                )
            try:
                tool_result = self.call_tool(params.get("name"), params.get("arguments"))  # type: ignore[arg-type]
            except _InvalidParamsError as exc:
                return _jsonrpc_error(msg_id, JSONRPC_INVALID_PARAMS, str(exc)) if has_id else None
            return _jsonrpc_result(msg_id, tool_result) if has_id else None

        if not has_id:
            return None
        return _jsonrpc_error(msg_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method!r}")


# ---------------------------------------------------------------------------
# Official `mcp` SDK Transport (Lazily Imported, Async-Safe Thread Offload)
# ---------------------------------------------------------------------------


def is_mcp_sdk_available() -> bool:
    """Return True if the optional official ``mcp`` Python SDK is importable."""
    try:
        from mcp import types as _mcp_types
        from mcp.server import lowlevel as _mcp_lowlevel
        from mcp.server import stdio as _mcp_stdio
    except ImportError:
        return False
    return bool(_mcp_lowlevel and _mcp_stdio and _mcp_types)


def build_mcp_sdk_server(
    server: ReinwrightMCPServer | None = None,
    *,
    allow_private_network: bool = False,
) -> Any:
    """Build an official ``mcp`` SDK ``Server`` backed by ``ReinwrightMCPServer``.

    Dispatches all synchronous tool handlers via ``await asyncio.to_thread(...)`` so
    Playwright Sync API never crashes inside the SDK's asyncio event loop and
    ``subprocess.run`` calls never block concurrent MCP traffic.
    """
    try:
        import mcp.types as mcp_types
        from mcp.server.lowlevel import Server
    except ImportError as exc:
        raise ImportError(
            "Official MCP SDK is not installed. "
            'Install it with: pip install "reinwright[mcp]" '
            "(or run with --transport stdlib for the built-in zero-dependency transport)."
        ) from exc

    rw_server = (
        server
        if server is not None
        else ReinwrightMCPServer(allow_private_network=allow_private_network)
    )

    def _make_sdk_tools() -> list[Any]:
        return [
            mcp_types.Tool.model_validate(
                {
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "inputSchema": tool["inputSchema"],
                }
            )
            for tool in rw_server.list_tools()
        ]

    def _dispatch_sdk_call(tool_name: str, arguments: dict[str, Any] | None) -> Any:
        try:
            payload = rw_server.call_tool(tool_name, arguments or {})
        except _InvalidParamsError as exc:
            error_text = json.dumps({"error": _redact_text(str(exc))}, indent=2)
            return mcp_types.CallToolResult.model_validate(
                {"content": [{"type": "text", "text": error_text}], "isError": True}
            )

        content_blocks = [
            {"type": "text", "text": str(item.get("text", ""))}
            for item in payload.get("content", [])
        ]
        return mcp_types.CallToolResult.model_validate(
            {"content": content_blocks, "isError": bool(payload.get("isError", False))}
        )

    init_params = inspect.signature(Server.__init__).parameters
    if "on_list_tools" in init_params and "on_call_tool" in init_params:
        async def _on_list_tools(_ctx: Any, _params: Any) -> Any:
            return mcp_types.ListToolsResult(tools=_make_sdk_tools())

        async def _on_call_tool(_ctx: Any, params: Any) -> Any:
            raw_args = getattr(params, "arguments", None)
            args_dict = raw_args if isinstance(raw_args, dict) else {}
            return await asyncio.to_thread(_dispatch_sdk_call, str(params.name), args_dict)

        ctor_kwargs: dict[str, Any] = {
            "on_list_tools": _on_list_tools,
            "on_call_tool": _on_call_tool,
        }
        if "version" in init_params:
            ctor_kwargs["version"] = __version__
        sdk_server: Any = Server(SERVER_NAME, **ctor_kwargs)
    else:
        sdk_server = Server(SERVER_NAME)

        @sdk_server.list_tools()
        async def _list_tools_v1() -> list[Any]:
            return _make_sdk_tools()

        @sdk_server.call_tool()
        async def _call_tool_v1(name: str, arguments: dict[str, Any] | None) -> Any:
            return await asyncio.to_thread(_dispatch_sdk_call, name, arguments)

    sdk_server._reinwright_server = rw_server
    return sdk_server


def run_mcp_sdk_stdio(
    server: ReinwrightMCPServer | None = None,
    *,
    allow_private_network: bool = False,
) -> int:
    """Run the Reinwright MCP server over stdio using the official ``mcp`` SDK."""
    try:
        from mcp.server.stdio import stdio_server
    except ImportError as exc:
        raise ImportError(
            "Official MCP SDK stdio transport is not installed. "
            'Install it with: pip install "reinwright[mcp]".'
        ) from exc

    sdk_server = build_mcp_sdk_server(server, allow_private_network=allow_private_network)

    async def _serve() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await sdk_server.run(
                read_stream,
                write_stream,
                sdk_server.create_initialization_options(),
            )

    asyncio.run(_serve())
    return 0


def run_stdio_server(
    stdin: Any | None = None,
    stdout: Any | None = None,
    *,
    server: ReinwrightMCPServer | None = None,
    allow_private_network: bool = False,
    max_content_length: int = MAX_CONTENT_LENGTH_BYTES,
    max_header_lines: int = MAX_HEADER_LINES,
    transport: Literal["auto", "sdk", "stdlib"] = "auto",
    _sdk_runner: Callable[..., Any] | None = None,
    _sdk_available: Callable[[], bool] | None = None,
) -> None:
    """Run the Reinwright MCP server loop over stdio until EOF."""
    if transport not in _ALLOWED_TRANSPORTS:
        raise ValueError(
            f"transport must be one of {sorted(_ALLOWED_TRANSPORTS)}, got {transport!r}"
        )

    mcp_server = (
        server
        if server is not None
        else ReinwrightMCPServer(allow_private_network=allow_private_network)
    )
    sdk_runner = _sdk_runner if _sdk_runner is not None else run_mcp_sdk_stdio
    sdk_avail = _sdk_available if _sdk_available is not None else is_mcp_sdk_available

    if transport == "sdk":
        sdk_runner(mcp_server)
        return

    if transport == "auto" and stdin is None and stdout is None and sdk_avail():
        sdk_runner(mcp_server)
        return

    raw_in = stdin if stdin is not None else sys.stdin
    raw_out = stdout if stdout is not None else sys.stdout
    in_stream, in_binary = _resolve_io_stream(raw_in)
    out_stream, out_binary = _resolve_io_stream(raw_out)

    while True:
        try:
            raw_message, framing = _read_next_message_with_framing(
                in_stream,
                is_binary=in_binary,
                max_content_length=max_content_length,
                max_header_lines=max_header_lines,
            )
        except _MessageTooLargeError as exc:
            _stderr_log(str(exc))
            _write_framed_response(
                out_stream,
                _jsonrpc_error(None, JSONRPC_INVALID_REQUEST, str(exc)),
                framing=exc.framing,
                is_binary=out_binary,
            )
            break

        if raw_message is None:
            break

        response = mcp_server.handle_message(raw_message)
        if response is None:
            continue

        _write_framed_response(out_stream, response, framing=framing, is_binary=out_binary)


def serve_stdio(
    stdin: Any | None = None,
    stdout: Any | None = None,
    *,
    server: ReinwrightMCPServer | None = None,
    allow_private_network: bool = False,
    max_content_length: int = MAX_CONTENT_LENGTH_BYTES,
    transport: Literal["auto", "sdk", "stdlib"] = "auto",
) -> None:
    """Alias for :func:`run_stdio_server` supporting ``transport='auto'|'sdk'|'stdlib'``."""
    run_stdio_server(
        stdin=stdin,
        stdout=stdout,
        server=server,
        allow_private_network=allow_private_network,
        max_content_length=max_content_length,
        transport=transport,
    )


def build_mcp_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for running the Reinwright MCP server."""
    parser = argparse.ArgumentParser(
        prog="reinwright-mcp",
        description=(
            "Start Reinwright's MCP Verification Gate server over stdio "
            "(official mcp SDK or zero-dependency stdlib JSON-RPC 2.0)."
        ),
    )
    parser.add_argument(
        "--allow-private-network",
        action="store_true",
        default=False,
        help=(
            "Opt in to allow probing RFC 1918 / loopback / CGNAT private network targets "
            "(127.0.0.0/8, localhost, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, "
            "0.0.0.0/8, ::1, fc00::/7, 64:ff9b:1::/48). Cloud metadata, link-local, multicast, "
            "and reserved ranges remain blocked."
        ),
    )
    parser.add_argument(
        "--transport",
        choices=("auto", "sdk", "stdlib"),
        default="auto",
        help=(
            "Stdio transport implementation: 'auto' (default, uses official mcp SDK "
            "when installed and falls back to stdlib), 'sdk' (require official mcp SDK), "
            "or 'stdlib' (force built-in zero-dependency JSON-RPC 2.0 transport)."
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for ``python -m reinwright.harness.mcp_server``."""
    args = build_mcp_parser().parse_args(list(argv) if argv is not None else None)
    run_stdio_server(
        allow_private_network=bool(args.allow_private_network),
        transport=args.transport,
    )
    return 0
