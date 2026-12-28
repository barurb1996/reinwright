"""Official ``mcp`` SDK server backend, thread-safe stdio runner, and CLI entrypoint."""

from __future__ import annotations

import argparse
import asyncio
import atexit
import contextlib
import inspect
import json
import sys
import threading
import weakref
from collections.abc import Callable, Iterator, Sequence
from typing import Any, Literal

from reinwright import __version__
from reinwright.harness.evaluator import _format_exc_chain
from reinwright.harness.mcp.browser_pool import MCPBrowserPool
from reinwright.harness.mcp.framing import (
    CORE_TOOL_DEFINITIONS,
    SERVER_NAME,
    _InvalidParamsError,
    _validate_tool_arguments,
)
from reinwright.harness.mcp.ssrf import (
    _ALLOWED_TRANSPORTS,
    _redact_strict_text,
    _redact_text,
    _stderr_log,
)
from reinwright.harness.mcp.tools_diagnose import inspect_failure
from reinwright.harness.mcp.tools_verify import verify_flow, verify_url

_MCP_SDK_INSTALL_ERROR = (
    "Official MCP SDK is required for 'reinwright mcp'. "
    'Install it with: pip install "reinwright[mcp]"'
)
_STDLIB_TRANSPORT_REMOVED_ERROR = (
    "The built-in 'stdlib' MCP transport was removed in v3.0.0. "
    "Reinwright now uses the official 'mcp' SDK exclusively (transport='sdk'). "
    'Install it with: pip install "reinwright[mcp]"'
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
    """Canonical in-process tool registry and dispatcher for Reinwright's 3 MCP tools."""

    def __init__(
        self,
        *,
        allow_private_network: bool = False,
        browser_pool: MCPBrowserPool | None = None,
    ) -> None:
        self._allow_private_network = bool(allow_private_network)
        self._browser_pool: MCPBrowserPool = (
            browser_pool if browser_pool is not None else MCPBrowserPool()
        )
        self._closed = False
        self._tool_handlers: dict[str, Callable[..., Any]] = {
            "verify_url": self._handle_verify_url,
            "verify_flow": self._handle_verify_flow,
            "inspect_failure": inspect_failure,
        }
        server_ref = weakref.ref(self)

        def _atexit_close() -> None:
            inst = server_ref()
            if inst is not None:
                inst.close()

        self._atexit_close: Callable[[], None] = _atexit_close
        atexit.register(self._atexit_close)

    @property
    def allow_private_network(self) -> bool:
        """Whether RFC 1918 / loopback private network SSRF targets are permitted."""
        return self._allow_private_network

    @property
    def browser_pool(self) -> MCPBrowserPool:
        """Warm Chromium browser pool used for live URL verification tools."""
        return self._browser_pool

    def close(self) -> None:
        """Close the warm browser pool and unregister atexit cleanup (idempotent)."""
        if self._closed:
            return
        self._closed = True
        with contextlib.suppress(Exception):
            atexit.unregister(self._atexit_close)
        self._browser_pool.close()

    def _guard_private_host_escalation(self, kwargs: dict[str, Any]) -> None:
        if kwargs.get("allow_private_hosts") is True and not self._allow_private_network:
            raise ValueError(
                "allow_private_hosts=True requires starting the MCP server with "
                "--allow-private-network (SSRF protection)."
            )

    def _handle_verify_url(self, **kwargs: Any) -> dict[str, Any]:
        self._guard_private_host_escalation(kwargs)
        return verify_url(
            **kwargs,
            allow_private_network=self._allow_private_network,
            browser_pool=self._browser_pool,
        )

    def _handle_verify_flow(
        self,
        *,
        progress_callback: Callable[[int, int | None, str], None] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return verify_flow(
            **kwargs,
            allow_private_network=self._allow_private_network,
            progress_callback=progress_callback,
        )

    def list_tools(self) -> list[dict[str, Any]]:
        """Return MCP tool descriptors with JSON Schemas for the 3 core Verification Gate tools."""
        return [dict(tool) for tool in CORE_TOOL_DEFINITIONS]

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        progress_callback: Callable[[int, int | None, str], None] | None = None,
    ) -> dict[str, Any]:
        """Validate and dispatch a tool call, returning an MCP tool result payload."""
        try:
            if not isinstance(name, str) or not name.strip():
                raise _InvalidParamsError("Tool 'name' must be a non-empty string.")
            if arguments is None:
                resolved_args: dict[str, Any] = {}
            elif isinstance(arguments, dict):
                resolved_args = arguments
            else:
                raise _InvalidParamsError("Tool 'arguments' must be an object.")

            validated_args = _validate_tool_arguments(name, resolved_args)
        except _InvalidParamsError as exc:
            error_text = json.dumps(
                {"error": _redact_strict_text(_format_exc_chain(exc))}, indent=2
            )
            return {
                "content": [{"type": "text", "text": error_text}],
                "isError": True,
            }

        handler = self._tool_handlers[name]

        try:
            with _redirect_thread_stdout_to_stderr():
                if name == "verify_flow" and progress_callback is not None:
                    output = handler(**validated_args, progress_callback=progress_callback)
                else:
                    output = handler(**validated_args)
        except Exception as exc:
            err_detail = _redact_strict_text(_format_exc_chain(exc))
            _stderr_log(f"tool {name!r} failed: {err_detail}")
            error_text = json.dumps({"error": err_detail}, indent=2)
            return {
                "content": [{"type": "text", "text": error_text}],
                "isError": True,
            }

        text = output if isinstance(output, str) else json.dumps(output, indent=2, default=str)
        return {"content": [{"type": "text", "text": text}], "isError": False}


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


def _extract_progress_token(meta: Any) -> str | int | None:
    """Extract a valid MCP ``progressToken`` from a dict or SDK ``RequestParams.Meta``."""
    if meta is None:
        return None
    if isinstance(meta, dict):
        raw = meta.get("progressToken")
        if raw is None:
            raw = meta.get("progress_token")
    else:
        raw = getattr(meta, "progressToken", None)
        if raw is None:
            raw = getattr(meta, "progress_token", None)
    if raw is not None and not isinstance(raw, bool) and isinstance(raw, (str, int)):
        return raw
    return None


def _make_sdk_progress_callback(
    *,
    loop: asyncio.AbstractEventLoop,
    session: Any,
    progress_token: str | int | None,
    related_request_id: Any = None,
) -> Callable[[int, int | None, str], None] | None:
    """Return a thread-safe callback scheduling SDK ``send_progress_notification`` on *loop*."""
    if progress_token is None or session is None:
        return None
    send_fn = getattr(session, "send_progress_notification", None)
    if not callable(send_fn):
        return None
    supports_related = "related_request_id" in inspect.signature(send_fn).parameters

    def _callback(progress: int, total: int | None, message: str) -> None:
        kwargs: dict[str, Any] = {
            "total": float(total) if total is not None else None,
            "message": _redact_text(message),
        }
        if supports_related and related_request_id is not None:
            kwargs["related_request_id"] = related_request_id
        coro: Any = None
        try:
            coro = send_fn(progress_token, float(progress), **kwargs)
            future = asyncio.run_coroutine_threadsafe(coro, loop)
            coro = None
            future.result(timeout=2.0)
        except Exception as exc:
            if coro is not None and inspect.iscoroutine(coro):
                coro.close()
            _stderr_log(f"SDK progress notification failed: {_redact_text(str(exc))}")

    return _callback


def build_mcp_sdk_server(
    server: ReinwrightMCPServer | None = None,
    *,
    allow_private_network: bool = False,
) -> Any:
    """Build an official ``mcp`` SDK ``Server`` backed by ``ReinwrightMCPServer``.

    Dispatches all synchronous tool handlers via ``await asyncio.to_thread(...)`` so
    Playwright Sync API never crashes inside the SDK's asyncio event loop and
    pytest subprocess calls never block concurrent MCP traffic.
    """
    try:
        import mcp.types as mcp_types
        from mcp.server.lowlevel import Server
    except ImportError as exc:
        raise ImportError(_MCP_SDK_INSTALL_ERROR) from exc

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

    def _dispatch_sdk_call(
        tool_name: str,
        arguments: dict[str, Any] | None,
        progress_callback: Callable[[int, int | None, str], None] | None = None,
    ) -> Any:
        payload = rw_server.call_tool(
            tool_name,
            arguments or {},
            progress_callback=progress_callback,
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

        async def _on_call_tool(ctx: Any, params: Any) -> Any:
            raw_args = getattr(params, "arguments", None)
            args_dict = raw_args if isinstance(raw_args, dict) else {}
            meta = (
                getattr(ctx, "meta", None)
                or getattr(params, "meta", None)
                or getattr(params, "_meta", None)
            )
            progress_cb = _make_sdk_progress_callback(
                loop=asyncio.get_running_loop(),
                session=getattr(ctx, "session", None),
                progress_token=_extract_progress_token(meta),
                related_request_id=getattr(ctx, "request_id", None),
            )
            return await asyncio.to_thread(
                _dispatch_sdk_call, str(params.name), args_dict, progress_cb
            )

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
            req_ctx = getattr(sdk_server, "request_context", None)
            meta = getattr(req_ctx, "meta", None) if req_ctx is not None else None
            session = getattr(req_ctx, "session", None) if req_ctx is not None else None
            progress_cb = _make_sdk_progress_callback(
                loop=asyncio.get_running_loop(),
                session=session,
                progress_token=_extract_progress_token(meta),
            )
            return await asyncio.to_thread(_dispatch_sdk_call, name, arguments, progress_cb)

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
        raise ImportError(_MCP_SDK_INSTALL_ERROR) from exc

    sdk_server = build_mcp_sdk_server(
        server,
        allow_private_network=allow_private_network,
    )
    rw_server: ReinwrightMCPServer = sdk_server._reinwright_server

    async def _serve() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await sdk_server.run(
                read_stream,
                write_stream,
                sdk_server.create_initialization_options(),
            )

    atexit.register(rw_server.close)
    try:
        asyncio.run(_serve())
    finally:
        rw_server.close()
        with contextlib.suppress(Exception):
            atexit.unregister(rw_server.close)
    return 0


def _validate_transport_name(transport: str) -> Literal["sdk"]:
    if transport == "stdlib":
        raise ValueError(_STDLIB_TRANSPORT_REMOVED_ERROR)
    if transport not in _ALLOWED_TRANSPORTS:
        raise ValueError(
            f"transport must be one of {sorted(_ALLOWED_TRANSPORTS)}, got {transport!r}"
        )
    return "sdk"


def run_stdio_server(
    *,
    server: ReinwrightMCPServer | None = None,
    allow_private_network: bool = False,
    transport: Literal["sdk"] = "sdk",
    _sdk_runner: Callable[..., Any] | None = None,
) -> None:
    """Run the Reinwright MCP server over stdio using the official ``mcp`` SDK."""
    _validate_transport_name(transport)

    mcp_server = (
        server
        if server is not None
        else ReinwrightMCPServer(allow_private_network=allow_private_network)
    )
    sdk_runner = _sdk_runner if _sdk_runner is not None else run_mcp_sdk_stdio
    try:
        sdk_runner(mcp_server)
    finally:
        mcp_server.close()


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


def _parse_mcp_transport(value: str) -> str:
    try:
        return _validate_transport_name(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def build_mcp_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for running the Reinwright MCP server."""
    parser = argparse.ArgumentParser(
        prog="reinwright-mcp",
        description=(
            "Start Reinwright's MCP Verification Gate server over stdio "
            '(official mcp SDK; install with `pip install "reinwright[mcp]"`).'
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
        type=_parse_mcp_transport,
        default="sdk",
        help="Stdio transport backend: 'sdk' (official mcp SDK, default).",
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
