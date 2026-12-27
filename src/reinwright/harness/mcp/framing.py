"""MCP JSON-RPC 2.0 framing, protocol version negotiation, tool schemas, and argument validation."""

from __future__ import annotations

import io
import json
import math
from collections.abc import Sequence
from typing import Any, Literal, TextIO

MCP_PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_MCP_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-06-18", "2025-03-26", "2024-11-05")
SERVER_NAME = "reinwright"

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603
JSONRPC_SERVER_NOT_INITIALIZED = -32002

MAX_CONTENT_LENGTH_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_HEADER_LINES = 64

_FramingStyle = Literal["content-length", "ndjson"]


class _InvalidParamsError(Exception):
    """Internal exception mapped to JSON-RPC 2.0 error code -32602."""


class _MessageTooLargeError(ValueError):
    """Raised when an incoming JSON-RPC frame violates size, header, or boundary limits."""

    def __init__(self, message: str, *, framing: _FramingStyle = "content-length") -> None:
        super().__init__(message)
        self.framing: _FramingStyle = framing


def negotiate_protocol_version(requested: str | None) -> str:
    """Negotiate an MCP protocol version against ``SUPPORTED_MCP_PROTOCOL_VERSIONS``."""
    if requested is None:
        return MCP_PROTOCOL_VERSION
    if not isinstance(requested, str):
        return SUPPORTED_MCP_PROTOCOL_VERSIONS[0]
    cleaned = requested.strip()
    if not cleaned:
        return MCP_PROTOCOL_VERSION
    return cleaned if cleaned in SUPPORTED_MCP_PROTOCOL_VERSIONS else SUPPORTED_MCP_PROTOCOL_VERSIONS[0]


def _jsonrpc_result(msg_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _jsonrpc_error(msg_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    error_obj: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error_obj["data"] = data
    return {"jsonrpc": "2.0", "id": msg_id, "error": error_obj}


def _reject_non_standard_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON numeric constant {token!r} is forbidden.")


def _loads_strict_json(raw_message: str | bytes | bytearray) -> Any:
    return json.loads(raw_message, parse_constant=_reject_non_standard_json_constant)


def _prop(
    typ: str,
    desc: str,
    *,
    default: Any = ...,
    enum: list[str] | None = None,
    minimum: int | float | None = None,
    items: dict[str, Any] | None = None,
) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": typ, "description": desc}
    if enum is not None:
        schema["enum"] = enum
    if default is not ...:
        schema["default"] = default
    if minimum is not None:
        schema["minimum"] = minimum
    if items is not None:
        schema["items"] = items
    return schema


def _tool_def(
    name: str,
    description: str,
    properties: dict[str, dict[str, Any]],
    required: list[str] | None = None,
) -> dict[str, Any]:
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": properties,
        "additionalProperties": False,
    }
    if required:
        input_schema["required"] = required
    return {"name": name, "description": description, "inputSchema": input_schema}


_CACHE_MODES = ["off", "record", "replay", "heal"]
_PRIVATE_HOSTS_DESC = (
    "Permit RFC 1918 / loopback hosts (requires server started with "
    "--allow-private-network; cloud metadata always remains blocked)."
)

CORE_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    _tool_def(
        "verify_url",
        "Fast deterministic verification gate for coding agents at $0.00 LLM cost. "
        "Checks HTTP 4xx/5xx & failed requests, console/page errors, axe-core WCAG 2.1 A/AA "
        "accessibility, security headers, and Core Web Vitals with optional LCP/CLS thresholds.",
        {
            "url": _prop("string", "Target HTTP or HTTPS URL to verify (SSRF-validated)."),
            "timeout_s": _prop("number", "Navigation and browser timeout in seconds.", default=15.0, minimum=0.001),
            "wait_until": _prop("string", "Playwright navigation wait condition.", default="load", enum=["load", "domcontentloaded", "networkidle", "commit"]),
            "check_a11y": _prop("boolean", "Run WCAG 2.1 Level A/AA accessibility audit (axe-core; requires reinwright[a11y]).", default=True),
            "check_security": _prop("boolean", "Run deterministic security headers, cookies, and secret leak audit.", default=True),
            "check_vitals": _prop("boolean", "Collect Core Web Vitals (LCP, CLS, TTFB, FCP, DOM nodes).", default=True),
            "check_4xx": _prop("boolean", "Fail the verification gate on HTTP 4xx responses.", default=True),
            "max_lcp_ms": _prop("number", "Optional LCP budget ceiling in milliseconds.", minimum=0),
            "max_cls": _prop("number", "Optional CLS budget ceiling.", minimum=0),
            "allow_private_hosts": _prop("boolean", _PRIVATE_HOSTS_DESC, default=False),
        },
        required=["url"],
    ),
    _tool_def(
        "verify_flow",
        "Execute a pytest verification target or schema-validate/replay a "
        ".reinwright-cache/*.json flow with strict argument validation, replay-first "
        "defaults, and Playwright Trace (.zip) path discovery.",
        {
            "target": _prop("string", "Pytest nodeid/file (e.g. 'tests/test_checkout.py::test_pay') OR a .reinwright-cache/*.json replay cache file."),
            "cache_mode": _prop("string", "Reinwright replay cache mode (default: 'replay').", default="replay", enum=_CACHE_MODES),
            "trace": _prop("string", "Playwright trace capture mode ('off', 'on-failure', 'all').", default="on-failure", enum=["off", "on-failure", "all"]),
            "evidence_dir": _prop("string", "Workspace-confined directory for evidence.json and trace artifacts.", default=".reinwright-report"),
            "extra_args": _prop("array", "Optional allowlisted pytest flags.", items={"type": "string"}),
            "timeout_s": _prop("number", "Execution timeout in seconds.", default=120.0, minimum=0.001),
        },
        required=["target"],
    ),
    _tool_def(
        "diff_api_contract",
        "Compare API traffic (evidence_path or records) or a current OpenAPI spec against a "
        "baseline OpenAPI 3.x spec or traffic snapshot, categorizing breaking vs non-breaking "
        "changes with strict secret redaction.",
        {
            "baseline_spec_path": _prop("string", "Workspace path to baseline OpenAPI 3.x JSON/YAML spec."),
            "baseline_spec": _prop("object", "Inline baseline OpenAPI 3.x spec object."),
            "baseline_snapshot_path": _prop("string", "Workspace path to baseline traffic schema snapshot JSON."),
            "evidence_path": _prop("string", "Workspace path to evidence.json, evidence directory, or network records JSON."),
            "records": _prop("array", "Explicit list of captured HTTP NetworkRecord objects.", items={"type": "object"}),
            "current_spec_path": _prop("string", "Workspace path to current OpenAPI 3.x spec for spec-vs-spec diff."),
            "current_spec": _prop("object", "Inline current OpenAPI 3.x spec object for spec-vs-spec diff."),
            "check_removed_endpoints": _prop("boolean", "Flag baseline endpoints not observed in captured traffic as removed.", default=False),
        },
    ),
    _tool_def(
        "inspect_failure",
        "Produce compact, coding-agent-ready diagnostic JSON from Reinwright evidence "
        "artifacts with failure categorization, deduplicated root causes, prioritized "
        "actionable_fixes, trace/screenshot paths, and strict secret/PII redaction.",
        {
            "evidence_path": _prop("string", "Path to evidence.json or report directory.", default=".reinwright-report/evidence.json"),
            "test_name": _prop("string", "Optional exact or substring test name filter."),
        },
    ),
)

LEGACY_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    _tool_def(
        "probe_url_zero_trust",
        "[DEPRECATED: use verify_url instead] Run a live headless Chromium Zero-Trust probe "
        "against an HTTP/HTTPS URL at $0.00 LLM cost (0 LLM calls). Reports HTTP 5xx/4xx "
        "responses, failed requests, console and uncaught page errors, Core Web Vitals, "
        "WCAG 2.1 A/AA accessibility violations, and security hygiene findings (headers, "
        "cookies, redacted secret leaks).",
        {
            "url": _prop("string", "Target HTTP or HTTPS URL to probe."),
            "check_a11y": _prop("boolean", "Run WCAG 2.1 Level A/AA accessibility audit (axe-core; requires reinwright[a11y]).", default=True),
            "check_security": _prop("boolean", "Run deterministic security headers, cookies, and secret leak audit.", default=True),
            "check_web_vitals": _prop("boolean", "Collect Core Web Vitals and page resource telemetry.", default=True),
            "timeout_ms": _prop("integer", "Navigation and browser timeout in milliseconds.", default=15000, minimum=1),
            "allow_private_hosts": _prop("boolean", _PRIVATE_HOSTS_DESC, default=False),
        },
        required=["url"],
    ),
    _tool_def(
        "run_zero_trust_tests",
        "[DEPRECATED: use verify_flow instead] Execute Reinwright pytest Zero-Trust tests "
        "with strict argument allowlisting and replay-first defaults (--reinwright-cache=replay).",
        {
            "target": _prop("string", "Pytest file, directory, or nodeid target (e.g. 'tests/test_app.py')."),
            "cache_mode": _prop("string", "Reinwright replay cache mode (default: 'replay').", default="replay", enum=_CACHE_MODES),
            "report_dir": _prop("string", "Output directory for evidence.json and report.html.", default=".reinwright-report"),
            "extra_args": _prop("array", "Optional allowlisted pytest flags only.", items={"type": "string"}),
        },
        required=["target"],
    ),
    _tool_def(
        "inspect_evidence",
        "[DEPRECATED: use inspect_failure instead] Inspect anonymized and secret-redacted "
        "Reinwright evidence.json records including Zero-Trust invariant violations, failed "
        "HTTP requests, WCAG 2.1 A11y violations, redacted security findings, LLM token/cost "
        "telemetry, healed steps, and trace paths.",
        {
            "path": _prop("string", "Path to evidence.json or report directory.", default=".reinwright-report/evidence.json"),
            "only_failed": _prop("boolean", "When true, return only failed, errored, or Zero-Trust-violated tests.", default=False),
        },
    ),
    _tool_def(
        "summarize_evidence",
        "[DEPRECATED: use inspect_failure instead] Generate a ready-to-paste Markdown, JSON, "
        "or terminal text summary from Reinwright evidence artifacts.",
        {
            "path": _prop("string", "Path to evidence.json or report directory.", default=".reinwright-report/evidence.json"),
            "format": _prop("string", "Rendered summary format: 'markdown', 'json', or 'text'.", default="markdown", enum=["markdown", "json", "text"]),
        },
    ),
)

TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = CORE_TOOL_DEFINITIONS
ALL_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    *CORE_TOOL_DEFINITIONS,
    *LEGACY_TOOL_DEFINITIONS,
)
_LEGACY_TOOL_REPLACEMENTS: dict[str, str] = {
    "probe_url_zero_trust": "verify_url",
    "run_zero_trust_tests": "verify_flow",
    "inspect_evidence": "inspect_failure",
    "summarize_evidence": "inspect_failure",
}
_TOOL_SCHEMAS_BY_NAME: dict[str, dict[str, Any]] = {t["name"]: t["inputSchema"] for t in ALL_TOOL_DEFINITIONS}


def _is_finite_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return not (isinstance(value, float) and (math.isnan(value) or math.isinf(value)))


def _check_json_type(value: Any, expected_type: str | Sequence[str]) -> bool:
    """Return True if *value* conforms to JSON Schema primitive *expected_type*."""
    if isinstance(expected_type, (list, tuple)):
        return any(_check_json_type(value, t) for t in expected_type)
    if expected_type == "null":
        return value is None
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return _is_finite_number(value)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return True


def _assert_no_nonfinite_floats(value: Any, *, key: str, tool_name: str) -> None:
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        raise _InvalidParamsError(
            f"Argument {key!r} for tool {tool_name!r} must not contain NaN or Infinity."
        )
    if isinstance(value, list):
        for item in value:
            _assert_no_nonfinite_floats(item, key=key, tool_name=tool_name)
    elif isinstance(value, dict):
        for sub_val in value.values():
            _assert_no_nonfinite_floats(sub_val, key=key, tool_name=tool_name)


def _validate_tool_arguments(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Validate MCP ``tools/call`` arguments against the tool's JSON Schema."""
    schema = _TOOL_SCHEMAS_BY_NAME.get(tool_name)
    if schema is None:
        raise _InvalidParamsError(f"Unknown tool: {tool_name!r}")

    properties: dict[str, dict[str, Any]] = schema.get("properties", {})
    required: Sequence[str] = schema.get("required", ())
    required_set = set(required)

    for req_key in required:
        if req_key not in arguments:
            raise _InvalidParamsError(f"Missing required argument {req_key!r} for tool {tool_name!r}.")

    for key, val in arguments.items():
        if key not in properties:
            raise _InvalidParamsError(f"Unexpected argument {key!r} for tool {tool_name!r}.")
        if val is None and key not in required_set:
            continue
        _assert_no_nonfinite_floats(val, key=key, tool_name=tool_name)
        prop_schema = properties[key]
        expected_type = prop_schema.get("type")
        if expected_type and not _check_json_type(val, expected_type):
            raise _InvalidParamsError(
                f"Argument {key!r} for tool {tool_name!r} must be of type {expected_type!r}."
            )
        if "enum" in prop_schema and val not in prop_schema["enum"]:
            raise _InvalidParamsError(
                f"Argument {key!r} for tool {tool_name!r} must be one of "
                f"{list(prop_schema['enum'])!r}, got {val!r}."
            )
        if "minimum" in prop_schema and _is_finite_number(val) and val < prop_schema["minimum"]:
            raise _InvalidParamsError(
                f"Argument {key!r} for tool {tool_name!r} must be >= {prop_schema['minimum']}, got {val!r}."
            )
        if expected_type == "array" and isinstance(val, list):
            item_type = prop_schema.get("items", {}).get("type")
            if item_type and any(not _check_json_type(item, item_type) for item in val):
                raise _InvalidParamsError(
                    f"All items in {key!r} for tool {tool_name!r} must be of type {item_type!r}."
                )

    return dict(arguments)


def _resolve_io_stream(stream: Any) -> tuple[Any, bool]:
    """Return ``(underlying_stream, is_binary)``, preferring ``.buffer`` when present."""
    buf = getattr(stream, "buffer", None)
    if buf is not None:
        return buf, True
    if isinstance(stream, (io.BufferedIOBase, io.RawIOBase)):
        return stream, True
    mode = getattr(stream, "mode", "")
    return (stream, True) if isinstance(mode, str) and "b" in mode else (stream, False)


def _read_exact_bytes(stream: Any, byte_count: int) -> bytes:
    """Read up to *byte_count* raw bytes from a binary stream without overshooting."""
    buf = bytearray()
    while len(buf) < byte_count:
        chunk = stream.read(byte_count - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _read_exact_utf8_bytes(stream: TextIO, byte_count: int) -> str:
    """Read exact *byte_count* UTF-8 bytes from a text stream without overshooting."""
    if byte_count <= 0:
        return ""
    chunks: list[str] = []
    collected_bytes = 0
    seekable = bool(getattr(stream, "seekable", lambda: False)())
    while collected_bytes < byte_count:
        remaining = byte_count - collected_bytes
        chars_to_read = remaining // 4 if remaining >= 4 else 1
        pos = stream.tell() if seekable and remaining < 4 else None
        chunk = stream.read(chars_to_read)
        if not chunk:
            break
        chunk_bytes = len(chunk.encode("utf-8"))
        if collected_bytes + chunk_bytes > byte_count:
            if pos is not None:
                stream.seek(pos)
            raise _MessageTooLargeError(
                f"Content-Length ({byte_count} bytes) overshoots UTF-8 character boundary "
                f"after {collected_bytes} bytes.",
                framing="content-length",
            )
        chunks.append(chunk)
        collected_bytes += chunk_bytes
    return "".join(chunks)


def _parse_content_length_headers(
    stream: Any,
    first_line: bytes | str,
    *,
    is_binary: bool,
    max_content_length: int,
    max_header_lines: int,
) -> tuple[int | None, str | None]:
    """Read HTTP-style MCP headers with a strict line-count cap to prevent header-flood DoS."""
    headers: dict[str, str] = {}
    cur = first_line
    header_count = 1
    sep: Any = b":" if is_binary else ":"
    nl: Any = b"\n" if is_binary else "\n"

    while True:
        if sep in cur:
            raw_name, raw_val = cur.split(sep, 1)
            name = (raw_name.decode("utf-8", errors="replace") if isinstance(raw_name, bytes) else raw_name).strip().lower()
            val = (raw_val.decode("utf-8", errors="replace") if isinstance(raw_val, bytes) else raw_val).strip()
            headers[name] = val

        next_line = stream.readline(max_content_length + 1)
        if not next_line:
            break
        if len(next_line) > max_content_length and not next_line.endswith(nl):
            raise _MessageTooLargeError(
                f"Header line exceeds maximum allowed limit of {max_content_length} bytes.",
                framing="content-length",
            )
        stripped_next = next_line.strip()
        if not stripped_next:
            break
        header_count += 1
        if header_count > max_header_lines:
            raise _MessageTooLargeError(
                f"Header line count exceeds maximum allowed limit of {max_header_lines}.",
                framing="content-length",
            )
        cur = stripped_next

    raw_len = headers.get("content-length")
    if raw_len is None:
        return None, None
    try:
        content_length = int(raw_len)
    except ValueError:
        return None, first_line.decode("utf-8", errors="replace") if isinstance(first_line, bytes) else first_line
    if content_length <= 0:
        return None, None
    if content_length > max_content_length:
        raise _MessageTooLargeError(
            f"Content-Length ({content_length} bytes) exceeds maximum allowed limit of {max_content_length} bytes.",
            framing="content-length",
        )
    return content_length, None


def _read_next_message_with_framing(
    stream: Any,
    *,
    is_binary: bool,
    max_content_length: int = MAX_CONTENT_LENGTH_BYTES,
    max_header_lines: int = MAX_HEADER_LINES,
) -> tuple[str | None, _FramingStyle]:
    """Read one NDJSON or ``Content-Length``-framed JSON-RPC message plus its framing style."""
    nl: Any = b"\n" if is_binary else "\n"
    header_prefixes: Any = (b"content-length:", b"content-type:") if is_binary else ("content-length:", "content-type:")

    while True:
        line = stream.readline(max_content_length + 1)
        if not line:
            return None, "ndjson"
        if len(line) > max_content_length and not line.endswith(nl):
            raise _MessageTooLargeError(
                f"Message size exceeds maximum allowed limit of {max_content_length} bytes.",
                framing="ndjson",
            )
        stripped = line.strip()
        if not stripped:
            continue
        encoded_len = len(stripped) if is_binary else len(stripped.encode("utf-8"))
        if encoded_len > max_content_length:
            raise _MessageTooLargeError(
                f"Message size ({encoded_len} bytes) exceeds maximum allowed limit of {max_content_length} bytes.",
                framing="ndjson",
            )
        if stripped.lower().startswith(header_prefixes):
            content_length, invalid_fallback = _parse_content_length_headers(
                stream,
                stripped,
                is_binary=is_binary,
                max_content_length=max_content_length,
                max_header_lines=max_header_lines,
            )
            if invalid_fallback is not None:
                return invalid_fallback, "content-length"
            if content_length is None:
                continue
            if is_binary:
                return _read_exact_bytes(stream, content_length).decode("utf-8", errors="replace"), "content-length"
            return _read_exact_utf8_bytes(stream, content_length), "content-length"
        return (stripped.decode("utf-8", errors="replace") if is_binary else str(stripped)), "ndjson"


def _read_next_message(
    stream: Any,
    *,
    max_content_length: int = MAX_CONTENT_LENGTH_BYTES,
    max_header_lines: int = MAX_HEADER_LINES,
) -> str | None:
    """Read one newline-delimited or ``Content-Length``-framed JSON-RPC message."""
    resolved, is_binary = _resolve_io_stream(stream)
    msg, _ = _read_next_message_with_framing(
        resolved, is_binary=is_binary, max_content_length=max_content_length, max_header_lines=max_header_lines
    )
    return msg


def _write_framed_response(
    out_stream: Any,
    response: dict[str, Any],
    *,
    framing: _FramingStyle,
    is_binary: bool,
) -> None:
    """Write a JSON-RPC response mirroring the incoming framing style."""
    body_text = json.dumps(response, separators=(",", ":"), ensure_ascii=False)
    body_bytes = body_text.encode("utf-8")
    if framing == "content-length":
        frame_bytes = f"Content-Length: {len(body_bytes)}\r\n\r\n".encode("ascii") + body_bytes
        out_stream.write(frame_bytes if is_binary else frame_bytes.decode("utf-8"))
    else:
        out_stream.write((body_bytes + b"\n") if is_binary else (body_text + "\n"))
    out_stream.flush()
