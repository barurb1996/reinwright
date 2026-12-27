"""MCP tool schemas and strict argument validation for Reinwright's 4 Verification Gate tools."""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Any

SERVER_NAME = "reinwright"


class _InvalidParamsError(ValueError):
    """Raised when an MCP tool call supplies an unknown tool or invalid arguments."""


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
            "timeout_s": _prop(
                "number",
                "Navigation and browser timeout in seconds.",
                default=15.0,
                minimum=0.001,
            ),
            "wait_until": _prop(
                "string",
                "Playwright navigation wait condition.",
                default="load",
                enum=["load", "domcontentloaded", "networkidle", "commit"],
            ),
            "check_a11y": _prop(
                "boolean",
                "Run WCAG 2.1 Level A/AA accessibility audit (axe-core; requires reinwright[a11y]).",
                default=True,
            ),
            "check_security": _prop(
                "boolean",
                "Run deterministic security headers, cookies, and secret leak audit.",
                default=True,
            ),
            "check_vitals": _prop(
                "boolean",
                "Collect Core Web Vitals (LCP, CLS, TTFB, FCP, DOM nodes).",
                default=True,
            ),
            "check_4xx": _prop(
                "boolean",
                "Fail the verification gate on HTTP 4xx responses.",
                default=True,
            ),
            "max_lcp_ms": _prop(
                "number",
                "Optional LCP budget ceiling in milliseconds.",
                minimum=0,
            ),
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
            "target": _prop(
                "string",
                "Pytest nodeid/file (e.g. 'tests/test_checkout.py::test_pay') "
                "OR a .reinwright-cache/*.json replay cache file.",
            ),
            "cache_mode": _prop(
                "string",
                "Reinwright replay cache mode (default: 'replay').",
                default="replay",
                enum=_CACHE_MODES,
            ),
            "trace": _prop(
                "string",
                "Playwright trace capture mode ('off', 'on-failure', 'all').",
                default="on-failure",
                enum=["off", "on-failure", "all"],
            ),
            "evidence_dir": _prop(
                "string",
                "Workspace-confined directory for evidence.json and trace artifacts.",
                default=".reinwright-report",
            ),
            "extra_args": _prop(
                "array",
                "Optional allowlisted pytest flags.",
                items={"type": "string"},
            ),
            "timeout_s": _prop(
                "number",
                "Execution timeout in seconds.",
                default=120.0,
                minimum=0.001,
            ),
        },
        required=["target"],
    ),
    _tool_def(
        "diff_api_contract",
        "Compare API traffic (evidence_path or records) or a current OpenAPI spec against a "
        "baseline OpenAPI 3.x spec or traffic snapshot, categorizing breaking vs non-breaking "
        "changes with strict secret redaction.",
        {
            "baseline_spec_path": _prop(
                "string", "Workspace path to baseline OpenAPI 3.x JSON/YAML spec."
            ),
            "baseline_spec": _prop("object", "Inline baseline OpenAPI 3.x spec object."),
            "baseline_snapshot_path": _prop(
                "string", "Workspace path to baseline traffic schema snapshot JSON."
            ),
            "evidence_path": _prop(
                "string",
                "Workspace path to evidence.json, evidence directory, or network records JSON.",
            ),
            "records": _prop(
                "array",
                "Explicit list of captured HTTP NetworkRecord objects.",
                items={"type": "object"},
            ),
            "current_spec_path": _prop(
                "string",
                "Workspace path to current OpenAPI 3.x spec for spec-vs-spec diff.",
            ),
            "current_spec": _prop(
                "object",
                "Inline current OpenAPI 3.x spec object for spec-vs-spec diff.",
            ),
            "check_removed_endpoints": _prop(
                "boolean",
                "Flag baseline endpoints not observed in captured traffic as removed.",
                default=False,
            ),
        },
    ),
    _tool_def(
        "inspect_failure",
        "Produce compact, coding-agent-ready diagnostic JSON from Reinwright evidence "
        "artifacts with failure categorization, deduplicated root causes, prioritized "
        "actionable_fixes, trace/screenshot paths, and strict secret/PII redaction.",
        {
            "evidence_path": _prop(
                "string",
                "Path to evidence.json or report directory.",
                default=".reinwright-report/evidence.json",
            ),
            "test_name": _prop("string", "Optional exact or substring test name filter."),
        },
    ),
)

TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = CORE_TOOL_DEFINITIONS

_REMOVED_LEGACY_TOOLS: dict[str, str] = {
    "probe_url_zero_trust": "verify_url",
    "run_zero_trust_tests": "verify_flow",
    "inspect_evidence": "inspect_failure",
    "summarize_evidence": "inspect_failure",
}

_TOOL_SCHEMAS_BY_NAME: dict[str, dict[str, Any]] = {
    t["name"]: t["inputSchema"] for t in CORE_TOOL_DEFINITIONS
}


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
    """Validate MCP tool call arguments against the tool's JSON Schema."""
    schema = _TOOL_SCHEMAS_BY_NAME.get(tool_name)
    if schema is None:
        replacement = _REMOVED_LEGACY_TOOLS.get(tool_name)
        if replacement is not None:
            raise _InvalidParamsError(
                f"Unknown tool {tool_name!r} (removed in v3.0.0; use {replacement!r} instead)."
            )
        raise _InvalidParamsError(f"Unknown tool: {tool_name!r}")

    properties: dict[str, dict[str, Any]] = schema.get("properties", {})
    required: Sequence[str] = schema.get("required", ())
    required_set = set(required)

    for req_key in required:
        if req_key not in arguments:
            raise _InvalidParamsError(
                f"Missing required argument {req_key!r} for tool {tool_name!r}."
            )

    for key, val in arguments.items():
        if key not in properties:
            raise _InvalidParamsError(
                f"Unexpected argument {key!r} for tool {tool_name!r}."
            )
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
                f"Argument {key!r} for tool {tool_name!r} must be >= "
                f"{prop_schema['minimum']}, got {val!r}."
            )
        if expected_type == "array" and isinstance(val, list):
            item_type = prop_schema.get("items", {}).get("type")
            if item_type and any(not _check_json_type(item, item_type) for item in val):
                raise _InvalidParamsError(
                    f"All items in {key!r} for tool {tool_name!r} must be of type {item_type!r}."
                )

    return dict(arguments)
