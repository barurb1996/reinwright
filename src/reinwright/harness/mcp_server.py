"""Zero-Dependency Model Context Protocol (MCP) server over stdio (JSON-RPC 2.0).

Exposes Reinwright's deterministic Zero-Trust verification tools to AI coding
agents (Claude Code, Cursor, Antigravity, etc.) using Python stdlib only:

1. ``probe_url_zero_trust`` — Live headless Chromium Zero-Trust probe at ``$0.00``
   LLM cost (0 LLM calls): HTTP 5xx/4xx, failed requests, console & uncaught page
   errors, Core Web Vitals, WCAG 2.1 A/AA accessibility, and security hygiene.
2. ``run_zero_trust_tests`` — Execute pytest Zero-Trust suites safely with strict
   argument validation and replay-first defaults.
3. ``inspect_evidence`` — Inspect anonymized/redacted ``evidence.json`` records
   (violations, failed requests, A11y, Security with redacted evidence only,
   LLM token/cost telemetry, self-healed steps, and optional trace path).
4. ``summarize_evidence`` — Render PR-ready Markdown, JSON, or terminal text
   summaries from Reinwright evidence artifacts.

Diagnostics are written strictly to ``sys.stderr``; ``sys.stdout`` is reserved
exclusively for newline-delimited JSON-RPC 2.0 frames.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal, TextIO
from urllib.parse import urlparse

from reinwright import __version__
from reinwright.core.driver import PlaywrightDriver
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.cli import (
    _collect_test_violations,
    _load_summary_evidences,
    build_summary_payload,
    format_markdown_summary,
)
from reinwright.redaction import mask_inline_secrets as _redact_inline_secrets
from reinwright.redaction import redact_headers as _shared_redact_headers
from reinwright.reporter.summary import (
    _dedup_items,
    _ev_token_usage,
    _is_zero_trust_violation,
    format_terminal_summary,
)
from reinwright.types import TestEvidence, TestStatus

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "reinwright"

# Standard JSON-RPC 2.0 error codes
JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603
JSONRPC_SERVER_NOT_INITIALIZED = -32002

MAX_CONTENT_LENGTH_BYTES = 10 * 1024 * 1024  # 10 MiB

_ALLOWED_CACHE_MODES = frozenset({"off", "record", "replay", "heal"})
_ALLOWED_SUMMARY_FORMATS = frozenset({"markdown", "json", "text"})

_STANDALONE_PYTEST_FLAGS = frozenset(
    {
        "-q",
        "-v",
        "-vv",
        "-s",
        "-x",
        "--lf",
        "--ff",
        "--no-header",
    }
)
_VALUE_PYTEST_FLAGS = frozenset(
    {
        "-k",
        "-m",
        "-n",
        "--maxfail",
        "--tb",
        "--reinwright-trace",
        "--reinwright-screenshots",
        "--reinwright-browser",
        "--reinwright-max-steps",
        "--reinwright-timeout",
        "--reinwright-oracle-guard",
        "--reinwright-platform",
        "--reinwright-device",
        "--reinwright-api-base-url",
        "--reinwright-cache-dir",
        "--reinwright-junit",
        "--reinwright-sarif",
        "--reinwright-provider",
        "--reinwright-model",
    }
)
_ALLOWED_TB_STYLES = frozenset({"auto", "long", "short", "line", "native", "no"})
_ALLOWED_SCREENSHOT_MODES = frozenset({"all", "on-failure", "none", "external", "off"})
_ALLOWED_BROWSERS = frozenset({"chromium", "firefox", "webkit"})
_ALLOWED_TRACE_MODES = frozenset({"off", "on-failure", "all"})
_ALLOWED_ORACLE_GUARD_MODES = frozenset({"strict", "warn", "off"})
_ALLOWED_PLATFORMS = frozenset({"web", "android", "ios"})
_ALLOWED_PROVIDERS = frozenset({"openai", "anthropic", "gemini", "ollama", "mock"})
_ALLOWED_XDIST_KEYWORDS = frozenset({"auto", "logical"})

_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.com",
        "metadata.azure.internal",
        "metadata.aws.internal",
        "metadata.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_BLOCKED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("100.100.100.200/32"),
)
_BLOCKED_PRIVATE_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("0.0.0.0/8"),
)
_BLOCKED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("fd00:ec2::254/128"),
)
_BLOCKED_PRIVATE_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("fc00::/7"),
)
_IPV6_NAT64_NET = ipaddress.IPv6Network("64:ff9b::/96")
_IPV6_V4COMPAT_NET = ipaddress.IPv6Network("::/96")
_IPV6_UNSPECIFIED = ipaddress.IPv6Address("::")
_IPV6_LOOPBACK = ipaddress.IPv6Address("::1")
_WILDCARD_DNS_BLOCKED_IP_RE = re.compile(
    r"(?:^|[.-])(?:169[.-]254[.-]\d{1,3}[.-]\d{1,3}|100[.-]100[.-]100[.-]200)(?:[.-]|$)"
)
_WILDCARD_DNS_PRIVATE_IP_RE = re.compile(
    r"(?:^|[.-])(?:"
    r"10[.-]\d{1,3}[.-]\d{1,3}[.-]\d{1,3}"
    r"|172[.-](?:1[6-9]|2\d|3[01])[.-]\d{1,3}[.-]\d{1,3}"
    r"|192[.-]168[.-]\d{1,3}[.-]\d{1,3}"
    r"|0[.-]\d{1,3}[.-]\d{1,3}[.-]\d{1,3}"
    r")\.(?:nip|sslip|xip)\.io$"
)

_SHELL_METACHARS_RE = re.compile(r"[;|&`$<>\\\r\n\x00]")
_PATH_METACHARS_RE = re.compile(r"[;|&`$<>\r\n\x00]")
_POSITIVE_INT_RE = re.compile(r"^[1-9]\d*$")
_POSITIVE_FLOAT_RE = re.compile(r"^(?:\d+(?:\.\d+)?|\.\d+)$")
_SAFE_EXPR_RE = re.compile(r"^[A-Za-z0-9_.\-:\s()\[\]=/+*,]+$")
_SAFE_DEVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-()/+]*$")
_SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/\-]*$")
_IP_NUMERIC_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")
_WINDOWS_ABS_PATH_RE = re.compile(r"^(?:[A-Za-z]:[/\\]|\\\\)")

_MAX_STDOUT_TAIL_LINES = 40
_MAX_STDERR_TAIL_LINES = 20
_PYTEST_TIMEOUT_SECONDS = 300


class _InvalidParamsError(Exception):
    """Internal exception mapped to JSON-RPC 2.0 error code -32602."""


class _MessageTooLargeError(ValueError):
    """Raised when an incoming JSON-RPC message exceeds ``MAX_CONTENT_LENGTH_BYTES``."""

    def __init__(self, message: str, *, framing: _FramingStyle = "content-length") -> None:
        super().__init__(message)
        self.framing: _FramingStyle = framing


def _stderr_log(message: str) -> None:
    """Emit diagnostic messages strictly to ``sys.stderr`` (never ``stdout``)."""
    with contextlib.suppress(Exception):
        sys.stderr.write(f"[reinwright-mcp] {message}\n")
        sys.stderr.flush()


def _redact_header_map(headers: Mapping[str, str]) -> dict[str, str]:
    return _shared_redact_headers(headers, redact_values=True)


def _redact_text(text: str) -> str:
    """Apply Reinwright's secret redaction patterns to arbitrary text."""
    if not text:
        return text
    return _redact_inline_secrets(text)


def _redact_nested(value: Any) -> Any:
    """Recursively redact potential inline secrets from nested JSON-like data."""
    if isinstance(value, str):
        return _redact_text(value)
    if isinstance(value, list):
        return [_redact_nested(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _redact_nested(v) for k, v in value.items()}
    return value


def _tail_lines(text: str, max_lines: int) -> str:
    """Return the last *max_lines* lines of *text*, redacted for inline secrets."""
    if not text:
        return ""
    lines = text.splitlines()
    tail = "\n".join(lines[-max_lines:])
    return _redact_text(tail)


def _has_path_traversal(raw_path: str) -> bool:
    """Return True if *raw_path* contains ``..`` path traversal segments."""
    if ".." in Path(raw_path).parts:
        return True
    segments = re.split(r"[/\\]+", raw_path)
    return any(seg == ".." for seg in segments)


def _get_workspace_root() -> Path:
    """Return the resolved workspace root directory for MCP filesystem confinement."""
    configured = os.environ.get("REINWRIGHT_MCP_ROOT", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return Path.cwd().resolve()


def _ensure_within_workspace(raw_path: str, *, field_name: str) -> Path:
    """Resolve *raw_path* relative to workspace root and reject any escape outside it."""
    if _has_path_traversal(raw_path):
        raise ValueError(f"Path traversal ('..') is forbidden in {field_name}: {raw_path!r}")

    root = _get_workspace_root()
    if os.name != "nt" and _WINDOWS_ABS_PATH_RE.match(raw_path):
        raise ValueError(
            f"{field_name} {raw_path!r} resolves outside workspace root {str(root)!r}."
        )

    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve()
    if not resolved.is_relative_to(root):
        raise ValueError(
            f"{field_name} {raw_path!r} resolves outside workspace root {str(root)!r}."
        )
    return resolved


def _is_blocked_metadata_hostname(hostname: str) -> bool:
    """Return True if *hostname* refers to a cloud instance metadata endpoint."""
    normalized = hostname.strip().lower().rstrip(".")
    if not normalized:
        return False
    if normalized in _BLOCKED_METADATA_HOSTS:
        return True
    if normalized.startswith("metadata."):
        return True
    if normalized.endswith((".metadata.google.internal", ".metadata.goog")):
        return True
    return ".metadata." in normalized


def _parse_ip_address(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard IPv4/IPv6 or alternate integer/octal/hex IPv4 literals."""
    cleaned = hostname.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    cleaned = cleaned.rstrip(".")
    if not cleaned:
        return None

    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass

    # Handle BSD inet_aton-style integer, hex, octal, and shortened dotted IPv4 forms
    parts = cleaned.split(".")
    if 1 <= len(parts) <= 4 and all(_IP_NUMERIC_PART_RE.match(part) for part in parts):
        nums: list[int] = []
        for part in parts:
            lower = part.lower()
            try:
                if lower.startswith("0x"):
                    nums.append(int(lower, 16))
                elif len(lower) > 1 and lower.startswith("0"):
                    nums.append(int(lower, 8))
                else:
                    nums.append(int(lower, 10))
            except ValueError:
                return None

        if len(nums) == 1 and 0 <= nums[0] <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(nums[0])
        if len(nums) == 2 and 0 <= nums[0] <= 0xFF and 0 <= nums[1] <= 0xFFFFFF:
            return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
        if (
            len(nums) == 3
            and 0 <= nums[0] <= 0xFF
            and 0 <= nums[1] <= 0xFF
            and 0 <= nums[2] <= 0xFFFF
        ):
            return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
        if len(nums) == 4 and all(0 <= n <= 0xFF for n in nums):
            return ipaddress.IPv4Address(
                (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
            )

    return None


def _is_blocked_ssrf_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_network: bool = False,
) -> bool:
    """Return True if *ip* targets link-local, cloud metadata, or blocked private SSRF destinations."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_blocked_ssrf_ip(
                ip.ipv4_mapped, allow_private_network=allow_private_network
            )
        if ip.sixtofour is not None and _is_blocked_ssrf_ip(
            ip.sixtofour, allow_private_network=allow_private_network
        ):
            return True
        if ip in _IPV6_NAT64_NET or (
            ip in _IPV6_V4COMPAT_NET and ip not in (_IPV6_UNSPECIFIED, _IPV6_LOOPBACK)
        ):
            embedded_v4 = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if _is_blocked_ssrf_ip(embedded_v4, allow_private_network=allow_private_network):
                return True
        if any(ip in net for net in _BLOCKED_IPV6_NETWORKS):
            return True
        return not allow_private_network and any(
            ip in net for net in _BLOCKED_PRIVATE_IPV6_NETWORKS
        )
    if any(ip in net for net in _BLOCKED_IPV4_NETWORKS):
        return True
    return not allow_private_network and any(ip in net for net in _BLOCKED_PRIVATE_IPV4_NETWORKS)


def _validate_resolved_dns(
    hostname: str,
    port: int,
    *,
    allow_private_network: bool = False,
) -> None:
    """Resolve *hostname* via ``socket.getaddrinfo`` and reject blocked SSRF IPs."""
    normalized = hostname.strip().lower().rstrip(".")
    if not normalized or normalized == "localhost":
        return

    if _WILDCARD_DNS_BLOCKED_IP_RE.search(normalized) is not None:
        raise ValueError(
            f"Blocked hostname encoding restricted link-local/metadata IP {hostname!r} "
            "(SSRF protection)."
        )
    if not allow_private_network and _WILDCARD_DNS_PRIVATE_IP_RE.search(normalized) is not None:
        raise ValueError(
            f"Blocked hostname encoding restricted private network IP {hostname!r} "
            "(SSRF protection; pass --allow-private-network to opt in)."
        )

    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError:
        # Unresolvable hostnames (e.g. offline tests or unreachable domains) are handled
        # downstream by the transport; literal IP & metadata host checks already ran.
        return

    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0])
        resolved_ip = _parse_ip_address(raw_ip)
        if resolved_ip is not None and _is_blocked_ssrf_ip(
            resolved_ip, allow_private_network=allow_private_network
        ):
            raise ValueError(
                f"Blocked DNS resolution for {hostname!r} -> {resolved_ip} (SSRF protection)."
            )


def _validate_http_url(url: str, *, allow_private_network: bool = False) -> str:
    """Validate that *url* uses http/https, has a host, and does not target blocked SSRF ranges."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string.")
    if any(ch in url for ch in ("\x00", "\r", "\n")):
        raise ValueError("URL must not contain control characters.")
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(
            f"Unsupported URL scheme {parsed.scheme!r}: only 'http' and 'https' URLs are permitted."
        )
    hostname = parsed.hostname
    if not parsed.netloc or not hostname:
        raise ValueError(f"URL must include a hostname: {cleaned!r}")
    if _is_blocked_metadata_hostname(hostname):
        raise ValueError(
            f"Blocked cloud metadata hostname {hostname!r} (SSRF protection)."
        )
    parsed_ip = _parse_ip_address(hostname)
    if parsed_ip is not None:
        if _is_blocked_ssrf_ip(parsed_ip, allow_private_network=allow_private_network):
            raise ValueError(
                f"Blocked link-local, private network, or cloud metadata IP address {hostname!r} "
                "(SSRF protection)."
            )
    else:
        default_port = 443 if scheme == "https" else 80
        try:
            port = parsed.port or default_port
        except ValueError as exc:
            raise ValueError(f"Invalid port in URL {cleaned!r}: {exc}") from exc
        _validate_resolved_dns(hostname, port, allow_private_network=allow_private_network)
    return cleaned


def _install_ssrf_route_guard(
    driver: Any,
    *,
    allow_private_network: bool = False,
) -> list[str]:
    """Attach a Playwright context-level route guard blocking redirects, popups, and subrequests.

    Prefers ``context.route(...)`` so ``window.open`` / popup pages are also protected,
    falling back to ``page.route(...)`` only for minimal mock drivers without a context.
    Returns a list that records any blocked URLs (redacted) intercepted during probing.
    """
    blocked_urls: list[str] = []
    page = getattr(driver, "page", None) or getattr(driver, "_page", None)
    context = (
        getattr(driver, "context", None)
        or getattr(driver, "_owned_context", None)
        or getattr(driver, "_context", None)
        or (getattr(page, "context", None) if page is not None else None)
    )
    route_fn = getattr(context, "route", None) if context is not None else None
    if not callable(route_fn):
        route_fn = getattr(page, "route", None) if page is not None else None
    if not callable(route_fn):
        return blocked_urls

    def _guard_route(route: Any, request: Any = None) -> None:
        req = request if request is not None else getattr(route, "request", None)
        req_url = str(getattr(req, "url", "") or "")
        scheme = urlparse(req_url).scheme.lower()
        if scheme in {"http", "https"}:
            try:
                _validate_http_url(req_url, allow_private_network=allow_private_network)
            except ValueError as exc:
                blocked_urls.append(_redact_text(req_url))
                _stderr_log(f"SSRF route guard blocked {_redact_text(req_url)}: {exc}")
                abort_fn = getattr(route, "abort", None)
                if callable(abort_fn):
                    try:
                        abort_fn("blockedbyclient")
                    except TypeError:
                        abort_fn()
                return
        elif scheme and scheme not in {"data", "blob", "about"}:
            blocked_urls.append(_redact_text(req_url))
            _stderr_log(f"SSRF route guard blocked non-HTTP scheme {_redact_text(req_url)}")
            abort_fn = getattr(route, "abort", None)
            if callable(abort_fn):
                try:
                    abort_fn("blockedbyclient")
                except TypeError:
                    abort_fn()
            return

        continue_fn = getattr(route, "continue_", None)
        if callable(continue_fn):
            continue_fn()

    route_fn("**/*", _guard_route)
    return blocked_urls


def _validate_target(target: str) -> str:
    """Validate pytest target path/nodeid against traversal, workspace escape, and flag injection."""
    if not isinstance(target, str) or not target.strip():
        raise ValueError("target must be a non-empty string.")
    cleaned = target.strip()
    if any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise ValueError("target must not contain null bytes or newlines.")
    if cleaned.startswith("-"):
        raise ValueError(f"target must not start with '-': {cleaned!r}")
    if _PATH_METACHARS_RE.search(cleaned):
        raise ValueError(f"target contains disallowed shell characters: {cleaned!r}")

    # Split pytest nodeid suffix (`path/to/test_file.py::TestCls::test_fn`)
    file_part = cleaned.split("::", 1)[0]
    if not file_part.strip():
        raise ValueError(f"target must include a file or directory path: {cleaned!r}")
    if _has_path_traversal(file_part) or _has_path_traversal(cleaned):
        raise ValueError(f"Path traversal ('..') is forbidden in target: {cleaned!r}")
    _ensure_within_workspace(file_part, field_name="target")
    return cleaned


def _validate_report_dir(report_dir: str) -> str:
    """Validate report output directory against traversal, workspace escape, and option injection."""
    if not isinstance(report_dir, str) or not report_dir.strip():
        raise ValueError("report_dir must be a non-empty string.")
    cleaned = report_dir.strip()
    if any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise ValueError("report_dir must not contain null bytes or newlines.")
    if cleaned.startswith("-"):
        raise ValueError(f"report_dir must not start with '-': {cleaned!r}")
    if _PATH_METACHARS_RE.search(cleaned):
        raise ValueError(f"report_dir contains disallowed characters: {cleaned!r}")
    _ensure_within_workspace(cleaned, field_name="report_dir")
    return cleaned


def _validate_evidence_path(path: str) -> Path:
    """Validate evidence file or directory path strictly within the configured workspace root."""
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path must be a non-empty string.")
    cleaned = path.strip()
    if any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise ValueError("path must not contain null bytes or newlines.")
    if _PATH_METACHARS_RE.search(cleaned):
        raise ValueError(f"path contains disallowed characters: {cleaned!r}")
    target = _ensure_within_workspace(cleaned, field_name="path")
    if not target.exists():
        raise FileNotFoundError(f"Evidence path does not exist: {target}")
    return target


def _validate_flag_value(
    flag: str,
    value: str,
    *,
    allow_private_network: bool = False,
) -> str:
    """Validate the value portion of an allowlisted pytest CLI flag."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Flag {flag!r} requires a non-empty value.")
    cleaned = value.strip()

    if flag == "--reinwright-api-base-url":
        return _validate_http_url(cleaned, allow_private_network=allow_private_network)

    if flag in {"--reinwright-cache-dir", "--reinwright-junit", "--reinwright-sarif"}:
        if any(ch in cleaned for ch in ("\x00", "\r", "\n")):
            raise ValueError(f"Disallowed control characters in value for {flag!r}: {cleaned!r}")
        if cleaned.startswith("-"):
            raise ValueError(f"Value for {flag!r} must not start with '-': {cleaned!r}")
        if _PATH_METACHARS_RE.search(cleaned):
            raise ValueError(f"Disallowed characters in value for {flag!r}: {cleaned!r}")
        _ensure_within_workspace(cleaned, field_name=flag)
        return cleaned

    if _SHELL_METACHARS_RE.search(cleaned):
        raise ValueError(f"Disallowed characters in value for {flag!r}: {cleaned!r}")
    if _has_path_traversal(cleaned):
        raise ValueError(f"Path traversal ('..') is forbidden in value for {flag!r}: {cleaned!r}")

    if flag in {"-k", "-m"}:
        if not _SAFE_EXPR_RE.match(cleaned):
            raise ValueError(f"Unsafe expression for {flag!r}: {cleaned!r}")
        return cleaned

    if flag == "-n":
        lowered = cleaned.lower()
        if lowered in _ALLOWED_XDIST_KEYWORDS:
            return lowered
        if _POSITIVE_INT_RE.match(cleaned):
            return cleaned
        raise ValueError(
            f"Flag '-n' requires a positive integer or one of "
            f"{sorted(_ALLOWED_XDIST_KEYWORDS)}, got {cleaned!r}"
        )

    if flag in {"--maxfail", "--reinwright-max-steps"}:
        if not _POSITIVE_INT_RE.match(cleaned):
            raise ValueError(f"Flag {flag!r} requires a positive integer, got {cleaned!r}")
        return cleaned

    if flag == "--reinwright-timeout":
        if not _POSITIVE_FLOAT_RE.match(cleaned) or float(cleaned) <= 0:
            raise ValueError(f"Flag {flag!r} requires a positive number, got {cleaned!r}")
        return cleaned

    if flag == "--tb":
        if cleaned not in _ALLOWED_TB_STYLES:
            raise ValueError(
                f"Flag '--tb' must be one of {sorted(_ALLOWED_TB_STYLES)}, got {cleaned!r}"
            )
        return cleaned

    if flag == "--reinwright-screenshots":
        if cleaned not in _ALLOWED_SCREENSHOT_MODES:
            raise ValueError(
                f"Flag '--reinwright-screenshots' must be one of "
                f"{sorted(_ALLOWED_SCREENSHOT_MODES)}, got {cleaned!r}"
            )
        return cleaned

    if flag == "--reinwright-browser":
        if cleaned not in _ALLOWED_BROWSERS:
            raise ValueError(
                f"Flag '--reinwright-browser' must be one of "
                f"{sorted(_ALLOWED_BROWSERS)}, got {cleaned!r}"
            )
        return cleaned

    if flag == "--reinwright-trace":
        if cleaned not in _ALLOWED_TRACE_MODES:
            raise ValueError(
                f"Flag '--reinwright-trace' must be one of "
                f"{sorted(_ALLOWED_TRACE_MODES)}, got {cleaned!r}"
            )
        return cleaned

    if flag == "--reinwright-oracle-guard":
        if cleaned not in _ALLOWED_ORACLE_GUARD_MODES:
            raise ValueError(
                f"Flag '--reinwright-oracle-guard' must be one of "
                f"{sorted(_ALLOWED_ORACLE_GUARD_MODES)}, got {cleaned!r}"
            )
        return cleaned

    if flag == "--reinwright-platform":
        if cleaned not in _ALLOWED_PLATFORMS:
            raise ValueError(
                f"Flag '--reinwright-platform' must be one of "
                f"{sorted(_ALLOWED_PLATFORMS)}, got {cleaned!r}"
            )
        return cleaned

    if flag == "--reinwright-provider":
        lowered = cleaned.lower()
        if lowered not in _ALLOWED_PROVIDERS:
            raise ValueError(
                f"Flag '--reinwright-provider' must be one of "
                f"{sorted(_ALLOWED_PROVIDERS)}, got {cleaned!r}"
            )
        return lowered

    if flag == "--reinwright-device":
        if not _SAFE_DEVICE_RE.match(cleaned):
            raise ValueError(f"Unsafe value for '--reinwright-device': {cleaned!r}")
        return cleaned

    if flag == "--reinwright-model":
        if not _SAFE_MODEL_RE.match(cleaned):
            raise ValueError(f"Unsafe value for '--reinwright-model': {cleaned!r}")
        return cleaned

    raise ValueError(f"Unsupported pytest flag: {flag!r}")


def _validate_extra_args(
    extra_args: Sequence[str] | None,
    *,
    allow_private_network: bool = False,
) -> list[str]:
    """Allowlist-validate optional pytest flags, rejecting dangerous or unknown arguments."""
    if extra_args is None:
        return []
    if isinstance(extra_args, (str, bytes)) or not isinstance(extra_args, Sequence):
        raise ValueError("extra_args must be a list of strings.")

    validated: list[str] = []
    idx = 0
    items = list(extra_args)
    while idx < len(items):
        raw = items[idx]
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError(f"Invalid empty extra_arg at index {idx}.")
        token = raw.strip()
        if _SHELL_METACHARS_RE.search(token):
            raise ValueError(f"Disallowed shell metacharacters in extra_args: {token!r}")

        if token in _STANDALONE_PYTEST_FLAGS:
            validated.append(token)
            idx += 1
            continue

        if "=" in token:
            flag, val = token.split("=", 1)
            if flag not in _VALUE_PYTEST_FLAGS:
                raise ValueError(f"Disallowed pytest flag in extra_args: {flag!r}")
            safe_val = _validate_flag_value(
                flag, val, allow_private_network=allow_private_network
            )
            if flag in {"-k", "-m", "-n"}:
                validated.extend([flag, safe_val])
            else:
                validated.append(f"{flag}={safe_val}")
            idx += 1
            continue

        if token in _VALUE_PYTEST_FLAGS:
            if idx + 1 >= len(items):
                raise ValueError(f"Pytest flag {token!r} is missing its value.")
            raw_val = items[idx + 1]
            if not isinstance(raw_val, str):
                raise ValueError(f"Value for pytest flag {token!r} must be a string.")
            safe_val = _validate_flag_value(
                token, raw_val, allow_private_network=allow_private_network
            )
            if token in {"-k", "-m", "-n"}:
                validated.extend([token, safe_val])
            else:
                validated.append(f"{token}={safe_val}")
            idx += 2
            continue

        raise ValueError(f"Disallowed pytest argument in extra_args: {token!r}")

    return validated


# ---------------------------------------------------------------------------
# 4 Standalone Zero-Trust MCP Tools
# ---------------------------------------------------------------------------


def probe_url_zero_trust(
    url: str,
    check_a11y: bool = True,
    check_security: bool = True,
    check_web_vitals: bool = True,
    timeout_ms: int = 15000,
    *,
    allow_private_network: bool = False,
) -> dict[str, Any]:
    """Run a live headless Zero-Trust probe against *url* with 0 LLM calls ($0.00).

    Captures HTTP 5xx/4xx responses, failed requests, browser console errors,
    uncaught JS page errors, Core Web Vitals, WCAG 2.1 A/AA accessibility
    violations, and security hygiene findings (headers, cookies, redacted secret
    leaks). Never invokes any LLM and always closes the browser cleanly.
    """
    normalized_url = _validate_http_url(url, allow_private_network=allow_private_network)
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or timeout_ms <= 0:
        raise ValueError("timeout_ms must be a positive integer.")

    try:
        driver = PlaywrightDriver.launch(
            headless=True,
            timeout_ms=timeout_ms,
            include_screenshots=False,
        )
    except Exception as exc:
        raise RuntimeError(
            "Unable to launch Playwright Chromium browser for Zero-Trust probing. "
            "Ensure Playwright and Chromium are installed (`playwright install chromium`). "
            f"Cause: {exc}"
        ) from exc

    try:
        harness = AssertionHarness(driver, test_name=f"mcp_probe:{_redact_text(normalized_url)}")
        harness.invariants(
            no_console_errors=True,
            no_page_errors=True,
            no_5xx=True,
            no_4xx=False,
        )

        _install_ssrf_route_guard(driver, allow_private_network=allow_private_network)
        driver.goto(normalized_url)

        raw_final_url = driver.current_url() or normalized_url
        if raw_final_url and not raw_final_url.lower().startswith("about:"):
            _validate_http_url(raw_final_url, allow_private_network=allow_private_network)
        final_url = _redact_text(raw_final_url)
        title = _redact_text(driver.title() or "")

        web_vitals_payload: dict[str, Any] | None = None
        if check_web_vitals:
            try:
                vitals = harness.collect_web_vitals()
                web_vitals_payload = _redact_nested(vitals.model_dump(mode="json"))
            except Exception as exc:
                _stderr_log(f"web_vitals collection skipped for {final_url}: {exc}")
                web_vitals_payload = None

        a11y_payload: dict[str, Any] | None = None
        if check_a11y:
            try:
                a11y_report = harness.audit_a11y()
                a11y_payload = {
                    "passed": a11y_report.passed,
                    "min_impact": a11y_report.min_impact.value,
                    "violation_count": len(a11y_report.violations),
                    "checked_rules": list(a11y_report.checked_rules),
                    "violations": [
                        {
                            "rule_id": v.rule_id,
                            "wcag": v.wcag,
                            "impact": v.impact.value,
                            "selector": v.selector,
                            "message": _redact_text(v.message),
                            "help_url": v.help_url,
                        }
                        for v in a11y_report.violations
                    ],
                }
            except Exception as exc:
                _stderr_log(f"a11y audit skipped for {final_url}: {exc}")
                a11y_payload = None

        security_payload: dict[str, Any] | None = None
        if check_security:
            try:
                sec_report = harness.audit_security()
                security_payload = {
                    "passed": sec_report.passed,
                    "finding_count": len(sec_report.findings),
                    "headers_checked": dict(sec_report.headers_checked),
                    "cookies_checked": sec_report.cookies_checked,
                    "secrets_scanned": sec_report.secrets_scanned,
                    "findings": [
                        {
                            "rule_id": f.rule_id,
                            "category": f.category,
                            "severity": f.severity.value,
                            "location": _redact_text(f.location),
                            "message": _redact_text(f.message),
                            # Strictly redacted_evidence only — never raw secrets
                            "redacted_evidence": f.redacted_evidence,
                        }
                        for f in sec_report.findings
                    ],
                }
            except Exception as exc:
                _stderr_log(f"security audit skipped for {final_url}: {exc}")
                security_payload = None

        report = harness.evaluate()

        http_5xx: list[dict[str, Any]] = []
        http_4xx: list[dict[str, Any]] = []
        failed_requests: list[dict[str, Any]] = []

        for rec in harness.network_records:
            safe_rec_url = _redact_text(rec.url)
            if rec.status is not None and rec.status >= 500:
                http_5xx.append(
                    {
                        "method": rec.method,
                        "url": safe_rec_url,
                        "status": rec.status,
                        "duration_ms": round(rec.duration_ms, 2),
                        "resource_type": rec.resource_type,
                    }
                )
            elif rec.status is not None and 400 <= rec.status < 500:
                http_4xx.append(
                    {
                        "method": rec.method,
                        "url": safe_rec_url,
                        "status": rec.status,
                        "duration_ms": round(rec.duration_ms, 2),
                        "resource_type": rec.resource_type,
                    }
                )
            if rec.failed:
                failed_requests.append(
                    {
                        "method": rec.method,
                        "url": safe_rec_url,
                        "failure_text": _redact_text(rec.failure_text or ""),
                        "resource_type": rec.resource_type,
                    }
                )

        console_errors = [_redact_text(err) for err in harness.console_errors]
        page_errors = [_redact_text(err) for err in harness.page_errors]
        invariant_violations = [
            {
                "rule": v.rule,
                "message": _redact_text(v.message),
                "details": _redact_nested(v.details),
            }
            for v in report.invariant_violations
        ]

        return {
            "url": _redact_text(normalized_url),
            "final_url": final_url,
            "title": title,
            "passed": report.passed,
            "cost_usd": 0.0,
            "llm_calls": 0,
            "http_5xx": http_5xx,
            "http_4xx": http_4xx,
            "failed_requests": failed_requests,
            "console_errors": console_errors,
            "page_errors": page_errors,
            "web_vitals": web_vitals_payload,
            "a11y": a11y_payload,
            "security": security_payload,
            "invariant_violations": invariant_violations,
        }
    finally:
        with contextlib.suppress(Exception):
            driver.close()


def run_zero_trust_tests(
    target: str,
    cache_mode: str = "replay",
    report_dir: str = ".reinwright-report",
    extra_args: list[str] | None = None,
    *,
    allow_private_network: bool = False,
) -> dict[str, Any]:
    """Execute a Reinwright pytest target safely with strict argument validation."""
    workspace_root = _get_workspace_root()
    safe_target = _validate_target(target)
    if not isinstance(cache_mode, str) or cache_mode not in _ALLOWED_CACHE_MODES:
        raise ValueError(
            f"cache_mode must be one of {sorted(_ALLOWED_CACHE_MODES)}, got {cache_mode!r}"
        )
    safe_report_dir = _validate_report_dir(report_dir)
    safe_extra_args = _validate_extra_args(
        extra_args, allow_private_network=allow_private_network
    )

    cmd = [
        sys.executable,
        "-m",
        "pytest",
        safe_target,
        f"--reinwright-cache={cache_mode}",
        f"--reinwright-report-dir={safe_report_dir}",
        *safe_extra_args,
    ]

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(workspace_root),
            shell=False,
            capture_output=True,
            text=True,
            timeout=_PYTEST_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"pytest execution timed out after {_PYTEST_TIMEOUT_SECONDS}s for target {safe_target!r}."
        ) from exc

    raw_report_path = Path(safe_report_dir)
    report_path = (
        raw_report_path if raw_report_path.is_absolute() else workspace_root / raw_report_path
    )
    evidence_path = report_path / "evidence.json"
    report_html_path = report_path / "report.html"

    summary_payload: dict[str, Any] | None = None
    if evidence_path.is_file():
        try:
            evidences = _load_summary_evidences(evidence_path)
            summary_payload = _redact_nested(build_summary_payload(evidences))
        except Exception as exc:
            _stderr_log(f"failed to parse summary from {evidence_path}: {exc}")
            summary_payload = None

    return {
        "exit_code": int(proc.returncode),
        "passed": proc.returncode == 0,
        "command": [_redact_text(arg) for arg in cmd],
        "report_dir": safe_report_dir,
        "evidence_path": str(evidence_path),
        "report_html_path": str(report_html_path),
        "summary": summary_payload,
        "stdout_tail": _tail_lines(proc.stdout or "", _MAX_STDOUT_TAIL_LINES),
        "stderr_tail": _tail_lines(proc.stderr or "", _MAX_STDERR_TAIL_LINES),
    }


def _inspect_single_evidence(ev: TestEvidence) -> dict[str, Any]:
    """Build an anonymized, redacted diagnostic view of one ``TestEvidence`` record."""
    zt_failed = _is_zero_trust_violation(ev)
    if ev.status == TestStatus.PASSED and not zt_failed:
        effective_status = "passed"
    elif zt_failed:
        effective_status = "zero_trust_failed"
    else:
        effective_status = ev.status.value

    violations = [
        {
            "category": item["category"],
            "rule": item["rule"],
            "message": _redact_text(item["message"]),
        }
        for item in _collect_test_violations(ev)
    ]

    failed_requests: list[dict[str, Any]] = []
    for rec in ev.network:
        if rec.failed or (rec.status is not None and rec.status >= 400):
            req_headers = {
                k: _redact_text(v) for k, v in _redact_header_map(rec.request_headers).items()
            }
            resp_headers = {
                k: _redact_text(v) for k, v in _redact_header_map(rec.response_headers).items()
            }
            failed_requests.append(
                {
                    "method": rec.method,
                    "url": _redact_text(rec.url),
                    "status": rec.status,
                    "failed": rec.failed,
                    "failure_text": _redact_text(rec.failure_text or "")
                    if rec.failure_text
                    else None,
                    "duration_ms": round(rec.duration_ms, 2),
                    "resource_type": rec.resource_type,
                    "request_headers": req_headers,
                    "response_headers": resp_headers,
                }
            )

    ver = ev.verification
    a11y_reports = _dedup_items(
        ev.a11y_reports,
        ver.a11y_reports if ver is not None else (),
    )
    seen_a11y: set[str] = set()
    a11y_violations: list[dict[str, Any]] = []
    for report in a11y_reports:
        for viol in report.violations:
            key = viol.model_dump_json()
            if key in seen_a11y:
                continue
            seen_a11y.add(key)
            a11y_violations.append(
                {
                    "rule_id": viol.rule_id,
                    "wcag": viol.wcag,
                    "impact": viol.impact.value,
                    "selector": viol.selector,
                    "message": _redact_text(viol.message),
                    "help_url": viol.help_url,
                }
            )

    sec_reports = _dedup_items(
        ev.security_reports,
        ver.security_reports if ver is not None else (),
    )
    seen_sec: set[str] = set()
    security_findings: list[dict[str, Any]] = []
    for report in sec_reports:
        for finding in report.findings:
            key = finding.model_dump_json()
            if key in seen_sec:
                continue
            seen_sec.add(key)
            # Strictly surface redacted_evidence only — never raw secrets.
            security_findings.append(
                {
                    "rule_id": finding.rule_id,
                    "category": finding.category,
                    "severity": finding.severity.value,
                    "location": _redact_text(finding.location),
                    "message": _redact_text(finding.message),
                    "redacted_evidence": finding.redacted_evidence,
                }
            )

    tu = _ev_token_usage(ev)
    token_telemetry = {
        "prompt_tokens": tu.prompt_tokens,
        "completion_tokens": tu.completion_tokens,
        "total_tokens": tu.total_tokens,
        "cost_usd": round(tu.cost_usd, 6),
        "model": tu.model,
        "provider": tu.provider,
        "cache_creation_tokens": tu.cache_creation_tokens,
        "cache_read_tokens": tu.cache_read_tokens,
    }

    healed_steps: list[dict[str, Any]] = []
    for step in ev.steps:
        if step.healed:
            action_label = step.action.action.value
            if step.action.mark_id is not None:
                action_label = f"{action_label} (mark #{step.action.mark_id})"
            healed_steps.append(
                {
                    "step_index": step.step_index,
                    "action": action_label,
                    "url": _redact_text(step.url_after or step.url_before),
                    "reason": _redact_text(step.action.reason),
                }
            )

    trace_path = ev.metadata.get("trace_path") if isinstance(ev.metadata, Mapping) else None
    if not isinstance(trace_path, str) or not trace_path.strip():
        trace_path = None

    entry: dict[str, Any] = {
        "test_name": ev.test_name,
        "status": effective_status,
        "zero_trust_violation": zt_failed,
        "duration_ms": round(ev.duration_ms, 2),
        "steps_count": len(ev.steps),
        "cache_hits": sum(1 for s in ev.steps if s.from_cache),
        "healed_steps": healed_steps,
        "token_usage": token_telemetry,
        "violations": violations,
        "failed_requests": failed_requests,
        "console_errors": [_redact_text(e) for e in ev.console_errors],
        "page_errors": [_redact_text(e) for e in ev.page_errors],
        "a11y_violations": a11y_violations,
        "security_findings": security_findings,
        "error_message": _redact_text(ev.error_message) if ev.error_message else None,
    }
    if trace_path is not None:
        entry["trace_path"] = trace_path
    return entry


def inspect_evidence(
    path: str = ".reinwright-report/evidence.json",
    only_failed: bool = False,
) -> dict[str, Any]:
    """Inspect anonymized/redacted Reinwright ``evidence.json`` records."""
    target = _validate_evidence_path(path)
    evidences = _load_summary_evidences(target)
    summary_payload = _redact_nested(build_summary_payload(evidences))

    inspected_tests: list[dict[str, Any]] = []
    for ev in evidences:
        zt_failed = _is_zero_trust_violation(ev)
        is_failed = ev.status in (TestStatus.FAILED, TestStatus.ERROR) or zt_failed
        if only_failed and not is_failed:
            continue
        inspected_tests.append(_inspect_single_evidence(ev))

    return {
        "path": str(target),
        "status": summary_payload["status"],
        "only_failed": bool(only_failed),
        "total_tests": len(evidences),
        "returned_tests": len(inspected_tests),
        "summary": summary_payload["summary"],
        "tests": inspected_tests,
    }


def summarize_evidence(
    path: str = ".reinwright-report/evidence.json",
    format: str = "markdown",
) -> dict[str, Any] | str:
    """Render a PR-ready Markdown, JSON, or text summary from Reinwright evidence."""
    if not isinstance(format, str) or format not in _ALLOWED_SUMMARY_FORMATS:
        raise ValueError(
            f"format must be one of {sorted(_ALLOWED_SUMMARY_FORMATS)}, got {format!r}"
        )
    target = _validate_evidence_path(path)
    evidences = _load_summary_evidences(target)

    if format == "markdown":
        return _redact_text(format_markdown_summary(evidences))
    if format == "json":
        return _redact_nested(build_summary_payload(evidences))
    return _redact_text(format_terminal_summary(evidences))


# ---------------------------------------------------------------------------
# MCP Tool Registry & JSON Schema Definitions
# ---------------------------------------------------------------------------

TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "probe_url_zero_trust",
        "description": (
            "Run a live headless Chromium Zero-Trust probe against an HTTP/HTTPS URL at $0.00 "
            "LLM cost (0 LLM calls). Reports HTTP 5xx/4xx responses, failed requests, console "
            "and uncaught page errors, Core Web Vitals, WCAG 2.1 A/AA accessibility violations, "
            "and security hygiene findings (headers, cookies, redacted secret leaks)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target HTTP or HTTPS URL to probe.",
                },
                "check_a11y": {
                    "type": "boolean",
                    "default": True,
                    "description": "Run WCAG 2.1 Level A/AA accessibility audit.",
                },
                "check_security": {
                    "type": "boolean",
                    "default": True,
                    "description": "Run deterministic security headers, cookies, and secret leak audit.",
                },
                "check_web_vitals": {
                    "type": "boolean",
                    "default": True,
                    "description": "Collect Core Web Vitals and page resource telemetry.",
                },
                "timeout_ms": {
                    "type": "integer",
                    "default": 15000,
                    "minimum": 1,
                    "description": "Navigation and browser timeout in milliseconds.",
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "run_zero_trust_tests",
        "description": (
            "Execute Reinwright pytest Zero-Trust tests with strict argument allowlisting and "
            "replay-first defaults (--reinwright-cache=replay)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Pytest file, directory, or nodeid target (e.g. 'tests/test_app.py').",
                },
                "cache_mode": {
                    "type": "string",
                    "enum": ["off", "record", "replay", "heal"],
                    "default": "replay",
                    "description": "Reinwright replay cache mode (default: 'replay').",
                },
                "report_dir": {
                    "type": "string",
                    "default": ".reinwright-report",
                    "description": "Output directory for evidence.json and report.html.",
                },
                "extra_args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Optional allowlisted pytest flags (-k, -m, -n, -q, -v, -vv, -s, -x, "
                        "--maxfail=..., --tb=..., --lf, --ff, --no-header, --reinwright-trace=..., "
                        "--reinwright-screenshots=..., --reinwright-browser=..., "
                        "--reinwright-max-steps=..., --reinwright-timeout=..., "
                        "--reinwright-oracle-guard=..., --reinwright-platform=..., "
                        "--reinwright-device=..., --reinwright-api-base-url=..., "
                        "--reinwright-cache-dir=..., --reinwright-junit=..., "
                        "--reinwright-sarif=..., --reinwright-provider=..., "
                        "--reinwright-model=...)."
                    ),
                },
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "inspect_evidence",
        "description": (
            "Inspect anonymized and secret-redacted Reinwright evidence.json records including "
            "Zero-Trust invariant violations, failed HTTP requests, WCAG 2.1 A11y violations, "
            "redacted security findings, LLM token/cost telemetry, healed steps, and trace paths."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "default": ".reinwright-report/evidence.json",
                    "description": "Path to evidence.json or report directory.",
                },
                "only_failed": {
                    "type": "boolean",
                    "default": False,
                    "description": "When true, return only failed, errored, or Zero-Trust-violated tests.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "summarize_evidence",
        "description": (
            "Generate a ready-to-paste Markdown, JSON, or terminal text summary from Reinwright "
            "evidence artifacts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "default": ".reinwright-report/evidence.json",
                    "description": "Path to evidence.json or report directory.",
                },
                "format": {
                    "type": "string",
                    "enum": ["markdown", "json", "text"],
                    "default": "markdown",
                    "description": "Rendered summary format: 'markdown', 'json', or 'text'.",
                },
            },
            "additionalProperties": False,
        },
    },
)

_TOOL_SCHEMAS_BY_NAME: dict[str, dict[str, Any]] = {
    tool["name"]: tool["inputSchema"] for tool in TOOL_DEFINITIONS
}


def _check_json_type(value: Any, expected_type: str) -> bool:
    """Return True if *value* conforms to JSON Schema primitive *expected_type*."""
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return True


def _validate_tool_arguments(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Validate MCP ``tools/call`` arguments against the tool's JSON Schema."""
    schema = _TOOL_SCHEMAS_BY_NAME.get(tool_name)
    if schema is None:
        raise _InvalidParamsError(f"Unknown tool: {tool_name!r}")

    properties: dict[str, dict[str, Any]] = schema.get("properties", {})
    required: Sequence[str] = schema.get("required", ())

    for req_key in required:
        if req_key not in arguments:
            raise _InvalidParamsError(f"Missing required argument {req_key!r} for tool {tool_name!r}.")

    for key, val in arguments.items():
        if key not in properties:
            raise _InvalidParamsError(f"Unexpected argument {key!r} for tool {tool_name!r}.")
        prop_schema = properties[key]
        expected_type = prop_schema.get("type")
        if expected_type and not _check_json_type(val, expected_type):
            raise _InvalidParamsError(
                f"Argument {key!r} for tool {tool_name!r} must be of type {expected_type!r}."
            )
        if expected_type == "array" and isinstance(val, list):
            item_type = prop_schema.get("items", {}).get("type")
            if item_type and any(not _check_json_type(item, item_type) for item in val):
                raise _InvalidParamsError(
                    f"All items in {key!r} for tool {tool_name!r} must be of type {item_type!r}."
                )

    return dict(arguments)


# ---------------------------------------------------------------------------
# JSON-RPC 2.0 MCP Server & Stdio Transport
# ---------------------------------------------------------------------------


def _jsonrpc_result(msg_id: Any, result: Any) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "result": result,
    }


def _jsonrpc_error(msg_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    error_obj: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error_obj["data"] = data
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": error_obj,
    }


class ReinwrightMCPServer:
    """Zero-Dependency JSON-RPC 2.0 MCP server for Reinwright."""

    def __init__(self, *, allow_private_network: bool = False) -> None:
        self._initialized = False
        self._allow_private_network = bool(allow_private_network)
        self._tool_handlers: dict[str, Callable[..., Any]] = {
            "probe_url_zero_trust": self._handle_probe_url_zero_trust,
            "run_zero_trust_tests": self._handle_run_zero_trust_tests,
            "inspect_evidence": inspect_evidence,
            "summarize_evidence": summarize_evidence,
        }

    @property
    def allow_private_network(self) -> bool:
        """Whether RFC 1918 / private network SSRF targets are permitted."""
        return self._allow_private_network

    def _handle_probe_url_zero_trust(self, **kwargs: Any) -> dict[str, Any]:
        return probe_url_zero_trust(
            **kwargs, allow_private_network=self._allow_private_network
        )

    def _handle_run_zero_trust_tests(self, **kwargs: Any) -> dict[str, Any]:
        return run_zero_trust_tests(
            **kwargs, allow_private_network=self._allow_private_network
        )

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
            with contextlib.redirect_stdout(sys.stderr):
                output = handler(**validated_args)
        except Exception as exc:
            _stderr_log(f"tool {name!r} failed: {exc}")
            error_text = json.dumps({"error": _redact_text(str(exc))}, indent=2)
            return {
                "content": [{"type": "text", "text": error_text}],
                "isError": True,
            }

        text = output if isinstance(output, str) else json.dumps(output, indent=2, default=str)

        return {
            "content": [{"type": "text", "text": text}],
            "isError": False,
        }

    def handle_message(self, raw_message: str | bytes | bytearray | dict[str, Any]) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 request or notification.

        Returns a JSON-RPC 2.0 response dict, or ``None`` for notifications that
        must not produce a response.
        """
        if isinstance(raw_message, (str, bytes, bytearray)):
            try:
                message: Any = json.loads(raw_message)
            except json.JSONDecodeError as exc:
                return _jsonrpc_error(None, JSONRPC_PARSE_ERROR, f"Parse error: {exc.msg}")
        else:
            message = raw_message

        if not isinstance(message, dict):
            return _jsonrpc_error(None, JSONRPC_INVALID_REQUEST, "Invalid Request: expected JSON object.")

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
            if not has_id:
                return None
            return _jsonrpc_result(msg_id, {})

        if method == "initialize":
            if params is not None and not isinstance(params, dict):
                return _jsonrpc_error(msg_id, JSONRPC_INVALID_PARAMS, "Invalid params: expected object.")
            self._initialized = True
            result = {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": __version__,
                },
            }
            if not has_id:
                return None
            return _jsonrpc_result(msg_id, result)

        if method == "ping":
            if not has_id:
                return None
            return _jsonrpc_result(msg_id, {})

        if method == "tools/list":
            if params is not None and not isinstance(params, dict):
                return _jsonrpc_error(msg_id, JSONRPC_INVALID_PARAMS, "Invalid params: expected object.")
            if not has_id:
                return None
            return _jsonrpc_result(msg_id, {"tools": self.list_tools()})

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
            tool_name = params.get("name")
            tool_args = params.get("arguments")
            try:
                tool_result = self.call_tool(tool_name, tool_args)  # type: ignore[arg-type]
            except _InvalidParamsError as exc:
                if not has_id:
                    return None
                return _jsonrpc_error(msg_id, JSONRPC_INVALID_PARAMS, str(exc))
            if not has_id:
                return None
            return _jsonrpc_result(msg_id, tool_result)

        # Ignore unknown notifications without id per JSON-RPC 2.0
        if not has_id:
            return None

        return _jsonrpc_error(msg_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method!r}")


_FramingStyle = Literal["content-length", "ndjson"]


def _resolve_io_stream(stream: Any) -> tuple[Any, bool]:
    """Return ``(underlying_stream, is_binary)``, preferring ``.buffer`` when present."""
    buf = getattr(stream, "buffer", None)
    if buf is not None:
        return buf, True
    if isinstance(stream, (io.BufferedIOBase, io.RawIOBase)):
        return stream, True
    mode = getattr(stream, "mode", "")
    if isinstance(mode, str) and "b" in mode:
        return stream, True
    return stream, False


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
    """Read *byte_count* UTF-8 bytes from a text stream without overshooting."""
    chunks: list[str] = []
    collected_bytes = 0
    while collected_bytes < byte_count:
        remaining = byte_count - collected_bytes
        # At most 4 UTF-8 bytes per Unicode code point, so remaining // 4 never overshoots.
        chars_to_read = max(1, remaining // 4)
        chunk = stream.read(chars_to_read)
        if not chunk:
            break
        chunks.append(chunk)
        collected_bytes += len(chunk.encode("utf-8"))
    return "".join(chunks)


def _read_next_message_with_framing(
    stream: Any,
    *,
    is_binary: bool,
    max_content_length: int = MAX_CONTENT_LENGTH_BYTES,
) -> tuple[str | None, _FramingStyle]:
    """Read one NDJSON or ``Content-Length``-framed JSON-RPC message plus its framing style."""
    if is_binary:
        while True:
            line = stream.readline(max_content_length + 1)
            if not line:
                return None, "ndjson"
            if len(line) > max_content_length and not line.endswith(b"\n"):
                raise _MessageTooLargeError(
                    f"Message size exceeds maximum allowed limit of {max_content_length} bytes.",
                    framing="ndjson",
                )
            stripped = line.strip()
            if not stripped:
                continue
            if len(stripped) > max_content_length:
                raise _MessageTooLargeError(
                    f"Message size ({len(stripped)} bytes) exceeds maximum allowed limit of "
                    f"{max_content_length} bytes.",
                    framing="ndjson",
                )

            lower = stripped.lower()
            if lower.startswith((b"content-length:", b"content-type:")):
                headers: dict[bytes, bytes] = {}
                cur_line = stripped
                while True:
                    if b":" in cur_line:
                        h_name, h_val = cur_line.split(b":", 1)
                        headers[h_name.strip().lower()] = h_val.strip()
                    next_line = stream.readline(max_content_length + 1)
                    if not next_line or not next_line.strip():
                        break
                    cur_line = next_line.strip()

                raw_len = headers.get(b"content-length")
                if raw_len is None:
                    continue
                try:
                    content_length = int(raw_len)
                except ValueError:
                    return stripped.decode("utf-8", errors="replace"), "content-length"
                if content_length <= 0:
                    continue
                if content_length > max_content_length:
                    raise _MessageTooLargeError(
                        f"Content-Length ({content_length} bytes) exceeds maximum allowed limit "
                        f"of {max_content_length} bytes.",
                        framing="content-length",
                    )
                payload_bytes = _read_exact_bytes(stream, content_length)
                return payload_bytes.decode("utf-8", errors="replace"), "content-length"

            return stripped.decode("utf-8", errors="replace"), "ndjson"

    # Text stream fallback (e.g., io.StringIO injected by unit tests)
    while True:
        line_str = stream.readline(max_content_length + 1)
        if line_str == "":
            return None, "ndjson"
        if len(line_str) > max_content_length and not line_str.endswith("\n"):
            raise _MessageTooLargeError(
                f"Message size exceeds maximum allowed limit of {max_content_length} bytes.",
                framing="ndjson",
            )
        stripped_str = line_str.strip()
        if not stripped_str:
            continue
        encoded_line_len = len(stripped_str.encode("utf-8"))
        if encoded_line_len > max_content_length:
            raise _MessageTooLargeError(
                f"Message size ({encoded_line_len} bytes) exceeds maximum allowed limit of "
                f"{max_content_length} bytes.",
                framing="ndjson",
            )

        lower_str = stripped_str.lower()
        if lower_str.startswith(("content-length:", "content-type:")):
            str_headers: dict[str, str] = {}
            cur_str = stripped_str
            while True:
                if ":" in cur_str:
                    h_name_s, h_val_s = cur_str.split(":", 1)
                    str_headers[h_name_s.strip().lower()] = h_val_s.strip()
                next_str = stream.readline(max_content_length + 1)
                if next_str == "" or next_str.strip() == "":
                    break
                cur_str = next_str.strip()

            raw_len_s = str_headers.get("content-length")
            if raw_len_s is None:
                continue
            try:
                content_length = int(raw_len_s)
            except ValueError:
                return stripped_str, "content-length"
            if content_length <= 0:
                continue
            if content_length > max_content_length:
                raise _MessageTooLargeError(
                    f"Content-Length ({content_length} bytes) exceeds maximum allowed limit "
                    f"of {max_content_length} bytes.",
                    framing="content-length",
                )
            return _read_exact_utf8_bytes(stream, content_length), "content-length"

        return stripped_str, "ndjson"


def _read_next_message(
    stream: Any,
    *,
    max_content_length: int = MAX_CONTENT_LENGTH_BYTES,
) -> str | None:
    """Read one newline-delimited or ``Content-Length``-framed JSON-RPC message.

    Returns ``None`` on EOF.
    """
    resolved, is_binary = _resolve_io_stream(stream)
    msg, _ = _read_next_message_with_framing(
        resolved, is_binary=is_binary, max_content_length=max_content_length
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
        if is_binary:
            out_stream.write(frame_bytes)
        else:
            out_stream.write(frame_bytes.decode("utf-8"))
    else:
        if is_binary:
            out_stream.write(body_bytes + b"\n")
        else:
            out_stream.write(body_text + "\n")
    out_stream.flush()


def run_stdio_server(
    stdin: Any | None = None,
    stdout: Any | None = None,
    *,
    server: ReinwrightMCPServer | None = None,
    allow_private_network: bool = False,
    max_content_length: int = MAX_CONTENT_LENGTH_BYTES,
) -> None:
    """Run the Reinwright MCP server loop over stdio until EOF.

    Uses binary ``sys.stdin.buffer`` / ``sys.stdout.buffer`` when available
    (with a clean fallback for text ``StringIO`` streams in unit tests) and
    mirrors each incoming message's framing style (``Content-Length`` vs NDJSON).
    """
    raw_in = stdin if stdin is not None else sys.stdin
    raw_out = stdout if stdout is not None else sys.stdout
    in_stream, in_binary = _resolve_io_stream(raw_in)
    out_stream, out_binary = _resolve_io_stream(raw_out)
    mcp_server = (
        server
        if server is not None
        else ReinwrightMCPServer(allow_private_network=allow_private_network)
    )

    while True:
        try:
            raw_message, framing = _read_next_message_with_framing(
                in_stream,
                is_binary=in_binary,
                max_content_length=max_content_length,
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

        _write_framed_response(
            out_stream,
            response,
            framing=framing,
            is_binary=out_binary,
        )


def build_mcp_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for running the Reinwright MCP server."""
    parser = argparse.ArgumentParser(
        prog="reinwright-mcp",
        description="Start Reinwright's Zero-Dependency MCP server over stdio (JSON-RPC 2.0).",
    )
    parser.add_argument(
        "--allow-private-network",
        action="store_true",
        default=False,
        help=(
            "Opt in to allow probing RFC 1918 / private network targets "
            "(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 0.0.0.0/8, fc00::/7). "
            "Cloud metadata and link-local addresses remain blocked."
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for ``python -m reinwright.harness.mcp_server``."""
    args = build_mcp_parser().parse_args(list(argv) if argv is not None else None)
    run_stdio_server(allow_private_network=bool(args.allow_private_network))
    return 0


__all__ = [
    "JSONRPC_SERVER_NOT_INITIALIZED",
    "MAX_CONTENT_LENGTH_BYTES",
    "MCP_PROTOCOL_VERSION",
    "SERVER_NAME",
    "TOOL_DEFINITIONS",
    "ReinwrightMCPServer",
    "build_mcp_parser",
    "inspect_evidence",
    "main",
    "probe_url_zero_trust",
    "run_stdio_server",
    "run_zero_trust_tests",
    "summarize_evidence",
]


if __name__ == "__main__":
    raise SystemExit(main())
