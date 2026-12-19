"""Model Context Protocol (MCP) server over stdio for Reinwright v2.0.

Supports both the official Python ``mcp`` SDK transport (when installed via
``pip install "reinwright[mcp]"``, lazily imported) and a zero-dependency
Python stdlib JSON-RPC 2.0 fallback transport, with protocol version
negotiation across ``2024-11-05``, ``2025-03-26``, and ``2025-06-18``.

Exposes Reinwright's deterministic Coding-Agent Verification Gate tools to AI
coding agents (Claude Code, Cursor, Antigravity, etc.):

Coding-Agent Verification Gate Tools:
1. ``verify_url`` — Fast deterministic verification gate at ``$0.00`` LLM cost:
   HTTP 4xx/5xx & failed requests, console/page errors, axe-core WCAG 2.1 A/AA
   accessibility audit, security headers audit, and Core Web Vitals.
2. ``verify_flow`` — Safely execute a pytest test target or verify a recorded
   ``.reinwright-cache/*.json`` flow with Playwright Trace ``.zip`` discovery.
3. ``diff_api_contract`` — Compare API traffic or a current OpenAPI spec against
   a baseline OpenAPI 3.x spec or traffic snapshot, categorizing breaking vs
   non-breaking changes.
4. ``inspect_failure`` — Produce compact, coding-agent-ready diagnostic JSON
   with root causes, prioritized ``actionable_fixes``, trace/screenshot
   artifacts, and strict secret/PII redaction.

Compatibility / Zero-Trust Tools:
5. ``probe_url_zero_trust`` — Live headless Chromium Zero-Trust probe at ``$0.00``
   LLM cost (0 LLM calls).
6. ``run_zero_trust_tests`` — Execute pytest Zero-Trust suites safely with strict
   argument validation and replay-first defaults.
7. ``inspect_evidence`` — Inspect anonymized/redacted ``evidence.json`` records.
8. ``summarize_evidence`` — Render PR-ready Markdown, JSON, or terminal text
   summaries from Reinwright evidence artifacts.

Diagnostics are written strictly to ``sys.stderr``; ``sys.stdout`` is reserved
exclusively for MCP JSON-RPC frames.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import inspect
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
from reinwright.contracts.drift import detect_schema_drift, normalize_endpoint_path
from reinwright.contracts.openapi import OpenAPIValidator
from reinwright.contracts.snapshot import (
    build_traffic_snapshot,
    diff_traffic_snapshots,
    load_traffic_schema_snapshot,
)
from reinwright.core.driver import PlaywrightDriver
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.cli import (
    _collect_test_violations,
    _load_summary_evidences,
    build_summary_payload,
    format_markdown_summary,
)
from reinwright.redaction import (
    REDACTED,
    is_sensitive_header_name,
    is_sensitive_key,
    redact_body,
    redact_inline_secrets,
    redact_url,
)
from reinwright.redaction import mask_inline_secrets as _redact_inline_secrets
from reinwright.redaction import redact_headers as _shared_redact_headers
from reinwright.reporter.summary import (
    _dedup_items,
    _ev_token_usage,
    _is_zero_trust_violation,
    format_terminal_summary,
)
from reinwright.types import AgentAction, NetworkRecord, TestEvidence, TestStatus

MCP_PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_MCP_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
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
_ALLOWED_WAIT_UNTIL = frozenset({"load", "domcontentloaded", "networkidle", "commit"})
_ALLOWED_TRANSPORTS = frozenset({"auto", "sdk", "stdlib"})
_OPENAPI_HTTP_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
)
_STANDARD_TRANSPORT_HEADERS = frozenset(
    {
        "content-type",
        "content-length",
        "date",
        "server",
        "connection",
        "transfer-encoding",
        "etag",
        "cache-control",
        "vary",
        "keep-alive",
        "x-powered-by",
        "content-encoding",
        "accept-ranges",
        "last-modified",
        "expires",
        "pragma",
        "age",
        "via",
    }
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_COOKIE_HEADER_INLINE_RE = re.compile(
    r"(?i)\b(set-cookie|cookie)\s*[:=]\s*([^\r\n;,\s\"']+)"
)
_SESSION_COOKIE_KV_RE = re.compile(
    r"(?i)\b(session(?:_id|id)?|sid|jsessionid|connect\.sid|phpsessid|csrftoken)\s*=\s*([^\s;,'\"]+)"
)
_TRACE_ZIP_RE = re.compile(r"([A-Za-z0-9_./\\-]+\.zip)\b")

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
        "--reinwright-zero-trust",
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
        "--reinwright-report",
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


def _redact_strict_text(text: str, *, redact_emails: bool = True) -> str:
    """Apply strict secret, cookie, URL credential, and optional email PII redaction."""
    if not text:
        return text
    cleaned = redact_inline_secrets(text)
    cleaned = _redact_inline_secrets(cleaned)
    cleaned = _COOKIE_HEADER_INLINE_RE.sub(rf"\1: {REDACTED}", cleaned)
    cleaned = _SESSION_COOKIE_KV_RE.sub(rf"\1={REDACTED}", cleaned)
    if redact_emails:
        cleaned = _EMAIL_RE.sub(REDACTED, cleaned)
    return cleaned


def _redact_strict_url(url: str, *, redact_emails: bool = True) -> str:
    """Redact credentials, sensitive query params, secrets, and optional emails from a URL."""
    if not url:
        return url
    return _redact_strict_text(redact_url(url), redact_emails=redact_emails)


def _redact_strict_nested(value: Any, *, redact_emails: bool = True) -> Any:
    """Recursively redact secrets, sensitive dict keys, cookies, and optional emails."""
    if isinstance(value, str):
        return _redact_strict_text(value, redact_emails=redact_emails)
    if isinstance(value, list):
        return [_redact_strict_nested(item, redact_emails=redact_emails) for item in value]
    if isinstance(value, dict):
        redacted_body = redact_body(value)
        if not isinstance(redacted_body, dict):
            return _redact_strict_text(str(redacted_body), redact_emails=redact_emails)
        out: dict[str, Any] = {}
        for k, v in redacted_body.items():
            key_str = str(k)
            if is_sensitive_key(key_str) or is_sensitive_header_name(key_str):
                out[key_str] = REDACTED
            else:
                out[key_str] = _redact_strict_nested(v, redact_emails=redact_emails)
        return out
    return value


def negotiate_protocol_version(requested: str | None) -> str:
    """Negotiate an MCP protocol version against ``SUPPORTED_MCP_PROTOCOL_VERSIONS``.

    - If *requested* is in ``SUPPORTED_MCP_PROTOCOL_VERSIONS``, returns *requested*.
    - If *requested* is omitted or blank, returns ``MCP_PROTOCOL_VERSION`` for
      backward compatibility with legacy clients.
    - If *requested* is an unsupported version string, returns the latest supported
      protocol version (``SUPPORTED_MCP_PROTOCOL_VERSIONS[0]``).
    """
    if requested is None:
        return MCP_PROTOCOL_VERSION
    if not isinstance(requested, str):
        return SUPPORTED_MCP_PROTOCOL_VERSIONS[0]
    cleaned = requested.strip()
    if not cleaned:
        return MCP_PROTOCOL_VERSION
    if cleaned in SUPPORTED_MCP_PROTOCOL_VERSIONS:
        return cleaned
    return SUPPORTED_MCP_PROTOCOL_VERSIONS[0]


def _validate_workspace_file(raw_path: str, *, field_name: str) -> Path:
    """Validate that *raw_path* is a non-empty existing file inside the workspace root."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    cleaned = raw_path.strip()
    if any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"{field_name} must not contain null bytes or newlines.")
    if _PATH_METACHARS_RE.search(cleaned):
        raise ValueError(f"{field_name} contains disallowed characters: {cleaned!r}")
    resolved = _ensure_within_workspace(cleaned, field_name=field_name)
    if not resolved.is_file():
        raise FileNotFoundError(f"{field_name} file does not exist: {resolved}")
    return resolved


def _discover_trace_paths(
    evidence_dir: Path,
    evidences: Sequence[TestEvidence] = (),
    extra_text: str = "",
) -> list[str]:
    """Discover deduplicated Playwright ``.zip`` trace paths confined to the workspace."""
    workspace_root = _get_workspace_root()
    discovered: list[str] = []
    seen: set[str] = set()

    def _add_candidate(raw: str) -> None:
        cleaned = raw.strip()
        if not cleaned or not cleaned.lower().endswith(".zip"):
            return
        try:
            resolved = _ensure_within_workspace(cleaned, field_name="trace_path")
        except ValueError:
            return
        key = str(resolved)
        if key not in seen:
            seen.add(key)
            discovered.append(key)

    for ev in evidences:
        if isinstance(ev.metadata, Mapping):
            tp = ev.metadata.get("trace_path")
            if isinstance(tp, str) and tp.strip():
                _add_candidate(tp)

    if evidence_dir.is_dir():
        for zip_file in sorted(evidence_dir.rglob("*.zip")):
            try:
                resolved = zip_file.resolve()
                if resolved.is_relative_to(workspace_root):
                    key = str(resolved)
                    if key not in seen:
                        seen.add(key)
                        discovered.append(key)
            except OSError:
                continue

    if extra_text:
        for match in _TRACE_ZIP_RE.finditer(extra_text):
            _add_candidate(match.group(1))

    return discovered


def _discover_screenshot_paths(
    evidence_dir: Path,
    ev: TestEvidence,
) -> list[str]:
    """Discover deduplicated screenshot artifact paths for a single ``TestEvidence``."""
    workspace_root = _get_workspace_root()
    discovered: list[str] = []
    seen: set[str] = set()

    def _add(raw: str) -> None:
        cleaned = raw.strip()
        if not cleaned:
            return
        try:
            resolved = _ensure_within_workspace(cleaned, field_name="screenshot_path")
        except ValueError:
            return
        key = str(resolved)
        if key not in seen:
            seen.add(key)
            discovered.append(key)

    if isinstance(ev.metadata, Mapping):
        for meta_key in ("screenshot_paths", "screenshots"):
            val = ev.metadata.get(meta_key)
            if isinstance(val, list):
                for item in val:
                    if isinstance(item, str):
                        _add(item)
        single = ev.metadata.get("screenshot_path")
        if isinstance(single, str):
            _add(single)

    for step in ev.steps:
        outcome = getattr(step, "outcome", None)
        sp = getattr(outcome, "screenshot_path", None)
        if isinstance(sp, str) and sp.strip():
            _add(sp)

    screenshots_dir = evidence_dir / "screenshots"
    if screenshots_dir.is_dir():
        stem_hint = re.sub(r"[^A-Za-z0-9_.-]+", "_", ev.test_name.split("::")[-1]).strip("_")
        for img_file in sorted(screenshots_dir.rglob("*.png")):
            try:
                resolved = img_file.resolve()
                if resolved.is_relative_to(workspace_root) and (
                    not stem_hint or stem_hint.lower() in resolved.name.lower()
                ):
                    key = str(resolved)
                    if key not in seen:
                        seen.add(key)
                        discovered.append(key)
            except OSError:
                continue

    return discovered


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

    if flag in {
        "--reinwright-cache-dir",
        "--reinwright-junit",
        "--reinwright-report",
        "--reinwright-sarif",
    }:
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
# 4 Coding-Agent Verification Gate MCP Tools (v2.0)
# ---------------------------------------------------------------------------


def _suggest_security_header_fix(rule_id: str, category: str) -> str:
    low = rule_id.lower()
    if "hsts" in low or "strict-transport-security" in low:
        return "Add header `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses."
    if "csp" in low or "content-security-policy" in low:
        return "Add a strict `Content-Security-Policy` response header (e.g. `default-src 'self'`)."
    if "x-content-type-options" in low or "nosniff" in low:
        return "Add response header `X-Content-Type-Options: nosniff`."
    if "x-frame-options" in low or "frame" in low:
        return "Add response header `X-Frame-Options: DENY` (or `frame-ancestors 'none'` in CSP)."
    if "referrer-policy" in low or "referrer" in low:
        return "Add response header `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`."
    if "cookie" in category.lower() or "cookie" in low:
        return "Set `Secure`, `HttpOnly`, and `SameSite=Lax` (or `Strict`) flags on session cookies."
    if "secret" in category.lower() or "secret" in low:
        return "Remove exposed credentials/API keys from client-facing responses, storage, or logs and rotate the leaked secret."
    return "Configure the missing security header or harden the flagged security control on the server response."


def _suggest_a11y_fix(rule_id: str, selector: str) -> str:
    low = rule_id.lower()
    if "alt" in low:
        return f"Add a descriptive `alt` attribute (or `alt=\"\"` if decorative) to `{selector or '<img>'}`."
    if "label" in low:
        return f"Associate a visible `<label for=...>` or `aria-label` with `{selector or 'the form control'}`."
    if "button-name" in low:
        return f"Provide accessible text or `aria-label` for button `{selector or '<button>'}`."
    if "link-name" in low:
        return f"Add descriptive link text or `aria-label` for `{selector or '<a>'}`."
    if "html-has-lang" in low:
        return "Add a valid `lang` attribute to the root `<html>` element (e.g. `<html lang=\"en\">`)."
    if "contrast" in low:
        return f"Increase foreground/background color contrast on `{selector or 'the element'}` to meet WCAG 2.1 AA (>= 4.5:1 normal text, >= 3:1 large text)."
    if "heading" in low:
        return f"Fix heading hierarchy around `{selector or 'headings'}` so heading levels do not skip."
    if "duplicate-id" in low:
        return f"Ensure `id` attributes are unique across the DOM (conflict on `{selector or 'duplicate id'}`)."
    return f"Resolve WCAG violation `{rule_id}` on `{selector or 'the target element'}`."


def verify_url(
    url: str,
    timeout_s: float = 15.0,
    wait_until: str = "load",
    check_a11y: bool = True,
    check_security: bool = True,
    check_vitals: bool = True,
    check_4xx: bool = True,
    max_lcp_ms: float | None = None,
    max_cls: float | None = None,
    allow_private_hosts: bool = False,
    *,
    allow_private_network: bool = False,
) -> dict[str, Any]:
    """Fast deterministic verification gate for coding agents at ``$0.00`` LLM cost.

    Runs deterministic browser checks against *url*: HTTP 4xx/5xx & failed
    requests, ``console.error``, uncaught ``pageerror``, axe-core WCAG 2.1 A/AA
    accessibility audit (with graceful fallback to the built-in minimal engine
    when ``axe-playwright-python`` is not installed), security headers & hygiene
    audit, and Core Web Vitals with optional ``max_lcp_ms`` / ``max_cls`` gates.
    """
    effective_allow_private = bool(allow_private_hosts or allow_private_network)
    normalized_url = _validate_http_url(url, allow_private_network=effective_allow_private)

    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or timeout_s <= 0:
        raise ValueError("timeout_s must be a positive number.")
    if not isinstance(wait_until, str) or wait_until not in _ALLOWED_WAIT_UNTIL:
        raise ValueError(
            f"wait_until must be one of {sorted(_ALLOWED_WAIT_UNTIL)}, got {wait_until!r}"
        )
    if max_lcp_ms is not None and (
        isinstance(max_lcp_ms, bool) or not isinstance(max_lcp_ms, (int, float)) or max_lcp_ms < 0
    ):
        raise ValueError("max_lcp_ms must be a non-negative number.")
    if max_cls is not None and (
        isinstance(max_cls, bool) or not isinstance(max_cls, (int, float)) or max_cls < 0
    ):
        raise ValueError("max_cls must be a non-negative number.")

    timeout_ms = max(1, int(round(float(timeout_s) * 1000)))

    try:
        driver = PlaywrightDriver.launch(
            headless=True,
            timeout_ms=timeout_ms,
            include_screenshots=False,
        )
    except Exception as exc:
        raise RuntimeError(
            "Unable to launch Playwright Chromium browser for verify_url. "
            "Ensure Playwright and Chromium are installed (`playwright install chromium`). "
            f"Cause: {exc}"
        ) from exc

    try:
        harness = AssertionHarness(
            driver,
            test_name=f"mcp_verify_url:{_redact_strict_url(normalized_url, redact_emails=False)}",
        )
        harness.invariants(
            no_console_errors=True,
            no_page_errors=True,
            no_5xx=True,
            no_4xx=bool(check_4xx),
        )
        _install_ssrf_route_guard(driver, allow_private_network=effective_allow_private)

        try:
            driver.goto(normalized_url, wait_until=wait_until)  # type: ignore[arg-type]
        except TypeError:
            driver.goto(normalized_url)

        raw_final_url = driver.current_url() or normalized_url
        if raw_final_url and not raw_final_url.lower().startswith("about:"):
            _validate_http_url(raw_final_url, allow_private_network=effective_allow_private)
        final_url = _redact_strict_url(raw_final_url)
        title = _redact_strict_text(driver.title() or "")

        web_vitals_payload: dict[str, Any] | None = None
        vitals_budget_violations: list[dict[str, Any]] = []
        if check_vitals:
            try:
                vitals = harness.collect_web_vitals()
                web_vitals_payload = _redact_strict_nested(vitals.model_dump(mode="json"))
                if (
                    max_lcp_ms is not None
                    and vitals.lcp_ms is not None
                    and vitals.lcp_ms > float(max_lcp_ms)
                ):
                    vitals_budget_violations.append(
                        {
                            "metric": "lcp_ms",
                            "actual": round(vitals.lcp_ms, 2),
                            "threshold": float(max_lcp_ms),
                            "message": (
                                f"LCP {vitals.lcp_ms:.1f}ms exceeded budget max_lcp_ms={float(max_lcp_ms):.1f}ms."
                            ),
                        }
                    )
                if (
                    max_cls is not None
                    and vitals.cls is not None
                    and vitals.cls > float(max_cls)
                ):
                    vitals_budget_violations.append(
                        {
                            "metric": "cls",
                            "actual": round(vitals.cls, 4),
                            "threshold": float(max_cls),
                            "message": (
                                f"CLS {vitals.cls:.4f} exceeded budget max_cls={float(max_cls):.4f}."
                            ),
                        }
                    )
                if web_vitals_payload is not None and vitals_budget_violations:
                    web_vitals_payload["budget_violations"] = vitals_budget_violations
            except Exception as exc:
                _stderr_log(f"web_vitals collection skipped for {final_url}: {exc}")
                web_vitals_payload = None

        a11y_payload: dict[str, Any] | None = None
        if check_a11y:
            from reinwright.audits.a11y import run_a11y_audit

            a11y_engine = "axe"
            a11y_report = None
            try:
                a11y_report = run_a11y_audit(driver, engine="axe")
            except ImportError:
                a11y_engine = "minimal"
                try:
                    a11y_report = run_a11y_audit(driver, engine="minimal")
                except Exception as fallback_exc:
                    _stderr_log(f"a11y minimal audit skipped for {final_url}: {fallback_exc}")
            except Exception as exc:
                a11y_engine = "minimal"
                try:
                    a11y_report = run_a11y_audit(driver, engine="minimal")
                except Exception:
                    _stderr_log(f"a11y audit skipped for {final_url}: {exc}")

            if a11y_report is not None:
                with harness._lock:
                    harness._a11y_reports.append(a11y_report)
                a11y_items = [
                    {
                        "rule_id": v.rule_id,
                        "wcag": v.wcag,
                        "impact": v.impact.value,
                        "selector": _redact_strict_text(v.selector),
                        "message": _redact_strict_text(v.message),
                        "help_url": v.help_url,
                    }
                    for v in a11y_report.violations
                ]
                a11y_payload = {
                    "passed": a11y_report.passed,
                    "engine": a11y_engine,
                    "min_impact": a11y_report.min_impact.value,
                    "violation_count": len(a11y_items),
                    "items": a11y_items,
                }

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
                            "location": _redact_strict_text(f.location),
                            "message": _redact_strict_text(f.message),
                            "redacted_evidence": _redact_strict_text(f.redacted_evidence),
                        }
                        for f in sec_report.findings
                    ],
                }
            except Exception as exc:
                _stderr_log(f"security audit skipped for {final_url}: {exc}")
                security_payload = None

        report = harness.evaluate()

        http_errors: list[dict[str, Any]] = []
        failed_request_count = 0
        for rec in harness.network_records:
            safe_rec_url = _redact_strict_url(rec.url)
            if rec.status is not None and rec.status >= 500:
                http_errors.append(
                    {
                        "kind": "http_5xx",
                        "method": rec.method,
                        "url": safe_rec_url,
                        "status": rec.status,
                        "duration_ms": round(rec.duration_ms, 2),
                        "resource_type": rec.resource_type,
                    }
                )
            elif check_4xx and rec.status is not None and 400 <= rec.status < 500:
                http_errors.append(
                    {
                        "kind": "http_4xx",
                        "method": rec.method,
                        "url": safe_rec_url,
                        "status": rec.status,
                        "duration_ms": round(rec.duration_ms, 2),
                        "resource_type": rec.resource_type,
                    }
                )
            if rec.failed:
                failed_request_count += 1
                http_errors.append(
                    {
                        "kind": "failed_request",
                        "method": rec.method,
                        "url": safe_rec_url,
                        "status": rec.status,
                        "failure_text": _redact_strict_text(rec.failure_text or ""),
                        "resource_type": rec.resource_type,
                    }
                )

        console_errors = [_redact_strict_text(err) for err in harness.console_errors]
        page_errors = [_redact_strict_text(err) for err in harness.page_errors]

        actionable_issues: list[dict[str, Any]] = []
        for err in http_errors:
            kind = err["kind"]
            if kind == "http_5xx":
                actionable_issues.append(
                    {
                        "category": "backend_5xx",
                        "severity": "critical",
                        "target": f"{err['method']} {err['url']}",
                        "problem": f"Server returned HTTP {err['status']} for {err['method']} {err['url']}.",
                        "suggested_fix": "Inspect server route handler and application logs to fix the unhandled 5xx error.",
                    }
                )
            elif kind == "http_4xx":
                actionable_issues.append(
                    {
                        "category": "http_4xx",
                        "severity": "high",
                        "target": f"{err['method']} {err['url']}",
                        "problem": f"Client/API request returned HTTP {err['status']} for {err['method']} {err['url']}.",
                        "suggested_fix": "Verify route path, auth headers, or asset availability for this 4xx response.",
                    }
                )
            else:
                actionable_issues.append(
                    {
                        "category": "http_4xx",
                        "severity": "high",
                        "target": f"{err['method']} {err['url']}",
                        "problem": f"Network request failed: {err.get('failure_text') or 'request aborted'}.",
                        "suggested_fix": "Verify upstream service availability, CORS/TLS configuration, and request URL.",
                    }
                )

        for perr in page_errors:
            actionable_issues.append(
                {
                    "category": "frontend_page_error",
                    "severity": "critical",
                    "target": final_url,
                    "problem": f"Uncaught page error: {perr}",
                    "suggested_fix": "Fix the uncaught JavaScript exception in frontend application code.",
                }
            )

        for cerr in console_errors:
            actionable_issues.append(
                {
                    "category": "console_error",
                    "severity": "medium",
                    "target": final_url,
                    "problem": f"Browser console.error: {cerr}",
                    "suggested_fix": "Resolve the runtime error logged to `console.error`.",
                }
            )

        if a11y_payload is not None and not a11y_payload["passed"]:
            for item in a11y_payload["items"]:
                actionable_issues.append(
                    {
                        "category": "a11y_violation",
                        "severity": "high"
                        if item["impact"] in {"critical", "serious"}
                        else "medium",
                        "target": item["selector"] or final_url,
                        "problem": f"[{item['rule_id']} / WCAG {item['wcag']}] {item['message']}",
                        "suggested_fix": _suggest_a11y_fix(item["rule_id"], item["selector"]),
                    }
                )

        if security_payload is not None and not security_payload["passed"]:
            for finding in security_payload["findings"]:
                actionable_issues.append(
                    {
                        "category": "security_header",
                        "severity": finding["severity"],
                        "target": finding["location"] or final_url,
                        "problem": f"[{finding['rule_id']}] {finding['message']}",
                        "suggested_fix": _suggest_security_header_fix(
                            finding["rule_id"], finding["category"]
                        ),
                    }
                )

        for vb in vitals_budget_violations:
            actionable_issues.append(
                {
                    "category": "perf_budget",
                    "severity": "medium",
                    "target": final_url,
                    "problem": vb["message"],
                    "suggested_fix": (
                        "Optimize render-blocking assets, hero image preloading, or layout shift stability "
                        f"to bring `{vb['metric']}` within threshold {vb['threshold']}."
                    ),
                }
            )

        a11y_ok = a11y_payload is None or bool(a11y_payload["passed"])
        sec_ok = security_payload is None or bool(security_payload["passed"])
        passed = bool(
            report.passed
            and failed_request_count == 0
            and not vitals_budget_violations
            and a11y_ok
            and sec_ok
        )
        gate_status = "PASS" if passed else "FAIL"

        safe_input_url = _redact_strict_url(normalized_url)
        if passed:
            summary = (
                f"PASS: {safe_input_url} passed all deterministic verification checks "
                "(0 HTTP errors, 0 console/page errors, 0 blocking A11y/security/vitals issues)."
            )
        else:
            parts: list[str] = []
            if http_errors:
                parts.append(f"{len(http_errors)} HTTP/network error(s)")
            if page_errors:
                parts.append(f"{len(page_errors)} page error(s)")
            if console_errors:
                parts.append(f"{len(console_errors)} console error(s)")
            if a11y_payload is not None and not a11y_payload["passed"]:
                parts.append(f"{a11y_payload['violation_count']} A11y violation(s)")
            if security_payload is not None and not security_payload["passed"]:
                parts.append(f"{security_payload['finding_count']} security finding(s)")
            if vitals_budget_violations:
                parts.append(f"{len(vitals_budget_violations)} Web Vitals budget violation(s)")
            detail = ", ".join(parts) if parts else f"{len(actionable_issues)} issue(s)"
            summary = f"FAIL: {safe_input_url} failed verification gate — {detail}."

        return {
            "gate_status": gate_status,
            "passed": passed,
            "url": safe_input_url,
            "final_url": final_url,
            "title": title,
            "summary": _redact_strict_text(summary),
            "http_errors": http_errors,
            "console_errors": console_errors,
            "page_errors": page_errors,
            "a11y": a11y_payload,
            "security_headers": security_payload,
            "web_vitals": web_vitals_payload,
            "actionable_issues": actionable_issues,
            "llm_cost_usd": 0.0,
        }
    finally:
        with contextlib.suppress(Exception):
            driver.close()


def _extract_pytest_failure_lines(stdout: str, stderr: str) -> list[dict[str, Any]]:
    """Extract concise redacted failure summaries from pytest stdout/stderr."""
    failures: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in (stdout + "\n" + stderr).splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(("FAILED ", "ERROR ", "E   ")):
            redacted = _redact_strict_text(stripped)
            if redacted not in seen:
                seen.add(redacted)
                failures.append(
                    {
                        "category": "pytest_failure",
                        "message": redacted,
                    }
                )
            if len(failures) >= 20:
                break
    return failures


def verify_flow(
    target: str,
    cache_mode: str = "replay",
    trace: str = "on-failure",
    evidence_dir: str = ".reinwright-report",
    extra_args: list[str] | None = None,
    timeout_s: float = 120.0,
    *,
    allow_private_network: bool = False,
    replay_runner: Callable[[Path, dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute a pytest flow target OR validate/replay a ``.reinwright-cache/*.json`` file.

    Applies strict workspace confinement, argument allowlisting, replay-first
    defaults, and surfaces discovered Playwright Trace ``.zip`` paths.
    """
    workspace_root = _get_workspace_root()
    safe_target = _validate_target(target)
    if not isinstance(cache_mode, str) or cache_mode not in _ALLOWED_CACHE_MODES:
        raise ValueError(
            f"cache_mode must be one of {sorted(_ALLOWED_CACHE_MODES)}, got {cache_mode!r}"
        )
    if not isinstance(trace, str) or trace not in _ALLOWED_TRACE_MODES:
        raise ValueError(
            f"trace must be one of {sorted(_ALLOWED_TRACE_MODES)}, got {trace!r}"
        )
    safe_evidence_dir = _validate_report_dir(evidence_dir)
    safe_extra_args = _validate_extra_args(
        extra_args, allow_private_network=allow_private_network
    )
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or timeout_s <= 0:
        raise ValueError("timeout_s must be a positive number.")

    raw_ev_dir = Path(safe_evidence_dir)
    resolved_ev_dir = (
        raw_ev_dir if raw_ev_dir.is_absolute() else (workspace_root / raw_ev_dir)
    ).resolve()

    # Mode 1: Replay cache `.json` verification / replay
    file_part = safe_target.split("::", 1)[0]
    if file_part.lower().endswith(".json") and "::" not in safe_target:
        cache_path = _ensure_within_workspace(file_part, field_name="target")
        if not cache_path.is_file():
            raise FileNotFoundError(f"Replay cache file does not exist: {cache_path}")

        failures: list[dict[str, Any]] = []
        cache_doc: dict[str, Any] = {}
        try:
            decoded = json.loads(cache_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            failures.append(
                {
                    "category": "replay_cache_corrupt",
                    "message": _redact_strict_text(f"Failed to parse replay cache JSON: {exc}"),
                }
            )
            decoded = None

        entries_count = 0
        extractions_count = 0
        test_name: str | None = None

        if decoded is not None:
            if not isinstance(decoded, dict):
                failures.append(
                    {
                        "category": "replay_cache_invalid",
                        "message": "Replay cache root payload must be a JSON object.",
                    }
                )
            else:
                cache_doc = decoded
                raw_test_name = decoded.get("test_name")
                if isinstance(raw_test_name, str) and raw_test_name.strip():
                    test_name = _redact_strict_text(raw_test_name.strip())

                raw_entries = decoded.get("entries")
                if raw_entries is None and "extractions" not in decoded:
                    raw_entries = decoded

                if raw_entries is not None and not isinstance(raw_entries, dict):
                    failures.append(
                        {
                            "category": "replay_cache_invalid",
                            "message": "Replay cache 'entries' must be a JSON object.",
                        }
                    )
                elif isinstance(raw_entries, dict):
                    for key, raw_action in raw_entries.items():
                        entries_count += 1
                        if not isinstance(raw_action, dict):
                            failures.append(
                                {
                                    "category": "replay_cache_entry_invalid",
                                    "target": _redact_strict_text(str(key)),
                                    "message": f"Cache entry {str(key)!r} is not a JSON object.",
                                }
                            )
                            continue
                        try:
                            AgentAction.model_validate(raw_action)
                        except Exception as exc:
                            failures.append(
                                {
                                    "category": "replay_cache_entry_invalid",
                                    "target": _redact_strict_text(str(key)),
                                    "message": _redact_strict_text(
                                        f"Invalid cached action for key {str(key)!r}: {exc}"
                                    ),
                                }
                            )

                raw_extractions = decoded.get("extractions")
                if raw_extractions is not None:
                    if not isinstance(raw_extractions, dict):
                        failures.append(
                            {
                                "category": "replay_cache_invalid",
                                "message": "Replay cache 'extractions' must be a JSON object.",
                            }
                        )
                    else:
                        extractions_count = len(raw_extractions)

                if not failures and entries_count == 0 and extractions_count == 0:
                    failures.append(
                        {
                            "category": "replay_cache_empty",
                            "message": "Replay cache contains 0 recorded action or extraction entries.",
                        }
                    )

        trace_paths = _discover_trace_paths(resolved_ev_dir)
        evidence_path_str: str | None = (
            str(resolved_ev_dir / "evidence.json")
            if (resolved_ev_dir / "evidence.json").is_file()
            else None
        )
        exit_code = 0 if not failures else 1
        summary_msg = (
            f"PASS: Replay cache {safe_target} validated cleanly "
            f"({entries_count} action(s), {extractions_count} extraction(s))."
            if not failures
            else f"FAIL: Replay cache {safe_target} failed validation with {len(failures)} issue(s)."
        )

        if not failures and replay_runner is not None:
            runner_out = replay_runner(cache_path, cache_doc)
            runner_passed = bool(runner_out.get("passed", False))
            exit_code = int(runner_out.get("exit_code", 0 if runner_passed else 1))
            runner_failures = runner_out.get("failures") or []
            failures = [_redact_strict_nested(item) for item in runner_failures]
            if not runner_passed and not failures:
                failures = [
                    {
                        "category": "replay_execution_failed",
                        "message": _redact_strict_text(
                            str(runner_out.get("summary") or "Replay execution failed.")
                        ),
                    }
                ]
            extra_traces = runner_out.get("trace_paths") or []
            for tp in extra_traces:
                if isinstance(tp, str) and tp.lower().endswith(".zip") and tp not in trace_paths:
                    trace_paths.append(tp)
            if isinstance(runner_out.get("evidence_path"), str):
                evidence_path_str = runner_out["evidence_path"]
            summary_msg = _redact_strict_text(
                str(
                    runner_out.get("summary")
                    or (
                        f"PASS: Replay flow {safe_target} succeeded."
                        if runner_passed
                        else f"FAIL: Replay flow {safe_target} failed."
                    )
                )
            )
            passed = runner_passed and exit_code == 0 and not failures
        else:
            passed = exit_code == 0 and not failures

        return {
            "gate_status": "PASS" if passed else "FAIL",
            "passed": passed,
            "mode": "replay_cache",
            "target": _redact_strict_text(safe_target),
            "exit_code": exit_code,
            "summary": _redact_strict_text(summary_msg),
            "failures": failures,
            "trace_paths": trace_paths,
            "primary_trace_path": trace_paths[0] if trace_paths else None,
            "evidence_path": evidence_path_str,
            "cache_stats": {
                "entries_count": entries_count,
                "extractions_count": extractions_count,
                "test_name": test_name,
            },
        }

    # Mode 2: Pytest execution
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        safe_target,
        f"--reinwright-cache={cache_mode}",
        f"--reinwright-report-dir={safe_evidence_dir}",
    ]
    if not any(arg.startswith("--reinwright-trace=") for arg in safe_extra_args):
        cmd.append(f"--reinwright-trace={trace}")
    cmd.extend(safe_extra_args)

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(workspace_root),
            shell=False,
            capture_output=True,
            text=True,
            timeout=float(timeout_s),
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"verify_flow pytest execution timed out after {float(timeout_s):.1f}s "
            f"for target {safe_target!r}."
        ) from exc

    evidence_path = resolved_ev_dir / "evidence.json"
    evidences: list[TestEvidence] = []
    if evidence_path.is_file():
        with contextlib.suppress(Exception):
            evidences = _load_summary_evidences(evidence_path)

    trace_paths = _discover_trace_paths(
        resolved_ev_dir,
        evidences=evidences,
        extra_text=(proc.stdout or "") + "\n" + (proc.stderr or ""),
    )

    failures = []
    if proc.returncode != 0:
        for ev in evidences:
            zt_failed = _is_zero_trust_violation(ev)
            if ev.status in (TestStatus.FAILED, TestStatus.ERROR) or zt_failed:
                for viol in _collect_test_violations(ev):
                    failures.append(
                        {
                            "test_name": _redact_strict_text(ev.test_name),
                            "category": viol["category"],
                            "rule": viol["rule"],
                            "message": _redact_strict_text(viol["message"]),
                        }
                    )
                if not failures and ev.error_message:
                    failures.append(
                        {
                            "test_name": _redact_strict_text(ev.test_name),
                            "category": "test_failure",
                            "message": _redact_strict_text(ev.error_message),
                        }
                    )
        if not failures:
            failures = _extract_pytest_failure_lines(proc.stdout or "", proc.stderr or "")
        if not failures:
            failures.append(
                {
                    "category": "pytest_exit",
                    "message": f"pytest exited with code {proc.returncode}.",
                }
            )

    passed = proc.returncode == 0
    stdout_tail = _tail_lines(proc.stdout or "", _MAX_STDOUT_TAIL_LINES)
    stderr_tail = _tail_lines(proc.stderr or "", _MAX_STDERR_TAIL_LINES)
    last_stdout = next((ln.strip() for ln in reversed(stdout_tail.splitlines()) if ln.strip()), "")
    if passed:
        summary_text = f"PASS: {safe_target} ({last_stdout or 'exit_code=0'})."
    else:
        summary_text = (
            f"FAIL: {safe_target} exited with code {proc.returncode} "
            f"({len(failures)} failure(s){', trace attached' if trace_paths else ''})."
        )

    return {
        "gate_status": "PASS" if passed else "FAIL",
        "passed": passed,
        "mode": "pytest",
        "target": _redact_strict_text(safe_target),
        "exit_code": int(proc.returncode),
        "summary": _redact_strict_text(summary_text),
        "failures": failures,
        "trace_paths": trace_paths,
        "primary_trace_path": trace_paths[0] if trace_paths else None,
        "evidence_path": str(evidence_path) if evidence_path.is_file() else None,
        "stdout_tail": _redact_strict_text(stdout_tail),
        "stderr_tail": _redact_strict_text(stderr_tail),
    }


def _extract_openapi_response_schema(
    validator: OpenAPIValidator,
    response_spec: dict[str, Any],
    doc: Any,
    doc_dir: Path | None,
) -> dict[str, Any] | None:
    """Resolve the primary JSON response schema for an OpenAPI response object."""
    content = response_spec.get("content")
    if not isinstance(content, dict):
        return None
    media = content.get("application/json")
    if not isinstance(media, dict):
        for k, v in content.items():
            if isinstance(k, str) and "json" in k.lower() and isinstance(v, dict):
                media = v
                break
    if not isinstance(media, dict):
        return None
    raw_schema = media.get("schema")
    if not isinstance(raw_schema, dict):
        return None
    resolved = validator._resolve_ref(raw_schema, doc=doc, doc_dir=doc_dir)
    if resolved.error is not None or not isinstance(resolved.node, dict):
        return None
    return resolved.node


def _resolve_openapi_schema_deep(
    validator: OpenAPIValidator,
    schema: Any,
    *,
    doc: Any = None,
    doc_dir: Path | None = None,
    depth: int = 0,
) -> dict[str, Any]:
    """Recursively dereference local OpenAPI ``$ref`` nodes up to bounded depth."""
    if depth > 12 or not isinstance(schema, dict):
        return {}
    res = validator._resolve_ref(schema, doc=doc, doc_dir=doc_dir)
    if res.error is not None or not isinstance(res.node, dict):
        return {}
    node = dict(res.node)
    props = node.get("properties")
    if isinstance(props, dict):
        node["properties"] = {
            str(k): _resolve_openapi_schema_deep(
                validator, v, doc=res.doc, doc_dir=res.doc_dir, depth=depth + 1
            )
            for k, v in props.items()
        }
    items = node.get("items")
    if isinstance(items, dict):
        node["items"] = _resolve_openapi_schema_deep(
            validator, items, doc=res.doc, doc_dir=res.doc_dir, depth=depth + 1
        )
    return node


def _diff_openapi_specs(
    baseline_validator: OpenAPIValidator,
    current_validator: OpenAPIValidator,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Compare two OpenAPI 3.x specs and return ``(breaking_changes, non_breaking_changes)``."""
    breaking: list[dict[str, Any]] = []
    non_breaking: list[dict[str, Any]] = []

    base_paths = baseline_validator.spec.get("paths") or {}
    curr_paths = current_validator.spec.get("paths") or {}

    base_ops: dict[tuple[str, str], tuple[dict[str, Any], Any, Path | None]] = {}
    for path_tpl, raw_item in base_paths.items():
        if not isinstance(path_tpl, str):
            continue
        item_res = baseline_validator._resolve_ref(raw_item)
        if item_res.error is not None or not isinstance(item_res.node, dict):
            continue
        for method_key, raw_op in item_res.node.items():
            if method_key.lower() in _OPENAPI_HTTP_METHODS:
                op_res = baseline_validator._resolve_ref(
                    raw_op, doc=item_res.doc, doc_dir=item_res.doc_dir
                )
                if op_res.error is None and isinstance(op_res.node, dict):
                    base_ops[(method_key.upper(), path_tpl)] = (
                        op_res.node,
                        op_res.doc,
                        op_res.doc_dir,
                    )

    curr_ops: dict[tuple[str, str], tuple[dict[str, Any], Any, Path | None]] = {}
    for path_tpl, raw_item in curr_paths.items():
        if not isinstance(path_tpl, str):
            continue
        item_res = current_validator._resolve_ref(raw_item)
        if item_res.error is not None or not isinstance(item_res.node, dict):
            continue
        for method_key, raw_op in item_res.node.items():
            if method_key.lower() in _OPENAPI_HTTP_METHODS:
                op_res = current_validator._resolve_ref(
                    raw_op, doc=item_res.doc, doc_dir=item_res.doc_dir
                )
                if op_res.error is None and isinstance(op_res.node, dict):
                    curr_ops[(method_key.upper(), path_tpl)] = (
                        op_res.node,
                        op_res.doc,
                        op_res.doc_dir,
                    )

    for method, path_tpl in sorted(base_ops.keys()):
        if (method, path_tpl) not in curr_ops:
            breaking.append(
                {
                    "kind": "removed_endpoint",
                    "method": method,
                    "endpoint": path_tpl,
                    "path": "$",
                    "message": f"Endpoint {method} {path_tpl} was removed from the OpenAPI spec.",
                }
            )

    for method, path_tpl in sorted(curr_ops.keys()):
        if (method, path_tpl) not in base_ops:
            non_breaking.append(
                {
                    "kind": "added_endpoint",
                    "method": method,
                    "endpoint": path_tpl,
                    "path": "$",
                    "message": f"New endpoint {method} {path_tpl} added to the OpenAPI spec.",
                }
            )

    for key in sorted(set(base_ops.keys()) & set(curr_ops.keys())):
        method, path_tpl = key
        base_op, base_doc, base_dir = base_ops[key]
        curr_op, curr_doc, curr_dir = curr_ops[key]

        base_responses = base_op.get("responses") or {}
        curr_responses = curr_op.get("responses") or {}
        if not isinstance(base_responses, dict):
            base_responses = {}
        if not isinstance(curr_responses, dict):
            curr_responses = {}

        for status_code in sorted(base_responses.keys()):
            if status_code not in curr_responses:
                breaking.append(
                    {
                        "kind": "removed_status_code",
                        "method": method,
                        "endpoint": path_tpl,
                        "path": f"responses.{status_code}",
                        "message": (
                            f"Response status {status_code} for {method} {path_tpl} was removed."
                        ),
                    }
                )
                continue

            b_resp_res = baseline_validator._resolve_ref(
                base_responses[status_code], doc=base_doc, doc_dir=base_dir
            )
            c_resp_res = current_validator._resolve_ref(
                curr_responses[status_code], doc=curr_doc, doc_dir=curr_dir
            )
            if (
                b_resp_res.error is not None
                or c_resp_res.error is not None
                or not isinstance(b_resp_res.node, dict)
                or not isinstance(c_resp_res.node, dict)
            ):
                continue

            # Compare response headers
            b_headers = b_resp_res.node.get("headers") or {}
            c_headers = c_resp_res.node.get("headers") or {}
            b_headers_ci = {str(k).lower(): (str(k), v) for k, v in b_headers.items()} if isinstance(b_headers, dict) else {}
            c_headers_ci = {str(k).lower(): (str(k), v) for k, v in c_headers.items()} if isinstance(c_headers, dict) else {}

            for h_low, (h_orig, h_spec) in sorted(b_headers_ci.items()):
                h_res = baseline_validator._resolve_ref(h_spec, doc=b_resp_res.doc, doc_dir=b_resp_res.doc_dir)
                is_req = isinstance(h_res.node, dict) and bool(h_res.node.get("required", False))
                if h_low not in c_headers_ci and is_req:
                    breaking.append(
                        {
                            "kind": "missing_required_header",
                            "method": method,
                            "endpoint": path_tpl,
                            "path": f"responses.{status_code}.headers.{h_orig}",
                            "message": (
                                f"Required response header {h_orig!r} for {method} {path_tpl} "
                                f"({status_code}) was removed."
                            ),
                        }
                    )

            for h_low, (h_orig, _h_spec) in sorted(c_headers_ci.items()):
                if h_low not in b_headers_ci:
                    non_breaking.append(
                        {
                            "kind": "added_response_header",
                            "method": method,
                            "endpoint": path_tpl,
                            "path": f"responses.{status_code}.headers.{h_orig}",
                            "message": (
                                f"New response header {h_orig!r} added for {method} {path_tpl} ({status_code})."
                            ),
                        }
                    )

            # Compare response JSON schemas
            b_schema_raw = _extract_openapi_response_schema(
                baseline_validator, b_resp_res.node, b_resp_res.doc, b_resp_res.doc_dir
            )
            c_schema_raw = _extract_openapi_response_schema(
                current_validator, c_resp_res.node, c_resp_res.doc, c_resp_res.doc_dir
            )
            if b_schema_raw is not None and c_schema_raw is not None:
                b_schema = _resolve_openapi_schema_deep(
                    baseline_validator, b_schema_raw, doc=b_resp_res.doc, doc_dir=b_resp_res.doc_dir
                )
                c_schema = _resolve_openapi_schema_deep(
                    current_validator, c_schema_raw, doc=c_resp_res.doc, doc_dir=c_resp_res.doc_dir
                )
                drift_items = detect_schema_drift(
                    {f"{method} {path_tpl}": b_schema},
                    {f"{method} {path_tpl}": c_schema},
                    direction="response",
                )
                for item in drift_items:
                    entry = {
                        "kind": f"schema_{item.change_type}",
                        "method": method,
                        "endpoint": path_tpl,
                        "status": status_code,
                        "path": item.field_path,
                        "message": item.message,
                    }
                    if item.breaking:
                        breaking.append(entry)
                    else:
                        non_breaking.append(entry)

        for status_code in sorted(curr_responses.keys()):
            if status_code not in base_responses:
                non_breaking.append(
                    {
                        "kind": "added_status_code",
                        "method": method,
                        "endpoint": path_tpl,
                        "path": f"responses.{status_code}",
                        "message": f"New response status {status_code} added for {method} {path_tpl}.",
                    }
                )

    return breaking, non_breaking


def _load_records_for_contract_diff(
    evidence_path: str | None,
    records: Sequence[dict[str, Any]] | None,
) -> list[NetworkRecord]:
    """Load and validate ``NetworkRecord`` items from inline dicts and/or evidence files."""
    loaded: list[NetworkRecord] = []
    if records is not None:
        if not isinstance(records, Sequence) or isinstance(records, (str, bytes)):
            raise ValueError("records must be a list of network record objects.")
        for item in records:
            if not isinstance(item, dict):
                raise ValueError("Each item in records must be a JSON object.")
            loaded.append(NetworkRecord.model_validate(item))

    if evidence_path is not None:
        target = _validate_evidence_path(evidence_path)
        if target.is_file():
            raw = json.loads(target.read_text(encoding="utf-8"))
            if (
                isinstance(raw, list)
                and raw
                and isinstance(raw[0], dict)
                and "url" in raw[0]
                and "test_name" not in raw[0]
            ):
                for item in raw:
                    if isinstance(item, dict):
                        loaded.append(NetworkRecord.model_validate(item))
                return loaded
        evidences = _load_summary_evidences(target)
        for ev in evidences:
            loaded.extend(ev.network)

    return loaded


def diff_api_contract(
    baseline_spec_path: str | None = None,
    baseline_spec: dict[str, Any] | None = None,
    baseline_snapshot_path: str | None = None,
    evidence_path: str | None = None,
    records: list[dict[str, Any]] | None = None,
    current_spec_path: str | None = None,
    current_spec: dict[str, Any] | None = None,
    check_removed_endpoints: bool = False,
) -> dict[str, Any]:
    """Compare API traffic or a current OpenAPI spec against a baseline OpenAPI spec or snapshot.

    Categorizes breaking changes (removed endpoints, status regressions /
    undocumented 5xx, response schema violations, missing required headers) vs
    non-breaking changes (newly observed endpoints, extra optional fields, extra
    headers) with strict secret redaction on all outputs.
    """
    has_baseline_spec = baseline_spec_path is not None or baseline_spec is not None
    has_baseline_snapshot = baseline_snapshot_path is not None
    if not has_baseline_spec and not has_baseline_snapshot:
        raise ValueError(
            "Provide either 'baseline_spec_path', 'baseline_spec', or 'baseline_snapshot_path'."
        )

    has_current_spec = current_spec_path is not None or current_spec is not None
    has_current_traffic = evidence_path is not None or records is not None
    if not has_current_spec and not has_current_traffic:
        raise ValueError(
            "Provide current API input via 'evidence_path', 'records', 'current_spec_path', or 'current_spec'."
        )

    breaking_changes: list[dict[str, Any]] = []
    non_breaking_changes: list[dict[str, Any]] = []
    checked_requests = 0
    spec_source = ""

    # Path A: Baseline traffic snapshot vs current traffic
    if has_baseline_snapshot and not has_baseline_spec:
        assert_path = _validate_workspace_file(
            baseline_snapshot_path or "", field_name="baseline_snapshot_path"
        )
        spec_source = str(assert_path)
        net_records = _load_records_for_contract_diff(evidence_path, records)
        checked_requests = len(net_records)
        baseline_snap = load_traffic_schema_snapshot(assert_path)
        current_snap = build_traffic_snapshot(net_records)
        drift_items = diff_traffic_snapshots(baseline_snap, current_snap)
        for item in drift_items:
            entry = {
                "kind": item.change_type,
                "method": item.method,
                "endpoint": _redact_strict_url(item.endpoint),
                "path": item.field_path,
                "previous": _redact_strict_nested(item.previous),
                "current": _redact_strict_nested(item.current),
                "message": _redact_strict_text(item.message),
            }
            if item.breaking:
                breaking_changes.append(entry)
            else:
                non_breaking_changes.append(entry)

        for rec in net_records:
            if rec.status is not None and rec.status >= 500:
                breaking_changes.append(
                    {
                        "kind": "undocumented_5xx",
                        "method": rec.method.upper(),
                        "endpoint": _redact_strict_url(rec.url),
                        "status": rec.status,
                        "path": "status",
                        "message": (
                            f"Observed HTTP {rec.status} server error on "
                            f"{rec.method.upper()} {_redact_strict_url(rec.url)}."
                        ),
                    }
                )

        passed = len(breaking_changes) == 0
        return {
            "gate_status": "PASS" if passed else "FAIL",
            "passed": passed,
            "breaking_count": len(breaking_changes),
            "non_breaking_count": len(non_breaking_changes),
            "breaking_changes": _redact_strict_nested(breaking_changes),
            "non_breaking_changes": _redact_strict_nested(non_breaking_changes),
            "checked_requests": checked_requests,
            "spec_source": _redact_strict_text(spec_source),
        }

    # Load baseline OpenAPI spec
    if baseline_spec_path is not None:
        resolved_base_spec = _validate_workspace_file(
            baseline_spec_path, field_name="baseline_spec_path"
        )
        base_validator = OpenAPIValidator(
            resolved_base_spec,
            strict_paths=False,
            spec_base_dir=resolved_base_spec.parent,
        )
        spec_source = str(resolved_base_spec)
    else:
        if not isinstance(baseline_spec, dict):
            raise ValueError("baseline_spec must be an OpenAPI object dictionary.")
        base_validator = OpenAPIValidator(baseline_spec, strict_paths=False)
        spec_source = "inline:baseline_spec"

    # Path B: OpenAPI spec vs OpenAPI spec
    if has_current_spec:
        if current_spec_path is not None:
            resolved_curr_spec = _validate_workspace_file(
                current_spec_path, field_name="current_spec_path"
            )
            curr_validator = OpenAPIValidator(
                resolved_curr_spec,
                strict_paths=False,
                spec_base_dir=resolved_curr_spec.parent,
            )
        else:
            if not isinstance(current_spec, dict):
                raise ValueError("current_spec must be an OpenAPI object dictionary.")
            curr_validator = OpenAPIValidator(current_spec, strict_paths=False)

        spec_breaking, spec_non_breaking = _diff_openapi_specs(base_validator, curr_validator)
        breaking_changes.extend(spec_breaking)
        non_breaking_changes.extend(spec_non_breaking)

    # Path C: OpenAPI spec vs traffic records
    if has_current_traffic:
        net_records = _load_records_for_contract_diff(evidence_path, records)
        observed_ops: set[tuple[str, str]] = set()
        seen_new_endpoints: set[tuple[str, str]] = set()
        seen_extra_fields: set[tuple[str, str, str]] = set()
        seen_extra_headers: set[tuple[str, str, str]] = set()

        for rec in net_records:
            checked_requests += 1
            method = rec.method.upper()
            safe_url = _redact_strict_url(rec.url)
            matched = base_validator._match_path(rec.url)
            if matched is None:
                norm_path = normalize_endpoint_path(rec.url)
                if rec.status is not None and rec.status >= 500:
                    breaking_changes.append(
                        {
                            "kind": "undocumented_5xx",
                            "method": method,
                            "endpoint": norm_path,
                            "status": rec.status,
                            "path": "status",
                            "message": f"Undocumented HTTP {rec.status} on {method} {safe_url}.",
                        }
                    )
                elif (method, norm_path) not in seen_new_endpoints:
                    seen_new_endpoints.add((method, norm_path))
                    non_breaking_changes.append(
                        {
                            "kind": "new_endpoint",
                            "method": method,
                            "endpoint": norm_path,
                            "path": "$",
                            "message": (
                                f"Newly observed endpoint {method} {norm_path} not yet defined in baseline spec."
                            ),
                        }
                    )
                continue

            template, _ = matched
            observed_ops.add((method, template))

            violations = base_validator.validate_record(rec)
            for v in violations:
                kind = v.kind
                if v.kind == "openapi_unexpected_status":
                    kind = (
                        "undocumented_5xx"
                        if rec.status is not None and rec.status >= 500
                        else "status_regression"
                    )
                elif "header" in v.kind:
                    kind = "missing_required_header"
                elif v.kind == "openapi_method_not_allowed":
                    kind = "method_not_allowed"
                elif v.kind.startswith("openapi_"):
                    kind = "schema_violation"

                breaking_changes.append(
                    {
                        "kind": kind,
                        "method": v.method,
                        "endpoint": v.endpoint,
                        "path": v.path,
                        "expected": _redact_strict_nested(v.expected),
                        "actual": _redact_strict_nested(v.actual),
                        "message": _redact_strict_text(v.message),
                    }
                )

            # Inspect non-breaking additions (extra optional response fields & extra response headers)
            raw_path_item = (base_validator.spec.get("paths") or {}).get(template, {})
            path_res = base_validator._resolve_ref(raw_path_item)
            if path_res.error is not None or not isinstance(path_res.node, dict):
                continue
            raw_op = path_res.node.get(method.lower())
            if raw_op is None:
                continue
            op_res = base_validator._resolve_ref(raw_op, doc=path_res.doc, doc_dir=path_res.doc_dir)
            if op_res.error is not None or not isinstance(op_res.node, dict):
                continue
            responses = op_res.node.get("responses")
            if not isinstance(responses, dict) or rec.status is None:
                continue
            selected = base_validator._select_response(responses, rec.status)
            if selected is None:
                continue
            _, resp_raw = selected
            resp_res = base_validator._resolve_ref(resp_raw, doc=op_res.doc, doc_dir=op_res.doc_dir)
            if resp_res.error is not None or not isinstance(resp_res.node, dict):
                continue

            # Extra optional response fields
            resp_schema = _extract_openapi_response_schema(
                base_validator, resp_res.node, resp_res.doc, resp_res.doc_dir
            )
            if (
                isinstance(resp_schema, dict)
                and isinstance(rec.response_body, dict)
                and isinstance(resp_schema.get("properties"), dict)
            ):
                declared_props = set(resp_schema["properties"].keys())
                for field_name in sorted(rec.response_body.keys()):
                    if field_name not in declared_props:
                        dedup_key = (method, template, str(field_name))
                        if dedup_key not in seen_extra_fields:
                            seen_extra_fields.add(dedup_key)
                            non_breaking_changes.append(
                                {
                                    "kind": "added_optional_field",
                                    "method": method,
                                    "endpoint": template,
                                    "path": f"responseBody.{field_name}",
                                    "message": (
                                        f"Observed extra response field {field_name!r} on "
                                        f"{method} {template} not in baseline schema."
                                    ),
                                }
                            )

            # Extra non-standard response headers (names only, never secret values)
            spec_headers = resp_res.node.get("headers") or {}
            spec_header_names = (
                {str(h).lower() for h in spec_headers} if isinstance(spec_headers, dict) else set()
            )
            for h_name in sorted(rec.response_headers.keys()):
                low_h = str(h_name).lower()
                if (
                    low_h in spec_header_names
                    or low_h in _STANDARD_TRANSPORT_HEADERS
                    or is_sensitive_header_name(low_h)
                ):
                    continue
                dedup_h = (method, template, low_h)
                if dedup_h not in seen_extra_headers:
                    seen_extra_headers.add(dedup_h)
                    non_breaking_changes.append(
                        {
                            "kind": "extra_response_header",
                            "method": method,
                            "endpoint": template,
                            "path": f"responseHeaders.{h_name}",
                            "message": (
                                f"Observed extra response header {h_name!r} on {method} {template}."
                            ),
                        }
                    )

        if check_removed_endpoints:
            base_paths = base_validator.spec.get("paths") or {}
            for path_tpl, raw_item in sorted(base_paths.items()):
                if not isinstance(path_tpl, str):
                    continue
                item_res = base_validator._resolve_ref(raw_item)
                if item_res.error is not None or not isinstance(item_res.node, dict):
                    continue
                for method_key in sorted(item_res.node.keys()):
                    if method_key.lower() in _OPENAPI_HTTP_METHODS:
                        op_pair = (method_key.upper(), path_tpl)
                        if op_pair not in observed_ops:
                            breaking_changes.append(
                                {
                                    "kind": "removed_endpoint",
                                    "method": op_pair[0],
                                    "endpoint": path_tpl,
                                    "path": "$",
                                    "message": (
                                        f"Baseline endpoint {op_pair[0]} {path_tpl} was not observed in traffic."
                                    ),
                                }
                            )

    passed = len(breaking_changes) == 0
    return {
        "gate_status": "PASS" if passed else "FAIL",
        "passed": passed,
        "breaking_count": len(breaking_changes),
        "non_breaking_count": len(non_breaking_changes),
        "breaking_changes": _redact_strict_nested(breaking_changes),
        "non_breaking_changes": _redact_strict_nested(non_breaking_changes),
        "checked_requests": checked_requests,
        "spec_source": _redact_strict_text(spec_source),
    }


_CATEGORY_PRIORITY_ORDER: tuple[str, ...] = (
    "backend_5xx",
    "frontend_page_error",
    "contract_violation",
    "security_header",
    "http_4xx",
    "console_error",
    "a11y_violation",
    "perf_budget",
    "assertion_failure",
    "unknown",
)

_FIX_PRIORITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}


def _diagnose_single_failure(
    ev: TestEvidence,
    *,
    evidence_target: Path,
    total_tests: int,
) -> dict[str, Any]:
    """Produce compact, coding-agent-ready diagnostics for one ``TestEvidence``."""
    zt_failed = _is_zero_trust_violation(ev)
    if ev.status == TestStatus.PASSED and not zt_failed:
        effective_status = "passed"
    elif zt_failed:
        effective_status = "zero_trust_failed"
    else:
        effective_status = ev.status.value

    root_causes: list[str] = []
    seen_causes: set[str] = set()
    fixes: list[dict[str, Any]] = []
    categories_seen: set[str] = set()

    def _add_cause(text: str) -> None:
        cleaned = _redact_strict_text(text).strip()
        if cleaned and cleaned not in seen_causes:
            seen_causes.add(cleaned)
            root_causes.append(cleaned)

    def _add_fix(
        *,
        priority: str,
        category: str,
        target: str,
        problem: str,
        suggested_fix: str,
        evidence_excerpt: str,
    ) -> None:
        categories_seen.add(category)
        fixes.append(
            {
                "priority": priority,
                "category": category,
                "target": _redact_strict_text(target),
                "problem": _redact_strict_text(problem),
                "suggested_fix": _redact_strict_text(suggested_fix),
                "evidence_excerpt": _redact_strict_text(evidence_excerpt)[:280],
            }
        )

    # 1. Network 5xx / 4xx / failed requests
    for rec in ev.network:
        safe_url = _redact_strict_url(rec.url)
        endpoint_target = f"{rec.method.upper()} {safe_url}"
        if rec.status is not None and rec.status >= 500:
            cause = f"HTTP {rec.status} on {endpoint_target}"
            _add_cause(cause)
            _add_fix(
                priority="critical",
                category="backend_5xx",
                target=endpoint_target,
                problem=f"Backend returned HTTP {rec.status} for {endpoint_target}.",
                suggested_fix=(
                    "Inspect the server route handler and stack trace for this endpoint to resolve the 5xx error."
                ),
                evidence_excerpt=(
                    f"{endpoint_target} -> {rec.status} ({rec.duration_ms:.1f}ms)"
                ),
            )
        elif rec.status is not None and 400 <= rec.status < 500:
            cause = f"HTTP {rec.status} on {endpoint_target}"
            _add_cause(cause)
            _add_fix(
                priority="high",
                category="http_4xx",
                target=endpoint_target,
                problem=f"Request returned HTTP {rec.status} for {endpoint_target}.",
                suggested_fix=(
                    "Check request path, payload validation, permissions/auth tokens, or route wiring for this 4xx response."
                ),
                evidence_excerpt=f"{endpoint_target} -> {rec.status}",
            )
        elif rec.failed:
            reason = _redact_strict_text(rec.failure_text or "request failed")
            _add_cause(f"Network request failed on {endpoint_target}: {reason}")
            _add_fix(
                priority="high",
                category="http_4xx",
                target=endpoint_target,
                problem=f"Network request failed ({reason}) for {endpoint_target}.",
                suggested_fix="Verify endpoint reachability, CORS policy, or timeout handling.",
                evidence_excerpt=f"{endpoint_target}: {reason}",
            )

    # 2. Uncaught frontend page errors
    for perr in ev.page_errors:
        safe_perr = _redact_strict_text(perr)
        _add_cause(f"Uncaught page error: {safe_perr}")
        _add_fix(
            priority="critical",
            category="frontend_page_error",
            target=ev.steps[-1].url_after if ev.steps else ev.test_name,
            problem=f"Uncaught JavaScript exception: {safe_perr}",
            suggested_fix="Guard null/undefined references or fix the throwing client-side script.",
            evidence_excerpt=safe_perr,
        )

    # 3. Console errors
    for cerr in ev.console_errors:
        safe_cerr = _redact_strict_text(cerr)
        _add_cause(f"Browser console error: {safe_cerr}")
        _add_fix(
            priority="medium",
            category="console_error",
            target=ev.steps[-1].url_after if ev.steps else ev.test_name,
            problem=f"Browser logged console.error: {safe_cerr}",
            suggested_fix="Fix the client-side error condition emitting `console.error`.",
            evidence_excerpt=safe_cerr,
        )

    ver = ev.verification

    # 4. Contract violations
    contract_viols = _dedup_items(
        ev.contract_violations,
        ver.contract_violations if ver is not None else (),
    )
    for cv in contract_viols:
        target_str = f"{cv.method} {_redact_strict_url(cv.endpoint)} ({cv.path})".strip()
        _add_cause(f"Contract violation [{cv.kind}]: {cv.message}")
        _add_fix(
            priority="high",
            category="contract_violation",
            target=target_str,
            problem=f"[{cv.kind}] {cv.message}",
            suggested_fix=(
                f"Update the API serializer/handler at `{cv.endpoint}` so `{cv.path}` matches the baseline contract."
            ),
            evidence_excerpt=f"expected={_redact_strict_nested(cv.expected)} actual={_redact_strict_nested(cv.actual)}",
        )

    # 5. Security findings
    sec_reports = _dedup_items(
        ev.security_reports,
        ver.security_reports if ver is not None else (),
    )
    seen_sec: set[str] = set()
    for rep in sec_reports:
        for finding in rep.findings:
            key = finding.model_dump_json()
            if key in seen_sec:
                continue
            seen_sec.add(key)
            _add_cause(f"Security finding [{finding.rule_id}]: {finding.message}")
            prio = "critical" if finding.severity.value in {"critical", "high"} else "medium"
            _add_fix(
                priority=prio,
                category="security_header",
                target=finding.location or rep.url or ev.test_name,
                problem=f"[{finding.rule_id}] {finding.message}",
                suggested_fix=_suggest_security_header_fix(finding.rule_id, finding.category),
                evidence_excerpt=finding.redacted_evidence or finding.message,
            )

    # 6. A11y violations
    a11y_reports = _dedup_items(
        ev.a11y_reports,
        ver.a11y_reports if ver is not None else (),
    )
    seen_a11y: set[str] = set()
    for rep in a11y_reports:
        for viol in rep.violations:
            key = viol.model_dump_json()
            if key in seen_a11y:
                continue
            seen_a11y.add(key)
            _add_cause(f"A11y violation [{viol.rule_id}]: {viol.message}")
            prio = "high" if viol.impact.value in {"critical", "serious"} else "medium"
            _add_fix(
                priority=prio,
                category="a11y_violation",
                target=viol.selector or rep.url or ev.test_name,
                problem=f"[{viol.rule_id} / WCAG {viol.wcag}] {viol.message}",
                suggested_fix=_suggest_a11y_fix(viol.rule_id, viol.selector),
                evidence_excerpt=f"selector={viol.selector} impact={viol.impact.value}",
            )

    # 7. Perf / SLA budget violations
    for lr in ev.load_results:
        if not lr.sla_passed:
            for sv in lr.sla_violations:
                _add_cause(f"Performance SLA violation: {sv}")
                _add_fix(
                    priority="medium",
                    category="perf_budget",
                    target=lr.name or ev.test_name,
                    problem=sv,
                    suggested_fix="Optimize slow endpoint/query latency or reduce error rate to meet the SLA budget.",
                    evidence_excerpt=sv,
                )

    # 8. Invariant & explicit assertion failures
    if ver is not None:
        for inv in ver.invariant_violations:
            rule_low = inv.rule.lower()
            if "5xx" in rule_low:
                categories_seen.add("backend_5xx")
            elif "4xx" in rule_low:
                categories_seen.add("http_4xx")
            elif "page_error" in rule_low:
                categories_seen.add("frontend_page_error")
            elif "console" in rule_low:
                categories_seen.add("console_error")
            elif "lcp" in rule_low or "cls" in rule_low or "sla" in rule_low or "vitals" in rule_low:
                _add_cause(f"Performance invariant [{inv.rule}]: {inv.message}")
                _add_fix(
                    priority="medium",
                    category="perf_budget",
                    target=ev.test_name,
                    problem=f"[{inv.rule}] {inv.message}",
                    suggested_fix="Optimize page/API latency or layout stability to satisfy the performance invariant.",
                    evidence_excerpt=inv.message,
                )
            else:
                _add_cause(f"Invariant violation [{inv.rule}]: {inv.message}")
                _add_fix(
                    priority="high",
                    category="assertion_failure",
                    target=ev.test_name,
                    problem=f"[{inv.rule}] {inv.message}",
                    suggested_fix=f"Fix application behavior causing invariant `{inv.rule}` to fail.",
                    evidence_excerpt=inv.message,
                )

    if ver is not None:
        for sla_res in ver.sla_results:
            if not sla_res.sla_passed:
                for sv in sla_res.sla_violations:
                    _add_cause(f"Performance SLA violation: {sv}")
                    _add_fix(
                        priority="medium",
                        category="perf_budget",
                        target=sla_res.name or ev.test_name,
                        problem=sv,
                        suggested_fix="Optimize slow endpoint/query latency or reduce error rate to meet the SLA budget.",
                        evidence_excerpt=sv,
                    )

    all_assertions = list(ver.assertion_results) if ver is not None else []
    for assertion in all_assertions:
        if not assertion.passed:
            _add_cause(f"Assertion failed [{assertion.name}]: {assertion.message}")
            _add_fix(
                priority="high",
                category="assertion_failure",
                target=assertion.name or ev.test_name,
                problem=assertion.message or f"Assertion {assertion.name!r} failed.",
                suggested_fix="Update application logic so the expected state matches the deterministic assertion.",
                evidence_excerpt=(
                    f"expected={_redact_strict_nested(assertion.expected)} "
                    f"actual={_redact_strict_nested(assertion.actual)}"
                ),
            )

    if ev.error_message and not fixes:
        _add_cause(ev.error_message)
        _add_fix(
            priority="high",
            category="assertion_failure",
            target=ev.test_name,
            problem=ev.error_message,
            suggested_fix="Inspect the failing test traceback and fix the underlying application bug.",
            evidence_excerpt=ev.error_message,
        )

    # Sort actionable fixes by priority then category order
    cat_rank = {cat: idx for idx, cat in enumerate(_CATEGORY_PRIORITY_ORDER)}
    fixes.sort(
        key=lambda item: (
            _FIX_PRIORITY_RANK.get(item["priority"], 9),
            cat_rank.get(item["category"], 99),
        )
    )

    primary_category = "unknown"
    for cat in _CATEGORY_PRIORITY_ORDER:
        if cat in categories_seen:
            primary_category = cat
            break

    ev_dir = evidence_target.parent if evidence_target.is_file() else evidence_target
    trace_path: str | None = None
    if isinstance(ev.metadata, Mapping):
        raw_tp = ev.metadata.get("trace_path")
        if isinstance(raw_tp, str) and raw_tp.strip():
            trace_path = _redact_strict_text(raw_tp.strip())
    if trace_path is None:
        discovered_traces = _discover_trace_paths(ev_dir, evidences=[ev])
        if discovered_traces:
            stem_hint = re.sub(r"[^A-Za-z0-9_.-]+", "_", ev.test_name.split("::")[-1]).strip("_")
            matched_trace = next(
                (t for t in discovered_traces if stem_hint and stem_hint.lower() in Path(t).name.lower()),
                discovered_traces[0] if total_tests == 1 else None,
            )
            trace_path = matched_trace

    screenshot_paths = _discover_screenshot_paths(ev_dir, ev)

    return {
        "test_name": _redact_strict_text(ev.test_name),
        "status": effective_status,
        "primary_category": primary_category,
        "root_causes": root_causes,
        "actionable_fixes": fixes,
        "artifacts": {
            "trace_path": trace_path,
            "screenshot_paths": screenshot_paths,
            "evidence_path": str(evidence_target),
        },
    }


def inspect_failure(
    evidence_path: str = ".reinwright-report/evidence.json",
    test_name: str | None = None,
) -> dict[str, Any]:
    """Produce compact, coding-agent-ready failure diagnostics with actionable fixes.

    Loads a single ``evidence.json`` file or evidence directory, filters to
    failed/Zero-Trust-violated tests (or the matching ``test_name``), classifies
    each failure's ``primary_category``, prioritizes ``actionable_fixes``,
    attaches Playwright trace/screenshot artifacts, and redacts all secrets/PII
    (Bearer tokens, API keys, cookies, passwords, emails).
    """
    target = _validate_evidence_path(evidence_path)
    evidences = _load_summary_evidences(target)

    if test_name is not None:
        if not isinstance(test_name, str) or not test_name.strip():
            raise ValueError("test_name must be a non-empty string when provided.")
        needle = test_name.strip()
        exact = [ev for ev in evidences if ev.test_name == needle]
        selected = exact if exact else [ev for ev in evidences if needle in ev.test_name]
    else:
        selected = [
            ev
            for ev in evidences
            if ev.status in (TestStatus.FAILED, TestStatus.ERROR) or _is_zero_trust_violation(ev)
        ]

    diagnosed = [
        _diagnose_single_failure(ev, evidence_target=target, total_tests=len(evidences))
        for ev in selected
    ]
    failed_count = sum(
        1
        for ev in evidences
        if ev.status in (TestStatus.FAILED, TestStatus.ERROR) or _is_zero_trust_violation(ev)
    )

    return {
        "status": "failed" if failed_count > 0 else "passed",
        "failed_tests_count": failed_count,
        "total_tests": len(evidences),
        "evidence_path": str(target),
        "tests": diagnosed,
    }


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
                        "--reinwright-report=..., --reinwright-sarif=..., "
                        "--reinwright-zero-trust, --reinwright-provider=..., "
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
    {
        "name": "verify_url",
        "description": (
            "Fast deterministic verification gate for coding agents at $0.00 LLM cost. "
            "Checks HTTP 4xx/5xx & failed requests, console/page errors, axe-core WCAG 2.1 A/AA "
            "accessibility, security headers, and Core Web Vitals with optional LCP/CLS thresholds."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target HTTP or HTTPS URL to verify (SSRF-validated).",
                },
                "timeout_s": {
                    "type": "number",
                    "default": 15.0,
                    "description": "Navigation and browser timeout in seconds.",
                },
                "wait_until": {
                    "type": "string",
                    "enum": ["load", "domcontentloaded", "networkidle", "commit"],
                    "default": "load",
                    "description": "Playwright navigation wait condition.",
                },
                "check_a11y": {
                    "type": "boolean",
                    "default": True,
                    "description": "Run WCAG 2.1 Level A/AA accessibility audit (axe-core).",
                },
                "check_security": {
                    "type": "boolean",
                    "default": True,
                    "description": "Run deterministic security headers, cookies, and secret leak audit.",
                },
                "check_vitals": {
                    "type": "boolean",
                    "default": True,
                    "description": "Collect Core Web Vitals (LCP, CLS, TTFB, FCP, DOM nodes).",
                },
                "check_4xx": {
                    "type": "boolean",
                    "default": True,
                    "description": "Fail the verification gate on HTTP 4xx responses.",
                },
                "max_lcp_ms": {
                    "type": "number",
                    "description": "Optional LCP budget ceiling in milliseconds.",
                },
                "max_cls": {
                    "type": "number",
                    "description": "Optional CLS budget ceiling.",
                },
                "allow_private_hosts": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "Permit RFC 1918 private network hosts (requires server started with "
                        "--allow-private-network; cloud metadata always remains blocked)."
                    ),
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_flow",
        "description": (
            "Execute a pytest verification target or validate/replay a .reinwright-cache/*.json "
            "flow with strict argument validation, replay-first defaults, and Playwright Trace "
            "(.zip) path discovery."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": (
                        "Pytest nodeid/file (e.g. 'tests/test_checkout.py::test_pay') OR "
                        "a .reinwright-cache/*.json replay cache file."
                    ),
                },
                "cache_mode": {
                    "type": "string",
                    "enum": ["off", "record", "replay", "heal"],
                    "default": "replay",
                    "description": "Reinwright replay cache mode (default: 'replay').",
                },
                "trace": {
                    "type": "string",
                    "enum": ["off", "on-failure", "all"],
                    "default": "on-failure",
                    "description": "Playwright trace capture mode ('off', 'on-failure', 'all').",
                },
                "evidence_dir": {
                    "type": "string",
                    "default": ".reinwright-report",
                    "description": "Workspace-confined directory for evidence.json and trace artifacts.",
                },
                "extra_args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional allowlisted pytest flags.",
                },
                "timeout_s": {
                    "type": "number",
                    "default": 120.0,
                    "description": "Execution timeout in seconds.",
                },
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "diff_api_contract",
        "description": (
            "Compare API traffic (evidence_path or records) or a current OpenAPI spec against a "
            "baseline OpenAPI 3.x spec or traffic snapshot, categorizing breaking vs non-breaking "
            "changes with strict secret redaction."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "baseline_spec_path": {
                    "type": "string",
                    "description": "Workspace path to baseline OpenAPI 3.x JSON/YAML spec.",
                },
                "baseline_spec": {
                    "type": "object",
                    "description": "Inline baseline OpenAPI 3.x spec object.",
                },
                "baseline_snapshot_path": {
                    "type": "string",
                    "description": "Workspace path to baseline traffic schema snapshot JSON.",
                },
                "evidence_path": {
                    "type": "string",
                    "description": "Workspace path to evidence.json, evidence directory, or network records JSON.",
                },
                "records": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Explicit list of captured HTTP NetworkRecord objects.",
                },
                "current_spec_path": {
                    "type": "string",
                    "description": "Workspace path to current OpenAPI 3.x spec for spec-vs-spec diff.",
                },
                "current_spec": {
                    "type": "object",
                    "description": "Inline current OpenAPI 3.x spec object for spec-vs-spec diff.",
                },
                "check_removed_endpoints": {
                    "type": "boolean",
                    "default": False,
                    "description": "Flag baseline endpoints not observed in captured traffic as removed.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "inspect_failure",
        "description": (
            "Produce compact, coding-agent-ready diagnostic JSON from Reinwright evidence "
            "artifacts with failure categorization, deduplicated root causes, prioritized "
            "actionable_fixes, trace/screenshot paths, and strict secret/PII redaction."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "evidence_path": {
                    "type": "string",
                    "default": ".reinwright-report/evidence.json",
                    "description": "Path to evidence.json or report directory.",
                },
                "test_name": {
                    "type": "string",
                    "description": "Optional exact or substring test name filter.",
                },
            },
            "additionalProperties": False,
        },
    },
)

_TOOL_SCHEMAS_BY_NAME: dict[str, dict[str, Any]] = {
    tool["name"]: tool["inputSchema"] for tool in TOOL_DEFINITIONS
}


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
        return isinstance(value, (int, float)) and not isinstance(value, bool)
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
    required_set = set(required)

    for req_key in required:
        if req_key not in arguments:
            raise _InvalidParamsError(f"Missing required argument {req_key!r} for tool {tool_name!r}.")

    for key, val in arguments.items():
        if key not in properties:
            raise _InvalidParamsError(f"Unexpected argument {key!r} for tool {tool_name!r}.")
        if val is None and key not in required_set:
            continue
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
        """Whether RFC 1918 / private network SSRF targets are permitted."""
        return self._allow_private_network

    @property
    def protocol_version(self) -> str:
        """The negotiated MCP protocol version for the active session."""
        return self._protocol_version

    def _handle_probe_url_zero_trust(self, **kwargs: Any) -> dict[str, Any]:
        return probe_url_zero_trust(
            **kwargs, allow_private_network=self._allow_private_network
        )

    def _handle_run_zero_trust_tests(self, **kwargs: Any) -> dict[str, Any]:
        return run_zero_trust_tests(
            **kwargs, allow_private_network=self._allow_private_network
        )

    def _handle_verify_url(self, **kwargs: Any) -> dict[str, Any]:
        if kwargs.get("allow_private_hosts") is True and not self._allow_private_network:
            raise ValueError(
                "allow_private_hosts=True requires starting the MCP server with "
                "--allow-private-network (SSRF protection)."
            )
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
            requested_version = params.get("protocolVersion") if isinstance(params, dict) else None
            negotiated = negotiate_protocol_version(requested_version)
            self._protocol_version = negotiated
            self._initialized = True
            result = {
                "protocolVersion": negotiated,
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


# ---------------------------------------------------------------------------
# Official `mcp` SDK Transport (Lazily Imported) + Stdlib Fallback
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

    Lazily imports ``mcp.server.lowlevel.Server`` and ``mcp.types`` so the core
    package stays zero-bloat when ``reinwright[mcp]`` is not installed. Supports
    both ``mcp`` v1.x (decorator-based) and ``mcp`` v2.x (constructor-handler)
    server APIs cleanly.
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
                {
                    "content": [{"type": "text", "text": error_text}],
                    "isError": True,
                }
            )

        content_blocks = [
            {"type": "text", "text": str(item.get("text", ""))}
            for item in payload.get("content", [])
        ]
        return mcp_types.CallToolResult.model_validate(
            {
                "content": content_blocks,
                "isError": bool(payload.get("isError", False)),
            }
        )

    init_params = inspect.signature(Server.__init__).parameters
    if "on_list_tools" in init_params and "on_call_tool" in init_params:
        # Official MCP SDK v2.x API (including mcp==2.4.0)
        async def _on_list_tools(_ctx: Any, _params: Any) -> Any:
            return mcp_types.ListToolsResult(tools=_make_sdk_tools())

        async def _on_call_tool(_ctx: Any, params: Any) -> Any:
            raw_args = getattr(params, "arguments", None)
            args_dict = raw_args if isinstance(raw_args, dict) else {}
            return _dispatch_sdk_call(str(params.name), args_dict)

        ctor_kwargs: dict[str, Any] = {
            "on_list_tools": _on_list_tools,
            "on_call_tool": _on_call_tool,
        }
        if "version" in init_params:
            ctor_kwargs["version"] = __version__
        sdk_server: Any = Server(SERVER_NAME, **ctor_kwargs)
    else:
        # Official MCP SDK v1.x decorator API
        sdk_server = Server(SERVER_NAME)

        @sdk_server.list_tools()
        async def _list_tools_v1() -> list[Any]:
            return _make_sdk_tools()

        @sdk_server.call_tool()
        async def _call_tool_v1(name: str, arguments: dict[str, Any] | None) -> Any:
            return _dispatch_sdk_call(name, arguments)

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
    transport: Literal["auto", "sdk", "stdlib"] = "auto",
) -> None:
    """Run the Reinwright MCP server loop over stdio until EOF.

    Transport selection:
    - ``"auto"`` (default): uses the official ``mcp`` SDK when installed and running
      on real process stdio (``stdin is None and stdout is None``), and falls back
      cleanly to the built-in stdlib JSON-RPC 2.0 transport when ``mcp`` is not
      installed or custom ``stdin``/``stdout`` streams are passed programmatically.
    - ``"sdk"``: forces the official ``mcp`` SDK stdio transport (raises ``ImportError``
      if ``reinwright[mcp]`` is not installed).
    - ``"stdlib"``: forces the built-in zero-dependency stdlib JSON-RPC 2.0 transport.
    """
    if transport not in _ALLOWED_TRANSPORTS:
        raise ValueError(
            f"transport must be one of {sorted(_ALLOWED_TRANSPORTS)}, got {transport!r}"
        )

    mcp_server = (
        server
        if server is not None
        else ReinwrightMCPServer(allow_private_network=allow_private_network)
    )

    if transport == "sdk":
        run_mcp_sdk_stdio(mcp_server)
        return

    if transport == "auto" and stdin is None and stdout is None and is_mcp_sdk_available():
        run_mcp_sdk_stdio(mcp_server)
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
            "Opt in to allow probing RFC 1918 / private network targets "
            "(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 0.0.0.0/8, fc00::/7). "
            "Cloud metadata and link-local addresses remain blocked."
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


__all__ = [
    "JSONRPC_SERVER_NOT_INITIALIZED",
    "MAX_CONTENT_LENGTH_BYTES",
    "MCP_PROTOCOL_VERSION",
    "SERVER_NAME",
    "SUPPORTED_MCP_PROTOCOL_VERSIONS",
    "TOOL_DEFINITIONS",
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


if __name__ == "__main__":
    raise SystemExit(main())
