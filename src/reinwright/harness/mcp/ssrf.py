"""SSRF protection, workspace confinement, CLI allowlisting, and redaction helpers for MCP."""

from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import socket
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse, urlsplit

from reinwright.redaction import (
    REDACTED,
    is_sensitive_header_name,
    is_sensitive_key,
    redact_body,
    redact_inline_secrets,
    redact_url,
)
from reinwright.redaction import mask_inline_secrets as _redact_inline_secrets

_ALLOWED_CACHE_MODES = frozenset({"off", "record", "replay", "heal"})
_ALLOWED_WAIT_UNTIL = frozenset({"load", "domcontentloaded", "networkidle", "commit"})
_ALLOWED_TRANSPORTS = frozenset({"sdk"})
_ALLOWED_TRACE_MODES = frozenset({"off", "on-failure", "all"})
_ALLOWED_XDIST_KEYWORDS = frozenset({"auto", "logical"})

_STANDALONE_PYTEST_FLAGS = frozenset(
    {"-q", "-v", "-vv", "-s", "-x", "--lf", "--ff", "--no-header", "--reinwright-zero-trust"}
)
_PATH_PYTEST_FLAGS = frozenset(
    {"--reinwright-cache-dir", "--reinwright-junit", "--reinwright-report", "--reinwright-sarif"}
)
_ENUM_PYTEST_FLAGS: dict[str, tuple[frozenset[str], bool]] = {
    "--tb": (frozenset({"auto", "long", "short", "line", "native", "no"}), False),
    "--reinwright-screenshots": (
        frozenset({"all", "on-failure", "none", "external", "off"}),
        False,
    ),
    "--reinwright-browser": (frozenset({"chromium", "firefox", "webkit"}), False),
    "--reinwright-trace": (_ALLOWED_TRACE_MODES, False),
    "--reinwright-oracle-guard": (frozenset({"strict", "warn", "off"}), False),
    "--reinwright-provider": (frozenset({"openai", "anthropic", "gemini", "ollama", "mock"}), True),
}
_VALUE_PYTEST_FLAGS = frozenset(
    {"-k", "-m", "-n", "--maxfail", "--reinwright-max-steps", "--reinwright-timeout"}
    | {"--reinwright-device", "--reinwright-api-base-url", "--reinwright-model"}
    | _PATH_PYTEST_FLAGS
    | _ENUM_PYTEST_FLAGS.keys()
)
_BLOCKED_METADATA_HOSTS = frozenset(
    {"metadata", "metadata.google.internal", "metadata.goog", "metadata.azure.com"}
    | {"metadata.azure.internal", "metadata.aws.internal", "metadata.internal"}
    | {"instance-data", "instance-data.ec2.internal"}
)
# Unconditionally blocked even with allow_private_network=True
_BLOCKED_IPV4_NETWORKS = tuple(
    ipaddress.IPv4Network(n)
    for n in ("169.254.0.0/16", "100.100.100.200/32", "224.0.0.0/4", "240.0.0.0/4")
)
# Blocked by default; permitted only with explicit allow_private_network=True
_BLOCKED_PRIVATE_IPV4_NETWORKS = tuple(
    ipaddress.IPv4Network(n)
    for n in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "0.0.0.0/8",
        "100.64.0.0/10",
    )
)
_BLOCKED_IPV6_NETWORKS = tuple(
    ipaddress.IPv6Network(n) for n in ("fe80::/10", "fd00:ec2::254/128", "ff00::/8")
)
_BLOCKED_PRIVATE_IPV6_NETWORKS = tuple(
    ipaddress.IPv6Network(n) for n in ("::1/128", "::/128", "fc00::/7", "64:ff9b:1::/48")
)
_IPV6_NAT64_NET = ipaddress.IPv6Network("64:ff9b::/96")
_IPV6_V4TRANSLATED_NET = ipaddress.IPv6Network("::ffff:0:0:0/96")
_IPV6_NAT64_PRIVATE_NET = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV6_V4COMPAT_NET = ipaddress.IPv6Network("::/96")
_IPV6_UNSPECIFIED = ipaddress.IPv6Address("::")
_IPV6_LOOPBACK = ipaddress.IPv6Address("::1")
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_MAX_REDIRECT_HOPS = 10
_HTTP_SCHEMES = frozenset({"http", "https"})
_WS_SCHEMES = frozenset({"ws", "wss"})
_DEFAULT_SCHEME_PORTS: dict[str, int] = {"http": 80, "https": 443, "ws": 80, "wss": 443}

_WILDCARD_DNS_BLOCKED_IP_RE = re.compile(
    r"(?:^|[.-])(?:169[.-]254[.-]\d{1,3}[.-]\d{1,3}|100[.-]100[.-]100[.-]200)(?:[.-]|$)"
)
_WILDCARD_DNS_PRIVATE_IP_RE = re.compile(
    r"(?:^|[.-])(?:10[.-]\d{1,3}[.-]\d{1,3}[.-]\d{1,3}"
    r"|127[.-]\d{1,3}[.-]\d{1,3}[.-]\d{1,3}"
    r"|100[.-](?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])[.-]\d{1,3}[.-]\d{1,3}"
    r"|172[.-](?:1[6-9]|2\d|3[01])[.-]\d{1,3}[.-]\d{1,3}"
    r"|192[.-]168[.-]\d{1,3}[.-]\d{1,3}|0[.-]\d{1,3}[.-]\d{1,3}[.-]\d{1,3})\.(?:nip|sslip|xip)\.io$"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_COOKIE_HEADER_INLINE_RE = re.compile(r"(?i)\b(set-cookie|cookie)\s*[:=]\s*([^\r\n;,\s\"']+)")
_SESSION_COOKIE_KV_RE = re.compile(
    r"(?i)\b(session(?:_id|id)?|sid|jsessionid|connect\.sid|phpsessid|csrftoken)\s*=\s*([^\s;,'\"]+)"
)
_TRACE_ZIP_RE = re.compile(r"([A-Za-z0-9_./\\-]+\.zip)\b")
_SHELL_METACHARS_RE = re.compile(r"[;|&`$<>\\\r\n\x00]")
_PATH_METACHARS_RE = re.compile(r"[;|&`$<>\r\n\x00]")
_POSITIVE_INT_RE = re.compile(r"^[1-9]\d*$")
_POSITIVE_FLOAT_RE = re.compile(r"^(?:\d+(?:\.\d+)?|\.\d+)$")
_SAFE_EXPR_RE = re.compile(r"^[A-Za-z0-9_.\-:\s()\[\]=/+*,]+$")
_SAFE_DEVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-()/+]*$")
_SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/\-]*$")
_IP_NUMERIC_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")
_WINDOWS_ABS_PATH_RE = re.compile(r"^(?:[A-Za-z]:[/\\]|\\\\)")


def _stderr_log(message: str) -> None:
    """Emit diagnostic messages strictly to ``sys.stderr`` (never ``stdout``)."""
    with contextlib.suppress(Exception):
        sys.stderr.write(f"[reinwright-mcp] {_redact_strict_text(message)}\n")
        sys.stderr.flush()


def _redact_text(text: str) -> str:
    return _redact_inline_secrets(text) if text else text


def _redact_strict_text(text: str, *, redact_emails: bool = True) -> str:
    if not text:
        return text
    cleaned = _redact_inline_secrets(redact_inline_secrets(text))
    cleaned = _COOKIE_HEADER_INLINE_RE.sub(rf"\1: {REDACTED}", cleaned)
    cleaned = _SESSION_COOKIE_KV_RE.sub(rf"\1={REDACTED}", cleaned)
    return _EMAIL_RE.sub(REDACTED, cleaned) if redact_emails else cleaned


def _redact_strict_url(url: str, *, redact_emails: bool = True) -> str:
    return _redact_strict_text(redact_url(url), redact_emails=redact_emails) if url else url


def _redact_strict_nested(value: Any, *, redact_emails: bool = True) -> Any:
    if isinstance(value, str):
        return _redact_strict_text(value, redact_emails=redact_emails)
    if isinstance(value, list):
        return [_redact_strict_nested(item, redact_emails=redact_emails) for item in value]
    if isinstance(value, dict):
        redacted_body = redact_body(value)
        if not isinstance(redacted_body, dict):
            return _redact_strict_text(str(redacted_body), redact_emails=redact_emails)
        return {
            str(k): REDACTED
            if (is_sensitive_key(str(k)) or is_sensitive_header_name(str(k)))
            else _redact_strict_nested(v, redact_emails=redact_emails)
            for k, v in redacted_body.items()
        }
    return value


def _tail_lines(text: str, max_lines: int) -> str:
    return _redact_text("\n".join(text.splitlines()[-max_lines:])) if text else ""


def _has_path_traversal(raw_path: str) -> bool:
    return ".." in Path(raw_path).parts or any(seg == ".." for seg in re.split(r"[/\\]+", raw_path))


def _get_workspace_root() -> Path:
    configured = os.environ.get("REINWRIGHT_MCP_ROOT", "").strip()
    return Path(configured).expanduser().resolve() if configured else Path.cwd().resolve()


def _ensure_within_workspace(raw_path: str, *, field_name: str) -> Path:
    if _has_path_traversal(raw_path):
        raise ValueError(f"Path traversal ('..') is forbidden in {field_name}: {raw_path!r}")
    root = _get_workspace_root()
    if os.name != "nt" and _WINDOWS_ABS_PATH_RE.match(raw_path):
        raise ValueError(
            f"{field_name} {raw_path!r} resolves outside workspace root {str(root)!r}."
        )
    candidate = Path(raw_path)
    resolved = (candidate if candidate.is_absolute() else root / candidate).resolve()
    if not resolved.is_relative_to(root):
        raise ValueError(
            f"{field_name} {raw_path!r} resolves outside workspace root {str(root)!r}."
        )
    return resolved


def _validate_clean_path_string(
    raw_path: str, *, field_name: str, forbid_leading_dash: bool = False
) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    cleaned = raw_path.strip()
    if any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"{field_name} must not contain null bytes or newlines.")
    if forbid_leading_dash and cleaned.startswith("-"):
        raise ValueError(f"{field_name} must not start with '-': {cleaned!r}")
    if _PATH_METACHARS_RE.search(cleaned):
        raise ValueError(f"{field_name} contains disallowed characters: {cleaned!r}")
    return cleaned


def _validate_workspace_file(raw_path: str, *, field_name: str) -> Path:
    resolved = _ensure_within_workspace(
        _validate_clean_path_string(raw_path, field_name=field_name), field_name=field_name
    )
    if not resolved.is_file():
        raise FileNotFoundError(f"{field_name} file does not exist: {resolved}")
    return resolved


def _validate_evidence_path(path: str) -> Path:
    target = _ensure_within_workspace(
        _validate_clean_path_string(path, field_name="path"), field_name="path"
    )
    if not target.exists():
        raise FileNotFoundError(f"Evidence path does not exist: {target}")
    return target


def _validate_target(target: str) -> str:
    cleaned = _validate_clean_path_string(target, field_name="target", forbid_leading_dash=True)
    file_part = cleaned.split("::", 1)[0]
    if not file_part.strip():
        raise ValueError(f"target must include a file or directory path: {cleaned!r}")
    if _has_path_traversal(file_part) or _has_path_traversal(cleaned):
        raise ValueError(f"Path traversal ('..') is forbidden in target: {cleaned!r}")
    _ensure_within_workspace(file_part, field_name="target")
    return cleaned


def _has_forbidden_url_chars(url: str) -> bool:
    return any(ch == "\\" or ord(ch) < 0x20 or ch == "\x7f" for ch in url)


def _validate_report_dir(report_dir: str) -> str:
    cleaned = _validate_clean_path_string(
        report_dir, field_name="report_dir", forbid_leading_dash=True
    )
    resolved = _ensure_within_workspace(cleaned, field_name="report_dir")
    if resolved == _get_workspace_root():
        raise ValueError(
            "report_dir must be a dedicated subdirectory inside the workspace, not the workspace root."
        )
    return cleaned


def _discover_trace_paths(
    evidence_dir: Path, evidences: Sequence[Any] = (), extra_text: str = ""
) -> list[str]:
    """Discover deduplicated Playwright ``.zip`` trace paths confined to the workspace."""
    workspace_root = _get_workspace_root()
    discovered: list[str] = []
    seen: set[str] = set()

    def _add(raw: str) -> None:
        cleaned = raw.strip()
        if not cleaned or not cleaned.lower().endswith(".zip"):
            return
        with contextlib.suppress(ValueError):
            key = str(_ensure_within_workspace(cleaned, field_name="trace_path"))
            if key not in seen:
                seen.add(key)
                discovered.append(key)

    for ev in evidences:
        meta = getattr(ev, "metadata", None)
        if isinstance(meta, Mapping) and isinstance(meta.get("trace_path"), str):
            _add(meta["trace_path"])
    if evidence_dir.is_dir():
        for zip_file in sorted(evidence_dir.rglob("*.zip")):
            with contextlib.suppress(OSError):
                resolved = zip_file.resolve()
                if resolved.is_relative_to(workspace_root) and str(resolved) not in seen:
                    seen.add(str(resolved))
                    discovered.append(str(resolved))
    if extra_text:
        for match in _TRACE_ZIP_RE.finditer(extra_text):
            _add(match.group(1))
    return discovered


def _resolve_allow_private_network(
    *, allow_private_hosts: bool | None = None, allow_private_network: bool | None = None
) -> bool:
    """Resolve private-network flags consistently with fail-closed semantics."""
    if allow_private_hosts is None and allow_private_network is None:
        return False
    if allow_private_hosts is not None and allow_private_network is not None:
        return bool(allow_private_hosts) and bool(allow_private_network)
    return (
        bool(allow_private_hosts)
        if allow_private_hosts is not None
        else bool(allow_private_network)
    )


def _is_blocked_metadata_hostname(hostname: str) -> bool:
    normalized = hostname.strip().lower().rstrip(".")
    if not normalized:
        return False
    return (
        normalized in _BLOCKED_METADATA_HOSTS
        or normalized.startswith("metadata.")
        or normalized.endswith((".metadata.google.internal", ".metadata.goog"))
        or ".metadata." in normalized
    )


def _is_localhost_hostname(hostname: str) -> bool:
    normalized = hostname.strip().lower().rstrip(".")
    return normalized == "localhost" or normalized.endswith(".localhost")


def _parse_ip_address(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard IPv4/IPv6 or alternate integer/octal/hex IPv4 literals."""
    cleaned = hostname.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    cleaned = cleaned.split("%", 1)[0].rstrip(".")
    if not cleaned:
        return None
    with contextlib.suppress(ValueError):
        return ipaddress.ip_address(cleaned)

    parts = cleaned.split(".")
    if 1 <= len(parts) <= 4 and all(_IP_NUMERIC_PART_RE.match(p) for p in parts):
        nums: list[int] = []
        for part in parts:
            low = part.lower()
            try:
                base = (
                    16
                    if low.startswith("0x")
                    else (8 if len(low) > 1 and low.startswith("0") else 10)
                )
                nums.append(int(low, base))
            except ValueError:
                return None
        if len(nums) == 1 and 0 <= nums[0] <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(nums[0])
        if len(nums) == 2 and nums[0] <= 0xFF and nums[1] <= 0xFFFFFF:
            return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
        if len(nums) == 3 and nums[0] <= 0xFF and nums[1] <= 0xFF and nums[2] <= 0xFFFF:
            return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
        if len(nums) == 4 and all(n <= 0xFF for n in nums):
            return ipaddress.IPv4Address(
                (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
            )
    return None


def _is_blocked_ssrf_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_private_network: bool = False
) -> bool:
    """Return True if *ip* targets metadata, link-local, multicast/reserved, or private SSRF ranges."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_blocked_ssrf_ip(ip.ipv4_mapped, allow_private_network=allow_private_network)
        if ip.sixtofour is not None and _is_blocked_ssrf_ip(
            ip.sixtofour, allow_private_network=allow_private_network
        ):
            return True
        if ip.teredo is not None and any(
            _is_blocked_ssrf_ip(v4, allow_private_network=allow_private_network) for v4 in ip.teredo
        ):
            return True
        if (
            ip in _IPV6_NAT64_NET
            or ip in _IPV6_NAT64_PRIVATE_NET
            or ip in _IPV6_V4TRANSLATED_NET
            or (ip in _IPV6_V4COMPAT_NET and ip not in (_IPV6_UNSPECIFIED, _IPV6_LOOPBACK))
        ):
            embedded_v4 = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if _is_blocked_ssrf_ip(embedded_v4, allow_private_network=allow_private_network):
                return True
        blocked: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = _BLOCKED_IPV6_NETWORKS
        priv: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
            _BLOCKED_PRIVATE_IPV6_NETWORKS
        )
    else:
        blocked, priv = _BLOCKED_IPV4_NETWORKS, _BLOCKED_PRIVATE_IPV4_NETWORKS
    return any(ip in n for n in blocked) or (
        not allow_private_network and any(ip in n for n in priv)
    )


def _validate_resolved_dns(
    hostname: str, port: int, *, allow_private_network: bool = False
) -> None:
    """Resolve *hostname* via ``socket.getaddrinfo`` and fail-closed on errors or blocked IPs."""
    normalized = hostname.strip().lower().rstrip(".")
    if not normalized:
        raise ValueError("URL must include a non-empty hostname (SSRF protection).")
    if _is_blocked_metadata_hostname(normalized):
        raise ValueError(f"Blocked cloud metadata hostname {hostname!r} (SSRF protection).")
    if _WILDCARD_DNS_BLOCKED_IP_RE.search(normalized) is not None:
        raise ValueError(f"Blocked wildcard link-local/metadata IP {hostname!r} (SSRF protection).")
    if not allow_private_network and _WILDCARD_DNS_PRIVATE_IP_RE.search(normalized) is not None:
        raise ValueError(f"Blocked private wildcard IP {hostname!r} (SSRF protection).")
    if _is_localhost_hostname(normalized):
        if not allow_private_network:
            raise ValueError(f"Blocked localhost hostname {hostname!r} (SSRF protection).")
        return
    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(
            f"Blocked {hostname!r}: DNS resolution failed ({exc}) (SSRF protection)."
        ) from exc
    if not addr_infos:
        raise ValueError(f"Blocked {hostname!r}: DNS returned no addresses (SSRF protection).")
    for info in addr_infos:
        if not info[4]:
            continue
        raw_ip = str(info[4][0])
        resolved_ip = _parse_ip_address(raw_ip)
        if resolved_ip is None:
            raise ValueError(f"Blocked DNS for {hostname!r}: unparseable {raw_ip!r} (SSRF).")
        if _is_blocked_ssrf_ip(resolved_ip, allow_private_network=allow_private_network):
            raise ValueError(
                f"Blocked DNS resolution for {hostname!r} -> {resolved_ip} (SSRF protection)."
            )


def _validate_network_url(
    url: str,
    *,
    allowed_schemes: frozenset[str],
    allow_private_network: bool = False,
) -> str:
    """Validate scheme, host, IP literal, metadata, and DNS resolution for HTTP(S)/WS(S) URLs."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string.")
    if _has_forbidden_url_chars(url):
        raise ValueError("URL must not contain backslashes or control characters.")
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        names = " and ".join(f"'{s}'" for s in sorted(allowed_schemes))
        raise ValueError(
            f"Unsupported URL scheme {parsed.scheme!r}: only {names} URLs are permitted."
        )
    hostname = parsed.hostname
    if not parsed.netloc or not hostname:
        raise ValueError(f"URL must include a hostname: {cleaned!r}")
    if _is_blocked_metadata_hostname(hostname):
        raise ValueError(f"Blocked cloud metadata hostname {hostname!r} (SSRF protection).")
    parsed_ip = _parse_ip_address(hostname)
    if parsed_ip is not None:
        if _is_blocked_ssrf_ip(parsed_ip, allow_private_network=allow_private_network):
            raise ValueError(
                f"Blocked link-local, private network, or cloud metadata IP address {hostname!r} (SSRF protection)."
            )
    else:
        try:
            port = parsed.port or _DEFAULT_SCHEME_PORTS[scheme]
        except ValueError as exc:
            raise ValueError(f"Invalid port in URL {cleaned!r}: {exc}") from exc
        _validate_resolved_dns(hostname, port, allow_private_network=allow_private_network)
    return cleaned


def _validate_http_url(url: str, *, allow_private_network: bool = False) -> str:
    return _validate_network_url(
        url, allowed_schemes=_HTTP_SCHEMES, allow_private_network=allow_private_network
    )


def _validate_ws_url(url: str, *, allow_private_network: bool = False) -> str:
    return _validate_network_url(
        url, allowed_schemes=_WS_SCHEMES, allow_private_network=allow_private_network
    )


def _abort_route(route: Any, reason: str = "blockedbyclient") -> None:
    abort_fn = getattr(route, "abort", None)
    if callable(abort_fn):
        try:
            abort_fn(reason)
        except TypeError:
            abort_fn()


def _close_ws_route(ws_route: Any) -> None:
    close_fn = getattr(ws_route, "close", None)
    if callable(close_fn):
        try:
            close_fn(code=1008, reason="SSRF blocked")
        except TypeError:
            close_fn()
        return
    _abort_route(ws_route)


def _extract_location_header(response: Any) -> str | None:
    headers = getattr(response, "headers", None)
    if isinstance(headers, Mapping):
        for k, v in headers.items():
            if str(k).lower() == "location" and isinstance(v, str) and v.strip():
                return v.strip()
    headers_array_fn = getattr(response, "headers_array", None)
    if callable(headers_array_fn):
        with contextlib.suppress(Exception):
            for entry in headers_array_fn():
                if isinstance(entry, Mapping) and str(entry.get("name", "")).lower() == "location":
                    val = entry.get("value")
                    if isinstance(val, str) and val.strip():
                        return val.strip()
    return None


def _install_ssrf_route_guard(driver: Any, *, allow_private_network: bool = False) -> list[str]:
    """Attach Playwright context-level HTTP and WebSocket route guards blocking SSRF targets."""
    blocked_urls: list[str] = []
    page = getattr(driver, "page", None) or getattr(driver, "_page", None)
    context = (
        getattr(driver, "context", None)
        or getattr(driver, "_owned_context", None)
        or getattr(driver, "_context", None)
        or (getattr(page, "context", None) if page is not None else None)
    )

    def _pick(attr: str) -> Any:
        fn = getattr(context, attr, None)
        return fn if callable(fn) else getattr(page, attr, None)

    route_fn, ws_fn = _pick("route"), _pick("route_web_socket")
    if not callable(route_fn) and not callable(ws_fn):
        return blocked_urls

    def _block(url: str, msg: str, route: Any, *, ws: bool = False) -> None:
        blocked_urls.append(_redact_text(url))
        _stderr_log(msg)
        _close_ws_route(route) if ws else _abort_route(route)

    def _check_peer(resp: Any, url: str, route: Any) -> bool:
        fn = getattr(resp, "server_addr", None)
        if not callable(fn):
            return True
        safe_url = _redact_text(url)
        try:
            addr = fn()
        except Exception as exc:
            _block(url, f"SSRF peer check failed for {safe_url}: {_redact_text(str(exc))}", route)
            return False
        raw_ip = (
            addr.get("ipAddress") if isinstance(addr, Mapping) else getattr(addr, "ipAddress", None)
        )
        if not isinstance(raw_ip, str) or not raw_ip.strip():
            _block(url, f"SSRF post-connect blocked missing peer IP for {safe_url}", route)
            return False
        peer_ip = _parse_ip_address(raw_ip)
        if peer_ip is None or _is_blocked_ssrf_ip(
            peer_ip, allow_private_network=allow_private_network
        ):
            _block(
                url,
                f"SSRF post-connect blocked peer IP {_redact_text(raw_ip)} for {safe_url}",
                route,
            )
            return False
        return True

    def _valid_or_block(url: str, label: str, route: Any, *, ws: bool = False) -> bool:
        try:
            (_validate_ws_url if ws else _validate_http_url)(
                url, allow_private_network=allow_private_network
            )
        except ValueError as exc:
            _block(url, f"{label} {_redact_text(url)}: {_redact_text(str(exc))}", route, ws=ws)
            return False
        return True

    def _guard_ws(ws_route: Any) -> None:
        ws_url = str(getattr(ws_route, "url", "") or "")
        if not _valid_or_block(ws_url, "SSRF WS blocked", ws_route, ws=True):
            return
        if callable(connect_fn := getattr(ws_route, "connect_to_server", None)):
            connect_fn()

    redirect_edges: dict[tuple[str, str], tuple[int, tuple[str, str], bool]] = {}

    def _guard_route(route: Any, request: Any = None) -> None:
        req = request if request is not None else getattr(route, "request", None)
        req_url = str(getattr(req, "url", "") or "")
        scheme = urlparse(req_url).scheme.lower()
        if scheme in _HTTP_SCHEMES or (
            not req_url.lower().startswith(("data:", "blob:", "about:"))
            and _has_forbidden_url_chars(req_url)
        ):
            if not _valid_or_block(req_url, "SSRF blocked", route):
                return
        elif scheme and scheme not in {"data", "blob", "about"}:
            _block(req_url, f"SSRF blocked non-HTTP scheme {_redact_text(req_url)}", route)
            return
        else:
            if callable(getattr(route, "continue_", None)):
                route.continue_()
            return
        fetch_fn, fulfill_fn = getattr(route, "fetch", None), getattr(route, "fulfill", None)
        if callable(fetch_fn) and callable(fulfill_fn):
            req_key = req_url.split("#", 1)[0]
            rf = getattr(req, "redirected_from", None)
            prev_key = str(getattr(rf, "url", "") or "").split("#", 1)[0] if rf is not None else ""
            state = redirect_edges.pop((prev_key, req_key), None) if rf is not None else None
            cur_origin = (urlsplit(req_url).scheme.lower(), urlsplit(req_url).netloc.lower())
            hop, origin0, drop_body = state if state is not None else (0, cur_origin, False)
            method = str(getattr(req, "method", "GET") or "GET").upper()
            kw: dict[str, Any] = {"max_redirects": 0}
            hdrs_raw = getattr(req, "headers", None)
            if state is not None and cur_origin != origin0:
                items = hdrs_raw.items() if isinstance(hdrs_raw, Mapping) else ()
                kw["headers"] = {
                    str(k): str(v)
                    for k, v in items
                    if str(k).lower() != "host" and not is_sensitive_header_name(str(k))
                }
            if drop_body and (method != "GET" or getattr(req, "post_data", None)):
                kw["method"], kw["post_data"] = "GET", ""
            try:
                resp = fetch_fn(**kw)
            except Exception as exc:
                _stderr_log(
                    f"SSRF fetch failed for {_redact_text(req_url)}: {_redact_text(str(exc))}"
                )
                _abort_route(route, "failed")
                return
            if not _check_peer(resp, req_url, route):
                return
            status = int(getattr(resp, "status", 0) or 0)
            location = _extract_location_header(resp) if status in _REDIRECT_STATUSES else None
            if location:
                next_url = (
                    location if _has_forbidden_url_chars(location) else urljoin(req_url, location)
                )
                if not _valid_or_block(next_url, "SSRF blocked redirect", route):
                    return
                if hop >= _MAX_REDIRECT_HOPS:
                    _block(
                        next_url,
                        f"SSRF blocked too many redirects: {_redact_text(next_url)}",
                        route,
                    )
                    return
                if len(redirect_edges) >= 256:
                    redirect_edges.pop(next(iter(redirect_edges)))
                next_drop = (
                    drop_body or status == 303 or (status in {301, 302} and method == "POST")
                )
                redirect_edges[(req_key, next_url.split("#", 1)[0])] = (hop + 1, origin0, next_drop)
            fulfill_fn(response=resp)
            return
        if callable(getattr(route, "continue_", None)):
            route.continue_()

    if callable(route_fn):
        route_fn("**/*", _guard_route)
    if callable(ws_fn):
        ws_fn("**/*", _guard_ws)
    return blocked_urls


_FLAG_REGEX_RULES: dict[str, tuple[re.Pattern[str], str]] = {
    "-k": (_SAFE_EXPR_RE, "Unsafe expression for {flag!r}: {val!r}"),
    "-m": (_SAFE_EXPR_RE, "Unsafe expression for {flag!r}: {val!r}"),
    "--maxfail": (_POSITIVE_INT_RE, "Flag {flag!r} requires a positive integer, got {val!r}"),
    "--reinwright-max-steps": (
        _POSITIVE_INT_RE,
        "Flag {flag!r} requires a positive integer, got {val!r}",
    ),
    "--reinwright-device": (_SAFE_DEVICE_RE, "Unsafe value for '--reinwright-device': {val!r}"),
    "--reinwright-model": (_SAFE_MODEL_RE, "Unsafe value for '--reinwright-model': {val!r}"),
}


def _validate_flag_value(flag: str, value: str, *, allow_private_network: bool = False) -> str:
    """Validate the value portion of an allowlisted pytest CLI flag."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Flag {flag!r} requires a non-empty value.")
    cleaned = value.strip()
    if flag == "--reinwright-api-base-url":
        return _validate_http_url(cleaned, allow_private_network=allow_private_network)
    if flag in _PATH_PYTEST_FLAGS:
        _validate_clean_path_string(cleaned, field_name=flag, forbid_leading_dash=True)
        _ensure_within_workspace(cleaned, field_name=flag)
        return cleaned
    if _SHELL_METACHARS_RE.search(cleaned):
        raise ValueError(f"Disallowed characters in value for {flag!r}: {cleaned!r}")
    if _has_path_traversal(cleaned):
        raise ValueError(f"Path traversal ('..') is forbidden in value for {flag!r}: {cleaned!r}")
    if flag in _ENUM_PYTEST_FLAGS:
        allowed, normalize_lower = _ENUM_PYTEST_FLAGS[flag]
        candidate = cleaned.lower() if normalize_lower else cleaned
        if candidate not in allowed:
            raise ValueError(f"Flag {flag!r} must be one of {sorted(allowed)}, got {cleaned!r}")
        return candidate
    if flag == "-n":
        if (low := cleaned.lower()) in _ALLOWED_XDIST_KEYWORDS:
            return low
        if _POSITIVE_INT_RE.match(cleaned):
            return cleaned
        raise ValueError(
            f"Flag '-n' requires a positive integer or one of {sorted(_ALLOWED_XDIST_KEYWORDS)}, got {cleaned!r}"
        )
    if flag == "--reinwright-timeout":
        if not _POSITIVE_FLOAT_RE.match(cleaned) or float(cleaned) <= 0:
            raise ValueError(f"Flag {flag!r} requires a positive number, got {cleaned!r}")
        return cleaned
    if flag in _FLAG_REGEX_RULES:
        pat, msg_tmpl = _FLAG_REGEX_RULES[flag]
        if not pat.match(cleaned):
            raise ValueError(msg_tmpl.format(flag=flag, val=cleaned))
        return cleaned
    raise ValueError(f"Unsupported pytest flag: {flag!r}")


def _validate_extra_args(
    extra_args: Sequence[str] | None, *, allow_private_network: bool = False
) -> list[str]:
    """Allowlist-validate optional pytest flags, rejecting dangerous or unknown arguments."""
    if extra_args is None:
        return []
    if isinstance(extra_args, (str, bytes)) or not isinstance(extra_args, Sequence):
        raise ValueError("extra_args must be a list of strings.")
    validated: list[str] = []
    idx, items = 0, list(extra_args)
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
        elif "=" in token:
            flag, val = token.split("=", 1)
            if flag not in _VALUE_PYTEST_FLAGS:
                raise ValueError(f"Disallowed pytest flag in extra_args: {flag!r}")
            safe_val = _validate_flag_value(flag, val, allow_private_network=allow_private_network)
            validated.extend(
                [flag, safe_val] if flag in {"-k", "-m", "-n"} else [f"{flag}={safe_val}"]
            )
            idx += 1
        elif token in _VALUE_PYTEST_FLAGS:
            if idx + 1 >= len(items):
                raise ValueError(f"Pytest flag {token!r} is missing its value.")
            if not isinstance(items[idx + 1], str):
                raise ValueError(f"Value for pytest flag {token!r} must be a string.")
            safe_val = _validate_flag_value(
                token, items[idx + 1], allow_private_network=allow_private_network
            )
            validated.extend(
                [token, safe_val] if token in {"-k", "-m", "-n"} else [f"{token}={safe_val}"]
            )
            idx += 2
        else:
            raise ValueError(f"Disallowed pytest argument in extra_args: {token!r}")
    return validated
