"""SSRF protection, workspace confinement, CLI allowlisting, and redaction helpers for MCP."""

from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import socket
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from reinwright.redaction import (
    _IGNORED_UNICODE_RE,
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
_BLOCKED_IPV4_NETWORKS = tuple(
    ipaddress.IPv4Network(n)
    for n in ("169.254.0.0/16", "100.100.100.200/32", "224.0.0.0/4", "240.0.0.0/4")
)
_BLOCKED_PRIVATE_IPV4_NETWORKS = tuple(
    ipaddress.IPv4Network(n)
    for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    + ("0.0.0.0/8", "100.64.0.0/10")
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
_SAFE_EXPR_RE = re.compile(r"^(?!-)[A-Za-z0-9_.\-:\s()\[\]=/+*,]+$")
_SAFE_DEVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-()/+]*$")
_SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/\-]*$")
_IP_NUMERIC_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")
_WINDOWS_ABS_PATH_RE = re.compile(r"^(?:[A-Za-z]:[/\\]|\\\\)")
_IDNA_DOT_MAP = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
_IPV6_ZONE_HOST_RE = re.compile(r"^[0-9a-fA-F:.]+%25[A-Za-z0-9._~-]+$")
_FORBIDDEN_HOST_CHARS_RE = re.compile(r"[\s/@\\?#]")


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
    candidate = Path(raw_path)
    resolved = (candidate if candidate.is_absolute() else root / candidate).resolve()
    if (os.name != "nt" and _WINDOWS_ABS_PATH_RE.match(raw_path)) or not resolved.is_relative_to(
        root
    ):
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
    flags = [bool(f) for f in (allow_private_hosts, allow_private_network) if f is not None]
    return bool(flags) and all(flags)


_IDNA_DIVERGENT_CHARS = frozenset({"ß", "ẞ", "ς"})


def _encode_idna_uts46(norm: str, raw_hostname: str) -> str:
    """Encode non-ASCII hostnames via UTS#46/IDNA 2008 to match httpx and Chromium."""
    try:
        import idna
    except ImportError:
        if any(ch in _IDNA_DIVERGENT_CHARS for ch in norm):
            raise ValueError(
                f"Blocked IDNA-divergent hostname {raw_hostname!r} without `idna` (SSRF protection)."
            ) from None
        return norm.encode("idna").decode("ascii")
    return idna.encode(norm, uts46=True, transitional=False).decode("ascii")


def _normalize_hostname(
    hostname: str, *, allow_ipv6_zone: bool = False, raw_host_part: str = ""
) -> str:
    """Normalize Unicode/IDNA hostnames and reject ``%``, control/invisible, or delimiter tricks."""
    raw = hostname.strip()
    norm = unicodedata.normalize("NFKC", raw).translate(_IDNA_DOT_MAP).lower()
    if (
        any(unicodedata.category(c) == "Cf" or ord(c) < 0x20 or c == "\x7f" for c in raw + norm)
        or _IGNORED_UNICODE_RE.search(raw + norm) is not None
    ):
        raise ValueError(f"Blocked invisible/control chars in {hostname!r} (SSRF protection).")
    if "%" in norm:
        if not (
            allow_ipv6_zone and raw_host_part.startswith("[") and _IPV6_ZONE_HOST_RE.fullmatch(norm)
        ):
            raise ValueError(f"Blocked percent-encoded hostname {hostname!r} (SSRF protection).")
    elif _FORBIDDEN_HOST_CHARS_RE.search(norm) or (
        raw_host_part and ":" in norm and not raw_host_part.startswith("[")
    ):
        raise ValueError(f"Blocked invalid hostname {hostname!r} (SSRF protection).")
    if norm.isascii():
        return norm
    try:
        return _encode_idna_uts46(norm, hostname)
    except UnicodeError as exc:
        raise ValueError(f"Blocked invalid IDNA hostname {hostname!r} (SSRF protection).") from exc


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
    if "%" in cleaned:
        if ":" not in cleaned:
            return None
        head, zone = cleaned.split("%", 1)
        if not zone or "%" in zone:
            return None
        with contextlib.suppress(ValueError):
            return ipaddress.IPv6Address(head)
        return None
    cleaned = cleaned.rstrip(".")
    if not cleaned:
        return None
    with contextlib.suppress(ValueError):
        return ipaddress.ip_address(cleaned)

    parts = cleaned.split(".")
    if 1 <= len(parts) <= 4 and all(_IP_NUMERIC_PART_RE.match(p) for p in parts):
        nums: list[int] = []
        for part in parts:
            low = part.lower()
            base = 16 if low.startswith("0x") else (8 if len(low) > 1 and low[0] == "0" else 10)
            try:
                nums.append(int(low, base))
            except ValueError:
                return None
        if all(n <= 0xFF for n in nums[:-1]) and 0 <= nums[-1] <= (
            0xFFFFFFFF >> (8 * (len(nums) - 1))
        ):
            acc = 0
            for i, n in enumerate(nums[:-1]):
                acc |= n << (24 - 8 * i)
            return ipaddress.IPv4Address(acc | nums[-1])
    return None


def _is_blocked_ssrf_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_private_network: bool = False
) -> bool:
    """Return True if *ip* targets metadata, link-local, multicast/reserved, or private SSRF ranges."""
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = [a for a in (ip.ipv4_mapped, ip.sixtofour, *(ip.teredo or ())) if a is not None]
        if (
            ip in _IPV6_NAT64_NET
            or ip in _IPV6_NAT64_PRIVATE_NET
            or ip in _IPV6_V4TRANSLATED_NET
            or (ip in _IPV6_V4COMPAT_NET and ip not in (_IPV6_UNSPECIFIED, _IPV6_LOOPBACK))
        ):
            embedded.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if any(
            _is_blocked_ssrf_ip(v4, allow_private_network=allow_private_network) for v4 in embedded
        ):
            return True
        return any(ip in n for n in _BLOCKED_IPV6_NETWORKS) or (
            not allow_private_network and any(ip in n for n in _BLOCKED_PRIVATE_IPV6_NETWORKS)
        )
    return any(ip in n for n in _BLOCKED_IPV4_NETWORKS) or (
        not allow_private_network and any(ip in n for n in _BLOCKED_PRIVATE_IPV4_NETWORKS)
    )


def _validate_resolved_dns(
    hostname: str, port: int, *, allow_private_network: bool = False
) -> None:
    """Resolve *hostname* via ``socket.getaddrinfo`` and fail-closed on errors or blocked IPs."""
    normalized = _normalize_hostname(hostname).rstrip(".")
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
        addr_infos = socket.getaddrinfo(normalized, port, type=socket.SOCK_STREAM)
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
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        names = " and ".join(f"'{s}'" for s in sorted(allowed_schemes))
        raise ValueError(
            f"Unsupported URL scheme {parsed.scheme!r}: only {names} URLs are permitted."
        )
    hostname = parsed.hostname
    if not parsed.netloc or not hostname:
        raise ValueError(f"URL must include a hostname: {cleaned!r}")
    raw_userinfo, sep, raw_host_part = parsed.netloc.rpartition("@")
    norm_host = _normalize_hostname(hostname, allow_ipv6_zone=True, raw_host_part=raw_host_part)
    if _is_blocked_metadata_hostname(norm_host):
        raise ValueError(f"Blocked cloud metadata hostname {hostname!r} (SSRF protection).")
    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in URL {cleaned!r}: {exc}") from exc
    parsed_ip = _parse_ip_address(norm_host)
    if parsed_ip is not None:
        if _is_blocked_ssrf_ip(parsed_ip, allow_private_network=allow_private_network):
            raise ValueError(
                f"Blocked link-local, private network, or cloud metadata IP address {hostname!r} (SSRF protection)."
            )
    else:
        _validate_resolved_dns(
            norm_host,
            parsed_port or _DEFAULT_SCHEME_PORTS[scheme],
            allow_private_network=allow_private_network,
        )
    host_tok = f"[{norm_host}]" if ":" in norm_host else norm_host
    new_hostport = f"{host_tok}:{parsed_port}" if parsed_port is not None else host_tok
    return urlunsplit(
        (scheme, f"{raw_userinfo}{sep}{new_hostport}", parsed.path, parsed.query, parsed.fragment)
    )


def _validate_http_url(url: str, *, allow_private_network: bool = False) -> str:
    return _validate_network_url(
        url, allowed_schemes=_HTTP_SCHEMES, allow_private_network=allow_private_network
    )


def _validate_ws_url(url: str, *, allow_private_network: bool = False) -> str:
    return _validate_network_url(
        url, allowed_schemes=_WS_SCHEMES, allow_private_network=allow_private_network
    )


def _install_ssrf_route_guard(driver: Any, *, allow_private_network: bool = False) -> list[str]:
    """Attach Playwright context-level HTTP and WebSocket route guards blocking SSRF targets."""
    from reinwright.harness.mcp._ssrf_route import _install_ssrf_route_guard as _impl

    return _impl(driver, allow_private_network=allow_private_network)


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
        elif "=" in token or token in _VALUE_PYTEST_FLAGS:
            if "=" in token:
                flag, val = token.split("=", 1)
                if flag not in _VALUE_PYTEST_FLAGS:
                    raise ValueError(f"Disallowed pytest flag in extra_args: {flag!r}")
                step = 1
            else:
                if idx + 1 >= len(items):
                    raise ValueError(f"Pytest flag {token!r} is missing its value.")
                if not isinstance(items[idx + 1], str):
                    raise ValueError(f"Value for pytest flag {token!r} must be a string.")
                flag, val, step = token, items[idx + 1], 2
            safe_val = _validate_flag_value(flag, val, allow_private_network=allow_private_network)
            validated.extend(
                [flag, safe_val] if flag in {"-k", "-m", "-n"} else [f"{flag}={safe_val}"]
            )
            idx += step
        else:
            raise ValueError(f"Disallowed pytest argument in extra_args: {token!r}")
    return validated
