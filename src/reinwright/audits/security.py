"""Deterministic security hygiene audits for Reinwright.

Checks HTTP security headers, cookie flags (Secure / HttpOnly / SameSite),
HTTPS & mixed content, leaked credentials/API keys, and exposed stack traces.
Raw matched secrets are ALWAYS masked before being stored in any finding.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Mapping, Sequence
from typing import Any
from urllib.parse import urlparse

from reinwright.redaction import (
    ANTHROPIC_KEY_RE as _ANTHROPIC_KEY_RE,
)
from reinwright.redaction import (
    AWS_KEY_RE as _AWS_KEY_RE,
)
from reinwright.redaction import (
    BEARER_BASIC_SCAN_RE as _BEARER_BASIC_RE,
)
from reinwright.redaction import (
    GITHUB_TOKEN_RE as _GITHUB_TOKEN_RE,
)
from reinwright.redaction import (
    GOOGLE_API_KEY_RE as _GOOGLE_API_KEY_RE,
)
from reinwright.redaction import (
    HARDCODED_PASSWORD_RE as _HARDCODED_PASSWORD_RE,
)
from reinwright.redaction import (
    JWT_RE as _JWT_RE,
)
from reinwright.redaction import (
    OPENAI_KEY_RE as _OPENAI_KEY_RE,
)
from reinwright.redaction import (
    PEM_BLOCK_RE as _PEM_BLOCK_RE,
)
from reinwright.redaction import (
    PEM_HEADER_RE as _PEM_HEADER_RE,
)
from reinwright.redaction import (
    QUERY_SECRET_SCAN_RE as _QUERY_SECRET_RE,
)
from reinwright.redaction import (
    SLACK_TOKEN_RE as _SLACK_TOKEN_RE,
)
from reinwright.redaction import (
    STRIPE_KEY_RE as _STRIPE_KEY_RE,
)
from reinwright.redaction import (
    URL_USERINFO_PAIR_RE as _URL_USERINFO_RE,
)
from reinwright.redaction import (
    is_placeholder_value as _is_placeholder_value,
)
from reinwright.redaction import (
    is_plain_english_basic_word as _is_plain_english_basic_word,
)
from reinwright.redaction import (
    mask_inline_secrets as _redact_inline_secrets,
)
from reinwright.redaction import (
    mask_secret_match,
)
from reinwright.types import NetworkRecord, SecurityFinding, SecurityReport, SecuritySeverity

REQUIRED_SECURITY_HEADERS: tuple[str, ...] = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
)

_HEADER_SEVERITY: dict[str, SecuritySeverity] = {
    "strict-transport-security": SecuritySeverity.HIGH,
    "content-security-policy": SecuritySeverity.HIGH,
    "x-content-type-options": SecuritySeverity.MEDIUM,
    "x-frame-options": SecuritySeverity.MEDIUM,
    "referrer-policy": SecuritySeverity.LOW,
}

_AUTH_REQUEST_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH"})
_AUTH_ENDPOINT_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:log[-_]?in|sign[-_]?in|sign[-_]?up|auth|authenticate|"
    r"sessions?|token|oauth\d*|connect|openid-connect|register|password|"
    r"reset[-_]?password|change[-_]?password|forgot[-_]?password)(?:/|$)"
)
_AUTH_TOKEN_RESPONSE_PATH_RE = re.compile(
    r"(?i)^/(?:"
    r"(?:(?:api(?:/v\d+)?|v\d+)/)?(?:"
    r"auth/(?:log[-_]?in|sign[-_]?in|token|refresh|sessions?)|"
    r"oauth\d*/(?:token|refresh)|"
    r"connect/token|"
    r"openid-connect/token|"
    r"sessions"
    r")|"
    r"(?:[a-z0-9._-]+/)*protocol/openid-connect/token|"
    r"log[-_]?in|sign[-_]?in|token|refresh"
    r")/?$"
)
DEFAULT_HTTPONLY_EXEMPT_COOKIES: frozenset[str] = frozenset(
    {
        "csrftoken",
        "csrf_token",
        "csrf-token",
        "csrf",
        "xsrf-token",
        "xsrf_token",
        "xsrftoken",
        "xsrf",
        "_csrf",
        "_xsrf",
        "__host-csrf",
        "__host-csrftoken",
        "__host-csrf-token",
        "__host-xsrf-token",
        "__secure-csrf",
        "__secure-csrftoken",
        "__secure-csrf-token",
        "__secure-xsrf-token",
    }
)
_CSRF_COOKIE_TOKEN_RE = re.compile(r"(?i)(?:^|[-_.])(?:csrf|xsrf)(?:token)?(?:$|[-_.])")
_SAFE_REFERRER_POLICIES: frozenset[str] = frozenset(
    {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "origin",
        "origin-when-cross-origin",
    }
)
_UNSAFE_REFERRER_POLICIES: frozenset[str] = frozenset(
    {
        "unsafe-url",
        "no-referrer-when-downgrade",
    }
)
_CSP_NONCE_OR_HASH_RE = re.compile(r"^'(?:nonce|sha256|sha384|sha512)-[a-z0-9+/=_-]+'$")
_STACK_TRACE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"Traceback \(most recent call last\):[\s\S]{0,200}"),
    re.compile(
        r"(?:TypeError|ReferenceError|SyntaxError|RangeError|Error):\s+[^\r\n]{1,300}\r?\n\s+at\s+\S+"
    ),
    re.compile(
        r"(?:^|(?<=[^\w.$]))[\w.$]{1,120}(?:Exception|Error)(?::[^\r\n]{0,300})?\r?\n\s+at\s+[\w.$]{1,120}\([^)\r\n]{0,200}:\d+\)"
    ),
)
_MAX_SCAN_CHARS = 2_000_000
_SCAN_CHUNK_CHARS = 256_000
_SCAN_CHUNK_OVERLAP = 4_096


def _is_auth_request(rec: NetworkRecord) -> bool:
    """Return True if *rec* is a standard outbound authentication request."""
    if (rec.method or "").upper() not in _AUTH_REQUEST_METHODS:
        return False
    path = urlparse(rec.url or "").path
    return bool(_AUTH_ENDPOINT_PATH_RE.search(path))


def _is_auth_token_response(
    rec: NetworkRecord,
    auth_token_response_paths: Collection[str] | None = None,
) -> bool:
    """Return True if *rec* is a successful response from an auth-token issuance endpoint."""
    if rec.status is not None and not (200 <= rec.status < 300):
        return False
    raw_path = urlparse(rec.url or "").path
    if not raw_path:
        return False
    if auth_token_response_paths is not None:
        norm_path = raw_path.rstrip("/").lower() or "/"
        normalized_allowed = {
            (str(p).strip().rstrip("/").lower() or "/")
            for p in auth_token_response_paths
            if str(p).strip()
        }
        return norm_path in normalized_allowed
    return bool(_AUTH_TOKEN_RESPONSE_PATH_RE.match(raw_path))


def _is_httponly_exempt_cookie(
    name: str,
    httponly_exempt_cookies: Collection[str] | None = None,
) -> bool:
    """Return True if cookie *name* is exempt from requiring the HttpOnly flag (e.g. CSRF)."""
    lowered = name.strip().lower()
    if not lowered:
        return False
    if httponly_exempt_cookies is not None:
        allowed = {
            str(item).strip().lower() for item in httponly_exempt_cookies if str(item).strip()
        }
        return lowered in allowed
    if lowered in DEFAULT_HTTPONLY_EXEMPT_COOKIES:
        return True
    stripped = lowered.removeprefix("__host-").removeprefix("__secure-")
    if stripped in DEFAULT_HTTPONLY_EXEMPT_COOKIES:
        return True
    return bool(_CSRF_COOKIE_TOKEN_RE.search(stripped))


def _mask_snippet(text: str) -> str:
    """Mask inline secrets (including Stripe, Google, and Slack tokens) in diagnostic snippets."""
    if not text:
        return text
    out = _redact_inline_secrets(text)
    out = _STRIPE_KEY_RE.sub(lambda m: mask_secret_match(m.group(1)), out)
    out = _GOOGLE_API_KEY_RE.sub(lambda m: mask_secret_match(m.group(1)), out)
    out = _SLACK_TOKEN_RE.sub(lambda m: mask_secret_match(m.group(1)), out)
    return out


def scan_secrets(
    text: str,
    *,
    location: str = "",
    max_scan_chars: int = _MAX_SCAN_CHARS,
) -> list[SecurityFinding]:
    """Scan *text* in overlapping chunks for leaked secrets and stack traces (fail-closed on truncation)."""
    if not text:
        return []
    safe_location = _mask_snippet(location) if location else ""
    truncated = len(text) > max_scan_chars
    effective_text = text[:max_scan_chars] if truncated else text
    if len(effective_text) <= _SCAN_CHUNK_CHARS:
        findings = _scan_secrets_chunk(effective_text, safe_location=safe_location)
    else:
        findings = []
        seen: set[tuple[str, str, str]] = set()
        step = max(1, _SCAN_CHUNK_CHARS - _SCAN_CHUNK_OVERLAP)
        for offset in range(0, len(effective_text), step):
            chunk = effective_text[offset : offset + _SCAN_CHUNK_CHARS]
            for f in _scan_secrets_chunk(chunk, safe_location=safe_location):
                key = (f.rule_id, f.location, f.redacted_evidence)
                if key not in seen:
                    seen.add(key)
                    findings.append(f)
            if offset + _SCAN_CHUNK_CHARS >= len(effective_text):
                break
    if truncated:
        findings.append(
            SecurityFinding(
                rule_id="secret-scan-truncated",
                category="secret",
                severity=SecuritySeverity.MEDIUM,
                location=safe_location,
                message=(
                    f"Payload length ({len(text)} chars) exceeded secret scan cap "
                    f"({max_scan_chars} chars); tail was not scanned (fail-closed)."
                ),
                redacted_evidence=f"truncated:{len(text)}>{max_scan_chars}",
            )
        )
    return findings


def _scan_secrets_chunk(text: str, *, safe_location: str) -> list[SecurityFinding]:
    """Scan a single bounded text chunk for leaked credentials and stack traces."""
    findings: list[SecurityFinding] = []
    anthropic_spans: list[tuple[int, int]] = []
    covered_token_spans: list[tuple[int, int]] = []
    query_secret_spans: list[tuple[int, int]] = []
    pem_spans: list[tuple[int, int]] = []

    def _emit(rule_id: str, severity: SecuritySeverity, message: str, evidence: str) -> None:
        findings.append(
            SecurityFinding(
                rule_id=rule_id,
                category="secret",
                severity=severity,
                location=safe_location,
                message=message,
                redacted_evidence=evidence,
            )
        )

    for match in _AWS_KEY_RE.finditer(text):
        covered_token_spans.append(match.span(1))
        _emit(
            "secret-aws-key",
            SecuritySeverity.CRITICAL,
            "Potential AWS access key ID exposed.",
            mask_secret_match(match.group(1)),
        )

    for match in _ANTHROPIC_KEY_RE.finditer(text):
        anthropic_spans.append(match.span(1))
        covered_token_spans.append(match.span(1))
        _emit(
            "secret-anthropic-key",
            SecuritySeverity.CRITICAL,
            "Potential Anthropic API key exposed.",
            mask_secret_match(match.group(1)),
        )

    for match in _OPENAI_KEY_RE.finditer(text):
        start, end = match.span(1)
        if any(a_start <= start and end <= a_end for a_start, a_end in anthropic_spans):
            continue
        covered_token_spans.append((start, end))
        _emit(
            "secret-openai-key",
            SecuritySeverity.CRITICAL,
            "Potential OpenAI API key exposed.",
            mask_secret_match(match.group(1)),
        )

    for match in _GITHUB_TOKEN_RE.finditer(text):
        covered_token_spans.append(match.span(1))
        _emit(
            "secret-github-token",
            SecuritySeverity.CRITICAL,
            "Potential GitHub personal/app token exposed.",
            mask_secret_match(match.group(1)),
        )

    for match in _STRIPE_KEY_RE.finditer(text):
        token_val = match.group(1)
        if token_val.startswith("pk_"):
            continue
        covered_token_spans.append(match.span(1))
        severity = (
            SecuritySeverity.CRITICAL
            if token_val.startswith(("sk_live_", "rk_live_"))
            else SecuritySeverity.HIGH
        )
        _emit(
            "secret-stripe-key",
            severity,
            "Potential Stripe secret/restricted API key exposed.",
            mask_secret_match(token_val),
        )

    for match in _GOOGLE_API_KEY_RE.finditer(text):
        covered_token_spans.append(match.span(1))
        _emit(
            "secret-google-api-key",
            SecuritySeverity.HIGH,
            "Potential Google API key exposed.",
            mask_secret_match(match.group(1)),
        )

    for match in _SLACK_TOKEN_RE.finditer(text):
        covered_token_spans.append(match.span(1))
        _emit(
            "secret-slack-token",
            SecuritySeverity.CRITICAL,
            "Potential Slack API token exposed.",
            mask_secret_match(match.group(1)),
        )

    for match in _JWT_RE.finditer(text):
        covered_token_spans.append(match.span(1))
        _emit(
            "secret-jwt",
            SecuritySeverity.HIGH,
            "Potential JSON Web Token (JWT) exposed.",
            mask_secret_match(match.group(1)),
        )

    for match in _BEARER_BASIC_RE.finditer(text):
        scheme, token_val = match.group(1), match.group(2)
        if (
            not token_val
            or _is_placeholder_value(token_val)
            or _is_plain_english_basic_word(scheme, token_val)
        ):
            continue
        start, end = match.span(2)
        if any(c_start <= start and end <= c_end for c_start, c_end in covered_token_spans):
            continue
        rule_id = "secret-basic-auth" if scheme.lower() == "basic" else "secret-bearer-token"
        _emit(
            rule_id,
            SecuritySeverity.HIGH,
            f"Potential HTTP {scheme} authorization credential exposed.",
            f"{scheme} {mask_secret_match(token_val)}",
        )

    for match in _URL_USERINFO_RE.finditer(text):
        scheme_prefix = match.group(1)
        password_val = match.group(3)
        if not password_val or _is_placeholder_value(password_val):
            continue
        findings.append(
            SecurityFinding(
                rule_id="secret-url-userinfo",
                category="secret",
                severity=SecuritySeverity.HIGH,
                location=safe_location,
                message="Credentials embedded in URL userinfo component detected.",
                redacted_evidence=f"{scheme_prefix}[REDACTED]:[REDACTED]@",
            )
        )

    for match in _QUERY_SECRET_RE.finditer(text):
        param_prefix = match.group(1)
        secret_val = match.group(2)
        if not secret_val or len(secret_val) < 4 or _is_placeholder_value(secret_val):
            continue
        query_secret_spans.append(match.span(0))
        param_name = param_prefix.lstrip("?&").rstrip("=")
        findings.append(
            SecurityFinding(
                rule_id="secret-query-param",
                category="secret",
                severity=SecuritySeverity.HIGH,
                location=safe_location,
                message=f"Sensitive credential exposed in URL query parameter ({param_name}).",
                redacted_evidence=f"{param_prefix}{mask_secret_match(secret_val)}",
            )
        )

    for match in _PEM_BLOCK_RE.finditer(text):
        pem_spans.append(match.span(0))
        findings.append(
            SecurityFinding(
                rule_id="secret-private-key",
                category="secret",
                severity=SecuritySeverity.CRITICAL,
                location=safe_location,
                message="PEM private key material exposed.",
                redacted_evidence=mask_secret_match(match.group(0)),
            )
        )

    for match in _PEM_HEADER_RE.finditer(text):
        start, end = match.span(0)
        if any(p_start <= start and end <= p_end for p_start, p_end in pem_spans):
            continue
        findings.append(
            SecurityFinding(
                rule_id="secret-private-key",
                category="secret",
                severity=SecuritySeverity.CRITICAL,
                location=safe_location,
                message="PEM private key header exposed.",
                redacted_evidence=mask_secret_match(match.group(0)),
            )
        )

    for match in _HARDCODED_PASSWORD_RE.finditer(text):
        start, end = match.span(0)
        if any(q_start <= start and end <= q_end for q_start, q_end in query_secret_spans):
            continue
        key_name = match.group(1)
        secret_val = match.group(3) if match.group(3) is not None else match.group(4)
        if not secret_val or _is_placeholder_value(secret_val):
            continue
        findings.append(
            SecurityFinding(
                rule_id="secret-hardcoded-password",
                category="secret",
                severity=SecuritySeverity.HIGH,
                location=safe_location,
                message=f"Hardcoded credential assignment ({key_name}) detected.",
                redacted_evidence=f"{key_name}={mask_secret_match(secret_val)}",
            )
        )

    for pattern in _STACK_TRACE_PATTERNS:
        trace_match = pattern.search(text)
        if trace_match is not None:
            snippet = trace_match.group(0).strip().splitlines()[0][:120]
            findings.append(
                SecurityFinding(
                    rule_id="info-stack-trace",
                    category="information-disclosure",
                    severity=SecuritySeverity.MEDIUM,
                    location=safe_location,
                    message="Unhandled application stack trace exposed.",
                    redacted_evidence=_mask_snippet(snippet),
                )
            )
            break

    return findings


_HSTS_MIN_MAX_AGE = 31_536_000
_LOCAL_DEV_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})


def _is_local_http_url(url: str) -> bool:
    """Return True if *url* is an HTTP local-dev loopback origin where HSTS does not apply."""
    if not url:
        return False
    parsed = urlparse(url)
    if parsed.scheme.lower() != "http":
        return False
    host = (parsed.hostname or "").lower()
    return host in _LOCAL_DEV_HOSTS or host.endswith(".localhost")


def _normalize_origin(raw: str) -> str:
    """Return normalized ``scheme://host[:port]`` origin string, or empty string."""
    val = (raw or "").strip()
    if not val:
        return ""
    parsed = urlparse(val)
    scheme = parsed.scheme.lower()
    if not scheme or not parsed.hostname:
        return ""
    host = parsed.hostname.lower()
    try:
        port = parsed.port
    except ValueError:
        return f"{scheme}://{parsed.netloc.lower()}"
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def _parse_csp_directives(raw_csp: str) -> dict[str, list[str]]:
    """Parse a Content-Security-Policy header into ``{directive: [sources]}`` (first wins)."""
    directives: dict[str, list[str]] = {}
    for segment in raw_csp.split(";"):
        part = segment.strip()
        if not part:
            continue
        tokens = part.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        sources = [tok.lower() for tok in tokens[1:]]
        directives.setdefault(name, sources)
    return directives


def _csp_has_safe_frame_ancestors(directives: dict[str, list[str]]) -> bool:
    """Return True if CSP ``frame-ancestors`` provides modern clickjacking protection."""
    sources = directives.get("frame-ancestors")
    if not sources:
        return False
    if sources == ["'none'"]:
        return True
    for src in sources:
        if src == "'self'":
            continue
        if src.startswith("https://") and "*" not in src and len(src) > len("https://"):
            continue
        return False
    return True


def _audit_referrer_policy(raw_val: str) -> str | None:
    """Return a deterministic weakness reason for an unsafe/invalid Referrer-Policy value."""
    recognized = _SAFE_REFERRER_POLICIES | _UNSAFE_REFERRER_POLICIES
    tokens = [tok.strip().lower() for tok in raw_val.split(",") if tok.strip()]
    effective: str | None = None
    for tok in tokens:
        if tok in recognized:
            effective = tok
    if effective is None:
        return f"Invalid/unrecognized referrer-policy value: {raw_val}"
    if effective == "unsafe-url":
        return (
            "Insecure referrer-policy value ('unsafe-url' leaks full URL including query "
            "parameters across origins and HTTP downgrades)"
        )
    if effective == "no-referrer-when-downgrade":
        return (
            "Weak referrer-policy value ('no-referrer-when-downgrade' leaks full URL and "
            "query parameters to cross-origin HTTPS destinations)"
        )
    return None


def _audit_csp_policy(raw_csp: str) -> list[str]:
    """Return deterministic weakness descriptions for a Content-Security-Policy value."""
    directives = _parse_csp_directives(raw_csp)
    issues: list[str] = []

    default_sources = directives.get("default-src")
    if default_sources is not None and "*" in default_sources:
        issues.append("default-src allows wildcard '*'")

    has_script_src = "script-src" in directives
    has_default_src = "default-src" in directives
    if not has_script_src and not has_default_src:
        issues.append("missing script-src and default-src fallback directive")
        script_targets: list[tuple[str, list[str]]] = []
    elif has_script_src:
        script_targets = [("script-src", directives["script-src"])]
    else:
        script_targets = [("default-src", directives["default-src"])]

    if "script-src-elem" in directives:
        script_targets.append(("script-src-elem", directives["script-src-elem"]))

    for directive_name, sources in script_targets:
        has_nonce_or_hash = any(_CSP_NONCE_OR_HASH_RE.fullmatch(src) for src in sources)
        if directive_name != "default-src" and "*" in sources:
            issues.append(f"{directive_name} allows wildcard '*'")
        if "'unsafe-eval'" in sources:
            issues.append(f"{directive_name} allows 'unsafe-eval'")
        if "'unsafe-inline'" in sources and not has_nonce_or_hash:
            issues.append(f"{directive_name} allows 'unsafe-inline'")

    # Also catch 'unsafe-eval' in default-src when script-src was specified separately
    if (
        has_script_src
        and default_sources is not None
        and "'unsafe-eval'" in default_sources
        and not any("'unsafe-eval'" in msg for msg in issues)
    ):
        issues.append("default-src allows 'unsafe-eval'")

    return issues


def audit_cors_headers(
    response_headers: Mapping[str, str],
    *,
    url: str = "",
    request_headers: Mapping[str, str] | None = None,
    trusted_origins: Sequence[str] | None = None,
) -> list[SecurityFinding]:
    """Audit HTTP response headers for dangerous CORS misconfigurations.

    Flags:
    - ``Access-Control-Allow-Origin: *`` combined with ``Access-Control-Allow-Credentials: true``
    - ``Access-Control-Allow-Origin: null`` combined with ``Access-Control-Allow-Credentials: true``
    - Reflected or untrusted ``Access-Control-Allow-Origin`` combined with
      ``Access-Control-Allow-Credentials: true``
    """
    resp_lower = {str(k).lower(): str(v).strip() for k, v in response_headers.items()}
    acao = resp_lower.get("access-control-allow-origin", "").strip()
    acac = resp_lower.get("access-control-allow-credentials", "").strip().lower()
    if not acao or acac != "true":
        return []

    safe_url = _redact_inline_secrets(url) if url else ""
    findings: list[SecurityFinding] = []

    if acao == "*":
        findings.append(
            SecurityFinding(
                rule_id="cors-wildcard-credentials",
                category="cors",
                severity=SecuritySeverity.CRITICAL,
                location=safe_url,
                message=(
                    "CORS misconfiguration: Access-Control-Allow-Origin: * combined with "
                    "Access-Control-Allow-Credentials: true."
                ),
                redacted_evidence=(
                    "access-control-allow-origin=*; access-control-allow-credentials=true"
                ),
            )
        )
        return findings

    if acao.lower() == "null":
        findings.append(
            SecurityFinding(
                rule_id="cors-null-origin-credentials",
                category="cors",
                severity=SecuritySeverity.HIGH,
                location=safe_url,
                message=(
                    "CORS misconfiguration: Access-Control-Allow-Origin: null combined with "
                    "Access-Control-Allow-Credentials: true."
                ),
                redacted_evidence=(
                    "access-control-allow-origin=null; access-control-allow-credentials=true"
                ),
            )
        )
        return findings

    acao_origin = _normalize_origin(acao)
    trusted_set: set[str] = set()
    page_origin = _normalize_origin(url) if url else ""
    if page_origin:
        trusted_set.add(page_origin)
    if trusted_origins:
        for orig in trusted_origins:
            norm = _normalize_origin(orig)
            if norm:
                trusted_set.add(norm)

    req_origin = ""
    if request_headers:
        for k, v in request_headers.items():
            if str(k).lower() == "origin":
                req_origin = _normalize_origin(str(v))
                break

    if acao_origin and req_origin and acao_origin == req_origin and acao_origin not in trusted_set:
        findings.append(
            SecurityFinding(
                rule_id="cors-reflected-origin-credentials",
                category="cors",
                severity=SecuritySeverity.HIGH,
                location=safe_url,
                message=(
                    f"CORS misconfiguration: untrusted request Origin ({acao_origin}) is "
                    "reflected in Access-Control-Allow-Origin with "
                    "Access-Control-Allow-Credentials: true."
                ),
                redacted_evidence=(
                    f"access-control-allow-origin={acao_origin}; "
                    "access-control-allow-credentials=true"
                ),
            )
        )
    elif acao_origin and acao_origin not in trusted_set:
        findings.append(
            SecurityFinding(
                rule_id="cors-untrusted-origin-credentials",
                category="cors",
                severity=SecuritySeverity.HIGH,
                location=safe_url,
                message=(
                    f"CORS misconfiguration: untrusted origin ({acao_origin}) allowed in "
                    "Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true."
                ),
                redacted_evidence=(
                    f"access-control-allow-origin={acao_origin}; "
                    "access-control-allow-credentials=true"
                ),
            )
        )

    return findings


def audit_security_headers(
    headers: Mapping[str, str],
    *,
    url: str = "",
    request_headers: Mapping[str, str] | None = None,
    trusted_origins: Sequence[str] | None = None,
) -> tuple[dict[str, bool], list[SecurityFinding]]:
    """Verify presence and strength of :data:`REQUIRED_SECURITY_HEADERS` and CORS policy."""
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    checked: dict[str, bool] = {}
    findings: list[SecurityFinding] = []
    safe_url = _mask_snippet(url) if url else ""
    raw_csp_header = lowered.get("content-security-policy", "").strip()
    csp_directives = _parse_csp_directives(raw_csp_header) if raw_csp_header else {}

    for header in REQUIRED_SECURITY_HEADERS:
        raw_val = lowered.get(header, "").strip()
        present = bool(raw_val)
        weak_reason: str | None = None
        if present:
            val_lower = raw_val.lower()
            if header == "strict-transport-security":
                m_age = re.search(r"\bmax-age\s*=\s*(\d+)", val_lower)
                if m_age is None:
                    weak_reason = (
                        f"Weak {header} value (missing valid max-age >= {_HSTS_MIN_MAX_AGE}): "
                        f"{raw_val}"
                    )
                elif int(m_age.group(1)) < _HSTS_MIN_MAX_AGE:
                    weak_reason = (
                        f"Weak {header} value (max-age={m_age.group(1)} must be >= "
                        f"{_HSTS_MIN_MAX_AGE} seconds): {raw_val}"
                    )
            elif header == "x-content-type-options":
                if val_lower != "nosniff":
                    weak_reason = f"Weak {header} value (expected 'nosniff'): {raw_val}"
            elif header == "content-security-policy":
                csp_issues = _audit_csp_policy(raw_val)
                if csp_issues:
                    weak_reason = f"Weak {header} policy ({'; '.join(csp_issues)}): {raw_val}"
            elif header == "x-frame-options":
                if val_lower == "allowall":
                    weak_reason = (
                        f"Insecure {header} value ('ALLOWALL' disables clickjacking protection)"
                    )
                elif val_lower.startswith("allow-from"):
                    weak_reason = (
                        f"Deprecated/unsafe {header} value ('ALLOW-FROM' is unsupported in modern "
                        f"browsers; use DENY, SAMEORIGIN, or CSP frame-ancestors): {raw_val}"
                    )
                elif val_lower not in {"deny", "sameorigin"}:
                    weak_reason = (
                        f"Weak/invalid {header} value (expected 'DENY' or 'SAMEORIGIN'): {raw_val}"
                    )
            elif header == "referrer-policy":
                weak_reason = _audit_referrer_policy(raw_val)

        if not present and header == "strict-transport-security" and _is_local_http_url(url):
            checked[header] = True
            continue

        if (
            not present
            and header == "x-frame-options"
            and _csp_has_safe_frame_ancestors(csp_directives)
        ):
            checked[header] = True
            continue

        checked[header] = present and weak_reason is None
        if not present:
            findings.append(
                SecurityFinding(
                    rule_id=f"missing-header-{header}",
                    category="headers",
                    severity=_HEADER_SEVERITY.get(header, SecuritySeverity.MEDIUM),
                    location=safe_url,
                    message=f"Missing required security header: {header}",
                    redacted_evidence=f"missing:{header}",
                )
            )
        elif weak_reason is not None:
            findings.append(
                SecurityFinding(
                    rule_id=f"weak-header-{header}",
                    category="headers",
                    severity=_HEADER_SEVERITY.get(header, SecuritySeverity.MEDIUM),
                    location=safe_url,
                    message=weak_reason,
                    redacted_evidence=f"weak:{header}={raw_val[:80]}",
                )
            )

    findings.extend(
        audit_cors_headers(
            headers,
            url=url,
            request_headers=request_headers,
            trusted_origins=trusted_origins,
        )
    )

    return checked, findings


def audit_cookies(
    cookies: Sequence[Mapping[str, Any]],
    *,
    is_https: bool = True,
    httponly_exempt_cookies: Collection[str] | None = None,
) -> list[SecurityFinding]:
    """Audit browser cookies for Secure, HttpOnly, and SameSite attributes.

    Double-Submit Cookie CSRF tokens (matching :data:`DEFAULT_HTTPONLY_EXEMPT_COOKIES`
    or standard ``csrf``/``xsrf`` naming) are exempt from ``cookie-missing-httponly``
    by default because browser JS must read them to populate request headers; override
    via *httponly_exempt_cookies* (pass ``()`` to enforce HttpOnly on all cookies).
    """
    findings: list[SecurityFinding] = []

    for cookie in cookies:
        name = str(cookie.get("name") or "<unnamed>")
        secure = bool(cookie.get("secure", False))
        http_only = bool(cookie.get("httpOnly", cookie.get("httponly", False)))
        same_site = str(cookie.get("sameSite", cookie.get("samesite", "")) or "").strip()
        same_site_lower = same_site.lower()

        if (is_https or same_site_lower == "none") and not secure:
            findings.append(
                SecurityFinding(
                    rule_id="cookie-missing-secure",
                    category="cookies",
                    severity=SecuritySeverity.HIGH,
                    location=f"cookie:{name}",
                    message=f"Cookie {name!r} is missing the Secure flag.",
                    redacted_evidence=f"cookie={name}; secure=False",
                )
            )

        if not http_only and not _is_httponly_exempt_cookie(name, httponly_exempt_cookies):
            findings.append(
                SecurityFinding(
                    rule_id="cookie-missing-httponly",
                    category="cookies",
                    severity=SecuritySeverity.MEDIUM,
                    location=f"cookie:{name}",
                    message=f"Cookie {name!r} is missing the HttpOnly flag.",
                    redacted_evidence=f"cookie={name}; httpOnly=False",
                )
            )

        if same_site_lower not in ("strict", "lax", "none"):
            findings.append(
                SecurityFinding(
                    rule_id="cookie-missing-samesite",
                    category="cookies",
                    severity=SecuritySeverity.LOW,
                    location=f"cookie:{name}",
                    message=f"Cookie {name!r} is missing a valid SameSite attribute.",
                    redacted_evidence=f"cookie={name}; sameSite={same_site or 'unset'}",
                )
            )

    return findings


def audit_mixed_content(
    page_url: str,
    network_records: Sequence[NetworkRecord],
) -> list[SecurityFinding]:
    """Detect insecure `http://` network requests issued from an `https://` page."""
    if urlparse(page_url).scheme.lower() != "https":
        return []

    findings: list[SecurityFinding] = []
    for rec in network_records:
        if urlparse(rec.url).scheme.lower() in ("http", "ws"):
            safe_url = _mask_snippet(rec.url)
            findings.append(
                SecurityFinding(
                    rule_id="mixed-content",
                    category="transport",
                    severity=SecuritySeverity.HIGH,
                    location=safe_url,
                    message=f"Mixed content detected on HTTPS page: {rec.method} {safe_url}",
                    redacted_evidence=safe_url[:200],
                )
            )
    return findings


def _stringify_payload(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, default=str)
    except Exception:
        return str(value)


def _strip_fragment(url: str) -> str:
    return url.split("#", 1)[0].rstrip("/")


def _is_redirect_status(status: int | None) -> bool:
    return status is not None and 300 <= status < 400


def _select_header_record(
    url: str,
    network_records: Sequence[NetworkRecord],
) -> NetworkRecord | None:
    """Select the final non-redirect document response matching ``url`` when available."""
    if not network_records:
        return None
    target_norm = _strip_fragment(url) if url else ""
    reversed_records = list(reversed(network_records))

    # 1. Final non-redirect document response matching current URL
    if target_norm:
        for rec in reversed_records:
            if (
                rec.resource_type.lower() == "document"
                and rec.status is not None
                and not _is_redirect_status(rec.status)
                and _strip_fragment(rec.url) == target_norm
            ):
                return rec

    # 2. Final non-redirect document response
    for rec in reversed_records:
        if (
            rec.resource_type.lower() == "document"
            and rec.status is not None
            and not _is_redirect_status(rec.status)
        ):
            return rec

    # 3. Final non-redirect response matching current URL (e.g. API/fetch-only record set)
    if target_norm:
        for rec in reversed_records:
            if (
                rec.status is not None
                and not _is_redirect_status(rec.status)
                and _strip_fragment(rec.url) == target_norm
            ):
                return rec

    # 4. Fallback: final document response matching current URL (including redirects)
    if target_norm:
        for rec in reversed_records:
            if (
                rec.resource_type.lower() == "document"
                and rec.status is not None
                and _strip_fragment(rec.url) == target_norm
            ):
                return rec

    # 5. Fallback: final document response (any status)
    for rec in reversed_records:
        if rec.resource_type.lower() == "document" and rec.status is not None:
            return rec

    # 6. Fallback: final response matching current URL
    if target_norm:
        for rec in reversed_records:
            if rec.status is not None and _strip_fragment(rec.url) == target_norm:
                return rec

    # 7. Fallback: final non-redirect response
    for rec in reversed_records:
        if rec.status is not None and not _is_redirect_status(rec.status):
            return rec

    # 8. Final fallback: any response with status
    for rec in reversed_records:
        if rec.status is not None:
            return rec
    return None


def run_security_audit(
    *,
    url: str = "",
    network_records: Sequence[NetworkRecord] = (),
    cookies: Sequence[Mapping[str, Any]] = (),
    local_storage: Mapping[str, str] | None = None,
    session_storage: Mapping[str, str] | None = None,
    dom_content: str = "",
    console_errors: Sequence[str] = (),
    page_errors: Sequence[str] = (),
    check_headers: bool = True,
    check_cookies: bool = True,
    check_secrets: bool = True,
    check_https: bool = False,
    trusted_origins: Sequence[str] | None = None,
    httponly_exempt_cookies: Collection[str] | None = None,
    auth_token_response_paths: Collection[str] | None = None,
) -> SecurityReport:
    """Run a deterministic security hygiene audit across headers, cookies, HTTPS, and secrets."""
    findings: list[SecurityFinding] = []
    headers_checked: dict[str, bool] = {}
    secrets_scanned = 0
    local_storage_map = local_storage if local_storage is not None else {}
    session_storage_map = session_storage if session_storage is not None else {}

    resolved_url = url
    if not resolved_url and network_records:
        doc_rec = _select_header_record("", network_records)
        if doc_rec is not None:
            resolved_url = doc_rec.url

    safe_resolved_url = _mask_snippet(resolved_url) if resolved_url else ""
    scheme = urlparse(resolved_url).scheme.lower() if resolved_url else ""
    is_https = scheme == "https" if scheme else True

    effective_trusted_origins: list[str] = list(trusted_origins) if trusted_origins else []
    if resolved_url:
        page_origin = _normalize_origin(resolved_url)
        if page_origin and page_origin not in effective_trusted_origins:
            effective_trusted_origins.append(page_origin)

    if check_https and scheme == "http":
        findings.append(
            SecurityFinding(
                rule_id="insecure-http-page",
                category="transport",
                severity=SecuritySeverity.HIGH,
                location=safe_resolved_url,
                message=f"Page URL uses insecure HTTP instead of HTTPS: {safe_resolved_url}",
                redacted_evidence=safe_resolved_url[:200],
            )
        )

    if scheme == "https":
        findings.extend(audit_mixed_content(resolved_url, network_records))

    audited_header_rec: NetworkRecord | None = None
    if check_headers:
        header_rec = _select_header_record(resolved_url, network_records)
        if header_rec is not None:
            audited_header_rec = header_rec
            headers_checked, header_findings = audit_security_headers(
                header_rec.response_headers,
                url=header_rec.url or resolved_url,
                request_headers=header_rec.request_headers,
                trusted_origins=effective_trusted_origins,
            )
            findings.extend(header_findings)

        # Also check CORS misconfigurations across all other network responses (e.g. XHR/fetch APIs)
        for rec in network_records:
            if rec is audited_header_rec or not rec.response_headers:
                continue
            findings.extend(
                audit_cors_headers(
                    rec.response_headers,
                    url=rec.url or resolved_url,
                    request_headers=rec.request_headers,
                    trusted_origins=effective_trusted_origins,
                )
            )

    if check_cookies and cookies:
        findings.extend(
            audit_cookies(
                cookies,
                is_https=is_https,
                httponly_exempt_cookies=httponly_exempt_cookies,
            )
        )

    if check_secrets:
        if resolved_url:
            secrets_scanned += 1
            findings.extend(scan_secrets(resolved_url, location="page:url"))

        for rec in network_records:
            scan_rec = rec.unredacted_record(keep_redacted_headers=True)
            safe_rec_url = _mask_snippet(rec.url)
            suppress_response_jwt = _is_auth_token_response(
                scan_rec,
                auth_token_response_paths=auth_token_response_paths,
            )
            targets: list[tuple[str, str, bool]] = [
                (
                    f"network:response:{rec.method} {safe_rec_url}",
                    _stringify_payload(scan_rec.response_body),
                    suppress_response_jwt,
                ),
                (f"network:url:{rec.method}", scan_rec.url, False),
            ]
            if not _is_auth_request(scan_rec):
                targets.append(
                    (
                        f"network:request:{rec.method} {safe_rec_url}",
                        _stringify_payload(scan_rec.request_body),
                        False,
                    )
                )

            for label, raw, ignore_jwt in targets:
                if raw:
                    secrets_scanned += 1
                    scanned = scan_secrets(raw, location=label)
                    if ignore_jwt:
                        scanned = [f for f in scanned if f.rule_id != "secret-jwt"]
                    findings.extend(scanned)

            for header_map_name, header_map in (
                ("request_headers", scan_rec.request_headers),
                ("response_headers", scan_rec.response_headers),
            ):
                for h_key, h_val in header_map.items():
                    if not h_val or h_val == "[REDACTED]":
                        continue
                    secrets_scanned += 1
                    findings.extend(
                        scan_secrets(
                            f"{h_key}: {h_val}",
                            location=f"network:{header_map_name}:{rec.method} {safe_rec_url}",
                        )
                    )

        for ls_key, ls_val in local_storage_map.items():
            if not ls_val or ls_val == "[REDACTED]":
                continue
            secrets_scanned += 1
            text_to_scan = f'{ls_key}="{ls_val}"'
            findings.extend(scan_secrets(text_to_scan, location=f"localStorage:{ls_key}"))

        for ss_key, ss_val in session_storage_map.items():
            if not ss_val or ss_val == "[REDACTED]":
                continue
            secrets_scanned += 1
            text_to_scan = f'{ss_key}="{ss_val}"'
            findings.extend(scan_secrets(text_to_scan, location=f"sessionStorage:{ss_key}"))

        if dom_content:
            secrets_scanned += 1
            findings.extend(scan_secrets(dom_content, location="dom"))

        for idx, err in enumerate(console_errors):
            if err:
                secrets_scanned += 1
                findings.extend(scan_secrets(err, location=f"console_error[{idx}]"))

        for idx, err in enumerate(page_errors):
            if err:
                secrets_scanned += 1
                findings.extend(scan_secrets(err, location=f"page_error[{idx}]"))

    return SecurityReport(
        url=safe_resolved_url,
        findings=findings,
        passed=len(findings) == 0,
        headers_checked=headers_checked,
        cookies_checked=len(cookies) if check_cookies else 0,
        secrets_scanned=secrets_scanned,
    )


__all__ = [
    "DEFAULT_HTTPONLY_EXEMPT_COOKIES",
    "REQUIRED_SECURITY_HEADERS",
    "audit_cookies",
    "audit_cors_headers",
    "audit_mixed_content",
    "audit_security_headers",
    "mask_secret_match",
    "run_security_audit",
    "scan_secrets",
]
