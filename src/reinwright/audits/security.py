"""Deterministic security hygiene audits for Reinwright.

Checks HTTP security headers, cookie flags (Secure / HttpOnly / SameSite),
HTTPS & mixed content, leaked credentials/API keys, and exposed stack traces.
Raw matched secrets are ALWAYS masked before being stored in any finding.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlparse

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

_AWS_KEY_RE = re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")
_ANTHROPIC_KEY_RE = re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{12,})\b")
_OPENAI_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,}))"
    r"(?![A-Za-z0-9_-])"
)
_GITHUB_TOKEN_RE = re.compile(
    r"\b((?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,})\b"
)
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]{1,20}(?: [A-Z0-9]{1,20}){0,3} )?PRIVATE KEY-----"
    r"[\s\S]{0,8192}?-----END (?:[A-Z0-9]{1,20}(?: [A-Z0-9]{1,20}){0,3} )?PRIVATE KEY-----"
)
_PEM_HEADER_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]{1,20}(?: [A-Z0-9]{1,20}){0,3} )?PRIVATE KEY-----"
)
_BEARER_BASIC_RE = re.compile(r"\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{8,})")
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"
    r"(?![A-Za-z0-9_-])"
)
_URL_USERINFO_RE = re.compile(r"(https?|wss?)://([^/@\s:]+):([^/@\s]+)@")
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:api[_-]?key|token|access_token|refresh_token|id_token|auth|"
    r"secret|client_secret|password|passwd|pwd|key|openai|anthropic|gemini)=)"
    r"([^&\s#\"')>}]+)"
)
_AUTH_REQUEST_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH"})
_AUTH_ENDPOINT_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:log[-_]?in|sign[-_]?in|sign[-_]?up|auth|authenticate|"
    r"token|oauth\d*|register|password|reset[-_]?password|change[-_]?password|"
    r"forgot[-_]?password)(?:/|$)"
)
_HARDCODED_PASSWORD_RE = re.compile(
    r"""(?i)(?:["']?)\b(password|passwd|pwd|db_password|admin_password|secret_key|client_secret)\b"""
    r"""(?:["']?)\s*[:=]\s*(?:(["'])([^\r\n"']{4,})\2|([^\s"',;&{}\[\]]{4,}))"""
)
_STACK_TRACE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"Traceback \(most recent call last\):[\s\S]{0,200}"),
    re.compile(
        r"(?:TypeError|ReferenceError|SyntaxError|RangeError|Error):\s+[^\r\n]{1,300}\r?\n\s+at\s+\S+"
    ),
    re.compile(
        r"(?:^|(?<=[^\w.$]))[\w.$]{1,120}(?:Exception|Error)(?::[^\r\n]{0,300})?\r?\n\s+at\s+[\w.$]{1,120}\([^)\r\n]{0,200}:\d+\)"
    ),
)
_MAX_SCAN_CHARS = 512_000

_PLACEHOLDER_SECRETS = frozenset(
    {
        "redacted",
        "[redacted]",
        "null",
        "none",
        "undefined",
        "true",
        "false",
        "changeme",
        "change_me",
        "your_password",
        "your-password",
    }
)


def mask_secret_match(value: str) -> str:
    """Return a masked representation that never contains the raw secret value."""
    if not value:
        return ""
    if value.startswith("-----BEGIN"):
        return "-----BEGIN...[REDACTED]...PRIVATE KEY-----"
    if len(value) <= 10:
        return "[REDACTED]"
    masked = f"{value[:3]}***{value[-2:]}" if len(value) <= 20 else f"{value[:4]}***{value[-4:]}"
    if value in masked:
        return "[REDACTED]"
    return masked


def _is_placeholder_value(raw: str) -> bool:
    stripped = raw.strip()
    if not stripped:
        return True
    lower = stripped.lower()
    if lower in _PLACEHOLDER_SECRETS:
        return True
    if set(stripped) <= {"*", ".", "-"}:
        return True
    if (stripped.startswith("${") and stripped.endswith("}")) or (
        stripped.startswith("{{") and stripped.endswith("}}")
    ):
        return True
    return bool(stripped.startswith("<") and stripped.endswith(">"))


def _is_plain_english_basic_word(scheme: str, token: str) -> bool:
    """Avoid false positives on prose such as 'Basic authentication required'."""
    if scheme.lower() != "basic":
        return False
    return token.isalpha() and (token.islower() or (token[0].isupper() and token[1:].islower()))


def _is_auth_request(rec: NetworkRecord) -> bool:
    """Return True if *rec* is a standard outbound authentication request."""
    if (rec.method or "").upper() not in _AUTH_REQUEST_METHODS:
        return False
    path = urlparse(rec.url or "").path
    return bool(_AUTH_ENDPOINT_PATH_RE.search(path))


def _redact_inline_secrets(snippet: str) -> str:
    """Mask any known secret patterns inside an arbitrary snippet (e.g. stack trace or URL)."""
    out = _PEM_BLOCK_RE.sub(lambda m: mask_secret_match(m.group(0)), snippet)
    out = _PEM_HEADER_RE.sub(lambda m: mask_secret_match(m.group(0)), out)
    out = _ANTHROPIC_KEY_RE.sub(lambda m: mask_secret_match(m.group(1)), out)
    out = _OPENAI_KEY_RE.sub(lambda m: mask_secret_match(m.group(1)), out)
    out = _AWS_KEY_RE.sub(lambda m: mask_secret_match(m.group(1)), out)
    out = _GITHUB_TOKEN_RE.sub(lambda m: mask_secret_match(m.group(1)), out)
    out = _JWT_RE.sub(lambda m: mask_secret_match(m.group(1)), out)
    out = _BEARER_BASIC_RE.sub(
        lambda m: (
            m.group(0)
            if _is_placeholder_value(m.group(2))
            or _is_plain_english_basic_word(m.group(1), m.group(2))
            else f"{m.group(1)} {mask_secret_match(m.group(2))}"
        ),
        out,
    )
    out = _URL_USERINFO_RE.sub(r"\1://[REDACTED]:[REDACTED]@", out)
    out = _QUERY_SECRET_RE.sub(
        lambda m: (
            m.group(0)
            if _is_placeholder_value(m.group(2))
            else f"{m.group(1)}{mask_secret_match(m.group(2))}"
        ),
        out,
    )

    def _mask_pw(match: re.Match[str]) -> str:
        key = match.group(1)
        val = match.group(3) if match.group(3) is not None else match.group(4)
        if not val or _is_placeholder_value(val):
            return match.group(0)
        return f"{key}={mask_secret_match(val)}"

    return _HARDCODED_PASSWORD_RE.sub(_mask_pw, out)


def scan_secrets(text: str, *, location: str = "") -> list[SecurityFinding]:
    """Scan *text* for leaked API keys, tokens, URL credentials, passwords, and stack traces.

    Every finding masks matched secret material via :func:`mask_secret_match`.
    """
    if not text:
        return []
    if len(text) > _MAX_SCAN_CHARS:
        text = text[:_MAX_SCAN_CHARS]

    findings: list[SecurityFinding] = []
    anthropic_spans: list[tuple[int, int]] = []
    covered_token_spans: list[tuple[int, int]] = []
    query_secret_spans: list[tuple[int, int]] = []
    pem_spans: list[tuple[int, int]] = []
    safe_location = _redact_inline_secrets(location) if location else ""

    for match in _AWS_KEY_RE.finditer(text):
        covered_token_spans.append(match.span(1))
        findings.append(
            SecurityFinding(
                rule_id="secret-aws-key",
                category="secret",
                severity=SecuritySeverity.CRITICAL,
                location=safe_location,
                message="Potential AWS access key ID exposed.",
                redacted_evidence=mask_secret_match(match.group(1)),
            )
        )

    for match in _ANTHROPIC_KEY_RE.finditer(text):
        anthropic_spans.append(match.span(1))
        covered_token_spans.append(match.span(1))
        findings.append(
            SecurityFinding(
                rule_id="secret-anthropic-key",
                category="secret",
                severity=SecuritySeverity.CRITICAL,
                location=safe_location,
                message="Potential Anthropic API key exposed.",
                redacted_evidence=mask_secret_match(match.group(1)),
            )
        )

    for match in _OPENAI_KEY_RE.finditer(text):
        start, end = match.span(1)
        if any(a_start <= start and end <= a_end for a_start, a_end in anthropic_spans):
            continue
        covered_token_spans.append((start, end))
        findings.append(
            SecurityFinding(
                rule_id="secret-openai-key",
                category="secret",
                severity=SecuritySeverity.CRITICAL,
                location=safe_location,
                message="Potential OpenAI API key exposed.",
                redacted_evidence=mask_secret_match(match.group(1)),
            )
        )

    for match in _GITHUB_TOKEN_RE.finditer(text):
        covered_token_spans.append(match.span(1))
        findings.append(
            SecurityFinding(
                rule_id="secret-github-token",
                category="secret",
                severity=SecuritySeverity.CRITICAL,
                location=safe_location,
                message="Potential GitHub personal/app token exposed.",
                redacted_evidence=mask_secret_match(match.group(1)),
            )
        )

    for match in _JWT_RE.finditer(text):
        covered_token_spans.append(match.span(1))
        findings.append(
            SecurityFinding(
                rule_id="secret-jwt",
                category="secret",
                severity=SecuritySeverity.HIGH,
                location=safe_location,
                message="Potential JSON Web Token (JWT) exposed.",
                redacted_evidence=mask_secret_match(match.group(1)),
            )
        )

    for match in _BEARER_BASIC_RE.finditer(text):
        scheme = match.group(1)
        token_val = match.group(2)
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
        findings.append(
            SecurityFinding(
                rule_id=rule_id,
                category="secret",
                severity=SecuritySeverity.HIGH,
                location=safe_location,
                message=f"Potential HTTP {scheme} authorization credential exposed.",
                redacted_evidence=f"{scheme} {mask_secret_match(token_val)}",
            )
        )

    for match in _URL_USERINFO_RE.finditer(text):
        scheme = match.group(1)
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
                redacted_evidence=f"{scheme}://[REDACTED]:[REDACTED]@",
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
        match = pattern.search(text)
        if match is not None:
            snippet = match.group(0).strip().splitlines()[0][:120]
            findings.append(
                SecurityFinding(
                    rule_id="info-stack-trace",
                    category="information-disclosure",
                    severity=SecuritySeverity.MEDIUM,
                    location=safe_location,
                    message="Unhandled application stack trace exposed.",
                    redacted_evidence=_redact_inline_secrets(snippet),
                )
            )
            break

    return findings


def audit_security_headers(
    headers: Mapping[str, str],
    *,
    url: str = "",
) -> tuple[dict[str, bool], list[SecurityFinding]]:
    """Verify presence of :data:`REQUIRED_SECURITY_HEADERS` in HTTP response headers."""
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    checked: dict[str, bool] = {}
    findings: list[SecurityFinding] = []
    safe_url = _redact_inline_secrets(url) if url else ""

    for header in REQUIRED_SECURITY_HEADERS:
        raw_val = lowered.get(header, "").strip()
        present = bool(raw_val)
        weak_reason: str | None = None
        if present:
            val_lower = raw_val.lower()
            if header == "strict-transport-security":
                m_age = re.search(r"max-age\s*=\s*(\d+)", val_lower)
                if m_age is not None and int(m_age.group(1)) <= 0:
                    weak_reason = f"Weak {header} value (max-age must be > 0): {raw_val}"
            elif header == "x-frame-options" and val_lower == "allowall":
                weak_reason = (
                    f"Insecure {header} value ('ALLOWALL' disables clickjacking protection)"
                )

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

    return checked, findings


def audit_cookies(
    cookies: Sequence[Mapping[str, Any]],
    *,
    is_https: bool = True,
) -> list[SecurityFinding]:
    """Audit browser cookies for Secure, HttpOnly, and SameSite attributes."""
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

        if not http_only:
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
            safe_url = _redact_inline_secrets(rec.url)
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


def _select_header_record(
    url: str,
    network_records: Sequence[NetworkRecord],
) -> NetworkRecord | None:
    if not network_records:
        return None
    target_norm = _strip_fragment(url) if url else ""
    for rec in network_records:
        if rec.resource_type.lower() == "document" and rec.status is not None:
            return rec
    if target_norm:
        for rec in network_records:
            if _strip_fragment(rec.url) == target_norm and rec.status is not None:
                return rec
    for rec in network_records:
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

    safe_resolved_url = _redact_inline_secrets(resolved_url) if resolved_url else ""
    scheme = urlparse(resolved_url).scheme.lower() if resolved_url else ""
    is_https = scheme == "https" if scheme else True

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

    if check_headers:
        header_rec = _select_header_record(resolved_url, network_records)
        if header_rec is not None:
            headers_checked, header_findings = audit_security_headers(
                header_rec.response_headers,
                url=header_rec.url or resolved_url,
            )
            findings.extend(header_findings)

    if check_cookies and cookies:
        findings.extend(audit_cookies(cookies, is_https=is_https))

    if check_secrets:
        if resolved_url:
            secrets_scanned += 1
            findings.extend(scan_secrets(resolved_url, location="page:url"))

        for rec in network_records:
            safe_rec_url = _redact_inline_secrets(rec.url)
            targets: list[tuple[str, str]] = [
                (
                    f"network:response:{rec.method} {safe_rec_url}",
                    _stringify_payload(rec.response_body),
                ),
                (f"network:url:{rec.method}", rec.url),
            ]
            if not _is_auth_request(rec):
                targets.append(
                    (
                        f"network:request:{rec.method} {safe_rec_url}",
                        _stringify_payload(rec.request_body),
                    )
                )

            for label, raw in targets:
                if raw:
                    secrets_scanned += 1
                    findings.extend(scan_secrets(raw, location=label))

            for header_map_name, header_map in (
                ("request_headers", rec.request_headers),
                ("response_headers", rec.response_headers),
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
    "REQUIRED_SECURITY_HEADERS",
    "audit_cookies",
    "audit_mixed_content",
    "audit_security_headers",
    "mask_secret_match",
    "run_security_audit",
    "scan_secrets",
]
