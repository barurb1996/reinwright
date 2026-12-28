"""Unified stdlib-only secret redaction and evidence masking for Reinwright.

Lives in the Foundation layer (stdlib-only) so all 4 independent pillars
(`core`, `api`, `audits`, `reporter`) and `harness/` share
a single canonical source of truth for header, URL, payload, and inline-secret
redaction without circular imports or duplicated regex catalogs.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any
from urllib.parse import unquote_plus, urlsplit, urlunsplit

REDACTED = "[REDACTED]"

SECRET_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "apikey",
        "x-auth-token",
        "x-access-token",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-goog-api-key",
        "x-webhook-secret",
        "x-hub-signature",
        "x-hub-signature-256",
        "stripe-signature",
    }
)

SENSITIVE_HEADER_KEYWORDS: tuple[str, ...] = (
    "auth",
    "token",
    "secret",
    "api-key",
    "apikey",
    "cookie",
    "password",
    "passwd",
    "credential",
    "signature",
    "session",
    "private-key",
)

SENSITIVE_QUERY_EXACT: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "passcode",
        "pin",
        "cvc",
        "cvv",
        "key",
        "auth",
        "sig",
        "signature",
        "private_key",
        "authorization",
        "credential",
        "session",
        "session_id",
    }
)

SENSITIVE_QUERY_SUBSTRINGS: tuple[str, ...] = (
    "api_key",
    "apikey",
    "token",
    "secret",
    "password",
    "passwd",
    "passcode",
    "private_key",
    "privatekey",
    "signature",
    "credential",
)

SENSITIVE_BODY_KEY_SUBSTRINGS: tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "passcode",
    "pin",
    "cvc",
    "cvv",
    "ssn",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "private_key",
    "privatekey",
    "token",
    "authorization",
)

_SENSITIVE_KEY_EXACT_TOKENS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passcode",
        "pin",
        "cvc",
        "cvv",
        "ssn",
        "secret",
        "apikey",
        "token",
        "tokens",
        "authorization",
    }
)

_SENSITIVE_KEY_LONG_SUBSTRINGS: tuple[str, ...] = (
    "password",
    "passwd",
    "passcode",
    "secret",
    "api_key",
    "apikey",
    "private_key",
    "privatekey",
    "authorization",
)

NON_SENSITIVE_TOKEN_KEYS: frozenset[str] = frozenset(
    {
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "cached_tokens",
        "reasoning_tokens",
        "cache_read_tokens",
        "cache_creation_tokens",
        "cache_read_input_tokens",
        "cache_creation_input_tokens",
        "max_tokens",
        "max_completion_tokens",
        "max_output_tokens",
        "max_input_tokens",
        "max_context_tokens",
        "max_llm_tokens",
        "context_tokens",
        "audio_tokens",
        "accepted_prediction_tokens",
        "rejected_prediction_tokens",
        "thoughts_tokens",
        "billable_tokens",
        "num_tokens",
        "token_count",
        "input_tokens",
        "output_tokens",
        "next_page_token",
        "pagination_token",
        "token_type",
        "password_policy",
        "has_password",
    }
)

PLACEHOLDER_SECRETS: frozenset[str] = frozenset(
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

# ---------------------------------------------------------------------------
# Canonical secret detection & redaction regular expressions
# ---------------------------------------------------------------------------

AWS_KEY_RE = re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")
ANTHROPIC_KEY_RE = re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{12,})\b")
OPENAI_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,}))"
    r"(?![A-Za-z0-9_-])"
)
SK_GENERIC_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])sk-(?:proj-|ant-|live-|test-|svcacct-|admin-)?[A-Za-z0-9_\-]{16,}(?![A-Za-z0-9_\-])"
)
STRIPE_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])((?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,})(?![A-Za-z0-9])"
)
GITHUB_TOKEN_RE = re.compile(
    r"\b((?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,})\b"
)
GOOGLE_API_KEY_RE = re.compile(r"(?<![A-Za-z0-9])(AIza[0-9A-Za-z_\-]{35})(?![A-Za-z0-9_\-])")
SLACK_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])(xox[baprs]-[A-Za-z0-9\-]{10,})(?![A-Za-z0-9\-])")
JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"
    r"(?![A-Za-z0-9_-])"
)
INLINE_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}(?![A-Za-z0-9_\-])"
)
PEM_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]{1,20}(?: [A-Z0-9]{1,20}){0,3} )?PRIVATE KEY-----"
    r"[\s\S]*?-----END (?:[A-Z0-9]{1,20}(?: [A-Z0-9]{1,20}){0,3} )?PRIVATE KEY-----"
)
PEM_HEADER_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]{1,20}(?: [A-Z0-9]{1,20}){0,3} )?PRIVATE KEY-----"
)
DB_URI_SCHEMES: tuple[str, ...] = (
    "postgres",
    "postgresql",
    "mysql",
    "mongodb",
    "mongodb+srv",
    "redis",
    "rediss",
    "amqp",
    "amqps",
)
_URI_SCHEME_PATTERN = r"https?|wss?|ftp|(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|sqlite|mssql|oracle)(?:\+[a-z0-9_.-]+)?"
URL_USERINFO_PAIR_RE = re.compile(
    rf"(?i)((?:{_URI_SCHEME_PATTERN})://)([^/@?#\s:'\"<>]*):([^/@?#\s'\"<>]+)@"
)
URL_USERINFO_USER_RE = re.compile(rf"(?i)((?:{_URI_SCHEME_PATTERN})://)([^/@?#\s:'\"<>]+)@")
BEARER_BASIC_RE = re.compile(r"(?i)\b(Bearer|Basic|Token|ApiKey)\s+([A-Za-z0-9._~+/=-]{4,})")
_MASKED_SECRET_OUTPUT_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{2,4}\*{3}[A-Za-z0-9._~+/=-]{2,4}$")
BEARER_BASIC_SCAN_RE = re.compile(r"\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{8,})")
QUERY_SECRET_SCAN_RE = re.compile(
    r"(?i)([?&](?:api[_-]?key|apikey|token|access_token|refresh_token|id_token|auth|"
    r"secret|client_secret|password|passwd|pwd|passcode|pin|cvc|cvv|key|openai|anthropic|gemini)=)"
    r"([^&\s#\"')>}]+)"
)
TEXT_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&#])("
    r"[A-Za-z0-9_.-]*(?:api[_-]?key|apikey|token|secret|password|passwd|passcode|private[_-]?key|signature|credential|pwd|pin|cvc|cvv)[A-Za-z0-9_.-]*"
    r"|key|auth|sig|session(?:[_-]?id)?"
    r")(=)(?!\[REDACTED\](?:[&#\s'\"<>)\]]|$))([^&#\s'\"<>)\]]+)"
)
JSON_SECRET_KV_RE = re.compile(
    r"(?i)(([\"'])([A-Za-z0-9_.-]*"
    r"(?:password|passwd|passcode|pwd|pin|cvc|cvv|ssn|client[_-]?secret|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|private[_-]?key|privatekey|token|authorization)"
    r"[A-Za-z0-9_.-]*)\2\s*:\s*)"
    r"""(?:(")((?:\\.|[^\\"\r\n])*)"|(')((?:\\.|[^\\'\r\n])*)')"""
)
INLINE_KV_SECRET_RE = re.compile(
    r"(?i)\b([A-Za-z0-9_-]*(?:password|passwd|passcode|pwd|pin|cvc|cvv|ssn|client[_-]?secret|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|private[_-]?key|privatekey|token|authorization)[A-Za-z0-9_-]*)\s*([=:])\s*"
    r"""(?:(")((?:\\.|[^\\"\r\n])*)"|(')((?:\\.|[^\\'\r\n])*)'|([^\s,;"'&{}\[\]()<>]{3,}))"""
)
HARDCODED_PASSWORD_RE = re.compile(
    r"""(?i)(?:["']?)\b(password|passwd|pwd|passcode|db_password|admin_password|secret_key|client_secret)\b"""
    r"""(?:["']?)\s*[:=]\s*(?:(["'])([^\r\n"']{4,})\2|([^\s"',;&{}\[\]]{4,}))"""
)
_TOK_START = r"(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z])))"
_TOK_END = r"(?:(?![A-Za-z0-9])|(?-i:(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])))"
SENSITIVE_FIELD_RE = re.compile(
    rf"{_TOK_START}(?i:password|passwd|pwd|passcode|secret|token|api[_-]?key|apikey|"
    rf"credit(?:[\s_-]?card)?|card[\s_-]?num(?:ber)?|cvv|cvc|ssn|pin){_TOK_END}"
)
_CAMEL_BOUNDARY_1_RE = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_BOUNDARY_2_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_NON_ALNUM_RE = re.compile(r"[^a-zA-Z0-9]+")
_NON_SENSITIVE_FIELD_PHRASE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:next[_-]?page[_-]?token|pagination[_-]?token|token[_-]?type|"
    r"password[_-]?policy|has[_-]?password|prompt[_-]?tokens|completion[_-]?tokens|"
    r"total[_-]?tokens|cached[_-]?tokens|reasoning[_-]?tokens|cache[_-]?read[_-]?tokens|"
    r"cache[_-]?creation[_-]?tokens|cache[_-]?read[_-]?input[_-]?tokens|"
    r"cache[_-]?creation[_-]?input[_-]?tokens|max[_-]?llm[_-]?tokens|max[_-]?tokens|"
    r"max[_-]?completion[_-]?tokens|max[_-]?output[_-]?tokens|max[_-]?input[_-]?tokens|"
    r"token[_-]?count|input[_-]?tokens|output[_-]?tokens)(?![A-Za-z0-9])"
)
_FORM_URLENCODED_PAIR_RE = re.compile(
    r"^[A-Za-z0-9_.%\-+]+(?:=[^\s&]*)?(?:&[A-Za-z0-9_.%\-+]+(?:=[^\s&]*)?)*&?$"
)
_MULTIPART_BOUNDARY_RE = re.compile(r"^[ \t]*--([^\r\n \t]{1,120})[ \t]*\r?$", re.MULTILINE)
_MULTIPART_DISP_NAME_RE = re.compile(
    r"""^Content-Disposition:\s*form-data;[^\r\n]*?\bname=(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s;\r\n]+))""",
    re.IGNORECASE | re.MULTILINE,
)
_MULTIPART_PART_RE = re.compile(
    r"""^(Content-Disposition:\s*form-data;[^\r\n]*?\bname=(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s;\r\n]+))[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*?\r?\n)([\s\S]*?)(?=\r?\n--|\Z)""",
    re.IGNORECASE | re.MULTILINE,
)

AWS_KEY_INLINE_RE = re.compile(r"(?<![A-Za-z0-9])((?:AKIA|ASIA)[0-9A-Z]{16,})(?![A-Za-z0-9])")
INLINE_KEY_PATTERNS: tuple[re.Pattern[str], ...] = (
    STRIPE_KEY_RE,
    ANTHROPIC_KEY_RE,
    SK_GENERIC_KEY_RE,
    GITHUB_TOKEN_RE,
    AWS_KEY_INLINE_RE,
    GOOGLE_API_KEY_RE,
    SLACK_TOKEN_RE,
    INLINE_JWT_RE,
)


# ---------------------------------------------------------------------------
# Key / placeholder classification helpers
# ---------------------------------------------------------------------------


_AUTH_HEADER_SEGMENTS: frozenset[str] = frozenset({"auth", "authn", "authz", "oauth"})


def _is_auth_header_name(normalized: str) -> bool:
    """Match auth/oauth/authorization/authenticate header segments without flagging `x-author`."""
    for seg in normalized.split("-"):
        if (
            seg in _AUTH_HEADER_SEGMENTS
            or seg.startswith(("authoriz", "authenticat"))
            or seg.endswith("auth")
        ):
            return True
    return False


def is_sensitive_header_name(
    name: str,
    *,
    extra_secret_names: frozenset[str] | set[str] | None = None,
) -> bool:
    """Return True if HTTP header *name* is known to carry credentials or tokens."""
    lower = name.strip().lower()
    if not lower:
        return False
    normalized = lower.replace("_", "-")
    if lower in SECRET_HEADER_NAMES or normalized in SECRET_HEADER_NAMES:
        return True
    if extra_secret_names:
        lowered_extra = {k.lower() for k in extra_secret_names}
        if lower in lowered_extra or normalized in lowered_extra:
            return True
    for kw in SENSITIVE_HEADER_KEYWORDS:
        if kw == "auth":
            if _is_auth_header_name(normalized):
                return True
        elif kw in lower or kw in normalized:
            return True
    return False


def _normalize_key(name: str) -> str:
    """Normalize snake_case, kebab-case, camelCase, and PascalCase key names."""
    stripped = name.strip()
    if not stripped:
        return ""
    step1 = _CAMEL_BOUNDARY_2_RE.sub(r"\1_\2", stripped)
    step2 = _CAMEL_BOUNDARY_1_RE.sub(r"\1_\2", step1)
    return _NON_ALNUM_RE.sub("_", step2).strip("_").lower()


def is_sensitive_field(text: str) -> bool:
    """Return True if prose/selector/step *text* describes a sensitive input field.

    Uses word and camelCase/snake_case/kebab-case token boundaries so ordinary
    words like ``discard``, ``cardboard``, ``spin``, ``opinion``, or ``mapping``
    are not falsely flagged.
    """
    if not text:
        return False
    cleaned = _NON_SENSITIVE_FIELD_PHRASE_RE.sub(" ", text)
    return bool(SENSITIVE_FIELD_RE.search(cleaned))


def is_sensitive_key(name: str) -> bool:
    """Return True if *name* is a sensitive payload/body key (excluding non-sensitive metadata)."""
    norm = _normalize_key(name)
    if not norm or norm in NON_SENSITIVE_TOKEN_KEYS:
        return False
    tokens = set(norm.split("_"))
    if tokens & _SENSITIVE_KEY_EXACT_TOKENS:
        return True
    if "card" in tokens and ("credit" in tokens or "number" in tokens):
        return True
    if norm.endswith("token"):
        return True
    return any(sub in norm for sub in _SENSITIVE_KEY_LONG_SUBSTRINGS)


def is_sensitive_query_param(name: str) -> bool:
    """Return True if query parameter *name* is sensitive."""
    norm = _normalize_key(name)
    if not norm or norm in NON_SENSITIVE_TOKEN_KEYS:
        return False
    if norm in SENSITIVE_QUERY_EXACT:
        return True
    if is_sensitive_key(name):
        return True
    return any(sub in norm for sub in SENSITIVE_QUERY_SUBSTRINGS if sub != "token")


def is_placeholder_value(raw: str) -> bool:
    """Return True if *raw* looks like a non-secret placeholder (e.g. ``[REDACTED]``)."""
    stripped = raw.strip()
    if not stripped:
        return True
    lower = stripped.lower()
    if lower in PLACEHOLDER_SECRETS:
        return True
    if set(stripped) <= {"*", ".", "-"}:
        return True
    if _MASKED_SECRET_OUTPUT_RE.match(stripped) is not None:
        return True
    if stripped == "-----BEGIN...[REDACTED]...PRIVATE KEY-----":
        return True
    if (stripped.startswith("${") and stripped.endswith("}")) or (
        stripped.startswith("{{") and stripped.endswith("}}")
    ):
        return True
    return bool(stripped.startswith("<") and stripped.endswith(">"))


def is_plain_english_basic_word(scheme: str, token: str) -> bool:
    """Avoid false positives on prose such as 'Basic authentication required'."""
    if scheme.lower() != "basic":
        return False
    return token.isalpha() and (token.islower() or (token[0].isupper() and token[1:].islower()))


# ---------------------------------------------------------------------------
# Evidence masking & literal secret scrubbing
# ---------------------------------------------------------------------------


def mask_secret_match(value: str) -> str:
    """Return a masked representation that never leaks short secrets or >4 chars of long ones."""
    if not value:
        return ""
    if value.startswith("-----BEGIN"):
        return "-----BEGIN...[REDACTED]...PRIVATE KEY-----"
    if len(value) <= 16:
        return REDACTED
    masked = f"{value[:2]}***{value[-2:]}"
    return REDACTED if value in masked else masked


def redact_secret(text: str, secret: str | None) -> str:
    """Replace literal occurrences of *secret* in *text* with ``[REDACTED]``."""
    if not secret or not text:
        return text
    return text.replace(secret, REDACTED)


def scrub_secret_values(text: str, secret_values: Sequence[str]) -> str:
    """Replace any non-empty literal values in *secret_values* appearing in *text*."""
    if not text or not secret_values:
        return text
    sanitized = text
    for secret in secret_values:
        if secret and secret in sanitized:
            sanitized = sanitized.replace(secret, REDACTED)
    return sanitized


# ---------------------------------------------------------------------------
# Canonical Header, URL, Text, and Body redaction
# ---------------------------------------------------------------------------


def redact_headers(
    headers: Mapping[str, Any] | Iterable[tuple[str, Any]],
    *,
    extra_secret_names: frozenset[str] | set[str] | None = None,
    lowercase_keys: bool = False,
    redact_values: bool = True,
) -> dict[str, str]:
    """Return a copy of *headers* with sensitive auth/cookie/token values masked."""
    items = headers.items() if isinstance(headers, Mapping) else list(headers)
    redacted: dict[str, str] = {}
    for raw_name, raw_value in items:
        name = str(raw_name)
        out_key = name.lower() if lowercase_keys else name
        if is_sensitive_header_name(name, extra_secret_names=extra_secret_names):
            redacted[out_key] = REDACTED
        else:
            val_str = str(raw_value)
            redacted[out_key] = redact_inline_secrets(val_str) if redact_values else val_str
    return redacted


def _redact_query_pairs(query: str, *, use_body_keys: bool = False) -> str:
    if not query:
        return query
    parts: list[str] = []
    changed = False
    for pair in query.split("&"):
        if "=" in pair:
            raw_key, raw_val = pair.split("=", 1)
            decoded_key = unquote_plus(raw_key)
            is_sensitive = is_sensitive_query_param(decoded_key) or (
                use_body_keys and is_sensitive_key(decoded_key)
            )
            if is_sensitive:
                parts.append(f"{raw_key}={REDACTED}")
                changed = True
                continue
            red_val = redact_inline_secrets(raw_val)
            if red_val != raw_val:
                parts.append(f"{raw_key}={red_val}")
                changed = True
                continue
        parts.append(pair)
    return "&".join(parts) if changed else query


def redact_url(url: str) -> str:
    """Redact credentials in URL userinfo, sensitive query/fragment params, and inline secrets."""
    if not url:
        return url
    try:
        parsed = urlsplit(url)
    except ValueError:
        return redact_inline_secrets(url)

    netloc = parsed.netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        if ":" in userinfo:
            user_part, _ = userinfo.split(":", 1)
            redacted_userinfo = f":{REDACTED}" if not user_part else f"{REDACTED}:{REDACTED}"
        else:
            redacted_userinfo = REDACTED
        netloc = f"{redacted_userinfo}@{hostport}"

    query = _redact_query_pairs(parsed.query)
    fragment = (
        _redact_query_pairs(parsed.fragment)
        if "=" in parsed.fragment
        else redact_inline_secrets(parsed.fragment)
    )
    path = redact_inline_secrets(parsed.path)
    rebuilt = urlunsplit((parsed.scheme, netloc, path, query, fragment))
    return redact_inline_secrets(rebuilt)


def _replace_url_userinfo_pair(match: re.Match[str]) -> str:
    scheme_prefix = match.group(1)
    user_part = match.group(2)
    if not user_part:
        return f"{scheme_prefix}:{REDACTED}@"
    return f"{scheme_prefix}{REDACTED}:{REDACTED}@"


def _replace_text_query_secret(
    match: re.Match[str],
    *,
    masker: Callable[[str], str],
    skip_placeholders: bool = False,
) -> str:
    key_name = match.group(2)
    val = match.group(4)
    if not is_sensitive_query_param(key_name):
        return match.group(0)
    if skip_placeholders and is_placeholder_value(val):
        return match.group(0)
    return f"{match.group(1)}{key_name}{match.group(3)}{masker(val)}"


def _replace_bearer_basic(
    match: re.Match[str],
    *,
    masker: Callable[[str], str],
) -> str:
    scheme = match.group(1)
    token = match.group(2)
    if is_placeholder_value(token) or is_plain_english_basic_word(scheme, token):
        return match.group(0)
    return f"{scheme} {masker(token)}"


def _replace_json_secret_kv(
    match: re.Match[str],
    *,
    masker: Callable[[str], str],
    skip_placeholders: bool = False,
) -> str:
    key_name = match.group(3)
    if not is_sensitive_key(key_name):
        return match.group(0)
    if match.group(4) is not None:
        quote = match.group(4)
        val = match.group(5)
    else:
        quote = match.group(6)
        val = match.group(7)
    if skip_placeholders and is_placeholder_value(val):
        return match.group(0)
    return f"{match.group(1)}{quote}{masker(val)}{quote}"


_SHORT_UNQUOTED_SECRET_TOKENS: frozenset[str] = frozenset({"cvv", "cvc"})


def _replace_inline_kv_secret(
    match: re.Match[str],
    *,
    masker: Callable[[str], str],
) -> str:
    key_name = match.group(1)
    sep = match.group(2)
    if match.group(3) is not None:
        quote: str | None = match.group(3)
        val = match.group(4)
    elif match.group(5) is not None:
        quote = match.group(5)
        val = match.group(6)
    else:
        quote = None
        val = match.group(7)

    if (
        not is_sensitive_key(key_name)
        or is_placeholder_value(val)
        or val.lower() in {"bearer", "basic", "token", "apikey"}
    ):
        return match.group(0)
    if quote is None and len(val) < 4:
        key_tokens = set(_normalize_key(key_name).split("_"))
        if not (key_tokens & _SHORT_UNQUOTED_SECRET_TOKENS):
            return match.group(0)
    masked = masker(val)
    if quote is not None:
        return f"{key_name}{sep}{quote}{masked}{quote}"
    return f"{key_name}{sep}{masked}"


def _scrub_inline_secrets(
    text: str,
    *,
    masker: Callable[[str], str],
    skip_placeholders: bool = False,
) -> str:
    """Shared inline secret scrubbing engine backing both redaction and diagnostic masking."""
    if not text:
        return text
    out = PEM_BLOCK_RE.sub(lambda m: masker(m.group(0)), text)
    out = PEM_HEADER_RE.sub(lambda m: masker(m.group(0)), out)
    out = URL_USERINFO_PAIR_RE.sub(_replace_url_userinfo_pair, out)
    out = URL_USERINFO_USER_RE.sub(rf"\1{REDACTED}@", out)
    out = TEXT_QUERY_SECRET_RE.sub(
        lambda m: _replace_text_query_secret(m, masker=masker, skip_placeholders=skip_placeholders),
        out,
    )
    out = BEARER_BASIC_RE.sub(lambda m: _replace_bearer_basic(m, masker=masker), out)
    for pattern in INLINE_KEY_PATTERNS:
        out = pattern.sub(lambda m: masker(m.group(0)), out)
    out = JSON_SECRET_KV_RE.sub(
        lambda m: _replace_json_secret_kv(m, masker=masker, skip_placeholders=skip_placeholders),
        out,
    )
    out = INLINE_KV_SECRET_RE.sub(lambda m: _replace_inline_kv_secret(m, masker=masker), out)
    return out


def redact_inline_secrets(text: str) -> str:
    """Scrub URL/DB userinfo, sensitive query params, tokens, keys, PEMs, and k=v secrets."""
    return _scrub_inline_secrets(text, masker=lambda _val: REDACTED, skip_placeholders=False)


redact_text = redact_inline_secrets


def mask_inline_secrets(snippet: str) -> str:
    """Mask known secret patterns inside a diagnostic snippet using :func:`mask_secret_match`."""
    return _scrub_inline_secrets(snippet, masker=mask_secret_match, skip_placeholders=True)


def _scrub_multipart_part(header_block: str, field_name: str, part_body: str) -> str:
    """Scrub headers and value of one parsed `multipart/form-data` part."""
    safe_headers = redact_inline_secrets(header_block)
    if is_sensitive_key(field_name) or is_sensitive_field(field_name):
        return f"{safe_headers}{REDACTED}"
    if "filename=" in header_block.lower():
        return f"{safe_headers}{part_body}"
    return f"{safe_headers}{redact_inline_secrets(part_body)}"


def _scrub_multipart_segment(segment: str) -> str:
    """Scrub one raw segment between multipart boundary delimiters (any header order)."""
    lead_nl = "\r\n" if segment.startswith("\r\n") else ("\n" if segment.startswith("\n") else "")
    body_seg = segment[len(lead_nl) :]
    split = re.split(r"(\r?\n\r?\n)", body_seg, maxsplit=1)
    if len(split) == 3:
        raw_headers, blank_sep, part_body = split
        if (dm := _MULTIPART_DISP_NAME_RE.search(raw_headers)) is not None:
            field_name = dm.group(1) or dm.group(2) or dm.group(3) or ""
            return lead_nl + _scrub_multipart_part(raw_headers + blank_sep, field_name, part_body)
    return redact_inline_secrets(segment)


def _redact_multipart_text(text: str) -> str:
    """Redact sensitive form fields, headers, and inline secrets inside multipart payloads."""
    lower = text.lower()
    disp_idx = lower.find("content-disposition:")
    if disp_idx < 0 or "form-data;" not in lower:
        return redact_inline_secrets(text)

    bound_matches = list(_MULTIPART_BOUNDARY_RE.finditer(text, 0, disp_idx))
    bound_match = bound_matches[-1] if bound_matches else None
    if bound_match is not None:
        boundary = bound_match.group(1)
        closing_token = f"--{boundary}--"
        delim_re = re.compile(
            rf"(?:\A|\r?\n)[ \t]*--{re.escape(boundary)}(?:--)?(?=[ \t]*(?:\r?\n|\Z))"
        )
        chunks: list[str] = []
        cursor = 0
        prev_was_open_boundary = False
        for delim in delim_re.finditer(text):
            segment = text[cursor : delim.start()]
            if segment:
                chunks.append(
                    _scrub_multipart_segment(segment)
                    if prev_was_open_boundary
                    else redact_inline_secrets(segment)
                )
            delim_text = delim.group(0)
            chunks.append(delim_text)
            prev_was_open_boundary = delim_text.strip() != closing_token
            cursor = delim.end()
        if cursor < len(text):
            tail = text[cursor:]
            chunks.append(
                _scrub_multipart_segment(tail)
                if prev_was_open_boundary
                else redact_inline_secrets(tail)
            )
        return "".join(chunks)

    matches = list(_MULTIPART_PART_RE.finditer(text))
    if not matches:
        return redact_inline_secrets(text)
    out_parts: list[str] = []
    pos = 0
    for match in matches:
        if match.start() > pos:
            out_parts.append(redact_inline_secrets(text[pos : match.start()]))
        field_name = match.group(2) or match.group(3) or match.group(4) or ""
        out_parts.append(_scrub_multipart_part(match.group(1), field_name, match.group(5)))
        pos = match.end()
    if pos < len(text):
        out_parts.append(redact_inline_secrets(text[pos:]))
    return "".join(out_parts)


def redact_body(body: Any) -> Any:
    """Return a recursively secret-redacted copy of *body* without mutating the original."""
    if body is None or isinstance(body, (bool, int, float)):
        return body

    if isinstance(body, Mapping):
        return {
            key: REDACTED if (isinstance(key, str) and is_sensitive_key(key)) else redact_body(val)
            for key, val in body.items()
        }

    if isinstance(body, list):
        return [
            (item[0], REDACTED)
            if (
                isinstance(item, tuple)
                and len(item) == 2
                and isinstance(item[0], str)
                and is_sensitive_key(item[0])
            )
            else redact_body(item)
            for item in body
        ]

    if isinstance(body, tuple):
        if len(body) == 2 and isinstance(body[0], str) and is_sensitive_key(body[0]):
            return (body[0], REDACTED)
        return tuple(redact_body(item) for item in body)

    if isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
        try:
            decoded = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            # Binary payloads (e.g. multipart/form-data with PNG + password field):
            # use lossless 1:1 latin-1 mapping to scrub sensitive fields & inline secrets.
            latin = raw.decode("latin-1")
            scrubbed = _redact_multipart_text(latin).encode("latin-1", errors="replace")
            return bytearray(scrubbed) if isinstance(body, bytearray) else scrubbed
        redacted_text = redact_body(decoded)
        encoded = (
            redacted_text.encode("utf-8")
            if isinstance(redacted_text, str)
            else json.dumps(redacted_text, ensure_ascii=False).encode("utf-8")
        )
        return bytearray(encoded) if isinstance(body, bytearray) else encoded

    if isinstance(body, str):
        stripped = body.strip()
        if stripped and stripped[0] in "{[":
            try:
                parsed = json.loads(body)
            except (json.JSONDecodeError, ValueError):
                return redact_inline_secrets(body)
            if isinstance(parsed, (dict, list)):
                redacted_obj = redact_body(parsed)
                if redacted_obj != parsed:
                    return json.dumps(redacted_obj, ensure_ascii=False)
                return redact_inline_secrets(body)
            return redact_inline_secrets(body)

        if "content-disposition:" in stripped.lower():
            return _redact_multipart_text(body)

        if (
            "\n" not in body
            and "\r" not in body
            and "=" in stripped
            and not stripped.startswith("<")
            and _FORM_URLENCODED_PAIR_RE.match(stripped)
        ):
            form_redacted = _redact_query_pairs(body, use_body_keys=True)
            return redact_inline_secrets(form_redacted)

        return redact_inline_secrets(body)

    return body


__all__ = [
    "ANTHROPIC_KEY_RE",
    "AWS_KEY_RE",
    "BEARER_BASIC_RE",
    "BEARER_BASIC_SCAN_RE",
    "DB_URI_SCHEMES",
    "GITHUB_TOKEN_RE",
    "GOOGLE_API_KEY_RE",
    "HARDCODED_PASSWORD_RE",
    "INLINE_JWT_RE",
    "INLINE_KEY_PATTERNS",
    "INLINE_KV_SECRET_RE",
    "JSON_SECRET_KV_RE",
    "JWT_RE",
    "NON_SENSITIVE_TOKEN_KEYS",
    "OPENAI_KEY_RE",
    "PEM_BLOCK_RE",
    "PEM_HEADER_RE",
    "PLACEHOLDER_SECRETS",
    "QUERY_SECRET_SCAN_RE",
    "REDACTED",
    "SECRET_HEADER_NAMES",
    "SENSITIVE_BODY_KEY_SUBSTRINGS",
    "SENSITIVE_FIELD_RE",
    "SENSITIVE_HEADER_KEYWORDS",
    "SENSITIVE_QUERY_EXACT",
    "SENSITIVE_QUERY_SUBSTRINGS",
    "SK_GENERIC_KEY_RE",
    "SLACK_TOKEN_RE",
    "STRIPE_KEY_RE",
    "TEXT_QUERY_SECRET_RE",
    "URL_USERINFO_PAIR_RE",
    "URL_USERINFO_USER_RE",
    "is_placeholder_value",
    "is_plain_english_basic_word",
    "is_sensitive_field",
    "is_sensitive_header_name",
    "is_sensitive_key",
    "is_sensitive_query_param",
    "mask_inline_secrets",
    "mask_secret_match",
    "redact_body",
    "redact_headers",
    "redact_inline_secrets",
    "redact_secret",
    "redact_text",
    "redact_url",
    "scrub_secret_values",
]
