"""Unified stdlib-only secret redaction and evidence masking for Reinwright.

Lives in the Foundation layer (stdlib-only) so all 4 independent pillars
(`core`, `api`, `audits`, `reporter`) and `harness/` share
a single canonical source of truth for header, URL, payload, and inline-secret
redaction without circular imports or duplicated regex catalogs.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any
from urllib.parse import SplitResult, unquote, unquote_plus, urlsplit, urlunsplit

REDACTED = "[REDACTED]"

SECRET_HEADER_NAMES: frozenset[str] = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key"}
    | {"apikey", "x-auth-token", "x-access-token", "x-session-token", "x-csrf-token"}
    | {"x-xsrf-token", "x-goog-api-key", "x-webhook-secret", "x-hub-signature"}
    | {"x-hub-signature-256", "stripe-signature"}
)
SENSITIVE_HEADER_KEYWORDS: tuple[str, ...] = (
    ("auth", "token", "secret", "api-key", "apikey", "cookie")
    + ("password", "passwd", "credential")
    + ("signature", "session", "private-key")
)
SENSITIVE_QUERY_EXACT: frozenset[str] = frozenset(
    {"api_key", "apikey", "token", "access_token", "refresh_token", "id_token", "secret"}
    | {"client_secret", "password", "passwd", "pwd", "passcode", "pin", "cvc", "cvv", "key"}
    | {"auth", "sig", "signature", "private_key", "authorization", "credential"}
    | {"session", "session_id"}
)
SENSITIVE_QUERY_SUBSTRINGS: tuple[str, ...] = (
    ("api_key", "apikey", "token", "secret")
    + ("password", "passwd", "passcode")
    + ("private_key", "privatekey", "signature", "credential")
)
SENSITIVE_BODY_KEY_SUBSTRINGS: tuple[str, ...] = (
    ("password", "passwd", "pwd", "passcode", "pin", "cvc", "cvv", "ssn", "secret")
    + ("client_secret", "api_key", "apikey", "access_token", "refresh_token", "id_token")
    + ("auth_token", "private_key", "privatekey", "token", "authorization")
)
_SENSITIVE_KEY_EXACT_TOKENS: frozenset[str] = frozenset(
    {"password", "passwd", "pwd", "passcode", "pin", "cvc", "cvv", "ssn", "secret"}
    | {"apikey", "token", "tokens", "authorization"}
)
_SENSITIVE_KEY_LONG_SUBSTRINGS: tuple[str, ...] = (
    ("password", "passwd", "passcode")
    + ("secret", "api_key", "apikey")
    + ("private_key", "privatekey", "authorization")
)
NON_SENSITIVE_TOKEN_KEYS: frozenset[str] = frozenset(
    {"prompt_tokens", "completion_tokens", "total_tokens", "cached_tokens", "reasoning_tokens"}
    | {"cache_read_tokens", "cache_creation_tokens", "cache_read_input_tokens"}
    | {"cache_creation_input_tokens", "max_tokens", "max_completion_tokens", "max_output_tokens"}
    | {"max_input_tokens", "max_context_tokens", "max_llm_tokens", "context_tokens"}
    | {"audio_tokens", "accepted_prediction_tokens", "rejected_prediction_tokens"}
    | {"thoughts_tokens", "billable_tokens", "num_tokens", "token_count", "input_tokens"}
    | {"output_tokens", "next_page_token", "pagination_token", "token_type"}
    | {"password_policy", "has_password"}
)
PLACEHOLDER_SECRETS: frozenset[str] = frozenset(
    {"redacted", "[redacted]", "null", "none", "undefined", "true", "false"}
    | {"changeme", "change_me", "your_password", "your-password"}
)

# ---------------------------------------------------------------------------
# Canonical secret detection & redaction regular expressions
# ---------------------------------------------------------------------------

AWS_KEY_RE = re.compile(r"(?<![A-Za-z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?![A-Za-z0-9])")
ANTHROPIC_KEY_RE = re.compile(r"(?<![A-Za-z0-9])(sk-ant-[A-Za-z0-9_-]{12,})(?![A-Za-z0-9_-])")
OPENAI_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9-])"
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
    r"(?<![A-Za-z0-9])((?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_])"
)
GOOGLE_API_KEY_RE = re.compile(r"(?<![A-Za-z0-9])(AIza[0-9A-Za-z_\-]{35})(?![A-Za-z0-9_\-])")
SLACK_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])(xox[baprs]-[A-Za-z0-9\-]{10,})(?![A-Za-z0-9\-])")
JWT_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"
    r"(?![A-Za-z0-9_-])"
)
INLINE_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}(?![A-Za-z0-9_\-])"
)
_PEM_TAIL = r"(?:[A-Z0-9]{1,20}(?: [A-Z0-9]{1,20}){0,3} )?PRIVATE KEY-----"
PEM_BLOCK_RE = re.compile(rf"-----BEGIN {_PEM_TAIL}(?:(?!-----BEGIN )[\s\S])*?-----END {_PEM_TAIL}")
PEM_HEADER_RE = re.compile(rf"-----BEGIN {_PEM_TAIL}")
DB_URI_SCHEMES: tuple[str, ...] = (
    "postgres",
    "postgresql",
    "mysql",
    "mongodb",
    "mongodb+srv",
    "redis",
    "rediss",
) + ("amqp", "amqps")
_URI_SCHEME_PATTERN = r"https?|wss?|ftp|(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|sqlite|mssql|oracle)(?:\+[a-z0-9_.-]+)?"
URL_USERINFO_PAIR_RE = re.compile(
    rf"(?i)((?:{_URI_SCHEME_PATTERN})://)([^/?#\s:'\"<>]*):([^/@?#\s'\"<>]+)@"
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
    r"(?i)([?&#])([A-Za-z0-9_.%-]+)(=)(?!\[REDACTED\](?:[&#\s'\"<>)\]]|$))([^&#\s'\"<>)\]]+)"
)
_REDACTED_USERINFO_RE = re.compile(r"^(\s*(?:[A-Za-z][A-Za-z0-9+.-]*:)?//)([^/?#]*@)")
_SECRET_KV_KEYS = (
    r"password|passwd|passcode|pwd|pin|cvc|cvv|ssn|client[_-]?secret|secret|"
    r"api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|"
    r"auth[_-]?token|private[_-]?key|privatekey|token|authorization"
)
_JSON_VAL_RE = r"""(?:(")((?:\\.|[^\\"\r\n])*)"|(')((?:\\.|[^\\'\r\n])*)')"""
_INLINE_VAL_RE = (
    r"""(?:(")((?:\\.|[^\\"\r\n])*)"|(')((?:\\.|[^\\'\r\n])*)'|([^\s,;"'&{}\[\]()<>]{3,}))"""
)
_JSON_KV_SCAN_RE = re.compile(rf"""((["'])([A-Za-z0-9_.-]+)\2\s*:\s*){_JSON_VAL_RE}""")
_INLINE_KV_SCAN_RE = re.compile(
    rf"""(?<![A-Za-z0-9_-])([A-Za-z0-9_-]+)\s*([=:])\s*{_INLINE_VAL_RE}"""
)
JSON_SECRET_KV_RE = re.compile(
    rf"""(?i)((["'])(?=[A-Za-z0-9_.-]*(?:{_SECRET_KV_KEYS}))([A-Za-z0-9_.-]+)\2\s*:\s*){_JSON_VAL_RE}"""
)
INLINE_KV_SECRET_RE = re.compile(
    rf"""(?i)(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]*(?:{_SECRET_KV_KEYS}))([A-Za-z0-9_-]+)\s*([=:])\s*{_INLINE_VAL_RE}"""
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
_IGNORED_UNICODE_RE = re.compile(
    r"[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u3164\uffa0\ufe00-\ufe0f\U000e0100-\U000e01ef]"
)
_MULTIPART_BOUNDARY_RE = re.compile(r"^[ \t]*--([^\r\n \t]{1,120})[ \t]*\r?$", re.MULTILINE)
_MULTIPART_DISP_NAME_RE = re.compile(
    r"^Content-Disposition:\s*(?:form-data|file);[^\r\n]*", re.IGNORECASE | re.MULTILINE
)
_MULTIPART_PART_RE = re.compile(
    r"^(Content-Disposition:\s*(?:form-data|file);[^\r\n]*\r?\n(?:(?!Content-Disposition:)[^\r\n]+\r?\n)*?\r?\n)([\s\S]*?)(?=\r?\n--|\Z)",
    re.IGNORECASE | re.MULTILINE,
)
_PART_NAME_PARAM_RE = re.compile(
    r"""\bname(\*?)=(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s;\r\n]+))""", re.IGNORECASE
)
_PART_CT_RE = re.compile(r"^content-type:\s*([^\s;\r\n]+)", re.IGNORECASE | re.MULTILINE)
_PART_FILENAME_RE = re.compile(
    r"""\bfilename(\*?)=(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s;\r\n]+))""", re.IGNORECASE
)
_BINARY_CT_RE = re.compile(
    r"^(?:image|audio|video|font)/|^application/(?:pdf|zip|gzip)$", re.IGNORECASE
)
_TEXT_FILENAME_RE = re.compile(
    r"(?:^|[/\\])(?:\.env(?:\.[^/\\]+)?|\.envrc|\.npmrc|\.netrc|\.pgpass|id_(?:rsa|ed25519|ecdsa|dsa)|credentials)$"
    r"|\.(?:env|json|txt|csv|yml|yaml|toml|ini|cfg|conf|xml|key|pem|properties)$",
    re.IGNORECASE,
)
_BLOB_SECRET_HINT_RE = re.compile(
    r"(?i)(?:password|secret|token|api[_-]?key|bearer |basic |digest |authorization|cookie|ssn|cvv|private key|sk-|akia|asia|eyj|gh[opsuhr]_|github_pat_|xox[baprs]-|aiza|[srp]k_(?:live|test)_|://)"
)
_COOKIE_KV_RE = re.compile(
    r"""(?i)((["'])(?:x-)?(?:set-)?cookie\2\s*:\s*)(?:(")((?:\\.|[^"\\\r\n])*)"|(')((?:\\.|[^'\\\r\n])*)')"""
)
COOKIE_HEADER_RE = re.compile(
    r"""(?im)((?:^|(?<=[\s{,'"\x00-\x1f\x7f-\xff]))(?:x-)?(?:set-)?cookie\s*:\s*)([^\r\n]+)"""
)
_AUTH_NON_BEARER_SCHEMES = (
    r"digest|aws4-hmac-sha256|negotiate|ntlm|oauth|hoba|mutual|"
    r"scram-sha-(?:1|256|512)|vapid|dpop|hawk|signature|mac"
)
_AUTH_SCHEME_SKIP_WORDS: frozenset[str] = frozenset(
    {"bearer", "basic", "token", "apikey", "digest", "aws4-hmac-sha256", "negotiate", "ntlm"}
    | {"oauth", "hoba", "mutual", "vapid", "dpop", "hawk", "signature", "mac"}
)
_MASKED_AFTER_SCHEME_RE = re.compile(
    r"^[ \t]+(?:\[REDACTED\]|[A-Za-z0-9._~+/=-]{2,4}\*{3}[A-Za-z0-9._~+/=-]{2,4})"
)
_LOWER_PROSE_AFTER_AUTH_RE = re.compile(r"^[ \t]+[a-z]+(?:[ \t]|$)")
_AUTH_PROSE_STARTERS: frozenset[str] = frozenset(
    {"please", "check", "see", "note", "is", "was", "are", "were", "has", "have", "must"}
    | {"should", "can", "may", "will", "not", "no", "failed", "missing", "invalid", "required"}
    | {"header", "value", "field", "error", "denied", "ok", "none", "for", "to", "by", "in", "of"}
)
_AUTH_PROSE_TAIL_RE = re.compile(r"^[a-z \t.,;:()-]+$")
_BAD_HOST_CHARS_RE = re.compile(r"[\s/@\\?#%\[\]\u3002\uff0e\uff61]")
_NFKC_DELIM_CHARS = frozenset(".:/@\\?#%[]")
AUTH_DIGEST_RE = re.compile(
    rf"""(?i)(?<![A-Za-z0-9])((?:proxy[_-])?authorization[ \t]*:[ \t]*"""
    rf"""(?:(?:{_AUTH_NON_BEARER_SCHEMES})[ \t]+"""
    rf"""|(?!(?:bearer|basic|token|apikey)[ \t])[A-Za-z0-9._+-]{{2,32}}[ \t]+"""
    r"""(?=\S*(?:[0-9=+/._-]|(?-i:[a-z][A-Z]|[A-Z]{2,})))"""
    rf"""|(?!(?:bearer|basic|token|apikey)[ \t])[A-Za-z0-9._+-]{{2,32}}[ \t]+"""
    r"""(?=\S{6,}))"""
    r"""|digest[ \t]+(?=username=|realm=|nonce=|uri=|response=|opaque=))([^\r\n]+)"""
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
    return any(
        seg in _AUTH_HEADER_SEGMENTS
        or seg.startswith(("authoriz", "authenticat"))
        or seg.endswith("auth")
        for seg in normalized.split("-")
    )


def is_sensitive_header_name(
    name: str, *, extra_secret_names: frozenset[str] | set[str] | None = None
) -> bool:
    """Return True if HTTP header *name* is known to carry credentials or tokens."""
    lower = name.strip().lower()
    if not lower:
        return False
    normalized = lower.replace("_", "-")
    if lower in SECRET_HEADER_NAMES or normalized in SECRET_HEADER_NAMES:
        return True
    if extra_secret_names and ({lower, normalized} & {k.lower() for k in extra_secret_names}):
        return True
    return any(
        _is_auth_header_name(normalized) if kw == "auth" else (kw in lower or kw in normalized)
        for kw in SENSITIVE_HEADER_KEYWORDS
    )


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
    return bool(
        norm
        and norm not in NON_SENSITIVE_TOKEN_KEYS
        and (
            norm in SENSITIVE_QUERY_EXACT
            or is_sensitive_key(name)
            or any(sub in norm for sub in SENSITIVE_QUERY_SUBSTRINGS if sub != "token")
        )
    )


def is_placeholder_value(raw: str) -> bool:
    """Return True if *raw* looks like a non-secret placeholder (e.g. ``[REDACTED]``)."""
    s = raw.strip()
    return (
        not s
        or s.lower() in PLACEHOLDER_SECRETS
        or set(s) <= {"*", ".", "-"}
        or _MASKED_SECRET_OUTPUT_RE.match(s) is not None
        or s == "-----BEGIN...[REDACTED]...PRIVATE KEY-----"
        or (s.startswith("${") and s.endswith("}"))
        or (s.startswith("{{") and s.endswith("}}"))
        or (s.startswith("<") and s.endswith(">"))
    )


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


def is_safe_hostname(hostname: str, netloc: str = "") -> str | None:
    """Return lowercased NFKC hostname if free of invisible, ``%``, or delimiter bypasses."""
    norm = unicodedata.normalize("NFKC", hostname).lower()
    if (
        not hostname
        or _IGNORED_UNICODE_RE.search(hostname + norm)
        or _BAD_HOST_CHARS_RE.search(hostname + norm)
        or any(
            unicodedata.category(c) == "Cf"
            or ord(c) < 0x20
            or c == "\x7f"
            or (
                not c.isascii()
                and any(d in _NFKC_DELIM_CHARS for d in unicodedata.normalize("NFKC", c))
            )
            for c in hostname + norm
        )
        or (":" in norm and not netloc.rsplit("@", 1)[-1].startswith("["))
    ):
        return None
    return norm.rstrip(".") or None


def safe_urlsplit(url: str) -> SplitResult:
    """Split *url*, stripping brackets only from `[REDACTED]` userinfo tokens (Python 3.12)."""
    return urlsplit(
        _REDACTED_USERINFO_RE.sub(
            lambda m: m.group(1) + m.group(2).replace(REDACTED, "REDACTED"), url
        )
    )


def redact_url(url: str) -> str:
    """Redact credentials in URL userinfo, sensitive query/fragment params, and inline secrets."""
    if not url:
        return url
    try:
        parsed = safe_urlsplit(url)
    except ValueError:
        return redact_inline_secrets(url)

    netloc = parsed.netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        redacted_userinfo = (
            (f":{REDACTED}" if userinfo.startswith(":") else f"{REDACTED}:{REDACTED}")
            if ":" in userinfo
            else REDACTED
        )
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
    match: re.Match[str], *, masker: Callable[[str], str], skip_placeholders: bool = False
) -> str:
    key_name, val = match.group(2), match.group(4)
    if not is_sensitive_query_param(unquote_plus(key_name)) or (
        skip_placeholders and is_placeholder_value(val)
    ):
        return match.group(0)
    return f"{match.group(1)}{key_name}{match.group(3)}{masker(val)}"


def _replace_bearer_basic(match: re.Match[str], *, masker: Callable[[str], str]) -> str:
    scheme, token = match.group(1), match.group(2)
    if is_placeholder_value(token) or is_plain_english_basic_word(scheme, token):
        return match.group(0)
    return f"{scheme} {masker(token)}"


def _replace_json_secret_kv(
    match: re.Match[str], *, masker: Callable[[str], str], skip_placeholders: bool = False
) -> str:
    if not is_sensitive_key(match.group(3)):
        return match.group(0)
    return _replace_quoted_kv(match, offset=1, masker=masker, skip_placeholders=skip_placeholders)


def _replace_quoted_kv(
    match: re.Match[str], *, offset: int, masker: Callable[[str], str], skip_placeholders: bool
) -> str:
    quote, val = (
        (match.group(offset + 3), match.group(offset + 4))
        if match.group(offset + 3) is not None
        else (match.group(offset + 5), match.group(offset + 6))
    )
    if skip_placeholders and is_placeholder_value(val):
        return match.group(0)
    return f"{match.group(1)}{quote}{masker(val)}{quote}"


_SHORT_UNQUOTED_SECRET_TOKENS: frozenset[str] = frozenset({"cvv", "cvc"})


def _replace_inline_kv_secret(match: re.Match[str], *, masker: Callable[[str], str]) -> str:
    key_name, sep = match.group(1), match.group(2)
    quote, val = (
        (match.group(3), match.group(4))
        if match.group(3) is not None
        else (
            (match.group(5), match.group(6))
            if match.group(5) is not None
            else (None, match.group(7))
        )
    )
    val_low = val.lower()
    if (
        not is_sensitive_key(key_name)
        or is_placeholder_value(val)
        or val_low in _AUTH_SCHEME_SKIP_WORDS
        or val_low.startswith("scram-sha-")
    ):
        return match.group(0)
    if quote is None and key_name.lower().endswith("authorization"):
        after = match.string[match.end() :]
        if _MASKED_AFTER_SCHEME_RE.match(after) or (
            val.isalpha() and val.islower() and _LOWER_PROSE_AFTER_AUTH_RE.match(after)
        ):
            return match.group(0)
    if (
        quote is None
        and len(val) < 4
        and not (set(_normalize_key(key_name).split("_")) & _SHORT_UNQUOTED_SECRET_TOKENS)
    ):
        return match.group(0)
    masked = masker(val)
    return (
        f"{key_name}{sep}{quote}{masked}{quote}"
        if quote is not None
        else f"{key_name}{sep}{masked}"
    )


def _scrub_prefixed_header(
    text: str,
    pattern: re.Pattern[str],
    *,
    masker: Callable[[str], str],
    skip_placeholders: bool,
) -> str:
    def _repl(m: re.Match[str]) -> str:
        prefix, val = m.group(1), m.group(2)
        pos = m.start(1)
        open_q = text[pos - 1] if pos > 0 and text[pos - 1] in "\"'" else ""
        tail = ""
        if open_q:
            i = 0
            while i < len(val):
                if val[i] == "\\":
                    i += 2
                    continue
                if val[i] == open_q:
                    val, tail = val[:i], val[i:]
                    break
                i += 1
        if skip_placeholders and is_placeholder_value(val):
            return m.group(0)
        if pattern is AUTH_DIGEST_RE:
            parts = prefix.split()
            if (
                len(parts) >= 2
                and (scheme := parts[-1]).islower()
                and scheme in _AUTH_PROSE_STARTERS
                and _AUTH_PROSE_TAIL_RE.fullmatch(val)
            ):
                return m.group(0)
        return f"{prefix}{masker(val)}{tail}"

    return pattern.sub(_repl, text)


def _scrub_inline_secrets(
    text: str,
    *,
    masker: Callable[[str], str],
    skip_placeholders: bool = False,
    include_kv: bool = True,
) -> str:
    """Shared inline secret scrubbing engine backing both redaction and diagnostic masking."""
    if not text:
        return text
    kw: dict[str, Any] = {"masker": masker, "skip_placeholders": skip_placeholders}
    out = PEM_BLOCK_RE.sub(lambda m: masker(m.group(0)), text)
    out = PEM_HEADER_RE.sub(lambda m: masker(m.group(0)), out)
    out = URL_USERINFO_PAIR_RE.sub(_replace_url_userinfo_pair, out)
    out = URL_USERINFO_USER_RE.sub(rf"\1{REDACTED}@", out)
    out = _COOKIE_KV_RE.sub(lambda m: _replace_quoted_kv(m, offset=0, **kw), out)
    out = _scrub_prefixed_header(out, COOKIE_HEADER_RE, **kw)
    out = _scrub_prefixed_header(
        out,
        AUTH_DIGEST_RE,
        masker=lambda v: REDACTED if any(ch in v for ch in " \t=\"'") else masker(v),
        skip_placeholders=skip_placeholders,
    )
    out = TEXT_QUERY_SECRET_RE.sub(lambda m: _replace_text_query_secret(m, **kw), out)
    out = BEARER_BASIC_RE.sub(lambda m: _replace_bearer_basic(m, masker=masker), out)
    for pattern in INLINE_KEY_PATTERNS:
        out = pattern.sub(lambda m: masker(m.group(0)), out)
    if not include_kv:
        return out
    out = _JSON_KV_SCAN_RE.sub(lambda m: _replace_json_secret_kv(m, **kw), out)
    return _INLINE_KV_SCAN_RE.sub(lambda m: _replace_inline_kv_secret(m, masker=masker), out)


def redact_inline_secrets(text: str, *, include_kv: bool = True) -> str:
    """Scrub URL/DB userinfo, sensitive query params, tokens, keys, PEMs, and k=v secrets."""
    return _scrub_inline_secrets(
        text, masker=lambda _val: REDACTED, skip_placeholders=False, include_kv=include_kv
    )


redact_text = redact_inline_secrets


def mask_inline_secrets(snippet: str) -> str:
    """Mask known secret patterns inside a diagnostic snippet using :func:`mask_secret_match`."""
    return _scrub_inline_secrets(snippet, masker=mask_secret_match, skip_placeholders=True)


def _looks_non_utf8_blob(part_body: str) -> bool:
    try:
        part_body.encode("latin-1").decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return True
    except UnicodeEncodeError:
        return False
    return False


def _extract_disp_name(match: re.Match[str]) -> str:
    raw = match.group(2) or match.group(3) or match.group(4) or ""
    return unquote(raw.split("'", 2)[-1]) if match.group(1) else raw


def _scrub_multipart_part(header_block: str, part_body: str, *, _depth: int = 0) -> str:
    """Scrub headers and value of one parsed `multipart/form-data` or nested `file` part."""
    safe_headers = redact_inline_secrets(header_block)
    disp_m = _MULTIPART_DISP_NAME_RE.search(header_block)
    disp_line = disp_m.group(0) if disp_m else ""
    if any(
        is_sensitive_key(n) or is_sensitive_field(n)
        for n in (_extract_disp_name(m) for m in _PART_NAME_PARAM_RE.finditer(disp_line))
    ):
        return f"{safe_headers}{REDACTED}"
    ct_m = _PART_CT_RE.search(header_block)
    ct = ct_m.group(1).lower() if ct_m else ""
    if ct.startswith("multipart/"):
        return (
            f"{safe_headers}{_redact_multipart_text(part_body, _depth=_depth + 1)}"
            if _depth < 4
            else f"{safe_headers}{REDACTED}"
        )
    fnames = [_extract_disp_name(m).lower() for m in _PART_FILENAME_RE.finditer(header_block)]
    if fnames:
        if ct.endswith(("/json", "+json")) or any(f.endswith(".json") for f in fnames):
            red = redact_body(part_body)
            return f"{safe_headers}{red if isinstance(red, str) else json.dumps(red, ensure_ascii=False)}"
        if not any(_TEXT_FILENAME_RE.search(f) for f in fnames) and (
            _BINARY_CT_RE.search(ct)
            or (_looks_non_utf8_blob(part_body) and not _BLOB_SECRET_HINT_RE.search(part_body))
        ):
            return f"{safe_headers}{part_body}"
    return f"{safe_headers}{redact_inline_secrets(part_body)}"


def _scrub_multipart_segment(segment: str, *, _depth: int = 0) -> str:
    """Scrub one raw segment between multipart boundary delimiters (any header order)."""
    lead_nl = "\r\n" if segment.startswith("\r\n") else ("\n" if segment.startswith("\n") else "")
    body_seg = segment[len(lead_nl) :]
    split = re.split(r"(\r?\n\r?\n)", body_seg, maxsplit=1)
    if len(split) == 3 and _MULTIPART_DISP_NAME_RE.search(split[0]) is not None:
        return lead_nl + _scrub_multipart_part(split[0] + split[1], split[2], _depth=_depth)
    return redact_inline_secrets(segment)


def _redact_multipart_text(text: str, *, _depth: int = 0) -> str:
    """Redact sensitive form fields, headers, and inline secrets inside multipart payloads."""
    if "\n\n" not in text and "\r\n\r\n" not in text and "\n\r\n" not in text:
        return redact_inline_secrets(text)
    if (disp_m := _MULTIPART_DISP_NAME_RE.search(text)) is None:
        return redact_inline_secrets(text)

    bound_matches = list(_MULTIPART_BOUNDARY_RE.finditer(text, 0, disp_m.start()))
    if bound_matches:
        boundary = bound_matches[-1].group(1)
        closing_token = f"--{boundary}--"
        delim_re = re.compile(
            rf"(?:\A|\r?\n)[ \t]*--{re.escape(boundary)}(?:--)?(?=[ \t]*(?:\r?\n|\Z))"
        )
        chunks: list[str] = []
        cursor, prev_open = 0, False

        def _emit(seg: str) -> None:
            if seg:
                chunks.append(
                    _scrub_multipart_segment(seg, _depth=_depth)
                    if prev_open
                    else redact_inline_secrets(seg)
                )

        for delim in delim_re.finditer(text):
            _emit(text[cursor : delim.start()])
            chunks.append(delim_text := delim.group(0))
            prev_open, cursor = delim_text.strip() != closing_token, delim.end()
        _emit(text[cursor:])
        return "".join(chunks)

    matches = list(_MULTIPART_PART_RE.finditer(text))
    if not matches:
        return redact_inline_secrets(text)
    out_parts: list[str] = []
    pos = 0
    for match in matches:
        if match.start() > pos:
            out_parts.append(redact_inline_secrets(text[pos : match.start()]))
        out_parts.append(_scrub_multipart_part(match.group(1), match.group(2), _depth=_depth))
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
            k: REDACTED if (isinstance(k, str) and is_sensitive_key(k)) else redact_body(v)
            for k, v in body.items()
        }
    if isinstance(body, (list, tuple)):
        if (
            isinstance(body, tuple)
            and len(body) == 2
            and isinstance(body[0], str)
            and is_sensitive_key(body[0])
        ):
            return (body[0], REDACTED)
        items = [redact_body(i) for i in body]
        return tuple(items) if isinstance(body, tuple) else items

    if isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
        try:
            res = redact_body(raw.decode("utf-8", errors="strict"))
            out = (res if isinstance(res, str) else json.dumps(res, ensure_ascii=False)).encode(
                "utf-8"
            )
        except UnicodeDecodeError:
            # Lossless 1:1 latin-1 mapping scrubs multipart/form-data fields & inline secrets.
            out = _redact_multipart_text(raw.decode("latin-1")).encode("latin-1", errors="replace")
        return bytearray(out) if isinstance(body, bytearray) else out

    if isinstance(body, str):
        stripped = body.strip()
        if stripped and stripped[0] in "{[":
            try:
                parsed = json.loads(body)
            except (json.JSONDecodeError, ValueError):
                return redact_inline_secrets(body)
            if isinstance(parsed, (dict, list)) and (redacted_obj := redact_body(parsed)) != parsed:
                return json.dumps(redacted_obj, ensure_ascii=False)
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
    "safe_urlsplit",
    "scrub_secret_values",
]
