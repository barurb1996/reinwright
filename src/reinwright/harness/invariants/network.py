"""Browser console/page, HTTP status, domain, URL, and GraphQL invariant checks."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from reinwright.harness.invariants._common import (
    _is_ignored,
    _maybe_redact,
    _maybe_redact_value,
    matches_pattern,
)
from reinwright.redaction import (
    is_safe_hostname,
    redact_inline_secrets,
    redact_url,
    safe_urlsplit,
)
from reinwright.types import (
    InvariantConfig,
    InvariantViolation,
    NetworkRecord,
    StepRecord,
)

if TYPE_CHECKING:
    from reinwright.harness.evaluator import RegisteredNetworkRule

_ABORTED_FAILURE_MARKERS = (
    "err_aborted",
    "ns_binding_aborted",
    "cancelled",
)


def _normalize_domain(domain: str) -> str:
    cleaned = domain.strip().lower()
    if "://" in cleaned:
        parsed = safe_urlsplit(cleaned)
        cleaned = (parsed.hostname or "").lower()
    else:
        cleaned = cleaned.split("/", 1)[0].split(":", 1)[0]
    return cleaned.lstrip(".")


def _is_domain_allowed(url: str, allowed_domains: Sequence[str]) -> bool:
    if any(ch == "\\" or ord(ch) < 0x20 or ch == "\x7f" for ch in url):
        return False
    try:
        parsed = safe_urlsplit(url.strip())
        hostname = parsed.hostname
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    if not hostname:
        return scheme == "" or (scheme == "about" and parsed.path.lower() in {"blank", "srcdoc"})
    if scheme not in {"http", "https", "ws", "wss", ""}:
        return False
    host = is_safe_hostname(hostname, parsed.netloc)
    if host is None:
        return False
    normalized = [d for d in (_normalize_domain(item) for item in allowed_domains) if d]
    return any(host == dom or host.endswith(f".{dom}") for dom in normalized)


def _is_expected_error_status(
    rec: NetworkRecord,
    network_rules: Sequence[RegisteredNetworkRule],
) -> bool:
    """Return True if *rec* has a 4xx/5xx status explicitly expected by an ``expect_network`` rule."""
    if rec.status is None or not (400 <= rec.status <= 599):
        return False
    raw_url = rec.unredacted_record().url
    for rule in network_rules:
        exp = rule.expectation
        if exp.method is not None and rec.method.upper() != exp.method.upper():
            continue
        if not (
            matches_pattern(rec.url, exp.url_pattern) or matches_pattern(raw_url, exp.url_pattern)
        ):
            continue
        if exp.status is not None and rec.status == exp.status:
            return True
        if exp.status_range is not None:
            low, high = exp.status_range
            if low <= rec.status <= high:
                return True
        if rule.allowed_statuses is not None and rec.status in rule.allowed_statuses:
            return True
    return False


def _is_ignored_failed_request(rec: NetworkRecord, invariants: InvariantConfig) -> bool:
    failure_text = rec.failure_text or ""
    failure_lower = failure_text.lower()
    if (
        invariants.ignore_aborted_requests
        and rec.source != "mock"
        and any(marker in failure_lower for marker in _ABORTED_FAILURE_MARKERS)
    ):
        return True
    return bool(
        invariants.ignore_failure_patterns
        and _is_ignored(failure_text, invariants.ignore_failure_patterns)
    )


def _is_graphql_record(rec: NetworkRecord) -> bool:
    if rec.graphql_operation is not None:
        return True
    if "graphql" in rec.url.lower():
        return True
    return isinstance(rec.request_body, dict) and "query" in rec.request_body


def check_console_and_page_errors(
    *,
    invariants: InvariantConfig,
    active_console_errors: Sequence[str],
    page_errors: Sequence[str],
    redact_secrets: bool,
    violations: list[InvariantViolation],
) -> None:
    """Check browser console errors and uncaught JS page errors."""
    # 1. Console errors
    if invariants.no_console_errors and active_console_errors:
        display_console_errors = [
            _maybe_redact(msg, redact=redact_secrets) for msg in active_console_errors
        ]
        preview = "; ".join(display_console_errors[:3])
        suffix = (
            f" (+{len(display_console_errors) - 3} more)" if len(display_console_errors) > 3 else ""
        )
        violations.append(
            InvariantViolation(
                rule="no_console_errors",
                message=(
                    f"Detected {len(display_console_errors)} browser console error(s): "
                    f"{preview}{suffix}"
                ),
                details={
                    "count": len(display_console_errors),
                    "errors": display_console_errors,
                },
            )
        )

    # 2. Uncaught JS page errors
    if invariants.no_page_errors and page_errors:
        display_page_errors = [_maybe_redact(msg, redact=redact_secrets) for msg in page_errors]
        preview = "; ".join(display_page_errors[:3])
        suffix = f" (+{len(display_page_errors) - 3} more)" if len(display_page_errors) > 3 else ""
        violations.append(
            InvariantViolation(
                rule="no_page_errors",
                message=(
                    f"Detected {len(display_page_errors)} uncaught page error(s): {preview}{suffix}"
                ),
                details={"count": len(display_page_errors), "errors": display_page_errors},
            )
        )


def _maybe_redact_url(url: str, *, redact: bool) -> str:
    return redact_inline_secrets(redact_url(url)) if redact else url


def _check_http_status_band(
    *,
    rule: str,
    label: str,
    low: int,
    high: int,
    checked_network: Sequence[NetworkRecord],
    network_rules: Sequence[RegisteredNetworkRule],
    redact_secrets: bool,
    violations: list[InvariantViolation],
) -> None:
    errors = [
        rec
        for rec in checked_network
        if rec.status is not None
        and low <= rec.status <= high
        and not rec.is_negative_probe
        and not _is_expected_error_status(rec, network_rules)
    ]
    if not errors:
        return
    summary = ", ".join(
        f"{rec.method} {_maybe_redact_url(rec.url, redact=redact_secrets)} -> {rec.status}"
        for rec in errors[:3]
    )
    violations.append(
        InvariantViolation(
            rule=rule,
            message=f"Detected {len(errors)} {label} response(s): {summary}",
            details={
                "count": len(errors),
                "requests": [
                    {
                        "method": r.method,
                        "url": _maybe_redact_url(r.url, redact=redact_secrets),
                        "status": r.status,
                    }
                    for r in errors
                ],
            },
        )
    )


def check_network_invariants(
    *,
    invariants: InvariantConfig,
    network_records: Sequence[NetworkRecord],
    checked_network: Sequence[NetworkRecord],
    network_rules: Sequence[RegisteredNetworkRule],
    steps: Sequence[StepRecord],
    current_url: str,
    redact_secrets: bool,
    violations: list[InvariantViolation],
) -> None:
    """Check HTTP 5xx/4xx, failed requests, allowed domains, and forbidden URL patterns."""
    # 3. HTTP 5xx responses
    if invariants.no_5xx:
        _check_http_status_band(
            rule="no_5xx",
            label="HTTP 5xx",
            low=500,
            high=599,
            checked_network=checked_network,
            network_rules=network_rules,
            redact_secrets=redact_secrets,
            violations=violations,
        )

    # 4. HTTP 4xx responses
    if invariants.no_4xx:
        _check_http_status_band(
            rule="no_4xx",
            label="HTTP 4xx",
            low=400,
            high=499,
            checked_network=checked_network,
            network_rules=network_rules,
            redact_secrets=redact_secrets,
            violations=violations,
        )

    # 5. Failed network requests (transport/DNS/aborted)
    if invariants.max_failed_requests is not None:
        failed_requests = [
            rec
            for rec in checked_network
            if rec.failed
            and not rec.is_negative_probe
            and not _is_ignored_failed_request(rec, invariants)
        ]
        if len(failed_requests) > invariants.max_failed_requests:
            summary = ", ".join(
                f"{rec.method} {_maybe_redact_url(rec.url, redact=redact_secrets)} "
                f"({_maybe_redact(rec.failure_text, redact=redact_secrets) if rec.failure_text else 'failed'})"
                for rec in failed_requests[:3]
            )
            violations.append(
                InvariantViolation(
                    rule="max_failed_requests",
                    message=(
                        f"Detected {len(failed_requests)} failed network request(s) "
                        f"(max allowed: {invariants.max_failed_requests}): {summary}"
                    ),
                    details={
                        "count": len(failed_requests),
                        "max_allowed": invariants.max_failed_requests,
                        "requests": [
                            {
                                "method": r.method,
                                "url": _maybe_redact_url(r.url, redact=redact_secrets),
                                "failure_text": (
                                    _maybe_redact(r.failure_text, redact=redact_secrets)
                                    if r.failure_text is not None
                                    else None
                                ),
                            }
                            for r in failed_requests
                        ],
                    },
                )
            )

    # 6. Allowed domains across current URL, visited step URLs, and network records
    if invariants.allowed_domains is not None:
        domain_candidates: list[str] = []
        if current_url:
            domain_candidates.append(current_url)
        for step in steps:
            for url in (step.url_before, step.url_after):
                if url:
                    domain_candidates.append(url)
        for rec in checked_network:
            if rec.url:
                domain_candidates.append(rec.url)

        disallowed_urls: list[str] = []
        for url in domain_candidates:
            if (
                not _is_domain_allowed(url, invariants.allowed_domains)
                and url not in disallowed_urls
            ):
                disallowed_urls.append(url)
        if disallowed_urls:
            display_disallowed = [
                _maybe_redact_url(u, redact=redact_secrets) for u in disallowed_urls
            ]
            violations.append(
                InvariantViolation(
                    rule="allowed_domains",
                    message=(
                        f"Visited URL(s) outside allowed domains "
                        f"{list(invariants.allowed_domains)}: "
                        f"{', '.join(display_disallowed[:3])}"
                    ),
                    details={
                        "allowed_domains": list(invariants.allowed_domains),
                        "disallowed_urls": display_disallowed,
                    },
                )
            )

    # 7. Forbidden URL patterns across current URL, visited URLs, and network requests
    if invariants.forbidden_url_patterns:
        candidate_urls: list[str] = []
        if current_url:
            candidate_urls.append(current_url)
        for step in steps:
            for url in (step.url_before, step.url_after):
                if url:
                    candidate_urls.append(url)
        for rec in network_records:
            if rec.url:
                candidate_urls.append(rec.url)

        forbidden_hits: list[dict[str, str]] = []
        seen_hits: set[tuple[str, str]] = set()
        for url in candidate_urls:
            for pattern in invariants.forbidden_url_patterns:
                if matches_pattern(url, pattern) and (url, pattern) not in seen_hits:
                    seen_hits.add((url, pattern))
                    forbidden_hits.append(
                        {
                            "url": _maybe_redact_url(url, redact=redact_secrets),
                            "pattern": _maybe_redact_url(pattern, redact=redact_secrets),
                        }
                    )

        if forbidden_hits:
            summary = ", ".join(
                f"{hit['url']} (matched {hit['pattern']!r})" for hit in forbidden_hits[:3]
            )
            violations.append(
                InvariantViolation(
                    rule="forbidden_url_patterns",
                    message=f"Detected {len(forbidden_hits)} forbidden URL match(es): {summary}",
                    details={"matches": forbidden_hits},
                )
            )


def check_graphql_invariants(
    *,
    invariants: InvariantConfig,
    checked_network: Sequence[NetworkRecord],
    redact_secrets: bool,
    violations: list[InvariantViolation],
) -> None:
    """Check GraphQL response error invariants."""
    if not invariants.no_graphql_errors:
        return
    gql_errors: list[dict[str, Any]] = []
    for rec in checked_network:
        if not _is_graphql_record(rec):
            continue
        if isinstance(rec.response_body, dict) and rec.response_body.get("errors"):
            gql_errors.append(
                {
                    "url": _maybe_redact_url(rec.url, redact=redact_secrets),
                    "operation": (
                        _maybe_redact(rec.graphql_operation, redact=redact_secrets)
                        if rec.graphql_operation is not None
                        else None
                    ),
                    "errors": _maybe_redact_value(
                        rec.response_body.get("errors"),
                        redact=redact_secrets,
                    ),
                }
            )
    if gql_errors:
        summary = ", ".join(
            f"{item.get('operation') or 'graphql'} ({item['url']})" for item in gql_errors[:3]
        )
        violations.append(
            InvariantViolation(
                rule="no_graphql_errors",
                message=f"Detected {len(gql_errors)} GraphQL response error(s): {summary}",
                details={"count": len(gql_errors), "graphql_errors": gql_errors},
            )
        )
