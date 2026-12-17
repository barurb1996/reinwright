"""Deterministic OWASP API security probes (BOLA/IDOR auth matrix & concurrent idempotency).

Executes purely deterministic HTTP probes ($0.00, 0 LLM calls) against live or
in-process ``ReinwrightAPIClient`` targets, emitting redacted findings compatible
with Reinwright's SARIF 2.1.0 security reporting pipeline.
"""

from __future__ import annotations

import copy
import inspect
import json
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext, suppress
from typing import Any

import httpx

from reinwright.api.assertions import _MISSING, _resolve_json_path
from reinwright.api.client import (
    _SENSITIVE_HEADER_KEYWORDS,
    SECRET_HEADER_NAMES,
    ReinwrightAPIClient,
    redact_headers,
    redact_text,
)
from reinwright.types import (
    AuthMatrixCase,
    AuthMatrixFinding,
    AuthMatrixReport,
    IdempotencyReport,
    SecurityFinding,
    SecuritySeverity,
)


def extract_id_by_path(payload: Any, path: str) -> str | None:
    """Extract a scalar identifier string from *payload* via dot/index *path*.

    Supports paths such as ``"id"``, ``"data.payment.id"``, ``"items[0].id"``,
    or ``"$.data.id"``. Returns ``None`` when the path is absent or resolves to
    ``None`` or a non-scalar container.
    """
    if payload is None or not path:
        return None
    resolved = _resolve_json_path(payload, path)
    if resolved is _MISSING or resolved is None:
        return None
    if isinstance(resolved, (dict, list, tuple, set, frozenset)):
        return None
    return str(resolved)


def _merge_headers(
    base: Mapping[str, str] | None,
    override: Mapping[str, str] | None,
) -> dict[str, str]:
    """Merge two header mappings case-insensitively with *override* winning."""
    merged: dict[str, str] = {}
    lower_to_key: dict[str, str] = {}
    for mapping in (base or {}, override or {}):
        for key, value in mapping.items():
            lower = key.lower()
            if lower in lower_to_key:
                del merged[lower_to_key[lower]]
            merged[key] = value
            lower_to_key[lower] = key
    return merged


def _is_sensitive_header_name(name: str, extra_secret_names: frozenset[str]) -> bool:
    lower = name.lower()
    normalized = lower.replace("_", "-")
    if (
        lower in SECRET_HEADER_NAMES
        or normalized in SECRET_HEADER_NAMES
        or lower in extra_secret_names
        or normalized in extra_secret_names
    ):
        return True
    return any(keyword in lower or keyword in normalized for keyword in _SENSITIVE_HEADER_KEYWORDS)


def _scrub_secret_values(text: str, secret_values: Sequence[str]) -> str:
    """Replace any non-empty secret values appearing in *text* with ``[REDACTED]``."""
    sanitized = text
    for secret in secret_values:
        if secret and secret in sanitized:
            sanitized = sanitized.replace(secret, "[REDACTED]")
    return sanitized


@contextmanager
def _scoped_client_headers(
    client: ReinwrightAPIClient,
    *,
    strip_default_auth: bool,
    extra_secret_names: frozenset[str],
    isolate_cookies: bool = True,
) -> Iterator[None]:
    """Temporarily scope client auth headers, cookies, and redaction keys for a probe."""
    lock = getattr(client, "_lock", None)
    lock_ctx = lock if lock is not None else nullcontext()

    with lock_ctx:
        original_secret_names = client._secret_header_names
        combined_secrets = original_secret_names | extra_secret_names
        client._secret_header_names = combined_secrets

        original_headers: httpx.Headers | None = None
        if strip_default_auth:
            raw_client_headers = client._client.headers
            keys_to_remove = [
                key
                for key in list(raw_client_headers.keys())
                if _is_sensitive_header_name(key, combined_secrets)
            ]
            if keys_to_remove:
                original_headers = raw_client_headers.copy()
                for key in keys_to_remove:
                    del raw_client_headers[key]

        original_cookies: list[Any] | None = None
        if isolate_cookies:
            cookies = getattr(client._client, "cookies", None)
            if cookies is not None and hasattr(cookies, "jar"):
                original_cookies = [copy.deepcopy(cookie) for cookie in cookies.jar]
                cookies.clear()

        try:
            yield
        finally:
            client._secret_header_names = original_secret_names
            if original_headers is not None:
                client._client.headers = original_headers
            if original_cookies is not None:
                cookies = client._client.cookies
                cookies.clear()
                for cookie in original_cookies:
                    cookies.jar.set_cookie(cookie)


def _invoke_client_factory(
    factory: Callable[..., ReinwrightAPIClient],
    role_name: str,
    role_headers: Mapping[str, str],
) -> tuple[ReinwrightAPIClient, bool]:
    """Invoke a 0-, 1-, or 2-argument client factory and report whether it is role-aware."""
    sig = inspect.signature(factory)
    positional_count = 0
    has_var_positional = False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_POSITIONAL:
            has_var_positional = True
        elif param.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        ):
            positional_count += 1

    if has_var_positional or positional_count >= 2:
        return factory(role_name, role_headers), True
    if positional_count == 1:
        return factory(role_name), True
    return factory(), False


def run_auth_matrix(
    client_factory_or_client: ReinwrightAPIClient | Callable[..., ReinwrightAPIClient],
    *,
    roles: Mapping[str, Mapping[str, str]],
    cases: Sequence[AuthMatrixCase],
) -> AuthMatrixReport:
    """Execute a deterministic OWASP API #1 (BOLA/IDOR) authorization matrix probe.

    Parameters
    ----------
    client_factory_or_client:
        Either an existing ``ReinwrightAPIClient`` instance or a callable
        factory ``(role_name, role_headers) -> ReinwrightAPIClient`` (or a
        0-arg / 1-arg factory).
    roles:
        Mapping of role names (e.g. ``"anonymous"``, ``"user_a"``, ``"user_b"``,
        ``"admin"``) to their HTTP auth headers.
    cases:
        Ordered sequence of ``AuthMatrixCase`` definitions specifying endpoints
        and expected HTTP status codes per role.
    """
    start = time.perf_counter()

    all_role_header_keys: frozenset[str] = frozenset(
        key.lower() for hdrs in roles.values() for key in hdrs
    )
    all_secret_values: list[str] = sorted(
        {val for hdrs in roles.values() for val in hdrs.values() if val},
        key=len,
        reverse=True,
    )

    is_factory = callable(client_factory_or_client)
    role_clients: dict[str, tuple[ReinwrightAPIClient, bool]] = {}
    created_clients: list[ReinwrightAPIClient] = []
    client_id_roles: dict[int, set[str]] = {}

    results: list[AuthMatrixFinding] = []
    violations: list[AuthMatrixFinding] = []
    security_findings: list[SecurityFinding] = []

    try:
        for case in cases:
            method = case.method.upper()
            case_name = case.name or f"{method} {case.path}"

            for role, role_headers in roles.items():
                if role not in case.expected_statuses:
                    continue

                expected_set = case.expected_statuses[role]
                expected_sorted = sorted(expected_set)
                merged_headers = _merge_headers(case.headers, role_headers)

                if is_factory:
                    if role not in role_clients:
                        created_client, role_aware = _invoke_client_factory(
                            client_factory_or_client,
                            role,
                            role_headers,
                        )
                        created_clients.append(created_client)
                        role_clients[role] = (created_client, role_aware)
                        client_id_roles.setdefault(id(created_client), set()).add(role)
                    client, role_aware = role_clients[role]
                    shared_factory_client = len(client_id_roles.get(id(client), set())) > 1
                    isolate_cookies = (not role_aware) or shared_factory_client
                else:
                    client = client_factory_or_client
                    role_aware = False
                    isolate_cookies = True

                actual_status: int | None = None
                passed = False
                redacted_req_headers: dict[str, str] = redact_headers(
                    merged_headers,
                    extra_secret_names=all_role_header_keys,
                )

                with _scoped_client_headers(
                    client,
                    strip_default_auth=not role_aware,
                    extra_secret_names=all_role_header_keys,
                    isolate_cookies=isolate_cookies,
                ):
                    try:
                        response = client.request(
                            method,
                            case.path,
                            params=case.params or None,
                            headers=merged_headers or None,
                            json=case.json_body,
                        )
                    except httpx.HTTPError as exc:
                        safe_err = redact_text(_scrub_secret_values(str(exc), all_secret_values))
                        message = (
                            f"Authorization probe transport error for role '{role}' on "
                            f"{method} {case.path}: {type(exc).__name__}: {safe_err}"
                        )
                    else:
                        actual_status = response.status_code
                        passed = actual_status in expected_set
                        recorded_headers = (
                            response.record.request_headers
                            if response.record.request_headers
                            else merged_headers
                        )
                        redacted_req_headers = redact_headers(
                            recorded_headers,
                            extra_secret_names=all_role_header_keys,
                        )
                        if passed:
                            message = (
                                f"Role '{role}' received allowed status {actual_status} for "
                                f"{method} {case.path} (expected one of {expected_sorted})."
                            )
                        else:
                            message = (
                                f"Authorization violation for role '{role}' on {method} "
                                f"{case.path}: expected status in {expected_sorted}, "
                                f"got {actual_status}."
                            )

                finding = AuthMatrixFinding(
                    case_name=case_name,
                    method=method,
                    path=case.path,
                    role=role,
                    expected_statuses=expected_sorted,
                    actual_status=actual_status,
                    passed=passed,
                    message=message,
                    redacted_request_headers=redacted_req_headers,
                )
                results.append(finding)

                if not passed:
                    violations.append(finding)
                    redacted_evidence = (
                        f"role={role}; expected={expected_sorted}; actual={actual_status}; "
                        f"headers={json.dumps(redacted_req_headers, sort_keys=True)}"
                    )
                    security_findings.append(
                        SecurityFinding(
                            rule_id="bola-idor-access-violation",
                            category="authz",
                            severity=SecuritySeverity.CRITICAL,
                            location=f"{method} {case.path}",
                            message=message,
                            redacted_evidence=redacted_evidence,
                        )
                    )
    finally:
        closed_ids: set[int] = set()
        for created_client in created_clients:
            obj_id = id(created_client)
            if obj_id in closed_ids:
                continue
            closed_ids.add(obj_id)
            close_fn = getattr(created_client, "close", None)
            if callable(close_fn):
                with suppress(Exception):
                    close_fn()

    duration_ms = max(0.0, (time.perf_counter() - start) * 1000.0)
    total_checks = len(results)
    failed_checks = len(violations)
    passed_checks = total_checks - failed_checks

    return AuthMatrixReport(
        total_checks=total_checks,
        passed_checks=passed_checks,
        failed_checks=failed_checks,
        passed=(failed_checks == 0),
        results=results,
        violations=violations,
        security_findings=security_findings,
        duration_ms=duration_ms,
    )


def run_idempotency_probe(
    client: ReinwrightAPIClient,
    method: str,
    path: str,
    *,
    concurrency: int = 5,
    json_body: Any = None,
    headers: Mapping[str, str] | None = None,
    idempotency_key: str | None = None,
    id_json_path: str | None = "id",
    state_check: Callable[[], bool] | None = None,
    allowed_statuses: set[int] | None = None,
) -> IdempotencyReport:
    """Fire *concurrency* simultaneous identical requests to detect race/idempotency bugs.

    Synchronizes worker threads with a ``threading.Barrier`` so all requests hit
    the target endpoint concurrently, then inspects HTTP statuses, extracted
    resource IDs, and an optional post-probe ``state_check`` callback.
    """
    if concurrency < 1:
        raise ValueError("concurrency must be >= 1")

    upper_method = method.upper()
    req_headers = _merge_headers(
        headers,
        {"Idempotency-Key": idempotency_key} if idempotency_key is not None else None,
    )

    barrier = threading.Barrier(concurrency)
    start = time.perf_counter()

    use_isolated = (
        isinstance(client, ReinwrightAPIClient)
        and type(client).request is ReinwrightAPIClient.request
        and hasattr(client, "_clone_isolated_client")
    )
    worker_clients: list[ReinwrightAPIClient] = []
    try:
        if use_isolated:
            worker_clients = [
                client._clone_isolated_client(inherit_cookies=True)
                for _ in range(concurrency)
            ]

        def _worker(idx: int) -> tuple[int | None, str | None, str | None]:
            target_client = worker_clients[idx] if use_isolated else client
            try:
                barrier.wait(timeout=30.0)
            except threading.BrokenBarrierError as exc:
                return None, None, f"BrokenBarrierError: {exc}"

            try:
                response = target_client.request(
                    upper_method,
                    path,
                    headers=dict(req_headers) if req_headers else None,
                    json=json_body,
                )
            except Exception as exc:  # noqa: BLE001
                return None, None, f"{type(exc).__name__}: {exc}"

            extracted_id: str | None = None
            if id_json_path and 200 <= response.status_code < 300:
                extracted_id = extract_id_by_path(response.body, id_json_path)

            return response.status_code, extracted_id, None

        with ThreadPoolExecutor(max_workers=concurrency) as executor:
            futures = [executor.submit(_worker, idx) for idx in range(concurrency)]
            outcomes = [future.result() for future in futures]
    finally:
        for worker_client in worker_clients:
            with suppress(Exception):
                worker_client.close()

    statuses: list[int | None] = [status for status, _, _ in outcomes]
    errors: list[str] = [err for _, _, err in outcomes if err is not None]
    seen_ids: set[str] = {
        extracted_id for _, extracted_id, _ in outcomes if extracted_id is not None
    }
    unique_ids = sorted(seen_ids)

    success_count = sum(1 for s in statuses if s is not None and 200 <= s < 300)
    conflict_or_error_count = sum(1 for s in statuses if s is None or s >= 400)
    duplicate_ids_detected = len(unique_ids) > 1
    has_5xx = any(s is not None and s >= 500 for s in statuses)
    has_transport_error = any(s is None for s in statuses)

    disallowed_statuses: list[int | None] = []
    if allowed_statuses is not None:
        disallowed_statuses = [
            s for s in statuses if s is None or s not in allowed_statuses
        ]

    state_check_passed: bool | None = None
    if state_check is not None:
        state_check_passed = bool(state_check())

    failure_reasons: list[str] = []
    if has_transport_error:
        failure_reasons.append(
            f"Transport or worker errors observed ({len(errors)}): {errors[0]}"
            if errors
            else "Transport errors observed during concurrent probe."
        )
    if has_5xx:
        server_statuses = [s for s in statuses if s is not None and s >= 500]
        failure_reasons.append(f"5xx server errors observed: {server_statuses}")
    if duplicate_ids_detected:
        failure_reasons.append(
            f"Duplicate resource IDs created across {concurrency} concurrent requests: "
            f"{unique_ids}"
        )
    if state_check_passed is False:
        failure_reasons.append("Post-probe state_check returned False.")
    if disallowed_statuses and allowed_statuses is not None:
        failure_reasons.append(
            f"Disallowed HTTP statuses {disallowed_statuses} "
            f"(allowed: {sorted(allowed_statuses)})."
        )

    passed = len(failure_reasons) == 0
    if passed:
        message = (
            f"Idempotency probe passed for {upper_method} {path} "
            f"(concurrency={concurrency}, statuses={statuses}, unique_ids={unique_ids})."
        )
    else:
        message = (
            f"Idempotency probe failed for {upper_method} {path}: "
            + "; ".join(failure_reasons)
        )

    duration_ms = max(0.0, (time.perf_counter() - start) * 1000.0)

    return IdempotencyReport(
        method=upper_method,
        path=path,
        concurrency=concurrency,
        idempotency_key=idempotency_key,
        statuses=statuses,
        success_count=success_count,
        conflict_or_error_count=conflict_or_error_count,
        unique_ids=unique_ids,
        duplicate_ids_detected=duplicate_ids_detected,
        state_check_passed=state_check_passed,
        passed=passed,
        message=message,
        duration_ms=duration_ms,
    )


__all__ = [
    "extract_id_by_path",
    "run_auth_matrix",
    "run_idempotency_probe",
]
