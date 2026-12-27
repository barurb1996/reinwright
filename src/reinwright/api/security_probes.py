"""Deterministic OWASP API security probes (BOLA/IDOR auth matrix & concurrent idempotency).

Executes purely deterministic HTTP probes ($0.00, 0 LLM calls) against live or
in-process ``ReinwrightAPIClient`` targets, emitting redacted findings compatible
with Reinwright's SARIF 2.1.0 security reporting pipeline.
"""

from __future__ import annotations

import asyncio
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
from reinwright.api.async_client import AsyncReinwrightAPIClient
from reinwright.api.client import ReinwrightAPIClient
from reinwright.redaction import (
    is_sensitive_header_name,
    redact_headers,
    redact_text,
    redact_url,
    scrub_secret_values,
)
from reinwright.types import (
    AuthMatrixCase,
    AuthMatrixFinding,
    AuthMatrixReport,
    IdempotencyReport,
    NetworkRecord,
    SecurityFinding,
    SecuritySeverity,
)


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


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
    return is_sensitive_header_name(name, extra_secret_names=extra_secret_names)


def _scrub_secret_values(text: str, secret_values: Sequence[str]) -> str:
    """Replace any non-empty secret values appearing in *text* with ``[REDACTED]``."""
    return scrub_secret_values(text, secret_values)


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

        has_probe_depth = hasattr(client, "_negative_probe_depth")
        if has_probe_depth:
            client._negative_probe_depth += 1
        try:
            yield
        finally:
            if has_probe_depth:
                client._negative_probe_depth = max(0, client._negative_probe_depth - 1)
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


def _count_positional_params(fn: Callable[..., Any]) -> tuple[int, bool] | None:
    """Return ``(positional_count, has_var_positional)`` for *fn*, or ``None`` if uninspectable."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return None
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
    return positional_count, has_var_positional


def _resolve_mapping_predicate(
    mapping: Mapping[Any, Any],
    *,
    case: AuthMatrixCase,
    case_name: str,
    role: str,
) -> Callable[..., Any] | None:
    """Look up a body predicate callable in *mapping* by ``(case_name, role)``, ``case_name``, or ``role``."""
    keys: list[Any] = [(case_name, role)]
    if case.name and case.name != case_name:
        keys.append((case.name, role))
    keys.append(case_name)
    if case.name and case.name != case_name:
        keys.append(case.name)
    keys.append(role)

    for key in keys:
        if key not in mapping:
            continue
        entry = mapping[key]
        if callable(entry):
            return entry
        if isinstance(entry, Mapping) and role in entry and callable(entry[role]):
            return entry[role]
    return None


def _resolve_body_predicates(
    case: AuthMatrixCase,
    *,
    case_name: str,
    role: str,
    body_predicate: Any,
) -> list[tuple[Callable[..., Any], bool]]:
    """Collect ``(predicate_fn, from_mapping)`` pairs attached to *case* and *body_predicate*."""
    predicates: list[tuple[Callable[..., Any], bool]] = []

    case_pred = getattr(case, "body_predicate", None)
    if callable(case_pred):
        predicates.append((case_pred, False))
    elif isinstance(case_pred, Mapping):
        matched_case = _resolve_mapping_predicate(
            case_pred,
            case=case,
            case_name=case_name,
            role=role,
        )
        if matched_case is not None:
            predicates.append((matched_case, True))

    if callable(body_predicate):
        predicates.append((body_predicate, False))
    elif isinstance(body_predicate, Mapping):
        matched_global = _resolve_mapping_predicate(
            body_predicate,
            case=case,
            case_name=case_name,
            role=role,
        )
        if matched_global is not None:
            predicates.append((matched_global, True))

    return predicates


def _invoke_body_predicate(
    predicate: Callable[..., Any],
    *,
    case: AuthMatrixCase,
    role: str,
    response: Any,
    from_mapping: bool,
) -> tuple[bool, str]:
    """Invoke a body predicate with 1, 2, or 3 positional arguments and normalize its verdict."""
    sig_info = _count_positional_params(predicate)
    if sig_info is None:
        outcome = predicate(response) if from_mapping else predicate(case, role, response)
    else:
        positional_count, has_var_positional = sig_info
        if has_var_positional:
            outcome = predicate(response) if from_mapping else predicate(case, role, response)
        elif positional_count == 1:
            outcome = predicate(response)
        elif positional_count == 2:
            outcome = predicate(role, response)
        else:
            outcome = predicate(case, role, response)

    if isinstance(outcome, tuple) and len(outcome) == 2:
        return bool(outcome[0]), str(outcome[1])
    return bool(outcome), ""


def run_auth_matrix(
    client_factory_or_client: ReinwrightAPIClient | Callable[..., ReinwrightAPIClient],
    *,
    roles: Mapping[str, Mapping[str, str]],
    cases: Sequence[AuthMatrixCase],
    body_predicate: (
        Callable[..., bool | tuple[bool, str]]
        | Mapping[
            Any,
            Callable[..., bool | tuple[bool, str]]
            | Mapping[str, Callable[..., bool | tuple[bool, str]]],
        ]
        | None
    ) = None,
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
    body_predicate:
        Optional deterministic response-body authorization check for GraphQL/RPC
        APIs that return HTTP 200 with error payloads. Accepts either a callable
        ``(case, role, response) -> bool | tuple[bool, str]`` or a mapping keyed
        by ``(case_name, role)``, ``case_name``, or ``role`` to
        ``(response) -> bool | tuple[bool, str]``. Subclasses of
        ``AuthMatrixCase`` may also attach a ``body_predicate`` attribute.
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
            safe_case_path = redact_text(redact_url(case.path))
            case_name = redact_text(case.name) if case.name else f"{method} {safe_case_path}"

            for role, role_headers in roles.items():
                if role not in case.expected_statuses:
                    continue

                expected_set = case.expected_statuses[role]
                expected_sorted = sorted(expected_set)
                merged_headers = _merge_headers(case.headers, role_headers)

                if is_factory and callable(client_factory_or_client):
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
                    if not isinstance(client_factory_or_client, ReinwrightAPIClient):
                        raise TypeError(
                            "client_factory_or_client must be a ReinwrightAPIClient or callable factory."
                        )
                    client = client_factory_or_client
                    role_aware = False
                    isolate_cookies = True

                actual_status: int | None = None
                passed = False
                predicate_failure_detail: str | None = None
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
                            f"{method} {safe_case_path}: {type(exc).__name__}: {safe_err}"
                        )
                    else:
                        rec = getattr(response, "record", None)
                        if isinstance(rec, NetworkRecord):
                            rec.is_negative_probe = True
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
                            predicates = _resolve_body_predicates(
                                case,
                                case_name=case_name,
                                role=role,
                                body_predicate=body_predicate,
                            )
                            for pred_fn, from_mapping in predicates:
                                pred_ok, pred_reason = _invoke_body_predicate(
                                    pred_fn,
                                    case=case,
                                    role=role,
                                    response=response,
                                    from_mapping=from_mapping,
                                )
                                if not pred_ok:
                                    passed = False
                                    safe_reason = (
                                        redact_text(
                                            _scrub_secret_values(pred_reason, all_secret_values)
                                        )
                                        if pred_reason
                                        else "body_predicate returned False"
                                    )
                                    predicate_failure_detail = safe_reason
                                    message = (
                                        f"Authorization body predicate violation for role '{role}' "
                                        f"on {method} {safe_case_path} (status {actual_status}): "
                                        f"{safe_reason}."
                                    )
                                    break
                            else:
                                message = (
                                    f"Role '{role}' received allowed status {actual_status} for "
                                    f"{method} {safe_case_path} (expected one of {expected_sorted})."
                                )
                        else:
                            message = (
                                f"Authorization violation for role '{role}' on {method} "
                                f"{safe_case_path}: expected status in {expected_sorted}, "
                                f"got {actual_status}."
                            )

                finding = AuthMatrixFinding(
                    case_name=case_name,
                    method=method,
                    path=safe_case_path,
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
                    if predicate_failure_detail:
                        redacted_evidence = (
                            f"{redacted_evidence}; body_predicate={predicate_failure_detail}"
                        )
                    security_findings.append(
                        SecurityFinding(
                            rule_id="bola-idor-access-violation",
                            category="authz",
                            severity=SecuritySeverity.CRITICAL,
                            location=f"{method} {safe_case_path}",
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


def _build_idempotency_report(
    *,
    upper_method: str,
    path: str,
    concurrency: int,
    idempotency_key: str | None,
    id_json_path: str | None,
    outcomes: Sequence[tuple[int | None, str | None, str | None]],
    state_check: Callable[[], Any] | None,
    state_check_passed: bool | None,
    allowed_statuses: set[int] | None,
    duration_ms: float,
) -> IdempotencyReport:
    statuses: list[int | None] = [status for status, _, _ in outcomes]
    errors: list[str] = [redact_text(err) for _, _, err in outcomes if err is not None]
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
    unverifiable_idempotency = (
        success_count > 1
        and len(unique_ids) == 0
        and (bool(id_json_path) or state_check is None)
    )
    if unverifiable_idempotency:
        if id_json_path:
            failure_reasons.append(
                f"Idempotency could not be verified: {success_count} concurrent 2xx responses "
                f"succeeded but no resource IDs were extracted via id_json_path={id_json_path!r} "
                f"(unique_ids is empty)"
            )
        else:
            failure_reasons.append(
                f"Idempotency could not be verified: {success_count} concurrent 2xx responses "
                "succeeded with no id_json_path and no state_check configured"
            )
    if state_check_passed is False:
        failure_reasons.append("Post-probe state_check returned False.")
    if disallowed_statuses and allowed_statuses is not None:
        failure_reasons.append(
            f"Disallowed HTTP statuses {disallowed_statuses} "
            f"(allowed: {sorted(allowed_statuses)})."
        )

    safe_path = redact_text(redact_url(path))
    passed = len(failure_reasons) == 0
    if passed:
        message = (
            f"Idempotency probe passed for {upper_method} {safe_path} "
            f"(concurrency={concurrency}, statuses={statuses}, unique_ids={unique_ids})."
        )
    else:
        message = (
            f"Idempotency probe failed for {upper_method} {safe_path}: "
            + "; ".join(failure_reasons)
        )

    return IdempotencyReport(
        method=upper_method,
        path=safe_path,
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
    has_probe_depth = hasattr(client, "_negative_probe_depth")
    if has_probe_depth:
        client._negative_probe_depth += 1
    try:
        if use_isolated:
            worker_clients = [
                client._clone_isolated_client(inherit_cookies=True)
                for _ in range(concurrency)
            ]
            for wc in worker_clients:
                if hasattr(wc, "_negative_probe_depth"):
                    wc._negative_probe_depth += 1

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
            except Exception as exc:
                return None, None, f"{type(exc).__name__}: {redact_text(str(exc))}"

            rec = getattr(response, "record", None)
            if isinstance(rec, NetworkRecord):
                rec.is_negative_probe = True

            extracted_id: str | None = None
            if id_json_path and 200 <= response.status_code < 300:
                extracted_id = extract_id_by_path(response.body, id_json_path)

            return response.status_code, extracted_id, None

        with ThreadPoolExecutor(max_workers=concurrency) as executor:
            futures = [executor.submit(_worker, idx) for idx in range(concurrency)]
            outcomes = [future.result() for future in futures]
    finally:
        if has_probe_depth:
            client._negative_probe_depth = max(0, client._negative_probe_depth - 1)
        for worker_client in worker_clients:
            if hasattr(worker_client, "_negative_probe_depth"):
                worker_client._negative_probe_depth = max(0, worker_client._negative_probe_depth - 1)
            with suppress(Exception):
                worker_client.close()

    state_check_passed: bool | None = None
    if state_check is not None:
        state_check_passed = bool(state_check())

    duration_ms = max(0.0, (time.perf_counter() - start) * 1000.0)
    return _build_idempotency_report(
        upper_method=upper_method,
        path=path,
        concurrency=concurrency,
        idempotency_key=idempotency_key,
        id_json_path=id_json_path,
        outcomes=outcomes,
        state_check=state_check,
        state_check_passed=state_check_passed,
        allowed_statuses=allowed_statuses,
        duration_ms=duration_ms,
    )


@contextmanager
def _scoped_async_client_headers(
    client: Any,
    *,
    strip_default_auth: bool,
    extra_secret_names: frozenset[str],
    isolate_cookies: bool = True,
) -> Iterator[None]:
    """Temporarily scope async client auth headers, cookies, redaction keys, and negative-probe flag."""
    has_secret_attr = hasattr(client, "_secret_header_names")
    original_secret_names: frozenset[str] = (
        getattr(client, "_secret_header_names", frozenset())
        if has_secret_attr
        else frozenset()
    )
    combined_secrets = original_secret_names | extra_secret_names
    if has_secret_attr:
        client._secret_header_names = combined_secrets

    has_probe_depth = hasattr(client, "_negative_probe_depth")
    if has_probe_depth:
        client._negative_probe_depth += 1

    inner_client = getattr(client, "_client", None)
    original_headers: httpx.Headers | None = None
    if strip_default_auth and inner_client is not None and hasattr(inner_client, "headers"):
        raw_client_headers = inner_client.headers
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
    if isolate_cookies and inner_client is not None:
        cookies = getattr(inner_client, "cookies", None)
        if cookies is not None and hasattr(cookies, "jar"):
            original_cookies = [copy.deepcopy(cookie) for cookie in cookies.jar]
            cookies.clear()

    try:
        yield
    finally:
        if has_probe_depth:
            client._negative_probe_depth = max(0, client._negative_probe_depth - 1)
        if has_secret_attr:
            client._secret_header_names = original_secret_names
        if original_headers is not None and inner_client is not None:
            inner_client.headers = original_headers
        if original_cookies is not None and inner_client is not None:
            cookies = inner_client.cookies
            cookies.clear()
            for cookie in original_cookies:
                cookies.jar.set_cookie(cookie)


async def _ainvoke_client_factory(
    factory: Callable[..., Any],
    role_name: str,
    role_headers: Mapping[str, str],
) -> tuple[Any, bool]:
    """Invoke a sync or async 0-, 1-, or 2-argument client factory."""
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
        return await _maybe_await(factory(role_name, role_headers)), True
    if positional_count == 1:
        return await _maybe_await(factory(role_name)), True
    return await _maybe_await(factory()), False


async def _ainvoke_body_predicate(
    predicate: Callable[..., Any],
    *,
    case: AuthMatrixCase,
    role: str,
    response: Any,
    from_mapping: bool,
) -> tuple[bool, str]:
    """Invoke a sync or async body predicate with 1, 2, or 3 positional arguments."""
    sig_info = _count_positional_params(predicate)
    if sig_info is None:
        raw_outcome = predicate(response) if from_mapping else predicate(case, role, response)
    else:
        positional_count, has_var_positional = sig_info
        if has_var_positional:
            raw_outcome = predicate(response) if from_mapping else predicate(case, role, response)
        elif positional_count == 1:
            raw_outcome = predicate(response)
        elif positional_count == 2:
            raw_outcome = predicate(role, response)
        else:
            raw_outcome = predicate(case, role, response)

    outcome = await _maybe_await(raw_outcome)
    if isinstance(outcome, tuple) and len(outcome) == 2:
        return bool(outcome[0]), str(outcome[1])
    return bool(outcome), ""


async def arun_auth_matrix(
    client_factory_or_client: AsyncReinwrightAPIClient | Callable[..., Any] | Any,
    *,
    roles: Mapping[str, Mapping[str, str]],
    cases: Sequence[AuthMatrixCase],
    body_predicate: (
        Callable[..., Any]
        | Mapping[
            Any,
            Callable[..., Any] | Mapping[str, Callable[..., Any]],
        ]
        | None
    ) = None,
) -> AuthMatrixReport:
    """Asynchronously execute a deterministic OWASP API #1 (BOLA/IDOR) auth matrix probe.

    Mirrors :func:`run_auth_matrix` natively on ``asyncio``:
    - Accepts an :class:`AsyncReinwrightAPIClient`, any duck-typed async API client,
      or a sync/async client factory ``(role_name, role_headers) -> client``.
    - Marks all dispatched negative probe ``NetworkRecord`` entries with
      ``is_negative_probe=True``.
    - Strictly redacts all role headers and secrets before persistence or reporting.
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
    role_clients: dict[str, tuple[Any, bool]] = {}
    created_clients: list[Any] = []
    client_id_roles: dict[int, set[str]] = {}

    results: list[AuthMatrixFinding] = []
    violations: list[AuthMatrixFinding] = []
    security_findings: list[SecurityFinding] = []

    try:
        for case in cases:
            method = case.method.upper()
            safe_case_path = redact_text(redact_url(case.path))
            case_name = redact_text(case.name) if case.name else f"{method} {safe_case_path}"

            for role, role_headers in roles.items():
                if role not in case.expected_statuses:
                    continue

                expected_set = case.expected_statuses[role]
                expected_sorted = sorted(expected_set)
                merged_headers = _merge_headers(case.headers, role_headers)

                if is_factory and callable(client_factory_or_client):
                    if role not in role_clients:
                        created_client, role_aware = await _ainvoke_client_factory(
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
                    if not callable(getattr(client_factory_or_client, "request", None)):
                        raise TypeError(
                            "client_factory_or_client must be an AsyncReinwrightAPIClient, "
                            "an API client exposing .request(), or a callable factory."
                        )
                    client = client_factory_or_client
                    role_aware = False
                    isolate_cookies = True

                actual_status: int | None = None
                passed = False
                predicate_failure_detail: str | None = None
                redacted_req_headers: dict[str, str] = redact_headers(
                    merged_headers,
                    extra_secret_names=all_role_header_keys,
                )

                with _scoped_async_client_headers(
                    client,
                    strip_default_auth=not role_aware,
                    extra_secret_names=all_role_header_keys,
                    isolate_cookies=isolate_cookies,
                ):
                    try:
                        req_fn = client.request
                        if inspect.iscoroutinefunction(req_fn) or isinstance(
                            client, AsyncReinwrightAPIClient
                        ):
                            response = await req_fn(
                                method,
                                case.path,
                                params=case.params or None,
                                headers=merged_headers or None,
                                json=case.json_body,
                            )
                        else:
                            raw_resp = await asyncio.to_thread(
                                req_fn,
                                method,
                                case.path,
                                params=case.params or None,
                                headers=merged_headers or None,
                                json=case.json_body,
                            )
                            response = await _maybe_await(raw_resp)
                    except httpx.HTTPError as exc:
                        safe_err = redact_text(_scrub_secret_values(str(exc), all_secret_values))
                        message = (
                            f"Authorization probe transport error for role '{role}' on "
                            f"{method} {safe_case_path}: {type(exc).__name__}: {safe_err}"
                        )
                    else:
                        rec = getattr(response, "record", None)
                        if isinstance(rec, NetworkRecord):
                            rec.is_negative_probe = True
                        actual_status = response.status_code
                        passed = actual_status in expected_set
                        recorded_headers = (
                            rec.request_headers
                            if isinstance(rec, NetworkRecord) and rec.request_headers
                            else merged_headers
                        )
                        redacted_req_headers = redact_headers(
                            recorded_headers,
                            extra_secret_names=all_role_header_keys,
                        )
                        if passed:
                            predicates = _resolve_body_predicates(
                                case,
                                case_name=case_name,
                                role=role,
                                body_predicate=body_predicate,
                            )
                            for pred_fn, from_mapping in predicates:
                                pred_ok, pred_reason = await _ainvoke_body_predicate(
                                    pred_fn,
                                    case=case,
                                    role=role,
                                    response=response,
                                    from_mapping=from_mapping,
                                )
                                if not pred_ok:
                                    passed = False
                                    safe_reason = (
                                        redact_text(
                                            _scrub_secret_values(pred_reason, all_secret_values)
                                        )
                                        if pred_reason
                                        else "body_predicate returned False"
                                    )
                                    predicate_failure_detail = safe_reason
                                    message = (
                                        f"Authorization body predicate violation for role '{role}' "
                                        f"on {method} {safe_case_path} (status {actual_status}): "
                                        f"{safe_reason}."
                                    )
                                    break
                            else:
                                message = (
                                    f"Role '{role}' received allowed status {actual_status} for "
                                    f"{method} {safe_case_path} (expected one of {expected_sorted})."
                                )
                        else:
                            message = (
                                f"Authorization violation for role '{role}' on {method} "
                                f"{safe_case_path}: expected status in {expected_sorted}, "
                                f"got {actual_status}."
                            )

                finding = AuthMatrixFinding(
                    case_name=case_name,
                    method=method,
                    path=safe_case_path,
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
                    if predicate_failure_detail:
                        redacted_evidence = (
                            f"{redacted_evidence}; body_predicate={predicate_failure_detail}"
                        )
                    security_findings.append(
                        SecurityFinding(
                            rule_id="bola-idor-access-violation",
                            category="authz",
                            severity=SecuritySeverity.CRITICAL,
                            location=f"{method} {safe_case_path}",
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
            aclose_fn = getattr(created_client, "aclose", None)
            if callable(aclose_fn):
                with suppress(Exception):
                    await _maybe_await(aclose_fn())
            else:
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


async def arun_idempotency_probe(
    client: AsyncReinwrightAPIClient | Any,
    method: str,
    path: str,
    *,
    concurrency: int = 5,
    json_body: Any = None,
    headers: Mapping[str, str] | None = None,
    idempotency_key: str | None = None,
    id_json_path: str | None = "id",
    state_check: Callable[[], Any] | None = None,
    allowed_statuses: set[int] | None = None,
) -> IdempotencyReport:
    """Fire *concurrency* simultaneous identical async requests using ``asyncio.Barrier``.

    Synchronizes concurrent tasks via Python 3.11+'s :class:`asyncio.Barrier` and
    :func:`asyncio.gather` so all requests strike the endpoint simultaneously,
    marking emitted network records with ``is_negative_probe=True``.
    """
    if concurrency < 1:
        raise ValueError("concurrency must be >= 1")

    upper_method = method.upper()
    req_headers = _merge_headers(
        headers,
        {"Idempotency-Key": idempotency_key} if idempotency_key is not None else None,
    )

    astart_fn = getattr(client, "astart", None)
    if callable(astart_fn):
        await _maybe_await(astart_fn())

    barrier = asyncio.Barrier(concurrency)
    start = time.perf_counter()

    has_probe_depth = hasattr(client, "_negative_probe_depth")
    if has_probe_depth:
        client._negative_probe_depth += 1

    use_isolated_sync = (
        isinstance(client, ReinwrightAPIClient)
        and type(client).request is ReinwrightAPIClient.request
        and hasattr(client, "_clone_isolated_client")
    )
    isolated_sync_clients: list[ReinwrightAPIClient] = []
    if use_isolated_sync and isinstance(client, ReinwrightAPIClient):
        isolated_sync_clients = [
            client._clone_isolated_client(inherit_cookies=True)
            for _ in range(concurrency)
        ]
        for wc in isolated_sync_clients:
            if hasattr(wc, "_negative_probe_depth"):
                wc._negative_probe_depth += 1

    try:
        async def _worker(idx: int) -> tuple[int | None, str | None, str | None]:
            target_client: Any = isolated_sync_clients[idx] if use_isolated_sync else client
            try:
                await asyncio.wait_for(barrier.wait(), timeout=30.0)
            except (asyncio.BrokenBarrierError, TimeoutError) as exc:
                return None, None, f"{type(exc).__name__}: {exc}"

            try:
                req_fn = target_client.request
                if inspect.iscoroutinefunction(req_fn) or isinstance(
                    target_client, AsyncReinwrightAPIClient
                ):
                    response = await _maybe_await(
                        req_fn(
                            upper_method,
                            path,
                            headers=dict(req_headers) if req_headers else None,
                            json=json_body,
                        )
                    )
                else:
                    raw_resp = await asyncio.to_thread(
                        req_fn,
                        upper_method,
                        path,
                        headers=dict(req_headers) if req_headers else None,
                        json=json_body,
                    )
                    response = await _maybe_await(raw_resp)
            except Exception as exc:
                return None, None, f"{type(exc).__name__}: {redact_text(str(exc))}"

            rec = getattr(response, "record", None)
            if isinstance(rec, NetworkRecord):
                rec.is_negative_probe = True

            extracted_id: str | None = None
            if id_json_path and 200 <= response.status_code < 300:
                extracted_id = extract_id_by_path(response.body, id_json_path)

            return response.status_code, extracted_id, None

        outcomes = await asyncio.gather(*(_worker(idx) for idx in range(concurrency)))
    finally:
        if has_probe_depth:
            client._negative_probe_depth = max(0, client._negative_probe_depth - 1)
        for wc in isolated_sync_clients:
            if hasattr(wc, "_negative_probe_depth"):
                wc._negative_probe_depth = max(0, wc._negative_probe_depth - 1)
            with suppress(Exception):
                wc.close()

    state_check_passed: bool | None = None
    if state_check is not None:
        state_check_passed = bool(await _maybe_await(state_check()))

    duration_ms = max(0.0, (time.perf_counter() - start) * 1000.0)
    return _build_idempotency_report(
        upper_method=upper_method,
        path=path,
        concurrency=concurrency,
        idempotency_key=idempotency_key,
        id_json_path=id_json_path,
        outcomes=outcomes,
        state_check=state_check,
        state_check_passed=state_check_passed,
        allowed_statuses=allowed_statuses,
        duration_ms=duration_ms,
    )


__all__ = [
    "arun_auth_matrix",
    "arun_idempotency_probe",
    "extract_id_by_path",
    "run_auth_matrix",
    "run_idempotency_probe",
]
