"""Deterministic OWASP API security probes (BOLA/IDOR auth matrix & concurrent idempotency).

Executes purely deterministic HTTP probes ($0.00, 0 LLM calls) against live or
in-process ``ReinwrightAPIClient`` / ``AsyncReinwrightAPIClient`` targets,
emitting redacted findings compatible with Reinwright's SARIF 2.1.0 pipeline.
"""

from __future__ import annotations

import asyncio
import copy
import inspect
import json
import threading
import time
from collections.abc import Callable, Generator, Iterator, Mapping, Sequence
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
    return (await value) if inspect.isawaitable(value) else value


def _run_gen_sync(gen: Generator[Any, Any, Any], dispatch: Callable[[Any], Any]) -> Any:
    try:
        effect = next(gen)
    except StopIteration as stop:
        return stop.value
    while True:
        try:
            result = dispatch(effect)
        except BaseException as exc:
            try:
                effect = gen.throw(exc)
            except StopIteration as stop:
                return stop.value
        else:
            try:
                effect = gen.send(result)
            except StopIteration as stop:
                return stop.value


async def _run_gen_async(gen: Generator[Any, Any, Any], adispatch: Callable[[Any], Any]) -> Any:
    try:
        effect = next(gen)
    except StopIteration as stop:
        return stop.value
    while True:
        try:
            result = await adispatch(effect)
        except BaseException as exc:
            try:
                effect = gen.throw(exc)
            except StopIteration as stop:
                return stop.value
        else:
            try:
                effect = gen.send(result)
            except StopIteration as stop:
                return stop.value


def extract_id_by_path(payload: Any, path: str) -> str | None:
    """Extract a scalar identifier string from *payload* via dot/index *path*."""
    if payload is None or not path:
        return None
    resolved = _resolve_json_path(payload, path)
    if (
        resolved is _MISSING
        or resolved is None
        or isinstance(resolved, (dict, list, tuple, set, frozenset))
    ):
        return None
    return str(resolved)


def _merge_headers(
    base: Mapping[str, str] | None, override: Mapping[str, str] | None
) -> dict[str, str]:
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
    return scrub_secret_values(text, secret_values)


@contextmanager
def _scoped_client_headers(
    client: Any,
    *,
    strip_default_auth: bool,
    extra_secret_names: frozenset[str],
    isolate_cookies: bool = True,
    acquire_lock: bool = True,
) -> Iterator[None]:
    """Temporarily scope client auth headers, cookies, redaction keys, and negative-probe flag."""
    lock = getattr(client, "_lock", None) if acquire_lock else None
    with lock if lock is not None else nullcontext():
        has_secret_attr = hasattr(client, "_secret_header_names")
        original_secret_names: frozenset[str] = (
            getattr(client, "_secret_header_names", frozenset()) if has_secret_attr else frozenset()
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
                k
                for k in list(raw_client_headers.keys())
                if _is_sensitive_header_name(k, combined_secrets)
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


def _count_positional_params(fn: Callable[..., Any]) -> tuple[int, bool] | None:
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


def _call_client_factory_raw(
    factory: Callable[..., Any], role_name: str, role_headers: Mapping[str, str]
) -> tuple[Any, bool]:
    sig_info = _count_positional_params(factory)
    positional_count, has_var_positional = sig_info if sig_info is not None else (0, False)
    if has_var_positional or positional_count >= 2:
        return factory(role_name, role_headers), True
    if positional_count == 1:
        return factory(role_name), True
    return factory(), False


def _resolve_mapping_predicate(
    mapping: Mapping[Any, Any], *, case: AuthMatrixCase, case_name: str, role: str
) -> Callable[..., Any] | None:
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
    case: AuthMatrixCase, *, case_name: str, role: str, body_predicate: Any
) -> list[tuple[Callable[..., Any], bool]]:
    predicates: list[tuple[Callable[..., Any], bool]] = []
    for source in (getattr(case, "body_predicate", None), body_predicate):
        if callable(source):
            predicates.append((source, False))
        elif isinstance(source, Mapping):
            matched = _resolve_mapping_predicate(source, case=case, case_name=case_name, role=role)
            if matched is not None:
                predicates.append((matched, True))
    return predicates


def _call_body_predicate_raw(
    predicate: Callable[..., Any],
    *,
    case: AuthMatrixCase,
    role: str,
    response: Any,
    from_mapping: bool,
) -> Any:
    sig_info = _count_positional_params(predicate)
    if sig_info is None or sig_info[1]:
        return predicate(response) if from_mapping else predicate(case, role, response)
    if sig_info[0] == 1:
        return predicate(response)
    if sig_info[0] == 2:
        return predicate(role, response)
    return predicate(case, role, response)


def _normalize_predicate_outcome(outcome: Any) -> tuple[bool, str]:
    if isinstance(outcome, tuple) and len(outcome) == 2:
        return bool(outcome[0]), str(outcome[1])
    return bool(outcome), ""


def _gen_auth_matrix(
    client_factory_or_client: Any,
    *,
    roles: Mapping[str, Mapping[str, str]],
    cases: Sequence[AuthMatrixCase],
    body_predicate: Any,
    sync_mode: bool,
) -> Generator[Any, Any, AuthMatrixReport]:
    start = time.perf_counter()
    all_role_header_keys: frozenset[str] = frozenset(
        k.lower() for hdrs in roles.values() for k in hdrs
    )
    all_secret_values: list[str] = sorted(
        {val for hdrs in roles.values() for val in hdrs.values() if val}, key=len, reverse=True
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

                if is_factory:
                    if role not in role_clients:
                        created_client, role_aware = yield (
                            "factory",
                            client_factory_or_client,
                            role,
                            role_headers,
                        )
                        created_clients.append(created_client)
                        role_clients[role] = (created_client, role_aware)
                        client_id_roles.setdefault(id(created_client), set()).add(role)
                    client, role_aware = role_clients[role]
                    isolate_cookies = (not role_aware) or len(
                        client_id_roles.get(id(client), set())
                    ) > 1
                else:
                    if sync_mode and not isinstance(client_factory_or_client, ReinwrightAPIClient):
                        raise TypeError(
                            "client_factory_or_client must be a ReinwrightAPIClient or callable factory."
                        )
                    if not sync_mode and not callable(
                        getattr(client_factory_or_client, "request", None)
                    ):
                        raise TypeError(
                            "client_factory_or_client must be an AsyncReinwrightAPIClient, "
                            "an API client exposing .request(), or a callable factory."
                        )
                    client, role_aware, isolate_cookies = client_factory_or_client, False, True

                actual_status: int | None = None
                passed = False
                predicate_failure_detail: str | None = None
                redacted_req_headers = redact_headers(
                    merged_headers, extra_secret_names=all_role_header_keys
                )

                with _scoped_client_headers(
                    client,
                    strip_default_auth=not role_aware,
                    extra_secret_names=all_role_header_keys,
                    isolate_cookies=isolate_cookies,
                    acquire_lock=sync_mode,
                ):
                    try:
                        response = yield (
                            "request",
                            client,
                            method,
                            case.path,
                            case.params or None,
                            merged_headers or None,
                            case.json_body,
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
                            rec.request_headers
                            if isinstance(rec, NetworkRecord) and rec.request_headers
                            else merged_headers
                        )
                        redacted_req_headers = redact_headers(
                            recorded_headers, extra_secret_names=all_role_header_keys
                        )
                        if passed:
                            predicates = _resolve_body_predicates(
                                case, case_name=case_name, role=role, body_predicate=body_predicate
                            )
                            for pred_fn, from_mapping in predicates:
                                pred_ok, pred_reason = yield (
                                    "predicate",
                                    pred_fn,
                                    case,
                                    role,
                                    response,
                                    from_mapping,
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
                                        f"on {method} {safe_case_path} (status {actual_status}): {safe_reason}."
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
                                f"{safe_case_path}: expected status in {expected_sorted}, got {actual_status}."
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
            if id(created_client) in closed_ids:
                continue
            closed_ids.add(id(created_client))
            yield ("close", created_client)

    duration_ms = max(0.0, (time.perf_counter() - start) * 1000.0)
    total_checks, failed_checks = len(results), len(violations)
    return AuthMatrixReport(
        total_checks=total_checks,
        passed_checks=total_checks - failed_checks,
        failed_checks=failed_checks,
        passed=(failed_checks == 0),
        results=results,
        violations=violations,
        security_findings=security_findings,
        duration_ms=duration_ms,
    )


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
    """Execute a deterministic OWASP API #1 (BOLA/IDOR) authorization matrix probe."""

    def _dispatch(effect: tuple[Any, ...]) -> Any:
        kind = effect[0]
        if kind == "factory":
            return _call_client_factory_raw(effect[1], effect[2], effect[3])
        if kind == "request":
            _, client, method, path, params, headers, json_body = effect
            return client.request(method, path, params=params, headers=headers, json=json_body)
        if kind == "predicate":
            _, pred_fn, case, role, response, from_mapping = effect
            return _normalize_predicate_outcome(
                _call_body_predicate_raw(
                    pred_fn, case=case, role=role, response=response, from_mapping=from_mapping
                )
            )
        if kind == "close":
            if callable(close_fn := getattr(effect[1], "close", None)):
                with suppress(Exception):
                    close_fn()
            return None
        raise AssertionError(f"Unknown auth matrix effect: {kind!r}")  # pragma: no cover

    return _run_gen_sync(
        _gen_auth_matrix(
            client_factory_or_client,
            roles=roles,
            cases=cases,
            body_predicate=body_predicate,
            sync_mode=True,
        ),
        _dispatch,
    )


async def arun_auth_matrix(
    client_factory_or_client: AsyncReinwrightAPIClient | Callable[..., Any] | Any,
    *,
    roles: Mapping[str, Mapping[str, str]],
    cases: Sequence[AuthMatrixCase],
    body_predicate: (
        Callable[..., Any]
        | Mapping[Any, Callable[..., Any] | Mapping[str, Callable[..., Any]]]
        | None
    ) = None,
) -> AuthMatrixReport:
    """Asynchronously execute a deterministic OWASP API #1 (BOLA/IDOR) auth matrix probe."""

    async def _adispatch(effect: tuple[Any, ...]) -> Any:
        kind = effect[0]
        if kind == "factory":
            raw_client, role_aware = _call_client_factory_raw(effect[1], effect[2], effect[3])
            return await _maybe_await(raw_client), role_aware
        if kind == "request":
            _, client, method, path, params, headers, json_body = effect
            req_fn = client.request
            if inspect.iscoroutinefunction(req_fn) or isinstance(client, AsyncReinwrightAPIClient):
                return await req_fn(method, path, params=params, headers=headers, json=json_body)
            raw_resp = await asyncio.to_thread(
                req_fn, method, path, params=params, headers=headers, json=json_body
            )
            return await _maybe_await(raw_resp)
        if kind == "predicate":
            _, pred_fn, case, role, response, from_mapping = effect
            raw = _call_body_predicate_raw(
                pred_fn, case=case, role=role, response=response, from_mapping=from_mapping
            )
            return _normalize_predicate_outcome(await _maybe_await(raw))
        if kind == "close":
            if callable(aclose_fn := getattr(effect[1], "aclose", None)):
                with suppress(Exception):
                    await _maybe_await(aclose_fn())
            elif callable(close_fn := getattr(effect[1], "close", None)):
                with suppress(Exception):
                    close_fn()
            return None
        raise AssertionError(f"Unknown async auth matrix effect: {kind!r}")  # pragma: no cover

    return await _run_gen_async(
        _gen_auth_matrix(
            client_factory_or_client,
            roles=roles,
            cases=cases,
            body_predicate=body_predicate,
            sync_mode=False,
        ),
        _adispatch,
    )


def _extract_idempotency_outcome(
    response: Any, id_json_path: str | None
) -> tuple[int, str | None, None]:
    rec = getattr(response, "record", None)
    if isinstance(rec, NetworkRecord):
        rec.is_negative_probe = True
    extracted_id = (
        extract_id_by_path(response.body, id_json_path)
        if (id_json_path and 200 <= response.status_code < 300)
        else None
    )
    return response.status_code, extracted_id, None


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
    statuses: list[int | None] = [s for s, _, _ in outcomes]
    errors: list[str] = [redact_text(err) for _, _, err in outcomes if err is not None]
    unique_ids = sorted({eid for _, eid, _ in outcomes if eid is not None})
    success_count = sum(1 for s in statuses if s is not None and 200 <= s < 300)
    conflict_or_error_count = sum(1 for s in statuses if s is None or s >= 400)
    duplicate_ids_detected = len(unique_ids) > 1
    disallowed = (
        [s for s in statuses if s is None or s not in allowed_statuses]
        if allowed_statuses is not None
        else []
    )

    failure_reasons: list[str] = []
    if any(s is None for s in statuses):
        failure_reasons.append(
            f"Transport or worker errors observed ({len(errors)}): {errors[0]}"
            if errors
            else "Transport errors observed during concurrent probe."
        )
    if any(s is not None and s >= 500 for s in statuses):
        failure_reasons.append(
            f"5xx server errors observed: {[s for s in statuses if s is not None and s >= 500]}"
        )
    if duplicate_ids_detected:
        failure_reasons.append(
            f"Duplicate resource IDs created across {concurrency} concurrent requests: {unique_ids}"
        )
    if success_count > 1 and not unique_ids and (bool(id_json_path) or state_check is None):
        if id_json_path:
            failure_reasons.append(
                f"Idempotency could not be verified: {success_count} concurrent 2xx responses "
                f"succeeded but no resource IDs were extracted via id_json_path={id_json_path!r} (unique_ids is empty)"
            )
        else:
            failure_reasons.append(
                f"Idempotency could not be verified: {success_count} concurrent 2xx responses "
                "succeeded with no id_json_path and no state_check configured"
            )
    if state_check_passed is False:
        failure_reasons.append("Post-probe state_check returned False.")
    if disallowed and allowed_statuses is not None:
        failure_reasons.append(
            f"Disallowed HTTP statuses {disallowed} (allowed: {sorted(allowed_statuses)})."
        )

    safe_path = redact_text(redact_url(path))
    passed = not failure_reasons
    message = (
        f"Idempotency probe passed for {upper_method} {safe_path} (concurrency={concurrency}, statuses={statuses}, unique_ids={unique_ids})."
        if passed
        else f"Idempotency probe failed for {upper_method} {safe_path}: "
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


def _prepare_isolated_sync_workers(client: Any, concurrency: int) -> list[ReinwrightAPIClient]:
    if not (
        isinstance(client, ReinwrightAPIClient)
        and type(client).request is ReinwrightAPIClient.request
        and hasattr(client, "_clone_isolated_client")
    ):
        return []
    workers = [client._clone_isolated_client(inherit_cookies=True) for _ in range(concurrency)]
    for wc in workers:
        if hasattr(wc, "_negative_probe_depth"):
            wc._negative_probe_depth += 1
    return workers


def _cleanup_isolated_sync_workers(workers: Sequence[ReinwrightAPIClient]) -> None:
    for wc in workers:
        if hasattr(wc, "_negative_probe_depth"):
            wc._negative_probe_depth = max(0, wc._negative_probe_depth - 1)
        with suppress(Exception):
            wc.close()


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
    """Fire *concurrency* simultaneous identical requests to detect race/idempotency bugs."""
    if concurrency < 1:
        raise ValueError("concurrency must be >= 1")
    upper_method = method.upper()
    req_headers = _merge_headers(
        headers, {"Idempotency-Key": idempotency_key} if idempotency_key is not None else None
    )
    barrier = threading.Barrier(concurrency)
    start = time.perf_counter()
    worker_clients: list[ReinwrightAPIClient] = []
    has_probe_depth = hasattr(client, "_negative_probe_depth")
    if has_probe_depth:
        client._negative_probe_depth += 1
    try:
        worker_clients = _prepare_isolated_sync_workers(client, concurrency)

        def _worker(idx: int) -> tuple[int | None, str | None, str | None]:
            target_client = worker_clients[idx] if worker_clients else client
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
            return _extract_idempotency_outcome(response, id_json_path)

        with ThreadPoolExecutor(max_workers=concurrency) as executor:
            outcomes = [
                f.result() for f in [executor.submit(_worker, i) for i in range(concurrency)]
            ]
    finally:
        if has_probe_depth:
            client._negative_probe_depth = max(0, client._negative_probe_depth - 1)
        _cleanup_isolated_sync_workers(worker_clients)

    return _build_idempotency_report(
        upper_method=upper_method,
        path=path,
        concurrency=concurrency,
        idempotency_key=idempotency_key,
        id_json_path=id_json_path,
        outcomes=outcomes,
        state_check=state_check,
        state_check_passed=bool(state_check()) if state_check is not None else None,
        allowed_statuses=allowed_statuses,
        duration_ms=max(0.0, (time.perf_counter() - start) * 1000.0),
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
    """Fire *concurrency* simultaneous identical async requests using ``asyncio.Barrier``."""
    if concurrency < 1:
        raise ValueError("concurrency must be >= 1")
    upper_method = method.upper()
    req_headers = _merge_headers(
        headers, {"Idempotency-Key": idempotency_key} if idempotency_key is not None else None
    )
    if callable(astart_fn := getattr(client, "astart", None)):
        await _maybe_await(astart_fn())
    barrier = asyncio.Barrier(concurrency)
    start = time.perf_counter()
    has_probe_depth = hasattr(client, "_negative_probe_depth")
    if has_probe_depth:
        client._negative_probe_depth += 1
    isolated_sync: list[Any] = []
    try:
        isolated_sync = _prepare_isolated_sync_workers(client, concurrency)

        async def _worker(idx: int) -> tuple[int | None, str | None, str | None]:
            target_client: Any = isolated_sync[idx] if isolated_sync else client
            try:
                await asyncio.wait_for(barrier.wait(), timeout=30.0)
            except (asyncio.BrokenBarrierError, TimeoutError) as exc:
                return None, None, f"{type(exc).__name__}: {exc}"
            try:
                req_fn = target_client.request
                hdrs = dict(req_headers) if req_headers else None
                if inspect.iscoroutinefunction(req_fn) or isinstance(
                    target_client, AsyncReinwrightAPIClient
                ):
                    response = await _maybe_await(
                        req_fn(upper_method, path, headers=hdrs, json=json_body)
                    )
                else:
                    response = await _maybe_await(
                        await asyncio.to_thread(
                            req_fn, upper_method, path, headers=hdrs, json=json_body
                        )
                    )
            except Exception as exc:
                return None, None, f"{type(exc).__name__}: {redact_text(str(exc))}"
            return _extract_idempotency_outcome(response, id_json_path)

        outcomes = await asyncio.gather(*(_worker(idx) for idx in range(concurrency)))
    finally:
        if has_probe_depth:
            client._negative_probe_depth = max(0, client._negative_probe_depth - 1)
        _cleanup_isolated_sync_workers(isolated_sync)

    state_check_passed = (
        bool(await _maybe_await(state_check())) if state_check is not None else None
    )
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
        duration_ms=max(0.0, (time.perf_counter() - start) * 1000.0),
    )


__all__ = [
    "arun_auth_matrix",
    "arun_idempotency_probe",
    "extract_id_by_path",
    "run_auth_matrix",
    "run_idempotency_probe",
]
