"""Offline tests for UpstreamMockServer deterministic chaos profiles."""

from __future__ import annotations

import json
import time

import httpx
import pytest
from pydantic import ValidationError

from reinwright.harness.upstream_mock import (
    UpstreamChaosProfile,
    UpstreamMockServer,
    UpstreamRequest,
)


def test_ok_profile_routes_headers_wildcards_and_404() -> None:
    """Registered GET/POST/glob/wildcard routes succeed cleanly and unknown paths 404."""
    with UpstreamMockServer(profile="ok") as up:
        (
            up.route(
                "GET",
                "/v1/items",
                json_body={"items": [1, 2, 3]},
                headers={"X-Upstream": "mock-a"},
            )
            .route(
                "POST",
                "/v1/orders",
                status=201,
                json_body={"order_id": "ord-123"},
                headers={"X-Created-By": "upstream"},
            )
            .route("GET", "/v1/items/*", body="item-detail", headers={"X-Match": "glob"})
            .route("*", "/v1/any", json_body={"wildcard": True})
        )

        assert up.host == "127.0.0.1"
        assert up.port > 0
        assert up.url == f"http://127.0.0.1:{up.port}"
        assert up.url_for("/v1/items") == f"{up.url}/v1/items"
        assert up.url_for("v1/items") == f"{up.url}/v1/items"
        assert up.url_for("") == up.url

        with httpx.Client(timeout=2.0) as client:
            r_get = client.get(up.url_for("/v1/items?limit=3"))
            assert r_get.status_code == 200
            assert r_get.json() == {"items": [1, 2, 3]}
            assert r_get.headers["x-upstream"] == "mock-a"

            r_post = client.post(up.url_for("/v1/orders"), json={"sku": "abc", "qty": 2})
            assert r_post.status_code == 201
            assert r_post.json() == {"order_id": "ord-123"}
            assert r_post.headers["x-created-by"] == "upstream"

            r_glob = client.get(up.url_for("/v1/items/42"))
            assert r_glob.status_code == 200
            assert r_glob.text == "item-detail"
            assert r_glob.headers["x-match"] == "glob"

            r_any = client.delete(up.url_for("/v1/any"))
            assert r_any.status_code == 200
            assert r_any.json() == {"wildcard": True}

            r_missing = client.get(up.url_for("/v1/does-not-exist"))
            assert r_missing.status_code == 404
            assert r_missing.json() == {"error": "not_found", "path": "/v1/does-not-exist"}

        assert up.total_requests == 5
        assert up.faults_injected == 0
        assert up.succeeded_requests == 5

        recorded = up.requests
        assert len(recorded) == 5
        assert recorded[0].method == "GET"
        assert recorded[0].path == "/v1/items"
        assert recorded[0].query == "limit=3"
        assert recorded[0].response_status == 200
        assert recorded[0].fault_injected is None

        assert recorded[1].method == "POST"
        assert recorded[1].body == {"sku": "abc", "qty": 2}
        assert recorded[1].response_status == 201

        assert recorded[4].response_status == 404

        # Shallow copy check: mutating returned list does not alter server state.
        recorded.clear()
        assert up.total_requests == 5

        up.clear()
        assert up.total_requests == 0
        assert up.requests == []


def test_flaky_503_determinism_and_counters() -> None:
    """Two servers with the same seed and failure_rate emit identical 200/503 sequences."""

    def _run_sequence(seed: int, count: int = 20) -> tuple[list[int], int, int, int]:
        statuses: list[int] = []
        with UpstreamMockServer(profile="flaky_503", seed=seed, failure_rate=0.5) as up:
            up.route("GET", "/v1/health", json_body={"ok": True})
            with httpx.Client(timeout=2.0) as client:
                for _ in range(count):
                    resp = client.get(up.url_for("/v1/health"))
                    statuses.append(resp.status_code)
                    if resp.status_code == 503:
                        assert resp.json() == {
                            "error": "upstream_unavailable",
                            "fault": "flaky_503",
                        }
                    else:
                        assert resp.status_code == 200
                        assert resp.json() == {"ok": True}
            return statuses, up.total_requests, up.faults_injected, up.succeeded_requests

    seq_a, total_a, faults_a, ok_a = _run_sequence(seed=42)
    seq_b, total_b, faults_b, ok_b = _run_sequence(seed=42)

    assert seq_a == seq_b
    assert 200 in seq_a
    assert 503 in seq_a
    assert total_a == 20
    assert total_a == faults_a + ok_a
    assert faults_a == seq_a.count(503)
    assert ok_a == seq_a.count(200)
    assert (total_a, faults_a, ok_a) == (total_b, faults_b, ok_b)


def test_flaky_503_custom_status_code() -> None:
    """flaky_503 respects a custom status_code when injecting faults."""
    with UpstreamMockServer(
        profile="flaky_503", seed=7, failure_rate=1.0, status_code=502
    ) as up:
        up.route("GET", "/v1/pay", json_body={"ok": True})
        with httpx.Client(timeout=2.0) as client:
            resp = client.get(up.url_for("/v1/pay"))
        assert resp.status_code == 502
        assert resp.json() == {"error": "upstream_unavailable", "fault": "flaky_503"}
        assert up.faults_injected == 1
        assert up.requests[0].response_status == 502
        assert up.requests[0].fault_injected == "flaky_503"


def test_timeout_profile_triggers_read_timeout_and_succeeds_when_patient() -> None:
    """timeout profile delays responses so tight clients hit ReadTimeout and patient clients succeed."""
    with UpstreamMockServer(profile="timeout", delay_ms=150) as up:
        up.route("GET", "/v1/slow", json_body={"status": "slow-ok"})

        with (
            httpx.Client(timeout=0.05) as impatient_client,
            pytest.raises(httpx.ReadTimeout),
        ):
            impatient_client.get(up.url_for("/v1/slow"))

        start = time.perf_counter()
        with httpx.Client(timeout=2.0) as patient_client:
            resp = patient_client.get(up.url_for("/v1/slow"))
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        assert resp.status_code == 200
        assert resp.json() == {"status": "slow-ok"}
        assert elapsed_ms >= 120.0
        assert up.total_requests == 2
        assert up.faults_injected == 2
        assert up.succeeded_requests == 0
        assert all(req.fault_injected == "timeout" for req in up.requests)
        assert all(req.delay_ms == 150.0 for req in up.requests)


def test_jitter_profile_determinism_and_bounds() -> None:
    """jitter profile produces deterministic per-request delays bounded in [min_ms, max_ms]."""

    def _collect_jitter_delays(seed: int) -> list[float]:
        with UpstreamMockServer(profile="jitter", seed=seed, min_ms=10, max_ms=40) as up:
            up.route("GET", "/v1/data", json_body={"ok": True})
            with httpx.Client(timeout=2.0) as client:
                for _ in range(6):
                    resp = client.get(up.url_for("/v1/data"))
                    assert resp.status_code == 200
            assert up.total_requests == 6
            assert up.faults_injected == 6
            assert all(req.fault_injected == "jitter" for req in up.requests)
            return [req.delay_ms for req in up.requests]

    delays_a = _collect_jitter_delays(seed=42)
    delays_b = _collect_jitter_delays(seed=42)

    assert delays_a == delays_b
    assert len(set(delays_a)) > 1
    assert all(10.0 <= d <= 40.0 for d in delays_a)


def test_malformed_json_profile() -> None:
    """malformed_json returns HTTP 200 application/json with truncated invalid JSON."""
    with UpstreamMockServer(profile="malformed_json") as up:
        up.route("GET", "/v1/profile", json_body={"valid": True})
        with httpx.Client(timeout=2.0) as client:
            resp = client.get(up.url_for("/v1/profile"))

        assert resp.status_code == 200
        assert "application/json" in resp.headers["content-type"]
        assert resp.text == '{"broken": [1, 2'
        with pytest.raises((ValueError, json.JSONDecodeError)):
            resp.json()

        assert up.total_requests == 1
        assert up.faults_injected == 1
        assert up.succeeded_requests == 0
        assert up.requests[0].fault_injected == "malformed_json"
        assert up.requests[0].response_status == 200


def test_rate_limit_429_profile() -> None:
    """rate_limit_429 returns HTTP 429 with Retry-After header and JSON body."""
    with UpstreamMockServer(profile="rate_limit_429", retry_after_s=3) as up:
        up.route("POST", "/v1/charge", json_body={"charged": True})
        with httpx.Client(timeout=2.0) as client:
            resp = client.post(up.url_for("/v1/charge"), json={"amount": 100})

        assert resp.status_code == 429
        assert resp.headers["retry-after"] == "3"
        assert resp.json() == {"error": "rate_limited", "retry_after": 3}
        assert up.total_requests == 1
        assert up.faults_injected == 1
        assert up.succeeded_requests == 0
        assert up.requests[0].fault_injected == "rate_limit_429"
        assert up.requests[0].response_status == 429


def test_sensitive_headers_are_redacted() -> None:
    """Auth, API key, cookie, token, secret, and signature headers are redacted."""
    secret_values = [
        "Bearer super-secret",
        "sk-secret-123",
        "session=top-secret-cookie",
        "Basic c2VjcmV0OnBhc3M=",
        "tok-internal-999",
        "sha256=deadbeefsignature",
    ]
    with UpstreamMockServer(profile="ok") as up:
        up.route("GET", "/v1/me", json_body={"user": "alice"})
        with httpx.Client(timeout=2.0) as client:
            resp = client.get(
                up.url_for("/v1/me"),
                headers={
                    "Authorization": secret_values[0],
                    "X-API-Key": secret_values[1],
                    "Cookie": secret_values[2],
                    "Proxy-Authorization": secret_values[3],
                    "X-Custom-Token": secret_values[4],
                    "X-Webhook-Signature": secret_values[5],
                    "X-Trace-Id": "trace-ok-123",
                },
            )
            assert resp.status_code == 200

        assert len(up.requests) == 1
        recorded = up.requests[0]
        assert recorded.headers["authorization"] == "[REDACTED]"
        assert recorded.headers["x-api-key"] == "[REDACTED]"
        assert recorded.headers["cookie"] == "[REDACTED]"
        assert recorded.headers["proxy-authorization"] == "[REDACTED]"
        assert recorded.headers["x-custom-token"] == "[REDACTED]"
        assert recorded.headers["x-webhook-signature"] == "[REDACTED]"
        assert recorded.headers["x-trace-id"] == "trace-ok-123"

        serialized = json.dumps([r.model_dump(mode="json") for r in up.requests])
        for secret in secret_values:
            assert secret not in serialized


def test_safe_shutdown_after_exception_in_context_manager() -> None:
    """Exiting the context manager on an exception still stops the server and thread cleanly."""
    up = UpstreamMockServer(profile="ok")
    up.route("GET", "/v1/ping", json_body={"pong": True})
    thread_ref = None
    bound_url = ""

    with pytest.raises(RuntimeError, match="boom"), up:
        thread_ref = up._thread
        bound_url = up.url_for("/v1/ping")
        assert thread_ref is not None
        assert thread_ref.is_alive()
        with httpx.Client(timeout=2.0) as client:
            assert client.get(bound_url).status_code == 200
        raise RuntimeError("boom")

    assert thread_ref is not None
    assert not thread_ref.is_alive()
    assert up._server is None
    assert up._thread is None

    with (
        httpx.Client(timeout=0.5) as client,
        pytest.raises((httpx.ConnectError, httpx.ConnectTimeout)),
    ):
        client.get(bound_url)


def test_validation_and_model_constraints() -> None:
    """Constructor arguments, route arguments, and UpstreamRequest forbid invalid values."""
    bad_profile: UpstreamChaosProfile = "invalid_profile"  # type: ignore[assignment]
    with pytest.raises(ValueError, match="Unknown upstream chaos profile"):
        UpstreamMockServer(profile=bad_profile)

    with pytest.raises(ValueError, match="failure_rate"):
        UpstreamMockServer(profile="flaky_503", failure_rate=-0.1)
    with pytest.raises(ValueError, match="failure_rate"):
        UpstreamMockServer(profile="flaky_503", failure_rate=1.1)
    with pytest.raises(ValueError, match="failure_rate"):
        UpstreamMockServer(profile="flaky_503", failure_rate=float("nan"))

    with pytest.raises(ValueError, match="delay_ms"):
        UpstreamMockServer(profile="timeout", delay_ms=-1)
    with pytest.raises(ValueError, match="min_ms"):
        UpstreamMockServer(profile="jitter", min_ms=-5)
    with pytest.raises(ValueError, match="max_ms"):
        UpstreamMockServer(profile="jitter", min_ms=100, max_ms=50)
    with pytest.raises(ValueError, match="retry_after_s"):
        UpstreamMockServer(profile="rate_limit_429", retry_after_s=-1)

    up = UpstreamMockServer(profile="ok")
    with pytest.raises(ValueError, match="at most one"):
        up.route("GET", "/dup", json_body={"a": 1}, body="raw")

    with pytest.raises(ValidationError):
        UpstreamRequest(method="GET", path="/x", unexpected_field=123)  # type: ignore[call-arg]
