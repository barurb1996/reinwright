"""100% offline P0 security & concurrency tests for `reinwright.api` (v1.6.1).

Covers:
- Deep secret redaction (URL userinfo, sensitive query params, recursive JSON/form
  request & response bodies, failure_text scrubbing, expanded sensitive headers)
  while preserving live wire requests and unredacted `APIResponse.body`.
- Multiple `Set-Cookie` header preservation (RFC 9110 safe, including `Expires` commas).
- `run_auth_matrix()` cookie-jar isolation, restoration, and `client_factory` cleanup.
- Thread-safety of `ReinwrightAPIClient` and cookie/state isolation in
  `run_idempotency_probe(concurrency=16)`.
"""

from __future__ import annotations

import itertools
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx
import pytest

from reinwright.api.client import (
    ReinwrightAPIClient,
    bearer_auth,
    redact_body,
    redact_headers,
    redact_text,
    redact_url,
)
from reinwright.api.security_probes import run_auth_matrix, run_idempotency_probe
from reinwright.types import AuthMatrixCase, NetworkRecord


def test_redact_url_query_params_and_userinfo_preserves_wire_and_benign_params() -> None:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={"ok": True})

    sensitive_params = {
        "api_key": "sk-secret-1",
        "APIKEY": "ak-secret-2",
        "token": "tok-secret-3",
        "access_token": "at-secret-4",
        "refresh_token": "rt-secret-5",
        "id_token": "it-secret-6",
        "secret": "sec-secret-7",
        "client_secret": "cs-secret-8",
        "password": "pw-secret-9",
        "passwd": "pw-secret-10",
        "key": "k-secret-11",
        "auth": "a-secret-12",
        "sig": "s-secret-13",
        "signature": "sig-secret-14",
    }
    benign_params = {"page": "2", "author": "ada", "keyword": "python", "design": "clean"}
    all_params = {**sensitive_params, **benign_params}

    with ReinwrightAPIClient(
        base_url="https://alice:s3cr3tPass@api.example.test",
        transport=httpx.MockTransport(handler),
    ) as client:
        resp = client.get("/v1/items", params=all_params)
        assert resp.status_code == 200

    assert len(captured) == 1
    wire_url = str(captured[0].url)
    # Wire request must receive real credentials and real query parameters
    assert "alice:s3cr3tPass@" in wire_url
    for k, v in all_params.items():
        assert f"{k}={v}" in wire_url

    rec = client.records[0]
    # Userinfo redacted
    assert "https://[REDACTED]:[REDACTED]@api.example.test/v1/items" in rec.url
    assert "alice" not in rec.url
    assert "s3cr3tPass" not in rec.url

    # Sensitive query params redacted, benign query params preserved
    for k, v in sensitive_params.items():
        assert f"{k}=[REDACTED]" in rec.url
        assert v not in rec.url
        assert v not in rec.model_dump_json()

    for k, v in benign_params.items():
        assert f"{k}={v}" in rec.url

    # Direct helper checks: username-only userinfo and IPv6 host
    assert redact_url("https://raw-token@api.example.test/v1?page=1") == (
        "https://[REDACTED]@api.example.test/v1?page=1"
    )
    assert redact_url("https://user:pass@[::1]:8443/v1?sig=deadbeef&page=3") == (
        "https://[REDACTED]:[REDACTED]@[::1]:8443/v1?sig=[REDACTED]&page=3"
    )


def test_recursive_body_redaction_keeps_live_response_body_and_caller_dict_intact() -> None:
    request_payload: dict[str, Any] = {
        "username": "ada",
        "password": "req-password-1",
        "user_password": "req-user-pw-2",
        "passwd": "req-passwd-3",
        "secret": "req-secret-4",
        "client_secret": "req-client-secret-5",
        "nested": {
            "api_key": "req-api-key-6",
            "x_api_key": "req-x-api-key-7",
            "apikey": "req-apikey-8",
            "safe_note": "keep-this",
            "items": [
                {"jwt_token": "req-jwt-9", "label": "first"},
                {"private_key": "req-priv-10", "authorization": "Bearer req-auth-11"},
            ],
        },
    }
    response_payload: dict[str, Any] = {
        "user": {"id": 42, "name": "Ada"},
        "access_token": "resp-access-tok-100",
        "refresh_token": "resp-refresh-tok-200",
        "id_token": "resp-id-tok-300",
        "entries": [{"token": "resp-nested-tok-400", "scope": "read"}],
        "tokens": ["resp-list-tok-500"],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        # Wire request receives unredacted JSON body
        sent = json.loads(request.content.decode("utf-8"))
        assert sent["password"] == "req-password-1"
        assert sent["nested"]["x_api_key"] == "req-x-api-key-7"
        return httpx.Response(200, json=response_payload)

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    ) as client:
        resp = client.post("/auth/login", json=request_payload)

        # Live APIResponse.body and assertions MUST remain unredacted
        resp.expect_status(200)
        resp.expect_json_path("access_token", "resp-access-tok-100")
        resp.expect_json_path("refresh_token", "resp-refresh-tok-200")
        resp.expect_json_path("entries[0].token", "resp-nested-tok-400")
        resp.expect_json_path("tokens[0]", "resp-list-tok-500")
        assert resp.body["id_token"] == "resp-id-tok-300"

    # Caller's original dict was NOT mutated
    assert request_payload["password"] == "req-password-1"
    assert request_payload["nested"]["items"][0]["jwt_token"] == "req-jwt-9"

    rec = client.records[0]
    assert rec.request_body["username"] == "ada"
    assert rec.request_body["password"] == "[REDACTED]"
    assert rec.request_body["user_password"] == "[REDACTED]"
    assert rec.request_body["passwd"] == "[REDACTED]"
    assert rec.request_body["secret"] == "[REDACTED]"
    assert rec.request_body["client_secret"] == "[REDACTED]"
    assert rec.request_body["nested"]["api_key"] == "[REDACTED]"
    assert rec.request_body["nested"]["x_api_key"] == "[REDACTED]"
    assert rec.request_body["nested"]["apikey"] == "[REDACTED]"
    assert rec.request_body["nested"]["safe_note"] == "keep-this"
    assert rec.request_body["nested"]["items"][0] == {"jwt_token": "[REDACTED]", "label": "first"}
    assert rec.request_body["nested"]["items"][1] == {
        "private_key": "[REDACTED]",
        "authorization": "[REDACTED]",
    }

    assert rec.response_body["user"] == {"id": 42, "name": "Ada"}
    assert rec.response_body["access_token"] == "[REDACTED]"
    assert rec.response_body["refresh_token"] == "[REDACTED]"
    assert rec.response_body["id_token"] == "[REDACTED]"
    assert rec.response_body["entries"] == [{"token": "[REDACTED]", "scope": "read"}]
    assert rec.response_body["tokens"] == "[REDACTED]"

    dumped = rec.model_dump_json()
    for secret in (
        "req-password-1",
        "req-user-pw-2",
        "req-passwd-3",
        "req-secret-4",
        "req-client-secret-5",
        "req-api-key-6",
        "req-x-api-key-7",
        "req-apikey-8",
        "req-jwt-9",
        "req-priv-10",
        "req-auth-11",
        "resp-access-tok-100",
        "resp-refresh-tok-200",
        "resp-id-tok-300",
        "resp-nested-tok-400",
        "resp-list-tok-500",
    ):
        assert secret not in dumped


def test_body_redaction_handles_json_strings_and_form_urlencoded() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/form":
            return httpx.Response(
                200,
                text="user=ada&access_token=form-resp-secret&scope=read",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
        return httpx.Response(
            200,
            text='{"user": "ada", "client_secret": "json-str-secret"}',
            headers={"Content-Type": "text/plain"},
        )

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    ) as client:
        form_resp = client.post(
            "/form",
            content="grant_type=client_credentials&client_secret=form-req-secret&username=ada",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        # Live response text/body remains unredacted
        assert "form-resp-secret" in form_resp.body

        json_str_resp = client.post(
            "/raw-json",
            content='{"email": "ada@example.test", "password": "raw-json-password"}',
            headers={"Content-Type": "application/json"},
        )
        assert json_str_resp.body["client_secret"] == "json-str-secret"

    form_rec = client.records[0]
    assert form_rec.request_body == (
        "grant_type=client_credentials&client_secret=[REDACTED]&username=ada"
    )
    assert form_rec.response_body == "user=ada&access_token=[REDACTED]&scope=read"
    assert "form-req-secret" not in form_rec.model_dump_json()
    assert "form-resp-secret" not in form_rec.model_dump_json()

    json_rec = client.records[1]
    assert json_rec.request_body == {"email": "ada@example.test", "password": "[REDACTED]"}
    assert json_rec.response_body == {"user": "ada", "client_secret": "[REDACTED]"}
    assert "raw-json-password" not in json_rec.model_dump_json()
    assert "json-str-secret" not in json_rec.model_dump_json()

    # Direct redact_body on JSON string (stored as str) and form tuple list
    redacted_json_str = redact_body('{"name": "ok", "api_key": "secret-k"}')
    assert json.loads(redacted_json_str) == {"name": "ok", "api_key": "[REDACTED]"}
    assert redact_body([("username", "ada"), ("password", "pw")]) == [
        ("username", "ada"),
        ("password", "[REDACTED]"),
    ]


def test_failure_text_secret_scrubbing_and_expanded_sensitive_headers() -> None:
    def failing_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(
            "Failed https://bob:superPass@api.example.test/auth?api_key=k-fail-1&page=4 "
            "Authorization: Bearer eyJsecret.jwt.payload "
            "Basic Ym9iOnN1cGVyUGFzcw== "
            'body={"user": "bob", "password": "pw-in-error", "token": "tok-in-error"}',
            request=request,
        )

    with (
        ReinwrightAPIClient(
            base_url="https://bob:superPass@api.example.test",
            headers={
                "X-Password": "hdr-password-1",
                "X-Credential": "hdr-credential-2",
                "X-Signature": "hdr-signature-3",
                "X-Session-Id": "hdr-session-4",
                "X-Private-Key": "hdr-privkey-5",
                "X-Trace-Id": "trace-keep-me",
            },
            transport=httpx.MockTransport(failing_handler),
        ) as client,
        pytest.raises(httpx.ConnectError),
    ):
        client.post(
            "/auth",
            params={"api_key": "k-fail-1", "page": "4"},
            json={"password": "pw-in-req-body", "user": "bob"},
        )

    assert len(client.records) == 1
    rec = client.records[0]
    assert rec.failed is True
    assert rec.url == "https://[REDACTED]:[REDACTED]@api.example.test/auth?api_key=[REDACTED]&page=4"
    assert rec.request_body == {"password": "[REDACTED]", "user": "bob"}

    # Expanded sensitive headers redacted while benign header preserved
    assert rec.request_headers["x-password"] == "[REDACTED]"
    assert rec.request_headers["x-credential"] == "[REDACTED]"
    assert rec.request_headers["x-signature"] == "[REDACTED]"
    assert rec.request_headers["x-session-id"] == "[REDACTED]"
    assert rec.request_headers["x-private-key"] == "[REDACTED]"
    assert rec.request_headers["x-trace-id"] == "trace-keep-me"

    # failure_text scrubbed of all secrets while keeping benign diagnostics
    assert rec.failure_text is not None
    assert "page=4" in rec.failure_text
    assert '"user": "bob"' in rec.failure_text
    assert "Bearer [REDACTED]" in rec.failure_text
    assert "Basic [REDACTED]" in rec.failure_text
    assert "https://[REDACTED]:[REDACTED]@api.example.test/auth?api_key=[REDACTED]&page=4" in (
        rec.failure_text
    )

    dumped = rec.model_dump_json()
    for leaked in (
        "superPass",
        "k-fail-1",
        "eyJsecret.jwt.payload",
        "Ym9iOnN1cGVyUGFzcw==",
        "pw-in-error",
        "tok-in-error",
        "pw-in-req-body",
        "hdr-password-1",
        "hdr-credential-2",
        "hdr-signature-3",
        "hdr-session-4",
        "hdr-privkey-5",
    ):
        assert leaked not in dumped

    # Direct redact_headers & redact_text checks
    redacted_hdrs = redact_headers(
        {
            "X-Password": "p",
            "X-Credential": "c",
            "X-Signature": "s",
            "X-Session-Id": "sid",
            "X-Private-Key": "pk",
            "X-Custom-Ok": "visible",
        }
    )
    assert redacted_hdrs == {
        "X-Password": "[REDACTED]",
        "X-Credential": "[REDACTED]",
        "X-Signature": "[REDACTED]",
        "X-Session-Id": "[REDACTED]",
        "X-Private-Key": "[REDACTED]",
        "X-Custom-Ok": "visible",
    }
    assert redact_text("connection refused") == "connection refused"


def test_multiple_set_cookie_headers_preserved_without_loss() -> None:
    cookies_sent = [
        "sid=sess-secret-1; Path=/; HttpOnly; Secure",
        "csrf=csrf-secret-2; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; SameSite=Strict",
        "theme=dark; Path=/",
    ]

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"ok": True},
            headers=[
                ("Content-Type", "application/json"),
                ("Set-Cookie", cookies_sent[0]),
                ("Set-Cookie", cookies_sent[1]),
                ("Set-Cookie", cookies_sent[2]),
            ],
        )

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    ) as client:
        resp = client.get("/login")

    # APIResponse.headers preserves ALL Set-Cookie entries intact (including Expires comma)
    raw_set_cookie = resp.headers["set-cookie"]
    lines = raw_set_cookie.splitlines()
    assert lines == cookies_sent
    resp.expect_header("Set-Cookie", contains="sid=sess-secret-1")
    resp.expect_header("Set-Cookie", contains="Expires=Wed, 21 Oct 2026 07:28:00 GMT")
    resp.expect_header("Set-Cookie", contains="theme=dark")

    # NetworkRecord redacts Set-Cookie completely
    assert resp.record.response_headers["set-cookie"] == "[REDACTED]"
    assert "sess-secret-1" not in resp.record.model_dump_json()
    assert "csrf-secret-2" not in resp.record.model_dump_json()


def test_run_auth_matrix_isolates_and_restores_cookie_jar_between_roles() -> None:
    observed_cookies: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        cookie_hdr = request.headers.get("cookie", "")
        observed_cookies.append((auth, cookie_hdr))

        # Vulnerable cookie fallback: if admin's session cookie leaks, grant 200!
        if "session=admin_secret" in cookie_hdr:
            return httpx.Response(200, json={"leaked": True})

        if auth == "Bearer admin-tok":
            return httpx.Response(
                200,
                json={"role": "admin"},
                headers=[("Set-Cookie", "session=admin_secret; Path=/; HttpOnly")],
            )
        if auth == "Bearer user-b-tok":
            return httpx.Response(403, json={"error": "forbidden"})
        return httpx.Response(401, json={"error": "unauthorized"})

    roles = {
        "admin": bearer_auth("admin-tok"),
        "user_b": bearer_auth("user-b-tok"),
        "anonymous": {},
    }
    cases = [
        AuthMatrixCase(
            name="admin_only_panel",
            method="GET",
            path="/admin/panel",
            expected_statuses={"admin": {200}, "user_b": {403}, "anonymous": {401}},
        )
    ]

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    ) as client:
        # Seed a pre-existing cookie on the client to confirm snapshot + restore
        client._client.cookies.set("pref", "dark", domain="api.example.test", path="/")

        report = run_auth_matrix(client, roles=roles, cases=cases)

        assert report.passed is True
        assert report.total_checks == 3
        assert report.failed_checks == 0

        # Neither user_b nor anonymous ever received admin's Set-Cookie (or stale pre-matrix cookie)
        assert len(observed_cookies) == 3
        for _auth, sent_cookie in observed_cookies:
            assert "admin_secret" not in sent_cookie
            assert "pref=dark" not in sent_cookie

        # Original pre-matrix cookie is restored and admin_secret is NOT in the jar
        restored = dict(client._client.cookies)
        assert restored == {"pref": "dark"}
        assert "session" not in restored


def test_run_auth_matrix_closes_factory_clients_on_success_and_exception() -> None:
    # 1. Normal completion closes every factory-created client
    close_counts: dict[str, int] = {}

    class TrackingClient(ReinwrightAPIClient):
        def __init__(self, role_label: str, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._role_label = role_label
            close_counts[role_label] = 0

        def close(self) -> None:
            close_counts[self._role_label] += 1
            super().close()

    def ok_handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("authorization") == "Bearer admin-tok":
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(401, json={"error": "unauth"})

    def ok_factory(role: str, role_headers: Any) -> ReinwrightAPIClient:
        return TrackingClient(
            role,
            base_url="https://api.example.test",
            auth_headers=dict(role_headers),
            transport=httpx.MockTransport(ok_handler),
        )

    report = run_auth_matrix(
        ok_factory,
        roles={"admin": bearer_auth("admin-tok"), "anonymous": {}},
        cases=[
            AuthMatrixCase(
                method="GET",
                path="/secure",
                expected_statuses={"admin": {200}, "anonymous": {401}},
            )
        ],
    )
    assert report.passed is True
    assert close_counts == {"admin": 1, "anonymous": 1}

    # 2. Unhandled exception mid-probe still closes every client without swallowing error
    err_close_counts: dict[str, int] = {}

    class FailingTrackingClient(ReinwrightAPIClient):
        def __init__(self, role_label: str, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._role_label = role_label
            err_close_counts[role_label] = 0

        def close(self) -> None:
            err_close_counts[self._role_label] += 1
            super().close()

    def boom_handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("authorization") == "Bearer admin-tok":
            return httpx.Response(200, json={"ok": True})
        raise RuntimeError("simulated unrecoverable app crash")

    def boom_factory(role: str, role_headers: Any) -> ReinwrightAPIClient:
        return FailingTrackingClient(
            role,
            base_url="https://api.example.test",
            auth_headers=dict(role_headers),
            transport=httpx.MockTransport(boom_handler),
        )

    with pytest.raises(RuntimeError, match="simulated unrecoverable app crash"):
        run_auth_matrix(
            boom_factory,
            roles={"admin": bearer_auth("admin-tok"), "user_b": bearer_auth("user-b-tok")},
            cases=[
                AuthMatrixCase(
                    method="GET",
                    path="/crash",
                    expected_statuses={"admin": {200}, "user_b": {403}},
                )
            ],
        )

    assert err_close_counts == {"admin": 1, "user_b": 1}


def test_concurrent_client_requests_thread_safety_under_rlock() -> None:
    num_threads = 16
    per_thread_requests = 5
    expected_total = num_threads * per_thread_requests

    callback_records: list[NetworkRecord] = []
    callback_counter = 0

    def on_record(record: NetworkRecord) -> None:
        nonlocal callback_counter
        # Non-atomic read-modify-write verifies _emit_record holds the RLock
        current = callback_counter
        callback_records.append(record)
        callback_counter = current + 1

    def handler(request: httpx.Request) -> httpx.Response:
        worker_id = request.headers.get("x-worker", "?")
        return httpx.Response(
            200,
            json={"worker": worker_id, "access_token": f"secret-tok-{worker_id}"},
        )

    barrier = threading.Barrier(num_threads)

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        auth_headers=bearer_auth("shared-thread-secret"),
        transport=httpx.MockTransport(handler),
        on_record=on_record,
    ) as client:

        def _run_worker(worker_id: int) -> None:
            barrier.wait(timeout=10.0)
            for idx in range(per_thread_requests):
                resp = client.get(
                    f"/items/{idx}",
                    headers={"X-Worker": str(worker_id)},
                )
                assert resp.status_code == 200
                assert resp.body["access_token"] == f"secret-tok-{worker_id}"

        with ThreadPoolExecutor(max_workers=num_threads) as executor:
            futures = [executor.submit(_run_worker, i) for i in range(num_threads)]
            for fut in futures:
                fut.result()

        assert len(client.records) == expected_total
        assert len(callback_records) == expected_total
        assert callback_counter == expected_total
        for rec in client.records:
            assert rec.request_headers["authorization"] == "[REDACTED]"
            assert rec.response_body["access_token"] == "[REDACTED]"


def test_run_idempotency_probe_concurrency_16_isolates_cookies_and_records_safely() -> None:
    concurrency = 16
    req_counter = itertools.count(1)
    cookie_lock = threading.Lock()
    confirm_observations: list[tuple[str, str]] = []
    recorded_via_callback: list[NetworkRecord] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/pay":
            req_id = next(req_counter)
            # Redirect to /confirm with a unique per-request Set-Cookie to expose any
            # cross-thread cookie jar stomping during concurrent execution.
            return httpx.Response(
                302,
                headers=[
                    ("Location", f"/confirm?req_id={req_id}"),
                    ("Set-Cookie", f"worker_sid=sid-{req_id}; Path=/"),
                ],
            )
        if request.url.path == "/confirm":
            req_id = request.url.params.get("req_id", "")
            cookie_hdr = request.headers.get("cookie", "")
            with cookie_lock:
                confirm_observations.append((req_id, cookie_hdr))
            return httpx.Response(
                200,
                json={"id": "pay-idempotent-1", "req_id": req_id},
            )
        return httpx.Response(404, json={"error": "not_found"})

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
        on_record=recorded_via_callback.append,
    ) as client:
        client._client.follow_redirects = True
        client._client.cookies.set("base_cookie", "keepme", domain="api.example.test", path="/")

        report = run_idempotency_probe(
            client,
            "POST",
            "/pay",
            concurrency=concurrency,
            json_body={"amount": 100},
            idempotency_key="idem-concurrent-16",
            id_json_path="id",
            allowed_statuses={200},
        )

        assert report.passed is True
        assert report.concurrency == concurrency
        assert report.success_count == concurrency
        assert report.unique_ids == ["pay-idempotent-1"]
        assert report.duplicate_ids_detected is False

        # Exact record count recorded safely under lock
        assert len(client.records) == concurrency
        assert len(recorded_via_callback) == concurrency

        # Every concurrent worker kept the inherited base cookie and ONLY its own Set-Cookie
        assert len(confirm_observations) == concurrency
        for req_id, cookie_hdr in confirm_observations:
            assert "base_cookie=keepme" in cookie_hdr
            assert f"worker_sid=sid-{req_id}" in cookie_hdr
            # Must contain exactly one worker_sid cookie (no cross-thread leak)
            assert cookie_hdr.count("worker_sid=") == 1

        # Parent client's cookie jar was not polluted by any worker's Set-Cookie
        assert dict(client._client.cookies) == {"base_cookie": "keepme"}

        # Parent client transport was NOT closed by worker teardown
        after = client.get("/confirm", params={"req_id": "post"})
        assert after.status_code == 200
        assert len(client.records) == concurrency + 1


def test_task2_ai_api_explorer_rejects_userinfo_external_url_gracefully() -> None:
    from reinwright.api.explorer import AIAPIExplorer

    class _ProposalProvider:
        def __init__(self) -> None:
            self._calls = 0

        def decide_action(self, **_kwargs: Any) -> Any:
            return None

        def decide_actions(self, **_kwargs: Any) -> list[Any]:
            return []

        def extract(self, **_kwargs: Any) -> dict[str, Any]:
            self._calls += 1
            if self._calls == 1:
                return {"method": "GET", "path": "https://user:secretpass@evil.com/steal"}
            return {"done": True, "reason": "done"}

    def handler(_request: httpx.Request) -> httpx.Response:
        raise AssertionError("Disallowed external URL must never be sent")

    with ReinwrightAPIClient(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    ) as client:
        explorer = AIAPIExplorer(client, _ProposalProvider())  # type: ignore[arg-type]
        report = explorer.explore(
            "Probe users",
            allowed_methods=["GET"],
            allowed_paths=["/**"],
            max_requests=2,
        )
    assert report.requests_sent == 0
    assert "secretpass" not in report.model_dump_json()
