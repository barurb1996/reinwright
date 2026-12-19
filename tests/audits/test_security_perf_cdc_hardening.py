"""100% offline Stage 4 hardening tests for Security, API Probes, Perf/k6, and CDC."""

from __future__ import annotations

import threading
import time
import warnings
from typing import Any

import httpx
import pytest

from reinwright.api.client import ReinwrightAPIClient, bearer_auth
from reinwright.api.security_probes import run_auth_matrix, run_idempotency_probe
from reinwright.audits.security import (
    DEFAULT_HTTPONLY_EXEMPT_COOKIES,
    audit_cookies,
    audit_security_headers,
    run_security_audit,
    scan_secrets,
)
from reinwright.contracts.cdc import ContractVerifier
from reinwright.perf import journey_bridge
from reinwright.perf.journey_bridge import records_to_k6_script
from reinwright.perf.load_runner import LoadRunner
from reinwright.types import (
    AuthMatrixCase,
    CDCContract,
    CDCInteraction,
    LoadProfile,
    LoadTarget,
    LoadTestConfig,
    NetworkRecord,
    SecuritySeverity,
)

_SAMPLE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiJ1c2VyXzEyMzQ1NiIsInJvbGUiOiJhZG1pbiJ9."
    "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)


def _secure_base_headers() -> dict[str, str]:
    return {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'; script-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
    }


# ===========================================================================
# 1. Security Audits Hardening (`src/reinwright/audits/security.py`)
# ===========================================================================


class TestSecurityHeadersHardening:
    @pytest.mark.parametrize(
        "bad_policy",
        [
            "unsafe-url",
            "UNSAFE-URL",
            "no-referrer-when-downgrade",
            "strict-origin, unsafe-url",
            "totally-invalid-policy",
        ],
    )
    def test_rejects_unsafe_or_invalid_referrer_policy(self, bad_policy: str) -> None:
        headers = {**_secure_base_headers(), "Referrer-Policy": bad_policy}
        checked, findings = audit_security_headers(headers, url="https://app.example.test")
        assert checked["referrer-policy"] is False
        ref_findings = [f for f in findings if f.rule_id == "weak-header-referrer-policy"]
        assert len(ref_findings) == 1

    @pytest.mark.parametrize(
        "safe_policy",
        [
            "no-referrer",
            "same-origin",
            "strict-origin",
            "strict-origin-when-cross-origin",
            "origin",
            "origin-when-cross-origin",
            "unsafe-url, strict-origin-when-cross-origin",
        ],
    )
    def test_accepts_safe_referrer_policy_and_fallback_list(self, safe_policy: str) -> None:
        headers = {**_secure_base_headers(), "Referrer-Policy": safe_policy}
        checked, findings = audit_security_headers(headers, url="https://app.example.test")
        assert checked["referrer-policy"] is True
        assert findings == []

    @pytest.mark.parametrize(
        "bad_xfo",
        [
            "ALLOW-FROM https://partner.example.com",
            "allow-from https://trusted.example.com",
            "ALLOWALL",
            "INVALID",
        ],
    )
    def test_rejects_allow_from_and_invalid_x_frame_options(self, bad_xfo: str) -> None:
        headers = {**_secure_base_headers(), "X-Frame-Options": bad_xfo}
        checked, findings = audit_security_headers(headers, url="https://app.example.test")
        assert checked["x-frame-options"] is False
        xfo_findings = [f for f in findings if f.rule_id == "weak-header-x-frame-options"]
        assert len(xfo_findings) == 1

    @pytest.mark.parametrize(
        "csp_value",
        [
            "default-src 'self'; frame-ancestors 'none'",
            "default-src 'self'; frame-ancestors 'self'",
            "default-src 'self'; frame-ancestors 'self' https://embed.partner.example",
        ],
    )
    def test_csp_frame_ancestors_satisfies_missing_x_frame_options(self, csp_value: str) -> None:
        headers = _secure_base_headers()
        del headers["X-Frame-Options"]
        headers["Content-Security-Policy"] = csp_value
        checked, findings = audit_security_headers(headers, url="https://app.example.test")
        assert checked["x-frame-options"] is True
        assert findings == []

    @pytest.mark.parametrize(
        "weak_frame_ancestors",
        [
            "default-src 'self'; frame-ancestors *",
            "default-src 'self'; frame-ancestors https:",
            "default-src 'self'; frame-ancestors http://legacy.example.com",
        ],
    )
    def test_unsafe_csp_frame_ancestors_does_not_replace_x_frame_options(
        self, weak_frame_ancestors: str
    ) -> None:
        headers = _secure_base_headers()
        del headers["X-Frame-Options"]
        headers["Content-Security-Policy"] = weak_frame_ancestors
        checked, findings = audit_security_headers(headers, url="https://app.example.test")
        assert checked["x-frame-options"] is False
        assert any(f.rule_id == "missing-header-x-frame-options" for f in findings)

    def test_explicit_weak_xfo_still_flagged_even_with_csp_frame_ancestors(self) -> None:
        headers = {
            **_secure_base_headers(),
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Frame-Options": "ALLOW-FROM https://evil.example",
        }
        checked, findings = audit_security_headers(headers, url="https://app.example.test")
        assert checked["x-frame-options"] is False
        assert any(f.rule_id == "weak-header-x-frame-options" for f in findings)

    @pytest.mark.parametrize(
        "csp3_strict_dynamic",
        [
            "default-src 'self'; script-src 'strict-dynamic' 'nonce-rAnd0m12345' 'unsafe-inline' https:",
            "default-src 'self'; script-src 'strict-dynamic' 'sha256-AbCdEf1234567890+/=' 'unsafe-inline'",
            "default-src 'self'; script-src 'self'; script-src-elem 'strict-dynamic' 'nonce-abc123' 'unsafe-inline'",
        ],
    )
    def test_csp3_strict_dynamic_with_nonce_or_hash_allows_unsafe_inline_fallback(
        self, csp3_strict_dynamic: str
    ) -> None:
        headers = {**_secure_base_headers(), "Content-Security-Policy": csp3_strict_dynamic}
        checked, findings = audit_security_headers(headers, url="https://app.example.test")
        assert checked["content-security-policy"] is True
        assert findings == []

    def test_csp3_strict_dynamic_still_flags_missing_nonce_or_unsafe_eval(self) -> None:
        # Without nonce/hash, 'strict-dynamic' does not excuse 'unsafe-inline'
        no_nonce = {
            **_secure_base_headers(),
            "Content-Security-Policy": "default-src 'self'; script-src 'strict-dynamic' 'unsafe-inline'",
        }
        c1, f1 = audit_security_headers(no_nonce, url="https://app.example.test")
        assert c1["content-security-policy"] is False
        assert any("unsafe-inline" in f.message for f in f1)

        # 'unsafe-eval' is NOT ignored by 'strict-dynamic' and must still be flagged
        with_eval = {
            **_secure_base_headers(),
            "Content-Security-Policy": (
                "default-src 'self'; script-src 'strict-dynamic' 'nonce-abc123' 'unsafe-inline' 'unsafe-eval'"
            ),
        }
        c2, f2 = audit_security_headers(with_eval, url="https://app.example.test")
        assert c2["content-security-policy"] is False
        assert any("unsafe-eval" in f.message for f in f2)

    @pytest.mark.parametrize(
        "csp2_policy",
        [
            "default-src 'self'; script-src 'self' 'nonce-rAnd0m12345' 'unsafe-inline'",
            "default-src 'self'; script-src 'self' 'sha256-AbCdEf1234567890+/=' 'unsafe-inline'",
            "default-src 'self'; script-src 'self' 'sha384-AbCdEf1234567890+/=' 'unsafe-inline'",
            "default-src 'self'; script-src 'self' 'sha512-AbCdEf1234567890+/=' 'unsafe-inline'",
        ],
    )
    def test_csp2_nonce_or_hash_alone_neutralizes_unsafe_inline(self, csp2_policy: str) -> None:
        headers = {**_secure_base_headers(), "Content-Security-Policy": csp2_policy}
        checked, findings = audit_security_headers(headers, url="https://app.example.test")
        assert checked["content-security-policy"] is True
        assert findings == []

    @pytest.mark.parametrize(
        "local_url",
        [
            "http://localhost:3000/dashboard",
            "http://127.0.0.1:8000/api",
            "http://[::1]:5173/",
        ],
    )
    def test_missing_hsts_not_flagged_on_http_local_dev(self, local_url: str) -> None:
        headers = _secure_base_headers()
        del headers["Strict-Transport-Security"]
        checked, findings = audit_security_headers(headers, url=local_url)
        assert checked["strict-transport-security"] is True
        assert not any(f.rule_id == "missing-header-strict-transport-security" for f in findings)

    def test_cors_flags_untrusted_origin_with_credentials_when_url_absent(self) -> None:
        from reinwright.audits.security import audit_cors_headers

        findings = audit_cors_headers(
            {
                "Access-Control-Allow-Origin": "https://evil.example.test",
                "Access-Control-Allow-Credentials": "true",
            },
            url="",
        )
        assert [f.rule_id for f in findings] == ["cors-untrusted-origin-credentials"]


class TestSecurityCookiesAndSecretsHardening:
    @pytest.mark.parametrize(
        "csrf_name",
        [
            "csrftoken",
            "csrf_token",
            "xsrf-token",
            "XSRF-TOKEN",
            "__Host-csrf",
            "__Secure-csrf-token",
            "next-auth.csrf-token",
        ],
    )
    def test_csrf_cookies_exempt_from_httponly_but_still_checked_for_secure_and_samesite(
        self, csrf_name: str
    ) -> None:
        assert "csrftoken" in DEFAULT_HTTPONLY_EXEMPT_COOKIES

        good_csrf = {
            "name": csrf_name,
            "value": "tok123",
            "secure": True,
            "httpOnly": False,
            "sameSite": "Lax",
        }
        assert audit_cookies([good_csrf], is_https=True) == []

        insecure_csrf = {
            "name": csrf_name,
            "value": "tok123",
            "secure": False,
            "httpOnly": False,
        }
        findings = audit_cookies([insecure_csrf], is_https=True)
        rule_ids = {f.rule_id for f in findings}
        assert "cookie-missing-httponly" not in rule_ids
        assert rule_ids == {"cookie-missing-secure", "cookie-missing-samesite"}

    def test_httponly_exempt_cookies_parameter_overrides_defaults(self) -> None:
        cookies = [
            {"name": "csrftoken", "secure": True, "httpOnly": False, "sameSite": "Lax"},
            {"name": "ui_locale", "secure": True, "httpOnly": False, "sameSite": "Lax"},
            {"name": "session_id", "secure": True, "httpOnly": False, "sameSite": "Lax"},
        ]

        # Empty allowlist disables CSRF exemption
        strict_findings = audit_cookies(cookies, is_https=True, httponly_exempt_cookies=())
        assert {f.location for f in strict_findings} == {
            "cookie:csrftoken",
            "cookie:ui_locale",
            "cookie:session_id",
        }

        # Custom allowlist threaded through run_security_audit
        report = run_security_audit(
            url="https://app.example.test",
            cookies=cookies,
            check_headers=False,
            check_secrets=False,
            httponly_exempt_cookies={"csrftoken", "ui_locale"},
        )
        assert [f.location for f in report.findings] == ["cookie:session_id"]

    def test_scan_secrets_detects_stripe_google_slack_and_masks_values(self) -> None:
        stripe_secret = "sk_" + "live_51AbCdEfGhIjKlMnOpQrStUvWx"
        stripe_restricted = "rk_" + "live_99ZyXwVuTsRqPoNmLkJiHgFeDc"
        stripe_pub = "pk_live_51PublishableKeyAllowedInJS"
        google_key = "AIzaSyD1234567890abcdefghijklmnopqrstuv"
        slack_bot = "xoxb" + "-123456789012-123456789012-AbCdEfGhIjKlMnOp"
        slack_user = "xoxp" + "-998877665544-112233445566-ZyXwVuTsRqPoNmLk"

        blob = "\n".join(
            [
                f"stripe={stripe_secret}",
                f"restricted={stripe_restricted}",
                f"pub={stripe_pub}",
                f"google={google_key}",
                f"slack_bot={slack_bot}",
                f"slack_user={slack_user}",
            ]
        )

        findings = scan_secrets(blob, location=f"https://app.example.test/cfg?k={stripe_secret}")
        rule_ids = [f.rule_id for f in findings]
        assert rule_ids.count("secret-stripe-key") == 2  # sk_live + rk_live; pk_live skipped
        assert rule_ids.count("secret-google-api-key") == 1
        assert rule_ids.count("secret-slack-token") == 2

        for raw in (stripe_secret, stripe_restricted, google_key, slack_bot, slack_user):
            for finding in findings:
                assert raw not in finding.redacted_evidence
                assert raw not in finding.message
                assert raw not in finding.location

    @pytest.mark.parametrize(
        "auth_path",
        [
            "/login",
            "/auth/login",
            "/oauth/token",
            "/oauth2/token",
            "/token",
            "/auth/token",
            "/auth/refresh",
            "/api/v1/auth/login",
            "/api/v1/oauth/token",
            "/sessions",
            "/api/v1/sessions",
            "/connect/token",
            "/openid-connect/token",
            "/realms/acme/protocol/openid-connect/token",
        ],
    )
    def test_auth_token_issuance_responses_do_not_false_positive_on_jwt(
        self, auth_path: str
    ) -> None:
        records = [
            NetworkRecord(
                method="POST",
                url=f"https://app.example.test{auth_path}",
                status=200,
                resource_type="fetch",
                request_body={"email": "alice@example.test", "password": "LoginPass99!"},
                response_body={"access_token": _SAMPLE_JWT, "token_type": "Bearer"},
            )
        ]
        report = run_security_audit(
            url="https://app.example.test/home",
            network_records=records,
            check_headers=False,
            check_cookies=False,
            check_secrets=True,
        )
        assert report.passed is True
        assert report.findings == []

    def test_jwt_leaks_still_flagged_on_normal_endpoints_errors_urls_and_storage(self) -> None:
        stripe_secret = "sk_" + "live_51LeakInsideLoginResponse999"
        records = [
            # Non-JWT secret inside /login response is STILL flagged
            NetworkRecord(
                method="POST",
                url="https://app.example.test/login",
                status=200,
                resource_type="fetch",
                response_body={"access_token": _SAMPLE_JWT, "billing_key": stripe_secret},
            ),
            # 500 error on /oauth/token leaking JWT is STILL flagged
            NetworkRecord(
                method="POST",
                url="https://app.example.test/oauth/token",
                status=500,
                resource_type="fetch",
                response_body={"error": f"Crash with token {_SAMPLE_JWT}"},
            ),
            # Normal endpoint leaking JWT in response and URL is STILL flagged
            NetworkRecord(
                method="GET",
                url=f"https://app.example.test/api/profile?debug={_SAMPLE_JWT}",
                status=200,
                resource_type="fetch",
                response_body={"user": "alice", "leaked_jwt": _SAMPLE_JWT},
            ),
        ]
        report = run_security_audit(
            url="https://app.example.test/home",
            network_records=records,
            local_storage={"token": _SAMPLE_JWT},
            console_errors=[f"Failed auth {_SAMPLE_JWT}"],
            check_headers=False,
            check_cookies=False,
            check_secrets=True,
        )
        assert report.passed is False
        assert any(f.rule_id == "secret-stripe-key" for f in report.findings)
        jwt_locations = [f.location for f in report.findings if f.rule_id == "secret-jwt"]
        assert any("/oauth/token" in loc for loc in jwt_locations)
        assert any("/api/profile" in loc for loc in jwt_locations)
        assert any(loc == "network:url:GET" for loc in jwt_locations)
        assert "localStorage:token" in jwt_locations
        assert "console_error[0]" in jwt_locations
        assert not any(
            loc == "network:response:POST https://app.example.test/login"
            for loc in jwt_locations
        )
        assert _SAMPLE_JWT not in report.model_dump_json()
        assert stripe_secret not in report.model_dump_json()

    def test_custom_auth_token_response_paths_configuration(self) -> None:
        rec = NetworkRecord(
            method="POST",
            url="https://app.example.test/custom/session/issue",
            status=200,
            resource_type="fetch",
            response_body={"access_token": _SAMPLE_JWT},
        )
        default_rep = run_security_audit(
            url="https://app.example.test",
            network_records=[rec],
            check_headers=False,
            check_cookies=False,
            check_secrets=True,
        )
        assert any(f.rule_id == "secret-jwt" for f in default_rep.findings)

        custom_rep = run_security_audit(
            url="https://app.example.test",
            network_records=[rec],
            check_headers=False,
            check_cookies=False,
            check_secrets=True,
            auth_token_response_paths={"/custom/session/issue"},
        )
        assert custom_rep.passed is True
        assert custom_rep.findings == []


# ===========================================================================
# 2. API Security Probes Hardening (`src/reinwright/api/security_probes.py`)
# ===========================================================================


class TestAPISecurityProbesHardening:
    def test_idempotency_probe_fails_when_multiple_2xx_yield_empty_unique_ids(self) -> None:
        def missing_id_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(201, json={"order_ref": "ord-1", "status": "created"})

        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(missing_id_handler),
        ) as api:
            report = run_idempotency_probe(
                api,
                "POST",
                "/orders",
                concurrency=5,
                idempotency_key="idem-no-id-match",
                id_json_path="id",
            )

        assert report.passed is False
        assert report.success_count == 5
        assert report.unique_ids == []
        assert "could not be verified" in report.message.lower()
        assert "id_json_path='id'" in report.message

    def test_idempotency_probe_fails_without_id_path_or_state_check_on_multiple_2xx(self) -> None:
        def ok_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(204)

        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(ok_handler),
        ) as api:
            unverified = run_idempotency_probe(
                api,
                "POST",
                "/jobs",
                concurrency=4,
                id_json_path=None,
                state_check=None,
            )
            assert unverified.passed is False
            assert "state_check" in unverified.message

            # With an explicit state_check=True and id_json_path=None, 204 responses pass
            verified = run_idempotency_probe(
                api,
                "POST",
                "/jobs",
                concurrency=4,
                id_json_path=None,
                state_check=lambda: True,
            )
            assert verified.passed is True

    def test_idempotency_probe_single_201_and_409_conflicts_still_passes_without_id(self) -> None:
        lock = threading.Lock()
        created = False

        def conflict_handler(request: httpx.Request) -> httpx.Response:
            nonlocal created
            with lock:
                if not created:
                    created = True
                    return httpx.Response(201, json={"status": "accepted"})
                return httpx.Response(409, json={"error": "conflict"})

        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(conflict_handler),
        ) as api:
            report = run_idempotency_probe(
                api,
                "POST",
                "/transfers",
                concurrency=5,
                idempotency_key="idem-conflict-no-id",
                id_json_path="id",
                allowed_statuses={201, 409},
            )

        assert report.passed is True
        assert report.success_count == 1
        assert report.conflict_or_error_count == 4
        assert report.unique_ids == []

    def test_auth_matrix_body_predicate_for_graphql_200_ok_callable_and_mapping(self) -> None:
        secret_admin_tok = "gql-admin-secret-999"
        secret_user_b_tok = "gql-userb-secret-222"

        def make_graphql_handler(*, vulnerable: bool) -> Any:
            def handler(request: httpx.Request) -> httpx.Response:
                auth = request.headers.get("authorization", "")
                if auth == f"Bearer {secret_admin_tok}":
                    return httpx.Response(200, json={"data": {"order": {"id": "1", "total": 500}}})
                if auth == f"Bearer {secret_user_b_tok}" and vulnerable:
                    return httpx.Response(200, json={"data": {"order": {"id": "1", "total": 500}}})
                return httpx.Response(
                    200,
                    json={
                        "data": None,
                        "errors": [{"message": "Forbidden", "extensions": {"code": "FORBIDDEN"}}],
                    },
                )

            return handler

        roles = {
            "admin": bearer_auth(secret_admin_tok),
            "user_b": bearer_auth(secret_user_b_tok),
            "anonymous": {},
        }
        case = AuthMatrixCase(
            name="graphql_order_1",
            method="POST",
            path="/graphql",
            json_body={"query": "{ order(id: \"1\") { id total } }"},
            expected_statuses={"admin": {200}, "user_b": {200}, "anonymous": {200}},
        )

        def gql_predicate(_case: AuthMatrixCase, role: str, response: Any) -> tuple[bool, str]:
            payload = response.body
            if role == "admin":
                ok = payload.get("data", {}).get("order") is not None and not payload.get("errors")
                return ok, "admin expected order data without errors"
            errors = payload.get("errors") or []
            forbidden = any(e.get("extensions", {}).get("code") == "FORBIDDEN" for e in errors)
            ok = payload.get("data") is None and forbidden
            return ok, f"role '{role}' unexpectedly received order data (token={secret_user_b_tok})"

        # 1. Properly enforced GraphQL authz -> PASS
        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(make_graphql_handler(vulnerable=False)),
        ) as api_safe:
            safe_report = run_auth_matrix(
                api_safe,
                roles=roles,
                cases=[case],
                body_predicate=gql_predicate,
            )
        assert safe_report.passed is True
        assert safe_report.total_checks == 3
        assert safe_report.violations == []

        # 2. Vulnerable GraphQL returns HTTP 200 with leaked data -> FAIL via body_predicate
        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(make_graphql_handler(vulnerable=True)),
        ) as api_vuln:
            vuln_report = run_auth_matrix(
                api_vuln,
                roles=roles,
                cases=[case],
                body_predicate=gql_predicate,
            )
        assert vuln_report.passed is False
        assert vuln_report.failed_checks == 1
        assert len(vuln_report.violations) == 1
        assert vuln_report.violations[0].role == "user_b"
        assert vuln_report.violations[0].actual_status == 200
        assert "unexpectedly received order data" in vuln_report.violations[0].message
        assert len(vuln_report.security_findings) == 1
        assert vuln_report.security_findings[0].rule_id == "bola-idor-access-violation"
        assert vuln_report.security_findings[0].severity == SecuritySeverity.CRITICAL
        # Secrets must be scrubbed from both violation message and security finding
        dumped = vuln_report.model_dump_json()
        assert secret_admin_tok not in dumped
        assert secret_user_b_tok not in dumped

        # 3. Mapping-based body_predicate keyed by (case_name, role) and role
        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(make_graphql_handler(vulnerable=True)),
        ) as api_map:
            map_report = run_auth_matrix(
                api_map,
                roles=roles,
                cases=[case],
                body_predicate={
                    ("graphql_order_1", "user_b"): lambda resp: resp.body.get("data") is None,
                    "anonymous": lambda resp: resp.body.get("data") is None,
                },
            )
        assert map_report.passed is False
        assert [v.role for v in map_report.violations] == ["user_b"]

        # 4. Subclass attaching body_predicate attribute directly on the case
        class GraphQLAuthCase(AuthMatrixCase):
            body_predicate: Any = None

        sub_case = GraphQLAuthCase(
            name="graphql_subclass",
            method="POST",
            path="/graphql",
            expected_statuses={"admin": {200}, "user_b": {200}},
            body_predicate={
                "user_b": lambda resp: (resp.body.get("data") is None, "data must be null"),
            },
        )
        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(make_graphql_handler(vulnerable=True)),
        ) as api_sub:
            sub_report = run_auth_matrix(
                api_sub,
                roles=roles,
                cases=[sub_case],
            )
        assert sub_report.passed is False
        assert [v.role for v in sub_report.violations] == ["user_b"]
        assert "data must be null" in sub_report.violations[0].message


# ===========================================================================
# 3. Perf LoadRunner & k6 Exporter Hardening (`src/reinwright/perf/`)
# ===========================================================================


class TestPerfLoadRunnerAndK6Hardening:
    def test_shared_locked_transport_warns_when_vus_gt_1_and_not_when_vus_is_1(self) -> None:
        runner = LoadRunner(transport=httpx.MockTransport(lambda req: httpx.Response(200)))
        assert runner.serializes_requests is True

        target = LoadTarget(method="GET", url="https://api.example.test/health")

        # vus > 1 -> emits explicit RuntimeWarning
        with pytest.warns(RuntimeWarning, match="effective concurrency=1"):
            res = runner.run(
                target,
                LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=4, iterations=8),
            )
        assert res.success_count == 8

        # vus == 1 -> no serialization warning
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            res1 = runner.run(
                target,
                LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=1, iterations=2),
            )
        assert res1.success_count == 2
        assert [w for w in caught if issubclass(w.category, RuntimeWarning)] == []

    def test_transport_factory_and_unlocked_transport_achieve_real_concurrency(self) -> None:
        state_lock = threading.Lock()
        in_flight = 0
        max_in_flight = 0
        closed_transports = 0

        class _ParallelTransport(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                nonlocal in_flight, max_in_flight
                with state_lock:
                    in_flight += 1
                    max_in_flight = max(max_in_flight, in_flight)
                time.sleep(0.03)
                with state_lock:
                    in_flight -= 1
                return httpx.Response(200, json={"ok": True})

            def close(self) -> None:
                nonlocal closed_transports
                with state_lock:
                    closed_transports += 1

        # 1. transport_factory gives each worker its own transport -> real concurrency > 1, no warning
        runner = LoadRunner(transport_factory=_ParallelTransport)
        assert runner.serializes_requests is False
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            res = runner.run(
                LoadTarget(method="GET", url="https://api.example.test/work"),
                LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=4, iterations=4),
            )
        assert res.success_count == 4
        assert max_in_flight > 1
        assert closed_transports == 4
        assert [w for w in caught if issubclass(w.category, RuntimeWarning)] == []

        # 2. lock_shared_transport=False also achieves real concurrency > 1 with no warning
        in_flight = 0
        max_in_flight = 0
        shared_parallel = _ParallelTransport()
        unlocked_runner = LoadRunner(transport=shared_parallel, lock_shared_transport=False)
        assert unlocked_runner.serializes_requests is False
        with warnings.catch_warnings(record=True) as caught2:
            warnings.simplefilter("always")
            res2 = unlocked_runner.run(
                LoadTarget(method="GET", url="https://api.example.test/work"),
                LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=4, iterations=4),
            )
        assert res2.success_count == 4
        assert max_in_flight > 1
        assert [w for w in caught2 if issubclass(w.category, RuntimeWarning)] == []

        # 3. Standard httpx.HTTPTransport is thread-safe and not serialized
        http_transport = httpx.HTTPTransport()
        try:
            http_runner = LoadRunner(transport=http_transport)
            assert http_runner.serializes_requests is False
        finally:
            http_transport.close()

        # 4. Passing both transport and transport_factory raises ValueError
        with pytest.raises(ValueError, match="transport_factory"):
            LoadRunner(transport=shared_parallel, transport_factory=_ParallelTransport)

    def test_records_to_k6_script_exports_idiomatic_redacted_script(self) -> None:
        assert "records_to_k6_script" in journey_bridge.__all__

        raw_bearer = "super-secret-live-bearer-98765"
        raw_api_key = "sk-secret-api-key-1122334455"
        raw_query_secret = "query-token-secret-77777"

        records = [
            NetworkRecord(
                method="GET",
                url=f"https://app.example.test/api/orders?page=1&token={raw_query_secret}",
                status=200,
                resource_type="fetch",
                request_headers={
                    "Authorization": f"Bearer {raw_bearer}",
                    "Accept": "application/json",
                    "Host": "app.example.test",
                },
            ),
            NetworkRecord(
                method="POST",
                url="https://app.example.test/api/orders",
                status=201,
                resource_type="fetch",
                request_headers={
                    "X-API-Key": raw_api_key,
                    "X-Tenant": "acme",
                },
                request_body={"sku": "WIDGET-1", "qty": 2},
            ),
            NetworkRecord(
                method="DELETE",
                url="https://app.example.test/api/orders/1",
                status=204,
                resource_type="fetch",
                request_headers={"Authorization": "[REDACTED]"},
            ),
            # Static asset and 3rd party should be excluded by default
            NetworkRecord(
                method="GET",
                url="https://app.example.test/static/app.js",
                status=200,
                resource_type="script",
            ),
            NetworkRecord(
                method="GET",
                url="https://analytics.other.test/ping",
                status=200,
                resource_type="fetch",
            ),
        ]

        script = records_to_k6_script(
            records,
            vus=25,
            duration="2m",
            thresholds={"http_req_duration": ["p(95)<300"]},
            sleep_s=0.5,
            auth_env_var="API_TOKEN",
        )

        # Standard k6 imports, options, and default function
        assert "import http from 'k6/http';" in script
        assert "import { check, sleep } from 'k6';" in script
        assert "export const options = {" in script
        assert '"vus": 25' in script
        assert '"duration": "2m"' in script
        assert '"p(95)<300"' in script
        assert "export default function () {" in script

        # Proper HTTP methods, JSON.stringify body, Content-Type, env-var auth, and status checks
        assert "http.get(" in script
        assert "http.post(" in script
        assert "http.del(" in script
        assert 'JSON.stringify({"sku": "WIDGET-1", "qty": 2})' in script
        assert '"Content-Type": "application/json"' in script
        assert "`Bearer ${__ENV.API_TOKEN || ''}`" in script
        assert "__ENV.API_TOKEN || ''" in script
        assert '"X-Tenant": "acme"' in script
        assert "(r) => r.status === 200" in script
        assert "(r) => r.status === 201" in script
        assert "(r) => r.status === 204" in script
        assert "sleep(0.5);" in script

        # Static and cross-origin excluded; raw secrets NEVER appear in exported script
        assert "app.js" not in script
        assert "analytics.other.test" not in script
        assert raw_bearer not in script
        assert raw_api_key not in script
        assert raw_query_secret not in script

        # Empty records produce valid script stub; invalid args raise ValueError
        empty_script = records_to_k6_script([])
        assert "export default function () {" in empty_script
        assert "No matching HTTP requests captured" in empty_script

        with pytest.raises(ValueError, match="vus"):
            records_to_k6_script([], vus=0)
        with pytest.raises(ValueError, match="sleep_s"):
            records_to_k6_script([], sleep_s=-1.0)


# ===========================================================================
# 4. CDC ContractVerifier False-PASS Hardening (`src/reinwright/contracts/cdc.py`)
# ===========================================================================


class TestCDCFalsePassHardening:
    @staticmethod
    def _verify_body(
        expected_body: Any,
        actual_body: Any,
        *,
        allow_empty_lists: bool = False,
        nullable_paths: set[str] | None = None,
    ) -> list[Any]:
        contract = CDCContract(
            consumer="web",
            provider="api",
            interactions=[
                CDCInteraction(
                    method="GET",
                    path="/resource",
                    response_status=200,
                    response_body=expected_body,
                )
            ],
        )
        verifier = ContractVerifier(
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json=actual_body))
        )
        return verifier.verify(
            contract,
            base_url="https://api.example.test",
            allow_empty_lists=allow_empty_lists,
            nullable_paths=nullable_paths,
        )

    def test_null_values_do_not_falsely_pass_in_either_direction(self) -> None:
        # 1. Expected typed fields vs actual None -> MUST FAIL
        violations = self._verify_body(
            {
                "name": "Alice",
                "age": 30,
                "active": True,
                "score": 9.5,
                "meta": {"tier": "pro"},
                "tags": ["a"],
            },
            {
                "name": None,
                "age": None,
                "active": None,
                "score": None,
                "meta": None,
                "tags": None,
            },
        )
        assert len(violations) == 6
        assert all(v.kind == "cdc_type_mismatch" for v in violations)

        # 2. Expected None (null) vs actual non-null -> MUST FAIL (no silent pass!)
        non_null_drift = self._verify_body(
            {"deleted_at": None},
            {"deleted_at": {"unexpected": "object"}},
        )
        assert len(non_null_drift) == 1
        assert non_null_drift[0].kind == "cdc_type_mismatch"
        assert non_null_drift[0].expected == "null"

        # 3. Expected None vs actual None -> PASS
        assert self._verify_body({"deleted_at": None}, {"deleted_at": None}) == []

        # 4. Explicit nullable_paths allows None and non-null transitions
        assert (
            self._verify_body(
                {"name": "Alice", "deleted_at": None},
                {"name": None, "deleted_at": "2026-01-01T00:00:00Z"},
                nullable_paths={"name", "deleted_at"},
            )
            == []
        )

    def test_empty_list_does_not_falsely_pass_when_contract_specifies_element_shape(self) -> None:
        # Contract defines element shape [{"id": 1, "sku": "BOOK"}], provider returns [] -> FAIL!
        violations = self._verify_body(
            {"items": [{"id": 1, "sku": "BOOK"}]},
            {"items": []},
        )
        assert len(violations) == 1
        assert violations[0].kind == "cdc_empty_array"
        assert violations[0].path == "responseBody.items"

        # Opt-in allow_empty_lists=True permits empty list
        assert (
            self._verify_body(
                {"items": [{"id": 1, "sku": "BOOK"}]},
                {"items": []},
                allow_empty_lists=True,
            )
            == []
        )

        # Contract with empty expected list [] allows [] or populated list
        assert self._verify_body({"items": []}, {"items": []}) == []
        assert self._verify_body({"items": []}, {"items": [{"id": 1}]}) == []

    @pytest.mark.parametrize("placeholder", ["[REDACTED]", "<REDACTED>"])
    @pytest.mark.parametrize("bad_actual", [None, "", "   ", 123, 4.5, True, {"k": "v"}, ["a"]])
    def test_redacted_expected_rejects_null_empty_and_non_string_actuals(
        self, placeholder: str, bad_actual: Any
    ) -> None:
        violations = self._verify_body(
            {"secret": placeholder},
            {"secret": bad_actual},
        )
        assert len(violations) == 1
        assert violations[0].kind == "cdc_type_mismatch"
        assert violations[0].path == "responseBody.secret"

    def test_redacted_email_validates_email_shape_and_accepts_real_email(self) -> None:
        assert (
            self._verify_body(
                {"email": "[REDACTED_EMAIL]"},
                {"email": "real.user@example.org"},
            )
            == []
        )

        bad_email = self._verify_body(
            {"email": "[REDACTED_EMAIL]"},
            {"email": "not-an-email-address"},
        )
        assert len(bad_email) == 1
        assert bad_email[0].kind == "cdc_type_mismatch"

    @pytest.mark.parametrize("redacted_val", ["[REDACTED]", "<REDACTED>"])
    def test_redacted_actual_does_not_pass_for_typed_or_non_redacted_fields(
        self, redacted_val: str
    ) -> None:
        violations = self._verify_body(
            {
                "count": 42,
                "active": True,
                "meta": {"a": 1},
                "items": ["x"],
                "status": "active",
            },
            {
                "count": redacted_val,
                "active": redacted_val,
                "meta": redacted_val,
                "items": redacted_val,
                "status": redacted_val,
            },
        )
        by_path = {v.path: v.kind for v in violations}
        assert by_path == {
            "responseBody.count": "cdc_type_mismatch",
            "responseBody.active": "cdc_type_mismatch",
            "responseBody.meta": "cdc_type_mismatch",
            "responseBody.items": "cdc_type_mismatch",
            "responseBody.status": "cdc_redacted_value",
        }

    @pytest.mark.parametrize("asterisk_str", ["***", "****", "*****"])
    def test_ordinary_asterisk_strings_do_not_trigger_cdc_redacted_value(
        self, asterisk_str: str
    ) -> None:
        violations = self._verify_body(
            {"rating": "five stars", "card_mask": "1234", "divider": "---"},
            {"rating": asterisk_str, "card_mask": asterisk_str, "divider": asterisk_str},
        )
        assert violations == []
