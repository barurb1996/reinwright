"""100% offline Stage 4 hardening tests for Security, API Probes, and Perf/k6."""

from __future__ import annotations

import threading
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
from reinwright.types import (
    AuthMatrixCase,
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
