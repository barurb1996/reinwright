"""100% offline P0 regression & unit tests for Security and WCAG A11y audits."""

from __future__ import annotations

from typing import Any

import pytest

from reinwright.audits.a11y import (
    A11Y_AUDIT_JS,
    CHECKED_A11Y_RULES,
    audit_accessibility,
    evaluate_a11y_findings,
    evaluate_a11y_snapshot,
    merge_frame_a11y_results,
    run_a11y_audit,
)
from reinwright.audits.security import (
    run_security_audit,
    scan_secrets,
)
from reinwright.types import A11yImpact, NetworkRecord, SecuritySeverity

# ===========================================================================
# P0 #3: Security Audit — Secret Scanning, OpenAI Regex, Auth Body Filtering
# ===========================================================================

_SAMPLE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiJ1c2VyXzEyMzQ1NiIsInJvbGUiOiJhZG1pbiJ9."
    "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)


class TestScanSecretsWiredPatterns:
    def test_detects_and_masks_jwt_token(self) -> None:
        findings = scan_secrets(f'{{"access_token": "{_SAMPLE_JWT}"}}', location="response")
        jwt_findings = [f for f in findings if f.rule_id == "secret-jwt"]
        assert len(jwt_findings) == 1
        assert jwt_findings[0].severity == SecuritySeverity.HIGH
        assert jwt_findings[0].category == "secret"
        assert _SAMPLE_JWT not in jwt_findings[0].redacted_evidence
        assert "eyJzdWIi" not in jwt_findings[0].redacted_evidence
        assert "***" in jwt_findings[0].redacted_evidence

    def test_detects_and_masks_bearer_and_basic_tokens(self) -> None:
        bearer_tok = "tok_live_secret_9876543210"
        basic_tok = "YWRtaW46U3VwZXJTZWNyZXQ5OSE="
        findings = scan_secrets(
            f"Authorization: Bearer {bearer_tok}\nProxy-Authorization: Basic {basic_tok}",
            location="headers",
        )
        by_rule = {f.rule_id: f for f in findings}
        assert "secret-bearer-token" in by_rule
        assert "secret-basic-auth" in by_rule
        assert by_rule["secret-bearer-token"].severity == SecuritySeverity.HIGH
        assert by_rule["secret-basic-auth"].severity == SecuritySeverity.HIGH
        for raw in (bearer_tok, basic_tok):
            for finding in findings:
                assert raw not in finding.redacted_evidence
                assert raw not in finding.message

    def test_basic_prose_does_not_false_positive(self) -> None:
        prose = (
            "Basic authentication is required for this endpoint. "
            "See Basic Configuration docs for details."
        )
        findings = scan_secrets(prose, location="response")
        assert findings == []

    def test_bearer_jwt_not_double_reported_as_bearer_token(self) -> None:
        findings = scan_secrets(f"Authorization: Bearer {_SAMPLE_JWT}", location="headers")
        rule_ids = [f.rule_id for f in findings]
        assert rule_ids == ["secret-jwt"]
        assert _SAMPLE_JWT not in findings[0].redacted_evidence

    def test_detects_and_masks_url_userinfo_credentials(self) -> None:
        raw_url = "https://admin:SuperSecretPass99@internal.example.com/api/v1"
        ws_url = "wss://svcuser:WsSecretToken88@stream.example.com/events"
        findings = scan_secrets(f"target={raw_url} ws={ws_url}", location=raw_url)
        userinfo = [f for f in findings if f.rule_id == "secret-url-userinfo"]
        assert len(userinfo) == 2
        for f in userinfo:
            assert f.severity == SecuritySeverity.HIGH
            assert "SuperSecretPass99" not in f.redacted_evidence
            assert "SuperSecretPass99" not in f.location
            assert "WsSecretToken88" not in f.redacted_evidence
            assert "admin" not in f.redacted_evidence
            assert "[REDACTED]:[REDACTED]@" in f.redacted_evidence

    def test_already_redacted_url_userinfo_is_ignored(self) -> None:
        findings = scan_secrets("https://[REDACTED]:[REDACTED]@example.com/api")
        assert findings == []

    @pytest.mark.parametrize(
        ("url_text", "raw_secret"),
        [
            ("https://api.example.com/data?api_key=xyz123456", "xyz123456"),
            ("https://api.example.com/data?foo=1&token=secret123", "secret123"),
            ("https://api.example.com/v2?access_token=acc_9876543210abcd", "acc_9876543210abcd"),
            ('{"next": "https://api.example.com/v2?api-key=secretKey9999"}', "secretKey9999"),
            ("https://api.example.com/cb?refresh_token=ref_1234567890", "ref_1234567890"),
        ],
    )
    def test_detects_and_masks_query_secret_params(self, url_text: str, raw_secret: str) -> None:
        findings = scan_secrets(url_text, location="network:url:GET")
        q_findings = [f for f in findings if f.rule_id == "secret-query-param"]
        assert len(q_findings) == 1
        assert q_findings[0].severity == SecuritySeverity.HIGH
        assert raw_secret not in q_findings[0].redacted_evidence
        assert raw_secret not in q_findings[0].message

    def test_query_secret_skips_placeholders_and_short_flags(self) -> None:
        benign = "https://app.example.com/search?auth=1&key=en&token=true&api_key=[REDACTED]"
        assert scan_secrets(benign) == []


class TestOpenAIKeyRegexTightening:
    @pytest.mark.parametrize(
        "valid_key",
        [
            "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
            "sk-proj-abc_def-12345678901234567890",
            "sk-svcacct-1234567890abcdefghij1234",
            "sk-admin-1234567890abcdefghij1234",
            "sk-1234567890abcdefghij",
            "sk-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
        ],
    )
    def test_flags_genuine_openai_keys(self, valid_key: str) -> None:
        findings = scan_secrets(f'const k = "{valid_key}";', location="bundle.js")
        openai_findings = [f for f in findings if f.rule_id == "secret-openai-key"]
        assert len(openai_findings) == 1
        assert openai_findings[0].severity == SecuritySeverity.CRITICAL
        assert valid_key not in openai_findings[0].redacted_evidence

    @pytest.mark.parametrize(
        "benign_slug",
        [
            "sk-international-shipping",
            "sk-free-delivery-promo",
            "sk-express-checkout-coupon",
            "sk-internationalization-shipping-tier",
            "class='sk-header-navigation-wrapper'",
            "prefix-sk-1234567890abcdefghij",
            "sk-1234567890abcdefghij-trailing",
            "sk-short12345",
        ],
    )
    def test_does_not_false_positive_on_slugs_or_prose(self, benign_slug: str) -> None:
        findings = scan_secrets(benign_slug, location="dom")
        assert [f for f in findings if f.rule_id == "secret-openai-key"] == []


class TestRunSecurityAuditAuthAndSurfaces:
    @staticmethod
    def _clean_headers() -> dict[str, str]:
        return {
            "strict-transport-security": "max-age=63072000; includeSubDomains",
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "strict-origin-when-cross-origin",
        }

    @pytest.mark.parametrize(
        ("method", "path", "body"),
        [
            ("POST", "/api/login", {"email": "a@b.com", "password": "MyPassword123!"}),
            ("POST", "/signin", {"username": "alice", "password": "MyPassword123!"}),
            ("POST", "/api/v1/sign-in", "email=a@b.com&password=MyPassword123!"),
            ("POST", "/auth/token", {"grant_type": "password", "password": "MyPassword123!"}),
            ("POST", "/oauth/token", {"client_id": "web", "client_secret": "SuperSecretClient99"}),
            ("POST", "/api/register", {"email": "new@b.com", "password": "NewPassword123!"}),
            ("POST", "/signup", {"email": "new@b.com", "password": "NewPassword123!"}),
            ("POST", "/sign-up", {"email": "new@b.com", "password": "NewPassword123!"}),
            ("PUT", "/api/users/password", {"password": "UpdatedPassword123!"}),
            ("PATCH", "/api/reset-password", {"password": "ResetPassword123!"}),
        ],
    )
    def test_outbound_auth_request_bodies_do_not_false_positive(
        self,
        method: str,
        path: str,
        body: Any,
    ) -> None:
        records = [
            NetworkRecord(
                method="GET",
                url="https://app.example.com/login",
                status=200,
                resource_type="document",
                response_headers=self._clean_headers(),
                response_body="<html><body>Login</body></html>",
            ),
            NetworkRecord(
                method=method,
                url=f"https://app.example.com{path}",
                status=200,
                resource_type="fetch",
                request_body=body,
                response_body={"status": "authenticated"},
            ),
        ]
        report = run_security_audit(
            url="https://app.example.com/login",
            network_records=records,
            check_headers=True,
            check_cookies=False,
            check_secrets=True,
            check_https=True,
        )
        assert report.passed is True
        assert report.findings == []

    def test_still_flags_auth_response_leaks_and_non_auth_request_leaks(self) -> None:
        records = [
            NetworkRecord(
                method="POST",
                url="https://app.example.com/api/login",
                status=200,
                resource_type="fetch",
                request_body={"email": "a@b.com", "password": "UserLoginPass123!"},
                response_body={"jwt": _SAMPLE_JWT, "debug_password": "EchoedPassword99!"},
            ),
            NetworkRecord(
                method="POST",
                url="https://app.example.com/api/orders",
                status=201,
                resource_type="fetch",
                request_body={"item": "book", "password": "HardcodedOrderPass1!"},
                response_body={"order_id": 42},
            ),
            NetworkRecord(
                method="POST",
                url="https://app.example.com/api/author/books",
                status=201,
                resource_type="fetch",
                request_body={"password": "NotAnAuthEndpoint1!"},
                response_body={"ok": True},
            ),
        ]
        report = run_security_audit(
            url="https://app.example.com/login",
            network_records=records,
            check_headers=False,
            check_cookies=False,
            check_secrets=True,
        )
        assert report.passed is False
        rule_ids = [f.rule_id for f in report.findings]
        assert "secret-jwt" in rule_ids
        assert rule_ids.count("secret-hardcoded-password") == 2  # /api/orders + /api/author/books
        # Login request body password was NOT flagged, while response JWT was flagged
        assert not any(
            f.location.startswith("network:request:POST https://app.example.com/api/login")
            for f in report.findings
        )
        assert any(
            f.rule_id == "secret-jwt"
            and f.location.startswith("network:response:POST https://app.example.com/api/login")
            for f in report.findings
        )
        dumped = report.model_dump_json()
        assert _SAMPLE_JWT not in dumped
        assert "HardcodedOrderPass1!" not in dumped
        assert "NotAnAuthEndpoint1!" not in dumped

    def test_scans_session_storage_local_storage_dom_and_urls(self) -> None:
        url_pass = "UrlPassSecret99"
        query_tok = "qry_secret_token_98765"
        session_jwt = _SAMPLE_JWT
        local_bearer = "bearer_local_secret_55555"
        dom_openai = "sk-proj-domleakedsecret1234567890"

        report = run_security_audit(
            url=f"https://admin:{url_pass}@app.example.com/dashboard?token={query_tok}",
            network_records=[
                NetworkRecord(
                    method="GET",
                    url="https://api.example.com/items?api_key=net_query_secret_444",
                    status=200,
                    resource_type="fetch",
                    response_body={"items": []},
                )
            ],
            local_storage={"auth_header": f"Bearer {local_bearer}"},
            session_storage={"access_token": session_jwt},
            dom_content=f'<script>window.__KEY__ = "{dom_openai}";</script>',
            check_headers=False,
            check_cookies=False,
            check_secrets=True,
        )
        assert report.passed is False
        locations = {f.location for f in report.findings}
        rule_ids = {f.rule_id for f in report.findings}

        assert "page:url" in locations
        assert "network:url:GET" in locations
        assert "localStorage:auth_header" in locations
        assert "sessionStorage:access_token" in locations
        assert "dom" in locations

        assert {
            "secret-url-userinfo",
            "secret-query-param",
            "secret-bearer-token",
            "secret-jwt",
            "secret-openai-key",
        } <= rule_ids

        dumped = report.model_dump_json()
        for raw in (url_pass, query_tok, session_jwt, local_bearer, dom_openai, "net_query_secret_444"):
            assert raw not in dumped
            assert raw not in report.url


# ===========================================================================
# P0 #13: WCAG A11y Auditor — Shadow DOM, Same-Origin iframes & 5 New Rules
# ===========================================================================


class _FakeFrame:
    def __init__(
        self,
        *,
        name: str = "",
        url: str = "",
        result: Any = None,
        raises: Exception | None = None,
    ) -> None:
        self.name = name
        self.url = url
        self._result = result
        self._raises = raises
        self.evaluated = 0

    def evaluate(self, script: str) -> Any:
        self.evaluated += 1
        if self._raises is not None:
            raise self._raises
        return self._result


class _FakeMultiFramePage:
    def __init__(
        self,
        url: str,
        main_result: Any,
        child_frames: list[_FakeFrame] | None = None,
    ) -> None:
        self.url = url
        self._main_result = main_result
        self.main_frame = _FakeFrame(name="main", url=url, result=main_result)
        self.frames = [self.main_frame, *(child_frames or [])]
        self.evaluated_scripts: list[str] = []

    def evaluate(self, script: str) -> Any:
        self.evaluated_scripts.append(script)
        return self._main_result


class TestA11yCollectorSourceAndRulesList:
    def test_checked_rules_and_js_source_include_all_13_rules_and_shadow_iframe_traversal(
        self,
    ) -> None:
        expected_13 = {
            "img-alt",
            "form-label",
            "button-name",
            "link-name",
            "html-has-lang",
            "duplicate-id",
            "heading-order",
            "color-contrast",
            "document-title",
            "frame-title",
            "meta-viewport",
            "aria-hidden-focus",
            "aria-valid-attr-value",
        }
        assert set(CHECKED_A11Y_RULES) == expected_13
        assert A11Y_AUDIT_JS.strip().startswith("() =>")
        for rule in expected_13:
            assert rule in A11Y_AUDIT_JS

        # Shadow DOM traversal & same-origin iframe traversal with try/catch guard
        assert "shadowRoot" in A11Y_AUDIT_JS
        assert "contentDocument" in A11Y_AUDIT_JS
        assert "try {" in A11Y_AUDIT_JS
        assert "catch (e)" in A11Y_AUDIT_JS


class TestA11yNewWcagRulesDeterministic:
    # 1. document-title (WCAG 2.4.2 A)
    @pytest.mark.parametrize("bad_title", [None, "", "   \n\t  "])
    def test_document_title_fails_when_missing_or_blank(self, bad_title: str | None) -> None:
        report = evaluate_a11y_snapshot(
            {"url": "https://app.example.com", "title": bad_title},
            min_impact=A11yImpact.SERIOUS,
        )
        assert report.passed is False
        assert [v.rule_id for v in report.violations] == ["document-title"]
        assert report.violations[0].wcag == "2.1-A"
        assert report.violations[0].impact == A11yImpact.SERIOUS

    def test_document_title_passes_when_present(self) -> None:
        report = evaluate_a11y_snapshot(
            {"url": "https://app.example.com", "title": "Reinwright Dashboard"},
            min_impact=A11yImpact.MINOR,
        )
        assert report.passed is True
        assert report.violations == []

    # 2. frame-title (WCAG 4.1.2 A)
    def test_frame_title_fails_for_unlabeled_frames_and_passes_for_labeled_or_decorative(
        self,
    ) -> None:
        failing_snap = {
            "url": "https://app.example.com",
            "title": "Checkout",
            "frames": [
                {"selector": "iframe#payment", "tag": "iframe", "title": ""},
                {"selector": "frame#nav", "tag": "frame", "title": "   "},
            ],
        }
        fail_report = evaluate_a11y_snapshot(failing_snap, min_impact=A11yImpact.SERIOUS)
        assert fail_report.passed is False
        assert [v.rule_id for v in fail_report.violations] == ["frame-title", "frame-title"]
        assert {v.selector for v in fail_report.violations} == {"iframe#payment", "frame#nav"}

        passing_snap = {
            "url": "https://app.example.com",
            "title": "Checkout",
            "frames": [
                {"selector": "iframe#pay", "title": "Payment Card Form"},
                {"selector": "iframe#chat", "aria_label": "Support Chat"},
                {"selector": "iframe#help", "aria_labelledby_text": "Help Panel"},
                {"selector": "iframe#pixel", "aria_hidden": True},
                {"selector": "iframe#hidden-tab", "tabindex": "-1"},
                {"selector": "iframe#deco", "role": "presentation"},
                {"selector": "iframe#invisible", "visible": False},
            ],
        }
        pass_report = evaluate_a11y_snapshot(passing_snap, min_impact=A11yImpact.MINOR)
        assert pass_report.passed is True
        assert pass_report.violations == []

    # 3. meta-viewport (WCAG 1.4.4 AA)
    @pytest.mark.parametrize(
        "bad_viewport",
        [
            "width=device-width, initial-scale=1, user-scalable=no",
            "width=device-width, user-scalable=0",
            "width=device-width, user-scalable=FALSE",
            "width=device-width, initial-scale=1, maximum-scale=1.0",
            "width=device-width; maximum-scale=1.5",
        ],
    )
    def test_meta_viewport_fails_when_zoom_disabled_or_restricted(self, bad_viewport: str) -> None:
        report = evaluate_a11y_snapshot(
            {
                "url": "https://app.example.com",
                "title": "Mobile App",
                "meta_viewports": [bad_viewport],
            },
            min_impact=A11yImpact.CRITICAL,
        )
        assert report.passed is False
        assert [v.rule_id for v in report.violations] == ["meta-viewport"]
        assert report.violations[0].wcag == "2.1-AA"
        assert report.violations[0].impact == A11yImpact.CRITICAL

    @pytest.mark.parametrize(
        "good_viewport",
        [
            "width=device-width, initial-scale=1",
            "width=device-width, initial-scale=1, user-scalable=yes",
            "width=device-width, initial-scale=1, maximum-scale=2.0",
            "width=device-width, maximum-scale=5",
        ],
    )
    def test_meta_viewport_passes_when_zoom_allowed(self, good_viewport: str) -> None:
        report = evaluate_a11y_snapshot(
            {
                "url": "https://app.example.com",
                "title": "Mobile App",
                "meta_viewports": [good_viewport],
            },
            min_impact=A11yImpact.MINOR,
        )
        assert report.passed is True

    # 4. aria-hidden-focus (WCAG 4.1.2 A)
    def test_aria_hidden_focus_detects_focusable_and_skips_non_focusable(self) -> None:
        failing_snap = {
            "url": "https://app.example.com",
            "title": "Modal Page",
            "elements": [
                {
                    "tag": "button",
                    "selector": ".bg button",
                    "text": "Cancel",
                    "aria_hidden_ancestor": True,
                },
                {
                    "tag": "a",
                    "selector": ".bg a",
                    "attrs": {"href": "/home"},
                    "text": "Home",
                    "aria_hidden_ancestor": True,
                },
                {
                    "tag": "input",
                    "selector": ".bg input",
                    "attrs": {"type": "text"},
                    "aria_hidden_ancestor": True,
                },
                {
                    "tag": "div",
                    "selector": "#self-hidden",
                    "attrs": {"aria-hidden": "true", "tabindex": "0"},
                },
            ],
        }
        fail_report = evaluate_a11y_snapshot(failing_snap, min_impact=A11yImpact.SERIOUS)
        assert fail_report.passed is False
        assert [v.rule_id for v in fail_report.violations] == ["aria-hidden-focus"] * 4

        passing_snap = {
            "url": "https://app.example.com",
            "title": "Modal Page",
            "elements": [
                {
                    "tag": "button",
                    "selector": ".bg button.disabled",
                    "attrs": {"disabled": ""},
                    "text": "Disabled",
                    "aria_hidden_ancestor": True,
                },
                {
                    "tag": "a",
                    "selector": ".bg a.removed",
                    "attrs": {"href": "/home", "tabindex": "-1"},
                    "text": "Home",
                    "aria_hidden_ancestor": True,
                },
                {
                    "tag": "input",
                    "selector": ".bg input.hidden",
                    "attrs": {"type": "hidden"},
                    "aria_hidden_ancestor": True,
                },
                {
                    "tag": "span",
                    "selector": ".bg span.icon",
                    "text": "*",
                    "aria_hidden_ancestor": True,
                },
                {
                    "tag": "button",
                    "selector": ".modal button",
                    "text": "Confirm",
                    "aria_hidden_ancestor": False,
                },
            ],
        }
        pass_report = evaluate_a11y_snapshot(passing_snap, min_impact=A11yImpact.MINOR)
        assert pass_report.passed is True

    # 5. aria-valid-attr-value & required ARIA attributes (WCAG 4.1.2 A)
    def test_aria_valid_attr_value_flags_invalid_values_and_missing_required_attrs(self) -> None:
        failing_snap = {
            "url": "https://app.example.com",
            "title": "ARIA Form",
            "elements": [
                {"tag": "div", "selector": "#e1", "attrs": {"aria-hidden": "yes"}},
                {"tag": "button", "selector": "#e2", "text": "Menu", "attrs": {"aria-expanded": "maybe"}},
                {"tag": "div", "selector": "#e3", "attrs": {"role": "checkbox", "aria-checked": "invalid"}},
                {"tag": "div", "selector": "#e4", "attrs": {"role": "slider", "aria-valuenow": "fifty"}},
                {"tag": "div", "selector": "#e5", "attrs": {"role": "checkbox"}},
                {"tag": "div", "selector": "#e6", "attrs": {"role": "switch"}},
                {"tag": "div", "selector": "#e7", "attrs": {"role": "slider"}},
                {"tag": "div", "selector": "#e8", "attrs": {"role": "progressbar"}},
                {"tag": "div", "selector": "#e9", "attrs": {"role": "scrollbar"}},
                {"tag": "div", "selector": "#e10", "attrs": {"role": "combobox"}},
            ],
        }
        report = evaluate_a11y_snapshot(failing_snap, min_impact=A11yImpact.CRITICAL)
        assert report.passed is False
        assert len(report.violations) == 10
        assert all(v.rule_id == "aria-valid-attr-value" for v in report.violations)
        assert all(v.wcag == "2.1-A" for v in report.violations)

    def test_aria_valid_attr_value_passes_for_valid_values_and_native_elements(self) -> None:
        passing_snap = {
            "url": "https://app.example.com",
            "title": "ARIA Form",
            "elements": [
                {"tag": "div", "selector": "#ok1", "attrs": {"aria-hidden": "false"}},
                {"tag": "button", "selector": "#ok2", "text": "Menu", "attrs": {"aria-expanded": "true"}},
                {"tag": "div", "selector": "#ok3", "attrs": {"role": "checkbox", "aria-checked": "mixed"}},
                {"tag": "div", "selector": "#ok4", "attrs": {"role": "switch", "aria-checked": "false"}},
                {"tag": "div", "selector": "#ok5", "attrs": {"role": "slider", "aria-valuenow": "50"}},
                {"tag": "div", "selector": "#ok6", "attrs": {"role": "progressbar", "aria-valuenow": "75"}},
                {"tag": "div", "selector": "#ok7", "attrs": {"role": "scrollbar", "aria-valuenow": "10"}},
                {"tag": "div", "selector": "#ok8", "attrs": {"role": "combobox", "aria-expanded": "false"}},
                {"tag": "input", "selector": "#native-cb", "attrs": {"type": "checkbox", "role": "checkbox"}},
                {"tag": "input", "selector": "#native-rng", "attrs": {"type": "range", "role": "slider"}},
                {"tag": "progress", "selector": "#native-prog", "attrs": {"role": "progressbar"}},
            ],
        }
        report = evaluate_a11y_snapshot(passing_snap, min_impact=A11yImpact.MINOR)
        assert report.passed is True
        assert report.violations == []


class TestA11yShadowDomAndMultiFrameSupport:
    def test_shadow_dom_and_same_origin_iframe_elements_are_evaluated_with_prefixes(self) -> None:
        snapshot = {
            "url": "https://app.example.com/shop",
            "title": "Shop",
            "elements": [
                {
                    "tag": "custom-card",
                    "selector": "custom-card#hero",
                    "shadow_root": {
                        "elements": [
                            {"tag": "img", "selector": "img.thumb", "attrs": {"src": "/a.png"}},
                            {"tag": "button", "selector": "button.icon", "text": ""},
                            {"tag": "div", "selector": "div.toggle", "attrs": {"role": "switch"}},
                        ]
                    },
                },
                {
                    "tag": "hidden-host",
                    "selector": "hidden-host#drawer",
                    "attrs": {"aria-hidden": "true"},
                    "shadow_root": {
                        "elements": [
                            {"tag": "button", "selector": "button.close", "text": "Close"}
                        ]
                    },
                },
            ],
            "frames": [
                {
                    "selector": "iframe#checkout-frame",
                    "title": "Checkout Widget",
                    "document": {
                        "elements": [
                            {
                                "tag": "a",
                                "selector": "a.terms",
                                "attrs": {"href": "/terms"},
                                "text": "",
                            },
                            {
                                "tag": "div",
                                "selector": "div.combo",
                                "attrs": {"role": "combobox"},
                            },
                        ]
                    },
                }
            ],
        }
        report = evaluate_a11y_snapshot(snapshot, min_impact=A11yImpact.SERIOUS)
        assert report.passed is False
        by_rule_and_sel = {(v.rule_id, v.selector) for v in report.violations}

        assert ("img-alt", "custom-card#hero >> shadow-root > img.thumb") in by_rule_and_sel
        assert ("button-name", "custom-card#hero >> shadow-root > button.icon") in by_rule_and_sel
        assert (
            "aria-valid-attr-value",
            "custom-card#hero >> shadow-root > div.toggle",
        ) in by_rule_and_sel
        assert (
            "aria-hidden-focus",
            "hidden-host#drawer >> shadow-root > button.close",
        ) in by_rule_and_sel
        assert ("link-name", "iframe#checkout-frame >>> a.terms") in by_rule_and_sel
        assert ("aria-valid-attr-value", "iframe#checkout-frame >>> div.combo") in by_rule_and_sel

    def test_run_a11y_audit_and_audit_accessibility_support_multiframe_and_cross_origin_errors(
        self,
    ) -> None:
        main_snapshot = {
            "url": "https://app.example.com/portal",
            "title": "Portal",
            "meta_viewports": ["width=device-width, user-scalable=no"],
        }
        good_child = _FakeFrame(
            name="billing",
            url="https://billing.example.com/widget",
            result={
                "url": "https://billing.example.com/widget",
                "findings": [
                    {
                        "rule_id": "button-name",
                        "wcag": "2.1-A",
                        "impact": "critical",
                        "selector": "button#pay",
                        "message": "Button element must have discernible text or an accessible label.",
                    }
                ],
            },
        )
        broken_child = _FakeFrame(
            name="cross-origin-ad",
            url="https://ads.thirdparty.example/frame",
            raises=RuntimeError("Execution context was destroyed / cross-origin blocked"),
        )
        page = _FakeMultiFramePage(
            url="https://app.example.com/portal",
            main_result=main_snapshot,
            child_frames=[good_child, broken_child],
        )

        report = audit_accessibility(page, min_impact=A11yImpact.SERIOUS)
        assert report.passed is False
        assert report.url == "https://app.example.com/portal"
        assert good_child.evaluated == 1
        assert broken_child.evaluated == 1
        rules = {v.rule_id for v in report.violations}
        assert rules == {"meta-viewport", "button-name"}
        btn_violation = next(v for v in report.violations if v.rule_id == "button-name")
        assert btn_violation.selector == "iframe[billing] >>> button#pay"

    def test_merge_frame_a11y_results_and_explicit_frame_results_deduplicate(self) -> None:
        dup_finding = {
            "rule_id": "img-alt",
            "wcag": "2.1-A",
            "impact": "critical",
            "selector": "iframe[promo] >>> img.banner",
            "message": "<img> element is missing an alt attribute.",
        }
        merged = merge_frame_a11y_results(
            [
                {"url": "https://app.example.com", "findings": [dup_finding]},
                {"frame_name": "promo", "findings": [dup_finding]},
                {
                    "frame_name": "embed",
                    "elements": [{"tag": "div", "selector": "#cb", "attrs": {"role": "checkbox"}}],
                },
            ],
            min_impact=A11yImpact.SERIOUS,
        )
        assert merged.url == "https://app.example.com"
        assert len(merged.violations) == 2
        assert {v.rule_id for v in merged.violations} == {"img-alt", "aria-valid-attr-value"}

        # Passing frame_results directly to run_a11y_audit(None, frame_results=...)
        direct = run_a11y_audit(
            frame_results=[
                {"url": "https://app.example.com", "title": ""},
                {"frame_name": "side", "elements": [{"tag": "div", "attrs": {"aria-hidden": "yes"}}]},
            ],
            min_impact=A11yImpact.SERIOUS,
        )
        assert {v.rule_id for v in direct.violations} == {
            "document-title",
            "aria-valid-attr-value",
        }

    def test_existing_evaluate_a11y_findings_remains_backward_compatible(self) -> None:
        report = evaluate_a11y_findings(
            [
                {
                    "rule_id": "document-title",
                    "impact": "serious",
                    "selector": "head > title",
                    "message": "Missing title",
                },
                {
                    "rule_id": "heading-order",
                    "impact": "moderate",
                    "selector": "h4",
                    "message": "Skipped heading",
                },
            ],
            url="https://app.example.com",
            min_impact=A11yImpact.SERIOUS,
        )
        assert report.passed is False
        assert [v.rule_id for v in report.violations] == ["document-title"]
        assert report.violations[0].help_url.endswith("/document-title")
        assert len(report.checked_rules) == 13
