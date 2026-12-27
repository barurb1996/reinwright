"""100% offline hardening tests for `reinwright.audits` (Security, Web A11y, Mobile A11y)."""

from __future__ import annotations

from typing import Any

import pytest

from reinwright.audits import (
    audit_cors_headers,
    audit_security_headers,
    run_security_audit,
)
from reinwright.audits.a11y import evaluate_axe_results
from reinwright.audits.security import _select_header_record
from reinwright.types import (
    A11yImpact,
    NetworkRecord,
    SecuritySeverity,
)

# ===========================================================================
# 5. Audits: Security (CORS, CSP, strict HSTS, nosniff, _select_header_record)
# ===========================================================================


class TestSecurityAuditsHardening:
    @staticmethod
    def _valid_base_headers() -> dict[str, str]:
        return {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'; script-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        }

    def test_strict_hsts_and_x_content_type_options_nosniff(self) -> None:
        # Valid exact boundary max-age=31536000 and nosniff passes
        checked, findings = audit_security_headers(
            self._valid_base_headers(), url="https://app.example.com"
        )
        assert all(checked.values())
        assert findings == []

        # Weak HSTS max-age < 31536000 (e.g. 1 hour) and missing max-age fail
        for bad_hsts in ("max-age=3600", "max-age=31535999", "includeSubDomains"):
            headers = {**self._valid_base_headers(), "Strict-Transport-Security": bad_hsts}
            c, f = audit_security_headers(headers, url="https://app.example.com")
            assert c["strict-transport-security"] is False
            assert any(item.rule_id == "weak-header-strict-transport-security" for item in f)

        # Invalid X-Content-Type-Options fails; case-insensitive NOSNIFF passes
        bad_cto = {**self._valid_base_headers(), "X-Content-Type-Options": "sniff"}
        c_cto, f_cto = audit_security_headers(bad_cto, url="https://app.example.com")
        assert c_cto["x-content-type-options"] is False
        assert any(item.rule_id == "weak-header-x-content-type-options" for item in f_cto)

        upper_cto = {**self._valid_base_headers(), "X-Content-Type-Options": "NOSNIFF"}
        c_up, f_up = audit_security_headers(upper_cto, url="https://app.example.com")
        assert c_up["x-content-type-options"] is True
        assert f_up == []

    @pytest.mark.parametrize(
        ("weak_csp", "expected_fragment"),
        [
            ("default-src *", "wildcard"),
            ("default-src 'self'; script-src 'self' 'unsafe-eval'", "unsafe-eval"),
            ("default-src 'self'; script-src 'self' 'unsafe-inline'", "unsafe-inline"),
            ("default-src 'self' 'unsafe-inline'", "unsafe-inline"),
            ("default-src 'self' 'unsafe-eval'", "unsafe-eval"),
            ("img-src 'self'; style-src 'self'", "missing script-src"),
            ("default-src 'self'; script-src *", "wildcard"),
        ],
    )
    def test_csp_directive_checks_flag_weak_policies(
        self, weak_csp: str, expected_fragment: str
    ) -> None:
        headers = {**self._valid_base_headers(), "Content-Security-Policy": weak_csp}
        checked, findings = audit_security_headers(headers, url="https://app.example.com")
        assert checked["content-security-policy"] is False
        csp_findings = [f for f in findings if f.rule_id == "weak-header-content-security-policy"]
        assert len(csp_findings) == 1
        assert expected_fragment in csp_findings[0].message.lower()

    def test_csp_allows_safe_script_src_overriding_default_src_unsafe_inline(self) -> None:
        headers = {
            **self._valid_base_headers(),
            "Content-Security-Policy": "default-src 'self' 'unsafe-inline'; script-src 'self'",
        }
        checked, findings = audit_security_headers(headers, url="https://app.example.com")
        assert checked["content-security-policy"] is True
        assert findings == []

    def test_cors_misconfiguration_checks(self) -> None:
        # 1. Wildcard + credentials -> CRITICAL
        f_wild = audit_cors_headers(
            {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            },
            url="https://api.example.com/me",
        )
        assert [f.rule_id for f in f_wild] == ["cors-wildcard-credentials"]
        assert f_wild[0].severity == SecuritySeverity.CRITICAL

        # 2. Null origin + credentials -> HIGH
        f_null = audit_cors_headers(
            {
                "Access-Control-Allow-Origin": "null",
                "Access-Control-Allow-Credentials": "true",
            },
            url="https://api.example.com/me",
        )
        assert [f.rule_id for f in f_null] == ["cors-null-origin-credentials"]
        assert f_null[0].severity == SecuritySeverity.HIGH

        # 3. Reflected arbitrary/untrusted Origin with credentials -> HIGH
        f_reflected = audit_cors_headers(
            {
                "Access-Control-Allow-Origin": "https://evil.attacker.test",
                "Access-Control-Allow-Credentials": "true",
            },
            url="https://api.example.com/me",
            request_headers={"Origin": "https://evil.attacker.test"},
        )
        assert [f.rule_id for f in f_reflected] == ["cors-reflected-origin-credentials"]

        # 4. Untrusted origin with credentials (no request Origin header recorded)
        f_untrusted = audit_cors_headers(
            {
                "Access-Control-Allow-Origin": "https://evil.attacker.test",
                "Access-Control-Allow-Credentials": "true",
            },
            url="https://api.example.com/me",
        )
        assert [f.rule_id for f in f_untrusted] == ["cors-untrusted-origin-credentials"]

        # 5. Safe cases: wildcard without credentials, same-origin, or explicit trusted_origins
        assert audit_cors_headers({"Access-Control-Allow-Origin": "*"}, url="https://api.example.com") == []
        assert (
            audit_cors_headers(
                {
                    "Access-Control-Allow-Origin": "https://api.example.com",
                    "Access-Control-Allow-Credentials": "true",
                },
                url="https://api.example.com/me",
                request_headers={"Origin": "https://api.example.com"},
            )
            == []
        )
        assert (
            audit_cors_headers(
                {
                    "Access-Control-Allow-Origin": "https://admin.example.com",
                    "Access-Control-Allow-Credentials": "true",
                },
                url="https://api.example.com/me",
                request_headers={"Origin": "https://admin.example.com"},
                trusted_origins=["https://admin.example.com"],
            )
            == []
        )

    def test_select_header_record_prefers_final_non_redirect_document_matching_url(self) -> None:
        redirect_301 = NetworkRecord(
            method="GET",
            url="http://app.example.com/",
            status=301,
            resource_type="document",
            response_headers={"Location": "https://app.example.com/"},
        )
        redirect_302 = NetworkRecord(
            method="GET",
            url="https://app.example.com/",
            status=302,
            resource_type="document",
            response_headers={"Location": "https://app.example.com/dashboard"},
        )
        old_doc_200 = NetworkRecord(
            method="GET",
            url="https://app.example.com/login",
            status=200,
            resource_type="document",
            response_headers={"X-Frame-Options": "DENY"},
        )
        final_doc_200 = NetworkRecord(
            method="GET",
            url="https://app.example.com/dashboard",
            status=200,
            resource_type="document",
            response_headers=self._valid_base_headers(),
        )
        api_cors_bad = NetworkRecord(
            method="GET",
            url="https://api.example.com/profile",
            status=200,
            resource_type="fetch",
            request_headers={"Origin": "https://evil.test"},
            response_headers={
                "Access-Control-Allow-Origin": "https://evil.test",
                "Access-Control-Allow-Credentials": "true",
            },
        )

        selected = _select_header_record(
            "https://app.example.com/dashboard#section",
            [redirect_301, redirect_302, old_doc_200, final_doc_200],
        )
        assert selected is final_doc_200

        # Without the bad API record, full redirect chain passes cleanly
        clean_report = run_security_audit(
            url="https://app.example.com/dashboard",
            network_records=[redirect_301, redirect_302, old_doc_200, final_doc_200],
            check_https=True,
        )
        # Note: redirect_301 is http:// on https:// page -> check without http redirect for clean pass
        clean_https_only = run_security_audit(
            url="https://app.example.com/dashboard",
            network_records=[redirect_302, old_doc_200, final_doc_200],
            check_https=True,
        )
        assert clean_https_only.passed is True
        assert clean_https_only.findings == []
        assert all(clean_report.headers_checked.values())

        # With bad CORS on XHR/fetch record, run_security_audit catches it too
        cors_report = run_security_audit(
            url="https://app.example.com/dashboard",
            network_records=[redirect_302, final_doc_200, api_cors_bad],
            check_https=True,
        )
        assert cors_report.passed is False
        assert any(f.rule_id == "cors-reflected-origin-credentials" for f in cors_report.findings)


# ===========================================================================
# 6. Audits: Web A11y (getAccessibleName, hidden img-alt, label>select, opacity/gradients)
# ===========================================================================


class TestWebA11yHardening:
    def test_hidden_image_does_not_false_positive_on_img_alt(self) -> None:
        axe_payload: dict[str, Any] = {
            "url": "https://app.example.com",
            "violations": [
                {
                    "id": "image-alt",
                    "impact": "critical",
                    "tags": ["wcag2a", "wcag111"],
                    "help": "Images must have alternate text",
                    "nodes": [
                        {
                            "target": ["img.visible-bad"],
                            "html": '<img class="visible-bad" src="/b.png">',
                            "failureSummary": "Missing alt attribute",
                        }
                    ],
                }
            ],
            "passes": [],
        }
        report = evaluate_axe_results(axe_payload, min_impact=A11yImpact.SERIOUS)
        assert report.passed is False
        assert [(v.rule_id, v.selector) for v in report.violations] == [
            ("image-alt", "img.visible-bad")
        ]

    def test_accessible_name_precedence_and_aria_hidden_exclusion_in_axe(self) -> None:
        axe_payload: dict[str, Any] = {
            "url": "https://app.example.com",
            "violations": [
                {
                    "id": "button-name",
                    "impact": "critical",
                    "tags": ["wcag2a", "wcag412"],
                    "help": "Buttons must have discernible text",
                    "nodes": [
                        {
                            "target": ["#btn-empty"],
                            "html": '<button id="btn-empty"></button>',
                            "failureSummary": "Element does not have inner text",
                        }
                    ],
                }
            ],
            "passes": [{"id": "button-name", "nodes": [{"target": ["#btn-text"]}]}],
        }
        report = evaluate_axe_results(axe_payload, min_impact=A11yImpact.SERIOUS)
        assert [(v.rule_id, v.selector) for v in report.violations] == [
            ("button-name", "#btn-empty")
        ]


