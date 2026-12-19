"""100% offline tests for `reinwright.audits` (WCAG 2.1 A/AA & Security)."""

from __future__ import annotations

import pytest

from reinwright.audits import (
    A11Y_AUDIT_JS,
    CHECKED_A11Y_RULES,
    REQUIRED_SECURITY_HEADERS,
    audit_cookies,
    audit_mixed_content,
    audit_security_headers,
    evaluate_a11y_findings,
    mask_secret_match,
    run_a11y_audit,
    run_security_audit,
    scan_secrets,
)
from reinwright.types import A11yImpact, NetworkRecord, SecuritySeverity
from tests.conftest import FakeBrowserDriver
from tests.fakes import FakeDriverWrapper, FakePage

# ---------------------------------------------------------------------------
# Accessibility (WCAG 2.1 A/AA) tests
# ---------------------------------------------------------------------------


def test_a11y_audit_js_contains_all_eight_wcag_rules() -> None:
    expected_rules = {
        "img-alt",
        "form-label",
        "button-name",
        "link-name",
        "html-has-lang",
        "duplicate-id",
        "heading-order",
        "color-contrast",
    }
    assert expected_rules <= set(CHECKED_A11Y_RULES)
    for rule in CHECKED_A11Y_RULES:
        assert rule in A11Y_AUDIT_JS
    assert A11Y_AUDIT_JS.strip().startswith("() =>")


def test_evaluate_a11y_findings_covers_all_rules_and_impact_filtering() -> None:
    raw_findings = [
        {
            "rule_id": "img-alt",
            "wcag": "2.1-A",
            "impact": "critical",
            "selector": "img.hero",
            "html_snippet": '<img src="/hero.png">',
            "message": "<img> element is missing an alt attribute.",
        },
        {
            "rule_id": "form-label",
            "wcag": "2.1-A",
            "impact": "critical",
            "selector": "#email",
            "message": "Form control missing label.",
        },
        {
            "rule_id": "button-name",
            "wcag": "2.1-A",
            "impact": "critical",
            "selector": "button.icon",
            "message": "Button missing accessible name.",
        },
        {
            "rule_id": "link-name",
            "wcag": "2.1-A",
            "impact": "serious",
            "selector": "a.more",
            "message": "Link missing discernible text.",
        },
        {
            "rule_id": "html-has-lang",
            "wcag": "2.1-A",
            "impact": "serious",
            "selector": "html",
            "message": "<html> missing lang attribute.",
        },
        {
            "rule_id": "color-contrast",
            "wcag": "2.1-AA",
            "impact": "serious",
            "selector": "p.muted",
            "message": "Insufficient color contrast 2.10:1.",
        },
        {
            "rule_id": "duplicate-id",
            "wcag": "2.1-A",
            "impact": "moderate",
            "selector": "#dup",
            "message": "Duplicate id attribute value.",
        },
        {
            "rule_id": "heading-order",
            "wcag": "2.1-AA",
            "impact": "minor",
            "selector": "h4",
            "message": "Heading level skipped from h1 to h4.",
        },
    ]

    minor_report = evaluate_a11y_findings(
        raw_findings, url="https://app.example.com", min_impact=A11yImpact.MINOR
    )
    assert not minor_report.passed
    assert len(minor_report.violations) == 8
    assert {v.rule_id for v in minor_report.violations} <= set(CHECKED_A11Y_RULES)

    moderate_report = evaluate_a11y_findings(
        raw_findings, url="https://app.example.com", min_impact=A11yImpact.MODERATE
    )
    assert not moderate_report.passed
    assert len(moderate_report.violations) == 7
    assert "heading-order" not in {v.rule_id for v in moderate_report.violations}

    serious_report = evaluate_a11y_findings(
        raw_findings, url="https://app.example.com", min_impact=A11yImpact.SERIOUS
    )
    assert not serious_report.passed
    assert len(serious_report.violations) == 6
    assert all(
        v.impact in (A11yImpact.SERIOUS, A11yImpact.CRITICAL) for v in serious_report.violations
    )

    critical_report = evaluate_a11y_findings(
        raw_findings, url="https://app.example.com", min_impact=A11yImpact.CRITICAL
    )
    assert not critical_report.passed
    assert len(critical_report.violations) == 3
    assert all(v.impact == A11yImpact.CRITICAL for v in critical_report.violations)


def test_evaluate_a11y_findings_passes_when_below_threshold_or_empty() -> None:
    only_minor = [
        {
            "rule_id": "heading-order",
            "wcag": "2.1-AA",
            "impact": "minor",
            "selector": "h3",
            "message": "Skipped heading level",
        }
    ]
    report = evaluate_a11y_findings(only_minor, min_impact=A11yImpact.SERIOUS)
    assert report.passed is True
    assert report.violations == []
    assert report.checked_rules == list(CHECKED_A11Y_RULES)


def test_run_a11y_audit_supports_page_driver_list_and_fake_driver() -> None:
    from reinwright.exceptions import ReinwrightError

    axe_payload = {
        "url": "https://app.example.com/checkout",
        "violations": [
            {
                "id": "image-alt",
                "impact": "critical",
                "tags": ["wcag2a", "wcag111"],
                "help": "Images must have alternate text",
                "helpUrl": "https://dequeuniversity.com/rules/axe/4.10/image-alt",
                "nodes": [
                    {
                        "target": ["img"],
                        "html": '<img src="/logo.png">',
                        "failureSummary": "Missing alt attribute",
                    }
                ],
            },
            {
                "id": "duplicate-id",
                "impact": "moderate",
                "tags": ["wcag2a"],
                "help": "IDs must be unique",
                "nodes": [
                    {
                        "target": ["#item"],
                        "html": '<div id="item"></div>',
                        "failureSummary": "Duplicate id",
                    }
                ],
            },
        ],
        "passes": [{"id": "document-title", "nodes": []}],
    }
    axe_page = FakePage(url="https://app.example.com/checkout", eval_result=axe_payload)
    report_axe = run_a11y_audit(axe_page, min_impact=A11yImpact.SERIOUS)
    assert report_axe.url == "https://app.example.com/checkout"
    assert report_axe.passed is False
    assert [v.rule_id for v in report_axe.violations] == ["image-alt"]

    minimal_payload = {
        "url": "https://app.example.com/checkout",
        "findings": [
            {
                "rule_id": "img-alt",
                "wcag": "2.1-A",
                "impact": "critical",
                "selector": "img",
                "message": "Missing alt",
            },
            {
                "rule_id": "duplicate-id",
                "wcag": "2.1-A",
                "impact": "moderate",
                "selector": "#item",
                "message": "Duplicate id",
            },
        ],
    }
    page = FakePage(url="https://app.example.com/checkout", eval_result=minimal_payload)
    report_from_page = run_a11y_audit(page, min_impact=A11yImpact.SERIOUS, engine="minimal")
    assert report_from_page.url == "https://app.example.com/checkout"
    assert report_from_page.passed is False
    assert [v.rule_id for v in report_from_page.violations] == ["img-alt"]
    assert page.evaluated_scripts == [A11Y_AUDIT_JS]

    driver_wrapper = FakeDriverWrapper(
        FakePage(url="https://app.example.com/cart", eval_result=[minimal_payload["findings"][0]])
    )
    report_from_driver = run_a11y_audit(
        driver_wrapper, min_impact=A11yImpact.SERIOUS, engine="minimal"
    )
    assert report_from_driver.url == "https://app.example.com/cart"
    assert len(report_from_driver.violations) == 1

    # Missing page.evaluate MUST NOT silently return passed=True
    fake_driver = FakeBrowserDriver(url="https://app.example.com/offline")
    with pytest.raises(ReinwrightError):
        run_a11y_audit(fake_driver)

    with pytest.raises(ReinwrightError):
        run_a11y_audit(12345)


# ---------------------------------------------------------------------------
# Security Audit tests
# ---------------------------------------------------------------------------


def test_mask_secret_match_never_exposes_raw_secret() -> None:
    samples = [
        "",
        "pw",
        "hunter2",
        "admin12345",
        "SuperSecret123!",
        "AKIAIOSFODNN7EXAMPLE",
        "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
        "sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456",
        "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEOWIBAAKCAQEA12345\n-----END RSA PRIVATE KEY-----",
    ]
    for sample in samples:
        masked = mask_secret_match(sample)
        if sample:
            assert sample not in masked
            assert masked != sample


def test_scan_secrets_detects_all_patterns_and_masks_raw_values() -> None:
    aws_key = "AKIA1234567890ABCDEF"
    openai_key = "sk-proj-999988887777666655554444"
    anthropic_key = "sk-ant-api03-11223344556677889900aabb"
    gh_tokens = [
        "ghp_11112222333344445555666677778888",
        "gho_11112222333344445555666677778888",
        "ghs_11112222333344445555666677778888",
        "ghu_11112222333344445555666677778888",
        "ghr_11112222333344445555666677778888",
    ]
    pem_key = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA7fakeBase64KeyMaterial999\n"
        "-----END RSA PRIVATE KEY-----"
    )
    raw_password = "MyUltraSecretPassword99!"

    blob = "\n".join(
        [
            f"aws={aws_key}",
            f"openai={openai_key}",
            f"anthropic={anthropic_key}",
            *[f"gh={tok}" for tok in gh_tokens],
            pem_key,
            f'password = "{raw_password}"',
            'safe_placeholder = "[REDACTED]"',
            'Traceback (most recent call last):\n  File "app.py", line 42, in index\nRuntimeError: boom',
        ]
    )

    findings = scan_secrets(blob, location="test_blob")
    rule_ids = [f.rule_id for f in findings]

    assert "secret-aws-key" in rule_ids
    assert "secret-anthropic-key" in rule_ids
    assert "secret-openai-key" in rule_ids
    assert rule_ids.count("secret-openai-key") == 1  # Anthropic key not double-counted as OpenAI
    assert rule_ids.count("secret-github-token") == len(gh_tokens)
    assert "secret-private-key" in rule_ids
    assert "secret-hardcoded-password" in rule_ids
    assert "info-stack-trace" in rule_ids

    all_raw_secrets = [aws_key, openai_key, anthropic_key, *gh_tokens, pem_key, raw_password]
    for finding in findings:
        for secret in all_raw_secrets:
            assert secret not in finding.redacted_evidence
            assert secret not in finding.message
        assert "MIIEowIBAAKCAQEA7fakeBase64KeyMaterial999" not in finding.redacted_evidence


def test_scan_secrets_masks_inline_secret_inside_stack_trace() -> None:
    raw_key = "sk-proj-secretInsideTrace1234567890"
    js_trace = f"TypeError: failed using {raw_key}\n    at handler (/srv/app.js:12:5)"
    findings = scan_secrets(js_trace, location="console")
    assert any(f.rule_id == "info-stack-trace" for f in findings)
    for f in findings:
        assert raw_key not in f.redacted_evidence
        assert raw_key not in f.message


def test_audit_security_headers() -> None:
    complete_headers = {
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
    }
    checked, findings = audit_security_headers(complete_headers, url="https://app.example.com")
    assert all(checked[h] for h in REQUIRED_SECURITY_HEADERS)
    assert findings == []

    partial_headers = {"X-Frame-Options": "SAMEORIGIN"}
    checked_partial, partial_findings = audit_security_headers(
        partial_headers, url="https://app.example.com"
    )
    assert checked_partial["x-frame-options"] is True
    assert checked_partial["content-security-policy"] is False
    assert len(partial_findings) == 4
    assert {f.rule_id for f in partial_findings} == {
        "missing-header-strict-transport-security",
        "missing-header-content-security-policy",
        "missing-header-x-content-type-options",
        "missing-header-referrer-policy",
    }


def test_audit_cookies() -> None:
    good_cookie = {
        "name": "session_id",
        "value": "abc",
        "secure": True,
        "httpOnly": True,
        "sameSite": "Lax",
    }
    assert audit_cookies([good_cookie], is_https=True) == []

    weak_cookie = {
        "name": "auth",
        "value": "xyz",
        "secure": False,
        "httpOnly": False,
    }
    findings = audit_cookies([weak_cookie], is_https=True)
    assert {f.rule_id for f in findings} == {
        "cookie-missing-secure",
        "cookie-missing-httponly",
        "cookie-missing-samesite",
    }


def test_audit_mixed_content() -> None:
    records = [
        NetworkRecord(method="GET", url="https://app.example.com/app.js", status=200),
        NetworkRecord(method="GET", url="http://insecure.cdn.example.com/widget.js", status=200),
    ]
    findings = audit_mixed_content("https://app.example.com/dashboard", records)
    assert len(findings) == 1
    assert findings[0].rule_id == "mixed-content"
    assert findings[0].severity == SecuritySeverity.HIGH
    assert "insecure.cdn.example.com" in findings[0].location

    assert audit_mixed_content("http://app.example.com/dashboard", records) == []


def test_run_security_audit_clean_and_leaked_secrets_never_appear_unmasked() -> None:
    clean_headers = {
        "strict-transport-security": "max-age=63072000; includeSubDomains",
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
    }
    clean_records = [
        NetworkRecord(
            method="GET",
            url="https://app.example.com/home",
            status=200,
            resource_type="document",
            response_headers=clean_headers,
            response_body={"status": "ok"},
        )
    ]
    clean_cookies = [
        {"name": "sid", "value": "safe", "secure": True, "httpOnly": True, "sameSite": "Strict"}
    ]
    clean_report = run_security_audit(
        url="https://app.example.com/home",
        network_records=clean_records,
        cookies=clean_cookies,
        local_storage={"theme": "dark"},
        check_https=True,
    )
    assert clean_report.passed is True
    assert clean_report.findings == []
    assert clean_report.cookies_checked == 1
    assert clean_report.secrets_scanned >= 1

    # Now test dirty scenario with multiple secret leaks across all surfaces
    aws_secret = "AKIAZ9876543210ZYXWV"
    openai_secret = "sk-live-secret9876543210abcdef"
    anthropic_secret = "sk-ant-secret9876543210abcdef"
    github_secret = "ghp_secret9876543210abcdef123456"
    pw_secret = "VerySensitiveAdminPass42!"
    pem_secret = (
        "-----BEGIN EC PRIVATE KEY-----\n"
        "MHcCAQEEIPrivateKeyMaterial987654\n"
        "-----END EC PRIVATE KEY-----"
    )

    dirty_records = [
        NetworkRecord(
            method="GET",
            url="https://app.example.com/login",
            status=200,
            resource_type="document",
            response_headers={"x-content-type-options": "nosniff"},
            response_body={"token": openai_secret, "note": anthropic_secret},
        ),
        NetworkRecord(
            method="GET",
            url="http://legacy.example.com/script.js",
            status=200,
            resource_type="script",
            response_body=f"const aws = '{aws_secret}';",
        ),
    ]
    dirty_report = run_security_audit(
        url="https://app.example.com/login",
        network_records=dirty_records,
        cookies=[{"name": "prefs", "value": "1", "secure": False, "httpOnly": False}],
        local_storage={"password": pw_secret, "gh": github_secret},
        console_errors=[f"Error leaking key {pem_secret}"],
        page_errors=['Traceback (most recent call last):\n  File "x.py", line 1'],
        check_https=True,
    )

    assert dirty_report.passed is False
    categories = {f.category for f in dirty_report.findings}
    assert {"headers", "cookies", "transport", "secret", "information-disclosure"} <= categories

    serialized = dirty_report.model_dump_json()
    raw_secrets = [
        aws_secret,
        openai_secret,
        anthropic_secret,
        github_secret,
        pw_secret,
        pem_secret,
        "MHcCAQEEIPrivateKeyMaterial987654",
    ]
    for raw in raw_secrets:
        assert raw not in serialized
        for finding in dirty_report.findings:
            assert raw not in finding.redacted_evidence
            assert raw not in finding.message
            assert raw not in finding.location


def test_run_security_audit_defaults_no_attribute_error() -> None:
    report = run_security_audit(url="https://example.com")
    assert report.url == "https://example.com"
    assert report.passed is True
    assert report.findings == []


def test_secrets_in_http_urls_never_leak_into_findings_or_report() -> None:
    aws_secret = "AKIAIOSFODNN7EXAMPLE"
    openai_secret = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"
    github_secret = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
    raw_secrets = [aws_secret, openai_secret, github_secret]

    http_page_url = f"http://insecure.example.com/login?api_key={aws_secret}&openai={openai_secret}"
    mixed_url = (
        f"http://cdn.example.com/asset.js?token={github_secret}&aws={aws_secret}&k={openai_secret}"
    )

    # 1. Direct audit_mixed_content check
    mixed_findings = audit_mixed_content(
        "https://app.example.com/dashboard",
        [NetworkRecord(method="GET", url=mixed_url, status=200)],
    )
    assert len(mixed_findings) == 1
    for raw in raw_secrets:
        assert raw not in mixed_findings[0].location
        assert raw not in mixed_findings[0].message
        assert raw not in mixed_findings[0].redacted_evidence

    # 2. run_security_audit with check_https=True and HTTP page URL containing secrets
    http_report = run_security_audit(
        url=http_page_url,
        network_records=[
            NetworkRecord(
                method="GET",
                url=http_page_url,
                status=200,
                resource_type="document",
                request_headers={"x-custom": "val"},
                response_headers={"x-frame-options": "DENY"},
                request_body={"action": "login", "debug": "1"},
                response_body=f"Error: failed on {aws_secret}",
            ),
        ],
        check_https=True,
    )
    assert any(f.rule_id == "insecure-http-page" for f in http_report.findings)
    assert any(f.rule_id == "secret-aws-key" for f in http_report.findings)
    assert any(f.rule_id == "secret-openai-key" for f in http_report.findings)

    http_json = http_report.model_dump_json()
    for raw in (aws_secret, openai_secret):
        assert raw not in http_report.url
        assert raw not in http_json
        for finding in http_report.findings:
            assert raw not in finding.location
            assert raw not in finding.message
            assert raw not in finding.redacted_evidence

    # 3. run_security_audit on HTTPS page with mixed-content + network body/headers containing secrets
    https_report = run_security_audit(
        url="https://app.example.com/dashboard",
        network_records=[
            NetworkRecord(
                method="POST",
                url=mixed_url,
                status=200,
                resource_type="xhr",
                request_headers={"authorization": "Bearer ok"},
                response_headers={"x-trace": f"token={github_secret}"},
                request_body={"q": "search"},
                response_body={"status": "error", "hint": openai_secret},
            ),
        ],
        check_https=True,
    )
    assert any(f.rule_id == "mixed-content" for f in https_report.findings)
    assert any(f.rule_id == "secret-github-token" for f in https_report.findings)
    assert any(f.rule_id == "secret-openai-key" for f in https_report.findings)
    assert any(f.rule_id == "secret-aws-key" for f in https_report.findings)

    https_json = https_report.model_dump_json()
    for raw in raw_secrets:
        assert raw not in https_json
        for finding in https_report.findings:
            assert raw not in finding.location
            assert raw not in finding.message
            assert raw not in finding.redacted_evidence
