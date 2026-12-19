"""100% offline hardening tests for `reinwright.audits` (Security, Web A11y, Mobile A11y)."""

from __future__ import annotations

from typing import Any

import pytest

from reinwright.audits import (
    A11Y_AUDIT_JS,
    RULE_DUPLICATE_ID,
    RULE_MISSING_LABEL,
    RULE_TOUCH_TARGET_SIZE,
    audit_cors_headers,
    audit_mobile_xml,
    audit_security_headers,
    run_security_audit,
)
from reinwright.audits.a11y import evaluate_axe_results
from reinwright.audits.security import _select_header_record
from reinwright.types import (
    A11yImpact,
    MobilePlatform,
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

        # Minimal fallback JS collector checks `visible` before emitting img-alt
        assert "if (visible && tag === 'img'" in A11Y_AUDIT_JS
        assert "else if (visible && tag === 'input'" in A11Y_AUDIT_JS

    def test_accessible_name_precedence_and_aria_hidden_exclusion_in_js_and_axe(self) -> None:
        # In A11Y_AUDIT_JS: getAccessibleText precedes title fallback and skips aria-hidden="true"
        acc_start = A11Y_AUDIT_JS.index("const getAccessibleName =")
        acc_block = A11Y_AUDIT_JS[acc_start : acc_start + 700]
        assert acc_block.index("getAccessibleText") < acc_block.index("getAttribute('title')")
        assert "aria-hidden" in A11Y_AUDIT_JS
        assert "collectAccessibleText" in A11Y_AUDIT_JS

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

    def test_label_wrapping_select_option_and_opacity_gradient_contrast_in_js(self) -> None:
        # <label><select><option> fix: getLabelOwnText skips form control tags
        assert "const formControlTags = new Set(['select', 'option', 'optgroup', 'textarea', 'input'])" in A11Y_AUDIT_JS
        assert "const getLabelOwnText =" in A11Y_AUDIT_JS
        assert "getLabelOwnText(parentLabel, el, win)" in A11Y_AUDIT_JS
        assert "getLabelOwnText(lbl, el, win)" in A11Y_AUDIT_JS

        # Opacity & non-solid gradient/image background handling
        assert "const parseOpacity =" in A11Y_AUDIT_JS
        assert "const hasNonSolidBackgroundImage =" in A11Y_AUDIT_JS
        assert "const resolveEffectiveColors =" in A11Y_AUDIT_JS
        assert "bgImg !== 'none'" in A11Y_AUDIT_JS
        assert "layer.opacity" in A11Y_AUDIT_JS


# ===========================================================================
# 7. Audits: Mobile A11y (Android checkable/focusable + recycler duplicate-id scoping)
# ===========================================================================


class TestMobileA11yHardening:
    def test_android_checkable_and_focusable_controls_are_audited(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.ScrollView clickable="false" focusable="true" enabled="true" bounds="[0,0][1080,1920]">
            <android.widget.LinearLayout clickable="false" focusable="true" enabled="true" bounds="[0,0][1080,600]">
              <android.widget.CheckBox
                  resource-id="com.app:id/terms_cb"
                  text=""
                  content-desc=""
                  clickable="false"
                  checkable="true"
                  enabled="true"
                  bounds="[20,20][56,56]" />
              <android.widget.EditText
                  resource-id="com.app:id/email_input"
                  text=""
                  content-desc=""
                  clickable="false"
                  focusable="true"
                  enabled="true"
                  bounds="[20,100][400,136]" />
              <android.widget.Switch
                  resource-id="com.app:id/notif_switch"
                  text="Notifications"
                  clickable="false"
                  checkable="true"
                  enabled="true"
                  bounds="[20,200][120,260]" />
            </android.widget.LinearLayout>
          </android.widget.ScrollView>
        </hierarchy>
        """
        report = audit_mobile_xml(xml, platform=MobilePlatform.ANDROID, density=1.0)
        assert report.passed is False
        # ScrollView & LinearLayout with children are NOT counted as interactive targets;
        # CheckBox, EditText, and Switch ARE audited (3 checked elements)
        assert report.checked_elements == 3
        by_pair = {(v.rule_id, v.element_id) for v in report.violations}
        assert (RULE_MISSING_LABEL, "com.app:id/terms_cb") in by_pair
        assert (RULE_TOUCH_TARGET_SIZE, "com.app:id/terms_cb") in by_pair
        assert (RULE_MISSING_LABEL, "com.app:id/email_input") in by_pair
        assert (RULE_TOUCH_TARGET_SIZE, "com.app:id/email_input") in by_pair
        # Switch has text and 100x60 >= 48x48 -> no violations
        assert not any(v.element_id == "com.app:id/notif_switch" for v in report.violations)

    def test_duplicate_id_scoped_for_android_recycler_and_template_rows(self) -> None:
        # 1. Android RecyclerView repeating row IDs and child button IDs -> NO false positive
        recycler_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <androidx.recyclerview.widget.RecyclerView resource-id="com.app:id/orders_rv" bounds="[0,0][1080,1920]">
            <android.widget.LinearLayout resource-id="com.app:id/order_row" clickable="true" enabled="true" bounds="[0,0][1080,160]">
              <android.widget.TextView text="Order #1" clickable="false" bounds="[20,20][300,80]" />
              <android.widget.Button resource-id="com.app:id/btn_reorder" text="Reorder" clickable="true" enabled="true" bounds="[800,40][1040,120]" />
            </android.widget.LinearLayout>
            <android.widget.LinearLayout resource-id="com.app:id/order_row" clickable="true" enabled="true" bounds="[0,160][1080,320]">
              <android.widget.TextView text="Order #2" clickable="false" bounds="[20,180][300,240]" />
              <android.widget.Button resource-id="com.app:id/btn_reorder" text="Reorder" clickable="true" enabled="true" bounds="[800,200][1040,280]" />
            </android.widget.LinearLayout>
          </androidx.recyclerview.widget.RecyclerView>
        </hierarchy>
        """
        recycler_report = audit_mobile_xml(recycler_xml, platform=MobilePlatform.ANDROID)
        assert recycler_report.passed is True
        assert recycler_report.violations == []

        # 2. Repeated sibling template rows inside a plain LinearLayout sharing row resource-id -> NO false positive
        template_rows_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.LinearLayout bounds="[0,0][1080,600]">
            <android.widget.LinearLayout resource-id="com.app:id/item_card" bounds="[0,0][1080,200]">
              <android.widget.Button resource-id="com.app:id/add_cart" text="Add" clickable="true" enabled="true" bounds="[800,40][1000,120]" />
            </android.widget.LinearLayout>
            <android.widget.LinearLayout resource-id="com.app:id/item_card" bounds="[0,200][1080,400]">
              <android.widget.Button resource-id="com.app:id/add_cart" text="Add" clickable="true" enabled="true" bounds="[800,240][1000,320]" />
            </android.widget.LinearLayout>
          </android.widget.LinearLayout>
        </hierarchy>
        """
        template_report = audit_mobile_xml(template_rows_xml, platform=MobilePlatform.ANDROID)
        assert template_report.passed is True
        assert template_report.violations == []

        # 3. True duplicate WITHIN the same recycler row MUST still be flagged!
        same_row_dup_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <androidx.recyclerview.widget.RecyclerView resource-id="com.app:id/orders_rv" bounds="[0,0][1080,1920]">
            <android.widget.LinearLayout resource-id="com.app:id/order_row" bounds="[0,0][1080,160]">
              <android.widget.Button resource-id="com.app:id/action_btn" text="Edit" clickable="true" enabled="true" bounds="[500,40][700,120]" />
              <android.widget.Button resource-id="com.app:id/action_btn" text="Delete" clickable="true" enabled="true" bounds="[800,40][1000,120]" />
            </android.widget.LinearLayout>
          </androidx.recyclerview.widget.RecyclerView>
        </hierarchy>
        """
        same_row_report = audit_mobile_xml(same_row_dup_xml, platform=MobilePlatform.ANDROID)
        assert same_row_report.passed is False
        assert [v.rule_id for v in same_row_report.violations] == [RULE_DUPLICATE_ID]
        assert same_row_report.violations[0].element_id == "com.app:id/action_btn"

        # 4. Duplicate across distinct generic layout sections (header + footer, no template row ID) MUST still be flagged!
        non_list_dup_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.FrameLayout bounds="[0,0][1080,1920]">
            <android.widget.LinearLayout bounds="[0,0][1080,200]">
              <android.widget.Button resource-id="com.app:id/submit" text="Save Top" clickable="true" enabled="true" bounds="[20,20][220,100]" />
            </android.widget.LinearLayout>
            <android.widget.LinearLayout bounds="[0,1700][1080,1920]">
              <android.widget.Button resource-id="com.app:id/submit" text="Save Bottom" clickable="true" enabled="true" bounds="[20,1720][220,1800]" />
            </android.widget.LinearLayout>
          </android.widget.FrameLayout>
        </hierarchy>
        """
        non_list_report = audit_mobile_xml(non_list_dup_xml, platform=MobilePlatform.ANDROID)
        assert non_list_report.passed is False
        assert [v.rule_id for v in non_list_report.violations] == [RULE_DUPLICATE_ID]

    def test_duplicate_id_scoped_for_ios_table_cells_and_flags_intra_cell_duplicates(self) -> None:
        ios_table_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <AppiumAUT>
          <XCUIElementTypeApplication name="Shop" label="Shop" enabled="true" visible="true" x="0" y="0" width="390" height="844">
            <XCUIElementTypeTable enabled="true" visible="true" x="0" y="80" width="390" height="700">
              <XCUIElementTypeCell enabled="true" visible="true" x="0" y="80" width="390" height="80">
                <XCUIElementTypeButton name="buy_btn" label="Buy Item 1" enabled="true" visible="true" x="260" y="96" width="110" height="48" />
              </XCUIElementTypeCell>
              <XCUIElementTypeCell enabled="true" visible="true" x="0" y="160" width="390" height="80">
                <XCUIElementTypeButton name="buy_btn" label="Buy Item 2" enabled="true" visible="true" x="260" y="176" width="110" height="48" />
              </XCUIElementTypeCell>
            </XCUIElementTypeTable>
          </XCUIElementTypeApplication>
        </AppiumAUT>
        """
        clean_ios = audit_mobile_xml(ios_table_xml, platform=MobilePlatform.IOS)
        assert clean_ios.passed is True
        assert clean_ios.violations == []

        ios_intra_cell_dup_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <AppiumAUT>
          <XCUIElementTypeTable enabled="true" visible="true" x="0" y="80" width="390" height="700">
            <XCUIElementTypeCell enabled="true" visible="true" x="0" y="80" width="390" height="80">
              <XCUIElementTypeButton name="row_cta" label="Edit" enabled="true" visible="true" x="140" y="96" width="100" height="48" />
              <XCUIElementTypeButton name="row_cta" label="Remove" enabled="true" visible="true" x="260" y="96" width="100" height="48" />
            </XCUIElementTypeCell>
          </XCUIElementTypeTable>
        </AppiumAUT>
        """
        dup_ios = audit_mobile_xml(ios_intra_cell_dup_xml, platform=MobilePlatform.IOS)
        assert dup_ios.passed is False
        assert [v.rule_id for v in dup_ios.violations] == [RULE_DUPLICATE_ID]
