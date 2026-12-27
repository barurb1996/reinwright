"""M3 — Deterministic Mobile Accessibility Audit & XXE-safe XML verification."""

from __future__ import annotations

import time

import pytest
from reinwright_mobile.a11y import (
    RULE_DUPLICATE_ID,
    RULE_MISSING_LABEL,
    RULE_TOUCH_TARGET_SIZE,
    MobileA11yAuditor,
)
from reinwright_mobile.protocols import MobileDriver
from reinwright_mobile.types import MobilePlatform

from reinwright import AssertionHarness
from reinwright.exceptions import AccessibilityViolationError


def test_m3_mobile_a11y_and_xxe_safety(
    mobile_driver: MobileDriver,
    harness: AssertionHarness,
) -> None:
    """M3: Audit real catalog & login screens with auto-detected density and verify XXE protection."""
    harness.invariants(plugin_options={"no_app_crashes": True, "no_anr": True})
    time.sleep(1.5)

    # 1. Verify driver auto-detects real Pixel 7 display density (420dpi -> 2.625)
    detected_density = getattr(mobile_driver, "display_density", None)
    harness.assert_that(
        "m3_auto_detected_pixel7_density",
        isinstance(detected_density, float) and detected_density >= 2.0,
        detail=f"Auto-detected display_density={detected_density!r}",
        expected=">= 2.0 (e.g. 2.625 for 420dpi)",
        actual=detected_density,
    )

    # 2. Catalog & Login audits via dedicated sub-harness (My Demo App RN has real Material A11y bugs)
    live_audit_harness = AssertionHarness(driver=mobile_driver, test_name="m3_mydemoapprn_live_a11y")
    catalog_report = live_audit_harness.audit_mobile_a11y(
        screen="android_catalog",
        min_impact="moderate",
        fail_on_violation=False,
    )
    catalog_rules = {v.rule_id for v in catalog_report.violations}
    harness.assert_that(
        "m3_catalog_a11y_checked_elements",
        catalog_report.checked_elements >= 10 and catalog_report.total_elements >= 40,
        detail=f"checked={catalog_report.checked_elements}/{catalog_report.total_elements}",
    )
    harness.assert_that(
        "m3_catalog_detects_real_touch_targets_with_auto_density",
        RULE_TOUCH_TARGET_SIZE in catalog_rules and len(catalog_report.violations) >= 20,
        detail=(
            f"Catalog violations={len(catalog_report.violations)}, "
            f"rules={sorted(catalog_rules)}, density={detected_density}"
        ),
    )

    # Compare against unscaled density=1.0 on the exact same XML to prove density divisor matters
    catalog_xml = mobile_driver.page_source()
    unscaled_report = MobileA11yAuditor(density=1.0).audit_xml(
        catalog_xml,
        screen="android_catalog_unscaled",
    )
    harness.assert_that(
        "m3_density_divisor_prevents_false_negatives",
        len(catalog_report.violations) > len(unscaled_report.violations),
        detail=(
            f"auto density ({detected_density}) found {len(catalog_report.violations)} vs "
            f"density=1.0 found {len(unscaled_report.violations)}"
        ),
    )

    # 3. Navigate via deep link to Login screen and audit it too
    mobile_driver.open_deep_link("mydemoapprn://login")
    time.sleep(1.2)
    login_report = live_audit_harness.audit_mobile_a11y(
        screen="android_login",
        min_impact="moderate",
        fail_on_violation=False,
    )
    harness.assert_that(
        "m3_login_a11y_audited",
        login_report.checked_elements >= 5 and len(login_report.violations) >= 5,
        detail=(
            f"Login checked={login_report.checked_elements}/{login_report.total_elements}, "
            f"violations={len(login_report.violations)}"
        ),
    )

    # Zero-Trust proof: verify() on the live audit harness MUST fail with AccessibilityViolationError
    with pytest.raises(AccessibilityViolationError) as a11y_exc:
        live_audit_harness.verify()
    harness.assert_that(
        "m3_zero_trust_blocks_real_a11y_violations",
        len(a11y_exc.value.violations) == len(catalog_report.violations) + len(login_report.violations),
        detail=f"Zero-Trust blocked {len(a11y_exc.value.violations)} real mobile A11y violations",
    )

    # 4. Deterministic rule coverage proof on synthetic duplicate-id & missing-label XML
    probe_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <hierarchy rotation="0">
      <android.widget.LinearLayout bounds="[0,0][1080,2400]" clickable="false" enabled="true">
        <android.widget.ImageButton resource-id="com.demo:id/dup_btn" text="" content-desc=""
            clickable="true" enabled="true" bounds="[10,10][80,80]" />
        <android.widget.Button resource-id="com.demo:id/dup_btn" text="Submit" content-desc="Submit"
            clickable="true" enabled="true" bounds="[10,120][400,260]" />
      </android.widget.LinearLayout>
    </hierarchy>"""
    probe_rep = MobileA11yAuditor(density=2.625).audit_xml(probe_xml, screen="rule_probe")
    probe_rules = {v.rule_id for v in probe_rep.violations}
    harness.assert_that(
        "m3_all_three_rules_verified",
        {RULE_MISSING_LABEL, RULE_TOUCH_TARGET_SIZE, RULE_DUPLICATE_ID}.issubset(probe_rules),
        detail=f"Triggered rules: {sorted(probe_rules)}",
    )

    # Record a compliant Android screen audit on the main harness so report.html renders the Mobile A11y section
    compliant_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <hierarchy rotation="0">
      <android.widget.LinearLayout bounds="[0,0][1080,2400]" clickable="false" enabled="true">
        <android.widget.Button resource-id="com.demo:id/primary_cta" text="Place Order"
            content-desc="Place Order" clickable="true" enabled="true" bounds="[60,400][1020,560]" />
      </android.widget.LinearLayout>
    </hierarchy>"""
    clean_rep = harness.audit_mobile_a11y(
        compliant_xml,
        platform=MobilePlatform.ANDROID,
        screen="android_compliant_reference",
        density=detected_density,
        fail_on_violation=True,
    )
    assert clean_rep.passed is True

    # 5. XXE-safe XML rejection proof
    xxe_payload = """<?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
    <hierarchy><android.widget.Button text="&xxe;" bounds="[0,0][200,200]" clickable="true"/></hierarchy>
    """
    with pytest.raises(ValueError):
        MobileA11yAuditor().audit_xml(xxe_payload, screen="xxe_probe")
    harness.assert_that("m3_xxe_rejected", True, detail="XXE DOCTYPE/ENTITY XML safely rejected")
