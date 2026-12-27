"""Offline deterministic tests for mobile accessibility audits (Android & iOS)."""

from __future__ import annotations

import pytest
from reinwright_mobile.a11y import (
    ANDROID_MIN_TOUCH_TARGET_DP,
    CHECKED_MOBILE_A11Y_RULES,
    IOS_MIN_TOUCH_TARGET_PT,
    RULE_DUPLICATE_ID,
    RULE_MISSING_LABEL,
    RULE_TOUCH_TARGET_SIZE,
    MobileA11yAuditor,
    audit_mobile_xml,
)
from reinwright_mobile.types import MobilePlatform

from reinwright.types import A11yImpact

CLEAN_ANDROID_XML = """<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <android.widget.FrameLayout bounds="[0,0][1080,1920]" clickable="false" enabled="true">
    <android.widget.TextView
        resource-id="com.example:id/header"
        text="Checkout"
        clickable="false"
        enabled="true"
        bounds="[0,0][1080,120]" />
    <android.widget.Button
        resource-id="com.example:id/pay_btn"
        text="Pay Now"
        content-desc=""
        clickable="true"
        enabled="true"
        bounds="[40,200][340,280]" />
    <android.widget.ImageButton
        resource-id="com.example:id/back_btn"
        text=""
        content-desc="Navigate back"
        clickable="true"
        enabled="true"
        bounds="[0,0][48,48]" />
  </android.widget.FrameLayout>
</hierarchy>
"""

CLEAN_IOS_XML = """<?xml version="1.0" encoding="UTF-8"?>
<AppiumAUT>
  <XCUIElementTypeApplication name="ShopApp" label="ShopApp" enabled="true" visible="true" x="0" y="0" width="390" height="844">
    <XCUIElementTypeStaticText name="header_title" label="Checkout" value="Checkout" enabled="true" visible="true" x="16" y="60" width="200" height="30" />
    <XCUIElementTypeButton name="pay_now_btn" label="Pay Now" enabled="true" visible="true" x="16" y="200" width="358" height="48" />
    <XCUIElementTypeButton name="back_btn" label="Back" enabled="true" visible="true" x="0" y="44" width="44" height="44" />
    <XCUIElementTypeSwitch name="save_card_toggle" label="Save card" value="0" enabled="true" visible="true" x="300" y="300" width="51" height="44" />
  </XCUIElementTypeApplication>
</AppiumAUT>
"""


def test_clean_android_screen_passes() -> None:
    report = audit_mobile_xml(
        CLEAN_ANDROID_XML,
        platform=MobilePlatform.ANDROID,
        screen="CheckoutActivity",
    )
    assert report.passed is True
    assert report.violation_count == 0
    assert report.violations == []
    assert report.platform == MobilePlatform.ANDROID
    assert report.screen == "CheckoutActivity"
    assert report.min_impact == A11yImpact.MODERATE
    assert report.total_elements == 4
    assert report.checked_elements == 2
    assert report.checked_rules == list(CHECKED_MOBILE_A11Y_RULES)


def test_clean_android_node_tag_format_passes() -> None:
    xml = """
    <hierarchy rotation="0">
      <node class="android.widget.LinearLayout" clickable="false" enabled="true" bounds="[0,0][500,500]">
        <node class="android.widget.Button" resource-id="com.app:id/ok" text="OK" clickable="true" enabled="true" bounds="[10,10][110,70]" />
      </node>
    </hierarchy>
    """
    report = audit_mobile_xml(xml, platform="android")
    assert report.passed is True
    assert report.total_elements == 2
    assert report.checked_elements == 1


def test_clean_ios_screen_passes() -> None:
    report = audit_mobile_xml(
        CLEAN_IOS_XML,
        platform=MobilePlatform.IOS,
        screen="CheckoutViewController",
    )
    assert report.passed is True
    assert report.violation_count == 0
    assert report.platform == MobilePlatform.IOS
    assert report.screen == "CheckoutViewController"
    assert report.total_elements == 5
    assert report.checked_elements == 3
    assert report.checked_rules == list(CHECKED_MOBILE_A11Y_RULES)


def test_android_clickable_container_with_child_textview_does_not_false_positive() -> None:
    xml = """
    <hierarchy rotation="0">
      <android.widget.LinearLayout
          resource-id="com.example:id/card_row"
          text=""
          content-desc=""
          clickable="true"
          enabled="true"
          bounds="[0,0][400,100]">
        <android.widget.ImageView
            text=""
            content-desc=""
            clickable="false"
            bounds="[10,10][50,50]" />
        <android.widget.TextView
            text="Order #1042"
            clickable="false"
            bounds="[60,20][350,80]" />
      </android.widget.LinearLayout>
    </hierarchy>
    """
    report = audit_mobile_xml(xml, platform=MobilePlatform.ANDROID)
    assert report.passed is True
    assert report.checked_elements == 1
    assert report.violation_count == 0


def test_android_clickable_container_with_only_hidden_child_text_flags_missing_label() -> None:
    xml = """
    <hierarchy rotation="0">
      <android.widget.LinearLayout
          resource-id="com.example:id/hidden_text_row"
          text=""
          content-desc=""
          clickable="true"
          enabled="true"
          bounds="[0,0][400,100]">
        <android.widget.TextView
            text="Hidden text"
            displayed="false"
            clickable="false"
            bounds="[10,10][200,50]" />
      </android.widget.LinearLayout>
    </hierarchy>
    """
    report = audit_mobile_xml(xml, platform=MobilePlatform.ANDROID)
    assert report.passed is False
    assert [v.rule_id for v in report.violations] == [RULE_MISSING_LABEL]
    assert report.violations[0].element_id == "com.example:id/hidden_text_row"


def test_ios_button_with_child_static_text_does_not_false_positive() -> None:
    xml = """
    <AppiumAUT>
      <XCUIElementTypeButton label="" name="" enabled="true" visible="true" x="10" y="10" width="120" height="48">
        <XCUIElementTypeStaticText label="Continue" value="Continue" visible="true" x="20" y="20" width="100" height="28" />
      </XCUIElementTypeButton>
    </AppiumAUT>
    """
    report = audit_mobile_xml(xml, platform=MobilePlatform.IOS)
    assert report.passed is True
    assert report.checked_elements == 1


def test_android_icon_button_missing_label_triggers_violation() -> None:
    xml = """
    <hierarchy rotation="0">
      <android.widget.ImageButton
          resource-id="com.example:id/share_icon"
          text=""
          content-desc=""
          clickable="true"
          enabled="true"
          bounds="[20,40][80,100]" />
    </hierarchy>
    """
    report = audit_mobile_xml(xml, platform=MobilePlatform.ANDROID)
    assert report.passed is False
    assert report.violation_count == 1
    v = report.violations[0]
    assert v.rule_id == RULE_MISSING_LABEL
    assert v.impact == A11yImpact.CRITICAL
    assert v.element_id == "com.example:id/share_icon"
    assert v.element_class == "android.widget.ImageButton"
    assert v.bounds == (20, 40, 80, 100)
    assert "contentDescription" in v.suggestion or "content-desc" in v.suggestion


def test_ios_icon_button_and_unlabeled_switch_trigger_missing_label() -> None:
    xml = """
    <AppiumAUT>
      <XCUIElementTypeButton label="" name="" enabled="true" visible="true" x="10" y="10" width="48" height="48" />
      <XCUIElementTypeSwitch label="" name="" value="0" enabled="true" visible="true" x="10" y="80" width="51" height="44" />
    </AppiumAUT>
    """
    report = audit_mobile_xml(xml, platform=MobilePlatform.IOS)
    assert report.passed is False
    assert report.violation_count == 2
    assert all(v.rule_id == RULE_MISSING_LABEL for v in report.violations)
    assert report.violations[0].element_class == "XCUIElementTypeButton"
    assert report.violations[0].bounds == (10, 10, 58, 58)
    assert report.violations[1].element_class == "XCUIElementTypeSwitch"
    assert "accessibilityLabel" in report.violations[0].suggestion


def test_android_touch_target_size_density_1_and_boundary() -> None:
    assert ANDROID_MIN_TOUCH_TARGET_DP == 48.0
    xml = """
    <hierarchy rotation="0">
      <android.widget.Button
          resource-id="com.example:id/exact_boundary"
          text="OK"
          clickable="true"
          enabled="true"
          bounds="[0,0][48,48]" />
      <android.widget.Button
          resource-id="com.example:id/too_narrow"
          text="X"
          clickable="true"
          enabled="true"
          bounds="[60,0][107,48]" />
      <android.widget.Button
          resource-id="com.example:id/too_short"
          text="Y"
          clickable="true"
          enabled="true"
          bounds="[120,0][180,47]" />
    </hierarchy>
    """
    report = audit_mobile_xml(xml, platform=MobilePlatform.ANDROID, density=1.0)
    assert report.passed is False
    assert report.violation_count == 2
    assert [v.element_id for v in report.violations] == [
        "com.example:id/too_narrow",
        "com.example:id/too_short",
    ]
    for v in report.violations:
        assert v.rule_id == RULE_TOUCH_TARGET_SIZE
        assert v.impact == A11yImpact.SERIOUS
        assert "48dp" in v.message
        assert v.suggestion


def test_android_touch_target_size_density_3_and_exact_boundary() -> None:
    xml = """
    <hierarchy rotation="0">
      <android.widget.Button
          resource-id="com.example:id/exact_48dp_at_3x"
          text="Exact"
          clickable="true"
          enabled="true"
          bounds="[0,0][144,144]" />
      <android.widget.Button
          resource-id="com.example:id/undersized_at_3x"
          text="Small"
          clickable="true"
          enabled="true"
          bounds="[0,200][143,344]" />
    </hierarchy>
    """
    report = audit_mobile_xml(xml, platform=MobilePlatform.ANDROID, density=3.0)
    assert report.passed is False
    assert report.violation_count == 1
    v = report.violations[0]
    assert v.rule_id == RULE_TOUCH_TARGET_SIZE
    assert v.element_id == "com.example:id/undersized_at_3x"
    assert v.bounds == (0, 200, 143, 344)


def test_ios_touch_target_size_and_exact_boundary() -> None:
    assert IOS_MIN_TOUCH_TARGET_PT == 44.0
    xml = """
    <AppiumAUT>
      <XCUIElementTypeButton name="exact_44pt" label="Exact" enabled="true" visible="true" x="0" y="0" width="44" height="44" />
      <XCUIElementTypeButton name="small_btn" label="Small" enabled="true" visible="true" x="0" y="60" width="43" height="44" />
      <XCUIElementTypeLink name="short_link" label="Terms" enabled="true" visible="true" x="0" y="120" width="100" height="32" />
    </AppiumAUT>
    """
    report = audit_mobile_xml(xml, platform=MobilePlatform.IOS)
    assert report.passed is False
    assert report.violation_count == 2
    assert [v.element_id for v in report.violations] == ["small_btn", "short_link"]
    assert all(v.rule_id == RULE_TOUCH_TARGET_SIZE for v in report.violations)
    assert all("44pt" in v.message for v in report.violations)


def test_ios_touch_target_size_with_custom_scale() -> None:
    xml = """
    <AppiumAUT>
      <XCUIElementTypeButton name="exact_2x" label="OK" enabled="true" visible="true" x="0" y="0" width="88" height="88" />
      <XCUIElementTypeButton name="small_2x" label="Tiny" enabled="true" visible="true" x="0" y="100" width="87" height="88" />
    </AppiumAUT>
    """
    report = audit_mobile_xml(xml, platform=MobilePlatform.IOS, scale=2.0)
    assert report.passed is False
    assert [v.element_id for v in report.violations] == ["small_2x"]


def test_ignores_hidden_disabled_zero_area_and_offscreen_elements() -> None:
    android_xml = """
    <hierarchy rotation="0">
      <android.widget.ImageButton clickable="true" enabled="false" bounds="[0,0][20,20]" />
      <android.widget.ImageButton clickable="true" enabled="true" displayed="false" bounds="[0,0][20,20]" />
      <android.widget.ImageButton clickable="true" enabled="true" bounds="[0,0][0,0]" />
      <android.widget.ImageButton clickable="true" enabled="true" bounds="[-60,10][-10,40]" />
      <android.widget.LinearLayout displayed="false" bounds="[0,0][100,100]">
        <android.widget.ImageButton clickable="true" enabled="true" bounds="[0,0][20,20]" />
      </android.widget.LinearLayout>
    </hierarchy>
    """
    report_android = audit_mobile_xml(android_xml, platform=MobilePlatform.ANDROID)
    assert report_android.passed is True
    assert report_android.checked_elements == 0

    ios_xml = """
    <AppiumAUT>
      <XCUIElementTypeButton enabled="false" visible="true" x="0" y="0" width="20" height="20" />
      <XCUIElementTypeButton enabled="true" visible="false" x="0" y="0" width="20" height="20" />
      <XCUIElementTypeButton enabled="true" visible="true" x="0" y="0" width="0" height="44" />
      <XCUIElementTypeButton enabled="true" visible="true" x="-100" y="0" width="40" height="40" />
    </AppiumAUT>
    """
    report_ios = audit_mobile_xml(ios_xml, platform=MobilePlatform.IOS)
    assert report_ios.passed is True
    assert report_ios.checked_elements == 0


def test_android_duplicate_resource_id_ignores_empty_and_non_interactive() -> None:
    xml = """
    <hierarchy rotation="0">
      <android.widget.TextView resource-id="com.example:id/label" text="A" clickable="false" bounds="[0,0][100,50]" />
      <android.widget.TextView resource-id="com.example:id/label" text="B" clickable="false" bounds="[0,60][100,110]" />
      <android.widget.Button resource-id="" text="First Empty" clickable="true" enabled="true" bounds="[0,120][120,180]" />
      <android.widget.Button resource-id="   " text="Second Empty" clickable="true" enabled="true" bounds="[0,200][120,260]" />
      <android.widget.Button resource-id="com.example:id/action" text="Buy" clickable="true" enabled="true" bounds="[0,280][120,340]" />
      <android.widget.Button resource-id="com.example:id/action" text="Sell" clickable="true" enabled="true" bounds="[140,280][260,340]" />
    </hierarchy>
    """
    report = audit_mobile_xml(xml, platform=MobilePlatform.ANDROID)
    assert report.passed is False
    assert report.violation_count == 1
    v = report.violations[0]
    assert v.rule_id == RULE_DUPLICATE_ID
    assert v.impact == A11yImpact.MODERATE
    assert v.element_id == "com.example:id/action"
    assert v.bounds == (140, 280, 260, 340)
    assert "com.example:id/action" in v.suggestion


def test_ios_duplicate_accessibility_name_ignores_empty() -> None:
    xml = """
    <AppiumAUT>
      <XCUIElementTypeButton name="" label="First" enabled="true" visible="true" x="0" y="0" width="100" height="44" />
      <XCUIElementTypeButton name="" label="Second" enabled="true" visible="true" x="0" y="60" width="100" height="44" />
      <XCUIElementTypeButton name="cta_btn" label="Confirm" enabled="true" visible="true" x="0" y="120" width="100" height="44" />
      <XCUIElementTypeButton name="cta_btn" label="Cancel" enabled="true" visible="true" x="120" y="120" width="100" height="44" />
    </AppiumAUT>
    """
    report = audit_mobile_xml(xml, platform=MobilePlatform.IOS)
    assert report.passed is False
    assert report.violation_count == 1
    v = report.violations[0]
    assert v.rule_id == RULE_DUPLICATE_ID
    assert v.impact == A11yImpact.MODERATE
    assert v.element_id == "cta_btn"
    assert v.bounds == (120, 120, 220, 164)


def test_min_impact_filtering() -> None:
    xml = """
    <hierarchy rotation="0">
      <android.widget.ImageButton
          resource-id="com.example:id/dup_btn"
          text=""
          content-desc=""
          clickable="true"
          enabled="true"
          bounds="[0,0][60,60]" />
      <android.widget.Button
          resource-id="com.example:id/dup_btn"
          text="Tiny"
          clickable="true"
          enabled="true"
          bounds="[100,0][130,30]" />
    </hierarchy>
    """
    moderate_report = audit_mobile_xml(
        xml, platform=MobilePlatform.ANDROID, min_impact=A11yImpact.MODERATE
    )
    assert {v.rule_id for v in moderate_report.violations} == {
        RULE_MISSING_LABEL,
        RULE_TOUCH_TARGET_SIZE,
        RULE_DUPLICATE_ID,
    }
    assert moderate_report.passed is False

    serious_report = audit_mobile_xml(xml, platform=MobilePlatform.ANDROID, min_impact="serious")
    assert {v.rule_id for v in serious_report.violations} == {
        RULE_MISSING_LABEL,
        RULE_TOUCH_TARGET_SIZE,
    }
    assert serious_report.min_impact == A11yImpact.SERIOUS
    assert serious_report.passed is False

    critical_report = audit_mobile_xml(
        xml, platform=MobilePlatform.ANDROID, min_impact=A11yImpact.CRITICAL
    )
    assert [v.rule_id for v in critical_report.violations] == [RULE_MISSING_LABEL]
    assert critical_report.passed is False

    # Moderate-only screen passes when min_impact=SERIOUS
    dup_only_xml = """
    <hierarchy rotation="0">
      <android.widget.Button resource-id="com.example:id/same" text="One" clickable="true" bounds="[0,0][100,60]" />
      <android.widget.Button resource-id="com.example:id/same" text="Two" clickable="true" bounds="[0,80][100,140]" />
    </hierarchy>
    """
    filtered_pass = audit_mobile_xml(
        dup_only_xml, platform=MobilePlatform.ANDROID, min_impact=A11yImpact.SERIOUS
    )
    assert filtered_pass.passed is True
    assert filtered_pass.violation_count == 0


def test_rules_subset_and_unknown_rule_validation() -> None:
    xml = """
    <hierarchy rotation="0">
      <android.widget.ImageButton clickable="true" enabled="true" bounds="[0,0][20,20]" />
    </hierarchy>
    """
    report = audit_mobile_xml(
        xml,
        platform=MobilePlatform.ANDROID,
        rules={RULE_TOUCH_TARGET_SIZE},
    )
    assert report.checked_rules == [RULE_TOUCH_TARGET_SIZE]
    assert [v.rule_id for v in report.violations] == [RULE_TOUCH_TARGET_SIZE]

    with pytest.raises(ValueError, match="Unknown mobile a11y rule"):
        audit_mobile_xml(xml, platform=MobilePlatform.ANDROID, rules={"nonexistent/rule"})


def test_platform_auto_detection_and_validation() -> None:
    android_rep = audit_mobile_xml(CLEAN_ANDROID_XML)
    assert android_rep.platform == MobilePlatform.ANDROID
    assert android_rep.passed is True

    ios_rep = audit_mobile_xml(CLEAN_IOS_XML)
    assert ios_rep.platform == MobilePlatform.IOS
    assert ios_rep.passed is True

    with pytest.raises(ValueError, match="not 'web'"):
        audit_mobile_xml(CLEAN_ANDROID_XML, platform=MobilePlatform.WEB)

    with pytest.raises(ValueError, match="density must be greater than 0"):
        audit_mobile_xml(CLEAN_ANDROID_XML, density=0)


def test_empty_and_malformed_xml_handling() -> None:
    empty_report = audit_mobile_xml("   \n\t  ", platform=MobilePlatform.IOS, screen="Blank")
    assert empty_report.passed is True
    assert empty_report.platform == MobilePlatform.IOS
    assert empty_report.screen == "Blank"
    assert empty_report.total_elements == 0
    assert empty_report.checked_elements == 0
    assert empty_report.violation_count == 0

    with pytest.raises(ValueError, match="Malformed mobile view hierarchy XML"):
        audit_mobile_xml("<hierarchy><android.widget.Button", platform=MobilePlatform.ANDROID)


def test_auditor_class_and_audit_driver_offline() -> None:
    class _StubMobileDriver:
        platform = MobilePlatform.ANDROID

        def page_source(self) -> str:
            return CLEAN_ANDROID_XML

        def current_url(self) -> str:
            return "com.example/.CheckoutActivity"

    auditor = MobileA11yAuditor(min_impact=A11yImpact.SERIOUS, density=1.0)
    report = auditor.audit_driver(_StubMobileDriver())
    assert report.passed is True
    assert report.platform == MobilePlatform.ANDROID
    assert report.screen == "com.example/.CheckoutActivity"
    assert report.min_impact == A11yImpact.SERIOUS

    with pytest.raises(TypeError, match="page_source"):
        auditor.audit_driver(object())


def test_mobile_a11y_reexport_module_matches_a11y() -> None:
    import reinwright_mobile.a11y as a11y_mod
    import reinwright_mobile.mobile_a11y as alias_mod

    assert set(alias_mod.__all__) == set(a11y_mod.__all__)
    for symbol in a11y_mod.__all__:
        assert getattr(alias_mod, symbol) is getattr(a11y_mod, symbol)


def test_audit_driver_platform_aware_density_detection_android_vs_ios() -> None:
    android_3x_xml = """
    <hierarchy rotation="0">
      <android.widget.Button
          resource-id="com.example:id/exact_48dp_at_3x"
          text="Exact"
          clickable="true"
          enabled="true"
          bounds="[0,0][144,144]" />
      <android.widget.Button
          resource-id="com.example:id/undersized_at_3x"
          text="Small"
          clickable="true"
          enabled="true"
          bounds="[0,200][143,344]" />
    </hierarchy>
    """

    class _AndroidDriverWithDensity:
        platform = MobilePlatform.ANDROID
        display_density = 3.0

        def page_source(self) -> str:
            return android_3x_xml

        def current_url(self) -> str:
            return "android://com.example/.CheckoutActivity"

    auditor = MobileA11yAuditor()
    android_report = auditor.audit_driver(_AndroidDriverWithDensity())
    assert android_report.passed is False
    assert [v.element_id for v in android_report.violations] == ["com.example:id/undersized_at_3x"]
    assert android_report.violations[0].rule_id == RULE_TOUCH_TARGET_SIZE

    # iOS XCUITest coordinates are already in logical points (44x44pt).
    # Even if driver exposes display_density=3.0 (e.g. Retina pixel ratio),
    # iOS auditing MUST ignore driver.display_density unless explicit scale is passed.
    class _IOSDriverWithDensity:
        platform = MobilePlatform.IOS
        display_density = 3.0

        def page_source(self) -> str:
            return CLEAN_IOS_XML

        def current_url(self) -> str:
            return "ios://com.example.shop/Checkout"

    ios_report = auditor.audit_driver(_IOSDriverWithDensity())
    assert ios_report.passed is True
    assert ios_report.violations == []

    # When explicit scale=2.0 IS supplied on iOS, it is honored (44 / 2.0 = 22pt < 44pt)
    ios_scaled = auditor.audit_driver(_IOSDriverWithDensity(), scale=2.0)
    assert ios_scaled.passed is False
    assert any(v.rule_id == RULE_TOUCH_TARGET_SIZE for v in ios_scaled.violations)

    # Even without driver.platform attribute, XML platform auto-detection ignores density on iOS
    class _PlatformlessIOSDriver:
        display_density = 3.0

        def page_source(self) -> str:
            return CLEAN_IOS_XML

    assert auditor.audit_driver(_PlatformlessIOSDriver()).passed is True
