"""Hardening tests for `reinwright_mobile.a11y` (moved from core audits tests)."""

from __future__ import annotations

from reinwright_mobile.a11y import (
    RULE_DUPLICATE_ID,
    RULE_MISSING_LABEL,
    RULE_TOUCH_TARGET_SIZE,
    audit_mobile_xml,
)
from reinwright_mobile.types import MobilePlatform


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
        assert report.checked_elements == 3
        by_pair = {(v.rule_id, v.element_id) for v in report.violations}
        assert (RULE_MISSING_LABEL, "com.app:id/terms_cb") in by_pair
        assert (RULE_TOUCH_TARGET_SIZE, "com.app:id/terms_cb") in by_pair
        assert (RULE_MISSING_LABEL, "com.app:id/email_input") in by_pair
        assert (RULE_TOUCH_TARGET_SIZE, "com.app:id/email_input") in by_pair
        assert not any(v.element_id == "com.app:id/notif_switch" for v in report.violations)

    def test_duplicate_id_scoped_for_android_recycler_and_template_rows(self) -> None:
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
