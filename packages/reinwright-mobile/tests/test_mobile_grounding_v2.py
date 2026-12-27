"""Comprehensive offline tests for Grounding v2 (`reinwright_mobile.grounding`).

Covers:
1. Public API boundary & lazy Pillow loading (zero `reinwright.core.*` / `reinwright.harness.*` imports).
2. iOS XCUITest `visible="false"` SwiftUI / React Native container traversal & hidden leaf suppression.
3. Clickable `XCUIElementTypeStaticText` and `XCUIElementTypeImage` heuristics.
4. Eliminating ambiguous iOS `accessibility_id = label` fallback & duplicate identifier disambiguation.
5. Android & iOS list row context (`ElementMark.context`).
6. Offscreen element summaries (`PageSnapshot.offscreen_summary` & `extract_offscreen_summary_from_xml`).
7. Android viewport inference excluding offscreen children of scrollable containers.
8. WebView bounds extraction + WebView SoM & action marker coordinate offset pixel verification.
"""

from __future__ import annotations

import ast
import io
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from PIL import Image
from reinwright_mobile.grounding import (
    MobileGrounding,
    _infer_viewport_from_xml,
    _infer_window_viewport_from_root,
    annotate_mobile_screenshot,
    draw_mobile_action_marker,
    extract_offscreen_summary_from_xml,
    extract_page_text_from_xml,
    extract_webview_bounds_from_xml,
    parse_mobile_xml,
)
from reinwright_mobile.types import MobilePlatform
from reinwright_mobile.xml_safe import safe_parse_xml

from conftest import make_png_bytes
from reinwright.types import BoundingBox, ElementMark

_SRC_DIR = Path(__file__).resolve().parents[1] / "src" / "reinwright_mobile"


# ---------------------------------------------------------------------------
# 1. Public API boundary & lazy Pillow loading
# ---------------------------------------------------------------------------


class TestPublicApiBoundaryAndLazyPillow:
    def test_grounding_and_xml_safe_have_zero_private_reinwright_or_toplevel_pil_imports(
        self,
    ) -> None:
        for filename in ("grounding.py", "xml_safe.py"):
            source = (_SRC_DIR / filename).read_text(encoding="utf-8")
            tree = ast.parse(source, filename=filename)

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        assert not alias.name.startswith("reinwright.core"), (
                            f"{filename} imports private {alias.name}"
                        )
                        assert not alias.name.startswith("reinwright.harness"), (
                            f"{filename} imports private {alias.name}"
                        )
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    assert not mod.startswith("reinwright.core"), (
                        f"{filename} imports from private {mod}"
                    )
                    assert not mod.startswith("reinwright.harness"), (
                        f"{filename} imports from private {mod}"
                    )
                    if mod == "reinwright" or mod.startswith("reinwright."):
                        for alias in node.names:
                            assert not alias.name.startswith("_"), (
                                f"{filename} imports private symbol {alias.name} from {mod}"
                            )

            # Ensure no top-level runtime PIL imports (only TYPE_CHECKING or lazy function imports)
            for stmt in tree.body:
                if isinstance(stmt, ast.Import):
                    for alias in stmt.names:
                        assert not alias.name.startswith("PIL")
                elif isinstance(stmt, ast.ImportFrom):
                    assert not (stmt.module or "").startswith("PIL")

    def test_xml_grounding_works_without_pillow_and_annotation_raises_actionable_error(
        self,
    ) -> None:
        xml = (
            '<hierarchy rotation="0">'
            '<android.widget.FrameLayout bounds="[0,0][1080,1920]" displayed="true">'
            '<android.widget.Button text="Continue" clickable="true" enabled="true" '
            'displayed="true" bounds="[40,200][1040,320]"/>'
            "</android.widget.FrameLayout>"
            "</hierarchy>"
        )
        png = make_png_bytes(width=100, height=100)
        mark = ElementMark(
            mark_id=1,
            tag="button",
            text="Continue",
            bbox=BoundingBox(x=10.0, y=10.0, width=40.0, height=20.0),
        )

        with patch.dict(sys.modules, {"PIL": None, "PIL.Image": None, "PIL.ImageDraw": None, "PIL.ImageFont": None}):
            marks = parse_mobile_xml(xml, platform=MobilePlatform.ANDROID)
            assert len(marks) == 1
            assert "Continue" in extract_page_text_from_xml(xml, MobilePlatform.ANDROID)
            assert extract_webview_bounds_from_xml(xml, MobilePlatform.ANDROID) is None
            assert extract_offscreen_summary_from_xml(xml, platform=MobilePlatform.ANDROID) == []
            snap = MobileGrounding(platform=MobilePlatform.ANDROID).build_snapshot(
                xml_source=xml,
                screenshot_png=None,
            )
            assert len(snap.marks) == 1

            with pytest.raises(ImportError, match="Pillow is required"):
                annotate_mobile_screenshot(png, [mark])
            with pytest.raises(ImportError, match="Pillow is required"):
                draw_mobile_action_marker(png, 20.0, 20.0, label="tap")


# ---------------------------------------------------------------------------
# 2. iOS XCUITest visible="false" container traversal & hidden leaf suppression
# ---------------------------------------------------------------------------


class TestIOSVisibleFalseContainers:
    def test_swiftui_rn_visible_false_containers_still_emit_visible_true_children(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <AppiumAUT>
          <XCUIElementTypeApplication type="XCUIElementTypeApplication" x="0" y="0" width="390" height="844" visible="true">
            <XCUIElementTypeWindow type="XCUIElementTypeWindow" x="0" y="0" width="390" height="844" visible="true">
              <XCUIElementTypeNavigationBar type="XCUIElementTypeNavigationBar" x="0" y="44" width="390" height="44" visible="false">
                <XCUIElementTypeButton type="XCUIElementTypeButton" name="back_nav_btn" label="Back" x="8" y="48" width="60" height="36" visible="true" enabled="true"/>
              </XCUIElementTypeNavigationBar>
              <XCUIElementTypeScrollView type="XCUIElementTypeScrollView" x="0" y="88" width="390" height="670" visible="false">
                <XCUIElementTypeOther type="XCUIElementTypeOther" x="0" y="88" width="390" height="670" visible="false">
                  <XCUIElementTypeGroup type="XCUIElementTypeGroup" x="16" y="100" width="358" height="200">
                    <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Visible Banner" x="16" y="104" width="200" height="24" visible="true"/>
                    <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Implicitly Hidden Text" x="16" y="130" width="200" height="24"/>
                    <XCUIElementTypeButton type="XCUIElementTypeButton" name="cta_buy" label="Buy Now" x="16" y="160" width="358" height="48" visible="true" enabled="true"/>
                    <XCUIElementTypeButton type="XCUIElementTypeButton" name="implicit_hidden_btn" label="Implicitly Hidden Btn" x="16" y="220" width="358" height="48" enabled="true"/>
                    <XCUIElementTypeButton type="XCUIElementTypeButton" name="explicit_hidden_btn" label="Explicitly Hidden Btn" x="16" y="280" width="358" height="48" visible="false" enabled="true">
                      <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Inside Hidden Button" x="20" y="284" width="200" height="24" visible="true" hittable="true"/>
                    </XCUIElementTypeButton>
                  </XCUIElementTypeGroup>
                </XCUIElementTypeOther>
              </XCUIElementTypeScrollView>
              <XCUIElementTypeTabBar type="XCUIElementTypeTabBar" x="0" y="760" width="390" height="84" visible="false">
                <XCUIElementTypeButton type="XCUIElementTypeButton" name="tab_profile" label="Profile" x="290" y="770" width="80" height="44" visible="true" enabled="true"/>
              </XCUIElementTypeTabBar>
            </XCUIElementTypeWindow>
          </XCUIElementTypeApplication>
        </AppiumAUT>"""

        marks = parse_mobile_xml(xml, platform=MobilePlatform.IOS)
        names = [m.text for m in marks]
        assert names == ["Back", "Buy Now", "Profile"]
        assert [m.accessibility_id for m in marks] == ["back_nav_btn", "cta_buy", "tab_profile"]

        # Hidden buttons (implicit under hidden ancestor, explicit visible="false", and children of hidden buttons) must NOT leak
        assert "Implicitly Hidden Btn" not in names
        assert "Explicitly Hidden Btn" not in names
        assert "Inside Hidden Button" not in names

        # Page text extraction follows the same container visibility rules
        page_text = extract_page_text_from_xml(xml, MobilePlatform.IOS)
        assert "Visible Banner" in page_text
        assert "Buy Now" in page_text
        assert "Profile" in page_text
        assert "Implicitly Hidden Text" not in page_text
        assert "Explicitly Hidden Btn" not in page_text
        assert "Inside Hidden Button" not in page_text


# ---------------------------------------------------------------------------
# 3. Clickable XCUIElementTypeStaticText & XCUIElementTypeImage
# ---------------------------------------------------------------------------


class TestIOSClickableStaticTextAndImage:
    def test_clickable_static_text_all_heuristics_and_non_interactive_suppression(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <AppiumAUT>
          <XCUIElementTypeApplication type="XCUIElementTypeApplication" x="0" y="0" width="390" height="844" visible="true">
            <XCUIElementTypeWindow type="XCUIElementTypeWindow" x="0" y="0" width="390" height="844" visible="true">
              <XCUIElementTypeOther type="XCUIElementTypeOther" x="0" y="0" width="390" height="844" visible="true" accessible="false">
                <!-- Non-interactive heading (like IOS_SAMPLE_XML) -->
                <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Checkout" name="Checkout" value="Checkout" x="20" y="50" width="200" height="30" visible="true" enabled="true" accessible="true"/>
                <!-- Non-interactive header trait even with distinct testID -->
                <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Summary" name="summary_header_id" traits="Header" x="20" y="90" width="200" height="30" visible="true" enabled="true"/>
                <!-- (a) hittable="true" -->
                <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Tap Gesture Text" name="Tap Gesture Text" value="Tap Gesture Text" hittable="true" x="20" y="130" width="200" height="32" visible="true" enabled="true"/>
                <!-- (b) clickable="true" -->
                <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Clickable Text" name="Clickable Text" value="Clickable Text" clickable="true" x="20" y="170" width="200" height="32" visible="true" enabled="true"/>
                <!-- (c) interactive traits -->
                <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Terms Link" name="Terms Link" traits="StaticText, Link" x="20" y="210" width="200" height="32" visible="true" enabled="true"/>
                <!-- (d) distinct accessibilityIdentifier (name != label and name != value) -->
                <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Forgot Password?" name="forgot_password_cta" value="Forgot Password?" x="20" y="250" width="200" height="32" visible="true" enabled="true"/>
                <!-- (e) direct clickable XCUIElementTypeOther wrapper with no other interactive descendants -->
                <XCUIElementTypeOther type="XCUIElementTypeOther" clickable="true" x="20" y="290" width="220" height="44" visible="true" enabled="true">
                  <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="TouchableOpacity Label" name="TouchableOpacity Label" value="TouchableOpacity Label" x="24" y="298" width="210" height="28" visible="true" enabled="true"/>
                </XCUIElementTypeOther>
                <!-- Disabled hittable text MUST be ignored -->
                <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Disabled Tap" hittable="true" x="20" y="340" width="200" height="32" visible="true" enabled="false"/>
                <!-- StaticText inside already-emitted Button MUST NOT duplicate -->
                <XCUIElementTypeButton type="XCUIElementTypeButton" name="submit_btn" label="Submit" x="20" y="390" width="200" height="44" visible="true" enabled="true">
                  <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Submit" name="submit_inner_txt" hittable="true" x="30" y="400" width="180" height="24" visible="true" enabled="true"/>
                </XCUIElementTypeButton>
                <!-- XCUIElementTypeOther wrapper WITH another interactive descendant must NOT mark sibling StaticText -->
                <XCUIElementTypeOther type="XCUIElementTypeOther" accessible="true" x="20" y="450" width="350" height="80" visible="true" enabled="true">
                  <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Form Hint" name="Form Hint" value="Form Hint" x="20" y="455" width="200" height="24" visible="true" enabled="true"/>
                  <XCUIElementTypeButton type="XCUIElementTypeButton" name="help_btn" label="Help" x="260" y="455" width="80" height="44" visible="true" enabled="true"/>
                </XCUIElementTypeOther>
              </XCUIElementTypeOther>
            </XCUIElementTypeWindow>
          </XCUIElementTypeApplication>
        </AppiumAUT>"""

        marks = parse_mobile_xml(xml, platform=MobilePlatform.IOS)
        by_text = {m.text: m for m in marks}

        assert list(by_text.keys()) == [
            "Tap Gesture Text",
            "Clickable Text",
            "Terms Link",
            "Forgot Password?",
            "TouchableOpacity Label",
            "Submit",
            "Help",
        ]
        for lbl in (
            "Tap Gesture Text",
            "Clickable Text",
            "Terms Link",
            "Forgot Password?",
            "TouchableOpacity Label",
        ):
            assert by_text[lbl].tag == "button"
            assert by_text[lbl].role == "button"
            assert by_text[lbl].element_class == "XCUIElementTypeStaticText"

        assert by_text["Forgot Password?"].accessibility_id == "forgot_password_cta"
        assert by_text["Forgot Password?"].selector == "~forgot_password_cta"
        assert "Checkout" not in by_text
        assert "Summary" not in by_text
        assert "Disabled Tap" not in by_text
        assert "Form Hint" not in by_text

    def test_clickable_ios_images_and_decorative_image_suppression(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <AppiumAUT>
          <XCUIElementTypeApplication type="XCUIElementTypeApplication" x="0" y="0" width="390" height="844" visible="true">
            <XCUIElementTypeWindow type="XCUIElementTypeWindow" x="0" y="0" width="390" height="844" visible="true">
              <!-- Decorative non-accessible image -> ignored -->
              <XCUIElementTypeImage type="XCUIElementTypeImage" name="hero_bg" x="0" y="0" width="390" height="120" visible="true" enabled="true" accessible="false"/>
              <!-- Hittable image -->
              <XCUIElementTypeImage type="XCUIElementTypeImage" name="cart_icon" label="Cart" hittable="true" x="330" y="50" width="44" height="44" visible="true" enabled="true"/>
              <!-- Accessible labeled image -->
              <XCUIElementTypeImage type="XCUIElementTypeImage" name="avatar_img" label="User Profile" accessible="true" x="16" y="50" width="44" height="44" visible="true" enabled="true"/>
              <!-- Image with button trait -->
              <XCUIElementTypeImage type="XCUIElementTypeImage" label="Share" traits="Image, Button" x="260" y="50" width="44" height="44" visible="true" enabled="true"/>
              <!-- Disabled clickable image -> ignored -->
              <XCUIElementTypeImage type="XCUIElementTypeImage" label="Locked" clickable="true" x="100" y="50" width="44" height="44" visible="true" enabled="false"/>
              <!-- Image nested inside Button -> must NOT duplicate -->
              <XCUIElementTypeButton type="XCUIElementTypeButton" name="fav_btn" label="Favorite" x="16" y="150" width="120" height="44" visible="true" enabled="true">
                <XCUIElementTypeImage type="XCUIElementTypeImage" name="heart_icon" label="Heart" accessible="true" hittable="true" x="20" y="160" width="24" height="24" visible="true" enabled="true"/>
              </XCUIElementTypeButton>
            </XCUIElementTypeWindow>
          </XCUIElementTypeApplication>
        </AppiumAUT>"""

        marks = parse_mobile_xml(xml, platform=MobilePlatform.IOS)
        assert [m.text for m in marks] == ["Cart", "User Profile", "Share", "Favorite"]

        cart, avatar, share, fav = marks
        for img_mark in (cart, avatar, share):
            assert img_mark.tag == "image"
            assert img_mark.role == "button"
            assert img_mark.element_class == "XCUIElementTypeImage"

        assert cart.accessibility_id == "cart_icon"
        assert avatar.accessibility_id == "avatar_img"
        # Share has no `name` attr -> must NOT fall back to label as accessibility_id
        assert share.accessibility_id is None
        assert share.selector == share.platform_xpath
        assert fav.tag == "button"


# ---------------------------------------------------------------------------
# 4. Eliminating ambiguous iOS accessibility_id & duplicate disambiguation
# ---------------------------------------------------------------------------


class TestDuplicateIdentifierDisambiguation:
    def test_ios_never_falls_back_to_label_and_disambiguates_duplicate_names(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <AppiumAUT>
          <XCUIElementTypeApplication type="XCUIElementTypeApplication" x="0" y="0" width="390" height="844" visible="true">
            <XCUIElementTypeWindow type="XCUIElementTypeWindow" x="0" y="0" width="390" height="844" visible="true">
              <XCUIElementTypeButton type="XCUIElementTypeButton" label="Label Only Button" x="20" y="60" width="200" height="44" visible="true" enabled="true"/>
              <XCUIElementTypeButton type="XCUIElementTypeButton" name="unique_checkout_btn" label="Checkout" x="20" y="110" width="200" height="44" visible="true" enabled="true"/>
              <XCUIElementTypeTable type="XCUIElementTypeTable" x="0" y="170" width="390" height="600" visible="true">
                <XCUIElementTypeCell type="XCUIElementTypeCell" x="0" y="170" width="390" height="100" visible="false">
                  <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Item A" x="16" y="180" width="150" height="24" visible="true"/>
                  <XCUIElementTypeButton type="XCUIElementTypeButton" name="add_to_cart" label="Add to Cart" x="220" y="180" width="150" height="44" visible="true" enabled="true"/>
                </XCUIElementTypeCell>
                <XCUIElementTypeCell type="XCUIElementTypeCell" x="0" y="280" width="390" height="100" visible="false">
                  <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Item B" x="16" y="290" width="150" height="24" visible="true"/>
                  <XCUIElementTypeButton type="XCUIElementTypeButton" name="add_to_cart" label="Add to Cart" x="220" y="290" width="150" height="44" visible="true" enabled="true"/>
                </XCUIElementTypeCell>
                <XCUIElementTypeCell type="XCUIElementTypeCell" x="0" y="390" width="390" height="100" visible="false">
                  <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Item C" x="16" y="400" width="150" height="24" visible="true"/>
                  <XCUIElementTypeButton type="XCUIElementTypeButton" name="add_to_cart" label="Add to Cart" x="220" y="400" width="150" height="44" visible="true" enabled="true"/>
                </XCUIElementTypeCell>
              </XCUIElementTypeTable>
            </XCUIElementTypeWindow>
          </XCUIElementTypeApplication>
        </AppiumAUT>"""

        marks = parse_mobile_xml(xml, platform=MobilePlatform.IOS)
        assert len(marks) == 5

        label_only, checkout, add1, add2, add3 = marks
        # Label-only button must NEVER set accessibility_id=label
        assert label_only.accessibility_id is None
        assert label_only.selector == label_only.platform_xpath

        # Unique name preserves ~accessibility_id
        assert checkout.accessibility_id == "unique_checkout_btn"
        assert checkout.selector == "~unique_checkout_btn"

        # Colliding names across list rows are cleared to None and use distinct indexed xpaths
        for idx, add_btn in enumerate((add1, add2, add3), start=1):
            assert add_btn.accessibility_id is None
            assert add_btn.platform_xpath is not None
            assert f"XCUIElementTypeCell[{idx}]/XCUIElementTypeButton[1]" in add_btn.platform_xpath
            assert add_btn.selector == add_btn.platform_xpath

        assert len({add1.selector, add2.selector, add3.selector}) == 3

    def test_android_disambiguates_duplicate_content_desc_and_resource_id(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.FrameLayout bounds="[0,0][1080,1920]" displayed="true">
            <android.widget.Button
                class="android.widget.Button"
                resource-id="com.shop:id/checkout_btn"
                content-desc="Proceed to Checkout"
                text="Checkout"
                clickable="true" enabled="true" displayed="true"
                bounds="[40,60][1040,180]"/>
            <androidx.recyclerview.widget.RecyclerView bounds="[0,200][1080,1920]" displayed="true">
              <android.view.ViewGroup bounds="[0,200][1080,500]" displayed="true">
                <android.widget.TextView text="Backpack" bounds="[40,220][500,280]" displayed="true"/>
                <android.widget.Button
                    class="android.widget.Button"
                    resource-id="com.shop:id/add_btn"
                    content-desc="Add to Cart"
                    text="Add to Cart"
                    clickable="true" enabled="true" displayed="true"
                    bounds="[600,220][1040,340]"/>
              </android.view.ViewGroup>
              <android.view.ViewGroup bounds="[0,520][1080,820]" displayed="true">
                <android.widget.TextView text="Bike Light" bounds="[40,540][500,600]" displayed="true"/>
                <android.widget.Button
                    class="android.widget.Button"
                    resource-id="com.shop:id/add_btn"
                    content-desc="Add to Cart"
                    text="Add to Cart"
                    clickable="true" enabled="true" displayed="true"
                    bounds="[600,540][1040,660]"/>
              </android.view.ViewGroup>
            </androidx.recyclerview.widget.RecyclerView>
          </android.widget.FrameLayout>
        </hierarchy>"""

        marks = parse_mobile_xml(xml, platform=MobilePlatform.ANDROID)
        assert len(marks) == 3
        checkout, add1, add2 = marks

        # Unique button untouched
        assert checkout.accessibility_id == "Proceed to Checkout"
        assert checkout.resource_id == "com.shop:id/checkout_btn"
        assert checkout.selector == "~Proceed to Checkout"

        # Colliding buttons fall back to unambiguous tree-indexed xpath
        assert add1.accessibility_id is None
        assert add1.resource_id is None
        assert add2.accessibility_id is None
        assert add2.resource_id is None
        assert add1.selector == add1.platform_xpath
        assert add2.selector == add2.platform_xpath
        assert add1.selector != add2.selector


# ---------------------------------------------------------------------------
# 5. List row context (ElementMark.context) on Android & iOS
# ---------------------------------------------------------------------------


class TestListRowContext:
    def test_android_recyclerview_and_listview_populate_mark_context(self) -> None:
        long_desc = " ".join(f"DetailWord{i}" for i in range(40))
        xml = f"""<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.FrameLayout bounds="[0,0][1080,1920]" displayed="true">
            <androidx.recyclerview.widget.RecyclerView bounds="[0,100][1080,1200]" displayed="true">
              <android.view.ViewGroup bounds="[0,100][1080,420]" displayed="true">
                <android.widget.TextView text="Sauce Labs Backpack" bounds="[40,120][600,180]" displayed="true"/>
                <android.widget.TextView text="$29.99" bounds="[40,190][300,240]" displayed="true"/>
                <android.widget.TextView text="Hidden note" bounds="[40,250][300,280]" displayed="false"/>
                <android.widget.Button text="Add to Cart" clickable="true" enabled="true" displayed="true" bounds="[40,290][420,390]"/>
                <android.widget.Button text="Save" clickable="true" enabled="true" displayed="true" bounds="[460,290][700,390]"/>
              </android.view.ViewGroup>
              <android.view.ViewGroup bounds="[0,440][1080,760]" displayed="true">
                <android.widget.TextView text="{long_desc}" bounds="[40,460][1000,560]" displayed="true"/>
                <android.widget.Button text="Add to Cart" clickable="true" enabled="true" displayed="true" bounds="[40,600][420,700]"/>
              </android.view.ViewGroup>
            </androidx.recyclerview.widget.RecyclerView>
            <android.widget.Button text="Outside List" clickable="true" enabled="true" displayed="true" bounds="[40,1300][400,1400]"/>
          </android.widget.FrameLayout>
        </hierarchy>"""

        marks = parse_mobile_xml(xml, platform=MobilePlatform.ANDROID)
        add_row1, save_row1, add_row2, outside = marks

        assert add_row1.text == "Add to Cart"
        assert add_row1.context == "Sauce Labs Backpack $29.99"
        assert "Hidden note" not in add_row1.context
        assert "Add to Cart" not in add_row1.context
        assert "Save" not in add_row1.context

        assert save_row1.context == "Sauce Labs Backpack $29.99"

        assert len(add_row2.context) <= 120
        assert add_row2.context.startswith("DetailWord0 DetailWord1")

        # Button outside list container has empty context
        assert outside.context == ""

    def test_ios_table_and_collection_view_populate_mark_context(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <AppiumAUT>
          <XCUIElementTypeApplication type="XCUIElementTypeApplication" x="0" y="0" width="390" height="844" visible="true">
            <XCUIElementTypeWindow type="XCUIElementTypeWindow" x="0" y="0" width="390" height="844" visible="true">
              <XCUIElementTypeTable type="XCUIElementTypeTable" x="0" y="80" width="390" height="320" visible="false">
                <XCUIElementTypeCell type="XCUIElementTypeCell" x="0" y="80" width="390" height="140" visible="false">
                  <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Sauce Labs Backpack" x="16" y="90" width="240" height="24" visible="true"/>
                  <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="$29.99" x="16" y="120" width="80" height="20" visible="true"/>
                  <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Internal Hidden" x="16" y="140" width="80" height="20"/>
                  <XCUIElementTypeButton type="XCUIElementTypeButton" label="Add to Cart" x="16" y="160" width="160" height="44" visible="true" enabled="true"/>
                </XCUIElementTypeCell>
              </XCUIElementTypeTable>
              <XCUIElementTypeCollectionView type="XCUIElementTypeCollectionView" x="0" y="420" width="390" height="340" visible="true">
                <XCUIElementTypeCell type="XCUIElementTypeCell" name="card_2" label="Sauce Labs Fleece Jacket" x="0" y="420" width="390" height="140" visible="true">
                  <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="$49.99" x="16" y="460" width="80" height="20" visible="true"/>
                  <XCUIElementTypeButton type="XCUIElementTypeButton" name="buy_jacket" label="Add to Cart" x="16" y="490" width="160" height="44" visible="true" enabled="true"/>
                </XCUIElementTypeCell>
              </XCUIElementTypeCollectionView>
            </XCUIElementTypeWindow>
          </XCUIElementTypeApplication>
        </AppiumAUT>"""

        marks = parse_mobile_xml(xml, platform=MobilePlatform.IOS)
        by_ctx = [(m.tag, m.text, m.context) for m in marks]

        assert ("button", "Add to Cart", "Sauce Labs Backpack $29.99") in by_ctx
        assert ("button", "Add to Cart", "Sauce Labs Fleece Jacket $49.99") in by_ctx
        # Cell itself must not duplicate its own title into context
        cell_marks = [m for m in marks if m.tag == "cell"]
        assert len(cell_marks) == 1
        assert cell_marks[0].context == ""


# ---------------------------------------------------------------------------
# 6. PageSnapshot.offscreen_summary
# ---------------------------------------------------------------------------


class TestOffscreenSummary:
    def test_android_and_ios_offscreen_summary_directions_dedup_and_cap(self) -> None:
        android_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.FrameLayout bounds="[0,0][1080,1920]" displayed="true">
            <android.widget.EditText text="Search" hint="Search" clickable="true" displayed="true" bounds="[40,-200][1040,-60]"/>
            <android.widget.Button text="Prev Slide" clickable="true" displayed="true" bounds="[-400,400][-40,520]"/>
            <android.widget.Button text="Visible CTA" clickable="true" displayed="true" bounds="[40,300][1040,420]"/>
            <android.widget.Button text="Next Slide" clickable="true" displayed="true" bounds="[1120,400][1480,520]"/>
            <android.widget.Button text="Checkout" clickable="true" displayed="true" bounds="[40,2100][1040,2220]"/>
            <android.widget.Button text="Checkout" clickable="true" displayed="true" bounds="[40,2300][1040,2420]"/>
            <android.widget.Button text="Hidden Below" clickable="true" displayed="false" bounds="[40,2500][1040,2620]"/>
            <android.widget.TextView text="Order Summary" heading="true" displayed="true" bounds="[40,2650][600,2720]"/>
          </android.widget.FrameLayout>
        </hierarchy>"""

        snap = MobileGrounding(platform=MobilePlatform.ANDROID).build_snapshot(
            xml_source=android_xml,
            screenshot_png=None,
            url="android://com.shop/.Main",
        )
        assert [m.text for m in snap.marks] == ["Visible CTA"]
        assert snap.offscreen_summary == [
            "above: <input> Search",
            "left: <button> Prev Slide",
            "right: <button> Next Slide",
            "below: <button> Checkout",
            "below: <heading> Order Summary",
        ]
        # Helper matches snapshot
        assert (
            extract_offscreen_summary_from_xml(android_xml, platform=MobilePlatform.ANDROID)
            == snap.offscreen_summary
        )

        # Verify cap at 20 entries when many offscreen items exist
        many_buttons = "".join(
            f'<android.widget.Button text="Item {i}" clickable="true" displayed="true" '
            f'bounds="[40,{2000 + i * 120}][1040,{2100 + i * 120}]"/>'
            for i in range(30)
        )
        capped_xml = (
            '<hierarchy rotation="0">'
            '<android.widget.FrameLayout bounds="[0,0][1080,1920]" displayed="true">'
            f"{many_buttons}"
            "</android.widget.FrameLayout></hierarchy>"
        )
        capped_snap = MobileGrounding(platform=MobilePlatform.ANDROID).build_snapshot(
            xml_source=capped_xml,
            screenshot_png=None,
        )
        assert len(capped_snap.offscreen_summary) == 20
        assert capped_snap.offscreen_summary[0] == "below: <button> Item 0"
        assert capped_snap.offscreen_summary[-1] == "below: <button> Item 19"

    def test_ios_offscreen_summary_all_directions_and_header(self) -> None:
        ios_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <AppiumAUT>
          <XCUIElementTypeApplication type="XCUIElementTypeApplication" x="0" y="0" width="390" height="844" visible="true">
            <XCUIElementTypeWindow type="XCUIElementTypeWindow" x="0" y="0" width="390" height="844" visible="true">
              <XCUIElementTypeSearchField type="XCUIElementTypeSearchField" label="Search" x="16" y="-80" width="358" height="40" visible="true"/>
              <XCUIElementTypeButton type="XCUIElementTypeButton" label="Prev" x="-120" y="200" width="80" height="44" visible="true"/>
              <XCUIElementTypeButton type="XCUIElementTypeButton" label="OnScreen" x="16" y="200" width="200" height="44" visible="true"/>
              <XCUIElementTypeButton type="XCUIElementTypeButton" label="Next" x="420" y="200" width="80" height="44" visible="true"/>
              <XCUIElementTypeStaticText type="XCUIElementTypeStaticText" label="Billing Section" traits="Header" x="16" y="900" width="200" height="30" visible="true"/>
              <XCUIElementTypeButton type="XCUIElementTypeButton" label="Place Order" x="16" y="950" width="358" height="48" visible="true"/>
              <XCUIElementTypeButton type="XCUIElementTypeButton" label="Hidden Offscreen" x="16" y="1020" width="358" height="48" visible="false"/>
            </XCUIElementTypeWindow>
          </XCUIElementTypeApplication>
        </AppiumAUT>"""

        snap = MobileGrounding(platform=MobilePlatform.IOS).build_snapshot(
            xml_source=ios_xml,
            screenshot_png=None,
        )
        assert [m.text for m in snap.marks] == ["OnScreen"]
        assert snap.offscreen_summary == [
            "above: <input> Search",
            "left: <button> Prev",
            "right: <button> Next",
            "below: <heading> Billing Section",
            "below: <button> Place Order",
        ]


# ---------------------------------------------------------------------------
# 7. Android viewport inference must not be inflated by scrollable children
# ---------------------------------------------------------------------------


class TestAndroidViewportInferenceScrollableContainers:
    @pytest.mark.parametrize(
        "scroll_cls",
        [
            "android.widget.ScrollView",
            "androidx.core.widget.NestedScrollView",
            "android.widget.HorizontalScrollView",
            "androidx.recyclerview.widget.RecyclerView",
            "android.widget.ListView",
            "android.widget.GridView",
            "androidx.viewpager.widget.ViewPager",
            "androidx.viewpager2.widget.ViewPager2",
            "android.webkit.WebView",
        ],
    )
    def test_scrollable_container_offscreen_children_do_not_inflate_viewport(
        self,
        scroll_cls: str,
    ) -> None:
        xml = f"""<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.FrameLayout bounds="[0,0][1080,1920]" displayed="true">
            <node class="{scroll_cls}" bounds="[0,120][1080,1920]" scrollable="true" displayed="true">
              <android.widget.LinearLayout bounds="[0,120][3200,4500]" displayed="true">
                <android.widget.Button text="Top Visible" clickable="true" displayed="true" bounds="[40,160][1040,280]"/>
                <android.widget.Button text="Way Below" clickable="true" displayed="true" bounds="[40,4100][1040,4250]"/>
                <android.widget.Button text="Way Right" clickable="true" displayed="true" bounds="[2500,200][3100,320]"/>
              </android.widget.LinearLayout>
            </node>
          </android.widget.FrameLayout>
        </hierarchy>"""

        root = safe_parse_xml(xml)
        assert _infer_window_viewport_from_root(root, MobilePlatform.ANDROID) == (1080, 1920)
        assert _infer_viewport_from_xml(xml, MobilePlatform.ANDROID) == (1080, 1920)

        # Without a screenshot, build_snapshot must still infer 1080x1920 and filter y=4100 / x=2500
        snap = MobileGrounding(platform=MobilePlatform.ANDROID).build_snapshot(
            xml_source=xml,
            screenshot_png=None,
        )
        assert (snap.viewport_width, snap.viewport_height) == (1080, 1920)
        assert [m.text for m in snap.marks] == ["Top Visible"]
        assert "below: <button> Way Below" in snap.offscreen_summary
        assert "right: <button> Way Right" in snap.offscreen_summary

    def test_scrollview_without_outer_framelayout_bounds_still_clips_to_scrollview_frame(
        self,
    ) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.FrameLayout displayed="true">
            <android.widget.Toolbar bounds="[0,0][1080,168]" displayed="true"/>
            <android.widget.ScrollView bounds="[0,168][1080,2200]" scrollable="true" displayed="true">
              <android.widget.LinearLayout bounds="[0,168][1080,5000]" displayed="true">
                <android.widget.Button text="Far Bottom" clickable="true" displayed="true" bounds="[40,4800][1040,4920]"/>
              </android.widget.LinearLayout>
            </android.widget.ScrollView>
          </android.widget.FrameLayout>
        </hierarchy>"""

        assert _infer_viewport_from_xml(xml, MobilePlatform.ANDROID) == (1080, 2200)


# ---------------------------------------------------------------------------
# 8. WebView bounds extraction & SoM / Action Marker coordinate offset
# ---------------------------------------------------------------------------


def _rgb_pixel(img: Image.Image, x: int, y: int) -> tuple[int, int, int]:
    px = img.getpixel((x, y))
    assert isinstance(px, tuple) and len(px) >= 3
    return int(px[0]), int(px[1]), int(px[2])


class TestWebViewBoundsAndSomOffset:
    def test_extract_webview_bounds_android_and_ios(self) -> None:
        android_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy rotation="0">
          <android.widget.FrameLayout bounds="[0,0][1080,1920]" displayed="true">
            <android.widget.Toolbar bounds="[0,0][1080,200]" displayed="true"/>
            <android.webkit.WebView bounds="[0,200][1080,1800]" displayed="true"/>
            <android.webkit.WebView bounds="[0,1800][1080,1920]" displayed="false"/>
            <node class="android.webkit.WebView" bounds="[0,1800][200,1900]" displayed="true"/>
          </android.widget.FrameLayout>
        </hierarchy>"""

        wv_android = extract_webview_bounds_from_xml(android_xml, MobilePlatform.ANDROID)
        assert wv_android == BoundingBox(x=0.0, y=200.0, width=1080.0, height=1600.0)

        ios_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <AppiumAUT>
          <XCUIElementTypeApplication type="XCUIElementTypeApplication" x="0" y="0" width="390" height="844" visible="true">
            <XCUIElementTypeWindow type="XCUIElementTypeWindow" x="0" y="0" width="390" height="844" visible="true">
              <XCUIElementTypeOther type="XCUIElementTypeOther" x="0" y="0" width="390" height="844" visible="false">
                <XCUIElementTypeWebView type="XCUIElementTypeWebView" x="0" y="88" width="390" height="722" visible="true"/>
                <XCUIElementTypeWebView type="XCUIElementTypeWebView" x="0" y="0" width="390" height="844" visible="false"/>
              </XCUIElementTypeOther>
            </XCUIElementTypeWindow>
          </XCUIElementTypeApplication>
        </AppiumAUT>"""

        wv_ios = extract_webview_bounds_from_xml(ios_xml, MobilePlatform.IOS)
        assert wv_ios == BoundingBox(x=0.0, y=88.0, width=390.0, height=722.0)

        assert extract_webview_bounds_from_xml("<hierarchy/>", MobilePlatform.ANDROID) is None

    def test_annotate_mobile_screenshot_webview_offset_shifts_boxes_accurately(self) -> None:
        # Full-device screenshot 400x800 (pure white); native header occupies y=0..120;
        # WebView content occupies (x=20..380, y=120..720) -> content_width=360, content_height=600.
        raw_png = make_png_bytes(width=400, height=800, color=(255, 255, 255))
        # WebView DOM mark in CSS viewport 180x300 (2x DPR into 360x600 content rect):
        # CSS rect (20, 40, w=80, h=40) -> pixel rect x=[20+40..20+200]=[60..220], y=[120+80..120+160]=[200..280]
        wv_mark = ElementMark(
            mark_id=1,
            tag="button",
            text="Pay",
            bbox=BoundingBox(x=20.0, y=40.0, width=80.0, height=40.0),
        )

        annotated = annotate_mobile_screenshot(
            raw_png,
            [wv_mark],
            viewport_width=180,
            viewport_height=300,
            offset_x=20.0,
            offset_y=120.0,
            content_width=360.0,
            content_height=600.0,
        )

        with Image.open(io.BytesIO(annotated)) as img:
            assert img.size == (400, 800)
            # Center of shifted box (x=140, y=240) MUST be tinted by SoM overlay
            assert _rgb_pixel(img, 140, 240) != (255, 255, 255)
            # Top border of shifted box (x=140, y=200) MUST be colored
            assert _rgb_pixel(img, 140, 200) != (255, 255, 255)
            # Unshifted CSS/scaled location inside native header (x=100, y=80) MUST remain pure white
            assert _rgb_pixel(img, 100, 80) == (255, 255, 255)

        # Also test omitted content_width / content_height defaulting to (img_w - offset_x, img_h - offset_y)
        # Screenshot 400x800, offset_y=150 -> effective content rect 400x650; viewport 400x650 (1:1).
        # Mark (50, 50, 100, 60) -> pixel rect x=[50..150], y=[200..260]
        wv_mark_1x = ElementMark(
            mark_id=2,
            tag="button",
            text="Confirm",
            bbox=BoundingBox(x=50.0, y=50.0, width=100.0, height=60.0),
        )
        annotated_inferred = annotate_mobile_screenshot(
            raw_png,
            [wv_mark_1x],
            viewport_width=400,
            viewport_height=650,
            offset_y=150.0,
        )
        with Image.open(io.BytesIO(annotated_inferred)) as img2:
            # Inside shifted box (x=100, y=230) is tinted
            assert _rgb_pixel(img2, 100, 230) != (255, 255, 255)
            # Unshifted (x=100, y=80) remains pure white
            assert _rgb_pixel(img2, 100, 80) == (255, 255, 255)

    def test_draw_mobile_action_marker_respects_webview_offset(self) -> None:
        raw_png = make_png_bytes(width=400, height=800, color=(255, 255, 255))
        # Tap CSS point (100, 50) inside 200x300 WebView rendered at offset_y=200 with content 400x600 (2x)
        # Expected pixel center: (200, 200 + 100) = (200, 300)
        marked = draw_mobile_action_marker(
            raw_png,
            100.0,
            50.0,
            label="tap #1",
            viewport_width=200,
            viewport_height=300,
            offset_x=0.0,
            offset_y=200.0,
            content_width=400.0,
            content_height=600.0,
        )

        with Image.open(io.BytesIO(marked)) as img:
            assert img.size == (400, 800)
            # Crimson center dot at (200, 300)
            r, g, b = _rgb_pixel(img, 200, 300)
            assert r > 180 and g < 80 and b < 80
            # Unshifted position (200, 100) remains untouched pure white
            assert _rgb_pixel(img, 200, 100) == (255, 255, 255)
