"""Zero-bloat XML Set-of-Mark (SoM) grounding for Android UIAutomator2 and iOS XCUITest.

Parses native mobile view hierarchies with stdlib `xml.etree.ElementTree` and reuses
Reinwright's Pillow Set-of-Mark screenshot annotator (`reinwright.core.grounding.draw_som_overlay`)
to produce deterministic `ElementMark` and `PageSnapshot` objects.
"""

from __future__ import annotations

import contextlib
import io
import re
import xml.etree.ElementTree as ET
from collections.abc import Sequence

from PIL import Image

from reinwright.core.grounding import draw_som_overlay
from reinwright.types import BoundingBox, ElementMark, MobilePlatform, PageSnapshot
from reinwright.xml_safe import safe_parse_xml

_ANDROID_BOUNDS_RE = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")

_ANDROID_INTERACTIVE_CLASSES: frozenset[str] = frozenset(
    {
        "EditText",
        "AutoCompleteTextView",
        "MultiAutoCompleteTextView",
        "AppCompatEditText",
        "TextInputEditText",
        "Button",
        "AppCompatButton",
        "MaterialButton",
        "ImageButton",
        "AppCompatImageButton",
        "FloatingActionButton",
        "CheckBox",
        "AppCompatCheckBox",
        "CheckedTextView",
        "RadioButton",
        "AppCompatRadioButton",
        "Switch",
        "SwitchCompat",
        "SwitchMaterial",
        "ToggleButton",
        "CompoundButton",
        "Spinner",
        "AppCompatSpinner",
        "SeekBar",
        "RatingBar",
        "TabWidget",
    }
)

_ANDROID_CONTAINER_CLASSES: frozenset[str] = frozenset(
    {
        "hierarchy",
        "FrameLayout",
        "LinearLayout",
        "RelativeLayout",
        "ConstraintLayout",
        "CoordinatorLayout",
        "ViewGroup",
        "ScrollView",
        "NestedScrollView",
        "HorizontalScrollView",
        "RecyclerView",
        "ListView",
        "GridView",
        "ViewPager",
        "ViewPager2",
        "DrawerLayout",
        "CardView",
        "MaterialCardView",
        "Toolbar",
        "ActionBar",
        "View",
        "WebView",
    }
)

_IOS_INTERACTIVE_TYPES: frozenset[str] = frozenset(
    {
        "XCUIElementTypeButton",
        "XCUIElementTypeTextField",
        "XCUIElementTypeSecureTextField",
        "XCUIElementTypeSearchField",
        "XCUIElementTypeTextView",
        "XCUIElementTypeSwitch",
        "XCUIElementTypeCheckBox",
        "XCUIElementTypeRadioButton",
        "XCUIElementTypeSlider",
        "XCUIElementTypeStepper",
        "XCUIElementTypeSegmentedControl",
        "XCUIElementTypePickerWheel",
        "XCUIElementTypeLink",
        "XCUIElementTypeCell",
        "XCUIElementTypeTab",
        "XCUIElementTypeMenuItem",
        "XCUIElementTypePopUpButton",
        "XCUIElementTypeComboBox",
        "XCUIElementTypeToggle",
        "XCUIElementTypeDisclosureTriangle",
    }
)

_IOS_ROOT_SKIP_TYPES: frozenset[str] = frozenset(
    {
        "AppiumAUT",
        "XCUIElementTypeApplication",
        "XCUIElementTypeWindow",
        "XCUIElementTypeStatusBar",
        "XCUIElementTypeKeyboard",
    }
)


def _bool_attr(attrs: dict[str, str], key: str, default: bool = False) -> bool:
    raw = attrs.get(key)
    if raw is None:
        return default
    return raw.strip().lower() in ("true", "1", "yes")


def _float_attr(attrs: dict[str, str], key: str, default: float = 0.0) -> float:
    raw = attrs.get(key)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


def _short_class_name(class_name: str) -> str:
    cleaned = class_name.strip()
    if "." in cleaned:
        return cleaned.rsplit(".", 1)[-1]
    return cleaned


def detect_mobile_platform(xml_source: str) -> MobilePlatform:
    """Heuristically detect Android UIAutomator2 vs iOS XCUITest from raw XML source."""
    if not xml_source:
        return MobilePlatform.ANDROID
    if "XCUIElementType" in xml_source or "<AppiumAUT" in xml_source:
        return MobilePlatform.IOS
    if (
        "<hierarchy" in xml_source
        or "android.widget." in xml_source
        or "android.view." in xml_source
        or 'bounds="[' in xml_source
        or "resource-id=" in xml_source
        or "content-desc=" in xml_source
    ):
        return MobilePlatform.ANDROID
    return MobilePlatform.ANDROID


def parse_android_bounds(bounds: str) -> BoundingBox | None:
    """Parse an Android UIAutomator2 `bounds="[x1,y1][x2,y2]"` string into a `BoundingBox`."""
    if not bounds:
        return None
    match = _ANDROID_BOUNDS_RE.search(bounds)
    if match is None:
        return None
    x1, y1, x2, y2 = (int(match.group(i)) for i in range(1, 5))
    width = x2 - x1
    height = y2 - y1
    if width < 2 or height < 2:
        return None
    return BoundingBox(x=float(x1), y=float(y1), width=float(width), height=float(height))


def _map_android_tag_role(
    short_cls: str,
    *,
    clickable: bool,
    password: bool,
) -> tuple[str, str, str]:
    """Map an Android widget short class name to `(tag, role, input_type)`."""
    low = short_cls.lower()
    if "edittext" in low:
        return "input", "textbox", ("password" if password else "text")
    if "imagebutton" in low or "floatingactionbutton" in low or low.endswith("button"):
        return "button", "button", ""
    if "checkbox" in low or "checkedtextview" in low:
        return "input", "checkbox", "checkbox"
    if "switch" in low or "togglebutton" in low:
        return "input", "switch", "checkbox"
    if "radiobutton" in low:
        return "input", "radio", "radio"
    if "spinner" in low:
        return "select", "combobox", ""
    if "seekbar" in low or "ratingbar" in low:
        return "input", "slider", "range"
    if "textview" in low:
        return ("button" if clickable else "text"), ("button" if clickable else "text"), ""
    if "imageview" in low:
        return "image", ("button" if clickable else "img"), ""
    return (low or "view"), ("button" if clickable else ""), ""


def _map_ios_tag_role(elem_type: str) -> tuple[str, str, str]:
    """Map an iOS `XCUIElementType*` string to `(tag, role, input_type)`."""
    mapping: dict[str, tuple[str, str, str]] = {
        "XCUIElementTypeButton": ("button", "button", ""),
        "XCUIElementTypeTextField": ("input", "textbox", "text"),
        "XCUIElementTypeSearchField": ("input", "searchbox", "search"),
        "XCUIElementTypeTextView": ("textarea", "textbox", "text"),
        "XCUIElementTypeSecureTextField": ("input", "textbox", "password"),
        "XCUIElementTypeSwitch": ("input", "switch", "checkbox"),
        "XCUIElementTypeToggle": ("input", "switch", "checkbox"),
        "XCUIElementTypeCheckBox": ("input", "checkbox", "checkbox"),
        "XCUIElementTypeRadioButton": ("input", "radio", "radio"),
        "XCUIElementTypeLink": ("a", "link", ""),
        "XCUIElementTypeCell": ("cell", "listitem", ""),
        "XCUIElementTypeTab": ("tab", "tab", ""),
        "XCUIElementTypeSlider": ("input", "slider", "range"),
        "XCUIElementTypeStepper": ("input", "spinbutton", ""),
        "XCUIElementTypePickerWheel": ("select", "combobox", ""),
        "XCUIElementTypeComboBox": ("select", "combobox", ""),
        "XCUIElementTypePopUpButton": ("select", "combobox", ""),
        "XCUIElementTypeSegmentedControl": ("group", "tablist", ""),
        "XCUIElementTypeMenuItem": ("menuitem", "menuitem", ""),
    }
    if elem_type in mapping:
        return mapping[elem_type]
    stripped = elem_type.removeprefix("XCUIElementType").lower() or "element"
    return stripped, "", ""


def _collect_descendant_text_android(elem: ET.Element, *, limit: int = 120) -> str:
    """Gather concise visible descendant text for clickable Android container views."""
    parts: list[str] = []
    for child in elem.iter():
        if child is elem:
            continue
        attrs = child.attrib
        if "displayed" in attrs and not _bool_attr(attrs, "displayed", default=True):
            continue
        txt = (attrs.get("text") or attrs.get("content-desc") or "").strip()
        if txt and (not parts or parts[-1] != txt):
            parts.append(txt)
        if sum(len(p) for p in parts) >= limit:
            break
    return " ".join(parts)[:limit].strip()


def _has_interactive_ios_descendant(elem: ET.Element) -> bool:
    for child in elem.iter():
        if child is elem:
            continue
        child_type = (child.attrib.get("type") or child.tag or "").strip()
        if child_type in _IOS_INTERACTIVE_TYPES:
            return True
    return False


def _parse_android_tree(root: ET.Element, *, max_elements: int) -> list[ElementMark]:
    marks: list[ElementMark] = []

    def _visit(elem: ET.Element, xpath: str) -> None:
        if len(marks) >= max_elements:
            return
        attrs = elem.attrib
        if "displayed" in attrs and not _bool_attr(attrs, "displayed", default=True):
            return

        elem_class = (attrs.get("class") or elem.tag or "").strip()
        short_cls = _short_class_name(elem_class)

        if elem.tag != "hierarchy":
            bbox = parse_android_bounds(attrs.get("bounds", ""))
            if bbox is not None:
                clickable = _bool_attr(attrs, "clickable")
                checkable = _bool_attr(attrs, "checkable")
                long_clickable = _bool_attr(attrs, "long-clickable")
                focusable = _bool_attr(attrs, "focusable")
                enabled = _bool_attr(attrs, "enabled", default=True)
                password = _bool_attr(attrs, "password")

                resource_id = (attrs.get("resource-id") or "").strip() or None
                content_desc = (attrs.get("content-desc") or "").strip() or None
                raw_text = (attrs.get("text") or "").strip()
                raw_hint = (attrs.get("hint") or "").strip()
                showing_hint_flag = _bool_attr(attrs, "showing-hint") or (
                    raw_hint.lower() in ("true", "1", "yes")
                )
                hint_label = (
                    ""
                    if raw_hint.lower() in ("", "true", "false", "1", "0", "yes", "no")
                    else raw_hint
                )

                is_known_widget = short_cls in _ANDROID_INTERACTIVE_CLASSES
                is_container = short_cls in _ANDROID_CONTAINER_CLASSES

                is_interactive = (
                    clickable
                    or checkable
                    or long_clickable
                    or is_known_widget
                    or (
                        focusable
                        and not is_container
                        and bool(raw_text or content_desc or resource_id or hint_label)
                    )
                )

                if is_interactive:
                    text = raw_text
                    if not text and not content_desc and is_container:
                        text = _collect_descendant_text_android(elem)
                    tag, role, input_type = _map_android_tag_role(
                        short_cls, clickable=clickable, password=password
                    )
                    placeholder = ""
                    value = ""
                    if tag == "input":
                        # Android UIAutomator2 populates `text` with the placeholder string when
                        # an EditText is empty and showing its hint. When `showing-hint` is present
                        # (Android API 26+), it is authoritative — allowing user-entered values that
                        # happen to equal the hint string (`showing-hint="false"`) to still be
                        # reported as filled `value`.
                        if "showing-hint" in attrs:
                            is_placeholder_text = _bool_attr(attrs, "showing-hint")
                        else:
                            is_placeholder_text = showing_hint_flag or (
                                bool(hint_label) and text == hint_label
                            )
                        if is_placeholder_text:
                            placeholder = (hint_label or text)[:120]
                            text = ""
                            value = ""
                        else:
                            if hint_label:
                                placeholder = hint_label[:120]
                            if not password:
                                value = text[:120]

                    res_tail = resource_id.rsplit("/", 1)[-1] if resource_id else ""
                    accessible_name = (content_desc or text or placeholder or res_tail)[:120]
                    selector = (
                        f"~{content_desc}"
                        if content_desc
                        else (f"id={resource_id}" if resource_id else xpath)
                    )

                    marks.append(
                        ElementMark(
                            mark_id=len(marks) + 1,
                            tag=tag,
                            role=role,
                            name=accessible_name,
                            text=text[:120],
                            placeholder=placeholder,
                            aria_label=(content_desc or "")[:120],
                            input_type=input_type,
                            value=value,
                            selector=selector,
                            bbox=bbox,
                            disabled=not enabled,
                            visible=True,
                            accessibility_id=content_desc,
                            resource_id=resource_id,
                            element_class=elem_class or None,
                            platform_xpath=xpath,
                        )
                    )

        tag_counts: dict[str, int] = {}
        for child in elem:
            child_tag = child.tag
            idx = tag_counts.get(child_tag, 0) + 1
            tag_counts[child_tag] = idx
            _visit(child, f"{xpath}/{child_tag}[{idx}]")

    _visit(root, f"/{root.tag}")
    return marks


def _parse_ios_tree(root: ET.Element, *, max_elements: int) -> list[ElementMark]:
    marks: list[ElementMark] = []

    def _visit(elem: ET.Element, xpath: str) -> None:
        if len(marks) >= max_elements:
            return
        attrs = elem.attrib
        elem_type = (attrs.get("type") or elem.tag or "").strip()

        if (
            elem_type not in _IOS_ROOT_SKIP_TYPES
            and "visible" in attrs
            and not _bool_attr(attrs, "visible", default=True)
        ):
            return

        if elem_type not in _IOS_ROOT_SKIP_TYPES:
            x = _float_attr(attrs, "x", 0.0)
            y = _float_attr(attrs, "y", 0.0)
            width = _float_attr(attrs, "width", 0.0)
            height = _float_attr(attrs, "height", 0.0)
            if width >= 2.0 and height >= 2.0:
                enabled = _bool_attr(attrs, "enabled", default=True)
                accessible = _bool_attr(attrs, "accessible", default=False)
                name_attr = (attrs.get("name") or "").strip()
                label_attr = (attrs.get("label") or "").strip()
                value_attr = (attrs.get("value") or "").strip()

                is_interactive = elem_type in _IOS_INTERACTIVE_TYPES or (
                    elem_type == "XCUIElementTypeOther"
                    and accessible
                    and bool(name_attr or label_attr)
                    and not _has_interactive_ios_descendant(elem)
                )

                if is_interactive:
                    tag, role, input_type = _map_ios_tag_role(elem_type)
                    accessibility_id = name_attr or label_attr or None
                    display_text = (label_attr or name_attr)[:120]
                    accessible_name = (label_attr or name_attr or value_attr)[:120]
                    safe_value = (
                        "" if elem_type == "XCUIElementTypeSecureTextField" else value_attr[:120]
                    )
                    selector = f"~{accessibility_id}" if accessibility_id else xpath

                    marks.append(
                        ElementMark(
                            mark_id=len(marks) + 1,
                            tag=tag,
                            role=role,
                            name=accessible_name,
                            text=display_text,
                            aria_label=(label_attr or name_attr)[:120],
                            input_type=input_type,
                            value=safe_value,
                            selector=selector,
                            bbox=BoundingBox(x=x, y=y, width=width, height=height),
                            disabled=not enabled,
                            visible=True,
                            accessibility_id=accessibility_id,
                            resource_id=None,
                            element_class=elem_type or None,
                            platform_xpath=xpath,
                        )
                    )

        tag_counts: dict[str, int] = {}
        for child in elem:
            child_tag = child.tag
            idx = tag_counts.get(child_tag, 0) + 1
            tag_counts[child_tag] = idx
            _visit(child, f"{xpath}/{child_tag}[{idx}]")

    _visit(root, f"/{root.tag}")
    return marks


def parse_mobile_xml(
    xml_source: str,
    *,
    platform: MobilePlatform | None = None,
    max_elements: int = 120,
) -> list[ElementMark]:
    """Parse Android UIAutomator2 or iOS XCUITest XML into numbered `ElementMark`s."""
    if not xml_source or not xml_source.strip():
        return []
    try:
        root = safe_parse_xml(xml_source)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid mobile XML view hierarchy: {exc}") from exc

    resolved_platform = platform if platform is not None else detect_mobile_platform(xml_source)
    limit = max(1, int(max_elements))
    if resolved_platform == MobilePlatform.IOS:
        return _parse_ios_tree(root, max_elements=limit)
    return _parse_android_tree(root, max_elements=limit)


def extract_page_text_from_xml(
    xml_source: str,
    platform: MobilePlatform | None = None,
) -> str:
    """Deterministically extract visible screen text from a mobile XML view hierarchy."""
    if not xml_source or not xml_source.strip():
        return ""
    try:
        root = safe_parse_xml(xml_source)
    except ET.ParseError:
        return ""

    resolved_platform = platform if platform is not None else detect_mobile_platform(xml_source)
    lines: list[str] = []

    def _append_line(candidate: str) -> None:
        cleaned = " ".join(candidate.split()).strip()
        if not cleaned:
            return
        if not lines or lines[-1] != cleaned:
            lines.append(cleaned)

    if resolved_platform == MobilePlatform.IOS:
        def _walk_ios(elem: ET.Element) -> None:
            attrs = elem.attrib
            elem_type = (attrs.get("type") or elem.tag or "").strip()
            if (
                elem_type not in _IOS_ROOT_SKIP_TYPES
                and "visible" in attrs
                and not _bool_attr(attrs, "visible", default=True)
            ):
                return
            if elem_type not in _IOS_ROOT_SKIP_TYPES:
                label = (attrs.get("label") or "").strip()
                value = (
                    ""
                    if elem_type == "XCUIElementTypeSecureTextField"
                    else (attrs.get("value") or "").strip()
                )
                name = (attrs.get("name") or "").strip()
                if label:
                    _append_line(label)
                elif value and elem_type in (
                    "XCUIElementTypeStaticText",
                    "XCUIElementTypeTextField",
                    "XCUIElementTypeTextView",
                    "XCUIElementTypeSearchField",
                ):
                    _append_line(value)
                elif name and elem_type in (
                    "XCUIElementTypeStaticText",
                    "XCUIElementTypeButton",
                    "XCUIElementTypeLink",
                    "XCUIElementTypeCell",
                ):
                    _append_line(name)
            for child in elem:
                _walk_ios(child)

        _walk_ios(root)
    else:
        def _walk_android(elem: ET.Element) -> None:
            attrs = elem.attrib
            if "displayed" in attrs and not _bool_attr(attrs, "displayed", default=True):
                return
            password = _bool_attr(attrs, "password")
            text = "" if password else (attrs.get("text") or "").strip()
            content_desc = (attrs.get("content-desc") or "").strip()
            if text:
                _append_line(text)
            elif content_desc:
                _append_line(content_desc)
            for child in elem:
                _walk_android(child)

        _walk_android(root)

    return "\n".join(lines)[:4000]


def _infer_viewport_from_xml(
    xml_source: str,
    platform: MobilePlatform,
) -> tuple[int, int] | None:
    """Infer logical screen `(width, height)` from root/window XML attributes if available."""
    if not xml_source or not xml_source.strip():
        return None
    try:
        root = safe_parse_xml(xml_source)
    except ET.ParseError:
        return None

    if platform == MobilePlatform.IOS:
        for elem in root.iter():
            elem_type = (elem.attrib.get("type") or elem.tag or "").strip()
            if elem_type in ("XCUIElementTypeApplication", "XCUIElementTypeWindow"):
                w = int(round(_float_attr(elem.attrib, "width", 0.0)))
                h = int(round(_float_attr(elem.attrib, "height", 0.0)))
                if w >= 50 and h >= 50:
                    return w, h
        return None

    for elem in root.iter():
        bbox = parse_android_bounds(elem.attrib.get("bounds", ""))
        if bbox is not None and bbox.width >= 50 and bbox.height >= 50:
            return int(round(bbox.x + bbox.width)), int(round(bbox.y + bbox.height))
    return None


def annotate_mobile_screenshot(
    screenshot_png: bytes,
    marks: Sequence[ElementMark],
    *,
    viewport_width: int | None = None,
    viewport_height: int | None = None,
) -> bytes:
    """Overlay numbered Set-of-Mark boxes onto a mobile PNG screenshot via Pillow."""
    return draw_som_overlay(
        screenshot_png,
        marks,
        viewport_width=viewport_width,
        viewport_height=viewport_height,
    )


class MobileGrounding:
    """Stateful helper combining XML view-hierarchy parsing with Pillow SoM annotation."""

    def __init__(
        self,
        platform: MobilePlatform | None = None,
        *,
        max_elements: int = 120,
    ) -> None:
        self.platform = platform
        self.max_elements = max(1, int(max_elements))

    def parse_marks(
        self,
        xml_source: str,
        *,
        platform: MobilePlatform | None = None,
    ) -> list[ElementMark]:
        """Parse `xml_source` into numbered `ElementMark` objects."""
        resolved = platform if platform is not None else self.platform
        return parse_mobile_xml(xml_source, platform=resolved, max_elements=self.max_elements)

    def extract_text(
        self,
        xml_source: str,
        *,
        platform: MobilePlatform | None = None,
    ) -> str:
        """Extract visible screen text deterministically from `xml_source`."""
        resolved = platform if platform is not None else self.platform
        return extract_page_text_from_xml(xml_source, platform=resolved)

    def build_snapshot(
        self,
        *,
        xml_source: str,
        screenshot_png: bytes | None = None,
        url: str = "",
        title: str = "",
        platform: MobilePlatform | None = None,
        annotate_som: bool = True,
        viewport_width: int | None = None,
        viewport_height: int | None = None,
    ) -> PageSnapshot:
        """Build a complete `PageSnapshot` from raw mobile XML and an optional PNG screenshot."""
        resolved_platform = (
            platform
            if platform is not None
            else (self.platform if self.platform is not None else detect_mobile_platform(xml_source))
        )
        marks = self.parse_marks(xml_source, platform=resolved_platform)
        text_excerpt = self.extract_text(xml_source, platform=resolved_platform)

        vw, vh = viewport_width, viewport_height
        if vw is None or vh is None:
            inferred = _infer_viewport_from_xml(xml_source, resolved_platform)
            if inferred is not None:
                vw = vw if vw is not None else inferred[0]
                vh = vh if vh is not None else inferred[1]

        if (vw is None or vh is None) and screenshot_png:
            with contextlib.suppress(Exception), Image.open(io.BytesIO(screenshot_png)) as img:
                vw = vw if vw is not None else img.width
                vh = vh if vh is not None else img.height

        if vw is None or vh is None:
            default_w, default_h = (390, 844) if resolved_platform == MobilePlatform.IOS else (1080, 1920)
            vw = vw if vw is not None else default_w
            vh = vh if vh is not None else default_h

        screenshot_b64 = PageSnapshot.encode_png(screenshot_png)
        annotated_b64: str | None = None
        if screenshot_png is not None:
            if annotate_som and marks:
                annotated_png = annotate_mobile_screenshot(
                    screenshot_png,
                    marks,
                    viewport_width=vw,
                    viewport_height=vh,
                )
                annotated_b64 = PageSnapshot.encode_png(annotated_png)
            else:
                annotated_b64 = screenshot_b64

        return PageSnapshot(
            url=url,
            title=title,
            viewport_width=int(vw),
            viewport_height=int(vh),
            marks=marks,
            text_excerpt=text_excerpt,
            screenshot_b64=screenshot_b64,
            annotated_screenshot_b64=annotated_b64,
        )


__all__ = [
    "MobileGrounding",
    "annotate_mobile_screenshot",
    "detect_mobile_platform",
    "extract_page_text_from_xml",
    "parse_android_bounds",
    "parse_mobile_xml",
]
