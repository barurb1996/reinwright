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

from reinwright.core.grounding import draw_som_overlay
from reinwright.types import BoundingBox, ElementMark, PageSnapshot
from reinwright_mobile.types import MobilePlatform
from reinwright_mobile.xml_safe import safe_parse_xml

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


def _is_bbox_in_viewport(
    bbox: BoundingBox,
    viewport_width: int | None,
    viewport_height: int | None,
) -> bool:
    """Return True when `bbox` intersects the visible viewport `[0, 0, vw, vh]`."""
    if bbox.x + bbox.width <= 0.0 or bbox.y + bbox.height <= 0.0:
        return False
    if viewport_width is not None and viewport_width > 0 and bbox.x >= viewport_width:
        return False
    return not (viewport_height is not None and viewport_height > 0 and bbox.y >= viewport_height)


def _infer_window_viewport_from_root(
    root: ET.Element,
    platform: MobilePlatform,
) -> tuple[int, int] | None:
    """Infer root window bounds for offscreen filtering when explicit viewport is omitted."""
    if platform == MobilePlatform.IOS:
        max_w = 0
        max_h = 0
        for elem in root.iter():
            elem_type = (elem.attrib.get("type") or elem.tag or "").strip()
            if elem_type in ("XCUIElementTypeApplication", "XCUIElementTypeWindow"):
                x = _float_attr(elem.attrib, "x", 0.0)
                y = _float_attr(elem.attrib, "y", 0.0)
                w = _float_attr(elem.attrib, "width", 0.0)
                h = _float_attr(elem.attrib, "height", 0.0)
                if w > 0.0 and h > 0.0:
                    max_w = max(max_w, int(round(x + w)))
                    max_h = max(max_h, int(round(y + h)))
        if max_w >= 50 and max_h >= 50:
            return max_w, max_h
        return None

    if root.tag == "hierarchy":
        max_w = 0
        max_h = 0
        container_count = 0
        for child in root:
            elem_class = (child.attrib.get("class") or child.tag or "").strip()
            short_cls = _short_class_name(elem_class)
            bbox = parse_android_bounds(child.attrib.get("bounds", ""))
            if bbox is None:
                continue
            if short_cls not in _ANDROID_CONTAINER_CLASSES:
                return None
            container_count += 1
            max_w = max(max_w, int(round(bbox.x + bbox.width)))
            max_h = max(max_h, int(round(bbox.y + bbox.height)))
        if container_count > 0 and max_w >= 200 and max_h >= 200:
            return max_w, max_h
    return None


def _parse_android_tree(
    root: ET.Element,
    *,
    max_elements: int,
    viewport_width: int | None = None,
    viewport_height: int | None = None,
) -> list[ElementMark]:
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
            if bbox is not None and _is_bbox_in_viewport(bbox, viewport_width, viewport_height):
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


def _parse_ios_tree(
    root: ET.Element,
    *,
    max_elements: int,
    viewport_width: int | None = None,
    viewport_height: int | None = None,
) -> list[ElementMark]:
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
            bbox = (
                BoundingBox(x=x, y=y, width=width, height=height)
                if width >= 2.0 and height >= 2.0
                else None
            )
            if bbox is not None and _is_bbox_in_viewport(bbox, viewport_width, viewport_height):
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
                            bbox=bbox,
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


def _parse_marks_from_root(
    root: ET.Element,
    *,
    platform: MobilePlatform,
    max_elements: int = 120,
    viewport_width: int | None = None,
    viewport_height: int | None = None,
) -> list[ElementMark]:
    """Parse an already-parsed XML `ET.Element` root into numbered `ElementMark`s."""
    vw, vh = viewport_width, viewport_height
    if vw is None or vh is None:
        win_vp = _infer_window_viewport_from_root(root, platform)
        if win_vp is not None:
            vw = vw if vw is not None else win_vp[0]
            vh = vh if vh is not None else win_vp[1]

    limit = max(1, int(max_elements))
    if platform == MobilePlatform.IOS:
        return _parse_ios_tree(
            root,
            max_elements=limit,
            viewport_width=vw,
            viewport_height=vh,
        )
    return _parse_android_tree(
        root,
        max_elements=limit,
        viewport_width=vw,
        viewport_height=vh,
    )


def parse_mobile_xml(
    xml_source: str,
    *,
    platform: MobilePlatform | None = None,
    max_elements: int = 120,
    viewport_width: int | None = None,
    viewport_height: int | None = None,
) -> list[ElementMark]:
    """Parse Android UIAutomator2 or iOS XCUITest XML into numbered `ElementMark`s."""
    if not xml_source or not xml_source.strip():
        return []
    try:
        root = safe_parse_xml(xml_source)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid mobile XML view hierarchy: {exc}") from exc

    resolved_platform = platform if platform is not None else detect_mobile_platform(xml_source)
    return _parse_marks_from_root(
        root,
        platform=resolved_platform,
        max_elements=max_elements,
        viewport_width=viewport_width,
        viewport_height=viewport_height,
    )


def _extract_page_text_from_root(
    root: ET.Element,
    platform: MobilePlatform,
) -> str:
    """Deterministically extract visible screen text from a parsed XML `ET.Element` root."""
    lines: list[str] = []

    def _append_line(candidate: str) -> None:
        cleaned = " ".join(candidate.split()).strip()
        if not cleaned:
            return
        if not lines or lines[-1] != cleaned:
            lines.append(cleaned)

    if platform == MobilePlatform.IOS:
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
    return _extract_page_text_from_root(root, resolved_platform)


def _infer_viewport_from_root(
    root: ET.Element,
    platform: MobilePlatform,
) -> tuple[int, int] | None:
    """Infer logical screen `(width, height)` by computing `max(x + w)` and `max(y + h)` on a parsed root."""
    if platform == MobilePlatform.IOS:
        win_w = 0
        win_h = 0
        all_w = 0
        all_h = 0
        for elem in root.iter():
            attrs = elem.attrib
            x = _float_attr(attrs, "x", 0.0)
            y = _float_attr(attrs, "y", 0.0)
            w = _float_attr(attrs, "width", 0.0)
            h = _float_attr(attrs, "height", 0.0)
            if w <= 0.0 or h <= 0.0:
                continue
            right = int(round(x + w))
            bottom = int(round(y + h))
            elem_type = (attrs.get("type") or elem.tag or "").strip()
            if elem_type in ("XCUIElementTypeApplication", "XCUIElementTypeWindow"):
                if right > win_w:
                    win_w = right
                if bottom > win_h:
                    win_h = bottom
            if right > all_w:
                all_w = right
            if bottom > all_h:
                all_h = bottom
        if win_w >= 50 and win_h >= 50:
            return win_w, win_h
        if all_w >= 50 and all_h >= 50:
            return all_w, all_h
        return None

    max_w = 0
    max_h = 0
    for elem in root.iter():
        bbox = parse_android_bounds(elem.attrib.get("bounds", ""))
        if bbox is None:
            continue
        right = int(round(bbox.x + bbox.width))
        bottom = int(round(bbox.y + bbox.height))
        if right > max_w:
            max_w = right
        if bottom > max_h:
            max_h = bottom
    if max_w >= 50 and max_h >= 50:
        return max_w, max_h
    return None


def _infer_viewport_from_xml(
    xml_source: str,
    platform: MobilePlatform,
) -> tuple[int, int] | None:
    """Infer logical screen `(width, height)` by computing `max(x + w)` and `max(y + h)` across the XML tree."""
    if not xml_source or not xml_source.strip():
        return None
    try:
        root = safe_parse_xml(xml_source)
    except ET.ParseError:
        return None
    return _infer_viewport_from_root(root, platform)


def _resolve_ios_logical_viewport(
    *,
    inferred_xml_vp: tuple[int, int] | None,
    screenshot_size: tuple[int, int] | None,
    scale_factor: float | None = None,
) -> tuple[int, int] | None:
    """Resolve iOS logical point viewport `(width, height)` reconciling XML points and Retina pixels."""
    if screenshot_size is not None and scale_factor is not None and scale_factor > 0.0:
        img_w, img_h = screenshot_size
        return max(1, int(round(img_w / scale_factor))), max(1, int(round(img_h / scale_factor)))

    if inferred_xml_vp is not None and screenshot_size is not None:
        xml_w, xml_h = inferred_xml_vp
        img_w, img_h = screenshot_size
        rx = img_w / float(xml_w) if xml_w > 0 else 1.0
        ry = img_h / float(xml_h) if xml_h > 0 else 1.0
        # When XML aspect ratio aligns with screenshot pixels (e.g. 390x844 vs 1170x2532 -> 3x),
        # the XML dimensions are the exact logical viewport in points.
        if max(rx, ry) > 0 and abs(rx - ry) / max(rx, ry) <= 0.15:
            return xml_w, xml_h
        # Otherwise XML only had partial elements (no full Application/Window node): pick the
        # largest standard iOS Retina scale factor (3x, 2x, 1x) whose logical screen fits them.
        for candidate_scale in (3, 2, 1):
            logical_w = int(round(img_w / candidate_scale))
            logical_h = int(round(img_h / candidate_scale))
            if logical_w >= xml_w and logical_h >= xml_h:
                return logical_w, logical_h
        return xml_w, xml_h

    if inferred_xml_vp is not None:
        return inferred_xml_vp

    if screenshot_size is not None:
        img_w, img_h = screenshot_size
        if img_w >= 1080 and img_h >= 1920 and img_w % 3 == 0 and img_h % 3 == 0:
            return img_w // 3, img_h // 3
        if img_w >= 640 and img_h >= 960 and img_w % 2 == 0 and img_h % 2 == 0:
            return img_w // 2, img_h // 2
        return img_w, img_h

    return None


def annotate_mobile_screenshot(
    screenshot_png: bytes,
    marks: Sequence[ElementMark],
    *,
    viewport_width: int | None = None,
    viewport_height: int | None = None,
    scale_factor: float | None = None,
) -> bytes:
    """Overlay numbered Set-of-Mark boxes onto a mobile PNG screenshot via Pillow."""
    vw, vh = viewport_width, viewport_height
    if (vw is None or vh is None) and scale_factor is not None and scale_factor > 0.0:
        with contextlib.suppress(Exception):
            from PIL import Image

            with Image.open(io.BytesIO(screenshot_png)) as img:
                vw = vw if vw is not None else max(1, int(round(img.width / scale_factor)))
                vh = vh if vh is not None else max(1, int(round(img.height / scale_factor)))
    return draw_som_overlay(
        screenshot_png,
        marks,
        viewport_width=vw,
        viewport_height=vh,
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
        viewport_width: int | None = None,
        viewport_height: int | None = None,
    ) -> list[ElementMark]:
        """Parse `xml_source` into numbered `ElementMark` objects."""
        resolved = platform if platform is not None else self.platform
        return parse_mobile_xml(
            xml_source,
            platform=resolved,
            max_elements=self.max_elements,
            viewport_width=viewport_width,
            viewport_height=viewport_height,
        )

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
        scale_factor: float | None = None,
    ) -> PageSnapshot:
        """Build a complete `PageSnapshot` from raw mobile XML and an optional PNG screenshot."""
        resolved_platform = (
            platform
            if platform is not None
            else (self.platform if self.platform is not None else detect_mobile_platform(xml_source))
        )

        # Parse the XML view hierarchy ONCE and reuse the ElementTree root across all passes.
        root: ET.Element | None = None
        if xml_source and xml_source.strip():
            try:
                root = safe_parse_xml(xml_source)
            except ET.ParseError as exc:
                raise ValueError(f"Invalid mobile XML view hierarchy: {exc}") from exc

        text_excerpt = (
            _extract_page_text_from_root(root, resolved_platform) if root is not None else ""
        )

        screenshot_size: tuple[int, int] | None = None
        if screenshot_png:
            with contextlib.suppress(Exception):
                from PIL import Image

                with Image.open(io.BytesIO(screenshot_png)) as img:
                    screenshot_size = (img.width, img.height)

        vw, vh = viewport_width, viewport_height
        if vw is None or vh is None:
            if resolved_platform == MobilePlatform.IOS:
                inferred = (
                    _infer_viewport_from_root(root, resolved_platform) if root is not None else None
                )
                ios_vp = _resolve_ios_logical_viewport(
                    inferred_xml_vp=inferred,
                    screenshot_size=screenshot_size,
                    scale_factor=scale_factor,
                )
                if ios_vp is not None:
                    vw = vw if vw is not None else ios_vp[0]
                    vh = vh if vh is not None else ios_vp[1]
            else:
                # On Android, UIAutomator2 bounds and screenshots share physical pixel coordinates;
                # prefer screenshot_size over partial XML bounds when explicit dimensions are unset.
                chosen = screenshot_size
                if chosen is None and root is not None:
                    root_vp = _infer_window_viewport_from_root(root, resolved_platform)
                    chosen = root_vp or _infer_viewport_from_root(root, resolved_platform)
                if chosen is not None:
                    vw = vw if vw is not None else chosen[0]
                    vh = vh if vh is not None else chosen[1]

        if (vw is None or vh is None) and screenshot_size is not None:
            vw = vw if vw is not None else screenshot_size[0]
            vh = vh if vh is not None else screenshot_size[1]

        if vw is None or vh is None:
            default_w, default_h = (390, 844) if resolved_platform == MobilePlatform.IOS else (1080, 1920)
            vw = vw if vw is not None else default_w
            vh = vh if vh is not None else default_h

        marks = (
            _parse_marks_from_root(
                root,
                platform=resolved_platform,
                max_elements=self.max_elements,
                viewport_width=int(vw),
                viewport_height=int(vh),
            )
            if root is not None
            else []
        )

        screenshot_b64 = PageSnapshot.encode_png(screenshot_png)
        annotated_b64: str | None = None
        if screenshot_png is not None:
            if annotate_som and marks:
                annotated_png = annotate_mobile_screenshot(
                    screenshot_png,
                    marks,
                    viewport_width=vw,
                    viewport_height=vh,
                    scale_factor=scale_factor,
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
