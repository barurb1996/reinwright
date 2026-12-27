"""Zero-bloat XML Set-of-Mark (SoM) grounding v2 for Android UIAutomator2 and iOS XCUITest.

Parses native mobile view hierarchies with stdlib ``xml.etree.ElementTree`` and renders
Set-of-Mark bounding boxes and action markers using self-contained lazy Pillow imports
(zero private ``reinwright.core.*`` dependencies) to produce deterministic ``ElementMark``
and ``PageSnapshot`` objects.
"""

from __future__ import annotations

import contextlib
import io
import re
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from PIL import ImageFont

from reinwright.types import BoundingBox, ElementMark, PageSnapshot
from reinwright_mobile.types import MobilePlatform
from reinwright_mobile.xml_safe import safe_parse_xml

DEFAULT_MAX_OFFSCREEN_SUMMARY = 20

_ANDROID_BOUNDS_RE = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")
_IOS_TRAIT_SPLIT_RE = re.compile(r"[,;\s|]+")

_SOM_PALETTE: tuple[tuple[int, int, int], ...] = (
    (220, 38, 38),  # red
    (37, 99, 235),  # blue
    (22, 163, 74),  # green
    (217, 119, 6),  # amber
    (147, 51, 234),  # purple
    (8, 145, 178),  # cyan
    (219, 39, 119),  # pink
)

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

_ANDROID_SCROLLABLE_CLASSES: frozenset[str] = frozenset(
    {
        "ScrollView",
        "NestedScrollView",
        "HorizontalScrollView",
        "RecyclerView",
        "ListView",
        "GridView",
        "ExpandableListView",
        "ViewPager",
        "ViewPager2",
        "WebView",
    }
)

_ANDROID_LIST_CONTAINER_CLASSES: frozenset[str] = frozenset(
    {
        "RecyclerView",
        "ListView",
        "GridView",
        "ExpandableListView",
    }
)

_ANDROID_CONTEXT_SKIP_CLASSES: frozenset[str] = frozenset(
    {
        "Button",
        "AppCompatButton",
        "MaterialButton",
        "ImageButton",
        "AppCompatImageButton",
        "FloatingActionButton",
        "CheckBox",
        "AppCompatCheckBox",
        "RadioButton",
        "AppCompatRadioButton",
        "Switch",
        "SwitchCompat",
        "SwitchMaterial",
        "ToggleButton",
        "CompoundButton",
        "EditText",
        "AppCompatEditText",
        "TextInputEditText",
        "AutoCompleteTextView",
        "MultiAutoCompleteTextView",
        "Spinner",
        "AppCompatSpinner",
        "SeekBar",
        "RatingBar",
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
        "ExpandableListView",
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

_IOS_SUBTREE_SKIP_TYPES: frozenset[str] = frozenset(
    {
        "XCUIElementTypeStatusBar",
        "XCUIElementTypeKeyboard",
    }
)

_IOS_SCROLLABLE_TYPES: frozenset[str] = frozenset(
    {
        "XCUIElementTypeScrollView",
        "XCUIElementTypeTable",
        "XCUIElementTypeCollectionView",
        "XCUIElementTypeWebView",
    }
)

_IOS_CONTAINER_TYPES: frozenset[str] = frozenset(
    {
        "AppiumAUT",
        "XCUIElementTypeApplication",
        "XCUIElementTypeWindow",
        "XCUIElementTypeOther",
        "XCUIElementTypeCollectionView",
        "XCUIElementTypeScrollView",
        "XCUIElementTypeTable",
        "XCUIElementTypeCell",
        "XCUIElementTypeTableRow",
        "XCUIElementTypeTableColumn",
        "XCUIElementTypeGroup",
        "XCUIElementTypeNavigationBar",
        "XCUIElementTypeTabBar",
        "XCUIElementTypeToolbar",
        "XCUIElementTypeLayoutArea",
        "XCUIElementTypeLayoutItem",
        "XCUIElementTypeSplitGroup",
        "XCUIElementTypeSheet",
        "XCUIElementTypeAlert",
        "XCUIElementTypeDialog",
        "XCUIElementTypePopover",
        "XCUIElementTypeDrawer",
        "XCUIElementTypeOutline",
        "XCUIElementTypeOutlineRow",
        "XCUIElementTypeBrowser",
        "XCUIElementTypePageIndicator",
        "XCUIElementTypeWebView",
    }
)

_IOS_LIST_CONTAINER_TYPES: frozenset[str] = frozenset(
    {
        "XCUIElementTypeTable",
        "XCUIElementTypeCollectionView",
        "XCUIElementTypeOutline",
    }
)

_IOS_ROW_TYPES: frozenset[str] = frozenset(
    {
        "XCUIElementTypeCell",
        "XCUIElementTypeTableRow",
        "XCUIElementTypeOutlineRow",
    }
)

_IOS_NON_LEAF_INTERACTIVE_TYPES: frozenset[str] = frozenset(
    {
        "XCUIElementTypeCell",
        "XCUIElementTypeSegmentedControl",
    }
)

_IOS_CONTEXT_SKIP_TYPES: frozenset[str] = frozenset(
    {
        "XCUIElementTypeButton",
        "XCUIElementTypeSwitch",
        "XCUIElementTypeToggle",
        "XCUIElementTypeCheckBox",
        "XCUIElementTypeRadioButton",
        "XCUIElementTypeTextField",
        "XCUIElementTypeSecureTextField",
        "XCUIElementTypeSearchField",
        "XCUIElementTypeTextView",
        "XCUIElementTypeSlider",
        "XCUIElementTypeStepper",
        "XCUIElementTypePickerWheel",
        "XCUIElementTypeComboBox",
        "XCUIElementTypePopUpButton",
    }
)

_IOS_INTERACTIVE_TRAITS: frozenset[str] = frozenset(
    {
        "button",
        "link",
        "tab",
        "searchfield",
        "adjustable",
        "menuitem",
    }
)

_IOS_IMAGE_INTERACTIVE_TRAITS: frozenset[str] = frozenset({"button", "link"})


def _require_pillow() -> tuple[Any, Any, Any]:
    """Lazily import Pillow modules or raise an actionable ``ImportError``."""
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError as exc:
        raise ImportError(
            "Pillow is required for mobile screenshot Set-of-Mark annotation. "
            'Install it with: pip install "pillow>=10.3.0"'
        ) from exc
    return Image, ImageDraw, ImageFont


def _load_font(size: int = 12) -> ImageFont.ImageFont | ImageFont.FreeTypeFont:
    """Return a clean default Pillow font without relying on OS-specific font paths."""
    _, _, image_font = _require_pillow()
    try:
        return image_font.load_default(size=size)
    except TypeError:  # pragma: no cover - Pillow < 10.1 fallback
        return image_font.load_default()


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


def _parse_ios_traits(attrs: dict[str, str]) -> frozenset[str]:
    """Parse XCUITest `traits` attribute into normalized lowercase tokens."""
    raw = (attrs.get("traits") or "").strip()
    if not raw:
        return frozenset()
    return frozenset(tok for tok in _IOS_TRAIT_SPLIT_RE.split(raw.lower()) if tok)


def _ios_node_visibility(
    attrs: dict[str, str],
    elem_type: str,
    ancestor_hidden: bool,
) -> tuple[bool, bool]:
    """Compute `(node_visible, child_ancestor_hidden)` for an iOS XCUITest element.

    In SwiftUI and React Native, parent containers frequently report `visible="false"`
    while child controls carry `visible="true"`. Descendants under a hidden ancestor are
    only treated as visible when they explicitly declare `visible="true"`.
    Status bars, software keyboards, and explicitly hidden `XCUIElementTypeWindow`
    subtrees are excluded cleanly.
    """
    if elem_type in _IOS_SUBTREE_SKIP_TYPES:
        return False, True
    if elem_type == "AppiumAUT":
        return True, ancestor_hidden
    if elem_type in ("XCUIElementTypeApplication", "XCUIElementTypeWindow"):
        if "visible" in attrs and not _bool_attr(attrs, "visible", default=True):
            return False, True
        return True, ancestor_hidden
    if "visible" in attrs:
        explicit = _bool_attr(attrs, "visible", default=True)
        if explicit:
            return True, False
        return False, True
    return (not ancestor_hidden), ancestor_hidden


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
        "XCUIElementTypeStaticText": ("button", "button", ""),
        "XCUIElementTypeImage": ("image", "button", ""),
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

    def _walk(node: ET.Element) -> None:
        if sum(len(p) for p in parts) >= limit:
            return
        attrs = node.attrib
        if "displayed" in attrs and not _bool_attr(attrs, "displayed", default=True):
            return
        if node is not elem and not _bool_attr(attrs, "password"):
            txt = (attrs.get("text") or attrs.get("content-desc") or "").strip()
            if txt and (not parts or parts[-1] != txt):
                parts.append(txt)
        for child in node:
            _walk(child)

    _walk(elem)
    return " ".join(parts)[:limit].strip()


def _truncate_context(parts: Sequence[str], *, limit: int = 120) -> str:
    """Join deduplicated context parts and truncate cleanly to ``<= limit`` characters."""
    joined = " ".join(parts).strip()
    if len(joined) <= limit:
        return joined
    clipped = joined[:limit].rstrip()
    if " " in clipped and len(joined) > limit and joined[limit] != " ":
        word_cut = clipped.rsplit(" ", 1)[0].rstrip()
        if word_cut:
            return word_cut
    return clipped


def _extract_row_context_android(
    row_elem: ET.Element | None,
    target_elem: ET.Element,
    own_labels: set[str],
    *,
    limit: int = 120,
) -> str:
    """Extract concise visible row title/price context from an enclosing Android list row."""
    if row_elem is None or row_elem is target_elem:
        return ""

    primary_parts: list[str] = []
    primary_seen: set[str] = set()
    fallback_parts: list[str] = []
    fallback_seen: set[str] = set()

    def _add(parts: list[str], seen: set[str], raw: str) -> None:
        cleaned = " ".join(raw.split()).strip()
        if not cleaned:
            return
        low = cleaned.lower()
        if low in own_labels or low in seen:
            return
        seen.add(low)
        parts.append(cleaned)

    def _walk(node: ET.Element) -> None:
        if node is target_elem:
            return
        attrs = node.attrib
        if "displayed" in attrs and not _bool_attr(attrs, "displayed", default=True):
            return
        if _bool_attr(attrs, "password"):
            return

        elem_class = (attrs.get("class") or node.tag or "").strip()
        short_cls = _short_class_name(elem_class)
        low_cls = short_cls.lower()
        txt = (attrs.get("text") or "").strip()
        desc = (attrs.get("content-desc") or "").strip()

        if "textview" in low_cls:
            _add(primary_parts, primary_seen, txt or desc)
        elif short_cls not in _ANDROID_CONTEXT_SKIP_CLASSES:
            if txt:
                _add(fallback_parts, fallback_seen, txt)
            elif desc:
                _add(fallback_parts, fallback_seen, desc)

        for child in node:
            _walk(child)

    _walk(row_elem)
    chosen = primary_parts if primary_parts else fallback_parts
    return _truncate_context(chosen, limit=limit)


def _extract_row_context_ios(
    row_elem: ET.Element | None,
    target_elem: ET.Element,
    own_labels: set[str],
    *,
    row_ancestor_hidden: bool = False,
    limit: int = 120,
) -> str:
    """Extract concise visible row title/price context from an enclosing iOS list row."""
    if row_elem is None or row_elem is target_elem:
        return ""

    primary_parts: list[str] = []
    primary_seen: set[str] = set()
    fallback_parts: list[str] = []
    fallback_seen: set[str] = set()

    def _add(parts: list[str], seen: set[str], raw: str) -> None:
        cleaned = " ".join(raw.split()).strip()
        if not cleaned:
            return
        low = cleaned.lower()
        if low in own_labels or low in seen:
            return
        seen.add(low)
        parts.append(cleaned)

    row_attrs = row_elem.attrib
    row_type = (row_attrs.get("type") or row_elem.tag or "").strip()
    row_label = (row_attrs.get("label") or "").strip()

    def _walk(node: ET.Element, ancestor_hidden: bool) -> None:
        if node is target_elem:
            return
        attrs = node.attrib
        elem_type = (attrs.get("type") or node.tag or "").strip()
        node_visible, child_ancestor_hidden = _ios_node_visibility(
            attrs, elem_type, ancestor_hidden
        )

        if not node_visible and elem_type not in _IOS_CONTAINER_TYPES:
            return

        if node is not row_elem and node_visible and elem_type != "XCUIElementTypeSecureTextField":
            label = (attrs.get("label") or "").strip()
            value = (attrs.get("value") or "").strip()
            name = (attrs.get("name") or "").strip()
            if elem_type == "XCUIElementTypeStaticText":
                _add(primary_parts, primary_seen, label or value or name)
            elif elem_type not in _IOS_CONTEXT_SKIP_TYPES and elem_type not in _IOS_ROOT_SKIP_TYPES:
                if label:
                    _add(fallback_parts, fallback_seen, label)
                elif name and elem_type == "XCUIElementTypeImage":
                    _add(fallback_parts, fallback_seen, name)

        for child in node:
            _walk(child, child_ancestor_hidden)

    # Descend from row_elem using its own visibility state for children
    row_visible, row_child_hidden = _ios_node_visibility(row_attrs, row_type, row_ancestor_hidden)
    for child in row_elem:
        _walk(child, row_child_hidden)

    if row_label and row_visible:
        norm_row_label = " ".join(row_label.split()).strip()
        if norm_row_label:
            low_row = norm_row_label.lower()
            joined_primary = " ".join(primary_parts).lower()
            if low_row not in own_labels and low_row not in primary_seen and low_row not in joined_primary:
                primary_parts.insert(0, norm_row_label)
                primary_seen.add(low_row)

    chosen = primary_parts if primary_parts else fallback_parts
    return _truncate_context(chosen, limit=limit)


def _has_interactive_ios_descendant(
    elem: ET.Element,
    *,
    exclude: ET.Element | None = None,
) -> bool:
    for child in elem.iter():
        if child is elem or child is exclude:
            continue
        child_type = (child.attrib.get("type") or child.tag or "").strip()
        if child_type in _IOS_INTERACTIVE_TYPES:
            return True
    return False


def _offscreen_direction(
    bbox: BoundingBox,
    viewport_width: int | None,
    viewport_height: int | None,
) -> str | None:
    """Return `'above'`, `'below'`, `'left'`, or `'right'` when `bbox` lies outside `[0, 0, vw, vh]`."""
    if bbox.y + bbox.height <= 0.0:
        return "above"
    if viewport_height is not None and viewport_height > 0 and bbox.y >= viewport_height:
        return "below"
    if bbox.x + bbox.width <= 0.0:
        return "left"
    if viewport_width is not None and viewport_width > 0 and bbox.x >= viewport_width:
        return "right"
    return None


def _is_bbox_in_viewport(
    bbox: BoundingBox,
    viewport_width: int | None,
    viewport_height: int | None,
) -> bool:
    """Return True when `bbox` intersects the visible viewport `[0, 0, vw, vh]`."""
    return _offscreen_direction(bbox, viewport_width, viewport_height) is None


def _format_offscreen_entry(
    direction: str,
    tag: str,
    label: str,
    context: str = "",
) -> str | None:
    """Format a concise offscreen summary entry such as `'below: <button> Checkout'`."""
    clean_label = " ".join(label.split()).strip()[:80]
    if not clean_label:
        return None
    clean_ctx = " ".join(context.split()).strip()[:60]
    if clean_ctx and clean_ctx.lower() not in clean_label.lower():
        return f"{direction}: <{tag}> {clean_label} (in: {clean_ctx})"
    return f"{direction}: <{tag}> {clean_label}"


def _disambiguate_duplicate_identifiers(
    marks: list[ElementMark],
    *,
    extra_a11y_counts: dict[str, int] | None = None,
    extra_res_counts: dict[str, int] | None = None,
) -> None:
    """Clear colliding `accessibility_id`/`resource_id` across marks on the same screen.

    When multiple interactive elements (including scrolled offscreen siblings) share the
    same `accessibility_id` (e.g. duplicate iOS `name` or Android `content-desc` across
    list rows) or `resource_id`, Appium lookup by that identifier always resolves to
    item #1. Clearing colliding identifiers forces unambiguous tree-indexed
    `platform_xpath` targeting while preserving unique IDs.
    """
    a11y_counts: dict[str, int] = dict(extra_a11y_counts) if extra_a11y_counts else {}
    res_counts: dict[str, int] = dict(extra_res_counts) if extra_res_counts else {}
    for mark in marks:
        if mark.accessibility_id:
            a11y_counts[mark.accessibility_id] = a11y_counts.get(mark.accessibility_id, 0) + 1
        if mark.resource_id:
            res_counts[mark.resource_id] = res_counts.get(mark.resource_id, 0) + 1

    for mark in marks:
        changed = False
        if mark.accessibility_id and a11y_counts.get(mark.accessibility_id, 0) > 1:
            mark.accessibility_id = None
            changed = True
        if mark.resource_id and res_counts.get(mark.resource_id, 0) > 1:
            mark.resource_id = None
            changed = True
        if changed:
            if mark.accessibility_id:
                mark.selector = f"~{mark.accessibility_id}"
            elif mark.resource_id:
                mark.selector = f"id={mark.resource_id}"
            elif mark.platform_xpath:
                mark.selector = mark.platform_xpath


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
            if "displayed" in child.attrib and not _bool_attr(
                child.attrib, "displayed", default=True
            ):
                continue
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
    offscreen_out: list[str] | None = None,
    max_offscreen: int = DEFAULT_MAX_OFFSCREEN_SUMMARY,
) -> list[ElementMark]:
    marks: list[ElementMark] = []
    seen_offscreen: set[str] = set()
    offscreen_a11y_counts: dict[str, int] = {}
    offscreen_res_counts: dict[str, int] = {}

    def _record_offscreen(entry: str | None) -> None:
        if offscreen_out is None or entry is None:
            return
        if len(offscreen_out) >= max_offscreen or entry in seen_offscreen:
            return
        seen_offscreen.add(entry)
        offscreen_out.append(entry)

    def _visit(
        elem: ET.Element,
        xpath: str,
        *,
        row_elem: ET.Element | None = None,
        parent_is_list: bool = False,
    ) -> None:
        if len(marks) >= max_elements and (
            offscreen_out is None or len(offscreen_out) >= max_offscreen
        ):
            return
        attrs = elem.attrib
        if "displayed" in attrs and not _bool_attr(attrs, "displayed", default=True):
            return

        elem_class = (attrs.get("class") or elem.tag or "").strip()
        short_cls = _short_class_name(elem_class)
        current_row = elem if parent_is_list else row_elem

        if elem.tag != "hierarchy":
            bbox = parse_android_bounds(attrs.get("bounds", ""))
            if bbox is not None:
                clickable = _bool_attr(attrs, "clickable")
                checkable = _bool_attr(attrs, "checkable")
                long_clickable = _bool_attr(attrs, "long-clickable")
                focusable = _bool_attr(attrs, "focusable")
                enabled = _bool_attr(attrs, "enabled", default=True)
                password = _bool_attr(attrs, "password")
                is_heading = _bool_attr(attrs, "heading")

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

                direction = _offscreen_direction(bbox, viewport_width, viewport_height)
                if direction is None:
                    if is_interactive and len(marks) < max_elements:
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
                        own_labels = {
                            lbl.lower()
                            for lbl in (text, content_desc or "", accessible_name, placeholder)
                            if lbl
                        }
                        context = _extract_row_context_android(current_row, elem, own_labels)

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
                                context=context,
                                accessibility_id=content_desc,
                                resource_id=resource_id,
                                element_class=elem_class or None,
                                platform_xpath=xpath,
                            )
                        )
                elif is_interactive:
                    if content_desc:
                        offscreen_a11y_counts[content_desc] = (
                            offscreen_a11y_counts.get(content_desc, 0) + 1
                        )
                    if resource_id:
                        offscreen_res_counts[resource_id] = (
                            offscreen_res_counts.get(resource_id, 0) + 1
                        )
                    if offscreen_out is not None and len(offscreen_out) < max_offscreen:
                        off_text = raw_text
                        if not off_text and not content_desc and is_container:
                            off_text = _collect_descendant_text_android(elem)
                        off_tag, _, _ = _map_android_tag_role(
                            short_cls, clickable=clickable, password=password
                        )
                        if off_tag == "input" and password:
                            off_text = ""
                        off_label = content_desc or off_text or hint_label
                        own_labels = {
                            lbl.lower()
                            for lbl in (off_text, content_desc or "", off_label, hint_label)
                            if lbl
                        }
                        off_ctx = _extract_row_context_android(current_row, elem, own_labels)
                        _record_offscreen(
                            _format_offscreen_entry(direction, off_tag, off_label, off_ctx)
                        )
                elif (
                    offscreen_out is not None
                    and len(offscreen_out) < max_offscreen
                    and is_heading
                    and not password
                ):
                    heading_label = content_desc or raw_text
                    _record_offscreen(
                        _format_offscreen_entry(direction, "heading", heading_label)
                    )

        is_list_here = short_cls in _ANDROID_LIST_CONTAINER_CLASSES
        next_row = None if is_list_here else current_row
        tag_counts: dict[str, int] = {}
        for child in elem:
            child_tag = child.tag
            idx = tag_counts.get(child_tag, 0) + 1
            tag_counts[child_tag] = idx
            _visit(
                child,
                f"{xpath}/{child_tag}[{idx}]",
                row_elem=next_row,
                parent_is_list=is_list_here,
            )

    _visit(root, f"/{root.tag}")
    _disambiguate_duplicate_identifiers(
        marks,
        extra_a11y_counts=offscreen_a11y_counts,
        extra_res_counts=offscreen_res_counts,
    )
    return marks


def _is_ios_static_text_interactive(
    elem: ET.Element,
    attrs: dict[str, str],
    *,
    enabled: bool,
    in_interactive_parent: bool,
    name_attr: str,
    label_attr: str,
    value_attr: str,
    traits: frozenset[str],
    parent_elem: ET.Element | None,
) -> bool:
    """Return True when an iOS ``XCUIElementTypeStaticText`` acts as a tappable control."""
    if not enabled or in_interactive_parent:
        return False
    # Check semantic `header` trait before `hittable` so iOS headings that report
    # `hittable="true"` (common in XCUITest) stay non-interactive headings.
    if "header" in traits and not (traits & _IOS_INTERACTIVE_TRAITS):
        return False
    if _bool_attr(attrs, "hittable") or _bool_attr(attrs, "clickable"):
        return True
    if bool(traits & _IOS_INTERACTIVE_TRAITS):
        return True
    if bool(name_attr) and name_attr != label_attr and name_attr != value_attr:
        return True
    if parent_elem is not None:
        parent_attrs = parent_elem.attrib
        parent_type = (parent_attrs.get("type") or parent_elem.tag or "").strip()
        if (
            parent_type == "XCUIElementTypeOther"
            and _bool_attr(parent_attrs, "enabled", default=True)
            and (
                _bool_attr(parent_attrs, "clickable")
                or _bool_attr(parent_attrs, "hittable")
                or _bool_attr(parent_attrs, "accessible")
            )
            and not _has_interactive_ios_descendant(parent_elem, exclude=elem)
        ):
            return True
    return False


def _is_ios_image_interactive(
    attrs: dict[str, str],
    *,
    enabled: bool,
    in_interactive_parent: bool,
    accessible: bool,
    name_attr: str,
    label_attr: str,
    traits: frozenset[str],
) -> bool:
    """Return True when an iOS ``XCUIElementTypeImage`` acts as a tappable control."""
    if not enabled or in_interactive_parent:
        return False
    return (
        _bool_attr(attrs, "hittable")
        or _bool_attr(attrs, "clickable")
        or (accessible and bool(name_attr or label_attr))
        or bool(traits & _IOS_IMAGE_INTERACTIVE_TRAITS)
    )


def _parse_ios_tree(
    root: ET.Element,
    *,
    max_elements: int,
    viewport_width: int | None = None,
    viewport_height: int | None = None,
    offscreen_out: list[str] | None = None,
    max_offscreen: int = DEFAULT_MAX_OFFSCREEN_SUMMARY,
) -> list[ElementMark]:
    marks: list[ElementMark] = []
    seen_offscreen: set[str] = set()
    offscreen_a11y_counts: dict[str, int] = {}

    def _record_offscreen(entry: str | None) -> None:
        if offscreen_out is None or entry is None:
            return
        if len(offscreen_out) >= max_offscreen or entry in seen_offscreen:
            return
        seen_offscreen.add(entry)
        offscreen_out.append(entry)

    def _visit(
        elem: ET.Element,
        xpath: str,
        *,
        ancestor_hidden: bool = False,
        in_interactive_parent: bool = False,
        parent_elem: ET.Element | None = None,
        row_elem: ET.Element | None = None,
        row_ancestor_hidden: bool = False,
        parent_is_list: bool = False,
    ) -> None:
        if len(marks) >= max_elements and (
            offscreen_out is None or len(offscreen_out) >= max_offscreen
        ):
            return
        attrs = elem.attrib
        elem_type = (attrs.get("type") or elem.tag or "").strip()

        if elem_type in _IOS_SUBTREE_SKIP_TYPES:
            return

        node_visible, child_ancestor_hidden = _ios_node_visibility(
            attrs, elem_type, ancestor_hidden
        )

        # Hidden system/overlay windows (XCUIElementTypeWindow visible="false") do not host
        # visible controls; never abort recursion on SwiftUI/RN visible="false" containers.
        if not node_visible and (
            elem_type == "XCUIElementTypeWindow" or elem_type not in _IOS_CONTAINER_TYPES
        ):
            return

        if elem_type in _IOS_ROW_TYPES:
            current_row: ET.Element | None = elem
            current_row_ancestor_hidden = ancestor_hidden
        elif parent_is_list and elem_type in _IOS_CONTAINER_TYPES:
            current_row = elem
            current_row_ancestor_hidden = ancestor_hidden
        else:
            current_row = row_elem
            current_row_ancestor_hidden = row_ancestor_hidden

        emitted_leaf_interactive = False

        if node_visible and elem_type not in _IOS_ROOT_SKIP_TYPES:
            x = _float_attr(attrs, "x", 0.0)
            y = _float_attr(attrs, "y", 0.0)
            width = _float_attr(attrs, "width", 0.0)
            height = _float_attr(attrs, "height", 0.0)
            bbox = (
                BoundingBox(x=x, y=y, width=width, height=height)
                if width >= 2.0 and height >= 2.0
                else None
            )
            if bbox is not None:
                enabled = _bool_attr(attrs, "enabled", default=True)
                accessible = _bool_attr(attrs, "accessible", default=False)
                name_attr = (attrs.get("name") or "").strip()
                label_attr = (attrs.get("label") or "").strip()
                value_attr = (attrs.get("value") or "").strip()
                traits = _parse_ios_traits(attrs)

                if elem_type in _IOS_INTERACTIVE_TYPES:
                    is_interactive = True
                elif elem_type == "XCUIElementTypeStaticText":
                    is_interactive = _is_ios_static_text_interactive(
                        elem,
                        attrs,
                        enabled=enabled,
                        in_interactive_parent=in_interactive_parent,
                        name_attr=name_attr,
                        label_attr=label_attr,
                        value_attr=value_attr,
                        traits=traits,
                        parent_elem=parent_elem,
                    )
                elif elem_type == "XCUIElementTypeImage":
                    is_interactive = _is_ios_image_interactive(
                        attrs,
                        enabled=enabled,
                        in_interactive_parent=in_interactive_parent,
                        accessible=accessible,
                        name_attr=name_attr,
                        label_attr=label_attr,
                        traits=traits,
                    )
                elif elem_type == "XCUIElementTypeOther":
                    is_interactive = (
                        accessible
                        and bool(name_attr or label_attr)
                        and not _has_interactive_ios_descendant(elem)
                    )
                else:
                    is_interactive = False

                direction = _offscreen_direction(bbox, viewport_width, viewport_height)
                if direction is None:
                    if is_interactive and len(marks) < max_elements:
                        tag, role, input_type = _map_ios_tag_role(elem_type)
                        # Never fall back to `label_attr` as `accessibility_id` — repeated list
                        # labels would always resolve to item #1 under Appium accessibility lookup.
                        accessibility_id = name_attr or None
                        if elem_type == "XCUIElementTypeStaticText":
                            display_text = (label_attr or value_attr or name_attr)[:120]
                            accessible_name = (label_attr or value_attr or name_attr)[:120]
                        else:
                            display_text = (label_attr or name_attr)[:120]
                            accessible_name = (label_attr or name_attr or value_attr)[:120]
                        safe_value = (
                            ""
                            if elem_type == "XCUIElementTypeSecureTextField"
                            else value_attr[:120]
                        )
                        selector = f"~{accessibility_id}" if accessibility_id else xpath
                        own_labels = {
                            lbl.lower()
                            for lbl in (display_text, accessible_name, label_attr, name_attr)
                            if lbl
                        }
                        context = _extract_row_context_ios(
                            current_row,
                            elem,
                            own_labels,
                            row_ancestor_hidden=current_row_ancestor_hidden,
                        )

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
                                context=context,
                                accessibility_id=accessibility_id,
                                resource_id=None,
                                element_class=elem_type or None,
                                platform_xpath=xpath,
                            )
                        )
                        if elem_type not in _IOS_NON_LEAF_INTERACTIVE_TYPES:
                            emitted_leaf_interactive = True
                elif is_interactive:
                    if name_attr:
                        offscreen_a11y_counts[name_attr] = (
                            offscreen_a11y_counts.get(name_attr, 0) + 1
                        )
                    if offscreen_out is not None and len(offscreen_out) < max_offscreen:
                        off_tag, _, _ = _map_ios_tag_role(elem_type)
                        if elem_type == "XCUIElementTypeStaticText":
                            off_label = label_attr or value_attr or name_attr
                        else:
                            off_label = label_attr or name_attr
                        own_labels = {
                            lbl.lower()
                            for lbl in (off_label, label_attr, name_attr)
                            if lbl
                        }
                        off_ctx = _extract_row_context_ios(
                            current_row,
                            elem,
                            own_labels,
                            row_ancestor_hidden=current_row_ancestor_hidden,
                        )
                        _record_offscreen(
                            _format_offscreen_entry(direction, off_tag, off_label, off_ctx)
                        )
                    if elem_type not in _IOS_NON_LEAF_INTERACTIVE_TYPES:
                        emitted_leaf_interactive = True
                elif (
                    offscreen_out is not None
                    and len(offscreen_out) < max_offscreen
                    and elem_type == "XCUIElementTypeStaticText"
                    and "header" in traits
                ):
                    header_label = label_attr or value_attr or name_attr
                    _record_offscreen(
                        _format_offscreen_entry(direction, "heading", header_label)
                    )

        is_list_here = elem_type in _IOS_LIST_CONTAINER_TYPES
        next_row = None if is_list_here else current_row
        next_row_ancestor_hidden = False if is_list_here else current_row_ancestor_hidden
        next_in_interactive = in_interactive_parent or emitted_leaf_interactive
        tag_counts: dict[str, int] = {}
        for child in elem:
            child_tag = child.tag
            idx = tag_counts.get(child_tag, 0) + 1
            tag_counts[child_tag] = idx
            _visit(
                child,
                f"{xpath}/{child_tag}[{idx}]",
                ancestor_hidden=child_ancestor_hidden,
                in_interactive_parent=next_in_interactive,
                parent_elem=elem,
                row_elem=next_row,
                row_ancestor_hidden=next_row_ancestor_hidden,
                parent_is_list=is_list_here,
            )

    _visit(root, f"/{root.tag}")
    _disambiguate_duplicate_identifiers(marks, extra_a11y_counts=offscreen_a11y_counts)
    return marks


def _parse_marks_from_root(
    root: ET.Element,
    *,
    platform: MobilePlatform,
    max_elements: int = 120,
    viewport_width: int | None = None,
    viewport_height: int | None = None,
    offscreen_out: list[str] | None = None,
    max_offscreen: int = DEFAULT_MAX_OFFSCREEN_SUMMARY,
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
            offscreen_out=offscreen_out,
            max_offscreen=max_offscreen,
        )
    return _parse_android_tree(
        root,
        max_elements=limit,
        viewport_width=vw,
        viewport_height=vh,
        offscreen_out=offscreen_out,
        max_offscreen=max_offscreen,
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


def extract_offscreen_summary_from_xml(
    xml_source: str,
    *,
    platform: MobilePlatform | None = None,
    viewport_width: int | None = None,
    viewport_height: int | None = None,
    max_items: int = DEFAULT_MAX_OFFSCREEN_SUMMARY,
) -> list[str]:
    """Extract concise summaries of valid, displayed elements outside `[0, 0, vw, vh]`."""
    if not xml_source or not xml_source.strip():
        return []
    try:
        root = safe_parse_xml(xml_source)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid mobile XML view hierarchy: {exc}") from exc

    resolved_platform = platform if platform is not None else detect_mobile_platform(xml_source)
    vw, vh = viewport_width, viewport_height
    if vw is None or vh is None:
        inferred = _infer_window_viewport_from_root(root, resolved_platform)
        if inferred is None:
            inferred = _infer_viewport_from_root(root, resolved_platform)
        if inferred is not None:
            vw = vw if vw is not None else inferred[0]
            vh = vh if vh is not None else inferred[1]

    offscreen: list[str] = []
    _parse_marks_from_root(
        root,
        platform=resolved_platform,
        max_elements=120,
        viewport_width=vw,
        viewport_height=vh,
        offscreen_out=offscreen,
        max_offscreen=max(1, int(max_items)),
    )
    return offscreen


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

        def _walk_ios(elem: ET.Element, ancestor_hidden: bool = False) -> None:
            attrs = elem.attrib
            elem_type = (attrs.get("type") or elem.tag or "").strip()
            if elem_type in _IOS_SUBTREE_SKIP_TYPES:
                return
            node_visible, child_ancestor_hidden = _ios_node_visibility(
                attrs, elem_type, ancestor_hidden
            )
            if not node_visible and (
                elem_type == "XCUIElementTypeWindow" or elem_type not in _IOS_CONTAINER_TYPES
            ):
                return
            if node_visible and elem_type not in _IOS_ROOT_SKIP_TYPES:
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
                _walk_ios(child, child_ancestor_hidden)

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


def extract_webview_bounds_from_xml(
    xml_source: str,
    platform: MobilePlatform | None = None,
) -> BoundingBox | None:
    """Extract the bounding box of the largest visible native WebView from mobile XML.

    Supports Android ``android.webkit.WebView`` (and subclasses ending in ``WebView``) and
    iOS ``XCUIElementTypeWebView`` (including WebViews nested inside ``visible="false"``
    SwiftUI/React Native containers). Returns ``None`` when no visible WebView is present.
    """
    if not xml_source or not xml_source.strip():
        return None
    try:
        root = safe_parse_xml(xml_source)
    except (ET.ParseError, ValueError):
        return None

    resolved_platform = platform if platform is not None else detect_mobile_platform(xml_source)
    best: BoundingBox | None = None
    best_area = 0.0

    def _consider(bbox: BoundingBox | None) -> None:
        nonlocal best, best_area
        if bbox is None:
            return
        area = bbox.width * bbox.height
        if area > best_area:
            best_area = area
            best = bbox

    if resolved_platform == MobilePlatform.IOS:

        def _walk_ios(elem: ET.Element, ancestor_hidden: bool = False) -> None:
            attrs = elem.attrib
            elem_type = (attrs.get("type") or elem.tag or "").strip()
            if elem_type in _IOS_SUBTREE_SKIP_TYPES:
                return
            node_visible, child_ancestor_hidden = _ios_node_visibility(
                attrs, elem_type, ancestor_hidden
            )
            if not node_visible and (
                elem_type == "XCUIElementTypeWindow" or elem_type not in _IOS_CONTAINER_TYPES
            ):
                return
            if node_visible and elem_type == "XCUIElementTypeWebView":
                x = _float_attr(attrs, "x", 0.0)
                y = _float_attr(attrs, "y", 0.0)
                w = _float_attr(attrs, "width", 0.0)
                h = _float_attr(attrs, "height", 0.0)
                if w >= 2.0 and h >= 2.0:
                    _consider(BoundingBox(x=x, y=y, width=w, height=h))
            for child in elem:
                _walk_ios(child, child_ancestor_hidden)

        _walk_ios(root)
    else:

        def _walk_android(elem: ET.Element) -> None:
            attrs = elem.attrib
            if "displayed" in attrs and not _bool_attr(attrs, "displayed", default=True):
                return
            elem_class = (attrs.get("class") or elem.tag or "").strip()
            short_cls = _short_class_name(elem_class)
            if short_cls == "WebView" or short_cls.endswith("WebView"):
                _consider(parse_android_bounds(attrs.get("bounds", "")))
            for child in elem:
                _walk_android(child)

        _walk_android(root)

    return best


def _infer_viewport_from_root(
    root: ET.Element,
    platform: MobilePlatform,
) -> tuple[int, int] | None:
    """Infer logical screen `(width, height)` from a parsed XML root without scrollable overflow."""
    if platform == MobilePlatform.IOS:
        win_w = 0
        win_h = 0
        all_w = 0
        all_h = 0

        def _walk_ios_vp(elem: ET.Element) -> None:
            nonlocal win_w, win_h, all_w, all_h
            attrs = elem.attrib
            elem_type = (attrs.get("type") or elem.tag or "").strip()
            if elem_type in _IOS_SUBTREE_SKIP_TYPES:
                return
            x = _float_attr(attrs, "x", 0.0)
            y = _float_attr(attrs, "y", 0.0)
            w = _float_attr(attrs, "width", 0.0)
            h = _float_attr(attrs, "height", 0.0)
            has_rect = w > 0.0 and h > 0.0
            if has_rect:
                right = int(round(x + w))
                bottom = int(round(y + h))
                if elem_type in ("XCUIElementTypeApplication", "XCUIElementTypeWindow"):
                    if right > win_w:
                        win_w = right
                    if bottom > win_h:
                        win_h = bottom
                if right > all_w:
                    all_w = right
                if bottom > all_h:
                    all_h = bottom
            # Do not descend into scrollable containers whose children can extend far
            # past the clipped viewport frame.
            if elem_type in _IOS_SCROLLABLE_TYPES and has_rect:
                return
            for child in elem:
                _walk_ios_vp(child)

        _walk_ios_vp(root)
        if win_w >= 50 and win_h >= 50:
            return win_w, win_h
        if all_w >= 50 and all_h >= 50:
            return all_w, all_h
        return None

    max_w = 0
    max_h = 0

    def _walk_android_vp(elem: ET.Element) -> None:
        nonlocal max_w, max_h
        attrs = elem.attrib
        if "displayed" in attrs and not _bool_attr(attrs, "displayed", default=True):
            return
        elem_class = (attrs.get("class") or elem.tag or "").strip()
        short_cls = _short_class_name(elem_class)
        bbox = parse_android_bounds(attrs.get("bounds", ""))
        if bbox is not None:
            right = int(round(bbox.x + bbox.width))
            bottom = int(round(bbox.y + bbox.height))
            if right > max_w:
                max_w = right
            if bottom > max_h:
                max_h = bottom
        # Do NOT recurse into scrollable container children: their bounds can extend
        # far past the screen viewport (e.g. y=4000+), whereas the scrollable container's
        # own bounds reflect the clipped viewport frame.
        if short_cls in _ANDROID_SCROLLABLE_CLASSES or (
            _bool_attr(attrs, "scrollable") and bbox is not None
        ):
            return
        for child in elem:
            _walk_android_vp(child)

    _walk_android_vp(root)
    if max_w >= 50 and max_h >= 50:
        return max_w, max_h
    return None


def _infer_viewport_from_xml(
    xml_source: str,
    platform: MobilePlatform,
) -> tuple[int, int] | None:
    """Infer logical screen `(width, height)` across the XML tree without scrollable overflow."""
    if not xml_source or not xml_source.strip():
        return None
    try:
        root = safe_parse_xml(xml_source)
    except (ET.ParseError, ValueError):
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


def _compute_overlay_transform(
    image_size: tuple[int, int],
    *,
    viewport_width: int | None,
    viewport_height: int | None,
    offset_x: float = 0.0,
    offset_y: float = 0.0,
    content_width: float | None = None,
    content_height: float | None = None,
) -> tuple[float, float, float, float]:
    """Compute `(sx, sy, ox, oy)` scaling and translating viewport marks onto screenshot pixels."""
    img_w, img_h = image_size
    ox = float(offset_x)
    oy = float(offset_y)
    target_w = (
        float(content_width)
        if content_width is not None and content_width > 0.0
        else max(1.0, float(img_w) - ox)
    )
    target_h = (
        float(content_height)
        if content_height is not None and content_height > 0.0
        else max(1.0, float(img_h) - oy)
    )
    sx = (target_w / float(viewport_width)) if viewport_width and viewport_width > 0 else 1.0
    sy = (target_h / float(viewport_height)) if viewport_height and viewport_height > 0 else 1.0
    return sx, sy, ox, oy


def annotate_mobile_screenshot(
    screenshot_png: bytes,
    marks: Sequence[ElementMark],
    *,
    viewport_width: int | None = None,
    viewport_height: int | None = None,
    scale_factor: float | None = None,
    offset_x: float = 0.0,
    offset_y: float = 0.0,
    content_width: float | None = None,
    content_height: float | None = None,
) -> bytes:
    """Overlay numbered Set-of-Mark boxes onto a mobile PNG screenshot via lazy Pillow.

    When annotating WebView DOM marks onto a full-device screenshot (which includes the native
    status bar / navigation bar), pass ``offset_x``, ``offset_y``, and optionally
    ``content_width`` / ``content_height`` from :func:`extract_webview_bounds_from_xml` so marks
    are scaled into the WebView content rect and translated by ``(offset_x, offset_y)``.
    """
    pil_image, image_draw, _ = _require_pillow()
    with pil_image.open(io.BytesIO(screenshot_png)) as source:
        base = source.convert("RGBA")

    img_w, img_h = base.size
    vw, vh = viewport_width, viewport_height
    if (vw is None or vh is None) and scale_factor is not None and scale_factor > 0.0:
        eff_w = (
            float(content_width)
            if content_width is not None and content_width > 0.0
            else max(1.0, float(img_w) - float(offset_x))
        )
        eff_h = (
            float(content_height)
            if content_height is not None and content_height > 0.0
            else max(1.0, float(img_h) - float(offset_y))
        )
        vw = vw if vw is not None else max(1, int(round(eff_w / scale_factor)))
        vh = vh if vh is not None else max(1, int(round(eff_h / scale_factor)))

    sx, sy, ox, oy = _compute_overlay_transform(
        (img_w, img_h),
        viewport_width=vw,
        viewport_height=vh,
        offset_x=offset_x,
        offset_y=offset_y,
        content_width=content_width,
        content_height=content_height,
    )

    overlay = pil_image.new("RGBA", base.size, (0, 0, 0, 0))
    draw = image_draw.Draw(overlay)
    font = _load_font(12)

    for idx, mark in enumerate(marks):
        color = _SOM_PALETTE[idx % len(_SOM_PALETTE)]
        x1 = max(0, min(img_w - 1, int(round(ox + mark.bbox.x * sx))))
        y1 = max(0, min(img_h - 1, int(round(oy + mark.bbox.y * sy))))
        x2 = max(x1 + 1, min(img_w - 1, int(round(ox + (mark.bbox.x + mark.bbox.width) * sx))))
        y2 = max(y1 + 1, min(img_h - 1, int(round(oy + (mark.bbox.y + mark.bbox.height) * sy))))
        if x2 > img_w - 1:
            x2 = img_w - 1
            x1 = max(0, x2 - 1)
        if y2 > img_h - 1:
            y2 = img_h - 1
            y1 = max(0, y2 - 1)

        draw.rectangle(
            [x1, y1, x2, y2],
            fill=(*color, 26),
            outline=(*color, 225),
            width=2,
        )

        tag_text = str(mark.mark_id)
        text_box = draw.textbbox((0, 0), tag_text, font=font)
        text_w = text_box[2] - text_box[0]
        text_h = text_box[3] - text_box[1]
        pad_x = 4
        pad_y = 2
        badge_w = text_w + pad_x * 2
        badge_h = text_h + pad_y * 2

        bx1 = max(0, min(img_w - badge_w, x1))
        by1 = max(0, y1 - badge_h) if y1 >= badge_h else min(img_h - badge_h, y1)
        bx2 = bx1 + badge_w
        by2 = by1 + badge_h

        draw.rectangle([bx1, by1, bx2, by2], fill=(*color, 240))
        draw.text(
            (bx1 + pad_x, by1 + pad_y - text_box[1]),
            tag_text,
            fill=(255, 255, 255, 255),
            font=font,
        )

    composited = pil_image.alpha_composite(base, overlay)
    out = io.BytesIO()
    composited.save(out, format="PNG")
    return out.getvalue()


def draw_mobile_action_marker(
    screenshot_png: bytes,
    x: float,
    y: float,
    *,
    label: str = "",
    viewport_width: int | None = None,
    viewport_height: int | None = None,
    offset_x: float = 0.0,
    offset_y: float = 0.0,
    content_width: float | None = None,
    content_height: float | None = None,
) -> bytes:
    """Draw a high-visibility concentric target marker and optional pill label at `(x, y)`."""
    pil_image, image_draw, _ = _require_pillow()
    with pil_image.open(io.BytesIO(screenshot_png)) as source:
        base = source.convert("RGBA")

    img_w, img_h = base.size
    sx, sy, ox, oy = _compute_overlay_transform(
        (img_w, img_h),
        viewport_width=viewport_width,
        viewport_height=viewport_height,
        offset_x=offset_x,
        offset_y=offset_y,
        content_width=content_width,
        content_height=content_height,
    )

    overlay = pil_image.new("RGBA", base.size, (0, 0, 0, 0))
    draw = image_draw.Draw(overlay)

    px = max(0, min(img_w - 1, int(round(ox + x * sx))))
    py = max(0, min(img_h - 1, int(round(oy + y * sy))))

    outer_r = 22
    mid_r = 14
    inner_r = 6
    draw.ellipse(
        [px - outer_r, py - outer_r, px + outer_r, py + outer_r],
        fill=(239, 68, 68, 55),
        outline=(220, 38, 38, 220),
        width=2,
    )
    draw.ellipse(
        [px - mid_r, py - mid_r, px + mid_r, py + mid_r],
        outline=(255, 255, 255, 245),
        width=3,
    )
    draw.ellipse(
        [px - inner_r, py - inner_r, px + inner_r, py + inner_r],
        fill=(220, 38, 38, 255),
        outline=(255, 255, 255, 255),
        width=1,
    )

    if label:
        font = _load_font(12)
        text_box = draw.textbbox((0, 0), label, font=font)
        text_w = text_box[2] - text_box[0]
        text_h = text_box[3] - text_box[1]
        pad_x = 6
        pad_y = 3
        pill_w = text_w + pad_x * 2
        pill_h = text_h + pad_y * 2

        lx = float(px + outer_r + 6)
        if lx + pill_w > img_w:
            lx = max(0.0, px - outer_r - 6 - pill_w)
        ly = max(0, min(img_h - pill_h, py - pill_h // 2))

        draw.rounded_rectangle(
            [lx, ly, lx + pill_w, ly + pill_h],
            radius=4,
            fill=(15, 23, 42, 230),
            outline=(239, 68, 68, 245),
            width=1,
        )
        draw.text(
            (lx + pad_x, ly + pad_y - text_box[1]),
            label,
            fill=(255, 255, 255, 255),
            font=font,
        )

    composited = pil_image.alpha_composite(base, overlay)
    out = io.BytesIO()
    composited.save(out, format="PNG")
    return out.getvalue()


class MobileGrounding:
    """Stateful helper combining XML view-hierarchy parsing with lazy Pillow SoM annotation."""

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
            default_w, default_h = (
                (390, 844) if resolved_platform == MobilePlatform.IOS else (1080, 1920)
            )
            vw = vw if vw is not None else default_w
            vh = vh if vh is not None else default_h

        offscreen_summary: list[str] = []
        marks = (
            _parse_marks_from_root(
                root,
                platform=resolved_platform,
                max_elements=self.max_elements,
                viewport_width=int(vw),
                viewport_height=int(vh),
                offscreen_out=offscreen_summary,
            )
            if root is not None
            else []
        )

        screenshot_b64 = PageSnapshot.encode_png(screenshot_png)
        annotated_b64: str | None = None
        if screenshot_png is not None:
            if annotate_som and marks:
                try:
                    annotated_png = annotate_mobile_screenshot(
                        screenshot_png,
                        marks,
                        viewport_width=vw,
                        viewport_height=vh,
                        scale_factor=scale_factor,
                    )
                    annotated_b64 = PageSnapshot.encode_png(annotated_png)
                except ImportError:
                    annotated_b64 = screenshot_b64
            else:
                annotated_b64 = screenshot_b64

        return PageSnapshot(
            url=url,
            title=title,
            viewport_width=int(vw),
            viewport_height=int(vh),
            marks=marks,
            offscreen_summary=offscreen_summary,
            text_excerpt=text_excerpt,
            screenshot_b64=screenshot_b64,
            annotated_screenshot_b64=annotated_b64,
        )


__all__ = [
    "DEFAULT_MAX_OFFSCREEN_SUMMARY",
    "MobileGrounding",
    "annotate_mobile_screenshot",
    "detect_mobile_platform",
    "draw_mobile_action_marker",
    "extract_offscreen_summary_from_xml",
    "extract_page_text_from_xml",
    "extract_webview_bounds_from_xml",
    "parse_android_bounds",
    "parse_mobile_xml",
]
