"""Deterministic mobile accessibility audits for Android UIAutomator2 and iOS XCUITest XML.

Parses native view hierarchy XML via Python stdlib :mod:`xml.etree.ElementTree`
and evaluates deterministic rules without any LLM oracle or external dependencies:

* ``mobile-a11y/missing-label`` (``critical``): Interactive controls missing both an
  accessible label (``content-desc`` on Android; ``label``/``name`` on iOS) and
  visible text (including visible descendant text/labels).
* ``mobile-a11y/touch-target-size`` (``serious``): Interactive controls smaller than
  platform touch-target minimums (``48dp`` Android Material Design; ``44pt`` iOS HIG).
* ``mobile-a11y/duplicate-id`` (``moderate``): Duplicate non-empty ``resource-id``
  (Android) or accessibility ``name`` (iOS) across interactive controls on the same screen.
"""

from __future__ import annotations

import contextlib
import re
import xml.etree.ElementTree as ET
from collections.abc import Collection
from typing import Any

from reinwright.types import A11yImpact
from reinwright_mobile.types import (
    MobileA11yReport,
    MobileA11yViolation,
    MobilePlatform,
)
from reinwright_mobile.xml_safe import safe_parse_xml

RULE_MISSING_LABEL = "mobile-a11y/missing-label"
RULE_TOUCH_TARGET_SIZE = "mobile-a11y/touch-target-size"
RULE_DUPLICATE_ID = "mobile-a11y/duplicate-id"

CHECKED_MOBILE_A11Y_RULES: tuple[str, ...] = (
    RULE_MISSING_LABEL,
    RULE_TOUCH_TARGET_SIZE,
    RULE_DUPLICATE_ID,
)

ANDROID_MIN_TOUCH_TARGET_DP: float = 48.0
IOS_MIN_TOUCH_TARGET_PT: float = 44.0

_IMPACT_ORDER: dict[A11yImpact, int] = {
    A11yImpact.MINOR: 0,
    A11yImpact.MODERATE: 1,
    A11yImpact.SERIOUS: 2,
    A11yImpact.CRITICAL: 3,
}

_RULE_DEFAULT_IMPACT: dict[str, A11yImpact] = {
    RULE_MISSING_LABEL: A11yImpact.CRITICAL,
    RULE_TOUCH_TARGET_SIZE: A11yImpact.SERIOUS,
    RULE_DUPLICATE_ID: A11yImpact.MODERATE,
}

_WRAPPER_TAGS: frozenset[str] = frozenset({"hierarchy", "AppiumAUT"})

_ANDROID_NON_INTERACTIVE_FOCUSABLE_CONTAINERS: frozenset[str] = frozenset(
    {
        "ScrollView",
        "HorizontalScrollView",
        "NestedScrollView",
        "RecyclerView",
        "ListView",
        "GridView",
        "ExpandableListView",
        "AbsListView",
        "AdapterView",
        "ViewPager",
        "ViewPager2",
        "WebView",
        "FrameLayout",
        "LinearLayout",
        "RelativeLayout",
        "ConstraintLayout",
        "CoordinatorLayout",
        "DrawerLayout",
        "ViewGroup",
    }
)

_ANDROID_LIST_CONTAINERS: frozenset[str] = frozenset(
    {
        "RecyclerView",
        "ListView",
        "GridView",
        "ExpandableListView",
        "AbsListView",
        "AdapterView",
    }
)

_ANDROID_SCROLL_CONTAINERS: frozenset[str] = frozenset(
    {
        "ScrollView",
        "HorizontalScrollView",
        "NestedScrollView",
    }
)

_IOS_LIST_CONTAINERS: frozenset[str] = frozenset(
    {
        "XCUIElementTypeTable",
        "XCUIElementTypeCollectionView",
        "XCUIElementTypeOutline",
    }
)

_IOS_SCROLL_CONTAINERS: frozenset[str] = frozenset(
    {
        "XCUIElementTypeScrollView",
    }
)

_IOS_ROW_TYPES: frozenset[str] = frozenset(
    {
        "XCUIElementTypeCell",
        "XCUIElementTypeTableRow",
        "XCUIElementTypeOutlineRow",
    }
)

_IOS_TRANSPARENT_VISIBILITY_CONTAINERS: frozenset[str] = frozenset(
    {
        "XCUIElementTypeApplication",
        "XCUIElementTypeWindow",
        "XCUIElementTypeOther",
        "XCUIElementTypeScrollView",
        "XCUIElementTypeCollectionView",
        "XCUIElementTypeTable",
        "XCUIElementTypeCell",
        "XCUIElementTypeTableRow",
        "XCUIElementTypeOutline",
        "XCUIElementTypeOutlineRow",
        "XCUIElementTypeGroup",
        "XCUIElementTypeNavigationBar",
        "XCUIElementTypeTabBar",
        "XCUIElementTypeToolbar",
        "XCUIElementTypeSplitGroup",
        "XCUIElementTypeLayoutArea",
        "XCUIElementTypeLayoutItem",
        "XCUIElementTypeSheet",
        "XCUIElementTypeAlert",
        "XCUIElementTypeDialog",
        "XCUIElementTypeWebView",
        "XCUIElementTypeDrawer",
        "XCUIElementTypePopover",
    }
)

IOS_INTERACTIVE_TYPES: frozenset[str] = frozenset(
    {
        "XCUIElementTypeButton",
        "XCUIElementTypeLink",
        "XCUIElementTypeTextField",
        "XCUIElementTypeSecureTextField",
        "XCUIElementTypeSearchField",
        "XCUIElementTypeTextView",
        "XCUIElementTypeSwitch",
        "XCUIElementTypeSlider",
        "XCUIElementTypeStepper",
        "XCUIElementTypeSegmentedControl",
        "XCUIElementTypeTab",
        "XCUIElementTypeCheckBox",
        "XCUIElementTypeRadioButton",
        "XCUIElementTypeMenuItem",
        "XCUIElementTypePopUpButton",
        "XCUIElementTypeComboBox",
        "XCUIElementTypeDisclosureTriangle",
        "XCUIElementTypeToggle",
        "XCUIElementTypePickerWheel",
        "XCUIElementTypeDatePicker",
    }
)

_ANDROID_BOUNDS_RE = re.compile(
    r"^\s*\[\s*(-?\d+)\s*,\s*(-?\d+)\s*\]\s*\[\s*(-?\d+)\s*,\s*(-?\d+)\s*\]\s*$"
)
_EPSILON = 1e-9


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _attr_bool(elem: ET.Element, name: str, *, default: bool) -> bool:
    raw = elem.attrib.get(name)
    if raw is None:
        return default
    lowered = raw.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    return default


def _normalize_impact(value: A11yImpact | str) -> A11yImpact:
    if isinstance(value, A11yImpact):
        return value
    raw = str(value).strip().lower()
    try:
        return A11yImpact(raw)
    except ValueError as exc:
        valid = ", ".join(m.value for m in A11yImpact)
        raise ValueError(f"Invalid min_impact {value!r}; expected one of: {valid}.") from exc


def _normalize_platform(platform: MobilePlatform | str) -> MobilePlatform:
    if isinstance(platform, MobilePlatform):
        resolved = platform
    else:
        raw = str(platform).strip().lower()
        try:
            resolved = MobilePlatform(raw)
        except ValueError as exc:
            raise ValueError(
                f"Invalid mobile platform {platform!r}; expected 'android' or 'ios'."
            ) from exc
    if resolved == MobilePlatform.WEB:
        raise ValueError(
            "Mobile accessibility auditing supports 'android' and 'ios' platforms, not 'web'."
        )
    return resolved


def _detect_platform(root: ET.Element) -> MobilePlatform:
    root_tag = _strip_ns(root.tag)
    if root_tag == "AppiumAUT" or root_tag.startswith("XCUIElementType"):
        return MobilePlatform.IOS
    for elem in root.iter():
        tag = _strip_ns(elem.tag)
        if tag.startswith("XCUIElementType") or (elem.attrib.get("type") or "").startswith(
            "XCUIElementType"
        ):
            return MobilePlatform.IOS
        if "resource-id" in elem.attrib or "content-desc" in elem.attrib or "bounds" in elem.attrib:
            return MobilePlatform.ANDROID
    return MobilePlatform.ANDROID


def _resolve_rules(rules: Collection[str] | None) -> tuple[str, ...]:
    if rules is None:
        return CHECKED_MOBILE_A11Y_RULES
    requested = {str(r).strip() for r in rules if str(r).strip()}
    unknown = sorted(requested - set(CHECKED_MOBILE_A11Y_RULES))
    if unknown:
        raise ValueError(
            f"Unknown mobile a11y rule(s): {unknown}. "
            f"Supported rules: {list(CHECKED_MOBILE_A11Y_RULES)}."
        )
    return tuple(rule for rule in CHECKED_MOBILE_A11Y_RULES if rule in requested)


def _validate_positive_scale(value: float, name: str) -> float:
    scale = float(value)
    if scale <= 0:
        raise ValueError(f"{name} must be greater than 0, got {value!r}.")
    return scale


def _parse_android_bounds(
    elem: ET.Element,
) -> tuple[tuple[int, int, int, int] | None, tuple[float, float] | None, bool]:
    """Return ``(bounds_tuple, (width_px, height_px), has_bounds_attr)``."""
    raw = (elem.attrib.get("bounds") or "").strip()
    if not raw:
        return None, None, False
    match = _ANDROID_BOUNDS_RE.match(raw)
    if not match:
        return None, None, False
    x1, y1, x2, y2 = (int(match.group(i)) for i in range(1, 5))
    return (x1, y1, x2, y2), (float(x2 - x1), float(y2 - y1)), True


def _parse_ios_bounds(
    elem: ET.Element,
) -> tuple[tuple[int, int, int, int] | None, tuple[float, float] | None, bool]:
    """Return ``(bounds_tuple, (width, height), has_bounds_attr)``."""
    raw_w = elem.attrib.get("width")
    raw_h = elem.attrib.get("height")
    if raw_w is not None and raw_h is not None:
        try:
            x = float(elem.attrib.get("x", "0"))
            y = float(elem.attrib.get("y", "0"))
            w = float(raw_w)
            h = float(raw_h)
        except ValueError:
            return None, None, False
        x1 = int(round(x))
        y1 = int(round(y))
        x2 = int(round(x + w))
        y2 = int(round(y + h))
        return (x1, y1, x2, y2), (w, h), True
    return _parse_android_bounds(elem)


def _is_zero_or_offscreen(
    bounds: tuple[int, int, int, int] | None,
    size: tuple[float, float] | None,
    has_bounds: bool,
) -> bool:
    if not has_bounds or bounds is None or size is None:
        return False
    width, height = size
    _, _, x2, y2 = bounds
    return width <= 0 or height <= 0 or x2 <= 0 or y2 <= 0


def _android_element_class(elem: ET.Element) -> str:
    cls = (elem.attrib.get("class") or "").strip()
    if cls:
        return cls
    tag = _strip_ns(elem.tag)
    return "" if tag == "node" else tag


def _ios_element_class(elem: ET.Element) -> str:
    explicit = (elem.attrib.get("type") or "").strip()
    if explicit:
        return explicit
    return _strip_ns(elem.tag)


def _is_android_visible(elem: ET.Element) -> bool:
    if not _attr_bool(elem, "displayed", default=True):
        return False
    if not _attr_bool(elem, "visible-to-user", default=True):
        return False
    bounds, size, has_bounds = _parse_android_bounds(elem)
    return not _is_zero_or_offscreen(bounds, size, has_bounds)


def _is_ios_visible(elem: ET.Element) -> bool:
    if not _attr_bool(elem, "visible", default=True):
        return False
    bounds, size, has_bounds = _parse_ios_bounds(elem)
    return not _is_zero_or_offscreen(bounds, size, has_bounds)


def _android_simple_class(elem: ET.Element) -> str:
    cls = _android_element_class(elem)
    return cls.rsplit(".", 1)[-1] if "." in cls else cls


def _is_android_interactive(elem: ET.Element) -> bool:
    clickable = _attr_bool(elem, "clickable", default=False)
    checkable = _attr_bool(elem, "checkable", default=False)
    focusable = _attr_bool(elem, "focusable", default=False)
    if not (clickable or checkable or focusable):
        return False
    if not clickable and not checkable and focusable:
        simple_cls = _android_simple_class(elem)
        if simple_cls in _ANDROID_NON_INTERACTIVE_FOCUSABLE_CONTAINERS and len(elem) > 0:
            return False
    if not _attr_bool(elem, "enabled", default=True):
        return False
    return _is_android_visible(elem)


def _child_row_scopes(
    parent: ET.Element,
    *,
    is_android: bool,
    current_scope: tuple[Any, ...],
) -> list[tuple[Any, ...]]:
    """Compute per-child duplicate-ID scope keys so recycler/list rows do not false-positive.

    * Direct children of known list/recycler containers (e.g. ``RecyclerView``,
      ``ListView``, ``GridView``, ``XCUIElementTypeTable``, ``XCUIElementTypeCollectionView``)
      each receive an isolated row scope.
    * Direct iOS cell/row elements (``XCUIElementTypeCell``, ``XCUIElementTypeTableRow``,
      ``XCUIElementTypeOutlineRow``) each receive an isolated cell scope.
    * Repeated sibling container templates (``len(child) > 0`` sharing ``(class, id)``
      across ``>= 2`` siblings) inside a scroll container, OR sharing a non-empty
      ``resource-id`` / ``name`` template ID across ``>= 2`` container siblings, each
      receive an isolated template-row scope.
    * True duplicate IDs within the *same* row or across non-recycler screen elements
      remain in the same scope and are still flagged.
    """
    children = list(parent)
    if not children:
        return []

    if is_android:
        parent_simple = _android_simple_class(parent)
        is_list_parent = parent_simple in _ANDROID_LIST_CONTAINERS
        is_scroll_parent = parent_simple in _ANDROID_SCROLL_CONTAINERS
    else:
        parent_cls = _ios_element_class(parent)
        is_list_parent = parent_cls in _IOS_LIST_CONTAINERS
        is_scroll_parent = parent_cls in _IOS_SCROLL_CONTAINERS

    # Count repeated container sibling signatures
    sig_counts: dict[tuple[str, str], int] = {}
    child_sigs: list[tuple[str, str] | None] = []
    for child in children:
        if len(child) == 0:
            child_sigs.append(None)
            continue
        if is_android:
            c_cls = _android_element_class(child)
            c_id = (child.attrib.get("resource-id") or "").strip()
        else:
            c_cls = _ios_element_class(child)
            c_id = (child.attrib.get("name") or "").strip()
        sig = (c_cls, c_id)
        child_sigs.append(sig)
        sig_counts[sig] = sig_counts.get(sig, 0) + 1

    parent_token = id(parent)
    scopes: list[tuple[Any, ...]] = []
    for idx, child in enumerate(children):
        if is_list_parent:
            scopes.append((*current_scope, ("list-row", parent_token, idx)))
            continue
        if not is_android and _ios_element_class(child) in _IOS_ROW_TYPES:
            scopes.append((*current_scope, ("ios-cell", parent_token, idx)))
            continue
        child_sig = child_sigs[idx]
        if child_sig is not None and sig_counts.get(child_sig, 0) >= 2:
            _, sig_id = child_sig
            if is_scroll_parent or bool(sig_id):
                scopes.append((*current_scope, ("template-row", parent_token, idx)))
                continue
        scopes.append(current_scope)
    return scopes


def _is_ios_interactive(elem: ET.Element) -> bool:
    elem_type = _ios_element_class(elem)
    if elem_type not in IOS_INTERACTIVE_TYPES:
        return False
    if not _attr_bool(elem, "enabled", default=True):
        return False
    return _is_ios_visible(elem)


def _has_android_accessible_label(elem: ET.Element) -> bool:
    if (elem.attrib.get("content-desc") or "").strip():
        return True
    if (elem.attrib.get("text") or "").strip():
        return True
    if (elem.attrib.get("value") or "").strip():
        return True
    stack = list(elem)
    while stack:
        child = stack.pop()
        if not _is_android_visible(child):
            continue
        if (child.attrib.get("text") or "").strip():
            return True
        if (child.attrib.get("content-desc") or "").strip():
            return True
        if (child.attrib.get("value") or "").strip():
            return True
        stack.extend(child)
    return False


def _ios_own_text_value(elem: ET.Element) -> str:
    elem_type = _ios_element_class(elem)
    val = (elem.attrib.get("value") or "").strip()
    if elem_type == "XCUIElementTypeSwitch" and val in {"0", "1"}:
        return ""
    if val:
        return val
    return (elem.attrib.get("text") or "").strip()


def _resolve_platform_hint(
    platform: MobilePlatform | str | None,
    xml_source: str,
) -> MobilePlatform | None:
    if platform is not None:
        return _normalize_platform(platform)
    if not isinstance(xml_source, str) or not xml_source.strip():
        return None
    try:
        root = safe_parse_xml(xml_source.strip())
    except ET.ParseError:
        return None
    return _detect_platform(root)


def _ios_node_visibility(
    elem: ET.Element,
    *,
    ancestor_hidden: bool,
    allow_container_override: bool,
) -> bool:
    """Return True if an iOS element should be treated as visible.

    SwiftUI and React Native frequently wrap visible interactive controls inside
    ``XCUIElementTypeOther`` / ``ScrollView`` / ``CollectionView`` containers that
    report ``visible="false"``. When *allow_container_override* is True, a
    descendant that explicitly declares ``visible="true"`` (and has valid on-screen
    bounds) is still treated as visible, while descendants with ``visible="false"``
    or missing ``visible`` under a hidden container remain hidden.
    """
    raw_visible = (elem.attrib.get("visible") or "").strip().lower()
    if raw_visible == "false":
        return False
    bounds, size, has_bounds = _parse_ios_bounds(elem)
    if _is_zero_or_offscreen(bounds, size, has_bounds):
        return False
    if ancestor_hidden:
        return allow_container_override and raw_visible == "true"
    return True


def _has_ios_accessible_label(elem: ET.Element) -> bool:
    if (elem.attrib.get("label") or "").strip():
        return True
    if (elem.attrib.get("name") or "").strip():
        return True
    if _ios_own_text_value(elem):
        return True
    stack: list[tuple[ET.Element, bool, bool]] = [(child, False, True) for child in elem]
    while stack:
        child, ancestor_hidden, allow_override = stack.pop()
        child_visible = _ios_node_visibility(
            child,
            ancestor_hidden=ancestor_hidden,
            allow_container_override=allow_override,
        )
        if child_visible:
            if (child.attrib.get("label") or "").strip():
                return True
            if (child.attrib.get("name") or "").strip():
                return True
            if _ios_own_text_value(child):
                return True
            for grandchild in child:
                stack.append((grandchild, False, True))
        elif allow_override and _ios_element_class(child) in _IOS_TRANSPARENT_VISIBILITY_CONTAINERS:
            for grandchild in child:
                stack.append((grandchild, True, True))
    return False


class MobileA11yAuditor:
    """Deterministic accessibility auditor for Android UIAutomator2 & iOS XCUITest XML.

    Parameters
    ----------
    min_impact:
        Minimum :class:`~reinwright.types.A11yImpact` severity included in returned
        reports. Defaults to ``A11yImpact.MODERATE`` so all three built-in rules
        (``missing-label`` [critical], ``touch-target-size`` [serious],
        ``duplicate-id`` [moderate]) are reported unless filtered higher.
    density:
        Android display density factor (``px / density = dp``). Also used as the
        default iOS coordinate scale when ``scale`` is omitted. Defaults to ``1.0``.
    scale:
        Optional iOS display scale override (``px / scale = pt``). When ``None``,
        falls back to ``density`` (default ``1.0``, matching XCUITest logical points).
    rules:
        Optional subset of rule IDs from :data:`CHECKED_MOBILE_A11Y_RULES`.
    android_min_target_dp:
        Minimum interactive touch target dimension on Android in dp (default ``48.0``).
    ios_min_target_pt:
        Minimum interactive touch target dimension on iOS in pt (default ``44.0``).
    """

    def __init__(
        self,
        *,
        min_impact: A11yImpact | str = A11yImpact.MODERATE,
        density: float | None = None,
        scale: float | None = None,
        rules: Collection[str] | None = None,
        android_min_target_dp: float = ANDROID_MIN_TOUCH_TARGET_DP,
        ios_min_target_pt: float = IOS_MIN_TOUCH_TARGET_PT,
    ) -> None:
        self.min_impact: A11yImpact = _normalize_impact(min_impact)
        self._density_explicit: bool = density is not None
        self.density: float = (
            _validate_positive_scale(density, "density") if density is not None else 1.0
        )
        self.scale: float | None = (
            _validate_positive_scale(scale, "scale") if scale is not None else None
        )
        self.rules: tuple[str, ...] = _resolve_rules(rules)
        self.android_min_target_dp: float = _validate_positive_scale(
            android_min_target_dp, "android_min_target_dp"
        )
        self.ios_min_target_pt: float = _validate_positive_scale(
            ios_min_target_pt, "ios_min_target_pt"
        )

    def audit_xml(
        self,
        xml_source: str,
        *,
        platform: MobilePlatform | str | None = None,
        screen: str = "",
        min_impact: A11yImpact | str | None = None,
        density: float | None = None,
        scale: float | None = None,
        rules: Collection[str] | None = None,
    ) -> MobileA11yReport:
        """Audit a mobile view hierarchy XML string deterministically.

        Empty or whitespace-only XML returns a clean passing :class:`MobileA11yReport`
        with ``total_elements=0`` and ``checked_elements=0``. Malformed XML raises
        :class:`ValueError`.
        """
        if not isinstance(xml_source, str):
            raise TypeError(f"xml_source must be a str, got {type(xml_source).__name__}.")

        resolved_min = _normalize_impact(min_impact) if min_impact is not None else self.min_impact
        active_rules = _resolve_rules(rules) if rules is not None else self.rules
        resolved_density = (
            _validate_positive_scale(density, "density") if density is not None else self.density
        )
        resolved_scale = (
            _validate_positive_scale(scale, "scale")
            if scale is not None
            else (self.scale if self.scale is not None else resolved_density)
        )

        explicit_platform = _normalize_platform(platform) if platform is not None else None
        stripped = xml_source.strip()
        if not stripped:
            return MobileA11yReport(
                platform=explicit_platform or MobilePlatform.ANDROID,
                screen=screen,
                violations=[],
                min_impact=resolved_min,
                total_elements=0,
                checked_elements=0,
                checked_rules=list(active_rules),
                passed=True,
            )

        try:
            root = safe_parse_xml(stripped)
        except ET.ParseError as exc:
            raise ValueError(f"Malformed mobile view hierarchy XML: {exc}") from exc

        resolved_platform = explicit_platform or _detect_platform(root)
        active_rule_set = set(active_rules)
        threshold_rank = _IMPACT_ORDER[resolved_min]

        total_elements = 0
        checked_elements = 0
        raw_violations: list[MobileA11yViolation] = []
        seen_ids: dict[tuple[tuple[Any, ...], str], int] = {}

        is_android = resolved_platform == MobilePlatform.ANDROID
        effective_divisor = resolved_density if is_android else resolved_scale
        min_target = self.android_min_target_dp if is_android else self.ios_min_target_pt
        unit = "dp" if is_android else "pt"

        def _visit(
            elem: ET.Element,
            *,
            ancestor_hidden: bool,
            allow_ios_override: bool,
            id_scope: tuple[Any, ...],
        ) -> None:
            nonlocal total_elements, checked_elements

            tag = _strip_ns(elem.tag)
            is_wrapper = tag in _WRAPPER_TAGS
            if is_wrapper:
                hidden = False
                child_allow_override = True
            elif is_android:
                node_visible = _is_android_visible(elem)
                hidden = ancestor_hidden or not node_visible
                child_allow_override = False
            else:
                node_visible = _ios_node_visibility(
                    elem,
                    ancestor_hidden=ancestor_hidden,
                    allow_container_override=allow_ios_override,
                )
                hidden = not node_visible
                if not hidden:
                    child_allow_override = True
                else:
                    child_allow_override = (
                        allow_ios_override
                        and _ios_element_class(elem) in _IOS_TRANSPARENT_VISIBILITY_CONTAINERS
                    )

            if not is_wrapper:
                total_elements += 1
                if not hidden:
                    interactive = (
                        _is_android_interactive(elem) if is_android else _is_ios_interactive(elem)
                    )
                    if interactive:
                        checked_elements += 1
                        self._audit_interactive_element(
                            elem,
                            is_android=is_android,
                            active_rule_set=active_rule_set,
                            effective_divisor=effective_divisor,
                            min_target=min_target,
                            unit=unit,
                            id_scope=id_scope,
                            seen_ids=seen_ids,
                            raw_violations=raw_violations,
                        )

            child_scopes = _child_row_scopes(elem, is_android=is_android, current_scope=id_scope)
            for child, child_scope in zip(elem, child_scopes, strict=True):
                _visit(
                    child,
                    ancestor_hidden=hidden,
                    allow_ios_override=child_allow_override,
                    id_scope=child_scope,
                )

        _visit(root, ancestor_hidden=False, allow_ios_override=True, id_scope=())

        filtered_violations = [
            v for v in raw_violations if _IMPACT_ORDER[v.impact] >= threshold_rank
        ]

        return MobileA11yReport(
            platform=resolved_platform,
            screen=screen,
            violations=filtered_violations,
            min_impact=resolved_min,
            total_elements=total_elements,
            checked_elements=checked_elements,
            checked_rules=list(active_rules),
            passed=len(filtered_violations) == 0,
        )

    def _audit_interactive_element(
        self,
        elem: ET.Element,
        *,
        is_android: bool,
        active_rule_set: set[str],
        effective_divisor: float,
        min_target: float,
        unit: str,
        id_scope: tuple[Any, ...],
        seen_ids: dict[tuple[tuple[Any, ...], str], int],
        raw_violations: list[MobileA11yViolation],
    ) -> None:
        if is_android:
            elem_class = _android_element_class(elem)
            res_id = (elem.attrib.get("resource-id") or "").strip()
            content_desc = (elem.attrib.get("content-desc") or "").strip()
            text = (elem.attrib.get("text") or "").strip()
            element_id = res_id or content_desc or text
            dedup_id = res_id
            bounds, size, has_bounds = _parse_android_bounds(elem)
            has_label = _has_android_accessible_label(elem)
        else:
            elem_class = _ios_element_class(elem)
            acc_name = (elem.attrib.get("name") or "").strip()
            acc_label = (elem.attrib.get("label") or "").strip()
            element_id = acc_name or acc_label
            dedup_id = acc_name
            bounds, size, has_bounds = _parse_ios_bounds(elem)
            has_label = _has_ios_accessible_label(elem)

        # 1. mobile-a11y/missing-label
        if RULE_MISSING_LABEL in active_rule_set and not has_label:
            target_desc = f"{elem_class or 'element'}"
            if element_id:
                target_desc = f"{target_desc} ({element_id})"
            suggestion = (
                "Add a descriptive android:contentDescription (content-desc) attribute "
                "or visible text label to this interactive element."
                if is_android
                else "Set a descriptive accessibilityLabel (or visible label text) "
                "on this interactive control."
            )
            raw_violations.append(
                MobileA11yViolation(
                    rule_id=RULE_MISSING_LABEL,
                    impact=_RULE_DEFAULT_IMPACT[RULE_MISSING_LABEL],
                    message=(f"Interactive {target_desc} has no accessible label or visible text."),
                    element_id=element_id,
                    element_class=elem_class,
                    bounds=bounds,
                    suggestion=suggestion,
                )
            )

        # 2. mobile-a11y/touch-target-size
        if (
            RULE_TOUCH_TARGET_SIZE in active_rule_set
            and has_bounds
            and bounds is not None
            and size is not None
        ):
            width_units = size[0] / effective_divisor
            height_units = size[1] / effective_divisor
            if width_units + _EPSILON < min_target or height_units + _EPSILON < min_target:
                guideline = (
                    "Material Design (48dp x 48dp)" if is_android else "Apple HIG (44pt x 44pt)"
                )
                suggestion = (
                    "Increase touch target size to at least 48dp x 48dp "
                    '(e.g. via android:minWidth="48dp", android:minHeight="48dp", '
                    "or touch padding)."
                    if is_android
                    else "Increase touch target size to at least 44pt x 44pt "
                    "(e.g. via Auto Layout constraints or contentEdgeInsets)."
                )
                raw_violations.append(
                    MobileA11yViolation(
                        rule_id=RULE_TOUCH_TARGET_SIZE,
                        impact=_RULE_DEFAULT_IMPACT[RULE_TOUCH_TARGET_SIZE],
                        message=(
                            f"Interactive {elem_class or 'element'} touch target is "
                            f"{width_units:.1f}{unit} x {height_units:.1f}{unit}, "
                            f"below minimum {min_target:.0f}{unit} x {min_target:.0f}{unit} "
                            f"({guideline})."
                        ),
                        element_id=element_id,
                        element_class=elem_class,
                        bounds=bounds,
                        suggestion=suggestion,
                    )
                )

        # 3. mobile-a11y/duplicate-id (scoped per recycler/list row when applicable)
        if RULE_DUPLICATE_ID in active_rule_set and dedup_id:
            scoped_key = (id_scope, dedup_id)
            count = seen_ids.get(scoped_key, 0) + 1
            seen_ids[scoped_key] = count
            if count >= 2:
                id_kind = "resource-id" if is_android else "accessibility name"
                suggestion = (
                    f"Assign a unique resource-id to each interactive control "
                    f'(duplicate: "{dedup_id}").'
                    if is_android
                    else f"Assign a unique accessibilityIdentifier/name to each "
                    f'interactive control (duplicate: "{dedup_id}").'
                )
                raw_violations.append(
                    MobileA11yViolation(
                        rule_id=RULE_DUPLICATE_ID,
                        impact=_RULE_DEFAULT_IMPACT[RULE_DUPLICATE_ID],
                        message=(
                            f'Duplicate {id_kind} "{dedup_id}" found on interactive '
                            f"{elem_class or 'element'} (occurrence #{count})."
                        ),
                        element_id=dedup_id,
                        element_class=elem_class,
                        bounds=bounds,
                        suggestion=suggestion,
                    )
                )

    def audit_driver(
        self,
        driver: Any,
        *,
        platform: MobilePlatform | str | None = None,
        screen: str = "",
        min_impact: A11yImpact | str | None = None,
        density: float | None = None,
        scale: float | None = None,
        rules: Collection[str] | None = None,
    ) -> MobileA11yReport:
        """Audit the current screen of any driver exposing ``page_source()`` and ``platform``.

        On Android, automatically detects ``driver.display_density`` when *density*
        is omitted. On iOS (where XCUITest XML coordinates are already in logical
        points), ``driver.display_density`` is intentionally ignored unless an
        explicit *scale* is supplied.
        """
        page_source_fn = getattr(driver, "page_source", None)
        if not callable(page_source_fn):
            raise TypeError(
                "audit_driver requires a mobile driver exposing a callable .page_source() method."
            )
        xml_source = page_source_fn()
        raw_platform = platform if platform is not None else getattr(driver, "platform", None)
        resolved_screen = screen
        if not resolved_screen:
            current_url_fn = getattr(driver, "current_url", None)
            if callable(current_url_fn):
                with contextlib.suppress(Exception):
                    val = current_url_fn()
                    if isinstance(val, str):
                        resolved_screen = val

        platform_hint = _resolve_platform_hint(raw_platform, xml_source)
        resolved_density = density
        if (
            resolved_density is None
            and not self._density_explicit
            and platform_hint != MobilePlatform.IOS
        ):
            raw_driver_density: Any = None
            with contextlib.suppress(Exception):
                raw_driver_density = getattr(driver, "display_density", None)
            if (
                isinstance(raw_driver_density, (int, float))
                and not isinstance(raw_driver_density, bool)
                and raw_driver_density > 0
            ):
                resolved_density = float(raw_driver_density)
        return self.audit_xml(
            xml_source,
            platform=raw_platform,
            screen=resolved_screen,
            min_impact=min_impact,
            density=resolved_density,
            scale=scale,
            rules=rules,
        )


def audit_mobile_xml(
    xml_source: str,
    platform: MobilePlatform | str | None = None,
    *,
    screen: str = "",
    min_impact: A11yImpact | str = A11yImpact.MODERATE,
    density: float = 1.0,
    scale: float | None = None,
    rules: Collection[str] | None = None,
) -> MobileA11yReport:
    """Convenience function to audit Android UIAutomator2 or iOS XCUITest XML.

    Parameters
    ----------
    xml_source:
        Raw XML view hierarchy string from UIAutomator2 or XCUITest. Empty/whitespace
        input returns a clean empty :class:`MobileA11yReport`; malformed XML raises
        :class:`ValueError`.
    platform:
        ``MobilePlatform.ANDROID``, ``MobilePlatform.IOS``, ``"android"``, ``"ios"``,
        or ``None`` to auto-detect from the XML structure.
    screen:
        Optional screen/activity identifier attached to the returned report.
    min_impact:
        Minimum :class:`~reinwright.types.A11yImpact` threshold (default ``MODERATE``).
    density:
        Android display density factor (``px / density = dp``, default ``1.0``).
    scale:
        Optional iOS scale factor (``px / scale = pt``; defaults to ``density``).
    rules:
        Optional subset of rule IDs from :data:`CHECKED_MOBILE_A11Y_RULES`.
    """
    auditor = MobileA11yAuditor(
        min_impact=min_impact,
        density=density,
        scale=scale,
        rules=rules,
    )
    return auditor.audit_xml(xml_source, platform=platform, screen=screen)


__all__ = [
    "ANDROID_MIN_TOUCH_TARGET_DP",
    "CHECKED_MOBILE_A11Y_RULES",
    "IOS_INTERACTIVE_TYPES",
    "IOS_MIN_TOUCH_TARGET_PT",
    "MobileA11yAuditor",
    "RULE_DUPLICATE_ID",
    "RULE_MISSING_LABEL",
    "RULE_TOUCH_TARGET_SIZE",
    "audit_mobile_xml",
]
