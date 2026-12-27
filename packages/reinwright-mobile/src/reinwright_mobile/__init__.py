"""Native Android & iOS (Appium 2 W3C) plugin package for Reinwright."""

from __future__ import annotations

from reinwright_mobile.a11y import (
    ANDROID_MIN_TOUCH_TARGET_DP,
    CHECKED_MOBILE_A11Y_RULES,
    IOS_INTERACTIVE_TYPES,
    IOS_MIN_TOUCH_TARGET_PT,
    RULE_DUPLICATE_ID,
    RULE_MISSING_LABEL,
    RULE_TOUCH_TARGET_SIZE,
    MobileA11yAuditor,
    audit_mobile_xml,
)
from reinwright_mobile.appium_driver import (
    AppiumW3CDriver,
    FakeMobileDriver,
    default_mobile_marks,
)
from reinwright_mobile.cli_doctor import run_mobile_doctor
from reinwright_mobile.gestures import (
    W3C_KEY_BACKSPACE,
    W3C_KEY_CODES,
    build_backspace_actions,
    build_long_press_actions,
    build_pinch_actions,
    build_send_keys_actions,
    build_swipe_actions,
    build_tap_actions,
)
from reinwright_mobile.grounding import (
    DEFAULT_MAX_OFFSCREEN_SUMMARY,
    MobileGrounding,
    annotate_mobile_screenshot,
    detect_mobile_platform,
    draw_mobile_action_marker,
    extract_offscreen_summary_from_xml,
    extract_page_text_from_xml,
    extract_webview_bounds_from_xml,
    parse_android_bounds,
    parse_mobile_xml,
)
from reinwright_mobile.invariants import check_mobile_invariants
from reinwright_mobile.network_proxy import (
    MitmproxyNetworkAddon,
    MobileNetworkProxy,
    build_mobile_network_record,
    create_mitmproxy_addon,
    require_mitmproxy,
    start_mitmproxy_hint,
)
from reinwright_mobile.plugin import (
    MOBILE_ACTION_PROMPT_ADDENDUM,
    MOBILE_EXTENSION_NAMESPACE,
    MobilePlugin,
    attach_mobile_network_proxy,
    audit_mobile_a11y,
    collect_device_logs,
    get_app_logs,
    get_mobile_a11y_reports,
    is_mobile_snapshot,
    record_app_log,
)
from reinwright_mobile.protocols import MobileDriver
from reinwright_mobile.types import (
    AppLogRecord,
    MobileA11yReport,
    MobileA11yViolation,
    MobileDeviceConfig,
    MobilePlatform,
)
from reinwright_mobile.visual import default_mobile_mask_regions
from reinwright_mobile.xml_safe import (
    DEFAULT_MAX_XML_ATTRIBUTES,
    DEFAULT_MAX_XML_BYTES,
    DEFAULT_MAX_XML_DEPTH,
    DEFAULT_MAX_XML_ELEMENTS,
    safe_parse_xml,
)

__version__ = "2.3.0"

__all__ = [
    "__version__",
    "ANDROID_MIN_TOUCH_TARGET_DP",
    "AppLogRecord",
    "AppiumW3CDriver",
    "CHECKED_MOBILE_A11Y_RULES",
    "DEFAULT_MAX_OFFSCREEN_SUMMARY",
    "DEFAULT_MAX_XML_ATTRIBUTES",
    "DEFAULT_MAX_XML_BYTES",
    "DEFAULT_MAX_XML_DEPTH",
    "DEFAULT_MAX_XML_ELEMENTS",
    "FakeMobileDriver",
    "IOS_INTERACTIVE_TYPES",
    "IOS_MIN_TOUCH_TARGET_PT",
    "MOBILE_ACTION_PROMPT_ADDENDUM",
    "MOBILE_EXTENSION_NAMESPACE",
    "MitmproxyNetworkAddon",
    "MobileA11yAuditor",
    "MobileA11yReport",
    "MobileA11yViolation",
    "MobileDeviceConfig",
    "MobileDriver",
    "MobileGrounding",
    "MobileNetworkProxy",
    "MobilePlatform",
    "MobilePlugin",
    "RULE_DUPLICATE_ID",
    "RULE_MISSING_LABEL",
    "RULE_TOUCH_TARGET_SIZE",
    "W3C_KEY_BACKSPACE",
    "W3C_KEY_CODES",
    "annotate_mobile_screenshot",
    "attach_mobile_network_proxy",
    "audit_mobile_a11y",
    "audit_mobile_xml",
    "build_backspace_actions",
    "build_long_press_actions",
    "build_mobile_network_record",
    "build_pinch_actions",
    "build_send_keys_actions",
    "build_swipe_actions",
    "build_tap_actions",
    "check_mobile_invariants",
    "collect_device_logs",
    "create_mitmproxy_addon",
    "default_mobile_marks",
    "default_mobile_mask_regions",
    "detect_mobile_platform",
    "draw_mobile_action_marker",
    "extract_offscreen_summary_from_xml",
    "extract_page_text_from_xml",
    "extract_webview_bounds_from_xml",
    "get_app_logs",
    "get_mobile_a11y_reports",
    "is_mobile_snapshot",
    "parse_android_bounds",
    "parse_mobile_xml",
    "record_app_log",
    "require_mitmproxy",
    "run_mobile_doctor",
    "safe_parse_xml",
    "start_mitmproxy_hint",
]
