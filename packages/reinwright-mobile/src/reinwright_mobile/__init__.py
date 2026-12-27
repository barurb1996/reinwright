"""Native Android & iOS (Appium W3C) plugin package for Reinwright."""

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
from reinwright_mobile.grounding import (
    MobileGrounding,
    annotate_mobile_screenshot,
    detect_mobile_platform,
    extract_page_text_from_xml,
    parse_android_bounds,
    parse_mobile_xml,
)
from reinwright_mobile.invariants import check_mobile_invariants
from reinwright_mobile.plugin import (
    MOBILE_ACTION_PROMPT_ADDENDUM,
    MOBILE_EXTENSION_NAMESPACE,
    MobilePlugin,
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
    DEFAULT_MAX_XML_BYTES,
    DEFAULT_MAX_XML_DEPTH,
    safe_parse_xml,
)

__version__ = "2.3.0"

__all__ = [
    "__version__",
    "ANDROID_MIN_TOUCH_TARGET_DP",
    "AppLogRecord",
    "AppiumW3CDriver",
    "CHECKED_MOBILE_A11Y_RULES",
    "DEFAULT_MAX_XML_BYTES",
    "DEFAULT_MAX_XML_DEPTH",
    "FakeMobileDriver",
    "IOS_INTERACTIVE_TYPES",
    "IOS_MIN_TOUCH_TARGET_PT",
    "MOBILE_ACTION_PROMPT_ADDENDUM",
    "MOBILE_EXTENSION_NAMESPACE",
    "MobileA11yAuditor",
    "MobileA11yReport",
    "MobileA11yViolation",
    "MobileDeviceConfig",
    "MobileDriver",
    "MobileGrounding",
    "MobilePlatform",
    "MobilePlugin",
    "RULE_DUPLICATE_ID",
    "RULE_MISSING_LABEL",
    "RULE_TOUCH_TARGET_SIZE",
    "annotate_mobile_screenshot",
    "audit_mobile_a11y",
    "audit_mobile_xml",
    "check_mobile_invariants",
    "collect_device_logs",
    "default_mobile_marks",
    "default_mobile_mask_regions",
    "detect_mobile_platform",
    "extract_page_text_from_xml",
    "get_app_logs",
    "get_mobile_a11y_reports",
    "is_mobile_snapshot",
    "parse_android_bounds",
    "parse_mobile_xml",
    "record_app_log",
    "run_mobile_doctor",
    "safe_parse_xml",
]
