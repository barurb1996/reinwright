"""Thin re-export alias of :mod:`reinwright_mobile.a11y`."""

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
