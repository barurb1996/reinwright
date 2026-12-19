"""Deterministic accessibility (WCAG 2.1 A/AA, Mobile Android/iOS) and security audits."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from reinwright.audits.a11y import (
    CHECKED_A11Y_RULES,
    evaluate_a11y_findings,
    evaluate_axe_results,
    run_a11y_audit,
)

if TYPE_CHECKING:
    from reinwright.audits.a11y import A11Y_AUDIT_JS as A11Y_AUDIT_JS
from reinwright.audits.mobile_a11y import (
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
from reinwright.audits.security import (
    DEFAULT_HTTPONLY_EXEMPT_COOKIES,
    REQUIRED_SECURITY_HEADERS,
    audit_cookies,
    audit_cors_headers,
    audit_mixed_content,
    audit_security_headers,
    mask_secret_match,
    run_security_audit,
    scan_secrets,
)

__all__ = [
    "A11Y_AUDIT_JS",
    "ANDROID_MIN_TOUCH_TARGET_DP",
    "CHECKED_A11Y_RULES",
    "CHECKED_MOBILE_A11Y_RULES",
    "DEFAULT_HTTPONLY_EXEMPT_COOKIES",
    "IOS_INTERACTIVE_TYPES",
    "IOS_MIN_TOUCH_TARGET_PT",
    "MobileA11yAuditor",
    "REQUIRED_SECURITY_HEADERS",
    "RULE_DUPLICATE_ID",
    "RULE_MISSING_LABEL",
    "RULE_TOUCH_TARGET_SIZE",
    "audit_cookies",
    "audit_cors_headers",
    "audit_mixed_content",
    "audit_mobile_xml",
    "audit_security_headers",
    "evaluate_a11y_findings",
    "evaluate_axe_results",
    "mask_secret_match",
    "run_a11y_audit",
    "run_security_audit",
    "scan_secrets",
]


def __getattr__(name: str) -> Any:
    if name == "A11Y_AUDIT_JS":
        from reinwright.audits.a11y import _load_a11y_audit_js

        return _load_a11y_audit_js()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
