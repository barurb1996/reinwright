"""Native & hybrid mobile Set-of-Mark grounding and zero-bloat Appium W3C driver."""

from __future__ import annotations

from reinwright.core.mobile.appium_driver import (
    AppiumW3CDriver,
    FakeMobileDriver,
    default_mobile_marks,
)
from reinwright.core.mobile.grounding import (
    MobileGrounding,
    annotate_mobile_screenshot,
    detect_mobile_platform,
    extract_page_text_from_xml,
    parse_android_bounds,
    parse_mobile_xml,
)

__all__ = [
    "AppiumW3CDriver",
    "FakeMobileDriver",
    "MobileGrounding",
    "annotate_mobile_screenshot",
    "default_mobile_marks",
    "detect_mobile_platform",
    "extract_page_text_from_xml",
    "parse_android_bounds",
    "parse_mobile_xml",
]
