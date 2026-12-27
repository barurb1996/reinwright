"""Mobile-specific Pydantic v2 types and enums for ``reinwright-mobile``."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from reinwright.types import A11yImpact


class MobilePlatform(StrEnum):
    """Target execution platform for browser emulation or native mobile drivers."""

    WEB = "web"
    ANDROID = "android"
    IOS = "ios"


class MobileDeviceConfig(BaseModel):
    """Connection and session capability settings for an Appium mobile driver."""

    model_config = ConfigDict(extra="forbid")

    platform: MobilePlatform = MobilePlatform.ANDROID
    appium_url: str = "http://127.0.0.1:4723"
    device_name: str = ""
    udid: str | None = None
    app_path: str | None = None
    app_package: str | None = None
    app_activity: str | None = None
    bundle_id: str | None = None
    automation_name: str | None = None
    no_reset: bool = True
    orientation: Literal["PORTRAIT", "LANDSCAPE"] = "PORTRAIT"
    capabilities_extra: dict[str, Any] = Field(default_factory=dict)


class AppLogRecord(BaseModel):
    """Single native device/application log entry (e.g. Android logcat or iOS syslog)."""

    model_config = ConfigDict(extra="forbid")

    timestamp: str = ""
    level: str = "INFO"
    tag: str = ""
    message: str = ""
    platform: MobilePlatform = MobilePlatform.ANDROID


class MobileA11yViolation(BaseModel):
    """Single deterministic mobile accessibility rule violation."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    impact: A11yImpact = A11yImpact.SERIOUS
    message: str
    element_id: str = ""
    element_class: str = ""
    bounds: tuple[int, int, int, int] | None = None
    suggestion: str = ""


class MobileA11yReport(BaseModel):
    """Aggregated deterministic accessibility audit report for a mobile view hierarchy."""

    model_config = ConfigDict(extra="forbid")

    platform: MobilePlatform = MobilePlatform.ANDROID
    screen: str = ""
    violations: list[MobileA11yViolation] = Field(default_factory=list)
    min_impact: A11yImpact = A11yImpact.SERIOUS
    total_elements: int = 0
    checked_elements: int = 0
    checked_rules: list[str] = Field(default_factory=list)
    passed: bool = True

    @model_validator(mode="after")
    def _sync_passed(self) -> MobileA11yReport:
        if "passed" not in self.model_fields_set:
            self.passed = len(self.violations) == 0
        return self

    @property
    def violation_count(self) -> int:
        return len(self.violations)


__all__ = [
    "AppLogRecord",
    "MobileA11yReport",
    "MobileA11yViolation",
    "MobileDeviceConfig",
    "MobilePlatform",
]
