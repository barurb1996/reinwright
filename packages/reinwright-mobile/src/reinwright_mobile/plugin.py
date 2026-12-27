"""Reinwright Plugin API implementation for native Android & iOS testing."""

from __future__ import annotations

import contextlib
import json
import threading
import weakref
from collections.abc import Callable, Collection, Mapping
from typing import Any, Literal
from urllib.parse import urlparse

from reinwright.exceptions import AccessibilityViolationError
from reinwright.plugins import (
    BaseReinwrightPlugin,
    PluginHTMLSection,
    PluginSARIFEntry,
)
from reinwright.protocols import BrowserDriver
from reinwright.redaction import redact_inline_secrets
from reinwright.types import (
    A11yImpact,
    InvariantConfig,
    InvariantViolation,
    PageSnapshot,
    TestEvidence,
)
from reinwright_mobile.a11y import MobileA11yAuditor
from reinwright_mobile.invariants import check_mobile_invariants
from reinwright_mobile.reporter import (
    _extract_app_logs,
    _render_mobile_a11y_block,
    _render_mobile_logs_section,
)
from reinwright_mobile.types import (
    AppLogRecord,
    MobileA11yReport,
    MobileDeviceConfig,
    MobilePlatform,
)

MOBILE_EXTENSION_NAMESPACE = "mobile"

MOBILE_ACTION_PROMPT_ADDENDUM = """Mobile App Actions:
- You are driving a native mobile screen (Android/iOS).
- Use `tap` (with `mark_id` or fallback `x`/`y`) for standard touch interactions and `long_press` (with optional `duration_ms`) for context menus or press-and-hold gestures.
- Use `swipe` (prefer `swipe` over `scroll` on mobile) with `direction`: `"up"` | `"down"` | `"left"` | `"right"` and optional `amount`. `direction` is the **finger gesture direction**: `"up"` drags the finger upward to scroll content DOWN (revealing items below the screen), `"down"` drags the finger downward to scroll content UP (revealing items above the screen). Use `pinch` (`direction`: `"in"` | `"out"`) for zoom gestures.
- Use `hide_keyboard` if the on-screen keyboard obscures controls after `fill`/`type`.
- For `<input>` text fields on native mobile forms (including fields like Country, State, or Expiration Date), always use `fill` (not `select`).
- Use `press_back` for native back navigation, `deep_link` (with `url`) to open an app deep link, and `background_app` (with optional `duration_ms`) to background and resume the app.
"""

_WEB_SCHEMES: frozenset[str] = frozenset({"", "http", "https", "about", "data", "file", "blob"})
_A11Y_IMPACT_ORDER: dict[A11yImpact, int] = {
    A11yImpact.MINOR: 0,
    A11yImpact.MODERATE: 1,
    A11yImpact.SERIOUS: 2,
    A11yImpact.CRITICAL: 3,
}


def is_mobile_snapshot(snapshot: PageSnapshot) -> bool:
    """Return True when *snapshot* represents a native mobile app screen."""
    if snapshot.url:
        scheme = urlparse(snapshot.url.strip()).scheme.lower()
        if scheme not in _WEB_SCHEMES:
            return True
    return any(
        mark.accessibility_id is not None
        or mark.resource_id is not None
        or mark.element_class is not None
        or mark.platform_xpath is not None
        for mark in snapshot.marks
    )


def _a11y_sarif_level(impact: A11yImpact) -> Literal["error", "warning", "note"]:
    if impact in (A11yImpact.CRITICAL, A11yImpact.SERIOUS):
        return "error"
    if impact == A11yImpact.MODERATE:
        return "warning"
    return "note"


def _mobile_ext_dict(harness_or_evidence: Any) -> dict[str, Any]:
    raw_exts = getattr(harness_or_evidence, "extensions", None)
    if not isinstance(raw_exts, Mapping):
        return {}
    ext = raw_exts.get(MOBILE_EXTENSION_NAMESPACE)
    return dict(ext) if isinstance(ext, Mapping) else {}


def _sanitize_log_dump(entry: AppLogRecord) -> dict[str, Any]:
    redacted = entry.model_copy(
        update={
            "message": redact_inline_secrets(entry.message),
            "tag": redact_inline_secrets(entry.tag),
            "timestamp": redact_inline_secrets(entry.timestamp) if entry.timestamp else entry.timestamp,
        }
    )
    return redacted.model_dump(mode="json")


def _parse_mobile_a11y_reports(ext: Mapping[str, Any]) -> list[MobileA11yReport]:
    raw_reports = ext.get("mobile_a11y_reports") or ()
    parsed: list[MobileA11yReport] = []
    for item in raw_reports:
        if isinstance(item, MobileA11yReport):
            parsed.append(item)
        else:
            parsed.append(MobileA11yReport.model_validate(item))
    return parsed


def get_app_logs(harness_or_evidence: Any) -> list[AppLogRecord]:
    """Return parsed :class:`AppLogRecord` items stored in ``extensions['mobile']['app_logs']``."""
    ext = _mobile_ext_dict(harness_or_evidence)
    out: list[AppLogRecord] = []
    for item in ext.get("app_logs") or ():
        if isinstance(item, AppLogRecord):
            out.append(item)
        else:
            out.append(AppLogRecord.model_validate(item))
    return out


def get_mobile_a11y_reports(harness_or_evidence: Any) -> list[MobileA11yReport]:
    """Return parsed :class:`MobileA11yReport` items stored in ``extensions['mobile']``."""
    return _parse_mobile_a11y_reports(_mobile_ext_dict(harness_or_evidence))


def record_app_log(harness: Any, record: AppLogRecord) -> None:
    """Append a single redacted :class:`AppLogRecord` into ``harness`` mobile extensions."""
    ext = _mobile_ext_dict(harness)
    logs = list(ext.get("app_logs") or ())
    logs.append(_sanitize_log_dump(record))
    ext["app_logs"] = logs
    harness.set_extension(MOBILE_EXTENSION_NAMESPACE, ext)


def collect_device_logs(
    harness: Any,
    driver: Any = None,
    *,
    clear: bool = False,
) -> list[AppLogRecord]:
    """Collect native device logs from *driver* (or harness's attached driver) into extensions."""
    target = driver if driver is not None else getattr(harness, "_driver", None)
    if target is None:
        return []
    device_logs_fn = getattr(target, "device_logs", None)
    if not callable(device_logs_fn):
        return []
    try:
        raw_logs = device_logs_fn(clear=clear)
    except TypeError:
        raw_logs = device_logs_fn()
    collected = [
        entry if isinstance(entry, AppLogRecord) else AppLogRecord.model_validate(entry)
        for entry in (raw_logs or ())
    ]
    if collected:
        ext = _mobile_ext_dict(harness)
        logs = list(ext.get("app_logs") or ())
        logs.extend(_sanitize_log_dump(entry) for entry in collected)
        ext["app_logs"] = logs
        harness.set_extension(MOBILE_EXTENSION_NAMESPACE, ext)
    return collected


def audit_mobile_a11y(
    harness: Any,
    driver_or_xml: Any = None,
    *,
    platform: MobilePlatform | str | None = None,
    screen: str = "",
    min_impact: A11yImpact | str = A11yImpact.MODERATE,
    density: float | None = None,
    scale: float | None = None,
    rules: Collection[str] | None = None,
    fail_on_violation: bool = True,
) -> MobileA11yReport:
    """Run a deterministic mobile view-hierarchy a11y audit and store into ``extensions['mobile']``."""
    auditor = MobileA11yAuditor(
        min_impact=min_impact,
        density=density,
        scale=scale,
        rules=rules,
    )
    if isinstance(driver_or_xml, str):
        report = auditor.audit_xml(
            driver_or_xml,
            platform=platform,
            screen=screen,
            min_impact=min_impact,
            density=density,
            scale=scale,
            rules=rules,
        )
    else:
        target = driver_or_xml if driver_or_xml is not None else harness._require_driver()
        if platform is not None:
            xml_source = target.page_source()
            resolved_screen = screen
            if not resolved_screen and callable(getattr(target, "current_url", None)):
                with contextlib.suppress(Exception):
                    resolved_screen = str(target.current_url() or "")
            resolved_density = density
            if resolved_density is None:
                raw_density = getattr(target, "display_density", None)
                if isinstance(raw_density, (int, float)) and raw_density > 0:
                    resolved_density = float(raw_density)
            report = auditor.audit_xml(
                xml_source,
                platform=platform,
                screen=resolved_screen,
                min_impact=min_impact,
                density=resolved_density,
                scale=scale,
                rules=rules,
            )
        else:
            report = auditor.audit_driver(
                target,
                screen=screen,
                min_impact=min_impact,
                density=density,
                scale=scale,
                rules=rules,
            )

    ext = _mobile_ext_dict(harness)
    reports = list(ext.get("mobile_a11y_reports") or ())
    reports.append(report.model_dump(mode="json"))
    ext["mobile_a11y_reports"] = reports
    harness.set_extension(MOBILE_EXTENSION_NAMESPACE, ext)

    if fail_on_violation and not report.passed:
        ver = harness.evaluate()
        raise AccessibilityViolationError(
            harness._format_failure_report(ver),
            violations=list(report.violations),
            report=ver,
        )
    return report


def _create_mobile_driver_for_platform(
    platform: MobilePlatform,
    *,
    request: Any = None,
    config: Any = None,
    **kwargs: Any,
) -> BrowserDriver:
    """Instantiate an :class:`AppiumW3CDriver` (or reuse pytest's ``mobile_driver`` fixture)."""
    if request is not None:
        try:
            drv: BrowserDriver = request.getfixturevalue("mobile_driver")
            return drv
        except Exception:
            pass

    from reinwright_mobile.appium_driver import AppiumW3CDriver
    from reinwright_mobile.pytest_plugin import _build_mobile_device_config

    mobile_cfg = (
        _build_mobile_device_config(config, platform=platform)
        if config is not None
        else MobileDeviceConfig(platform=platform)
    )
    transport = kwargs.get("transport")
    driver = AppiumW3CDriver(mobile_cfg, transport=transport)
    driver._reinwright_plugin_owned = True  # type: ignore[attr-defined]
    return driver


def _android_driver_factory(*, request: Any = None, config: Any = None, **kwargs: Any) -> BrowserDriver:
    return _create_mobile_driver_for_platform(
        MobilePlatform.ANDROID,
        request=request,
        config=config,
        **kwargs,
    )


def _ios_driver_factory(*, request: Any = None, config: Any = None, **kwargs: Any) -> BrowserDriver:
    return _create_mobile_driver_for_platform(
        MobilePlatform.IOS,
        request=request,
        config=config,
        **kwargs,
    )


class MobilePlugin(BaseReinwrightPlugin):
    """Official ``reinwright.plugins`` implementation for native Android & iOS testing."""

    name = "mobile"
    version = "2.3.0"
    platforms: Mapping[str, Callable[..., BrowserDriver]] = {
        "android": _android_driver_factory,
        "ios": _ios_driver_factory,
    }

    def __init__(self) -> None:
        self._state_lock = threading.Lock()
        self._last_batch_by_driver: weakref.WeakKeyDictionary[Any, str] = weakref.WeakKeyDictionary()

    def collect_evidence_extensions(
        self,
        driver: Any,
        existing_extensions: Mapping[str, Any],
    ) -> dict[str, Any]:
        if driver is None:
            return {}
        device_logs_fn = getattr(driver, "device_logs", None)
        if not callable(device_logs_fn):
            return {}

        raw_existing = existing_extensions.get(MOBILE_EXTENSION_NAMESPACE)
        mobile_ext: dict[str, Any] = (
            dict(raw_existing) if isinstance(raw_existing, Mapping) else {}
        )

        try:
            try:
                drained_raw = device_logs_fn(clear=True)
            except TypeError:
                drained_raw = device_logs_fn()
            drained = [
                entry if isinstance(entry, AppLogRecord) else AppLogRecord.model_validate(entry)
                for entry in (drained_raw or ())
            ]
        except Exception as exc:
            mobile_ext["device_logs_error"] = redact_inline_secrets(
                f"{type(exc).__name__}: {exc}"
            )
            return {MOBILE_EXTENSION_NAMESPACE: mobile_ext}

        mobile_ext.pop("device_logs_error", None)
        if drained:
            sanitized = [_sanitize_log_dump(entry) for entry in drained]
            batch_sig = json.dumps(sanitized, sort_keys=True)
            with self._state_lock:
                try:
                    prev_sig = self._last_batch_by_driver.get(driver)
                except TypeError:
                    prev_sig = None
                if batch_sig != prev_sig:
                    with contextlib.suppress(TypeError):
                        self._last_batch_by_driver[driver] = batch_sig
                    existing_logs = list(mobile_ext.get("app_logs") or ())
                    existing_logs.extend(sanitized)
                    mobile_ext["app_logs"] = existing_logs
        return {MOBILE_EXTENSION_NAMESPACE: mobile_ext}

    def evaluate_invariants(
        self,
        evidence: TestEvidence,
        config: InvariantConfig,
    ) -> list[InvariantViolation]:
        raw_ext = evidence.extensions.get(MOBILE_EXTENSION_NAMESPACE)
        if not isinstance(raw_ext, Mapping):
            return []

        violations: list[InvariantViolation] = []
        raw_opts = config.plugin_options.get(MOBILE_EXTENSION_NAMESPACE, {})
        mobile_opts = raw_opts if isinstance(raw_opts, Mapping) else {}
        no_app_crashes = bool(mobile_opts.get("no_app_crashes", True))
        no_anr = bool(mobile_opts.get("no_anr", True))

        logs_error = raw_ext.get("device_logs_error")
        if isinstance(logs_error, str) and logs_error:
            for rule_name, active in (
                ("no_app_crashes", no_app_crashes),
                ("no_anr", no_anr),
            ):
                if active:
                    violations.append(
                        InvariantViolation(
                            rule=rule_name,
                            message=(
                                f"Failed to inspect driver.device_logs() while {rule_name} "
                                f"is active: {logs_error}"
                            ),
                            details={"source": "driver.device_logs", "error": logs_error},
                        )
                    )

        app_logs = _extract_app_logs(evidence)
        if app_logs:
            check_mobile_invariants(
                invariants=config,
                app_logs=app_logs,
                violations=violations,
            )

        mob_reports = _parse_mobile_a11y_reports(raw_ext)
        if mob_reports:
            min_rank = _A11Y_IMPACT_ORDER[config.a11y_min_impact]
            if config.no_a11y_violations:
                matched = [
                    v
                    for rep in mob_reports
                    for v in rep.violations
                    if _A11Y_IMPACT_ORDER[v.impact] >= min_rank
                ]
                failed_empty = [rep for rep in mob_reports if not rep.passed and not rep.violations]
            else:
                matched = [v for rep in mob_reports if not rep.passed for v in rep.violations]
                failed_empty = [rep for rep in mob_reports if not rep.passed and not rep.violations]
            if matched or failed_empty:
                preview = ", ".join(f"{v.rule_id} ({v.impact.value})" for v in matched[:3])
                violations.append(
                    InvariantViolation(
                        rule="no_a11y_violations",
                        message=(
                            f"Detected {len(matched)} mobile accessibility violation(s) "
                            f"(min_impact={config.a11y_min_impact.value})"
                            + (f": {preview}" if preview else "")
                        ),
                        details={
                            "count": len(matched),
                            "min_impact": config.a11y_min_impact.value,
                            "rules": [v.rule_id for v in matched],
                            "source": "mobile",
                        },
                    )
                )

        return violations

    def render_html_sections(self, evidence: TestEvidence) -> list[PluginHTMLSection]:
        sections: list[PluginHTMLSection] = []
        logs_html = _render_mobile_logs_section(evidence)
        if logs_html:
            app_logs = _extract_app_logs(evidence)
            sections.append(
                PluginHTMLSection(
                    section_id="mobile-logs",
                    title="Mobile Device & App Logs",
                    html=logs_html,
                    placement="body",
                    badge_count=len(app_logs),
                )
            )

        mob_reports = get_mobile_a11y_reports(evidence)
        if mob_reports:
            total_violations = sum(len(rep.violations) for rep in mob_reports)
            a11y_html = (
                '<section class="evidence-section">'
                f"{_render_mobile_a11y_block(mob_reports, has_preceding=False)}"
                "</section>"
            )
            sections.append(
                PluginHTMLSection(
                    section_id="mobile-a11y",
                    title="Mobile A11y",
                    html=a11y_html,
                    placement="tab",
                    badge_count=total_violations,
                )
            )

        return sections

    def map_sarif_results(self, evidence: TestEvidence) -> list[PluginSARIFEntry]:
        entries: list[PluginSARIFEntry] = []
        mob_reports = get_mobile_a11y_reports(evidence)
        for mob_rep in mob_reports:
            for mob_v in mob_rep.violations:
                rule_id = (
                    mob_v.rule_id
                    if mob_v.rule_id.startswith("mobile-a11y/")
                    else f"mobile-a11y/{mob_v.rule_id}"
                )
                entries.append(
                    PluginSARIFEntry(
                        rule_id=rule_id,
                        rule_name=mob_v.rule_id,
                        short_description=(
                            f"Mobile accessibility rule ({mob_rep.platform.value}): {mob_v.rule_id}"
                        ),
                        message=redact_inline_secrets(mob_v.message),
                        level=_a11y_sarif_level(mob_v.impact),
                        tags=["accessibility", "mobile", mob_rep.platform.value],
                        uri=mob_rep.screen or evidence.test_name,
                        properties={
                            "category": "mobile-accessibility",
                            "platform": mob_rep.platform.value,
                            "impact": mob_v.impact.value,
                            "element_id": redact_inline_secrets(mob_v.element_id),
                            "element_class": redact_inline_secrets(mob_v.element_class),
                            "bounds": list(mob_v.bounds) if mob_v.bounds is not None else None,
                            "suggestion": redact_inline_secrets(mob_v.suggestion),
                        },
                    )
                )

        if evidence.verification is not None:
            for inv in evidence.verification.invariant_violations:
                if inv.rule == "no_app_crashes":
                    entries.append(
                        PluginSARIFEntry(
                            rule_id="zero-trust/app-crash",
                            rule_name="no_app_crashes",
                            short_description=(
                                "Mobile native application crash detected in device logs."
                            ),
                            message=redact_inline_secrets(inv.message),
                            level="error",
                            tags=["zero-trust", "mobile", "crash"],
                            uri=evidence.test_name,
                            properties={"category": "zero-trust", "invariant": inv.rule},
                        )
                    )
                elif inv.rule == "no_anr":
                    entries.append(
                        PluginSARIFEntry(
                            rule_id="zero-trust/app-anr",
                            rule_name="no_anr",
                            short_description=(
                                "Android Application Not Responding (ANR) detected in device logs."
                            ),
                            message=redact_inline_secrets(inv.message),
                            level="error",
                            tags=["zero-trust", "mobile", "anr"],
                            uri=evidence.test_name,
                            properties={"category": "zero-trust", "invariant": inv.rule},
                        )
                    )

        return entries

    def prompt_addendum(self, snapshot: PageSnapshot | None = None) -> str | None:
        if snapshot is not None and is_mobile_snapshot(snapshot):
            return MOBILE_ACTION_PROMPT_ADDENDUM
        return None


__all__ = [
    "MOBILE_ACTION_PROMPT_ADDENDUM",
    "MOBILE_EXTENSION_NAMESPACE",
    "MobilePlugin",
    "audit_mobile_a11y",
    "collect_device_logs",
    "get_app_logs",
    "get_mobile_a11y_reports",
    "is_mobile_snapshot",
    "record_app_log",
]
