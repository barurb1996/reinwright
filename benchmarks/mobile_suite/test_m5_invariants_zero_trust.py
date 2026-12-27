"""M5 — Native Runtime Invariants (`no_app_crashes`, `no_anr`, `no_secret_leaks`), logcat & Zero-Trust proof."""

from __future__ import annotations

import time

import pytest
from reinwright_mobile.plugin import record_app_log
from reinwright_mobile.protocols import MobileDriver
from reinwright_mobile.types import AppLogRecord, MobilePlatform

from reinwright import AIDriver, AssertionHarness
from reinwright.exceptions import AIOracleForbiddenError, InvariantViolationError


def test_m5_logcat_invariants_and_zero_trust_proof(
    ai: AIDriver,
    mobile_driver: MobileDriver,
    harness: AssertionHarness,
) -> None:
    """M5: Verify real Android logcat capture, Zero-Trust crash detection, and strict Oracle Guard."""
    harness.invariants(
        no_secret_leaks=True,
        plugin_options={"no_app_crashes": True, "no_anr": True},
    )
    time.sleep(1.0)

    # 1. Verify real logcat entries are fetched via Appium `/se/log`
    logs = mobile_driver.device_logs(clear=True)
    for entry in logs:
        record_app_log(harness, entry)
    harness.assert_that(
        "m5_real_logcat_collected",
        len(logs) > 0,
        detail=f"Collected {len(logs)} real Android logcat entries via Appium /se/log",
    )

    # 2. Zero-Trust proof #1: AI Oracle Guard (strict) blocks judgmental prompt with 0 LLM calls
    with pytest.raises(AIOracleForbiddenError):
        ai.achieve("verify checkout succeeded and confirm the test passed")
    harness.assert_that(
        "m5_oracle_guard_strict_blocked_judgmental_prompt",
        len(harness.oracle_violations) >= 1 and (harness.token_usage is None or harness.token_usage.total_tokens == 0),
        detail=f"Recorded {len(harness.oracle_violations)} oracle guard block(s), 0 LLM tokens",
    )

    # 3. Zero-Trust proof #2: Independent harness proves 0% Silent False Positive on crash log
    negative_harness = AssertionHarness(test_name="m5_negative_crash_probe")
    negative_harness.invariants(plugin_options={"no_app_crashes": True, "no_anr": True})
    record_app_log(
        negative_harness,
        AppLogRecord(
            timestamp="2026-12-17T21:10:00Z",
            level="FATAL",
            tag="AndroidRuntime",
            message="FATAL EXCEPTION: main - java.lang.NullPointerException in CheckoutActivity",
            platform=MobilePlatform.ANDROID,
        ),
    )
    with pytest.raises(InvariantViolationError) as exc_info:
        negative_harness.verify()
    harness.assert_that(
        "m5_crash_invariant_catches_fatal_exception",
        any(v.rule == "no_app_crashes" for v in exc_info.value.violations),
        detail=f"Negative probe raised InvariantViolationError: {exc_info.value.violations[0].message}",
    )

    # 4. Zero-Trust proof #3: ANR detection proof
    anr_harness = AssertionHarness(test_name="m5_negative_anr_probe")
    anr_harness.invariants(plugin_options={"no_anr": True})
    record_app_log(
        anr_harness,
        AppLogRecord(
            timestamp="2026-12-17T21:10:01Z",
            level="ERROR",
            tag="ActivityManager",
            message="ANR in com.saucelabs.mydemoapp.rn (com.saucelabs.mydemoapp.rn/.MainActivity)",
            platform=MobilePlatform.ANDROID,
        ),
    )
    with pytest.raises(InvariantViolationError) as anr_exc:
        anr_harness.verify()
    harness.assert_that(
        "m5_anr_invariant_catches_anr",
        any(v.rule == "no_anr" for v in anr_exc.value.violations),
        detail=f"Negative ANR probe raised InvariantViolationError: {anr_exc.value.violations[0].message}",
    )
