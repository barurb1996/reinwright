"""M4 — Mobile Visual Regression Diff with `mask_mobile_bars=True`."""

from __future__ import annotations

import os
import time

from reinwright import AssertionHarness
from reinwright.protocols import MobileDriver

BASELINE_DIR = os.environ.get(
    "REINWRIGHT_MOBILE_BASELINE_DIR",
    "/tmp/reinwright-mobile-bench/visual_baselines",
)


def test_m4_android_visual_regression_mask_bars(
    mobile_driver: MobileDriver,
    harness: AssertionHarness,
) -> None:
    """M4: Capture/verify Android catalog visual baseline with mobile status/nav bars masked."""
    harness.invariants(no_app_crashes=True, no_anr=True)
    time.sleep(1.5)

    diff = harness.expect_visual_match(
        "android_catalog",
        baseline_dir=BASELINE_DIR,
        threshold=0.01,
        mask_mobile_bars=True,
    )

    harness.assert_that(
        "m4_visual_match_passed",
        diff.passed,
        detail=(
            f"passed={diff.passed}, updated={diff.baseline_updated}, "
            f"mismatch={diff.mismatch_ratio:.4%}, diff_pixels={diff.diff_pixels}/{diff.total_pixels}"
        ),
        expected="<= 1.00% mismatch",
        actual=f"{diff.mismatch_ratio:.4%}",
    )
