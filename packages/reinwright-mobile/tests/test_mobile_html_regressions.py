"""Regression tests for vertical mobile SVG viewBox and logcat HTML capping."""

from __future__ import annotations

import base64
from pathlib import Path

from reinwright_mobile import FakeMobileDriver
from reinwright_mobile.types import (
    AppLogRecord,
    MobilePlatform,
)

from conftest import make_png_bytes
from reinwright.harness.assertions import AssertionHarness
from reinwright.reporter.html_report import generate_html_report
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    StepRecord,
    TestEvidence,
    TestStatus,
)


class TestMobileHTMLReportingRegressions:
    def test_fake_mobile_driver_exposes_viewport_size_for_vertical_svg_report(
        self, tmp_path: Path
    ) -> None:
        drv = FakeMobileDriver(
            platform=MobilePlatform.ANDROID,
            viewport_width=1080,
            viewport_height=2400,
            screenshot_png=make_png_bytes(1080, 2400),
        )
        assert drv.viewport_size == {"width": 1080, "height": 2400}

        harness = AssertionHarness(driver=drv, test_name="test_vertical_svg")
        shot_b64 = base64.b64encode(make_png_bytes(1080, 2400)).decode("ascii")
        harness.on_step_complete(
            StepRecord(
                step_index=1,
                goal="Tap item",
                url_before="android://app",
                url_after="android://app",
                action=AgentAction(action=ActionType.TAP, mark_id=1),
                outcome=ActionOutcome(success=True, target_x=540.0, target_y=1800.0),
                annotated_screenshot_b64=shot_b64,
            )
        )
        ev = harness.build_evidence(status=TestStatus.PASSED)
        assert ev.metadata["viewport_width"] == 1080
        assert ev.metadata["viewport_height"] == 2400

        html_path = tmp_path / "report.html"
        generate_html_report([ev], html_path)
        html = html_path.read_text(encoding="utf-8")
        assert 'viewBox="0 0 1080 2400"' in html

    def test_mobile_html_report_caps_huge_logcat_while_preserving_crashes(
        self, tmp_path: Path
    ) -> None:
        logs = [
            AppLogRecord(
                timestamp=str(i),
                level="INFO",
                tag="System",
                message=f"Routine message #{i}",
                platform=MobilePlatform.ANDROID,
            )
            for i in range(1200)
        ]
        logs.insert(
            0,
            AppLogRecord(
                timestamp="0",
                level="FATAL",
                tag="AndroidRuntime",
                message="FATAL EXCEPTION: main NullPointerException",
                platform=MobilePlatform.ANDROID,
            ),
        )
        ev = TestEvidence(
            test_name="test_logcat_cap",
            status=TestStatus.FAILED,
            extensions={"mobile": {"app_logs": [log.model_dump(mode="json") for log in logs]}},
        )
        html_path = tmp_path / "report.html"
        generate_html_report([ev], html_path)
        html = html_path.read_text(encoding="utf-8")
        assert "FATAL EXCEPTION: main NullPointerException" in html
        assert "older routine log(s) omitted" in html
        assert "Routine message #1199" in html
        assert "Routine message #0" not in html

