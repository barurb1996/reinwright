"""Tests for v1.2.0 CLI configuration, screenshot modes, turbo replay wiring, and RW-10."""

from __future__ import annotations

import pytest

from reinwright.exceptions import ZeroTrustViolationError
from reinwright.harness.assertions import AssertionHarness
from reinwright.reporter.summary import load_evidence
from reinwright.types import NetworkRecord
from tests.conftest import FakeBrowserDriver

pytest_plugins = ["pytester"]


_FAKE_DRIVER_CONFTEST = """
import pytest
from reinwright.core.providers import MockProvider
from reinwright.types import ActionType, AgentAction
from tests.conftest import FakeBrowserDriver


@pytest.fixture
def reinwright_driver():
    return FakeBrowserDriver(url="https://app.example.com/home")


@pytest.fixture
def reinwright_provider():
    return MockProvider(
        actions=[
            AgentAction(action=ActionType.CLICK, mark_id=3, reason="Click submit"),
            AgentAction(action=ActionType.DONE, reason="Done"),
        ]
    )
"""


class TestCacheDirCLIAndEnv:
    def test_cache_dir_cli_env_ini_precedence_and_agent_config_propagation(
        self, pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pytester.makepyfile(
            test_cache_dir="""
            import os

            def test_cache_dir_value(reinwright_agent_config):
                expected = os.environ["EXPECTED_CACHE_DIR"]
                assert reinwright_agent_config.cache_dir == expected
            """
        )

        # 1. Default when neither CLI, env, nor ini is set
        monkeypatch.delenv("REINWRIGHT_CACHE_DIR", raising=False)
        monkeypatch.setenv("EXPECTED_CACHE_DIR", ".reinwright-cache")
        pytester.runpytest("--reinwright-provider=mock").assert_outcomes(passed=1)

        # 2. pytest ini option
        pytester.makeini("[pytest]\nreinwright_cache_dir = custom-ini-cache\n")
        monkeypatch.setenv("EXPECTED_CACHE_DIR", "custom-ini-cache")
        pytester.runpytest("--reinwright-provider=mock").assert_outcomes(passed=1)

        # 3. Environment variable overrides ini
        monkeypatch.setenv("REINWRIGHT_CACHE_DIR", "custom-env-cache")
        monkeypatch.setenv("EXPECTED_CACHE_DIR", "custom-env-cache")
        pytester.runpytest("--reinwright-provider=mock").assert_outcomes(passed=1)

        # 4. Whitespace-only env var falls back cleanly to ini
        monkeypatch.setenv("REINWRIGHT_CACHE_DIR", "   ")
        monkeypatch.setenv("EXPECTED_CACHE_DIR", "custom-ini-cache")
        pytester.runpytest("--reinwright-provider=mock").assert_outcomes(passed=1)

        # 5. CLI flag overrides env and ini
        monkeypatch.setenv("REINWRIGHT_CACHE_DIR", "custom-env-cache")
        monkeypatch.setenv("EXPECTED_CACHE_DIR", "custom-cli-cache")
        pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-cache-dir=custom-cli-cache",
        ).assert_outcomes(passed=1)

    def test_cache_dir_flag_writes_replay_cache_into_configured_directory(
        self, pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("REINWRIGHT_CACHE_DIR", raising=False)
        pytester.makeconftest(_FAKE_DRIVER_CONFTEST)
        pytester.makepyfile(
            test_record_dir="""
            def test_record_writes_cache(ai, harness):
                res = ai.achieve("Complete click")
                assert res.completed is True
                harness.expect_url("/home")
            """
        )
        custom_cache = pytester.path / "nested" / "my-replay-cache"
        report_dir = pytester.path / "cache-report"
        result = pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-cache=record",
            f"--reinwright-cache-dir={custom_cache}",
            f"--reinwright-report-dir={report_dir}",
        )
        result.assert_outcomes(passed=1)
        assert custom_cache.is_dir()
        assert list(custom_cache.glob("*.json"))


class TestScreenshotsCLIAndTurboReplay:
    def test_screenshots_mode_include_screenshots_and_turbo_replay_matrix(
        self, pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pytester.makepyfile(
            test_screenshot_cfg="""
            import os

            def test_agent_config_flags(reinwright_agent_config):
                assert reinwright_agent_config.screenshot_mode == os.environ["EXPECT_MODE"]
                assert reinwright_agent_config.include_screenshots is (
                    os.environ["EXPECT_INCLUDE"] == "1"
                )
                assert reinwright_agent_config.turbo_replay is (
                    os.environ["EXPECT_TURBO"] == "1"
                )
            """
        )

        # Default (not explicitly set): mode="all", include=True, turbo_replay=True
        monkeypatch.delenv("REINWRIGHT_SCREENSHOTS", raising=False)
        monkeypatch.setenv("EXPECT_MODE", "all")
        monkeypatch.setenv("EXPECT_INCLUDE", "1")
        monkeypatch.setenv("EXPECT_TURBO", "1")
        pytester.runpytest("--reinwright-provider=mock").assert_outcomes(passed=1)

        # Explicit CLI --reinwright-screenshots=all -> turbo_replay=False
        monkeypatch.setenv("EXPECT_MODE", "all")
        monkeypatch.setenv("EXPECT_INCLUDE", "1")
        monkeypatch.setenv("EXPECT_TURBO", "0")
        pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-screenshots=all",
        ).assert_outcomes(passed=1)

        # Explicit env REINWRIGHT_SCREENSHOTS=all -> turbo_replay=False
        monkeypatch.setenv("REINWRIGHT_SCREENSHOTS", "all")
        monkeypatch.setenv("EXPECT_MODE", "all")
        monkeypatch.setenv("EXPECT_INCLUDE", "1")
        monkeypatch.setenv("EXPECT_TURBO", "0")
        pytester.runpytest("--reinwright-provider=mock").assert_outcomes(passed=1)

        # Explicit ini reinwright_screenshots=all -> turbo_replay=False
        monkeypatch.delenv("REINWRIGHT_SCREENSHOTS", raising=False)
        pytester.makeini("[pytest]\nreinwright_screenshots = all\n")
        monkeypatch.setenv("EXPECT_MODE", "all")
        monkeypatch.setenv("EXPECT_INCLUDE", "1")
        monkeypatch.setenv("EXPECT_TURBO", "0")
        pytester.runpytest("--reinwright-provider=mock").assert_outcomes(passed=1)

        # CLI --reinwright-screenshots=on-failure overrides ini=all -> turbo_replay=True
        monkeypatch.setenv("EXPECT_MODE", "on-failure")
        monkeypatch.setenv("EXPECT_INCLUDE", "1")
        monkeypatch.setenv("EXPECT_TURBO", "1")
        pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-screenshots=on-failure",
        ).assert_outcomes(passed=1)

        # CLI --reinwright-screenshots=none -> include=False, turbo_replay=True
        monkeypatch.setenv("EXPECT_MODE", "none")
        monkeypatch.setenv("EXPECT_INCLUDE", "0")
        monkeypatch.setenv("EXPECT_TURBO", "1")
        pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-screenshots=none",
        ).assert_outcomes(passed=1)

        # CLI --reinwright-screenshots=off -> include=False, turbo_replay=True
        monkeypatch.setenv("EXPECT_MODE", "off")
        monkeypatch.setenv("EXPECT_INCLUDE", "0")
        monkeypatch.setenv("EXPECT_TURBO", "1")
        pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-screenshots=off",
        ).assert_outcomes(passed=1)

        # CLI --reinwright-no-screenshots overrides REINWRIGHT_SCREENSHOTS=all -> off, turbo=True
        monkeypatch.setenv("REINWRIGHT_SCREENSHOTS", "all")
        monkeypatch.setenv("EXPECT_MODE", "off")
        monkeypatch.setenv("EXPECT_INCLUDE", "0")
        monkeypatch.setenv("EXPECT_TURBO", "1")
        pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-no-screenshots",
        ).assert_outcomes(passed=1)

        # Env REINWRIGHT_SCREENSHOTS=none -> include=False, turbo_replay=True
        monkeypatch.setenv("REINWRIGHT_SCREENSHOTS", "none")
        monkeypatch.setenv("EXPECT_MODE", "none")
        monkeypatch.setenv("EXPECT_INCLUDE", "0")
        monkeypatch.setenv("EXPECT_TURBO", "1")
        pytester.runpytest("--reinwright-provider=mock").assert_outcomes(passed=1)

        # CLI --reinwright-screenshots=external -> include=True, turbo_replay=True
        monkeypatch.delenv("REINWRIGHT_SCREENSHOTS", raising=False)
        monkeypatch.setenv("EXPECT_MODE", "external")
        monkeypatch.setenv("EXPECT_INCLUDE", "1")
        monkeypatch.setenv("EXPECT_TURBO", "1")
        pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-screenshots=external",
        ).assert_outcomes(passed=1)

    @pytest.mark.parametrize(
        ("mode", "expect_pass_shots", "expect_fail_shots"),
        [
            ("none", False, False),
            ("off", False, False),
            ("on-failure", False, True),
            ("all", True, True),
        ],
    )
    def test_evidence_screenshot_stripping_by_mode(
        self,
        pytester: pytest.Pytester,
        monkeypatch: pytest.MonkeyPatch,
        mode: str,
        expect_pass_shots: bool,
        expect_fail_shots: bool,
    ) -> None:
        monkeypatch.delenv("REINWRIGHT_SCREENSHOTS", raising=False)
        pytester.makeconftest(_FAKE_DRIVER_CONFTEST)
        pytester.makepyfile(
            test_mode_evidence="""
            def test_passing_case(ai, harness):
                ai.achieve("Click once")
                harness.expect_url("/home")

            def test_failing_case(ai, harness):
                ai.achieve("Click once")
                harness.expect_url("/does-not-exist")
            """
        )

        report_dir = pytester.path / f"report-{mode}"
        result = pytester.runpytest(
            "--reinwright-provider=mock",
            f"--reinwright-screenshots={mode}",
            f"--reinwright-report-dir={report_dir}",
        )
        result.assert_outcomes(passed=1, failed=1)

        evidences = load_evidence(report_dir / "evidence.json")
        by_name = {ev.test_name.split("::")[-1]: ev for ev in evidences}

        passing_ev = by_name["test_passing_case"]
        failing_ev = by_name["test_failing_case"]
        assert passing_ev.steps
        assert failing_ev.steps

        def _has_any_screenshot(ev) -> bool:
            return any(
                step.screenshot_b64 is not None
                or step.annotated_screenshot_b64 is not None
                or step.outcome.screenshot_b64 is not None
                for step in ev.steps
            )

        assert _has_any_screenshot(passing_ev) is expect_pass_shots
        assert _has_any_screenshot(failing_ev) is expect_fail_shots


class TestRW10AbortedRequestsAndFailurePatterns:
    @pytest.mark.parametrize(
        ("failure_text", "resource_type", "url"),
        [
            ("net::ERR_ABORTED", "image", "https://app.example.com/static/banner.png"),
            ("NET::err_aborted", "font", "https://app.example.com/static/inter.woff2"),
            ("NS_BINDING_ABORTED", "stylesheet", "https://app.example.com/static/app.css"),
            ("ns_binding_aborted", "script", "https://app.example.com/static/chunk.js"),
            ("cancelled", "image", "https://app.example.com/static/avatar.webp"),
            ("Load request Cancelled", "image", "https://app.example.com/static/hero.jpg"),
        ],
    )
    def test_ignore_aborted_requests_true_ignores_browser_navigation_aborts(
        self, failure_text: str, resource_type: str, url: str
    ) -> None:
        driver = FakeBrowserDriver()
        harness = AssertionHarness(driver, test_name="rw10_ignore_aborted")
        harness.invariants(max_failed_requests=0, ignore_aborted_requests=True)

        driver.emit_network(
            NetworkRecord(
                method="GET",
                url=url,
                resource_type=resource_type,
                failed=True,
                failure_text=failure_text,
                source="browser",
            )
        )
        report = harness.verify()
        assert report.passed is True

    @pytest.mark.parametrize(
        "failure_text",
        [
            "net::ERR_ABORTED",
            "NS_BINDING_ABORTED",
            "cancelled",
        ],
    )
    def test_ignore_aborted_requests_false_fails_on_aborted_requests(
        self, failure_text: str
    ) -> None:
        driver = FakeBrowserDriver()
        harness = AssertionHarness(driver, test_name="rw10_strict_aborted")
        harness.invariants(max_failed_requests=0, ignore_aborted_requests=False)

        driver.emit_network(
            NetworkRecord(
                method="GET",
                url="https://app.example.com/static/logo.png",
                resource_type="image",
                failed=True,
                failure_text=failure_text,
                source="browser",
            )
        )
        with pytest.raises(ZeroTrustViolationError, match="max_failed_requests"):
            harness.verify()

    @pytest.mark.parametrize(
        "failure_text",
        [
            "net::ERR_CONNECTION_REFUSED",
            "net::ERR_NAME_NOT_RESOLVED",
            "net::ERR_TIMED_OUT",
            "net::ERR_CERT_AUTHORITY_INVALID",
        ],
    )
    def test_real_network_errors_still_fail_when_ignore_aborted_requests_is_true(
        self, failure_text: str
    ) -> None:
        driver = FakeBrowserDriver()
        harness = AssertionHarness(driver, test_name="rw10_real_net_error")
        harness.invariants(max_failed_requests=0, ignore_aborted_requests=True)

        driver.emit_network(
            NetworkRecord(
                method="GET",
                url="https://app.example.com/api/orders",
                resource_type="fetch",
                failed=True,
                failure_text=failure_text,
                source="browser",
            )
        )
        with pytest.raises(ZeroTrustViolationError, match="max_failed_requests"):
            harness.verify()

    @pytest.mark.parametrize(
        "failure_text",
        [
            "net::ERR_ABORTED",
            "NS_BINDING_ABORTED",
            "cancelled",
        ],
    )
    def test_mock_source_aborts_still_fail_even_when_ignore_aborted_is_true(
        self, failure_text: str
    ) -> None:
        driver = FakeBrowserDriver()
        harness = AssertionHarness(driver, test_name="rw10_mock_abort")
        harness.invariants(max_failed_requests=0, ignore_aborted_requests=True)

        driver.emit_network(
            NetworkRecord(
                method="POST",
                url="https://app.example.com/api/checkout",
                resource_type="fetch",
                failed=True,
                failure_text=failure_text,
                source="mock",
            )
        )
        with pytest.raises(ZeroTrustViolationError, match="max_failed_requests"):
            harness.verify()

    def test_ignore_failure_patterns_supports_substring_glob_and_regex(self) -> None:
        driver = FakeBrowserDriver()
        harness = AssertionHarness(driver, test_name="rw10_custom_patterns")
        harness.invariants(
            max_failed_requests=0,
            ignore_aborted_requests=True,
            ignore_failure_patterns=[
                "ERR_BLOCKED_BY_CLIENT",
                "*QUIC_PROTOCOL*",
                r"ERR_CUSTOM_\d+",
            ],
        )

        for err in (
            "net::ERR_BLOCKED_BY_CLIENT",
            "net::ERR_QUIC_PROTOCOL_ERROR",
            "net::ERR_CUSTOM_42",
        ):
            driver.emit_network(
                NetworkRecord(
                    method="GET",
                    url="https://analytics.example.com/beacon.js",
                    resource_type="script",
                    failed=True,
                    failure_text=err,
                    source="browser",
                )
            )

        assert harness.verify().passed is True

        # An unmatched real error must still fail
        driver.emit_network(
            NetworkRecord(
                method="GET",
                url="https://app.example.com/api/health",
                resource_type="fetch",
                failed=True,
                failure_text="net::ERR_TIMED_OUT",
                source="browser",
            )
        )
        with pytest.raises(ZeroTrustViolationError, match="max_failed_requests"):
            harness.verify()


class TestDoctorCoreOnly:
    def test_cmd_doctor_exits_zero_on_core_only_dependencies(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import importlib.util

        from reinwright.harness.cli import main as cli_main

        core_present = {"pydantic", "httpx"}
        real_find_spec = importlib.util.find_spec

        def _fake_find_spec(name: str, package: str | None = None):  # type: ignore[no-untyped-def]
            root = name.split(".", 1)[0]
            if root in {"playwright", "PIL", "axe_playwright_python", "mcp", "pytest"}:
                return None
            if root in core_present:
                return real_find_spec(name, package)
            return real_find_spec(name, package)

        monkeypatch.setattr(importlib.util, "find_spec", _fake_find_spec)
        rc = cli_main(["doctor", "--no-dotenv"])
        out = capsys.readouterr().out
        assert rc == 0, f"Expected doctor exit 0 on core-only install, got {rc}:\n{out}"
        assert "pydantic" in out and "installed" in out
        assert "httpx" in out
        assert "playwright" in out and "optional" in out
        assert "pillow" in out and "optional" in out
        assert "axe-playwright-python" in out and "optional" in out
        assert "mcp" in out and "optional" in out


class TestReportNoFailFlag:
    def test_report_no_fail_exits_zero_on_failing_evidence(
        self, tmp_path: object, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from pathlib import Path

        from reinwright.harness.cli import main as cli_main
        from reinwright.reporter.summary import save_evidence
        from reinwright.types import TestEvidence, TestStatus

        report_dir = Path(str(tmp_path)) / "failing-report"
        report_dir.mkdir(parents=True, exist_ok=True)
        ev = TestEvidence(
            test_name="tests/test_fail.py::test_boom",
            status=TestStatus.FAILED,
            duration_ms=42.0,
            error_message="boom",
        )
        save_evidence([ev], report_dir / "evidence.json")

        # Default without --no-fail exits 1
        rc_default = cli_main(["report", str(report_dir), "--no-open"])
        assert rc_default == 1
        assert (report_dir / "report.html").is_file()
        capsys.readouterr()

        # --no-fail exits 0 for directory target while generating reports
        rc_no_fail = cli_main(
            [
                "report",
                str(report_dir),
                "--no-open",
                "--no-fail",
                "--sarif",
                str(report_dir / "results.sarif"),
            ]
        )
        assert rc_no_fail == 0
        assert (report_dir / "report.html").is_file()
        assert (report_dir / "results.sarif").is_file()
        capsys.readouterr()

        # --no-fail also exits 0 when targeting an existing HTML report with failing sibling evidence
        rc_html_default = cli_main(["report", str(report_dir / "report.html"), "--no-open"])
        assert rc_html_default == 1
        rc_html_no_fail = cli_main(
            ["report", str(report_dir / "report.html"), "--no-open", "--no-fail"]
        )
        assert rc_html_no_fail == 0

