"""Offline tests for the native Pytest plugin and `reinwright` CLI."""

from __future__ import annotations

from pathlib import Path

import pytest

from reinwright.harness.cli import main as cli_main
from reinwright.reporter.summary import save_evidence
from reinwright.types import (
    AssertionResult,
    InvariantViolation,
    TestEvidence,
    TestStatus,
    VerificationReport,
)

pytest_plugins = ["pytester"]


class TestPytestPlugin:
    def test_plugin_fixtures_and_automatic_zero_trust_teardown(
        self, pytester: pytest.Pytester
    ) -> None:
        pytester.makeconftest(
            """
            import pytest
            from reinwright.core.providers import MockProvider
            from reinwright.types import ActionOutcome, ActionType, AgentAction, BoundingBox, ElementMark, PageSnapshot

            class InlineFakeDriver:
                def __init__(self):
                    self._url = "https://app.example.com/"
                    self._console_cbs = []
                    self._page_error_cbs = []
                    self._network_cbs = []

                def goto(self, url):
                    self._url = url

                def snapshot(self):
                    return PageSnapshot(
                        url=self._url,
                        title="Demo",
                        marks=[
                            ElementMark(
                                mark_id=1,
                                tag="button",
                                text="Go",
                                bbox=BoundingBox(x=10, y=10, width=40, height=20),
                            )
                        ],
                    )

                def execute_action(self, action, marks):
                    return ActionOutcome(success=True, url_after=self._url, duration_ms=5.0)

                def current_url(self):
                    return self._url

                def title(self):
                    return "Demo"

                def page_text(self):
                    return "Demo page"

                def cookies(self):
                    return []

                def local_storage(self):
                    return {}

                def attach_observer(self, *, on_network=None, on_console_error=None, on_page_error=None):
                    if on_network:
                        self._network_cbs.append(on_network)
                    if on_console_error:
                        self._console_cbs.append(on_console_error)
                    if on_page_error:
                        self._page_error_cbs.append(on_page_error)

                def emit_console_error(self, msg):
                    for cb in self._console_cbs:
                        cb(msg)

                def close(self):
                    pass

            @pytest.fixture
            def reinwright_driver():
                return InlineFakeDriver()

            @pytest.fixture
            def reinwright_provider():
                return MockProvider(
                    actions=[AgentAction(action=ActionType.DONE, reason="Done")]
                )
            """
        )

        pytester.makepyfile(
            test_plugin_integration="""
            def test_clean_flow_passes_auto_verify(ai, harness):
                result = ai.achieve("Complete clean flow")
                assert result.completed is True
                assert harness.expect_url("app.example.com").passed is True

            def test_silent_console_error_fails_on_teardown(ai, harness, reinwright_driver):
                result = ai.achieve("Trigger silent bug")
                assert result.completed is True
                # Simulate runtime console error WITHOUT calling harness.verify() manually
                reinwright_driver.emit_console_error("Uncaught silent error")
            """
        )

        report_dir = pytester.path / "out-report"
        result = pytester.runpytest(
            "--reinwright-provider=mock",
            f"--reinwright-report-dir={report_dir}",
        )

        # Clean test passes; silent console error test fails cleanly as FAILED (not teardown ERROR)
        result.assert_outcomes(passed=1, failed=1)
        result.stdout.fnmatch_lines(["*no_console_errors*"])
        assert (report_dir / "evidence.json").exists()
        assert (report_dir / "report.html").exists()

    def test_plugin_no_auto_verify_flag(self, pytester: pytest.Pytester) -> None:
        pytester.makeconftest(
            """
            import pytest
            from reinwright.types import ActionOutcome, PageSnapshot

            class MinimalDriver:
                def __init__(self):
                    self._console_cbs = []
                def goto(self, url): pass
                def snapshot(self): return PageSnapshot(url="https://example.com")
                def execute_action(self, action, marks): return ActionOutcome(success=True)
                def current_url(self): return "https://example.com"
                def title(self): return "Example"
                def page_text(self): return "Hello"
                def cookies(self): return []
                def local_storage(self): return {}
                def attach_observer(self, *, on_network=None, on_console_error=None, on_page_error=None):
                    if on_console_error:
                        self._console_cbs.append(on_console_error)
                def emit_console_error(self, msg):
                    for cb in self._console_cbs:
                        cb(msg)
                def close(self): pass

            @pytest.fixture
            def reinwright_driver():
                return MinimalDriver()
            """
        )
        pytester.makepyfile(
            test_no_auto="""
            def test_skips_auto_verify(harness, reinwright_driver):
                reinwright_driver.emit_console_error("Ignored because auto-verify is disabled")
            """
        )

        result = pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-no-auto-verify",
            f"--reinwright-report-dir={pytester.path / 'no-auto-report'}",
        )
        result.assert_outcomes(passed=1)

    @pytest.mark.parametrize(
        ("screenshot_mode", "call_failed", "expect_stripped"),
        [
            ("none", False, True),
            ("none", True, True),
            ("on-failure", False, True),
            ("on-failure", True, False),
        ],
    )
    def test_screenshot_mode_strip_when_trace_off(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        screenshot_mode: str,
        call_failed: bool,
        expect_stripped: bool,
    ) -> None:
        from types import SimpleNamespace

        from reinwright.harness import xdist_merge
        from reinwright.harness.assertions import AssertionHarness
        from reinwright.harness.plugin import options as _o
        from reinwright.harness.plugin.lifecycle import _finalize_item_evidence
        from reinwright.types import ActionOutcome, ActionType, AgentAction, StepRecord

        captured: list[TestEvidence] = []

        def _spy_flush(
            report_dir: object,
            evidence: TestEvidence,
            *,
            worker_id: str | None = None,
            screenshot_mode: str = "all",
        ) -> TestEvidence:
            captured.append(evidence)
            return evidence

        monkeypatch.setattr(xdist_merge, "flush_test_evidence", _spy_flush)

        opts = {
            "--reinwright-screenshots": screenshot_mode,
            "--reinwright-trace": "off",
            "--reinwright-no-auto-verify": True,
            "--reinwright-report-dir": str(tmp_path / "rep"),
        }

        class _Cfg:
            def __init__(self) -> None:
                self.stash = pytest.Stash()

            def getoption(self, name: str) -> object:
                return opts.get(name)

            def getini(self, name: str) -> str:
                return ""

        class _Item:
            def __init__(self, cfg: _Cfg) -> None:
                self.config = cfg
                self.nodeid = f"tests/test_shot.py::test_{screenshot_mode}_{call_failed}"
                self.stash = pytest.Stash()

        cfg = _Cfg()
        item = _Item(cfg)
        if call_failed:
            item.stash[_o._STASH_REP_CALL] = SimpleNamespace(
                failed=True, skipped=False, longreprtext="AssertionError: boom"
            )
        h = AssertionHarness(test_name=item.nodeid)
        h.on_step_complete(
            StepRecord(
                step_index=1,
                goal="click",
                url_before="https://app.test/",
                url_after="https://app.test/next",
                action=AgentAction(action=ActionType.DONE, reason="ok"),
                outcome=ActionOutcome(success=True, screenshot_b64="ZmFrZQ=="),
                screenshot_b64="ZmFrZQ==",
                annotated_screenshot_b64="ZmFrZQ==",
            )
        )

        # Pass trace_mode=None to simulate callers without active tracing (--reinwright-trace=off).
        _finalize_item_evidence(item, h, trace_mode=None)  # type: ignore[arg-type]
        assert len(captured) == 1
        ev = captured[0]
        if expect_stripped:
            assert ev.steps[0].screenshot_b64 is None
            assert ev.steps[0].annotated_screenshot_b64 is None
            assert ev.steps[0].outcome.screenshot_b64 is None
        else:
            assert ev.steps[0].screenshot_b64 == "ZmFrZQ=="


class TestCLI:
    def test_cli_init_creates_starter_files_and_respects_existing(self, tmp_path: Path) -> None:
        rc = cli_main(["init", str(tmp_path)])
        assert rc == 0

        created_files = list(tmp_path.rglob("*"))
        created_names = {p.name for p in created_files if p.is_file()}
        assert ".env.example" in created_names
        assert any(name.startswith("test_") and name.endswith(".py") for name in created_names)

        # Modify .env.example and re-run init without --force -> should not overwrite
        env_file = tmp_path / ".env.example"
        env_file.write_text("# custom user content\n", encoding="utf-8")
        rc_again = cli_main(["init", str(tmp_path)])
        assert rc_again == 0
        assert env_file.read_text(encoding="utf-8") == "# custom user content\n"

    def test_cli_report_generates_html_and_sets_exit_code(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        pass_evidence = TestEvidence(
            test_name="test_login_passes",
            status=TestStatus.PASSED,
            duration_ms=120.0,
            goals=["Log into app"],
            verification=VerificationReport(
                passed=True,
                assertion_results=[
                    AssertionResult(name="expect_url", category="state", passed=True)
                ],
            ),
        )
        pass_json = tmp_path / "pass_evidence.json"
        pass_html = tmp_path / "pass_report.html"
        save_evidence([pass_evidence], pass_json)

        rc_pass = cli_main(
            [
                "report",
                str(pass_json),
                "--output",
                str(pass_html),
                "--title",
                "Passing Audit",
            ]
        )
        assert rc_pass == 0
        assert pass_html.exists()
        assert "Passing Audit" in pass_html.read_text(encoding="utf-8")
        captured_pass = capsys.readouterr()
        assert "test_login_passes" in captured_pass.out

        fail_evidence = TestEvidence(
            test_name="test_checkout_zero_trust_fail",
            status=TestStatus.FAILED,
            duration_ms=250.0,
            goals=["Checkout order"],
            console_errors=["TypeError: null"],
            verification=VerificationReport(
                passed=False,
                invariant_violations=[
                    InvariantViolation(
                        rule="no_console_errors",
                        message="Observed 1 console error",
                    )
                ],
            ),
            error_message="Invariant violation: no_console_errors",
        )
        mixed_json = tmp_path / "mixed_evidence.json"
        mixed_html = tmp_path / "mixed_report.html"
        save_evidence([pass_evidence, fail_evidence], mixed_json)

        rc_fail = cli_main(["report", str(mixed_json), "--output", str(mixed_html)])
        assert rc_fail == 1
        assert mixed_html.exists()
        captured_fail = capsys.readouterr()
        assert "test_checkout_zero_trust_fail" in captured_fail.out
