"""Tests for Wave 2 Playwright Trace Recording & HTML Report integration."""

from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path
from typing import Any

import pytest

from reinwright.core.driver import PlaywrightDriver
from reinwright.harness.plugin import _resolve_trace_mode, _sanitize_trace_filename
from reinwright.reporter.html_report import generate_html_report, render_html_report
from reinwright.types import TestEvidence, TestStatus

pytest_plugins = ["pytester"]


# ---------------------------------------------------------------------------
# Helpers for unit tests
# ---------------------------------------------------------------------------


class _FakeTracing:
    def __init__(self, *, fail_start: bool = False, fail_stop: bool = False) -> None:
        self.fail_start = fail_start
        self.fail_stop = fail_stop
        self.start_calls: list[dict[str, Any]] = []
        self.stop_calls: list[dict[str, Any]] = []

    def start(
        self,
        *,
        screenshots: bool = True,
        snapshots: bool = True,
        sources: bool = False,
    ) -> None:
        if self.fail_start:
            raise RuntimeError("tracing start boom")
        self.start_calls.append(
            {"screenshots": screenshots, "snapshots": snapshots, "sources": sources}
        )

    def stop(self, *, path: str | None = None) -> None:
        if self.fail_stop:
            raise RuntimeError("tracing stop boom")
        self.stop_calls.append({"path": path})
        if path is not None:
            out = Path(path)
            with zipfile.ZipFile(out, "w") as zf:
                zf.writestr("trace.trace", '{"type":"context-options"}\n')


class _FakeContext:
    def __init__(self, tracing: Any = None) -> None:
        self.tracing = tracing

    def close(self) -> None:
        pass


class _FakePage:
    def __init__(self, context: Any = None) -> None:
        self.context = context
        self._closed = False

    def is_closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        self._closed = True


class _DummyConfig:
    def __init__(
        self,
        *,
        cli_trace: str | None = None,
        ini_trace: str = "",
    ) -> None:
        self._cli_trace = cli_trace
        self._ini_trace = ini_trace

    def getoption(self, name: str) -> Any:
        if name == "--reinwright-trace":
            return self._cli_trace
        return None

    def getini(self, name: str) -> Any:
        if name == "reinwright_trace":
            return self._ini_trace
        raise ValueError(f"Unknown ini: {name}")


# ---------------------------------------------------------------------------
# 1. PlaywrightDriver tracing unit tests
# ---------------------------------------------------------------------------


class TestPlaywrightDriverTracing:
    def test_start_and_stop_tracing_saves_zip_and_creates_parents(
        self, tmp_path: Path
    ) -> None:
        tracing = _FakeTracing()
        page = _FakePage(context=_FakeContext(tracing=tracing))
        driver = PlaywrightDriver(page)

        assert driver.start_tracing() is True
        assert tracing.start_calls == [
            {"screenshots": True, "snapshots": True, "sources": False}
        ]

        # Idempotent while already active
        assert driver.start_tracing(sources=True) is False
        assert len(tracing.start_calls) == 1

        target = tmp_path / "nested" / "traces" / "sample.zip"
        saved = driver.stop_tracing(target)
        assert saved == target
        assert target.exists()
        assert zipfile.is_zipfile(target)
        assert tracing.stop_calls == [{"path": str(target)}]

        # Idempotent after already stopped
        assert driver.stop_tracing(target) is None
        assert len(tracing.stop_calls) == 1

        # Can restart cleanly after stopping
        assert driver.start_tracing(screenshots=False, snapshots=False, sources=True) is True
        assert tracing.start_calls[-1] == {
            "screenshots": False,
            "snapshots": False,
            "sources": True,
        }

    def test_stop_tracing_with_none_discards_without_writing_file(self) -> None:
        tracing = _FakeTracing()
        owned_ctx = _FakeContext(tracing=tracing)
        driver = PlaywrightDriver(_FakePage(context=None), _owned_context=owned_ctx)

        assert driver.start_tracing() is True
        result = driver.stop_tracing(None)
        assert result is None
        assert tracing.stop_calls == [{"path": None}]

    def test_tracing_noop_when_context_or_tracing_missing(self, tmp_path: Path) -> None:
        driver_no_ctx = PlaywrightDriver(_FakePage(context=None))
        assert driver_no_ctx.start_tracing() is False
        assert driver_no_ctx.stop_tracing(tmp_path / "out.zip") is None

        driver_no_tracing = PlaywrightDriver(_FakePage(context=_FakeContext(tracing=None)))
        assert driver_no_tracing.start_tracing() is False
        assert driver_no_tracing.stop_tracing(None) is None

    def test_tracing_suppresses_runtime_errors_cleanly(self, tmp_path: Path) -> None:
        driver_bad_start = PlaywrightDriver(
            _FakePage(context=_FakeContext(tracing=_FakeTracing(fail_start=True)))
        )
        assert driver_bad_start.start_tracing() is False
        assert driver_bad_start.stop_tracing(tmp_path / "x.zip") is None

        driver_bad_stop = PlaywrightDriver(
            _FakePage(context=_FakeContext(tracing=_FakeTracing(fail_stop=True)))
        )
        assert driver_bad_stop.start_tracing() is True
        assert driver_bad_stop.stop_tracing(tmp_path / "x.zip") is None
        assert driver_bad_stop.stop_tracing(None) is None

    def test_close_discards_active_tracing(self) -> None:
        tracing = _FakeTracing()
        driver = PlaywrightDriver(_FakePage(context=_FakeContext(tracing=tracing)))
        assert driver.start_tracing() is True
        driver.close()
        assert tracing.stop_calls == [{"path": None}]


# ---------------------------------------------------------------------------
# 2. Config resolution & filename sanitization unit tests
# ---------------------------------------------------------------------------


class TestTraceConfigAndSanitization:
    def test_resolve_trace_mode_precedence(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("REINWRIGHT_TRACE", raising=False)

        # Default -> off
        assert _resolve_trace_mode(_DummyConfig()) == "off"  # type: ignore[arg-type]

        # Ini fallback
        assert (
            _resolve_trace_mode(_DummyConfig(ini_trace="all")) == "all"  # type: ignore[arg-type]
        )

        # Env overrides ini
        monkeypatch.setenv("REINWRIGHT_TRACE", "  On-Failure  ")
        assert (
            _resolve_trace_mode(_DummyConfig(ini_trace="all"))  # type: ignore[arg-type]
            == "on-failure"
        )

        # CLI overrides env and ini
        assert (
            _resolve_trace_mode(_DummyConfig(cli_trace="off", ini_trace="all"))  # type: ignore[arg-type]
            == "off"
        )
        assert (
            _resolve_trace_mode(_DummyConfig(cli_trace="all", ini_trace="off"))  # type: ignore[arg-type]
            == "all"
        )

    def test_resolve_trace_mode_rejects_invalid_values(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_TRACE", "always")
        with pytest.raises(ValueError, match="Invalid Reinwright trace mode"):
            _resolve_trace_mode(_DummyConfig())  # type: ignore[arg-type]

        monkeypatch.delenv("REINWRIGHT_TRACE", raising=False)
        with pytest.raises(ValueError, match="Invalid Reinwright trace mode"):
            _resolve_trace_mode(_DummyConfig(ini_trace="bogus"))  # type: ignore[arg-type]

    def test_sanitize_trace_filename_safe_and_collision_resistant(self) -> None:
        stem_basic = _sanitize_trace_filename("tests/test_login.py::test_checkout")
        assert re.fullmatch(r"[A-Za-z0-9_-]+", stem_basic)
        assert ".." not in stem_basic
        assert "/" not in stem_basic
        assert "\\" not in stem_basic

        # Path traversal attempt is neutralized
        stem_traversal = _sanitize_trace_filename("../../../etc/passwd::..\\secret")
        assert re.fullmatch(r"[A-Za-z0-9_-]+", stem_traversal)
        assert ".." not in stem_traversal

        # Special-char parametrized nodeids do NOT collide
        stem_a = _sanitize_trace_filename("tests/test_app.py::test_route[a/b]")
        stem_b = _sanitize_trace_filename("tests/test_app.py::test_route[a_b]")
        assert stem_a != stem_b

        # Long parametrized nodeids are bounded and collision-resistant
        long_prefix = "tests/test_very_long_suite.py::test_param[" + ("x" * 160)
        stem_long_1 = _sanitize_trace_filename(long_prefix + "-case-1]")
        stem_long_2 = _sanitize_trace_filename(long_prefix + "-case-2]")
        assert len(stem_long_1) <= 95
        assert len(stem_long_2) <= 95
        assert stem_long_1 != stem_long_2

        # Empty input yields safe non-empty stem
        stem_empty = _sanitize_trace_filename("   ")
        assert re.fullmatch(r"[A-Za-z0-9_-]+", stem_empty)
        assert len(stem_empty) > 0


# ---------------------------------------------------------------------------
# 3. HTML reporter trace link & XSS safety tests
# ---------------------------------------------------------------------------


class TestHTMLReportTraceRendering:
    def test_renders_trace_link_and_cli_hint_when_present(self, tmp_path: Path) -> None:
        ev = TestEvidence(
            test_name="tests/test_shop.py::test_checkout_fail",
            status=TestStatus.FAILED,
            duration_ms=215.0,
            error_message="AssertionError: total mismatch",
            metadata={"trace_path": "traces/test_foo.zip"},
        )
        out_html = tmp_path / "report.html"
        generate_html_report([ev], out_html)
        html_text = out_html.read_text(encoding="utf-8")

        assert "Playwright Trace (.zip)" in html_text
        assert 'href="traces/test_foo.zip"' in html_text
        assert "playwright show-trace traces/test_foo.zip" in html_text
        assert '<span class="chip mono">Trace</span>' in html_text

    def test_omits_trace_ui_when_trace_path_absent(self) -> None:
        ev = TestEvidence(
            test_name="tests/test_shop.py::test_clean",
            status=TestStatus.PASSED,
            duration_ms=42.0,
        )
        html_text = render_html_report([ev])

        assert "Playwright Trace (.zip)" not in html_text
        assert "playwright show-trace" not in html_text
        assert 'class="trace-bar"' not in html_text

    @pytest.mark.parametrize(
        "payload",
        [
            'javascript:alert(1)" onclick="evil()<script>alert(1)</script>',
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "java\nscript:alert(1)",
            "//evil.example/trace.zip",
        ],
    )
    def test_trace_path_xss_payloads_are_escaped_and_unsafe_href_omitted(
        self, payload: str
    ) -> None:
        ev = TestEvidence(
            test_name="tests/test_xss.py::test_trace_escape",
            status=TestStatus.FAILED,
            duration_ms=10.0,
            metadata={"trace_path": payload},
        )
        html_text = render_html_report([ev])

        # Never emit unescaped script tags or executable href schemes
        assert "<script>alert(1)</script>" not in html_text
        assert 'href="javascript:' not in html_text.lower()
        assert 'href="data:' not in html_text.lower()
        assert 'href="vbscript:' not in html_text.lower()
        assert 'href="//evil.example' not in html_text.lower()
        assert 'onclick="evil()"' not in html_text
        # Unsafe scheme omits href completely on .trace-link
        assert '<a class="trace-link"' not in html_text
        assert '<span class="trace-link"' in html_text


# ---------------------------------------------------------------------------
# 4. Offline pytester integration tests
# ---------------------------------------------------------------------------

_FAKE_TRACE_CONFTEST = """
import json
import zipfile
from pathlib import Path
import pytest
from reinwright.core.providers import MockProvider
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    BoundingBox,
    ElementMark,
    PageSnapshot,
)

TRACE_EVENTS = []

class FakeTracingDriver:
    def __init__(self):
        self._url = "https://app.example.com/"
        self._console_cbs = []
        self._page_error_cbs = []
        self._network_cbs = []
        self._tracing_active = False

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

    def attach_observer(self, *, on_network=None, on_console_error=None, on_page_error=None, on_ws_message=None):
        if on_network:
            self._network_cbs.append(on_network)
        if on_console_error:
            self._console_cbs.append(on_console_error)
        if on_page_error:
            self._page_error_cbs.append(on_page_error)

    def emit_console_error(self, msg):
        for cb in self._console_cbs:
            cb(msg)

    def start_tracing(self, *, screenshots=True, snapshots=True, sources=False):
        if self._tracing_active:
            return False
        self._tracing_active = True
        TRACE_EVENTS.append({"op": "start"})
        return True

    def stop_tracing(self, output_path=None):
        if not self._tracing_active:
            return None
        self._tracing_active = False
        TRACE_EVENTS.append({"op": "stop", "path": str(output_path) if output_path else None})
        if output_path is not None:
            out = Path(output_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(out, "w") as zf:
                zf.writestr("trace.trace", '{"type":"fake-trace"}\\n')
            return out
        return None

    def close(self):
        pass

@pytest.fixture
def reinwright_driver():
    return FakeTracingDriver()

@pytest.fixture
def reinwright_provider():
    return MockProvider(actions=[AgentAction(action=ActionType.DONE, reason="Done")])

def pytest_sessionfinish(session, exitstatus):
    out = Path(session.config.rootpath) / "trace_events.json"
    out.write_text(json.dumps(TRACE_EVENTS), encoding="utf-8")
"""


class TestPytestTraceIntegration:
    def test_trace_mode_off_never_starts_or_saves_traces(
        self, pytester: pytest.Pytester
    ) -> None:
        pytester.makeconftest(_FAKE_TRACE_CONFTEST)
        pytester.makepyfile(
            test_off="""
            def test_pass(ai, harness):
                assert ai.achieve("Pass cleanly").completed is True

            def test_fail(ai, harness):
                assert ai.achieve("Fail test").completed is True
                assert False, "intentional failure"
            """
        )

        report_dir = pytester.path / "report-off"
        result = pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-trace=off",
            f"--reinwright-report-dir={report_dir}",
        )
        result.assert_outcomes(passed=1, failed=1)

        events = json.loads((pytester.path / "trace_events.json").read_text(encoding="utf-8"))
        assert events == []
        assert not (report_dir / "traces").exists()

        evidences = json.loads((report_dir / "evidence.json").read_text(encoding="utf-8"))
        assert len(evidences) == 2
        for ev in evidences:
            assert "trace_path" not in ev["metadata"]

        html_text = (report_dir / "report.html").read_text(encoding="utf-8")
        assert "Playwright Trace (.zip)" not in html_text

    def test_trace_mode_on_failure_saves_only_for_assert_and_zero_trust_failures(
        self, pytester: pytest.Pytester
    ) -> None:
        pytester.makeconftest(_FAKE_TRACE_CONFTEST)
        pytester.makepyfile(
            test_on_failure="""
            def test_passing_flow(ai, harness):
                assert ai.achieve("Clean flow").completed is True

            def test_assert_failure(ai, harness):
                assert ai.achieve("Normal assert fail").completed is True
                assert False, "boom assertion"

            def test_zero_trust_failure(ai, harness, reinwright_driver):
                assert ai.achieve("Silent console error").completed is True
                reinwright_driver.emit_console_error("Uncaught TypeError: null")
            """
        )

        report_dir = pytester.path / "report-on-failure"
        result = pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-trace=on-failure",
            f"--reinwright-report-dir={report_dir}",
        )
        result.assert_outcomes(passed=1, failed=2)

        evidences = json.loads((report_dir / "evidence.json").read_text(encoding="utf-8"))
        by_name = {ev["test_name"].split("::")[-1]: ev for ev in evidences}
        assert set(by_name) == {
            "test_passing_flow",
            "test_assert_failure",
            "test_zero_trust_failure",
        }

        # Passing test has no trace_path and no zip file
        assert "trace_path" not in by_name["test_passing_flow"]["metadata"]

        # Both normal assertion fail and Zero-Trust invariant fail saved valid zips
        traces_dir = report_dir / "traces"
        saved_zips = list(traces_dir.glob("*.zip"))
        assert len(saved_zips) == 2

        for failing_name in ("test_assert_failure", "test_zero_trust_failure"):
            rel_path = by_name[failing_name]["metadata"].get("trace_path")
            assert isinstance(rel_path, str)
            assert rel_path.startswith("traces/")
            assert rel_path.endswith(".zip")
            assert "\\" not in rel_path
            abs_path = report_dir / rel_path
            assert abs_path.exists()
            assert zipfile.is_zipfile(abs_path)

        html_text = (report_dir / "report.html").read_text(encoding="utf-8")
        assert html_text.count("Playwright Trace (.zip)") == 2
        assert f'href="{by_name["test_assert_failure"]["metadata"]["trace_path"]}"' in html_text
        assert f'href="{by_name["test_zero_trust_failure"]["metadata"]["trace_path"]}"' in html_text

    def test_trace_mode_all_saves_for_passing_and_failing_tests(
        self, pytester: pytest.Pytester
    ) -> None:
        pytester.makeconftest(_FAKE_TRACE_CONFTEST)
        pytester.makepyfile(
            test_all="""
            def test_pass_with_trace(ai, harness):
                assert ai.achieve("Passing traced flow").completed is True
            """
        )

        report_dir = pytester.path / "report-all"
        result = pytester.runpytest(
            "--reinwright-provider=mock",
            "--reinwright-trace=all",
            f"--reinwright-report-dir={report_dir}",
        )
        result.assert_outcomes(passed=1)

        evidences = json.loads((report_dir / "evidence.json").read_text(encoding="utf-8"))
        assert len(evidences) == 1
        rel_path = evidences[0]["metadata"].get("trace_path")
        assert isinstance(rel_path, str)
        assert rel_path.startswith("traces/")
        assert rel_path.endswith(".zip")
        assert zipfile.is_zipfile(report_dir / rel_path)

        html_text = (report_dir / "report.html").read_text(encoding="utf-8")
        assert "Playwright Trace (.zip)" in html_text
        assert f"playwright show-trace {rel_path}" in html_text

    def test_zero_trust_page_records_trace_on_failure(
        self, pytester: pytest.Pytester
    ) -> None:
        pytester.makeconftest(
            """
            import zipfile
            from pathlib import Path
            import pytest

            class FakeTracing:
                def __init__(self):
                    self.active = False
                    self.stopped_paths = []

                def start(self, **kwargs):
                    self.active = True

                def stop(self, *, path=None):
                    self.active = False
                    self.stopped_paths.append(path)
                    if path is not None:
                        with zipfile.ZipFile(Path(path), "w") as zf:
                            zf.writestr("trace.trace", '{"type":"zt-page-trace"}\\n')

            class FakeContext:
                def __init__(self):
                    self.tracing = FakeTracing()
                    self.closed = False

                def cookies(self):
                    return []

            class FakePage:
                def __init__(self):
                    self.url = "https://example.com/"
                    self.context = FakeContext()
                    self._handlers = {}

                def on(self, event, fn):
                    self._handlers.setdefault(event, []).append(fn)

                def remove_listener(self, event, fn):
                    if event in self._handlers and fn in self._handlers[event]:
                        self._handlers[event].remove(fn)

                def emit_console_error(self, text):
                    class _Msg:
                        type = "error"
                        def __init__(self, t):
                            self.text = t
                    for fn in list(self._handlers.get("console", [])):
                        fn(_Msg(text))

                def title(self):
                    return "Demo"

                def evaluate(self, script):
                    return {}

            @pytest.fixture
            def page():
                p = FakePage()
                yield p
                p.context.closed = True
            """
        )
        pytester.makepyfile(
            test_zt_trace="""
            def test_zt_pass(zero_trust_page):
                assert zero_trust_page.url == "https://example.com/"

            def test_zt_fail(zero_trust_page):
                zero_trust_page.emit_console_error("Zero-Trust page error")
            """
        )

        report_dir = pytester.path / "report-zt"
        result = pytester.runpytest(
            "--reinwright-trace=on-failure",
            f"--reinwright-report-dir={report_dir}",
        )
        result.assert_outcomes(passed=1, failed=1)

        evidences = json.loads((report_dir / "evidence.json").read_text(encoding="utf-8"))
        by_name = {ev["test_name"].split("::")[-1]: ev for ev in evidences}
        assert "trace_path" not in by_name["test_zt_pass"]["metadata"]
        rel_path = by_name["test_zt_fail"]["metadata"].get("trace_path")
        assert isinstance(rel_path, str)
        assert rel_path.startswith("traces/")
        assert zipfile.is_zipfile(report_dir / rel_path)


# ---------------------------------------------------------------------------
# 5. Optional live Chromium trace test
# ---------------------------------------------------------------------------


def test_live_chromium_trace_saved_on_failure(tmp_path: Path) -> None:
    """Verify a genuine Playwright trace .zip is produced if Chromium is installed."""
    try:
        driver = PlaywrightDriver.launch(browser_type="chromium", headless=True)
    except Exception as exc:  # pragma: no cover - skipped when Chromium unavailable
        pytest.skip(f"Playwright Chromium unavailable in test environment: {exc}")

    trace_file = tmp_path / "traces" / "live_chromium.zip"
    try:
        assert driver.start_tracing(screenshots=True, snapshots=True, sources=False) is True
        driver.page.set_content("<h1>Reinwright Live Trace Test</h1>")
        saved = driver.stop_tracing(trace_file)
        assert saved == trace_file
        assert trace_file.exists()
        assert zipfile.is_zipfile(trace_file)
        with zipfile.ZipFile(trace_file, "r") as zf:
            names = zf.namelist()
            assert any(name.endswith(".trace") for name in names)
    finally:
        driver.close()
