"""Stage 1 (P0 Hardening) regression tests for plugin, dotenv, CLI, xdist_merge, SARIF, and reporter."""

from __future__ import annotations

import base64
import json
import logging
import sys
from datetime import UTC, datetime, timedelta
from importlib.metadata import PackageNotFoundError
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import reinwright
from reinwright.harness import plugin
from reinwright.harness.cli import format_markdown_summary
from reinwright.harness.cli import main as cli_main
from reinwright.harness.dotenv import auto_load_dotenv, load_dotenv, parse_dotenv
from reinwright.harness.xdist_merge import (
    discover_worker_shards,
    merge_worker_shards,
    save_worker_shard,
)
from reinwright.reporter import sarif as sarif_mod
from reinwright.reporter.html_report import render_html_report
from reinwright.reporter.sarif import render_sarif_report
from reinwright.reporter.scripts import REPORT_JS
from reinwright.reporter.sections.invariants import _build_invariant_rows
from reinwright.reporter.summary import save_evidence
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    InvariantConfig,
    InvariantViolation,
    NetworkRecord,
    SecurityFinding,
    SecurityReport,
    SecuritySeverity,
    StepRecord,
    TestEvidence,
    TestStatus,
    VerificationReport,
)

pytest_plugins = ["pytester"]

_TINY_PNG_B64 = base64.b64encode(
    bytes.fromhex(
        "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
        "0000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082"
    )
).decode("ascii")


# ---------------------------------------------------------------------------
# 1. plugin.py hardening
# ---------------------------------------------------------------------------


class TestPluginStage1Hardening:
    def test_dead_merge_helper_removed(self) -> None:
        assert not hasattr(plugin, "_merge_local_and_worker_evidences")

    def test_plugin_uses_pytest_stash_without_attaching_private_attributes(
        self, pytester: pytest.Pytester
    ) -> None:
        pytester.makeconftest(
            """
            import json
            from pathlib import Path
            import pytest

            LEAKED_ATTRS = {}

            def pytest_runtest_teardown(item):
                leaked_item = [k for k in vars(item) if k.startswith("_reinwright_")]
                leaked_cfg = [k for k in vars(item.config) if k.startswith("_reinwright_")]
                LEAKED_ATTRS[item.nodeid] = {
                    "item": leaked_item,
                    "config": leaked_cfg,
                }

            def pytest_sessionfinish(session, exitstatus):
                LEAKED_ATTRS["session_config"] = [
                    k for k in vars(session.config) if k.startswith("_reinwright_")
                ]
                out = Path(session.config.rootpath) / "stash_audit.json"
                out.write_text(json.dumps(LEAKED_ATTRS), encoding="utf-8")
            """
        )
        pytester.makepyfile(
            test_stash="""
            def test_with_harness(harness):
                harness.invariants(no_5xx=True)
                assert True
            """
        )

        report_dir = pytester.path / "rep"
        result = pytester.runpytest(f"--reinwright-report-dir={report_dir}")
        result.assert_outcomes(passed=1)
        assert (report_dir / "evidence.json").exists()

        audit = json.loads((pytester.path / "stash_audit.json").read_text(encoding="utf-8"))
        assert audit["session_config"] == []
        for nodeid, info in audit.items():
            if nodeid == "session_config":
                continue
            assert info["item"] == [], f"Unexpected private attrs on item {nodeid}: {info['item']}"
            assert info["config"] == [], f"Unexpected private attrs on config: {info['config']}"

    def test_collect_only_does_not_delete_xdist_shards_or_print_summary(
        self, pytester: pytest.Pytester
    ) -> None:
        report_dir = pytester.path / "rep"
        ev = TestEvidence(test_name="tests/test_prev.py::test_existing", status=TestStatus.PASSED)
        shard_path = save_worker_shard([ev], report_dir, "gw0", also_write_legacy_workers_dir=True)
        legacy_shard = report_dir / "workers" / "gw0.json"
        assert shard_path.exists()
        assert legacy_shard.exists()

        pytester.makepyfile(
            test_sample="""
            def test_one():
                assert True
            """
        )

        result = pytester.runpytest("--collect-only", f"--reinwright-report-dir={report_dir}")
        assert result.ret == 0
        assert shard_path.exists(), "--collect-only must NOT delete xdist worker shards"
        assert legacy_shard.exists(), "--collect-only must NOT delete legacy workers/*.json shards"
        assert not (report_dir / "evidence.json").exists()
        assert "Reinwright Zero-Trust Evidence" not in result.stdout.str()

    def test_terminal_summary_does_not_print_stale_evidence_when_no_reinwright_fixtures_used(
        self, pytester: pytest.Pytester
    ) -> None:
        report_dir = pytester.path / "rep"
        stale_ev = TestEvidence(
            test_name="tests/test_old_run.py::test_stale_previous_session",
            status=TestStatus.FAILED,
            error_message="Old failure from yesterday",
        )
        save_evidence([stale_ev], report_dir / "evidence.json")

        pytester.makepyfile(
            test_plain_unit="""
            def test_plain_math():
                assert 1 + 1 == 2
            """
        )

        result = pytester.runpytest(f"--reinwright-report-dir={report_dir}")
        result.assert_outcomes(passed=1)
        stdout = result.stdout.str()
        assert "Reinwright Zero-Trust Evidence" not in stdout
        assert "test_stale_previous_session" not in stdout

    def test_zero_trust_page_and_harness_do_not_double_evaluate_on_teardown(
        self, pytester: pytest.Pytester
    ) -> None:
        pytester.makeconftest(
            """
            import json
            import zipfile
            from pathlib import Path
            import pytest

            EVAL_COUNTS = {}

            class FakeTracing:
                def start(self, **kwargs):
                    pass

                def stop(self, *, path=None):
                    if path is not None:
                        with zipfile.ZipFile(Path(path), "w") as zf:
                            zf.writestr("trace.trace", "{}")

            class FakeContext:
                def __init__(self):
                    self.tracing = FakeTracing()
                    self.closed = False

                def cookies(self):
                    if self.closed:
                        raise RuntimeError("context already closed")
                    return [{"name": "sid", "value": "abc", "secure": False, "httpOnly": False}]

            class FakePage:
                def __init__(self):
                    self.url = "https://app.example.com/"
                    self.context = FakeContext()
                    self._handlers = {}

                def on(self, event, fn):
                    self._handlers.setdefault(event, []).append(fn)

                def remove_listener(self, event, fn):
                    if event in self._handlers and fn in self._handlers[event]:
                        self._handlers[event].remove(fn)

                def title(self):
                    return "Demo"

                def evaluate(self, script):
                    return {}

            @pytest.fixture
            def page():
                p = FakePage()
                yield p
                p.context.closed = True

            @pytest.fixture(autouse=True)
            def _spy_evaluate(request):
                if "harness" not in request.fixturenames:
                    yield
                    return
                h = request.getfixturevalue("harness")
                orig = h.evaluate
                EVAL_COUNTS[request.node.name] = 0

                def _counted():
                    EVAL_COUNTS[request.node.name] += 1
                    return orig()

                h.evaluate = _counted
                yield

            def pytest_sessionfinish(session, exitstatus):
                out = Path(session.config.rootpath) / "eval_counts.json"
                out.write_text(json.dumps(EVAL_COUNTS), encoding="utf-8")
            """
        )
        pytester.makepyfile(
            test_eval_once="""
            def test_ztp_trace_on_failure(zero_trust_page, harness):
                assert zero_trust_page.url == "https://app.example.com/"

            def test_harness_only(harness):
                harness.invariants(no_5xx=True)
                assert True
            """
        )

        # Case 1: --reinwright-no-auto-verify + --reinwright-trace=on-failure
        report_no_av = pytester.path / "rep-no-av"
        res1 = pytester.runpytest(
            "--reinwright-no-auto-verify",
            "--reinwright-trace=on-failure",
            f"--reinwright-report-dir={report_no_av}",
        )
        res1.assert_outcomes(passed=2)
        counts1 = json.loads((pytester.path / "eval_counts.json").read_text(encoding="utf-8"))
        assert counts1["test_ztp_trace_on_failure"] == 1
        assert counts1["test_harness_only"] == 1

        # Case 2: --reinwright-no-auto-verify + --reinwright-trace=all
        report_all = pytester.path / "rep-all"
        res2 = pytester.runpytest(
            "--reinwright-no-auto-verify",
            "--reinwright-trace=all",
            f"--reinwright-report-dir={report_all}",
        )
        res2.assert_outcomes(passed=2)
        counts2 = json.loads((pytester.path / "eval_counts.json").read_text(encoding="utf-8"))
        assert counts2["test_ztp_trace_on_failure"] == 1
        assert counts2["test_harness_only"] == 1

        # Case 3: default auto-verify ON + --reinwright-trace=on-failure
        report_default = pytester.path / "rep-default"
        res3 = pytester.runpytest(
            "--reinwright-trace=on-failure",
            f"--reinwright-report-dir={report_default}",
        )
        res3.assert_outcomes(passed=2)
        counts3 = json.loads((pytester.path / "eval_counts.json").read_text(encoding="utf-8"))
        assert counts3["test_ztp_trace_on_failure"] == 1
        assert counts3["test_harness_only"] == 1


# ---------------------------------------------------------------------------
# 2. dotenv.py hardening
# ---------------------------------------------------------------------------


class TestDotenvStage1Hardening:
    def test_non_utf8_dotenv_does_not_crash_load_or_pytest_configure(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        bad_env = tmp_path / ".env"
        bad_env.write_bytes(b"\xff\xfeAPI_KEY=caf\xe9\n")

        target_env: dict[str, str] = {}
        with caplog.at_level(logging.WARNING, logger="reinwright.harness.dotenv"):
            loaded = load_dotenv(bad_env, environ=target_env)
        assert loaded is None
        assert target_env == {}
        assert any("Skipping unreadable .env file" in rec.message for rec in caplog.records)

        # auto_load_dotenv also skips cleanly without crashing
        assert auto_load_dotenv(search_dirs=[tmp_path], environ=target_env) is None

        # pytest_configure must not crash when cwd/rootpath has a non-UTF-8 .env
        class _FakeCfg:
            rootpath = tmp_path

            def getoption(self, name: str) -> Any:
                if name == "--reinwright-report-dir":
                    return str(tmp_path / "rep")
                return False

            def getini(self, name: str) -> str:
                return ""

            def addinivalue_line(self, name: str, line: str) -> None:
                return None

        plugin.pytest_configure(_FakeCfg())  # type: ignore[arg-type]

    def test_parse_dotenv_multiline_double_quoted_and_single_quoted_values(self) -> None:
        content = (
            'PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\n'
            "MIIEowIBAAKCAQEA\n"
            '# not a comment\n'
            'INNER_KEY=not_a_separate_var\n'
            'escaped_quote=\\"hello\\" and slash=\\\\"\n'
            'AFTER_DOUBLE=ok # inline comment\n'
            "SINGLE_CERT='line one\n"
            "literal \\n stays literal\n"
            "# still inside single quotes\n"
            "line four' # trailing comment after single quote\n"
            'export MULTILINE_EXPORT="alpha\r\nbeta"\r\n'
            'EMPTY_VAL=\n'
            'TRAILING_ESCAPED_BACKSLASH="ends with slash\\\\" # comment\n'
            "FINAL_KEY=done\n"
        )
        parsed = parse_dotenv(content)
        assert parsed["PRIVATE_KEY"] == (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA\n"
            "# not a comment\n"
            "INNER_KEY=not_a_separate_var\n"
            'escaped_quote="hello" and slash=\\'
        )
        assert "INNER_KEY" not in parsed
        assert parsed["AFTER_DOUBLE"] == "ok"
        assert parsed["SINGLE_CERT"] == (
            "line one\nliteral \\n stays literal\n# still inside single quotes\nline four"
        )
        assert parsed["MULTILINE_EXPORT"] == "alpha\nbeta"
        assert parsed["EMPTY_VAL"] == ""
        assert parsed["TRAILING_ESCAPED_BACKSLASH"] == "ends with slash\\"
        assert parsed["FINAL_KEY"] == "done"

    def test_cli_doctor_handles_non_utf8_dotenv_gracefully(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        (tmp_path / ".env").write_bytes(b"\x80\x81\x82INVALID=1\n")
        monkeypatch.chdir(tmp_path)
        rc = cli_main(["doctor"])
        assert rc == 0
        out = capsys.readouterr().out
        assert "unreadable" in out


# ---------------------------------------------------------------------------
# 3. cli.py hardening
# ---------------------------------------------------------------------------


class TestCLIStage1Hardening:
    def test_format_markdown_summary_escapes_pipes_backticks_newlines_and_html(self) -> None:
        healed_step = StepRecord(
            step_index=1,
            goal="click",
            url_before="https://app.test/a|b`c`\nnext",
            url_after="https://app.test/a|b`c`\nnext",
            action=AgentAction(
                action=ActionType.CLICK,
                mark_id=3,
                reason="Healed `btn` | pipe\n<script>alert(1)</script>",
            ),
            outcome=ActionOutcome(success=True),
            healed=True,
        )
        ev = TestEvidence(
            test_name="tests/test_md.py::test_case[a|b`c`\n|injected|]",
            status=TestStatus.FAILED,
            steps=[healed_step],
            verification=VerificationReport(
                passed=False,
                invariant_violations=[
                    InvariantViolation(
                        rule="rule|with`tick`\nbreak",
                        message="Broken `code` | col\n## Injected Heading\n<img src=x onerror=1>",
                    )
                ],
            ),
        )
        md = format_markdown_summary(
            [ev],
            title="Report | `Title`\n## Fake Heading <script>x</script>",
        )

        # Headline must be a single line with escaped HTML/pipes/backticks
        first_line = md.splitlines()[0]
        assert first_line.startswith("## ❌ ")
        assert "<script>" not in first_line
        assert "&lt;script&gt;" in first_line
        assert "\\|" in first_line
        assert "\\`Title\\`" in first_line
        assert "\n## Fake Heading" not in md
        assert "\n## Injected Heading" not in md

        # Every Markdown table row must stay on a single line with exact unescaped column count
        lines = md.splitlines()
        main_table_idx = lines.index(
            "| Test | Status | Steps | Cache / Heal | LLM Cost | Duration | Issues / Violations |"
        )
        main_row = lines[main_table_idx + 2]
        unescaped_pipes = main_row.replace("\\|", "").count("|")
        assert unescaped_pipes == 8, f"Expected 8 table pipes (7 cols), got: {main_row}"
        assert "``tests/test_md.py::test_case[a\\|b`c` \\|injected\\|]``" in main_row

        healed_table_idx = lines.index("| Test | Step | Action | URL | Reason |")
        healed_row = lines[healed_table_idx + 2]
        assert healed_row.replace("\\|", "").count("|") == 6
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in healed_row
        assert "\\`btn\\`" in healed_row

        # Violation bullet must escape HTML, pipes, backticks, and collapse newlines
        violation_lines = [ln for ln in lines if ln.startswith("  - ")]
        assert len(violation_lines) == 1
        assert "<img" not in violation_lines[0]
        assert "&lt;img src=x onerror=1&gt;" in violation_lines[0]
        assert "\\`code\\`" in violation_lines[0]
        assert "\\|" in violation_lines[0]


# ---------------------------------------------------------------------------
# 4. xdist_merge.py hardening
# ---------------------------------------------------------------------------


class TestXdistMergeStage1Hardening:
    def test_corrupted_shard_logs_warning_and_continues_merging_valid_shards(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        report_dir = tmp_path / "rep"
        t0 = datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC)
        ev_valid = TestEvidence(
            test_name="tests/test_ok.py::test_good",
            status=TestStatus.PASSED,
            started_at=t0,
            finished_at=t0 + timedelta(seconds=1),
        )
        ev_local = TestEvidence(
            test_name="tests/test_local.py::test_local",
            status=TestStatus.PASSED,
            started_at=t0 + timedelta(seconds=2),
            finished_at=t0 + timedelta(seconds=3),
        )

        save_worker_shard([ev_valid], report_dir, "gw0")
        # Corrupted partial JSON shard
        (report_dir / "evidence.gw1.json").write_text('[{"test_name": "broken', encoding="utf-8")
        # Non-UTF-8 binary garbage shard
        (report_dir / "evidence.gw2.json").write_bytes(b"\xff\xfe\x00\x01corrupt")
        # Valid JSON but wrong Pydantic schema
        (report_dir / "evidence.gw3.json").write_text('[{"not_a_valid_field": 123}]', encoding="utf-8")

        assert len(discover_worker_shards(report_dir)) == 4

        with caplog.at_level(logging.WARNING, logger="reinwright.harness.xdist_merge"):
            merged = merge_worker_shards(report_dir, local_evidences=[ev_local])

        assert [ev.test_name for ev in merged] == [
            "tests/test_ok.py::test_good",
            "tests/test_local.py::test_local",
        ]
        warn_msgs = [r.message for r in caplog.records if r.levelno == logging.WARNING]
        assert len(warn_msgs) == 3
        assert any("evidence.gw1.json" in m for m in warn_msgs)
        assert any("evidence.gw2.json" in m for m in warn_msgs)
        assert any("evidence.gw3.json" in m for m in warn_msgs)

    def test_pytest_sessionfinish_survives_corrupted_worker_shard(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
        report_dir = tmp_path / "rep"
        ev_valid = TestEvidence(test_name="tests/test_ok.py::test_survives", status=TestStatus.PASSED)
        save_worker_shard([ev_valid], report_dir, "gw0")
        (report_dir / "evidence.gw1.json").write_text("{truncated", encoding="utf-8")

        class _FakeConfig:
            def getoption(self, name: str) -> Any:
                return {"--reinwright-report-dir": str(report_dir)}.get(name)

            def getini(self, name: str) -> str:
                return ""

        plugin.pytest_sessionfinish(SimpleNamespace(config=_FakeConfig()), 0)  # type: ignore[arg-type]
        merged_json = json.loads((report_dir / "evidence.json").read_text(encoding="utf-8"))
        assert [item["test_name"] for item in merged_json] == ["tests/test_ok.py::test_survives"]
        assert (report_dir / "report.html").exists()


# ---------------------------------------------------------------------------
# 5. sarif.py hardening
# ---------------------------------------------------------------------------


class TestSARIFStage1Hardening:
    def test_fallback_tool_version_not_hardcoded_1_8_0_and_resolves_dynamically(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert sarif_mod._FALLBACK_TOOL_VERSION != "1.8.0"
        assert sarif_mod._default_tool_version() == reinwright.__version__

        # Simulate importlib.metadata returning a dynamic version
        monkeypatch.setattr(sarif_mod, "_pkg_version", lambda name: "2.4.6")
        assert sarif_mod._default_tool_version() == "2.4.6"

        # Simulate PackageNotFoundError + reinwright absent from sys.modules -> clean fallback
        def _missing(name: str) -> str:
            raise PackageNotFoundError(name)

        monkeypatch.setattr(sarif_mod, "_pkg_version", _missing)
        monkeypatch.delitem(sys.modules, "reinwright", raising=False)
        assert sarif_mod._default_tool_version() == sarif_mod._FALLBACK_TOOL_VERSION
        assert sarif_mod._default_tool_version() != "1.8.0"

    def test_sarif_does_not_skip_no_secret_leaks_when_audit_security_ran(
        self, tmp_path: Path
    ) -> None:
        raw_secret = "sk-proj-PostAuditLeakedKey9876543210abcd"
        ev = TestEvidence(
            test_name="tests/test_sec.py::test_both_audit_and_invariant",
            status=TestStatus.FAILED,
            security_reports=[
                SecurityReport(
                    url="https://app.example.com/profile",
                    passed=False,
                    findings=[
                        SecurityFinding(
                            rule_id="secret-in-body",
                            category="secret",
                            severity=SecuritySeverity.CRITICAL,
                            location="https://app.example.com/profile",
                            message="Earlier audit_security secret finding",
                            redacted_evidence="ghp_****1234",
                        ),
                        SecurityFinding(
                            rule_id="missing-header-csp",
                            category="headers",
                            severity=SecuritySeverity.HIGH,
                            location="https://app.example.com/profile",
                            message="Missing CSP header",
                        ),
                    ],
                )
            ],
            verification=VerificationReport(
                passed=False,
                invariant_violations=[
                    InvariantViolation(
                        rule="no_secret_leaks",
                        message=f"Detected leaked key in API response: {raw_secret}",
                        details={"raw": raw_secret},
                    ),
                    InvariantViolation(
                        rule="require_security_headers",
                        message="Missing CSP header",
                    ),
                ],
            ),
        )

        sarif = render_sarif_report(ev, repo_root=tmp_path)
        result_rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]

        # Both the audit_security finding AND no_secret_leaks invariant MUST be emitted
        assert "security/secret-in-body" in result_rule_ids
        assert "security/no_secret_leaks" in result_rule_ids
        # Headers invariant still deduplicated when covered by audit_security
        assert "security/missing-header-csp" in result_rule_ids
        assert "security/require_security_headers" not in result_rule_ids

        # Raw secret must still be redacted
        serialized = json.dumps(sarif)
        assert raw_secret not in serialized
        assert "[REDACTED]" in serialized


# ---------------------------------------------------------------------------
# 6. sections/invariants.py & scripts.py hardening
# ---------------------------------------------------------------------------


class TestReporterInvariantsAndScriptsStage1Hardening:
    def test_invariant_rows_exclude_negative_probes_from_4xx_5xx_and_failed_counts(self) -> None:
        ev = TestEvidence(
            test_name="tests/test_auth_matrix.py::test_rbac",
            status=TestStatus.PASSED,
            invariants=InvariantConfig(no_4xx=True, no_5xx=True, max_failed_requests=0),
            network=[
                NetworkRecord(
                    url="https://api.example.com/admin",
                    method="GET",
                    status=401,
                    is_negative_probe=True,
                ),
                NetworkRecord(
                    url="https://api.example.com/admin",
                    method="DELETE",
                    status=403,
                    is_negative_probe=True,
                ),
                NetworkRecord(
                    url="https://api.example.com/fuzz",
                    method="POST",
                    status=500,
                    is_negative_probe=True,
                ),
                NetworkRecord(
                    url="https://api.example.com/timeout-probe",
                    method="GET",
                    failed=True,
                    failure_text="net::ERR_ABORTED",
                    is_negative_probe=True,
                ),
                NetworkRecord(
                    url="https://api.example.com/health",
                    method="GET",
                    status=200,
                    is_negative_probe=False,
                ),
            ],
            verification=VerificationReport(passed=True),
        )

        rows = {row["name"]: row for row in _build_invariant_rows(ev)}
        assert rows["no_4xx"]["status"] == "PASS"
        assert rows["no_4xx"]["actual"] == "0 HTTP 4xx"
        assert rows["no_5xx"]["status"] == "PASS"
        assert rows["no_5xx"]["actual"] == "0 HTTP 5xx"
        assert rows["max_failed_requests"]["status"] == "PASS"
        assert rows["max_failed_requests"]["actual"] == "0 failed request(s)"

        # Non-probe 4xx/5xx records are still counted accurately
        ev_mixed = ev.model_copy(
            update={
                "network": [
                    *ev.network,
                    NetworkRecord(
                        url="https://api.example.com/real-404",
                        method="GET",
                        status=404,
                        is_negative_probe=False,
                    ),
                    NetworkRecord(
                        url="https://api.example.com/real-502",
                        method="GET",
                        status=502,
                        is_negative_probe=False,
                    ),
                ]
            }
        )
        rows_mixed = {row["name"]: row for row in _build_invariant_rows(ev_mixed)}
        assert rows_mixed["no_4xx"]["actual"] == "1 HTTP 4xx"
        assert rows_mixed["no_5xx"]["actual"] == "1 HTTP 5xx"

    def test_scripts_hides_action_overlay_for_after_and_raw_views(self) -> None:
        assert "syncActionOverlay" in REPORT_JS
        assert 'wrap.querySelector("svg.action-overlay")' in REPORT_JS
        assert 'label === "annotated" || label === "before"' in REPORT_JS
        assert 'overlay.style.display = showOverlay ? "" : "none"' in REPORT_JS
        assert 'overlay.style.display !== "none"' in REPORT_JS

        # Build a real HTML report containing Annotated, After, and Raw tabs + SVG action overlay
        step = StepRecord(
            step_index=1,
            goal="Click submit",
            url_before="https://app.example.com/form",
            url_after="https://app.example.com/done",
            action=AgentAction(action=ActionType.CLICK, mark_id=1, reason="Submit"),
            outcome=ActionOutcome(
                success=True,
                target_x=100.0,
                target_y=50.0,
                screenshot_b64=base64.b64encode(b"after-bytes-12345").decode("ascii"),
            ),
            screenshot_b64=base64.b64encode(b"raw-bytes-67890").decode("ascii"),
            annotated_screenshot_b64=_TINY_PNG_B64,
        )
        ev = TestEvidence(
            test_name="tests/test_ui.py::test_overlay_toggle",
            status=TestStatus.PASSED,
            steps=[step],
        )
        html_doc = render_html_report([ev])
        assert 'svg class="action-overlay"' in html_doc
        assert ">Annotated</button>" in html_doc
        assert ">After</button>" in html_doc
        assert ">Raw</button>" in html_doc

    @pytest.mark.browser
    def test_scripts_hides_action_overlay_for_after_and_raw_views_live_chromium(self) -> None:
        from playwright.sync_api import sync_playwright

        from tests.conftest import skip_or_fail_if_browser_required

        step = StepRecord(
            step_index=1,
            goal="Click submit",
            url_before="https://app.example.com/form",
            url_after="https://app.example.com/done",
            action=AgentAction(action=ActionType.CLICK, mark_id=1, reason="Submit"),
            outcome=ActionOutcome(
                success=True,
                target_x=100.0,
                target_y=50.0,
                screenshot_b64=base64.b64encode(b"after-bytes-12345").decode("ascii"),
            ),
            screenshot_b64=base64.b64encode(b"raw-bytes-67890").decode("ascii"),
            annotated_screenshot_b64=_TINY_PNG_B64,
        )
        ev = TestEvidence(
            test_name="tests/test_ui.py::test_overlay_toggle",
            status=TestStatus.PASSED,
            steps=[step],
        )
        html_doc = render_html_report([ev])

        with sync_playwright() as p:
            try:
                browser = p.chromium.launch(headless=True)
            except Exception as exc:
                skip_or_fail_if_browser_required(f"Playwright Chromium unavailable: {exc}")
            try:
                page = browser.new_page()
                page.set_content(html_doc)
                overlay = page.locator("svg.action-overlay").first
                assert overlay.evaluate("el => el.style.display") != "none"

                # Switch to After -> overlay hidden, zoom modal omits overlay
                page.locator(".shot-tab", has_text="After").click()
                assert overlay.evaluate("el => el.style.display") == "none"
                page.locator(".shot-stage").first.click()
                assert page.locator("#zoom-stage svg.action-overlay").count() == 0
                page.locator("#zoom-close").click()

                # Switch to Raw -> overlay hidden
                page.locator(".shot-tab", has_text="Raw").click()
                assert overlay.evaluate("el => el.style.display") == "none"

                # Switch back to Annotated -> overlay shown again, zoom modal includes overlay
                page.locator(".shot-tab", has_text="Annotated").click()
                assert overlay.evaluate("el => el.style.display") != "none"
                page.locator(".shot-stage").first.click()
                assert page.locator("#zoom-stage svg.action-overlay").count() == 1
                page.locator("#zoom-close").click()
            finally:
                browser.close()


class TestPluginDXFixes:
    def test_provider_autodetection_browser_env_and_doctor_google_key(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from reinwright.harness.cli.cmd_doctor import _DOCTOR_ENV_VARS
        from reinwright.harness.plugin import options as _o
        from reinwright.types import ProviderName

        assert "GOOGLE_API_KEY" in _DOCTOR_ENV_VARS

        class _Cfg:
            def __init__(self, opts: dict[str, Any] | None = None, ini: dict[str, str] | None = None):
                self._opts = opts or {}
                self._ini = ini or {}

            def getoption(self, name: str) -> Any:
                return self._opts.get(name)

            def getini(self, name: str) -> str:
                return self._ini.get(name, "")

        for var in (
            "REINWRIGHT_PROVIDER",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "OLLAMA_HOST",
            "REINWRIGHT_BROWSER",
        ):
            monkeypatch.delenv(var, raising=False)

        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
        assert _o._resolve_provider_name(_Cfg()) == ProviderName.ANTHROPIC  # type: ignore[arg-type]
        monkeypatch.delenv("ANTHROPIC_API_KEY")
        monkeypatch.setenv("GOOGLE_API_KEY", "goog-test")
        assert _o._resolve_provider_name(_Cfg()) == ProviderName.GEMINI  # type: ignore[arg-type]
        monkeypatch.setenv("REINWRIGHT_BROWSER", "firefox")
        assert _o._resolve_browser(_Cfg()) == "firefox"  # type: ignore[arg-type]

    def test_zero_trust_falsy_env_and_no_zero_trust_flag_and_lifecycle_activation(
        self, pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from reinwright.harness.plugin import lifecycle as _lc
        from reinwright.harness.plugin import options as _o

        assert "--reinwright-no-zero-trust" in _o._REINWRIGHT_CLI_OPTIONS
        assert "--reinwright-no-dotenv" in _o._REINWRIGHT_CLI_OPTIONS

        class _Cfg:
            def __init__(self, opts: dict[str, Any] | None = None, ini: dict[str, str] | None = None):
                self._opts = opts or {}
                self._ini = ini or {}

            def getoption(self, name: str) -> Any:
                return self._opts.get(name)

            def getini(self, name: str) -> str:
                return self._ini.get(name, "")

        for var in ("REINWRIGHT_ZERO_TRUST", "REINWRIGHT_PROVIDER", "REINWRIGHT_BROWSER"):
            monkeypatch.delenv(var, raising=False)

        ini_on = {"reinwright_zero_trust": "true"}
        for falsy in ("0", "false", "no", "off"):
            monkeypatch.setenv("REINWRIGHT_ZERO_TRUST", falsy)
            assert _o._resolve_zero_trust_enabled(_Cfg(ini=ini_on)) is False  # type: ignore[arg-type]
            assert _lc._has_reinwright_config_options(_Cfg()) is False  # type: ignore[arg-type]

        monkeypatch.setenv("REINWRIGHT_ZERO_TRUST", "1")
        assert _o._resolve_zero_trust_enabled(
            _Cfg(opts={"--reinwright-no-zero-trust": True}, ini=ini_on)  # type: ignore[arg-type]
        ) is False

        pytester.makeini("[pytest]\nreinwright_zero_trust = true\n")
        pytester.makepyfile(
            test_zt_override="""
            from reinwright.harness.plugin import options as _o

            def test_flag_disables_ini(request):
                assert _o._resolve_zero_trust_enabled(request.config) is False
            """
        )
        monkeypatch.delenv("REINWRIGHT_ZERO_TRUST", raising=False)
        pytester.runpytest("--reinwright-no-zero-trust").assert_outcomes(passed=1)

    def test_zero_trust_page_launches_configured_browser_when_explicit_flags_set(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pytest.importorskip("playwright.sync_api", reason="optional web extra not installed")
        import playwright.sync_api as pw_sync

        from tests.fakes import FakeContext

        launched: list[tuple[str, bool, dict[str, Any]]] = []

        class _FakeBrowser:
            def new_context(self, **kwargs: Any) -> FakeContext:
                launched[-1] = (launched[-1][0], launched[-1][1], kwargs)
                return FakeContext()

            def close(self) -> None:
                return None

        class _FakeLauncher:
            def __init__(self, name: str) -> None:
                self._name = name

            def launch(self, *, headless: bool = True, **_kw: Any) -> _FakeBrowser:
                launched.append((self._name, headless, {}))
                return _FakeBrowser()

        class _FakePW:
            chromium = _FakeLauncher("chromium")
            firefox = _FakeLauncher("firefox")
            webkit = _FakeLauncher("webkit")

            def stop(self) -> None:
                return None

        class _FakePWManager:
            def start(self) -> _FakePW:
                return _FakePW()

        monkeypatch.setattr(pw_sync, "sync_playwright", lambda: _FakePWManager())

        from reinwright.harness.assertions import AssertionHarness

        class _FakeReq:
            fixturenames = ("zero_trust_page", "harness", "page")
            node = SimpleNamespace(nodeid="test_explicit_browser", stash={})

            class _Cfg:
                def getoption(self, name: str) -> Any:
                    return {"--reinwright-browser": "firefox", "--reinwright-headed": True}.get(name)

                def getini(self, name: str) -> str:
                    return ""

            config = _Cfg()

            def getfixturevalue(self, name: str) -> Any:
                raise AssertionError(f"must not reuse unconfigured pytest-playwright {name!r}")

        h = AssertionHarness(test_name="explicit_browser_zt")
        gen = plugin.zero_trust_page.__wrapped__(_FakeReq(), h)  # type: ignore[attr-defined]
        next(gen)
        assert launched and launched[0][0] == "firefox" and launched[0][1] is False
        with pytest.raises(StopIteration):
            next(gen)

    def test_has_reinwright_config_options_ignores_negative_flags(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from reinwright.harness.plugin import lifecycle as _lc

        for key in (
            "REINWRIGHT_PROVIDER",
            "REINWRIGHT_MODEL",
            "REINWRIGHT_CACHE",
            "REINWRIGHT_TRACE",
            "REINWRIGHT_DEVICE",
            "REINWRIGHT_ZERO_TRUST",
            "REINWRIGHT_ORACLE_GUARD",
            "REINWRIGHT_API_BASE_URL",
            "REINWRIGHT_BROWSER",
            "REINWRIGHT_SCREENSHOTS",
            "REINWRIGHT_CACHE_DIR",
            "REINWRIGHT_REPORT_DIR",
        ):
            monkeypatch.delenv(key, raising=False)

        class _Cfg:
            def __init__(self, opts: dict[str, Any]) -> None:
                self._opts = opts

            def getoption(self, name: str) -> Any:
                return self._opts.get(name)

            def getini(self, name: str) -> str:
                return ""

        assert _lc._has_reinwright_config_options(_Cfg({"--reinwright-no-dotenv": True})) is False  # type: ignore[arg-type]
        assert (
            _lc._has_reinwright_config_options(_Cfg({"--reinwright-no-zero-trust": True})) is False  # type: ignore[arg-type]
        )
        assert _lc._has_reinwright_config_options(_Cfg({"--reinwright-provider": "mock"})) is True  # type: ignore[arg-type]
        assert _lc._has_reinwright_config_options(_Cfg({"--reinwright-zero-trust": True})) is True  # type: ignore[arg-type]
