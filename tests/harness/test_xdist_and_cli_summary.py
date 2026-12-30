"""Tests for cross-process atomic ReplayCacheStore, xdist shard merging, CLI summary, and CI YAML."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from reinwright.core.replay_cache import (
    FileLock,
    ReplayCacheStore,
    atomic_write_json,
    compute_extraction_key,
    sanitize_test_name,
)
from reinwright.harness.cli import format_markdown_summary
from reinwright.harness.cli import main as cli_main
from reinwright.harness.xdist_merge import (
    cleanup_stale_shards,
    current_worker_id,
    discover_worker_shards,
    generate_merged_reports,
    is_xdist_worker,
    merge_worker_shards,
    save_worker_shard,
    shard_path_for_worker,
)
from reinwright.reporter.summary import save_evidence
from reinwright.types import (
    A11yImpact,
    A11yReport,
    A11yViolation,
    ActionOutcome,
    ActionType,
    AgentAction,
    AssertionResult,
    InvariantViolation,
    SecurityFinding,
    SecurityReport,
    SecuritySeverity,
    StepRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
    VerificationReport,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _make_rich_evidences() -> list[TestEvidence]:
    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    ev_pass = TestEvidence(
        test_name="tests/test_checkout.py::test_checkout_healed_pass",
        status=TestStatus.PASSED,
        started_at=t0,
        duration_ms=1450.0,
        goals=["Complete checkout"],
        steps=[
            StepRecord(
                step_index=1,
                goal="Complete checkout",
                url_before="https://shop.example.com/cart",
                url_after="https://shop.example.com/checkout",
                action=AgentAction(action=ActionType.CLICK, mark_id=2, reason="Cached click"),
                outcome=ActionOutcome(success=True, url_after="https://shop.example.com/checkout"),
                from_cache=True,
                healed=False,
                token_usage=TokenUsage(cached=True),
            ),
            StepRecord(
                step_index=2,
                goal="Complete checkout",
                url_before="https://shop.example.com/checkout",
                url_after="https://shop.example.com/confirm",
                action=AgentAction(
                    action=ActionType.CLICK,
                    mark_id=7,
                    reason="Healed pay button after label rename",
                ),
                outcome=ActionOutcome(success=True, url_after="https://shop.example.com/confirm"),
                from_cache=False,
                healed=True,
                token_usage=TokenUsage(
                    prompt_tokens=800,
                    completion_tokens=150,
                    total_tokens=950,
                    cost_usd=0.0042,
                    model="claude-3-5-sonnet-latest",
                    provider="anthropic",
                ),
            ),
        ],
        verification=VerificationReport(
            passed=True,
            assertion_results=[AssertionResult(name="expect_url", category="state", passed=True)],
        ),
    )

    a11y_rep = A11yReport(
        url="https://shop.example.com/billing",
        min_impact=A11yImpact.SERIOUS,
        passed=False,
        violations=[
            A11yViolation(
                rule_id="image-alt",
                wcag="2.1-A",
                impact=A11yImpact.SERIOUS,
                selector="img.hero-banner",
                message="Image element is missing an alt attribute",
            )
        ],
    )
    sec_rep = SecurityReport(
        url="https://shop.example.com/billing",
        passed=False,
        findings=[
            SecurityFinding(
                rule_id="secret-leak",
                category="secret_leak",
                severity=SecuritySeverity.CRITICAL,
                location="GET /api/config",
                message="Exposed provider key in JSON response",
                redacted_evidence="sk-ant-****9999",
            )
        ],
    )
    ev_fail = TestEvidence(
        test_name="tests/test_billing.py::test_billing_zero_trust",
        status=TestStatus.FAILED,
        started_at=t0 + timedelta(seconds=5),
        duration_ms=2300.0,
        goals=["Verify billing page"],
        steps=[
            StepRecord(
                step_index=1,
                goal="Verify billing page",
                url_before="https://shop.example.com/billing",
                url_after="https://shop.example.com/billing",
                action=AgentAction(action=ActionType.DONE, reason="Done"),
                outcome=ActionOutcome(success=True, url_after="https://shop.example.com/billing"),
                from_cache=True,
                healed=False,
            )
        ],
        a11y_reports=[a11y_rep],
        security_reports=[sec_rep],
        verification=VerificationReport(
            passed=False,
            invariant_violations=[
                InvariantViolation(
                    rule="no_console_errors",
                    message="Observed 1 browser console error",
                )
            ],
            network_results=[
                AssertionResult(
                    name="POST /api/charge",
                    category="network",
                    passed=False,
                    message="Expected status 200, got 500",
                )
            ],
            a11y_reports=[a11y_rep],
            security_reports=[sec_rep],
        ),
        error_message="Zero-Trust verification failed",
    )
    return [ev_pass, ev_fail]


class TestAtomicCrossProcessReplayCache:
    def test_replay_cache_key_helpers(self) -> None:
        assert sanitize_test_name("tests/a.py::test_one") == "tests_a.py_test_one"
        assert len(compute_extraction_key(prompt="read", url="/x", schema_json={})) == 64

    def test_file_lock_reentrant_timeout_and_stale_recovery(self, tmp_path: Path) -> None:
        target = tmp_path / "cache.json"
        lock = FileLock(target, timeout_s=1.0, stale_after_s=30.0)
        assert lock.lock_path == Path(f"{target}.lock")

        # Reentrancy on the same thread succeeds without deadlock
        with FileLock(target, timeout_s=1.0) as outer:
            assert outer.lock_path.exists()
            with FileLock(target, timeout_s=0.1) as inner:
                assert inner.lock_path.exists()
            assert outer.lock_path.exists()
        assert not lock.lock_path.exists()

        # Active lockfile owned by another PID causes TimeoutError
        lock.lock_path.write_text("999999:1:1\n", encoding="ascii")
        with pytest.raises(TimeoutError):
            FileLock(target, timeout_s=0.05, stale_after_s=60.0).acquire()

        # Stale lockfile (older than stale_after_s) is automatically recovered
        old_ts = time.time() - 120.0
        os.utime(lock.lock_path, (old_ts, old_ts))
        with FileLock(target, timeout_s=0.5, stale_after_s=1.0) as recovered:
            assert recovered.lock_path.exists()
        assert not lock.lock_path.exists()

    def test_atomic_write_json_produces_valid_json_without_temp_files(self, tmp_path: Path) -> None:
        out = tmp_path / "nested" / "data.json"
        written = atomic_write_json(out, {"b": 2, "a": 1})
        assert written == out
        assert json.loads(out.read_text(encoding="utf-8")) == {"a": 1, "b": 2}
        assert not list(out.parent.glob(".tmp-*"))

    def test_multithread_concurrent_put_action_and_extraction_no_lost_keys(
        self, tmp_path: Path
    ) -> None:
        store = ReplayCacheStore(tmp_path)
        test_name = "tests/test_parallel.py::test_shared"
        n_workers = 8
        keys_per_worker = 10

        def _worker(worker_idx: int) -> None:
            for j in range(keys_per_worker):
                act_key = f"act_w{worker_idx}_{j}"
                ext_key = f"ext_w{worker_idx}_{j}"
                store.put_action(
                    test_name,
                    act_key,
                    AgentAction(action=ActionType.CLICK, mark_id=worker_idx * 100 + j),
                )
                store.put_extraction(
                    test_name,
                    ext_key,
                    {"selector": f"#el-{worker_idx}-{j}", "attr": "text"},
                )

        with ThreadPoolExecutor(max_workers=n_workers) as pool:
            futures = [pool.submit(_worker, i) for i in range(n_workers)]
            for fut in futures:
                fut.result()

        cache_file = store.path_for(test_name)
        doc = json.loads(cache_file.read_text(encoding="utf-8"))
        assert len(doc["entries"]) == n_workers * keys_per_worker
        assert len(doc["extractions"]) == n_workers * keys_per_worker
        assert not list(tmp_path.glob("*.lock"))
        assert not list(tmp_path.glob(".tmp-*"))

        for i in range(n_workers):
            for j in range(keys_per_worker):
                loaded_act = store.get_action(test_name, f"act_w{i}_{j}")
                assert loaded_act is not None
                assert loaded_act.mark_id == i * 100 + j
                loaded_ext = store.get_extraction(test_name, f"ext_w{i}_{j}")
                assert loaded_ext == {"selector": f"#el-{i}-{j}", "attr": "text"}

    def test_cross_process_concurrent_writes_preserve_all_keys(self, tmp_path: Path) -> None:
        n_procs = 4
        keys_per_proc = 8
        test_name = "tests/test_mp.py::test_cross_proc"

        worker_code = """
import sys
from reinwright.core.replay_cache import ReplayCacheStore
from reinwright.types import ActionType, AgentAction

cache_dir, proc_id, count, test_name = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
store = ReplayCacheStore(cache_dir, lock_timeout_s=15.0)
for idx in range(count):
    store.put_action(
        test_name,
        f"p{proc_id}_a{idx}",
        AgentAction(action=ActionType.FILL, mark_id=proc_id * 100 + idx, text=f"v-{proc_id}-{idx}"),
    )
    store.put_extraction(
        test_name,
        f"p{proc_id}_e{idx}",
        {"proc": proc_id, "idx": idx},
    )
"""
        env = dict(os.environ)
        src_path = str(REPO_ROOT / "src")
        env["PYTHONPATH"] = (
            f"{src_path}{os.pathsep}{env['PYTHONPATH']}" if env.get("PYTHONPATH") else src_path
        )

        procs = [
            subprocess.Popen(
                [sys.executable, "-c", worker_code, str(tmp_path), str(pid), str(keys_per_proc), test_name],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for pid in range(n_procs)
        ]
        for proc in procs:
            stdout, stderr = proc.communicate(timeout=30)
            assert proc.returncode == 0, f"Worker failed: {stdout}\n{stderr}"

        store = ReplayCacheStore(tmp_path)
        cache_file = store.path_for(test_name)
        doc = json.loads(cache_file.read_text(encoding="utf-8"))
        assert len(doc["entries"]) == n_procs * keys_per_proc
        assert len(doc["extractions"]) == n_procs * keys_per_proc
        assert not list(tmp_path.glob("*.lock"))


class TestXdistShardMerge:
    def test_worker_env_helpers_and_shard_path(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
        assert is_xdist_worker() is False
        assert current_worker_id() is None

        monkeypatch.setenv("PYTEST_XDIST_WORKER", "gw0")
        assert is_xdist_worker() is True
        assert current_worker_id() == "gw0"

        assert shard_path_for_worker(tmp_path, "gw0") == tmp_path / "evidence.gw0.json"
        assert shard_path_for_worker(tmp_path, "worker/1") == tmp_path / "evidence.worker_1.json"

    def test_save_discover_dedup_cleanup_and_generate_merged_reports(self, tmp_path: Path) -> None:
        ev_pass, ev_fail = _make_rich_evidences()
        report_dir = tmp_path / "report"

        # Save worker shards (default skips legacy workers/; opt-in writes legacy shard too)
        shard0 = save_worker_shard([ev_fail], report_dir, "gw0")
        shard1 = save_worker_shard(
            [ev_pass, ev_fail], report_dir, "gw1", also_write_legacy_workers_dir=True
        )

        assert shard0 == (report_dir / "evidence.gw0.json").resolve()
        assert shard1 == (report_dir / "evidence.gw1.json").resolve()
        assert not (report_dir / "workers" / "gw0.json").exists()
        assert (report_dir / "workers" / "gw1.json").exists()

        # Unified evidence.json must NEVER be treated as a worker shard
        save_evidence([ev_pass], report_dir / "evidence.json")
        discovered = discover_worker_shards(report_dir)
        discovered_names = {p.name for p in discovered}
        assert "evidence.gw0.json" in discovered_names
        assert "evidence.gw1.json" in discovered_names
        assert "gw0.json" not in discovered_names
        assert "gw1.json" in discovered_names
        assert "evidence.json" not in discovered_names

        # Merge deduplicates & sorts chronologically (ev_pass started earlier than ev_fail)
        merged = merge_worker_shards(report_dir, local_evidences=[ev_pass])
        assert [ev.test_name for ev in merged] == [ev_pass.test_name, ev_fail.test_name]

        # Generate unified evidence.json, report.html, junit.xml, results.sarif
        junit_target = report_dir / "junit.xml"
        sarif_target = report_dir / "results.sarif"
        merged_all, (ev_path, html_path, junit_path, sarif_path) = generate_merged_reports(
            report_dir,
            junit_path=junit_target,
            sarif_path=sarif_target,
            screenshot_mode="on-failure",
        )
        assert len(merged_all) == 2
        assert ev_path.exists()
        assert html_path.exists()
        assert junit_path is not None and junit_path.exists()
        assert sarif_path is not None and sarif_path.exists()

        # Validate generated outputs
        ev_json = json.loads(ev_path.read_text(encoding="utf-8"))
        assert len(ev_json) == 2
        assert "test_checkout_healed_pass" in html_path.read_text(encoding="utf-8")

        junit_root = ET.fromstring(junit_path.read_text(encoding="utf-8"))
        testsuite = junit_root.find("testsuite")
        assert testsuite is not None
        assert testsuite.attrib["tests"] == "2"
        assert testsuite.attrib["failures"] == "1"

        sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
        assert sarif_doc["version"] == "2.1.0"
        assert len(sarif_doc["runs"][0]["results"]) >= 2

        # Cleanup removes shards (both evidence.*.json and legacy workers/*.json) but keeps evidence.json
        removed = cleanup_stale_shards(report_dir)
        assert removed == 3
        assert discover_worker_shards(report_dir) == []
        assert (report_dir / "evidence.json").exists()

    def test_dedup_handles_finished_at_none_without_type_error(self, tmp_path: Path) -> None:
        from reinwright.reporter.merge import dedup_and_sort_evidences
        from reinwright.reporter.summary import load_summary_evidences

        t1 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
        t2 = t1 + timedelta(seconds=10)
        unfinished = TestEvidence(
            test_name="tests/test_rerun.py::test_t",
            status=TestStatus.FAILED,
            started_at=t1,
            finished_at=None,
        )
        finished = TestEvidence(
            test_name="tests/test_rerun.py::test_t",
            status=TestStatus.PASSED,
            started_at=t2,
            finished_at=t2,
        )

        # Direct helper (both orders) prefers finished attempt over unfinished
        assert dedup_and_sort_evidences([unfinished, finished]) == [finished]
        assert dedup_and_sort_evidences([finished, unfinished]) == [finished]

        # Shard merge and summary loading share the same None-safe dedup logic
        report_dir = tmp_path / "none_finished"
        save_worker_shard([unfinished], report_dir, "gw0")
        save_worker_shard([finished], report_dir, "gw1")
        assert merge_worker_shards(report_dir) == [finished]
        assert load_summary_evidences(report_dir) == [finished]


class TestCLISummaryCommand:
    def test_markdown_summary_renders_kpis_table_healed_and_violations(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        ev_pass, ev_fail = _make_rich_evidences()
        evidence_file = tmp_path / "evidence.json"
        save_evidence([ev_pass, ev_fail], evidence_file)

        out_md = tmp_path / "pr-comment.md"
        rc = cli_main(
            [
                "summary",
                "--evidence",
                str(evidence_file),
                "--format",
                "markdown",
                "--output",
                str(out_md),
            ]
        )
        assert rc == 1
        captured = capsys.readouterr().out
        assert out_md.read_text(encoding="utf-8") == captured

        # Headline & KPI checks
        assert "Reinwright Zero-Trust Test Summary" in captured
        assert "FAIL" in captured
        assert "2 total" in captured
        assert "1 passed" in captured
        assert "1 failed" in captured
        assert "Cache Hits:** 2" in captured
        assert "Healed Steps (`heal`):** 1" in captured
        assert "950 tokens ($0.0042)" in captured
        assert "Zero-Trust Violations:** 1" in captured

        # Per-test table checks
        assert "| Test | Status | Steps | Cache / Heal | LLM Cost | Duration | Issues / Violations |" in captured
        assert "test_checkout_healed_pass" in captured
        assert "PASS" in captured
        assert "test_billing_zero_trust" in captured
        assert "ZERO-TRUST FAIL" in captured

        # Dedicated Self-Healed Steps section
        assert "### Self-Healed Steps" in captured
        assert "#2" in captured
        assert "click (mark #7)" in captured
        assert "Healed pay button after label rename" in captured

        # Dedicated Zero-Trust, A11y & Security Violations section (redacted evidence only)
        assert "### Zero-Trust, A11y & Security Violations" in captured
        assert "[invariant:no_console_errors]" in captured
        assert "[network:POST /api/charge]" in captured
        assert "[a11y:image-alt]" in captured
        assert "[security:secret-leak]" in captured
        assert "sk-ant-****9999" in captured

    def test_summary_pass_no_fail_text_json_and_dir_auto_merge(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        ev_pass, ev_fail = _make_rich_evidences()

        # 1. Passing evidence -> exit 0
        pass_file = tmp_path / "pass.json"
        save_evidence([ev_pass], pass_file)
        rc_pass = cli_main(["summary", str(pass_file)])
        assert rc_pass == 0
        pass_out = capsys.readouterr().out
        assert "PASS" in pass_out
        assert "### Self-Healed Steps" in pass_out
        assert "### Zero-Trust, A11y & Security Violations" not in pass_out

        # 2. Directory auto-merge from xdist shards without unified evidence.json + --no-fail
        shard_dir = tmp_path / "xdist_shards"
        save_worker_shard([ev_pass], shard_dir, "gw0", also_write_legacy_workers_dir=False)
        save_worker_shard([ev_fail], shard_dir, "gw1", also_write_legacy_workers_dir=False)

        rc_no_fail = cli_main(
            [
                "summary",
                "--evidence",
                str(shard_dir),
                "--format",
                "json",
                "--no-fail",
            ]
        )
        assert rc_no_fail == 0
        json_out = json.loads(capsys.readouterr().out)
        assert json_out["status"] == "failed"
        assert json_out["summary"]["total"] == 2
        assert json_out["summary"]["healed_steps"] == 1
        assert json_out["summary"]["total_tokens"] == 950
        assert json_out["summary"]["a11y_violations"] == 1
        assert json_out["summary"]["security_findings"] == 1

        # 3. Text format
        rc_text = cli_main(["summary", "--evidence", str(pass_file), "--format", "text"])
        assert rc_text == 0
        text_out = capsys.readouterr().out
        assert "Reinwright Zero-Trust Evidence Summary" in text_out

        # 4. Missing evidence path -> exit 2
        rc_missing = cli_main(["summary", "--evidence", str(tmp_path / "does_not_exist.json")])
        assert rc_missing == 2
        err_out = capsys.readouterr().err
        assert "does not exist" in err_out

    def test_format_markdown_summary_empty_list(self) -> None:
        md = format_markdown_summary([])
        assert "PASS" in md
        assert "No test evidence recorded." in md


class TestGitHubActionsWorkflowTemplate:
    def test_workflow_yaml_is_valid_and_complete(self) -> None:
        workflow_path = REPO_ROOT / "examples" / "ci" / "github-actions-reinwright.yml"
        assert workflow_path.exists()
        raw_text = workflow_path.read_text(encoding="utf-8")
        lines = raw_text.splitlines()

        assert not any("\t" in line for line in lines), "Workflow YAML must not use tab indentation"
        top_level_keys = {
            line.split(":", 1)[0]
            for line in lines
            if line and not line[0].isspace() and not line.lstrip().startswith("#") and ":" in line
        }
        assert {"name", "on", "jobs"}.issubset(top_level_keys)

        jobs_idx = lines.index("jobs:")
        job_keys: set[str] = set()
        for line in lines[jobs_idx + 1 :]:
            if line and not line[0].isspace() and not line.lstrip().startswith("#"):
                break
            if line.startswith("  ") and not line.startswith("   ") and ":" in line:
                job_keys.add(line.strip().split(":", 1)[0])
        assert "e2e-replay" in job_keys
        assert "self-heal" in job_keys

        assert "--reinwright-cache=replay" in raw_text
        assert "--reinwright-cache=heal" in raw_text
        assert "pytest -n auto" in raw_text
        assert "reinwright summary" in raw_text
        assert "GITHUB_STEP_SUMMARY" in raw_text
        assert "actions/github-script@v9" in raw_text
        assert "github/codeql-action/upload-sarif@v4" in raw_text
        assert "ANTHROPIC_API_KEY" in raw_text
        assert "reinwright:heal" in raw_text

    def test_ci_self_healing_doc_exists(self) -> None:
        doc_path = REPO_ROOT / "docs" / "CI_SELF_HEALING.md"
        assert doc_path.exists()
        content = doc_path.read_text(encoding="utf-8")
        assert "pytest -n auto" in content
        assert "reinwright summary" in content
        assert "SARIF 2.1.0" in content
        assert "zero_trust_page" in content
        assert "harness.attach(page)" in content

    def test_action_yml_no_fail_install_order_fork_safety_and_sarif_category(self) -> None:
        action_path = REPO_ROOT / "action" / "action.yml"
        raw = action_path.read_text(encoding="utf-8")
        assert '"--no-fail"' in raw
        assert "sarif-category:" in raw
        assert "category: ${{ inputs.sarif-category }}" in raw
        assert raw.count("continue-on-error: true") >= 2
        assert "actions/setup-python@v7" in raw
        assert "actions/github-script@v9" in raw
        assert "github/codeql-action/upload-sarif@v4" in raw

        # RW_INSTALL_COMMAND must execute before `playwright install --with-deps chromium`
        install_cmd_pos = raw.index('os.environ.get("RW_INSTALL_COMMAND"')
        pw_install_pos = raw.index('"playwright", "install", "--with-deps", "chromium"')
        assert install_cmd_pos < pw_install_pos

        # `--no-fail` must appear inside the `reinwright report` invocation (not only `summary`)
        report_idx = raw.index('"report",')
        summary_idx = raw.index('"summary",')
        assert '"--no-fail"' in raw[report_idx:summary_idx]

    def test_release_yml_core_only_tag_lockstep_twine_and_wheel_smoke(self) -> None:
        release_path = REPO_ROOT / ".github" / "workflows" / "release.yml"
        raw = release_path.read_text(encoding="utf-8")
        assert "core-only-install:" in raw
        assert "reinwright doctor" in raw
        assert 'pytest -m "not browser"' in raw
        assert "needs: [verify, core-only-install, browser-integration]" in raw
        assert "RELEASE_TAG" in raw
        assert "GITHUB_REF_NAME" in raw
        assert "reinwright.__version__" in raw
        assert "twine check dist/*" in raw

        # Pre-build tag lockstep check must use pure stdlib (tomllib + ast), never bare `import reinwright`
        build_section = raw.split("  build:\n", 1)[1].split("  publish:\n", 1)[0]
        pre_build_section = build_section.split("python -m build", 1)[0]
        assert "tomllib" in pre_build_section
        assert "import ast" in pre_build_section
        assert "pyproject.toml" in pre_build_section
        assert "src/reinwright/__init__.py" in pre_build_section
        assert "PYTHONPATH=src python -c 'import reinwright" not in pre_build_section
        assert "import reinwright" not in pre_build_section

        # Post-wheel tag check must only run for refs/tags/v*, not workflow_dispatch on v* branches.
        smoke_section = build_section.split("Smoke-test wheel in clean virtualenv", 1)[1]
        assert 'os.environ.get("GITHUB_REF", "").startswith("refs/tags/v")' in smoke_section
        assert 'if ref_name.startswith("v"):' not in smoke_section

        for required_asset in (
            "py.typed",
            "core/assets/",
            "audits/assets/",
            "reporter/assets/",
            "pricing.json",
        ):
            assert required_asset in raw, f"release.yml wheel smoke missing {required_asset}"
        assert "actions/checkout@v7" in raw
        assert "actions/setup-python@v7" in raw
        assert "actions/upload-artifact@v7" in raw
        assert "actions/download-artifact@v8" in raw
        assert "^v4\\.[0-9]+\\.[0-9]+$" in raw
