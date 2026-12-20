"""Regression tests for reporter.summary.load_evidence and CDC cleanup (v2.1.0)."""

from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest

import reinwright.reporter.summary as summary_mod
from reinwright.reporter.summary import format_terminal_summary, load_evidence, save_evidence
from reinwright.types import TestEvidence, TestStatus


class TestLoadEvidenceDirectoryFiltering:
    def test_loads_only_evidence_json_and_ignores_unrelated_json_files(
        self, tmp_path: Path
    ) -> None:
        report_dir = tmp_path / ".reinwright-report"
        ev = TestEvidence(test_name="test_checkout", status=TestStatus.PASSED)
        save_evidence([ev], report_dir / "evidence.json")

        # Unrelated JSON files commonly co-located in a report directory
        (report_dir / "results.sarif.json").write_text(
            json.dumps({"version": "2.1.0", "runs": []}), encoding="utf-8"
        )
        (report_dir / "trends.json").write_text(
            json.dumps({"schema": "trends", "runs": []}), encoding="utf-8"
        )
        (report_dir / "metadata.json").write_text(
            json.dumps({"arbitrary": True}), encoding="utf-8"
        )

        loaded = load_evidence(report_dir)
        assert [item.test_name for item in loaded] == ["test_checkout"]

    def test_prefers_unified_evidence_json_over_lingering_shards(
        self, tmp_path: Path
    ) -> None:
        report_dir = tmp_path / ".reinwright-report"
        ev_unified = TestEvidence(test_name="test_unified", status=TestStatus.PASSED)
        ev_shard = TestEvidence(test_name="test_stale_shard", status=TestStatus.FAILED)

        save_evidence([ev_unified], report_dir / "evidence.json")
        save_evidence([ev_shard], report_dir / "evidence.gw0.json")
        save_evidence([ev_shard], report_dir / "workers" / "gw0.json")

        loaded = load_evidence(report_dir)
        assert [item.test_name for item in loaded] == ["test_unified"]

    def test_loads_xdist_shards_and_ignores_unrelated_and_hidden_json(
        self, tmp_path: Path
    ) -> None:
        report_dir = tmp_path / ".reinwright-report"
        save_evidence(
            [TestEvidence(test_name="test_w0", status=TestStatus.PASSED)],
            report_dir / "evidence.gw0.json",
        )
        save_evidence(
            [TestEvidence(test_name="test_w1", status=TestStatus.FAILED)],
            report_dir / "evidence.gw1.json",
        )
        # Hidden temp file and unrelated JSON must be ignored
        (report_dir / ".tmp-evidence-abc.json").write_text("{invalid json", encoding="utf-8")
        (report_dir / "results.sarif.json").write_text(
            json.dumps({"version": "2.1.0", "runs": []}), encoding="utf-8"
        )
        (report_dir / "trends.json").write_text(json.dumps({"runs": []}), encoding="utf-8")

        loaded = load_evidence(report_dir)
        assert [item.test_name for item in loaded] == ["test_w0", "test_w1"]

    def test_loads_legacy_workers_dir_shards_and_ignores_unrelated_json(
        self, tmp_path: Path
    ) -> None:
        report_dir = tmp_path / ".reinwright-report"
        save_evidence(
            [TestEvidence(test_name="test_legacy_0", status=TestStatus.PASSED)],
            report_dir / "workers" / "gw0.json",
        )
        save_evidence(
            [TestEvidence(test_name="test_legacy_1", status=TestStatus.PASSED)],
            report_dir / "workers" / "gw1.json",
        )
        (report_dir / "results.sarif.json").write_text(
            json.dumps({"version": "2.1.0", "runs": []}), encoding="utf-8"
        )

        loaded = load_evidence(report_dir)
        assert [item.test_name for item in loaded] == ["test_legacy_0", "test_legacy_1"]

    def test_directory_with_only_unrelated_json_returns_empty_list(
        self, tmp_path: Path
    ) -> None:
        report_dir = tmp_path / ".reinwright-report"
        report_dir.mkdir()
        (report_dir / "results.sarif.json").write_text(
            json.dumps({"version": "2.1.0", "runs": []}), encoding="utf-8"
        )
        (report_dir / "trends.json").write_text(
            json.dumps({"schema": "trends", "runs": []}), encoding="utf-8"
        )

        assert load_evidence(report_dir) == []

    def test_explicit_single_file_path_still_loads_any_filename(
        self, tmp_path: Path
    ) -> None:
        custom_file = tmp_path / "custom_dump.json"
        save_evidence(TestEvidence(test_name="test_explicit", status=TestStatus.PASSED), custom_file)
        loaded = load_evidence(custom_file)
        assert [item.test_name for item in loaded] == ["test_explicit"]

    def test_missing_path_raises_file_not_found(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            load_evidence(tmp_path / "does-not-exist")


class TestSummaryCDCCleanup:
    def test_summary_module_has_no_cdc_contracts_references(self) -> None:
        assert not hasattr(summary_mod, "_sanitize_cdc_contracts")
        source = inspect.getsource(summary_mod)
        assert "cdc_contracts" not in source
        assert "CDCContract" not in source

    def test_save_load_and_terminal_summary_work_without_cdc(self, tmp_path: Path) -> None:
        ev = TestEvidence(test_name="test_clean_summary", status=TestStatus.PASSED)
        out = save_evidence([ev], tmp_path / "evidence.json")
        loaded = load_evidence(out)
        assert len(loaded) == 1
        rendered = format_terminal_summary(loaded)
        assert "test_clean_summary" in rendered
