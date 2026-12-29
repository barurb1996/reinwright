"""Offline tests for v2.3.0 streaming JSONL persistence, external WebP assets, and reporter summary helpers."""

from __future__ import annotations

import base64
import inspect
import io
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import reinwright.reporter as reporter_pkg
import reinwright.reporter.summary as summary_mod
from reinwright.harness.xdist_merge import (
    StreamingEvidenceSession,
    cleanup_stale_shards,
    discover_worker_shards,
    flush_test_evidence,
    generate_merged_reports,
    merge_worker_shards,
    shard_path_for_worker,
)
from reinwright.reporter.html_report import (
    AUTO_DIRECTORY_TEST_THRESHOLD,
    HTMLReportSink,
    generate_html_report,
    render_html_report,
)
from reinwright.reporter.merge import merge_evidences
from reinwright.reporter.sections.common import (
    _sanitize_asset_rel_path,
    _webp_supported,
)
from reinwright.reporter.summary import (
    EvidenceJSONLWriter,
    _collect_test_violations,
    _load_summary_evidences,
    _md_code,
    _md_escape,
    append_evidence_jsonl,
    build_summary_payload,
    format_markdown_summary,
    iter_evidence_jsonl,
    load_evidence,
    load_evidence_jsonl,
    load_summary_evidences,
    save_evidence,
    save_evidence_jsonl,
)
from reinwright.reporter.trends import compute_trends, discover_evidence_files
from reinwright.types import (
    A11yImpact,
    A11yReport,
    A11yViolation,
    ActionOutcome,
    ActionType,
    AgentAction,
    AssertionResult,
    InvariantViolation,
    PageSnapshot,
    SecurityFinding,
    SecurityReport,
    SecuritySeverity,
    StepRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
    VerificationReport,
)


def _make_png_b64(width: int = 320, height: int = 180, *, seed: int = 1) -> str:
    pil_img = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
    pil_draw = pytest.importorskip(
        "PIL.ImageDraw", reason="optional pillow dependency not installed"
    )
    rng = random.Random(seed)
    img = pil_img.new("RGB", (width, height))
    px = img.load()
    assert px is not None
    for y in range(height):
        for x in range(width):
            px[x, y] = (
                (x * 7 + rng.randint(0, 30)) % 256,
                (y * 5 + rng.randint(0, 30)) % 256,
                ((x + y) * 3 + rng.randint(0, 30)) % 256,
            )
    draw = pil_draw.Draw(img)
    draw.rectangle([10, 10, width - 10, height - 10], outline=(255, 255, 255))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    encoded = PageSnapshot.encode_png(buf.getvalue())
    assert encoded is not None
    return encoded


def _make_step(
    step_index: int = 1,
    *,
    ann_b64: str | None = None,
    raw_b64: str | None = None,
    outcome_b64: str | None = None,
    screenshot_path: str | None = None,
    reason: str = "Click submit",
    healed: bool = False,
) -> StepRecord:
    return StepRecord(
        step_index=step_index,
        goal="Complete checkout",
        url_before="https://app.example.com/cart",
        url_after="https://app.example.com/confirm",
        action=AgentAction(action=ActionType.CLICK, mark_id=1, reason=reason),
        outcome=ActionOutcome(
            success=True,
            target_x=120.0,
            target_y=80.0,
            target_description="Submit button",
            url_after="https://app.example.com/confirm",
            screenshot_b64=outcome_b64,
        ),
        screenshot_b64=raw_b64,
        annotated_screenshot_b64=ann_b64,
        screenshot_path=screenshot_path,
        healed=healed,
    )


def _make_evidence(
    test_name: str,
    *,
    status: TestStatus = TestStatus.PASSED,
    started_at: datetime | None = None,
    steps: list[StepRecord] | None = None,
    metadata: dict[str, object] | None = None,
    verification: VerificationReport | None = None,
    a11y_reports: list[A11yReport] | None = None,
    security_reports: list[SecurityReport] | None = None,
) -> TestEvidence:
    ts = started_at or datetime(2026, 7, 1, 10, 0, 0, tzinfo=UTC)
    return TestEvidence(
        test_name=test_name,
        status=status,
        started_at=ts,
        finished_at=ts + timedelta(seconds=1),
        duration_ms=1000.0,
        goals=["Complete checkout"],
        steps=steps if steps is not None else [],
        metadata=dict(metadata) if metadata else {},
        verification=verification,
        a11y_reports=a11y_reports if a11y_reports is not None else [],
        security_reports=security_reports if security_reports is not None else [],
    )


class TestStreamingJSONLPersistence:
    def test_append_save_iter_load_and_redaction(self, tmp_path: Path) -> None:
        secret = "sk-proj-StreamingSecretKey9876543210abcd"
        ev1 = _make_evidence(
            "test_stream_one",
            steps=[_make_step(reason=f"Bearer {secret}")],
        )
        ev2 = _make_evidence(
            "test_stream_two",
            started_at=datetime(2026, 7, 1, 10, 0, 5, tzinfo=UTC),
            status=TestStatus.FAILED,
        )

        jsonl_path = tmp_path / "evidence.jsonl"
        append_evidence_jsonl(ev1, jsonl_path)
        append_evidence_jsonl(ev2, jsonl_path)

        raw_lines = [line for line in jsonl_path.read_text(encoding="utf-8").splitlines() if line]
        assert len(raw_lines) == 2
        assert secret not in jsonl_path.read_text(encoding="utf-8")

        streamed = list(iter_evidence_jsonl(jsonl_path))
        assert [ev.test_name for ev in streamed] == ["test_stream_one", "test_stream_two"]
        assert load_evidence_jsonl(jsonl_path) == streamed
        assert load_evidence(jsonl_path) == streamed
        assert load_evidence(tmp_path) == streamed

        overwrite_path = tmp_path / "overwrite.jsonl"
        save_evidence_jsonl([ev2, ev1], overwrite_path)
        assert [ev.test_name for ev in load_evidence(overwrite_path)] == [
            "test_stream_two",
            "test_stream_one",
        ]

    def test_invalid_jsonl_line_raises_value_error(self, tmp_path: Path) -> None:
        bad = tmp_path / "bad.jsonl"
        bad.write_text('{"not":"valid"}\n', encoding="utf-8")
        with pytest.raises(ValueError, match="line 1"):
            list(iter_evidence_jsonl(bad))

    def test_writer_externalizes_before_serializing_and_drops_ram_b64(self, tmp_path: Path) -> None:
        big_png = _make_png_b64(1280, 720, seed=11)
        ev = _make_evidence(
            "test_ram_flush",
            steps=[_make_step(ann_b64=big_png, raw_b64=big_png, outcome_b64=big_png)],
        )
        jsonl_path = tmp_path / "evidence.jsonl"
        assets_dir = tmp_path / "assets"

        with EvidenceJSONLWriter(
            jsonl_path,
            assets_dir=assets_dir,
            screenshot_mode="external",
            compress_screenshots=True,
        ) as writer:
            stripped = writer.write(ev)
            assert writer.count == 1

        # Returned copy has base64 cleared from RAM while preserving screenshot_path
        step_ram = stripped.steps[0]
        assert step_ram.annotated_screenshot_b64 is None
        assert step_ram.screenshot_b64 is None
        assert step_ram.outcome.screenshot_b64 is None
        assert step_ram.screenshot_path is not None
        assert step_ram.screenshot_path.startswith("assets/")

        expected_ext = ".webp" if _webp_supported() else ".jpg"
        assert step_ram.screenshot_path.endswith(expected_ext)
        assert (tmp_path / step_ram.screenshot_path).is_file()

        # Zero base64 screenshot blobs written into evidence.jsonl
        raw_jsonl = jsonl_path.read_text(encoding="utf-8")
        assert big_png[:40] not in raw_jsonl
        assert "iVBOR" not in raw_jsonl
        assert "/9j/" not in raw_jsonl
        assert "UklGR" not in raw_jsonl

        parsed_line = json.loads(raw_jsonl.strip())
        step_disk = parsed_line["steps"][0]
        assert step_disk["annotated_screenshot_b64"] is None
        assert step_disk["screenshot_b64"] is None
        assert step_disk["outcome"]["screenshot_b64"] is None
        assert step_disk["screenshot_path"] == step_ram.screenshot_path

    def test_load_evidence_prefers_evidence_jsonl_and_reads_jsonl_shards(
        self, tmp_path: Path
    ) -> None:
        report_dir = tmp_path / "report"
        ev_unified = _make_evidence("test_unified_jsonl")
        ev_json = _make_evidence("test_legacy_json")
        save_evidence_jsonl([ev_unified], report_dir / "evidence.jsonl")
        save_evidence([ev_json], report_dir / "evidence.json")
        assert [e.test_name for e in load_evidence(report_dir)] == ["test_unified_jsonl"]

        # Shards directory with mixed .jsonl and .json shards
        shards_dir = tmp_path / "shards"
        save_evidence_jsonl([_make_evidence("test_gw0")], shards_dir / "evidence.gw0.jsonl")
        save_evidence([_make_evidence("test_gw1")], shards_dir / "evidence.gw1.json")
        save_evidence_jsonl([_make_evidence("test_w2")], shards_dir / "workers" / "gw2.jsonl")
        (shards_dir / ".hidden.jsonl").write_text("{corrupt", encoding="utf-8")

        loaded_names = [e.test_name for e in load_evidence(shards_dir)]
        assert loaded_names == ["test_gw0", "test_gw1", "test_w2"]

        merged_names = [e.test_name for e in merge_evidences(shards_dir)]
        assert merged_names == ["test_gw0", "test_gw1", "test_w2"]


class TestTripleScreenshotEliminationAndExternalAssets:
    def test_always_deduplicates_identical_and_keeps_single_canonical_by_default(
        self, tmp_path: Path
    ) -> None:
        ann = _make_png_b64(180, 100, seed=1)
        out = _make_png_b64(180, 100, seed=2)
        raw = _make_png_b64(180, 100, seed=3)

        # Default: 3 distinct -> keep only annotated
        ev1 = _make_evidence(
            "test_prefer_ann",
            steps=[_make_step(ann_b64=ann, outcome_b64=out, raw_b64=raw)],
        )
        # No annotated -> keep only outcome
        ev2 = _make_evidence(
            "test_prefer_outcome",
            steps=[_make_step(ann_b64=None, outcome_b64=out, raw_b64=raw)],
        )
        # Identical strings even with keep_raw_screenshots=True are deduplicated
        ev3 = _make_evidence(
            "test_dedup_even_keep_raw",
            metadata={"keep_raw_screenshots": True},
            steps=[_make_step(ann_b64=raw, outcome_b64=raw, raw_b64=raw)],
        )

        out_path = save_evidence(
            [ev1, ev2, ev3],
            tmp_path / "evidence.json",
            compress_screenshots=False,
        )
        loaded = load_evidence(out_path)
        assert loaded[0].steps[0].annotated_screenshot_b64 == ann
        assert loaded[0].steps[0].outcome.screenshot_b64 is None
        assert loaded[0].steps[0].screenshot_b64 is None

        assert loaded[1].steps[0].annotated_screenshot_b64 is None
        assert loaded[1].steps[0].outcome.screenshot_b64 == out
        assert loaded[1].steps[0].screenshot_b64 is None

        assert loaded[2].steps[0].annotated_screenshot_b64 == raw
        assert loaded[2].steps[0].outcome.screenshot_b64 is None
        assert loaded[2].steps[0].screenshot_b64 is None

    def test_save_evidence_external_writes_zero_base64_and_renders_html_safely(
        self, tmp_path: Path
    ) -> None:
        png_b64 = _make_png_b64(640, 360, seed=9)
        ev = _make_evidence(
            "test_external_json_and_html",
            steps=[_make_step(ann_b64=png_b64, outcome_b64=png_b64, raw_b64=png_b64)],
            metadata={"viewport_width": 640, "viewport_height": 360},
        )
        ev_path = save_evidence(
            [ev],
            tmp_path / "evidence.json",
            assets_dir=tmp_path / "assets",
            screenshot_mode="external",
        )
        raw_json = ev_path.read_text(encoding="utf-8")
        assert "iVBOR" not in raw_json
        assert "/9j/" not in raw_json
        assert "UklGR" not in raw_json

        loaded = load_evidence(ev_path)
        shot_path = loaded[0].steps[0].screenshot_path
        assert shot_path is not None
        assert (tmp_path / shot_path).exists()

        html_doc = render_html_report(loaded)
        assert f'src="{shot_path}"' in html_doc
        assert "data:image/" not in html_doc
        assert 'viewBox="0 0 640 360"' in html_doc

    def test_unsafe_screenshot_path_rejected_by_sanitizer_and_html_renderer(self) -> None:
        assert _sanitize_asset_rel_path("assets/step_1.webp") == "assets/step_1.webp"
        assert _sanitize_asset_rel_path("../secret.png") is None
        assert _sanitize_asset_rel_path("/etc/passwd") is None
        assert _sanitize_asset_rel_path("javascript:alert(1)") is None
        assert _sanitize_asset_rel_path("data:image/png;base64,abc") is None
        assert _sanitize_asset_rel_path("assets\\evil.png") is None
        assert _sanitize_asset_rel_path("https://evil.example/x.png") is None

        ev_xss = _make_evidence(
            "test_xss_shot_path",
            steps=[_make_step(screenshot_path='javascript:alert("xss")')],
        )
        html_doc = render_html_report(ev_xss)
        assert "javascript:alert" not in html_doc
        assert '<img class="step-shot"' not in html_doc

    def test_html_single_file_flag_and_auto_directory_threshold(self, tmp_path: Path) -> None:
        png_b64 = _make_png_b64(400, 240, seed=5)
        small_suite = [
            _make_evidence("test_small_1", steps=[_make_step(ann_b64=png_b64)])
        ]

        # Auto (single_file=None) on small suite -> inline single-file
        auto_small = generate_html_report(small_suite, tmp_path / "auto_small" / "report.html")
        assert "data:image/" in auto_small.read_text(encoding="utf-8")
        assert not (auto_small.parent / "assets").exists()

        # single_file=False forces external assets/ directory mode
        forced_dir = generate_html_report(
            small_suite, tmp_path / "forced_dir" / "report.html", single_file=False
        )
        assert 'src="assets/' in forced_dir.read_text(encoding="utf-8")
        assert "data:image/" not in forced_dir.read_text(encoding="utf-8")
        assert (forced_dir.parent / "assets").is_dir()

        # Large suite (>= AUTO_DIRECTORY_TEST_THRESHOLD) switches automatically to assets/ dir
        large_suite = [
            _make_evidence(f"test_large_{idx}", steps=[_make_step(ann_b64=png_b64)])
            for idx in range(AUTO_DIRECTORY_TEST_THRESHOLD)
        ]
        auto_large = generate_html_report(large_suite, tmp_path / "auto_large" / "report.html")
        assert 'src="assets/' in auto_large.read_text(encoding="utf-8")
        assert "data:image/" not in auto_large.read_text(encoding="utf-8")
        assert (auto_large.parent / "assets").is_dir()

        # single_file=True overrides auto directory mode for large suites
        forced_single = HTMLReportSink(single_file=True).write(
            large_suite, tmp_path / "forced_single" / "report.html"
        )
        assert "data:image/" in forced_single.read_text(encoding="utf-8")
        assert not (forced_single.parent / "assets").exists()


class TestXdistStreamingAndTrendsJSONL:
    def test_streaming_session_flush_merge_and_cleanup(self, tmp_path: Path) -> None:
        report_dir = tmp_path / "report"
        png_b64 = _make_png_b64(480, 270, seed=13)
        t0 = datetime(2026, 7, 1, 12, 0, 0, tzinfo=UTC)

        with StreamingEvidenceSession(
            report_dir,
            worker_id="gw0",
            screenshot_mode="external",
        ) as session:
            assert session.path == shard_path_for_worker(report_dir, "gw0", jsonl=True)
            stripped = session.record(
                _make_evidence(
                    "test_worker_0",
                    started_at=t0,
                    steps=[_make_step(ann_b64=png_b64)],
                )
            )
            assert stripped.steps[0].annotated_screenshot_b64 is None
            assert stripped.steps[0].screenshot_path is not None
            assert session.count == 1

        flushed = flush_test_evidence(
            report_dir,
            _make_evidence(
                "test_worker_1",
                started_at=t0 + timedelta(seconds=2),
                steps=[_make_step(ann_b64=png_b64)],
            ),
            worker_id="gw1",
            screenshot_mode="external",
        )
        assert flushed.steps[0].annotated_screenshot_b64 is None
        assert flushed.steps[0].screenshot_path is not None

        shards = discover_worker_shards(report_dir)
        assert {p.name for p in shards} == {"evidence.gw0.jsonl", "evidence.gw1.jsonl"}

        merged = merge_worker_shards(report_dir)
        assert [ev.test_name for ev in merged] == ["test_worker_0", "test_worker_1"]

        merged_all, (ev_path, html_path, _, _) = generate_merged_reports(
            report_dir,
            screenshot_mode="external",
        )
        assert len(merged_all) == 2
        ev_text = ev_path.read_text(encoding="utf-8")
        assert "iVBOR" not in ev_text
        assert "/9j/" not in ev_text
        assert "UklGR" not in ev_text
        html_text = html_path.read_text(encoding="utf-8")
        assert 'src="assets/' in html_text
        assert "data:image/" not in html_text

        removed = cleanup_stale_shards(report_dir)
        assert removed == 2
        assert discover_worker_shards(report_dir) == []

    def test_trends_discovers_and_reads_jsonl_runs_excluding_shards(self, tmp_path: Path) -> None:
        run1 = tmp_path / "run1"
        run2 = tmp_path / "run2"
        t0 = datetime(2026, 7, 1, 9, 0, 0, tzinfo=UTC)
        save_evidence_jsonl(
            [_make_evidence("test_t", started_at=t0, status=TestStatus.PASSED)],
            run1 / "evidence.jsonl",
        )
        save_evidence_jsonl(
            [_make_evidence("test_t", started_at=t0 + timedelta(hours=1), status=TestStatus.FAILED)],
            run2 / "evidence.jsonl",
        )
        # Worker shard must be ignored by trends discovery
        save_evidence_jsonl(
            [_make_evidence("test_shard", started_at=t0, status=TestStatus.PASSED)],
            run1 / "evidence.gw0.jsonl",
        )

        discovered = discover_evidence_files([tmp_path])
        assert [p.parent.name for p in discovered] == ["run1", "run2"]
        report = compute_trends([tmp_path])
        assert report.run_count == 2
        assert report.runs[0].passed == 1
        assert report.runs[1].failed == 1


class TestSummaryHelpersMovedToReporter:
    def test_exports_payload_markdown_violations_and_jsonl_loading(self, tmp_path: Path) -> None:
        assert reporter_pkg.build_summary_payload is build_summary_payload
        assert reporter_pkg.format_markdown_summary is format_markdown_summary
        assert reporter_pkg._collect_test_violations is _collect_test_violations
        assert reporter_pkg.load_summary_evidences is load_summary_evidences
        assert reporter_pkg._load_summary_evidences is _load_summary_evidences
        assert _load_summary_evidences is load_summary_evidences

        assert _md_escape("a|b`c<d>") == "a\\|b\\`c&lt;d&gt;"
        assert _md_code("foo`bar") == "``foo`bar``"

        ev = _make_evidence(
            "test_summary_moved",
            status=TestStatus.FAILED,
            steps=[
                _make_step(healed=True).model_copy(
                    update={"token_usage": TokenUsage(total_tokens=100, cost_usd=0.0015)}
                )
            ],
            a11y_reports=[
                A11yReport(
                    url="https://app.example.com",
                    passed=False,
                    violations=[
                        A11yViolation(
                            rule_id="label",
                            impact=A11yImpact.SERIOUS,
                            message="Missing label",
                        )
                    ],
                )
            ],
            security_reports=[
                SecurityReport(
                    url="https://app.example.com",
                    passed=False,
                    findings=[
                        SecurityFinding(
                            rule_id="secret-leak",
                            category="secret_leak",
                            severity=SecuritySeverity.HIGH,
                            message="Token exposed",
                            redacted_evidence="sk-****1234",
                        )
                    ],
                )
            ],
            verification=VerificationReport(
                passed=False,
                invariant_violations=[InvariantViolation(rule="no_5xx", message="500 error")],
                assertion_results=[
                    AssertionResult(name="expect_url", category="state", passed=False, message="Bad URL")
                ],
            ),
        )

        payload = build_summary_payload([ev])
        assert payload["status"] == "failed"
        assert payload["summary"]["healed_steps"] == 1
        assert payload["summary"]["a11y_violations"] == 1
        assert payload["summary"]["security_findings"] == 1
        assert payload["summary"]["zero_trust_violations"] == 1

        md = format_markdown_summary([ev])
        assert "ZERO-TRUST FAIL" in md
        assert "[invariant:no_5xx]" in md
        assert "[a11y:label]" in md
        assert "[security:secret-leak]" in md
        assert "### Self-Healed Steps" in md

        report_dir = tmp_path / "summary_jsonl"
        save_evidence_jsonl([ev], report_dir / "evidence.jsonl")
        loaded = load_summary_evidences(report_dir)
        assert [item.test_name for item in loaded] == ["test_summary_moved"]

    def test_summary_module_has_no_mobile_references(self) -> None:
        source = inspect.getsource(summary_mod)
        assert "MobileA11yReport" not in source
        assert "mobile_a11y_reports" not in source
        assert "app_logs" not in source

    def test_webp_asset_is_valid_webp_when_supported(self, tmp_path: Path) -> None:
        pil_img = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
        if not _webp_supported():
            pytest.skip("Pillow WebP support unavailable")
        png_b64 = _make_png_b64(640, 360, seed=21)
        ev = _make_evidence("test_webp", steps=[_make_step(ann_b64=png_b64)])
        out_html = generate_html_report(ev, tmp_path / "report.html", single_file=False)
        webp_files = list((out_html.parent / "assets").glob("*.webp"))
        assert len(webp_files) == 1
        with pil_img.open(io.BytesIO(webp_files[0].read_bytes())) as img:
            assert img.format == "WEBP"
        # Ensure we didn't write unused base64
        assert base64.b64encode(webp_files[0].read_bytes()).decode("ascii")[:30] not in out_html.read_text(encoding="utf-8")
