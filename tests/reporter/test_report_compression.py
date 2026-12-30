"""Offline tests for lean HTML & JSON report compression, deduplication, and screenshot modes."""

from __future__ import annotations

import base64
import builtins
import io
import random
from pathlib import Path
from typing import Any

import pytest

from reinwright.reporter.html_report import (
    HTMLReportSink,
    generate_html_report,
    render_html_report,
)
from reinwright.reporter.sections import _compress_image_b64_to_jpeg
from reinwright.reporter.summary import (
    _ev_token_usage,
    format_terminal_summary,
    load_evidence,
    save_evidence,
)
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    PageSnapshot,
    StepRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
    VerificationReport,
)
from tests.conftest import make_png_bytes


def _make_non_uniform_png(width: int = 1280, height: int = 720, seed: int = 42) -> bytes:
    """Create a deterministic non-uniform PNG representative of real browser screenshots."""
    pytest.importorskip("PIL", reason="optional pillow dependency not installed")
    from PIL import Image, ImageDraw

    rng = random.Random(seed)
    img = Image.new("RGB", (width, height))
    px = img.load()
    assert px is not None
    for y in range(height):
        for x in range(width):
            px[x, y] = (
                (x * 3 + rng.randint(0, 45)) % 256,
                (y * 5 + rng.randint(0, 45)) % 256,
                ((x + y) * 2 + rng.randint(0, 45)) % 256,
            )
    draw = ImageDraw.Draw(img)
    for idx in range(14):
        x0 = (idx * 91) % (width - 130)
        y0 = (idx * 57) % (height - 80)
        draw.rectangle(
            [x0, y0, x0 + 120, y0 + 70],
            fill=(25 + idx * 14, 90, 210),
            outline=(255, 255, 255),
        )
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_small_png(width: int = 180, height: int = 110, mode: str = "RGB") -> bytes:
    pytest.importorskip("PIL", reason="optional pillow dependency not installed")
    from PIL import Image

    color: Any = (120, 180, 240, 128) if mode == "RGBA" else (120, 180, 240)
    img = Image.new(mode, (width, height), color=color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_evidence_with_step(
    *,
    test_name: str = "test_lean_report",
    status: TestStatus = TestStatus.PASSED,
    annotated_b64: str | None = None,
    raw_b64: str | None = None,
    outcome_b64: str | None = None,
    verification: VerificationReport | None = None,
    metadata: dict[str, Any] | None = None,
) -> TestEvidence:
    return TestEvidence(
        test_name=test_name,
        status=status,
        duration_ms=250.0,
        goals=["Verify checkout page"],
        metadata=metadata if metadata is not None else {},
        verification=verification,
        steps=[
            StepRecord(
                step_index=1,
                goal="Verify checkout page",
                url_before="https://app.example.com/checkout",
                url_after="https://app.example.com/confirm",
                action=AgentAction(action=ActionType.CLICK, mark_id=2, reason="Click Buy"),
                outcome=ActionOutcome(
                    success=True,
                    target_x=640.0,
                    target_y=360.0,
                    target_description="[2] <button> Buy",
                    url_after="https://app.example.com/confirm",
                    duration_ms=40.0,
                    screenshot_b64=outcome_b64,
                ),
                duration_ms=40.0,
                screenshot_b64=raw_b64,
                annotated_screenshot_b64=annotated_b64,
            )
        ],
    )


class TestImageCompressionHelper:
    def test_compress_1280x720_png_achieves_at_least_75_percent_reduction(self) -> None:
        pil_image = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
        raw_png = _make_non_uniform_png(1280, 720)
        png_b64 = PageSnapshot.encode_png(raw_png)
        assert png_b64 is not None

        compressed_b64 = _compress_image_b64_to_jpeg(png_b64, quality=72, max_width=960)
        assert compressed_b64.startswith("/9j/")

        jpeg_bytes = base64.b64decode(compressed_b64)
        with pil_image.open(io.BytesIO(jpeg_bytes)) as img:
            assert img.format == "JPEG"
            assert img.size == (960, 540)

        reduction = 1.0 - (len(jpeg_bytes) / len(raw_png))
        assert reduction >= 0.75, f"Expected >=75% reduction, got {reduction:.2%}"

    def test_passthrough_jpeg_webp_and_tiny_png_with_min_bytes(self) -> None:
        pil_image = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
        raw_png = _make_non_uniform_png(1280, 720)
        png_b64 = PageSnapshot.encode_png(raw_png)
        assert png_b64 is not None
        jpeg_b64 = _compress_image_b64_to_jpeg(png_b64)
        assert _compress_image_b64_to_jpeg(jpeg_b64) == jpeg_b64

        # WebP prefix passes through untouched
        fake_webp = "UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA="
        assert _compress_image_b64_to_jpeg(fake_webp) == fake_webp

        # Tiny PNG stays PNG when min_bytes > len(raw) and width <= max_width
        small_png_b64 = PageSnapshot.encode_png(_make_small_png(180, 110))
        assert small_png_b64 is not None
        assert _compress_image_b64_to_jpeg(small_png_b64, min_bytes=16_384) == small_png_b64

        # RGBA PNG flattens alpha cleanly to RGB JPEG when forced (min_bytes=0)
        rgba_b64 = PageSnapshot.encode_png(_make_small_png(180, 110, mode="RGBA"))
        assert rgba_b64 is not None
        rgba_jpeg = _compress_image_b64_to_jpeg(rgba_b64, min_bytes=0)
        assert rgba_jpeg.startswith("/9j/")
        with pil_image.open(io.BytesIO(base64.b64decode(rgba_jpeg))) as img:
            assert img.format == "JPEG"
            assert img.mode == "RGB"

    def test_pillow_unavailable_falls_back_to_original_png(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        raw_png = make_png_bytes(width=1280, height=720)
        png_b64 = PageSnapshot.encode_png(raw_png)
        assert png_b64 is not None

        real_import = builtins.__import__

        def _blocked_pil_import(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "PIL" or name.startswith("PIL."):
                raise ImportError("Simulated missing Pillow")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", _blocked_pil_import)

        # Direct helper fallback
        assert _compress_image_b64_to_jpeg(png_b64) == png_b64

        # HTML report fallback
        ev = _make_evidence_with_step(annotated_b64=png_b64)
        html_doc = render_html_report(ev, compress_screenshots=True)
        assert "data:image/png;base64," in html_doc
        assert "data:image/jpeg;base64," not in html_doc

        # evidence.json fallback
        ev_path = save_evidence(ev, tmp_path / "fallback_evidence.json", compress_screenshots=True)
        loaded = load_evidence(ev_path)
        assert loaded[0].steps[0].annotated_screenshot_b64 == png_b64


class TestHTMLAndJSONReportCompression:
    def test_html_and_evidence_json_achieve_at_least_75_percent_size_reduction(
        self, tmp_path: Path
    ) -> None:
        png_1280 = _make_non_uniform_png(1280, 720)
        png_b64 = PageSnapshot.encode_png(png_1280)
        assert png_b64 is not None

        ev = _make_evidence_with_step(
            annotated_b64=png_b64,
            raw_b64=png_b64,
            outcome_b64=png_b64,
        )

        # HTML report size reduction (uncompressed vs auto-compressed JPEG)
        uncompressed_html = render_html_report(ev, compress_screenshots=False)
        compressed_html = render_html_report(ev)
        assert "data:image/png;base64," in uncompressed_html
        assert "data:image/jpeg;base64," in compressed_html
        assert "data:image/png;base64," not in compressed_html
        # Pre-compression PNG dimensions preserved in SVG viewBox for overlay accuracy
        assert 'viewBox="0 0 1280 720"' in compressed_html

        html_reduction = 1.0 - (
            len(compressed_html.encode("utf-8")) / len(uncompressed_html.encode("utf-8"))
        )
        assert html_reduction >= 0.75, f"Expected >=75% HTML reduction, got {html_reduction:.2%}"

        # evidence.json size reduction (uncompressed without dedup vs default save_evidence)
        uncompressed_ev = _make_evidence_with_step(
            annotated_b64=png_b64,
            raw_b64=png_b64,
            outcome_b64=png_b64,
            metadata={"keep_raw_screenshots": True},
        )
        raw_json_path = save_evidence(
            uncompressed_ev,
            tmp_path / "uncompressed.json",
            compress_screenshots=False,
        )
        lean_json_path = save_evidence(ev, tmp_path / "lean.json")

        json_reduction = 1.0 - (lean_json_path.stat().st_size / raw_json_path.stat().st_size)
        assert json_reduction >= 0.75, f"Expected >=75% JSON reduction, got {json_reduction:.2%}"

        loaded = load_evidence(lean_json_path)
        step = loaded[0].steps[0]
        assert step.annotated_screenshot_b64 is not None
        assert step.annotated_screenshot_b64.startswith("/9j/")
        assert step.screenshot_b64 is None
        assert step.outcome.screenshot_b64 is None

    def test_evidence_json_deduplication_and_keep_raw_opt_in(self, tmp_path: Path) -> None:
        small_ann = PageSnapshot.encode_png(_make_small_png(180, 110))
        small_raw = PageSnapshot.encode_png(_make_small_png(160, 100))
        small_after = PageSnapshot.encode_png(_make_small_png(170, 105))
        assert small_ann and small_raw and small_after

        # Default: raw and outcome screenshots dropped when annotated exists
        ev_dedup = _make_evidence_with_step(
            annotated_b64=small_ann,
            raw_b64=small_raw,
            outcome_b64=small_after,
        )
        dedup_path = save_evidence(ev_dedup, tmp_path / "dedup.json")
        loaded_dedup = load_evidence(dedup_path)
        step_dedup = loaded_dedup[0].steps[0]
        assert step_dedup.annotated_screenshot_b64 == small_ann
        assert step_dedup.screenshot_b64 is None
        assert step_dedup.outcome.screenshot_b64 is None

        # Opt-in keep_raw_screenshots=True preserves all three
        ev_keep = _make_evidence_with_step(
            annotated_b64=small_ann,
            raw_b64=small_raw,
            outcome_b64=small_after,
            metadata={"keep_raw_screenshots": True},
        )
        keep_path = save_evidence(ev_keep, tmp_path / "keep.json")
        loaded_keep = load_evidence(keep_path)
        step_keep = loaded_keep[0].steps[0]
        assert step_keep.annotated_screenshot_b64 == small_ann
        assert step_keep.screenshot_b64 == small_raw
        assert step_keep.outcome.screenshot_b64 == small_after


class TestScreenshotModes:
    def test_screenshot_modes_html_and_evidence_json(self, tmp_path: Path) -> None:
        png_b64 = PageSnapshot.encode_png(_make_non_uniform_png(1280, 720, seed=7))
        assert png_b64 is not None

        passing_ev = _make_evidence_with_step(
            test_name="test_passing_clean",
            status=TestStatus.PASSED,
            annotated_b64=png_b64,
            verification=VerificationReport(passed=True),
        )
        failing_ev = _make_evidence_with_step(
            test_name="test_failed_case",
            status=TestStatus.FAILED,
            annotated_b64=png_b64,
            verification=VerificationReport(passed=False),
        )
        zt_violation_ev = _make_evidence_with_step(
            test_name="test_zt_override",
            status=TestStatus.PASSED,
            annotated_b64=png_b64,
            verification=VerificationReport(passed=False),
        )
        suite = [passing_ev, failing_ev, zt_violation_ev]

        # 1. mode="all": all 3 tests have screenshots
        html_all = render_html_report(suite, screenshot_mode="all")
        assert html_all.count("data:image/jpeg;base64,") == 3

        # 2. mode="on-failure": passing test stripped; failing + ZT violation kept
        html_on_fail = render_html_report(suite, screenshot_mode="on-failure")
        assert html_on_fail.count("data:image/jpeg;base64,") == 2

        ev_on_fail_path = save_evidence(
            suite, tmp_path / "on_failure.json", screenshot_mode="on-failure"
        )
        loaded_on_fail = load_evidence(ev_on_fail_path)
        assert loaded_on_fail[0].steps[0].annotated_screenshot_b64 is None
        assert loaded_on_fail[1].steps[0].annotated_screenshot_b64 is not None
        assert loaded_on_fail[2].steps[0].annotated_screenshot_b64 is not None

        # 3. mode="none" and mode="off": all screenshots stripped
        for disabled_mode in ("none", "off"):
            html_none = render_html_report(suite, screenshot_mode=disabled_mode)  # type: ignore[arg-type]
            assert "data:image/" not in html_none
            assert '<img class="step-shot"' not in html_none

            ev_none_path = save_evidence(
                suite,
                tmp_path / f"ev_{disabled_mode}.json",
                screenshot_mode=disabled_mode,  # type: ignore[arg-type]
            )
            loaded_none = load_evidence(ev_none_path)
            for item in loaded_none:
                for step in item.steps:
                    assert step.annotated_screenshot_b64 is None
                    assert step.screenshot_b64 is None
                    assert step.outcome.screenshot_b64 is None

        # 4. mode="external": writes external compressed .webp (or .jpg) files via generate_html_report & sink
        out_html = generate_html_report(
            [passing_ev],
            tmp_path / "ext" / "report.html",
            screenshot_mode="external",
        )
        assets_dir = out_html.parent / "assets"
        assert assets_dir.is_dir()
        asset_files = [
            *assets_dir.glob("*.webp"),
            *assets_dir.glob("*.jpg"),
        ]
        assert len(asset_files) == 1
        ext_doc = out_html.read_text(encoding="utf-8")
        assert 'src="assets/' in ext_doc
        assert "data:image/" not in ext_doc

        sink = HTMLReportSink(
            title="Sink Compressed",
            screenshot_mode="on-failure",
            compress_screenshots=True,
            jpeg_quality=72,
            max_width=960,
        )
        sink_out = sink.write(suite, tmp_path / "sink" / "report.html")
        sink_doc = sink_out.read_text(encoding="utf-8")
        assert sink_doc.count("data:image/jpeg;base64,") == 2


class TestPromptCacheTelemetrySummary:
    def test_ev_token_usage_and_terminal_summary_preserve_cache_tokens(self) -> None:
        ev = TestEvidence(
            test_name="test_prompt_caching_telemetry",
            status=TestStatus.PASSED,
            duration_ms=300.0,
            steps=[
                StepRecord(
                    step_index=1,
                    goal="Step 1",
                    url_before="https://app.example.com/",
                    action=AgentAction(action=ActionType.CLICK, mark_id=1),
                    outcome=ActionOutcome(success=True),
                    token_usage=TokenUsage(
                        prompt_tokens=1000,
                        completion_tokens=100,
                        total_tokens=1100,
                        cost_usd=0.0020,
                        cache_creation_tokens=800,
                        cache_read_tokens=0,
                    ),
                ),
                StepRecord(
                    step_index=2,
                    goal="Step 2",
                    url_before="https://app.example.com/",
                    action=AgentAction(action=ActionType.DONE),
                    outcome=ActionOutcome(success=True),
                    token_usage=TokenUsage(
                        prompt_tokens=1050,
                        completion_tokens=80,
                        total_tokens=1130,
                        cost_usd=0.0012,
                        cache_creation_tokens=0,
                        cache_read_tokens=800,
                    ),
                ),
            ],
        )

        usage = _ev_token_usage(ev)
        assert usage.prompt_tokens == 2050
        assert usage.completion_tokens == 180
        assert usage.total_tokens == 2230
        assert usage.cache_creation_tokens == 800
        assert usage.cache_read_tokens == 800

        summary = format_terminal_summary(ev)
        assert "2230 tokens" in summary
        assert "Prompt cache: 800 read / 800 created" in summary
