"""Offline Pillow-based unit tests for deterministic visual regression diffing."""

from __future__ import annotations

import base64
import io
from pathlib import Path

import pytest

from reinwright.core.visual import compare_screenshots
from reinwright.types import MaskRegion
from tests.conftest import make_png_bytes


def _draw_box_png(
    *,
    width: int = 100,
    height: int = 100,
    bg: tuple[int, int, int] = (240, 240, 240),
    box: tuple[int, int, int, int] | None = None,
    box_color: tuple[int, int, int] = (20, 90, 220),
) -> bytes:
    pytest.importorskip("PIL", reason="optional pillow dependency not installed")
    from PIL import Image, ImageDraw

    img = Image.new("RGB", (width, height), color=bg)
    if box is not None:
        draw = ImageDraw.Draw(img)
        draw.rectangle(list(box), fill=box_color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class TestVisualDiff:
    def test_missing_baseline_fails_when_update_false(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import builtins

        real_import = builtins.__import__

        def _block_pil(name: str, *args: object, **kwargs: object) -> object:
            if name == "PIL" or name.startswith("PIL."):
                raise ImportError("Simulated core-only install without Pillow")
            return real_import(name, *args, **kwargs)

        actual = make_png_bytes(width=80, height=60)
        baseline_path = tmp_path / "missing.png"
        monkeypatch.setattr(builtins, "__import__", _block_pil)

        result = compare_screenshots(actual, baseline_path, name="home")
        assert result.passed is False
        assert result.baseline_updated is False
        assert "missing" in result.message.lower()

    def test_update_baseline_writes_file_and_passes(self, tmp_path: Path) -> None:
        pytest.importorskip("PIL", reason="optional pillow dependency not installed")
        actual = make_png_bytes(width=80, height=60, color=(10, 20, 30))
        baseline_path = tmp_path / "baselines" / "home.png"

        result = compare_screenshots(
            actual,
            baseline_path,
            name="home",
            update_baseline=True,
        )
        assert result.passed is True
        assert result.baseline_updated is True
        assert baseline_path.exists()
        assert baseline_path.read_bytes() == actual

    def test_identical_screenshot_passes_with_zero_diff(self, tmp_path: Path) -> None:
        png = _draw_box_png(width=100, height=100, box=(10, 10, 30, 30))
        baseline_path = tmp_path / "home.png"
        baseline_path.write_bytes(png)

        result = compare_screenshots(png, baseline_path, name="home")
        assert result.passed is True
        assert result.diff_pixels == 0
        assert result.total_pixels == 10_000
        assert result.mismatch_ratio == 0.0
        assert result.diff_image_b64 is None

    def test_diff_exceeding_threshold_fails_and_generates_diff_image(self, tmp_path: Path) -> None:
        pil_image = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
        base_png = _draw_box_png(width=100, height=100)
        # 20x20 changed box = 400 / 10000 = 4% mismatch (> 1% threshold)
        actual_png = _draw_box_png(width=100, height=100, box=(10, 10, 29, 29))
        baseline_path = tmp_path / "checkout.png"
        baseline_path.write_bytes(base_png)

        result = compare_screenshots(actual_png, baseline_path, name="checkout", threshold=0.01)
        assert result.passed is False
        assert result.diff_pixels == 400
        assert result.total_pixels == 10_000
        assert result.mismatch_ratio == pytest.approx(0.04)
        assert result.diff_image_b64 is not None

        diff_bytes = base64.b64decode(result.diff_image_b64)
        with pil_image.open(io.BytesIO(diff_bytes)) as diff_img:
            assert diff_img.size == (100, 100)

    def test_mask_regions_ignore_dynamic_areas(self, tmp_path: Path) -> None:
        base_png = _draw_box_png(
            width=100,
            height=100,
            box=(60, 5, 95, 25),
            box_color=(10, 10, 10),
        )
        actual_png = _draw_box_png(
            width=100,
            height=100,
            box=(60, 5, 95, 25),
            box_color=(250, 50, 50),
        )
        baseline_path = tmp_path / "clock.png"
        baseline_path.write_bytes(base_png)

        # Without mask: fails
        unmasked = compare_screenshots(actual_png, baseline_path, name="clock", threshold=0.01)
        assert unmasked.passed is False

        # With mask covering the dynamic region: passes with 0 diff
        masked = compare_screenshots(
            actual_png,
            baseline_path,
            name="clock",
            threshold=0.01,
            mask_regions=[MaskRegion(x=60, y=5, width=36, height=21)],
        )
        assert masked.passed is True
        assert masked.diff_pixels == 0
        assert masked.mismatch_ratio == 0.0

    def test_dimension_mismatch_fails_cleanly(self, tmp_path: Path) -> None:
        pytest.importorskip("PIL", reason="optional pillow dependency not installed")
        base_png = make_png_bytes(width=100, height=100)
        actual_png = make_png_bytes(width=120, height=100)
        baseline_path = tmp_path / "resize.png"
        baseline_path.write_bytes(base_png)

        result = compare_screenshots(actual_png, baseline_path, name="resize")
        assert result.passed is False
        assert "dimensions" in result.message.lower()
        assert result.diff_image_b64 is not None
