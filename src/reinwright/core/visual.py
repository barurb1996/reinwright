"""Deterministic Pillow-based visual screenshot regression comparison."""

from __future__ import annotations

import base64
import contextlib
import io
import os
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from PIL import Image

from reinwright.types import MaskRegion, MobilePlatform, VisualDiffResult


def _require_pillow() -> tuple[Any, Any, Any]:
    """Lazily import Pillow modules or raise an actionable `ImportError`."""
    try:
        from PIL import Image, ImageChops, ImageDraw
    except ImportError as exc:
        raise ImportError(
            "Pillow is required for visual screenshot comparison. "
            'Install it with: pip install "reinwright[web]"'
        ) from exc
    return Image, ImageChops, ImageDraw


def default_mobile_mask_regions(
    width: int,
    height: int,
    platform: MobilePlatform = MobilePlatform.ANDROID,
    *,
    status_bar_height: int | None = None,
    home_indicator_height: int | None = None,
) -> list[MaskRegion]:
    """Return default visual-diff mask regions for mobile status bar and home indicator.

    Masks the dynamic top status bar (clock, battery, signal icons) and bottom
    gesture navigation / home indicator bar with sensible platform-proportional
    heights unless overridden explicitly.
    """
    if width <= 0 or height <= 0:
        raise ValueError(f"Screenshot dimensions must be positive, got {width}x{height}")

    if status_bar_height is not None:
        if status_bar_height < 0:
            raise ValueError("status_bar_height must be non-negative")
        top_h = min(int(status_bar_height), height)
    else:
        top_ratio = 0.055 if platform == MobilePlatform.IOS else 0.04
        top_h = max(1, min(height // 4, int(round(height * top_ratio))))

    if home_indicator_height is not None:
        if home_indicator_height < 0:
            raise ValueError("home_indicator_height must be non-negative")
        bottom_h = min(int(home_indicator_height), height)
    else:
        bottom_ratio = 0.04 if platform == MobilePlatform.IOS else 0.035
        bottom_h = max(1, min(height // 4, int(round(height * bottom_ratio))))

    regions: list[MaskRegion] = []
    if top_h > 0:
        regions.append(MaskRegion(x=0, y=0, width=width, height=top_h))
    if bottom_h > 0:
        regions.append(
            MaskRegion(x=0, y=max(0, height - bottom_h), width=width, height=bottom_h)
        )
    return regions


def _build_region_mask(
    size: tuple[int, int],
    mask_regions: Sequence[MaskRegion],
) -> Image.Image | None:
    """Build an `'L'` mask image (255 = masked, 0 = unmasked) for `mask_regions`."""
    if not mask_regions:
        return None
    Image, _, ImageDraw = _require_pillow()
    img_w, img_h = size
    mask = Image.new("L", (img_w, img_h), 0)
    draw = ImageDraw.Draw(mask)
    has_any = False
    for region in mask_regions:
        x1 = max(0, min(img_w, int(region.x)))
        y1 = max(0, min(img_h, int(region.y)))
        x2 = max(0, min(img_w, int(region.x + region.width)))
        y2 = max(0, min(img_h, int(region.y + region.height)))
        if x2 > x1 and y2 > y1:
            draw.rectangle([x1, y1, x2 - 1, y2 - 1], fill=255)
            has_any = True
    return mask if has_any else None


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    """Atomically write *data* to *target* via a same-directory temp file and `os.replace`."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=str(target.parent),
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            with contextlib.suppress(OSError):
                os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise


def _apply_masks(image: Image.Image, mask_regions: Sequence[MaskRegion]) -> Image.Image:
    """Return a copy of `image` with all `mask_regions` zeroed out."""
    masked = image.copy()
    if not mask_regions:
        return masked
    _, _, ImageDraw = _require_pillow()
    draw = ImageDraw.Draw(masked)
    img_w, img_h = masked.size
    for region in mask_regions:
        x1 = max(0, min(img_w, int(region.x)))
        y1 = max(0, min(img_h, int(region.y)))
        x2 = max(0, min(img_w, int(region.x + region.width)))
        y2 = max(0, min(img_h, int(region.y + region.height)))
        if x2 > x1 and y2 > y1:
            draw.rectangle([x1, y1, x2 - 1, y2 - 1], fill=(0, 0, 0, 255))
    return masked


def _render_diff_png_b64(
    actual_canvas: Image.Image,
    diff_mask: Image.Image,
) -> str:
    """Render an annotated diff PNG highlighting differing pixels in crimson."""
    Image, _, _ = _require_pillow()
    dimmed = Image.blend(
        actual_canvas.convert("RGBA"),
        Image.new("RGBA", actual_canvas.size, (15, 23, 42, 255)),
        alpha=0.45,
    )
    highlight = Image.new("RGBA", actual_canvas.size, (239, 68, 68, 255))
    highlighted = Image.composite(highlight, dimmed, diff_mask)
    buf = io.BytesIO()
    highlighted.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def compare_screenshots(
    actual_png: bytes,
    baseline_path: str | Path,
    *,
    name: str = "visual",
    threshold: float = 0.01,
    mask_regions: Sequence[MaskRegion] = (),
    update_baseline: bool = False,
    channel_tolerance: int = 0,
) -> VisualDiffResult:
    """Compare `actual_png` bytes against `baseline_path` deterministically using Pillow."""
    if channel_tolerance < 0 or channel_tolerance > 255:
        raise ValueError(
            f"channel_tolerance must be between 0 and 255, got {channel_tolerance}"
        )

    Image, ImageChops, _ = _require_pillow()
    baseline = Path(baseline_path)

    with Image.open(io.BytesIO(actual_png)) as opened_actual:
        actual_img = opened_actual.convert("RGBA")

    if update_baseline:
        _atomic_write_bytes(baseline, actual_png)
        total_pixels = actual_img.width * actual_img.height
        return VisualDiffResult(
            name=name,
            passed=True,
            mismatch_ratio=0.0,
            threshold=threshold,
            diff_pixels=0,
            total_pixels=total_pixels,
            baseline_path=str(baseline),
            diff_image_b64=None,
            baseline_updated=True,
            message=f"Baseline updated at {baseline}",
        )

    if not baseline.exists():
        return VisualDiffResult(
            name=name,
            passed=False,
            mismatch_ratio=1.0,
            threshold=threshold,
            diff_pixels=0,
            total_pixels=actual_img.width * actual_img.height,
            baseline_path=str(baseline),
            diff_image_b64=None,
            baseline_updated=False,
            message=f"Baseline screenshot missing: {baseline}",
        )

    with Image.open(baseline) as opened_base:
        base_img = opened_base.convert("RGBA")

    size_mismatch = actual_img.size != base_img.size
    canvas_w = max(base_img.width, actual_img.width)
    canvas_h = max(base_img.height, actual_img.height)

    if size_mismatch:
        base_canvas = Image.new("RGBA", (canvas_w, canvas_h), (0, 0, 0, 0))
        base_canvas.paste(base_img, (0, 0))
        actual_canvas = Image.new("RGBA", (canvas_w, canvas_h), (0, 0, 0, 0))
        actual_canvas.paste(actual_img, (0, 0))
    else:
        base_canvas = base_img
        actual_canvas = actual_img

    region_mask = _build_region_mask((canvas_w, canvas_h), mask_regions)
    masked_pixels = int(region_mask.histogram()[255]) if region_mask is not None else 0

    base_masked = _apply_masks(base_canvas, mask_regions)
    actual_masked = _apply_masks(actual_canvas, mask_regions)

    diff = ImageChops.difference(base_masked, actual_masked)
    r, g, b, a = diff.split()
    max_diff = ImageChops.lighter(ImageChops.lighter(r, g), ImageChops.lighter(b, a))
    tol = int(channel_tolerance)
    binary_mask = max_diff.point(lambda v: 255 if v > tol else 0)

    diff_pixels = int(binary_mask.histogram()[255])
    total_pixels = max(0, canvas_w * canvas_h - masked_pixels)
    mismatch_ratio = (diff_pixels / total_pixels) if total_pixels > 0 else 0.0

    if size_mismatch:
        passed = False
        message = (
            f"Screenshot dimensions changed: expected {base_img.size[0]}x{base_img.size[1]}, "
            f"got {actual_img.size[0]}x{actual_img.size[1]} "
            f"(mismatch {mismatch_ratio:.2%})"
        )
    else:
        passed = mismatch_ratio <= threshold
        if passed:
            message = f"Visual match ({mismatch_ratio:.2%} <= {threshold:.2%})"
        else:
            message = (
                f"Visual mismatch {mismatch_ratio:.2%} exceeds threshold {threshold:.2%} "
                f"({diff_pixels}/{total_pixels} pixels)"
            )

    diff_image_b64 = (
        _render_diff_png_b64(actual_canvas, binary_mask)
        if (not passed and (diff_pixels > 0 or size_mismatch))
        else None
    )

    return VisualDiffResult(
        name=name,
        passed=passed,
        mismatch_ratio=mismatch_ratio,
        threshold=threshold,
        diff_pixels=diff_pixels,
        total_pixels=total_pixels,
        baseline_path=str(baseline),
        diff_image_b64=diff_image_b64,
        baseline_updated=False,
        message=message,
    )
