"""Mobile visual-diff helpers (status bar & home indicator masking)."""

from __future__ import annotations

from reinwright.types import MaskRegion
from reinwright_mobile.types import MobilePlatform


def default_mobile_mask_regions(
    width: int,
    height: int,
    platform: MobilePlatform = MobilePlatform.ANDROID,
    *,
    status_bar_height: int | None = None,
    home_indicator_height: int | None = None,
) -> list[MaskRegion]:
    """Return default visual-diff mask regions for mobile status bar and home indicator."""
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


__all__ = ["default_mobile_mask_regions"]
