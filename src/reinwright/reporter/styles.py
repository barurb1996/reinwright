"""Inline CSS stylesheet for the self-contained Reinwright HTML5 report."""

from __future__ import annotations

import functools
import importlib.resources


@functools.lru_cache(maxsize=1)
def _load_report_css() -> str:
    """Load the HTML5 evidence report CSS stylesheet from package assets."""
    return (
        importlib.resources.files("reinwright.reporter")
        .joinpath("assets/report.css")
        .read_text(encoding="utf-8")
    )


REPORT_CSS: str = _load_report_css()

__all__ = ["REPORT_CSS"]
