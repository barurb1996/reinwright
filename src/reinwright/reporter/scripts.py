"""Inline vanilla JavaScript for the self-contained Reinwright HTML5 report."""

from __future__ import annotations

import functools
import importlib.resources


@functools.lru_cache(maxsize=1)
def _load_report_js() -> str:
    """Load the HTML5 evidence report client script from package assets."""
    return (
        importlib.resources.files("reinwright.reporter")
        .joinpath("assets/report.js")
        .read_text(encoding="utf-8")
    )


REPORT_JS: str = _load_report_js()

__all__ = ["REPORT_JS"]
