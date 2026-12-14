"""Evidence reporting and persistence subsystem for Reinwright.

This package depends only on Reinwright's shared Pydantic contracts
(`reinwright.types`, `reinwright.protocols`) and the Python standard library.
"""

from __future__ import annotations

from reinwright.reporter.html_report import (
    HTMLReportSink,
    generate_html_report,
    render_html_report,
)
from reinwright.reporter.summary import (
    format_terminal_summary,
    load_evidence,
    save_evidence,
)

__all__ = [
    "HTMLReportSink",
    "format_terminal_summary",
    "generate_html_report",
    "load_evidence",
    "render_html_report",
    "save_evidence",
]
