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
from reinwright.reporter.junit import (
    JUnitXMLSink,
    generate_junit_report,
    render_junit_xml,
)
from reinwright.reporter.merge import (
    merge_evidences,
    save_worker_evidence,
)
from reinwright.reporter.sarif import (
    SARIFSink,
    generate_sarif_report,
    render_sarif_report,
)
from reinwright.reporter.summary import (
    format_terminal_summary,
    load_evidence,
    save_evidence,
)
from reinwright.reporter.svg_charts import (
    render_network_waterfall_svg,
    render_percentile_bar_svg,
    render_web_vitals_cards_html,
)

__all__ = [
    "HTMLReportSink",
    "JUnitXMLSink",
    "SARIFSink",
    "format_terminal_summary",
    "generate_html_report",
    "generate_junit_report",
    "generate_sarif_report",
    "load_evidence",
    "merge_evidences",
    "render_html_report",
    "render_junit_xml",
    "render_network_waterfall_svg",
    "render_percentile_bar_svg",
    "render_sarif_report",
    "render_web_vitals_cards_html",
    "save_evidence",
    "save_worker_evidence",
]
