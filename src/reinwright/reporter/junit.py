"""JUnit XML report generator and `EvidenceSink` for CI/CD integration."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from pathlib import Path

from reinwright.protocols import EvidenceSink
from reinwright.reporter.sections import _redact_inline_secrets
from reinwright.types import TestEvidence, TestStatus

_INVALID_XML_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean_xml_text(value: str) -> str:
    return _INVALID_XML_CHAR_RE.sub("", value)


def _normalize_evidences(
    evidences: Sequence[TestEvidence] | TestEvidence,
) -> list[TestEvidence]:
    if isinstance(evidences, TestEvidence):
        return [evidences]
    return list(evidences)


def _is_zero_trust_failure(ev: TestEvidence) -> bool:
    return ev.verification is not None and not ev.verification.passed


def _derive_classname(ev: TestEvidence, suite_name: str) -> str:
    """Derive JUnit `classname` from `metadata['classname']` or a pytest nodeid."""
    explicit = ev.metadata.get("classname")
    if explicit:
        return str(explicit)
    raw_name = ev.test_name or ""
    if "::" not in raw_name:
        return suite_name
    parts = raw_name.split("::")
    file_part = parts[0].strip().replace("\\", "/")
    if file_part.startswith("./"):
        file_part = file_part[2:]
    file_part = file_part.lstrip("/")
    if file_part.endswith(".py"):
        file_part = file_part[:-3]
    segments = [seg for seg in file_part.split("/") if seg]
    class_parts = [part.strip() for part in parts[1:-1] if part.strip()]
    segments.extend(class_parts)
    return ".".join(segments) if segments else suite_name


def render_junit_xml(
    evidences: Sequence[TestEvidence] | TestEvidence,
    *,
    suite_name: str = "reinwright",
) -> str:
    """Render `TestEvidence` records as a standard JUnit XML string."""
    items = _normalize_evidences(evidences)

    total_tests = len(items)
    failures_count = 0
    errors_count = 0
    skipped_count = 0
    total_time_s = sum(max(0.0, ev.duration_ms) / 1000.0 for ev in items)

    testcases: list[ET.Element] = []
    for ev in items:
        tc_time_s = max(0.0, ev.duration_ms) / 1000.0
        classname = _clean_xml_text(
            _redact_inline_secrets(_derive_classname(ev, suite_name))
        )
        tc = ET.Element(
            "testcase",
            attrib={
                "classname": classname,
                "name": _clean_xml_text(_redact_inline_secrets(ev.test_name)),
                "time": f"{tc_time_s:.3f}",
            },
        )

        zt_failed = _is_zero_trust_failure(ev)
        failure_details: list[str] = []
        if ev.verification is not None:
            failure_details.extend(
                _redact_inline_secrets(detail) for detail in ev.verification.all_failures
            )
        if ev.error_message:
            red_err_msg = _redact_inline_secrets(ev.error_message)
            if red_err_msg not in failure_details:
                failure_details.append(red_err_msg)
        else:
            red_err_msg = ""

        if ev.status == TestStatus.ERROR:
            errors_count += 1
            msg = red_err_msg or (failure_details[0] if failure_details else "Test error")
            err_el = ET.SubElement(
                tc,
                "error",
                attrib={
                    "message": _clean_xml_text(msg.splitlines()[0] if msg else "Test error"),
                    "type": "ReinwrightError",
                },
            )
            err_el.text = _clean_xml_text("\n".join(failure_details) or msg)
        elif ev.status == TestStatus.FAILED or zt_failed:
            failures_count += 1
            msg = (
                failure_details[0]
                if failure_details
                else (red_err_msg or "Zero-Trust verification failed")
            )
            fail_type = "ZeroTrustViolationError" if zt_failed else "AssertionError"
            fail_el = ET.SubElement(
                tc,
                "failure",
                attrib={
                    "message": _clean_xml_text(msg.splitlines()[0] if msg else fail_type),
                    "type": fail_type,
                },
            )
            fail_el.text = _clean_xml_text("\n".join(failure_details) or msg)
        elif ev.status == TestStatus.SKIPPED:
            skipped_count += 1
            skip_reason = ev.metadata.get("skip_reason")
            skip_attrib = (
                {"message": _clean_xml_text(_redact_inline_secrets(str(skip_reason)))}
                if skip_reason
                else {}
            )
            ET.SubElement(tc, "skipped", attrib=skip_attrib)

        sys_out = ET.SubElement(tc, "system-out")
        sys_out.text = _clean_xml_text(
            _redact_inline_secrets(
                f"status={ev.status.value} steps={len(ev.steps)} network={len(ev.network)}"
            )
        )
        testcases.append(tc)

    testsuites = ET.Element(
        "testsuites",
        attrib={
            "tests": str(total_tests),
            "failures": str(failures_count),
            "errors": str(errors_count),
            "skipped": str(skipped_count),
            "time": f"{total_time_s:.3f}",
        },
    )
    testsuite = ET.SubElement(
        testsuites,
        "testsuite",
        attrib={
            "name": _clean_xml_text(suite_name),
            "tests": str(total_tests),
            "failures": str(failures_count),
            "errors": str(errors_count),
            "skipped": str(skipped_count),
            "time": f"{total_time_s:.3f}",
        },
    )
    for tc in testcases:
        testsuite.append(tc)

    ET.indent(testsuites, space="  ")
    xml_body = ET.tostring(testsuites, encoding="unicode")
    return f'<?xml version="1.0" encoding="UTF-8"?>\n{xml_body}\n'


def generate_junit_report(
    evidences: Sequence[TestEvidence] | TestEvidence,
    output_path: str | Path,
    *,
    suite_name: str = "reinwright",
) -> Path:
    """Render and write a JUnit XML report to `output_path`."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    xml_text = render_junit_xml(evidences, suite_name=suite_name)
    out.write_text(xml_text, encoding="utf-8")
    return out.resolve()


class JUnitXMLSink(EvidenceSink):
    """`EvidenceSink` implementation writing JUnit XML test reports."""

    def __init__(self, *, suite_name: str = "reinwright") -> None:
        self.suite_name = suite_name

    def write(
        self,
        evidences: Sequence[TestEvidence] | TestEvidence,
        output_path: str | Path,
    ) -> Path:
        return generate_junit_report(evidences, output_path, suite_name=self.suite_name)


__all__ = [
    "JUnitXMLSink",
    "generate_junit_report",
    "render_junit_xml",
]
