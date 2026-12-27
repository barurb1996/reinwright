"""Stdlib-only hardened XML parser guarding against XXE, Billion Laughs, and oversized payloads.

Reinwright maintains a strict Zero-Bloat dependency budget, so XML view hierarchies from
mobile drivers (Android UIAutomator2 / iOS XCUITest) are validated against DTD/entity
declarations, byte-size limits, nesting depth, element count, and attribute count before
invoking ``xml.etree.ElementTree.fromstring``.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
from typing import Any

DEFAULT_MAX_XML_BYTES = 10 * 1024 * 1024  # 10 MiB
DEFAULT_MAX_XML_DEPTH = 256
DEFAULT_MAX_XML_ELEMENTS = 100_000
DEFAULT_MAX_XML_ATTRIBUTES = 256

_FORBIDDEN_DECL_AT_OFFSET_RE = re.compile(
    r"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)\b",
    re.IGNORECASE,
)
_XML_LINE_SPLIT_RE = re.compile(r"\r\n|\n|\r")
_DTD_FORBIDDEN_MSG = (
    "XML payload rejected: DTD/entity declarations (<!DOCTYPE / <!ENTITY) are forbidden."
)


def _validate_positive_int(value: int, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer.")


def _is_forbidden_decl_at_position(text: str, lineno: int, offset: int) -> bool:
    """Return True if a syntax error at *(lineno, offset)* starts on a DTD/ENTITY declaration.

    Uses XML 1.0 line endings (``\\r\\n``, ``\\n``, ``\\r``) to stay aligned with Expat's line
    numbering even when Unicode line separators (e.g. ``\\u2028``) appear inside comments or text.
    """
    lines = _XML_LINE_SPLIT_RE.split(text)
    if lineno < 1 or lineno > len(lines):
        return False
    tail = lines[lineno - 1][max(0, offset) :]
    return _FORBIDDEN_DECL_AT_OFFSET_RE.match(tail) is not None


def _validate_xml_no_dtd(
    text: str,
    *,
    max_depth: int = DEFAULT_MAX_XML_DEPTH,
    max_elements: int = DEFAULT_MAX_XML_ELEMENTS,
    max_attributes: int = DEFAULT_MAX_XML_ATTRIBUTES,
) -> None:
    """Pre-validate XML with Expat, strictly forbidding DTD/entity declarations and DoS abuse.

    Because Expat parses real XML structure, properly escaped text content,
    attributes, CDATA sections, and comments containing literal ``<!DOCTYPE``
    or ``<!ENTITY`` strings pass cleanly without false positives.
    """
    parser = expat.ParserCreate()
    if hasattr(parser, "SetParamEntityParsing"):
        parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    if hasattr(parser, "SetBillionLaughsAttackProtectionMaximumAmplification"):
        parser.SetBillionLaughsAttackProtectionMaximumAmplification(1.0)
    if hasattr(parser, "SetBillionLaughsAttackProtectionActivationThreshold"):
        parser.SetBillionLaughsAttackProtectionActivationThreshold(65_536)

    depth = 0
    element_count = 0

    def _on_start_element(_name: str, attrs: dict[str, str]) -> None:
        nonlocal depth, element_count
        depth += 1
        if depth > max_depth:
            raise ValueError(
                f"XML payload rejected: nesting depth ({depth}) exceeds limit of {max_depth}."
            )
        element_count += 1
        if element_count > max_elements:
            raise ValueError(
                f"XML payload rejected: element count ({element_count}) exceeds limit of "
                f"{max_elements}."
            )
        if len(attrs) > max_attributes:
            raise ValueError(
                f"XML payload rejected: attribute count ({len(attrs)}) exceeds limit of "
                f"{max_attributes}."
            )

    def _on_end_element(_name: str) -> None:
        nonlocal depth
        depth -= 1

    def _forbid(*_args: Any, **_kwargs: Any) -> int:
        raise ValueError(_DTD_FORBIDDEN_MSG)

    parser.StartElementHandler = _on_start_element
    parser.EndElementHandler = _on_end_element
    parser.StartDoctypeDeclHandler = _forbid
    parser.EntityDeclHandler = _forbid
    parser.UnparsedEntityDeclHandler = _forbid
    parser.NotationDeclHandler = _forbid
    parser.ExternalEntityRefHandler = _forbid
    parser.ElementDeclHandler = _forbid
    parser.AttlistDeclHandler = _forbid

    try:
        parser.Parse(text, True)
    except expat.ExpatError as exc:
        syntax_code = expat.errors.codes.get(expat.errors.XML_ERROR_SYNTAX)
        if exc.code == syntax_code and _is_forbidden_decl_at_position(text, exc.lineno, exc.offset):
            raise ValueError(_DTD_FORBIDDEN_MSG) from exc
        parse_err = ET.ParseError(str(exc))
        parse_err.code = exc.code
        parse_err.position = (exc.lineno, exc.offset)
        raise parse_err from exc


def safe_parse_xml(
    xml_source: str | bytes,
    *,
    max_bytes: int = DEFAULT_MAX_XML_BYTES,
    max_depth: int = DEFAULT_MAX_XML_DEPTH,
    max_elements: int = DEFAULT_MAX_XML_ELEMENTS,
    max_attributes: int = DEFAULT_MAX_XML_ATTRIBUTES,
) -> ET.Element:
    """Safely parse *xml_source* with stdlib ElementTree after blocking DTD/XXE/DoS abuse.

    Raises:
        ValueError: If *xml_source* exceeds *max_bytes*, *max_depth*, *max_elements*,
            or *max_attributes*, contains null bytes or invalid UTF-8, or declares
            ``<!DOCTYPE`` / ``<!ENTITY`` / DTD markup declarations (XXE / Billion Laughs).
        ET.ParseError: If the XML syntax itself is malformed.
    """
    _validate_positive_int(max_bytes, "max_bytes")
    _validate_positive_int(max_depth, "max_depth")
    _validate_positive_int(max_elements, "max_elements")
    _validate_positive_int(max_attributes, "max_attributes")

    if isinstance(xml_source, (bytes, bytearray)):
        if len(xml_source) > max_bytes:
            raise ValueError(
                f"XML payload size ({len(xml_source)} bytes) exceeds limit of {max_bytes} bytes."
            )
        if b"\x00" in xml_source:
            raise ValueError("XML payload contains disallowed null bytes.")
        text = bytes(xml_source).decode("utf-8", errors="strict")
    elif isinstance(xml_source, str):
        # Fast lower-bound char check before UTF-8 encoding
        if len(xml_source) > max_bytes:
            raise ValueError(
                f"XML payload length ({len(xml_source)} chars) exceeds limit of {max_bytes} bytes."
            )
        encoded_len = len(xml_source.encode("utf-8"))
        if encoded_len > max_bytes:
            raise ValueError(
                f"XML payload size ({encoded_len} bytes) exceeds limit of {max_bytes} bytes."
            )
        if "\x00" in xml_source:
            raise ValueError("XML payload contains disallowed null bytes.")
        text = xml_source
    else:
        raise TypeError(f"xml_source must be str or bytes, got {type(xml_source).__name__}.")

    # Strip at most one leading UTF-8 BOM (RFC 7303 / XML 1.0 Appendix F) so BOM-prefixed
    # `str` and `bytes` payloads parse identically across libexpat versions, while still
    # rejecting malformed duplicate-BOM payloads (which Expat would otherwise consume as a
    # second BOM after stripping the first).
    if text.startswith("\ufeff"):
        text = text[1:]
        if text.startswith("\ufeff"):
            parse_err = ET.ParseError("not well-formed (duplicate UTF-8 BOM): line 1, column 1")
            parse_err.position = (1, 1)
            raise parse_err

    _validate_xml_no_dtd(
        text,
        max_depth=max_depth,
        max_elements=max_elements,
        max_attributes=max_attributes,
    )

    return ET.fromstring(text)  # noqa: S314


__all__ = [
    "DEFAULT_MAX_XML_ATTRIBUTES",
    "DEFAULT_MAX_XML_BYTES",
    "DEFAULT_MAX_XML_DEPTH",
    "DEFAULT_MAX_XML_ELEMENTS",
    "safe_parse_xml",
]
