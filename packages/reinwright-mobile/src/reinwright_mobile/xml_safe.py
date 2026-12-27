"""Stdlib-only hardened XML parser guarding against XXE, Billion Laughs, and oversized payloads.

Reinwright maintains a strict Zero-Bloat dependency budget (only 4 core runtime
dependencies), so XML view hierarchies from mobile drivers (Android UIAutomator2 /
iOS XCUITest) are validated against DTD/entity declarations and byte-size limits
before invoking ``xml.etree.ElementTree.fromstring``.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
from typing import Any

DEFAULT_MAX_XML_BYTES = 10 * 1024 * 1024  # 10 MiB
DEFAULT_MAX_XML_DEPTH = 256

_FORBIDDEN_DECL_AT_OFFSET_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_DTD_FORBIDDEN_MSG = (
    "XML payload rejected: DTD/entity declarations (<!DOCTYPE / <!ENTITY) are forbidden."
)


def _is_forbidden_decl_at_position(text: str, lineno: int, offset: int) -> bool:
    """Return True if a syntax error at *(lineno, offset)* starts on a DTD/ENTITY declaration."""
    lines = text.splitlines(keepends=True)
    if lineno < 1 or lineno > len(lines):
        return False
    tail = lines[lineno - 1][max(0, offset) :]
    return _FORBIDDEN_DECL_AT_OFFSET_RE.match(tail) is not None


def _validate_xml_no_dtd(text: str, *, max_depth: int = DEFAULT_MAX_XML_DEPTH) -> None:
    """Pre-validate XML with Expat, strictly forbidding DTD/entity declarations and deep nesting.

    Because Expat parses real XML structure, properly escaped text content,
    attributes, CDATA sections, and comments containing literal ``<!DOCTYPE``
    or ``<!ENTITY`` strings pass cleanly without false positives.
    """
    parser = expat.ParserCreate()
    if hasattr(parser, "SetParamEntityParsing"):
        parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

    depth = 0

    def _on_start_element(_name: str, _attrs: dict[str, str]) -> None:
        nonlocal depth
        depth += 1
        if depth > max_depth:
            raise ValueError(
                f"XML payload rejected: nesting depth ({depth}) exceeds limit of {max_depth}."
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
) -> ET.Element:
    """Safely parse *xml_source* with stdlib ElementTree after blocking DTD/XXE/size/depth abuse.

    Raises:
        ValueError: If *xml_source* exceeds *max_bytes*, exceeds *max_depth*,
            contains null bytes, or declares ``<!DOCTYPE`` or ``<!ENTITY``
            (XXE / Billion Laughs).
        ET.ParseError: If the XML syntax itself is malformed.
    """
    if max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer.")
    if max_depth <= 0:
        raise ValueError("max_depth must be a positive integer.")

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

    _validate_xml_no_dtd(text, max_depth=max_depth)

    return ET.fromstring(text)  # noqa: S314


__all__ = [
    "DEFAULT_MAX_XML_BYTES",
    "DEFAULT_MAX_XML_DEPTH",
    "safe_parse_xml",
]
