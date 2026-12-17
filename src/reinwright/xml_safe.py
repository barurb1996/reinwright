"""Stdlib-only hardened XML parser guarding against XXE, Billion Laughs, and oversized payloads.

Reinwright maintains a strict Zero-Bloat dependency budget (only 4 core runtime
dependencies), so XML view hierarchies from mobile drivers (Android UIAutomator2 /
iOS XCUITest) are validated against DTD/entity declarations and byte-size limits
before invoking ``xml.etree.ElementTree.fromstring``.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

DEFAULT_MAX_XML_BYTES = 10 * 1024 * 1024  # 10 MiB

_FORBIDDEN_XML_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


def safe_parse_xml(
    xml_source: str | bytes,
    *,
    max_bytes: int = DEFAULT_MAX_XML_BYTES,
) -> ET.Element:
    """Safely parse *xml_source* with stdlib ElementTree after blocking DTD/XXE/size abuse.

    Raises:
        ValueError: If *xml_source* exceeds *max_bytes*, contains null bytes,
            or declares ``<!DOCTYPE`` or ``<!ENTITY`` (XXE / Billion Laughs).
        ET.ParseError: If the XML syntax itself is malformed.
    """
    if max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer.")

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

    if _FORBIDDEN_XML_DECL_RE.search(text) is not None:
        raise ValueError(
            "XML payload rejected: DTD/entity declarations (<!DOCTYPE / <!ENTITY) are forbidden."
        )

    return ET.fromstring(text)  # noqa: S314


__all__ = [
    "DEFAULT_MAX_XML_BYTES",
    "safe_parse_xml",
]
