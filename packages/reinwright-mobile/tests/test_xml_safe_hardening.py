"""Hardened Expat XML parser tests for `reinwright_mobile.xml_safe`."""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest
from reinwright_mobile.a11y import MobileA11yAuditor
from reinwright_mobile.grounding import extract_page_text_from_xml, parse_mobile_xml
from reinwright_mobile.xml_safe import DEFAULT_MAX_XML_DEPTH, safe_parse_xml


class TestXmlSafeExpat:
    def test_allows_escaped_doctype_and_entity_in_text_attrs_cdata_and_comments(self) -> None:
        xml_attr = (
            '<hierarchy><node class="android.widget.TextView" '
            'text="&lt;!DOCTYPE html&gt; &lt;!ENTITY foo &quot;bar&quot;&gt;" '
            'bounds="[0,0][100,50]"/></hierarchy>'
        )
        root_attr = safe_parse_xml(xml_attr)
        node = root_attr.find("node")
        assert node is not None
        assert node.attrib["text"] == '<!DOCTYPE html> <!ENTITY foo "bar">'

        xml_text = "<hierarchy><node>&lt;!DOCTYPE html&gt; and &lt;!ENTITY x&gt;</node></hierarchy>"
        root_text = safe_parse_xml(xml_text)
        node_text = root_text.find("node")
        assert node_text is not None
        assert node_text.text == "<!DOCTYPE html> and <!ENTITY x>"

        xml_cdata = '<hierarchy><node><![CDATA[<!DOCTYPE html><!ENTITY x "y">]]></node></hierarchy>'
        root_cdata = safe_parse_xml(xml_cdata)
        node_cdata = root_cdata.find("node")
        assert node_cdata is not None
        assert node_cdata.text == '<!DOCTYPE html><!ENTITY x "y">'

        xml_comment = "<!-- <!DOCTYPE html> <!ENTITY x> --><hierarchy><node text='ok'/></hierarchy>"
        root_comment = safe_parse_xml(xml_comment)
        assert root_comment.tag == "hierarchy"

    @pytest.mark.parametrize(
        "malicious_xml",
        [
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><hierarchy/>',
            '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY a "lol"><!ENTITY b "&a;&a;">]><hierarchy/>',
            '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://example.com/dtd"><html/>',
            '<!ENTITY orphan "secret"><hierarchy/>',
            "<!doctype html><html/>",
        ],
    )
    def test_blocks_real_dtd_xxe_and_entity_declarations(self, malicious_xml: str) -> None:
        with pytest.raises(ValueError, match="DOCTYPE|ENTITY|forbidden"):
            safe_parse_xml(malicious_xml)

    def test_malformed_xml_raises_parse_error(self) -> None:
        with pytest.raises(ET.ParseError):
            safe_parse_xml("<hierarchy><unclosed></hierarchy>")


def test_p1_mobile_xml_guard_rejects_xxe_billion_laughs_and_oversized() -> None:
    xxe_payload = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        '<hierarchy><node text="&xxe;" bounds="[0,0][100,100]" clickable="true"/></hierarchy>'
    )
    billion_laughs_payload = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE lolz ['
        '<!ENTITY lol "lol">'
        '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
        ']>'
        '<hierarchy><node text="&lol2;" bounds="[0,0][100,100]"/></hierarchy>'
    )
    orphan_entity_payload = '<!ENTITY secret "x"><hierarchy/>'
    oversized_payload = "<hierarchy>" + ("a" * (10 * 1024 * 1024 + 64)) + "</hierarchy>"

    auditor = MobileA11yAuditor()

    for bad_xml in (xxe_payload, billion_laughs_payload, orphan_entity_payload):
        with pytest.raises(ValueError, match="DOCTYPE|ENTITY|forbidden"):
            safe_parse_xml(bad_xml)
        with pytest.raises(ValueError, match="DOCTYPE|ENTITY|forbidden"):
            parse_mobile_xml(bad_xml)
        with pytest.raises(ValueError, match="DOCTYPE|ENTITY|forbidden"):
            extract_page_text_from_xml(bad_xml)
        with pytest.raises(ValueError, match="DOCTYPE|ENTITY|forbidden"):
            auditor.audit_xml(bad_xml)

    with pytest.raises(ValueError, match="exceeds limit"):
        safe_parse_xml(oversized_payload)
    with pytest.raises(ValueError, match="exceeds limit"):
        parse_mobile_xml(oversized_payload)
    with pytest.raises(ValueError, match="exceeds limit"):
        auditor.audit_xml(oversized_payload)

    valid_xml = (
        '<hierarchy rotation="0">'
        '<node class="android.widget.Button" text="Pay Now" content-desc="Pay Now" '
        'clickable="true" enabled="true" displayed="true" bounds="[10,10][200,100]"/>'
        "</hierarchy>"
    )
    marks = parse_mobile_xml(valid_xml)
    assert len(marks) == 1
    assert marks[0].text == "Pay Now"
    a11y_rep = auditor.audit_xml(valid_xml)
    assert a11y_rep.passed is True


def test_p0_xml_safe_nesting_depth_limit_prevents_recursion_dos() -> None:
    deep_xml = "<a>" * (DEFAULT_MAX_XML_DEPTH + 10) + "</a>" * (DEFAULT_MAX_XML_DEPTH + 10)
    with pytest.raises(ValueError, match="nesting depth"):
        safe_parse_xml(deep_xml)

    ok_xml = "<a>" * 10 + "ok" + "</a>" * 10
    root = safe_parse_xml(ok_xml, max_depth=10)
    assert root.tag == "a"
    with pytest.raises(ValueError, match="nesting depth"):
        safe_parse_xml(ok_xml, max_depth=9)
