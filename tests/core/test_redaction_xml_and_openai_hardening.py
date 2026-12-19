"""Regression tests for unified redaction helpers, mobile XML XXE guard, and OpenAI JSON Schema."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from reinwright.redaction import (
    mask_secret_match,
    redact_body,
    redact_headers,
    redact_inline_secrets,
    redact_url,
)


def test_unified_redaction_module_helpers() -> None:
    """Smoke-test canonical helpers in Foundation module `reinwright.redaction`."""
    assert redact_url("https://alice:pw@example.com/p?api_key=AKIAIOSFODNN7EXAMPLE&page=2") == (
        "https://[REDACTED]:[REDACTED]@example.com/p?api_key=[REDACTED]&page=2"
    )
    assert redact_headers({"Authorization": "Bearer abc123", "X-Ok": "1"}) == {
        "Authorization": "[REDACTED]",
        "X-Ok": "1",
    }
    body = redact_body({"total_tokens": 500, "access_token": "secret-val", "ok": True})
    assert body == {"total_tokens": 500, "access_token": "[REDACTED]", "ok": True}
    text = redact_inline_secrets("key=sk-ant-api03-11223344556677889900aabb total_tokens=500")
    assert "sk-ant-" not in text
    assert "total_tokens=500" in text
    assert "AKIAIOSFODNN7EXAMPLE" not in mask_secret_match("AKIAIOSFODNN7EXAMPLE")



# ---------------------------------------------------------------------------
# P1: Mobile XML XXE / Billion Laughs / Oversized Payload Guard
# ---------------------------------------------------------------------------


def test_p1_mobile_xml_guard_rejects_xxe_billion_laughs_and_oversized() -> None:
    from reinwright.audits.mobile_a11y import MobileA11yAuditor
    from reinwright.core.mobile.grounding import (
        extract_page_text_from_xml,
        parse_mobile_xml,
    )
    from reinwright.xml_safe import safe_parse_xml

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

    # Oversized payload (>10 MiB) rejected before ET.fromstring
    with pytest.raises(ValueError, match="exceeds limit"):
        safe_parse_xml(oversized_payload)
    with pytest.raises(ValueError, match="exceeds limit"):
        parse_mobile_xml(oversized_payload)
    with pytest.raises(ValueError, match="exceeds limit"):
        auditor.audit_xml(oversized_payload)

    # Valid Android XML still parses cleanly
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


# ---------------------------------------------------------------------------
# P2: OpenAI Structured Outputs (`json_schema` + fallback) & `cached_tokens`
# ---------------------------------------------------------------------------


def test_p2_openai_json_schema_structured_outputs_and_fallback_to_json_object() -> None:
    from reinwright.core.providers.openai import OpenAIProvider
    from reinwright.types import ActionType, PageSnapshot, ProviderConfig, ProviderName

    captured_payloads: list[dict[str, Any]] = []

    def handler_strict(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_payloads.append(body)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps({"action": "done", "reason": "Finished"}),
                        }
                    }
                ],
                "usage": {
                    "prompt_tokens": 1000,
                    "completion_tokens": 200,
                    "total_tokens": 1200,
                    "prompt_tokens_details": {"cached_tokens": 600},
                },
            },
        )

    cfg = ProviderConfig(provider=ProviderName.OPENAI, model="gpt-4o-mini", api_key="sk-test-123")
    snap = PageSnapshot(url="https://example.test", title="Example")

    with OpenAIProvider(cfg, transport=httpx.MockTransport(handler_strict)) as provider:
        action = provider.decide_action(goal="Finish task", snapshot=snap, history=[])
        assert action.action == ActionType.DONE
        assert len(captured_payloads) == 1
        rf = captured_payloads[0]["response_format"]
        assert rf["type"] == "json_schema"
        assert rf["json_schema"]["strict"] is True
        assert rf["json_schema"]["schema"]["additionalProperties"] is False

        # Verify cached_tokens parsed and factored into discounted USD cost
        usage = provider.last_token_usage
        assert usage is not None
        assert usage.cache_read_tokens == 600
        assert usage.prompt_tokens == 400
        assert usage.completion_tokens == 200
        assert usage.total_tokens == 1200
        # gpt-4o-mini: $0.15/1M in, 50% cached ($0.075/1M), $0.60/1M out
        expected_cost = (400 * 0.15 + 600 * 0.15 * 0.50 + 200 * 0.60) / 1_000_000.0
        assert usage.cost_usd == pytest.approx(expected_cost)
        uncached_cost = (1000 * 0.15 + 200 * 0.60) / 1_000_000.0
        assert usage.cost_usd < uncached_cost

    # Test safe fallback to {"type": "json_object"} when endpoint returns HTTP 400 on json_schema
    fallback_payloads: list[dict[str, Any]] = []

    def handler_fallback(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        fallback_payloads.append(body)
        if body.get("response_format", {}).get("type") == "json_schema":
            return httpx.Response(400, json={"error": {"message": "json_schema not supported"}})
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps({"price": 19.99})}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
            },
        )

    extract_schema = {
        "type": "object",
        "properties": {"price": {"type": "number"}},
        "required": ["price"],
    }
    with OpenAIProvider(
        cfg,
        transport=httpx.MockTransport(handler_fallback),
        max_retries=0,
    ) as provider:
        result = provider.extract(
            prompt="Extract price",
            json_schema=extract_schema,
            snapshot=snap,
            include_screenshot=False,
        )
        assert result == {"price": 19.99}
        assert len(fallback_payloads) == 2
        assert fallback_payloads[0]["response_format"]["type"] == "json_schema"
        assert fallback_payloads[1]["response_format"] == {"type": "json_object"}


