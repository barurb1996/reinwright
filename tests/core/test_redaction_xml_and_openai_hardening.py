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


# ---------------------------------------------------------------------------
# Swarm 5.5 P0/P1 Regressions: Redaction, k6, XML Depth, Core & Mobile
# ---------------------------------------------------------------------------


def test_p0_redaction_tokens_apostrophe_inline_kv_url_header_and_mask_sync() -> None:
    """Verify all P0 secret redaction fixes and mask_inline_secrets parity."""
    from reinwright.redaction import (
        is_sensitive_header_name,
        is_sensitive_key,
        mask_inline_secrets,
    )

    # 1. Explicit LLM metric allowlist instead of blanket `_tokens` exclusion
    body = redact_body(
        {
            "access_tokens": ["secret-a", "secret-b"],
            "refresh_tokens": ["secret-r"],
            "auth_tokens": ["secret-auth"],
            "prompt_tokens": 120,
            "completion_tokens": 45,
            "total_tokens": 165,
            "cached_tokens": 80,
            "reasoning_tokens": 30,
            "cache_read_input_tokens": 50,
            "cache_creation_input_tokens": 10,
        }
    )
    assert body["access_tokens"] == "[REDACTED]"
    assert body["refresh_tokens"] == "[REDACTED]"
    assert body["auth_tokens"] == "[REDACTED]"
    assert body["prompt_tokens"] == 120
    assert body["completion_tokens"] == 45
    assert body["total_tokens"] == 165
    assert body["cached_tokens"] == 80
    assert body["reasoning_tokens"] == 30
    assert body["cache_read_input_tokens"] == 50
    assert body["cache_creation_input_tokens"] == 10
    assert is_sensitive_key("access_tokens") is True
    assert is_sensitive_key("cached_tokens") is False

    # 2. JSON_SECRET_KV_RE handles passwords containing apostrophes / opposite quotes
    apostrophe_json = '{"password":"don\'t-leak-this","ok":"keep"}'
    red_json = redact_inline_secrets(apostrophe_json)
    assert "don't-leak-this" not in red_json
    assert red_json == '{"password":"[REDACTED]","ok":"keep"}'

    single_quoted_json = """{'password': 'say "secret" now'}"""
    red_sq = redact_inline_secrets(single_quoted_json)
    assert "secret" not in red_sq
    assert "[REDACTED]" in red_sq

    # 3. INLINE_KV_SECRET_RE handles quoted password/api_key and 3-digit cvv/cvc
    kv_text = """password="SuperSecret123" api_key='my-api-secret-val' cvv=123 cvc=456"""
    red_kv = redact_inline_secrets(kv_text)
    for leak in ("SuperSecret123", "my-api-secret-val", "123", "456"):
        assert leak not in red_kv
    assert red_kv.count("[REDACTED]") == 4

    # 4. URL_USERINFO_USER_RE / URL_USERINFO_PAIR_RE never corrupt query/fragment emails
    q_url = "https://api.example.com?email=alice@example.com&page=1"
    assert redact_inline_secrets(q_url) == q_url
    assert redact_url(q_url) == q_url
    port_q_url = "https://api.example.com:8443?email=alice@example.com"
    assert redact_inline_secrets(port_q_url) == port_q_url
    frag_url = "https://api.example.com#contact=alice@example.com"
    assert redact_inline_secrets(frag_url) == frag_url
    # Real userinfo is still redacted
    assert redact_inline_secrets("https://tokenval@api.example.com/v1") == (
        "https://[REDACTED]@api.example.com/v1"
    )

    # 5. mask_inline_secrets is synchronized with redact_inline_secrets
    stripe_k = "sk_" + "live_51AbCdEfGhIjKlMnOpQrStUvWx"
    google_k = "AIzaSyD1234567890abcdefghijklmnopqrstuv"
    slack_k = "xoxb" + "-123456789012-123456789012-AbCdEfGhIjKlMnOp"
    db_uri = "postgresql://admin:Sup3rPass!@db.internal:5432/prod"
    mixed = (
        f'{stripe_k} {google_k} {slack_k} {db_uri} '
        f'{{"password":"don\'t-leak-this"}} cvv=789'
    )
    masked = mask_inline_secrets(mixed)
    for raw in (stripe_k, google_k, slack_k, "Sup3rPass!", "don't-leak-this", "789"):
        assert raw not in masked

    # 6. is_sensitive_header_name does not false-positive on X-Author
    assert is_sensitive_header_name("X-Author") is False
    assert is_sensitive_header_name("x-author-id") is False
    assert is_sensitive_header_name("Author") is False
    assert is_sensitive_header_name("Authorization") is True
    assert is_sensitive_header_name("Proxy-Authorization") is True
    assert is_sensitive_header_name("X-Auth-Token") is True
    assert is_sensitive_header_name("X-Auth") is True
    assert is_sensitive_header_name("WWW-Authenticate") is True


def test_p0_k6_journey_bridge_always_redacts_json_and_raw_bodies() -> None:
    """P0 exit gate: records_to_k6_script redacts 100% of secrets in json_body and raw_body."""
    from reinwright.perf.journey_bridge import records_to_k6_script
    from reinwright.types import NetworkRecord

    records = [
        NetworkRecord(
            method="POST",
            url="https://app.example.test/api/login",
            status=200,
            resource_type="fetch",
            request_body={
                "email": "alice@example.test",
                "password": "don't-leak-k6-password",
                "access_tokens": ["k6-secret-tok-1"],
                "note": "key=sk_" + "live_51AbCdEfGhIjKlMnOpQrStUvWx",
            },
        ),
        NetworkRecord(
            method="POST",
            url="https://app.example.test/api/form",
            status=200,
            resource_type="fetch",
            request_body="user=alice&password=FormSecretPass99&cvv=321",
        ),
        NetworkRecord(
            method="POST",
            url="https://app.example.test/api/raw",
            status=200,
            resource_type="fetch",
            request_body='{"api_key":"raw-json-secret-42"}',
        ),
    ]

    for redact_headers_flag in (True, False):
        script = records_to_k6_script(records, redact_auth_headers=redact_headers_flag)
        for leaked in (
            "don't-leak-k6-password",
            "k6-secret-tok-1",
            "sk_" + "live_51AbCdEfGhIjKlMnOpQrStUvWx",
            "FormSecretPass99",
            "321",
            "raw-json-secret-42",
        ):
            assert leaked not in script
        assert "alice@example.test" in script
        assert "[REDACTED]" in script


def test_p0_xml_safe_nesting_depth_limit_prevents_recursion_dos() -> None:
    """xml_safe.safe_parse_xml rejects deeply nested XML before ElementTree recursion."""
    from reinwright.xml_safe import DEFAULT_MAX_XML_DEPTH, safe_parse_xml

    deep_xml = "<a>" * (DEFAULT_MAX_XML_DEPTH + 10) + "</a>" * (DEFAULT_MAX_XML_DEPTH + 10)
    with pytest.raises(ValueError, match="nesting depth"):
        safe_parse_xml(deep_xml)

    ok_xml = "<a>" * 10 + "ok" + "</a>" * 10
    root = safe_parse_xml(ok_xml, max_depth=10)
    assert root.tag == "a"
    with pytest.raises(ValueError, match="nesting depth"):
        safe_parse_xml(ok_xml, max_depth=9)


def test_p0_replay_cache_legacy_migration_and_heal_stale_cleanup(tmp_path: Any) -> None:
    """First write migrates legacy unhashed cache file (no eclipse); replace_stale removes old step entry."""
    from reinwright.core.replay_cache import ReplayCacheStore, sanitize_test_name
    from reinwright.types import ActionType, AgentAction

    store = ReplayCacheStore(tmp_path)
    test_name = "tests/test_legacy.py::test_checkout"
    legacy_path = tmp_path / f"{sanitize_test_name(test_name, include_hash=False)}.json"
    act_old = AgentAction(action=ActionType.CLICK, mark_id=1, reason="Legacy step 1")
    legacy_path.write_text(
        json.dumps(
            {
                "version": 1,
                "test_name": test_name,
                "entries": {"k_legacy": act_old.model_dump(mode="json")},
                "extractions": {"ext_legacy": {"version": 1, "fields": {}}},
            }
        ),
        encoding="utf-8",
    )

    # First write to hashed path MUST migrate legacy entries + extractions
    act_new = AgentAction(action=ActionType.CLICK, mark_id=2, reason="Step 2")
    store.put_action(
        test_name,
        "k_new",
        act_new,
        goal="Checkout",
        url="https://app.test/cart",
        step_index=2,
    )
    assert store.get_action(test_name, "k_legacy") == act_old
    assert store.get_action(test_name, "k_new") == act_new
    assert store.get_extraction(test_name, "ext_legacy") == {"version": 1, "fields": {}}

    # replace_stale=True replaces stale key for the same (goal, path, step_index, context_hash)
    act_healed = AgentAction(action=ActionType.CLICK, mark_id=9, reason="Healed step 2")
    store.put_action(
        test_name,
        "k_healed",
        act_healed,
        goal="Checkout",
        url="https://app.test/cart",
        step_index=2,
        replace_stale=True,
    )
    assert store.get_action(test_name, "k_new") is None
    assert store.get_action(test_name, "k_healed") == act_healed
    assert store.get_action(test_name, "k_legacy") == act_old


def test_p0_agent_heal_recomputes_key_until_url_context_and_batch_drift(tmp_path: Any) -> None:
    """Verify agent HEAL fresh key recomputation, until_url cache key separation, and batch drift guard."""
    from reinwright.core.agent import AIDriver
    from reinwright.core.providers import MockProvider
    from reinwright.core.replay_cache import ReplayCacheStore
    from reinwright.types import (
        ActionOutcome,
        ActionType,
        AgentAction,
        AgentConfig,
        BoundingBox,
        CacheMode,
        ElementMark,
        PageSnapshot,
    )
    from tests.conftest import FakeBrowserDriver

    # 1. HEAL recomputes cache_key from fresh_snapshot after a failed cached step
    store = ReplayCacheStore(tmp_path / "heal")
    url = "https://shop.test/pay"
    initial_marks = [
        ElementMark(
            mark_id=1,
            tag="button",
            role="button",
            name="Old Pay",
            text="Old Pay",
            selector="#old-pay",
            bbox=BoundingBox(x=10, y=10, width=100, height=30),
        )
    ]
    healed_marks = [
        ElementMark(
            mark_id=1,
            tag="button",
            role="button",
            name="New Pay",
            text="New Pay",
            selector="#new-pay",
            bbox=BoundingBox(x=10, y=10, width=100, height=30),
        )
    ]

    class _HealDriftDriver(FakeBrowserDriver):
        def execute_action(self, action: AgentAction, marks: Any, **kwargs: Any) -> ActionOutcome:
            if action.mark_id == 99:
                self._marks = list(healed_marks)
                return ActionOutcome(success=False, error="stale mark 99", url_after=self._url)
            return super().execute_action(action, marks)

    stale_key = store.compute_key(goal="Pay now", url=url, step_index=1, marks=initial_marks)
    fresh_key = store.compute_key(goal="Pay now", url=url, step_index=1, marks=healed_marks)
    assert stale_key != fresh_key
    store.put_action(
        "heal_fresh_key",
        stale_key,
        AgentAction(action=ActionType.CLICK, mark_id=99, reason="Broken"),
        marks=initial_marks,
        goal="Pay now",
        url=url,
        step_index=1,
    )

    heal_drv = _HealDriftDriver(url=url, marks=initial_marks)
    heal_ai = AIDriver(
        heal_drv,
        MockProvider(
            actions=[
                AgentAction(action=ActionType.CLICK, mark_id=1, reason="Click New Pay"),
                AgentAction(action=ActionType.DONE, reason="Paid"),
            ]
        ),
        config=AgentConfig(cache_mode=CacheMode.HEAL, cache_dir=str(tmp_path / "heal"), step_delay_ms=0),
        test_name="heal_fresh_key",
    )
    assert heal_ai.achieve("Pay now").completed is True
    # Saved under fresh_key (computed from fresh_snapshot), stale_key cleaned up
    assert store.get_action("heal_fresh_key", fresh_key) is not None
    assert store.get_action("heal_fresh_key", stale_key) is None

    # 2. until_url is included in state.context -> distinct cache keys
    ai_u = AIDriver(
        FakeBrowserDriver(url="https://shop.test/a"),
        MockProvider(),
        config=AgentConfig(cache_mode=CacheMode.RECORD, cache_dir=str(tmp_path / "until")),
    )
    st_a = ai_u._init_achieve_state(
        goal="Go", max_steps=5, timeout_s=5.0, context="ctx", data=None, until_url="/step1"
    )
    st_b = ai_u._init_achieve_state(
        goal="Go", max_steps=5, timeout_s=5.0, context="ctx", data=None, until_url="/step2"
    )
    assert st_a.context != st_b.context
    assert "/step1" in (st_a.context or "")
    assert "/step2" in (st_b.context or "")

    # 3. Batch drift guard checks name/text/disabled and does NOT blindly accept DONE after CLICK
    class _BatchProv:
        def __init__(self, batches: list[list[AgentAction]]) -> None:
            self.batches = list(batches)
            self.calls = 0

        def decide_actions(self, **kwargs: Any) -> list[AgentAction]:
            self.calls += 1
            return self.batches.pop(0) if self.batches else [AgentAction(action=ActionType.DONE)]

        def decide_action(self, **kwargs: Any) -> AgentAction:
            return AgentAction(action=ActionType.DONE)

        def extract(self, **kwargs: Any) -> Any:
            return {}

    def mutate_text_only(drv: FakeBrowserDriver, action: AgentAction, step_num: int) -> None:
        if step_num == 1:
            # Same tag & selector, but text/name changed (and/or disabled)
            drv._marks = [
                drv._marks[0],
                drv._marks[1].model_copy(update={"name": "Changed Label", "text": "Changed Label"}),
                drv._marks[2],
                drv._marks[3],
            ]

    drift_drv = FakeBrowserDriver(url="https://shop.test/form", on_action=mutate_text_only)
    drift_prov = _BatchProv(
        [
            [
                AgentAction(action=ActionType.FILL, mark_id=1, text="alice"),
                AgentAction(action=ActionType.FILL, mark_id=2, text="should_be_aborted"),
            ],
            [AgentAction(action=ActionType.DONE)],
        ]
    )
    drift_ai = AIDriver(
        drift_drv,
        drift_prov,
        config=AgentConfig(enable_action_batching=True, step_delay_ms=0),
    )
    assert drift_ai.achieve("Fill form").completed is True
    assert drift_prov.calls == 2
    assert len(drift_drv.executed_actions) == 1

    # CLICK followed by DONE in same batch MUST replan so LLM inspects post-click DOM
    click_done_drv = FakeBrowserDriver(url="https://shop.test/spa")
    click_done_prov = _BatchProv(
        [
            [
                AgentAction(action=ActionType.CLICK, mark_id=3, reason="Submit"),
                AgentAction(action=ActionType.DONE, reason="Premature done"),
            ],
            [AgentAction(action=ActionType.DONE, reason="Verified post-click")],
        ]
    )
    cd_ai = AIDriver(
        click_done_drv,
        click_done_prov,
        config=AgentConfig(enable_action_batching=True, step_delay_ms=0),
    )
    res_cd = cd_ai.achieve("Click submit")
    assert res_cd.completed is True
    assert click_done_prov.calls == 2
    assert res_cd.final_reason == "Verified post-click"
    assert isinstance(click_done_drv.snapshot(), PageSnapshot)


def test_p1_loop_guard_pricing_boundary_driver_sse_mobile_and_extraction_js(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression coverage for loop_guard, provider pricing boundary, driver SSE, mobile grounding/swipe, extraction JS."""
    from reinwright.core.driver import PlaywrightDriver
    from reinwright.core.extraction_recipes import _EXTRACTION_RECIPES_JS
    from reinwright.core.loop_guard import apply_loop_guard, step_repeat_signature
    from reinwright.core.mobile.appium_driver import AppiumW3CDriver
    from reinwright.core.mobile.grounding import MobileGrounding
    from reinwright.core.providers.base import MODEL_PRICING_PER_1M, _lookup_model_rates
    from reinwright.types import (
        ActionOutcome,
        ActionType,
        AgentAction,
        MobileDeviceConfig,
        MobilePlatform,
        StepRecord,
        WebSocketMessageRecord,
    )
    from tests.conftest import make_png_bytes
    from tests.fakes import FakePage

    # 1. Loop guard: consecutive SCROLL/SWIPE on a long page do NOT false-trigger LOOP WARNING
    scroll_steps = [
        StepRecord(
            step_index=i,
            goal="Scroll down",
            url_before="https://app.test/feed",
            url_after="https://app.test/feed",
            action=AgentAction(action=ActionType.SCROLL, direction="down", amount=500),
            outcome=ActionOutcome(success=True),
        )
        for i in range(1, 5)
    ]
    ctx_scroll, _ = apply_loop_guard(scroll_steps, url_before="https://app.test/feed", context="Base")
    assert ctx_scroll == "Base"

    # Extended fields included in step_repeat_signature
    s_up1 = StepRecord(
        step_index=1,
        goal="Upload",
        url_before="https://app.test",
        action=AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=["/tmp/a.txt"]),
        outcome=ActionOutcome(success=True),
    )
    s_up2 = StepRecord(
        step_index=2,
        goal="Upload",
        url_before="https://app.test",
        action=AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=["/tmp/b.txt"]),
        outcome=ActionOutcome(success=True),
    )
    s_dlg1 = StepRecord(
        step_index=1,
        goal="Dlg",
        url_before="https://app.test",
        action=AgentAction(action=ActionType.HANDLE_DIALOG, dialog_action="accept"),
        outcome=ActionOutcome(success=True),
    )
    s_dlg2 = StepRecord(
        step_index=2,
        goal="Dlg",
        url_before="https://app.test",
        action=AgentAction(action=ActionType.HANDLE_DIALOG, dialog_action="dismiss"),
        outcome=ActionOutcome(success=True),
    )
    s_xy1 = StepRecord(
        step_index=1,
        goal="Drag",
        url_before="https://app.test",
        action=AgentAction(action=ActionType.DRAG_AND_DROP, x=10, y=10, target_x=100, target_y=200),
        outcome=ActionOutcome(success=True),
    )
    s_xy2 = StepRecord(
        step_index=2,
        goal="Drag",
        url_before="https://app.test",
        action=AgentAction(action=ActionType.DRAG_AND_DROP, x=10, y=10, target_x=300, target_y=400),
        outcome=ActionOutcome(success=True),
    )
    assert step_repeat_signature(s_up1) != step_repeat_signature(s_up2)
    assert step_repeat_signature(s_dlg1) != step_repeat_signature(s_dlg2)
    assert step_repeat_signature(s_xy1) != step_repeat_signature(s_xy2)

    # 2. Provider pricing boundary: "o10" must NOT match "o1"
    assert _lookup_model_rates("o10", MODEL_PRICING_PER_1M) is None
    assert _lookup_model_rates("o1-2024-12-17", MODEL_PRICING_PER_1M) == MODEL_PRICING_PER_1M["o1"]
    assert _lookup_model_rates("o1:latest", MODEL_PRICING_PER_1M) == MODEL_PRICING_PER_1M["o1"]

    # 3. PlaywrightDriver SSE: binds to response.frame.page (tab 2) & skips tracking when _ws_callbacks empty
    page1 = FakePage()
    page2 = FakePage()

    class _FakeFrame:
        page = page2

    class _FakeReq:
        url = "https://api.test/sse"
        method = "GET"
        resource_type = "eventsource"
        headers: dict[str, str] = {}
        post_data = None
        frame = _FakeFrame()

    class _FakeOpenSSE:
        def __init__(self, req: Any) -> None:
            self.request = req
            self.url = req.url
            self.status = 200
            self.headers = {"content-type": "text/event-stream"}
            self.is_open = True
            self.frame = _FakeFrame()

        def text(self) -> str:
            return 'event: ping\ndata: {"ok": true}\n\n'

    drv_no_ws = PlaywrightDriver(page1, include_screenshots=False)
    drv_no_ws.attach_observer(on_network=lambda _r: None)
    req0 = _FakeReq()
    page1.emit("response", _FakeOpenSSE(req0))
    assert len(drv_no_ws._pending_sse_responses) == 0
    assert len(drv_no_ws._pending_sse_responses_fallback) == 0

    drv_ws = PlaywrightDriver(page1, include_screenshots=False)
    ws_events: list[WebSocketMessageRecord] = []
    drv_ws.attach_observer(on_ws_message=ws_events.append)
    req1 = _FakeReq()
    page1.emit("response", _FakeOpenSSE(req1))
    # Listener must be attached to page2 (response.frame.page), NOT page1
    assert len(page2.listeners.get("requestfinished", [])) == 1
    assert len(page1.listeners.get("requestfinished", [])) == 0
    page2.emit("requestfinished", req1)
    assert len(ws_events) == 1
    assert ws_events[0].payload == {"ok": True}

    # 4. MobileGrounding.build_snapshot parses XML ONCE and prefers screenshot_size on Android
    import reinwright.core.mobile.grounding as mg_mod

    parse_count = 0
    real_safe_parse = mg_mod.safe_parse_xml

    def counting_safe_parse(*args: Any, **kwargs: Any) -> Any:
        nonlocal parse_count
        parse_count += 1
        return real_safe_parse(*args, **kwargs)

    monkeypatch.setattr(mg_mod, "safe_parse_xml", counting_safe_parse)
    partial_android_xml = (
        '<hierarchy rotation="0">'
        '<android.widget.Button text="OK" clickable="true" displayed="true" bounds="[100,200][400,320]"/>'
        "</hierarchy>"
    )
    snap = MobileGrounding(platform=MobilePlatform.ANDROID).build_snapshot(
        xml_source=partial_android_xml,
        screenshot_png=make_png_bytes(1080, 2400),
    )
    assert parse_count == 1
    assert (snap.viewport_width, snap.viewport_height) == (1080, 2400)

    # 5. AppiumW3CDriver passes deviceScreenSize/pixelRatio & fixes falsy-zero target_x/target_y in _action_swipe
    swipe_payloads: list[dict[str, Any]] = []

    def appium_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        if request.method == "POST" and path == "/session":
            return httpx.Response(
                200,
                json={
                    "value": {
                        "sessionId": "sid-z",
                        "capabilities": {"deviceScreenSize": "1080x2400", "pixelRatio": 3},
                    }
                },
            )
        if path.endswith("/source"):
            return httpx.Response(200, json={"value": partial_android_xml})
        if path.endswith("/actions"):
            if isinstance(body, dict):
                swipe_payloads.append(body)
            return httpx.Response(200, json={"value": None})
        return httpx.Response(200, json={"value": None})

    with AppiumW3CDriver(
        MobileDeviceConfig(platform=MobilePlatform.ANDROID),
        transport=httpx.MockTransport(appium_handler),
        include_screenshots=False,
    ) as appium_drv:
        snap_no_shot = appium_drv.snapshot(include_screenshot=False)
        assert (snap_no_shot.viewport_width, snap_no_shot.viewport_height) == (1080, 2400)

        appium_drv.execute_action(
            AgentAction(
                action=ActionType.SWIPE,
                x=500.0,
                y=500.0,
                target_x=0.0,
                target_y=0.0,
            ),
            [],
        )
        assert len(swipe_payloads) == 1
        moves = [
            a
            for a in swipe_payloads[0]["actions"][0]["actions"]
            if a.get("type") == "pointerMove"
        ]
        assert moves[-1]["x"] == 0
        assert moves[-1]["y"] == 0

    # 6. extraction_recipes.js checks visibility before text extraction (never falls back to hidden textContent)
    assert "isVisible" in _EXTRACTION_RECIPES_JS
    assert "el.innerText || el.textContent" not in _EXTRACTION_RECIPES_JS



