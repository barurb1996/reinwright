"""Offline P0/P1 security, redaction, and async lifecycle regression tests for v3.0.0."""

from __future__ import annotations

import ast
import asyncio
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import pytest

from reinwright.api.client import ReinwrightAPIClient
from reinwright.api.explorer import AIAPIExplorer
from reinwright.api.security_probes import (
    arun_auth_matrix,
    arun_idempotency_probe,
    run_auth_matrix,
    run_idempotency_probe,
)
from reinwright.core.agent import AIDriver
from reinwright.core.async_agent import AsyncAIDriver
from reinwright.core.async_driver import AsyncPlaywrightDriver
from reinwright.core.driver import PlaywrightDriver
from reinwright.core.providers.mock import MockProvider
from reinwright.core.providers.openai import OpenAIProvider
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.async_harness import AsyncAssertionHarness
from reinwright.harness.oracles import SQLOracle, WebhookCall, expect_webhook
from reinwright.perf.journey_bridge import records_to_k6_script, records_to_locust_file
from reinwright.types import (
    ActionType,
    AgentAction,
    AuthMatrixCase,
    NetworkRecord,
    PageSnapshot,
    ProviderConfig,
    ProviderName,
)


class _FakeAsyncPage:
    def __init__(self, url: str = "https://app.example.com/home", text: str = "Hello") -> None:
        self.url = url
        self._text = text
        self.gotos: list[str] = []

    async def goto(self, url: str, **_kwargs: Any) -> None:
        self.url = url
        self.gotos.append(url)

    async def title(self) -> str:
        return "Test Page"

    async def evaluate(self, script: str, *_args: Any) -> Any:
        if "localStorage" in script or "sessionStorage" in script:
            return {}
        return self._text

    async def cookies(self) -> list[dict[str, Any]]:
        return []


class _FakeSyncPage:
    def __init__(self, url: str = "https://app.example.com/home") -> None:
        self.url = url
        self.gotos: list[str] = []

    def goto(self, url: str, **_kwargs: Any) -> None:
        self.url = url
        self.gotos.append(url)

    def title(self) -> str:
        return "Sync Page"

    def evaluate(self, _script: str, *_args: Any) -> Any:
        return ""


class _FakeAsyncAgentDriver:
    def __init__(self, url: str = "https://app.example.com/home") -> None:
        self._url = url
        self.executed: list[AgentAction] = []

    async def goto(self, url: str) -> None:
        self._url = url

    async def snapshot(self) -> PageSnapshot:
        return PageSnapshot(url=self._url, title="Home", text_excerpt="Home", marks=[])

    async def execute_action(self, action: AgentAction, _marks: Any) -> Any:
        self.executed.append(action)
        raise AssertionError("Should have been blocked before reaching driver.execute_action")

    async def current_url(self) -> str:
        return self._url

    async def title(self) -> str:
        return "Home"

    async def page_text(self) -> str:
        return "Home"

    async def cookies(self) -> list[dict[str, Any]]:
        return []

    async def local_storage(self) -> dict[str, str]:
        return {}

    def attach_observer(self, **_kwargs: Any) -> None:
        return None

    async def aclose(self) -> None:
        return None


class _FakeSyncAgentDriver:
    def __init__(self, url: str = "https://app.example.com/home") -> None:
        self._url = url

    def goto(self, url: str) -> None:
        self._url = url

    def snapshot(self) -> PageSnapshot:
        return PageSnapshot(url=self._url, title="Home", text_excerpt="Home", marks=[])

    def execute_action(self, _action: AgentAction, _marks: Any) -> Any:
        raise AssertionError("Should have been blocked before reaching driver.execute_action")

    def current_url(self) -> str:
        return self._url

    def title(self) -> str:
        return "Home"

    def page_text(self) -> str:
        return "Home"

    def cookies(self) -> list[dict[str, Any]]:
        return []

    def local_storage(self) -> dict[str, str]:
        return {}

    def attach_observer(self, **_kwargs: Any) -> None:
        return None

    def close(self) -> None:
        return None


def test_p0_async_harness_stale_report_invalidated_and_browser_invariants_flagged() -> None:
    async def _run() -> None:
        sync_h = AssertionHarness(test_name="test_stale_async")
        ah = AsyncAssertionHarness(sync_harness=sync_h)
        ah._page = _FakeAsyncPage(url="http://insecure.example/login")
        ah.invariants(https_only=True)

        assert ah.has_active_async_page_invariants() is True
        assert ah.has_fresh_async_report() is False

        # Passing evaluation without page -> still updates _last_async_report + state key
        ah_no_page = AsyncAssertionHarness(test_name="test_no_page")
        rep = await ah_no_page.aevaluate()
        assert rep.passed is True
        assert ah_no_page.has_fresh_async_report() is True

        # Post-eval mutation MUST invalidate freshness
        ah_no_page.record_network(
            NetworkRecord(method="GET", url="https://app.test/fail", status=500, source="api")
        )
        assert ah_no_page.has_fresh_async_report() is False

        # Re-evaluating fails on 500
        rep2 = await ah_no_page.aevaluate()
        assert rep2.passed is False

    asyncio.run(_run())


def test_p0_deep_link_enforces_origin_allowlist_and_redacts_url_in_sync_and_async() -> None:
    secret = "tok_deep_link_secret_1234567890"
    evil_url = f"https://evil.example/exfil?api_key={secret}"
    ok_url = f"https://app.example.com/cb?api_key={secret}"

    async def _run_async() -> None:
        fake_page = _FakeAsyncPage()
        drv = AsyncPlaywrightDriver(
            fake_page,
            allowed_navigate_origins=["https://app.example.com"],
        )
        blocked = await drv.execute_action(
            AgentAction(action=ActionType.DEEP_LINK, url=evil_url), []
        )
        assert blocked.success is False
        assert secret not in (blocked.error or "")
        assert not fake_page.gotos

        allowed = await drv.execute_action(
            AgentAction(action=ActionType.DEEP_LINK, url=ok_url), []
        )
        assert allowed.success is True
        assert secret not in (allowed.target_description or "")

        # AsyncAIDriver guardrail blocks evil DEEP_LINK before driver call
        agent_drv = _FakeAsyncAgentDriver()
        provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.DEEP_LINK, url=evil_url),
                AgentAction(action=ActionType.DONE, reason="done"),
            ]
        )
        ai = AsyncAIDriver(
            agent_drv,
            provider,
            allowed_navigate_origins=["https://app.example.com"],
        )
        res = await ai.achieve("Open partner page")
        assert res.steps[0].outcome.success is False
        assert "DEEP_LINK blocked" in (res.steps[0].outcome.error or "")
        assert secret not in (res.steps[0].outcome.error or "")

    asyncio.run(_run_async())

    # Sync PlaywrightDriver & AIDriver parity
    sync_page = _FakeSyncPage()
    sdrv = PlaywrightDriver(sync_page, allowed_navigate_origins=["https://app.example.com"])
    s_blocked = sdrv.execute_action(AgentAction(action=ActionType.DEEP_LINK, url=evil_url), [])
    assert s_blocked.success is False
    assert secret not in (s_blocked.error or "")

    s_allowed = sdrv.execute_action(AgentAction(action=ActionType.DEEP_LINK, url=ok_url), [])
    assert s_allowed.success is True
    assert secret not in (s_allowed.target_description or "")

    sync_agent_drv = _FakeSyncAgentDriver()
    s_provider = MockProvider(
        actions=[
            AgentAction(action=ActionType.DEEP_LINK, url=evil_url),
            AgentAction(action=ActionType.DONE, reason="done"),
        ]
    )
    sai = AIDriver(
        sync_agent_drv,
        s_provider,
        allowed_navigate_origins=["https://app.example.com"],
    )
    s_res = sai.achieve("Open partner page")
    assert s_res.steps[0].outcome.success is False
    assert "DEEP_LINK blocked" in (s_res.steps[0].outcome.error or "")
    assert secret not in (s_res.steps[0].outcome.error or "")


def test_p0_locust_host_injection_rejected_and_path_secrets_redacted_in_k6_and_locust() -> None:
    with pytest.raises(ValueError, match="newlines"):
        records_to_locust_file([], host="api.example.com\nimport os; os.system('id')", redact_auth_headers=False)

    secret = "sk-proj-PathSecret1234567890abcdef"
    rec = NetworkRecord(
        method="GET",
        url=f"https://api.example.com/v1/key/{secret}",
        status=200,
    )
    locust_code = records_to_locust_file([rec])
    k6_code = records_to_k6_script([rec])
    ast.parse(locust_code)
    assert secret not in locust_code
    assert secret not in k6_code


def test_p0_sql_oracle_and_webhook_and_async_harness_redact_inline_secrets() -> None:
    secret_key = "sk-proj-SqlOracleSecret1234567890abcd"
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE items (id INT, token TEXT)")
    conn.execute("INSERT INTO items VALUES (1, ?)", (secret_key,))
    conn.commit()
    try:
        res = SQLOracle.expect_row(conn, f"SELECT id FROM items WHERE token = '{secret_key}'")
        assert res.passed is True
        assert secret_key not in res.name

        async def _check_async() -> None:
            ares = await SQLOracle.aexpect_row(
                conn, f"SELECT id FROM items WHERE token = '{secret_key}'"
            )
            assert ares.passed is True
            assert secret_key not in ares.name

        asyncio.run(_check_async())
    finally:
        conn.close()

    # Webhook predicate exception redaction
    call = WebhookCall(method="POST", path="/hook", body={"ok": True})

    def _boom(_c: WebhookCall) -> bool:
        raise RuntimeError(f"leaked {secret_key}")

    wh_res = expect_webhook([call], "/hook", predicate=_boom)
    assert wh_res.passed is False
    assert secret_key not in wh_res.message

    # AsyncAssertionHarness expect_url & expect_text redaction
    gh_tok = "ghp_" + "1234567890abcdef1234567890abcdef12"

    async def _check_harness() -> None:
        ah = AsyncAssertionHarness(test_name="test_redaction")
        ah._page = _FakeAsyncPage(
            url=f"https://app.example.com/cb?access_token={gh_tok}",
            text=f"Welcome token={secret_key}",
        )
        r1 = await ah.expect_url("/cb", contains=True)
        r2 = await ah.expect_text("Welcome")
        dumped = ah.evidence.model_dump_json()
        assert r1.passed is True and r2.passed is True
        assert gh_tok not in dumped
        assert secret_key not in dumped

    asyncio.run(_check_harness())


def test_p0_p1_sync_explorer_and_security_probes_redaction_and_negative_probe_flag() -> None:
    secret = "tok_probe_secret_1234567890"
    recorded: list[NetworkRecord] = []

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"error": "forbidden"})

    with ReinwrightAPIClient(
        base_url="https://api.example.com",
        transport=httpx.MockTransport(_handler),
        on_record=recorded.append,
    ) as client:
        # Sync AIAPIExplorer redacts rejected paths & reasons
        provider = MockProvider(
            extractions=[
                {
                    "method": "GET",
                    "path": f"/../secret?api_key={secret}",
                    "done": False,
                    "reason": f"checking {secret}",
                }
            ]
        )
        explorer = AIAPIExplorer(client, provider)
        exp_rep = explorer.explore(
            "Inspect public endpoints",
            allowed_paths=["/items"],
            max_rejections=1,
        )
        assert secret not in exp_rep.model_dump_json()

        # Sync run_auth_matrix redacts case.path and marks is_negative_probe=True
        case = AuthMatrixCase(
            method="GET",
            path=f"/admin?api_key={secret}",
            expected_statuses={"anon": {200}},
        )
        am_rep = run_auth_matrix(client, roles={"anon": {}}, cases=[case])
        assert am_rep.passed is False
        assert secret not in am_rep.model_dump_json()
        assert recorded and all(r.is_negative_probe for r in recorded)

        # Sync run_idempotency_probe redacts path and marks is_negative_probe=True
        recorded.clear()
        idem_rep = run_idempotency_probe(
            client, "POST", f"/orders?api_key={secret}", concurrency=2
        )
        assert secret not in idem_rep.model_dump_json()
        assert recorded and all(r.is_negative_probe for r in recorded)

        # Async probes also redact path and handle sync ReinwrightAPIClient cleanly
        async def _run_async_probes() -> None:
            a_am = await arun_auth_matrix(client, roles={"anon": {}}, cases=[case])
            assert secret not in a_am.model_dump_json()
            a_idem = await arun_idempotency_probe(
                client, "POST", f"/orders?api_key={secret}", concurrency=2
            )
            assert secret not in a_idem.model_dump_json()

        asyncio.run(_run_async_probes())


def test_p1_sql_oracle_sqlalchemy_thread_fallback_and_non_transient_column_error() -> None:
    class _FakeSAProgrammingError(Exception):
        def __init__(self, msg: str, orig: Exception | None = None) -> None:
            super().__init__(msg)
            self.orig = orig

    # Fake SQLAlchemy session wrapping in-memory sqlite3 that raises SA ProgrammingError across threads
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE t (id INT)")
    conn.execute("INSERT INTO t VALUES (7)")
    conn.commit()

    class _FakeResult:
        def __init__(self, rows: list[dict[str, Any]]) -> None:
            self._rows = rows

        def mappings(self) -> _FakeResult:
            return self

        def all(self) -> list[dict[str, Any]]:
            return self._rows

    class _FakeSession:
        def exec_driver_sql(self, query: str, _params: Any = None) -> _FakeResult:
            try:
                cur = conn.execute(query)
                cols = [c[0] for c in (cur.description or [])]
                return _FakeResult([dict(zip(cols, r, strict=False)) for r in cur.fetchall()])
            except sqlite3.ProgrammingError as exc:
                raise _FakeSAProgrammingError(f"(sqlite3.ProgrammingError) {exc}", orig=exc) from exc

    class _BrokenColumnConn:
        def __init__(self) -> None:
            self.calls = 0

        def cursor(self) -> Any:
            self.calls += 1

            class _Cur:
                description = None

                def execute(self, _q: str, _p: Any = None) -> None:
                    raise RuntimeError('column "bad_col" does not exist')

                def close(self) -> None:
                    return None

            return _Cur()

    try:
        async def _run() -> None:
            rows = await SQLOracle.aquery_rows(_FakeSession(), "SELECT id FROM t")
            assert rows == [{"id": 7}]

            broken = _BrokenColumnConn()
            res = await SQLOracle.aexpect_row(broken, "SELECT bad_col FROM t", timeout_s=2.0, poll_interval_ms=10)
            assert res.passed is False
            assert broken.calls == 1
            assert "failed fast" in res.message

        asyncio.run(_run())
    finally:
        conn.close()


def test_p1_async_base_http_provider_recreates_client_after_aclose() -> None:
    calls = 0

    def _handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"content": '{"action": "done", "reason": "ok"}'}}
                ],
                "usage": {"prompt_tokens": 5, "completion_tokens": 3},
            },
        )

    provider = OpenAIProvider(
        ProviderConfig(provider=ProviderName.OPENAI, api_key="sk-test-fake-key-12345"),
        async_transport=httpx.MockTransport(_handler),
    )
    snap = PageSnapshot(url="https://app.test", title="App", text_excerpt="App", marks=[])

    async def _run() -> None:
        a1 = await provider.adecide_action(goal="finish", snapshot=snap, history=[])
        assert a1.action == ActionType.DONE
        await provider.aclose()
        a2 = await provider.adecide_action(goal="finish", snapshot=snap, history=[])
        assert a2.action == ActionType.DONE
        await provider.aclose()

    asyncio.run(_run())
    assert calls == 2


def test_p1_action_yml_validates_extras_and_uses_heredoc_outputs() -> None:
    yaml = pytest.importorskip("yaml")
    action_path = Path(__file__).resolve().parents[2] / "action" / "action.yml"
    raw = action_path.read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw)
    assert isinstance(parsed, dict)
    assert "re.fullmatch" in raw
    assert "RW_EOF_" in raw
    for step in parsed["runs"]["steps"]:
        run_block = step.get("run", "")
        assert "${{ inputs." not in run_block
