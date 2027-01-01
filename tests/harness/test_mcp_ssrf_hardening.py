"""Regression tests for MCP SSRF IP/DNS/redirect hardening and private-network consistency."""

from __future__ import annotations

import socket
from typing import Any

import pytest

from reinwright.harness.mcp.server import ReinwrightMCPServer
from reinwright.harness.mcp.ssrf import _install_ssrf_route_guard, _validate_http_url
from reinwright.harness.mcp.tools_verify import verify_url
from tests.fakes import FakeDriverWrapper, FakePage, FakeResponse, FakeRoute


class _FetchableFakeRoute(FakeRoute):
    """FakeRoute supporting Playwright's ``route.fetch(max_redirects=0)`` for redirect tests."""

    def __init__(
        self,
        url: str,
        responses_by_url: dict[str, FakeResponse],
        method: str = "GET",
        *,
        redirected_from: Any = None,
    ) -> None:
        super().__init__(url, method=method)
        self.request.redirected_from = redirected_from
        self._responses = responses_by_url
        self.fetch_calls: list[dict[str, Any]] = []

    def fetch(self, **kwargs: Any) -> FakeResponse:
        self.fetch_calls.append(dict(kwargs))
        target_url = str(kwargs.get("url") or self.request.url)
        return self._responses[target_url]


def test_p1_mcp_ssrf_blocks_dns_rebinding_and_wildcard_metadata_domains(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Wildcard metadata DNS hostnames blocked even offline
    for host in (
        "http://169.254.169.254.nip.io/latest/meta-data/",
        "https://169-254-169-254.sslip.io/latest/meta-data/",
        "http://100.100.100.200.nip.io/",
    ):
        with pytest.raises(ValueError, match="SSRF|Blocked"):
            _validate_http_url(host)

    # 2. Arbitrary domain resolving via DNS to link-local/metadata IP is blocked
    def fake_getaddrinfo(
        host: str, port: Any, *args: Any, **kwargs: Any
    ) -> list[tuple[Any, ...]]:
        if host == "rebind.attacker.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", int(port)))]
        if host == "ipv6-rebind.attacker.test":
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd00:ec2::254", int(port), 0, 0))]
        if host == "safe.public.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", int(port)))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    with pytest.raises(ValueError, match="Blocked DNS resolution.*169\\.254\\.169\\.254"):
        _validate_http_url("http://rebind.attacker.test/meta")

    with pytest.raises(ValueError, match="Blocked DNS resolution.*fd00:ec2::254"):
        _validate_http_url("http://ipv6-rebind.attacker.test/meta")

    # Localhost and loopback are blocked by default (allow_private_network=False)
    for local_url in (
        "http://localhost:3000/app",
        "http://sub.localhost:3000/app",
        "http://127.0.0.1:8080/health",
        "http://[::1]:8080/health",
    ):
        with pytest.raises(ValueError, match="SSRF|Blocked"):
            _validate_http_url(local_url)
        assert _validate_http_url(local_url, allow_private_network=True) == local_url

    # Safe public IPs remain allowed
    assert _validate_http_url("https://safe.public.test/home") == "https://safe.public.test/home"


@pytest.mark.parametrize(
    "blocked_private_url",
    [
        "http://100.64.0.1/eks",  # CGNAT / EKS / Tailscale
        "http://100.127.255.254/tailscale",
        "http://[64:ff9b:1::10.0.0.1]/nat64",  # IPv6 private NAT64
        "http://[64:ff9b:1::1]/nat64",
        "http://localhost:8000/",
        "http://api.localhost:8000/",
        "http://127.0.0.1:9222/json",
        "http://[::1]:8080/",
    ],
)
def test_p0_ssrf_blocks_cgnat_private_nat64_and_localhost_by_default(
    blocked_private_url: str,
) -> None:
    with pytest.raises(ValueError, match="SSRF|Blocked"):
        _validate_http_url(blocked_private_url, allow_private_network=False)
    # Permitted only with explicit opt-in
    assert _validate_http_url(blocked_private_url, allow_private_network=True) == blocked_private_url


@pytest.mark.parametrize(
    "unconditionally_blocked_url",
    [
        "http://224.0.0.1/multicast",
        "http://239.255.255.250/ssdp",
        "http://240.0.0.1/reserved",
        "http://255.255.255.255/broadcast",
        "http://[ff02::1]/ipv6-multicast",
        "http://[64:ff9b:1::169.254.169.254]/latest/meta-data/",
        "http://100.100.100.200/latest/meta-data/",
    ],
)
def test_p0_ssrf_unconditionally_blocks_multicast_reserved_and_embedded_metadata(
    unconditionally_blocked_url: str,
) -> None:
    with pytest.raises(ValueError, match="SSRF|Blocked"):
        _validate_http_url(unconditionally_blocked_url, allow_private_network=False)
    with pytest.raises(ValueError, match="SSRF|Blocked"):
        _validate_http_url(unconditionally_blocked_url, allow_private_network=True)


def test_p0_ssrf_dns_resolution_oserror_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _failing_dns(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        raise socket.gaierror(8, "nodename nor servname provided")

    monkeypatch.setattr(socket, "getaddrinfo", _failing_dns)

    with pytest.raises(ValueError, match="DNS resolution failed.*SSRF"):
        _validate_http_url("https://unresolvable.invalid/path")
    with pytest.raises(ValueError, match="DNS resolution failed.*SSRF"):
        _validate_http_url("https://unresolvable.invalid/path", allow_private_network=True)


def test_p1_mcp_ssrf_playwright_route_guard_blocks_redirects_and_subrequests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_getaddrinfo(
        host: str, port: Any, *args: Any, **kwargs: Any
    ) -> list[tuple[Any, ...]]:
        if host == "evil-redirect.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", int(port)))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    page = FakePage()
    driver = FakeDriverWrapper(page)
    blocked_log = _install_ssrf_route_guard(driver)
    assert len(page.routes) == 1
    assert page.routes[0][0] == "**/*"
    guard = page.routes[0][1]

    # 1. Redirect / subrequest to AWS metadata IP is aborted
    r_meta = FakeRoute("http://169.254.169.254/latest/meta-data/iam/")
    guard(r_meta)
    assert r_meta.aborted is True
    assert r_meta.abort_reason == "blockedbyclient"
    assert not r_meta.continued

    # 2. Redirect to DNS-rebinding domain is aborted
    r_rebind = FakeRoute("http://evil-redirect.test/secret")
    guard(r_rebind)
    assert r_rebind.aborted is True
    assert r_rebind.abort_reason == "blockedbyclient"
    assert not r_rebind.continued

    # 3. Non-HTTP file:// subrequest is aborted
    r_file = FakeRoute("file:///etc/passwd")
    guard(r_file)
    assert r_file.aborted is True
    assert r_file.abort_reason == "blockedbyclient"
    assert not r_file.continued

    # 4. Loopback is aborted when allow_private_network=False
    r_local_blocked = FakeRoute("http://127.0.0.1:8000/app.js")
    guard(r_local_blocked)
    assert r_local_blocked.aborted is True
    assert not r_local_blocked.continued

    # 5. Safe public URL is allowed through
    r_ok = FakeRoute("https://safe.example.test/api/data")
    guard(r_ok)
    assert r_ok.continued is True
    assert r_ok.aborted is False
    assert len(blocked_log) == 4


@pytest.mark.parametrize("status_code", [301, 302, 303, 307, 308])
def test_p0_ssrf_route_guard_validates_http_redirects_hop_by_hop(
    monkeypatch: pytest.MonkeyPatch,
    status_code: int,
) -> None:
    def fake_getaddrinfo(
        host: str, port: Any, *args: Any, **kwargs: Any
    ) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    page = FakePage()
    driver = FakeDriverWrapper(page)
    blocked_log = _install_ssrf_route_guard(driver, allow_private_network=False)
    guard = page.routes[0][1]

    # Hop 1 -> Hop 2 (safe) fulfills 3xx back to browser; Hop 2 -> AWS metadata MUST abort
    hop1_resp = FakeResponse(
        status=status_code, headers={"Location": "https://public.example.test/hop2"}
    )
    hop2_resp = FakeResponse(
        status=status_code, headers={"Location": "http://169.254.169.254/latest/meta-data/"}
    )
    responses = {
        "https://public.example.test/start": hop1_resp,
        "https://public.example.test/hop2": hop2_resp,
    }
    route_hop1 = _FetchableFakeRoute("https://public.example.test/start", responses)
    guard(route_hop1)
    assert route_hop1.aborted is False
    assert route_hop1.fulfilled == {"response": hop1_resp}
    assert route_hop1.fetch_calls == [{"max_redirects": 0}]

    route_evil = _FetchableFakeRoute(
        "https://public.example.test/hop2",
        responses,
        redirected_from=route_hop1.request,
    )
    guard(route_evil)
    assert route_evil.aborted is True
    assert route_evil.abort_reason == "blockedbyclient"
    assert route_evil.fulfilled is None
    assert route_evil.fetch_calls == [{"max_redirects": 0}]
    assert any("169.254.169.254" in u for u in blocked_log)

    # Safe redirect chain fulfills 3xx on hop 1 so browser follows to hop 2 cleanly
    redir_resp = FakeResponse(status=status_code, headers={"Location": "/final"})
    final_resp = FakeResponse(status=200, body='{"ok": true}')
    safe_responses = {
        "https://public.example.test/go": redir_resp,
        "https://public.example.test/final": final_resp,
    }
    route_safe1 = _FetchableFakeRoute("https://public.example.test/go", safe_responses)
    guard(route_safe1)
    assert route_safe1.aborted is False
    assert route_safe1.fulfilled == {"response": redir_resp}

    route_safe2 = _FetchableFakeRoute(
        "https://public.example.test/final",
        safe_responses,
        redirected_from=route_safe1.request,
    )
    guard(route_safe2)
    assert route_safe2.aborted is False
    assert route_safe2.fulfilled == {"response": final_resp}

    # Exceeding _MAX_REDIRECT_HOPS aborts cleanly
    prev_req: Any = None
    for idx in range(11):
        cur_url = f"https://public.example.test/chain/{idx}"
        nxt_url = f"https://public.example.test/chain/{idx + 1}"
        chain_route = _FetchableFakeRoute(
            cur_url,
            {cur_url: FakeResponse(status=status_code, headers={"Location": nxt_url})},
            redirected_from=prev_req,
        )
        guard(chain_route)
        if idx < 10:
            assert chain_route.aborted is False
        else:
            assert chain_route.aborted is True
            assert chain_route.abort_reason == "blockedbyclient"
        prev_req = chain_route.request


def test_p0_ssrf_allow_private_hosts_false_overrides_allow_private_network_fail_closed() -> None:
    # Direct Python calls: any explicit False must fail-closed
    with pytest.raises(ValueError, match="SSRF|Blocked"):
        verify_url("http://192.168.1.50/admin", allow_private_hosts=False, allow_private_network=True)
    with pytest.raises(ValueError, match="SSRF|Blocked"):
        verify_url("http://192.168.1.50/admin", allow_private_hosts=True, allow_private_network=False)

    # MCP server started with allow_private_network=True, caller explicitly sets allow_private_hosts=False
    srv = ReinwrightMCPServer(allow_private_network=True)
    try:
        resp = srv.call_tool(
            "verify_url",
            {"url": "http://192.168.1.50/admin", "allow_private_hosts": False},
        )
        assert resp["isError"] is True
        assert "SSRF" in resp["content"][0]["text"] or "Blocked" in resp["content"][0]["text"]
    finally:
        srv.close()


class _FakeWebSocketRoute:
    def __init__(self, url: str) -> None:
        self.url = url
        self.closed = False
        self.close_code: int | None = None
        self.close_reason: str | None = None
        self.connected = False

    def close(self, code: int | None = None, reason: str | None = None) -> None:
        self.closed = True
        self.close_code = code
        self.close_reason = reason

    def connect_to_server(self) -> None:
        self.connected = True


class _FakeWSContext:
    def __init__(self) -> None:
        self.routes: list[tuple[str, Any]] = []
        self.ws_routes: list[tuple[str, Any]] = []

    def route(self, pattern: str, handler: Any) -> None:
        self.routes.append((pattern, handler))

    def route_web_socket(self, pattern: str, handler: Any) -> None:
        self.ws_routes.append((pattern, handler))


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://169.254.169.254.localhost/latest/meta-data/",
        "http://100.100.100.200.localhost/",
        "http://metadata.google.internal.localhost/",
    ],
)
def test_ssrf_blocks_metadata_and_link_local_subdomains_of_localhost(blocked_url: str) -> None:
    with pytest.raises(ValueError, match="SSRF|Blocked"):
        _validate_http_url(blocked_url, allow_private_network=False)
    with pytest.raises(ValueError, match="SSRF|Blocked"):
        _validate_http_url(blocked_url, allow_private_network=True)


def test_ssrf_route_guard_hooks_websocket_and_blocks_ssrf_targets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_getaddrinfo(
        host: str, port: Any, *args: Any, **kwargs: Any
    ) -> list[tuple[Any, ...]]:
        if host == "ws-rebind.attacker.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", int(port)))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    ctx = _FakeWSContext()
    driver = type("_Driver", (), {"context": ctx})()
    blocked = _install_ssrf_route_guard(driver, allow_private_network=False)

    assert len(ctx.routes) == 1 and ctx.routes[0][0] == "**/*"
    assert len(ctx.ws_routes) == 1 and ctx.ws_routes[0][0] == "**/*"
    ws_guard = ctx.ws_routes[0][1]

    for bad_ws in (
        "ws://127.0.0.1:6379/",
        "ws://169.254.169.254/latest/meta-data/",
        "ws://ws-rebind.attacker.test/socket",
        "wss://169.254.169.254.localhost/ws",
        "ftp://safe.public.test/file",
    ):
        ws_route = _FakeWebSocketRoute(bad_ws)
        ws_guard(ws_route)
        assert ws_route.closed is True, bad_ws
        assert ws_route.connected is False, bad_ws

    good_ws = _FakeWebSocketRoute("wss://safe.public.test/ws")
    ws_guard(good_ws)
    assert good_ws.closed is False
    assert good_ws.connected is True
    assert len(blocked) == 5

    # With allow_private_network=True, loopback WS is permitted but metadata WS stays blocked
    ctx_priv = _FakeWSContext()
    driver_priv = type("_DriverPriv", (), {"context": ctx_priv})()
    _install_ssrf_route_guard(driver_priv, allow_private_network=True)
    ws_guard_priv = ctx_priv.ws_routes[0][1]

    local_ws = _FakeWebSocketRoute("ws://127.0.0.1:6379/")
    ws_guard_priv(local_ws)
    assert local_ws.connected is True
    assert local_ws.closed is False

    meta_ws = _FakeWebSocketRoute("ws://169.254.169.254/")
    ws_guard_priv(meta_ws)
    assert meta_ws.closed is True
    assert meta_ws.connected is False


@pytest.mark.parametrize("bad_server_addr", [None, {}, {"port": 443}, {"ipAddress": "   "}])
def test_ssrf_route_guard_fails_closed_when_server_addr_missing(
    monkeypatch: pytest.MonkeyPatch,
    bad_server_addr: Any,
) -> None:
    def fake_getaddrinfo(
        host: str, port: Any, *args: Any, **kwargs: Any
    ) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    class _MissingAddrResponse(FakeResponse):
        def server_addr(self) -> Any:
            return bad_server_addr

    page = FakePage()
    driver = FakeDriverWrapper(page)
    blocked = _install_ssrf_route_guard(driver, allow_private_network=False)
    guard = page.routes[0][1]

    route = _FetchableFakeRoute(
        "https://public.example.test/data",
        {"https://public.example.test/data": _MissingAddrResponse(status=200)},
    )
    guard(route)
    assert route.aborted is True
    assert route.abort_reason == "blockedbyclient"
    assert route.fulfilled is None
    assert len(blocked) == 1


def test_ssrf_redirect_normalized_url_hop_cap_and_cross_origin_header_stripping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))],
    )
    page = FakePage()
    driver = FakeDriverWrapper(page)
    blocked = _install_ssrf_route_guard(driver, allow_private_network=False)
    guard = page.routes[0][1]

    # 1. Bare-origin & explicit :443 / uppercase host chains must hit _MAX_REDIRECT_HOPS=10
    for fmt in (
        lambda i: f"https://h{i + 1}.example.com",
        lambda i: f"HTTPS://H{i + 1}.EXAMPLE.COM:443",
    ):
        prev_req: Any = None
        aborted_at: int | None = None
        for idx in range(12):
            cur = f"https://h{idx}.example.com/"
            nxt = fmt(idx)
            route = _FetchableFakeRoute(
                cur,
                {cur: FakeResponse(status=302, headers={"Location": nxt})},
                redirected_from=prev_req,
            )
            guard(route)
            if route.aborted:
                aborted_at = idx
                break
            prev_req = route.request
        assert aborted_at == 10, f"expected abort at hop 10, got {aborted_at}"

    # 2. Bare-origin cross-origin redirect strips Host + sensitive headers and drops POST body
    hdrs = {
        "Host": "origin-a.example.com",
        "Authorization": "Bearer secret-tok",
        "Cookie": "sid=abc",
        "X-API-Key": "k-123",
        "X-Auth-Token": "a-456",
        "X-CSRF-Token": "c-789",
        "Accept": "application/json",
    }
    r1 = _FetchableFakeRoute(
        "https://origin-a.example.com/submit",
        {
            "https://origin-a.example.com/submit": FakeResponse(
                status=302, headers={"Location": "https://origin-b.example.org"}
            )
        },
        method="POST",
    )
    r1.request.headers = dict(hdrs)
    guard(r1)
    assert r1.aborted is False

    r2 = _FetchableFakeRoute(
        "https://origin-b.example.org/",
        {"https://origin-b.example.org/": FakeResponse(status=200, body="ok")},
        method="POST",
        redirected_from=r1.request,
    )
    r2.request.headers = dict(hdrs)
    guard(r2)
    assert r2.aborted is False
    hop2_kw = r2.fetch_calls[0]
    assert hop2_kw["method"] == "GET"
    assert hop2_kw["post_data"] == ""
    hop2_hdrs = {k.lower(): v for k, v in hop2_kw["headers"].items()}
    for secret_hdr in (
        "host",
        "authorization",
        "cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
    ):
        assert secret_hdr not in hop2_hdrs
    assert hop2_hdrs["accept"] == "application/json"

    # 3. Same-origin with uppercase host + default :443 stays same-origin (no header stripping)
    s1 = _FetchableFakeRoute(
        "https://origin-a.example.com/start",
        {
            "https://origin-a.example.com/start": FakeResponse(
                status=302, headers={"Location": "HTTPS://ORIGIN-A.EXAMPLE.COM:443/step2"}
            )
        },
    )
    s1.request.headers = dict(hdrs)
    guard(s1)
    s2 = _FetchableFakeRoute(
        "https://origin-a.example.com/step2",
        {"https://origin-a.example.com/step2": FakeResponse(status=200, body="ok")},
        redirected_from=s1.request,
    )
    s2.request.headers = dict(hdrs)
    guard(s2)
    assert "headers" not in s2.fetch_calls[0]

    # 4. Control-character Location headers (leading/trailing tab/CR/LF or tab-only) fail closed
    for bad_loc in ("\thttps://public.example.com/ok", "\t", "   \r\n", "https://public.example.com/\x0b"):
        r_bad = _FetchableFakeRoute(
            "https://public.example.com/redir",
            {
                "https://public.example.com/redir": FakeResponse(
                    status=302, headers={"Location": bad_loc}
                )
            },
        )
        guard(r_bad)
        assert r_bad.aborted is True, repr(bad_loc)
        assert r_bad.fulfilled is None, repr(bad_loc)

    class _ArrayHeaderResp(FakeResponse):
        def headers_array(self) -> list[dict[str, str]]:
            return [{"name": "Location", "value": "\thttps://public.example.com/ok"}]

    r_arr = _FetchableFakeRoute(
        "https://public.example.com/redir-arr",
        {"https://public.example.com/redir-arr": _ArrayHeaderResp(status=302, headers={})},
    )
    guard(r_arr)
    assert r_arr.aborted is True
    assert r_arr.fulfilled is None
    assert len(blocked) >= 6


class _FakeCDP:
    def __init__(self) -> None:
        self.events: list[tuple[str, Any]] = []
        self.handlers: dict[str, list[Any]] = {}
        self.sent: list[tuple[str, dict[str, Any]]] = []

    def on(self, event: str, handler: Any) -> None:
        self.events.append(("on", event))
        self.handlers.setdefault(event, []).append(handler)

    def send(self, method: str, params: dict[str, Any] | None = None) -> None:
        self.events.append(("send", method))
        self.sent.append((method, dict(params or {})))

    def emit(self, event: str, payload: Any) -> None:
        for fn in list(self.handlers.get(event, ())):
            fn(payload)


class _FakeCDPPage:
    def __init__(self, context: Any) -> None:
        self.context = context


class _FakeCDPContext:
    def __init__(self) -> None:
        self.pages: list[_FakeCDPPage] = []
        self.listeners: dict[str, list[Any]] = {}
        self.sessions: dict[int, _FakeCDP] = {}
        self.routes: list[tuple[str, Any]] = []

    def route(self, pattern: str, handler: Any) -> None:
        self.routes.append((pattern, handler))

    def on(self, event: str, handler: Any) -> None:
        self.listeners.setdefault(event, []).append(handler)

    def new_cdp_session(self, page: Any) -> _FakeCDP:
        cdp = _FakeCDP()
        self.sessions[id(page)] = cdp
        return cdp

    def add_page(self) -> _FakeCDPPage:
        pg = _FakeCDPPage(self)
        self.pages.append(pg)
        for fn in list(self.listeners.get("page", ())):
            fn(pg)
        return pg


def test_cdp_redirect_guard_order_fail_closed_popups_eviction_and_peer_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))
        ],
    )
    ctx = _FakeCDPContext()
    p1 = ctx.add_page()
    p_existing = ctx.add_page()
    driver = type("_Drv", (), {"context": ctx, "page": p1})()

    blocked = _install_ssrf_route_guard(driver, allow_private_network=False)
    # Repeated install must NOT stack duplicate Fetch.enable sessions on already-guarded pages
    _install_ssrf_route_guard(driver, allow_private_network=False)
    assert len(ctx.sessions) == 2
    cdp = ctx.sessions[id(p1)]
    assert id(p_existing) in ctx.sessions

    # 1. cdp.on("Fetch.requestPaused") registered BEFORE cdp.send("Fetch.enable")
    on_idx = next(i for i, (k, v) in enumerate(cdp.events) if k == "on" and v == "Fetch.requestPaused")
    enable_idx = next(i for i, (k, v) in enumerate(cdp.events) if k == "send" and v == "Fetch.enable")
    assert on_idx < enable_idx

    # 1b. Malformed IPv6 URL must fail closed (Fetch.failRequest) without raising/hanging
    cdp.emit("Fetch.requestPaused", {"requestId": "r-bad", "request": {"url": "http://[::1/"}})
    assert cdp.sent[-1] == ("Fetch.failRequest", {"requestId": "r-bad", "errorReason": "BlockedByClient"})

    # 2. Popup emitted via context.on("page") gets CDP guard automatically
    popup = ctx.add_page()
    assert id(popup) in ctx.sessions

    # 3. 300 subresources between each hop must NOT evict redirect_chains or skip header strip
    prev_id: str | None = None
    sub_seq = 0
    blocked_hop: int | None = None
    for hop in range(15):
        for _ in range(300):
            sub_seq += 1
            cdp.emit(
                "Fetch.requestPaused",
                {"requestId": f"sub-{sub_seq}", "request": {"url": f"https://cdn.example.com/{sub_seq}.js"}},
            )
        rid = f"hop-{hop}"
        url = f"https://origin-{hop}.example.org/"
        cdp.sent.clear()
        cdp.emit(
            "Fetch.requestPaused",
            {
                "requestId": rid,
                "redirectedRequestId": prev_id,
                "request": {
                    "url": url,
                    "headers": {
                        "Host": "origin-0.example.org",
                        "Authorization": "Bearer secret",
                        "X-API-Key": "secret-k",
                        "Accept": "text/html",
                    },
                },
            },
        )
        method, params = cdp.sent[-1]
        if hop <= 10:
            assert method == "Fetch.continueRequest"
            if hop > 0:
                hdr_names = {h["name"].lower() for h in params.get("headers", [])}
                assert "authorization" not in hdr_names
                assert "x-api-key" not in hdr_names
                assert "host" not in hdr_names
                assert "accept" in hdr_names
        else:
            assert method == "Fetch.failRequest"
            blocked_hop = hop
            break
        prev_id = rid
    assert blocked_hop == 11

    # 3b. Evicted initial_origins (> 2048 subresources) fails closed by stripping headers
    cdp.emit(
        "Fetch.requestPaused",
        {"requestId": "evict-0", "request": {"url": "https://a.example.org/start"}},
    )
    for idx in range(2100):
        cdp.emit(
            "Fetch.requestPaused",
            {"requestId": f"flood-{idx}", "request": {"url": f"https://cdn.example.com/a{idx}.js"}},
        )
    cdp.sent.clear()
    cdp.emit(
        "Fetch.requestPaused",
        {
            "requestId": "evict-1",
            "redirectedRequestId": "evict-0",
            "request": {
                "url": "https://a.example.org/next",
                "headers": {"Authorization": "Bearer tok", "Accept": "*/*"},
            },
        },
    )
    method, params = cdp.sent[-1]
    assert method == "Fetch.continueRequest"
    assert {h["name"].lower() for h in params.get("headers", [])} == {"accept"}

    # 4. Network.responseReceived & requestWillBeSent(redirectResponse) block metadata peer IP
    cdp.sent.clear()
    cdp.emit(
        "Network.responseReceived",
        {"response": {"url": "https://rebind.example.org/", "remoteIPAddress": "169.254.169.254"}},
    )
    assert ("Page.stopLoading", {}) in cdp.sent
    assert any("rebind.example.org" in u for u in blocked)

    cdp.sent.clear()
    cdp.emit(
        "Network.requestWillBeSent",
        {"redirectResponse": {"url": "https://hop-rebind.example.org/", "remoteIPAddress": "169.254.169.254"}},
    )
    assert ("Page.stopLoading", {}) in cdp.sent
    assert any("hop-rebind.example.org" in u for u in blocked)

    # Empty remoteIPAddress (e.g. route.fulfill/data URI) and public IP do NOT trigger stopLoading
    cdp.sent.clear()
    cdp.emit("Network.responseReceived", {"response": {"url": "https://ok.example.org/", "remoteIPAddress": ""}})
    cdp.emit(
        "Network.responseReceived",
        {"response": {"url": "https://ok.example.org/", "remoteIPAddress": "93.184.216.34"}},
    )
    assert ("Page.stopLoading", {}) not in cdp.sent


def test_cdp_invalid_port_and_guard_route_pre_fetch_hop_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from reinwright.harness.mcp.ssrf import _MAX_REDIRECT_HOPS

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port)))
        ],
    )
    ctx = _FakeCDPContext()
    p1 = ctx.add_page()
    driver = type("_Drv", (), {"context": ctx, "page": p1})()
    blocked = _install_ssrf_route_guard(driver, allow_private_network=False)
    cdp = ctx.sessions[id(p1)]

    # (a) Invalid port in CDP _on_paused emits Fetch.failRequest instead of continueRequest
    for idx, bad_url in enumerate(("http://example.com:99999/foo", "http://example.com:abc/foo")):
        cdp.sent.clear()
        cdp.emit("Fetch.requestPaused", {"requestId": f"bad-port-{idx}", "request": {"url": bad_url}})
        assert cdp.sent[-1] == (
            "Fetch.failRequest",
            {"requestId": f"bad-port-{idx}", "errorReason": "BlockedByClient"},
        )
        assert any(bad_url in entry for entry in blocked)

    # (b) _guard_route fails closed BEFORE fetch() when hop > _MAX_REDIRECT_HOPS (even on 200)
    http_guard = ctx.routes[0][1]
    node: Any = None
    for idx in range(_MAX_REDIRECT_HOPS + 1):
        node = type("_ReqNode", (), {"url": f"https://hop-{idx}.example.org/", "redirected_from": node})()
    route_too_many = _FetchableFakeRoute(
        "https://final.example.org/ok",
        {"https://final.example.org/ok": FakeResponse(status=200)},
        redirected_from=node,
    )
    http_guard(route_too_many)
    assert route_too_many.fetch_calls == []
    assert route_too_many.aborted is True

    # (c) _guard_route fails closed BEFORE fetch() when redirected_from.url is malformed
    bad_prev = type("_ReqNode", (), {"url": "http://example.com:99999/", "redirected_from": None})()
    route_bad_prev = _FetchableFakeRoute(
        "https://final.example.org/ok",
        {"https://final.example.org/ok": FakeResponse(status=200)},
        redirected_from=bad_prev,
    )
    http_guard(route_bad_prev)
    assert route_bad_prev.fetch_calls == []
    assert route_bad_prev.aborted is True
