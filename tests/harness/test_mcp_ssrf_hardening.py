"""Regression tests for MCP SSRF DNS rebinding and Playwright route/redirect guard."""

from __future__ import annotations

from typing import Any

import pytest

from tests.fakes import FakeDriverWrapper, FakePage, FakeRoute


def test_p1_mcp_ssrf_blocks_dns_rebinding_and_wildcard_metadata_domains(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket

    from reinwright.harness.mcp_server import _validate_http_url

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

    # Localhost and safe public IPs remain allowed
    assert _validate_http_url("http://localhost:3000/app") == "http://localhost:3000/app"
    assert _validate_http_url("http://127.0.0.1:8080/health") == "http://127.0.0.1:8080/health"
    assert _validate_http_url("http://[::1]:8080/health") == "http://[::1]:8080/health"
    assert _validate_http_url("https://safe.public.test/home") == "https://safe.public.test/home"


def test_p1_mcp_ssrf_playwright_route_guard_blocks_redirects_and_subrequests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket

    from reinwright.harness.mcp_server import _install_ssrf_route_guard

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

    # 4. Safe public URL and localhost are allowed through
    r_ok = FakeRoute("https://safe.example.test/api/data")
    guard(r_ok)
    assert r_ok.continued is True
    assert r_ok.aborted is False

    r_local = FakeRoute("http://127.0.0.1:8000/app.js")
    guard(r_local)
    assert r_local.continued is True
    assert r_local.aborted is False
    assert len(blocked_log) == 3
