"""100% offline tests for `reinwright_mobile.network_proxy` (HTTP proxy + optional mitmproxy)."""

from __future__ import annotations

import ast
import importlib
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from reinwright_mobile.network_proxy import (
    MitmproxyNetworkAddon,
    MobileNetworkProxy,
    build_mobile_network_record,
    create_mitmproxy_addon,
    require_mitmproxy,
    start_mitmproxy_hint,
)

from reinwright import AssertionHarness, HTMLReportSink, JUnitXMLSink, SARIFSink
from reinwright.exceptions import InvariantViolationError
from reinwright.reporter.html_report import render_html_report
from reinwright.reporter.sarif import render_sarif_report
from reinwright.reporter.summary import save_evidence
from reinwright.types import NetworkRecord

# ---------------------------------------------------------------------------
# Local in-process test upstream server (100% offline loopback)
# ---------------------------------------------------------------------------


class _LocalUpstreamServer:
    """Ephemeral local HTTP server simulating a mobile backend API."""

    def __init__(self) -> None:
        self.received_requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> _LocalUpstreamServer:
        owner = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return None

            def _read_body(self) -> bytes:
                raw_len = self.headers.get("Content-Length")
                if raw_len:
                    return self.rfile.read(int(raw_len))
                return b""

            def _send(
                self,
                status: int,
                body: bytes,
                *,
                content_type: str = "application/json",
                extra_headers: list[tuple[str, str]] | None = None,
            ) -> None:
                self.send_response(status)
                if content_type:
                    self.send_header("Content-Type", content_type)
                for k, v in extra_headers or ():
                    self.send_header(k, v)
                if status not in (204, 304):
                    self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD" and status not in (204, 304) and body:
                    self.wfile.write(body)

            def _dispatch(self) -> None:
                self.close_connection = True
                raw_body = self._read_body()
                with owner._lock:
                    owner.received_requests.append(
                        {
                            "method": self.command,
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "body": raw_body,
                        }
                    )

                path_only = self.path.split("?", 1)[0]

                if path_only in ("/api/orders", "/v2/orders") and self.command == "POST":
                    payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                    resp = {"order_id": "ord-1001", "status": "created", "sku": payload.get("sku")}
                    self._send(
                        201,
                        json.dumps(resp).encode("utf-8"),
                        extra_headers=[
                            ("Set-Cookie", "sid=secret_cookie_abc; Path=/; HttpOnly"),
                            ("Set-Cookie", "prefs=dark; Path=/"),
                            ("X-Upstream-Trace", "trace-42"),
                        ],
                    )
                    return

                if path_only == "/api/orders/drift" and self.command == "POST":
                    # Drifted response: order_id is int instead of str, missing required 'status'
                    self._send(201, json.dumps({"order_id": 99999}).encode("utf-8"))
                    return

                if path_only == "/api/crash":
                    self._send(500, json.dumps({"error": "database exploded"}).encode("utf-8"))
                    return

                if path_only == "/api/leak":
                    leaked = {
                        "message": "oops Bearer leaked_bearer_token_99887766",
                        "debug_key": "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456",
                        "api_key": "raw_api_key_secret_777",
                    }
                    self._send(200, json.dumps(leaked).encode("utf-8"))
                    return

                if path_only == "/api/graphql" and self.command == "POST":
                    self._send(200, json.dumps({"data": {"viewer": {"id": "u-1"}}}).encode("utf-8"))
                    return

                if path_only == "/api/large":
                    big = ("A" * 2048).encode("utf-8")
                    self._send(200, big, content_type="text/plain; charset=utf-8")
                    return

                if path_only == "/api/no-content":
                    self._send(204, b"", content_type="")
                    return

                if path_only == "/api/echo":
                    resp = {
                        "method": self.command,
                        "path": self.path,
                        "received_headers": {k.lower(): v for k, v in self.headers.items()},
                        "body_text": raw_body.decode("utf-8", errors="replace"),
                    }
                    self._send(200, json.dumps(resp).encode("utf-8"))
                    return

                self._send(200, json.dumps({"ok": True, "path": self.path}).encode("utf-8"))

            def do_GET(self) -> None:
                self._dispatch()

            def do_POST(self) -> None:
                self._dispatch()

            def do_PUT(self) -> None:
                self._dispatch()

            def do_PATCH(self) -> None:
                self._dispatch()

            def do_DELETE(self) -> None:
                self._dispatch()

            def do_HEAD(self) -> None:
                self._dispatch()

            def do_OPTIONS(self) -> None:
                self._dispatch()

        class _ReuseThreadingServer(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = _ReuseThreadingServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
            finally:
                self._server.server_close()
            self._server = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> _LocalUpstreamServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# 1. Reverse Proxy & Forward HTTP Proxy Modes
# ---------------------------------------------------------------------------


def test_reverse_proxy_real_local_server_methods_headers_and_urls() -> None:
    harness = AssertionHarness(test_name="test_reverse_proxy_orders")
    harness.expect_network(
        "/api/orders",
        method="POST",
        status=201,
        request_validator=lambda body: isinstance(body, dict) and body.get("sku") == "SKU-42",
        response_validator=lambda body: isinstance(body, dict) and body.get("order_id") == "ord-1001",
    )

    with (
        _LocalUpstreamServer() as upstream,
        MobileNetworkProxy(harness=harness, target_base_url=upstream.base_url) as proxy,
    ):
        assert proxy.is_running is True
        assert proxy.host == "127.0.0.1"
        assert proxy.port > 0
        assert proxy.proxy_url == f"http://127.0.0.1:{proxy.port}"
        assert proxy.android_emulator_url == f"http://10.0.2.2:{proxy.port}"

        with httpx.Client(trust_env=False) as client:
            r_post = client.post(
                f"{proxy.proxy_url}/api/orders?region=us",
                headers={
                    "Authorization": "Bearer secret_jwt_token_123456",
                    "X-Client-Platform": "android",
                    "Proxy-Connection": "keep-alive",
                    "Keep-Alive": "timeout=5",
                },
                json={"sku": "SKU-42", "qty": 2},
            )
            assert r_post.status_code == 201
            assert r_post.json()["order_id"] == "ord-1001"
            assert r_post.headers.get("X-Upstream-Trace") == "trace-42"
            assert len(r_post.headers.get_list("set-cookie")) == 2

            # Verify hop-by-hop headers stripped and custom header preserved on upstream
            upstream_req = upstream.received_requests[0]
            assert upstream_req["headers"]["x-client-platform"] == "android"
            assert "proxy-connection" not in upstream_req["headers"]
            assert "keep-alive" not in upstream_req["headers"]
            assert upstream_req["headers"]["host"] == f"127.0.0.1:{upstream.port}"

            # Exercise HEAD & 204 No Content
            r_head = client.head(f"{proxy.proxy_url}/api/echo")
            assert r_head.status_code == 200
            assert r_head.content == b""

            r_204 = client.delete(f"{proxy.proxy_url}/api/no-content")
            assert r_204.status_code == 204
            assert r_204.content == b""

        # Snapshot copy safety
        recs = proxy.records
        assert len(recs) == 3
        recs.clear()
        assert len(proxy.records) == 3
        assert proxy.records[0].source == "mobile_proxy"
        req_headers_ci = {k.lower(): v for k, v in proxy.records[0].request_headers.items()}
        resp_headers_ci = {k.lower(): v for k, v in proxy.records[0].response_headers.items()}
        assert req_headers_ci["authorization"] == "[REDACTED]"
        assert resp_headers_ci["set-cookie"] == "[REDACTED]"

    assert proxy.is_running is False
    report = harness.verify()
    assert report.passed is True


def test_reverse_proxy_preserves_target_base_url_path_prefix() -> None:
    with (
        _LocalUpstreamServer() as upstream,
        MobileNetworkProxy(target_base_url=f"{upstream.base_url}/v2") as proxy,
    ):
        with httpx.Client(trust_env=False) as client:
            resp = client.post(f"{proxy.proxy_url}/orders?source=ios", json={"sku": "IOS-1"})
        assert resp.status_code == 201
        assert resp.json()["sku"] == "IOS-1"
        assert proxy.records[0].url == f"{upstream.base_url}/v2/orders?source=ios"


def test_forward_http_proxy_mode_with_real_server_and_mock_transport() -> None:
    harness = AssertionHarness(test_name="test_forward_proxy")
    harness.expect_network("/api/orders", method="POST", status=201)

    # 1. Against real local upstream via httpx forward proxy
    with (
        _LocalUpstreamServer() as upstream,
        MobileNetworkProxy(harness=harness, target_base_url=None) as proxy,
    ):
        with httpx.Client(proxy=proxy.proxy_url, trust_env=False) as client:
            resp = client.post(
                f"{upstream.base_url}/api/orders",
                json={"sku": "FWD-1", "qty": 1},
            )
            assert resp.status_code == 201
            assert resp.json()["order_id"] == "ord-1001"
        assert len(proxy.records) == 1
        assert proxy.records[0].url == f"{upstream.base_url}/api/orders"
        assert proxy.records[0].source == "mobile_proxy"

    assert harness.verify().passed is True

    # 2. Against external domain using offline httpx.MockTransport
    def _mock_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            json={
                "host": req.url.host,
                "path": req.url.path,
                "query": req.url.query.decode("ascii"),
            },
        )

    mock_harness = AssertionHarness(test_name="test_forward_mock_transport")
    mock_harness.expect_network("api.example.com/v1/orders", method="GET", status=200)
    with MobileNetworkProxy(
        harness=mock_harness,
        upstream_transport=httpx.MockTransport(_mock_handler),
    ) as proxy:
        with httpx.Client(proxy=proxy.proxy_url, trust_env=False) as client:
            resp = client.get("http://api.example.com/v1/orders?page=2")
            assert resp.status_code == 200
            assert resp.json() == {"host": "api.example.com", "path": "/v1/orders", "query": "page=2"}

        # Relative direct request to forward proxy (Host == proxy itself) returns 400 cleanly
        with httpx.Client(trust_env=False) as direct:
            bad = direct.get(f"{proxy.proxy_url}/relative-only")
            assert bad.status_code == 400

    assert mock_harness.verify().passed is True


# ---------------------------------------------------------------------------
# 2. End-to-End Zero-Trust Invariants (`no_5xx`, `no_secret_leaks`, OpenAPI)
# ---------------------------------------------------------------------------


def test_no_5xx_fails_when_mobile_app_receives_http_500_through_proxy() -> None:
    harness = AssertionHarness(test_name="test_mobile_proxy_500")
    harness.invariants(no_5xx=True)

    with (
        _LocalUpstreamServer() as upstream,
        MobileNetworkProxy(harness=harness, target_base_url=upstream.base_url) as proxy,
    ):
        with httpx.Client(trust_env=False) as client:
            resp = client.get(f"{proxy.proxy_url}/api/crash")
        assert resp.status_code == 500
        assert len(proxy.records) == 1
        assert proxy.records[0].status == 500

    with pytest.raises(InvariantViolationError) as exc_info:
        harness.verify()
    assert "no_5xx" in {v.rule for v in exc_info.value.violations}


def test_no_secret_leaks_fails_and_zero_raw_secrets_serialize_to_artifacts(tmp_path: Path) -> None:
    openai_secret = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"
    bearer_secret = "leaked_bearer_token_99887766"
    query_secret = "query_secret_api_key_554433"
    req_bearer = "outbound_req_bearer_99001122"
    req_password = "MyTopSecretPassword99!"

    harness = AssertionHarness(test_name="test_mobile_proxy_secret_leak")
    harness.invariants(no_secret_leaks=True)

    with (
        _LocalUpstreamServer() as upstream,
        MobileNetworkProxy(harness=harness, target_base_url=upstream.base_url) as proxy,
    ):
        with httpx.Client(trust_env=False) as client:
            resp = client.post(
                f"{proxy.proxy_url}/api/leak?api_key={query_secret}",
                headers={
                    "Authorization": f"Bearer {req_bearer}",
                    "Cookie": "session=raw_session_cookie_12345",
                },
                json={"password": req_password, "note": "checkout"},
            )
            assert resp.status_code == 200

        # Serialized NetworkRecord MUST contain zero raw secrets
        assert len(proxy.records) == 1
        rec = proxy.records[0]
        rec_json = rec.model_dump_json()
        for raw in (
            openai_secret,
            bearer_secret,
            query_secret,
            req_bearer,
            req_password,
            "raw_session_cookie_12345",
            "raw_api_key_secret_777",
        ):
            assert raw not in rec_json

        # In-memory unredacted snapshot still retains real payloads for deterministic oracles
        raw_rec = rec.unredacted_record()
        assert query_secret in raw_rec.url
        raw_req_headers_ci = {k.lower(): v for k, v in raw_rec.request_headers.items()}
        assert raw_req_headers_ci["authorization"] == f"Bearer {req_bearer}"
        assert raw_rec.response_body["debug_key"] == openai_secret

    # Deterministic Zero-Trust `no_secret_leaks` invariant MUST FAIL
    report = harness.evaluate()
    assert report.passed is False
    assert "no_secret_leaks" in {v.rule for v in report.invariant_violations}

    # Verify ZERO raw secrets leak into evidence.json, HTML5, SARIF 2.1.0, or JUnit XML
    ev = harness.build_evidence(metadata={"platform": "android"}, report=report)
    ev_path = save_evidence([ev], tmp_path / "evidence.json")
    html_path = HTMLReportSink().write([ev], tmp_path / "report.html")
    sarif_path = SARIFSink().write([ev], tmp_path / "report.sarif")
    junit_path = JUnitXMLSink().write([ev], tmp_path / "junit.xml")

    artifact_blobs = [
        ev_path.read_text(encoding="utf-8"),
        html_path.read_text(encoding="utf-8"),
        sarif_path.read_text(encoding="utf-8"),
        junit_path.read_text(encoding="utf-8"),
        render_html_report([ev]),
        json.dumps(render_sarif_report([ev])),
    ]
    for blob in artifact_blobs:
        for raw in (
            openai_secret,
            bearer_secret,
            query_secret,
            req_bearer,
            req_password,
            "raw_session_cookie_12345",
            "raw_api_key_secret_777",
        ):
            assert raw not in blob


def test_openapi_validator_validates_and_catches_drift_through_proxy() -> None:
    pytest.importorskip("jsonschema")
    pytest.importorskip("yaml")

    openapi_spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Mobile Orders API", "version": "1.0.0"},
        "paths": {
            "/api/orders": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["sku", "qty"],
                                    "properties": {
                                        "sku": {"type": "string"},
                                        "qty": {"type": "integer"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["order_id", "status"],
                                        "properties": {
                                            "order_id": {"type": "string"},
                                            "status": {"type": "string"},
                                        },
                                    }
                                }
                            },
                        }
                    },
                }
            },
            "/api/orders/drift": {
                "post": {
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["order_id", "status"],
                                        "properties": {
                                            "order_id": {"type": "string"},
                                            "status": {"type": "string"},
                                        },
                                    }
                                }
                            },
                        }
                    },
                }
            },
        },
    }

    with _LocalUpstreamServer() as upstream:
        # 1. Valid conforming traffic passes
        ok_harness = AssertionHarness(test_name="test_openapi_ok")
        ok_harness.expect_openapi_conformance(openapi_spec)
        with (
            MobileNetworkProxy(harness=ok_harness, target_base_url=upstream.base_url) as proxy,
            httpx.Client(trust_env=False) as client,
        ):
            r = client.post(f"{proxy.proxy_url}/api/orders", json={"sku": "BOOK-1", "qty": 3})
            assert r.status_code == 201
        ok_report = ok_harness.verify()
        assert ok_report.passed is True
        assert ok_report.contract_violations == []

        # 2. Contract drift caught deterministically
        drift_harness = AssertionHarness(test_name="test_openapi_drift")
        drift_harness.expect_openapi_conformance(openapi_spec)
        with (
            MobileNetworkProxy(harness=drift_harness, target_base_url=upstream.base_url) as proxy,
            httpx.Client(trust_env=False) as client,
        ):
            r = client.post(f"{proxy.proxy_url}/api/orders/drift", json={"sku": "BOOK-1"})
            assert r.status_code == 201
        drift_report = drift_harness.evaluate()
        assert drift_report.passed is False
        assert len(drift_report.contract_violations) >= 1


def test_graphql_operation_detection_through_proxy_and_helper() -> None:
    with (
        _LocalUpstreamServer() as upstream,
        MobileNetworkProxy(target_base_url=upstream.base_url) as proxy,
    ):
        with httpx.Client(trust_env=False) as client:
            client.post(
                f"{proxy.proxy_url}/api/graphql",
                json={"operationName": "GetViewer", "query": "query GetViewer { viewer { id } }"},
            )
            client.post(
                f"{proxy.proxy_url}/api/graphql",
                json={"query": "mutation CreateOrder { createOrder { id } }"},
            )
            client.post(
                f"{proxy.proxy_url}/api/graphql",
                json={"query": "{ viewer { id } }"},
            )
        assert [r.graphql_operation for r in proxy.records] == [
            "GetViewer",
            "CreateOrder",
            "query",
        ]


# ---------------------------------------------------------------------------
# 3. Host Filters, Body Truncation, Upstream Failures, CONNECT, Chunked, Shutdown
# ---------------------------------------------------------------------------


def test_include_and_exclude_hosts_filters_still_proxy_traffic() -> None:
    def _mock_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"host": req.url.host})

    with MobileNetworkProxy(
        upstream_transport=httpx.MockTransport(_mock_handler),
        include_hosts=["*.EXAMPLE.COM"],
        exclude_hosts=["analytics.example.com"],
    ) as proxy:
        with httpx.Client(proxy=proxy.proxy_url, trust_env=False) as client:
            r_api = client.get("http://api.example.com/v1/items")
            r_analytics = client.get("http://analytics.example.com/track")
            r_other = client.get("http://cdn.other.net/logo.png")

        # All three requests are transparently proxied to the mobile app
        assert r_api.status_code == 200
        assert r_analytics.status_code == 200
        assert r_other.status_code == 200

        # Only api.example.com is recorded
        assert len(proxy.records) == 1
        assert proxy.records[0].url == "http://api.example.com/v1/items"


def test_max_body_bytes_truncates_recorded_body_without_corrupting_client_response() -> None:
    with (
        _LocalUpstreamServer() as upstream,
        MobileNetworkProxy(target_base_url=upstream.base_url, max_body_bytes=64) as proxy,
    ):
        with httpx.Client(trust_env=False) as client:
            resp = client.get(f"{proxy.proxy_url}/api/large")
        assert resp.status_code == 200
        # Client still receives full 2048-byte response
        assert len(resp.text) == 2048
        # Recorded NetworkRecord body is truncated to 64 bytes
        assert isinstance(proxy.records[0].response_body, str)
        assert len(proxy.records[0].response_body) == 64


def test_upstream_failure_returns_502_records_failed_and_triggers_invariant() -> None:
    def _failing_handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out talking to api_key=secret_timeout_999")

    harness = AssertionHarness(test_name="test_upstream_502")
    harness.invariants(max_failed_requests=0)

    with MobileNetworkProxy(
        harness=harness,
        target_base_url="https://unreachable.example.test",
        upstream_transport=httpx.MockTransport(_failing_handler),
    ) as proxy:
        with httpx.Client(trust_env=False) as client:
            resp = client.get(f"{proxy.proxy_url}/api/ping")

        assert resp.status_code == 502
        body = resp.json()
        assert "Upstream request failed" in body["error"]
        assert "secret_timeout_999" not in json.dumps(body)

        assert len(proxy.records) == 1
        rec = proxy.records[0]
        assert rec.failed is True
        assert rec.status is None
        assert rec.failure_text is not None
        assert "ConnectTimeout" in rec.failure_text
        assert "secret_timeout_999" not in rec.failure_text

    report = harness.evaluate()
    assert report.passed is False
    assert "max_failed_requests" in {v.rule for v in report.invariant_violations}


def test_connect_method_returns_clear_501_with_mitmproxy_and_reverse_proxy_guidance() -> None:
    with MobileNetworkProxy() as proxy:
        with socket.create_connection((proxy.host, proxy.port), timeout=5.0) as sock:
            sock.sendall(
                b"CONNECT api.example.com:443 HTTP/1.1\r\n"
                b"Host: api.example.com:443\r\n"
                b"\r\n"
            )
            raw_resp = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw_resp += chunk

        header_blob, _, body_blob = raw_resp.partition(b"\r\n\r\n")
        assert header_blob.startswith(b"HTTP/1.1 501 ")
        payload = json.loads(body_blob.decode("utf-8"))
        assert "reinwright-mobile[https]" in payload["hint"]
        assert "target_base_url" in payload["hint"]


def test_chunked_request_body_is_forwarded_and_recorded() -> None:
    with (
        _LocalUpstreamServer() as upstream,
        MobileNetworkProxy(target_base_url=upstream.base_url) as proxy,
    ):
        body_json = b'{"sku":"CHUNK-1","qty":1}'
        chunk_hex = f"{len(body_json):x}".encode("ascii")
        raw_request = (
            b"POST /api/orders HTTP/1.1\r\n"
            + f"Host: {proxy.host}:{proxy.port}\r\n".encode("ascii")
            + b"Content-Type: application/json\r\n"
            + b"Transfer-Encoding: chunked\r\n"
            + b"Connection: close\r\n"
            + b"\r\n"
            + chunk_hex
            + b"\r\n"
            + body_json
            + b"\r\n0\r\n\r\n"
        )
        with socket.create_connection((proxy.host, proxy.port), timeout=5.0) as sock:
            sock.sendall(raw_request)
            resp = b""
            while True:
                part = sock.recv(4096)
                if not part:
                    break
                resp += part

        assert resp.startswith(b"HTTP/1.1 201 ")
        assert len(proxy.records) == 1
        assert proxy.records[0].request_body == {"sku": "CHUNK-1", "qty": 1}


def test_attach_harness_on_record_and_clean_shutdown_zero_leaked_threads_or_sockets() -> None:
    seen: list[NetworkRecord] = []
    harness = AssertionHarness(test_name="test_late_attach")

    proxy = MobileNetworkProxy(
        target_base_url="https://api.example.com",
        upstream_transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True})),
        on_record=seen.append,
    )
    with pytest.raises(TypeError, match="record_network"):
        proxy.attach_harness(object())

    proxy.attach_harness(harness)
    with proxy:
        bound_port = proxy.port
        assert proxy.is_running is True
        # Idempotent start()
        assert proxy.start() is proxy
        with httpx.Client(trust_env=False) as client:
            assert client.get(f"{proxy.proxy_url}/health").status_code == 200

    # After exiting context manager: stopped, thread dead, socket closed
    assert proxy.is_running is False
    # Idempotent stop()
    proxy.stop()

    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        leaked = [
            t
            for t in threading.enumerate()
            if t.name == f"reinwright-mobile-proxy-{bound_port}" and t.is_alive()
        ]
        if not leaked:
            break
        time.sleep(0.02)
    assert leaked == []

    with pytest.raises(OSError), socket.create_connection(("127.0.0.1", bound_port), timeout=0.5):
        pass

    assert len(seen) == 1
    assert len(harness.network_records) == 1


# ---------------------------------------------------------------------------
# 4. Optional HTTPS MITM (`MitmproxyNetworkAddon`, `require_mitmproxy`)
# ---------------------------------------------------------------------------


def test_mitmproxy_addon_duck_typed_https_flows_and_redaction() -> None:
    harness = AssertionHarness(test_name="test_mitm_addon")
    harness.invariants(no_5xx=True, no_secret_leaks=True, max_failed_requests=0)
    harness.expect_network("/v1/checkout", method="POST", status=201)

    captured_cb: list[NetworkRecord] = []
    addon = create_mitmproxy_addon(
        harness=harness,
        on_record=captured_cb.append,
        include_hosts=["*.shop.example.com"],
        exclude_hosts=["metrics.shop.example.com"],
    )
    assert isinstance(addon, MitmproxyNetworkAddon)

    # 1. Filtered-out host returns None and does not record
    ignored_flow = SimpleNamespace(
        request=SimpleNamespace(
            method="POST",
            url="https://metrics.shop.example.com/events",
            headers={"Content-Type": "application/json"},
            content=b'{"event":"tap"}',
            timestamp_start=100.0,
        ),
        response=SimpleNamespace(
            status_code=200,
            headers={"Content-Type": "application/json"},
            content=b"{}",
            timestamp_end=100.05,
        ),
    )
    assert addon.response(ignored_flow) is None

    # 2. Valid HTTPS POST with Authorization & response secret leak
    secret_key = "sk-proj-MitmSecretKey1234567890abcdef"
    ok_flow = SimpleNamespace(
        request=SimpleNamespace(
            method="POST",
            pretty_url="https://api.shop.example.com/v1/checkout?token=query_tok_888",
            headers={
                "Authorization": "Bearer mitm_bearer_secret_444",
                "Content-Type": "application/json",
            },
            content=b'{"item":"shoes","password":"raw_pw_value"}',
            timestamp_start=10.0,
        ),
        response=SimpleNamespace(
            status_code=201,
            headers={"Content-Type": "application/json", "Set-Cookie": "sid=cookie_raw_555"},
            content=json.dumps({"order_id": "m-1", "leaked": secret_key}).encode("utf-8"),
            timestamp_end=10.125,
        ),
    )
    rec = addon.response(ok_flow)
    assert rec is not None
    assert rec.status == 201
    assert rec.duration_ms == pytest.approx(125.0, abs=1.0)
    assert rec.source == "mobile_proxy"

    # Serialized JSON has zero raw secrets
    dumped = rec.model_dump_json()
    for secret in (secret_key, "query_tok_888", "mitm_bearer_secret_444", "raw_pw_value", "cookie_raw_555"):
        assert secret not in dumped

    # 3. 500 error flow
    err500_flow = SimpleNamespace(
        request=SimpleNamespace(
            method="GET",
            url="https://api.shop.example.com/v1/boom",
            headers={},
            content=b"",
            timestamp_start=20.0,
        ),
        response=SimpleNamespace(
            status_code=500,
            headers={"Content-Type": "application/json"},
            content=b'{"error":"boom"}',
            timestamp_end=20.05,
        ),
    )
    assert addon.response(err500_flow) is not None

    # 4. Transport error flow
    net_err_flow = SimpleNamespace(
        request=SimpleNamespace(
            method="GET",
            url="https://api.shop.example.com/v1/reset",
            headers={},
            content=b"",
            timestamp_start=30.0,
        ),
        error=SimpleNamespace(msg="TLS handshake failed api_key=tls_secret_777", timestamp=30.2),
    )
    failed_rec = addon.error(net_err_flow)
    assert failed_rec is not None
    assert failed_rec.failed is True
    assert failed_rec.status is None
    assert "tls_secret_777" not in (failed_rec.failure_text or "")

    assert len(addon.records) == 3
    assert len(captured_cb) == 3

    report = harness.evaluate()
    assert report.passed is False
    violated_rules = {v.rule for v in report.invariant_violations}
    assert {"no_5xx", "no_secret_leaks", "max_failed_requests"} <= violated_rules
    assert all(r.passed for r in report.network_results)


def test_require_mitmproxy_and_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = importlib.import_module

    def _missing_mitm(name: str, package: str | None = None) -> Any:
        if name == "mitmproxy":
            raise ModuleNotFoundError("No module named 'mitmproxy'")
        return real_import(name, package)

    monkeypatch.setattr(importlib, "import_module", _missing_mitm)

    with pytest.raises(
        ImportError,
        match=r'Install optional HTTPS MITM support with: pip install "reinwright-mobile\[https\]"',
    ):
        require_mitmproxy()

    with pytest.raises(ImportError, match="reinwright-mobile\\[https\\]"):
        create_mitmproxy_addon(verify_installed=True)

    hint = start_mitmproxy_hint(host="127.0.0.1", port=8888, addon_script="addon.py")
    assert 'pip install "reinwright-mobile[https]"' in hint
    assert "mitmdump --listen-host 127.0.0.1 --listen-port 8888 -s addon.py" in hint
    assert "10.0.2.2:8888" in hint


def test_build_mobile_network_record_validation_and_zero_private_imports() -> None:
    with pytest.raises(ValueError, match="max_body_bytes"):
        build_mobile_network_record(method="GET", url="http://example.com", max_body_bytes=-1)

    with pytest.raises(ValueError, match="target_base_url"):
        MobileNetworkProxy(target_base_url="ftp://invalid.example.com")

    # Verify network_proxy.py has ZERO top-level mitmproxy import and ZERO private reinwright imports
    src_path = (
        Path(__file__).resolve().parent.parent / "src" / "reinwright_mobile" / "network_proxy.py"
    )
    tree = ast.parse(src_path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("mitmproxy")
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("mitmproxy")
            assert not node.module.startswith("reinwright.core")
            assert not node.module.startswith("reinwright.harness")
            if node.module == "reinwright" or node.module.startswith("reinwright."):
                for alias in node.names:
                    assert not alias.name.startswith("_")
