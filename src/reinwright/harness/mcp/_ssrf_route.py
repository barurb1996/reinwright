"""Playwright HTTP/WebSocket + CDP redirect SSRF route-guard helpers for MCP."""

from __future__ import annotations

import contextlib
from collections.abc import Mapping
from typing import Any
from urllib.parse import urljoin, urlparse, urlsplit, urlunsplit

from reinwright.harness.mcp.ssrf import (
    _DEFAULT_SCHEME_PORTS,
    _HTTP_SCHEMES,
    _MAX_REDIRECT_HOPS,
    _REDIRECT_STATUSES,
    _has_forbidden_url_chars,
    _is_blocked_ssrf_ip,
    _parse_ip_address,
    _redact_text,
    _stderr_log,
    _validate_http_url,
    _validate_ws_url,
)
from reinwright.redaction import is_sensitive_header_name


def _abort_route(route: Any, reason: str = "blockedbyclient") -> None:
    if callable(abort_fn := getattr(route, "abort", None)):
        try:
            abort_fn(reason)
        except TypeError:
            abort_fn()


def _close_ws_route(ws_route: Any) -> None:
    if callable(close_fn := getattr(ws_route, "close", None)):
        try:
            close_fn(code=1008, reason="SSRF blocked")
        except TypeError:
            close_fn()
        return
    _abort_route(ws_route)


def _extract_location_header(response: Any) -> str | None:
    """Return raw ``Location`` value trimming only ASCII spaces so control chars fail closed."""
    headers = getattr(response, "headers", None)
    entries = list(headers.items()) if isinstance(headers, Mapping) else []
    if callable(arr_fn := getattr(response, "headers_array", None)):
        with contextlib.suppress(Exception):
            entries += [(e.get("name"), e.get("value")) for e in arr_fn() if isinstance(e, Mapping)]
    for k, v in entries:
        if str(k).lower() == "location" and isinstance(v, str) and (val := v.strip(" ")):
            return val
    return None


def _strip_sensitive_headers(raw_hdrs: Any) -> dict[str, str]:
    items = raw_hdrs.items() if isinstance(raw_hdrs, Mapping) else ()
    return {
        str(k): str(v)
        for k, v in items
        if str(k).lower() != "host" and not is_sensitive_header_name(str(k))
    }


def _cap_put(cache: dict[Any, Any], key: Any, val: Any) -> None:
    if len(cache) >= 256:
        cache.pop(next(iter(cache)))
    cache[key] = val


def _normalize_origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    scheme, host = parts.scheme.lower(), (parts.hostname or "").lower().rstrip(".")
    with contextlib.suppress(ValueError):
        if parts.port is not None:
            return (scheme, host, parts.port)
    return (scheme, host, _DEFAULT_SCHEME_PORTS.get(scheme, 0))


def _normalize_redirect_url(url: str) -> str:
    try:
        parts = urlsplit(url)
        scheme, host, port = _normalize_origin(url)
    except ValueError:
        return url.split("#", 1)[0]
    h = f"[{host}]" if ":" in host else host
    netloc = h if not port or port == _DEFAULT_SCHEME_PORTS.get(scheme) else f"{h}:{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def _inspect_redirect_chain(req: Any, cur_url: str) -> tuple[int, tuple[str, str, int]]:
    """Walk ``request.redirected_from`` for hop count and root origin without key collisions."""
    root_origin, hop, seen = _normalize_origin(cur_url), 0, {id(req)}
    node = getattr(req, "redirected_from", None)
    while node is not None and id(node) not in seen and hop <= _MAX_REDIRECT_HOPS + 1:
        seen.add(id(node))
        hop += 1
        if node_url := str(getattr(node, "url", "") or ""):
            root_origin = _normalize_origin(node_url)
        node = getattr(node, "redirected_from", None)
    return hop, root_origin


def _attach_cdp_redirect_guard(
    context: Any, page: Any, blocked: list[str], allow_private: bool
) -> None:
    """Guard Chromium redirect follow-ups via CDP ``Fetch`` (``ctx.route`` skips 3xx hops)."""
    if (
        context is None
        or page is None
        or not callable(fn := getattr(context, "new_cdp_session", None))
    ):
        return
    try:
        cdp = fn(page)
        if not (callable(getattr(cdp, "on", None)) and callable(getattr(cdp, "send", None))):
            return
        cdp.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})
    except Exception:
        return
    chains: dict[str, tuple[int, tuple[str, str, int]]] = {}

    def _on_paused(evt: Any) -> None:
        rid, req = str(evt.get("requestId") or ""), evt.get("request") or {}
        url, prev_id = str(req.get("url") or ""), evt.get("redirectedRequestId")
        prev = chains.get(prev_id) if prev_id else None
        hop, origin0 = (prev[0] + 1, prev[1]) if prev else (0, _normalize_origin(url))
        _cap_put(chains, rid, (hop, origin0))
        kw: dict[str, Any] = {"requestId": rid}
        if prev_id is not None:
            try:
                if hop > _MAX_REDIRECT_HOPS:
                    raise ValueError(f"max redirects ({_MAX_REDIRECT_HOPS})")
                _validate_http_url(url, allow_private_network=allow_private)
            except ValueError as exc:
                blocked.append(_redact_text(url))
                _stderr_log(f"SSRF CDP blocked {_redact_text(url)}: {_redact_text(str(exc))}")
                with contextlib.suppress(Exception):
                    cdp.send(
                        "Fetch.failRequest", {"requestId": rid, "errorReason": "BlockedByClient"}
                    )
                return
            hdrs = req.get("headers")
            if _normalize_origin(url) != origin0 and isinstance(hdrs, Mapping):
                clean = _strip_sensitive_headers(hdrs)
                if len(clean) != len(hdrs):
                    kw["headers"] = [{"name": k, "value": v} for k, v in clean.items()]
        with contextlib.suppress(Exception):
            cdp.send("Fetch.continueRequest", kw)

    cdp.on("Fetch.requestPaused", _on_paused)


def _install_ssrf_route_guard(driver: Any, *, allow_private_network: bool = False) -> list[str]:
    """Attach Playwright HTTP/WebSocket and CDP redirect guards blocking SSRF targets."""
    blocked_urls: list[str] = []
    page = getattr(driver, "page", None) or getattr(driver, "_page", None)
    context = (
        getattr(driver, "context", None)
        or getattr(driver, "_owned_context", None)
        or getattr(driver, "_context", None)
        or (getattr(page, "context", None) if page is not None else None)
    )
    route_fn = (
        fn if callable(fn := getattr(context, "route", None)) else getattr(page, "route", None)
    )
    ws_fn = (
        fn
        if callable(fn := getattr(context, "route_web_socket", None))
        else getattr(page, "route_web_socket", None)
    )
    if not callable(route_fn) and not callable(ws_fn):
        return blocked_urls

    def _block(url: str, msg: str, route: Any, *, ws: bool = False) -> None:
        blocked_urls.append(_redact_text(url))
        _stderr_log(msg)
        _close_ws_route(route) if ws else _abort_route(route)

    def _valid(url: str, label: str, route: Any, *, ws: bool = False) -> bool:
        try:
            (_validate_ws_url if ws else _validate_http_url)(
                url, allow_private_network=allow_private_network
            )
        except ValueError as exc:
            _block(url, f"{label} {_redact_text(url)}: {_redact_text(str(exc))}", route, ws=ws)
            return False
        return True

    def _check_peer(resp: Any, url: str, route: Any) -> bool:
        if not callable(fn := getattr(resp, "server_addr", None)):
            return True
        safe_url = _redact_text(url)
        try:
            addr = fn()
        except Exception as exc:
            _block(url, f"SSRF peer check failed for {safe_url}: {_redact_text(str(exc))}", route)
            return False
        raw_ip = (
            addr.get("ipAddress") if isinstance(addr, Mapping) else getattr(addr, "ipAddress", None)
        )
        ip = _parse_ip_address(raw_ip) if isinstance(raw_ip, str) and raw_ip.strip() else None
        if ip is None or _is_blocked_ssrf_ip(ip, allow_private_network=allow_private_network):
            _block(url, f"SSRF peer blocked {_redact_text(str(raw_ip))} for {safe_url}", route)
            return False
        return True

    def _guard_ws(ws_route: Any) -> None:
        if _valid(
            str(getattr(ws_route, "url", "") or ""), "SSRF WS blocked", ws_route, ws=True
        ) and callable(connect_fn := getattr(ws_route, "connect_to_server", None)):
            connect_fn()

    drop_body_edges: dict[tuple[str, str], bool] = {}

    def _guard_route(route: Any, request: Any = None) -> None:
        req = request if request is not None else getattr(route, "request", None)
        req_url = str(getattr(req, "url", "") or "")
        scheme = urlparse(req_url).scheme.lower()
        if scheme in _HTTP_SCHEMES or (
            not req_url.lower().startswith(("data:", "blob:", "about:"))
            and _has_forbidden_url_chars(req_url)
        ):
            if not _valid(req_url, "SSRF blocked", route):
                return
        elif scheme and scheme not in {"data", "blob", "about"}:
            _block(req_url, f"SSRF blocked non-HTTP scheme {_redact_text(req_url)}", route)
            return
        else:
            if callable(getattr(route, "continue_", None)):
                route.continue_()
            return
        fetch_fn, fulfill_fn = getattr(route, "fetch", None), getattr(route, "fulfill", None)
        if not (callable(fetch_fn) and callable(fulfill_fn)):
            if callable(getattr(route, "continue_", None)):
                route.continue_()
            return
        hop, origin0 = _inspect_redirect_chain(req, req_url)
        cur_norm = _normalize_redirect_url(req_url)
        rf = getattr(req, "redirected_from", None)
        prev_norm = _normalize_redirect_url(str(getattr(rf, "url", "") or "")) if rf else ""
        drop_body = drop_body_edges.pop((prev_norm, cur_norm), False) if hop > 0 else False
        method = str(getattr(req, "method", "GET") or "GET").upper()
        kw: dict[str, Any] = {"max_redirects": 0}
        if hop > 0 and _normalize_origin(req_url) != origin0:
            kw["headers"] = _strip_sensitive_headers(getattr(req, "headers", None))
        if drop_body and (method != "GET" or getattr(req, "post_data", None)):
            kw["method"], kw["post_data"] = "GET", ""
        try:
            resp = fetch_fn(**kw)
        except Exception as exc:
            _stderr_log(f"SSRF fetch failed for {_redact_text(req_url)}: {_redact_text(str(exc))}")
            _abort_route(route, "failed")
            return
        if not _check_peer(resp, req_url, route):
            return
        status = int(getattr(resp, "status", 0) or 0)
        location = _extract_location_header(resp) if status in _REDIRECT_STATUSES else None
        if location:
            next_url = (
                location if _has_forbidden_url_chars(location) else urljoin(req_url, location)
            )
            if not _valid(next_url, "SSRF blocked redirect", route):
                return
            if hop >= _MAX_REDIRECT_HOPS:
                _block(
                    next_url, f"SSRF blocked too many redirects: {_redact_text(next_url)}", route
                )
                return
            if drop_body or status == 303 or (status in {301, 302} and method == "POST"):
                _cap_put(drop_body_edges, (cur_norm, _normalize_redirect_url(next_url)), True)
        fulfill_fn(response=resp)

    if callable(route_fn):
        route_fn("**/*", _guard_route)
    if callable(ws_fn):
        ws_fn("**/*", _guard_ws)
    _attach_cdp_redirect_guard(context, page, blocked_urls, allow_private_network)
    return blocked_urls
