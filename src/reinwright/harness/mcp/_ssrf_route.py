"""Playwright HTTP/WebSocket + CDP redirect SSRF route-guard helpers for MCP."""

from __future__ import annotations

import contextlib
import weakref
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

_GUARDED_CDP_PAGES: weakref.WeakSet[Any] = weakref.WeakSet()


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


def _cap_put(cache: dict[Any, Any], key: Any, val: Any, limit: int = 256) -> None:
    if len(cache) >= limit:
        cache.pop(next(iter(cache)))
    cache[key] = val


def _normalize_origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    scheme, host = parts.scheme.lower(), (parts.hostname or "").lower().rstrip(".")
    port = parts.port
    return (scheme, host, port if port is not None else _DEFAULT_SCHEME_PORTS.get(scheme, 0))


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
            try:
                root_origin = _normalize_origin(node_url)
            except ValueError:
                return _MAX_REDIRECT_HOPS + 1, ("", "", 0)
        node = getattr(node, "redirected_from", None)
    return hop, root_origin


def _attach_cdp_redirect_guard(
    context: Any, page: Any, blocked: list[str], allow_private: bool
) -> None:
    """Guard all Chromium pages/popups via CDP ``Fetch``+``Network`` (``ctx.route`` skips 3xx)."""
    if context is None or not callable(new_cdp := getattr(context, "new_cdp_session", None)):
        return
    local_ids: set[int] = set()

    def _is_guarded(pg: Any) -> bool:
        try:
            return pg in _GUARDED_CDP_PAGES
        except TypeError:
            return id(pg) in local_ids

    def _mark_guarded(pg: Any) -> None:
        try:
            _GUARDED_CDP_PAGES.add(pg)
        except TypeError:
            local_ids.add(id(pg))

    def _attach_page(pg: Any) -> None:
        if pg is None or _is_guarded(pg):
            return
        try:
            cdp = new_cdp(pg)
            if not (callable(getattr(cdp, "on", None)) and callable(getattr(cdp, "send", None))):
                return
        except Exception:
            return
        # CDP Fetch requestIds are per-session/per-page, so isolate chain state per page.
        redirect_chains: dict[str, tuple[int, tuple[str, str, int] | None]] = {}
        initial_origins: dict[str, tuple[str, str, int]] = {}

        def _fail(rid: str, url: str, msg: str) -> None:
            blocked.append(_redact_text(url))
            _stderr_log(msg)
            if rid:
                with contextlib.suppress(Exception):
                    cdp.send(
                        "Fetch.failRequest", {"requestId": rid, "errorReason": "BlockedByClient"}
                    )

        def _on_paused(evt: Any) -> None:
            rid, url = "", "<malformed>"
            try:
                rid = str(evt.get("requestId") or "")
                req = evt.get("request") or {}
                url = str(req.get("url") or "")
                prev_id = evt.get("redirectedRequestId")
                kw: dict[str, Any] = {"requestId": rid}
                if prev_id:
                    if (entry := redirect_chains.get(prev_id)) is not None:
                        hop, origin0 = entry[0] + 1, entry[1]
                    elif (init_o := initial_origins.get(prev_id)) is not None:
                        hop, origin0 = 1, init_o
                    else:
                        hop, origin0 = 1, None
                    _cap_put(redirect_chains, rid, (hop, origin0), 1024)
                    if hop > _MAX_REDIRECT_HOPS:
                        raise ValueError(f"max redirects ({_MAX_REDIRECT_HOPS})")
                    _validate_http_url(url, allow_private_network=allow_private)
                    hdrs = req.get("headers")
                    if (origin0 is None or _normalize_origin(url) != origin0) and isinstance(
                        hdrs, Mapping
                    ):
                        clean = _strip_sensitive_headers(hdrs)
                        if len(clean) != len(hdrs):
                            kw["headers"] = [{"name": k, "value": v} for k, v in clean.items()]
                else:
                    _cap_put(initial_origins, rid, _normalize_origin(url), 2048)
                with contextlib.suppress(Exception):
                    cdp.send("Fetch.continueRequest", kw)
            except Exception as exc:
                _fail(rid, url, f"SSRF CDP blocked {_redact_text(url)}: {_redact_text(str(exc))}")

        def _on_net_resp(evt: Any) -> None:
            if not isinstance(evt, Mapping):
                return
            resp = evt.get("response") or evt.get("redirectResponse")
            if not isinstance(resp, Mapping):
                return
            raw_ip = resp.get("remoteIPAddress")
            if not isinstance(raw_ip, str) or not raw_ip.strip():
                return
            ip = _parse_ip_address(raw_ip)
            if ip is None or _is_blocked_ssrf_ip(ip, allow_private_network=allow_private):
                url = str(resp.get("url") or "")
                blocked.append(_redact_text(url))
                _stderr_log(f"SSRF CDP peer blocked {_redact_text(raw_ip)} for {_redact_text(url)}")
                with contextlib.suppress(Exception):
                    cdp.send("Page.stopLoading")

        # Register listeners BEFORE enabling domains so no paused request is ever missed.
        cdp.on("Fetch.requestPaused", _on_paused)
        cdp.on("Network.responseReceived", _on_net_resp)
        cdp.on("Network.requestWillBeSent", _on_net_resp)
        with contextlib.suppress(Exception):
            cdp.send("Network.enable")
        try:
            cdp.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})
        except Exception:
            return
        _mark_guarded(pg)

    existing = getattr(context, "pages", None)
    for pg in list(existing) if isinstance(existing, (list, tuple)) else ():
        _attach_page(pg)
    _attach_page(page)
    if callable(ctx_on := getattr(context, "on", None)):
        with contextlib.suppress(Exception):
            ctx_on("page", _attach_page)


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
        try:
            scheme = urlparse(req_url).scheme.lower()
        except ValueError as exc:
            _block(
                req_url,
                f"SSRF blocked malformed URL {_redact_text(req_url)}: {_redact_text(str(exc))}",
                route,
            )
            return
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
        if hop > _MAX_REDIRECT_HOPS:
            _block(req_url, f"SSRF blocked too many redirects: {_redact_text(req_url)}", route)
            return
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
            try:
                next_url = (
                    location if _has_forbidden_url_chars(location) else urljoin(req_url, location)
                )
            except ValueError as exc:
                _block(
                    location,
                    f"SSRF blocked malformed redirect {_redact_text(location)}: {_redact_text(str(exc))}",
                    route,
                )
                return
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
