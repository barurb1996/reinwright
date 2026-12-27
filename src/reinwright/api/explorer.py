"""Zero-Trust AI API explorer ("AI Probes, Human Judges").

The explorer uses an untrusted ``LLMProvider`` to propose bounded API probes
against ``ReinwrightAPIClient``, deterministically enforcing ``allowed_methods``,
``allowed_paths``, and ``max_requests`` before any HTTP call is dispatched.
It intentionally provides NO ``assert_that()`` or ``verify()`` oracle.
"""

from __future__ import annotations

import asyncio
import fnmatch
import inspect
import json
import posixpath
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import parse_qsl, unquote, urlparse

import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

from reinwright.api.async_client import AsyncReinwrightAPIClient
from reinwright.api.client import ReinwrightAPIClient
from reinwright.exceptions import ProviderError
from reinwright.oracle_guard import OracleGuardMode, validate_no_ai_oracle
from reinwright.protocols import LLMProvider
from reinwright.redaction import redact_body, redact_text, redact_url
from reinwright.types import (
    APIExploreConfig,
    APIExploreReport,
    NetworkRecord,
    OracleGuardEvent,
    PageSnapshot,
    TokenUsage,
)


class _APIProbeProposal(BaseModel):
    """Structured next-probe proposal returned by ``provider.extract(...)``."""

    model_config = ConfigDict(extra="ignore")

    method: str | None = None
    path: str | None = None
    query: dict[str, Any] | None = None
    json_body: Any = None
    done: bool = False
    reason: str = ""


def _unquote_fully(value: str, *, max_rounds: int = 10) -> str:
    """Iteratively percent-decode *value* until it stabilizes (bounded by *max_rounds*)."""
    current = value
    for _ in range(max_rounds):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    return current


def _has_unsafe_path_syntax(raw_path: str) -> bool:
    """Detect backslashes, null bytes, or dot-segment traversal (raw or multi-encoded)."""
    if "\\" in raw_path or "\x00" in raw_path:
        return True
    stripped = raw_path.strip()
    parsed = urlparse(stripped)
    decoded_path = _unquote_fully(parsed.path)
    if "\\" in decoded_path or "\x00" in decoded_path:
        return True
    if any(seg == ".." for seg in decoded_path.split("/")):
        return True
    decoded_raw = _unquote_fully(stripped)
    if "\\" in decoded_raw or "\x00" in decoded_raw:
        return True
    parsed_decoded = urlparse(decoded_raw)
    return any(seg == ".." for seg in parsed_decoded.path.split("/"))


def _normalize_path(raw_path: str) -> str:
    parsed = urlparse(raw_path.strip())
    decoded = _unquote_fully(parsed.path) or "/"
    if not decoded.startswith("/"):
        decoded = f"/{decoded}"
    normalized = posixpath.normpath(decoded)
    # Collapse POSIX double-leading-slash preservation ("//foo" -> "/foo")
    # so encoded slashes like "/%2fevil.example" cannot become scheme-relative URLs.
    normalized = f"/{normalized.lstrip('/')}"
    return normalized


def _redact_preview_text(text: str) -> str:
    """Scrub sensitive fields, credentials, and secret token patterns before LLM preview."""
    if not text:
        return text
    return redact_text(text)


def _build_redacted_body_preview(body: Any, text: str, *, max_chars: int = 200) -> str:
    """Build a bounded, redacted preview string safe to send back to an untrusted LLM."""
    rendered = ""
    if body is not None:
        safe_body = redact_body(body)
        if isinstance(safe_body, str):
            rendered = safe_body
        else:
            try:
                rendered = json.dumps(safe_body, ensure_ascii=False)
            except TypeError:
                rendered = str(safe_body)
    elif text:
        rendered = str(redact_body(text))
    if not rendered:
        return ""
    return _redact_preview_text(rendered)[:max_chars]


def _aggregate_token_usages(usages: Sequence[TokenUsage]) -> TokenUsage | None:
    """Aggregate per-iteration ``TokenUsage`` entries into one report summary."""
    if not usages:
        return None
    if len(usages) == 1:
        return usages[0]
    prompt_tokens = sum(u.prompt_tokens for u in usages)
    completion_tokens = sum(u.completion_tokens for u in usages)
    total_tokens = sum(u.total_tokens for u in usages)
    cost_usd = sum(u.cost_usd for u in usages)
    cache_creation_tokens = sum(u.cache_creation_tokens for u in usages)
    cache_read_tokens = sum(u.cache_read_tokens for u in usages)
    model = next((u.model for u in reversed(usages) if u.model), "")
    provider = next((u.provider for u in reversed(usages) if u.provider), "")
    all_cached = all(u.cached for u in usages)
    return TokenUsage(
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
        cost_usd=cost_usd,
        model=model,
        provider=provider,
        cached=all_cached,
        cache_creation_tokens=cache_creation_tokens,
        cache_read_tokens=cache_read_tokens,
    )


def _is_path_allowed(raw_path: str, allowed_paths: Sequence[str]) -> bool:
    if not allowed_paths:
        return True
    if _has_unsafe_path_syntax(raw_path):
        return False
    norm_path = _normalize_path(raw_path)
    for pattern in allowed_paths:
        if not pattern or not pattern.strip():
            continue
        if _has_unsafe_path_syntax(pattern):
            continue
        norm_pattern = _normalize_path(pattern)
        if norm_path == norm_pattern:
            return True
        has_glob = any(ch in norm_pattern for ch in "*?[")
        if has_glob:
            if fnmatch.fnmatchcase(norm_path, norm_pattern):
                return True
            continue
        if norm_pattern == "/":
            return norm_path.startswith("/")
        trimmed = norm_pattern.rstrip("/")
        if trimmed and (norm_path == trimmed or norm_path.startswith(f"{trimmed}/")):
            return True
    return False


def _merge_query_params(
    url_query: str,
    proposal_query: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Merge query parameters embedded in the proposal URL with ``proposal.query``."""
    merged: dict[str, Any] = {}
    if url_query:
        for key, value in parse_qsl(url_query, keep_blank_values=True):
            if key not in merged:
                merged[key] = value
            elif isinstance(merged[key], list):
                merged[key].append(value)
            else:
                merged[key] = [merged[key], value]
    if proposal_query:
        for key, value in proposal_query.items():
            if value is None:
                merged.pop(key, None)
            else:
                merged[key] = value
    return merged or None


def _format_probe_snapshot(
    *,
    base_url: str,
    config: APIExploreConfig,
    requests_sent: int,
    history_lines: Sequence[str],
    seed_context: str | None,
) -> PageSnapshot:
    safe_base = redact_url(base_url) if base_url else ""
    lines: list[str] = [
        f"Goal: {config.goal}",
        f"Base URL: {safe_base or '(relative)'}",
        f"Allowed Methods: {', '.join(config.allowed_methods) or '(none)'}",
        f"Allowed Paths: {', '.join(config.allowed_paths) if config.allowed_paths else '(any)'}",
        f"Remaining Budget: {config.max_requests - requests_sent} / {config.max_requests}",
    ]
    if seed_context:
        lines.append(f"Seed Context: {_redact_preview_text(seed_context)}")
    if history_lines:
        lines.append("Probe History:")
        lines.extend(f"  - {entry}" for entry in history_lines[-10:])
    else:
        lines.append("Probe History: (none yet)")

    return PageSnapshot(
        url=safe_base or "api://explorer",
        title=f"API Exploration: {config.goal}",
        text_excerpt="\n".join(lines),
    )


class AIAPIExplorer:
    """Bounded AI-driven API probe generator using ``ReinwrightAPIClient``."""

    def __init__(
        self,
        client: ReinwrightAPIClient,
        provider: LLMProvider,
        *,
        oracle_guard_mode: OracleGuardMode = "strict",
        on_oracle_event: Callable[[OracleGuardEvent], None] | None = None,
    ) -> None:
        self._client = client
        self._provider = provider
        self.oracle_guard_mode: OracleGuardMode = oracle_guard_mode
        self._on_oracle_event = on_oracle_event

    def _read_provider_token_usage(self) -> TokenUsage | None:
        usage = getattr(self._provider, "last_token_usage", None)
        return usage if isinstance(usage, TokenUsage) else None

    def _enforce_oracle_guard(
        self,
        prompt: str,
        *,
        entrypoint: str = "ai_api.explore",
    ) -> OracleGuardEvent | None:
        mode = self.oracle_guard_mode
        if mode == "off":
            return None
        return validate_no_ai_oracle(
            prompt,
            entrypoint=entrypoint,
            mode=mode,
            on_violation=self._on_oracle_event,
        )

    def explore(
        self,
        goal: str,
        *,
        allowed_methods: Sequence[str] = ("GET",),
        allowed_paths: Sequence[str] = (),
        max_requests: int = 10,
        seed_context: str | None = None,
        max_rejections: int = 3,
        max_llm_calls: int | None = None,
    ) -> APIExploreReport:
        """Probe API endpoints toward *goal* within deterministic safety guardrails."""
        if max_llm_calls is not None and (isinstance(max_llm_calls, bool) or max_llm_calls < 1):
            raise ValueError("max_llm_calls must be >= 1.")
        if (
            self._enforce_oracle_guard(goal, entrypoint="ai_api.explore") is None
            and seed_context
            and seed_context.strip()
        ):
            self._enforce_oracle_guard(seed_context, entrypoint="ai_api.explore")

        config = APIExploreConfig(
            goal=goal,
            allowed_methods=[m.strip().upper() for m in allowed_methods if m.strip()],
            allowed_paths=list(allowed_paths),
            max_requests=max_requests,
        )
        allowed_methods_set = set(config.allowed_methods)
        parsed_base = urlparse(self._client.base_url) if self._client.base_url else None
        base_netloc = parsed_base.netloc if parsed_base else ""
        base_scheme = parsed_base.scheme.lower() if parsed_base else ""

        probe_schema = _APIProbeProposal.model_json_schema()
        requests_sent = 0
        llm_calls = 0
        endpoints_probed: list[str] = []
        records: list[NetworkRecord] = []
        history_lines: list[str] = []
        step_usages: list[TokenUsage] = []
        stopped_reason = "max_requests_reached"
        consecutive_rejections = 0
        last_rejection: str | None = None
        rejection_limit = max(1, int(max_rejections)) if max_rejections > 0 else 1
        llm_call_limit = (
            int(max_llm_calls)
            if max_llm_calls is not None
            else config.max_requests + rejection_limit
        )

        def _handle_rejection(reason: str, detail: str) -> bool:
            """Record guardrail rejection feedback; return True if exploration should stop."""
            nonlocal consecutive_rejections, last_rejection, stopped_reason
            consecutive_rejections += 1
            last_rejection = reason
            history_lines.append(
                f"REJECTED ({_redact_preview_text(reason)}): {_redact_preview_text(detail)}. "
                f"Choose an allowed method in {config.allowed_methods} and path in "
                f"{config.allowed_paths or ['*']}, or set done=true."
            )
            if max_rejections <= 0 or consecutive_rejections >= rejection_limit:
                stopped_reason = reason
                return True
            return False

        while requests_sent < config.max_requests:
            if llm_calls >= llm_call_limit:
                stopped_reason = "max_llm_calls_reached"
                break
            llm_calls += 1
            snapshot = _format_probe_snapshot(
                base_url=self._client.base_url,
                config=config,
                requests_sent=requests_sent,
                history_lines=history_lines,
                seed_context=seed_context,
            )
            prompt = (
                f"Propose the next HTTP API probe for goal: {config.goal}. "
                f"Only use allowed methods {config.allowed_methods} and allowed paths "
                f"{config.allowed_paths or ['*']}. Set done=true when exploration is complete."
            )
            if last_rejection is not None:
                prompt += (
                    f" Note: your previous proposal was rejected by guardrails "
                    f"({_redact_preview_text(last_rejection)}). "
                    "Propose a valid allowed request or set done=true."
                )

            try:
                raw_proposal = self._provider.extract(
                    prompt=prompt,
                    json_schema=probe_schema,
                    snapshot=snapshot,
                    include_screenshot=False,
                )
            except ProviderError:
                if last_rejection is not None:
                    stopped_reason = last_rejection
                    break
                raise

            usage = self._read_provider_token_usage()
            if usage is not None:
                step_usages.append(usage)

            try:
                proposal = _APIProbeProposal.model_validate(raw_proposal)
            except ValidationError as exc:
                reason = f"invalid_proposal: {exc.error_count()} validation error(s)"
                if _handle_rejection(reason, "proposal did not match required JSON schema"):
                    break
                continue

            if proposal.done:
                stopped_reason = (
                    _redact_preview_text(proposal.reason) if proposal.reason else "completed"
                )
                break

            if not proposal.method or not proposal.path:
                if _handle_rejection(
                    "invalid_proposal: missing method or path",
                    "proposal omitted method or path",
                ):
                    break
                continue

            method = proposal.method.strip().upper()
            raw_path = proposal.path.strip()
            safe_path = redact_url(raw_path)

            # Deterministic policy enforcement BEFORE dispatching any HTTP call
            if method not in allowed_methods_set:
                if _handle_rejection(
                    f"disallowed_method:{method}",
                    f"method {method} for {safe_path} is not allowed",
                ):
                    break
                continue

            parsed_target = urlparse(raw_path)
            if parsed_target.scheme or parsed_target.netloc:
                if not base_netloc or parsed_target.netloc != base_netloc:
                    safe_host = urlparse(safe_path).netloc or safe_path
                    if _handle_rejection(
                        f"disallowed_host:{safe_host}",
                        f"target host in {safe_path} is outside base URL",
                    ):
                        break
                    continue
                if (
                    parsed_target.scheme
                    and base_scheme
                    and parsed_target.scheme.lower() != base_scheme
                ):
                    if _handle_rejection(
                        f"disallowed_scheme:{parsed_target.scheme.lower()}",
                        f"scheme in {safe_path} does not match base URL scheme",
                    ):
                        break
                    continue

            if _has_unsafe_path_syntax(raw_path):
                if _handle_rejection(
                    f"disallowed_path:{safe_path}",
                    f"path {safe_path} contains unsafe traversal or control syntax",
                ):
                    break
                continue

            norm_path = _normalize_path(raw_path)
            safe_norm_path = redact_url(norm_path)
            if not _is_path_allowed(norm_path, config.allowed_paths):
                if _handle_rejection(
                    f"disallowed_path:{safe_norm_path}",
                    f"path {safe_norm_path} is outside allowed_paths",
                ):
                    break
                continue

            # Valid proposal: reset consecutive rejection tracking
            consecutive_rejections = 0
            last_rejection = None

            merged_params = _merge_query_params(parsed_target.query, proposal.query)
            requests_sent += 1
            endpoints_probed.append(f"{method} {safe_norm_path}")

            try:
                response = self._client.request(
                    method,
                    norm_path,
                    params=merged_params,
                    json=proposal.json_body,
                )
            except httpx.HTTPError as exc:
                if self._client.records:
                    records.append(self._client.records[-1])
                history_lines.append(
                    f"{method} {safe_path} -> ERROR ({_redact_preview_text(str(exc))})"
                )
                continue

            records.append(response.record)
            body_preview = _build_redacted_body_preview(response.body, response.text)
            history_lines.append(
                f"{method} {safe_path} -> {response.status_code} ({body_preview})"
            )

        return APIExploreReport(
            goal=config.goal,
            requests_sent=requests_sent,
            endpoints_probed=endpoints_probed,
            stopped_reason=_redact_preview_text(stopped_reason),
            records=records,
            token_usage=_aggregate_token_usages(step_usages),
        )


class AsyncAIAPIExplorer:
    """Bounded native async AI-driven API probe generator ("AI Probes, Human Judges").

    Uses an untrusted LLM provider (native async ``aextract`` or sync ``extract``
    via :func:`asyncio.to_thread`) to propose bounded API probes against
    :class:`AsyncReinwrightAPIClient` (or sync :class:`ReinwrightAPIClient`).
    Deterministically enforces ``allowed_methods``, ``allowed_paths``,
    ``max_requests``, secret redaction, and :func:`validate_no_ai_oracle` before
    every LLM call, while intentionally exposing ZERO pass/fail oracle methods.
    """

    def __init__(
        self,
        client: AsyncReinwrightAPIClient | ReinwrightAPIClient | Any,
        provider: LLMProvider | Any,
        *,
        oracle_guard_mode: OracleGuardMode = "strict",
        on_oracle_event: Callable[[OracleGuardEvent], Any] | None = None,
    ) -> None:
        self._client = client
        self._provider = provider
        self.oracle_guard_mode: OracleGuardMode = oracle_guard_mode
        self._on_oracle_event = on_oracle_event

    def _read_provider_token_usage(self) -> TokenUsage | None:
        usage = getattr(self._provider, "last_token_usage", None)
        return usage if isinstance(usage, TokenUsage) else None

    def _enforce_oracle_guard(
        self,
        prompt: str,
        *,
        entrypoint: str = "ai_api.explore",
    ) -> OracleGuardEvent | None:
        mode = self.oracle_guard_mode
        if mode == "off":
            return None
        return validate_no_ai_oracle(
            prompt,
            entrypoint=entrypoint,
            mode=mode,
            on_violation=self._on_oracle_event,
        )

    async def _call_provider_extract(
        self,
        *,
        prompt: str,
        json_schema: dict[str, Any],
        snapshot: PageSnapshot,
    ) -> Any:
        aextract_fn = getattr(self._provider, "aextract", None)
        if callable(aextract_fn):
            result = aextract_fn(
                prompt=prompt,
                json_schema=json_schema,
                snapshot=snapshot,
                include_screenshot=False,
            )
            if inspect.isawaitable(result):
                return await result
            return result

        return await asyncio.to_thread(
            self._provider.extract,
            prompt=prompt,
            json_schema=json_schema,
            snapshot=snapshot,
            include_screenshot=False,
        )

    async def _dispatch_request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None,
        json_body: Any,
    ) -> Any:
        req_fn: Any = self._client.request
        if inspect.iscoroutinefunction(req_fn) or isinstance(
            self._client, AsyncReinwrightAPIClient
        ):
            return await req_fn(
                method,
                path,
                params=params,
                json=json_body,
            )
        raw = await asyncio.to_thread(
            req_fn,
            method,
            path,
            params=params,
            json=json_body,
        )
        if inspect.isawaitable(raw):
            return await raw
        return raw

    async def explore(
        self,
        goal: str,
        *,
        allowed_methods: Sequence[str] = ("GET",),
        allowed_paths: Sequence[str] = (),
        max_requests: int = 10,
        seed_context: str | None = None,
        max_rejections: int = 3,
        max_llm_calls: int | None = None,
    ) -> APIExploreReport:
        """Asynchronously probe API endpoints toward *goal* within deterministic guardrails."""
        if max_llm_calls is not None and (isinstance(max_llm_calls, bool) or max_llm_calls < 1):
            raise ValueError("max_llm_calls must be >= 1.")

        guard_event = self._enforce_oracle_guard(goal, entrypoint="ai_api.explore")
        if guard_event is None and seed_context and seed_context.strip():
            guard_event = self._enforce_oracle_guard(seed_context, entrypoint="ai_api.explore")
        already_warned = guard_event is not None

        config = APIExploreConfig(
            goal=goal,
            allowed_methods=[m.strip().upper() for m in allowed_methods if m.strip()],
            allowed_paths=list(allowed_paths),
            max_requests=max_requests,
        )
        allowed_methods_set = set(config.allowed_methods)
        base_url = getattr(self._client, "base_url", "") or ""
        parsed_base = urlparse(base_url) if base_url else None
        base_netloc = parsed_base.netloc if parsed_base else ""
        base_scheme = parsed_base.scheme.lower() if parsed_base else ""

        probe_schema = _APIProbeProposal.model_json_schema()
        requests_sent = 0
        llm_calls = 0
        endpoints_probed: list[str] = []
        records: list[NetworkRecord] = []
        history_lines: list[str] = []
        step_usages: list[TokenUsage] = []
        stopped_reason = "max_requests_reached"
        consecutive_rejections = 0
        last_rejection: str | None = None
        rejection_limit = max(1, int(max_rejections)) if max_rejections > 0 else 1
        llm_call_limit = (
            int(max_llm_calls)
            if max_llm_calls is not None
            else config.max_requests + rejection_limit
        )

        def _handle_rejection(reason: str, detail: str) -> bool:
            nonlocal consecutive_rejections, last_rejection, stopped_reason
            consecutive_rejections += 1
            last_rejection = reason
            history_lines.append(
                f"REJECTED ({_redact_preview_text(reason)}): {_redact_preview_text(detail)}. "
                f"Choose an allowed method in {config.allowed_methods} and path in "
                f"{config.allowed_paths or ['*']}, or set done=true."
            )
            if max_rejections <= 0 or consecutive_rejections >= rejection_limit:
                stopped_reason = reason
                return True
            return False

        while requests_sent < config.max_requests:
            if llm_calls >= llm_call_limit:
                stopped_reason = "max_llm_calls_reached"
                break
            llm_calls += 1
            snapshot = _format_probe_snapshot(
                base_url=base_url,
                config=config,
                requests_sent=requests_sent,
                history_lines=history_lines,
                seed_context=seed_context,
            )
            prompt = (
                f"Propose the next HTTP API probe for goal: {config.goal}. "
                f"Only use allowed methods {config.allowed_methods} and allowed paths "
                f"{config.allowed_paths or ['*']}. Set done=true when exploration is complete."
            )
            if last_rejection is not None:
                prompt += (
                    f" Note: your previous proposal was rejected by guardrails "
                    f"({_redact_preview_text(last_rejection)}). "
                    "Propose a valid allowed request or set done=true."
                )

            if not already_warned:
                self._enforce_oracle_guard(prompt, entrypoint="ai_api.explore")

            try:
                raw_proposal = await self._call_provider_extract(
                    prompt=prompt,
                    json_schema=probe_schema,
                    snapshot=snapshot,
                )
            except ProviderError:
                if last_rejection is not None:
                    stopped_reason = last_rejection
                    break
                raise

            usage = self._read_provider_token_usage()
            if usage is not None:
                step_usages.append(usage)

            try:
                proposal = _APIProbeProposal.model_validate(raw_proposal)
            except ValidationError as exc:
                reason = f"invalid_proposal: {exc.error_count()} validation error(s)"
                if _handle_rejection(reason, "proposal did not match required JSON schema"):
                    break
                continue

            if proposal.done:
                stopped_reason = _redact_preview_text(proposal.reason) if proposal.reason else "completed"
                break

            if not proposal.method or not proposal.path:
                if _handle_rejection(
                    "invalid_proposal: missing method or path",
                    "proposal omitted method or path",
                ):
                    break
                continue

            method = proposal.method.strip().upper()
            raw_path = proposal.path.strip()
            safe_path = redact_url(raw_path)

            if method not in allowed_methods_set:
                if _handle_rejection(
                    f"disallowed_method:{method}",
                    f"method {method} for {safe_path} is not allowed",
                ):
                    break
                continue

            parsed_target = urlparse(raw_path)
            if parsed_target.scheme or parsed_target.netloc:
                if not base_netloc or parsed_target.netloc != base_netloc:
                    if _handle_rejection(
                        f"disallowed_host:{redact_url(parsed_target.netloc or raw_path)}",
                        f"target host in {safe_path} is outside base URL",
                    ):
                        break
                    continue
                if (
                    parsed_target.scheme
                    and base_scheme
                    and parsed_target.scheme.lower() != base_scheme
                ):
                    if _handle_rejection(
                        f"disallowed_scheme:{parsed_target.scheme.lower()}",
                        f"scheme in {safe_path} does not match base URL scheme",
                    ):
                        break
                    continue

            if _has_unsafe_path_syntax(raw_path):
                if _handle_rejection(
                    f"disallowed_path:{safe_path}",
                    f"path {safe_path} contains unsafe traversal or control syntax",
                ):
                    break
                continue

            norm_path = _normalize_path(raw_path)
            if not _is_path_allowed(norm_path, config.allowed_paths):
                if _handle_rejection(
                    f"disallowed_path:{redact_url(norm_path)}",
                    f"path {redact_url(norm_path)} is outside allowed_paths",
                ):
                    break
                continue

            consecutive_rejections = 0
            last_rejection = None

            merged_params = _merge_query_params(parsed_target.query, proposal.query)
            requests_sent += 1
            endpoints_probed.append(f"{method} {redact_url(norm_path)}")

            try:
                response = await self._dispatch_request(
                    method,
                    norm_path,
                    params=merged_params,
                    json_body=proposal.json_body,
                )
            except httpx.HTTPError as exc:
                client_records = getattr(self._client, "records", None)
                if client_records:
                    records.append(client_records[-1])
                history_lines.append(
                    f"{method} {safe_path} -> ERROR ({_redact_preview_text(str(exc))})"
                )
                continue

            records.append(response.record)
            body_preview = _build_redacted_body_preview(response.body, response.text)
            history_lines.append(
                f"{method} {safe_path} -> {response.status_code} ({body_preview})"
            )

        return APIExploreReport(
            goal=config.goal,
            requests_sent=requests_sent,
            endpoints_probed=endpoints_probed,
            stopped_reason=_redact_preview_text(stopped_reason),
            records=records,
            token_usage=_aggregate_token_usages(step_usages),
        )

    async def aexplore(
        self,
        goal: str,
        *,
        allowed_methods: Sequence[str] = ("GET",),
        allowed_paths: Sequence[str] = (),
        max_requests: int = 10,
        seed_context: str | None = None,
        max_rejections: int = 3,
        max_llm_calls: int | None = None,
    ) -> APIExploreReport:
        """Alias for :meth:`explore` for explicit async naming parity."""
        return await self.explore(
            goal,
            allowed_methods=allowed_methods,
            allowed_paths=allowed_paths,
            max_requests=max_requests,
            seed_context=seed_context,
            max_rejections=max_rejections,
            max_llm_calls=max_llm_calls,
        )


__all__ = ["AIAPIExplorer", "AsyncAIAPIExplorer"]
