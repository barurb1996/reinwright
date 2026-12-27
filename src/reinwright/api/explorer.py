"""Zero-Trust AI API explorer ("AI Probes, Human Judges").

Uses an untrusted ``LLMProvider`` to propose bounded API probes against
``ReinwrightAPIClient`` / ``AsyncReinwrightAPIClient``, deterministically
enforcing ``allowed_methods``, ``allowed_paths``, and ``max_requests`` before
any HTTP call is dispatched, with ZERO pass/fail oracle methods.
"""

from __future__ import annotations

import asyncio
import fnmatch
import inspect
import json
import posixpath
from collections.abc import Callable, Generator, Sequence
from typing import Any
from urllib.parse import parse_qsl, unquote, urlparse

import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

from reinwright.api.async_client import AsyncReinwrightAPIClient
from reinwright.api.client import ReinwrightAPIClient
from reinwright.api.security_probes import _run_gen_async, _run_gen_sync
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
    model_config = ConfigDict(extra="ignore")

    method: str | None = None
    path: str | None = None
    query: dict[str, Any] | None = None
    json_body: Any = None
    done: bool = False
    reason: str = ""


def _unquote_fully(value: str, *, max_rounds: int = 10) -> str:
    current = value
    for _ in range(max_rounds):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    return current


def _has_unsafe_path_syntax(raw_path: str) -> bool:
    if "\\" in raw_path or "\x00" in raw_path:
        return True
    stripped = raw_path.strip()
    decoded_path = _unquote_fully(urlparse(stripped).path)
    if (
        "\\" in decoded_path
        or "\x00" in decoded_path
        or any(seg == ".." for seg in decoded_path.split("/"))
    ):
        return True
    decoded_raw = _unquote_fully(stripped)
    if "\\" in decoded_raw or "\x00" in decoded_raw:
        return True
    return any(seg == ".." for seg in urlparse(decoded_raw).path.split("/"))


def _normalize_path(raw_path: str) -> str:
    decoded = _unquote_fully(urlparse(raw_path.strip()).path) or "/"
    if not decoded.startswith("/"):
        decoded = f"/{decoded}"
    return f"/{posixpath.normpath(decoded).lstrip('/')}"


def _redact_preview_text(text: str) -> str:
    return redact_text(text) if text else text


def _build_redacted_body_preview(body: Any, text: str, *, max_chars: int = 200) -> str:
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
    return _redact_preview_text(rendered)[:max_chars] if rendered else ""


def _aggregate_token_usages(usages: Sequence[TokenUsage]) -> TokenUsage | None:
    if not usages:
        return None
    if len(usages) == 1:
        return usages[0]
    return TokenUsage(
        prompt_tokens=sum(u.prompt_tokens for u in usages),
        completion_tokens=sum(u.completion_tokens for u in usages),
        total_tokens=sum(u.total_tokens for u in usages),
        cost_usd=sum(u.cost_usd for u in usages),
        model=next((u.model for u in reversed(usages) if u.model), ""),
        provider=next((u.provider for u in reversed(usages) if u.provider), ""),
        cached=all(u.cached for u in usages),
        cache_creation_tokens=sum(u.cache_creation_tokens for u in usages),
        cache_read_tokens=sum(u.cache_read_tokens for u in usages),
    )


def _is_path_allowed(raw_path: str, allowed_paths: Sequence[str]) -> bool:
    if not allowed_paths:
        return True
    if _has_unsafe_path_syntax(raw_path):
        return False
    norm_path = _normalize_path(raw_path)
    for pattern in allowed_paths:
        if not pattern or not pattern.strip() or _has_unsafe_path_syntax(pattern):
            continue
        norm_pattern = _normalize_path(pattern)
        if norm_path == norm_pattern:
            return True
        if any(ch in norm_pattern for ch in "*?["):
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
    url_query: str, proposal_query: dict[str, Any] | None
) -> dict[str, Any] | None:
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
    lines = [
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


class _BaseAPIExplorer:
    """Shared Sans-I/O base for ``AIAPIExplorer`` and ``AsyncAIAPIExplorer``."""

    def __init__(
        self,
        client: Any,
        provider: Any,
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
        self, prompt: str, *, entrypoint: str = "ai_api.explore"
    ) -> OracleGuardEvent | None:
        if self.oracle_guard_mode == "off":
            return None
        return validate_no_ai_oracle(
            prompt,
            entrypoint=entrypoint,
            mode=self.oracle_guard_mode,
            on_violation=self._on_oracle_event,
        )

    def _gen_explore(
        self,
        goal: str,
        *,
        allowed_methods: Sequence[str] = ("GET",),
        allowed_paths: Sequence[str] = (),
        max_requests: int = 10,
        seed_context: str | None = None,
        max_rejections: int = 3,
        max_llm_calls: int | None = None,
        guard_prompt_per_step: bool = False,
    ) -> Generator[Any, Any, APIExploreReport]:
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
        requests_sent = llm_calls = consecutive_rejections = 0
        endpoints_probed: list[str] = []
        records: list[NetworkRecord] = []
        history_lines: list[str] = []
        step_usages: list[TokenUsage] = []
        stopped_reason = "max_requests_reached"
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
            if guard_prompt_per_step and not already_warned:
                self._enforce_oracle_guard(prompt, entrypoint="ai_api.explore")

            try:
                raw_proposal = yield ("extract", prompt, probe_schema, snapshot)
            except ProviderError:
                if last_rejection is not None:
                    stopped_reason = last_rejection
                    break
                raise

            if (usage := self._read_provider_token_usage()) is not None:
                step_usages.append(usage)

            try:
                proposal = _APIProbeProposal.model_validate(raw_proposal)
            except ValidationError as exc:
                if _handle_rejection(
                    f"invalid_proposal: {exc.error_count()} validation error(s)",
                    "proposal did not match required JSON schema",
                ):
                    break
                continue

            if proposal.done:
                stopped_reason = (
                    _redact_preview_text(proposal.reason) if proposal.reason else "completed"
                )
                break
            if not proposal.method or not proposal.path:
                if _handle_rejection(
                    "invalid_proposal: missing method or path", "proposal omitted method or path"
                ):
                    break
                continue

            method, raw_path = proposal.method.strip().upper(), proposal.path.strip()
            safe_path = redact_url(raw_path)

            if method not in allowed_methods_set:
                if _handle_rejection(
                    f"disallowed_method:{method}", f"method {method} for {safe_path} is not allowed"
                ):
                    break
                continue

            parsed_target = urlparse(raw_path)
            if parsed_target.scheme or parsed_target.netloc:
                if not base_netloc or parsed_target.netloc != base_netloc:
                    safe_host = urlparse(safe_path).netloc or redact_url(
                        parsed_target.netloc or raw_path
                    )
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

            consecutive_rejections = 0
            last_rejection = None
            merged_params = _merge_query_params(parsed_target.query, proposal.query)
            requests_sent += 1
            endpoints_probed.append(f"{method} {safe_norm_path}")

            try:
                response = yield ("request", method, norm_path, merged_params, proposal.json_body)
            except httpx.HTTPError as exc:
                if client_records := getattr(self._client, "records", None):
                    records.append(client_records[-1])
                history_lines.append(
                    f"{method} {safe_path} -> ERROR ({_redact_preview_text(str(exc))})"
                )
                continue

            records.append(response.record)
            body_preview = _build_redacted_body_preview(response.body, response.text)
            history_lines.append(f"{method} {safe_path} -> {response.status_code} ({body_preview})")

        return APIExploreReport(
            goal=config.goal,
            requests_sent=requests_sent,
            endpoints_probed=endpoints_probed,
            stopped_reason=_redact_preview_text(stopped_reason),
            records=records,
            token_usage=_aggregate_token_usages(step_usages),
        )


class AIAPIExplorer(_BaseAPIExplorer):
    """Bounded AI-driven API probe generator using ``ReinwrightAPIClient``."""

    def __init__(
        self,
        client: ReinwrightAPIClient,
        provider: LLMProvider,
        *,
        oracle_guard_mode: OracleGuardMode = "strict",
        on_oracle_event: Callable[[OracleGuardEvent], None] | None = None,
    ) -> None:
        super().__init__(
            client, provider, oracle_guard_mode=oracle_guard_mode, on_oracle_event=on_oracle_event
        )

    def _dispatch(self, effect: tuple[Any, ...]) -> Any:
        if effect[0] == "extract":
            return self._provider.extract(
                prompt=effect[1],
                json_schema=effect[2],
                snapshot=effect[3],
                include_screenshot=False,
            )
        if effect[0] == "request":
            return self._client.request(effect[1], effect[2], params=effect[3], json=effect[4])
        raise AssertionError(f"Unknown explorer effect: {effect[0]!r}")  # pragma: no cover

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
        return _run_gen_sync(
            self._gen_explore(
                goal,
                allowed_methods=allowed_methods,
                allowed_paths=allowed_paths,
                max_requests=max_requests,
                seed_context=seed_context,
                max_rejections=max_rejections,
                max_llm_calls=max_llm_calls,
            ),
            self._dispatch,
        )


class AsyncAIAPIExplorer(_BaseAPIExplorer):
    """Bounded native async AI-driven API probe generator ("AI Probes, Human Judges")."""

    def __init__(
        self,
        client: AsyncReinwrightAPIClient | ReinwrightAPIClient | Any,
        provider: LLMProvider | Any,
        *,
        oracle_guard_mode: OracleGuardMode = "strict",
        on_oracle_event: Callable[[OracleGuardEvent], Any] | None = None,
    ) -> None:
        super().__init__(
            client, provider, oracle_guard_mode=oracle_guard_mode, on_oracle_event=on_oracle_event
        )

    async def _adispatch(self, effect: tuple[Any, ...]) -> Any:
        if effect[0] == "extract":
            aextract_fn = getattr(self._provider, "aextract", None)
            if callable(aextract_fn):
                res = aextract_fn(
                    prompt=effect[1],
                    json_schema=effect[2],
                    snapshot=effect[3],
                    include_screenshot=False,
                )
                return (await res) if inspect.isawaitable(res) else res
            return await asyncio.to_thread(
                self._provider.extract,
                prompt=effect[1],
                json_schema=effect[2],
                snapshot=effect[3],
                include_screenshot=False,
            )
        if effect[0] == "request":
            req_fn: Any = self._client.request
            if inspect.iscoroutinefunction(req_fn) or isinstance(
                self._client, AsyncReinwrightAPIClient
            ):
                return await req_fn(effect[1], effect[2], params=effect[3], json=effect[4])
            raw = await asyncio.to_thread(
                req_fn, effect[1], effect[2], params=effect[3], json=effect[4]
            )
            return (await raw) if inspect.isawaitable(raw) else raw
        raise AssertionError(f"Unknown async explorer effect: {effect[0]!r}")  # pragma: no cover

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
        return await _run_gen_async(
            self._gen_explore(
                goal,
                allowed_methods=allowed_methods,
                allowed_paths=allowed_paths,
                max_requests=max_requests,
                seed_context=seed_context,
                max_rejections=max_rejections,
                max_llm_calls=max_llm_calls,
            ),
            self._adispatch,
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
