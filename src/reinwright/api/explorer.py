"""Zero-Trust AI API explorer ("AI Probes, Human Judges").

The explorer uses an untrusted ``LLMProvider`` to propose bounded API probes
against ``ReinwrightAPIClient``, deterministically enforcing ``allowed_methods``,
``allowed_paths``, and ``max_requests`` before any HTTP call is dispatched.
It intentionally provides NO ``assert_that()`` or ``verify()`` oracle.
"""

from __future__ import annotations

import fnmatch
import json
import posixpath
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import unquote, urlparse

import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

from reinwright.api.client import ReinwrightAPIClient
from reinwright.exceptions import AIOracleForbiddenError
from reinwright.oracle_guard import OracleGuardMode, validate_no_ai_oracle
from reinwright.protocols import LLMProvider
from reinwright.types import (
    APIExploreConfig,
    APIExploreReport,
    NetworkRecord,
    OracleGuardEvent,
    PageSnapshot,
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


def _has_unsafe_path_syntax(raw_path: str) -> bool:
    """Detect backslashes, null bytes, or dot-segment traversal (raw or percent-encoded)."""
    if "\\" in raw_path or "\x00" in raw_path:
        return True
    parsed = urlparse(raw_path.strip())
    decoded = unquote(parsed.path)
    if "\\" in decoded or "\x00" in decoded:
        return True
    return any(seg == ".." for seg in decoded.split("/"))


def _normalize_path(raw_path: str) -> str:
    parsed = urlparse(raw_path.strip())
    decoded = unquote(parsed.path) or "/"
    if not decoded.startswith("/"):
        decoded = f"/{decoded}"
    normalized = posixpath.normpath(decoded)
    if not normalized.startswith("/"):
        normalized = f"/{normalized}"
    return normalized


def _is_path_allowed(raw_path: str, allowed_paths: Sequence[str]) -> bool:
    if not allowed_paths:
        return True
    norm_path = _normalize_path(raw_path)
    for pattern in allowed_paths:
        norm_pattern = _normalize_path(pattern)
        if norm_path == norm_pattern:
            return True
        if fnmatch.fnmatchcase(norm_path, norm_pattern):
            return True
        if "*" not in norm_pattern and "?" not in norm_pattern:
            trimmed = norm_pattern.rstrip("/")
            if trimmed and (norm_path == trimmed or norm_path.startswith(f"{trimmed}/")):
                return True
    return False


def _format_probe_snapshot(
    *,
    base_url: str,
    config: APIExploreConfig,
    requests_sent: int,
    history_lines: Sequence[str],
    seed_context: str | None,
) -> PageSnapshot:
    lines: list[str] = [
        f"Goal: {config.goal}",
        f"Base URL: {base_url or '(relative)'}",
        f"Allowed Methods: {', '.join(config.allowed_methods) or '(none)'}",
        f"Allowed Paths: {', '.join(config.allowed_paths) if config.allowed_paths else '(any)'}",
        f"Remaining Budget: {config.max_requests - requests_sent} / {config.max_requests}",
    ]
    if seed_context:
        lines.append(f"Seed Context: {seed_context}")
    if history_lines:
        lines.append("Probe History:")
        lines.extend(f"  - {entry}" for entry in history_lines[-10:])
    else:
        lines.append("Probe History: (none yet)")

    return PageSnapshot(
        url=base_url or "api://explorer",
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

    def _enforce_oracle_guard(
        self,
        prompt: str,
        *,
        entrypoint: str = "ai_api.explore",
    ) -> None:
        mode = self.oracle_guard_mode
        if mode == "off":
            return
        if mode == "warn":
            if self._on_oracle_event is not None:
                try:
                    validate_no_ai_oracle(prompt, entrypoint=entrypoint, mode="strict")
                except AIOracleForbiddenError as exc:
                    self._on_oracle_event(
                        OracleGuardEvent(
                            entrypoint=exc.entrypoint,
                            matched_rule=exc.matched_rule,
                            prompt_excerpt=exc.prompt_excerpt,
                            suggestion=exc.suggestion,
                            mode="warn",
                        )
                    )
            validate_no_ai_oracle(prompt, entrypoint=entrypoint, mode="warn")
            return

        try:
            validate_no_ai_oracle(prompt, entrypoint=entrypoint, mode=mode)
        except AIOracleForbiddenError as exc:
            if self._on_oracle_event is not None:
                self._on_oracle_event(
                    OracleGuardEvent(
                        entrypoint=exc.entrypoint,
                        matched_rule=exc.matched_rule,
                        prompt_excerpt=exc.prompt_excerpt,
                        suggestion=exc.suggestion,
                        mode="strict",
                    )
                )
            raise

    def explore(
        self,
        goal: str,
        *,
        allowed_methods: Sequence[str] = ("GET",),
        allowed_paths: Sequence[str] = (),
        max_requests: int = 10,
        seed_context: str | None = None,
    ) -> APIExploreReport:
        """Probe API endpoints toward *goal* within deterministic safety guardrails."""
        self._enforce_oracle_guard(goal, entrypoint="ai_api.explore")
        if seed_context and seed_context.strip():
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
        endpoints_probed: list[str] = []
        records: list[NetworkRecord] = []
        history_lines: list[str] = []
        stopped_reason = "max_requests_reached"

        while requests_sent < config.max_requests:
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
            raw_proposal = self._provider.extract(
                prompt=prompt,
                json_schema=probe_schema,
                snapshot=snapshot,
                include_screenshot=False,
            )

            try:
                proposal = _APIProbeProposal.model_validate(raw_proposal)
            except ValidationError as exc:
                stopped_reason = f"invalid_proposal: {exc.error_count()} validation error(s)"
                break

            if proposal.done:
                stopped_reason = proposal.reason or "completed"
                break

            if not proposal.method or not proposal.path:
                stopped_reason = "invalid_proposal: missing method or path"
                break

            method = proposal.method.strip().upper()
            raw_path = proposal.path.strip()

            # Deterministic policy enforcement BEFORE dispatching any HTTP call
            if method not in allowed_methods_set:
                stopped_reason = f"disallowed_method:{method}"
                break

            parsed_target = urlparse(raw_path)
            if parsed_target.scheme or parsed_target.netloc:
                if not base_netloc or parsed_target.netloc != base_netloc:
                    stopped_reason = f"disallowed_host:{parsed_target.netloc or raw_path}"
                    break
                if (
                    parsed_target.scheme
                    and base_scheme
                    and parsed_target.scheme.lower() != base_scheme
                ):
                    stopped_reason = f"disallowed_scheme:{parsed_target.scheme.lower()}"
                    break

            if _has_unsafe_path_syntax(raw_path):
                stopped_reason = f"disallowed_path:{raw_path}"
                break

            norm_path = _normalize_path(raw_path)
            if not _is_path_allowed(norm_path, config.allowed_paths):
                stopped_reason = f"disallowed_path:{norm_path}"
                break

            dispatch_path = (
                f"{norm_path}?{parsed_target.query}" if parsed_target.query else norm_path
            )
            requests_sent += 1
            endpoints_probed.append(f"{method} {norm_path}")

            try:
                response = self._client.request(
                    method,
                    dispatch_path,
                    params=proposal.query or None,
                    json=proposal.json_body,
                )
            except httpx.HTTPError as exc:
                if self._client.records:
                    records.append(self._client.records[-1])
                history_lines.append(f"{method} {raw_path} -> ERROR ({exc})")
                continue

            records.append(response.record)
            body_preview = ""
            if response.body is not None:
                try:
                    rendered = json.dumps(response.body, ensure_ascii=False)
                except TypeError:
                    rendered = str(response.body)
                body_preview = rendered[:200]
            elif response.text:
                body_preview = response.text[:200]
            history_lines.append(f"{method} {raw_path} -> {response.status_code} ({body_preview})")

        return APIExploreReport(
            goal=config.goal,
            requests_sent=requests_sent,
            endpoints_probed=endpoints_probed,
            stopped_reason=stopped_reason,
            records=records,
        )


__all__ = ["AIAPIExplorer"]
