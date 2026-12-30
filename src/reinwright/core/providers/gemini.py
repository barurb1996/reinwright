"""Native Google Gemini `generateContent` REST vision + JSON provider using `httpx`."""

from __future__ import annotations

import copy
import os
from collections.abc import Callable
from typing import Any

import httpx

from reinwright.core.providers.async_base import _StructuredHTTPProvider
from reinwright.core.providers.base import detect_image_media_type
from reinwright.exceptions import ProviderError
from reinwright.types import ActionType, AgentAction, ProviderConfig

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
THINKING_MIN_MAX_OUTPUT_TOKENS = 4096
_UNSET: Any = object()
_GEMINI_UNSUPPORTED_SCHEMA_KEYS: frozenset[str] = frozenset(
    {
        "$defs",
        "definitions",
        "$schema",
        "$id",
        "additionalProperties",
        "title",
        "default",
        "examples",
    }
)


def _normalize_gemini_model_name(model: str) -> str:
    normalized = model.strip().lower()
    if "/" in normalized:
        normalized = normalized.rsplit("/", 1)[-1]
    return normalized


def _default_thinking_budget(model: str) -> int | None:
    """Return a fast default `thinkingBudget` for `gemini-2.5-*` models, or `None` otherwise."""
    norm = _normalize_gemini_model_name(model)
    if not norm.startswith("gemini-2.5-"):
        return None
    if norm.startswith("gemini-2.5-pro"):
        # Gemini 2.5 Pro enforces a minimum non-zero thinking budget (128).
        return 128
    # Gemini 2.5 Flash / Flash-Lite support thinkingBudget=0 for fast JSON grounding.
    return 0


def _resolve_thinking_budget_from_env() -> Any:
    raw = os.environ.get("REINWRIGHT_GEMINI_THINKING_BUDGET")
    if raw is None or not raw.strip():
        return _UNSET
    cleaned = raw.strip().lower()
    if cleaned in ("none", "off", "unset"):
        return None
    try:
        return int(cleaned)
    except ValueError:
        return _UNSET


def _resolve_schema_ref(
    ref: str,
    defs: dict[str, Any],
) -> dict[str, Any] | None:
    if ref.startswith("#/$defs/"):
        name = ref[len("#/$defs/") :]
        target = defs.get(name)
        return copy.deepcopy(target) if isinstance(target, dict) else None
    if ref.startswith("#/definitions/"):
        name = ref[len("#/definitions/") :]
        target = defs.get(name)
        return copy.deepcopy(target) if isinstance(target, dict) else None
    return None


_SCALAR_TYPE_MAP = ((bool, "boolean"), (int, "integer"), (float, "number"), (str, "string"))


def _infer_json_scalar_type(val: Any) -> str | None:
    return next((t for cls, t in _SCALAR_TYPE_MAP if isinstance(val, cls)), None)


def _convert_gemini_schema_node(
    node: Any,
    defs: dict[str, Any],
    *,
    seen_refs: frozenset[str] = frozenset(),
) -> dict[str, Any] | None:
    if not isinstance(node, dict):
        return None

    if "$ref" in node:
        ref = str(node["$ref"])
        if ref in seen_refs:
            return None
        resolved = _resolve_schema_ref(ref, defs)
        if resolved is None:
            return None
        merged = {**resolved, **{k: v for k, v in node.items() if k != "$ref"}}
        return _convert_gemini_schema_node(merged, defs, seen_refs=seen_refs | {ref})

    if "anyOf" in node or "oneOf" in node:
        branches = node.get("anyOf") or node.get("oneOf")
        if not isinstance(branches, list) or not branches:
            return None
        non_null = [b for b in branches if not (isinstance(b, dict) and b.get("type") == "null")]
        has_null = len(non_null) < len(branches)
        if len(non_null) != 1:
            return None
        converted = _convert_gemini_schema_node(non_null[0], defs, seen_refs=seen_refs)
        if converted is None:
            return None
        if has_null:
            converted["nullable"] = True
        if isinstance(node.get("description"), str) and "description" not in converted:
            converted["description"] = node["description"]
        return converted

    if "allOf" in node:
        parts = node["allOf"]
        if not isinstance(parts, list) or len(parts) != 1:
            return None
        return _convert_gemini_schema_node(parts[0], defs, seen_refs=seen_refs)

    out: dict[str, Any] = {}
    nullable = bool(node.get("nullable", False))
    raw_type = node.get("type")
    if isinstance(raw_type, list):
        non_null_types = [t for t in raw_type if t != "null"]
        if "null" in raw_type:
            nullable = True
        if len(non_null_types) != 1:
            return None
        raw_type = non_null_types[0]

    if "const" in node and "enum" not in node:
        const_val = node["const"]
        if isinstance(const_val, str):
            out["enum"] = [const_val]
        if raw_type is None:
            raw_type = _infer_json_scalar_type(const_val)

    if raw_type is None:
        if "properties" in node:
            raw_type = "object"
        elif "items" in node:
            raw_type = "array"
        elif "enum" in node and isinstance(node["enum"], list):
            inferred = [_infer_json_scalar_type(v) for v in node["enum"] if v is not None]
            if not inferred or None in inferred or len(set(inferred)) != 1:
                return None
            raw_type = inferred[0]
        else:
            return None

    if raw_type == "null":
        return None

    out["type"] = str(raw_type)
    if nullable:
        out["nullable"] = True

    if isinstance(node.get("description"), str):
        out["description"] = node["description"]

    if "enum" in node and isinstance(node["enum"], list):
        enum_vals = [v for v in node["enum"] if v is not None]
        if len(enum_vals) < len(node["enum"]):
            out["nullable"] = True
        if enum_vals and all(isinstance(v, str) for v in enum_vals):
            out["enum"] = enum_vals

    if out["type"] == "object":
        raw_props = node.get("properties")
        if not isinstance(raw_props, dict) or not raw_props:
            # Gemini rejects `type: object` schemas with empty/missing `properties`.
            return None
        props: dict[str, Any] = {}
        for prop_name, prop_schema in raw_props.items():
            conv_prop = _convert_gemini_schema_node(prop_schema, defs, seen_refs=seen_refs)
            if conv_prop is None:
                return None
            props[prop_name] = conv_prop
        out["properties"] = props
        if isinstance(node.get("required"), list):
            req = [r for r in node["required"] if r in props]
            if req:
                out["required"] = req
    elif out["type"] == "array":
        raw_items = node.get("items")
        if raw_items is None:
            return None
        conv_items = _convert_gemini_schema_node(raw_items, defs, seen_refs=seen_refs)
        if conv_items is None:
            return None
        out["items"] = conv_items
        for bound_key in ("minItems", "maxItems"):
            if isinstance(node.get(bound_key), int):
                out[bound_key] = node[bound_key]
    elif out["type"] in ("integer", "number"):
        for num_key in ("minimum", "maximum"):
            if isinstance(node.get(num_key), (int, float)):
                out[num_key] = node[num_key]
    elif (
        out["type"] == "string"
        and isinstance(node.get("format"), str)
        and node["format"] in ("date-time", "enum")
    ):
        out["format"] = node["format"]

    for unsupported in _GEMINI_UNSUPPORTED_SCHEMA_KEYS:
        out.pop(unsupported, None)
    return out


def to_gemini_response_schema(json_schema: dict[str, Any]) -> dict[str, Any] | None:
    """Convert a JSON Schema into a Gemini-compatible OpenAPI `responseSchema`, or `None`."""
    if not isinstance(json_schema, dict) or not json_schema:
        return None
    defs: dict[str, Any] = {}
    if isinstance(json_schema.get("$defs"), dict):
        defs.update(json_schema["$defs"])
    if isinstance(json_schema.get("definitions"), dict):
        defs.update(json_schema["definitions"])
    return _convert_gemini_schema_node(json_schema, defs)


def _build_gemini_action_schema() -> dict[str, Any]:
    raw = copy.deepcopy(AgentAction.model_json_schema())
    converted = to_gemini_response_schema(raw)
    if converted is None:  # pragma: no cover
        raise RuntimeError("Failed to convert AgentAction schema for Gemini responseSchema.")
    converted["properties"]["action"] = {
        "type": "string",
        "enum": [a.value for a in ActionType],
    }
    return converted


_GEMINI_ACTION_SCHEMA: dict[str, Any] = _build_gemini_action_schema()
_GEMINI_BATCH_ACTION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "actions": {
            "type": "array",
            "items": _GEMINI_ACTION_SCHEMA,
            "minItems": 1,
        }
    },
    "required": ["actions"],
}


_GEMINI_SCHEMA_ERROR_MARKERS: tuple[str, ...] = (
    "responseschema",
    "response_schema",
    "response schema",
    "generationconfig.responseschema",
    "generation_config.response_schema",
    "invalid schema",
    "schema is invalid",
    "unsupported schema",
    "schema depth",
    "schema nesting",
    "too many states for serving",
    "only allowed for string type",
    "json_schema",
    "json schema",
)


def _is_response_schema_error(exc: ProviderError) -> bool:
    """Return True only when *exc* indicates a rejected Gemini `responseSchema`."""
    msg = str(exc).lower()
    return any(marker in msg for marker in _GEMINI_SCHEMA_ERROR_MARKERS)


class GeminiProvider(_StructuredHTTPProvider):
    """Native Google Gemini REST adapter implementing `LLMProvider` and `AsyncLLMProvider`."""

    provider_name = "gemini"

    def __init__(
        self,
        config: ProviderConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        async_transport: httpx.AsyncBaseTransport | None = None,
        max_retries: int | None = None,
        sleep_fn: Any = None,
        async_sleep_fn: Any = None,
        thinking_budget: int | None = _UNSET,
        use_response_schema: bool = True,
    ) -> None:
        api_key = (
            config.api_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        )
        if not api_key:
            raise ProviderError(
                "Gemini API key is missing. Set GEMINI_API_KEY (or GOOGLE_API_KEY) or pass ProviderConfig(api_key=...).",
                provider=self.provider_name,
            )
        model = config.model or DEFAULT_GEMINI_MODEL
        base_url = config.base_url or DEFAULT_GEMINI_BASE_URL
        super().__init__(
            config,
            api_key=api_key,
            model=model,
            base_url=base_url,
            transport=transport,
            async_transport=async_transport,
            max_retries=max_retries,
            sleep_fn=sleep_fn,
            async_sleep_fn=async_sleep_fn,
        )
        if thinking_budget is not _UNSET:
            self._thinking_budget: int | None = (
                int(thinking_budget) if thinking_budget is not None else None
            )
        else:
            env_budget = _resolve_thinking_budget_from_env()
            if env_budget is not _UNSET:
                self._thinking_budget = env_budget
            else:
                self._thinking_budget = _default_thinking_budget(model)
        self._use_response_schema = bool(use_response_schema)

    @property
    def thinking_budget(self) -> int | None:
        """Return the configured Gemini `thinkingBudget`, or `None` when omitted."""
        return self._thinking_budget

    def _build_generate_request(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        response_schema: dict[str, Any] | None = None,
    ) -> tuple[str, dict[str, str], dict[str, Any], dict[str, Any]]:
        parts: list[dict[str, Any]] = [{"text": user_prompt}]
        if screenshot_b64:
            parts.append(
                {
                    "inlineData": {
                        "mimeType": detect_image_media_type(screenshot_b64),
                        "data": screenshot_b64,
                    }
                }
            )

        effective_max_tokens = self.config.max_tokens
        if self._thinking_budget is not None and self._thinking_budget > 0:
            effective_max_tokens = max(
                effective_max_tokens,
                THINKING_MIN_MAX_OUTPUT_TOKENS,
                self._thinking_budget + 1024,
            )

        generation_config: dict[str, Any] = {
            "temperature": self.config.temperature,
            "maxOutputTokens": effective_max_tokens,
            "responseMimeType": "application/json",
        }
        if self._thinking_budget is not None:
            generation_config["thinkingConfig"] = {"thinkingBudget": self._thinking_budget}
        if self._use_response_schema and response_schema is not None:
            generation_config["responseSchema"] = response_schema

        payload: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": parts}],
            "generationConfig": generation_config,
        }
        headers = {
            "x-goog-api-key": self._api_key,
            "Content-Type": "application/json",
        }
        url = f"{self._base_url}/models/{self._model}:generateContent"
        return url, headers, payload, generation_config

    def _parse_generate_response(self, data: dict[str, Any]) -> str:
        usage = data.get("usageMetadata")
        if isinstance(usage, dict):
            raw_prompt_tokens = max(0, int(usage.get("promptTokenCount") or 0))
            cached_tokens = max(0, int(usage.get("cachedContentTokenCount") or 0))
            cached_tokens = min(cached_tokens, raw_prompt_tokens)
            uncached_prompt_tokens = max(0, raw_prompt_tokens - cached_tokens)
            candidates_tokens = max(0, int(usage.get("candidatesTokenCount") or 0))
            thoughts_tokens = max(0, int(usage.get("thoughtsTokenCount") or 0))
            completion_tokens = candidates_tokens + thoughts_tokens
            total_tokens = (
                int(usage["totalTokenCount"])
                if usage.get("totalTokenCount") is not None
                else (raw_prompt_tokens + completion_tokens)
            )
            self._record_usage(
                prompt_tokens=uncached_prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
                cache_read_tokens=cached_tokens,
            )
        else:
            self._clear_last_usage()

        prompt_feedback = data.get("promptFeedback")
        if isinstance(prompt_feedback, dict) and prompt_feedback.get("blockReason"):
            reason = self._redact_error_text(str(prompt_feedback["blockReason"]))[:200]
            raise ProviderError(
                f"Gemini API blocked prompt (promptFeedback.blockReason={reason!r}).",
                provider=self.provider_name,
            )

        candidates = data.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            raise ProviderError(
                "Gemini API response contained no candidates.",
                provider=self.provider_name,
            )
        candidate = candidates[0] if isinstance(candidates[0], dict) else {}
        finish_reason = candidate.get("finishReason")
        if finish_reason in ("SAFETY", "RECITATION", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII"):
            raise ProviderError(
                f"Gemini API response blocked (finishReason={finish_reason!r}).",
                provider=self.provider_name,
            )
        if finish_reason == "MAX_TOKENS":
            raise ProviderError(
                "Gemini API response was truncated (finishReason='MAX_TOKENS'); increase max_tokens.",
                provider=self.provider_name,
            )
        content = candidate.get("content")
        resp_parts = content.get("parts") if isinstance(content, dict) else None
        if not isinstance(resp_parts, list) or not resp_parts:
            raise ProviderError(
                "Gemini API response candidate contained no parts.",
                provider=self.provider_name,
            )

        text_chunks = [
            str(part.get("text", ""))
            for part in resp_parts
            if isinstance(part, dict) and "text" in part and not part.get("thought")
        ]
        combined = "".join(text_chunks).strip()
        if not combined:
            if any(isinstance(part, dict) and part.get("thought") for part in resp_parts):
                raise ProviderError(
                    "Gemini API response contained only thought parts and no final answer text.",
                    provider=self.provider_name,
                )
            raise ProviderError(
                "Gemini API response candidate contained empty text.",
                provider=self.provider_name,
            )
        return combined

    @staticmethod
    def _schema_fallback(
        payload: dict[str, Any], generation_config: dict[str, Any], exc: ProviderError
    ) -> dict[str, Any] | None:
        if (
            exc.status_code in (400, 422)
            and "responseSchema" in generation_config
            and _is_response_schema_error(exc)
        ):
            fallback_gen = dict(generation_config)
            fallback_gen.pop("responseSchema", None)
            fallback_payload = dict(payload)
            fallback_payload["generationConfig"] = fallback_gen
            return fallback_payload
        return None

    def _structured_request(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        **kwargs: Any,
    ) -> str:
        url, headers, payload, generation_config = self._build_generate_request(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            screenshot_b64=screenshot_b64,
            **kwargs,
        )
        return str(
            self._post_with_fallback(
                url,
                headers=headers,
                payload=payload,
                fallback_fn=lambda exc: self._schema_fallback(payload, generation_config, exc),
                parse_fn=self._parse_generate_response,
            )
        )

    async def _astructured_request(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        screenshot_b64: str | None,
        **kwargs: Any,
    ) -> str:
        url, headers, payload, generation_config = self._build_generate_request(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            screenshot_b64=screenshot_b64,
            **kwargs,
        )
        return str(
            await self._apost_with_fallback(
                url,
                headers=headers,
                payload=payload,
                fallback_fn=lambda exc: self._schema_fallback(payload, generation_config, exc),
                parse_fn=self._parse_generate_response,
            )
        )

    def _action_request_kwargs(self) -> dict[str, Any]:
        return {"response_schema": _GEMINI_ACTION_SCHEMA}

    def _batch_request_kwargs(self, max_actions: int) -> dict[str, Any]:
        del max_actions
        return {"response_schema": _GEMINI_BATCH_ACTION_SCHEMA}

    def _extract_request_kwargs(
        self, json_schema: dict[str, Any]
    ) -> tuple[dict[str, Any], Callable[[Any], Any] | None]:
        return {"response_schema": to_gemini_response_schema(json_schema)}, None
