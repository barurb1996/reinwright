"""Native LLM provider adapters and factory for Reinwright."""

from __future__ import annotations

import os

import httpx

from reinwright.core.providers.anthropic import (
    DEFAULT_ANTHROPIC_MODEL,
    AnthropicProvider,
)
from reinwright.core.providers.async_base import AsyncBaseHTTPProvider
from reinwright.core.providers.base import (
    MODEL_PRICING_PER_1M,
    estimate_cost_usd,
)
from reinwright.core.providers.gemini import (
    DEFAULT_GEMINI_MODEL,
    GeminiProvider,
)
from reinwright.core.providers.mock import MockProvider
from reinwright.core.providers.ollama import (
    DEFAULT_OLLAMA_MODEL,
    OllamaProvider,
)
from reinwright.core.providers.openai import (
    DEFAULT_OPENAI_MODEL,
    OpenAIProvider,
)
from reinwright.exceptions import ProviderError
from reinwright.protocols import AsyncLLMProvider, LLMProvider
from reinwright.types import ProviderConfig, ProviderName

DEFAULT_MODELS: dict[ProviderName, str] = {
    ProviderName.OPENAI: DEFAULT_OPENAI_MODEL,
    ProviderName.ANTHROPIC: DEFAULT_ANTHROPIC_MODEL,
    ProviderName.GEMINI: DEFAULT_GEMINI_MODEL,
    ProviderName.OLLAMA: DEFAULT_OLLAMA_MODEL,
    ProviderName.MOCK: "mock",
}


def _detect_provider_from_env() -> ProviderName:
    """Resolve provider name from `REINWRIGHT_PROVIDER` or first available API key."""
    explicit = os.environ.get("REINWRIGHT_PROVIDER")
    if explicit:
        try:
            return ProviderName(explicit.strip().lower())
        except ValueError as exc:
            raise ProviderError(
                f"Unknown REINWRIGHT_PROVIDER value: {explicit!r}. "
                f"Supported: {', '.join(p.value for p in ProviderName)}.",
                provider=explicit,
            ) from exc

    if os.environ.get("OPENAI_API_KEY"):
        return ProviderName.OPENAI
    if os.environ.get("ANTHROPIC_API_KEY"):
        return ProviderName.ANTHROPIC
    if os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"):
        return ProviderName.GEMINI
    if os.environ.get("OLLAMA_HOST"):
        return ProviderName.OLLAMA
    return ProviderName.OPENAI


def _resolve_provider_config(
    config: ProviderConfig | None,
) -> tuple[ProviderName, ProviderConfig]:
    """Normalize `ProviderConfig` or resolve defaults from environment variables."""
    if config is None:
        provider_name = _detect_provider_from_env()
        effective_config = ProviderConfig(
            provider=provider_name,
            model=os.environ.get("REINWRIGHT_MODEL") or None,
        )
        return provider_name, effective_config

    raw_provider = config.provider
    try:
        provider_name = (
            raw_provider
            if isinstance(raw_provider, ProviderName)
            else ProviderName(str(raw_provider).strip().lower())
        )
    except ValueError as exc:
        raise ProviderError(
            f"Unknown LLM provider: {raw_provider!r}. "
            f"Supported: {', '.join(p.value for p in ProviderName)}.",
            provider=str(raw_provider),
        ) from exc

    model = config.model or os.environ.get("REINWRIGHT_MODEL") or None
    effective_config = (
        config.model_copy(update={"provider": provider_name, "model": model})
        if model != config.model or not isinstance(raw_provider, ProviderName)
        else config
    )
    return provider_name, effective_config


def create_provider(
    config: ProviderConfig | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
    async_transport: httpx.AsyncBaseTransport | None = None,
) -> LLMProvider:
    """Instantiate an LLM provider (supporting both sync and native async methods)."""
    provider_name, effective_config = _resolve_provider_config(config)

    if provider_name == ProviderName.MOCK:
        return MockProvider()
    if provider_name == ProviderName.OPENAI:
        return OpenAIProvider(
            effective_config, transport=transport, async_transport=async_transport
        )
    if provider_name == ProviderName.ANTHROPIC:
        return AnthropicProvider(
            effective_config, transport=transport, async_transport=async_transport
        )
    if provider_name == ProviderName.GEMINI:
        return GeminiProvider(
            effective_config, transport=transport, async_transport=async_transport
        )
    if provider_name == ProviderName.OLLAMA:
        return OllamaProvider(
            effective_config, transport=transport, async_transport=async_transport
        )

    raise ProviderError(
        f"Unsupported LLM provider: {provider_name!r}",
        provider=str(provider_name),
    )


def create_async_provider(
    config: ProviderConfig | None = None,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    async_transport: httpx.AsyncBaseTransport | None = None,
) -> AsyncLLMProvider:
    """Instantiate an `AsyncLLMProvider` from `ProviderConfig` or environment defaults."""
    resolved_async_transport = async_transport if async_transport is not None else transport
    provider_name, effective_config = _resolve_provider_config(config)

    if provider_name == ProviderName.MOCK:
        return MockProvider()
    if provider_name == ProviderName.OPENAI:
        return OpenAIProvider(effective_config, async_transport=resolved_async_transport)
    if provider_name == ProviderName.ANTHROPIC:
        return AnthropicProvider(effective_config, async_transport=resolved_async_transport)
    if provider_name == ProviderName.GEMINI:
        return GeminiProvider(effective_config, async_transport=resolved_async_transport)
    if provider_name == ProviderName.OLLAMA:
        return OllamaProvider(effective_config, async_transport=resolved_async_transport)

    raise ProviderError(
        f"Unsupported LLM provider: {provider_name!r}",
        provider=str(provider_name),
    )


__all__ = [
    "AnthropicProvider",
    "AsyncBaseHTTPProvider",
    "DEFAULT_MODELS",
    "GeminiProvider",
    "MODEL_PRICING_PER_1M",
    "MockProvider",
    "OllamaProvider",
    "OpenAIProvider",
    "create_async_provider",
    "create_provider",
    "estimate_cost_usd",
]
