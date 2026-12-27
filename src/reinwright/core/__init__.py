"""Core browser actuator, Set-of-Mark grounding, and native LLM provider adapters."""

from __future__ import annotations

from reinwright.core.agent import AIDriver
from reinwright.core.async_agent import AsyncAIDriver
from reinwright.core.async_driver import AsyncPlaywrightDriver
from reinwright.core.compiler import (
    CompiledTestSpec,
    EjectOptions,
    EjectResult,
    compile_cache_to_playwright,
    compile_steps_to_playwright,
    resolve_playwright_locator,
)
from reinwright.core.driver import (
    DEVICE_PROFILES,
    PlaywrightDriver,
    build_device_context_options,
    resolve_device_profile,
)
from reinwright.core.grounding import (
    draw_action_marker,
    draw_som_overlay,
    extract_page_snapshot,
    extract_page_snapshot_async,
    format_marks_for_prompt,
)
from reinwright.core.providers import (
    DEFAULT_MODELS,
    MODEL_PRICING_PER_1M,
    AnthropicProvider,
    AsyncBaseHTTPProvider,
    GeminiProvider,
    MockProvider,
    OllamaProvider,
    OpenAIProvider,
    create_async_provider,
    create_provider,
    estimate_cost_usd,
)
from reinwright.core.replay_cache import (
    ReplayCacheStore,
    compute_mark_similarity,
    element_fingerprint,
    find_matching_mark,
)
from reinwright.core.visual import compare_screenshots

__all__ = [
    "AIDriver",
    "AnthropicProvider",
    "AsyncAIDriver",
    "AsyncBaseHTTPProvider",
    "AsyncPlaywrightDriver",
    "CompiledTestSpec",
    "DEFAULT_MODELS",
    "DEVICE_PROFILES",
    "EjectOptions",
    "EjectResult",
    "GeminiProvider",
    "MODEL_PRICING_PER_1M",
    "MockProvider",
    "OllamaProvider",
    "OpenAIProvider",
    "PlaywrightDriver",
    "ReplayCacheStore",
    "build_device_context_options",
    "compare_screenshots",
    "compile_cache_to_playwright",
    "compile_steps_to_playwright",
    "compute_mark_similarity",
    "create_async_provider",
    "create_provider",
    "draw_action_marker",
    "draw_som_overlay",
    "element_fingerprint",
    "estimate_cost_usd",
    "extract_page_snapshot",
    "extract_page_snapshot_async",
    "find_matching_mark",
    "format_marks_for_prompt",
    "resolve_device_profile",
    "resolve_playwright_locator",
]
