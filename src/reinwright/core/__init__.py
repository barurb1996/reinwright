"""Core browser actuator, Set-of-Mark grounding, and native LLM provider adapters."""

from __future__ import annotations

from reinwright.core.agent import AIDriver
from reinwright.core.driver import PlaywrightDriver
from reinwright.core.grounding import (
    draw_action_marker,
    draw_som_overlay,
    extract_page_snapshot,
    format_marks_for_prompt,
)
from reinwright.core.providers import (
    DEFAULT_MODELS,
    MODEL_PRICING_PER_1M,
    AnthropicProvider,
    GeminiProvider,
    MockProvider,
    OllamaProvider,
    OpenAIProvider,
    create_provider,
    estimate_cost_usd,
)
from reinwright.core.replay_cache import ReplayCacheStore
from reinwright.core.visual import compare_screenshots

__all__ = [
    "AIDriver",
    "AnthropicProvider",
    "DEFAULT_MODELS",
    "GeminiProvider",
    "MODEL_PRICING_PER_1M",
    "MockProvider",
    "OllamaProvider",
    "OpenAIProvider",
    "PlaywrightDriver",
    "ReplayCacheStore",
    "compare_screenshots",
    "create_provider",
    "draw_action_marker",
    "draw_som_overlay",
    "extract_page_snapshot",
    "format_marks_for_prompt",
    "estimate_cost_usd",
]
