"""Core browser actuator, Set-of-Mark grounding, and native LLM provider adapters."""

from __future__ import annotations

from reinwright.core.agent import AIDriver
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
    format_marks_for_prompt,
)
from reinwright.core.mobile import (
    AppiumW3CDriver,
    FakeMobileDriver,
    MobileGrounding,
    annotate_mobile_screenshot,
    detect_mobile_platform,
    extract_page_text_from_xml,
    parse_android_bounds,
    parse_mobile_xml,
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
from reinwright.core.replay_cache import (
    ReplayCacheStore,
    compute_mark_similarity,
    element_fingerprint,
    find_matching_mark,
)
from reinwright.core.visual import compare_screenshots, default_mobile_mask_regions

__all__ = [
    "AIDriver",
    "AnthropicProvider",
    "AppiumW3CDriver",
    "CompiledTestSpec",
    "DEFAULT_MODELS",
    "DEVICE_PROFILES",
    "EjectOptions",
    "EjectResult",
    "FakeMobileDriver",
    "GeminiProvider",
    "MODEL_PRICING_PER_1M",
    "MobileGrounding",
    "MockProvider",
    "OllamaProvider",
    "OpenAIProvider",
    "PlaywrightDriver",
    "ReplayCacheStore",
    "annotate_mobile_screenshot",
    "build_device_context_options",
    "compare_screenshots",
    "compile_cache_to_playwright",
    "compile_steps_to_playwright",
    "compute_mark_similarity",
    "create_provider",
    "default_mobile_mask_regions",
    "detect_mobile_platform",
    "draw_action_marker",
    "draw_som_overlay",
    "element_fingerprint",
    "estimate_cost_usd",
    "extract_page_snapshot",
    "extract_page_text_from_xml",
    "find_matching_mark",
    "format_marks_for_prompt",
    "parse_android_bounds",
    "parse_mobile_xml",
    "resolve_device_profile",
    "resolve_playwright_locator",
]
