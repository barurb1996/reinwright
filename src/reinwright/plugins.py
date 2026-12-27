"""Plugin API and entry-point registry for Reinwright ("AI Drives & Probes, Human Judges").

Foundation module importing ONLY stdlib, ``reinwright.types``, and ``reinwright.protocols``.
External packages (such as ``reinwright-mobile``) register under the
``reinwright.plugins`` entry-point group to contribute:

- Platform driver factories (e.g. ``"android"``, ``"ios"``)
- Evidence extension collectors (`TestEvidence.extensions`)
- Deterministic runtime invariant checks (`InvariantViolation`)
- HTML5 report body/tab sections (`PluginHTMLSection`)
- SARIF 2.1.0 entries (`PluginSARIFEntry`)
- Action system prompt addenda
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from importlib.metadata import entry_points
from typing import Any, Literal, Protocol, runtime_checkable

from reinwright.protocols import BrowserDriver
from reinwright.types import (
    InvariantConfig,
    InvariantViolation,
    PageSnapshot,
    TestEvidence,
)

logger = logging.getLogger(__name__)

PLUGIN_ENTRY_POINT_GROUP = "reinwright.plugins"


@dataclass(slots=True)
class PluginHTMLSection:
    """HTML5 fragment contributed by a Reinwright plugin for a test card."""

    section_id: str
    title: str
    html: str
    placement: Literal["body", "tab"] = "body"
    badge_count: int | str = ""


@dataclass(slots=True)
class PluginSARIFEntry:
    """SARIF 2.1.0 finding entry contributed by a Reinwright plugin."""

    rule_id: str
    rule_name: str
    short_description: str
    message: str
    level: Literal["error", "warning", "note"] = "error"
    tags: list[str] = field(default_factory=list)
    uri: str = ""
    properties: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class ReinwrightPlugin(Protocol):
    """Structural contract implemented by Reinwright plugins."""

    name: str
    version: str
    platforms: Mapping[str, Callable[..., BrowserDriver]]

    def collect_evidence_extensions(
        self,
        driver: Any,
        existing_extensions: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Collect plugin-owned evidence data to merge into ``TestEvidence.extensions``."""
        ...

    def evaluate_invariants(
        self,
        evidence: TestEvidence,
        config: InvariantConfig,
    ) -> list[InvariantViolation]:
        """Deterministically evaluate plugin-owned invariants against *evidence*."""
        ...

    def render_html_sections(self, evidence: TestEvidence) -> list[PluginHTMLSection]:
        """Render optional HTML5 test-card body or tab sections for *evidence*."""
        ...

    def map_sarif_results(self, evidence: TestEvidence) -> list[PluginSARIFEntry]:
        """Emit SARIF 2.1.0 finding entries for plugin-owned checks in *evidence*."""
        ...

    def prompt_addendum(self, snapshot: PageSnapshot | None = None) -> str | None:
        """Return an optional action system prompt addendum for *snapshot*."""
        ...


class BaseReinwrightPlugin:
    """Convenience base class implementing :class:`ReinwrightPlugin` defaults."""

    name: str = "unnamed"
    version: str = "0.0.0"
    platforms: Mapping[str, Callable[..., BrowserDriver]] = {}

    def get_driver_factories(self) -> Mapping[str, Callable[..., BrowserDriver]]:
        """Return platform-name -> driver-factory mapping for this plugin."""
        return dict(self.platforms)

    def collect_evidence_extensions(
        self,
        driver: Any,
        existing_extensions: Mapping[str, Any],
    ) -> dict[str, Any]:
        return {}

    def evaluate_invariants(
        self,
        evidence: TestEvidence,
        config: InvariantConfig,
    ) -> list[InvariantViolation]:
        return []

    def render_html_sections(self, evidence: TestEvidence) -> list[PluginHTMLSection]:
        return []

    def map_sarif_results(self, evidence: TestEvidence) -> list[PluginSARIFEntry]:
        return []

    def prompt_addendum(self, snapshot: PageSnapshot | None = None) -> str | None:
        return None


_REGISTRY_LOCK = threading.RLock()
_MANUAL_PLUGINS: dict[str, ReinwrightPlugin] = {}
_DISCOVERED_PLUGINS: dict[str, ReinwrightPlugin] | None = None
_SUPPRESSED_DISCOVERED: set[str] = set()


def _instantiate_entry_point(ep: Any) -> ReinwrightPlugin | None:
    try:
        loaded = ep.load()
        plugin = loaded() if isinstance(loaded, type) else loaded
        if not getattr(plugin, "name", None):
            logger.warning("Ignoring Reinwright plugin entry point %r without a name", ep.name)
            return None
        return plugin
    except Exception as exc:
        logger.warning("Failed to load Reinwright plugin entry point %r: %s", ep.name, exc)
        return None


def _get_plugin_platforms(plugin: Any) -> Mapping[str, Callable[..., BrowserDriver]]:
    getter = getattr(plugin, "get_driver_factories", None)
    if callable(getter):
        raw = getter()
        if isinstance(raw, Mapping):
            return raw
    platforms = getattr(plugin, "platforms", None)
    if isinstance(platforms, Mapping):
        return platforms
    return {}


def _merge_extension_dicts(
    base: Mapping[str, Any],
    updates: Mapping[str, Any],
) -> dict[str, Any]:
    merged = dict(base)
    for key, val in updates.items():
        if isinstance(merged.get(key), dict) and isinstance(val, Mapping):
            merged[key] = {**merged[key], **val}
        else:
            merged[key] = val
    return merged


def discover_plugins(*, reload: bool = False) -> tuple[ReinwrightPlugin, ...]:
    """Discover installed plugins via ``importlib.metadata.entry_points``."""
    global _DISCOVERED_PLUGINS
    with _REGISTRY_LOCK:
        if _DISCOVERED_PLUGINS is None or reload:
            discovered: dict[str, ReinwrightPlugin] = {}
            eps = entry_points(group=PLUGIN_ENTRY_POINT_GROUP)
            for ep in sorted(eps, key=lambda item: item.name):
                plugin = _instantiate_entry_point(ep)
                if plugin is not None:
                    discovered[plugin.name] = plugin
            _DISCOVERED_PLUGINS = discovered
            if reload:
                _SUPPRESSED_DISCOVERED.clear()
        return tuple(
            plugin
            for name, plugin in _DISCOVERED_PLUGINS.items()
            if name not in _SUPPRESSED_DISCOVERED
        )


def register_plugin(plugin: ReinwrightPlugin) -> None:
    """Register *plugin* explicitly in the in-process registry (overrides matching entry point)."""
    name = getattr(plugin, "name", "")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Plugin must define a non-empty string 'name' attribute.")
    with _REGISTRY_LOCK:
        _MANUAL_PLUGINS[name] = plugin
        _SUPPRESSED_DISCOVERED.discard(name)


def unregister_plugin(name: str) -> None:
    """Remove plugin *name* from the active registry."""
    with _REGISTRY_LOCK:
        _MANUAL_PLUGINS.pop(name, None)
        if _DISCOVERED_PLUGINS is not None and name in _DISCOVERED_PLUGINS:
            _SUPPRESSED_DISCOVERED.add(name)


def clear_registered_plugins() -> None:
    """Clear all manually registered plugins and reset entry-point discovery cache."""
    global _DISCOVERED_PLUGINS
    with _REGISTRY_LOCK:
        _MANUAL_PLUGINS.clear()
        _DISCOVERED_PLUGINS = None
        _SUPPRESSED_DISCOVERED.clear()


def get_plugins() -> tuple[ReinwrightPlugin, ...]:
    """Return all active plugins (discovered entry points merged with manual registrations)."""
    with _REGISTRY_LOCK:
        discovered = {plugin.name: plugin for plugin in discover_plugins()}
        discovered.update(_MANUAL_PLUGINS)
        return tuple(discovered.values())


def get_platform_driver_factory(platform_name: str) -> Callable[..., BrowserDriver] | None:
    """Look up a registered driver factory by case-insensitive *platform_name*."""
    target = platform_name.strip().lower()
    if not target:
        return None
    for plugin in reversed(get_plugins()):
        for name, factory in _get_plugin_platforms(plugin).items():
            if name.strip().lower() == target:
                return factory
    return None


def list_registered_platforms() -> tuple[str, ...]:
    """Return sorted unique platform names registered across active plugins."""
    names: set[str] = set()
    for plugin in get_plugins():
        for name in _get_plugin_platforms(plugin):
            cleaned = name.strip().lower()
            if cleaned:
                names.add(cleaned)
    return tuple(sorted(names))


def get_plugin_prompt_addenda(snapshot: PageSnapshot | None = None) -> list[str]:
    """Collect non-empty action prompt addenda from all active plugins."""
    addenda: list[str] = []
    for plugin in get_plugins():
        fn = getattr(plugin, "prompt_addendum", None)
        if not callable(fn):
            continue
        try:
            text = fn(snapshot)
        except Exception as exc:
            logger.warning("Plugin %r prompt_addendum() failed: %s", plugin.name, exc)
            continue
        if isinstance(text, str) and text.strip():
            addenda.append(text.strip())
    return addenda


def collect_plugin_extensions(
    driver: Any,
    existing: Mapping[str, Any],
) -> dict[str, Any]:
    """Invoke every active plugin's ``collect_evidence_extensions`` and return merged updates.

    Collector exceptions are recorded under ``_plugin_errors`` so
    :func:`evaluate_plugin_invariants` fails closed instead of silently passing.
    """
    merged = dict(existing)
    for plugin in get_plugins():
        fn = getattr(plugin, "collect_evidence_extensions", None)
        if not callable(fn):
            continue
        try:
            updates = fn(driver, dict(merged))
        except Exception as exc:
            logger.warning(
                "Plugin %r collect_evidence_extensions() failed: %s",
                plugin.name,
                exc,
            )
            err_map = (
                dict(merged.get("_plugin_errors") or {})
                if isinstance(merged.get("_plugin_errors"), Mapping)
                else {}
            )
            err_map[str(plugin.name)] = f"{type(exc).__name__}: {exc}"
            merged["_plugin_errors"] = err_map
            continue
        if isinstance(updates, Mapping) and updates:
            merged = _merge_extension_dicts(merged, updates)
    return merged


def evaluate_plugin_invariants(
    evidence: TestEvidence,
    config: InvariantConfig,
) -> list[InvariantViolation]:
    """Run every active plugin's ``evaluate_invariants`` deterministically (fail-closed)."""
    violations: list[InvariantViolation] = []
    raw_collector_errors = evidence.extensions.get("_plugin_errors")
    if isinstance(raw_collector_errors, Mapping):
        for plugin_name, err_text in raw_collector_errors.items():
            violations.append(
                InvariantViolation(
                    rule=f"plugin_error:{plugin_name}",
                    message=f"Plugin {plugin_name!r} failed during evidence collection: {err_text}",
                    details={"plugin": str(plugin_name), "stage": "collect_evidence_extensions"},
                )
            )
    for plugin in get_plugins():
        fn = getattr(plugin, "evaluate_invariants", None)
        if not callable(fn):
            continue
        try:
            items = fn(evidence, config)
        except Exception as exc:
            logger.warning("Plugin %r evaluate_invariants() failed: %s", plugin.name, exc)
            violations.append(
                InvariantViolation(
                    rule=f"plugin_error:{plugin.name}",
                    message=f"Plugin {plugin.name!r} evaluate_invariants() raised {type(exc).__name__}: {exc}",
                    details={"plugin": str(plugin.name), "stage": "evaluate_invariants"},
                )
            )
            continue
        if items:
            violations.extend(items)
    return violations


def render_plugin_html_sections(evidence: TestEvidence) -> list[PluginHTMLSection]:
    """Collect HTML5 test-card sections from all active plugins."""
    sections: list[PluginHTMLSection] = []
    for plugin in get_plugins():
        fn = getattr(plugin, "render_html_sections", None)
        if not callable(fn):
            continue
        try:
            items = fn(evidence)
        except Exception as exc:
            logger.warning("Plugin %r render_html_sections() failed: %s", plugin.name, exc)
            continue
        if items:
            sections.extend(items)
    return sections


def collect_plugin_sarif_entries(evidence: TestEvidence) -> list[PluginSARIFEntry]:
    """Collect SARIF 2.1.0 entries from all active plugins."""
    entries: list[PluginSARIFEntry] = []
    for plugin in get_plugins():
        fn = getattr(plugin, "map_sarif_results", None)
        if not callable(fn):
            continue
        try:
            items = fn(evidence)
        except Exception as exc:
            logger.warning("Plugin %r map_sarif_results() failed: %s", plugin.name, exc)
            continue
        if items:
            entries.extend(items)
    return entries


__all__ = [
    "PLUGIN_ENTRY_POINT_GROUP",
    "BaseReinwrightPlugin",
    "PluginHTMLSection",
    "PluginSARIFEntry",
    "ReinwrightPlugin",
    "clear_registered_plugins",
    "collect_plugin_extensions",
    "collect_plugin_sarif_entries",
    "discover_plugins",
    "evaluate_plugin_invariants",
    "get_platform_driver_factory",
    "get_plugin_prompt_addenda",
    "get_plugins",
    "list_registered_platforms",
    "register_plugin",
    "render_plugin_html_sections",
    "unregister_plugin",
]
