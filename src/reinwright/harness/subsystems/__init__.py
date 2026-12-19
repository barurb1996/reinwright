"""Lazily-instantiated subsystems backing :class:`AssertionHarness`."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from reinwright.harness.subsystems.audits import AuditsSubsystem
    from reinwright.harness.subsystems.chaos import ChaosSubsystem
    from reinwright.harness.subsystems.contracts import ContractsSubsystem
    from reinwright.harness.subsystems.network import NetworkSubsystem
    from reinwright.harness.subsystems.oracles import OraclesSubsystem

_SUBSYSTEM_EXPORTS: dict[str, tuple[str, str]] = {
    "AuditsSubsystem": ("reinwright.harness.subsystems.audits", "AuditsSubsystem"),
    "ChaosSubsystem": ("reinwright.harness.subsystems.chaos", "ChaosSubsystem"),
    "ContractsSubsystem": ("reinwright.harness.subsystems.contracts", "ContractsSubsystem"),
    "NetworkSubsystem": ("reinwright.harness.subsystems.network", "NetworkSubsystem"),
    "OraclesSubsystem": ("reinwright.harness.subsystems.oracles", "OraclesSubsystem"),
}


def __getattr__(name: str) -> Any:
    spec = _SUBSYSTEM_EXPORTS.get(name)
    if spec is not None:
        mod_name, attr_name = spec
        mod = importlib.import_module(mod_name)
        val = getattr(mod, attr_name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "AuditsSubsystem",
    "ChaosSubsystem",
    "ContractsSubsystem",
    "NetworkSubsystem",
    "OraclesSubsystem",
]
