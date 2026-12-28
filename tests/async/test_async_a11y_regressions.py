"""Regression tests for AsyncAssertionHarness.audit_a11y (v2.1.0)."""

from __future__ import annotations

import asyncio
import builtins
import sys
import types
from typing import Any

import pytest

from reinwright.harness.async_harness import AsyncAssertionHarness
from reinwright.types import A11yImpact


class _FakeFrame:
    def __init__(self, name: str = "child") -> None:
        self.name = name
        self.evaluated: list[str] = []

    async def evaluate(self, script: str) -> None:
        self.evaluated.append(script)


class _FakeAsyncPage:
    def __init__(self, url: str = "https://app.example.com/checkout") -> None:
        self.url = url
        self.main_frame = _FakeFrame("main")
        self.child_frame = _FakeFrame("embed")
        self.frames = [self.main_frame, self.child_frame]

    def on(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def remove_listener(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    async def evaluate(self, script: str, *_args: Any) -> Any:
        return None


def _install_fake_async_axe(
    monkeypatch: pytest.MonkeyPatch,
    recorded_calls: list[dict[str, Any]],
    response_payload: dict[str, Any] | None = None,
) -> None:
    payload = response_payload or {"violations": [], "passes": [{"id": "image-alt"}]}

    class _FakeAxeResults:
        def __init__(self, resp: dict[str, Any]) -> None:
            self.response = resp

    class _FakeAsyncAxe:
        axe_script = "/* fake axe-core script */"

        async def run(
            self,
            page: Any,
            *,
            context: Any = None,
            options: Any = None,
        ) -> _FakeAxeResults:
            recorded_calls.append({"page": page, "context": context, "options": options})
            return _FakeAxeResults(payload)

    pkg = types.ModuleType("axe_playwright_python")
    sub = types.ModuleType("axe_playwright_python.async_playwright")
    sub.Axe = _FakeAsyncAxe  # type: ignore[attr-defined]
    pkg.async_playwright = sub  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "axe_playwright_python", pkg)
    monkeypatch.setitem(sys.modules, "axe_playwright_python.async_playwright", sub)


class TestAsyncHarnessAuditA11yV21:
    def test_include_frames_false_propagates_to_axe_options_and_skips_frame_injection(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        recorded: list[dict[str, Any]] = []
        _install_fake_async_axe(monkeypatch, recorded)

        page = _FakeAsyncPage()
        harness = AsyncAssertionHarness(test_name="test_async_a11y_no_frames")
        harness._page = page

        report = asyncio.run(
            harness.audit_a11y(
                include_frames=False,
                tags=["wcag21aa"],
                context="#main",
                min_impact=A11yImpact.SERIOUS,
            )
        )

        assert report.passed is True
        assert report.url == "https://app.example.com/checkout"
        assert page.child_frame.evaluated == []
        assert len(recorded) == 1
        assert recorded[0]["context"] == "#main"
        assert recorded[0]["options"]["iframes"] is False
        assert recorded[0]["options"]["runOnly"] == {"type": "tag", "values": ["wcag21aa"]}
        assert "violations" in recorded[0]["options"]["resultTypes"]
        assert "passes" in recorded[0]["options"]["resultTypes"]

    def test_include_frames_true_injects_child_frames_and_keeps_iframes_enabled(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        recorded: list[dict[str, Any]] = []
        _install_fake_async_axe(
            monkeypatch,
            recorded,
            response_payload={
                "violations": [
                    {
                        "id": "image-alt",
                        "impact": "serious",
                        "tags": ["wcag21a"],
                        "help": "Images must have alternate text",
                        "nodes": [{"target": ["img.hero"], "html": "<img class='hero'>"}],
                    }
                ],
                "passes": [],
            },
        )

        page = _FakeAsyncPage()
        harness = AsyncAssertionHarness(test_name="test_async_a11y_with_frames")
        harness._page = page

        report = asyncio.run(harness.audit_a11y(include_frames=True))

        assert report.passed is False
        assert len(report.violations) == 1
        assert report.violations[0].rule_id == "image-alt"
        assert page.child_frame.evaluated == ["/* fake axe-core script */"]
        assert page.main_frame.evaluated == []
        assert len(recorded) == 1
        assert "iframes" not in recorded[0]["options"]
        assert len(harness.sync_harness._a11y_reports) == 1

    def test_minimal_engine_rejected_with_value_error(self) -> None:
        page = _FakeAsyncPage()
        harness = AsyncAssertionHarness(test_name="test_async_a11y_rejects_minimal")
        harness._page = page

        with pytest.raises(ValueError, match="only 'axe'"):
            asyncio.run(harness.audit_a11y(engine="minimal"))  # type: ignore[arg-type]

    def test_missing_axe_raises_actionable_import_error_without_minimal_hint(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_import = builtins.__import__

        def _block_axe(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "axe_playwright_python" or name.startswith("axe_playwright_python."):
                raise ImportError("No module named 'axe_playwright_python'")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", _block_axe)

        page = _FakeAsyncPage()
        harness = AsyncAssertionHarness(test_name="test_async_a11y_missing_extra")
        harness._page = page

        with pytest.raises(ImportError) as exc_info:
            asyncio.run(harness.audit_a11y())

        msg = str(exc_info.value)
        assert 'pip install "reinwright[a11y]"' in msg
        assert "minimal" not in msg.lower()
