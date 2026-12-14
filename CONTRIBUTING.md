# Contributing to Reinwright

Thank you for your interest in contributing to **Reinwright**! Every contribution—bug reports, documentation improvements, new invariants, provider enhancements, or tests—helps make Zero-Trust AI E2E testing stronger.

## Core Design Principles

Before opening a PR, please keep Reinwright's core philosophy in mind:

1. **AI Drives, Human Judges (Zero-Trust):** Never introduce LLM-based pass/fail oracle APIs (such as `ai.assert_that()` or `ai.verify()`). All pass/fail decisions must remain 100% deterministic.
2. **Synchronous-First Pytest Ergonomics:** Public APIs stay synchronous to integrate cleanly with `pytest` and `playwright.sync_api`.
3. **Acyclic Subsystem Dependencies:**
   - `types.py`, `protocols.py`, `exceptions.py` — foundation layer (stdlib + `pydantic` only).
   - `core/` — depends only on foundation + `playwright` / `httpx` / `pillow`.
   - `reporter/` — depends only on foundation + stdlib.
   - `harness/` — depends on foundation; `plugin.py` and `cli.py` wire `core` and `reporter` together.
4. **Zero-Bloat Dependencies:** Prefer Python stdlib and existing minimal dependencies (`playwright`, `pydantic`, `httpx`, `pillow`) over adding heavyweight third-party libraries.
5. **Security & Privacy:** Never log, echo, or serialize LLM API keys into exceptions, evidence JSON, or HTML reports. Always HTML-escape untrusted DOM/network content in reports.

---

## Local Development Setup

Reinwright requires **Python 3.11+** and recommends [`uv`](https://docs.astral.sh/uv/) for fast, reproducible environments.

```bash
# Clone the repository
git clone https://github.com/reinwright/reinwright.git
cd reinwright

# Create virtual environment and install package + dev dependencies
uv venv
uv pip install -e ".[dev]"

# Optional: install Chromium if you plan to run live Playwright tests/examples
uv run playwright install chromium
```

Using standard `pip`:

```bash
python -m venv .venv
# Activate .venv (Linux/macOS: source .venv/bin/activate | Windows: .venv\Scripts\Activate.ps1)
pip install -e ".[dev]"
```

---

## Running Checks & Tests

All unit and integration tests run **100% offline** without network access or live LLM API keys (using `MockProvider`, `FakeBrowserDriver`, and `httpx.MockTransport`).

```bash
# Lint and check formatting / import order
uv run ruff check src tests examples

# Run the offline test suite
uv run pytest

# Generate and inspect a sample HTML Evidence Report
uv run python -c "from reinwright import TestEvidence, generate_html_report; print(generate_html_report([TestEvidence(test_name='smoke')], '.reinwright-report/smoke.html'))"
```

---

## Architecture Overview

- **`src/reinwright/types.py`**: Shared Pydantic v2 data contracts (`TestEvidence`, `StepRecord`, `NetworkRecord`, `InvariantConfig`, `VerificationReport`, etc.).
- **`src/reinwright/protocols.py`**: Structural Protocols (`LLMProvider`, `BrowserDriver`, `HarnessHook`, `EvidenceSink`).
- **`src/reinwright/core/`**:
  - `driver.py`: Synchronous `PlaywrightDriver` with runtime network/console/pageerror observers.
  - `grounding.py`: Set-of-Mark interactive element extraction and Pillow screenshot annotation.
  - `agent.py`: Bounded `AIDriver` (`ai.achieve`, `ai.read`).
  - `providers/`: Native `httpx` adapters for OpenAI, Anthropic, Gemini, plus deterministic `MockProvider`.
- **`src/reinwright/harness/`**:
  - `assertions.py`: `AssertionHarness` (invariants, network expectations, deterministic browser state checks).
  - `evaluator.py`: `ZeroTrustEvaluator` rendering deterministic `VerificationReport` judgments.
  - `plugin.py`: Native `pytest11` plugin (`ai` and `harness` fixtures + automatic teardown verification).
  - `cli.py`: `reinwright init` and `reinwright report` commands.
- **`src/reinwright/reporter/`**:
  - `html_report.py`: Self-contained single-file HTML5 Evidence Report generator (inline CSS/JS, base64 screenshots, SVG target overlays, XSS-safe escaping).
  - `summary.py`: JSON evidence save/load helpers and terminal summary formatter.

---

## Pull Request Guidelines

1. Branch from `main` using a descriptive branch name (e.g. `feat/network-header-matcher` or `fix/svg-overlay-scale`).
2. Add or update unit tests in `tests/` covering every behavior change, especially failure paths and edge cases.
3. Ensure `ruff check src tests examples` and `pytest` pass with zero warnings or errors.
4. Keep commits focused, written in English, and explain the *why* in your PR description.
5. Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
