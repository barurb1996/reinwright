# Changelog

All notable changes to **Reinwright** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-14

### Added
- **Zero-Trust Architecture ("AI Drives, Human Judges")**:
  - Strict separation between untrusted AI browser actuation (`AIDriver`) and deterministic human verification (`AssertionHarness` + `ZeroTrustEvaluator`), deliberately omitting LLM-as-a-judge assertion APIs.
  - Shared Pydantic v2 contract models (`types.py`), structural Protocols (`protocols.py`), and typed exception hierarchy (`exceptions.py`).
- **Core AI Actuator, Grounding & Native Providers (`reinwright.core`)**:
  - Synchronous `PlaywrightDriver` with real-time network, console error, and uncaught page error observation.
  - Set-of-Mark DOM + Accessibility element grounding and Pillow screenshot annotation (`draw_action_marker`).
  - Bounded `AIDriver.achieve()` driving loop with `max_steps` and wall-clock timeout enforcement.
  - Typed `AIDriver.read(prompt, schema)` sensor powered by Pydantic v2 `TypeAdapter` supporting both `BaseModel` subclasses and Python primitives/generics.
  - Zero-bloat native `httpx` LLM provider adapters for OpenAI, Anthropic Claude, and Google Gemini, plus deterministic `MockProvider` for offline testing.
- **Human Assertion Harness, Pytest Plugin & CLI (`reinwright.harness`)**:
  - `AssertionHarness` with runtime invariants (`no_console_errors`, `no_page_errors`, `no_5xx`, `no_4xx`, `max_failed_requests`, `allowed_domains`, `forbidden_url_patterns`, `max_step_duration_ms`).
  - Declarative `expect_network()` contracts with Pydantic v2 `request_schema` / `response_schema` validation and custom validators.
  - Deterministic browser state assertions (`expect_url`, `expect_title`, `expect_cookie`, `expect_local_storage`, `expect_text`, `record_assertion`).
  - Native `pytest11` plugin (`ai` and `harness` fixtures, lazy browser startup, CLI options, automatic teardown Zero-Trust verification, session report export).
  - `reinwright init` and `reinwright report` CLI commands built on Python stdlib `argparse`.
- **Standalone HTML5 Evidence Report & Summary (`reinwright.reporter`)**:
  - Single-file self-contained HTML5 Evidence Report (inline CSS + minimal vanilla JS, light/dark toggle, test filtering, click-to-zoom screenshot modal, pixel-accurate SVG action overlays, sensitive input masking, network payload inspection, Zero-Trust oracle table, full XSS escaping).
  - JSON evidence persistence (`save_evidence`, `load_evidence`) and plain-text terminal summary (`format_terminal_summary`).
- **Testing, Examples & CI**:
  - 100% offline unit & integration test suite and ready-to-run live E2E examples (`saucedemo`, `the-internet`, `todomvc`).
  - GitHub Actions CI workflow covering Python 3.11 and 3.12 (`ruff check`, offline `pytest`, and HTML report verification).
