# Reinwright

**Zero-Trust AI E2E testing for Python — *"AI Drives, Human Judges."***

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![CI](https://github.com/reinwright/reinwright/actions/workflows/ci.yml/badge.svg)](https://github.com/reinwright/reinwright/actions/workflows/ci.yml)
[![Pytest Plugin](https://img.shields.io/badge/pytest-plugin-0A9EDC?logo=pytest&logoColor=white)](https://docs.pytest.org/)

> **AI clicks through the UI so you never write fragile CSS/XPath selectors again.**
> **Deterministic Python code, runtime browser invariants, and Pydantic v2 contracts render every PASS/FAIL verdict.**

---

## The Manifesto: "AI Drives, Human Judges"

End-to-end browser testing is trapped between two bad options:

1. **Traditional selector-driven tests (CSS / XPath / brittle locators)** break every time a designer tweaks a class name, wraps a button in a `<div>`, or refactors a component library. Teams burn hours fixing test plumbing instead of shipping features.
2. **"AI-everything" tools (`aiAssert`, `aiVerify`, LLM-as-a-judge)** swing too far in the other direction. Letting a vision model grade its own homework invites **silent false positives**: an LLM happily reports *"Checkout looks successful!"* while a `500 Internal Server Error` fired in the background, an uncaught `TypeError` broke analytics, or the API silently dropped a required field.

**Reinwright enforces a strict Zero-Trust separation of powers:**

- **Untrusted AI Actuator (`ai`)**: `ai.achieve(goal)` navigates and interacts with the browser via Set-of-Mark visual + DOM grounding, and `ai.read(prompt, schema)` acts strictly as a typed data sensor validated by Pydantic v2.
  - **There is deliberately NO `ai.assert_that()` or `ai.verify()` API.**
  - `ai.achieve()` returning `GoalResult(completed=True)` **never** means a test passed—it only means the clicker stopped clicking.
- **Deterministic Human Oracle (`harness`)**: Observes the real Playwright runtime directly (HTTP traffic, `console.error`, uncaught `pageerror`, URL, cookies, `localStorage`, DOM text), validates API payloads against strict **Pydantic v2** schemas, and automatically runs Zero-Trust verification at `pytest` teardown so forgetting `harness.verify()` can never create a silent pass.
- **Audit-Grade Evidence Report**: Every test run emits a **100% self-contained single-file HTML5 Evidence Report** with embedded base64 screenshots, SVG click/action markers, captured network payloads, `ai.read()` sensor records, and a full Zero-Trust PASS/FAIL oracle table.

---

## How Reinwright Compares

| Capability | **Reinwright** | Playwright | Midscene | Stagehand | Shortest / Magnitude |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Selectors Required** | **Zero** (Set-of-Mark + Vision) | Manual CSS / ARIA / TestIDs | Natural language | Natural language + DOM | Natural language |
| **Pass / Fail Oracle** | **100% Deterministic Human Code** | Deterministic | LLM (`aiAssert`) + code | Hybrid / LLM | Primarily LLM |
| **Hallucination Risk in Verdicts** | **Zero** (AI cannot judge) | Zero | High on `aiAssert` | Medium–High | High |
| **Network + Pydantic v2 Contracts** | **Built-in (`expect_network`)** | Manual interception | No | No | No |
| **Background Runtime Invariants** | **Built-in** (`console`, `pageerror`, 5xx/4xx, domains) | Manual listeners | No | No | Limited |
| **Multi-LLM Support** | **Native REST (`httpx`)**: OpenAI, Anthropic, Gemini + Mock | N/A | Multi-provider | OpenAI / Anthropic | Anthropic / Multi |
| **Self-Contained HTML Evidence Report** | **Yes** (single HTML file, embedded PNGs + SVG markers + network + oracle) | Trace Viewer / HTML report | Report UI | Logging | Basic logs |
| **Ecosystem** | **Native Python + `pytest` plugin** | JS / Python / .NET / Java | JS / TS | JS / TS | JS / TS |

---

## Quickstart

### 1. Install Reinwright & Chromium

Using [`uv`](https://docs.astral.sh/uv/) (recommended):

```bash
uv add --dev reinwright
uv run playwright install chromium
```

Or with `pip`:

```bash
pip install reinwright
playwright install chromium
```

### 2. Configure an LLM Provider

Reinwright ships with zero-bloat native `httpx` adapters for **OpenAI**, **Anthropic Claude**, and **Google Gemini**—no bloated multi-SDK dependency conflicts. Set **one** API key:

```bash
# OpenAI (default provider, default model: gpt-4o-mini)
export OPENAI_API_KEY="sk-..."

# Or Anthropic Claude (default model: claude-3-5-sonnet-latest)
export REINWRIGHT_PROVIDER="anthropic"
export ANTHROPIC_API_KEY="sk-ant-..."

# Or Google Gemini (default model: gemini-2.5-flash)
export REINWRIGHT_PROVIDER="gemini"
export GEMINI_API_KEY="..."
```

### 3. Scaffold & Run Your First Test

```bash
reinwright init
pytest --reinwright-provider openai
```

After the run, open `.reinwright-report/report.html` in any browser for the full interactive Zero-Trust Evidence Report.

---

## Examples

### Full Zero-Trust Checkout Test (Driving + Typed Sensing + Network Contracts + Invariants)

Zero CSS selectors. Zero AI assertions. 100% deterministic verification.

```python
from pydantic import BaseModel, Field


class OrderRequest(BaseModel):
    item_id: str
    quantity: int = Field(ge=1)


class OrderResponse(BaseModel):
    order_id: str
    status: str
    total_cents: int = Field(gt=0)


class CartSummary(BaseModel):
    item_count: int
    subtotal: float
    tax: float
    total: float


def test_checkout_flow(ai, harness):
    # 1. Configure deterministic runtime invariants (enforced automatically!)
    harness.invariants(
        no_console_errors=True,
        no_page_errors=True,
        no_5xx=True,
        no_4xx=True,
        allowed_domains=["shop.example.com", "api.shop.example.com"],
    )

    # 2. Register strict Pydantic v2 network contracts
    harness.expect_network(
        r"/api/v1/orders$",
        method="POST",
        status=201,
        request_schema=OrderRequest,
        response_schema=OrderResponse,
        response_validator=lambda body: body["status"] == "confirmed",
        description="Order creation API returns confirmed 201 payload",
    )

    # 3. Let the untrusted AI drive the browser (no selectors!)
    ai.achieve("Go to https://shop.example.com, log in as demo@example.com / demo123, and add the Pro Keyboard to the cart")
    ai.achieve("Open the cart and review the order summary")

    # 4. Use AI strictly as a typed sensor validated by Pydantic v2
    summary = ai.read("Extract item count, subtotal, tax, and total from the cart summary", schema=CartSummary)
    assert summary.item_count == 1
    assert round(summary.subtotal + summary.tax, 2) == round(summary.total, 2)

    # 5. Complete checkout
    ai.achieve("Click Complete Order and wait for the confirmation screen")

    # 6. Deterministic browser state assertions (queried directly from Playwright)
    harness.expect_url("/order-confirmed")
    harness.expect_text("Thank you for your order")
    harness.expect_cookie("session_id", exists=True)
    harness.expect_local_storage("cart_items", value="[]")

    # 7. Explicit verification (also runs automatically at pytest teardown!)
    harness.verify()
```

### Typed Primitive Extraction (`ai.read`)

`ai.read()` uses Pydantic's `TypeAdapter`, so `schema` can be any Pydantic `BaseModel` **or** any Python primitive/generic (`int`, `float`, `str`, `bool`, `list[str]`, `dict[str, float]`):

```python
unread_count = ai.read("How many unread notifications are shown in the top bar?", schema=int)
assert unread_count == 3

visible_tags = ai.read("List all filter chip labels currently active", schema=list[str])
assert "In Stock" in visible_tags
```

### What a Zero-Trust Failure Looks Like

Even if the AI actuator reports `GoalResult(completed=True)`, Reinwright rejects the test when any runtime invariant or network contract fails:

```text
FAILED tests/test_checkout.py::test_checkout_flow - reinwright.exceptions.InvariantViolationError:
Zero-Trust verification failed (2 violation(s)):
  • [invariant:no_console_errors] Captured 1 console error(s): TypeError: Cannot read properties of undefined (reading 'trackPurchase')
  • [network:Order creation API returns confirmed 201 payload] Response schema validation failed for OrderResponse:
      total_cents: Input should be greater than 0 (got 0)
```

And the terminal summary points straight to the standalone HTML report:

```text
========================================================================
Reinwright Zero-Trust Evidence Summary (AI Drives, Human Judges)
========================================================================
Tests: 3 total | 2 passed | 1 failed | 0 error | Zero-Trust violations: 1
Activity: 14 AI steps | 29 network calls | Duration: 18.42s
------------------------------------------------------------------------
[PASS] tests/test_login.py::test_valid_login  (steps=4, checks=3/3, net=8, invariants_broken=0, 4.81s)
[PASS] tests/test_cart.py::test_add_item  (steps=5, checks=2/2, net=10, invariants_broken=0, 6.12s)
[ZERO-TRUST FAIL] tests/test_checkout.py::test_checkout_flow  (steps=5, checks=4/5, net=11, invariants_broken=1, 7.49s)
    -> [invariant:no_console_errors] Captured 1 console error(s)...
    -> [network:Order creation API returns confirmed 201 payload] Response schema validation failed...
------------------------------------------------------------------------
HTML Evidence Report: /path/to/.reinwright-report/report.html
```

---

## CLI & Pytest Options Reference

### CLI Commands

```bash
# Scaffold starter test + .env.example in the current directory (or target path)
reinwright init [DIRECTORY] [--force]

# Render a standalone HTML Evidence Report from saved JSON evidence and print terminal summary
reinwright report <EVIDENCE_JSON_OR_DIR> [--output report.html] [--title "My Suite"]
```

### Pytest Plugin Options

Reinwright registers automatically as a native `pytest11` plugin providing the `ai`, `harness`, `reinwright_driver`, `reinwright_provider_config`, and `reinwright_agent_config` fixtures. Playwright is launched **lazily**—plain unit tests that do not request Reinwright fixtures incur zero browser startup cost.

| Flag | Default / Env Var | Description |
| :--- | :--- | :--- |
| `--reinwright-provider` | `REINWRIGHT_PROVIDER` or `openai` | LLM backend: `openai`, `anthropic`, `gemini`, or `mock` |
| `--reinwright-model` | `REINWRIGHT_MODEL` or provider default | Model override (e.g. `gpt-4o`, `claude-3-5-sonnet-latest`, `gemini-2.5-flash`) |
| `--reinwright-api-key` | Provider env var | Explicit API key override (never logged or written to reports) |
| `--reinwright-base-url` | Provider default | Custom OpenAI/Anthropic/Gemini-compatible API endpoint |
| `--reinwright-browser` | `chromium` | Playwright browser engine: `chromium`, `firefox`, or `webkit` |
| `--reinwright-headed` | `False` | Run browser in visible headed mode |
| `--reinwright-max-steps` | `15` | Default max AI actions per `ai.achieve()` call |
| `--reinwright-timeout` | `90.0` | Default wall-clock timeout (seconds) per `ai.achieve()` call |
| `--reinwright-report-dir` | `.reinwright-report` | Output directory for `evidence.json` and `report.html` |
| `--reinwright-no-auto-verify` | `False` | Disable automatic `harness.verify()` at test teardown |

---

## Architecture

Reinwright maintains a strict, acyclic 4-layer architecture:

```text
src/reinwright/
├── types.py          # Shared Pydantic v2 contracts (zero internal deps)
├── protocols.py      # Structural Protocols: LLMProvider, BrowserDriver, HarnessHook, EvidenceSink
├── exceptions.py     # ZeroTrustViolationError, InvariantViolationError, NetworkContractError, ...
├── core/             # Untrusted AI actuator, Set-of-Mark grounding, PlaywrightDriver, httpx LLM adapters
├── harness/          # Deterministic AssertionHarness, ZeroTrustEvaluator, pytest plugin, CLI
└── reporter/         # Self-contained HTML5 Evidence Report, JSON persistence, terminal summary
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the complete specification and data-flow diagram.

---

## Contributing & License

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for local development setup with `uv`, linting with `ruff`, and running the 100% offline test suite.

Released under the [MIT License](LICENSE).
