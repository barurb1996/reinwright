# Starter: MCP Coding-Agent Verification Gate (`reinwright mcp`)

Connect **Reinwright v3.0.0** to **Claude Code**, **Cursor**, or **Antigravity** over stdio using the official Python `mcp` SDK so your coding agent verifies changes deterministically at **`$0.00` LLM cost**.

## 1. Install the Official MCP Extra

```bash
pip install "reinwright[mcp]"
# Add [web] as well if you want live Chromium checks in `verify_url`
pip install "reinwright[mcp,web]" && playwright install chromium
```

> In Reinwright v3.0.0, `reinwright mcp` relies exclusively on the official `mcp` SDK and exposes **4 focused Verification Gate tools** (`verify_url`, `verify_flow`, `diff_api_contract`, `inspect_failure`).

## 2. Copy a Client Configuration

- **Claude Code:** Copy [`claude_code_mcp.json`](claude_code_mcp.json) to `.mcp.json` in your project root.
- **Cursor:** Copy [`cursor_mcp.json`](cursor_mcp.json) to `.cursor/mcp.json`.

## 3. Closed-Loop Agent Verification

1. **`verify_url`** — Check a running page for HTTP 4xx/5xx, `console.error`, `pageerror`, `axe-core` WCAG, security headers, and Core Web Vitals.
2. **`verify_flow`** — Run a deterministic pytest flow (try the included sample test below) with streaming progress notifications and Playwright Trace capture on failure:
   ```bash
   pytest examples/starters/mcp_coding_agent/test_checkout_flow.py -v
   ```
3. **`diff_api_contract`** — Compare OpenAPI 3.0/3.1 specs or recorded API traffic against a baseline to catch breaking changes.
4. **`inspect_failure`** — Turn `.reinwright-report/evidence.json` into redacted root-cause diagnostics and prioritized fixes.
