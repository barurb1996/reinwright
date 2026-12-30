const CODE_SNIPPETS = {
  backend: `from reinwright import AssertionHarness, ReinwrightAPIClient
from reinwright.api.client import bearer_auth
from reinwright.types import AuthMatrixCase

def test_orders_zero_trust_backend(harness: AssertionHarness, tmp_path):
    harness.invariants(no_5xx=True, no_secret_leaks=True)

    with harness.mock_upstream(profile="flaky_503", seed=7, failure_rate=0.5) as up:
        up.route("POST", "/charges", status=200, json_body={"id": "chg_1"})
        app = create_asgi_app(db_path=tmp_path / "app.db", upstream_url=up.url)

        with ReinwrightAPIClient.from_asgi(
            app,
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        ) as api:
            # 1. OWASP API #1 BOLA / IDOR Matrix -> emits SARIF CRITICAL
            harness.expect_auth_matrix(
                api,
                [
                    AuthMatrixCase(
                        method="GET",
                        path="/orders/ord-100",
                        expected_statuses={"anonymous": {401}, "user_a": {200}, "user_b": {403, 404}},
                    )
                ],
                roles={
                    "anonymous": {},
                    "user_a": bearer_auth("tok-alice"),
                    "user_b": bearer_auth("tok-bob"),
                },
            )
            # 2. 5-Way Synchronized Concurrency / Idempotency Race Probe
            harness.expect_idempotent(
                api,
                "POST",
                "/payments",
                concurrency=5,
                json_body={"amount_cents": 4900},
                idempotency_key="idem-1",
            )
            # 3. Eventual Consistency SQLite Polling Oracle
            resp = api.post(
                "/orders",
                json={"item": "pro", "amount_cents": 4900, "currency": "USD"},
                headers=bearer_auth("tok-alice"),
            ).expect_status(201)
            harness.expect_sql_row(
                tmp_path / "app.db",
                "SELECT status FROM orders WHERE id = ?",
                (resp.body["id"],),
                expected={"status": "paid"},
                timeout_s=2.0,
            )`,

  dropin: `# Zero-config drop-in on any existing pytest-playwright test (sync or async):
#   pytest --reinwright-zero-trust --reinwright-trace=on-failure

def test_existing_playwright_with_zero_trust(page, harness):
    """Drop-in 1-line Zero-Trust guard ($0.00, +1.5 ms ± 42.6 ms SD in S8, N=9)."""
    harness.attach(page).invariants(
        no_5xx=True,
        no_page_errors=True,
        no_console_errors=True,
        no_secret_leaks=True,
    )

    page.goto("https://your-app.example.com/checkout")
    page.get_by_role("button", name="Pay Now").click()
    # Async tests also supported via async_harness (AsyncAssertionHarness):
    #   async_harness.attach_async_page(async_page)`,

  e2e: `from pydantic import BaseModel

class CheckoutTotals(BaseModel):
    subtotal: float
    tax: float
    total: float

def test_self_healing_checkout(ai, harness):
    """0 CSS/XPath selectors · Record once ($0.0367) -> Replay at $0.0000 (6.51s wall / 1.54s in-test)."""
    harness.invariants(no_5xx=True, no_page_errors=True, no_console_errors=True)

    ai.achieve("Log in as standard_user, sort cheapest first, add 2 cheapest items to cart")
    ai.achieve("Open cart and proceed to checkout overview", until_url="checkout-step-two.html")

    totals = ai.read("Extract subtotal, tax, and total", schema=CheckoutTotals)
    harness.require_url("checkout-step-two.html")
    assert round(totals.subtotal + totals.tax, 2) == totals.total
    # AI Oracle Guard (strict by default) rejects LLM-as-Judge prompts like "verify checkout worked"!`,

  ollama: `from reinwright import ProviderConfig, ProviderName
from reinwright.core.providers.ollama import OllamaProvider

provider = OllamaProvider(
    ProviderConfig(
        provider=ProviderName.OLLAMA,
        model="llama3.2-vision",
        ollama_num_ctx=8192,            # Prevents silent SoM prompt truncation
        ollama_keep_alive="15m",        # Keeps local model hot across test suite
        compress_vision_jpeg="auto",    # Auto-JPEG > 16 KB screenshots
    )
)
# Grammar-constrained JSON Schema in /api/chat "format" (auto-fallback to "json" on HTTP 400)`,

  cli: `# 1. Zero-config drop-in on any existing Playwright suite (sync or async) with traces on failure
pytest --reinwright-zero-trust --reinwright-trace=on-failure

# 2. Eject recorded replay caches into standalone Playwright tests (sync or --async, --no-harness)
reinwright eject .reinwright-cache/ --check

# 3. Track flakiness & LLM cost regressions across runs (offline HTML5 + SVG dashboard)
reinwright trends --history reports/*/evidence.json --format html -o trends.html --fail-on-flaky

# 4. Emit GitHub PR Markdown summary & SARIF 2.1.0 Code Scanning report
pytest --reinwright-sarif=results.sarif --reinwright-junit=junit.xml
reinwright summary --format markdown --no-fail >> "$GITHUB_STEP_SUMMARY"

# 5. Start MCP Verification Gate Server (official mcp SDK via reinwright[mcp]; 3 tools)
reinwright mcp`
};

async function init() {
  const res = await fetch("data/benchmarks.json");
  const data = await res.json();

  renderE2EChart(data.e2e_contenders, "gt");
  renderCode("backend");

  document.querySelectorAll("[data-e2e-metric]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-e2e-metric]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderE2EChart(data.e2e_contenders, btn.dataset.e2eMetric);
    });
  });

  document.querySelectorAll("[data-code-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-code-tab]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderCode(btn.dataset.codeTab);
    });
  });

  document.getElementById("copy-install").addEventListener("click", (e) => {
    const cmd = document.querySelector(".install-box code")?.textContent?.trim() || 'uv add --dev "reinwright[all]"';
    copyText(cmd, e.currentTarget);
  });
  document.getElementById("copy-code").addEventListener("click", (e) => {
    copyText(document.getElementById("code-display").textContent, e.currentTarget);
  });
}

function copyText(text, btn) {
  navigator.clipboard?.writeText(text).then(() => {
    const orig = btn.textContent;
    btn.textContent = "Copied!";
    setTimeout(() => { btn.textContent = orig; }, 1400);
  });
}

function renderE2EChart(contenders, metric) {
  const el = document.getElementById("e2e-chart");
  const rows = contenders.map((c) => {
    let val = 0;
    let maxVal = 100;
    let label = "";
    let barClass = c.highlight ? "rw" : "mid";

    if (metric === "gt") {
      val = c.gt_accuracy;
      maxVal = 100;
      label = `${c.gt_accuracy.toFixed(1)}%`;
      barClass = c.highlight ? "rw" : val > 0 ? "warn" : "muted";
    } else if (metric === "fp") {
      val = c.silent_fp;
      maxVal = 100;
      label = `${c.silent_fp.toFixed(1)}% FP`;
      barClass = c.highlight ? "rw" : val >= 50 ? "warn" : "mid";
    } else if (metric === "replay") {
      val = c.s1_replay_s;
      maxVal = Math.max(...contenders.map((x) => x.s1_replay_s));
      const timingLabel = c.timing_mode === "in-process" ? "in-proc" : "wall";
      const innerNote = c.s1_replay_inner_s ? ` (${c.s1_replay_inner_s.toFixed(2)}s in-test)` : "";
      label = `${c.s1_replay_s.toFixed(2)}s ${timingLabel}${innerNote} ($${c.s1_replay_usd.toFixed(4)})`;
      barClass = c.highlight ? "rw" : val > 10 ? "warn" : "mid";
    } else if (metric === "pkgs") {
      val = c.core_pkgs;
      maxVal = Math.max(...contenders.map((x) => x.core_pkgs));
      label = `${c.core_pkgs} pkgs`;
      barClass = c.highlight ? "rw" : val > 20 ? "warn" : "mid";
    }
    const pct = maxVal > 0 ? Math.max(val > 0 ? 4 : 0, (val / maxVal) * 100) : 0;
    return { name: c.name, highlight: c.highlight, pct, label, barClass };
  });

  el.innerHTML = rows
    .map(
      (r) => `
      <div class="chart-row">
        <div class="chart-name ${r.highlight ? "highlight" : ""}">${escapeHtml(r.name)}</div>
        <div class="bar-track">
          <div class="bar-fill ${r.barClass}" style="width: ${r.pct.toFixed(1)}%"></div>
        </div>
        <div class="chart-val">${escapeHtml(r.label)}</div>
      </div>`
    )
    .join("");
}

function renderCode(key) {
  document.getElementById("code-display").textContent = CODE_SNIPPETS[key] || "";
}

function escapeHtml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

init();
