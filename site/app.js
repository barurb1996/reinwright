const CODE_SNIPPETS = {
  backend: `from reinwright import AssertionHarness, AuthMatrixCase, ReinwrightAPIClient
from reinwright.api.client import bearer_auth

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
                roles={
                    "anonymous": {},
                    "user_a": bearer_auth("tok-alice"),
                    "user_b": bearer_auth("tok-bob"),
                },
                cases=[AuthMatrixCase(method="GET", path="/orders/ord-100",
                                      expected_statuses={"anonymous": {401}, "user_a": {200}, "user_b": {403, 404}})],
            )
            # 2. Deterministic OpenAPI 3.0/3.1 Fuzzer ($0.00, 0 LLM)
            harness.fuzz_openapi(api, "openapi.json", seed=42, headers=bearer_auth("tok-alice"))
            # 3. 5-Way Synchronized Concurrency / Idempotency Race Probe
            harness.expect_idempotent(api, "POST", "/payments", concurrency=5,
                                      json_body={"amount_cents": 4900}, idempotency_key="idem-1")
            # 4. Eventual Consistency SQLite Polling Oracle
            resp = api.post("/orders", json={"item": "pro", "amount_cents": 4900, "currency": "USD"},
                            headers=bearer_auth("tok-alice")).expect_status(201)
            harness.expect_sql_row(tmp_path / "app.db", "SELECT status FROM orders WHERE id = ?",
                                   (resp.body["id"],), expected={"status": "paid"}, timeout_s=2.0)
            # 5. Breaking Schema Drift Gate (update via --reinwright-update-contracts)
            harness.expect_schema_snapshot("contracts/orders_snapshot.json")`,

  dropin: `# Zero-config drop-in on any existing pytest-playwright test (sync or async):
#   pytest --reinwright-zero-trust

def test_existing_playwright_with_zero_trust(page, harness):
    """Drop-in 1-line Zero-Trust guard on existing Playwright tests ($0.00, +1.5 ms overhead)."""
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
    """0 CSS/XPath selectors · Record once ($0.0367) -> Replay in CI at $0.0000 in 1.54s."""
    harness.invariants(no_5xx=True, no_page_errors=True, no_console_errors=True)

    ai.achieve("Log in as standard_user, sort cheapest first, add 2 cheapest items to cart")
    ai.achieve("Open cart and proceed to checkout overview", until_url="checkout-step-two.html")

    totals = ai.read("Extract subtotal, tax, and total", schema=CheckoutTotals)
    harness.require_url("checkout-step-two.html")
    assert round(totals.subtotal + totals.tax, 2) == totals.total
    # AI Oracle Guard (strict by default) rejects LLM-as-Judge prompts like "verify checkout worked"!`,

  mobile: `# Requires standalone plugin package: pip install reinwright-mobile
# Run with: pytest --reinwright-platform=android --reinwright-app=./app.apk
from reinwright_mobile import audit_mobile_a11y

def test_native_android_checkout(ai, harness):
    """W3C Appium 2 (Android UIAutomator2 / iOS XCUITest) via reinwright-mobile plugin."""
    harness.invariants(
        no_secret_leaks=True,
        plugin_options={"no_app_crashes": True, "no_anr": True},
    )

    ai.achieve("Tap Login, enter credentials, and open the Cart tab")
    audit_mobile_a11y(harness, min_impact="moderate")
    harness.expect_visual_match("android_cart")
    # Also supports Mobile Web emulation in core: pytest --reinwright-device="iPhone 15"`,

  ollama: `from reinwright import OllamaProvider, ProviderConfig, ProviderName

provider = OllamaProvider(
    ProviderConfig(
        provider=ProviderName.OLLAMA,
        model="llama3.2-vision",
        ollama_num_ctx=8192,            # Prevents silent SoM prompt truncation
        ollama_keep_alive="15m",        # Keeps local model hot across test suite
        compress_vision_jpeg="auto",    # Auto-JPEG > 16 KB screenshots
    )
)
# Grammar-constrained JSON Schema in /api/chat "format" (auto-fallback to "json" on HTTP 400)
# Full multi-action form batching via provider.decide_actions(...)`,

  cli: `# 1. Zero-config drop-in on any existing Playwright suite (sync or async)
pytest --reinwright-zero-trust

# 2. Eject recorded replay caches into standalone Playwright tests (sync or --async, --no-harness)
reinwright eject .reinwright-cache/ -o tests/test_ejected.py --check

# 3. Block breaking API contract drift in CI (exit 1 on removed field / type change / removed status)
reinwright api-diff contracts/baseline.json .reinwright-report/evidence.json --fail-on-breaking

# 4. Track flakiness & LLM cost regressions across runs (offline HTML5 + SVG dashboard)
reinwright trends --history reports/*/evidence.json --format html -o trends.html --fail-on-flaky

# 5. Emit GitHub PR Markdown summary & SARIF 2.1.0 Code Scanning report
pytest --reinwright-sarif=results.sarif --reinwright-junit=junit.xml
reinwright summary --format markdown --output "$GITHUB_STEP_SUMMARY"

# 6. Start MCP Verification Gate Server (official mcp SDK via reinwright[mcp]; 4 tools)
reinwright mcp`
};

async function init() {
  const res = await fetch("data/benchmarks.json");
  const data = await res.json();

  document.getElementById("env-caption").textContent = data.environment;
  renderDefectCards(data.api_defects);
  renderApiChart(data.api_contenders, "bugs");
  renderApiTable(data.api_contenders, data.api_defects);
  renderWhenToPick(data.api_contenders, data.current_release || data.version);
  renderE2EChart(data.e2e_contenders, "gt");
  renderCode("backend");

  // API chart metric tabs
  document.querySelectorAll("[data-api-metric]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-api-metric]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderApiChart(data.api_contenders, btn.dataset.apiMetric);
    });
  });

  // E2E chart metric tabs
  document.querySelectorAll("[data-e2e-metric]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-e2e-metric]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderE2EChart(data.e2e_contenders, btn.dataset.e2eMetric);
    });
  });

  // Code tabs
  document.querySelectorAll("[data-code-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-code-tab]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderCode(btn.dataset.codeTab);
    });
  });

  // Copy buttons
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

function renderDefectCards(defects) {
  const el = document.getElementById("defect-cards");
  el.innerHTML = defects
    .map(
      (d) => `
      <div class="defect-card">
        <h4>${escapeHtml(d.title)}</h4>
        <p>${escapeHtml(d.detail)}</p>
      </div>`
    )
    .join("");
}

function renderApiChart(contenders, metric) {
  const el = document.getElementById("api-chart");
  let rows = contenders.map((c) => {
    let val = 0;
    let label = "";
    let maxVal = 1;
    let barClass = c.highlight ? "rw" : "mid";

    if (metric === "bugs") {
      if (c.suite_scope === "happy_path" || c.bugs_caught === null || c.bugs_caught === undefined) {
        val = 0;
        maxVal = 5;
        label = "N/A (happy-path)";
        barClass = "muted";
      } else {
        val = c.bugs_caught;
        maxVal = 5;
        label = `${c.bugs_caught} / 5 built-in`;
        barClass = c.highlight ? "rw" : "warn";
      }
    } else if (metric === "wall") {
      val = c.wall_ms;
      maxVal = Math.max(...contenders.map((x) => x.wall_ms));
      label = `${c.wall_ms.toFixed(0)} ms`;
      barClass = c.highlight ? "rw" : c.wall_ms > 3000 ? "warn" : "mid";
    } else if (metric === "inner") {
      val = c.inner_ms;
      maxVal = Math.max(...contenders.map((x) => x.inner_ms));
      label = `${c.inner_ms.toFixed(1)} ms`;
      barClass = c.highlight ? "rw" : c.inner_ms > 1500 ? "warn" : "mid";
    } else if (metric === "footprint") {
      val = c.footprint_num;
      maxVal = Math.max(...contenders.map((x) => x.footprint_num));
      label = `${c.footprint_num} ${c.id === "karate" || c.id === "restassured" ? "JARs" : "pkgs"}`;
      barClass = c.highlight ? "rw" : c.footprint_num >= 23 ? "warn" : "mid";
    }

    const pct = maxVal > 0 ? Math.max(val > 0 ? 4 : 0, (val / maxVal) * 100) : 0;
    return { name: c.short, highlight: c.highlight, pct, label, barClass };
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

function renderApiTable(contenders, defects) {
  const thead = document.getElementById("api-table-head");
  const tbody = document.getElementById("api-table-body");

  thead.innerHTML = `
    <tr>
      <th>Framework</th>
      <th>Runtime / Footprint</th>
      <th>Clean Wall / Inner</th>
      ${defects.map((d) => `<th>${escapeHtml(d.short)}</th>`).join("")}
      <th>Out-of-the-Box Gates</th>
      <th>Suite Scope</th>
    </tr>`;

  const neutralBadgeStyle =
    "background:rgba(148,163,184,0.14);color:var(--text-muted);border:1px solid var(--border)";

  tbody.innerHTML = contenders
    .map((c) => {
      const isHappyPath = c.suite_scope === "happy_path" || c.bugs_caught === null || c.bugs_caught === undefined;
      const gatesBadge = isHappyPath
        ? `<span class="badge" style="${neutralBadgeStyle}">${escapeHtml(c.gates_status || "N/A (not tested in happy-path suite)")}</span>`
        : c.bugs_caught === 5
          ? `<span class="badge badge-pass">${escapeHtml(c.gates_status || "5/5 built-in")}</span>`
          : `<span class="badge badge-warn">${escapeHtml(c.gates_status || `${c.bugs_caught}/5 built-in`)}</span>`;
      const scopeBadge = isHappyPath
        ? `<span class="badge" style="${neutralBadgeStyle}">${escapeHtml(c.scope_label || "Happy-path baseline")}</span>`
        : c.bugs_caught === 5
          ? `<span class="badge badge-pass">${escapeHtml(c.scope_label || "Zero-Trust (all 5 gates)")}</span>`
          : `<span class="badge badge-warn">${escapeHtml(c.scope_label || "Partial built-in")}</span>`;

      return `
        <tr class="${c.highlight ? "highlight-row" : ""}">
          <td><strong>${escapeHtml(c.name)}</strong></td>
          <td>${escapeHtml(c.footprint_label)}</td>
          <td style="font-family:var(--mono)">${c.wall_ms.toFixed(0)} ms <span style="color:var(--text-muted)">/ ${c.inner_ms.toFixed(0)} ms</span></td>
          ${defects
            .map((d) => {
              const v = c.defects[d.id];
              if (v === true) {
                return '<td style="text-align:center" title="Caught out-of-the-box">✅</td>';
              }
              const tip = v === null ? "Not tested in happy-path baseline suite" : "Requires custom code / external tool";
              return `<td style="text-align:center;color:var(--text-muted)" title="${tip}">—</td>`;
            })
            .join("")}
          <td>${gatesBadge}</td>
          <td>${scopeBadge}</td>
        </tr>`;
    })
    .join("");
}

function renderWhenToPick(contenders, currentRelease) {
  const el = document.getElementById("pick-cards");
  const ver = currentRelease ? `v${currentRelease}` : "v3.0.0";
  const unique = contenders.filter((c) => c.id !== "reinwright_http");
  el.innerHTML = unique
    .map(
      (c) => `
      <div class="card ${c.highlight ? "featured" : ""}">
        <h3>${escapeHtml(c.highlight ? `Reinwright ${ver} (ASGI + Live HTTP; S10 measured on v1.5.0)` : c.name)}</h3>
        <p>${escapeHtml(c.best_for)}</p>
      </div>`
    )
    .join("");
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
      label = `${c.s1_replay_s.toFixed(2)}s ($${c.s1_replay_usd.toFixed(4)})`;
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
