# Plugin API (`reinwright.plugins`) & `reinwright-mobile`

Core `reinwright` stays strictly focused on Web, API, Contracts, Performance, Audits, Reporting, and MCP — with **zero mobile, Appium, or XML hierarchy code** in `src/reinwright/`. All external platform extensions integrate cleanly through the stable public **`reinwright.plugins`** entry-point API.

---

## Extending Reinwright with `ReinwrightPlugin`

Plugins register via standard Python package metadata (`importlib.metadata.entry_points`):

```toml
[project.entry-points."reinwright.plugins"]
my_platform = "my_plugin.plugin:MyPlatformPlugin"
```

Subclass `BaseReinwrightPlugin` (or implement the `ReinwrightPlugin` protocol from `reinwright.plugins`) to contribute any combination of 6 extension points:

| Extension Point | Method / Attribute | Purpose |
| :--- | :--- | :--- |
| **Platform Drivers** | `platforms` / `get_driver_factories()` | Register custom `--reinwright-platform=<name>` drivers (e.g. `"android"`, `"ios"`, `"desktop"`). |
| **Evidence Extensions** | `collect_evidence_extensions(driver, existing)` | Merge structured plugin telemetry into `TestEvidence.extensions[namespace]`. Fails closed if collection raises. |
| **Deterministic Invariants** | `evaluate_invariants(evidence, config)` | Return deterministic `InvariantViolation` objects evaluated alongside core invariants (`config.plugin_options`). |
| **HTML5 Report Sections** | `render_html_sections(evidence)` | Contribute `PluginHTMLSection` body cards or tabs directly into `report.html`. |
| **SARIF 2.1.0 Entries** | `map_sarif_results(evidence)` | Emit `PluginSARIFEntry` security/a11y/platform findings into `results.sarif`. |
| **AI Prompt Addenda** | `prompt_addendum(snapshot)` | Supply platform-specific actuation hints to `AIDriver` / `AsyncAIDriver`. |

```python
from reinwright.plugins import BaseReinwrightPlugin, PluginHTMLSection, register_plugin
from reinwright.types import InvariantConfig, InvariantViolation, TestEvidence

class TelemetryPlugin(BaseReinwrightPlugin):
    name = "custom-telemetry"
    version = "1.0.0"

    def evaluate_invariants(
        self,
        evidence: TestEvidence,
        config: InvariantConfig,
    ) -> list[InvariantViolation]:
        if evidence.extensions.get("custom", {}).get("fatal_errors"):
            return [
                InvariantViolation(
                    rule="custom_no_fatal_errors",
                    message="Fatal platform error observed.",
                )
            ]
        return []

    def render_html_sections(self, evidence: TestEvidence) -> list[PluginHTMLSection]:
        return [
            PluginHTMLSection(
                section_id="custom-telemetry",
                title="Custom Telemetry",
                html="<p>Zero fatal platform errors.</p>",
            )
        ]

register_plugin(TelemetryPlugin())
```

---

## Native Android & iOS Testing with `reinwright-mobile`

Native Android (UIAutomator2) and iOS (XCUITest) testing over Appium 2 W3C WebDriver lives in the standalone optional package **`reinwright-mobile`** ([`packages/reinwright-mobile/`](https://github.com/barurb1996/reinwright/tree/main/packages/reinwright-mobile)):

```bash
# 1. Install Reinwright + mobile plugin (automatic entry-point discovery)
pip install reinwright reinwright-mobile

# 2. Start Appium 2 with UIAutomator2 (or XCUITest)
npm install -g appium && appium driver install uiautomator2 && appium

# 3. Run Zero-Trust Android tests
pytest --reinwright-platform=android --reinwright-app=./app-debug.apk tests/
```

### What `reinwright-mobile` Contributes via `reinwright.plugins`

- **Zero-Bloat W3C Appium Driver (`AppiumW3CDriver`)** over `httpx` (no Selenium/Appium Python SDK required) + offline `FakeMobileDriver`.
- **Deterministic Crash/ANR & Mobile A11y Oracles:** `no_app_crashes`, `no_anr`, and `audit_mobile_a11y()` with an XXE-hardened single-pass XML parser (`safe_parse_xml`) and auto-probed device density for touch-target checks.
- **Hybrid Mobile + API Interception (`MobileNetworkProxy`):** Captures real backend HTTP traffic from emulators/devices straight into `AssertionHarness.record_network()` with automatic secret redaction.
- **Native HTML5 & SARIF 2.1.0 Sections:** Renders Mobile Device & App Logs and Mobile A11y findings seamlessly in `report.html` and `results.sarif`.

!!! tip "Mobile Web Emulation Stays in Core"
    Emulating mobile browsers inside Playwright (`--reinwright-device="iPhone 15"`, `--reinwright-device="Pixel 8"`, `DEVICE_PROFILES`) stays directly in core `reinwright[web]` — no Appium or `reinwright-mobile` needed.
