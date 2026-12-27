# `reinwright-mobile`

**Maestro-simple native Android & iOS testing with AI Set-of-Mark grounding, deterministic Zero-Trust oracles, real API interception, and zero vendor lock-in.**

`reinwright-mobile` is the official standalone plugin for [Reinwright](../../README.md) (*"AI Drives & Probes, Human Judges"*). It speaks pure **Appium 2 W3C WebDriver + `mobile:*` extensions** directly over `httpx` — zero Appium/Selenium Python SDK bloat, zero brittle XPaths, and zero LLM-as-a-judge false positives.

---

## Why `reinwright-mobile`?

Traditional mobile automation forces a painful trade-off:
- **Raw Appium / Espresso / XCUITest** scripts drown in brittle XPaths, coordinate hacks, and platform-specific boilerplate.
- **Pure-AI mobile agents** silently report *"Checkout succeeded!"* while the app crashed in logcat, hit an ANR, failed accessibility touch-target rules, or received an HTTP `500` with a leaked API key from the backend.

`reinwright-mobile` separates powers cleanly:
- **Maestro-level simplicity + AI Grounding v2**: Drive Android and iOS screens with `ai.achieve(...)` using Set-of-Mark (SoM) visual + XML view-hierarchy grounding — zero brittle XPaths.
- **Deterministic Zero-Trust Oracles**: Python code renders every PASS/FAIL verdict — automatic crash detection (`no_app_crashes`), Android ANR detection (`no_anr`), native view-hierarchy accessibility (`mobile-a11y`), and real HTTP/HTTPS backend traffic inspection (`no_5xx`, `no_secret_leaks`, `expect_network`, `OpenAPIValidator`).
- **Audit-Grade Reporting**: Native **HTML5 v2** (`Mobile Device & App Logs` + `Mobile A11y` tab) and **SARIF 2.1.0** findings for GitHub Code Scanning.
- **Optional Eject & Zero Lock-In**: Record once, replay in CI at `$0.00` LLM cost (`--reinwright-cache=replay`), drive `AppiumW3CDriver` directly without an LLM, or eject web/WebView flows with `reinwright eject`.

---

## 3-Command Quickstart

Go from zero to your first Zero-Trust Android test in 3 commands:

```bash
# 1. Install Reinwright + mobile plugin (automatic entry-point discovery — zero manual registration!)
pip install reinwright reinwright-mobile

# 2. Install & start Appium 2 with the UIAutomator2 driver
npm install -g appium && appium driver install uiautomator2 && appium

# 3. Run your first Zero-Trust Android test
pytest --reinwright-platform=android --reinwright-app=./app-debug.apk examples/test_mobile_quickstart.py
```

> **Try it right now with zero emulator or API key:** `examples/test_mobile_quickstart.py` defaults to `FakeMobileDriver` + `MockProvider` when `REINWRIGHT_APPIUM_URL` is unset:
> ```bash
> pytest packages/reinwright-mobile/examples/test_mobile_quickstart.py -v
> ```

### What a Zero-Trust Mobile Test Looks Like (~15 Lines)

```python
from reinwright import AIDriver, AssertionHarness
from reinwright_mobile.plugin import audit_mobile_a11y

def test_mobile_login_quickstart(ai: AIDriver, harness: AssertionHarness) -> None:
    # 1. AI drives native Android/iOS without brittle XPaths
    result = ai.achieve("Enter jane@example.com, dismiss the keyboard, and tap Sign In.")

    # 2. Deterministic Human Oracles render the PASS/FAIL verdict
    harness.record_assertion("goal_completed", passed=result.completed, message="Reached home")
    harness.expect_url(".HomeActivity")
    harness.expect_text("Welcome back, Jane")

    # 3. Deterministic mobile accessibility + native crash/ANR log oracles
    audit_mobile_a11y(harness)
    harness.verify()
```

---

## Automatic Plugin Discovery

Installing `reinwright-mobile` alongside `reinwright` registers everything automatically via Python package entry points (`[project.entry-points."reinwright.plugins"]` and `[project.entry-points.pytest11]`) — **zero manual registration or `conftest.py` boilerplate required**:

```python
from reinwright.plugins import discover_plugins, list_registered_platforms

plugins = discover_plugins(reload=True)
# -> (MobilePlugin(name="mobile"),)

list_registered_platforms()
# -> ("android", "ios")
```

Verify your local Android/iOS toolchain (`adb`, `xcrun simctl`, Appium 2 `/status`) at any time:

```python
from reinwright_mobile import run_mobile_doctor

print(run_mobile_doctor(appium_url="http://127.0.0.1:4723"))
```

### Pytest CLI Flags & Environment Variables

| CLI Flag | Environment Variable | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `--reinwright-platform=android\|ios` | `REINWRIGHT_PLATFORM` | `web` | Select native Android or iOS driver via `MobilePlugin` |
| `--reinwright-appium-url=...` | `REINWRIGHT_APPIUM_URL` | `http://127.0.0.1:4723` | Appium 2 W3C server base URL |
| `--reinwright-app=...` | `REINWRIGHT_APP` | *(none)* | Path/URI to `.apk`, `.ipa`, or `.app` bundle |
| `--reinwright-udid=...` | `REINWRIGHT_UDID` | *(none)* | Target emulator/simulator/device serial or UDID |
| `--reinwright-device=...` | `REINWRIGHT_DEVICE` | *(none)* | Device name capability (`appium:deviceName`) |

---

## Hybrid Native + API Zero-Trust Testing (`MobileNetworkProxy`)

Native mobile UI drivers cannot inspect the app's background HTTP traffic on their own. `MobileNetworkProxy` closes that Zero-Trust gap with **zero extra required dependencies** (pure Python stdlib + `httpx`), feeding every captured request and response directly into `AssertionHarness.record_network()` with automatic secret redaction.

### Reverse Proxy & Forward HTTP Proxy Modes

```python
from reinwright import AssertionHarness
from reinwright_mobile.network_proxy import MobileNetworkProxy

harness = AssertionHarness(test_name="test_mobile_checkout_api")
harness.invariants(no_5xx=True, no_secret_leaks=True)
harness.expect_network("/api/v1/orders", method="POST", status=201)

# Reverse-proxy mode: point your mobile app's API base URL at proxy.android_emulator_url
# (or pass target_base_url=None for standard forward HTTP proxy mode).
with MobileNetworkProxy(
    harness=harness,
    target_base_url="http://127.0.0.1:8080",
) as proxy:
    # Local host URL:        proxy.proxy_url             -> "http://127.0.0.1:<port>"
    # Android Emulator URL:  proxy.android_emulator_url  -> "http://10.0.2.2:<port>"
    # Captured records:      proxy.records               -> list[NetworkRecord]
    ...

harness.verify()
```

See the full runnable example in [`examples/test_mobile_hybrid_zero_trust.py`](examples/test_mobile_hybrid_zero_trust.py).

### Connecting Android Emulators, Physical Devices & iOS Simulators

- **Android Emulator (Reverse Proxy — easiest):** Point your app's debug/staging API base URL to `proxy.android_emulator_url` (`http://10.0.2.2:<port>`), which Android Emulator routes directly to your host machine's `127.0.0.1:<port>`.
- **Android Emulator or USB Device (`adb reverse`):** Forward the device's loopback port to the host proxy so the app can keep calling `http://127.0.0.1:<port>`:
  ```bash
  adb reverse tcp:<port> tcp:<port>
  ```
- **Android Emulator (Forward HTTP Proxy mode, `target_base_url=None`):**
  ```bash
  # Route HTTP traffic through MobileNetworkProxy
  adb shell settings put global http_proxy 10.0.2.2:<port>
  # Reset after tests
  adb shell settings put global http_proxy :0
  ```
- **iOS Simulator:** Shares the macOS host network stack — point your app directly at `proxy.proxy_url` (`http://127.0.0.1:<port>`).

### Optional HTTPS MITM Support (`mitmproxy`)

For intercepting live TLS/HTTPS endpoints without changing the app's target host, install the optional `[https]` extra (lazily imported — zero overhead if unused):

```bash
pip install "reinwright-mobile[https]"
```

Use `MitmproxyNetworkAddon` / `create_mitmproxy_addon(harness=harness)` to stream decrypted HTTPS flows into `AssertionHarness.record_network()` with the same `no_5xx`, `no_secret_leaks`, `expect_network`, and `OpenAPIValidator` checks. On Android debug builds, allow user CAs in `res/xml/network_security_config.xml`; on iOS Simulators, trust the mitmproxy CA via `xcrun simctl keychain <udid> add-root-cert`.

---

## Deterministic Zero-Trust Oracles

Every oracle is 100% deterministic Python — zero LLM tokens, zero silent false positives:

| Oracle / Gate | Enabled By | What It Catches | SARIF 2.1.0 Rule ID |
| :--- | :--- | :--- | :--- |
| **`no_app_crashes`** | Enabled by default via `MobilePlugin` | Android logcat (`FATAL EXCEPTION`, `SIGSEGV`, `SIGABRT`, `Abort message:`, `Native crash`, `has died` ignoring benign LMKD evictions) & iOS syslog (`EXC_BAD_ACCESS`, `EXC_CRASH`, `EXC_BREAKPOINT`, `0x8badf00d`, `Watchdog`, `Fatal error:`, `Terminating app due to uncaught exception`). Fails closed if `device_logs()` raises. | `zero-trust/app-crash` |
| **`no_anr`** | Enabled by default via `MobilePlugin` | Android Application Not Responding (`ANR in`, `Application Not Responding`, `Input dispatching timed out`). | `zero-trust/app-anr` |
| **`mobile-a11y`** | `audit_mobile_a11y(harness)` | `mobile-a11y/missing-label` (critical), `mobile-a11y/touch-target-size` (< `48dp` Android Material / < `44pt` iOS HIG with automatic `mobile: deviceInfo` density scaling), and `mobile-a11y/duplicate-id` (scoped per `RecyclerView` / `UITableView` row so lists never false-positive). | `mobile-a11y/*` |
| **`no_5xx`** | `harness.invariants(no_5xx=True)` | Any backend HTTP `5xx` captured via `MobileNetworkProxy` or `MitmproxyNetworkAddon`. | `zero-trust/no_5xx` |
| **`no_secret_leaks`** | `harness.invariants(no_secret_leaks=True)` | API keys, Bearer tokens, private keys, or credentials leaked in network payloads or device logs (always inline-redacted before writing evidence/HTML/SARIF). | `security/no_secret_leaks` |
| **`OpenAPIValidator`** | `harness.expect_openapi_conformance("openapi.yaml")` | Request/response schema drift against OpenAPI 3.0/3.1 specs on real traffic captured through `MobileNetworkProxy` (requires `pip install "reinwright[openapi]"`). | `contract/*` |
| **HTML5 v2 & SARIF 2.1.0** | `HTMLReportSink` / `SARIFSink` or `--reinwright-sarif` | Self-contained offline HTML5 report with `Mobile Device & App Logs` + `Mobile A11y` tab, plus GitHub Code Scanning SARIF 2.1.0. | All rules above |

Disable crash/ANR invariants explicitly only when intentionally testing crash recovery:

```python
harness.invariants(plugin_options={"mobile": {"no_app_crashes": False, "no_anr": False}})
```

---

## Appium 2 W3C, iOS XCUITest & SwiftUI / React Native Grounding v2

### Pure Appium 2 W3C + `mobile:*` Extensions
`AppiumW3CDriver` targets **Appium 2** exclusively (zero deprecated Appium 1.x `/appium/device/*`, `/appium/app/*`, or `/se/log` endpoints):
- **W3C Touch & Key Actions**: Tap, long-press, swipe, pinch, and keyboard input all emit explicit `"origin": "viewport"` pointer moves and never rely on broken `Ctrl+A` / `Cmd+A` soft-keyboard shortcuts (using `mobile: replaceElementValue` and W3C `/element/{id}/clear` with bounded active-element focus polling).
- **Modern `mobile:*` Commands**: `mobile: hideKeyboard`, `mobile: backgroundApp`, `mobile: deviceInfo` (auto-detecting Android `displayDensity` & display size), `mobile: getCurrentActivity`, `mobile: activeAppInfo`, `mobile: getLogs`, and `mobile: startLogsBroadcast` / `mobile: stopLogsBroadcast`.
- **Dynamic `current_url()`**: Tracks live Android activities (`android://<package>/<Activity>`) and deterministic iOS view signatures (`ios://<bundle_id>/<view_slug>-<hash8>`) so `expect_url()`, loop guards, and replay caches accurately distinguish native screens.
- **Resilience**: Bounded transient transport retries (`502`/`503`/`504`, connection resets), automatic stale-element re-lookup, and bounded `deque` log buffers.

### Grounding v2 for iOS XCUITest, SwiftUI, React Native & Hybrid WebViews
- **SwiftUI & React Native `visible="false"` Containers**: Traverses inside `XCUIElementTypeOther`, `ScrollView`, `CollectionView`, `Table`, and `Cell` containers that XCUITest marks `visible="false"` while emitting only explicitly `visible="true"` descendants — keeping truly hidden subtrees suppressed.
- **Tappable Text & Images**: Recognizes clickable/hittable `XCUIElementTypeStaticText` (SwiftUI `.onTapGesture`, RN `<TouchableOpacity><Text>`) and `XCUIElementTypeImage` controls.
- **Unambiguous Row Grounding (`ElementMark.context`)**: Stops falling back to repeated labels as `accessibility_id` on iOS and populates `ElementMark.context` from enclosing `RecyclerView` / `ListView` / `UITableView` / `CollectionView` rows (e.g., distinguishing `"Add to Cart"` for *"Sauce Labs Backpack $29.99"* vs other items).
- **Off-Screen Awareness (`PageSnapshot.offscreen_summary`)**: Summarizes off-screen interactive controls by direction (`above`, `below`, `left`, `right`) so the AI knows when to swipe without guessing, and prevents off-screen `ScrollView` children from inflating inferred Android viewport bounds.
- **Hybrid `WEBVIEW_*` SoM Offset Compensation**: When switching into a `WEBVIEW_*` context, extracts the native `WebView` frame bounds to offset Set-of-Mark boxes cleanly below the device status bar and native navigation header.

---

## Android Emulator CI Workflow

This repository ships a turnkey GitHub Actions workflow at [`.github/workflows/mobile-ci.yml`](../../.github/workflows/mobile-ci.yml) with two stages:

1. **`offline-plugin-gates` (Python 3.11 & 3.12)**:
   - Installs `reinwright` and `reinwright-mobile`.
   - Verifies automatic entry-point discovery (`discover_plugins(reload=True)` exposes `"mobile"` + `android`/`ios`).
   - Runs `ruff check`, `mypy`, offline unit/integration tests (`-m "not emulator"`), and the offline quickstart example.
2. **`android-emulator-e2e` (Ubuntu + KVM + Appium 2 UIAutomator2)**:
   - Enables `/dev/kvm` hardware acceleration on GitHub-hosted runners.
   - Installs Appium 2 + `uiautomator2` and verifies the downloaded `ApiDemos-debug.apk`.
   - Boots a headless Pixel 6 emulator via `reactivecircus/android-emulator-runner@v2` (configurable `api_level` via `workflow_dispatch`, default `34`).
   - Runs [`tests/emulator_e2e/test_android_emulator_smoke.py`](tests/emulator_e2e/test_android_emulator_smoke.py) covering session startup, `mobile: deviceInfo`, Grounding v2 + SoM screenshots, W3C tap/swipe navigation with dynamic `current_url()`, `audit_mobile_a11y`, Appium 2 logcat crash/ANR checks, `MobileNetworkProxy` capture, and HTML5/SARIF report generation.
   - Always uploads `.reinwright-mobile-report` (HTML5 report, SARIF 2.1.0, and `appium.log`) as workflow artifacts.

Run the emulator E2E smoke suite locally against your own emulator and Appium 2 server:

```bash
REINWRIGHT_RUN_EMULATOR_E2E=1 \
REINWRIGHT_APP=/path/to/ApiDemos-debug.apk \
REINWRIGHT_APPIUM_URL=http://127.0.0.1:4723 \
pytest --rootdir=packages/reinwright-mobile \
  packages/reinwright-mobile/tests/emulator_e2e \
  -m emulator -v \
  --reinwright-report-dir=.reinwright-mobile-report
```

---

## Optional Eject & Zero Vendor Lock-In

Reinwright never locks your mobile test suite into a hosted cloud or proprietary DSL:

- **`$0.00` Deterministic CI Replay**: Record AI-grounded mobile actions once (`--reinwright-cache=record`), commit `.reinwright-cache/`, and run CI deterministically with zero LLM calls (`--reinwright-cache=replay`). When UI shifts, run `--reinwright-cache=heal` to repair only broken steps.
- **Zero-AI Direct W3C Mode**: Use `AppiumW3CDriver` + `AssertionHarness` + `MobileNetworkProxy` + `audit_mobile_a11y` directly in plain `pytest` with zero LLM provider configured.
- **Eject Web & Hybrid WebView Flows**: Compile cached web/WebView journeys into standalone `pytest` + Playwright Python code at any time with `reinwright eject` (or `compile_cache_to_playwright`).

---

## Examples & Tests

- [`examples/test_mobile_quickstart.py`](examples/test_mobile_quickstart.py) — 15-line Maestro-simple Quickstart (runs offline out of the box, switches to real Android/iOS via env vars).
- [`examples/test_mobile_hybrid_zero_trust.py`](examples/test_mobile_hybrid_zero_trust.py) — Complete Hybrid Native + `MobileNetworkProxy` + `audit_mobile_a11y` + crash/ANR + HTML5/SARIF showcase.
- [`tests/emulator_e2e/test_android_emulator_smoke.py`](tests/emulator_e2e/test_android_emulator_smoke.py) — Real Android Emulator + Appium 2 UIAutomator2 E2E smoke suite.
