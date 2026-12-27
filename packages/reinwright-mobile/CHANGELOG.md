# Changelog

All notable changes to **reinwright-mobile** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-27

### First Production Release — Zero-Trust AI Mobile Testing Framework (Android + iOS)

#### Appium 2 W3C Modern Driver & Gestures
- **Pure Appium 2 W3C + `mobile:*` Extensions (`appium_driver.py`, `gestures.py`)**: Migrated all deprecated Appium 1.x endpoints (`/appium/device/*`, `/appium/app/*`, `/se/log`) to native Appium 2 commands (`mobile: hideKeyboard`, `mobile: backgroundApp`, `mobile: deviceInfo`, `mobile: getLogs`, `mobile: startLogsBroadcast` / `mobile: stopLogsBroadcast`, `mobile: replaceElementValue`).
- **Explicit Viewport-Origin W3C Gestures (`gestures.py`)**: Extracted pure W3C pointer/key builders (`build_tap_actions`, `build_long_press_actions`, `build_swipe_actions`, `build_pinch_actions`, `build_send_keys_actions`, `build_backspace_actions`) with explicit `"origin": "viewport"` on every `pointerMove` and viewport clamping on pinch.
- **Dynamic `current_url()`**: Tracks live Android activities (`mobile: getCurrentActivity` / `mobile: getCurrentPackage` → `android://<pkg>/<Activity>`), live iOS bundle + deterministic view hash (`mobile: activeAppInfo` → `ios://<bundle>/<slug>-<hash8>`), and WebView URLs so `until_url`, `LoopGuard`, and `ReplayCacheStore` reliably distinguish screens.
- **Mobile Soft-Keyboard Input Clearing & Transport Hardening**: Native W3C `/element/{id}/clear` + `mobile: replaceElementValue` + focus polling after coordinate tap (replacing broken `Ctrl+A`/`Cmd+A`), exponential-backoff retries on transient transport/5xx errors, single-retry `stale element reference` recovery, fail-closed `device_logs()`, and bounded `collections.deque` ring buffer with crash/ANR incident pinning.

#### Grounding v2 & Hardened XML Safety
- **iOS XCUITest Fixes (`grounding.py`)**: Stops aborting recursion on `visible="false"` SwiftUI / React Native containers (`XCUIElementTypeOther`, `ScrollView`, `CollectionView`, `Table`, `Cell`, etc.), excludes `StatusBar`/`Keyboard`/hidden `Window` subtrees, supports clickable `XCUIElementTypeStaticText` (preserving non-interactive `Header` traits) and `XCUIElementTypeImage`, and eliminates ambiguous `accessibility_id = label` fallbacks with screen-wide (including offscreen) duplicate identifier disambiguation.
- **List Context, Offscreen Summary & WebView SoM Offsets**: Populates `ElementMark.context` from enclosing list rows (`RecyclerView`/`ListView`/`GridView`/`UITableView`/`CollectionView`), populates `PageSnapshot.offscreen_summary`, fixes Android/iOS viewport inference to ignore scrollable overflow children, and shifts `WEBVIEW_*` SoM overlays using native WebView bounds (`extract_webview_bounds_from_xml`, `annotate_mobile_screenshot`, `draw_mobile_action_marker`) with lazy optional Pillow fallback.
- **Hardened Stdlib XML Parser (`xml_safe.py`)**: Strict Expat DTD/XXE/Billion-Laughs blocking, single UTF-8 BOM normalization, and configurable byte/depth/element/attribute DoS caps.

#### Real Native Mobile Zero-Trust Network Proxy & Hardened Oracles
- **Zero-Dependency HTTP Network Observer (`network_proxy.py`)**: Added `MobileNetworkProxy` (pure Python `ThreadingHTTPServer` + `httpx`) supporting both Reverse Proxy (`target_base_url`) and Forward HTTP Proxy modes, feeding `AssertionHarness.record_network()` so `no_5xx`, `no_secret_leaks`, `expect_network()`, and `OpenAPIValidator` operate on live mobile API traffic. Includes SSRF cloud-metadata blocking, strict `Host` & RFC 9112 framing validation, `Accept-Encoding` filtering, full `reinwright.redaction` scrubbing with in-memory-only `.with_raw_snapshot()`, and optional HTTPS MITM support via `pip install "reinwright-mobile[https]"` (`MitmproxyNetworkAddon`).
- **Hardened Mobile Oracles (`invariants.py`, `a11y.py`, `mobile_a11y.py`, `plugin.py`, `reporter.py`)**: Platform-aware `display_density` auto-detection, expanded iOS crash markers (`EXC_BREAKPOINT`, `0x8badf00d`, `Watchdog`) synchronized across evaluator, HTML5, and SARIF 2.1.0 reports, URI/credential redaction across exceptions, doctor output, and reports, and automatic plugin registration via `reinwright.plugins` and `pytest11` entry points.

#### Android Emulator CI, Examples & Documentation
- Added [`.github/workflows/mobile-ci.yml`](../../.github/workflows/mobile-ci.yml) running offline plugin gates plus live KVM Android Emulator + Appium 2 UIAutomator2 E2E smoke tests (`tests/emulator_e2e/`).
- Added runnable Quickstart & Hybrid Zero-Trust examples (`examples/`) and production `README.md`.
