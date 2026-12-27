"""Integration tests proving `reinwright-mobile` works strictly via `reinwright.plugins`."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from reinwright_mobile.fakes import FakeMobileDriver
from reinwright_mobile.plugin import (
    MOBILE_ACTION_PROMPT_ADDENDUM,
    MobilePlugin,
    audit_mobile_a11y,
    get_app_logs,
    get_mobile_a11y_reports,
    record_app_log,
)
from reinwright_mobile.types import AppLogRecord, MobilePlatform

from reinwright.core.providers.base import build_action_system_prompt
from reinwright.exceptions import InvariantViolationError
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.evaluator import ZeroTrustEvaluator
from reinwright.plugins import (
    PLUGIN_ENTRY_POINT_GROUP,
    ReinwrightPlugin,
    clear_registered_plugins,
    discover_plugins,
    get_platform_driver_factory,
    list_registered_platforms,
    register_plugin,
)
from reinwright.reporter.html_report import HTMLReportSink, render_html_report
from reinwright.reporter.sarif import SARIFSink, render_sarif_report
from reinwright.types import (
    A11yImpact,
    BoundingBox,
    ElementMark,
    InvariantConfig,
    PageSnapshot,
)

SAMPLE_BAD_ANDROID_XML = """<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <android.widget.FrameLayout bounds="[0,0][1080,1920]">
    <android.widget.ImageButton resource-id="com.app:id/btn_no_label"
      bounds="[0,0][80,80]" clickable="true" enabled="true" />
  </android.widget.FrameLayout>
</hierarchy>
"""


def test_mobile_plugin_entry_point_discovery_and_platforms() -> None:
    clear_registered_plugins()

    class _FakeEP:
        name = "mobile"

        def load(self) -> type[MobilePlugin]:
            return MobilePlugin

    with patch("reinwright.plugins.entry_points", return_value=[_FakeEP()]) as mock_eps:
        found = discover_plugins(reload=True)

    mock_eps.assert_called_once_with(group=PLUGIN_ENTRY_POINT_GROUP)
    assert len(found) == 1
    assert isinstance(found[0], ReinwrightPlugin)
    assert found[0].name == "mobile"
    assert set(list_registered_platforms()) >= {"android", "ios"}
    assert get_platform_driver_factory("android") is not None
    assert get_platform_driver_factory("ios") is not None


def test_mobile_plugin_end_to_end_harness_evaluator_html_sarif_and_prompt(tmp_path: object) -> None:
    clear_registered_plugins()
    register_plugin(MobilePlugin())

    driver = FakeMobileDriver(platform=MobilePlatform.ANDROID, xml_source=SAMPLE_BAD_ANDROID_XML)
    driver.add_log(
        AppLogRecord(
            platform=MobilePlatform.ANDROID,
            level="ERROR",
            tag="AndroidRuntime",
            message="FATAL EXCEPTION: main api_key=sk-proj-secret1234567890",
        )
    )

    harness = AssertionHarness(driver, test_name="tests/mobile/test_checkout.py::test_crash")
    harness.invariants(no_a11y_violations=True, a11y_min_impact=A11yImpact.MODERATE)

    mob_rep = audit_mobile_a11y(harness, fail_on_violation=False)
    assert not mob_rep.passed
    assert len(mob_rep.violations) >= 1

    # Evaluator drains driver.device_logs() via plugin hook & evaluates crash + a11y invariants
    ver = harness.evaluate()
    assert not ver.passed
    rules = {v.rule for v in ver.invariant_violations}
    assert "no_app_crashes" in rules
    assert "no_a11y_violations" in rules

    ev = harness.build_evidence(
        metadata={"platform": "android"},
        report=ver,
    )
    logs = get_app_logs(ev)
    assert len(logs) == 1
    assert "sk-proj-secret1234567890" not in logs[0].message
    assert len(get_mobile_a11y_reports(ev)) == 1

    # HTMLReportSink renders body mobile logs + tab mobile a11y + android platform chip
    html = render_html_report([ev])
    assert "Mobile Device &amp; App Logs" in html
    assert "Mobile A11y" in html
    assert "FATAL EXCEPTION" in html
    assert "sk-proj-secret1234567890" not in html
    assert '<span class="chip mono">android</span>' in html

    # SARIFSink emits mobile-a11y/* and zero-trust/app-crash rules
    sarif = render_sarif_report([ev])
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "zero-trust/app-crash" in rule_ids
    assert any(rid.startswith("mobile-a11y/") for rid in rule_ids)

    # Confirm sinks work on disk as well
    from pathlib import Path

    assert isinstance(tmp_path, Path)
    assert HTMLReportSink().write([ev], tmp_path / "report.html").exists()
    assert SARIFSink().write([ev], tmp_path / "report.sarif").exists()

    # Prompt addendum via core build_action_system_prompt
    native_snap = PageSnapshot(
        url="app://checkout",
        marks=[
            ElementMark(
                mark_id=1,
                tag="button",
                resource_id="com.app:id/pay",
                bbox=BoundingBox(x=10, y=10, width=100, height=60),
            )
        ],
    )
    web_snap = PageSnapshot(url="https://example.com/checkout")
    assert MOBILE_ACTION_PROMPT_ADDENDUM.strip() in build_action_system_prompt(native_snap)
    assert MOBILE_ACTION_PROMPT_ADDENDUM.strip() not in build_action_system_prompt(web_snap)


def test_mobile_plugin_respects_plugin_options_disabling_crash_and_anr() -> None:
    clear_registered_plugins()
    register_plugin(MobilePlugin())

    harness = AssertionHarness(test_name="tests/mobile/test_opts.py::test_disabled")
    record_app_log(
        harness,
        AppLogRecord(
            platform=MobilePlatform.ANDROID,
            level="ERROR",
            tag="AndroidRuntime",
            message="FATAL EXCEPTION: main",
        ),
    )
    record_app_log(
        harness,
        AppLogRecord(
            platform=MobilePlatform.ANDROID,
            level="ERROR",
            tag="ActivityManager",
            message="ANR in com.example.app",
        ),
    )
    harness.invariants(plugin_options={"mobile": {"no_app_crashes": False, "no_anr": False}})

    evaluator = ZeroTrustEvaluator()
    report = evaluator.evaluate(
        invariants=harness.invariant_config,
        network_records=(),
        network_rules=(),
        console_errors=(),
        page_errors=(),
        steps=(),
        assertions=(),
        extensions=harness.extensions,
    )
    assert report.passed


def test_mobile_plugin_fails_closed_when_device_logs_raises() -> None:
    clear_registered_plugins()
    register_plugin(MobilePlugin())

    class _ExplodingLogsDriver:
        def device_logs(self, *, clear: bool = False) -> list[AppLogRecord]:
            raise RuntimeError("logcat disconnected api_key=sk-test-99999999999999")

        def current_url(self) -> str:
            return "app://home"

        def cookies(self) -> list[dict[str, object]]:
            return []

        def local_storage(self) -> dict[str, str]:
            return {}

        def attach_observer(self, **_kw: object) -> None:
            pass

        def close(self) -> None:
            pass

    harness = AssertionHarness(_ExplodingLogsDriver(), test_name="tests/mobile/test_err.py::t")  # type: ignore[arg-type]
    with pytest.raises(InvariantViolationError):
        harness.verify()
    report = harness.evaluate()
    rules = {v.rule for v in report.invariant_violations}
    assert {"no_app_crashes", "no_anr"} <= rules
    assert all("sk-test-99999999999999" not in v.message for v in report.invariant_violations)
    assert isinstance(InvariantConfig(), InvariantConfig)


def test_mobile_plugin_singleton_detects_identical_crash_across_drivers() -> None:
    from reinwright_mobile.invariants import check_mobile_invariants
    from reinwright_mobile.plugin import _sanitize_log_dump

    clear_registered_plugins()
    singleton = MobilePlugin()
    register_plugin(singleton)

    crash = AppLogRecord(
        level="FATAL",
        tag="AndroidRuntime",
        message="FATAL EXCEPTION: main - repeated crash",
        timestamp="2026-01-01 api_key=MY_TOP_SECRET_12345",
        platform=MobilePlatform.ANDROID,
    )

    class _StaticCrashDriver:
        def device_logs(self, *, clear: bool = False) -> list[AppLogRecord]:
            return [crash]

        def current_url(self) -> str:
            return "app://home"

        def cookies(self) -> list[dict[str, object]]:
            return []

        def local_storage(self) -> dict[str, str]:
            return {}

        def attach_observer(self, **_kw: object) -> None:
            pass

        def close(self) -> None:
            pass

    h1 = AssertionHarness(_StaticCrashDriver(), test_name="tests/m/test_1.py::t1")  # type: ignore[arg-type]
    h2 = AssertionHarness(_StaticCrashDriver(), test_name="tests/m/test_2.py::t2")  # type: ignore[arg-type]

    r1 = h1.evaluate()
    r2 = h2.evaluate()
    assert not r1.passed and "no_app_crashes" in {v.rule for v in r1.invariant_violations}
    assert not r2.passed and "no_app_crashes" in {v.rule for v in r2.invariant_violations}

    # Timestamp secret redaction in both _sanitize_log_dump and check_mobile_invariants
    dumped = _sanitize_log_dump(crash)
    assert "MY_TOP_SECRET_12345" not in dumped["timestamp"]
    viols: list[object] = []
    check_mobile_invariants(invariants=InvariantConfig(), app_logs=[crash], violations=viols)  # type: ignore[arg-type]
    assert "MY_TOP_SECRET_12345" not in str(viols)


@pytest.mark.parametrize(
    ("tag", "message"),
    [
        ("ReportCrash", "Exception Type: EXC_BREAKPOINT (SIGTRAP) api_key=ios_secret_111"),
        ("SpringBoard", "Termination Reason: FRONTBOARD 0x8badf00d Bearer ios_tok_222"),
        ("FrontBoard", "Watchdog timeout exceeded for scene com.example.app password=ios_pw_333"),
    ],
)
def test_hardened_ios_crash_markers_and_sarif_redaction(tag: str, message: str) -> None:
    clear_registered_plugins()
    register_plugin(MobilePlugin())

    harness = AssertionHarness(test_name="tests/mobile/test_ios_crashes.py::test_watchdog")
    record_app_log(
        harness,
        AppLogRecord(
            platform=MobilePlatform.IOS,
            level="ERROR",
            tag=tag,
            message=message,
            timestamp="2026-12-27T12:00:00Z api_key=ts_secret_444",
        ),
    )

    ver = harness.evaluate()
    assert ver.passed is False
    assert "no_app_crashes" in {v.rule for v in ver.invariant_violations}

    ev = harness.build_evidence(metadata={"platform": "ios"}, report=ver)
    sarif = render_sarif_report([ev])
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert any(r["ruleId"] == "zero-trust/app-crash" for r in results)

    serialized = f"{ver.model_dump_json()} {sarif}"
    for secret in ("ios_secret_111", "ios_tok_222", "ios_pw_333", "ts_secret_444"):
        assert secret not in serialized


def test_android_anr_and_lmkd_evictions_and_sarif_screen_uri_redaction() -> None:
    clear_registered_plugins()
    register_plugin(MobilePlugin())

    # Benign LMKD evictions (cch, cch+5, prev, svcb, prcp, btop) MUST NOT fail
    benign_harness = AssertionHarness(test_name="tests/mobile/test_lmkd.py::test_benign")
    for suffix in ("cch", "cch+5 CEM", "prev LAST", "svcb", "prcp", "btop"):
        record_app_log(
            benign_harness,
            AppLogRecord(
                platform=MobilePlatform.ANDROID,
                level="INFO",
                tag="ActivityManager",
                message=f"Process com.google.android.gms (pid 1234) has died: {suffix}",
            ),
        )
    assert benign_harness.evaluate().passed is True

    # ANR + mobile-a11y with secret in screen URI emits clean redacted SARIF 2.1.0 + HTML
    anr_harness = AssertionHarness(test_name="tests/mobile/test_anr.py::test_anr")
    record_app_log(
        anr_harness,
        AppLogRecord(
            platform=MobilePlatform.ANDROID,
            level="ERROR",
            tag="ActivityManager",
            message="Application Not Responding in com.demo.app api_key=anr_secret_888",
        ),
    )
    audit_mobile_a11y(
        anr_harness,
        SAMPLE_BAD_ANDROID_XML,
        platform=MobilePlatform.ANDROID,
        screen="app://checkout?token=screen_secret_999",
        fail_on_violation=False,
    )
    ver = anr_harness.evaluate()
    assert ver.passed is False
    assert {"no_anr", "no_a11y_violations"} <= {v.rule for v in ver.invariant_violations}

    ev = anr_harness.build_evidence(metadata={"platform": "android"}, report=ver)
    sarif = render_sarif_report([ev])
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "zero-trust/app-anr" in rule_ids
    assert "mobile-a11y/missing-label" in rule_ids
    sarif_str = str(sarif)
    assert "anr_secret_888" not in sarif_str
    assert "screen_secret_999" not in sarif_str

    html = render_html_report([ev])
    assert "Application Not Responding" in html
    assert "anr_secret_888" not in html
    assert "screen_secret_999" not in html


def test_audit_mobile_a11y_platform_aware_density_and_public_only_harness() -> None:
    from reinwright_mobile.plugin import collect_device_logs

    from reinwright.exceptions import AccessibilityViolationError
    from reinwright.types import VerificationReport

    ios_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <AppiumAUT>
      <XCUIElementTypeApplication name="Shop" visible="true" x="0" y="0" width="390" height="844">
        <XCUIElementTypeButton name="ok_btn" label="OK" enabled="true" visible="true" x="10" y="10" width="44" height="44" />
      </XCUIElementTypeApplication>
    </AppiumAUT>
    """

    class _IOSDriverWithDensity:
        platform = MobilePlatform.IOS
        display_density = 3.0

        def page_source(self) -> str:
            return ios_xml

        def current_url(self) -> str:
            return "ios://com.shop/Home"

        def device_logs(self, *, clear: bool = False) -> list[AppLogRecord]:
            return [AppLogRecord(platform=MobilePlatform.IOS, level="INFO", tag="App", message="OK")]

    # Public-only duck-typed harness (NO _driver, NO _require_driver, NO _format_failure_report!)
    class _PublicOnlyHarness:
        test_name = "test_public_only_mobile_harness"

        def __init__(self, driver: object) -> None:
            self.driver = driver
            self._exts: dict[str, object] = {}

        @property
        def extensions(self) -> dict[str, object]:
            return dict(self._exts)

        def set_extension(self, namespace: str, value: object) -> None:
            self._exts[namespace] = value

        def evaluate(self) -> VerificationReport:
            return VerificationReport(passed=False)

    public_harness = _PublicOnlyHarness(_IOSDriverWithDensity())
    # Explicit platform="ios" MUST ignore driver.display_density=3.0
    rep_ios = audit_mobile_a11y(public_harness, platform=MobilePlatform.IOS)
    assert rep_ios.passed is True
    assert len(collect_device_logs(public_harness)) == 1

    # Failing audit raises AccessibilityViolationError without calling any private harness method
    class _BadDriver:
        platform = MobilePlatform.ANDROID
        display_density = 3.0

        def page_source(self) -> str:
            return SAMPLE_BAD_ANDROID_XML

        def current_url(self) -> str:
            return "android://com.shop/.Bad"

    bad_public_harness = _PublicOnlyHarness(_BadDriver())
    with pytest.raises(AccessibilityViolationError, match="test_public_only_mobile_harness"):
        audit_mobile_a11y(bad_public_harness, fail_on_violation=True)


def test_mobile_plugin_optional_network_proxy_and_zero_private_core_imports() -> None:
    import ast
    from pathlib import Path

    import httpx
    from reinwright_mobile.network_proxy import MobileNetworkProxy
    from reinwright_mobile.plugin import attach_mobile_network_proxy

    harness = AssertionHarness(test_name="test_plugin_proxy_interop")
    plugin = MobilePlugin()
    assert plugin.network_proxy is None

    with MobileNetworkProxy(
        target_base_url="https://api.example.com",
        upstream_transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True})),
    ) as proxy:
        plugin.attach_network_proxy(proxy, harness=harness)
        assert plugin.network_proxy is proxy
        attach_mobile_network_proxy(harness, proxy)
        with httpx.Client(trust_env=False) as client:
            assert client.get(f"{proxy.proxy_url}/ping").status_code == 200
        plugin.detach_network_proxy()
        assert plugin.network_proxy is None

    assert len(harness.network_records) == 1
    assert harness.verify().passed is True

    # Enforce Non-Negotiable Rule #1 across all owned source modules
    src_dir = Path(__file__).resolve().parent.parent / "src" / "reinwright_mobile"
    for filename in ("network_proxy.py", "invariants.py", "a11y.py", "mobile_a11y.py", "plugin.py"):
        tree = ast.parse((src_dir / filename).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith("reinwright.core"), f"{filename}: {node.module}"
                assert not node.module.startswith("reinwright.harness"), f"{filename}: {node.module}"
                if node.module == "reinwright" or node.module.startswith("reinwright."):
                    for alias in node.names:
                        assert not alias.name.startswith("_"), f"{filename}: {alias.name}"
