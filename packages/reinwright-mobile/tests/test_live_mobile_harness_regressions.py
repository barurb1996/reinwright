"""Regression tests for dotenv UTF-8 BOM, Android lmkd invariant filtering, and CI replay mode."""

from __future__ import annotations

from pathlib import Path

import pytest
from reinwright_mobile.types import AppLogRecord, MobilePlatform

from reinwright.harness.cli import _check_dotenv_status
from reinwright.harness.dotenv import load_dotenv, parse_dotenv


class TestDotenvUtf8BomRegression:
    """Bug #1: UTF-8 BOM at the start of `.env` silently dropped the first key."""

    def test_parse_dotenv_strips_utf8_bom_on_first_key(self) -> None:
        raw = "\ufeffANTHROPIC_API_KEY=sk-ant-test-123\nREINWRIGHT_PROVIDER=anthropic\n"
        parsed = parse_dotenv(raw)
        assert parsed["ANTHROPIC_API_KEY"] == "sk-ant-test-123"
        assert parsed["REINWRIGHT_PROVIDER"] == "anthropic"

    def test_load_dotenv_and_doctor_handle_utf8_bom_file(self, tmp_path: Path) -> None:
        env_file = tmp_path / ".env"
        env_file.write_bytes(b"\xef\xbb\xbfANTHROPIC_API_KEY=sk-ant-bom-val\n")

        target_env: dict[str, str] = {}
        loaded = load_dotenv(env_file, environ=target_env)
        assert loaded == env_file.resolve()
        assert target_env["ANTHROPIC_API_KEY"] == "sk-ant-bom-val"

        status = _check_dotenv_status(loaded_path=env_file)
        assert "1 key(s)" in status



class TestMobileInvariantsAndReplayModeRegressions:
    def test_android_lmkd_cached_process_eviction_is_not_flagged_as_app_crash(self) -> None:
        """Bug #17: ActivityManager `has died: cch+5 CEM` is routine OS memory reclaim, not a crash."""
        from reinwright_mobile.invariants import check_mobile_invariants
        from reinwright_mobile.reporter import _classify_mobile_log

        from reinwright.types import InvariantConfig, InvariantViolation

        benign_logs = [
            AppLogRecord(
                timestamp="1",
                level="INFO",
                tag="ActivityManager",
                message="Process com.google.android.gms (pid 5479) has died: cch+5 CEM",
                platform=MobilePlatform.ANDROID,
            ),
            AppLogRecord(
                timestamp="2",
                level="INFO",
                tag="ActivityManager",
                message="Process com.google.process.gservices (pid 1818) has died: cch+45 CEM",
                platform=MobilePlatform.ANDROID,
            ),
            AppLogRecord(
                timestamp="3",
                level="INFO",
                tag="ActivityManager",
                message="Process com.android.vending (pid 3102) has died: prev LAST",
                platform=MobilePlatform.ANDROID,
            ),
        ]
        violations: list[InvariantViolation] = []
        check_mobile_invariants(
            invariants=InvariantConfig(plugin_options={"mobile": {"no_app_crashes": True, "no_anr": True}}),
            app_logs=benign_logs,
            violations=violations,
        )
        assert violations == []
        assert all(_classify_mobile_log(rec) is None for rec in benign_logs)

        # Real foreground process death & FATAL EXCEPTION MUST still trigger no_app_crashes
        real_crash = AppLogRecord(
            timestamp="4",
            level="INFO",
            tag="ActivityManager",
            message="Process com.saucelabs.mydemoapp.rn (pid 9912) has died: fg TOP",
            platform=MobilePlatform.ANDROID,
        )
        real_violations: list[InvariantViolation] = []
        check_mobile_invariants(
            invariants=InvariantConfig(plugin_options={"mobile": {"no_app_crashes": True}}),
            app_logs=[real_crash],
            violations=real_violations,
        )
        assert len(real_violations) == 1
        assert real_violations[0].rule == "no_app_crashes"
        assert _classify_mobile_log(real_crash) == "CRASH"

    def test_replay_mode_allows_missing_llm_api_key_in_ci(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Bug #18: `--reinwright-cache=replay` must work on PR CI runners with zero LLM API keys."""
        from reinwright.exceptions import ProviderError, ReplayCacheError
        from reinwright.harness.plugin import _ReplayOnlyProvider
        from reinwright.types import AgentConfig, CacheMode, ProviderConfig, ProviderName

        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

        # Calling the fixture generator body directly for REPLAY vs RECORD
        from reinwright.harness.plugin import reinwright_provider

        fn = getattr(reinwright_provider, "__wrapped__", None)
        if fn is None:
            fn = getattr(reinwright_provider, "_fixture_function", reinwright_provider)

        replay_gen = fn(
            ProviderConfig(provider=ProviderName.OPENAI),
            AgentConfig(cache_mode=CacheMode.REPLAY),
        )
        replay_provider = next(replay_gen)
        assert isinstance(replay_provider, _ReplayOnlyProvider)
        with pytest.raises(ReplayCacheError):
            replay_provider.decide_action()
        with pytest.raises(ReplayCacheError):
            replay_provider.extract()
        replay_gen.close()

        # Non-replay modes MUST still fail fast when API key is missing
        record_gen = fn(
            ProviderConfig(provider=ProviderName.OPENAI),
            AgentConfig(cache_mode=CacheMode.RECORD),
        )
        with pytest.raises(ProviderError):
            next(record_gen)

