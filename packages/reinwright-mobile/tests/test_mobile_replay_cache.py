"""100% offline tests for mobile ReplayCacheStore fingerprinting, similarity,
and full AIDriver + FakeMobileDriver record -> replay ($0.00) -> heal cycles.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from reinwright_mobile import FakeMobileDriver, default_mobile_marks
from reinwright_mobile.types import (
    MobilePlatform,
)

from reinwright.core.agent import AIDriver
from reinwright.core.providers import MockProvider
from reinwright.core.replay_cache import (
    ReplayCacheStore,
    compute_mark_similarity,
    element_fingerprint,
    find_matching_mark,
)
from reinwright.exceptions import ReplayCacheError
from reinwright.types import (
    ActionType,
    AgentAction,
    AgentConfig,
    BoundingBox,
    CacheMode,
    ElementMark,
)


class TestMobileFingerprintingAndSimilarity:
    def test_mobile_fingerprint_and_similarity_weight_a11y_and_resource_id(self) -> None:
        original = ElementMark(
            mark_id=3,
            tag="button",
            role="button",
            name="Sign In",
            text="Sign In",
            selector="~sign_in_btn",
            bbox=BoundingBox(x=60.0, y=760.0, width=960.0, height=132.0),
            accessibility_id="sign_in_btn",
            resource_id="com.example.app:id/sign_in_btn",
            element_class="android.widget.Button",
        )
        shifted_same_id = ElementMark(
            mark_id=5,
            tag="button",
            role="button",
            name="Continue",
            text="Continue",
            selector="~sign_in_btn",
            bbox=BoundingBox(x=80.0, y=810.0, width=920.0, height=120.0),
            accessibility_id="sign_in_btn",
            resource_id="com.example.app:id/sign_in_btn",
            element_class="android.widget.Button",
        )
        unrelated = ElementMark(
            mark_id=4,
            tag="button",
            role="button",
            name="Cancel",
            text="Cancel",
            selector="~cancel_btn",
            bbox=BoundingBox(x=60.0, y=920.0, width=960.0, height=120.0),
            accessibility_id="cancel_btn",
            resource_id="com.example.app:id/cancel_btn",
            element_class="android.widget.Button",
        )

        fp = element_fingerprint(original)
        assert fp["accessibility_id"] == "sign_in_btn"
        assert fp["resource_id"] == "com.example.app:id/sign_in_btn"
        assert fp["element_class"] == "android.widget.Button"

        sim_same = compute_mark_similarity(original, shifted_same_id)
        sim_diff = compute_mark_similarity(original, unrelated)
        assert sim_same > sim_diff
        assert sim_same > 0.7

        matched = find_matching_mark(original, [unrelated, shifted_same_id])
        assert matched is shifted_same_id

    def test_custom_mobile_schemes_produce_distinct_cache_keys(self) -> None:
        store = ReplayCacheStore()
        marks = default_mobile_marks(MobilePlatform.ANDROID)

        k_home = store.compute_key(
            goal="Open checkout",
            url="myapp://home?utm=1",
            step_index=1,
            marks=marks,
        )
        k_home_same = store.compute_key(
            goal="Open checkout",
            url="myapp://home?utm=2",
            step_index=1,
            marks=marks,
        )
        k_checkout = store.compute_key(
            goal="Open checkout",
            url="myapp://checkout?utm=1",
            step_index=1,
            marks=marks,
        )
        assert k_home == k_home_same
        assert k_home != k_checkout

        # Changing accessibility_id/resource_id invalidates key
        mutated = [m.model_copy(deep=True) for m in marks]
        mutated[2].accessibility_id = "sign_in_v2"
        k_mutated = store.compute_key(
            goal="Open checkout",
            url="myapp://home",
            step_index=1,
            marks=mutated,
        )
        assert k_mutated != k_home


class TestMobileAIDriverReplayCacheCycle:
    def test_mobile_record_replay_zero_cost_with_shifted_coordinates_and_heal(
        self, tmp_path: Path
    ) -> None:
        # 1. RECORD phase on Android FakeMobileDriver using mobile actions
        rec_driver = FakeMobileDriver(platform=MobilePlatform.ANDROID)
        rec_provider = MockProvider(
            actions=[
                AgentAction(
                    action=ActionType.FILL,
                    mark_id=1,
                    text="mobile.user@example.com",
                    reason="Enter email",
                ),
                AgentAction(
                    action=ActionType.HIDE_KEYBOARD,
                    reason="Dismiss soft keyboard",
                ),
                AgentAction(
                    action=ActionType.SWIPE,
                    direction="up",
                    amount=300,
                    reason="Scroll to Sign In button",
                ),
                AgentAction(
                    action=ActionType.TAP,
                    mark_id=3,
                    reason="Tap Sign In",
                ),
                AgentAction(
                    action=ActionType.DONE,
                    reason="Logged in",
                ),
            ]
        )

        ai_rec = AIDriver(
            rec_driver,
            rec_provider,
            config=AgentConfig(
                step_delay_ms=0,
                cache_mode=CacheMode.RECORD,
                cache_dir=str(tmp_path),
            ),
            test_name="test_mobile_login_flow",
        )
        rec_result = ai_rec.achieve("Sign in to the mobile app")
        assert rec_result.completed is True
        assert rec_result.steps_taken == 5
        assert len(rec_provider.action_calls) == 5

        # 2. REPLAY phase with slightly shifted element coordinates (same a11y/resource IDs)
        shifted_marks = [
            m.model_copy(
                update={
                    "bbox": BoundingBox(
                        x=m.bbox.x + 14.0,
                        y=m.bbox.y + 22.0,
                        width=m.bbox.width,
                        height=m.bbox.height,
                    )
                }
            )
            for m in default_mobile_marks(MobilePlatform.ANDROID)
        ]
        rep_driver = FakeMobileDriver(platform=MobilePlatform.ANDROID, marks=shifted_marks)
        rep_provider = MockProvider(
            actions=[AgentAction(action=ActionType.FAIL, reason="Must never invoke LLM in replay")]
        )
        ai_rep = AIDriver(
            rep_driver,
            rep_provider,
            config=AgentConfig(
                step_delay_ms=0,
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(tmp_path),
            ),
            test_name="test_mobile_login_flow",
        )
        rep_result = ai_rep.achieve("Sign in to the mobile app")
        assert rep_result.completed is True
        assert rep_result.steps_taken == 5
        assert rep_result.cache_hits == 5
        assert rep_result.healed_steps == 0
        assert len(rep_provider.action_calls) == 0
        assert all(step.from_cache for step in rep_result.steps)
        assert all(
            step.token_usage is not None
            and step.token_usage.cached
            and step.token_usage.cost_usd == 0.0
            for step in rep_result.steps
        )
        assert [a.action for a in rep_driver.executed_actions] == [
            ActionType.FILL,
            ActionType.HIDE_KEYBOARD,
            ActionType.SWIPE,
            ActionType.TAP,
        ]

        # 3. Changed UI (button accessibility_id/resource_id changed) misses strict REPLAY
        redesigned_marks = [m.model_copy(deep=True) for m in default_mobile_marks(MobilePlatform.ANDROID)]
        redesigned_marks[2].accessibility_id = "primary_submit_cta"
        redesigned_marks[2].resource_id = "com.example.app:id/primary_submit_cta"
        redesigned_marks[2].selector = "~primary_submit_cta"

        strict_fail_driver = FakeMobileDriver(
            platform=MobilePlatform.ANDROID, marks=redesigned_marks
        )
        ai_strict = AIDriver(
            strict_fail_driver,
            MockProvider(),
            config=AgentConfig(
                step_delay_ms=0,
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(tmp_path),
            ),
            test_name="test_mobile_login_flow",
        )
        with pytest.raises(ReplayCacheError):
            ai_strict.achieve("Sign in to the mobile app")

        # 4. HEAL mode falls back to LLM, updates cache, and subsequent REPLAY is $0.00 again
        heal_driver = FakeMobileDriver(platform=MobilePlatform.ANDROID, marks=redesigned_marks)
        heal_provider = MockProvider(
            actions=[
                AgentAction(action=ActionType.FILL, mark_id=1, text="mobile.user@example.com"),
                AgentAction(action=ActionType.TAP, mark_id=3, reason="Tap redesigned CTA"),
                AgentAction(action=ActionType.DONE, reason="Healed login complete"),
            ]
        )
        ai_heal = AIDriver(
            heal_driver,
            heal_provider,
            config=AgentConfig(
                step_delay_ms=0,
                cache_mode=CacheMode.HEAL,
                cache_dir=str(tmp_path),
            ),
            test_name="test_mobile_login_flow",
        )
        heal_result = ai_heal.achieve("Sign in to the mobile app")
        assert heal_result.completed is True
        assert heal_result.healed_steps == 3
        assert len(heal_provider.action_calls) == 3

        # Subsequent strict REPLAY on the redesigned screen succeeds at $0.00
        replay_after_heal_driver = FakeMobileDriver(
            platform=MobilePlatform.ANDROID, marks=redesigned_marks
        )
        ai_rep2 = AIDriver(
            replay_after_heal_driver,
            MockProvider(actions=[AgentAction(action=ActionType.FAIL, reason="No LLM expected")]),
            config=AgentConfig(
                step_delay_ms=0,
                cache_mode=CacheMode.REPLAY,
                cache_dir=str(tmp_path),
            ),
            test_name="test_mobile_login_flow",
        )
        rep2_result = ai_rep2.achieve("Sign in to the mobile app")
        assert rep2_result.completed is True
        assert rep2_result.cache_hits == 3
        assert rep2_result.healed_steps == 0
        assert len(rep2_result.steps) == 3
