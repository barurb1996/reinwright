"""Pure W3C WebDriver Actions builders for mobile touch gestures and keyboard input.

All pointer actions emit explicit ``"origin": "viewport"`` coordinates as required
by Appium 2 (UIAutomator2 / XCUITest) W3C WebDriver protocol compliance.
"""

from __future__ import annotations

from typing import Any

W3C_KEY_BACKSPACE = "\uE003"

W3C_KEY_CODES: dict[str, str] = {
    "enter": "\uE007",
    "return": "\uE006",
    "backspace": W3C_KEY_BACKSPACE,
    "tab": "\uE004",
    "escape": "\uE00C",
    "space": "\uE00D",
    "arrowleft": "\uE012",
    "arrowup": "\uE013",
    "arrowright": "\uE014",
    "arrowdown": "\uE015",
    "delete": "\uE017",
}


def build_tap_actions(
    x: float,
    y: float,
    *,
    pause_ms: int = 50,
    pointer_id: str = "finger1",
) -> list[dict[str, Any]]:
    """Build a single-finger W3C touch tap action sequence at viewport `(x, y)`."""
    ix, iy = int(round(x)), int(round(y))
    hold = max(0, int(pause_ms))
    return [
        {
            "type": "pointer",
            "id": pointer_id,
            "parameters": {"pointerType": "touch"},
            "actions": [
                {
                    "type": "pointerMove",
                    "duration": 0,
                    "origin": "viewport",
                    "x": ix,
                    "y": iy,
                },
                {"type": "pointerDown", "button": 0},
                {"type": "pause", "duration": hold},
                {"type": "pointerUp", "button": 0},
            ],
        }
    ]


def build_long_press_actions(
    x: float,
    y: float,
    *,
    duration_ms: int = 800,
    pointer_id: str = "finger1",
) -> list[dict[str, Any]]:
    """Build a single-finger W3C touch long-press action sequence at viewport `(x, y)`."""
    ix, iy = int(round(x)), int(round(y))
    hold = max(50, int(duration_ms))
    return [
        {
            "type": "pointer",
            "id": pointer_id,
            "parameters": {"pointerType": "touch"},
            "actions": [
                {
                    "type": "pointerMove",
                    "duration": 0,
                    "origin": "viewport",
                    "x": ix,
                    "y": iy,
                },
                {"type": "pointerDown", "button": 0},
                {"type": "pause", "duration": hold},
                {"type": "pointerUp", "button": 0},
            ],
        }
    ]


def build_swipe_actions(
    start_x: float,
    start_y: float,
    end_x: float,
    end_y: float,
    *,
    duration_ms: int = 400,
    pointer_id: str = "finger1",
) -> list[dict[str, Any]]:
    """Build a single-finger W3C touch swipe action sequence in viewport coordinates."""
    dur = max(50, int(duration_ms))
    return [
        {
            "type": "pointer",
            "id": pointer_id,
            "parameters": {"pointerType": "touch"},
            "actions": [
                {
                    "type": "pointerMove",
                    "duration": 0,
                    "origin": "viewport",
                    "x": int(round(start_x)),
                    "y": int(round(start_y)),
                },
                {"type": "pointerDown", "button": 0},
                {
                    "type": "pointerMove",
                    "duration": dur,
                    "origin": "viewport",
                    "x": int(round(end_x)),
                    "y": int(round(end_y)),
                },
                {"type": "pointerUp", "button": 0},
            ],
        }
    ]


def build_pinch_actions(
    center_x: float,
    center_y: float,
    *,
    viewport_width: int = 1080,
    viewport_height: int = 1920,
    zoom_in: bool = False,
    distance: int = 120,
    duration_ms: int = 400,
) -> list[dict[str, Any]]:
    """Build a two-finger W3C touch pinch/zoom sequence clamped inside viewport bounds."""
    max_x = max(0, int(viewport_width) - 1)
    max_y = max(0, int(viewport_height) - 1)

    def _clamp_x(val: int) -> int:
        return max(0, min(max_x, val))

    def _clamp_y(val: int) -> int:
        return max(0, min(max_y, val))

    cx = _clamp_x(int(round(center_x)))
    cy = _clamp_y(int(round(center_y)))
    near = 20
    far = max(near + 20, int(distance))
    dur = max(50, int(duration_ms))

    if zoom_in:
        f1_start, f1_end = _clamp_x(cx - near), _clamp_x(cx - far)
        f2_start, f2_end = _clamp_x(cx + near), _clamp_x(cx + far)
    else:
        f1_start, f1_end = _clamp_x(cx - far), _clamp_x(cx - near)
        f2_start, f2_end = _clamp_x(cx + far), _clamp_x(cx + near)

    return [
        {
            "type": "pointer",
            "id": "finger1",
            "parameters": {"pointerType": "touch"},
            "actions": [
                {
                    "type": "pointerMove",
                    "duration": 0,
                    "origin": "viewport",
                    "x": f1_start,
                    "y": cy,
                },
                {"type": "pointerDown", "button": 0},
                {
                    "type": "pointerMove",
                    "duration": dur,
                    "origin": "viewport",
                    "x": f1_end,
                    "y": cy,
                },
                {"type": "pointerUp", "button": 0},
            ],
        },
        {
            "type": "pointer",
            "id": "finger2",
            "parameters": {"pointerType": "touch"},
            "actions": [
                {
                    "type": "pointerMove",
                    "duration": 0,
                    "origin": "viewport",
                    "x": f2_start,
                    "y": cy,
                },
                {"type": "pointerDown", "button": 0},
                {
                    "type": "pointerMove",
                    "duration": dur,
                    "origin": "viewport",
                    "x": f2_end,
                    "y": cy,
                },
                {"type": "pointerUp", "button": 0},
            ],
        },
    ]


def build_send_keys_actions(
    text: str,
    *,
    keyboard_id: str = "keyboard",
) -> list[dict[str, Any]]:
    """Build a W3C key action sequence typing each character in *text*."""
    if not text:
        return []
    key_actions: list[dict[str, Any]] = []
    for ch in text:
        key_actions.append({"type": "keyDown", "value": ch})
        key_actions.append({"type": "keyUp", "value": ch})
    return [{"type": "key", "id": keyboard_id, "actions": key_actions}]


def build_backspace_actions(
    count: int = 1,
    *,
    max_count: int = 64,
    keyboard_id: str = "keyboard",
) -> list[dict[str, Any]]:
    """Build a bounded W3C key action sequence sending *count* Backspace presses."""
    bounded = max(0, min(int(count), max(1, int(max_count))))
    if bounded == 0:
        return []
    key_actions: list[dict[str, Any]] = []
    for _ in range(bounded):
        key_actions.append({"type": "keyDown", "value": W3C_KEY_BACKSPACE})
        key_actions.append({"type": "keyUp", "value": W3C_KEY_BACKSPACE})
    return [{"type": "key", "id": keyboard_id, "actions": key_actions}]


__all__ = [
    "W3C_KEY_BACKSPACE",
    "W3C_KEY_CODES",
    "build_backspace_actions",
    "build_long_press_actions",
    "build_pinch_actions",
    "build_send_keys_actions",
    "build_swipe_actions",
    "build_tap_actions",
]
