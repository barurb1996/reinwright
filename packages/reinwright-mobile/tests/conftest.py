"""Pytest configuration and offline helpers for ``reinwright-mobile`` tests."""

from __future__ import annotations

import importlib.metadata
import io
import struct
import zlib

import pytest
from reinwright_mobile.plugin import MobilePlugin

from reinwright.plugins import register_plugin

if not any(ep.name == "reinwright_mobile" for ep in importlib.metadata.entry_points(group="pytest11")):
    pytest_plugins = ["reinwright_mobile.pytest_plugin"]


def make_png_bytes(
    width: int = 32,
    height: int = 32,
    color: tuple[int, int, int] = (240, 240, 240),
) -> bytes:
    """Generate a valid RGB PNG image buffer without requiring Pillow."""
    try:
        from PIL import Image

        img = Image.new("RGB", (width, height), color=color)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return buf.getvalue()
    except ImportError:
        def _chunk(ctype: bytes, data: bytes) -> bytes:
            return (
                struct.pack(">I", len(data))
                + ctype
                + data
                + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)
            )

        ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
        row = b"\x00" + bytes(color) * width
        raw = row * height
        return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw)) + _chunk(b"IEND", b"")


@pytest.fixture(autouse=True)
def _ensure_mobile_plugin_registered() -> None:
    register_plugin(MobilePlugin())
