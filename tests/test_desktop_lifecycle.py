"""Tests for desktop lifecycle helpers, tray icon generation, and single-instance mutex."""

from __future__ import annotations

import subprocess
import sys

from clipbeam.desktop.app import SingleInstanceGuard, create_tray_icon_image


def test_tray_icon_image_dimensions():
    img = create_tray_icon_image(64)
    assert img.size == (64, 64)
    assert img.mode == "RGBA"


def test_single_instance_mutex_acquire_release():
    guard1 = SingleInstanceGuard(name="Local\\ClipBeamTestMutex_1")
    assert guard1.acquire() is True
    try:
        guard2 = SingleInstanceGuard(name="Local\\ClipBeamTestMutex_1")
        assert guard2.acquire() is False
        assert guard2.already_running is True
        guard2.release()
    finally:
        guard1.release()


def test_cli_version_subprocess():
    proc = subprocess.run(
        [sys.executable, "-m", "clipbeam", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.stdout.strip() == "0.1.0"
