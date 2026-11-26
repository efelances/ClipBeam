"""Tests for desktop lifecycle helpers, tray icon generation, and single-instance mutex."""

from __future__ import annotations

import subprocess
import sys

from clipbeam.desktop.app import (
    DesktopJsApi,
    SingleInstanceGuard,
    create_tray_icon_image,
    send_files_to_running_instance,
)


def test_desktop_js_api_exposes_no_window_attribute():
    api = DesktopJsApi()
    assert not hasattr(api, "window")
    public_attrs = sorted(a for a in dir(api) if not a.startswith("_"))
    assert public_attrs == ["open_folder", "pick_files", "pick_folder"]


def test_send_files_missing_runtime_returns_false(tmp_path):
    assert send_files_to_running_instance(tmp_path, [str(tmp_path / "a.txt")]) is False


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
    assert proc.stdout.strip() == "1.0.0"
