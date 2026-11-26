"""Tests for mDNS hostname, isolated HKCU registry helpers, and global hotkey lifecycle."""

from __future__ import annotations

import winreg

from clipbeam.core.network import get_mdns_hostname
from clipbeam.desktop.windows_integration import (
    GlobalHotkeyManager,
    is_context_menu_enabled,
    is_startup_enabled,
    set_context_menu_enabled,
    set_startup_enabled,
)


def test_mdns_hostname_format():
    host = get_mdns_hostname()
    assert host.endswith(".local")
    assert " " not in host


def test_registry_context_menu_and_startup_isolated():
    test_shell = r"Software\ClipBeamTest\shell\ClipBeamSend"
    test_run = r"Software\ClipBeamTest\Run"
    try:
        assert is_context_menu_enabled(shell_key=test_shell) is False
        assert set_context_menu_enabled(
            True,
            '"C:\\Temp\\ClipBeam.exe"',
            icon_path="C:\\Temp\\clipbeam.ico",
            shell_key=test_shell,
        )
        assert is_context_menu_enabled(shell_key=test_shell) is True
        assert set_context_menu_enabled(False, "", shell_key=test_shell)
        assert is_context_menu_enabled(shell_key=test_shell) is False

        assert is_startup_enabled(run_key=test_run, value_name="ClipBeamTest") is False
        assert set_startup_enabled(
            True, '"C:\\Temp\\ClipBeam.exe"', run_key=test_run, value_name="ClipBeamTest"
        )
        assert is_startup_enabled(run_key=test_run, value_name="ClipBeamTest") is True
        assert set_startup_enabled(False, "", run_key=test_run, value_name="ClipBeamTest")
        assert is_startup_enabled(run_key=test_run, value_name="ClipBeamTest") is False
    finally:
        for sub in (
            r"Software\ClipBeamTest\shell\ClipBeamSend\command",
            r"Software\ClipBeamTest\shell\ClipBeamSend",
            r"Software\ClipBeamTest\shell",
            r"Software\ClipBeamTest\Run",
            r"Software\ClipBeamTest",
        ):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
            except OSError:
                pass


def test_global_hotkey_manager_start_stop():
    mgr = GlobalHotkeyManager(on_toggle_pause=lambda: None, on_screenshot=lambda: None)
    mgr.start()
    mgr.stop()
