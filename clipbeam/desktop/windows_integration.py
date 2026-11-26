"""Windows Explorer context menu, startup registration (HKCU), and global hotkeys."""

from __future__ import annotations

import ctypes
import re
import sys
import threading
from ctypes import wintypes
from typing import Callable

DEFAULT_CONTEXT_SHELL_KEY = r"Software\Classes\*\shell\ClipBeamSend"
DEFAULT_DIR_CONTEXT_SHELL_KEY = r"Software\Classes\Directory\shell\ClipBeamSend"
DEFAULT_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
DEFAULT_RUN_VALUE = "ClipBeam"


def _sanitize_reg_label(label: str) -> str:
    return re.sub(r"[^A-Za-z0-9 _.-]", "", label or "").strip() or "Send with ClipBeam"


def is_context_menu_enabled(shell_key: str = DEFAULT_CONTEXT_SHELL_KEY) -> bool:
    if sys.platform != "win32":
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{shell_key}\\command", 0, winreg.KEY_READ):
            return True
    except OSError:
        return False


def set_context_menu_enabled(
    enabled: bool,
    target_cmd: str,
    icon_path: str = "",
    label: str = "Send with ClipBeam",
    shell_key: str = DEFAULT_CONTEXT_SHELL_KEY,
) -> bool:
    """Register or remove HKCU right-click menu entry ('*\\shell\\ClipBeamSend')."""
    if sys.platform != "win32":
        return False
    import winreg

    target_keys = [shell_key]
    if shell_key == DEFAULT_CONTEXT_SHELL_KEY:
        target_keys.append(DEFAULT_DIR_CONTEXT_SHELL_KEY)

    if not enabled:
        for base_key in target_keys:
            for sub in (f"{base_key}\\command", base_key):
                try:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
                except OSError:
                    pass
        return True

    clean_label = _sanitize_reg_label(label)
    for base_key in target_keys:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, base_key) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, clean_label)
            if icon_path:
                winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, icon_path)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, f"{base_key}\\command") as cmd_key:
            winreg.SetValueEx(cmd_key, "", 0, winreg.REG_SZ, f'{target_cmd} --send "%1"')
    return True


def is_startup_enabled(
    run_key: str = DEFAULT_RUN_KEY,
    value_name: str = DEFAULT_RUN_VALUE,
) -> bool:
    if sys.platform != "win32":
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, run_key, 0, winreg.KEY_READ) as key:
            winreg.QueryValueEx(key, value_name)
            return True
    except OSError:
        return False


def set_startup_enabled(
    enabled: bool,
    target_cmd: str,
    run_key: str = DEFAULT_RUN_KEY,
    value_name: str = DEFAULT_RUN_VALUE,
) -> bool:
    """Enable or disable automatic minimized startup under HKCU\\...\\Run."""
    if sys.platform != "win32":
        return False
    import winreg

    if not enabled:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, run_key, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, value_name)
        except OSError:
            pass
        return True

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, run_key) as key:
        winreg.SetValueEx(key, value_name, 0, winreg.REG_SZ, f"{target_cmd} --minimized")
    return True


class GlobalHotkeyManager:
    """Registers Windows global hotkeys (Ctrl+Alt+Shift+P pause, Ctrl+Alt+Shift+S screenshot)."""

    WM_HOTKEY = 0x0312
    WM_QUIT = 0x0012
    MOD_ALT = 0x0001
    MOD_CONTROL = 0x0002
    MOD_SHIFT = 0x0004
    MOD_NOREPEAT = 0x4000
    VK_P = 0x50
    VK_S = 0x53
    ID_TOGGLE_PAUSE = 1
    ID_SCREENSHOT = 2

    def __init__(
        self,
        on_toggle_pause: Callable[[], None],
        on_screenshot: Callable[[], None],
    ) -> None:
        self._on_toggle_pause = on_toggle_pause
        self._on_screenshot = on_screenshot
        self._thread: threading.Thread | None = None
        self._thread_id: int | None = None
        self._ready = threading.Event()
        self._stop_flag = False

    def start(self) -> None:
        if sys.platform != "win32" or self._thread is not None:
            return
        self._stop_flag = False
        self._ready.clear()
        self._thread = threading.Thread(target=self._loop, name="ClipBeamHotkeys", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=2.0)

    def stop(self) -> None:
        self._stop_flag = True
        if sys.platform == "win32" and self._thread_id is not None:
            try:
                ctypes.windll.user32.PostThreadMessageW(self._thread_id, self.WM_QUIT, 0, 0)
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None
        self._thread_id = None

    def _loop(self) -> None:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        self._thread_id = int(kernel32.GetCurrentThreadId())
        mods = self.MOD_CONTROL | self.MOD_ALT | self.MOD_SHIFT | self.MOD_NOREPEAT

        reg_p = bool(user32.RegisterHotKey(None, self.ID_TOGGLE_PAUSE, mods, self.VK_P))
        reg_s = bool(user32.RegisterHotKey(None, self.ID_SCREENSHOT, mods, self.VK_S))
        self._ready.set()

        msg = wintypes.MSG()
        try:
            while not self._stop_flag and user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                if msg.message == self.WM_HOTKEY:
                    if msg.wParam == self.ID_TOGGLE_PAUSE:
                        try:
                            self._on_toggle_pause()
                        except Exception:
                            pass
                    elif msg.wParam == self.ID_SCREENSHOT:
                        try:
                            self._on_screenshot()
                        except Exception:
                            pass
        finally:
            if reg_p:
                user32.UnregisterHotKey(None, self.ID_TOGGLE_PAUSE)
            if reg_s:
                user32.UnregisterHotKey(None, self.ID_SCREENSHOT)
