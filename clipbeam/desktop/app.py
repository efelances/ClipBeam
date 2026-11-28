"""Windows pywebview shell, system tray integration, and single-instance mutex guard."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw

from clipbeam.core.config import AppSettings, SettingsStore, get_app_data_dir
from clipbeam.core.network import find_available_port
from clipbeam.core.tls_cert import TlsCertificateInfo
from clipbeam.desktop.windows_integration import GlobalHotkeyManager
from clipbeam.server.app import ClipBeamState, create_app


class SingleInstanceGuard:
    """Windows named mutex ensuring only one ClipBeam desktop process runs per user."""

    def __init__(self, name: str = "Local\\ClipBeamSingleInstance") -> None:
        self.name = name
        self._handle: Any = None
        self.already_running = False

    def acquire(self) -> bool:
        """Acquire mutex; return True if this process owns the primary instance."""
        if sys.platform != "win32":
            return True
        import win32api  # type: ignore[import-untyped]
        import win32event  # type: ignore[import-untyped]
        import winerror  # type: ignore[import-untyped]

        handle = win32event.CreateMutex(None, False, self.name)
        err = win32api.GetLastError()
        if err == winerror.ERROR_ALREADY_EXISTS:
            if handle:
                win32api.CloseHandle(handle)
            self.already_running = True
            return False
        self._handle = handle
        self.already_running = False
        return True

    def release(self) -> None:
        if sys.platform == "win32" and self._handle is not None:
            import win32api  # type: ignore[import-untyped]

            try:
                win32api.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None


def focus_existing_window(title: str = "ClipBeam") -> bool:
    """Restore and focus an existing ClipBeam window when launched a second time."""
    if sys.platform != "win32":
        return False
    import win32con  # type: ignore[import-untyped]
    import win32gui  # type: ignore[import-untyped]

    hwnd = win32gui.FindWindow(None, title)
    if hwnd:
        try:
            win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
            win32gui.SetForegroundWindow(hwnd)
            return True
        except Exception:
            return False
    return False


def _post_loopback(data_dir: Path, path: str, payload: dict[str, Any] | None = None) -> bool:
    runtime_path = data_dir / "runtime.json"
    if not runtime_path.is_file():
        return False
    try:
        info = json.loads(runtime_path.read_text(encoding="utf-8"))
        port = int(info["port"])
        token = str(info["token"])
        body = json.dumps(payload).encode("utf-8") if payload is not None else b""
        headers = {"X-Desktop-Token": token}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}",
            data=body,
            method="POST",
            headers=headers,
        )
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            return resp.status == 200
    except Exception:
        return False


def _signal_existing_instance(data_dir: Path) -> bool:
    """Ask the running instance over loopback HTTP to show and focus its tray/hidden window."""
    if _post_loopback(data_dir, "/api/desktop/focus"):
        return True
    return focus_existing_window("ClipBeam")


def send_files_to_running_instance(data_dir: Path, paths: list[str]) -> bool:
    """Ask an already-running ClipBeam instance to stage files for paired phones."""
    return _post_loopback(data_dir, "/api/desktop/files/stage", {"paths": paths})


def _ensure_std_streams() -> None:
    """Ensure sys.stdout/sys.stderr are valid writable streams in --noconsole builds."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def _resolve_app_command(data_dir: Path) -> tuple[str, str]:
    if getattr(sys, "frozen", False):
        exe = str(Path(sys.executable))
        ico = data_dir / "clipbeam.ico"
        return f'"{exe}"', str(ico) if ico.is_file() else exe
    return f'"{sys.executable}" -m clipbeam', ""


def create_tray_icon_image(size: int = 64) -> Image.Image:
    """Generate a crisp 3-color ClipBeam tray/app icon using Pillow."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    pad = max(2, size // 16)
    draw.rounded_rectangle(
        [pad, pad, size - pad, size - pad],
        radius=size // 5,
        fill=(36, 92, 70, 255),  # #245C46
    )
    draw.rounded_rectangle(
        [int(size * 0.22), int(size * 0.25), int(size * 0.64), int(size * 0.80)],
        radius=max(3, size // 14),
        fill=(247, 245, 240, 255),
    )
    draw.rounded_rectangle(
        [int(size * 0.31), int(size * 0.16), int(size * 0.55), int(size * 0.30)],
        radius=max(2, size // 20),
        fill=(28, 27, 25, 255),
    )
    y = int(size * 0.54)
    draw.line(
        [(int(size * 0.68), y), (int(size * 0.86), y)],
        fill=(247, 245, 240, 255),
        width=max(3, size // 12),
    )
    draw.line(
        [(int(size * 0.78), y - int(size * 0.10)), (int(size * 0.86), y), (int(size * 0.78), y + int(size * 0.10))],
        fill=(247, 245, 240, 255),
        width=max(3, size // 12),
    )
    return img


class DesktopJsApi:
    """Native dialog bridge exposed to pywebview desktop frontend.

    IMPORTANT: Internal state MUST use leading underscores (_window) so pywebview's
    JS API introspector never traverses the WinForms BrowserForm COM tree.
    """

    def __init__(self) -> None:
        self._window: Any = None

    def pick_files(self) -> list[str]:
        if self._window is None:
            return []
        import webview  # type: ignore[import-untyped]

        dialog_type = webview.FileDialog.OPEN if hasattr(webview, "FileDialog") else webview.OPEN_DIALOG
        result = self._window.create_file_dialog(dialog_type, allow_multiple=True)
        return list(result) if result else []

    def pick_folder(self) -> str:
        if self._window is None:
            return ""
        import webview  # type: ignore[import-untyped]

        dialog_type = webview.FileDialog.FOLDER if hasattr(webview, "FileDialog") else webview.FOLDER_DIALOG
        result = self._window.create_file_dialog(dialog_type)
        if result and len(result) > 0:
            return str(result[0])
        return ""

    def open_folder(self, path: str) -> bool:
        target = Path(path)
        if target.exists() and sys.platform == "win32":
            subprocess.Popen(["explorer", str(target)])
            return True
        return False


def _start_uvicorn_thread(app: Any, port: int) -> tuple[Any, threading.Thread]:
    import uvicorn

    config = uvicorn.Config(
        app,
        host="0.0.0.0",
        port=port,
        log_level="warning",
        access_log=False,
        log_config=None,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, name="ClipBeamServer", daemon=True)
    thread.start()
    deadline = time.time() + 5.0
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    return server, thread


class TlsListenerController:
    """Manages an optional secondary HTTPS Uvicorn listener for Cafe Mode."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._server: Any = None
        self._thread: threading.Thread | None = None
        self._port: int = 0
        self._fingerprint: str = ""

    @property
    def running(self) -> bool:
        with self._lock:
            return self._server is not None and self._thread is not None and self._thread.is_alive()

    @property
    def port(self) -> int:
        with self._lock:
            return self._port

    @property
    def fingerprint(self) -> str:
        with self._lock:
            return self._fingerprint

    def start(
        self,
        app: Any,
        preferred_port: int,
        cert_info: TlsCertificateInfo,
        exclude_port: int = 0,
    ) -> int:
        import uvicorn

        self.stop()
        candidate = preferred_port + 1 if (exclude_port and preferred_port == exclude_port) else preferred_port
        tls_port = find_available_port(candidate)
        if exclude_port and tls_port == exclude_port:
            tls_port = find_available_port(0)

        config = uvicorn.Config(
            app,
            host="0.0.0.0",
            port=tls_port,
            ssl_certfile=str(cert_info.cert_path),
            ssl_keyfile=str(cert_info.key_path),
            log_level="warning",
            access_log=False,
            log_config=None,
        )
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, name="ClipBeamHttpsServer", daemon=True)
        thread.start()
        deadline = time.time() + 5.0
        while not server.started and time.time() < deadline:
            if not thread.is_alive():
                break
            time.sleep(0.05)
        with self._lock:
            self._server = server
            self._thread = thread
            self._port = tls_port
            self._fingerprint = cert_info.fingerprint_sha256
        return tls_port

    def stop(self) -> None:
        with self._lock:
            server = self._server
            thread = self._thread
            self._server = None
            self._thread = None
            self._port = 0
            self._fingerprint = ""
        if server is not None:
            server.should_exit = True
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)


def run_desktop(
    port_override: int | None = None,
    minimized: bool = False,
    initial_files: list[str] | None = None,
) -> int:
    """Launch ClipBeam desktop window with system tray and local encrypted server."""
    _ensure_std_streams()
    data_dir = get_app_data_dir()

    guard = SingleInstanceGuard()
    if not guard.acquire():
        if initial_files:
            send_files_to_running_instance(data_dir, initial_files)
        else:
            _signal_existing_instance(data_dir)
        return 0

    import pystray  # type: ignore[import-untyped]
    import webview  # type: ignore[import-untyped]

    store = SettingsStore(data_dir)
    settings = store.load()
    port = port_override if port_override is not None else find_available_port(settings.port)
    if port != settings.port and port_override is None:
        settings.port = port
        store.save(settings)

    tray_icon_holder: dict[str, Any] = {"icon": None}
    quitting = {"value": False}
    notified_tray = {"value": False}
    window_holder: dict[str, Any] = {"win": None}
    hotkey_holder: dict[str, GlobalHotkeyManager | None] = {"mgr": None}
    app_holder: dict[str, Any] = {"app": None}
    tls_ctrl = TlsListenerController()
    runtime_path = data_dir / "runtime.json"

    def show_window(_icon=None, _item=None) -> None:
        win = window_holder.get("win")
        if win is not None:
            try:
                win.show()
                focus_existing_window("ClipBeam")
            except Exception:
                pass

    def on_pause_changed(_paused: bool) -> None:
        icon = tray_icon_holder.get("icon")
        if icon is not None:
            try:
                icon.update_menu()
            except Exception:
                pass

    app_cmd, app_icon = _resolve_app_command(data_dir)

    def sync_tls_listener(force_regen: bool = False) -> None:
        if state.settings.https_mode:
            cert_info = state.ensure_tls_certificate(force_regenerate=force_regen)
            if (
                not tls_ctrl.running
                or force_regen
                or tls_ctrl.fingerprint != cert_info.fingerprint_sha256
            ):
                app_obj = app_holder.get("app")
                if app_obj is not None:
                    actual_port = tls_ctrl.start(
                        app_obj,
                        state.settings.https_port,
                        cert_info,
                        exclude_port=port,
                    )
                    state.set_https_runtime(True, actual_port, cert_info)
                    return
            state.set_https_runtime(
                True,
                tls_ctrl.port or state.settings.https_port,
                cert_info,
            )
        else:
            tls_ctrl.stop()
            state.set_https_runtime(False, state.settings.https_port, state.tls_cert)

    def on_settings_updated(updated: AppSettings) -> None:
        mgr = hotkey_holder.get("mgr")
        if mgr is not None:
            if updated.global_hotkeys:
                mgr.start()
            else:
                mgr.stop()
        sync_tls_listener(force_regen=False)

    def on_tray_notify(title: str, message: str) -> None:
        def _send() -> None:
            icon = tray_icon_holder.get("icon")
            if icon is None or quitting["value"]:
                return
            try:
                icon.notify(message, title)
            except Exception:
                pass

        t = threading.Thread(target=_send, name="ClipBeamTrayNotify", daemon=True)
        t.start()

    state = ClipBeamState(
        data_dir=data_dir,
        port=port,
        on_pause_changed=on_pause_changed,
        on_focus_window=show_window,
        on_settings_updated=on_settings_updated,
        on_tray_notify=on_tray_notify,
        on_regenerate_tls=lambda: sync_tls_listener(force_regen=True),
        app_command=app_cmd,
        app_icon_path=app_icon,
    )
    app = create_app(state)
    app_holder["app"] = app
    server, _server_thread = _start_uvicorn_thread(app, port)
    sync_tls_listener(force_regen=False)
    state.clipboard.start()

    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        runtime_path.write_text(
            json.dumps({"port": port, "token": state.desktop_token}),
            encoding="utf-8",
        )
    except Exception:
        pass

    if initial_files:
        _post_loopback(data_dir, "/api/desktop/files/stage", {"paths": initial_files})

    js_api = DesktopJsApi()
    url = f"http://127.0.0.1:{port}/desktop?t={state.desktop_token}"
    bg_color = "#161513" if state.settings.theme == "dark" else "#F7F5F0"
    window = webview.create_window(
        "ClipBeam",
        url,
        width=460,
        height=680,
        min_size=(400, 560),
        hidden=minimized,
        background_color=bg_color,
        js_api=js_api,
    )
    js_api._window = window
    window_holder["win"] = window

    def toggle_pause(_icon=None, _item=None) -> None:
        paused = state.clipboard.set_paused(not state.clipboard.paused)
        state.ws_hub.dispatch_desktop_event({"type": "pause_changed", "paused": paused})
        state.ws_hub.dispatch_mobile_event({"type": "pause_changed", "paused": paused})
        on_pause_changed(paused)

    def take_screenshot(_icon=None, _item=None) -> None:
        try:
            state.capture_and_stage_screenshot()
        except Exception:
            pass

    def snip_region(_icon=None, _item=None) -> None:
        try:
            state.launch_region_snip()
        except Exception:
            pass

    hotkey_mgr = GlobalHotkeyManager(on_toggle_pause=toggle_pause, on_screenshot=take_screenshot)
    hotkey_holder["mgr"] = hotkey_mgr
    if state.settings.global_hotkeys:
        hotkey_mgr.start()

    def show_qr(_icon=None, _item=None) -> None:
        show_window()
        state.ws_hub.dispatch_desktop_event({"type": "show_qr"})

    def quit_app(_icon=None, _item=None) -> None:
        quitting["value"] = True
        icon = tray_icon_holder.get("icon")
        if icon is not None:
            try:
                icon.stop()
            except Exception:
                pass
        win = window_holder.get("win")
        if win is not None:
            try:
                win.destroy()
            except Exception:
                pass

    def _hide_to_tray() -> None:
        if quitting["value"]:
            return
        try:
            window.hide()
            icon = tray_icon_holder.get("icon")
            if icon is not None and not notified_tray["value"]:
                notified_tray["value"] = True
                icon.notify("ClipBeam arka planda çalışmaya devam ediyor.", "ClipBeam")
        except Exception:
            pass

    def on_closing() -> bool:
        if quitting["value"]:
            return True
        t = threading.Timer(0.02, _hide_to_tray)
        t.daemon = True
        t.start()
        return False

    window.events.closing += on_closing

    menu = pystray.Menu(
        pystray.MenuItem("ClipBeam", show_window, default=True),
        pystray.MenuItem(
            lambda _item: "Hassas Pano: Duraklatıldı (Devam Et)" if state.clipboard.paused else "Hassas Pano Duraklat",
            toggle_pause,
        ),
        pystray.MenuItem("Ekran Görüntüsü Gönder", take_screenshot),
        pystray.MenuItem("Bölge Kırp → Gönder", snip_region),
        pystray.MenuItem("QR Kodu Göster", show_qr),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Çıkış", quit_app),
    )
    tray_icon = pystray.Icon("ClipBeam", create_tray_icon_image(64), "ClipBeam", menu)
    tray_icon_holder["icon"] = tray_icon
    tray_icon.run_detached()

    try:
        webview.start()
    finally:
        quitting["value"] = True
        hotkey_mgr.stop()
        try:
            runtime_path.unlink(missing_ok=True)
        except Exception:
            pass
        try:
            tray_icon.stop()
        except Exception:
            pass
        tls_ctrl.stop()
        server.should_exit = True
        state.shutdown_cleanup()
        guard.release()
    return 0


def run_headless(port_override: int | None = None) -> int:
    """Run ClipBeam HTTP/WS server without a GUI window (for diagnostics)."""
    import uvicorn

    _ensure_std_streams()
    data_dir = get_app_data_dir()
    settings = SettingsStore(data_dir).load()
    port = port_override if port_override is not None else find_available_port(settings.port)
    state = ClipBeamState(data_dir=data_dir, port=port)
    app = create_app(state)
    state.clipboard.start()
    try:
        uvicorn.run(app, host="0.0.0.0", port=port, log_level="warning", log_config=None)
    finally:
        state.shutdown_cleanup()
    return 0
