"""Build console-free ClipBeam.exe in %TEMP% and optionally install to %LOCALAPPDATA%."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _create_ico(path: Path) -> None:
    from clipbeam.desktop.app import create_tray_icon_image

    img = create_tray_icon_image(256)
    img.save(
        path,
        format="ICO",
        sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )


def _create_shortcut(lnk_path: Path, target_exe: Path, icon_path: Path, work_dir: Path) -> None:
    import win32com.client  # type: ignore[import-untyped]

    lnk_path.parent.mkdir(parents=True, exist_ok=True)
    shell = win32com.client.Dispatch("WScript.Shell")
    shortcut = shell.CreateShortcut(str(lnk_path))
    shortcut.TargetPath = str(target_exe)
    shortcut.WorkingDirectory = str(work_dir)
    shortcut.IconLocation = f"{icon_path},0"
    shortcut.Description = "ClipBeam — Local Encrypted Clipboard & File Bridge"
    shortcut.Save()


def build_and_install(install: bool) -> Path:
    repo = _repo_root()
    build_root = Path(tempfile.gettempdir()) / "clipbeam-build"
    dist_dir = build_root / "dist"
    work_dir = build_root / "work"
    spec_dir = build_root / "spec"
    for d in (dist_dir, work_dir, spec_dir):
        d.mkdir(parents=True, exist_ok=True)

    ico_path = build_root / "clipbeam.ico"
    _create_ico(ico_path)

    entry_script = spec_dir / "run_clipbeam.py"
    entry_script.write_text(
        "from clipbeam.__main__ import main\nraise SystemExit(main())\n",
        encoding="utf-8",
    )

    web_dir = repo / "clipbeam" / "web"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--windowed",
        "--noconsole",
        "--onedir",
        "--name",
        "ClipBeam",
        "--icon",
        str(ico_path),
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(work_dir),
        "--specpath",
        str(spec_dir),
        "--paths",
        str(repo),
        "--add-data",
        f"{web_dir};clipbeam\\web",
        "--hidden-import",
        "uvicorn.logging",
        "--hidden-import",
        "uvicorn.loops.auto",
        "--hidden-import",
        "uvicorn.protocols.http.auto",
        "--hidden-import",
        "uvicorn.protocols.websockets.auto",
        "--hidden-import",
        "uvicorn.lifespan.on",
        "--hidden-import",
        "pystray._win32",
        "--hidden-import",
        "win32timezone",
        "--collect-all",
        "pillow_heif",
        str(entry_script),
    ]
    subprocess.run(cmd, check=True)

    built_dir = dist_dir / "ClipBeam"
    built_exe = built_dir / "ClipBeam.exe"
    if not built_exe.is_file():
        raise FileNotFoundError(f"Expected built executable at {built_exe}")

    if not install:
        return built_exe

    local_app = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    install_dir = local_app / "ClipBeam"
    install_dir.mkdir(parents=True, exist_ok=True)

    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/IM", "ClipBeam.exe", "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        time.sleep(0.8)

    # Preserve settings.json and devices.json across upgrades while replacing binary + _internal
    for entry in built_dir.iterdir():
        dest = install_dir / entry.name
        for attempt in range(10):
            try:
                if dest.is_dir():
                    shutil.rmtree(dest)
                elif dest.exists():
                    dest.unlink()
                break
            except PermissionError:
                if attempt == 9:
                    raise
                time.sleep(0.3)
        if entry.is_dir():
            shutil.copytree(entry, dest)
        else:
            shutil.copy2(entry, dest)

    installed_ico = install_dir / "clipbeam.ico"
    shutil.copy2(ico_path, installed_ico)

    installed_exe = install_dir / "ClipBeam.exe"
    if sys.platform == "win32":
        import win32com.client  # type: ignore[import-untyped]

        wsh = win32com.client.Dispatch("WScript.Shell")
        desktop_dir = Path(wsh.SpecialFolders("Desktop"))
        start_menu_dir = Path(wsh.SpecialFolders("Programs"))
        _create_shortcut(desktop_dir / "ClipBeam.lnk", installed_exe, installed_ico, install_dir)
        _create_shortcut(start_menu_dir / "ClipBeam.lnk", installed_exe, installed_ico, install_dir)

    return installed_exe


def main() -> int:
    parser = argparse.ArgumentParser(description="Build and install ClipBeam on Windows")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--build-only", action="store_true", help="Build in %TEMP% without installing")
    group.add_argument("--install", action="store_true", help="Build and install to %LOCALAPPDATA%\\ClipBeam")
    args = parser.parse_args()

    exe_path = build_and_install(install=not args.build_only)
    print(f"ClipBeam ready: {exe_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
