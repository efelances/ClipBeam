"""Application settings, constants, and atomic JSON configuration store."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

BLOCKED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".msi",
        ".msp",
        ".scr",
        ".com",
        ".pif",
        ".lnk",
        ".reg",
        ".hta",
        ".dll",
    }
)


def default_save_dir() -> str:
    """Return the default folder for incoming phone files."""
    return str(Path.home() / "Downloads" / "ClipBeam")


def get_app_data_dir() -> Path:
    """Return persistent data directory under %LOCALAPPDATA%\\ClipBeam."""
    override = os.environ.get("CLIPBEAM_DATA_DIR")
    if override:
        return Path(override)
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "ClipBeam"
    return Path.home() / ".clipbeam"


class AppSettings(BaseModel):
    """User-configurable runtime and security settings."""

    port: int = Field(default=47831, ge=1024, le=65535)
    save_dir: str = Field(default_factory=default_save_dir)
    max_upload_mb: int = Field(default=250, ge=10, le=2000)
    max_download_mb: int = Field(default=150, ge=10, le=150)
    block_executables: bool = True
    remember_devices: bool = True
    language: Literal["auto", "en", "tr", "de", "es"] = "auto"
    theme: Literal["light", "dark"] = "dark"
    high_contrast: bool = False
    preferred_ip: str = ""
    clipboard_history_limit: int = Field(default=25, ge=5, le=100)
    auto_copy_received_images: bool = True
    convert_heic_to_jpg: bool = True
    keep_heic_original: bool = False
    strip_exif: bool = False
    date_subfolders: bool = False
    auto_open_links: bool = False
    smart_secret_guard: bool = True
    auto_clear_minutes: Literal[0, 5, 15, 30, 60] = 0
    pairing_on_demand: bool = True
    use_mdns_url: bool = False
    global_hotkeys: bool = True
    tray_notifications: bool = True
    auto_zip_multi_files: bool = True
    https_mode: bool = False
    https_port: int = Field(default=47832, ge=1024, le=65535)


class SettingsStore:
    """Atomic JSON persistence for AppSettings."""

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = Path(data_dir) if data_dir is not None else get_app_data_dir()
        self.path = self.data_dir / "settings.json"

    def load(self) -> AppSettings:
        """Load settings from disk, returning defaults if missing or unreadable."""
        if not self.path.exists():
            return AppSettings()
        try:
            raw = self.path.read_text(encoding="utf-8")
            return AppSettings.model_validate_json(raw)
        except Exception:
            return AppSettings()

    def save(self, settings: AppSettings) -> None:
        """Atomically persist validated settings to disk."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_suffix(".json.tmp")
        tmp_path.write_text(settings.model_dump_json(indent=2), encoding="utf-8")
        os.replace(tmp_path, self.path)
