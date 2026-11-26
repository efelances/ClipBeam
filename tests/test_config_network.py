"""Tests for configuration persistence, LAN discovery, port probing, and QR SVG."""

from __future__ import annotations

import socket

import pytest
from pydantic import ValidationError

from clipbeam.core.config import AppSettings, SettingsStore
from clipbeam.core.network import find_available_port, generate_qr_svg, list_lan_interfaces, pick_lan_ip


def test_settings_store_roundtrip_and_bounds(tmp_path):
    store = SettingsStore(tmp_path)
    default_settings = store.load()
    assert default_settings.port == 47831
    assert default_settings.max_upload_mb == 250
    assert default_settings.max_download_mb == 150
    assert default_settings.block_executables is True
    assert default_settings.remember_devices is True
    assert default_settings.auto_copy_received_images is True
    assert default_settings.convert_heic_to_jpg is True
    assert default_settings.smart_secret_guard is True
    assert default_settings.auto_clear_minutes == 0

    updated = AppSettings(
        port=48100,
        save_dir=str(tmp_path / "downloads"),
        max_upload_mb=1200,
        max_download_mb=100,
        block_executables=False,
        remember_devices=False,
        language="tr",
        theme="light",
        high_contrast=True,
        preferred_ip="192.168.1.55",
        auto_copy_received_images=False,
        convert_heic_to_jpg=False,
        keep_heic_original=True,
        strip_exif=True,
        date_subfolders=True,
        auto_open_links=True,
        smart_secret_guard=False,
        auto_clear_minutes=15,
        pairing_on_demand=False,
        use_mdns_url=True,
        global_hotkeys=False,
    )
    store.save(updated)
    loaded = store.load()
    assert loaded == updated

    with pytest.raises(ValidationError):
        AppSettings(max_upload_mb=2001)
    with pytest.raises(ValidationError):
        AppSettings(max_upload_mb=9)
    with pytest.raises(ValidationError):
        AppSettings(max_download_mb=151)


def test_find_available_port_fallback_when_busy():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.bind(("0.0.0.0", 0))
        occupied.listen(1)
        busy_port = int(occupied.getsockname()[1])

        fallback_port = find_available_port(busy_port)
        assert fallback_port != busy_port
        assert 1024 <= fallback_port <= 65535


def test_lan_interface_discovery_and_qr_svg():
    interfaces = list_lan_interfaces()
    assert isinstance(interfaces, list)
    picked = pick_lan_ip()
    assert isinstance(picked, str) and len(picked) > 0

    svg = generate_qr_svg("http://192.168.1.10:47831/m#p=abc123&k=xyz789")
    assert "<svg" in svg
    assert "<path" in svg
