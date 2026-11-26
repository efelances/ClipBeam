"""Tests for EXIF/GPS stripping, HEIC->JPG conversion, date subfolders, and leftover cleanup."""

from __future__ import annotations

import hashlib
import time
from io import BytesIO

import pytest
from PIL import Image

from clipbeam.core.config import AppSettings
from clipbeam.core.file_transfer import UploadManager, cleanup_leftover_parts
from clipbeam.core.media_tools import HEIF_SUPPORTED, image_file_to_png_bytes, process_received_image


def test_strip_exif_removes_gps_and_camera_tags(tmp_path):
    src = tmp_path / "photo.jpg"
    img = Image.new("RGB", (64, 48), (36, 92, 70))
    exif = Image.Exif()
    exif[271] = "TestPhone"
    exif[272] = "ModelX"
    buf = BytesIO()
    img.save(buf, format="JPEG", exif=exif.tobytes())
    src.write_bytes(buf.getvalue())

    with Image.open(src) as before:
        assert len(before.getexif()) >= 2

    out = process_received_image(
        src, convert_heic_to_jpg=True, keep_heic_original=False, strip_exif=True
    )
    assert out == src
    with Image.open(out) as after:
        assert len(after.getexif()) == 0


def test_heic_to_jpg_conversion_and_keep_original(tmp_path):
    if not HEIF_SUPPORTED:
        pytest.skip("pillow-heif not installed")
    import pillow_heif

    heic_path = tmp_path / "IMG_100.heic"
    img = Image.new("RGB", (40, 30), (200, 120, 40))
    heif_file = pillow_heif.from_pillow(img)
    heif_file.save(heic_path)

    jpg_path = process_received_image(
        heic_path, convert_heic_to_jpg=True, keep_heic_original=False, strip_exif=True
    )
    assert jpg_path.suffix == ".jpg"
    assert jpg_path.is_file()
    assert not heic_path.exists()
    assert image_file_to_png_bytes(jpg_path) is not None

    # Keep original when requested
    heic_path2 = tmp_path / "IMG_101.heic"
    heif_file.save(heic_path2)
    jpg_path2 = process_received_image(
        heic_path2, convert_heic_to_jpg=True, keep_heic_original=True, strip_exif=True
    )
    assert jpg_path2.is_file()
    assert heic_path2.exists()


def test_date_subfolders_and_leftover_part_cleanup(tmp_path):
    settings = AppSettings(save_dir=str(tmp_path), date_subfolders=True)
    mgr = UploadManager()
    data = b"hello dated folder"
    sha = hashlib.sha256(data).hexdigest()

    sess = mgr.init_upload("dev-1", "pic.txt", len(data), "text/plain", 1, settings)
    mgr.write_chunk(sess.upload_id, "dev-1", 0, data)
    done = mgr.finalize_upload(sess.upload_id, "dev-1", sha)
    today_folder = time.strftime("%Y-%m-%d")
    assert done.local_path.parent.name == today_folder
    assert done.local_path.read_bytes() == data

    # Stale leftover .clipbeam.part cleanup
    stale_part = tmp_path / ".ab12_old.clipbeam.part"
    stale_part.write_bytes(b"half")
    normal_file = tmp_path / "keep.txt"
    normal_file.write_bytes(b"keep")
    removed = cleanup_leftover_parts(tmp_path, max_age_sec=0)
    assert removed == 1
    assert not stale_part.exists()
    assert normal_file.exists()
