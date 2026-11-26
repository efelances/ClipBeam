"""Tests for filename sanitization, upload policies, chunked integrity, and staged downloads."""

from __future__ import annotations

import hashlib
import os
import zipfile

import pytest

from clipbeam.core.config import AppSettings
from clipbeam.core.file_transfer import (
    CHUNK_SIZE,
    DownloadRegistry,
    TransferPolicyError,
    UploadManager,
    resolve_unique_path,
    sanitize_filename,
    validate_upload_policy,
)


def test_sanitize_hostile_filenames():
    assert sanitize_filename("../../evil.exe") == "evil.exe"
    assert sanitize_filename(r"C:\Windows\System32\photo.jpg") == "photo.jpg"
    assert sanitize_filename("CON.txt") == "_CON.txt"
    assert sanitize_filename("nul") == "_nul"
    assert sanitize_filename("bad\x00name?.png...") == "bad_name_.png"
    assert sanitize_filename("   ...  ") == "clipbeam_file"
    long_name = "a" * 200 + ".jpeg"
    sanitized = sanitize_filename(long_name)
    assert len(sanitized) <= 140
    assert sanitized.endswith(".jpeg")


def test_upload_policy_blocks_executables_and_oversize(tmp_path):
    settings = AppSettings(save_dir=str(tmp_path), max_upload_mb=10, block_executables=True)
    for ext in (".exe", ".ps1", ".bat", ".lnk"):
        with pytest.raises(TransferPolicyError) as exc_info:
            validate_upload_policy(f"payload{ext}", 1024, settings)
        assert exc_info.value.code == "EXTENSION_BLOCKED"

    # Allowed when block_executables=False
    relaxed = AppSettings(save_dir=str(tmp_path), max_upload_mb=10, block_executables=False)
    validate_upload_policy("setup.exe", 1024, relaxed)

    # Oversize rejected
    with pytest.raises(TransferPolicyError) as size_exc:
        validate_upload_policy("video.mp4", 11 * 1024 * 1024, settings)
    assert size_exc.value.code == "FILE_TOO_LARGE"


def test_resolve_unique_path_no_overwrite(tmp_path):
    (tmp_path / "photo.jpg").write_bytes(b"first")
    p1 = resolve_unique_path(tmp_path, "photo.jpg")
    assert p1.name == "photo (1).jpg"
    p1.write_bytes(b"second")
    p2 = resolve_unique_path(tmp_path, "photo.jpg")
    assert p2.name == "photo (2).jpg"


def test_chunked_upload_finalize_checksum_and_ownership(tmp_path):
    settings = AppSettings(save_dir=str(tmp_path), max_upload_mb=10)
    mgr = UploadManager()
    payload = os.urandom(CHUNK_SIZE + 512)
    sha = hashlib.sha256(payload).hexdigest()

    session = mgr.init_upload("dev-a", "../../holiday.jpg", len(payload), "image/jpeg", 2, settings)
    assert session.part_path.exists()

    # Other device cannot write or cancel
    with pytest.raises(TransferPolicyError) as own_exc:
        mgr.write_chunk(session.upload_id, "dev-b", 0, payload[:CHUNK_SIZE])
    assert own_exc.value.code == "FORBIDDEN"

    mgr.write_chunk(session.upload_id, "dev-a", 0, payload[:CHUNK_SIZE])
    mgr.write_chunk(session.upload_id, "dev-a", 1, payload[CHUNK_SIZE:])
    completed = mgr.finalize_upload(session.upload_id, "dev-a", sha)

    assert completed.filename == "holiday.jpg"
    assert completed.local_path.read_bytes() == payload
    assert not session.part_path.exists()

    # Bad SHA-256 cleans up .part file
    bad_session = mgr.init_upload("dev-a", "bad.bin", 10, "application/octet-stream", 1, settings)
    mgr.write_chunk(bad_session.upload_id, "dev-a", 0, b"0123456789")
    with pytest.raises(TransferPolicyError) as sha_exc:
        mgr.finalize_upload(bad_session.upload_id, "dev-a", "0" * 64)
    assert sha_exc.value.code == "CHECKSUM_MISMATCH"
    assert not bad_session.part_path.exists()


def test_download_registry_enforces_150mb_cap_and_chunks(tmp_path):
    settings = AppSettings(save_dir=str(tmp_path), max_download_mb=150)
    reg = DownloadRegistry()
    src = tmp_path / "sample.bin"
    data = os.urandom(CHUNK_SIZE + 123)
    src.write_bytes(data)

    staged = reg.stage_file(src, settings)
    assert staged.total_chunks == 2
    assert reg.read_chunk(staged.file_id, 0) + reg.read_chunk(staged.file_id, 1) == data

    # Reject > max_download_mb
    small_settings = AppSettings(save_dir=str(tmp_path), max_download_mb=10)
    big_file = tmp_path / "big.bin"
    with open(big_file, "wb") as fh:
        fh.seek(11 * 1024 * 1024)
        fh.write(b"\x00")
    with pytest.raises(TransferPolicyError) as exc_info:
        reg.stage_file(big_file, small_settings)
    assert exc_info.value.code == "DOWNLOAD_TOO_LARGE"


def test_download_registry_stage_zip_bundle_folder_and_multi_files(tmp_path):
    settings = AppSettings(save_dir=str(tmp_path), max_download_mb=10)
    reg = DownloadRegistry()
    staged_dir = tmp_path / "staged"

    # Nested folder zip preserves relative tree & deletes ephemeral archive on remove_file
    folder = tmp_path / "trip_photos"
    (folder / "day1").mkdir(parents=True)
    (folder / "root.txt").write_text("hello", encoding="utf-8")
    (folder / "day1" / "pic.png").write_bytes(b"fakepng")
    staged_folder = reg.stage_zip_bundle([folder], settings, staged_dir)
    assert staged_folder.filename == "trip_photos.zip"
    assert staged_folder.mime == "application/zip"
    assert staged_folder.ephemeral is True
    with zipfile.ZipFile(staged_folder.path, "r") as zf:
        names = set(zf.namelist())
        assert names == {"trip_photos/root.txt", "trip_photos/day1/pic.png"}
        assert zf.read("trip_photos/root.txt") == b"hello"
        assert zf.read("trip_photos/day1/pic.png") == b"fakepng"
    zip_disk_path = staged_folder.path
    reg.remove_file(staged_folder.file_id)
    assert not zip_disk_path.exists()

    # Multi-file zip deduplicates identical filenames from different subfolders
    sub_a = tmp_path / "a"
    sub_b = tmp_path / "b"
    sub_a.mkdir()
    sub_b.mkdir()
    f1 = sub_a / "note.txt"
    f2 = sub_b / "note.txt"
    f1.write_text("first", encoding="utf-8")
    f2.write_text("second", encoding="utf-8")
    staged_multi = reg.stage_zip_bundle([f1, f2], settings, staged_dir)
    assert staged_multi.filename == "clipbeam_bundle_2files.zip"
    with zipfile.ZipFile(staged_multi.path, "r") as zf:
        assert sorted(zf.namelist()) == ["note (1).txt", "note.txt"]
    reg.remove_file(staged_multi.file_id)

    # Empty folder raises EMPTY_BUNDLE
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(TransferPolicyError) as empty_exc:
        reg.stage_zip_bundle([empty_dir], settings, staged_dir)
    assert empty_exc.value.code == "EMPTY_BUNDLE"

    # Oversize archive raises DOWNLOAD_TOO_LARGE and removes partial zip
    huge_file = tmp_path / "huge.jpg"
    huge_file.write_bytes(os.urandom(11 * 1024 * 1024))
    with pytest.raises(TransferPolicyError) as size_exc:
        reg.stage_zip_bundle([huge_file], settings, staged_dir)
    assert size_exc.value.code == "DOWNLOAD_TOO_LARGE"
    assert list(staged_dir.glob("*.zip")) == []
