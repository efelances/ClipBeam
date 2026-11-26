"""Safe filename sanitization, chunked uploads, and staged PC-to-phone downloads."""

from __future__ import annotations

import hashlib
import math
import os
import re
import secrets
import threading
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from clipbeam.core.config import BLOCKED_EXTENSIONS, AppSettings

CHUNK_SIZE = 1024 * 1024  # 1 MiB
MAX_CONCURRENT_UPLOADS = 32

_INCOMPRESSIBLE_EXTS: frozenset[str] = frozenset(
    {
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".webp",
        ".heic",
        ".heif",
        ".mp4",
        ".mov",
        ".mkv",
        ".webm",
        ".mp3",
        ".m4a",
        ".aac",
        ".ogg",
        ".zip",
        ".7z",
        ".rar",
        ".gz",
        ".bz2",
        ".xz",
        ".pdf",
    }
)

_WINDOWS_RESERVED = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f<>:\"/\\|?*]")


class TransferPolicyError(Exception):
    """Structured error for upload/download policy, ownership, or integrity failures."""

    def __init__(self, code: str, status_code: int, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code
        self.status_code = status_code


def sanitize_filename(raw_name: str) -> str:
    """Sanitize untrusted filename against traversal, reserved Windows names, and length."""
    # Extract only the final component across both '/' and '\'
    name = (raw_name or "").replace("\\", "/").split("/")[-1]
    name = _CTRL_CHARS_RE.sub("_", name).strip(" .")
    if not name:
        return "clipbeam_file"

    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem = name
        ext_part = ""
    else:
        stem = stem.strip(" .") or "clipbeam_file"
        ext_clean = ext.strip(" .")
        ext_part = f".{ext_clean}" if ext_clean else ""

    if stem.upper() in _WINDOWS_RESERVED:
        stem = f"_{stem}"

    max_len = 140
    if len(stem) + len(ext_part) > max_len:
        keep_ext = ext_part[:24]
        keep_stem = max(1, max_len - len(keep_ext))
        stem = stem[:keep_stem].rstrip(" .") or "file"
        ext_part = keep_ext

    result = f"{stem}{ext_part}".strip(" .")
    return result or "clipbeam_file"


def validate_upload_policy(filename: str, size: int, settings: AppSettings) -> None:
    """Validate file size and extension policy before accepting chunks."""
    if size < 0:
        raise TransferPolicyError("INVALID_SIZE", 400, "Invalid file size.")
    max_bytes = settings.max_upload_mb * 1024 * 1024
    if size > max_bytes:
        raise TransferPolicyError("FILE_TOO_LARGE", 413, "File exceeds configured upload limit.")
    ext = Path(filename).suffix.lower()
    if settings.block_executables and ext in BLOCKED_EXTENSIONS:
        raise TransferPolicyError("EXTENSION_BLOCKED", 415, f"File extension {ext} is blocked.")


def resolve_unique_path(save_dir: Path, sanitized_name: str) -> Path:
    """Return a non-colliding file path inside save_dir without overwriting existing files."""
    save_dir.mkdir(parents=True, exist_ok=True)
    candidate = save_dir / sanitized_name
    if not candidate.exists():
        return candidate
    path_obj = Path(sanitized_name)
    stem = path_obj.stem or "clipbeam_file"
    suffix = path_obj.suffix
    idx = 1
    while True:
        numbered = save_dir / f"{stem} ({idx}){suffix}"
        if not numbered.exists():
            return numbered
        idx += 1


@dataclass
class UploadSession:
    """Active chunked Phone->PC upload tracked on disk as a .clipbeam.part file."""

    upload_id: str
    device_id: str
    sanitized_name: str
    mime: str
    size: int
    total_chunks: int
    save_dir: Path
    part_path: Path
    created_at: float
    updated_at: float
    received_chunks: set[int] = field(default_factory=set)
    bytes_written: int = 0
    _hasher: object = field(default_factory=hashlib.sha256)
    _next_expected: int = 0
    _chunk_hashes_ready: bool = True


@dataclass
class CompletedUpload:
    """Metadata of a finalized and verified Phone->PC file."""

    upload_id: str
    device_id: str
    filename: str
    local_path: Path
    size: int
    mime: str
    sha256: str


class UploadManager:
    """Manages concurrent chunked uploads with SHA-256 verification and stale .part cleanup."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._sessions: dict[str, UploadSession] = {}

    def init_upload(
        self,
        device_id: str,
        filename: str,
        size: int,
        mime: str,
        total_chunks: int,
        settings: AppSettings,
    ) -> UploadSession:
        """Validate policy and initialize a temporary .clipbeam.part upload session."""
        clean_name = sanitize_filename(filename)
        validate_upload_policy(clean_name, size, settings)

        expected_chunks = max(1, math.ceil(size / CHUNK_SIZE)) if size > 0 else 1
        if total_chunks != expected_chunks:
            raise TransferPolicyError("INVALID_CHUNK_COUNT", 400, "Unexpected chunk count.")

        save_dir = Path(settings.save_dir)
        if settings.date_subfolders:
            save_dir = save_dir / time.strftime("%Y-%m-%d")

        with self._lock:
            self.cleanup_stale()
            if len(self._sessions) >= MAX_CONCURRENT_UPLOADS:
                raise TransferPolicyError(
                    "TOO_MANY_UPLOADS",
                    429,
                    "Too many concurrent upload sessions.",
                )
            save_dir.mkdir(parents=True, exist_ok=True)
            upload_id = secrets.token_hex(12)
            part_path = save_dir / f".{upload_id}_{clean_name}.clipbeam.part"
            part_path.touch()

            now = time.time()
            session = UploadSession(
                upload_id=upload_id,
                device_id=device_id,
                sanitized_name=clean_name,
                mime=(mime or "application/octet-stream")[:120],
                size=size,
                total_chunks=total_chunks,
                save_dir=save_dir,
                part_path=part_path,
                created_at=now,
                updated_at=now,
            )
            self._sessions[upload_id] = session
        return session

    def write_chunk(
        self,
        upload_id: str,
        device_id: str,
        chunk_index: int,
        plaintext: bytes,
    ) -> int:
        """Write a decrypted chunk at its exact offset and return cumulative bytes received."""
        with self._lock:
            session = self._sessions.get(upload_id)
            if session is None:
                raise TransferPolicyError("UPLOAD_NOT_FOUND", 404, "Upload session not found.")
            if session.device_id != device_id:
                raise TransferPolicyError("FORBIDDEN", 403, "Upload belongs to another device.")
            if chunk_index < 0 or chunk_index >= session.total_chunks:
                raise TransferPolicyError("INVALID_CHUNK_INDEX", 400, "Chunk index out of bounds.")
            if chunk_index in session.received_chunks:
                raise TransferPolicyError("DUPLICATE_CHUNK", 409, "Chunk already uploaded.")

            is_last = chunk_index == session.total_chunks - 1
            if not is_last and len(plaintext) != CHUNK_SIZE:
                raise TransferPolicyError("INVALID_CHUNK_SIZE", 400, "Non-final chunk must be 1 MiB.")
            if session.size == 0 and len(plaintext) != 0:
                raise TransferPolicyError("INVALID_CHUNK_SIZE", 400, "Empty file chunk must be 0 bytes.")
            if session.bytes_written + len(plaintext) > session.size:
                raise TransferPolicyError("SIZE_MISMATCH", 400, "Uploaded bytes exceed declared size.")

            with open(session.part_path, "r+b") as fh:
                fh.seek(chunk_index * CHUNK_SIZE)
                fh.write(plaintext)

            session.received_chunks.add(chunk_index)
            session.bytes_written += len(plaintext)
            session.updated_at = time.time()

            if chunk_index == session._next_expected and session._chunk_hashes_ready:
                session._hasher.update(plaintext)  # type: ignore[attr-defined]
                session._next_expected += 1
            else:
                session._chunk_hashes_ready = False

            return session.bytes_written

    def finalize_upload(
        self,
        upload_id: str,
        device_id: str,
        expected_sha256: str,
    ) -> CompletedUpload:
        """Verify chunk completeness + SHA-256 and atomically rename .part to final path."""
        with self._lock:
            session = self._sessions.get(upload_id)
            if session is None:
                raise TransferPolicyError("UPLOAD_NOT_FOUND", 404, "Upload session not found.")
            if session.device_id != device_id:
                raise TransferPolicyError("FORBIDDEN", 403, "Upload belongs to another device.")

            if len(session.received_chunks) != session.total_chunks or session.bytes_written != session.size:
                self._discard_session(upload_id)
                raise TransferPolicyError("INCOMPLETE_UPLOAD", 400, "Missing chunks or size mismatch.")

            if session._chunk_hashes_ready:
                actual_sha = session._hasher.hexdigest()  # type: ignore[attr-defined]
            else:
                h = hashlib.sha256()
                with open(session.part_path, "rb") as fh:
                    while True:
                        buf = fh.read(CHUNK_SIZE)
                        if not buf:
                            break
                        h.update(buf)
                actual_sha = h.hexdigest()

            if actual_sha.lower() != (expected_sha256 or "").lower():
                self._discard_session(upload_id)
                raise TransferPolicyError("CHECKSUM_MISMATCH", 422, "SHA-256 verification failed.")

            dest = resolve_unique_path(session.save_dir, session.sanitized_name)
            os.replace(session.part_path, dest)
            self._sessions.pop(upload_id, None)
            return CompletedUpload(
                upload_id=upload_id,
                device_id=device_id,
                filename=dest.name,
                local_path=dest,
                size=session.size,
                mime=session.mime,
                sha256=actual_sha,
            )

    def _discard_session(self, upload_id: str) -> bool:
        session = self._sessions.pop(upload_id, None)
        if session is None:
            return False
        try:
            session.part_path.unlink(missing_ok=True)
        except OSError:
            pass
        return True

    def cancel_upload(self, upload_id: str, device_id: str) -> bool:
        """Cancel an active upload if owned by device_id and delete its .part file."""
        with self._lock:
            session = self._sessions.get(upload_id)
            if session is None:
                return False
            if session.device_id != device_id:
                raise TransferPolicyError("FORBIDDEN", 403, "Upload belongs to another device.")
            return self._discard_session(upload_id)

    def cleanup_stale(self, max_age_sec: int = 900) -> int:
        """Remove inactive upload sessions and delete leftover .part files."""
        cutoff = time.time() - max_age_sec
        removed = 0
        with self._lock:
            stale_ids = [uid for uid, s in self._sessions.items() if s.updated_at < cutoff]
            for uid in stale_ids:
                if self._discard_session(uid):
                    removed += 1
        return removed

    def cleanup_all(self) -> int:
        """Clean up all active .part files on graceful shutdown."""
        with self._lock:
            ids = list(self._sessions.keys())
            return sum(1 for uid in ids if self._discard_session(uid))


@dataclass
class StagedFile:
    """Reference to a PC file staged for PC->Phone chunked download."""

    file_id: str
    filename: str
    path: Path
    size: int
    total_chunks: int
    mime: str
    ephemeral: bool = False


class DownloadRegistry:
    """Tracks staged PC files without duplicating large files unnecessarily."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._files: dict[str, StagedFile] = {}

    def stage_file(
        self,
        path: Path,
        settings: AppSettings,
        display_name: str | None = None,
        mime: str = "application/octet-stream",
        ephemeral: bool = False,
    ) -> StagedFile:
        """Register an existing local file for encrypted PC->Phone chunked download."""
        file_path = Path(path)
        if not file_path.is_file():
            raise TransferPolicyError("FILE_NOT_FOUND", 404, "File does not exist.")
        size = file_path.stat().st_size
        max_bytes = settings.max_download_mb * 1024 * 1024
        if size > max_bytes:
            raise TransferPolicyError(
                "DOWNLOAD_TOO_LARGE",
                413,
                f"PC-to-phone file exceeds {settings.max_download_mb} MB limit.",
            )
        file_id = secrets.token_hex(12)
        total_chunks = max(1, math.ceil(size / CHUNK_SIZE)) if size > 0 else 1
        staged = StagedFile(
            file_id=file_id,
            filename=sanitize_filename(display_name or file_path.name),
            path=file_path,
            size=size,
            total_chunks=total_chunks,
            mime=mime,
            ephemeral=ephemeral,
        )
        with self._lock:
            self._files[file_id] = staged
        return staged

    def stage_zip_bundle(
        self,
        paths: list[Path],
        settings: AppSettings,
        staged_dir: Path,
        bundle_name: str | None = None,
        max_files: int = 2000,
    ) -> StagedFile:
        """Package multiple files or folders into a size-capped ephemeral .zip archive."""
        if not paths:
            raise TransferPolicyError("NO_FILES", 400, "No files or folders selected.")

        entries: list[tuple[Path, str]] = []
        used_arcnames: set[str] = set()

        def _unique_arcname(candidate_posix: str) -> str:
            if candidate_posix not in used_arcnames:
                used_arcnames.add(candidate_posix)
                return candidate_posix
            parent, sep, leaf = candidate_posix.rpartition("/")
            leaf_path = Path(leaf)
            stem = leaf_path.stem or "file"
            suffix = leaf_path.suffix
            idx = 1
            while True:
                dedup_leaf = f"{stem} ({idx}){suffix}"
                full = f"{parent}{sep}{dedup_leaf}" if sep else dedup_leaf
                if full not in used_arcnames:
                    used_arcnames.add(full)
                    return full
                idx += 1

        resolved_inputs = [Path(p) for p in paths]
        for target in resolved_inputs:
            if target.is_symlink():
                continue
            if target.is_file():
                clean_leaf = sanitize_filename(target.name)
                entries.append((target, _unique_arcname(clean_leaf)))
                if len(entries) > max_files:
                    raise TransferPolicyError("TOO_MANY_FILES", 400, f"Bundle exceeds {max_files} files.")
            elif target.is_dir():
                root_label = sanitize_filename(target.name)
                for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
                    dir_obj = Path(dirpath)
                    dirnames[:] = [
                        d for d in sorted(dirnames) if not (dir_obj / d).is_symlink()
                    ]
                    rel_dir = dir_obj.relative_to(target)
                    safe_parts = [root_label] + [
                        sanitize_filename(part)
                        for part in rel_dir.parts
                        if part not in ("", ".", "..")
                    ]
                    for fname in sorted(filenames):
                        file_obj = dir_obj / fname
                        if file_obj.is_symlink() or not file_obj.is_file():
                            continue
                        safe_leaf = sanitize_filename(fname)
                        arcname = _unique_arcname("/".join(safe_parts + [safe_leaf]))
                        entries.append((file_obj, arcname))
                        if len(entries) > max_files:
                            raise TransferPolicyError("TOO_MANY_FILES", 400, f"Bundle exceeds {max_files} files.")
            else:
                raise TransferPolicyError("FILE_NOT_FOUND", 404, f"Path not found: {target}")

        if not entries:
            raise TransferPolicyError("EMPTY_BUNDLE", 400, "Selected folder contains no files.")

        if bundle_name:
            clean_bundle = sanitize_filename(bundle_name)
            if not clean_bundle.lower().endswith(".zip"):
                clean_bundle = f"{clean_bundle}.zip"
        elif len(resolved_inputs) == 1 and resolved_inputs[0].is_dir():
            clean_bundle = sanitize_filename(f"{sanitize_filename(resolved_inputs[0].name)}.zip")
        else:
            clean_bundle = sanitize_filename(f"clipbeam_bundle_{len(entries)}files.zip")

        max_bytes = settings.max_download_mb * 1024 * 1024
        staged_dir.mkdir(parents=True, exist_ok=True)
        zip_path = staged_dir / f"bundle_{secrets.token_hex(8)}.zip"
        try:
            with zipfile.ZipFile(
                zip_path,
                mode="w",
                compression=zipfile.ZIP_DEFLATED,
                compresslevel=6,
            ) as zf:
                for src_file, arcname in entries:
                    ext = src_file.suffix.lower()
                    compress_type = zipfile.ZIP_STORED if ext in _INCOMPRESSIBLE_EXTS else zipfile.ZIP_DEFLATED
                    zf.write(src_file, arcname=arcname, compress_type=compress_type)
                    if zf.fp is not None and zf.fp.tell() > max_bytes:
                        raise TransferPolicyError(
                            "DOWNLOAD_TOO_LARGE",
                            413,
                            f"PC-to-phone file exceeds {settings.max_download_mb} MB limit.",
                        )
            if zip_path.stat().st_size > max_bytes:
                raise TransferPolicyError(
                    "DOWNLOAD_TOO_LARGE",
                    413,
                    f"PC-to-phone file exceeds {settings.max_download_mb} MB limit.",
                )
        except Exception:
            zip_path.unlink(missing_ok=True)
            raise

        return self.stage_file(
            zip_path,
            settings,
            display_name=clean_bundle,
            mime="application/zip",
            ephemeral=True,
        )

    def get_file(self, file_id: str) -> StagedFile | None:
        with self._lock:
            return self._files.get(file_id)

    def read_chunk(self, file_id: str, chunk_index: int) -> bytes:
        """Read a single 1 MiB chunk from a staged local file."""
        with self._lock:
            staged = self._files.get(file_id)
        if staged is None or not staged.path.is_file():
            raise TransferPolicyError("FILE_NOT_FOUND", 404, "Staged file unavailable.")
        if chunk_index < 0 or chunk_index >= staged.total_chunks:
            raise TransferPolicyError("INVALID_CHUNK_INDEX", 400, "Chunk index out of range.")
        with open(staged.path, "rb") as fh:
            fh.seek(chunk_index * CHUNK_SIZE)
            return fh.read(CHUNK_SIZE)

    def remove_file(self, file_id: str) -> None:
        with self._lock:
            staged = self._files.pop(file_id, None)
        if staged and staged.ephemeral:
            try:
                staged.path.unlink(missing_ok=True)
            except OSError:
                pass


def cleanup_leftover_parts(save_dir: Path, max_age_sec: int = 3600) -> int:
    """Remove orphaned *.clipbeam.part temporary files left behind after crashes."""
    root = Path(save_dir)
    if not root.is_dir():
        return 0
    cutoff = time.time() - max_age_sec
    removed = 0
    for part in root.rglob("*.clipbeam.part"):
        try:
            if part.is_file() and part.stat().st_mtime <= cutoff:
                part.unlink(missing_ok=True)
                removed += 1
        except OSError:
            pass
    return removed
