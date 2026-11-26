"""Windows clipboard watcher, sensitive-pause guard, and hub-and-spoke history ring buffer."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import re
import secrets
import struct
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import Callable, Literal, Protocol

from PIL import BmpImagePlugin, Image
from pydantic import BaseModel

from clipbeam.core.media_tools import image_file_to_png_bytes
from clipbeam.core.security import detect_sensitive_secret, extract_smart_metadata

MAX_TEXT_BYTES = 1024 * 1024  # 1 MiB clipboard text limit
PREVIEW_MAX_SIDE = 360
ECHO_WINDOW_SECONDS = 3.0
_URL_RE = re.compile(r"^https?://\S+$", re.IGNORECASE)


@dataclass
class OSClipboardPayload:
    """Normalized snapshot read from the OS clipboard."""

    kind: Literal["text", "image"]
    text: str | None = None
    image_png: bytes | None = None
    excluded: bool = False


class ClipboardOSAdapter(Protocol):
    """Abstraction over OS clipboard read/write and change listener."""

    def start(self, on_change: Callable[[OSClipboardPayload], None]) -> None: ...
    def stop(self) -> None: ...
    def write_text(self, text: str) -> None: ...
    def write_image_png(self, png_bytes: bytes) -> None: ...


class MemoryClipboardAdapter:
    """In-memory clipboard adapter for deterministic automated tests."""

    def __init__(self) -> None:
        self.written_texts: list[str] = []
        self.written_images: list[bytes] = []
        self._callback: Callable[[OSClipboardPayload], None] | None = None

    def start(self, on_change: Callable[[OSClipboardPayload], None]) -> None:
        self._callback = on_change

    def stop(self) -> None:
        self._callback = None

    def write_text(self, text: str) -> None:
        self.written_texts.append(text)

    def write_image_png(self, png_bytes: bytes) -> None:
        self.written_images.append(png_bytes)

    def simulate_os_change(self, payload: OSClipboardPayload) -> None:
        if self._callback is not None:
            self._callback(payload)


class Win32ClipboardAdapter:
    """Event-driven Windows clipboard listener using AddClipboardFormatListener."""

    WM_CLIPBOARDUPDATE = 0x031D

    def __init__(self, debounce_sec: float = 0.05) -> None:
        self._debounce_sec = debounce_sec
        self._callback: Callable[[OSClipboardPayload], None] | None = None
        self._thread: threading.Thread | None = None
        self._hwnd: int | None = None
        self._ready = threading.Event()
        self._stop_flag = False
        self._debounce_lock = threading.Lock()
        self._debounce_timer: threading.Timer | None = None
        self._write_lock = threading.Lock()

    def start(self, on_change: Callable[[OSClipboardPayload], None]) -> None:
        if sys.platform != "win32":
            return
        self._callback = on_change
        self._stop_flag = False
        self._ready.clear()
        self._thread = threading.Thread(target=self._message_loop, name="ClipBeamClipboard", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=3.0)

    def stop(self) -> None:
        self._stop_flag = True
        with self._debounce_lock:
            if self._debounce_timer is not None:
                self._debounce_timer.cancel()
                self._debounce_timer = None
        if sys.platform == "win32" and self._hwnd:
            import win32con  # type: ignore[import-untyped]
            import win32gui  # type: ignore[import-untyped]

            try:
                win32gui.PostMessage(self._hwnd, win32con.WM_CLOSE, 0, 0)
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _schedule_read(self) -> None:
        with self._debounce_lock:
            if self._debounce_timer is not None:
                self._debounce_timer.cancel()
            self._debounce_timer = threading.Timer(self._debounce_sec, self._read_and_emit)
            self._debounce_timer.daemon = True
            self._debounce_timer.start()

    def _message_loop(self) -> None:
        import win32api  # type: ignore[import-untyped]
        import win32con  # type: ignore[import-untyped]
        import win32gui  # type: ignore[import-untyped]

        user32 = ctypes.windll.user32
        hinst = win32api.GetModuleHandle(None)
        class_name = f"ClipBeamClipboardListener_{id(self)}"

        def wnd_proc(hwnd, msg, wparam, lparam):
            if msg == self.WM_CLIPBOARDUPDATE:
                self._schedule_read()
                return 0
            if msg == win32con.WM_DESTROY:
                try:
                    user32.RemoveClipboardFormatListener(hwnd)
                except Exception:
                    pass
                win32gui.PostQuitMessage(0)
                return 0
            return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)

        wc = win32gui.WNDCLASS()
        wc.lpfnWndProc = wnd_proc
        wc.lpszClassName = class_name
        wc.hInstance = hinst
        atom = win32gui.RegisterClass(wc)
        self._hwnd = win32gui.CreateWindowEx(
            0, atom, class_name, 0, 0, 0, 0, 0, win32con.HWND_MESSAGE, 0, hinst, None
        )
        user32.AddClipboardFormatListener(self._hwnd)
        self._ready.set()
        win32gui.PumpMessages()
        try:
            win32gui.UnregisterClass(atom, hinst)
        except Exception:
            pass

    def _read_and_emit(self) -> None:
        if self._stop_flag or self._callback is None:
            return
        payload = self._read_clipboard_snapshot()
        if payload is not None:
            self._callback(payload)

    def _read_clipboard_snapshot(self) -> OSClipboardPayload | None:
        import win32clipboard  # type: ignore[import-untyped]
        import win32con  # type: ignore[import-untyped]

        for _ in range(4):
            try:
                win32clipboard.OpenClipboard()
                break
            except Exception:
                time.sleep(0.02)
        else:
            return None

        try:
            cf_exclude = win32clipboard.RegisterClipboardFormat("ExcludeClipboardContentFromMonitorProcessing")
            cf_history = win32clipboard.RegisterClipboardFormat("CanIncludeInClipboardHistory")

            if win32clipboard.IsClipboardFormatAvailable(cf_exclude):
                return OSClipboardPayload(kind="text", excluded=True)
            if win32clipboard.IsClipboardFormatAvailable(cf_history):
                try:
                    raw_flag = win32clipboard.GetClipboardData(cf_history)
                    if isinstance(raw_flag, bytes) and len(raw_flag) >= 4:
                        if struct.unpack("<I", raw_flag[:4])[0] == 0:
                            return OSClipboardPayload(kind="text", excluded=True)
                except Exception:
                    pass

            if win32clipboard.IsClipboardFormatAvailable(win32con.CF_UNICODETEXT):
                text = win32clipboard.GetClipboardData(win32con.CF_UNICODETEXT)
                if isinstance(text, str) and text:
                    encoded = text.encode("utf-8", errors="ignore")
                    if len(encoded) <= MAX_TEXT_BYTES:
                        return OSClipboardPayload(kind="text", text=text)

            if win32clipboard.IsClipboardFormatAvailable(win32con.CF_DIB):
                dib = win32clipboard.GetClipboardData(win32con.CF_DIB)
                if isinstance(dib, (bytes, bytearray)) and len(dib) > 40:
                    img = BmpImagePlugin.DibImageFile(BytesIO(bytes(dib)))
                    out = BytesIO()
                    img.convert("RGBA").save(out, format="PNG", optimize=True)
                    return OSClipboardPayload(kind="image", image_png=out.getvalue())
        except Exception:
            return None
        finally:
            try:
                win32clipboard.CloseClipboard()
            except Exception:
                pass
        return None

    def write_text(self, text: str) -> None:
        if sys.platform != "win32":
            return
        import win32clipboard  # type: ignore[import-untyped]
        import win32con  # type: ignore[import-untyped]

        with self._write_lock:
            for _ in range(5):
                try:
                    win32clipboard.OpenClipboard()
                    break
                except Exception:
                    time.sleep(0.02)
            else:
                return
            try:
                win32clipboard.EmptyClipboard()
                win32clipboard.SetClipboardData(win32con.CF_UNICODETEXT, text)
            finally:
                try:
                    win32clipboard.CloseClipboard()
                except Exception:
                    pass

    def write_image_png(self, png_bytes: bytes) -> None:
        if sys.platform != "win32":
            return
        import win32clipboard  # type: ignore[import-untyped]
        import win32con  # type: ignore[import-untyped]

        with Image.open(BytesIO(png_bytes)) as img:
            rgba = img.convert("RGBA")
            bg = Image.new("RGB", rgba.size, (255, 255, 255))
            bg.paste(rgba, mask=rgba.split()[3])
            bmp = BytesIO()
            bg.save(bmp, format="BMP")
            dib = bmp.getvalue()[14:]

        with self._write_lock:
            for _ in range(5):
                try:
                    win32clipboard.OpenClipboard()
                    break
                except Exception:
                    time.sleep(0.02)
            else:
                return
            try:
                win32clipboard.EmptyClipboard()
                cf_png = win32clipboard.RegisterClipboardFormat("PNG")
                win32clipboard.SetClipboardData(cf_png, png_bytes)
                win32clipboard.SetClipboardData(win32con.CF_DIB, dib)
            finally:
                try:
                    win32clipboard.CloseClipboard()
                except Exception:
                    pass


class ClipboardItem(BaseModel):
    """Single item in the live desktop/mobile transfer feed."""

    item_id: str
    kind: Literal["text", "link", "image", "file"]
    direction: Literal["pc_to_phone", "phone_to_pc"]
    owner_device_id: str | None = None
    created_at: float
    text: str | None = None
    filename: str | None = None
    size: int = 0
    mime: str | None = None
    preview_b64: str | None = None
    file_id: str | None = None
    local_path: str | None = None
    copied_to_pc: bool = False
    blocked_secret_type: str | None = None
    otp_code: str | None = None
    phone_number: str | None = None


def make_image_preview_b64(image_bytes: bytes, max_side: int = PREVIEW_MAX_SIDE) -> str | None:
    """Create a lightweight base64 PNG/JPEG preview thumbnail for feed cards."""
    try:
        with Image.open(BytesIO(image_bytes)) as img:
            img.load()
            copy = img.copy()
            copy.thumbnail((max_side, max_side))
            buf = BytesIO()
            if copy.mode in ("RGBA", "LA"):
                copy.save(buf, format="PNG", optimize=True)
            else:
                copy.convert("RGB").save(buf, format="JPEG", quality=78, optimize=True)
            return base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception:
        return None


def _hash_text(text: str) -> str:
    return hashlib.sha256(b"text:" + text.encode("utf-8")).hexdigest()


def _hash_bytes(data: bytes) -> str:
    return hashlib.sha256(b"bytes:" + data).hexdigest()


class ClipboardHistory:
    """Bounded in-memory ring buffer with hub-and-spoke per-device visibility."""

    def __init__(self, maxlen: int = 25) -> None:
        self._lock = threading.RLock()
        self._maxlen = maxlen
        self._items: deque[ClipboardItem] = deque()
        self._blobs: dict[str, bytes] = {}

    def set_maxlen(self, maxlen: int) -> None:
        with self._lock:
            self._maxlen = max(5, maxlen)
            while len(self._items) > self._maxlen:
                evicted = self._items.pop()
                self._blobs.pop(evicted.item_id, None)

    def add(self, item: ClipboardItem, blob: bytes | None = None) -> ClipboardItem:
        with self._lock:
            self._items.appendleft(item)
            if blob is not None:
                self._blobs[item.item_id] = blob
            while len(self._items) > self._maxlen:
                evicted = self._items.pop()
                self._blobs.pop(evicted.item_id, None)
            return item

    def list_for_desktop(self) -> list[ClipboardItem]:
        with self._lock:
            return list(self._items)

    def list_for_device(self, device_id: str) -> list[ClipboardItem]:
        """Hub-and-spoke isolation: return only PC items and items owned by device_id."""
        with self._lock:
            return [
                it
                for it in self._items
                if it.owner_device_id is None or it.owner_device_id == device_id
            ]

    def get_for_desktop(self, item_id: str) -> ClipboardItem | None:
        with self._lock:
            for it in self._items:
                if it.item_id == item_id:
                    return it
        return None

    def get_for_device(self, item_id: str, device_id: str) -> ClipboardItem | None:
        with self._lock:
            for it in self._items:
                if it.item_id == item_id and (it.owner_device_id is None or it.owner_device_id == device_id):
                    return it
        return None

    def get_blob(self, item_id: str) -> bytes | None:
        with self._lock:
            return self._blobs.get(item_id)

    def delete(self, item_id: str) -> ClipboardItem | None:
        with self._lock:
            for idx, it in enumerate(self._items):
                if it.item_id == item_id:
                    del self._items[idx]
                    self._blobs.pop(item_id, None)
                    return it
        return None

    def clear(self) -> None:
        with self._lock:
            self._items.clear()
            self._blobs.clear()

    def purge_expired(self, max_age_minutes: int) -> list[str]:
        """Evict items older than max_age_minutes and return removed item IDs."""
        if max_age_minutes <= 0:
            return []
        cutoff = time.time() - (max_age_minutes * 60.0)
        removed: list[str] = []
        with self._lock:
            kept: deque[ClipboardItem] = deque()
            for it in self._items:
                if it.created_at < cutoff:
                    removed.append(it.item_id)
                    self._blobs.pop(it.item_id, None)
                else:
                    kept.append(it)
            self._items = kept
        return removed


class ClipboardService:
    """Coordinates OS clipboard watching, sensitive pause, echo suppression, and history."""

    def __init__(
        self,
        adapter: ClipboardOSAdapter | None = None,
        history_limit: int = 25,
        smart_secret_guard: bool = True,
        on_secret_blocked: Callable[[str], None] | None = None,
    ) -> None:
        self.adapter: ClipboardOSAdapter = adapter if adapter is not None else Win32ClipboardAdapter()
        self.history = ClipboardHistory(maxlen=history_limit)
        self._lock = threading.RLock()
        self._paused = False
        self._smart_secret_guard = smart_secret_guard
        self._on_secret_blocked = on_secret_blocked
        self._echo_hashes: dict[str, float] = {}
        self._last_captured_hash: str | None = None
        self._listeners: list[Callable[[ClipboardItem], None]] = []

    @property
    def smart_secret_guard(self) -> bool:
        with self._lock:
            return self._smart_secret_guard

    def set_smart_secret_guard(self, enabled: bool) -> None:
        with self._lock:
            self._smart_secret_guard = bool(enabled)

    @property
    def paused(self) -> bool:
        with self._lock:
            return self._paused

    def set_paused(self, paused: bool) -> bool:
        with self._lock:
            self._paused = bool(paused)
            return self._paused

    def add_listener(self, cb: Callable[[ClipboardItem], None]) -> None:
        with self._lock:
            self._listeners.append(cb)

    def start(self) -> None:
        self.adapter.start(self.handle_os_clipboard_event)

    def stop(self) -> None:
        self.adapter.stop()

    def _record_echo(self, digest: str) -> None:
        now = time.time()
        with self._lock:
            self._echo_hashes = {k: v for k, v in self._echo_hashes.items() if now - v < ECHO_WINDOW_SECONDS}
            self._echo_hashes[digest] = now

    def _is_echo(self, digest: str) -> bool:
        now = time.time()
        with self._lock:
            exp = self._echo_hashes.get(digest)
            if exp is not None and (now - exp) < ECHO_WINDOW_SECONDS:
                return True
            self._echo_hashes.pop(digest, None)
        return False

    def _notify(self, item: ClipboardItem) -> None:
        with self._lock:
            listeners = list(self._listeners)
        for cb in listeners:
            try:
                cb(item)
            except Exception:
                pass

    def handle_os_clipboard_event(self, payload: OSClipboardPayload) -> ClipboardItem | None:
        """Process an OS clipboard change, respecting pause, password managers, and echo."""
        if payload.excluded:
            return None
        with self._lock:
            if self._paused:
                return None

        if payload.kind == "text" and payload.text:
            if len(payload.text.encode("utf-8", errors="ignore")) > MAX_TEXT_BYTES:
                return None
            digest = _hash_text(payload.text)
            if self._is_echo(digest):
                return None
            with self._lock:
                if digest == self._last_captured_hash:
                    return None
                self._last_captured_hash = digest
                guard_on = self._smart_secret_guard
            meta = extract_smart_metadata(payload.text)
            secret_type = detect_sensitive_secret(payload.text) if guard_on else None
            kind: Literal["text", "link"] = "link" if meta["is_url"] else "text"
            item = ClipboardItem(
                item_id=secrets.token_hex(10),
                kind=kind,
                direction="pc_to_phone",
                owner_device_id="__desktop_only__" if secret_type else None,
                created_at=time.time(),
                text=payload.text,
                size=len(payload.text.encode("utf-8")),
                mime="text/plain",
                blocked_secret_type=secret_type,
                otp_code=None if secret_type else meta["otp_code"],
                phone_number=None if secret_type else meta["phone_number"],
            )
            self.history.add(item)
            self._notify(item)
            if secret_type and self._on_secret_blocked is not None:
                try:
                    self._on_secret_blocked(secret_type)
                except Exception:
                    pass
            return item

        if payload.kind == "image" and payload.image_png:
            digest = _hash_bytes(payload.image_png)
            if self._is_echo(digest):
                return None
            with self._lock:
                if digest == self._last_captured_hash:
                    return None
                self._last_captured_hash = digest
            preview = make_image_preview_b64(payload.image_png)
            item = ClipboardItem(
                item_id=secrets.token_hex(10),
                kind="image",
                direction="pc_to_phone",
                owner_device_id=None,
                created_at=time.time(),
                filename=f"clipboard_{int(time.time())}.png",
                size=len(payload.image_png),
                mime="image/png",
                preview_b64=preview,
            )
            self.history.add(item, blob=payload.image_png)
            self._notify(item)
            return item

        return None

    def receive_phone_text(self, device_id: str, text: str) -> ClipboardItem:
        """Accept text from a paired phone; write to PC clipboard only when not paused."""
        clean_text = text if len(text.encode("utf-8", errors="ignore")) <= MAX_TEXT_BYTES else text[:500_000]
        meta = extract_smart_metadata(clean_text)
        kind: Literal["text", "link"] = "link" if meta["is_url"] else "text"
        copied = False
        if not self.paused:
            self._record_echo(_hash_text(clean_text))
            self.adapter.write_text(clean_text)
            copied = True

        item = ClipboardItem(
            item_id=secrets.token_hex(10),
            kind=kind,
            direction="phone_to_pc",
            owner_device_id=device_id,
            created_at=time.time(),
            text=clean_text,
            size=len(clean_text.encode("utf-8")),
            mime="text/plain",
            copied_to_pc=copied,
            otp_code=meta["otp_code"],
            phone_number=meta["phone_number"],
        )
        self.history.add(item)
        self._notify(item)
        return item

    def receive_phone_image(
        self,
        device_id: str,
        png_bytes: bytes,
        filename: str = "signature.png",
        local_path: Path | None = None,
        auto_copy: bool = True,
    ) -> ClipboardItem:
        """Accept PNG bytes (e.g. mobile Signature Pad) and optionally copy to PC clipboard."""
        copied = False
        if auto_copy and not self.paused:
            self._record_echo(_hash_bytes(png_bytes))
            self.adapter.write_image_png(png_bytes)
            copied = True
        preview = make_image_preview_b64(png_bytes)
        item = ClipboardItem(
            item_id=secrets.token_hex(10),
            kind="image",
            direction="phone_to_pc",
            owner_device_id=device_id,
            created_at=time.time(),
            filename=filename,
            size=len(png_bytes),
            mime="image/png",
            preview_b64=preview,
            local_path=str(local_path) if local_path else None,
            copied_to_pc=copied,
        )
        self.history.add(item, blob=png_bytes)
        self._notify(item)
        return item

    def release_blocked_item(self, item_id: str) -> ClipboardItem | None:
        """Manually allow a Secret-Guard-blocked item to be shared with phones."""
        item = self.history.get_for_desktop(item_id)
        if item is None or item.owner_device_id != "__desktop_only__":
            return None
        item.owner_device_id = None
        item.blocked_secret_type = None
        if item.text:
            meta = extract_smart_metadata(item.text)
            item.otp_code = meta["otp_code"]
            item.phone_number = meta["phone_number"]
        self._notify(item)
        return item

    def record_phone_file(
        self,
        device_id: str,
        filename: str,
        local_path: Path,
        size: int,
        mime: str,
        auto_copy_image: bool = False,
    ) -> ClipboardItem:
        """Add an uploaded phone file/photo to the desktop & owning-device feed."""
        is_image = (mime or "").startswith("image/") or local_path.suffix.lower() in {
            ".png",
            ".jpg",
            ".jpeg",
            ".webp",
            ".gif",
            ".bmp",
            ".heic",
            ".heif",
        }
        preview = None
        if is_image and size <= 30 * 1024 * 1024:
            try:
                preview = make_image_preview_b64(local_path.read_bytes())
            except Exception:
                preview = None

        copied = False
        if is_image and auto_copy_image and not self.paused and size <= 30 * 1024 * 1024:
            png_bytes = image_file_to_png_bytes(local_path)
            if png_bytes:
                self._record_echo(_hash_bytes(png_bytes))
                self.adapter.write_image_png(png_bytes)
                copied = True

        item = ClipboardItem(
            item_id=secrets.token_hex(10),
            kind="image" if is_image else "file",
            direction="phone_to_pc",
            owner_device_id=device_id,
            created_at=time.time(),
            filename=filename,
            size=size,
            mime=mime,
            preview_b64=preview,
            local_path=str(local_path),
            copied_to_pc=copied,
        )
        self.history.add(item)
        self._notify(item)
        return item

    def record_pc_staged_file(
        self,
        file_id: str,
        filename: str,
        local_path: Path,
        size: int,
        mime: str,
    ) -> ClipboardItem:
        """Add a PC-staged file/photo to the feed so paired phones can download it."""
        is_image = (mime or "").startswith("image/") or local_path.suffix.lower() in {
            ".png",
            ".jpg",
            ".jpeg",
            ".webp",
            ".gif",
            ".bmp",
        }
        preview = None
        if is_image and size <= 30 * 1024 * 1024:
            try:
                preview = make_image_preview_b64(local_path.read_bytes())
            except Exception:
                preview = None

        item = ClipboardItem(
            item_id=secrets.token_hex(10),
            kind="image" if is_image else "file",
            direction="pc_to_phone",
            owner_device_id=None,
            created_at=time.time(),
            filename=filename,
            size=size,
            mime=mime,
            preview_b64=preview,
            file_id=file_id,
            local_path=str(local_path),
        )
        self.history.add(item)
        self._notify(item)
        return item

    def copy_item_to_pc_clipboard(self, item_id: str) -> bool:
        """Explicitly copy any feed item (text or image) onto the Windows clipboard."""
        item = self.history.get_for_desktop(item_id)
        if item is None:
            return False
        if item.text is not None:
            self._record_echo(_hash_text(item.text))
            self.adapter.write_text(item.text)
            item.copied_to_pc = True
            return True

        blob = self.history.get_blob(item_id)
        if blob is not None:
            self._record_echo(_hash_bytes(blob))
            self.adapter.write_image_png(blob)
            item.copied_to_pc = True
            return True

        if item.local_path and item.kind == "image":
            png_bytes = image_file_to_png_bytes(Path(item.local_path))
            if png_bytes:
                self._record_echo(_hash_bytes(png_bytes))
                self.adapter.write_image_png(png_bytes)
                item.copied_to_pc = True
                return True
        return False
