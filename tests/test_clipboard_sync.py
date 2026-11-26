"""Tests for clipboard ring buffer, hub-and-spoke filtering, pause, password manager exclusion, and echo suppression."""

from __future__ import annotations

import base64
from io import BytesIO

from PIL import Image

from clipbeam.core.clipboard_sync import (
    ClipboardService,
    MemoryClipboardAdapter,
    OSClipboardPayload,
)


def _sample_png(width: int = 800, height: int = 600) -> bytes:
    buf = BytesIO()
    Image.new("RGB", (width, height), (36, 92, 70)).save(buf, format="PNG")
    return buf.getvalue()


def test_ring_buffer_evicts_oldest_items_and_blobs():
    adapter = MemoryClipboardAdapter()
    svc = ClipboardService(adapter=adapter, history_limit=5)
    png = _sample_png()
    svc.start()

    created_ids = []
    for i in range(7):
        if i % 2 == 0:
            it = svc.handle_os_clipboard_event(OSClipboardPayload(kind="text", text=f"item-{i}"))
        else:
            # Make distinct images so dedup does not collapse them
            buf = BytesIO()
            Image.new("RGB", (400, 400), (i * 20, 92, 70)).save(buf, format="PNG")
            it = svc.handle_os_clipboard_event(OSClipboardPayload(kind="image", image_png=buf.getvalue()))
        assert it is not None
        created_ids.append(it.item_id)

    desktop_items = svc.history.list_for_desktop()
    assert len(desktop_items) == 5
    # Oldest 2 items and item-1's blob must be evicted
    assert svc.history.get_for_desktop(created_ids[0]) is None
    assert svc.history.get_for_desktop(created_ids[1]) is None
    assert svc.history.get_blob(created_ids[1]) is None
    assert svc.history.get_blob(created_ids[3]) is not None
    assert desktop_items[1].preview_b64 is not None
    raw_preview = base64.b64decode(desktop_items[1].preview_b64)
    with Image.open(BytesIO(raw_preview)) as prev_img:
        assert max(prev_img.size) <= 360
    assert png is not None


def test_hub_and_spoke_device_isolation():
    adapter = MemoryClipboardAdapter()
    svc = ClipboardService(adapter=adapter, history_limit=25)
    svc.start()

    pc_item = svc.handle_os_clipboard_event(OSClipboardPayload(kind="text", text="https://example.com"))
    assert pc_item is not None and pc_item.kind == "link"

    dev_a_item = svc.receive_phone_text("device-a", "from phone A")
    dev_b_item = svc.receive_phone_text("device-b", "from phone B")

    items_a = {it.item_id for it in svc.history.list_for_device("device-a")}
    items_b = {it.item_id for it in svc.history.list_for_device("device-b")}

    assert pc_item.item_id in items_a and pc_item.item_id in items_b
    assert dev_a_item.item_id in items_a and dev_a_item.item_id not in items_b
    assert dev_b_item.item_id in items_b and dev_b_item.item_id not in items_a
    assert svc.history.get_for_device(dev_a_item.item_id, "device-b") is None


def test_password_manager_exclusion_pause_and_echo_suppression():
    adapter = MemoryClipboardAdapter()
    svc = ClipboardService(adapter=adapter)
    emitted = []
    svc.add_listener(emitted.append)
    svc.start()

    # Password manager excluded copy is completely ignored
    assert svc.handle_os_clipboard_event(OSClipboardPayload(kind="text", text="secret", excluded=True)) is None
    assert len(emitted) == 0

    # Phone -> PC text writes to OS clipboard and suppresses echo back
    item = svc.receive_phone_text("dev-1", "merhaba pano")
    assert item.copied_to_pc is True
    assert adapter.written_texts == ["merhaba pano"]
    assert svc.handle_os_clipboard_event(OSClipboardPayload(kind="text", text="merhaba pano")) is None

    # Sensitive Clipboard Pause blocks BOTH outbound capture and incoming overwrite
    svc.set_paused(True)
    assert svc.handle_os_clipboard_event(OSClipboardPayload(kind="text", text="bank-password")) is None

    paused_item = svc.receive_phone_text("dev-1", "do not overwrite")
    assert paused_item.copied_to_pc is False
    assert adapter.written_texts == ["merhaba pano"]

    # Manual desktop copy still works when user explicitly clicks Copy
    assert svc.copy_item_to_pc_clipboard(paused_item.item_id) is True
    assert paused_item.copied_to_pc is True
    assert adapter.written_texts == ["merhaba pano", "do not overwrite"]


def test_secret_guard_signature_image_smart_metadata_and_auto_clear(tmp_path):
    adapter = MemoryClipboardAdapter()
    blocked_events = []
    svc = ClipboardService(
        adapter=adapter,
        smart_secret_guard=True,
        on_secret_blocked=blocked_events.append,
    )
    svc.start()

    # Secret Guard blocks API key from reaching any phone
    secret_item = svc.handle_os_clipboard_event(
        OSClipboardPayload(kind="text", text="ghp_1234567890abcdef1234567890abcdef")
    )
    assert secret_item is not None
    assert secret_item.blocked_secret_type == "api_key"
    assert secret_item.owner_device_id == "__desktop_only__"
    assert blocked_events == ["api_key"]
    assert svc.history.list_for_device("dev-1") == []

    # Manual release makes it visible to phones
    released = svc.release_blocked_item(secret_item.item_id)
    assert released is not None and released.blocked_secret_type is None
    assert any(it.item_id == secret_item.item_id for it in svc.history.list_for_device("dev-1"))

    # OTP & phone metadata extracted cleanly
    otp_item = svc.handle_os_clipboard_event(
        OSClipboardPayload(kind="text", text="Doğrulama kodunuz: 519204")
    )
    assert otp_item is not None and otp_item.otp_code == "519204"

    # Signature PNG from phone auto-copies to PC clipboard
    sig_png = _sample_png(120, 60)
    sig_item = svc.receive_phone_image("dev-1", sig_png, filename="signature.png", auto_copy=True)
    assert sig_item.copied_to_pc is True
    assert adapter.written_images == [sig_png]

    # Auto-clear removes expired items
    sig_item.created_at -= 1200
    evicted = svc.history.purge_expired(10)
    assert sig_item.item_id in evicted
