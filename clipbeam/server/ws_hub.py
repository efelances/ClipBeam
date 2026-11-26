"""Thread-safe WebSocket connection hub for encrypted mobile and loopback desktop streams."""

from __future__ import annotations

import asyncio
import json
import threading
from typing import Any

from fastapi import WebSocket

from clipbeam.core.crypto_pair import DIR_PC_TO_PHONE, PairingManager, aead_encrypt


class WebSocketHub:
    """Manages live WebSocket connections for paired devices and the local desktop UI."""

    def __init__(self, pairing: PairingManager) -> None:
        self._pairing = pairing
        self._lock = threading.RLock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._mobile_sockets: dict[str, set[WebSocket]] = {}
        self._desktop_sockets: set[WebSocket] = set()
        self._tx_counters: dict[str, int] = {}

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        with self._lock:
            self._loop = loop

    def _next_counter(self, device_id: str) -> int:
        with self._lock:
            val = self._tx_counters.get(device_id, 0) + 1
            self._tx_counters[device_id] = val
            return val

    def register_mobile(self, device_id: str, ws: WebSocket) -> None:
        with self._lock:
            self._mobile_sockets.setdefault(device_id, set()).add(ws)

    def unregister_mobile(self, device_id: str, ws: WebSocket) -> None:
        with self._lock:
            sockets = self._mobile_sockets.get(device_id)
            if sockets is not None:
                sockets.discard(ws)
                if not sockets:
                    self._mobile_sockets.pop(device_id, None)

    def register_desktop(self, ws: WebSocket) -> None:
        with self._lock:
            self._desktop_sockets.add(ws)

    def unregister_desktop(self, ws: WebSocket) -> None:
        with self._lock:
            self._desktop_sockets.discard(ws)

    def connected_device_ids(self) -> set[str]:
        with self._lock:
            return {did for did, socks in self._mobile_sockets.items() if socks}

    async def send_encrypted_to_device(self, device_id: str, payload: dict[str, Any]) -> None:
        device = self._pairing.get_device(device_id)
        if device is None:
            return
        with self._lock:
            targets = list(self._mobile_sockets.get(device_id, ()))
        if not targets:
            return
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        aad = f"{device_id}|ws".encode("utf-8")
        for ws in targets:
            ctr = self._next_counter(device_id)
            blob = aead_encrypt(device.session_key, DIR_PC_TO_PHONE, ctr, raw, aad)
            try:
                await ws.send_bytes(blob)
            except Exception:
                self.unregister_mobile(device_id, ws)

    async def broadcast_mobile(self, payload: dict[str, Any], owner_device_id: str | None = None) -> None:
        """Broadcast payload to target device (if owner set) or all connected devices."""
        if owner_device_id == "__desktop_only__":
            return
        if owner_device_id is not None:
            await self.send_encrypted_to_device(owner_device_id, payload)
            return
        with self._lock:
            device_ids = list(self._mobile_sockets.keys())
        for did in device_ids:
            await self.send_encrypted_to_device(did, payload)

    async def broadcast_desktop(self, payload: dict[str, Any]) -> None:
        with self._lock:
            targets = list(self._desktop_sockets)
        if not targets:
            return
        text = json.dumps(payload)
        for ws in targets:
            try:
                await ws.send_text(text)
            except Exception:
                self.unregister_desktop(ws)

    async def disconnect_device(self, device_id: str, code: int = 4401) -> None:
        with self._lock:
            targets = list(self._mobile_sockets.pop(device_id, ()))
        for ws in targets:
            try:
                await ws.close(code=code)
            except Exception:
                pass

    def dispatch_item_added(self, item_dict: dict[str, Any], owner_device_id: str | None) -> None:
        """Thread-safe dispatch from Win32 clipboard thread or sync endpoints."""
        self._dispatch_coro(self._send_item_added(item_dict, owner_device_id))

    def dispatch_desktop_event(self, payload: dict[str, Any]) -> None:
        self._dispatch_coro(self.broadcast_desktop(payload))

    def dispatch_mobile_event(self, payload: dict[str, Any], owner_device_id: str | None = None) -> None:
        self._dispatch_coro(self.broadcast_mobile(payload, owner_device_id=owner_device_id))

    async def _send_item_added(self, item_dict: dict[str, Any], owner_device_id: str | None) -> None:
        await self.broadcast_desktop({"type": "item_added", "item": item_dict})
        await self.broadcast_mobile({"type": "item_added", "item": item_dict}, owner_device_id=owner_device_id)

    def _dispatch_coro(self, coro: Any) -> None:
        with self._lock:
            loop = self._loop
        if loop is None or loop.is_closed():
            coro.close()
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            loop.create_task(coro)
        else:
            asyncio.run_coroutine_threadsafe(coro, loop)
