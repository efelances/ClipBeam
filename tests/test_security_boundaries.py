"""Security boundary tests for LAN isolation, DNS rebinding, Origin checks, CSP, and WebSocket auth."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from clipbeam.core.clipboard_sync import MemoryClipboardAdapter
from clipbeam.server.app import ClipBeamState, create_app


def _make_state(tmp_path):
    return ClipBeamState(
        data_dir=tmp_path,
        clipboard_adapter=MemoryClipboardAdapter(),
        port=47831,
        lan_ip="192.168.1.50",
        desktop_token="test-desktop-token-123456",
    )


def test_unauthenticated_lan_requests_return_401(tmp_path):
    app = create_app(_make_state(tmp_path))
    client = TestClient(app, client=("192.168.1.99", 50000), base_url="http://192.168.1.50:47831")

    assert client.get("/api/v1/bootstrap").status_code == 401
    assert client.post("/api/v1/clipboard/text", content=b"123").status_code == 401
    assert client.post("/api/v1/clipboard/image", content=b"123").status_code == 401
    assert client.get("/api/v1/items/abc/blob").status_code == 401
    assert client.post("/api/v1/uploads/init", content=b"123").status_code == 401
    assert client.post("/api/v1/uploads/u1/chunk/0", content=b"123").status_code == 401
    assert client.post("/api/v1/uploads/u1/finalize", content=b"123").status_code == 401
    assert client.get("/api/v1/files/f1/meta").status_code == 401
    assert client.get("/api/v1/files/f1/chunk/0").status_code == 401


def test_desktop_api_requires_loopback_token_and_safe_origin(tmp_path):
    state = _make_state(tmp_path)
    app = create_app(state)

    lan_client = TestClient(app, client=("192.168.1.99", 50000), base_url="http://192.168.1.50:47831")
    assert lan_client.get("/api/desktop/state", headers={"X-Desktop-Token": state.desktop_token}).status_code == 403
    assert lan_client.get(f"/desktop?t={state.desktop_token}").status_code == 403

    loopback_client = TestClient(app, client=("127.0.0.1", 50000), base_url="http://127.0.0.1:47831")
    assert loopback_client.get("/api/desktop/state").status_code == 403
    assert loopback_client.get("/api/desktop/state", headers={"X-Desktop-Token": "wrong"}).status_code == 403

    # Cross-origin browser request to localhost rejected
    assert (
        loopback_client.get(
            "/api/desktop/state",
            headers={"X-Desktop-Token": state.desktop_token, "Origin": "https://evil.example"},
        ).status_code
        == 403
    )

    # DNS rebinding Host header rejected
    assert (
        loopback_client.get(
            "/api/desktop/state",
            headers={"X-Desktop-Token": state.desktop_token, "Host": "evil-rebinding.com:47831"},
        ).status_code
        == 403
    )

    ok_res = loopback_client.get("/api/desktop/state", headers={"X-Desktop-Token": state.desktop_token})
    assert ok_res.status_code == 200
    assert "Content-Security-Policy" in ok_res.headers
    assert ok_res.headers.get("Cache-Control") == "no-store"
    assert ok_res.headers.get("X-Frame-Options") == "DENY"


def test_websocket_rejects_unauthenticated_first_frame(tmp_path):
    app = create_app(_make_state(tmp_path))
    client = TestClient(app, client=("192.168.1.99", 50000), base_url="http://192.168.1.50:47831")

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws") as ws:
            ws.send_json({"type": "auth", "device_id": "fake", "timestamp": "0", "nonce": "n", "auth": "00"})
            ws.receive_bytes()
    assert exc_info.value.code == 4401

    with pytest.raises(WebSocketDisconnect) as desk_exc:
        with client.websocket_connect("/ws/desktop") as ws:
            ws.receive_text()
    assert desk_exc.value.code == 4403
