"""Security boundary tests for LAN isolation, DNS rebinding, Origin checks, CSP, and WebSocket auth."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from clipbeam.core import media_tools as _media_tools  # noqa: F401
from clipbeam.core.clipboard_sync import MemoryClipboardAdapter, OSClipboardPayload
from clipbeam.core.config import AppSettings
from clipbeam.core.crypto_pair import (
    DIR_PHONE_TO_PC,
    MAX_ACTIVE_CHALLENGES,
    PairingError,
    aead_encrypt,
)
from clipbeam.core.file_transfer import MAX_CONCURRENT_UPLOADS, TransferPolicyError, UploadManager
from clipbeam.server import app as app_mod
from clipbeam.server.app import (
    MAX_MOBILE_REQUEST_BYTES,
    MAX_PAIR_REQUEST_BYTES,
    ClipBeamState,
    _is_safe_external_http_url,
    create_app,
)
from PIL import Image
from tests.test_api_flows import _pair_device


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


def test_request_body_size_caps_and_fast_auth_reject(tmp_path, monkeypatch):
    state = _make_state(tmp_path)
    app = create_app(state)
    lan = TestClient(app, client=("192.168.1.99", 50000), base_url="http://192.168.1.50:47831")

    # Pairing endpoints reject oversized Content-Length before body parsing
    pair_oversize = lan.post(
        "/api/pair/challenge",
        content=b"{}",
        headers={"Content-Length": str(MAX_PAIR_REQUEST_BYTES + 1)},
    )
    assert pair_oversize.status_code == 413
    assert pair_oversize.json()["code"] == "PAYLOAD_TOO_LARGE"

    # Mobile endpoints reject oversized Content-Length before HMAC/body read
    mob_oversize = lan.post(
        "/api/v1/clipboard/text",
        content=b"x",
        headers={
            "Content-Length": str(MAX_MOBILE_REQUEST_BYTES + 1),
            "X-Device-Id": "d",
            "X-Timestamp": "1",
            "X-Nonce": "12345678",
            "X-Auth": "00",
        },
    )
    assert mob_oversize.status_code == 413

    # Missing auth headers fail fast with 401
    assert lan.post("/api/v1/clipboard/text", content=b"x").status_code == 401

    # Streamed body without Content-Length exceeding MAX_MOBILE_REQUEST_BYTES returns 413
    monkeypatch.setattr(app_mod, "MAX_MOBILE_REQUEST_BYTES", 32)

    def _chunked_payload():
        yield b"a" * 24
        yield b"b" * 24

    stream_res = lan.post(
        "/api/v1/clipboard/text",
        content=_chunked_payload(),
        headers={
            "X-Device-Id": "d",
            "X-Timestamp": "1",
            "X-Nonce": "12345678",
            "X-Auth": "00",
        },
    )
    assert stream_res.status_code == 413


def test_pairing_challenge_and_upload_session_caps(tmp_path):
    state = _make_state(tmp_path)
    session = state.pairing.create_pairing_session()
    for _ in range(MAX_ACTIVE_CHALLENGES):
        state.pairing.issue_challenge(session.pair_id, "192.168.1.99")
    with pytest.raises(PairingError) as exc_info:
        state.pairing.issue_challenge(session.pair_id, "192.168.1.99")
    assert exc_info.value.status_code == 429
    assert exc_info.value.code == "RATE_LIMITED"

    settings = AppSettings(save_dir=str(tmp_path / "dl"), max_upload_mb=10)
    mgr = UploadManager()
    for idx in range(MAX_CONCURRENT_UPLOADS):
        mgr.init_upload("dev1", f"f{idx}.txt", 10, "text/plain", 1, settings)
    assert len(list((tmp_path / "dl").glob("*.clipbeam.part"))) == MAX_CONCURRENT_UPLOADS
    with pytest.raises(TransferPolicyError) as up_exc:
        mgr.init_upload("dev1", "overflow.txt", 10, "text/plain", 1, settings)
    assert up_exc.value.status_code == 429
    assert up_exc.value.code == "TOO_MANY_UPLOADS"
    assert len(list((tmp_path / "dl").glob("*.clipbeam.part"))) == MAX_CONCURRENT_UPLOADS


def test_loopback_and_unsafe_links_blocked_in_auto_and_manual_open(tmp_path, monkeypatch):
    unsafe_urls = [
        "http://127.0.0.1:47831/desktop",
        "http://localhost:8000",
        "http://[::1]/x",
        "http://[::ffff:127.0.0.1]/x",
        "http://0.0.0.0/",
        "http://169.254.169.254/latest",
        "http://foo.localhost/",
        "javascript:alert(1)",
    ]
    for bad in unsafe_urls:
        assert _is_safe_external_http_url(bad) is False, bad
    assert _is_safe_external_http_url("https://example.com/path") is True

    opened: list[str] = []
    monkeypatch.setattr(app_mod.webbrowser, "open", lambda u: opened.append(u) or True)

    state = _make_state(tmp_path)
    app = create_app(state)
    desktop = TestClient(app, client=("127.0.0.1", 50000), base_url="http://127.0.0.1:47831")
    lan = TestClient(app, client=("192.168.1.99", 50000), base_url="http://192.168.1.50:47831")

    assert (
        desktop.patch(
            "/api/desktop/settings",
            json={"auto_open_links": True},
            headers={"X-Desktop-Token": state.desktop_token},
        ).status_code
        == 200
    )
    dev = _pair_device(desktop, lan, state.desktop_token, "Phone")

    # Phone sends loopback URL with auto_open_links=True -> must NOT open, manual open returns 400 UNSAFE_URL
    res_bad = dev.post_encrypted_json(
        "/api/v1/clipboard/text",
        f"{dev.device_id}|clip_text",
        f"{dev.device_id}|clip_text_res",
        {"text": "http://127.0.0.1:47831/desktop"},
    )
    bad_item_id = res_bad["item"]["item_id"]
    assert opened == []
    manual_bad = desktop.post(
        f"/api/desktop/items/{bad_item_id}/open",
        headers={"X-Desktop-Token": state.desktop_token},
    )
    assert manual_bad.status_code == 400
    assert manual_bad.json()["detail"]["code"] == "UNSAFE_URL"
    assert opened == []

    # Safe external URL opens both automatically and manually
    res_ok = dev.post_encrypted_json(
        "/api/v1/clipboard/text",
        f"{dev.device_id}|clip_text",
        f"{dev.device_id}|clip_text_res",
        {"text": "https://example.com/path"},
    )
    assert opened == ["https://example.com/path"]
    manual_ok = desktop.post(
        f"/api/desktop/items/{res_ok['item']['item_id']}/open",
        headers={"X-Desktop-Token": state.desktop_token},
    )
    assert manual_ok.status_code == 200
    assert opened == ["https://example.com/path", "https://example.com/path"]


def test_pillow_max_image_pixels_capped():
    assert Image.MAX_IMAGE_PIXELS == 40_000_000
