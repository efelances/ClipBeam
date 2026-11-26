"""End-to-end encrypted API and WebSocket flow tests for ClipBeam."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
import zipfile
from io import BytesIO
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from clipbeam.core.clipboard_sync import MemoryClipboardAdapter, OSClipboardPayload
from clipbeam.core.crypto_pair import (
    DIR_PC_TO_PHONE,
    DIR_PHONE_TO_PC,
    aead_decrypt,
    aead_encrypt,
    b64url_decode,
    b64url_encode,
    hkdf_sha256,
    hmac_sha256,
)
from clipbeam.core.file_transfer import CHUNK_SIZE
from clipbeam.server.app import ClipBeamState, create_app


class MobileClientHelper:
    """Simulates an authenticated mobile browser communicating with ClipBeam."""

    def __init__(self, client: TestClient, device_id: str, session_key: bytes) -> None:
        self.client = client
        self.device_id = device_id
        self.session_key = session_key
        self.counter = 0

    def _next_ctr(self) -> int:
        self.counter += 1
        return self.counter

    def _headers(self, method: str, path: str, body: bytes = b"") -> dict[str, str]:
        ts = str(int(time.time()))
        nonce = secrets.token_hex(12)
        body_hash = hashlib.sha256(body).hexdigest()
        canonical = f"{method.upper()}\n{path}\n{ts}\n{nonce}\n{body_hash}"
        sig = hmac_sha256(self.session_key, canonical.encode("utf-8")).hex()
        return {
            "X-Device-Id": self.device_id,
            "X-Timestamp": ts,
            "X-Nonce": nonce,
            "X-Auth": sig,
        }

    def get_encrypted_json(self, path: str, aad_label: str) -> dict:
        resp = self.client.get(path, headers=self._headers("GET", path))
        assert resp.status_code == 200, resp.text
        pt, _ = aead_decrypt(self.session_key, resp.content, DIR_PC_TO_PHONE, aad_label.encode("utf-8"))
        return json.loads(pt.decode("utf-8"))

    def post_encrypted_json(self, path: str, req_aad: str, res_aad: str, payload: dict) -> dict:
        body = aead_encrypt(
            self.session_key,
            DIR_PHONE_TO_PC,
            self._next_ctr(),
            json.dumps(payload).encode("utf-8"),
            req_aad.encode("utf-8"),
        )
        resp = self.client.post(path, content=body, headers=self._headers("POST", path, body))
        assert resp.status_code == 200, resp.text
        pt, _ = aead_decrypt(self.session_key, resp.content, DIR_PC_TO_PHONE, res_aad.encode("utf-8"))
        return json.loads(pt.decode("utf-8"))

    def ws_auth_frame(self) -> dict:
        ts = str(int(time.time()))
        nonce = secrets.token_hex(12)
        sig = hmac_sha256(self.session_key, f"WS\n/ws\n{ts}\n{nonce}\n".encode("utf-8")).hex()
        return {
            "type": "auth",
            "device_id": self.device_id,
            "timestamp": ts,
            "nonce": nonce,
            "auth": sig,
        }


def _pair_device(desktop_client: TestClient, mobile_client: TestClient, desktop_token: str, name: str) -> MobileClientHelper:
    qr_res = desktop_client.post("/api/desktop/pairing/new", headers={"X-Desktop-Token": desktop_token})
    assert qr_res.status_code == 200
    qr = qr_res.json()["qr"]
    pair_id = qr["pair_id"]
    pin = qr["pin"]
    qr_secret = b64url_decode(qr["url"].split("&k=")[1])

    ch_res = mobile_client.post("/api/pair/challenge", json={"pair_id": pair_id})
    assert ch_res.status_code == 200
    challenge_id = ch_res.json()["challenge_id"]
    server_nonce = b64url_decode(ch_res.json()["server_nonce"])

    client_nonce = secrets.token_bytes(32)
    pairing_key = hkdf_sha256(qr_secret, pair_id.encode("utf-8"), f"clipbeam-pair-v1:{pin}".encode("utf-8"), 32)
    client_proof = hmac_sha256(pairing_key, b"client:" + pair_id.encode("utf-8") + server_nonce + client_nonce)

    comp_res = mobile_client.post(
        "/api/pair/complete",
        json={
            "pair_id": pair_id,
            "challenge_id": challenge_id,
            "client_nonce": b64url_encode(client_nonce),
            "client_proof": b64url_encode(client_proof),
            "device_name": name,
        },
    )
    assert comp_res.status_code == 200
    data = comp_res.json()
    device_id = data["device_id"]
    session_key = hkdf_sha256(
        pairing_key,
        server_nonce + client_nonce,
        f"clipbeam-session-v1:{device_id}".encode("utf-8"),
        32,
    )
    expected_srv = hmac_sha256(pairing_key, b"server:" + device_id.encode("utf-8") + server_nonce + client_nonce)
    assert b64url_decode(data["server_proof"]) == expected_srv
    return MobileClientHelper(mobile_client, device_id, session_key)


def test_e2e_pairing_clipboard_upload_download_isolation_and_revoke(tmp_path):
    adapter = MemoryClipboardAdapter()
    state = ClipBeamState(
        data_dir=tmp_path / "data",
        clipboard_adapter=adapter,
        port=47831,
        lan_ip="192.168.1.50",
        desktop_token="desk-secret",
    )
    save_dir = tmp_path / "downloads"
    app = create_app(state)
    desktop = TestClient(app, client=("127.0.0.1", 50000), base_url="http://127.0.0.1:47831")
    lan_a = TestClient(app, client=("192.168.1.101", 50001), base_url="http://192.168.1.50:47831")
    lan_b = TestClient(app, client=("192.168.1.102", 50002), base_url="http://192.168.1.50:47831")

    # Update save_dir via desktop settings
    patch = desktop.patch(
        "/api/desktop/settings",
        json={"save_dir": str(save_dir)},
        headers={"X-Desktop-Token": state.desktop_token},
    )
    assert patch.status_code == 200

    dev_a = _pair_device(desktop, lan_a, state.desktop_token, "iPhone")
    dev_b = _pair_device(desktop, lan_b, state.desktop_token, "Android")

    # PC clipboard update reaches encrypted WS on Device A
    with lan_a.websocket_connect("/ws") as ws:
        ws.send_json(dev_a.ws_auth_frame())
        hello_blob = ws.receive_bytes()
        hello_pt, _ = aead_decrypt(dev_a.session_key, hello_blob, DIR_PC_TO_PHONE, f"{dev_a.device_id}|ws".encode())
        assert json.loads(hello_pt)["type"] == "hello"

        state.clipboard.handle_os_clipboard_event(OSClipboardPayload(kind="text", text="PC copy text"))
        evt_blob = ws.receive_bytes()
        evt_pt, _ = aead_decrypt(dev_a.session_key, evt_blob, DIR_PC_TO_PHONE, f"{dev_a.device_id}|ws".encode())
        evt = json.loads(evt_pt)
        assert evt["type"] == "item_added"
        assert evt["item"]["text"] == "PC copy text"

    # Device A sends encrypted text -> written to PC clipboard
    sent = dev_a.post_encrypted_json(
        "/api/v1/clipboard/text",
        f"{dev_a.device_id}|clip_text",
        f"{dev_a.device_id}|clip_text_res",
        {"text": "from iPhone"},
    )
    assert sent["item"]["copied_to_pc"] is True
    assert adapter.written_texts[-1] == "from iPhone"

    # Device A uploads a 2-chunk file
    file_bytes = os.urandom(CHUNK_SIZE + 256)
    file_sha = hashlib.sha256(file_bytes).hexdigest()
    init_res = dev_a.post_encrypted_json(
        "/api/v1/uploads/init",
        f"{dev_a.device_id}|upload_init",
        f"{dev_a.device_id}|upload_init_res",
        {"filename": "IMG_001.jpg", "size": len(file_bytes), "mime": "image/jpeg", "total_chunks": 2},
    )
    uid = init_res["upload_id"]
    for idx in range(2):
        part = file_bytes[idx * CHUNK_SIZE : (idx + 1) * CHUNK_SIZE]
        enc_chunk = aead_encrypt(
            dev_a.session_key,
            DIR_PHONE_TO_PC,
            dev_a._next_ctr(),
            part,
            f"{dev_a.device_id}|upload_chunk|{uid}|{idx}".encode("utf-8"),
        )
        c_path = f"/api/v1/uploads/{uid}/chunk/{idx}"
        c_res = lan_a.post(c_path, content=enc_chunk, headers=dev_a._headers("POST", c_path, enc_chunk))
        assert c_res.status_code == 200

    fin_res = dev_a.post_encrypted_json(
        f"/api/v1/uploads/{uid}/finalize",
        f"{dev_a.device_id}|upload_fin|{uid}",
        f"{dev_a.device_id}|upload_fin_res",
        {"sha256": file_sha},
    )
    assert fin_res["item"]["filename"] == "IMG_001.jpg"
    assert (save_dir / "IMG_001.jpg").read_bytes() == file_bytes

    # Hub-and-spoke check: Device B only sees PC item, NOT Device A's text or file
    boot_b = dev_b.get_encrypted_json("/api/v1/bootstrap", f"{dev_b.device_id}|bootstrap")
    b_texts = [it.get("text") for it in boot_b["items"]]
    b_files = [it.get("filename") for it in boot_b["items"]]
    assert "PC copy text" in b_texts
    assert "from iPhone" not in b_texts
    assert "IMG_001.jpg" not in b_files

    # PC stages a file for download -> Device A fetches meta & encrypted chunks
    pc_src = tmp_path / "notes.txt"
    pc_src.write_bytes(b"Hello from PC!")
    stage_res = desktop.post(
        "/api/desktop/files/stage",
        json={"paths": [str(pc_src)]},
        headers={"X-Desktop-Token": state.desktop_token},
    )
    assert stage_res.status_code == 200
    fid = stage_res.json()["items"][0]["file_id"]
    meta = dev_a.get_encrypted_json(f"/api/v1/files/{fid}/meta", f"{dev_a.device_id}|file_meta|{fid}")
    assert meta["filename"] == "notes.txt"
    chunk_path = f"/api/v1/files/{fid}/chunk/0"
    chunk_resp = lan_a.get(chunk_path, headers=dev_a._headers("GET", chunk_path))
    assert chunk_resp.status_code == 200
    chunk_pt, _ = aead_decrypt(
        dev_a.session_key, chunk_resp.content, DIR_PC_TO_PHONE, f"{dev_a.device_id}|file_chunk|{fid}|0".encode()
    )
    assert chunk_pt == b"Hello from PC!"

    # Pause mode prevents Phone->PC clipboard overwrite
    desktop.post("/api/desktop/pause", json={"paused": True}, headers={"X-Desktop-Token": state.desktop_token})
    paused_sent = dev_a.post_encrypted_json(
        "/api/v1/clipboard/text",
        f"{dev_a.device_id}|clip_text",
        f"{dev_a.device_id}|clip_text_res",
        {"text": "while paused"},
    )
    assert paused_sent["item"]["copied_to_pc"] is False
    assert adapter.written_texts[-1] == "from iPhone"

    # Unpause and send inline signature PNG -> auto-copied to PC clipboard
    desktop.post("/api/desktop/pause", json={"paused": False}, headers={"X-Desktop-Token": state.desktop_token})
    sig_buf = BytesIO()
    Image.new("RGBA", (60, 30), (0, 0, 0, 0)).save(sig_buf, format="PNG")
    sig_res = dev_a.post_encrypted_json(
        "/api/v1/clipboard/image",
        f"{dev_a.device_id}|clip_image",
        f"{dev_a.device_id}|clip_image_res",
        {"filename": "signature.png", "png_b64": base64.b64encode(sig_buf.getvalue()).decode("ascii")},
    )
    assert sig_res["item"]["copied_to_pc"] is True
    assert adapter.written_images == [sig_buf.getvalue()]

    # Secret Guard hides API key from phone until desktop releases it
    secret_item = state.clipboard.handle_os_clipboard_event(
        OSClipboardPayload(kind="text", text="sk-proj-abcdefghijklmnopqrstuvwxyz123456")
    )
    assert secret_item is not None and secret_item.blocked_secret_type == "api_key"
    boot_b2 = dev_b.get_encrypted_json("/api/v1/bootstrap", f"{dev_b.device_id}|bootstrap")
    assert all(it.get("item_id") != secret_item.item_id for it in boot_b2["items"])
    rel = desktop.post(
        f"/api/desktop/items/{secret_item.item_id}/release",
        headers={"X-Desktop-Token": state.desktop_token},
    )
    assert rel.status_code == 200
    boot_b3 = dev_b.get_encrypted_json("/api/v1/bootstrap", f"{dev_b.device_id}|bootstrap")
    assert any(it.get("item_id") == secret_item.item_id for it in boot_b3["items"])

    # Panic wipe clears all items
    pw = desktop.post("/api/desktop/panic-wipe", headers={"X-Desktop-Token": state.desktop_token})
    assert pw.status_code == 200
    assert state.clipboard.history.list_for_desktop() == []

    # Revoke Device A -> subsequent requests fail with 401
    rev = desktop.post(
        f"/api/desktop/devices/{dev_a.device_id}/revoke",
        headers={"X-Desktop-Token": state.desktop_token},
    )
    assert rev.status_code == 200
    assert lan_a.get("/api/v1/bootstrap", headers=dev_a._headers("GET", "/api/v1/bootstrap")).status_code == 401


def test_v1_zip_bundle_snip_and_tray_notifications(tmp_path):
    tray_events: list[tuple[str, str]] = []
    snip_calls: list[bool] = []
    adapter = MemoryClipboardAdapter()
    state = ClipBeamState(
        data_dir=tmp_path / "data",
        clipboard_adapter=adapter,
        port=47831,
        lan_ip="192.168.1.50",
        desktop_token="desk-v1",
        on_tray_notify=lambda title, msg: tray_events.append((title, msg)),
        on_region_snip=lambda: (snip_calls.append(True) or True),
    )
    save_dir = tmp_path / "downloads"
    app = create_app(state)
    desktop = TestClient(app, client=("127.0.0.1", 50000), base_url="http://127.0.0.1:47831")
    lan = TestClient(app, client=("192.168.1.105", 50005), base_url="http://192.168.1.50:47831")

    assert (
        desktop.patch(
            "/api/desktop/settings",
            json={"save_dir": str(save_dir), "language": "en"},
            headers={"X-Desktop-Token": state.desktop_token},
        ).status_code
        == 200
    )
    dev = _pair_device(desktop, lan, state.desktop_token, "PixelPhone")

    # Upload file from phone -> triggers privacy-safe tray notification with filename
    payload = b"hello-v1-photo"
    sha = hashlib.sha256(payload).hexdigest()
    init_res = dev.post_encrypted_json(
        "/api/v1/uploads/init",
        f"{dev.device_id}|upload_init",
        f"{dev.device_id}|upload_init_res",
        {"filename": "receipt.txt", "size": len(payload), "mime": "text/plain", "total_chunks": 1},
    )
    uid = init_res["upload_id"]
    enc_chunk = aead_encrypt(
        dev.session_key,
        DIR_PHONE_TO_PC,
        dev._next_ctr(),
        payload,
        f"{dev.device_id}|upload_chunk|{uid}|0".encode("utf-8"),
    )
    c_path = f"/api/v1/uploads/{uid}/chunk/0"
    assert lan.post(c_path, content=enc_chunk, headers=dev._headers("POST", c_path, enc_chunk)).status_code == 200
    dev.post_encrypted_json(
        f"/api/v1/uploads/{uid}/finalize",
        f"{dev.device_id}|upload_fin|{uid}",
        f"{dev.device_id}|upload_fin_res",
        {"sha256": sha},
    )
    assert len(tray_events) == 1
    assert "PixelPhone" in tray_events[0][0]
    assert "receipt.txt" in tray_events[0][1]
    assert "hello-v1-photo" not in tray_events[0][1]

    # Disable tray_notifications -> sending image does NOT trigger tray notification
    assert (
        desktop.patch(
            "/api/desktop/settings",
            json={"tray_notifications": False},
            headers={"X-Desktop-Token": state.desktop_token},
        ).status_code
        == 200
    )
    sig_buf = BytesIO()
    Image.new("RGBA", (20, 20), (0, 0, 0, 0)).save(sig_buf, format="PNG")
    dev.post_encrypted_json(
        "/api/v1/clipboard/image",
        f"{dev.device_id}|clip_image",
        f"{dev.device_id}|clip_image_res",
        {"filename": "sig.png", "png_b64": base64.b64encode(sig_buf.getvalue()).decode("ascii")},
    )
    assert len(tray_events) == 1

    # Region snip endpoint requires desktop auth and invokes on_region_snip
    assert lan.post("/api/desktop/snip", headers={"X-Desktop-Token": state.desktop_token}).status_code == 403
    snip_res = desktop.post("/api/desktop/snip", headers={"X-Desktop-Token": state.desktop_token})
    assert snip_res.status_code == 200
    assert snip_res.json() == {"ok": True, "paused": False}
    assert snip_calls == [True]

    # Stage folder & multiple files -> bundled as 1-tap encrypted .zip for mobile download
    folder = tmp_path / "docs_folder"
    folder.mkdir()
    (folder / "a.txt").write_text("alpha", encoding="utf-8")
    (folder / "b.txt").write_text("beta", encoding="utf-8")
    stage_dir_res = desktop.post(
        "/api/desktop/files/stage",
        json={"paths": [str(folder)]},
        headers={"X-Desktop-Token": state.desktop_token},
    )
    assert stage_dir_res.status_code == 200
    staged_item = stage_dir_res.json()["items"][0]
    assert staged_item["filename"] == "docs_folder.zip"
    fid = staged_item["file_id"]

    meta = dev.get_encrypted_json(f"/api/v1/files/{fid}/meta", f"{dev.device_id}|file_meta|{fid}")
    assert meta["filename"] == "docs_folder.zip"
    assert meta["total_chunks"] == 1
    chunk_path = f"/api/v1/files/{fid}/chunk/0"
    chunk_resp = lan.get(chunk_path, headers=dev._headers("GET", chunk_path))
    assert chunk_resp.status_code == 200
    zip_bytes, _ = aead_decrypt(
        dev.session_key, chunk_resp.content, DIR_PC_TO_PHONE, f"{dev.device_id}|file_chunk|{fid}|0".encode()
    )
    with zipfile.ZipFile(BytesIO(zip_bytes), "r") as zf:
        assert sorted(zf.namelist()) == ["docs_folder/a.txt", "docs_folder/b.txt"]
        assert zf.read("docs_folder/a.txt") == b"alpha"

    # Multi-file staging when auto_zip_multi_files=True produces a single bundle
    f_one = tmp_path / "one.txt"
    f_two = tmp_path / "two.txt"
    f_one.write_text("1", encoding="utf-8")
    f_two.write_text("2", encoding="utf-8")
    multi_res = desktop.post(
        "/api/desktop/files/stage",
        json={"paths": [str(f_one), str(f_two)]},
        headers={"X-Desktop-Token": state.desktop_token},
    )
    assert multi_res.status_code == 200
    assert len(multi_res.json()["items"]) == 1
    assert multi_res.json()["items"][0]["filename"] == "clipbeam_bundle_2files.zip"

    # Verify GitHub Actions CI & Release workflows exist
    repo_root = Path(__file__).resolve().parents[1]
    ci_yml = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    rel_yml = (repo_root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "pytest -v" in ci_yml
    assert "scripts/build_windows.py --build-only" in rel_yml
    assert "ClipBeam-Windows-x64.zip" in rel_yml
    assert "SHA256SUMS.txt" in rel_yml
