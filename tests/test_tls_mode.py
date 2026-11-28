"""Tests for ECDSA P-256 TLS certificate lifecycle, Cafe Mode HTTP blocking, and live HTTPS listener."""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import ssl
import urllib.request

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from clipbeam.core.clipboard_sync import MemoryClipboardAdapter
from clipbeam.core.network import find_available_port
from clipbeam.core.tls_cert import ensure_local_tls_cert
from clipbeam.desktop.app import TlsListenerController
from clipbeam.server.app import ClipBeamState, create_app


def test_tls_cert_generation_reuse_san_rotation_and_validity(tmp_path):
    info1 = ensure_local_tls_cert(tmp_path, lan_ips=["192.168.1.50"], mdns_host="my-pc.local")
    assert info1.created is True
    assert info1.cert_path.is_file()
    assert info1.key_path.is_file()
    assert len(info1.fingerprint_sha256.split(":")) == 32
    assert " · " in info1.short_fingerprint

    cert = x509.load_pem_x509_certificate(info1.cert_path.read_bytes())
    assert isinstance(cert.public_key(), ec.EllipticCurvePublicKey)
    assert cert.public_key().curve.name == "secp256r1"
    validity = cert.not_valid_after_utc - cert.not_valid_before_utc
    assert dt.timedelta(days=360) <= validity <= dt.timedelta(days=366)

    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert bc.ca is False
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.SERVER_AUTH in list(eku)
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "localhost" in san.get_values_for_type(x509.DNSName)
    assert "my-pc.local" in san.get_values_for_type(x509.DNSName)
    ips = set(san.get_values_for_type(x509.IPAddress))
    assert ipaddress.IPv4Address("127.0.0.1") in ips
    assert ipaddress.IPv4Address("192.168.1.50") in ips

    # Reusing identical SANs returns the same cert without rotating
    info2 = ensure_local_tls_cert(tmp_path, lan_ips=["192.168.1.50"], mdns_host="my-pc.local")
    assert info2.created is False
    assert info2.fingerprint_sha256 == info1.fingerprint_sha256

    # Adding a new LAN IP automatically regenerates cert with expanded SANs
    info3 = ensure_local_tls_cert(tmp_path, lan_ips=["192.168.1.50", "10.0.0.25"], mdns_host="my-pc.local")
    assert info3.created is True
    assert info3.fingerprint_sha256 != info1.fingerprint_sha256
    assert "10.0.0.25" in info3.sans

    # Explicit force rotation issues a brand-new key & fingerprint
    info4 = ensure_local_tls_cert(
        tmp_path,
        lan_ips=["192.168.1.50", "10.0.0.25"],
        mdns_host="my-pc.local",
        force_regenerate=True,
    )
    assert info4.created is True
    assert info4.fingerprint_sha256 != info3.fingerprint_sha256


def test_cafe_mode_blocks_lan_http_redirects_mobile_and_keeps_desktop_loopback(tmp_path):
    state = ClipBeamState(
        data_dir=tmp_path / "data",
        clipboard_adapter=MemoryClipboardAdapter(),
        port=47831,
        lan_ip="192.168.1.50",
        desktop_token="desk-tls-tok",
    )
    app = create_app(state)
    desktop = TestClient(app, client=("127.0.0.1", 50000), base_url="http://127.0.0.1:47831")
    lan_http = TestClient(app, client=("192.168.1.99", 50001), base_url="http://192.168.1.50:47831")
    lan_https = TestClient(app, client=("192.168.1.99", 50002), base_url="https://192.168.1.50:47832")

    # Enable Cafe / Public Wi-Fi HTTPS Mode
    patch_res = desktop.patch(
        "/api/desktop/settings",
        json={"https_mode": True},
        headers={"X-Desktop-Token": state.desktop_token},
    )
    assert patch_res.status_code == 200
    body = patch_res.json()
    assert body["tls"]["enabled"] is True
    assert body["tls"]["active"] is True
    assert body["qr"]["https"] is True
    assert body["qr"]["url"].startswith("https://192.168.1.50:47832/m#")
    assert body["qr"]["tls_fingerprint"]

    # Plain HTTP /m from LAN gets 307 redirect to https://<host>:47832/m without HSTS lock-in
    redir = lan_http.get("/m", follow_redirects=False)
    assert redir.status_code == 307
    assert redir.headers["location"] == "https://192.168.1.50:47832/m"
    assert "Strict-Transport-Security" not in redir.headers

    # Plain HTTP API requests from LAN are blocked with 426 HTTPS_REQUIRED
    for method, path in (("GET", "/api/v1/bootstrap"), ("POST", "/api/pair/challenge")):
        res = lan_http.request(method, path)
        assert res.status_code == 426
        assert res.json()["code"] == "HTTPS_REQUIRED"
        assert "Strict-Transport-Security" not in res.headers

    # Plain ws:// from LAN closes with 4426
    with pytest.raises(WebSocketDisconnect) as ws_exc:
        with lan_http.websocket_connect("/ws") as ws:
            ws.receive_text()
    assert ws_exc.value.code == 4426

    # HTTPS scheme passes middleware guard cleanly (hits route logic)
    assert lan_https.get("/m").status_code == 200
    assert lan_https.get("/api/v1/bootstrap").status_code == 401

    # Desktop loopback HTTP stays fully operational without cert prompts
    desk_state = desktop.get("/api/desktop/state", headers={"X-Desktop-Token": state.desktop_token})
    assert desk_state.status_code == 200
    assert desk_state.json()["tls"]["active"] is True

    # Manual certificate rotation updates fingerprint and QR
    old_fp = body["tls"]["fingerprint"]
    regen = desktop.post("/api/desktop/tls/regenerate", headers={"X-Desktop-Token": state.desktop_token})
    assert regen.status_code == 200
    assert regen.json()["tls"]["fingerprint"] != old_fp

    # Disabling HTTPS mode cleanly restores plain HTTP LAN access
    off_res = desktop.patch(
        "/api/desktop/settings",
        json={"https_mode": False},
        headers={"X-Desktop-Token": state.desktop_token},
    )
    assert off_res.status_code == 200
    assert off_res.json()["tls"]["active"] is False
    assert lan_http.get("/m").status_code == 200


def test_live_https_uvicorn_listener_serves_tls_and_stops_cleanly(tmp_path):
    state = ClipBeamState(
        data_dir=tmp_path / "data",
        clipboard_adapter=MemoryClipboardAdapter(),
        port=47831,
        lan_ip="127.0.0.1",
        desktop_token="desk-live-tls",
    )
    cert_info = state.ensure_tls_certificate()
    app = create_app(state)
    tls_port = find_available_port(0)

    ctrl = TlsListenerController()
    actual_port = ctrl.start(app, tls_port, cert_info)
    try:
        state.set_https_runtime(True, actual_port, cert_info)
        ctx = ssl.create_default_context(cafile=str(cert_info.cert_path))
        req = urllib.request.Request(f"https://127.0.0.1:{actual_port}/manifest.webmanifest")
        with urllib.request.urlopen(req, context=ctx, timeout=4.0) as resp:
            assert resp.status == 200
            manifest = json.loads(resp.read().decode("utf-8"))
            assert manifest["name"] == "ClipBeam"
    finally:
        ctrl.stop()
        state.shutdown_cleanup()
    assert ctrl.running is False
