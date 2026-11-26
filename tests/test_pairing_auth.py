"""Tests for QR/PIN pairing, rate limiting, DPAPI persistence, and HMAC request auth."""

from __future__ import annotations

import hashlib
import secrets
import time
from urllib.parse import urlparse

import pytest

from clipbeam.core.crypto_pair import (
    MAX_PIN_ATTEMPTS,
    PairingError,
    PairingManager,
    b64url_decode,
    hkdf_sha256,
    hmac_sha256,
)


def _client_complete_payload(pair_id: str, qr_secret: bytes, pin: str, server_nonce: bytes):
    client_nonce = secrets.token_bytes(32)
    pairing_key = hkdf_sha256(
        qr_secret,
        pair_id.encode("utf-8"),
        f"clipbeam-pair-v1:{pin}".encode("utf-8"),
        32,
    )
    client_proof = hmac_sha256(
        pairing_key,
        b"client:" + pair_id.encode("utf-8") + server_nonce + client_nonce,
    )
    return pairing_key, client_nonce, client_proof


def test_pairing_single_use_and_dpapi_persistence(tmp_path):
    mgr = PairingManager(tmp_path)
    session = mgr.create_pairing_session()
    url = mgr.build_qr_url("192.168.1.25", 47831, session)
    parsed = urlparse(url)
    assert parsed.fragment.startswith(f"p={session.pair_id}&k=")
    secret_b64 = parsed.fragment.split("&k=")[1]
    assert b64url_decode(secret_b64) == session.qr_secret

    cid, server_nonce = mgr.issue_challenge(session.pair_id, "192.168.1.50")
    pairing_key, client_nonce, client_proof = _client_complete_payload(
        session.pair_id, session.qr_secret, session.pin, server_nonce
    )
    device, server_proof = mgr.complete_pairing(
        pair_id=session.pair_id,
        challenge_id=cid,
        client_nonce=client_nonce,
        client_proof=client_proof,
        device_name="Pixel 9",
        client_ip="192.168.1.50",
        remember_allowed=True,
    )
    expected_server_proof = hmac_sha256(
        pairing_key,
        b"server:" + device.device_id.encode("utf-8") + server_nonce + client_nonce,
    )
    assert server_proof == expected_server_proof

    # Single-use: pair_id is burned
    with pytest.raises(PairingError) as exc_info:
        mgr.issue_challenge(session.pair_id, "192.168.1.50")
    assert exc_info.value.code == "PAIR_NOT_FOUND"

    # Reload from disk via DPAPI
    reloaded = PairingManager(tmp_path)
    restored = reloaded.get_device(device.device_id)
    assert restored is not None
    assert restored.session_key == device.session_key
    assert restored.name == "Pixel 9"


def test_five_wrong_pins_burn_pairing_session(tmp_path):
    mgr = PairingManager(tmp_path)
    session = mgr.create_pairing_session()
    wrong_pin = "000000" if session.pin != "000000" else "999999"

    for attempt in range(MAX_PIN_ATTEMPTS):
        mgr._ip_backoff_until.clear()
        cid, server_nonce = mgr.issue_challenge(session.pair_id, "192.168.1.80")
        _, client_nonce, client_proof = _client_complete_payload(
            session.pair_id, session.qr_secret, wrong_pin, server_nonce
        )
        with pytest.raises(PairingError) as exc_info:
            mgr.complete_pairing(
                session.pair_id,
                cid,
                client_nonce,
                client_proof,
                "Attacker",
                "192.168.1.80",
                True,
            )
        if attempt < MAX_PIN_ATTEMPTS - 1:
            assert exc_info.value.code == "INVALID_PIN"
        else:
            assert exc_info.value.code == "PIN_LOCKED"

    assert mgr.get_active_pairing() is None


def test_hmac_auth_replay_expiry_and_revocation(tmp_path):
    mgr = PairingManager(tmp_path)
    session = mgr.create_pairing_session()
    cid, server_nonce = mgr.issue_challenge(session.pair_id, "192.168.1.60")
    _, client_nonce, client_proof = _client_complete_payload(
        session.pair_id, session.qr_secret, session.pin, server_nonce
    )
    device, _ = mgr.complete_pairing(
        session.pair_id, cid, client_nonce, client_proof, "iPhone", "192.168.1.60", False
    )

    body = b'{"hello":"world"}'
    body_hash = hashlib.sha256(body).hexdigest()
    ts = str(int(time.time()))
    nonce = "nonce-12345678"
    canonical = f"POST\n/api/v1/clipboard/text\n{ts}\n{nonce}\n{body_hash}"
    sig = hmac_sha256(device.session_key, canonical.encode("utf-8")).hex()

    verified = mgr.verify_request_auth(
        device.device_id, "POST", "/api/v1/clipboard/text", ts, nonce, body_hash, sig, "192.168.1.60"
    )
    assert verified.device_id == device.device_id

    # Replay rejected
    with pytest.raises(PairingError) as replay_exc:
        mgr.verify_request_auth(
            device.device_id, "POST", "/api/v1/clipboard/text", ts, nonce, body_hash, sig
        )
    assert replay_exc.value.code == "AUTH_REPLAY"

    # Expired timestamp rejected
    old_ts = str(int(time.time()) - 120)
    old_sig = hmac_sha256(
        device.session_key,
        f"POST\n/api/v1/clipboard/text\n{old_ts}\nnonce-old12345\n{body_hash}".encode("utf-8"),
    ).hex()
    with pytest.raises(PairingError) as exp_exc:
        mgr.verify_request_auth(
            device.device_id, "POST", "/api/v1/clipboard/text", old_ts, "nonce-old12345", body_hash, old_sig
        )
    assert exp_exc.value.code == "AUTH_EXPIRED"

    # Non-persistent device dropped on purge
    mgr.purge_non_persistent()
    assert mgr.get_device(device.device_id) is None
