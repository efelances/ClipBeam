"""QR pairing tokens, challenge-response auth, DPAPI key storage, and AEAD helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DIR_PC_TO_PHONE = 0x01
DIR_PHONE_TO_PC = 0x02

PAIRING_TTL_SECONDS = 180
MAX_PIN_ATTEMPTS = 5
MAX_ACTIVE_CHALLENGES = 32
AUTH_TIMESTAMP_WINDOW = 60
NONCE_CACHE_TTL = 120


class CryptoError(Exception):
    """Raised when AEAD encryption/decryption or DPAPI unprotection fails."""


class PairingError(Exception):
    """Structured pairing or request authentication error."""

    def __init__(self, code: str, status_code: int, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code
        self.status_code = status_code


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    """Decode unpadded URL-safe base64 string."""
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """Derive key material using RFC 5869 HKDF-SHA256."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Compute HMAC-SHA256 digest."""
    return hmac.new(key, data, hashlib.sha256).digest()


def aead_encrypt(
    key: bytes,
    direction: int,
    counter: int,
    plaintext: bytes,
    aad: bytes,
    rand3: bytes | None = None,
) -> bytes:
    """Encrypt plaintext with ChaCha20-Poly1305 and prepend 12-byte structured nonce."""
    if len(key) != 32:
        raise CryptoError("Key must be 32 bytes")
    if direction not in (DIR_PC_TO_PHONE, DIR_PHONE_TO_PC):
        raise CryptoError("Invalid direction byte")
    if counter < 0 or counter >= (1 << 64):
        raise CryptoError("Counter out of range")
    r3 = os.urandom(3) if rand3 is None else rand3
    if len(r3) != 3:
        raise CryptoError("rand3 must be 3 bytes")
    nonce = bytes([direction]) + r3 + counter.to_bytes(8, "big")
    ct = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    return nonce + ct


def aead_decrypt(
    key: bytes,
    blob: bytes,
    expected_direction: int,
    aad: bytes,
) -> tuple[bytes, int]:
    """Verify direction, decrypt ChaCha20-Poly1305 blob, and return (plaintext, counter)."""
    if len(key) != 32:
        raise CryptoError("Key must be 32 bytes")
    if len(blob) < 12 + 16:
        raise CryptoError("Ciphertext blob too short")
    nonce = blob[:12]
    direction = nonce[0]
    if direction != expected_direction:
        raise CryptoError("Unexpected packet direction")
    counter = int.from_bytes(nonce[4:12], "big")
    try:
        plaintext = ChaCha20Poly1305(key).decrypt(nonce, blob[12:], aad)
    except InvalidTag as exc:
        raise CryptoError("Invalid authentication tag") from exc
    return plaintext, counter


def dpapi_protect(data: bytes) -> str:
    """Encrypt sensitive bytes using Windows DPAPI for the current user."""
    if sys.platform == "win32":
        import win32crypt  # type: ignore[import-untyped]

        protected = win32crypt.CryptProtectData(data, "ClipBeam", None, None, None, 0)
        return base64.b64encode(protected).decode("ascii")
    return base64.b64encode(data).decode("ascii")


def dpapi_unprotect(encoded: str) -> bytes:
    """Decrypt DPAPI-protected base64 payload for the current user."""
    raw = base64.b64decode(encoded.encode("ascii"))
    if sys.platform == "win32":
        import win32crypt  # type: ignore[import-untyped]

        _, plaintext = win32crypt.CryptUnprotectData(raw, None, None, None, 0)
        return bytes(plaintext)
    return raw


@dataclass
class PairingSession:
    """Active single-use QR + 6-digit PIN pairing ticket."""

    pair_id: str
    qr_secret: bytes
    pin: str
    created_at: float
    expires_at: float
    failed_attempts: int = 0
    challenges: dict[str, tuple[bytes, float]] = field(default_factory=dict)


@dataclass
class TrustedDevice:
    """Paired mobile device with derived 32-byte session key."""

    device_id: str
    name: str
    session_key: bytes
    paired_at: float
    last_seen: float
    persistent: bool
    last_ip: str = ""


class PairingManager:
    """Manages QR/PIN pairing sessions, HMAC auth checks, and DPAPI device storage."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        self.devices_path = self.data_dir / "devices.json"
        self._lock = threading.RLock()
        self._pairing: PairingSession | None = None
        self._devices: dict[str, TrustedDevice] = {}
        self._seen_nonces: dict[str, float] = {}
        self._ip_backoff_until: dict[str, float] = {}
        self._load_devices()

    def _load_devices(self) -> None:
        if not self.devices_path.exists():
            return
        try:
            items = json.loads(self.devices_path.read_text(encoding="utf-8"))
        except Exception:
            return
        if not isinstance(items, list):
            return
        for item in items:
            try:
                device_id = str(item["device_id"])
                key = dpapi_unprotect(str(item["protected_key"]))
                if len(key) != 32:
                    continue
                self._devices[device_id] = TrustedDevice(
                    device_id=device_id,
                    name=str(item.get("name") or "Phone"),
                    session_key=key,
                    paired_at=float(item.get("paired_at", 0.0)),
                    last_seen=float(item.get("last_seen", 0.0)),
                    persistent=True,
                    last_ip=str(item.get("last_ip", "")),
                )
            except Exception:
                continue

    def _save_devices(self) -> None:
        persistent_records = [
            {
                "device_id": d.device_id,
                "name": d.name,
                "protected_key": dpapi_protect(d.session_key),
                "paired_at": d.paired_at,
                "last_seen": d.last_seen,
                "last_ip": d.last_ip,
            }
            for d in self._devices.values()
            if d.persistent
        ]
        if not persistent_records and not self.devices_path.exists():
            return
        self.data_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.devices_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(persistent_records, indent=2), encoding="utf-8")
        os.replace(tmp, self.devices_path)

    def create_pairing_session(self) -> PairingSession:
        """Create a fresh single-use pairing session valid for PAIRING_TTL_SECONDS."""
        now = time.time()
        session = PairingSession(
            pair_id=secrets.token_hex(16),
            qr_secret=secrets.token_bytes(32),
            pin=f"{secrets.randbelow(1_000_000):06d}",
            created_at=now,
            expires_at=now + PAIRING_TTL_SECONDS,
        )
        with self._lock:
            self._pairing = session
        return session

    def get_active_pairing(self) -> PairingSession | None:
        """Return active unexpired pairing session, clearing expired ones."""
        with self._lock:
            if self._pairing and time.time() > self._pairing.expires_at:
                self._pairing = None
            return self._pairing

    def build_qr_url(
        self,
        lan_ip: str,
        port: int,
        session: PairingSession,
        scheme: str = "http",
    ) -> str:
        """Build pairing URL where qr_secret stays in the URL fragment (#)."""
        proto = "https" if scheme == "https" else "http"
        return f"{proto}://{lan_ip}:{port}/m#p={session.pair_id}&k={b64url_encode(session.qr_secret)}"

    def issue_challenge(self, pair_id: str, client_ip: str) -> tuple[str, bytes]:
        """Issue a single-use 32-byte server challenge nonce for pair_id."""
        now = time.time()
        with self._lock:
            backoff_until = self._ip_backoff_until.get(client_ip, 0.0)
            if now < backoff_until:
                raise PairingError("RATE_LIMITED", 429, "Too many attempts; wait a moment.")
            session = self._pairing
            if session is None or session.pair_id != pair_id:
                raise PairingError("PAIR_NOT_FOUND", 404, "Pairing session not found.")
            if now > session.expires_at:
                self._pairing = None
                raise PairingError("PAIR_EXPIRED", 410, "Pairing code expired.")

            # Prune old unused challenges
            session.challenges = {
                cid: val for cid, val in session.challenges.items() if now - val[1] < 90.0
            }
            if len(session.challenges) >= MAX_ACTIVE_CHALLENGES:
                raise PairingError(
                    "RATE_LIMITED",
                    429,
                    "Too many active pairing challenges; wait a moment.",
                )
            challenge_id = secrets.token_hex(12)
            server_nonce = secrets.token_bytes(32)
            session.challenges[challenge_id] = (server_nonce, now)
            return challenge_id, server_nonce

    def complete_pairing(
        self,
        pair_id: str,
        challenge_id: str,
        client_nonce: bytes,
        client_proof: bytes,
        device_name: str,
        client_ip: str,
        remember_allowed: bool,
    ) -> tuple[TrustedDevice, bytes]:
        """Verify PIN proof, burn pairing session, and return (TrustedDevice, server_proof)."""
        if len(client_nonce) != 32 or len(client_proof) != 32:
            raise PairingError("CHALLENGE_INVALID", 400, "Invalid nonce or proof length.")
        now = time.time()
        with self._lock:
            backoff_until = self._ip_backoff_until.get(client_ip, 0.0)
            if now < backoff_until:
                raise PairingError("RATE_LIMITED", 429, "Too many attempts; wait a moment.")
            session = self._pairing
            if session is None or session.pair_id != pair_id:
                raise PairingError("PAIR_NOT_FOUND", 404, "Pairing session not found.")
            if now > session.expires_at:
                self._pairing = None
                raise PairingError("PAIR_EXPIRED", 410, "Pairing code expired.")
            challenge_entry = session.challenges.pop(challenge_id, None)
            if challenge_entry is None or now - challenge_entry[1] > 90.0:
                raise PairingError("CHALLENGE_INVALID", 400, "Challenge expired or invalid.")

            server_nonce = challenge_entry[0]
            pairing_key = hkdf_sha256(
                session.qr_secret,
                pair_id.encode("utf-8"),
                f"clipbeam-pair-v1:{session.pin}".encode("utf-8"),
                32,
            )
            expected_client_proof = hmac_sha256(
                pairing_key,
                b"client:" + pair_id.encode("utf-8") + server_nonce + client_nonce,
            )
            if not hmac.compare_digest(expected_client_proof, client_proof):
                session.failed_attempts += 1
                if session.failed_attempts >= 2:
                    self._ip_backoff_until[client_ip] = now + min(2 ** (session.failed_attempts - 1), 8)
                if session.failed_attempts >= MAX_PIN_ATTEMPTS:
                    self._pairing = None
                    raise PairingError("PIN_LOCKED", 429, "Too many failed PIN attempts; generate a new code.")
                raise PairingError("INVALID_PIN", 401, "Incorrect PIN.")

            # Success: burn pairing ticket immediately so it cannot be reused
            self._pairing = None
            self._ip_backoff_until.pop(client_ip, None)

            device_id = secrets.token_hex(16)
            session_key = hkdf_sha256(
                pairing_key,
                server_nonce + client_nonce,
                f"clipbeam-session-v1:{device_id}".encode("utf-8"),
                32,
            )
            server_proof = hmac_sha256(
                pairing_key,
                b"server:" + device_id.encode("utf-8") + server_nonce + client_nonce,
            )
            clean_name = "".join(ch for ch in (device_name or "Phone") if ch.isprintable()).strip()[:40] or "Phone"
            device = TrustedDevice(
                device_id=device_id,
                name=clean_name,
                session_key=session_key,
                paired_at=now,
                last_seen=now,
                persistent=remember_allowed,
                last_ip=client_ip,
            )
            self._devices[device_id] = device
            if remember_allowed:
                self._save_devices()
            return device, server_proof

    def _check_replay_and_hmac(
        self,
        device_id: str,
        canonical: str,
        timestamp: str,
        nonce: str,
        auth_hex: str,
        client_ip: str = "",
    ) -> TrustedDevice:
        if not device_id or not timestamp or not nonce or not auth_hex:
            raise PairingError("AUTH_REQUIRED", 401, "Authentication headers required.")
        try:
            ts = int(timestamp)
        except ValueError as exc:
            raise PairingError("AUTH_INVALID", 401, "Invalid timestamp.") from exc

        now = time.time()
        if abs(now - ts) > AUTH_TIMESTAMP_WINDOW:
            raise PairingError("AUTH_EXPIRED", 401, "Request timestamp expired.")
        if len(nonce) < 8 or len(nonce) > 128:
            raise PairingError("AUTH_INVALID", 401, "Invalid nonce.")

        with self._lock:
            device = self._devices.get(device_id)
            if device is None:
                raise PairingError("AUTH_INVALID", 401, "Unknown or revoked device.")

            # Prune expired nonces
            cutoff = now - NONCE_CACHE_TTL
            if len(self._seen_nonces) > 4096:
                self._seen_nonces = {k: v for k, v in self._seen_nonces.items() if v >= cutoff}
            replay_key = f"{device_id}:{nonce}"
            if replay_key in self._seen_nonces and self._seen_nonces[replay_key] >= cutoff:
                raise PairingError("AUTH_REPLAY", 401, "Replayed request nonce.")

            expected = hmac_sha256(device.session_key, canonical.encode("utf-8")).hex()
            if not hmac.compare_digest(expected, auth_hex.lower()):
                raise PairingError("AUTH_INVALID", 401, "Invalid HMAC signature.")

            self._seen_nonces[replay_key] = now
            device.last_seen = now
            if client_ip:
                device.last_ip = client_ip
            return device

    def verify_request_auth(
        self,
        device_id: str,
        method: str,
        path: str,
        timestamp: str,
        nonce: str,
        body_sha256_hex: str,
        auth_hex: str,
        client_ip: str = "",
    ) -> TrustedDevice:
        """Verify signed HTTP request headers from a paired device."""
        canonical = f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{body_sha256_hex.lower()}"
        return self._check_replay_and_hmac(device_id, canonical, timestamp, nonce, auth_hex, client_ip)

    def verify_ws_auth(
        self,
        device_id: str,
        timestamp: str,
        nonce: str,
        auth_hex: str,
        client_ip: str = "",
    ) -> TrustedDevice:
        """Verify signed WebSocket first-frame handshake from a paired device."""
        canonical = f"WS\n/ws\n{timestamp}\n{nonce}\n"
        return self._check_replay_and_hmac(device_id, canonical, timestamp, nonce, auth_hex, client_ip)

    def get_device(self, device_id: str) -> TrustedDevice | None:
        with self._lock:
            return self._devices.get(device_id)

    def revoke_device(self, device_id: str) -> bool:
        with self._lock:
            removed = self._devices.pop(device_id, None)
            if removed is not None:
                self._save_devices()
                return True
            return False

    def revoke_all(self) -> int:
        with self._lock:
            count = len(self._devices)
            self._devices.clear()
            self._save_devices()
            return count

    def purge_non_persistent(self) -> None:
        """Remove session-only devices on shutdown or when remember_devices is turned off."""
        with self._lock:
            self._devices = {k: v for k, v in self._devices.items() if v.persistent}

    def set_remember_devices(self, remember: bool) -> None:
        """When remember is disabled, clear persisted DPAPI device store."""
        if not remember:
            with self._lock:
                for d in self._devices.values():
                    d.persistent = False
                self._save_devices()

    def list_devices(self, connected_ids: set[str] | None = None) -> list[dict]:
        """Return sanitized device metadata (never exposes session keys)."""
        online = connected_ids or set()
        with self._lock:
            return [
                {
                    "device_id": d.device_id,
                    "name": d.name,
                    "paired_at": d.paired_at,
                    "last_seen": d.last_seen,
                    "persistent": d.persistent,
                    "last_ip": d.last_ip,
                    "online": d.device_id in online,
                }
                for d in sorted(self._devices.values(), key=lambda x: x.paired_at, reverse=True)
            ]
