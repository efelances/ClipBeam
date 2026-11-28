"""FastAPI application wiring pairing, encrypted mobile API, and loopback desktop API."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import locale
import mimetypes
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from contextlib import asynccontextmanager, suppress
from io import BytesIO
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote, urlparse

from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from clipbeam.core.clipboard_sync import ClipboardItem, ClipboardOSAdapter, ClipboardService
from clipbeam.core.config import AppSettings, SettingsStore, get_app_data_dir
from clipbeam.core.crypto_pair import (
    DIR_PC_TO_PHONE,
    DIR_PHONE_TO_PC,
    CryptoError,
    PairingError,
    PairingManager,
    TrustedDevice,
    aead_decrypt,
    aead_encrypt,
    b64url_decode,
    b64url_encode,
)
from clipbeam.core.file_transfer import (
    CHUNK_SIZE,
    DownloadRegistry,
    TransferPolicyError,
    UploadManager,
    cleanup_leftover_parts,
    resolve_unique_path,
    sanitize_filename,
)
from clipbeam.core.media_tools import process_received_image
from clipbeam.core.network import (
    check_windows_firewall_status,
    generate_qr_svg,
    get_mdns_hostname,
    list_lan_interfaces,
    pick_lan_ip,
)
from clipbeam.core.security import SecurityAuditLog
from clipbeam.core.tls_cert import TlsCertificateInfo, ensure_local_tls_cert
from clipbeam.desktop.windows_integration import (
    is_context_menu_enabled,
    is_startup_enabled,
    set_context_menu_enabled,
    set_startup_enabled,
)
from clipbeam.server.ws_hub import WebSocketHub

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})
LOOPBACK_ORIGIN_NAMES = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_INLINE_IMAGE_BYTES = 15 * 1024 * 1024
MAX_MOBILE_REQUEST_BYTES = 24 * 1024 * 1024
MAX_PAIR_REQUEST_BYTES = 64 * 1024


def _is_safe_external_http_url(url: str) -> bool:
    """Allow only http(s) URLs pointing outside loopback, localhost, and link-local addresses."""
    raw = (url or "").strip()
    if not raw:
        return False
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(".localhost"):
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return not (ip.is_loopback or ip.is_unspecified or ip.is_link_local)


def get_web_dir() -> Path:
    """Resolve clipbeam/web directory both in source checkout and PyInstaller _MEIPASS."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2]))
    return base / "clipbeam" / "web"


class ChallengeRequest(BaseModel):
    pair_id: str


class CompletePairingRequest(BaseModel):
    pair_id: str
    challenge_id: str
    client_nonce: str
    client_proof: str
    device_name: str = "Phone"


class PauseRequest(BaseModel):
    paused: bool


class StagePathsRequest(BaseModel):
    paths: list[str]
    as_zip: bool = False
    bundle_name: str | None = None


class SystemIntegrationRequest(BaseModel):
    context_menu_enabled: bool | None = None
    startup_enabled: bool | None = None
    context_menu_label: str | None = None


class SettingsPatchRequest(BaseModel):
    save_dir: str | None = None
    max_upload_mb: int | None = None
    max_download_mb: int | None = None
    block_executables: bool | None = None
    remember_devices: bool | None = None
    language: str | None = None
    theme: str | None = None
    high_contrast: bool | None = None
    preferred_ip: str | None = None
    clipboard_history_limit: int | None = None
    auto_copy_received_images: bool | None = None
    convert_heic_to_jpg: bool | None = None
    keep_heic_original: bool | None = None
    strip_exif: bool | None = None
    date_subfolders: bool | None = None
    auto_open_links: bool | None = None
    smart_secret_guard: bool | None = None
    auto_clear_minutes: int | None = None
    pairing_on_demand: bool | None = None
    use_mdns_url: bool | None = None
    global_hotkeys: bool | None = None
    tray_notifications: bool | None = None
    auto_zip_multi_files: bool | None = None
    https_mode: bool | None = None


def _resolve_tray_lang(lang_setting: str) -> str:
    if lang_setting in ("en", "tr", "de", "es"):
        return lang_setting
    try:
        loc = (locale.getlocale()[0] or "").lower()
    except Exception:
        loc = ""
    if loc.startswith("tr") or "turkish" in loc:
        return "tr"
    if loc.startswith("de") or "german" in loc:
        return "de"
    if loc.startswith("es") or "spanish" in loc:
        return "es"
    return "en"


def _format_tray_arrival(
    lang_setting: str,
    device_name: str,
    filename: str,
    copied_to_pc: bool,
) -> tuple[str, str]:
    """Build privacy-safe Windows tray notification text without exposing clipboard contents."""
    lang = _resolve_tray_lang(lang_setting)
    safe_device = (device_name or "Phone").strip()[:32]
    safe_name = sanitize_filename(filename or "file")
    if lang == "tr":
        msg = (
            f"{safe_name} kaydedildi ve Ctrl+V panosuna kopyalandı."
            if copied_to_pc
            else f"{safe_name} klasöre kaydedildi."
        )
        return (f"ClipBeam · {safe_device}", msg)
    if lang == "de":
        msg = (
            f"{safe_name} gespeichert & für Strg+V kopiert."
            if copied_to_pc
            else f"{safe_name} im Ordner gespeichert."
        )
        return (f"ClipBeam · {safe_device}", msg)
    if lang == "es":
        msg = (
            f"{safe_name} guardado y copiado para Ctrl+V."
            if copied_to_pc
            else f"{safe_name} guardado en la carpeta."
        )
        return (f"ClipBeam · {safe_device}", msg)
    msg = (
        f"{safe_name} saved & copied for Ctrl+V."
        if copied_to_pc
        else f"{safe_name} saved to folder."
    )
    return (f"ClipBeam · {safe_device}", msg)


class ClipBeamState:
    """Shared runtime container for ClipBeam server, security, and transfer services."""

    def __init__(
        self,
        data_dir: Path | None = None,
        clipboard_adapter: ClipboardOSAdapter | None = None,
        port: int = 47831,
        lan_ip: str | None = None,
        desktop_token: str | None = None,
        on_pause_changed: Callable[[bool], None] | None = None,
        on_request_show_qr: Callable[[], None] | None = None,
        on_focus_window: Callable[[], None] | None = None,
        on_settings_updated: Callable[[AppSettings], None] | None = None,
        on_tray_notify: Callable[[str, str], None] | None = None,
        on_region_snip: Callable[[], bool] | None = None,
        on_regenerate_tls: Callable[[], None] | None = None,
        app_command: str | None = None,
        app_icon_path: str | None = None,
    ) -> None:
        self.data_dir = Path(data_dir) if data_dir is not None else get_app_data_dir()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.staged_dir = self.data_dir / "staged"
        shutil.rmtree(self.staged_dir, ignore_errors=True)
        self.staged_dir.mkdir(parents=True, exist_ok=True)

        self.settings_store = SettingsStore(self.data_dir)
        self.settings = self.settings_store.load()
        self.port = port
        self.lan_ip = lan_ip or pick_lan_ip(self.settings.preferred_ip)
        self.pc_name = socket.gethostname() or "Windows PC"
        self.desktop_token = desktop_token or secrets.token_hex(32)
        self.audit_log = SecurityAuditLog(maxlen=50)

        cleanup_leftover_parts(Path(self.settings.save_dir), max_age_sec=60)

        self.pairing = PairingManager(self.data_dir)
        self.clipboard = ClipboardService(
            adapter=clipboard_adapter,
            history_limit=self.settings.clipboard_history_limit,
            smart_secret_guard=self.settings.smart_secret_guard,
            on_secret_blocked=lambda cat: self.audit_log.record("SECRET_BLOCKED", detail=cat),
        )
        self.uploads = UploadManager()
        self.downloads = DownloadRegistry()
        self.ws_hub = WebSocketHub(self.pairing)
        self.on_pause_changed = on_pause_changed
        self.on_request_show_qr = on_request_show_qr
        self.on_focus_window = on_focus_window
        self.on_settings_updated = on_settings_updated
        self.on_tray_notify = on_tray_notify
        self.on_region_snip = on_region_snip
        self.on_regenerate_tls = on_regenerate_tls
        self.app_command = app_command or f'"{sys.executable}"'
        self.app_icon_path = app_icon_path or ""
        self.https_active: bool = False
        self.https_port: int = self.settings.https_port
        self.tls_cert: TlsCertificateInfo | None = None

        self._state_lock = threading.RLock()
        self._tx_counter = 0
        self._tx_lock = threading.Lock()

        self.clipboard.add_listener(self._on_clipboard_item)
        # On-demand pairing gate: auto-open pairing only if no devices are remembered or gate is off
        if not self.settings.pairing_on_demand or not self.pairing.list_devices():
            self.pairing.create_pairing_session()

    def next_counter(self) -> int:
        with self._tx_lock:
            self._tx_counter += 1
            return self._tx_counter

    def _on_clipboard_item(self, item: ClipboardItem) -> None:
        self.ws_hub.dispatch_item_added(item.model_dump(), item.owner_device_id)

    def allowed_http_hosts(self) -> set[str]:
        hosts = {"127.0.0.1", "localhost", "::1", "[::1]", self.lan_ip.lower(), get_mdns_hostname().lower()}
        for iface in list_lan_interfaces():
            hosts.add(iface.ip.lower())
        return hosts

    def ensure_tls_certificate(self, force_regenerate: bool = False) -> TlsCertificateInfo:
        """Create or reuse local ECDSA P-256 certificate covering current LAN IPs and .local host."""
        lan_ips = [self.lan_ip] + [iface.ip for iface in list_lan_interfaces()]
        info = ensure_local_tls_cert(
            self.data_dir,
            lan_ips=lan_ips,
            mdns_host=get_mdns_hostname(),
            force_regenerate=force_regenerate,
        )
        self.tls_cert = info
        if info.created:
            self.audit_log.record("TLS_CERT_GENERATED", detail=info.short_fingerprint)
        return info

    def set_https_runtime(self, active: bool, port: int, cert_info: TlsCertificateInfo | None) -> None:
        """Update active local HTTPS listener status."""
        self.https_active = bool(active)
        self.https_port = int(port)
        if cert_info is not None:
            self.tls_cert = cert_info

    def tls_status(self) -> dict[str, Any]:
        """Return safe TLS Cafe Mode status and SHA-256 fingerprint for desktop UI."""
        cert = self.tls_cert
        return {
            "enabled": bool(self.settings.https_mode),
            "active": bool(self.https_active),
            "port": int(self.https_port if self.https_active else self.settings.https_port),
            "fingerprint": cert.fingerprint_sha256 if cert else "",
            "short_fingerprint": cert.short_fingerprint if cert else "",
            "not_after": cert.not_after if cert else None,
        }

    def current_qr_info(self) -> dict[str, Any]:
        fp = self.tls_cert.short_fingerprint if (self.https_active and self.tls_cert) else ""
        session = self.pairing.get_active_pairing()
        if session is None:
            return {
                "active": False,
                "pair_id": None,
                "pin": None,
                "expires_at": None,
                "url": None,
                "svg": None,
                "https": self.https_active,
                "tls_fingerprint": fp,
            }
        host = get_mdns_hostname() if self.settings.use_mdns_url else self.lan_ip
        scheme = "https" if self.https_active else "http"
        port = self.https_port if self.https_active else self.port
        url = self.pairing.build_qr_url(host, port, session, scheme=scheme)
        return {
            "active": True,
            "pair_id": session.pair_id,
            "pin": session.pin,
            "expires_at": session.expires_at,
            "url": url,
            "svg": generate_qr_svg(url),
            "https": self.https_active,
            "tls_fingerprint": fp,
        }

    def capture_and_stage_screenshot(self) -> ClipboardItem:
        """Capture current desktop screen and push encrypted PNG to paired phones."""
        from PIL import ImageGrab

        shot = ImageGrab.grab(all_screens=True)
        buf = BytesIO()
        shot.convert("RGBA").save(buf, format="PNG", optimize=True)
        png_bytes = buf.getvalue()
        tmp_path = self.staged_dir / f"screen_{secrets.token_hex(6)}.png"
        tmp_path.write_bytes(png_bytes)
        staged = self.downloads.stage_file(
            tmp_path,
            self.settings,
            display_name=f"screenshot_{int(time.time())}.png",
            mime="image/png",
            ephemeral=True,
        )
        return self.clipboard.record_pc_staged_file(
            file_id=staged.file_id,
            filename=staged.filename,
            local_path=staged.path,
            size=staged.size,
            mime=staged.mime,
        )

    def notify_tray(self, title: str, message: str) -> None:
        """Emit an optional Windows tray notification if enabled."""
        if not self.settings.tray_notifications or self.on_tray_notify is None:
            return
        try:
            self.on_tray_notify(title, message)
        except Exception:
            pass

    def launch_region_snip(self) -> bool:
        """Open Windows Snipping Tool region capture overlay (ms-screenclip:)."""
        if self.on_region_snip is not None:
            return bool(self.on_region_snip())
        if sys.platform != "win32":
            return False
        try:
            os.startfile("ms-screenclip:")
            return True
        except OSError:
            return False

    def shutdown_cleanup(self) -> None:
        self.clipboard.stop()
        self.uploads.cleanup_all()
        self.pairing.purge_non_persistent()
        shutil.rmtree(self.staged_dir, ignore_errors=True)


def _client_host(request: Request) -> str:
    return request.client.host if request.client else ""


def _origin_is_loopback(origin: str) -> bool:
    if not origin:
        return True
    parsed = urlparse(origin)
    return (parsed.hostname or "").lower() in LOOPBACK_ORIGIN_NAMES


def _require_loopback(request: Request) -> None:
    if _client_host(request) not in LOOPBACK_HOSTS:
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN_ORIGIN"})
    if not _origin_is_loopback(request.headers.get("Origin", "")):
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN_ORIGIN"})


def _verify_desktop_token(request: Request, state: ClipBeamState) -> None:
    _require_loopback(request)
    token = request.headers.get("X-Desktop-Token", "")
    if not token or not secrets.compare_digest(token, state.desktop_token):
        raise HTTPException(status_code=403, detail={"code": "INVALID_DESKTOP_TOKEN"})


def _encrypt_json_response(device: TrustedDevice, state: ClipBeamState, aad_label: str, data: Any) -> Response:
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    blob = aead_encrypt(
        device.session_key,
        DIR_PC_TO_PHONE,
        state.next_counter(),
        raw,
        aad_label.encode("utf-8"),
    )
    return Response(content=blob, media_type="application/octet-stream")


def _decrypt_json_body(device: TrustedDevice, body: bytes, aad_label: str) -> dict[str, Any]:
    try:
        pt, _ = aead_decrypt(device.session_key, body, DIR_PHONE_TO_PC, aad_label.encode("utf-8"))
        parsed = json.loads(pt.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("Expected JSON object")
        return parsed
    except (CryptoError, UnicodeDecodeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail={"code": "DECRYPT_FAILED"}) from exc


def create_app(state: ClipBeamState) -> FastAPI:
    """Create configured FastAPI app bound to ClipBeamState."""

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        state.ws_hub.bind_loop(asyncio.get_running_loop())

        async def _auto_clear_loop():
            while True:
                await asyncio.sleep(60)
                mins = state.settings.auto_clear_minutes
                if mins > 0:
                    removed = state.clipboard.history.purge_expired(mins)
                    for iid in removed:
                        await state.ws_hub.broadcast_desktop({"type": "item_deleted", "item_id": iid})
                        await state.ws_hub.broadcast_mobile({"type": "item_deleted", "item_id": iid})

        task = asyncio.create_task(_auto_clear_loop())
        try:
            yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title="ClipBeam", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    @app.middleware("http")
    async def security_headers_and_host_guard(request: Request, call_next):
        raw_host = (request.headers.get("host") or "").strip().lower()
        host_only = state.lan_ip.lower()
        if raw_host:
            # Handle IPv6 bracketed host or host:port
            if raw_host.startswith("["):
                host_only = raw_host.split("]")[0] + "]"
            else:
                host_only = raw_host.split(":")[0]
            if host_only not in state.allowed_http_hosts():
                state.audit_log.record("HOST_REJECTED", ip=_client_host(request), detail=host_only)
                return JSONResponse(status_code=403, content={"code": "FORBIDDEN_HOST"})

        if state.https_active and request.url.scheme == "http" and _client_host(request) not in LOOPBACK_HOSTS:
            if request.method == "GET" and request.url.path in ("/", "/m"):
                return RedirectResponse(url=f"https://{host_only}:{state.https_port}/m", status_code=307)
            state.audit_log.record("HTTP_BLOCKED_CAFE_MODE", ip=_client_host(request), detail=request.url.path)
            return JSONResponse(
                status_code=426,
                content={"code": "HTTPS_REQUIRED", "https_port": state.https_port},
            )

        if request.url.path.startswith("/api/pair/"):
            raw_len = request.headers.get("content-length")
            if raw_len is not None:
                try:
                    if int(raw_len) > MAX_PAIR_REQUEST_BYTES:
                        return JSONResponse(status_code=413, content={"code": "PAYLOAD_TOO_LARGE"})
                except ValueError:
                    return JSONResponse(status_code=400, content={"code": "INVALID_CONTENT_LENGTH"})

        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data: blob:; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "connect-src 'self' ws: wss:; "
            "object-src 'none'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=()"
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    web_dir = get_web_dir()
    static_dir = web_dir / "static"
    if static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.exception_handler(PairingError)
    async def _pairing_exc_handler(req: Request, exc: PairingError):
        state.audit_log.record(exc.code, ip=_client_host(req), detail=req.url.path)
        return JSONResponse(status_code=exc.status_code, content={"code": exc.code, "detail": str(exc)})

    @app.exception_handler(TransferPolicyError)
    async def _transfer_exc_handler(req: Request, exc: TransferPolicyError):
        if exc.code in ("EXTENSION_BLOCKED", "CHECKSUM_MISMATCH"):
            state.audit_log.record(exc.code, ip=_client_host(req))
        return JSONResponse(status_code=exc.status_code, content={"code": exc.code, "detail": str(exc)})

    async def require_device(request: Request) -> tuple[TrustedDevice, bytes]:
        raw_len = request.headers.get("content-length")
        if raw_len is not None:
            try:
                content_length = int(raw_len)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail={"code": "INVALID_CONTENT_LENGTH"}) from exc
            if content_length < 0:
                raise HTTPException(status_code=400, detail={"code": "INVALID_CONTENT_LENGTH"})
            if content_length > MAX_MOBILE_REQUEST_BYTES:
                raise HTTPException(status_code=413, detail={"code": "PAYLOAD_TOO_LARGE"})

        device_id = request.headers.get("X-Device-Id", "")
        timestamp = request.headers.get("X-Timestamp", "")
        nonce = request.headers.get("X-Nonce", "")
        auth_hex = request.headers.get("X-Auth", "")
        if not device_id or not timestamp or not nonce or not auth_hex:
            raise PairingError("AUTH_REQUIRED", 401, "Authentication headers required.")

        buf = bytearray()
        async for chunk in request.stream():
            if not chunk:
                continue
            if len(buf) + len(chunk) > MAX_MOBILE_REQUEST_BYTES:
                raise HTTPException(status_code=413, detail={"code": "PAYLOAD_TOO_LARGE"})
            buf.extend(chunk)
        body = bytes(buf)
        body_hash = hashlib.sha256(body).hexdigest()
        device = state.pairing.verify_request_auth(
            device_id=device_id,
            method=request.method,
            path=request.url.path,
            timestamp=timestamp,
            nonce=nonce,
            body_sha256_hex=body_hash,
            auth_hex=auth_hex,
            client_ip=_client_host(request),
        )
        return device, body

    def require_desktop(request: Request) -> None:
        _verify_desktop_token(request, state)

    # ---------------- HTML & PWA Manifest ----------------

    @app.get("/m", response_class=HTMLResponse)
    async def mobile_page():
        path = web_dir / "mobile.html"
        if not path.is_file():
            return HTMLResponse("<h1>ClipBeam Mobile UI</h1>")
        return FileResponse(path, media_type="text/html")

    @app.get("/desktop", response_class=HTMLResponse)
    async def desktop_page(request: Request, t: str = ""):
        _require_loopback(request)
        if not t or not secrets.compare_digest(t, state.desktop_token):
            raise HTTPException(status_code=403, detail={"code": "INVALID_DESKTOP_TOKEN"})
        path = web_dir / "desktop.html"
        if not path.is_file():
            return HTMLResponse("<h1>ClipBeam Desktop UI</h1>")
        return FileResponse(path, media_type="text/html")

    @app.get("/manifest.webmanifest")
    async def web_manifest():
        manifest = {
            "name": "ClipBeam",
            "short_name": "ClipBeam",
            "start_url": "/m",
            "display": "browser",
            "background_color": "#161513",
            "theme_color": "#245C46",
            "icons": [{"src": "/static/icon.svg", "sizes": "any", "type": "image/svg+xml"}],
        }
        return JSONResponse(manifest, media_type="application/manifest+json")

    # ---------------- Pairing Endpoints ----------------

    @app.post("/api/pair/challenge")
    async def pair_challenge(req: ChallengeRequest, request: Request):
        cid, server_nonce = state.pairing.issue_challenge(req.pair_id, _client_host(request))
        return {"challenge_id": cid, "server_nonce": b64url_encode(server_nonce)}

    @app.post("/api/pair/complete")
    async def pair_complete(req: CompletePairingRequest, request: Request):
        try:
            client_nonce = b64url_decode(req.client_nonce)
            client_proof = b64url_decode(req.client_proof)
        except Exception as exc:
            raise HTTPException(status_code=400, detail={"code": "BAD_ENCODING"}) from exc

        remember = bool(state.settings.remember_devices)
        device, server_proof = state.pairing.complete_pairing(
            pair_id=req.pair_id,
            challenge_id=req.challenge_id,
            client_nonce=client_nonce,
            client_proof=client_proof,
            device_name=req.device_name,
            client_ip=_client_host(request),
            remember_allowed=remember,
        )
        state.audit_log.record("PAIR_SUCCESS", ip=_client_host(request), detail=device.name)
        state.ws_hub.dispatch_desktop_event(
            {
                "type": "pairing_updated",
                "qr": state.current_qr_info(),
                "devices": state.pairing.list_devices(state.ws_hub.connected_device_ids()),
            }
        )
        return {
            "device_id": device.device_id,
            "server_proof": b64url_encode(server_proof),
            "remember_allowed": remember,
            "pc_name": state.pc_name,
        }

    # ---------------- Mobile Encrypted API (/api/v1/*) ----------------

    @app.get("/api/v1/bootstrap")
    async def mobile_bootstrap(auth: tuple[TrustedDevice, bytes] = Depends(require_device)):
        device, _ = auth
        items = [it.model_dump() for it in state.clipboard.history.list_for_device(device.device_id)]
        payload = {
            "pc_name": state.pc_name,
            "paused": state.clipboard.paused,
            "settings": {
                "max_upload_mb": state.settings.max_upload_mb,
                "max_download_mb": state.settings.max_download_mb,
                "block_executables": state.settings.block_executables,
                "remember_devices": state.settings.remember_devices,
            },
            "items": items,
        }
        return _encrypt_json_response(device, state, f"{device.device_id}|bootstrap", payload)

    @app.post("/api/v1/clipboard/text")
    async def mobile_send_text(auth: tuple[TrustedDevice, bytes] = Depends(require_device)):
        device, body = auth
        data = _decrypt_json_body(device, body, f"{device.device_id}|clip_text")
        text = str(data.get("text", ""))
        if not text.strip():
            raise HTTPException(status_code=400, detail={"code": "EMPTY_TEXT"})
        item = state.clipboard.receive_phone_text(device.device_id, text)
        if (
            item.kind == "link"
            and state.settings.auto_open_links
            and not state.clipboard.paused
            and item.text
            and _is_safe_external_http_url(item.text)
        ):
            try:
                webbrowser.open(item.text.strip())
            except Exception:
                pass
        return _encrypt_json_response(
            device,
            state,
            f"{device.device_id}|clip_text_res",
            {"item": item.model_dump()},
        )

    @app.post("/api/v1/clipboard/image")
    async def mobile_send_image(auth: tuple[TrustedDevice, bytes] = Depends(require_device)):
        """Receive inline encrypted PNG (e.g., Signature Pad) and copy onto PC clipboard."""
        device, body = auth
        data = _decrypt_json_body(device, body, f"{device.device_id}|clip_image")
        raw_b64 = str(data.get("png_b64", ""))
        try:
            png_bytes = base64.b64decode(raw_b64, validate=True)
        except Exception as exc:
            raise HTTPException(status_code=400, detail={"code": "INVALID_IMAGE"}) from exc
        if not png_bytes or len(png_bytes) > MAX_INLINE_IMAGE_BYTES or not png_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            raise HTTPException(status_code=400, detail={"code": "INVALID_IMAGE"})

        clean_name = sanitize_filename(str(data.get("filename", "signature.png")))
        if not clean_name.lower().endswith(".png"):
            clean_name = f"{clean_name}.png"
        saved_path: Path | None = None
        if data.get("save_to_disk"):
            dest_dir = Path(state.settings.save_dir)
            if state.settings.date_subfolders:
                dest_dir = dest_dir / time.strftime("%Y-%m-%d")
            dest = resolve_unique_path(dest_dir, clean_name)
            dest.write_bytes(png_bytes)
            saved_path = dest

        item = state.clipboard.receive_phone_image(
            device_id=device.device_id,
            png_bytes=png_bytes,
            filename=clean_name,
            local_path=saved_path,
            auto_copy=state.settings.auto_copy_received_images,
        )
        title, msg = _format_tray_arrival(
            state.settings.language,
            device.name,
            item.filename or clean_name,
            item.copied_to_pc,
        )
        state.notify_tray(title, msg)
        return _encrypt_json_response(
            device,
            state,
            f"{device.device_id}|clip_image_res",
            {"item": item.model_dump()},
        )

    @app.get("/api/v1/items/{item_id}/blob")
    async def mobile_get_item_blob(item_id: str, auth: tuple[TrustedDevice, bytes] = Depends(require_device)):
        device, _ = auth
        item = state.clipboard.history.get_for_device(item_id, device.device_id)
        if item is None:
            raise HTTPException(status_code=404, detail={"code": "ITEM_NOT_FOUND"})
        blob = state.clipboard.history.get_blob(item_id)
        if blob is None:
            raise HTTPException(status_code=404, detail={"code": "BLOB_NOT_FOUND"})
        encrypted = aead_encrypt(
            device.session_key,
            DIR_PC_TO_PHONE,
            state.next_counter(),
            blob,
            f"{device.device_id}|item_blob|{item_id}".encode("utf-8"),
        )
        return Response(content=encrypted, media_type="application/octet-stream")

    @app.post("/api/v1/uploads/init")
    async def mobile_upload_init(auth: tuple[TrustedDevice, bytes] = Depends(require_device)):
        device, body = auth
        data = _decrypt_json_body(device, body, f"{device.device_id}|upload_init")
        state.uploads.cleanup_stale()
        session = state.uploads.init_upload(
            device_id=device.device_id,
            filename=str(data.get("filename", "file")),
            size=int(data.get("size", -1)),
            mime=str(data.get("mime", "application/octet-stream")),
            total_chunks=int(data.get("total_chunks", 0)),
            settings=state.settings,
        )
        return _encrypt_json_response(
            device,
            state,
            f"{device.device_id}|upload_init_res",
            {
                "upload_id": session.upload_id,
                "chunk_size": CHUNK_SIZE,
                "filename": session.sanitized_name,
            },
        )

    @app.post("/api/v1/uploads/{upload_id}/chunk/{index}")
    async def mobile_upload_chunk(
        upload_id: str,
        index: int,
        auth: tuple[TrustedDevice, bytes] = Depends(require_device),
    ):
        device, body = auth
        aad = f"{device.device_id}|upload_chunk|{upload_id}|{index}".encode("utf-8")
        try:
            plaintext, _ = aead_decrypt(device.session_key, body, DIR_PHONE_TO_PC, aad)
        except CryptoError as exc:
            raise HTTPException(status_code=400, detail={"code": "DECRYPT_FAILED"}) from exc
        written = state.uploads.write_chunk(upload_id, device.device_id, index, plaintext)
        return {"ok": True, "bytes_written": written}

    @app.post("/api/v1/uploads/{upload_id}/finalize")
    async def mobile_upload_finalize(
        upload_id: str,
        auth: tuple[TrustedDevice, bytes] = Depends(require_device),
    ):
        device, body = auth
        data = _decrypt_json_body(device, body, f"{device.device_id}|upload_fin|{upload_id}")
        completed = state.uploads.finalize_upload(
            upload_id=upload_id,
            device_id=device.device_id,
            expected_sha256=str(data.get("sha256", "")),
        )
        final_path = process_received_image(
            completed.local_path,
            convert_heic_to_jpg=state.settings.convert_heic_to_jpg,
            keep_heic_original=state.settings.keep_heic_original,
            strip_exif=state.settings.strip_exif,
        )
        final_mime = mimetypes.guess_type(str(final_path))[0] or completed.mime
        final_size = final_path.stat().st_size if final_path.is_file() else completed.size
        item = state.clipboard.record_phone_file(
            device_id=device.device_id,
            filename=final_path.name,
            local_path=final_path,
            size=final_size,
            mime=final_mime,
            auto_copy_image=state.settings.auto_copy_received_images,
        )
        title, msg = _format_tray_arrival(
            state.settings.language,
            device.name,
            item.filename or final_path.name,
            item.copied_to_pc,
        )
        state.notify_tray(title, msg)
        return _encrypt_json_response(
            device,
            state,
            f"{device.device_id}|upload_fin_res",
            {"item": item.model_dump()},
        )

    @app.delete("/api/v1/uploads/{upload_id}")
    async def mobile_upload_cancel(
        upload_id: str,
        auth: tuple[TrustedDevice, bytes] = Depends(require_device),
    ):
        device, _ = auth
        cancelled = state.uploads.cancel_upload(upload_id, device.device_id)
        return {"ok": cancelled}

    @app.get("/api/v1/files/{file_id}/meta")
    async def mobile_file_meta(file_id: str, auth: tuple[TrustedDevice, bytes] = Depends(require_device)):
        device, _ = auth
        staged = state.downloads.get_file(file_id)
        if staged is None:
            raise HTTPException(status_code=404, detail={"code": "FILE_NOT_FOUND"})
        allowed = any(it.file_id == file_id for it in state.clipboard.history.list_for_device(device.device_id))
        if not allowed:
            raise HTTPException(status_code=404, detail={"code": "FILE_NOT_FOUND"})
        return _encrypt_json_response(
            device,
            state,
            f"{device.device_id}|file_meta|{file_id}",
            {
                "file_id": staged.file_id,
                "filename": staged.filename,
                "size": staged.size,
                "total_chunks": staged.total_chunks,
                "chunk_size": CHUNK_SIZE,
                "mime": staged.mime,
            },
        )

    @app.get("/api/v1/files/{file_id}/chunk/{index}")
    async def mobile_file_chunk(
        file_id: str,
        index: int,
        auth: tuple[TrustedDevice, bytes] = Depends(require_device),
    ):
        device, _ = auth
        allowed = any(it.file_id == file_id for it in state.clipboard.history.list_for_device(device.device_id))
        if not allowed:
            raise HTTPException(status_code=404, detail={"code": "FILE_NOT_FOUND"})
        raw_chunk = state.downloads.read_chunk(file_id, index)
        encrypted = aead_encrypt(
            device.session_key,
            DIR_PC_TO_PHONE,
            state.next_counter(),
            raw_chunk,
            f"{device.device_id}|file_chunk|{file_id}|{index}".encode("utf-8"),
        )
        return Response(content=encrypted, media_type="application/octet-stream")

    @app.post("/api/v1/session/disconnect")
    async def mobile_disconnect(auth: tuple[TrustedDevice, bytes] = Depends(require_device)):
        device, _ = auth
        state.pairing.revoke_device(device.device_id)
        state.audit_log.record("DEVICE_FORGOT_PC", detail=device.name)
        await state.ws_hub.disconnect_device(device.device_id)
        state.ws_hub.dispatch_desktop_event(
            {"type": "devices_updated", "devices": state.pairing.list_devices(state.ws_hub.connected_device_ids())}
        )
        return {"ok": True}

    @app.websocket("/ws")
    async def mobile_websocket(websocket: WebSocket):
        state.ws_hub.bind_loop(asyncio.get_running_loop())
        ws_host = websocket.client.host if websocket.client else ""
        if state.https_active and websocket.url.scheme == "ws" and ws_host not in LOOPBACK_HOSTS:
            await websocket.close(code=4426)
            return
        await websocket.accept()
        device: TrustedDevice | None = None
        try:
            raw_auth = await asyncio.wait_for(websocket.receive_text(), timeout=3.0)
            msg = json.loads(raw_auth)
            if not isinstance(msg, dict) or msg.get("type") != "auth":
                await websocket.close(code=4401)
                return
            client_ip = websocket.client.host if websocket.client else ""
            device = state.pairing.verify_ws_auth(
                device_id=str(msg.get("device_id", "")),
                timestamp=str(msg.get("timestamp", "")),
                nonce=str(msg.get("nonce", "")),
                auth_hex=str(msg.get("auth", "")),
                client_ip=client_ip,
            )
        except Exception:
            try:
                await websocket.close(code=4401)
            except Exception:
                pass
            return

        state.ws_hub.register_mobile(device.device_id, websocket)
        await state.ws_hub.broadcast_desktop(
            {"type": "devices_updated", "devices": state.pairing.list_devices(state.ws_hub.connected_device_ids())}
        )
        await state.ws_hub.send_encrypted_to_device(
            device.device_id,
            {"type": "hello", "paused": state.clipboard.paused, "pc_name": state.pc_name},
        )

        try:
            while True:
                raw_msg = await websocket.receive_text()
                try:
                    pkt = json.loads(raw_msg)
                    if isinstance(pkt, dict) and pkt.get("type") == "ping":
                        await websocket.send_text('{"type":"pong"}')
                except Exception:
                    pass
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            state.ws_hub.unregister_mobile(device.device_id, websocket)
            await state.ws_hub.broadcast_desktop(
                {"type": "devices_updated", "devices": state.pairing.list_devices(state.ws_hub.connected_device_ids())}
            )

    # ---------------- Desktop Loopback API (/api/desktop/*) ----------------

    @app.get("/api/desktop/state", dependencies=[Depends(require_desktop)])
    async def desktop_state():
        return {
            "pc_name": state.pc_name,
            "port": state.port,
            "lan_ip": state.lan_ip,
            "mdns_host": get_mdns_hostname(),
            "interfaces": [iface.model_dump() for iface in list_lan_interfaces()],
            "paused": state.clipboard.paused,
            "settings": state.settings.model_dump(),
            "qr": state.current_qr_info(),
            "tls": state.tls_status(),
            "devices": state.pairing.list_devices(state.ws_hub.connected_device_ids()),
            "items": [it.model_dump() for it in state.clipboard.history.list_for_desktop()],
            "audit_log": state.audit_log.list_events(),
        }

    @app.post("/api/desktop/focus", dependencies=[Depends(require_desktop)])
    async def desktop_focus_window():
        if state.on_focus_window is not None:
            try:
                state.on_focus_window()
            except Exception:
                pass
        return {"ok": True}

    @app.post("/api/desktop/pairing/new", dependencies=[Depends(require_desktop)])
    async def desktop_new_pairing():
        state.pairing.create_pairing_session()
        qr = state.current_qr_info()
        await state.ws_hub.broadcast_desktop({"type": "pairing_updated", "qr": qr})
        return {"qr": qr}

    @app.post("/api/desktop/pause", dependencies=[Depends(require_desktop)])
    async def desktop_set_pause(req: PauseRequest):
        paused = state.clipboard.set_paused(req.paused)
        if state.on_pause_changed is not None:
            try:
                state.on_pause_changed(paused)
            except Exception:
                pass
        await state.ws_hub.broadcast_desktop({"type": "pause_changed", "paused": paused})
        await state.ws_hub.broadcast_mobile({"type": "pause_changed", "paused": paused})
        return {"paused": paused}

    @app.patch("/api/desktop/settings", dependencies=[Depends(require_desktop)])
    async def desktop_patch_settings(patch: SettingsPatchRequest):
        current = state.settings.model_dump()
        for key, value in patch.model_dump(exclude_none=True).items():
            current[key] = value
        try:
            updated = AppSettings.model_validate(current)
        except Exception as exc:
            raise HTTPException(status_code=400, detail={"code": "INVALID_SETTINGS", "error": str(exc)}) from exc

        state.settings = updated
        state.settings_store.save(updated)
        if patch.preferred_ip is not None:
            state.lan_ip = pick_lan_ip(updated.preferred_ip)
        state.pairing.set_remember_devices(updated.remember_devices)
        state.clipboard.history.set_maxlen(updated.clipboard_history_limit)
        state.clipboard.set_smart_secret_guard(updated.smart_secret_guard)
        if patch.https_mode is not None:
            state.audit_log.record("HTTPS_MODE_ON" if updated.https_mode else "HTTPS_MODE_OFF")
        if state.on_settings_updated is not None:
            try:
                await asyncio.to_thread(state.on_settings_updated, updated)
            except Exception:
                pass
        elif updated.https_mode:
            cert = state.ensure_tls_certificate()
            state.set_https_runtime(True, updated.https_port, cert)
        else:
            state.set_https_runtime(False, updated.https_port, state.tls_cert)

        qr = state.current_qr_info()
        tls = state.tls_status()
        await state.ws_hub.broadcast_desktop(
            {
                "type": "settings_changed",
                "settings": updated.model_dump(),
                "lan_ip": state.lan_ip,
                "qr": qr,
                "tls": tls,
                "devices": state.pairing.list_devices(state.ws_hub.connected_device_ids()),
            }
        )
        await state.ws_hub.broadcast_mobile(
            {
                "type": "settings_changed",
                "settings": {
                    "max_upload_mb": updated.max_upload_mb,
                    "max_download_mb": updated.max_download_mb,
                    "block_executables": updated.block_executables,
                    "remember_devices": updated.remember_devices,
                },
            }
        )
        return {"settings": updated.model_dump(), "lan_ip": state.lan_ip, "qr": qr, "tls": tls}

    @app.post("/api/desktop/devices/{device_id}/revoke", dependencies=[Depends(require_desktop)])
    async def desktop_revoke_device(device_id: str):
        removed = state.pairing.revoke_device(device_id)
        state.audit_log.record("DEVICE_REVOKED", detail=device_id[:8])
        await state.ws_hub.disconnect_device(device_id)
        devices = state.pairing.list_devices(state.ws_hub.connected_device_ids())
        await state.ws_hub.broadcast_desktop({"type": "devices_updated", "devices": devices})
        return {"removed": removed, "devices": devices}

    @app.post("/api/desktop/devices/revoke-all", dependencies=[Depends(require_desktop)])
    async def desktop_revoke_all():
        device_ids = [d["device_id"] for d in state.pairing.list_devices()]
        count = state.pairing.revoke_all()
        state.audit_log.record("ALL_DEVICES_REVOKED", detail=str(count))
        for did in device_ids:
            await state.ws_hub.disconnect_device(did)
        await state.ws_hub.broadcast_desktop({"type": "devices_updated", "devices": []})
        return {"revoked": count, "devices": []}

    @app.post("/api/desktop/files/stage", dependencies=[Depends(require_desktop)])
    async def desktop_stage_paths(req: StagePathsRequest):
        path_objs = [Path(raw_path) for raw_path in req.paths]
        has_dir = any(p.is_dir() for p in path_objs)
        should_zip = req.as_zip or has_dir or (len(path_objs) > 1 and state.settings.auto_zip_multi_files)
        if should_zip:
            staged = state.downloads.stage_zip_bundle(
                path_objs,
                state.settings,
                state.staged_dir,
                bundle_name=req.bundle_name,
            )
            item = state.clipboard.record_pc_staged_file(
                file_id=staged.file_id,
                filename=staged.filename,
                local_path=staged.path,
                size=staged.size,
                mime=staged.mime,
            )
            return {"items": [item.model_dump()]}

        staged_items = []
        for p in path_objs:
            mime, _ = mimetypes.guess_type(str(p))
            staged = state.downloads.stage_file(p, state.settings, mime=mime or "application/octet-stream")
            item = state.clipboard.record_pc_staged_file(
                file_id=staged.file_id,
                filename=staged.filename,
                local_path=staged.path,
                size=staged.size,
                mime=staged.mime,
            )
            staged_items.append(item.model_dump())
        return {"items": staged_items}

    @app.post("/api/desktop/files/upload-stage", dependencies=[Depends(require_desktop)])
    async def desktop_upload_stage(request: Request):
        """Stage a file dropped onto HTML5 desktop drop zone (respecting max_download_mb)."""
        raw_name = unquote(request.headers.get("X-Filename", "file"))
        clean_name = sanitize_filename(raw_name or "file")
        max_bytes = state.settings.max_download_mb * 1024 * 1024
        temp_path = state.staged_dir / f"{secrets.token_hex(8)}_{clean_name}"
        written = 0
        try:
            with open(temp_path, "wb") as out:
                async for chunk in request.stream():
                    if not chunk:
                        continue
                    written += len(chunk)
                    if written > max_bytes:
                        raise TransferPolicyError(
                            "DOWNLOAD_TOO_LARGE",
                            413,
                            f"PC-to-phone file exceeds {state.settings.max_download_mb} MB limit.",
                        )
                    out.write(chunk)
        except Exception:
            temp_path.unlink(missing_ok=True)
            raise

        mime = request.headers.get("X-Mime") or mimetypes.guess_type(clean_name)[0] or "application/octet-stream"
        staged = state.downloads.stage_file(
            temp_path, state.settings, display_name=clean_name, mime=mime, ephemeral=True
        )
        item = state.clipboard.record_pc_staged_file(
            file_id=staged.file_id,
            filename=staged.filename,
            local_path=staged.path,
            size=staged.size,
            mime=staged.mime,
        )
        return {"item": item.model_dump()}

    @app.post("/api/desktop/screenshot", dependencies=[Depends(require_desktop)])
    async def desktop_capture_screenshot():
        item = state.capture_and_stage_screenshot()
        return {"item": item.model_dump()}

    @app.post("/api/desktop/snip", dependencies=[Depends(require_desktop)])
    async def desktop_launch_snip():
        ok = state.launch_region_snip()
        return {"ok": ok, "paused": state.clipboard.paused}

    @app.post("/api/desktop/items/{item_id}/copy", dependencies=[Depends(require_desktop)])
    async def desktop_copy_item(item_id: str):
        ok = state.clipboard.copy_item_to_pc_clipboard(item_id)
        if not ok:
            raise HTTPException(status_code=404, detail={"code": "ITEM_NOT_FOUND"})
        return {"ok": True}

    @app.post("/api/desktop/items/{item_id}/release", dependencies=[Depends(require_desktop)])
    async def desktop_release_secret_item(item_id: str):
        released = state.clipboard.release_blocked_item(item_id)
        if released is None:
            raise HTTPException(status_code=404, detail={"code": "ITEM_NOT_FOUND"})
        state.audit_log.record("SECRET_MANUALLY_RELEASED")
        return {"item": released.model_dump()}

    @app.post("/api/desktop/items/{item_id}/open", dependencies=[Depends(require_desktop)])
    async def desktop_open_item_link(item_id: str):
        item = state.clipboard.history.get_for_desktop(item_id)
        if item is None or item.kind != "link" or not item.text:
            raise HTTPException(status_code=404, detail={"code": "ITEM_NOT_FOUND"})
        url = item.text.strip()
        if not _is_safe_external_http_url(url):
            raise HTTPException(status_code=400, detail={"code": "UNSAFE_URL"})
        webbrowser.open(url)
        return {"ok": True}

    @app.post("/api/desktop/items/{item_id}/reveal", dependencies=[Depends(require_desktop)])
    async def desktop_reveal_item(item_id: str):
        item = state.clipboard.history.get_for_desktop(item_id)
        if item is None or not item.local_path:
            raise HTTPException(status_code=404, detail={"code": "ITEM_NOT_FOUND"})
        target = Path(item.local_path)
        if not target.exists():
            raise HTTPException(status_code=404, detail={"code": "FILE_NOT_FOUND"})
        if sys.platform == "win32":
            subprocess.Popen(["explorer", "/select,", str(target)])
        return {"ok": True}

    @app.delete("/api/desktop/items/{item_id}", dependencies=[Depends(require_desktop)])
    async def desktop_delete_item(item_id: str):
        deleted = state.clipboard.history.delete(item_id)
        if deleted is None:
            raise HTTPException(status_code=404, detail={"code": "ITEM_NOT_FOUND"})
        if deleted.file_id:
            state.downloads.remove_file(deleted.file_id)
        await state.ws_hub.broadcast_desktop({"type": "item_deleted", "item_id": item_id})
        await state.ws_hub.broadcast_mobile(
            {"type": "item_deleted", "item_id": item_id},
            owner_device_id=deleted.owner_device_id,
        )
        return {"ok": True}

    @app.post("/api/desktop/panic-wipe", dependencies=[Depends(require_desktop)])
    async def desktop_panic_wipe():
        """Immediately erase all in-memory history, staged files, and active temp uploads."""
        for it in state.clipboard.history.list_for_desktop():
            if it.file_id:
                state.downloads.remove_file(it.file_id)
        state.clipboard.history.clear()
        state.uploads.cleanup_all()
        shutil.rmtree(state.staged_dir, ignore_errors=True)
        state.staged_dir.mkdir(parents=True, exist_ok=True)
        state.audit_log.record("PANIC_WIPE")
        await state.ws_hub.broadcast_desktop({"type": "feed_cleared", "audit_log": state.audit_log.list_events()})
        await state.ws_hub.broadcast_mobile({"type": "feed_cleared"})
        return {"ok": True}

    @app.get("/api/desktop/system", dependencies=[Depends(require_desktop)])
    async def desktop_system_status():
        active_port = state.https_port if state.https_active else state.port
        return {
            "mdns_host": get_mdns_hostname(),
            "context_menu_enabled": is_context_menu_enabled(),
            "startup_enabled": is_startup_enabled(),
            "firewall": check_windows_firewall_status(active_port),
            "tls": state.tls_status(),
            "audit_log": state.audit_log.list_events(),
        }

    @app.post("/api/desktop/tls/regenerate", dependencies=[Depends(require_desktop)])
    async def desktop_regenerate_tls():
        if state.on_regenerate_tls is not None:
            await asyncio.to_thread(state.on_regenerate_tls)
        else:
            state.ensure_tls_certificate(force_regenerate=True)
        state.audit_log.record("TLS_CERT_REGENERATED", detail=state.tls_status().get("short_fingerprint", ""))
        qr = state.current_qr_info()
        tls = state.tls_status()
        await state.ws_hub.broadcast_desktop(
            {
                "type": "settings_changed",
                "settings": state.settings.model_dump(),
                "lan_ip": state.lan_ip,
                "qr": qr,
                "tls": tls,
                "devices": state.pairing.list_devices(state.ws_hub.connected_device_ids()),
            }
        )
        return {"tls": tls, "qr": qr}

    @app.post("/api/desktop/system/integration", dependencies=[Depends(require_desktop)])
    async def desktop_system_integration(req: SystemIntegrationRequest):
        if req.context_menu_enabled is not None:
            set_context_menu_enabled(
                req.context_menu_enabled,
                state.app_command,
                icon_path=state.app_icon_path,
                label=req.context_menu_label or "Send with ClipBeam",
            )
        if req.startup_enabled is not None:
            set_startup_enabled(req.startup_enabled, state.app_command)
        return {
            "context_menu_enabled": is_context_menu_enabled(),
            "startup_enabled": is_startup_enabled(),
        }

    @app.websocket("/ws/desktop")
    async def desktop_websocket(websocket: WebSocket):
        state.ws_hub.bind_loop(asyncio.get_running_loop())
        host = websocket.client.host if websocket.client else ""
        origin = websocket.headers.get("origin", "")
        if host not in LOOPBACK_HOSTS or not _origin_is_loopback(origin):
            await websocket.close(code=4403)
            return
        await websocket.accept()
        try:
            raw_auth = await asyncio.wait_for(websocket.receive_text(), timeout=3.0)
            msg = json.loads(raw_auth)
            token = str(msg.get("token", "")) if isinstance(msg, dict) else ""
            if not token or not secrets.compare_digest(token, state.desktop_token):
                await websocket.close(code=4403)
                return
        except Exception:
            try:
                await websocket.close(code=4403)
            except Exception:
                pass
            return

        state.ws_hub.register_desktop(websocket)
        try:
            while True:
                raw_msg = await websocket.receive_text()
                try:
                    pkt = json.loads(raw_msg)
                    if isinstance(pkt, dict) and pkt.get("type") == "ping":
                        await websocket.send_text('{"type":"pong"}')
                except Exception:
                    pass
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            state.ws_hub.unregister_desktop(websocket)

    return app
