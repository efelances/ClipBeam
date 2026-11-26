"""Local LAN interface discovery, free port selection, and QR SVG rendering."""

from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
import sys
from io import BytesIO

import qrcode
import qrcode.image.svg
from pydantic import BaseModel

_VIRTUAL_PREFIXES = (
    "172.17.",
    "172.18.",
    "172.19.",
    "172.20.",
    "172.21.",
    "172.22.",
    "172.23.",
    "172.24.",
    "172.25.",
    "172.26.",
    "172.27.",
    "172.28.",
    "172.29.",
    "172.30.",
    "172.31.",
    "192.168.56.",  # VirtualBox Host-Only default
    "192.168.137.",  # Windows ICS / Hotspot
    "10.0.75.",  # Docker Desktop legacy
)


class NetworkInterface(BaseModel):
    """Candidate IPv4 network interface on the local machine."""

    name: str
    ip: str
    is_virtual: bool = False
    is_default: bool = False


def _default_outbound_ip() -> str | None:
    """Return the IPv4 address used for default outbound traffic without sending packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        return None
    return None


def _is_usable_ipv4(ip: str) -> bool:
    """Return True if ip is a non-loopback, non-link-local IPv4 address."""
    try:
        addr = ipaddress.IPv4Address(ip)
    except ipaddress.AddressValueError:
        return False
    return not addr.is_loopback and not addr.is_link_local and not addr.is_unspecified


def _guess_is_virtual(ip: str) -> bool:
    """Heuristically flag common virtual/VPN/container IPv4 ranges."""
    if ip.startswith(_VIRTUAL_PREFIXES):
        return True
    try:
        addr = ipaddress.IPv4Address(ip)
        # CGNAT 100.64.0.0/10 (Tailscale, carrier VPNs)
        if addr in ipaddress.IPv4Network("100.64.0.0/10"):
            return True
    except ipaddress.AddressValueError:
        return True
    return False


def list_lan_interfaces() -> list[NetworkInterface]:
    """Return candidate local IPv4 interfaces ordered with default non-virtual LAN first."""
    default_ip = _default_outbound_ip()
    seen: set[str] = set()
    candidates: list[NetworkInterface] = []

    def add_candidate(ip: str, name: str) -> None:
        if ip in seen or not _is_usable_ipv4(ip):
            return
        seen.add(ip)
        is_def = ip == default_ip
        is_virt = _guess_is_virtual(ip) and not is_def
        candidates.append(
            NetworkInterface(name=name, ip=ip, is_virtual=is_virt, is_default=is_def)
        )

    if default_ip:
        add_candidate(default_ip, "LAN (Default)")

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = str(info[4][0])
            add_candidate(ip, f"LAN ({ip})")
    except OSError:
        pass

    candidates.sort(key=lambda iface: (not iface.is_default, iface.is_virtual, iface.ip))
    return candidates


def pick_lan_ip(preferred_ip: str = "") -> str:
    """Select the active preferred IP if available, else best non-virtual LAN IP."""
    interfaces = list_lan_interfaces()
    if preferred_ip:
        for iface in interfaces:
            if iface.ip == preferred_ip:
                return iface.ip
    for iface in interfaces:
        if not iface.is_virtual:
            return iface.ip
    if interfaces:
        return interfaces[0].ip
    return "127.0.0.1"


def find_available_port(preferred_port: int = 47831) -> int:
    """Return preferred_port if bindable on 0.0.0.0, else an available ephemeral port."""
    for port in (preferred_port, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind(("0.0.0.0", port))
                return int(sock.getsockname()[1])
            except OSError:
                continue
    return preferred_port


def generate_qr_svg(url: str) -> str:
    """Render a crisp, scalable SVG QR code with no external image dependencies."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(url)
    qr.make(fit=True)
    img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    buf = BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8")


def get_mdns_hostname() -> str:
    """Return local mDNS .local hostname for resilient mobile bookmarks."""
    raw = socket.gethostname() or "clipbeam"
    clean = re.sub(r"[^a-zA-Z0-9-]", "-", raw).strip("-").lower() or "clipbeam"
    return f"{clean}.local"


def check_windows_firewall_status(port: int) -> dict:
    """Check whether Windows Defender Firewall has an inbound allow rule for ClipBeam or port."""
    if sys.platform != "win32":
        return {"checked": False, "allowed": True, "port": port}
    try:
        proc = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all", "dir=in"],
            capture_output=True,
            text=True,
            timeout=3.0,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = proc.stdout or ""
        allowed = ("ClipBeam" in out) or (f"LocalPort:                            {port}" in out) or (f" {port}\n" in out)
        return {"checked": True, "allowed": bool(allowed), "port": port}
    except Exception:
        return {"checked": False, "allowed": False, "port": port}
