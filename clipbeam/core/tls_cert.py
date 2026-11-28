"""Self-signed ECDSA P-256 X.509 certificate generator and validator for local HTTPS Cafe Mode."""

from __future__ import annotations

import datetime as dt
import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


@dataclass
class TlsCertificateInfo:
    """Active local HTTPS certificate metadata and SHA-256 fingerprint."""

    cert_path: Path
    key_path: Path
    fingerprint_sha256: str
    short_fingerprint: str
    sans: list[str]
    not_after: float
    created: bool = False


def _format_fingerprint(digest_bytes: bytes) -> tuple[str, str]:
    pairs = [f"{b:02X}" for b in digest_bytes]
    full = ":".join(pairs)
    short = f"{':'.join(pairs[:4])} · {':'.join(pairs[4:8])}"
    return full, short


def _desired_sans(
    lan_ips: list[str],
    mdns_host: str,
) -> tuple[set[str], set[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    dns_names: set[str] = {"localhost"}
    clean_mdns = (mdns_host or "").strip().lower().rstrip(".")
    if clean_mdns:
        dns_names.add(clean_mdns)

    ip_addrs: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = {
        ipaddress.IPv4Address("127.0.0.1"),
        ipaddress.IPv6Address("::1"),
    }
    for raw_ip in lan_ips:
        candidate = (raw_ip or "").strip()
        if not candidate:
            continue
        try:
            ip_addrs.add(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return dns_names, ip_addrs


def _load_valid_cert(
    cert_path: Path,
    key_path: Path,
    dns_names: set[str],
    ip_addrs: set[ipaddress.IPv4Address | ipaddress.IPv6Address],
) -> TlsCertificateInfo | None:
    if not cert_path.is_file() or not key_path.is_file():
        return None
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    except Exception:
        return None

    now = dt.datetime.now(dt.timezone.utc)
    if cert.not_valid_after_utc <= now + dt.timedelta(days=7):
        return None

    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return None

    existing_dns = {d.lower() for d in san_ext.get_values_for_type(x509.DNSName)}
    existing_ips = set(san_ext.get_values_for_type(x509.IPAddress))
    if not dns_names.issubset(existing_dns) or not ip_addrs.issubset(existing_ips):
        return None

    full_fp, short_fp = _format_fingerprint(cert.fingerprint(hashes.SHA256()))
    sans_list = sorted(existing_dns) + sorted(str(ip) for ip in existing_ips)
    return TlsCertificateInfo(
        cert_path=cert_path,
        key_path=key_path,
        fingerprint_sha256=full_fp,
        short_fingerprint=short_fp,
        sans=sans_list,
        not_after=cert.not_valid_after_utc.timestamp(),
        created=False,
    )


def ensure_local_tls_cert(
    data_dir: Path,
    lan_ips: list[str],
    mdns_host: str,
    force_regenerate: bool = False,
) -> TlsCertificateInfo:
    """Return a valid ECDSA P-256 local HTTPS certificate, generating or rotating when needed."""
    tls_dir = Path(data_dir) / "tls"
    cert_path = tls_dir / "cert.pem"
    key_path = tls_dir / "key.pem"
    dns_names, ip_addrs = _desired_sans(lan_ips, mdns_host)

    if not force_regenerate:
        existing = _load_valid_cert(cert_path, key_path, dns_names, ip_addrs)
        if existing is not None:
            return existing

    tls_dir.mkdir(parents=True, exist_ok=True)
    private_key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    # Keep lifetime <= 365 days for Apple iOS Safari TLS trust requirements (398-day max)
    not_before = now - dt.timedelta(minutes=5)
    not_after = now + dt.timedelta(days=365)

    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ClipBeam"),
            x509.NameAttribute(NameOID.COMMON_NAME, "ClipBeam Local Bridge"),
        ]
    )
    san_entries: list[x509.GeneralName] = [x509.DNSName(d) for d in sorted(dns_names)]
    san_entries.extend(x509.IPAddress(ip) for ip in sorted(ip_addrs, key=str))

    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(private_key=private_key, algorithm=hashes.SHA256())
    )

    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)

    key_tmp = tls_dir / "key.pem.tmp"
    cert_tmp = tls_dir / "cert.pem.tmp"
    key_tmp.write_bytes(key_pem)
    try:
        os.chmod(key_tmp, 0o600)
    except OSError:
        pass
    os.replace(key_tmp, key_path)

    cert_tmp.write_bytes(cert_pem)
    os.replace(cert_tmp, cert_path)

    full_fp, short_fp = _format_fingerprint(cert.fingerprint(hashes.SHA256()))
    sans_list = sorted(dns_names) + sorted(str(ip) for ip in ip_addrs)
    return TlsCertificateInfo(
        cert_path=cert_path,
        key_path=key_path,
        fingerprint_sha256=full_fp,
        short_fingerprint=short_fp,
        sans=sans_list,
        not_after=not_after.timestamp(),
        created=True,
    )
