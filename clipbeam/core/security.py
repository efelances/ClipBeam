"""Local smart secret detection, content metadata extraction, and sanitized security audit log."""

from __future__ import annotations

import re
import threading
import time
from collections import deque
from typing import Any

_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_API_KEY_RE = re.compile(
    r"(?:\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b"
    r"|\bghp_[A-Za-z0-9]{24,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{24,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bAIza[0-9A-Za-z_-]{30,}\b"
    r"|\bxox[baprs]-[0-9A-Za-z-]{16,}\b"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b)"
)
_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_IBAN_CANDIDATE_RE = re.compile(r"\b[A-Za-z]{2}\d{2}[A-Za-z0-9 ]{11,32}\b")

_URL_RE = re.compile(r"^https?://\S+$", re.IGNORECASE)
_OTP_STANDALONE_RE = re.compile(r"^\s*(\d{4,8})\s*$")
_OTP_CONTEXT_RE = re.compile(
    r"(?:otp|code|kod|doğrulama|dogrulama|pin|passcode|verification|tan|código|codigo)\D{0,24}(\d{4,8})\b",
    re.IGNORECASE,
)
_PHONE_RE = re.compile(r"^\s*((?:\+|00)?\d[\d\s().-]{7,18}\d)\s*$")


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _iban_valid(raw: str) -> bool:
    cleaned = re.sub(r"\s+", "", raw).upper()
    if not (15 <= len(cleaned) <= 34):
        return False
    if not cleaned[:2].isalpha() or not cleaned[2:4].isdigit():
        return False
    if not cleaned.isalnum():
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    remainder = 0
    for ch in rearranged:
        if ch.isdigit():
            remainder = (remainder * 10 + (ord(ch) - 48)) % 97
        else:
            val = ord(ch) - 55  # A=10 .. Z=35
            remainder = (remainder * 100 + val) % 97
    return remainder == 1


def detect_sensitive_secret(text: str) -> str | None:
    """Detect high-risk secrets locally without network calls."""
    if not text:
        return None
    if _PEM_RE.search(text):
        return "private_key"
    if _API_KEY_RE.search(text):
        return "api_key"
    for m in _CARD_CANDIDATE_RE.finditer(text):
        digits = re.sub(r"[ -]", "", m.group(0))
        if _luhn_valid(digits):
            return "credit_card"
    for m in _IBAN_CANDIDATE_RE.finditer(text):
        if _iban_valid(m.group(0)):
            return "iban"
    return None


def extract_smart_metadata(text: str) -> dict[str, Any]:
    """Extract safe link flag, OTP code, and dialable phone number from copied text."""
    stripped = (text or "").strip()
    is_url = bool(_URL_RE.match(stripped))

    otp_code: str | None = None
    if len(stripped) <= 300:
        m_ctx = _OTP_CONTEXT_RE.search(stripped)
        if m_ctx:
            otp_code = m_ctx.group(1)
        else:
            m_solo = _OTP_STANDALONE_RE.match(stripped)
            if m_solo:
                otp_code = m_solo.group(1)

    phone_number: str | None = None
    if not is_url and len(stripped) <= 32:
        m_ph = _PHONE_RE.match(stripped)
        if m_ph:
            digits = re.sub(r"\D", "", m_ph.group(1))
            if 9 <= len(digits) <= 15 and (stripped.startswith("+") or stripped.startswith("0")):
                phone_number = re.sub(r"[\s().-]+", "", m_ph.group(1))

    return {
        "is_url": is_url,
        "otp_code": otp_code,
        "phone_number": phone_number,
    }


class SecurityAuditLog:
    """In-memory ring buffer for sanitized security events (never logs secrets or clipboard data)."""

    def __init__(self, maxlen: int = 50) -> None:
        self._lock = threading.RLock()
        self._events: deque[dict[str, Any]] = deque(maxlen=maxlen)

    def record(self, event: str, ip: str = "", detail: str = "") -> None:
        clean_detail = "".join(ch for ch in (detail or "") if ch.isprintable())[:120]
        entry = {
            "ts": time.time(),
            "event": event,
            "ip": ip,
            "detail": clean_detail,
        }
        with self._lock:
            self._events.appendleft(entry)

    def list_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events)

    def clear(self) -> None:
        with self._lock:
            self._events.clear()
