"""Tests for local smart secret guard, OTP/phone/URL metadata, and security audit log."""

from __future__ import annotations

from clipbeam.core.security import SecurityAuditLog, detect_sensitive_secret, extract_smart_metadata


def test_detect_sensitive_secrets():
    assert detect_sensitive_secret("-----BEGIN RSA PRIVATE KEY-----\nMIIE...") == "private_key"
    assert detect_sensitive_secret("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz1234") == "api_key"
    assert detect_sensitive_secret("ghp_1234567890abcdef1234567890abcdef") == "api_key"
    assert detect_sensitive_secret("AKIAIOSFODNN7EXAMPLE") == "api_key"

    # Valid Luhn (standard Visa test number 4111...)
    assert detect_sensitive_secret("Kart: 4111 1111 1111 1111") == "credit_card"
    # Invalid Luhn should NOT false-positive
    assert detect_sensitive_secret("Sipariş numarası 4111 1111 1111 1112") is None

    # Valid Turkish IBAN (mod-97 == 1)
    assert detect_sensitive_secret("TR33 0006 1005 1978 6457 8413 26") == "iban"
    # Invalid IBAN mod-97
    assert detect_sensitive_secret("TR33 0006 1005 1978 6457 8413 27") is None

    assert detect_sensitive_secret("Normal merhaba metni 12345") is None


def test_extract_smart_metadata():
    meta_otp = extract_smart_metadata("Banka doğrulama kodunuz: 482910")
    assert meta_otp["otp_code"] == "482910"
    assert meta_otp["is_url"] is False

    meta_solo = extract_smart_metadata("739201")
    assert meta_solo["otp_code"] == "739201"

    meta_phone = extract_smart_metadata("+90 532 123 45 67")
    assert meta_phone["phone_number"] == "+905321234567"

    meta_js = extract_smart_metadata("javascript:alert(1)")
    assert meta_js["is_url"] is False

    meta_url = extract_smart_metadata("https://github.com/efelances/ClipBeam")
    assert meta_url["is_url"] is True


def test_security_audit_log_ring_buffer():
    log = SecurityAuditLog(maxlen=3)
    for i in range(5):
        log.record("PIN_FAILED", ip=f"192.168.1.{i}", detail=f"try {i}")
    events = log.list_events()
    assert len(events) == 3
    assert events[0]["detail"] == "try 4"
    log.clear()
    assert log.list_events() == []
