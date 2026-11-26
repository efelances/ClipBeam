"""Python <-> JavaScript cryptography interoperability and RFC 8439 tests."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from clipbeam.core.crypto_pair import (
    DIR_PC_TO_PHONE,
    DIR_PHONE_TO_PC,
    CryptoError,
    aead_decrypt,
    aead_encrypt,
    hkdf_sha256,
    hmac_sha256,
)

CRYPTO_JS_PATH = Path(__file__).resolve().parents[1] / "clipbeam" / "web" / "static" / "crypto.js"


def _run_node(script: str, payload: dict) -> dict:
    proc = subprocess.run(
        ["node", "-e", script],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=True,
        env={**os.environ, "CRYPTO_JS": str(CRYPTO_JS_PATH)},
    )
    return json.loads(proc.stdout)


def test_rfc8439_chacha20_poly1305_vector_in_js():
    # RFC 8439 Section 2.8.2 test vector
    key_hex = "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0"
    nonce_hex = "000000000102030405060708"
    aad_hex = "f33388860000000000004e91"
    pt_hex = (
        "496e7465726e65742d4472616674732061726520647261667420646f63756d65"
        "6e74732076616c696420666f722061206d6178696d756d206f6620736978206d"
        "6f6e74687320616e64206d617920626520757064617465642c207265706c6163"
        "65642c206f72206f62736f6c65746564206279206f7468657220646f63756d65"
        "6e747320617420616e792074696d652e20497420697320696e617070726f7072"
        "6961746520746f2075736520496e7465726e65742d4472616674732061732072"
        "65666572656e6365206d6174657269616c206f7220746f206369746520746865"
        "6d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67"
        "726573732e2fe2809d"
    )
    expected_ct_tag = ChaCha20Poly1305(bytes.fromhex(key_hex)).encrypt(
        bytes.fromhex(nonce_hex), bytes.fromhex(pt_hex), bytes.fromhex(aad_hex)
    )
    expected_tag_hex = "eead9d67890cbb22392336fea1851f38"

    script = r"""
    const fs = require("fs");
    const c = require(process.env.CRYPTO_JS);
    const data = JSON.parse(fs.readFileSync(0, "utf8"));
    const out = c.chacha20Poly1305Encrypt(
      c.hexToBytes(data.key),
      c.hexToBytes(data.nonce),
      c.hexToBytes(data.pt),
      c.hexToBytes(data.aad)
    );
    const dec = c.chacha20Poly1305Decrypt(
      c.hexToBytes(data.key),
      c.hexToBytes(data.nonce),
      out,
      c.hexToBytes(data.aad)
    );
    console.log(JSON.stringify({
      ctTag: c.bytesToHex(out),
      pt: c.bytesToHex(dec)
    }));
    """
    res = _run_node(script, {"key": key_hex, "nonce": nonce_hex, "aad": aad_hex, "pt": pt_hex})
    assert res["ctTag"] == expected_ct_tag.hex()
    assert res["ctTag"].endswith(expected_tag_hex)
    assert res["pt"] == pt_hex


def test_python_and_js_hkdf_hmac_sha256_streaming_match():
    ikm = os.urandom(32)
    salt = b"pair-123456"
    info = b"clipbeam-pair-v1:654321"
    chunks = [os.urandom(70000), os.urandom(12345), b"ClipBeam\xf0\x9f\x93\xb7"]

    py_sha = hashlib.sha256(b"".join(chunks)).hexdigest()
    py_hmac = hmac_sha256(ikm, b"".join(chunks)).hex()
    py_hkdf = hkdf_sha256(ikm, salt, info, 32).hex()

    script = r"""
    const fs = require("fs");
    const c = require(process.env.CRYPTO_JS);
    const data = JSON.parse(fs.readFileSync(0, "utf8"));
    const h = new c.Sha256Hasher();
    const parts = data.chunks.map((x) => c.hexToBytes(x));
    for (const p of parts) h.update(p);
    const joined = c.concatBytes(...parts);
    const hm = c.hmacSha256(c.hexToBytes(data.ikm), joined);
    const hk = c.hkdfSha256(c.hexToBytes(data.ikm), c.hexToBytes(data.salt), c.hexToBytes(data.info), 32);
    console.log(JSON.stringify({
      sha: c.bytesToHex(h.digest()),
      hmac: c.bytesToHex(hm),
      hkdf: c.bytesToHex(hk)
    }));
    """
    res = _run_node(
        script,
        {
            "ikm": ikm.hex(),
            "salt": salt.hex(),
            "info": info.hex(),
            "chunks": [ch.hex() for ch in chunks],
        },
    )
    assert res["sha"] == py_sha
    assert res["hmac"] == py_hmac
    assert res["hkdf"] == py_hkdf


def test_python_js_aead_bidirectional_interop_and_rejection():
    key = os.urandom(32)
    aad = b"dev-1|chunk|up-9|0"
    samples = [
        b"",
        "Merhaba Türkçe emoji 🎉".encode("utf-8"),
        os.urandom(65537),
        os.urandom(1024 * 1024),
    ]

    for idx, pt in enumerate(samples):
        # Python -> JS
        py_blob = aead_encrypt(key, DIR_PC_TO_PHONE, idx + 1, pt, aad)
        script_dec = r"""
        const fs = require("fs");
        const c = require(process.env.CRYPTO_JS);
        const d = JSON.parse(fs.readFileSync(0, "utf8"));
        const res = c.aeadDecrypt(c.hexToBytes(d.key), c.hexToBytes(d.blob), d.dir, c.hexToBytes(d.aad));
        console.log(JSON.stringify({pt: c.bytesToHex(res.plaintext), counter: res.counter}));
        """
        res = _run_node(
            script_dec,
            {"key": key.hex(), "blob": py_blob.hex(), "dir": DIR_PC_TO_PHONE, "aad": aad.hex()},
        )
        assert res["pt"] == pt.hex()
        assert res["counter"] == idx + 1

        # JS -> Python
        script_enc = r"""
        const fs = require("fs");
        const c = require(process.env.CRYPTO_JS);
        const d = JSON.parse(fs.readFileSync(0, "utf8"));
        const blob = c.aeadEncrypt(c.hexToBytes(d.key), d.dir, d.counter, c.hexToBytes(d.pt), c.hexToBytes(d.aad));
        console.log(JSON.stringify({blob: c.bytesToHex(blob)}));
        """
        res_enc = _run_node(
            script_enc,
            {"key": key.hex(), "dir": DIR_PHONE_TO_PC, "counter": idx + 10, "pt": pt.hex(), "aad": aad.hex()},
        )
        dec_pt, dec_ctr = aead_decrypt(key, bytes.fromhex(res_enc["blob"]), DIR_PHONE_TO_PC, aad)
        assert dec_pt == pt
        assert dec_ctr == idx + 10

        with pytest.raises(CryptoError):
            aead_decrypt(key, bytes.fromhex(res_enc["blob"]), DIR_PC_TO_PHONE, aad)
        with pytest.raises(CryptoError):
            aead_decrypt(key, bytes.fromhex(res_enc["blob"]), DIR_PHONE_TO_PC, b"wrong-aad")
