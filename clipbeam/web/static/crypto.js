/* Zero-dependency pure-JS crypto for ClipBeam (SHA-256, HMAC, HKDF, RFC 8439 ChaCha20-Poly1305).
 * Runs in plain-HTTP mobile browsers (no crypto.subtle required) and Node.js tests.
 */
(function (root) {
  "use strict";

  const DIR_PC_TO_PHONE = 0x01;
  const DIR_PHONE_TO_PC = 0x02;

  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder();

  function utf8Encode(str) {
    return textEncoder.encode(str);
  }

  function utf8Decode(bytes) {
    return textDecoder.decode(bytes);
  }

  function randomBytes(length) {
    const out = new Uint8Array(length);
    if (typeof globalThis !== "undefined" && globalThis.crypto && globalThis.crypto.getRandomValues) {
      for (let off = 0; off < length; off += 65536) {
        const take = Math.min(65536, length - off);
        globalThis.crypto.getRandomValues(out.subarray(off, off + take));
      }
      return out;
    }
    if (typeof require === "function") {
      const nodeCrypto = require("crypto");
      return new Uint8Array(nodeCrypto.randomBytes(length));
    }
    throw new Error("Secure RNG unavailable");
  }

  function bytesToHex(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) {
      s += bytes[i].toString(16).padStart(2, "0");
    }
    return s;
  }

  function hexToBytes(hex) {
    if (hex.length % 2 !== 0) throw new Error("Invalid hex length");
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function bytesToB64Url(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    let b64;
    if (typeof btoa === "function") {
      b64 = btoa(bin);
    } else {
      b64 = Buffer.from(bytes).toString("base64");
    }
    return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function b64UrlToBytes(str) {
    let b64 = str.replace(/-/g, "+").replace(/_/g, "/");
    while (b64.length % 4 !== 0) b64 += "=";
    if (typeof atob === "function") {
      const bin = atob(b64);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    }
    return new Uint8Array(Buffer.from(b64, "base64"));
  }

  function concatBytes() {
    let total = 0;
    for (let i = 0; i < arguments.length; i++) total += arguments[i].length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (let i = 0; i < arguments.length; i++) {
      out.set(arguments[i], offset);
      offset += arguments[i].length;
    }
    return out;
  }

  function constantTimeEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  // ---- SHA-256 (FIPS 180-4) with incremental streaming ----
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function rotr32(v, n) {
    return (v >>> n) | (v << (32 - n));
  }

  class Sha256Hasher {
    constructor() {
      this._state = new Uint32Array([
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
      ]);
      this._buf = new Uint8Array(64);
      this._bufLen = 0;
      this._bytesTotal = 0n;
      this._w = new Uint32Array(64);
    }

    _compress(block, offset) {
      const w = this._w;
      for (let i = 0; i < 16; i++) {
        const j = offset + i * 4;
        w[i] =
          ((block[j] << 24) |
            (block[j + 1] << 16) |
            (block[j + 2] << 8) |
            block[j + 3]) >>>
          0;
      }
      for (let i = 16; i < 64; i++) {
        const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }

      const st = this._state;
      let a = st[0], b = st[1], c = st[2], d = st[3];
      let e = st[4], f = st[5], g = st[6], h = st[7];

      for (let i = 0; i < 64; i++) {
        const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;

        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }

      st[0] = (st[0] + a) >>> 0;
      st[1] = (st[1] + b) >>> 0;
      st[2] = (st[2] + c) >>> 0;
      st[3] = (st[3] + d) >>> 0;
      st[4] = (st[4] + e) >>> 0;
      st[5] = (st[5] + f) >>> 0;
      st[6] = (st[6] + g) >>> 0;
      st[7] = (st[7] + h) >>> 0;
    }

    update(data) {
      const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
      let offset = 0;
      let len = bytes.length;
      this._bytesTotal += BigInt(len);

      if (this._bufLen > 0) {
        const take = Math.min(64 - this._bufLen, len);
        this._buf.set(bytes.subarray(0, take), this._bufLen);
        this._bufLen += take;
        offset += take;
        len -= take;
        if (this._bufLen === 64) {
          this._compress(this._buf, 0);
          this._bufLen = 0;
        }
      }

      while (len >= 64) {
        this._compress(bytes, offset);
        offset += 64;
        len -= 64;
      }

      if (len > 0) {
        this._buf.set(bytes.subarray(offset, offset + len), 0);
        this._bufLen = len;
      }
      return this;
    }

    digest() {
      const bitLen = this._bytesTotal * 8n;
      const padBuf = new Uint8Array(128);
      padBuf.set(this._buf.subarray(0, this._bufLen), 0);
      let idx = this._bufLen;
      padBuf[idx++] = 0x80;
      if (idx > 56) {
        while (idx < 64) padBuf[idx++] = 0;
        this._compress(padBuf, 0);
        padBuf.fill(0);
        idx = 0;
      }
      while (idx < 56) padBuf[idx++] = 0;
      const view = new DataView(padBuf.buffer);
      view.setUint32(56, Number((bitLen >> 32n) & 0xffffffffn), false);
      view.setUint32(60, Number(bitLen & 0xffffffffn), false);
      this._compress(padBuf, 0);

      const out = new Uint8Array(32);
      const outView = new DataView(out.buffer);
      for (let i = 0; i < 8; i++) {
        outView.setUint32(i * 4, this._state[i], false);
      }
      return out;
    }
  }

  function sha256(data) {
    return new Sha256Hasher().update(data).digest();
  }

  function hmacSha256(key, data) {
    let k = key instanceof Uint8Array ? key : new Uint8Array(key);
    if (k.length > 64) k = sha256(k);
    const ipad = new Uint8Array(64);
    const opad = new Uint8Array(64);
    ipad.fill(0x36);
    opad.fill(0x5c);
    for (let i = 0; i < k.length; i++) {
      ipad[i] ^= k[i];
      opad[i] ^= k[i];
    }
    const inner = new Sha256Hasher().update(ipad).update(data).digest();
    return new Sha256Hasher().update(opad).update(inner).digest();
  }

  function hkdfSha256(ikm, salt, info, length) {
    const len = length || 32;
    const realSalt = salt && salt.length ? salt : new Uint8Array(32);
    const prk = hmacSha256(realSalt, ikm);
    const n = Math.ceil(len / 32);
    const out = new Uint8Array(n * 32);
    let t = new Uint8Array(0);
    for (let i = 1; i <= n; i++) {
      const counter = new Uint8Array([i]);
      t = hmacSha256(prk, concatBytes(t, info || new Uint8Array(0), counter));
      out.set(t, (i - 1) * 32);
    }
    return out.subarray(0, len);
  }

  // ---- ChaCha20 + Poly1305 (RFC 8439) ----
  function rotl32(v, n) {
    return ((v << n) | (v >>> (32 - n))) >>> 0;
  }

  function quarterRound(s, a, b, c, d) {
    s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 16);
    s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 12);
    s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 8);
    s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 7);
  }

  function readU32LE(bytes, off) {
    return (
      (bytes[off] |
        (bytes[off + 1] << 8) |
        (bytes[off + 2] << 16) |
        (bytes[off + 3] << 24)) >>>
      0
    );
  }

  function chacha20Block(key, counter, nonce12, outBlock) {
    const init = new Uint32Array(16);
    init[0] = 0x61707865;
    init[1] = 0x3320646e;
    init[2] = 0x79622d32;
    init[3] = 0x6b206574;
    for (let i = 0; i < 8; i++) init[4 + i] = readU32LE(key, i * 4);
    init[12] = counter >>> 0;
    init[13] = readU32LE(nonce12, 0);
    init[14] = readU32LE(nonce12, 4);
    init[15] = readU32LE(nonce12, 8);

    const x = new Uint32Array(init);
    for (let i = 0; i < 10; i++) {
      quarterRound(x, 0, 4, 8, 12);
      quarterRound(x, 1, 5, 9, 13);
      quarterRound(x, 2, 6, 10, 14);
      quarterRound(x, 3, 7, 11, 15);
      quarterRound(x, 0, 5, 10, 15);
      quarterRound(x, 1, 6, 11, 12);
      quarterRound(x, 2, 7, 8, 13);
      quarterRound(x, 3, 4, 9, 14);
    }

    for (let i = 0; i < 16; i++) {
      const v = (x[i] + init[i]) >>> 0;
      const o = i * 4;
      outBlock[o] = v & 0xff;
      outBlock[o + 1] = (v >>> 8) & 0xff;
      outBlock[o + 2] = (v >>> 16) & 0xff;
      outBlock[o + 3] = (v >>> 24) & 0xff;
    }
  }

  function chacha20Xor(key, initialCounter, nonce12, input) {
    const out = new Uint8Array(input.length);
    const block = new Uint8Array(64);
    let counter = initialCounter >>> 0;
    for (let off = 0; off < input.length; off += 64) {
      chacha20Block(key, counter, nonce12, block);
      counter = (counter + 1) >>> 0;
      const take = Math.min(64, input.length - off);
      for (let i = 0; i < take; i++) {
        out[off + i] = input[off + i] ^ block[i];
      }
    }
    return out;
  }

  // Fast 10x13-bit limb Poly1305 (exact IEEE-754 integer math, zero BigInt allocations)
  function poly1305Mac(oneTimeKey32, aad, ciphertext) {
    const k = new Uint8Array(16);
    k.set(oneTimeKey32.subarray(0, 16));
    k[3] &= 15;
    k[7] &= 15;
    k[11] &= 15;
    k[15] &= 15;
    k[4] &= 252;
    k[8] &= 252;
    k[12] &= 252;

    const r = new Int32Array(10);
    // Split 16 bytes (128 bits) into 10 x 13-bit limbs
    let bitBuf = 0;
    let bitCount = 0;
    let limbIdx = 0;
    for (let i = 0; i < 16; i++) {
      bitBuf |= k[i] << bitCount;
      bitCount += 8;
      while (bitCount >= 13 && limbIdx < 10) {
        r[limbIdx++] = bitBuf & 0x1fff;
        bitBuf >>>= 13;
        bitCount -= 13;
      }
    }
    if (limbIdx < 10) r[limbIdx] = bitBuf & 0x1fff;

    const r0 = r[0], r1 = r[1], r2 = r[2], r3 = r[3], r4 = r[4];
    const r5 = r[5], r6 = r[6], r7 = r[7], r8 = r[8], r9 = r[9];
    const s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5, s5 = r5 * 5;
    const s6 = r6 * 5, s7 = r7 * 5, s8 = r8 * 5, s9 = r[9] * 5;

    let h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;
    let h5 = 0, h6 = 0, h7 = 0, h8 = 0, h9 = 0;
    const blockBytes = new Uint8Array(16);

    function feed16(src, off, len) {
      if (len === 16) {
        for (let i = 0; i < 16; i++) blockBytes[i] = src[off + i];
      } else {
        blockBytes.fill(0);
        for (let i = 0; i < len; i++) blockBytes[i] = src[off + i];
      }

      // Unpack 16 bytes into 10 x 13-bit limbs and add hibit (1 << 128 => limb 9 += 1 << 11 = 2048)
      const b0 = blockBytes[0], b1 = blockBytes[1], b2 = blockBytes[2], b3 = blockBytes[3];
      const b4 = blockBytes[4], b5 = blockBytes[5], b6 = blockBytes[6], b7 = blockBytes[7];
      const b8 = blockBytes[8], b9 = blockBytes[9], b10 = blockBytes[10], b11 = blockBytes[11];
      const b12 = blockBytes[12], b13 = blockBytes[13], b14 = blockBytes[14], b15 = blockBytes[15];

      h0 += b0 | ((b1 & 0x1f) << 8);
      h1 += (b1 >>> 5) | (b2 << 3) | ((b3 & 0x03) << 11);
      h2 += (b3 >>> 2) | ((b4 & 0x7f) << 6);
      h3 += (b4 >>> 7) | (b5 << 1) | ((b6 & 0x0f) << 9);
      h4 += (b6 >>> 4) | (b7 << 4) | ((b8 & 0x01) << 12);
      h5 += (b8 >>> 1) | ((b9 & 0x3f) << 7);
      h6 += (b9 >>> 6) | (b10 << 2) | ((b11 & 0x07) << 10);
      h7 += (b11 >>> 3) | (b12 << 5);
      h8 += b13 | ((b14 & 0x1f) << 8);
      h9 += (b14 >>> 5) | (b15 << 3) | 2048;

      const d0 = h0*r0 + h1*s9 + h2*s8 + h3*s7 + h4*s6 + h5*s5 + h6*s4 + h7*s3 + h8*s2 + h9*s1;
      const d1 = h0*r1 + h1*r0 + h2*s9 + h3*s8 + h4*s7 + h5*s6 + h6*s5 + h7*s4 + h8*s3 + h9*s2;
      const d2 = h0*r2 + h1*r1 + h2*r0 + h3*s9 + h4*s8 + h5*s7 + h6*s6 + h7*s5 + h8*s4 + h9*s3;
      const d3 = h0*r3 + h1*r2 + h2*r1 + h3*r0 + h4*s9 + h5*s8 + h6*s7 + h7*s6 + h8*s5 + h9*s4;
      const d4 = h0*r4 + h1*r3 + h2*r2 + h3*r1 + h4*r0 + h5*s9 + h6*s8 + h7*s7 + h8*s6 + h9*s5;
      const d5 = h0*r5 + h1*r4 + h2*r3 + h3*r2 + h4*r1 + h5*r0 + h6*s9 + h7*s8 + h8*s7 + h9*s6;
      const d6 = h0*r6 + h1*r5 + h2*r4 + h3*r3 + h4*r2 + h5*r1 + h6*r0 + h7*s9 + h8*s8 + h9*s7;
      const d7 = h0*r7 + h1*r6 + h2*r5 + h3*r4 + h4*r3 + h5*r2 + h6*r1 + h7*r0 + h8*s9 + h9*s8;
      const d8 = h0*r8 + h1*r7 + h2*r6 + h3*r5 + h4*r4 + h5*r3 + h6*r2 + h7*r1 + h8*r0 + h9*s9;
      const d9 = h0*r9 + h1*r8 + h2*r7 + h3*r6 + h4*r5 + h5*r4 + h6*r3 + h7*r2 + h8*r1 + h9*r0;

      let c;
      c = Math.floor(d0 / 8192); h0 = d0 - c * 8192;
      let t1 = d1 + c; c = Math.floor(t1 / 8192); h1 = t1 - c * 8192;
      let t2 = d2 + c; c = Math.floor(t2 / 8192); h2 = t2 - c * 8192;
      let t3 = d3 + c; c = Math.floor(t3 / 8192); h3 = t3 - c * 8192;
      let t4 = d4 + c; c = Math.floor(t4 / 8192); h4 = t4 - c * 8192;
      let t5 = d5 + c; c = Math.floor(t5 / 8192); h5 = t5 - c * 8192;
      let t6 = d6 + c; c = Math.floor(t6 / 8192); h6 = t6 - c * 8192;
      let t7 = d7 + c; c = Math.floor(t7 / 8192); h7 = t7 - c * 8192;
      let t8 = d8 + c; c = Math.floor(t8 / 8192); h8 = t8 - c * 8192;
      let t9 = d9 + c; c = Math.floor(t9 / 8192); h9 = t9 - c * 8192;
      h0 += c * 5;
      c = h0 >>> 13; h0 &= 0x1fff;
      h1 += c;
    }

    for (let off = 0; off < aad.length; off += 16) {
      feed16(aad, off, Math.min(16, aad.length - off));
    }
    for (let off = 0; off < ciphertext.length; off += 16) {
      feed16(ciphertext, off, Math.min(16, ciphertext.length - off));
    }

    const lenBlock = new Uint8Array(16);
    const ldv = new DataView(lenBlock.buffer);
    ldv.setUint32(0, aad.length >>> 0, true);
    ldv.setUint32(4, Math.floor(aad.length / 0x100000000) >>> 0, true);
    ldv.setUint32(8, ciphertext.length >>> 0, true);
    ldv.setUint32(12, Math.floor(ciphertext.length / 0x100000000) >>> 0, true);
    feed16(lenBlock, 0, 16);

    // Full carry propagation before final mod (2^130 - 5) reduction
    let c;
    c = h1 >>> 13; h1 &= 0x1fff; h2 += c;
    c = h2 >>> 13; h2 &= 0x1fff; h3 += c;
    c = h3 >>> 13; h3 &= 0x1fff; h4 += c;
    c = h4 >>> 13; h4 &= 0x1fff; h5 += c;
    c = h5 >>> 13; h5 &= 0x1fff; h6 += c;
    c = h6 >>> 13; h6 &= 0x1fff; h7 += c;
    c = h7 >>> 13; h7 &= 0x1fff; h8 += c;
    c = h8 >>> 13; h8 &= 0x1fff; h9 += c;
    c = h9 >>> 13; h9 &= 0x1fff; h0 += c * 5;
    c = h0 >>> 13; h0 &= 0x1fff; h1 += c;

    // Compute g = h + 5 - 2^130
    let g0 = h0 + 5; c = g0 >>> 13; g0 &= 0x1fff;
    let g1 = h1 + c; c = g1 >>> 13; g1 &= 0x1fff;
    let g2 = h2 + c; c = g2 >>> 13; g2 &= 0x1fff;
    let g3 = h3 + c; c = g3 >>> 13; g3 &= 0x1fff;
    let g4 = h4 + c; c = g4 >>> 13; g4 &= 0x1fff;
    let g5 = h5 + c; c = g5 >>> 13; g5 &= 0x1fff;
    let g6 = h6 + c; c = g6 >>> 13; g6 &= 0x1fff;
    let g7 = h7 + c; c = g7 >>> 13; g7 &= 0x1fff;
    let g8 = h8 + c; c = g8 >>> 13; g8 &= 0x1fff;
    let g9 = h9 + c - 8192;

    // Select g if g9 >= 0, else h
    const mask = (g9 >>> 31) - 1; // 0xffffffff if g9 >= 0, else 0
    const nmask = ~mask;
    h0 = (h0 & nmask) | (g0 & mask);
    h1 = (h1 & nmask) | (g1 & mask);
    h2 = (h2 & nmask) | (g2 & mask);
    h3 = (h3 & nmask) | (g3 & mask);
    h4 = (h4 & nmask) | (g4 & mask);
    h5 = (h5 & nmask) | (g5 & mask);
    h6 = (h6 & nmask) | (g6 & mask);
    h7 = (h7 & nmask) | (g7 & mask);
    h8 = (h8 & nmask) | (g8 & mask);
    h9 = (h9 & nmask) | (g9 & mask);

    // Pack 10 x 13-bit limbs into 16 bytes + oneTimeKey32[16..31] mod 2^128
    const limbs = [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9];
    const hBytes = new Uint8Array(16);
    let accBits = 0;
    let accCount = 0;
    let outIdx = 0;
    for (let i = 0; i < 10 && outIdx < 16; i++) {
      accBits |= limbs[i] << accCount;
      accCount += 13;
      while (accCount >= 8 && outIdx < 16) {
        hBytes[outIdx++] = accBits & 0xff;
        accBits >>>= 8;
        accCount -= 8;
      }
    }

    const tag = new Uint8Array(16);
    let carry = 0;
    for (let i = 0; i < 16; i++) {
      const sum = hBytes[i] + oneTimeKey32[16 + i] + carry;
      tag[i] = sum & 0xff;
      carry = sum >>> 8;
    }
    return tag;
  }

  function chacha20Poly1305Encrypt(key, nonce12, plaintext, aad) {
    if (key.length !== 32) throw new Error("Key must be 32 bytes");
    if (nonce12.length !== 12) throw new Error("Nonce must be 12 bytes");
    const realAad = aad || new Uint8Array(0);
    const otKeyBlock = new Uint8Array(64);
    chacha20Block(key, 0, nonce12, otKeyBlock);
    const otKey = otKeyBlock.subarray(0, 32);
    const ct = chacha20Xor(key, 1, nonce12, plaintext);
    const tag = poly1305Mac(otKey, realAad, ct);
    const out = new Uint8Array(ct.length + 16);
    out.set(ct, 0);
    out.set(tag, ct.length);
    return out;
  }

  function chacha20Poly1305Decrypt(key, nonce12, ctTag, aad) {
    if (key.length !== 32) throw new Error("Key must be 32 bytes");
    if (nonce12.length !== 12) throw new Error("Nonce must be 12 bytes");
    if (ctTag.length < 16) throw new Error("Ciphertext too short");
    const realAad = aad || new Uint8Array(0);
    const ct = ctTag.subarray(0, ctTag.length - 16);
    const tag = ctTag.subarray(ctTag.length - 16);
    const otKeyBlock = new Uint8Array(64);
    chacha20Block(key, 0, nonce12, otKeyBlock);
    const expectedTag = poly1305Mac(otKeyBlock.subarray(0, 32), realAad, ct);
    if (!constantTimeEqual(tag, expectedTag)) {
      throw new Error("Invalid authentication tag");
    }
    return chacha20Xor(key, 1, nonce12, ct);
  }

  function aeadEncrypt(key, direction, counter, plaintext, aad) {
    const nonce = new Uint8Array(12);
    nonce[0] = direction & 0xff;
    nonce.set(randomBytes(3), 1);
    const dv = new DataView(nonce.buffer);
    dv.setBigUint64(4, BigInt(counter), false);
    const ctTag = chacha20Poly1305Encrypt(key, nonce, plaintext, aad);
    const out = new Uint8Array(12 + ctTag.length);
    out.set(nonce, 0);
    out.set(ctTag, 12);
    return out;
  }

  function aeadDecrypt(key, blob, expectedDirection, aad) {
    if (blob.length < 28) throw new Error("Blob too short");
    const nonce = blob.subarray(0, 12);
    if (nonce[0] !== (expectedDirection & 0xff)) {
      throw new Error("Unexpected packet direction");
    }
    const dv = new DataView(nonce.buffer, nonce.byteOffset, 12);
    const counter = dv.getBigUint64(4, false);
    const plaintext = chacha20Poly1305Decrypt(key, nonce, blob.subarray(12), aad);
    return { plaintext: plaintext, counter: Number(counter) };
  }

  const api = {
    DIR_PC_TO_PHONE: DIR_PC_TO_PHONE,
    DIR_PHONE_TO_PC: DIR_PHONE_TO_PC,
    utf8Encode: utf8Encode,
    utf8Decode: utf8Decode,
    randomBytes: randomBytes,
    bytesToHex: bytesToHex,
    hexToBytes: hexToBytes,
    bytesToB64Url: bytesToB64Url,
    b64UrlToBytes: b64UrlToBytes,
    concatBytes: concatBytes,
    constantTimeEqual: constantTimeEqual,
    Sha256Hasher: Sha256Hasher,
    sha256: sha256,
    hmacSha256: hmacSha256,
    hkdfSha256: hkdfSha256,
    chacha20Poly1305Encrypt: chacha20Poly1305Encrypt,
    chacha20Poly1305Decrypt: chacha20Poly1305Decrypt,
    aeadEncrypt: aeadEncrypt,
    aeadDecrypt: aeadDecrypt,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.ClipBeamCrypto = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
