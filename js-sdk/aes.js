/*
 * Minimal, dependency-free AES-256 with CBC decryption and NO padding removal.
 *
 * Why not WebCrypto? crypto.subtle's AES-CBC always applies/strips PKCS#7
 * padding and throws on "invalid" padding. The fos engine does not use PKCS#7:
 * it pads the last plaintext block with os.urandom up to block_size and records
 * the real length (data_size) separately. So we need raw CBC that returns every
 * decrypted byte and lets the caller slice to data_size. Hence this small impl.
 *
 * Tables (S-box etc.) are generated at runtime from GF(2^8) arithmetic, so there
 * are no giant hardcoded arrays to get wrong. Verified against the FIPS-197
 * AES-256 known-answer vector and against the fos engine's own output.
 *
 * Exposes (both as ES module exports and on globalThis.AranAES):
 *   deriveKey256(str)               -> Uint8Array(32)   (repeat/truncate like the engine)
 *   strBytes(str)                   -> Uint8Array       (UTF-8)
 *   new AesCbc(key32 | Uint8Array)  -> { decryptNoPad(iv16, cipherBytes) }
 */
(function (root) {
  'use strict';

  function xtime(a) {
    return ((a << 1) ^ (((a >> 7) & 1) * 0x1b)) & 0xff;
  }
  function gmul(a, b) {
    let r = 0;
    for (let i = 0; i < 8; i++) {
      if (b & 1) r ^= a;
      const hi = a & 0x80;
      a = (a << 1) & 0xff;
      if (hi) a ^= 0x1b;
      b >>= 1;
    }
    return r & 0xff;
  }

  // --- GF(2^8) log/antilog tables (generator 0x03) ---
  const EXP = new Uint8Array(256);
  const LOG = new Uint8Array(256);
  (function () {
    let a = 1;
    for (let i = 0; i < 255; i++) {
      EXP[i] = a;
      LOG[a] = i;
      a = (a ^ xtime(a)) & 0xff; // a *= 3
    }
  })();

  function rotl8(x, n) {
    return ((x << n) | (x >> (8 - n))) & 0xff;
  }

  // --- S-box / inverse S-box ---
  const SBOX = new Uint8Array(256);
  const INV_SBOX = new Uint8Array(256);
  (function () {
    for (let a = 0; a < 256; a++) {
      const inv = a === 0 ? 0 : EXP[(255 - LOG[a]) % 255];
      const s =
        inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63;
      SBOX[a] = s & 0xff;
    }
    for (let i = 0; i < 256; i++) INV_SBOX[SBOX[i]] = i;
  })();

  // --- precomputed multiply-by-{9,11,13,14} tables for InvMixColumns ---
  const M9 = new Uint8Array(256);
  const M11 = new Uint8Array(256);
  const M13 = new Uint8Array(256);
  const M14 = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    M9[i] = gmul(i, 9);
    M11[i] = gmul(i, 11);
    M13[i] = gmul(i, 13);
    M14[i] = gmul(i, 14);
  }

  const RCON = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d,
  ];

  // AES-256 key schedule -> 60 words (each 4 bytes), flattened to Uint8Array(240).
  function keyExpansion256(key) {
    const Nk = 8;
    const Nr = 14;
    const Nb = 4;
    const total = Nb * (Nr + 1); // 60 words
    const w = new Uint8Array(total * 4);
    w.set(key.subarray(0, 32), 0);
    const t = new Uint8Array(4);
    for (let i = Nk; i < total; i++) {
      const p = (i - 1) * 4;
      t[0] = w[p];
      t[1] = w[p + 1];
      t[2] = w[p + 2];
      t[3] = w[p + 3];
      if (i % Nk === 0) {
        // RotWord
        const tmp = t[0];
        t[0] = t[1];
        t[1] = t[2];
        t[2] = t[3];
        t[3] = tmp;
        // SubWord
        t[0] = SBOX[t[0]];
        t[1] = SBOX[t[1]];
        t[2] = SBOX[t[2]];
        t[3] = SBOX[t[3]];
        t[0] ^= RCON[i / Nk - 1];
      } else if (i % Nk === 4) {
        // Nk > 6: extra SubWord
        t[0] = SBOX[t[0]];
        t[1] = SBOX[t[1]];
        t[2] = SBOX[t[2]];
        t[3] = SBOX[t[3]];
      }
      const q = i * 4;
      const r = (i - Nk) * 4;
      w[q] = w[r] ^ t[0];
      w[q + 1] = w[r + 1] ^ t[1];
      w[q + 2] = w[r + 2] ^ t[2];
      w[q + 3] = w[r + 3] ^ t[3];
    }
    return w;
  }

  // Decrypt one 16-byte block in place into `out` (length 16). state[r + 4c].
  function invCipherBlock(input, inOff, w, out) {
    const Nr = 14;
    const s = out; // reuse caller buffer as state
    for (let i = 0; i < 16; i++) s[i] = input[inOff + i];

    // AddRoundKey(Nr)
    let rk = Nr * 16;
    for (let i = 0; i < 16; i++) s[i] ^= w[rk + i];

    for (let round = Nr - 1; round >= 1; round--) {
      invShiftRows(s);
      for (let i = 0; i < 16; i++) s[i] = INV_SBOX[s[i]];
      rk = round * 16;
      for (let i = 0; i < 16; i++) s[i] ^= w[rk + i];
      invMixColumns(s);
    }
    invShiftRows(s);
    for (let i = 0; i < 16; i++) s[i] = INV_SBOX[s[i]];
    for (let i = 0; i < 16; i++) s[i] ^= w[i]; // AddRoundKey(0)
  }

  // InvShiftRows: row r is cyclically shifted right by r. state index = 4c + r.
  function invShiftRows(s) {
    let t;
    // row 1: shift right 1  -> (c) gets (c-1)
    t = s[13];
    s[13] = s[9];
    s[9] = s[5];
    s[5] = s[1];
    s[1] = t;
    // row 2: shift right 2
    t = s[2];
    s[2] = s[10];
    s[10] = t;
    t = s[6];
    s[6] = s[14];
    s[14] = t;
    // row 3: shift right 3 == left 1
    t = s[3];
    s[3] = s[7];
    s[7] = s[11];
    s[11] = s[15];
    s[15] = t;
  }

  function invMixColumns(s) {
    for (let c = 0; c < 4; c++) {
      const i = c * 4;
      const a0 = s[i],
        a1 = s[i + 1],
        a2 = s[i + 2],
        a3 = s[i + 3];
      s[i] = M14[a0] ^ M11[a1] ^ M13[a2] ^ M9[a3];
      s[i + 1] = M9[a0] ^ M14[a1] ^ M11[a2] ^ M13[a3];
      s[i + 2] = M13[a0] ^ M9[a1] ^ M14[a2] ^ M11[a3];
      s[i + 3] = M11[a0] ^ M13[a1] ^ M9[a2] ^ M14[a3];
    }
  }

  function AesCbc(key) {
    if (!(this instanceof AesCbc)) return new AesCbc(key);
    if (key.length !== 32) throw new Error('AesCbc: key must be 32 bytes (AES-256)');
    this.w = keyExpansion256(key);
  }
  // Decrypt CBC with the given IV, returning ALL plaintext bytes (no padding removal).
  // cipher.length must be a multiple of 16.
  AesCbc.prototype.decryptNoPad = function (iv, cipher) {
    if (cipher.length % 16 !== 0) {
      throw new Error('AesCbc: ciphertext length not a multiple of 16');
    }
    const out = new Uint8Array(cipher.length);
    const block = new Uint8Array(16);
    // prev starts as IV; then prev = previous ciphertext block
    let prev0 = iv[0], prev1 = iv[1], prev2 = iv[2], prev3 = iv[3],
      prev4 = iv[4], prev5 = iv[5], prev6 = iv[6], prev7 = iv[7],
      prev8 = iv[8], prev9 = iv[9], prev10 = iv[10], prev11 = iv[11],
      prev12 = iv[12], prev13 = iv[13], prev14 = iv[14], prev15 = iv[15];
    for (let off = 0; off < cipher.length; off += 16) {
      invCipherBlock(cipher, off, this.w, block);
      out[off] = block[0] ^ prev0;
      out[off + 1] = block[1] ^ prev1;
      out[off + 2] = block[2] ^ prev2;
      out[off + 3] = block[3] ^ prev3;
      out[off + 4] = block[4] ^ prev4;
      out[off + 5] = block[5] ^ prev5;
      out[off + 6] = block[6] ^ prev6;
      out[off + 7] = block[7] ^ prev7;
      out[off + 8] = block[8] ^ prev8;
      out[off + 9] = block[9] ^ prev9;
      out[off + 10] = block[10] ^ prev10;
      out[off + 11] = block[11] ^ prev11;
      out[off + 12] = block[12] ^ prev12;
      out[off + 13] = block[13] ^ prev13;
      out[off + 14] = block[14] ^ prev14;
      out[off + 15] = block[15] ^ prev15;
      prev0 = cipher[off]; prev1 = cipher[off + 1]; prev2 = cipher[off + 2]; prev3 = cipher[off + 3];
      prev4 = cipher[off + 4]; prev5 = cipher[off + 5]; prev6 = cipher[off + 6]; prev7 = cipher[off + 7];
      prev8 = cipher[off + 8]; prev9 = cipher[off + 9]; prev10 = cipher[off + 10]; prev11 = cipher[off + 11];
      prev12 = cipher[off + 12]; prev13 = cipher[off + 13]; prev14 = cipher[off + 14]; prev15 = cipher[off + 15];
    }
    return out;
  };

  function strBytes(str) {
    return new TextEncoder().encode(str);
  }

  // Engine key derivation: repeat the key bytes then truncate to 32 (AES-256).
  // Accepts a string (UTF-8 encoded) or raw key bytes (e.g. a key unwrapped from
  // a manifest key_wrap, which may not be valid UTF-8).
  function deriveKey256(keyOrBytes) {
    const k = keyOrBytes instanceof Uint8Array ? keyOrBytes : strBytes(keyOrBytes);
    if (k.length === 0) throw new Error('empty key');
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) out[i] = k[i % k.length];
    return out;
  }

  const api = { AesCbc, deriveKey256, strBytes, SBOX, INV_SBOX };

  // CommonJS / ES-module-friendly export plus a global for classic scripts.
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.AranAES = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
