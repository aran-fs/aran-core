/*
 * AranCore — pure logic for resolving an Aran:// link into the original file.
 *
 * An Aran link looks like:
 *     Aran://cdn.ivjn.cn/1.mp4.Aran?key=Yes,We_Loving_U.
 *
 * Resolution model (matches the fos engine + the cdn.ivjn.cn file_server layout):
 *   - The link maps to https://<host><path>  -> the JSON manifest.
 *   - Blocks live in a `meta/` directory at the host root (NOT next to the
 *     manifest — the manifest may sit under e.g. /aran_file/, blocks never do):
 *       https://<host>/meta/<SHA1>
 *   - The manifest is { block_list:["<sha1>,<data_size>",...], block_size, method, size }.
 *   - Each block is AES-256-CBC ciphertext (fixed IV), no PKCS#7 padding; the real
 *     length is data_size, so we decrypt then slice.
 *   - Content addressing: a block's name IS the SHA-1 of its bytes, so we verify
 *     every download against its hash (also catches Cloudflare 520 error pages).
 *
 * No DOM here — callers pass progress/onBlock callbacks. Loaded as a classic
 * script; exposes globalThis.AranCore (and module.exports for Node tests).
 */
(function (root) {
  'use strict';

  const _ambientCrypto = root && root.crypto ? root.crypto : undefined;
  const crypto = (() => {
    if (_ambientCrypto && _ambientCrypto.subtle) return _ambientCrypto;
    if (
      typeof process !== 'undefined' &&
      process &&
      process.versions &&
      process.versions.node &&
      typeof require === 'function'
    ) {
      try {
        const nodeCrypto = require('node:' + 'crypto');
        if (nodeCrypto && nodeCrypto.webcrypto) return nodeCrypto.webcrypto;
      } catch (_) {
        // Ignore when node:crypto is unavailable; fall back to ambient crypto.
      }
    }
    return _ambientCrypto;
  })();

  const FIXED_IV_STR = 'Yes,We_Loving_U.'; // engine hardcodes this IV for AES
  const DEFAULT_KEY = 'Yes,We_Loving_U.';
  const SUPPORTED_METHODS = ['AES', 'AES-GCM', 'AES-GCM-DET', 'NONE'];
  const HASH_RE = /^[0-9a-f]{40}$/i;
  const B64_STD_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
  const MAX_PBKDF2_ITERATIONS = 2000000;
  const MAX_MANIFEST_BYTES = 16 * 1024 * 1024;
  const MAX_ENTRIES = 200000;
  const MAX_BLOCK_BYTES = 64 * 1024 * 1024;
  const KEY_WRAP_CACHE_MAX = 32;
  const AES_GCM_INFO = 'aran-block-aes-gcm-v1';
  const AES_GCM_DET_ENC_INFO = 'aran-block-aes-gcm-det-enc-v1';
  const AES_GCM_DET_NONCE_INFO = 'aran-block-aes-gcm-det-nonce-v1';
  const AES_GCM_OVERHEAD = 28; // 12-byte nonce + 16-byte tag
  const MAX_CIPHERTEXT_BYTES = MAX_BLOCK_BYTES + AES_GCM_OVERHEAD;

  const _enc = new TextEncoder();
  const FIXED_IV = _enc.encode(FIXED_IV_STR);
  const ZERO_IV = new Uint8Array(16);

  const MIME = {
    png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif',
    webp: 'image/webp', bmp: 'image/bmp', svg: 'image/svg+xml', avif: 'image/avif',
    ico: 'image/x-icon',
    mp4: 'video/mp4', m4v: 'video/mp4', webm: 'video/webm', ogv: 'video/ogg',
    mov: 'video/quicktime', mkv: 'video/x-matroska',
    mp3: 'audio/mpeg', m4a: 'audio/mp4', aac: 'audio/aac', ogg: 'audio/ogg',
    oga: 'audio/ogg', opus: 'audio/ogg', wav: 'audio/wav', flac: 'audio/flac',
    pdf: 'application/pdf', txt: 'text/plain',
  };
  function guessMime(filename) {
    const ext = (filename.split('.').pop() || '').toLowerCase();
    return MIME[ext] || '';
  }
  function kindOf(mime) {
    if (mime.startsWith('image/')) return 'image';
    if (mime.startsWith('video/')) return 'video';
    if (mime.startsWith('audio/')) return 'audio';
    return 'file';
  }

  // Build the resolved descriptor from an https manifest URL (no query) + key.
  function buildFromManifestUrl(manifestUrl, key, input, pass) {
    const lastSeg = decodeURIComponent(manifestUrl.split('/').pop());
    const filename = lastSeg.toLowerCase().endsWith('.aran')
      ? lastSeg.slice(0, -'.aran'.length)
      : lastSeg;
    const mime = guessMime(filename);
    return {
      input: input != null ? String(input) : manifestUrl,
      manifestUrl,
      blockBase: new URL(manifestUrl).origin + '/meta/',
      filename: filename || 'download',
      mime,
      kind: kindOf(mime),
      // urlKey / pass are the explicit ?key= / ?pass= (may be null). key stays
      // for back-compat (explicit key or default); prefer resolveKey(), which
      // also consults the manifest's embedded key / key_wrap.
      urlKey: key && key.length ? key : null,
      pass: pass && pass.length ? pass : null,
      key: key && key.length ? key : DEFAULT_KEY,
      blockUrl(hash) {
        return this.blockBase + hash;
      },
    };
  }

  // Find the start index of the LAST aran/web+aran scheme token (literal or
  // percent-encoded) in a string, so nested/duplicated prefixes can be collapsed.
  function lastSchemeStart(s) {
    const re = /(?:web\+|web%2b)?aran(?::\/\/|%3a%2f%2f)/gi;
    let idx = 0;
    let m;
    while ((m = re.exec(s)) !== null) {
      idx = m.index;
      if (re.lastIndex === m.index) re.lastIndex++;
    }
    return idx;
  }

  // Repair an Aran reference that has been escaped and/or wrapped more than once,
  // e.g. an URL-encoded link (aran%3A%2F%2F…) or a doubled scheme
  // (aran://aran%3A%2F%2F…), normalising it back to a single clean aran:// URL.
  function normalizeInput(input) {
    let t = String(input == null ? '' : input).trim();
    for (let i = 0; i < 8; i++) {
      const before = t;
      const cut = lastSchemeStart(t);
      if (cut > 0) t = t.slice(cut); // drop everything before the last scheme
      // If we don't yet have a clean scheme but the string is percent-encoded,
      // decode one layer and retry.
      if (!/^(?:web\+)?aran:\/\//i.test(t) && /%[0-9a-f]{2}/i.test(t)) {
        try {
          const d = decodeURIComponent(t);
          if (d !== t) t = d.trim();
        } catch (e) {
          /* malformed escape — stop peeling */
        }
      }
      if (t === before) break;
    }
    return t;
  }

  // Parse a custom-scheme link: aran:// or web+aran://  ->  https manifest.
  function parseAranUrl(input) {
    let u;
    try {
      u = new URL(normalizeInput(input));
    } catch (e) {
      throw new Error('Not a valid URL: ' + input);
    }
    const proto = u.protocol.toLowerCase();
    if (proto !== 'aran:' && proto !== 'web+aran:') {
      throw new Error('Not an Aran link (scheme must be aran:// or web+aran://): ' + input);
    }
    if (!u.hostname) throw new Error('Aran link has no host');
    if (!u.pathname || u.pathname === '/') throw new Error('Aran link has no manifest path');
    const manifestUrl = 'https://' + u.host + u.pathname; // drop query
    return buildFromManifestUrl(manifestUrl, u.searchParams.get('key'), input, u.searchParams.get('pass'));
  }

  // Resolve a media src into a manifest descriptor. Only the explicit custom
  // schemes are handled — plain https://…​.aran sources are intentionally left
  // alone (an <img>/<video> must opt in with aran:// or web+aran://).
  function resolveSource(src) {
    const s = String(src).trim();
    if (/^(web\+)?aran:/i.test(s)) return parseAranUrl(s);
    throw new Error('Only aran:// and web+aran:// sources are handled: ' + src);
  }

  // Does a string look like an Aran media reference? (custom scheme only)
  function isAranRef(s) {
    if (!s) return false;
    return /^(web\+)?aran:/i.test(String(s).trim());
  }

  // Parse and validate a single block_list entry ("<40-hex-sha1>,<data_size>[@<offset>][,...]").
  function parseBlockEntry(entry, blockSize, allowZero) {
    if (typeof entry !== 'string') {
      throw new Error('Manifest block_list entry must be a string');
    }
    const comma = entry.indexOf(',');
    if (comma !== 40) {
      throw new Error('Invalid block_list entry: ' + entry);
    }
    const hash = entry.slice(0, comma).toUpperCase();
    if (!HASH_RE.test(hash)) {
      throw new Error('Invalid block hash in manifest: ' + hash);
    }
    const rest = entry.slice(comma + 1);
    const nextComma = rest.indexOf(',');
    const rawSpec = (nextComma === -1 ? rest : rest.slice(0, nextComma)).trim();
    const atParts = rawSpec.split('@');
    if (atParts.length > 2 || !/^[0-9]+$/.test(atParts[0])) {
      throw new Error('Invalid block data_size in manifest: ' + rawSpec);
    }
    const dataSize = Number(atParts[0]);
    let offset = 0;
    if (atParts.length === 2) {
      if (!/^[0-9]+$/.test(atParts[1])) {
        throw new Error('Invalid block offset in manifest: ' + rawSpec);
      }
      offset = Number(atParts[1]);
    }
    const minSize = allowZero ? 0 : 1;
    if (!Number.isSafeInteger(dataSize) || !Number.isSafeInteger(offset) || offset < 0 || dataSize < minSize || (blockSize && (offset > blockSize || dataSize > blockSize - offset))) {
      throw new Error('Out-of-range block data_size in manifest: ' + rawSpec);
    }
    if (dataSize === 0 && offset !== 0) {
      throw new Error('Invalid zero-data entry with non-zero offset in manifest: ' + rawSpec);
    }
    return { hash, ds: dataSize, dataSize, offset };
  }

  // Normalize and validate a parsed JSON manifest object (shared by remote and
  // local manifest flows so hashes, block_size, and total size are always safe).
  function normalizeManifest(m) {
    if (!m || typeof m !== 'object' || Array.isArray(m) || !Array.isArray(m.block_list)) {
      throw new Error('Manifest missing block_list');
    }
    if (m.block_list.length === 0) {
      throw new Error('Manifest block_list must not be empty');
    }
    const hasKey = Object.prototype.hasOwnProperty.call(m, 'key') && m.key !== undefined && m.key !== null;
    const hasKeyWrap = Object.prototype.hasOwnProperty.call(m, 'key_wrap') && m.key_wrap !== undefined && m.key_wrap !== null;
    if (hasKey && hasKeyWrap) {
      throw new Error('Manifest cannot carry both key and key_wrap');
    }
    if (hasKey && typeof m.key !== 'string') {
      throw new Error('Manifest key must be a string');
    }
    if (m.block_list.length > MAX_ENTRIES) {
      throw new Error('Manifest block_list exceeds maximum entry count (' + MAX_ENTRIES + ')');
    }
    m.method = String(m.method || 'AES').trim().toUpperCase();
    const bs = m.block_size == null ? 4 * 1024 * 1024 : m.block_size;
    if (!Number.isSafeInteger(bs) || bs <= 0 || bs > MAX_BLOCK_BYTES) {
      throw new Error('Invalid manifest block_size: ' + m.block_size);
    }
    if (m.method === 'AES' && (bs & 15) !== 0) {
      throw new Error('Invalid AES manifest block_size (must be multiple of 16): ' + bs);
    }
    m.block_size = bs;
    let sum = 0;
    const count = m.block_list.length;
    for (let i = 0; i < count; i++) {
      const ent = parseBlockEntry(m.block_list[i], bs, count === 1);
      if (i < count - 1 && ent.dataSize !== bs && ent.offset === 0) {
        throw new Error('Invalid non-final block data_size: ' + ent.dataSize + ' (expected ' + bs + ')');
      }
      sum += ent.dataSize;
      if (!Number.isSafeInteger(sum)) {
        throw new Error('Manifest total size overflow');
      }
    }
    if (typeof m.size !== 'number') {
      m.size = sum;
    } else if (!Number.isSafeInteger(m.size) || m.size < 0 || m.size > sum) {
      throw new Error('Invalid manifest size: ' + m.size);
    }
    return m;
  }

  function parseEntries(m) {
    const bs = m && m.block_size;
    const allowZero = m && Array.isArray(m.block_list) && m.block_list.length === 1;
    return m.block_list.map((e) => parseBlockEntry(e, bs, allowZero));
  }

  // RFC 9110 single-range parser:
  //   - non-bytes unit -> { kind: 'ignore' } (caller serves full 200)
  //   - malformed / unsatisfiable -> { kind: 'unsatisfiable' } (caller serves 416)
  //   - valid -> { kind: 'ok', start, end } (inclusive bounds)
  function parseRangeHeader(rangeHeader, size) {
    if (!rangeHeader || typeof rangeHeader !== 'string') return { kind: 'ignore' };
    const trimmed = rangeHeader.trim();
    if (!/^bytes=/i.test(trimmed)) return { kind: 'ignore' };
    if (size <= 0) return { kind: 'unsatisfiable' };
    const spec = trimmed.slice(6).split(',')[0].trim();
    const match = /^(\d*)-(\d*)$/.exec(spec);
    if (!match || (match[1] === '' && match[2] === '')) {
      return { kind: 'unsatisfiable' };
    }
    let start, end;
    if (match[1] === '') {
      if (/^0+$/.test(match[2])) return { kind: 'unsatisfiable' };
      const suffix = Number(match[2]);
      // RFC 9110 §14.1.2: suffix larger than representation length selects entire representation.
      start = (!Number.isSafeInteger(suffix) || suffix >= size) ? 0 : size - suffix;
      end = size - 1;
    } else {
      start = Number(match[1]);
      if (!Number.isSafeInteger(start)) return { kind: 'unsatisfiable' };
      if (match[2] !== '') {
        const rawEnd = Number(match[2]);
        end = (!Number.isSafeInteger(rawEnd) || rawEnd >= size) ? size - 1 : rawEnd;
      } else {
        end = size - 1;
      }
    }
    if (start < 0 || start > end || start >= size) {
      return { kind: 'unsatisfiable' };
    }
    return { kind: 'ok', start, end };
  }

  async function loadManifest(manifestUrl, fetchImplOrOpts) {
    const isFn = typeof fetchImplOrOpts === 'function';
    const f = isFn ? fetchImplOrOpts : ((fetchImplOrOpts && fetchImplOrOpts.fetchImpl) || fetch);
    const signal = !isFn && fetchImplOrOpts ? fetchImplOrOpts.signal : undefined;
    const maxBytes = (!isFn && fetchImplOrOpts && fetchImplOrOpts.maxBytes != null)
      ? fetchImplOrOpts.maxBytes
      : MAX_MANIFEST_BYTES;
    const reqOpts = signal ? { cache: 'no-store', signal } : { cache: 'no-store' };
    const res = await f(manifestUrl, reqOpts);
    if (!res.ok) {
      if (res.body && typeof res.body.cancel === 'function') await res.body.cancel().catch(() => {});
      throw new Error('Manifest fetch failed: HTTP ' + res.status + ' for ' + manifestUrl);
    }
    const clHeader = res.headers && typeof res.headers.get === 'function' && res.headers.get('content-length');
    if (clHeader != null) {
      const cl = Number(clHeader);
      if (Number.isFinite(cl) && cl > maxBytes) {
        if (res.body && typeof res.body.cancel === 'function') await res.body.cancel().catch(() => {});
        throw new Error('Manifest exceeds maximum allowed size (' + cl + ' > ' + maxBytes + ' bytes)');
      }
    }
    let text;
    if (res.body && typeof res.body.getReader === 'function') {
      const reader = res.body.getReader();
      const chunks = [];
      let total = 0;
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          total += value.byteLength;
          if (total > maxBytes) {
            throw new Error('Manifest exceeds maximum allowed size (' + maxBytes + ' bytes)');
          }
          chunks.push(value);
        }
      } catch (err) {
        await reader.cancel().catch(() => {});
        throw err;
      } finally {
        reader.releaseLock();
      }
      const bytes = chunks.length === 1 ? chunks[0] : new Uint8Array(total);
      if (chunks.length !== 1) {
        let offset = 0;
        for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
      }
      text = new TextDecoder().decode(bytes);
    } else {
      text = await res.text();
      if (_enc.encode(text).byteLength > maxBytes) {
        throw new Error('Manifest exceeds maximum allowed size (' + maxBytes + ' bytes)');
      }
    }
    let m;
    try {
      m = JSON.parse(text);
    } catch (e) {
      throw new Error('Manifest is not valid JSON: ' + manifestUrl);
    }
    return normalizeManifest(m);
  }

  function toHex(buf) {
    const b = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0');
    return s;
  }

  async function sha1Hex(bytes) {
    const digest = await crypto.subtle.digest('SHA-1', bytes);
    return toHex(digest).toUpperCase();
  }

  // Fetch one block and verify SHA-1 == hash, retrying transient failures
  // (Cloudflare 520/5xx, truncated bodies, wrong-hash error pages).
  // Attempt 0 allows normal HTTP caching (blocks are content-addressed/immutable);
  // retries force cache: 'no-store' to bypass a potentially corrupt cached copy.
  async function fetchBlock(url, expectedHash, opts) {
    const o = opts || {};
    const hashStr = String(expectedHash || '');
    if (!HASH_RE.test(hashStr)) {
      throw new Error('Invalid expected block hash: ' + hashStr);
    }
    const wantUpper = hashStr.toUpperCase();
    const retries = o.retries == null ? 5 : o.retries;
    const baseDelay = o.baseDelay == null ? 400 : o.baseDelay;
    const maxBytes = o.maxBytes == null ? MAX_CIPHERTEXT_BYTES : o.maxBytes;
    const f = o.fetchImpl || fetch;
    const signal = o.signal;
    let lastErr;
    for (let attempt = 0; attempt <= retries; attempt++) {
      if (signal) signal.throwIfAborted();
      if (attempt > 0) {
        await new Promise((resolve, reject) => {
          const abort = () => { clearTimeout(timer); reject(signal.reason); };
          const timer = setTimeout(() => {
            if (signal) signal.removeEventListener('abort', abort);
            resolve();
          }, baseDelay * attempt);
          if (signal) signal.addEventListener('abort', abort, { once: true });
        });
      }
      try {
        const res = await f(url, { cache: attempt > 0 ? 'no-store' : 'default', signal });
        if (!res.ok) {
          if (res.body) await res.body.cancel();
          lastErr = new Error('HTTP ' + res.status);
          continue;
        }
        const clHeader = res.headers && res.headers.get && res.headers.get('content-length');
        if (clHeader != null) {
          const cl = Number(clHeader);
          if (Number.isFinite(cl) && cl > maxBytes) {
            if (res.body) await res.body.cancel();
            lastErr = new Error('Block exceeds max size (' + cl + ' bytes)');
            continue;
          }
        }
        const reader = res.body.getReader();
        const chunks = [];
        let length = 0;
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            length += value.byteLength;
            if (length > maxBytes) {
              throw new Error('Block exceeds max size (' + maxBytes + ' bytes)');
            }
            chunks.push(value);
          }
        } catch (err) {
          await reader.cancel().catch(() => {});
          throw err;
        } finally {
          reader.releaseLock();
        }
        const bytes = chunks.length === 1 ? chunks[0] : new Uint8Array(length);
        if (chunks.length !== 1) {
          let offset = 0;
          for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
        }
        const got = await sha1Hex(bytes);
        if (got !== wantUpper) {
          lastErr = new Error('hash mismatch (got ' + got.slice(0, 12) + '…)');
          continue;
        }
        return bytes;
      } catch (e) {
        if (signal) signal.throwIfAborted();
        lastErr = e;
      }
    }
    throw new Error('block ' + hashStr.slice(0, 12) + '… failed after ' + (retries + 1) + ' tries: ' + (lastErr && lastErr.message));
  }

  function assertBufferable(manifest, limit) {
    const cap = limit == null ? 64 * 1024 * 1024 : limit;
    if (!manifest || !Array.isArray(manifest.block_list) || manifest.block_list.length === 0) {
      throw new Error('Manifest block_list must not be empty');
    }
    const allowZero = manifest.block_list.length === 1;
    const sum = manifest.block_list.reduce((n, entry) => {
      try {
        const ent = parseBlockEntry(entry, manifest.block_size, allowZero);
        return n + ent.dataSize;
      } catch (e) {
        return NaN;
      }
    }, 0);
    if (!Number.isSafeInteger(sum) || sum < 0 || sum > cap ||
        !Number.isSafeInteger(manifest.size) || manifest.size < 0 || manifest.size > cap) {
      throw new Error('In-memory preview/download is limited to ' + Math.round(cap / (1024 * 1024)) + ' MiB; use streaming or Save file');
    }
  }

  // --- Pure-JS FIPS 203 ML-KEM-768 / ML-KEM-1024 (with Keccak-f[1600]) ---
  // Security note: JavaScript JIT engines and typed-array operations do not
  // provide a constant-time execution guarantee. Suitable for browser/client
  // decapsulation; for shared multi-tenant servers with reusable keys, prefer a
  // vetted native constant-time implementation (e.g. Go stdlib crypto/mlkem).

  const KECCAK_RC_LO = new Uint32Array([
    0x00000001, 0x00008082, 0x0000808a, 0x80008000, 0x0000808b, 0x80000001,
    0x80008081, 0x00008009, 0x0000008a, 0x00000088, 0x80008009, 0x8000000a,
    0x8000808b, 0x0000008b, 0x00008089, 0x00008003, 0x00008002, 0x00000080,
    0x0000800a, 0x8000000a, 0x80008081, 0x00008080, 0x80000001, 0x80008008,
  ]);
  const KECCAK_RC_HI = new Uint32Array([
    0x00000000, 0x00000000, 0x80000000, 0x80000000, 0x00000000, 0x00000000,
    0x80000000, 0x80000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x80000000, 0x80000000, 0x80000000, 0x80000000, 0x80000000,
    0x00000000, 0x80000000, 0x80000000, 0x80000000, 0x00000000, 0x80000000,
  ]);
  const KECCAK_ROTC = new Uint8Array([
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
  ]);
  const KECCAK_PILN = new Uint8Array([
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
  ]);

  function keccakF1600(st) {
    const bcLo = new Uint32Array(5);
    const bcHi = new Uint32Array(5);
    for (let round = 0; round < 24; round++) {
      for (let i = 0; i < 5; i++) {
        bcLo[i] = st[i * 2] ^ st[(i + 5) * 2] ^ st[(i + 10) * 2] ^ st[(i + 15) * 2] ^ st[(i + 20) * 2];
        bcHi[i] = st[i * 2 + 1] ^ st[(i + 5) * 2 + 1] ^ st[(i + 10) * 2 + 1] ^ st[(i + 15) * 2 + 1] ^ st[(i + 20) * 2 + 1];
      }
      for (let i = 0; i < 5; i++) {
        const i1 = (i + 4) % 5;
        const i2 = (i + 1) % 5;
        const tLo = bcLo[i1] ^ ((bcLo[i2] << 1) | (bcHi[i2] >>> 31));
        const tHi = bcHi[i1] ^ ((bcHi[i2] << 1) | (bcLo[i2] >>> 31));
        for (let j = 0; j < 25; j += 5) {
          st[(j + i) * 2] ^= tLo;
          st[(j + i) * 2 + 1] ^= tHi;
        }
      }
      let tLo = st[2], tHi = st[3];
      for (let i = 0; i < 24; i++) {
        const j = KECCAK_PILN[i];
        const nextLo = st[j * 2], nextHi = st[j * 2 + 1];
        const r = KECCAK_ROTC[i];
        if (r < 32) {
          st[j * 2] = (tLo << r) | (tHi >>> (32 - r));
          st[j * 2 + 1] = (tHi << r) | (tLo >>> (32 - r));
        } else {
          const s = r - 32;
          st[j * 2] = (tHi << s) | (tLo >>> (32 - s));
          st[j * 2 + 1] = (tLo << s) | (tHi >>> (32 - s));
        }
        tLo = nextLo;
        tHi = nextHi;
      }
      for (let j = 0; j < 25; j += 5) {
        for (let i = 0; i < 5; i++) {
          bcLo[i] = st[(j + i) * 2];
          bcHi[i] = st[(j + i) * 2 + 1];
        }
        for (let i = 0; i < 5; i++) {
          const n1 = (i + 1) % 5;
          const n2 = (i + 2) % 5;
          st[(j + i) * 2] = bcLo[i] ^ ((~bcLo[n1]) & bcLo[n2]);
          st[(j + i) * 2 + 1] = bcHi[i] ^ ((~bcHi[n1]) & bcHi[n2]);
        }
      }
      st[0] ^= KECCAK_RC_LO[round];
      st[1] ^= KECCAK_RC_HI[round];
    }
  }

  function keccakSponge(input, rate, suffix, outLen) {
    const st = new Uint32Array(50);
    const stBytes = new Uint8Array(st.buffer);
    let pos = 0;
    for (let i = 0; i < input.length; i++) {
      stBytes[pos++] ^= input[i];
      if (pos === rate) {
        keccakF1600(st);
        pos = 0;
      }
    }
    stBytes[pos] ^= suffix;
    stBytes[rate - 1] ^= 0x80;
    keccakF1600(st);
    const out = new Uint8Array(outLen);
    let off = 0;
    while (off < outLen) {
      const take = Math.min(rate, outLen - off);
      out.set(stBytes.subarray(0, take), off);
      off += take;
      if (off < outLen) keccakF1600(st);
    }
    return out;
  }

  const _sha3_256 = (b) => keccakSponge(b, 136, 0x06, 32);
  const _sha3_512 = (b) => keccakSponge(b, 72, 0x06, 64);
  const _shake128 = (b, n) => keccakSponge(b, 168, 0x1f, n);
  const _shake256 = (b, n) => keccakSponge(b, 136, 0x1f, n);

  const MLKEM_Q = 3329;
  const MLKEM_N = 256;
  const MLKEM_INV128 = 3303;
  const MLKEM_SEED_SIZE = 64;
  const MLKEM_PARAMS = {
    'ml-kem-768': { name: 'ml-kem-768', k: 3, du: 10, dv: 4, ekSize: 1184, ctSize: 1088 },
    'ml-kem-1024': { name: 'ml-kem-1024', k: 4, du: 11, dv: 5, ekSize: 1568, ctSize: 1568 },
  };

  function _mlkemModPow(base, exp, mod) {
    let r = 1, b = base % mod, e = exp;
    while (e > 0) {
      if (e & 1) r = (r * b) % mod;
      b = (b * b) % mod;
      e >>>= 1;
    }
    return r;
  }
  function _mlkemBitrev7(x) {
    let r = 0;
    for (let i = 0; i < 7; i++) { r = (r << 1) | (x & 1); x >>>= 1; }
    return r;
  }
  const MLKEM_ZETAS = new Int32Array(128);
  const MLKEM_GAMMAS = new Int32Array(128);
  for (let i = 0; i < 128; i++) {
    MLKEM_ZETAS[i] = _mlkemModPow(17, _mlkemBitrev7(i), MLKEM_Q);
    MLKEM_GAMMAS[i] = _mlkemModPow(17, 2 * _mlkemBitrev7(i) + 1, MLKEM_Q);
  }
  // Branchless, division-free modular arithmetic over Z_q (q = 3329).
  function _addQ(a, b) {
    const s = a + b - MLKEM_Q;
    return s + ((s >> 31) & MLKEM_Q);
  }
  function _subQ(a, b) {
    const d = a - b;
    return d + ((d >> 31) & MLKEM_Q);
  }
  function _barrettQ(x) {
    // Exact for 0 <= x < Q*Q = 11,082,241 using pure 32-bit integer arithmetic.
    const q = (Math.imul(x >>> 12, 20159) + (Math.imul(x & 0xfff, 20159) >>> 12)) >>> 14;
    let r = x - Math.imul(q, MLKEM_Q);
    r += (r >> 31) & MLKEM_Q;
    r -= MLKEM_Q;
    r += (r >> 31) & MLKEM_Q;
    return r;
  }
  function _mulQ(a, b) { return _barrettQ(Math.imul(a, b)); }
  function _concatBytes(parts) {
    let len = 0;
    for (const p of parts) len += p.length;
    const out = new Uint8Array(len);
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }
  function _sampleNTT(rho, j, i) {
    const seed = new Uint8Array(34);
    seed.set(rho, 0);
    seed[32] = j;
    seed[33] = i;
    let streamLen = 840;
    let buf = _shake128(seed, streamLen);
    let pos = 0, count = 0;
    const out = new Int32Array(MLKEM_N);
    while (count < MLKEM_N) {
      if (pos + 3 > buf.length) { streamLen *= 2; buf = _shake128(seed, streamLen); }
      const b0 = buf[pos], b1 = buf[pos + 1], b2 = buf[pos + 2];
      pos += 3;
      const d1 = b0 | ((b1 & 0x0f) << 8);
      const d2 = (b1 >>> 4) | (b2 << 4);
      if (d1 < MLKEM_Q) out[count++] = d1;
      if (count < MLKEM_N && d2 < MLKEM_Q) out[count++] = d2;
    }
    return out;
  }
  function _samplePolyCBD2(buf) {
    const out = new Int32Array(MLKEM_N);
    for (let i = 0; i < 128; i++) {
      const b = buf[i];
      const a0 = (b & 1) + ((b >>> 1) & 1);
      const b0 = ((b >>> 2) & 1) + ((b >>> 3) & 1);
      const a1 = ((b >>> 4) & 1) + ((b >>> 5) & 1);
      const b1 = ((b >>> 6) & 1) + ((b >>> 7) & 1);
      out[2 * i] = _subQ(a0, b0);
      out[2 * i + 1] = _subQ(a1, b1);
    }
    return out;
  }
  function _ntt(poly) {
    const f = Int32Array.from(poly);
    let i = 1;
    for (let len = 128; len >= 2; len >>>= 1) {
      for (let start = 0; start < MLKEM_N; start += 2 * len) {
        const zeta = MLKEM_ZETAS[i++];
        for (let j = start; j < start + len; j++) {
          const t = _mulQ(zeta, f[j + len]);
          f[j + len] = _subQ(f[j], t);
          f[j] = _addQ(f[j], t);
        }
      }
    }
    return f;
  }
  function _invNtt(poly) {
    const f = Int32Array.from(poly);
    let i = 127;
    for (let len = 2; len <= 128; len <<= 1) {
      for (let start = 0; start < MLKEM_N; start += 2 * len) {
        const zeta = MLKEM_ZETAS[i--];
        for (let j = start; j < start + len; j++) {
          const t = f[j];
          f[j] = _addQ(t, f[j + len]);
          f[j + len] = _mulQ(zeta, _subQ(f[j + len], t));
        }
      }
    }
    for (let j = 0; j < MLKEM_N; j++) f[j] = _mulQ(f[j], MLKEM_INV128);
    return f;
  }
  function _mulNtts(f, g) {
    const h = new Int32Array(MLKEM_N);
    for (let i = 0; i < 128; i++) {
      const idx = 2 * i;
      const a0 = f[idx], a1 = f[idx + 1], b0 = g[idx], b1 = g[idx + 1];
      h[idx] = _addQ(_mulQ(a0, b0), _mulQ(_mulQ(a1, b1), MLKEM_GAMMAS[i]));
      h[idx + 1] = _addQ(_mulQ(a0, b1), _mulQ(a1, b0));
    }
    return h;
  }
  function _polyAdd(a, b) {
    const out = new Int32Array(MLKEM_N);
    for (let i = 0; i < MLKEM_N; i++) out[i] = _addQ(a[i], b[i]);
    return out;
  }
  function _polySub(a, b) {
    const out = new Int32Array(MLKEM_N);
    for (let i = 0; i < MLKEM_N; i++) out[i] = _subQ(a[i], b[i]);
    return out;
  }
  function _matVecMul(mat, vec, k) {
    const out = new Array(k);
    for (let i = 0; i < k; i++) {
      const acc = new Int32Array(MLKEM_N);
      for (let j = 0; j < k; j++) {
        const prod = _mulNtts(mat[i][j], vec[j]);
        for (let c = 0; c < MLKEM_N; c++) acc[c] = _addQ(acc[c], prod[c]);
      }
      out[i] = acc;
    }
    return out;
  }
  function _vecDot(a, b, k) {
    const acc = new Int32Array(MLKEM_N);
    for (let i = 0; i < k; i++) {
      const prod = _mulNtts(a[i], b[i]);
      for (let c = 0; c < MLKEM_N; c++) acc[c] = _addQ(acc[c], prod[c]);
    }
    return acc;
  }
  function _compress(poly, d) {
    const out = new Int32Array(MLKEM_N);
    const mask = (1 << d) - 1;
    for (let i = 0; i < MLKEM_N; i++) {
      const u = (poly[i] << d) + 1664;
      // Branchless, division-free exact floor((u * 161271) / 2^29) for 0 <= poly[i] < 3329, d in {1,4,5,10,11}.
      const q = (Math.imul(u >>> 12, 161271) + (Math.imul(u & 0xfff, 161271) >>> 12)) >>> 17;
      out[i] = q & mask;
    }
    return out;
  }
  function _decompress(poly, d) {
    const out = new Int32Array(MLKEM_N);
    const half = 1 << (d - 1);
    for (let i = 0; i < MLKEM_N; i++) out[i] = (poly[i] * MLKEM_Q + half) >>> d;
    return out;
  }
  function _byteEncode(poly, d) {
    const out = new Uint8Array(32 * d);
    let bitBuf = 0, bitCount = 0, outPos = 0;
    const mask = (1 << d) - 1;
    for (let i = 0; i < MLKEM_N; i++) {
      bitBuf |= (poly[i] & mask) << bitCount;
      bitCount += d;
      while (bitCount >= 8) { out[outPos++] = bitBuf & 0xff; bitBuf >>>= 8; bitCount -= 8; }
    }
    return out;
  }
  function _byteDecode(data, d) {
    const m = d === 12 ? MLKEM_Q : (1 << d);
    const mask = (1 << d) - 1;
    const out = new Int32Array(MLKEM_N);
    let bitBuf = 0, bitCount = 0, inPos = 0;
    for (let i = 0; i < MLKEM_N; i++) {
      while (bitCount < d) { bitBuf |= data[inPos++] << bitCount; bitCount += 8; }
      out[i] = (bitBuf & mask) % m;
      bitBuf >>>= d;
      bitCount -= d;
    }
    return out;
  }
  function _prfSeed(s, nonce) {
    const b = new Uint8Array(33);
    b.set(s, 0);
    b[32] = nonce;
    return b;
  }
  function _kpkeKeygen(p, d) {
    const k = p.k;
    const dkIn = new Uint8Array(33);
    dkIn.set(d, 0);
    dkIn[32] = k;
    const g = _sha3_512(dkIn);
    const rho = g.subarray(0, 32), sigma = g.subarray(32, 64);
    const aHat = Array.from({ length: k }, (_, i) => Array.from({ length: k }, (_, j) => _sampleNTT(rho, j, i)));
    let nonce = 0;
    const s = Array.from({ length: k }, () => _samplePolyCBD2(_shake256(_prfSeed(sigma, nonce++), 128)));
    const e = Array.from({ length: k }, () => _samplePolyCBD2(_shake256(_prfSeed(sigma, nonce++), 128)));
    const sHat = s.map(_ntt), eHat = e.map(_ntt);
    const aS = _matVecMul(aHat, sHat, k);
    const tHat = aS.map((poly, i) => _polyAdd(poly, eHat[i]));
    return {
      ekPke: _concatBytes([...tHat.map((poly) => _byteEncode(poly, 12)), rho]),
      dkPke: _concatBytes(sHat.map((poly) => _byteEncode(poly, 12))),
    };
  }
  function _kpkeEncrypt(p, ekPke, m, r) {
    const k = p.k;
    const tHat = Array.from({ length: k }, (_, i) => _byteDecode(ekPke.subarray(384 * i, 384 * (i + 1)), 12));
    const rho = ekPke.subarray(384 * k, 384 * k + 32);
    const atHat = Array.from({ length: k }, (_, i) => Array.from({ length: k }, (_, j) => _sampleNTT(rho, i, j)));
    let nonce = 0;
    const y = Array.from({ length: k }, () => _samplePolyCBD2(_shake256(_prfSeed(r, nonce++), 128)));
    const e1 = Array.from({ length: k }, () => _samplePolyCBD2(_shake256(_prfSeed(r, nonce++), 128)));
    const e2 = _samplePolyCBD2(_shake256(_prfSeed(r, nonce), 128));
    const yHat = y.map(_ntt);
    const atY = _matVecMul(atHat, yHat, k);
    const u = atY.map((poly, i) => _polyAdd(_invNtt(poly), e1[i]));
    const mu = _decompress(_byteDecode(m, 1), 1);
    const v = _polyAdd(_polyAdd(_invNtt(_vecDot(tHat, yHat, k)), e2), mu);
    const c1 = u.map((poly) => _byteEncode(_compress(poly, p.du), p.du));
    const c2 = _byteEncode(_compress(v, p.dv), p.dv);
    return _concatBytes([...c1, c2]);
  }
  function _kpkeDecrypt(p, dkPke, ct) {
    const k = p.k;
    const c1Len = 32 * p.du * k;
    const c1 = ct.subarray(0, c1Len), c2 = ct.subarray(c1Len);
    const u = Array.from({ length: k }, (_, i) =>
      _decompress(_byteDecode(c1.subarray(32 * p.du * i, 32 * p.du * (i + 1)), p.du), p.du));
    const v = _decompress(_byteDecode(c2, p.dv), p.dv);
    const sHat = Array.from({ length: k }, (_, i) => _byteDecode(dkPke.subarray(384 * i, 384 * (i + 1)), 12));
    const uHat = u.map(_ntt);
    const w = _polySub(v, _invNtt(_vecDot(sHat, uHat, k)));
    return _byteEncode(_compress(w, 1), 1);
  }
  function _getMlkemParams(kem) {
    const p = MLKEM_PARAMS[String(kem || 'ml-kem-768').toLowerCase()];
    if (!p) throw new Error('Unsupported ML-KEM parameter set: ' + kem);
    return p;
  }
  function _validateEkModulus(ek, k) {
    const polyBytes = 384 * k;
    for (let off = 0; off < polyBytes; off += 3) {
      const b0 = ek[off], b1 = ek[off + 1], b2 = ek[off + 2];
      const c0 = b0 | ((b1 & 0x0f) << 8);
      const c1 = (b1 >>> 4) | (b2 << 4);
      if (c0 >= MLKEM_Q || c1 >= MLKEM_Q) throw new Error('Invalid ML-KEM encapsulation key modulus');
    }
  }
  function mlkemKeygenFromSeed(seed, kem) {
    const p = _getMlkemParams(kem);
    const s = toUint8(seed);
    if (s.length !== MLKEM_SEED_SIZE) throw new Error('ML-KEM seed must be 64 bytes');
    const { ekPke } = _kpkeKeygen(p, s.subarray(0, 32));
    return { ek: ekPke, dkSeed: s.slice() };
  }
  function mlkemGenerateKeypair(kem) {
    const seed = crypto.getRandomValues(new Uint8Array(MLKEM_SEED_SIZE));
    return mlkemKeygenFromSeed(seed, kem);
  }
  function mlkemEncaps(ek, kem, mOverride) {
    const p = _getMlkemParams(kem);
    const ekBytes = toUint8(ek);
    if (ekBytes.length !== p.ekSize) throw new Error('Invalid ' + p.name + ' encapsulation key length');
    _validateEkModulus(ekBytes, p.k);
    const m = mOverride ? toUint8(mOverride) : crypto.getRandomValues(new Uint8Array(32));
    if (m.length !== 32) throw new Error('ML-KEM encaps randomness must be 32 bytes');
    const g = _sha3_512(_concatBytes([m, _sha3_256(ekBytes)]));
    const sharedSecret = g.slice(0, 32);
    const r = g.subarray(32, 64);
    const ciphertext = _kpkeEncrypt(p, ekBytes, m, r);
    return { sharedSecret, ciphertext };
  }
  function mlkemDecaps(dkSeed, ct, kem) {
    const p = _getMlkemParams(kem);
    const seed = toUint8(dkSeed);
    const ctBytes = toUint8(ct);
    if (seed.length !== MLKEM_SEED_SIZE) throw new Error('Invalid ' + p.name + ' decapsulation seed length');
    if (ctBytes.length !== p.ctSize) throw new Error('Invalid ' + p.name + ' ciphertext length');
    const d = seed.subarray(0, 32), z = seed.subarray(32, 64);
    const { ekPke, dkPke } = _kpkeKeygen(p, d);
    const hEk = _sha3_256(ekPke);
    const mPrime = _kpkeDecrypt(p, dkPke, ctBytes);
    const gPrime = _sha3_512(_concatBytes([mPrime, hEk]));
    const kPrime = gPrime.slice(0, 32), rPrime = gPrime.subarray(32, 64);
    const kBar = _shake256(_concatBytes([z, ctBytes]), 32);
    const ctPrime = _kpkeEncrypt(p, ekPke, mPrime, rPrime);
    let diff = 0;
    for (let i = 0; i < ctBytes.length; i++) diff |= ctBytes[i] ^ ctPrime[i];
    const mask = diff === 0 ? 0xff : 0x00;
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) out[i] = (kPrime[i] & mask) | (kBar[i] & (~mask & 0xff));
    return out;
  }

  function toUint8(v) {
    if (v instanceof Uint8Array) return v;
    if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    if (v instanceof ArrayBuffer) return new Uint8Array(v);
    if (typeof v === 'string') return _enc.encode(v);
    throw new Error('Expected Uint8Array or string');
  }

  function bytesToB64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function b64ToBytes(b64, label) {
    if (typeof b64 !== 'string' || b64.length === 0 || (b64.length & 3) !== 0 || !B64_STD_RE.test(b64)) {
      throw new Error('Missing or invalid base64 field: ' + (label || 'key_wrap'));
    }
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function toPasswordBytes(password) {
    if (password == null) return new Uint8Array(0);
    if (ArrayBuffer.isView(password)) {
      return new Uint8Array(password.buffer, password.byteOffset, password.byteLength);
    }
    if (password instanceof ArrayBuffer) return new Uint8Array(password);
    return _enc.encode(String(password));
  }

  function decodeMLKEMKeyBytes(rawOrB64, expectedLen, label) {
    if (ArrayBuffer.isView(rawOrB64) || rawOrB64 instanceof ArrayBuffer) {
      const b = toUint8(rawOrB64);
      if (b.length === expectedLen) return b;
      rawOrB64 = new TextDecoder().decode(b);
    }
    if (typeof rawOrB64 !== 'string') throw new Error('Invalid ' + label);
    const trimmed = rawOrB64.trim();
    if (!trimmed) throw new Error('Empty ' + label);
    let norm = trimmed.replace(/-/g, '+').replace(/_/g, '/');
    const rem = norm.length % 4;
    if (rem) norm += '='.repeat(4 - rem);
    const decoded = b64ToBytes(norm, label);
    if (decoded.length !== expectedLen) {
      throw new Error('Invalid ' + label + ' length: expected ' + expectedLen + ', got ' + decoded.length);
    }
    return decoded;
  }

  async function hkdfSha256(ikm, salt, info, length) {
    const len = length == null ? 32 : length;
    const ikmBytes = toUint8(ikm);
    const saltBytes = salt && salt.length ? toUint8(salt) : new Uint8Array(0);
    const infoBytes = info && info.length ? toUint8(info) : new Uint8Array(0);
    const baseKey = await crypto.subtle.importKey('raw', ikmBytes, 'HKDF', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info: infoBytes },
      baseKey,
      len * 8
    );
    return new Uint8Array(bits);
  }

  async function mlkemWrapInfo(kemName, ctBytes) {
    const prefix = _enc.encode('aran-key-wrap-' + kemName + '-v1');
    const ctHash = new Uint8Array(await crypto.subtle.digest('SHA-256', ctBytes));
    return _concatBytes([prefix, ctHash]);
  }

  // --- key_wrap (PBKDF2-SHA256 or ML-KEM-768/1024 + AES-256-GCM) ---

  const _unwrapCache = new Map();

  async function wrapKeyMLKEM(keyOrBytes, ekOrB64, kem, opts) {
    const p = _getMlkemParams(kem || 'ml-kem-768');
    const keyBytes = toUint8(keyOrBytes);
    const ek = decodeMLKEMKeyBytes(ekOrB64, p.ekSize, p.name + ' encapsulation key');
    const o = opts || {};
    const salt = o.salt ? toUint8(o.salt) : crypto.getRandomValues(new Uint8Array(16));
    const nonce = o.nonce ? toUint8(o.nonce) : crypto.getRandomValues(new Uint8Array(12));
    if (salt.length !== 16) throw new Error('key_wrap salt must be 16 bytes');
    if (nonce.length !== 12) throw new Error('key_wrap nonce must be 12 bytes');
    const { sharedSecret, ciphertext } = mlkemEncaps(ek, p.name, o.m);
    const info = await mlkemWrapInfo(p.name, ciphertext);
    const kekBytes = await hkdfSha256(sharedSecret, salt, info, 32);
    const kek = await crypto.subtle.importKey('raw', kekBytes, 'AES-GCM', false, ['encrypt']);
    const wrapped = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, tagLength: 128 }, kek, keyBytes)
    );
    return {
      kem: p.name,
      kdf: 'hkdf-sha256',
      cipher: 'aes-256-gcm',
      ct: bytesToB64(ciphertext),
      salt: bytesToB64(salt),
      nonce: bytesToB64(nonce),
      wrapped: bytesToB64(wrapped),
    };
  }

  async function unwrapKeyMLKEM(keyWrap, decapsulationKey) {
    if (!keyWrap || typeof keyWrap !== 'object') throw new Error('no key_wrap');
    const p = _getMlkemParams(keyWrap.kem);
    const kdf = keyWrap.kdf || 'hkdf-sha256';
    const ciph = keyWrap.cipher || 'aes-256-gcm';
    if (kdf !== 'hkdf-sha256' || ciph !== 'aes-256-gcm') {
      throw new Error('unsupported ML-KEM key_wrap (kdf/cipher): ' + kdf + '/' + ciph);
    }
    const ct = b64ToBytes(keyWrap.ct, 'ct');
    if (ct.length !== p.ctSize) throw new Error('invalid ' + p.name + ' ciphertext length: ' + ct.length);
    const salt = b64ToBytes(keyWrap.salt, 'salt');
    if (salt.length !== 16) throw new Error('invalid key_wrap salt length');
    const nonce = b64ToBytes(keyWrap.nonce, 'nonce');
    if (nonce.length !== 12) throw new Error('invalid key_wrap nonce length');
    const wrapped = b64ToBytes(keyWrap.wrapped, 'wrapped');
    if (wrapped.length < 16) throw new Error('invalid key_wrap wrapped length');
    const seed = decodeMLKEMKeyBytes(decapsulationKey, MLKEM_SEED_SIZE, p.name + ' decapsulation seed');

    const seedDigest = toHex(await crypto.subtle.digest('SHA-256', seed));
    const cacheKey = `mlkem|${p.name}|${keyWrap.ct}|${keyWrap.salt}|${keyWrap.nonce}|${keyWrap.wrapped}|${seedDigest}`;
    const cached = _unwrapCache.get(cacheKey);
    if (cached) {
      _unwrapCache.delete(cacheKey);
      _unwrapCache.set(cacheKey, cached);
      return cached.slice();
    }

    const ss = mlkemDecaps(seed, ct, p.name);
    const info = await mlkemWrapInfo(p.name, ct);
    const kekBytes = await hkdfSha256(ss, salt, info, 32);
    const kek = await crypto.subtle.importKey('raw', kekBytes, 'AES-GCM', false, ['decrypt']);
    let plain;
    try {
      plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, tagLength: 128 }, kek, wrapped);
    } catch (e) {
      throw new Error('wrong ML-KEM decapsulation key (key_wrap authentication failed)');
    }
    const keyBytes = new Uint8Array(plain);
    _unwrapCache.set(cacheKey, keyBytes);
    if (_unwrapCache.size > KEY_WRAP_CACHE_MAX) {
      _unwrapCache.delete(_unwrapCache.keys().next().value);
    }
    return keyBytes.slice();
  }

  // Unwrap a manifest "key_wrap" with `password` (or a 64-byte FIPS 203 ML-KEM
  // seed / Base64 seed when keyWrap.kem is set), returning the block key bytes.
  async function unwrapKey(keyWrap, password) {
    if (!keyWrap || typeof keyWrap !== 'object') throw new Error('no key_wrap');
    if (keyWrap.kem) {
      return await unwrapKeyMLKEM(keyWrap, password);
    }
    const kdf = keyWrap.kdf || 'pbkdf2-sha256';
    const ciph = keyWrap.cipher || 'aes-256-gcm';
    if (kdf !== 'pbkdf2-sha256' || ciph !== 'aes-256-gcm') {
      throw new Error('unsupported key_wrap (kdf/cipher): ' + kdf + '/' + ciph);
    }
    const iterations = keyWrap.iter == null ? 200000 : keyWrap.iter;
    if (!Number.isSafeInteger(iterations) || iterations <= 0 || iterations > MAX_PBKDF2_ITERATIONS) {
      throw new Error('invalid key_wrap iterations: ' + iterations);
    }
    const salt = b64ToBytes(keyWrap.salt, 'salt');
    if (salt.length !== 16) throw new Error('invalid key_wrap salt length');
    const nonce = b64ToBytes(keyWrap.nonce, 'nonce');
    if (nonce.length !== 12) throw new Error('invalid key_wrap nonce length');
    const wrapped = b64ToBytes(keyWrap.wrapped, 'wrapped'); // ciphertext ‖ 16-byte tag
    if (wrapped.length < 16) throw new Error('invalid key_wrap wrapped length');

    const pw = toPasswordBytes(password);
    const pwDigest = toHex(await crypto.subtle.digest('SHA-256', pw));
    const cacheKey = `${keyWrap.salt}|${keyWrap.nonce}|${keyWrap.wrapped}|${iterations}|${pwDigest}`;
    const cached = _unwrapCache.get(cacheKey);
    if (cached) {
      _unwrapCache.delete(cacheKey);
      _unwrapCache.set(cacheKey, cached);
      return cached.slice();
    }

    const baseKey = await crypto.subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
    const kekBits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, baseKey, 256);
    const kek = await crypto.subtle.importKey('raw', kekBits, 'AES-GCM', false, ['decrypt']);
    let plain;
    try {
      plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, tagLength: 128 }, kek, wrapped);
    } catch (e) {
      throw new Error('wrong password (key_wrap authentication failed)');
    }
    const keyBytes = new Uint8Array(plain);
    _unwrapCache.set(cacheKey, keyBytes);
    if (_unwrapCache.size > KEY_WRAP_CACHE_MAX) {
      _unwrapCache.delete(_unwrapCache.keys().next().value);
    }
    return keyBytes.slice();
  }

  // Resolve the effective block key for a link + its manifest. Precedence:
  // explicit ?key= > manifest.key (plaintext) > unwrap(manifest.key_wrap,
  // password/dk) > DEFAULT_KEY. Returns a string (text keys) or Uint8Array (an
  // unwrapped key); makeDecryptor accepts either.
  async function resolveKey(link, manifest, passwordOverride) {
    if (link && link.urlKey && link.urlKey.length) return link.urlKey;
    if (manifest && typeof manifest.key === 'string' && manifest.key.length) return manifest.key;
    if (manifest && manifest.key_wrap) {
      if (manifest.key_wrap.kem) {
        // Reusable ML-KEM private seeds must never be sourced from URL ?pass= query strings.
        const dk = passwordOverride;
        if (!dk || (ArrayBuffer.isView(dk) && dk.byteLength === 0) || (dk instanceof ArrayBuffer && dk.byteLength === 0)) {
          throw new Error(
            'This file is ML-KEM protected (' + manifest.key_wrap.kem +
            ') — supply the decapsulation key out-of-band (not via URL ?pass=).'
          );
        }
        return await unwrapKey(manifest.key_wrap, dk);
      }
      let pw = passwordOverride;
      if (pw == null || pw === '') pw = (link && link.pass) ? link.pass : '';
      if (!pw || (ArrayBuffer.isView(pw) && pw.byteLength === 0) || (pw instanceof ArrayBuffer && pw.byteLength === 0)) {
        throw new Error('This file is password-protected — a password is required.');
      }
      return await unwrapKey(manifest.key_wrap, pw);
    }
    return DEFAULT_KEY;
  }

  function assertMethodSupported(method) {
    if (!SUPPORTED_METHODS.includes(String(method).toUpperCase())) {
      throw new Error(
        'Encryption method "' + method + '" is not supported yet (this reader implements: ' +
          SUPPORTED_METHODS.join(', ') + '). The file was stored with a different cipher.'
      );
    }
  }

  function deriveKey256(keyOrBytes) {
    const k = ArrayBuffer.isView(keyOrBytes)
      ? new Uint8Array(keyOrBytes.buffer, keyOrBytes.byteOffset, keyOrBytes.byteLength)
      : _enc.encode(String(keyOrBytes || ''));
    if (k.length === 0) throw new Error('Key must not be empty');
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) out[i] = k[i % k.length];
    return out;
  }

  function slicePlaintext(plain, dataSize) {
    if (dataSize == null) return plain;
    if (!Number.isSafeInteger(dataSize) || dataSize < 0 || dataSize > plain.length) {
      throw new Error('Decrypted block length (' + plain.length + ') is smaller than data_size (' + dataSize + ')');
    }
    return dataSize < plain.length ? plain.subarray(0, dataSize) : plain;
  }

  // Build a block decryptor bound to the link's method and key.
  // Supports AES (AES-256-CBC), AES-GCM (randomized nonce AEAD),
  // AES-GCM-DET (deterministic nonce AEAD), and NONE (plaintext framing).
  // Returns an async function (cipherBytes, dataSize, blockSize?) -> Promise<Uint8Array>.
  function makeDecryptor(method, keyStr) {
    assertMethodSupported(method);
    const upper = String(method || 'AES').trim().toUpperCase();
    if (upper === 'NONE') {
      return async function (cipherBytes, dataSize, blockSize) {
        if (!ArrayBuffer.isView(cipherBytes) || !(cipherBytes instanceof Uint8Array)) {
          cipherBytes = ArrayBuffer.isView(cipherBytes)
            ? new Uint8Array(cipherBytes.buffer, cipherBytes.byteOffset, cipherBytes.byteLength)
            : new Uint8Array(cipherBytes);
        }
        if (blockSize != null) {
          if (!Number.isSafeInteger(blockSize) || blockSize <= 0) {
            throw new Error('Invalid blockSize: ' + blockSize);
          }
          if (cipherBytes.length !== blockSize) {
            throw new Error('Invalid NONE block length: ' + cipherBytes.length + ' (expected ' + blockSize + ')');
          }
        }
        return slicePlaintext(cipherBytes, dataSize);
      };
    }
    if (upper === 'AES-GCM' || upper === 'AES-GCM-DET') {
      const ikm = ArrayBuffer.isView(keyStr)
        ? new Uint8Array(keyStr.buffer, keyStr.byteOffset, keyStr.byteLength)
        : _enc.encode(String(keyStr || ''));
      const effectiveIkm = ikm.length ? ikm : _enc.encode(DEFAULT_KEY);
      const info = _enc.encode(upper === 'AES-GCM' ? AES_GCM_INFO : AES_GCM_DET_ENC_INFO);
      let keyPromise = null;
      const getGcmKey = () => {
        if (!keyPromise) {
          keyPromise = hkdfSha256(effectiveIkm, new Uint8Array(0), info, 32)
            .then((k) => crypto.subtle.importKey('raw', k, { name: 'AES-GCM' }, false, ['decrypt']));
        }
        return keyPromise;
      };
      return async function (cipherBytes, dataSize, blockSize) {
        if (!ArrayBuffer.isView(cipherBytes) || !(cipherBytes instanceof Uint8Array)) {
          cipherBytes = ArrayBuffer.isView(cipherBytes)
            ? new Uint8Array(cipherBytes.buffer, cipherBytes.byteOffset, cipherBytes.byteLength)
            : new Uint8Array(cipherBytes);
        }
        if (blockSize != null) {
          if (!Number.isSafeInteger(blockSize) || blockSize <= 0) {
            throw new Error('Invalid blockSize: ' + blockSize);
          }
          if (cipherBytes.length !== blockSize + AES_GCM_OVERHEAD) {
            throw new Error(
              'Invalid ' + upper + ' ciphertext length: ' + cipherBytes.length +
              ' (expected ' + (blockSize + AES_GCM_OVERHEAD) + ')'
            );
          }
        } else if (cipherBytes.length < AES_GCM_OVERHEAD + 1) {
          throw new Error('Invalid ' + upper + ' ciphertext length: ' + cipherBytes.length);
        }
        const key = await getGcmKey();
        const nonce = cipherBytes.subarray(0, 12);
        const body = cipherBytes.subarray(12);
        let plainBuf;
        try {
          plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, tagLength: 128 }, key, body);
        } catch (e) {
          throw new Error(upper + ' authentication failed');
        }
        return slicePlaintext(new Uint8Array(plainBuf), dataSize);
      };
    }

    const rawKey = deriveKey256(keyStr);
    if (typeof crypto !== 'undefined' && crypto && crypto.subtle) {
      let keyPromise = null;
      const getKey = () => {
        if (!keyPromise) {
          keyPromise = crypto.subtle.importKey('raw', rawKey, { name: 'AES-CBC' }, false, ['decrypt', 'encrypt']);
        }
        return keyPromise;
      };
      return async function (cipherBytes, dataSize, blockSize) {
        if (!ArrayBuffer.isView(cipherBytes) || !(cipherBytes instanceof Uint8Array)) {
          cipherBytes = ArrayBuffer.isView(cipherBytes)
            ? new Uint8Array(cipherBytes.buffer, cipherBytes.byteOffset, cipherBytes.byteLength)
            : new Uint8Array(cipherBytes);
        }
        if (blockSize != null && cipherBytes.length !== blockSize) {
          throw new Error('Invalid AES-CBC ciphertext length: ' + cipherBytes.length + ' (expected ' + blockSize + ')');
        }
        if (cipherBytes.length < 16 || (cipherBytes.length & 15) !== 0) {
          throw new Error('Invalid AES-CBC ciphertext length: ' + cipherBytes.length);
        }
        const key = await getKey();
        const last = cipherBytes.subarray(cipherBytes.length - 16);
        const x = new Uint8Array(16);
        for (let i = 0; i < 16; i++) x[i] = 0x10 ^ last[i];
        const eBuf = await crypto.subtle.encrypt({ name: 'AES-CBC', iv: ZERO_IV }, key, x);
        const cp = new Uint8Array(cipherBytes.length + 16);
        cp.set(cipherBytes, 0);
        cp.set(new Uint8Array(eBuf, 0, 16), cipherBytes.length);
        const plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv: FIXED_IV }, key, cp));
        return slicePlaintext(plain, dataSize);
      };
    }
    const AES = root.AranAES;
    if (!AES) throw new Error('WebCrypto unavailable and AranAES (lib/aes.js) not loaded');
    const cbc = new AES.AesCbc(rawKey);
    const iv = AES.strBytes(FIXED_IV_STR);
    return async function (cipherBytes, dataSize, blockSize) {
      if (blockSize != null && cipherBytes.length !== blockSize) {
        throw new Error('Invalid AES-CBC ciphertext length: ' + cipherBytes.length + ' (expected ' + blockSize + ')');
      }
      const plain = cbc.decryptNoPad(iv, cipherBytes);
      return slicePlaintext(plain, dataSize);
    };
  }

  // Seal block key under a password using PBKDF2-HMAC-SHA256 + AES-256-GCM (ARAN-FORMAT.md §2.5).
  async function wrapKey(keyOrBytes, password, opts) {
    const keyBytes = ArrayBuffer.isView(keyOrBytes)
      ? new Uint8Array(keyOrBytes.buffer, keyOrBytes.byteOffset, keyOrBytes.byteLength)
      : _enc.encode(String(keyOrBytes || ''));
    const pw = toPasswordBytes(password);
    const iterations = opts && opts.iter != null ? opts.iter : 200000;
    if (!Number.isSafeInteger(iterations) || iterations <= 0 || iterations > MAX_PBKDF2_ITERATIONS) {
      throw new Error('invalid key_wrap iterations: ' + iterations);
    }
    const salt = (opts && opts.salt) ? new Uint8Array(opts.salt) : crypto.getRandomValues(new Uint8Array(16));
    const nonce = (opts && opts.nonce) ? new Uint8Array(opts.nonce) : crypto.getRandomValues(new Uint8Array(12));
    if (salt.length !== 16) throw new Error('key_wrap salt must be 16 bytes');
    if (nonce.length !== 12) throw new Error('key_wrap nonce must be 12 bytes');
    const baseKey = await crypto.subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
    const kekBits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, baseKey, 256);
    const kek = await crypto.subtle.importKey('raw', kekBits, 'AES-GCM', false, ['encrypt']);
    const sealed = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, tagLength: 128 }, kek, keyBytes));
    return {
      kdf: 'pbkdf2-sha256',
      salt: bytesToB64(salt),
      iter: iterations,
      cipher: 'aes-256-gcm',
      nonce: bytesToB64(nonce),
      wrapped: bytesToB64(sealed),
    };
  }

  function randomFillBytes(out) {
    // WebCrypto getRandomValues caps at 65536 bytes per call.
    for (let off = 0; off < out.length; off += 65536) {
      const end = Math.min(off + 65536, out.length);
      crypto.getRandomValues(out.subarray(off, end));
    }
    return out;
  }

  function padPlaintextBlock(data, blockSize) {
    const src = ArrayBuffer.isView(data)
      ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
      : new Uint8Array(data);
    if (src.length === 0) throw new Error('Cannot encrypt empty plaintext block');
    if (!Number.isSafeInteger(blockSize) || blockSize <= 0 || blockSize > MAX_BLOCK_BYTES) {
      throw new Error('Invalid block_size: ' + blockSize);
    }
    if (src.length > blockSize) {
      throw new Error('Plaintext length ' + src.length + ' exceeds block_size ' + blockSize);
    }
    if (src.length === blockSize) return src.slice();
    const padded = new Uint8Array(blockSize);
    padded.set(src, 0);
    randomFillBytes(padded.subarray(src.length));
    return padded;
  }

  // Build a block encryptor bound to method and key (AES, AES-GCM, AES-GCM-DET, NONE).
  // Returns an async function (plainBytes, blockSize) -> Promise<Uint8Array>.
  function makeEncryptor(method, keyStr) {
    const upper = String(method || 'AES').trim().toUpperCase();
    if (upper === 'NONE') {
      return async function (plainBytes, blockSize) {
        return padPlaintextBlock(plainBytes, blockSize);
      };
    }
    assertMethodSupported(upper);
    if (upper === 'AES-GCM' || upper === 'AES-GCM-DET') {
      const deterministic = upper === 'AES-GCM-DET';
      const ikm = ArrayBuffer.isView(keyStr)
        ? new Uint8Array(keyStr.buffer, keyStr.byteOffset, keyStr.byteLength)
        : _enc.encode(String(keyStr || ''));
      const effectiveIkm = ikm.length ? ikm : _enc.encode(DEFAULT_KEY);
      const encInfo = _enc.encode(deterministic ? AES_GCM_DET_ENC_INFO : AES_GCM_INFO);
      const nonceInfo = _enc.encode(AES_GCM_DET_NONCE_INFO);
      let keysPromise = null;
      const getKeys = () => {
        if (!keysPromise) {
          keysPromise = (async () => {
            const kEncRaw = await hkdfSha256(effectiveIkm, new Uint8Array(0), encInfo, 32);
            const encKey = await crypto.subtle.importKey('raw', kEncRaw, { name: 'AES-GCM' }, false, ['encrypt']);
            let nonceMacKey = null;
            if (deterministic) {
              const kNonceRaw = await hkdfSha256(effectiveIkm, new Uint8Array(0), nonceInfo, 32);
              nonceMacKey = await crypto.subtle.importKey('raw', kNonceRaw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
            }
            return { encKey, nonceMacKey };
          })();
        }
        return keysPromise;
      };
      return async function (plainBytes, blockSize) {
        if (blockSize + AES_GCM_OVERHEAD > MAX_CIPHERTEXT_BYTES) {
          throw new Error(upper + ' ciphertext exceeds maximum block limit');
        }
        const padded = padPlaintextBlock(plainBytes, blockSize);
        const { encKey, nonceMacKey } = await getKeys();
        let nonce;
        if (deterministic) {
          const mac = new Uint8Array(await crypto.subtle.sign('HMAC', nonceMacKey, padded));
          nonce = mac.subarray(0, 12);
        } else {
          nonce = crypto.getRandomValues(new Uint8Array(12));
        }
        const sealed = new Uint8Array(await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv: nonce, tagLength: 128 }, encKey, padded));
        const out = new Uint8Array(12 + sealed.length);
        out.set(nonce, 0);
        out.set(sealed, 12);
        return out;
      };
    }

    // Legacy AES-256-CBC (no PKCS#7 padding, fixed IV)
    const rawKey = deriveKey256(keyStr || DEFAULT_KEY);
    if (typeof crypto !== 'undefined' && crypto && crypto.subtle) {
      let keyPromise = null;
      const getKey = () => {
        if (!keyPromise) {
          keyPromise = crypto.subtle.importKey('raw', rawKey, { name: 'AES-CBC' }, false, ['encrypt']);
        }
        return keyPromise;
      };
      return async function (plainBytes, blockSize) {
        if ((blockSize & 15) !== 0) throw new Error('AES block_size must be a multiple of 16');
        const padded = padPlaintextBlock(plainBytes, blockSize);
        const key = await getKey();
        // WebCrypto AES-CBC always appends a 16-byte PKCS#7 padding block; slice it off for no-padding framing.
        const full = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: FIXED_IV }, key, padded));
        return full.subarray(0, padded.length);
      };
    }
    throw new Error('WebCrypto unavailable for AES-CBC encryption');
  }

  function _hasNonEmptySecret(v) {
    if (v == null) return false;
    if (typeof v === 'string') return v.length > 0;
    if (ArrayBuffer.isView(v) || v instanceof ArrayBuffer) return v.byteLength > 0;
    return Boolean(v);
  }

  function _prepareEncryptConfig(opts) {
    const o = opts || {};
    const hasKem = _hasNonEmptySecret(o.kemPublicKey);
    const hasPw = _hasNonEmptySecret(o.password);
    const hasEmbed = Boolean(o.embedKey);
    if ((hasKem ? 1 : 0) + (hasPw ? 1 : 0) + (hasEmbed ? 1 : 0) > 1) {
      throw new Error('kemPublicKey, password, and embedKey are mutually exclusive');
    }
    const method = String(o.method || 'AES-GCM-DET').trim().toUpperCase();
    const blockSize = o.blockSize == null ? 4 * 1024 * 1024 : o.blockSize;
    if (!Number.isSafeInteger(blockSize) || blockSize <= 0 || blockSize > MAX_BLOCK_BYTES) {
      throw new Error('Invalid blockSize: ' + blockSize);
    }
    let key = o.key;
    if (key == null || (typeof key === 'string' && !key.length) || ((ArrayBuffer.isView(key) || key instanceof ArrayBuffer) && !key.byteLength)) {
      if (hasPw || hasKem) {
        key = crypto.getRandomValues(new Uint8Array(32));
      } else {
        key = DEFAULT_KEY;
      }
    }
    const encryptor = makeEncryptor(method, key);
    return { o, hasKem, hasPw, hasEmbed, method, blockSize, key, encryptor };
  }

  async function _finalizeManifest(cfg, blockList, totalSize) {
    const manifest = {
      block_list: blockList,
      block_size: cfg.blockSize,
      method: cfg.method,
      size: totalSize,
    };
    if (cfg.hasKem) {
      manifest.key_wrap = await wrapKeyMLKEM(cfg.key, cfg.o.kemPublicKey, cfg.o.kem || 'ml-kem-768');
    } else if (cfg.hasPw) {
      manifest.key_wrap = await wrapKey(cfg.key, cfg.o.password);
    } else if (cfg.hasEmbed) {
      if (typeof cfg.key !== 'string') throw new Error('embedKey requires a UTF-8 string key');
      manifest.key = cfg.key;
    }
    return manifest;
  }

  // Encrypt a Uint8Array into content-addressed ciphertext blocks + a .Aran manifest object.
  async function encryptFile(data, opts) {
    const cfg = _prepareEncryptConfig(opts);
    const bytes = ArrayBuffer.isView(data)
      ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
      : new Uint8Array(data);
    const blocks = new Map();
    const blockList = [];
    if (bytes.length === 0) {
      const sentinel = crypto.getRandomValues(new Uint8Array(1));
      const ct = await cfg.encryptor(sentinel, cfg.blockSize);
      const hash = await sha1Hex(ct);
      blocks.set(hash, ct);
      blockList.push(hash + ',0');
    } else {
      for (let off = 0; off < bytes.length; off += cfg.blockSize) {
        if (blockList.length >= MAX_ENTRIES) {
          throw new Error('Manifest block_list exceeds maximum entry count (' + MAX_ENTRIES + ')');
        }
        const end = Math.min(off + cfg.blockSize, bytes.length);
        const chunk = bytes.subarray(off, end);
        const ct = await cfg.encryptor(chunk, cfg.blockSize);
        const hash = await sha1Hex(ct);
        if (!blocks.has(hash)) blocks.set(hash, ct);
        blockList.push(hash + ',' + chunk.length);
      }
    }
    const manifest = await _finalizeManifest(cfg, blockList, bytes.length);
    return { blocks, manifest };
  }

  // Encrypt a Web ReadableStream or (Async)Iterable<Uint8Array> into blocks + a .Aran manifest.
  async function encryptStream(readable, opts) {
    const cfg = _prepareEncryptConfig(opts);
    const onBlock = typeof cfg.o.onBlock === 'function' ? cfg.o.onBlock : null;
    const collectBlocks = cfg.o.collectBlocks != null ? Boolean(cfg.o.collectBlocks) : !onBlock;
    const blocks = new Map();
    const seen = new Set();
    const blockList = [];
    let totalSize = 0;

    const emitPlainBlock = async (plainSlice) => {
      if (blockList.length >= MAX_ENTRIES) {
        throw new Error('Manifest block_list exceeds maximum entry count (' + MAX_ENTRIES + ')');
      }
      const ct = await cfg.encryptor(plainSlice, cfg.blockSize);
      const hash = await sha1Hex(ct);
      if (!seen.has(hash)) {
        seen.add(hash);
        if (onBlock) await onBlock(hash, ct);
        if (collectBlocks) blocks.set(hash, ct);
      }
      blockList.push(hash + ',' + plainSlice.length);
      totalSize += plainSlice.length;
    };

    const buf = new Uint8Array(cfg.blockSize);
    let filled = 0;
    const consumeChunk = async (rawChunk) => {
      if (rawChunk == null) return;
      const chunk = toUint8(rawChunk);
      let off = 0;
      while (off < chunk.length) {
        if (filled === 0 && chunk.length - off >= cfg.blockSize) {
          await emitPlainBlock(chunk.subarray(off, off + cfg.blockSize));
          off += cfg.blockSize;
        } else {
          const take = Math.min(cfg.blockSize - filled, chunk.length - off);
          buf.set(chunk.subarray(off, off + take), filled);
          filled += take;
          off += take;
          if (filled === cfg.blockSize) {
            await emitPlainBlock(buf);
            filled = 0;
          }
        }
      }
    };

    if (readable && typeof readable.getReader === 'function') {
      const reader = readable.getReader();
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          await consumeChunk(value);
        }
      } finally {
        reader.releaseLock();
      }
    } else if (readable && (typeof readable[Symbol.asyncIterator] === 'function' || typeof readable[Symbol.iterator] === 'function')) {
      for await (const chunk of readable) {
        await consumeChunk(chunk);
      }
    } else {
      throw new Error('encryptStream requires a ReadableStream or (Async)Iterable');
    }

    if (filled > 0) {
      await emitPlainBlock(buf.subarray(0, filled));
    } else if (blockList.length === 0) {
      const sentinel = crypto.getRandomValues(new Uint8Array(1));
      const ct = await cfg.encryptor(sentinel, cfg.blockSize);
      const hash = await sha1Hex(ct);
      seen.add(hash);
      if (onBlock) await onBlock(hash, ct);
      if (collectBlocks) blocks.set(hash, ct);
      blockList.push(hash + ',0');
    }

    const manifest = await _finalizeManifest(cfg, blockList, totalSize);
    return { blocks, manifest };
  }

  // Build a random-access / streaming reader over a manifest and fetchBlockFn(hash, index).
  function createReader(manifest, fetchBlockFn, opts) {
    if (typeof fetchBlockFn !== 'function') {
      throw new Error('createReader requires fetchBlockFn(hash, index)');
    }
    const clone = manifest && typeof manifest === 'object'
      ? Object.assign({}, manifest, {
          block_list: Array.isArray(manifest.block_list) ? manifest.block_list.slice() : manifest.block_list,
        })
      : manifest;
    const m = normalizeManifest(clone);
    assertMethodSupported(m.method);
    const entries = parseEntries(m);
    const spans = [];
    let offset = 0;
    for (let i = 0; i < entries.length; i++) {
      const len = Math.min(entries[i].dataSize, Math.max(0, m.size - offset));
      spans.push({ index: i, entry: entries[i], start: offset, end: offset + len });
      offset += len;
    }

    const o = opts || {};
    const cacheCap = o.cacheBlocks == null ? 4 : Math.max(0, Number(o.cacheBlocks) || 0);
    const verifyHash = o.verifyHash !== false;
    const cache = new Map();
    let decryptorPromise = null;

    const getDecryptor = () => {
      if (!decryptorPromise) {
        decryptorPromise = (async () => {
          let effKey;
          if (_hasNonEmptySecret(o.key)) {
            effKey = o.key;
          } else {
            const secret = (m.key_wrap && m.key_wrap.kem)
              ? (_hasNonEmptySecret(o.kemPrivateKey) ? o.kemPrivateKey : o.password)
              : o.password;
            effKey = await resolveKey(o.link || null, m, secret);
          }
          return makeDecryptor(m.method, effKey);
        })();
      }
      return decryptorPromise;
    };

    const getPlainBlock = async (idx, signal) => {
      if (signal) signal.throwIfAborted();
      const entry = entries[idx];
      const cacheKey = entry.hash;
      if (cacheCap > 0 && cache.has(cacheKey)) {
        const hit = cache.get(cacheKey);
        cache.delete(cacheKey);
        cache.set(cacheKey, hit);
        return hit;
      }
      const dec = await getDecryptor();
      const rawFetched = await fetchBlockFn(entry.hash, idx, signal ? { signal } : undefined);
      if (signal) signal.throwIfAborted();
      if (rawFetched == null) {
        throw new Error('Missing block ' + entry.hash);
      }
      const raw = ArrayBuffer.isView(rawFetched)
        ? new Uint8Array(rawFetched.buffer, rawFetched.byteOffset, rawFetched.byteLength)
        : new Uint8Array(rawFetched);
      if (raw.length > MAX_CIPHERTEXT_BYTES) {
        throw new Error('Block ' + entry.hash + ' exceeds maximum size (' + raw.length + ' > ' + MAX_CIPHERTEXT_BYTES + ')');
      }
      if (verifyHash) {
        const gotHash = await sha1Hex(raw);
        if (gotHash !== entry.hash) {
          throw new Error('Block SHA-1 mismatch for ' + entry.hash + ' (got ' + gotHash + ')');
        }
      }
      const plain = await dec(raw, null, m.block_size);
      if (cacheCap > 0) {
        cache.set(cacheKey, plain);
        if (cache.size > cacheCap) {
          cache.delete(cache.keys().next().value);
        }
      }
      return plain;
    };

    const sliceEntryFrame = (sp, plain) => {
      const entryOff = sp.entry.offset || 0;
      const entryLen = sp.entry.dataSize;
      if (entryOff < 0 || entryOff + entryLen > plain.length) {
        throw new Error('Decrypted block length (' + plain.length + ') is smaller than extent ' + entryLen + '@' + entryOff);
      }
      return entryOff;
    };

    const normalizeBounds = (start, end) => {
      const s = start == null ? 0 : start;
      const e = end == null ? (m.size - 1) : end;
      if (m.size === 0) {
        if (s === 0 && e < 0) return { empty: true, start: 0, end: -1 };
        throw new Error('Byte range out of bounds for empty file: ' + s + '..' + e);
      }
      if (!Number.isSafeInteger(s) || !Number.isSafeInteger(e) || s < 0 || s >= m.size || e < s) {
        throw new Error('Invalid byte range: ' + s + '..' + e);
      }
      return { empty: false, start: s, end: Math.min(e, m.size - 1) };
    };

    async function readRange(start, end) {
      if (o.signal) o.signal.throwIfAborted();
      const bounds = normalizeBounds(start, end);
      if (bounds.empty) {
        await getDecryptor();
        return new Uint8Array(0);
      }
      const out = new Uint8Array(bounds.end - bounds.start + 1);
      let outOff = 0;
      for (let i = 0; i < spans.length; i++) {
        const sp = spans[i];
        if (sp.end <= bounds.start) continue;
        if (sp.start > bounds.end) break;
        const plain = await getPlainBlock(sp.index, o.signal);
        const entryOff = sliceEntryFrame(sp, plain);
        const copyStart = Math.max(bounds.start, sp.start) - sp.start;
        const copyEnd = Math.min(bounds.end + 1, sp.end) - sp.start;
        if (copyEnd > copyStart) {
          out.set(plain.subarray(entryOff + copyStart, entryOff + copyEnd), outOff);
          outOff += (copyEnd - copyStart);
        }
      }
      return out;
    }

    async function readAll() {
      if (o.signal) o.signal.throwIfAborted();
      await getDecryptor();
      if (m.size === 0) return new Uint8Array(0);
      return readRange(0, m.size - 1);
    }

    function stream(rangeOpts) {
      const ro = rangeOpts || {};
      const sig = ro.signal || o.signal;
      const bounds = normalizeBounds(ro.start, ro.end);
      let spanIdx = 0;
      let initialized = false;
      return new ReadableStream({
        async start() {
          if (sig) sig.throwIfAborted();
          while (spanIdx < spans.length && spans[spanIdx].end <= bounds.start) {
            spanIdx++;
          }
        },
        async pull(controller) {
          try {
            if (sig) sig.throwIfAborted();
            if (!initialized) {
              initialized = true;
              await getDecryptor();
            }
            if (bounds.empty) {
              controller.close();
              return;
            }
            while (spanIdx < spans.length) {
              const sp = spans[spanIdx];
              if (sp.start > bounds.end) {
                controller.close();
                return;
              }
              spanIdx++;
              const copyStart = Math.max(bounds.start, sp.start) - sp.start;
              const copyEnd = Math.min(bounds.end + 1, sp.end) - sp.start;
              if (copyEnd > copyStart) {
                const plain = await getPlainBlock(sp.index, sig);
                const entryOff = sliceEntryFrame(sp, plain);
                controller.enqueue(plain.slice(entryOff + copyStart, entryOff + copyEnd));
                return;
              }
            }
            controller.close();
          } catch (err) {
            controller.error(err);
          }
        },
      });
    }

    return {
      manifest: m,
      size: m.size,
      readRange,
      readAll,
      stream,
    };
  }

  function decryptStream(manifest, fetchBlockFn, opts) {
    return createReader(manifest, fetchBlockFn, opts).stream(opts);
  }

  const api = {
    FIXED_IV_STR,
    DEFAULT_KEY,
    SUPPORTED_METHODS,
    parseAranUrl,
    normalizeInput,
    resolveSource,
    isAranRef,
    guessMime,
    normalizeManifest,
    parseBlockEntry,
    parseEntries,
    parseRangeHeader,
    loadManifest,
    fetchBlock,
    assertBufferable,
    sha1Hex,
    deriveKey256,
    hkdfSha256,
    makeDecryptor,
    makeEncryptor,
    encryptFile,
    encryptStream,
    createReader,
    decryptStream,
    wrapKey,
    unwrapKey,
    wrapKeyMLKEM,
    unwrapKeyMLKEM,
    mlkemGenerateKeypair,
    mlkemKeygenFromSeed,
    mlkemEncaps,
    mlkemDecaps,
    resolveKey,
    assertMethodSupported,
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.AranCore = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
