import assert from 'node:assert/strict';
import {
  encryptFile,
  makeDecryptor,
  makeEncryptor,
  mlkemGenerateKeypair,
  mlkemKeygenFromSeed,
  parseEntries,
  resolveKey,
  sha1Hex,
  unwrapKey,
  wrapKey,
  wrapKeyMLKEM,
} from '../index.mjs';

const CANONICAL_DET_CT_HEX =
  'ccf48d05eefdf95d7ca21db0f3e2f0f91d8bae71d02cb2076ae4e82bc795ded23eaceaef6f187dad8d5463c7b5943aeeacbdb66f25de554eed2a664a';
const CANONICAL_DET_SHA1 = '142905AC238FFD7141ABEFB36138997BE6A44874';

function toHex(u8) {
  return Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
}

// 1. AES-GCM-DET canonical vector & dedup
{
  const pt = Uint8Array.from({ length: 32 }, (_, i) => i);
  const enc = makeEncryptor('AES-GCM-DET', 'my-block-key');
  const ct1 = await enc(pt, 32);
  const ct2 = await enc(pt, 32);
  assert.equal(toHex(ct1), CANONICAL_DET_CT_HEX);
  assert.equal(toHex(ct2), CANONICAL_DET_CT_HEX);
  assert.equal(await sha1Hex(ct1), CANONICAL_DET_SHA1);
  const dec = makeDecryptor('AES-GCM-DET', 'my-block-key');
  assert.deepEqual(await dec(ct1, 32), pt);
}

// 2. AES-GCM randomized + AES-CBC + NONE roundtrip
for (const [method, bs] of [
  ['AES', 32],
  ['AES-GCM', 55],
  ['AES-GCM-DET', 55],
  ['NONE', 40],
]) {
  const pt = new TextEncoder().encode('hello aran js-sdk encrypt!');
  const enc = makeEncryptor(method, 'secret-block-key');
  const dec = makeDecryptor(method, 'secret-block-key');
  const ct = await enc(pt, bs);
  const got = await dec(ct, pt.length, bs);
  assert.deepEqual(got, pt, method);
  if (method === 'AES-GCM' || method === 'AES-GCM-DET') {
    await assert.rejects(() => dec(ct, pt.length, bs + 16), /ciphertext length/i);
  }
}

// 2b. Caller buffer mutation isolation (AES-GCM-DET async HMAC + NONE map integrity)
{
  const buf = Uint8Array.from({ length: 32 }, (_, i) => i);
  const encDet = makeEncryptor('AES-GCM-DET', 'my-block-key');
  const p = encDet(buf, 32);
  buf.fill(0xff); // mutate caller buffer while HMAC/encrypt is in flight
  const ct = await p;
  assert.equal(toHex(ct), CANONICAL_DET_CT_HEX);

  const noneBuf = new TextEncoder().encode('0123456789abcdef');
  const { blocks, manifest } = await encryptFile(noneBuf, { method: 'NONE', blockSize: 16 });
  noneBuf.fill(0); // mutate caller buffer after encryptFile returns
  const [entry] = parseEntries(manifest);
  assert.equal(await sha1Hex(blocks.get(entry.hash)), entry.hash);
  const decNone = makeDecryptor(manifest.method);
  assert.equal(new TextDecoder().decode(await decNone(blocks.get(entry.hash), entry.dataSize, manifest.block_size)), '0123456789abcdef');
}

// 3. Password wrapKey / unwrapKey canonical vector + binary password + strict validation
{
  const salt = Uint8Array.from({ length: 16 }, (_, i) => i);
  const nonce = Uint8Array.from({ length: 12 }, (_, i) => 16 + i);
  const kw = await wrapKey('my-block-key', 'hunter2', { iter: 200000, salt, nonce });
  assert.equal(kw.wrapped, 'UJbg5Yu45beUpMYenIbw5o7J7mGIQskfQ02p+w==');
  const unwrapped = await unwrapKey(kw, 'hunter2');
  assert.equal(new TextDecoder().decode(unwrapped), 'my-block-key');

  // Binary Uint8Array password roundtrip
  const binPw = Uint8Array.of(0, 255, 42, 13, 10);
  const binKw = await wrapKey('secret-key', binPw, { iter: 1000 });
  assert.equal(new TextDecoder().decode(await unwrapKey(binKw, binPw)), 'secret-key');

  // Strict length/base64 rejection on unwrap
  await assert.rejects(() => unwrapKey({ ...binKw, salt: btoa('short') }, binPw), /salt length/i);
  await assert.rejects(() => unwrapKey({ ...binKw, nonce: btoa('short') }, binPw), /nonce length/i);
  await assert.rejects(() => unwrapKey({ ...binKw, wrapped: btoa('short') }, binPw), /wrapped length/i);
  await assert.rejects(() => unwrapKey({ ...binKw, salt: 'not valid base64!' }, binPw), /base64/i);
}

// 3b. Manifest validation (reject key + key_wrap, allow 0-byte sentinel, enforce loadManifest maxBytes)
{
  const { normalizeManifest, loadManifest } = await import('../index.mjs');
  const h = 'A'.repeat(40);
  assert.throws(() => normalizeManifest({
    block_list: [`${h},16`], block_size: 16, method: 'AES', size: 16, key: '', key_wrap: {},
  }), /both key and key_wrap/i);
  const zeroM = normalizeManifest({ block_list: [`${h},0`], block_size: 16, method: 'AES-GCM', size: 0 });
  assert.equal(zeroM.size, 0);
  assert.equal(parseEntries(zeroM)[0].dataSize, 0);

  await assert.rejects(() => loadManifest('https://example.test/big.Aran', {
    maxBytes: 32,
    fetchImpl: async () => new Response('x'.repeat(100), { status: 200 }),
  }), /maximum allowed size/i);
}

// 3c. Verify browser.mjs (browser-native ESM) and index.cjs (Node CJS) entry points
{
  const browserMod = await import('../browser.mjs');
  assert.equal(typeof browserMod.encryptFile, 'function');
  assert.equal(typeof browserMod.AranAES.AesCbc, 'function');

  const { createRequire } = await import('node:module');
  const req = createRequire(import.meta.url);
  const cjsMod = req('../index.cjs');
  assert.equal(typeof cjsMod.encryptFile, 'function');
  assert.equal(typeof cjsMod.AranAES.AesCbc, 'function');
}

// 4. ML-KEM-768 / ML-KEM-1024 canonical vectors + encryptFile end-to-end
{
  const seed = Uint8Array.from({ length: 64 }, (_, i) => i);
  const salt = Uint8Array.from({ length: 16 }, (_, i) => i);
  const nonce = Uint8Array.from({ length: 12 }, (_, i) => 16 + i);
  const m = Uint8Array.from({ length: 32 }, (_, i) => i);
  for (const [kem, wantWrapped] of [
    ['ml-kem-768', '9d7UYaHCRR4wGYLqO3yMHiYgXef278gfBtmPfg=='],
    ['ml-kem-1024', '3RnF5bLs+sk1EspzPbnCMGBNOcsUC8usHRasQA=='],
  ]) {
    const { ek, dkSeed } = mlkemKeygenFromSeed(seed, kem);
    const kw = await wrapKeyMLKEM('my-block-key', ek, kem, { salt, nonce, m });
    assert.equal(kw.wrapped, wantWrapped);
    assert.equal(new TextDecoder().decode(await unwrapKey(kw, dkSeed)), 'my-block-key');
  }

  const { ek, dkSeed } = mlkemGenerateKeypair('ml-kem-768');
  const payload = new TextEncoder().encode('Aran JS SDK end-to-end post-quantum file! '.repeat(20));
  const { blocks, manifest } = await encryptFile(payload, {
    method: 'AES-GCM-DET',
    blockSize: 256,
    kemPublicKey: ek,
    kem: 'ml-kem-768',
  });
  const key = await resolveKey(null, manifest, dkSeed);
  const dec = makeDecryptor(manifest.method, key);
  const out = new Uint8Array(manifest.size);
  let pos = 0;
  for (const entry of parseEntries(manifest)) {
    const plain = await dec(blocks.get(entry.hash), entry.dataSize);
    out.set(plain, pos);
    pos += plain.length;
  }
  assert.deepEqual(out, payload);
}

// 5. Cross-SDK MAX_BLOCK_BYTES parity (64 MiB) & Node 18 missing globalThis.crypto fallback
{
  const { normalizeManifest } = await import('../index.mjs');
  const h = 'B'.repeat(40);
  const max64MiB = 64 * 1024 * 1024;
  const okM = normalizeManifest({
    block_list: [`${h},${max64MiB}`], block_size: max64MiB, method: 'AES', size: max64MiB,
  });
  assert.equal(okM.block_size, max64MiB);
  assert.throws(() => normalizeManifest({
    block_list: [`${h},${max64MiB + 16}`], block_size: max64MiB + 16, method: 'AES', size: max64MiB + 16,
  }), /invalid manifest block_size/i);

  // fetchBlock default maxBytes must allow 64 MiB + 28-byte AES-GCM frame overhead, while rejecting 64 MiB + 29
  const { fetchBlock } = await import('../index.mjs');
  await assert.rejects(() => fetchBlock('https://example.test/meta/' + h, h, {
    retries: 0,
    fetchImpl: async () => new Response(new Uint8Array(4), {
      status: 200,
      headers: { 'content-length': String(max64MiB + 28) },
    }),
  }), /hash mismatch/i);
  await assert.rejects(() => fetchBlock('https://example.test/meta/' + h, h, {
    retries: 0,
    fetchImpl: async () => new Response(new Uint8Array(4), {
      status: 200,
      headers: { 'content-length': String(max64MiB + 29) },
    }),
  }), /exceeds max size/i);

  // createReader must accept a max-size 64 MiB AES-GCM-DET ciphertext block (64 MiB + 28 bytes)
  // and reject an oversized block (64 MiB + 29 bytes)
  const { createReader } = await import('../index.mjs');
  const encMax = makeEncryptor('AES-GCM-DET', 'max-block-key');
  const maxPlain = new Uint8Array(128);
  for (let i = 0; i < maxPlain.length; i++) maxPlain[i] = (i * 7) & 0xff;
  const maxCt = await encMax(maxPlain, max64MiB);
  assert.equal(maxCt.length, max64MiB + 28);
  const maxHash = await sha1Hex(maxCt);
  const maxManifest = {
    block_list: [`${maxHash},${maxPlain.length}`],
    block_size: max64MiB,
    method: 'AES-GCM-DET',
    size: maxPlain.length,
  };
  const maxReader = createReader(maxManifest, async () => maxCt, {
    key: 'max-block-key',
  });
  const gotMax = await maxReader.readRange(0, maxPlain.length - 1);
  assert.deepEqual(gotMax, maxPlain);

  const oversizedReader = createReader(maxManifest, async () => new Uint8Array(max64MiB + 29), {
    key: 'max-block-key',
    verifyHash: false,
  });
  await assert.rejects(() => oversizedReader.readRange(0, 0), /exceeds maximum size/i);

  // Simulate Node 18 without globalThis.crypto when requiring aran-core.js directly
  const fs = await import('node:fs');
  const vm = await import('node:vm');
  const { createRequire } = await import('node:module');
  const req = createRequire(import.meta.url);
  const src = fs.readFileSync(new URL('../aran-core.js', import.meta.url), 'utf8');
  const sandbox = {
    module: { exports: {} },
    require: req,
    process,
    URL,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    Uint32Array,
    Int32Array,
    ArrayBuffer,
    Map,
    Promise,
    Error,
    Number,
    String,
    Math,
    Object,
    Array,
    JSON,
    btoa,
    atob,
    setTimeout,
    clearTimeout,
    crypto: undefined,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(src, sandbox, { filename: 'aran-core.js' });
  const isolated = sandbox.module.exports;
  const unwrapped = await isolated.unwrapKey({
    kdf: 'pbkdf2-sha256',
    salt: 'AAECAwQFBgcICQoLDA0ODw==',
    iter: 200000,
    cipher: 'aes-256-gcm',
    nonce: 'EBESExQVFhcYGRob',
    wrapped: 'UJbg5Yu45beUpMYenIbw5o7J7mGIQskfQ02p+w==',
  }, 'hunter2');
  assert.equal(new TextDecoder().decode(unwrapped), 'my-block-key');
}

console.log('encrypt.test.mjs: all assertions passed');
