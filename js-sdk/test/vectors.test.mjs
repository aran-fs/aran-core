import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createReader,
  decryptStream,
  encryptFile,
  encryptStream,
  makeDecryptor,
  makeEncryptor,
  mlkemGenerateKeypair,
  mlkemKeygenFromSeed,
  normalizeManifest,
  parseBlockEntry,
  sha1Hex,
  unwrapKey,
  wrapKey,
} from '../index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsPath = path.resolve(__dirname, '../../docs/canonical-vectors.json');
const vectors = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));

function fromHex(hex) {
  return Uint8Array.from(Buffer.from(hex, 'hex'));
}

function toHex(u8) {
  return Buffer.from(u8).toString('hex');
}

// 1. Canonical vectors fixture verification
{
  const vDet = vectors.aes_gcm_det;
  const pt = fromHex(vDet.plaintext_hex);
  const enc = makeEncryptor('AES-GCM-DET', vDet.key);
  const ct = await enc(pt, vDet.block_size);
  assert.equal(toHex(ct), vDet.ciphertext_hex);
  assert.equal(await sha1Hex(ct), vDet.sha1);
  const dec = makeDecryptor('AES-GCM-DET', vDet.key);
  assert.deepEqual(await dec(ct, pt.length, vDet.block_size), pt);

  const vPw = vectors.password_key_wrap;
  const salt = Uint8Array.from(Buffer.from(vPw.key_wrap.salt, 'base64'));
  const nonce = Uint8Array.from(Buffer.from(vPw.key_wrap.nonce, 'base64'));
  const kw = await wrapKey(vPw.key, vPw.password, {
    iter: vPw.key_wrap.iter,
    salt,
    nonce,
  });
  assert.deepEqual(kw, vPw.key_wrap);
  assert.equal(
    new TextDecoder().decode(await unwrapKey(vPw.key_wrap, vPw.password)),
    vPw.key
  );

  for (const kemName of ['ml-kem-768', 'ml-kem-1024']) {
    const vKem = vectors.mlkem_key_wrap[kemName];
    const seed = Uint8Array.from(Buffer.from(vKem.seed_b64, 'base64'));
    const { ek, dkSeed } = mlkemKeygenFromSeed(seed, kemName);
    const ekSha = crypto.createHash('sha256').update(ek).digest('hex');
    assert.equal(ekSha, vKem.ek_sha256);
    assert.equal(
      new TextDecoder().decode(await unwrapKey(vKem.key_wrap, dkSeed)),
      vKem.key
    );
  }
}

// 2. parseBlockEntry & normalizeManifest alignment
{
  const lowerHash = 'ab'.repeat(20);
  const upperHash = lowerHash.toUpperCase();
  const ent = parseBlockEntry(`${lowerHash},128`, 256, false);
  assert.equal(ent.hash, upperHash);
  assert.equal(ent.dataSize, 128);
  assert.equal(ent.ds, 128);
  assert.equal(ent.offset, 0);
  const entZeroOff = parseBlockEntry(`${lowerHash},128@0`, 256, false);
  assert.equal(entZeroOff.hash, upperHash);
  assert.equal(entZeroOff.dataSize, 128);
  assert.equal(entZeroOff.offset, 0);
  assert.throws(
    () => parseBlockEntry(`${lowerHash},128,ignored-extra-field,more`, 256, false),
    /data_size/i
  );

  assert.throws(
    () => normalizeManifest({ block_list: [], block_size: 16, method: 'AES-GCM', size: 0 }),
    /empty/i
  );
  assert.throws(
    () =>
      normalizeManifest({
        block_list: [`${upperHash},16`, `${'CD'.repeat(20)},0`],
        block_size: 16,
        method: 'AES-GCM',
        size: 16,
      }),
    /data_size/i
  );
  const zeroManifest = normalizeManifest({
    block_list: [`${lowerHash},0`],
    block_size: 32,
    method: 'AES-GCM',
    size: 0,
  });
  assert.equal(zeroManifest.size, 0);
  assert.throws(
    () =>
      normalizeManifest({
        block_list: [`${lowerHash},0,extra`],
        block_size: 32,
        method: 'AES-GCM',
        size: 0,
      }),
    /data_size/i
  );
}

// 3. Mutually exclusive wrap options and 0-byte sentinel roundtrip
{
  const { ek, dkSeed } = mlkemGenerateKeypair('ml-kem-768');
  await assert.rejects(
    () =>
      encryptFile(new Uint8Array([1, 2, 3]), {
        password: 'pw',
        kemPublicKey: ek,
      }),
    /mutually exclusive/i
  );
  await assert.rejects(
    () =>
      encryptFile(new Uint8Array([1, 2, 3]), {
        password: 'pw',
        embedKey: true,
      }),
    /mutually exclusive/i
  );

  const emptyRes = await encryptFile(new Uint8Array(0), {
    method: 'AES-GCM-DET',
    blockSize: 64,
    kemPublicKey: ek,
    kem: 'ml-kem-768',
  });
  assert.equal(emptyRes.manifest.size, 0);
  assert.equal(emptyRes.manifest.block_list.length, 1);
  assert.ok(emptyRes.manifest.block_list[0].endsWith(',0'));

  const reader = createReader(
    emptyRes.manifest,
    async (hash) => emptyRes.blocks.get(hash),
    { kemPrivateKey: dkSeed }
  );
  assert.equal(reader.size, 0);
  assert.deepEqual(await reader.readAll(), new Uint8Array(0));
  const streamChunks = [];
  for await (const c of reader.stream()) streamChunks.push(c);
  assert.equal(streamChunks.length, 0);
}

// 4. createReader (range, LRU cache, tamper rejection), decryptStream & encryptStream
{
  const payload = crypto.randomBytes(1000);
  const { ek, dkSeed } = mlkemGenerateKeypair('ml-kem-1024');
  const streamedBlocks = new Map();
  let callbackCalls = 0;

  async function* chunkSource() {
    for (let off = 0; off < payload.length; off += 173) {
      yield payload.subarray(off, Math.min(off + 173, payload.length));
    }
  }

  const streamRes = await encryptStream(chunkSource(), {
    method: 'AES-GCM-DET',
    blockSize: 300,
    kemPublicKey: ek,
    kem: 'ml-kem-1024',
    onBlock: async (hash, ct) => {
      callbackCalls++;
      streamedBlocks.set(hash, ct);
    },
  });
  assert.equal(streamRes.blocks.size, 0); // collectBlocks defaults false when onBlock supplied
  assert.equal(callbackCalls, 4);
  assert.equal(streamRes.manifest.block_list.length, 4);

  let fetchCalls = 0;
  const reader = createReader(
    streamRes.manifest,
    async (hash) => {
      fetchCalls++;
      return streamedBlocks.get(hash);
    },
    { kemPrivateKey: dkSeed, cacheBlocks: 2 }
  );

  // Cross-block range across blocks 0 and 1
  const slice = await reader.readRange(250, 349);
  assert.deepEqual(Buffer.from(slice), payload.subarray(250, 350));
  assert.equal(fetchCalls, 2);

  // Reading inside block 1 hits LRU cache
  const slice2 = await reader.readRange(310, 320);
  assert.deepEqual(Buffer.from(slice2), payload.subarray(310, 321));
  assert.equal(fetchCalls, 2);

  // Full read via decryptStream + Web ReadableStream input for encryptStream
  const decStream = decryptStream(
    streamRes.manifest,
    async (hash) => streamedBlocks.get(hash),
    { kemPrivateKey: dkSeed, start: 100, end: 899 }
  );
  const parts = [];
  for await (const chunk of decStream) parts.push(Buffer.from(chunk));
  assert.deepEqual(Buffer.concat(parts), payload.subarray(100, 900));

  // Web ReadableStream + Map collection + dedup + empty stream
  const dupData = Buffer.concat([Buffer.alloc(128, 0x41), Buffer.alloc(128, 0x41)]);
  const rs = new ReadableStream({
    start(controller) {
      controller.enqueue(dupData);
      controller.close();
    },
  });
  const dedupRes = await encryptStream(rs, {
    method: 'AES-GCM-DET',
    blockSize: 128,
    password: 'pw',
  });
  assert.equal(dedupRes.manifest.block_list.length, 2);
  assert.equal(dedupRes.blocks.size, 1);

  // Empty ReadableStream sentinel
  const emptyRs = new ReadableStream({
    start(controller) {
      controller.close();
    },
  });
  const emptyStreamRes = await encryptStream(emptyRs, { method: 'AES-GCM-DET', blockSize: 64 });
  assert.equal(emptyStreamRes.manifest.size, 0);
  assert.ok(emptyStreamRes.manifest.block_list[0].endsWith(',0'));

  // SHA-1 tampering rejection in createReader
  const firstHash = streamRes.manifest.block_list[0].split(',')[0];
  const tampered = new Uint8Array(streamedBlocks.get(firstHash));
  tampered[0] ^= 0xff;
  const badReader = createReader(
    streamRes.manifest,
    async (hash) => (hash === firstHash ? tampered : streamedBlocks.get(hash)),
    { kemPrivateKey: dkSeed }
  );
  await assert.rejects(() => badReader.readAll(), /SHA-1 mismatch/i);

  // Method trimming and MAX_BLOCK_BYTES guard in createReader
  const trimmedRes = await encryptFile(new Uint8Array([1, 2, 3]), {
    method: ' aes-gcm-det ',
    blockSize: 16,
    key: 'trim-key',
  });
  assert.equal(trimmedRes.manifest.method, 'AES-GCM-DET');
  const oversizedReader = createReader(
    trimmedRes.manifest,
    async () => Buffer.allocUnsafe(128 * 1024 * 1024 + 1),
    { key: 'trim-key' }
  );
  await assert.rejects(() => oversizedReader.readAll(), /exceeds maximum size/i);
}

// 5. packed_subblock canonical vector, range/stream slicing & malformed rejection
{
  const vp = vectors.packed_subblock;
  const blockMap = new Map();
  const enc = makeEncryptor(vp.method, vp.key);
  for (const b of vp.blocks) {
    const pt = fromHex(b.plaintext_hex);
    const ct = await enc(pt, vp.block_size);
    assert.equal(toHex(ct), b.ciphertext_hex);
    assert.equal(await sha1Hex(ct), b.sha1);
    blockMap.set(b.sha1, ct);
  }

  for (const [label, node, hasRange] of [
    ['single_slice', vp.single_slice, false],
    ['split_tail', vp.split_tail, true],
    ['truncated_explicit_size', vp.truncated_explicit_size, false],
    ['truncated_packed', vp.truncated_packed, false],
    ['zero_size_sentinel', vp.zero_size_sentinel, false],
  ]) {
    const r = createReader(
      { block_list: node.block_list, block_size: vp.block_size, method: vp.method, size: node.size },
      async (hash) => blockMap.get(hash),
      { key: vp.key }
    );
    assert.equal(toHex(await r.readAll()), node.expected_hex, label);
    const streamParts = [];
    for await (const ch of r.stream()) streamParts.push(Buffer.from(ch));
    assert.equal(Buffer.concat(streamParts).toString('hex'), node.expected_hex, label + ' stream');
    if (hasRange) {
      assert.equal(
        toHex(await r.readRange(node.range_start, node.range_end)),
        node.range_expected_hex,
        label + ' range'
      );
    }
  }

  const h1 = vp.blocks[0].sha1;
  const h2 = vp.blocks[1].sha1;
  // Valid explicit @0 is accepted on read
  const zeroOffNorm = normalizeManifest({
    block_list: [`${h1},10@0`],
    block_size: 32,
    method: 'AES',
    size: 10,
  });
  assert.equal(zeroOffNorm.size, 10);

  for (const bad of [
    { block_list: [`${h1},10@23`], block_size: 32, method: 'AES', size: 10 },
    { block_list: [`${h1},0@1`], block_size: 32, method: 'AES-GCM', size: 0 },
    { block_list: [`${h1},10`, `${h2},5`], block_size: 32, method: 'AES', size: 15 },
    { block_list: [`${h1},10@+1`], block_size: 32, method: 'AES', size: 10 },
    { block_list: [`${h1},10@-1`], block_size: 32, method: 'AES', size: 10 },
    { block_list: [`${h1},+10`], block_size: 32, method: 'AES', size: 10 },
    { block_list: [`${h1},-10`], block_size: 32, method: 'AES', size: 10 },
    { block_list: [`${h1},10@`], block_size: 32, method: 'AES', size: 10 },
    { block_list: [`${h1},10@1@2`], block_size: 32, method: 'AES', size: 10 },
    { block_list: [`${h1},4,8`], block_size: 32, method: 'NONE', size: 4 },
    { block_list: [`${h1}, 4`], block_size: 32, method: 'NONE', size: 4 },
    { block_list: [`${h1},4 `], block_size: 32, method: 'NONE', size: 4 },
    { block_list: [`${h1},4 @0`], block_size: 32, method: 'NONE', size: 4 },
    { block_list: [`${h1},4@ 0`], block_size: 32, method: 'NONE', size: 4 },
    { block_list: [`${h1},4@0 `], block_size: 32, method: 'NONE', size: 4 },
    { block_list: [` ${h1},4`], block_size: 32, method: 'NONE', size: 4 },
    { block_list: [`${h1} ,4`], block_size: 32, method: 'NONE', size: 4 },
  ]) {
    assert.throws(() => normalizeManifest(bad), /./, JSON.stringify(bad.block_list));
  }
  // Shared AES-CBC full-block deterministic vector & invalid_manifests
  {
    const va = vectors.aes_cbc;
    const encAes = makeEncryptor('AES', va.key);
    const ctAes = await encAes(fromHex(va.plaintext_hex), va.block_size);
    assert.equal(toHex(ctAes), va.ciphertext_hex);
    assert.equal(await sha1Hex(ctAes), va.sha1);

    for (const item of vectors.invalid_manifests) {
      assert.throws(() => normalizeManifest(item.manifest), /./, item.name);
    }
  }
}

console.log('vectors.test.mjs: all assertions passed');

