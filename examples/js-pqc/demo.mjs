import assert from 'node:assert/strict';
import {
  createReader,
  encryptStream,
  mlkemGenerateKeypair,
} from '../../js-sdk/index.mjs';

const { ek, dkSeed } = mlkemGenerateKeypair('ml-kem-768');
const payload = new TextEncoder().encode(
  'Hello from Aran JS SDK with AES-GCM-DET + ML-KEM-768!\n'.repeat(30)
);

async function* chunks() {
  for (let off = 0; off < payload.length; off += 250) {
    yield payload.subarray(off, Math.min(off + 250, payload.length));
  }
}

const { blocks, manifest } = await encryptStream(chunks(), {
  method: 'AES-GCM-DET',
  blockSize: 512,
  kemPublicKey: ek,
  kem: 'ml-kem-768',
});

const reader = createReader(manifest, async (hash) => blocks.get(hash), {
  kemPrivateKey: dkSeed,
});

const full = await reader.readAll();
assert.deepEqual(full, payload);

const slice = await reader.readRange(10, 49);
assert.deepEqual(slice, payload.subarray(10, 50));

console.log(
  `JS PQC demo OK: ${full.length} bytes verified, ${manifest.block_list.length} blocks (${manifest.method} + ${manifest.key_wrap.kem})`
);
