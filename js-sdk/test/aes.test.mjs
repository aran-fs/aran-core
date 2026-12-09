// Correctness test for lib/aes.js — run: node lib/aes.test.mjs
import { createRequire } from 'module';
const require = createRequire(import.meta.url);
const { AesCbc, deriveKey256 } = require('../aes.js');

function hex(u8) {
  return Buffer.from(u8).toString('hex');
}
function fromHex(s) {
  return new Uint8Array(Buffer.from(s, 'hex'));
}

let failures = 0;
function check(name, got, want) {
  const ok = got === want;
  if (!ok) failures++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`);
  if (!ok) {
    console.log('   got :', got);
    console.log('   want:', want);
  }
}

// 1) FIPS-197 AES-256 known-answer (single block, CBC with zero IV == ECB).
//    key=000102...1f, pt=00112233...ff, ct=8ea2b7ca516745bfeafc49904b496089
{
  const key = fromHex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
  const ct = fromHex('8ea2b7ca516745bfeafc49904b496089');
  const zeroIV = new Uint8Array(16);
  const pt = new AesCbc(key).decryptNoPad(zeroIV, ct);
  check('FIPS-197 AES-256 single block', hex(pt), '00112233445566778899aabbccddeeff');
}

// 2) fos engine vector: key "Yes,We_Loving_U.", IV "Yes,We_Loving_U.", 3 blocks.
{
  const key = deriveKey256('Yes,We_Loving_U.');
  const iv = new TextEncoder().encode('Yes,We_Loving_U.');
  const PT = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f';
  const CT = '042e92ba99e00f77f834ffea2aff555ecb9223fa38fc4c0ab0d31855ec9bc81a5195fdff72194c644e763de52b417bf6';
  const pt = new AesCbc(key).decryptNoPad(iv, fromHex(CT));
  check('fos engine AES-256-CBC (no pad)', hex(pt), PT);
  check('derived key bytes', hex(key), Buffer.from('Yes,We_Loving_U.Yes,We_Loving_U.').toString('hex'));
}

// 3) round-trip sanity on key derivation length
{
  const k = deriveKey256('abc');
  check('deriveKey256 length', String(k.length), '32');
}

// 4) rough throughput check (decrypt 4 MiB)
{
  const key = deriveKey256('Yes,We_Loving_U.');
  const iv = new TextEncoder().encode('Yes,We_Loving_U.');
  const data = new Uint8Array(4 * 1024 * 1024);
  for (let i = 0; i < data.length; i++) data[i] = i & 0xff;
  const c = new AesCbc(key);
  const t0 = process.hrtime.bigint();
  c.decryptNoPad(iv, data);
  const t1 = process.hrtime.bigint();
  const ms = Number(t1 - t0) / 1e6;
  console.log(`INFO  4 MiB decrypt: ${ms.toFixed(1)} ms  (~${(4096 / ms * 1000 / 1024).toFixed(1)} MiB/s)`);
}

console.log(failures === 0 ? '\nALL TESTS PASSED' : `\n${failures} TEST(S) FAILED`);
process.exit(failures === 0 ? 0 : 1);
