# @aran-fs/core (JavaScript / TypeScript SDK)

Zero-dependency JavaScript / TypeScript SDK for the **Aran** (`.Aran`) encrypted block-storage ecosystem — works in **Node.js 18+**, **modern browsers**, **Service Workers**, **Chrome Extensions**, and **edge runtimes**.

## Features

- **Block encryption & decryption**: `AES-GCM` (authenticated, random nonce), `AES-GCM-DET` (authenticated, deterministic dedup), `AES` (AES-256-CBC, WebCrypto + pure-JS fallback), and `NONE`.
- **Key wrapping (`key_wrap`)**:
  - Password mode (`PBKDF2-HMAC-SHA256 + AES-256-GCM`) — both `wrapKey` and `unwrapKey`.
  - **Post-quantum FIPS 203 ML-KEM** (`ml-kem-768` & `ml-kem-1024`) — pure-JS keygen, encapsulation, decapsulation, `wrapKeyMLKEM`, and `unwrapKeyMLKEM`.
- **Link & manifest helpers**: `parseAranUrl`, `normalizeInput`, `loadManifest`, `fetchBlock` (with SHA-1 verification), `parseRangeHeader`, `encryptFile`.

## Quick Example

```js
import {
  encryptFile,
  makeDecryptor,
  mlkemGenerateKeypair,
  parseEntries,
  resolveKey,
} from './index.mjs';

const { ek, dkSeed } = mlkemGenerateKeypair('ml-kem-768');
const payload = new TextEncoder().encode('Hello post-quantum Aran JS SDK!');

const { blocks, manifest } = await encryptFile(payload, {
  method: 'AES-GCM-DET',
  blockSize: 1024,
  kemPublicKey: ek,
  kem: 'ml-kem-768',
});

const key = await resolveKey(null, manifest, dkSeed);
const decrypt = makeDecryptor(manifest.method, key);
const [entry] = parseEntries(manifest);
const plain = await decrypt(blocks.get(entry.hash), entry.dataSize);
console.log(new TextDecoder().decode(plain));
```

## Testing

```bash
cd js-sdk
npm test
```
