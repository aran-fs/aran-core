# @aran-fs/core (JavaScript / TypeScript SDK)

Zero-dependency JavaScript / TypeScript SDK for the **Aran** (`.Aran`) encrypted block-storage ecosystem — works in **Node.js 18+**, **modern browsers**, **Service Workers**, **Chrome Extensions**, and **edge runtimes**.

## Installation

```bash
npm install @aran-fs/core
```

## Features

- **Block encryption & decryption**: `AES-GCM` (authenticated, random nonce), `AES-GCM-DET` (authenticated, deterministic dedup), `AES` (AES-256-CBC, WebCrypto + pure-JS fallback), and `NONE`.
- **Key wrapping (`key_wrap`)**:
  - Password mode (`PBKDF2-HMAC-SHA256 + AES-256-GCM`) — both `wrapKey` and `unwrapKey`.
  - **Post-quantum FIPS 203 ML-KEM** (`ml-kem-768` & `ml-kem-1024`) — pure-JS keygen, encapsulation, decapsulation, `wrapKeyMLKEM`, and `unwrapKeyMLKEM`.
- **High-level streaming & random access**: `encryptFile`, `encryptStream` (with deduplicating `onBlock` callback), `createReader` (`readRange` / `readAll` / `stream` with SHA-1 block verification & LRU block cache), and `decryptStream`.
- **Link & manifest helpers**: `parseAranUrl`, `normalizeInput`, `loadManifest`, `fetchBlock`, `parseRangeHeader`.

## Quick Example

```js
import {
  createReader,
  decryptStream,
  encryptFile,
  encryptStream,
  mlkemGenerateKeypair,
} from '@aran-fs/core';

const { ek, dkSeed } = mlkemGenerateKeypair('ml-kem-768');
const payload = new TextEncoder().encode('Hello post-quantum Aran JS SDK!');

const { blocks, manifest } = await encryptFile(payload, {
  method: 'AES-GCM-DET',
  blockSize: 1024,
  kemPublicKey: ek,
  kem: 'ml-kem-768',
});

const reader = createReader(manifest, async (hash) => blocks.get(hash), {
  kemPrivateKey: dkSeed,
});
console.log(new TextDecoder().decode(await reader.readAll()));
console.log(new TextDecoder().decode(await reader.readRange(0, 4)));

// Streaming encryption / decryption
const stream = decryptStream(manifest, async (hash) => blocks.get(hash), {
  kemPrivateKey: dkSeed,
});
```

## Testing

```bash
cd js-sdk
npm test
```
