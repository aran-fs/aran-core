import { webcrypto } from 'node:crypto';
import { createRequire } from 'node:module';

if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto || !globalThis.crypto.subtle) {
  globalThis.crypto = webcrypto;
}

const require = createRequire(import.meta.url);
const AranAES = require('./aes.js');
globalThis.AranAES = AranAES;
const AranCore = require('./aran-core.js');

export const {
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
} = AranCore;

export { AranAES, AranCore };
export default AranCore;
