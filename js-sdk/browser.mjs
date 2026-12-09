import './aes.js';
import './aran-core.js';

const AranAES = globalThis.AranAES;
const AranCore = globalThis.AranCore;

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
