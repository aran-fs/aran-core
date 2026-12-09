import type { AranAESModule } from './aes.js';

export type { AranAESModule };

export interface KeyWrap {
  kem?: 'ml-kem-768' | 'ml-kem-1024';
  kdf: 'pbkdf2-sha256' | 'hkdf-sha256';
  salt: string;
  iter?: number;
  cipher: 'aes-256-gcm';
  ct?: string;
  nonce: string;
  wrapped: string;
}

export interface AranManifest {
  block_list: string[];
  block_size: number;
  method: string;
  size: number;
  key?: string;
  key_wrap?: KeyWrap;
}

export interface AranBlockEntry {
  hash: string;
  ds: number;
  dataSize: number;
  offset: number;
}

export type ParsedRange =
  | { kind: 'ignore' }
  | { kind: 'unsatisfiable' }
  | { kind: 'ok'; start: number; end: number };

export interface EncryptFileOptions {
  method?: 'AES' | 'AES-GCM' | 'AES-GCM-DET' | 'NONE';
  blockSize?: number;
  key?: string | Uint8Array;
  embedKey?: boolean;
  password?: string | Uint8Array;
  kemPublicKey?: string | Uint8Array;
  kem?: 'ml-kem-768' | 'ml-kem-1024';
}

export type FetchBlockFn = (
  hash: string,
  index: number,
  opts?: { signal?: AbortSignal }
) => Uint8Array | ArrayBuffer | Promise<Uint8Array | ArrayBuffer>;

export interface CreateReaderOptions {
  key?: string | Uint8Array;
  password?: string | Uint8Array;
  kemPrivateKey?: string | Uint8Array;
  link?: Record<string, unknown> | null;
  cacheBlocks?: number;
  verifyHash?: boolean;
  signal?: AbortSignal;
}

export interface AranReader {
  readonly manifest: AranManifest;
  readonly size: number;
  readRange(start?: number, end?: number): Promise<Uint8Array>;
  readAll(): Promise<Uint8Array>;
  stream(rangeOpts?: { start?: number; end?: number; signal?: AbortSignal }): ReadableStream<Uint8Array>;
}

export interface EncryptStreamOptions extends EncryptFileOptions {
  onBlock?: (hash: string, ciphertext: Uint8Array) => void | Promise<void>;
  collectBlocks?: boolean;
}

export interface EncryptFileResult {
  blocks: Map<string, Uint8Array>;
  manifest: AranManifest;
}

export const FIXED_IV_STR: string;
export const DEFAULT_KEY: string;
export const SUPPORTED_METHODS: readonly string[];

export function parseAranUrl(input: string): Record<string, unknown>;
export function normalizeInput(input: string): string;
export function resolveSource(input: string): Record<string, unknown>;
export function isAranRef(input: string): boolean;
export function guessMime(filename: string): string;
export function normalizeManifest(manifest: Record<string, unknown>): AranManifest;
export function parseBlockEntry(entry: string, blockSize?: number, allowZero?: boolean): AranBlockEntry;
export function parseEntries(manifest: AranManifest): AranBlockEntry[];
export function parseRangeHeader(rangeHeader: string | null | undefined, totalSize: number): ParsedRange;
export function loadManifest(
  manifestUrl: string,
  fetchImplOrOpts?: ((input: string, init?: RequestInit) => Promise<Response>) | { fetchImpl?: typeof fetch; signal?: AbortSignal; maxBytes?: number }
): Promise<AranManifest>;
export function fetchBlock(
  url: string,
  expectedHash: string,
  opts?: { retries?: number; baseDelay?: number; maxBytes?: number; fetchImpl?: typeof fetch; signal?: AbortSignal }
): Promise<Uint8Array>;
export function assertBufferable(manifest: AranManifest, limit?: number): void;
export function sha1Hex(bytes: Uint8Array): Promise<string>;
export function deriveKey256(keyOrBytes: string | Uint8Array): Uint8Array;
export function hkdfSha256(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length?: number): Promise<Uint8Array>;
export function makeDecryptor(
  method: string,
  key?: string | Uint8Array
): (cipherBytes: Uint8Array, dataSize?: number, blockSize?: number) => Promise<Uint8Array>;
export function makeEncryptor(
  method: string,
  key?: string | Uint8Array
): (plainBytes: Uint8Array, blockSize: number) => Promise<Uint8Array>;
export function encryptFile(data: Uint8Array, opts?: EncryptFileOptions): Promise<EncryptFileResult>;
export function encryptStream(
  readable: ReadableStream<Uint8Array> | AsyncIterable<Uint8Array> | Iterable<Uint8Array>,
  opts?: EncryptStreamOptions
): Promise<EncryptFileResult>;
export function createReader(
  manifest: AranManifest | Record<string, unknown>,
  fetchBlockFn: FetchBlockFn,
  opts?: CreateReaderOptions
): AranReader;
export function decryptStream(
  manifest: AranManifest | Record<string, unknown>,
  fetchBlockFn: FetchBlockFn,
  opts?: CreateReaderOptions & { start?: number; end?: number }
): ReadableStream<Uint8Array>;
export function wrapKey(
  key: string | Uint8Array,
  password: string | Uint8Array,
  opts?: { iter?: number; salt?: Uint8Array; nonce?: Uint8Array }
): Promise<KeyWrap>;
export function unwrapKey(keyWrap: KeyWrap, secret: string | Uint8Array): Promise<Uint8Array>;
export function wrapKeyMLKEM(
  key: string | Uint8Array,
  ekOrB64: string | Uint8Array,
  kem?: 'ml-kem-768' | 'ml-kem-1024',
  opts?: { salt?: Uint8Array; nonce?: Uint8Array; m?: Uint8Array }
): Promise<KeyWrap>;
export function unwrapKeyMLKEM(keyWrap: KeyWrap, dkOrB64: string | Uint8Array): Promise<Uint8Array>;
export function mlkemGenerateKeypair(kem?: 'ml-kem-768' | 'ml-kem-1024'): { ek: Uint8Array; dkSeed: Uint8Array };
export function mlkemKeygenFromSeed(seed: Uint8Array, kem?: 'ml-kem-768' | 'ml-kem-1024'): { ek: Uint8Array; dkSeed: Uint8Array };
export function mlkemEncaps(
  ek: Uint8Array,
  kem?: 'ml-kem-768' | 'ml-kem-1024',
  m?: Uint8Array
): { ciphertext: Uint8Array; sharedSecret: Uint8Array };
export function mlkemDecaps(dkSeed: Uint8Array, ct: Uint8Array, kem?: 'ml-kem-768' | 'ml-kem-1024'): Uint8Array;
export function resolveKey(
  link: Record<string, unknown> | null,
  manifest: AranManifest,
  secretOverride?: string | Uint8Array
): Promise<string | Uint8Array>;
export function assertMethodSupported(method: string): void;

export interface AranCoreModule {
  FIXED_IV_STR: typeof FIXED_IV_STR;
  DEFAULT_KEY: typeof DEFAULT_KEY;
  SUPPORTED_METHODS: typeof SUPPORTED_METHODS;
  parseAranUrl: typeof parseAranUrl;
  normalizeInput: typeof normalizeInput;
  resolveSource: typeof resolveSource;
  isAranRef: typeof isAranRef;
  guessMime: typeof guessMime;
  normalizeManifest: typeof normalizeManifest;
  parseBlockEntry: typeof parseBlockEntry;
  parseEntries: typeof parseEntries;
  parseRangeHeader: typeof parseRangeHeader;
  loadManifest: typeof loadManifest;
  fetchBlock: typeof fetchBlock;
  assertBufferable: typeof assertBufferable;
  sha1Hex: typeof sha1Hex;
  deriveKey256: typeof deriveKey256;
  hkdfSha256: typeof hkdfSha256;
  makeDecryptor: typeof makeDecryptor;
  makeEncryptor: typeof makeEncryptor;
  encryptFile: typeof encryptFile;
  encryptStream: typeof encryptStream;
  createReader: typeof createReader;
  decryptStream: typeof decryptStream;
  wrapKey: typeof wrapKey;
  unwrapKey: typeof unwrapKey;
  wrapKeyMLKEM: typeof wrapKeyMLKEM;
  unwrapKeyMLKEM: typeof unwrapKeyMLKEM;
  mlkemGenerateKeypair: typeof mlkemGenerateKeypair;
  mlkemKeygenFromSeed: typeof mlkemKeygenFromSeed;
  mlkemEncaps: typeof mlkemEncaps;
  mlkemDecaps: typeof mlkemDecaps;
  resolveKey: typeof resolveKey;
  assertMethodSupported: typeof assertMethodSupported;
}

export const AranAES: AranAESModule;
export const AranCore: AranCoreModule;
export default AranCore;
