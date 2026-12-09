export interface AesCbcInstance {
  decryptNoPad(iv: Uint8Array, cipher: Uint8Array): Uint8Array;
}

export interface AesCbcConstructor {
  new (key: Uint8Array): AesCbcInstance;
  (key: Uint8Array): AesCbcInstance;
}

export interface AranAESModule {
  AesCbc: AesCbcConstructor;
  deriveKey256(keyOrBytes: string | Uint8Array): Uint8Array;
  strBytes(str: string): Uint8Array;
  SBOX: Uint8Array;
  INV_SBOX: Uint8Array;
}

declare const AranAES: AranAESModule;
export const AesCbc: AesCbcConstructor;
export const deriveKey256: AranAESModule['deriveKey256'];
export const strBytes: AranAESModule['strBytes'];
export const SBOX: Uint8Array;
export const INV_SBOX: Uint8Array;
export default AranAES;
