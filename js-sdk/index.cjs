'use strict';

if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto || !globalThis.crypto.subtle) {
  try {
    const { webcrypto } = require('node:crypto');
    if (webcrypto) globalThis.crypto = webcrypto;
  } catch (_) {
    // Non-Node CJS environment; rely on ambient crypto or AranAES fallback.
  }
}

const AranAES = require('./aes.js');
globalThis.AranAES = AranAES;
const AranCore = require('./aran-core.js');

module.exports = Object.assign({}, AranCore, {
  AranAES,
  AranCore,
  default: AranCore,
});
